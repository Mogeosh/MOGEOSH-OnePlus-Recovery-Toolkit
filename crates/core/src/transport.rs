//! Receive-only, bounded Sahara framing over an abstract byte source.
//!
//! A single absolute deadline applies to every read in a frame; implementations
//! of [`Receive`] must return by that deadline. Expiry is also checked before
//! and after every call, so late results are never delivered as packets.
//! Any error permanently taints the [`FrameReader`]: later calls return the
//! original error without reading again. Recovery requires discarding the
//! session and establishing a new, independently synchronized source; creating
//! a new wrapper around an already desynchronized stream is not recovery.
//! This module provides no device backend or sending functionality.

use crate::sahara::{Packet, MAX_PACKET_DATA};
use std::collections::VecDeque;
use std::time::Instant;

/// Errors contain no source bytes or device identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveError {
    Timeout,
    Disconnected,
    InvalidFrame,
    UnexpectedScript,
}

/// Receive at most `buffer.len()` bytes, returning by the absolute deadline.
/// A zero count means disconnect; a count exceeding the buffer is invalid.
pub trait Receive {
    fn read(&mut self, buffer: &mut [u8], deadline: Instant) -> Result<usize, ReceiveError>;
}

/// An error permanently terminates this framing session.
pub struct FrameReader<R> {
    source: R,
    failure: Option<ReceiveError>,
}

impl<R: Receive> FrameReader<R> {
    pub fn new(source: R) -> Self {
        Self {
            source,
            failure: None,
        }
    }

    pub fn read_packet(&mut self, deadline: Instant) -> Result<Packet, ReceiveError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        let result = self.read_frame(deadline);
        if let Err(error) = result {
            self.failure = Some(error);
        }
        result
    }

    fn read_frame(&mut self, deadline: Instant) -> Result<Packet, ReceiveError> {
        let mut header = [0; 8];
        self.read_exact(&mut header, deadline)?;
        let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if !(8..=8 + MAX_PACKET_DATA).contains(&length) {
            return Err(ReceiveError::InvalidFrame);
        }
        let mut frame = vec![0; length];
        frame[..8].copy_from_slice(&header);
        self.read_exact(&mut frame[8..], deadline)?;
        if Instant::now() >= deadline {
            return Err(ReceiveError::Timeout);
        }
        Packet::parse(&frame).map_err(|_| ReceiveError::InvalidFrame)
    }

    fn read_exact(&mut self, mut buffer: &mut [u8], deadline: Instant) -> Result<(), ReceiveError> {
        while !buffer.is_empty() {
            if Instant::now() >= deadline {
                return Err(ReceiveError::Timeout);
            }
            let result = self.source.read(buffer, deadline);
            if Instant::now() >= deadline {
                return Err(ReceiveError::Timeout);
            }
            let count = result?;
            if count == 0 {
                return Err(ReceiveError::Disconnected);
            }
            if count > buffer.len() {
                return Err(ReceiveError::UnexpectedScript);
            }
            buffer = &mut buffer[count..];
        }
        Ok(())
    }
}

/// Synthetic read events. Bytes may span multiple calls and multiple frames.
#[derive(Debug, Clone)]
pub enum Step {
    Bytes(Vec<u8>),
    Timeout,
    Disconnected,
    Zero,
    OversizedCount,
}

/// A deterministic, in-memory source; exhausted or empty byte steps are errors.
pub struct ScriptedReader {
    steps: VecDeque<Step>,
    offset: usize,
}

impl ScriptedReader {
    pub fn new(steps: Vec<Step>) -> Self {
        Self {
            steps: steps.into(),
            offset: 0,
        }
    }
}

impl Receive for ScriptedReader {
    fn read(&mut self, buffer: &mut [u8], deadline: Instant) -> Result<usize, ReceiveError> {
        if Instant::now() >= deadline {
            return Err(ReceiveError::Timeout);
        }
        match self.steps.front() {
            Some(Step::Bytes(bytes)) if !bytes.is_empty() && !buffer.is_empty() => {
                let count = buffer.len().min(bytes.len() - self.offset);
                buffer[..count].copy_from_slice(&bytes[self.offset..self.offset + count]);
                self.offset += count;
                if self.offset == bytes.len() {
                    self.steps.pop_front();
                    self.offset = 0;
                }
                Ok(count)
            }
            Some(Step::Timeout) => {
                self.steps.pop_front();
                Err(ReceiveError::Timeout)
            }
            Some(Step::Disconnected) => {
                self.steps.pop_front();
                Err(ReceiveError::Disconnected)
            }
            Some(Step::Zero) => {
                self.steps.pop_front();
                Ok(0)
            }
            Some(Step::OversizedCount) => {
                self.steps.pop_front();
                Ok(buffer.len() + 1)
            }
            _ => Err(ReceiveError::UnexpectedScript),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }
    fn packet() -> Packet {
        Packet {
            command: 1,
            data: vec![9, 8, 7],
        }
    }

    #[test]
    fn coalesced_frames_are_separate() {
        let first = packet();
        let second = Packet {
            command: 4,
            data: vec![],
        };
        let mut bytes = first.encode().unwrap();
        bytes.extend(second.encode().unwrap());
        let mut reader = FrameReader::new(ScriptedReader::new(vec![Step::Bytes(bytes)]));
        assert_eq!(reader.read_packet(deadline()), Ok(first));
        assert_eq!(reader.read_packet(deadline()), Ok(second));
    }

    #[test]
    fn malformed_lengths_stop_before_body_and_taint() {
        for length in [0u32, 7, (8 + MAX_PACKET_DATA + 1) as u32, u32::MAX] {
            let mut header = vec![0; 8];
            header[4..].copy_from_slice(&length.to_le_bytes());
            let mut reader = FrameReader::new(ScriptedReader::new(vec![
                Step::Bytes(header),
                Step::Bytes(vec![1]),
            ]));
            assert_eq!(
                reader.read_packet(deadline()),
                Err(ReceiveError::InvalidFrame)
            );
            assert_eq!(reader.source.steps.len(), 1);
            assert_eq!(
                reader.read_packet(deadline()),
                Err(ReceiveError::InvalidFrame)
            );
            assert_eq!(reader.source.steps.len(), 1);
        }
    }

    #[test]
    fn truncated_frames_fail_without_retry() {
        let bytes = packet().encode().unwrap();
        for (step, expected) in [
            (Step::Timeout, ReceiveError::Timeout),
            (Step::Disconnected, ReceiveError::Disconnected),
            (Step::Zero, ReceiveError::Disconnected),
            (Step::OversizedCount, ReceiveError::UnexpectedScript),
        ] {
            for cut in [3, 9] {
                let mut reader = FrameReader::new(ScriptedReader::new(vec![
                    Step::Bytes(bytes[..cut].to_vec()),
                    step.clone(),
                    Step::Bytes(bytes.clone()),
                ]));
                assert_eq!(reader.read_packet(deadline()), Err(expected));
                assert_eq!(reader.read_packet(deadline()), Err(expected));
                assert_eq!(reader.source.steps.len(), 1);
            }
        }
    }

    #[test]
    fn expired_deadline_never_reads() {
        let mut reader = FrameReader::new(ScriptedReader::new(vec![Step::Bytes(
            packet().encode().unwrap(),
        )]));
        assert_eq!(
            reader.read_packet(Instant::now()),
            Err(ReceiveError::Timeout)
        );
        assert_eq!(reader.source.steps.len(), 1);
        assert_eq!(reader.read_packet(deadline()), Err(ReceiveError::Timeout));
    }

    #[test]
    fn exhausted_script_is_an_error() {
        let mut reader = FrameReader::new(ScriptedReader::new(vec![]));
        assert_eq!(
            reader.read_packet(deadline()),
            Err(ReceiveError::UnexpectedScript)
        );
    }

    #[test]
    fn fragmented_frame_is_received() {
        let packet = packet();
        let bytes = packet.encode().unwrap();
        let script = vec![
            Step::Bytes(bytes[..3].to_vec()),
            Step::Bytes(bytes[3..].to_vec()),
        ];
        let mut reader = FrameReader::new(ScriptedReader::new(script));
        assert_eq!(reader.read_packet(deadline()), Ok(packet));
    }
}
