//! Minimal Qualcomm Sahara packet helpers.
//!
//! Only framing and the command identifiers needed for a read-only/loader
//! workflow are modelled here. No image-signing or authorization bypass is
//! implemented.

use crate::error::{Error, Result};
use serde::Serialize;

pub const CMD_HELLO: u32 = 1;
pub const CMD_HELLO_RESP: u32 = 2;
pub const CMD_READ_DATA: u32 = 3;
pub const CMD_END_IMAGE_TX: u32 = 4;
pub const CMD_DONE: u32 = 5;
pub const CMD_DONE_RESP: u32 = 6;
pub const CMD_READ_DATA_64: u32 = 18;
pub const CMD_END_IMAGE_TX_64: u32 = 19;
pub const MAX_PACKET_DATA: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Packet {
    pub command: u32,
    pub data: Vec<u8>,
}

impl Packet {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.data.len() > MAX_PACKET_DATA {
            return Err(Error::invalid("Sahara packet payload too large"));
        }
        let length = 8u32
            .checked_add(self.data.len() as u32)
            .ok_or_else(|| Error::invalid("Sahara packet length overflow"))?;
        let mut out = Vec::with_capacity(length as usize);
        out.extend_from_slice(&self.command.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 8 {
            return Err(Error::invalid("Sahara packet shorter than header"));
        }
        let command = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let length = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if !(8..=8 + MAX_PACKET_DATA).contains(&length) || length > data.len() {
            return Err(Error::invalid("invalid Sahara packet length"));
        }
        Ok(Self {
            command,
            data: data[8..length].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hello {
    pub version: u32,
    pub version_min: u32,
    pub max_command: u32,
    pub mode: u32,
    pub serial: [u8; 16],
    pub hwid: Vec<u8>,
}

impl Hello {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 48 {
            return Err(Error::invalid("Sahara HELLO shorter than 48 bytes"));
        }
        let mut serial = [0u8; 16];
        serial.copy_from_slice(&data[20..36]);
        let hwid = data[36..48].to_vec();
        Ok(Self {
            version: le_u32(data, 0),
            version_min: le_u32(data, 4),
            max_command: le_u32(data, 8),
            mode: le_u32(data, 12),
            serial,
            hwid,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadDataRequest {
    pub image_id: u64,
    pub offset: u64,
    pub length: u64,
}

impl ReadDataRequest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 24 {
            return Err(Error::invalid(
                "Sahara READ_DATA request shorter than 24 bytes",
            ));
        }
        Ok(Self {
            image_id: le_u64(data, 0),
            offset: le_u64(data, 8),
            length: le_u64(data, 16),
        })
    }
}

fn le_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
fn le_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_packet() {
        let p = Packet {
            command: CMD_HELLO,
            data: vec![1, 2, 3],
        };
        let encoded = p.encode().unwrap();
        assert_eq!(Packet::parse(&encoded).unwrap(), p);
    }

    #[test]
    fn parses_hello_and_request() {
        let mut h = vec![0u8; 48];
        h[0..4].copy_from_slice(&2u32.to_le_bytes());
        h[8..12].copy_from_slice(&1024u32.to_le_bytes());
        h[20..24].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let hello = Hello::parse(&h).unwrap();
        assert_eq!(hello.version, 2);
        assert_eq!(hello.max_command, 1024);
        assert_eq!(&hello.serial[0..4], &[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut r = vec![0u8; 24];
        r[8..16].copy_from_slice(&4096u64.to_le_bytes());
        r[16..24].copy_from_slice(&8192u64.to_le_bytes());
        let req = ReadDataRequest::parse(&r).unwrap();
        assert_eq!(req.offset, 4096);
        assert_eq!(req.length, 8192);
    }
}
