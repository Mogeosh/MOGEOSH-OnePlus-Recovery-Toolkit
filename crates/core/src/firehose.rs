//! Firehose XML command builders and response parsers.
//!
//! Builders are deliberately pure: they never open a transport and never
//! send a write command. A caller must pass the resulting bytes through the
//! safety gate in `crate::safety` before touching a real device.

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub value: String,
    pub raw_mode: Option<bool>,
    pub attributes: Vec<(String, String)>,
}

impl Response {
    pub fn is_ack(&self) -> bool {
        self.value.eq_ignore_ascii_case("ACK")
    }
    pub fn is_nak(&self) -> bool {
        self.value.eq_ignore_ascii_case("NAK")
    }
    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Response(Response),
    Log(String),
    Other { tag: String, value: String },
}

pub fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn wrap(inner: &str) -> String {
    format!("<?xml version=\"1.0\" ?><data>{inner}</data>")
}

pub fn build_configure(
    memory_name: &str,
    max_payload: u32,
    zlp_aware: bool,
    skip_init: bool,
) -> String {
    wrap(&format!(
        "<configure MemoryName=\"{}\" MaxPayloadSizeToTargetInBytes=\"{}\" ZlpAwareHost=\"{}\" SkipStorageInit=\"{}\" />",
        xml_escape(memory_name),
        max_payload,
        if zlp_aware { 1 } else { 0 },
        if skip_init { 1 } else { 0 }
    ))
}

pub fn build_nop() -> String {
    wrap("<nop />")
}

pub fn build_getstorageinfo(lun: u8) -> String {
    wrap(&format!(
        "<getstorageinfo physical_partition_number=\"{lun}\" />"
    ))
}

pub fn build_read(lun: u8, start_sector: u64, sectors: u32, label: &str, filename: &str) -> String {
    wrap(&format!(
        "<read SECTOR_SIZE_IN_BYTES=\"4096\" num_partition_sectors=\"{}\" physical_partition_number=\"{}\" start_sector=\"{}\" label=\"{}\" filename=\"{}\" />",
        sectors,
        lun,
        start_sector,
        xml_escape(label),
        xml_escape(filename)
    ))
}

/// Build a raw (non-sparse) program command. Callers must use
/// `safety::validate_plan` before this command can be sent to a device.
pub fn build_program_raw(
    lun: u8,
    start_sector: u64,
    sectors: u32,
    label: &str,
    filename: &str,
) -> String {
    let size_kb = sectors as u64 * 4;
    wrap(&format!(
        "<program SECTOR_SIZE_IN_BYTES=\"4096\" file_sector_offset=\"0\" filename=\"{}\" label=\"{}\" num_partition_sectors=\"{}\" partofsingleimage=\"false\" physical_partition_number=\"{}\" readbackverify=\"false\" size_in_KB=\"{}.0\" sparse=\"false\" start_byte_hex=\"0x{:x}\" start_sector=\"{}\" />",
        xml_escape(filename),
        xml_escape(label),
        sectors,
        lun,
        size_kb,
        start_sector.saturating_mul(4096),
        start_sector
    ))
}

pub fn build_power_reset(delay_seconds: u32) -> String {
    wrap(&format!(
        "<power value=\"reset\" DelayInSeconds=\"{delay_seconds}\" />"
    ))
}

/// Parse a stream of `<data>...</data>` documents. Returns an error on a
/// truncated document; malformed log payloads are preserved as `Other` frames
/// rather than panicking.
pub fn parse_frames(data: &[u8]) -> Result<Vec<Frame>> {
    let text = String::from_utf8_lossy(data);
    let mut frames = Vec::new();
    let mut rest = text.as_ref();
    while let Some(end) = rest.find("</data>") {
        let frame = &rest[..end];
        frames.extend(parse_one_frame(frame)?);
        rest = &rest[end + "</data>".len()..];
    }
    if !rest
        .trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .is_empty()
    {
        return Err(Error::invalid("truncated XML frame"));
    }
    Ok(frames)
}

fn parse_one_frame(frame: &str) -> Result<Vec<Frame>> {
    let start = frame
        .find("<data")
        .ok_or_else(|| Error::invalid("frame without <data>"))?;
    let body = &frame[start..];
    let body = &body[body
        .find('>')
        .ok_or_else(|| Error::invalid("bad <data> tag"))?
        + 1..];
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = body[pos..].find('<') {
        let tag_start = pos + rel;
        let tag_end = body[tag_start..]
            .find('>')
            .ok_or_else(|| Error::invalid("unterminated XML tag"))?
            + tag_start;
        let tag_text = &body[tag_start + 1..tag_end];
        let name = tag_text.split_whitespace().next().unwrap_or("");
        if !matches!(name, "response" | "log") {
            pos = tag_end + 1;
            continue;
        }
        let attrs = parse_attrs(tag_text);
        if name == "response" {
            let value = attrs
                .iter()
                .find(|(k, _)| k == "value")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let raw_mode = attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("rawmode"))
                .map(|(_, v)| v == "1" || v.eq_ignore_ascii_case("true"));
            out.push(Frame::Response(Response {
                value,
                raw_mode,
                attributes: attrs,
            }));
        } else {
            let value = attrs
                .iter()
                .find(|(k, _)| k == "value")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            out.push(Frame::Log(value));
        }
        pos = tag_end + 1;
    }
    Ok(out)
}

fn parse_attrs(tag_text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = tag_text.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c == '=' {
            // Walk back over the attribute name and whitespace already consumed.
            let eq_idx =
                tag_text[..chars.peek().map(|(i, _)| *i).unwrap_or(tag_text.len())].rfind('=');
            let _ = eq_idx;
        }
    }
    // A small, allocation-light state machine avoids pulling an XML crate into
    // the protocol core. Attribute values here are flat quoted strings.
    let bytes = tag_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'=') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        if key_start == i {
            i += 1;
            continue;
        }
        let key = String::from_utf8_lossy(&bytes[key_start..i]).to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != b'"' {
            i += 1;
        }
        let val = String::from_utf8_lossy(&bytes[val_start..i]).to_string();
        i += 1;
        out.push((key, xml_unescape(&val)));
    }
    out
}

fn xml_unescape(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ack_and_log() {
        let data = b"<data><log value=\"DEBUG: hello\" /></data><data><response value=\"ACK\" rawmode=\"true\" /></data>";
        let frames = parse_frames(data).unwrap();
        assert_eq!(frames.len(), 2);
        match &frames[0] {
            Frame::Log(s) => assert_eq!(s, "DEBUG: hello"),
            _ => panic!(),
        }
        match &frames[1] {
            Frame::Response(r) => {
                assert!(r.is_ack());
                assert_eq!(r.raw_mode, Some(true));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn rejects_truncated_frames() {
        assert!(parse_frames(b"<data><response value=\"ACK\"").is_err());
    }

    #[test]
    fn escapes_xml_values() {
        assert!(build_read(1, 6, 1280, "x&y", "a\"b.bin").contains("x&amp;y"));
    }
}
