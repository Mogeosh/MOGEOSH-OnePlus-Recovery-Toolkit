use crate::error::{Error, Result};
use serde::Serialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const SPARSE_MAGIC: u32 = 0xED26_FF3A;
const CHUNK_RAW: u16 = 0xCAC1;
const CHUNK_FILL: u16 = 0xCAC2;
const CHUNK_DONT_CARE: u16 = 0xCAC3;
const CHUNK_CRC32: u16 = 0xCAC4;
const MAX_CHUNKS: u32 = 5_000_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SparseHeader {
    pub major_version: u16,
    pub minor_version: u16,
    pub file_header_size: u16,
    pub chunk_header_size: u16,
    pub block_size: u32,
    pub total_blocks: u32,
    pub total_chunks: u32,
    pub checksum: u32,
}

#[derive(Debug, Clone)]
pub enum Chunk {
    Raw { blocks: u32, data: Vec<u8> },
    Fill { blocks: u32, value: u32 },
    DontCare { blocks: u32 },
    Crc32(u32),
}

#[derive(Debug, Clone)]
pub struct SparseImage {
    pub header: SparseHeader,
    pub chunks: Vec<Chunk>,
}

impl SparseImage {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 28 {
            return Err(Error::invalid("sparse image shorter than header"));
        }
        let header = SparseHeader {
            major_version: le_u16(data, 4),
            minor_version: le_u16(data, 6),
            file_header_size: le_u16(data, 8),
            chunk_header_size: le_u16(data, 10),
            block_size: le_u32(data, 12),
            total_blocks: le_u32(data, 16),
            total_chunks: le_u32(data, 20),
            checksum: le_u32(data, 24),
        };
        if le_u32(data, 0) != SPARSE_MAGIC {
            return Err(Error::invalid("not an Android sparse image"));
        }
        if header.file_header_size != 28 || header.chunk_header_size != 12 {
            return Err(Error::invalid("unsupported sparse header size"));
        }
        if header.block_size == 0 || !header.block_size.is_power_of_two() {
            return Err(Error::invalid("invalid sparse block size"));
        }
        if header.total_chunks > MAX_CHUNKS {
            return Err(Error::invalid("unreasonable sparse chunk count"));
        }
        let mut pos = header.file_header_size as usize;
        let mut chunks = Vec::with_capacity(header.total_chunks.min(1024) as usize);
        let mut blocks = 0u64;
        for _ in 0..header.total_chunks {
            if pos + 12 > data.len() {
                return Err(Error::invalid("truncated sparse chunk header"));
            }
            let kind = le_u16(data, pos);
            let _reserved = le_u16(data, pos + 2);
            let chunk_blocks = le_u32(data, pos + 4);
            let total_size = le_u32(data, pos + 8) as usize;
            if total_size < 12 || pos + total_size > data.len() {
                return Err(Error::invalid("sparse chunk total size exceeds image"));
            }
            let payload = total_size - 12;
            match kind {
                CHUNK_RAW => {
                    let expected = chunk_blocks as usize * header.block_size as usize;
                    if payload != expected {
                        return Err(Error::invalid("RAW chunk payload size mismatch"));
                    }
                    chunks.push(Chunk::Raw {
                        blocks: chunk_blocks,
                        data: data[pos + 12..pos + 12 + payload].to_vec(),
                    });
                    blocks += chunk_blocks as u64;
                }
                CHUNK_FILL => {
                    if payload != 4 {
                        return Err(Error::invalid("FILL chunk must carry four bytes"));
                    }
                    let value = le_u32(data, pos + 12);
                    chunks.push(Chunk::Fill {
                        blocks: chunk_blocks,
                        value,
                    });
                    blocks += chunk_blocks as u64;
                }
                CHUNK_DONT_CARE => {
                    if payload != 0 {
                        return Err(Error::invalid("DONT_CARE chunk payload must be empty"));
                    }
                    chunks.push(Chunk::DontCare {
                        blocks: chunk_blocks,
                    });
                    blocks += chunk_blocks as u64;
                }
                CHUNK_CRC32 => {
                    if payload != 4 {
                        return Err(Error::invalid("CRC32 chunk payload must be four bytes"));
                    }
                    chunks.push(Chunk::Crc32(le_u32(data, pos + 12)));
                }
                _ => return Err(Error::invalid("unknown sparse chunk type")),
            }
            pos += total_size;
        }
        if pos != data.len() {
            return Err(Error::invalid("trailing bytes after sparse chunk stream"));
        }
        if blocks != header.total_blocks as u64 {
            return Err(Error::invalid(
                "sparse chunk blocks do not match header total",
            ));
        }
        Ok(Self { header, chunks })
    }

    pub fn expanded_size(&self) -> usize {
        self.header.total_blocks as usize * self.header.block_size as usize
    }

    pub fn expand(&self) -> Result<Vec<u8>> {
        let size = self.expanded_size();
        if size > 256 * 1024 * 1024 {
            return Err(Error::Unsupported(
                "use file-based expansion for sparse images larger than 256 MiB".into(),
            ));
        }
        let mut out = vec![0u8; size];
        self.apply_to(&mut out)?;
        Ok(out)
    }

    /// Apply this sparse layer over `out`. DONT_CARE preserves existing bytes.
    pub fn apply_to(&self, out: &mut [u8]) -> Result<()> {
        if out.len() != self.expanded_size() {
            return Err(Error::invalid(
                "output size does not match sparse expanded size",
            ));
        }
        let bs = self.header.block_size as usize;
        let mut block_offset: usize = 0;
        for chunk in &self.chunks {
            match chunk {
                Chunk::Raw { blocks, data } => {
                    let start = block_offset * bs;
                    let end = start + *blocks as usize * bs;
                    if end > out.len() {
                        return Err(Error::invalid("RAW chunk exceeds output"));
                    }
                    out[start..end].copy_from_slice(data);
                    block_offset += *blocks as usize;
                }
                Chunk::Fill { blocks, value } => {
                    let start = block_offset * bs;
                    let end = start + *blocks as usize * bs;
                    if end > out.len() {
                        return Err(Error::invalid("FILL chunk exceeds output"));
                    }
                    let pattern = value.to_le_bytes();
                    for b in out[start..end].chunks_mut(4) {
                        if b.len() == 4 {
                            b.copy_from_slice(&pattern);
                        }
                    }
                    block_offset += *blocks as usize;
                }
                Chunk::DontCare { blocks } => {
                    block_offset += *blocks as usize;
                }
                Chunk::Crc32(_) => {
                    return Err(Error::Unsupported(
                        "CRC32 sparse chunk validation is not implemented; refusing image".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Read and validate only the 28-byte sparse header of a file.
pub fn inspect_file(path: &Path) -> Result<SparseHeader> {
    let mut f = File::open(path)?;
    let mut prefix = [0u8; 28];
    f.read_exact(&mut prefix)?;
    parse_header_only(&prefix)
}

/// Expand one sparse layer with the same no-clobber guarantees as an overlay.
pub fn expand_file(src: &Path, dst: &Path) -> Result<u64> {
    Ok(overlay_files(&[src], dst)?.bytes)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OverlaySummary {
    pub layers: usize,
    pub block_size: u32,
    pub total_blocks: u32,
    pub bytes: u64,
    pub sha256: String,
}

const MAX_EXPANDED_BYTES: u64 = 256 * 1024 * 1024 * 1024;

struct StagingDir(std::path::PathBuf);

impl StagingDir {
    fn new(parent: &Path) -> Result<Self> {
        use std::{
            io::ErrorKind,
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..64 {
            let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".mogeosh-sparse-{}-{nonce}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::invalid("cannot reserve staging directory"))
    }

    fn file(&self) -> std::path::PathBuf {
        self.0.join("result")
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.file());
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Overlay sparse layers in order without loading the expanded image into RAM.
/// RAW and FILL chunks overwrite their block range; DONT_CARE preserves bytes
/// already written by earlier layers (the OPPO/OnePlus super layering rule).
/// The complete result is published without replacing any destination.
/// The destination filesystem must support hard links.
pub fn overlay_files(layers: &[&Path], out: &Path) -> Result<OverlaySummary> {
    use sha2::{Digest, Sha256};
    use std::io::ErrorKind;
    if !(1..=32).contains(&layers.len()) {
        return Err(Error::InvalidArgument(
            "expected 1 to 32 sparse layers".into(),
        ));
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if out.file_name().is_none() {
        return Err(Error::InvalidArgument(
            "expected an output file path".into(),
        ));
    }
    match std::fs::symlink_metadata(out) {
        Ok(_) => {
            return Err(Error::Safety(
                "output already exists; choose a fresh path".into(),
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut inputs = Vec::with_capacity(layers.len());
    for layer in layers {
        let mut input = File::open(layer)?;
        if !input.metadata()?.is_file() {
            return Err(Error::invalid("sparse input is not a regular file"));
        }
        let mut prefix = [0u8; 28];
        input.read_exact(&mut prefix)?;
        let header = parse_header_only(&prefix)?;
        if header.checksum != 0 {
            return Err(Error::Unsupported(
                "sparse header checksum verification is not implemented".into(),
            ));
        }
        inputs.push((input, header));
    }
    let expected_bs = inputs[0].1.block_size;
    let expected_blocks = inputs[0].1.total_blocks;
    let bytes = u64::from(expected_bs) * u64::from(expected_blocks);
    if bytes == 0 || bytes > MAX_EXPANDED_BYTES {
        return Err(Error::invalid(
            "sparse output must be greater than zero and at most 256 GiB",
        ));
    }
    if inputs
        .iter()
        .any(|(_, h)| h.block_size != expected_bs || h.total_blocks != expected_blocks)
    {
        return Err(Error::invalid("sparse layers have different geometry"));
    }
    let pending = StagingDir::new(parent)?;
    let staged = pending.file();
    let mut output = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open(&staged)?;
    output.set_len(bytes)?;
    let mut buf = vec![0; 256 * 1024];
    for (input, header) in &mut inputs {
        let bs = header.block_size as u64;
        let mut block_offset = 0u64;
        for _ in 0..header.total_chunks {
            let mut ch = [0u8; 12];
            input.read_exact(&mut ch)?;
            let kind = u16::from_le_bytes([ch[0], ch[1]]);
            let _reserved = u16::from_le_bytes([ch[2], ch[3]]);
            let blocks = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]) as u64;
            let total = u32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]) as usize;
            if total < 12 {
                return Err(Error::invalid("malformed sparse chunk header"));
            }
            let payload = total - 12;
            let next = block_offset
                .checked_add(blocks)
                .ok_or_else(|| Error::invalid("sparse block count overflow"))?;
            if next > expected_blocks as u64 {
                return Err(Error::invalid("sparse layer exceeds output block count"));
            }
            match kind {
                CHUNK_RAW => {
                    if payload as u64 != blocks * bs {
                        return Err(Error::invalid("RAW chunk size mismatch"));
                    }
                    output.seek(SeekFrom::Start(block_offset * bs))?;
                    copy_exact(input, &mut output, payload, &mut buf)?;
                }
                CHUNK_FILL => {
                    if payload != 4 {
                        return Err(Error::invalid("FILL chunk size mismatch"));
                    }
                    let mut pattern = [0u8; 4];
                    input.read_exact(&mut pattern)?;
                    output.seek(SeekFrom::Start(block_offset * bs))?;
                    write_fill(&mut output, pattern, blocks * bs)?;
                }
                CHUNK_DONT_CARE if payload == 0 => {}
                CHUNK_CRC32 => {
                    return Err(Error::Unsupported(
                        "CRC32 sparse chunk validation is not implemented; refusing layer".into(),
                    ));
                }
                _ => return Err(Error::invalid("unknown sparse chunk type")),
            }
            block_offset = next;
        }
        if block_offset != expected_blocks as u64 || input.read(&mut [0u8; 1])? != 0 {
            return Err(Error::invalid(
                "sparse stream length does not match the header",
            ));
        }
    }
    let mut hasher = Sha256::new();
    output.seek(SeekFrom::Start(0))?;
    loop {
        let n = output.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256 = format!("{:x}", hasher.finalize());
    output.sync_all()?;
    drop(output);
    // Creating a hard link, unlike rename, cannot overwrite an existing path.
    std::fs::hard_link(&staged, out)?;
    Ok(OverlaySummary {
        layers: layers.len(),
        block_size: expected_bs,
        total_blocks: expected_blocks,
        bytes: expected_blocks as u64 * expected_bs as u64,
        sha256,
    })
}

fn copy_exact(input: &mut File, output: &mut File, mut left: usize, buf: &mut [u8]) -> Result<()> {
    while left > 0 {
        let n = left.min(buf.len());
        input.read_exact(&mut buf[..n])?;
        output.write_all(&buf[..n])?;
        left -= n;
    }
    Ok(())
}

fn write_fill(output: &mut File, pattern: [u8; 4], mut left: u64) -> Result<()> {
    let mut block = [0u8; 4096];
    for chunk in block.chunks_mut(4) {
        chunk.copy_from_slice(&pattern);
    }
    while left > 0 {
        let n = left.min(block.len() as u64) as usize;
        output.write_all(&block[..n])?;
        left -= n as u64;
    }
    Ok(())
}

fn parse_header_only(data: &[u8]) -> Result<SparseHeader> {
    if data.len() < 28 || le_u32(data, 0) != SPARSE_MAGIC {
        return Err(Error::invalid("not an Android sparse header"));
    }
    let header = SparseHeader {
        major_version: le_u16(data, 4),
        minor_version: le_u16(data, 6),
        file_header_size: le_u16(data, 8),
        chunk_header_size: le_u16(data, 10),
        block_size: le_u32(data, 12),
        total_blocks: le_u32(data, 16),
        total_chunks: le_u32(data, 20),
        checksum: le_u32(data, 24),
    };
    if header.major_version != 1
        || header.file_header_size != 28
        || header.chunk_header_size != 12
        || header.block_size < 4
        || !header.block_size.is_power_of_two()
        || header.total_chunks > MAX_CHUNKS
    {
        return Err(Error::invalid("invalid sparse header fields"));
    }
    Ok(header)
}

fn le_u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}
fn le_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(total_blocks: u32, chunks: u32, bs: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&28u16.to_le_bytes());
        b.extend_from_slice(&12u16.to_le_bytes());
        b.extend_from_slice(&bs.to_le_bytes());
        b.extend_from_slice(&total_blocks.to_le_bytes());
        b.extend_from_slice(&chunks.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    }
    fn chunk(kind: u16, blocks: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&kind.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&blocks.to_le_bytes());
        b.extend_from_slice(&(12 + payload.len() as u32).to_le_bytes());
        b.extend_from_slice(payload);
        b
    }
    fn layer(raw: &[u8], fill: Option<u32>, dc: u32, bs: u32) -> Vec<u8> {
        let mut chunks = vec![chunk(CHUNK_RAW, raw.len() as u32 / bs, raw)];
        if let Some(v) = fill {
            chunks.push(chunk(CHUNK_FILL, 1, &v.to_le_bytes()));
        }
        if dc > 0 {
            chunks.push(chunk(CHUNK_DONT_CARE, dc, &[]));
        }
        let total_blocks = (chunks
            .iter()
            .map(|c| u32::from_le_bytes([c[4], c[5], c[6], c[7]]) as usize)
            .sum::<usize>()) as u32;
        let mut out = hdr(total_blocks, chunks.len() as u32, bs);
        for c in chunks {
            out.extend_from_slice(&c);
        }
        out
    }
    #[test]
    fn parses_and_overlays_sparse_layers() {
        let bs = 4u32;
        let a = layer(&[1, 2, 3, 4, 4, 5, 6, 7], Some(0x11223344), 1, bs);
        let b = layer(&[9, 9, 9, 9], None, 3, bs);
        let ia = SparseImage::parse(&a).unwrap();
        let ib = SparseImage::parse(&b).unwrap();
        let mut out = vec![0u8; ia.expanded_size()];
        ia.apply_to(&mut out).unwrap();
        ib.apply_to(&mut out).unwrap();
        assert_eq!(&out[0..4], &[9, 9, 9, 9]);
        assert_eq!(&out[4..8], &[4, 5, 6, 7]);
        assert_eq!(&out[8..12], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(&out[12..16], &[0, 0, 0, 0]);
    }
    #[test]
    fn rejects_bad_magic() {
        assert!(SparseImage::parse(&[0u8; 28]).is_err());
    }
    #[test]
    fn overlay_files_preserves_dont_care() {
        let dir = std::env::temp_dir().join(format!("mogeosh-sparse-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = layer(&[1, 2, 3, 4, 4, 5, 6, 7], Some(0x11223344), 1, 4);
        let b = layer(&[9, 9, 9, 9], None, 3, 4);
        let ap = dir.join("a.img");
        let bp = dir.join("b.img");
        let op = dir.join("out.raw");
        std::fs::write(&ap, a).unwrap();
        std::fs::write(&bp, b).unwrap();
        let summary = overlay_files(&[ap.as_path(), bp.as_path()], &op).unwrap();
        assert_eq!(summary.bytes, 16);
        let raw = std::fs::read(&op).unwrap();
        assert_eq!(&raw[0..4], &[9, 9, 9, 9]);
        assert_eq!(&raw[4..8], &[4, 5, 6, 7]);
        assert_eq!(&raw[8..12], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(&raw[12..16], &[0, 0, 0, 0]);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn file_exports_preserve_existing_destinations() {
        let dir =
            std::env::temp_dir().join(format!("mogeosh-sparse-existing-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let input = dir.join("source.img");
        let output = dir.join("archive.raw");
        let data = layer(b"new!", None, 0, 4);
        std::fs::write(&input, &data).unwrap();
        for merge in [true, false] {
            std::fs::write(&output, b"keep me").unwrap();
            let result = if merge {
                overlay_files(&[&input], &output).map(|_| ())
            } else {
                expand_file(&input, &output).map(|_| ())
            };
            assert!(result.is_err(), "existing destination must be refused");
            assert_eq!(std::fs::read(&output).unwrap(), b"keep me");
        }
        assert_eq!(std::fs::read(&input).unwrap(), data);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_exports_do_not_publish_trailing_or_truncated_inputs() {
        let dir =
            std::env::temp_dir().join(format!("mogeosh-sparse-incomplete-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let input = dir.join("source.img");
        let output = dir.join("result.raw");
        let original = layer(b"data", None, 0, 4);
        let mut trailing = original.clone();
        trailing.push(1);
        let mut truncated = original;
        truncated.pop();
        for invalid in [trailing, truncated] {
            std::fs::write(&input, invalid).unwrap();
            assert!(overlay_files(&[&input], &output).is_err());
            assert!(!output.exists());
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_same_output_path_and_crc_chunks() {
        let dir =
            std::env::temp_dir().join(format!("mogeosh-sparse-safety-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = layer(&[1, 2, 3, 4], None, 0, 4);
        let ap = dir.join("a.img");
        std::fs::write(&ap, &a).unwrap();
        assert!(overlay_files(&[ap.as_path()], ap.as_path()).is_err());
        assert_eq!(std::fs::read(&ap).unwrap(), a);
        let mut crc = hdr(0, 1, 4);
        crc.extend_from_slice(&chunk(CHUNK_CRC32, 0, &[1, 2, 3, 4]));
        let cp = dir.join("crc.img");
        let op = dir.join("out.raw");
        std::fs::write(&cp, crc).unwrap();
        assert!(overlay_files(&[cp.as_path()], &op).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
