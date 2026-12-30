use crate::error::{Error, Result};
use crc32fast::Hasher;
use serde::Serialize;

pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const MIN_HEADER_SIZE: usize = 92;
const MAX_ENTRIES: u32 = 4096;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GptHeader {
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub current_lba: u64,
    pub backup_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: String,
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub partition_entry_size: u32,
    pub partition_array_crc32: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Partition {
    pub index: usize,
    pub type_guid: String,
    pub unique_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub sectors: u64,
    pub attributes: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GptValidation {
    pub header_crc_ok: bool,
    pub entries_crc_ok: bool,
    pub header_crc_calc: u32,
    pub entries_crc_calc: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Gpt {
    pub sector_size: u32,
    pub base_lba: u64,
    pub header_lba: u64,
    pub header: GptHeader,
    pub partitions: Vec<Partition>,
    pub validation: GptValidation,
}

impl Gpt {
    pub fn is_valid(&self) -> bool {
        self.validation.header_crc_ok && self.validation.entries_crc_ok
    }

    pub fn find(&self, name: &str) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.name == name)
    }

    pub fn parse(data: &[u8], sector_size: u32, base_lba: u64) -> Result<Self> {
        if !matches!(sector_size, 512 | 4096) {
            return Err(Error::InvalidArgument(
                "sector size must be 512 or 4096".into(),
            ));
        }
        if data.len() < sector_size as usize * 2 {
            return Err(Error::invalid("GPT image is too small"));
        }
        let ss = sector_size as usize;
        let scan_limit = data.len().min(ss * 16).saturating_sub(MIN_HEADER_SIZE);
        let mut relative = None;
        let mut off = 0usize;
        while off <= scan_limit {
            if data.len() >= off + 8 && &data[off..off + 8] == GPT_SIGNATURE {
                relative = Some(off);
                break;
            }
            off += ss;
        }
        let relative = relative.ok_or_else(|| Error::invalid("EFI PART header not found"))?;
        let hdr = &data[relative..relative + MIN_HEADER_SIZE];
        let revision = le_u32(hdr, 8);
        let header_size = le_u32(hdr, 12);
        let header_crc = le_u32(hdr, 16);
        let current_lba = le_u64(hdr, 24);
        let backup_lba = le_u64(hdr, 32);
        let first_usable_lba = le_u64(hdr, 40);
        let last_usable_lba = le_u64(hdr, 48);
        let disk_guid = format_guid(&hdr[56..72]);
        let partition_entry_lba = le_u64(hdr, 72);
        let num_partition_entries = le_u32(hdr, 80);
        let partition_entry_size = le_u32(hdr, 84);
        let partition_array_crc32 = le_u32(hdr, 88);

        let hsz = header_size as usize;
        if !(MIN_HEADER_SIZE..=ss).contains(&hsz) {
            return Err(Error::invalid("GPT header_size is out of range"));
        }
        if data.len() < relative + hsz {
            return Err(Error::invalid("GPT header is truncated"));
        }
        let mut zeroed = data[relative..relative + hsz].to_vec();
        zeroed[16..20].fill(0);
        let header_crc_calc = crc32(&zeroed);
        let header_crc_ok = header_crc_calc == header_crc;

        if num_partition_entries == 0 || num_partition_entries > MAX_ENTRIES {
            return Err(Error::invalid("invalid GPT entry count"));
        }
        if !(128..=1024).contains(&partition_entry_size) || partition_entry_size % 8 != 0 {
            return Err(Error::invalid("invalid GPT entry size"));
        }
        let entry_bytes = (num_partition_entries as usize)
            .checked_mul(partition_entry_size as usize)
            .ok_or_else(|| Error::invalid("GPT entry array overflows"))?;
        if partition_entry_lba < base_lba {
            return Err(Error::invalid("partition entry LBA precedes base LBA"));
        }
        let rel_lba = (partition_entry_lba - base_lba) as usize;
        let entry_offset = rel_lba
            .checked_mul(ss)
            .ok_or_else(|| Error::invalid("GPT entry offset overflows"))?;
        let entry_end = entry_offset
            .checked_add(entry_bytes)
            .ok_or_else(|| Error::invalid("GPT entry end overflows"))?;
        if entry_end > data.len() {
            return Err(Error::invalid("GPT entry array is outside supplied image"));
        }
        let entries = &data[entry_offset..entry_end];
        let entries_crc_calc = crc32(entries);
        let entries_crc_ok = entries_crc_calc == partition_array_crc32;

        let mut partitions = Vec::new();
        for i in 0..num_partition_entries as usize {
            let e = &entries
                [i * partition_entry_size as usize..(i + 1) * partition_entry_size as usize];
            let type_guid = &e[0..16];
            if type_guid.iter().all(|b| *b == 0) {
                continue;
            }
            let first_lba = le_u64(e, 32);
            let last_lba = le_u64(e, 40);
            if last_lba < first_lba {
                return Err(Error::invalid(format!(
                    "partition {i} has last_lba < first_lba"
                )));
            }
            let name = utf16le(&e[56..128]);
            partitions.push(Partition {
                index: i,
                type_guid: format_guid(type_guid),
                unique_guid: format_guid(&e[16..32]),
                first_lba,
                last_lba,
                sectors: last_lba - first_lba + 1,
                attributes: le_u64(e, 48),
                name,
            });
        }
        let header_lba = base_lba + (relative / ss) as u64;
        if current_lba != header_lba {
            return Err(Error::invalid(format!(
                "GPT current_lba {current_lba} does not match image position {header_lba}"
            )));
        }
        // A primary header must point at its backup; a backup header points at the primary.
        if header_lba != 1 && backup_lba != 1 {
            return Err(Error::invalid(
                "GPT backup header does not reference primary LBA 1",
            ));
        }
        Ok(Self {
            sector_size,
            base_lba,
            header_lba,
            header: GptHeader {
                revision,
                header_size,
                header_crc32: header_crc,
                current_lba,
                backup_lba,
                first_usable_lba,
                last_usable_lba,
                disk_guid,
                partition_entry_lba,
                num_partition_entries,
                partition_entry_size,
                partition_array_crc32,
            },
            partitions,
            validation: GptValidation {
                header_crc_ok,
                entries_crc_ok,
                header_crc_calc,
                entries_crc_calc,
            },
        })
    }
}

pub fn primary_and_backup_match(a: &Gpt, b: &Gpt) -> bool {
    a.partitions.len() == b.partitions.len()
        && a.partitions.iter().zip(&b.partitions).all(|(x, y)| {
            x.name == y.name
                && x.first_lba == y.first_lba
                && x.last_lba == y.last_lba
                && x.attributes == y.attributes
                && x.type_guid == y.type_guid
                && x.unique_guid == y.unique_guid
        })
}

fn le_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn le_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn crc32(data: &[u8]) -> u32 {
    let mut h = Hasher::new();
    h.update(data);
    h.finalize()
}

fn utf16le(bytes: &[u8]) -> String {
    let mut s = String::new();
    for pair in bytes.chunks(2) {
        if pair.len() < 2 {
            break;
        }
        let c = u16::from_le_bytes([pair[0], pair[1]]);
        if c == 0 {
            break;
        }
        s.push(char::from_u32(c as u32).unwrap_or('\u{fffd}'));
    }
    s
}

fn format_guid(raw: &[u8]) -> String {
    if raw.len() != 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    let d4 = &raw[8..10];
    let d5 = &raw[10..16];
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d4[0], d4[1], d5[0], d5[1], d5[2], d5[3], d5[4], d5[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_gpt(name: &str, first: u64, last: u64) -> Vec<u8> {
        let ss = 4096usize;
        let mut image = vec![0u8; ss * 6];
        let entries = ss * 2;
        // one non-empty and one empty entry, 128 bytes each
        let entry = &mut image[entries..entries + 128];
        entry[0..16].copy_from_slice(&[0x11; 16]);
        entry[16..32].copy_from_slice(&[0x22; 16]);
        entry[32..40].copy_from_slice(&first.to_le_bytes());
        entry[40..48].copy_from_slice(&last.to_le_bytes());
        entry[48..56].copy_from_slice(&0x1000_0000_0000_0000u64.to_le_bytes());
        for (i, c) in name.encode_utf16().enumerate() {
            entry[56 + i * 2..58 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        let entries_end = entries + 128 * 2;
        let entries_crc = crc32(&image[entries..entries_end]);
        let h = &mut image[ss..ss + 92];
        h[0..8].copy_from_slice(GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[32..40].copy_from_slice(&5u64.to_le_bytes());
        h[40..48].copy_from_slice(&6u64.to_le_bytes());
        h[48..56].copy_from_slice(&2047u64.to_le_bytes());
        h[56..72].copy_from_slice(&[0x33; 16]);
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&2u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let mut header_copy = h[0..92].to_vec();
        header_copy[16..20].fill(0);
        let hc = crc32(&header_copy);
        h[16..20].copy_from_slice(&hc.to_le_bytes());
        image
    }

    #[test]
    fn parses_valid_gpt_and_detects_crc_error() {
        let raw = build_gpt("boot_a", 100, 199);
        let g = Gpt::parse(&raw, 4096, 0).unwrap();
        assert!(g.is_valid());
        assert_eq!(g.partitions.len(), 1);
        assert_eq!(g.partitions[0].name, "boot_a");
        assert_eq!(g.partitions[0].sectors, 100);
        let p = g.find("boot_a").unwrap();
        assert_eq!(p.first_lba, 100);
        let mut bad = raw.clone();
        bad[4096 + 20] ^= 0xff;
        let bad_g = Gpt::parse(&bad, 4096, 0).unwrap();
        assert!(!bad_g.validation.header_crc_ok);
        assert!(!bad_g.is_valid());
    }
}
