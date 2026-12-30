use crate::error::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

const HEADER_SIZE: usize = 256;
const AVB_MAGIC: &[u8; 4] = b"AVB0";
const FOOTER_MAGIC: &[u8; 4] = b"AVBf";
const MAX_DESCRIPTOR_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct VbmetaHeader {
    pub required_major: u32,
    pub required_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: String,
}

#[derive(Debug, Clone, Serialize)]
pub enum Descriptor {
    Hash {
        partition_name: String,
        image_size: u64,
        hash_algorithm: String,
        salt_hex: String,
        flags: u32,
        digest_hex: String,
    },
    ChainPartition {
        partition_name: String,
        rollback_index_location: u64,
        public_key_len: usize,
    },
    Property {
        key: String,
        value: String,
    },
    Unknown {
        tag: u64,
        length: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct Vbmeta {
    pub header: VbmetaHeader,
    pub descriptors: Vec<Descriptor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvbFooter {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

impl Vbmeta {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < HEADER_SIZE {
            return Err(Error::invalid("vbmeta image shorter than 256-byte header"));
        }
        if &data[0..4] != AVB_MAGIC {
            return Err(Error::invalid("AVB0 magic not found"));
        }
        let required_major = be_u32(data, 4);
        let required_minor = be_u32(data, 8);
        let auth_size = be_u64(data, 12);
        let aux_size = be_u64(data, 20);
        let algorithm_type = be_u32(data, 28);
        let descriptors_offset = be_u64(data, 96);
        let descriptors_size = be_u64(data, 104);
        let rollback_index = be_u64(data, 112);
        let flags = be_u32(data, 120);
        let rollback_index_location = be_u32(data, 124);
        let release_bytes = &data[128..176];
        let release_string = String::from_utf8_lossy(release_bytes)
            .trim_end_matches('\0')
            .to_string();
        if descriptors_size as usize > MAX_DESCRIPTOR_BYTES {
            return Err(Error::invalid("vbmeta descriptor block is too large"));
        }
        let desc_start = HEADER_SIZE
            .checked_add(auth_size as usize)
            .and_then(|x| x.checked_add(descriptors_offset as usize))
            .ok_or_else(|| Error::invalid("vbmeta descriptor offset overflow"))?;
        let desc_end = desc_start
            .checked_add(descriptors_size as usize)
            .ok_or_else(|| Error::invalid("vbmeta descriptor size overflow"))?;
        if desc_end > data.len() {
            return Err(Error::invalid("vbmeta descriptors are truncated"));
        }
        let mut descriptors = Vec::new();
        let mut p = desc_start;
        while p + 16 <= desc_end {
            let tag = be_u64(data, p);
            let length = be_u64(data, p + 8) as usize;
            let payload_start = p + 16;
            let payload_end = payload_start
                .checked_add(length)
                .ok_or_else(|| Error::invalid("descriptor length overflow"))?;
            if payload_end > desc_end {
                return Err(Error::invalid("descriptor exceeds descriptors block"));
            }
            let payload = &data[payload_start..payload_end];
            let d = match tag {
                2 => parse_hash_descriptor(payload)?,
                4 => parse_chain_descriptor(payload)?,
                0 => parse_property_descriptor(payload)?,
                other => Descriptor::Unknown {
                    tag: other,
                    length: length as u64,
                },
            };
            descriptors.push(d);
            p = payload_end;
        }
        if p != desc_end {
            return Err(Error::invalid("trailing bytes in descriptor block"));
        }
        Ok(Self {
            header: VbmetaHeader {
                required_major,
                required_minor,
                authentication_data_block_size: auth_size,
                auxiliary_data_block_size: aux_size,
                algorithm_type,
                descriptors_offset,
                descriptors_size,
                rollback_index,
                flags,
                rollback_index_location,
                release_string,
            },
            descriptors,
        })
    }

    /// Compare a partition image with an AVB hash descriptor.
    /// The AVB digest is SHA-256(salt || image) for the supported `sha256`
    /// algorithm. RSA/public-key verification is intentionally not claimed.
    pub fn verify_hash(&self, partition: &str, image: &[u8]) -> Result<HashCheck> {
        let (expected_size, algorithm, salt_hex, expected_hex) = self
            .descriptors
            .iter()
            .find_map(|d| match d {
                Descriptor::Hash {
                    partition_name,
                    image_size,
                    hash_algorithm,
                    salt_hex,
                    digest_hex,
                    ..
                } if partition_name == partition => Some((
                    *image_size,
                    hash_algorithm.clone(),
                    salt_hex.clone(),
                    digest_hex.clone(),
                )),
                _ => None,
            })
            .ok_or_else(|| Error::invalid("no hash descriptor for requested partition"))?;
        if !algorithm.eq_ignore_ascii_case("sha256") {
            return Err(Error::Unsupported(format!(
                "unsupported AVB hash algorithm: {algorithm}"
            )));
        }
        let salt = hex_decode(&salt_hex)?;
        let mut hasher = Sha256::new();
        hasher.update(&salt);
        hasher.update(image);
        let actual = hex(&hasher.finalize());
        if image.len() as u64 != expected_size {
            return Ok(HashCheck {
                partition: partition.to_string(),
                match_: false,
                reason: "image size mismatch".into(),
                sha256_hex: actual,
            });
        }
        let ok = actual.eq_ignore_ascii_case(&expected_hex);
        Ok(HashCheck {
            partition: partition.to_string(),
            match_: ok,
            reason: if ok {
                "hash matches".into()
            } else {
                "hash mismatch".into()
            },
            sha256_hex: actual,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HashCheck {
    pub partition: String,
    #[serde(rename = "match")]
    pub match_: bool,
    pub reason: String,
    pub sha256_hex: String,
}

impl AvbFooter {
    pub fn find_in(data: &[u8]) -> Result<Self> {
        if data.len() < 64 {
            return Err(Error::invalid("image shorter than AVB footer"));
        }
        let tail = &data[data.len() - 64..];
        if &tail[0..4] != FOOTER_MAGIC {
            return Err(Error::invalid("AVBf footer not found"));
        }
        let version_major = be_u32(tail, 4);
        let version_minor = be_u32(tail, 8);
        let original_image_size = be_u64(tail, 12);
        let vbmeta_offset = be_u64(tail, 20);
        let vbmeta_size = be_u64(tail, 28);
        if original_image_size as usize > data.len() {
            return Err(Error::invalid(
                "AVB footer original_image_size exceeds file",
            ));
        }
        if vbmeta_offset as usize + vbmeta_size as usize > data.len() {
            return Err(Error::invalid("AVB footer vbmeta range exceeds file"));
        }
        Ok(Self {
            version_major,
            version_minor,
            original_image_size,
            vbmeta_offset,
            vbmeta_size,
        })
    }
}

fn parse_hash_descriptor(payload: &[u8]) -> Result<Descriptor> {
    // Fixed part of AvbHashDescriptor after the 16-byte AvbDescriptor header:
    // image_size (8), hash_algorithm[32], name_len, salt_len, digest_len, flags,
    // reserved[60] => 116 bytes, followed by name, salt and digest.
    const FIXED: usize = 116;
    if payload.len() < FIXED {
        return Err(Error::invalid(
            "hash descriptor shorter than fixed 116-byte body",
        ));
    }
    let image_size = be_u64(payload, 0);
    let hash_algorithm = String::from_utf8_lossy(&payload[8..40])
        .trim_end_matches('\0')
        .to_string();
    if hash_algorithm.is_empty() {
        return Err(Error::invalid("hash descriptor has an empty algorithm"));
    }
    let name_len = be_u32(payload, 40) as usize;
    let salt_len = be_u32(payload, 44) as usize;
    let digest_len = be_u32(payload, 48) as usize;
    let flags = be_u32(payload, 52);
    let total = FIXED
        .checked_add(name_len)
        .and_then(|v| v.checked_add(salt_len))
        .and_then(|v| v.checked_add(digest_len))
        .ok_or_else(|| Error::invalid("hash descriptor lengths overflow"))?;
    if total > payload.len() || payload[total..].iter().any(|b| *b != 0) {
        return Err(Error::invalid(
            "hash descriptor variable lengths do not match descriptor size",
        ));
    }
    let name_end = FIXED + name_len;
    let salt_end = name_end + salt_len;
    let partition_name = String::from_utf8_lossy(&payload[FIXED..name_end])
        .trim_end_matches('\0')
        .to_string();
    if partition_name.is_empty() {
        return Err(Error::invalid(
            "hash descriptor has an empty partition name",
        ));
    }
    let salt_hex = hex(&payload[name_end..salt_end]);
    let digest_hex = hex(&payload[salt_end..salt_end + digest_len]);
    Ok(Descriptor::Hash {
        partition_name,
        image_size,
        hash_algorithm,
        salt_hex,
        flags,
        digest_hex,
    })
}

fn parse_chain_descriptor(payload: &[u8]) -> Result<Descriptor> {
    // AvbChainPartitionDescriptor fixed body after the 16-byte descriptor header:
    // rollback_index_location, partition_name_len, public_key_len, flags (u32 each),
    // reserved[60] => 76 bytes, followed by partition name and public key.
    const FIXED: usize = 76;
    if payload.len() < FIXED {
        return Err(Error::invalid("chain descriptor shorter than 76-byte body"));
    }
    let rollback_index_location = be_u32(payload, 0) as u64;
    let name_len = be_u32(payload, 4) as usize;
    let key_len = be_u32(payload, 8) as usize;
    let total = FIXED
        .checked_add(name_len)
        .and_then(|v| v.checked_add(key_len))
        .ok_or_else(|| Error::invalid("chain descriptor lengths overflow"))?;
    if total > payload.len() || payload[total..].iter().any(|b| *b != 0) {
        return Err(Error::invalid(
            "chain descriptor variable lengths do not match descriptor size",
        ));
    }
    let partition_name = String::from_utf8_lossy(&payload[FIXED..FIXED + name_len])
        .trim_end_matches('\0')
        .to_string();
    if partition_name.is_empty() {
        return Err(Error::invalid(
            "chain descriptor has an empty partition name",
        ));
    }
    Ok(Descriptor::ChainPartition {
        partition_name,
        rollback_index_location,
        public_key_len: key_len,
    })
}

fn parse_property_descriptor(payload: &[u8]) -> Result<Descriptor> {
    // key_num_bytes / value_num_bytes exclude the terminating NUL bytes;
    // layout is: key bytes, NUL, value bytes, NUL, zero padding to 8 bytes.
    if payload.len() < 18 {
        return Err(Error::invalid("property descriptor too short"));
    }
    let key_len = be_u64(payload, 0) as usize;
    let value_len = be_u64(payload, 8) as usize;
    let key_start: usize = 16;
    let key_end = key_start
        .checked_add(key_len)
        .ok_or_else(|| Error::invalid("property key length overflow"))?;
    let value_start = key_end
        .checked_add(1)
        .ok_or_else(|| Error::invalid("property value offset overflow"))?;
    let value_end = value_start
        .checked_add(value_len)
        .ok_or_else(|| Error::invalid("property value length overflow"))?;
    let nul_end = value_end
        .checked_add(1)
        .ok_or_else(|| Error::invalid("property terminator overflow"))?;
    if nul_end > payload.len()
        || payload[key_end] != 0
        || payload[value_end] != 0
        || payload[nul_end..].iter().any(|b| *b != 0)
    {
        return Err(Error::invalid(
            "property descriptor lengths or terminators are invalid",
        ));
    }
    let key = String::from_utf8_lossy(&payload[key_start..key_end]).to_string();
    let value = String::from_utf8_lossy(&payload[value_start..value_end]).to_string();
    Ok(Descriptor::Property { key, value })
}

fn be_u32(data: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
fn be_u64(data: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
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
fn hex_decode(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::invalid("invalid hexadecimal salt"));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for i in (0..value.len()).step_by(2) {
        let byte = u8::from_str_radix(&value[i..i + 2], 16)
            .map_err(|_| Error::invalid("invalid hexadecimal salt"))?;
        out.push(byte);
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn property_descriptor(key: &str, value: &str) -> Vec<u8> {
        let k = key.as_bytes();
        let v = value.as_bytes();
        let mut p = Vec::new();
        p.extend_from_slice(&(k.len() as u64).to_be_bytes());
        p.extend_from_slice(&(v.len() as u64).to_be_bytes());
        p.extend_from_slice(k);
        p.push(0);
        p.extend_from_slice(v);
        p.push(0);
        while p.len() % 8 != 0 {
            p.push(0);
        }
        let mut d = Vec::new();
        d.extend_from_slice(&0u64.to_be_bytes());
        d.extend_from_slice(&(p.len() as u64).to_be_bytes());
        d.extend_from_slice(&p);
        d
    }

    #[test]
    fn parses_vbmeta_property_descriptor() {
        let descriptors = property_descriptor("com.android.build.boot.os_version", "14");
        let mut image = vec![0u8; HEADER_SIZE + descriptors.len()];
        image[0..4].copy_from_slice(AVB_MAGIC);
        image[4..8].copy_from_slice(&1u32.to_be_bytes());
        image[96..104].copy_from_slice(&0u64.to_be_bytes());
        image[104..112].copy_from_slice(&(descriptors.len() as u64).to_be_bytes());
        image[HEADER_SIZE..].copy_from_slice(&descriptors);
        let v = Vbmeta::parse(&image).unwrap();
        assert_eq!(v.descriptors.len(), 1);
        match &v.descriptors[0] {
            Descriptor::Property { key, value } => {
                assert_eq!(key, "com.android.build.boot.os_version");
                assert_eq!(value, "14");
            }
            _ => panic!("expected property"),
        }
    }

    #[test]
    fn parses_avb_footer() {
        let mut img = vec![0u8; 256];
        img[192..196].copy_from_slice(FOOTER_MAGIC);
        img[196..200].copy_from_slice(&1u32.to_be_bytes());
        img[204..212].copy_from_slice(&128u64.to_be_bytes());
        img[212..220].copy_from_slice(&128u64.to_be_bytes());
        img[220..228].copy_from_slice(&64u64.to_be_bytes());
        let f = AvbFooter::find_in(&img).unwrap();
        assert_eq!(f.original_image_size, 128);
        assert_eq!(f.vbmeta_size, 64);
    }
    fn hash_descriptor(name: &str, salt: &[u8], digest: &[u8], image_size: u64) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&image_size.to_be_bytes());
        let mut alg = [0u8; 32];
        alg[..6].copy_from_slice(b"sha256");
        body.extend_from_slice(&alg);
        body.extend_from_slice(&(name.len() as u32).to_be_bytes());
        body.extend_from_slice(&(salt.len() as u32).to_be_bytes());
        body.extend_from_slice(&(digest.len() as u32).to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&[0u8; 60]);
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(salt);
        body.extend_from_slice(digest);
        let mut d = Vec::new();
        d.extend_from_slice(&2u64.to_be_bytes());
        d.extend_from_slice(&(body.len() as u64).to_be_bytes());
        d.extend_from_slice(&body);
        d
    }

    #[test]
    fn parses_and_verifies_salted_hash_descriptor() {
        let image = b"partition-image";
        let salt = b"salt-123";
        let mut h = Sha256::new();
        h.update(salt);
        h.update(image);
        let digest = h.finalize();
        let desc = hash_descriptor("boot_a", salt, &digest, image.len() as u64);
        let mut meta = vec![0u8; HEADER_SIZE + desc.len()];
        meta[0..4].copy_from_slice(AVB_MAGIC);
        meta[4..8].copy_from_slice(&1u32.to_be_bytes());
        meta[104..112].copy_from_slice(&(desc.len() as u64).to_be_bytes());
        meta[HEADER_SIZE..].copy_from_slice(&desc);
        let v = Vbmeta::parse(&meta).unwrap();
        let check = v.verify_hash("boot_a", image).unwrap();
        assert!(check.match_, "{}", check.reason);
        let bad = v.verify_hash("boot_a", b"other-image").unwrap();
        assert!(!bad.match_);
    }
}
