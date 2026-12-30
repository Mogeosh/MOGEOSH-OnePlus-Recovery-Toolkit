//! Deterministic backup manifest create/verify helpers.
//!
//! A manifest is a plain JSON list of relative paths, sizes and SHA-256
//! digests. It allows a user to prove that a backup copy is complete before a
//! recovery plan is allowed to set `backup_verified = true`.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub schema: u32,
    pub algorithm: String,
    pub files: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestVerification {
    pub ok: bool,
    pub checked: usize,
    pub missing: Vec<String>,
    pub mismatched: Vec<String>,
    pub extra: Vec<String>,
}

impl BackupManifest {
    pub fn create(root: &Path, out: Option<&Path>) -> Result<Self> {
        if !root.is_dir() {
            return Err(Error::invalid("backup root must be a directory"));
        }
        let out_canon = out.and_then(|p| p.canonicalize().ok());
        let mut entries = Vec::new();
        collect_files(root, root, &mut entries, out_canon.as_deref())?;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            schema: 1,
            algorithm: "sha256".into(),
            files: entries,
        })
    }

    pub fn verify(&self, root: &Path) -> ManifestVerification {
        let mut missing = Vec::new();
        let mut mismatched = Vec::new();
        for entry in &self.files {
            let p = root.join(&entry.path);
            if !p.is_file() {
                missing.push(entry.path.clone());
                continue;
            }
            match sha256_file(&p) {
                Ok((size, sha)) => {
                    if size != entry.size || !sha.eq_ignore_ascii_case(&entry.sha256) {
                        mismatched.push(entry.path.clone());
                    }
                }
                Err(_) => mismatched.push(entry.path.clone()),
            }
        }
        let listed: std::collections::HashSet<&str> =
            self.files.iter().map(|e| e.path.as_str()).collect();
        let mut extra = Vec::new();
        let mut disk = Vec::new();
        let _ = collect_names(root, root, &mut disk);
        for p in disk {
            if !listed.contains(p.as_str()) {
                extra.push(p);
            }
        }
        extra.sort();
        let ok = missing.is_empty() && mismatched.is_empty();
        ManifestVerification {
            ok,
            checked: self.files.len(),
            missing,
            mismatched,
            extra,
        }
    }
}

pub fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1024 * 1024];
    let mut size = 0u64;
    loop {
        use std::io::Read;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, hex(&hasher.finalize())))
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<ManifestEntry>,
    skip: Option<&Path>,
) -> Result<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    children.sort();
    for path in children {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files(root, &path, out, skip)?;
        } else if meta.is_file() {
            if let Some(skip_path) = skip {
                if path.canonicalize().ok().as_deref() == Some(skip_path) {
                    continue;
                }
            }
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let (size, sha) = sha256_file(&path)?;
            out.push(ManifestEntry {
                path: rel,
                size,
                sha256: sha,
            });
        }
    }
    Ok(())
}

fn collect_names(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir)?.filter_map(|e| e.ok()) {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_names(root, &path, out)?;
        } else if meta.is_file() {
            out.push(
                path.strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    Ok(())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip_and_tamper_detection() {
        let root =
            std::env::temp_dir().join(format!("mogeosh-manifest-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        fs::write(root.join("sub/b.txt"), b"beta").unwrap();
        let manifest = BackupManifest::create(&root, None).unwrap();
        assert_eq!(manifest.files.len(), 2);
        assert!(manifest.verify(&root).ok);
        fs::write(root.join("sub/b.txt"), b"tampered").unwrap();
        let v = manifest.verify(&root);
        assert!(!v.ok);
        assert_eq!(v.mismatched, vec!["sub/b.txt".to_string()]);
        let _ = fs::remove_dir_all(&root);
    }
}
