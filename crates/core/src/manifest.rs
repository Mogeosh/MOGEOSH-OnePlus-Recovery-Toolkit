//! Deterministic backup manifest create/verify helpers.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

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
    pub errors: Vec<String>,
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
        let mut errors = Vec::new();
        let mut missing = Vec::new();
        let mut mismatched = Vec::new();
        if self.schema != 1 {
            errors.push("unsupported manifest schema".into());
        }
        if self.algorithm != "sha256" {
            errors.push("unsupported manifest algorithm".into());
        }
        if self.files.is_empty() {
            errors.push("manifest has no files".into());
        }
        let root_meta = match fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(_) => {
                errors.push("backup root does not exist".into());
                return ManifestVerification {
                    ok: false,
                    checked: 0,
                    missing,
                    mismatched,
                    extra: Vec::new(),
                    errors,
                };
            }
        };
        if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
            errors.push("backup root is not a real directory".into());
            return ManifestVerification {
                ok: false,
                checked: 0,
                missing,
                mismatched,
                extra: Vec::new(),
                errors,
            };
        }
        let root_canon = match fs::canonicalize(root) {
            Ok(v) => v,
            Err(_) => {
                errors.push("cannot canonicalize backup root".into());
                return ManifestVerification {
                    ok: false,
                    checked: 0,
                    missing,
                    mismatched,
                    extra: Vec::new(),
                    errors,
                };
            }
        };
        let mut seen = HashSet::new();
        for entry in &self.files {
            if !safe_relative_path(&entry.path) {
                errors.push(format!("unsafe manifest path: {}", entry.path));
                continue;
            }
            if !seen.insert(entry.path.as_str()) {
                errors.push(format!("duplicate manifest path: {}", entry.path));
                continue;
            }
            let p = root.join(&entry.path);
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    missing.push(entry.path.clone());
                    continue;
                }
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                mismatched.push(entry.path.clone());
                continue;
            }
            match fs::canonicalize(&p) {
                Ok(c) if c.starts_with(&root_canon) => {}
                _ => {
                    mismatched.push(entry.path.clone());
                    continue;
                }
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
        let listed: HashSet<&str> = self.files.iter().map(|e| e.path.as_str()).collect();
        let mut extra = Vec::new();
        let mut disk = Vec::new();
        if let Err(e) = collect_names(root, root, &mut disk) {
            errors.push(format!("cannot traverse backup root: {e}"));
        }
        for p in disk {
            if !listed.contains(p.as_str()) {
                extra.push(p);
            }
        }
        extra.sort();
        let ok = errors.is_empty() && missing.is_empty() && mismatched.is_empty();
        ManifestVerification {
            ok,
            checked: self.files.len(),
            missing,
            mismatched,
            extra,
            errors,
        }
    }
}

pub fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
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

pub fn safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || path.contains('\\') || path.contains(':') {
        return false;
    }
    let path = Path::new(path);
    if path.is_absolute() {
        return false;
    }
    let mut components = 0usize;
    for c in path.components() {
        match c {
            Component::Normal(_) => components += 1,
            Component::CurDir => {}
            _ => return false,
        }
    }
    components > 0
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<ManifestEntry>,
    skip: Option<&Path>,
) -> Result<()> {
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        children.push(entry.path());
    }
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path)?;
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
            if !safe_relative_path(&rel) {
                return Err(Error::invalid("generated unsafe relative path"));
            }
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
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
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

    #[test]
    fn rejects_escaping_paths_missing_root_and_empty_manifest() {
        assert!(!safe_relative_path("../etc/passwd"));
        assert!(!safe_relative_path("/etc/passwd"));
        assert!(!safe_relative_path("C:\\Windows\\win.ini"));
        assert!(safe_relative_path("sub/b.txt"));
        let empty = BackupManifest {
            schema: 1,
            algorithm: "sha256".into(),
            files: Vec::new(),
        };
        assert!(
            !empty
                .verify(&std::env::temp_dir().join("definitely-missing-mogeosh-dir"))
                .ok
        );
        let root =
            std::env::temp_dir().join(format!("mogeosh-manifest-escape-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("ok.txt"), b"ok").unwrap();
        let bad = BackupManifest {
            schema: 1,
            algorithm: "sha256".into(),
            files: vec![ManifestEntry {
                path: "../outside".into(),
                size: 2,
                sha256: "0".repeat(64),
            }],
        };
        let v = bad.verify(&root);
        assert!(!v.ok);
        assert!(v.errors.iter().any(|e| e.contains("unsafe")));
        let _ = fs::remove_dir_all(&root);
    }
}
