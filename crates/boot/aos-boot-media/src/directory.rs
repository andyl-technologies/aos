//! Strict flat-directory membership verification for signed boot-media payloads.
//!
//! Installer and offline-recovery partitions must contain *only* the files
//! named in their signed manifests (plus the manifest and detached signature),
//! with no symlinks, subdirectories, special nodes, missing files, or trailing
//! unaccounted files.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use crate::MediaError;

/// Verifies that `directory` contains regular files whose names match
/// `expected` exactly, with no missing entries, no extra entries, and no
/// symlinks, subdirectories, or special nodes.
///
/// When `allow_lost_and_found` is `true`, a single subdirectory named
/// `lost+found` (created by `mkfs.ext4`) is tolerated and excluded from
/// membership comparison.
///
/// # Errors
///
/// Returns [`MediaError::Io`] on directory read or metadata errors, or
/// [`MediaError::Rejected`] if any disallowed entry type, missing entry, or
/// unaccounted file is present.
pub fn verify_exact_directory(
    directory: &Path,
    expected: &BTreeSet<OsString>,
    allow_lost_and_found: bool,
) -> Result<(), MediaError> {
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let file_type = entry.file_type()?;
        if allow_lost_and_found && name == OsStr::new("lost+found") && file_type.is_dir() {
            continue;
        }
        if !file_type.is_file() {
            return Err(MediaError::Rejected(format!(
                "media directory contains a symlink, directory, or special node: {}",
                name.to_string_lossy()
            )));
        }
        actual.insert(name);
    }

    if actual != *expected {
        return Err(MediaError::Rejected(
            "media directory has missing or unaccounted files".to_owned(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aos-boot-media-dir-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create scratch dir");
            Self(path)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn expected(names: &[&str]) -> BTreeSet<OsString> {
        names.iter().map(OsString::from).collect()
    }

    #[test]
    fn accepts_exact_files_and_optional_lost_and_found() {
        let dir = ScratchDir::new("exact");
        fs::write(dir.0.join("manifest.json"), b"{}").unwrap();
        fs::write(dir.0.join("manifest.json.sig"), b"sig").unwrap();
        let names = expected(&["manifest.json", "manifest.json.sig"]);

        verify_exact_directory(&dir.0, &names, false).unwrap();
        verify_exact_directory(&dir.0, &names, true).unwrap();

        fs::create_dir(dir.0.join("lost+found")).unwrap();
        assert!(verify_exact_directory(&dir.0, &names, false).is_err());
        verify_exact_directory(&dir.0, &names, true).unwrap();
    }

    #[test]
    fn rejects_missing_extra_and_symlink_entries() {
        let dir = ScratchDir::new("reject");
        fs::write(dir.0.join("a.bin"), b"a").unwrap();
        let names = expected(&["a.bin", "b.bin"]);
        assert!(verify_exact_directory(&dir.0, &names, false).is_err());

        fs::write(dir.0.join("b.bin"), b"b").unwrap();
        verify_exact_directory(&dir.0, &names, false).unwrap();

        fs::write(dir.0.join("extra.bin"), b"x").unwrap();
        assert!(verify_exact_directory(&dir.0, &names, false).is_err());
        fs::remove_file(dir.0.join("extra.bin")).unwrap();

        symlink(dir.0.join("a.bin"), dir.0.join("link.bin")).unwrap();
        assert!(verify_exact_directory(&dir.0, &names, false).is_err());
    }
}
