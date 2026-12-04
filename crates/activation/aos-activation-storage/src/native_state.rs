//! Durable native storage claims keyed by logical effect identity.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context as _, Result, bail, ensure};
use aos_core::Sha256Digest;
use serde::{Serialize, de::DeserializeOwned};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Holds an exclusive storage-domain mutation lock.
pub struct Lock {
    _file: File,
}

impl Lock {
    /// Acquires a domain lock without blocking beyond the process deadline.
    ///
    /// # Errors
    /// Returns an error for an unsafe state root or an occupied lock.
    pub fn acquire(root: &Path) -> Result<Self> {
        ensure!(root.is_absolute(), "state root is not absolute");
        let mut current = PathBuf::from("/");
        for component in root.components().skip(1) {
            ensure!(
                matches!(component, std::path::Component::Normal(_)),
                "state path is not normalized"
            );
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(metadata) => ensure!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "state root crosses a non-directory"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&current)?
                }
                Err(error) => return Err(error.into()),
            }
        }
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(root.join("mutation.lock"))?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self { _file: file })
    }
}

fn path(root: &Path, id: &str) -> PathBuf {
    root.join(format!(
        "{}.json",
        Sha256Digest::of_bytes(id.as_bytes()).hex()
    ))
}

/// Reads a bounded claim for a logical effect.
///
/// # Errors
/// Returns an error for malformed records or failed filesystem access.
pub fn read<T: DeserializeOwned>(root: &Path, id: &str) -> Result<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path(root, id))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        file.metadata()?.is_file(),
        "storage claim is not a regular file"
    );
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "storage claim exceeds byte bound");
    Ok(Some(serde_json::from_slice(&bytes)?))
}

/// Atomically persists a claim before or after a native mutation.
///
/// # Errors
/// Returns an error if serialization or durable publication fails.
pub fn write<T: Serialize>(root: &Path, id: &str, value: &T) -> Result<()> {
    let destination = path(root, id);
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= 65536, "storage claim exceeds byte bound");
    let (temporary, mut file) = create_temporary(root, &destination)?;
    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, &destination)?;
        File::open(root)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn create_temporary(root: &Path, destination: &Path) -> Result<(PathBuf, File)> {
    let stem = destination
        .file_name()
        .and_then(|name| name.to_str())
        .context("storage claim destination has no UTF-8 file name")?;
    // A crash may leave an earlier temporary behind; combining PID with a
    // monotonic sequence and O_EXCL prevents collisions even after PID reuse.
    for _ in 0..1024 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(".{stem}.{}.{sequence}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)
        {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).context("creating storage claim temporary file");
            }
        }
    }
    bail!("storage claim temporary names exhausted")
}

/// Durably removes a logical effect's ownership receipt.
///
/// # Errors
/// Returns an error when removal or synchronization fails.
pub fn remove(root: &Path, id: &str) -> Result<()> {
    match fs::remove_file(path(root, id)) {
        Ok(()) => File::open(root)?
            .sync_all()
            .context("synchronizing claim removal"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_skips_stale_pid_sequence_temporaries_without_overwriting() {
        let root = tempdir().unwrap();
        let destination = path(root.path(), "effect-1");
        let stem = destination.file_name().unwrap().to_str().unwrap();
        let start = TEMP_SEQUENCE.load(Ordering::Relaxed);
        let stale: Vec<_> = (start..start + 16)
            .map(|seq| {
                root.path()
                    .join(format!(".{stem}.{}.{seq}.tmp", std::process::id()))
            })
            .collect();
        for file in &stale {
            fs::write(file, b"stale").unwrap();
        }

        write(root.path(), "effect-1", &serde_json::json!({"ok": true})).unwrap();

        let stored: Option<serde_json::Value> = read(root.path(), "effect-1").unwrap();
        assert_eq!(stored, Some(serde_json::json!({"ok": true})));
        for file in &stale {
            assert_eq!(fs::read(file).unwrap(), b"stale");
        }
    }
}
