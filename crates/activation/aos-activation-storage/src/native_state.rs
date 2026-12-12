//! Durable native storage claims keyed by logical effect identity.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use aos_activation::provider::{LockMode, StateDirLock};
use aos_core::Sha256Digest;
use serde::{Serialize, de::DeserializeOwned};

/// Holds an exclusive storage-domain mutation lock.
pub struct Lock {
    _guard: StateDirLock,
}

impl Lock {
    /// Acquires a domain lock without blocking beyond the process deadline.
    ///
    /// # Errors
    /// Returns an error for an unsafe state root or an occupied lock.
    pub fn acquire(root: &Path) -> Result<Self> {
        let guard = StateDirLock::acquire_with(root, "mutation.lock", LockMode::NonBlocking)?;
        Ok(Self { _guard: guard })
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
    let mut file = match OpenOptions::new()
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
    let bytes =
        aos_fs::read_bounded(&mut file, 65536).context("storage claim exceeds byte bound")?;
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
    aos_fs::write_atomic(
        &destination,
        &bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .context("atomically persisting storage claim")
}

/// Durably removes a logical effect's ownership receipt.
///
/// # Errors
/// Returns an error when removal or synchronization fails.
pub fn remove(root: &Path, id: &str) -> Result<()> {
    match fs::remove_file(path(root, id)) {
        Ok(()) => aos_fs::sync_directory(root).context("synchronizing claim removal"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Runs a native OpenZFS command (`zfs` or `zpool`) and fails unless it exits cleanly.
pub(crate) fn run_zfs_command(
    executable: &Path,
    tool: &str,
    arguments: &[&str],
    remaining_millis: u64,
) -> Result<()> {
    let output = crate::process::run_native(executable, arguments, remaining_millis)?;
    ensure!(
        output.status.success(),
        "{tool} command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_skips_stale_pid_sequence_temporaries_without_overwriting() {
        let root = tempdir().unwrap();
        let stale: Vec<_> = (0..16)
            .map(|seq| {
                root.path()
                    .join(format!(".file.{}.{seq}.tmp", std::process::id()))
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
