//! Secret material wrappers, strict `0600` + `O_NOFOLLOW` file loading, and
//! atomic `0600` secret file writing shared across Terrane daemons and CLI tools.
//!
//! # Guarantees
//!
//! - [`SecretBytes`] and [`SecretSeed`] print `"[REDACTED]"` from
//!   [`std::fmt::Debug`] so secret material never leaks into logs or panic
//!   diagnostics, and zeroize their backing buffers on drop.
//! - [`load_secret_file`] opens the target with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`,
//!   verifies via `fstat` that it is a regular file with `(mode & 0o077) == 0`,
//!   and returns [`SecretBytes`].
//! - [`write_secret_file_atomic`] writes into a sibling `0600` staging file
//!   created with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, `fchmod(0600)`,
//!   `fsync(file)`, `renameat`, and `fsync(parent_dir)`.

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, fchmod, fstat, fsync, openat, renameat, unlinkat,
};
use terrane_core::ident::hex_decode;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Exact byte length of an Ed25519 signing seed (`32` bytes).
pub const SECRET_SEED_LEN: usize = 32;

/// Strict POSIX file mode enforced on secret files (`0600`, owner read/write only).
pub const SECRET_FILE_MODE: u32 = 0o600;

/// Maximum byte size accepted by [`load_secret_file`] (1 MiB) to bound memory
/// allocation against accidental or adversarial large files.
pub const MAX_SECRET_FILE_BYTES: u64 = 1024 * 1024;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Error returned when loading, parsing, or atomically writing a secret file.
#[derive(Debug, Error)]
pub enum SecretError {
    /// Target path did not refer to a regular file (e.g., FIFO, directory, socket).
    #[error("refusing non-regular secret file")]
    NotRegularFile,

    /// File had group or other permission bits set (`(mode & 0o077) != 0`).
    #[error("refusing secret file with insecure permissions {mode:04o} (expected 0600)")]
    InsecurePermissions {
        /// Observed POSIX permission bits (`mode & 0o777`).
        mode: u32,
    },

    /// Secret file exceeded [`MAX_SECRET_FILE_BYTES`].
    #[error("secret file exceeds maximum allowed size ({MAX_SECRET_FILE_BYTES} bytes)")]
    FileTooLarge,

    /// Target path had no valid leaf file name for atomic staging.
    #[error("invalid secret file path: missing leaf file name")]
    InvalidPath,

    /// Seed bytes were neither 32 raw bytes nor 64 lowercase hex characters.
    #[error(
        "invalid Ed25519 seed format: expected 32 raw bytes or 64 lowercase hex characters \
         (optionally prefixed with `ed25519-seed:`, `seed:`, or `priv:`)"
    )]
    InvalidSeedFormat,

    /// Filesystem or OS syscall I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Variable-length secret byte buffer with redacted [`fmt::Debug`] and
/// automatic [`Zeroize`] on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Wraps `bytes` as secret material that will be zeroized on drop.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Returns the raw secret byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the byte length of the secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns whether the secret byte buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

/// Fixed 32-byte cryptographic seed (e.g., Ed25519 private signing seed) with
/// redacted [`fmt::Debug`] and automatic [`Zeroize`] on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretSeed {
    inner: [u8; SECRET_SEED_LEN],
}

impl SecretSeed {
    /// Wraps a 32-byte secret seed that will be zeroized on drop.
    #[must_use]
    pub const fn new(bytes: [u8; SECRET_SEED_LEN]) -> Self {
        Self { inner: bytes }
    }

    /// Returns a reference to the underlying 32-byte seed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SECRET_SEED_LEN] {
        &self.inner
    }

    /// Parses a 32-byte Ed25519 seed from raw bytes or trimmed lowercase hex
    /// text (optionally prefixed with `ed25519-seed:`, `seed:`, or `priv:`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretError::InvalidSeedFormat`] if `raw` does not decode to
    /// exactly 32 bytes.
    pub fn parse_ed25519_seed(raw: &[u8]) -> Result<Self, SecretError> {
        if raw.len() == SECRET_SEED_LEN {
            let mut seed = [0u8; SECRET_SEED_LEN];
            seed.copy_from_slice(raw);
            return Ok(Self::new(seed));
        }

        if let Ok(text) = std::str::from_utf8(raw) {
            let trimmed = text.trim();
            let hex_part = trimmed
                .strip_prefix("ed25519-seed:")
                .or_else(|| trimmed.strip_prefix("seed:"))
                .or_else(|| trimmed.strip_prefix("priv:"))
                .unwrap_or(trimmed);
            if hex_part.len() == SECRET_SEED_LEN * 2
                && let Ok(mut decoded) = hex_decode(hex_part)
            {
                if decoded.len() == SECRET_SEED_LEN {
                    let mut seed = [0u8; SECRET_SEED_LEN];
                    seed.copy_from_slice(&decoded);
                    decoded.zeroize();
                    return Ok(Self::new(seed));
                }
                decoded.zeroize();
            }
        }

        Err(SecretError::InvalidSeedFormat)
    }

    /// Loads an Ed25519 signing seed from `path`, enforcing `O_NOFOLLOW | O_CLOEXEC`,
    /// regular file type, and `(mode & 0o077) == 0`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError`] if opening, permission verification, reading,
    /// or seed parsing fails.
    pub fn load_ed25519_file(path: &Path) -> Result<Self, SecretError> {
        let secret = load_secret_file(path)?;
        Self::parse_ed25519_seed(secret.as_slice())
    }
}

impl AsRef<[u8; SECRET_SEED_LEN]> for SecretSeed {
    fn as_ref(&self) -> &[u8; SECRET_SEED_LEN] {
        &self.inner
    }
}

impl AsRef<[u8]> for SecretSeed {
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

impl From<[u8; SECRET_SEED_LEN]> for SecretSeed {
    fn from(value: [u8; SECRET_SEED_LEN]) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for SecretSeed {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretSeed {}

/// Loads a secret file from `path` with strict POSIX hardening:
///
/// 1. Opens with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` (refusing symlinks).
/// 2. Checks `fstat` on the opened descriptor: rejects non-regular files,
///    rejects any group/other permission bits `(mode & 0o077) != 0`, and
///    enforces [`MAX_SECRET_FILE_BYTES`].
/// 3. Reads the contents into a zeroize-on-drop [`SecretBytes`] buffer.
///
/// # Errors
///
/// Returns [`SecretError`] on symlink/I/O error, non-regular file, insecure
/// permissions, or oversized file.
pub fn load_secret_file(path: &Path) -> Result<SecretBytes, SecretError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;

    let stat = fstat(&fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(SecretError::NotRegularFile);
    }

    let mode = stat.st_mode & 0o777;
    if (mode & 0o077) != 0 {
        return Err(SecretError::InsecurePermissions { mode });
    }

    let declared_size = u64::try_from(stat.st_size).unwrap_or(0);
    if declared_size > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::FileTooLarge);
    }

    let mut raw = Vec::new();
    let mut limited = File::from(fd).take(MAX_SECRET_FILE_BYTES.saturating_add(1));
    limited.read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_SECRET_FILE_BYTES {
        raw.zeroize();
        return Err(SecretError::FileTooLarge);
    }

    Ok(SecretBytes::new(raw))
}

/// Atomically writes `bytes` to `path` with mode `0600` (owner read/write only):
///
/// 1. Opens the parent directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// 2. Creates a unique sibling temp file with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`
///    and mode `0600`, then explicitly `fchmod(0600)` so process `umask` cannot widen permissions.
/// 3. Writes `bytes` and calls `fsync` on the temp file descriptor.
/// 4. Atomically renames the temp file over the target leaf name via `renameat`.
/// 5. Calls `fsync` on the parent directory descriptor so the directory entry is durable.
///
/// # Errors
///
/// Returns [`SecretError`] if the path has no leaf name, the parent directory
/// cannot be opened without following symlinks, or any write/sync/rename fails.
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), SecretError> {
    let leaf = path.file_name().ok_or(SecretError::InvalidPath)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let parent_fd = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;

    let pid = std::process::id();
    let leaf_str = leaf.to_string_lossy();
    let (tmp_name, tmp_fd) = loop {
        let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = format!(".{leaf_str}.{pid}.{seq}.tmp");
        match openat(
            parent_fd.as_fd(),
            candidate.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(SECRET_FILE_MODE),
        ) {
            Ok(fd) => break (candidate, fd),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(err) => {
                return Err(SecretError::Io(std::io::Error::from_raw_os_error(
                    err.raw_os_error(),
                )));
            }
        }
    };

    let write_res = (|| -> Result<(), SecretError> {
        fchmod(&tmp_fd, Mode::from_raw_mode(SECRET_FILE_MODE))
            .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        let mut file = File::from(tmp_fd);
        file.write_all(bytes)?;
        fsync(&file).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        drop(file);
        renameat(
            parent_fd.as_fd(),
            tmp_name.as_str(),
            parent_fd.as_fd(),
            leaf,
        )
        .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        fsync(&parent_fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = unlinkat(parent_fd.as_fd(), tmp_name.as_str(), AtFlags::empty());
    }

    write_res
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn secret_types_redact_debug_and_zeroize_cleanly() {
        let secret = SecretBytes::new(b"super-secret-token-material".to_vec());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains("super-secret"));

        let seed = SecretSeed::new([0x42u8; 32]);
        assert_eq!(format!("{seed:?}"), "[REDACTED]");
        assert!(!format!("{seed:?}").contains("42"));

        let mut mutable_seed = SecretSeed::new([0x7Au8; 32]);
        mutable_seed.zeroize();
        assert_eq!(mutable_seed.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn atomic_write_and_load_secret_file_enforce_0600_and_nofollow() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let path = tmp.path().join("signing.key");
        let payload = [0xABu8; 32];

        assert!(write_secret_file_atomic(&path, &payload).is_ok());

        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            panic!("metadata");
        };
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let Ok(loaded) = load_secret_file(&path) else {
            panic!("load_secret_file");
        };
        assert_eq!(loaded.as_slice(), &payload);

        let Ok(seed) = SecretSeed::load_ed25519_file(&path) else {
            panic!("load_ed25519_file");
        };
        assert_eq!(seed.as_bytes(), &payload);

        // Overwriting atomically replaces contents and preserves 0600.
        let hex_payload = format!("ed25519-seed:{}\n", "cd".repeat(32));
        assert!(write_secret_file_atomic(&path, hex_payload.as_bytes()).is_ok());
        let Ok(seed2) = SecretSeed::load_ed25519_file(&path) else {
            panic!("load hex seed");
        };
        assert_eq!(seed2.as_bytes(), &[0xCDu8; 32]);

        // Group-readable file must be refused.
        assert!(std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).is_ok());
        assert!(matches!(
            load_secret_file(&path),
            Err(SecretError::InsecurePermissions { mode: 0o640 })
        ));
        assert!(std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).is_ok());

        // Symlink to a valid 0600 file must be refused (`O_NOFOLLOW`).
        let link = tmp.path().join("link.key");
        assert!(symlink(&path, &link).is_ok());
        assert!(load_secret_file(&link).is_err());
    }
}
