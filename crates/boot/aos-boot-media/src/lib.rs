//! Dependency-free primitives shared by AOS boot-time media handlers.
//!
//! Recovery, inactive-slot staging, and the USB installer all resolve block
//! devices from labels, authenticate artifacts against the immutable Secure
//! Boot db snapshot, and copy verified bytes onto raw block devices. This crate
//! owns those operations once so every consumer applies the same fail-closed
//! rules.
//!
//! The crate deliberately depends only on `std`. The recovery application is
//! compiled with plain `rustc` and carries no third-party code, so digests and
//! signature checks run through fixed, caller-supplied helper executables
//! ([`Tools`]) instead of linked libraries.
//!
//! # Modules
//!
//! - [`device`] resolves labels to unique block devices and validates the
//!   installed-disk partition set.
//! - [`digest`] computes and compares SHA-256 identities of files and devices.
//! - [`directory`] verifies exact flat regular-file membership of signed media
//!   directories.
//! - [`block`] writes a byte stream to a block device and verifies it by
//!   reading it back.
//! - [`mountinfo`] parses `/proc/self/mountinfo` entries with octal unescaping.
//! - [`process`] runs fixed helper executables with bounded stdout/stderr
//!   capture, concurrent stdin streaming, and timeout enforcement.
//! - [`trust`] verifies UKIs and detached signatures against a PEM db snapshot.
//!
//! All fallible operations return [`MediaError`].

#![forbid(unsafe_code)]

pub mod block;
pub mod device;
pub mod digest;
pub mod directory;
pub mod mountinfo;
pub mod process;
pub mod trust;

use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::Output;

/// Names the fixed helper executables used by media operations.
///
/// Every path is chosen by the caller, normally a fixed `/bin/<name>` symlink
/// inside a purpose-built initrd. Nothing is resolved through `PATH`.
#[derive(Clone, Debug)]
pub struct Tools {
    /// `blkid` from util-linux.
    pub blkid: PathBuf,
    /// `openssl` command-line tool, used for SHA-256 and signature checks.
    pub openssl: PathBuf,
    /// `sbverify` from sbsigntools, used for UKI Authenticode checks.
    pub sbverify: PathBuf,
}

impl Tools {
    /// Returns the conventional `/bin/<name>` helper set used inside AOS initrds.
    #[must_use]
    pub fn initrd() -> Self {
        Self {
            blkid: PathBuf::from("/bin/blkid"),
            openssl: PathBuf::from("/bin/openssl"),
            sbverify: PathBuf::from("/bin/sbverify"),
        }
    }
}

/// Reports a failed device, digest, trust, or write operation.
#[derive(Debug)]
pub enum MediaError {
    /// A filesystem or process operation failed.
    Io(io::Error),
    /// A fixed helper executable rejected its input or failed.
    Helper(String),
    /// Device discovery did not produce one safe, unambiguous result.
    Topology(String),
    /// An artifact differed in type, size, digest, or authorization.
    Rejected(String),
}

impl fmt::Display for MediaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "media I/O failure: {error}"),
            Self::Helper(reason) => write!(formatter, "media helper failed: {reason}"),
            Self::Topology(reason) => write!(formatter, "unsafe device topology: {reason}"),
            Self::Rejected(reason) => write!(formatter, "artifact rejected: {reason}"),
        }
    }
}

impl Error for MediaError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for MediaError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Summarizes a failed helper's stderr, falling back to its exit status.
#[must_use]
pub fn stderr_reason(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        format!("exit status {}", output.status)
    } else {
        stderr
    }
}

/// Reads at most `max_bytes` from a regular file at `path`.
///
/// Opens `path` once, verifies `file.metadata()?.is_file()` on the open
/// descriptor, and reads through `take(max_bytes + 1)` so concurrent size
/// changes cannot bypass the byte cap or trigger unbounded allocation.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` cannot be opened or read, if the opened
/// descriptor is not a regular file ([`io::ErrorKind::InvalidInput`]), or if
/// the file contains more than `max_bytes` bytes
/// ([`io::ErrorKind::FileTooLarge`]).
pub fn read_bounded_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("{} exceeds the {max_bytes}-byte limit", path.display()),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::read_bounded_file;

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> io::Result<Self> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "aos-boot-media-lib-{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_bounded_file_enforces_exact_cap_and_regular_type() -> io::Result<()> {
        let dir = ScratchDir::new("bounded")?;
        let file = dir.0.join("sample.txt");
        fs::write(&file, b"abcd")?;

        assert_eq!(read_bounded_file(&file, 4)?, b"abcd");

        let too_large = read_bounded_file(&file, 3).unwrap_err();
        assert_eq!(too_large.kind(), io::ErrorKind::FileTooLarge);

        let not_regular = read_bounded_file(&dir.0, 16).unwrap_err();
        assert_eq!(not_regular.kind(), io::ErrorKind::InvalidInput);

        let missing = read_bounded_file(&dir.0.join("absent"), 16).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        Ok(())
    }

    #[test]
    fn read_bounded_file_streams_procfs_pseudofile_with_zero_stat_len() -> io::Result<()> {
        let cmdline = std::path::Path::new("/proc/cmdline");
        if cmdline.exists() {
            let bytes = read_bounded_file(cmdline, 64 * 1024)?;
            assert!(!bytes.is_empty());
        }
        Ok(())
    }
}
