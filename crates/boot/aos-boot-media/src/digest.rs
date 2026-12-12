//! SHA-256 identities of files, file prefixes, and block devices.
//!
//! Digests are computed by the caller-selected `openssl` executable so the
//! crate stays free of linked cryptography. Every result is normalized to 64
//! lowercase hexadecimal characters, and malformed helper output is an error
//! rather than an empty or partial identity.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::process::{run_bounded_output, run_bounded_with_stdin};
use crate::{MediaError, Tools, stderr_reason};

const DIGEST_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const DIGEST_MAX_STDOUT: usize = 4096;
const DIGEST_MAX_STDERR: usize = 64 * 1024;

/// Returns whether `value` is a canonical lowercase SHA-256 hex digest.
#[must_use]
pub fn is_canonical(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Computes the SHA-256 digest of a whole file.
///
/// # Errors
///
/// Returns [`MediaError`] when `openssl` cannot run, fails, or prints a
/// malformed digest.
pub fn sha256_file(tools: &Tools, path: &Path) -> Result<String, MediaError> {
    let mut command = Command::new(&tools.openssl);
    command.args(["dgst", "-sha256", "-r"]).arg(path);
    let output = run_bounded_output(
        &mut command,
        DIGEST_TIMEOUT,
        DIGEST_MAX_STDOUT,
        DIGEST_MAX_STDERR,
    )?;
    parse_openssl_digest(&output)
}

/// Computes the SHA-256 digest of the first `length` bytes of a file or device.
///
/// # Errors
///
/// Returns [`MediaError::Rejected`] when fewer than `length` bytes can be read,
/// and other [`MediaError`] variants when `openssl` fails.
pub fn sha256_prefix(tools: &Tools, path: &Path, length: u64) -> Result<String, MediaError> {
    let file = File::open(path)?;
    let copied = AtomicU64::new(0);
    let reader = CountingReader {
        inner: file.take(length),
        bytes_read: &copied,
    };
    let mut command = Command::new(&tools.openssl);
    command.args(["dgst", "-sha256", "-r"]);
    let output = run_bounded_with_stdin(
        &mut command,
        reader,
        DIGEST_TIMEOUT,
        DIGEST_MAX_STDOUT,
        DIGEST_MAX_STDERR,
    )?;
    let copied = copied.load(Ordering::Acquire);
    if copied != length {
        return Err(MediaError::Rejected(format!(
            "short read-back of {}: expected {length} bytes, read {copied}",
            path.display()
        )));
    }
    parse_openssl_digest(&output)
}

/// Verifies that a regular file has exactly the expected size and digest.
///
/// Symbolic links are rejected rather than followed, and the size and digest
/// are verified on the same open file descriptor to prevent TOCTOU races.
///
/// # Errors
///
/// Returns [`MediaError::Rejected`] for a non-regular file or a size or digest
/// mismatch.
pub fn verify_file(
    tools: &Tools,
    path: &Path,
    byte_size: u64,
    sha256: &str,
) -> Result<(), MediaError> {
    let link_meta = fs::symlink_metadata(path)?;
    if !link_meta.file_type().is_file() {
        return Err(MediaError::Rejected(format!(
            "{} is not a regular file",
            path.display()
        )));
    }

    let file = File::open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() || (fd_meta.dev(), fd_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
        return Err(MediaError::Rejected(format!(
            "{} is not a regular file or changed while opening",
            path.display()
        )));
    }
    if fd_meta.len() != byte_size {
        return Err(MediaError::Rejected(format!(
            "{} size differs: expected {byte_size} bytes, found {}",
            path.display(),
            fd_meta.len()
        )));
    }

    let copied = AtomicU64::new(0);
    let reader = CountingReader {
        inner: file.take(byte_size.saturating_add(1)),
        bytes_read: &copied,
    };
    let mut command = Command::new(&tools.openssl);
    command.args(["dgst", "-sha256", "-r"]);
    let output = run_bounded_with_stdin(
        &mut command,
        reader,
        DIGEST_TIMEOUT,
        DIGEST_MAX_STDOUT,
        DIGEST_MAX_STDERR,
    )?;

    let actual_size = copied.load(Ordering::Acquire);
    if actual_size != byte_size {
        return Err(MediaError::Rejected(format!(
            "{} size changed while hashing: expected {byte_size} bytes, read {actual_size}",
            path.display()
        )));
    }
    if parse_openssl_digest(&output)? != sha256 {
        return Err(MediaError::Rejected(format!(
            "{} digest differs",
            path.display()
        )));
    }
    Ok(())
}

/// Requires a non-empty regular file no larger than `maximum` bytes.
///
/// # Errors
///
/// Returns [`MediaError::Rejected`] for a symlink, special node, empty file,
/// or oversized file.
pub fn bounded_regular(path: &Path, maximum: u64) -> Result<(), MediaError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > maximum {
        return Err(MediaError::Rejected(format!(
            "{} is not a regular file within its {maximum}-byte bound",
            path.display()
        )));
    }
    Ok(())
}

struct CountingReader<'a, R> {
    inner: R,
    bytes_read: &'a AtomicU64,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        self.bytes_read.fetch_add(count as u64, Ordering::Release);
        Ok(count)
    }
}

fn parse_openssl_digest(output: &Output) -> Result<String, MediaError> {
    if !output.status.success() {
        return Err(MediaError::Helper(stderr_reason(output)));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let digest = text
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if is_canonical(&digest) {
        Ok(digest)
    } else {
        Err(MediaError::Helper(
            "openssl returned a malformed SHA-256 digest".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{is_canonical, verify_file};
    use crate::{MediaError, Tools};

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> io::Result<Self> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "aos-boot-media-digest-{label}-{}-{}",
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
    fn canonical_digests_are_lowercase_hex_of_exact_length() {
        assert!(is_canonical(&"a".repeat(64)));
        assert!(!is_canonical(&"A".repeat(64)));
        assert!(!is_canonical(&"a".repeat(63)));
        assert!(!is_canonical(&format!("sha256:{}", "a".repeat(57))));
    }

    #[test]
    fn verify_file_rejects_symlinks_and_size_mismatch() -> io::Result<()> {
        let dir = ScratchDir::new("verify")?;
        let target = dir.0.join("payload.bin");
        let link = dir.0.join("payload.link");
        fs::write(&target, b"hello")?;
        symlink(&target, &link)?;

        let tools = Tools::initrd();
        let symlink_result = verify_file(&tools, &link, 5, &"0".repeat(64));
        assert!(matches!(symlink_result, Err(MediaError::Rejected(_))));

        let size_result = verify_file(&tools, &target, 4, &"0".repeat(64));
        assert!(matches!(size_result, Err(MediaError::Rejected(_))));
        Ok(())
    }
}
