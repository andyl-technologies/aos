//! Pure-Rust streaming canonical `nix-archive-1` (NAR) hashing for local store objects.
//!
//! Serializes a realized store root directly from the filesystem into a
//! streaming SHA-256 digest and byte count matching `nix store dump-path` and
//! `nix-store --dump` without spawning subprocesses. Symbolic links are hashed
//! verbatim without being followed, regular files are opened with `O_NOFOLLOW`
//! and checked against their `fstat` byte length, and directory entries are
//! ordered lexicographically by raw filename bytes.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use aos_core::Sha256Digest;
use rustix::fs::{Mode, OFlags};
use sha2::{Digest as _, Sha256};

const NAR_MAGIC: &[u8] = b"nix-archive-1";
const ZERO_PADDING: [u8; 8] = [0; 8];
const COPY_BUFFER_BYTES: usize = 64 * 1024;
const MAX_DIRECTORY_DEPTH: usize = 1024;

/// Streaming SHA-256 and byte-length accumulator for canonical `nix-archive-1` streams.
struct NarHasher {
    hasher: Sha256,
    bytes: u64,
    buffer: Vec<u8>,
}

impl NarHasher {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            bytes: 0,
            buffer: vec![0_u8; COPY_BUFFER_BYTES],
        }
    }

    fn update(&mut self, data: &[u8]) -> Result<()> {
        self.hasher.update(data);
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(data.len()).context("NAR chunk length overflow")?)
            .context("NAR byte length overflow")?;
        Ok(())
    }

    fn write_u64(&mut self, value: u64) -> Result<()> {
        self.update(&value.to_le_bytes())
    }

    fn write_padding(&mut self, length: u64) -> Result<()> {
        let remainder = usize::try_from(length % 8).context("NAR padding length overflow")?;
        if remainder != 0 {
            self.update(&ZERO_PADDING[..8 - remainder])?;
        }
        Ok(())
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        let length = u64::try_from(data.len()).context("NAR token length overflow")?;
        self.write_u64(length)?;
        self.update(data)?;
        self.write_padding(length)
    }

    fn write_regular_file(&mut self, path: &Path, expected_len: u64) -> Result<()> {
        // Open with O_NOFOLLOW so a concurrent symlink swap cannot redirect
        // verification to an attacker-chosen target outside the store root.
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening store file {}", path.display()))?;
        let mut file = File::from(fd);

        let opened_meta = file
            .metadata()
            .with_context(|| format!("inspecting opened store file {}", path.display()))?;
        ensure!(
            opened_meta.file_type().is_file(),
            "store entry ceased to be a regular file during NAR hashing: {}",
            path.display()
        );
        ensure!(
            opened_meta.len() == expected_len,
            "store file size changed while opening for NAR hashing: {}",
            path.display()
        );

        self.write_u64(expected_len)?;

        let mut remaining = expected_len;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(COPY_BUFFER_BYTES as u64))
                .context("NAR file chunk overflow")?;
            let read = file
                .read(&mut self.buffer[..chunk])
                .with_context(|| format!("reading store file {}", path.display()))?;
            ensure!(
                read > 0,
                "store file truncated while hashing NAR: {}",
                path.display()
            );
            self.hasher.update(&self.buffer[..read]);
            self.bytes = self
                .bytes
                .checked_add(u64::try_from(read).context("NAR read length overflow")?)
                .context("NAR byte length overflow")?;
            remaining -= u64::try_from(read).context("NAR remaining length overflow")?;
        }

        // Fail closed if the file grew past its recorded length during streaming.
        let mut extra = [0_u8; 1];
        ensure!(
            file.read(&mut extra)
                .with_context(|| format!("checking EOF on store file {}", path.display()))?
                == 0,
            "store file grew while hashing NAR: {}",
            path.display()
        );

        self.write_padding(expected_len)
    }

    fn finish(self) -> (Sha256Digest, u64) {
        let digest: [u8; 32] = self.hasher.finalize().into();
        (Sha256Digest::from_bytes(digest), self.bytes)
    }
}

/// Computes the canonical `nix-archive-1` SHA-256 digest and byte size of `path`.
///
/// Symbolic links are serialized verbatim without being followed, and directory
/// entries are visited in raw byte lexicographic order to match `nix-store --dump`
/// and `nix store dump-path`.
///
/// # Errors
/// Returns an error if any filesystem metadata or read operation fails, if a
/// regular file changes type or size during streaming, if directory nesting
/// exceeds the depth bound, or if a special file is encountered.
pub fn nar_identity_of_path(path: &Path) -> Result<(Sha256Digest, u64)> {
    let mut hasher = NarHasher::new();
    hasher.write_bytes(NAR_MAGIC)?;
    hash_node(&mut hasher, path, 0)?;
    Ok(hasher.finish())
}

fn hash_node(hasher: &mut NarHasher, path: &Path, depth: usize) -> Result<()> {
    ensure!(
        depth <= MAX_DIRECTORY_DEPTH,
        "store directory nesting exceeds {} levels at {}",
        MAX_DIRECTORY_DEPTH,
        path.display()
    );

    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting store entry {}", path.display()))?;
    let file_type = metadata.file_type();

    hasher.write_bytes(b"(")?;
    hasher.write_bytes(b"type")?;

    if file_type.is_file() {
        hasher.write_bytes(b"regular")?;
        // Match Nix's `src/libutil/archive.cc` (`st.st_mode & S_IXUSR`).
        if (metadata.permissions().mode() & 0o100) != 0 {
            hasher.write_bytes(b"executable")?;
            hasher.write_bytes(b"")?;
        }
        hasher.write_bytes(b"contents")?;
        hasher.write_regular_file(path, metadata.len())?;
    } else if file_type.is_symlink() {
        hasher.write_bytes(b"symlink")?;
        hasher.write_bytes(b"target")?;
        let target = fs::read_link(path)
            .with_context(|| format!("reading store symlink {}", path.display()))?;
        hasher.write_bytes(target.as_os_str().as_bytes())?;
    } else if file_type.is_dir() {
        hasher.write_bytes(b"directory")?;
        let mut children = fs::read_dir(path)
            .with_context(|| format!("reading store directory {}", path.display()))?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<OsString>>>()?;
        children.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        for name in children {
            hasher.write_bytes(b"entry")?;
            hasher.write_bytes(b"(")?;
            hasher.write_bytes(b"name")?;
            hasher.write_bytes(name.as_bytes())?;
            hasher.write_bytes(b"node")?;
            hash_node(hasher, &path.join(&name), depth + 1)?;
            hasher.write_bytes(b")")?;
        }
    } else {
        bail!(
            "unsupported special file inside store object: {}",
            path.display()
        );
    }

    hasher.write_bytes(b")")
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test failures are intentional panic signals"
)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn encode_nar_str(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
        let rem = bytes.len() % 8;
        if rem != 0 {
            out.extend_from_slice(&ZERO_PADDING[..8 - rem]);
        }
    }

    #[test]
    fn hashes_regular_executable_symlink_and_directory_in_canonical_nar_order() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("object");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("b.txt"), b"hello").unwrap();
        fs::set_permissions(root.join("b.txt"), fs::Permissions::from_mode(0o444)).unwrap();
        fs::write(root.join("a.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(root.join("a.sh"), fs::Permissions::from_mode(0o555)).unwrap();
        symlink("b.txt", root.join("c.link")).unwrap();

        let (observed_hash, observed_size) = nar_identity_of_path(&root).unwrap();

        let mut expected = Vec::new();
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"a.sh",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"executable",
            b"",
            b"contents",
            b"#!/bin/sh\n",
            b")",
            b")",
            b"entry",
            b"(",
            b"name",
            b"b.txt",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"contents",
            b"hello",
            b")",
            b")",
            b"entry",
            b"(",
            b"name",
            b"c.link",
            b"node",
            b"(",
            b"type",
            b"symlink",
            b"target",
            b"b.txt",
            b")",
            b")",
            b")",
        ] {
            encode_nar_str(&mut expected, token);
        }

        assert_eq!(observed_size, expected.len() as u64);
        assert_eq!(observed_hash, Sha256Digest::of_bytes(&expected));
    }

    #[test]
    fn hashes_single_regular_file_and_empty_directory() {
        let temporary = tempfile::tempdir().unwrap();
        let file = temporary.path().join("single");
        fs::write(&file, b"exact bytes").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();

        let (hash, size) = nar_identity_of_path(&file).unwrap();
        let mut expected = Vec::new();
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"regular",
            b"contents",
            b"exact bytes",
            b")",
        ] {
            encode_nar_str(&mut expected, token);
        }
        assert_eq!(size, expected.len() as u64);
        assert_eq!(hash, Sha256Digest::of_bytes(&expected));

        let empty = temporary.path().join("empty");
        fs::create_dir(&empty).unwrap();
        let (dir_hash, dir_size) = nar_identity_of_path(&empty).unwrap();
        let mut expected_dir = Vec::new();
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b")",
        ] {
            encode_nar_str(&mut expected_dir, token);
        }
        assert_eq!(dir_size, expected_dir.len() as u64);
        assert_eq!(dir_hash, Sha256Digest::of_bytes(&expected_dir));
    }

    #[test]
    fn rejects_missing_path_and_special_files() {
        let temporary = tempfile::tempdir().unwrap();
        assert!(nar_identity_of_path(&temporary.path().join("absent")).is_err());

        let fifo = temporary.path().join("pipe");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let error = nar_identity_of_path(&fifo).unwrap_err();
        assert!(error.to_string().contains("special file"));
    }
}
