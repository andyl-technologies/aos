//! Input file capture, TOCTOU verification, and atomic output staging for file-backed signing.

use std::fs::File;
use std::io::{Read as _, Seek as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;

pub(super) struct CapturedInput {
    pub(super) file: File,
    metadata: std::fs::Metadata,
    pub(super) size: u64,
    pub(super) digest: Sha256Digest,
}

impl CapturedInput {
    pub(super) fn open(path: &Path) -> Result<Self> {
        use sha2::{Digest as _, Sha256};

        let mut file =
            File::open(path).with_context(|| format!("opening signer input {}", path.display()))?;
        let metadata = file.metadata()?;
        let path_metadata = path.symlink_metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || path_metadata.dev() != metadata.dev()
            || path_metadata.ino() != metadata.ino()
        {
            bail!("signer input must be a single-link regular file, not a symbolic link");
        }
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut size = 0_u64;
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            size = size
                .checked_add(u64::try_from(count)?)
                .context("signer input size overflow")?;
            hasher.update(&buffer[..count]);
        }
        if size != metadata.len() {
            bail!("signer input changed while it was captured");
        }
        file.rewind()?;
        Ok(Self {
            file,
            metadata,
            size,
            digest: Sha256Digest::from_bytes(hasher.finalize().into()),
        })
    }

    pub(super) fn verify_unchanged(&self, path: &Path) -> Result<()> {
        let current = path.symlink_metadata()?;
        if current.dev() != self.metadata.dev()
            || current.ino() != self.metadata.ino()
            || current.len() != self.metadata.len()
            || current.mtime() != self.metadata.mtime()
            || current.mtime_nsec() != self.metadata.mtime_nsec()
        {
            bail!("signer input changed during the provider operation");
        }
        Ok(())
    }
}

pub(super) fn new_output_temporary(path: &Path) -> Result<aos_fs::StagedFile> {
    if path.symlink_metadata().is_ok() {
        bail!("signer output already exists");
    }
    aos_fs::StagedFile::new(path, aos_fs::AtomicWriteOptions::new().mode(0o644))
        .with_context(|| format!("creating signer output beside {}", path.display()))
}

pub(super) fn persist_output(temporary: aos_fs::StagedFile, path: &Path) -> Result<()> {
    temporary
        .persist(
            aos_fs::OverwritePolicy::FailIfExists,
            aos_fs::Durability::Full,
        )
        .with_context(|| format!("installing signer output {}", path.display()))
}
