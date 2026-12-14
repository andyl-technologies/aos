//! Durable identity-bound checkpoints for cache multipart transfers.
//!
//! Delegates to [`aos_transfer::multipart::resume`] using the `"aos/uploads"`
//! cache subdirectory so cache transfers share the hardened locking, private
//! directory creation, and bounded regular-file checkpoint reader.

use std::path::PathBuf;

use anyhow::Result;

pub(crate) use aos_transfer::multipart::resume::{Checkpoint, source_identity};

const CACHE_RESUME_SUBDIR: &str = "aos/uploads";

/// Cache multipart resume journal backed by [`aos_transfer::multipart::resume::ResumeJournal`].
pub(crate) struct ResumeJournal(aos_transfer::multipart::resume::ResumeJournal);

impl ResumeJournal {
    pub(crate) fn open(namespace: &str, path: &str, size: u64, sha256: &str) -> Result<Self> {
        aos_transfer::multipart::resume::ResumeJournal::open_in_cache_subdir(
            CACHE_RESUME_SUBDIR,
            namespace,
            path,
            size,
            sha256,
        )
        .map(Self)
    }

    pub(crate) fn open_at(
        root: PathBuf,
        namespace: &str,
        path: &str,
        size: u64,
        sha256: &str,
    ) -> Result<Self> {
        aos_transfer::multipart::resume::ResumeJournal::open_at(root, namespace, path, size, sha256)
            .map(Self)
    }

    pub(crate) fn read(&self) -> Result<Option<Checkpoint>> {
        self.0.read()
    }

    pub(crate) fn write(&self, checkpoint: &Checkpoint) -> Result<()> {
        self.0.write(checkpoint)
    }

    pub(crate) fn clear(&self) -> Result<()> {
        self.0.clear()
    }
}
