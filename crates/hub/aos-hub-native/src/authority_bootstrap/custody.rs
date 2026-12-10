//! Bounded private canonical documents, published without following or replacing links.

use std::os::fd::OwnedFd;
use std::path::Path;

use anyhow::{ensure, Context, Result};

use super::MAX_DOCUMENT_BYTES;

fn parent(path: &Path) -> Result<(OwnedFd, &std::ffi::OsStr)> {
    aos_fs::open_private_parent(path, aos_fs::CustodyPolicy::system_or_user_private())
        .context("validating operator private parent directory")
}

pub(super) fn publish_directory(path: &Path, documents: &[(&str, Vec<u8>)]) -> Result<()> {
    ensure!(
        !documents.is_empty() && documents.len() <= 2,
        "operator document set invalid"
    );
    let mut files = Vec::with_capacity(documents.len());
    for (name, bytes) in documents {
        ensure!(
            !name.contains('/') && bytes.len() <= MAX_DOCUMENT_BYTES,
            "operator document exceeds bound"
        );
        files.push((*name, bytes.as_slice()));
    }
    let (parent, name) = parent(path)?;
    aos_fs::tree::persist_tree_at(
        &parent,
        name,
        &files,
        0o700,
        0o600,
        aos_fs::Durability::Full,
    )
    .with_context(|| format!("publishing private operator directory {}", path.display()))?;
    Ok(())
}

pub(super) fn read_file(path: &Path) -> Result<Vec<u8>> {
    let (parent, name) = parent(path)?;
    aos_fs::read_regular_at(
        &parent,
        name,
        aos_fs::RegularReadOptions::nofollow(MAX_DOCUMENT_BYTES)
            .require_private()
            .require_single_link()
            .require_unchanged(),
    )
    .map_err(|error| match error {
        aos_fs::FsError::ChangedDuringRead { .. } => {
            anyhow::anyhow!("operator input changed during bounded read")
        }
        aos_fs::FsError::NotRegularFile
        | aos_fs::FsError::MultipleHardLinks { .. }
        | aos_fs::FsError::UnsafeCustody { .. }
        | aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("operator input custody or size is invalid")
        }
        other => anyhow::Error::new(other),
    })
}
