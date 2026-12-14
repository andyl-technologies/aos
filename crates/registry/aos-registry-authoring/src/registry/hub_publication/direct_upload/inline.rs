//! Publishes small mutable pointers inline before staging the remainder.
//!
//! Inline publication applies only to pending pointers whose declared size is
//! within the advertised inline object limit; every pointer is single-part at
//! that size. Their exact bytes are read from the pinned publication root and
//! checked against the declared digest and length before they are sent.
//! Pointers the inline path refuses with `staged_required` return to the
//! caller together with the larger ones, so all of them take the ordinary
//! staged lifecycle under its own operation identity.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_hub_client::{DirectInlineFile, DirectInlineOutcome, DirectUploadCoordinator, hub_types};
use sha2::{Digest as _, Sha256};

use super::{open_publication_object, publication_target};

/// Time one chunk's unresolved inline items may take to settle, matching finish.
const INLINE_TIMEOUT: Duration = Duration::from_secs(3600);

/// Inline batches the coordinator may run at once.
///
/// Reading one chunk of `INLINE_PARALLEL_BATCHES` full batches at a time keeps
/// at most that many pointer bodies in memory.
const INLINE_PARALLEL_BATCHES: usize = 4;

type Declared<'a> = BTreeMap<&'a str, &'a hub_types::RegistryPublicationObjectInput>;

/// Publishes eligible pointers inline and returns the pointers left to stage.
///
/// Without advertised inline limits every pointer is returned unchanged. The
/// returned pointers keep their original relative order.
///
/// # Errors
/// Returns an error for an invalid declared size, a pointer whose bytes differ
/// from its declaration, or any terminal inline publication failure.
pub(super) async fn publish_pointers<'a>(
    coordinator: &DirectUploadCoordinator,
    root: &OwnedFd,
    publication_id: &str,
    declared: &Declared<'_>,
    pointers: Vec<&'a hub_types::RegistryPublicationObject>,
) -> Result<Vec<&'a hub_types::RegistryPublicationObject>> {
    let Some((maximum_items, maximum_bytes)) = coordinator.inline_limits() else {
        return Ok(pointers);
    };

    let mut eligible = Vec::new();
    for pointer in &pointers {
        let byte_size = u64::try_from(pointer.byte_size)
            .context("publication direct object size is invalid")?;
        if byte_size <= maximum_bytes && byte_size <= coordinator.part_size() {
            eligible.push(*pointer);
        }
    }

    let mut committed = BTreeSet::new();
    for chunk in eligible.chunks(maximum_items.saturating_mul(INLINE_PARALLEL_BATCHES).max(1)) {
        let mut files = Vec::with_capacity(chunk.len());
        for pointer in chunk {
            files.push(read_pointer(root, publication_id, declared, pointer).await?);
        }

        let outcomes = coordinator.publish_inline(files, INLINE_TIMEOUT).await?;
        anyhow::ensure!(
            outcomes.len() == chunk.len(),
            "inline publication changed its item count"
        );
        committed.extend(
            chunk
                .iter()
                .zip(outcomes)
                .filter(|(_, outcome)| *outcome == DirectInlineOutcome::Committed)
                .map(|(pointer, _)| pointer.object_id),
        );
    }

    // Every pointer not committed inline stages, in the caller's order.
    Ok(pointers
        .into_iter()
        .filter(|pointer| !committed.contains(&pointer.object_id))
        .collect())
}

/// Reads one declared pointer's exact bytes from the publication root.
async fn read_pointer(
    root: &OwnedFd,
    publication_id: &str,
    declared: &Declared<'_>,
    pointer: &hub_types::RegistryPublicationObject,
) -> Result<DirectInlineFile> {
    let input = declared
        .get(pointer.path.as_str())
        .copied()
        .context("publication response introduced an undeclared direct object")?;
    anyhow::ensure!(
        input.sha256 == pointer.sha256
            && input.byte_size == pointer.byte_size
            && input.kind == pointer.kind
            && input.media_type == pointer.media_type,
        "publication response changed a declared direct object"
    );
    let byte_size =
        u64::try_from(pointer.byte_size).context("publication direct object size is invalid")?;
    let max_bytes = usize::try_from(byte_size)
        .context("publication direct object size exceeds platform memory limit")?;

    let path = input.path.clone();
    let source_root = root.try_clone()?;
    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let file = open_publication_object(&source_root, &path)?;
        // One byte past the declaration detects a grown file without reading it.
        match aos_core::io::read_bounded(file, max_bytes) {
            Ok(bytes) => Ok(bytes),
            Err(aos_core::io::BoundedReadError::ExceedsLimit { .. }) => {
                anyhow::bail!("publication pointer changed after its declaration")
            }
            Err(aos_core::io::BoundedReadError::Io(err)) => Err(err.into()),
        }
    })
    .await
    .context("publication source worker failed")??;
    anyhow::ensure!(
        bytes.len() as u64 == byte_size && hex::encode(Sha256::digest(&bytes)) == pointer.sha256,
        "publication pointer changed after its declaration"
    );

    Ok(DirectInlineFile {
        target: publication_target(publication_id, pointer)?,
        bytes,
        sha256: pointer.sha256.clone(),
    })
}

#[cfg(test)]
mod tests;
