//! Resumable Hub multipart upload adapter and orchestration.
//!
//! Bridges [`HubUploadCache`] to `aos_transfer`'s generic multipart engine,
//! persisting contiguous part receipts when the backend supplies a durable
//! resume namespace and recovering from provider-confirmed session expiry.

use anyhow::{Context, Result};
use aos_transfer::{
    MultipartAdmission, MultipartBackend, MultipartFailurePolicy, MultipartSessionState,
    MultipartSource, MultipartUploadRequest, TransferEngine, TransferEngineConfig,
};

use crate::backend::{CacheBackend, HubUploadCache};

const PART_CONCURRENCY: usize = 8;
pub(super) const MIN_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024;
pub(super) const MAX_MULTIPART_PART_SIZE: usize = 16 * 1024 * 1024;
const MAX_MULTIPART_WINDOW_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_MULTIPART_PARTS: usize = 10_000;

struct CacheMultipartAdapter<'a> {
    hub: &'a dyn HubUploadCache,
    path: &'a str,
    sha256: Option<&'a str>,
    preferred_chunk_size: Option<u64>,
    journal: Option<crate::upload_resume::ResumeJournal>,
    checkpoint: std::sync::Mutex<Option<crate::upload_resume::Checkpoint>>,
}

#[async_trait::async_trait]
impl MultipartBackend for CacheMultipartAdapter<'_> {
    type Session = String;
    type Part = (u32, String);

    async fn begin(&self, size: u64) -> Result<MultipartAdmission<Self::Session>> {
        if let Some(journal) = &self.journal
            && let Some(checkpoint) = journal.read()?
        {
            anyhow::ensure!(
                !checkpoint.upload_id.is_empty() && checkpoint.part_size > 0,
                "invalid durable multipart checkpoint"
            );
            let mut next_part_number = 1_u32;
            for (part, etag) in &checkpoint.parts {
                anyhow::ensure!(
                    *part == next_part_number && !etag.is_empty(),
                    "invalid durable multipart part receipt"
                );
                next_part_number = next_part_number
                    .checked_add(1)
                    .context("multipart progress overflow")?;
            }
            let session = checkpoint.upload_id.clone();
            let part_size = checkpoint.part_size;
            *self
                .checkpoint
                .lock()
                .map_err(|_| anyhow::anyhow!("upload checkpoint lock poisoned"))? =
                Some(checkpoint);
            return Ok(MultipartAdmission {
                session,
                part_size,
                next_part_number,
                state: MultipartSessionState::Active,
            });
        }
        let (session, backend_part_size) = self
            .hub
            .initiate_multipart(self.path, size, self.sha256)
            .await?;
        let part_size = self
            .preferred_chunk_size
            .filter(|preferred| *preferred > 0)
            .map_or(backend_part_size, |preferred| {
                if backend_part_size == 0 {
                    preferred
                } else {
                    preferred.min(backend_part_size)
                }
            });
        let checkpoint = crate::upload_resume::Checkpoint {
            upload_id: session.clone(),
            part_size,
            parts: Vec::new(),
        };
        if let Some(journal) = &self.journal {
            journal.write(&checkpoint)?;
        }
        *self
            .checkpoint
            .lock()
            .map_err(|_| anyhow::anyhow!("upload checkpoint lock poisoned"))? = Some(checkpoint);
        Ok(MultipartAdmission {
            session,
            part_size,
            next_part_number: 1,
            state: MultipartSessionState::Active,
        })
    }

    async fn upload_part(
        &self,
        session: &Self::Session,
        part_number: u32,
        _offset: u64,
        bytes: aos_transfer::Bytes,
    ) -> Result<Self::Part> {
        let part = self
            .hub
            .upload_part(self.path, session, part_number, &bytes)
            .await?;
        anyhow::ensure!(
            part.0 == part_number,
            "backend returned a mismatched multipart part number"
        );
        if let Some(journal) = &self.journal {
            let mut checkpoint = self
                .checkpoint
                .lock()
                .map_err(|_| anyhow::anyhow!("upload checkpoint lock poisoned"))?;
            let checkpoint = checkpoint
                .as_mut()
                .context("multipart session was not admitted")?;
            anyhow::ensure!(
                part_number == u32::try_from(checkpoint.parts.len())? + 1,
                "durable multipart receipts must be contiguous"
            );
            checkpoint.parts.push(part.clone());
            journal.write(checkpoint)?;
        }
        Ok(part)
    }

    async fn complete(&self, session: &Self::Session, parts: &[Self::Part]) -> Result<()> {
        let accepted = if self.journal.is_some() {
            self.checkpoint
                .lock()
                .map_err(|_| anyhow::anyhow!("upload checkpoint lock poisoned"))?
                .as_ref()
                .context("multipart session was not admitted")?
                .parts
                .clone()
        } else {
            parts.to_vec()
        };
        self.hub
            .complete_multipart(self.path, session, &accepted)
            .await?;
        if let Some(journal) = &self.journal {
            journal.clear()?;
        }
        Ok(())
    }

    async fn abort(&self, session: &Self::Session) -> Result<()> {
        self.hub.abort_multipart(self.path, session).await
    }
}

/// Uploads any rewindable source through the cache backend's typed multipart API.
pub(crate) async fn upload_multipart_source(
    backend: &dyn CacheBackend,
    path: &str,
    source: MultipartSource,
    sha256: Option<&str>,
) -> Result<()> {
    let hub = backend
        .as_hub_upload()
        .context("multipart upload not supported by this backend")?;
    let fallback;
    let manager = match backend.transfer_manager() {
        Some(manager) => manager,
        None => {
            fallback = TransferEngine::new(TransferEngineConfig::default());
            &fallback
        }
    };
    let namespace = hub.multipart_resume_namespace();
    let identity = if namespace.is_some() {
        Some(crate::upload_resume::source_identity(&source)?)
    } else {
        None
    };
    if let (Some(expected), Some((_, actual))) = (sha256, &identity) {
        anyhow::ensure!(
            expected == actual,
            "multipart source differs from its admitted SHA-256"
        );
    }
    let journal = match (&namespace, &identity) {
        (Some(namespace), Some((size, digest))) => Some(match hub.multipart_resume_directory() {
            Some(root) => {
                crate::upload_resume::ResumeJournal::open_at(root, namespace, path, *size, digest)?
            }
            None => crate::upload_resume::ResumeJournal::open(namespace, path, *size, digest)?,
        }),
        _ => None,
    };
    if let (Some(journal), Some((size, digest))) = (&journal, &identity)
        && let Some(current) = backend.static_file_identity(path).await?
    {
        anyhow::ensure!(
            current.byte_size == *size && current.sha256 == *digest,
            "multipart destination already contains conflicting bytes"
        );
        journal.clear()?;
        return Ok(());
    }
    let transfer_opts = backend.transfer_options();
    let preferred_chunk_size = transfer_opts.chunk_size.filter(|value| *value > 0);
    let min_part_size = preferred_chunk_size.map_or(MIN_MULTIPART_PART_SIZE as u64, |chunk| {
        chunk.min(MIN_MULTIPART_PART_SIZE as u64)
    });
    let max_part_size = preferred_chunk_size.map_or(MAX_MULTIPART_PART_SIZE as u64, |chunk| {
        chunk.max(MAX_MULTIPART_PART_SIZE as u64)
    });
    let adapter = CacheMultipartAdapter {
        hub,
        path,
        sha256: identity
            .as_ref()
            .map(|(_, digest)| digest.as_str())
            .or(sha256),
        preferred_chunk_size,
        journal,
        checkpoint: std::sync::Mutex::new(None),
    };
    // Journaling parts sequentially leaves a durable contiguous accepted prefix.
    // Non-resumable backends keep their ordinary concurrent abort semantics.
    let request = MultipartUploadRequest::new(format!("cache:{path}"), source)
        .with_concurrency(if namespace.is_some() {
            1
        } else {
            PART_CONCURRENCY
        })
        .with_maximum_in_flight_bytes(MAX_MULTIPART_WINDOW_BYTES as u64)
        .with_part_limits(min_part_size, max_part_size, MAX_MULTIPART_PARTS as u32)
        .with_failure_policy(if namespace.is_some() {
            MultipartFailurePolicy::Preserve
        } else {
            MultipartFailurePolicy::Abort
        });
    if let Err(error) = manager.upload_multipart(request.clone(), &adapter).await {
        if error
            .downcast_ref::<crate::backend::MultipartSessionExpired>()
            .is_none()
        {
            return Err(error);
        }
        let journal = adapter
            .journal
            .as_ref()
            .context("expired multipart session was not journaled")?;
        if let Some(current) = backend.static_file_identity(path).await? {
            let (size, digest) = identity
                .as_ref()
                .context("resumable transfer has no source identity")?;
            anyhow::ensure!(
                current.byte_size == *size && current.sha256 == *digest,
                "completed multipart destination contains conflicting bytes"
            );
            journal.clear()?;
            return Ok(());
        }
        // The provider explicitly confirmed absence; discard only this stale
        // session, then admit once more with the same exact source identity.
        journal.clear()?;
        manager.upload_multipart(request, &adapter).await?;
    }
    Ok(())
}

/// Uploads a compressed NAR buffer under `nar/<nar_filename>` via multipart.
pub(crate) async fn upload_nar_multipart(
    backend: &dyn CacheBackend,
    nar_filename: &str,
    compressed: Vec<u8>,
) -> Result<()> {
    let nar_path = format!("nar/{nar_filename}");
    upload_multipart_source(backend, &nar_path, MultipartSource::bytes(compressed), None).await
}
