//! Physical placement copy support.
//!
//! Topology migrations create a destination placement, copy every object from
//! a selected source placement, verify it, and then promote explicit write
//! authority. This module owns only the backend-agnostic additive copy step;
//! it never mutates resource-global storage pointers because none exist.
//!
//! ```text
//! old reader (current binding/prefix)        new writer (target binding/prefix)
//!        │  list_page() ──> [obj, …]                    │
//!        │  fetch_stream(obj) ──▶ bounded chunk copy ──▶ write / multipart
//!        └──────────────── copy_surface ────────────────┘
//!                    then: verify + reconcile placement/authority
//! ```
//!
//! **Object size:** [`copy_surface`] streams each source object through a
//! bounded chunk buffer. When the destination implements multipart uploads and
//! an object exceeds [`COPY_CHUNK_BYTES`], it transfers one chunk at a time
//! via multipart parts so peak memory stays bounded to a single chunk rather
//! than the full object size. Smaller objects (and destinations without
//! multipart support) use a single bounded buffer capped at
//! [`MAX_SINGLE_BUFFER_COPY_BYTES`]. The copy is **additive** (it writes the
//! new location; it does not delete the old), so a failed or partial migration
//! never destroys the source.

use anyhow::{bail, Context, Result};
use futures_util::TryStreamExt as _;

use crate::fetch::SurfaceFetch;
use crate::fetch::SurfaceListingBudget;
use crate::surface_write::SurfaceWrite;
use aos_hub_model::storage::PartTag;

/// Chunk size used when streaming large objects into a multipart-capable
/// destination (8 MiB natively, 5 MiB on wasm32 — satisfying the S3/R2 5 MiB
/// minimum non-final part size).
pub const COPY_CHUNK_BYTES: usize = if cfg!(target_arch = "wasm32") {
    5 * 1024 * 1024
} else {
    8 * 1024 * 1024
};

/// Maximum single-buffer copy size when the destination does not support
/// multipart uploads.
pub const MAX_SINGLE_BUFFER_COPY_BYTES: u64 = if cfg!(target_arch = "wasm32") {
    16 * 1024 * 1024
} else {
    64 * 1024 * 1024
};

/// What a [`copy_surface`] pass moved.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MigrateStats {
    /// Number of objects copied.
    pub objects: usize,
    /// Total bytes copied.
    pub bytes: u64,
}

/// Copies one object from `from` to `to` using bounded chunked streaming.
///
/// Uses multipart uploads when `to.multipart_protocol_version().is_some()` and
/// the object size exceeds `chunk_size`, keeping peak RAM bounded to one chunk.
/// Falls back to a single bounded buffer (capped at
/// [`MAX_SINGLE_BUFFER_COPY_BYTES`]) for small objects or non-multipart
/// destinations. Returns `Ok(None)` if the object no longer exists on `from`.
///
/// # Errors
///
/// Returns an error on source read failure, size-limit violations, multipart
/// protocol failures, or destination write failure.
pub async fn copy_object_chunked(
    from: &dyn SurfaceFetch,
    to: &dyn SurfaceWrite,
    path: &str,
    chunk_size: usize,
) -> Result<Option<u64>> {
    anyhow::ensure!(chunk_size > 0, "copy chunk size must be positive");
    let Some(read) = from
        .fetch_stream(path, None)
        .await
        .with_context(|| format!("streaming {path} from source"))?
    else {
        return Ok(None);
    };

    let use_multipart = to.multipart_protocol_version().is_some() && read.total > chunk_size as u64;
    if !use_multipart {
        if read.total > MAX_SINGLE_BUFFER_COPY_BYTES {
            bail!(
                "object '{path}' ({} bytes) exceeds the single-buffer copy limit of {} bytes and destination does not support multipart uploads",
                read.total,
                MAX_SINGLE_BUFFER_COPY_BYTES
            );
        }
        let capacity = usize::try_from(read.total).context("copy object size overflowed")?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .with_context(|| format!("allocating bounded buffer for {path}"))?;
        let mut stream = read.body.into_data_stream();
        while let Some(chunk) = stream
            .try_next()
            .await
            .with_context(|| format!("reading {path} from source stream"))?
        {
            let next = bytes
                .len()
                .checked_add(chunk.len())
                .context("copied object size overflowed")?;
            if next as u64 > MAX_SINGLE_BUFFER_COPY_BYTES || next as u64 > read.total {
                bail!("object '{path}' exceeded its declared or single-buffer copy bound");
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() as u64 != read.total {
            bail!(
                "object '{path}' stream ended early: expected {} bytes, got {}",
                read.total,
                bytes.len()
            );
        }
        to.write(path, &bytes)
            .await
            .with_context(|| format!("writing {path} to destination"))?;
        return Ok(Some(bytes.len() as u64));
    }

    let upload_id = to
        .create_multipart(path)
        .await
        .with_context(|| format!("starting multipart copy for {path}"))?;
    let copy_result: Result<u64> = async {
        let mut stream = read.body.into_data_stream();
        let mut buffer = Vec::with_capacity(chunk_size);
        let mut parts: Vec<PartTag> = Vec::new();
        let mut part_number: u32 = 1;
        let mut total_copied: u64 = 0;

        while let Some(chunk) = stream
            .try_next()
            .await
            .with_context(|| format!("reading {path} from source stream"))?
        {
            let mut slice = chunk.as_ref();
            while !slice.is_empty() {
                let remaining = chunk_size.saturating_sub(buffer.len());
                let take = remaining.min(slice.len());
                buffer.extend_from_slice(&slice[..take]);
                slice = &slice[take..];

                if buffer.len() == chunk_size {
                    let tag = to
                        .upload_part(path, &upload_id, part_number, &buffer)
                        .await
                        .with_context(|| {
                            format!("uploading multipart copy part {part_number} for {path}")
                        })?;
                    parts.push(tag);
                    total_copied = total_copied
                        .checked_add(buffer.len() as u64)
                        .context("multipart copy byte count overflowed")?;
                    part_number = part_number
                        .checked_add(1)
                        .context("multipart copy part count overflowed")?;
                    buffer.clear();
                }
            }
        }

        if !buffer.is_empty() {
            let tag = to
                .upload_part(path, &upload_id, part_number, &buffer)
                .await
                .with_context(|| {
                    format!("uploading final multipart copy part {part_number} for {path}")
                })?;
            parts.push(tag);
            total_copied = total_copied
                .checked_add(buffer.len() as u64)
                .context("multipart copy byte count overflowed")?;
            buffer.clear();
        }

        if total_copied != read.total {
            bail!(
                "object '{path}' multipart stream ended early: expected {} bytes, got {total_copied}",
                read.total
            );
        }

        to.complete_multipart(path, &upload_id, &parts)
            .await
            .with_context(|| format!("completing multipart copy for {path}"))?;
        to.settle_multipart(path, &upload_id)
            .await
            .with_context(|| format!("settling multipart copy for {path}"))?;
        Ok(total_copied)
    }
    .await;

    match copy_result {
        Ok(copied) => Ok(Some(copied)),
        Err(err) => {
            if let Err(abort_err) = to.abort_multipart(path, &upload_id).await {
                tracing::warn!(
                    path,
                    error = %format!("{abort_err:#}"),
                    "aborting failed multipart migration copy"
                );
            }
            Err(err)
        }
    }
}

/// Copy every object on the `from` surface to the `to` surface.
///
/// Walks `from` with [`SurfaceFetch::list_page`] (the source store is the truth) and
/// writes each object to `to` under the same surface-relative path, so it lands
/// under the target's prefix. Backend-agnostic: `from`/`to` may be any mix of
/// default-storage R2, an external S3/R2 binding, or the native filesystem.
///
/// Additive and non-destructive: the source is never modified, and a failure
/// leaves the original placement fully intact.
///
/// # Errors
///
/// Returns an error if the source cannot be listed (a store without enumeration
/// support), or on any read/write/transport failure — the first failure aborts
/// the copy.
pub async fn copy_surface(from: &dyn SurfaceFetch, to: &dyn SurfaceWrite) -> Result<MigrateStats> {
    let mut stats = MigrateStats::default();
    let mut budget = SurfaceListingBudget::default();
    let mut cursor: Option<String> = None;
    let mut prior_path: Option<String> = None;
    let mut pages = 0_usize;
    let page_limit = if cfg!(target_arch = "wasm32") {
        crate::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS
    } else {
        crate::fetch::MAX_SURFACE_LIST_PAGE_OBJECTS
    };
    loop {
        pages = pages
            .checked_add(1)
            .context("surface migration page count overflowed")?;
        let max_pages = if cfg!(target_arch = "wasm32") {
            crate::fetch::WORKER_MAX_SURFACE_LIST_PAGES
        } else {
            crate::fetch::MAX_SURFACE_LIST_PAGES
        };
        anyhow::ensure!(
            pages <= max_pages,
            "surface migration exceeded the page limit"
        );
        let page = from
            .list_page("", cursor.as_deref(), page_limit)
            .await
            .context("listing source surface")?;
        page.validate(page_limit, "", cursor.as_deref())?;
        for path in &page.paths {
            anyhow::ensure!(
                prior_path.as_ref().is_none_or(|prior| prior < path),
                "surface listing keys are not globally increasing"
            );
            budget.record(path)?;
            prior_path = Some(path.clone());
            let Some(copied_bytes) = copy_object_chunked(from, to, path, COPY_CHUNK_BYTES).await?
            else {
                continue;
            };
            stats.objects = stats
                .objects
                .checked_add(1)
                .context("migration object count overflowed")?;
            stats.bytes = stats
                .bytes
                .checked_add(copied_bytes)
                .context("migration byte count overflowed")?;
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct SrcSurface {
        paths: Vec<String>,
        bodies: HashMap<String, Vec<u8>>,
    }
    #[async_trait::async_trait]
    impl SurfaceFetch for SrcSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.bodies.get(path).cloned())
        }
        async fn list_page(
            &self,
            _prefix: &str,
            cursor: Option<&str>,
            limit: usize,
        ) -> Result<crate::fetch::SurfaceListPage> {
            let start = cursor
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let end = (start + limit).min(self.paths.len());
            Ok(crate::fetch::SurfaceListPage {
                paths: self.paths[start..end].to_vec(),
                evidence: Default::default(),
                next_cursor: (end < self.paths.len()).then(|| end.to_string()),
            })
        }
        fn describe(&self) -> String {
            "src".into()
        }
    }

    #[derive(Default)]
    struct DstSurface {
        written: Mutex<HashMap<String, Vec<u8>>>,
    }
    #[async_trait::async_trait]
    impl SurfaceWrite for DstSurface {
        async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
            self.written
                .lock()
                .unwrap()
                .insert(path.to_string(), bytes.to_vec());
            Ok(())
        }
        async fn delete(&self, _path: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn copy_surface_moves_every_listed_object() {
        let mut bodies = HashMap::new();
        bodies.insert("HEAD".to_string(), b"ref: refs/heads/main".to_vec());
        bodies.insert("objects/ab/cd".to_string(), vec![0u8; 100]);
        let src = SrcSurface {
            paths: vec!["HEAD".into(), "objects/ab/cd".into()],
            bodies,
        };
        let dst = DstSurface::default();

        let stats = copy_surface(&src, &dst).await.unwrap();
        assert_eq!(stats.objects, 2);
        assert_eq!(stats.bytes, 20 + 100);

        let written = dst.written.lock().unwrap();
        assert_eq!(written.get("HEAD").unwrap(), b"ref: refs/heads/main");
        assert_eq!(written.get("objects/ab/cd").unwrap().len(), 100);
    }

    #[derive(Default)]
    struct MultipartDstSurface {
        parts: Mutex<HashMap<(String, u32), Vec<u8>>>,
        completed: Mutex<HashMap<String, Vec<u8>>>,
        aborted: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl SurfaceWrite for MultipartDstSurface {
        fn multipart_protocol_version(&self) -> Option<u32> {
            Some(1)
        }

        async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
            self.completed
                .lock()
                .unwrap()
                .insert(path.to_string(), bytes.to_vec());
            Ok(())
        }

        async fn delete(&self, _path: &str) -> Result<()> {
            Ok(())
        }

        async fn create_multipart(&self, path: &str) -> Result<String> {
            Ok(format!("upload-{path}"))
        }

        async fn upload_part(
            &self,
            _path: &str,
            upload_id: &str,
            part_number: u32,
            bytes: &[u8],
        ) -> Result<PartTag> {
            self.parts
                .lock()
                .unwrap()
                .insert((upload_id.to_string(), part_number), bytes.to_vec());
            Ok(PartTag {
                part_number,
                etag: format!("etag-{part_number}"),
            })
        }

        async fn complete_multipart(
            &self,
            path: &str,
            upload_id: &str,
            parts: &[PartTag],
        ) -> Result<String> {
            let map = self.parts.lock().unwrap();
            let mut assembled = Vec::new();
            for part in parts {
                assembled.extend_from_slice(
                    map.get(&(upload_id.to_string(), part.part_number)).unwrap(),
                );
            }
            self.completed
                .lock()
                .unwrap()
                .insert(path.to_string(), assembled);
            Ok("final-etag".into())
        }

        async fn abort_multipart(
            &self,
            _path: &str,
            upload_id: &str,
        ) -> Result<aos_hub_model::storage::MultipartAbortOutcome> {
            self.aborted.lock().unwrap().push(upload_id.to_string());
            Ok(aos_hub_model::storage::MultipartAbortOutcome::Aborted)
        }
    }

    #[tokio::test]
    async fn copy_object_chunked_streams_multipart_in_bounded_parts() {
        let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let mut bodies = HashMap::new();
        bodies.insert("nar/large.nar".to_string(), payload.clone());
        let src = SrcSurface {
            paths: vec!["nar/large.nar".into()],
            bodies,
        };
        let dst = MultipartDstSurface::default();

        let copied = copy_object_chunked(&src, &dst, "nar/large.nar", 300)
            .await
            .unwrap();
        assert_eq!(copied, Some(1024));
        assert_eq!(dst.parts.lock().unwrap().len(), 4);
        assert_eq!(
            dst.completed.lock().unwrap().get("nar/large.nar").unwrap(),
            &payload
        );
        assert!(dst.aborted.lock().unwrap().is_empty());
    }
}
