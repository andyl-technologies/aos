//! Bounded control documents retrieved through storage-local Worker queries.
//!
//! OCI configs/manifests (up to 4 MiB) and signed release catalogs
//! (`releases/<class>/<version>/release-catalog.json`, up to 64 MiB) cross the
//! runtime boundary as small bounded ranges with one frozen size and strong
//! ETag. Public object delivery remains on Workers.

use anyhow::{Context as _, Result};
use aos_hub_db::storage_work::{
    MAX_OCI_RANGE_BYTES, MAX_RELEASE_CATALOG_BYTES, admitted_oci_blob_path,
    admitted_release_catalog_path,
};
use aos_hub_service::fetch::SurfaceFetch as _;

use super::HybridSurfaceFetch;

// Configs and manifests are control data. Even a permissive caller cannot turn
// this port into unbounded cross-cloud delivery of a layer or another object.
const MAX_CONTROL_BYTES: usize = 4 * 1024 * 1024;

/// Retrieves a small control document without enabling full object streaming.
///
/// # Errors
///
/// Returns an error for an unsupported path, exceeded size limit, changed
/// object version, malformed Worker result, or failed storage work.
pub(super) async fn fetch_bounded(
    surface: &HybridSurfaceFetch,
    path: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    let is_oci = admitted_oci_blob_path(path);
    let is_release_catalog = !is_oci && admitted_release_catalog_path(path);
    if !is_oci && !is_release_catalog {
        let bytes = surface.fetch(path).await?;
        anyhow::ensure!(
            bytes.as_ref().is_none_or(|bytes| bytes.len() <= max_bytes),
            "hybrid metadata exceeds its semantic byte limit"
        );
        return Ok(bytes);
    }

    let hard_cap = if is_release_catalog {
        MAX_RELEASE_CATALOG_BYTES
    } else {
        MAX_CONTROL_BYTES
    };
    let label = if is_release_catalog {
        "release catalog"
    } else {
        "OCI control object"
    };

    let Some((head, guarded_source)) = surface.head_source(path).await? else {
        return Ok(None);
    };
    let size = usize::try_from(head.size).with_context(|| format!("{label} size exceeds usize"))?;
    anyhow::ensure!(
        size <= max_bytes.min(hard_cap),
        "{label} exceeds its semantic byte limit"
    );
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .with_context(|| format!("allocating bounded {label}"))?;

    let mut start = 0_u64;
    while start < head.size {
        let end = (start + MAX_OCI_RANGE_BYTES as u64 - 1).min(head.size - 1);
        let range_result = if is_release_catalog {
            surface
                .inspect_release_catalog_range_source(path, (start, end))
                .await?
        } else {
            surface.inspect_oci_range_source(path, (start, end)).await?
        };
        let (read, guarded) =
            range_result.with_context(|| format!("{label} disappeared during inspection"))?;
        anyhow::ensure!(
            guarded_source == guarded,
            "{label} source incarnation changed between ranges"
        );
        anyhow::ensure!(
            read.total == head.size
                && read.range == Some((start, end))
                && read.strong_etag.as_deref() == Some(head.etag.as_str()),
            "{label} changed during inspection"
        );
        let chunk = axum::body::to_bytes(read.body, MAX_OCI_RANGE_BYTES).await?;
        anyhow::ensure!(
            chunk.len() as u64 == end - start + 1,
            "{label} range has an unexpected length"
        );
        bytes.extend_from_slice(&chunk);
        start = end + 1;
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests;
