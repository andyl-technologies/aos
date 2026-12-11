//! Static git-origin upload helpers.
//!
//! This uploads the dumb-HTTP git origin surface in producer-safe,
//! *phase-major* order across all destinations: every
//! [`StaticOriginClass::ImageDisk`] payload is uploaded to every destination
//! first, followed by [`StaticOriginClass::Immutable`] Git/catalog payloads,
//! then a [`StaticOriginClass::Receipt`] transaction marker and replaceable
//! [`StaticOriginClass::PackIndex`] files, and only then are
//! [`StaticOriginClass::Mutable`] pointers (`HEAD`, `info/refs`, channel
//! partitions) uploaded. Mutable publication begins only when every required
//! destination completed every payload, receipt, and index phase; otherwise
//! all destinations retain their prior pointers.
//!
//! The resulting invariant: any pointer visible on any mirror only
//! references objects present on every mirror that completed the
//! immutable phase. A consumer racing a partially completed upload can
//! therefore at worst see *old* pointers — never a pointer to content
//! that has not been uploaded yet, on any mirror.
//!
//! Within each phase the per-destination uploads run concurrently
//! (`UPLOAD_CONCURRENCY` in flight), and an already-present immutable object
//! Git immutables may be skipped by existence (unless `--no-skip`). Image and
//! receipt objects are always PUT with their exact SHA-256 metadata so an
//! existence-only answer can never advance the publication transaction.
//!
//! Every file is classified as [`StaticOriginClass::ImageDisk`] (direct disk
//! bytes), [`StaticOriginClass::Immutable`] (content-addressed Git objects,
//! signed metadata, and release packs), [`StaticOriginClass::Receipt`] (the
//! commit-scoped publication transaction marker),
//! [`StaticOriginClass::PackIndex`] (a verified replaceable index installed
//! before its listing), or
//! [`StaticOriginClass::Mutable`] (refs, channel partitions, server-info
//! metadata) and tagged with matching `Cache-Control` and `Content-Type`
//! headers for CDN-fronted hosting. The static binary cache (narinfos, NARs,
//! `nix-cache-info`) is uploaded separately, and owns its own §8 write
//! ordering, in [`crate::registry::nixcache::upload_static_cache_to_all`].

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix_cache::backend::{self, AuthOptions, CacheBackend};

#[cfg(unix)]
mod hub;
mod inventory;
mod phase_upload;
mod snapshot;

pub use inventory::collect_static_origin_files;

use inventory::total_bytes;
use phase_upload::upload_phase_major_with_barriers;

#[async_trait::async_trait]
trait VisibilityBarrier: Send + Sync {
    async fn finish(&self) -> Result<()>;
}

/// Maximum origin-file uploads kept in flight per destination. The
/// `aos_transfer` connection pool enforces the real per-host limit; this only
/// bounds how many requests we stage at once.
const UPLOAD_CONCURRENCY: usize = 16;

/// Mutability class of a static origin file.
///
/// The `Ord` impl encodes the safe transaction order: disk bytes, signed
/// metadata, receipt, replaceable pack indexes, then mutable pointers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StaticOriginClass {
    /// Content-addressed disk-image bytes, published before the signed catalog.
    ImageDisk,
    /// Content-addressed payload (git objects and release packs).
    Immutable,
    /// Durable marker proving both immutable phases completed for one commit.
    Receipt,
    /// Replaceable Git pack index, installed before any listing can advertise it.
    PackIndex,
    /// Pointer or metadata rewritten on publish (`HEAD`, `info/refs`,
    /// `objects/info/*`, channel partitions).
    Mutable,
}

/// One file of the static origin surface, ready for upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticOriginFile {
    /// Path of the file relative to the origin root, `/`-separated.
    pub relative_path: String,
    /// Local filesystem path the bytes are read from.
    pub source: PathBuf,
    /// Mutability class that determined ordering and cache headers.
    pub class: StaticOriginClass,
    /// `Content-Type` header to serve the file with.
    pub content_type: &'static str,
    /// `Cache-Control` header to serve the file with.
    pub cache_control: &'static str,
    /// Attachment header persisted by CDN-capable object stores.
    pub content_disposition: Option<String>,
    /// Lowercase SHA-256 persisted as object integrity metadata.
    pub sha256: Option<String>,
    /// Exact expected byte length for content-bound files.
    pub byte_size: Option<u64>,
}

/// Summary of a completed static origin upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticOriginUploadReport {
    /// Number of files uploaded per destination.
    pub files: usize,
    /// Total payload size in bytes per destination.
    pub bytes: u64,
    /// Number of immutable files skipped because a destination already had
    /// the backend-relative object.
    pub skipped_files: usize,
}

/// Upload the static origin surface to every destination URL in
/// phase-major order.
///
/// Disk bytes are uploaded to every destination first. Git objects, the signed
/// catalog, and per-format metadata follow only on destinations whose disk
/// phase succeeded. A durable receipt follows both payload phases. Mutable
/// refs/channels move last only after every required destination has accepted
/// every receipt. A failed destination leaves all destinations' pointers stale
/// but consistent; retrying is idempotent.
///
/// Destinations are attempted independently: a failure on one does not
/// stop uploads to the others.
///
/// # Errors
///
/// Returns an error when no upload URL is given, the origin has no files,
/// a source file cannot be stat'ed, or any destination fails in either
/// phase (the error aggregates all per-destination failures, including
/// those whose mutable phase was skipped).
pub async fn upload_static_origin_to_all(
    registry_dir: &Path,
    upload_urls: &[String],
    auth: &AuthOptions,
    no_skip: bool,
    printer: &Printer,
) -> Result<StaticOriginUploadReport> {
    if upload_urls.is_empty() {
        bail!("at least one upload URL is required");
    }

    let files = collect_static_origin_files(registry_dir)?;
    if files.is_empty() {
        bail!("static origin has no files to upload");
    }

    let bytes = total_bytes(&files)?;
    let report = StaticOriginUploadReport {
        files: files.len(),
        bytes,
        skipped_files: 0,
    };
    let progress_total = bytes
        .checked_mul(upload_urls.len() as u64)
        .context("static origin aggregate byte count overflowed")?;
    let progress = printer.transfer("Uploading static registry origin", progress_total);
    // Connect every destination first; a connect failure is a per-destination
    // failure that excludes that mirror from both phases.
    let mut failures = Vec::new();
    let mut destinations: Vec<(&str, Box<dyn CacheBackend>)> = Vec::new();
    let mut direct: Vec<Box<dyn VisibilityBarrier>> = Vec::new();
    for upload_url in upload_urls {
        #[cfg(not(unix))]
        if refuse_unsupported_selected_hub(upload_url, auth).is_err() {
            failures.push(format!(
                "{upload_url}: selected Hub direct upload requires Unix private-journal custody"
            ));
            continue;
        }
        #[cfg(unix)]
        match hub::stage_if_selected(upload_url, &files, auth).await {
            Ok(Some(publication)) => {
                direct.push(Box::new(publication));
                continue;
            }
            Ok(None) => {}
            Err(_) => {
                failures.push(format!(
                    "{upload_url}: direct Hub publication staging refused; retained journals allow exact retry"
                ));
                continue;
            }
        }
        match backend::from_url(upload_url, auth).await {
            Ok(backend) => destinations.push((upload_url.as_str(), backend)),
            Err(err) => failures.push(format!("{upload_url}: {err:#}")),
        }
    }

    let all_destinations_connected = failures.is_empty();
    let (phase_failures, skipped_files) = upload_phase_major_with_barriers(
        &files,
        &destinations,
        no_skip,
        all_destinations_connected,
        &direct,
        printer,
        &progress,
    )
    .await;
    progress.finish();
    failures.extend(phase_failures);

    if !failures.is_empty() {
        bail!(
            "static origin upload failed for {}/{} destination(s):\n{}",
            failures.len(),
            upload_urls.len(),
            failures.join("\n")
        );
    }

    Ok(StaticOriginUploadReport {
        skipped_files,
        ..report
    })
}

#[cfg(any(not(unix), test))]
fn refuse_unsupported_selected_hub(destination: &str, auth: &AuthOptions) -> Result<()> {
    let (origin, registry) = match (&auth.hub_origin, &auth.hub_registry) {
        (None, None) => return Ok(()),
        (Some(origin), Some(registry)) => (origin, registry),
        _ => bail!("Hub registry uploads require both origin and registry selectors"),
    };
    let origin = url::Url::parse(origin).context("invalid selected Hub origin")?;
    anyhow::ensure!(
        matches!(origin.scheme(), "http" | "https")
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.query().is_none()
            && origin.fragment().is_none()
            && matches!(origin.path(), "" | "/")
            && !registry.is_empty(),
        "invalid selected Hub origin or registry"
    );
    let destination = url::Url::parse(destination).context("invalid static destination")?;
    anyhow::ensure!(
        destination.origin() != origin.origin(),
        "selected Hub direct upload is unsupported on this platform"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
