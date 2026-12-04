//! Parallel NAR download orchestration and terminal progress reporting.

use super::*;

/// Adapts the shared transfer event stream to the package CLI progress bar.
struct DownloadProgress<'a> {
    progress: &'a TransferProgress,
}

impl TransferObserver for DownloadProgress<'_> {
    fn observe(&self, event: TransferEvent<'_>) {
        match event {
            TransferEvent::Started { resumed_bytes, .. } => {
                self.progress.set_position(resumed_bytes);
            }
            TransferEvent::Progress {
                transferred_bytes, ..
            } => self.progress.set_position(transferred_bytes),
            TransferEvent::Retrying {
                attempt,
                delay,
                error,
                ..
            } => self.progress.warning(&format!(
                "download interrupted ({error}); retrying attempt {attempt} in {:.1}s",
                delay.as_secs_f64()
            )),
            TransferEvent::Verifying { .. }
            | TransferEvent::Completed { .. }
            | TransferEvent::Failed { .. } => {}
        }
    }
}

/// Reuse a previously downloaded NAR at `dest` if its hash still matches.
///
/// Returns `Ok(None)` when the file is absent or stale (a stale file is
/// deleted so the caller re-downloads it).
pub(super) async fn cached_download_result(
    resolved: &ResolvedDownload,
    dest: &Path,
    file_hash: &str,
) -> Result<Option<DownloadResult>> {
    match tokio::fs::metadata(dest).await {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => bail!(
            "cached NAR path exists but is not a regular file: {}",
            dest.display(),
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("checking cached NAR {}", dest.display()));
        }
    }

    let dest_for_verify = dest.to_path_buf();
    let expected_hash = file_hash.to_string();
    let valid =
        tokio::task::spawn_blocking(move || verify_download_hash(&dest_for_verify, &expected_hash))
            .await
            .context("cached NAR hash verification task panicked")?
            .is_ok();

    if !valid {
        tokio::fs::remove_file(dest)
            .await
            .with_context(|| format!("removing stale cached NAR {}", dest.display()))?;
        return Ok(None);
    }

    Ok(Some(DownloadResult {
        narinfo: resolved.narinfo.clone(),
        store_path: resolved.req.store_path.clone(),
        local_path: dest.to_path_buf(),
        download_hash: file_hash.to_string(),
        nar_hash: resolved.narinfo.nar_hash.clone(),
        compression: resolved.narinfo.compression.clone(),
        references: resolved.narinfo.references.clone(),
        deriver: resolved.narinfo.deriver.clone(),
    }))
}

// ---------------------------------------------------------------------------
// Parallel download engine
// ---------------------------------------------------------------------------

/// Create a default `TransferEngine` suitable for NAR downloads.
pub fn default_engine() -> TransferEngine {
    TransferEngine::new(TransferEngineConfig::default())
}

/// Download multiple NARs in parallel.
///
/// Concurrency is bounded by `parallel`; each NAR lands in `cache_dir`
/// under a filename derived from its NAR hash, with valid cached files
/// reused instead of re-downloaded.
///
/// # Errors
///
/// Returns an error if the cache directory cannot be created, any download
/// fails (network error, hash mismatch, missing body, write failure), or a
/// download task panics.
pub async fn download_nars(
    resolved: &[ResolvedDownload],
    cache_dir: &Path,
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<DownloadResult>> {
    let engine = Arc::new(default_engine());
    download_nars_with_engine(engine, resolved, cache_dir, parallel, printer).await
}

/// Download multiple NARs in parallel using a caller-owned [`TransferEngine`].
///
/// Sharing a single [`TransferEngine`] across narinfo fetches and NAR downloads
/// reuses pooled TLS/HTTP connections and consistent retry/bandwidth state.
///
/// # Errors
///
/// Returns an error if the cache directory cannot be created, any download
/// fails (network error, hash mismatch, missing body, write failure), or a
/// download task panics.
pub async fn download_nars_with_engine(
    engine: Arc<TransferEngine>,
    resolved: &[ResolvedDownload],
    cache_dir: &Path,
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<DownloadResult>> {
    if resolved.is_empty() {
        return Ok(Vec::new());
    }

    tokio::fs::create_dir_all(cache_dir)
        .await
        .with_context(|| format!("creating cache directory {}", cache_dir.display()))?;

    printer.info(&format!(
        "Downloading {} NAR(s) ({} parallel)...",
        resolved.len(),
        parallel,
    ));

    let semaphore = Arc::new(Semaphore::new(parallel as usize));
    let mut handles = Vec::with_capacity(resolved.len());

    for r in resolved {
        let filename = nar_cache_filename(&r.narinfo.nar_hash)?;
        let dest = cache_dir.join(&filename);

        let r = r.clone();
        let printer = printer.clone();
        let engine = Arc::clone(&engine);

        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .context("acquiring semaphore permit")?;

        let handle = tokio::spawn(async move {
            let result = download_one(&engine, &r, &dest, &printer).await;
            drop(permit);
            result
        });

        handles.push(handle);
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        let result = handle.await.context("download task panicked")??;
        results.push(result);
    }

    printer.success(&format!(
        "Downloaded {} NAR(s) to {}",
        results.len(),
        cache_dir.display(),
    ));

    Ok(results)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Generates an injective cache filename from a canonical SHA-256 digest.
pub(super) fn nar_cache_filename(nar_hash: &str) -> Result<String> {
    Ok(format!(
        "sha256-{}.nar.zst",
        canonical_sha256_hex(nar_hash)?
    ))
}

/// Extract a short label from a store path for progress display
/// (`name-version`, with the 32-char hash prefix stripped).
pub(super) fn short_label(store_path: &str) -> String {
    store_path
        .rsplit('/')
        .next()
        .and_then(|basename| {
            if basename.len() >= 33 {
                Some(basename[33..].to_string())
            } else {
                Some(basename.to_string())
            }
        })
        .unwrap_or_else(|| store_path.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------


/// Download a single NAR file with progress reporting and hash verification.
///
/// The expected hash for the wire bytes is the narinfo `FileHash`; when the
/// cache serves an uncompressed NAR (`Compression: none`) without one, the
/// `NarHash` covers the same bytes and is used instead. A valid cached copy
/// at `dest` short-circuits the network entirely.
///
/// Like the narinfo fetch, the NAR download falls through on a cache miss:
/// the request's [`mirror_chain`](DownloadRequest) is tried in priority order
/// (starting from the cache that served the narinfo), and a not-found from one
/// cache moves on to the next; only an all-caches miss surfaces. The narinfo's
/// `URL:` field is content-addressed and therefore identical across caches.
pub(super) async fn download_one(
    engine: &TransferEngine,
    resolved: &ResolvedDownload,
    dest: &Path,
    printer: &Printer,
) -> Result<DownloadResult> {
    if resolved.narinfo.store_path != resolved.req.store_path {
        bail!(
            "narinfo StorePath {} does not match requested path {}",
            resolved.narinfo.store_path,
            resolved.req.store_path,
        );
    }

    // FileHash is authoritative for the compressed stream when the cache
    // emits a compressed NAR. AOS-server populates it unconditionally;
    // a missing FileHash on a compressed NAR is a server bug we want to
    // catch loudly rather than silently skip.
    let file_hash = match (
        &resolved.narinfo.file_hash,
        resolved.narinfo.compression.as_str(),
    ) {
        (Some(h), _) => h.clone(),
        (None, "none") => resolved.narinfo.nar_hash.clone(),
        (None, comp) => bail!(
            "narinfo for {} declares Compression: {comp} but no FileHash",
            resolved.req.store_path,
        ),
    };
    let expected_hex = sha256_digest_hex(&file_hash)?;

    if let Some(result) = cached_download_result(resolved, dest, &file_hash).await? {
        return Ok(result);
    }

    let sources = resolved
        .req
        .mirror_chain()
        .map(|mirror| join_cache_url(mirror, &resolved.narinfo.url))
        .collect::<Vec<_>>();
    download_nar_from(
        engine,
        sources,
        dest,
        &expected_hex,
        &resolved.narinfo,
        &short_label(&resolved.req.store_path),
        printer,
    )
    .await?;

    Ok(DownloadResult {
        narinfo: resolved.narinfo.clone(),
        store_path: resolved.req.store_path.clone(),
        local_path: dest.to_path_buf(),
        download_hash: file_hash,
        nar_hash: resolved.narinfo.nar_hash.clone(),
        compression: resolved.narinfo.compression.clone(),
        references: resolved.narinfo.references.clone(),
        deriver: resolved.narinfo.deriver.clone(),
    })
}

/// Download one NAR from a single fully-qualified URL into `dest`, verifying
/// the compressed-stream hash.
pub(super) async fn download_nar_from(
    engine: &TransferEngine,
    sources: Vec<String>,
    dest: &Path,
    expected_hex: &str,
    narinfo: &NarInfo,
    label: &str,
    printer: &Printer,
) -> Result<()> {
    let expected_size = narinfo
        .file_size
        .context("NAR download requires FileSize")?;
    let progress = printer.transfer(label, expected_size);
    let observer = DownloadProgress {
        progress: &progress,
    };
    let primary = sources
        .first()
        .cloned()
        .context("NAR download requires at least one cache source")?;
    let request = ManagedDownloadRequest::new(primary, dest)
        .with_sources(sources)
        .with_expected_size(expected_size)
        .with_hash(HashAlgorithm::Sha256, expected_hex)
        .with_resume(ResumePolicy::Automatic);
    let result = engine.download_observed(request, &observer).await;
    progress.finish();
    result.map(|_| ())
}

