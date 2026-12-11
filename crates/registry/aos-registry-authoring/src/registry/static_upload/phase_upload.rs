//! Phase-major static-origin upload orchestration and per-class concurrency.

use anyhow::{Context, Result};
use aos_cli_ui::output::Printer;
use aos_nix_cache::backend::CacheBackend;
use futures_util::stream::{StreamExt, TryStreamExt};

use super::snapshot::{snapshot_git_pack, snapshot_local_delivery_object, snapshot_pack_index};
use super::{StaticOriginClass, StaticOriginFile, UPLOAD_CONCURRENCY, VisibilityBarrier};

/// Upload `files` to already-connected destinations in phase-major order.
///
/// Phase 1 uploads every [`StaticOriginClass::ImageDisk`] file to every
/// destination. Phase 2 uploads Git/catalog [`StaticOriginClass::Immutable`]
/// files only where the disk phase succeeded. Phase 3 uploads the durable
/// [`StaticOriginClass::Receipt`] only where both payload phases succeeded.
/// Phase 4 installs replaceable [`StaticOriginClass::PackIndex`] files. Phase 5
/// uploads [`StaticOriginClass::Mutable`] pointers only where every prior phase
/// succeeded. Within a phase, each destination's files upload concurrently
/// (`UPLOAD_CONCURRENCY` in flight), and an already-present immutable object is
/// skipped unless `no_skip` is set. Exact image and receipt objects are never
/// skipped by existence alone.
///
/// Returns the per-destination failure messages (empty when every destination
/// completed both phases) and the total number of skipped (already-present)
/// uploads across all destinations.
#[cfg(test)]
pub(super) async fn upload_phase_major(
    files: &[StaticOriginFile],
    destinations: &[(&str, Box<dyn CacheBackend>)],
    no_skip: bool,
    all_destinations_ready: bool,
    printer: &Printer,
    progress: &aos_cli_ui::output::TransferProgress,
) -> (Vec<String>, usize) {
    upload_phase_major_with_barriers(
        files,
        destinations,
        no_skip,
        all_destinations_ready,
        &[],
        printer,
        progress,
    )
    .await
}

pub(super) async fn upload_phase_major_with_barriers(
    files: &[StaticOriginFile],
    destinations: &[(&str, Box<dyn CacheBackend>)],
    no_skip: bool,
    all_destinations_ready: bool,
    barriers: &[Box<dyn VisibilityBarrier>],
    printer: &Printer,
    progress: &aos_cli_ui::output::TransferProgress,
) -> (Vec<String>, usize) {
    let mut failures = Vec::new();
    let mut skipped_files = 0usize;
    let mut immutable_ok = vec![true; destinations.len()];

    for phase in [
        StaticOriginClass::ImageDisk,
        StaticOriginClass::Immutable,
        StaticOriginClass::Receipt,
        StaticOriginClass::PackIndex,
    ] {
        for (index, (upload_url, backend)) in destinations.iter().enumerate() {
            if !immutable_ok[index] {
                continue;
            }
            match upload_class(backend.as_ref(), files, phase, no_skip, progress).await {
                Ok(skipped) => skipped_files += skipped,
                Err(err) => {
                    failures.push(format!("{upload_url}: {err:#}"));
                    immutable_ok[index] = false;
                }
            }
        }
    }

    if !all_destinations_ready || immutable_ok.iter().any(|ready| !ready) {
        for (upload_url, _) in destinations {
            printer.warning(&format!(
                "Skipping mutable pointer upload to {upload_url}: not every required destination completed the receipt phase"
            ));
        }
        return (failures, skipped_files);
    }

    // Direct private staging has finished for every selected Hub. Final
    // completion is withheld until every other mirror has its payload, receipt
    // and index. Native still owns each publication's graph and watermark.
    for barrier in barriers {
        if barrier.finish().await.is_err() {
            failures.push(
                "direct Hub publication final barrier refused; original journals retained".into(),
            );
            return (failures, skipped_files);
        }
    }

    for ((upload_url, backend), ok) in destinations.iter().zip(immutable_ok) {
        if !ok {
            printer.warning(&format!(
                "Skipping mutable pointer upload to {upload_url}: immutable phase failed \
                 (destination left stale but consistent)"
            ));
            continue;
        }
        match upload_class(
            backend.as_ref(),
            files,
            StaticOriginClass::Mutable,
            no_skip,
            progress,
        )
        .await
        {
            Ok(_) => printer.success(&format!(
                "Uploaded static registry origin files to {upload_url}"
            )),
            Err(err) => failures.push(format!("{upload_url}: {err:#}")),
        }
    }

    (failures, skipped_files)
}

/// Upload every file of one mutability class to a single backend, concurrently
/// (`UPLOAD_CONCURRENCY` in flight).
///
/// An already-present Git immutable may be skipped via an existence check
/// (unless `no_skip`). Exact image and receipt objects are always uploaded.
/// Returns the count of skipped files; errors on the first failed upload.
async fn upload_class(
    backend: &dyn CacheBackend,
    files: &[StaticOriginFile],
    class: StaticOriginClass,
    no_skip: bool,
    progress: &aos_cli_ui::output::TransferProgress,
) -> Result<usize> {
    let results = futures_util::stream::iter(files.iter().filter(|file| file.class == class).map(
        |file| async move {
            if file.relative_path.starts_with("images/") {
                let expected_sha256 = file
                    .sha256
                    .as_deref()
                    .context("image delivery object has no signed SHA-256")?;
                let expected_size = file
                    .byte_size
                    .context("image delivery object has no signed byte size")?;
                if backend
                    .static_file_identity(&file.relative_path)
                    .await?
                    .is_some_and(|identity| {
                        identity.byte_size == expected_size && identity.sha256 == expected_sha256
                    })
                {
                    progress.inc(upload_progress_bytes(file)?);
                    return Ok::<bool, anyhow::Error>(true);
                }
                let snapshot =
                    snapshot_local_delivery_object(file, expected_size, expected_sha256)?;
                backend
                    .put_static_file(
                        &file.relative_path,
                        snapshot.path(),
                        Some(file.content_type),
                        Some(file.cache_control),
                        file.content_disposition.as_deref(),
                        Some(expected_sha256),
                    )
                    .await
                    .with_context(|| format!("uploading {}", file.relative_path))?;
                progress.inc(upload_progress_bytes(file)?);
                return Ok::<bool, anyhow::Error>(false);
            }
            if file.class == StaticOriginClass::PackIndex {
                let snapshot = snapshot_pack_index(file)?;
                backend
                    .put_static_file(
                        &file.relative_path,
                        snapshot.path(),
                        Some(file.content_type),
                        Some(file.cache_control),
                        None,
                        None,
                    )
                    .await
                    .with_context(|| format!("uploading {}", file.relative_path))?;
                progress.inc(upload_progress_bytes(file)?);
                return Ok::<bool, anyhow::Error>(false);
            }
            if aos_registry_format::keymap::is_git_pack_path(&file.relative_path) {
                let expected_sha256 = file
                    .sha256
                    .as_deref()
                    .context("Git pack has no content SHA-256")?;
                let expected_size = file.byte_size.context("Git pack has no byte size")?;
                if backend
                    .static_file_identity(&file.relative_path)
                    .await?
                    .is_some_and(|identity| {
                        identity.byte_size == expected_size && identity.sha256 == expected_sha256
                    })
                {
                    progress.inc(upload_progress_bytes(file)?);
                    return Ok::<bool, anyhow::Error>(true);
                }
                let snapshot = snapshot_git_pack(file, expected_size, expected_sha256)?;
                backend
                    .put_static_file(
                        &file.relative_path,
                        snapshot.path(),
                        Some(file.content_type),
                        Some(file.cache_control),
                        None,
                        Some(expected_sha256),
                    )
                    .await
                    .with_context(|| format!("uploading {}", file.relative_path))?;
                progress.inc(upload_progress_bytes(file)?);
                return Ok::<bool, anyhow::Error>(false);
            }
            if !no_skip
                && file.class == StaticOriginClass::Immutable
                && file.sha256.is_none()
                && backend.exists(&file.relative_path).await?
            {
                progress.inc(upload_progress_bytes(file)?);
                return Ok::<bool, anyhow::Error>(true);
            }
            backend
                .put_static_file(
                    &file.relative_path,
                    &file.source,
                    Some(file.content_type),
                    Some(file.cache_control),
                    file.content_disposition.as_deref(),
                    file.sha256.as_deref(),
                )
                .await
                .with_context(|| format!("uploading {}", file.relative_path))?;
            progress.inc(upload_progress_bytes(file)?);
            Ok::<bool, anyhow::Error>(false)
        },
    ))
    .buffer_unordered(UPLOAD_CONCURRENCY)
    .try_collect::<Vec<bool>>()
    .await?;
    Ok(results.into_iter().filter(|skipped| *skipped).count())
}

fn upload_progress_bytes(file: &StaticOriginFile) -> Result<u64> {
    file.byte_size.map_or_else(
        || {
            file.source
                .metadata()
                .with_context(|| format!("reading size of {}", file.source.display()))
                .map(|metadata| metadata.len())
        },
        Ok,
    )
}
