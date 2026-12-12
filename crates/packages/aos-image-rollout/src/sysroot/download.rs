//! Authenticated sysroot image download and atomic extraction to a local file.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_cli_ui::format_size;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_package_manager::download::{
    DownloadRequest, default_engine, download_nars, fetch_narinfos, resolve_mirror_chain,
    split_mirror_chain,
};
use aos_package_manager::verify::verify_download_hash;
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::PackageMeta;

/// Ensures an authenticated image artifact is present in the local store and
/// writes the requested image format atomically to `output` (or a default
/// `<name>-<version>.<format>` filename).
///
/// # Errors
///
/// Returns an error if the requested image format is unavailable, downloading
/// or verifying the NAR fails, importing into the store fails, or atomic
/// extraction to the destination path fails.
pub(super) async fn download_image(
    config: &ApmConfig,
    meta: &PackageMeta,
    format: &str,
    output: Option<&str>,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    let img = meta
        .images
        .iter()
        .find(|i| i.format == format)
        .ok_or_else(|| {
            let available: Vec<&str> = meta.images.iter().map(|i| i.format.as_str()).collect();
            anyhow::anyhow!(
                "image format '{}' not available for {} {}. Available: {}",
                format,
                meta.name,
                meta.version,
                if available.is_empty() {
                    "none".to_string()
                } else {
                    available.join(", ")
                },
            )
        })?;

    let default_output = format!("{}-{}.{}", meta.name, meta.version, format);
    let output_path = output.unwrap_or(&default_output);

    printer.kv("Image format", format);
    printer.kv("Store path", &img.store_path);
    printer.kv("Size", &format_size(img.nar_size));
    printer.kv("Output", output_path);

    if dry_run {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "action": "image_download",
                "status": "planned",
                "package": &meta.name,
                "version": &meta.version,
                "format": format,
                "store_path": &img.store_path,
                "nar_hash": &img.nar_hash,
                "nar_size": img.nar_size,
                "output": output_path,
                "dry_run": true,
                "downloads": {
                    "planned": 1,
                    "downloaded": 0,
                    "imported": 0,
                },
            }));
        } else {
            printer.info("Dry run -- no download.");
        }
        return Ok(());
    }

    // Use the existing download pipeline — the image store path is just another
    // store path in the cache.
    let chain = resolve_image_mirror(config, meta);
    let (mirror_url, fallback_mirrors) = split_mirror_chain(&chain);
    let request = DownloadRequest {
        store_path: img.store_path.clone(),
        mirror_url,
        fallback_mirrors,
    };

    let engine = std::sync::Arc::new(default_engine());
    let resolved = fetch_narinfos(
        std::sync::Arc::clone(&engine),
        &[request],
        config.settings.parallel_downloads,
        printer,
    )
    .await?;

    let nar_cache = config.nar_cache_path();

    let results = download_nars(
        &resolved,
        &nar_cache,
        config.settings.parallel_downloads,
        printer,
    )
    .await?;

    if results.is_empty() {
        bail!("image download failed");
    }

    // Import NAR to get the store path, then copy image file out. The
    // expected NAR hash is the image entry from the signed package TOML -
    // not the cache-served narinfo - so the bytes are rooted at the
    // registry signature (images sit outside the store/ graph).
    let result = &results[0];
    verify_download_hash(&result.local_path, &result.download_hash)?;
    aos_package_manager::verify::verify_nar_hash_with_compression(
        &result.local_path,
        &img.nar_hash,
        &result.compression,
    )
    .with_context(|| format!("verifying image NAR for {}", img.store_path))?;
    aos_package_manager::store::import_nar(&result.local_path, &result.narinfo).await?;

    // Copy the image file from the store path to the output off the async
    // executor, staging through a unique sibling temporary file for atomic
    // publication.
    let store_path = PathBuf::from(&img.store_path);
    let destination = PathBuf::from(output_path);
    tokio::task::spawn_blocking(move || {
        copy_image_from_store_atomically(&store_path, &destination)
    })
    .await
    .context("image copy task failed")??;

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "image_download",
            "status": "downloaded",
            "package": &meta.name,
            "version": &meta.version,
            "format": format,
            "store_path": &img.store_path,
            "nar_hash": &img.nar_hash,
            "nar_size": img.nar_size,
            "output": output_path,
            "dry_run": false,
            "downloads": {
                "planned": resolved.len(),
                "downloaded": results.len(),
                "imported": results.len(),
            },
        }));
    } else {
        printer.success(&format!(
            "Image {} {} ({}) written to {}.",
            meta.name, meta.version, format, output_path,
        ));
    }

    Ok(())
}

fn copy_image_from_store_atomically(store_path: &Path, destination: &Path) -> Result<()> {
    let source = if store_path.is_dir() {
        let mut found = None;
        for entry in std::fs::read_dir(store_path)
            .with_context(|| format!("reading store directory {}", store_path.display()))?
        {
            let entry = entry.with_context(|| {
                format!("reading store directory entry in {}", store_path.display())
            })?;
            let path = entry.path();
            if path.is_file() {
                found = Some(path);
                break;
            }
        }
        found.ok_or_else(|| {
            anyhow::anyhow!("no image file found in store path {}", store_path.display())
        })?
    } else {
        store_path.to_path_buf()
    };

    let mut reader = std::fs::File::open(&source)
        .with_context(|| format!("opening image source {}", source.display()))?;
    let mut staged = aos_fs::StagedFile::new(
        destination,
        aos_fs::AtomicWriteOptions::new()
            .mode(0o644)
            .create_parents(true),
    )
    .with_context(|| format!("staging image output {}", destination.display()))?;
    std::io::copy(&mut reader, staged.as_file_mut())
        .with_context(|| format!("copying {} to {}", source.display(), destination.display()))?;
    staged
        .persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::Full)
        .with_context(|| format!("publishing image to {}", destination.display()))
}

fn resolve_image_mirror(config: &ApmConfig, _meta: &PackageMeta) -> Vec<String> {
    // Use the first configured registry's mirror chain.
    if let Some((cfg, _)) = config.registries.first() {
        return resolve_mirror_chain(&config.scope.registries_path(), cfg);
    }
    vec!["https://cache.aos.dev".to_string()]
}
