//! Resumable image downloads, NAR store extraction, partial identity tracking,
//! and download result rendering.

use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer, TransferProgress};
use aos_hub_client::hub_types::SystemImage;
use aos_nar::verify::{
    extract_regular_file_nar_with_compression, verify_download_hash,
    verify_nar_hash_with_compression,
};
use aos_package_manager::download::{
    DownloadRequest as NarDownloadRequest, download_nars_with_engine, fetch_narinfos,
};
use aos_transfer::{
    Credential, TransferEngine, TransferEngineConfig, TransferEvent, TransferObserver,
    TransferOutput, TransferRequest, TransferSink,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cli::{ImageDownloadArgs, ImageSelectionArgs};
use crate::error::CliError;

use super::discovery::{RETRY_BASE_DELAY, hub_token, resolve_image};
use super::verify::{
    SecureDestination, SecureImageSink, same_origin, validate_cache_url, validate_download_url,
    validate_filename, validate_sha256,
};
use super::{format_duration, human_bytes};

pub(super) async fn download(args: &ImageDownloadArgs, printer: &Printer) -> Result<()> {
    let activity = printer.activity(&format!(
        "Resolving image from {}",
        args.selection
            .hub
            .as_deref()
            .unwrap_or(&args.selection.registry)
    ));
    let mut image = resolve_image(&args.selection, args.retries, &activity, printer).await?;
    if args.metadata_only {
        let info = image
            .image_info
            .take()
            .context("image has no authenticated metadata companion")?;
        image.filename = info.filename;
        image.download_url = info.download_url;
        image.object_key = info.object_key;
        image.media_type = info.media_type;
        image.byte_size = info.byte_size;
        image.sha256 = info.sha256;
        image.store_path = info.store_path;
        image.nar_hash = info.nar_hash;
        image.nar_size = info.nar_size;
        image.format = "image-info".to_string();
        image.compression = "none".to_string();
    }
    activity.finish();
    validate_filename(&image.filename)?;
    validate_sha256(&image.sha256)?;
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(&image.filename));
    print_download_summary(&image, &output, printer)?;

    let existing_check_started = Instant::now();
    if existing_final_matches(&output, &image, printer)? {
        print_download_result(
            &output,
            &image,
            0,
            existing_check_started.elapsed(),
            true,
            printer,
        )?;
        return Ok(());
    }

    if !image.store_path.is_empty() {
        return download_store_backed_image(args, &image, &output, printer).await;
    }

    prepare_partial_identity(&output, &image, args.no_resume, printer)?;
    let transfer = printer.transfer("Checking partial download", image.byte_size);
    let mut destination = SecureDestination::open(&output, args.no_resume, Some(&transfer))?;
    let mut resumed_from = destination.existing_len();
    let mut may_retry_without_partial = resumed_from > 0 && !args.no_resume;
    loop {
        let existing = destination.existing_len();
        if existing > image.byte_size {
            bail!("existing output is larger than the signed image size");
        }
        if existing < image.byte_size {
            transfer.phase("Downloading image");
            transfer.set_position(existing);
            download_image_bytes(args, &image, &output, &mut destination, &transfer).await?;
            destination.sync_all()?;
        }
        transfer.phase("Verifying SHA-256");
        let size = destination.current_len()?;
        if size != image.byte_size {
            bail!(
                "downloaded image size {size} does not match signed size {}",
                image.byte_size
            );
        }
        let actual = destination.final_sha256()?;
        if actual == image.sha256 {
            break;
        }

        destination.restart()?;
        if may_retry_without_partial {
            printer.warning(
                "resumed image failed SHA-256 verification; restarting the download from zero",
            );
            transfer.set_position(0);
            resumed_from = 0;
            may_retry_without_partial = false;
            continue;
        }
        bail!(
            "downloaded image SHA-256 mismatch: expected {}, got {actual}",
            image.sha256
        );
    }
    destination.commit()?;
    let elapsed = transfer.elapsed();
    transfer.finish();
    print_download_result(&output, &image, resumed_from, elapsed, false, printer)
}

/// Keeps Hub credentials on their exact origin for narinfo and NAR requests.
fn image_nar_engine(selection: &ImageSelectionArgs) -> Result<TransferEngine> {
    let config = TransferEngineConfig {
        // Narinfo may name an absolute URL. Origin matching protects that
        // request; disabling redirects also prevents credential forwarding.
        follow_http_redirects: selection.hub.is_none(),
        ..TransferEngineConfig::default()
    };
    let engine = TransferEngine::new(config);
    if let Some(hub) = &selection.hub {
        let origin = reqwest::Url::parse(hub)
            .context("invalid Hub URL")?
            .origin();
        if let Some(token) = hub_token(selection) {
            engine.auth().set(
                &origin.ascii_serialization(),
                Credential::Bearer {
                    token,
                    refresh: None,
                },
            );
        }
    }
    Ok(engine)
}

async fn download_store_backed_image(
    args: &ImageDownloadArgs,
    image: &SystemImage,
    output: &Path,
    printer: &Printer,
) -> Result<()> {
    if image.nar_hash.is_empty() || image.nar_size == 0 {
        bail!("image catalog returned an incomplete signed image store identity");
    }
    if image.cache_urls.is_empty() {
        bail!("image catalog returned no cache route for the selected image");
    }
    let mut cache_urls = Vec::with_capacity(image.cache_urls.len());
    for value in &image.cache_urls {
        if args.selection.hub.is_some() {
            let url = validate_cache_url(value)?;
            cache_urls.push(url.as_str().trim_end_matches('/').to_string());
        } else {
            // Portable registries retain APM's cache transports, including
            // plain HTTP and local file caches. The common pipeline verifies
            // every returned NAR against the signed registry identity.
            cache_urls.push(value.trim_end_matches('/').to_string());
        }
    }
    let (mirror_url, fallback_mirrors) = cache_urls
        .split_first()
        .map(|(first, rest)| (first.clone(), rest.to_vec()))
        .context("image catalog returned no usable cache route")?;

    prepare_partial_identity(output, image, args.no_resume, printer)?;
    let nar_cache = nar_cache_path(output)?;
    if args.no_resume && nar_cache.exists() {
        fs::remove_dir_all(&nar_cache)
            .with_context(|| format!("removing {}", nar_cache.display()))?;
    }
    let requests = [NarDownloadRequest {
        store_path: image.store_path.clone(),
        mirror_url,
        fallback_mirrors,
    }];
    let engine = Arc::new(image_nar_engine(&args.selection)?);
    let resolved = fetch_narinfos(Arc::clone(&engine), &requests, 1, printer).await?;
    let narinfo = &resolved
        .first()
        .context("image cache returned no narinfo")?
        .narinfo;
    if narinfo.store_path != image.store_path
        || aos_nar::verify::sha256_digest_hex(&narinfo.nar_hash)?
            != aos_nar::verify::sha256_digest_hex(&image.nar_hash)?
        || narinfo.nar_size != image.nar_size
    {
        bail!("cache narinfo disagrees with the signed image store identity");
    }

    let downloaded = download_nars_with_engine(engine, &resolved, &nar_cache, 1, printer).await?;
    let result = downloaded
        .first()
        .context("image cache returned no NAR download")?;
    verify_download_hash(&result.local_path, &result.download_hash)?;
    let compression = aos_nar::cache::NarCompression::parse(&result.compression)?;
    verify_nar_hash_with_compression(&result.local_path, &image.nar_hash, compression)
        .with_context(|| format!("verifying image NAR for {}", image.store_path))?;
    let started = Instant::now();
    let transfer = printer.transfer("Extracting verified image NAR", image.byte_size);
    let mut destination = SecureDestination::open(output, true, Some(&transfer))?;
    let sink = destination.take_sink(image.byte_size)?;
    let mut writer = ImageExtractionWriter {
        sink: sink.as_ref(),
        transfer: &transfer,
    };
    extract_regular_file_nar_with_compression(
        &result.local_path,
        &mut writer,
        image.byte_size,
        image.nar_size,
        compression,
    )?;
    destination.restore_sink(sink)?;
    destination.sync_all()?;
    let actual = destination.final_sha256()?;
    if actual != image.sha256 {
        bail!(
            "extracted image SHA-256 mismatch: expected {}, got {actual}",
            image.sha256
        );
    }
    destination.commit()?;
    transfer.finish();
    fs::remove_dir_all(&nar_cache)
        .with_context(|| format!("removing completed NAR cache {}", nar_cache.display()))?;
    print_download_result(output, image, 0, started.elapsed(), false, printer)
}

struct ImageExtractionWriter<'a> {
    sink: &'a SecureImageSink,
    transfer: &'a TransferProgress,
}

impl std::io::Write for ImageExtractionWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        TransferSink::write(self.sink, bytes).map_err(std::io::Error::other)?;
        self.transfer.inc(bytes.len() as u64);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        TransferSink::flush(self.sink).map_err(std::io::Error::other)
    }
}

pub(super) fn nar_cache_path(output: &Path) -> Result<PathBuf> {
    let partial = partial_path(output)?;
    let filename = partial
        .file_name()
        .context("partial image output must name a file")?;
    let mut cache = filename.to_os_string();
    cache.push(".nar-cache");
    Ok(partial.with_file_name(cache))
}

async fn download_image_bytes(
    args: &ImageDownloadArgs,
    image: &SystemImage,
    output: &Path,
    destination: &mut SecureDestination,
    transfer: &TransferProgress,
) -> Result<()> {
    let download_url = validate_download_url(&image.download_url)?;
    let hub_url = args
        .selection
        .hub
        .as_deref()
        .map(reqwest::Url::parse)
        .transpose()
        .context("invalid Hub URL")?;
    let mut config = TransferEngineConfig::default();
    config.pool.connect_timeout = Duration::from_secs(15);
    config.retry.max_attempts = args.retries.saturating_add(1).max(1);
    config.retry.initial_delay = RETRY_BASE_DELAY;
    config.retry.max_delay = Duration::from_secs(8);
    config.retry.backoff_factor = 2.0;
    config.retry.jitter = false;
    config.follow_http_redirects = false;
    let manager = TransferEngine::new(config);

    let sink = destination.take_sink(image.byte_size)?;
    let output_sink: Arc<dyn TransferSink> = sink.clone();
    let mut request = TransferRequest::get(download_url.as_str())
        .with_resume()
        .with_expected_size(image.byte_size)
        .with_maximum_bytes(image.byte_size);
    request.output = TransferOutput::Sink(output_sink);
    if hub_url
        .as_ref()
        .is_some_and(|hub| same_origin(hub, &download_url))
        && let Some(token) = hub_token(&args.selection)
    {
        request = request.with_header("Authorization", &format!("Bearer {token}"));
    }

    let observer = ImageTransferObserver { transfer };
    let result = {
        let execute = manager.execute_observed(request, &observer);
        tokio::pin!(execute);
        tokio::select! {
            result = &mut execute => result,
            signal = tokio::signal::ctrl_c() => {
                signal.context("installing image download interrupt handler")?;
                let partial = partial_path(output)?;
                Err(CliError::Interrupted {
                    message: format!(
                        "download paused at {}; partial saved at {}; run the same command to resume",
                        human_bytes(sink.position()?),
                        partial.display(),
                    ),
                }
                .into())
            }
        }
    };
    if result.is_err() {
        sink.sync_data()
            .context("syncing incomplete image download")?;
    }
    destination.restore_sink(sink)?;
    result.context("downloading image bytes")?;
    Ok(())
}

struct ImageTransferObserver<'a> {
    transfer: &'a TransferProgress,
}

impl TransferObserver for ImageTransferObserver<'_> {
    fn observe(&self, event: TransferEvent<'_>) {
        match event {
            TransferEvent::Started { resumed_bytes, .. } => {
                self.transfer.set_position(resumed_bytes);
            }
            TransferEvent::Progress {
                transferred_bytes, ..
            }
            | TransferEvent::Completed {
                transferred_bytes, ..
            } => self.transfer.set_position(transferred_bytes),
            TransferEvent::Retrying {
                attempt,
                delay,
                error,
                ..
            } => self.transfer.warning(&format!(
                "transfer interrupted ({error:#}); retrying in {}s (attempt {attempt})",
                delay.as_secs()
            )),
            TransferEvent::Verifying { .. } | TransferEvent::Failed { .. } => {}
        }
    }
}

pub(super) fn existing_final_matches(output: &Path, image: &SystemImage, printer: &Printer) -> Result<bool> {
    let metadata = match fs::symlink_metadata(output) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", output.display()));
        }
    };
    if !metadata.file_type().is_file() {
        bail!("final image destination exists and is not a regular file");
    }
    if metadata.len() != image.byte_size {
        bail!(
            "final image destination already exists but has size {}, expected {}; choose another --output or remove it explicitly",
            human_bytes(metadata.len()),
            human_bytes(image.byte_size),
        );
    }

    let progress = printer.transfer("Checking existing image", image.byte_size);
    let mut file = fs::File::open(output)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 128 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        progress.inc(count as u64);
    }
    let actual = format!("{:x}", hasher.finalize());
    progress.finish();
    if actual != image.sha256 {
        bail!(
            "final image destination already exists but its SHA-256 does not match; choose another --output or remove it explicitly"
        );
    }
    Ok(true)
}

fn print_download_summary(image: &SystemImage, output: &Path, printer: &Printer) -> Result<()> {
    if matches!(printer.mode(), OutputMode::Quiet | OutputMode::Json) {
        return Ok(());
    }
    printer.header(&format!("{} {}", image.package, image.release));
    printer.plain(&format!(
        "  {} · {} · {}",
        image.architecture,
        image.format,
        human_bytes(image.byte_size),
    ));
    printer.plain(&format!("  -> {}", absolute_path(output)?.display()));
    if image.boot_verification != "verified" {
        printer.warning(&format!(
            "boot payload is {}; review firmware trust policy before booting",
            image.boot_verification,
        ));
    }
    Ok(())
}

fn print_download_result(
    output: &Path,
    image: &SystemImage,
    resumed_from: u64,
    elapsed: Duration,
    already_present: bool,
    printer: &Printer,
) -> Result<()> {
    let path = absolute_path(output)?;
    if printer.json_if_active(&serde_json::json!({
        "status": if already_present { "already_downloaded" } else { "downloaded" },
        "path": path,
        "release": image.release,
        "byte_size": image.byte_size,
        "sha256": image.sha256,
        "store_path": image.store_path,
        "nar_hash": image.nar_hash,
        "nar_size": image.nar_size,
        "cache_urls": image.cache_urls,
        "verified": true,
        "resumed_from": resumed_from,
        "elapsed_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    })) {
        return Ok(());
    }
    let verb = if already_present {
        "Already downloaded"
    } else {
        "Downloaded"
    };
    printer.success(&format!(
        "{verb} {} · {} in {}",
        output.display(),
        human_bytes(image.byte_size),
        format_duration(elapsed),
    ));
    printer.plain(&format!(
        "  Verified release · sha256:{}...",
        &image.sha256[..12]
    ));
    println!("{}", path.display());
    Ok(())
}


pub(super) fn partial_path(output: &Path) -> Result<PathBuf> {
    let filename = output
        .file_name()
        .context("image output must name a file")?;
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let mut partial = OsString::from(".");
    partial.push(filename);
    partial.push(".aos-part");
    Ok(parent.join(partial))
}

pub(super) fn partial_identity_path(output: &Path) -> Result<PathBuf> {
    let partial = partial_path(output)?;
    let filename = partial
        .file_name()
        .context("partial image output must name a file")?;
    let mut identity = filename.to_os_string();
    identity.push(".json");
    Ok(partial.with_file_name(identity))
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PartialDownloadIdentity {
    schema_version: u32,
    package: String,
    release: String,
    architecture: String,
    format: String,
    byte_size: u64,
    sha256: String,
    #[serde(default)]
    store_path: String,
    #[serde(default)]
    nar_hash: String,
    #[serde(default)]
    nar_size: u64,
    #[serde(default)]
    cache_urls: Vec<String>,
}

impl From<&SystemImage> for PartialDownloadIdentity {
    fn from(image: &SystemImage) -> Self {
        Self {
            schema_version: 2,
            package: image.package.clone(),
            release: image.release.clone(),
            architecture: image.architecture.clone(),
            format: image.format.clone(),
            byte_size: image.byte_size,
            sha256: image.sha256.clone(),
            store_path: image.store_path.clone(),
            nar_hash: image.nar_hash.clone(),
            nar_size: image.nar_size,
            cache_urls: image.cache_urls.clone(),
        }
    }
}

pub(super) fn prepare_partial_identity(
    output: &Path,
    image: &SystemImage,
    restart: bool,
    printer: &Printer,
) -> Result<()> {
    let expected = PartialDownloadIdentity::from(image);
    let identity_path = partial_identity_path(output)?;
    let partial_exists = partial_path(output)?.exists();
    if let Some(found) = read_partial_identity(&identity_path)? {
        if found == expected && !restart {
            return Ok(());
        }
        if found != expected && !restart {
            bail!(
                "partial download belongs to {} {} ({}), but the selected image is {} {} ({}); choose another --output or restart with --no-resume",
                found.package,
                found.release,
                found.sha256.get(..12).unwrap_or(&found.sha256),
                expected.package,
                expected.release,
                expected.sha256.get(..12).unwrap_or(&expected.sha256),
            );
        }
        fs::remove_file(&identity_path)
            .with_context(|| format!("replacing {}", identity_path.display()))?;
    } else if partial_exists && !restart {
        printer.warning(
            "resuming a partial created by an older CLI; final size and SHA-256 will still be verified",
        );
    }

    let parent = identity_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating download identity in {}", parent.display()))?;
    serde_json::to_writer(temporary.as_file_mut(), &expected)
        .context("encoding partial download identity")?;
    use std::io::Write as _;
    temporary.as_file_mut().write_all(b"\n")?;
    temporary.as_file_mut().sync_all()?;
    temporary
        .persist_noclobber(&identity_path)
        .map_err(|error| error.error)
        .with_context(|| format!("installing {}", identity_path.display()))?;
    Ok(())
}

pub(super) fn read_partial_identity(path: &Path) -> Result<Option<PartialDownloadIdentity>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if !metadata.file_type().is_file() {
        bail!("partial download identity must be a regular non-symlink file");
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!("partial download identity must not be hard-linked");
    }
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding {}", path.display()))
        .map(Some)
}

pub(super) fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolving current directory")?
            .join(path))
    }
}

