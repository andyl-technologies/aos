//! Signed system-image discovery and resumable disk-byte downloads.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::CliError;
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{ActivityProgress, OutputMode, Printer, TransferProgress};
use aos_hub_client::hub::{HubClient, hub_rpc};
use aos_hub_client::hub_types::{ListImagesRequest, ResolveImageRequest, SystemImage};
use aos_nar::verify::{
    extract_regular_file_nar_with_compression, verify_download_hash,
    verify_nar_hash_with_compression,
};
use aos_package_manager::download::{
    DownloadRequest as NarDownloadRequest, default_engine as default_nar_engine, download_nars,
    fetch_narinfos,
};
use aos_transfer::{
    TransferEvent, TransferManager, TransferManagerConfig, TransferObserver, TransferOutput,
    TransferRequest, TransferSink,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cli::{ImageCommand, ImageDownloadArgs, ImageSelectionArgs};

mod registry;

const IMAGE_PAGE_SIZE: u32 = 1_000;
const MAX_IMAGE_RESULTS: usize = 100_000;
const MAX_IMAGE_PAGES: usize = 1_000;
const DEFAULT_DISCOVERY_RETRIES: u32 = 2;
const RETRY_BASE_DELAY: Duration = Duration::from_secs(1);

/// Runs an `aos image` command.
///
/// # Errors
///
/// Returns an error when selection, authentication, API decoding, local file
/// I/O, resume validation, or checksum verification fails.
pub async fn run(command: &ImageCommand, printer: &Printer) -> Result<()> {
    match command {
        ImageCommand::List(args) => {
            validate_selection(&args.selection)?;
            let activity = printer.activity(&format!(
                "Resolving images from {}",
                args.selection
                    .hub
                    .as_deref()
                    .unwrap_or(&args.selection.registry)
            ));
            let images = request_images(
                &args.selection,
                false,
                DEFAULT_DISCOVERY_RETRIES,
                &activity,
                printer,
            )
            .await?;
            activity.finish();
            if printer.json_if_active(&serde_json::to_value(&images)?) {
                return Ok(());
            }
            print_image_table(&images, printer);
            Ok(())
        }
        ImageCommand::Show(args) => {
            validate_selection(&args.selection)?;
            let activity = printer.activity(&format!(
                "Resolving image from {}",
                args.selection
                    .hub
                    .as_deref()
                    .unwrap_or(&args.selection.registry)
            ));
            let image = resolve_image(
                &args.selection,
                DEFAULT_DISCOVERY_RETRIES,
                &activity,
                printer,
            )
            .await?;
            activity.finish();
            if !printer.json_if_active(&serde_json::to_value(&image)?) {
                print_image_details(&image, printer);
            }
            Ok(())
        }
        ImageCommand::Download(args) => {
            validate_selection(&args.selection)?;
            if let Some(output) = args.output.as_deref() {
                validate_output_path(output)?;
            }
            download(args, printer).await
        }
    }
}

/// Validates user-supplied image selection arguments before network or registry access.
fn validate_selection(selection: &ImageSelectionArgs) -> Result<()> {
    if selection.registry.trim().is_empty() {
        return Err(CliError::invalid_argument("--registry must not be empty"));
    }
    if let Some(hub) = selection.hub.as_deref() {
        let token = hub_token(selection);
        reject_insecure_bearer(hub, token.as_deref())?;
    }
    for (flag, value) in [
        ("--package", selection.package.as_deref()),
        ("--release", selection.release.as_deref()),
        ("--channel", selection.channel.as_deref()),
        ("--architecture", selection.architecture.as_deref()),
        ("--format", selection.format.as_deref()),
    ] {
        if let Some(value) = value
            && value.trim().is_empty()
        {
            return Err(CliError::invalid_argument(format!(
                "{flag} must not be empty"
            )));
        }
    }
    if let Some(target) = selection.target.as_deref() {
        serde_json::from_value::<aos_registry_format::consumer::ImageTarget>(
            serde_json::Value::String(target.to_string()),
        )
        .map_err(|_| {
            CliError::invalid_argument(format!(
                "unsupported image --target '{target}' (expected one of: bare-metal, qemu-kvm, openstack, vmware, hyper-v)"
            ))
        })?;
    }
    Ok(())
}

/// Ensures an explicit `--output` path names a destination file.
fn validate_output_path(output: &Path) -> Result<()> {
    let has_file_name = output
        .file_name()
        .is_some_and(|name| name != OsStr::new(".") && name != OsStr::new(".."));
    if !has_file_name {
        return Err(CliError::invalid_argument(
            "image --output must name a file",
        ));
    }
    Ok(())
}

async fn request_images(
    selection: &ImageSelectionArgs,
    resolve: bool,
    retries: u32,
    activity: &ActivityProgress,
    printer: &Printer,
) -> Result<Vec<SystemImage>> {
    if selection.hub.is_none() {
        return registry::images(selection, resolve, printer).await;
    }
    let mut attempt = 0_u32;
    loop {
        match request_images_once(selection, resolve).await {
            Ok(images) => return Ok(images),
            Err(error) if attempt < retries => {
                attempt += 1;
                let exponent = attempt.saturating_sub(1).min(3);
                let delay = RETRY_BASE_DELAY.saturating_mul(2_u32.pow(exponent));
                activity.warning(&format!(
                    "image catalog request failed ({error:#}); retrying in {}s (attempt {}/{})",
                    delay.as_secs(),
                    attempt + 1,
                    retries + 1,
                ));
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Reads ambient credentials only after the caller selected Hub discovery.
fn hub_token(selection: &ImageSelectionArgs) -> Option<String> {
    selection.hub.as_ref()?;
    resolve_hub_token(
        selection.token.as_deref(),
        std::env::var("AOS_HUB_TOKEN").ok().as_deref(),
        std::env::var("AOS_TOKEN").ok().as_deref(),
    )
}

fn resolve_hub_token(
    explicit: Option<&str>,
    hub_env: Option<&str>,
    legacy_env: Option<&str>,
) -> Option<String> {
    [explicit, hub_env, legacy_env]
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty())
        .map(str::to_owned)
}

async fn request_images_once(
    selection: &ImageSelectionArgs,
    resolve: bool,
) -> Result<Vec<SystemImage>> {
    let hub = selection
        .hub
        .as_deref()
        .context("Hub image selection requires an origin")?;
    let token = hub_token(selection);
    reject_insecure_bearer(hub, token.as_deref())?;
    let client = match token.as_deref() {
        Some(token) => HubClient::connect_with_token(hub, token)?,
        None => HubClient::connect_anonymous(hub)?,
    };
    if resolve {
        let response = client
            .call_topology(
                hub_rpc::ResolveImage,
                &ResolveImageRequest {
                    slug: selection.registry.clone(),
                    release: selection.release.clone().unwrap_or_default(),
                    channel: selection.channel.clone().unwrap_or_default(),
                    architecture: selection.architecture.clone().unwrap_or_default(),
                    format: selection.format.clone().unwrap_or_default(),
                    target: selection.target.clone().unwrap_or_default(),
                    package: selection.package.clone().unwrap_or_default(),
                },
            )
            .await?;
        Ok(vec![
            response.image.context("Hub returned no resolved image")?,
        ])
    } else {
        let mut pagination = ImagePagination::default();
        let mut page_token = String::new();
        loop {
            let response = client
                .call_topology(
                    hub_rpc::ListImages,
                    &ListImagesRequest {
                        slug: selection.registry.clone(),
                        release: selection.release.clone().unwrap_or_default(),
                        channel: selection.channel.clone().unwrap_or_default(),
                        architecture: selection.architecture.clone().unwrap_or_default(),
                        format: selection.format.clone().unwrap_or_default(),
                        target: selection.target.clone().unwrap_or_default(),
                        page_size: IMAGE_PAGE_SIZE,
                        page_token,
                        package: selection.package.clone().unwrap_or_default(),
                    },
                )
                .await?;
            match pagination.accept(response.images, response.next_page_token)? {
                Some(next) => page_token = next,
                None => return Ok(pagination.images),
            }
        }
    }
}

#[derive(Default)]
struct ImagePagination {
    images: Vec<SystemImage>,
    seen_tokens: BTreeSet<String>,
    pages: usize,
}

impl ImagePagination {
    fn accept(
        &mut self,
        page: Vec<SystemImage>,
        next_page_token: String,
    ) -> Result<Option<String>> {
        self.pages = self
            .pages
            .checked_add(1)
            .context("image page count overflow")?;
        if self.pages > MAX_IMAGE_PAGES {
            bail!("Hub image listing exceeded the {MAX_IMAGE_PAGES} page safety limit");
        }
        let total = self
            .images
            .len()
            .checked_add(page.len())
            .context("image result count overflow")?;
        if total > MAX_IMAGE_RESULTS {
            bail!("Hub image listing exceeded the {MAX_IMAGE_RESULTS} result safety limit");
        }
        if page.is_empty() && !next_page_token.is_empty() {
            bail!("Hub returned an empty non-terminal image page");
        }
        self.images.extend(page);
        if next_page_token.is_empty() {
            return Ok(None);
        }
        if !self.seen_tokens.insert(next_page_token.clone()) {
            bail!("Hub repeated an image page token");
        }
        Ok(Some(next_page_token))
    }
}

async fn resolve_image(
    selection: &ImageSelectionArgs,
    retries: u32,
    activity: &ActivityProgress,
    printer: &Printer,
) -> Result<SystemImage> {
    let mut images = request_images(selection, true, retries, activity, printer).await?;
    images
        .pop()
        .context("no image matches the selected registry and filters")
}

async fn download(args: &ImageDownloadArgs, printer: &Printer) -> Result<()> {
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
    let engine = Arc::new(default_nar_engine());
    let resolved = fetch_narinfos(engine, &requests, 1, printer).await?;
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

    let downloaded = download_nars(&resolved, &nar_cache, 1, printer).await?;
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

fn nar_cache_path(output: &Path) -> Result<PathBuf> {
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
    let mut config = TransferManagerConfig::default();
    config.pool.connect_timeout = Duration::from_secs(15);
    config.retry.max_attempts = args.retries.saturating_add(1).max(1);
    config.retry.initial_delay = RETRY_BASE_DELAY;
    config.retry.max_delay = Duration::from_secs(8);
    config.retry.backoff_factor = 2.0;
    config.retry.jitter = false;
    config.follow_http_redirects = false;
    let manager = TransferManager::new(config);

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

fn existing_final_matches(output: &Path, image: &SystemImage, printer: &Printer) -> Result<bool> {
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

fn print_image_table(images: &[SystemImage], printer: &Printer) {
    printer.header(&format!(
        "{:<20} {:<8} {:<7} {:<24} {:>10}  {:<12} {:<10}",
        "RELEASE", "ARCH", "FORMAT", "TARGETS", "SIZE", "VERIFICATION", "BOOT"
    ));
    for image in images {
        printer.plain(&format!(
            "{:<20} {:<8} {:<7} {:<24} {:>10}  {:<12} {:<10}",
            image.release,
            image.architecture,
            image.format,
            image.compatible_targets.join(","),
            human_bytes(image.byte_size),
            image.release_verification,
            image.boot_verification,
        ));
    }
}

fn print_image_details(image: &SystemImage, printer: &Printer) {
    printer.header(&format!("{} {}", image.package, image.release));
    printer.kv("Architecture", &image.architecture);
    printer.kv("Format", &image.format);
    printer.kv("Targets", &image.compatible_targets.join(", "));
    printer.kv("Download size", &human_bytes(image.byte_size));
    printer.kv("Release signature", &image.release_verification);
    printer.kv("Boot payload", &image.boot_verification);
    printer.kv("SHA-256", &image.sha256);
    if !image.store_path.is_empty() {
        printer.kv("Store path", &image.store_path);
        printer.kv("NAR hash", &image.nar_hash);
        printer.kv("NAR size", &human_bytes(image.nar_size));
        if let Some(cache) = image.cache_urls.first() {
            printer.kv("Cache", cache);
        }
    }
    printer.kv("Filename", &image.filename);
}

fn partial_path(output: &Path) -> Result<PathBuf> {
    let filename = output
        .file_name()
        .context("image output must name a file")?;
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let mut partial = OsString::from(".");
    partial.push(filename);
    partial.push(".aos-part");
    Ok(parent.join(partial))
}

fn partial_identity_path(output: &Path) -> Result<PathBuf> {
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
struct PartialDownloadIdentity {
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

fn prepare_partial_identity(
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

fn read_partial_identity(path: &Path) -> Result<Option<PartialDownloadIdentity>> {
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

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolving current directory")?
            .join(path))
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn format_duration(duration: Duration) -> String {
    if duration < Duration::from_secs(1) {
        format!("{}ms", duration.as_millis())
    } else {
        format!("{:.1}s", duration.as_secs_f64())
    }
}

/// Descriptor-relative destination state for resumable, atomic downloads.
struct SecureDestination {
    directory: fs::File,
    final_name: OsString,
    partial_name: OsString,
    identity_name: OsString,
    file: Option<fs::File>,
    hasher: Option<Sha256>,
    existing: u64,
    partial_identity: DestinationIdentity,
}

/// Replayable writer backed by an already-validated destination descriptor.
struct SecureImageSink {
    file: Mutex<fs::File>,
    hasher: Mutex<Sha256>,
    expected_size: u64,
}

impl SecureImageSink {
    fn sync_data(&self) -> Result<()> {
        self.file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?
            .sync_data()?;
        Ok(())
    }
}

impl TransferSink for SecureImageSink {
    fn position(&self) -> Result<u64> {
        Ok(self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?
            .metadata()?
            .len())
    }

    fn write(&self, bytes: &[u8]) -> Result<()> {
        let mut file = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?;
        let new_size = file
            .metadata()?
            .len()
            .checked_add(bytes.len() as u64)
            .context("image response byte count overflow")?;
        anyhow::ensure!(
            new_size <= self.expected_size,
            "image response exceeded the signed byte size"
        );
        let mut hasher = self
            .hasher
            .lock()
            .map_err(|_| anyhow::anyhow!("image hash lock was poisoned"))?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let written = file.write(remaining)?;
            if written == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            hasher.update(&remaining[..written]);
            remaining = &remaining[written..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.file
            .lock()
            .map_err(|_| anyhow::anyhow!("image destination lock was poisoned"))?
            .flush()?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DestinationIdentity {
    len: u64,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    links: u64,
}

impl SecureDestination {
    fn open(output: &Path, restart: bool, progress: Option<&TransferProgress>) -> Result<Self> {
        let final_name = output
            .file_name()
            .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
            .context("image output must name a file")?
            .to_os_string();
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = fs::File::from(
            rustix::fs::open(
                parent,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("opening output directory {}", parent.display()))?,
        );
        let mut partial_name = OsString::from(".");
        partial_name.push(&final_name);
        partial_name.push(".aos-part");
        let mut identity_name = partial_name.clone();
        identity_name.push(".json");

        if open_regular_at(&directory, &final_name, false)?.is_some() {
            bail!(
                "final image destination already exists; remove it explicitly before downloading"
            );
        }
        let mut file = if restart {
            open_regular_at(&directory, &partial_name, true)?
                .context("creating resumable image output")?
        } else {
            match open_regular_at(&directory, &partial_name, false)? {
                Some(file) => file,
                None => open_regular_at(&directory, &partial_name, true)?
                    .context("creating resumable image output")?,
            }
        };
        let existing = file.metadata()?.len();
        let partial_identity = destination_identity(&file.metadata()?)?;
        let mut hasher = Sha256::new();
        if !restart {
            file.seek(SeekFrom::Start(0))?;
            let mut buffer = [0_u8; 128 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
                if let Some(progress) = progress {
                    progress.inc(count as u64);
                }
            }
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            directory,
            final_name,
            partial_name,
            identity_name,
            file: Some(file),
            hasher: Some(hasher),
            existing: if restart { 0 } else { existing },
            partial_identity,
        })
    }

    fn existing_len(&self) -> u64 {
        self.existing
    }

    fn take_sink(&mut self, expected_size: u64) -> Result<Arc<SecureImageSink>> {
        let file = self
            .file
            .as_ref()
            .context("image destination descriptor is unavailable")?
            .try_clone()
            .context("cloning image destination descriptor")?;
        let hasher = self
            .hasher
            .take()
            .context("image destination hash state is unavailable")?;
        Ok(Arc::new(SecureImageSink {
            file: Mutex::new(file),
            hasher: Mutex::new(hasher),
            expected_size,
        }))
    }

    fn restore_sink(&mut self, sink: Arc<SecureImageSink>) -> Result<()> {
        let sink = Arc::try_unwrap(sink)
            .map_err(|_| anyhow::anyhow!("image transfer retained its destination sink"))?;
        self.hasher = Some(
            sink.hasher
                .into_inner()
                .map_err(|_| anyhow::anyhow!("image hash lock was poisoned"))?,
        );
        Ok(())
    }

    fn sync_all(&self) -> Result<()> {
        self.file
            .as_ref()
            .context("image destination descriptor is unavailable")?
            .sync_all()?;
        Ok(())
    }

    fn current_len(&self) -> Result<u64> {
        Ok(self
            .file
            .as_ref()
            .context("image destination descriptor is unavailable")?
            .metadata()?
            .len())
    }

    fn final_sha256(&mut self) -> Result<String> {
        let digest = self
            .hasher
            .take()
            .context("image destination has already been verified")?
            .finalize();
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Clears invalid bytes through the retained descriptor for a clean retry.
    fn restart(&mut self) -> Result<()> {
        let file = self
            .file
            .as_mut()
            .context("image destination descriptor is unavailable")?;
        let retained = destination_identity(&file.metadata()?)?;
        if retained.device_inode() != self.partial_identity.device_inode()
            || !retained.single_link()
        {
            bail!("resumable image output identity changed before restart");
        }
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.sync_data()?;
        self.hasher = Some(Sha256::new());
        self.existing = 0;
        self.partial_identity = destination_identity(&file.metadata()?)?;
        Ok(())
    }

    fn commit(self) -> Result<()> {
        self.commit_with_hook(|| {})
    }

    #[cfg(target_os = "linux")]
    fn commit_with_hook(mut self, after_descriptor_link: impl FnOnce()) -> Result<()> {
        let file = self
            .file
            .take()
            .context("image destination descriptor is unavailable")?;
        file.sync_all()?;
        let retained = destination_identity(&file.metadata()?)?;
        if retained.device_inode() != self.partial_identity.device_inode()
            || !retained.single_link()
        {
            bail!("resumable image output identity changed before finalization");
        }

        let staging_name = descriptor_link_at(&self.directory, &file)?;
        let result = (|| {
            let linked = open_regular_at_allow_links(&self.directory, &staging_name)?
                .context("verified image descriptor link disappeared before finalization")?;
            let linked_identity = destination_identity_allow_links(&linked.metadata()?);
            if linked_identity.device_inode() != retained.device_inode()
                || linked_identity.links != 2
            {
                bail!("verified image descriptor link has an unexpected identity");
            }

            after_descriptor_link();
            let named = open_regular_at_allow_links(&self.directory, &self.partial_name)?
                .context("resumable image output name changed during finalization")?;
            let named_identity = destination_identity_allow_links(&named.metadata()?);
            if named_identity.device_inode() != retained.device_inode() || named_identity.links != 2
            {
                bail!("resumable image output name changed during finalization");
            }
            rustix::fs::unlinkat(
                &self.directory,
                &self.partial_name,
                rustix::fs::AtFlags::empty(),
            )
            .context("removing the verified resumable image name")?;
            if destination_identity_allow_links(&file.metadata()?).links != 1 {
                bail!("verified image acquired an unexpected hard link");
            }
            if open_regular_at(&self.directory, &self.final_name, false)?.is_some() {
                bail!("final image destination appeared during download");
            }
            rustix::fs::renameat_with(
                &self.directory,
                &staging_name,
                &self.directory,
                &self.final_name,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .context("atomically finalizing verified image download")?;

            let installed = open_regular_at_allow_links(&self.directory, &self.final_name)?
                .context("final image destination disappeared after finalization")?;
            let installed_identity = destination_identity_allow_links(&installed.metadata()?);
            if installed_identity.device_inode() != retained.device_inode() {
                bail!("final image destination does not identify the verified descriptor");
            }
            if installed_identity.links != 1 {
                rustix::fs::unlinkat(
                    &self.directory,
                    &self.final_name,
                    rustix::fs::AtFlags::empty(),
                )
                .context("removing a hard-linked finalized image")?;
                bail!("final image acquired an unexpected hard link");
            }
            let _ = rustix::fs::unlinkat(
                &self.directory,
                &self.identity_name,
                rustix::fs::AtFlags::empty(),
            );
            Ok(())
        })();
        if result.is_err() {
            let _ =
                rustix::fs::unlinkat(&self.directory, &staging_name, rustix::fs::AtFlags::empty());
        }
        result?;
        rustix::fs::fsync(&self.directory).context("syncing image output directory")?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[cfg(target_vendor = "apple")]
    fn commit_with_hook(mut self, after_verified_link: impl FnOnce()) -> Result<()> {
        let file = self
            .file
            .take()
            .context("image destination descriptor is unavailable")?;
        file.sync_all()?;
        let retained = destination_identity(&file.metadata()?)?;
        if retained.device_inode() != self.partial_identity.device_inode()
            || !retained.single_link()
        {
            bail!("resumable image output identity changed before finalization");
        }

        // Darwin has atomic RENAME_EXCL but no Linux-style AT_EMPTY_PATH link.
        // Pin the partial name with a hard link, then prove that link identifies
        // the already-verified open descriptor before it can become final.
        let staging_name = verified_named_link_at(&self.directory, &self.partial_name)?;
        let result = (|| {
            let linked = open_regular_at_allow_links(&self.directory, &staging_name)?
                .context("verified image link disappeared before finalization")?;
            let linked_identity = destination_identity_allow_links(&linked.metadata()?);
            let retained_identity = destination_identity_allow_links(&file.metadata()?);
            if linked_identity.device_inode() != retained.device_inode()
                || retained_identity.device_inode() != retained.device_inode()
                || linked_identity.links != 2
                || retained_identity.links != 2
            {
                bail!("verified image link does not identify the retained descriptor");
            }

            after_verified_link();
            let named = open_regular_at_allow_links(&self.directory, &self.partial_name)?
                .context("resumable image output name changed during finalization")?;
            let named_identity = destination_identity_allow_links(&named.metadata()?);
            if named_identity.device_inode() != retained.device_inode() || named_identity.links != 2
            {
                bail!("resumable image output name changed during finalization");
            }
            rustix::fs::unlinkat(
                &self.directory,
                &self.partial_name,
                rustix::fs::AtFlags::empty(),
            )
            .context("removing the verified resumable image name")?;
            if destination_identity_allow_links(&file.metadata()?).links != 1 {
                bail!("verified image acquired an unexpected hard link");
            }
            if open_regular_at(&self.directory, &self.final_name, false)?.is_some() {
                bail!("final image destination appeared during download");
            }
            rustix::fs::renameat_with(
                &self.directory,
                &staging_name,
                &self.directory,
                &self.final_name,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .context("atomically finalizing verified image download")?;

            let installed = open_regular_at_allow_links(&self.directory, &self.final_name)?
                .context("final image destination disappeared after finalization")?;
            let installed_identity = destination_identity_allow_links(&installed.metadata()?);
            if installed_identity.device_inode() != retained.device_inode() {
                bail!("final image destination does not identify the verified descriptor");
            }
            if installed_identity.links != 1 {
                rustix::fs::unlinkat(
                    &self.directory,
                    &self.final_name,
                    rustix::fs::AtFlags::empty(),
                )
                .context("removing a hard-linked finalized image")?;
                bail!("final image acquired an unexpected hard link");
            }
            let _ = rustix::fs::unlinkat(
                &self.directory,
                &self.identity_name,
                rustix::fs::AtFlags::empty(),
            );
            Ok(())
        })();
        if result.is_err() {
            let _ =
                rustix::fs::unlinkat(&self.directory, &staging_name, rustix::fs::AtFlags::empty());
        }
        result?;
        rustix::fs::fsync(&self.directory).context("syncing image output directory")?;
        Ok(())
    }

    #[cfg(all(not(target_os = "linux"), not(target_vendor = "apple")))]
    fn commit_with_hook(self, _after_descriptor_link: impl FnOnce()) -> Result<()> {
        bail!("secure image finalization is unsupported on this operating system")
    }
}

#[cfg(target_os = "linux")]
fn descriptor_link_at(directory: &fs::File, file: &fs::File) -> Result<OsString> {
    static NEXT_LINK: AtomicU64 = AtomicU64::new(0);

    let descriptor_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    for _ in 0..32 {
        let sequence = NEXT_LINK.fetch_add(1, Ordering::Relaxed);
        let staging_name = OsString::from(format!(
            ".aos-image-commit-{}-{sequence}",
            std::process::id()
        ));
        match rustix::fs::linkat(
            rustix::fs::CWD,
            descriptor_path.as_str(),
            directory,
            &staging_name,
            rustix::fs::AtFlags::SYMLINK_FOLLOW,
        ) {
            Ok(()) => return Ok(staging_name),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error)
                    .context("linking the verified image descriptor for finalization");
            }
        }
    }
    bail!("could not allocate a unique verified image finalization name")
}

#[cfg(target_vendor = "apple")]
fn verified_named_link_at(directory: &fs::File, partial_name: &OsStr) -> Result<OsString> {
    static NEXT_LINK: AtomicU64 = AtomicU64::new(0);

    for _ in 0..32 {
        let sequence = NEXT_LINK.fetch_add(1, Ordering::Relaxed);
        let staging_name = OsString::from(format!(
            ".aos-image-commit-{}-{sequence}",
            std::process::id()
        ));
        match rustix::fs::linkat(
            directory,
            partial_name,
            directory,
            &staging_name,
            rustix::fs::AtFlags::empty(),
        ) {
            Ok(()) => return Ok(staging_name),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).context("pinning the verified image name for finalization");
            }
        }
    }
    bail!("could not allocate a unique verified image finalization name")
}

fn destination_identity(metadata: &fs::Metadata) -> Result<DestinationIdentity> {
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!("download output must not be hard-linked");
    }
    Ok(DestinationIdentity {
        len: metadata.len(),
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        links: metadata.nlink(),
    })
}

fn destination_identity_allow_links(metadata: &fs::Metadata) -> DestinationIdentity {
    DestinationIdentity {
        len: metadata.len(),
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        links: metadata.nlink(),
    }
}

impl DestinationIdentity {
    #[cfg(unix)]
    fn device_inode(self) -> (u64, u64) {
        (self.device, self.inode)
    }

    #[cfg(not(unix))]
    fn device_inode(self) -> u64 {
        self.len
    }

    #[cfg(unix)]
    fn single_link(self) -> bool {
        self.links == 1
    }

    #[cfg(not(unix))]
    fn single_link(self) -> bool {
        true
    }
}

fn open_regular_at(directory: &fs::File, name: &OsStr, truncate: bool) -> Result<Option<fs::File>> {
    let mut flags =
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW;
    if truncate {
        flags |= rustix::fs::OFlags::CREATE | rustix::fs::OFlags::TRUNC;
    }
    let descriptor = match rustix::fs::openat(
        directory,
        name,
        flags,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) if !truncate => return Ok(None),
        Err(error) => return Err(error).context("opening image output without symlink traversal"),
    };
    let file = fs::File::from(descriptor);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("download output must be a regular non-symlink file");
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!("download output must not be hard-linked");
    }
    Ok(Some(file))
}

fn open_regular_at_allow_links(directory: &fs::File, name: &OsStr) -> Result<Option<fs::File>> {
    let descriptor = match rustix::fs::openat(
        directory,
        name,
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => {
            return Err(error).context("opening linked image output without symlink traversal");
        }
    };
    let file = fs::File::from(descriptor);
    if !file.metadata()?.is_file() {
        bail!("download output must be a regular non-symlink file");
    }
    Ok(Some(file))
}

fn validate_filename(filename: &str) -> Result<()> {
    if filename.is_empty()
        || filename.len() > 128
        || !filename.is_ascii()
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !filename
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || filename.contains("..")
    {
        bail!("Hub returned an unsafe image filename");
    }
    Ok(())
}

fn validate_sha256(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("Hub returned an invalid image SHA-256");
    }
    Ok(())
}

fn validate_download_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("Hub returned an invalid image download URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("Hub returned an unsafe image download URL");
    }
    Ok(url)
}

fn validate_cache_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("Hub returned an invalid image cache URL")?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    };
    if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Hub returned an unsafe image cache URL");
    }
    Ok(url)
}

fn same_origin(left: &reqwest::Url, right: &reqwest::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn reject_insecure_bearer(hub: &str, token: Option<&str>) -> Result<()> {
    let url = reqwest::Url::parse(hub)
        .map_err(|err| CliError::invalid_argument(format!("invalid Hub URL '{hub}': {err}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(CliError::invalid_argument(format!(
            "invalid Hub URL '{hub}': expected an http(s) URL with a host"
        )));
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    };
    if token.is_some() && url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(CliError::invalid_argument(
            "refusing to send an image bearer token over non-HTTPS, non-loopback Hub transport",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_pagination_collects_every_page() {
        let mut pagination = ImagePagination::default();
        let mut first = SystemImage::default();
        first.filename = "first.raw".into();
        let mut second = SystemImage::default();
        second.filename = "second.qcow2".into();

        assert_eq!(
            pagination.accept(vec![first], "page-2".into()).unwrap(),
            Some("page-2".into())
        );
        assert_eq!(
            pagination.accept(vec![second], String::new()).unwrap(),
            None
        );
        assert_eq!(
            pagination
                .images
                .iter()
                .map(|image| image.filename.as_str())
                .collect::<Vec<_>>(),
            ["first.raw", "second.qcow2"]
        );
    }

    #[test]
    fn image_pagination_rejects_repeated_tokens_and_empty_middle_pages() {
        let mut repeated = ImagePagination::default();
        assert_eq!(
            repeated
                .accept(vec![SystemImage::default()], "again".into())
                .unwrap(),
            Some("again".into())
        );
        assert!(
            repeated
                .accept(vec![SystemImage::default()], "again".into())
                .is_err()
        );

        let mut empty = ImagePagination::default();
        assert!(empty.accept(Vec::new(), "next".into()).is_err());
    }

    #[test]
    fn filename_policy_is_portable_and_header_safe() {
        assert!(validate_filename("aos-server.qcow2").is_ok());
        for filename in [
            "../server.img",
            "server/image.img",
            "server\".img",
            "a..img",
        ] {
            assert!(validate_filename(filename).is_err());
        }
    }

    #[test]
    fn bearer_auth_is_scoped_to_the_hub_origin() {
        let hub = reqwest::Url::parse("https://hub.example/base/").unwrap();
        let proxied = reqwest::Url::parse("https://hub.example/images/object").unwrap();
        let storage = reqwest::Url::parse("https://storage.example/images/object").unwrap();
        assert!(same_origin(&hub, &proxied));
        assert!(!same_origin(&hub, &storage));
        assert!(reject_insecure_bearer("http://hub.example", Some("secret")).is_err());
        assert!(reject_insecure_bearer("http://localhost:8420", Some("secret")).is_err());
        assert!(reject_insecure_bearer("http://127.0.0.1:8420", Some("secret")).is_ok());
        assert!(reject_insecure_bearer("http://[::1]:8420", Some("secret")).is_ok());
        assert!(reject_insecure_bearer("https://hub.example", Some("secret")).is_ok());
    }

    #[test]
    fn download_url_rejects_embedded_credentials_and_fragments() {
        assert!(validate_download_url("https://images.example/object?signature=ok").is_ok());
        assert!(validate_download_url("https://token@images.example/object").is_err());
        assert!(validate_download_url("https://images.example/object#fragment").is_err());
    }

    #[test]
    fn partial_identity_prevents_cross_release_resume() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let printer = Printer::new(0, true, false);
        let mut first = SystemImage {
            package: "aos".into(),
            release: "1.0.0".into(),
            architecture: "x86_64".into(),
            format: "qcow2".into(),
            byte_size: 1024,
            sha256: "a".repeat(64),
            ..SystemImage::default()
        };
        prepare_partial_identity(&output, &first, false, &printer).unwrap();
        fs::write(partial_path(&output).unwrap(), b"partial").unwrap();

        first.release = "1.0.1".into();
        first.sha256 = "b".repeat(64);
        let error = prepare_partial_identity(&output, &first, false, &printer).unwrap_err();
        assert!(error.to_string().contains("belongs to aos 1.0.0"));

        prepare_partial_identity(&output, &first, true, &printer).unwrap();
        assert_eq!(
            read_partial_identity(&partial_identity_path(&output).unwrap())
                .unwrap()
                .unwrap(),
            PartialDownloadIdentity::from(&first),
        );
    }

    #[test]
    fn partial_identity_rejects_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let identity = partial_identity_path(&output).unwrap();
        let target = temp.path().join("target");
        fs::write(&target, b"{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &identity).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &identity).unwrap();

        assert!(read_partial_identity(&identity).is_err());
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn atomic_finalize_installs_one_verified_inode_without_overwrite() {
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let mut destination = SecureDestination::open(&output, true, None).unwrap();
        destination
            .file
            .as_mut()
            .unwrap()
            .write_all(b"disk")
            .unwrap();
        destination.commit().unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"disk");
        assert!(!temp.path().join(".disk.img.aos-part").exists());
        assert_eq!(std::fs::metadata(&output).unwrap().nlink(), 1);
    }

    #[test]
    fn secure_destination_restart_clears_bytes_and_hash_state() {
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let mut destination = SecureDestination::open(&output, true, None).unwrap();
        destination
            .file
            .as_mut()
            .unwrap()
            .write_all(b"corrupt prefix")
            .unwrap();
        destination
            .hasher
            .as_mut()
            .unwrap()
            .update(b"corrupt prefix");

        destination.restart().unwrap();

        assert_eq!(destination.existing_len(), 0);
        assert_eq!(destination.current_len().unwrap(), 0);
        assert_eq!(
            destination.final_sha256().unwrap(),
            format!("{:x}", Sha256::digest([]))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_finalize_rejects_early_name_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let destination = SecureDestination::open(&output, true, None).unwrap();
        let partial = temp.path().join(".disk.img.aos-part");
        let displaced = temp.path().join("displaced");
        std::fs::rename(&partial, &displaced).unwrap();
        std::fs::write(&partial, b"replacement").unwrap();
        assert!(destination.commit().is_err());
        assert!(!output.exists());
        assert_eq!(std::fs::read(&partial).unwrap(), b"replacement");
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn atomic_finalize_rejects_replacement_after_verified_link() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let destination = SecureDestination::open(&output, true, None).unwrap();
        let partial = temp.path().join(".disk.img.aos-part");
        let displaced = temp.path().join("displaced");
        assert!(
            destination
                .commit_with_hook(|| {
                    std::fs::rename(&partial, &displaced).unwrap();
                    std::fs::write(&partial, b"replacement").unwrap();
                })
                .is_err()
        );
        assert!(!output.exists());
        assert_eq!(std::fs::read(&partial).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_finalize_rejects_hardlinked_partial() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("disk.img");
        let destination = SecureDestination::open(&output, true, None).unwrap();
        std::fs::hard_link(
            temp.path().join(".disk.img.aos-part"),
            temp.path().join("alias"),
        )
        .unwrap();
        assert!(destination.commit().is_err());
        assert!(!output.exists());
    }

    #[test]
    fn resolve_hub_token_prefers_non_empty_explicit_then_hub_then_legacy() {
        assert_eq!(
            resolve_hub_token(Some("cli-tok"), Some("hub-tok"), Some("legacy-tok")),
            Some("cli-tok".to_string())
        );
        assert_eq!(
            resolve_hub_token(Some(""), Some("hub-tok"), Some("legacy-tok")),
            Some("hub-tok".to_string())
        );
        assert_eq!(
            resolve_hub_token(None, Some(""), Some("legacy-tok")),
            Some("legacy-tok".to_string())
        );
        assert_eq!(resolve_hub_token(Some(""), Some(""), Some("")), None);
    }
}
