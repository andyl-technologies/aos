//! `aos cache` — the binary cache client (push, pull, prefetch, list).
//!
//! A thin dispatcher: it resolves the cache backend from the `--to` /
//! `--from` URL (`file://`, `http://`, `s3://`, `sftp://`), converts the
//! shared authentication and transfer flags into
//! `aos_nix_cache::backend::{AuthOptions, TransferOptions}`, and hands off to
//! the matching `aos_nix_cache::run_*` function, which does the actual closure
//! computation and transfers.

use std::time::Duration;

use anyhow::Result;

use aos_cli_ui::output::{ItemProgress, Printer};
use aos_nix_cache::backend::{self, AuthOptions, TransferOptions};
use aos_nix_cache::{CacheReporter, ItemCounter, bandwidth};
use aos_registry_format::consumer::validate_platform_name;

use crate::cli::{CacheAuthArgs, CacheCmd, DirectUploadArgs};
use crate::error::CliError;

/// Adapts [`Printer`] to the presentation-neutral [`CacheReporter`] trait.
struct PrinterCacheReporter<'a>(&'a Printer);

struct PrinterItemCounter(ItemProgress);

impl ItemCounter for PrinterItemCounter {
    fn inc(&self, delta: u64) {
        self.0.inc(delta);
    }

    fn finish_and_clear(&self) {
        self.0.finish_and_clear();
    }
}

impl CacheReporter for PrinterCacheReporter<'_> {
    fn header(&self, message: &str) {
        self.0.header(message);
    }

    fn info(&self, message: &str) {
        self.0.info(message);
    }

    fn success(&self, message: &str) {
        self.0.success(message);
    }

    fn warning(&self, message: &str) {
        self.0.warning(message);
    }

    fn plain(&self, message: &str) {
        self.0.plain(message);
    }

    fn items(&self, label: &str, total: u64) -> Box<dyn ItemCounter> {
        Box::new(PrinterItemCounter(self.0.items(label, total)))
    }
}

/// Entry point for `aos cache <subcommand>`.
///
/// # Errors
///
/// Returns an error if any transfer option fails validation, if the cache URL
/// cannot be resolved to a backend, or if the delegated `aos-nix-cache`
/// operation fails (evaluation, transfer, or authentication).
pub async fn run(printer: &Printer, cmd: &CacheCmd) -> Result<()> {
    let reporter = PrinterCacheReporter(printer);
    match cmd {
        CacheCmd::Push {
            installables,
            to,
            file,
            attr,
            expr,
            target,
            jobs,
            max_bandwidth,
            batch_threshold,
            chunk_size,
            buffer_size,
            connect_timeout,
            min_speed,
            compression,
            compression_level,
            dry_run,
            direct_upload,
            auth,
        } => {
            validate_target(target.as_deref())?;
            validate_cache_url(to)?;
            validate_jobs(*jobs)?;
            validate_max_bandwidth(max_bandwidth.as_deref())?;
            validate_batch_threshold(batch_threshold)?;
            validate_compression(compression.as_deref())?;
            let auth_opts = auth_from_args(auth, Some(direct_upload));
            let transfer_opts =
                parse_transfer_options(Some(chunk_size), buffer_size, *connect_timeout, min_speed)?;
            let backend = backend::from_url_with_options(to, &auth_opts, &transfer_opts).await?;
            let request = aos_nix_cache::PushRequest {
                installables,
                file: file.as_deref(),
                attr: attr.as_deref(),
                expr: expr.as_deref(),
                target: target.as_deref(),
                jobs: *jobs,
                max_bandwidth: max_bandwidth.as_deref(),
                batch_threshold,
                compression: compression.as_deref().unwrap_or("zstd"),
                compression_level: *compression_level,
                dry_run: *dry_run,
            };
            aos_nix_cache::push(&reporter, backend.as_ref(), &request).await
        }
        CacheCmd::Pull {
            installables,
            from,
            file,
            attr,
            expr,
            target,
            jobs,
            max_bandwidth,
            buffer_size,
            connect_timeout,
            min_speed,
            dry_run,
            auth,
        } => {
            validate_target(target.as_deref())?;
            validate_cache_url(from)?;
            validate_jobs(*jobs)?;
            validate_max_bandwidth(max_bandwidth.as_deref())?;
            let auth_opts = auth_from_args(auth, None);
            let transfer_opts =
                parse_transfer_options(None, buffer_size, *connect_timeout, min_speed)?;
            let backend = backend::from_url_with_options(from, &auth_opts, &transfer_opts).await?;
            let request = aos_nix_cache::PullRequest {
                installables,
                file: file.as_deref(),
                attr: attr.as_deref(),
                expr: expr.as_deref(),
                target: target.as_deref(),
                jobs: *jobs,
                max_bandwidth: max_bandwidth.as_deref(),
                dry_run: *dry_run,
            };
            aos_nix_cache::pull(&reporter, backend.as_ref(), &request).await
        }
        CacheCmd::Prefetch {
            installables,
            to,
            file,
            attr,
            expr,
            target,
            jobs,
            dry_run,
            direct_upload,
            auth,
        } => {
            validate_target(target.as_deref())?;
            validate_cache_url(to)?;
            validate_jobs(*jobs)?;
            let auth_opts = auth_from_args(auth, Some(direct_upload));
            let backend = backend::from_url(to, &auth_opts).await?;
            let request = aos_nix_cache::PrefetchRequest {
                installables,
                file: file.as_deref(),
                attr: attr.as_deref(),
                expr: expr.as_deref(),
                target: target.as_deref(),
                jobs: *jobs,
                dry_run: *dry_run,
            };
            aos_nix_cache::prefetch(&reporter, backend.as_ref(), &request).await
        }
        CacheCmd::List {
            installables,
            from,
            file,
            attr,
            expr,
            target,
            auth,
        } => {
            validate_target(target.as_deref())?;
            validate_cache_url(from)?;
            let auth_opts = auth_from_args(auth, None);
            let backend = backend::from_url(from, &auth_opts).await?;
            aos_nix_cache::run_list(
                &reporter,
                backend.as_ref(),
                installables,
                file.as_deref(),
                attr.as_deref(),
                expr.as_deref(),
                target.as_deref(),
            )
            .await
        }
    }
}

/// Parses CLI transfer tuning flags into [`TransferOptions`].
fn parse_transfer_options(
    chunk_size: Option<&str>,
    buffer_size: &str,
    connect_timeout: u64,
    min_speed: &str,
) -> Result<TransferOptions> {
    let chunk_size = chunk_size
        .map(|raw| {
            let bytes = bandwidth::parse_size(raw).map_err(|err| {
                CliError::invalid_argument(format!("invalid --chunk-size '{raw}': {err}"))
            })?;
            if bytes == 0 {
                return Err(CliError::invalid_argument(
                    "--chunk-size must be greater than zero",
                ));
            }
            Ok::<_, anyhow::Error>(bytes)
        })
        .transpose()?;

    let buffer_bytes = bandwidth::parse_size(buffer_size).map_err(|err| {
        CliError::invalid_argument(format!("invalid --buffer-size '{buffer_size}': {err}"))
    })?;
    if buffer_bytes == 0 {
        return Err(CliError::invalid_argument(
            "--buffer-size must be greater than zero",
        ));
    }
    let buffer_size = usize::try_from(buffer_bytes).map_err(|_| {
        CliError::invalid_argument(format!(
            "--buffer-size '{buffer_size}' exceeds platform addressable size"
        ))
    })?;

    let min_speed = bandwidth::parse_bandwidth(min_speed).map_err(|err| {
        CliError::invalid_argument(format!("invalid --min-speed '{min_speed}': {err}"))
    })?;

    Ok(TransferOptions {
        chunk_size,
        buffer_size: Some(buffer_size),
        connect_timeout: Some(Duration::from_secs(connect_timeout)),
        min_speed: Some(min_speed),
    })
}

/// Validates an optional Nix target selected for cache evaluation.
fn validate_target(target: Option<&str>) -> Result<()> {
    if let Some(target) = target {
        validate_platform_name(target).map_err(|err| {
            CliError::invalid_argument(format!("invalid --target '{target}': {err}"))
        })?;
    }
    Ok(())
}

/// Validates cache backend URL syntax and scheme before attempting connections.
fn validate_cache_url(url_str: &str) -> Result<()> {
    let parsed = url::Url::parse(url_str).map_err(|err| {
        CliError::invalid_argument(format!("invalid cache URL '{url_str}': {err}"))
    })?;
    match parsed.scheme() {
        "file" => {
            if parsed.to_file_path().is_err() {
                return Err(CliError::invalid_argument(format!(
                    "invalid file cache URL: '{url_str}'"
                )));
            }
        }
        "http" | "https" => {
            if parsed.host_str().is_none() {
                return Err(CliError::invalid_argument(format!(
                    "cache URL '{url_str}' must include a host"
                )));
            }
        }
        "s3" => {
            if parsed.host_str().is_none() {
                return Err(CliError::invalid_argument(
                    "S3 cache URL must have a bucket name as host",
                ));
            }
        }
        "sftp" | "ssh" => {}
        other => {
            return Err(CliError::invalid_argument(format!(
                "unsupported cache URL scheme: '{other}' (expected file, http, https, s3, sftp, or ssh)"
            )));
        }
    }
    Ok(())
}

fn validate_jobs(jobs: usize) -> Result<()> {
    if jobs == 0 {
        return Err(CliError::invalid_argument(
            "--jobs must be greater than zero",
        ));
    }
    Ok(())
}

fn validate_max_bandwidth(raw: Option<&str>) -> Result<()> {
    if let Some(raw) = raw {
        bandwidth::parse_bandwidth(raw).map_err(|err| {
            CliError::invalid_argument(format!("invalid --max-bandwidth '{raw}': {err}"))
        })?;
    }
    Ok(())
}

fn validate_batch_threshold(raw: &str) -> Result<()> {
    bandwidth::parse_size(raw).map_err(|err| {
        CliError::invalid_argument(format!("invalid --batch-threshold '{raw}': {err}"))
    })?;
    Ok(())
}

fn validate_compression(compression: Option<&str>) -> Result<()> {
    if let Some(algo) = compression
        && !matches!(algo, "none" | "zstd" | "xz")
    {
        return Err(CliError::invalid_argument(format!(
            "unsupported --compression '{algo}' (expected none, zstd, or xz)"
        )));
    }
    Ok(())
}

/// Convert CLI auth args to [`AuthOptions`], falling back to legacy `AOS_TOKEN`
/// when neither `--token` nor `AOS_CACHE_TOKEN` was supplied.
fn auth_from_args(args: &CacheAuthArgs, direct_upload: Option<&DirectUploadArgs>) -> AuthOptions {
    let token = crate::commands::auth::resolve_cache_token(args.token.as_deref());
    AuthOptions {
        hub_origin: None,
        hub_registry: None,
        #[cfg(unix)]
        direct_upload: direct_upload
            .map(DirectUploadArgs::options)
            .unwrap_or_default(),
        token,
        view: args.view.clone(),
        http_user: args.http_user.clone(),
        http_password: args.http_password.clone(),
        headers: args.header.clone(),
        s3_region: args.s3_region.clone(),
        s3_profile: args.s3_profile.clone(),
        s3_endpoint: args.s3_endpoint.clone(),
        ssh_key: args.ssh_key.clone(),
        ssh_password: args.ssh_password.clone(),
        ssh_ask_pass: args.ssh_ask_pass,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_transfer_options() {
        let opts = parse_transfer_options(Some("8MB"), "512KB", 25, "20KB/s")
            .expect("valid transfer options");
        assert_eq!(opts.chunk_size, Some(8 * 1000 * 1000));
        assert_eq!(opts.buffer_size, Some(512 * 1000));
        assert_eq!(opts.connect_timeout, Some(Duration::from_secs(25)));
        assert_eq!(opts.min_speed, Some(20 * 1000));

        assert!(parse_transfer_options(Some("0"), "256KB", 10, "10KB/s").is_err());
        assert!(parse_transfer_options(Some("5MB"), "0", 10, "10KB/s").is_err());
        assert!(parse_transfer_options(Some("bogus"), "256KB", 10, "10KB/s").is_err());
        assert!(parse_transfer_options(None, "256KB", 10, "not-a-speed").is_err());
    }
}
