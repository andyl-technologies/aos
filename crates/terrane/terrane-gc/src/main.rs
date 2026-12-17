//! Command-line entrypoint for the `terrane-gc` unified catalog garbage
//! collector daemon.
//!
//! Supports local POSIX filesystem stores (`--fs-root`), S3-compatible object
//! stores (`--s3-bucket`), and Google Cloud Storage buckets (`--gs-bucket` via
//! [`S3Config::for_gcs`]), running the startup conditional-write probe before
//! executing single-cycle (`--once`) or periodic collection loops with
//! structured stderr logging, per-process lease holder uniqueness, graceful
//! `SIGTERM`/`SIGINT` shutdown, and backoff retry on transient errors.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fmt::{self, Write as _};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clap::Parser;
use terrane_config::parse_config_toml;
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_gc::{ActiveLease, CatalogTiming, Collector, GcConfig, GcError};
use terrane_store::{
    Clock, FsStore, NonceSource, OpenMode, OsNonceSource, S3Config, S3Store, SystemClock,
    TypedStore, parse_gs_url,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// Minimal zero-dependency structured stderr [`tracing::Subscriber`].
struct StderrSubscriber {
    next_span_id: AtomicU64,
    clock: SystemClock,
}

impl StderrSubscriber {
    fn install() {
        let subscriber = Self {
            next_span_id: AtomicU64::new(1),
            clock: SystemClock::new(),
        };
        let _ = tracing::subscriber::set_global_default(subscriber);
    }
}

struct FieldBuffer {
    message: Option<String>,
    fields: String,
}

impl FieldBuffer {
    fn new() -> Self {
        Self {
            message: None,
            fields: String::new(),
        }
    }
}

impl Visit for FieldBuffer {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        let _ = write!(self.fields, " {}={value}", field.name());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        let _ = write!(self.fields, " {}={value}", field.name());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let _ = write!(self.fields, " {}={value}", field.name());
    }
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        let id = self.next_span_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let mut buf = FieldBuffer::new();
        event.record(&mut buf);
        let ts = self.clock.realtime_secs();
        let msg = buf.message.as_deref().unwrap_or("");
        eprintln!(
            "ts={ts} level={} target={} msg={msg:?}{}",
            meta.level(),
            meta.target(),
            buf.fields
        );
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Debug, Parser)]
#[command(
    name = "terrane-gc",
    about = "Terrane unified two-mark catalog garbage collector"
)]
struct Cli {
    /// Optional TOML configuration file path (`/etc/terrane/config.toml`).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Local filesystem store root directory.
    #[arg(long, conflicts_with_all = ["s3_bucket", "gs_bucket"])]
    fs_root: Option<PathBuf>,

    /// S3 bucket name for remote object-store collection.
    #[arg(long, conflicts_with_all = ["fs_root", "gs_bucket"])]
    s3_bucket: Option<String>,

    /// Optional S3 key prefix.
    #[arg(long, default_value = "")]
    s3_prefix: String,

    /// S3 region name (falls back to `AWS_REGION`, `AWS_DEFAULT_REGION`, then `us-east-1`).
    #[arg(long)]
    s3_region: Option<String>,

    /// Optional custom S3 endpoint URL (falls back to `AWS_ENDPOINT_URL`).
    #[arg(long)]
    s3_endpoint: Option<String>,

    /// Force path-style S3 addressing (automatically enabled when an endpoint URL is configured).
    #[arg(long, default_value_t = false)]
    s3_path_style: bool,

    /// GCS bucket name (or `gs://bucket[/prefix]` URL) for remote GCS collection.
    #[arg(long, conflicts_with_all = ["fs_root", "s3_bucket"])]
    gs_bucket: Option<String>,

    /// Optional GCS key prefix.
    #[arg(long, default_value = "")]
    gs_prefix: String,

    /// Optional custom GCS XML API endpoint URL (falls back to `GCS_ENDPOINT_URL`, then `https://storage.googleapis.com`).
    #[arg(long)]
    gs_endpoint: Option<String>,

    /// Operator-facing lease holder prefix written to `gc/lease` (a unique
    /// per-process PID and random nonce suffix is appended automatically).
    #[arg(long)]
    holder: Option<String>,

    /// Lease duration in seconds per acquisition or renewal.
    #[arg(long)]
    lease_term_secs: Option<u64>,

    /// Monotonic `CLOCK_BOOTTIME` fencing safety margin in seconds.
    #[arg(long)]
    safety_margin_secs: Option<u64>,

    /// Trusted 64-char hex Ed25519 token issuer public key (repeatable; merged with `issuers` in `--config`).
    #[arg(long = "issuer-key")]
    issuer_key: Vec<String>,

    /// Trusted 64-char hex Ed25519 Snapshot authority public key (repeatable; merged with `[catalog].snapshotKeys` in `--config`).
    #[arg(long = "snapshot-key")]
    snapshot_key: Vec<String>,

    /// Plan collection without mutating or deleting store objects.
    #[arg(long, default_value_t = false)]
    dry_run: bool,

    /// Run a single collection cycle and exit.
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Sleep interval in seconds between collection cycles when not using `--once`.
    #[arg(long)]
    interval_secs: Option<u64>,
}

fn is_transient_daemon_error(err: &GcError) -> bool {
    matches!(
        err,
        GcError::LeaseHeldByOther { .. }
            | GcError::LeaseLost
            | GcError::LeaseFencingExpired
            | GcError::MarkBudgetExceeded { .. }
            | GcError::Store(_)
    )
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = &mut ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn log_report(report: &terrane_gc::GcReport) {
    tracing::info!(
        lease_epoch = report.lease_epoch,
        domains = report.domains_scanned,
        manifests = report.manifests_scanned,
        wals = report.wals_scanned,
        live = report.live_objects,
        orphans = report.orphan_tombstones_swept,
        orphan_files = report.orphan_files_reclaimed,
        packs_tombstoned = report.packs_tombstoned,
        packs_restored = report.packs_restored,
        packs_deleted = report.packs_deleted,
        meta_tombstoned = report.meta_tombstoned,
        meta_restored = report.meta_restored,
        meta_deleted = report.meta_deleted,
        wals_deleted = report.wals_deleted,
        wals_quarantined = report.wals_quarantined,
        quarantined_wals_deleted = report.quarantined_wals_deleted,
        manifests_deleted = report.manifests_deleted,
        recalls_pruned = report.recalls_pruned,
        probes_deleted = report.probes_deleted,
        "completed Terrane catalog GC cycle"
    );
}

async fn run_loop<B: terrane_store::ObjectStore>(
    collector: Collector<B>,
    once: bool,
    interval_secs: u64,
) -> Result<(), GcError> {
    if once {
        let report = collector.run_cycle().await?;
        log_report(&report);
        return Ok(());
    }

    let shutdown = wait_for_shutdown_signal();
    tokio::pin!(shutdown);

    let mut held_lease: Option<ActiveLease> = None;
    let mut consecutive_errors: u32 = 0;
    let max_backoff_secs = interval_secs.max(60);

    loop {
        let cycle_result = tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!("received shutdown signal; exiting Terrane GC daemon");
                return Ok(());
            }
            res = collector.run_cycle_with_lease(&mut held_lease) => res,
        };

        let sleep_secs = match cycle_result {
            Ok(report) => {
                consecutive_errors = 0;
                log_report(&report);
                interval_secs.max(1)
            }
            Err(err) if is_transient_daemon_error(&err) => {
                let shift = consecutive_errors.min(6);
                consecutive_errors = consecutive_errors.saturating_add(1);
                let backoff = (5u64 << shift).min(max_backoff_secs);
                tracing::warn!(
                    error = %err,
                    consecutive_errors,
                    retry_in_secs = backoff,
                    "transient Terrane GC cycle failure; retrying with backoff"
                );
                backoff
            }
            Err(err) => return Err(err),
        };

        tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!("received shutdown signal during sleep; exiting Terrane GC daemon");
                return Ok(());
            }
            () = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
        }
    }
}

fn non_empty_trimmed(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn resolve_s3_config<F>(
    bucket: String,
    prefix: String,
    cli_region: Option<String>,
    cli_endpoint: Option<String>,
    cli_path_style: bool,
    env: F,
) -> S3Config
where
    F: Fn(&str) -> Option<String>,
{
    let region = non_empty_trimmed(cli_region)
        .or_else(|| non_empty_trimmed(env("AWS_REGION")))
        .or_else(|| non_empty_trimmed(env("AWS_DEFAULT_REGION")))
        .unwrap_or_else(|| "us-east-1".to_owned());
    let endpoint_url =
        non_empty_trimmed(cli_endpoint).or_else(|| non_empty_trimmed(env("AWS_ENDPOINT_URL")));
    let force_path_style = cli_path_style || endpoint_url.is_some();

    S3Config {
        bucket,
        prefix,
        region,
        endpoint_url,
        force_path_style,
        gcs_interop: false,
        credentials: None,
    }
}

fn resolve_gs_target(bucket_arg: &str, prefix_arg: &str) -> Result<(String, String), String> {
    let trimmed_prefix = prefix_arg.trim_matches('/');
    if bucket_arg.starts_with("gs://") {
        let (bucket, url_prefix) =
            parse_gs_url(bucket_arg).ok_or_else(|| format!("invalid gs:// URL `{bucket_arg}`"))?;
        if !url_prefix.is_empty() && !trimmed_prefix.is_empty() {
            return Err(
                "specify GCS prefix either in `--gs-bucket gs://bucket/prefix` or via `--gs-prefix`, not both"
                    .to_owned(),
            );
        }
        let prefix = if !url_prefix.is_empty() {
            url_prefix
        } else if !trimmed_prefix.is_empty() {
            let synthetic = format!("gs://{bucket}/{trimmed_prefix}");
            let (_, validated_prefix) = parse_gs_url(&synthetic)
                .ok_or_else(|| format!("invalid --gs-prefix `{prefix_arg}`"))?;
            validated_prefix
        } else {
            String::new()
        };
        return Ok((bucket, prefix));
    }

    if bucket_arg.contains('/') {
        return Err(format!(
            "invalid --gs-bucket `{bucket_arg}` (pass a bare bucket name or a full `gs://bucket[/prefix]` URL)"
        ));
    }
    let synthetic = if trimmed_prefix.is_empty() {
        format!("gs://{bucket_arg}")
    } else {
        format!("gs://{bucket_arg}/{trimmed_prefix}")
    };
    parse_gs_url(&synthetic)
        .ok_or_else(|| format!("invalid --gs-bucket `{bucket_arg}` or --gs-prefix `{prefix_arg}`"))
}

struct ResolvedGcArgs {
    holder_prefix: String,
    timing: CatalogTiming,
    lease_term_secs: u64,
    safety_margin_secs: u64,
    interval_secs: u64,
    issuer_keys: Vec<Vec<u8>>,
    snapshot_keys: Vec<Vec<u8>>,
    fs_root: Option<PathBuf>,
    s3_bucket: Option<String>,
    s3_prefix: String,
    gs_bucket: Option<String>,
    gs_prefix: String,
}

fn parse_ed25519_hex_key(flag: &str, raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let bytes = hex_decode(trimmed).map_err(|err| format!("invalid {flag} `{trimmed}`: {err}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "invalid {flag} `{trimmed}`: expected 32-byte Ed25519 public key (64 hex chars)"
        ));
    }
    Ok(bytes)
}

fn resolve_gc_args(cli: &Cli) -> Result<ResolvedGcArgs, String> {
    let loaded = match &cli.config {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|err| format!("read config `{}`: {err}", path.display()))?;
            let cfg = parse_config_toml(&text)
                .map_err(|err| format!("parse config `{}`: {err}", path.display()))?;
            Some(cfg)
        }
        None => None,
    };

    let cfg_gc = loaded.as_ref().and_then(|c| c.gc.as_ref());
    let holder_prefix = cli
        .holder
        .clone()
        .or_else(|| cfg_gc.map(|g| g.holder.clone()))
        .unwrap_or_else(|| "terrane-gc".to_owned());
    let timing = loaded
        .as_ref()
        .map_or_else(CatalogTiming::standard, |c| c.timing);
    let lease_term_secs = cli
        .lease_term_secs
        .or_else(|| cfg_gc.map(|g| g.lease_term))
        .unwrap_or(300);
    let safety_margin_secs = cli
        .safety_margin_secs
        .or_else(|| cfg_gc.map(|g| g.lease_margin))
        .unwrap_or(30);
    let interval_secs = cli
        .interval_secs
        .or_else(|| cfg_gc.map(|g| g.sweep_seconds))
        .unwrap_or(300);

    let mut issuer_keys = loaded
        .as_ref()
        .map(|c| c.issuers.clone())
        .unwrap_or_default();
    for raw in &cli.issuer_key {
        let bytes = parse_ed25519_hex_key("--issuer-key", raw)?;
        if !issuer_keys.contains(&bytes) {
            issuer_keys.push(bytes);
        }
    }

    let mut snapshot_keys = loaded
        .as_ref()
        .and_then(|c| c.catalog.as_ref())
        .map(|cat| cat.snapshot_keys.clone())
        .unwrap_or_default();
    for raw in &cli.snapshot_key {
        let bytes = parse_ed25519_hex_key("--snapshot-key", raw)?;
        if !snapshot_keys.contains(&bytes) {
            snapshot_keys.push(bytes);
        }
    }

    let mut fs_root = cli.fs_root.clone();
    let mut s3_bucket = cli.s3_bucket.clone();
    let mut s3_prefix = cli.s3_prefix.clone();
    let mut gs_bucket = cli.gs_bucket.clone();
    let gs_prefix = cli.gs_prefix.clone();

    if fs_root.is_none()
        && s3_bucket.is_none()
        && gs_bucket.is_none()
        && let Some(home) = loaded
            .as_ref()
            .and_then(|c| c.tiers.iter().find(|t| t.home))
    {
        if let Some(path) = home.location.strip_prefix("file://") {
            fs_root = Some(PathBuf::from(path));
        } else if let Some(rest) = home.location.strip_prefix("s3://") {
            let (b, p) = match rest.split_once('/') {
                Some((b, p)) => (b.to_owned(), p.trim_matches('/').to_owned()),
                None => (rest.to_owned(), String::new()),
            };
            s3_bucket = Some(b);
            s3_prefix = p;
        } else if home.location.starts_with("gs://") {
            gs_bucket = Some(home.location.clone());
        }
    }

    Ok(ResolvedGcArgs {
        holder_prefix,
        timing,
        lease_term_secs,
        safety_margin_secs,
        interval_secs,
        issuer_keys,
        snapshot_keys,
        fs_root,
        s3_bucket,
        s3_prefix,
        gs_bucket,
        gs_prefix,
    })
}

async fn execute(cli: Cli) -> Result<(), String> {
    let resolved = resolve_gc_args(&cli)?;
    let clock = Arc::new(SystemClock::new());
    let nonces = Arc::new(OsNonceSource::new());

    let nonce = nonces.next_nonce().map_err(|err| err.to_string())?;
    let holder = format!(
        "{}-{}-{}",
        resolved.holder_prefix,
        std::process::id(),
        hex_encode(&nonce[..4])
    );

    let config = GcConfig {
        holder,
        timing: resolved.timing,
        lease_term_secs: resolved.lease_term_secs,
        safety_margin_secs: resolved.safety_margin_secs,
        issuer_keys: resolved.issuer_keys,
        snapshot_keys: resolved.snapshot_keys,
        dry_run: cli.dry_run,
    };
    config.validate().map_err(|err| err.to_string())?;

    if let Some(root) = resolved.fs_root {
        let backend = FsStore::open(root).map_err(|err| err.to_string())?;
        let store = TypedStore::open(backend, nonces.as_ref())
            .await
            .map_err(|err| err.to_string())?;
        if store.mode() != OpenMode::ReadWrite {
            return Err("filesystem store failed conditional-write startup probe".to_owned());
        }
        let collector = Collector::new(store, clock, nonces, config);
        run_loop(collector, cli.once, resolved.interval_secs)
            .await
            .map_err(|err| err.to_string())
    } else if let Some(bucket) = resolved.s3_bucket {
        let s3_cfg = resolve_s3_config(
            bucket,
            resolved.s3_prefix,
            cli.s3_region,
            cli.s3_endpoint,
            cli.s3_path_style,
            |key| std::env::var(key).ok(),
        );
        let backend = S3Store::from_config(s3_cfg).await;
        let store = TypedStore::open(backend, nonces.as_ref())
            .await
            .map_err(|err| err.to_string())?;
        if store.mode() != OpenMode::ReadWrite {
            return Err("S3 store failed conditional-write startup probe".to_owned());
        }
        let collector = Collector::new(store, clock, nonces, config);
        run_loop(collector, cli.once, resolved.interval_secs)
            .await
            .map_err(|err| err.to_string())
    } else if let Some(gs_bucket) = resolved.gs_bucket {
        let (bucket, prefix) = resolve_gs_target(&gs_bucket, &resolved.gs_prefix)?;
        let endpoint_url = cli
            .gs_endpoint
            .or_else(|| std::env::var("GCS_ENDPOINT_URL").ok())
            .filter(|val| !val.trim().is_empty());
        let gcs_cfg =
            S3Config::for_gcs(bucket, prefix, endpoint_url, None).map_err(|err| err.to_string())?;
        let backend = S3Store::from_config(gcs_cfg).await;
        let store = TypedStore::open(backend, nonces.as_ref())
            .await
            .map_err(|err| err.to_string())?;
        if store.mode() != OpenMode::ReadWrite {
            return Err("GCS store failed conditional-write startup probe".to_owned());
        }
        let collector = Collector::new(store, clock, nonces, config);
        run_loop(collector, cli.once, resolved.interval_secs)
            .await
            .map_err(|err| err.to_string())
    } else {
        Err(
            "specify one of --fs-root <PATH>, --s3-bucket <BUCKET>, --gs-bucket <BUCKET>, or --config <PATH>"
                .to_owned(),
        )
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    StderrSubscriber::install();
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terrane-gc: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn gs_cli_flags_and_mutual_exclusivity() -> TestResult {
        let cli = Cli::try_parse_from([
            "terrane-gc",
            "--gs-bucket",
            "my-gcs-bucket",
            "--gs-prefix",
            "terrane/prod",
            "--gs-endpoint",
            "http://127.0.0.1:4443",
            "--once",
        ])?;
        assert_eq!(cli.gs_bucket.as_deref(), Some("my-gcs-bucket"));
        assert_eq!(cli.gs_prefix, "terrane/prod");
        assert_eq!(cli.gs_endpoint.as_deref(), Some("http://127.0.0.1:4443"));
        assert!(cli.once);

        assert!(
            Cli::try_parse_from([
                "terrane-gc",
                "--fs-root",
                "/tmp/store",
                "--gs-bucket",
                "my-gcs-bucket",
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn resolve_gs_target_handles_bucket_names_and_gs_urls() {
        assert_eq!(
            resolve_gs_target("my-bucket", "cluster/a/"),
            Ok(("my-bucket".to_owned(), "cluster/a".to_owned()))
        );
        assert_eq!(
            resolve_gs_target("gs://my-bucket/cluster/a/", ""),
            Ok(("my-bucket".to_owned(), "cluster/a".to_owned()))
        );
        assert!(resolve_gs_target("gs://my-bucket/a", "b").is_err());
        assert!(resolve_gs_target("..", "").is_err());
    }

    #[test]
    fn cli_parses_and_merges_issuer_and_snapshot_keys_with_config() -> TestResult {
        let tmp = tempfile::TempDir::new()?;
        let cfg_path = tmp.path().join("config.toml");
        let cfg_issuer = "1111111111111111111111111111111111111111111111111111111111111111";
        let cli_issuer = "2222222222222222222222222222222222222222222222222222222222222222";
        let cfg_snap = "3333333333333333333333333333333333333333333333333333333333333333";
        let cli_snap = "4444444444444444444444444444444444444444444444444444444444444444";
        let ts_key = "5555555555555555555555555555555555555555555555555555555555555555";
        fs::write(
            &cfg_path,
            format!(
                r#"
issuers = ["{cfg_issuer}"]

[[tiers]]
kind = "directory"
location = "file:///tmp/terrane-gc-test"
home = true

[catalog]
catalogId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
snapshotKeys = ["{cfg_snap}"]
tsKeys = ["{ts_key}"]
compactLeaseTerm = 120
compactLeaseMargin = 30
"#
            ),
        )?;

        let cli = Cli::try_parse_from([
            "terrane-gc",
            "--config",
            cfg_path.to_str().ok_or("non-utf8 path")?,
            "--issuer-key",
            cli_issuer,
            "--issuer-key",
            cfg_issuer,
            "--snapshot-key",
            cli_snap,
        ])?;
        let resolved = resolve_gc_args(&cli)?;
        assert_eq!(resolved.issuer_keys.len(), 2);
        assert_eq!(resolved.issuer_keys[0], vec![0x11; 32]);
        assert_eq!(resolved.issuer_keys[1], vec![0x22; 32]);
        assert_eq!(resolved.snapshot_keys.len(), 2);
        assert_eq!(resolved.snapshot_keys[0], vec![0x33; 32]);
        assert_eq!(resolved.snapshot_keys[1], vec![0x44; 32]);

        let bad_cli = Cli::try_parse_from([
            "terrane-gc",
            "--fs-root",
            "/tmp/store",
            "--issuer-key",
            "deadbeef",
        ])?;
        assert!(resolve_gc_args(&bad_cli).is_err());
        Ok(())
    }
}
