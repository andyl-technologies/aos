//! Command-line entrypoint for the `terrane-compact` daemon
//! (`Terrane.Programs.compactor`).
//!
//! Opens its store strictly via `TypedStore::open_create_swap` (9-step
//! `probe_create_swap`, never issuing `DELETE`), loads distinct Ed25519
//! `Snapshot` and `Timestamp` signing seeds, and runs either a single
//! compaction/timestamp-refresh tick (`--once`) or a periodic loop with
//! graceful `SIGTERM`/`SIGINT` shutdown.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clap::Parser;
use terrane_compact::{
    ActiveCompactLease, CompactError, Compactor, CompactorConfig, CompactorKeys,
    DEFAULT_BLOOM_BITS, DEFAULT_LEASE_MARGIN_SECS, DEFAULT_LEASE_TERM_SECS,
    DEFAULT_TIMESTAMP_TTL_SECS,
};
use terrane_core::ident::hex_encode;
use terrane_format::domain::Domain;
use terrane_store::{
    Clock, FsStore, NonceSource, OsNonceSource, S3Config, S3Store, SystemClock, parse_gs_url,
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
    name = "terrane-compact",
    about = "Non-deleting Terrane L0 WAL to L1 Prolly multimap compactor and Snapshot/Timestamp authority"
)]
struct Cli {
    /// Optional configuration file path (reserved for future TOML defaults).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Store URL (`file:///path`, `s3://bucket[/prefix]`, or `gs://bucket[/prefix]`).
    #[arg(long, conflicts_with_all = ["fs_root", "s3_bucket", "gs_bucket"])]
    store: Option<String>,

    /// Local filesystem store root directory.
    #[arg(long, conflicts_with_all = ["store", "s3_bucket", "gs_bucket"])]
    fs_root: Option<PathBuf>,

    /// S3 bucket name for remote object-store compaction.
    #[arg(long, conflicts_with_all = ["store", "fs_root", "gs_bucket"])]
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

    /// Force path-style S3 addressing.
    #[arg(long, default_value_t = false)]
    s3_path_style: bool,

    /// GCS bucket name (or `gs://bucket[/prefix]` URL).
    #[arg(long, conflicts_with_all = ["store", "fs_root", "s3_bucket"])]
    gs_bucket: Option<String>,

    /// Optional GCS key prefix.
    #[arg(long, default_value = "")]
    gs_prefix: String,

    /// Optional custom GCS XML API endpoint URL.
    #[arg(long)]
    gs_endpoint: Option<String>,

    /// Operator-facing compaction lease holder prefix (PID + nonce appended automatically).
    #[arg(long, default_value = "terrane-compact")]
    holder: String,

    /// Disclosure domain to compact (`public` or a private domain name).
    #[arg(long, default_value = "public")]
    domain: String,

    /// Path to 32-byte Ed25519 Snapshot signing seed (raw or 64-char hex).
    #[arg(long)]
    snapshot_key_file: PathBuf,

    /// Path to 32-byte Ed25519 Timestamp signing seed (must differ from `--snapshot-key-file`).
    #[arg(long)]
    ts_key_file: PathBuf,

    /// Polling interval in seconds between compaction/timestamp-refresh ticks.
    #[arg(long, default_value_t = 30)]
    poll_seconds: u64,

    /// Short-TTL signed Timestamp validity duration in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMESTAMP_TTL_SECS)]
    timestamp_ttl: u64,

    /// Hotcache Bloom filter size in bits.
    #[arg(long, default_value_t = DEFAULT_BLOOM_BITS)]
    bloom_bits: usize,

    /// Per-domain compaction lease term in seconds.
    #[arg(long, default_value_t = DEFAULT_LEASE_TERM_SECS)]
    lease_term: u64,

    /// Monotonic `CLOCK_BOOTTIME` fencing safety margin in seconds.
    #[arg(long, default_value_t = DEFAULT_LEASE_MARGIN_SECS)]
    lease_margin: u64,

    /// Run a single compaction/timestamp-refresh tick and exit.
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Plan compaction without writing objects to the store.
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

fn parse_domain_arg(raw: &str) -> Result<Domain, String> {
    let domain = if raw == "public" {
        Domain::Public
    } else {
        Domain::Private(raw.as_bytes().to_vec())
    };
    if !domain.is_valid() {
        return Err(format!("invalid domain `{raw}`"));
    }
    Ok(domain)
}

fn is_transient_error(err: &CompactError) -> bool {
    matches!(
        err,
        CompactError::LeaseHeldByOther { .. }
            | CompactError::LeaseLost
            | CompactError::LeaseFencingExpired
            | CompactError::Store(_)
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

async fn run_loop<B: terrane_store::ObjectStore>(
    compactor: Compactor<B>,
    once: bool,
    poll_seconds: u64,
) -> Result<(), CompactError> {
    if once {
        let report = compactor.run_once().await?;
        tracing::info!(
            lease_epoch = report.lease_epoch,
            manifest_seq = report.manifest_seq,
            compacted = report.compacted,
            timestamp_refreshed = report.timestamp_refreshed,
            wal_segments_folded = report.wal_segments_folded,
            quarantined_writers = report.quarantined_writers,
            records_retained = report.records_retained,
            variants_evicted = report.variants_evicted,
            shards_uploaded = report.shards_uploaded,
            pack_dir_shards_uploaded = report.pack_dir_shards_uploaded,
            active_recalls = report.active_recalls,
            "completed Terrane compaction tick"
        );
        return Ok(());
    }

    let shutdown = wait_for_shutdown_signal();
    tokio::pin!(shutdown);

    let mut held_lease: Option<ActiveCompactLease> = None;
    let mut consecutive_errors: u32 = 0;
    let max_backoff_secs = poll_seconds.max(60);

    loop {
        let tick_result = tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!("received shutdown signal; exiting terrane-compact");
                return Ok(());
            }
            res = compactor.run_once_with_lease(&mut held_lease) => res,
        };

        let sleep_secs = match tick_result {
            Ok(report) => {
                consecutive_errors = 0;
                tracing::info!(
                    lease_epoch = report.lease_epoch,
                    manifest_seq = report.manifest_seq,
                    compacted = report.compacted,
                    timestamp_refreshed = report.timestamp_refreshed,
                    wal_segments_folded = report.wal_segments_folded,
                    quarantined_writers = report.quarantined_writers,
                    records_retained = report.records_retained,
                    "completed Terrane compaction tick"
                );
                poll_seconds.max(1)
            }
            Err(err) if is_transient_error(&err) => {
                let shift = consecutive_errors.min(6);
                consecutive_errors = consecutive_errors.saturating_add(1);
                let backoff = (5u64 << shift).min(max_backoff_secs);
                tracing::warn!(
                    error = %err,
                    consecutive_errors,
                    retry_in_secs = backoff,
                    "transient compaction tick failure; retrying with backoff"
                );
                backoff
            }
            Err(err) => return Err(err),
        };

        tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!("received shutdown signal during sleep; exiting terrane-compact");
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

fn build_s3_config(
    bucket: String,
    prefix: String,
    cli_region: Option<String>,
    cli_endpoint: Option<String>,
    cli_path_style: bool,
) -> S3Config {
    let region = non_empty_trimmed(cli_region)
        .or_else(|| non_empty_trimmed(std::env::var("AWS_REGION").ok()))
        .or_else(|| non_empty_trimmed(std::env::var("AWS_DEFAULT_REGION").ok()))
        .unwrap_or_else(|| "us-east-1".to_owned());
    let endpoint_url = non_empty_trimmed(cli_endpoint)
        .or_else(|| non_empty_trimmed(std::env::var("AWS_ENDPOINT_URL").ok()));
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

async fn execute(cli: Cli) -> Result<(), String> {
    let clock = Arc::new(SystemClock::new());
    let nonces = OsNonceSource::new();
    let nonce = nonces.next_nonce().map_err(|err| err.to_string())?;
    let holder = format!(
        "{}-{}-{}",
        cli.holder,
        std::process::id(),
        hex_encode(&nonce[..4])
    );

    let domain = parse_domain_arg(&cli.domain)?;
    let keys = CompactorKeys::from_files(&cli.snapshot_key_file, &cli.ts_key_file)
        .map_err(|err| err.to_string())?;
    let mut config = CompactorConfig::with_defaults(holder, domain, keys);
    config.bloom_bits = cli.bloom_bits;
    config.timestamp_ttl_secs = cli.timestamp_ttl;
    config.lease_term_secs = cli.lease_term;
    config.lease_margin_secs = cli.lease_margin;
    config.dry_run = cli.dry_run;
    config.validate().map_err(|err| err.to_string())?;

    if let Some(store_url) = cli.store {
        if let Some(path) = store_url.strip_prefix("file://") {
            let backend = FsStore::open(PathBuf::from(path)).map_err(|err| err.to_string())?;
            let compactor = Compactor::open(backend, "", &nonces, clock, config)
                .await
                .map_err(|err| err.to_string())?;
            return run_loop(compactor, cli.once, cli.poll_seconds)
                .await
                .map_err(|err| err.to_string());
        } else if let Some(rest) = store_url.strip_prefix("s3://") {
            let (bucket, prefix) = match rest.split_once('/') {
                Some((b, p)) => (b.to_owned(), p.trim_matches('/').to_owned()),
                None => (rest.to_owned(), String::new()),
            };
            let s3_cfg = build_s3_config(
                bucket,
                prefix,
                cli.s3_region,
                cli.s3_endpoint,
                cli.s3_path_style,
            );
            let backend = S3Store::from_config(s3_cfg).await;
            let compactor = Compactor::open(backend, "", &nonces, clock, config)
                .await
                .map_err(|err| err.to_string())?;
            return run_loop(compactor, cli.once, cli.poll_seconds)
                .await
                .map_err(|err| err.to_string());
        } else if store_url.starts_with("gs://") {
            let (bucket, prefix) = parse_gs_url(&store_url)
                .ok_or_else(|| format!("invalid gs:// URL `{store_url}`"))?;
            let endpoint_url = cli
                .gs_endpoint
                .or_else(|| std::env::var("GCS_ENDPOINT_URL").ok())
                .filter(|val| !val.trim().is_empty());
            let gcs_cfg = S3Config::for_gcs(bucket, prefix, endpoint_url, None)
                .map_err(|err| err.to_string())?;
            let backend = S3Store::from_config(gcs_cfg).await;
            let compactor = Compactor::open(backend, "", &nonces, clock, config)
                .await
                .map_err(|err| err.to_string())?;
            return run_loop(compactor, cli.once, cli.poll_seconds)
                .await
                .map_err(|err| err.to_string());
        }
        return Err(format!(
            "unsupported --store URL `{store_url}` (expected file://, s3://, or gs://)"
        ));
    }

    if let Some(root) = cli.fs_root {
        let backend = FsStore::open(root).map_err(|err| err.to_string())?;
        let compactor = Compactor::open(backend, "", &nonces, clock, config)
            .await
            .map_err(|err| err.to_string())?;
        run_loop(compactor, cli.once, cli.poll_seconds)
            .await
            .map_err(|err| err.to_string())
    } else if let Some(bucket) = cli.s3_bucket {
        let s3_cfg = build_s3_config(
            bucket,
            cli.s3_prefix,
            cli.s3_region,
            cli.s3_endpoint,
            cli.s3_path_style,
        );
        let backend = S3Store::from_config(s3_cfg).await;
        let compactor = Compactor::open(backend, "", &nonces, clock, config)
            .await
            .map_err(|err| err.to_string())?;
        run_loop(compactor, cli.once, cli.poll_seconds)
            .await
            .map_err(|err| err.to_string())
    } else if let Some(gs_bucket) = cli.gs_bucket {
        let url = if gs_bucket.starts_with("gs://") {
            gs_bucket
        } else if cli.gs_prefix.trim_matches('/').is_empty() {
            format!("gs://{gs_bucket}")
        } else {
            format!("gs://{gs_bucket}/{}", cli.gs_prefix.trim_matches('/'))
        };
        let (bucket, prefix) =
            parse_gs_url(&url).ok_or_else(|| format!("invalid GCS target `{url}`"))?;
        let endpoint_url = cli
            .gs_endpoint
            .or_else(|| std::env::var("GCS_ENDPOINT_URL").ok())
            .filter(|val| !val.trim().is_empty());
        let gcs_cfg =
            S3Config::for_gcs(bucket, prefix, endpoint_url, None).map_err(|err| err.to_string())?;
        let backend = S3Store::from_config(gcs_cfg).await;
        let compactor = Compactor::open(backend, "", &nonces, clock, config)
            .await
            .map_err(|err| err.to_string())?;
        run_loop(compactor, cli.once, cli.poll_seconds)
            .await
            .map_err(|err| err.to_string())
    } else {
        Err(
            "specify one of --store <URL>, --fs-root <PATH>, --s3-bucket <BUCKET>, or --gs-bucket <BUCKET>"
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
            eprintln!("terrane-compact: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn help_prints_usage_and_flags_parse() -> TestResult {
        let mut cmd = Cli::command();
        let help = cmd.render_help().to_string();
        assert!(help.contains("Usage:"));

        let cli = Cli::try_parse_from([
            "terrane-compact",
            "--store",
            "file:///tmp/store",
            "--domain",
            "public",
            "--snapshot-key-file",
            "/tmp/snap.key",
            "--ts-key-file",
            "/tmp/ts.key",
            "--poll-seconds",
            "15",
            "--timestamp-ttl",
            "300",
            "--bloom-bits",
            "8192",
            "--lease-term",
            "120",
            "--lease-margin",
            "20",
            "--once",
            "--dry-run",
        ])?;
        assert_eq!(cli.store.as_deref(), Some("file:///tmp/store"));
        assert_eq!(cli.domain, "public");
        assert_eq!(cli.poll_seconds, 15);
        assert_eq!(cli.timestamp_ttl, 300);
        assert_eq!(cli.bloom_bits, 8192);
        assert_eq!(cli.lease_term, 120);
        assert_eq!(cli.lease_margin, 20);
        assert!(cli.once);
        assert!(cli.dry_run);
        Ok(())
    }
}
