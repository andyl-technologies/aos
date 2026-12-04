//! Command-line entrypoint for the `terrane-gc` garbage collector daemon.
//!
//! Supports local POSIX filesystem stores (`--fs-root`) and S3-compatible
//! object stores (`--s3-bucket`), running the startup conditional-write probe
//! before executing single-cycle (`--once`) or periodic collection loops with
//! structured stderr logging, per-process lease holder uniqueness, graceful
//! `SIGTERM`/`SIGINT` shutdown, and backoff retry on transient errors.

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
use terrane_core::ident::hex_encode;
use terrane_gc::{ActiveLease, Collector, GcConfig, GcError, Timing};
use terrane_store::{
    Clock, FsStore, NonceSource, OpenMode, OsNonceSource, S3Config, S3Store, SystemClock,
    TypedStore,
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
#[command(name = "terrane-gc", about = "Terrane two-mark garbage collector")]
struct Cli {
    /// Local filesystem store root directory.
    #[arg(long, conflicts_with = "s3_bucket")]
    fs_root: Option<PathBuf>,

    /// S3 bucket name for remote object-store collection.
    #[arg(long, conflicts_with = "fs_root")]
    s3_bucket: Option<String>,

    /// Optional S3 key prefix.
    #[arg(long, default_value = "")]
    s3_prefix: String,

    /// S3 region name.
    #[arg(long, default_value = "us-east-1")]
    s3_region: String,

    /// Optional custom S3 endpoint URL (e.g. MinIO or Cloudflare R2).
    #[arg(long)]
    s3_endpoint: Option<String>,

    /// Force path-style S3 addressing.
    #[arg(long, default_value_t = false)]
    s3_path_style: bool,

    /// Operator-facing lease holder prefix written to `gc/lease` (a unique
    /// per-process PID and random nonce suffix is appended automatically).
    #[arg(long, default_value = "terrane-gc")]
    holder: String,

    /// Lease duration in seconds per acquisition or renewal.
    #[arg(long, default_value_t = 300)]
    lease_term_secs: u64,

    /// Monotonic `CLOCK_BOOTTIME` fencing safety margin in seconds.
    #[arg(long, default_value_t = 30)]
    safety_margin_secs: u64,

    /// Dead-object percentage threshold (0..=100) for compacting partially live packs.
    #[arg(long, default_value_t = 50)]
    compaction_threshold: u8,

    /// Plan collection without mutating packs or tombstones.
    #[arg(long, default_value_t = false)]
    dry_run: bool,

    /// Run a single collection cycle and exit.
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Sleep interval in seconds between collection cycles when not using `--once`.
    #[arg(long, default_value_t = 300)]
    interval_secs: u64,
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

async fn run_loop<B: terrane_store::ObjectStore>(
    collector: Collector<B>,
    once: bool,
    interval_secs: u64,
) -> Result<(), GcError> {
    if once {
        let report = collector.run_cycle().await?;
        tracing::info!(
            lease_epoch = report.lease_epoch,
            orphans = report.orphan_tombstones_swept,
            orphan_files = report.orphan_files_reclaimed,
            refs = report.refs_scanned,
            live = report.live_objects,
            compacted = report.packs_compacted,
            tombstoned = report.packs_tombstoned,
            restored = report.packs_restored,
            deleted = report.packs_deleted,
            "completed Terrane GC cycle"
        );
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
                tracing::info!(
                    lease_epoch = report.lease_epoch,
                    orphans = report.orphan_tombstones_swept,
                    orphan_files = report.orphan_files_reclaimed,
                    refs = report.refs_scanned,
                    live = report.live_objects,
                    compacted = report.packs_compacted,
                    tombstoned = report.packs_tombstoned,
                    restored = report.packs_restored,
                    deleted = report.packs_deleted,
                    "completed Terrane GC cycle"
                );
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

async fn execute(cli: Cli) -> Result<(), String> {
    let clock = Arc::new(SystemClock::new());
    let nonces = Arc::new(OsNonceSource::new());

    let nonce = nonces.next_nonce().map_err(|err| err.to_string())?;
    let holder = format!(
        "{}-{}-{}",
        cli.holder,
        std::process::id(),
        hex_encode(&nonce[..4])
    );

    let config = GcConfig {
        holder,
        timing: Timing::standard(),
        lease_term_secs: cli.lease_term_secs,
        safety_margin_secs: cli.safety_margin_secs,
        compaction_dead_ratio_percent: cli.compaction_threshold,
        dry_run: cli.dry_run,
    };
    config.validate().map_err(|err| err.to_string())?;

    if let Some(root) = cli.fs_root {
        let backend = FsStore::open(root).map_err(|err| err.to_string())?;
        let store = TypedStore::open(backend, nonces.as_ref())
            .await
            .map_err(|err| err.to_string())?;
        if store.mode() != OpenMode::ReadWrite {
            return Err("filesystem store failed conditional-write startup probe".to_owned());
        }
        let collector = Collector::new(store, clock, nonces, config);
        run_loop(collector, cli.once, cli.interval_secs)
            .await
            .map_err(|err| err.to_string())
    } else if let Some(bucket) = cli.s3_bucket {
        let backend = S3Store::from_config(S3Config {
            bucket,
            prefix: cli.s3_prefix,
            region: cli.s3_region,
            endpoint_url: cli.s3_endpoint,
            force_path_style: cli.s3_path_style,
            credentials: None,
        })
        .await;
        let store = TypedStore::open(backend, nonces.as_ref())
            .await
            .map_err(|err| err.to_string())?;
        if store.mode() != OpenMode::ReadWrite {
            return Err("S3 store failed conditional-write startup probe".to_owned());
        }
        let collector = Collector::new(store, clock, nonces, config);
        run_loop(collector, cli.once, cli.interval_secs)
            .await
            .map_err(|err| err.to_string())
    } else {
        Err("specify either --fs-root <PATH> or --s3-bucket <BUCKET>".to_owned())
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
