//! Command-line entrypoint for the `terrane-compact` daemon
//! (`Terrane.Programs.compactor`).
//!
//! Opens its store strictly via `TypedStore::open_create_swap` (9-step
//! `probe_create_swap`, never issuing `DELETE`), loads distinct Ed25519
//! `Snapshot` and `Timestamp` signing seeds, and runs either a single
//! compaction/timestamp-refresh tick (`--once`) or a periodic loop across one
//! or all configured disclosure domains with graceful `SIGTERM`/`SIGINT`
//! shutdown and systemd `sd_notify` readiness signaling.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "linux")]
use aos_linux_seccomp::terrane_compact_profile;
use clap::Parser;
use serde_json::json;
use terrane_catalog::NsRetention;
use terrane_compact::{
    ActiveCompactLease, CompactError, Compactor, CompactorConfig, CompactorKeys,
    DEFAULT_BLOOM_BITS, DEFAULT_LEASE_MARGIN_SECS, DEFAULT_LEASE_TERM_SECS,
    DEFAULT_REPACK_INTERVAL_SECS, DEFAULT_RETENTION_INTERVAL_SECS, DEFAULT_TIMESTAMP_TTL_SECS,
};
use terrane_config::daemon_rt::{init_tracing, sd_notify, shutdown_signal};
use terrane_config::{SurfaceKind, parse_config_toml};
use terrane_core::base::Digest;
use terrane_core::ident::{hex_decode, hex_encode, parse_digest};
use terrane_format::domain::Domain;
use terrane_store::{
    FsStore, GcsJsonConfig, GcsJsonStore, NonceSource, ObjectStore, OpenMode, OsNonceSource,
    S3Config, S3Credentials, S3Store, SystemClock, TypedStore, parse_gs_url,
};

#[derive(Debug, Parser)]
#[command(
    name = "terrane-compact",
    about = "Non-deleting Terrane L0 WAL to L1 Prolly multimap compactor and Snapshot/Timestamp authority"
)]
struct Cli {
    /// Optional TOML configuration file path (`/etc/terrane/config.toml`).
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

    /// Optional custom GCS API endpoint URL.
    #[arg(long)]
    gs_endpoint: Option<String>,

    /// Operator-facing compaction lease holder prefix (PID + nonce appended automatically).
    #[arg(long)]
    holder: Option<String>,

    /// Single disclosure domain to compact (`public`, `private/<name>`, or `<name>`).
    #[arg(long, conflicts_with = "all_domains")]
    domain: Option<String>,

    /// Compact every disclosure domain declared in `--config` (`[[exposures]]`).
    #[arg(long, default_value_t = false, conflicts_with = "domain")]
    all_domains: bool,

    /// Path to 32-byte Ed25519 Snapshot signing seed (raw or 64-char hex).
    #[arg(long)]
    snapshot_key_file: Option<PathBuf>,

    /// Path to 32-byte Ed25519 Timestamp signing seed (must differ from `--snapshot-key-file`).
    #[arg(long)]
    ts_key_file: Option<PathBuf>,

    /// Trusted 64-char hex Ed25519 token issuer public key (repeatable; merged with `issuers` in `--config`).
    #[arg(long = "issuer-key")]
    issuer_key: Vec<String>,

    /// Polling interval in seconds between compaction/timestamp-refresh ticks.
    #[arg(long)]
    poll_seconds: Option<u64>,

    /// Short-TTL signed Timestamp validity duration in seconds.
    #[arg(long)]
    timestamp_ttl: Option<u64>,

    /// Minimum Hotcache Bloom filter size in bits.
    #[arg(long)]
    bloom_bits: Option<usize>,

    /// Per-domain compaction lease term in seconds.
    #[arg(long)]
    lease_term: Option<u64>,

    /// Monotonic `CLOCK_BOOTTIME` fencing safety margin in seconds.
    #[arg(long)]
    lease_margin: Option<u64>,

    /// Interval in seconds between full retention sweeps (decoupled from incremental WAL ticks).
    #[arg(long)]
    retention_interval_secs: Option<u64>,

    /// Enable online non-deleting sparse-pack repacking below this live-byte ratio (`0.0..1.0`).
    #[arg(long)]
    repack_threshold: Option<f64>,

    /// Interval in seconds between online sparse-pack repacking passes.
    #[arg(long)]
    repack_interval_secs: Option<u64>,

    /// Run a single compaction/timestamp-refresh tick per domain and exit.
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Plan compaction without writing objects to the store.
    #[arg(long, default_value_t = false)]
    dry_run: bool,

    /// Apply an idle-TTL retention window (in seconds) across cache namespaces.
    #[arg(long)]
    age: Option<u64>,

    /// Emit machine-readable JSON output for `--once` runs.
    #[arg(long, default_value_t = false)]
    json: bool,
}

fn install_seccomp_profile() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let filter = terrane_compact_profile()
            .compile()
            .map_err(|err| format!("compile terrane-compact seccomp profile: {err}"))?;
        filter
            .install()
            .map_err(|err| format!("install terrane-compact seccomp profile: {err}"))?;
        tracing::info!("installed terrane-compact TSYNC seccomp allowlist");
    }
    Ok(())
}

/// Parses a CLI disclosure-domain argument accepting `"public"`,
/// `"private/<name>"`, or a bare private domain name `"<name>"`.
fn parse_domain_arg(raw: &str) -> Result<Domain, String> {
    let trimmed = raw.trim();
    let domain = if trimmed == "public" {
        Domain::Public
    } else if let Some(priv_name) = trimmed.strip_prefix("private/") {
        Domain::Private(priv_name.as_bytes().to_vec())
    } else {
        Domain::Private(trimmed.as_bytes().to_vec())
    };
    if !domain.is_valid() {
        return Err(format!("invalid domain `{raw}`"));
    }
    Ok(domain)
}

/// Computes the startup probe prefix: domain-scoped `<domain>/` when compacting
/// a single domain (so domain-scoped IAM policies work), or root `""` when
/// compacting multiple domains.
fn probe_prefix_for_domains(domains: &[Domain]) -> Result<String, String> {
    if domains.len() == 1 {
        let dom_str = domains[0].render().map_err(|err| err.to_string())?;
        Ok(format!("{dom_str}/"))
    } else {
        Ok(String::new())
    }
}

fn is_transient_error(err: &CompactError) -> bool {
    matches!(
        err,
        CompactError::MissingStoreRecord
            | CompactError::LeaseHeldByOther { .. }
            | CompactError::LeaseLost
            | CompactError::LeaseFencingExpired
            | CompactError::ManifestVanished { .. }
            | CompactError::Store(_)
    )
}

fn log_report(domain: &str, report: &terrane_compact::CompactReport) {
    tracing::info!(
        domain = %domain,
        lease_epoch = report.lease_epoch,
        manifest_seq = report.manifest_seq,
        compacted = report.compacted,
        timestamp_refreshed = report.timestamp_refreshed,
        wal_segments_folded = report.wal_segments_folded,
        quarantined_writers = report.quarantined_writers,
        records_retained = report.records_retained,
        variants_evicted = report.variants_evicted,
        touches_pruned = report.touches_pruned,
        shards_uploaded = report.shards_uploaded,
        pack_dir_shards_uploaded = report.pack_dir_shards_uploaded,
        active_recalls = report.active_recalls,
        sparse_packs_repacked = report.sparse_packs_repacked,
        repack_packs_created = report.repack_packs_created,
        "completed Terrane compaction tick"
    );
}

fn render_report_json(
    domain: &str,
    dry_run: bool,
    report: &terrane_compact::CompactReport,
) -> serde_json::Value {
    json!({
        "dryRun": dry_run,
        "domain": domain,
        "leaseEpoch": report.lease_epoch,
        "manifestSeq": report.manifest_seq,
        "compacted": report.compacted,
        "timestampRefreshed": report.timestamp_refreshed,
        "walSegmentsFolded": report.wal_segments_folded,
        "quarantinedWriters": report.quarantined_writers,
        "recordsRetained": report.records_retained,
        "variantsEvicted": report.variants_evicted,
        "shardsUploaded": report.shards_uploaded,
        "packDirShardsUploaded": report.pack_dir_shards_uploaded,
        "activeRecalls": report.active_recalls,
        "sparsePacksRepacked": report.sparse_packs_repacked,
        "repackPacksCreated": report.repack_packs_created,
    })
}

async fn release_held_leases<B: ObjectStore>(
    compactors: &[Compactor<B>],
    held_leases: &mut [Option<ActiveCompactLease>],
) {
    for (compactor, held_lease) in compactors.iter().zip(held_leases.iter_mut()) {
        if let Some(active) = held_lease.take() {
            let dom_str = compactor.domain().render().unwrap_or_default();
            if let Err(err) = compactor.release_lease(&active).await {
                tracing::warn!(
                    domain = %dom_str,
                    epoch = active.lease.epoch,
                    error = %err,
                    "best-effort compaction lease release on shutdown failed"
                );
            }
        }
    }
}

async fn run_loop<B: ObjectStore>(
    compactors: Vec<Compactor<B>>,
    once: bool,
    dry_run: bool,
    json_output: bool,
    poll_seconds: u64,
) -> Result<(), CompactError> {
    if once {
        let mut results = Vec::with_capacity(compactors.len());
        for compactor in &compactors {
            let dom_str = compactor.domain().render()?;
            let report = compactor.run_once().await?;
            log_report(&dom_str, &report);
            results.push((dom_str, report));
        }
        if json_output {
            if results.len() == 1 {
                let (dom_str, report) = &results[0];
                println!("{}", render_report_json(dom_str, dry_run, report));
            } else {
                let arr: Vec<serde_json::Value> = results
                    .iter()
                    .map(|(dom_str, report)| render_report_json(dom_str, dry_run, report))
                    .collect();
                println!("{}", serde_json::Value::Array(arr));
            }
        } else {
            for (dom_str, report) in &results {
                println!(
                    "compact{} complete ({dom_str}): manifest_seq={} wal_folded={} records={} evicted={}",
                    if dry_run { " (dry-run)" } else { "" },
                    report.manifest_seq,
                    report.wal_segments_folded,
                    report.records_retained,
                    report.variants_evicted
                );
            }
        }
        return Ok(());
    }

    let _ = sd_notify("READY=1");
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    let mut held_leases: Vec<Option<ActiveCompactLease>> = vec![None; compactors.len()];
    let mut consecutive_errors: u32 = 0;
    let max_backoff_secs = poll_seconds.max(60);

    loop {
        let mut had_transient_error = false;
        for (compactor, held_lease) in compactors.iter().zip(held_leases.iter_mut()) {
            let dom_str = compactor.domain().render()?;
            let tick_result = tokio::select! {
                biased;
                () = &mut shutdown => {
                    tracing::info!("received shutdown signal; releasing leases and exiting terrane-compact");
                    let _ = sd_notify("STOPPING=1");
                    release_held_leases(&compactors, &mut held_leases).await;
                    return Ok(());
                }
                res = compactor.run_once_with_lease(held_lease) => res,
            };

            match tick_result {
                Ok(report) => {
                    log_report(&dom_str, &report);
                }
                Err(err) if is_transient_error(&err) => {
                    had_transient_error = true;
                    tracing::warn!(
                        domain = %dom_str,
                        error = %err,
                        "transient compaction tick failure for domain"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        let sleep_secs = if had_transient_error {
            let shift = consecutive_errors.min(6);
            consecutive_errors = consecutive_errors.saturating_add(1);
            let backoff = (5u64 << shift).min(max_backoff_secs);
            tracing::warn!(
                consecutive_errors,
                retry_in_secs = backoff,
                "backing off after transient compaction failure"
            );
            backoff
        } else {
            consecutive_errors = 0;
            poll_seconds.max(1)
        };

        tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!("received shutdown signal during sleep; releasing leases and exiting terrane-compact");
                let _ = sd_notify("STOPPING=1");
                release_held_leases(&compactors, &mut held_leases).await;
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

fn gcs_hmac_credentials_from_env() -> Option<S3Credentials> {
    let access_key_id = non_empty_trimmed(std::env::var("GCS_ACCESS_KEY_ID").ok())?;
    let secret_access_key = non_empty_trimmed(std::env::var("GCS_SECRET_ACCESS_KEY").ok())?;
    Some(S3Credentials {
        access_key_id,
        secret_access_key,
        session_token: non_empty_trimmed(std::env::var("GCS_SESSION_TOKEN").ok()),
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

async fn open_gcs_backend(
    bucket: String,
    prefix: String,
    cli_endpoint: Option<String>,
) -> Result<Arc<dyn ObjectStore>, String> {
    if let Some(hmac_creds) = gcs_hmac_credentials_from_env() {
        let endpoint_url = non_empty_trimmed(cli_endpoint)
            .or_else(|| non_empty_trimmed(std::env::var("GCS_ENDPOINT_URL").ok()))
            .or_else(|| non_empty_trimmed(std::env::var("AWS_ENDPOINT_URL").ok()));
        let mut gcs_cfg =
            S3Config::for_gcs(bucket, prefix, endpoint_url, None).map_err(|err| err.to_string())?;
        gcs_cfg.credentials = Some(hmac_creds);
        Ok(Arc::new(S3Store::from_config(gcs_cfg).await))
    } else {
        let mut gcs_cfg = GcsJsonConfig::new(bucket, prefix);
        if let Some(ep) = non_empty_trimmed(cli_endpoint)
            .or_else(|| non_empty_trimmed(std::env::var("GCS_JSON_ENDPOINT").ok()))
            .or_else(|| non_empty_trimmed(std::env::var("GCS_ENDPOINT_URL").ok()))
        {
            gcs_cfg = gcs_cfg.with_endpoint(ep);
        }
        let store = GcsJsonStore::with_default_auth(gcs_cfg).map_err(|err| err.to_string())?;
        Ok(Arc::new(store))
    }
}

struct ResolvedCompactorArgs {
    store_url: Option<String>,
    domains: Vec<Domain>,
    holder_prefix: String,
    snapshot_key_file: PathBuf,
    ts_key_file: PathBuf,
    poll_seconds: u64,
    timestamp_ttl: u64,
    bloom_bits: usize,
    lease_term: u64,
    lease_margin: u64,
    retention_interval_secs: u64,
    repack_threshold: Option<f64>,
    repack_interval_secs: u64,
    issuer_keys: Vec<Vec<u8>>,
    trusted_touch_writers: BTreeSet<Digest>,
    retention_by_domain: BTreeMap<Domain, BTreeMap<Vec<u8>, NsRetention>>,
}

fn parse_touch_writer_digest(raw: &[u8]) -> Option<Digest> {
    if raw.len() == 32 {
        let arr: [u8; 32] = raw.try_into().ok()?;
        return Some(Digest::new(arr));
    }
    let text = std::str::from_utf8(raw).ok()?;
    if let Ok(d) = parse_digest(text) {
        return Some(d);
    }
    if text.len() == 64
        && let Ok(bytes) = hex_decode(text)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Some(Digest::new(arr));
    }
    None
}

fn surface_namespaces(surface: SurfaceKind) -> &'static [&'static [u8]] {
    match surface {
        SurfaceKind::Nix => &[b"nix"],
        SurfaceKind::Reapi => &[b"reapi-ac", b"reapi-cas"],
        SurfaceKind::Oci => &[b"oci"],
        SurfaceKind::Actions => &[b"actions"],
        SurfaceKind::Mount | SurfaceKind::Image => &[],
    }
}

fn resolve_args(cli: &Cli) -> Result<ResolvedCompactorArgs, String> {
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

    let domains: Vec<Domain> = if let Some(raw_dom) = &cli.domain {
        vec![parse_domain_arg(raw_dom)?]
    } else if cli.all_domains || loaded.is_some() {
        let mut discovered: BTreeSet<Domain> = BTreeSet::new();
        if let Some(cfg) = &loaded {
            for exp in &cfg.exposures {
                if exp.domain.is_valid() {
                    discovered.insert(exp.domain.clone());
                }
            }
            for cache in &cfg.caches {
                if cache.domain.is_valid() {
                    discovered.insert(cache.domain.clone());
                }
            }
        }
        if discovered.is_empty() {
            if cli.all_domains && loaded.is_none() {
                return Err("--all-domains requires --config <PATH>".to_owned());
            }
            vec![Domain::Public]
        } else {
            discovered.into_iter().collect()
        }
    } else {
        vec![Domain::Public]
    };

    let cfg_comp = loaded.as_ref().and_then(|c| c.compactor.as_ref());
    let cfg_cat = loaded.as_ref().and_then(|c| c.catalog.as_ref());

    let store_url = if cli.store.is_some()
        || cli.fs_root.is_some()
        || cli.s3_bucket.is_some()
        || cli.gs_bucket.is_some()
    {
        cli.store.clone()
    } else {
        loaded
            .as_ref()
            .and_then(|c| c.tiers.iter().find(|t| t.home))
            .map(|t| t.location.clone())
    };

    let holder_prefix = cli
        .holder
        .clone()
        .or_else(|| cfg_comp.map(|c| c.holder.clone()))
        .unwrap_or_else(|| "terrane-compact".to_owned());

    let snapshot_key_file = cli
        .snapshot_key_file
        .clone()
        .or_else(|| cfg_comp.map(|c| PathBuf::from(&c.snapshot_key_file)))
        .ok_or_else(|| {
            "missing --snapshot-key-file (or `[compactor].snapshotKeyFile` in --config)".to_owned()
        })?;

    let ts_key_file = cli
        .ts_key_file
        .clone()
        .or_else(|| cfg_comp.map(|c| PathBuf::from(&c.ts_key_file)))
        .ok_or_else(|| {
            "missing --ts-key-file (or `[compactor].tsKeyFile` in --config)".to_owned()
        })?;

    let poll_seconds = cli
        .poll_seconds
        .or_else(|| cfg_comp.map(|c| c.poll_seconds))
        .unwrap_or(30);

    let timestamp_ttl = cli
        .timestamp_ttl
        .or_else(|| cfg_comp.map(|c| c.timestamp_ttl))
        .unwrap_or(DEFAULT_TIMESTAMP_TTL_SECS);

    let bloom_bits = match cli.bloom_bits {
        Some(bits) => bits,
        None => match cfg_comp {
            Some(c) => usize::try_from(c.bloom_bits)
                .map_err(|_| format!("bloomBits out of range: {}", c.bloom_bits))?,
            None => DEFAULT_BLOOM_BITS,
        },
    };

    let lease_term = cli
        .lease_term
        .or_else(|| cfg_cat.map(|c| c.compact_lease_term))
        .unwrap_or(DEFAULT_LEASE_TERM_SECS);

    let lease_margin = cli
        .lease_margin
        .or_else(|| cfg_cat.map(|c| c.compact_lease_margin))
        .unwrap_or(DEFAULT_LEASE_MARGIN_SECS);

    let retention_interval_secs = cli
        .retention_interval_secs
        .unwrap_or(DEFAULT_RETENTION_INTERVAL_SECS);
    let repack_threshold = cli.repack_threshold;
    let repack_interval_secs = cli
        .repack_interval_secs
        .unwrap_or(DEFAULT_REPACK_INTERVAL_SECS);

    let mut issuer_keys = loaded
        .as_ref()
        .map(|c| c.issuers.clone())
        .unwrap_or_default();
    for raw in &cli.issuer_key {
        let trimmed = raw.trim();
        let bytes = hex_decode(trimmed)
            .map_err(|err| format!("invalid --issuer-key `{trimmed}`: {err}"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "invalid --issuer-key `{trimmed}`: expected 32-byte Ed25519 public key (64 hex chars)"
            ));
        }
        if !issuer_keys.contains(&bytes) {
            issuer_keys.push(bytes);
        }
    }

    let mut trusted_touch_writers = BTreeSet::new();
    if let Some(c) = cfg_comp {
        for raw in &c.trusted_touch_writers {
            if let Some(d) = parse_touch_writer_digest(raw) {
                trusted_touch_writers.insert(d);
            }
        }
    }

    let mut retention_by_domain: BTreeMap<Domain, BTreeMap<Vec<u8>, NsRetention>> = BTreeMap::new();
    if let Some(cfg) = &loaded {
        for exp in &cfg.exposures {
            if exp.retention.is_some() || exp.quota_bytes.is_some() {
                let dom_map = retention_by_domain.entry(exp.domain.clone()).or_default();
                for &ns in surface_namespaces(exp.surface) {
                    let entry = dom_map.entry(ns.to_vec()).or_default();
                    if let Some(ttl) = exp.retention {
                        entry.idle_ttl = Some(entry.idle_ttl.map_or(ttl, |cur| cur.min(ttl)));
                    }
                    if let Some(quota) = exp.quota_bytes {
                        entry.quota_bytes =
                            Some(entry.quota_bytes.map_or(quota, |cur| cur.min(quota)));
                    }
                }
            }
        }
    }

    if let Some(age) = cli.age {
        for domain in &domains {
            let dom_map = retention_by_domain.entry(domain.clone()).or_default();
            for ns in [
                b"nix".as_slice(),
                b"reapi-ac".as_slice(),
                b"reapi-cas".as_slice(),
                b"oci".as_slice(),
                b"actions".as_slice(),
            ] {
                let entry = dom_map.entry(ns.to_vec()).or_default();
                entry.idle_ttl = Some(entry.idle_ttl.map_or(age, |cur| cur.min(age)));
            }
        }
    }

    Ok(ResolvedCompactorArgs {
        store_url,
        domains,
        holder_prefix,
        snapshot_key_file,
        ts_key_file,
        poll_seconds,
        timestamp_ttl,
        bloom_bits,
        lease_term,
        lease_margin,
        retention_interval_secs,
        repack_threshold,
        repack_interval_secs,
        issuer_keys,
        trusted_touch_writers,
        retention_by_domain,
    })
}

async fn open_backend(
    cli: &Cli,
    resolved: &ResolvedCompactorArgs,
) -> Result<Arc<dyn ObjectStore>, String> {
    if let Some(store_url) = &resolved.store_url {
        if let Some(path) = store_url.strip_prefix("file://") {
            let backend = FsStore::open(PathBuf::from(path)).map_err(|err| err.to_string())?;
            return Ok(Arc::new(backend));
        } else if let Some(rest) = store_url.strip_prefix("s3://") {
            let (bucket, prefix) = match rest.split_once('/') {
                Some((b, p)) => (b.to_owned(), p.trim_matches('/').to_owned()),
                None => (rest.to_owned(), String::new()),
            };
            let s3_cfg = build_s3_config(
                bucket,
                prefix,
                cli.s3_region.clone(),
                cli.s3_endpoint.clone(),
                cli.s3_path_style,
            );
            return Ok(Arc::new(S3Store::from_config(s3_cfg).await));
        } else if store_url.starts_with("gs://") {
            let (bucket, prefix) = parse_gs_url(store_url)
                .ok_or_else(|| format!("invalid gs:// URL `{store_url}`"))?;
            return open_gcs_backend(bucket, prefix, cli.gs_endpoint.clone()).await;
        }
        return Err(format!(
            "unsupported --store URL `{store_url}` (expected file://, s3://, or gs://)"
        ));
    }

    if let Some(root) = &cli.fs_root {
        let backend = FsStore::open(root.clone()).map_err(|err| err.to_string())?;
        Ok(Arc::new(backend))
    } else if let Some(bucket) = &cli.s3_bucket {
        let s3_cfg = build_s3_config(
            bucket.clone(),
            cli.s3_prefix.clone(),
            cli.s3_region.clone(),
            cli.s3_endpoint.clone(),
            cli.s3_path_style,
        );
        Ok(Arc::new(S3Store::from_config(s3_cfg).await))
    } else if let Some(gs_bucket) = &cli.gs_bucket {
        let url = if gs_bucket.starts_with("gs://") {
            gs_bucket.clone()
        } else if cli.gs_prefix.trim_matches('/').is_empty() {
            format!("gs://{gs_bucket}")
        } else {
            format!("gs://{gs_bucket}/{}", cli.gs_prefix.trim_matches('/'))
        };
        let (bucket, prefix) =
            parse_gs_url(&url).ok_or_else(|| format!("invalid GCS target `{url}`"))?;
        open_gcs_backend(bucket, prefix, cli.gs_endpoint.clone()).await
    } else {
        Err(
            "specify one of --store <URL>, --fs-root <PATH>, --s3-bucket <BUCKET>, --gs-bucket <BUCKET>, or --config <PATH>"
                .to_owned(),
        )
    }
}

async fn execute(cli: Cli) -> Result<(), String> {
    let resolved = resolve_args(&cli)?;

    let clock = Arc::new(SystemClock::new());
    let nonces = OsNonceSource::new();
    let nonce = nonces.next_nonce().map_err(|err| err.to_string())?;
    let holder = format!(
        "{}-{}-{}",
        resolved.holder_prefix,
        std::process::id(),
        hex_encode(&nonce[..4])
    );

    let keys = CompactorKeys::from_files(&resolved.snapshot_key_file, &resolved.ts_key_file)
        .map_err(|err| err.to_string())?;

    let mut configs = Vec::with_capacity(resolved.domains.len());
    for domain in &resolved.domains {
        let mut config =
            CompactorConfig::with_defaults(holder.clone(), domain.clone(), keys.clone());
        config.issuer_keys = resolved.issuer_keys.clone();
        config.bloom_bits = resolved.bloom_bits;
        config.timestamp_ttl_secs = resolved.timestamp_ttl;
        config.lease_term_secs = resolved.lease_term;
        config.lease_margin_secs = resolved.lease_margin;
        config.retention_interval_secs = resolved.retention_interval_secs;
        config.repack_threshold = resolved.repack_threshold;
        config.repack_interval_secs = resolved.repack_interval_secs;
        config.dry_run = cli.dry_run;
        config.trusted_touch_writers = resolved.trusted_touch_writers.clone();
        config.retention_by_ns = resolved
            .retention_by_domain
            .get(domain)
            .cloned()
            .unwrap_or_default();
        config.validate().map_err(|err| err.to_string())?;
        configs.push(config);
    }

    let probe_prefix = probe_prefix_for_domains(&resolved.domains)?;
    let backend = open_backend(&cli, &resolved).await?;
    let store = TypedStore::open_create_swap(backend, &probe_prefix, &nonces)
        .await
        .map_err(|err| err.to_string())?;
    if store.mode() != OpenMode::CreateSwap && store.mode() != OpenMode::ReadWrite {
        return Err(CompactError::UnsupportedStoreMode.to_string());
    }

    let mut compactors = Vec::with_capacity(configs.len());
    for config in configs {
        let c = Compactor::from_store(
            store.clone(),
            Arc::clone(&clock) as Arc<dyn terrane_store::Clock>,
            config,
        )
        .map_err(|err| err.to_string())?;
        compactors.push(c);
    }

    install_seccomp_profile()?;
    run_loop(
        compactors,
        cli.once,
        cli.dry_run,
        cli.json,
        resolved.poll_seconds,
    )
    .await
    .map_err(|err| err.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if !cli.once {
        init_tracing(tracing::Level::INFO);
    }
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
            "--retention-interval-secs",
            "60",
            "--repack-threshold",
            "0.40",
            "--repack-interval-secs",
            "900",
            "--once",
            "--dry-run",
        ])?;
        assert_eq!(cli.store.as_deref(), Some("file:///tmp/store"));
        assert_eq!(cli.domain.as_deref(), Some("public"));
        assert_eq!(cli.poll_seconds, Some(15));
        assert_eq!(cli.timestamp_ttl, Some(300));
        assert_eq!(cli.bloom_bits, Some(8192));
        assert_eq!(cli.lease_term, Some(120));
        assert_eq!(cli.lease_margin, Some(20));
        assert_eq!(cli.retention_interval_secs, Some(60));
        assert_eq!(cli.repack_threshold, Some(0.40));
        assert_eq!(cli.repack_interval_secs, Some(900));
        assert!(cli.once);
        assert!(cli.dry_run);
        Ok(())
    }

    #[test]
    fn parse_domain_arg_handles_public_private_prefix_and_bare_names() -> TestResult {
        assert_eq!(parse_domain_arg("public")?, Domain::Public);
        assert_eq!(
            parse_domain_arg("private/team-a")?,
            Domain::Private(b"team-a".to_vec())
        );
        assert_eq!(
            parse_domain_arg("team-a")?,
            Domain::Private(b"team-a".to_vec())
        );
        assert!(parse_domain_arg("private/").is_err());
        assert!(parse_domain_arg("bad/nested/name").is_err());

        assert_eq!(probe_prefix_for_domains(&[Domain::Public])?, "public/");
        assert_eq!(
            probe_prefix_for_domains(&[Domain::Private(b"team-a".to_vec())])?,
            "private/team-a/"
        );
        assert_eq!(
            probe_prefix_for_domains(&[Domain::Public, Domain::Private(b"team-a".to_vec())])?,
            ""
        );
        Ok(())
    }

    #[test]
    fn config_toml_resolves_multi_domain_exposures_retention_and_keys() -> TestResult {
        let tmp = tempfile::TempDir::new()?;
        let cfg_path = tmp.path().join("config.toml");
        fs::write(
            &cfg_path,
            r#"
issuers = ["79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"]
ipcDir = "/run/terrane"

[[tiers]]
kind = "directory"
location = "file:///var/lib/terrane/store"
home = true

[[exposures]]
view = "nix-public"
domain = "public"
surface = "nix"
endpoint = "https://cache.example.test/nix"
reader = "following"
tokenFile = "/var/lib/terrane/tokens/nix.token"
retention = 86400
quotaBytes = 1073741824

[[exposures]]
view = "reapi-team-a"
domain = "team-a"
surface = "reapi"
endpoint = "https://cache.example.test/reapi"
reader = "following"
tokenFile = "/var/lib/terrane/tokens/reapi.token"
retention = 3600
quotaBytes = 536870912

[catalog]
catalogId = "0102030405060708090a0b0c0d0e0f10"
snapshotKeys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
tsKeys = ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
compactLeaseTerm = 240
compactLeaseMargin = 25

[compactor]
holder = "compact-node-1"
snapshotKeyFile = "/var/lib/terrane/keys/snapshot.key"
tsKeyFile = "/var/lib/terrane/keys/timestamp.key"
pollSeconds = 10
timestampTtl = 180
bloomBits = 16384
trustedTouchWriters = ["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]
"#,
        )?;
        let cli = Cli::try_parse_from([
            "terrane-compact",
            "--config",
            &cfg_path.display().to_string(),
        ])?;
        let resolved = resolve_args(&cli)?;
        assert_eq!(
            resolved.store_url.as_deref(),
            Some("file:///var/lib/terrane/store")
        );
        assert_eq!(resolved.domains.len(), 2);
        assert!(resolved.domains.contains(&Domain::Public));
        assert!(
            resolved
                .domains
                .contains(&Domain::Private(b"team-a".to_vec()))
        );

        let pub_ret = resolved
            .retention_by_domain
            .get(&Domain::Public)
            .ok_or("missing public retention")?;
        assert_eq!(
            pub_ret.get(b"nix".as_slice()),
            Some(&NsRetention {
                idle_ttl: Some(86_400),
                quota_bytes: Some(1_073_741_824),
            })
        );
        let priv_ret = resolved
            .retention_by_domain
            .get(&Domain::Private(b"team-a".to_vec()))
            .ok_or("missing private retention")?;
        assert_eq!(
            priv_ret.get(b"reapi-cas".as_slice()),
            Some(&NsRetention {
                idle_ttl: Some(3_600),
                quota_bytes: Some(536_870_912),
            })
        );
        assert_eq!(
            priv_ret.get(b"reapi-ac".as_slice()),
            Some(&NsRetention {
                idle_ttl: Some(3_600),
                quota_bytes: Some(536_870_912),
            })
        );

        assert_eq!(resolved.holder_prefix, "compact-node-1");
        assert_eq!(
            resolved.snapshot_key_file,
            PathBuf::from("/var/lib/terrane/keys/snapshot.key")
        );
        assert_eq!(
            resolved.ts_key_file,
            PathBuf::from("/var/lib/terrane/keys/timestamp.key")
        );
        assert_eq!(resolved.poll_seconds, 10);
        assert_eq!(resolved.timestamp_ttl, 180);
        assert_eq!(resolved.bloom_bits, 16384);
        assert_eq!(resolved.lease_term, 240);
        assert_eq!(resolved.lease_margin, 25);
        assert_eq!(resolved.issuer_keys.len(), 1);
        assert!(
            resolved
                .trusted_touch_writers
                .contains(&Digest::new([0xCC; 32]))
        );
        assert!(is_transient_error(&CompactError::ManifestVanished {
            key: "public/manifests/e0000000000000000001-00000000000000000001.cbor".to_owned(),
        }));
        assert!(!is_transient_error(&CompactError::CorruptCatalogState {
            detail: "equivocation".to_owned(),
        }));
        Ok(())
    }
}
