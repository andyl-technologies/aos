//! Operational helpers for `aos-hub serve` startup, dynamic manifest reloads,
//! zero-config `--dev` defaults, and on-demand maintenance dispatch.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use rand::Rng as _;
use tokio_util::sync::CancellationToken;

use aos_hub_native::db::Database;

/// Maximum wall-clock duration spent retrying paired Worker console readiness
/// during Hybrid startup before aborting.
pub(crate) const CONSOLE_READY_MAX_WAIT: Duration = Duration::from_secs(30);

/// Initial retry delay between failed `check_console_ready` attempts.
const CONSOLE_READY_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Maximum retry delay between failed `check_console_ready` attempts.
const CONSOLE_READY_MAX_BACKOFF: Duration = Duration::from_secs(4);

/// Polls the paired hybrid Worker's console readiness endpoint with bounded
/// exponential backoff up to `max_wait`.
///
/// Retrying startup readiness avoids cold-start race conditions when Native
/// and its paired Worker deploy or restart concurrently, while failing closed
/// once `max_wait` elapses.
pub(crate) async fn check_console_ready_with_retry(
    work: &aos_hub_native::storage_work::RemoteStorageWorkClient,
    max_wait: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + max_wait;
    let backoff = aos_core::retry::ExponentialBackoff::new(
        CONSOLE_READY_INITIAL_BACKOFF,
        CONSOLE_READY_MAX_BACKOFF,
    );
    let mut attempt: u32 = 0;

    loop {
        attempt = attempt.saturating_add(1);
        match work.check_console_ready().await {
            Ok(()) => {
                if attempt > 1 {
                    tracing::info!(
                        attempt,
                        "hybrid Worker console readiness succeeded after retry"
                    );
                }
                return Ok(());
            }
            Err(error) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(error).with_context(|| {
                        format!(
                            "hybrid Worker console readiness failed after {attempt} attempts ({}s budget)",
                            max_wait.as_secs()
                        )
                    });
                }
                let remaining = deadline.saturating_duration_since(now);
                let sleep_for = backoff
                    .delay_for_attempt(attempt.saturating_sub(1))
                    .min(remaining);
                tracing::warn!(
                    attempt,
                    retry_ms = sleep_for.as_millis() as u64,
                    error = %format!("{error:#}"),
                    "hybrid Worker console readiness check failed; retrying"
                );
                tokio::time::sleep(sleep_for).await;
            }
        }
    }
}

/// Builds a reloadable file loader that computes a metadata+content fingerprint
/// and re-reads the file via [`aos_hub_native::auth::seal::read_secret_file`].
///
/// Returning a fingerprint derived from both file metadata and SHA-256 content
/// allows [`SignedManifestRouteObservationProvider`] and
/// [`ManifestDomainProbeTerminatorProvider`] to pick up atomic file replacements
/// without restarting `aos-hub`.
pub(crate) fn make_reloadable_secret_file_loader(
    path: PathBuf,
) -> Arc<dyn Fn() -> Result<Option<(String, String)>> + Send + Sync> {
    use sha2::{Digest as _, Sha256};

    Arc::new(move || {
        let bytes = aos_hub_native::auth::seal::read_secret_file(&path)
            .with_context(|| format!("reading secret manifest at {}", path.display()))?;
        let text = String::from_utf8(bytes)
            .with_context(|| format!("secret manifest at {} is not UTF-8", path.display()))?;
        let content_digest = hex::encode(Sha256::digest(text.as_bytes()));
        let meta_fingerprint = std::fs::metadata(&path)
            .map(|meta| {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| (d.as_secs(), d.subsec_nanos()))
                    .unwrap_or((0, 0));
                format!("{}:{}:{}", mtime.0, mtime.1, meta.len())
            })
            .unwrap_or_default();
        let fingerprint = format!("{meta_fingerprint}:{content_digest}");
        Ok(Some((fingerprint, text)))
    })
}

/// Ensures an ephemeral development route-reservation keyring exists under
/// `root` with `0600` permissions when `--dev` is enabled and no explicit
/// keyring file was supplied.
pub(crate) fn ensure_dev_route_reservation_keys(root: &Path) -> Result<PathBuf> {
    let path = root.join("dev-route-reservation-keys.json");
    let key: [u8; 32] = rand::rng().random();
    let payload = serde_json::json!({
        "activeVersion": 1,
        "keys": [{
            "version": 1,
            "keyBase64": base64::engine::general_purpose::STANDARD.encode(key),
        }]
    });
    let bytes = serde_json::to_vec_pretty(&payload)?;
    if aos_hub_native::auth::seal::write_private_file_if_missing(&path, &bytes)? {
        tracing::info!(
            path = %path.display(),
            "generated dev route-reservation keyring for --dev mode"
        );
    }
    Ok(path)
}

/// Ensures an ephemeral development domain-probe signer manifest exists under
/// `root` with `0600` permissions when `--dev` is enabled and no explicit
/// manifest file was supplied.
pub(crate) fn ensure_dev_domain_probe_signers(root: &Path) -> Result<PathBuf> {
    let path = root.join("dev-domain-probe-signers.json");
    let seed: [u8; 32] = rand::rng().random();
    let payload = serde_json::json!([{
        "scope": "dev-deployment",
        "signerSecretRef": "*",
        "signingSeed": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed),
    }]);
    let bytes = serde_json::to_vec_pretty(&payload)?;
    if aos_hub_native::auth::seal::write_private_file_if_missing(&path, &bytes)? {
        tracing::info!(
            path = %path.display(),
            "generated dev domain-probe signer manifest for --dev mode"
        );
    }
    Ok(path)
}

/// Starts an in-process loopback DNS-over-JSON stub server for zero-config
/// `--dev` mode, stopping cleanly when `token` is cancelled.
pub(crate) async fn spawn_dev_dns_json_stub(token: CancellationToken) -> Result<String> {
    use axum::routing::get;
    use axum::{http::header, response::IntoResponse, Router};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding loopback --dev DNS-JSON stub")?;
    let addr = listener
        .local_addr()
        .context("reading loopback --dev DNS-JSON stub address")?;
    let app = Router::new().route(
        "/resolve",
        get(|| async {
            (
                [(header::CONTENT_TYPE, "application/dns-json")],
                r#"{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Answer":[]}"#,
            )
                .into_response()
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                token.cancelled().await;
            })
            .await;
    });
    let endpoint = format!("http://{addr}/resolve");
    tracing::info!(%endpoint, "started loopback DNS-JSON stub for --dev mode");
    Ok(endpoint)
}

/// Classifies whether an OCI provider-inventory error looks transient (network
/// hiccup, timeout, SQLite lock contention, or 5xx upstream status) versus a
/// non-transient token/schema/validation error that should reset any held
/// continuation cursor.
pub(crate) fn is_transient_inventory_error(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}").to_ascii_lowercase();
    text.contains("timed out")
        || text.contains("timeout")
        || text.contains("connection")
        || text.contains("temporarily unavailable")
        || text.contains("database is locked")
        || text.contains("database is busy")
        || text.contains("500")
        || text.contains("502")
        || text.contains("503")
        || text.contains("504")
        || text.contains("429")
}

/// Shared runtime handles used by the native on-demand maintenance dispatcher.
#[derive(Clone)]
pub(crate) struct MaintenanceContext {
    pub(crate) db: Arc<Database>,
    pub(crate) index_surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider>,
    pub(crate) surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider>,
    pub(crate) writers: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider>,
    pub(crate) domain_controller: Arc<aos_hub_service::topology_probe::DomainProbeController>,
    pub(crate) cache_gc: Arc<aos_hub_service::gc_controller::CacheGcDeletionController>,
    pub(crate) oci_gc: Arc<aos_hub_service::oci_gc_controller::OciGcDeletionController>,
    pub(crate) oci_untracked_repair:
        Arc<aos_hub_service::oci_gc_controller::OciUntrackedRepairController>,
    pub(crate) oci_inventory:
        Arc<aos_hub_service::oci_inventory_controller::OciProviderInventoryController>,
    pub(crate) conditional_delete_probes:
        Arc<aos_hub_service::conditional_delete_probe::ConditionalDeleteProbeController>,
    pub(crate) hybrid: bool,
    pub(crate) oci_gc_enabled: bool,
}

/// Executes one on-demand [`aos_hub_service::jobs::Job`] triggered through
/// `TriggerInstanceMaintenance`.
pub(crate) async fn execute_maintenance_job(
    ctx: &MaintenanceContext,
    job: aos_hub_service::jobs::Job,
    now_secs: i64,
) {
    use aos_hub_service::jobs::Job;

    let collector_id = if ctx.hybrid {
        "hybrid-oci-inventory"
    } else {
        "native-oci-inventory"
    };
    let gc_actor = if ctx.hybrid {
        "hybrid-oci-gc"
    } else {
        "native-oci-gc"
    };

    match job {
        Job::DispatchMaintenance => {
            Box::pin(execute_maintenance_job(
                ctx,
                Job::RunTopologyProbes,
                now_secs,
            ))
            .await;
            Box::pin(execute_maintenance_job(
                ctx,
                Job::RecoverCacheWrites,
                now_secs,
            ))
            .await;
            Box::pin(execute_maintenance_job(
                ctx,
                Job::RecoverOciUploads,
                now_secs,
            ))
            .await;
            Box::pin(execute_maintenance_job(ctx, Job::RunCacheGc, now_secs)).await;
            if ctx.oci_gc_enabled {
                Box::pin(execute_maintenance_job(
                    ctx,
                    Job::InventoryOciProviders,
                    now_secs,
                ))
                .await;
                Box::pin(execute_maintenance_job(
                    ctx,
                    Job::ProbeOciConditionalDeletes,
                    now_secs,
                ))
                .await;
                Box::pin(execute_maintenance_job(ctx, Job::RunOciGc, now_secs)).await;
            }
        }
        Job::RunTopologyProbes => {
            if let Err(error) = ctx.domain_controller.run_due(25).await {
                tracing::warn!(error = %format!("{error:#}"), "on-demand topology probe pass failed");
            }
        }
        Job::RecoverCacheWrites => {
            if let Err(error) =
                aos_hub_service::cache_scan::reap_due_cache_tombstones(&ctx.db, now_secs).await
            {
                tracing::warn!(error = %format!("{error:#}"), "on-demand cache tombstone reap failed");
            }
            if let Err(error) = aos_hub_service::cache_scan::recover_expired_cache_writes(
                &ctx.db,
                ctx.surfaces.as_ref(),
                ctx.writers.as_ref(),
                now_secs,
                aos_hub_service::cache_scan::MAX_CLEANUP_ITEMS_PER_PASS,
            )
            .await
            {
                tracing::warn!(error = %format!("{error:#}"), "on-demand expired cache write recovery failed");
            }
        }
        Job::RecoverOciUploads => {
            if let Err(error) = aos_hub_service::oci::recover_expired_oci_work(
                &ctx.db,
                ctx.writers.as_ref(),
                now_secs,
                100,
            )
            .await
            {
                tracing::warn!(error = %format!("{error:#}"), "on-demand OCI upload recovery failed");
            }
        }
        Job::RunCacheGc => {
            if let Err(error) = ctx.cache_gc.run_due(now_secs, 100).await {
                tracing::warn!(error = %format!("{error:#}"), "on-demand cache GC pass failed");
            }
        }
        Job::InventoryOciProviders => {
            if ctx.oci_gc_enabled {
                if let Err(error) = ctx
                    .oci_inventory
                    .run_due_bounded(
                        collector_id,
                        &format!("on-demand-inventory-{now_secs}"),
                        now_secs,
                        100,
                        None,
                        aos_hub_service::oci_inventory_controller::NATIVE_OCI_INVENTORY_DISPATCH_BUDGET,
                    )
                    .await
                {
                    tracing::warn!(error = %format!("{error:#}"), "on-demand OCI provider inventory failed");
                }
            }
        }
        Job::ProbeOciConditionalDeletes => {
            if ctx.oci_gc_enabled {
                if let Err(error) = ctx.conditional_delete_probes.run_due(now_secs, 10).await {
                    tracing::warn!(error = %format!("{error:#}"), "on-demand OCI conditional-delete probe failed");
                }
            }
        }
        Job::RunOciGc => {
            if ctx.oci_gc_enabled {
                let repair_actor = if ctx.hybrid {
                    "hybrid-oci-untracked-repair"
                } else {
                    "native-oci-untracked-repair"
                };
                if let Err(error) = ctx.oci_gc.run_due(gc_actor, now_secs, 100).await {
                    tracing::warn!(error = %format!("{error:#}"), "on-demand OCI GC pass failed");
                }
                if let Err(error) = ctx
                    .oci_untracked_repair
                    .run_due(repair_actor, now_secs, 100)
                    .await
                {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "on-demand OCI untracked repair pass failed"
                    );
                }
            }
        }
        Job::RebuildDirectory => {
            super::index_all(&ctx.db, ctx.index_surfaces.as_ref()).await;
        }
        Job::Reindex { registry_id } => {
            if let Ok(Some(registry)) = ctx.db.registry_by_id(registry_id).await {
                if let Ok(placement) = ctx
                    .db
                    .reconciled_surface_reader(aos_hub_db::db::SurfaceTarget::Registry(registry.id))
                    .await
                {
                    if let Ok(fetch) = ctx.index_surfaces.placement_fetcher(&placement).await {
                        if let Err(error) =
                            aos_hub_service::indexer::index_and_record_from_placement(
                                &ctx.db,
                                fetch.as_ref(),
                                &registry,
                                Some(placement.id),
                            )
                            .await
                        {
                            tracing::warn!(registry_id, error = %format!("{error:#}"), "on-demand reindex failed");
                        }
                    }
                }
            }
        }
        Job::RescanCache { cache_id } => {
            if let Ok(caches) = ctx.db.list_binary_caches().await {
                if let Some(cache) = caches
                    .into_iter()
                    .find(|c| c.id == cache_id && c.deleted_at.is_none())
                {
                    if let Err(error) = aos_hub_service::cache_scan::rescan_cache(
                        &ctx.db,
                        ctx.surfaces.as_ref(),
                        &cache,
                    )
                    .await
                    {
                        tracing::warn!(cache_id, error = %format!("{error:#}"), "on-demand cache rescan failed");
                    }
                }
            }
        }
        other => {
            tracing::debug!(
                ?other,
                "ignoring non-maintenance job on native maintenance queue"
            );
        }
    }
}
