//! Cron maintenance dispatch, queue job execution, mirror sync, domain probes, and webhooks.

use std::sync::Arc;

use worker::{Env, Result, State};

use aos_hub_db::db::Database;
use aos_hub_service::fetch::SurfaceProvider as _;

use crate::consoleports::{
    WorkerCloudflareControlPlaneClient, WorkerHttpClient, WorkerReindexer,
    WorkerStorageCredentialProbeProvider,
};
use crate::scheduled_maintenance_jobs;

use super::{
    HUB_CLOUDFLARE_API_TOKEN, HUB_DNS_JSON_ENDPOINT, HUB_ROUTE_PUBLICATION_MANIFEST,
    HUB_ROUTE_PUBLICATION_PUBLIC_KEY, container_rollout, hybrid_mode, purge_registry_browse_cache,
    worker_egress,
};

pub(super) fn job_backend(
    state: Option<&State>,
    env: &Env,
) -> Box<dyn aos_hub_db::backend::Backend> {
    match state {
        Some(state) => Box::new(crate::sqldobackend::SqlDoBackend::new(state.storage())),
        None => Box::new(crate::remotebackend::RemoteHubBackend::new(env)),
    }
}

async fn rebuild_worker_directory(db: &Database, env: &Env) -> Result<()> {
    let namespace = env.kv(crate::handlers::bindings::KV_SESSIONS)?;
    let kv = crate::workerkv::WorkerKv::new(namespace);
    aos_hub_service::directory::rebuild(db, &kv)
        .await
        .map(|_| ())
        .map_err(|error| worker::Error::RustError(format!("rebuild registry directory: {error:#}")))
}

/// Fans a maintenance tick out into independent bounded queue jobs.
///
/// This database-only pass intentionally performs no provider, webhook,
/// DNS, or KV I/O. A slow registry or cache therefore cannot hold the
/// global database object for the duration of every other maintenance job.
pub(super) async fn run_cron(
    state: Option<&State>,
    env: &Env,
    parent: &aos_hub_service::jobs::JobEnvelope,
    parent_claim_token: Option<&str>,
) -> Result<()> {
    let now = now_for_worker();
    let db = Arc::new(aos_hub_db::db::Database::attach(job_backend(state, env)));
    let maint = crate::maintenance::run_database_maintenance(Arc::clone(&db), now).await;
    if let Some(retention) = &maint.retention {
        let total = retention.total_deleted();
        if total > 0 {
            worker::console_log!("scheduled: retention_prune deleted {total} rows");
        }
    }
    for slug in &maint.purged_orgs {
        worker::console_log!("scheduled: purged expired org {slug}");
    }
    for error in &maint.errors {
        worker::console_error!("scheduled: maintenance error: {error}");
    }
    let (_, newly_materialized_delivery_ids) = db
        .materialize_topology_events_with_delivery_ids()
        .await
        .map_err(|error| {
            worker::Error::RustError(format!("materialize webhook deliveries: {error:#}"))
        })?;
    let due_delivery_ids = db.list_due_delivery_ids(now, 100).await.map_err(|error| {
        worker::Error::RustError(format!("list due webhook deliveries: {error:#}"))
    })?;
    let registries = db
        .list_registries()
        .await
        .map_err(|error| worker::Error::RustError(format!("list registries: {error:#}")))?;
    let caches = db
        .list_binary_caches()
        .await
        .map_err(|error| worker::Error::RustError(format!("list caches: {error:#}")))?;

    let mut jobs = scheduled_maintenance_jobs(container_rollout(env)?);
    jobs.extend(
        registries
            .into_iter()
            .map(|registry| aos_hub_service::jobs::Job::Reindex {
                registry_id: registry.id,
            }),
    );
    jobs.extend(
        caches
            .into_iter()
            .filter(|cache| cache.deleted_at.is_none())
            .map(|cache| aos_hub_service::jobs::Job::RescanCache { cache_id: cache.id }),
    );
    let delivery_ids = newly_materialized_delivery_ids
        .into_iter()
        .chain(due_delivery_ids)
        .collect::<std::collections::BTreeSet<_>>();
    jobs.extend(
        delivery_ids
            .into_iter()
            .map(|delivery_id| aos_hub_service::jobs::Job::DeliverWebhook { delivery_id }),
    );

    let envelopes = jobs
        .into_iter()
        .map(|job| {
            let cursor = match &job {
                aos_hub_service::jobs::Job::RunTopologyProbes => "topology".to_string(),
                aos_hub_service::jobs::Job::RecoverCacheWrites => "cache-recovery".to_string(),
                aos_hub_service::jobs::Job::RecoverOciUploads => "oci-recovery".to_string(),
                aos_hub_service::jobs::Job::RunCacheGc => "cache-gc".to_string(),
                aos_hub_service::jobs::Job::RunOciGc => "oci-gc".to_string(),
                aos_hub_service::jobs::Job::ProbeOciConditionalDeletes => {
                    "oci-conditional-delete-probes".to_string()
                }
                aos_hub_service::jobs::Job::InventoryOciProviders => {
                    "oci-provider-inventory".to_string()
                }
                aos_hub_service::jobs::Job::RebuildDirectory => "directory".to_string(),
                aos_hub_service::jobs::Job::Reindex { registry_id } => {
                    format!("registry:{registry_id}")
                }
                aos_hub_service::jobs::Job::RescanCache { cache_id } => {
                    format!("cache:{cache_id}")
                }
                aos_hub_service::jobs::Job::DeliverWebhook { delivery_id } => {
                    format!("webhook:{delivery_id}")
                }
                _ => "maintenance".to_string(),
            };
            parent.continued(job, cursor)
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .map_err(|error| worker::Error::RustError(format!("build maintenance jobs: {error:#}")))?;
    let queue = crate::workerqueue::WorkerQueue::from_env_with_db(env, Arc::clone(&db))?;
    match parent_claim_token {
        Some(claim_token) => queue
            .enqueue_envelopes_under_claim(&parent.operation_id, claim_token, &envelopes)
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("enqueue maintenance jobs under claim: {error:#}"))
            })?,
        None => queue.enqueue_envelopes(&envelopes).await.map_err(|error| {
            worker::Error::RustError(format!("enqueue maintenance jobs: {error:#}"))
        })?,
    }
    worker::console_log!(
        "maintenance dispatch enqueued {} bounded jobs",
        envelopes.len()
    );
    Ok(())
}

async fn deliver_webhook(
    db: &aos_hub_db::db::Database,
    env: &Env,
    delivery: &aos_hub_db::db::DueDelivery,
) -> Result<()> {
    if aos_hub_model::url_guard::is_safe_remote_url(&delivery.url).is_err() {
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "failed",
            None,
            delivery.attempts + 1,
            None,
        )
        .await
        .map_err(|error| {
            worker::Error::RustError(format!("commit rejected webhook URL: {error:#}"))
        })?;
        return Ok(());
    }
    let secrets = crate::secretversions::from_env(env)?;
    let secret = match secrets.resolve(&delivery.secret_version_ref).await {
        Ok(secret) => secret,
        Err(_) => {
            schedule_webhook_retry(db, delivery, None).await?;
            return Ok(());
        }
    };
    if aos_hub_model::secret_version::verify_secret_fingerprint(
        &secret,
        &delivery.credential_fingerprint,
    )
    .is_err()
    {
        drop(secret);
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "failed",
            None,
            delivery.attempts + 1,
            None,
        )
        .await
        .map_err(|error| {
            worker::Error::RustError(format!("commit credential mismatch: {error:#}"))
        })?;
        return Ok(());
    }
    let now_secs = now_for_worker();
    // Enforce the per-item claim-expiry posting guard (`CTL-15`:
    // `now + postTimeout + margin <= claim_expires_at`) before starting the POST.
    let required_budget = crate::consoleports::WEBHOOK_POST_TIMEOUT_SECS.saturating_add(10);
    if now_secs < 0
        || delivery.claim_expires_at <= 0
        || (now_secs as u64).saturating_add(required_budget) > delivery.claim_expires_at as u64
    {
        return Ok(());
    }
    let timestamp = u64::try_from(now_secs).unwrap_or(0);
    let timestamp_header = timestamp.to_string();
    let signature =
        aos_hub_model::webhook::sign_body_bytes(secret.expose_bytes(), delivery.payload.as_bytes());
    let signature_v1 = aos_hub_model::webhook::sign_delivery_bytes(
        secret.expose_bytes(),
        &delivery.delivery_id,
        timestamp,
        delivery.payload.as_bytes(),
    );
    drop(secret);
    let egress = match worker_egress(env) {
        Ok(egress) => egress,
        Err(_) => {
            schedule_webhook_retry(db, delivery, None).await?;
            return Ok(());
        }
    };
    let response = match egress
        .send_webhook(
            &delivery.url,
            delivery.payload.as_bytes().to_vec(),
            &delivery.event,
            &signature,
            &delivery.delivery_id,
            &timestamp_header,
            &signature_v1,
        )
        .await
    {
        Ok(response) => response,
        Err(_) => {
            schedule_webhook_retry(db, delivery, None).await?;
            return Ok(());
        }
    };
    let attempts = delivery.attempts + 1;
    if (200..300).contains(&response.status_code()) {
        db.mark_delivery(
            delivery.id,
            &delivery.claim_token,
            "delivered",
            Some(i64::from(response.status_code())),
            attempts,
            None,
        )
        .await
        .map_err(|error| worker::Error::RustError(format!("commit webhook outcome: {error:#}")))
    } else {
        schedule_webhook_retry(db, delivery, Some(i64::from(response.status_code()))).await
    }
}

async fn schedule_webhook_retry(
    db: &aos_hub_db::db::Database,
    delivery: &aos_hub_db::db::DueDelivery,
    response_code: Option<i64>,
) -> Result<()> {
    let attempts = delivery.attempts + 1;
    let (status, next_attempt_at) = if attempts >= aos_hub_model::webhook::MAX_ATTEMPTS {
        ("failed", None)
    } else {
        (
            "pending",
            Some(now_for_worker().saturating_add(aos_hub_model::webhook::backoff_secs(attempts))),
        )
    };
    db.mark_delivery(
        delivery.id,
        &delivery.claim_token,
        status,
        response_code,
        attempts,
        next_attempt_at,
    )
    .await
    .map_err(|error| worker::Error::RustError(format!("commit webhook retry: {error:#}")))
}

pub(super) fn now_for_worker() -> i64 {
    aos_hub_model::clock::now_unix_secs()
}

/// Records a manual `/_internal/job` envelope in `worker_job_executions`
/// before calling [`run_job_envelope`] so even direct administrative job
/// triggers obey the `RUN-8` record-first contract.
pub(super) async fn record_job_envelope(
    envelope: &aos_hub_service::jobs::JobEnvelope,
    state: Option<&State>,
    env: &Env,
) -> Result<()> {
    envelope
        .validate()
        .map_err(|error| worker::Error::RustError(format!("invalid envelope: {error:#}")))?;
    let payload_digest = envelope
        .payload_digest()
        .map_err(|error| worker::Error::RustError(format!("job payload digest: {error:#}")))?;
    let db = aos_hub_db::db::Database::attach(job_backend(state, env));
    db.record_worker_job(
        &envelope.operation_id,
        envelope.kind(),
        &payload_digest,
        now_for_worker(),
    )
    .await
    .map_err(|error| worker::Error::RustError(format!("record job: {error:#}")))?;
    Ok(())
}

/// Claims, executes, and durably completes one versioned queue operation.
pub(super) async fn run_job_envelope(
    envelope: &aos_hub_service::jobs::JobEnvelope,
    state: Option<&State>,
    env: &Env,
) -> Result<()> {
    use aos_hub_db::db::WorkerJobClaim;

    crate::worker_jobs::require_worker_only(hybrid_mode(env)?).map_err(|_| {
        worker::Error::RustError("Worker logical jobs are unavailable in Hybrid".into())
    })?;

    envelope
        .validate()
        .map_err(|error| worker::Error::RustError(format!("invalid envelope: {error:#}")))?;
    let payload_digest = envelope
        .payload_digest()
        .map_err(|error| worker::Error::RustError(format!("job payload digest: {error:#}")))?;
    let now = now_for_worker();
    let db = aos_hub_db::db::Database::attach(job_backend(state, env));
    let claim = db
        .claim_worker_job(
            &envelope.operation_id,
            envelope.kind(),
            &payload_digest,
            now,
            900,
        )
        .await
        .map_err(|error| worker::Error::RustError(format!("claim job: {error:#}")))?;
    let (claim_token, attempt) = match claim {
        WorkerJobClaim::Acquired {
            claim_token,
            attempt,
        } => (claim_token, attempt),
        WorkerJobClaim::Completed => {
            worker::console_log!(
                "job operation={} kind={} duplicate completed",
                envelope.operation_id,
                envelope.kind()
            );
            return Ok(());
        }
        WorkerJobClaim::Busy => {
            return Err(worker::Error::RustError(format!(
                "job operation {} is already running",
                envelope.operation_id
            )));
        }
        WorkerJobClaim::NotRecorded => {
            worker::console_error!(
                "job operation={} kind={} refused: no durable worker_job_executions row",
                envelope.operation_id,
                envelope.kind()
            );
            return Err(worker::Error::RustError(format!(
                "job operation {} was delivered without a durable record",
                envelope.operation_id
            )));
        }
        WorkerJobClaim::Exhausted => {
            worker::console_error!(
                "job operation={} kind={} lapsed after max claims",
                envelope.operation_id,
                envelope.kind()
            );
            return Ok(());
        }
    };
    worker::console_log!(
        "job operation={} kind={} attempt={} started",
        envelope.operation_id,
        envelope.kind(),
        attempt
    );

    let fence = WorkerJobEffectFence {
        db: &db,
        operation_id: &envelope.operation_id,
        claim_token: &claim_token,
    };

    match run_job(envelope, &fence, state, env).await {
        Ok(()) => db
            .complete_worker_job(&envelope.operation_id, &claim_token, now_for_worker())
            .await
            .map_err(|error| worker::Error::RustError(format!("complete job: {error:#}"))),
        Err(error) => {
            let detail = aos_hub_service::jobs::redacted_job_failure(&format!("{error:#}"));
            if let Err(release_error) = db
                .release_worker_job(
                    &envelope.operation_id,
                    &claim_token,
                    &detail,
                    now_for_worker(),
                )
                .await
            {
                return Err(worker::Error::RustError(format!(
                    "{error:#}; releasing job claim failed: {release_error:#}"
                )));
            }
            Err(error)
        }
    }
}

/// Durable lease fence verified and renewed before each Worker queue job side
/// effect (`RUN-8`, `RUN-16`).
struct WorkerJobEffectFence<'a> {
    db: &'a aos_hub_db::db::Database,
    operation_id: &'a str,
    claim_token: &'a str,
}

impl WorkerJobEffectFence<'_> {
    async fn assert_live(&self, stage: &str) -> Result<()> {
        let alive = self
            .db
            .renew_worker_job_claim(self.operation_id, self.claim_token, now_for_worker(), 900)
            .await
            .map_err(|error| {
                worker::Error::RustError(format!(
                    "verify worker job claim before {stage}: {error:#}"
                ))
            })?;
        if !alive {
            return Err(worker::Error::RustError(format!(
                "job operation {} lost its claim lease or was fenced before {stage}",
                self.operation_id
            )));
        }
        Ok(())
    }
}

/// Runs one deferred [`Job`](aos_hub_service::jobs::Job) in its caller's isolate.
///
/// Queue callers use the remote SQL backend; the retained internal endpoint
/// uses colocated SQL for compatibility and runtime tests.
async fn run_job(
    envelope: &aos_hub_service::jobs::JobEnvelope,
    fence: &WorkerJobEffectFence<'_>,
    state: Option<&State>,
    env: &Env,
) -> Result<()> {
    use aos_hub_service::jobs::Job;
    if !envelope.job.enabled_for(container_rollout(env)?) {
        worker::console_log!(
            "job operation={} kind={} skipped by rollout",
            envelope.operation_id,
            envelope.kind()
        );
        return Ok(());
    }
    fence.assert_live("job_dispatch").await?;
    let make = || job_backend(state, env);
    match &envelope.job {
        Job::DispatchMaintenance => run_cron(state, env, envelope, Some(fence.claim_token)).await?,
        Job::RunTopologyProbes => {
            // Registry deletion and due full-mirror syncs do not depend on
            // domain-probe configuration, so a probe failure must not stall them.
            let probes = run_domain_probes(make(), env).await;
            fence.assert_live("registry_deletions").await?;
            run_registry_deletions(make(), env, envelope, fence).await?;
            fence.assert_live("mirror_syncs").await?;
            run_due_mirror_syncs(make(), env).await;
            probes?;
        }
        Job::RecoverCacheWrites => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job recover cache writes R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!(
                    "job recover cache writes secret versions: {error}"
                ))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let provider = crate::surface::R2SurfaceProvider::new(
                bucket.clone(),
                Arc::clone(&db),
                Arc::clone(&secret_versions),
                Arc::clone(&egress),
            );
            let writers = crate::surface::R2SurfaceWriteProvider::new(
                bucket,
                Arc::clone(&db),
                secret_versions,
                egress,
            )
            .with_guard_env(env.clone());
            let now = now_for_worker();
            fence.assert_live("reap_cache_tombstones").await?;
            aos_hub_service::cache_scan::reap_due_cache_tombstones(&db, now)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("job recover cache tombstones: {error:#}"))
                })?;
            fence.assert_live("recover_expired_cache_writes").await?;
            aos_hub_service::cache_scan::recover_expired_cache_writes(
                &db,
                &provider,
                &writers,
                now,
                aos_hub_service::cache_scan::MAX_CLEANUP_ITEMS_PER_PASS,
            )
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("job recover expired cache writes: {error:#}"))
            })?;
        }
        Job::RecoverOciUploads => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job recover OCI uploads R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!(
                    "job recover OCI uploads secret versions: {error}"
                ))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let writers = crate::surface::R2SurfaceWriteProvider::new(
                bucket,
                Arc::clone(&db),
                secret_versions,
                egress,
            )
            .with_guard_env(env.clone());
            aos_hub_service::oci::recover_expired_oci_work(&db, &writers, now_for_worker(), 100)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("job recover OCI uploads: {error:#}"))
                })?;
        }
        Job::RunCacheGc => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job cache GC R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!("job cache GC secret versions: {error}"))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let writers: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
                crate::surface::R2SurfaceWriteProvider::new(
                    bucket,
                    Arc::clone(&db),
                    secret_versions,
                    egress,
                )
                .with_guard_env(env.clone()),
            );
            aos_hub_service::gc_controller::CacheGcDeletionController::new(db, writers)
                .run_due(now_for_worker(), 25)
                .await
                .map_err(|error| worker::Error::RustError(format!("job cache GC: {error:#}")))?;
        }
        Job::RunOciGc => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job OCI GC R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!("job OCI GC secret versions: {error}"))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider> =
                Arc::new(crate::surface::R2SurfaceProvider::new(
                    bucket.clone(),
                    Arc::clone(&db),
                    Arc::clone(&secret_versions),
                    Arc::clone(&egress),
                ));
            let writes: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
                crate::surface::R2SurfaceWriteProvider::new(
                    bucket,
                    Arc::clone(&db),
                    secret_versions,
                    egress,
                )
                .with_guard_env(env.clone()),
            );
            let report = crate::maintenance::run_oci_gc_and_repair(
                db,
                surfaces,
                writes,
                &envelope.operation_id,
                now_for_worker(),
                25,
            )
            .await;
            if !report.errors.is_empty() {
                return Err(worker::Error::RustError(format!(
                    "job OCI GC: {}",
                    report.errors.join("; ")
                )));
            }
        }
        Job::InventoryOciProviders => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job OCI provider inventory R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!(
                    "job OCI provider inventory secret versions: {error}"
                ))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let legacy = crate::surface::R2SurfaceProvider::new(
                bucket,
                Arc::clone(&db),
                secret_versions,
                egress,
            );
            let surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider> =
                Arc::new(crate::oci_inventory_surface::InventorySurfaceProvider::new(
                    env.clone(),
                    Arc::clone(&db),
                    legacy,
                ));
            let stats =
                aos_hub_service::oci_inventory_controller::OciProviderInventoryController::new(
                    Arc::clone(&db),
                    surfaces,
                )
                .run_due_bounded(
                    "worker-oci-inventory",
                    &envelope.operation_id,
                    now_for_worker(),
                    25,
                    // Only the controller's own canonical JSON continuation
                    // resumes a generation. The maintenance dispatcher labels
                    // its fan-out children with a plain cursor, which must
                    // start a fresh bounded pass rather than fail parsing.
                    envelope
                        .continuation
                        .as_ref()
                        .map(|continuation| continuation.cursor.as_str())
                        .filter(|cursor| cursor.starts_with('{')),
                    aos_hub_service::oci_inventory_controller::WORKER_OCI_INVENTORY_DISPATCH_BUDGET,
                )
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("job OCI provider inventory: {error:#}"))
                })?;
            if let Some(next) = crate::oci_inventory_follow_up(envelope, stats.continuation)
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "build OCI provider inventory continuation: {error:#}"
                    ))
                })?
            {
                fence
                    .assert_live("enqueue_oci_inventory_continuation")
                    .await?;
                crate::workerqueue::WorkerQueue::from_env_with_db(env, Arc::clone(&db))?
                    .enqueue_envelopes_under_claim(
                        &envelope.operation_id,
                        fence.claim_token,
                        &[next],
                    )
                    .await
                    .map_err(|error| {
                        worker::Error::RustError(format!(
                            "enqueue OCI provider inventory continuation: {error:#}"
                        ))
                    })?;
            }
        }
        Job::ProbeOciConditionalDeletes => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job OCI delete probes R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!("job OCI delete probes secret versions: {error}"))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider> =
                Arc::new(crate::surface::R2SurfaceProvider::new(
                    bucket.clone(),
                    Arc::clone(&db),
                    Arc::clone(&secret_versions),
                    Arc::clone(&egress),
                ));
            let writes: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
                crate::surface::R2SurfaceWriteProvider::new(
                    bucket,
                    Arc::clone(&db),
                    secret_versions,
                    egress,
                )
                .with_guard_env(env.clone()),
            );
            aos_hub_service::conditional_delete_probe::ConditionalDeleteProbeController::new(
                db, surfaces, writes,
            )
            .run_due(now_for_worker(), 10)
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("job OCI delete probes: {error:#}"))
            })?;
        }
        Job::RebuildDirectory => {
            let kv_ns = env
                .kv(crate::handlers::bindings::KV_SESSIONS)
                .map_err(|error| {
                    worker::Error::RustError(format!("job rebuild_directory binding: {error}"))
                })?;
            let db = aos_hub_db::db::Database::attach(make());
            let kv = crate::workerkv::WorkerKv::new(kv_ns);
            aos_hub_service::directory::rebuild(&db, &kv)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("job rebuild_directory: {error:#}"))
                })?;
        }
        Job::Reindex { registry_id } => {
            let Ok(bucket) = env.bucket(crate::handlers::bindings::R2) else {
                worker::console_error!("job reindex: R2 binding missing");
                return Err(worker::Error::RustError(
                    "job reindex: R2 binding missing".into(),
                ));
            };
            let secret_versions = match crate::secretversions::from_env(env) {
                Ok(resolver) => resolver,
                Err(err) => {
                    worker::console_error!("job reindex: secret-version resolver: {err}");
                    return Err(err);
                }
            };
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            match db.registry_by_id(*registry_id).await {
                Ok(Some(registry)) => {
                    let egress = match worker_egress(env) {
                        Ok(egress) => egress,
                        Err(error) => {
                            worker::console_error!("job reindex: {error}");
                            return Err(error);
                        }
                    };
                    let publication_state = db
                        .registry_publication_state(*registry_id)
                        .await
                        .map_err(|error| {
                            worker::Error::RustError(format!(
                                "job reindex {registry_id} publication state: {error:#}"
                            ))
                        })?;
                    let placement = db
                        .reconciled_surface_reader(aos_hub_db::db::SurfaceTarget::Registry(
                            *registry_id,
                        ))
                        .await
                        .map_err(|error| {
                            worker::Error::RustError(format!(
                                "job reindex {registry_id} placement: {error:#}"
                            ))
                        })?;
                    let build_id = crate::registry_index_build_id(
                        *registry_id,
                        registry.resource_version,
                        publication_state
                            .as_ref()
                            .and_then(|state| state.current_publication_id.as_deref()),
                        placement.id,
                    );
                    let reindexer = WorkerReindexer::new(
                        bucket,
                        Arc::clone(&db),
                        secret_versions,
                        egress,
                        placement,
                    );
                    let claim = db
                        .claim_registry_index_build(*registry_id, &build_id, now_for_worker(), 900)
                        .await
                        .map_err(|error| {
                            worker::Error::RustError(format!(
                                "job reindex {registry_id} generation claim: {error:#}"
                            ))
                        })?;
                    let (owner_token, base_generation, target_generation) = match claim {
                        aos_hub_db::db::RegistryIndexBuildClaim::Acquired {
                            owner_token,
                            base_generation,
                            target_generation,
                        } => (owner_token, base_generation, target_generation),
                        aos_hub_db::db::RegistryIndexBuildClaim::Busy => {
                            worker::console_log!(
                                "job reindex {registry_id}: another generation is building"
                            );
                            return Ok(());
                        }
                        aos_hub_db::db::RegistryIndexBuildClaim::AlreadyFinished => {
                            worker::console_log!(
                                "job reindex {registry_id}: generation already finished"
                            );
                            rebuild_worker_directory(db.as_ref(), env).await?;
                            purge_registry_browse_cache(env, &registry.slug).await?;
                            return Ok(());
                        }
                    };
                    let result = reindexer
                        .index_with_build_owner(&registry, Some((&build_id, &owner_token)))
                        .await
                        .and_then(crate::completed_index_outcome);
                    if let Err(error) = result {
                        let detail =
                            aos_hub_service::jobs::redacted_job_failure(&format!("{error:#}"));
                        if let Err(failure_error) = db
                            .fail_registry_index_build(
                                *registry_id,
                                &build_id,
                                &owner_token,
                                &detail,
                                now_for_worker(),
                            )
                            .await
                        {
                            return Err(worker::Error::RustError(format!(
                                "job reindex {registry_id}: {error:#}; recording generation failure: {failure_error:#}"
                            )));
                        }
                        return Err(worker::Error::RustError(format!(
                            "job reindex {registry_id}: {error:#}"
                        )));
                    }
                    let status = db
                        .index_status(*registry_id)
                        .await
                        .map_err(|error| {
                            worker::Error::RustError(format!(
                                "job reindex {registry_id} generation status: {error:#}"
                            ))
                        })?
                        .ok_or_else(|| {
                            worker::Error::RustError(format!(
                                "job reindex {registry_id} generation status disappeared"
                            ))
                        })?;
                    fence.assert_live("complete_registry_index_build").await?;
                    db.complete_registry_index_build(
                        *registry_id,
                        &build_id,
                        &owner_token,
                        base_generation,
                        target_generation,
                        status.generation,
                        status.content_digest.as_deref(),
                        now_for_worker(),
                    )
                    .await
                    .map_err(|error| {
                        worker::Error::RustError(format!(
                            "job reindex {registry_id} generation completion: {error:#}"
                        ))
                    })?;
                    fence.assert_live("post_reindex_cache_purge").await?;
                    rebuild_worker_directory(db.as_ref(), env).await?;
                    purge_registry_browse_cache(env, &registry.slug).await?;
                }
                Ok(None) => worker::console_log!("job reindex {registry_id}: registry gone"),
                Err(err) => {
                    return Err(worker::Error::RustError(format!(
                        "job reindex load {registry_id}: {err:#}"
                    )));
                }
            }
        }
        Job::RescanCache { cache_id } => {
            let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
                worker::Error::RustError(format!("job rescan cache R2 binding: {error}"))
            })?;
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!("job rescan cache secret versions: {error}"))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let provider = crate::surface::R2SurfaceProvider::new(
                bucket,
                Arc::clone(&db),
                secret_versions,
                egress,
            );
            crate::cache_rescan::run_rescan_cache_job(
                env,
                db,
                &provider,
                envelope,
                fence.claim_token,
                *cache_id,
            )
            .await?;
        }
        Job::ResetIndex { registry_id } => {
            let db = aos_hub_db::db::Database::attach(make());
            let Some(registry) = db.registry_by_id(*registry_id).await.map_err(|error| {
                worker::Error::RustError(format!("job reset index load {registry_id}: {error:#}"))
            })?
            else {
                worker::console_log!("job reset index {registry_id}: registry gone");
                return Ok(());
            };
            let starting_generation = db
                .index_status(registry.id)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job reset index status {registry_id}: {error:#}"
                    ))
                })?
                .map(|status| status.generation);
            let placement = db
                .reconciled_surface_reader(aos_hub_db::db::SurfaceTarget::Registry(registry.id))
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job reset index placement {registry_id}: {error:#}"
                    ))
                })?;
            db.mark_index_empty_from_placement_at_generation(
                registry.id,
                placement.id,
                starting_generation,
            )
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("job reset index {registry_id}: {error:#}"))
            })?;
        }
        Job::RefreshPublicationObject {
            registry_id,
            object_key,
        } => {
            let Ok(bucket) = env.bucket(crate::handlers::bindings::R2) else {
                return Err(worker::Error::RustError(
                    "job refresh publication object: R2 binding missing".into(),
                ));
            };
            let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
                worker::Error::RustError(format!(
                    "job refresh publication object secret versions: {error}"
                ))
            })?;
            let egress = worker_egress(env)?;
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            let state = db
                .registry_publication_state(*registry_id)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job refresh publication object state: {error:#}"
                    ))
                })?
                .ok_or_else(|| {
                    worker::Error::RustError(
                        "job refresh publication object: publication state missing".into(),
                    )
                })?;
            let publication_id = state.current_publication_id.ok_or_else(|| {
                worker::Error::RustError(
                    "job refresh publication object: current publication missing".into(),
                )
            })?;
            let object = db
                .registry_publication_upload_objects(&publication_id)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job refresh publication object manifest: {error:#}"
                    ))
                })?
                .into_iter()
                .find(|object| object.object_key == *object_key)
                .ok_or_else(|| {
                    worker::Error::RustError(
                        "job refresh publication object: object is not declared".into(),
                    )
                })?;
            let placement = db
                .reconciled_surface_reader(aos_hub_db::db::SurfaceTarget::Registry(*registry_id))
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job refresh publication object placement: {error:#}"
                    ))
                })?;
            let provider = crate::surface::R2SurfaceProvider::new(
                bucket,
                Arc::clone(&db),
                secret_versions,
                egress,
            );
            let fetch = provider
                .placement_fetcher(&placement)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job refresh publication object fetcher: {error:#}"
                    ))
                })?;
            let evidence = fetch
                .inventory_evidence(object_key)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "job refresh publication object read: {error:#}"
                    ))
                })?
                .ok_or_else(|| {
                    worker::Error::RustError(
                        "job refresh publication object: object is absent".into(),
                    )
                })?;
            let observed_hash = hex::encode(evidence.sha256);
            if observed_hash != object.expected_hash || evidence.size != object.expected_size {
                return Err(worker::Error::RustError(
                    "job refresh publication object: physical identity mismatch".into(),
                ));
            }
            let etag = evidence.strong_etag.ok_or_else(|| {
                worker::Error::RustError(
                    "job refresh publication object: strong version missing".into(),
                )
            })?;
            let etag = aos_hub_model::delivery_http::strong_if_match_etag(&etag)
                .map_err(|error| worker::Error::RustError(format!("{error:#}")))?;
            db.refresh_ready_registry_publication_object_presence(
                &publication_id,
                object.surface_object_id,
                placement.id,
                &observed_hash,
                evidence.size,
                &etag,
                now_for_worker(),
            )
            .await
            .map_err(|error| {
                worker::Error::RustError(format!(
                    "job refresh publication object record: {error:#}"
                ))
            })?;
        }
        Job::DeliverWebhook { delivery_id } => {
            let db = aos_hub_db::db::Database::attach(make());
            if let Some(delivery) = db
                .claim_delivery_by_stable_id(delivery_id, now_for_worker(), 60)
                .await
                .map_err(|error| worker::Error::RustError(format!("claim webhook: {error:#}")))?
            {
                deliver_webhook(&db, env, &delivery).await?;
            }
        }
        Job::RunAssessmentScan {
            registry_id,
            scan_id,
        } => {
            let db = aos_hub_db::db::Database::attach(make());
            let provider = aos_hub_service::assessment::UnavailableAssessmentProvider;
            aos_hub_service::assessment::execute_assessment_scan(
                &db,
                &provider,
                *registry_id,
                scan_id,
                now_for_worker(),
            )
            .await
            .map_err(|error| worker::Error::RustError(format!("run assessment scan: {error:#}")))?;
        }
        Job::DispatchAssessmentSchedules => {
            let db = Arc::new(aos_hub_db::db::Database::attach(make()));
            fence.assert_live("dispatch_assessment_schedules").await?;
            let queue = crate::workerqueue::WorkerQueue::from_env_with_db(env, Arc::clone(&db))?;
            aos_hub_service::assessment::dispatch_due_assessment_schedules(
                &db,
                &queue,
                now_for_worker(),
                32,
            )
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("dispatch assessment schedules: {error:#}"))
            })?;
        }
        Job::RegenerateSurface { .. } => {
            return Err(worker::Error::RustError(
                "regenerate_surface is unsupported".into(),
            ));
        }
    }
    Ok(())
}

/// Advances reviewed registry deletion operations on the Worker.
///
/// Provider inventories use the Worker dispatch budget; a pass that can
/// continue immediately enqueues a bounded follow-up topology pass.
async fn run_registry_deletions(
    backend: Box<dyn aos_hub_db::backend::Backend>,
    env: &Env,
    envelope: &aos_hub_service::jobs::JobEnvelope,
    fence: &WorkerJobEffectFence<'_>,
) -> Result<()> {
    let bucket = env.bucket(crate::handlers::bindings::R2).map_err(|error| {
        worker::Error::RustError(format!("registry deletions: R2 binding missing: {error}"))
    })?;
    let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
        worker::Error::RustError(format!("registry deletions: secret versions: {error:#}"))
    })?;
    let egress = worker_egress(env)?;
    let db = Arc::new(aos_hub_db::db::Database::attach(backend));
    let surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider> = Arc::new(
        crate::surface::R2SurfaceProvider::new(bucket, Arc::clone(&db), secret_versions, egress),
    );
    let stats = aos_hub_service::registry_delete_controller::RegistryDeletionController::new(
        Arc::clone(&db),
        surfaces,
        "worker-registry-delete",
        aos_hub_service::oci_inventory_controller::WORKER_OCI_INVENTORY_DISPATCH_BUDGET,
    )
    .run_due(5)
    .await
    .map_err(|error| worker::Error::RustError(format!("registry deletions: {error:#}")))?;
    if let Some(next) =
        crate::registry_deletion_follow_up(envelope, stats.follow_up_due).map_err(|error| {
            worker::Error::RustError(format!("build registry deletion follow-up: {error:#}"))
        })?
    {
        fence
            .assert_live("enqueue_registry_deletion_follow_up")
            .await?;
        crate::workerqueue::WorkerQueue::from_env_with_db(env, db)?
            .enqueue_envelopes_under_claim(&envelope.operation_id, fence.claim_token, &[next])
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("enqueue registry deletion follow-up: {error:#}"))
            })?;
    }
    Ok(())
}

async fn run_due_mirror_syncs(backend: Box<dyn aos_hub_db::backend::Backend>, env: &Env) {
    let Ok(bucket) = env.bucket(crate::handlers::bindings::R2) else {
        worker::console_error!("mirror sync: R2 binding missing");
        return;
    };
    let Ok(secret_versions) = crate::secretversions::from_env(env) else {
        worker::console_error!("mirror sync: secret-version resolver unavailable");
        return;
    };
    let Ok(egress) = worker_egress(env) else {
        worker::console_error!("mirror sync: Worker egress client unavailable");
        return;
    };
    let db = Arc::new(aos_hub_db::db::Database::attach(backend));
    let origin_fetch: Arc<dyn aos_hub_service::fetch::OriginFetch> =
        Arc::new(crate::surface::WorkerOriginFetch::new(Arc::clone(&egress)));
    let surface_write: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
        crate::surface::R2SurfaceWriteProvider::new(
            bucket,
            Arc::clone(&db),
            secret_versions,
            egress,
        )
        .with_guard_env(env.clone()),
    );
    let report =
        crate::maintenance::sync_due_mirrors(&db, &origin_fetch, &surface_write, now_for_worker())
            .await;
    if !report.synced.is_empty() || !report.failed.is_empty() {
        worker::console_log!(
            "mirror sync: synced={} failed={}",
            report.synced.len(),
            report.failed.len()
        );
    }
}

async fn run_domain_probes(
    backend: Box<dyn aos_hub_db::backend::Backend>,
    env: &Env,
) -> Result<()> {
    let endpoint = env.var(HUB_DNS_JSON_ENDPOINT).map_err(|error| {
        worker::Error::RustError(format!(
            "domain probes: {HUB_DNS_JSON_ENDPOINT} is not configured: {error}"
        ))
    })?;
    let db = Arc::new(aos_hub_db::db::Database::attach(backend));
    let tls_verifier = aos_hub_service::topology_probe::DomainTlsProbeVerifier::new();
    let egress = worker_egress(env)?;
    let route_http: Arc<dyn aos_hub_service::web::console::ports::HttpClient> =
        Arc::new(WorkerHttpClient::new(Arc::clone(&egress)));
    let mut controller = aos_hub_service::topology_probe::DomainProbeController::new(
        Arc::clone(&db),
        Arc::clone(&route_http),
        tls_verifier,
        endpoint.to_string(),
        "cloudflare-worker",
    )
    .map_err(|error| worker::Error::RustError(format!("domain probes: {error:#}")))?;
    let mut route_adapters =
        aos_hub_service::topology_probe::ControllerOwnedRouteObservationProvider::new();
    if let Ok(token) = env.secret(HUB_CLOUDFLARE_API_TOKEN) {
        let token = token.to_string();
        if !token.is_empty() {
            route_adapters = route_adapters.with_external(Arc::new(
                aos_hub_service::topology_probe::CloudflareRouteControlPlane::new(
                    Arc::new(WorkerCloudflareControlPlaneClient::new(
                        Arc::clone(&egress),
                        token,
                    )),
                    Arc::clone(&route_http),
                ),
            ));
        }
    }
    match (
        env.secret(HUB_ROUTE_PUBLICATION_MANIFEST).ok(),
        env.var(HUB_ROUTE_PUBLICATION_PUBLIC_KEY).ok(),
    ) {
        (Some(manifest), Some(public_key)) => {
            let direct = match aos_hub_service::topology_probe::SignedManifestRouteObservationProvider::from_signed_json(
                &manifest.to_string(),
                &public_key.to_string(),
                route_http,
            ) {
                Ok(direct) => direct,
                Err(error) => {
                    return Err(worker::Error::RustError(format!(
                        "route publication manifest: {error:#}"
                    )));
                }
            };
            route_adapters = route_adapters.with_direct(Arc::new(direct));
        }
        (None, None) => {}
        _ => {
            return Err(worker::Error::RustError(format!(
                "{HUB_ROUTE_PUBLICATION_MANIFEST} and {HUB_ROUTE_PUBLICATION_PUBLIC_KEY} must be configured together"
            )));
        }
    }
    controller = controller.with_route_observer(Arc::new(route_adapters));
    let secret_versions = crate::secretversions::from_env(env).map_err(|error| {
        worker::Error::RustError(format!("storage credential probes: {error:#}"))
    })?;
    controller = controller.with_storage_credential_probe(Arc::new(
        WorkerStorageCredentialProbeProvider::new(
            Arc::clone(&egress),
            Arc::clone(&secret_versions),
        ),
    ));
    if let Err(error) = controller.run_due(25).await {
        worker::console_error!("domain probes: {error:#}");
    }
    match env.bucket(crate::handlers::bindings::R2) {
        Ok(bucket) => {
            let placement_scans = aos_hub_service::placement_scan::PlacementScanController::new(
                Arc::clone(&db),
                Arc::new(crate::surface::R2SurfaceProvider::new(
                    bucket.clone(),
                    Arc::clone(&db),
                    Arc::clone(&secret_versions),
                    Arc::clone(&egress),
                )),
            )
            .with_writes(Arc::new(
                crate::surface::R2SurfaceWriteProvider::new(
                    bucket,
                    Arc::clone(&db),
                    secret_versions,
                    Arc::clone(&egress),
                )
                .with_guard_env(env.clone()),
            ));
            if let Err(error) = placement_scans.run_due(5).await {
                worker::console_error!("placement scans: {error:#}");
            }
        }
        Err(error) => {
            worker::console_error!("placement scans: R2 binding missing: {error}");
        }
    }
    Ok(())
}
