//! Durable Objects (`HubDb` and sharded request-execution objects) for the Worker runtime.

use std::sync::Arc;

use axum::Router;
use futures_util::lock::Mutex;
use worker::{DurableObject, Env, Method, Request, Response, Result, State, durable_object};

use aos_hub_db::db::Database;
use aos_hub_service::service::RpcService;
use aos_hub_service::web::console::ConsoleDeps;

use super::jobs::{record_job_envelope, run_cron, run_job_envelope};
#[cfg(feature = "do-e2e")]
use super::router::router_from_do_e2e;
use super::router::{RouterRuntimeKind, router_from};
use super::{HUB_DEPLOYMENT_ID, HUB_LAYER7_DELIVERY_HOSTS, verify_internal_auth};

/// Cached shared-router dependencies for one request-execution shard.
#[derive(Clone)]
struct HubShardRuntime {
    router: Router,
    service: Arc<RpcService>,
    console_deps: ConsoleDeps,
    remote_sql_metrics: crate::remotebackend::RemoteSqlMetrics,
    delivery_attestation_verifier:
        Option<Arc<aos_hub_service::delivery_attestation::IngressAssertionVerifier>>,
}

async fn shard_request_runtime(
    env: &Env,
    runtime: &Mutex<Option<HubShardRuntime>>,
) -> Result<HubShardRuntime> {
    let mut runtime = runtime.lock().await;
    if let Some(runtime) = runtime.as_ref() {
        return Ok(runtime.clone());
    }

    let remote_sql_metrics = crate::remotebackend::RemoteSqlMetrics::default();
    let db = Arc::new(Database::attach(Box::new(
        crate::remotebackend::RemoteHubBackend::with_metrics(env, remote_sql_metrics.clone()),
    )));
    let (router, service, console_deps, delivery_attestation_verifier) =
        router_from(env, db, RouterRuntimeKind::ExecutionShard).await?;
    let initialized = HubShardRuntime {
        router,
        service,
        console_deps,
        remote_sql_metrics,
        delivery_attestation_verifier,
    };
    *runtime = Some(initialized.clone());
    Ok(initialized)
}

async fn execute_sharded_request(
    shard: &'static str,
    env: &Env,
    runtime: &Mutex<Option<HubShardRuntime>>,
    req: Request,
) -> Result<Response> {
    crate::tracinglog::init();
    let path = req
        .url()
        .ok()
        .map(|url| url.path().to_string())
        .unwrap_or_else(|| "<invalid>".to_string());
    if path.starts_with("/_internal/") || path.starts_with("/_admin/") {
        return Response::error("not found", 404);
    }
    let method = format!("{:?}", req.method());
    let runtime = shard_request_runtime(env, runtime).await?;
    let started_at = worker::Date::now().as_millis();
    let sql_before = runtime.remote_sql_metrics.snapshot();
    let layer7_delivery_hosts = env
        .var(HUB_LAYER7_DELIVERY_HOSTS)
        .ok()
        .map(|value| value.to_string());
    let response = crate::bridge::dispatch(
        runtime.router,
        runtime.service.as_ref(),
        runtime.console_deps,
        runtime.delivery_attestation_verifier.as_deref(),
        layer7_delivery_hosts.as_deref(),
        req,
    )
    .await?;
    let duration_ms = worker::Date::now().as_millis().saturating_sub(started_at);
    let sql = runtime.remote_sql_metrics.snapshot().since(sql_before);
    let existing_timing = response
        .headers()
        .get("server-timing")?
        .filter(|value| !value.is_empty());
    let shard_timing = format!(
        "hubexec;dur={duration_ms}, hubsql;dur={};desc=\"{} calls\"",
        sql.duration_ms, sql.calls
    );
    let timing = existing_timing
        .map(|existing| format!("{existing}, {shard_timing}"))
        .unwrap_or(shard_timing);
    // A nested dispatcher may return a Fetch-backed response with immutable
    // headers. Always install a mutable copy before appending diagnostics.
    let headers = response.headers().clone();
    headers.set("server-timing", &timing)?;
    let response = response.with_headers(headers);
    worker::console_log!(
        "hub_shard_request shard={shard} method={method} path={path} status={} duration_ms={duration_ms} sql_calls={} sql_ms={} sql_rows_read={}",
        response.status_code(),
        sql.calls,
        sql.duration_ms,
        sql.rows_read,
    );
    Ok(response)
}

/// Instance-wide request-execution shard.
#[durable_object]
pub struct HubControlShard {
    pub(super) env: Env,
    runtime: Mutex<Option<HubShardRuntime>>,
}

impl DurableObject for HubControlShard {
    fn new(_state: State, env: Env) -> Self {
        Self {
            env,
            runtime: Mutex::new(None),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        execute_sharded_request("control", &self.env, &self.runtime, req).await
    }
}

/// Resource-affine tenant request-execution shard.
#[durable_object]
pub struct HubTenantShard {
    pub(super) env: Env,
    runtime: Mutex<Option<HubShardRuntime>>,
}

impl DurableObject for HubTenantShard {
    fn new(_state: State, env: Env) -> Self {
        Self {
            env,
            runtime: Mutex::new(None),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        execute_sharded_request("tenant", &self.env, &self.runtime, req).await
    }
}

/// Resource-affine registry request-execution shard.
#[durable_object]
pub struct HubRegistryShard {
    pub(super) env: Env,
    runtime: Mutex<Option<HubShardRuntime>>,
}

impl DurableObject for HubRegistryShard {
    fn new(_state: State, env: Env) -> Self {
        Self {
            env,
            runtime: Mutex::new(None),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        execute_sharded_request("registry", &self.env, &self.runtime, req).await
    }
}

/// Resource-affine binary-cache request-execution shard.
#[durable_object]
pub struct HubCacheShard {
    pub(super) env: Env,
    runtime: Mutex<Option<HubShardRuntime>>,
}

impl DurableObject for HubCacheShard {
    fn new(_state: State, env: Env) -> Self {
        Self {
            env,
            runtime: Mutex::new(None),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        execute_sharded_request("cache", &self.env, &self.runtime, req).await
    }
}

/// The colocated-SQLite system-of-record Durable Object.
///
/// Internal and administrative requests are forwarded directly to this
/// DO. Public requests may also run here when execution sharding is off or
/// in read-only cutover mode. The DO runs the **same shared router**
/// ([`router_from`]) over a
/// [`SqlDoBackend`](crate::sqldobackend) whose SQLite lives in the DO's own
/// thread — so the request makes one hop to the DO's region and every query
/// is local to the object. The schema is the shared
/// `MIGRATIONS`, applied to the DO's SQLite on first use (`ensure_migrated`).
#[cfg(not(feature = "do-e2e"))]
#[derive(Clone)]
struct HubRequestRuntime {
    router: Router,
    service: Arc<RpcService>,
    console_deps: ConsoleDeps,
    sql_metrics: crate::sqldobackend::SqlDoMetrics,
    delivery_attestation_verifier:
        Option<Arc<aos_hub_service::delivery_attestation::IngressAssertionVerifier>>,
}

fn recovery_identity(env: &Env) -> Result<(String, String)> {
    let database_instance = env
        .var("HUB_DATABASE_INSTANCE")
        .map_err(|_| {
            worker::Error::RustError("HUB_DATABASE_INSTANCE is required for recovery".to_owned())
        })?
        .to_string();
    let deployment_id = env
        .var(HUB_DEPLOYMENT_ID)
        .map_err(|_| {
            worker::Error::RustError("HUB_DEPLOYMENT_ID is required for recovery".to_owned())
        })?
        .to_string();
    if database_instance.trim().is_empty() || deployment_id.trim().is_empty() {
        return Err(worker::Error::RustError(
            "HubDb recovery requires non-empty database and deployment identities".to_owned(),
        ));
    }
    Ok((database_instance, deployment_id))
}

#[durable_object]
pub struct HubDb {
    pub(super) state: State,
    pub(super) env: Env,
    pitr: crate::pitr::DurableObjectPitr,
    schema_drift: Mutex<crate::runtime_gate::SchemaDriftRecheckTracker>,
    #[cfg(not(feature = "do-e2e"))]
    request_runtime: Mutex<Option<HubRequestRuntime>>,
}

impl DurableObject for HubDb {
    fn new(state: State, env: Env) -> Self {
        let raw_state = state._inner();
        let pitr = crate::pitr::DurableObjectPitr::new(raw_state.storage().ok());
        let state = State::from(raw_state);
        HubDb {
            state,
            env,
            pitr,
            schema_drift: Mutex::new(crate::runtime_gate::SchemaDriftRecheckTracker::default()),
            #[cfg(not(feature = "do-e2e"))]
            request_runtime: Mutex::new(None),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        // Durable Objects execute in an isolate distinct from the outer
        // Worker, so they must install their own tracing subscriber.
        crate::tracinglog::init();

        // Recovery must remain available when the current schema migration
        // fails. These exact POST routes still require the seal and live
        // deployment identity below, and never access the relational router.
        let recovery_request = req.method() == Method::Post
            && req.url().is_ok_and(|url| {
                matches!(
                    url.path(),
                    "/_admin/recovery/bookmark" | "/_admin/recovery/restore"
                )
            });
        #[cfg(feature = "do-e2e")]
        if req.method() == Method::Post && req.url()?.path() == "/_e2e/schema-initialization" {
            if !verify_internal_auth(&self.env, &req) {
                return Response::error("forbidden", 403);
            }
            let action = req.text().await?;
            let backend = crate::sqldobackend::SqlDoBackend::new(self.state.storage());
            let before = backend
                .e2e_schema_fingerprint()
                .await
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            let result = match action.as_str() {
                "seed-master2" => backend.e2e_seed_master_two().await,
                "initialize" => self.ensure_migrated().await,
                "inspect" => Ok(()),
                _ => return Response::error("unknown fixture action", 400),
            };
            let after = backend
                .e2e_schema_fingerprint()
                .await
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            return Response::from_json(
                &serde_json::json!({"accepted":result.is_ok(),"before":before,"after":after}),
            );
        }
        let health_probe_request = matches!(req.method(), Method::Get | Method::Head)
            && req
                .url()
                .is_ok_and(|url| matches!(url.path(), "/healthz" | "/-/health"));
        if health_probe_request {
            let check = self.verify_schema_for_health_probe().await;
            let (status, drift_header, body) = match &check {
                Ok(()) => crate::runtime_gate::worker_health_probe_outcome(Ok(())),
                Err(err) => {
                    let detail = format!("{err:#}");
                    worker::console_error!("hubdb healthz schema drift: {detail}");
                    crate::runtime_gate::worker_health_probe_outcome(Err(&detail))
                }
            };
            let headers = worker::Headers::new();
            headers.set("cache-control", "no-store, max-age=0")?;
            headers.set("content-type", "text/plain; charset=utf-8")?;
            headers.set("x-aos-schema-drift", drift_header)?;
            headers.set("x-content-type-options", "nosniff")?;
            let response = if req.method() == Method::Head {
                Response::empty()?.with_status(status)
            } else {
                Response::ok(body)?.with_status(status)
            };
            return Ok(response.with_headers(headers));
        }

        if !recovery_request {
            if let Err(err) = self.ensure_migrated().await {
                return Response::error(format!("hubdb migrate: {err:#}"), 500);
            }
        }
        // Live-workerd bootstrap (`do-e2e` only, never production). This
        // endpoint installs disposable topology and authentication state;
        // subsequent multipart requests use the ordinary outer Worker,
        // HubDb, bridge, shared router/service, SqlDoBackend, and the
        // feature-gated disk-backed surface-provider boundary.
        #[cfg(feature = "do-e2e")]
        {
            let path = req
                .url()
                .ok()
                .map(|u| u.path().to_string())
                .unwrap_or_default();
            if req.method() == Method::Post && path == "/_e2e/r2-js-contract" {
                return match crate::surface::e2e_assert_r2_js_shape().await {
                    Ok(()) => Response::ok("ok"),
                    Err(error) => Response::error(format!("R2 JS contract: {error:#}"), 500),
                };
            }
            if req.method() == Method::Post && path == "/_e2e/managed-registry-bootstrap" {
                let body = req.bytes().await.unwrap_or_default();
                return self.e2e_managed_registry_bootstrap(&body).await;
            }
            if req.method() == Method::Post && path == "/_e2e/rescan-image-cache" {
                return self.e2e_rescan_image_cache().await;
            }
        }
        // Seal-gated control-plane. Background queue isolates use
        // `/_internal/sql` for short database operations; the cron/job
        // endpoints remain compatible administrative entry points. Root
        // bootstrap uses `/_admin/bootstrap-root`. All require
        // `x-hub-seal`, so forwarded external callers cannot reach them.
        {
            let path = req
                .url()
                .ok()
                .map(|u| u.path().to_string())
                .unwrap_or_default();
            if req.method() == Method::Post
                && (path == "/_internal/cron"
                    || path == "/_internal/job"
                    || path == crate::remotebackend::REMOTE_SQL_PATH
                    || path == "/_admin/bootstrap-root"
                    || path == "/_admin/recovery/bookmark"
                    || path == "/_admin/recovery/restore")
            {
                if !verify_internal_auth(&self.env, &req) {
                    return Response::error("forbidden", 403);
                }
                if path == crate::remotebackend::REMOTE_SQL_PATH {
                    let body = match req.bytes().await {
                        Ok(body) => body,
                        Err(error) => {
                            return Response::error(format!("remote SQL body: {error}"), 400);
                        }
                    };
                    let operation = match crate::remoteprotocol::decode_request(&body) {
                        Ok(operation) => operation,
                        Err(error) => {
                            return Response::error(format!("remote SQL decode: {error}"), 400);
                        }
                    };
                    drop(body);
                    let backend = crate::sqldobackend::SqlDoBackend::new(self.state.storage());
                    return match crate::remotebackend::execute_remote_sql(&backend, operation).await
                    {
                        Ok(response) => Response::from_json(&response),
                        Err(error) => Response::error(format!("remote SQL: {error:#}"), 500),
                    };
                }
                if path == "/_internal/cron" {
                    let envelope = aos_hub_service::jobs::JobEnvelope::new(
                        aos_hub_service::jobs::Job::DispatchMaintenance,
                    );
                    return match run_cron(Some(&self.state), &self.env, &envelope, None).await {
                        Ok(()) => Response::ok("ok"),
                        Err(error) => Response::error(format!("cron: {error}"), 500),
                    };
                }
                if path == "/_admin/bootstrap-root" {
                    #[derive(serde::Deserialize)]
                    struct BootstrapRoot {
                        email: String,
                        password: String,
                    }
                    let body: BootstrapRoot = match req.json().await {
                        Ok(body) => body,
                        Err(err) => {
                            return Response::error(format!("bootstrap-root decode: {err}"), 400);
                        }
                    };
                    let db = Database::attach(Box::new(crate::sqldobackend::SqlDoBackend::new(
                        self.state.storage(),
                    )));
                    return match db.bootstrap_root(&body.email, &body.password).await {
                        Ok((email, user_id)) => Response::from_json(
                            &serde_json::json!({ "email": email, "user_id": user_id }),
                        ),
                        Err(err) => Response::error(format!("bootstrap-root: {err:#}"), 500),
                    };
                }
                if path == "/_admin/recovery/bookmark" {
                    const MAX_SAFE_JS_TIMESTAMP_MS: u64 = (1_u64 << 53) - 1;
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct BookmarkRequest {
                        timestamp_ms: Option<u64>,
                    }
                    let body: BookmarkRequest = match req.json().await {
                        Ok(body) => body,
                        Err(err) => {
                            return Response::error(
                                format!("recovery bookmark decode: {err}"),
                                400,
                            );
                        }
                    };
                    if body
                        .timestamp_ms
                        .is_some_and(|timestamp| timestamp > MAX_SAFE_JS_TIMESTAMP_MS)
                    {
                        return Response::error(
                            "recovery timestamp exceeds safe JavaScript integer range",
                            400,
                        );
                    }
                    let (database_instance, deployment_id) = match recovery_identity(&self.env) {
                        Ok(identity) => identity,
                        Err(error) => {
                            return Response::error(format!("recovery identity: {error}"), 500);
                        }
                    };
                    let bookmark = match self
                        .pitr
                        .bookmark(body.timestamp_ms.map(|ms| ms as f64))
                        .await
                    {
                        Ok(bookmark) => bookmark,
                        Err(error) => {
                            return Response::error(format!("recovery bookmark: {error}"), 500);
                        }
                    };
                    return Response::from_json(&serde_json::json!({
                        "schema_version": "aos.hub.worker-recovery-bookmark/v1",
                        "database_instance": database_instance,
                        "deployment_id": deployment_id,
                        "bookmark": bookmark,
                        "requested_timestamp_ms": body.timestamp_ms,
                        "captured_at_ms": worker::Date::now().as_millis(),
                    }));
                }
                if path == "/_admin/recovery/restore" {
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct RestoreRequest {
                        bookmark: String,
                        confirm_database_instance: String,
                        confirm_deployment_id: String,
                    }
                    let body: RestoreRequest = match req.json().await {
                        Ok(body) => body,
                        Err(err) => {
                            return Response::error(format!("recovery restore decode: {err}"), 400);
                        }
                    };
                    let (database_instance, deployment_id) = match recovery_identity(&self.env) {
                        Ok(identity) => identity,
                        Err(error) => {
                            return Response::error(format!("recovery identity: {error}"), 500);
                        }
                    };
                    if body.confirm_database_instance != database_instance
                        || body.confirm_deployment_id != deployment_id
                    {
                        return Response::error(
                            "restore confirmation differs from the live deployment",
                            409,
                        );
                    }
                    if body.bookmark.is_empty()
                        || body.bookmark.len() > 4096
                        || body
                            .bookmark
                            .chars()
                            .any(|character| character.is_control())
                    {
                        return Response::error("invalid recovery bookmark", 400);
                    }
                    let undo_bookmark = match self.pitr.schedule_restore(&body.bookmark).await {
                        Ok(bookmark) => bookmark,
                        Err(error) => {
                            return Response::error(
                                format!("schedule recovery restore: {error}"),
                                500,
                            );
                        }
                    };
                    return Response::from_json(&serde_json::json!({
                        "schema_version": "aos.hub.worker-recovery-restore/v1",
                        "database_instance": database_instance,
                        "deployment_id": deployment_id,
                        "restore_bookmark": body.bookmark,
                        "undo_bookmark": undo_bookmark,
                        "restart_required": true,
                    }));
                }
                let envelope: aos_hub_service::jobs::JobEnvelope = match req.json().await {
                    Ok(envelope) => envelope,
                    Err(err) => return Response::error(format!("job decode: {err}"), 400),
                };
                if let Err(error) =
                    record_job_envelope(&envelope, Some(&self.state), &self.env).await
                {
                    return Response::error(format!("job: {error}"), 500);
                }
                return match run_job_envelope(&envelope, Some(&self.state), &self.env).await {
                    Ok(()) => Response::ok("ok"),
                    Err(error) => Response::error(format!("job: {error}"), 500),
                };
            }
        }
        #[cfg(feature = "do-e2e")]
        {
            let db = Arc::new(Database::attach(Box::new(
                crate::sqldobackend::SqlDoBackend::new(self.state.storage()),
            )));
            let (router, service, console_deps) =
                router_from_do_e2e(&self.state, &self.env, db).await?;
            let layer7_delivery_hosts = self
                .env
                .var(HUB_LAYER7_DELIVERY_HOSTS)
                .ok()
                .map(|value| value.to_string());
            return crate::bridge::dispatch(
                router,
                &service,
                console_deps,
                None,
                layer7_delivery_hosts.as_deref(),
                req,
            )
            .await;
        }
        // The DO runs the same shared router as the native shell.
        #[cfg(not(feature = "do-e2e"))]
        {
            let runtime = self.request_runtime().await?;
            let method = format!("{:?}", req.method());
            let path = req
                .url()
                .ok()
                .map(|url| url.path().to_string())
                .unwrap_or_else(|| "<invalid>".to_string());
            let started_at = worker::Date::now().as_millis();
            let sql_before = runtime.sql_metrics.snapshot();
            let layer7_delivery_hosts = self
                .env
                .var(HUB_LAYER7_DELIVERY_HOSTS)
                .ok()
                .map(|value| value.to_string());
            let result = crate::bridge::dispatch(
                runtime.router,
                runtime.service.as_ref(),
                runtime.console_deps,
                runtime.delivery_attestation_verifier.as_deref(),
                layer7_delivery_hosts.as_deref(),
                req,
            )
            .await;
            let duration_ms = worker::Date::now().as_millis().saturating_sub(started_at);
            let sql = runtime.sql_metrics.snapshot().since(sql_before);
            let status = result
                .as_ref()
                .map(worker::Response::status_code)
                .unwrap_or(500);
            worker::console_log!(
                "hub_do_request method={method} path={path} status={status} duration_ms={duration_ms} sql_statements={} sql_queries={} sql_mutations={} sql_transactions={} sql_changes_queries={} sql_rows_read={} sql_rows_written={}",
                sql.statements,
                sql.queries,
                sql.mutations,
                sql.transactions,
                sql.affected_count_queries,
                sql.rows_read,
                sql.rows_written,
            );
            result
        }
    }
}

impl HubDb {
    /// Applies and validates the colocated schema on first activation and
    /// periodically re-verifies schema lineage and `minimum_serving_generation`
    /// every 30 seconds (`LIFE-4`).
    async fn ensure_migrated(&self) -> anyhow::Result<()> {
        self.run_schema_check(false).await
    }

    /// Actively verifies schema lineage and `minimum_serving_generation` for
    /// `/healthz` and `/-/health` readiness probes without waiting for the
    /// 30-second periodic cadence (`LIFE-4`).
    async fn verify_schema_for_health_probe(&self) -> anyhow::Result<()> {
        self.run_schema_check(true).await
    }

    async fn run_schema_check(&self, force_health_probe: bool) -> anyhow::Result<()> {
        let mut tracker = self.schema_drift.lock().await;
        let now = aos_hub_model::clock::now_unix_secs();
        let action = if force_health_probe {
            tracker.check_for_health_probe()
        } else {
            tracker.check_at(now)
        };
        if action == crate::runtime_gate::SchemaCheckAction::Fresh {
            return Ok(());
        }

        let backend = crate::sqldobackend::SqlDoBackend::new(self.state.storage());
        let max_compat = self
            .env
            .var(aos_hub_db::backend::schema_lineage::MAX_COMPATIBLE_SCHEMA_VERSION_ENV)
            .ok()
            .map(|value| value.to_string());
        let window =
            aos_hub_db::backend::schema_lineage::ServingVersionWindow::from_max_compatible_str(
                max_compat.as_deref(),
            )?;
        let result = match action {
            crate::runtime_gate::SchemaCheckAction::Migrate => {
                crate::sqldobackend::ensure_migrated_with_window(&backend, window).await
            }
            crate::runtime_gate::SchemaCheckAction::RecheckDrift => {
                crate::sqldobackend::verify_schema_identity_window(&backend, window).await
            }
            crate::runtime_gate::SchemaCheckAction::Fresh => Ok(()),
        };
        match result {
            Ok(()) => {
                tracker.mark_verified(now);
                Ok(())
            }
            Err(error) => {
                tracker.record_drift(format!("{error:#}"));
                Err(error)
            }
        }
    }

    /// Builds immutable request dependencies once per object activation.
    #[cfg(not(feature = "do-e2e"))]
    async fn request_runtime(&self) -> Result<HubRequestRuntime> {
        let mut runtime = self.request_runtime.lock().await;
        if let Some(runtime) = runtime.as_ref() {
            return Ok(runtime.clone());
        }

        let sql_metrics = crate::sqldobackend::SqlDoMetrics::default();
        let db = Arc::new(Database::attach(Box::new(
            crate::sqldobackend::SqlDoBackend::with_metrics(
                self.state.storage(),
                sql_metrics.clone(),
            ),
        )));
        let (router, service, console_deps, delivery_attestation_verifier) =
            router_from(&self.env, db, RouterRuntimeKind::Colocated).await?;
        let initialized = HubRequestRuntime {
            router,
            service,
            console_deps,
            sql_metrics,
            delivery_attestation_verifier,
        };
        *runtime = Some(initialized.clone());
        Ok(initialized)
    }
}
