//! Bounded background reaper for abandoned direct-upload sessions.
//!
//! Legacy cache-write-ticket and OCI-upload expiry sweepers deliberately skip
//! rows owned by non-terminal `direct_upload_sessions`, because those slots
//! belong to the direct-upload protocol. When a client crashes or abandons an
//! upload without calling `Abort`, those logical slots (`active_cache_slot = 1`,
//! `oci_blob_claims`, and reserved organization quota) would remain held
//! forever without this sweeper.
//!
//! Each sweep processes bounded cursor-ordered pages of:
//!
//! - expired non-terminal `direct_upload_sessions` (`expires_at <= now - grace`), and
//! - expired non-terminal `native_direct_uploads` (whose journal
//!   `original.expires_at <= now - grace`).
//!
//! When a provider/broker cleanup hook is attached, the reaper first fences
//! each overdue row into a non-terminal abort state (`abort_pending` or
//! `aborting`) via a SQL CAS before invoking external cleanup so a concurrent
//! commit can never lose its staged bytes. If the hook fails, the error is
//! logged and the row remains in its non-terminal abort state so subsequent
//! sweeps retry cleanup rather than prematurely marking it terminally
//! `aborted`. [`DirectUploadReaper`] retains its scan cursor across sweeps so
//! expired rows beyond the first `page_size * max_pages` active entries are
//! never permanently starved.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Result, ensure};
use aos_hub_db::db::{
    DEFAULT_REAP_LEASE_SECONDS, Database, ExpiredDirectUploadSession, MAX_DIRECT_UPLOAD_REAP_PAGE,
    NativeDirectUploadRecord,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Durable `instance_config` key storing the serialized [`DirectUploadReapCursor`].
pub const DIRECT_UPLOAD_REAP_CURSOR_CONFIG_KEY: &str = "direct_upload_reap_cursor";

/// Default safety grace (5 minutes) past `expires_at` before reaping an
/// abandoned direct upload session.
pub const DEFAULT_REAP_SAFETY_GRACE_SECONDS: i64 = 300;

/// Default maximum number of rows fetched per cursor page.
pub const DEFAULT_REAP_PAGE_SIZE: u32 = 64;

/// Default maximum number of pages scanned per table in a single sweep.
pub const DEFAULT_REAP_MAX_PAGES: u32 = 16;

/// Bounded sweep parameters for [`DirectUploadReaper`] and
/// [`reap_expired_direct_uploads`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectUploadReapConfig {
    /// Additional grace seconds past `expires_at` before a non-terminal
    /// session is considered abandoned (`>= 0`).
    pub safety_grace_seconds: i64,
    /// Rows fetched per cursor page (`1..=256`).
    pub page_size: u32,
    /// Maximum pages scanned per table in one sweep (`>= 1`).
    pub max_pages: u32,
    /// Durable claim lease duration in seconds (`>= 1`).
    pub lease_seconds: i64,
}

impl Default for DirectUploadReapConfig {
    fn default() -> Self {
        Self {
            safety_grace_seconds: DEFAULT_REAP_SAFETY_GRACE_SECONDS,
            page_size: DEFAULT_REAP_PAGE_SIZE,
            max_pages: DEFAULT_REAP_MAX_PAGES,
            lease_seconds: DEFAULT_REAP_LEASE_SECONDS,
        }
    }
}

impl DirectUploadReapConfig {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.safety_grace_seconds >= 0,
            "direct upload reaper safety grace must be non-negative"
        );
        ensure!(
            (1..=MAX_DIRECT_UPLOAD_REAP_PAGE).contains(&self.page_size),
            "direct upload reaper page size must be between 1 and {MAX_DIRECT_UPLOAD_REAP_PAGE}"
        );
        ensure!(
            self.max_pages >= 1,
            "direct upload reaper max pages must be at least 1"
        );
        ensure!(
            self.lease_seconds >= 1,
            "direct upload reaper lease seconds must be at least 1"
        );
        Ok(())
    }
}

/// Summary counters returned by one bounded direct-upload reap sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectUploadReapReport {
    /// Expired `direct_upload_sessions` rows inspected in this sweep.
    pub direct_sessions_scanned: u64,
    /// Expired `direct_upload_sessions` rows transitioned to `aborted`.
    pub direct_sessions_reaped: u64,
    /// Expired `direct_upload_sessions` rows already settled concurrently.
    pub direct_sessions_raced: u64,
    /// Expired `direct_upload_sessions` rows that failed to settle.
    pub direct_sessions_failed: u64,
    /// Expired `direct_upload_sessions` rows fenced before claiming because a
    /// hybrid `create-stage` outcome remains unknown (`UP-18`).
    pub direct_sessions_fenced: u64,
    /// Non-terminal `native_direct_uploads` rows inspected in this sweep.
    pub native_uploads_scanned: u64,
    /// Expired `native_direct_uploads` rows transitioned to `aborted`.
    pub native_uploads_reaped: u64,
    /// Expired `native_direct_uploads` rows already settled concurrently.
    pub native_uploads_raced: u64,
    /// Expired `native_direct_uploads` rows that failed to settle.
    pub native_uploads_failed: u64,
    /// Best-effort abort/cleanup hook invocations that returned an error.
    pub hook_failures: u64,
    /// `abort_unknown` `direct_upload_sessions` rows settled to `aborted` after
    /// confirmed provider/guard evidence.
    pub abort_unknown_settled: u64,
    /// `blocked_unknown` `native_direct_uploads` rows settled via background
    /// read-back recovery.
    pub native_unknown_settled: u64,
    /// Recorded direct-upload staging leaks positively removed and marked swept (`UP-19`).
    pub staging_leaks_swept: u64,
    /// Whether either table hit its page budget and may have more overdue rows.
    pub has_more: bool,
}

/// Persistent scan cursor carried across bounded reaper sweeps and persisted in
/// `instance_config` (`direct_upload_reap_cursor`) so restarts resume where the
/// previous pass left off instead of starving rows beyond `page_size * max_pages`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectUploadReapCursor {
    /// Last inspected `direct_upload_sessions.expires_at` boundary.
    #[serde(default)]
    pub direct_after_expires_at: i64,
    /// Last inspected `direct_upload_sessions.session_id` boundary.
    #[serde(default)]
    pub direct_after_session_id: String,
    /// Frozen expiry horizon (`expires_at <= horizon`) for the active
    /// `direct_upload_sessions` pass.
    #[serde(default)]
    pub direct_pass_horizon: Option<i64>,
    /// Last inspected `native_direct_uploads` expiry boundary.
    #[serde(default)]
    pub native_after_expires_at: i64,
    /// Last inspected `native_direct_uploads.session_id` boundary.
    #[serde(default)]
    pub native_after_session_id: String,
    /// Frozen expiry horizon (`expires_at <= horizon`) for the active
    /// `native_direct_uploads` pass.
    #[serde(default)]
    pub native_pass_horizon: Option<i64>,
    /// Last inspected `abort_unknown` `direct_upload_sessions.session_id` boundary.
    #[serde(default)]
    pub abort_unknown_after_session_id: String,
    /// Last inspected `blocked_unknown` `native_direct_uploads.session_id` boundary.
    #[serde(default)]
    pub native_unknown_after_session_id: String,
}

/// Optional provider/broker cleanup hook invoked after claiming an overdue row
/// into a non-terminal abort state and before finalizing terminal `aborted`.
///
/// Deployments may supply a hook to notify a Worker broker or abort provider
/// multipart state before the Hub releases logical SQL reservations. Hook
/// errors are logged and recorded in [`DirectUploadReapReport::hook_failures`],
/// leaving the session in its non-terminal abort state (`abort_pending` or
/// `aborting`) so subsequent sweeps retry cleanup.
#[async_trait]
pub trait DirectUploadReapHook: Send + Sync {
    /// Checks whether an expired `direct_upload_sessions` row may be claimed
    /// for abort, fencing hybrid sessions whose Worker DO journal still holds
    /// an unknown `create-stage` outcome (`UP-18`).
    ///
    /// Returning `Ok(false)` skips the row without mutating SQL state so the
    /// session cannot be prematurely reaped before its stage-creation arrival
    /// window resolves or positive absence is confirmed.
    ///
    /// # Errors
    ///
    /// Returns an error if the fence inspection fails; the reaper fails closed
    /// and skips claiming the row.
    async fn pre_claim_direct_session_allowed(
        &self,
        _session: &ExpiredDirectUploadSession,
        _now: i64,
    ) -> Result<bool> {
        Ok(true)
    }

    /// Attempts provider or broker cleanup for one claimed overdue
    /// `direct_upload_sessions` row.
    ///
    /// # Errors
    ///
    /// Returns an error if the optional provider or broker cleanup fails.
    async fn on_expired_direct_session(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<()>;

    /// Attempts provider or broker cleanup for one claimed overdue
    /// `direct_upload_sessions` row and optionally returns a 64-hex canonical
    /// settlement receipt digest binding the verified disposal evidence.
    ///
    /// Defaults to invoking [`Self::on_expired_direct_session`] and returning
    /// `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the optional provider or broker cleanup fails.
    async fn on_expired_direct_session_with_receipt(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<Option<String>> {
        self.on_expired_direct_session(session, now).await?;
        Ok(None)
    }

    /// Attempts provider cleanup for one claimed overdue
    /// `native_direct_uploads` row.
    ///
    /// # Errors
    ///
    /// Returns an error if the optional provider cleanup fails.
    async fn on_expired_native_upload(
        &self,
        upload: &NativeDirectUploadRecord,
        now: i64,
    ) -> Result<()>;

    /// Confirms provider/guard disposal for an `abort_unknown`
    /// `direct_upload_sessions` row and returns a 64-hex settlement receipt
    /// digest (`Ok(Some(digest))`) once cleanup is verified, or `Ok(None)` if
    /// the outcome remains unresolved.
    ///
    /// # Errors
    ///
    /// Returns an error if provider/guard confirmation fails.
    async fn confirm_abort_unknown_direct_session(
        &self,
        _session: &ExpiredDirectUploadSession,
        _now: i64,
    ) -> Result<Option<String>> {
        Ok(None)
    }

    /// Drives background read-back settlement for one `blocked_unknown`
    /// `native_direct_uploads` row once its dispatch lag has elapsed.
    ///
    /// Returns `Ok(true)` when uncertainty was resolved and persisted, or
    /// `Ok(false)` when the upload must remain in `blocked_unknown`.
    ///
    /// # Errors
    ///
    /// Returns an error if provider read-back or database persistence fails.
    async fn on_blocked_unknown_native_upload(
        &self,
        _upload: &NativeDirectUploadRecord,
        _now: i64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Removes one recorded direct-upload staging leak whose owning session has
    /// ended and whose `safe_sweep_at` horizon has elapsed (`UP-19`).
    ///
    /// Returns `Ok(true)` once provider removal or absence is positively
    /// confirmed, or `Ok(false)` to leave the leak unswept for a later sweep.
    ///
    /// # Errors
    ///
    /// Returns an error if provider cleanup fails.
    async fn sweep_staging_leak(
        &self,
        _leak: &aos_hub_db::db::DirectUploadStagingLeak,
        _now: i64,
    ) -> Result<bool> {
        Ok(false)
    }
}

/// Stateful wrapper around [`reap_expired_direct_uploads_with_cursor`] for
/// background tasks.
///
/// Retains a [`DirectUploadReapCursor`] across [`DirectUploadReaper::reap`]
/// calls so bounded sweeps traverse the entire keyspace in round-robin order
/// without starving overdue rows behind long-lived active uploads.
pub struct DirectUploadReaper {
    db: Arc<Database>,
    config: DirectUploadReapConfig,
    hook: Option<Arc<dyn DirectUploadReapHook>>,
    owner_id: String,
    cursor: Mutex<DirectUploadReapCursor>,
}

impl DirectUploadReaper {
    /// Constructs a reaper using [`DirectUploadReapConfig::default`], a fresh
    /// unique lease owner identifier, and no external cleanup hook.
    #[must_use]
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            config: DirectUploadReapConfig::default(),
            hook: None,
            owner_id: format!("reaper-{}", Uuid::new_v4()),
            cursor: Mutex::new(DirectUploadReapCursor::default()),
        }
    }

    /// Overrides the sweep page size, page budget, safety grace, and claim lease duration.
    #[must_use]
    pub fn with_config(mut self, config: DirectUploadReapConfig) -> Self {
        self.config = config;
        self
    }

    /// Overrides the durable claim lease owner identity used by this reaper.
    #[must_use]
    pub fn with_owner_id(mut self, owner_id: impl Into<String>) -> Self {
        self.owner_id = owner_id.into();
        self
    }

    /// Attaches an optional provider or broker cleanup hook.
    #[must_use]
    pub fn with_hook(mut self, hook: Arc<dyn DirectUploadReapHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Executes one bounded reap sweep at Unix timestamp `now`, loading any
    /// durable cursor from `instance_config`, advancing it, and persisting the
    /// updated cursor back to `instance_config` so restarts resume cleanly.
    ///
    /// Per-session hook and SQL timestamps advance automatically with elapsed
    /// wall-clock seconds so long sweeps never mint expired storage-work plans.
    ///
    /// # Errors
    ///
    /// Returns an error if `now` or the configuration is invalid, or if listing
    /// candidate pages from the database fails.
    pub async fn reap(&self, now: i64) -> Result<DirectUploadReapReport> {
        let started = aos_hub_model::clock::Instant::now();
        self.reap_with_clock(move || {
            let elapsed = i64::try_from(started.elapsed().as_secs()).unwrap_or(0);
            now.saturating_add(elapsed)
        })
        .await
    }

    /// Executes one bounded reap sweep using a live Unix-second clock `now_fn`.
    ///
    /// The expiry horizon for the sweep is anchored to the initial `now_fn()`
    /// reading so cursor passes remain deterministic, while every per-session
    /// fence check, cleanup hook, and lease operation samples `now_fn()` fresh
    /// so hybrid storage-work plans stay within their short validity window.
    ///
    /// # Errors
    ///
    /// Returns an error if the initial timestamp or configuration is invalid,
    /// or if listing candidate pages from the database fails.
    pub async fn reap_with_clock<F>(&self, now_fn: F) -> Result<DirectUploadReapReport>
    where
        F: Fn() -> i64 + Sync,
    {
        let mut cursor = match load_durable_reap_cursor(&self.db).await {
            Ok(Some(persisted)) => persisted,
            Ok(None) => self
                .cursor
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default(),
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "failed to load durable direct upload reap cursor; falling back to in-memory cursor"
                );
                self.cursor
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_default()
            }
        };
        let report = reap_expired_direct_uploads_with_clock(
            &self.db,
            now_fn,
            self.config,
            self.hook.as_deref(),
            &self.owner_id,
            &mut cursor,
        )
        .await?;
        if let Ok(mut guard) = self.cursor.lock() {
            *guard = cursor.clone();
        }
        if let Err(error) = save_durable_reap_cursor(&self.db, &cursor).await {
            tracing::warn!(
                error = %format!("{error:#}"),
                "failed to persist durable direct upload reap cursor"
            );
        }
        Ok(report)
    }
}

/// Loads the persisted [`DirectUploadReapCursor`] from `instance_config`, if any.
///
/// # Errors
///
/// Returns an error on database failure or malformed persisted cursor JSON.
pub async fn load_durable_reap_cursor(db: &Database) -> Result<Option<DirectUploadReapCursor>> {
    let Some(raw) = db
        .instance_config_get(DIRECT_UPLOAD_REAP_CURSOR_CONFIG_KEY)
        .await?
    else {
        return Ok(None);
    };
    let cursor: DirectUploadReapCursor = serde_json::from_str(&raw)?;
    Ok(Some(cursor))
}

/// Persists the [`DirectUploadReapCursor`] to `instance_config`.
///
/// # Errors
///
/// Returns an error on serialization or database write failure.
pub async fn save_durable_reap_cursor(
    db: &Database,
    cursor: &DirectUploadReapCursor,
) -> Result<()> {
    let encoded = serde_json::to_string(cursor)?;
    db.instance_config_set(DIRECT_UPLOAD_REAP_CURSOR_CONFIG_KEY, &encoded)
        .await
}

/// Reaps one bounded sweep of expired non-terminal `direct_upload_sessions`
/// and `native_direct_uploads` rows at Unix timestamp `now`, starting from the
/// beginning of each table.
///
/// For recurring background tasks, prefer [`DirectUploadReaper`] or
/// [`reap_expired_direct_uploads_with_cursor`] so the scan cursor advances
/// across sweeps and cannot starve overdue rows past `page_size * max_pages`.
///
/// # Errors
///
/// Returns an error for an invalid timestamp, invalid [`DirectUploadReapConfig`],
/// or a database error while listing candidate pages. Per-session settlement
/// failures are logged and counted in [`DirectUploadReapReport`] so one bad row
/// cannot stall the rest of the page.
pub async fn reap_expired_direct_uploads(
    db: &Database,
    now: i64,
    config: DirectUploadReapConfig,
    hook: Option<&dyn DirectUploadReapHook>,
) -> Result<DirectUploadReapReport> {
    let mut cursor = DirectUploadReapCursor::default();
    reap_expired_direct_uploads_with_cursor(db, now, config, hook, &mut cursor).await
}

/// Reaps one bounded sweep of expired non-terminal `direct_upload_sessions`
/// and `native_direct_uploads` rows at Unix timestamp `now`, resuming from and
/// updating `cursor`.
///
/// Eligible rows must satisfy `expires_at <= now - config.safety_grace_seconds`.
/// When `hook` is supplied, each overdue row is first fenced into a
/// non-terminal abort state via SQL CAS before invoking the hook; hook failures
/// leave the row non-terminal for retry on later sweeps. When `hook` is `None`,
/// each row transitions directly to `aborted` alongside its held
/// `cache_write_tickets` slot, `oci_upload_sessions` / `oci_blob_claims`, and
/// reserved `org_usage` quota inside a checked SQL batch.
///
/// # Errors
///
/// Returns an error for an invalid timestamp, invalid [`DirectUploadReapConfig`],
/// or a database error while listing candidate pages. Per-session settlement
/// failures are logged and counted in [`DirectUploadReapReport`] so one bad row
/// cannot stall the rest of the page.
pub async fn reap_expired_direct_uploads_with_cursor(
    db: &Database,
    now: i64,
    config: DirectUploadReapConfig,
    hook: Option<&dyn DirectUploadReapHook>,
    cursor: &mut DirectUploadReapCursor,
) -> Result<DirectUploadReapReport> {
    let owner_id = format!("reaper-{}", Uuid::new_v4());
    reap_expired_direct_uploads_with_cursor_and_owner(db, now, config, hook, &owner_id, cursor)
        .await
}

/// Reaps one bounded sweep of expired non-terminal `direct_upload_sessions`
/// and `native_direct_uploads` rows at Unix timestamp `now`, acquiring durable
/// claim leases under `owner_id` and resuming from/updating `cursor`.
///
/// Per-session hook and SQL timestamps advance with elapsed wall-clock seconds
/// from `now` while keeping the sweep's expiry horizon anchored at `now`.
///
/// # Errors
///
/// Returns an error for an invalid timestamp, invalid [`DirectUploadReapConfig`],
/// invalid `owner_id`, or a database error while listing candidate pages.
pub async fn reap_expired_direct_uploads_with_cursor_and_owner(
    db: &Database,
    now: i64,
    config: DirectUploadReapConfig,
    hook: Option<&dyn DirectUploadReapHook>,
    owner_id: &str,
    cursor: &mut DirectUploadReapCursor,
) -> Result<DirectUploadReapReport> {
    let started = aos_hub_model::clock::Instant::now();
    reap_expired_direct_uploads_with_clock(
        db,
        move || {
            let elapsed = i64::try_from(started.elapsed().as_secs()).unwrap_or(0);
            now.saturating_add(elapsed)
        },
        config,
        hook,
        owner_id,
        cursor,
    )
    .await
}

/// Reaps one bounded sweep of expired non-terminal `direct_upload_sessions`
/// and `native_direct_uploads` rows using a live Unix-second clock `now_fn`.
///
/// The scan's expiry horizon (`cutoff`) is computed once from the initial
/// `now_fn()` reading so cursor pagination stays deterministic. Every
/// per-session fence inspection, cleanup hook, claim lease, and settlement step
/// samples `now_fn()` monotonically so short-lived hybrid storage-work plans
/// never expire mid-sweep.
///
/// # Errors
///
/// Returns an error for an invalid initial timestamp, invalid
/// [`DirectUploadReapConfig`], invalid `owner_id`, or a database error while
/// listing candidate pages.
pub async fn reap_expired_direct_uploads_with_clock<F>(
    db: &Database,
    now_fn: F,
    config: DirectUploadReapConfig,
    hook: Option<&dyn DirectUploadReapHook>,
    owner_id: &str,
    cursor: &mut DirectUploadReapCursor,
) -> Result<DirectUploadReapReport>
where
    F: Fn() -> i64 + Sync,
{
    config.validate()?;
    let scan_start = now_fn();
    ensure!(
        scan_start > 0,
        "direct upload reap timestamp must be positive"
    );
    ensure!(
        !owner_id.is_empty() && owner_id.len() <= 128,
        "direct upload reaper owner id is invalid"
    );
    let cutoff = scan_start.saturating_sub(config.safety_grace_seconds);
    if cutoff <= 0 {
        return Ok(DirectUploadReapReport::default());
    }

    // Keep per-session timestamps monotonic and >= scan_start so SQL checks
    // (`now >= cutoff`) always hold even if a caller's clock jitters backwards.
    let last_now = AtomicI64::new(scan_start);
    let fresh_now = || {
        let sampled = now_fn();
        let mut current = last_now.load(Ordering::Relaxed);
        loop {
            let next = sampled.max(current);
            match last_now.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    };

    let mut report = DirectUploadReapReport::default();

    // 1. Bounded expiry-order sweep over expired `direct_upload_sessions`
    //    within a frozen per-pass horizon (`expires_at <= direct_horizon`).
    let mut after_expires_at = cursor.direct_after_expires_at;
    let mut after_session_id = cursor.direct_after_session_id.clone();
    let direct_started_at_beginning = after_expires_at == 0 && after_session_id.is_empty();
    let mut direct_horizon = if direct_started_at_beginning {
        cutoff
    } else {
        cursor
            .direct_pass_horizon
            .filter(|&horizon| horizon > 0)
            .unwrap_or(cutoff)
            .min(cutoff)
    };
    let mut direct_wrapped = false;
    let mut direct_exhausted = false;

    for page_index in 0..config.max_pages {
        let mut page = db
            .list_expired_direct_upload_sessions(
                direct_horizon,
                after_expires_at,
                &after_session_id,
                config.page_size,
            )
            .await?;
        if page.is_empty() && !direct_started_at_beginning && !direct_wrapped {
            // Current pass exhausted; start a fresh pass with the latest cutoff.
            after_expires_at = 0;
            after_session_id.clear();
            direct_horizon = cutoff;
            direct_wrapped = true;
            page = db
                .list_expired_direct_upload_sessions(
                    direct_horizon,
                    after_expires_at,
                    &after_session_id,
                    config.page_size,
                )
                .await?;
        }
        let page_len = page.len();
        if page.is_empty() {
            direct_exhausted = true;
            break;
        }
        for candidate in &page {
            report.direct_sessions_scanned = report.direct_sessions_scanned.saturating_add(1);
            after_expires_at = candidate.expires_at;
            after_session_id.clone_from(&candidate.session_id);

            // UP-18: inspect hybrid DO create-stage fence BEFORE mutating SQL
            // into `abort_pending`, so an unknown `create-stage` cannot be
            // prematurely claimed or reaped.
            if let Some(hook) = hook {
                let fence_now = fresh_now();
                match hook
                    .pre_claim_direct_session_allowed(candidate, fence_now)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        report.direct_sessions_fenced =
                            report.direct_sessions_fenced.saturating_add(1);
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(
                            deployment_id = %candidate.deployment_id,
                            session_id = %candidate.session_id,
                            error = %format!("{error:#}"),
                            "direct upload pre-claim fence check failed; failing closed without claiming"
                        );
                        report.hook_failures = report.hook_failures.saturating_add(1);
                        continue;
                    }
                }
            }

            let claim_now = fresh_now();
            let claimed = match db
                .claim_expired_direct_upload_session_for_abort_leased(
                    candidate,
                    direct_horizon,
                    claim_now,
                    owner_id,
                    config.lease_seconds,
                )
                .await
            {
                Ok(Some(claimed)) => claimed,
                Ok(None) => {
                    report.direct_sessions_raced = report.direct_sessions_raced.saturating_add(1);
                    continue;
                }
                Err(error) => {
                    tracing::warn!(
                        deployment_id = %candidate.deployment_id,
                        session_id = %candidate.session_id,
                        error = %format!("{error:#}"),
                        "failed to claim expired direct upload session for abort"
                    );
                    report.direct_sessions_failed = report.direct_sessions_failed.saturating_add(1);
                    continue;
                }
            };
            let receipt_digest = if let Some(hook) = hook {
                let cleanup_now = fresh_now();
                match hook
                    .on_expired_direct_session_with_receipt(&claimed, cleanup_now)
                    .await
                {
                    Ok(digest) => digest,
                    Err(error) => {
                        tracing::warn!(
                            deployment_id = %claimed.deployment_id,
                            session_id = %claimed.session_id,
                            error = %format!("{error:#}"),
                            "direct upload cleanup hook failed; retaining non-terminal abort state for retry"
                        );
                        report.hook_failures = report.hook_failures.saturating_add(1);
                        continue;
                    }
                }
            } else {
                None
            };
            let finalize_now = fresh_now();
            let settled = db
                .reap_expired_direct_upload_session_with_evidence(
                    &claimed,
                    direct_horizon,
                    finalize_now,
                    Some(owner_id),
                    receipt_digest.as_deref(),
                )
                .await;

            match settled {
                Ok(true) => {
                    report.direct_sessions_reaped = report.direct_sessions_reaped.saturating_add(1);
                }
                Ok(false) => {
                    report.direct_sessions_raced = report.direct_sessions_raced.saturating_add(1);
                }
                Err(error) => {
                    tracing::warn!(
                        deployment_id = %candidate.deployment_id,
                        session_id = %candidate.session_id,
                        error = %format!("{error:#}"),
                        "failed to finalize expired direct upload session reap"
                    );
                    report.direct_sessions_failed = report.direct_sessions_failed.saturating_add(1);
                }
            }
        }
        if page_len < config.page_size as usize {
            direct_exhausted = true;
            break;
        }
        if page_index + 1 == config.max_pages {
            report.has_more = true;
        }
    }

    if direct_exhausted {
        cursor.direct_after_expires_at = 0;
        cursor.direct_after_session_id.clear();
        cursor.direct_pass_horizon = None;
    } else {
        cursor.direct_after_expires_at = after_expires_at;
        cursor.direct_after_session_id = after_session_id;
        cursor.direct_pass_horizon = Some(direct_horizon);
    }

    // 2. Bounded expiry-order sweep over expired `native_direct_uploads`
    //    ordered by `(expires_at ASC, session_id ASC)` within a frozen pass
    //    horizon so long-lived uploads never starve overdue rows.
    let mut after_native_expires_at = cursor.native_after_expires_at;
    let mut after_native_id = cursor.native_after_session_id.clone();
    let native_started_at_beginning = after_native_expires_at == 0 && after_native_id.is_empty();
    let mut native_horizon = if native_started_at_beginning {
        cutoff
    } else {
        cursor
            .native_pass_horizon
            .filter(|&horizon| horizon > 0)
            .unwrap_or(cutoff)
            .min(cutoff)
    };
    let mut native_wrapped = false;
    let mut native_exhausted = false;

    for page_index in 0..config.max_pages {
        let mut page = db
            .list_expired_native_direct_uploads(
                native_horizon,
                after_native_expires_at,
                &after_native_id,
                config.page_size,
            )
            .await?;
        if page.is_empty() && !native_started_at_beginning && !native_wrapped {
            after_native_expires_at = 0;
            after_native_id.clear();
            native_horizon = cutoff;
            native_wrapped = true;
            page = db
                .list_expired_native_direct_uploads(
                    native_horizon,
                    after_native_expires_at,
                    &after_native_id,
                    config.page_size,
                )
                .await?;
        }
        let page_len = page.len();
        if page.is_empty() {
            native_exhausted = true;
            break;
        }
        for candidate in &page {
            report.native_uploads_scanned = report.native_uploads_scanned.saturating_add(1);
            after_native_id.clone_from(&candidate.session_id);

            let Some(meta) = parse_native_journal_metadata(&candidate.state_json) else {
                continue;
            };
            after_native_expires_at = meta.expires_at;
            if candidate.state == "blocked_unknown"
                || aos_hub_db::db::native_direct_upload_journal_blocks_reap(&candidate.state_json)
            {
                continue;
            }
            let effective_deadline = if meta.has_complete && candidate.state != "aborting" {
                aos_hub_db::direct_upload::direct_upload_settlement_deadline_i64(meta.expires_at)
            } else {
                meta.expires_at
            };
            if effective_deadline > native_horizon {
                continue;
            }

            let claim_now = fresh_now();
            let claimed = match db
                .claim_expired_native_direct_upload_for_abort_leased(
                    candidate,
                    claim_now,
                    owner_id,
                    config.lease_seconds,
                )
                .await
            {
                Ok(Some(claimed)) => claimed,
                Ok(None) => {
                    report.native_uploads_raced = report.native_uploads_raced.saturating_add(1);
                    continue;
                }
                Err(error) => {
                    tracing::warn!(
                        deployment_id = %candidate.deployment_id,
                        session_id = %candidate.session_id,
                        error = %format!("{error:#}"),
                        "failed to claim expired native direct upload for abort"
                    );
                    report.native_uploads_failed = report.native_uploads_failed.saturating_add(1);
                    continue;
                }
            };
            if let Some(hook) = hook {
                let cleanup_now = fresh_now();
                if let Err(error) = hook.on_expired_native_upload(&claimed, cleanup_now).await {
                    tracing::warn!(
                        deployment_id = %claimed.deployment_id,
                        session_id = %claimed.session_id,
                        error = %format!("{error:#}"),
                        "native direct upload cleanup hook failed; retaining non-terminal abort state for retry"
                    );
                    report.hook_failures = report.hook_failures.saturating_add(1);
                    continue;
                }
            }
            let finalize_now = fresh_now();
            let settled = db
                .reap_expired_native_direct_upload_leased(
                    &claimed,
                    meta.cache_ticket_id.as_deref(),
                    finalize_now,
                    Some(owner_id),
                )
                .await;

            match settled {
                Ok(true) => {
                    report.native_uploads_reaped = report.native_uploads_reaped.saturating_add(1);
                }
                Ok(false) => {
                    report.native_uploads_raced = report.native_uploads_raced.saturating_add(1);
                }
                Err(error) => {
                    tracing::warn!(
                        deployment_id = %candidate.deployment_id,
                        session_id = %candidate.session_id,
                        error = %format!("{error:#}"),
                        "failed to finalize expired native direct upload reap"
                    );
                    report.native_uploads_failed = report.native_uploads_failed.saturating_add(1);
                }
            }
        }
        if page_len < config.page_size as usize {
            native_exhausted = true;
            break;
        }
        if page_index + 1 == config.max_pages {
            report.has_more = true;
        }
    }

    if native_exhausted {
        cursor.native_after_expires_at = 0;
        cursor.native_after_session_id.clear();
        cursor.native_pass_horizon = None;
    } else {
        cursor.native_after_expires_at = after_native_expires_at;
        cursor.native_after_session_id = after_native_id;
        cursor.native_pass_horizon = Some(native_horizon);
    }

    // 3. Bounded evidence-driven settlement pass for `abort_unknown` direct
    //    sessions, `blocked_unknown` native uploads, and due staging leaks (`UP-19`).
    if let Some(hook) = hook {
        settle_abort_unknown_direct_sessions(db, &fresh_now, config, hook, cursor, &mut report)
            .await?;
        settle_blocked_unknown_native_uploads(db, &fresh_now, config, hook, cursor, &mut report)
            .await?;
        sweep_due_direct_upload_staging_leaks(
            db,
            scan_start,
            &fresh_now,
            config,
            hook,
            &mut report,
        )
        .await?;
    }

    Ok(report)
}

/// Sweeps one bounded page of recorded direct-upload staging leaks whose
/// owning session is terminal and whose `safe_sweep_at` wait has elapsed (`UP-19`).
async fn sweep_due_direct_upload_staging_leaks(
    db: &Database,
    horizon_now: i64,
    fresh_now: &(dyn Fn() -> i64 + Sync),
    config: DirectUploadReapConfig,
    hook: &dyn DirectUploadReapHook,
    report: &mut DirectUploadReapReport,
) -> Result<()> {
    let leaks = db
        .list_due_direct_upload_staging_leaks(horizon_now, config.page_size)
        .await?;
    for leak in &leaks {
        let item_now = fresh_now();
        match hook.sweep_staging_leak(leak, item_now).await {
            Ok(true) => {
                if db
                    .mark_direct_upload_staging_leak_swept(
                        &leak.deployment_id,
                        &leak.session_id,
                        leak.placement_id,
                        fresh_now(),
                    )
                    .await?
                {
                    report.staging_leaks_swept = report.staging_leaks_swept.saturating_add(1);
                }
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    deployment_id = %leak.deployment_id,
                    session_id = %leak.session_id,
                    placement_id = leak.placement_id,
                    error = %format!("{error:#}"),
                    "direct upload staging leak sweep failed; retaining leak record for retry"
                );
                report.hook_failures = report.hook_failures.saturating_add(1);
            }
        }
    }
    Ok(())
}

/// Runs one bounded page of evidence-driven settlement for `abort_unknown`
/// `direct_upload_sessions` rows, transitioning rows to `aborted` only when the
/// hook returns confirmed provider/guard cleanup evidence.
async fn settle_abort_unknown_direct_sessions(
    db: &Database,
    fresh_now: &(dyn Fn() -> i64 + Sync),
    config: DirectUploadReapConfig,
    hook: &dyn DirectUploadReapHook,
    cursor: &mut DirectUploadReapCursor,
    report: &mut DirectUploadReapReport,
) -> Result<()> {
    let mut after_id = cursor.abort_unknown_after_session_id.clone();
    let mut page = db
        .list_abort_unknown_direct_upload_sessions(&after_id, config.page_size)
        .await?;
    if page.is_empty() && !after_id.is_empty() {
        after_id.clear();
        page = db
            .list_abort_unknown_direct_upload_sessions(&after_id, config.page_size)
            .await?;
    }
    let page_len = page.len();
    for candidate in &page {
        after_id.clone_from(&candidate.session_id);
        let confirm_now = fresh_now();
        let receipt_digest = match hook
            .confirm_abort_unknown_direct_session(candidate, confirm_now)
            .await
        {
            Ok(Some(digest)) => digest,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(
                    deployment_id = %candidate.deployment_id,
                    session_id = %candidate.session_id,
                    error = %format!("{error:#}"),
                    "abort_unknown confirmation hook failed; keeping session in abort_unknown"
                );
                report.hook_failures = report.hook_failures.saturating_add(1);
                continue;
            }
        };
        match db
            .settle_abort_unknown_direct_upload_session(candidate, &receipt_digest, fresh_now())
            .await
        {
            Ok(true) => {
                report.abort_unknown_settled = report.abort_unknown_settled.saturating_add(1);
            }
            Ok(false) => {
                report.direct_sessions_raced = report.direct_sessions_raced.saturating_add(1);
            }
            Err(error) => {
                tracing::warn!(
                    deployment_id = %candidate.deployment_id,
                    session_id = %candidate.session_id,
                    error = %format!("{error:#}"),
                    "failed to settle abort_unknown direct upload session"
                );
                report.direct_sessions_failed = report.direct_sessions_failed.saturating_add(1);
            }
        }
    }
    if page_len < config.page_size as usize {
        cursor.abort_unknown_after_session_id.clear();
    } else {
        cursor.abort_unknown_after_session_id = after_id;
    }
    Ok(())
}

/// Runs one bounded page of background read-back settlement for
/// `blocked_unknown` `native_direct_uploads` rows without waiting for a client
/// `StatusBatch` poll.
async fn settle_blocked_unknown_native_uploads(
    db: &Database,
    fresh_now: &(dyn Fn() -> i64 + Sync),
    config: DirectUploadReapConfig,
    hook: &dyn DirectUploadReapHook,
    cursor: &mut DirectUploadReapCursor,
    report: &mut DirectUploadReapReport,
) -> Result<()> {
    let mut after_id = cursor.native_unknown_after_session_id.clone();
    let mut page = db
        .list_blocked_unknown_native_direct_uploads(&after_id, config.page_size)
        .await?;
    if page.is_empty() && !after_id.is_empty() {
        after_id.clear();
        page = db
            .list_blocked_unknown_native_direct_uploads(&after_id, config.page_size)
            .await?;
    }
    let page_len = page.len();
    for candidate in &page {
        after_id.clone_from(&candidate.session_id);
        match hook
            .on_blocked_unknown_native_upload(candidate, fresh_now())
            .await
        {
            Ok(true) => {
                report.native_unknown_settled = report.native_unknown_settled.saturating_add(1);
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    deployment_id = %candidate.deployment_id,
                    session_id = %candidate.session_id,
                    error = %format!("{error:#}"),
                    "background blocked_unknown native upload settlement failed"
                );
                report.hook_failures = report.hook_failures.saturating_add(1);
            }
        }
    }
    if page_len < config.page_size as usize {
        cursor.native_unknown_after_session_id.clear();
    } else {
        cursor.native_unknown_after_session_id = after_id;
    }
    Ok(())
}

/// Extracted expiry, freeze status, and cache-ticket owner from `native_direct_uploads.state_json`.
struct NativeJournalMetadata {
    expires_at: i64,
    has_complete: bool,
    cache_ticket_id: Option<String>,
}

fn parse_native_journal_metadata(state_json: &str) -> Option<NativeJournalMetadata> {
    let parsed: serde_json::Value = serde_json::from_str(state_json).ok()?;
    let original = parsed.get("original")?;
    let expires_at = original.get("expires_at")?.as_i64()?;
    let has_complete = parsed.get("complete").is_some_and(|value| !value.is_null());
    let cache_ticket_id = original
        .get("owner")
        .and_then(|owner| owner.get("Cache"))
        .and_then(|cache| cache.get("ticket_id"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Some(NativeJournalMetadata {
        expires_at,
        has_complete,
        cache_ticket_id,
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use aos_hub_db::db::{
        BeginDirectOciUpload, DirectSqlOwner, NewSurfacePlacementSpec, OrgQuota, SurfaceTarget,
    };
    use aos_hub_db::direct_upload::{
        DirectAbortRequest, DirectActorKind, DirectActorSlot, DirectChecksumAlgorithm,
        DirectCredentialRevision, DirectDependencyPhase, DirectPhysicalContext, DirectPlacement,
        DirectPrivateStagePolicyRef, DirectSessionRef, DirectSessionState, DirectTransferMode,
        DirectUploadAdmission, DirectUploadIntent, DirectUploadTarget, WireInteger,
    };
    use aos_oci_types::{RepositoryName, Sha256Digest};

    use super::*;

    struct RecordingHook {
        direct_calls: AtomicU64,
        native_calls: AtomicU64,
        fail: AtomicBool,
    }

    #[async_trait]
    impl DirectUploadReapHook for RecordingHook {
        async fn on_expired_direct_session(
            &self,
            session: &ExpiredDirectUploadSession,
            _now: i64,
        ) -> Result<()> {
            assert!(
                matches!(session.state.as_str(), "abort_pending" | "abort_unknown"),
                "hook must only run after SQL CAS fenced session into non-terminal abort state, got {}",
                session.state
            );
            self.direct_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("simulated provider abort failure");
            }
            Ok(())
        }

        async fn on_expired_native_upload(
            &self,
            upload: &NativeDirectUploadRecord,
            _now: i64,
        ) -> Result<()> {
            assert_eq!(
                upload.state.as_str(),
                "aborting",
                "hook must only run after SQL CAS fenced native upload into aborting state, got {}",
                upload.state
            );
            self.native_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("simulated native abort failure");
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn reaper_releases_cache_slot_org_quota_and_respects_safety_grace() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        db.install_write_failure_test_tickets().await.unwrap();
        let user = db
            .create_user("cache-reap@example.test", None)
            .await
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(user as u64),
            incarnation: db
                .principal_incarnation(aos_hub_model::domain::Principal::user(user))
                .await
                .unwrap()
                .unwrap(),
        };

        // Open a real org-owned cache write ticket (org_id = 1) and activate it
        // with reserved org quota so we verify both slot and quota release.
        let ticket = db
            .begin_cache_write_ticket(
                "direct-reap-quota-ticket",
                1,
                1,
                1,
                1,
                1,
                "nar/reap-quota.nar",
                4_096,
                "single",
                Some(1),
                0,
                0,
                100,
                10,
                None,
                None,
                None,
                &[],
            )
            .await
            .unwrap();
        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "profile".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "profile:1".into(),
            credential_fingerprint: "a".repeat(64),
        };
        let mut admission = DirectUploadAdmission {
            session_id: "reap-cache-quota-session".into(),
            principal_id: actor_slot.principal_id("deployment").unwrap(),
            actor_slot,
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: "b".repeat(64),
                target: DirectUploadTarget::CacheObject {
                    cache_id: "cache:00000000000000000000000000000001".into(),
                    path: "nar/reap-quota.nar".into(),
                },
                expected_sha256: "c".repeat(64),
                byte_size: WireInteger::new(4_096),
                part_size: WireInteger::new(8 * 1024 * 1024),
                dependency_phase: DirectDependencyPhase::Content,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
            logical_fingerprint: String::new(),
            expires_at: WireInteger::new(100),
            placements: vec![DirectPlacement {
                placement_id: WireInteger::new(1),
                placement_resource_version: WireInteger::new(1),
                write_spec_version: WireInteger::new(1),
                binding_id: WireInteger::new(1),
                binding_resource_version: WireInteger::new(1),
                binding_write_revision: WireInteger::new(1),
                final_key: "cache/nar/reap-quota.nar".into(),
                staging_prefix: ".aos-direct-upload".into(),
                private_stage_policy: DirectPrivateStagePolicyRef {
                    policy_id: "private".into(),
                    policy_digest: "d".repeat(64),
                    namespace: "bucket".into(),
                },
                protected_profile_digest: "e".repeat(64),
                checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                physical: DirectPhysicalContext::DeploymentR2 {
                    deployment_id: "deployment".into(),
                    bucket_namespace: "bucket".into(),
                },
                write_credential: credential("write"),
                read_credential: credential("read"),
                presign_credential: credential("presign"),
            }],
        };
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        let admitted = db
            .admit_direct_upload(
                "deployment",
                &admission,
                "cache:00000000000000000000000000000001",
                &DirectSqlOwner::Cache {
                    cache_id: 1,
                    ticket_id: ticket.ticket_id.clone(),
                },
                10,
            )
            .await
            .unwrap();

        db.activate_cache_write_ticket(
            &ticket.ticket_id,
            ticket.resource_version,
            Some(1),
            4_096,
            1,
            None,
            Some(&admitted.admission.intent.expected_sha256),
            20,
        )
        .await
        .unwrap();

        let usage_before = db.org_usage(1).await.unwrap();
        assert_eq!(
            (usage_before.used_bytes, usage_before.object_count),
            (4_096, 1)
        );

        // expires_at is 100. Within safety grace (now = 399, grace = 300 -> cutoff = 99),
        // the session must NOT be reaped yet.
        let report = reap_expired_direct_uploads(&db, 399, DirectUploadReapConfig::default(), None)
            .await
            .unwrap();
        assert_eq!(report.direct_sessions_scanned, 0);
        assert_eq!(report.direct_sessions_reaped, 0);

        // Once past expires_at + grace (now = 400 -> cutoff = 100), a failing
        // cleanup hook must fence the session into `abort_pending` (Aborting)
        // without marking it terminally `aborted` so the next sweep retries.
        let hook = Arc::new(RecordingHook {
            direct_calls: AtomicU64::new(0),
            native_calls: AtomicU64::new(0),
            fail: AtomicBool::new(true),
        });
        let hook_trait: Arc<dyn DirectUploadReapHook> = hook.clone();
        let reaper = DirectUploadReaper::new(Arc::clone(&db)).with_hook(hook_trait);
        let first = reaper.reap(400).await.unwrap();
        assert_eq!(first.direct_sessions_scanned, 1);
        assert_eq!(first.direct_sessions_reaped, 0);
        assert_eq!(first.direct_sessions_failed, 0);
        assert_eq!(first.hook_failures, 1);
        assert_eq!(hook.direct_calls.load(Ordering::SeqCst), 1);

        let mid = db
            .direct_upload_session("deployment", &admitted.admission.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mid.state, DirectSessionState::Aborting);
        assert!(mid.abort_intent.is_some());
        let usage_mid = db.org_usage(1).await.unwrap();
        assert_eq!((usage_mid.used_bytes, usage_mid.object_count), (4_096, 1));

        // Once the provider cleanup hook succeeds on retry, the reaper settles
        // the session to Aborted, releases active_cache_slot, and refunds org_usage.
        hook.fail.store(false, Ordering::SeqCst);
        let report = reaper.reap(410).await.unwrap();
        assert_eq!(report.direct_sessions_scanned, 1);
        assert_eq!(report.direct_sessions_reaped, 1);
        assert_eq!(report.direct_sessions_failed, 0);
        assert_eq!(report.hook_failures, 0);
        assert_eq!(hook.direct_calls.load(Ordering::SeqCst), 2);

        // Session loads cleanly through strict invariant validation as Aborted.
        let reloaded = db
            .direct_upload_session("deployment", &admitted.admission.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.state, DirectSessionState::Aborted);
        assert!(reloaded.abort_intent.is_some());

        // Ticket slot and quota are atomically released.
        let ticket = db
            .cache_write_ticket(&ticket.ticket_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticket.state, "aborted");
        let usage_after = db.org_usage(1).await.unwrap();
        assert_eq!((usage_after.used_bytes, usage_after.object_count), (0, 0));

        // Third sweep is an idempotent no-op.
        let third = reaper.reap(500).await.unwrap();
        assert_eq!(third.direct_sessions_scanned, 0);
        assert_eq!(third.direct_sessions_reaped, 0);
    }

    #[tokio::test]
    async fn reaper_settles_existing_abort_pending_and_oci_claims_and_quota() {
        let db = Database::open_in_memory().await.unwrap();
        let org_id = db.create_org("reap-oci-org", "Reap OCI Org").await.unwrap();
        db.set_org_quota(
            org_id,
            &OrgQuota {
                max_bytes: Some(1_000_000),
                max_objects: Some(100),
                max_registries: Some(10),
                max_tokens: Some(10),
            },
        )
        .await
        .unwrap();
        let user_id = db.create_user("reaper@example.test", None).await.unwrap();
        db.grant_membership("user", user_id, "instance", "owner")
            .await
            .unwrap();
        let (token_id, _) = db
            .create_token(
                aos_hub_model::domain::Principal::user(user_id),
                "instance",
                &[aos_hub_model::domain::Permission::Publish],
                None,
                None,
            )
            .await
            .unwrap();
        let incarnation = db
            .principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await
            .unwrap()
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(user_id as u64),
            incarnation,
        };

        let registry_id = db
            .create_managed_registry(org_id, "", "reap-reg", "private", &[], false)
            .await
            .unwrap();
        let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
        let binding = db
            .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
            .await
            .unwrap();
        db.grant_consumer_scope(
            aos_hub_db::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &registry.owner_scope_key,
            "instance_default",
            "system:test",
            "reaper-oci-test",
        )
        .await
        .unwrap();
        let placement_row = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "oci".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(placement_row.id, "ready", "complete", 1)
            .await
            .unwrap();
        db.bind_surface_placement_write_capability(placement_row.id, 1)
            .await
            .unwrap();
        db.create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "reaper-oci-writer",
            placement_row.id,
            placement_row.resource_version,
            placement_row.write_spec_version,
            1,
        )
        .await
        .unwrap();
        let placement_row = db
            .surface_placement(placement_row.id)
            .await
            .unwrap()
            .unwrap();

        let repo_name = RepositoryName::parse("app/image").unwrap();
        let repo = db
            .ensure_oci_repository(registry_id, &repo_name, 50)
            .await
            .unwrap();
        let digest_hex = "a".repeat(64);
        let digest = Sha256Digest::parse(&format!("sha256:{digest_hex}")).unwrap();
        let upload = db
            .begin_direct_oci_upload(&BeginDirectOciUpload {
                deployment_id: "deployment".into(),
                actor: actor_slot.clone(),
                client_operation_id: "b".repeat(64),
                registry_id,
                registry_stable_id: registry.stable_id.clone(),
                repository_id: repo.id,
                repository_name: "app/image".into(),
                expected_digest: digest,
                expected_size: 8_192,
                authorization_token_id: token_id,
                expires_at: 200,
                now: 50,
            })
            .await
            .unwrap();
        db.reserve_direct_oci_source(&upload, 50).await.unwrap();

        let usage_before = db.org_usage(org_id).await.unwrap();
        assert_eq!(
            (usage_before.used_bytes, usage_before.object_count),
            (8_192, 1)
        );

        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "managed-profile".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "managed-profile:1".into(),
            credential_fingerprint: "a".repeat(64),
        };
        let mut admission = DirectUploadAdmission {
            session_id: "oci-abandoned-session".into(),
            principal_id: upload.writer_id.clone(),
            actor_slot: actor_slot.clone(),
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: "b".repeat(64),
                target: DirectUploadTarget::OciBlob {
                    upload_id: upload.id.clone(),
                },
                expected_sha256: digest_hex,
                byte_size: WireInteger::new(8_192),
                part_size: WireInteger::new(8 * 1024 * 1024),
                dependency_phase: DirectDependencyPhase::Content,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
            logical_fingerprint: String::new(),
            expires_at: WireInteger::new(200),
            placements: vec![DirectPlacement {
                placement_id: WireInteger::new(placement_row.id as u64),
                placement_resource_version: WireInteger::new(placement_row.resource_version as u64),
                write_spec_version: WireInteger::new(placement_row.write_spec_version as u64),
                binding_id: WireInteger::new(binding.id as u64),
                binding_resource_version: WireInteger::new(binding.resource_version as u64),
                binding_write_revision: WireInteger::new(1),
                final_key: format!("oci/{}", aos_hub_db::db::oci_blob_object_key(digest)),
                staging_prefix: ".aos-direct-upload".into(),
                private_stage_policy: DirectPrivateStagePolicyRef {
                    policy_id: "private".into(),
                    policy_digest: "d".repeat(64),
                    namespace: "bucket".into(),
                },
                protected_profile_digest: "e".repeat(64),
                checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                physical: DirectPhysicalContext::DeploymentR2 {
                    deployment_id: "deployment".into(),
                    bucket_namespace: "bucket".into(),
                },
                write_credential: credential("write"),
                read_credential: credential("read"),
                presign_credential: credential("presign"),
            }],
        };
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        let admitted = db
            .admit_direct_upload(
                "deployment",
                &admission,
                &registry.scope_key,
                &DirectSqlOwner::Oci,
                52,
            )
            .await
            .unwrap();

        // Transition into abort_pending (existing direct_upload_abort_intents row)
        // before abandoning it.
        let abort_intent = DirectAbortRequest {
            session: DirectSessionRef {
                session_id: admitted.admission.session_id.clone(),
                logical_fingerprint: admitted.admission.logical_fingerprint.clone(),
            },
            operation_id: "9".repeat(64),
            expected_resource_version: admitted.resource_version,
        };
        db.retain_direct_abort("deployment", &abort_intent, 55)
            .await
            .unwrap();

        // Legacy OCI sweeper skips it while non-terminal direct session owns it.
        assert_eq!(db.expire_due_oci_uploads(600, 100).await.unwrap(), 0);

        // DirectUploadReaper reaps the abort_pending session and frees OCI
        // upload session, blob claim, and reserved org quota atomically.
        let report = reap_expired_direct_uploads(
            &db,
            600,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 16,
                max_pages: 4,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(report.direct_sessions_reaped, 1);
        assert_eq!(report.direct_sessions_failed, 0);

        let reloaded = db
            .direct_upload_session("deployment", "oci-abandoned-session")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.state, DirectSessionState::Aborted);
        assert_eq!(reloaded.abort_intent, Some(abort_intent));

        let usage_after = db.org_usage(org_id).await.unwrap();
        assert_eq!((usage_after.used_bytes, usage_after.object_count), (0, 0));

        let oci_after = db
            .oci_upload(&upload.id, &upload.writer_id, &upload.token_id, 600)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(oci_after.state, "failed");
    }

    #[tokio::test]
    async fn reaper_sweeps_expired_native_direct_uploads_in_bounded_pages() {
        let db = Database::open_in_memory().await.unwrap();
        db.install_write_failure_test_tickets().await.unwrap();

        // Open and activate an org-owned cache ticket with reserved org quota
        // so we verify native_direct_uploads reaping releases both slot and quota.
        let ticket = db
            .begin_cache_write_ticket(
                "native-reap-quota-ticket",
                1,
                1,
                1,
                1,
                1,
                "nar/native-reap.nar",
                2_048,
                "single",
                Some(1),
                0,
                0,
                100,
                10,
                None,
                None,
                None,
                &[],
            )
            .await
            .unwrap();
        db.activate_cache_write_ticket(
            &ticket.ticket_id,
            ticket.resource_version,
            Some(1),
            2_048,
            1,
            None,
            Some(&"a".repeat(64)),
            20,
        )
        .await
        .unwrap();

        let expired_native = NativeDirectUploadRecord {
            session_id: "native-expired-01".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-expired-01".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: "a".repeat(64),
            declared_size: 2_048,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": {
                    "expires_at": 100,
                    "owner": { "Cache": { "cache_id": 1, "ticket_id": ticket.ticket_id } }
                },
                "state": "active",
                "pending": null
            })
            .to_string(),
            resource_version: 1,
        };
        let live_native = NativeDirectUploadRecord {
            session_id: "native-live-02".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-live-02".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: "b".repeat(64),
            declared_size: 512,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": {
                    "expires_at": 9_999,
                    "owner": "Publication"
                },
                "state": "active",
                "pending": null
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&expired_native)
            .await
            .unwrap();
        db.create_native_direct_upload(&live_native).await.unwrap();

        // Bounded sweep with page_size = 1, max_pages = 1 scans only due
        // expired rows (`expires_at <= pass_horizon`) in `(expires_at ASC,
        // session_id ASC)` order, ignoring the live row (`expires_at: 9_999`).
        let first = reap_expired_direct_uploads(
            &db,
            500,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 1,
                max_pages: 1,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(first.native_uploads_scanned, 1);
        assert_eq!(first.native_uploads_reaped, 1);
        assert!(first.has_more);

        // Verify the expired native upload is aborted and its cache ticket &
        // org quota are released.
        let reaped = db
            .native_direct_upload("deployment", "native-expired-01")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reaped.state, "aborted");
        let parsed: serde_json::Value = serde_json::from_str(&reaped.state_json).unwrap();
        assert_eq!(parsed["state"], "aborted");
        assert!(parsed["pending"].is_null());

        let ticket = db
            .cache_write_ticket("native-reap-quota-ticket")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticket.state, "aborted");
        let usage = db.org_usage(1).await.unwrap();
        assert_eq!((usage.used_bytes, usage.object_count), (0, 0));

        // Second sweep sees zero overdue rows and leaves the live upload active.
        let second = reap_expired_direct_uploads(
            &db,
            500,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 10,
                max_pages: 4,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(second.native_uploads_scanned, 0);
        assert_eq!(second.native_uploads_reaped, 0);
        assert!(!second.has_more);
        let still_live = db
            .native_direct_upload("deployment", "native-live-02")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still_live.state, "uploading");
    }

    #[tokio::test]
    async fn reaper_fences_sql_before_hook_and_skips_hook_on_concurrent_commit_race() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let sha = "a".repeat(64);
        let native = NativeDirectUploadRecord {
            session_id: "native-race-01".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-race-01".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: sha.clone(),
            declared_size: 1_024,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "active",
                "pending": null
            })
            .to_string(),
            resource_version: 1,
        };
        let created = db.create_native_direct_upload(&native).await.unwrap();

        // Simulate a concurrent commit winning before the reaper's claim executes.
        let mut committed = created.clone();
        committed.state = "committed".into();
        committed.verified_sha256 = Some(sha.clone());
        committed.verified_size = Some(1_024);
        committed.state_json = serde_json::json!({
            "original": { "expires_at": 100, "owner": "Publication" },
            "state": "committed",
            "pending": null
        })
        .to_string();
        committed.resource_version = 2;
        db.replace_native_direct_upload(&committed, 1, Vec::new())
            .await
            .unwrap();

        // Claiming the stale snapshot loses the CAS cleanly without erroring.
        let claimed = db
            .claim_expired_native_direct_upload_for_abort(&created)
            .await
            .unwrap();
        assert!(claimed.is_none());

        // And a fresh sweep sees the committed row is already terminal and never
        // invokes the destructive cleanup hook.
        let hook = Arc::new(RecordingHook {
            direct_calls: AtomicU64::new(0),
            native_calls: AtomicU64::new(0),
            fail: AtomicBool::new(false),
        });
        let report = reap_expired_direct_uploads(
            &db,
            500,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 16,
                max_pages: 4,
                ..Default::default()
            },
            Some(hook.as_ref()),
        )
        .await
        .unwrap();
        assert_eq!(report.native_uploads_scanned, 0);
        assert_eq!(hook.native_calls.load(Ordering::SeqCst), 0);

        // Conversely, once the reaper claims an overdue upload into `aborting`,
        // a concurrent commit with the original resource_version is rejected.
        let overdue = NativeDirectUploadRecord {
            session_id: "native-race-02".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-race-02".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: sha.clone(),
            declared_size: 1_024,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "active",
                "pending": null
            })
            .to_string(),
            resource_version: 1,
        };
        let overdue = db.create_native_direct_upload(&overdue).await.unwrap();
        let claimed = db
            .claim_expired_native_direct_upload_for_abort(&overdue)
            .await
            .unwrap()
            .expect("reaper claim must succeed before concurrent commit");
        assert_eq!(claimed.state, "aborting");
        assert_eq!(claimed.resource_version, 2);

        let mut late_commit = overdue.clone();
        late_commit.state = "committed".into();
        late_commit.verified_sha256 = Some(sha);
        late_commit.verified_size = Some(1_024);
        late_commit.resource_version = 2;
        assert!(
            db.replace_native_direct_upload(&late_commit, 1, Vec::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn reaper_native_hook_failure_retains_aborting_and_retries_until_hook_succeeds() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let overdue = NativeDirectUploadRecord {
            session_id: "native-retry-01".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-retry-01".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: "c".repeat(64),
            declared_size: 256,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "active",
                "pending": null
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&overdue).await.unwrap();

        let hook = Arc::new(RecordingHook {
            direct_calls: AtomicU64::new(0),
            native_calls: AtomicU64::new(0),
            fail: AtomicBool::new(true),
        });
        let reaper = DirectUploadReaper::new(Arc::clone(&db))
            .with_config(DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 16,
                max_pages: 4,
                ..Default::default()
            })
            .with_hook(hook.clone());

        let first = reaper.reap(500).await.unwrap();
        assert_eq!(first.native_uploads_scanned, 1);
        assert_eq!(first.native_uploads_reaped, 0);
        assert_eq!(first.hook_failures, 1);
        let retained = db
            .native_direct_upload("deployment", "native-retry-01")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.state, "aborting");
        assert_eq!(retained.resource_version, 2);

        hook.fail.store(false, Ordering::SeqCst);
        let second = reaper.reap(510).await.unwrap();
        assert_eq!(second.native_uploads_scanned, 1);
        assert_eq!(second.native_uploads_reaped, 1);
        assert_eq!(second.hook_failures, 0);
        let settled = db
            .native_direct_upload("deployment", "native-retry-01")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.state, "aborted");
        assert_eq!(hook.native_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn reaper_advances_native_cursor_so_expired_rows_past_max_pages_are_not_starved() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        for i in 1..=4 {
            let live = NativeDirectUploadRecord {
                session_id: format!("aaa-live-{i:02}"),
                deployment_id: "deployment".into(),
                principal_id: "principal-1".into(),
                client_operation_id: format!("op-live-{i:02}"),
                oci_upload_id: None,
                state: "uploading".into(),
                source_sha256: "d".repeat(64),
                declared_size: 128,
                verified_sha256: None,
                verified_size: None,
                materialization_placement_id: Some(1),
                materialization_binding_id: Some(1),
                state_json: serde_json::json!({
                    "original": { "expires_at": 9_999, "owner": "Publication" },
                    "state": "active",
                    "pending": null
                })
                .to_string(),
                resource_version: 1,
            };
            db.create_native_direct_upload(&live).await.unwrap();
        }
        let starved_candidate = NativeDirectUploadRecord {
            session_id: "zzz-expired-05".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-expired-05".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: "e".repeat(64),
            declared_size: 128,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "active",
                "pending": null
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&starved_candidate)
            .await
            .unwrap();

        // With expiry-order scanning `(expires_at ASC, session_id ASC)` and a
        // pass horizon, `zzz-expired-05` (`expires_at: 100`) is reaped on the
        // very first sweep without ever being starved behind `aaa-live-01..04`
        // (`expires_at: 9_999`).
        let reaper = DirectUploadReaper::new(Arc::clone(&db)).with_config(DirectUploadReapConfig {
            safety_grace_seconds: 60,
            page_size: 1,
            max_pages: 2,
            ..Default::default()
        });

        let sweep1 = reaper.reap(500).await.unwrap();
        assert_eq!(sweep1.native_uploads_scanned, 1);
        assert_eq!(sweep1.native_uploads_reaped, 1);
        assert!(!sweep1.has_more);

        let reaped = db
            .native_direct_upload("deployment", "zzz-expired-05")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reaped.state, "aborted");

        // Subsequent sweep sees zero overdue rows and leaves live uploads alone.
        let sweep2 = reaper.reap(501).await.unwrap();
        assert_eq!(sweep2.native_uploads_scanned, 0);
        assert_eq!(sweep2.native_uploads_reaped, 0);
    }

    #[tokio::test]
    async fn reaper_never_claims_or_reaps_blocked_unknown_pending_or_promoting_native_uploads() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let sha = "f".repeat(64);
        let blocked = NativeDirectUploadRecord {
            session_id: "native-blocked-01".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-blocked-01".into(),
            oci_upload_id: None,
            state: "blocked_unknown".into(),
            source_sha256: sha.clone(),
            declared_size: 256,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "blocked_unknown",
                "pending": "proc-1:complete-final-0"
            })
            .to_string(),
            resource_version: 1,
        };
        let in_flight_pending = NativeDirectUploadRecord {
            session_id: "native-pending-02".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-pending-02".into(),
            oci_upload_id: None,
            state: "completing".into(),
            source_sha256: sha.clone(),
            declared_size: 256,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "completing_staging",
                "pending": "proc-1:complete-stage-0"
            })
            .to_string(),
            resource_version: 1,
        };
        let promotion_latched = NativeDirectUploadRecord {
            session_id: "native-promoting-03".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-promoting-03".into(),
            oci_upload_id: None,
            state: "verified".into(),
            source_sha256: sha,
            declared_size: 256,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "promoting",
                "pending": null,
                "destinations": [{ "final_upload": "upload-final-1", "final_object": null }]
            })
            .to_string(),
            resource_version: 1,
        };

        let blocked = db.create_native_direct_upload(&blocked).await.unwrap();
        let in_flight_pending = db
            .create_native_direct_upload(&in_flight_pending)
            .await
            .unwrap();
        let promotion_latched = db
            .create_native_direct_upload(&promotion_latched)
            .await
            .unwrap();

        // Direct DB claim/reap methods must all refuse these protected rows.
        for protected in [&blocked, &in_flight_pending, &promotion_latched] {
            assert!(
                db.claim_expired_native_direct_upload_for_abort(protected)
                    .await
                    .unwrap()
                    .is_none(),
                "must not claim protected session {}",
                protected.session_id
            );
            assert!(
                !db.reap_expired_native_direct_upload(protected, None, 500)
                    .await
                    .unwrap(),
                "must not reap protected session {}",
                protected.session_id
            );
        }

        // Full reaper sweep with hook must never invoke cleanup or mutate any of them.
        let hook = Arc::new(RecordingHook {
            direct_calls: AtomicU64::new(0),
            native_calls: AtomicU64::new(0),
            fail: AtomicBool::new(false),
        });
        let report = reap_expired_direct_uploads(
            &db,
            500,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 16,
                max_pages: 4,
                ..Default::default()
            },
            Some(hook.as_ref()),
        )
        .await
        .unwrap();
        assert_eq!(report.native_uploads_reaped, 0);
        assert_eq!(hook.native_calls.load(Ordering::SeqCst), 0);

        for (id, expected_state, expected_pending) in [
            (
                "native-blocked-01",
                "blocked_unknown",
                Some("proc-1:complete-final-0"),
            ),
            (
                "native-pending-02",
                "completing",
                Some("proc-1:complete-stage-0"),
            ),
            ("native-promoting-03", "verified", None),
        ] {
            let row = db
                .native_direct_upload("deployment", id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.state, expected_state);
            assert_eq!(row.resource_version, 1);
            let json: serde_json::Value = serde_json::from_str(&row.state_json).unwrap();
            assert_eq!(json["pending"].as_str(), expected_pending);
        }
    }

    struct SettlementHook {
        confirm_abort_digest: Option<String>,
        settle_native_unknown: AtomicBool,
        abort_unknown_calls: AtomicU64,
        native_unknown_calls: AtomicU64,
    }

    #[async_trait]
    impl DirectUploadReapHook for SettlementHook {
        async fn on_expired_direct_session(
            &self,
            _session: &ExpiredDirectUploadSession,
            _now: i64,
        ) -> Result<()> {
            Ok(())
        }

        async fn on_expired_native_upload(
            &self,
            _upload: &NativeDirectUploadRecord,
            _now: i64,
        ) -> Result<()> {
            Ok(())
        }

        async fn confirm_abort_unknown_direct_session(
            &self,
            _session: &ExpiredDirectUploadSession,
            _now: i64,
        ) -> Result<Option<String>> {
            self.abort_unknown_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.confirm_abort_digest.clone())
        }

        async fn on_blocked_unknown_native_upload(
            &self,
            _upload: &NativeDirectUploadRecord,
            _now: i64,
        ) -> Result<bool> {
            self.native_unknown_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.settle_native_unknown.load(Ordering::SeqCst))
        }
    }

    #[tokio::test]
    async fn reaper_persists_cursor_across_restarts_and_honors_pass_horizon() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        // Create three native uploads expiring at 100, 150, and 250.
        // Give the earliest-expiring one a lexicographically LATER session_id
        // to prove ordering is `(expires_at ASC, session_id ASC)`.
        for (id, expires_at) in [
            ("zzz-first-100", 100),
            ("mmm-second-150", 150),
            ("aaa-third-250", 250),
        ] {
            let row = NativeDirectUploadRecord {
                session_id: id.into(),
                deployment_id: "deployment".into(),
                principal_id: "principal-1".into(),
                client_operation_id: format!("op-{id}"),
                oci_upload_id: None,
                state: "uploading".into(),
                source_sha256: "a".repeat(64),
                declared_size: 128,
                verified_sha256: None,
                verified_size: None,
                materialization_placement_id: Some(1),
                materialization_binding_id: Some(1),
                state_json: serde_json::json!({
                    "original": { "expires_at": expires_at, "owner": "Publication" },
                    "state": "active",
                    "pending": null
                })
                .to_string(),
                resource_version: 1,
            };
            db.create_native_direct_upload(&row).await.unwrap();
        }

        let cfg = DirectUploadReapConfig {
            safety_grace_seconds: 50,
            page_size: 1,
            max_pages: 1,
            ..Default::default()
        };
        // Sweep 1 at now = 250 (cutoff = 200): horizon freezes at 200.
        // Should reap `zzz-first-100` (expires_at = 100) and persist cursor!
        let reaper1 = DirectUploadReaper::new(Arc::clone(&db)).with_config(cfg);
        let r1 = reaper1.reap(250).await.unwrap();
        assert_eq!(r1.native_uploads_reaped, 1);
        assert!(r1.has_more);
        assert_eq!(
            db.native_direct_upload("deployment", "zzz-first-100")
                .await
                .unwrap()
                .unwrap()
                .state,
            "aborted"
        );
        let saved = load_durable_reap_cursor(&db).await.unwrap().unwrap();
        assert_eq!(saved.native_after_expires_at, 100);
        assert_eq!(saved.native_after_session_id, "zzz-first-100");
        assert_eq!(saved.native_pass_horizon, Some(200));

        // Simulate process restart: brand-new DirectUploadReaper instance!
        // Advance now to 400 (cutoff = 350, so aaa-third-250 is now past cutoff),
        // but the resumed pass horizon is frozen at 200 so it finishes
        // `mmm-second-150` first and leaves `aaa-third-250` for the next pass.
        let reaper2 = DirectUploadReaper::new(Arc::clone(&db)).with_config(cfg);
        let r2 = reaper2.reap(400).await.unwrap();
        assert_eq!(r2.native_uploads_reaped, 1);
        assert_eq!(
            db.native_direct_upload("deployment", "mmm-second-150")
                .await
                .unwrap()
                .unwrap()
                .state,
            "aborted"
        );
        assert_eq!(
            db.native_direct_upload("deployment", "aaa-third-250")
                .await
                .unwrap()
                .unwrap()
                .state,
            "uploading"
        );

        // Next sweep exhausts the old pass horizon (200) and wraps to a fresh
        // pass with horizon 350, reaping `aaa-third-250`.
        let r3 = reaper2.reap(400).await.unwrap();
        assert_eq!(r3.native_uploads_reaped, 1);
        assert_eq!(
            db.native_direct_upload("deployment", "aaa-third-250")
                .await
                .unwrap()
                .unwrap()
                .state,
            "aborted"
        );
    }

    #[tokio::test]
    async fn reaper_settles_abort_unknown_and_blocked_unknown_via_hook() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        db.install_write_failure_test_tickets().await.unwrap();
        let user = db
            .create_user("unknown-settle@example.test", None)
            .await
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(user as u64),
            incarnation: db
                .principal_incarnation(aos_hub_model::domain::Principal::user(user))
                .await
                .unwrap()
                .unwrap(),
        };
        let ticket = db
            .begin_cache_write_ticket(
                "abort-unknown-ticket",
                1,
                1,
                1,
                1,
                1,
                "nar/unknown.nar",
                1_024,
                "single",
                Some(1),
                0,
                0,
                100,
                10,
                None,
                None,
                None,
                &[],
            )
            .await
            .unwrap();
        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "profile".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "profile:1".into(),
            credential_fingerprint: "a".repeat(64),
        };
        let mut admission = DirectUploadAdmission {
            session_id: "abort-unknown-session".into(),
            principal_id: actor_slot.principal_id("deployment").unwrap(),
            actor_slot,
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: "7".repeat(64),
                target: DirectUploadTarget::CacheObject {
                    cache_id: "cache:00000000000000000000000000000001".into(),
                    path: "nar/unknown.nar".into(),
                },
                expected_sha256: "8".repeat(64),
                byte_size: WireInteger::new(1_024),
                part_size: WireInteger::new(8 * 1024 * 1024),
                dependency_phase: DirectDependencyPhase::Content,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
            logical_fingerprint: String::new(),
            expires_at: WireInteger::new(100),
            placements: vec![DirectPlacement {
                placement_id: WireInteger::new(1),
                placement_resource_version: WireInteger::new(1),
                write_spec_version: WireInteger::new(1),
                binding_id: WireInteger::new(1),
                binding_resource_version: WireInteger::new(1),
                binding_write_revision: WireInteger::new(1),
                final_key: "cache/nar/unknown.nar".into(),
                staging_prefix: ".aos-direct-upload".into(),
                private_stage_policy: DirectPrivateStagePolicyRef {
                    policy_id: "private".into(),
                    policy_digest: "d".repeat(64),
                    namespace: "bucket".into(),
                },
                protected_profile_digest: "e".repeat(64),
                checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                physical: DirectPhysicalContext::DeploymentR2 {
                    deployment_id: "deployment".into(),
                    bucket_namespace: "bucket".into(),
                },
                write_credential: credential("write"),
                read_credential: credential("read"),
                presign_credential: credential("presign"),
            }],
        };
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        let admitted = db
            .admit_direct_upload(
                "deployment",
                &admission,
                "cache:00000000000000000000000000000001",
                &DirectSqlOwner::Cache {
                    cache_id: 1,
                    ticket_id: ticket.ticket_id.clone(),
                },
                10,
            )
            .await
            .unwrap();
        let abort_req = DirectAbortRequest {
            session: DirectSessionRef {
                session_id: admitted.admission.session_id.clone(),
                logical_fingerprint: admitted.admission.logical_fingerprint.clone(),
            },
            operation_id: "6".repeat(64),
            expected_resource_version: admitted.resource_version,
        };
        let aborting = db
            .retain_direct_abort("deployment", &abort_req, 20)
            .await
            .unwrap();
        db.report_direct_abort_checked(
            "deployment",
            &aborting,
            &aos_hub_db::direct_upload::DirectAbortEvidence {
                session: abort_req.session.clone(),
                operation_id: abort_req.operation_id.clone(),
                outcome: aos_hub_db::direct_upload::DirectAbortOutcome::Unknown,
                receipt_digest: None,
            },
            Vec::new(),
            30,
        )
        .await
        .unwrap();

        // Also seed a blocked_unknown native direct upload.
        let blocked_native = NativeDirectUploadRecord {
            session_id: "native-unknown-bg-01".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-unknown-bg-01".into(),
            oci_upload_id: None,
            state: "blocked_unknown".into(),
            source_sha256: "f".repeat(64),
            declared_size: 256,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 100, "owner": "Publication" },
                "state": "blocked_unknown",
                "pending": "proc-1:create-stage-0",
                "pending_dispatched_at": 10
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&blocked_native)
            .await
            .unwrap();

        // Without hook: abort_unknown stays in abort_unknown and is never reaped.
        let no_hook =
            reap_expired_direct_uploads(&db, 500, DirectUploadReapConfig::default(), None)
                .await
                .unwrap();
        assert_eq!(no_hook.abort_unknown_settled, 0);
        assert_eq!(no_hook.native_unknown_settled, 0);

        // With hook returning confirmed digest & settling native unknown:
        let hook = Arc::new(SettlementHook {
            confirm_abort_digest: Some("9".repeat(64)),
            settle_native_unknown: AtomicBool::new(true),
            abort_unknown_calls: AtomicU64::new(0),
            native_unknown_calls: AtomicU64::new(0),
        });
        let reaper = DirectUploadReaper::new(Arc::clone(&db)).with_hook(hook.clone());
        let report = reaper.reap(500).await.unwrap();
        assert_eq!(report.abort_unknown_settled, 1);
        assert_eq!(report.native_unknown_settled, 1);
        assert_eq!(hook.abort_unknown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hook.native_unknown_calls.load(Ordering::SeqCst), 1);

        let settled = db
            .direct_upload_session("deployment", "abort-unknown-session")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.state, DirectSessionState::Aborted);
        let ticket_after = db
            .cache_write_ticket(&ticket.ticket_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ticket_after.state, "aborted");
    }

    #[tokio::test]
    async fn up18_and_up19_reaper_fences_unknown_create_stage_and_sweeps_terminal_leaks() {
        struct FenceAndSweepHook {
            allow_claim: AtomicBool,
            swept: Mutex<Vec<String>>,
        }

        #[async_trait]
        impl DirectUploadReapHook for FenceAndSweepHook {
            async fn pre_claim_direct_session_allowed(
                &self,
                _session: &ExpiredDirectUploadSession,
                _now: i64,
            ) -> Result<bool> {
                Ok(self.allow_claim.load(Ordering::SeqCst))
            }

            async fn on_expired_direct_session(
                &self,
                _session: &ExpiredDirectUploadSession,
                _now: i64,
            ) -> Result<()> {
                Ok(())
            }

            async fn on_expired_native_upload(
                &self,
                _upload: &NativeDirectUploadRecord,
                _now: i64,
            ) -> Result<()> {
                Ok(())
            }

            async fn sweep_staging_leak(
                &self,
                leak: &aos_hub_db::db::DirectUploadStagingLeak,
                _now: i64,
            ) -> Result<bool> {
                self.swept
                    .lock()
                    .unwrap()
                    .push(format!("{}:{}", leak.session_id, leak.leaked_bytes));
                Ok(true)
            }
        }

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        db.install_write_failure_test_tickets().await.unwrap();
        let user = db
            .create_user("fence-sweep@example.test", None)
            .await
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(u64::try_from(user).unwrap()),
            incarnation: db
                .principal_incarnation(aos_hub_model::domain::Principal::user(user))
                .await
                .unwrap()
                .unwrap(),
        };
        let ticket = db
            .begin_cache_write_ticket(
                "fenced-create-ticket",
                1,
                1,
                1,
                1,
                1,
                "nar/fenced.nar",
                1_024,
                "single",
                Some(1),
                0,
                0,
                100,
                10,
                None,
                None,
                None,
                &[],
            )
            .await
            .unwrap();
        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "cred-1".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "env:TEST".into(),
            credential_fingerprint: "a".repeat(64),
        };
        let session = "fenced-create-session".to_owned();
        let mut admission = DirectUploadAdmission {
            session_id: session.clone(),
            principal_id: actor_slot.principal_id("deployment").unwrap(),
            actor_slot,
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: "7".repeat(64),
                target: DirectUploadTarget::CacheObject {
                    cache_id: "cache:00000000000000000000000000000001".into(),
                    path: "nar/fenced.nar".into(),
                },
                expected_sha256: "b".repeat(64),
                byte_size: WireInteger::new(1024),
                part_size: WireInteger::new(5 * 1024 * 1024),
                dependency_phase: DirectDependencyPhase::Content,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
            logical_fingerprint: String::new(),
            expires_at: WireInteger::new(100),
            placements: vec![DirectPlacement {
                placement_id: WireInteger::new(1),
                placement_resource_version: WireInteger::new(1),
                write_spec_version: WireInteger::new(1),
                binding_id: WireInteger::new(1),
                binding_resource_version: WireInteger::new(1),
                binding_write_revision: WireInteger::new(1),
                final_key: "cache/nar/fenced.nar".into(),
                staging_prefix: ".aos-direct-upload".into(),
                private_stage_policy: DirectPrivateStagePolicyRef {
                    policy_id: "private".into(),
                    policy_digest: "d".repeat(64),
                    namespace: "bucket".into(),
                },
                protected_profile_digest: "e".repeat(64),
                checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                physical: DirectPhysicalContext::DeploymentR2 {
                    deployment_id: "deployment".into(),
                    bucket_namespace: "bucket".into(),
                },
                write_credential: credential("write"),
                read_credential: credential("read"),
                presign_credential: credential("presign"),
            }],
        };
        admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
        db.admit_direct_upload(
            "deployment",
            &admission,
            "cache:00000000000000000000000000000001",
            &DirectSqlOwner::Cache {
                cache_id: 1,
                ticket_id: ticket.ticket_id.clone(),
            },
            10,
        )
        .await
        .unwrap();

        // Record a staging leak for a LIVE native session and for an ENDED (absent/terminal) session.
        let live_native = NativeDirectUploadRecord {
            session_id: "live-native-leak".into(),
            deployment_id: "deployment".into(),
            principal_id: "principal-1".into(),
            client_operation_id: "op-live-leak".into(),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: "f".repeat(64),
            declared_size: 4096,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: Some(1),
            materialization_binding_id: Some(1),
            state_json: serde_json::json!({
                "original": { "expires_at": 10_000, "owner": "Publication" },
                "state": "uploading"
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&live_native).await.unwrap();
        db.record_direct_upload_staging_leak(&aos_hub_db::db::DirectUploadStagingLeak {
            deployment_id: "deployment".into(),
            session_id: "live-native-leak".into(),
            runtime_kind: "native".into(),
            binding_id: 1,
            placement_id: 1,
            staging_path: ".aos-direct-upload/native/live/1".into(),
            staging_upload: Some("up-live".into()),
            staging_etag: None,
            leaked_bytes: 4096,
            recorded_at: 100,
            safe_sweep_at: 200,
            reason: "abort_before_unqualified_staging_wait".into(),
            swept_at: None,
        })
        .await
        .unwrap();
        db.record_direct_upload_staging_leak(&aos_hub_db::db::DirectUploadStagingLeak {
            deployment_id: "deployment".into(),
            session_id: "ended-native-leak".into(),
            runtime_kind: "native".into(),
            binding_id: 1,
            placement_id: 1,
            staging_path: ".aos-direct-upload/native/ended/1".into(),
            staging_upload: Some("up-ended".into()),
            staging_etag: None,
            leaked_bytes: 8192,
            recorded_at: 100,
            safe_sweep_at: 600,
            reason: "abort_before_unqualified_staging_wait".into(),
            swept_at: None,
        })
        .await
        .unwrap();

        let hook = Arc::new(FenceAndSweepHook {
            allow_claim: AtomicBool::new(false),
            swept: Mutex::new(Vec::new()),
        });
        let reaper = DirectUploadReaper::new(Arc::clone(&db)).with_hook(hook.clone());

        // At t=500: unknown create-stage fences claiming (row stays `admitted` / Creating!),
        // live leak is spared, and ended leak is not yet past safe_sweep_at (600).
        let report1 = reaper.reap(500).await.unwrap();
        assert_eq!(report1.direct_sessions_fenced, 1);
        assert_eq!(report1.direct_sessions_reaped, 0);
        assert_eq!(report1.staging_leaks_swept, 0);
        let row = db
            .direct_upload_session("deployment", &session)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state, DirectSessionState::Creating);
        assert!(row.abort_intent.is_none());

        // At t=700 after create-stage resolves: session reaps AND ended leak is swept
        // while live leak remains spared!
        hook.allow_claim.store(true, Ordering::SeqCst);
        let report2 = reaper.reap(700).await.unwrap();
        assert_eq!(report2.direct_sessions_fenced, 0);
        assert_eq!(report2.direct_sessions_reaped, 1);
        assert_eq!(report2.staging_leaks_swept, 1);
        assert_eq!(*hook.swept.lock().unwrap(), vec!["ended-native-leak:8192"]);
    }

    #[tokio::test]
    async fn multi_session_scan_mints_fresh_storage_work_timestamps_as_clock_advances() {
        use aos_hub_db::storage_work::{StorageWorkOperation, StorageWorkPlan};

        struct AdvancingClockHook {
            db: Arc<Database>,
            clock: Arc<AtomicI64>,
            fence_timestamps: Mutex<Vec<i64>>,
            cleanup_timestamps: Mutex<Vec<i64>>,
        }

        #[async_trait]
        impl DirectUploadReapHook for AdvancingClockHook {
            async fn pre_claim_direct_session_allowed(
                &self,
                session: &ExpiredDirectUploadSession,
                now: i64,
            ) -> Result<bool> {
                let wall = self.clock.load(Ordering::SeqCst);
                let record = self
                    .db
                    .direct_upload_session(&session.deployment_id, &session.session_id)
                    .await?
                    .expect("expired session must exist");
                let plan = StorageWorkPlan {
                    version: 1,
                    plan_id: "1".repeat(32),
                    operation_id: Some(format!("fence-{}", session.session_id)),
                    deployment_id: session.deployment_id.clone(),
                    issued_at: now,
                    expires_at: now + 30,
                    placement_id: 1,
                    placement_resource_version: 1,
                    binding_id: 1,
                    binding_resource_version: 1,
                    binding_kind: "deployment_r2".into(),
                    binding_snapshot_revision: None,
                    credential_references: Vec::new(),
                    placement_prefix: "cache".into(),
                    operation: StorageWorkOperation::CheckDirectUploadReapFence {
                        admission: record.admission,
                    },
                };
                // Validate at the current wall-clock time; a stale scan-start
                // timestamp would fail with StorageWorkError::InvalidTime once
                // the scan advances past the 30-second validity window.
                plan.validate(&session.deployment_id, wall)?;
                self.fence_timestamps.lock().unwrap().push(now);
                // Simulate a slow Worker RPC advancing wall-clock past the
                // 30-second storage-work plan validity window.
                self.clock.fetch_add(45, Ordering::SeqCst);
                Ok(true)
            }

            async fn on_expired_direct_session(
                &self,
                session: &ExpiredDirectUploadSession,
                now: i64,
            ) -> Result<()> {
                let wall = self.clock.load(Ordering::SeqCst);
                let record = self
                    .db
                    .direct_upload_session(&session.deployment_id, &session.session_id)
                    .await?
                    .expect("claimed session must exist");
                let plan = StorageWorkPlan {
                    version: 1,
                    plan_id: "2".repeat(32),
                    operation_id: Some(format!("reap-{}", session.session_id)),
                    deployment_id: session.deployment_id.clone(),
                    issued_at: now,
                    expires_at: now + 30,
                    placement_id: 1,
                    placement_resource_version: 1,
                    binding_id: 1,
                    binding_resource_version: 1,
                    binding_kind: "deployment_r2".into(),
                    binding_snapshot_revision: None,
                    credential_references: Vec::new(),
                    placement_prefix: "cache".into(),
                    operation: StorageWorkOperation::ReapDirectUpload {
                        admission: record.admission,
                        abort_operation_id: "ab".repeat(32),
                    },
                };
                plan.validate(&session.deployment_id, wall)?;
                self.cleanup_timestamps.lock().unwrap().push(now);
                // Advance time again between sessions.
                self.clock.fetch_add(45, Ordering::SeqCst);
                Ok(())
            }

            async fn on_expired_native_upload(
                &self,
                _upload: &NativeDirectUploadRecord,
                _now: i64,
            ) -> Result<()> {
                Ok(())
            }
        }

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        db.install_write_failure_test_tickets().await.unwrap();
        let user = db
            .create_user("clock-reap@example.test", None)
            .await
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(user as u64),
            incarnation: db
                .principal_incarnation(aos_hub_model::domain::Principal::user(user))
                .await
                .unwrap()
                .unwrap(),
        };
        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "profile".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "profile:1".into(),
            credential_fingerprint: "a".repeat(64),
        };

        // Insert 4 overdue sessions (expires_at = 100) plus 1 session whose
        // expiry (expires_at = 250) falls AFTER the scan's initial horizon
        // (scan_start = 500, grace = 300 -> horizon = 200), even though the
        // clock will reach 500 + 8 * 45 = 860 during the scan.
        for (index, expires_at) in [(0, 100u64), (1, 100), (2, 100), (3, 100), (4, 250)] {
            let ticket_id = format!("clock-reap-ticket-{index}");
            let path = format!("nar/clock-reap-{index}.nar");
            let ticket = db
                .begin_cache_write_ticket(
                    &ticket_id,
                    1,
                    1,
                    1,
                    1,
                    1,
                    &path,
                    1024,
                    "single",
                    Some(1),
                    0,
                    0,
                    expires_at as i64,
                    10,
                    None,
                    None,
                    None,
                    &[],
                )
                .await
                .unwrap();
            let mut admission = DirectUploadAdmission {
                session_id: format!("clock-reap-session-{index}"),
                principal_id: actor_slot.principal_id("deployment").unwrap(),
                actor_slot: actor_slot.clone(),
                intent: DirectUploadIntent {
                    version: 1,
                    client_operation_id: format!("{index:064x}"),
                    target: DirectUploadTarget::CacheObject {
                        cache_id: "cache:00000000000000000000000000000001".into(),
                        path,
                    },
                    expected_sha256: "c".repeat(64),
                    byte_size: WireInteger::new(1024),
                    part_size: WireInteger::new(8 * 1024 * 1024),
                    dependency_phase: DirectDependencyPhase::Content,
                    transfer_mode: DirectTransferMode::DirectRequired,
                },
                logical_fingerprint: String::new(),
                expires_at: WireInteger::new(expires_at),
                placements: vec![DirectPlacement {
                    placement_id: WireInteger::new(1),
                    placement_resource_version: WireInteger::new(1),
                    write_spec_version: WireInteger::new(1),
                    binding_id: WireInteger::new(1),
                    binding_resource_version: WireInteger::new(1),
                    binding_write_revision: WireInteger::new(1),
                    final_key: format!("cache/nar/clock-reap-{index}.nar"),
                    staging_prefix: ".aos-direct-upload".into(),
                    private_stage_policy: DirectPrivateStagePolicyRef {
                        policy_id: "private".into(),
                        policy_digest: "d".repeat(64),
                        namespace: "bucket".into(),
                    },
                    protected_profile_digest: "e".repeat(64),
                    checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                    physical: DirectPhysicalContext::DeploymentR2 {
                        deployment_id: "deployment".into(),
                        bucket_namespace: "bucket".into(),
                    },
                    write_credential: credential("write"),
                    read_credential: credential("read"),
                    presign_credential: credential("presign"),
                }],
            };
            admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
            db.admit_direct_upload(
                "deployment",
                &admission,
                "cache:00000000000000000000000000000001",
                &DirectSqlOwner::Cache {
                    cache_id: 1,
                    ticket_id: ticket.ticket_id,
                },
                10,
            )
            .await
            .unwrap();
        }

        let clock = Arc::new(AtomicI64::new(500));
        let hook = Arc::new(AdvancingClockHook {
            db: Arc::clone(&db),
            clock: Arc::clone(&clock),
            fence_timestamps: Mutex::new(Vec::new()),
            cleanup_timestamps: Mutex::new(Vec::new()),
        });
        let reaper = DirectUploadReaper::new(Arc::clone(&db)).with_hook(hook.clone());
        let report = reaper
            .reap_with_clock(|| clock.load(Ordering::SeqCst))
            .await
            .unwrap();

        assert_eq!(report.direct_sessions_scanned, 4);
        assert_eq!(report.direct_sessions_reaped, 4);
        assert_eq!(report.hook_failures, 0);
        assert_eq!(report.direct_sessions_failed, 0);

        // Every fence check and cleanup call received the exact live timestamp
        // at dispatch time rather than the stale scan-start value of 500.
        assert_eq!(
            *hook.fence_timestamps.lock().unwrap(),
            vec![500, 590, 680, 770]
        );
        assert_eq!(
            *hook.cleanup_timestamps.lock().unwrap(),
            vec![545, 635, 725, 815]
        );

        // Session 4 (expires_at = 250) stays untouched in this pass because the
        // pass horizon remained frozen at 500 - 300 = 200.
        let spared = db
            .direct_upload_session("deployment", "clock-reap-session-4")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(spared.state, DirectSessionState::Creating);
    }

    #[tokio::test]
    async fn reaper_skips_frozen_session_inside_settlement_grace_and_reaps_after_grace() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        db.install_write_failure_test_tickets().await.unwrap();
        let user = db
            .create_user("frozen-reap-test@example.test", None)
            .await
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(u64::try_from(user).unwrap()),
            incarnation: db
                .principal_incarnation(aos_hub_model::domain::Principal::user(user))
                .await
                .unwrap()
                .unwrap(),
        };
        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "profile".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "profile:1".into(),
            credential_fingerprint: "a".repeat(64),
        };
        let upload_expiry: i64 = 100;
        let settlement_deadline =
            aos_hub_db::direct_upload::direct_upload_settlement_deadline_i64(upload_expiry);

        let admit_session = |session_id: String, op_hex: String, path: String| {
            let db = Arc::clone(&db);
            let actor_slot = actor_slot.clone();
            async move {
                let ticket = db
                    .begin_cache_write_ticket(
                        &session_id,
                        1,
                        1,
                        1,
                        1,
                        1,
                        &path,
                        1024,
                        "single",
                        Some(1),
                        0,
                        0,
                        upload_expiry,
                        10,
                        None,
                        None,
                        None,
                        &[],
                    )
                    .await
                    .unwrap();
                let mut admission = DirectUploadAdmission {
                    session_id: session_id.clone(),
                    principal_id: actor_slot.principal_id("deployment").unwrap(),
                    actor_slot,
                    intent: DirectUploadIntent {
                        version: 1,
                        client_operation_id: op_hex,
                        target: DirectUploadTarget::CacheObject {
                            cache_id: "cache:00000000000000000000000000000001".into(),
                            path: path.clone(),
                        },
                        expected_sha256: "c".repeat(64),
                        byte_size: WireInteger::new(1024),
                        part_size: WireInteger::new(8 * 1024 * 1024),
                        dependency_phase: DirectDependencyPhase::Content,
                        transfer_mode: DirectTransferMode::DirectRequired,
                    },
                    logical_fingerprint: String::new(),
                    expires_at: WireInteger::new(u64::try_from(upload_expiry).unwrap()),
                    placements: vec![DirectPlacement {
                        placement_id: WireInteger::new(1),
                        placement_resource_version: WireInteger::new(1),
                        write_spec_version: WireInteger::new(1),
                        binding_id: WireInteger::new(1),
                        binding_resource_version: WireInteger::new(1),
                        binding_write_revision: WireInteger::new(1),
                        final_key: format!("cache/{path}"),
                        staging_prefix: ".aos-direct-upload".into(),
                        private_stage_policy: DirectPrivateStagePolicyRef {
                            policy_id: "private".into(),
                            policy_digest: "d".repeat(64),
                            namespace: "bucket".into(),
                        },
                        protected_profile_digest: "e".repeat(64),
                        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
                        physical: DirectPhysicalContext::DeploymentR2 {
                            deployment_id: "deployment".into(),
                            bucket_namespace: "bucket".into(),
                        },
                        write_credential: credential("write"),
                        read_credential: credential("read"),
                        presign_credential: credential("presign"),
                    }],
                };
                admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
                db.admit_direct_upload(
                    "deployment",
                    &admission,
                    "cache:00000000000000000000000000000001",
                    &DirectSqlOwner::Cache {
                        cache_id: 1,
                        ticket_id: ticket.ticket_id,
                    },
                    10,
                )
                .await
                .unwrap()
            }
        };

        let unclosed = admit_session(
            "session-unclosed".into(),
            "1".repeat(64),
            "nar/unclosed.nar".into(),
        )
        .await;
        let frozen = admit_session(
            "session-frozen".into(),
            "2".repeat(64),
            "nar/frozen.nar".into(),
        )
        .await;

        let complete_req = aos_hub_db::direct_upload::DirectCompleteRequest {
            session: DirectSessionRef {
                session_id: frozen.admission.session_id.clone(),
                logical_fingerprint: frozen.admission.logical_fingerprint.clone(),
            },
            operation_id: "f".repeat(64),
            expected_resource_version: frozen.resource_version,
            manifests: vec![aos_hub_db::direct_upload::DirectManifestCommitment {
                placement: frozen.admission.placements[0]
                    .public_ref("deployment")
                    .unwrap(),
                manifest_digest: "e".repeat(64),
                part_count: 1,
            }],
        };
        let frozen = db
            .retain_direct_complete(
                "deployment",
                &frozen.admission.session_id,
                &complete_req,
                50,
            )
            .await
            .unwrap();

        // Also insert two standalone `native_direct_uploads`: one unclosed and
        // one frozen (`complete` non-null) both with `expires_at = 100`.
        let native_unclosed = NativeDirectUploadRecord {
            session_id: "native-unclosed".into(),
            deployment_id: "deployment".into(),
            principal_id: "p".repeat(64),
            client_operation_id: "3".repeat(64),
            oci_upload_id: None,
            state: "uploading".into(),
            source_sha256: "c".repeat(64),
            declared_size: 16,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: None,
            materialization_binding_id: None,
            state_json: serde_json::json!({
                "original": { "expires_at": upload_expiry, "owner": "Publication" },
                "complete": null,
                "pending": null,
                "baseline_checked": false,
                "destinations": []
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&native_unclosed)
            .await
            .unwrap();
        let native_frozen = NativeDirectUploadRecord {
            session_id: "native-frozen".into(),
            deployment_id: "deployment".into(),
            principal_id: "p".repeat(64),
            client_operation_id: "4".repeat(64),
            oci_upload_id: None,
            state: "completing".into(),
            source_sha256: "c".repeat(64),
            declared_size: 16,
            verified_sha256: None,
            verified_size: None,
            materialization_placement_id: None,
            materialization_binding_id: None,
            state_json: serde_json::json!({
                "original": { "expires_at": upload_expiry, "owner": "Publication" },
                "complete": { "operationId": "f".repeat(64) },
                "pending": null,
                "baseline_checked": false,
                "destinations": []
            })
            .to_string(),
            resource_version: 1,
        };
        db.create_native_direct_upload(&native_frozen)
            .await
            .unwrap();

        // Sweep past `upload_expiry + safety_grace` (now=500 -> cutoff=200) but
        // well inside the post-freeze settlement grace window (7300).
        let config = DirectUploadReapConfig::default();
        let first_report = reap_expired_direct_uploads(&db, 500, config, None)
            .await
            .unwrap();
        assert_eq!(first_report.direct_sessions_reaped, 1);
        assert_eq!(first_report.native_uploads_reaped, 1);

        assert_eq!(
            db.direct_upload_session("deployment", &unclosed.admission.session_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            DirectSessionState::Aborted
        );
        assert_eq!(
            db.direct_upload_session("deployment", &frozen.admission.session_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            DirectSessionState::Creating
        );
        assert_eq!(
            db.native_direct_upload("deployment", "native-unclosed")
                .await
                .unwrap()
                .unwrap()
                .state,
            "aborted"
        );
        assert_eq!(
            db.native_direct_upload("deployment", "native-frozen")
                .await
                .unwrap()
                .unwrap()
                .state,
            "completing"
        );

        // Even a direct SQL claim race against the frozen session inside its
        // settlement grace window MUST fail closed (`Ok(None)`).
        let synthetic_candidate = ExpiredDirectUploadSession {
            deployment_id: "deployment".into(),
            session_id: frozen.admission.session_id.clone(),
            logical_fingerprint: frozen.admission.logical_fingerprint.clone(),
            target_kind: "cache_object".into(),
            cache_id: Some(1),
            cache_ticket_id: Some(frozen.admission.session_id.clone()),
            oci_upload_id: None,
            state: "admitted".into(),
            expires_at: upload_expiry,
            resource_version: i64::try_from(frozen.resource_version.get()).unwrap(),
            existing_abort_operation_id: None,
            reaper_owner: None,
            reaper_lease_expires_at: None,
        };
        assert!(
            db.claim_expired_direct_upload_session_for_abort(&synthetic_candidate, 200, 500)
                .await
                .unwrap()
                .is_none()
        );

        // Once the settlement grace window elapses (cutoff == settlement_deadline),
        // BOTH frozen sessions are cleanly reaped to `aborted`.
        let after_grace_now = settlement_deadline + config.safety_grace_seconds;
        let second_report = reap_expired_direct_uploads(&db, after_grace_now, config, None)
            .await
            .unwrap();
        assert_eq!(second_report.direct_sessions_reaped, 1);
        assert_eq!(second_report.native_uploads_reaped, 1);

        assert_eq!(
            db.direct_upload_session("deployment", &frozen.admission.session_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            DirectSessionState::Aborted
        );
        assert_eq!(
            db.native_direct_upload("deployment", "native-frozen")
                .await
                .unwrap()
                .unwrap()
                .state,
            "aborted"
        );
    }
}
