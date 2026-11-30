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
//! Optional provider/broker abort hooks run best-effort before logical
//! settlement; hook failures are counted without wedging logical slot and quota
//! reclamation, because provider bucket lifecycle policies independently clean
//! up orphaned multipart uploads.

use std::sync::Arc;

use anyhow::{ensure, Result};
use aos_hub_db::db::{
    Database, ExpiredDirectUploadSession, NativeDirectUploadRecord, MAX_DIRECT_UPLOAD_REAP_PAGE,
};
use async_trait::async_trait;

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
}

impl Default for DirectUploadReapConfig {
    fn default() -> Self {
        Self {
            safety_grace_seconds: DEFAULT_REAP_SAFETY_GRACE_SECONDS,
            page_size: DEFAULT_REAP_PAGE_SIZE,
            max_pages: DEFAULT_REAP_MAX_PAGES,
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
    /// Whether either table hit its page budget and may have more overdue rows.
    pub has_more: bool,
}

/// Optional best-effort cleanup hook invoked before logical reaping.
///
/// Deployments may supply a hook to notify a Worker broker or attempt provider
/// multipart abort before the Hub releases logical SQL reservations. Hook
/// errors are recorded in [`DirectUploadReapReport::hook_failures`] and do not
/// block logical reclamation, since bucket lifecycle rules reap orphaned
/// provider multipart state independently.
#[async_trait]
pub trait DirectUploadReapHook: Send + Sync {
    /// Attempts best-effort cleanup for one overdue `direct_upload_sessions` row.
    ///
    /// # Errors
    ///
    /// Returns an error if the optional provider or broker cleanup fails.
    async fn on_expired_direct_session(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<()>;

    /// Attempts best-effort cleanup for one overdue `native_direct_uploads` row.
    ///
    /// # Errors
    ///
    /// Returns an error if the optional provider cleanup fails.
    async fn on_expired_native_upload(
        &self,
        upload: &NativeDirectUploadRecord,
        now: i64,
    ) -> Result<()>;
}

/// Stateful wrapper around [`reap_expired_direct_uploads`] for background tasks.
pub struct DirectUploadReaper {
    db: Arc<Database>,
    config: DirectUploadReapConfig,
    hook: Option<Arc<dyn DirectUploadReapHook>>,
}

impl DirectUploadReaper {
    /// Constructs a reaper using [`DirectUploadReapConfig::default`] and no
    /// external cleanup hook.
    #[must_use]
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            config: DirectUploadReapConfig::default(),
            hook: None,
        }
    }

    /// Overrides the sweep page size, page budget, and safety grace.
    #[must_use]
    pub fn with_config(mut self, config: DirectUploadReapConfig) -> Self {
        self.config = config;
        self
    }

    /// Attaches an optional best-effort provider or broker cleanup hook.
    #[must_use]
    pub fn with_hook(mut self, hook: Arc<dyn DirectUploadReapHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Executes one bounded reap sweep at Unix timestamp `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if `now` or the configuration is invalid, or if listing
    /// candidate pages from the database fails.
    pub async fn reap(&self, now: i64) -> Result<DirectUploadReapReport> {
        reap_expired_direct_uploads(&self.db, now, self.config, self.hook.as_deref()).await
    }
}

/// Reaps one bounded sweep of expired non-terminal `direct_upload_sessions`
/// and `native_direct_uploads` rows at Unix timestamp `now`.
///
/// Eligible rows must satisfy `expires_at <= now - config.safety_grace_seconds`.
/// Each row is transitioned to `aborted` atomically alongside its held
/// `cache_write_tickets` slot, `oci_upload_sessions` / `oci_blob_claims`, and
/// reserved `org_usage` quota inside a checked SQL batch.
///
/// # Errors
///
/// Returns an error for an invalid timestamp, invalid [`DirectUploadReapConfig`],
/// or a database error while listing candidate pages. Per-session settlement
/// failures are counted in [`DirectUploadReapReport`] so one bad row cannot
/// stall the rest of the page.
pub async fn reap_expired_direct_uploads(
    db: &Database,
    now: i64,
    config: DirectUploadReapConfig,
    hook: Option<&dyn DirectUploadReapHook>,
) -> Result<DirectUploadReapReport> {
    config.validate()?;
    ensure!(now > 0, "direct upload reap timestamp must be positive");
    let cutoff = now.saturating_sub(config.safety_grace_seconds);
    if cutoff <= 0 {
        return Ok(DirectUploadReapReport::default());
    }

    let mut report = DirectUploadReapReport::default();

    // 1. Bounded cursor sweep over expired `direct_upload_sessions`.
    let mut after_expires_at = 0_i64;
    let mut after_session_id = String::new();
    for page_index in 0..config.max_pages {
        let page = db
            .list_expired_direct_upload_sessions(
                cutoff,
                after_expires_at,
                &after_session_id,
                config.page_size,
            )
            .await?;
        let page_len = page.len();
        if page.is_empty() {
            break;
        }
        for candidate in &page {
            report.direct_sessions_scanned = report.direct_sessions_scanned.saturating_add(1);
            if let Some(hook) = hook {
                if hook
                    .on_expired_direct_session(candidate, now)
                    .await
                    .is_err()
                {
                    report.hook_failures = report.hook_failures.saturating_add(1);
                }
            }
            match db
                .reap_expired_direct_upload_session(candidate, cutoff, now)
                .await
            {
                Ok(true) => {
                    report.direct_sessions_reaped = report.direct_sessions_reaped.saturating_add(1);
                }
                Ok(false) => {
                    report.direct_sessions_raced = report.direct_sessions_raced.saturating_add(1);
                }
                Err(_) => {
                    report.direct_sessions_failed = report.direct_sessions_failed.saturating_add(1);
                }
            }
            after_expires_at = candidate.expires_at;
            after_session_id.clone_from(&candidate.session_id);
        }
        if page_len < config.page_size as usize {
            break;
        }
        if page_index + 1 == config.max_pages {
            report.has_more = true;
        }
    }

    // 2. Bounded cursor sweep over non-terminal `native_direct_uploads`.
    let mut after_native_id = String::new();
    for page_index in 0..config.max_pages {
        let page = db
            .list_non_terminal_native_direct_uploads(&after_native_id, config.page_size)
            .await?;
        let page_len = page.len();
        if page.is_empty() {
            break;
        }
        for candidate in &page {
            report.native_uploads_scanned = report.native_uploads_scanned.saturating_add(1);
            after_native_id.clone_from(&candidate.session_id);

            let Some(meta) = parse_native_journal_metadata(&candidate.state_json) else {
                continue;
            };
            if meta.expires_at > cutoff {
                continue;
            }
            if let Some(hook) = hook {
                if hook.on_expired_native_upload(candidate, now).await.is_err() {
                    report.hook_failures = report.hook_failures.saturating_add(1);
                }
            }
            match db
                .reap_expired_native_direct_upload(candidate, meta.cache_ticket_id.as_deref(), now)
                .await
            {
                Ok(true) => {
                    report.native_uploads_reaped = report.native_uploads_reaped.saturating_add(1);
                }
                Ok(false) => {
                    report.native_uploads_raced = report.native_uploads_raced.saturating_add(1);
                }
                Err(_) => {
                    report.native_uploads_failed = report.native_uploads_failed.saturating_add(1);
                }
            }
        }
        if page_len < config.page_size as usize {
            break;
        }
        if page_index + 1 == config.max_pages {
            report.has_more = true;
        }
    }

    Ok(report)
}

/// Extracted expiry and cache-ticket owner from `native_direct_uploads.state_json`.
struct NativeJournalMetadata {
    expires_at: i64,
    cache_ticket_id: Option<String>,
}

fn parse_native_journal_metadata(state_json: &str) -> Option<NativeJournalMetadata> {
    let parsed: serde_json::Value = serde_json::from_str(state_json).ok()?;
    let original = parsed.get("original")?;
    let expires_at = original.get("expires_at")?.as_i64()?;
    let cache_ticket_id = original
        .get("owner")
        .and_then(|owner| owner.get("Cache"))
        .and_then(|cache| cache.get("ticket_id"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Some(NativeJournalMetadata {
        expires_at,
        cache_ticket_id,
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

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
        fail: bool,
    }

    #[async_trait]
    impl DirectUploadReapHook for RecordingHook {
        async fn on_expired_direct_session(
            &self,
            _session: &ExpiredDirectUploadSession,
            _now: i64,
        ) -> Result<()> {
            self.direct_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                anyhow::bail!("simulated provider abort failure");
            }
            Ok(())
        }

        async fn on_expired_native_upload(
            &self,
            _upload: &NativeDirectUploadRecord,
            _now: i64,
        ) -> Result<()> {
            self.native_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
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
                checksum_algorithm: DirectChecksumAlgorithm::Md5,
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

        // Once past expires_at + grace (now = 400 -> cutoff = 100), the reaper
        // settles the session, releases active_cache_slot, and refunds org_usage.
        let hook = Arc::new(RecordingHook {
            direct_calls: AtomicU64::new(0),
            native_calls: AtomicU64::new(0),
            fail: true, // Hook error must not block logical reclamation.
        });
        let hook_trait: Arc<dyn DirectUploadReapHook> = hook.clone();
        let reaper = DirectUploadReaper::new(Arc::clone(&db)).with_hook(hook_trait);
        let report = reaper.reap(400).await.unwrap();
        assert_eq!(report.direct_sessions_scanned, 1);
        assert_eq!(report.direct_sessions_reaped, 1);
        assert_eq!(report.direct_sessions_failed, 0);
        assert_eq!(report.hook_failures, 1);
        assert_eq!(hook.direct_calls.load(Ordering::SeqCst), 1);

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

        // Second sweep is an idempotent no-op.
        let second = reaper.reap(500).await.unwrap();
        assert_eq!(second.direct_sessions_scanned, 0);
        assert_eq!(second.direct_sessions_reaped, 0);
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
                checksum_algorithm: DirectChecksumAlgorithm::Md5,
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
                "pending": "proc:step"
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

        // Bounded sweep with page_size = 1, max_pages = 1 processes the first
        // row and signals has_more = true.
        let first = reap_expired_direct_uploads(
            &db,
            500,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 1,
                max_pages: 1,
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

        // Second sweep inspects the still-live native upload and leaves it active.
        let second = reap_expired_direct_uploads(
            &db,
            500,
            DirectUploadReapConfig {
                safety_grace_seconds: 60,
                page_size: 10,
                max_pages: 4,
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(second.native_uploads_scanned, 1);
        assert_eq!(second.native_uploads_reaped, 0);
        assert!(!second.has_more);
        let still_live = db
            .native_direct_upload("deployment", "native-live-02")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still_live.state, "uploading");
    }
}
