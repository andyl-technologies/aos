//! Post-restore incarnation fencing, quarantine, revocation floor, and
//! reconciliation routines (`LIFE-12`, `LIFE-13`, `LIFE-14`, `LIFE-16`,
//! `LIFE-17`, `RUN-14`).
//!
//! All deployment-level restore state is persisted in `instance_config` so it
//! works uniformly across SQLite, PostgreSQL, MySQL, and Worker SqlDO without
//! requiring an out-of-band schema migration:
//!
//! ```text
//! instance_config keys:
//!   deployment_incarnation           "0" | "1" | "2" | ...  (monotone u64)
//!   restore_reconciliation_pending   "0" | "1"              (quarantine flag)
//!   restore_revocation_floor_at      "<unix_secs>"          (pre-restore floor)
//!   restore_revocation_sync_pending  "0" | "1"              (revocation sync gate)
//!   restore_revocation_horizon_at    "<unix_secs>"          (pruned revocation horizon)
//! ```
//!
//! On snapshot restore, [`Database::apply_post_restore_fencing`] executes in a
//! single atomic `checked_batch` transaction to:
//!
//! 1. Monotonically bump `deployment_incarnation` strictly above both the
//!    restored database's incarnation and any caller-supplied external floor
//!    (failing closed if the external floor is below the restored incarnation).
//! 2. Immediately invalidate restored coordination rows: clear `publish_leases`
//!    and `placement_scan_claims`, expire and bump `controller_leases`, advance
//!    `cache_gc_state.epoch` (rotating `epoch_owner_token`) and
//!    `oci_registry_state.mutation_epoch`, reset in-flight `topology_operations`
//!    and `worker_job_executions`, and cancel in-flight `object_deletion_jobs`.
//! 3. Enable post-restore quarantine (`restore_reconciliation_pending = "1"`)
//!    so mutating control, write, publication, lease, scan, and ingress
//!    operations are refused until [`Database::reconcile_post_restore`] verifies
//!    external state and clears quarantine.
//! 4. Wipe transient authentication rows (`sessions`, `device_codes`,
//!    `magic_links`, `webauthn_challenges`, `oidc_flows`,
//!    `egress_request_nonces`), advance `restore_revocation_floor_at`, and
//!    enable `restore_revocation_sync_pending = "1"` (unless an external
//!    revocation log is applied atomically in the same restore) so credentials
//!    revoked after the backup was taken never silently resurrect.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail, ensure};

use crate::backend::Statement;

use super::{Database, validate_key_bytes};

/// `instance_config` key storing the monotone deployment incarnation (`u64`).
pub const DEPLOYMENT_INCARNATION_CONFIG_KEY: &str = "deployment_incarnation";

/// `instance_config` key marking whether post-restore quarantine is active.
pub const RESTORE_RECONCILIATION_PENDING_CONFIG_KEY: &str = "restore_reconciliation_pending";

/// `instance_config` key storing the Unix timestamp floor of the latest restore.
pub const RESTORE_REVOCATION_FLOOR_AT_CONFIG_KEY: &str = "restore_revocation_floor_at";

/// `instance_config` key gating pre-restore bearer credentials until an external
/// revocation log is synchronized or pre-restore credentials are revoked.
pub const RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY: &str = "restore_revocation_sync_pending";

/// `instance_config` key storing the monotonic revocation pruning horizon
/// (`LIFE-18`).
pub const RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY: &str = "restore_revocation_horizon_at";

/// Maximum length of a placement-scan or worker-job claim token (`KEYTEXT64`).
const MAX_CLAIM_TOKEN_BYTES: usize = 64;

/// Formats an incarnation-bound claim token (`"inc:<incarnation>:<nonce>"`) for
/// placement scans and worker queue jobs (`RUN-14`, `LIFE-16`).
///
/// # Errors
///
/// Returns an error if `nonce` is empty, contains control characters, or causes
/// the formatted token to exceed 64 bytes.
pub fn format_incarnation_claim_token(incarnation: u64, nonce: &str) -> Result<String> {
    if nonce.is_empty() || nonce.contains(':') {
        bail!("incarnation claim nonce must be non-empty and must not contain ':'");
    }
    let token = format!("inc:{incarnation}:{nonce}");
    validate_key_bytes(&token, "incarnation claim token", MAX_CLAIM_TOKEN_BYTES)?;
    Ok(token)
}

/// Parses an incarnation-bound claim token (`"inc:<incarnation>:<nonce>"`).
///
/// Returns `Some((incarnation, nonce))` when `token` carries a canonical
/// non-negative decimal incarnation prefix and non-empty nonce, or `None` for
/// legacy unprefixed tokens or malformed prefixes.
#[must_use]
pub fn parse_incarnation_claim_token(token: &str) -> Option<(u64, &str)> {
    let rest = token.strip_prefix("inc:")?;
    let (inc_str, nonce) = rest.split_once(':')?;
    if inc_str.is_empty()
        || nonce.is_empty()
        || (inc_str.len() > 1 && inc_str.starts_with('0'))
        || !inc_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let incarnation = inc_str.parse::<u64>().ok()?;
    Some((incarnation, nonce))
}

/// Extracts the effective deployment incarnation carried by `token`.
///
/// Tokens with the `"inc:"` prefix must parse strictly; legacy unprefixed
/// tokens carry incarnation `0` and are therefore accepted only before any
/// restore has bumped `deployment_incarnation` above `0`.
///
/// # Errors
///
/// Returns an error if `token` starts with `"inc:"` but is malformed.
pub fn claim_token_incarnation(token: &str) -> Result<u64> {
    if token.starts_with("inc:") {
        let (incarnation, _) = parse_incarnation_claim_token(token)
            .ok_or_else(|| anyhow::anyhow!("incarnation-bound claim token is malformed"))?;
        Ok(incarnation)
    } else {
        Ok(0)
    }
}

/// External credential revocation log applied at restore time or during
/// post-restore reconciliation (`LIFE-14`, `LIFE-18`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreRevocationLog {
    /// Stable token identifiers (`tokens.id`) revoked after the backup was
    /// captured.
    pub revoked_token_ids: Vec<String>,
    /// Optional monotonic revocation pruning horizon (Unix seconds). Every
    /// restored token with `expires_at <= revocation_horizon_at` is revoked and
    /// future token issuance must set `expires_at > revocation_horizon_at`.
    pub revocation_horizon_at: Option<i64>,
}

/// Parameters controlling one atomic post-restore fencing transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreFencingOptions {
    /// Optional authoritative incarnation floor persisted outside SQL. If
    /// provided and lower than the restored database's own incarnation, the
    /// restore fails closed (`LIFE-16`).
    pub external_incarnation_floor: Option<u64>,
    /// Optional minimum epoch floor persisted outside SQL for `cache_gc_state`
    /// and `oci_registry_state` (`LIFE-16`).
    pub external_epoch_floor: Option<i64>,
    /// Optional minimum controller-lease generation floor persisted outside SQL
    /// (`LIFE-16`).
    pub external_controller_generation_floor: Option<i64>,
    /// Current Unix timestamp (seconds) on the restoring host.
    pub restore_now: i64,
    /// Optional external revocation log to apply atomically during restore.
    /// When `None`, `restore_revocation_sync_pending` remains `"1"` (fail-closed)
    /// until synchronized or pre-restore credentials are revoked.
    pub revocation_log: Option<RestoreRevocationLog>,
}

impl Default for RestoreFencingOptions {
    fn default() -> Self {
        Self {
            external_incarnation_floor: None,
            external_epoch_floor: None,
            external_controller_generation_floor: None,
            restore_now: aos_hub_model::clock::now_unix_secs(),
            revocation_log: None,
        }
    }
}

/// Summary of the durable fencing state committed on a restored database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreFencingReport {
    /// Deployment incarnation found in the restored archive before bumping.
    pub previous_incarnation: u64,
    /// Newly minted monotonic deployment incarnation stamped in the database.
    pub deployment_incarnation: u64,
    /// Always `true` immediately after restore until reconciliation succeeds.
    pub reconciliation_pending: bool,
    /// Post-restore credential revocation floor timestamp (Unix seconds).
    pub revocation_floor_at: i64,
    /// Whether pre-restore bearer credentials remain gated pending revocation
    /// log synchronization.
    pub revocation_sync_pending: bool,
    /// Recorded revocation pruning horizon (if any).
    pub revocation_horizon_at: Option<i64>,
    /// Count of pre-restore `publish_leases` rows cleared.
    pub cleared_publish_leases: u64,
    /// Count of pre-restore `controller_leases` rows expired and bumped.
    pub fenced_controller_leases: u64,
    /// Count of `cache_gc_state` rows whose epoch and owner token advanced.
    pub advanced_cache_gc_epochs: u64,
    /// Count of `oci_registry_state` rows whose mutation epoch advanced.
    pub advanced_oci_mutation_epochs: u64,
    /// Count of pre-restore `placement_scan_claims` rows cleared.
    pub cleared_placement_scan_claims: u64,
    /// Count of in-flight `topology_operations` reset to `pending`.
    pub reset_topology_operations: u64,
    /// Count of in-flight `worker_job_executions` reset to `pending`.
    pub reset_worker_jobs: u64,
    /// Count of active `object_deletion_jobs` cancelled.
    pub cancelled_deletion_jobs: u64,
    /// Count of tokens revoked immediately from an inline revocation log.
    pub revoked_tokens_from_log: u64,
}

/// Durable post-restore credential revocation posture read from `instance_config`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestoreRevocationState {
    /// Timestamp floor at which the latest restore occurred, if ever restored.
    pub floor_at: Option<i64>,
    /// Whether pre-restore bearer tokens remain refused pending external
    /// revocation-log sync.
    pub sync_pending: bool,
    /// Monotonic revocation pruning horizon (Unix seconds), if recorded.
    pub horizon_at: Option<i64>,
}

/// External-authority evidence supplied to [`Database::reconcile_post_restore`]
/// to re-derive restored rows and exit quarantine (`LIFE-13`, `LIFE-17`,
/// `PUB-D1`, `PUB-D2`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostRestoreReconciliationEvidence {
    /// Expected deployment incarnation of the restored database. Mismatches
    /// fail closed so reconciliation cannot target the wrong incarnation.
    pub expected_incarnation: u64,
    /// Current Unix timestamp (seconds).
    pub reconciled_at: i64,
    /// External revocation log to apply if `restore_revocation_sync_pending` is
    /// still active.
    pub revocation_log: Option<RestoreRevocationLog>,
    /// When `true` and no `revocation_log` is supplied, explicitly revokes all
    /// tokens and refresh families created at or before `restore_revocation_floor_at`
    /// and clears `restore_revocation_sync_pending`.
    pub revoke_all_prerestore_tokens: bool,
    /// Direct upload session IDs confirmed to still hold open external guards.
    /// Any other non-terminal restored `direct_upload_sessions` are aborted.
    pub confirmed_open_direct_upload_sessions: Vec<String>,
    /// OCI upload session IDs confirmed to still hold open external guards. Any
    /// other active/completing restored `oci_upload_sessions` are cancelled.
    pub confirmed_open_oci_upload_sessions: Vec<String>,
    /// Publication IDs confirmed withdrawn by external storage/authority guards
    /// after the backup was captured.
    pub withdrawn_publication_ids: Vec<String>,
    /// Optional per-registry external head, placement-watermark, and
    /// generation-floor evidence for whole-registry reconciliation (`PUB-D2`).
    pub registry_reconciliation: Vec<super::RegistryPostRestoreEvidence>,
}

/// Summary returned after post-restore reconciliation clears quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostRestoreReconciliationReport {
    /// Verified deployment incarnation that exited quarantine.
    pub deployment_incarnation: u64,
    /// Always `false` after reconciliation succeeds.
    pub reconciliation_pending: bool,
    /// Always `false` after reconciliation succeeds.
    pub revocation_sync_pending: bool,
    /// Number of tokens revoked during reconciliation.
    pub revoked_tokens: u64,
    /// Number of orphan direct upload sessions transitioned to `aborted`.
    pub aborted_orphan_direct_uploads: u64,
    /// Number of orphan OCI upload sessions transitioned to `cancelled`.
    pub cancelled_orphan_oci_uploads: u64,
    /// Number of withdrawn publications retired/cleared from head pointers.
    pub withdrawn_publications_retired: u64,
    /// Whole-registry reconciliation counters (`PUB-D1`, `PUB-D2`).
    pub registry_report: super::RegistryPostRestoreReport,
}

impl Database {
    /// Returns the durable deployment incarnation (`0` on never-restored
    /// databases, monotonically incremented on each verified restore).
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted value is malformed or on database
    /// failure.
    pub async fn deployment_incarnation(&self) -> Result<u64> {
        let Some(raw) = self
            .instance_config_get(DEPLOYMENT_INCARNATION_CONFIG_KEY)
            .await?
        else {
            return Ok(0);
        };
        parse_canonical_u64(&raw, DEPLOYMENT_INCARNATION_CONFIG_KEY)
    }

    /// Returns whether post-restore quarantine is currently active (`LIFE-13`).
    ///
    /// Fails closed if the persisted `restore_reconciliation_pending` flag is
    /// malformed.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted flag is malformed or on database
    /// failure.
    pub async fn is_restore_reconciliation_pending(&self) -> Result<bool> {
        let Some(raw) = self
            .instance_config_get(RESTORE_RECONCILIATION_PENDING_CONFIG_KEY)
            .await?
        else {
            return Ok(false);
        };
        parse_bool_flag(&raw, RESTORE_RECONCILIATION_PENDING_CONFIG_KEY)
    }

    /// Refuses the caller when the database is quarantined awaiting post-restore
    /// reconciliation (`LIFE-13`, `LIFE-17`).
    ///
    /// # Errors
    ///
    /// Returns an error when post-restore quarantine is active or on database
    /// failure.
    pub async fn require_not_restore_quarantined(&self) -> Result<()> {
        ensure!(
            !self.is_restore_reconciliation_pending().await?,
            "database is quarantined pending post-restore reconciliation"
        );
        Ok(())
    }

    /// Reads the durable post-restore credential revocation state (`LIFE-14`,
    /// `LIFE-18`).
    ///
    /// # Errors
    ///
    /// Returns an error if any persisted revocation configuration value is
    /// malformed or on database failure.
    pub async fn restore_revocation_state(&self) -> Result<RestoreRevocationState> {
        let floor_at = match self
            .instance_config_get(RESTORE_REVOCATION_FLOOR_AT_CONFIG_KEY)
            .await?
        {
            Some(raw) => Some(parse_canonical_nonneg_i64(
                &raw,
                RESTORE_REVOCATION_FLOOR_AT_CONFIG_KEY,
            )?),
            None => None,
        };
        let sync_pending = match self
            .instance_config_get(RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY)
            .await?
        {
            Some(raw) => parse_bool_flag(&raw, RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY)?,
            None => false,
        };
        let horizon_at = match self
            .instance_config_get(RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY)
            .await?
        {
            Some(raw) => Some(parse_canonical_nonneg_i64(
                &raw,
                RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY,
            )?),
            None => None,
        };
        Ok(RestoreRevocationState {
            floor_at,
            sync_pending,
            horizon_at,
        })
    }

    /// Atomically applies an external credential revocation log and optional
    /// pruning horizon, clearing `restore_revocation_sync_pending` (`LIFE-14`,
    /// `LIFE-18`).
    ///
    /// # Errors
    ///
    /// Returns an error if `now` or `revocation_horizon_at` is negative, if a
    /// supplied horizon would move backwards below the persisted horizon, or on
    /// database failure.
    pub async fn apply_post_restore_revocation_log(
        &self,
        log: &RestoreRevocationLog,
        now: i64,
    ) -> Result<u64> {
        ensure!(now >= 0, "revocation sync timestamp must be non-negative");
        let existing = self.restore_revocation_state().await?;
        let next_horizon = match (existing.horizon_at, log.revocation_horizon_at) {
            (Some(prev), Some(next)) => {
                ensure!(
                    next >= prev,
                    "revocation horizon {next} must not regress below persisted horizon {prev}"
                );
                Some(next)
            }
            (None, Some(next)) => {
                ensure!(next >= 0, "revocation horizon must be non-negative");
                Some(next)
            }
            (Some(prev), None) => Some(prev),
            (None, None) => None,
        };

        let mut statements = Vec::new();
        let mut unique_ids = BTreeSet::new();
        for id in &log.revoked_token_ids {
            validate_key_bytes(id, "revoked token id", 128)?;
            if unique_ids.insert(id.clone()) {
                statements.push(
                    Statement::new(
                        "UPDATE tokens
                            SET revoked_at = COALESCE(revoked_at, ?2)
                          WHERE id = ?1 AND revoked_at IS NULL",
                        vals![id.as_str(), now],
                    )
                    .unchecked(),
                );
                statements.push(
                    Statement::new(
                        "UPDATE refresh_token_families
                            SET revoked_at = COALESCE(revoked_at, ?2)
                          WHERE token_id = ?1 AND revoked_at IS NULL",
                        vals![id.as_str(), now],
                    )
                    .unchecked(),
                );
            }
        }
        if let Some(horizon) = next_horizon {
            statements.push(
                Statement::new(
                    "UPDATE tokens
                        SET revoked_at = COALESCE(revoked_at, ?2)
                      WHERE expires_at IS NOT NULL
                        AND expires_at <= ?1
                        AND revoked_at IS NULL",
                    vals![horizon, now],
                )
                .unchecked(),
            );
            statements.push(
                Statement::new(
                    "UPDATE refresh_token_families
                        SET revoked_at = COALESCE(revoked_at, ?2)
                      WHERE absolute_expires_at <= ?1
                        AND revoked_at IS NULL",
                    vals![horizon, now],
                )
                .unchecked(),
            );
            statements.push(upsert_instance_config_stmt(
                RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY,
                &horizon.to_string(),
            ));
        }
        statements.push(upsert_instance_config_stmt(
            RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY,
            "0",
        ));

        let before_revoked = self.count_revoked_tokens().await?;
        self.backend.checked_batch(&statements).await?;
        let after_revoked = self.count_revoked_tokens().await?;
        Ok(after_revoked.saturating_sub(before_revoked))
    }

    /// Atomically fences a restored database in a single transaction (`LIFE-12`,
    /// `LIFE-13`, `LIFE-14`, `LIFE-16`).
    ///
    /// Bumps `deployment_incarnation` strictly above both the restored value
    /// and `options.external_incarnation_floor` (refusing the restore if the
    /// supplied floor is lower than the restored incarnation), enables
    /// post-restore quarantine, clears/advances all restored lease/epoch/claim
    /// state, wipes transient auth sessions, and records the post-restore
    /// revocation floor.
    ///
    /// # Errors
    ///
    /// Returns an error if `options.restore_now` is negative, if any supplied
    /// external floor is lower than the restored state, if integer arithmetic
    /// overflows, or on database failure.
    pub async fn apply_post_restore_fencing(
        &self,
        options: &RestoreFencingOptions,
    ) -> Result<RestoreFencingReport> {
        ensure!(
            options.restore_now >= 0,
            "restore timestamp must be non-negative"
        );
        if let Some(floor) = options.external_epoch_floor {
            ensure!(floor >= 0, "external epoch floor must be non-negative");
        }
        if let Some(floor) = options.external_controller_generation_floor {
            ensure!(
                floor >= 0,
                "external controller generation floor must be non-negative"
            );
        }

        let previous_incarnation = self.deployment_incarnation().await?;
        if let Some(external_floor) = options.external_incarnation_floor {
            ensure!(
                external_floor >= previous_incarnation,
                "refusing restore: external incarnation floor {external_floor} is below restored incarnation {previous_incarnation}"
            );
        }
        let incarnation_base =
            previous_incarnation.max(options.external_incarnation_floor.unwrap_or(0));
        let deployment_incarnation = incarnation_base
            .checked_add(1)
            .context("deployment incarnation overflowed u64")?;

        let existing_rev = self.restore_revocation_state().await?;
        let max_token_created_at = self
            .query_max_i64("SELECT MAX(created_at) FROM tokens")
            .await?
            .unwrap_or(0);
        let max_session_created_at = self
            .query_max_i64("SELECT MAX(created_at) FROM sessions")
            .await?
            .unwrap_or(0);
        // Bound the floor above both the restoring host clock and the newest
        // restored credential timestamp so host clock skew never lets a
        // pre-restore credential bypass the revocation sync gate (`LIFE-14`).
        let revocation_floor_at = existing_rev
            .floor_at
            .unwrap_or(0)
            .max(options.restore_now)
            .max(max_token_created_at)
            .max(max_session_created_at);

        let next_horizon = match (
            existing_rev.horizon_at,
            options
                .revocation_log
                .as_ref()
                .and_then(|log| log.revocation_horizon_at),
        ) {
            (Some(prev), Some(next)) => {
                ensure!(
                    next >= prev,
                    "refusing restore: revocation horizon {next} is below persisted horizon {prev}"
                );
                Some(next)
            }
            (None, Some(next)) => {
                ensure!(next >= 0, "revocation horizon must be non-negative");
                Some(next)
            }
            (Some(prev), None) => Some(prev),
            (None, None) => None,
        };

        // Pre-validate external epoch and controller generation floors against
        // restored rows before mutating anything (`LIFE-16`: a floor that is
        // too low refuses the whole restore).
        let max_cache_epoch = self
            .query_max_i64("SELECT MAX(epoch) FROM cache_gc_state")
            .await?;
        let max_oci_epoch = self
            .query_max_i64("SELECT MAX(mutation_epoch) FROM oci_registry_state")
            .await?;
        let max_controller_gen = self
            .query_max_i64("SELECT MAX(generation) FROM controller_leases")
            .await?;

        if let Some(epoch_floor) = options.external_epoch_floor {
            if let Some(restored) = max_cache_epoch {
                ensure!(
                    epoch_floor >= restored,
                    "refusing restore: external epoch floor {epoch_floor} is below restored cache_gc_state epoch {restored}"
                );
            }
            if let Some(restored) = max_oci_epoch {
                ensure!(
                    epoch_floor >= restored,
                    "refusing restore: external epoch floor {epoch_floor} is below restored oci_registry_state mutation_epoch {restored}"
                );
            }
        }
        if let Some(gen_floor) = options.external_controller_generation_floor
            && let Some(restored) = max_controller_gen
        {
            ensure!(
                gen_floor >= restored,
                "refusing restore: external controller generation floor {gen_floor} is below restored controller_leases generation {restored}"
            );
        }

        let cleared_publish_leases = self
            .count_rows("SELECT COUNT(*) FROM publish_leases")
            .await?;
        let fenced_controller_leases = self
            .count_rows("SELECT COUNT(*) FROM controller_leases")
            .await?;
        let advanced_cache_gc_epochs = self
            .count_rows("SELECT COUNT(*) FROM cache_gc_state")
            .await?;
        let advanced_oci_mutation_epochs = self
            .count_rows("SELECT COUNT(*) FROM oci_registry_state")
            .await?;
        let cleared_placement_scan_claims = self
            .count_rows("SELECT COUNT(*) FROM placement_scan_claims")
            .await?;
        let reset_topology_operations = self
            .count_rows("SELECT COUNT(*) FROM topology_operations WHERE state = 'running'")
            .await?;
        let reset_worker_jobs = self
            .count_rows("SELECT COUNT(*) FROM worker_job_executions WHERE state = 'running'")
            .await?;
        let cancelled_deletion_jobs = self
            .count_rows(
                "SELECT COUNT(*) FROM object_deletion_jobs
                  WHERE state IN ('preparing', 'pending', 'running', 'failed', 'blocked')",
            )
            .await?;
        let before_revoked = self.count_revoked_tokens().await?;

        let epoch_floor = options.external_epoch_floor.unwrap_or(0);
        let controller_gen_floor = options.external_controller_generation_floor.unwrap_or(0);
        let new_gc_owner = format!(
            "restore-inc-{deployment_incarnation}-{}",
            uuid::Uuid::new_v4().simple()
        );
        let revocation_sync_pending = options.revocation_log.is_none();

        let mut statements = vec![
            // 1. Monotonic deployment incarnation & post-restore quarantine.
            upsert_instance_config_stmt(
                DEPLOYMENT_INCARNATION_CONFIG_KEY,
                &deployment_incarnation.to_string(),
            ),
            upsert_instance_config_stmt(RESTORE_RECONCILIATION_PENDING_CONFIG_KEY, "1"),
            upsert_instance_config_stmt(
                RESTORE_REVOCATION_FLOOR_AT_CONFIG_KEY,
                &revocation_floor_at.to_string(),
            ),
            upsert_instance_config_stmt(
                RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY,
                if revocation_sync_pending { "1" } else { "0" },
            ),
            // 2. Wipe transient auth & ingress replay tables.
            Statement::new("DELETE FROM sessions", Vec::new()).unchecked(),
            Statement::new("DELETE FROM device_codes", Vec::new()).unchecked(),
            Statement::new("DELETE FROM magic_links", Vec::new()).unchecked(),
            Statement::new("DELETE FROM webauthn_challenges", Vec::new()).unchecked(),
            Statement::new("DELETE FROM oidc_flows", Vec::new()).unchecked(),
            Statement::new("DELETE FROM egress_request_nonces", Vec::new()).unchecked(),
            // 3. Fence restored leases, epochs, scan claims, and in-flight jobs.
            Statement::new("DELETE FROM publish_leases", Vec::new()).unchecked(),
            Statement::new(
                "UPDATE controller_leases
                    SET created_at = 0,
                        expires_at = 1,
                        generation = CASE WHEN generation < ?1 THEN ?1 + 1 ELSE generation + 1 END,
                        serial = serial + 1,
                        updated_at = CASE WHEN updated_at < 1 THEN 1 ELSE updated_at END",
                vals![controller_gen_floor],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_gc_state
                    SET epoch = CASE WHEN epoch < ?1 THEN ?1 + 1 ELSE epoch + 1 END,
                        epoch_owner_token = ?2,
                        resource_version = resource_version + 1",
                vals![epoch_floor, new_gc_owner],
            )
            .unchecked(),
            Statement::new(
                "UPDATE oci_registry_state
                    SET mutation_epoch = CASE WHEN mutation_epoch < ?1 THEN ?1 + 1 ELSE mutation_epoch + 1 END,
                        updated_at = CASE WHEN updated_at < ?2 THEN ?2 ELSE updated_at END",
                vals![epoch_floor, options.restore_now],
            )
            .unchecked(),
            Statement::new("DELETE FROM placement_scan_claims", Vec::new()).unchecked(),
            Statement::new(
                "UPDATE topology_operations
                    SET state = 'pending',
                        started_at = NULL,
                        finished_at = NULL,
                        error = NULL,
                        resource_version = resource_version + 1
                  WHERE state = 'running'",
                Vec::new(),
            )
            .unchecked(),
            Statement::new(
                "UPDATE worker_job_executions
                    SET state = 'pending',
                        claim_token = NULL,
                        lease_expires_at = NULL,
                        last_error = 'fenced by snapshot restore',
                        updated_at = ?1
                  WHERE state = 'running'",
                vals![options.restore_now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE object_deletion_jobs
                    SET state = 'cancelled',
                        active_slot = NULL,
                        error = 'fenced by snapshot restore',
                        finished_at = ?1,
                        resource_version = resource_version + 1
                  WHERE state IN ('preparing', 'pending', 'running', 'failed', 'blocked')",
                vals![options.restore_now],
            )
            .unchecked(),
        ];

        if let Some(log) = &options.revocation_log {
            let mut unique_ids = BTreeSet::new();
            for id in &log.revoked_token_ids {
                validate_key_bytes(id, "revoked token id", 128)?;
                if unique_ids.insert(id.clone()) {
                    statements.push(
                        Statement::new(
                            "UPDATE tokens
                                SET revoked_at = COALESCE(revoked_at, ?2)
                              WHERE id = ?1 AND revoked_at IS NULL",
                            vals![id.as_str(), options.restore_now],
                        )
                        .unchecked(),
                    );
                    statements.push(
                        Statement::new(
                            "UPDATE refresh_token_families
                                SET revoked_at = COALESCE(revoked_at, ?2)
                              WHERE token_id = ?1 AND revoked_at IS NULL",
                            vals![id.as_str(), options.restore_now],
                        )
                        .unchecked(),
                    );
                }
            }
        }
        if let Some(horizon) = next_horizon {
            statements.push(
                Statement::new(
                    "UPDATE tokens
                        SET revoked_at = COALESCE(revoked_at, ?2)
                      WHERE expires_at IS NOT NULL
                        AND expires_at <= ?1
                        AND revoked_at IS NULL",
                    vals![horizon, options.restore_now],
                )
                .unchecked(),
            );
            statements.push(
                Statement::new(
                    "UPDATE refresh_token_families
                        SET revoked_at = COALESCE(revoked_at, ?2)
                      WHERE absolute_expires_at <= ?1
                        AND revoked_at IS NULL",
                    vals![horizon, options.restore_now],
                )
                .unchecked(),
            );
            statements.push(upsert_instance_config_stmt(
                RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY,
                &horizon.to_string(),
            ));
        }

        self.backend.checked_batch(&statements).await?;
        let after_revoked = self.count_revoked_tokens().await?;

        Ok(RestoreFencingReport {
            previous_incarnation,
            deployment_incarnation,
            reconciliation_pending: true,
            revocation_floor_at,
            revocation_sync_pending,
            revocation_horizon_at: next_horizon,
            cleared_publish_leases,
            fenced_controller_leases,
            advanced_cache_gc_epochs,
            advanced_oci_mutation_epochs,
            cleared_placement_scan_claims,
            reset_topology_operations,
            reset_worker_jobs,
            cancelled_deletion_jobs,
            revoked_tokens_from_log: after_revoked.saturating_sub(before_revoked),
        })
    }

    /// Reconciles restored SQL rows against external authority/storage evidence
    /// and clears post-restore quarantine atomically (`LIFE-13`, `LIFE-17`).
    ///
    /// Fails closed if the schema lineage is invalid, if the database's
    /// `deployment_incarnation` does not match `evidence.expected_incarnation`,
    /// or if `restore_revocation_sync_pending` is still active and neither an
    /// external `revocation_log` nor `revoke_all_prerestore_tokens` is
    /// provided.
    ///
    /// # Errors
    ///
    /// Returns an error if schema validation fails, incarnation mismatches,
    /// credential revocation reconciliation is incomplete, inputs are
    /// malformed, or persistence fails.
    pub async fn reconcile_post_restore(
        &self,
        evidence: &PostRestoreReconciliationEvidence,
    ) -> Result<PostRestoreReconciliationReport> {
        ensure!(
            evidence.reconciled_at >= 0,
            "reconciliation timestamp must be non-negative"
        );
        self.require_schema_identity().await?;
        let current_incarnation = self.deployment_incarnation().await?;
        ensure!(
            current_incarnation == evidence.expected_incarnation,
            "post-restore reconciliation incarnation mismatch: expected {}, found {}",
            evidence.expected_incarnation,
            current_incarnation
        );

        let rev_state = self.restore_revocation_state().await?;
        if rev_state.sync_pending
            && evidence.revocation_log.is_none()
            && !evidence.revoke_all_prerestore_tokens
        {
            bail!(
                "cannot clear post-restore quarantine while credential revocation sync is pending; supply an external revocation log or set revoke_all_prerestore_tokens"
            );
        }

        let before_revoked = self.count_revoked_tokens().await?;
        let mut statements = vec![
            // Guard against concurrent incarnation advance during reconciliation.
            Statement::new(
                "UPDATE instance_config
                    SET value = value
                  WHERE config_key = ?1 AND value = ?2",
                vals![
                    DEPLOYMENT_INCARNATION_CONFIG_KEY,
                    current_incarnation.to_string()
                ],
            )
            .expecting(if current_incarnation == 0 { 0 } else { 1 }),
        ];
        if current_incarnation == 0 {
            statements.clear();
        }

        // Apply external revocation log or revoke all pre-restore tokens.
        if let Some(log) = &evidence.revocation_log {
            let next_horizon = match (rev_state.horizon_at, log.revocation_horizon_at) {
                (Some(prev), Some(next)) => {
                    ensure!(
                        next >= prev,
                        "revocation horizon {next} must not regress below persisted horizon {prev}"
                    );
                    Some(next)
                }
                (None, Some(next)) => {
                    ensure!(next >= 0, "revocation horizon must be non-negative");
                    Some(next)
                }
                (Some(prev), None) => Some(prev),
                (None, None) => None,
            };
            let mut unique_ids = BTreeSet::new();
            for id in &log.revoked_token_ids {
                validate_key_bytes(id, "revoked token id", 128)?;
                if unique_ids.insert(id.clone()) {
                    statements.push(
                        Statement::new(
                            "UPDATE tokens
                                SET revoked_at = COALESCE(revoked_at, ?2)
                              WHERE id = ?1 AND revoked_at IS NULL",
                            vals![id.as_str(), evidence.reconciled_at],
                        )
                        .unchecked(),
                    );
                    statements.push(
                        Statement::new(
                            "UPDATE refresh_token_families
                                SET revoked_at = COALESCE(revoked_at, ?2)
                              WHERE token_id = ?1 AND revoked_at IS NULL",
                            vals![id.as_str(), evidence.reconciled_at],
                        )
                        .unchecked(),
                    );
                }
            }
            if let Some(horizon) = next_horizon {
                statements.push(
                    Statement::new(
                        "UPDATE tokens
                            SET revoked_at = COALESCE(revoked_at, ?2)
                          WHERE expires_at IS NOT NULL
                            AND expires_at <= ?1
                            AND revoked_at IS NULL",
                        vals![horizon, evidence.reconciled_at],
                    )
                    .unchecked(),
                );
                statements.push(
                    Statement::new(
                        "UPDATE refresh_token_families
                            SET revoked_at = COALESCE(revoked_at, ?2)
                          WHERE absolute_expires_at <= ?1
                            AND revoked_at IS NULL",
                        vals![horizon, evidence.reconciled_at],
                    )
                    .unchecked(),
                );
                statements.push(upsert_instance_config_stmt(
                    RESTORE_REVOCATION_HORIZON_AT_CONFIG_KEY,
                    &horizon.to_string(),
                ));
            }
            statements.push(upsert_instance_config_stmt(
                RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY,
                "0",
            ));
        } else if evidence.revoke_all_prerestore_tokens {
            let floor = rev_state.floor_at.unwrap_or(evidence.reconciled_at);
            statements.push(
                Statement::new(
                    "UPDATE tokens
                        SET revoked_at = COALESCE(revoked_at, ?2)
                      WHERE created_at <= ?1 AND revoked_at IS NULL",
                    vals![floor, evidence.reconciled_at],
                )
                .unchecked(),
            );
            statements.push(
                Statement::new(
                    "UPDATE refresh_token_families
                        SET revoked_at = COALESCE(revoked_at, ?2)
                      WHERE created_at <= ?1 AND revoked_at IS NULL",
                    vals![floor, evidence.reconciled_at],
                )
                .unchecked(),
            );
            statements.push(upsert_instance_config_stmt(
                RESTORE_REVOCATION_SYNC_PENDING_CONFIG_KEY,
                "0",
            ));
        }

        // Reconcile open direct upload sessions against confirmed open guards.
        let confirmed_direct: BTreeSet<&str> = evidence
            .confirmed_open_direct_upload_sessions
            .iter()
            .map(String::as_str)
            .collect();
        let open_direct_rows = self
            .backend
            .query(
                "SELECT session_id FROM direct_upload_sessions
                  WHERE state NOT IN ('committed', 'aborted')",
                &[],
            )
            .await?;
        let mut aborted_orphan_direct_uploads = 0_u64;
        for row in open_direct_rows {
            let session_id: String = row.get(0)?;
            if !confirmed_direct.contains(session_id.as_str()) {
                statements.push(
                    Statement::new(
                        "UPDATE direct_upload_sessions
                            SET state = 'aborted',
                                completed_at = NULL,
                                updated_at = CASE WHEN updated_at < ?2 THEN ?2 ELSE updated_at END,
                                resource_version = resource_version + 1
                          WHERE session_id = ?1
                            AND state NOT IN ('committed', 'aborted')",
                        vals![session_id, evidence.reconciled_at],
                    )
                    .unchecked(),
                );
                aborted_orphan_direct_uploads = aborted_orphan_direct_uploads.saturating_add(1);
            }
        }

        // Reconcile open OCI upload sessions against confirmed open guards.
        let confirmed_oci: BTreeSet<&str> = evidence
            .confirmed_open_oci_upload_sessions
            .iter()
            .map(String::as_str)
            .collect();
        let open_oci_rows = self
            .backend
            .query(
                "SELECT id FROM oci_upload_sessions
                  WHERE state IN ('active', 'completing')",
                &[],
            )
            .await?;
        let mut cancelled_orphan_oci_uploads = 0_u64;
        for row in open_oci_rows {
            let upload_id: String = row.get(0)?;
            if !confirmed_oci.contains(upload_id.as_str()) {
                statements.push(
                    Statement::new(
                        "UPDATE oci_upload_sessions
                            SET state = 'cancelled',
                                finished_at = CASE WHEN created_at > ?2 THEN created_at ELSE ?2 END,
                                resource_version = resource_version + 1
                          WHERE id = ?1 AND state IN ('active', 'completing')",
                        vals![upload_id, evidence.reconciled_at],
                    )
                    .unchecked(),
                );
                cancelled_orphan_oci_uploads = cancelled_orphan_oci_uploads.saturating_add(1);
            }
        }

        // Reconcile publications withdrawn after capture so a restored DB never
        // re-serves a withdrawn publication or leaves a head pointer pointing at it.
        let mut withdrawn_publications_retired = 0_u64;
        let mut unique_withdrawn = BTreeSet::new();
        for pub_id in &evidence.withdrawn_publication_ids {
            validate_key_bytes(pub_id, "withdrawn publication id", 64)?;
            if unique_withdrawn.insert(pub_id.clone()) {
                let exists = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM registry_publications
                          WHERE publication_id = ?1 AND state <> 'retired'",
                        &vals![pub_id.as_str()],
                    )
                    .await?
                    .is_some();
                if exists {
                    withdrawn_publications_retired =
                        withdrawn_publications_retired.saturating_add(1);
                }
                statements.push(
                    Statement::new(
                        "UPDATE registry_publication_state
                            SET current_publication_id = NULL,
                                resource_version = resource_version + 1
                          WHERE current_publication_id = ?1",
                        vals![pub_id.as_str()],
                    )
                    .unchecked(),
                );
                statements.push(
                    Statement::new(
                        "UPDATE registry_publications
                            SET state = 'retired',
                                retired_at = COALESCE(retired_at, ?2),
                                completed_at = COALESCE(completed_at, ?2)
                          WHERE publication_id = ?1 AND state <> 'retired'",
                        vals![pub_id.as_str(), evidence.reconciled_at],
                    )
                    .unchecked(),
                );
            }
        }

        // Reconcile every registry as a whole: fail stranded in-flight
        // publications, drop manifest sessions, clear pending watermarks,
        // verify heads, and apply per-registry external evidence (`PUB-D1`,
        // `PUB-D2`).
        let registry_report = self
            .append_whole_registry_restore_reconciliation_statements(
                &mut statements,
                &evidence.registry_reconciliation,
                &evidence.withdrawn_publication_ids,
                evidence.reconciled_at,
            )
            .await?;

        // Lift post-restore quarantine atomically once all reconciliation writes succeed.
        statements.push(upsert_instance_config_stmt(
            RESTORE_RECONCILIATION_PENDING_CONFIG_KEY,
            "0",
        ));

        self.backend.checked_batch(&statements).await?;
        let after_revoked = self.count_revoked_tokens().await?;

        Ok(PostRestoreReconciliationReport {
            deployment_incarnation: current_incarnation,
            reconciliation_pending: false,
            revocation_sync_pending: false,
            revoked_tokens: after_revoked.saturating_sub(before_revoked),
            aborted_orphan_direct_uploads,
            cancelled_orphan_oci_uploads,
            withdrawn_publications_retired,
            registry_report,
        })
    }

    async fn count_rows(&self, sql: &str) -> Result<u64> {
        let row = self
            .backend
            .query_opt(sql, &[])
            .await?
            .context("count query returned no row")?;
        let count: i64 = row.get(0)?;
        u64::try_from(count).context("count query returned negative value")
    }

    async fn count_revoked_tokens(&self) -> Result<u64> {
        self.count_rows("SELECT COUNT(*) FROM tokens WHERE revoked_at IS NOT NULL")
            .await
    }

    async fn query_max_i64(&self, sql: &str) -> Result<Option<i64>> {
        let row = self
            .backend
            .query_opt(sql, &[])
            .await?
            .context("max query returned no row")?;
        row.get(0)
    }
}

fn upsert_instance_config_stmt(key: &str, value: &str) -> crate::backend::CheckedStatement {
    Statement::new(
        "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
         ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
        vals![key, value],
    )
    .unchecked()
}

fn parse_canonical_u64(raw: &str, label: &str) -> Result<u64> {
    let value = raw
        .parse::<u64>()
        .with_context(|| format!("invalid {label} value '{raw}'"))?;
    ensure!(
        value.to_string() == raw,
        "{label} must be a canonical non-negative integer"
    );
    Ok(value)
}

fn parse_canonical_nonneg_i64(raw: &str, label: &str) -> Result<i64> {
    let value = raw
        .parse::<i64>()
        .with_context(|| format!("invalid {label} value '{raw}'"))?;
    ensure!(
        value >= 0 && value.to_string() == raw,
        "{label} must be a canonical non-negative integer"
    );
    Ok(value)
}

fn parse_bool_flag(raw: &str, label: &str) -> Result<bool> {
    match raw {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => bail!("invalid boolean {label} value '{raw}'"),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::db::{ControllerLeaseFence, WorkerJobClaim};

    #[test]
    fn incarnation_claim_token_roundtrips_and_rejects_malformed() {
        let token = format_incarnation_claim_token(3, "abcdef0123456789").unwrap();
        assert_eq!(token, "inc:3:abcdef0123456789");
        assert_eq!(
            parse_incarnation_claim_token(&token),
            Some((3, "abcdef0123456789"))
        );
        assert_eq!(claim_token_incarnation(&token).unwrap(), 3);
        assert_eq!(claim_token_incarnation("legacytoken123").unwrap(), 0);
        assert!(claim_token_incarnation("inc:01:abc").is_err());
        assert!(claim_token_incarnation("inc::abc").is_err());
        assert!(claim_token_incarnation("inc:1:").is_err());
        assert!(format_incarnation_claim_token(1, "bad:nonce").is_err());
    }

    #[tokio::test]
    async fn post_restore_fencing_bumps_incarnation_quarantines_and_fences_coordination_rows() {
        let db = Database::open_in_memory().await.unwrap();
        let org_id = db.create_org("restore-org", "Restore Org").await.unwrap();
        let user_id = db
            .create_user("user@restore.test", Some("Restore User"))
            .await
            .unwrap();
        let sa_id = db.create_service_account(org_id, "ctrl").await.unwrap();
        let reg_id = db
            .create_managed_registry(org_id, "", "pkgs", "public", &[], false)
            .await
            .unwrap();

        // Seed pre-restore publish lease, controller lease, OCI mutation epoch,
        // worker job execution, browser session, and bearer token.
        assert!(
            db.acquire_publish_lease(reg_id, "pre-restore-holder", 1_000)
                .await
                .unwrap()
                .is_none()
        );
        db.claim_controller_lease(&ControllerLeaseFence {
            target_kind: "registry",
            target_id: "pkgs",
            lease_id: "ctrl-pre",
            generation: 1,
            owner_service_account_id: sa_id,
        })
        .await
        .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_registry_state (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
                 VALUES (?1, 4, 0, 0, 1000)",
                &vals![reg_id],
            )
            .await
            .unwrap();
        let job_op = "a".repeat(32);
        let job_digest = "b".repeat(64);
        db.record_worker_job(&job_op, "reindex", &job_digest, 999)
            .await
            .unwrap();
        let WorkerJobClaim::Acquired {
            claim_token: pre_job_claim,
            ..
        } = db
            .claim_worker_job(&job_op, "reindex", &job_digest, 1_000, 300)
            .await
            .unwrap()
        else {
            panic!("expected worker job claim");
        };
        let session_secret = db.create_session(user_id, 3600, 0).await.unwrap();
        assert!(
            db.validate_session(&session_secret)
                .await
                .unwrap()
                .is_some()
        );

        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        db.grant_membership("user", user_id, &org.stable_id, "owner")
            .await
            .unwrap();
        let (token_id, _secret) = db
            .create_token(
                aos_hub_model::domain::Principal::user(user_id),
                &org.stable_id,
                &[aos_hub_model::domain::Permission::Read],
                Some("pre-restore"),
                None,
            )
            .await
            .unwrap();
        assert!(db.token_provenance(&token_id).await.unwrap().is_some());

        // Floor lower than restored OCI epoch (4) must refuse the restore cleanly.
        let low_epoch_err = db
            .apply_post_restore_fencing(&RestoreFencingOptions {
                external_epoch_floor: Some(3),
                restore_now: 2_000,
                ..Default::default()
            })
            .await;
        assert!(low_epoch_err.is_err());
        assert_eq!(db.deployment_incarnation().await.unwrap(), 0);

        // Apply post-restore fencing with valid floor.
        let report = db
            .apply_post_restore_fencing(&RestoreFencingOptions {
                external_incarnation_floor: Some(5),
                external_epoch_floor: Some(10),
                external_controller_generation_floor: Some(7),
                restore_now: 2_000,
                revocation_log: None,
            })
            .await
            .unwrap();
        assert_eq!(report.previous_incarnation, 0);
        assert_eq!(report.deployment_incarnation, 6);
        assert!(report.reconciliation_pending);
        assert!(report.revocation_sync_pending);
        assert_eq!(report.cleared_publish_leases, 1);
        assert_eq!(report.fenced_controller_leases, 1);
        assert_eq!(report.advanced_oci_mutation_epochs, 1);
        assert_eq!(report.reset_worker_jobs, 1);

        // Quarantine blocks publish leases, controller leases, and worker job claims.
        assert!(db.is_restore_reconciliation_pending().await.unwrap());
        assert!(
            db.acquire_publish_lease(reg_id, "new-holder", 2_001)
                .await
                .is_err()
        );
        assert!(
            db.claim_worker_job(&job_op, "reindex", &job_digest, 2_001, 300)
                .await
                .is_err()
        );
        // Pre-restore job claim can no longer complete.
        assert!(
            db.complete_worker_job(&job_op, &pre_job_claim, 2_001)
                .await
                .is_err()
        );

        // Pre-restore session was wiped AND pre-restore bearer token is refused
        // fail-closed while revocation sync is pending.
        assert!(
            db.validate_session(&session_secret)
                .await
                .unwrap()
                .is_none()
        );
        assert!(db.token_provenance(&token_id).await.unwrap().is_none());

        // OCI mutation epoch advanced strictly past floor (10 -> 11).
        let oci_epoch: i64 = db
            .backend
            .query_opt(
                "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
                &vals![reg_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(oci_epoch, 11);

        // Controller lease expired and generation bumped past floor (7 -> 8).
        let ctrl_row = db
            .backend
            .query_opt(
                "SELECT generation, expires_at FROM controller_leases WHERE target_kind = 'registry' AND target_id = 'pkgs'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ctrl_row.get::<i64>(0).unwrap(), 8);
        assert!(ctrl_row.get::<i64>(1).unwrap() < 2_000);

        // Reconciliation fails closed without revocation sync or wrong incarnation.
        assert!(
            db.reconcile_post_restore(&PostRestoreReconciliationEvidence {
                expected_incarnation: 5,
                reconciled_at: 2_010,
                revocation_log: Some(RestoreRevocationLog::default()),
                ..Default::default()
            })
            .await
            .is_err()
        );
        assert!(
            db.reconcile_post_restore(&PostRestoreReconciliationEvidence {
                expected_incarnation: 6,
                reconciled_at: 2_010,
                ..Default::default()
            })
            .await
            .is_err()
        );

        // Reconcile with an external revocation log that revokes `token_id`.
        let rec = db
            .reconcile_post_restore(&PostRestoreReconciliationEvidence {
                expected_incarnation: 6,
                reconciled_at: 2_010,
                revocation_log: Some(RestoreRevocationLog {
                    revoked_token_ids: vec![token_id.clone()],
                    revocation_horizon_at: Some(1_900),
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!rec.reconciliation_pending);
        assert!(!rec.revocation_sync_pending);
        assert_eq!(rec.revoked_tokens, 1);

        // Revoked token remains dead after reconciliation, pre-restore /
        // unprefixed lease tokens remain rejected (PUB-D1), while incarnation-
        // bound post-restore leases resume cleanly.
        assert!(db.token_provenance(&token_id).await.unwrap().is_none());
        assert!(
            db.acquire_publish_lease(reg_id, "post-reconcile-holder", 2_020)
                .await
                .is_err()
        );
        let post_token = db
            .incarnation_publish_lease_token("post-reconcile-holder")
            .await
            .unwrap();
        assert_eq!(post_token, "inc:6:post-reconcile-holder");
        assert!(
            db.acquire_publish_lease(reg_id, &post_token, 2_020)
                .await
                .unwrap()
                .is_none()
        );
    }
}
