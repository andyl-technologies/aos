//! Bounded-batch retention pruning for expired authentication and terminal
//! operational tables across SQLite, PostgreSQL, MySQL, and Durable Object SQLite.
//!
//! Every delete is capped by [`RetentionPrunePolicy::batch_size`] so a single
//! maintenance pass cannot hold a database write lock or exhaust a Worker's
//! subrequest/row-write budget. Foreign-key invariants are respected by pruning
//! dependent child rows before parent rows and guarding every parent delete
//! against live references.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::Database;
use crate::backend::Statement;
use crate::value::Value;

/// Default bounded batch size per table per pruning pass.
pub const DEFAULT_PRUNE_BATCH_SIZE: i64 = 500;

/// Maximum permitted batch size per table per pruning pass.
pub const MAX_PRUNE_BATCH_SIZE: i64 = 10_000;

/// Default retention window for expired operational records (14 days).
pub const DEFAULT_OPERATIONAL_RETENTION_SECS: i64 = 14 * 86_400;

/// Maximum permitted queue message retention window for Worker jobs (7 days).
///
/// Must remain strictly smaller than [`DEFAULT_OPERATIONAL_RETENTION_SECS`]
/// (14 days) so `worker_job_executions` deduplication rows are never pruned
/// while a duplicate or retried queue message for the same `operation_id` can
/// still be delivered.
pub const MAX_WORKER_QUEUE_RETENTION_SECS: i64 = 7 * 86_400;

/// Explicit queue message retention period configured in `wrangler.toml`
/// (4 days = 345,600 seconds), strictly bounded below
/// [`MAX_WORKER_QUEUE_RETENTION_SECS`] and [`DEFAULT_OPERATIONAL_RETENTION_SECS`].
pub const WORKER_QUEUE_MESSAGE_RETENTION_SECS: i64 = 4 * 86_400;

/// Default retention window for terminal GC evidence and plans (30 days).
pub const DEFAULT_GC_RETENTION_SECS: i64 = 30 * 86_400;

/// Default grace window before pruning abandoned `draft` staged releases
/// (7 days).
pub const DEFAULT_ABANDONED_STAGED_RELEASE_TTL_SECS: i64 = 7 * 86_400;

/// Clock-skew grace margin subtracted from `now` when pruning expired
/// authentication artifacts (`sessions`, `device_codes`, `magic_links`,
/// `webauthn_challenges`) so a fast-clock replica cannot prune rows that a
/// slightly slower replica still treats as valid.
pub const RETENTION_CLOCK_SKEW_GRACE_SECS: i64 = 300;

/// Retention horizons and per-table batch cap for one bounded pruning pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPrunePolicy {
    /// Maximum rows deleted from each table in a single pass (`1..=10_000`).
    pub batch_size: i64,
    /// Minimum age in seconds after expiry/completion before pruning terminal
    /// operational records (`topology_plans`, `topology_operations`,
    /// `webhook_deliveries`, `topology_event_outbox`, `worker_job_executions`,
    /// superseded OCI inventory, `cache_write_tickets`, `object_deletion_jobs`,
    /// `oci_upload_sessions`).
    pub operational_retention_secs: i64,
    /// Minimum age in seconds after completion before pruning terminal GC runs,
    /// superseded `cache_gc_marks`, and old `cache_gc_plans`.
    pub gc_retention_secs: i64,
    /// Minimum inactivity age in seconds (`updated_at`) before pruning
    /// abandoned `staged_releases` stuck in `draft`.
    pub abandoned_staged_release_ttl_secs: i64,
}

impl Default for RetentionPrunePolicy {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_PRUNE_BATCH_SIZE,
            operational_retention_secs: DEFAULT_OPERATIONAL_RETENTION_SECS,
            gc_retention_secs: DEFAULT_GC_RETENTION_SECS,
            abandoned_staged_release_ttl_secs: DEFAULT_ABANDONED_STAGED_RELEASE_TTL_SECS,
        }
    }
}

impl RetentionPrunePolicy {
    /// Validates batch bounds and non-negative retention horizons.
    ///
    /// # Errors
    ///
    /// Returns an error if `batch_size` is outside `1..=MAX_PRUNE_BATCH_SIZE`
    /// or any retention duration is negative.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_PRUNE_BATCH_SIZE).contains(&self.batch_size),
            "retention prune batch_size must be between 1 and {MAX_PRUNE_BATCH_SIZE}"
        );
        ensure!(
            self.operational_retention_secs >= 0,
            "operational_retention_secs must be non-negative"
        );
        ensure!(
            self.gc_retention_secs >= 0,
            "gc_retention_secs must be non-negative"
        );
        ensure!(
            self.abandoned_staged_release_ttl_secs >= 0,
            "abandoned_staged_release_ttl_secs must be non-negative"
        );
        Ok(())
    }
}

/// Counts of rows deleted across each pruned table during one sweep pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPruneReport {
    /// Expired `sessions` rows deleted.
    pub sessions: u64,
    /// Expired `device_codes` rows deleted.
    pub device_codes: u64,
    /// Expired `magic_links` rows deleted.
    pub magic_links: u64,
    /// Expired `webauthn_challenges` rows deleted.
    pub webauthn_challenges: u64,
    /// Revoked or expired `refresh_token_families` rows deleted.
    #[serde(default)]
    pub refresh_token_families: u64,
    /// Revoked or expired `tokens` rows deleted.
    #[serde(default)]
    pub tokens: u64,
    /// Expired unapplied `topology_plans` rows deleted.
    pub topology_plans: u64,
    /// Terminal `topology_operations` rows deleted.
    pub topology_operations: u64,
    /// Terminal `webhook_deliveries` rows deleted.
    pub webhook_deliveries: u64,
    /// Materialized `topology_event_outbox` rows deleted.
    pub topology_event_outbox: u64,
    /// Completed `worker_job_executions` rows deleted.
    pub worker_job_executions: u64,
    /// Superseded `oci_provider_inventory_entries` rows deleted.
    pub oci_provider_inventory_entries: u64,
    /// Superseded `oci_provider_inventory_generations` rows deleted.
    pub oci_provider_inventory_generations: u64,
    /// Terminal `cache_write_ticket_parts` rows deleted.
    pub cache_write_ticket_parts: u64,
    /// Terminal `cache_write_tickets` rows deleted.
    pub cache_write_tickets: u64,
    /// Finalized `object_deletion_attempt_receipts` rows deleted.
    pub object_deletion_attempt_receipts: u64,
    /// Terminal `object_deletion_jobs` rows deleted.
    pub object_deletion_jobs: u64,
    /// Terminal `oci_upload_sessions` rows deleted.
    pub oci_upload_sessions: u64,
    /// Terminal `oci_gc_runs` rows deleted.
    pub oci_gc_runs: u64,
    /// Superseded `cache_gc_marks` rows deleted.
    pub cache_gc_marks: u64,
    /// Old terminal/expired `cache_gc_plans` rows deleted.
    pub cache_gc_plans: u64,
    /// Abandoned `staged_releases` rows deleted.
    pub staged_releases: u64,
}

impl RetentionPruneReport {
    /// Returns the sum of rows deleted across every pruned table.
    #[must_use]
    pub fn total_deleted(&self) -> u64 {
        self.sessions
            .saturating_add(self.device_codes)
            .saturating_add(self.magic_links)
            .saturating_add(self.webauthn_challenges)
            .saturating_add(self.refresh_token_families)
            .saturating_add(self.tokens)
            .saturating_add(self.topology_plans)
            .saturating_add(self.topology_operations)
            .saturating_add(self.webhook_deliveries)
            .saturating_add(self.topology_event_outbox)
            .saturating_add(self.worker_job_executions)
            .saturating_add(self.oci_provider_inventory_entries)
            .saturating_add(self.oci_provider_inventory_generations)
            .saturating_add(self.cache_write_ticket_parts)
            .saturating_add(self.cache_write_tickets)
            .saturating_add(self.object_deletion_attempt_receipts)
            .saturating_add(self.object_deletion_jobs)
            .saturating_add(self.oci_upload_sessions)
            .saturating_add(self.oci_gc_runs)
            .saturating_add(self.cache_gc_marks)
            .saturating_add(self.cache_gc_plans)
            .saturating_add(self.staged_releases)
    }

    /// Returns whether any table reached `batch_size`, indicating more rows may
    /// remain for a follow-up pass.
    #[must_use]
    pub fn has_more_work(&self, batch_size: u64) -> bool {
        if batch_size == 0 {
            return false;
        }
        [
            self.sessions,
            self.device_codes,
            self.magic_links,
            self.webauthn_challenges,
            self.refresh_token_families,
            self.tokens,
            self.topology_plans,
            self.topology_operations,
            self.webhook_deliveries,
            self.topology_event_outbox,
            self.worker_job_executions,
            self.oci_provider_inventory_entries,
            self.oci_provider_inventory_generations,
            self.cache_write_ticket_parts,
            self.cache_write_tickets,
            self.object_deletion_attempt_receipts,
            self.object_deletion_jobs,
            self.oci_upload_sessions,
            self.oci_gc_runs,
            self.cache_gc_marks,
            self.cache_gc_plans,
            self.staged_releases,
        ]
        .into_iter()
        .any(|count| count >= batch_size)
    }

    /// Accumulates another pass's counts into `self`.
    pub fn add_assign(&mut self, other: &Self) {
        self.sessions = self.sessions.saturating_add(other.sessions);
        self.device_codes = self.device_codes.saturating_add(other.device_codes);
        self.magic_links = self.magic_links.saturating_add(other.magic_links);
        self.webauthn_challenges = self
            .webauthn_challenges
            .saturating_add(other.webauthn_challenges);
        self.refresh_token_families = self
            .refresh_token_families
            .saturating_add(other.refresh_token_families);
        self.tokens = self.tokens.saturating_add(other.tokens);
        self.topology_plans = self.topology_plans.saturating_add(other.topology_plans);
        self.topology_operations = self
            .topology_operations
            .saturating_add(other.topology_operations);
        self.webhook_deliveries = self
            .webhook_deliveries
            .saturating_add(other.webhook_deliveries);
        self.topology_event_outbox = self
            .topology_event_outbox
            .saturating_add(other.topology_event_outbox);
        self.worker_job_executions = self
            .worker_job_executions
            .saturating_add(other.worker_job_executions);
        self.oci_provider_inventory_entries = self
            .oci_provider_inventory_entries
            .saturating_add(other.oci_provider_inventory_entries);
        self.oci_provider_inventory_generations = self
            .oci_provider_inventory_generations
            .saturating_add(other.oci_provider_inventory_generations);
        self.cache_write_ticket_parts = self
            .cache_write_ticket_parts
            .saturating_add(other.cache_write_ticket_parts);
        self.cache_write_tickets = self
            .cache_write_tickets
            .saturating_add(other.cache_write_tickets);
        self.object_deletion_attempt_receipts = self
            .object_deletion_attempt_receipts
            .saturating_add(other.object_deletion_attempt_receipts);
        self.object_deletion_jobs = self
            .object_deletion_jobs
            .saturating_add(other.object_deletion_jobs);
        self.oci_upload_sessions = self
            .oci_upload_sessions
            .saturating_add(other.oci_upload_sessions);
        self.oci_gc_runs = self.oci_gc_runs.saturating_add(other.oci_gc_runs);
        self.cache_gc_marks = self.cache_gc_marks.saturating_add(other.cache_gc_marks);
        self.cache_gc_plans = self.cache_gc_plans.saturating_add(other.cache_gc_plans);
        self.staged_releases = self.staged_releases.saturating_add(other.staged_releases);
    }
}

impl Database {
    /// Runs one bounded-batch retention pruning pass across all expired
    /// authentication and terminal operational tables.
    ///
    /// Dependent child rows are pruned before their parents (for example,
    /// `object_deletion_attempt_receipts` before `object_deletion_jobs`, and
    /// both before `topology_operations`) so foreign-key checks always succeed.
    ///
    /// # Errors
    ///
    /// Returns an error if `policy` fails validation or any database statement
    /// fails.
    pub async fn prune_retention_batch(
        &self,
        now: i64,
        policy: &RetentionPrunePolicy,
    ) -> Result<RetentionPruneReport> {
        policy.validate()?;

        let limit = policy.batch_size;
        let op_cutoff = now.saturating_sub(policy.operational_retention_secs);
        let gc_cutoff = now.saturating_sub(policy.gc_retention_secs);
        let abandoned_staged_cutoff = now.saturating_sub(policy.abandoned_staged_release_ttl_secs);

        // 1. Expired authentication artifacts (pruned once strictly past skew grace).
        let sessions = self.prune_expired_sessions(now, limit).await?;
        let device_codes = self.prune_expired_device_codes(now, limit).await?;
        let magic_links = self.prune_expired_magic_links(now, limit).await?;
        let webauthn_challenges = self.prune_expired_webauthn_challenges(now, limit).await?;
        let (refresh_token_families, tokens) = self
            .prune_expired_tokens_and_refresh_families(now, limit)
            .await?;

        // 2. Operational logs, plans, outbox, and completed job executions.
        let _reaped_plans = self.reap_expired_topology_plans(now, limit).await?;
        let topology_plans = self.prune_expired_topology_plans(op_cutoff, limit).await?;
        let (paired_webhook_deliveries, topology_event_outbox) = self
            .prune_materialized_topology_outbox_with_deliveries(op_cutoff, limit)
            .await?;
        let standalone_webhook_deliveries = self
            .prune_terminal_webhook_deliveries(op_cutoff, limit)
            .await?;
        let webhook_deliveries =
            paired_webhook_deliveries.saturating_add(standalone_webhook_deliveries);
        let worker_job_executions = self.prune_completed_worker_jobs(op_cutoff, limit).await?;

        // 3. Superseded OCI provider inventory (entries first, then empty generations).
        let oci_provider_inventory_entries = self
            .prune_superseded_oci_inventory_entries(op_cutoff, limit)
            .await?;
        let oci_provider_inventory_generations = self
            .prune_superseded_oci_inventory_generations(op_cutoff, limit)
            .await?;

        // 4. Terminal cache write tickets (parts first, then empty tickets).
        let cache_write_ticket_parts = self
            .prune_terminal_cache_write_ticket_parts(op_cutoff, limit)
            .await?;
        let cache_write_tickets = self
            .prune_terminal_cache_write_tickets(op_cutoff, limit)
            .await?;

        // 5. Terminal object deletion receipts, jobs, and upload sessions.
        let object_deletion_attempt_receipts = self
            .prune_terminal_object_deletion_receipts(op_cutoff, limit)
            .await?;
        let object_deletion_jobs = self
            .prune_terminal_object_deletion_jobs(op_cutoff, limit)
            .await?;
        let oci_upload_sessions = self
            .prune_terminal_oci_upload_sessions(op_cutoff, limit)
            .await?;

        // 6. Terminal GC runs, old cache GC plans, and superseded cache GC marks
        // (plans before marks so newly unreferenced generations drain in one pass).
        let oci_gc_runs = self.prune_terminal_oci_gc_runs(gc_cutoff, limit).await?;
        let cache_gc_plans = self.prune_old_cache_gc_plans(gc_cutoff, limit).await?;
        let cache_gc_marks = self
            .prune_superseded_cache_gc_marks(gc_cutoff, limit)
            .await?;

        // 7. Terminal topology operations (after plans and deletion jobs that reference them).
        let topology_operations = self
            .prune_terminal_topology_operations(op_cutoff, limit)
            .await?;

        // 8. Abandoned staged releases stuck in draft past grace TTL.
        let staged_releases = self
            .prune_abandoned_staged_releases(abandoned_staged_cutoff, limit)
            .await?;

        Ok(RetentionPruneReport {
            sessions,
            device_codes,
            magic_links,
            webauthn_challenges,
            refresh_token_families,
            tokens,
            topology_plans,
            topology_operations,
            webhook_deliveries,
            topology_event_outbox,
            worker_job_executions,
            oci_provider_inventory_entries,
            oci_provider_inventory_generations,
            cache_write_ticket_parts,
            cache_write_tickets,
            object_deletion_attempt_receipts,
            object_deletion_jobs,
            oci_upload_sessions,
            oci_gc_runs,
            cache_gc_marks,
            cache_gc_plans,
            staged_releases,
        })
    }

    /// Prunes up to `limit` expired, idle-dead, or absolute-lifetime-dead rows
    /// from `sessions`, leaving a clock-skew grace margin of
    /// [`RETENTION_CLOCK_SKEW_GRACE_SECS`] before `now` per
    /// `Hub.Iam.Session.prunable_dead`, and atomically removes any WebAuthn
    /// challenges bound to those pruned sessions (`IAM-33`).
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_expired_sessions(&self, now: i64, limit: i64) -> Result<u64> {
        use aos_hub_model::auth::session::{ABSOLUTE_LIFETIME_SECS, IDLE_TIMEOUT_SECS};

        ensure_batch_limit(limit)?;
        let cutoff = now.saturating_sub(RETENTION_CLOCK_SKEW_GRACE_SECS);
        let idle_cutoff = cutoff.saturating_sub(IDLE_TIMEOUT_SECS);
        let absolute_cutoff = cutoff.saturating_sub(ABSOLUTE_LIFETIME_SECS);
        let rows = self
            .backend
            .query(
                "SELECT id_hash FROM sessions
                  WHERE expires_at < ?1
                     OR last_seen_at < ?2
                     OR created_at < ?3
                  ORDER BY expires_at, id_hash
                  LIMIT ?4",
                &vals![cutoff, idle_cutoff, absolute_cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut statements = Vec::with_capacity(rows.len() * 2);
        let mut pruned = 0_u64;
        for row in rows {
            let id_hash: String = row.get(0)?;
            statements.push(
                Statement::new(
                    "DELETE FROM webauthn_challenges WHERE session_id_hash = ?1",
                    vals![id_hash],
                )
                .unchecked(),
            );
            statements.push(
                Statement::new(
                    "DELETE FROM sessions
                      WHERE id_hash = ?1
                        AND (expires_at < ?2 OR last_seen_at < ?3 OR created_at < ?4)",
                    vals![id_hash, cutoff, idle_cutoff, absolute_cutoff],
                )
                .unchecked(),
            );
            pruned += 1;
        }
        self.backend.checked_batch(&statements).await?;
        Ok(pruned)
    }

    /// Prunes up to `limit` expired rows from `device_codes`, leaving a
    /// clock-skew grace margin of [`RETENTION_CLOCK_SKEW_GRACE_SECS`] before
    /// `now`, and atomically revokes any uncollected backing `tokens` (and
    /// their `refresh_token_families`) belonging to expired uncollected grants
    /// (`IAM-33`).
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_expired_device_codes(&self, now: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let cutoff = now.saturating_sub(RETENTION_CLOCK_SKEW_GRACE_SECS);
        let rows = self
            .backend
            .query(
                "SELECT device_code_hash, delivered_at, issued_token_id
                   FROM device_codes
                  WHERE expires_at <= ?1
                  ORDER BY expires_at, device_code_hash
                  LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut statements = Vec::with_capacity(rows.len() * 3);
        let mut pruned = 0_u64;
        for row in rows {
            let code_hash: String = row.get(0)?;
            let delivered_at: Option<i64> = row.get(1)?;
            let issued_token_id: Option<String> = row.get(2)?;
            if delivered_at.is_none()
                && let Some(token_id) = issued_token_id
            {
                statements.push(
                    Statement::new(
                        "UPDATE refresh_token_families SET revoked_at = ?2
                          WHERE token_id = ?1 AND revoked_at IS NULL
                            AND EXISTS (
                              SELECT 1 FROM device_codes dc
                               WHERE dc.device_code_hash = ?3
                                 AND dc.delivered_at IS NULL
                                 AND dc.expires_at <= ?4
                            )",
                        vals![token_id, now, code_hash, cutoff],
                    )
                    .unchecked(),
                );
                statements.push(
                    Statement::new(
                        "UPDATE tokens SET revoked_at = ?2
                          WHERE id = ?1 AND revoked_at IS NULL
                            AND EXISTS (
                              SELECT 1 FROM device_codes dc
                               WHERE dc.device_code_hash = ?3
                                 AND dc.delivered_at IS NULL
                                 AND dc.expires_at <= ?4
                            )",
                        vals![token_id, now, code_hash, cutoff],
                    )
                    .unchecked(),
                );
            }
            statements.push(
                Statement::new(
                    "DELETE FROM device_codes
                      WHERE device_code_hash = ?1 AND expires_at <= ?2",
                    vals![code_hash, cutoff],
                )
                .unchecked(),
            );
            pruned += 1;
        }
        self.backend.checked_batch(&statements).await?;
        Ok(pruned)
    }

    /// Prunes up to `limit` expired rows from `magic_links`, leaving a
    /// clock-skew grace margin of [`RETENTION_CLOCK_SKEW_GRACE_SECS`] before
    /// `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_expired_magic_links(&self, now: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let cutoff = now.saturating_sub(RETENTION_CLOCK_SKEW_GRACE_SECS);
        self.backend
            .execute(
                "DELETE FROM magic_links
                 WHERE token_hash IN (
                   SELECT token_hash FROM (
                     SELECT token_hash FROM magic_links
                     WHERE expires_at <= ?1
                     ORDER BY expires_at, token_hash
                     LIMIT ?2
                   ) AS expired_magic_links
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` expired rows from `webauthn_challenges`, leaving a
    /// clock-skew grace margin of [`RETENTION_CLOCK_SKEW_GRACE_SECS`] before
    /// `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_expired_webauthn_challenges(&self, now: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let cutoff = now.saturating_sub(RETENTION_CLOCK_SKEW_GRACE_SECS);
        self.backend
            .execute(
                "DELETE FROM webauthn_challenges
                 WHERE challenge IN (
                   SELECT challenge FROM (
                     SELECT challenge FROM webauthn_challenges
                     WHERE expires_at <= ?1
                     ORDER BY expires_at, challenge
                     LIMIT ?2
                   ) AS expired_webauthn_challenges
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` dead `refresh_token_families` rows and up to `limit`
    /// dead `tokens` rows strictly past the clock-skew grace boundary (`IAM-17`).
    ///
    /// Deletes dead child `refresh_token_families` (cascading to their
    /// `refresh_tokens`) *before* parent `tokens`, and never deletes a consumed
    /// refresh token of a live family or a token still referenced by any
    /// surviving refresh family or live uncollected device code.
    ///
    /// Returns `(pruned_refresh_token_families, pruned_tokens)`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database statement
    /// fails.
    pub async fn prune_expired_tokens_and_refresh_families(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<(u64, u64)> {
        use aos_hub_model::auth::token::REFRESH_TOKEN_IDLE_TTL_SECS;

        ensure_batch_limit(limit)?;
        let cutoff = now.saturating_sub(RETENTION_CLOCK_SKEW_GRACE_SECS);
        let idle_cutoff = cutoff.saturating_sub(REFRESH_TOKEN_IDLE_TTL_SECS);
        let rotation_cutoff = cutoff.saturating_sub(super::ROTATION_GRACE_SECS);

        // Delete dead refresh families first (child `refresh_tokens` cascade on
        // delete) and atomically revoke their backing `tokens` row when no
        // surviving refresh family still uses that token (`IAM-33`). A family
        // is prunable only when it cannot authorize on any replica within the
        // skew bound: revoked past skew, absolute-expired past skew, or
        // idle-expired with no live unconsumed refresh token.
        let dead_family_rows = self
            .backend
            .query(
                "SELECT f.id, f.token_id FROM refresh_token_families f
                  WHERE (f.revoked_at IS NOT NULL AND f.revoked_at < ?1)
                     OR f.absolute_expires_at < ?1
                     OR (f.last_used_at < ?2
                         AND NOT EXISTS (
                           SELECT 1 FROM refresh_tokens rt
                            WHERE rt.family_id = f.id
                              AND rt.consumed_at IS NULL
                              AND rt.expires_at >= ?1
                         ))
                  ORDER BY COALESCE(f.revoked_at, f.absolute_expires_at), f.id
                  LIMIT ?3",
                &vals![cutoff, idle_cutoff, limit],
            )
            .await?;
        let families = if dead_family_rows.is_empty() {
            0
        } else {
            let mut statements = Vec::with_capacity(dead_family_rows.len() * 2);
            let mut count = 0_u64;
            for row in dead_family_rows {
                let family_id: String = row.get(0)?;
                let token_id: String = row.get(1)?;
                statements.push(
                    Statement::new(
                        "DELETE FROM refresh_token_families
                          WHERE id = ?1
                            AND ((revoked_at IS NOT NULL AND revoked_at < ?2)
                              OR absolute_expires_at < ?2
                              OR (last_used_at < ?3
                                  AND NOT EXISTS (
                                    SELECT 1 FROM refresh_tokens rt
                                     WHERE rt.family_id = refresh_token_families.id
                                       AND rt.consumed_at IS NULL
                                       AND rt.expires_at >= ?2
                                  )))",
                        vals![family_id, cutoff, idle_cutoff],
                    )
                    .unchecked(),
                );
                statements.push(
                    Statement::new(
                        "UPDATE tokens SET revoked_at = ?2
                          WHERE id = ?1 AND revoked_at IS NULL
                            AND NOT EXISTS (
                              SELECT 1 FROM refresh_token_families f
                               WHERE f.token_id = ?1
                            )",
                        vals![token_id, now],
                    )
                    .unchecked(),
                );
                count += 1;
            }
            self.backend.checked_batch(&statements).await?;
            count
        };

        // Delete dead parent tokens only after child refresh families are gone
        // and no live uncollected device code still points at the token.
        let tokens = self
            .backend
            .execute(
                "DELETE FROM tokens
                 WHERE id IN (
                   SELECT id FROM (
                     SELECT t.id FROM tokens t
                     WHERE ((t.revoked_at IS NOT NULL AND t.revoked_at < ?1)
                         OR (t.expires_at IS NOT NULL AND t.expires_at < ?1)
                         OR (t.rotated_at IS NOT NULL AND t.rotated_at < ?2))
                       AND NOT EXISTS (
                         SELECT 1 FROM refresh_token_families f
                         WHERE f.token_id = t.id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM device_codes dc
                         WHERE dc.issued_token_id = t.id
                           AND dc.delivered_at IS NULL
                           AND dc.denied = 0
                           AND dc.expires_at >= ?1
                       )
                     ORDER BY COALESCE(t.revoked_at, t.expires_at, t.rotated_at), t.id
                     LIMIT ?3
                   ) AS expired_tokens
                 )",
                &vals![cutoff, rotation_cutoff, limit],
            )
            .await?;

        Ok((families, tokens))
    }

    /// Transitions up to `limit` expired unapplied `topology_plans` rows to
    /// their explicit terminal expired state by stamping `expired_at = now`
    /// (`CTL-4`).
    ///
    /// Both unreserved expired plans and reserved-then-abandoned expired plans
    /// are transitioned to terminal expired so neither can ever be reserved or
    /// committed later. Retention deletion in
    /// [`Self::prune_expired_topology_plans`] remains separate and continues to
    /// preserve reserved rows for split-apply forensics.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn reap_expired_topology_plans(&self, now: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "UPDATE topology_plans
                    SET expired_at = ?1
                  WHERE plan_id IN (
                    SELECT plan_id FROM (
                      SELECT p.plan_id FROM topology_plans p
                       WHERE p.applied_at IS NULL
                         AND p.expired_at IS NULL
                         AND p.expires_at <= ?1
                       ORDER BY p.expires_at, p.plan_id
                       LIMIT ?2
                    ) AS reapable_topology_plans
                  )",
                &vals![now, limit],
            )
            .await
    }

    /// Prunes up to `limit` terminal expired unapplied, unreserved rows from
    /// `topology_plans` that are not referenced by any storage-authority
    /// revision or attestation.
    ///
    /// First transitions any unreserved expired rows past `cutoff` to their
    /// terminal `expired_at` state if not already reaped, then deletes only
    /// terminal expired unreserved rows (`expired_at IS NOT NULL`). Reserved
    /// plans (`apply_idempotency_key IS NOT NULL`) are preserved so split apply
    /// recovery never loses the record of a committed mutation.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_expired_topology_plans(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "UPDATE topology_plans
                    SET expired_at = expires_at
                  WHERE plan_id IN (
                    SELECT plan_id FROM (
                      SELECT p.plan_id FROM topology_plans p
                       WHERE p.applied_at IS NULL
                         AND p.expired_at IS NULL
                         AND p.apply_idempotency_key IS NULL
                         AND p.expires_at <= ?1
                       ORDER BY p.expires_at, p.plan_id
                       LIMIT ?2
                    ) AS unreeaped_expired_topology_plans
                  )",
                &vals![cutoff, limit],
            )
            .await?;
        self.backend
            .execute(
                "DELETE FROM topology_plans
                 WHERE plan_id IN (
                   SELECT plan_id FROM (
                     SELECT p.plan_id FROM topology_plans p
                     WHERE p.applied_at IS NULL
                       AND p.expired_at IS NOT NULL
                       AND p.apply_idempotency_key IS NULL
                       AND p.expires_at <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM physical_storage_authorities a
                         WHERE a.creation_plan_id = p.plan_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM physical_storage_aliases a
                         WHERE a.approval_plan_id = p.plan_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM binding_storage_authority_revisions r
                         WHERE r.approval_plan_id = p.plan_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM storage_authority_attestations t
                         WHERE t.approval_plan_id = p.plan_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM storage_authority_admission_revisions r
                         WHERE r.approval_plan_id = p.plan_id
                       )
                     ORDER BY p.expires_at, p.plan_id
                     LIMIT ?2
                   ) AS expired_topology_plans
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` standalone terminal `webhook_deliveries`
    /// (`delivered` or `failed`) older than `cutoff` that are not still bound
    /// to a surviving `topology_event_outbox` row.
    ///
    /// Deliveries linked to an existing outbox event are pruned atomically with
    /// their event in [`Self::prune_materialized_topology_outbox_with_deliveries`]
    /// so terminal delivery rows never outlive or detach from their outbox row
    /// (`CTL-22`).
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_webhook_deliveries(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM webhook_deliveries
                 WHERE id IN (
                   SELECT id FROM (
                     SELECT d.id FROM webhook_deliveries d
                     WHERE d.status IN ('delivered', 'failed')
                       AND COALESCE(d.delivered_at, d.created_at) <= ?1
                       AND (d.outbox_event_id IS NULL
                         OR NOT EXISTS (
                           SELECT 1 FROM topology_event_outbox o
                           WHERE o.event_id = d.outbox_event_id
                         ))
                     ORDER BY COALESCE(d.delivered_at, d.created_at), d.id
                     LIMIT ?2
                   ) AS terminal_webhook_deliveries
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Atomically prunes up to `limit` normally materialized
    /// `topology_event_outbox` rows older than `cutoff` together with their
    /// linked terminal `webhook_deliveries` in one checked batch per event
    /// (`CTL-22`).
    ///
    /// Dead-lettered rows (marked with negative `materialized_at` or a
    /// `topology.outbox.dead_lettered` audit record) and events with any open
    /// (non-terminal) delivery are preserved. Returns
    /// `(pruned_deliveries, pruned_outbox_events)`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database statement
    /// fails.
    pub async fn prune_materialized_topology_outbox_with_deliveries(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<(u64, u64)> {
        ensure_batch_limit(limit)?;
        let rows = self
            .backend
            .query(
                "SELECT o.event_id,
                        (SELECT COUNT(*) FROM webhook_deliveries d
                         WHERE d.outbox_event_id = o.event_id
                           AND d.status IN ('delivered', 'failed'))
                   FROM topology_event_outbox o
                  WHERE o.materialized_at IS NOT NULL
                    AND o.materialized_at > 0
                    AND o.materialized_at <= ?1
                    AND NOT EXISTS (
                      SELECT 1 FROM audit_log a
                      WHERE a.outbox_event_id = o.event_id
                        AND a.action = 'topology.outbox.dead_lettered'
                    )
                    AND NOT EXISTS (
                      SELECT 1 FROM webhook_deliveries d
                      WHERE d.outbox_event_id = o.event_id
                        AND d.status NOT IN ('delivered', 'failed')
                    )
                  ORDER BY o.materialized_at, o.event_id
                  LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;

        let mut pruned_deliveries = 0_u64;
        let mut pruned_outbox = 0_u64;
        for row in rows {
            let event_id: String = row.get(0)?;
            let expected_deliveries: i64 = row.get(1)?;
            let batch_result = self
                .backend
                .checked_batch(&[
                    Statement::new(
                        "DELETE FROM webhook_deliveries
                          WHERE outbox_event_id = ?1
                            AND status IN ('delivered', 'failed')
                            AND EXISTS (
                              SELECT 1 FROM topology_event_outbox o
                              WHERE o.event_id = ?1
                                AND o.materialized_at IS NOT NULL
                                AND o.materialized_at > 0
                                AND o.materialized_at <= ?2
                                AND NOT EXISTS (
                                  SELECT 1 FROM audit_log a
                                  WHERE a.outbox_event_id = o.event_id
                                    AND a.action = 'topology.outbox.dead_lettered'
                                )
                            )",
                        vals![event_id, cutoff],
                    )
                    .unchecked(),
                    Statement::new(
                        "DELETE FROM topology_event_outbox
                          WHERE event_id = ?1
                            AND materialized_at IS NOT NULL
                            AND materialized_at > 0
                            AND materialized_at <= ?2
                            AND NOT EXISTS (
                              SELECT 1 FROM audit_log a
                              WHERE a.outbox_event_id = topology_event_outbox.event_id
                                AND a.action = 'topology.outbox.dead_lettered'
                            )
                            AND NOT EXISTS (
                              SELECT 1 FROM webhook_deliveries d
                              WHERE d.outbox_event_id = topology_event_outbox.event_id
                            )",
                        vals![event_id, cutoff],
                    )
                    .expecting(1),
                ])
                .await;
            match batch_result {
                Ok(()) => {
                    pruned_outbox = pruned_outbox.saturating_add(1);
                    pruned_deliveries = pruned_deliveries
                        .saturating_add(u64::try_from(expected_deliveries.max(0))?);
                }
                Err(error) => {
                    let still_eligible = self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM topology_event_outbox o
                              WHERE o.event_id = ?1
                                AND o.materialized_at IS NOT NULL
                                AND o.materialized_at > 0
                                AND o.materialized_at <= ?2
                                AND NOT EXISTS (
                                  SELECT 1 FROM audit_log a
                                  WHERE a.outbox_event_id = o.event_id
                                    AND a.action = 'topology.outbox.dead_lettered'
                                )
                                AND NOT EXISTS (
                                  SELECT 1 FROM webhook_deliveries d
                                  WHERE d.outbox_event_id = o.event_id
                                    AND d.status NOT IN ('delivered', 'failed')
                                )",
                            &vals![event_id, cutoff],
                        )
                        .await?
                        .is_some();
                    if still_eligible {
                        return Err(error);
                    }
                }
            }
        }
        Ok((pruned_deliveries, pruned_outbox))
    }

    /// Prunes up to `limit` normally materialized rows from
    /// `topology_event_outbox` older than `cutoff` together with their terminal
    /// `webhook_deliveries` rows in one checked batch per event (`CTL-22`).
    ///
    /// Dead-lettered rows (marked with negative `materialized_at` or a
    /// `topology.outbox.dead_lettered` audit record) are never pruned
    /// automatically by age so operators can inspect and replay them.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_materialized_topology_outbox(&self, cutoff: i64, limit: i64) -> Result<u64> {
        let (_deliveries, outbox) = self
            .prune_materialized_topology_outbox_with_deliveries(cutoff, limit)
            .await?;
        Ok(outbox)
    }

    /// Prunes up to `limit` completed rows from `worker_job_executions` older
    /// than `cutoff`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_completed_worker_jobs(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM worker_job_executions
                 WHERE operation_id IN (
                   SELECT operation_id FROM (
                     SELECT operation_id FROM worker_job_executions
                     WHERE state = 'completed'
                       AND completed_at IS NOT NULL
                       AND completed_at <= ?1
                     ORDER BY completed_at, operation_id
                     LIMIT ?2
                   ) AS completed_worker_jobs
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` `oci_provider_inventory_entries` belonging to
    /// superseded, unreferenced, terminal inventory generations older than
    /// `cutoff`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database operation
    /// fails.
    pub async fn prune_superseded_oci_inventory_entries(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let rows = self
            .backend
            .query(
                "SELECT e.generation_id, e.object_key
                 FROM oci_provider_inventory_entries e
                 JOIN oci_provider_inventory_generations g ON g.id = e.generation_id
                 WHERE g.state IN ('complete', 'failed')
                   AND g.completed_at IS NOT NULL
                   AND g.completed_at <= ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM oci_provider_inventory_heads h
                     WHERE h.generation_id = g.id
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM oci_untracked_repair_plans r
                     WHERE r.inventory_generation_id = g.id
                   )
                 ORDER BY g.completed_at, e.generation_id, e.object_key
                 LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut statements = Vec::with_capacity(rows.len());
        for row in &rows {
            let generation_id: String = row.get(0)?;
            let object_key: String = row.get(1)?;
            statements.push(Statement::new(
                "DELETE FROM oci_provider_inventory_entries
                 WHERE generation_id = ?1 AND object_key = ?2",
                vals![generation_id, object_key],
            ));
        }
        self.backend.batch(&statements).await?;
        Ok(u64::try_from(rows.len())?)
    }

    /// Prunes up to `limit` superseded, empty, terminal
    /// `oci_provider_inventory_generations` older than `cutoff`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_superseded_oci_inventory_generations(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM oci_provider_inventory_generations
                 WHERE id IN (
                   SELECT id FROM (
                     SELECT g.id FROM oci_provider_inventory_generations g
                     WHERE g.state IN ('complete', 'failed')
                       AND g.completed_at IS NOT NULL
                       AND g.completed_at <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM oci_provider_inventory_heads h
                         WHERE h.generation_id = g.id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM oci_untracked_repair_plans r
                         WHERE r.inventory_generation_id = g.id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM oci_provider_inventory_entries e
                         WHERE e.generation_id = g.id
                       )
                     ORDER BY g.completed_at, g.id
                     LIMIT ?2
                   ) AS superseded_oci_inventory_generations
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` `cache_write_ticket_parts` belonging to terminal,
    /// unreferenced `cache_write_tickets` older than `cutoff`.
    ///
    /// Completed tickets whose uploads are not yet covered by a published
    /// inventory generation (`covered_inventory_generation IS NULL`) are
    /// preserved until coverage completes.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database operation
    /// fails.
    pub async fn prune_terminal_cache_write_ticket_parts(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let rows = self
            .backend
            .query(
                "SELECT p.ticket_id, p.part_number
                 FROM cache_write_ticket_parts p
                 JOIN cache_write_tickets t ON t.ticket_id = p.ticket_id
                 WHERE (
                     (t.state = 'completed' AND t.covered_inventory_generation IS NOT NULL)
                     OR t.state IN ('aborted', 'failed')
                   )
                   AND COALESCE(t.finished_at, t.expires_at) <= ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM direct_upload_sessions d
                     WHERE d.cache_ticket_id = t.ticket_id
                   )
                 ORDER BY COALESCE(t.finished_at, t.expires_at), p.ticket_id, p.part_number
                 LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut statements = Vec::with_capacity(rows.len());
        for row in &rows {
            let ticket_id: String = row.get(0)?;
            let part_number: i64 = row.get(1)?;
            statements.push(Statement::new(
                "DELETE FROM cache_write_ticket_parts
                 WHERE ticket_id = ?1 AND part_number = ?2",
                vals![ticket_id, part_number],
            ));
        }
        self.backend.batch(&statements).await?;
        Ok(u64::try_from(rows.len())?)
    }

    /// Prunes up to `limit` settled `cache_multipart_uploads` rows belonging to
    /// terminal, covered/aborted/failed `cache_write_tickets` older than
    /// `cutoff` whose create and complete requests have expired past skew.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_cache_multipart_uploads(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM cache_multipart_uploads
                 WHERE ticket_id IN (
                   SELECT ticket_id FROM (
                     SELECT u.ticket_id
                     FROM cache_multipart_uploads u
                     JOIN cache_write_tickets t ON t.ticket_id = u.ticket_id
                     WHERE u.state IN ('completed', 'aborted', 'leaked')
                       AND u.settled_at IS NOT NULL
                       AND u.settled_at <= ?1
                       AND (u.create_dispatched_at IS NULL
                         OR u.create_closed_at IS NOT NULL
                         OR (u.create_expires_at IS NOT NULL
                           AND u.create_expires_at + ?3 <= ?1))
                       AND (u.complete_dispatched_at IS NULL
                         OR u.complete_closed_at IS NOT NULL
                         OR (u.complete_expires_at IS NOT NULL
                           AND u.complete_expires_at + ?3 <= ?1))
                       AND (
                         (t.state = 'completed' AND t.covered_inventory_generation IS NOT NULL)
                         OR t.state IN ('aborted', 'failed')
                       )
                       AND COALESCE(t.finished_at, t.expires_at) <= ?1
                     ORDER BY u.settled_at, u.ticket_id
                     LIMIT ?2
                   ) AS terminal_cache_multipart_uploads
                 )",
                &vals![cutoff, limit, super::CACHE_GC_CLOCK_SKEW_SECS],
            )
            .await
    }

    /// Prunes up to `limit` terminal, unreferenced `cache_write_tickets` older
    /// than `cutoff` whose part and multipart-upload rows have already been
    /// drained (`CACHE-4`, `CACHE-38`).
    ///
    /// Completed tickets are pruned only once covered by a published inventory
    /// generation (`covered_inventory_generation IS NOT NULL`); `aborted` and
    /// `failed` tickets are pruned once past `cutoff`. A ticket row is never
    /// pruned while a `cache_multipart_uploads` row still references it.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_cache_write_tickets(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let _ = self
            .prune_terminal_cache_multipart_uploads(cutoff, limit)
            .await?;
        let deleted = self
            .backend
            .execute(
                "DELETE FROM cache_write_tickets
                 WHERE ticket_id IN (
                   SELECT ticket_id FROM (
                     SELECT t.ticket_id FROM cache_write_tickets t
                     WHERE (
                         (t.state = 'completed' AND t.covered_inventory_generation IS NOT NULL)
                         OR t.state IN ('aborted', 'failed')
                       )
                       AND COALESCE(t.finished_at, t.expires_at) <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM direct_upload_sessions d
                         WHERE d.cache_ticket_id = t.ticket_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_write_ticket_parts p
                         WHERE p.ticket_id = t.ticket_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_multipart_uploads u
                         WHERE u.ticket_id = t.ticket_id
                       )
                     ORDER BY COALESCE(t.finished_at, t.expires_at), t.ticket_id
                     LIMIT ?2
                   ) AS terminal_cache_write_tickets
                 )",
                &vals![cutoff, limit],
            )
            .await?;
        if deleted > 0 {
            let _ = self
                .backend
                .execute(
                    "DELETE FROM instance_config
                     WHERE config_key LIKE 'cache_ticket_completed_attempt:%'
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_write_tickets t
                         WHERE instance_config.config_key = 'cache_ticket_completed_attempt:' || t.ticket_id
                       )",
                    &[],
                )
                .await?;
        }
        Ok(deleted)
    }

    /// Prunes up to `limit` finalized and settled
    /// `object_deletion_attempt_receipts` belonging to terminal
    /// `object_deletion_jobs` older than `cutoff`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_object_deletion_receipts(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM object_deletion_attempt_receipts
                 WHERE request_id IN (
                   SELECT request_id FROM (
                     SELECT r.request_id
                     FROM object_deletion_attempt_receipts r
                     JOIN object_deletion_jobs j
                       ON j.job_id = r.job_id AND j.cache_id = r.cache_id
                     WHERE r.state = 'finalized'
                       AND r.finalized_at IS NOT NULL
                       AND r.finalized_at <= ?1
                       AND (r.settled_at IS NOT NULL
                         OR r.settlement_expires_at IS NULL
                         OR r.settlement_expires_at <= ?1)
                       AND j.state IN ('succeeded', 'abandoned', 'cancelled')
                     ORDER BY r.finalized_at, r.request_id
                     LIMIT ?2
                   ) AS terminal_deletion_receipts
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` terminal `object_deletion_jobs` older than `cutoff`
    /// that no longer have receipts or live GC action/operation references.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_object_deletion_jobs(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM object_deletion_jobs
                 WHERE job_id IN (
                   SELECT job_id FROM (
                     SELECT j.job_id FROM object_deletion_jobs j
                     WHERE j.state IN ('succeeded', 'abandoned', 'cancelled')
                       AND COALESCE(j.finished_at, j.created_at) <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM object_deletion_attempt_receipts r
                         WHERE r.job_id = j.job_id AND r.cache_id = j.cache_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_gc_retry_requests rr
                         WHERE rr.job_id = j.job_id AND rr.cache_id = j.cache_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_gc_action_jobs aj
                         WHERE aj.job_id = j.job_id AND aj.cache_id = j.cache_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_gc_operation_jobs oj
                         WHERE oj.job_id = j.job_id AND oj.cache_id = j.cache_id
                       )
                     ORDER BY COALESCE(j.finished_at, j.created_at), j.job_id
                     LIMIT ?2
                   ) AS terminal_deletion_jobs
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` terminal `oci_upload_sessions` older than `cutoff`
    /// whose staging cleanup is finished and that are not referenced by any
    /// `direct_upload_sessions` row.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_oci_upload_sessions(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM oci_upload_sessions
                 WHERE id IN (
                   SELECT id FROM (
                     SELECT s.id FROM oci_upload_sessions s
                     WHERE s.state IN ('complete', 'cancelled', 'failed')
                       AND s.cleanup_state IN ('none', 'complete')
                       AND COALESCE(s.finished_at, s.expires_at) <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM direct_upload_sessions d
                         WHERE d.oci_upload_id = s.id
                       )
                     ORDER BY COALESCE(s.finished_at, s.expires_at), s.id
                     LIMIT ?2
                   ) AS terminal_oci_upload_sessions
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` old terminal `oci_gc_runs` (`complete`, `aborted`,
    /// `failed`) finished at or before `cutoff` without an active registry lock.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_oci_gc_runs(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM oci_gc_runs
                 WHERE id IN (
                   SELECT id FROM (
                     SELECT r.id FROM oci_gc_runs r
                     WHERE r.state IN ('complete', 'aborted', 'failed')
                       AND r.finished_at IS NOT NULL
                       AND r.finished_at <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM oci_gc_registry_locks l
                         WHERE l.run_id = r.id
                       )
                     ORDER BY r.finished_at, r.id
                     LIMIT ?2
                   ) AS terminal_oci_gc_runs
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` `cache_gc_marks` belonging to superseded terminal
    /// `cache_gc_generations` older than `cutoff` that are neither the active
    /// head nor referenced by any remaining `cache_gc_plans`.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database operation
    /// fails.
    pub async fn prune_superseded_cache_gc_marks(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let rows = self
            .backend
            .query(
                "SELECT m.cache_id, m.generation_id, m.cache_object_id
                 FROM cache_gc_marks m
                 JOIN cache_gc_generations g
                   ON g.generation_id = m.generation_id AND g.cache_id = m.cache_id
                 WHERE g.state IN ('complete', 'failed')
                   AND g.completed_at IS NOT NULL
                   AND g.completed_at <= ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_heads h
                     WHERE h.cache_id = g.cache_id
                       AND h.current_mark_generation_id = g.generation_id
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_plans p
                     WHERE p.cache_id = g.cache_id
                       AND p.generation_id = g.generation_id
                   )
                 ORDER BY g.completed_at, m.cache_id, m.generation_id, m.cache_object_id
                 LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut statements = Vec::with_capacity(rows.len());
        for row in &rows {
            let cache_id: i64 = row.get(0)?;
            let generation_id: String = row.get(1)?;
            let cache_object_id: i64 = row.get(2)?;
            statements.push(Statement::new(
                "DELETE FROM cache_gc_marks
                 WHERE cache_id = ?1 AND generation_id = ?2 AND cache_object_id = ?3",
                vals![cache_id, generation_id, cache_object_id],
            ));
        }
        self.backend.batch(&statements).await?;
        Ok(u64::try_from(rows.len())?)
    }

    /// Prunes up to `limit` old expired unapplied or completed `cache_gc_plans`
    /// older than `cutoff` together with their unreferenced plan-detail rows.
    ///
    /// Plans pinned by `cache_gc_heads` first-sweep acknowledgements or still
    /// linked to `object_deletion_jobs` via `cache_gc_action_jobs` or
    /// `cache_gc_operation_jobs` are preserved.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database operation
    /// fails.
    pub async fn prune_old_cache_gc_plans(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let rows = self
            .backend
            .query(
                "SELECT p.plan_id, p.cache_id
                 FROM cache_gc_plans p
                 LEFT JOIN topology_operations op ON op.operation_id = p.operation_id
                 WHERE (
                     (p.applied_at IS NULL AND p.expires_at <= ?1)
                     OR (
                       p.applied_at IS NOT NULL
                       AND op.state IN ('succeeded', 'failed', 'cancelled')
                       AND op.finished_at IS NOT NULL
                       AND op.finished_at <= ?1
                     )
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_action_jobs aj
                     WHERE aj.plan_id = p.plan_id AND aj.cache_id = p.cache_id
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_operation_jobs oj
                     WHERE oj.plan_id = p.plan_id AND oj.cache_id = p.cache_id
                   )
                   AND NOT EXISTS (
                     SELECT 1
                     FROM cache_gc_first_sweep_acknowledgements ack
                     JOIN cache_gc_heads h
                       ON h.cache_id = ack.cache_id
                      AND h.first_sweep_acknowledgement_id = ack.acknowledgement_id
                     WHERE ack.gc_plan_id = p.plan_id AND ack.cache_id = p.cache_id
                   )
                 ORDER BY p.expires_at, p.plan_id
                 LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut statements = Vec::with_capacity(rows.len() * 9);
        for row in &rows {
            let plan_id: String = row.get(0)?;
            let cache_id: i64 = row.get(1)?;
            // Delete non-cascading grandchild rows before their parent detail
            // tables, then delete the plan row itself.
            for sql in [
                "DELETE FROM cache_gc_action_dependencies WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_plan_object_actions WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_apply_assertions WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_plan_build_assertions WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_apply_claims WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_plan_objects WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_plan_actions WHERE plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_first_sweep_acknowledgements WHERE gc_plan_id = ?1 AND cache_id = ?2",
                "DELETE FROM cache_gc_plans WHERE plan_id = ?1 AND cache_id = ?2",
            ] {
                statements.push(Statement::new(
                    sql,
                    vec![Value::Text(plan_id.clone()), Value::Int(cache_id)],
                ));
            }
        }
        self.backend.batch(&statements).await?;
        Ok(u64::try_from(rows.len())?)
    }

    /// Prunes up to `limit` terminal `topology_operations` (`succeeded`,
    /// `failed`, `cancelled`) finished at or before `cutoff` that are no longer
    /// referenced by active fences, plans, or deletion jobs.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or the query fails.
    pub async fn prune_terminal_topology_operations(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        self.backend
            .execute(
                "DELETE FROM topology_operations
                 WHERE operation_id IN (
                   SELECT operation_id FROM (
                     SELECT op.operation_id FROM topology_operations op
                     WHERE op.state IN ('succeeded', 'failed', 'cancelled')
                       AND op.finished_at IS NOT NULL
                       AND op.finished_at <= ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_object_mutation_fences f
                         WHERE f.operation_id = op.operation_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_gc_plans p
                         WHERE p.operation_id = op.operation_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM object_deletion_jobs j
                         WHERE j.originating_operation_id = op.operation_id
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_gc_operation_jobs oj
                         WHERE oj.operation_id = op.operation_id
                       )
                     ORDER BY op.finished_at, op.operation_id
                     LIMIT ?2
                   ) AS terminal_topology_operations
                 )",
                &vals![cutoff, limit],
            )
            .await
    }

    /// Prunes up to `limit` abandoned `staged_releases` stuck in `draft` whose
    /// `updated_at` is at or before `cutoff`.
    ///
    /// `ready`, `releasing`, and `released` staged releases are never pruned
    /// here because `releasing` releases are already publicly visible and must
    /// be driven to completion by recovery.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is out of range or any database operation
    /// fails.
    pub async fn prune_abandoned_staged_releases(&self, cutoff: i64, limit: i64) -> Result<u64> {
        ensure_batch_limit(limit)?;
        let rows = self
            .backend
            .query(
                "SELECT registry_id, stage_id
                 FROM staged_releases
                 WHERE state = 'draft'
                   AND updated_at <= ?1
                 ORDER BY updated_at, registry_id, stage_id
                 LIMIT ?2",
                &vals![cutoff, limit],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut candidates = Vec::with_capacity(rows.len());
        for row in &rows {
            candidates.push((row.get::<i64>(0)?, row.get::<String>(1)?));
        }
        self.delete_abandoned_staged_release_candidates(&candidates, cutoff)
            .await
    }

    /// Executes the guarded delete phase of [`Self::prune_abandoned_staged_releases`].
    ///
    /// Re-checking `state = 'draft' AND updated_at <= cutoff` at delete time
    /// prevents a TOCTOU race from deleting a stage that transitioned to
    /// `releasing` or was updated after candidate selection. Any associated
    /// `preparing` registry publication is atomically failed and its manifest
    /// session deleted before the draft row is removed (`PUB-J5` / `PUB-M4`).
    pub(crate) async fn delete_abandoned_staged_release_candidates(
        &self,
        candidates: &[(i64, String)],
        cutoff: i64,
    ) -> Result<u64> {
        let failed_at = cutoff.max(0);
        let mut deleted = 0_u64;
        for (registry_id, stage_id) in candidates {
            let batch_result = self
                .backend
                .checked_batch(&[
                    Statement::new(
                        "UPDATE staged_releases
                            SET updated_at = updated_at
                          WHERE registry_id = ?1 AND stage_id = ?2
                            AND state = 'draft' AND updated_at <= ?3",
                        vals![*registry_id, stage_id.as_str(), cutoff],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE registry_publications
                            SET state = 'failed', completed_at = ?3
                          WHERE registry_id = ?1
                            AND state = 'preparing'
                            AND (
                              publication_id IN (
                                SELECT publication_id FROM staged_releases
                                 WHERE registry_id = ?1 AND stage_id = ?2
                                   AND publication_id IS NOT NULL
                              )
                              OR publication_id IN (
                                SELECT publication_id FROM staged_release_revisions
                                 WHERE registry_id = ?1 AND stage_id = ?2
                                   AND publication_id IS NOT NULL
                              )
                            )",
                        vals![*registry_id, stage_id.as_str(), failed_at],
                    )
                    .unchecked(),
                    Statement::new(
                        "UPDATE registry_publication_placements
                            SET state = 'failed', observed_at = ?3
                          WHERE registry_id = ?1
                            AND state NOT IN ('ready', 'failed')
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = registry_publication_placements.publication_id
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'failed'
                                 AND (
                                   pub.publication_id IN (
                                     SELECT publication_id FROM staged_releases
                                      WHERE registry_id = ?1 AND stage_id = ?2
                                        AND publication_id IS NOT NULL
                                   )
                                   OR pub.publication_id IN (
                                     SELECT publication_id FROM staged_release_revisions
                                      WHERE registry_id = ?1 AND stage_id = ?2
                                        AND publication_id IS NOT NULL
                                   )
                                 )
                            )",
                        vals![*registry_id, stage_id.as_str(), failed_at],
                    )
                    .unchecked(),
                    Statement::new(
                        "UPDATE registry_placement_publication_watermarks
                            SET pending_publication_id = NULL,
                                observed_at = ?3,
                                resource_version = resource_version + 1
                          WHERE pending_publication_id IS NOT NULL
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = registry_placement_publication_watermarks.pending_publication_id
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'failed'
                                 AND (
                                   pub.publication_id IN (
                                     SELECT publication_id FROM staged_releases
                                      WHERE registry_id = ?1 AND stage_id = ?2
                                        AND publication_id IS NOT NULL
                                   )
                                   OR pub.publication_id IN (
                                     SELECT publication_id FROM staged_release_revisions
                                      WHERE registry_id = ?1 AND stage_id = ?2
                                        AND publication_id IS NOT NULL
                                   )
                                 )
                            )",
                        vals![*registry_id, stage_id.as_str(), failed_at],
                    )
                    .unchecked(),
                    Statement::new(
                        "DELETE FROM registry_publication_manifest_sessions
                          WHERE registry_id = ?1
                            AND EXISTS (
                              SELECT 1 FROM registry_publications pub
                               WHERE pub.publication_id = registry_publication_manifest_sessions.publication_id
                                 AND pub.registry_id = ?1
                                 AND pub.state = 'failed'
                                 AND (
                                   pub.publication_id IN (
                                     SELECT publication_id FROM staged_releases
                                      WHERE registry_id = ?1 AND stage_id = ?2
                                        AND publication_id IS NOT NULL
                                   )
                                   OR pub.publication_id IN (
                                     SELECT publication_id FROM staged_release_revisions
                                      WHERE registry_id = ?1 AND stage_id = ?2
                                        AND publication_id IS NOT NULL
                                   )
                                 )
                            )",
                        vals![*registry_id, stage_id.as_str()],
                    )
                    .unchecked(),
                    Statement::new(
                        "DELETE FROM staged_releases
                          WHERE registry_id = ?1 AND stage_id = ?2
                            AND state = 'draft' AND updated_at <= ?3",
                        vals![*registry_id, stage_id.as_str(), cutoff],
                    )
                    .expecting(1),
                ])
                .await;
            match batch_result {
                Ok(()) => deleted = deleted.saturating_add(1),
                Err(error) => {
                    let message = format!("{error:#}");
                    if !message.contains("checked batch expected")
                        && !message.contains("checked lock group expected")
                    {
                        return Err(error);
                    }
                }
            }
        }
        Ok(deleted)
    }
}

fn ensure_batch_limit(limit: i64) -> Result<()> {
    ensure!(
        (1..=MAX_PRUNE_BATCH_SIZE).contains(&limit),
        "retention prune limit must be between 1 and {MAX_PRUNE_BATCH_SIZE}"
    );
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    async fn setup_db() -> Database {
        Database::open_in_memory().await.unwrap()
    }

    #[tokio::test]
    async fn prunes_expired_auth_rows_in_bounded_batches_without_touching_live() {
        let db = setup_db().await;
        let now = 2_000_000;
        let past_grace = now - RETENTION_CLOCK_SKEW_GRACE_SECS;
        let user_id = db.create_user("prune@example.test", None).await.unwrap();

        // Seed 3 expired-past-grace, 1 within skew grace (must keep), and 1 live session.
        for i in 0..3 {
            db.backend
                .execute(
                    "INSERT INTO sessions
                       (id_hash, user_id, created_at, last_seen_at, expires_at, auth_level, last_authenticated_at)
                     VALUES (?1, ?2, ?3, ?3, ?4, 0, ?3)",
                    &vals![
                        format!("expired-sess-{i}"),
                        user_id,
                        past_grace - 1000,
                        past_grace - 10 + i
                    ],
                )
                .await
                .unwrap();
        }
        db.backend
            .execute(
                "INSERT INTO sessions
                   (id_hash, user_id, created_at, last_seen_at, expires_at, auth_level, last_authenticated_at)
                 VALUES ('grace-sess', ?1, ?2, ?2, ?3, 0, ?2),
                        ('live-sess', ?1, ?4, ?4, ?5, 0, ?4)",
                &vals![user_id, now - 100, now - 1, now, now + 3600],
            )
            .await
            .unwrap();

        // Seed expired-past-grace, within-skew-grace, and live device_codes, magic_links, webauthn_challenges.
        db.backend
            .execute(
                "INSERT INTO device_codes
                   (device_code_hash, user_code, scope_key, permissions, created_at, expires_at)
                 VALUES ('dc-exp', 'AAAA-1111', 'instance', '[\"read\"]', ?1, ?2),
                        ('dc-grace', 'CCCC-3333', 'instance', '[\"read\"]', ?3, ?4),
                        ('dc-live', 'BBBB-2222', 'instance', '[\"read\"]', ?3, ?5)",
                &vals![
                    past_grace - 100,
                    past_grace - 1,
                    now - 100,
                    now - 1,
                    now + 300
                ],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO magic_links (token_hash, email, created_at, expires_at)
                 VALUES ('ml-exp', 'a@example.test', ?1, ?2),
                        ('ml-grace', 'c@example.test', ?3, ?4),
                        ('ml-live', 'b@example.test', ?3, ?5)",
                &vals![
                    past_grace - 100,
                    past_grace - 1,
                    now - 100,
                    now - 1,
                    now + 300
                ],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO webauthn_challenges (challenge, user_id, kind, created_at, expires_at)
                 VALUES ('wa-exp', ?1, 'assertion', ?2, ?3),
                        ('wa-grace', ?1, 'assertion', ?4, ?5),
                        ('wa-live', ?1, 'registration', ?4, ?6)",
                &vals![
                    user_id,
                    past_grace - 100,
                    past_grace - 1,
                    now - 100,
                    now - 1,
                    now + 300
                ],
            )
            .await
            .unwrap();

        // Batch size 2 deletes only 2 of the 3 expired sessions on pass 1.
        let policy = RetentionPrunePolicy {
            batch_size: 2,
            ..RetentionPrunePolicy::default()
        };
        let first = db.prune_retention_batch(now, &policy).await.unwrap();
        assert_eq!(first.sessions, 2);
        assert_eq!(first.device_codes, 1);
        assert_eq!(first.magic_links, 1);
        assert_eq!(first.webauthn_challenges, 1);
        assert!(first.has_more_work(2));

        // Pass 2 drains the remaining 1 expired session and leaves all grace/live rows intact.
        let second = db.prune_retention_batch(now, &policy).await.unwrap();
        assert_eq!(second.sessions, 1);
        assert_eq!(second.device_codes, 0);
        assert_eq!(second.magic_links, 0);
        assert_eq!(second.webauthn_challenges, 0);
        assert!(!second.has_more_work(2));

        let remaining_sessions: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM sessions WHERE id_hash IN ('grace-sess', 'live-sess')",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(remaining_sessions, 2);
        let remaining_dc: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM device_codes WHERE device_code_hash IN ('dc-grace', 'dc-live')",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(remaining_dc, 2);
        let remaining_ml: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM magic_links WHERE token_hash IN ('ml-grace', 'ml-live')",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(remaining_ml, 2);
        let remaining_wa: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM webauthn_challenges WHERE challenge IN ('wa-grace', 'wa-live')",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(remaining_wa, 2);
    }

    #[tokio::test]
    async fn prunes_operational_outbox_webhooks_jobs_plans_and_abandoned_staged_releases() {
        let db = setup_db().await;
        let now = 5_000_000;
        let old = now - DEFAULT_OPERATIONAL_RETENTION_SECS - 100;
        let recent = now - 60;

        let org_id = db.create_org("acme", "Acme").await.unwrap();
        let reg_id = db
            .create_managed_registry(org_id, "", "pkgs", "public", &[], false)
            .await
            .unwrap();

        // Topology plans: 1 expired unapplied old, 1 applied old (must keep), 1 fresh unapplied (must keep).
        db.backend
            .execute(
                "INSERT INTO topology_plans
                   (plan_id, plan_kind, actor_kind, actor_label, scope, input_versions_json,
                    effects_json, warnings_json, created_at, expires_at, applied_at)
                 VALUES
                   ('plan-exp-old', 'test', 'system', 'sys', 'instance', '{}', '[]', '[]', ?1, ?2, NULL),
                   ('plan-applied-old', 'test', 'system', 'sys', 'instance', '{}', '[]', '[]', ?1, ?2, ?2),
                   ('plan-fresh', 'test', 'system', 'sys', 'instance', '{}', '[]', '[]', ?3, ?4, NULL)",
                &vals![old - 60, old, recent, now + 3600],
            )
            .await
            .unwrap();

        // Topology operations: 1 old succeeded, 1 running (must keep), 1 recent succeeded (must keep).
        db.backend
            .execute(
                "INSERT INTO topology_operations
                   (operation_id, operation_kind, authorization_scope_key, control_permission,
                    primary_target_kind, primary_target_stable_id, state, created_at, started_at, finished_at)
                 VALUES
                   ('op-old-done', 'probe', 'instance', 'topology.reconcile', 'domain', 'd1', 'succeeded', ?1, ?1, ?2),
                   ('op-running', 'probe', 'instance', 'topology.reconcile', 'domain', 'd2', 'running', ?1, ?1, NULL),
                   ('op-recent-done', 'probe', 'instance', 'topology.reconcile', 'domain', 'd3', 'succeeded', ?3, ?3, ?3)",
                &vals![old - 10, old, recent],
            )
            .await
            .unwrap();

        // Webhook & deliveries: 1 old delivered, 1 old failed, 1 pending (must keep), 1 recent delivered (must keep).
        let webhook_id = db
            .backend
            .execute_insert(
                "INSERT INTO webhooks (org_id, url, secret_version_ref, credential_fingerprint, events, active, created_at)
                 VALUES (?1, 'https://hook.example.test', 'hook/v1', ?2, '[\"index.completed\"]', 1, ?3)",
                &vals![org_id, "b".repeat(64), old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO webhook_deliveries
                   (delivery_id, outbox_event_id, webhook_id, event, payload, status, attempts,
                    created_at, delivered_at, next_attempt_at)
                 VALUES
                   ('wd-old-del', 'ev1', ?1, 'index.completed', '{}', 'delivered', 1, ?2, ?2, NULL),
                   ('wd-old-fail', 'ev2', ?1, 'index.completed', '{}', 'failed', 5, ?2, NULL, NULL),
                   ('wd-pending', 'ev3', ?1, 'index.completed', '{}', 'pending', 1, ?2, NULL, ?3),
                   ('wd-recent', 'ev4', ?1, 'index.completed', '{}', 'delivered', 1, ?4, ?4, NULL)",
                &vals![webhook_id, old, now + 60, recent],
            )
            .await
            .unwrap();

        // Outbox: 1 old materialized, 1 unmaterialized (must keep).
        db.backend
            .execute(
                "INSERT INTO topology_event_outbox
                   (event_id, event_name, owner_scope_key, resource_kind, resource_stable_id,
                    actor_kind, actor_label, payload_json, occurred_at, materialized_at)
                 VALUES
                   ('ob-old', 'registry.updated', 'instance', 'registry', 'r1', 'system', 'sys', '{}', ?1, ?1),
                   ('ob-pending', 'registry.updated', 'instance', 'registry', 'r2', 'system', 'sys', '{}', ?1, NULL)",
                &vals![old],
            )
            .await
            .unwrap();

        // Worker job executions: 1 old completed, 1 running (must keep).
        db.backend
            .execute(
                "INSERT INTO worker_job_executions
                   (operation_id, job_kind, payload_digest, state, claim_token, lease_expires_at,
                    created_at, updated_at, completed_at)
                 VALUES
                   ('wj-old', 'reindex', 'aaa', 'completed', NULL, NULL, ?1, ?1, ?1),
                   ('wj-run', 'reindex', 'bbb', 'running', 'tok', ?2, ?1, ?1, NULL)",
                &vals![old, now + 300],
            )
            .await
            .unwrap();

        // Staged releases: 1 abandoned draft (prune), 1 old releasing (must keep!),
        // 1 old ready (keep), 1 old released (keep), 1 fresh draft (keep).
        let stale_stage = now - DEFAULT_ABANDONED_STAGED_RELEASE_TTL_SECS - 10;
        db.backend
            .execute(
                "INSERT INTO staged_releases
                   (registry_id, stage_id, current_revision, release_id, source_branch, source_commit,
                    inventory_digest, object_count, total_bytes, state, created_at, updated_at)
                 VALUES
                   (?1, 'st-draft-old', 1, 'r1', 'main', 'c1', 'd1', 0, 0, 'draft', ?2, ?2),
                   (?1, 'st-rel-old', 1, 'r2', 'main', 'c2', 'd2', 0, 0, 'releasing', ?2, ?2),
                   (?1, 'st-ready-old', 1, 'r3', 'main', 'c3', 'd3', 0, 0, 'ready', ?2, ?2),
                   (?1, 'st-released-old', 1, 'r4', 'main', 'c4', 'd4', 0, 0, 'released', ?2, ?2),
                   (?1, 'st-draft-fresh', 1, 'r5', 'main', 'c5', 'd5', 0, 0, 'draft', ?3, ?3)",
                &vals![reg_id, stale_stage, recent],
            )
            .await
            .unwrap();

        let report = db
            .prune_retention_batch(now, &RetentionPrunePolicy::default())
            .await
            .unwrap();

        assert_eq!(report.topology_plans, 1);
        assert_eq!(report.topology_operations, 1);
        assert_eq!(report.webhook_deliveries, 2);
        assert_eq!(report.topology_event_outbox, 1);
        assert_eq!(report.worker_job_executions, 1);
        assert_eq!(report.staged_releases, 1);

        // Verify live/protected rows survived untouched (including releasing staged releases).
        let kept_plans: i64 = db
            .backend
            .query("SELECT COUNT(*) FROM topology_plans", &[])
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(kept_plans, 2);
        let kept_ops: i64 = db
            .backend
            .query("SELECT COUNT(*) FROM topology_operations", &[])
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(kept_ops, 2);
        let kept_staged: i64 = db
            .backend
            .query("SELECT COUNT(*) FROM staged_releases", &[])
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(kept_staged, 4);
        let releasing_kept: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM staged_releases WHERE stage_id = 'st-rel-old'",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(releasing_kept, 1);
    }

    #[tokio::test]
    async fn prunes_cache_gc_deletion_tickets_and_oci_tables_respecting_fks_and_heads() {
        let db = crate::db::fixtures::cache_gc::deletion_fixture().await;
        let now = 10_000_000_i64;
        let old = now - DEFAULT_GC_RETENTION_SECS - 100;

        // Seed write credential + write revision for cache_write_tickets.
        db.backend
            .execute(
                "INSERT INTO binding_credential_revisions
                   (binding_id, purpose, generation, secret_version_ref,
                    validation_state, validated_at, credential_fingerprint, created_by, created_at)
                 VALUES (1, 'write', 1, 'test-write-secret', 'valid', 1, 'fp-w', 'test', 1)",
                &[],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO binding_write_revisions
                   (binding_id, revision, write_credential_version_ref, writes_supported,
                    conditional_writes_supported, revision_fingerprint, capability_fingerprint,
                    created_at, write_credential_generation)
                 VALUES (1, 1, 'test-write-secret', 1, 1, 'rev-fp-1', 'cap-fp-1', 1, 1)",
                &[],
            )
            .await
            .unwrap();

        // Cache write tickets: 1 old covered completed with 2 parts, 1 active with 1 part.
        db.backend
            .execute(
                "INSERT INTO cache_write_tickets
                   (ticket_id, cache_id, object_key, declared_size, uploaded_size, upload_kind,
                    placement_id, placement_resource_version, placement_write_spec_version,
                    binding_id, binding_resource_version, binding_write_revision,
                    write_credential_purpose, write_credential_generation, starting_inventory_generation,
                    covered_inventory_generation, state, active_cache_slot, expires_at, created_at, finished_at)
                 VALUES
                   ('tkt-old', 1, 'nar/old.nar', 100, 100, 'multipart', 1, 1, 1, 1, 1, 1, 'write', 1, 1,
                    1, 'completed', NULL, ?1, ?2, ?1),
                   ('tkt-live', 1, 'nar/live.nar', 100, 0, 'multipart', 1, 1, 1, 1, 1, 1, 'write', 1, 1,
                    NULL, 'active', 1, ?3, ?4, NULL)",
                &vals![old, old - 60, now + 3600, now],
            )
            .await
            .unwrap();
        let digest = "a".repeat(64);
        db.backend
            .execute(
                "INSERT INTO cache_write_ticket_parts
                   (ticket_id, part_number, admitted_size, body_digest, state, etag)
                 VALUES
                   ('tkt-old', 1, 50, ?1, 'confirmed', 'e1'),
                   ('tkt-old', 2, 50, ?1, 'confirmed', 'e2'),
                   ('tkt-live', 1, 50, ?1, 'admitted', NULL)",
                &vals![digest],
            )
            .await
            .unwrap();

        // Object deletion jobs + attempt receipts:
        // deletion_fixture() already has an active job on surface_object_id=1;
        // add an old succeeded job with a finalized receipt to verify FK-safe pruning.
        let cache_stable_id = "cache:00000000000000000000000000000001";
        db.backend
            .execute(
                "INSERT INTO topology_operations
                   (operation_id, operation_kind, authorization_scope_key, control_permission,
                    primary_target_kind, primary_target_stable_id, state, created_at, started_at, finished_at)
                 VALUES
                   ('op-del-done', 'cache_gc_delete', 'instance', 'cache.gc.execute',
                    'binary_cache', ?3, 'succeeded', ?1, ?1, ?2)",
                &vals![old - 10, old, cache_stable_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO object_deletion_jobs
                   (job_id, cache_id, originating_operation_id, operation_target_kind,
                    operation_target_stable_id, surface_object_id, placement_id, phase,
                    expected_inventory_generation, binding_id, binding_resource_version,
                    delete_credential_generation, state, active_slot, max_attempts,
                    created_at, started_at, finished_at)
                 VALUES
                   ('job-old', 1, 'op-del-done', 'binary_cache', ?3, 1, 1, 'nar',
                    1, 1, 1, 1, 'succeeded', NULL, 3, ?1, ?1, ?2)",
                &vals![old - 10, old, cache_stable_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO object_deletion_attempt_receipts
                   (request_id, cache_id, job_id, attempt_number, placement_id, surface_object_id,
                    object_key, expected_inventory_generation, binding_id, binding_resource_version,
                    delete_credential_generation, state, outcome, requested_at, responded_at, finalized_at)
                 VALUES
                   ('rcpt-old', 1, 'job-old', 1, 1, 1, 'nar/object.nar', 1, 1, 1, 1,
                    'finalized', 'deleted', ?1, ?1, ?2)",
                &vals![old - 5, old],
            )
            .await
            .unwrap();

        // Cache GC generations, marks, heads, and plans:
        // gen-old is superseded (not head); gen-head is current head (marks must survive!).
        db.backend
            .execute(
                "INSERT INTO cache_gc_generations
                   (generation_id, cache_id, state, cutoff_at, expected_epoch, root_generation,
                    object_graph_generation, inventory_generation, gc_policy_version, topology_version,
                    root_count, marked_object_count, coverage_error_count, created_at, completed_at)
                 VALUES
                   ('gen-old', 1, 'complete', ?1, 1, 1, 1, 1, 1, 1, 0, 1, 0, ?1, ?1),
                   ('gen-head', 1, 'complete', ?1, 2, 1, 1, 1, 1, 1, 0, 1, 0, ?1, ?1)",
                &vals![old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_marks (cache_id, generation_id, cache_object_id)
                 VALUES (1, 'gen-old', 101), (1, 'gen-head', 202)",
                &[],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "UPDATE cache_gc_heads SET current_mark_generation_id = 'gen-head' WHERE cache_id = 1",
                &[],
            )
            .await
            .unwrap();
        // Old expired unapplied plan on gen-old + fresh plan on gen-head.
        db.backend
            .execute(
                "INSERT INTO cache_gc_plans
                   (plan_id, cache_id, generation_id, expected_epoch, input_versions_digest,
                    manifest_digest, actor_scope_digest, confirmation_hash, created_by,
                    request_idempotency_key, request_digest, created_at, expires_at)
                 VALUES
                   ('gc-plan-old', 1, 'gen-old', 1, 'd1', 'd2', 'd3', 'd4', 'admin', 'ik1', 'rd1', ?1, ?2),
                   ('gc-plan-live', 1, 'gen-head', 2, 'd1', 'd2', 'd3', 'd4', 'admin', 'ik2', 'rd2', ?3, ?4)",
                &vals![old - 60, old, now, now + 3600],
            )
            .await
            .unwrap();

        // Registry + placement + OCI inventory generations/entries + OCI GC runs.
        let org_id = db.create_org("oci-org", "OCI Org").await.unwrap();
        let reg_id = db
            .create_managed_registry(org_id, "", "containers", "private", &[], false)
            .await
            .unwrap();
        let reg_placement_id = db
            .backend
            .execute_insert(
                "INSERT INTO surface_placements
                   (registry_id, name, binding_id, consumer_scope_key,
                    binding_grant_generation, binding_grant_state, prefix, kind,
                    desired_state, desired_read_enabled, write_spec_version,
                    requires_conditional_writes, created_at, updated_at)
                 VALUES (?1, 'primary', 1, 'instance', 1, 'active', 'oci', 'complete',
                         'active', 1, 1, 1, 1, 1)",
                &vals![reg_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_provider_inventory_generations
                   (id, registry_id, placement_id, collector_id, collector_claim_token,
                    idempotency_key, source_kind, captured_mutation_epoch,
                    placement_resource_version, placement_write_spec_version,
                    placement_observation_version, binding_id, binding_resource_version,
                    binding_write_revision, state, active_slot, inventory_digest,
                    object_count, byte_count, untracked_object_count, started_at, observed_at, completed_at)
                 VALUES
                   ('inv-old', ?1, ?2, 'c1', 't1', 'k1', 'provider_enumeration_v1', 1, 1, 1, 1, 1, 1, 1,
                    'complete', NULL, 'dig-old', 1, 10, 1, ?3, ?3, ?3),
                   ('inv-head', ?1, ?2, 'c1', 't2', 'k2', 'provider_enumeration_v1', 2, 1, 1, 1, 1, 1, 1,
                    'complete', NULL, 'dig-head', 1, 10, 1, ?3, ?3, ?3)",
                &vals![reg_id, reg_placement_id, old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_provider_inventory_heads
                   (placement_id, registry_id, generation_id, updated_at)
                 VALUES (?1, ?2, 'inv-head', ?3)",
                &vals![reg_placement_id, reg_id, old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_provider_inventory_entries
                   (generation_id, registry_id, placement_id, object_key, object_digest,
                    observed_hash, byte_size, strong_etag, classification)
                 VALUES
                   ('inv-old', ?1, ?2, 'blobs/old', 'sha256:1', 'sha256:1', 10, 'etag1', 'untracked'),
                   ('inv-head', ?1, ?2, 'blobs/head', 'sha256:2', 'sha256:2', 10, 'etag2', 'untracked')",
                &vals![reg_id, reg_placement_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_gc_runs
                   (id, registry_id, actor_id, plan_idempotency_key, state, captured_mutation_epoch,
                    policy_resource_version, policy_digest, root_set_digest, placement_inventory_digest,
                    topology_digest, plan_digest, confirmation_hash, inventory_object_count,
                    inventory_byte_size, reachable_object_count, planned_bytes, planned_objects,
                    placement_action_count, expires_at, created_at, applied_at, finished_at)
                 VALUES
                   ('gc-run-old', ?1, 'actor', 'ik-old', 'complete', 1, 1, 'p', 'r', 'i', 't', 'pl', 'c',
                    1, 10, 0, 10, 1, 1, ?2, ?3, ?3, ?2),
                   ('gc-run-live', ?1, 'actor', 'ik-live', 'planned', 2, 1, 'p', 'r', 'i', 't', 'pl', 'c',
                    1, 10, 0, 10, 1, 1, ?4, ?5, NULL, NULL)",
                &vals![reg_id, old, old - 10, now + 3600, now],
            )
            .await
            .unwrap();

        // Pass 1 prunes gc-plan-old, then gen-old's cache_gc_marks (now unreferenced),
        // plus entries, tickets/parts, receipts/jobs, and oci_gc_runs in a single pass.
        let policy = RetentionPrunePolicy::default();
        let pass1 = db.prune_retention_batch(now, &policy).await.unwrap();
        assert_eq!(pass1.cache_write_ticket_parts, 2);
        assert_eq!(pass1.cache_write_tickets, 1);
        assert_eq!(pass1.object_deletion_attempt_receipts, 1);
        assert_eq!(pass1.object_deletion_jobs, 1);
        assert_eq!(pass1.topology_operations, 1);
        assert_eq!(pass1.oci_provider_inventory_entries, 1);
        assert_eq!(pass1.oci_provider_inventory_generations, 1);
        assert_eq!(pass1.oci_gc_runs, 1);
        assert_eq!(pass1.cache_gc_plans, 1);
        assert_eq!(pass1.cache_gc_marks, 1);

        // Verify live/head rows are completely intact and SQLite FK integrity passes!
        let fk_violations: i64 = db
            .backend
            .query("SELECT COUNT(*) FROM pragma_foreign_key_check", &[])
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(fk_violations, 0);

        let head_marks: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM cache_gc_marks WHERE generation_id = 'gen-head'",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(head_marks, 1);

        let head_inv: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM oci_provider_inventory_entries WHERE generation_id = 'inv-head'",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(head_inv, 1);
    }

    #[tokio::test]
    async fn policy_validation_rejects_invalid_bounds() {
        let db = setup_db().await;
        assert!(
            db.prune_retention_batch(
                1000,
                &RetentionPrunePolicy {
                    batch_size: 0,
                    ..RetentionPrunePolicy::default()
                }
            )
            .await
            .is_err()
        );
        assert!(
            db.prune_retention_batch(
                1000,
                &RetentionPrunePolicy {
                    batch_size: MAX_PRUNE_BATCH_SIZE + 1,
                    ..RetentionPrunePolicy::default()
                }
            )
            .await
            .is_err()
        );
        assert!(
            db.prune_retention_batch(
                1000,
                &RetentionPrunePolicy {
                    operational_retention_secs: -1,
                    ..RetentionPrunePolicy::default()
                }
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn prune_expired_topology_plans_preserves_reserved_plans() {
        let db = setup_db().await;
        let now = 5_000_000;
        let old = now - DEFAULT_OPERATIONAL_RETENTION_SECS - 100;

        db.backend
            .execute(
                "INSERT INTO topology_plans
                   (plan_id, plan_kind, actor_kind, actor_label, scope, input_versions_json,
                    effects_json, warnings_json, created_at, expires_at, applied_at, apply_idempotency_key)
                 VALUES
                   ('plan-unreserved-exp', 'test', 'system', 'sys', 'instance', '{}', '[]', '[]', ?1, ?2, NULL, NULL),
                   ('plan-reserved-exp', 'test', 'system', 'sys', 'instance', '{}', '[]', '[]', ?1, ?2, NULL, 'apply-key-1')",
                &vals![old - 60, old],
            )
            .await
            .unwrap();

        let pruned = db.prune_expired_topology_plans(old + 1, 100).await.unwrap();
        assert_eq!(pruned, 1);

        let surviving: Vec<String> = db
            .backend
            .query("SELECT plan_id FROM topology_plans ORDER BY plan_id", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving, vec!["plan-reserved-exp"]);
    }

    #[tokio::test]
    async fn prune_terminal_cache_write_tickets_preserves_uncovered_completed_tickets() {
        let db = crate::db::fixtures::cache_gc::deletion_fixture().await;
        let now = 10_000_000_i64;
        let old = now - DEFAULT_OPERATIONAL_RETENTION_SECS - 100;

        db.backend
            .execute(
                "INSERT INTO binding_credential_revisions
                   (binding_id, purpose, generation, secret_version_ref,
                    validation_state, validated_at, credential_fingerprint, created_by, created_at)
                 VALUES (1, 'write', 1, 'test-write-secret', 'valid', 1, 'fp-w', 'test', 1)",
                &[],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO binding_write_revisions
                   (binding_id, revision, write_credential_version_ref, writes_supported,
                    conditional_writes_supported, revision_fingerprint, capability_fingerprint,
                    created_at, write_credential_generation)
                 VALUES (1, 1, 'test-write-secret', 1, 1, 'rev-fp-1', 'cap-fp-1', 1, 1)",
                &[],
            )
            .await
            .unwrap();

        db.backend
            .execute(
                "INSERT INTO cache_write_tickets
                   (ticket_id, cache_id, object_key, declared_size, uploaded_size, upload_kind,
                    placement_id, placement_resource_version, placement_write_spec_version,
                    binding_id, binding_resource_version, binding_write_revision,
                    write_credential_purpose, write_credential_generation, starting_inventory_generation,
                    covered_inventory_generation, state, active_cache_slot, expires_at, created_at, finished_at)
                 VALUES
                   ('tkt-uncovered', 1, 'nar/uncovered.nar', 100, 100, 'multipart', 1, 1, 1, 1, 1, 1, 'write', 1, 1,
                    NULL, 'completed', NULL, ?1, ?2, ?1),
                   ('tkt-covered', 1, 'nar/covered.nar', 100, 100, 'multipart', 1, 1, 1, 1, 1, 1, 'write', 1, 1,
                    1, 'completed', NULL, ?1, ?2, ?1),
                   ('tkt-aborted', 1, 'nar/aborted.nar', 100, 0, 'multipart', 1, 1, 1, 1, 1, 1, 'write', 1, 1,
                    NULL, 'aborted', NULL, ?1, ?2, ?1)",
                &vals![old, old - 60],
            )
            .await
            .unwrap();
        let digest = "b".repeat(64);
        db.backend
            .execute(
                "INSERT INTO cache_write_ticket_parts
                   (ticket_id, part_number, admitted_size, body_digest, state, etag)
                 VALUES
                   ('tkt-uncovered', 1, 100, ?1, 'confirmed', 'e1'),
                   ('tkt-covered', 1, 100, ?1, 'confirmed', 'e2')",
                &vals![digest],
            )
            .await
            .unwrap();

        let parts_pruned = db
            .prune_terminal_cache_write_ticket_parts(old + 1, 100)
            .await
            .unwrap();
        let tickets_pruned = db
            .prune_terminal_cache_write_tickets(old + 1, 100)
            .await
            .unwrap();
        assert_eq!(parts_pruned, 1);
        assert_eq!(tickets_pruned, 2);

        let surviving_tickets: Vec<String> = db
            .backend
            .query(
                "SELECT ticket_id FROM cache_write_tickets ORDER BY ticket_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving_tickets, vec!["tkt-uncovered"]);
        let surviving_parts: i64 = db
            .backend
            .query(
                "SELECT COUNT(*) FROM cache_write_ticket_parts WHERE ticket_id = 'tkt-uncovered'",
                &[],
            )
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(surviving_parts, 1);
    }

    #[tokio::test]
    async fn prune_old_cache_gc_plans_deletes_non_cascading_child_tables() {
        let db = crate::db::fixtures::cache_gc::deletion_fixture().await;
        let now = 10_000_000_i64;
        let old = now - DEFAULT_GC_RETENTION_SECS - 100;

        // Add a second surface object so the plan can hold two actions with a dependency edge.
        let second_surface_id = db
            .backend
            .execute_insert(
                "INSERT INTO surface_objects
                   (cache_id, object_key, object_kind, partition_key, size,
                    lifecycle_state, created_at, updated_at, resource_version)
                 VALUES (1, 'aaaaaaaaaaaa.narinfo', 'immutable', zeroblob(32), 64,
                         'active', 1, 1, 1)",
                &[],
            )
            .await
            .unwrap();

        db.backend
            .execute(
                "INSERT INTO cache_gc_generations
                   (generation_id, cache_id, state, cutoff_at, expected_epoch, root_generation,
                    object_graph_generation, inventory_generation, gc_policy_version, topology_version,
                    root_count, marked_object_count, coverage_error_count, created_at, completed_at)
                 VALUES ('gen-child', 1, 'complete', ?1, 1, 1, 1, 1, 1, 1, 0, 1, 0, ?1, ?1)",
                &vals![old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_plans
                   (plan_id, cache_id, generation_id, expected_epoch, input_versions_digest,
                    manifest_digest, actor_scope_digest, confirmation_hash, created_by,
                    request_idempotency_key, request_digest, created_at, expires_at)
                 VALUES
                   ('gc-plan-children', 1, 'gen-child', 1, 'd1', 'd2', 'd3', 'd4', 'admin', 'ik-c', 'rd-c', ?1, ?2)",
                &vals![old - 60, old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_plan_objects
                   (cache_id, plan_id, cache_object_id, store_hash, expected_object_version,
                    expected_unreferenced_since, eligibility_reason, logical_bytes)
                 VALUES (1, 'gc-plan-children', 42, '00000000000000000000000000000001', 1, ?1, 'ttl', 64)",
                &vals![old - 120],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_plan_actions
                   (action_id, cache_id, plan_id, surface_object_id, placement_id, phase,
                    expected_inventory_generation, binding_id, binding_resource_version,
                    delete_credential_purpose, delete_credential_generation, estimated_reclaimable_bytes)
                 VALUES
                   ('act-narinfo', 1, 'gc-plan-children', ?1, 1, 'narinfo', 1, 1, 1, 'delete', 1, 64),
                   ('act-nar', 1, 'gc-plan-children', 1, 1, 'nar', 1, 1, 1, 'delete', 1, 100)",
                &vals![second_surface_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_plan_object_actions
                   (cache_id, plan_id, cache_object_id, action_id)
                 VALUES
                   (1, 'gc-plan-children', 42, 'act-narinfo'),
                   (1, 'gc-plan-children', 42, 'act-nar')",
                &[],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_action_dependencies
                   (cache_id, plan_id, action_id, prerequisite_action_id)
                 VALUES (1, 'gc-plan-children', 'act-nar', 'act-narinfo')",
                &[],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_apply_claims
                   (cache_id, plan_id, claim_id, expected_epoch, manifest_digest,
                    actor_scope_digest, confirmation_hash, claimed_at)
                 VALUES (1, 'gc-plan-children', 'claim-c', 1, 'd2', 'd3', 'd4', ?1)",
                &vals![old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_gc_apply_assertions
                   (cache_id, plan_id, claim_id, ok, asserted_at)
                 VALUES (1, 'gc-plan-children', 'claim-c', 1, ?1)",
                &vals![old],
            )
            .await
            .unwrap();

        let pruned = db.prune_old_cache_gc_plans(old + 1, 100).await.unwrap();
        assert_eq!(pruned, 1);

        let fk_violations: i64 = db
            .backend
            .query("SELECT COUNT(*) FROM pragma_foreign_key_check", &[])
            .await
            .unwrap()[0]
            .get(0)
            .unwrap();
        assert_eq!(fk_violations, 0);
        for table in [
            "cache_gc_plans",
            "cache_gc_plan_objects",
            "cache_gc_plan_actions",
            "cache_gc_plan_object_actions",
            "cache_gc_action_dependencies",
            "cache_gc_apply_claims",
            "cache_gc_apply_assertions",
        ] {
            let remaining: i64 = db
                .backend
                .query(
                    &format!("SELECT COUNT(*) FROM {table} WHERE plan_id = 'gc-plan-children'"),
                    &[],
                )
                .await
                .unwrap()[0]
                .get(0)
                .unwrap();
            assert_eq!(remaining, 0, "expected {table} rows to be pruned");
        }
    }

    #[tokio::test]
    async fn prune_materialized_topology_outbox_retains_events_with_open_webhook_deliveries() {
        let db = setup_db().await;
        let org_id = db.create_org("outbox-prune", "Outbox Prune").await.unwrap();
        let webhook_id = db
            .seed_webhook_for_test(
                org_id,
                "https://hooks.example.test/outbox",
                "native://outbox-prune/webhook/v1",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &[],
            )
            .await
            .unwrap();
        let now = 5_000_000_i64;
        let old = now - DEFAULT_OPERATIONAL_RETENTION_SECS - 100;

        db.backend
            .execute(
                "INSERT INTO topology_event_outbox
                   (event_id, event_name, owner_scope_key, resource_kind, resource_stable_id,
                    actor_kind, actor_label, payload_json, occurred_at, materialized_at)
                 VALUES
                   ('ob-open-delivery', 'registry.updated', 'instance', 'registry', 'r1', 'system', 'sys', '{}', ?1, ?1),
                   ('ob-done-delivery', 'registry.updated', 'instance', 'registry', 'r2', 'system', 'sys', '{}', ?1, ?1)",
                &vals![old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO webhook_deliveries
                   (delivery_id, outbox_event_id, webhook_id, event, payload, status, attempts,
                    created_at, delivered_at, next_attempt_at)
                 VALUES
                   ('del-pending', 'ob-open-delivery', ?1, 'registry.updated', '{}', 'pending', 0, ?2, NULL, ?3),
                   ('del-done', 'ob-done-delivery', ?1, 'registry.updated', '{}', 'delivered', 1, ?2, ?2, NULL)",
                &vals![webhook_id, old, now + 60],
            )
            .await
            .unwrap();

        let pruned_first = db
            .prune_materialized_topology_outbox(old + 1, 100)
            .await
            .unwrap();
        assert_eq!(pruned_first, 1);

        let surviving: Vec<String> = db
            .backend
            .query(
                "SELECT event_id FROM topology_event_outbox ORDER BY event_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving, vec!["ob-open-delivery"]);

        // Once the open webhook delivery reaches a terminal state, the outbox row can be pruned.
        db.backend
            .execute(
                "UPDATE webhook_deliveries
                 SET status = 'delivered', delivered_at = ?1, next_attempt_at = NULL
                 WHERE delivery_id = 'del-pending'",
                &vals![now],
            )
            .await
            .unwrap();
        let pruned_second = db
            .prune_materialized_topology_outbox(old + 1, 100)
            .await
            .unwrap();
        assert_eq!(pruned_second, 1);
    }

    #[tokio::test]
    async fn prune_expired_sessions_removes_idle_and_absolute_dead_past_skew() {
        use aos_hub_model::auth::session::{ABSOLUTE_LIFETIME_SECS, IDLE_TIMEOUT_SECS};

        let db = setup_db().await;
        let now = 50_000_000_i64;
        let skew = RETENTION_CLOCK_SKEW_GRACE_SECS;
        let user_id = db
            .create_user("idle-prune@example.test", None)
            .await
            .unwrap();

        // 1. Idle-dead past skew: expires_at is far in future, last_seen_at past idle+skew.
        // 2. Idle-dead within skew: must NOT be pruned yet.
        // 3. Absolute-dead past skew: recently seen, created_at past absolute+skew.
        // 4. Live session: must survive.
        db.backend
            .execute(
                "INSERT INTO sessions
                   (id_hash, user_id, created_at, last_seen_at, expires_at, auth_level, last_authenticated_at)
                 VALUES
                   ('idle-prunable', ?1, ?2, ?3, ?4, 0, ?2),
                   ('idle-in-skew',  ?1, ?2, ?5, ?4, 0, ?2),
                   ('abs-prunable',  ?1, ?6, ?7, ?4, 0, ?7),
                   ('live-session',  ?1, ?7, ?7, ?4, 0, ?7)",
                &vals![
                    user_id,
                    now - IDLE_TIMEOUT_SECS - skew - 100,
                    now - IDLE_TIMEOUT_SECS - skew - 1,
                    now + 86_400,
                    now - IDLE_TIMEOUT_SECS - 1,
                    now - ABSOLUTE_LIFETIME_SECS - skew - 1,
                    now - 10
                ],
            )
            .await
            .unwrap();

        let pruned = db.prune_expired_sessions(now, 100).await.unwrap();
        assert_eq!(pruned, 2);

        let surviving: Vec<String> = db
            .backend
            .query("SELECT id_hash FROM sessions ORDER BY id_hash", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving, vec!["idle-in-skew", "live-session"]);
    }

    #[tokio::test]
    async fn prune_materialized_topology_outbox_never_prunes_dead_lettered_rows() {
        let db = setup_db().await;
        let org_id = db.create_org("outbox-dlq", "Outbox DLQ").await.unwrap();
        let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
        let old = 1_000_000_i64;

        // Seed a corrupt event (will be dead-lettered with negative materialized_at),
        // a historical dead-lettered event (positive materialized_at + dead_lettered audit row),
        // and a normally materialized old event.
        db.backend
            .execute(
                "INSERT INTO topology_event_outbox
                   (event_id, event_name, owner_scope_key, resource_kind, resource_stable_id,
                    actor_kind, actor_label, payload_json, occurred_at, materialized_at)
                 VALUES
                   ('ev-corrupt-dlq', 'webhook.created', ?1, 'webhook', 'wh:bad', 'system', 'sys', '{broken', ?2, NULL),
                   ('ev-legacy-dlq',  'webhook.created', ?1, 'webhook', 'wh:old', 'system', 'sys', '{broken', ?2, ?2),
                   ('ev-normal-old',  'webhook.created', ?1, 'webhook', 'wh:ok',  'system', 'sys', '{}', ?2, ?2)",
                &vals![org_scope, old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO audit_log
                   (outbox_event_id, actor_kind, actor_label, action, scope, detail, created_at)
                 VALUES ('ev-legacy-dlq', 'system', 'sys', 'topology.outbox.dead_lettered', ?1, '{}', ?2)",
                &vals![org_scope, old],
            )
            .await
            .unwrap();

        // Dead-letter `ev-corrupt-dlq` via the production materializer.
        let (materialized, _) = db
            .materialize_topology_events_with_delivery_ids()
            .await
            .unwrap();
        assert_eq!(materialized, 0);

        let dlq_stamp: i64 = db
            .backend
            .query_opt(
                "SELECT materialized_at FROM topology_event_outbox WHERE event_id = 'ev-corrupt-dlq'",
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert!(
            dlq_stamp < 0,
            "dead-lettered row must carry negative sentinel"
        );

        // Pruning far into the future must remove ONLY `ev-normal-old` and keep both DLQ rows.
        let pruned = db
            .prune_materialized_topology_outbox(i64::MAX / 2, 100)
            .await
            .unwrap();
        assert_eq!(pruned, 1);

        let surviving: Vec<String> = db
            .backend
            .query(
                "SELECT event_id FROM topology_event_outbox ORDER BY event_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving, vec!["ev-corrupt-dlq", "ev-legacy-dlq"]);
    }

    #[tokio::test]
    async fn prune_expired_tokens_and_refresh_families_respects_skew_and_fk_order() {
        let db = setup_db().await;
        let now = 50_000_000_i64;
        let skew = RETENTION_CLOCK_SKEW_GRACE_SECS;
        let dead_ts = now - skew - 10;
        let in_skew_ts = now - 10;
        let future_ts = now + 86_400;
        let user_id = db
            .create_user("tok-prune@example.test", None)
            .await
            .unwrap();

        // Seed tokens:
        // 1. tok-revoked-old (dead past skew, has revoked family) -> prune family + token
        // 2. tok-revoked-skew (revoked inside skew) -> keep
        // 3. tok-expired-old (expired past skew) -> prune
        // 4. tok-live-with-family (live token + live family) -> keep both
        db.backend
            .execute(
                "INSERT INTO tokens
                   (id, hash, owner_kind, owner_id, scope_key, permissions, created_at,
                    expires_at, revoked_at, last_used_at, rotated_at)
                 VALUES
                   ('tok-revoked-old', 'h1', 'user', ?1, 'instance', '[]', ?2, ?4, ?2, NULL, NULL),
                   ('tok-revoked-skew', 'h2', 'user', ?1, 'instance', '[]', ?2, ?4, ?3, NULL, NULL),
                   ('tok-expired-old', 'h3', 'user', ?1, 'instance', '[]', ?2, ?2, NULL, NULL, NULL),
                   ('tok-live', 'h4', 'user', ?1, 'instance', '[]', ?3, ?4, NULL, NULL, NULL)",
                &vals![user_id, dead_ts, in_skew_ts, future_ts],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO refresh_token_families
                   (id, token_id, created_at, last_used_at, absolute_expires_at, revoked_at)
                 VALUES
                   ('fam-revoked-old', 'tok-revoked-old', ?1, ?1, ?3, ?1),
                   ('fam-revoked-skew', 'tok-revoked-skew', ?1, ?2, ?3, ?2),
                   ('fam-live', 'tok-live', ?2, ?2, ?3, NULL)",
                &vals![dead_ts, in_skew_ts, future_ts],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO refresh_tokens (hash, family_id, created_at, expires_at, consumed_at)
                 VALUES
                   ('rt-dead', 'fam-revoked-old', ?1, ?3, ?1),
                   ('rt-live-consumed', 'fam-live', ?2, ?3, ?2),
                   ('rt-live-active', 'fam-live', ?2, ?3, NULL)",
                &vals![dead_ts, in_skew_ts, future_ts],
            )
            .await
            .unwrap();

        let report = db
            .prune_retention_batch(now, &RetentionPrunePolicy::default())
            .await
            .unwrap();
        assert_eq!(report.refresh_token_families, 1);
        assert_eq!(report.tokens, 2);

        let surviving_tokens: Vec<String> = db
            .backend
            .query("SELECT id FROM tokens ORDER BY id", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving_tokens, vec!["tok-live", "tok-revoked-skew"]);

        let surviving_rt: Vec<String> = db
            .backend
            .query("SELECT hash FROM refresh_tokens ORDER BY hash", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving_rt, vec!["rt-live-active", "rt-live-consumed"]);
    }

    #[tokio::test]
    async fn prune_materialized_topology_outbox_with_deliveries_deletes_atomically() {
        let db = setup_db().await;
        let org_id = db.create_org("atomic-ob", "Atomic OB").await.unwrap();
        let webhook_id_1 = db
            .seed_webhook_for_test(
                org_id,
                "https://hooks.example.test/atomic-1",
                "native://atomic/webhook/v1",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &[],
            )
            .await
            .unwrap();
        let webhook_id_2 = db
            .seed_webhook_for_test(
                org_id,
                "https://hooks.example.test/atomic-2",
                "native://atomic/webhook/v2",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                &[],
            )
            .await
            .unwrap();
        let old = 1_000_000_i64;
        db.backend
            .execute(
                "INSERT INTO topology_event_outbox
                   (event_id, event_name, owner_scope_key, resource_kind, resource_stable_id,
                    actor_kind, actor_label, payload_json, occurred_at, materialized_at)
                 VALUES
                   ('ob-ready', 'registry.updated', 'instance', 'registry', 'r1', 'system', 'sys', '{}', ?1, ?1),
                   ('ob-mixed', 'registry.updated', 'instance', 'registry', 'r2', 'system', 'sys', '{}', ?1, ?1)",
                &vals![old],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO webhook_deliveries
                   (delivery_id, outbox_event_id, webhook_id, event, payload, status, attempts,
                    created_at, delivered_at, next_attempt_at)
                 VALUES
                   ('d-ready-1', 'ob-ready', ?1, 'registry.updated', '{}', 'delivered', 1, ?3, ?3, NULL),
                   ('d-ready-2', 'ob-ready', ?2, 'registry.updated', '{}', 'failed', 6, ?3, NULL, NULL),
                   ('d-mixed-done', 'ob-mixed', ?1, 'registry.updated', '{}', 'delivered', 1, ?3, ?3, NULL),
                   ('d-mixed-open', 'ob-mixed', ?2, 'registry.updated', '{}', 'pending', 1, ?3, NULL, ?4)",
                &vals![webhook_id_1, webhook_id_2, old, old + 60],
            )
            .await
            .unwrap();

        let (pruned_deliveries, pruned_outbox) = db
            .prune_materialized_topology_outbox_with_deliveries(old + 1, 100)
            .await
            .unwrap();
        assert_eq!(pruned_outbox, 1);
        assert_eq!(pruned_deliveries, 2);

        // Both `ob-ready` and its two terminal deliveries are gone; `ob-mixed` and both its deliveries remain.
        let surviving_deliveries: Vec<String> = db
            .backend
            .query(
                "SELECT delivery_id FROM webhook_deliveries ORDER BY delivery_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0).unwrap())
            .collect();
        assert_eq!(surviving_deliveries, vec!["d-mixed-done", "d-mixed-open"]);
    }

    #[tokio::test]
    async fn ctl4_reap_expired_topology_plans_marks_terminal_expired_and_blocks_apply() {
        let db = setup_db().await;
        let now = crate::db::unix_now();
        let expired_at = now - 60;
        let live_at = now + 3600;
        for (plan_id, expires_at, apply_key) in [
            ("plan-expired-open", expired_at, None),
            ("plan-expired-reserved", expired_at, Some("apply-key-1")),
            ("plan-live", live_at, None),
        ] {
            db.backend
                .execute(
                    "INSERT INTO topology_plans
                       (plan_id, plan_kind, actor_kind, actor_id, actor_label, scope,
                        input_versions_json, effects_json, warnings_json,
                        apply_idempotency_key, created_at, expires_at)
                     VALUES (?1, 'update_org', 'user', 1, 'op', 'instance',
                             '{}', '[]', '[]', ?2, ?3, ?4)",
                    &vals![plan_id, apply_key, now - 120, expires_at],
                )
                .await
                .unwrap();
        }

        let reaped = db.reap_expired_topology_plans(now, 100).await.unwrap();
        assert_eq!(reaped, 2);
        assert_eq!(
            db.topology_plan("plan-expired-open")
                .await
                .unwrap()
                .unwrap()
                .expired_at,
            Some(now)
        );
        assert_eq!(
            db.topology_plan("plan-expired-reserved")
                .await
                .unwrap()
                .unwrap()
                .expired_at,
            Some(now)
        );
        assert_eq!(
            db.topology_plan("plan-live")
                .await
                .unwrap()
                .unwrap()
                .expired_at,
            None
        );

        // Both reserve and complete refuse terminal expired plans.
        assert!(
            db.begin_topology_plan_apply("plan-expired-open", "late-key")
                .await
                .is_err()
        );
        assert!(
            db.complete_topology_plan_apply("plan-expired-reserved", "apply-key-1", "{}", now)
                .await
                .is_err()
        );

        // Retention pruning deletes only terminal unreserved expired plans.
        let pruned = db.prune_expired_topology_plans(now + 1, 100).await.unwrap();
        assert_eq!(pruned, 1);
        assert!(
            db.topology_plan("plan-expired-open")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.topology_plan("plan-expired-reserved")
                .await
                .unwrap()
                .is_some()
        );
        assert!(db.topology_plan("plan-live").await.unwrap().is_some());
    }
}
