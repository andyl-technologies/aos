//! Placement-scoped object deletion job claiming, retries, receipts, and abandonment.

use anyhow::{Context, Result, bail};

use crate::backend::{CheckedStatement, Statement};
use crate::db::Database;
use crate::value::Row;

use super::types::{
    CacheGcLeakRecord, CacheLocationQuotaChargeRecord, DeletionAttempt, ObjectDeletionJobRecord,
    RecordObjectDeletionAttemptResponse, staged_store_closure, validate_stable_key,
};

/// Maximum duration a claimed physical-deletion job may stay `running` without
/// recording a backend response before a peer controller may reclaim its lease.
pub const CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS: i64 = 300;

/// Deployment clock-skew bound assumed between Hub workers and storage providers.
pub const CACHE_GC_CLOCK_SKEW_SECS: i64 = 5;

/// Maximum time an already-dispatched backend DELETE request may still arrive at
/// the storage provider after dispatch or worker crash.
pub const CACHE_GC_DELETE_ARRIVAL_BOUND_SECS: i64 = 60;

/// Total settlement wait (`arrival bound + clock skew`) required before an
/// unanswered or ambiguous delete request can no longer land at the provider.
pub const CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS: i64 =
    CACHE_GC_DELETE_ARRIVAL_BOUND_SECS + CACHE_GC_CLOCK_SKEW_SECS;

impl Database {
    /// Claims one due deletion job after checking dependency and NAR refcount safety.
    ///
    /// Uses `request_id` as the worker lease owner and grants a standard
    /// [`CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS`] lease. Callers with an
    /// explicit worker identity should prefer
    /// [`Self::claim_cache_gc_deletion_job_owned`].
    ///
    /// # Errors
    ///
    /// Returns an error for a stale version, an exhausted/not-due job,
    /// unsatisfied dependencies, a live placement-scoped NAR reference, a
    /// legacy R2 job without a captured upload version, or database failure.
    pub async fn claim_cache_gc_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        request_id: &str,
        now: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        self.claim_cache_gc_deletion_job_owned(
            cache_id,
            job_id,
            expected_version,
            request_id,
            request_id,
            now.saturating_add(CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS),
            now,
        )
        .await
    }

    /// Claims one due deletion job under an explicit durable worker lease owner
    /// and monotonic `claim_epoch`.
    ///
    /// When reclaiming a previously timed-out attempt whose `requested` receipt
    /// is still open, `claim_epoch` advances to fence the previous owner while
    /// `attempt_count` and the durable `request_id` are preserved so crash
    /// reclaims neither burn retry attempts nor mint duplicate delete requests.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity or lease bounds, a stale version,
    /// an exhausted/not-due job, unsatisfied dependencies, a live placement-scoped
    /// NAR reference, a legacy R2 job without a captured upload version, or
    /// database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_cache_gc_deletion_job_owned(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        request_id: &str,
        lease_owner: &str,
        lease_expires_at: i64,
        now: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(job_id, "cache GC deletion job id")?;
        validate_stable_key(request_id, "cache GC deletion request id")?;
        validate_stable_key(lease_owner, "cache GC deletion lease owner")?;
        if lease_expires_at <= now {
            bail!("cache GC deletion lease deadline must be after claim time");
        }
        let settlement_expires_at = now.saturating_add(CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS);
        let open_receipt_request_id: Option<String> = self
            .backend
            .query_opt(
                "SELECT receipt.request_id
                 FROM object_deletion_attempt_receipts receipt
                 JOIN object_deletion_jobs job
                   ON job.cache_id = receipt.cache_id
                  AND job.job_id = receipt.job_id
                  AND job.attempt_count = receipt.attempt_number
                 WHERE receipt.cache_id = ?1
                   AND receipt.job_id = ?2
                   AND receipt.state = 'requested'
                 LIMIT 1",
                &vals![cache_id, job_id],
            )
            .await?
            .map(|row| row.get(0))
            .transpose()?;

        // Lock `cache_gc_state` first so deletion job claim serializes against
        // concurrent inventory scan begin and GC plan apply.
        let state_lock = CheckedStatement::row_lock(
            "cache_gc_state",
            "epoch",
            "cache_id = ?1",
            vals![cache_id],
            1,
        );
        let capacity = Statement::new(
            "UPDATE cache_gc_deletion_capacity SET running_count = running_count + 1
             WHERE cache_id = ?1
               AND running_count < (SELECT deletion_concurrency
                 FROM cache_gc_policies WHERE cache_id = ?1)",
            vals![cache_id],
        )
        .expecting(1);
        let claim_guards = format!(
            "WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
               AND state IN ('pending', 'failed', 'blocked')
               AND active_slot = 1 AND claim_epoch < max_claims
               AND NOT EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                 WHERE inventory.cache_id = ?1 AND inventory.state = 'building'
                   AND inventory.lease_expires_at > ?4)
               AND EXISTS (SELECT 1 FROM bindings binding
                 WHERE binding.id = object_deletion_jobs.binding_id
                   AND (binding.kind NOT IN ('deployment_r2', 'r2')
                     OR (object_deletion_jobs.expected_provider_version IS NOT NULL
                       AND length(object_deletion_jobs.expected_provider_version) > 0)))
               AND (next_attempt_at IS NULL OR next_attempt_at <= ?4)
               AND NOT EXISTS (SELECT 1 FROM cache_gc_action_jobs link
                 JOIN cache_gc_action_dependencies dependency
                   ON dependency.cache_id = link.cache_id
                  AND dependency.plan_id = link.plan_id
                  AND dependency.action_id = link.action_id
                 JOIN cache_gc_action_jobs prior_link
                   ON prior_link.cache_id = dependency.cache_id
                  AND prior_link.plan_id = dependency.plan_id
                  AND prior_link.action_id = dependency.prerequisite_action_id
                 JOIN object_deletion_jobs prior ON prior.job_id = prior_link.job_id
                  AND prior.cache_id = prior_link.cache_id
                 WHERE link.cache_id = ?1 AND link.job_id = ?2
                   AND prior.state <> 'succeeded')
               AND NOT EXISTS ({staged_roots}
                 SELECT 1 FROM retained
                 JOIN cache_objects staged_object ON staged_object.id = retained.cache_object_id
                 WHERE staged_object.narinfo_surface_object_id = object_deletion_jobs.surface_object_id
                    OR staged_object.nar_surface_object_id = object_deletion_jobs.surface_object_id)
               AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                 JOIN surface_objects target_obj
                   ON target_obj.id = object_deletion_jobs.surface_object_id
                  AND target_obj.cache_id = object_deletion_jobs.cache_id
                 WHERE ticket.cache_id = object_deletion_jobs.cache_id
                   AND ticket.object_key = target_obj.object_key
                   AND ticket.active_cache_slot = 1)
               AND (phase <> 'nar' OR NOT EXISTS (
                 SELECT 1 FROM cache_objects object
                 JOIN object_placements narinfo_presence
                   ON narinfo_presence.surface_object_id
                     = object.narinfo_surface_object_id
                  AND narinfo_presence.placement_id
                     = object_deletion_jobs.placement_id
                 WHERE object.cache_id = ?1
                   AND object.nar_surface_object_id
                     = object_deletion_jobs.surface_object_id
                   AND narinfo_presence.state <> 'missing'))
               AND (phase <> 'narinfo' OR NOT EXISTS (
                 SELECT 1 FROM cache_objects target
                 JOIN cache_object_references ref_edge
                   ON ref_edge.cache_id = target.cache_id
                  AND (ref_edge.referenced_cache_object_id = target.id
                    OR ref_edge.referenced_store_hash = target.store_hash)
                 JOIN cache_objects referrer
                   ON referrer.id = ref_edge.cache_object_id
                  AND referrer.cache_id = ref_edge.cache_id
                 WHERE target.cache_id = ?1
                   AND target.narinfo_surface_object_id
                     = object_deletion_jobs.surface_object_id
                   AND referrer.id <> target.id
                   AND (EXISTS (
                     SELECT 1 FROM object_placements ref_presence
                     WHERE ref_presence.cache_id = ?1
                       AND ref_presence.surface_object_id
                         = referrer.narinfo_surface_object_id
                       AND ref_presence.placement_id
                         = object_deletion_jobs.placement_id
                       AND ref_presence.state <> 'missing')
                     OR EXISTS (
                       SELECT 1 FROM object_deletion_jobs ref_job
                       WHERE ref_job.cache_id = ?1
                         AND ref_job.surface_object_id
                           = referrer.narinfo_surface_object_id
                         AND ref_job.placement_id
                           = object_deletion_jobs.placement_id
                         AND ref_job.active_slot = 1))))",
            staged_roots = staged_store_closure("?1", "?4"),
        );

        let (statement, receipt) = if let Some(existing_request_id) = open_receipt_request_id {
            let statement = Statement::new(
                format!(
                    "UPDATE object_deletion_jobs SET state = 'running',
                       claim_epoch = claim_epoch + 1,
                       lease_owner = ?5,
                       lease_expires_at = ?6,
                       next_attempt_at = NULL,
                       error_class = NULL, error = NULL, started_at = ?4,
                       finished_at = NULL,
                       resource_version = resource_version + 1
                     {claim_guards}
                       AND EXISTS (
                         SELECT 1 FROM object_deletion_attempt_receipts open_receipt
                         WHERE open_receipt.request_id = ?7
                           AND open_receipt.cache_id = ?1
                           AND open_receipt.job_id = ?2
                           AND open_receipt.attempt_number = object_deletion_jobs.attempt_count
                           AND open_receipt.state = 'requested'
                       )"
                ),
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    now,
                    lease_owner,
                    lease_expires_at,
                    existing_request_id
                ],
            )
            .expecting(1);
            let receipt = Statement::new(
                "UPDATE object_deletion_attempt_receipts
                 SET settlement_expires_at = CASE
                       WHEN settlement_expires_at IS NOT NULL AND settlement_expires_at >= ?4
                       THEN settlement_expires_at ELSE ?4 END,
                     settled_at = NULL
                 WHERE request_id = ?1 AND cache_id = ?2 AND job_id = ?3
                   AND state = 'requested'",
                vals![existing_request_id, cache_id, job_id, settlement_expires_at],
            )
            .expecting(1);
            (statement, receipt)
        } else {
            let statement = Statement::new(
                format!(
                    "UPDATE object_deletion_jobs SET state = 'running',
                       attempt_count = attempt_count + 1,
                       claim_epoch = claim_epoch + 1,
                       lease_owner = ?5,
                       lease_expires_at = ?6,
                       next_attempt_at = NULL,
                       error_class = NULL, error = NULL, started_at = ?4,
                       finished_at = NULL,
                       resource_version = resource_version + 1
                     {claim_guards}
                       AND attempt_count < max_attempts
                       AND NOT EXISTS (
                         SELECT 1 FROM object_deletion_attempt_receipts open_receipt
                         WHERE open_receipt.cache_id = ?1
                           AND open_receipt.job_id = ?2
                           AND open_receipt.attempt_number = object_deletion_jobs.attempt_count
                           AND open_receipt.state = 'requested'
                       )"
                ),
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    now,
                    lease_owner,
                    lease_expires_at
                ],
            )
            .expecting(1);
            let receipt = Statement::new(
                "INSERT INTO object_deletion_attempt_receipts
                 (request_id, cache_id, job_id, attempt_number, placement_id,
                  surface_object_id, object_key, expected_etag, expected_hash,
                  expected_size, expected_inventory_generation, binding_id,
                  binding_resource_version, delete_credential_generation,
                  state, requested_at, expected_provider_version,
                  settlement_expires_at, settled_at)
                 SELECT ?4, job.cache_id, job.job_id, job.attempt_count,
                        job.placement_id, job.surface_object_id, object.object_key,
                        job.expected_etag, job.expected_hash, job.expected_size,
                        job.expected_inventory_generation, job.binding_id,
                        job.binding_resource_version, job.delete_credential_generation,
                        'requested', ?5, job.expected_provider_version, ?6, NULL
                 FROM object_deletion_jobs job
                 JOIN surface_objects object ON object.id = job.surface_object_id
                   AND object.cache_id = job.cache_id
                 WHERE job.cache_id = ?1 AND job.job_id = ?2
                   AND job.resource_version = ?3 + 1 AND job.state = 'running'",
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    request_id,
                    now,
                    settlement_expires_at
                ],
            )
            .expecting(1);
            (statement, receipt)
        };
        let operation = Statement::new(
            "UPDATE topology_operations SET state = 'running',
               started_at = COALESCE(started_at, ?3),
               resource_version = resource_version + 1
             WHERE state IN ('pending', 'running')
               AND operation_id IN (SELECT link.operation_id
                 FROM cache_gc_operation_jobs link
                 JOIN object_deletion_jobs job ON job.job_id = link.job_id
                   AND job.cache_id = link.cache_id
                 WHERE link.cache_id = ?1 AND link.job_id = ?2
                   AND job.state = 'running')",
            vals![cache_id, job_id, now],
        )
        .unchecked();
        self.backend
            .checked_batch(&[state_lock, capacity, statement, receipt, operation])
            .await?;
        self.object_deletion_job(cache_id, job_id)
            .await?
            .context("claimed cache GC deletion job disappeared")
    }

    /// Renews a live deletion worker's lease under owner and `claim_epoch` CAS.
    ///
    /// # Errors
    ///
    /// Returns an error when ownership or `claim_epoch` changed, the lease has
    /// already expired, the new deadline regresses, or persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn heartbeat_cache_gc_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        lease_owner: &str,
        expected_claim_epoch: i64,
        now: i64,
        lease_expires_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(job_id, "cache GC deletion job id")?;
        validate_stable_key(lease_owner, "cache GC deletion lease owner")?;
        if expected_claim_epoch <= 0 || lease_expires_at <= now {
            bail!("cache GC deletion heartbeat is invalid");
        }
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE object_deletion_jobs
                 SET lease_expires_at = ?7,
                     resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                   AND state = 'running' AND active_slot = 1
                   AND lease_owner = ?4 AND claim_epoch = ?5
                   AND lease_expires_at IS NOT NULL
                   AND lease_expires_at > ?6
                   AND ?7 >= lease_expires_at",
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    lease_owner,
                    expected_claim_epoch,
                    now,
                    lease_expires_at
                ],
            )
            .expecting(1)])
            .await?;
        self.object_deletion_job(cache_id, job_id)
            .await?
            .context("heartbeated cache GC deletion job disappeared")
    }

    /// Records an exact successful physical deletion and confirmed bytes once.
    ///
    /// Callers holding a durable worker lease should prefer
    /// [`Self::succeed_cache_gc_deletion_job_owned`] so stale owners are fenced
    /// by `(lease_owner, claim_epoch)`.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/non-running job, changed placement evidence,
    /// or database failure.
    pub async fn succeed_cache_gc_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        request_id: &str,
        finished_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        self.succeed_cache_gc_deletion_job_inner(
            cache_id,
            job_id,
            expected_version,
            None,
            request_id,
            finished_at,
        )
        .await
    }

    /// Records a successful physical deletion fenced by durable worker
    /// `(lease_owner, expected_claim_epoch)`, discharging the location's quota
    /// charge once and settling its confirmed receipt.
    ///
    /// # Errors
    ///
    /// Returns an error when ownership or `claim_epoch` changed, the job is not
    /// running, placement evidence drifted, or database persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn succeed_cache_gc_deletion_job_owned(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        lease_owner: &str,
        expected_claim_epoch: i64,
        request_id: &str,
        finished_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(lease_owner, "cache GC deletion lease owner")?;
        if expected_claim_epoch <= 0 {
            bail!("cache GC deletion claim epoch is invalid");
        }
        self.succeed_cache_gc_deletion_job_inner(
            cache_id,
            job_id,
            expected_version,
            Some((lease_owner, expected_claim_epoch)),
            request_id,
            finished_at,
        )
        .await
    }

    async fn succeed_cache_gc_deletion_job_inner(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        expected_owner: Option<(&str, i64)>,
        request_id: &str,
        finished_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(job_id, "cache GC deletion job id")?;
        validate_stable_key(request_id, "cache GC deletion request id")?;
        if self
            .backend
            .query_opt(
                "SELECT 1 FROM object_deletion_jobs job
                 JOIN object_placements presence
                   ON presence.surface_object_id = job.surface_object_id
                  AND presence.placement_id = job.placement_id
                 JOIN object_deletion_attempt_receipts receipt
                   ON receipt.job_id = job.job_id AND receipt.cache_id = job.cache_id
                 WHERE job.cache_id = ?1 AND job.job_id = ?2
                   AND job.resource_version = ?3 + 1
                   AND job.state = 'succeeded' AND job.finished_at = ?4
                   AND presence.state = 'missing' AND presence.observed_at = ?4
                   AND receipt.request_id = ?5 AND receipt.state = 'finalized'
                   AND receipt.outcome IN ('deleted', 'not_found')
                   AND (CAST(?6 AS VARCHAR) IS NULL OR job.claim_epoch = ?7)",
                &vals![
                    cache_id,
                    job_id,
                    expected_version,
                    finished_at,
                    request_id,
                    expected_owner.map(|(owner, _)| owner),
                    expected_owner.map(|(_, epoch)| epoch)
                ],
            )
            .await?
            .is_some()
        {
            return self
                .object_deletion_job(cache_id, job_id)
                .await?
                .context("successful cache GC deletion job disappeared");
        }
        let expected_lease_owner = expected_owner.map(|(owner, _)| owner);
        let expected_claim_epoch = expected_owner.map(|(_, epoch)| epoch);
        // Update `org_usage` first so lock acquisition follows `hubRank`
        // (`org_usage` < `state` < guarded deletion job/receipt rows). All
        // predicates read the pre-update `running` job state, and any failure
        // in the checked updates below rolls back the entire batch atomically.
        // Discharge exact bytes from the per-location ledger when present,
        // falling back to `expected_size` for pre-migration objects.
        let statements = vec![
            Statement::new(
                "UPDATE org_usage
                 SET used_bytes = CASE
                       WHEN used_bytes > COALESCE(
                         (SELECT charge.charged_bytes
                          FROM object_deletion_jobs job
                          JOIN surface_objects so
                            ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                          JOIN cache_location_quota_charges charge
                            ON charge.cache_id = job.cache_id
                           AND charge.placement_id = job.placement_id
                           AND charge.object_key = so.object_key
                          WHERE job.cache_id = ?1 AND job.job_id = ?2),
                         (SELECT COALESCE(job.expected_size, 0)
                          FROM object_deletion_jobs job
                          WHERE job.cache_id = ?1 AND job.job_id = ?2),
                         0
                       )
                       THEN used_bytes - COALESCE(
                         (SELECT charge.charged_bytes
                          FROM object_deletion_jobs job
                          JOIN surface_objects so
                            ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                          JOIN cache_location_quota_charges charge
                            ON charge.cache_id = job.cache_id
                           AND charge.placement_id = job.placement_id
                           AND charge.object_key = so.object_key
                          WHERE job.cache_id = ?1 AND job.job_id = ?2),
                         (SELECT COALESCE(job.expected_size, 0)
                          FROM object_deletion_jobs job
                          WHERE job.cache_id = ?1 AND job.job_id = ?2),
                         0
                       )
                       ELSE 0
                     END,
                     object_count = CASE
                       WHEN NOT EXISTS (
                         SELECT 1 FROM object_deletion_jobs job
                         JOIN object_placements remaining
                           ON remaining.cache_id = job.cache_id
                          AND remaining.surface_object_id = job.surface_object_id
                         WHERE job.cache_id = ?1 AND job.job_id = ?2
                           AND remaining.placement_id <> job.placement_id
                           AND remaining.state <> 'missing'
                       ) AND object_count > 0
                       THEN object_count - 1
                       ELSE object_count
                     END,
                     updated_at = ?4
                 WHERE org_id = (
                   SELECT cache.org_id FROM binary_caches cache WHERE cache.id = ?1
                 )
                   AND EXISTS (
                     SELECT 1 FROM object_deletion_jobs job
                     WHERE job.cache_id = ?1 AND job.job_id = ?2
                       AND job.state = 'running'
                       AND job.active_slot = 1
                       AND job.resource_version = ?3
                       AND (CAST(?6 AS VARCHAR) IS NULL
                         OR (job.lease_owner = ?6 AND job.claim_epoch = ?7))
                   )
                   AND EXISTS (
                     SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.request_id = ?5 AND receipt.cache_id = ?1
                       AND receipt.job_id = ?2 AND receipt.state = 'responded'
                       AND receipt.outcome IN ('deleted', 'not_found')
                   )",
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    finished_at,
                    request_id,
                    expected_lease_owner,
                    expected_claim_epoch
                ],
            )
            .unchecked(),
            Statement::new(
                "UPDATE object_placements SET state = 'missing', observed_at = ?4, direct_upload_session_id = NULL
                 WHERE cache_id = ?1 AND state = 'deleting'
                   AND surface_object_id = (SELECT surface_object_id
                     FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2
                       AND state = 'running' AND resource_version = ?3
                       AND (CAST(?6 AS VARCHAR) IS NULL
                         OR (lease_owner = ?6 AND claim_epoch = ?7)))
                   AND placement_id = (SELECT placement_id
                     FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2)
                   AND observed_inventory_generation >= (SELECT expected_inventory_generation
                     FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2)
                   AND (observed_hash = (SELECT expected_hash FROM object_deletion_jobs
                         WHERE cache_id = ?1 AND job_id = ?2)
                     OR (observed_hash IS NULL AND (SELECT expected_hash
                         FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2) IS NULL))
                   AND (observed_size = (SELECT expected_size FROM object_deletion_jobs
                         WHERE cache_id = ?1 AND job_id = ?2)
                     OR (observed_size IS NULL AND (SELECT expected_size
                         FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2) IS NULL))
                   AND (etag = (SELECT expected_etag FROM object_deletion_jobs
                         WHERE cache_id = ?1 AND job_id = ?2)
                     OR (etag IS NULL AND (SELECT expected_etag
                         FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2) IS NULL))
                   AND COALESCE(provider_version, '') = COALESCE(
                     (SELECT expected_provider_version FROM object_deletion_jobs
                       WHERE cache_id = ?1 AND job_id = ?2), '')
                   AND EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.request_id = ?5 AND receipt.cache_id = ?1
                       AND receipt.job_id = ?2 AND receipt.state = 'responded'
                       AND COALESCE(receipt.expected_provider_version, '') = COALESCE(
                         (SELECT expected_provider_version FROM object_deletion_jobs
                           WHERE cache_id = ?1 AND job_id = ?2), '')
                       AND receipt.outcome IN ('deleted', 'not_found'))",
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    finished_at,
                    request_id,
                    expected_lease_owner,
                    expected_claim_epoch
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'succeeded',
                   active_slot = NULL,
                   lease_owner = NULL,
                   lease_expires_at = NULL,
                   confirmed_reclaimed_bytes = COALESCE(expected_size, 0),
                   finished_at = ?4, resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                   AND state = 'running' AND active_slot = 1
                   AND (CAST(?6 AS VARCHAR) IS NULL
                     OR (lease_owner = ?6 AND claim_epoch = ?7))
                   AND EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.surface_object_id = object_deletion_jobs.surface_object_id
                       AND presence.placement_id = object_deletion_jobs.placement_id
                       AND presence.state = 'missing' AND presence.observed_at = ?4)
                   AND EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.request_id = ?5 AND receipt.cache_id = ?1
                       AND receipt.job_id = ?2 AND receipt.state = 'responded'
                       AND receipt.outcome IN ('deleted', 'not_found'))",
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    finished_at,
                    request_id,
                    expected_lease_owner,
                    expected_claim_epoch
                ],
            )
            .expecting(1),
            Statement::new(
                "DELETE FROM cache_location_quota_charges
                 WHERE cache_id = ?1
                   AND placement_id = (
                     SELECT job.placement_id FROM object_deletion_jobs job
                     WHERE job.cache_id = ?1 AND job.job_id = ?2
                       AND job.state = 'succeeded' AND job.resource_version = ?3 + 1
                   )
                   AND object_key = (
                     SELECT so.object_key
                     FROM object_deletion_jobs job
                     JOIN surface_objects so
                       ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                     WHERE job.cache_id = ?1 AND job.job_id = ?2
                   )",
                vals![cache_id, job_id, expected_version],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM cache_gc_leaks
                 WHERE cache_id = ?1
                   AND placement_id = (
                     SELECT job.placement_id FROM object_deletion_jobs job
                     WHERE job.cache_id = ?1 AND job.job_id = ?2
                       AND job.state = 'succeeded' AND job.resource_version = ?3 + 1
                   )
                   AND object_key = (
                     SELECT so.object_key
                     FROM object_deletion_jobs job
                     JOIN surface_objects so
                       ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                     WHERE job.cache_id = ?1 AND job.job_id = ?2
                   )",
                vals![cache_id, job_id, expected_version],
            )
            .unchecked(),
            Statement::new(
                "UPDATE surface_placement_observations
                 SET completeness = 'partial',
                     observed_at = ?4,
                     observation_version = observation_version + 1
                 WHERE completeness = 'complete'
                   AND placement_id = (
                     SELECT job.placement_id
                     FROM object_deletion_jobs job
                     WHERE job.cache_id = ?1 AND job.job_id = ?2
                       AND job.phase = 'narinfo'
                       AND job.state = 'succeeded'
                       AND job.resource_version = ?3 + 1
                       AND job.finished_at = ?4
                   )",
                vals![cache_id, job_id, expected_version, finished_at],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_gc_deletion_capacity
                 SET running_count = running_count - 1
                 WHERE cache_id = ?1 AND running_count > 0
                   AND EXISTS (SELECT 1 FROM object_deletion_jobs
                     WHERE cache_id = ?1 AND job_id = ?2
                       AND state = 'succeeded' AND resource_version = ?3 + 1
                       AND finished_at = ?4)",
                vals![cache_id, job_id, expected_version, finished_at],
            )
            .expecting(1),
            Statement::new(
                "UPDATE object_deletion_attempt_receipts
                 SET state = 'finalized', finalized_at = ?4, settled_at = ?4
                 WHERE request_id = ?5 AND cache_id = ?1 AND job_id = ?2
                   AND state = 'responded'
                   AND outcome IN ('deleted', 'not_found')",
                vals![cache_id, job_id, expected_version, finished_at, request_id],
            )
            .expecting(1),
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'pending',
                   next_attempt_at = NULL, resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND state = 'blocked' AND active_slot = 1
                   AND attempt_count < max_attempts
                   AND error_class IS NULL
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_action_jobs link
                     JOIN cache_gc_action_dependencies dependency
                       ON dependency.cache_id = link.cache_id
                      AND dependency.plan_id = link.plan_id
                      AND dependency.action_id = link.action_id
                     JOIN cache_gc_action_jobs prior_link
                       ON prior_link.cache_id = dependency.cache_id
                      AND prior_link.plan_id = dependency.plan_id
                      AND prior_link.action_id = dependency.prerequisite_action_id
                     JOIN object_deletion_jobs prior
                       ON prior.job_id = prior_link.job_id
                      AND prior.cache_id = prior_link.cache_id
                     WHERE link.cache_id = ?1
                       AND link.job_id = object_deletion_jobs.job_id
                       AND prior.state <> 'succeeded')
                   AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                  JOIN surface_objects target_obj
                    ON target_obj.id = object_deletion_jobs.surface_object_id
                   AND target_obj.cache_id = object_deletion_jobs.cache_id
                  WHERE ticket.cache_id = object_deletion_jobs.cache_id
                    AND ticket.object_key = target_obj.object_key
                    AND ticket.active_cache_slot = 1)
                AND (phase <> 'nar' OR NOT EXISTS (
                     SELECT 1 FROM cache_objects object
                     JOIN object_placements narinfo_presence
                       ON narinfo_presence.surface_object_id
                         = object.narinfo_surface_object_id
                      AND narinfo_presence.placement_id
                         = object_deletion_jobs.placement_id
                     WHERE object.cache_id = ?1
                       AND object.nar_surface_object_id
                         = object_deletion_jobs.surface_object_id
                       AND narinfo_presence.state <> 'missing'))
                   AND (phase <> 'narinfo' OR NOT EXISTS (
                     SELECT 1 FROM cache_objects target
                     JOIN cache_object_references ref_edge
                       ON ref_edge.cache_id = target.cache_id
                      AND (ref_edge.referenced_cache_object_id = target.id
                        OR ref_edge.referenced_store_hash = target.store_hash)
                     JOIN cache_objects referrer
                       ON referrer.id = ref_edge.cache_object_id
                      AND referrer.cache_id = ref_edge.cache_id
                     WHERE target.cache_id = ?1
                       AND target.narinfo_surface_object_id
                         = object_deletion_jobs.surface_object_id
                       AND referrer.id <> target.id
                       AND (EXISTS (
                         SELECT 1 FROM object_placements ref_presence
                         WHERE ref_presence.cache_id = ?1
                           AND ref_presence.surface_object_id
                             = referrer.narinfo_surface_object_id
                           AND ref_presence.placement_id
                             = object_deletion_jobs.placement_id
                           AND ref_presence.state <> 'missing')
                         OR EXISTS (
                           SELECT 1 FROM object_deletion_jobs ref_job
                           WHERE ref_job.cache_id = ?1
                             AND ref_job.surface_object_id
                               = referrer.narinfo_surface_object_id
                             AND ref_job.placement_id
                               = object_deletion_jobs.placement_id
                             AND ref_job.active_slot = 1))))",
                vals![cache_id],
            )
            .unchecked(),
            Statement::new(
                "UPDATE topology_operations SET
                   progress_current = (SELECT COUNT(DISTINCT link.job_id)
                     FROM cache_gc_operation_jobs link
                     JOIN object_deletion_jobs job ON job.job_id = link.job_id
                       AND job.cache_id = link.cache_id
                     WHERE link.operation_id = topology_operations.operation_id
                       AND job.state IN ('succeeded', 'abandoned')),
                   state = CASE WHEN NOT EXISTS (SELECT 1
                     FROM cache_gc_operation_jobs link
                     JOIN object_deletion_jobs job ON job.job_id = link.job_id
                       AND job.cache_id = link.cache_id
                     WHERE link.operation_id = topology_operations.operation_id
                       AND job.active_slot = 1)
                     THEN CASE WHEN EXISTS (SELECT 1
                       FROM cache_gc_operation_jobs link
                       JOIN object_deletion_jobs job ON job.job_id = link.job_id
                         AND job.cache_id = link.cache_id
                       WHERE link.operation_id = topology_operations.operation_id
                         AND job.state = 'abandoned')
                       THEN 'failed' ELSE 'succeeded' END
                     ELSE 'running' END,
                   error = CASE WHEN NOT EXISTS (SELECT 1
                     FROM cache_gc_operation_jobs link
                     JOIN object_deletion_jobs job ON job.job_id = link.job_id
                       AND job.cache_id = link.cache_id
                     WHERE link.operation_id = topology_operations.operation_id
                       AND job.active_slot = 1)
                     AND EXISTS (SELECT 1
                       FROM cache_gc_operation_jobs link
                       JOIN object_deletion_jobs job ON job.job_id = link.job_id
                         AND job.cache_id = link.cache_id
                       WHERE link.operation_id = topology_operations.operation_id
                         AND job.state = 'abandoned')
                     THEN 'one or more physical deletions were abandoned'
                     ELSE NULL END,
                   started_at = COALESCE(started_at, ?3),
                   finished_at = CASE WHEN NOT EXISTS (
                     SELECT 1 FROM cache_gc_operation_jobs link
                     JOIN object_deletion_jobs job ON job.job_id = link.job_id
                       AND job.cache_id = link.cache_id
                     WHERE link.operation_id = topology_operations.operation_id
                       AND job.active_slot = 1) THEN ?3 ELSE finished_at END,
                   resource_version = resource_version + 1
                 WHERE operation_id IN (
                   SELECT operation_id FROM cache_gc_operation_jobs
                   WHERE cache_id = ?1 AND job_id = ?2)",
                vals![cache_id, job_id, finished_at],
            )
            .unchecked(),
        ];
        self.backend.checked_batch(&statements).await?;
        self.object_deletion_job(cache_id, job_id)
            .await?
            .context("successful cache GC deletion job disappeared")
    }

    /// Records a retryable deletion failure without changing presence evidence.
    ///
    /// Callers holding a durable worker lease should prefer
    /// [`Self::fail_cache_gc_deletion_job_owned`] so stale owners are fenced by
    /// `(lease_owner, claim_epoch)`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid error data, a stale/non-running job, or
    /// database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn fail_cache_gc_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        request_id: &str,
        error_class: &str,
        error: &str,
        next_attempt_at: i64,
        failed_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        self.fail_cache_gc_deletion_job_inner(
            cache_id,
            job_id,
            expected_version,
            None,
            request_id,
            error_class,
            error,
            next_attempt_at,
            failed_at,
        )
        .await
    }

    /// Records a deletion failure fenced by durable worker `(lease_owner,
    /// expected_claim_epoch)`, extending the receipt settlement window for
    /// `backend_error` outcomes and writing a durable `cache_gc_leaks` row on
    /// retry exhaustion.
    ///
    /// # Errors
    ///
    /// Returns an error when ownership or `claim_epoch` changed, error metadata
    /// is empty, the job is not running, or database persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn fail_cache_gc_deletion_job_owned(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        lease_owner: &str,
        expected_claim_epoch: i64,
        request_id: &str,
        error_class: &str,
        error: &str,
        next_attempt_at: i64,
        failed_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(lease_owner, "cache GC deletion lease owner")?;
        if expected_claim_epoch <= 0 {
            bail!("cache GC deletion claim epoch is invalid");
        }
        self.fail_cache_gc_deletion_job_inner(
            cache_id,
            job_id,
            expected_version,
            Some((lease_owner, expected_claim_epoch)),
            request_id,
            error_class,
            error,
            next_attempt_at,
            failed_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fail_cache_gc_deletion_job_inner(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        expected_owner: Option<(&str, i64)>,
        request_id: &str,
        error_class: &str,
        error: &str,
        next_attempt_at: i64,
        failed_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(job_id, "cache GC deletion job id")?;
        validate_stable_key(request_id, "cache GC deletion request id")?;
        if error_class.trim().is_empty() || error.trim().is_empty() {
            bail!("cache GC deletion failure requires a class and detail");
        }
        let expected_lease_owner = expected_owner.map(|(owner, _)| owner);
        let expected_claim_epoch = expected_owner.map(|(_, epoch)| epoch);
        if self
            .backend
            .query_opt(
                "SELECT 1 FROM object_deletion_jobs job
                 JOIN object_deletion_attempt_receipts receipt
                   ON receipt.job_id = job.job_id AND receipt.cache_id = job.cache_id
                 WHERE job.cache_id = ?1 AND job.job_id = ?2
                   AND job.resource_version = ?3 + 1
                   AND job.state IN ('failed', 'blocked')
                   AND receipt.request_id = ?4 AND receipt.state = 'finalized'
                   AND receipt.outcome IN ('precondition_failed', 'backend_error')
                   AND (CAST(?5 AS VARCHAR) IS NULL OR job.claim_epoch = ?6)",
                &vals![
                    cache_id,
                    job_id,
                    expected_version,
                    request_id,
                    expected_lease_owner,
                    expected_claim_epoch
                ],
            )
            .await?
            .is_some()
        {
            return self
                .object_deletion_job(cache_id, job_id)
                .await?
                .context("failed cache GC deletion job disappeared");
        }
        let settlement_expires_at = failed_at.saturating_add(CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS);
        let statement = Statement::new(
            "UPDATE object_deletion_jobs SET
               state = CASE WHEN attempt_count >= max_attempts
                 THEN 'blocked' ELSE 'failed' END,
               lease_owner = NULL,
               lease_expires_at = NULL,
               next_attempt_at = CASE WHEN attempt_count >= max_attempts
                 THEN NULL ELSE ?5 END,
               error_class = ?6, error = ?7,
               finished_at = ?8, resource_version = resource_version + 1
             WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
               AND state = 'running' AND active_slot = 1
               AND (CAST(?9 AS VARCHAR) IS NULL
                 OR (lease_owner = ?9 AND claim_epoch = ?10))
               AND EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                 WHERE receipt.request_id = ?4 AND receipt.cache_id = ?1
                   AND receipt.job_id = ?2 AND receipt.state = 'responded'
                   AND receipt.outcome IN ('precondition_failed', 'backend_error')
                   AND receipt.error_class = ?6 AND receipt.response_detail = ?7)",
            vals![
                cache_id,
                job_id,
                expected_version,
                request_id,
                next_attempt_at,
                error_class,
                error,
                failed_at,
                expected_lease_owner,
                expected_claim_epoch
            ],
        )
        .expecting(1);
        // Definitive `precondition_failed` answers from the provider are
        // settled immediately; ambiguous `backend_error` outcomes keep
        // `settled_at = NULL` until `settlement_expires_at` elapses (`CACHE-2`).
        let receipt = Statement::new(
            "UPDATE object_deletion_attempt_receipts
             SET state = 'finalized',
                 finalized_at = ?5,
                 settled_at = CASE WHEN outcome = 'precondition_failed' THEN ?5 ELSE NULL END,
                 settlement_expires_at = CASE
                   WHEN outcome = 'precondition_failed' THEN COALESCE(settlement_expires_at, ?5)
                   WHEN settlement_expires_at IS NOT NULL AND settlement_expires_at >= ?6
                     THEN settlement_expires_at
                   ELSE ?6 END
             WHERE request_id = ?4 AND cache_id = ?1 AND job_id = ?2
               AND state = 'responded'
               AND outcome IN ('precondition_failed', 'backend_error')",
            vals![
                cache_id,
                job_id,
                expected_version,
                request_id,
                failed_at,
                settlement_expires_at
            ],
        )
        .expecting(1);
        let record_leak = Statement::new(
            "INSERT INTO cache_gc_leaks
               (cache_id, placement_id, object_key, org_id, job_id,
                leaked_bytes, reason, recorded_at)
             SELECT job.cache_id, job.placement_id, so.object_key, cache.org_id,
                    job.job_id, COALESCE(job.expected_size, 0), 'retry_exhausted', ?3
             FROM object_deletion_jobs job
             JOIN surface_objects so
               ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
             JOIN binary_caches cache ON cache.id = job.cache_id
             WHERE job.cache_id = ?1 AND job.job_id = ?2
               AND job.state = 'blocked' AND job.attempt_count >= job.max_attempts
             ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
               org_id = excluded.org_id,
               job_id = excluded.job_id,
               leaked_bytes = excluded.leaked_bytes,
               reason = excluded.reason,
               recorded_at = excluded.recorded_at",
            vals![cache_id, job_id, failed_at],
        )
        .unchecked();
        let cascade_blocked = Statement::new(
            "UPDATE object_deletion_jobs SET state = 'blocked',
               error_class = 'dependency_blocked',
               error = 'a prerequisite deletion exhausted retries',
               next_attempt_at = NULL,
               resource_version = resource_version + 1
             WHERE cache_id = ?1 AND active_slot = 1
               AND state IN ('pending', 'failed', 'blocked')
               AND EXISTS (SELECT 1 FROM object_deletion_jobs failed_job
                 WHERE failed_job.cache_id = ?1 AND failed_job.job_id = ?2
                   AND failed_job.state = 'blocked')
               AND job_id IN (
                 WITH RECURSIVE blocked_actions(plan_id, action_id) AS (
                   SELECT dependency.plan_id, dependency.action_id
                   FROM cache_gc_action_jobs blocked_link
                   JOIN cache_gc_action_dependencies dependency
                     ON dependency.cache_id = blocked_link.cache_id
                    AND dependency.plan_id = blocked_link.plan_id
                    AND dependency.prerequisite_action_id = blocked_link.action_id
                   WHERE blocked_link.cache_id = ?1
                     AND blocked_link.job_id = ?2
                   UNION
                   SELECT next_dep.plan_id, next_dep.action_id
                   FROM blocked_actions current_action
                   JOIN cache_gc_action_dependencies next_dep
                     ON next_dep.cache_id = ?1
                    AND next_dep.plan_id = current_action.plan_id
                    AND next_dep.prerequisite_action_id = current_action.action_id
                 )
                 SELECT dependent.job_id
                 FROM blocked_actions blocked
                 JOIN cache_gc_action_jobs dependent
                   ON dependent.cache_id = ?1
                  AND dependent.plan_id = blocked.plan_id
                  AND dependent.action_id = blocked.action_id
               )",
            vals![cache_id, job_id],
        )
        .unchecked();
        let operation = Statement::new(
            "UPDATE topology_operations SET state = 'failed', error = ?3,
               finished_at = ?4, resource_version = resource_version + 1
             WHERE operation_id IN (SELECT operation_id
               FROM cache_gc_operation_jobs WHERE cache_id = ?1 AND job_id = ?2)
               AND EXISTS (SELECT 1 FROM object_deletion_jobs
                 WHERE cache_id = ?1 AND job_id = ?2 AND state = 'blocked')
               AND state = 'running'",
            vals![cache_id, job_id, error, failed_at],
        )
        .unchecked();
        let capacity = Statement::new(
            "UPDATE cache_gc_deletion_capacity
             SET running_count = running_count - 1
             WHERE cache_id = ?1 AND running_count > 0
               AND EXISTS (SELECT 1 FROM object_deletion_jobs
                 WHERE cache_id = ?1 AND job_id = ?2
                   AND state IN ('failed', 'blocked')
                   AND resource_version = ?3 + 1 AND finished_at = ?4)",
            vals![cache_id, job_id, expected_version, failed_at],
        )
        .expecting(1);
        self.backend
            .checked_batch(&[
                statement,
                capacity,
                receipt,
                record_leak,
                cascade_blocked,
                operation,
            ])
            .await?;
        self.object_deletion_job(cache_id, job_id)
            .await?
            .context("failed cache GC deletion job disappeared")
    }

    /// Requeues a failed job without discarding its placement evidence.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/non-failed or exhausted job, or database
    /// failure.
    pub async fn retry_cache_gc_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        idempotency_key: &str,
        now: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(job_id, "cache GC deletion job id")?;
        if idempotency_key.is_empty() || idempotency_key.len() > 128 {
            bail!("cache GC retry idempotency key is invalid");
        }
        if let Some(existing) = self
            .backend
            .query_opt(
                "SELECT expected_resource_version FROM cache_gc_retry_requests
                 WHERE cache_id = ?1 AND job_id = ?2 AND idempotency_key = ?3",
                &vals![cache_id, job_id, idempotency_key],
            )
            .await?
        {
            if existing.get::<i64>(0)? != expected_version {
                bail!("cache GC retry idempotency key was reused with another version");
            }
            return self
                .object_deletion_job(cache_id, job_id)
                .await?
                .context("idempotently retried cache GC deletion job disappeared");
        }
        let statements = vec![
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'pending',
               next_attempt_at = ?4, error_class = NULL, error = NULL,
               finished_at = NULL, resource_version = resource_version + 1
             WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
               AND state = 'failed' AND active_slot = 1
               AND attempt_count < max_attempts",
                vals![cache_id, job_id, expected_version, now],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_retry_requests
             (cache_id, job_id, idempotency_key, expected_resource_version,
              resulting_resource_version, requested_at)
             SELECT ?1, ?2, ?3, ?4, ?4 + 1, ?5
             FROM object_deletion_jobs
             WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?4 + 1",
                vals![cache_id, job_id, idempotency_key, expected_version, now],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await?;
        self.object_deletion_job(cache_id, job_id)
            .await?
            .context("retried cache GC deletion job disappeared")
    }

    /// Applies a separately reviewed abandonment, records durable per-location
    /// leak entries, and cascades dependent deletion jobs to `abandoned`
    /// (clearing `active_slot`) so permanently blocked dependents cannot wedge
    /// future inventories.
    ///
    /// Supports abandoning live `running` jobs in addition to `pending`,
    /// `failed`, and `blocked` jobs: releasing capacity, clearing the lease,
    /// and setting a receipt settlement deadline on any open `requested`
    /// attempt so an in-flight delete must settle before inventory begins.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/terminal job or database failure.
    pub async fn abandon_cache_gc_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        abandoned_at: i64,
    ) -> Result<ObjectDeletionJobRecord> {
        self.abandon_cache_gc_deletion_job_inner(
            cache_id,
            job_id,
            expected_version,
            abandoned_at,
            None,
        )
        .await
    }

    /// Abandons a live cache-GC deletion job and atomically commits its
    /// reviewing control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale/terminal job, control-plan commit failure,
    /// or database failure.
    pub async fn abandon_cache_gc_deletion_job_with_plan(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        abandoned_at: i64,
        plan_commit: &crate::db::AtomicPlanCommit<'_>,
    ) -> Result<ObjectDeletionJobRecord> {
        self.abandon_cache_gc_deletion_job_inner(
            cache_id,
            job_id,
            expected_version,
            abandoned_at,
            Some(plan_commit),
        )
        .await
    }

    async fn abandon_cache_gc_deletion_job_inner(
        &self,
        cache_id: i64,
        job_id: &str,
        expected_version: i64,
        abandoned_at: i64,
        plan_commit: Option<&crate::db::AtomicPlanCommit<'_>>,
    ) -> Result<ObjectDeletionJobRecord> {
        validate_stable_key(job_id, "cache GC deletion job id")?;
        let current = self
            .object_deletion_job(cache_id, job_id)
            .await?
            .context("cache GC deletion job does not exist")?;
        let was_running = current.state == "running";
        let settlement_expires_at =
            abandoned_at.saturating_add(CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS);
        let mut statements = Vec::with_capacity(7);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.push(
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'abandoned',
               active_slot = NULL,
               lease_owner = NULL,
               lease_expires_at = NULL,
               leaked_bytes = COALESCE(expected_size, 0),
               next_attempt_at = NULL, finished_at = ?4,
               resource_version = resource_version + 1
             WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
               AND state IN ('pending', 'running', 'failed', 'blocked')
               AND active_slot = 1
               AND ((?5 = 1 AND state = 'running')
                 OR (?5 = 0 AND state <> 'running'))",
                vals![
                    cache_id,
                    job_id,
                    expected_version,
                    abandoned_at,
                    i64::from(was_running)
                ],
            )
            .expecting(1),
        );
        if was_running {
            statements.push(
                Statement::new(
                    "UPDATE cache_gc_deletion_capacity
                     SET running_count = running_count - 1
                     WHERE cache_id = ?1 AND running_count > 0
                       AND EXISTS (SELECT 1 FROM object_deletion_jobs
                         WHERE cache_id = ?1 AND job_id = ?2
                           AND state = 'abandoned'
                           AND resource_version = ?3 + 1)",
                    vals![cache_id, job_id, expected_version],
                )
                .expecting(1),
            );
        }
        statements.extend([
            Statement::new(
                "UPDATE object_deletion_attempt_receipts
                 SET state = 'finalized',
                     outcome = COALESCE(outcome, 'backend_error'),
                     error_class = CASE WHEN outcome IS NULL THEN 'abandoned' ELSE error_class END,
                     response_detail = CASE
                       WHEN outcome IS NULL THEN 'deletion job abandoned while request was in flight'
                       ELSE response_detail END,
                     responded_at = COALESCE(responded_at, ?3),
                     finalized_at = ?3,
                     settled_at = NULL,
                     settlement_expires_at = CASE
                       WHEN settlement_expires_at IS NOT NULL AND settlement_expires_at >= ?4
                         THEN settlement_expires_at
                       ELSE ?4 END
                 WHERE cache_id = ?1 AND job_id = ?2
                   AND state IN ('requested', 'responded')",
                vals![cache_id, job_id, abandoned_at, settlement_expires_at],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_gc_leaks
                   (cache_id, placement_id, object_key, org_id, job_id,
                    leaked_bytes, reason, recorded_at)
                 SELECT job.cache_id, job.placement_id, so.object_key,
                        COALESCE(cache.org_id, (
                          SELECT charge.org_id
                          FROM cache_location_quota_charges charge
                          WHERE charge.cache_id = job.cache_id
                            AND charge.placement_id = job.placement_id
                            AND charge.object_key = so.object_key
                        )),
                        job.job_id, job.leaked_bytes,
                        COALESCE(job.error_class, 'abandoned'), ?3
                 FROM object_deletion_jobs job
                 JOIN surface_objects so
                   ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                 JOIN binary_caches cache ON cache.id = job.cache_id
                 WHERE job.cache_id = ?1 AND job.job_id = ?2
                   AND job.state = 'abandoned'
                 ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                   org_id = excluded.org_id,
                   job_id = excluded.job_id,
                   leaked_bytes = excluded.leaked_bytes,
                   reason = excluded.reason,
                   recorded_at = excluded.recorded_at",
                vals![cache_id, job_id, abandoned_at],
            )
            .expecting(1),
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'abandoned',
                   active_slot = NULL,
                   lease_owner = NULL,
                   lease_expires_at = NULL,
                   leaked_bytes = COALESCE(expected_size, 0),
                   error_class = 'dependency_abandoned',
                   error = 'a prerequisite deletion was abandoned',
                   next_attempt_at = NULL,
                   finished_at = ?3,
                   resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND active_slot = 1
                   AND state IN ('pending', 'failed', 'blocked')
                   AND job_id IN (
                     WITH RECURSIVE blocked_actions(plan_id, action_id) AS (
                       SELECT dependency.plan_id, dependency.action_id
                       FROM cache_gc_action_jobs abandoned_link
                       JOIN cache_gc_action_dependencies dependency
                         ON dependency.cache_id = abandoned_link.cache_id
                        AND dependency.plan_id = abandoned_link.plan_id
                        AND dependency.prerequisite_action_id = abandoned_link.action_id
                       WHERE abandoned_link.cache_id = ?1
                         AND abandoned_link.job_id = ?2
                       UNION
                       SELECT next_dep.plan_id, next_dep.action_id
                       FROM blocked_actions current_action
                       JOIN cache_gc_action_dependencies next_dep
                         ON next_dep.cache_id = ?1
                        AND next_dep.plan_id = current_action.plan_id
                        AND next_dep.prerequisite_action_id = current_action.action_id
                     )
                     SELECT dependent.job_id
                     FROM blocked_actions blocked
                     JOIN cache_gc_action_jobs dependent
                       ON dependent.cache_id = ?1
                      AND dependent.plan_id = blocked.plan_id
                      AND dependent.action_id = blocked.action_id
                   )",
                vals![cache_id, job_id, abandoned_at],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_gc_leaks
                   (cache_id, placement_id, object_key, org_id, job_id,
                    leaked_bytes, reason, recorded_at)
                 SELECT job.cache_id, job.placement_id, so.object_key, cache.org_id,
                        job.job_id, job.leaked_bytes,
                        COALESCE(job.error_class, 'dependency_abandoned'), ?3
                 FROM object_deletion_jobs job
                 JOIN surface_objects so
                   ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                 JOIN binary_caches cache ON cache.id = job.cache_id
                 WHERE job.cache_id = ?1 AND job.state = 'abandoned'
                   AND job.finished_at = ?3
                   AND job.error_class = 'dependency_abandoned'
                   AND job.job_id IN (
                     WITH RECURSIVE blocked_actions(plan_id, action_id) AS (
                       SELECT dependency.plan_id, dependency.action_id
                       FROM cache_gc_action_jobs abandoned_link
                       JOIN cache_gc_action_dependencies dependency
                         ON dependency.cache_id = abandoned_link.cache_id
                        AND dependency.plan_id = abandoned_link.plan_id
                        AND dependency.prerequisite_action_id = abandoned_link.action_id
                       WHERE abandoned_link.cache_id = ?1
                         AND abandoned_link.job_id = ?2
                       UNION
                       SELECT next_dep.plan_id, next_dep.action_id
                       FROM blocked_actions current_action
                       JOIN cache_gc_action_dependencies next_dep
                         ON next_dep.cache_id = ?1
                        AND next_dep.plan_id = current_action.plan_id
                        AND next_dep.prerequisite_action_id = current_action.action_id
                     )
                     SELECT dependent.job_id
                     FROM blocked_actions blocked
                     JOIN cache_gc_action_jobs dependent
                       ON dependent.cache_id = ?1
                      AND dependent.plan_id = blocked.plan_id
                      AND dependent.action_id = blocked.action_id
                   )
                 ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                   org_id = excluded.org_id,
                   job_id = excluded.job_id,
                   leaked_bytes = excluded.leaked_bytes,
                   reason = excluded.reason,
                   recorded_at = excluded.recorded_at",
                vals![cache_id, job_id, abandoned_at],
            )
            .unchecked(),
            Statement::new(
                "UPDATE topology_operations SET
                   progress_current = (SELECT COUNT(DISTINCT link.job_id)
                     FROM cache_gc_operation_jobs link
                     JOIN object_deletion_jobs job ON job.job_id = link.job_id
                       AND job.cache_id = link.cache_id
                     WHERE link.operation_id = topology_operations.operation_id
                       AND job.state IN ('succeeded', 'abandoned')),
                   state = CASE
                     WHEN state IN ('failed', 'cancelled') THEN state
                     WHEN NOT EXISTS (
                       SELECT 1 FROM cache_gc_operation_jobs link
                       JOIN object_deletion_jobs job ON job.job_id = link.job_id
                         AND job.cache_id = link.cache_id
                       WHERE link.operation_id = topology_operations.operation_id
                         AND job.active_slot = 1) THEN 'failed'
                     ELSE 'running' END,
                   error = CASE
                     WHEN state IN ('failed', 'cancelled')
                       THEN COALESCE(error, 'one or more physical deletions were abandoned')
                     WHEN NOT EXISTS (
                       SELECT 1 FROM cache_gc_operation_jobs link
                       JOIN object_deletion_jobs job ON job.job_id = link.job_id
                         AND job.cache_id = link.cache_id
                       WHERE link.operation_id = topology_operations.operation_id
                         AND job.active_slot = 1)
                       THEN 'one or more physical deletions were abandoned'
                     ELSE error END,
                   started_at = COALESCE(started_at, ?3),
                   finished_at = CASE
                     WHEN state IN ('failed', 'cancelled') THEN COALESCE(finished_at, ?3)
                     WHEN NOT EXISTS (
                       SELECT 1 FROM cache_gc_operation_jobs link
                       JOIN object_deletion_jobs job ON job.job_id = link.job_id
                         AND job.cache_id = link.cache_id
                       WHERE link.operation_id = topology_operations.operation_id
                         AND job.active_slot = 1) THEN ?3
                     ELSE NULL END,
                   resource_version = resource_version + 1
                 WHERE operation_id IN (
                   SELECT operation_id FROM cache_gc_operation_jobs
                   WHERE cache_id = ?1 AND job_id = ?2)",
                vals![cache_id, job_id, abandoned_at],
            )
            .unchecked(),
        ]);
        self.backend.checked_batch(&statements).await?;
        let _ = self
            .abandon_blocked_cache_gc_dependents_scoped(Some(cache_id), abandoned_at, 1000)
            .await?;
        self.object_deletion_job(cache_id, job_id)
            .await?
            .context("abandoned cache GC deletion job disappeared")
    }

    /// Returns one placement-scoped deletion job.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn object_deletion_job(
        &self,
        cache_id: i64,
        job_id: &str,
    ) -> Result<Option<ObjectDeletionJobRecord>> {
        self.backend
            .query_opt(
                "SELECT job_id, cache_id, originating_operation_id,
                 surface_object_id, placement_id, phase, state, attempt_count,
                 max_attempts, next_attempt_at, error_class, error,
                 confirmed_reclaimed_bytes, leaked_bytes, resource_version,
                 expected_provider_version, lease_owner, lease_expires_at,
                 claim_epoch, max_claims
                 FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2",
                &vals![cache_id, job_id],
            )
            .await?
            .map(|row| row_to_object_deletion_job(&row))
            .transpose()
    }

    /// Returns one durable physical-deletion attempt receipt.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn object_deletion_attempt_receipt(
        &self,
        request_id: &str,
    ) -> Result<Option<DeletionAttempt>> {
        self.backend
            .query_opt(
                "SELECT request_id, cache_id, job_id, attempt_number,
                   placement_id, surface_object_id, object_key, expected_etag,
                   expected_hash, expected_size, expected_inventory_generation,
                   binding_id, binding_resource_version,
                   delete_credential_generation, state, outcome,
                   response_etag, response_hash, response_size,
                   error_class, response_detail, requested_at, responded_at,
                   finalized_at, expected_provider_version,
                   settlement_expires_at, settled_at
                 FROM object_deletion_attempt_receipts WHERE request_id = ?1",
                &vals![request_id],
            )
            .await?
            .map(|row| row_to_deletion_attempt(&row))
            .transpose()
    }

    /// Returns the current durable attempt for a running deletion job.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn current_object_deletion_attempt_receipt(
        &self,
        cache_id: i64,
        job_id: &str,
    ) -> Result<Option<DeletionAttempt>> {
        self.backend
            .query_opt(
                "SELECT receipt.request_id, receipt.cache_id, receipt.job_id,
                   receipt.attempt_number, receipt.placement_id,
                   receipt.surface_object_id, receipt.object_key,
                   receipt.expected_etag, receipt.expected_hash,
                   receipt.expected_size, receipt.expected_inventory_generation,
                   receipt.binding_id, receipt.binding_resource_version,
                   receipt.delete_credential_generation, receipt.state,
                   receipt.outcome, receipt.response_etag,
                   receipt.response_hash, receipt.response_size,
                   receipt.error_class, receipt.response_detail,
                   receipt.requested_at, receipt.responded_at, receipt.finalized_at,
                   receipt.expected_provider_version,
                   receipt.settlement_expires_at, receipt.settled_at
                 FROM object_deletion_attempt_receipts receipt
                 JOIN object_deletion_jobs job ON job.job_id = receipt.job_id
                   AND job.cache_id = receipt.cache_id
                   AND job.attempt_count = receipt.attempt_number
                 WHERE receipt.cache_id = ?1 AND receipt.job_id = ?2
                   AND job.state = 'running'",
                &vals![cache_id, job_id],
            )
            .await?
            .map(|row| row_to_deletion_attempt(&row))
            .transpose()
    }

    /// Lists due or crash-recoverable physical-deletion jobs globally.
    ///
    /// Running jobs sort first so a persisted backend response is finalized
    /// before new capacity is claimed.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_runnable_object_deletion_jobs(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<ObjectDeletionJobRecord>> {
        if !(1..=1000).contains(&limit) {
            bail!("physical-deletion job limit must be between 1 and 1000");
        }
        self.backend
            .query(
                "SELECT job_id, cache_id, originating_operation_id,
                   surface_object_id, placement_id, phase, state, attempt_count,
                   max_attempts, next_attempt_at, error_class, error,
                   confirmed_reclaimed_bytes, leaked_bytes, resource_version,
                   expected_provider_version, lease_owner, lease_expires_at,
                   claim_epoch, max_claims
                 FROM object_deletion_jobs
                 WHERE active_slot = 1 AND (
                   (state = 'running' AND EXISTS (
                     SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.cache_id = object_deletion_jobs.cache_id
                       AND receipt.job_id = object_deletion_jobs.job_id
                       AND receipt.attempt_number = object_deletion_jobs.attempt_count
                       AND receipt.state = 'responded'
                   )) OR (
                     state IN ('pending', 'failed', 'blocked')
                     AND claim_epoch < max_claims
                     AND (attempt_count < max_attempts OR EXISTS (
                       SELECT 1 FROM object_deletion_attempt_receipts open_receipt
                       WHERE open_receipt.cache_id = object_deletion_jobs.cache_id
                         AND open_receipt.job_id = object_deletion_jobs.job_id
                         AND open_receipt.attempt_number = object_deletion_jobs.attempt_count
                         AND open_receipt.state = 'requested'
                     ))
                     AND NOT EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                       WHERE inventory.cache_id = object_deletion_jobs.cache_id
                         AND inventory.state = 'building'
                         AND inventory.lease_expires_at > ?1)
                     AND EXISTS (SELECT 1 FROM bindings binding
                       WHERE binding.id = object_deletion_jobs.binding_id
                         AND (binding.kind NOT IN ('deployment_r2', 'r2')
                           OR (object_deletion_jobs.expected_provider_version IS NOT NULL
                             AND length(object_deletion_jobs.expected_provider_version) > 0)))
                     AND (next_attempt_at IS NULL OR next_attempt_at <= ?1)
                     AND NOT EXISTS (SELECT 1 FROM cache_gc_action_jobs link
                       JOIN cache_gc_action_dependencies dependency
                         ON dependency.cache_id = link.cache_id
                        AND dependency.plan_id = link.plan_id
                        AND dependency.action_id = link.action_id
                       JOIN cache_gc_action_jobs prior_link
                         ON prior_link.cache_id = dependency.cache_id
                        AND prior_link.plan_id = dependency.plan_id
                        AND prior_link.action_id = dependency.prerequisite_action_id
                       JOIN object_deletion_jobs prior
                         ON prior.job_id = prior_link.job_id
                        AND prior.cache_id = prior_link.cache_id
                       WHERE link.cache_id = object_deletion_jobs.cache_id
                         AND link.job_id = object_deletion_jobs.job_id
                         AND prior.state <> 'succeeded')
                     AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                  JOIN surface_objects target_obj
                    ON target_obj.id = object_deletion_jobs.surface_object_id
                   AND target_obj.cache_id = object_deletion_jobs.cache_id
                  WHERE ticket.cache_id = object_deletion_jobs.cache_id
                    AND ticket.object_key = target_obj.object_key
                    AND ticket.active_cache_slot = 1)
                AND (phase <> 'nar' OR NOT EXISTS (
                       SELECT 1 FROM cache_objects object
                       JOIN object_placements narinfo_presence
                         ON narinfo_presence.surface_object_id
                           = object.narinfo_surface_object_id
                        AND narinfo_presence.placement_id
                           = object_deletion_jobs.placement_id
                       WHERE object.cache_id = object_deletion_jobs.cache_id
                         AND object.nar_surface_object_id
                           = object_deletion_jobs.surface_object_id
                         AND narinfo_presence.state <> 'missing'))
                     AND (phase <> 'narinfo' OR NOT EXISTS (
                       SELECT 1 FROM cache_objects target
                       JOIN cache_object_references ref_edge
                         ON ref_edge.cache_id = target.cache_id
                        AND (ref_edge.referenced_cache_object_id = target.id
                          OR ref_edge.referenced_store_hash = target.store_hash)
                       JOIN cache_objects referrer
                         ON referrer.id = ref_edge.cache_object_id
                        AND referrer.cache_id = ref_edge.cache_id
                       WHERE target.cache_id = object_deletion_jobs.cache_id
                         AND target.narinfo_surface_object_id
                           = object_deletion_jobs.surface_object_id
                         AND referrer.id <> target.id
                         AND (EXISTS (
                           SELECT 1 FROM object_placements ref_presence
                           WHERE ref_presence.cache_id = object_deletion_jobs.cache_id
                             AND ref_presence.surface_object_id
                               = referrer.narinfo_surface_object_id
                             AND ref_presence.placement_id
                               = object_deletion_jobs.placement_id
                             AND ref_presence.state <> 'missing')
                           OR EXISTS (
                             SELECT 1 FROM object_deletion_jobs ref_job
                             WHERE ref_job.cache_id = object_deletion_jobs.cache_id
                               AND ref_job.surface_object_id
                                 = referrer.narinfo_surface_object_id
                               AND ref_job.placement_id
                                 = object_deletion_jobs.placement_id
                               AND ref_job.active_slot = 1))))))
                 ORDER BY CASE WHEN state = 'running' THEN 0 ELSE 1 END,
                   COALESCE(next_attempt_at, created_at), job_id
                 LIMIT ?2",
                &vals![now, limit],
            )
            .await?
            .iter()
            .map(row_to_object_deletion_job)
            .collect()
    }

    /// Persists one backend response before it may affect job or presence state.
    ///
    /// Exact retries are idempotent. A different response for the same request
    /// identity is rejected. Callers holding a durable worker lease should
    /// prefer [`Self::record_object_deletion_attempt_response_owned`].
    ///
    /// # Errors
    ///
    /// Returns an error for malformed outcomes, a missing/stale request, a
    /// conflicting replay, or database failure.
    pub async fn record_object_deletion_attempt_response(
        &self,
        input: &RecordObjectDeletionAttemptResponse,
    ) -> Result<DeletionAttempt> {
        self.record_object_deletion_attempt_response_inner(input, None)
            .await
    }

    /// Persists one backend response fenced by durable worker `(lease_owner,
    /// expected_claim_epoch)`.
    ///
    /// # Errors
    ///
    /// Returns an error when ownership or `claim_epoch` changed, the response
    /// is malformed, the request is missing, or a conflicting reply was
    /// already persisted.
    pub async fn record_object_deletion_attempt_response_owned(
        &self,
        input: &RecordObjectDeletionAttemptResponse,
        lease_owner: &str,
        expected_claim_epoch: i64,
    ) -> Result<DeletionAttempt> {
        validate_stable_key(lease_owner, "cache GC deletion lease owner")?;
        if expected_claim_epoch <= 0 {
            bail!("cache GC deletion claim epoch is invalid");
        }
        self.record_object_deletion_attempt_response_inner(
            input,
            Some((lease_owner, expected_claim_epoch)),
        )
        .await
    }

    async fn record_object_deletion_attempt_response_inner(
        &self,
        input: &RecordObjectDeletionAttemptResponse,
        expected_owner: Option<(&str, i64)>,
    ) -> Result<DeletionAttempt> {
        validate_stable_key(&input.request_id, "cache GC deletion request id")?;
        let success = matches!(input.outcome.as_str(), "deleted" | "not_found");
        let failure = matches!(
            input.outcome.as_str(),
            "precondition_failed" | "backend_error"
        );
        if (!success && !failure)
            || (success && (input.error_class.is_some() || input.response_detail.is_some()))
            || (failure
                && (input.error_class.as_deref().is_none_or(str::is_empty)
                    || input.response_detail.as_deref().is_none_or(str::is_empty)))
            || input.response_size.is_some_and(|size| size < 0)
        {
            bail!("physical-deletion backend response is invalid");
        }
        let current = self
            .object_deletion_attempt_receipt(&input.request_id)
            .await?
            .context("physical-deletion request does not exist")?;
        if current.cache_id != input.cache_id || current.job_id != input.job_id {
            bail!("physical-deletion response target does not match its request");
        }
        if current.state != "requested" {
            if current.outcome.as_deref() == Some(input.outcome.as_str())
                && current.response_etag == input.response_etag
                && current.response_hash == input.response_hash
                && current.response_size == input.response_size
                && current.error_class == input.error_class
                && current.response_detail == input.response_detail
            {
                return Ok(current);
            }
            bail!("physical-deletion request was already answered differently");
        }
        let expected_lease_owner = expected_owner.map(|(owner, _)| owner);
        let expected_claim_epoch = expected_owner.map(|(_, epoch)| epoch);
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE object_deletion_attempt_receipts
                 SET state = 'responded', outcome = ?4, response_etag = ?5,
                     response_hash = ?6, response_size = ?7, error_class = ?8,
                     response_detail = ?9, responded_at = ?10
                 WHERE request_id = ?1 AND cache_id = ?2 AND job_id = ?3
                   AND state = 'requested'
                   AND (CAST(?11 AS VARCHAR) IS NULL OR EXISTS (
                     SELECT 1 FROM object_deletion_jobs job
                     WHERE job.cache_id = ?2 AND job.job_id = ?3
                       AND job.state = 'running' AND job.active_slot = 1
                       AND job.lease_owner = ?11 AND job.claim_epoch = ?12
                   ))",
                vals![
                    input.request_id,
                    input.cache_id,
                    input.job_id,
                    input.outcome,
                    input.response_etag,
                    input.response_hash,
                    input.response_size,
                    input.error_class,
                    input.response_detail,
                    input.responded_at,
                    expected_lease_owner,
                    expected_claim_epoch
                ],
            )
            .expecting(1)])
            .await?;
        self.object_deletion_attempt_receipt(&input.request_id)
            .await?
            .context("recorded physical-deletion response disappeared")
    }

    /// Lists deletion jobs for a cache, optionally restricted to an operation.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_cache_gc_deletion_jobs_topology(
        &self,
        cache_id: i64,
        operation_id: Option<&str>,
    ) -> Result<Vec<ObjectDeletionJobRecord>> {
        let rows = if let Some(operation_id) = operation_id {
            self.backend
                .query(
                    "SELECT job.job_id, job.cache_id,
                       job.originating_operation_id, job.surface_object_id,
                       job.placement_id, job.phase, job.state,
                       job.attempt_count, job.max_attempts,
                       job.next_attempt_at, job.error_class, job.error,
                       job.confirmed_reclaimed_bytes, job.leaked_bytes,
                       job.resource_version, job.expected_provider_version,
                       job.lease_owner, job.lease_expires_at,
                       job.claim_epoch, job.max_claims
                     FROM cache_gc_operation_jobs link
                     JOIN object_deletion_jobs job ON job.job_id = link.job_id
                       AND job.cache_id = link.cache_id
                     WHERE link.cache_id = ?1 AND link.operation_id = ?2
                     ORDER BY job.created_at DESC, job.job_id",
                    &vals![cache_id, operation_id],
                )
                .await?
        } else {
            self.backend
                .query(
                    "SELECT job_id, cache_id, originating_operation_id,
                       surface_object_id, placement_id, phase, state,
                       attempt_count, max_attempts, next_attempt_at,
                       error_class, error, confirmed_reclaimed_bytes,
                       leaked_bytes, resource_version, expected_provider_version,
                       lease_owner, lease_expires_at, claim_epoch, max_claims
                     FROM object_deletion_jobs WHERE cache_id = ?1
                     ORDER BY created_at DESC, job_id",
                    &vals![cache_id],
                )
                .await?
        };
        rows.iter().map(row_to_object_deletion_job).collect()
    }

    /// Reclaims `running` deletion jobs whose explicit worker lease expired
    /// before any backend response was recorded.
    ///
    /// Stale jobs below `max_claims` return to `pending` without burning
    /// `attempt_count` and keep their open `requested` receipt so the next
    /// worker re-dispatches the same `request_id` under a higher `claim_epoch`
    /// (fencing the dead owner). Jobs that reached `max_claims` transition to
    /// `blocked`, finalize their receipt with a settlement deadline, record a
    /// durable leak entry, and fail their parent operation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or a selector query failure.
    pub async fn reclaim_stale_cache_gc_deletion_jobs(&self, now: i64, limit: i64) -> Result<u64> {
        if !(1..=1000).contains(&limit) {
            bail!("stale physical-deletion reclaim limit must be between 1 and 1000");
        }
        let stale_cutoff = now.saturating_sub(CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS);
        let candidates = self
            .backend
            .query(
                "SELECT job_id, cache_id, resource_version, attempt_count,
                        claim_epoch, max_claims
                 FROM object_deletion_jobs
                 WHERE state = 'running' AND active_slot = 1
                   AND (
                     (lease_expires_at IS NOT NULL AND lease_expires_at <= ?1)
                     OR (lease_expires_at IS NULL AND started_at IS NOT NULL AND started_at <= ?2)
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.cache_id = object_deletion_jobs.cache_id
                       AND receipt.job_id = object_deletion_jobs.job_id
                       AND receipt.attempt_number = object_deletion_jobs.attempt_count
                       AND receipt.state = 'responded'
                   )
                 ORDER BY COALESCE(lease_expires_at, started_at), job_id
                 LIMIT ?3",
                &vals![now, stale_cutoff, limit],
            )
            .await?;

        let settlement_expires_at = now.saturating_add(CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS);
        let mut reclaimed = 0_u64;
        for row in candidates {
            let job_id: String = row.get(0)?;
            let cache_id: i64 = row.get(1)?;
            let expected_version: i64 = row.get(2)?;
            let attempt_count: i64 = row.get(3)?;
            let claim_epoch: i64 = row.get(4)?;
            let max_claims: i64 = row.get(5)?;
            let claims_exhausted = claim_epoch >= max_claims;
            let statements = if claims_exhausted {
                vec![
                    Statement::new(
                        "UPDATE object_deletion_jobs
                         SET state = 'blocked',
                             lease_owner = NULL,
                             lease_expires_at = NULL,
                             next_attempt_at = NULL,
                             error_class = 'claim_limit_exceeded',
                             error = 'deletion worker claim limit exceeded after lease expiry',
                             started_at = NULL,
                             finished_at = ?4,
                             resource_version = resource_version + 1
                         WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                           AND state = 'running' AND active_slot = 1
                           AND claim_epoch >= max_claims
                           AND (
                             (lease_expires_at IS NOT NULL AND lease_expires_at <= ?4)
                             OR (lease_expires_at IS NULL AND started_at IS NOT NULL AND started_at <= ?5)
                           )
                           AND NOT EXISTS (
                             SELECT 1 FROM object_deletion_attempt_receipts receipt
                             WHERE receipt.cache_id = ?1 AND receipt.job_id = ?2
                               AND receipt.attempt_number = object_deletion_jobs.attempt_count
                               AND receipt.state = 'responded'
                           )",
                        vals![cache_id, job_id, expected_version, now, stale_cutoff],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE cache_gc_deletion_capacity
                         SET running_count = running_count - 1
                         WHERE cache_id = ?1 AND running_count > 0
                           AND EXISTS (
                             SELECT 1 FROM object_deletion_jobs
                             WHERE cache_id = ?1 AND job_id = ?2
                               AND resource_version = ?3 + 1
                               AND state = 'blocked'
                           )",
                        vals![cache_id, job_id, expected_version],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE object_deletion_attempt_receipts
                         SET state = 'finalized',
                             outcome = 'backend_error',
                             error_class = 'claim_limit_exceeded',
                             response_detail = 'deletion worker claim limit exceeded before response was recorded',
                             responded_at = ?4,
                             finalized_at = ?4,
                             settled_at = NULL,
                             settlement_expires_at = CASE
                               WHEN settlement_expires_at IS NOT NULL AND settlement_expires_at >= ?5
                                 THEN settlement_expires_at
                               ELSE ?5 END
                         WHERE cache_id = ?1 AND job_id = ?2 AND attempt_number = ?3
                           AND state = 'requested'",
                        vals![cache_id, job_id, attempt_count, now, settlement_expires_at],
                    )
                    .unchecked(),
                    Statement::new(
                        "INSERT INTO cache_gc_leaks
                           (cache_id, placement_id, object_key, org_id, job_id,
                            leaked_bytes, reason, recorded_at)
                         SELECT job.cache_id, job.placement_id, so.object_key, cache.org_id,
                                job.job_id, COALESCE(job.expected_size, 0),
                                'claim_limit_exceeded', ?3
                         FROM object_deletion_jobs job
                         JOIN surface_objects so
                           ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                         JOIN binary_caches cache ON cache.id = job.cache_id
                         WHERE job.cache_id = ?1 AND job.job_id = ?2
                           AND job.state = 'blocked'
                         ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                           org_id = excluded.org_id,
                           job_id = excluded.job_id,
                           leaked_bytes = excluded.leaked_bytes,
                           reason = excluded.reason,
                           recorded_at = excluded.recorded_at",
                        vals![cache_id, job_id, now],
                    )
                    .unchecked(),
                    Statement::new(
                        "UPDATE object_deletion_jobs SET state = 'blocked',
                           error_class = 'dependency_blocked',
                           error = 'a prerequisite deletion exhausted retries',
                           next_attempt_at = NULL,
                           resource_version = resource_version + 1
                         WHERE cache_id = ?1 AND active_slot = 1
                           AND state IN ('pending', 'failed', 'blocked')
                           AND EXISTS (SELECT 1 FROM object_deletion_jobs failed_job
                             WHERE failed_job.cache_id = ?1 AND failed_job.job_id = ?2
                               AND failed_job.state = 'blocked')
                           AND job_id IN (
                             WITH RECURSIVE blocked_actions(plan_id, action_id) AS (
                               SELECT dependency.plan_id, dependency.action_id
                               FROM cache_gc_action_jobs blocked_link
                               JOIN cache_gc_action_dependencies dependency
                                 ON dependency.cache_id = blocked_link.cache_id
                                AND dependency.plan_id = blocked_link.plan_id
                                AND dependency.prerequisite_action_id = blocked_link.action_id
                               WHERE blocked_link.cache_id = ?1
                                 AND blocked_link.job_id = ?2
                               UNION
                               SELECT next_dep.plan_id, next_dep.action_id
                               FROM blocked_actions current_action
                               JOIN cache_gc_action_dependencies next_dep
                                 ON next_dep.cache_id = ?1
                                AND next_dep.plan_id = current_action.plan_id
                                AND next_dep.prerequisite_action_id = current_action.action_id
                             )
                             SELECT dependent.job_id
                             FROM blocked_actions blocked
                             JOIN cache_gc_action_jobs dependent
                               ON dependent.cache_id = ?1
                              AND dependent.plan_id = blocked.plan_id
                              AND dependent.action_id = blocked.action_id
                           )",
                        vals![cache_id, job_id],
                    )
                    .unchecked(),
                    Statement::new(
                        "UPDATE topology_operations
                         SET state = 'failed',
                             error = 'deletion worker claim limit exceeded after lease expiry',
                             finished_at = ?3,
                             resource_version = resource_version + 1
                         WHERE operation_id IN (
                           SELECT operation_id FROM cache_gc_operation_jobs
                           WHERE cache_id = ?1 AND job_id = ?2
                         )
                           AND EXISTS (
                             SELECT 1 FROM object_deletion_jobs
                             WHERE cache_id = ?1 AND job_id = ?2 AND state = 'blocked'
                           )
                           AND state = 'running'",
                        vals![cache_id, job_id, now],
                    )
                    .unchecked(),
                ]
            } else {
                // Reclaim back to `pending` while keeping `attempt_count` and
                // the open `requested` receipt intact so the next worker reuses
                // the same `request_id` under a higher `claim_epoch` (`CACHE-7`).
                vec![
                    Statement::new(
                        "UPDATE object_deletion_jobs
                         SET state = 'pending',
                             lease_owner = NULL,
                             lease_expires_at = NULL,
                             next_attempt_at = ?4,
                             error_class = 'lease_expired',
                             error = 'deletion worker lease expired before completion',
                             started_at = NULL,
                             finished_at = NULL,
                             resource_version = resource_version + 1
                         WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                           AND state = 'running' AND active_slot = 1
                           AND claim_epoch < max_claims
                           AND (
                             (lease_expires_at IS NOT NULL AND lease_expires_at <= ?4)
                             OR (lease_expires_at IS NULL AND started_at IS NOT NULL AND started_at <= ?5)
                           )
                           AND NOT EXISTS (
                             SELECT 1 FROM object_deletion_attempt_receipts receipt
                             WHERE receipt.cache_id = ?1 AND receipt.job_id = ?2
                               AND receipt.attempt_number = object_deletion_jobs.attempt_count
                               AND receipt.state = 'responded'
                           )",
                        vals![cache_id, job_id, expected_version, now, stale_cutoff],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE cache_gc_deletion_capacity
                         SET running_count = running_count - 1
                         WHERE cache_id = ?1 AND running_count > 0
                           AND EXISTS (
                             SELECT 1 FROM object_deletion_jobs
                             WHERE cache_id = ?1 AND job_id = ?2
                               AND resource_version = ?3 + 1
                               AND state = 'pending'
                           )",
                        vals![cache_id, job_id, expected_version],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE object_deletion_attempt_receipts
                         SET settlement_expires_at = CASE
                               WHEN settlement_expires_at IS NOT NULL AND settlement_expires_at >= ?4
                                 THEN settlement_expires_at
                               ELSE ?4 END,
                             settled_at = NULL
                         WHERE cache_id = ?1 AND job_id = ?2 AND attempt_number = ?3
                           AND state = 'requested'",
                        vals![cache_id, job_id, attempt_count, settlement_expires_at],
                    )
                    .unchecked(),
                ]
            };
            if self.backend.checked_batch(&statements).await.is_ok() {
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        Ok(reclaimed)
    }

    /// Marks finalized deletion receipts whose provider arrival-bound settlement
    /// window has elapsed as durably settled (`CACHE-2`).
    ///
    /// A receipt is never settled while a running job still owns its attempt or
    /// while `settlement_expires_at > now`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or database failure.
    pub async fn settle_expired_object_deletion_receipts(
        &self,
        cache_filter: Option<i64>,
        now: i64,
        limit: i64,
    ) -> Result<u64> {
        if !(1..=1000).contains(&limit) {
            bail!("deletion receipt settlement limit must be between 1 and 1000");
        }
        let rows = self
            .backend
            .query(
                "SELECT receipt.request_id
                 FROM object_deletion_attempt_receipts receipt
                 WHERE receipt.state = 'finalized'
                   AND receipt.settled_at IS NULL
                   AND (receipt.settlement_expires_at IS NULL OR receipt.settlement_expires_at <= ?2)
                   AND (CAST(?1 AS BIGINT) IS NULL OR receipt.cache_id = ?1)
                   AND NOT EXISTS (
                     SELECT 1 FROM object_deletion_jobs job
                     WHERE job.cache_id = receipt.cache_id
                       AND job.job_id = receipt.job_id
                       AND job.state = 'running'
                       AND job.attempt_count = receipt.attempt_number
                   )
                 ORDER BY COALESCE(receipt.settlement_expires_at, receipt.finalized_at), receipt.request_id
                 LIMIT ?3",
                &vals![cache_filter, now, limit],
            )
            .await?;
        let mut settled = 0_u64;
        for row in rows {
            let request_id: String = row.get(0)?;
            let updated = self
                .backend
                .execute(
                    "UPDATE object_deletion_attempt_receipts
                     SET settled_at = ?2
                     WHERE request_id = ?1
                       AND state = 'finalized'
                       AND settled_at IS NULL
                       AND (settlement_expires_at IS NULL OR settlement_expires_at <= ?2)",
                    &vals![request_id, now],
                )
                .await?;
            settled = settled.saturating_add(updated);
        }
        Ok(settled)
    }

    /// Lists open per-location leak records for one binary cache (`CACHE-18`/`CACHE-26`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_cache_gc_leaks(&self, cache_id: i64) -> Result<Vec<CacheGcLeakRecord>> {
        self.backend
            .query(
                "SELECT cache_id, placement_id, object_key, org_id, job_id,
                        leaked_bytes, reason, recorded_at
                 FROM cache_gc_leaks
                 WHERE cache_id = ?1
                 ORDER BY placement_id, object_key",
                &vals![cache_id],
            )
            .await?
            .iter()
            .map(row_to_cache_gc_leak)
            .collect()
    }

    /// Returns one per-location committed quota charge record, if present.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_location_quota_charge(
        &self,
        cache_id: i64,
        placement_id: i64,
        object_key: &str,
    ) -> Result<Option<CacheLocationQuotaChargeRecord>> {
        self.backend
            .query_opt(
                "SELECT cache_id, placement_id, object_key, org_id,
                        charged_bytes, updated_at
                 FROM cache_location_quota_charges
                 WHERE cache_id = ?1 AND placement_id = ?2 AND object_key = ?3",
                &vals![cache_id, placement_id, object_key],
            )
            .await?
            .map(|row| row_to_cache_location_quota_charge(&row))
            .transpose()
    }

    /// Returns the total committed bytes across all per-location cache quota
    /// charge entries owned by `org_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed aggregate values.
    pub async fn cache_location_quota_total(&self, org_id: i64) -> Result<i64> {
        let row = self
            .backend
            .query_opt(
                "SELECT COALESCE(SUM(charged_bytes), 0)
                 FROM cache_location_quota_charges
                 WHERE org_id = ?1",
                &vals![org_id],
            )
            .await?
            .context("cache location quota total query returned no row")?;
        row.get(0)
    }

    /// Applies an operator write-off for one open leak record after confirming
    /// the target placement location is empty (`CACHE-18`/`CACHE-26`).
    ///
    /// Refuses unless `observed_empty` is `true`, an open leak record exists,
    /// no `present` object placement remains at the location, and no active
    /// write ticket or deletion job overlaps the key.
    ///
    /// # Errors
    ///
    /// Returns an error when `observed_empty` is `false`, the leak record is
    /// missing, the location is still present or fenced, or database failure
    /// occurs.
    pub async fn write_off_cache_gc_leak(
        &self,
        cache_id: i64,
        placement_id: i64,
        object_key: &str,
        observed_empty: bool,
        now: i64,
    ) -> Result<CacheGcLeakRecord> {
        if !observed_empty {
            bail!("cache GC leak write-off is refused unless the location is confirmed empty");
        }
        if cache_id <= 0 || placement_id <= 0 || object_key.is_empty() {
            bail!("cache GC leak write-off target is invalid");
        }
        let leak = self
            .backend
            .query_opt(
                "SELECT cache_id, placement_id, object_key, org_id, job_id,
                        leaked_bytes, reason, recorded_at
                 FROM cache_gc_leaks
                 WHERE cache_id = ?1 AND placement_id = ?2 AND object_key = ?3",
                &vals![cache_id, placement_id, object_key],
            )
            .await?
            .map(|row| row_to_cache_gc_leak(&row))
            .transpose()?
            .context("no open cache GC leak record exists for this location")?;

        // Update `org_usage` first per `hubRank`, discharging the exact
        // per-location ledger charge when present or falling back to
        // `leak.leaked_bytes`.
        let statements = vec![
            Statement::new(
                "UPDATE org_usage
                 SET used_bytes = CASE
                       WHEN used_bytes > COALESCE(
                         (SELECT charge.charged_bytes
                          FROM cache_location_quota_charges charge
                          WHERE charge.cache_id = ?1
                            AND charge.placement_id = ?2
                            AND charge.object_key = ?3),
                         (SELECT leak.leaked_bytes
                          FROM cache_gc_leaks leak
                          WHERE leak.cache_id = ?1
                            AND leak.placement_id = ?2
                            AND leak.object_key = ?3),
                         0
                       )
                       THEN used_bytes - COALESCE(
                         (SELECT charge.charged_bytes
                          FROM cache_location_quota_charges charge
                          WHERE charge.cache_id = ?1
                            AND charge.placement_id = ?2
                            AND charge.object_key = ?3),
                         (SELECT leak.leaked_bytes
                          FROM cache_gc_leaks leak
                          WHERE leak.cache_id = ?1
                            AND leak.placement_id = ?2
                            AND leak.object_key = ?3),
                         0
                       )
                       ELSE 0
                     END,
                     object_count = CASE
                       WHEN NOT EXISTS (
                         SELECT 1 FROM surface_objects so
                         JOIN object_placements remaining
                           ON remaining.cache_id = so.cache_id
                          AND remaining.surface_object_id = so.id
                         WHERE so.cache_id = ?1 AND so.object_key = ?3
                           AND remaining.placement_id <> ?2
                           AND remaining.state <> 'missing'
                       ) AND object_count > 0
                       THEN object_count - 1
                       ELSE object_count
                     END,
                     updated_at = ?4
                 WHERE org_id = (
                   SELECT leak.org_id FROM cache_gc_leaks leak
                   WHERE leak.cache_id = ?1
                     AND leak.placement_id = ?2
                     AND leak.object_key = ?3
                 )
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_objects so
                     JOIN object_placements presence
                       ON presence.cache_id = so.cache_id
                      AND presence.surface_object_id = so.id
                     WHERE so.cache_id = ?1
                       AND so.object_key = ?3
                       AND presence.placement_id = ?2
                       AND presence.state = 'present'
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_write_tickets ticket
                     WHERE ticket.cache_id = ?1
                       AND ticket.object_key = ?3
                       AND ticket.active_cache_slot = 1
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM object_deletion_jobs job
                     JOIN surface_objects so
                       ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                     WHERE job.cache_id = ?1
                       AND job.placement_id = ?2
                       AND so.object_key = ?3
                       AND job.active_slot = 1
                   )",
                vals![cache_id, placement_id, object_key, now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE object_placements
                 SET state = 'missing', observed_at = ?4, direct_upload_session_id = NULL
                 WHERE cache_id = ?1 AND placement_id = ?2
                   AND state = 'deleting'
                   AND surface_object_id IN (
                     SELECT id FROM surface_objects
                     WHERE cache_id = ?1 AND object_key = ?3
                   )",
                vals![cache_id, placement_id, object_key, now],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM cache_location_quota_charges
                 WHERE cache_id = ?1 AND placement_id = ?2 AND object_key = ?3",
                vals![cache_id, placement_id, object_key],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM cache_gc_leaks
                 WHERE cache_id = ?1 AND placement_id = ?2 AND object_key = ?3
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_objects so
                     JOIN object_placements presence
                       ON presence.cache_id = so.cache_id
                      AND presence.surface_object_id = so.id
                     WHERE so.cache_id = ?1
                       AND so.object_key = ?3
                       AND presence.placement_id = ?2
                       AND presence.state = 'present'
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_write_tickets ticket
                     WHERE ticket.cache_id = ?1
                       AND ticket.object_key = ?3
                       AND ticket.active_cache_slot = 1
                   )
                   AND NOT EXISTS (
                     SELECT 1 FROM object_deletion_jobs job
                     JOIN surface_objects so
                       ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                     WHERE job.cache_id = ?1
                       AND job.placement_id = ?2
                       AND so.object_key = ?3
                       AND job.active_slot = 1
                   )",
                vals![cache_id, placement_id, object_key],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await?;
        Ok(leak)
    }

    /// Cascades permanently exhausted or dead-prerequisite deletion jobs to
    /// `abandoned` (clearing `active_slot`) so they cannot permanently wedge
    /// future cache inventories.
    ///
    /// Iterates to a fixed point (bounded by `limit`) across both intra-plan
    /// (`cache_gc_action_dependencies`) and cross-plan referrer/sharer
    /// dependency edges on the same placement. Healthy `blocked` jobs waiting
    /// on live prerequisites with remaining attempts are never touched.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or database failure.
    pub async fn abandon_blocked_cache_gc_dependents(&self, now: i64, limit: i64) -> Result<u64> {
        self.abandon_blocked_cache_gc_dependents_scoped(None, now, limit)
            .await
    }

    async fn abandon_blocked_cache_gc_dependents_scoped(
        &self,
        cache_filter: Option<i64>,
        now: i64,
        limit: i64,
    ) -> Result<u64> {
        if !(1..=1000).contains(&limit) {
            bail!("blocked deletion cascade limit must be between 1 and 1000");
        }
        let mut abandoned = 0_u64;
        let max_abandoned = u64::try_from(limit).unwrap_or(1000);
        while abandoned < max_abandoned {
            let remaining = i64::try_from(max_abandoned - abandoned).unwrap_or(1);
            let candidates = self
                .backend
                .query(
                    "SELECT job.job_id, job.cache_id, job.resource_version,
                            job.attempt_count, job.max_attempts
                     FROM object_deletion_jobs job
                     WHERE job.active_slot = 1
                       AND job.state IN ('pending', 'failed', 'blocked')
                       AND (CAST(?1 AS BIGINT) IS NULL OR job.cache_id = ?1)
                       AND (
                         (job.state = 'blocked'
                           AND (job.attempt_count >= job.max_attempts
                             OR job.claim_epoch >= job.max_claims))
                         OR (job.state = 'blocked'
                           AND job.error_class IN ('dependency_abandoned', 'dependency_blocked', 'claim_limit_exceeded'))
                         OR EXISTS (
                           SELECT 1 FROM cache_gc_action_jobs link
                           JOIN cache_gc_action_dependencies dependency
                             ON dependency.cache_id = link.cache_id
                            AND dependency.plan_id = link.plan_id
                            AND dependency.action_id = link.action_id
                           JOIN cache_gc_action_jobs prior_link
                             ON prior_link.cache_id = dependency.cache_id
                            AND prior_link.plan_id = dependency.plan_id
                            AND prior_link.action_id = dependency.prerequisite_action_id
                           JOIN object_deletion_jobs prior
                             ON prior.job_id = prior_link.job_id
                            AND prior.cache_id = prior_link.cache_id
                           WHERE link.cache_id = job.cache_id
                             AND link.job_id = job.job_id
                             AND prior.state IN ('abandoned', 'cancelled')
                         )
                         OR (job.phase = 'narinfo' AND EXISTS (
                           SELECT 1 FROM cache_objects target
                           JOIN cache_object_references ref_edge
                             ON ref_edge.cache_id = target.cache_id
                            AND (ref_edge.referenced_cache_object_id = target.id
                              OR ref_edge.referenced_store_hash = target.store_hash)
                           JOIN cache_objects referrer
                             ON referrer.id = ref_edge.cache_object_id
                            AND referrer.cache_id = ref_edge.cache_id
                           JOIN object_placements ref_presence
                             ON ref_presence.cache_id = target.cache_id
                            AND ref_presence.surface_object_id = referrer.narinfo_surface_object_id
                            AND ref_presence.placement_id = job.placement_id
                            AND ref_presence.state <> 'missing'
                           WHERE target.cache_id = job.cache_id
                             AND target.narinfo_surface_object_id = job.surface_object_id
                             AND referrer.id <> target.id
                             AND EXISTS (
                               SELECT 1 FROM object_deletion_jobs dead_ref
                               WHERE dead_ref.cache_id = job.cache_id
                                 AND dead_ref.surface_object_id
                                   = referrer.narinfo_surface_object_id
                                 AND dead_ref.placement_id = job.placement_id
                                 AND dead_ref.state IN ('abandoned', 'cancelled')
                             )
                             AND NOT EXISTS (
                               SELECT 1 FROM object_deletion_jobs live_ref
                               WHERE live_ref.cache_id = job.cache_id
                                 AND live_ref.surface_object_id
                                   = referrer.narinfo_surface_object_id
                                 AND live_ref.placement_id = job.placement_id
                                 AND live_ref.active_slot = 1
                             )
                         ))
                         OR (job.phase = 'nar' AND EXISTS (
                           SELECT 1 FROM cache_objects sharer
                           JOIN object_placements sharer_presence
                             ON sharer_presence.cache_id = sharer.cache_id
                            AND sharer_presence.surface_object_id
                              = sharer.narinfo_surface_object_id
                            AND sharer_presence.placement_id = job.placement_id
                            AND sharer_presence.state <> 'missing'
                           WHERE sharer.cache_id = job.cache_id
                             AND sharer.nar_surface_object_id = job.surface_object_id
                             AND EXISTS (
                               SELECT 1 FROM object_deletion_jobs dead_sharer
                               WHERE dead_sharer.cache_id = job.cache_id
                                 AND dead_sharer.surface_object_id
                                   = sharer.narinfo_surface_object_id
                                 AND dead_sharer.placement_id = job.placement_id
                                 AND dead_sharer.state IN ('abandoned', 'cancelled')
                             )
                             AND NOT EXISTS (
                               SELECT 1 FROM object_deletion_jobs live_sharer
                               WHERE live_sharer.cache_id = job.cache_id
                                 AND live_sharer.surface_object_id
                                   = sharer.narinfo_surface_object_id
                                 AND live_sharer.placement_id = job.placement_id
                                 AND live_sharer.active_slot = 1
                             )
                         ))
                       )
                     ORDER BY job.created_at, job.job_id
                     LIMIT ?2",
                    &vals![cache_filter, remaining],
                )
                .await?;
            if candidates.is_empty() {
                break;
            }
            let mut progressed = false;
            for row in candidates {
                let job_id: String = row.get(0)?;
                let cache_id: i64 = row.get(1)?;
                let expected_version: i64 = row.get(2)?;
                let attempt_count: i64 = row.get(3)?;
                let max_attempts: i64 = row.get(4)?;
                let default_class = if attempt_count >= max_attempts {
                    "retry_exhausted"
                } else {
                    "dependency_abandoned"
                };
                let default_error = if attempt_count >= max_attempts {
                    "physical deletion exhausted retries"
                } else {
                    "a prerequisite deletion was abandoned or exhausted retries"
                };
                let statements = [
                    Statement::new(
                        "UPDATE object_deletion_jobs
                         SET state = 'abandoned',
                             active_slot = NULL,
                             lease_owner = NULL,
                             lease_expires_at = NULL,
                             leaked_bytes = COALESCE(expected_size, 0),
                             error_class = COALESCE(error_class, ?5),
                             error = COALESCE(error, ?6),
                             next_attempt_at = NULL,
                             finished_at = ?4,
                             resource_version = resource_version + 1
                         WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                           AND active_slot = 1
                           AND state IN ('pending', 'failed', 'blocked')",
                        vals![
                            cache_id,
                            job_id,
                            expected_version,
                            now,
                            default_class,
                            default_error
                        ],
                    )
                    .expecting(1),
                    Statement::new(
                        "INSERT INTO cache_gc_leaks
                           (cache_id, placement_id, object_key, org_id, job_id,
                            leaked_bytes, reason, recorded_at)
                         SELECT job.cache_id, job.placement_id, so.object_key, cache.org_id,
                                job.job_id, job.leaked_bytes,
                                COALESCE(job.error_class, ?4), ?3
                         FROM object_deletion_jobs job
                         JOIN surface_objects so
                           ON so.id = job.surface_object_id AND so.cache_id = job.cache_id
                         JOIN binary_caches cache ON cache.id = job.cache_id
                         WHERE job.cache_id = ?1 AND job.job_id = ?2
                           AND job.state = 'abandoned'
                         ON CONFLICT(cache_id, placement_id, object_key) DO UPDATE SET
                           org_id = excluded.org_id,
                           job_id = excluded.job_id,
                           leaked_bytes = excluded.leaked_bytes,
                           reason = excluded.reason,
                           recorded_at = excluded.recorded_at",
                        vals![cache_id, job_id, now, default_class],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE topology_operations SET
                           progress_current = (SELECT COUNT(DISTINCT link.job_id)
                             FROM cache_gc_operation_jobs link
                             JOIN object_deletion_jobs job ON job.job_id = link.job_id
                               AND job.cache_id = link.cache_id
                             WHERE link.operation_id = topology_operations.operation_id
                               AND job.state IN ('succeeded', 'abandoned')),
                           state = CASE
                             WHEN state IN ('failed', 'cancelled') THEN state
                             WHEN NOT EXISTS (
                               SELECT 1 FROM cache_gc_operation_jobs link
                               JOIN object_deletion_jobs job ON job.job_id = link.job_id
                                 AND job.cache_id = link.cache_id
                               WHERE link.operation_id = topology_operations.operation_id
                                 AND job.active_slot = 1) THEN 'failed'
                             ELSE 'running' END,
                           error = CASE
                             WHEN state IN ('failed', 'cancelled')
                               THEN COALESCE(error, 'one or more physical deletions were abandoned')
                             WHEN NOT EXISTS (
                               SELECT 1 FROM cache_gc_operation_jobs link
                               JOIN object_deletion_jobs job ON job.job_id = link.job_id
                                 AND job.cache_id = link.cache_id
                               WHERE link.operation_id = topology_operations.operation_id
                                 AND job.active_slot = 1)
                               THEN 'one or more physical deletions were abandoned'
                             ELSE error END,
                           started_at = COALESCE(started_at, ?3),
                           finished_at = CASE
                             WHEN state IN ('failed', 'cancelled') THEN COALESCE(finished_at, ?3)
                             WHEN NOT EXISTS (
                               SELECT 1 FROM cache_gc_operation_jobs link
                               JOIN object_deletion_jobs job ON job.job_id = link.job_id
                                 AND job.cache_id = link.cache_id
                               WHERE link.operation_id = topology_operations.operation_id
                                 AND job.active_slot = 1) THEN ?3
                             ELSE NULL END,
                           resource_version = resource_version + 1
                         WHERE operation_id IN (
                           SELECT operation_id FROM cache_gc_operation_jobs
                           WHERE cache_id = ?1 AND job_id = ?2)",
                        vals![cache_id, job_id, now],
                    )
                    .unchecked(),
                ];
                if self.backend.checked_batch(&statements).await.is_ok() {
                    abandoned = abandoned.saturating_add(1);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(abandoned)
    }

    /// Enqueues standard `phase = 'nar'` [`object_deletion_jobs`] rows for
    /// tracked orphan archives past their orphan grace period (`CACHE-25`).
    ///
    /// Enforces in SQL that each enqueued orphan archive has no active
    /// `.narinfo` sharer in `cache_objects`, no active or uncovered
    /// `cache_write_tickets` row on the key, no existing active deletion job on
    /// the location, and a valid delete credential revision on its binding.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity, missing GC state/policy, or
    /// database failure.
    pub async fn enqueue_cache_orphan_archive_deletion_jobs(
        &self,
        cache_id: i64,
        operation_id: &str,
        now: i64,
        grace_secs: Option<i64>,
        limit: usize,
    ) -> Result<Vec<String>> {
        validate_stable_key(operation_id, "cache orphan sweep operation id")?;
        if cache_id <= 0 || limit == 0 {
            return Ok(Vec::new());
        }
        let Some(state) = self.cache_gc_topology_state(cache_id).await? else {
            return Ok(Vec::new());
        };
        let Some(policy) = self.cache_gc_policy_topology(cache_id).await? else {
            return Ok(Vec::new());
        };
        let eligible = self
            .list_eligible_cache_orphan_archives(cache_id, now, grace_secs)
            .await?;
        if eligible.is_empty() {
            return Ok(Vec::new());
        }

        let mut created_job_ids = Vec::new();
        let partition_key = vec![0_u8; 32];
        for orphan in eligible.into_iter().take(limit) {
            let job_id = format!(
                "orphan-{}",
                super::types::digest_text(&format!(
                    "cache-orphan-job:{cache_id}:{}:{}:{}",
                    orphan.placement_id, orphan.object_key, state.inventory_generation
                ))
            );
            let expected_hash =
                (!orphan.observed_sha256.is_empty()).then_some(orphan.observed_sha256.as_str());
            let mut statements = vec![
                Statement::new(
                    "INSERT INTO topology_operations
                       (operation_id, operation_kind, authorization_scope_key,
                        control_permission, primary_target_kind, primary_target_stable_id,
                        primary_target_generation_key, primary_target_configuration_digest,
                        state, progress_current, progress_total, detail_json,
                        created_at, started_at, finished_at, resource_version)
                     SELECT ?1, 'cache_gc_orphan_sweep', COALESCE(cache.scope_key, 'instance'),
                            'cache.gc.execute', 'binary_cache', cache.stable_id,
                            cache.resource_version, '', 'running', 0, NULL, '{}',
                            ?3, ?3, NULL, 1
                     FROM binary_caches cache
                     WHERE cache.id = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM topology_operations existing
                         WHERE existing.operation_id = ?1
                       )",
                    vals![operation_id, cache_id, now],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO surface_objects
                       (cache_id, object_key, object_kind, partition_key,
                        content_hash, size, lifecycle_state, created_at, updated_at)
                     SELECT ?1, ?2, 'immutable', ?3, ?4, ?5, 'active', ?6, ?6
                     FROM binary_caches cache
                     WHERE cache.id = ?1
                       AND NOT EXISTS (
                         SELECT 1 FROM surface_objects existing
                         WHERE existing.cache_id = ?1 AND existing.object_key = ?2
                       )",
                    vals![
                        cache_id,
                        orphan.object_key.as_str(),
                        partition_key.clone(),
                        expected_hash,
                        orphan.observed_size,
                        now
                    ],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO object_deletion_jobs
                       (job_id, cache_id, originating_operation_id,
                        operation_target_kind, operation_target_stable_id,
                        surface_object_id, placement_id, phase,
                        expected_etag, expected_hash, expected_size,
                        expected_inventory_generation, binding_id,
                        binding_resource_version, delete_credential_purpose,
                        delete_credential_generation, state, active_slot,
                        attempt_count, max_attempts, next_attempt_at,
                        expected_provider_version, created_at)
                     SELECT ?1, ?2, ?3, 'binary_cache', cache.stable_id,
                            obj.id, placement.id, 'nar',
                            ?6, ?7, ?8, ?9, binding.id, binding.resource_version,
                            'delete', cred.generation, 'pending', 1,
                            0, ?10, ?11, ?12, ?11
                     FROM binary_caches cache
                     JOIN surface_objects obj
                       ON obj.cache_id = cache.id AND obj.object_key = ?4
                     JOIN surface_placements placement
                       ON placement.id = ?5 AND placement.cache_id = cache.id
                     JOIN bindings binding
                       ON binding.id = placement.binding_id
                     JOIN binding_credential_heads cred_head
                       ON cred_head.binding_id = binding.id
                      AND cred_head.purpose = 'delete'
                     JOIN binding_credential_revisions cred
                       ON cred.binding_id = binding.id
                      AND cred.purpose = 'delete'
                      AND cred.generation = cred_head.current_generation
                      AND cred.validation_state = 'valid'
                     WHERE cache.id = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_objects sharer
                         WHERE sharer.cache_id = ?2
                           AND sharer.nar_surface_object_id = obj.id
                           AND sharer.lifecycle_state = 'active'
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_write_tickets ticket
                         WHERE ticket.cache_id = ?2
                           AND ticket.object_key = ?4
                           AND (ticket.active_cache_slot = 1
                             OR (ticket.state = 'completed'
                               AND ticket.covered_inventory_generation IS NULL))
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM object_deletion_jobs active_job
                         WHERE active_job.surface_object_id = obj.id
                           AND active_job.placement_id = placement.id
                           AND active_job.active_slot = 1
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM object_deletion_jobs same_id
                         WHERE same_id.job_id = ?1
                       )",
                    vals![
                        job_id.as_str(),
                        cache_id,
                        operation_id,
                        orphan.object_key.as_str(),
                        orphan.placement_id,
                        orphan.etag.as_deref(),
                        expected_hash,
                        orphan.observed_size,
                        state.inventory_generation,
                        policy.retry_max_attempts,
                        now,
                        orphan.provider_version.as_deref()
                    ],
                )
                .expecting(1),
            ];
            // Also ensure `object_placements` records present evidence for the
            // orphan location if none exists yet so deletion completion can
            // transition presence to `missing` cleanly.
            statements.insert(
                2,
                Statement::new(
                    "INSERT INTO object_placements
                       (surface_object_id, cache_id, registry_id, placement_id,
                        state, observed_hash, observed_size, etag,
                        observed_inventory_generation, observed_at,
                        catalog_object_resource_version, provider_version)
                     SELECT obj.id, ?1, NULL, ?3, 'present', ?4, ?5, ?6, ?7, ?8,
                            obj.resource_version, ?9
                     FROM surface_objects obj
                     WHERE obj.cache_id = ?1 AND obj.object_key = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM object_placements existing
                         WHERE existing.surface_object_id = obj.id
                           AND existing.placement_id = ?3
                       )",
                    vals![
                        cache_id,
                        orphan.object_key.as_str(),
                        orphan.placement_id,
                        expected_hash,
                        orphan.observed_size,
                        orphan.etag.as_deref(),
                        state.inventory_generation,
                        now,
                        orphan.provider_version.as_deref()
                    ],
                )
                .unchecked(),
            );
            if self.backend.checked_batch(&statements).await.is_ok() {
                created_job_ids.push(job_id);
            }
        }
        Ok(created_job_ids)
    }

    /// Enqueues orphan-archive deletion jobs for every cache with destructive GC
    /// enabled (`CACHE-25`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn enqueue_due_cache_orphan_archive_sweeps(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<u64> {
        if limit == 0 {
            return Ok(0);
        }
        let cache_rows = self
            .backend
            .query(
                "SELECT cache_id FROM cache_gc_state
                 WHERE destructive_enabled = 1
                 ORDER BY cache_id",
                &[],
            )
            .await?;
        let mut remaining = limit;
        let mut enqueued = 0_u64;
        for row in cache_rows {
            if remaining == 0 {
                break;
            }
            let cache_id: i64 = row.get(0)?;
            let op_id = format!("orphan-sweep-{cache_id}");
            let created = self
                .enqueue_cache_orphan_archive_deletion_jobs(cache_id, &op_id, now, None, remaining)
                .await?;
            let count = created.len();
            remaining = remaining.saturating_sub(count);
            enqueued = enqueued.saturating_add(u64::try_from(count).unwrap_or(0));
        }
        Ok(enqueued)
    }
}

fn row_to_object_deletion_job(row: &Row) -> Result<ObjectDeletionJobRecord> {
    Ok(ObjectDeletionJobRecord {
        job_id: row.get(0)?,
        cache_id: row.get(1)?,
        operation_id: row.get(2)?,
        surface_object_id: row.get(3)?,
        placement_id: row.get(4)?,
        phase: row.get(5)?,
        state: row.get(6)?,
        attempt_count: row.get(7)?,
        max_attempts: row.get(8)?,
        next_attempt_at: row.get(9)?,
        error_class: row.get(10)?,
        error: row.get(11)?,
        confirmed_reclaimed_bytes: row.get(12)?,
        leaked_bytes: row.get(13)?,
        resource_version: row.get(14)?,
        expected_provider_version: row.get(15)?,
        lease_owner: row.get(16)?,
        lease_expires_at: row.get(17)?,
        claim_epoch: row.get(18)?,
        max_claims: row.get(19)?,
    })
}

fn row_to_deletion_attempt(row: &Row) -> Result<DeletionAttempt> {
    Ok(DeletionAttempt {
        request_id: row.get(0)?,
        cache_id: row.get(1)?,
        job_id: row.get(2)?,
        attempt_number: row.get(3)?,
        placement_id: row.get(4)?,
        surface_object_id: row.get(5)?,
        object_key: row.get(6)?,
        expected_etag: row.get(7)?,
        expected_hash: row.get(8)?,
        expected_size: row.get(9)?,
        expected_inventory_generation: row.get(10)?,
        binding_id: row.get(11)?,
        binding_resource_version: row.get(12)?,
        delete_credential_generation: row.get(13)?,
        state: row.get(14)?,
        outcome: row.get(15)?,
        response_etag: row.get(16)?,
        response_hash: row.get(17)?,
        response_size: row.get(18)?,
        error_class: row.get(19)?,
        response_detail: row.get(20)?,
        requested_at: row.get(21)?,
        responded_at: row.get(22)?,
        finalized_at: row.get(23)?,
        expected_provider_version: row.get(24)?,
        settlement_expires_at: row.get(25)?,
        settled_at: row.get(26)?,
    })
}

fn row_to_cache_gc_leak(row: &Row) -> Result<CacheGcLeakRecord> {
    Ok(CacheGcLeakRecord {
        cache_id: row.get(0)?,
        placement_id: row.get(1)?,
        object_key: row.get(2)?,
        org_id: row.get(3)?,
        job_id: row.get(4)?,
        leaked_bytes: row.get(5)?,
        reason: row.get(6)?,
        recorded_at: row.get(7)?,
    })
}

fn row_to_cache_location_quota_charge(row: &Row) -> Result<CacheLocationQuotaChargeRecord> {
    Ok(CacheLocationQuotaChargeRecord {
        cache_id: row.get(0)?,
        placement_id: row.get(1)?,
        object_key: row.get(2)?,
        org_id: row.get(3)?,
        charged_bytes: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

/// Key prefix in `instance_config` storing observed per-object guard
/// incarnations from `/head` or inventory scans (`EFF-6`).
pub const OBSERVED_GUARD_INCARNATION_KEY_PREFIX: &str = "observed_guard_incarnation:";

/// Key prefix in `instance_config` storing reviewed per-job/per-action guard
/// incarnations bound to SQL deletion jobs (`EFF-6`).
pub const DELETION_JOB_GUARD_INCARNATION_KEY_PREFIX: &str = "deletion_job_guard_incarnation:";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedGuardIncarnationEntry {
    placement_id: i64,
    object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    guard_incarnation: u64,
}

fn observed_guard_incarnation_key(placement_id: i64, object_key: &str) -> String {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"aos.gc.observed-guard-incarnation.v1\0");
    hasher.update(placement_id.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(object_key.as_bytes());
    format!(
        "{OBSERVED_GUARD_INCARNATION_KEY_PREFIX}{}",
        hex::encode(hasher.finalize())
    )
}

fn deletion_job_guard_incarnation_key(job_or_action_id: &str) -> String {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"aos.gc.deletion-job-guard-incarnation.v1\0");
    hasher.update(job_or_action_id.as_bytes());
    format!(
        "{DELETION_JOB_GUARD_INCARNATION_KEY_PREFIX}{}",
        hex::encode(hasher.finalize())
    )
}

impl Database {
    /// Persists an observed physical guard incarnation for `(placement_id, object_key)`
    /// alongside its observed `provider_version` and `etag` in `instance_config` (`EFF-6`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity inputs or database failure.
    pub async fn record_observed_guard_incarnation(
        &self,
        placement_id: i64,
        object_key: &str,
        provider_version: Option<&str>,
        etag: Option<&str>,
        guard_incarnation: u64,
    ) -> Result<()> {
        anyhow::ensure!(
            placement_id > 0 && !object_key.is_empty() && guard_incarnation > 0,
            "observed guard incarnation parameters are invalid"
        );
        let key = observed_guard_incarnation_key(placement_id, object_key);
        let entry = ObservedGuardIncarnationEntry {
            placement_id,
            object_key: object_key.to_owned(),
            provider_version: provider_version.map(str::to_owned),
            etag: etag.map(str::to_owned),
            guard_incarnation,
        };
        let encoded = serde_json::to_string(&entry)?;
        self.instance_config_set(&key, &encoded).await
    }

    /// Looks up the observed guard incarnation for `(placement_id, object_key)`,
    /// returning `Some(incarnation)` only when the recorded `provider_version`
    /// and `etag` match the reviewed deletion job's expectations (`EFF-6`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted JSON.
    pub async fn lookup_observed_guard_incarnation(
        &self,
        placement_id: i64,
        object_key: &str,
        expected_provider_version: Option<&str>,
        expected_etag: Option<&str>,
    ) -> Result<Option<u64>> {
        if placement_id <= 0 || object_key.is_empty() {
            return Ok(None);
        }
        let key = observed_guard_incarnation_key(placement_id, object_key);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(None);
        };
        let entry: ObservedGuardIncarnationEntry = serde_json::from_str(&raw)?;
        if entry.placement_id != placement_id || entry.object_key != object_key {
            return Ok(None);
        }
        let version_matches = match (expected_provider_version, entry.provider_version.as_deref()) {
            (Some(expected), Some(observed)) => expected == observed,
            (None, _) => true,
            (Some(_), None) => false,
        };
        let etag_matches = match (expected_etag, entry.etag.as_deref()) {
            (Some(expected), Some(observed)) => expected == observed,
            (None, _) => true,
            (Some(_), None) => false,
        };
        if version_matches && etag_matches && entry.guard_incarnation > 0 {
            Ok(Some(entry.guard_incarnation))
        } else {
            Ok(None)
        }
    }

    /// Binds a reviewed guard incarnation directly to a SQL deletion job or OCI
    /// deletion action identifier in `instance_config` (`EFF-6`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid job/action identity or database failure.
    pub async fn record_deletion_job_guard_incarnation(
        &self,
        job_or_action_id: &str,
        guard_incarnation: u64,
    ) -> Result<()> {
        validate_stable_key(job_or_action_id, "deletion job guard incarnation id")?;
        anyhow::ensure!(
            guard_incarnation > 0,
            "deletion job guard incarnation must be positive"
        );
        let key = deletion_job_guard_incarnation_key(job_or_action_id);
        self.instance_config_set(&key, &guard_incarnation.to_string())
            .await
    }

    /// Looks up the reviewed guard incarnation bound to a SQL deletion job or
    /// OCI deletion action identifier (`EFF-6`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted integer.
    pub async fn lookup_deletion_job_guard_incarnation(
        &self,
        job_or_action_id: &str,
    ) -> Result<Option<u64>> {
        if job_or_action_id.is_empty() {
            return Ok(None);
        }
        let key = deletion_job_guard_incarnation_key(job_or_action_id);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(None);
        };
        let incarnation = raw
            .trim()
            .parse::<u64>()
            .context("persisted deletion job guard incarnation is malformed")?;
        Ok((incarnation > 0).then_some(incarnation))
    }
}
