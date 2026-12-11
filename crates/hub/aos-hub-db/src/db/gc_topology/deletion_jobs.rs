//! Placement-scoped object deletion job claiming, retries, receipts, and abandonment.

use anyhow::{Context, Result, bail};

use crate::backend::{CheckedStatement, Statement};
use crate::db::Database;
use crate::value::Row;

use super::types::{
    DeletionAttempt, ObjectDeletionJobRecord, RecordObjectDeletionAttemptResponse,
    staged_store_closure, validate_stable_key,
};

/// Maximum duration a claimed physical-deletion job may stay `running` without
/// recording a backend response before a peer controller may reclaim its lease.
pub const CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS: i64 = 300;

impl Database {
    /// Claims one due deletion job after checking dependency and NAR refcount safety.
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
        validate_stable_key(job_id, "cache GC deletion job id")?;
        validate_stable_key(request_id, "cache GC deletion request id")?;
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
        let statement = Statement::new(
            format!(
                "UPDATE object_deletion_jobs SET state = 'running',
               attempt_count = attempt_count + 1, next_attempt_at = NULL,
               error_class = NULL, error = NULL, started_at = ?4,
               finished_at = NULL,
               resource_version = resource_version + 1
             WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
               AND state IN ('pending', 'failed', 'blocked')
               AND active_slot = 1 AND attempt_count < max_attempts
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
            ),
            vals![cache_id, job_id, expected_version, now],
        )
        .expecting(1);
        let receipt = Statement::new(
            "INSERT INTO object_deletion_attempt_receipts
             (request_id, cache_id, job_id, attempt_number, placement_id,
              surface_object_id, object_key, expected_etag, expected_hash,
              expected_size, expected_inventory_generation, binding_id,
              binding_resource_version, delete_credential_generation,
              state, requested_at, expected_provider_version)
             SELECT ?4, job.cache_id, job.job_id, job.attempt_count,
                    job.placement_id, job.surface_object_id, object.object_key,
                    job.expected_etag, job.expected_hash, job.expected_size,
                    job.expected_inventory_generation, job.binding_id,
                    job.binding_resource_version, job.delete_credential_generation,
                    'requested', ?5, job.expected_provider_version
             FROM object_deletion_jobs job
             JOIN surface_objects object ON object.id = job.surface_object_id
               AND object.cache_id = job.cache_id
             WHERE job.cache_id = ?1 AND job.job_id = ?2
               AND job.resource_version = ?3 + 1 AND job.state = 'running'",
            vals![cache_id, job_id, expected_version, request_id, now],
        )
        .expecting(1);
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

    /// Records an exact successful physical deletion and confirmed bytes once.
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
                   AND receipt.outcome IN ('deleted', 'not_found')",
                &vals![cache_id, job_id, expected_version, finished_at, request_id],
            )
            .await?
            .is_some()
        {
            return self
                .object_deletion_job(cache_id, job_id)
                .await?
                .context("successful cache GC deletion job disappeared");
        }
        // Update `org_usage` first so lock acquisition follows `hubRank`
        // (`org_usage` < `state` < guarded deletion job/receipt rows). All
        // predicates read the pre-update `running` job state, and any failure
        // in the checked updates below rolls back the entire batch atomically.
        let statements = vec![
            Statement::new(
                "UPDATE org_usage
                 SET used_bytes = CASE
                       WHEN used_bytes > COALESCE(
                         (SELECT COALESCE(job.expected_size, 0)
                          FROM object_deletion_jobs job
                          WHERE job.cache_id = ?1 AND job.job_id = ?2),
                         0
                       )
                       THEN used_bytes - COALESCE(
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
                   )
                   AND EXISTS (
                     SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.request_id = ?5 AND receipt.cache_id = ?1
                       AND receipt.job_id = ?2 AND receipt.state = 'responded'
                       AND receipt.outcome IN ('deleted', 'not_found')
                   )",
                vals![cache_id, job_id, expected_version, finished_at, request_id],
            )
            .unchecked(),
            Statement::new(
                "UPDATE object_placements SET state = 'missing', observed_at = ?4, direct_upload_session_id = NULL
                 WHERE cache_id = ?1 AND state = 'deleting'
                   AND surface_object_id = (SELECT surface_object_id
                     FROM object_deletion_jobs WHERE cache_id = ?1 AND job_id = ?2
                       AND state = 'running' AND resource_version = ?3)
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
                vals![cache_id, job_id, expected_version, finished_at, request_id],
            )
            .expecting(1),
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'succeeded',
                   active_slot = NULL,
                   confirmed_reclaimed_bytes = COALESCE(expected_size, 0),
                   finished_at = ?4, resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                   AND state = 'running' AND active_slot = 1
                   AND EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.surface_object_id = object_deletion_jobs.surface_object_id
                       AND presence.placement_id = object_deletion_jobs.placement_id
                       AND presence.state = 'missing' AND presence.observed_at = ?4)
                   AND EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.request_id = ?5 AND receipt.cache_id = ?1
                       AND receipt.job_id = ?2 AND receipt.state = 'responded'
                       AND receipt.outcome IN ('deleted', 'not_found'))",
                vals![cache_id, job_id, expected_version, finished_at, request_id],
            )
            .expecting(1),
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
                 SET state = 'finalized', finalized_at = ?4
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
        validate_stable_key(job_id, "cache GC deletion job id")?;
        validate_stable_key(request_id, "cache GC deletion request id")?;
        if error_class.trim().is_empty() || error.trim().is_empty() {
            bail!("cache GC deletion failure requires a class and detail");
        }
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
                   AND receipt.outcome IN ('precondition_failed', 'backend_error')",
                &vals![cache_id, job_id, expected_version, request_id],
            )
            .await?
            .is_some()
        {
            return self
                .object_deletion_job(cache_id, job_id)
                .await?
                .context("failed cache GC deletion job disappeared");
        }
        let statement = Statement::new(
            "UPDATE object_deletion_jobs SET
               state = CASE WHEN attempt_count >= max_attempts
                 THEN 'blocked' ELSE 'failed' END,
               next_attempt_at = CASE WHEN attempt_count >= max_attempts
                 THEN NULL ELSE ?5 END,
               error_class = ?6, error = ?7,
               finished_at = ?8, resource_version = resource_version + 1
             WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
               AND state = 'running' AND active_slot = 1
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
                failed_at
            ],
        )
        .expecting(1);
        let receipt = Statement::new(
            "UPDATE object_deletion_attempt_receipts
             SET state = 'finalized', finalized_at = ?5
             WHERE request_id = ?4 AND cache_id = ?1 AND job_id = ?2
               AND state = 'responded'
               AND outcome IN ('precondition_failed', 'backend_error')",
            vals![cache_id, job_id, expected_version, request_id, failed_at],
        )
        .expecting(1);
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
            .checked_batch(&[statement, capacity, receipt, cascade_blocked, operation])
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

    /// Applies a separately reviewed abandonment, records possible leaked bytes,
    /// and cascades dependent deletion jobs to `abandoned` (clearing
    /// `active_slot`) so permanently blocked dependents cannot wedge future
    /// inventories.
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
        validate_stable_key(job_id, "cache GC deletion job id")?;
        let statements = vec![
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'abandoned',
                   active_slot = NULL, leaked_bytes = COALESCE(expected_size, 0),
                   next_attempt_at = NULL, finished_at = ?4,
                   resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                   AND state IN ('pending', 'failed', 'blocked')
                   AND active_slot = 1",
                vals![cache_id, job_id, expected_version, abandoned_at],
            )
            .expecting(1),
            Statement::new(
                "UPDATE object_deletion_jobs SET state = 'abandoned',
                   active_slot = NULL,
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
        ];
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
                 expected_provider_version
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
                   finalized_at, expected_provider_version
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
                   receipt.expected_provider_version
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
                   expected_provider_version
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
                     AND attempt_count < max_attempts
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
    /// identity is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed outcomes, a missing/stale request, a
    /// conflicting replay, or database failure.
    pub async fn record_object_deletion_attempt_response(
        &self,
        input: &RecordObjectDeletionAttemptResponse,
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
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE object_deletion_attempt_receipts
                 SET state = 'responded', outcome = ?4, response_etag = ?5,
                     response_hash = ?6, response_size = ?7, error_class = ?8,
                     response_detail = ?9, responded_at = ?10
                 WHERE request_id = ?1 AND cache_id = ?2 AND job_id = ?3
                   AND state = 'requested'",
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
                    input.responded_at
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
                       job.resource_version, job.expected_provider_version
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
                       leaked_bytes, resource_version, expected_provider_version
                     FROM object_deletion_jobs WHERE cache_id = ?1
                     ORDER BY created_at DESC, job_id",
                    &vals![cache_id],
                )
                .await?
        };
        rows.iter().map(row_to_object_deletion_job).collect()
    }

    /// Reclaims `running` deletion jobs whose worker lease expired before any
    /// backend response was recorded.
    ///
    /// Stale jobs with remaining attempts return to `pending` so another
    /// controller can retry them; jobs that already exhausted `max_attempts`
    /// move to `blocked` and fail their parent operation. In both cases the
    /// cache's `running_count` slot is released so crashed workers cannot
    /// permanently wedge capacity or future inventory builds.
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
                "SELECT job_id, cache_id, resource_version, attempt_count
                 FROM object_deletion_jobs
                 WHERE state = 'running' AND active_slot = 1
                   AND started_at IS NOT NULL
                   AND started_at <= ?1
                   AND NOT EXISTS (
                     SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.cache_id = object_deletion_jobs.cache_id
                       AND receipt.job_id = object_deletion_jobs.job_id
                       AND receipt.attempt_number = object_deletion_jobs.attempt_count
                       AND receipt.state = 'responded'
                   )
                 ORDER BY started_at, job_id
                 LIMIT ?2",
                &vals![stale_cutoff, limit],
            )
            .await?;

        let mut reclaimed = 0_u64;
        for row in candidates {
            let job_id: String = row.get(0)?;
            let cache_id: i64 = row.get(1)?;
            let expected_version: i64 = row.get(2)?;
            let attempt_count: i64 = row.get(3)?;
            let statements = [
                Statement::new(
                    "UPDATE object_deletion_jobs
                     SET state = CASE WHEN attempt_count >= max_attempts
                           THEN 'blocked' ELSE 'pending' END,
                         next_attempt_at = CASE WHEN attempt_count >= max_attempts
                           THEN NULL ELSE ?4 END,
                         error_class = 'lease_expired',
                         error = 'deletion worker lease expired before completion',
                         started_at = NULL,
                         finished_at = CASE WHEN attempt_count >= max_attempts
                           THEN ?4 ELSE NULL END,
                         resource_version = resource_version + 1
                     WHERE cache_id = ?1 AND job_id = ?2 AND resource_version = ?3
                       AND state = 'running' AND active_slot = 1
                       AND started_at IS NOT NULL AND started_at <= ?5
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
                           AND state IN ('pending', 'blocked')
                       )",
                    vals![cache_id, job_id, expected_version],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE object_deletion_attempt_receipts
                     SET state = 'finalized',
                         outcome = 'backend_error',
                         error_class = 'lease_expired',
                         response_detail = 'deletion worker lease expired before response was recorded',
                         responded_at = ?4,
                         finalized_at = ?4
                     WHERE cache_id = ?1 AND job_id = ?2 AND attempt_number = ?3
                       AND state = 'requested'",
                    vals![cache_id, job_id, attempt_count, now],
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
                         error = 'deletion worker lease expired before completion',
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
            ];
            if self.backend.checked_batch(&statements).await.is_ok() {
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        Ok(reclaimed)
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
                         (job.state = 'blocked' AND job.attempt_count >= job.max_attempts)
                         OR (job.state = 'blocked'
                           AND job.error_class IN ('dependency_abandoned', 'dependency_blocked'))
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
    })
}
