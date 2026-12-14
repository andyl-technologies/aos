//! Durable record-first admission, fenced claim verification, and completion
//! records for at-least-once queue jobs (`RUN-8`, `CO-1`, `CO-15`).
//!
//! Every queue operation must be durably recorded in `worker_job_executions`
//! **before** its queue message is published ([`Database::record_worker_job`],
//! [`Database::record_worker_jobs`], [`Database::record_worker_jobs_under_claim`],
//! or [`Database::complete_worker_job_with_follow_ups`]). On delivery,
//! [`Database::claim_worker_job`] claims an already-recorded row in a single
//! guarded `UPDATE` statement and never creates a row on delivery
//! ([`WorkerJobClaim::NotRecorded`]). Claims are bound to the active
//! `deployment_incarnation`, capped at [`MAX_WORKER_JOB_CLAIMS`], and fenced on
//! every renewal, follow-up recording, and completion write.

use anyhow::{Result, bail, ensure};

use crate::backend::{CheckedStatement, Statement};

use super::Database;

/// Hard upper bound on claims/reclaims for a single Worker queue operation
/// before it lapses (`CO-15`).
pub const MAX_WORKER_JOB_CLAIMS: i64 = 18;

/// Error detail persisted when a queue job exhausts [`MAX_WORKER_JOB_CLAIMS`].
const CLAIM_LIMIT_EXHAUSTED_ERROR: &str = "worker job claim limit exhausted";

/// Borrowed descriptor for one durable queue job row written before enqueueing
/// its queue message (`RUN-8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewWorkerJob<'a> {
    /// Stable v2 queue operation identifier (32 or 64 lowercase hex chars).
    pub operation_id: &'a str,
    /// Bounded job kind label.
    pub job_kind: &'a str,
    /// Lowercase 64-hex SHA-256 digest of the canonical job payload.
    pub payload_digest: &'a str,
}

/// Outcome of attempting to claim one stable queue operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerJobClaim {
    /// This consumer owns the operation until the returned lease expires.
    Acquired {
        /// Incarnation-bound random token fencing completion and release writes.
        claim_token: String,
        /// One-based execution claim/attempt number.
        attempt: i64,
    },
    /// A previous delivery already committed the operation successfully.
    Completed,
    /// Another live consumer currently owns the operation lease.
    Busy,
    /// No durable row exists for this `operation_id` (`RUN-8` record-first
    /// refusal: delivery never creates a job row).
    NotRecorded,
    /// The operation reached [`MAX_WORKER_JOB_CLAIMS`] and lapsed (`CO-15`).
    Exhausted,
}

impl Database {
    /// Durably records one pending queue job in `worker_job_executions` before
    /// its message is published to Cloudflare Queues (`RUN-8`).
    ///
    /// Returns `Ok(true)` if a new row was created, or `Ok(false)` if an
    /// identical `(operation_id, job_kind, payload_digest)` row already existed.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed inputs, post-restore quarantine, payload
    /// aliasing on an existing `operation_id`, or database failure.
    pub async fn record_worker_job(
        &self,
        operation_id: &str,
        job_kind: &str,
        payload_digest: &str,
        now: i64,
    ) -> Result<bool> {
        let job = NewWorkerJob {
            operation_id,
            job_kind,
            payload_digest,
        };
        validate_new_worker_job(&job, now)?;
        self.require_not_restore_quarantined().await?;

        let inserted = self
            .backend
            .execute(
                "INSERT INTO worker_job_executions
                   (operation_id, job_kind, payload_digest, state, claim_token,
                    attempt_count, lease_expires_at, last_error, created_at,
                    updated_at, completed_at)
                 VALUES (?1, ?2, ?3, 'pending', NULL, 0, NULL, NULL, ?4, ?4, NULL)
                 ON CONFLICT(operation_id) DO NOTHING",
                &vals![operation_id, job_kind, payload_digest, now],
            )
            .await?;
        if inserted == 1 {
            return Ok(true);
        }

        self.verify_recorded_worker_job_payload(&job).await?;
        Ok(false)
    }

    /// Atomically records a batch of pending queue jobs in
    /// `worker_job_executions` before enqueueing them (`RUN-8`).
    ///
    /// # Errors
    ///
    /// Returns an error if any job is malformed, post-restore quarantine is
    /// active, an existing `operation_id` carries another payload, or
    /// persistence fails.
    pub async fn record_worker_jobs(&self, jobs: &[NewWorkerJob<'_>], now: i64) -> Result<()> {
        if jobs.is_empty() {
            return Ok(());
        }
        for job in jobs {
            validate_new_worker_job(job, now)?;
        }
        self.require_not_restore_quarantined().await?;

        let statements: Vec<CheckedStatement> = jobs
            .iter()
            .map(|job| {
                Statement::new(
                    "INSERT INTO worker_job_executions
                       (operation_id, job_kind, payload_digest, state, claim_token,
                        attempt_count, lease_expires_at, last_error, created_at,
                        updated_at, completed_at)
                     VALUES (?1, ?2, ?3, 'pending', NULL, 0, NULL, NULL, ?4, ?4, NULL)
                     ON CONFLICT(operation_id) DO NOTHING",
                    vals![job.operation_id, job.job_kind, job.payload_digest, now],
                )
                .unchecked()
            })
            .collect();
        self.backend.checked_batch(&statements).await?;

        for job in jobs {
            self.verify_recorded_worker_job_payload(job).await?;
        }
        Ok(())
    }

    /// Atomically verifies the parent consumer's active claim fence and records
    /// follow-up queue job rows in the same SQL transaction (`RUN-8`, `CO-1`).
    ///
    /// A stale or taken-over consumer cannot record follow-up jobs because the
    /// transaction checks the parent's `claim_token`, unexpired lease, active
    /// `deployment_incarnation`, and absence of post-restore quarantine.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent claim is stale/expired/quarantined, if
    /// any child descriptor is malformed or aliases another payload, or on
    /// database failure.
    pub async fn record_worker_jobs_under_claim(
        &self,
        parent_operation_id: &str,
        parent_claim_token: &str,
        children: &[NewWorkerJob<'_>],
        now: i64,
    ) -> Result<()> {
        validate_hex_identity(
            parent_operation_id,
            "parent worker job operation identity",
            &[32, 64],
        )?;
        let incarnation_str = validate_worker_claim_token(parent_claim_token)?.to_string();
        if now < 0 {
            bail!("worker job follow-up time is invalid");
        }
        for child in children {
            validate_new_worker_job(child, now)?;
        }

        let mut statements = Vec::with_capacity(children.len() + 1);
        statements.push(CheckedStatement::exact(
            "UPDATE worker_job_executions
                SET updated_at = ?3
              WHERE operation_id = ?1
                AND state = 'running'
                AND claim_token = ?2
                AND lease_expires_at > ?3
                AND NOT EXISTS (
                  SELECT 1 FROM instance_config
                   WHERE config_key = 'restore_reconciliation_pending'
                     AND value IN ('1', 'true', 'on')
                )
                AND COALESCE(
                  (SELECT value FROM instance_config
                    WHERE config_key = 'deployment_incarnation'),
                  '0'
                ) = ?4",
            vals![
                parent_operation_id,
                parent_claim_token,
                now,
                incarnation_str
            ],
            1,
        ));
        for child in children {
            statements.push(
                Statement::new(
                    "INSERT INTO worker_job_executions
                       (operation_id, job_kind, payload_digest, state, claim_token,
                        attempt_count, lease_expires_at, last_error, created_at,
                        updated_at, completed_at)
                     VALUES (?1, ?2, ?3, 'pending', NULL, 0, NULL, NULL, ?4, ?4, NULL)
                     ON CONFLICT(operation_id) DO NOTHING",
                    vals![
                        child.operation_id,
                        child.job_kind,
                        child.payload_digest,
                        now
                    ],
                )
                .unchecked(),
            );
        }
        self.backend.checked_batch(&statements).await?;

        for child in children {
            self.verify_recorded_worker_job_payload(child).await?;
        }
        Ok(())
    }

    /// Claims an already-recorded queue operation in one guarded statement or
    /// reports its terminal, live, unrecorded, or exhausted state (`RUN-8`,
    /// `CO-15`).
    ///
    /// Delivery never creates a `worker_job_executions` row: if no row exists
    /// for `operation_id`, returns [`WorkerJobClaim::NotRecorded`]. Reusing an
    /// operation identity with another kind or payload fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity data, invalid timing,
    /// post-restore quarantine, an idempotency-key collision, or a persistence
    /// failure.
    pub async fn claim_worker_job(
        &self,
        operation_id: &str,
        job_kind: &str,
        payload_digest: &str,
        now: i64,
        lease_seconds: i64,
    ) -> Result<WorkerJobClaim> {
        validate_hex_identity(operation_id, "worker job operation identity", &[32, 64])?;
        validate_key(job_kind, "worker job kind", 64)?;
        validate_hex_identity(payload_digest, "worker job payload digest", &[64])?;
        if now < 0 || !(1..=900).contains(&lease_seconds) {
            bail!("worker job claim timing is invalid");
        }
        self.require_not_restore_quarantined().await?;
        let incarnation = self.deployment_incarnation().await?;
        let incarnation_str = incarnation.to_string();
        let lease_expires_at = now
            .checked_add(lease_seconds)
            .ok_or_else(|| anyhow::anyhow!("worker job lease expiry overflowed"))?;

        let raw_nonce = uuid::Uuid::new_v4().simple().to_string();
        let claim_token = super::format_incarnation_claim_token(incarnation, &raw_nonce)?;
        // Record-first claim (`RUN-8`): claim an existing row in a single
        // guarded UPDATE statement and never create a row on delivery.
        let affected = self
            .backend
            .execute(
                "UPDATE worker_job_executions
                    SET state = 'running', claim_token = ?2,
                        attempt_count = attempt_count + 1,
                        lease_expires_at = ?3, last_error = NULL, updated_at = ?4
                  WHERE operation_id = ?1
                    AND job_kind = ?5
                    AND payload_digest = ?6
                    AND attempt_count < ?8
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config
                        WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?7
                    AND (state = 'pending'
                         OR (state = 'running' AND lease_expires_at <= ?4))",
                &vals![
                    operation_id,
                    claim_token,
                    lease_expires_at,
                    now,
                    job_kind,
                    payload_digest,
                    incarnation_str,
                    MAX_WORKER_JOB_CLAIMS
                ],
            )
            .await?;

        if affected == 1 {
            let row = self
                .backend
                .query_opt(
                    "SELECT attempt_count FROM worker_job_executions
                      WHERE operation_id = ?1 AND claim_token = ?2",
                    &vals![operation_id, claim_token],
                )
                .await?
                .ok_or_else(|| anyhow::anyhow!("claimed worker job disappeared"))?;
            let attempt: i64 = row.get(0)?;
            return Ok(WorkerJobClaim::Acquired {
                claim_token,
                attempt,
            });
        }

        let Some(row) = self
            .backend
            .query_opt(
                "SELECT job_kind, payload_digest, state, lease_expires_at, attempt_count
                   FROM worker_job_executions WHERE operation_id = ?1",
                &vals![operation_id],
            )
            .await?
        else {
            return Ok(WorkerJobClaim::NotRecorded);
        };
        let stored_kind: String = row.get(0)?;
        let stored_digest: String = row.get(1)?;
        let state: String = row.get(2)?;
        let current_lease: Option<i64> = row.get(3)?;
        let attempt_count: i64 = row.get(4)?;
        if stored_kind != job_kind || stored_digest != payload_digest {
            bail!("worker job operation identity is already used by another payload");
        }
        if state == "completed" {
            return Ok(WorkerJobClaim::Completed);
        }
        if attempt_count >= MAX_WORKER_JOB_CLAIMS {
            if state == "running" && current_lease.is_some_and(|lease| lease <= now) {
                // Lapse an expired exhausted claim so no stale claim token remains.
                let _ = self
                    .backend
                    .execute(
                        "UPDATE worker_job_executions
                            SET state = 'pending', claim_token = NULL,
                                lease_expires_at = NULL, last_error = ?2,
                                updated_at = ?3
                          WHERE operation_id = ?1
                            AND state = 'running'
                            AND lease_expires_at <= ?3
                            AND attempt_count >= ?4",
                        &vals![
                            operation_id,
                            CLAIM_LIMIT_EXHAUSTED_ERROR,
                            now,
                            MAX_WORKER_JOB_CLAIMS
                        ],
                    )
                    .await?;
            }
            return Ok(WorkerJobClaim::Exhausted);
        }
        if state == "running" && current_lease.is_some_and(|lease| lease > now) {
            return Ok(WorkerJobClaim::Busy);
        }
        if state == "pending" || state == "running" {
            return Ok(WorkerJobClaim::Busy);
        }
        bail!("worker job has an invalid persisted state");
    }

    /// Verifies that the durable worker-job claim lease is still owned by
    /// `claim_token`, unexpired at `now`, bound to the current deployment
    /// incarnation, and not blocked by post-restore quarantine (`RUN-8`,
    /// `LIFE-16`).
    ///
    /// Callers must invoke this fence (or [`Self::renew_worker_job_claim`])
    /// before performing side effects or enqueueing follow-up work so a slow
    /// consumer whose lease was taken over cannot execute effects twice.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed inputs or database failure.
    pub async fn verify_worker_job_claim(
        &self,
        operation_id: &str,
        claim_token: &str,
        now: i64,
    ) -> Result<bool> {
        validate_hex_identity(operation_id, "worker job operation identity", &[32, 64])?;
        let incarnation_str = validate_worker_claim_token(claim_token)?.to_string();
        if now < 0 {
            bail!("worker job verification time is invalid");
        }
        let row = self
            .backend
            .query_opt(
                "SELECT 1 FROM worker_job_executions
                  WHERE operation_id = ?1
                    AND state = 'running'
                    AND claim_token = ?2
                    AND lease_expires_at > ?3
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config
                        WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?4",
                &vals![operation_id, claim_token, now, incarnation_str],
            )
            .await?;
        Ok(row.is_some())
    }

    /// Renews a live worker-job claim lease under its exact claim token and
    /// deployment incarnation (`RUN-8`).
    ///
    /// Returns `Ok(true)` if this consumer still owns the unexpired lease and
    /// extended it, or `Ok(false)` if the claim expired, was taken over, or was
    /// fenced by a restore.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed inputs, invalid timing, or database
    /// failure.
    pub async fn renew_worker_job_claim(
        &self,
        operation_id: &str,
        claim_token: &str,
        now: i64,
        lease_seconds: i64,
    ) -> Result<bool> {
        validate_hex_identity(operation_id, "worker job operation identity", &[32, 64])?;
        let incarnation_str = validate_worker_claim_token(claim_token)?.to_string();
        if now < 0 || !(1..=900).contains(&lease_seconds) {
            bail!("worker job renewal timing is invalid");
        }
        let next_expires_at = now
            .checked_add(lease_seconds)
            .ok_or_else(|| anyhow::anyhow!("worker job lease expiry overflowed"))?;
        let affected = self
            .backend
            .execute(
                "UPDATE worker_job_executions
                    SET lease_expires_at = ?4, updated_at = ?3
                  WHERE operation_id = ?1
                    AND state = 'running'
                    AND claim_token = ?2
                    AND lease_expires_at > ?3
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config
                        WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?5",
                &vals![
                    operation_id,
                    claim_token,
                    now,
                    next_expires_at,
                    incarnation_str
                ],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Commits successful completion under the active claim fence.
    ///
    /// # Errors
    ///
    /// Returns an error if the claim is stale or persistence fails.
    pub async fn complete_worker_job(
        &self,
        operation_id: &str,
        claim_token: &str,
        completed_at: i64,
    ) -> Result<()> {
        self.complete_worker_job_with_follow_ups(operation_id, claim_token, completed_at, &[])
            .await
    }

    /// Commits successful completion AND durably records follow-up queue job
    /// rows inside the same fenced SQL transaction (`RUN-8`, `CO-1`).
    ///
    /// # Errors
    ///
    /// Returns an error if the claim is stale, expired, or restore-quarantined,
    /// if any follow-up descriptor is invalid or aliases another payload, or on
    /// database failure.
    pub async fn complete_worker_job_with_follow_ups(
        &self,
        operation_id: &str,
        claim_token: &str,
        completed_at: i64,
        follow_ups: &[NewWorkerJob<'_>],
    ) -> Result<()> {
        validate_hex_identity(operation_id, "worker job operation identity", &[32, 64])?;
        let incarnation_str = validate_worker_claim_token(claim_token)?.to_string();
        if completed_at < 0 {
            bail!("worker job completion time is invalid");
        }
        for follow_up in follow_ups {
            validate_new_worker_job(follow_up, completed_at)?;
        }

        let mut statements = Vec::with_capacity(follow_ups.len() + 1);
        statements.push(CheckedStatement::exact(
            "UPDATE worker_job_executions
                SET state = 'completed', claim_token = NULL,
                    lease_expires_at = NULL, last_error = NULL,
                    updated_at = ?3, completed_at = ?3
              WHERE operation_id = ?1 AND state = 'running'
                AND claim_token = ?2
                AND lease_expires_at > ?3
                AND NOT EXISTS (
                  SELECT 1 FROM instance_config
                   WHERE config_key = 'restore_reconciliation_pending'
                     AND value IN ('1', 'true', 'on')
                )
                AND COALESCE(
                  (SELECT value FROM instance_config
                    WHERE config_key = 'deployment_incarnation'),
                  '0'
                ) = ?4",
            vals![operation_id, claim_token, completed_at, incarnation_str],
            1,
        ));
        for follow_up in follow_ups {
            statements.push(
                Statement::new(
                    "INSERT INTO worker_job_executions
                       (operation_id, job_kind, payload_digest, state, claim_token,
                        attempt_count, lease_expires_at, last_error, created_at,
                        updated_at, completed_at)
                     VALUES (?1, ?2, ?3, 'pending', NULL, 0, NULL, NULL, ?4, ?4, NULL)
                     ON CONFLICT(operation_id) DO NOTHING",
                    vals![
                        follow_up.operation_id,
                        follow_up.job_kind,
                        follow_up.payload_digest,
                        completed_at
                    ],
                )
                .unchecked(),
            );
        }
        self.backend.checked_batch(&statements).await?;

        for follow_up in follow_ups {
            self.verify_recorded_worker_job_payload(follow_up).await?;
        }
        Ok(())
    }

    /// Releases a failed execution for a later queue retry.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a stale claim, or persistence
    /// failure.
    pub async fn release_worker_job(
        &self,
        operation_id: &str,
        claim_token: &str,
        error: &str,
        now: i64,
    ) -> Result<()> {
        validate_hex_identity(operation_id, "worker job operation identity", &[32, 64])?;
        let incarnation_str = validate_worker_claim_token(claim_token)?.to_string();
        if error.is_empty() || error.len() > 8_192 || now < 0 {
            bail!("worker job failure evidence is invalid");
        }
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                "UPDATE worker_job_executions
                    SET state = 'pending', claim_token = NULL,
                        lease_expires_at = NULL, last_error = ?3,
                        updated_at = ?4, completed_at = NULL
                  WHERE operation_id = ?1 AND state = 'running'
                    AND claim_token = ?2
                    AND COALESCE(
                      (SELECT value FROM instance_config
                        WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?5",
                vals![operation_id, claim_token, error, now, incarnation_str],
                1,
            )])
            .await
    }

    async fn verify_recorded_worker_job_payload(&self, job: &NewWorkerJob<'_>) -> Result<()> {
        let row = self
            .backend
            .query_opt(
                "SELECT job_kind, payload_digest FROM worker_job_executions
                  WHERE operation_id = ?1",
                &vals![job.operation_id],
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("recorded worker job disappeared"))?;
        let stored_kind: String = row.get(0)?;
        let stored_digest: String = row.get(1)?;
        ensure!(
            stored_kind == job.job_kind && stored_digest == job.payload_digest,
            "worker job operation identity is already used by another payload"
        );
        Ok(())
    }
}

fn validate_new_worker_job(job: &NewWorkerJob<'_>, now: i64) -> Result<()> {
    validate_hex_identity(job.operation_id, "worker job operation identity", &[32, 64])?;
    validate_key(job.job_kind, "worker job kind", 64)?;
    validate_hex_identity(job.payload_digest, "worker job payload digest", &[64])?;
    if now < 0 {
        bail!("worker job record timestamp is invalid");
    }
    Ok(())
}

fn validate_worker_claim_token(claim_token: &str) -> Result<u64> {
    if let Some((incarnation, nonce)) = super::parse_incarnation_claim_token(claim_token) {
        validate_hex_identity(nonce, "worker job claim nonce", &[32])?;
        Ok(incarnation)
    } else if claim_token.starts_with("inc:") {
        bail!("worker job claim token is malformed");
    } else {
        validate_hex_identity(claim_token, "worker job claim token", &[32])?;
        Ok(0)
    }
}

fn validate_hex_identity(value: &str, label: &str, lengths: &[usize]) -> Result<()> {
    if !lengths.contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} is malformed");
    }
    Ok(())
}

fn validate_key(value: &str, label: &str, max_bytes: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > max_bytes
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("{label} is malformed");
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delivery_without_durable_record_is_refused_and_creates_no_row() {
        let db = Database::open_in_memory().await.unwrap();
        let operation = "1".repeat(32);
        let digest = "2".repeat(64);

        let claim = db
            .claim_worker_job(&operation, "reindex", &digest, 100, 60)
            .await
            .unwrap();
        assert_eq!(claim, WorkerJobClaim::NotRecorded);

        let row_count: i64 = db
            .backend
            .query_opt("SELECT COUNT(*) FROM worker_job_executions", &[])
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(row_count, 0, "unrecorded delivery must not insert a row");
    }

    #[tokio::test]
    async fn completed_jobs_deduplicate_and_expired_claims_resume() {
        let db = Database::open_in_memory().await.unwrap();
        let operation = "a".repeat(32);
        let digest = "b".repeat(64);

        assert!(
            db.record_worker_job(&operation, "reindex", &digest, 99)
                .await
                .unwrap()
        );
        // Recording the exact same operation again is an idempotent no-op.
        assert!(
            !db.record_worker_job(&operation, "reindex", &digest, 99)
                .await
                .unwrap()
        );

        let first = db
            .claim_worker_job(&operation, "reindex", &digest, 100, 60)
            .await
            .unwrap();
        let WorkerJobClaim::Acquired {
            claim_token,
            attempt,
        } = first
        else {
            panic!("first delivery did not acquire the job")
        };
        assert_eq!(attempt, 1);
        assert_eq!(
            db.claim_worker_job(&operation, "reindex", &digest, 101, 60)
                .await
                .unwrap(),
            WorkerJobClaim::Busy
        );

        let reclaimed = db
            .claim_worker_job(&operation, "reindex", &digest, 161, 60)
            .await
            .unwrap();
        let WorkerJobClaim::Acquired {
            claim_token: reclaimed_token,
            attempt,
        } = reclaimed
        else {
            panic!("expired delivery was not reclaimed")
        };
        assert_eq!(attempt, 2);
        assert!(
            db.complete_worker_job(&operation, &claim_token, 162)
                .await
                .is_err()
        );
        db.complete_worker_job(&operation, &reclaimed_token, 162)
            .await
            .unwrap();
        assert_eq!(
            db.claim_worker_job(&operation, "reindex", &digest, 200, 60)
                .await
                .unwrap(),
            WorkerJobClaim::Completed
        );
    }

    #[tokio::test]
    async fn operation_identity_cannot_alias_another_payload() {
        let db = Database::open_in_memory().await.unwrap();
        let operation = "c".repeat(32);
        db.record_worker_job(&operation, "reindex", &"d".repeat(64), 99)
            .await
            .unwrap();
        assert!(
            db.record_worker_job(&operation, "reindex", &"e".repeat(64), 100)
                .await
                .is_err()
        );
        db.claim_worker_job(&operation, "reindex", &"d".repeat(64), 100, 60)
            .await
            .unwrap();
        assert!(
            db.claim_worker_job(&operation, "reindex", &"e".repeat(64), 101, 60)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn concurrent_claims_are_atomic_and_yield_exact_single_winner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worker-jobs-race.sqlite");
        let left = std::sync::Arc::new(Database::open(&path).await.unwrap());
        let right = std::sync::Arc::new(Database::open(&path).await.unwrap());
        let operation = "f".repeat(32);
        let digest = "1".repeat(64);
        left.record_worker_job(&operation, "reindex", &digest, 499)
            .await
            .unwrap();

        let (a, b) = tokio::join!(
            left.claim_worker_job(&operation, "reindex", &digest, 500, 60),
            right.claim_worker_job(&operation, "reindex", &digest, 500, 60),
        );
        let outcomes = [a.unwrap(), b.unwrap()];
        let winners: Vec<_> = outcomes
            .iter()
            .filter(|claim| matches!(claim, WorkerJobClaim::Acquired { attempt: 1, .. }))
            .collect();
        let busy: Vec<_> = outcomes
            .iter()
            .filter(|claim| matches!(claim, WorkerJobClaim::Busy))
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(busy.len(), 1);
    }

    #[tokio::test]
    async fn effect_fence_verify_and_renew_reject_taken_over_expired_and_restored_claims() {
        let db = Database::open_in_memory().await.unwrap();
        let operation = "9".repeat(32);
        let digest = "8".repeat(64);
        db.record_worker_job(&operation, "run_cache_gc", &digest, 999)
            .await
            .unwrap();

        let WorkerJobClaim::Acquired {
            claim_token: first_token,
            ..
        } = db
            .claim_worker_job(&operation, "run_cache_gc", &digest, 1_000, 60)
            .await
            .unwrap()
        else {
            panic!("expected initial claim");
        };
        assert!(first_token.starts_with("inc:0:"));
        assert!(
            db.verify_worker_job_claim(&operation, &first_token, 1_059)
                .await
                .unwrap()
        );
        // Expired lease fails effect verification before side effects run.
        assert!(
            !db.verify_worker_job_claim(&operation, &first_token, 1_060)
                .await
                .unwrap()
        );
        // Renewing a live lease extends its horizon.
        assert!(
            db.renew_worker_job_claim(&operation, &first_token, 1_050, 60)
                .await
                .unwrap()
        );
        assert!(
            db.verify_worker_job_claim(&operation, &first_token, 1_109)
                .await
                .unwrap()
        );

        // Takeover after expiry fences the original consumer's effect verify & renew.
        let WorkerJobClaim::Acquired {
            claim_token: second_token,
            attempt,
        } = db
            .claim_worker_job(&operation, "run_cache_gc", &digest, 1_111, 60)
            .await
            .unwrap()
        else {
            panic!("expected takeover claim");
        };
        assert_eq!(attempt, 2);
        assert!(
            !db.verify_worker_job_claim(&operation, &first_token, 1_112)
                .await
                .unwrap()
        );
        assert!(
            !db.renew_worker_job_claim(&operation, &first_token, 1_112, 60)
                .await
                .unwrap()
        );
        // Stale consumer cannot record follow-up jobs under its superseded claim.
        let follow_op = "7".repeat(32);
        let follow_digest = "6".repeat(64);
        let follow_job = NewWorkerJob {
            operation_id: &follow_op,
            job_kind: "run_cache_gc",
            payload_digest: &follow_digest,
        };
        assert!(
            db.record_worker_jobs_under_claim(&operation, &first_token, &[follow_job], 1_112)
                .await
                .is_err()
        );
        // Active owner CAN record follow-ups atomically in the completing transaction.
        db.complete_worker_job_with_follow_ups(&operation, &second_token, 1_113, &[follow_job])
            .await
            .unwrap();
        // Follow-up row is now claimable immediately.
        assert!(matches!(
            db.claim_worker_job(&follow_op, "run_cache_gc", &follow_digest, 1_114, 60)
                .await
                .unwrap(),
            WorkerJobClaim::Acquired { attempt: 1, .. }
        ));

        // Post-restore fencing resets the running follow-up job and bumps incarnation,
        // fencing the pre-restore holder's effect verify, renew, and complete.
        db.apply_post_restore_fencing(&crate::db::RestoreFencingOptions {
            restore_now: 1_115,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(
            !db.verify_worker_job_claim(&operation, &second_token, 1_116)
                .await
                .unwrap()
        );
        assert!(
            db.complete_worker_job(&operation, &second_token, 1_116)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn worker_job_lapses_after_max_claims_exhaustion() {
        let db = Database::open_in_memory().await.unwrap();
        let operation = "5".repeat(32);
        let digest = "4".repeat(64);
        db.record_worker_job(&operation, "reindex", &digest, 100)
            .await
            .unwrap();

        let mut now = 200;
        for expected_attempt in 1..=MAX_WORKER_JOB_CLAIMS {
            let claim = db
                .claim_worker_job(&operation, "reindex", &digest, now, 30)
                .await
                .unwrap();
            assert!(
                matches!(claim, WorkerJobClaim::Acquired { attempt, .. } if attempt == expected_attempt),
                "expected claim {expected_attempt}, got {claim:?}"
            );
            // Simulate worker crash before completing or releasing.
            now += 31;
        }

        // The next claim attempt after MAX_WORKER_JOB_CLAIMS lapses instead of reclaiming forever.
        assert_eq!(
            db.claim_worker_job(&operation, "reindex", &digest, now, 30)
                .await
                .unwrap(),
            WorkerJobClaim::Exhausted
        );
    }
}
