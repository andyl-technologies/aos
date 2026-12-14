//! Security disposition creation, listing, and revocation persistence.

use anyhow::{Result, bail};
use aos_assessment::model::DispositionDecision;

use crate::db::Database;

use super::records::{AssessmentDispositionRecord, decode_disposition_row};

impl Database {
    /// Creates a time-bounded security disposition for `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or SQL execution fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_assessment_disposition(
        &self,
        registry_id: i64,
        subject_ref: &str,
        advisory_id: &str,
        decision: DispositionDecision,
        justification: &str,
        expires_at: i64,
        reviewed_by: &str,
        now: i64,
    ) -> Result<AssessmentDispositionRecord> {
        if subject_ref.trim().is_empty() || advisory_id.trim().is_empty() {
            bail!("disposition requires non-empty subject_ref and advisory_id");
        }
        if justification.trim().is_empty() || justification.len() > 2048 {
            bail!("disposition justification must be 1..=2048 bytes");
        }
        if expires_at <= now {
            bail!("disposition expires_at must be strictly in the future");
        }

        let disposition_id = format!("disp-{}", uuid::Uuid::new_v4().simple());
        self.backend
            .execute(
                "INSERT INTO assessment_dispositions
                    (disposition_id, registry_id, subject_ref, advisory_id, decision,
                     justification, expires_at, reviewed_by, reviewed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                &vals![
                    disposition_id,
                    registry_id,
                    subject_ref,
                    advisory_id,
                    decision.as_str(),
                    justification,
                    expires_at,
                    reviewed_by,
                    now
                ],
            )
            .await?;

        Ok(AssessmentDispositionRecord {
            disposition_id,
            registry_id,
            subject_ref: subject_ref.to_owned(),
            advisory_id: advisory_id.to_owned(),
            decision,
            justification: justification.to_owned(),
            expires_at,
            reviewed_by: reviewed_by.to_owned(),
            reviewed_at: now,
            revoked_at: None,
        })
    }

    /// Lists all dispositions for `registry_id` (or only active non-revoked ones at `active_at`).
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn list_assessment_dispositions(
        &self,
        registry_id: i64,
        active_at: Option<i64>,
    ) -> Result<Vec<AssessmentDispositionRecord>> {
        let rows =
            match active_at {
                Some(now) => self
                    .backend
                    .query(
                        "SELECT disposition_id, registry_id, subject_ref, advisory_id, decision,
                                justification, expires_at, reviewed_by, reviewed_at, revoked_at
                         FROM assessment_dispositions
                         WHERE registry_id = ?1 AND revoked_at IS NULL AND expires_at > ?2
                         ORDER BY disposition_id ASC",
                        &vals![registry_id, now],
                    )
                    .await?,
                None => self
                    .backend
                    .query(
                        "SELECT disposition_id, registry_id, subject_ref, advisory_id, decision,
                                justification, expires_at, reviewed_by, reviewed_at, revoked_at
                         FROM assessment_dispositions
                         WHERE registry_id = ?1
                         ORDER BY reviewed_at DESC, disposition_id DESC",
                        &vals![registry_id],
                    )
                    .await?,
            };
        rows.iter().map(decode_disposition_row).collect()
    }

    /// Revokes an active disposition scoped to `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn revoke_assessment_disposition(
        &self,
        registry_id: i64,
        disposition_id: &str,
        now: i64,
    ) -> Result<bool> {
        let affected = self
            .backend
            .execute(
                "UPDATE assessment_dispositions
                 SET revoked_at = ?1
                 WHERE registry_id = ?2 AND disposition_id = ?3 AND revoked_at IS NULL",
                &vals![now, registry_id, disposition_id],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Atomically creates a caller-allocated security disposition, appends its
    /// `audit_log` row, and commits its `topology_plans` row in one checked SQL
    /// batch (`CTL-2`, `CTL-5`, `CTL-13`).
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, plan commit predicates fail, or
    /// SQL execution fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_assessment_disposition_with_plan(
        &self,
        disposition_id: &str,
        registry_id: i64,
        subject_ref: &str,
        advisory_id: &str,
        decision: DispositionDecision,
        justification: &str,
        expires_at: i64,
        reviewed_by: &str,
        now: i64,
        audit: &crate::db::NewAuditLogEntry<'_>,
        commit: &crate::db::AtomicPlanCommit<'_>,
    ) -> Result<()> {
        if subject_ref.trim().is_empty() || advisory_id.trim().is_empty() {
            bail!("disposition requires non-empty subject_ref and advisory_id");
        }
        if justification.trim().is_empty() || justification.len() > 2048 {
            bail!("disposition justification must be 1..=2048 bytes");
        }
        if expires_at <= now {
            bail!("disposition expires_at must be strictly in the future");
        }
        self.backend
            .checked_batch(&[
                Self::atomic_commit_topology_plan_statement(commit)?,
                crate::backend::Statement::new(
                    "INSERT INTO assessment_dispositions
                        (disposition_id, registry_id, subject_ref, advisory_id, decision,
                         justification, expires_at, reviewed_by, reviewed_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    vals![
                        disposition_id,
                        registry_id,
                        subject_ref,
                        advisory_id,
                        decision.as_str(),
                        justification,
                        expires_at,
                        reviewed_by,
                        now
                    ],
                )
                .expecting(1),
                Self::audit_log_statement(audit),
            ])
            .await
    }

    /// Atomically revokes an active disposition, appends its `audit_log` row,
    /// and commits its `topology_plans` row in one checked SQL batch (`CTL-2`,
    /// `CTL-5`, `CTL-13`).
    ///
    /// # Errors
    ///
    /// Returns an error if the plan commit predicates fail, the disposition is
    /// not active, or SQL execution fails.
    pub async fn revoke_assessment_disposition_with_plan(
        &self,
        registry_id: i64,
        disposition_id: &str,
        now: i64,
        audit: &crate::db::NewAuditLogEntry<'_>,
        commit: &crate::db::AtomicPlanCommit<'_>,
    ) -> Result<()> {
        self.backend
            .checked_batch(&[
                Self::atomic_commit_topology_plan_statement(commit)?,
                crate::backend::Statement::new(
                    "UPDATE assessment_dispositions
                     SET revoked_at = ?1
                     WHERE registry_id = ?2 AND disposition_id = ?3 AND revoked_at IS NULL",
                    vals![now, registry_id, disposition_id],
                )
                .expecting(1),
                Self::audit_log_statement(audit),
            ])
            .await
    }
}
