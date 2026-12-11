//! Assessment alert listing and acknowledgement persistence.

use anyhow::Result;

use crate::db::Database;

use super::records::{AssessmentAlertRecord, AssessmentAlertState, KeysetPage, decode_alert_row};

impl Database {
    /// Lists assessment alerts for `registry_id` with optional state filter and keyset cursor.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn list_assessment_alerts(
        &self,
        registry_id: i64,
        state_filter: Option<AssessmentAlertState>,
        page_size: u32,
        page_token: Option<&str>,
    ) -> Result<KeysetPage<AssessmentAlertRecord>> {
        let limit = i64::from(page_size.clamp(1, 200));
        let fetch = limit + 1;
        let after = page_token.unwrap_or("");

        let rows =
            match state_filter {
                Some(state) => self
                    .backend
                    .query(
                        "SELECT alert_id, registry_id, subject_ref, profile, finding_key, severity,
                                state, title, first_seen_at, last_seen_at, resolved_at,
                                acknowledged_by, acknowledged_at, acknowledgement_note, revision,
                                last_scan_id
                         FROM assessment_alerts
                         WHERE registry_id = ?1 AND state = ?2 AND alert_id > ?3
                         ORDER BY alert_id ASC
                         LIMIT ?4",
                        &vals![registry_id, state.as_str(), after, fetch],
                    )
                    .await?,
                None => self
                    .backend
                    .query(
                        "SELECT alert_id, registry_id, subject_ref, profile, finding_key, severity,
                                state, title, first_seen_at, last_seen_at, resolved_at,
                                acknowledged_by, acknowledged_at, acknowledgement_note, revision,
                                last_scan_id
                         FROM assessment_alerts
                         WHERE registry_id = ?1 AND alert_id > ?2
                         ORDER BY alert_id ASC
                         LIMIT ?3",
                        &vals![registry_id, after, fetch],
                    )
                    .await?,
            };

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_alert_row(row)?);
        }
        let next_page_token = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|last| last.alert_id.clone())
        } else {
            None
        };

        Ok(KeysetPage {
            items,
            next_page_token,
        })
    }

    /// Acknowledges an active alert using optimistic concurrency on `expected_revision`.
    ///
    /// Returns `Ok(None)` when the alert does not exist, is already resolved, or
    /// `expected_revision` does not match the current row revision.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn acknowledge_assessment_alert(
        &self,
        registry_id: i64,
        alert_id: &str,
        expected_revision: i64,
        actor: &str,
        note: Option<&str>,
        now: i64,
    ) -> Result<Option<AssessmentAlertRecord>> {
        let next_rev = expected_revision + 1;
        let bounded_note = note.map(|raw| {
            raw.chars()
                .filter(|c| !c.is_control())
                .take(1024)
                .collect::<String>()
        });

        let affected = self
            .backend
            .execute(
                "UPDATE assessment_alerts
                 SET state = 'acknowledged',
                     acknowledged_by = ?1,
                     acknowledged_at = ?2,
                     acknowledgement_note = ?3,
                     revision = ?4
                 WHERE registry_id = ?5
                   AND alert_id = ?6
                   AND revision = ?7
                   AND state IN ('open', 'acknowledged')",
                &vals![
                    actor,
                    now,
                    bounded_note,
                    next_rev,
                    registry_id,
                    alert_id,
                    expected_revision
                ],
            )
            .await?;

        if affected == 0 {
            return Ok(None);
        }

        let Some(row) = self
            .backend
            .query_opt(
                "SELECT alert_id, registry_id, subject_ref, profile, finding_key, severity,
                        state, title, first_seen_at, last_seen_at, resolved_at,
                        acknowledged_by, acknowledged_at, acknowledgement_note, revision,
                        last_scan_id
                 FROM assessment_alerts
                 WHERE registry_id = ?1 AND alert_id = ?2",
                &vals![registry_id, alert_id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_alert_row(&row)?))
    }

    /// Loads one assessment alert by `(registry_id, alert_id)`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn get_assessment_alert(
        &self,
        registry_id: i64,
        alert_id: &str,
    ) -> Result<Option<AssessmentAlertRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT alert_id, registry_id, subject_ref, profile, finding_key, severity,
                        state, title, first_seen_at, last_seen_at, resolved_at,
                        acknowledged_by, acknowledged_at, acknowledgement_note, revision,
                        last_scan_id
                 FROM assessment_alerts
                 WHERE registry_id = ?1 AND alert_id = ?2",
                &vals![registry_id, alert_id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_alert_row(&row)?))
    }

    /// Atomically acknowledges an active alert at `expected_revision`, appends
    /// its `audit_log` row, and commits its `topology_plans` row in one checked
    /// SQL batch (`CTL-2`, `CTL-5`, `CTL-13`).
    ///
    /// # Errors
    ///
    /// Returns an error when the plan commit predicates fail, the alert is
    /// missing/resolved/changed revision, or SQL execution fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn acknowledge_assessment_alert_with_plan(
        &self,
        registry_id: i64,
        alert_id: &str,
        expected_revision: i64,
        actor: &str,
        note: Option<&str>,
        now: i64,
        audit: &crate::db::NewAuditLogEntry<'_>,
        commit: &crate::db::AtomicPlanCommit<'_>,
    ) -> Result<()> {
        let next_rev = expected_revision + 1;
        let bounded_note = note.map(|raw| {
            raw.chars()
                .filter(|c| !c.is_control())
                .take(1024)
                .collect::<String>()
        });
        self.backend
            .checked_batch(&[
                Self::atomic_commit_topology_plan_statement(commit)?,
                crate::backend::Statement::new(
                    "UPDATE assessment_alerts
                     SET state = 'acknowledged',
                         acknowledged_by = ?1,
                         acknowledged_at = ?2,
                         acknowledgement_note = ?3,
                         revision = ?4
                     WHERE registry_id = ?5
                       AND alert_id = ?6
                       AND revision = ?7
                       AND state IN ('open', 'acknowledged')",
                    vals![
                        actor,
                        now,
                        bounded_note,
                        next_rev,
                        registry_id,
                        alert_id,
                        expected_revision
                    ],
                )
                .expecting(1),
                Self::audit_log_statement(audit),
            ])
            .await
    }
}
