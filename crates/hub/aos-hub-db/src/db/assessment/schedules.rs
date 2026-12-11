//! Recurring assessment schedule persistence and due-slot advancement.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use aos_assessment::model::AssessmentProfile;

use crate::backend::Statement;
use crate::db::Database;

use super::records::{AssessmentScheduleRecord, decode_schedule_row};

/// Maximum compare-and-swap retry attempts for schedule upserts.
const MAX_SCHEDULE_CAS_RETRIES: usize = 8;

impl Database {
    /// Lists recurring schedules configured for `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn list_assessment_schedules(
        &self,
        registry_id: i64,
    ) -> Result<Vec<AssessmentScheduleRecord>> {
        let rows = self
            .backend
            .query(
                "SELECT schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                        service_account_id, next_due_at, last_run_at, last_scan_id, revision,
                        created_by, updated_at
                 FROM assessment_schedules
                 WHERE registry_id = ?1
                 ORDER BY name ASC",
                &vals![registry_id],
            )
            .await?;

        rows.iter().map(decode_schedule_row).collect()
    }

    /// Creates or updates a named recurring schedule for `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or SQL execution fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_assessment_schedule(
        &self,
        registry_id: i64,
        name: &str,
        profiles: &[AssessmentProfile],
        interval_seconds: i64,
        enabled: bool,
        service_account_id: Option<i64>,
        actor: &str,
        now: i64,
    ) -> Result<AssessmentScheduleRecord> {
        if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            bail!("schedule name must be 1..=128 non-control bytes");
        }
        if profiles.is_empty() {
            bail!("schedule requires at least one profile");
        }
        if !(300..=2_592_000).contains(&interval_seconds) {
            bail!("schedule interval_seconds must be between 300 and 2592000");
        }

        if let Some(sa_id) = service_account_id {
            let valid_sa = self
                .backend
                .query_opt(
                    "SELECT 1 FROM service_accounts sa
                     JOIN registries r ON r.id = ?1
                     JOIN orgs o ON o.id = r.org_id
                     WHERE sa.id = ?2 AND sa.org_id = r.org_id AND o.deleted_at IS NULL",
                    &vals![registry_id, sa_id],
                )
                .await?
                .is_some();
            if !valid_sa {
                bail!(
                    "service account {sa_id} does not belong to registry {registry_id}'s organization"
                );
            }
        }

        let sorted_profiles: Vec<AssessmentProfile> = profiles
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let profiles_json =
            serde_json::to_string(&sorted_profiles).context("serializing schedule profiles")?;
        let next_due_at = now.saturating_add(interval_seconds);
        let enabled_int = if enabled { 1_i64 } else { 0_i64 };

        for attempt in 0..MAX_SCHEDULE_CAS_RETRIES {
            if let Some(existing_row) = self
                .backend
                .query_opt(
                    "SELECT schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                            service_account_id, next_due_at, last_run_at, last_scan_id, revision,
                            created_by, updated_at
                     FROM assessment_schedules
                     WHERE registry_id = ?1 AND name = ?2",
                    &vals![registry_id, name],
                )
                .await?
            {
                let existing = decode_schedule_row(&existing_row)?;
                let next_rev = existing.revision + 1;
                match self
                    .backend
                    .checked_batch(&[Statement::new(
                        "UPDATE assessment_schedules
                         SET profiles_json = ?1, interval_seconds = ?2, enabled = ?3,
                             service_account_id = ?4, next_due_at = ?5, revision = ?6,
                             created_by = ?7, updated_at = ?8
                         WHERE schedule_id = ?9 AND revision = ?10
                           AND (CAST(?4 AS BIGINT) IS NULL OR EXISTS (
                             SELECT 1 FROM service_accounts sa
                             JOIN registries r ON r.id = assessment_schedules.registry_id
                             JOIN orgs o ON o.id = r.org_id
                             WHERE sa.id = ?4 AND sa.org_id = r.org_id AND o.deleted_at IS NULL
                           ))",
                        vals![
                            profiles_json,
                            interval_seconds,
                            enabled_int,
                            service_account_id,
                            next_due_at,
                            next_rev,
                            actor,
                            now,
                            existing.schedule_id,
                            existing.revision
                        ],
                    )
                    .expecting(1)])
                    .await
                {
                    Ok(()) => {
                        return Ok(AssessmentScheduleRecord {
                            schedule_id: existing.schedule_id,
                            registry_id,
                            name: name.to_owned(),
                            profiles: sorted_profiles,
                            interval_seconds,
                            enabled,
                            service_account_id,
                            next_due_at,
                            last_run_at: existing.last_run_at,
                            last_scan_id: existing.last_scan_id,
                            revision: next_rev,
                            created_by: actor.to_owned(),
                            updated_at: now,
                        });
                    }
                    Err(error) => {
                        // Retry on optimistic-concurrency conflict (for example, a concurrent
                        // `advance_assessment_schedule_due` or delete) so metadata stays
                        // monotonic and due-slot progress is never clobbered.
                        let current_revision: Option<i64> = self
                            .backend
                            .query_opt(
                                "SELECT revision FROM assessment_schedules WHERE schedule_id = ?1",
                                &vals![existing.schedule_id],
                            )
                            .await?
                            .map(|row| row.get(0))
                            .transpose()?;
                        if current_revision != Some(existing.revision)
                            && attempt + 1 < MAX_SCHEDULE_CAS_RETRIES
                        {
                            continue;
                        }
                        return Err(error);
                    }
                }
            }

            let schedule_id = format!("sched-{}", uuid::Uuid::new_v4().simple());
            match self
                .backend
                .checked_batch(&[Statement::new(
                    "INSERT INTO assessment_schedules
                        (schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                         service_account_id, next_due_at, revision, created_by, updated_at)
                     SELECT ?1, r.id, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10
                       FROM registries r
                      WHERE r.id = ?2
                        AND (CAST(?7 AS BIGINT) IS NULL OR EXISTS (
                          SELECT 1 FROM service_accounts sa
                          JOIN orgs o ON o.id = r.org_id
                          WHERE sa.id = ?7 AND sa.org_id = r.org_id AND o.deleted_at IS NULL
                        ))",
                    vals![
                        schedule_id,
                        registry_id,
                        name,
                        profiles_json,
                        interval_seconds,
                        enabled_int,
                        service_account_id,
                        next_due_at,
                        actor,
                        now
                    ],
                )
                .expecting(1)])
                .await
            {
                Ok(()) => {
                    return Ok(AssessmentScheduleRecord {
                        schedule_id,
                        registry_id,
                        name: name.to_owned(),
                        profiles: sorted_profiles,
                        interval_seconds,
                        enabled,
                        service_account_id,
                        next_due_at,
                        last_run_at: None,
                        last_scan_id: None,
                        revision: 1,
                        created_by: actor.to_owned(),
                        updated_at: now,
                    });
                }
                Err(error) => {
                    let created_concurrently = self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM assessment_schedules
                             WHERE registry_id = ?1 AND name = ?2",
                            &vals![registry_id, name],
                        )
                        .await?
                        .is_some();
                    if created_concurrently && attempt + 1 < MAX_SCHEDULE_CAS_RETRIES {
                        continue;
                    }
                    return Err(error);
                }
            }
        }

        bail!("exhausted CAS retries upserting assessment schedule '{name}'")
    }

    /// Deletes a recurring schedule scoped to `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn delete_assessment_schedule(
        &self,
        registry_id: i64,
        schedule_id: &str,
    ) -> Result<bool> {
        let affected = self
            .backend
            .execute(
                "DELETE FROM assessment_schedules WHERE registry_id = ?1 AND schedule_id = ?2",
                &vals![registry_id, schedule_id],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Loads one schedule by `(registry_id, name)`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn get_assessment_schedule_by_name(
        &self,
        registry_id: i64,
        name: &str,
    ) -> Result<Option<AssessmentScheduleRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                        service_account_id, next_due_at, last_run_at, last_scan_id, revision,
                        created_by, updated_at
                 FROM assessment_schedules
                 WHERE registry_id = ?1 AND name = ?2",
                &vals![registry_id, name],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_schedule_row(&row)?))
    }

    /// Loads one schedule by `(registry_id, schedule_id)`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn get_assessment_schedule(
        &self,
        registry_id: i64,
        schedule_id: &str,
    ) -> Result<Option<AssessmentScheduleRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                        service_account_id, next_due_at, last_run_at, last_scan_id, revision,
                        created_by, updated_at
                 FROM assessment_schedules
                 WHERE registry_id = ?1 AND schedule_id = ?2",
                &vals![registry_id, schedule_id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_schedule_row(&row)?))
    }

    /// Atomically creates or CAS-updates a named recurring schedule, appends
    /// its `audit_log` row, and commits its `topology_plans` row in one checked
    /// SQL batch (`CTL-2`, `CTL-5`, `CTL-13`).
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, the CAS revision is stale, plan
    /// commit predicates fail, or SQL execution fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_assessment_schedule_with_plan(
        &self,
        existing: Option<&AssessmentScheduleRecord>,
        schedule_id: &str,
        registry_id: i64,
        name: &str,
        profiles: &[AssessmentProfile],
        interval_seconds: i64,
        enabled: bool,
        service_account_id: Option<i64>,
        actor: &str,
        now: i64,
        audit: &crate::db::NewAuditLogEntry<'_>,
        commit: &crate::db::AtomicPlanCommit<'_>,
    ) -> Result<()> {
        if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            bail!("schedule name must be 1..=128 non-control bytes");
        }
        if profiles.is_empty() {
            bail!("schedule requires at least one profile");
        }
        if !(300..=2_592_000).contains(&interval_seconds) {
            bail!("schedule interval_seconds must be between 300 and 2592000");
        }
        let sorted_profiles: Vec<AssessmentProfile> = profiles
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let profiles_json =
            serde_json::to_string(&sorted_profiles).context("serializing schedule profiles")?;
        let next_due_at = now.saturating_add(interval_seconds);
        let enabled_int = if enabled { 1_i64 } else { 0_i64 };

        let mutation = if let Some(existing) = existing {
            let next_rev = existing.revision + 1;
            Statement::new(
                "UPDATE assessment_schedules
                 SET profiles_json = ?1, interval_seconds = ?2, enabled = ?3,
                     service_account_id = ?4, next_due_at = ?5, revision = ?6,
                     created_by = ?7, updated_at = ?8
                 WHERE schedule_id = ?9 AND revision = ?10
                   AND (CAST(?4 AS BIGINT) IS NULL OR EXISTS (
                     SELECT 1 FROM service_accounts sa
                     JOIN registries r ON r.id = assessment_schedules.registry_id
                     JOIN orgs o ON o.id = r.org_id
                     WHERE sa.id = ?4 AND sa.org_id = r.org_id AND o.deleted_at IS NULL
                   ))",
                vals![
                    profiles_json,
                    interval_seconds,
                    enabled_int,
                    service_account_id,
                    next_due_at,
                    next_rev,
                    actor,
                    now,
                    existing.schedule_id,
                    existing.revision
                ],
            )
            .expecting(1)
        } else {
            Statement::new(
                "INSERT INTO assessment_schedules
                    (schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                     service_account_id, next_due_at, revision, created_by, updated_at)
                 SELECT ?1, r.id, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10
                   FROM registries r
                  WHERE r.id = ?2
                    AND (CAST(?7 AS BIGINT) IS NULL OR EXISTS (
                      SELECT 1 FROM service_accounts sa
                      JOIN orgs o ON o.id = r.org_id
                      WHERE sa.id = ?7 AND sa.org_id = r.org_id AND o.deleted_at IS NULL
                    ))",
                vals![
                    schedule_id,
                    registry_id,
                    name,
                    profiles_json,
                    interval_seconds,
                    enabled_int,
                    service_account_id,
                    next_due_at,
                    actor,
                    now
                ],
            )
            .expecting(1)
        };
        self.backend
            .checked_batch(&[
                Self::atomic_commit_topology_plan_statement(commit)?,
                mutation,
                Self::audit_log_statement(audit),
            ])
            .await
    }

    /// Atomically deletes (or records absence of) one recurring schedule,
    /// appends its `audit_log` row, and commits its `topology_plans` row in one
    /// checked SQL batch (`CTL-2`, `CTL-5`, `CTL-13`).
    ///
    /// # Errors
    ///
    /// Returns an error if the plan commit predicates fail, the presence
    /// expectation changed concurrently, or SQL execution fails.
    pub async fn delete_assessment_schedule_with_plan(
        &self,
        registry_id: i64,
        schedule_id: &str,
        expect_present: bool,
        audit: &crate::db::NewAuditLogEntry<'_>,
        commit: &crate::db::AtomicPlanCommit<'_>,
    ) -> Result<()> {
        let mut statements = Vec::with_capacity(3);
        statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        if expect_present {
            statements.push(
                Statement::new(
                    "DELETE FROM assessment_schedules WHERE registry_id = ?1 AND schedule_id = ?2",
                    vals![registry_id, schedule_id],
                )
                .expecting(1),
            );
        }
        statements.push(Self::audit_log_statement(audit));
        self.backend.checked_batch(&statements).await
    }

    /// Returns up to `limit` enabled schedules whose `next_due_at <= now`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn list_due_assessment_schedules(
        &self,
        now: i64,
        limit: u32,
    ) -> Result<Vec<AssessmentScheduleRecord>> {
        let limit = i64::from(limit.clamp(1, 200));
        let rows = self
            .backend
            .query(
                "SELECT schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                        service_account_id, next_due_at, last_run_at, last_scan_id, revision,
                        created_by, updated_at
                 FROM assessment_schedules
                 WHERE enabled = 1 AND next_due_at <= ?1
                 ORDER BY next_due_at ASC, schedule_id ASC
                 LIMIT ?2",
                &vals![now, limit],
            )
            .await?;
        rows.iter().map(decode_schedule_row).collect()
    }

    /// Advances a due schedule's `next_due_at` and records the triggered `scan_id`.
    ///
    /// Uses optimistic concurrency on `expected_revision` so concurrent dispatchers
    /// cannot double-fire the same due slot.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn advance_assessment_schedule_due(
        &self,
        schedule_id: &str,
        expected_revision: i64,
        scan_id: Option<&str>,
        next_due_at: i64,
        now: i64,
    ) -> Result<bool> {
        let next_rev = expected_revision + 1;
        let affected = self
            .backend
            .execute(
                "UPDATE assessment_schedules
                 SET next_due_at = ?1, last_run_at = ?2, last_scan_id = ?3, revision = ?4, updated_at = ?2
                 WHERE schedule_id = ?5 AND revision = ?6",
                &vals![
                    next_due_at,
                    now,
                    scan_id.map(str::to_owned),
                    next_rev,
                    schedule_id,
                    expected_revision
                ],
            )
            .await?;
        Ok(affected == 1)
    }
}
