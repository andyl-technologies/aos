//! Inventory admission, scan lifecycle, materialized heads, and advisory cache queries.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use aos_assessment::evaluator::{PackageAssessmentV1, SubjectAssessment};
use aos_assessment::model::{
    AdvisoryProvider, AdvisoryRecord, AssessmentProfile, CoverageState, Severity,
    SubjectDeclaration,
};
use aos_core::Sha256Digest;

use crate::backend::{CheckedStatement, Statement};
use crate::db::Database;

use super::records::{
    AlertTransitionSummary, AssessmentAlertRecord, AssessmentAlertState, AssessmentHeadRecord,
    AssessmentInventoryRecord, AssessmentScanRecord, AssessmentScanState, KeysetPage,
    decode_alert_row, decode_head_row, decode_inventory_row, decode_scan_row,
};

/// Maximum compare-and-swap retry attempts for concurrent assessment mutations.
const MAX_ASSESSMENT_CAS_RETRIES: usize = 8;

impl Database {
    /// Admits a canonical subject inventory for a registry, reusing an existing
    /// row when the exact digest was already admitted.
    ///
    /// Handles concurrent admission races on both `(registry_id, inventory_digest)`
    /// and `(registry_id, revision)` via bounded re-read retries.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or SQL execution fails, or if revision
    /// contention exhausts the bounded retry budget.
    pub async fn admit_assessment_inventory(
        &self,
        registry_id: i64,
        subjects: &[SubjectDeclaration],
        now: i64,
    ) -> Result<AssessmentInventoryRecord> {
        let digest =
            Sha256Digest::of_canonical("aos.assessment-inventory/v1", &subjects)?.to_string();
        let subjects_json =
            serde_json::to_string(subjects).context("serializing assessment inventory")?;
        let subject_count = i64::try_from(subjects.len()).unwrap_or(i64::MAX);

        for attempt in 0..MAX_ASSESSMENT_CAS_RETRIES {
            if let Some(existing) = self
                .backend
                .query_opt(
                    "SELECT id, registry_id, inventory_digest, revision, subject_count, subjects_json, admitted_at
                     FROM assessment_inventories
                     WHERE registry_id = ?1 AND inventory_digest = ?2",
                    &vals![registry_id, digest],
                )
                .await?
            {
                return decode_inventory_row(&existing);
            }

            let next_revision: i64 = self
                .backend
                .query_opt(
                    "SELECT COALESCE(MAX(revision), 0) + 1 FROM assessment_inventories WHERE registry_id = ?1",
                    &vals![registry_id],
                )
                .await?
                .map(|row| row.get::<i64>(0))
                .transpose()?
                .unwrap_or(1);

            match self
                .backend
                .execute_insert(
                    "INSERT INTO assessment_inventories
                        (registry_id, inventory_digest, revision, subject_count, subjects_json, admitted_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    &vals![
                        registry_id,
                        digest,
                        next_revision,
                        subject_count,
                        subjects_json,
                        now
                    ],
                )
                .await
            {
                Ok(id) => {
                    return Ok(AssessmentInventoryRecord {
                        id,
                        registry_id,
                        inventory_digest: digest,
                        revision: next_revision,
                        subject_count,
                        subjects: subjects.to_vec(),
                        admitted_at: now,
                    });
                }
                Err(error) => {
                    // A concurrent caller may have admitted the exact same digest.
                    if let Some(existing) = self
                        .backend
                        .query_opt(
                            "SELECT id, registry_id, inventory_digest, revision, subject_count, subjects_json, admitted_at
                             FROM assessment_inventories
                             WHERE registry_id = ?1 AND inventory_digest = ?2",
                            &vals![registry_id, digest],
                        )
                        .await?
                    {
                        return decode_inventory_row(&existing);
                    }

                    // A concurrent caller with a different digest may have claimed `next_revision`.
                    let revision_claimed = self
                        .backend
                        .query_opt(
                            "SELECT 1 FROM assessment_inventories
                             WHERE registry_id = ?1 AND revision = ?2",
                            &vals![registry_id, next_revision],
                        )
                        .await?
                        .is_some();
                    if revision_claimed && attempt + 1 < MAX_ASSESSMENT_CAS_RETRIES {
                        continue;
                    }

                    return Err(error);
                }
            }
        }

        bail!("exhausted retries admitting assessment inventory for registry {registry_id}")
    }

    /// Returns the most recently admitted inventory for `registry_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or JSON decoding failure.
    pub async fn latest_assessment_inventory(
        &self,
        registry_id: i64,
    ) -> Result<Option<AssessmentInventoryRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT id, registry_id, inventory_digest, revision, subject_count, subjects_json, admitted_at
                 FROM assessment_inventories
                 WHERE registry_id = ?1
                 ORDER BY revision DESC
                 LIMIT 1",
                &vals![registry_id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_inventory_row(&row)?))
    }

    /// Returns a specific admitted inventory by row ID.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or JSON decoding failure.
    pub async fn assessment_inventory_by_id(
        &self,
        inventory_id: i64,
    ) -> Result<Option<AssessmentInventoryRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT id, registry_id, inventory_digest, revision, subject_count, subjects_json, admitted_at
                 FROM assessment_inventories
                 WHERE id = ?1",
                &vals![inventory_id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_inventory_row(&row)?))
    }

    /// Creates a queued scan operation, returning the existing record if
    /// `(registry_id, idempotency_key)` was already admitted.
    ///
    /// # Errors
    ///
    /// Returns an error if `profiles` is empty or SQL execution fails.
    pub async fn create_assessment_scan(
        &self,
        registry_id: i64,
        inventory_id: i64,
        profiles: &[AssessmentProfile],
        requested_by: &str,
        idempotency_key: Option<&str>,
        now: i64,
    ) -> Result<(AssessmentScanRecord, bool)> {
        if profiles.is_empty() {
            bail!("assessment scan requires at least one profile");
        }
        let sorted_profiles: Vec<AssessmentProfile> = profiles
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        if let Some(key) = idempotency_key
            && let Some(existing) = self
                .backend
                .query_opt(
                    "SELECT scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                            idempotency_key, assessment_digest, result_json, summary_updates,
                            summary_vulns, summary_coverage_gaps, error_summary, created_at,
                            started_at, completed_at
                     FROM assessment_scans
                     WHERE registry_id = ?1 AND idempotency_key = ?2",
                    &vals![registry_id, key],
                )
                .await?
        {
            return Ok((decode_scan_row(&existing)?, false));
        }

        let scan_id = format!("scan-{}", uuid::Uuid::new_v4().simple());
        let profiles_json =
            serde_json::to_string(&sorted_profiles).context("serializing scan profiles")?;

        if let Err(error) = self
            .backend
            .execute(
                "INSERT INTO assessment_scans
                    (scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                     idempotency_key, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7)",
                &vals![
                    scan_id,
                    registry_id,
                    inventory_id,
                    profiles_json,
                    requested_by,
                    idempotency_key.map(str::to_owned),
                    now
                ],
            )
            .await
        {
            // A concurrent request with the same `(registry_id, idempotency_key)`
            // may have committed after our pre-check; return that winner cleanly.
            if let Some(key) = idempotency_key
                && let Some(existing) = self
                    .backend
                    .query_opt(
                        "SELECT scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                                idempotency_key, assessment_digest, result_json, summary_updates,
                                summary_vulns, summary_coverage_gaps, error_summary, created_at,
                                started_at, completed_at
                         FROM assessment_scans
                         WHERE registry_id = ?1 AND idempotency_key = ?2",
                        &vals![registry_id, key],
                    )
                    .await?
            {
                return Ok((decode_scan_row(&existing)?, false));
            }
            return Err(error);
        }

        Ok((
            AssessmentScanRecord {
                scan_id,
                registry_id,
                inventory_id,
                profiles: sorted_profiles,
                state: AssessmentScanState::Queued,
                requested_by: requested_by.to_owned(),
                idempotency_key: idempotency_key.map(str::to_owned),
                assessment_digest: None,
                result_json: None,
                summary_updates: 0,
                summary_vulns: 0,
                summary_coverage_gaps: 0,
                error_summary: None,
                created_at: now,
                started_at: None,
                completed_at: None,
            },
            true,
        ))
    }

    /// Loads one scan record scoped to `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn get_assessment_scan(
        &self,
        registry_id: i64,
        scan_id: &str,
    ) -> Result<Option<AssessmentScanRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                        idempotency_key, assessment_digest, result_json, summary_updates,
                        summary_vulns, summary_coverage_gaps, error_summary, created_at,
                        started_at, completed_at
                 FROM assessment_scans
                 WHERE registry_id = ?1 AND scan_id = ?2",
                &vals![registry_id, scan_id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_scan_row(&row)?))
    }

    /// Loads one completed scan matching `assessment_digest` scoped to `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or decoding failure.
    pub async fn get_assessment_by_digest(
        &self,
        registry_id: i64,
        assessment_digest: &str,
    ) -> Result<Option<AssessmentScanRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                        idempotency_key, assessment_digest, result_json, summary_updates,
                        summary_vulns, summary_coverage_gaps, error_summary, created_at,
                        started_at, completed_at
                 FROM assessment_scans
                 WHERE registry_id = ?1 AND assessment_digest = ?2
                 ORDER BY completed_at DESC, scan_id DESC
                 LIMIT 1",
                &vals![registry_id, assessment_digest],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_scan_row(&row)?))
    }

    /// Lists scans for `registry_id` ordered newest-first using keyset pagination.
    ///
    /// Page tokens encode `"<created_at>:<scan_id>"`.
    ///
    /// # Errors
    ///
    /// Returns an error if `page_token` is malformed or SQL fails.
    pub async fn list_assessment_scans(
        &self,
        registry_id: i64,
        page_size: u32,
        page_token: Option<&str>,
    ) -> Result<KeysetPage<AssessmentScanRecord>> {
        let limit = i64::from(page_size.clamp(1, 200));
        let fetch = limit + 1;

        let rows = if let Some(token) = page_token.filter(|t| !t.is_empty()) {
            let (ts_str, scan_id) = token
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("malformed scan page_token"))?;
            let ts: i64 = ts_str
                .parse()
                .context("invalid timestamp in scan page_token")?;
            self.backend
                .query(
                    "SELECT scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                            idempotency_key, assessment_digest, result_json, summary_updates,
                            summary_vulns, summary_coverage_gaps, error_summary, created_at,
                            started_at, completed_at
                     FROM assessment_scans
                     WHERE registry_id = ?1
                       AND (created_at < ?2 OR (created_at = ?2 AND scan_id < ?3))
                     ORDER BY created_at DESC, scan_id DESC
                     LIMIT ?4",
                    &vals![registry_id, ts, scan_id, fetch],
                )
                .await?
        } else {
            self.backend
                .query(
                    "SELECT scan_id, registry_id, inventory_id, profiles_json, state, requested_by,
                            idempotency_key, assessment_digest, result_json, summary_updates,
                            summary_vulns, summary_coverage_gaps, error_summary, created_at,
                            started_at, completed_at
                     FROM assessment_scans
                     WHERE registry_id = ?1
                     ORDER BY created_at DESC, scan_id DESC
                     LIMIT ?2",
                    &vals![registry_id, fetch],
                )
                .await?
        };

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_scan_row(row)?);
        }
        let next_page_token = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items
                .last()
                .map(|last| format!("{}:{}", last.created_at, last.scan_id))
        } else {
            None
        };

        Ok(KeysetPage {
            items,
            next_page_token,
        })
    }

    /// Transitions a `queued` scan to `running`. Returns `false` if already claimed or terminal.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn claim_assessment_scan(
        &self,
        registry_id: i64,
        scan_id: &str,
        now: i64,
    ) -> Result<bool> {
        let affected = self
            .backend
            .execute(
                "UPDATE assessment_scans
                 SET state = 'running', started_at = ?1
                 WHERE registry_id = ?2 AND scan_id = ?3 AND state = 'queued'",
                &vals![now, registry_id, scan_id],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Cancels a `queued` or `running` scan. Returns `false` if already terminal.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn cancel_assessment_scan(
        &self,
        registry_id: i64,
        scan_id: &str,
        now: i64,
    ) -> Result<bool> {
        let affected = self
            .backend
            .execute(
                "UPDATE assessment_scans
                 SET state = 'cancelled', completed_at = ?1
                 WHERE registry_id = ?2 AND scan_id = ?3 AND state IN ('queued', 'running')",
                &vals![now, registry_id, scan_id],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Marks a `running` scan as `failed` with a bounded sanitized diagnostic.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL failure.
    pub async fn fail_assessment_scan(
        &self,
        registry_id: i64,
        scan_id: &str,
        error_summary: &str,
        now: i64,
    ) -> Result<bool> {
        let bounded: String = error_summary
            .chars()
            .filter(|c| !c.is_control())
            .take(512)
            .collect();
        let affected = self
            .backend
            .execute(
                "UPDATE assessment_scans
                 SET state = 'failed', error_summary = ?1, completed_at = ?2
                 WHERE registry_id = ?3 AND scan_id = ?4 AND state IN ('queued', 'running')",
                &vals![bounded, now, registry_id, scan_id],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Atomically commits a completed assessment result, updates `assessment_heads`,
    /// and reconciles `assessment_alerts` (opening new findings and resolving cleared ones).
    ///
    /// Every alert update is guarded by `AND revision = ?` with `.expecting(1)`
    /// inside a bounded re-read retry loop so concurrent alert acknowledgements
    /// are never clobbered and revisions remain strictly monotonic.
    ///
    /// # Errors
    ///
    /// Returns an error if the scan is no longer `running`, the checked batch
    /// fails, or alert CAS contention exhausts the bounded retry budget.
    pub async fn complete_assessment_scan(
        &self,
        registry_id: i64,
        scan_id: &str,
        assessment: &PackageAssessmentV1,
        freshness_ttl_seconds: i64,
        now: i64,
    ) -> Result<AlertTransitionSummary> {
        let result_json =
            serde_json::to_string(assessment).context("serializing PackageAssessmentV1")?;
        let digest = assessment.assessment_digest.to_string();
        let evaluated_at = i64::try_from(assessment.evaluated_at.unix_seconds()).unwrap_or(now);
        let expires_at = evaluated_at.saturating_add(freshness_ttl_seconds.max(60));

        // Subjects whose coverage is complete determine which prior alerts can
        // be resolved when no longer reproduced.
        let assessed_profiles: BTreeSet<(String, AssessmentProfile)> = assessment
            .subjects
            .iter()
            .flat_map(|subject| {
                subject
                    .coverage
                    .iter()
                    .filter(|cov| cov.state == CoverageState::Complete)
                    .map(move |cov| (subject.subject_ref.clone(), cov.profile))
            })
            .collect();

        for attempt in 0..MAX_ASSESSMENT_CAS_RETRIES {
            // Load existing alerts for this registry so opened/resolved transitions
            // are reconciled deterministically under exact revision CAS.
            let existing_rows = self
                .backend
                .query(
                    "SELECT alert_id, registry_id, subject_ref, profile, finding_key, severity, state,
                            title, first_seen_at, last_seen_at, resolved_at, acknowledged_by,
                            acknowledged_at, acknowledgement_note, revision, last_scan_id
                     FROM assessment_alerts
                     WHERE registry_id = ?1",
                    &vals![registry_id],
                )
                .await?;

            let mut existing_by_key: BTreeMap<
                (String, AssessmentProfile, String),
                AssessmentAlertRecord,
            > = BTreeMap::new();
            for row in &existing_rows {
                let alert = decode_alert_row(row)?;
                existing_by_key.insert(
                    (
                        alert.subject_ref.clone(),
                        alert.profile,
                        alert.finding_key.clone(),
                    ),
                    alert,
                );
            }

            let mut statements: Vec<CheckedStatement> = Vec::new();
            statements.push(CheckedStatement::exact(
                "UPDATE assessment_scans
                 SET state = 'completed',
                     assessment_digest = ?1,
                     result_json = ?2,
                     summary_updates = ?3,
                     summary_vulns = ?4,
                     summary_coverage_gaps = ?5,
                     completed_at = ?6
                 WHERE registry_id = ?7 AND scan_id = ?8 AND state = 'running'",
                vals![
                    digest,
                    result_json,
                    i64::from(assessment.summary.subjects_with_updates),
                    i64::from(assessment.summary.unresolved_vulnerabilities),
                    i64::from(assessment.summary.coverage_gaps),
                    now,
                    registry_id,
                    scan_id
                ],
                1,
            ));

            let mut active_finding_keys: BTreeSet<(String, AssessmentProfile, String)> =
                BTreeSet::new();
            let mut transitions = AlertTransitionSummary::default();

            for subject in &assessment.subjects {
                append_head_statements(
                    &mut statements,
                    registry_id,
                    scan_id,
                    &digest,
                    subject,
                    evaluated_at,
                    expires_at,
                );

                for vuln in &subject.vulnerabilities {
                    if !vuln.is_unresolved() {
                        continue;
                    }
                    let key = (
                        subject.subject_ref.clone(),
                        AssessmentProfile::Vulnerabilities,
                        vuln.advisory_id.clone(),
                    );
                    active_finding_keys.insert(key.clone());
                    let title = format!(
                        "{} ({}) affected by {}: {}",
                        subject.package_name,
                        subject.current_version,
                        vuln.advisory_id,
                        vuln.summary
                    );
                    let title_bounded: String = title.chars().take(512).collect();

                    if let Some(prev) = existing_by_key.get(&key) {
                        if prev.state == AssessmentAlertState::Resolved {
                            let next_rev = prev.revision + 1;
                            statements.push(
                                Statement::new(
                                    "UPDATE assessment_alerts
                                     SET state = 'open', severity = ?1, title = ?2, last_seen_at = ?3,
                                         resolved_at = NULL, acknowledged_by = NULL, acknowledged_at = NULL,
                                         acknowledgement_note = NULL, revision = ?4, last_scan_id = ?5
                                     WHERE alert_id = ?6 AND revision = ?7",
                                    vals![
                                        vuln.severity.as_str(),
                                        title_bounded,
                                        now,
                                        next_rev,
                                        scan_id,
                                        prev.alert_id,
                                        prev.revision
                                    ],
                                )
                                .expecting(1),
                            );
                            let mut reopened = prev.clone();
                            reopened.state = AssessmentAlertState::Open;
                            reopened.severity = vuln.severity;
                            reopened.title = title_bounded;
                            reopened.last_seen_at = now;
                            reopened.resolved_at = None;
                            reopened.acknowledged_by = None;
                            reopened.acknowledged_at = None;
                            reopened.acknowledgement_note = None;
                            reopened.revision = next_rev;
                            reopened.last_scan_id = scan_id.to_owned();
                            transitions.opened.push(reopened);
                        } else {
                            statements.push(
                                Statement::new(
                                    "UPDATE assessment_alerts
                                     SET severity = ?1, title = ?2, last_seen_at = ?3, last_scan_id = ?4
                                     WHERE alert_id = ?5 AND revision = ?6",
                                    vals![
                                        vuln.severity.as_str(),
                                        title_bounded,
                                        now,
                                        scan_id,
                                        prev.alert_id,
                                        prev.revision
                                    ],
                                )
                                .expecting(1),
                            );
                        }
                    } else {
                        let alert_id = format!("alert-{}", uuid::Uuid::new_v4().simple());
                        statements.push(
                            Statement::new(
                                "INSERT INTO assessment_alerts
                                    (alert_id, registry_id, subject_ref, profile, finding_key, severity,
                                     state, title, first_seen_at, last_seen_at, revision, last_scan_id)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7, ?8, ?9, 1, ?10)",
                                vals![
                                    alert_id,
                                    registry_id,
                                    subject.subject_ref,
                                    AssessmentProfile::Vulnerabilities.as_str(),
                                    vuln.advisory_id,
                                    vuln.severity.as_str(),
                                    title_bounded,
                                    now,
                                    now,
                                    scan_id
                                ],
                            )
                            .expecting(1),
                        );
                        transitions.opened.push(AssessmentAlertRecord {
                            alert_id,
                            registry_id,
                            subject_ref: subject.subject_ref.clone(),
                            profile: AssessmentProfile::Vulnerabilities,
                            finding_key: vuln.advisory_id.clone(),
                            severity: vuln.severity,
                            state: AssessmentAlertState::Open,
                            title: title_bounded,
                            first_seen_at: now,
                            last_seen_at: now,
                            resolved_at: None,
                            acknowledged_by: None,
                            acknowledged_at: None,
                            acknowledgement_note: None,
                            revision: 1,
                            last_scan_id: scan_id.to_owned(),
                        });
                    }
                }
            }

            // Resolve alerts whose subject & profile were assessed completely without
            // reproducing the finding.
            for (key, prev) in existing_by_key {
                if prev.state == AssessmentAlertState::Resolved {
                    continue;
                }
                if assessed_profiles.contains(&(key.0.clone(), key.1))
                    && !active_finding_keys.contains(&key)
                {
                    let next_rev = prev.revision + 1;
                    statements.push(
                        Statement::new(
                            "UPDATE assessment_alerts
                             SET state = 'resolved', resolved_at = ?1, revision = ?2, last_scan_id = ?3
                             WHERE alert_id = ?4 AND revision = ?5",
                            vals![now, next_rev, scan_id, prev.alert_id, prev.revision],
                        )
                        .expecting(1),
                    );
                    let mut resolved = prev;
                    resolved.state = AssessmentAlertState::Resolved;
                    resolved.resolved_at = Some(now);
                    resolved.revision = next_rev;
                    resolved.last_scan_id = scan_id.to_owned();
                    transitions.resolved.push(resolved);
                }
            }

            match self.backend.checked_batch(&statements).await {
                Ok(()) => return Ok(transitions),
                Err(error) => {
                    // Only retry when the scan is still `running`, indicating an
                    // alert revision CAS mismatch or concurrent alert insert.
                    let still_running = self
                        .get_assessment_scan(registry_id, scan_id)
                        .await?
                        .is_some_and(|scan| scan.state == AssessmentScanState::Running);
                    if still_running && attempt + 1 < MAX_ASSESSMENT_CAS_RETRIES {
                        continue;
                    }
                    return Err(error);
                }
            }
        }

        bail!("exhausted CAS retries completing assessment scan {scan_id}")
    }

    /// Lists latest materialized per-subject, per-profile heads using keyset pagination.
    ///
    /// Page tokens encode `"<subject_ref>\t<profile>"`.
    ///
    /// # Errors
    ///
    /// Returns an error if `page_token` is malformed or SQL fails.
    pub async fn list_assessment_heads(
        &self,
        registry_id: i64,
        profile_filter: Option<AssessmentProfile>,
        page_size: u32,
        page_token: Option<&str>,
    ) -> Result<KeysetPage<AssessmentHeadRecord>> {
        let limit = i64::from(page_size.clamp(1, 500));
        let fetch = limit + 1;

        let rows =
            match (profile_filter, page_token.filter(|t| !t.is_empty())) {
                (Some(profile), Some(token)) => {
                    let (subj, _) = split_head_token(token)?;
                    self.backend
                    .query(
                        "SELECT registry_id, subject_ref, package_name, current_version, profile,
                                scan_id, assessment_digest, coverage_state, update_count,
                                vulnerability_count, highest_severity, evaluated_at, expires_at
                         FROM assessment_heads
                         WHERE registry_id = ?1 AND profile = ?2 AND subject_ref > ?3
                         ORDER BY subject_ref ASC, profile ASC
                         LIMIT ?4",
                        &vals![registry_id, profile.as_str(), subj, fetch],
                    )
                    .await?
                }
                (Some(profile), None) => self
                    .backend
                    .query(
                        "SELECT registry_id, subject_ref, package_name, current_version, profile,
                                scan_id, assessment_digest, coverage_state, update_count,
                                vulnerability_count, highest_severity, evaluated_at, expires_at
                         FROM assessment_heads
                         WHERE registry_id = ?1 AND profile = ?2
                         ORDER BY subject_ref ASC, profile ASC
                         LIMIT ?3",
                        &vals![registry_id, profile.as_str(), fetch],
                    )
                    .await?,
                (None, Some(token)) => {
                    let (subj, prof) = split_head_token(token)?;
                    self.backend
                    .query(
                        "SELECT registry_id, subject_ref, package_name, current_version, profile,
                                scan_id, assessment_digest, coverage_state, update_count,
                                vulnerability_count, highest_severity, evaluated_at, expires_at
                         FROM assessment_heads
                         WHERE registry_id = ?1
                           AND (subject_ref > ?2 OR (subject_ref = ?2 AND profile > ?3))
                         ORDER BY subject_ref ASC, profile ASC
                         LIMIT ?4",
                        &vals![registry_id, subj, prof, fetch],
                    )
                    .await?
                }
                (None, None) => self
                    .backend
                    .query(
                        "SELECT registry_id, subject_ref, package_name, current_version, profile,
                                scan_id, assessment_digest, coverage_state, update_count,
                                vulnerability_count, highest_severity, evaluated_at, expires_at
                         FROM assessment_heads
                         WHERE registry_id = ?1
                         ORDER BY subject_ref ASC, profile ASC
                         LIMIT ?2",
                        &vals![registry_id, fetch],
                    )
                    .await?,
            };

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_head_row(row)?);
        }
        let next_page_token = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items
                .last()
                .map(|last| format!("{}\t{}", last.subject_ref, last.profile.as_str()))
        } else {
            None
        };

        Ok(KeysetPage {
            items,
            next_page_token,
        })
    }

    /// Reads a cached advisory record if still fresh at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error on SQL or JSON decoding failure.
    pub async fn get_cached_advisory(
        &self,
        provider: AdvisoryProvider,
        advisory_id: &str,
        now: i64,
    ) -> Result<Option<AdvisoryRecord>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT record_json FROM assessment_advisory_cache
                 WHERE provider = ?1 AND advisory_id = ?2 AND expires_at > ?3",
                &vals![provider.as_str(), advisory_id, now],
            )
            .await?
        else {
            return Ok(None);
        };
        let raw: String = row.get(0)?;
        let record: AdvisoryRecord =
            serde_json::from_str(&raw).context("decoding cached advisory record")?;
        Ok(Some(record))
    }

    /// Stores or refreshes a normalized advisory record in the cache.
    ///
    /// # Errors
    ///
    /// Returns an error on serialization or SQL failure.
    pub async fn put_cached_advisory(
        &self,
        record: &AdvisoryRecord,
        known_exploited: bool,
        fetched_at: i64,
        expires_at: i64,
    ) -> Result<()> {
        let json = serde_json::to_string(record).context("serializing advisory cache record")?;
        self.backend
            .batch(&[
                Statement::new(
                    "DELETE FROM assessment_advisory_cache WHERE provider = ?1 AND advisory_id = ?2",
                    vals![record.provider.as_str(), record.advisory_id],
                ),
                Statement::new(
                    "INSERT INTO assessment_advisory_cache
                        (provider, advisory_id, severity, known_exploited, record_json, fetched_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    vals![
                        record.provider.as_str(),
                        record.advisory_id,
                        record.severity.as_str(),
                        if known_exploited { 1_i64 } else { 0_i64 },
                        json,
                        fetched_at,
                        expires_at
                    ],
                ),
            ])
            .await?;
        Ok(())
    }
}

fn append_head_statements(
    statements: &mut Vec<CheckedStatement>,
    registry_id: i64,
    scan_id: &str,
    digest: &str,
    subject: &SubjectAssessment,
    evaluated_at: i64,
    expires_at: i64,
) {
    let update_count = i64::try_from(subject.updates.len()).unwrap_or(i64::MAX);
    let vuln_count = i64::from(subject.unresolved_vulnerability_count());
    let highest = subject
        .highest_unresolved_severity()
        .unwrap_or(Severity::Unknown);

    for cov in &subject.coverage {
        statements.push(CheckedStatement::unchecked(
            "DELETE FROM assessment_heads
             WHERE registry_id = ?1 AND subject_ref = ?2 AND profile = ?3",
            vals![registry_id, subject.subject_ref, cov.profile.as_str()],
        ));
        statements.push(CheckedStatement::unchecked(
            "INSERT INTO assessment_heads
                (registry_id, subject_ref, package_name, current_version, profile, scan_id,
                 assessment_digest, coverage_state, update_count, vulnerability_count,
                 highest_severity, evaluated_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            vals![
                registry_id,
                subject.subject_ref,
                subject.package_name,
                subject.current_version,
                cov.profile.as_str(),
                scan_id,
                digest,
                cov.state.as_str(),
                if cov.profile == AssessmentProfile::Updates {
                    update_count
                } else {
                    0_i64
                },
                if cov.profile == AssessmentProfile::Vulnerabilities {
                    vuln_count
                } else {
                    0_i64
                },
                if cov.profile == AssessmentProfile::Vulnerabilities {
                    highest.as_str()
                } else {
                    Severity::Unknown.as_str()
                },
                evaluated_at,
                expires_at
            ],
        ));
    }
}

fn split_head_token(token: &str) -> Result<(&str, &str)> {
    token
        .split_once('\t')
        .ok_or_else(|| anyhow::anyhow!("malformed status page_token"))
}
