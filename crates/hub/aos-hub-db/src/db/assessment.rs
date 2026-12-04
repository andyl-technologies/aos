//! Normalized database persistence for Hub package assessments.
//!
//! All queries use the portable SQL subset translated by [`crate::dialect::Dialect`]
//! so one implementation serves SQLite, Cloudflare Durable Object SQLite,
//! PostgreSQL, and MySQL. List queries use deterministic keyset pagination
//! rather than stateful server-side snapshot tables.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context as _, Result};
use aos_assessment::evaluator::{PackageAssessmentV1, SubjectAssessment};
use aos_assessment::model::{
    AdvisoryProvider, AdvisoryRecord, AssessmentProfile, CoverageState, DispositionDecision,
    SecurityDisposition, Severity, SubjectDeclaration, Timestamp,
};
use aos_core::Sha256Digest;

use crate::backend::{CheckedStatement, Statement};
use crate::db::Database;
use crate::value::Row;

/// Validated inventory snapshot admitted for one registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentInventoryRecord {
    /// Surrogate inventory row ID.
    pub id: i64,
    /// Owning registry ID.
    pub registry_id: i64,
    /// Canonical SHA-256 digest of the serialized subject inventory.
    pub inventory_digest: String,
    /// Monotonic per-registry inventory revision.
    pub revision: i64,
    /// Number of declared subjects.
    pub subject_count: i64,
    /// Parsed subject declarations.
    pub subjects: Vec<SubjectDeclaration>,
    /// Unix timestamp when admitted.
    pub admitted_at: i64,
}

/// Durable lifecycle state of one package assessment scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssessmentScanState {
    /// Accepted and awaiting background execution.
    Queued,
    /// Actively executing provider queries and evaluation.
    Running,
    /// Completed and committed heads/alerts atomically.
    Completed,
    /// Terminated in error with a sanitized diagnostic.
    Failed,
    /// Cancelled before completion.
    Cancelled,
}

impl AssessmentScanState {
    /// Returns the canonical wire string stored in `assessment_scans.state`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a scan state from its SQL wire string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Durable record of one package assessment scan operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentScanRecord {
    /// Stable scan identifier.
    pub scan_id: String,
    /// Owning registry ID.
    pub registry_id: i64,
    /// Pinned inventory row ID.
    pub inventory_id: i64,
    /// Requested profiles.
    pub profiles: Vec<AssessmentProfile>,
    /// Current lifecycle state.
    pub state: AssessmentScanState,
    /// Principal display or stable identifier that requested the scan.
    pub requested_by: String,
    /// Optional caller-supplied idempotency key.
    pub idempotency_key: Option<String>,
    /// Canonical assessment digest once completed.
    pub assessment_digest: Option<String>,
    /// Full serialized `PackageAssessmentV1` once completed.
    pub result_json: Option<String>,
    /// Summary count of subjects with updates.
    pub summary_updates: u32,
    /// Summary count of unresolved vulnerabilities.
    pub summary_vulns: u32,
    /// Summary count of coverage gaps.
    pub summary_coverage_gaps: u32,
    /// Optional bounded sanitized error summary on failure.
    pub error_summary: Option<String>,
    /// Unix creation time.
    pub created_at: i64,
    /// Unix execution start time.
    pub started_at: Option<i64>,
    /// Unix terminal completion time.
    pub completed_at: Option<i64>,
}

/// Latest materialized per-subject, per-profile status row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentHeadRecord {
    /// Owning registry ID.
    pub registry_id: i64,
    /// Subject identifier.
    pub subject_ref: String,
    /// Package display name.
    pub package_name: String,
    /// Current packaged version.
    pub current_version: String,
    /// Assessed profile.
    pub profile: AssessmentProfile,
    /// Scan that last committed this head.
    pub scan_id: String,
    /// Canonical assessment digest.
    pub assessment_digest: String,
    /// Coverage state for this subject and profile.
    pub coverage_state: CoverageState,
    /// Number of eligible upstream updates.
    pub update_count: u32,
    /// Number of unresolved vulnerabilities.
    pub vulnerability_count: u32,
    /// Highest unresolved severity.
    pub highest_severity: Severity,
    /// Unix timestamp when evaluated.
    pub evaluated_at: i64,
    /// Unix timestamp after which this head is considered stale.
    pub expires_at: i64,
}

/// Durable lifecycle state of an assessment alert episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssessmentAlertState {
    /// Active finding requiring triage.
    Open,
    /// Active finding acknowledged by a maintainer.
    Acknowledged,
    /// Finding no longer present (fixed or dispositioned).
    Resolved,
}

impl AssessmentAlertState {
    /// Returns the canonical wire string stored in `assessment_alerts.state`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }

    /// Parses an alert state from its SQL wire string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "acknowledged" => Some(Self::Acknowledged),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

/// Durable alert episode deduplicated by `(registry_id, subject_ref, profile, finding_key)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentAlertRecord {
    /// Stable alert identifier.
    pub alert_id: String,
    /// Owning registry ID.
    pub registry_id: i64,
    /// Subject identifier.
    pub subject_ref: String,
    /// Profile that produced the alert.
    pub profile: AssessmentProfile,
    /// Stable finding key (advisory ID or component key).
    pub finding_key: String,
    /// Normalized severity.
    pub severity: Severity,
    /// Current episode state.
    pub state: AssessmentAlertState,
    /// Sanitized single-line alert title.
    pub title: String,
    /// Unix time first observed.
    pub first_seen_at: i64,
    /// Unix time most recently observed.
    pub last_seen_at: i64,
    /// Unix time resolved, if resolved.
    pub resolved_at: Option<i64>,
    /// Actor who acknowledged this alert, if acknowledged.
    pub acknowledged_by: Option<String>,
    /// Unix time acknowledged, if acknowledged.
    pub acknowledged_at: Option<i64>,
    /// Optional human triage note.
    pub acknowledgement_note: Option<String>,
    /// Optimistic concurrency revision.
    pub revision: i64,
    /// Most recent scan that observed or resolved this alert.
    pub last_scan_id: String,
}

/// Alert state transitions emitted atomically by [`Database::complete_assessment_scan`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertTransitionSummary {
    /// Newly opened or reopened alerts.
    pub opened: Vec<AssessmentAlertRecord>,
    /// Previously open/acknowledged alerts resolved by this scan.
    pub resolved: Vec<AssessmentAlertRecord>,
}

/// Durable recurring assessment schedule bound to an optional service account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentScheduleRecord {
    /// Stable schedule identifier.
    pub schedule_id: String,
    /// Owning registry ID.
    pub registry_id: i64,
    /// Unique human name within the registry.
    pub name: String,
    /// Profiles evaluated by scheduled scans.
    pub profiles: Vec<AssessmentProfile>,
    /// Cadence in seconds (300..=2_592_000).
    pub interval_seconds: i64,
    /// Whether the schedule is active.
    pub enabled: bool,
    /// Optional service account ID whose authority is rechecked on each due run.
    pub service_account_id: Option<i64>,
    /// Unix timestamp of the next due execution.
    pub next_due_at: i64,
    /// Unix timestamp of the most recent triggered run.
    pub last_run_at: Option<i64>,
    /// Most recent scan ID triggered by this schedule.
    pub last_scan_id: Option<String>,
    /// Monotonic optimistic-concurrency revision.
    pub revision: i64,
    /// Principal that created or last modified the schedule.
    pub created_by: String,
    /// Unix timestamp of last update.
    pub updated_at: i64,
}

/// Durable time-bounded security disposition reviewed for one registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentDispositionRecord {
    /// Stable disposition identifier.
    pub disposition_id: String,
    /// Owning registry ID.
    pub registry_id: i64,
    /// Target subject identifier.
    pub subject_ref: String,
    /// Primary or alias advisory identifier.
    pub advisory_id: String,
    /// Reviewed decision.
    pub decision: DispositionDecision,
    /// Human justification.
    pub justification: String,
    /// Exclusive Unix expiry timestamp.
    pub expires_at: i64,
    /// Reviewing actor identifier.
    pub reviewed_by: String,
    /// Unix review timestamp.
    pub reviewed_at: i64,
    /// Unix revocation timestamp, if revoked.
    pub revoked_at: Option<i64>,
}

impl AssessmentDispositionRecord {
    /// Converts a database row into the pure [`SecurityDisposition`] contract.
    ///
    /// # Errors
    ///
    /// Returns an error if `expires_at` is negative or outside the timestamp range.
    pub fn to_model(&self) -> Result<SecurityDisposition> {
        let expires_at = u64::try_from(self.expires_at)
            .context("disposition expires_at must be non-negative")
            .and_then(Timestamp::from_unix_seconds)?;
        Ok(SecurityDisposition {
            disposition_id: self.disposition_id.clone(),
            subject_ref: self.subject_ref.clone(),
            advisory_id: self.advisory_id.clone(),
            decision: self.decision,
            justification: self.justification.clone(),
            expires_at,
        })
    }
}

/// Keyset-paginated slice returned by list queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysetPage<T> {
    /// Returned items in deterministic order.
    pub items: Vec<T>,
    /// Opaque keyset cursor to request the next page, when more rows exist.
    pub next_page_token: Option<String>,
}

impl Database {
    /// Admits a canonical subject inventory for a registry, reusing an existing
    /// row when the exact digest was already admitted.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or SQL execution fails.
    pub async fn admit_assessment_inventory(
        &self,
        registry_id: i64,
        subjects: &[SubjectDeclaration],
        now: i64,
    ) -> Result<AssessmentInventoryRecord> {
        let digest =
            Sha256Digest::of_canonical("aos.assessment-inventory/v1", &subjects)?.to_string();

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

        let subjects_json =
            serde_json::to_string(subjects).context("serializing assessment inventory")?;
        let subject_count = i64::try_from(subjects.len()).unwrap_or(i64::MAX);

        let id = self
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
            .await?;

        Ok(AssessmentInventoryRecord {
            id,
            registry_id,
            inventory_digest: digest,
            revision: next_revision,
            subject_count,
            subjects: subjects.to_vec(),
            admitted_at: now,
        })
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

        if let Some(key) = idempotency_key {
            if let Some(existing) = self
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
        }

        let scan_id = format!("scan-{}", uuid::Uuid::new_v4().simple());
        let profiles_json =
            serde_json::to_string(&sorted_profiles).context("serializing scan profiles")?;

        self.backend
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
            .await?;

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
    /// # Errors
    ///
    /// Returns an error if the scan is no longer `running` or the checked batch fails.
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

        // Load existing non-resolved alerts for this registry so we can reconcile
        // opened/resolved transitions deterministically in the same atomic batch.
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
                    subject.package_name, subject.current_version, vuln.advisory_id, vuln.summary
                );
                let title_bounded: String = title.chars().take(512).collect();

                if let Some(prev) = existing_by_key.get(&key) {
                    if prev.state == AssessmentAlertState::Resolved {
                        let next_rev = prev.revision + 1;
                        statements.push(CheckedStatement::unchecked(
                            "UPDATE assessment_alerts
                             SET state = 'open', severity = ?1, title = ?2, last_seen_at = ?3,
                                 resolved_at = NULL, acknowledged_by = NULL, acknowledged_at = NULL,
                                 acknowledgement_note = NULL, revision = ?4, last_scan_id = ?5
                             WHERE alert_id = ?6",
                            vals![
                                vuln.severity.as_str(),
                                title_bounded,
                                now,
                                next_rev,
                                scan_id,
                                prev.alert_id
                            ],
                        ));
                        let mut reopened = prev.clone();
                        reopened.state = AssessmentAlertState::Open;
                        reopened.severity = vuln.severity;
                        reopened.title = title_bounded;
                        reopened.last_seen_at = now;
                        reopened.resolved_at = None;
                        reopened.revision = next_rev;
                        reopened.last_scan_id = scan_id.to_owned();
                        transitions.opened.push(reopened);
                    } else {
                        statements.push(CheckedStatement::unchecked(
                            "UPDATE assessment_alerts
                             SET severity = ?1, title = ?2, last_seen_at = ?3, last_scan_id = ?4
                             WHERE alert_id = ?5",
                            vals![
                                vuln.severity.as_str(),
                                title_bounded,
                                now,
                                scan_id,
                                prev.alert_id
                            ],
                        ));
                    }
                } else {
                    let alert_id = format!("alert-{}", uuid::Uuid::new_v4().simple());
                    statements.push(CheckedStatement::unchecked(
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
                    ));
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

        for (key, prev) in existing_by_key {
            if prev.state == AssessmentAlertState::Resolved {
                continue;
            }
            if assessed_profiles.contains(&(key.0.clone(), key.1))
                && !active_finding_keys.contains(&key)
            {
                let next_rev = prev.revision + 1;
                statements.push(CheckedStatement::unchecked(
                    "UPDATE assessment_alerts
                     SET state = 'resolved', resolved_at = ?1, revision = ?2, last_scan_id = ?3
                     WHERE alert_id = ?4",
                    vals![now, next_rev, scan_id, prev.alert_id],
                ));
                let mut resolved = prev;
                resolved.state = AssessmentAlertState::Resolved;
                resolved.resolved_at = Some(now);
                resolved.revision = next_rev;
                resolved.last_scan_id = scan_id.to_owned();
                transitions.resolved.push(resolved);
            }
        }

        self.backend.checked_batch(&statements).await?;
        Ok(transitions)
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
            self.backend
                .execute(
                    "UPDATE assessment_schedules
                     SET profiles_json = ?1, interval_seconds = ?2, enabled = ?3,
                         service_account_id = ?4, next_due_at = ?5, revision = ?6,
                         created_by = ?7, updated_at = ?8
                     WHERE schedule_id = ?9",
                    &vals![
                        profiles_json,
                        interval_seconds,
                        enabled_int,
                        service_account_id,
                        next_due_at,
                        next_rev,
                        actor,
                        now,
                        existing.schedule_id
                    ],
                )
                .await?;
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

        let schedule_id = format!("sched-{}", uuid::Uuid::new_v4().simple());
        self.backend
            .execute(
                "INSERT INTO assessment_schedules
                    (schedule_id, registry_id, name, profiles_json, interval_seconds, enabled,
                     service_account_id, next_due_at, revision, created_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10)",
                &vals![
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
            .await?;

        Ok(AssessmentScheduleRecord {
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
        })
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

fn decode_inventory_row(row: &Row) -> Result<AssessmentInventoryRecord> {
    let subjects_json: String = row.get(5)?;
    let subjects: Vec<SubjectDeclaration> =
        serde_json::from_str(&subjects_json).context("decoding inventory subjects JSON")?;
    Ok(AssessmentInventoryRecord {
        id: row.get(0)?,
        registry_id: row.get(1)?,
        inventory_digest: row.get(2)?,
        revision: row.get(3)?,
        subject_count: row.get(4)?,
        subjects,
        admitted_at: row.get(6)?,
    })
}

fn decode_scan_row(row: &Row) -> Result<AssessmentScanRecord> {
    let profiles_json: String = row.get(3)?;
    let profiles: Vec<AssessmentProfile> =
        serde_json::from_str(&profiles_json).context("decoding scan profiles JSON")?;
    let state_str: String = row.get(4)?;
    let state = AssessmentScanState::parse(&state_str)
        .ok_or_else(|| anyhow::anyhow!("unknown scan state '{state_str}'"))?;
    Ok(AssessmentScanRecord {
        scan_id: row.get(0)?,
        registry_id: row.get(1)?,
        inventory_id: row.get(2)?,
        profiles,
        state,
        requested_by: row.get(5)?,
        idempotency_key: row.get(6)?,
        assessment_digest: row.get(7)?,
        result_json: row.get(8)?,
        summary_updates: u32::try_from(row.get::<i64>(9)?).unwrap_or(0),
        summary_vulns: u32::try_from(row.get::<i64>(10)?).unwrap_or(0),
        summary_coverage_gaps: u32::try_from(row.get::<i64>(11)?).unwrap_or(0),
        error_summary: row.get(12)?,
        created_at: row.get(13)?,
        started_at: row.get(14)?,
        completed_at: row.get(15)?,
    })
}

fn decode_head_row(row: &Row) -> Result<AssessmentHeadRecord> {
    let profile_str: String = row.get(4)?;
    let profile = AssessmentProfile::parse(&profile_str)
        .ok_or_else(|| anyhow::anyhow!("unknown head profile '{profile_str}'"))?;
    let cov_str: String = row.get(7)?;
    let coverage_state = CoverageState::parse(&cov_str)
        .ok_or_else(|| anyhow::anyhow!("unknown head coverage '{cov_str}'"))?;
    let sev_str: String = row.get(10)?;
    let highest_severity = Severity::parse(&sev_str).unwrap_or(Severity::Unknown);
    Ok(AssessmentHeadRecord {
        registry_id: row.get(0)?,
        subject_ref: row.get(1)?,
        package_name: row.get(2)?,
        current_version: row.get(3)?,
        profile,
        scan_id: row.get(5)?,
        assessment_digest: row.get(6)?,
        coverage_state,
        update_count: u32::try_from(row.get::<i64>(8)?).unwrap_or(0),
        vulnerability_count: u32::try_from(row.get::<i64>(9)?).unwrap_or(0),
        highest_severity,
        evaluated_at: row.get(11)?,
        expires_at: row.get(12)?,
    })
}

fn decode_alert_row(row: &Row) -> Result<AssessmentAlertRecord> {
    let profile_str: String = row.get(3)?;
    let profile = AssessmentProfile::parse(&profile_str)
        .ok_or_else(|| anyhow::anyhow!("unknown alert profile '{profile_str}'"))?;
    let sev_str: String = row.get(5)?;
    let severity = Severity::parse(&sev_str).unwrap_or(Severity::Unknown);
    let state_str: String = row.get(6)?;
    let state = AssessmentAlertState::parse(&state_str)
        .ok_or_else(|| anyhow::anyhow!("unknown alert state '{state_str}'"))?;
    Ok(AssessmentAlertRecord {
        alert_id: row.get(0)?,
        registry_id: row.get(1)?,
        subject_ref: row.get(2)?,
        profile,
        finding_key: row.get(4)?,
        severity,
        state,
        title: row.get(7)?,
        first_seen_at: row.get(8)?,
        last_seen_at: row.get(9)?,
        resolved_at: row.get(10)?,
        acknowledged_by: row.get(11)?,
        acknowledged_at: row.get(12)?,
        acknowledgement_note: row.get(13)?,
        revision: row.get(14)?,
        last_scan_id: row.get(15)?,
    })
}

fn decode_schedule_row(row: &Row) -> Result<AssessmentScheduleRecord> {
    let profiles_json: String = row.get(3)?;
    let profiles: Vec<AssessmentProfile> =
        serde_json::from_str(&profiles_json).context("decoding schedule profiles JSON")?;
    Ok(AssessmentScheduleRecord {
        schedule_id: row.get(0)?,
        registry_id: row.get(1)?,
        name: row.get(2)?,
        profiles,
        interval_seconds: row.get(4)?,
        enabled: row.get::<i64>(5)? != 0,
        service_account_id: row.get(6)?,
        next_due_at: row.get(7)?,
        last_run_at: row.get(8)?,
        last_scan_id: row.get(9)?,
        revision: row.get(10)?,
        created_by: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn decode_disposition_row(row: &Row) -> Result<AssessmentDispositionRecord> {
    let decision_str: String = row.get(4)?;
    let decision = DispositionDecision::parse(&decision_str)
        .ok_or_else(|| anyhow::anyhow!("unknown disposition decision '{decision_str}'"))?;
    Ok(AssessmentDispositionRecord {
        disposition_id: row.get(0)?,
        registry_id: row.get(1)?,
        subject_ref: row.get(2)?,
        advisory_id: row.get(3)?,
        decision,
        justification: row.get(5)?,
        expires_at: row.get(6)?,
        reviewed_by: row.get(7)?,
        reviewed_at: row.get(8)?,
        revoked_at: row.get(9)?,
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use aos_assessment::evaluator::{evaluate, AssessmentInput, DEFAULT_FRESHNESS_TTL_SECONDS};
    use aos_assessment::model::{
        AdvisoryObservation, AdvisoryPackage, AffectedRange, ComponentDeclaration,
        ComponentSecurity, CpePart, ObservationStatus, VersionScheme,
    };

    #[tokio::test]
    async fn scan_lifecycle_heads_alerts_schedules_and_dispositions() {
        let db = Database::open_in_memory().await.expect("open in-memory db");
        let org_id = db.create_org("acme", "Acme").await.expect("create org");
        let reg_id = db
            .create_managed_registry(org_id, "", "os", "public", &[], false)
            .await
            .expect("create registry");
        let reg = db
            .registry_by_id(reg_id)
            .await
            .expect("load reg")
            .expect("reg exists");

        let now = 1_770_000_000_i64;
        let ts = Timestamp::from_unix_seconds(now as u64).expect("ts");
        let subjects = vec![SubjectDeclaration {
            subject_ref: "unit:zlib-1".into(),
            package_name: "zlib".into(),
            current_version: "1.3.1".into(),
            components: vec![ComponentDeclaration {
                name: "main".into(),
                current_version: "1.3.1".into(),
                version_scheme: VersionScheme::Semver,
                series_major: Some(1),
                series_minor: None,
                allow_prerelease: false,
                minimum_age_days: 0,
                upstream_source: None,
                security: Some(ComponentSecurity {
                    identities: vec![aos_assessment::model::SecurityIdentity::Cpe {
                        part: CpePart::Application,
                        vendor: "zlib".into(),
                        product: "zlib".into(),
                        edition: None,
                        target_software: None,
                        target_hardware: None,
                    }],
                    advisory_sources: vec![AdvisoryProvider::Nvd],
                    dependency_coverage: None,
                }),
            }],
        }];

        let inv = db
            .admit_assessment_inventory(reg.id, &subjects, now)
            .await
            .expect("admit inventory");
        // Re-admitting the same digest reuses revision 1 cleanly.
        let inv2 = db
            .admit_assessment_inventory(reg.id, &subjects, now + 10)
            .await
            .expect("idempotent admit");
        assert_eq!(inv.id, inv2.id);

        // Idempotent scan creation.
        let (scan, created) = db
            .create_assessment_scan(
                reg.id,
                inv.id,
                &[AssessmentProfile::Vulnerabilities],
                "user:1",
                Some("req-1"),
                now,
            )
            .await
            .expect("create scan");
        assert!(created);
        let (scan_replay, created_replay) = db
            .create_assessment_scan(
                reg.id,
                inv.id,
                &[AssessmentProfile::Vulnerabilities],
                "user:1",
                Some("req-1"),
                now + 1,
            )
            .await
            .expect("replay scan");
        assert!(!created_replay);
        assert_eq!(scan.scan_id, scan_replay.scan_id);

        assert!(db
            .claim_assessment_scan(reg.id, &scan.scan_id, now + 2)
            .await
            .expect("claim"));

        let assessment = evaluate(&AssessmentInput {
            profiles: vec![AssessmentProfile::Vulnerabilities],
            evaluated_at: ts,
            freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
            subjects: subjects.clone(),
            upstream_observations: Vec::new(),
            advisory_observations: vec![AdvisoryObservation {
                subject_ref: "unit:zlib-1".into(),
                component_name: "main".into(),
                provider: AdvisoryProvider::Nvd,
                observed_at: ts,
                status: ObservationStatus::Complete,
                diagnostic: None,
            }],
            advisories: vec![AdvisoryRecord {
                provider: AdvisoryProvider::Nvd,
                advisory_id: "CVE-2026-5000".into(),
                aliases: BTreeSet::new(),
                severity: Severity::Critical,
                cvss_tenths: Some(98),
                summary: "Critical inflate bug".into(),
                withdrawn: false,
                modified_at: Some(ts),
                affected: vec![AdvisoryPackage {
                    ecosystem: None,
                    name: None,
                    purl: None,
                    cpe_prefix: Some("cpe:2.3:a:zlib:zlib".into()),
                    ranges: vec![AffectedRange {
                        scheme: VersionScheme::Semver,
                        introduced: Some("1.0.0".into()),
                        fixed: Some("1.3.2".into()),
                        last_affected: None,
                        exact_versions: Vec::new(),
                    }],
                }],
                references: Vec::new(),
            }],
            kev_cves: BTreeSet::new(),
            dispositions: Vec::new(),
        })
        .expect("evaluate");

        let transitions = db
            .complete_assessment_scan(reg.id, &scan.scan_id, &assessment, 86_400, now + 5)
            .await
            .expect("complete scan");
        assert_eq!(transitions.opened.len(), 1);
        assert!(transitions.resolved.is_empty());

        let heads = db
            .list_assessment_heads(reg.id, None, 50, None)
            .await
            .expect("heads");
        assert_eq!(heads.items.len(), 1);
        assert_eq!(heads.items[0].vulnerability_count, 1);
        assert_eq!(heads.items[0].highest_severity, Severity::Critical);

        let alert = &transitions.opened[0];
        let acked = db
            .acknowledge_assessment_alert(
                reg.id,
                &alert.alert_id,
                alert.revision,
                "user:1",
                Some("Mitigation underway"),
                now + 10,
            )
            .await
            .expect("ack")
            .expect("alert updated");
        assert_eq!(acked.state, AssessmentAlertState::Acknowledged);
        assert_eq!(acked.revision, 2);

        // Stale revision fails closed.
        let stale = db
            .acknowledge_assessment_alert(reg.id, &alert.alert_id, 1, "user:1", None, now + 11)
            .await
            .expect("stale ack");
        assert!(stale.is_none());

        // Schedules and dispositions round-trip cleanly.
        let sched = db
            .upsert_assessment_schedule(
                reg.id,
                "nightly",
                &[
                    AssessmentProfile::Updates,
                    AssessmentProfile::Vulnerabilities,
                ],
                3600,
                true,
                None,
                "user:1",
                now,
            )
            .await
            .expect("upsert schedule");
        assert_eq!(sched.revision, 1);
        let due = db
            .list_due_assessment_schedules(now + 3600, 10)
            .await
            .expect("due schedules");
        assert_eq!(due.len(), 1);

        let disp = db
            .create_assessment_disposition(
                reg.id,
                "unit:zlib-1",
                "CVE-2026-5000",
                DispositionDecision::Mitigated,
                "Patched in AOS recipe",
                now + 86_400,
                "user:1",
                now,
            )
            .await
            .expect("create disposition");
        let active = db
            .list_assessment_dispositions(reg.id, Some(now + 100))
            .await
            .expect("active dispositions");
        assert_eq!(active.len(), 1);
        assert!(db
            .revoke_assessment_disposition(reg.id, &disp.disposition_id, now + 200)
            .await
            .expect("revoke"));
        assert!(db
            .list_assessment_dispositions(reg.id, Some(now + 201))
            .await
            .expect("after revoke")
            .is_empty());
    }
}
