//! Record types and SQL row decoders for Hub package assessments.

use anyhow::{Context as _, Result};
use aos_assessment::model::{
    AssessmentProfile, CoverageState, DispositionDecision, SecurityDisposition, Severity,
    SubjectDeclaration, Timestamp,
};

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

/// Alert state transitions emitted atomically by [`crate::db::Database::complete_assessment_scan`].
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

pub(super) fn decode_inventory_row(row: &Row) -> Result<AssessmentInventoryRecord> {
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

pub(super) fn decode_scan_row(row: &Row) -> Result<AssessmentScanRecord> {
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

pub(super) fn decode_head_row(row: &Row) -> Result<AssessmentHeadRecord> {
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

pub(super) fn decode_alert_row(row: &Row) -> Result<AssessmentAlertRecord> {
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

pub(super) fn decode_schedule_row(row: &Row) -> Result<AssessmentScheduleRecord> {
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

pub(super) fn decode_disposition_row(row: &Row) -> Result<AssessmentDispositionRecord> {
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
