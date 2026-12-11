//! Assessment input and canonical output schema types.
//!
//! Defines the frozen [`AssessmentInput`] consumed by [`crate::evaluator::evaluate`]
//! and the canonical [`PackageAssessmentV1`] report structures whose serialized
//! JSON hashes deterministically across native and WebAssembly targets.

use std::collections::BTreeSet;

use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::model::{
    AdvisoryObservation, AdvisoryRecord, AssessmentProfile, CoverageState, DispositionDecision,
    SecurityDisposition, Severity, SubjectDeclaration, Timestamp, UpstreamObservation,
};

/// Default freshness window for upstream and advisory observations (24 hours).
pub const DEFAULT_FRESHNESS_TTL_SECONDS: u64 = 86_400;

/// Frozen inputs supplied to [`crate::evaluator::evaluate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AssessmentInput {
    /// Profiles requested for this evaluation (deduplicated and sorted on evaluate).
    pub profiles: Vec<AssessmentProfile>,
    /// Explicit evaluation timestamp supplied by the caller.
    pub evaluated_at: Timestamp,
    /// Freshness window in seconds beyond which observations are marked stale.
    pub freshness_ttl_seconds: u64,
    /// Package or update-unit subjects to assess.
    pub subjects: Vec<SubjectDeclaration>,
    /// Upstream release/tag observations keyed by `(subject_ref, component_name)`.
    #[serde(default)]
    pub upstream_observations: Vec<UpstreamObservation>,
    /// Advisory query status observations keyed by `(subject_ref, component_name, provider)`.
    #[serde(default)]
    pub advisory_observations: Vec<AdvisoryObservation>,
    /// Normalized advisory records collected from OSV, NVD, or GHSA.
    #[serde(default)]
    pub advisories: Vec<AdvisoryRecord>,
    /// Set of CVE identifiers present in the CISA KEV catalog.
    #[serde(default)]
    pub kev_cves: BTreeSet<String>,
    /// Reviewed security dispositions evaluated against active findings.
    #[serde(default)]
    pub dispositions: Vec<SecurityDisposition>,
}

/// Recommended update candidate produced for one component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateFinding {
    /// Component name within the subject.
    pub component_name: String,
    /// Currently packaged version.
    pub current_version: String,
    /// Highest eligible upstream version.
    pub candidate_version: String,
    /// Exact upstream tag or release identifier.
    pub candidate_upstream_id: String,
    /// Upstream provider that supplied the candidate.
    pub provider: String,
}

/// Active disposition applied to a vulnerability finding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AppliedDisposition {
    /// Stable disposition identifier.
    pub disposition_id: String,
    /// Reviewed decision.
    pub decision: DispositionDecision,
    /// Expiry timestamp of the disposition.
    pub expires_at: Timestamp,
}

/// Deduplicated vulnerability finding for one component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VulnerabilityFinding {
    /// Component name within the subject.
    pub component_name: String,
    /// Canonical primary identifier (prefers CVE ID when present among aliases).
    pub advisory_id: String,
    /// Sorted alias identifiers merged into this finding.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub aliases: BTreeSet<String>,
    /// Highest severity observed across merged provider records.
    pub severity: Severity,
    /// Highest CVSS score in tenths when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_tenths: Option<u16>,
    /// Whether any identifier in this finding's alias group appears in CISA KEV.
    pub known_exploited: bool,
    /// Sanitized single-line advisory summary.
    pub summary: String,
    /// First fixed version suggested by matching ranges, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    /// Active non-expired disposition, when one applies to this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<AppliedDisposition>,
    /// Reference links for remediation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

impl VulnerabilityFinding {
    /// Returns whether this finding remains unresolved (no active suppressing disposition).
    #[must_use]
    pub fn is_unresolved(&self) -> bool {
        self.disposition.is_none()
    }
}

/// Per-profile coverage accounting for one subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProfileCoverage {
    /// Assessed profile.
    pub profile: AssessmentProfile,
    /// Conservative overall coverage state.
    pub state: CoverageState,
    /// Total components declared on the subject.
    pub components_total: u32,
    /// Components evaluated with fresh, complete evidence.
    pub components_evaluated: u32,
    /// Sorted machine-readable gap reasons (empty when `state == Complete`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

/// Complete assessment outcome for one package subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubjectAssessment {
    /// Stable subject identifier.
    pub subject_ref: String,
    /// Package display name.
    pub package_name: String,
    /// Current packaged version.
    pub current_version: String,
    /// Per-profile coverage records.
    pub coverage: Vec<ProfileCoverage>,
    /// Eligible upstream updates (sorted by component name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<UpdateFinding>,
    /// Matched vulnerabilities (sorted by severity descending, then advisory ID).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<VulnerabilityFinding>,
}

impl SubjectAssessment {
    /// Returns the highest severity among unresolved vulnerabilities, if any.
    #[must_use]
    pub fn highest_unresolved_severity(&self) -> Option<Severity> {
        self.vulnerabilities
            .iter()
            .filter(|finding| finding.is_unresolved())
            .map(|finding| finding.severity)
            .max()
    }

    /// Returns the number of unresolved vulnerabilities.
    #[must_use]
    pub fn unresolved_vulnerability_count(&self) -> u32 {
        u32::try_from(
            self.vulnerabilities
                .iter()
                .filter(|finding| finding.is_unresolved())
                .count(),
        )
        .unwrap_or(u32::MAX)
    }
}

/// Aggregate summary counts across all assessed subjects.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AssessmentSummary {
    /// Total subjects evaluated.
    pub subjects_total: u32,
    /// Total subjects with at least one eligible update.
    pub subjects_with_updates: u32,
    /// Total subjects with at least one unresolved vulnerability.
    pub subjects_with_vulnerabilities: u32,
    /// Total unresolved vulnerabilities across all subjects.
    pub unresolved_vulnerabilities: u32,
    /// Total vulnerabilities matched by an active disposition.
    pub dispositioned_vulnerabilities: u32,
    /// Total subject-profile pairs whose coverage is not [`CoverageState::Complete`].
    pub coverage_gaps: u32,
}

/// Canonical deterministic assessment output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageAssessmentV1 {
    /// Fixed schema identifier ([`crate::PACKAGE_ASSESSMENT_V1`]).
    pub schema: String,
    /// Sorted unique profiles evaluated.
    pub profiles: Vec<AssessmentProfile>,
    /// Explicit evaluation timestamp.
    pub evaluated_at: Timestamp,
    /// Aggregate summary counts.
    pub summary: AssessmentSummary,
    /// Subject assessments ordered strictly by `subject_ref`.
    pub subjects: Vec<SubjectAssessment>,
    /// Canonical SHA-256 content identity of this assessment payload.
    pub assessment_digest: Sha256Digest,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CanonicalAssessmentBody<'a> {
    pub(super) schema: &'a str,
    pub(super) profiles: &'a [AssessmentProfile],
    pub(super) evaluated_at: Timestamp,
    pub(super) summary: &'a AssessmentSummary,
    pub(super) subjects: &'a [SubjectAssessment],
}
