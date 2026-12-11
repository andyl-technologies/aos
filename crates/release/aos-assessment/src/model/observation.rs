//! Upstream release observations and normalized advisory records.
//!
//! Captures frozen evidence snapshots returned by upstream discovery providers
//! and vulnerability advisory feeds (`OSV`, `NVD`, `KEV`, `GHSA`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{AdvisoryProvider, Severity, Timestamp, VersionScheme};

/// One normalized upstream release candidate returned by a discovery feed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpstreamCandidate {
    /// Exact provider identifier (tag name or release ID).
    pub upstream_id: String,
    /// Normalized version string for comparison.
    pub version: String,
    /// Whether the provider marks this candidate as prerelease.
    #[serde(default)]
    pub prerelease: bool,
    /// Optional upstream publication timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<Timestamp>,
}

/// Observation status reported by a transport adapter for a provider query.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservationStatus {
    /// Query completed and returned complete normalized records.
    Complete,
    /// Query hit pagination or byte limits; results may be incomplete.
    Truncated,
    /// Query failed (network error, HTTP 5xx, rate limit, or parse error).
    Failed,
}

/// Upstream observation supplied for one `(subject_ref, component_name)` pair.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpstreamObservation {
    /// Subject identifier this observation applies to.
    pub subject_ref: String,
    /// Component name within the subject.
    pub component_name: String,
    /// Provider name (for example `github-releases`, `github-tags`, `go-releases`).
    pub provider: String,
    /// When the evidence was retrieved or revalidated.
    pub observed_at: Timestamp,
    /// Completeness status of the provider query.
    pub status: ObservationStatus,
    /// Normalized release candidates retrieved from upstream.
    #[serde(default)]
    pub candidates: Vec<UpstreamCandidate>,
    /// Optional sanitized diagnostic when `status != Complete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// One affected version range from an advisory record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AffectedRange {
    /// Version scheme (`semver`, `numeric`, or `provider`).
    pub scheme: VersionScheme,
    /// Inclusive lower bound (`None` means affected from the beginning).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    /// Exclusive upper bound (first fixed version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// Inclusive upper bound (last affected version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
    /// Explicit enumerated affected versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_versions: Vec<String>,
}

/// Target matcher linking an advisory record to a package identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdvisoryPackage {
    /// Optional ecosystem name (for OSV/GHSA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Optional package name within the ecosystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional Package URL (`pkg:<type>/...`, versionless prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Optional CPE 2.3 product prefix (`cpe:2.3:<part>:<vendor>:<product>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpe_prefix: Option<String>,
    /// Affected version ranges for this package.
    #[serde(default)]
    pub ranges: Vec<AffectedRange>,
}

/// Normalized vulnerability advisory record produced by a provider parser.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdvisoryRecord {
    /// Advisory feed that supplied this record.
    pub provider: AdvisoryProvider,
    /// Primary advisory identifier (for example `CVE-2025-1234` or `GHSA-...`).
    pub advisory_id: String,
    /// Canonical alias identifiers (sorted, deduplicated).
    #[serde(default)]
    pub aliases: BTreeSet<String>,
    /// Normalized severity.
    pub severity: Severity,
    /// Optional CVSS base score in tenths (0..=100; e.g., `98` means `9.8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_tenths: Option<u16>,
    /// Sanitized single-line summary.
    pub summary: String,
    /// Whether the advisory has been withdrawn by its publisher.
    #[serde(default)]
    pub withdrawn: bool,
    /// Optional provider modification timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<Timestamp>,
    /// Affected packages and version ranges.
    #[serde(default)]
    pub affected: Vec<AdvisoryPackage>,
    /// Reference URLs (advisory page, patch commit).
    #[serde(default)]
    pub references: Vec<String>,
}

/// Status of an advisory feed query for a subject component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdvisoryObservation {
    /// Subject identifier this observation covers.
    pub subject_ref: String,
    /// Component name within the subject.
    pub component_name: String,
    /// Advisory provider queried.
    pub provider: AdvisoryProvider,
    /// When the query was executed or revalidated.
    pub observed_at: Timestamp,
    /// Completeness status of the query.
    pub status: ObservationStatus,
    /// Optional sanitized diagnostic when `status != Complete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}
