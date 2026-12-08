//! Core domain types for package security declarations and assessments.
//!
//! All timestamps are explicit whole-second UTC Unix timestamps supplied by the
//! caller. Scores use integer tenths rather than floating-point numbers so
//! canonical JSON serialization and SHA-256 digests stay bit-exact across
//! native and WebAssembly targets.

use std::collections::BTreeSet;
use std::fmt;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Whole-second UTC Unix timestamp validated against the portable range.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Upper bound corresponding to `9999-12-31T23:59:59Z`.
    pub const MAX_UNIX_SECONDS: u64 = 253_402_300_799;

    /// Constructs a validated timestamp from UTC Unix seconds.
    ///
    /// # Errors
    ///
    /// Returns an error if `seconds` exceeds [`Self::MAX_UNIX_SECONDS`].
    pub fn from_unix_seconds(seconds: u64) -> Result<Self> {
        if seconds > Self::MAX_UNIX_SECONDS {
            bail!("timestamp {seconds} exceeds supported UTC range");
        }
        Ok(Self(seconds))
    }

    /// Returns the whole UTC Unix seconds.
    #[must_use]
    pub const fn unix_seconds(self) -> u64 {
        self.0
    }

    /// Adds `delta_seconds`, failing closed on overflow or range breach.
    ///
    /// # Errors
    ///
    /// Returns an error if the sum overflows or exceeds [`Self::MAX_UNIX_SECONDS`].
    pub fn checked_add_seconds(self, delta_seconds: u64) -> Result<Self> {
        let sum = self
            .0
            .checked_add(delta_seconds)
            .ok_or_else(|| anyhow::anyhow!("timestamp arithmetic overflow"))?;
        Self::from_unix_seconds(sum)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Independent assessment dimension evaluated for each package subject.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssessmentProfile {
    /// Upstream version currency and eligible release candidates.
    Updates,
    /// Known security vulnerabilities, KEV status, and active dispositions.
    Vulnerabilities,
}

impl AssessmentProfile {
    /// Returns the canonical wire name for this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Updates => "updates",
            Self::Vulnerabilities => "vulnerabilities",
        }
    }

    /// Parses a profile from its canonical wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "updates" => Some(Self::Updates),
            "vulnerabilities" => Some(Self::Vulnerabilities),
            _ => None,
        }
    }
}

impl fmt::Display for AssessmentProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Advisory feed provider supported by the shared assessment engine.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryProvider {
    /// Open Source Vulnerabilities (`api.osv.dev`).
    Osv,
    /// National Vulnerability Database (`services.nvd.nist.gov`).
    Nvd,
    /// CISA Known Exploited Vulnerabilities catalog.
    Kev,
    /// GitHub Security Advisory Database.
    Ghsa,
}

impl AdvisoryProvider {
    /// Returns the canonical wire name for this advisory provider.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Osv => "osv",
            Self::Nvd => "nvd",
            Self::Kev => "kev",
            Self::Ghsa => "ghsa",
        }
    }

    /// Parses an advisory provider from its wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "osv" => Some(Self::Osv),
            "nvd" => Some(Self::Nvd),
            "kev" => Some(Self::Kev),
            "ghsa" => Some(Self::Ghsa),
            _ => None,
        }
    }
}

impl fmt::Display for AdvisoryProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Normalized vulnerability severity ladder ordered from lowest to highest risk.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Severity could not be determined from provider metadata.
    #[default]
    Unknown,
    /// Low severity (CVSS 0.1 - 3.9).
    Low,
    /// Medium severity (CVSS 4.0 - 6.9).
    Medium,
    /// High severity (CVSS 7.0 - 8.9).
    High,
    /// Critical severity (CVSS 9.0 - 10.0).
    Critical,
}

impl Severity {
    /// Returns the canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses a severity name case-insensitively.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" | "moderate" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "unknown" | "none" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Maps a CVSS base score in tenths (0..=100) to a [`Severity`] rung.
    #[must_use]
    pub const fn from_cvss_tenths(tenths: u16) -> Self {
        match tenths {
            90..=100 => Self::Critical,
            70..=89 => Self::High,
            40..=69 => Self::Medium,
            1..=39 => Self::Low,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Conservative completeness state for an evaluated subject profile.
///
/// Missing identities, stale evidence, or provider failures stay visible and
/// never degrade into [`CoverageState::Complete`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageState {
    /// Every declared component was evaluated with fresh, complete evidence.
    Complete,
    /// Some components were evaluated while others were unmapped or partial.
    Partial,
    /// All evidence is present, but at least one observation exceeded freshness TTL.
    Stale,
    /// A required provider query failed or returned truncated results.
    Failed,
    /// No declared components could be assessed for this profile.
    Unassessed,
}

impl CoverageState {
    /// Returns the canonical wire name for this coverage state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Stale => "stale",
            Self::Failed => "failed",
            Self::Unassessed => "unassessed",
        }
    }

    /// Parses a coverage state from its wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "complete" => Some(Self::Complete),
            "partial" => Some(Self::Partial),
            "stale" => Some(Self::Stale),
            "failed" => Some(Self::Failed),
            "unassessed" => Some(Self::Unassessed),
            _ => None,
        }
    }

    /// Returns whether this state represents a coverage gap for policy gates.
    #[must_use]
    pub const fn is_gap(self) -> bool {
        !matches!(self, Self::Complete)
    }
}

impl fmt::Display for CoverageState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// CPE part classifier restricted to application, OS, or hardware entries.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum CpePart {
    /// Application (`a`).
    #[serde(rename = "a")]
    Application,
    /// Operating system (`o`).
    #[serde(rename = "o")]
    OperatingSystem,
    /// Hardware (`h`).
    #[serde(rename = "h")]
    Hardware,
}

impl CpePart {
    /// Returns the single-letter CPE 2.3 part code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Application => "a",
            Self::OperatingSystem => "o",
            Self::Hardware => "h",
        }
    }
}

/// Declarative security identity attaching a package component to advisory feeds.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecurityIdentity {
    /// Structured CPE 2.3 product identity without wildcards.
    #[serde(rename_all = "camelCase")]
    Cpe {
        /// CPE part (`a`, `o`, or `h`).
        part: CpePart,
        /// Vendor identifier.
        vendor: String,
        /// Product identifier.
        product: String,
        /// Optional edition qualifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edition: Option<String>,
        /// Optional target software qualifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_software: Option<String>,
        /// Optional target hardware qualifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_hardware: Option<String>,
    },
    /// Ecosystem-qualified package coordinate (for example `crates.io` or `Go`).
    #[serde(rename_all = "camelCase")]
    Ecosystem {
        /// Advisory ecosystem name.
        ecosystem: String,
        /// Package name within the ecosystem.
        name: String,
    },
    /// Package URL coordinate (`pkg:<type>/...`).
    #[serde(rename_all = "camelCase")]
    Purl {
        /// Canonical Package URL string.
        value: String,
    },
    /// Pinned upstream Git repository and full commit hash.
    #[serde(rename_all = "camelCase")]
    Git {
        /// Credential-free HTTPS repository URL.
        repository: String,
        /// 40- or 64-character lowercase hexadecimal commit hash.
        commit: String,
    },
    /// Explicit declaration that no upstream advisory mapping exists.
    #[serde(rename_all = "camelCase")]
    Unmapped {
        /// Bounded machine-readable reason code.
        reason: String,
        /// Human explanation of why the component is unmapped.
        explanation: String,
    },
}

impl SecurityIdentity {
    /// Returns a canonical sort key matching `pkgs/build-support/_upstream.nix`.
    #[must_use]
    pub fn sort_key(&self) -> Vec<&str> {
        match self {
            Self::Cpe {
                part,
                vendor,
                product,
                edition,
                target_software,
                target_hardware,
            } => vec![
                "cpe",
                part.as_str(),
                vendor.as_str(),
                product.as_str(),
                edition.as_deref().unwrap_or(""),
                target_software.as_deref().unwrap_or(""),
                target_hardware.as_deref().unwrap_or(""),
            ],
            Self::Ecosystem { ecosystem, name } => {
                vec!["ecosystem", ecosystem.as_str(), name.as_str()]
            }
            Self::Git { repository, commit } => {
                vec!["git", repository.as_str(), commit.as_str()]
            }
            Self::Purl { value } => vec!["purl", value.as_str()],
            Self::Unmapped {
                reason,
                explanation,
            } => vec!["unmapped", reason.as_str(), explanation.as_str()],
        }
    }

    /// Formats a CPE 2.3 URI prefix (`cpe:2.3:<part>:<vendor>:<product>`) when applicable.
    #[must_use]
    pub fn cpe_prefix(&self) -> Option<String> {
        match self {
            Self::Cpe {
                part,
                vendor,
                product,
                ..
            } => Some(format!("cpe:2.3:{}:{vendor}:{product}", part.as_str())),
            _ => None,
        }
    }

    /// Validates field bounds, URL safety, and CPE/PURL/Git syntax.
    ///
    /// # Errors
    ///
    /// Returns an error if any field violates syntax, length, or character limits.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Cpe {
                vendor,
                product,
                edition,
                target_software,
                target_hardware,
                ..
            } => {
                validate_cpe_field("vendor", vendor)?;
                validate_cpe_field("product", product)?;
                if let Some(value) = edition {
                    validate_cpe_field("edition", value)?;
                }
                if let Some(value) = target_software {
                    validate_cpe_field("targetSoftware", value)?;
                }
                if let Some(value) = target_hardware {
                    validate_cpe_field("targetHardware", value)?;
                }
            }
            Self::Ecosystem { ecosystem, name } => {
                validate_bounded_text("security ecosystem", ecosystem, 128)?;
                validate_bounded_text("security ecosystem package name", name, 512)?;
            }
            Self::Purl { value } => {
                validate_bounded_text("security PURL", value, 2048)?;
                let Some(rest) = value.strip_prefix("pkg:") else {
                    bail!("security PURL must start with pkg:");
                };
                let Some((purl_type, path)) = rest.split_once('/') else {
                    bail!("security PURL must contain pkg:<type>/<name>");
                };
                if purl_type.is_empty()
                    || path.is_empty()
                    || !purl_type.bytes().enumerate().all(|(idx, byte)| {
                        if idx == 0 {
                            byte.is_ascii_lowercase()
                        } else {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'.' | b'+' | b'-')
                        }
                    })
                {
                    bail!("security PURL has invalid type or path: {value}");
                }
            }
            Self::Git { repository, commit } => {
                validate_bounded_text("security Git repository", repository, 2048)?;
                let parsed = url::Url::parse(repository)
                    .map_err(|err| anyhow::anyhow!("invalid security Git repository URL: {err}"))?;
                if parsed.scheme() != "https"
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                {
                    bail!("security Git repository must be a credential-free HTTPS URL");
                }
                if !matches!(commit.len(), 40 | 64)
                    || !commit
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    bail!("security Git commit must be 40 or 64 lowercase hex characters");
                }
            }
            Self::Unmapped {
                reason,
                explanation,
            } => {
                validate_bounded_text("unmapped reason", reason, 128)?;
                validate_bounded_text("unmapped explanation", explanation, 2048)?;
            }
        }
        Ok(())
    }
}

impl Ord for SecurityIdentity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for SecurityIdentity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Package-authored declaration of how completely its dependencies are represented.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DependencyCoverageState {
    /// All vendored and runtime subcomponents are declared.
    Complete,
    /// Only top-level or partial subcomponents are declared.
    Partial,
    /// Dependency inventory completeness has not been established.
    Unknown,
}

/// Declared dependency coverage and rationale carried on a package component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DependencyCoverage {
    /// Declared coverage level.
    pub state: DependencyCoverageState,
    /// Human explanation for the declared state.
    pub basis: String,
}

impl DependencyCoverage {
    /// Validates the rationale text.
    ///
    /// # Errors
    ///
    /// Returns an error if `basis` is empty, oversized, or contains control characters.
    pub fn validate(&self) -> Result<()> {
        validate_bounded_text("dependencyCoverage.basis", &self.basis, 2048)
    }
}

/// Optional security metadata attached to a package component in `mkUpstream`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ComponentSecurity {
    /// Strictly sorted, unique security identities (1..=32).
    pub identities: Vec<SecurityIdentity>,
    /// Optional sorted advisory provider preferences.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_sources: Vec<AdvisoryProvider>,
    /// Optional package-authored dependency coverage declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_coverage: Option<DependencyCoverage>,
}

impl ComponentSecurity {
    /// Validates cardinality, ordering, uniqueness, and inner fields.
    ///
    /// # Errors
    ///
    /// Returns an error if identities are empty, unsorted, duplicated, or malformed.
    pub fn validate(&self) -> Result<()> {
        if self.identities.is_empty() || self.identities.len() > 32 {
            bail!("component security.identities must contain 1..=32 entries");
        }
        let mut previous: Option<&SecurityIdentity> = None;
        for identity in &self.identities {
            identity.validate()?;
            if previous.is_some_and(|prior| prior >= identity) {
                bail!("component security.identities must be strictly sorted and unique");
            }
            previous = Some(identity);
        }
        if self.advisory_sources.len() > 8 {
            bail!("component security.advisorySources exceeds 8 entries");
        }
        let mut prev_source: Option<AdvisoryProvider> = None;
        for source in &self.advisory_sources {
            if prev_source.is_some_and(|prior| prior.as_str() >= source.as_str()) {
                bail!("component security.advisorySources must be strictly sorted and unique");
            }
            prev_source = Some(*source);
        }
        if let Some(coverage) = &self.dependency_coverage {
            coverage.validate()?;
        }
        Ok(())
    }
}

/// Version ordering strategy declared for upstream update comparison.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionScheme {
    /// Semantic versioning (`MAJOR.MINOR.PATCH`).
    Semver,
    /// Dot-separated numeric segments (`1.2.3.4`).
    Numeric,
    /// Provider-defined opaque ordering (cannot compare generically).
    Provider,
}

/// One package component included in an assessment subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ComponentDeclaration {
    /// Component name within the subject (for example `main`).
    pub name: String,
    /// Current installed or packaged version string.
    pub current_version: String,
    /// Version scheme used to compare upstream candidates.
    pub version_scheme: VersionScheme,
    /// Optional major series constraint (`latest-in-series`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_major: Option<u64>,
    /// Optional minor series constraint (requires `series_major`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_minor: Option<u64>,
    /// Whether prerelease candidates are eligible updates.
    #[serde(default)]
    pub allow_prerelease: bool,
    /// Minimum release age in days before a candidate is eligible.
    #[serde(default)]
    pub minimum_age_days: u64,
    /// Optional upstream discovery repository or feed descriptor (for example `github:owner/repo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_source: Option<String>,
    /// Optional security identities and advisory source preferences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<ComponentSecurity>,
}

/// One assessable package or update-unit subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubjectDeclaration {
    /// Stable subject identifier (for example `unit:zlib-1` or `pkg:zlib@1.3.2`).
    pub subject_ref: String,
    /// Package or family display coordinate (for example `zlib`).
    pub package_name: String,
    /// Current packaged version.
    pub current_version: String,
    /// Declared components belonging to this subject.
    pub components: Vec<ComponentDeclaration>,
}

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

/// Reviewed decision applied to a specific `(subject_ref, advisory_id)` finding.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DispositionDecision {
    /// Package build configuration or patch is not affected by the vulnerability.
    NotAffected,
    /// Vulnerability is mitigated by downstream controls or backported patch.
    Mitigated,
    /// Risk is temporarily accepted until `expires_at`.
    AcceptedRisk,
}

impl DispositionDecision {
    /// Returns the canonical wire name for this decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAffected => "not-affected",
            Self::Mitigated => "mitigated",
            Self::AcceptedRisk => "accepted-risk",
        }
    }

    /// Parses a disposition decision from its wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not-affected" | "not_affected" => Some(Self::NotAffected),
            "mitigated" => Some(Self::Mitigated),
            "accepted-risk" | "accepted_risk" => Some(Self::AcceptedRisk),
            _ => None,
        }
    }
}

/// Time-bounded reviewed disposition bound to a subject and advisory ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SecurityDisposition {
    /// Stable disposition identifier.
    pub disposition_id: String,
    /// Subject reference the disposition applies to.
    pub subject_ref: String,
    /// Primary or alias advisory identifier matched by this disposition.
    pub advisory_id: String,
    /// Reviewed decision.
    pub decision: DispositionDecision,
    /// Required human justification.
    pub justification: String,
    /// Exclusive expiry timestamp; expired dispositions stop suppressing risk.
    pub expires_at: Timestamp,
}

fn validate_bounded_text(label: &str, value: &str, max_len: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        bail!("{label} must be 1..={max_len} bytes without control characters");
    }
    Ok(())
}

fn validate_cpe_field(label: &str, value: &str) -> Result<()> {
    validate_bounded_text(&format!("security CPE {label}"), value, 256)?;
    if value == "-"
        || value
            .bytes()
            .any(|byte| matches!(byte, b'*' | b'?' | b':' | b'\\'))
    {
        bail!("security CPE {label} cannot contain wildcards or escape characters");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_enforces_utc_bounds_and_checked_addition() -> Result<()> {
        let epoch = Timestamp::from_unix_seconds(0)?;
        assert_eq!(epoch.unix_seconds(), 0);
        assert_eq!(epoch.to_string(), "0");

        let max = Timestamp::from_unix_seconds(Timestamp::MAX_UNIX_SECONDS)?;
        assert_eq!(max.unix_seconds(), Timestamp::MAX_UNIX_SECONDS);
        assert!(Timestamp::from_unix_seconds(Timestamp::MAX_UNIX_SECONDS + 1).is_err());

        let shifted = epoch.checked_add_seconds(3600)?;
        assert_eq!(shifted.unix_seconds(), 3600);
        assert!(max.checked_add_seconds(1).is_err());
        assert!(Timestamp::from_unix_seconds(10)?.checked_add_seconds(u64::MAX).is_err());
        Ok(())
    }

    #[test]
    fn severity_cvss_tenths_and_ordering_follow_ladder() {
        assert_eq!(Severity::from_cvss_tenths(0), Severity::Unknown);
        assert_eq!(Severity::from_cvss_tenths(1), Severity::Low);
        assert_eq!(Severity::from_cvss_tenths(39), Severity::Low);
        assert_eq!(Severity::from_cvss_tenths(40), Severity::Medium);
        assert_eq!(Severity::from_cvss_tenths(69), Severity::Medium);
        assert_eq!(Severity::from_cvss_tenths(70), Severity::High);
        assert_eq!(Severity::from_cvss_tenths(89), Severity::High);
        assert_eq!(Severity::from_cvss_tenths(90), Severity::Critical);
        assert_eq!(Severity::from_cvss_tenths(100), Severity::Critical);
        assert_eq!(Severity::from_cvss_tenths(101), Severity::Unknown);

        assert!(Severity::Unknown < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);

        assert_eq!(Severity::parse("CRITICAL"), Some(Severity::Critical));
        assert_eq!(Severity::parse(" Moderate "), Some(Severity::Medium));
        assert_eq!(Severity::parse("none"), Some(Severity::Unknown));
        assert_eq!(Severity::parse("severe"), None);
    }

    #[test]
    fn coverage_state_ordering_and_gap_semantics_are_conservative() {
        let ladder = [
            CoverageState::Complete,
            CoverageState::Partial,
            CoverageState::Stale,
            CoverageState::Failed,
            CoverageState::Unassessed,
        ];
        for pair in ladder.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert!(!CoverageState::Complete.is_gap());
        for state in &ladder[1..] {
            assert!(state.is_gap());
        }
        for state in ladder {
            assert_eq!(CoverageState::parse(state.as_str()), Some(state));
        }
        assert_eq!(CoverageState::parse("unknown"), None);
    }

    #[test]
    fn security_identity_validates_cpe_purl_git_and_sorts_canonically() -> Result<()> {
        let cpe = SecurityIdentity::Cpe {
            part: CpePart::Application,
            vendor: "zlib".to_string(),
            product: "zlib".to_string(),
            edition: None,
            target_software: None,
            target_hardware: None,
        };
        cpe.validate()?;
        assert_eq!(cpe.cpe_prefix().as_deref(), Some("cpe:2.3:a:zlib:zlib"));

        for bad_vendor in ["*", "-", "foo:bar", "bad?name", "esc\\ape", ""] {
            let invalid = SecurityIdentity::Cpe {
                part: CpePart::Application,
                vendor: bad_vendor.to_string(),
                product: "zlib".to_string(),
                edition: None,
                target_software: None,
                target_hardware: None,
            };
            assert!(invalid.validate().is_err(), "expected {bad_vendor:?} to fail");
        }

        let valid_purl = SecurityIdentity::Purl {
            value: "pkg:cargo/serde@1.0.228".to_string(),
        };
        valid_purl.validate()?;
        assert_eq!(valid_purl.cpe_prefix(), None);

        for bad_purl in [
            "cargo/serde",
            "pkg:cargo",
            "pkg:Cargo/serde",
            "pkg:1bad/serde",
            "pkg:cargo/",
            "pkg:/serde",
        ] {
            let invalid = SecurityIdentity::Purl {
                value: bad_purl.to_string(),
            };
            assert!(invalid.validate().is_err(), "expected {bad_purl:?} to fail");
        }

        let valid_git = SecurityIdentity::Git {
            repository: "https://github.com/madler/zlib".to_string(),
            commit: "a".repeat(40),
        };
        valid_git.validate()?;

        let bad_git_http = SecurityIdentity::Git {
            repository: "http://github.com/madler/zlib".to_string(),
            commit: "a".repeat(40),
        };
        assert!(bad_git_http.validate().is_err());

        let bad_git_creds = SecurityIdentity::Git {
            repository: "https://user:pass@github.com/madler/zlib".to_string(),
            commit: "a".repeat(40),
        };
        assert!(bad_git_creds.validate().is_err());

        let bad_git_commit = SecurityIdentity::Git {
            repository: "https://github.com/madler/zlib".to_string(),
            commit: "ABCDEF".repeat(10),
        };
        assert!(bad_git_commit.validate().is_err());

        assert!(cpe < valid_git);
        assert!(valid_git < valid_purl);
        Ok(())
    }

    #[test]
    fn component_security_enforces_ordering_uniqueness_and_coverage_basis() -> Result<()> {
        let first = SecurityIdentity::Cpe {
            part: CpePart::Application,
            vendor: "openssl".to_string(),
            product: "openssl".to_string(),
            edition: None,
            target_software: None,
            target_hardware: None,
        };
        let second = SecurityIdentity::Purl {
            value: "pkg:generic/openssl".to_string(),
        };

        let valid = ComponentSecurity {
            identities: vec![first.clone(), second.clone()],
            advisory_sources: vec![AdvisoryProvider::Nvd, AdvisoryProvider::Osv],
            dependency_coverage: Some(DependencyCoverage {
                state: DependencyCoverageState::Complete,
                basis: "static C library with no vendored subcomponents".to_string(),
            }),
        };
        valid.validate()?;

        let unsorted_ids = ComponentSecurity {
            identities: vec![second.clone(), first.clone()],
            advisory_sources: Vec::new(),
            dependency_coverage: None,
        };
        assert!(unsorted_ids.validate().is_err());

        let duplicate_sources = ComponentSecurity {
            identities: vec![first],
            advisory_sources: vec![AdvisoryProvider::Osv, AdvisoryProvider::Osv],
            dependency_coverage: None,
        };
        assert!(duplicate_sources.validate().is_err());

        let empty_basis = ComponentSecurity {
            identities: vec![second],
            advisory_sources: Vec::new(),
            dependency_coverage: Some(DependencyCoverage {
                state: DependencyCoverageState::Partial,
                basis: String::new(),
            }),
        };
        assert!(empty_basis.validate().is_err());
        Ok(())
    }
}
