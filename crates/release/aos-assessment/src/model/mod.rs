//! Core domain types for package security declarations and assessments.
//!
//! All timestamps are explicit whole-second UTC Unix timestamps supplied by the
//! caller. Scores use integer tenths rather than floating-point numbers so
//! canonical JSON serialization and SHA-256 digests stay bit-exact across
//! native and WebAssembly targets.

mod disposition;
mod identity;
mod observation;

#[cfg(test)]
mod tests;

use std::fmt;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub use disposition::{DispositionDecision, SecurityDisposition};
pub use identity::{
    ComponentDeclaration, ComponentSecurity, CpePart, DependencyCoverage, DependencyCoverageState,
    SecurityIdentity, SubjectDeclaration,
};
pub use observation::{
    AdvisoryObservation, AdvisoryPackage, AdvisoryRecord, AffectedRange, ObservationStatus,
    UpstreamCandidate, UpstreamObservation,
};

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

pub(super) fn validate_bounded_text(label: &str, value: &str, max_len: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        bail!("{label} must be 1..={max_len} bytes without control characters");
    }
    Ok(())
}
