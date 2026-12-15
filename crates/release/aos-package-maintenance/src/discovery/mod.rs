//! Bounded upstream observations and deterministic version selection.
//!
//! Provider adapters preserve raw identities in [`UpstreamObservationV1`].
//! Selection in [`select`] consumes those immutable records, an explicit
//! evaluation time, and package-authored policy; this module never reads a
//! clock or network.

mod select;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::inventory::ComponentVersion;
use crate::workflow::DiscoveryDecision;
use crate::{DISCOVERY_SNAPSHOT_V1, UPSTREAM_OBSERVATION_V1};

pub use self::select::{select_unit, select_unit_expedited, version_is_newer_in_stream};

const MAX_CANDIDATES: usize = 2_000;
const MAX_TEXT: usize = 2_048;

/// Describes whether an adapter proved its candidate set complete enough.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ObservationCoverage {
    /// The provider proved that the returned set is complete.
    Complete,
    /// Newest-first enumeration reached the current immutable identity.
    ThroughCurrent {
        /// Current identity that terminated bounded pagination.
        identity: String,
    },
    /// A safety limit prevented a completeness proof.
    Truncated {
        /// Stable explanation of the bound that stopped enumeration.
        reason: String,
    },
}

impl ObservationCoverage {
    pub(super) fn is_sufficient(&self, current: &str) -> bool {
        matches!(self, Self::Complete)
            || matches!(self, Self::ThroughCurrent { identity } if identity == current)
    }
}

/// Preserves one provider-native release or tag candidate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ObservationCandidate {
    /// Immutable provider-native identity, such as an exact tag.
    pub raw_id: String,
    /// Provider version text before AOS normalization.
    pub raw_version: String,
    /// Provider publication time in Unix seconds, when authoritative.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at_unix: Option<u64>,
    /// First durable local observation time in Unix seconds.
    pub first_observed_at_unix: u64,
    /// Marks a provider-declared prerelease.
    #[serde(default)]
    pub prerelease: bool,
    /// Marks a provider-declared withdrawn or yanked record.
    #[serde(default)]
    pub yanked: bool,
    /// Sanitized public release URL, when supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    /// Provider-native lifecycle or freshness status, when supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Reports whether the provider marks this exact version as vulnerable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerable: Option<bool>,
    /// Provider-reported license identifiers in deterministic order.
    #[serde(default)]
    pub licenses: Vec<String>,
}

/// Records one immutable, bounded provider response and its parsed candidates.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpstreamObservationV1 {
    /// Selects the exact closed observation schema.
    pub schema: String,
    /// Stable provider adapter name.
    pub provider: String,
    /// Provider-native project identity.
    pub project: String,
    /// Retrieval time supplied by the effect layer in Unix seconds.
    pub retrieved_at_unix: u64,
    /// Sanitized request URL without credentials or secret query values.
    pub request_url: String,
    /// Adapter and parser contract version.
    pub adapter_version: String,
    /// Completeness proof produced by the adapter.
    pub coverage: ObservationCoverage,
    /// Digest of the exact bounded response bytes.
    pub response_digest: Sha256Digest,
    /// Provider-native candidates in deterministic order.
    pub candidates: Vec<ObservationCandidate>,
}

impl UpstreamObservationV1 {
    /// Validates bounds, identity, ordering, and completeness metadata.
    ///
    /// # Errors
    ///
    /// Returns an error for an incompatible schema, unsafe strings, duplicate
    /// identities, an empty adapter version, or an oversized candidate set.
    pub fn validate(&self) -> Result<()> {
        if self.schema != UPSTREAM_OBSERVATION_V1 {
            bail!("unsupported upstream observation schema");
        }
        for (label, value) in [
            ("provider", self.provider.as_str()),
            ("project", self.project.as_str()),
            ("request URL", self.request_url.as_str()),
            ("adapter version", self.adapter_version.as_str()),
        ] {
            validate_text(label, value)?;
        }
        if !aos_core::net::has_scheme_ascii_case(&self.request_url, "https")
            || self.request_url.contains('@')
        {
            bail!("upstream observation request URL is unsafe");
        }
        if self.candidates.len() > MAX_CANDIDATES {
            bail!("upstream observation candidate set is oversized");
        }

        let mut prior: Option<&str> = None;
        for candidate in &self.candidates {
            validate_text("candidate identity", &candidate.raw_id)?;
            validate_text("candidate version", &candidate.raw_version)?;
            if let Some(status) = &candidate.status {
                validate_text("candidate status", status)?;
            }
            let mut prior_license: Option<&str> = None;
            for license in &candidate.licenses {
                validate_text("candidate license", license)?;
                if prior_license.is_some_and(|value| value >= license.as_str()) {
                    bail!("candidate licenses must be unique and strictly ordered");
                }
                prior_license = Some(license);
            }
            if candidate.first_observed_at_unix > self.retrieved_at_unix {
                bail!("candidate first-observed time is after retrieval time");
            }
            if prior.is_some_and(|value| value >= candidate.raw_id.as_str()) {
                bail!("candidate identities must be unique and strictly ordered");
            }
            prior = Some(&candidate.raw_id);
        }
        Ok(())
    }
}

/// Explains why one provider record was not selectable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CandidateRejection {
    /// Exact rejected provider identity.
    pub raw_id: String,
    /// Stable policy reason.
    pub reason: String,
}

/// Contains one component's deterministic discovery result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ComponentDiscovery {
    /// Component identity inside its update unit.
    pub component: String,
    /// Evidence decision for this component.
    pub decision: DiscoveryDecision,
    /// Greatest acceptable newer identity, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<ComponentVersion>,
    /// Every examined record rejected by policy.
    #[serde(default)]
    pub rejected: Vec<CandidateRejection>,
}

/// Classifies a non-authoritative maintenance signal.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryKind {
    /// Another package index reports a newer version.
    NewerVersion,
    /// Another package index marks the current version as vulnerable.
    VulnerableCurrent,
    /// Current and newer records report different unanimous license sets.
    LicenseChange,
}

/// Preserves one bounded advisory signal without granting selection authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdvisoryFinding {
    /// Component identity inside its update unit.
    pub component: String,
    /// Stable advisory provider name.
    pub provider: String,
    /// Provider-native project identity.
    pub project: String,
    /// Kind of maintainer attention requested by the signal.
    pub kind: AdvisoryKind,
    /// Exact current comparison version evaluated by the adapter.
    pub current_version: String,
    /// Provider-reported candidate versions in deterministic order.
    #[serde(default)]
    pub candidate_versions: Vec<String>,
    /// Unanimous licenses reported for the current version.
    #[serde(default)]
    pub current_licenses: Vec<String>,
    /// Unanimous licenses reported for the candidate version set.
    #[serde(default)]
    pub candidate_licenses: Vec<String>,
}

impl AdvisoryFinding {
    pub(super) fn validate(&self) -> Result<()> {
        for (label, value) in [
            ("advisory component", self.component.as_str()),
            ("advisory provider", self.provider.as_str()),
            ("advisory project", self.project.as_str()),
            ("advisory current version", self.current_version.as_str()),
        ] {
            validate_text(label, value)?;
        }
        validate_ordered_text("advisory candidate versions", &self.candidate_versions)?;
        validate_ordered_text("advisory current licenses", &self.current_licenses)?;
        validate_ordered_text("advisory candidate licenses", &self.candidate_licenses)
    }
}

/// Contains one unit's complete component-vector discovery decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnitDiscovery {
    /// Exact update-unit identity.
    pub unit_id: String,
    /// Aggregate evidence decision.
    pub decision: DiscoveryDecision,
    /// Component results in component identity order.
    pub components: Vec<ComponentDiscovery>,
    /// Non-authoritative findings in deterministic component/kind order.
    #[serde(default)]
    pub advisories: Vec<AdvisoryFinding>,
}

/// Freezes repository-bound observations and their pure decisions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DiscoverySnapshotV1 {
    /// Selects the exact closed discovery snapshot schema.
    pub schema: String,
    /// Digest of the repository-bound inventory envelope.
    pub inventory_envelope_digest: Sha256Digest,
    /// Immutable observations keyed by their canonical request identity.
    pub observations: BTreeMap<String, UpstreamObservationV1>,
    /// Unit decisions in update-unit order.
    pub units: Vec<UnitDiscovery>,
    /// Policy evaluation time supplied by the effect layer.
    pub evaluated_at_unix: u64,
}

impl DiscoverySnapshotV1 {
    /// Validates the snapshot's schema, observations, and deterministic order.
    ///
    /// # Errors
    ///
    /// Returns an error for incompatible schema, invalid embedded evidence,
    /// or duplicate/out-of-order unit identities.
    pub fn validate(&self) -> Result<()> {
        if self.schema != DISCOVERY_SNAPSHOT_V1 {
            bail!("unsupported discovery snapshot schema");
        }
        for observation in self.observations.values() {
            observation.validate()?;
        }
        for pair in self.units.windows(2) {
            if pair[0].unit_id >= pair[1].unit_id {
                bail!("discovery snapshot units must be unique and ordered");
            }
        }
        for unit in &self.units {
            let mut prior = None;
            for finding in &unit.advisories {
                finding.validate()?;
                let key = (finding.component.as_str(), finding.kind);
                if prior.is_some_and(|previous| previous >= key) {
                    bail!("unit advisory findings must be unique and strictly ordered");
                }
                prior = Some(key);
            }
        }
        Ok(())
    }
}

fn validate_ordered_text(label: &str, values: &[String]) -> Result<()> {
    let mut prior: Option<&str> = None;
    for value in values {
        validate_text(label, value)?;
        if prior.is_some_and(|previous| previous >= value.as_str()) {
            bail!("{label} must be unique and strictly ordered");
        }
        prior = Some(value);
    }
    Ok(())
}

fn validate_text(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_TEXT
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        bail!("{label} is empty, oversized, or contains controls");
    }
    Ok(())
}
