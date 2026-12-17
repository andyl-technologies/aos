//! Canonical property verdicts and coverage projections for observations.

use std::collections::{BTreeMap, BTreeSet};

use crucible_store::content_store::ContentId;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{CampaignCodecError, CampaignHash, CoverageProjectionId, PropertyVerdictSetId};

use super::record::{decode_record, require_schema};
use super::{MAX_ENVELOPE_CHILDREN, MAX_EVIDENCE_OBJECTS, MAX_RECORD_BYTES, RECORD_SCHEMA_VERSION};

const MAX_PROPERTIES: usize = 4096;
const MAX_COVERAGE_IDENTITIES: usize = 1_000_000;

/// Stable modeled property disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PropertyVerdict {
    /// The property held over its declared evaluation boundary.
    Passed,
    /// The property was violated canonically.
    Failed,
    /// The property could not be evaluated at this modeled boundary.
    Inconclusive,
}

impl Canonical for PropertyVerdict {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::Passed => 0,
            Self::Failed => 1,
            Self::Inconclusive => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Passed),
            1 => Ok(Self::Failed),
            2 => Ok(Self::Inconclusive),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "property-verdict",
                tag,
            }),
        }
    }
}

/// One property verdict, its retained causal evidence, and optional steering
/// distance-to-satisfaction projected from host assertion proximity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyEvidence {
    verdict: PropertyVerdict,
    evidence: BTreeSet<ContentId>,
    proximity_distance: Option<u64>,
}

impl PropertyEvidence {
    /// Builds one bounded property-evidence record.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence set exceeds its bound.
    pub fn new(
        verdict: PropertyVerdict,
        evidence: BTreeSet<ContentId>,
    ) -> Result<Self, CampaignCodecError> {
        Self::new_with_proximity(verdict, evidence, None)
    }

    /// Builds one bounded property-evidence record with an optional steering
    /// assertion-proximity distance.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence set exceeds its bound.
    pub fn new_with_proximity(
        verdict: PropertyVerdict,
        evidence: BTreeSet<ContentId>,
        proximity_distance: Option<u64>,
    ) -> Result<Self, CampaignCodecError> {
        if evidence.len() > MAX_EVIDENCE_OBJECTS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "property-evidence-count",
            });
        }
        Ok(Self {
            verdict,
            evidence,
            proximity_distance,
        })
    }

    /// Attaches a steering-only assertion-proximity distance to this record.
    #[must_use]
    pub const fn with_proximity_distance(mut self, distance: u64) -> Self {
        self.proximity_distance = Some(distance);
        self
    }

    /// Returns the modeled verdict.
    #[must_use]
    pub const fn verdict(&self) -> PropertyVerdict {
        self.verdict
    }

    /// Returns retained causal evidence objects.
    #[must_use]
    pub const fn evidence(&self) -> &BTreeSet<ContentId> {
        &self.evidence
    }

    /// Returns the steering-only assertion-proximity distance, if recorded.
    #[must_use]
    pub const fn proximity_distance(&self) -> Option<u64> {
        self.proximity_distance
    }
}

impl Canonical for PropertyEvidence {
    fn encode(&self, encoder: &mut Encoder) {
        self.verdict.encode(encoder);
        self.evidence.encode(encoder);
        self.proximity_distance.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new_with_proximity(
            PropertyVerdict::decode(decoder)?,
            decoder.set_bounded(MAX_EVIDENCE_OBJECTS, "property-evidence-count")?,
            Option::<u64>::decode(decoder)?,
        )
    }
}

/// Canonical property verdicts keyed by scenario-declared property name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyVerdictSet {
    schema_version: u32,
    properties: BTreeMap<String, PropertyEvidence>,
}

impl PropertyVerdictSet {
    /// Builds a bounded canonical property-verdict set.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid names, count overflow, or oversized bytes.
    pub fn new(properties: BTreeMap<String, PropertyEvidence>) -> Result<Self, CampaignCodecError> {
        if properties.len() > MAX_PROPERTIES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "property-verdict-count",
            });
        }
        for name in properties.keys() {
            validate_identifier(name, "property name is invalid")?;
        }
        let evidence_children = properties.values().try_fold(0_usize, |total, evidence| {
            total
                .checked_add(evidence.evidence().len())
                .ok_or(CampaignCodecError::LimitExceeded {
                    limit: "property-evidence-child-count",
                })
        })?;
        if evidence_children > MAX_ENVELOPE_CHILDREN {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "property-evidence-child-count",
            });
        }
        let value = Self {
            schema_version: RECORD_SCHEMA_VERSION,
            properties,
        };
        codec::ensure_encoded_size(
            &value,
            MAX_RECORD_BYTES,
            "property-verdict-set-encoded-bytes",
        )?;
        Ok(value)
    }

    /// Returns property evidence in canonical name order.
    #[must_use]
    pub const fn properties(&self) -> &BTreeMap<String, PropertyEvidence> {
        &self.properties
    }

    /// Returns strict canonical bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, invalid, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_record(bytes, "property-verdict-set-encoded-bytes")
    }

    /// Returns the exact property-verdict-set identity.
    ///
    /// # Errors
    ///
    /// Returns an error if envelope construction fails.
    pub fn id(&self) -> Result<PropertyVerdictSetId, CampaignCodecError> {
        PropertyVerdictSetId::from_content_id(
            crate::ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PropertyVerdictSet,
                crate::object::content_children(self.content_children())?,
                self.canonical_bytes(),
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(String, ContentId)> {
        self.properties
            .values()
            .enumerate()
            .flat_map(|(property, evidence)| {
                evidence
                    .evidence()
                    .iter()
                    .enumerate()
                    .map(move |(index, id)| {
                        (format!("property.{property:04x}.evidence.{index:04x}"), *id)
                    })
            })
            .collect()
    }
}

impl Canonical for PropertyVerdictSet {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.properties.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_schema(u32::decode(decoder)?)?;
        Self::new(decoder.map_bounded_by(
            MAX_PROPERTIES,
            "property-verdict-count",
            |decoder| decoder.string_bounded(MAX_IDENTIFIER_BYTES, "property-name-bytes"),
            PropertyEvidence::decode,
        )?)
    }
}

/// Grow-only canonical coverage identities and their exact derivation evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageProjection {
    schema_version: u32,
    identities: BTreeSet<CampaignHash>,
    evidence: BTreeSet<ContentId>,
}

impl CoverageProjection {
    /// Builds a bounded coverage projection.
    ///
    /// # Errors
    ///
    /// Returns an error when identity/evidence counts or encoded bytes exceed bounds.
    pub fn new(
        identities: BTreeSet<CampaignHash>,
        evidence: BTreeSet<ContentId>,
    ) -> Result<Self, CampaignCodecError> {
        if identities.len() > MAX_COVERAGE_IDENTITIES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "coverage-identity-count",
            });
        }
        if evidence.len() > MAX_EVIDENCE_OBJECTS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "coverage-evidence-count",
            });
        }
        let value = Self {
            schema_version: RECORD_SCHEMA_VERSION,
            identities,
            evidence,
        };
        codec::ensure_encoded_size(
            &value,
            MAX_RECORD_BYTES,
            "coverage-projection-encoded-bytes",
        )?;
        Ok(value)
    }

    /// Returns exact coverage identities.
    #[must_use]
    pub const fn identities(&self) -> &BTreeSet<CampaignHash> {
        &self.identities
    }

    /// Returns coverage derivation evidence objects.
    #[must_use]
    pub const fn evidence(&self) -> &BTreeSet<ContentId> {
        &self.evidence
    }

    /// Returns a new [`CoverageProjection`] combining this projection's
    /// coverage identities with all protocol-level semantic coverage identities
    /// observed in `tracker`.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the combined coverage projection
    /// exceeds the static identity or encoded-byte bounds of
    /// [`CoverageProjection`].
    pub fn with_semantic_coverage(
        &self,
        tracker: &crate::SemanticCoverageTracker,
    ) -> Result<Self, CampaignCodecError> {
        tracker.merge_into_coverage_projection(self)
    }

    /// Returns strict canonical bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, invalid, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_record(bytes, "coverage-projection-encoded-bytes")
    }

    /// Returns the exact coverage-projection identity.
    ///
    /// # Errors
    ///
    /// Returns an error if envelope construction fails.
    pub fn id(&self) -> Result<CoverageProjectionId, CampaignCodecError> {
        CoverageProjectionId::from_content_id(
            crate::ObjectEnvelope::for_record(
                crate::CampaignRecordKind::CoverageProjection,
                crate::object::content_children(self.content_children())?,
                self.canonical_bytes(),
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(String, ContentId)> {
        self.evidence
            .iter()
            .enumerate()
            .map(|(index, id)| (format!("evidence.{index:04x}"), *id))
            .collect()
    }
}

impl Canonical for CoverageProjection {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.identities.encode(encoder);
        self.evidence.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_schema(u32::decode(decoder)?)?;
        Self::new(
            decoder.set_bounded(MAX_COVERAGE_IDENTITIES, "coverage-identity-count")?,
            decoder.set_bounded(MAX_EVIDENCE_OBJECTS, "coverage-evidence-count")?,
        )
    }
}
