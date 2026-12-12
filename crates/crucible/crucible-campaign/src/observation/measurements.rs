//! Canonical execution-model measurement evaluations and measurement sets.

use std::collections::BTreeSet;

use crucible_store::content_store::ContentId;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{CampaignCodecError, CampaignHash, MeasurementSetId};

use super::MAX_EVIDENCE_OBJECTS;

const MEASUREMENT_SET_SCHEMA_VERSION: u32 = 2;
const MAX_MEASUREMENT_EVALUATION_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
const MAX_MEASUREMENT_SET_RECORD_BYTES: usize = 33 * 1024 * 1024;

/// One execution-model-verified canonical measurement evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasurementEvaluationPayload {
    definitions: CampaignHash,
    payload_schema: u32,
    evaluation: CampaignHash,
    payload: Vec<u8>,
    evidence: BTreeSet<ContentId>,
}

impl MeasurementEvaluationPayload {
    /// Returns the exact scenario measurement-definition identity.
    #[must_use]
    pub const fn definitions(&self) -> CampaignHash {
        self.definitions
    }

    /// Returns the execution-model evaluation payload schema.
    #[must_use]
    pub const fn payload_schema(&self) -> u32 {
        self.payload_schema
    }

    /// Returns the execution-model-verified evaluation identity.
    #[must_use]
    pub const fn evaluation(&self) -> CampaignHash {
        self.evaluation
    }

    /// Returns the exact canonical evaluation bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Returns immutable evidence objects retained for replay or audit.
    #[must_use]
    pub const fn evidence(&self) -> &BTreeSet<ContentId> {
        &self.evidence
    }
}

/// Canonical exact measurement results for one observation.
///
/// Records retain one verified, versioned execution-model evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasurementSet {
    evaluation: MeasurementEvaluationPayload,
}

impl MeasurementSet {
    #[cfg(test)]
    pub(crate) fn test_evaluation(
        label: &[u8],
        evidence: BTreeSet<ContentId>,
    ) -> Result<Self, CampaignCodecError> {
        Self::from_evaluation(
            CampaignHash::derive("crucible.test-measurement-definitions.v1", label),
            1,
            CampaignHash::derive("crucible.test-measurement-evaluation.v1", label),
            label.to_vec(),
            evidence,
        )
    }

    /// Builds one bounded verified evaluation record.
    ///
    /// The owning execution-model adapter must derive and verify `definitions`,
    /// `evaluation`, and `payload` before construction. The campaign layer
    /// retains that exact binding without reinterpreting model-specific bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero payload schema, empty payload, excessive
    /// evidence, a payload above 32 MiB, or a record above 33 MiB.
    pub fn from_evaluation(
        definitions: CampaignHash,
        payload_schema: u32,
        evaluation: CampaignHash,
        payload: Vec<u8>,
        evidence: BTreeSet<ContentId>,
    ) -> Result<Self, CampaignCodecError> {
        if payload_schema == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "measurement evaluation payload schema is zero",
            });
        }
        if payload.is_empty() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "measurement evaluation payload is empty",
            });
        }
        if payload.len() > MAX_MEASUREMENT_EVALUATION_PAYLOAD_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "measurement-evaluation-payload-bytes",
            });
        }
        if evidence.len() > MAX_EVIDENCE_OBJECTS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "measurement-evidence-count",
            });
        }
        let value = Self {
            evaluation: MeasurementEvaluationPayload {
                definitions,
                payload_schema,
                evaluation,
                payload,
                evidence,
            },
        };
        codec::ensure_encoded_size(
            &value,
            MAX_MEASUREMENT_SET_RECORD_BYTES,
            "measurement-set-encoded-bytes",
        )?;
        Ok(value)
    }

    /// Returns the retained body schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        MEASUREMENT_SET_SCHEMA_VERSION
    }

    /// Returns the verified evaluation payload.
    #[must_use]
    pub const fn evaluation(&self) -> &MeasurementEvaluationPayload {
        &self.evaluation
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
        if bytes.len() > MAX_MEASUREMENT_SET_RECORD_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "measurement-set-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }

    /// Returns the exact measurement-set identity.
    ///
    /// # Errors
    ///
    /// Returns an error if envelope construction fails.
    pub fn id(&self) -> Result<MeasurementSetId, CampaignCodecError> {
        MeasurementSetId::from_content_id(
            crate::ObjectEnvelope::for_measurement_set(self)?.content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(String, ContentId)> {
        self.evaluation
            .evidence
            .iter()
            .enumerate()
            .map(|(index, id)| (format!("evaluation.evidence.{index:04x}"), *id))
            .collect()
    }
}

impl Canonical for MeasurementSet {
    fn encode(&self, encoder: &mut Encoder) {
        MEASUREMENT_SET_SCHEMA_VERSION.encode(encoder);
        self.evaluation.definitions.encode(encoder);
        self.evaluation.payload_schema.encode(encoder);
        self.evaluation.evaluation.encode(encoder);
        self.evaluation.payload.encode(encoder);
        self.evaluation.evidence.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match u32::decode(decoder)? {
            MEASUREMENT_SET_SCHEMA_VERSION => Self::from_evaluation(
                CampaignHash::decode(decoder)?,
                u32::decode(decoder)?,
                CampaignHash::decode(decoder)?,
                decoder.sequence_bounded(
                    MAX_MEASUREMENT_EVALUATION_PAYLOAD_BYTES,
                    "measurement-evaluation-payload-bytes",
                    u8::decode,
                )?,
                decoder.set_bounded(MAX_EVIDENCE_OBJECTS, "measurement-evidence-count")?,
            ),
            _ => Err(CampaignCodecError::InvalidValue {
                reason: "unsupported measurement-set schema version",
            }),
        }
    }
}
