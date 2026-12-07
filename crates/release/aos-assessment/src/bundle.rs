//! Portable offline evidence bundles and update handoff intents.
//!
//! [`AssessmentBundleV1`] packages a frozen [`AssessmentInput`] together with
//! its expected [`Sha256Digest`] so any offline caller can reproduce and verify
//! the exact assessment without contacting providers. Verification never trusts
//! the embedded digest; it re-runs [`crate::evaluator::evaluate`] and fails
//! closed on any mismatch.
//!
//! [`UpdateIntentV1`] carries a verified candidate selection from an assessment
//! into local `aos maintain` planning without granting source-mutation or
//! release authority.

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use aos_core::limits::JsonLimits;
use serde::{Deserialize, Serialize};

use crate::evaluator::{AssessmentInput, PackageAssessmentV1, evaluate};
use crate::model::Timestamp;
use crate::{ASSESSMENT_BUNDLE_V1, ASSESSMENT_UPDATE_INTENT_V1};

/// Resource limits for decoding portable assessment bundles (16 MiB).
pub const BUNDLE_LIMITS: JsonLimits = JsonLimits {
    max_bytes: 16 * 1024 * 1024,
    max_depth: 32,
    max_items: 250_000,
    max_string_bytes: 64 * 1024,
};

/// Self-contained portable evidence bundle for offline assessment reproduction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AssessmentBundleV1 {
    /// Fixed schema identifier ([`ASSESSMENT_BUNDLE_V1`]).
    pub schema: String,
    /// Optional origin label (for example `local` or a Hub registry slug).
    pub origin: String,
    /// Expected canonical assessment digest computed from `input`.
    pub expected_assessment_digest: Sha256Digest,
    /// Complete frozen input closure required to reproduce the assessment.
    pub input: AssessmentInput,
}

impl AssessmentBundleV1 {
    /// Builds a verified bundle from `input` and its already evaluated result.
    ///
    /// # Errors
    ///
    /// Returns an error if `origin` is empty or exceeds 256 bytes.
    pub fn from_evaluation(
        origin: impl Into<String>,
        input: AssessmentInput,
        assessment: &PackageAssessmentV1,
    ) -> Result<Self> {
        let origin = origin.into();
        if origin.is_empty() || origin.len() > 256 || origin.chars().any(char::is_control) {
            bail!("bundle origin must be 1..=256 bytes without control characters");
        }
        Ok(Self {
            schema: ASSESSMENT_BUNDLE_V1.to_owned(),
            origin,
            expected_assessment_digest: assessment.assessment_digest,
            input,
        })
    }

    /// Decodes a bounded JSON bundle from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns an error on malformed, oversized, or schema-incompatible JSON.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let bundle: Self = BUNDLE_LIMITS.decode(bytes, "assessment bundle")?;
        if bundle.schema != ASSESSMENT_BUNDLE_V1 {
            bail!("unsupported assessment bundle schema: {}", bundle.schema);
        }
        Ok(bundle)
    }

    /// Re-evaluates `self.input` offline and verifies the resulting digest matches.
    ///
    /// # Errors
    ///
    /// Returns an error if evaluation fails or the reproduced digest differs
    /// from `expected_assessment_digest`.
    pub fn reproduce_and_verify(&self) -> Result<PackageAssessmentV1> {
        if self.schema != ASSESSMENT_BUNDLE_V1 {
            bail!("unsupported assessment bundle schema: {}", self.schema);
        }
        let reproduced = evaluate(&self.input)?;
        if reproduced.assessment_digest != self.expected_assessment_digest {
            bail!(
                "assessment bundle digest mismatch: expected {}, reproduced {}",
                self.expected_assessment_digest,
                reproduced.assessment_digest
            );
        }
        Ok(reproduced)
    }
}

/// One selected component update candidate inside an [`UpdateIntentV1`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IntentCandidate {
    /// Subject identifier (for example `unit:zlib-1`).
    pub subject_ref: String,
    /// Package display name.
    pub package_name: String,
    /// Component name within the subject.
    pub component_name: String,
    /// Current version observed at assessment time.
    pub current_version: String,
    /// Recommended target version.
    pub target_version: String,
    /// Exact upstream release or tag identifier.
    pub target_upstream_id: String,
}

/// Portable handoff recommending upstream updates derived from a verified assessment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateIntentV1 {
    /// Fixed schema identifier ([`ASSESSMENT_UPDATE_INTENT_V1`]).
    pub schema: String,
    /// Canonical digest of the assessment that produced these candidates.
    pub assessment_digest: Sha256Digest,
    /// Timestamp when the underlying assessment was evaluated.
    pub evaluated_at: Timestamp,
    /// Recommended component update candidates.
    pub candidates: Vec<IntentCandidate>,
}

impl UpdateIntentV1 {
    /// Extracts all eligible update candidates from an evaluated [`PackageAssessmentV1`].
    #[must_use]
    pub fn from_assessment(assessment: &PackageAssessmentV1) -> Self {
        let mut candidates = Vec::new();
        for subject in &assessment.subjects {
            for update in &subject.updates {
                candidates.push(IntentCandidate {
                    subject_ref: subject.subject_ref.clone(),
                    package_name: subject.package_name.clone(),
                    component_name: update.component_name.clone(),
                    current_version: update.current_version.clone(),
                    target_version: update.candidate_version.clone(),
                    target_upstream_id: update.candidate_upstream_id.clone(),
                });
            }
        }
        Self {
            schema: ASSESSMENT_UPDATE_INTENT_V1.to_owned(),
            assessment_digest: assessment.assessment_digest,
            evaluated_at: assessment.evaluated_at,
            candidates,
        }
    }

    /// Decodes a bounded update intent document from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON is malformed, oversized, or incompatible.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let intent: Self = BUNDLE_LIMITS.decode(bytes, "assessment update intent")?;
        if intent.schema != ASSESSMENT_UPDATE_INTENT_V1 {
            bail!(
                "unsupported assessment update intent schema: {}",
                intent.schema
            );
        }
        Ok(intent)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::evaluator::DEFAULT_FRESHNESS_TTL_SECONDS;
    use crate::model::AssessmentProfile;

    #[test]
    fn bundle_round_trips_and_detects_tampering() {
        let input = AssessmentInput {
            profiles: vec![AssessmentProfile::Updates],
            evaluated_at: Timestamp::from_unix_seconds(1_770_000_000).expect("ts"),
            freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
            subjects: Vec::new(),
            upstream_observations: Vec::new(),
            advisory_observations: Vec::new(),
            advisories: Vec::new(),
            kev_cves: BTreeSet::new(),
            dispositions: Vec::new(),
        };
        let assessment = evaluate(&input).expect("eval");
        let bundle =
            AssessmentBundleV1::from_evaluation("local", input, &assessment).expect("bundle");

        let json = serde_json::to_vec(&bundle).expect("serialize");
        let mut decoded = AssessmentBundleV1::from_slice(&json).expect("decode");
        let reproduced = decoded.reproduce_and_verify().expect("reproduce");
        assert_eq!(reproduced, assessment);

        // Tamper with timestamp after sealing and verify fail-closed rejection.
        decoded.input.evaluated_at = Timestamp::from_unix_seconds(1_770_000_001).expect("ts");
        assert!(decoded.reproduce_and_verify().is_err());
    }
}
