//! Automatic signature-preserving finding minimization and bounded replay retention.

use std::collections::BTreeMap;

use crucible_campaign::FindingSignature;
use crucible_engine::{EngineError, FindingReproductionArtifact};
use crucible_store::content_store::ContentId;

use super::super::finding_preparation::{
    FindingReplayPass, minimize_signature_preserving_finding_with_outcomes,
};
use super::super::prepared_result::{
    MAX_PREPARED_RESULT_RECORDS, MAX_PREPARED_SEMANTIC_RESULT_BYTES,
};
use super::super::{
    AutomaticFindingReplayOutcome, CrucibleArtifactError, CrucibleFindingReplayTranscript,
    PreparedSemanticAttemptResult, PreparedSemanticResultCodecError,
};
use super::{
    PreparedFindingExactRetention,
    prepare_signature_preserving_minimized_finding_candidate_with_retention,
};

/// Inputs for automatically minimizing and binding one observed finding.
pub(crate) struct AutomaticFindingPreparation<'a> {
    pub(crate) signature: FindingSignature,
    pub(crate) finding: &'a FindingReproductionArtifact,
    pub(crate) exact_pins: crucible_campaign::FindingExactPins,
    pub(crate) exact_retention: PreparedFindingExactRetention,
    pub(crate) seed: crucible_engine::Seed,
}

/// Runs both minimization passes with typed exact-boundary replay outcomes.
///
/// Deterministically incompatible candidates remain authenticated by their
/// exact configuration and closed reason while contributing no fabricated
/// semantic evidence. Operational replay failures remain oracle errors.
///
/// # Errors
///
/// Returns [`AutomaticFindingPreparationError::Artifact`] when a replay result
/// does not bind the exact candidate or the two passes disagree. Returns
/// [`AutomaticFindingPreparationError::PreparedResult`] when retained raw
/// measurement evidence is incomplete, inconsistent, or exceeds its bound.
pub(crate) fn prepare_automatic_signature_preserving_finding_with_outcomes<F>(
    result: PreparedSemanticAttemptResult,
    preparation: AutomaticFindingPreparation<'_>,
    mut signature_oracle: F,
) -> Result<PreparedSemanticAttemptResult, AutomaticFindingPreparationError>
where
    F: FnMut(&FindingReproductionArtifact) -> Result<AutomaticFindingReplayOutcome, EngineError>,
{
    let AutomaticFindingPreparation {
        signature,
        finding,
        exact_pins,
        exact_retention,
        seed,
    } = preparation;
    let observation = result
        .observation()
        .observation()
        .id()
        .map_err(CrucibleArtifactError::from)?;
    let mut transcript = CrucibleFindingReplayTranscript::new();
    let mut replay_measurements =
        BoundedReplayMeasurementEvidence::new(result.measurement_replay_evidence())?;

    for pass in [
        FindingReplayPass::Minimization,
        FindingReplayPass::Verification,
    ] {
        let mut accumulation_error = None;
        let pass_result = minimize_signature_preserving_finding_with_outcomes(
            finding,
            &signature,
            seed,
            pass,
            &mut transcript,
            |candidate| {
                let replay = signature_oracle(candidate)?;
                match replay {
                    AutomaticFindingReplayOutcome::Observed {
                        evidence,
                        measurement_replay_evidence,
                        triage_evidence,
                        production_replay,
                    } => {
                        if let Err(error) =
                            replay_measurements.extend(measurement_replay_evidence)
                        {
                            accumulation_error = Some(error);
                            return Err(EngineError::UnifiedOperationEvidenceMismatch {
                                operation: "finding minimization replay retention",
                                reason: "raw measurement evidence exceeded its prepared-result bound",
                            });
                        }
                        let retained = match triage_evidence {
                            Some(triage_evidence) => {
                                AutomaticFindingReplayOutcome::observed_with_triage(
                                    *evidence,
                                    Vec::new(),
                                    *triage_evidence,
                                )
                            }
                            None => AutomaticFindingReplayOutcome::observed(*evidence, Vec::new()),
                        };
                        Ok(match production_replay {
                            Some(capture) => retained.with_production_replay(capture),
                            None => retained,
                        })
                    }
                    incompatible @ AutomaticFindingReplayOutcome::DeterministicallyIncompatible {
                        ..
                    } => Ok(incompatible),
                }
            },
        );
        if let Some(error) = accumulation_error {
            return Err(AutomaticFindingPreparationError::PreparedResult(error));
        }
        pass_result?;
    }

    let prepared = prepare_signature_preserving_minimized_finding_candidate_with_retention(
        signature,
        observation,
        finding,
        exact_pins,
        exact_retention,
        seed,
        transcript,
    )?;
    let replay_measurements = replay_measurements.finish();
    result
        .attach_finding(prepared, replay_measurements)
        .map_err(AutomaticFindingPreparationError::PreparedResult)
}

struct BoundedReplayMeasurementEvidence<'a> {
    existing: BTreeMap<ContentId, &'a crate::CrucibleMeasurementReplayEvidence>,
    additional: BTreeMap<ContentId, crate::CrucibleMeasurementReplayEvidence>,
    records: usize,
    canonical_bytes: usize,
}

impl<'a> BoundedReplayMeasurementEvidence<'a> {
    fn new(
        existing: &'a [crate::CrucibleMeasurementReplayEvidence],
    ) -> Result<Self, PreparedSemanticResultCodecError> {
        let mut accumulator = Self {
            existing: BTreeMap::new(),
            additional: BTreeMap::new(),
            records: 0,
            canonical_bytes: 0,
        };
        for leaf in existing {
            let id = leaf.id()?;
            if accumulator.existing.insert(id, leaf).is_some() {
                return Err(PreparedSemanticResultCodecError::Inconsistent {
                    component: "duplicate measurement replay evidence",
                });
            }
            accumulator.charge(leaf)?;
        }
        Ok(accumulator)
    }

    fn extend(
        &mut self,
        evidence: Vec<crate::CrucibleMeasurementReplayEvidence>,
    ) -> Result<(), PreparedSemanticResultCodecError> {
        for leaf in evidence {
            let id = leaf.id()?;
            if let Some(existing) = self.existing.get(&id) {
                if *existing != &leaf {
                    return Err(PreparedSemanticResultCodecError::Inconsistent {
                        component: "conflicting measurement replay evidence",
                    });
                }
                continue;
            }
            if let Some(existing) = self.additional.get(&id) {
                if existing != &leaf {
                    return Err(PreparedSemanticResultCodecError::Inconsistent {
                        component: "conflicting measurement replay evidence",
                    });
                }
                continue;
            }

            self.charge(&leaf)?;
            self.additional.insert(id, leaf);
        }
        Ok(())
    }

    fn charge(
        &mut self,
        evidence: &crate::CrucibleMeasurementReplayEvidence,
    ) -> Result<(), PreparedSemanticResultCodecError> {
        self.records = self
            .records
            .checked_add(1)
            .ok_or(PreparedSemanticResultCodecError::LimitExceeded)?;
        let encoded_bytes = evidence.canonical_bytes()?.len();
        self.canonical_bytes = self
            .canonical_bytes
            .checked_add(encoded_bytes)
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<u32>()))
            .ok_or(PreparedSemanticResultCodecError::LimitExceeded)?;
        if self.records > MAX_PREPARED_RESULT_RECORDS
            || self.canonical_bytes > MAX_PREPARED_SEMANTIC_RESULT_BYTES
        {
            return Err(PreparedSemanticResultCodecError::LimitExceeded);
        }
        Ok(())
    }

    fn finish(self) -> Vec<crate::CrucibleMeasurementReplayEvidence> {
        self.additional.into_values().collect()
    }
}

/// Failure to automatically prepare and bind one minimized finding.
#[derive(Debug, thiserror::Error)]
pub enum AutomaticFindingPreparationError {
    /// Crucible replay, signature verification, or campaign artifact preparation failed.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// The finding or raw replay evidence did not match the prepared observation.
    #[error(transparent)]
    PreparedResult(#[from] PreparedSemanticResultCodecError),
}
