//! Strict Crucible execution-model payloads carried by campaign artifacts.
//!
//! The campaign repository treats scenario and configuration payloads as
//! opaque, language-neutral byte strings. This module owns the following
//! nested payload schemas:
//!
//! ```text
//! CrucibleScenarioPayloadV3      = ScenarioDefForm compact binary V7
//! CrucibleConfigurationPayloadV3 = Schedule compact binary V3
//! CrucibleReproductionPayloadV4  = ReproductionArtifact compact binary V8
//! ```
//!
//! Decoding re-derives both semantic identities before a live session or QEMU
//! process can consume the values.

use std::collections::BTreeSet;
use std::sync::Arc;

mod configuration_codec;
mod error;
mod finding_candidate;
mod finding_preparation;
mod finding_replay;
mod prepared_result;

pub(crate) use configuration_codec::{
    campaign_configuration_id, campaign_scenario_id,
    decode_crucible_configuration_artifact_from_repository,
    decode_crucible_configuration_artifact_with_owned_candidate,
    decode_crucible_configuration_artifact_with_signal_fault_replay_from_repository,
    decode_crucible_configuration_artifact_with_signal_fault_replay_guarded,
};
pub use configuration_codec::{
    decode_crucible_configuration_artifact, decode_crucible_configuration_artifact_with_selections,
    decode_crucible_configuration_artifact_with_signal_fault_replay,
    decode_crucible_scenario_artifact, encode_crucible_configuration_artifact,
    encode_crucible_scenario_artifact,
};
pub use error::{CrucibleArtifactError, FindingRequiredReproductionStage};
#[cfg(test)]
use finding_candidate::prepare_signature_preserving_minimized_finding_candidate_with_retention;
#[cfg(test)]
pub(crate) use finding_candidate::test_disabled_finding_exact_retention;
pub(crate) use finding_candidate::{
    AutomaticFindingPreparation, PreparedFindingExactRetention,
    prepare_automatic_signature_preserving_finding_with_outcomes,
};
pub use finding_candidate::{
    AutomaticFindingPreparationError, PreparedCrucibleFindingCandidate,
    PreparedFindingProductionReplays,
};
#[cfg(test)]
use finding_preparation::minimize_signature_preserving_finding_with_outcomes;
use finding_preparation::{
    FindingReplayPass, PreparedFindingTriageReplayRecords, encode_crucible_minimization_policy,
    prepare_minimized_reproduction, prepare_original_reproduction, replay_recorded_signature_pass,
    validate_replay_incompatibility_passes,
};
pub use finding_replay::{
    AutomaticFindingReplayOutcome, CrucibleFindingReplayEvidence, CrucibleFindingReplayTranscript,
    FindingProductionReplayMaterialOutcome, FindingReplayIncompatibility,
};
use finding_replay::{RecordedFindingReplay, validate_recorded_replay_configuration};
pub use prepared_result::{
    MAX_PREPARED_SEMANTIC_RESULT_BYTES, PreparedSemanticAttemptResult,
    PreparedSemanticResultCodecError,
};

use crucible_campaign::{
    CampaignCodecError, CampaignExecutorStore, CampaignHash, CampaignRepository,
    CampaignRepositoryError, CandidateGeneratorSpec, CandidateGeneratorSpecId, ChoiceDomain,
    ChoiceOpportunity, ConfigurationArtifact, ConfigurationArtifactId, ConfigurationId,
    CoverageProjection, FindingMinimizationAttempt, FindingMinimizationEvidence,
    FindingReplaySignature, FindingSignature, FindingTriageEvidenceSet,
    FindingTriageReplayEvidence, MeasurementSet, PropertyVerdictSet, ReproductionArtifact,
    ReproductionArtifactId, ResolvedSelection, ScenarioArtifact, ScenarioArtifactId, ScenarioDefId,
    SelectableDeclaration, Selection, SelectionId, SelectionOrigin,
};
#[cfg(test)]
use crucible_campaign::{
    FindingCandidateBundle, FindingExactPins, FindingExactRetention, ObservationId,
};
use crucible_engine::{
    Configuration, ContentHash, Decision, EngineError, FindingReproductionArtifact,
    MAX_MINIMIZATION_CANDIDATE_WORK_BYTES, MAX_MINIMIZATION_CANDIDATES, MinimizationConfig,
    MinimizationRun, NetworkFaultSelectable, ScenarioDefForm, Schedule,
    SignalFaultCampaignReplayPlan, SignalFaultSelectable, validate_preemption_branch_schedule,
};

/// Payload schema for a scenario form with typed selectable declarations.
pub const CRUCIBLE_SCENARIO_PAYLOAD_SCHEMA_V5: u32 = 5;
/// Payload schema for a compact canonical Crucible configuration schedule.
pub const CRUCIBLE_CONFIGURATION_PAYLOAD_SCHEMA_V4: u32 = 4;
/// Payload schema for a reproduction carrying scenario form version seven.
pub const CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4: u32 = 4;
/// Maximum bytes accepted from one pre-bind Crucible artifact import file.
///
/// This matches the campaign artifact payload ceiling. Import callers should
/// enforce it while reading, before retaining or decoding the complete body.
pub const MAX_CRUCIBLE_CAMPAIGN_IMPORT_FILE_BYTES: usize = 32 * 1024 * 1024;
const CRUCIBLE_SCHEDULE_V5_MAGIC: &[u8] = b"crucible.schedule.v5\0";
const MAX_CONFIGURATION_SELECTION_DECISIONS: usize = 4_096;
const MAX_CONFIGURATION_BRANCH_PREFIX_BYTES: usize = 256 * 1024 * 1024;
type RetainedConfigurationMemoryGuard<'a> =
    dyn FnMut(&Configuration, usize) -> Result<usize, CrucibleArtifactError> + 'a;
const CRUCIBLE_MINIMIZATION_POLICY_SCHEMA_V3: u32 = 3;
const CRUCIBLE_MINIMIZATION_POLICY_MAGIC_V3: &[u8] = b"crucible.finding-minimization-policy.v3\0";
const CRUCIBLE_MINIMIZATION_CANDIDATES: u32 = 4_096;
const CRUCIBLE_MINIMIZATION_CANDIDATE_WORK_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum unique immutable records retained from both finding replay passes.
pub const MAX_CRUCIBLE_FINDING_REPLAY_RECORDS: usize = 65_536;
/// Maximum aggregate canonical bytes retained from both finding replay passes.
pub const MAX_CRUCIBLE_FINDING_REPLAY_BYTES: usize = 512 * 1024 * 1024;
/// Maximum oracle results retained in either finding replay pass.
pub const MAX_CRUCIBLE_FINDING_REPLAYS_PER_PASS: usize = MAX_MINIMIZATION_CANDIDATES + 1;
const _: () = assert!(MAX_MINIMIZATION_CANDIDATES == CRUCIBLE_MINIMIZATION_CANDIDATES as usize);
const _: () = assert!(
    MAX_MINIMIZATION_CANDIDATE_WORK_BYTES == CRUCIBLE_MINIMIZATION_CANDIDATE_WORK_BYTES as usize
);

/// Narrow verifier-backed capability for importing Crucible creation objects.
///
/// This capability exposes immutable scenario/configuration and closed
/// generator publication only.
/// It neither exposes campaign refs nor accepts caller-asserted semantic IDs:
/// both identities are re-derived from typed Crucible values before storage.
#[derive(Clone)]
pub struct CrucibleCampaignArtifactStore {
    repository: Arc<CampaignRepository>,
}

fn verify_stored_record_id<Id: Eq>(
    artifact: &'static str,
    expected: Result<Id, CampaignCodecError>,
    stored: Result<Id, CampaignRepositoryError>,
) -> Result<Id, CrucibleArtifactError> {
    let expected = expected?;
    let stored = stored.map_err(CrucibleArtifactError::RepositoryPublication)?;
    if stored != expected {
        return Err(CrucibleArtifactError::SemanticIdentityMismatch { artifact });
    }
    Ok(stored)
}

impl CrucibleCampaignArtifactStore {
    /// Creates a narrow artifact-import capability over one repository.
    #[must_use]
    pub const fn new(repository: Arc<CampaignRepository>) -> Self {
        Self { repository }
    }

    fn publish_scenario_record(
        &self,
        artifact: &ScenarioArtifact,
    ) -> Result<ScenarioArtifactId, CrucibleArtifactError> {
        verify_stored_record_id(
            "stored scenario",
            artifact.id(),
            self.repository.publish_scenario_artifact(
                artifact.scenario(),
                artifact.payload_schema(),
                artifact.payload().to_vec(),
            ),
        )
    }

    fn publish_choice_domain_record(
        &self,
        value: &ChoiceDomain,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay choice domain",
            value.id(),
            self.repository.publish_choice_domain(value),
        )?;
        Ok(())
    }

    fn publish_selectable_record(
        &self,
        value: &SelectableDeclaration,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay selectable",
            value.id(),
            self.repository.publish_selectable(value),
        )?;
        Ok(())
    }

    fn publish_choice_opportunity_record(
        &self,
        value: &ChoiceOpportunity,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay choice opportunity",
            value.id(),
            self.repository.publish_choice_opportunity(value),
        )?;
        Ok(())
    }

    fn publish_selection_record(&self, value: &Selection) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay selection",
            value.id(),
            self.repository.publish_selection(value),
        )?;
        Ok(())
    }

    fn publish_measurement_record(
        &self,
        value: &MeasurementSet,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay measurements",
            value.id(),
            self.repository.publish_measurement_set(value),
        )?;
        Ok(())
    }

    fn publish_property_record(
        &self,
        value: &PropertyVerdictSet,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay properties",
            value.id(),
            self.repository.publish_property_verdict_set(value),
        )?;
        Ok(())
    }

    fn publish_coverage_record(
        &self,
        value: &CoverageProjection,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding replay coverage",
            value.id(),
            self.repository.publish_coverage_projection(value),
        )?;
        Ok(())
    }

    /// Verifies, content-addresses, and publishes one Crucible scenario.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when encoding, semantic verification,
    /// repository publication, or the resulting identity check fails.
    pub fn import_scenario(
        &self,
        scenario: &ScenarioDefForm,
    ) -> Result<ScenarioArtifactId, CrucibleArtifactError> {
        let artifact = encode_crucible_scenario_artifact(scenario)?;
        decode_crucible_scenario_artifact(&artifact)?;
        self.publish_scenario_record(&artifact)
    }

    /// Verifies and publishes one Crucible scenario plus exact configuration.
    ///
    /// The scenario is idempotently imported first, so the configuration's
    /// closure is complete before publication.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when encoding, semantic verification,
    /// repository publication, or either resulting identity check fails.
    pub fn import_configuration(
        &self,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<ConfigurationArtifactId, CrucibleArtifactError> {
        let scenario_artifact = encode_crucible_scenario_artifact(scenario)?;
        let stored_scenario = self.import_scenario(scenario)?;
        if stored_scenario != scenario_artifact.id()? {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "stored scenario",
            });
        }

        let artifact = encode_crucible_configuration_artifact(&scenario_artifact, schedule)?;
        decode_crucible_configuration_artifact(scenario, &scenario_artifact, &artifact)?;
        self.publish_configuration(&artifact)
    }

    /// Verifies and publishes a configuration using authenticated selection records.
    ///
    /// The caller must publish every exact selection dependency before invoking
    /// this method. The unchanged strict selection decoder checks exact schedule,
    /// opportunity, domain, scenario, branch, and model provenance before write.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when scenario import, selection
    /// resolution, semantic verification, repository publication, or the
    /// resulting identity check fails.
    pub(crate) fn import_configuration_with_selections(
        &self,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<ConfigurationArtifactId, CrucibleArtifactError> {
        let scenario_artifact = encode_crucible_scenario_artifact(scenario)?;
        let stored_scenario = self.import_scenario(scenario)?;
        if stored_scenario != scenario_artifact.id()? {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "stored scenario",
            });
        }

        let artifact = encode_crucible_configuration_artifact(&scenario_artifact, schedule)?;
        let store = CampaignExecutorStore::new(Arc::clone(&self.repository));
        decode_crucible_configuration_artifact_with_selections(
            scenario,
            &scenario_artifact,
            &artifact,
            &store,
        )?;
        self.publish_configuration(&artifact)
    }

    fn publish_configuration(
        &self,
        artifact: &ConfigurationArtifact,
    ) -> Result<ConfigurationArtifactId, CrucibleArtifactError> {
        verify_stored_record_id(
            "stored configuration",
            artifact.id(),
            self.repository.publish_configuration_artifact(
                artifact.scenario(),
                artifact.scenario_artifact(),
                artifact.configuration(),
                artifact.payload_schema(),
                artifact.payload().to_vec(),
            ),
        )
    }

    fn publish_reproduction_record(
        &self,
        artifact: &ReproductionArtifact,
    ) -> Result<ReproductionArtifactId, CrucibleArtifactError> {
        let stored = match artifact.minimization() {
            Some(minimization) => self.repository.publish_minimized_reproduction_artifact(
                artifact.scenario(),
                artifact.scenario_artifact(),
                artifact.configuration(),
                artifact.configuration_artifact(),
                artifact.finding_fingerprint(),
                artifact.payload_schema(),
                artifact.payload().to_vec(),
                minimization.clone(),
            ),
            None => self.repository.publish_reproduction_artifact(
                artifact.scenario(),
                artifact.scenario_artifact(),
                artifact.configuration(),
                artifact.configuration_artifact(),
                artifact.finding_fingerprint(),
                artifact.payload_schema(),
                artifact.payload().to_vec(),
            ),
        };
        verify_stored_record_id("stored finding reproduction", artifact.id(), stored)
    }

    fn publish_finding_triage_replay_record(
        &self,
        evidence: &FindingTriageReplayEvidence,
    ) -> Result<(), CrucibleArtifactError> {
        verify_stored_record_id(
            "stored finding triage replay evidence",
            evidence.id(),
            self.repository
                .publish_finding_triage_replay_evidence(evidence),
        )?;
        Ok(())
    }

    /// Replays, verifies, and publishes one self-contained finding reproduction.
    ///
    /// The supplied value is reconstructed through Crucible's public capture
    /// path before any campaign write. Its exact scenario/configuration
    /// artifacts are imported first, and the campaign record then binds those
    /// identities to the verified failure fingerprint and compact bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when replay, identity validation,
    /// artifact publication, or the resulting stored identity check fails.
    pub fn import_reproduction(
        &self,
        finding: &FindingReproductionArtifact,
    ) -> Result<ReproductionArtifactId, CrucibleArtifactError> {
        let scenario = finding.artifact.scenario_form();
        let schedule = finding.artifact.schedule();
        let configuration = Configuration {
            def: finding.artifact.scenario_def(),
            schedule: schedule.clone(),
        };
        let verified = FindingReproductionArtifact::capture(
            finding.discovery_path,
            finding.finding_fingerprint,
            scenario,
            &configuration,
        )
        .map_err(|source| CrucibleArtifactError::InvalidPayload {
            artifact: "finding reproduction",
            source: Box::new(source),
        })?;
        if verified != *finding {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "finding reproduction",
            });
        }

        let scenario_record = encode_crucible_scenario_artifact(scenario)?;
        let configuration_record =
            encode_crucible_configuration_artifact(&scenario_record, schedule)?;
        let stored_configuration = self.import_configuration(scenario, schedule)?;
        if stored_configuration != configuration_record.id()? {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "stored finding configuration",
            });
        }

        let fingerprint = CampaignHash::from_bytes(finding.finding_fingerprint.bytes);
        let artifact = ReproductionArtifact::new(
            crucible_campaign::ReproductionArtifactBasis::new(
                scenario_record.scenario(),
                scenario_record.id()?,
                configuration_record.configuration(),
                stored_configuration,
                fingerprint,
            ),
            CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
            finding.artifact.to_compact_binary(),
        )?;
        self.publish_reproduction_record(&artifact)
    }

    /// Revalidates and publishes one deterministic minimized reproduction.
    ///
    /// The original campaign reproduction must match `run.original`. The
    /// adapter reruns the complete bounded minimization with `failure_oracle`,
    /// compares the exact result, then retains the compiled policy, every
    /// candidate outcome, and the final replay state in the schema-v2 campaign
    /// reproduction.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when the original record is missing or
    /// mismatched, deterministic minimization or replay fails, exact artifact
    /// import fails, or campaign publication does not preserve the expected ID.
    pub fn import_minimized_reproduction<F>(
        &self,
        original: ReproductionArtifactId,
        run: &MinimizationRun,
        failure_oracle: F,
    ) -> Result<ReproductionArtifactId, CrucibleArtifactError>
    where
        F: FnMut(&FindingReproductionArtifact) -> Result<Option<ContentHash>, EngineError>,
    {
        let stored_original = self.repository.load_reproduction_artifact(original)?;
        let decoded_original =
            crucible_engine::ReproductionArtifact::from_compact_binary(stored_original.payload())
                .map_err(|source| CrucibleArtifactError::InvalidPayload {
                artifact: "original finding reproduction",
                source: Box::new(source),
            })?;
        let original_scenario = run.original.artifact.scenario_form();
        let original_scenario_record = encode_crucible_scenario_artifact(original_scenario)?;
        let original_configuration_record = encode_crucible_configuration_artifact(
            &original_scenario_record,
            run.original.artifact.schedule(),
        )?;
        if decoded_original != run.original.artifact
            || stored_original.payload_schema() != CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4
            || stored_original.finding_fingerprint()
                != CampaignHash::from_bytes(run.target_fingerprint.bytes)
            || stored_original.scenario() != original_scenario_record.scenario()
            || stored_original.scenario_artifact() != original_scenario_record.id()?
            || stored_original.configuration() != original_configuration_record.configuration()
            || stored_original.configuration_artifact() != original_configuration_record.id()?
        {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "minimization original",
            });
        }

        let verified = run
            .original
            .minimize(run.config(), failure_oracle)
            .map_err(|source| CrucibleArtifactError::InvalidPayload {
                artifact: "finding minimization",
                source: Box::new(source),
            })?;
        if verified != *run {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "minimization run",
            });
        }

        let minimized = &verified.minimized;
        let scenario = minimized.artifact.scenario_form();
        let schedule = minimized.artifact.schedule();
        let scenario_record = encode_crucible_scenario_artifact(scenario)?;
        let configuration_record =
            encode_crucible_configuration_artifact(&scenario_record, schedule)?;
        let stored_configuration = self.import_configuration(scenario, schedule)?;
        if stored_configuration != configuration_record.id()? {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "stored minimized configuration",
            });
        }

        let policy = encode_crucible_minimization_policy(verified.config());
        let attempts = verified
            .attempts
            .iter()
            .map(|attempt| {
                FindingMinimizationAttempt::new(
                    attempt.sequence,
                    CampaignHash::from_bytes(attempt.candidate_artifact.bytes),
                    CampaignHash::from_bytes(attempt.candidate_schedule.bytes),
                    CampaignHash::from_bytes(attempt.replayed_state.bytes),
                    attempt
                        .observed_fingerprint
                        .map(|fingerprint| CampaignHash::from_bytes(fingerprint.bytes)),
                    attempt.accepted,
                )
            })
            .collect();
        let minimization = FindingMinimizationEvidence::new(
            original,
            CRUCIBLE_MINIMIZATION_POLICY_SCHEMA_V3,
            policy,
            attempts,
            CampaignHash::from_bytes(minimized.replay.state.bytes),
        )?;
        let fingerprint = CampaignHash::from_bytes(minimized.finding_fingerprint.bytes);
        let artifact = ReproductionArtifact::new_minimized(
            crucible_campaign::ReproductionArtifactBasis::new(
                scenario_record.scenario(),
                scenario_record.id()?,
                configuration_record.configuration(),
                stored_configuration,
                fingerprint,
            ),
            CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
            minimized.artifact.to_compact_binary(),
            minimization.clone(),
        )?;
        verify_stored_record_id(
            "stored minimized finding reproduction",
            artifact.id(),
            self.repository.publish_minimized_reproduction_artifact(
                artifact.scenario(),
                artifact.scenario_artifact(),
                artifact.configuration(),
                artifact.configuration_artifact(),
                artifact.finding_fingerprint(),
                artifact.payload_schema(),
                artifact.payload().to_vec(),
                minimization,
            ),
        )
    }

    /// Validates and publishes one closed candidate-generator specification.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when canonical identity derivation or
    /// immutable repository publication fails.
    pub fn import_generator(
        &self,
        generator: &CandidateGeneratorSpec,
    ) -> Result<CandidateGeneratorSpecId, CrucibleArtifactError> {
        verify_stored_record_id(
            "stored candidate generator",
            generator.id(),
            self.repository.publish_generator(generator),
        )
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#[allow(clippy::expect_used)]
mod tests;
