//! Prepared finding-candidate closures, production replay bindings, and publication.

use crucible_campaign::{
    CampaignCodecError, CampaignExecutorStore, CampaignRepositoryError, ConfigurationArtifact,
    FindingCandidateBundle, FindingCandidateBundleId, FindingExactCheckpointAuthenticator,
    FindingExactPins, FindingExactRetention, FindingExactRetentionEvidence,
    FindingReplayCaptureIncomplete, FindingReplayCaptureSet, FindingSignature,
    FindingSignatureMinimizationEvidence, ObservationId, ReproductionArtifact,
    ReproductionArtifactId, ScenarioArtifact,
};
use crucible_engine::{ContentHash, FindingReproductionArtifact};

use super::finding_preparation::{
    PreparedFindingTriageReplayRecords, prepare_finding_triage_replay_records,
    prepare_minimized_reproduction, prepare_original_reproduction, replay_recorded_signature_pass,
    validate_replay_incompatibility_passes,
};
use super::finding_replay::{
    PreparedFindingReplayRecords, RecordedFindingReplay, RetainedFindingProductionReplay,
    RetainedFindingProductionReplayEvidence,
};
use super::{
    CrucibleArtifactError, CrucibleCampaignArtifactStore, CrucibleFindingReplayTranscript,
    FindingRequiredReproductionStage,
};

mod automatic;

pub use automatic::AutomaticFindingPreparationError;
pub(crate) use automatic::{
    AutomaticFindingPreparation, prepare_automatic_signature_preserving_finding_with_outcomes,
};

/// Prepared immutable records for one verified finding-candidate publication.
///
/// Preparation performs no repository writes. The caller can therefore derive
/// [`Self::id`] before installing an operational publication root, then publish
/// the exact same records idempotently after that root is durable. The admitted
/// finding observation, exact checkpoints, scenario, and transitive evidence
/// leaves are authenticated prerequisites rather than records created here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedCrucibleFindingCandidate {
    pub(super) discovery_path: crucible_engine::FindingDiscoveryPath,
    pub(super) minimization_seed: crucible_engine::Seed,
    pub(super) scenario: ScenarioArtifact,
    pub(super) original_configuration: ConfigurationArtifact,
    pub(super) original: ReproductionArtifact,
    pub(super) minimized_configuration: ConfigurationArtifact,
    pub(super) minimized: ReproductionArtifact,
    pub(super) replay_records: PreparedFindingReplayRecords,
    pub(super) minimization_replays: Vec<RecordedFindingReplay>,
    pub(super) verification_replays: Vec<RecordedFindingReplay>,
    pub(super) triage_replays: Option<PreparedFindingTriageReplayRecords>,
    pub(super) production_replays: Option<PreparedFindingProductionReplays>,
    pub(super) bundle: FindingCandidateBundle,
}

/// Four production replay results retained for the required finding passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedFindingProductionReplays {
    minimization_original: crate::FindingProductionReplayCaptureOutcome,
    minimization_selected: crate::FindingProductionReplayCaptureOutcome,
    verification_original: crate::FindingProductionReplayCaptureOutcome,
    verification_selected: crate::FindingProductionReplayCaptureOutcome,
    limits: crate::FindingProductionReplayCaptureLimits,
}

impl PreparedFindingProductionReplays {
    /// Returns the first pass replay of the original reproduction.
    #[must_use]
    pub const fn minimization_original(&self) -> &crate::FindingProductionReplayCaptureOutcome {
        &self.minimization_original
    }

    /// Returns the first pass replay of the selected minimized reproduction.
    #[must_use]
    pub const fn minimization_selected(&self) -> &crate::FindingProductionReplayCaptureOutcome {
        &self.minimization_selected
    }

    /// Returns the independent replay of the original reproduction.
    #[must_use]
    pub const fn verification_original(&self) -> &crate::FindingProductionReplayCaptureOutcome {
        &self.verification_original
    }

    /// Returns the independent replay of the selected minimized reproduction.
    #[must_use]
    pub const fn verification_selected(&self) -> &crate::FindingProductionReplayCaptureOutcome {
        &self.verification_selected
    }

    pub(crate) fn capture_inputs(
        &self,
    ) -> Result<[crate::FindingReplayCaptureInput; 4], crate::FindingProductionReplayCaptureError>
    {
        Ok([
            replay_capture_input(&self.minimization_original, self.limits)?,
            replay_capture_input(&self.minimization_selected, self.limits)?,
            replay_capture_input(&self.verification_original, self.limits)?,
            replay_capture_input(&self.verification_selected, self.limits)?,
        ])
    }
}

fn replay_capture_input(
    outcome: &crate::FindingProductionReplayCaptureOutcome,
    limits: crate::FindingProductionReplayCaptureLimits,
) -> Result<crate::FindingReplayCaptureInput, crate::FindingProductionReplayCaptureError> {
    Ok(match outcome {
        crate::FindingProductionReplayCaptureOutcome::Complete(capture) => {
            let bytes = capture.to_canonical_bytes(limits)?;
            let content_hash = ContentHash::from_bytes(&bytes);
            crate::FindingReplayCaptureInput::Complete {
                bytes,
                content_hash,
            }
        }
        crate::FindingProductionReplayCaptureOutcome::Incomplete(reason) => {
            crate::FindingReplayCaptureInput::Incomplete(match reason {
                crate::FindingProductionReplayIncomplete::MissingEventLogPrefix => {
                    FindingReplayCaptureIncomplete::MissingEventLogPrefix
                }
                crate::FindingProductionReplayIncomplete::MissingTerminalFingerprints => {
                    FindingReplayCaptureIncomplete::MissingTerminalFingerprints
                }
                crate::FindingProductionReplayIncomplete::MissingSignalArtifactStore => {
                    FindingReplayCaptureIncomplete::MissingSignalArtifactStore
                }
                crate::FindingProductionReplayIncomplete::MissingWorldArtifactStore => {
                    FindingReplayCaptureIncomplete::MissingWorldArtifactStore
                }
                crate::FindingProductionReplayIncomplete::PublicationLimitExceeded => {
                    FindingReplayCaptureIncomplete::PublicationLimitExceeded
                }
            })
        }
    })
}

pub(crate) struct PreparedFindingExactRetention {
    pub(crate) retention: FindingExactRetention,
    pub(crate) evidence: Option<FindingExactRetentionEvidence>,
}

#[cfg(test)]
pub(crate) fn test_disabled_finding_exact_retention()
-> Result<PreparedFindingExactRetention, crucible_campaign::CampaignCodecError> {
    use crucible_campaign::{
        AttemptAdmissionId, CampaignPolicyId, CampaignSnapshotId, FindingExactRetentionDisposition,
    };
    use crucible_store::content_store::{ContentId, ObjectKind};

    let snapshot_content = ContentId::for_bytes(
        ObjectKind::CampaignSnapshot,
        3,
        b"test finding retention snapshot",
    );
    let snapshot =
        CampaignSnapshotId::parse(&format!("crucible.campaign.snapshot@{snapshot_content}"))?;
    let policy_content =
        ContentId::for_bytes(ObjectKind::Policy, 5, b"test finding retention policy");
    let policy = CampaignPolicyId::parse(&format!("crucible.campaign.policy@{policy_content}"))?;
    let admission_content = ContentId::for_bytes(
        ObjectKind::CampaignFact,
        3,
        b"test finding retention admission",
    );
    let admission = AttemptAdmissionId::parse(&format!(
        "crucible.campaign.attempt-admission@{admission_content}"
    ))?;
    let retention = FindingExactRetention::new(
        snapshot,
        policy,
        admission,
        0,
        FindingExactRetentionDisposition::Disabled,
    )?;

    Ok(PreparedFindingExactRetention {
        retention,
        evidence: None,
    })
}

impl PreparedCrucibleFindingCandidate {
    /// Returns the exact scenario record shared by both reproductions.
    #[must_use]
    pub const fn scenario(&self) -> &ScenarioArtifact {
        &self.scenario
    }

    /// Returns the original unminimized configuration record.
    #[must_use]
    pub const fn original_configuration(&self) -> &ConfigurationArtifact {
        &self.original_configuration
    }

    /// Returns the original unminimized reproduction record.
    #[must_use]
    pub const fn original(&self) -> &ReproductionArtifact {
        &self.original
    }

    /// Returns the retained minimized configuration record.
    #[must_use]
    pub const fn minimized_configuration(&self) -> &ConfigurationArtifact {
        &self.minimized_configuration
    }

    /// Returns the retained minimized reproduction record.
    #[must_use]
    pub const fn minimized(&self) -> &ReproductionArtifact {
        &self.minimized
    }

    /// Returns the number of unique typed records retained from both replay passes.
    #[must_use]
    pub const fn replay_record_count(&self) -> usize {
        self.replay_records.record_count
    }

    /// Returns aggregate canonical body bytes retained from both replay passes.
    #[must_use]
    pub const fn replay_record_bytes(&self) -> usize {
        self.replay_records.canonical_bytes
    }

    /// Returns the finding-candidate root record.
    #[must_use]
    pub const fn bundle(&self) -> &FindingCandidateBundle {
        &self.bundle
    }

    /// Returns the four transient production replay outcomes, when captured.
    #[must_use]
    pub const fn production_replays(&self) -> Option<&PreparedFindingProductionReplays> {
        self.production_replays.as_ref()
    }

    pub(crate) fn production_replay_capture_bindings(
        &self,
    ) -> Result<[(ReproductionArtifactId, FindingSignature); 4], CampaignCodecError> {
        let original = self.original.id()?;
        let minimized = self.minimized.id()?;
        let selected_index = self
            .minimized
            .minimization()
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "finding production replay minimization is unavailable",
            })?
            .attempts()
            .iter()
            .position(|attempt| attempt.accepted())
            .map_or(0, |index| index + 1);
        let signatures = self.bundle.signature_minimization();
        let signature_at = |pass: &[Option<FindingSignature>], index, reason| {
            pass.get(index)
                .and_then(Option::as_ref)
                .cloned()
                .ok_or(CampaignCodecError::InvalidValue { reason })
        };

        Ok([
            (
                original,
                signature_at(
                    signatures.minimization_pass(),
                    0,
                    "finding production replay minimization original signature is unavailable",
                )?,
            ),
            (
                minimized,
                signature_at(
                    signatures.minimization_pass(),
                    selected_index,
                    "finding production replay minimization selected signature is unavailable",
                )?,
            ),
            (
                original,
                signature_at(
                    signatures.verification_pass(),
                    0,
                    "finding production replay verification original signature is unavailable",
                )?,
            ),
            (
                minimized,
                signature_at(
                    signatures.verification_pass(),
                    selected_index,
                    "finding production replay verification selected signature is unavailable",
                )?,
            ),
        ])
    }

    pub(crate) fn production_replay_capture_inputs(
        &self,
    ) -> Result<
        Option<[crate::FindingReplayCaptureInput; 4]>,
        crate::FindingProductionReplayCaptureError,
    > {
        self.production_replays
            .as_ref()
            .map(PreparedFindingProductionReplays::capture_inputs)
            .transpose()
    }

    pub(crate) fn bind_production_replay_captures(
        &mut self,
        replay_captures: FindingReplayCaptureSet,
    ) -> Result<(), CampaignCodecError> {
        if self.production_replays.is_none() || self.bundle.replay_captures().is_some() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "finding production replay captures cannot be rebound",
            });
        }
        let core = crucible_campaign::FindingCandidateCore::new(
            self.bundle.observation(),
            self.bundle.signature().clone(),
            self.bundle.reproduction(),
            self.bundle.minimized(),
            self.bundle.signature_minimization().clone(),
            self.bundle.exact_pins().clone(),
        );
        self.bundle = match self.bundle.exact_retention_evidence() {
            Some(evidence) => {
                FindingCandidateBundle::new_with_replay_captures_and_authenticated_exact_retention(
                    core,
                    self.bundle.triage_evidence(),
                    replay_captures,
                    self.bundle.exact_retention(),
                    evidence.clone(),
                )?
            }
            None => FindingCandidateBundle::new_with_replay_captures_and_exact_retention(
                core,
                self.bundle.triage_evidence(),
                replay_captures,
                self.bundle.exact_retention(),
            )?,
        };
        self.production_replays = None;
        Ok(())
    }

    /// Returns the deterministic root that must be staged before publication.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when canonical envelope construction
    /// fails.
    pub fn id(&self) -> Result<FindingCandidateBundleId, CampaignCodecError> {
        self.bundle.id()
    }

    /// Publishes every prepared descendant followed by the candidate root.
    ///
    /// All writes are content addressed and idempotent. Callers that coordinate
    /// with destructive collection must already have staged [`Self::id`] and
    /// must retain their publication exclusion until this method returns.
    ///
    /// # Errors
    ///
    /// Returns [`CrucibleArtifactError`] when any exact record cannot be stored
    /// or the repository returns an identity other than the prepared identity.
    pub fn publish(
        &self,
        store: &CrucibleCampaignArtifactStore,
    ) -> Result<FindingCandidateBundleId, CrucibleArtifactError> {
        store.publish_scenario_record(&self.scenario)?;
        for domain in &self.replay_records.domains {
            store.publish_choice_domain_record(domain)?;
        }
        for declaration in &self.replay_records.declarations {
            store.publish_selectable_record(declaration)?;
        }
        for opportunity in &self.replay_records.opportunities {
            store.publish_choice_opportunity_record(opportunity)?;
        }
        for selection in &self.replay_records.selections {
            store.publish_selection_record(selection)?;
        }
        for configuration in &self.replay_records.configurations {
            store.publish_configuration(configuration)?;
        }
        for measurements in &self.replay_records.measurements {
            store.publish_measurement_record(measurements)?;
        }
        for properties in &self.replay_records.properties {
            store.publish_property_record(properties)?;
        }
        for coverage in &self.replay_records.coverage {
            store.publish_coverage_record(coverage)?;
        }
        store.publish_configuration(&self.original_configuration)?;
        store.publish_reproduction_record(&self.original)?;
        store.publish_configuration(&self.minimized_configuration)?;
        store.publish_reproduction_record(&self.minimized)?;
        if let Some(triage_replays) = &self.triage_replays {
            for replay in triage_replays.records() {
                store.publish_finding_triage_replay_record(replay)?;
            }
        }

        let expected = self.id()?;
        let stored = store
            .repository
            .publish_finding_candidate_bundle(&self.bundle)
            .map_err(CrucibleArtifactError::RepositoryPublication)?;
        if stored != expected {
            return Err(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "stored finding candidate bundle",
            });
        }
        Ok(stored)
    }

    /// Publishes this closure through the executor's repository capability.
    ///
    /// The scenario is authenticated input and must already exist. Every other
    /// record is published in dependency order, with the candidate root last.
    /// The caller must retain the same staged-root and collection exclusion
    /// described by [`Self::publish`].
    ///
    /// # Errors
    ///
    /// Returns [`CampaignRepositoryError`] when a dependency cannot be stored
    /// or any stored identity differs from the prepared identity.
    pub fn publish_for_executor(
        &self,
        store: &CampaignExecutorStore,
        authenticator: &dyn FindingExactCheckpointAuthenticator,
    ) -> Result<FindingCandidateBundleId, CampaignRepositoryError> {
        for domain in &self.replay_records.domains {
            store.publish_executor_choice_domain(domain)?;
        }
        for declaration in &self.replay_records.declarations {
            store.publish_executor_selectable(declaration)?;
        }
        for opportunity in &self.replay_records.opportunities {
            store.publish_executor_choice_opportunity(opportunity)?;
        }
        for selection in &self.replay_records.selections {
            store.publish_executor_selection(selection)?;
        }
        for configuration in &self.replay_records.configurations {
            store.publish_executor_configuration(configuration)?;
        }
        for measurements in &self.replay_records.measurements {
            store.publish_executor_measurement_set(measurements)?;
        }
        for properties in &self.replay_records.properties {
            store.publish_executor_property_verdict_set(properties)?;
        }
        for coverage in &self.replay_records.coverage {
            store.publish_executor_coverage_projection(coverage)?;
        }
        let original_configuration =
            store.publish_executor_configuration(&self.original_configuration)?;
        if original_configuration != self.original_configuration.id()? {
            return Err(CampaignRepositoryError::Integrity {
                reason: "prepared-finding-original-configuration-publication-mismatch",
            });
        }
        let original = store.publish_executor_reproduction(&self.original)?;
        if original != self.original.id()? {
            return Err(CampaignRepositoryError::Integrity {
                reason: "prepared-finding-original-publication-mismatch",
            });
        }
        let minimized_configuration =
            store.publish_executor_configuration(&self.minimized_configuration)?;
        if minimized_configuration != self.minimized_configuration.id()? {
            return Err(CampaignRepositoryError::Integrity {
                reason: "prepared-finding-minimized-configuration-publication-mismatch",
            });
        }
        let minimized = store.publish_executor_reproduction(&self.minimized)?;
        if minimized != self.minimized.id()? {
            return Err(CampaignRepositoryError::Integrity {
                reason: "prepared-finding-minimized-publication-mismatch",
            });
        }
        if let Some(triage_replays) = &self.triage_replays {
            for replay in triage_replays.records() {
                let stored = store.publish_executor_finding_triage_replay_evidence(replay)?;
                if stored != replay.id()? {
                    return Err(CampaignRepositoryError::Integrity {
                        reason: "prepared-finding-triage-publication-mismatch",
                    });
                }
            }
        }
        let bundle = store.publish_executor_finding_candidate(&self.bundle, authenticator)?;
        if bundle != self.id()? {
            return Err(CampaignRepositoryError::Integrity {
                reason: "prepared-finding-bundle-publication-mismatch",
            });
        }
        Ok(bundle)
    }
}

pub(super) fn prepare_signature_preserving_minimized_finding_candidate_with_retention(
    signature: FindingSignature,
    observation: ObservationId,
    finding: &FindingReproductionArtifact,
    exact_pins: FindingExactPins,
    exact_retention: PreparedFindingExactRetention,
    seed: crucible_engine::Seed,
    transcript: CrucibleFindingReplayTranscript,
) -> Result<PreparedCrucibleFindingCandidate, CrucibleArtifactError> {
    let CrucibleFindingReplayTranscript {
        minimization_pass,
        verification_pass,
        records,
        triage,
        production,
    } = transcript;
    let minimization =
        replay_recorded_signature_pass(finding, &signature, seed, &minimization_pass)?;
    let verified = replay_recorded_signature_pass(finding, &signature, seed, &verification_pass)?;
    if verified != minimization {
        return Err(CrucibleArtifactError::FindingRequiredReproductionMismatch {
            stage: FindingRequiredReproductionStage::SelectedVerification,
        });
    }
    validate_replay_incompatibility_passes(&minimization_pass, &verification_pass)?;

    let (scenario, original_configuration, original) = prepare_original_reproduction(finding)?;
    let original_id = original.id()?;
    let (minimized_configuration, minimized) =
        prepare_minimized_reproduction(original_id, &minimization)?;
    let minimization_evidence =
        minimized
            .minimization()
            .ok_or(CrucibleArtifactError::SemanticIdentityMismatch {
                artifact: "prepared minimized finding evidence",
            })?;
    let minimization_signatures = minimization_pass
        .iter()
        .map(|replay| replay.signature().cloned())
        .collect();
    let verification_signatures = verification_pass
        .iter()
        .map(|replay| replay.signature().cloned())
        .collect();
    let signature_minimization = FindingSignatureMinimizationEvidence::new(
        &signature,
        minimization_evidence,
        minimization_signatures,
        verification_signatures,
    )?;
    let minimized_id = minimized.id()?;
    let triage_replays = prepare_finding_triage_replay_records(triage, original_id, minimized_id)?;
    let production_replays =
        prepare_finding_production_replays(production, original_id, minimized_id, finding)?;
    let replay_records = records.finish();
    let triage_evidence = triage_replays
        .as_ref()
        .map(PreparedFindingTriageReplayRecords::evidence_set)
        .transpose()?;
    let core = crucible_campaign::FindingCandidateCore::new(
        observation,
        signature,
        original_id,
        minimized_id,
        signature_minimization,
        exact_pins,
    );
    let bundle = match exact_retention.evidence {
        Some(evidence) => FindingCandidateBundle::new_with_authenticated_exact_retention(
            core,
            triage_evidence,
            exact_retention.retention,
            evidence,
        )?,
        None => FindingCandidateBundle::new_with_exact_retention(
            core,
            triage_evidence,
            exact_retention.retention,
        )?,
    };

    Ok(PreparedCrucibleFindingCandidate {
        discovery_path: finding.discovery_path,
        minimization_seed: seed,
        scenario,
        original_configuration,
        original,
        minimized_configuration,
        minimized,
        replay_records,
        minimization_replays: minimization_pass,
        verification_replays: verification_pass,
        triage_replays,
        production_replays,
        bundle,
    })
}

fn prepare_finding_production_replays(
    production: RetainedFindingProductionReplayEvidence,
    original: ReproductionArtifactId,
    minimized: ReproductionArtifactId,
    finding: &FindingReproductionArtifact,
) -> Result<Option<PreparedFindingProductionReplays>, CrucibleArtifactError> {
    let Some((
        minimization_original,
        minimization_selected,
        verification_original,
        verification_selected,
    )) = production.into_parts()?
    else {
        return Ok(None);
    };
    let limits = crate::FindingProductionReplayCaptureLimits::for_finding(finding);
    let bind = |reproduction, replay: RetainedFindingProductionReplay| {
        Ok::<_, CrucibleArtifactError>(match replay.capture {
            crate::FindingProductionReplayCaptureOutcome::Complete(material) => {
                crate::FindingProductionReplayCaptureOutcome::Complete(
                    material.as_ref().clone().bind(
                        reproduction,
                        replay.observed_signature,
                        limits,
                    )?,
                )
            }
            crate::FindingProductionReplayCaptureOutcome::Incomplete(reason) => {
                crate::FindingProductionReplayCaptureOutcome::Incomplete(reason)
            }
        })
    };

    Ok(Some(PreparedFindingProductionReplays {
        minimization_original: bind(original, minimization_original)?,
        minimization_selected: bind(minimized, minimization_selected)?,
        verification_original: bind(original, verification_original)?,
        verification_selected: bind(minimized, verification_selected)?,
        limits,
    }))
}
