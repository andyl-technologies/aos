//! Finding-closure reconstruction and triage-replay evidence authentication.

use crucible_campaign::{FindingKind, FindingSignature, ReproductionArtifact};
use crucible_engine::{
    ContentHash, FailureClusterReportFailure, FailureKind, FailureTriageReplayEvidence,
    FindingReproductionArtifact,
};

use super::super::{
    CrucibleArtifactError, PreparedCrucibleFindingCandidate, prepare_minimized_reproduction,
    prepare_original_reproduction, replay_recorded_signature_pass,
};
use super::PreparedSemanticResultCodecError;
use super::replay_records::validate_recorded_replays;
use super::validation::inconsistent;

pub(super) fn validate_finding(
    value: &PreparedCrucibleFindingCandidate,
) -> Result<(), PreparedSemanticResultCodecError> {
    let scenario = value.scenario.scenario();
    let original_configuration = value.original_configuration.id()?;
    let minimized_configuration = value.minimized_configuration.id()?;
    let original = value.original.id()?;
    let minimized = value.minimized.id()?;
    if value.original_configuration.scenario() != scenario
        || value.minimized_configuration.scenario() != scenario
        || value.original.configuration_artifact() != original_configuration
        || value.minimized.configuration_artifact() != minimized_configuration
        || value.bundle.reproduction() != original
        || value.bundle.minimized() != minimized
    {
        return Err(PreparedSemanticResultCodecError::Inconsistent {
            component: "finding reproduction closure",
        });
    }

    validate_recorded_replays(value)?;
    let original_finding = decode_journal_finding_reproduction(
        &value.original,
        value.discovery_path,
        "journal original finding reproduction",
    )?;
    let (expected_scenario, expected_configuration, expected_original) =
        prepare_original_reproduction(&original_finding)?;
    if expected_scenario != value.scenario
        || expected_configuration != value.original_configuration
        || expected_original != value.original
    {
        return Err(PreparedSemanticResultCodecError::Inconsistent {
            component: "original finding reconstruction",
        });
    }

    let signature = value.bundle.signature();
    let minimization = replay_recorded_signature_pass(
        &original_finding,
        signature,
        value.minimization_seed,
        &value.minimization_replays,
    )?;
    let verification = replay_recorded_signature_pass(
        &original_finding,
        signature,
        value.minimization_seed,
        &value.verification_replays,
    )?;
    if minimization != verification {
        return Err(PreparedSemanticResultCodecError::Inconsistent {
            component: "finding replay passes",
        });
    }
    super::super::validate_replay_incompatibility_passes(
        &value.minimization_replays,
        &value.verification_replays,
    )?;
    let (expected_minimized_configuration, expected_minimized) =
        prepare_minimized_reproduction(original, &minimization)?;
    if expected_minimized_configuration != value.minimized_configuration
        || expected_minimized != value.minimized
    {
        return Err(PreparedSemanticResultCodecError::Inconsistent {
            component: "minimized finding reconstruction",
        });
    }
    let minimized_finding = decode_journal_finding_reproduction(
        &value.minimized,
        value.discovery_path,
        "journal minimized finding reproduction",
    )?;
    validate_finding_triage_replays(value, &original_finding, &minimized_finding)?;
    Ok(())
}

fn decode_journal_finding_reproduction(
    reproduction: &ReproductionArtifact,
    discovery_path: crucible_engine::FindingDiscoveryPath,
    artifact_name: &'static str,
) -> Result<FindingReproductionArtifact, PreparedSemanticResultCodecError> {
    let artifact =
        crucible_engine::ReproductionArtifact::from_compact_binary(reproduction.payload())
            .map_err(|source| CrucibleArtifactError::InvalidPayload {
                artifact: artifact_name,
                source: Box::new(source),
            })?;
    let replay = artifact
        .replay()
        .map_err(|source| CrucibleArtifactError::InvalidPayload {
            artifact: artifact_name,
            source: Box::new(source),
        })?;
    let configuration = crucible_engine::Configuration {
        def: artifact.scenario_def(),
        schedule: artifact.schedule().clone(),
    }
    .id();

    Ok(FindingReproductionArtifact {
        discovery_path,
        finding_fingerprint: ContentHash {
            bytes: reproduction.finding_fingerprint().as_bytes(),
        },
        configuration,
        artifact,
        replay,
    })
}

impl PreparedCrucibleFindingCandidate {
    pub(crate) fn production_replay_capture_limits(
        &self,
    ) -> Result<crate::FindingProductionReplayCaptureLimits, PreparedSemanticResultCodecError> {
        let finding = decode_journal_finding_reproduction(
            &self.original,
            self.discovery_path,
            "journal production replay capture basis",
        )?;
        Ok(crate::FindingProductionReplayCaptureLimits::for_finding(
            &finding,
        ))
    }
}

fn validate_finding_triage_replays(
    value: &PreparedCrucibleFindingCandidate,
    original_finding: &FindingReproductionArtifact,
    minimized_finding: &FindingReproductionArtifact,
) -> Result<(), PreparedSemanticResultCodecError> {
    let Some(triage_replays) = &value.triage_replays else {
        if value.bundle.triage_evidence().is_some() {
            return Err(inconsistent("finding triage replay evidence"));
        }
        return Ok(());
    };
    let retained_ids = triage_replays.evidence_set()?;
    if value.bundle.triage_evidence() != Some(retained_ids) {
        return Err(inconsistent("finding triage replay evidence identities"));
    }

    let minimization = value
        .minimized
        .minimization()
        .ok_or_else(|| inconsistent("finding triage minimization"))?;
    let selected_index = minimization
        .attempts()
        .iter()
        .position(|attempt| attempt.accepted())
        .map_or(0, |index| index + 1);
    let signatures = value.bundle.signature_minimization();
    let minimization_original = signatures
        .minimization_pass()
        .first()
        .and_then(Option::as_ref)
        .ok_or_else(|| inconsistent("finding triage minimization original signature"))?;
    let minimization_selected = signatures
        .minimization_pass()
        .get(selected_index)
        .and_then(Option::as_ref)
        .ok_or_else(|| inconsistent("finding triage minimization selected signature"))?;
    let verification_original = signatures
        .verification_pass()
        .first()
        .and_then(Option::as_ref)
        .ok_or_else(|| inconsistent("finding triage verification original signature"))?;
    let verification_selected = signatures
        .verification_pass()
        .get(selected_index)
        .and_then(Option::as_ref)
        .ok_or_else(|| inconsistent("finding triage verification selected signature"))?;

    for (record, reproduction, signature, finding) in [
        (
            &triage_replays.minimization_original,
            value.bundle.reproduction(),
            minimization_original,
            original_finding,
        ),
        (
            &triage_replays.minimization_selected,
            value.bundle.minimized(),
            minimization_selected,
            minimized_finding,
        ),
        (
            &triage_replays.verification_original,
            value.bundle.reproduction(),
            verification_original,
            original_finding,
        ),
        (
            &triage_replays.verification_selected,
            value.bundle.minimized(),
            verification_selected,
            minimized_finding,
        ),
    ] {
        if record.reproduction() != reproduction
            || record.observed_signature() != signature
            || !FailureTriageReplayEvidence::supports_schema(record.payload_schema())
        {
            return Err(inconsistent("finding triage replay evidence basis"));
        }
        let native_replay =
            FailureTriageReplayEvidence::from_compact_binary(finding.clone(), record.payload())
                .map_err(|source| CrucibleArtifactError::InvalidPayload {
                    artifact: "journal finding triage replay evidence",
                    source: Box::new(source),
                })?;
        if record.payload_schema() != native_replay.schema_version() {
            return Err(inconsistent(
                "finding triage replay declared payload schema",
            ));
        }
        let native_signature = native_replay.signature();
        let native_kind = match native_signature.failure_kind {
            FailureKind::PropertyViolation => FindingKind::PropertyViolation,
            FailureKind::Divergence => FindingKind::Divergence,
            FailureKind::Timeout => FindingKind::Timeout,
            FailureKind::GuestCrash => FindingKind::GuestCrash,
        };
        let native_property = native_signature
            .property
            .as_ref()
            .map(|property| property.id.name.as_str());

        if native_kind != signature.kind() || native_property != signature.property() {
            return Err(inconsistent(
                "finding triage replay native signature policy key",
            ));
        }
        validate_native_divergence_fingerprint(signature, finding, native_replay.failure())?;
    }
    Ok(())
}

fn validate_native_divergence_fingerprint(
    signature: &FindingSignature,
    finding: &FindingReproductionArtifact,
    failure: &FailureClusterReportFailure,
) -> Result<(), PreparedSemanticResultCodecError> {
    let FailureClusterReportFailure::Divergence(divergence) = failure else {
        return Ok(());
    };
    let scenario = super::super::campaign_scenario_id(finding.artifact.scenario_form().id());
    let fingerprint =
        crate::automatic_finding_runner::divergence_fingerprint_for_scenario(scenario, divergence);
    if fingerprint != signature.fingerprint() {
        return Err(inconsistent(
            "finding triage replay native divergence fingerprint",
        ));
    }
    Ok(())
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- the integrity fixture uses panic shortcuts for exact failure localization.
#[allow(clippy::expect_used)]
mod triage_replay_tests {
    use std::collections::BTreeSet;

    use crucible_engine::NodeId;

    use super::*;

    fn divergence(node: &str) -> crucible_engine::FailureClusterReportDivergence {
        let node = NodeId {
            name: node.to_owned(),
        };
        crucible_engine::FailureClusterReportDivergence {
            raw_index: 0,
            node: Some(node.clone()),
            icount_node: Some(node),
            tick: crucible_engine::SimInstant { ticks: 1 },
            icount: Some(crucible_engine::Icount { retired: 1 }),
            source: crucible_engine::EventSource::Engine,
            kind: String::from("fork"),
            expected_state_summary: String::from("expected"),
            reproduced_state_summary: String::from("reproduced"),
        }
    }

    #[test]
    fn native_divergence_payload_swap_must_match_recorded_fingerprint() {
        let scenario = crucible_engine::happy_path_scenario()
            .expect("happy-path scenario")
            .scenario;
        let configuration = crucible_engine::Configuration::genesis(scenario.scenario_def());
        let expected_divergence = divergence("node-a");
        let scenario_id = super::super::super::campaign_scenario_id(scenario.id());
        let fingerprint = crate::automatic_finding_runner::divergence_fingerprint_for_scenario(
            scenario_id,
            &expected_divergence,
        );
        let observed = FindingSignature::new(
            FindingKind::Divergence,
            fingerprint,
            None,
            String::from("qemu.causal-log-divergence"),
            None,
            BTreeSet::new(),
        )
        .expect("observed divergence signature");
        let finding = FindingReproductionArtifact::capture(
            crucible_engine::FindingDiscoveryPath::StateSpaceSearch,
            ContentHash {
                bytes: fingerprint.as_bytes(),
            },
            &scenario,
            &configuration,
        )
        .expect("finding reproduction");
        let expected = FailureClusterReportFailure::divergence(expected_divergence);
        let swapped = FailureClusterReportFailure::divergence(divergence("node-b"));

        validate_native_divergence_fingerprint(&observed, &finding, &expected)
            .expect("production-derived divergence fingerprint");
        assert!(matches!(
            validate_native_divergence_fingerprint(&observed, &finding, &swapped),
            Err(PreparedSemanticResultCodecError::Inconsistent {
                component: "finding triage replay native divergence fingerprint"
            })
        ));
    }
}
