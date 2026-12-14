//! Structural, measurement-evidence, and observation-stop validation for prepared results.

use std::collections::{BTreeMap, BTreeSet};

use crucible_campaign::{
    CampaignHash, FindingKind, FindingTarget, MeasurementSet, ObservationCandidate,
    ObservationCondition, ObservationStopSatisfaction, PropertyVerdict, StopOutcome,
};
use crucible_engine::{
    AssertionPhase, FingerprintSample, ObservableEventPayload, ScenarioDefForm,
    SchedulerEventLogEntry, SchedulerEventLogPayload,
};

use crate::{
    CRUCIBLE_MEASUREMENT_EVALUATION_PAYLOAD_SCHEMA_V2, CrucibleMeasurementReplayEvidence,
    verify_crucible_measurement_publication,
};

use super::super::PreparedCrucibleFindingCandidate;
use super::{MAX_RECORD_BYTES, PreparedSemanticResultCodecError};

pub(super) const fn inconsistent(component: &'static str) -> PreparedSemanticResultCodecError {
    PreparedSemanticResultCodecError::Inconsistent { component }
}

pub(super) fn validate_pair(
    observation: &ObservationCandidate,
    finding: Option<&PreparedCrucibleFindingCandidate>,
) -> Result<(), PreparedSemanticResultCodecError> {
    if observation.observation().resolved_effect_trace().is_some()
        != observation.resolved_effect_trace().is_some()
    {
        return Err(inconsistent("observation resolved-effect trace ownership"));
    }
    if let Some(bytes) = observation.resolved_effect_trace()
        && (bytes.len() > MAX_RECORD_BYTES
            || observation.observation().resolved_effect_trace()
                != Some(crucible_store::content_store::ContentId::for_bytes(
                    crucible_store::content_store::ObjectKind::Trace,
                    1,
                    bytes,
                )))
    {
        return Err(inconsistent("observation resolved-effect trace identity"));
    }
    let Some(finding) = finding else {
        return Ok(());
    };
    let observed = observation.observation();
    let signature = finding.bundle().signature();
    let child = observation.child().id()?;
    if finding.bundle().observation() != observed.id()? {
        return Err(inconsistent("finding observation"));
    }
    if finding.original_configuration().id()? != child
        || finding.original().configuration_artifact() != child
        || finding.original().scenario() != observation.child().scenario()
        || finding.original().finding_fingerprint() != signature.fingerprint()
    {
        return Err(inconsistent("finding observation reproduction basis"));
    }
    if signature.kind() == FindingKind::PropertyViolation {
        let property = signature
            .property()
            .ok_or_else(|| inconsistent("finding failed property"))?;
        if observation
            .properties()
            .properties()
            .get(property)
            .is_none_or(|evidence| evidence.verdict() != PropertyVerdict::Failed)
        {
            return Err(inconsistent("finding failed property"));
        }
    }
    match signature.target() {
        Some(FindingTarget::Configuration(target)) if target != child => {
            return Err(inconsistent("finding configuration target"));
        }
        Some(FindingTarget::ChoiceOpportunity(target))
            if !observed.discovered_choices().contains(&target) =>
        {
            return Err(inconsistent("finding choice target"));
        }
        _ => {}
    }

    let mut owned = BTreeSet::from([
        observed.attempt().content_id(),
        child.content_id(),
        observed.path().content_id(),
        observed.measurements().content_id(),
        observed.properties().content_id(),
        observed.coverage().content_id(),
    ]);
    owned.extend(
        observed
            .discovered_choices()
            .iter()
            .map(|id| id.content_id()),
    );
    owned.extend(
        observed
            .produced_selections()
            .iter()
            .map(|id| id.content_id()),
    );
    if !signature.causal_evidence().is_subset(&owned) {
        return Err(inconsistent("finding causal evidence"));
    }
    Ok(())
}

pub(super) fn validate_measurement_evidence_order(
    evidence: &[CrucibleMeasurementReplayEvidence],
) -> Result<(), PreparedSemanticResultCodecError> {
    let mut previous = None;
    for leaf in evidence {
        let id = leaf.id()?;
        if previous == Some(id) {
            return Err(inconsistent("duplicate measurement replay evidence"));
        }
        if previous.is_some_and(|previous| previous > id) {
            return Err(inconsistent("measurement replay evidence order"));
        }
        previous = Some(id);
    }
    Ok(())
}

pub(super) fn validate_terminal_fingerprints(
    terminal_fingerprints: &[FingerprintSample],
) -> Result<(), PreparedSemanticResultCodecError> {
    if terminal_fingerprints.len() > crate::MAX_QEMU_ATTEMPT_GENERATION_NODES {
        return Err(PreparedSemanticResultCodecError::LimitExceeded);
    }

    let mut previous = None;
    for sample in terminal_fingerprints {
        if sample.node.name.is_empty() {
            return Err(inconsistent("terminal fingerprint node name"));
        }
        if previous.is_some_and(|previous| previous >= sample.node.name.as_str()) {
            return Err(inconsistent("terminal fingerprint node order"));
        }
        previous = Some(sample.node.name.as_str());
    }
    Ok(())
}

pub(super) fn validate_measurement_evidence(
    observation: &ObservationCandidate,
    evidence: &[CrucibleMeasurementReplayEvidence],
    finding: Option<&PreparedCrucibleFindingCandidate>,
) -> Result<(), PreparedSemanticResultCodecError> {
    let observation_requires_evidence =
        measurement_requires_replay_evidence(observation.measurements());
    let finding_requires_evidence = finding.is_some_and(|finding| {
        finding
            .replay_records
            .measurements
            .iter()
            .any(measurement_requires_replay_evidence)
    });
    if evidence.is_empty() && !observation_requires_evidence && !finding_requires_evidence {
        return Ok(());
    }

    let evidence_by_id = evidence
        .iter()
        .map(|leaf| leaf.id().map(|id| (id, leaf)))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    if evidence_by_id.len() != evidence.len() {
        return Err(inconsistent("duplicate measurement replay evidence"));
    }

    let mut owned = BTreeSet::new();
    validate_measurement_record(
        observation.measurements(),
        observation.child().scenario(),
        observation.child().configuration(),
        &evidence_by_id,
        &mut owned,
    )?;
    validate_observation_stop_evidence(observation, &evidence_by_id)?;

    if let Some(finding) = finding {
        let retained = finding.bundle().exact_retention_evidence();
        match (
            observation.observation().stop(),
            retained.and_then(|value| value.assertion_boundary()),
        ) {
            (StopOutcome::AssertionFailure(property), Some(boundary)) => {
                let leaf = evidence_by_id
                    .get(&boundary.trace())
                    .ok_or_else(|| inconsistent("finding assertion trace"))?;
                if boundary.property() != property
                    || observation.measurements().evaluation().evidence().len() != 1
                    || !observation
                        .measurements()
                        .evaluation()
                        .evidence()
                        .contains(&boundary.trace())
                    || leaf.scenario() != observation.child().scenario()
                    || leaf.configuration() != observation.child().configuration()
                    || !crate::crucible_measurement::verify_assertion_failure_boundary(
                        leaf, boundary,
                    )
                {
                    return Err(inconsistent("finding assertion boundary"));
                }
            }
            (StopOutcome::AssertionFailure(_), None)
                if finding.bundle().exact_retention().disposition()
                    == crucible_campaign::FindingExactRetentionDisposition::Complete =>
            {
                return Err(inconsistent("finding assertion boundary is missing"));
            }
            (_, Some(_)) => return Err(inconsistent("finding assertion boundary stop")),
            _ => {}
        }
    }

    if let Some(finding) = finding {
        let referenced_measurements = finding
            .minimization_replays
            .iter()
            .chain(&finding.verification_replays)
            .filter_map(|replay| {
                replay
                    .observed_components()
                    .map(|(measurements, _, _, _, _)| measurements)
            })
            .collect::<BTreeSet<_>>();
        for measurement in &finding.replay_records.measurements {
            if measurement_requires_replay_evidence(measurement)
                && !referenced_measurements.contains(&measurement.id()?)
            {
                return Err(inconsistent(
                    "unreferenced finding replay measurement record",
                ));
            }
        }

        let configurations = finding
            .replay_records
            .configurations
            .iter()
            .map(|record| record.id().map(|id| (id, record)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let measurements = finding
            .replay_records
            .measurements
            .iter()
            .map(|record| record.id().map(|id| (id, record)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;

        for replay in finding
            .minimization_replays
            .iter()
            .chain(&finding.verification_replays)
        {
            let Some((measurement_id, _, _, _, _)) = replay.observed_components() else {
                continue;
            };
            let measurement = measurements
                .get(&measurement_id)
                .ok_or_else(|| inconsistent("finding replay measurement record"))?;
            if !measurement_requires_replay_evidence(measurement) {
                continue;
            }
            let configuration = configurations
                .get(&replay.configuration())
                .ok_or_else(|| inconsistent("finding replay measurement configuration"))?;
            validate_measurement_record(
                measurement,
                configuration.scenario(),
                configuration.configuration(),
                &evidence_by_id,
                &mut owned,
            )?;
        }
    }

    if owned.len() != evidence_by_id.len() {
        return Err(inconsistent("unowned measurement replay evidence"));
    }
    Ok(())
}

fn measurement_requires_replay_evidence(measurement: &MeasurementSet) -> bool {
    measurement.evaluation().payload_schema() == CRUCIBLE_MEASUREMENT_EVALUATION_PAYLOAD_SCHEMA_V2
}

fn validate_observation_stop_evidence(
    candidate: &ObservationCandidate,
    evidence_by_id: &BTreeMap<
        crucible_store::content_store::ContentId,
        &CrucibleMeasurementReplayEvidence,
    >,
) -> Result<(), PreparedSemanticResultCodecError> {
    let StopOutcome::ObservationReached(proof) = candidate.observation().stop() else {
        return Ok(());
    };
    let boundary = proof.boundary();
    if proof.child() != candidate.child().configuration()
        || boundary.start_completed_quanta().checked_add(1) != Some(boundary.completed_quanta())
    {
        return Err(inconsistent("observation stop boundary"));
    }

    let evaluation = candidate.measurements().evaluation();
    if evaluation.payload_schema() != CRUCIBLE_MEASUREMENT_EVALUATION_PAYLOAD_SCHEMA_V2
        || evaluation.evidence().len() != 1
    {
        return Err(inconsistent("observation stop measurement evidence"));
    }
    let evidence_id = *evaluation
        .evidence()
        .first()
        .ok_or_else(|| inconsistent("observation stop measurement evidence"))?;
    let evidence = evidence_by_id
        .get(&evidence_id)
        .copied()
        .ok_or_else(|| inconsistent("observation stop measurement evidence"))?;
    if evidence.configuration() != proof.child() {
        return Err(inconsistent("observation stop configuration"));
    }

    let event_log = proof.event_log();
    let crate::CrucibleMeasurementStopEvidence::Observation(retained_boundary) = evidence.stop()
    else {
        return Err(inconsistent("observation stop execution boundary"));
    };
    let retained_offset = retained_boundary.event_log_offset();
    if retained_boundary.frontier().ticks != boundary.frontier_picoseconds()
        || retained_boundary.quantum_start_completed_quanta() != boundary.start_completed_quanta()
        || retained_boundary.completed_quanta() != boundary.completed_quanta()
        || retained_boundary.quantum_start_events() != boundary.start_events()
        || CampaignHash::from_bytes(retained_offset.prefix.bytes) != event_log.prefix()
        || retained_offset
            .appended_segment
            .map(|hash| CampaignHash::from_bytes(hash.bytes))
            != event_log.appended_segment()
        || retained_offset.bytes != event_log.bytes()
        || retained_offset.events != event_log.events()
    {
        return Err(inconsistent("observation stop execution boundary"));
    }
    let event_count = usize::try_from(event_log.events())
        .map_err(|_| inconsistent("observation stop event count"))?;
    let quantum_start = usize::try_from(boundary.start_events())
        .map_err(|_| inconsistent("observation stop quantum event count"))?;
    let prefix = evidence
        .entries()
        .get(..event_count)
        .ok_or_else(|| inconsistent("observation stop event prefix"))?;
    if quantum_start > event_count
        || observation_event_prefix_digest(prefix) != event_log.digest()
        || prefix
            .iter()
            .any(|entry| entry.at().ticks > boundary.frontier_picoseconds())
        || evidence.terminal().at.ticks < boundary.frontier_picoseconds()
    {
        return Err(inconsistent("observation stop event prefix"));
    }

    match proof.condition() {
        ObservationCondition::SchedulerQuiescent => {
            if proof.satisfaction() != ObservationStopSatisfaction::SchedulerQuiescent
                || proof.assertion_witness().is_some()
                || !retained_boundary.scheduler_quiescent()
            {
                return Err(inconsistent("scheduler-quiescent observation stop"));
            }
        }
        ObservationCondition::AssertionViolationTransition(assertion) => {
            if proof.satisfaction() != ObservationStopSatisfaction::AssertionViolationTransition {
                return Err(inconsistent("assertion observation stop witness"));
            }
            let witness = proof
                .assertion_witness()
                .ok_or_else(|| inconsistent("assertion observation stop witness"))?;
            let entry = prefix
                .get(quantum_start..)
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|entry| entry.sequence() == witness.sequence())
                })
                .ok_or_else(|| inconsistent("assertion observation stop witness"))?;
            if CampaignHash::from_bytes(entry.content_hash().bytes) != witness.entry()
                || !matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::Observable(
                        ObservableEventPayload::AssertionStateChanged { name, state }
                    ) if name.name == *assertion
                        && name.name == witness.assertion()
                        && *state == AssertionPhase::Violated
                )
            {
                return Err(inconsistent("assertion observation stop witness"));
            }
        }
        ObservationCondition::AnyAssertionViolationTransition => {
            if proof.satisfaction() != ObservationStopSatisfaction::AssertionViolationTransition {
                return Err(inconsistent("assertion observation stop witness"));
            }
            let witness = proof
                .assertion_witness()
                .ok_or_else(|| inconsistent("assertion observation stop witness"))?;
            let entry = prefix
                .get(quantum_start..)
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|entry| entry.sequence() == witness.sequence())
                })
                .ok_or_else(|| inconsistent("assertion observation stop witness"))?;
            if CampaignHash::from_bytes(entry.content_hash().bytes) != witness.entry()
                || !matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::Observable(
                        ObservableEventPayload::AssertionStateChanged { name, state }
                    ) if name.name == witness.assertion()
                        && *state == AssertionPhase::Violated
                )
            {
                return Err(inconsistent("assertion observation stop witness"));
            }
        }
        ObservationCondition::SchedulerQuiescentOrExecutionQuanta { execution_quanta } => {
            let expected_satisfaction = if retained_boundary.scheduler_quiescent() {
                ObservationStopSatisfaction::SchedulerQuiescent
            } else if boundary.completed_quanta() >= *execution_quanta {
                ObservationStopSatisfaction::ExecutionQuanta
            } else {
                return Err(inconsistent("compound observation stop"));
            };
            if proof.satisfaction() != expected_satisfaction || proof.assertion_witness().is_some()
            {
                return Err(inconsistent("compound observation stop"));
            }
        }
    }
    Ok(())
}

fn observation_event_prefix_digest(entries: &[SchedulerEventLogEntry]) -> CampaignHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.savepoint-replay-event-prefix.v1\0");
    hasher.update(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        hasher.update(&entry.sequence().to_be_bytes());
        hasher.update(&entry.content_hash().bytes);
    }
    CampaignHash::from_bytes(*hasher.finalize().as_bytes())
}

pub(super) fn verify_measurement_record(
    measurement: &MeasurementSet,
    configuration: crucible_campaign::ConfigurationId,
    expected_scenario: crucible_campaign::ScenarioDefId,
    scenario: &ScenarioDefForm,
    evidence_by_id: &BTreeMap<
        crucible_store::content_store::ContentId,
        &CrucibleMeasurementReplayEvidence,
    >,
) -> Result<(), PreparedSemanticResultCodecError> {
    let evaluation = measurement.evaluation();
    if evaluation.payload_schema() != CRUCIBLE_MEASUREMENT_EVALUATION_PAYLOAD_SCHEMA_V2 {
        return Ok(());
    }
    let evidence_id = evaluation
        .evidence()
        .first()
        .copied()
        .ok_or_else(|| inconsistent("measurement replay evidence edge"))?;
    let evidence = evidence_by_id
        .get(&evidence_id)
        .copied()
        .ok_or_else(|| inconsistent("missing measurement replay evidence"))?;

    verify_crucible_measurement_publication(
        measurement,
        evidence,
        expected_scenario,
        configuration,
        scenario.measurements(),
    )?;
    Ok(())
}

fn validate_measurement_record(
    measurement: &MeasurementSet,
    scenario: crucible_campaign::ScenarioDefId,
    configuration: crucible_campaign::ConfigurationId,
    evidence_by_id: &BTreeMap<
        crucible_store::content_store::ContentId,
        &CrucibleMeasurementReplayEvidence,
    >,
    owned: &mut BTreeSet<crucible_store::content_store::ContentId>,
) -> Result<(), PreparedSemanticResultCodecError> {
    let evaluation = measurement.evaluation();
    if evaluation.payload_schema() != CRUCIBLE_MEASUREMENT_EVALUATION_PAYLOAD_SCHEMA_V2 {
        return Ok(());
    }
    if evaluation.evidence().len() != 1 {
        return Err(inconsistent("measurement replay evidence edge"));
    }
    let evidence_id = *evaluation
        .evidence()
        .first()
        .ok_or_else(|| inconsistent("measurement replay evidence edge"))?;
    let leaf = evidence_by_id
        .get(&evidence_id)
        .ok_or_else(|| inconsistent("missing measurement replay evidence"))?;
    if leaf.scenario() != scenario
        || leaf.configuration() != configuration
        || leaf.definitions() != evaluation.definitions()
    {
        return Err(inconsistent("measurement replay evidence binding"));
    }
    owned.insert(evidence_id);
    Ok(())
}
