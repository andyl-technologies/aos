//! Canonical wire encoding and decoding for prepared semantic attempt results.

use crucible_campaign::{
    ChoiceDiscovery, ChoiceDomain, ChoiceOpportunity, ConfigurationArtifact, CoverageProjection,
    FindingCandidateBundle, FindingTriageReplayEvidence, MeasurementSet, Observation,
    ObservationCandidate, PropertyVerdictSet, ReproductionArtifact, ScenarioArtifact,
    SelectableDeclaration, Selection,
};
use crucible_engine::{ContentHash, ExecutionFingerprint, FingerprintSample, NodeId, VirtualTime};

use crate::CrucibleMeasurementReplayEvidence;

use super::super::finding_replay::PreparedFindingReplayRecords;
use super::super::{PreparedCrucibleFindingCandidate, PreparedFindingTriageReplayRecords};
use super::PreparedSemanticResultCodecError;
use super::replay_records::{
    Decoder, Encoder, ReplayMaterialTables, ReplayRecordTables, decode_replay_indexes,
    discovery_path_from_tag, discovery_path_tag, encode_records, encode_replays,
    materialize_replays, record_ids, replay_record_totals,
};
use super::triage_replay::validate_finding;
use super::validation::{inconsistent, validate_terminal_fingerprints};

pub(super) fn encode_observation(
    encoder: &mut Encoder,
    value: &ObservationCandidate,
) -> Result<(), PreparedSemanticResultCodecError> {
    encoder.record(&value.child().canonical_bytes())?;
    encoder.record(&value.measurements().canonical_bytes())?;
    encoder.record(&value.properties().canonical_bytes())?;
    encoder.record(&value.coverage().canonical_bytes())?;
    encoder.count(value.discovered_choices().len())?;
    for discovery in value.discovered_choices() {
        encoder.record(&discovery.declaration().canonical_bytes())?;
        encoder.record(&discovery.domain().canonical_bytes())?;
        encoder.record(&discovery.opportunity().canonical_bytes())?;
    }
    encoder.count(value.produced_selections().len())?;
    for selection in value.produced_selections() {
        encoder.record(&selection.canonical_bytes())?;
    }
    encoder.record(&value.observation().canonical_bytes())?;
    match value.resolved_effect_trace() {
        Some(bytes) => {
            encoder.byte(1)?;
            encoder.record(bytes)?;
        }
        None => encoder.byte(0)?,
    }
    Ok(())
}

pub(super) fn encode_measurement_evidence(
    encoder: &mut Encoder,
    evidence: &[CrucibleMeasurementReplayEvidence],
) -> Result<(), PreparedSemanticResultCodecError> {
    encoder.count(evidence.len())?;
    for leaf in evidence {
        encoder.record(&leaf.canonical_bytes()?)?;
    }
    Ok(())
}

pub(super) fn decode_measurement_evidence(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<CrucibleMeasurementReplayEvidence>, PreparedSemanticResultCodecError> {
    let count = decoder.count()?;
    decoder.preflight_collection(count, size_of::<u32>())?;
    let mut evidence = Vec::with_capacity(count);
    for _ in 0..count {
        evidence.push(CrucibleMeasurementReplayEvidence::from_canonical_bytes(
            decoder.record()?,
        )?);
    }
    Ok(evidence)
}

pub(super) fn encode_terminal_fingerprints(
    encoder: &mut Encoder,
    terminal_fingerprints: &[FingerprintSample],
) -> Result<(), PreparedSemanticResultCodecError> {
    validate_terminal_fingerprints(terminal_fingerprints)?;
    encoder.count(terminal_fingerprints.len())?;
    for sample in terminal_fingerprints {
        encoder.record(sample.node.name.as_bytes())?;
        encoder.raw(&sample.at.ticks.to_be_bytes())?;
        encoder.raw(&sample.fingerprint.hash.bytes)?;
    }
    Ok(())
}

pub(super) fn decode_terminal_fingerprints(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<FingerprintSample>, PreparedSemanticResultCodecError> {
    let count = decoder.count_bounded(crate::MAX_QEMU_ATTEMPT_GENERATION_NODES)?;
    decoder.preflight_collection(count, size_of::<u32>() + size_of::<u64>() + 32)?;

    let mut terminal_fingerprints = Vec::with_capacity(count);
    for _ in 0..count {
        let node = std::str::from_utf8(decoder.record()?)
            .map_err(|_| inconsistent("terminal fingerprint node name"))?
            .to_owned();
        let ticks = u64::from_be_bytes(
            decoder
                .take(size_of::<u64>())?
                .try_into()
                .map_err(|_| PreparedSemanticResultCodecError::Truncated)?,
        );
        let hash = decoder
            .take(32)?
            .try_into()
            .map_err(|_| PreparedSemanticResultCodecError::Truncated)?;
        terminal_fingerprints.push(FingerprintSample {
            node: NodeId { name: node },
            at: VirtualTime { ticks },
            fingerprint: ExecutionFingerprint {
                hash: ContentHash { bytes: hash },
            },
        });
    }
    validate_terminal_fingerprints(&terminal_fingerprints)?;
    Ok(terminal_fingerprints)
}

pub(super) fn decode_observation(
    decoder: &mut Decoder<'_>,
) -> Result<ObservationCandidate, PreparedSemanticResultCodecError> {
    let child = decoder.decode_record(ConfigurationArtifact::from_canonical_bytes)?;
    let measurements = decoder.decode_record(MeasurementSet::from_canonical_bytes)?;
    let properties = decoder.decode_record(PropertyVerdictSet::from_canonical_bytes)?;
    let coverage = decoder.decode_record(CoverageProjection::from_canonical_bytes)?;
    let discovery_count = decoder.count()?;
    decoder.preflight_collection(discovery_count, 3 * size_of::<u32>())?;
    let mut discoveries = Vec::with_capacity(discovery_count);
    for _ in 0..discovery_count {
        discoveries.push(ChoiceDiscovery::new(
            decoder.decode_record(SelectableDeclaration::from_canonical_bytes)?,
            decoder.decode_record(ChoiceDomain::from_canonical_bytes)?,
            decoder.decode_record(ChoiceOpportunity::from_canonical_bytes)?,
        )?);
    }
    let selection_count = decoder.count()?;
    decoder.preflight_collection(selection_count, size_of::<u32>())?;
    let mut selections = Vec::with_capacity(selection_count);
    for _ in 0..selection_count {
        selections.push(decoder.decode_record(Selection::from_canonical_bytes)?);
    }
    let observation = decoder.decode_record(Observation::from_canonical_bytes)?;

    let candidate = ObservationCandidate::from_recorded_parts(
        child,
        measurements,
        properties,
        coverage,
        discoveries,
        selections,
        observation,
    )?;
    match decoder.byte()? {
        0 => Ok(candidate),
        1 => candidate
            .with_resolved_effect_trace(decoder.record()?.to_vec())
            .map_err(Into::into),
        _ => Err(PreparedSemanticResultCodecError::InvalidTag),
    }
}

pub(super) fn encode_finding(
    encoder: &mut Encoder,
    value: &PreparedCrucibleFindingCandidate,
) -> Result<(), PreparedSemanticResultCodecError> {
    encoder.byte(discovery_path_tag(value.discovery_path))?;
    encoder.raw(&value.minimization_seed.bytes())?;
    encoder.record(&value.scenario.canonical_bytes())?;
    encoder.record(&value.original_configuration.canonical_bytes())?;
    encoder.record(&value.original.canonical_bytes())?;
    encoder.record(&value.minimized_configuration.canonical_bytes())?;
    encoder.record(&value.minimized.canonical_bytes())?;
    encode_records(
        encoder,
        &value.replay_records.configurations,
        ConfigurationArtifact::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.measurements,
        MeasurementSet::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.properties,
        PropertyVerdictSet::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.coverage,
        CoverageProjection::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.declarations,
        SelectableDeclaration::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.domains,
        ChoiceDomain::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.opportunities,
        ChoiceOpportunity::canonical_bytes,
    )?;
    encode_records(
        encoder,
        &value.replay_records.selections,
        Selection::canonical_bytes,
    )?;
    encode_replays(encoder, value)?;
    let Some(triage_replays) = &value.triage_replays else {
        return Err(inconsistent("finding triage replay evidence"));
    };
    for replay in triage_replays.records() {
        encoder.record(&replay.canonical_bytes())?;
    }
    encoder.record(&value.bundle.canonical_bytes())?;
    Ok(())
}

pub(super) fn decode_finding(
    decoder: &mut Decoder<'_>,
) -> Result<PreparedCrucibleFindingCandidate, PreparedSemanticResultCodecError> {
    let discovery_path = discovery_path_from_tag(decoder.byte()?)?;
    let minimization_seed = crucible_engine::Seed::from_bytes(
        decoder
            .take(32)?
            .try_into()
            .map_err(|_| PreparedSemanticResultCodecError::Truncated)?,
    );
    let scenario = decoder.decode_record(ScenarioArtifact::from_canonical_bytes)?;
    let original_configuration =
        decoder.decode_record(ConfigurationArtifact::from_canonical_bytes)?;
    let original = decoder.decode_record(ReproductionArtifact::from_canonical_bytes)?;
    let minimized_configuration =
        decoder.decode_record(ConfigurationArtifact::from_canonical_bytes)?;
    let minimized = decoder.decode_record(ReproductionArtifact::from_canonical_bytes)?;
    let mut replay_record_count = 0usize;
    let mut replay_record_bytes = 0usize;
    let configurations = decoder.decode_replay_records(
        ConfigurationArtifact::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let measurements = decoder.decode_replay_records(
        MeasurementSet::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let properties = decoder.decode_replay_records(
        PropertyVerdictSet::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let coverage = decoder.decode_replay_records(
        CoverageProjection::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let declarations = decoder.decode_replay_records(
        SelectableDeclaration::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let domains = decoder.decode_replay_records(
        ChoiceDomain::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let opportunities = decoder.decode_replay_records(
        ChoiceOpportunity::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let selections = decoder.decode_replay_records(
        Selection::from_canonical_bytes,
        &mut replay_record_count,
        &mut replay_record_bytes,
    )?;
    let mut replay_validation_references = 0usize;
    let minimization_indexes = decode_replay_indexes(decoder, &mut replay_validation_references)?;
    let verification_indexes = decode_replay_indexes(decoder, &mut replay_validation_references)?;
    let triage_replays = Some(PreparedFindingTriageReplayRecords {
        minimization_original: decoder
            .decode_record(FindingTriageReplayEvidence::from_canonical_bytes)?,
        minimization_selected: decoder
            .decode_record(FindingTriageReplayEvidence::from_canonical_bytes)?,
        verification_original: decoder
            .decode_record(FindingTriageReplayEvidence::from_canonical_bytes)?,
        verification_selected: decoder
            .decode_record(FindingTriageReplayEvidence::from_canonical_bytes)?,
    });
    let bundle = decoder.decode_record(FindingCandidateBundle::from_canonical_bytes)?;

    // Resolve every content identity once. Compact replay indexes can refer to
    // the same large record many times, so hashing on every reference would
    // perform work far beyond the encoded input bound.
    let configuration_ids = record_ids(&configurations, ConfigurationArtifact::id)?;
    let measurement_ids = record_ids(&measurements, MeasurementSet::id)?;
    let property_ids = record_ids(&properties, PropertyVerdictSet::id)?;
    let coverage_ids = record_ids(&coverage, CoverageProjection::id)?;
    let opportunity_ids = record_ids(&opportunities, ChoiceOpportunity::id)?;
    let selection_ids = record_ids(&selections, Selection::id)?;

    let minimization_replays = materialize_replays(
        &minimization_indexes,
        ReplayMaterialTables {
            signatures: bundle.signature_minimization().minimization_pass(),
            configurations: &configuration_ids,
            measurements: &measurement_ids,
            properties: &property_ids,
            coverage: &coverage_ids,
            opportunities: &opportunity_ids,
            selections: &selection_ids,
        },
    )?;
    let verification_replays = materialize_replays(
        &verification_indexes,
        ReplayMaterialTables {
            signatures: bundle.signature_minimization().verification_pass(),
            configurations: &configuration_ids,
            measurements: &measurement_ids,
            properties: &property_ids,
            coverage: &coverage_ids,
            opportunities: &opportunity_ids,
            selections: &selection_ids,
        },
    )?;

    let (record_count, canonical_bytes) = replay_record_totals(
        ReplayRecordTables {
            configurations: &configurations,
            measurements: &measurements,
            properties: &properties,
            coverage: &coverage,
            declarations: &declarations,
            domains: &domains,
            opportunities: &opportunities,
            selections: &selections,
        },
        &bundle,
    )?;
    let replay_records = PreparedFindingReplayRecords {
        configurations,
        measurements,
        properties,
        coverage,
        declarations,
        domains,
        opportunities,
        selections,
        record_count,
        canonical_bytes,
    };
    let value = PreparedCrucibleFindingCandidate {
        discovery_path,
        minimization_seed,
        scenario,
        original_configuration,
        original,
        minimized_configuration,
        minimized,
        replay_records,
        minimization_replays,
        verification_replays,
        triage_replays,
        production_replays: None,
        bundle,
    };
    validate_finding(&value)?;
    Ok(value)
}
