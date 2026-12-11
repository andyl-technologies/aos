//! Durable, self-authenticating bytes for a prepared semantic attempt result.
//!
//! The result body retains the complete [`ObservationCandidate`], every raw
//! measurement replay leaf required by that observation or a finding replay,
//! and the optional prepared finding closure. Every member uses its strict
//! canonical bytes. Decoding reconstructs the aggregate values through their
//! checked constructors, so a journal cannot bypass observation-choice,
//! measurement-ownership, or finding-closure invariants.
//!
//! ```text
//! v7-magic
//! observation-child, measurements, properties, coverage
//! discovered-choice-count, discovered-choice records
//! produced-selection-count, selection records, observation, optional resolved-effect trace
//! measurement-replay-evidence-count, measurement-replay-evidence records
//! optional terminal-fingerprint records
//! finding-present
//! [discovery-path, minimization-seed, scenario, original configuration,
//!  original reproduction, minimized configuration, minimized reproduction,
//!  deduplicated replay record tables, two replay-index passes,
//!  four role-specific finding-triage replay records, finding bundle]
//! ```
//!
//! Every record is a u32-length-prefixed canonical body. Counts and indexes are
//! u32 values. Decoding caps the complete payload at 1 GiB, each record at 64
//! MiB, and replay reconstruction by both record and referenced-byte budgets.
//!
//! Raw-leaf validation here proves structural ownership: exact trace identity,
//! singleton measurement edge, and scenario, configuration, and definition
//! bindings. It also authenticates an observation-stop proof against the owned
//! raw event prefix and terminal evidence. This codec does not possess
//! authenticated scenario measurement definitions and therefore does not
//! replay the leaf or compare the retained evaluation payload. Production
//! preparation and recovery must call
//! [`crate::verify_crucible_measurement_publication`] for the observation and
//! every finding replay before any child-first publication.

use std::collections::{BTreeMap, BTreeSet};

use crucible_campaign::{
    CampaignCodecError, ChoiceDiscovery, ChoiceDomain, ChoiceOpportunity, ConfigurationArtifact,
    CoverageProjection, FindingCandidateBundle, MeasurementSet, ObservationCandidate,
    PropertyVerdictSet, SelectableDeclaration, Selection,
};
use crucible_engine::{FingerprintSample, ScenarioDefForm};
use thiserror::Error;

mod codec;
mod replay_records;
mod triage_replay;
mod validation;

use codec::{
    decode_finding, decode_measurement_evidence, decode_observation, decode_terminal_fingerprints,
    encode_finding, encode_measurement_evidence, encode_observation, encode_terminal_fingerprints,
};
use replay_records::{Decoder, Encoder};
use triage_replay::validate_finding;
use validation::{
    inconsistent, validate_measurement_evidence, validate_measurement_evidence_order,
    validate_pair, validate_terminal_fingerprints, verify_measurement_record,
};

use super::{
    CrucibleArtifactError, FindingReplayIncompatibility, MAX_CRUCIBLE_FINDING_REPLAY_BYTES,
    MAX_CRUCIBLE_FINDING_REPLAY_RECORDS, PreparedCrucibleFindingCandidate, RecordedFindingReplay,
};
use crate::{CrucibleMeasurementError, CrucibleMeasurementReplayEvidence};

const PREPARED_RESULT_MAGIC_V7: &[u8] = b"crucible.executor.prepared-semantic-attempt-result.v7\0";
pub(super) const MAX_PREPARED_RESULT_RECORDS: usize = 200_000;
const MAX_RECORD_BYTES: usize = 512 * 1024 * 1024;
const MAX_REPLAY_VALIDATION_REFERENCES: usize = 4 * 1024 * 1024;

/// Maximum encoded bytes retained by one prepared semantic result journal.
pub const MAX_PREPARED_SEMANTIC_RESULT_BYTES: usize = 1024 * 1024 * 1024;

/// Complete immutable semantic result retained across publication retries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedSemanticAttemptResult {
    observation: ObservationCandidate,
    measurement_replay_evidence: Vec<CrucibleMeasurementReplayEvidence>,
    terminal_fingerprints: Option<Vec<FingerprintSample>>,
    finding: Option<PreparedCrucibleFindingCandidate>,
}

impl PreparedSemanticAttemptResult {
    /// Binds an observation and finding to all required raw measurement leaves.
    ///
    /// The leaves are retained in content-identity order, and duplicates are
    /// rejected. The supplied set must exactly cover every Crucible measurement
    /// payload v2 referenced by the observation and both finding replay passes.
    /// This authenticates closure ownership and any observation-stop proof;
    /// callers must separately run [`crate::verify_crucible_measurement_publication`]
    /// with the authenticated scenario definitions before publication.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] when a leaf is duplicated,
    /// unowned, absent, or bound to a different scenario, configuration, or
    /// measurement definition, or when the finding does not belong to the
    /// observation.
    pub fn new(
        observation: ObservationCandidate,
        measurement_replay_evidence: Vec<CrucibleMeasurementReplayEvidence>,
        finding: Option<PreparedCrucibleFindingCandidate>,
    ) -> Result<Self, PreparedSemanticResultCodecError> {
        validate_measurement_evidence_order(&measurement_replay_evidence)?;
        validate_pair(&observation, finding.as_ref())?;
        validate_measurement_evidence(
            &observation,
            &measurement_replay_evidence,
            finding.as_ref(),
        )?;
        Ok(Self {
            observation,
            measurement_replay_evidence,
            terminal_fingerprints: None,
            finding,
        })
    }

    /// Attaches the complete terminal fingerprint set captured after execution.
    ///
    /// Samples are retained in node-name order. The caller must separately use
    /// [`Self::verify_terminal_fingerprints`] with the authenticated scenario
    /// before publication.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] when the samples exceed the
    /// QEMU world bound, contain duplicate or out-of-order nodes, or terminal
    /// evidence was already attached.
    pub fn with_terminal_fingerprints(
        mut self,
        terminal_fingerprints: Vec<FingerprintSample>,
    ) -> Result<Self, PreparedSemanticResultCodecError> {
        if self.terminal_fingerprints.is_some() {
            return Err(inconsistent("duplicate terminal fingerprint attachment"));
        }
        validate_terminal_fingerprints(&terminal_fingerprints)?;
        self.terminal_fingerprints = Some(terminal_fingerprints);
        Ok(self)
    }

    /// Returns the complete canonical observation candidate.
    #[must_use]
    pub const fn observation(&self) -> &ObservationCandidate {
        &self.observation
    }

    /// Returns raw measurement leaves in content-identity order.
    #[must_use]
    pub fn measurement_replay_evidence(&self) -> &[CrucibleMeasurementReplayEvidence] {
        &self.measurement_replay_evidence
    }

    /// Checks the retained attempt trace against the authenticated scenario contract.
    ///
    /// # Errors
    ///
    /// Returns an error for noncanonical bytes or a trace outside the authored
    /// fault resource limits.
    pub fn verify_resolved_effect_trace(
        &self,
        scenario: &ScenarioDefForm,
    ) -> Result<(), PreparedSemanticResultCodecError> {
        if let Some(bytes) = self.observation.resolved_effect_trace() {
            crucible_engine::model::ResolvedEffectTrace::from_canonical_bytes(
                bytes,
                scenario.plan().fault_signals().resource_limits(),
            )
            .map_err(|_| inconsistent("resolved-effect trace contract"))?;
        }
        Ok(())
    }

    /// Returns the complete terminal fingerprint set from completed terminal capture.
    #[must_use]
    pub fn terminal_fingerprints(&self) -> Option<&[FingerprintSample]> {
        self.terminal_fingerprints.as_deref()
    }

    /// Returns the prepared finding closure, when execution found one.
    #[must_use]
    pub const fn finding(&self) -> Option<&PreparedCrucibleFindingCandidate> {
        self.finding.as_ref()
    }

    pub(crate) fn production_replay_capture_inputs(
        &self,
    ) -> Result<
        Option<[crate::FindingReplayCaptureInput; 4]>,
        crate::FindingProductionReplayCaptureError,
    > {
        self.finding
            .as_ref()
            .map(PreparedCrucibleFindingCandidate::production_replay_capture_inputs)
            .transpose()
            .map(Option::flatten)
    }

    pub(crate) fn prepare_bound_production_replay_finding(
        &self,
        replay_captures: crucible_campaign::FindingReplayCaptureSet,
    ) -> Result<PreparedCrucibleFindingCandidate, PreparedSemanticResultCodecError> {
        let mut finding = self
            .finding
            .clone()
            .ok_or_else(|| inconsistent("finding production replay capture owner"))?;
        finding.bind_production_replay_captures(replay_captures)?;
        validate_pair(&self.observation, Some(&finding))?;
        Ok(finding)
    }

    pub(crate) fn commit_bound_production_replay_finding(
        &mut self,
        finding: PreparedCrucibleFindingCandidate,
    ) {
        self.finding = Some(finding);
    }

    /// Attaches one automatically prepared finding and its raw replay leaves.
    ///
    /// Existing observation measurement evidence is retained. Evidence reused
    /// by a finding replay is deduplicated by exact content identity before the
    /// complete observation/finding closure is revalidated.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] when this result already
    /// carries a finding, a replay leaf cannot be identified, or the combined
    /// evidence does not exactly cover the observation and finding records.
    pub(super) fn attach_finding(
        self,
        finding: PreparedCrucibleFindingCandidate,
        replay_evidence: Vec<CrucibleMeasurementReplayEvidence>,
    ) -> Result<Self, PreparedSemanticResultCodecError> {
        if self.finding.is_some() {
            return Err(inconsistent("duplicate finding attachment"));
        }

        if self
            .measurement_replay_evidence
            .len()
            .checked_add(replay_evidence.len())
            .is_none_or(|records| records > MAX_PREPARED_RESULT_RECORDS)
        {
            return Err(PreparedSemanticResultCodecError::LimitExceeded);
        }

        let mut evidence = BTreeMap::new();
        let mut evidence_bytes = 0usize;
        for leaf in self
            .measurement_replay_evidence
            .into_iter()
            .chain(replay_evidence)
        {
            let id = leaf.id()?;
            match evidence.entry(id) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    evidence_bytes = evidence_bytes
                        .checked_add(leaf.canonical_bytes()?.len())
                        .and_then(|bytes| bytes.checked_add(size_of::<u32>()))
                        .ok_or(PreparedSemanticResultCodecError::LimitExceeded)?;
                    if evidence_bytes > MAX_PREPARED_SEMANTIC_RESULT_BYTES {
                        return Err(PreparedSemanticResultCodecError::LimitExceeded);
                    }
                    entry.insert(leaf);
                }
                std::collections::btree_map::Entry::Occupied(entry) if entry.get() == &leaf => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(inconsistent("conflicting measurement replay evidence"));
                }
            }
        }

        let terminal_fingerprints = self.terminal_fingerprints;
        let result = Self::new(
            self.observation,
            evidence.into_values().collect(),
            Some(finding),
        )?;
        match terminal_fingerprints {
            Some(terminal_fingerprints) => result.with_terminal_fingerprints(terminal_fingerprints),
            None => Ok(result),
        }
    }

    /// Replays every retained measurement leaf against the authenticated scenario.
    ///
    /// Structural construction proves which measurement record owns each raw
    /// leaf. This operation additionally recomputes every derived evaluation
    /// from the scenario's exact definitions before any immutable publication.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] when the scenario differs
    /// from the prepared result or any raw replay disagrees with its retained
    /// measurement evaluation.
    pub fn verify_measurement_publications(
        &self,
        scenario: &ScenarioDefForm,
    ) -> Result<(), PreparedSemanticResultCodecError> {
        validate_measurement_evidence(
            &self.observation,
            &self.measurement_replay_evidence,
            self.finding.as_ref(),
        )?;

        let expected_scenario = super::campaign_scenario_id(scenario.id());
        if self.observation.child().scenario() != expected_scenario {
            return Err(inconsistent("authenticated measurement scenario"));
        }

        let evidence_by_id = self
            .measurement_replay_evidence
            .iter()
            .map(|leaf| leaf.id().map(|id| (id, leaf)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let observation_measurements = self.observation.measurements();
        verify_measurement_record(
            observation_measurements,
            self.observation.child().configuration(),
            expected_scenario,
            scenario,
            &evidence_by_id,
        )?;
        // Structural validation above visits every reference. Replay each
        // distinct retained evaluation/configuration pair once so repeated
        // minimization steps cannot multiply raw-leaf decoding work.
        let mut verified_pairs = BTreeSet::from([(
            observation_measurements.id()?,
            self.observation.child().configuration(),
        )]);

        let finding_records = self
            .finding
            .as_ref()
            .map(|finding| {
                let configurations = finding
                    .replay_records
                    .configurations
                    .iter()
                    .map(|record| record.id().map(|id| (id, record.configuration())))
                    .collect::<Result<BTreeMap<_, _>, _>>()?;
                let measurements = finding
                    .replay_records
                    .measurements
                    .iter()
                    .map(|record| record.id().map(|id| (id, record)))
                    .collect::<Result<BTreeMap<_, _>, _>>()?;
                Ok::<_, PreparedSemanticResultCodecError>((finding, configurations, measurements))
            })
            .transpose()?;

        if let Some((finding, configurations, measurements)) = &finding_records {
            let mut replay_count = 0usize;
            for replay in finding
                .minimization_replays
                .iter()
                .chain(&finding.verification_replays)
            {
                replay_count = replay_count
                    .checked_add(1)
                    .ok_or(PreparedSemanticResultCodecError::LimitExceeded)?;
                if replay_count > MAX_REPLAY_VALIDATION_REFERENCES {
                    return Err(PreparedSemanticResultCodecError::LimitExceeded);
                }

                let Some((measurement_id, _, _, _, _)) = replay.observed_components() else {
                    continue;
                };

                let measurement = measurements
                    .get(&measurement_id)
                    .ok_or_else(|| inconsistent("finding replay measurement record"))?;
                let configuration = configurations
                    .get(&replay.configuration())
                    .copied()
                    .ok_or_else(|| inconsistent("finding replay measurement configuration"))?;
                if verified_pairs.insert((measurement_id, configuration)) {
                    verify_measurement_record(
                        measurement,
                        configuration,
                        expected_scenario,
                        scenario,
                        &evidence_by_id,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Verifies terminal samples against the authenticated scenario world.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] when the retained samples
    /// are not the exact canonical VM-node set of `scenario`.
    pub fn verify_terminal_fingerprints(
        &self,
        scenario: &ScenarioDefForm,
    ) -> Result<(), PreparedSemanticResultCodecError> {
        let Some(terminal_fingerprints) = &self.terminal_fingerprints else {
            return Ok(());
        };
        validate_terminal_fingerprints(terminal_fingerprints)?;

        let mut expected_nodes = scenario
            .world()
            .vm_nodes()
            .iter()
            .map(|node| node.id.clone())
            .collect::<Vec<_>>();
        expected_nodes.sort_by(|left, right| left.name.cmp(&right.name));
        let retained_nodes = terminal_fingerprints
            .iter()
            .map(|sample| sample.node.clone())
            .collect::<Vec<_>>();
        if retained_nodes != expected_nodes {
            return Err(inconsistent("terminal fingerprint world nodes"));
        }
        Ok(())
    }

    /// Returns strict, bounded journal payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] if validation or campaign
    /// identity derivation fails, or the complete payload exceeds its durable bound.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PreparedSemanticResultCodecError> {
        self.canonical_bytes_with_limit(MAX_PREPARED_SEMANTIC_RESULT_BYTES)
    }

    /// Returns strict journal bytes under a caller-selected operational limit.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] if validation fails or the
    /// payload exceeds the smaller of `maximum_bytes` and the format ceiling.
    pub fn canonical_bytes_with_limit(
        &self,
        maximum_bytes: usize,
    ) -> Result<Vec<u8>, PreparedSemanticResultCodecError> {
        validate_pair(&self.observation, self.finding.as_ref())?;
        if self
            .finding
            .as_ref()
            .is_some_and(|finding| finding.production_replays.is_some())
        {
            return Err(inconsistent("unbound finding production replay captures"));
        }
        if let Some(terminal_fingerprints) = &self.terminal_fingerprints {
            validate_terminal_fingerprints(terminal_fingerprints)?;
        }

        let mut encoder = Encoder::new(maximum_bytes.min(MAX_PREPARED_SEMANTIC_RESULT_BYTES));
        encoder.raw(PREPARED_RESULT_MAGIC_V7)?;
        encode_observation(&mut encoder, &self.observation)?;
        encode_measurement_evidence(&mut encoder, &self.measurement_replay_evidence)?;
        match &self.terminal_fingerprints {
            Some(terminal_fingerprints) => {
                encoder.byte(1)?;
                encode_terminal_fingerprints(&mut encoder, terminal_fingerprints)?;
            }
            None => encoder.byte(0)?,
        }
        match &self.finding {
            Some(finding) => {
                encoder.byte(1)?;
                encode_finding(&mut encoder, finding)?;
            }
            None => encoder.byte(0)?,
        }
        let bytes = encoder.finish()?;

        // Enforce the caller's operational byte ceiling before hashing raw
        // trace tables or reconstructing retained finding replay records.
        validate_measurement_evidence(
            &self.observation,
            &self.measurement_replay_evidence,
            self.finding.as_ref(),
        )?;
        if let Some(finding) = &self.finding {
            validate_finding(finding)?;
        }
        Ok(bytes)
    }

    /// Decodes and revalidates strict journal payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] for truncated, trailing,
    /// oversized, noncanonical, or semantically inconsistent bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, PreparedSemanticResultCodecError> {
        Self::from_canonical_bytes_with_limit(bytes, MAX_PREPARED_SEMANTIC_RESULT_BYTES)
    }

    /// Decodes strict journal bytes under a caller-selected operational limit.
    ///
    /// # Errors
    ///
    /// Returns [`PreparedSemanticResultCodecError`] for invalid input or when
    /// its length exceeds the smaller of `maximum_bytes` and the format ceiling.
    pub fn from_canonical_bytes_with_limit(
        bytes: &[u8],
        maximum_bytes: usize,
    ) -> Result<Self, PreparedSemanticResultCodecError> {
        let maximum_bytes = maximum_bytes.min(MAX_PREPARED_SEMANTIC_RESULT_BYTES);
        if bytes.len() > maximum_bytes {
            return Err(PreparedSemanticResultCodecError::LimitExceeded);
        }

        if !bytes.starts_with(PREPARED_RESULT_MAGIC_V7) {
            return Err(PreparedSemanticResultCodecError::Version);
        }
        let mut decoder = Decoder::new(bytes);
        decoder.magic(PREPARED_RESULT_MAGIC_V7)?;
        let observation = decode_observation(&mut decoder)?;
        let measurement_replay_evidence = decode_measurement_evidence(&mut decoder)?;
        let terminal_fingerprints = match decoder.byte()? {
            0 => None,
            1 => Some(decode_terminal_fingerprints(&mut decoder)?),
            _ => return Err(PreparedSemanticResultCodecError::InvalidTag),
        };
        let finding = match decoder.byte()? {
            0 => None,
            1 => Some(decode_finding(&mut decoder)?),
            _ => return Err(PreparedSemanticResultCodecError::InvalidTag),
        };
        decoder.finish()?;

        let value = Self::new(observation, measurement_replay_evidence, finding)?;
        let value = match terminal_fingerprints {
            Some(terminal_fingerprints) => {
                value.with_terminal_fingerprints(terminal_fingerprints)?
            }
            None => value,
        };
        let canonical = value.canonical_bytes_with_limit(maximum_bytes)?;
        if canonical != bytes {
            return Err(PreparedSemanticResultCodecError::NonCanonical);
        }
        Ok(value)
    }

    /// Consumes the durable result into its exact publication records.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        ObservationCandidate,
        Vec<CrucibleMeasurementReplayEvidence>,
        Option<Vec<FingerprintSample>>,
        Option<PreparedCrucibleFindingCandidate>,
    ) {
        (
            self.observation,
            self.measurement_replay_evidence,
            self.terminal_fingerprints,
            self.finding,
        )
    }
}

/// Failure to encode or authenticate a prepared semantic result.
#[derive(Debug, Error)]
pub enum PreparedSemanticResultCodecError {
    /// One nested campaign record was invalid.
    #[error(transparent)]
    Campaign(#[from] CampaignCodecError),
    /// Crucible replay or artifact validation rejected the closure.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// Crucible rejected a raw measurement replay leaf.
    #[error(transparent)]
    Measurement(#[from] CrucibleMeasurementError),
    /// The payload ended before one declared value was complete.
    #[error("prepared semantic result is truncated")]
    Truncated,
    /// Bytes remained after the one expected result.
    #[error("prepared semantic result contains trailing bytes")]
    TrailingBytes,
    /// The payload declares a noncurrent format version.
    #[error("prepared semantic result uses an unsupported version")]
    Version,
    /// The payload contains an unsupported discriminant.
    #[error("prepared semantic result contains an invalid tag")]
    InvalidTag,
    /// The payload or one declared collection exceeds its bound.
    #[error("prepared semantic result exceeds its bounded journal limit")]
    LimitExceeded,
    /// Re-encoding produced different bytes.
    #[error("prepared semantic result is not canonically encoded")]
    NonCanonical,
    /// Nested records do not form one exact result closure.
    #[error("prepared semantic result has an inconsistent {component}")]
    Inconsistent {
        /// Stable component label.
        component: &'static str,
    },
}
