//! Deterministic execution of validated signal programs.
//!
//! Evaluation is driven only by an explicit coordinate, scenario seed,
//! consumer identity, immutable normalized artifacts, and a recorded telemetry
//! snapshot. The evaluator never reads host time, ambient randomness, files, or
//! live device state. Mutable operator state and retained history are bounded
//! and can be encoded into a checkpoint without hidden process state.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::{Arc, RwLock};

use super::*;
use crate::model::{DagStore, DagStoreError};

mod codec;
mod error;
mod math;
mod operators;
mod provider;
mod runtime;
mod sampling;

use codec::*;
pub use error::SignalEvaluationError;
pub(super) use math::*;
pub use provider::{DagSignalArtifactProvider, OwnedDagSignalArtifactProvider};
pub(super) use sampling::map_trace_coordinate;
#[cfg(test)]
use sampling::{MappedTraceEntry, sample_mapped_entries};

/// Hard maximum event payload accepted by the evaluator.
pub const HARD_SIGNAL_EVENT_BYTES: usize = HARD_TRACE_VALUE_BYTES;
/// Hard maximum retained history entries across one evaluator.
pub const HARD_SIGNAL_HISTORY_ENTRIES: usize = 4_194_304;
/// Maximum serialized bytes retained for one signal node.
pub const HARD_SIGNAL_NODE_RUNTIME_BYTES: usize = 16_777_216;
/// Hard maximum delayed telemetry fields or pending emitted events.
pub const HARD_SIGNAL_BOUNDARY_ITEMS: usize = 262_144;
const EVALUATOR_CHECKPOINT_MAGIC: &[u8; 8] = b"CREVAL02";

/// Immutable canonical evaluator checkpoint bytes and content identity.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalEvaluatorCheckpoint {
    bytes: Vec<u8>,
    content: ContentHash,
}

impl SignalEvaluatorCheckpoint {
    /// Decodes and fully validates portable checkpoint bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when bytes are malformed,
    /// noncanonical, oversized, incomplete, or violate the supplied program's
    /// state and history contracts.
    pub fn decode(
        bytes: Vec<u8>,
        program: &SignalProgram,
        artifacts: &dyn SignalArtifactProvider,
        resource_limits: FaultResourceLimits,
    ) -> Result<Self, SignalEvaluationError> {
        let checkpoint = Self {
            content: ContentHash::from_bytes(&bytes),
            bytes,
        };
        let _ = SignalEvaluator::restore(program, artifacts, &checkpoint, resource_limits)?;
        Ok(checkpoint)
    }

    /// Returns the exact portable checkpoint bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the checkpoint content address.
    #[must_use]
    pub const fn content(&self) -> ContentHash {
        self.content
    }

    /// Validates the outer codec, evaluator version, content identity, and
    /// signal-program identity without restoring artifacts.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when any outer checkpoint contract
    /// differs or the checkpoint exceeds the hard byte ceiling.
    pub fn validate_for_program(
        &self,
        program: &SignalProgram,
        resource_limits: FaultResourceLimits,
    ) -> Result<(), SignalEvaluationError> {
        let bytes = u64::try_from(self.bytes.len()).map_err(|_| {
            SignalEvaluationError::PlanResourceLimit(FaultResourceLimitError::Representation {
                field: "fat_checkpoint_bytes",
                value: u64::MAX,
            })
        })?;
        resource_limits
            .reserve("fat_checkpoint_bytes", 0, bytes)
            .map_err(SignalEvaluationError::PlanResourceLimit)?;
        if ContentHash::from_bytes(&self.bytes) != self.content {
            return Err(SignalEvaluationError::CheckpointContentMismatch);
        }
        let mut reader = EvaluatorReader::new(&self.bytes);
        if reader.take(EVALUATOR_CHECKPOINT_MAGIC.len())? != EVALUATOR_CHECKPOINT_MAGIC
            || reader.u16()? != SIGNAL_EVALUATOR_VERSION
            || reader.hash()? != program.id()
        {
            return Err(SignalEvaluationError::CheckpointIdentityMismatch);
        }
        Ok(())
    }
}

/// A value produced by one node at one explicit coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvaluatedSignal {
    /// The node produced a typed value or event.
    Value(SignalValue),
    /// The node's explicit boundary or missing-data policy selected inactivity.
    Inactive,
}

impl EvaluatedSignal {
    pub(super) fn value(&self) -> Result<&SignalValue, SignalEvaluationError> {
        match self {
            Self::Value(value) => Ok(value),
            Self::Inactive => Err(SignalEvaluationError::InactiveInput),
        }
    }
}

/// Stable identity supplied for counter-keyed stochastic choices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalChoiceContext {
    /// Scenario-wide deterministic seed.
    pub scenario_seed: ContentHash,
    /// Binding, state node, or other stable consumer identity.
    pub consumer: FaultObjectId,
    /// Stable opportunity identity when evaluating an opportunity-keyed source.
    pub opportunity: Option<FaultOpportunity>,
    /// Monotone transition identity when evaluating a transition-keyed source.
    pub transition_sequence: Option<u64>,
}

/// One immutable evaluation request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalEvaluationRequest {
    /// Requested output node.
    pub output: SignalId,
    /// Exact coordinate in the output node's domain.
    pub coordinate: SignalCoordinate,
    /// Stable sequence among events at the same domain coordinate.
    pub same_coordinate_sequence: u64,
    /// Stochastic identity tuple.
    pub choice: SignalChoiceContext,
}

/// Typed lookup key for one-boundary-delayed telemetry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignalTelemetryKey {
    /// Producing adapter.
    pub adapter: SignalId,
    /// Concrete adapter target.
    pub target: SignalId,
    /// Registered telemetry field.
    pub field: SignalId,
}

/// Recorded values visible at the start of a deterministic boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalBoundarySnapshot {
    /// Canonically ordered delayed telemetry values.
    pub telemetry: BTreeMap<SignalTelemetryKey, SignalValue>,
}

/// One side-band event emitted by a stateful node transition.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatefulSignalEvent {
    /// Emitting node.
    pub node: SignalId,
    /// Declared event variant.
    pub variant: SignalId,
    /// Exact transition coordinate.
    pub coordinate: SignalCoordinate,
    /// Stable transition order at the coordinate.
    pub same_coordinate_sequence: u64,
}

/// Backend for immutable normalized source artifacts.
///
/// Implementations must validate content addresses and canonical codecs before
/// returning a value. The evaluator supplies the full closed source schema, so
/// implementations cannot reinterpret an unknown source kind.
pub trait SignalArtifactProvider: Send + Sync {
    /// Loads and validates one normalized integer inverse-CDF table.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when the content is absent, corrupt,
    /// or not a canonical inverse-CDF table.
    fn inverse_cdf_table(
        &self,
        content: &ContentHash,
    ) -> Result<InverseCdfTable, SignalEvaluationError>;

    /// Evaluates one trace, spatial, or calibrated transmitter source.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when the artifact is absent, corrupt,
    /// incompatible with the source declaration, or has no value under the
    /// declaration's explicit boundary policy.
    // crucible-lint: allow rust-allow -- artifact evaluation requires the complete typed node, coordinate, choice, input, and resource context.
    #[allow(
        clippy::too_many_arguments,
        reason = "artifact evaluation requires the complete typed node, coordinate, keyed choice, input, and resource context"
    )]
    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        source: &SignalSourceSpecification,
        coordinate: &SignalCoordinate,
        same_coordinate_sequence: u64,
        choice: &SignalChoiceContext,
        inputs: &[EvaluatedSignal],
        resource_limits: FaultResourceLimits,
    ) -> Result<EvaluatedSignal, SignalEvaluationError>;
}

/// Mutable, checkpointable execution state for one signal program.
pub struct SignalEvaluator<'a> {
    program: &'a SignalProgram,
    artifacts: &'a dyn SignalArtifactProvider,
    resource_limits: FaultResourceLimits,
    boundary: SignalBoundarySnapshot,
    state: BTreeMap<SignalId, EvaluatorNodeState>,
    state_coordinates: BTreeMap<SignalId, (SignalCoordinate, u64)>,
    history: BTreeMap<SignalId, VecDeque<HistoryEntry>>,
    history_limits: BTreeMap<SignalId, usize>,
    retained_history: usize,
    emitted_events: Vec<StatefulSignalEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HistoryEntry {
    coordinate: SignalCoordinate,
    same_coordinate_sequence: u64,
    output: EvaluatedSignal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EvaluatorNodeState {
    Hysteresis {
        value: bool,
        last_transition_ticks: u64,
    },
    Debounce {
        committed: SignalValue,
        candidate: Option<SignalValue>,
        candidate_since_ticks: Option<u64>,
    },
    Integrator {
        accumulator: SignalValue,
        pending: SignalValue,
        previous_input: Option<SignalValue>,
        last_ticks: Option<u64>,
    },
    LeakyIntegrator {
        accumulator: SignalValue,
        previous_input: Option<SignalValue>,
        last_ticks: Option<u64>,
    },
    FiniteStateMachine {
        state: SignalId,
        timers: BTreeMap<SignalId, u64>,
    },
    MarkovChain {
        state: SignalId,
        transition_sequence: u64,
    },
    BurstProcess {
        bad: bool,
        transition_sequence: u64,
    },
    Counter {
        count: u64,
    },
    QueueModel {
        backlog: u32,
        service_remainder: u64,
        last_ticks: Option<u64>,
    },
}

#[cfg(test)]
mod tests;
