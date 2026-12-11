//! Deterministic signal evaluation error taxonomy.

use super::*;

/// Deterministic signal evaluation failure.
#[derive(Debug)]
pub enum SignalEvaluationError {
    /// Requested output is not exported by the program.
    NotExported(SignalId),
    /// A validated program unexpectedly omitted a referenced node.
    MissingNode(SignalId),
    /// Evaluation coordinate and node domain differ.
    DomainMismatch {
        /// Rejected node.
        node: SignalId,
        /// Declared domain.
        expected: SignalDomain,
        /// Supplied domain.
        actual: SignalDomain,
    },
    /// A required input explicitly evaluated inactive.
    InactiveInput,
    /// A produced value contradicted the node's static output shape.
    OutputShapeMismatch(SignalId),
    /// Required delayed telemetry was absent from the boundary snapshot.
    MissingTelemetry {
        /// Adapter identity.
        adapter: SignalId,
        /// Target identity.
        target: SignalId,
        /// Field identity.
        field: SignalId,
    },
    /// A stochastic source required an opportunity identity.
    OpportunityIdentityRequired,
    /// A stochastic source required a transition identity.
    TransitionIdentityRequired,
    /// Opportunity identity did not match the declared transition opportunity.
    OpportunityKindMismatch,
    /// Normalized sampler table identity or parameters differ from the source.
    SamplerContractMismatch(SignalId),
    /// A source coordinate preceded its epoch.
    CoordinateBeforeEpoch,
    /// Coordinates did not share a compatible scalar domain and identity.
    IncompatibleCoordinates,
    /// Operation requires virtual-time coordinates.
    VirtualTimeRequired,
    /// Evaluation was requested outside an explicit source extent.
    OutsideSourceExtent,
    /// Repeat behavior had no positive source extent.
    InvalidRepeatExtent,
    /// Period or interpolation span was zero or invalid.
    InvalidPeriod,
    /// Checked arithmetic overflowed or a value exceeded its declared range.
    ArithmeticOverflow,
    /// Division by zero was requested.
    DivisionByZero,
    /// Runtime values contradicted a validated type contract.
    TypeMismatch,
    /// Closed enum mapping omitted the supplied variant.
    UnmappedEnum,
    /// Operator schema and runtime dispatch differed.
    InvalidOperator,
    /// Required past state was not retained.
    HistoryUnavailable,
    /// Evaluation attempted to move mutable state backward.
    NonMonotoneEvaluation,
    /// Repeating the same coordinate produced a different value.
    NonDeterministicRepeat,
    /// A compiled evaluator resource ceiling was exceeded.
    ResourceLimit,
    /// A scenario-owned evaluator resource reservation was rejected.
    PlanResourceLimit(FaultResourceLimitError),
    /// A stateful operator needed more authored catch-up steps than permitted.
    CatchUpLimitExceeded {
        /// Number of cadence transitions required at this evaluation.
        requested: u64,
        /// Authored per-evaluation ceiling.
        maximum: u32,
    },
    /// Counter-key stream could not produce a rejection-sampled value.
    KeyStreamExhausted,
    /// Distance metric is outside the closed evaluator vocabulary.
    UnknownMetric(SignalId),
    /// Orientation convention is outside the closed evaluator vocabulary.
    UnknownOrientationConvention(SignalId),
    /// A spatial sampling input was not a registered field source.
    SpatialFieldRequired(SignalId),
    /// Artifact bytes did not match the requested content address.
    ArtifactContentMismatch(ContentHash),
    /// Provider was asked to evaluate a non-artifact source.
    ArtifactSourceRequired(SignalId),
    /// Trace manifest did not retain the source's required raw provenance.
    TraceProvenanceMismatch,
    /// Requested trace channel was absent.
    MissingTraceChannel(SignalId),
    /// Trace channel shape contradicted the signal declaration.
    TraceShapeMismatch(SignalId),
    /// Trace event/sample channel and request coordinate disagreed.
    TraceEventCoordinateMismatch,
    /// Trace chunk bytes contradicted their manifest reference.
    TraceChunkMismatch(ContentHash),
    /// Trace-to-simulation mapping collapsed or reordered coordinates.
    NonMonotoneTraceMapping,
    /// Requested trace sample was absent or invalid under its policy.
    TraceSampleMissing,
    /// Trace quality channel rejected the requested sample.
    TraceQualityRejected,
    /// Interpolation attempted to cross an explicit discontinuity.
    TraceDiscontinuity,
    /// A spatial source was evaluated without a spatial coordinate.
    SpatialCoordinateRequired,
    /// Spatial source and request coordinate frames differ.
    SpatialFrameMismatch,
    /// Seeded-field distribution or its exact parameters are invalid.
    InvalidSpatialDistribution,
    /// Normalized spatial artifact failed codec or geometry validation.
    SpatialArtifact(SpatialArtifactError),
    /// Spatial artifact kind, identity, shape, or authored parameters differ.
    SpatialArtifactMismatch(SignalId),
    /// Tiled manifest referenced a non-grid artifact.
    SpatialTileKind,
    /// Tiled manifest bounds contradicted the referenced grid.
    SpatialTileBounds,
    /// Spatial coordinate was outside the source's defined extent.
    SpatialOutsideExtent,
    /// Dense spatial index was outside its validated value array.
    SpatialArtifactIndex,
    /// Zone boundary rule is outside the closed vocabulary.
    UnknownSpatialBoundary(SignalId),
    /// Zone overlap rule is outside the closed vocabulary.
    UnknownZoneOverlap(SignalId),
    /// Mutable state was absent for a stateful node.
    MissingState(SignalId),
    /// Mutable state variant contradicted the node specification.
    StateVariantMismatch,
    /// Current finite-state-machine state was invalid.
    InvalidState,
    /// Markov probability selection failed despite validated row totals.
    InvalidProbabilityRow,
    /// Finite-state machine had no transition under an error policy.
    UnmatchedStateMachineEvent {
        /// Current state.
        state: SignalId,
        /// Input event.
        event: SignalId,
    },
    /// Bounded queue overflowed under the error policy.
    QueueOverflow,
    /// Queue overflow policy was outside the closed vocabulary.
    UnknownQueueOverflow(SignalId),
    /// One node's encoded mutable state exceeds its authored byte bound.
    StateBoundExceeded {
        /// Stateful node.
        node: SignalId,
        /// Encoded bytes.
        actual: usize,
        /// Authored maximum.
        declared: u64,
    },
    /// Evaluator checkpoint exceeds a count or byte ceiling.
    CheckpointLimit,
    /// Checkpoint bytes do not match their content address.
    CheckpointContentMismatch,
    /// Checkpoint version or signal-program identity differs.
    CheckpointIdentityMismatch,
    /// Checkpoint binary framing, ordering, or tags are malformed.
    MalformedCheckpoint,
    /// Decoded checkpoint does not reproduce the supplied bytes.
    NonCanonicalCheckpoint,
    /// Checkpoint omits required mutable state.
    IncompleteCheckpoint,
    /// Checkpoint retained history for a node with no declared consumer bound.
    UnexpectedHistory(SignalId),
    /// Nested signal-program contract failed.
    Program(SignalProgramError),
    /// Immutable artifact store failed.
    Store(DagStoreError),
    /// Normalized trace failed validation.
    Trace(TraceError),
    /// Normalized inverse-CDF table failed validation.
    Sampler(InverseCdfTableError),
}

impl fmt::Display for SignalEvaluationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "signal evaluation failed: {self:?}")
    }
}

impl Error for SignalEvaluationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Program(error) => Some(error),
            Self::Store(error) => Some(error),
            Self::Trace(error) => Some(error),
            Self::Sampler(error) => Some(error),
            Self::SpatialArtifact(error) => Some(error),
            Self::PlanResourceLimit(error) => Some(error),
            _ => None,
        }
    }
}
