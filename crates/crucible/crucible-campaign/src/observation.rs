//! Canonical modeled outcomes and executor-produced evidence.
//!
//! Observation records bind one admitted semantic attempt to its exact child
//! configuration, stop outcome, measurements, property verdicts, coverage,
//! newly discovered choices, selections produced while continuing through
//! those choices, and an optional canonical resolved-effect trace. Operational
//! reservation, worker, retry, and host-timing data is deliberately absent.

use std::collections::BTreeSet;

use crucible_store::content_store::ContentId;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{
    AttemptId, BranchPathId, CampaignCodecError, ChoiceOpportunityId, ConfigurationArtifactId,
    ConfigurationId, CoverageProjectionId, MeasurementSetId, ObservationId, PropertyVerdictSetId,
    SelectionId,
};

mod measurements;
mod proof;
mod record;
mod stop_outcome;
mod verdicts;

pub use measurements::{MeasurementEvaluationPayload, MeasurementSet};
pub use proof::{
    AssertionViolationWitness, BoundedStopProof, ObservationEventLogProof,
    ObservationQuantumBoundary, ObservationStopProof, ObservationStopSatisfaction,
};
pub use record::{Observation, ObservationOutcome};
pub use stop_outcome::{PolicyTimeoutKind, StopOutcome};
pub use verdicts::{CoverageProjection, PropertyEvidence, PropertyVerdict, PropertyVerdictSet};

pub(crate) use stop_outcome::scenario_failure_hash;

const RECORD_SCHEMA_VERSION: u32 = 1;
const OBSERVATION_SCHEMA_VERSION: u32 = 14;
const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;
const MAX_EVIDENCE_OBJECTS: usize = 4096;
// The generic content envelope permits 65,536 children. Observation reserves
// seven roles for attempt, child, path, measurements, properties, coverage, and trace.
const MAX_ENVELOPE_CHILDREN: usize = 65_536;
const OBSERVATION_FIXED_CHILDREN: usize = 7;
pub(crate) const MAX_DISCOVERED_CHOICES: usize = MAX_ENVELOPE_CHILDREN - OBSERVATION_FIXED_CHILDREN;
