//! Authenticated observation-stop and policy-bounded stop proofs.

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{CampaignCodecError, CampaignHash, ConfigurationId, ObservationCondition};

use super::MAX_RECORD_BYTES;

/// Exact authenticated event-log position at an observation stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservationEventLogProof {
    prefix: CampaignHash,
    appended_segment: Option<CampaignHash>,
    bytes: u64,
    events: u64,
    digest: CampaignHash,
}

impl ObservationEventLogProof {
    /// Builds the exact scheduler offset and retained-prefix digest.
    #[must_use]
    pub const fn new(
        prefix: CampaignHash,
        appended_segment: Option<CampaignHash>,
        bytes: u64,
        events: u64,
        digest: CampaignHash,
    ) -> Self {
        Self {
            prefix,
            appended_segment,
            bytes,
            events,
            digest,
        }
    }

    /// Returns the shared prefix immediately before the appended segment.
    #[must_use]
    pub const fn prefix(self) -> CampaignHash {
        self.prefix
    }

    /// Returns the final segment appended after the parent checkpoint, if any.
    #[must_use]
    pub const fn appended_segment(self) -> Option<CampaignHash> {
        self.appended_segment
    }

    /// Returns the byte offset after the matching quantum.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.bytes
    }

    /// Returns the event count after the matching quantum.
    #[must_use]
    pub const fn events(self) -> u64 {
        self.events
    }

    /// Returns the digest of each retained entry through this offset.
    #[must_use]
    pub const fn digest(self) -> CampaignHash {
        self.digest
    }
}

impl Canonical for ObservationEventLogProof {
    fn encode(&self, encoder: &mut Encoder) {
        self.prefix.encode(encoder);
        self.appended_segment.encode(encoder);
        self.bytes.encode(encoder);
        self.events.encode(encoder);
        self.digest.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self::new(
            CampaignHash::decode(decoder)?,
            Option::<CampaignHash>::decode(decoder)?,
            u64::decode(decoder)?,
            u64::decode(decoder)?,
            CampaignHash::decode(decoder)?,
        ))
    }
}

/// Exact assertion-state event that satisfied an observation condition.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssertionViolationWitness {
    assertion: String,
    sequence: u64,
    entry: CampaignHash,
}

impl AssertionViolationWitness {
    /// Builds a witness from one named retained assertion-state event.
    ///
    /// # Errors
    ///
    /// Returns an error when the assertion identifier is invalid.
    pub fn new(
        assertion: impl Into<String>,
        sequence: u64,
        entry: CampaignHash,
    ) -> Result<Self, CampaignCodecError> {
        let assertion = assertion.into();
        validate_identifier(&assertion, "observation assertion witness is invalid")?;
        Ok(Self {
            assertion,
            sequence,
            entry,
        })
    }

    /// Returns the exact assertion identifier carried by the event.
    #[must_use]
    pub fn assertion(&self) -> &str {
        &self.assertion
    }

    /// Returns the exact scheduler event sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the exact event content hash.
    #[must_use]
    pub const fn entry(&self) -> CampaignHash {
        self.entry
    }
}

impl Canonical for AssertionViolationWitness {
    fn encode(&self, encoder: &mut Encoder) {
        self.assertion.encode(encoder);
        self.sequence.encode(encoder);
        self.entry.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            decoder.string_bounded(MAX_IDENTIFIER_BYTES, "observation-assertion-bytes")?,
            u64::decode(decoder)?,
            CampaignHash::decode(decoder)?,
        )
    }
}

/// Exact coordinates before and after the quantum that satisfied a stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservationQuantumBoundary {
    frontier_picoseconds: u64,
    start_completed_quanta: u64,
    completed_quanta: u64,
    start_events: u64,
}

impl ObservationQuantumBoundary {
    /// Builds one strictly advancing quantum boundary.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the completed coordinate is not
    /// exactly one greater than the coordinate recorded before the drive.
    pub fn new(
        frontier_picoseconds: u64,
        start_completed_quanta: u64,
        completed_quanta: u64,
        start_events: u64,
    ) -> Result<Self, CampaignCodecError> {
        if start_completed_quanta.checked_add(1) != Some(completed_quanta) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "observation stop quantum coordinate did not advance exactly once",
            });
        }
        Ok(Self {
            frontier_picoseconds,
            start_completed_quanta,
            completed_quanta,
            start_events,
        })
    }

    /// Returns the exact virtual-time frontier in picoseconds.
    #[must_use]
    pub const fn frontier_picoseconds(self) -> u64 {
        self.frontier_picoseconds
    }

    /// Returns the absolute quantum coordinate immediately before the drive.
    #[must_use]
    pub const fn start_completed_quanta(self) -> u64 {
        self.start_completed_quanta
    }

    /// Returns the absolute completed-quantum coordinate after the drive.
    #[must_use]
    pub const fn completed_quanta(self) -> u64 {
        self.completed_quanta
    }

    /// Returns the event count immediately before the matching quantum.
    #[must_use]
    pub const fn start_events(self) -> u64 {
        self.start_events
    }
}

impl Canonical for ObservationQuantumBoundary {
    fn encode(&self, encoder: &mut Encoder) {
        self.frontier_picoseconds.encode(encoder);
        self.start_completed_quanta.encode(encoder);
        self.completed_quanta.encode(encoder);
        self.start_events.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            u64::decode(decoder)?,
            u64::decode(decoder)?,
            u64::decode(decoder)?,
            u64::decode(decoder)?,
        )
    }
}

/// Authenticated clause that satisfied an observation stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservationStopSatisfaction {
    /// The matching quantum reported scheduler-owned quiescence.
    SchedulerQuiescent,
    /// The matching quantum emitted the requested assertion violation.
    AssertionViolationTransition,
    /// The matching quantum reached the authored absolute quantum bound.
    ExecutionQuanta,
}

impl Canonical for ObservationStopSatisfaction {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::SchedulerQuiescent => 0,
            Self::AssertionViolationTransition => 1,
            Self::ExecutionQuanta => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::SchedulerQuiescent),
            1 => Ok(Self::AssertionViolationTransition),
            2 => Ok(Self::ExecutionQuanta),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "observation-stop-satisfaction",
                tag,
            }),
        }
    }
}

/// Proof that one newly completed quantum satisfied an observation stop.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservationStopProof {
    condition: ObservationCondition,
    satisfaction: ObservationStopSatisfaction,
    child: ConfigurationId,
    boundary: ObservationQuantumBoundary,
    event_log: ObservationEventLogProof,
    assertion_witness: Option<AssertionViolationWitness>,
}

impl ObservationStopProof {
    /// Builds one structurally valid observation-stop proof.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the condition is invalid or its
    /// assertion witness is absent, unexpected, or outside the matching quantum.
    pub fn new(
        condition: ObservationCondition,
        satisfaction: ObservationStopSatisfaction,
        child: ConfigurationId,
        boundary: ObservationQuantumBoundary,
        event_log: ObservationEventLogProof,
        assertion_witness: Option<AssertionViolationWitness>,
    ) -> Result<Self, CampaignCodecError> {
        condition.validate()?;
        let witness_is_valid = match (&condition, satisfaction, assertion_witness.as_ref()) {
            (
                ObservationCondition::SchedulerQuiescent,
                ObservationStopSatisfaction::SchedulerQuiescent,
                None,
            ) => true,
            (
                ObservationCondition::AssertionViolationTransition(_),
                ObservationStopSatisfaction::AssertionViolationTransition,
                Some(witness),
            ) => {
                matches!(
                    &condition,
                    ObservationCondition::AssertionViolationTransition(assertion)
                        if witness.assertion() == assertion
                ) && witness.sequence() >= boundary.start_events()
                    && witness.sequence() < event_log.events()
            }
            (
                ObservationCondition::AnyAssertionViolationTransition,
                ObservationStopSatisfaction::AssertionViolationTransition,
                Some(witness),
            ) => {
                witness.sequence() >= boundary.start_events()
                    && witness.sequence() < event_log.events()
            }
            (
                ObservationCondition::SchedulerQuiescentOrExecutionQuanta { .. },
                ObservationStopSatisfaction::SchedulerQuiescent,
                None,
            ) => true,
            (
                ObservationCondition::SchedulerQuiescentOrExecutionQuanta { execution_quanta },
                ObservationStopSatisfaction::ExecutionQuanta,
                None,
            ) => boundary.completed_quanta() >= *execution_quanta,
            _ => false,
        };
        if boundary.start_events() > event_log.events() || !witness_is_valid {
            return Err(CampaignCodecError::InvalidValue {
                reason: "observation stop has an invalid assertion witness",
            });
        }
        Ok(Self {
            condition,
            satisfaction,
            child,
            boundary,
            event_log,
            assertion_witness,
        })
    }

    /// Returns the requested observation condition.
    #[must_use]
    pub const fn condition(&self) -> &ObservationCondition {
        &self.condition
    }

    /// Returns the exact clause satisfied by the matching quantum.
    #[must_use]
    pub const fn satisfaction(&self) -> ObservationStopSatisfaction {
        self.satisfaction
    }

    /// Returns the exact child configuration reached by the quantum.
    #[must_use]
    pub const fn child(&self) -> ConfigurationId {
        self.child
    }

    /// Returns the exact pre-drive and post-drive quantum boundary.
    #[must_use]
    pub const fn boundary(&self) -> ObservationQuantumBoundary {
        self.boundary
    }

    /// Returns the exact event-log offset and retained-prefix digest.
    #[must_use]
    pub const fn event_log(&self) -> ObservationEventLogProof {
        self.event_log
    }

    /// Returns the matching assertion event, when the condition requires one.
    #[must_use]
    pub fn assertion_witness(&self) -> Option<&AssertionViolationWitness> {
        self.assertion_witness.as_ref()
    }

    /// Returns strict canonical proof bytes for portable boundary records.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical proof bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, invalid, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "observation-stop-proof-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }
}

impl Canonical for ObservationStopProof {
    fn encode(&self, encoder: &mut Encoder) {
        self.condition.encode(encoder);
        self.satisfaction.encode(encoder);
        self.child.encode(encoder);
        self.boundary.encode(encoder);
        self.event_log.encode(encoder);
        self.assertion_witness.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            ObservationCondition::decode(decoder)?,
            ObservationStopSatisfaction::decode(decoder)?,
            ConfigurationId::decode(decoder)?,
            ObservationQuantumBoundary::decode(decoder)?,
            ObservationEventLogProof::decode(decoder)?,
            Option::<AssertionViolationWitness>::decode(decoder)?,
        )
    }
}

/// Executor-attested coordinates at one policy-bounded stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStopProof {
    frontier_picoseconds: u64,
    completed_quanta: u64,
}

impl BoundedStopProof {
    /// Records the exact scheduler frontier and absolute completed-quantum coordinate.
    #[must_use]
    pub const fn new(frontier_picoseconds: u64, completed_quanta: u64) -> Self {
        Self {
            frontier_picoseconds,
            completed_quanta,
        }
    }

    /// Returns the virtual-time frontier in picoseconds.
    #[must_use]
    pub const fn frontier_picoseconds(self) -> u64 {
        self.frontier_picoseconds
    }

    /// Returns the absolute completed-quantum coordinate.
    #[must_use]
    pub const fn completed_quanta(self) -> u64 {
        self.completed_quanta
    }
}

impl Canonical for BoundedStopProof {
    fn encode(&self, encoder: &mut Encoder) {
        self.frontier_picoseconds.encode(encoder);
        self.completed_quanta.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self::new(u64::decode(decoder)?, u64::decode(decoder)?))
    }
}
