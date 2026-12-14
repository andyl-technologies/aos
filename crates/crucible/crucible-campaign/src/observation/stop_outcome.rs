//! Canonical modeled stop outcomes and deterministic policy timeout precedence.

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{CampaignCodecError, CampaignHash, StopCondition};

use super::MAX_RECORD_BYTES;
use super::proof::{BoundedStopProof, ObservationStopProof};

const MAX_SCENARIO_FAILURE_REASONS: usize = 4096;
const MAX_SCENARIO_FAILURE_REASON_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCENARIO_FAILURE_REASONS_BYTES: usize = MAX_RECORD_BYTES;

/// Deterministic policy deadline that ended one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyTimeoutKind {
    /// The virtual-time deadline won, including a same-quantum tie.
    VirtualTime,
    /// The scheduler-quantum deadline won before virtual time.
    ExecutionQuanta,
}

impl Canonical for PolicyTimeoutKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::VirtualTime => 0,
            Self::ExecutionQuanta => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::VirtualTime),
            1 => Ok(Self::ExecutionQuanta),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "policy-timeout-kind",
                tag,
            }),
        }
    }
}

/// Canonical modeled reason that execution stopped.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StopOutcome {
    /// The attempt's exact requested semantic boundary was satisfied.
    Reached(StopCondition),
    /// The scenario reached a successful modeled terminal state.
    TerminalSuccess,
    /// A scenario-modeled timeout fired.
    ModeledTimeout(String),
    /// The guest reached a stable modeled crash class.
    GuestCrash(String),
    /// A named stable property assertion failed.
    AssertionFailure(String),
    /// Scenario actions declared failure with reasons in firing order.
    ScenarioFailure(Vec<String>),
    /// A newly completed quantum satisfied an authenticated observation condition.
    ObservationReached(Box<ObservationStopProof>),
    /// A primary boundary won before either campaign-policy deadline.
    BoundedPrimaryReached {
        /// Exact bounded attempt stop.
        stop: StopCondition,
        /// Executor-attested coordinates before both policy deadlines.
        proof: BoundedStopProof,
    },
    /// The primary stop's intrinsic quantum fallback fired before policy deadlines.
    BoundedPrimaryTimeout {
        /// Exact bounded attempt stop with a next-choice-or-quanta primary.
        stop: StopCondition,
        /// Executor-attested coordinates at the intrinsic fallback.
        proof: BoundedStopProof,
    },
    /// A campaign-policy deadline produced an authenticated campaign timeout.
    PolicyTimeout {
        /// Exact bounded attempt stop.
        stop: StopCondition,
        /// Winning deterministic deadline.
        kind: PolicyTimeoutKind,
        /// Executor-attested coordinates at the deadline.
        proof: BoundedStopProof,
    },
}

impl StopOutcome {
    pub(super) fn validate(&self) -> Result<(), CampaignCodecError> {
        match self {
            Self::Reached(StopCondition::Observation(_)) => Err(CampaignCodecError::InvalidValue {
                reason: "observation stop requires an authenticated reached proof",
            }),
            Self::Reached(StopCondition::Bounded { .. }) => Err(CampaignCodecError::InvalidValue {
                reason: "bounded stop requires a proof-bearing outcome",
            }),
            Self::Reached(stop) => stop.validate(),
            Self::BoundedPrimaryReached { stop, proof } => {
                if matches!(stop.primary(), StopCondition::Observation(_)) {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "bounded observation primary requires an authenticated proof",
                    });
                }
                if winning_policy_timeout(stop, *proof)?.is_some() {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "bounded primary reached at or after a policy deadline",
                    });
                }
                if matches!(
                    stop.primary(),
                    StopCondition::NextChoiceOrExecutionQuanta { execution_quanta }
                        if proof.completed_quanta() >= *execution_quanta
                ) {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "bounded next-choice primary reached at its intrinsic timeout",
                    });
                }
                Ok(())
            }
            Self::BoundedPrimaryTimeout { stop, proof } => {
                let StopCondition::NextChoiceOrExecutionQuanta { execution_quanta } =
                    stop.primary()
                else {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "bounded primary timeout has no intrinsic quantum fallback",
                    });
                };
                if proof.completed_quanta() != *execution_quanta
                    || winning_policy_timeout(stop, *proof)?.is_some()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "bounded primary timeout disagrees with intrinsic or policy deadline",
                    });
                }
                Ok(())
            }
            Self::PolicyTimeout { stop, kind, proof } => {
                if winning_policy_timeout(stop, *proof)? != Some(*kind) {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "policy timeout disagrees with bounded stop and precedence",
                    });
                }
                Ok(())
            }
            Self::ModeledTimeout(name) => validate_identifier(name, "timeout name is invalid"),
            Self::GuestCrash(class) => validate_identifier(class, "guest crash class is invalid"),
            Self::AssertionFailure(property) => {
                validate_identifier(property, "assertion property is invalid")
            }
            Self::ScenarioFailure(reasons) => validate_scenario_failure_reasons(reasons),
            Self::ObservationReached(proof) => proof.condition().validate(),
            Self::TerminalSuccess => Ok(()),
        }
    }

    /// Returns whether this outcome proves the attempt's requested stop.
    #[must_use]
    pub fn reaches(&self, requested: &StopCondition) -> bool {
        match (self, requested) {
            (Self::BoundedPrimaryReached { stop, proof }, requested) => {
                stop == requested
                    && winning_policy_timeout(stop, *proof) == Ok(None)
                    && !matches!(
                        stop.primary(),
                        StopCondition::NextChoiceOrExecutionQuanta { execution_quanta }
                            if proof.completed_quanta() >= *execution_quanta
                    )
            }
            (Self::Reached(actual), requested)
                if !matches!(
                    actual,
                    StopCondition::Observation(_) | StopCondition::Bounded { .. }
                ) =>
            {
                actual == requested
            }
            (Self::ObservationReached(proof), StopCondition::Observation(condition)) => {
                proof.condition() == condition
            }
            (Self::ObservationReached(proof), bounded @ StopCondition::Bounded { primary, .. }) => {
                matches!(primary.as_ref(), StopCondition::Observation(condition) if proof.condition() == condition)
                    && winning_policy_timeout(
                        bounded,
                        BoundedStopProof::new(
                            proof.boundary().frontier_picoseconds(),
                            proof.boundary().completed_quanta(),
                        ),
                    ) == Ok(None)
            }
            _ => false,
        }
    }

    /// Returns whether this outcome is structurally valid for one exact stop.
    ///
    /// A policy timeout validates its deadline and precedence but does not
    /// count as reaching a statistical or choice-producing primary boundary.
    #[must_use]
    pub fn authenticates_requested_stop(&self, requested: &StopCondition) -> bool {
        match self {
            Self::PolicyTimeout { stop, .. } | Self::BoundedPrimaryTimeout { stop, .. } => {
                stop == requested && self.validate().is_ok()
            }
            Self::Reached(_) | Self::ObservationReached(_) | Self::BoundedPrimaryReached { .. } => {
                self.reaches(requested)
            }
            _ => true,
        }
    }

    /// Returns whether a reached primary stop exposes a next-choice boundary.
    #[must_use]
    pub fn reached_next_choice(&self) -> bool {
        match self {
            Self::Reached(stop) | Self::BoundedPrimaryReached { stop, .. } => {
                stop.accepts_next_choice()
            }
            _ => false,
        }
    }
}

fn winning_policy_timeout(
    stop: &StopCondition,
    proof: BoundedStopProof,
) -> Result<Option<PolicyTimeoutKind>, CampaignCodecError> {
    let StopCondition::Bounded {
        virtual_time_picoseconds,
        execution_quanta,
        ..
    } = stop
    else {
        return Err(CampaignCodecError::InvalidValue {
            reason: "policy outcome does not name a bounded stop",
        });
    };
    stop.validate()?;
    if virtual_time_picoseconds.is_some_and(|bound| proof.frontier_picoseconds() >= bound) {
        return Ok(Some(PolicyTimeoutKind::VirtualTime));
    }
    if execution_quanta.is_some_and(|bound| proof.completed_quanta() >= bound) {
        return Ok(Some(PolicyTimeoutKind::ExecutionQuanta));
    }
    Ok(None)
}

impl Canonical for StopOutcome {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Reached(stop) => {
                encoder.u8(0);
                stop.encode(encoder);
            }
            Self::TerminalSuccess => encoder.u8(1),
            Self::ModeledTimeout(name) => {
                encoder.u8(2);
                name.encode(encoder);
            }
            Self::GuestCrash(class) => {
                encoder.u8(3);
                class.encode(encoder);
            }
            Self::AssertionFailure(property) => {
                encoder.u8(4);
                property.encode(encoder);
            }
            Self::ScenarioFailure(reasons) => {
                encoder.u8(5);
                reasons.encode(encoder);
            }
            Self::ObservationReached(proof) => {
                encoder.u8(6);
                proof.encode(encoder);
            }
            Self::BoundedPrimaryReached { stop, proof } => {
                encoder.u8(7);
                stop.encode(encoder);
                proof.encode(encoder);
            }
            Self::BoundedPrimaryTimeout { stop, proof } => {
                encoder.u8(9);
                stop.encode(encoder);
                proof.encode(encoder);
            }
            Self::PolicyTimeout { stop, kind, proof } => {
                encoder.u8(8);
                stop.encode(encoder);
                kind.encode(encoder);
                proof.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let outcome = match decoder.u8()? {
            0 => Self::Reached(StopCondition::decode(decoder)?),
            1 => Self::TerminalSuccess,
            2 => Self::ModeledTimeout(
                decoder.string_bounded(MAX_IDENTIFIER_BYTES, "timeout-name-bytes")?,
            ),
            3 => Self::GuestCrash(
                decoder.string_bounded(MAX_IDENTIFIER_BYTES, "guest-crash-class-bytes")?,
            ),
            4 => Self::AssertionFailure(
                decoder.string_bounded(MAX_IDENTIFIER_BYTES, "assertion-property-bytes")?,
            ),
            5 => Self::ScenarioFailure(decoder.sequence_bounded(
                MAX_SCENARIO_FAILURE_REASONS,
                "scenario-failure-reason-count",
                |decoder| {
                    decoder.string_bounded(
                        MAX_SCENARIO_FAILURE_REASON_BYTES,
                        "scenario-failure-reason-bytes",
                    )
                },
            )?),
            6 => Self::ObservationReached(Box::new(ObservationStopProof::decode(decoder)?)),
            7 => Self::BoundedPrimaryReached {
                stop: StopCondition::decode(decoder)?,
                proof: BoundedStopProof::decode(decoder)?,
            },
            8 => Self::PolicyTimeout {
                stop: StopCondition::decode(decoder)?,
                kind: PolicyTimeoutKind::decode(decoder)?,
                proof: BoundedStopProof::decode(decoder)?,
            },
            9 => Self::BoundedPrimaryTimeout {
                stop: StopCondition::decode(decoder)?,
                proof: BoundedStopProof::decode(decoder)?,
            },
            tag => {
                return Err(CampaignCodecError::UnknownTag {
                    kind: "stop-outcome",
                    tag,
                });
            }
        };
        outcome.validate()?;
        Ok(outcome)
    }
}

fn validate_scenario_failure_reasons(reasons: &[String]) -> Result<(), CampaignCodecError> {
    if reasons.is_empty() || reasons.len() > MAX_SCENARIO_FAILURE_REASONS {
        return Err(CampaignCodecError::LimitExceeded {
            limit: "scenario-failure-reason-count",
        });
    }
    let mut encoded_bytes = std::mem::size_of::<u64>();
    for reason in reasons {
        if reason.len() > MAX_SCENARIO_FAILURE_REASON_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "scenario-failure-reason-bytes",
            });
        }
        codec::validate_nfc(reason)?;
        encoded_bytes = encoded_bytes
            .checked_add(std::mem::size_of::<u64>())
            .and_then(|total| total.checked_add(reason.len()))
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "scenario-failure-reasons-bytes",
            })?;
        if encoded_bytes > MAX_SCENARIO_FAILURE_REASONS_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "scenario-failure-reasons-bytes",
            });
        }
    }
    Ok(())
}

pub(crate) fn scenario_failure_hash(reasons: &[String]) -> CampaignHash {
    let mut encoder = Encoder::new();
    encoder.sequence(reasons, |encoder, reason| reason.encode(encoder));
    CampaignHash::derive(
        "crucible.campaign.scenario-failure-reasons.v1",
        &encoder.finish(),
    )
}
