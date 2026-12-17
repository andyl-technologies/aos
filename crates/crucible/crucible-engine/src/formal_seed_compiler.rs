//! Deterministic compiler turning formal-oracle [`AdversarialSeed`] event
//! prefixes into concrete [`MaterializedSearchPlan`] fault plans and
//! [`SeedChoiceChain`] branch matchers.
//!
//! Formal oracles advertise deterministic [`AdversarialSeed`] prefixes via
//! `{"op": "query", "field": "adversarial_seeds"}`. Each seed carries a list of
//! canonical `WorldObs` JSON objects (`"applied_fault_observed"`,
//! `"link_state_changed"`, `"disk_op_observed"`, `"net_frame_observed"`,
//! `"node_lifecycle_observed"`, `"guest_marker_observed"`, or explicit
//! `"choice_selection"`).
//!
//! [`compile_adversarial_seed`] validates every event fail-closed and emits:
//!
//! 1. An optional fixed-policy [`MaterializedSearchPlan`] containing concrete
//!    [`FaultBinding`]s inside a validated [`FaultSignalPlan`] whenever the seed
//!    specifies injectable network or storage faults.
//! 2. A [`SeedChoiceChain`] matching offered campaign branch selectables along
//!    the seed's intended choice sequence so formal-guided planners populate
//!    `explicit_seed_id` deterministically.
//!
//! # Wire Format Example
//!
//! ```json
//! {
//!   "seed_id": "spatial-pacing/handover-priority-contention",
//!   "target_invariant": "strict_priority_class0_first",
//!   "tags": ["beam_handoff", "priority_contention"],
//!   "events": [
//!     {"kind": "link_state_changed", "virtual_time_ticks": 10, "link_id": "sat-ground-0", "up": true, "rtt_us": 4000, "loss_ppm": 0},
//!     {"kind": "applied_fault_observed", "virtual_time_ticks": 25, "fault_id": "rain-fade-handover", "target": "sat-ground-0", "fault_kind": "loss", "active": true}
//!   ]
//! }
//! ```

use std::collections::BTreeSet;

use crucible_campaign::{AdversarialSeed, SeedChoiceChain, SeedChoiceStep};
use serde_json::Value;
use thiserror::Error;

use crate::model::{
    BindingError, BindingMapping, BindingObservabilityPolicy, BindingSampling, BindingSearchPolicy,
    ContentHash, EFFECT_SEMANTIC_VERSION, EffectLifetime, EffectRequest, EffectSpecification,
    FaultAdapter, FaultBinding, FaultContractError, FaultDirection, FaultObjectId, FaultOperation,
    FaultPhase, FaultResourceLimits, FaultSignalPlan, FaultSignalPlanError, MaterializedSearchPlan,
    NetworkAvailabilityState, NetworkEffectSpecification, NetworkInFlightPolicy,
    NetworkLossDecision, OperationSet, OpportunityFilter, PositiveU64, ProbabilityMillionths,
    ResolvedFaultTarget, ResolvedTargetSet, SampleObservation, SignalDomain, SignalId, SignalNode,
    SignalNodeKind, SignalProgram, SignalProgramError, SignalResourceLimits, SignalShape,
    SignalUnit, SignalValue, SignalValueType, StorageAvailabilityState, StorageEffectSpecification,
    StorageTransitionPolicy, TargetSelector,
};

/// Canonical domain separator for compiled adversarial seed provenance digests.
const SEED_MATERIALIZED_PLAN_DOMAIN: &str = "crucible.adversarial-seed-materialized-plan.v1";

/// Canonical domain separator for synthetic storage device identities derived
/// from seed node/device labels.
const SEED_BLOCK_DEVICE_DOMAIN: &str = "crucible.adversarial-seed-block-device.v1";

/// Maximum events admitted in a single [`AdversarialSeed`] to bound compilation work.
pub const MAX_ADVERSARIAL_SEED_EVENTS: usize = 1_024;

/// Fail-closed compilation error returned when an [`AdversarialSeed`] violates
/// the seed event schema or fault-plan admission contract.
#[derive(Debug, Error)]
pub enum FormalSeedCompileError {
    /// The seed's `seed_id` is empty or whitespace-only.
    #[error("adversarial seed has an empty seed_id")]
    EmptySeedId,
    /// The seed contains more than [`MAX_ADVERSARIAL_SEED_EVENTS`] events.
    #[error("adversarial seed `{seed_id}` has {count} events, exceeding limit {limit}")]
    TooManyEvents {
        /// Originating seed identifier.
        seed_id: String,
        /// Observed event count.
        count: usize,
        /// Configured static limit.
        limit: usize,
    },
    /// One event entry is not a JSON object or omits a required string field.
    #[error("adversarial seed `{seed_id}` event #{event_index} is invalid: {reason}")]
    InvalidEvent {
        /// Originating seed identifier.
        seed_id: String,
        /// Zero-based index into [`AdversarialSeed::events`].
        event_index: usize,
        /// Deterministic diagnostic explaining what failed validation.
        reason: String,
    },
    /// Fault contract parameter failed typed validation.
    #[error("adversarial seed `{seed_id}` failed fault contract validation: {source}")]
    Contract {
        /// Originating seed identifier.
        seed_id: String,
        /// Underlying typed contract error.
        #[source]
        source: FaultContractError,
    },
    /// Signal program construction failed validation.
    #[error("adversarial seed `{seed_id}` failed signal program construction: {source}")]
    Program {
        /// Originating seed identifier.
        seed_id: String,
        /// Underlying signal program error.
        #[source]
        source: SignalProgramError,
    },
    /// Fault binding construction failed validation.
    #[error("adversarial seed `{seed_id}` failed fault binding construction: {source}")]
    Binding {
        /// Originating seed identifier.
        seed_id: String,
        /// Underlying binding error.
        #[source]
        source: BindingError,
    },
    /// Fault signal plan construction failed validation.
    #[error("adversarial seed `{seed_id}` failed fault signal plan construction: {source}")]
    Plan {
        /// Originating seed identifier.
        seed_id: String,
        /// Underlying plan error.
        #[source]
        source: FaultSignalPlanError,
    },
}

/// Result of compiling one formal-oracle [`AdversarialSeed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledAdversarialSeed {
    /// Stable identifier matching [`AdversarialSeed::seed_id`].
    pub seed_id: String,
    /// Target safety invariant from [`AdversarialSeed::target_invariant`].
    pub target_invariant: String,
    /// Semantic tags carried forward from [`AdversarialSeed::tags`].
    pub tags: Vec<String>,
    /// Concrete fixed-policy [`MaterializedSearchPlan`] when the seed declared
    /// at least one injectable network or storage fault event.
    pub materialized_plan: Option<MaterializedSearchPlan>,
    /// Deterministic branch matcher chain steering formal-guided planners.
    pub choice_chain: SeedChoiceChain,
}

/// Pending concrete fault binding extracted from one seed event before the
/// single [`SignalProgram`] and [`FaultSignalPlan`] are finalized.
struct CompiledBindingSpec {
    binding_id: FaultObjectId,
    signal_id: SignalId,
    sampling: BindingSampling,
    target: ResolvedFaultTarget,
    phases: BTreeSet<FaultPhase>,
    effect: EffectRequest,
}

/// Compiles one [`AdversarialSeed`] into a deterministic
/// [`CompiledAdversarialSeed`] containing an optional concrete
/// [`MaterializedSearchPlan`] and a [`SeedChoiceChain`].
///
/// # Errors
///
/// Returns [`FormalSeedCompileError`] fail-closed if `seed.seed_id` is empty,
/// `seed.events` exceeds [`MAX_ADVERSARIAL_SEED_EVENTS`], any event is malformed
/// or declares an unrecognized `"kind"`, or any generated fault binding fails
/// engine admission validation.
pub fn compile_adversarial_seed(
    seed: &AdversarialSeed,
) -> Result<CompiledAdversarialSeed, FormalSeedCompileError> {
    let seed_id = seed.seed_id.trim();
    if seed_id.is_empty() {
        return Err(FormalSeedCompileError::EmptySeedId);
    }
    if seed.events.len() > MAX_ADVERSARIAL_SEED_EVENTS {
        return Err(FormalSeedCompileError::TooManyEvents {
            seed_id: seed_id.to_owned(),
            count: seed.events.len(),
            limit: MAX_ADVERSARIAL_SEED_EVENTS,
        });
    }

    let mut steps = Vec::new();
    let mut binding_specs = Vec::new();

    for (event_index, event) in seed.events.iter().enumerate() {
        compile_single_event(seed_id, event_index, event, &mut steps, &mut binding_specs)?;
    }

    let materialized_plan = if binding_specs.is_empty() {
        None
    } else {
        Some(build_materialized_plan(seed_id, binding_specs)?)
    };

    let choice_chain = SeedChoiceChain {
        seed_id: seed_id.to_owned(),
        target_invariant: seed.target_invariant.clone(),
        steps,
    };

    Ok(CompiledAdversarialSeed {
        seed_id: seed_id.to_owned(),
        target_invariant: seed.target_invariant.clone(),
        tags: seed.tags.clone(),
        materialized_plan,
        choice_chain,
    })
}

/// Compiles a slice of [`AdversarialSeed`]s in deterministic ascending `seed_id`
/// order, deduplicating duplicate `seed_id`s by keeping the first occurrence in
/// canonical order.
///
/// # Errors
///
/// Returns [`FormalSeedCompileError`] on the first invalid seed.
pub fn compile_adversarial_seeds(
    seeds: &[AdversarialSeed],
) -> Result<Vec<CompiledAdversarialSeed>, FormalSeedCompileError> {
    let mut ordered: Vec<&AdversarialSeed> = seeds.iter().collect();
    ordered.sort_by(|left, right| left.seed_id.cmp(&right.seed_id));

    let mut compiled = Vec::with_capacity(ordered.len());
    let mut seen_ids = BTreeSet::new();
    for seed in ordered {
        let entry = compile_adversarial_seed(seed)?;
        if seen_ids.insert(entry.seed_id.clone()) {
            compiled.push(entry);
        }
    }
    Ok(compiled)
}

fn compile_single_event(
    seed_id: &str,
    event_index: usize,
    event: &Value,
    steps: &mut Vec<SeedChoiceStep>,
    binding_specs: &mut Vec<CompiledBindingSpec>,
) -> Result<(), FormalSeedCompileError> {
    let obj = event
        .as_object()
        .ok_or_else(|| FormalSeedCompileError::InvalidEvent {
            seed_id: seed_id.to_owned(),
            event_index,
            reason: String::from("event must be a JSON object"),
        })?;
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| FormalSeedCompileError::InvalidEvent {
            seed_id: seed_id.to_owned(),
            event_index,
            reason: String::from("event missing non-empty string field `kind`"),
        })?;
    let virtual_time_ticks = obj.get("virtual_time_ticks").and_then(Value::as_u64);

    match kind {
        "applied_fault_observed" | "applied_fault" => {
            compile_applied_fault_event(
                seed_id,
                event_index,
                obj,
                virtual_time_ticks,
                steps,
                binding_specs,
            )?;
        }
        "link_state_changed" | "link_state_change" => {
            compile_link_state_event(
                seed_id,
                event_index,
                obj,
                virtual_time_ticks,
                steps,
                binding_specs,
            )?;
        }
        "disk_op_observed" | "disk_op" => {
            compile_disk_op_event(
                seed_id,
                event_index,
                obj,
                virtual_time_ticks,
                steps,
                binding_specs,
            )?;
        }
        "net_frame_observed" | "net_frame" => {
            let link_id = optional_str(obj, "link_id").unwrap_or_default();
            let action = optional_str(obj, "action").unwrap_or("emit");
            steps.push(SeedChoiceStep {
                depth: None,
                decision_kind: String::from("net_frame"),
                binding_or_node: link_id.to_owned(),
                candidate_value: action.to_owned(),
                virtual_time_ticks,
            });
        }
        "guest_marker_observed" | "guest_marker" => {
            let node_id = optional_str(obj, "node_id").unwrap_or_default();
            let tag = required_str(seed_id, event_index, obj, "tag")?;
            steps.push(SeedChoiceStep {
                depth: None,
                decision_kind: String::from("guest_marker"),
                binding_or_node: node_id.to_owned(),
                candidate_value: tag.to_owned(),
                virtual_time_ticks,
            });
        }
        "node_lifecycle_observed" | "node_lifecycle" => {
            let node_id = optional_str(obj, "node_id").unwrap_or_default();
            let phase = optional_str(obj, "phase")
                .or_else(|| optional_str(obj, "state"))
                .unwrap_or("running");
            steps.push(SeedChoiceStep {
                depth: None,
                decision_kind: String::from("node_lifecycle"),
                binding_or_node: node_id.to_owned(),
                candidate_value: phase.to_owned(),
                virtual_time_ticks,
            });
        }
        "guest_syscall_observed" | "guest_syscall" => {
            let node_id = optional_str(obj, "node_id").unwrap_or_default();
            let syscall_name = required_str(seed_id, event_index, obj, "syscall_name")?;
            steps.push(SeedChoiceStep {
                depth: None,
                decision_kind: String::from("guest_syscall"),
                binding_or_node: node_id.to_owned(),
                candidate_value: syscall_name.to_owned(),
                virtual_time_ticks,
            });
        }
        "net_stream_event_observed" | "net_stream_event" => {
            let link_id = optional_str(obj, "link_id").unwrap_or_default();
            let event_kind = required_str(seed_id, event_index, obj, "event_kind")?;
            steps.push(SeedChoiceStep {
                depth: None,
                decision_kind: String::from("net_stream"),
                binding_or_node: link_id.to_owned(),
                candidate_value: event_kind.to_owned(),
                virtual_time_ticks,
            });
        }
        "memory_safety_observed" | "memory_safety" => {
            let node_id = optional_str(obj, "node_id").unwrap_or_default();
            let violation_kind = required_str(seed_id, event_index, obj, "violation_kind")?;
            steps.push(SeedChoiceStep {
                depth: None,
                decision_kind: String::from("memory_safety"),
                binding_or_node: node_id.to_owned(),
                candidate_value: violation_kind.to_owned(),
                virtual_time_ticks,
            });
        }
        "choice_selection" => {
            let decision_kind = optional_str(obj, "decision_kind").unwrap_or("choice_selection");
            let binding_or_node = optional_str(obj, "binding_or_node").unwrap_or_default();
            let candidate_value = required_str(seed_id, event_index, obj, "candidate_value")?;
            let depth = obj.get("depth").and_then(Value::as_u64);
            steps.push(SeedChoiceStep {
                depth,
                decision_kind: decision_kind.to_owned(),
                binding_or_node: binding_or_node.to_owned(),
                candidate_value: candidate_value.to_owned(),
                virtual_time_ticks,
            });
        }
        other => {
            return Err(FormalSeedCompileError::InvalidEvent {
                seed_id: seed_id.to_owned(),
                event_index,
                reason: format!("unsupported adversarial seed event kind `{other}`"),
            });
        }
    }

    Ok(())
}

fn compile_applied_fault_event(
    seed_id: &str,
    event_index: usize,
    obj: &serde_json::Map<String, Value>,
    virtual_time_ticks: Option<u64>,
    steps: &mut Vec<SeedChoiceStep>,
    binding_specs: &mut Vec<CompiledBindingSpec>,
) -> Result<(), FormalSeedCompileError> {
    let fault_id = optional_str(obj, "fault_id").unwrap_or("seed-fault");
    let target_name = required_str(seed_id, event_index, obj, "target")?;
    let fault_kind = required_str(seed_id, event_index, obj, "fault_kind")?;
    let active = obj.get("active").and_then(Value::as_bool).unwrap_or(true);

    steps.push(SeedChoiceStep {
        depth: None,
        decision_kind: String::from("fault_injection"),
        binding_or_node: fault_id.to_owned(),
        candidate_value: if active {
            String::from("true")
        } else {
            String::from("false")
        },
        virtual_time_ticks,
    });

    if !active {
        return Ok(());
    }

    let normalized_kind = fault_kind.to_ascii_lowercase();
    let binding_id = sanitize_fault_object_id(seed_id, &format!("seed-{event_index}-{fault_id}"))?;
    let signal_id = sanitize_signal_id(seed_id, &format!("sig_{event_index}"))?;

    match normalized_kind.as_str() {
        "loss" | "packet_loss" | "drop" | "frame_loss" | "rain_fade" => {
            let segment = sanitize_fault_object_id(seed_id, target_name)?;
            let loss_ppm = obj.get("loss_ppm").and_then(Value::as_u64);
            let spec = if let Some(ppm) = loss_ppm
                && ppm > 0
                && ppm <= 1_000_000
            {
                let prob = ProbabilityMillionths::new(u32::try_from(ppm).unwrap_or(1_000_000))
                    .map_err(|source| FormalSeedCompileError::Contract {
                        seed_id: seed_id.to_owned(),
                        source,
                    })?;
                NetworkEffectSpecification::FrameLoss {
                    probability: Some(prob),
                    outcome: None,
                }
            } else {
                NetworkEffectSpecification::FrameLoss {
                    probability: None,
                    outcome: Some(NetworkLossDecision::Drop),
                }
            };
            let effect = EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Opportunity,
                EffectSpecification::Network(spec),
            )
            .map_err(|source| FormalSeedCompileError::Contract {
                seed_id: seed_id.to_owned(),
                source,
            })?;
            binding_specs.push(CompiledBindingSpec {
                binding_id,
                signal_id,
                sampling: BindingSampling::AtOpportunity,
                target: ResolvedFaultTarget::NetworkSegment {
                    segment,
                    direction: FaultDirection::AToB,
                },
                phases: BTreeSet::from([FaultPhase::Resolve]),
                effect,
            });
        }
        "blackout" | "partition" | "link_down" | "down" | "attenuation" => {
            let segment = sanitize_fault_object_id(seed_id, target_name)?;
            let effect = EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    state: NetworkAvailabilityState::Down,
                    queued_policy: NetworkInFlightPolicy::Drop,
                    in_flight_policy: NetworkInFlightPolicy::Drop,
                }),
            )
            .map_err(|source| FormalSeedCompileError::Contract {
                seed_id: seed_id.to_owned(),
                source,
            })?;
            binding_specs.push(CompiledBindingSpec {
                binding_id,
                signal_id,
                sampling: BindingSampling::AtBoundary,
                target: ResolvedFaultTarget::NetworkSegment {
                    segment,
                    direction: FaultDirection::AToB,
                },
                phases: BTreeSet::from([FaultPhase::Admit]),
                effect,
            });
        }
        "delay" | "latency" | "propagation_delay" => {
            let segment = sanitize_fault_object_id(seed_id, target_name)?;
            let delay_nanos = obj
                .get("delay_nanos")
                .and_then(Value::as_u64)
                .filter(|value| *value > 0)
                .unwrap_or(1_000_000);
            let delay = PositiveU64::new("delay_nanos", delay_nanos).map_err(|source| {
                FormalSeedCompileError::Contract {
                    seed_id: seed_id.to_owned(),
                    source,
                }
            })?;
            let effect = EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
                    delay_nanos: Some(delay),
                    distance_velocity_lookup: None,
                }),
            )
            .map_err(|source| FormalSeedCompileError::Contract {
                seed_id: seed_id.to_owned(),
                source,
            })?;
            binding_specs.push(CompiledBindingSpec {
                binding_id,
                signal_id,
                sampling: BindingSampling::AtBoundary,
                target: ResolvedFaultTarget::NetworkSegment {
                    segment,
                    direction: FaultDirection::AToB,
                },
                phases: BTreeSet::from([FaultPhase::Resolve]),
                effect,
            });
        }
        "disk_offline" | "storage_offline" | "power_loss" => {
            let device =
                ContentHash::from_canonical_material(SEED_BLOCK_DEVICE_DOMAIN, target_name);
            let effect = EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Storage(StorageEffectSpecification::Availability {
                    state: StorageAvailabilityState::Offline,
                    reconnect_policy: StorageTransitionPolicy::Fail,
                }),
            )
            .map_err(|source| FormalSeedCompileError::Contract {
                seed_id: seed_id.to_owned(),
                source,
            })?;
            binding_specs.push(CompiledBindingSpec {
                binding_id,
                signal_id,
                sampling: BindingSampling::AtBoundary,
                target: ResolvedFaultTarget::BlockDevice { device },
                phases: BTreeSet::from([FaultPhase::Admit]),
                effect,
            });
        }
        other => {
            return Err(FormalSeedCompileError::InvalidEvent {
                seed_id: seed_id.to_owned(),
                event_index,
                reason: format!("unsupported applied fault kind `{other}`"),
            });
        }
    }

    Ok(())
}

fn compile_link_state_event(
    seed_id: &str,
    event_index: usize,
    obj: &serde_json::Map<String, Value>,
    virtual_time_ticks: Option<u64>,
    steps: &mut Vec<SeedChoiceStep>,
    binding_specs: &mut Vec<CompiledBindingSpec>,
) -> Result<(), FormalSeedCompileError> {
    let link_id = required_str(seed_id, event_index, obj, "link_id")?;
    let up = obj.get("up").and_then(Value::as_bool).unwrap_or(true);
    let loss_ppm = obj.get("loss_ppm").and_then(Value::as_u64).unwrap_or(0);
    let rtt_us = obj.get("rtt_us").and_then(Value::as_u64).unwrap_or(0);
    let beam_id = optional_str(obj, "beam_id").unwrap_or_default();

    let candidate_value = if !up {
        String::from("down")
    } else if loss_ppm > 0 {
        String::from("loss")
    } else if !beam_id.is_empty() {
        beam_id.to_owned()
    } else {
        String::from("up")
    };
    steps.push(SeedChoiceStep {
        depth: None,
        decision_kind: String::from("link_state"),
        binding_or_node: link_id.to_owned(),
        candidate_value,
        virtual_time_ticks,
    });

    let segment = sanitize_fault_object_id(seed_id, link_id)?;

    if !up {
        let binding_id = sanitize_fault_object_id(seed_id, &format!("seed-{event_index}-down"))?;
        let signal_id = sanitize_signal_id(seed_id, &format!("sig_{event_index}_down"))?;
        let effect = EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Persistent,
            EffectSpecification::Network(NetworkEffectSpecification::Availability {
                state: NetworkAvailabilityState::Down,
                queued_policy: NetworkInFlightPolicy::Drop,
                in_flight_policy: NetworkInFlightPolicy::Drop,
            }),
        )
        .map_err(|source| FormalSeedCompileError::Contract {
            seed_id: seed_id.to_owned(),
            source,
        })?;
        binding_specs.push(CompiledBindingSpec {
            binding_id,
            signal_id,
            sampling: BindingSampling::AtBoundary,
            target: ResolvedFaultTarget::NetworkSegment {
                segment,
                direction: FaultDirection::AToB,
            },
            phases: BTreeSet::from([FaultPhase::Admit]),
            effect,
        });
        return Ok(());
    }

    if loss_ppm > 0 {
        let ppm_u32 = u32::try_from(loss_ppm.min(1_000_000)).unwrap_or(1_000_000);
        let prob = ProbabilityMillionths::new(ppm_u32).map_err(|source| {
            FormalSeedCompileError::Contract {
                seed_id: seed_id.to_owned(),
                source,
            }
        })?;
        let binding_id = sanitize_fault_object_id(seed_id, &format!("seed-{event_index}-loss"))?;
        let signal_id = sanitize_signal_id(seed_id, &format!("sig_{event_index}_loss"))?;
        let effect = EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Opportunity,
            EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                probability: Some(prob),
                outcome: None,
            }),
        )
        .map_err(|source| FormalSeedCompileError::Contract {
            seed_id: seed_id.to_owned(),
            source,
        })?;
        binding_specs.push(CompiledBindingSpec {
            binding_id,
            signal_id,
            sampling: BindingSampling::AtOpportunity,
            target: ResolvedFaultTarget::NetworkSegment {
                segment: segment.clone(),
                direction: FaultDirection::AToB,
            },
            phases: BTreeSet::from([FaultPhase::Resolve]),
            effect,
        });
    }

    if rtt_us > 0 {
        let delay_nanos = rtt_us.saturating_mul(1_000).max(1);
        let delay = PositiveU64::new("delay_nanos", delay_nanos).map_err(|source| {
            FormalSeedCompileError::Contract {
                seed_id: seed_id.to_owned(),
                source,
            }
        })?;
        let binding_id = sanitize_fault_object_id(seed_id, &format!("seed-{event_index}-rtt"))?;
        let signal_id = sanitize_signal_id(seed_id, &format!("sig_{event_index}_rtt"))?;
        let effect = EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Persistent,
            EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
                delay_nanos: Some(delay),
                distance_velocity_lookup: None,
            }),
        )
        .map_err(|source| FormalSeedCompileError::Contract {
            seed_id: seed_id.to_owned(),
            source,
        })?;
        binding_specs.push(CompiledBindingSpec {
            binding_id,
            signal_id,
            sampling: BindingSampling::AtBoundary,
            target: ResolvedFaultTarget::NetworkSegment {
                segment,
                direction: FaultDirection::AToB,
            },
            phases: BTreeSet::from([FaultPhase::Resolve]),
            effect,
        });
    }

    Ok(())
}

fn compile_disk_op_event(
    seed_id: &str,
    event_index: usize,
    obj: &serde_json::Map<String, Value>,
    virtual_time_ticks: Option<u64>,
    steps: &mut Vec<SeedChoiceStep>,
    binding_specs: &mut Vec<CompiledBindingSpec>,
) -> Result<(), FormalSeedCompileError> {
    let node_id = optional_str(obj, "node_id").unwrap_or("node-0");
    let op_kind = optional_str(obj, "op_kind")
        .or_else(|| optional_str(obj, "op"))
        .unwrap_or("write");

    steps.push(SeedChoiceStep {
        depth: None,
        decision_kind: String::from("storage_op"),
        binding_or_node: node_id.to_owned(),
        candidate_value: op_kind.to_owned(),
        virtual_time_ticks,
    });

    if matches!(
        op_kind.to_ascii_lowercase().as_str(),
        "power_loss" | "offline" | "disconnect"
    ) {
        let device = ContentHash::from_canonical_material(SEED_BLOCK_DEVICE_DOMAIN, node_id);
        let binding_id = sanitize_fault_object_id(seed_id, &format!("seed-{event_index}-disk"))?;
        let signal_id = sanitize_signal_id(seed_id, &format!("sig_{event_index}_disk"))?;
        let effect = EffectRequest::new(
            EFFECT_SEMANTIC_VERSION,
            EffectLifetime::Persistent,
            EffectSpecification::Storage(StorageEffectSpecification::Availability {
                state: StorageAvailabilityState::Offline,
                reconnect_policy: StorageTransitionPolicy::Fail,
            }),
        )
        .map_err(|source| FormalSeedCompileError::Contract {
            seed_id: seed_id.to_owned(),
            source,
        })?;
        binding_specs.push(CompiledBindingSpec {
            binding_id,
            signal_id,
            sampling: BindingSampling::AtBoundary,
            target: ResolvedFaultTarget::BlockDevice { device },
            phases: BTreeSet::from([FaultPhase::Admit]),
            effect,
        });
    }

    Ok(())
}

fn build_materialized_plan(
    seed_id: &str,
    binding_specs: Vec<CompiledBindingSpec>,
) -> Result<MaterializedSearchPlan, FormalSeedCompileError> {
    let mut nodes = Vec::with_capacity(binding_specs.len());
    let mut outputs = Vec::with_capacity(binding_specs.len());
    for spec in &binding_specs {
        let (shape, value) = if spec.effect.lifetime() == EffectLifetime::Opportunity {
            let ppm = match spec.effect.specification() {
                EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                    probability: Some(prob),
                    ..
                }) => prob.get(),
                _ => 1_000_000,
            };
            let shape = SignalShape::new(
                SignalValueType::ProbabilityMillionths,
                SignalUnit::ProbabilityMillionths,
                0,
            )
            .map_err(|source| FormalSeedCompileError::Program {
                seed_id: seed_id.to_owned(),
                source,
            })?;
            (shape, SignalValue::ProbabilityMillionths(ppm))
        } else {
            let shape = SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
                .map_err(|source| FormalSeedCompileError::Program {
                    seed_id: seed_id.to_owned(),
                    source,
                })?;
            (shape, SignalValue::Bool(true))
        };
        nodes.push(SignalNode {
            id: spec.signal_id.clone(),
            domain: SignalDomain::VirtualTime,
            output: shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant { value },
        });
        outputs.push(spec.signal_id.clone());
    }

    let program =
        SignalProgram::new(nodes, outputs, SignalResourceLimits::default()).map_err(|source| {
            FormalSeedCompileError::Program {
                seed_id: seed_id.to_owned(),
                source,
            }
        })?;

    let mut bindings = Vec::with_capacity(binding_specs.len());
    for spec in binding_specs {
        let target_set = ResolvedTargetSet::new(vec![spec.target], false).map_err(|source| {
            FormalSeedCompileError::Binding {
                seed_id: seed_id.to_owned(),
                source,
            }
        })?;
        let (mapping, opportunity_filter) = if spec.effect.lifetime() == EffectLifetime::Opportunity
        {
            let operations =
                OperationSet::new(vec![FaultOperation::NetworkTransmit]).map_err(|source| {
                    FormalSeedCompileError::Contract {
                        seed_id: seed_id.to_owned(),
                        source,
                    }
                })?;
            (
                BindingMapping::Hazard,
                Some(OpportunityFilter {
                    adapter: FaultAdapter::Network,
                    operations,
                    phases: spec.phases.clone(),
                    target_kinds: BTreeSet::new(),
                }),
            )
        } else {
            (BindingMapping::ActiveWhenTrue { invert: false }, None)
        };
        let binding = FaultBinding::new(
            spec.binding_id,
            vec![spec.signal_id],
            spec.sampling,
            mapping,
            TargetSelector::Exact(target_set),
            spec.phases,
            spec.effect,
            opportunity_filter,
            BindingSearchPolicy::Fixed,
            BindingObservabilityPolicy {
                samples: SampleObservation::ChangesAndEffects,
                record_inactive_opportunities: false,
                retain_mapped_values: false,
            },
            &program,
        )
        .map_err(|source| FormalSeedCompileError::Binding {
            seed_id: seed_id.to_owned(),
            source,
        })?;
        bindings.push(binding);
    }

    let plan = FaultSignalPlan::new(vec![program], bindings, FaultResourceLimits::default())
        .map_err(|source| FormalSeedCompileError::Plan {
            seed_id: seed_id.to_owned(),
            source,
        })?;
    let provenance = ContentHash::from_canonical_material(
        SEED_MATERIALIZED_PLAN_DOMAIN,
        &format!("seed_id={seed_id}\nplan={}", plan.id().to_hex()),
    );

    Ok(MaterializedSearchPlan {
        plan,
        cases: Vec::new(),
        provenance,
        artifacts: Vec::new(),
    })
}

fn optional_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn required_str<'a>(
    seed_id: &str,
    event_index: usize,
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, FormalSeedCompileError> {
    optional_str(obj, key).ok_or_else(|| FormalSeedCompileError::InvalidEvent {
        seed_id: seed_id.to_owned(),
        event_index,
        reason: format!("event missing non-empty string field `{key}`"),
    })
}

fn canonicalize_kebab_id(raw: &str, fallback_prefix: &str) -> String {
    let mut sanitized = String::with_capacity(raw.len().min(60));
    let mut prev_hyphen = false;
    for ch in raw.chars() {
        if sanitized.len() >= 60 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            sanitized.push(ch.to_ascii_lowercase());
            prev_hyphen = false;
        } else if !prev_hyphen && !sanitized.is_empty() {
            sanitized.push('-');
            prev_hyphen = true;
        }
    }
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        format!("{fallback_prefix}-0")
    } else if !trimmed.as_bytes()[0].is_ascii_lowercase() {
        format!("{fallback_prefix}-{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

fn sanitize_fault_object_id(
    seed_id: &str,
    raw: &str,
) -> Result<FaultObjectId, FormalSeedCompileError> {
    let candidate = canonicalize_kebab_id(raw, "f");
    FaultObjectId::parse(&candidate).map_err(|source| FormalSeedCompileError::Contract {
        seed_id: seed_id.to_owned(),
        source,
    })
}

fn sanitize_signal_id(seed_id: &str, raw: &str) -> Result<SignalId, FormalSeedCompileError> {
    let candidate = canonicalize_kebab_id(raw, "sig");
    SignalId::parse(&candidate).map_err(|source| FormalSeedCompileError::Program {
        seed_id: seed_id.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use crucible_campaign::{AdversarialSeed, ChoiceValue, SeedChoiceChain};
    use serde_json::json;

    use super::*;

    #[test]
    fn compiles_network_and_storage_seed_events_into_materialized_plan_and_choice_chain() {
        let seed = AdversarialSeed {
            seed_id: String::from("spatial-pacing/handover-priority-contention"),
            target_invariant: String::from("strict_priority_class0_first"),
            tags: vec![
                String::from("beam_handoff"),
                String::from("priority_contention"),
            ],
            events: vec![
                json!({
                    "kind": "link_state_changed",
                    "virtual_time_ticks": 10,
                    "link_id": "sat-ground-0",
                    "up": true,
                    "bandwidth_bps": 2_000_000,
                    "rtt_us": 4_000,
                    "loss_ppm": 25_000,
                    "beam_id": "beam-a"
                }),
                json!({
                    "kind": "guest_marker_observed",
                    "virtual_time_ticks": 20,
                    "node_id": "sat-tx",
                    "tag": "enqueue_high",
                    "value": 10
                }),
                json!({
                    "kind": "applied_fault_observed",
                    "virtual_time_ticks": 25,
                    "fault_id": "rain-fade-handover",
                    "target": "sat-ground-0",
                    "fault_kind": "loss",
                    "active": true
                }),
                json!({
                    "kind": "disk_op_observed",
                    "virtual_time_ticks": 30,
                    "node_id": "ground-rx",
                    "op_kind": "power_loss",
                    "lba": 0,
                    "len_bytes": 4096,
                    "epoch": 1
                }),
            ],
        };

        let compiled = compile_adversarial_seed(&seed).expect("seed compiles cleanly");
        assert_eq!(compiled.seed_id, seed.seed_id);
        assert_eq!(compiled.choice_chain.steps.len(), 4);

        let plan = compiled
            .materialized_plan
            .as_ref()
            .expect("fault events produce a concrete MaterializedSearchPlan");
        assert_eq!(plan.plan.programs().len(), 1);
        // rtt_us + loss_ppm + applied_fault(loss) + disk_op(power_loss) = 4 concrete fixed bindings.
        assert_eq!(plan.plan.bindings().len(), 4);
        assert!(
            plan.plan
                .bindings()
                .iter()
                .all(|binding| matches!(binding.search(), BindingSearchPolicy::Fixed))
        );

        // Compiling twice yields bit-identical provenance and plan ID.
        let compiled_again = compile_adversarial_seed(&seed).expect("deterministic recompile");
        assert_eq!(compiled, compiled_again);
        assert_eq!(
            plan.provenance,
            compiled_again.materialized_plan.expect("plan").provenance
        );

        // SeedChoiceChain deterministically matches a `ChoiceValue::Boolean(true)` branch
        // (`applied_fault_observed` active=true) and populates explicit_seed_id.
        let matched = SeedChoiceChain::match_first_seed_id(
            &[compiled.choice_chain],
            Some(1),
            &ChoiceValue::Boolean(true),
            "bp:src:1",
        );
        assert_eq!(matched.as_deref(), Some(seed.seed_id.as_str()));
    }

    #[test]
    fn compile_adversarial_seeds_is_order_independent_and_deduplicates() {
        let seed_a = AdversarialSeed {
            seed_id: String::from("alpha/seed"),
            target_invariant: String::from("inv_a"),
            tags: Vec::new(),
            events: vec![json!({
                "kind": "choice_selection",
                "depth": 1,
                "decision_kind": "fault_injection",
                "binding_or_node": "link-0",
                "candidate_value": "true"
            })],
        };
        let seed_b = AdversarialSeed {
            seed_id: String::from("beta/seed"),
            target_invariant: String::from("inv_b"),
            tags: Vec::new(),
            events: vec![json!({
                "kind": "choice_selection",
                "depth": 2,
                "decision_kind": "fault_injection",
                "binding_or_node": "link-1",
                "candidate_value": "false"
            })],
        };

        let ab = compile_adversarial_seeds(&[seed_a.clone(), seed_b.clone()]).expect("ab");
        let ba = compile_adversarial_seeds(&[seed_b, seed_a.clone(), seed_a]).expect("ba");
        assert_eq!(ab, ba);
        assert_eq!(ab.len(), 2);
        assert_eq!(ab[0].seed_id, "alpha/seed");
        assert_eq!(ab[1].seed_id, "beta/seed");

        let chains: Vec<SeedChoiceChain> = ab.into_iter().map(|c| c.choice_chain).collect();
        assert_eq!(
            SeedChoiceChain::match_first_seed_id(
                &chains,
                Some(1),
                &ChoiceValue::Boolean(true),
                "bp:src:1",
            )
            .as_deref(),
            Some("alpha/seed")
        );
        assert_eq!(
            SeedChoiceChain::match_first_seed_id(
                &chains,
                Some(2),
                &ChoiceValue::Boolean(false),
                "bp:src:1",
            )
            .as_deref(),
            Some("beta/seed")
        );
        assert_eq!(
            SeedChoiceChain::match_first_seed_id(
                &chains,
                Some(1),
                &ChoiceValue::Boolean(false),
                "bp:src:1",
            ),
            None
        );
    }

    #[test]
    fn fails_closed_on_empty_seed_id_and_malformed_or_unknown_events() {
        let empty = AdversarialSeed::default();
        assert!(matches!(
            compile_adversarial_seed(&empty),
            Err(FormalSeedCompileError::EmptySeedId)
        ));

        let non_object = AdversarialSeed {
            seed_id: String::from("bad/non-object"),
            target_invariant: String::from("inv"),
            tags: Vec::new(),
            events: vec![json!(42)],
        };
        assert!(matches!(
            compile_adversarial_seed(&non_object),
            Err(FormalSeedCompileError::InvalidEvent { event_index: 0, .. })
        ));

        let unknown_kind = AdversarialSeed {
            seed_id: String::from("bad/unknown-kind"),
            target_invariant: String::from("inv"),
            tags: Vec::new(),
            events: vec![json!({"kind": "not_a_real_event"})],
        };
        assert!(matches!(
            compile_adversarial_seed(&unknown_kind),
            Err(FormalSeedCompileError::InvalidEvent { event_index: 0, .. })
        ));

        let unknown_fault = AdversarialSeed {
            seed_id: String::from("bad/unknown-fault"),
            target_invariant: String::from("inv"),
            tags: Vec::new(),
            events: vec![json!({
                "kind": "applied_fault_observed",
                "target": "link-0",
                "fault_kind": "cosmic_ray_magic",
                "active": true
            })],
        };
        assert!(matches!(
            compile_adversarial_seed(&unknown_fault),
            Err(FormalSeedCompileError::InvalidEvent { event_index: 0, .. })
        ));
    }
}
