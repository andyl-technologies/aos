//! Production checkpoint, replay, resource, and host-adapter tests.

use super::test_support::*;
use super::*;

#[path = "runtime_tests/recovery_tests.rs"]
mod recovery_tests;

fn pending_qemu_observation() -> FaultObservation {
    FaultObservation {
        semantic_version: crucible_engine::model::FAULT_RUNTIME_STATE_VERSION,
        kind: FaultObservationKind::EffectApplied,
        coordinate: FaultCoordinate {
            virtual_ticks: 7,
            retired_instructions: Some(11),
        },
        binding: Some(object_id("node-fault")),
        target: Some(ResolvedFaultTarget::Node {
            node: object_id("node-a"),
        }),
        opportunity: Some(ContentHash::from_bytes(b"node-opportunity")),
        evidence: ContentHash::from_bytes(b"qemu-evidence"),
    }
}

fn availability_plan(
    target: &ResolvedFaultTarget,
    phase: FaultPhase,
    state: NetworkAvailabilityState,
    queued_policy: NetworkInFlightPolicy,
    in_flight_policy: NetworkInFlightPolicy,
) -> FaultSignalPlan {
    let output = signal_id("network-down");
    let program = crucible_engine::model::SignalProgram::new(
        vec![SignalNode {
            id: output.clone(),
            domain: SignalDomain::VirtualTime,
            output: SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
                .unwrap_or_else(|error| panic!("test signal shape should be valid: {error}")),
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::Bool(true),
            },
        }],
        vec![output],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("test signal program should be valid: {error}"));
    let targets = ResolvedTargetSet::new(vec![target.clone()], false)
        .unwrap_or_else(|error| panic!("test target set should be valid: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::Availability {
            state,
            queued_policy,
            in_flight_policy,
        }),
    )
    .unwrap_or_else(|error| panic!("test effect should be valid: {error}"));
    let binding = FaultBinding::new(
        object_id("network-down-binding"),
        program.exported_outputs().to_vec(),
        BindingSampling::AtBoundary,
        BindingMapping::ActiveWhenTrue { invert: false },
        TargetSelector::Exact(targets),
        [phase].into_iter().collect(),
        effect,
        None,
        BindingSearchPolicy::Fixed,
        BindingObservabilityPolicy {
            samples: SampleObservation::ChangesAndEffects,
            record_inactive_opportunities: false,
            retain_mapped_values: true,
        },
        &program,
    )
    .unwrap_or_else(|error| panic!("test binding should be valid: {error}"));
    FaultSignalPlan::new(vec![program], vec![binding], FaultResourceLimits::default())
        .unwrap_or_else(|error| panic!("test plan should be valid: {error}"))
}

fn finite_search_plan(target: &ResolvedFaultTarget) -> FaultSignalPlan {
    let output = signal_id("network-delay");
    let program = crucible_engine::model::SignalProgram::new(
        vec![SignalNode {
            id: output.clone(),
            domain: SignalDomain::VirtualTime,
            output: SignalShape::new(SignalValueType::U64, SignalUnit::VirtualNanoseconds, 0)
                .unwrap_or_else(|error| panic!("test signal shape should be valid: {error}")),
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::U64(5),
            },
        }],
        vec![output],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("test signal program should be valid: {error}"));
    let targets = ResolvedTargetSet::new(vec![target.clone()], false)
        .unwrap_or_else(|error| panic!("test target set should be valid: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
            delay_nanos: Some(
                PositiveU64::new("delay_nanos", 1)
                    .unwrap_or_else(|error| panic!("test delay should be valid: {error}")),
            ),
            distance_velocity_lookup: None,
        }),
    )
    .unwrap_or_else(|error| panic!("test effect should be valid: {error}"));
    let binding = FaultBinding::new(
        object_id("network-delay-binding"),
        program.exported_outputs().to_vec(),
        BindingSampling::AtBoundary,
        BindingMapping::PiecewiseParameter {
            parameter: crucible_engine::model::MappedEffectParameter::DurationNanos,
            points: vec![
                crucible_engine::model::BindingMapPoint {
                    input: SignalValue::U64(0),
                    output: SignalValue::DurationNanos(10),
                },
                crucible_engine::model::BindingMapPoint {
                    input: SignalValue::U64(10),
                    output: SignalValue::DurationNanos(30),
                },
            ],
            rounding: crucible_engine::model::SignalRounding::NearestTiesToEven,
            overflow: crucible_engine::model::SignalOverflow::Error,
        },
        TargetSelector::Exact(targets),
        [FaultPhase::Resolve].into_iter().collect(),
        effect,
        None,
        BindingSearchPolicy::BranchParameter {
            parameter: crucible_engine::model::MappedEffectParameter::DurationNanos,
            candidates: vec![
                SignalValue::DurationNanos(10),
                SignalValue::DurationNanos(20),
            ],
        },
        BindingObservabilityPolicy {
            samples: SampleObservation::ChangesAndEffects,
            record_inactive_opportunities: false,
            retain_mapped_values: true,
        },
        &program,
    )
    .unwrap_or_else(|error| panic!("test binding should be valid: {error}"));
    FaultSignalPlan::new(vec![program], vec![binding], FaultResourceLimits::default())
        .unwrap_or_else(|error| panic!("test plan should be valid: {error}"))
}

#[test]
fn production_search_choices_must_cross_scheduler_boundary_before_checkpoint() {
    let target = ResolvedFaultTarget::NetworkSegment {
        segment: object_id("segment-a"),
        direction: FaultDirection::AToB,
    };
    let plan = finite_search_plan(&target);
    let replay_plan = plan.clone();
    let mut nodes = QemuNodeSet::new();
    let mut runtime = ProductionFaultRuntime::new(
        plan,
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"production-search-choice"),
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("search runtime should initialize: {error}"));

    let evaluation = runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("search boundary should evaluate: {error}"));
    assert_eq!(evaluation.search_choices.len(), 1);
    assert!(matches!(
        runtime.checkpoint(&mut nodes),
        Err(ProductionFaultRuntimeError::PendingSearchChoices)
    ));

    let pending = runtime.drain_search_choices();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].1, evaluation.search_choices);
    runtime
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("drained search choice should checkpoint: {error}"));

    let choice = evaluation.search_choices[0].clone();
    let decision =
        choice.override_decisions(ContentHash::from_bytes(b"campaign-parent"))[1].clone();
    let (_, expected) = SearchOverride::from_override_decision(&decision)
        .unwrap_or_else(|| panic!("canonical fixture decision should decode"));
    let mut replay = ProductionFaultRuntime::new_with_search_overrides(
        replay_plan,
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"production-search-choice"),
        test_host_manifests(),
        &nodes,
        BTreeMap::from([(choice.id, expected.clone())]),
    )
    .unwrap_or_else(|error| panic!("search replay runtime should initialize: {error}"));
    assert!(!replay.search_override_consumed(choice.id, &expected));
    replay
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("search replay boundary should evaluate: {error}"));
    assert!(replay.search_override_consumed(choice.id, &expected));
}

#[test]
fn production_fault_runtime_splices_future_overrides_on_restored_checkpoint() {
    let target = ResolvedFaultTarget::NetworkSegment {
        segment: object_id("segment-future-splice"),
        direction: FaultDirection::AToB,
    };
    let plan = finite_search_plan(&target);
    let seed = ContentHash::from_bytes(b"production-future-splice");
    let mut nodes = QemuNodeSet::new();

    // Discover choice at t = 0 and t = 10.
    let mut discovery = ProductionFaultRuntime::new(
        plan.clone(),
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("discovery runtime: {error}"));
    let eval_0 = discovery
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("discovery t=0: {error}"));
    let _ = discovery.drain_search_choices();
    let decision_0 =
        eval_0.search_choices[0].override_decisions(ContentHash::from_bytes(b"p0"))[1].clone();
    let (id_0, ov_0) = SearchOverride::from_override_decision(&decision_0)
        .unwrap_or_else(|| panic!("decision 0 should decode"));

    let mut discover_10 = ProductionFaultRuntime::new_with_search_overrides(
        plan.clone(),
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
        BTreeMap::from([(id_0, ov_0.clone())]),
    )
    .unwrap_or_else(|error| panic!("discovery 10 runtime: {error}"));
    discover_10
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("discover 10 at t=0: {error}"));
    let _ = discover_10.drain_search_choices();
    let checkpoint_at_0 = discover_10
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("checkpoint at t=0: {error}"));
    let eval_10 = discover_10
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 10,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("discover 10 at t=10: {error}"));
    let _ = discover_10.drain_search_choices();
    let decision_10 =
        eval_10.search_choices[0].override_decisions(ContentHash::from_bytes(b"p10"))[0].clone();
    let (id_10, ov_10) = SearchOverride::from_override_decision(&decision_10)
        .unwrap_or_else(|| panic!("decision 10 should decode"));

    // Restore at t = 0 and splice future override for t = 10.
    let mut restored = ProductionFaultRuntime::restore(
        plan.clone(),
        Some(Arc::new(NoArtifacts)),
        seed,
        checkpoint_at_0,
        test_host_manifests(),
        &mut nodes,
    )
    .unwrap_or_else(|error| panic!("restore at t=0: {error}"));
    assert_eq!(
        restored.consumed_search_overrides(),
        BTreeMap::from([(id_0, ov_0.clone())])
    );
    restored
        .install_future_search_overrides([
            crucible_engine::model::FutureSearchOverride::at_frontier(id_10, ov_10.clone(), 10),
        ])
        .unwrap_or_else(|error| panic!("splice future override: {error}"));
    restored
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 10,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("restored t=10: {error}"));
    let _ = restored.drain_search_choices();
    restored
        .verify_search_overrides_consumed()
        .unwrap_or_else(|error| panic!("restored overrides consumed: {error}"));
    let restored_final = restored
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("restored final checkpoint: {error}"));

    // Cold genesis run with both overrides.
    let mut cold = ProductionFaultRuntime::new_with_search_overrides(
        plan,
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
        BTreeMap::from([(id_0, ov_0), (id_10, ov_10.clone())]),
    )
    .unwrap_or_else(|error| panic!("cold runtime: {error}"));
    for tick in [0, 10] {
        cold.evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: tick,
                retired_instructions: None,
            },
            0,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("cold t={tick}: {error}"));
        let _ = cold.drain_search_choices();
    }
    cold.verify_search_overrides_consumed()
        .unwrap_or_else(|error| panic!("cold overrides consumed: {error}"));
    let cold_final = cold
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("cold final checkpoint: {error}"));

    assert_eq!(restored_final.id(), cold_final.id());

    // Inert empty plan rejects non-empty future overrides fail-closed.
    let empty_plan = FaultSignalPlan::new(Vec::new(), Vec::new(), FaultResourceLimits::default())
        .unwrap_or_else(|error| panic!("empty plan: {error}"));
    let mut inert = ProductionFaultRuntime::new(
        empty_plan,
        None,
        SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("inert runtime: {error}"));
    assert!(inert.install_future_search_overrides([]).is_ok());
    assert!(
        inert
            .install_future_search_overrides([
                crucible_engine::model::FutureSearchOverride::at_frontier(id_10, ov_10, 10)
            ])
            .is_err()
    );
}

#[test]
fn empty_plan_checkpoint_preserves_custom_resource_identity() {
    let mut limits = FaultResourceLimits::default();
    limits.event_records -= 1;
    let plan = FaultSignalPlan::new(Vec::new(), Vec::new(), limits)
        .unwrap_or_else(|error| panic!("custom empty plan should be valid: {error}"));
    let mut nodes = QemuNodeSet::new();
    let seed = ContentHash::from_bytes(b"custom-empty-plan");
    let runtime = ProductionFaultRuntime::new(
        plan.clone(),
        None,
        SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("empty runtime should initialize: {error}"));
    let checkpoint = runtime
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("empty checkpoint should encode: {error}"));
    ProductionFaultRuntime::restore(
        plan,
        None,
        seed,
        checkpoint,
        test_host_manifests(),
        &mut nodes,
    )
    .unwrap_or_else(|error| panic!("custom empty checkpoint should restore: {error}"));
}

#[test]
fn production_checkpoint_preserves_runtime_resource_limit_coordinates() {
    let target = ResolvedFaultTarget::NetworkSegment {
        segment: object_id("resource-limit-segment"),
        direction: FaultDirection::AToB,
    };
    let plan = availability_plan(
        &target,
        FaultPhase::Admit,
        NetworkAvailabilityState::Down,
        NetworkInFlightPolicy::Drop,
        NetworkInFlightPolicy::Drop,
    );
    let mut nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        plan,
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"runtime-resource-limit"),
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("resource-limit runtime should initialize: {error}"));
    let checkpoint = runtime
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("resource-limit checkpoint should capture: {error}"));

    assert!(matches!(
        checkpoint.to_canonical_bytes_with_limit(1),
        Err(ProductionFaultRuntimeCheckpointCodecError::ResourceLimit {
            field: "fat_checkpoint_bytes",
            configured: 1,
            hard: 68_719_476_736,
            ..
        })
    ));
}

#[test]
fn external_event_reservation_is_charged_before_boundary_apply() {
    let plan = FaultSignalPlan::new(Vec::new(), Vec::new(), FaultResourceLimits::default())
        .unwrap_or_else(|error| panic!("empty reservation plan should be valid: {error}"));
    let limits = plan.resource_limits();
    let mut nodes = QemuNodeSet::new();
    let mut runtime = ProductionFaultRuntime::new(
        plan,
        None,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"external-event-reservation"),
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("reservation runtime should initialize: {error}"));
    let action = lifecycle_action(NodeLifecycleTransition::Reset, NodeBootPolicy::Immediate);
    let identity = action.id();
    runtime
        .qemu_issued_actions
        .try_insert(identity, action)
        .unwrap_or_else(|error| panic!("test action should enter the issued ledger: {error}"));
    runtime
        .qemu_action_commits
        .try_insert(
            identity,
            CommittedQemuActionEvidence {
                command_sequence: 1,
                command_kind: crucible_qemu_shmem::FaultCommandKind::NodeLifecycle as u16,
                before_hash: [1; 32],
                after_hash: [2; 32],
            },
        )
        .unwrap_or_else(|error| panic!("test action should enter the commit ledger: {error}"));

    let error = runtime
        .evaluate_boundary_with_event_reservation(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut nodes,
            limits.event_records - 1,
            0,
        )
        .err()
        .unwrap_or_else(|| panic!("external reservation should leave no action-record capacity"));
    assert!(matches!(
        error,
        ProductionFaultRuntimeError::ResourceLimit(FaultResourceLimitError::Exceeded {
            field: "event_records",
            current,
            requested,
            configured,
            hard,
        }) if current == limits.event_records - 1
            && requested == 2
            && configured == limits.event_records
            && hard == FaultResourceLimits::compiled_maximum().event_records
    ));
    assert_eq!(runtime.qemu_issued_actions.len(), 1);
    assert_eq!(runtime.qemu_action_commits.len(), 1);
}

#[test]
fn production_availability_survives_checkpoint_restore() {
    let target = ResolvedFaultTarget::NetworkSegment {
        segment: object_id("segment-left-right"),
        direction: FaultDirection::AToB,
    };
    let plan = availability_plan(
        &target,
        FaultPhase::Admit,
        NetworkAvailabilityState::Down,
        NetworkInFlightPolicy::Drop,
        NetworkInFlightPolicy::Drop,
    );
    let artifacts: Arc<dyn SignalArtifactProvider> = Arc::new(NoArtifacts);
    let mut nodes = QemuNodeSet::new();
    let seed = ContentHash::from_bytes(b"production-availability-test");
    let coordinate = FaultCoordinate {
        virtual_ticks: 17,
        retired_instructions: None,
    };
    let mut runtime = ProductionFaultRuntime::new(
        plan.clone(),
        Some(Arc::clone(&artifacts)),
        SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("production plan should be admitted: {error}"));

    let evaluation = runtime
        .evaluate_boundary(coordinate, 0, &mut nodes)
        .unwrap_or_else(|error| panic!("availability boundary should execute: {error}"));
    assert_eq!(evaluation.actions.len(), 1);
    let action = runtime
        .host_state()
        .matching(&target, FaultPhase::Admit)
        .next()
        .unwrap_or_else(|| panic!("availability action should be committed"));
    assert!(matches!(
        action.effect.specification(),
        EffectSpecification::Network(NetworkEffectSpecification::Availability {
            state: NetworkAvailabilityState::Down,
            ..
        })
    ));

    let checkpoint = runtime
        .checkpoint(&mut nodes)
        .unwrap_or_else(|error| panic!("production checkpoint should succeed: {error}"));
    let restored = ProductionFaultRuntime::restore(
        plan,
        Some(artifacts),
        seed,
        checkpoint,
        test_host_manifests(),
        &mut nodes,
    )
    .unwrap_or_else(|error| panic!("production checkpoint should restore: {error}"));
    assert_eq!(
        restored
            .host_state()
            .matching(&target, FaultPhase::Admit)
            .count(),
        1
    );
}

#[test]
fn production_admits_every_availability_target_phase_state_and_policy() {
    let targets = [
        ResolvedFaultTarget::NetworkInterface {
            endpoint: object_id("endpoint-a"),
            interface: object_id("interface-a"),
        },
        ResolvedFaultTarget::NetworkSegment {
            segment: object_id("segment-left-right"),
            direction: FaultDirection::AToB,
        },
        ResolvedFaultTarget::NetworkMedium {
            medium: object_id("medium-a"),
            resource: object_id("channel-a"),
        },
        ResolvedFaultTarget::NetworkQueue {
            owner: object_id("forwarder-a"),
            queue: object_id("queue-a"),
        },
        ResolvedFaultTarget::NetworkForwarder {
            forwarder: object_id("forwarder-a"),
        },
        ResolvedFaultTarget::NetworkPath {
            path_version: object_id("path-v1"),
            direction: FaultDirection::AToB,
        },
        ResolvedFaultTarget::NetworkAttachment {
            endpoint: object_id("endpoint-a"),
            interface: object_id("interface-a"),
            attachment: object_id("attachment-a"),
        },
        ResolvedFaultTarget::NetworkContact {
            plan: object_id("contact-plan-a"),
            endpoint_a: object_id("endpoint-a"),
            endpoint_b: object_id("endpoint-b"),
            contact: object_id("contact-a"),
        },
    ];
    let nodes = QemuNodeSet::new();
    for target in targets {
        for phase in [FaultPhase::Admit, FaultPhase::Resolve] {
            for state in [
                NetworkAvailabilityState::Up,
                NetworkAvailabilityState::Down,
                NetworkAvailabilityState::ReceiveOnly,
                NetworkAvailabilityState::TransmitOnly,
            ] {
                for queued in [
                    NetworkInFlightPolicy::Preserve,
                    NetworkInFlightPolicy::Reevaluate,
                    NetworkInFlightPolicy::Drop,
                    NetworkInFlightPolicy::TypedError,
                ] {
                    for in_flight in [
                        NetworkInFlightPolicy::Preserve,
                        NetworkInFlightPolicy::Reevaluate,
                        NetworkInFlightPolicy::Drop,
                        NetworkInFlightPolicy::TypedError,
                    ] {
                        let result = ProductionFaultRuntime::new(
                            availability_plan(&target, phase, state, queued, in_flight),
                            Some(Arc::new(NoArtifacts)),
                            SignalBoundarySnapshot::default(),
                            ContentHash::from_bytes(b"availability-admission-matrix"),
                            test_host_manifests(),
                            &nodes,
                        );
                        assert!(
                            result.is_ok(),
                            "target {:?}, phase {phase:?}, state {state:?}, policy pair {queued:?}/{in_flight:?}",
                            target.kind()
                        );
                    }
                }
            }
        }
    }
}
