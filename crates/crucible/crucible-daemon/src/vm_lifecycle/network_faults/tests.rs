//! Tests for production network-fault runtime behavior.

use std::error::Error;
use std::sync::Arc;

use super::*;
use crucible_engine::model::{FaultReplayMode, ResolvedEffectTrace, ResolvedReplayWorkItem};
#[test]
fn production_fault_cursor_sequences_only_within_one_coordinate() {
    let mut cursor = ProductionFaultEvaluationCursor::default();
    let first = cursor
        .next_sequence(10)
        .unwrap_or_else(|error| panic!("{error}"));
    let second = cursor
        .next_sequence(10)
        .unwrap_or_else(|error| panic!("{error}"));
    let third = cursor
        .next_sequence(11)
        .unwrap_or_else(|error| panic!("{error}"));
    let fourth = cursor
        .next_sequence(11)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!((first.same_coordinate, first.journal), (0, 0));
    assert_eq!((second.same_coordinate, second.journal), (1, 1));
    assert_eq!((third.same_coordinate, third.journal), (0, 2));
    assert_eq!((fourth.same_coordinate, fourth.journal), (1, 3));
}
#[test]
fn production_journal_sequence_never_reuses_an_a_b_a_coordinate() {
    let mut cursor = ProductionFaultEvaluationCursor::default();
    let first = cursor
        .next_sequence(100)
        .unwrap_or_else(|error| panic!("{error}"));
    let second = cursor
        .next_sequence(150)
        .unwrap_or_else(|error| panic!("{error}"));
    let third = cursor
        .next_sequence(100)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!((first.same_coordinate, first.journal), (0, 0));
    assert_eq!((second.same_coordinate, second.journal), (0, 1));
    assert_eq!((third.same_coordinate, third.journal), (1, 2));
    assert_eq!(cursor.last_coordinate(), Some(100));
    assert_eq!(cursor.last_coordinate_sequence(), 1);
    assert_eq!(cursor.journal_sequence, 3);
}

#[test]
fn production_fault_cursor_preview_and_recorded_rollback_preserve_unique_arc() {
    let mut cursor = ProductionFaultEvaluationCursor::default();
    let initial_first = cursor
        .next_sequence(10)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        (initial_first.same_coordinate, initial_first.journal),
        (0, 0)
    );
    assert_eq!(Arc::strong_count(&cursor.per_coordinate_sequence), 1);

    let preview_same = cursor
        .preview_next_sequence(10)
        .unwrap_or_else(|error| panic!("{error}"));
    let preview_new = cursor
        .preview_next_sequence(20)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!((preview_same.same_coordinate, preview_same.journal), (1, 1));
    assert_eq!((preview_new.same_coordinate, preview_new.journal), (0, 1));
    assert_eq!(Arc::strong_count(&cursor.per_coordinate_sequence), 1);

    let snapshot_before = cursor.clone();
    // Drop snapshot before mutating so Arc::strong_count returns to 1 on the hot path.
    let expected_last = snapshot_before.last_coordinate();
    let expected_seq = snapshot_before.last_coordinate_sequence();
    let expected_journal = snapshot_before.journal_sequence;
    let expected_entries = (*snapshot_before.per_coordinate_sequence).clone();
    drop(snapshot_before);
    assert_eq!(Arc::strong_count(&cursor.per_coordinate_sequence), 1);

    let mut rollback = cursor.begin_rollback();
    assert_eq!(Arc::strong_count(&cursor.per_coordinate_sequence), 1);
    let first = cursor
        .next_sequence_recorded(10, &mut rollback)
        .unwrap_or_else(|error| panic!("{error}"));
    let second = cursor
        .next_sequence_recorded(20, &mut rollback)
        .unwrap_or_else(|error| panic!("{error}"));
    let third = cursor
        .next_sequence_recorded(20, &mut rollback)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(first, preview_same);
    assert_eq!((second.same_coordinate, second.journal), (0, 2));
    assert_eq!((third.same_coordinate, third.journal), (1, 3));
    assert_eq!(Arc::strong_count(&cursor.per_coordinate_sequence), 1);

    cursor.rollback(rollback);
    assert_eq!(Arc::strong_count(&cursor.per_coordinate_sequence), 1);
    assert_eq!(cursor.last_coordinate(), expected_last);
    assert_eq!(cursor.last_coordinate_sequence(), expected_seq);
    assert_eq!(cursor.journal_sequence, expected_journal);
    assert_eq!(*cursor.per_coordinate_sequence, expected_entries);
}
use crucible_engine::model::{
    BindingActionCause, BindingActionKind, BindingMapping, BindingObservabilityPolicy,
    BindingSampling, BindingSearchPolicy, EFFECT_SEMANTIC_VERSION, EffectLifetime, EffectRequest,
    EvaluatedSignal, FaultBinding, FaultDirection, FaultOperation, FaultResourceLimits,
    InverseCdfTable, NetworkInFlightPolicy, OpportunityPayload, ResolvedFaultTarget,
    ResolvedMappingOutput, ResolvedTargetSet, SampleObservation, SignalChoiceContext,
    SignalCoordinate, SignalDomain, SignalEvaluationError, SignalId, SignalNode, SignalNodeKind,
    SignalResourceLimits, SignalShape, SignalSourceSpecification, SignalUnit, SignalValue,
    SignalValueType, TargetSelector, WorldFaultDomain, WorldFaultTargetRef, WorldNetworkInterface,
    WorldNetworkSegment, WorldNetworkSegmentKind, WorldNetworkTechnology,
};
use crucible_engine::{
    BackendNetworkOutput, Icount, LinkDef, MemoryDagStore, QuantumLoop, ReadyPoint,
    SchedulerLivenessScenario, SimInstant, VmArchitecture, WhiteBoxPolicy, WorldIoLayoutPolicy,
    WorldNode, deterministic_node_mac,
};
struct NoArtifacts;

impl crucible_engine::model::SignalArtifactProvider for NoArtifacts {
    fn inverse_cdf_table(
        &self,
        content: &ContentHash,
    ) -> Result<InverseCdfTable, SignalEvaluationError> {
        Err(SignalEvaluationError::ArtifactContentMismatch(*content))
    }

    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        _source: &SignalSourceSpecification,
        _coordinate: &SignalCoordinate,
        _same_coordinate_sequence: u64,
        _choice: &SignalChoiceContext,
        _inputs: &[EvaluatedSignal],
        _resource_limits: FaultResourceLimits,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        Err(SignalEvaluationError::ArtifactSourceRequired(
            node.id.clone(),
        ))
    }
}

fn object_id(value: &str) -> FaultObjectId {
    FaultObjectId::parse(value)
        .unwrap_or_else(|error| panic!("test object ID should be valid: {error}"))
}

fn campaign_frame_record(segment: FaultObjectId) -> ResolvedEffectRecord {
    let coordinate = FaultCoordinate {
        virtual_ticks: 0,
        retired_instructions: None,
    };
    let target = ResolvedFaultTarget::NetworkSegment {
        segment,
        direction: FaultDirection::AToB,
    };
    let opportunity = FaultOpportunity::new(
        target.clone(),
        FaultOperation::NetworkTraverse,
        FaultPhase::Resolve,
        coordinate,
        1,
        Some(FaultDirection::AToB),
        OpportunityPayload::NetworkFrame {
            producer: object_id("left"),
            destination: object_id("right"),
            producer_sequence: 1,
            protocol_expansion_path: Vec::new(),
            generated_response_depth: 0,
            generated_response_cause: None,
            forwarding_mutation_path: Vec::new(),
            length_bytes: 14,
            payload_digest: ContentHash::from_bytes(b"campaign-checkpoint-frame"),
        },
    )
    .unwrap_or_else(|error| panic!("campaign checkpoint opportunity: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
            probability: None,
            outcome: Some(crucible_engine::model::NetworkLossDecision::Drop),
        }),
    )
    .unwrap_or_else(|error| panic!("campaign checkpoint effect: {error}"));
    let action = ResolvedBindingAction {
        kind: BindingActionKind::Apply,
        binding: object_id("campaign-network-first"),
        target,
        phase: FaultPhase::Resolve,
        effect: Arc::new(effect),
        mapping_output: Arc::new(ResolvedMappingOutput::Activation { active: true }),
        mapped_digest: ContentHash::from_bytes(b"campaign-checkpoint-mapping"),
        transition_sequence: 0,
        opportunity: Some(opportunity.id()),
        coordinate,
        cause: BindingActionCause::Opportunity {
            identity: opportunity.id(),
            payload: opportunity.payload().clone(),
        },
        expected_precondition: None,
    };
    ResolvedEffectRecord::from_committed_action(
        &action,
        Some(&opportunity),
        0,
        ContentHash::from_bytes(b"campaign-checkpoint-derivation"),
        Some(ContentHash::from_bytes(b"campaign-checkpoint-precondition")),
        ContentHash::from_bytes(b"campaign-checkpoint-outcome-v1"),
    )
    .unwrap_or_else(|error| panic!("campaign checkpoint record: {error}"))
}

#[test]
fn campaign_record_enters_canonical_resolved_trace() {
    let record = campaign_frame_record(object_id("segment-primary"));
    let limits = FaultResourceLimits::default();
    let trace = trace_with_campaign_network_records(
        None,
        std::slice::from_ref(&record),
        limits,
        FaultReplayMode::RecomputedCause,
    )
    .unwrap_or_else(|error| panic!("campaign trace should assemble: {error}"))
    .unwrap_or_else(|| panic!("campaign trace must be present"));
    let bytes = trace
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("campaign trace should encode: {error}"));
    let decoded = ResolvedEffectTrace::from_canonical_bytes(&bytes, limits)
        .unwrap_or_else(|error| panic!("campaign trace should decode: {error}"));
    assert_eq!(decoded.work_items[0].records, vec![record.clone()]);

    let locked = trace_with_campaign_network_records(
        None,
        std::slice::from_ref(&record),
        limits,
        FaultReplayMode::LockedEffect,
    )
    .unwrap_or_else(|error| panic!("locked campaign trace should assemble: {error}"))
    .unwrap_or_else(|| panic!("locked campaign trace must be present"));
    assert_eq!(locked.mode, FaultReplayMode::LockedEffect);
    assert_eq!(locked.work_items[0].records, vec![record.clone()]);

    let fingerprint = ContentHash::from_bytes(b"signal-continuation");
    let shared = ResolvedEffectTrace {
        mode: FaultReplayMode::RecomputedCause,
        work_items: vec![ResolvedReplayWorkItem {
            coordinate: record.coordinate,
            same_coordinate_sequence: record.same_coordinate_sequence,
            opportunity: record.opportunity,
            target: Some(record.target.clone()),
            operation: record.operation,
            direction: record.direction,
            phase: Some(record.phase),
            network_frame_key: record.network_frame_key,
            network_producer_direction_key: record.network_producer_direction_key,
            derivation_fingerprint: fingerprint,
            records: Vec::new(),
        }],
        cursor: 0,
    };
    let merged = trace_with_campaign_network_records(
        Some(shared),
        &[record],
        limits,
        FaultReplayMode::RecomputedCause,
    )
    .unwrap_or_else(|error| panic!("campaign trace should merge: {error}"))
    .unwrap_or_else(|| panic!("merged trace must be present"));
    assert_eq!(merged.work_items.len(), 2);
    assert_eq!(merged.work_items[0].derivation_fingerprint, fingerprint);
    assert_eq!(
        merged.work_items[1].records[0].derivation_fingerprint,
        merged.work_items[1].derivation_fingerprint
    );
}

#[test]
fn selected_campaign_fault_drops_frames_across_successive_route_calls() -> Result<(), Box<dyn Error>>
{
    let (base_world, segment) = availability_world();
    let mut topology = base_world.fault_topology().clone();
    topology.network_segments[0].fault_domains = vec![signal_id("primary"), signal_id("backup")];
    topology.fault_domains = vec![
        WorldFaultDomain {
            id: signal_id("primary"),
            targets: vec![WorldFaultTargetRef::NetworkSegment {
                segment: signal_id(segment.as_str()),
                direction: FaultDirection::AToB,
            }],
        },
        WorldFaultDomain {
            id: signal_id("backup"),
            targets: vec![WorldFaultTargetRef::NetworkSegment {
                segment: signal_id(segment.as_str()),
                direction: FaultDirection::BToA,
            }],
        },
    ];
    let world = base_world.with_fault_topology(topology.clone())?;
    let scenario = crucible_engine::ScenarioDefForm::from_components(
        &world,
        &crucible_engine::Plan::empty(),
        &crucible_engine::Properties::empty(),
        crucible_engine::Seed::from_u64(20),
    )?;
    let selectables = crucible_engine::model::ScenarioSelectables::new(
        &world,
        crucible_engine::model::ScenarioSelectableLimits::default(),
        vec![crucible_engine::NetworkFaultSelectable::declaration()?],
    )?;
    let scenario = scenario.with_selectables(selectables)?;
    let parent = Configuration::genesis(scenario.scenario_def());
    let selectable = crucible_engine::NetworkFaultSelectable::next(
        &scenario,
        &parent,
        crucible_engine::NetworkFaultPhase::First,
        VirtualTime { ticks: 0 },
        &[],
    )?
    .ok_or("active network group")?;
    let value = crucible_engine::NetworkFaultSelectable::selected_value(
        "link_down",
        "primary",
        1_000,
        0,
        0,
    )?;
    let branch = selectable.resolve_branch(&selectable.branch_selection(value)?)?;
    let replay = crucible_engine::NetworkFaultCampaignReplayPlan::new(
        branch.selected().clone(),
        vec![branch],
    )?;
    replay.validate_topology(&topology)?;

    let mut expected_records = None;
    for exact_replay in [false, true] {
        let scheduler_scenario = SchedulerLivenessScenario::from_runnable_world(
            "production-campaign-frame-loss",
            16,
            SimInstant {
                ticks: 128 * crucible_engine::model::SIM_TICKS_PER_NS,
            },
            0,
            &world,
        );
        let mut scheduler = SingleScheduler::from_world(
            scheduler_scenario,
            &world,
            &MemoryDagStore::new(),
            WorldIoLayoutPolicy::default(),
        )?;
        let mut nodes = QemuNodeSet::new();
        let runtime = ProductionFaultRuntime::new(
            crucible_engine::model::FaultSignalPlan::empty(),
            Some(Arc::new(NoArtifacts)),
            SignalBoundarySnapshot::default(),
            scenario.scenario_def().id(),
            super::super::fault_implementation::test_host_manifests(),
            &nodes,
        )?;
        let mut interceptor = ProductionFaultNetworkInterceptor::new(
            runtime,
            topology.clone(),
            world.links().to_vec(),
        );
        interceptor.install_campaign_replay(Some(replay.clone()), None)?;
        interceptor.record_campaign_marker_release(CampaignMarkerRelease {
            node: &node("left").id,
            marker: "fault.transport.ready",
            marker_icount: Icount { retired: 550 },
            physical_raw_icount: Icount { retired: 11 },
            physical_icount: Icount { retired: 600 },
            selected: replay.branches()[0].selected().id(),
        })?;
        // The outage is selected and checkpointable before any frame reaches
        // the interceptor. Its interval ends at the exact virtual deadline.
        assert_eq!(interceptor.active_outages(0)?.len(), 1);
        assert!(interceptor.active_outages(1_000_000_000)?.is_empty());
        let checkpoint =
            interceptor.checkpoint(&scheduler, VirtualTime { ticks: 0 }, &[], &mut nodes)?;
        let (_, _, _, adapter_bytes, _) = checkpoint
            .network_state()
            .cloned()
            .ok_or("network state")?
            .into_parts();
        let adapter: NetworkAdapterCheckpoint = serde_json::from_slice(&adapter_bytes)?;
        assert_eq!(adapter.campaign_replay_identity, Some(replay.identity()));
        assert_eq!(adapter.campaign_marker_releases.len(), 1);
        assert_eq!(
            adapter.campaign_marker_releases[0].physical_raw_icount,
            Icount { retired: 11 }
        );
        assert_eq!(
            adapter.campaign_marker_releases[0].physical_icount,
            Icount { retired: 600 }
        );
        assert!(interceptor.campaign_marker_release_committed(
            &node("left").id,
            "fault.transport.ready",
            replay.branches()[0].selected().id(),
        ));
        validate_network_adapter_checkpoint(&adapter, interceptor.resource_limits())?;
        assert!(adapter.campaign_records.is_empty());
        if exact_replay {
            interceptor.install_campaign_effect_replay(expected_records.clone(), false)?;
        }

        for sequence in 1..=2 {
            let mut payload = vec![0_u8; 14];
            payload[..6].copy_from_slice(&deterministic_node_mac(&node("right").id));
            let mut pending = Vec::new();
            let mut outputs = vec![BackendNetworkOutput {
                source: NodeId {
                    name: String::from("left"),
                },
                destination: NodeId {
                    name: String::from("right"),
                },
                emit_icount: Icount { retired: 0 },
                sequence,
                payload,
                route: None,
                fault_continuation: Default::default(),
            }];
            interceptor.intercept_network_outputs(
                &mut scheduler,
                &mut nodes,
                VirtualTime { ticks: 0 },
                &mut pending,
                &mut outputs,
            )?;
            assert!(
                outputs.is_empty(),
                "availability/down drops the routed frame"
            );
            assert_eq!(
                interceptor.campaign_effect_records().len(),
                sequence as usize
            );
        }
        let mut payload = vec![0_u8; 14];
        payload[..6].copy_from_slice(&deterministic_node_mac(&node("right").id));
        let mut pending = Vec::new();
        let mut after_deadline = vec![BackendNetworkOutput {
            source: node("left").id,
            destination: node("right").id,
            emit_icount: Icount { retired: 0 },
            sequence: 3,
            payload,
            route: None,
            fault_continuation: Default::default(),
        }];
        interceptor.intercept_network_outputs(
            &mut scheduler,
            &mut nodes,
            VirtualTime {
                ticks: 1_000_000_000,
            },
            &mut pending,
            &mut after_deadline,
        )?;
        assert_eq!(after_deadline.len(), 1, "selected availability restored");
        assert_eq!(interceptor.campaign_effect_records().len(), 2);
        assert!(interceptor.active_outages(1_000_000_000)?.is_empty());
        if exact_replay {
            interceptor.verify_campaign_effect_replay_exhausted()?;
            assert_eq!(
                Some(interceptor.campaign_effect_records().to_vec()),
                expected_records
            );
        } else {
            let trace = trace_with_campaign_network_records(
                None,
                interceptor.campaign_effect_records(),
                interceptor.resource_limits(),
                FaultReplayMode::RecomputedCause,
            )?
            .ok_or("frame actions produce trace evidence")?;
            let decoded = ResolvedEffectTrace::from_canonical_bytes(
                &trace.canonical_bytes()?,
                interceptor.resource_limits(),
            )?;
            let (signal, campaign) = split_campaign_network_trace(decoded, true)?;
            assert!(signal.work_items.is_empty());
            expected_records = Some(campaign);
        }
    }
    Ok(())
}

fn signal_id(value: &str) -> SignalId {
    SignalId::parse(value).unwrap_or_else(|error| panic!("test signal ID should be valid: {error}"))
}

fn node(name: &str) -> WorldNode {
    WorldNode {
        id: crucible_engine::NodeId {
            name: name.to_owned(),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: 128,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: 1,
        kernel: None,
        root_image: None,
        initrd: None,
    }
}

fn availability_world() -> (crucible_engine::World, FaultObjectId) {
    let link = LinkDef::new(
        crucible_engine::NodeId {
            name: String::from("left"),
        },
        crucible_engine::NodeId {
            name: String::from("right"),
        },
    )
    .unwrap_or_else(|error| panic!("test link should be valid: {error}"));
    let segment = link
        .fault_segment_id()
        .unwrap_or_else(|error| panic!("test segment ID should be valid: {error}"));
    let segment_signal = SignalId::parse(segment.as_str())
        .unwrap_or_else(|error| panic!("test segment signal ID should be valid: {error}"));
    let topology = crucible_engine::model::WorldFaultTopology {
        network_interfaces: vec![
            WorldNetworkInterface {
                id: signal_id("left-interface"),
                endpoint: signal_id("left"),
                technology: WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
            WorldNetworkInterface {
                id: signal_id("right-interface"),
                endpoint: signal_id("right"),
                technology: WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
        ],
        network_segments: vec![WorldNetworkSegment {
            id: segment_signal,
            kind: WorldNetworkSegmentKind::Ethernet,
            interface_a: signal_id("left-interface"),
            interface_b: signal_id("right-interface"),
            minimum_latency_nanos: 1,
            mtu_bytes: 1500,
            medium: None,
            forwarders: Vec::new(),
            fault_domains: Vec::new(),
        }],
        ..crucible_engine::model::WorldFaultTopology::default()
    };
    let world =
        crucible_engine::World::from_nodes_and_links(vec![node("left"), node("right")], vec![link])
            .unwrap_or_else(|error| panic!("test World should be valid: {error}"))
            .with_fault_topology(topology)
            .unwrap_or_else(|error| panic!("test fault topology should be valid: {error}"));
    (world, segment)
}

fn down_plan(segment: FaultObjectId) -> crucible_engine::model::FaultSignalPlan {
    down_plan_at(segment, FaultPhase::Admit)
}

fn down_plan_at(
    segment: FaultObjectId,
    phase: FaultPhase,
) -> crucible_engine::model::FaultSignalPlan {
    down_plan_with_policies(
        segment,
        phase,
        NetworkInFlightPolicy::Drop,
        NetworkInFlightPolicy::Drop,
    )
}

fn down_plan_with_policies(
    segment: FaultObjectId,
    phase: FaultPhase,
    queued_policy: NetworkInFlightPolicy,
    in_flight_policy: NetworkInFlightPolicy,
) -> crucible_engine::model::FaultSignalPlan {
    let output = signal_id("network-down");
    let program = crucible_engine::model::SignalProgram::new(
        vec![SignalNode {
            id: output.clone(),
            domain: SignalDomain::VirtualTime,
            output: SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
                .unwrap_or_else(|error| panic!("test shape should be valid: {error}")),
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::Bool(true),
            },
        }],
        vec![output],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("test program should be valid: {error}"));
    let targets = ResolvedTargetSet::new(
        vec![ResolvedFaultTarget::NetworkSegment {
            segment,
            direction: FaultDirection::AToB,
        }],
        false,
    )
    .unwrap_or_else(|error| panic!("test targets should be valid: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::Availability {
            state: NetworkAvailabilityState::Down,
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
    crucible_engine::model::FaultSignalPlan::new(
        vec![program],
        vec![binding],
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("test plan should be valid: {error}"))
}

#[test]
fn directional_availability_has_a_closed_lattice() {
    for direction in [
        FaultDirection::AToB,
        FaultDirection::BToA,
        FaultDirection::Ingress,
        FaultDirection::Egress,
    ] {
        assert!(availability_allows(NetworkAvailabilityState::Up, direction));
        assert!(!availability_allows(
            NetworkAvailabilityState::Down,
            direction
        ));
    }
    assert!(availability_allows(
        NetworkAvailabilityState::ReceiveOnly,
        FaultDirection::Ingress
    ));
    assert!(!availability_allows(
        NetworkAvailabilityState::ReceiveOnly,
        FaultDirection::Egress
    ));
    assert!(availability_allows(
        NetworkAvailabilityState::TransmitOnly,
        FaultDirection::Egress
    ));
    assert!(!availability_allows(
        NetworkAvailabilityState::TransmitOnly,
        FaultDirection::Ingress
    ));
}

#[test]
fn production_boundary_drops_a_preexisting_world_link_frame() {
    let (world, segment) = availability_world();
    let scenario = SchedulerLivenessScenario::from_runnable_world(
        "production-availability-drop",
        16,
        SimInstant {
            ticks: 128 * crucible_engine::model::SIM_TICKS_PER_NS,
        },
        0,
        &world,
    );
    let mut scheduler = SingleScheduler::from_world(
        scenario,
        &world,
        &MemoryDagStore::new(),
        WorldIoLayoutPolicy::default(),
    )
    .unwrap_or_else(|error| panic!("test scheduler should build: {error}"));
    let source = crucible_engine::NodeId {
        name: String::from("left"),
    };
    let destination = crucible_engine::NodeId {
        name: String::from("right"),
    };
    let mut payload = vec![0_u8; 14];
    payload[..6].copy_from_slice(&deterministic_node_mac(&destination));
    QuantumLoop::append_backend_network_outputs(
        &mut scheduler,
        vec![BackendNetworkOutput {
            source: source.clone(),
            destination: destination.clone(),
            emit_icount: Icount { retired: 0 },
            sequence: 1,
            payload,
            route: None,
            fault_continuation: Default::default(),
        }],
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("test frame should route: {error}"));
    let nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        down_plan(segment.clone()),
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"production-availability-drop"),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("test fault runtime should build: {error}"));
    let mut interceptor = ProductionFaultNetworkInterceptor::new(
        runtime,
        world.fault_topology().clone(),
        world.links().to_vec(),
    );
    let mut nodes = nodes;
    let mut queued_forward_payload = vec![0_u8; 14];
    queued_forward_payload[..6].copy_from_slice(&deterministic_node_mac(&destination));
    let mut queued_reverse_payload = vec![0_u8; 14];
    queued_reverse_payload[..6].copy_from_slice(&deterministic_node_mac(&source));
    let mut pending_outputs = vec![
        BackendNetworkOutput {
            source: source.clone(),
            destination: destination.clone(),
            emit_icount: Icount { retired: 7 },
            sequence: 2,
            payload: queued_forward_payload,
            route: None,
            fault_continuation: Default::default(),
        },
        BackendNetworkOutput {
            source: destination.clone(),
            destination: source.clone(),
            emit_icount: Icount { retired: 8 },
            sequence: 3,
            payload: queued_reverse_payload,
            route: None,
            fault_continuation: Default::default(),
        },
    ];
    let append = interceptor
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            &mut scheduler,
            &mut nodes,
            &mut pending_outputs,
        )
        .unwrap_or_else(|error| panic!("availability boundary should execute: {error}"));
    assert!(!append.entries.is_empty());
    assert_eq!(pending_outputs.len(), 1);
    assert_eq!(pending_outputs[0].source, destination);
    assert_eq!(pending_outputs[0].destination, source);
    assert!(pending_outputs[0].route.is_some());
    let committed_frontier = VirtualTime { ticks: 73 };
    interceptor
        .observations
        .lock()
        .unwrap_or_else(|error| panic!("test observation journal should lock: {error}"))
        .append(
            7,
            vec![FaultObservation {
                semantic_version: FAULT_RUNTIME_STATE_VERSION,
                kind: FaultObservationKind::EffectApplied,
                coordinate: FaultCoordinate {
                    virtual_ticks: 0,
                    retired_instructions: None,
                },
                binding: None,
                target: None,
                opportunity: None,
                evidence: ContentHash::from_bytes(b"undrained-observation"),
            }],
        )
        .unwrap_or_else(|error| panic!("test observation should append: {error}"));
    let inconsistent_journal_error = interceptor
        .checkpoint(&scheduler, committed_frontier, &pending_outputs, &mut nodes)
        .err()
        .unwrap_or_else(|| panic!("checkpoint should reject an inconsistent journal"));
    assert!(
        inconsistent_journal_error
            .to_string()
            .contains("observation journal is inconsistent"),
        "unexpected checkpoint rejection: {inconsistent_journal_error}"
    );
    let mut journal = interceptor
        .observations
        .lock()
        .unwrap_or_else(|error| panic!("test observation journal should lock: {error}"));
    let drained = journal.drain_ready(u64::MAX);
    assert_eq!(drained.len(), 1);
    drop(journal);
    let campaign_record = campaign_frame_record(segment.clone());
    interceptor.campaign_records.push(campaign_record.clone());
    let campaign_trace = trace_with_campaign_network_records(
        None,
        interceptor.campaign_effect_records(),
        interceptor.resource_limits(),
        FaultReplayMode::RecomputedCause,
    )
    .unwrap_or_else(|error| panic!("campaign trace before capture: {error}"))
    .unwrap_or_else(|| panic!("campaign trace before capture must exist"))
    .canonical_bytes()
    .unwrap_or_else(|error| panic!("encode campaign trace before capture: {error}"));
    let checkpoint = interceptor
        .checkpoint(&scheduler, committed_frontier, &pending_outputs, &mut nodes)
        .unwrap_or_else(|error| panic!("network checkpoint should encode: {error}"));
    let (_, _, _, adapter_bytes, _) = checkpoint
        .network_state()
        .cloned()
        .unwrap_or_else(|| panic!("checkpoint must retain network state"))
        .into_parts();
    let decoded_adapter: NetworkAdapterCheckpoint = serde_json::from_slice(&adapter_bytes)
        .unwrap_or_else(|error| panic!("decode versioned network adapter: {error}"));
    assert_eq!(
        decoded_adapter.campaign_records,
        vec![campaign_record.clone()]
    );
    assert_eq!(
        serde_json::to_vec(&decoded_adapter)
            .unwrap_or_else(|error| panic!("re-encode network adapter: {error}")),
        adapter_bytes
    );
    let mut older_adapter = decoded_adapter;
    older_adapter.semantic_version = NETWORK_ADAPTER_CHECKPOINT_VERSION - 1;
    assert!(
        validate_network_adapter_checkpoint(&older_adapter, FaultResourceLimits::default())
            .is_err()
    );
    let restored_scenario = SchedulerLivenessScenario::from_runnable_world(
        "production-availability-drop",
        16,
        SimInstant {
            ticks: 128 * crucible_engine::model::SIM_TICKS_PER_NS,
        },
        0,
        &world,
    );
    let mut restored_scheduler = SingleScheduler::from_world(
        restored_scenario,
        &world,
        &MemoryDagStore::new(),
        WorldIoLayoutPolicy::default(),
    )
    .unwrap_or_else(|error| panic!("restored scheduler should build: {error}"));
    let malformed = interceptor
        .runtime
        .lock()
        .unwrap_or_else(|error| panic!("test fault runtime lock should be available: {error}"))
        .checkpoint_with_network_state(
            &mut nodes,
            ProductionNetworkStateCheckpoint::new(
                ContentHash::from_bytes(b"unauthenticated-network-state"),
                scheduler.network_checkpoint(),
                committed_frontier,
                pending_outputs.clone(),
                b"{}".to_vec(),
            ),
        )
        .unwrap_or_else(|error| panic!("malformed fixture should authenticate outside: {error}"));
    let mismatched_scheduler_before = restored_scheduler
        .network_continuation_digest()
        .unwrap_or_else(|error| panic!("scheduler should digest: {error}"));
    let mut mismatched_pending = Vec::new();
    let mismatch = ProductionFaultNetworkInterceptor::restore(NetworkFaultRestoreRequest {
        plan: down_plan(segment.clone()),
        artifacts: Some(Arc::new(NoArtifacts)),
        scenario_seed: ContentHash::from_bytes(b"production-availability-drop"),
        checkpoint: super::super::test_support::duplicate_network_fault_checkpoint_fixture(
            &checkpoint,
            &down_plan(segment.clone()),
        ),
        host_manifests: super::super::fault_implementation::test_host_manifests(),
        nodes: &mut nodes,
        topology: world.fault_topology().clone(),
        links: world.links().to_vec(),
        scheduler: &mut restored_scheduler,
        pending_outputs: &mut mismatched_pending,
        observations: Arc::new(Mutex::new(
            super::storage_faults::ProductionFaultObservationJournal::default(),
        )),
    })
    .err()
    .unwrap_or_else(|| panic!("mismatched scheduler continuation should fail closed"));
    assert!(
        mismatch
            .to_string()
            .contains("scheduler and production-fault network continuations differ")
    );
    assert_eq!(
        restored_scheduler
            .network_continuation_digest()
            .unwrap_or_else(|error| panic!("scheduler should digest: {error}")),
        mismatched_scheduler_before
    );
    assert!(mismatched_pending.is_empty());
    restored_scheduler
        .restore_network_checkpoint(&scheduler.network_checkpoint())
        .unwrap_or_else(|error| panic!("test scheduler continuation should restore: {error}"));
    let scheduler_before_rejection = restored_scheduler
        .network_continuation_digest()
        .unwrap_or_else(|error| panic!("scheduler should digest: {error}"));
    let mut rejected_pending = Vec::new();
    let error = ProductionFaultNetworkInterceptor::restore(NetworkFaultRestoreRequest {
        plan: down_plan(segment.clone()),
        artifacts: Some(Arc::new(NoArtifacts)),
        scenario_seed: ContentHash::from_bytes(b"production-availability-drop"),
        checkpoint: malformed,
        host_manifests: super::super::fault_implementation::test_host_manifests(),
        nodes: &mut nodes,
        topology: world.fault_topology().clone(),
        links: world.links().to_vec(),
        scheduler: &mut restored_scheduler,
        pending_outputs: &mut rejected_pending,
        observations: Arc::new(Mutex::new(
            super::storage_faults::ProductionFaultObservationJournal::default(),
        )),
    })
    .err()
    .unwrap_or_else(|| panic!("malformed adapter checkpoint should fail closed"));
    assert!(error.to_string().contains("network adapter checkpoint"));
    assert_eq!(
        restored_scheduler
            .network_continuation_digest()
            .unwrap_or_else(|digest_error| panic!("scheduler should digest: {digest_error}")),
        scheduler_before_rejection
    );
    assert!(rejected_pending.is_empty());
    let mut restored_pending = Vec::new();
    let restored_plan = down_plan(segment);
    let restored_fault_checkpoint =
        super::super::test_support::duplicate_network_fault_checkpoint_fixture(
            &checkpoint,
            &restored_plan,
        );
    let (restored_interceptor, restored_committed_frontier) =
        ProductionFaultNetworkInterceptor::restore(NetworkFaultRestoreRequest {
            plan: restored_plan,
            artifacts: Some(Arc::new(NoArtifacts)),
            scenario_seed: ContentHash::from_bytes(b"production-availability-drop"),
            checkpoint: restored_fault_checkpoint,
            host_manifests: super::super::fault_implementation::test_host_manifests(),
            nodes: &mut nodes,
            topology: world.fault_topology().clone(),
            links: world.links().to_vec(),
            scheduler: &mut restored_scheduler,
            pending_outputs: &mut restored_pending,
            observations: Arc::new(Mutex::new(
                super::storage_faults::ProductionFaultObservationJournal::default(),
            )),
        })
        .unwrap_or_else(|error| panic!("network continuation should restore: {error}"));
    assert_eq!(restored_committed_frontier, committed_frontier);
    assert_eq!(
        restored_interceptor.campaign_effect_records(),
        &[campaign_record]
    );
    let restored_campaign_trace = trace_with_campaign_network_records(
        None,
        restored_interceptor.campaign_effect_records(),
        restored_interceptor.resource_limits(),
        FaultReplayMode::RecomputedCause,
    )
    .unwrap_or_else(|error| panic!("campaign trace after restore: {error}"))
    .unwrap_or_else(|| panic!("campaign trace after restore must exist"))
    .canonical_bytes()
    .unwrap_or_else(|error| panic!("encode campaign trace after restore: {error}"));
    assert_eq!(restored_campaign_trace, campaign_trace);
    let restored_checkpoint = restored_interceptor
        .checkpoint(
            &restored_scheduler,
            restored_committed_frontier,
            &restored_pending,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("restored checkpoint should encode: {error}"));
    assert_eq!(restored_checkpoint.id(), checkpoint.id());
    assert_eq!(restored_pending, pending_outputs);
    let mut divergent_pending = pending_outputs.clone();
    divergent_pending[0].payload.push(0xff);
    let divergent = interceptor
        .checkpoint(
            &scheduler,
            committed_frontier,
            &divergent_pending,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("divergent checkpoint should encode: {error}"));
    assert_ne!(checkpoint.id(), divergent.id());
    let divergent_frontier = interceptor
        .checkpoint(
            &scheduler,
            VirtualTime {
                ticks: committed_frontier.ticks + 1,
            },
            &pending_outputs,
            &mut nodes,
        )
        .unwrap_or_else(|error| panic!("divergent frontier should encode: {error}"));
    assert_ne!(checkpoint.id(), divergent_frontier.id());
    let after = scheduler
        .drop_network_inflight_for_route(&source, &destination)
        .unwrap_or_else(|error| panic!("test route should remain valid: {error}"));
    assert_eq!(after.frame_count, 0);
}

#[test]
fn production_preserve_keeps_queued_and_inflight_frames_on_the_old_profile() {
    let (world, segment) = availability_world();
    let scenario = SchedulerLivenessScenario::from_runnable_world(
        "production-preserve-availability",
        16,
        SimInstant {
            ticks: 128 * crucible_engine::model::SIM_TICKS_PER_NS,
        },
        0,
        &world,
    );
    let mut scheduler = SingleScheduler::from_world(
        scenario,
        &world,
        &MemoryDagStore::new(),
        WorldIoLayoutPolicy::default(),
    )
    .unwrap_or_else(|error| panic!("test scheduler should build: {error}"));
    let source = crucible_engine::NodeId {
        name: String::from("left"),
    };
    let destination = crucible_engine::NodeId {
        name: String::from("right"),
    };
    let mut payload = vec![0_u8; 14];
    payload[..6].copy_from_slice(&deterministic_node_mac(&destination));
    QuantumLoop::append_backend_network_outputs(
        &mut scheduler,
        vec![BackendNetworkOutput {
            source: source.clone(),
            destination: destination.clone(),
            emit_icount: Icount { retired: 0 },
            sequence: 1,
            payload: payload.clone(),
            route: None,
            fault_continuation: Default::default(),
        }],
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("test frame should route: {error}"));

    let mut nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        down_plan_with_policies(
            segment,
            FaultPhase::Admit,
            NetworkInFlightPolicy::Preserve,
            NetworkInFlightPolicy::Preserve,
        ),
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"production-preserve-availability"),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("test fault runtime should build: {error}"));
    let mut interceptor = ProductionFaultNetworkInterceptor::new(
        runtime,
        world.fault_topology().clone(),
        world.links().to_vec(),
    );
    let mut pending_outputs = vec![BackendNetworkOutput {
        source: source.clone(),
        destination: destination.clone(),
        emit_icount: Icount { retired: 0 },
        sequence: 2,
        payload,
        route: None,
        fault_continuation: Default::default(),
    }];
    interceptor
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            &mut scheduler,
            &mut nodes,
            &mut pending_outputs,
        )
        .unwrap_or_else(|error| panic!("preserve transition should execute: {error}"));

    assert_eq!(pending_outputs.len(), 1);
    let preserved = &pending_outputs[0]
        .fault_continuation
        .preserved_availability()[0];
    assert_eq!(preserved.binding, object_id("network-down-binding"));
    assert!(
        pending_outputs[0]
            .fault_continuation
            .preserves_availability(
                &preserved.binding,
                &preserved.target,
                preserved.phase,
                preserved.transition_sequence,
            )
    );
    let preserved_inflight = scheduler
        .drop_network_inflight_for_route(&source, &destination)
        .unwrap_or_else(|error| panic!("preserved route should remain valid: {error}"));
    assert_eq!(preserved_inflight.frame_count, 1);
    let mut outputs = std::mem::take(&mut pending_outputs);
    interceptor
        .intercept_network_outputs(
            &mut scheduler,
            &mut nodes,
            VirtualTime { ticks: 0 },
            &mut pending_outputs,
            &mut outputs,
        )
        .unwrap_or_else(|error| panic!("preserved frame should bypass new outage: {error}"));
    assert_eq!(outputs.len(), 1);
}

#[test]
fn production_reevaluate_retains_work_until_the_next_declared_phase() {
    let (world, segment) = availability_world();
    let scenario = SchedulerLivenessScenario::from_runnable_world(
        "production-reevaluate-availability",
        16,
        SimInstant {
            ticks: 128 * crucible_engine::model::SIM_TICKS_PER_NS,
        },
        0,
        &world,
    );
    let mut scheduler = SingleScheduler::from_world(
        scenario,
        &world,
        &MemoryDagStore::new(),
        WorldIoLayoutPolicy::default(),
    )
    .unwrap_or_else(|error| panic!("test scheduler should build: {error}"));
    let source = crucible_engine::NodeId {
        name: String::from("left"),
    };
    let destination = crucible_engine::NodeId {
        name: String::from("right"),
    };
    let mut payload = vec![0_u8; 14];
    payload[..6].copy_from_slice(&deterministic_node_mac(&destination));
    QuantumLoop::append_backend_network_outputs(
        &mut scheduler,
        vec![BackendNetworkOutput {
            source: source.clone(),
            destination: destination.clone(),
            emit_icount: Icount { retired: 0 },
            sequence: 1,
            payload: payload.clone(),
            route: None,
            fault_continuation: Default::default(),
        }],
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("test frame should route: {error}"));

    let mut nodes = QemuNodeSet::new();
    let runtime = ProductionFaultRuntime::new(
        down_plan_with_policies(
            segment,
            FaultPhase::Admit,
            NetworkInFlightPolicy::Reevaluate,
            NetworkInFlightPolicy::Reevaluate,
        ),
        Some(Arc::new(NoArtifacts)),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"production-reevaluate-availability"),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("test fault runtime should build: {error}"));
    let mut interceptor = ProductionFaultNetworkInterceptor::new(
        runtime,
        world.fault_topology().clone(),
        world.links().to_vec(),
    );
    let mut pending_outputs = vec![BackendNetworkOutput {
        source: source.clone(),
        destination: destination.clone(),
        emit_icount: Icount { retired: 0 },
        sequence: 2,
        payload,
        route: None,
        fault_continuation: Default::default(),
    }];
    interceptor
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            &mut scheduler,
            &mut nodes,
            &mut pending_outputs,
        )
        .unwrap_or_else(|error| panic!("reevaluate transition should execute: {error}"));

    assert_eq!(pending_outputs.len(), 1);
    assert!(
        pending_outputs[0]
            .fault_continuation
            .preserved_availability()
            .is_empty()
    );
    let retained_inflight = scheduler
        .drop_network_inflight_for_route(&source, &destination)
        .unwrap_or_else(|error| panic!("resolved route should remain valid: {error}"));
    assert_eq!(retained_inflight.frame_count, 1);

    let mut outputs = std::mem::take(&mut pending_outputs);
    interceptor
        .intercept_network_outputs(
            &mut scheduler,
            &mut nodes,
            VirtualTime { ticks: 0 },
            &mut pending_outputs,
            &mut outputs,
        )
        .unwrap_or_else(|error| panic!("reevaluated frame should execute: {error}"));
    assert!(outputs.is_empty());
}

#[test]
fn continuation_digest_covers_response_and_forwarding_lineage() {
    let source = crucible_engine::NodeId {
        name: String::from("sender"),
    };
    let destination = crucible_engine::NodeId {
        name: String::from("receiver"),
    };
    let base = BackendNetworkOutput {
        source,
        destination: destination.clone(),
        emit_icount: Icount { retired: 1 },
        sequence: 7,
        payload: vec![0; 14],
        route: None,
        fault_continuation: Default::default(),
    };
    let evidence = |output: &BackendNetworkOutput| {
        let mut material = Vec::new();
        append_backend_output_evidence(&mut material, output)
            .unwrap_or_else(|error| panic!("test continuation evidence: {error}"));
        ContentHash::from_bytes(&material)
    };
    let baseline = evidence(&base);

    let cause = ContentHash::from_bytes(b"typed-reject");
    let mut response = base.clone();
    response.fault_continuation = response
        .fault_continuation
        .generated_response(cause)
        .unwrap_or_else(|| panic!("first response must fit"));
    assert_ne!(baseline, evidence(&response));

    let mut rerouted = base;
    rerouted.fault_continuation = rerouted
        .fault_continuation
        .forwarding_mutation(ContentHash::from_bytes(b"wrong-port"), destination)
        .unwrap_or_else(|| panic!("first forwarding mutation must fit"));
    assert_ne!(baseline, evidence(&rerouted));
    assert_ne!(evidence(&response), evidence(&rerouted));
}

#[test]
fn shared_medium_checkpoint_joins_pending_frames_and_hashes_every_reservation_field() {
    let opportunity = ContentHash::from_bytes(b"medium-reservation");
    let target = ResolvedFaultTarget::NetworkMedium {
        medium: object_id("radio-medium"),
        resource: object_id("radio-channel"),
    };
    let key = NetworkEffectStateKey {
        binding: object_id("medium-binding"),
        target,
        effect: crucible_engine::model::EffectKind::NetworkSharedMedium,
    };
    let reservation = NetworkMediumReservation {
        opportunity,
        producer: object_id("left"),
        arbitration_key: vec![0, 1],
        bytes: 1,
        arrival_ticks: 10,
        start_ticks: 20,
        finish_ticks: 30,
        duration_ticks: 10,
        transmit_power_femtowatts: 40,
        terminal_collision_applied: false,
    };
    let mut state = NetworkEffectRuntimeState::default();
    state.shared_media.insert(
        key.clone(),
        NetworkMediumState {
            resources: vec![object_id("left"), object_id("right")],
            policy: object_id("radio-access"),
            transition_sequence: 1,
            service_cursor_ticks: 30,
            reservations: vec![reservation],
        },
    );
    let mut continuation = crucible_engine::BackendNetworkFaultContinuation::default();
    continuation.cursor_mut().defer_until(30, opportunity);
    let pending = vec![BackendNetworkOutput {
        source: crucible_engine::NodeId {
            name: String::from("left"),
        },
        destination: crucible_engine::NodeId {
            name: String::from("right"),
        },
        emit_icount: Icount { retired: 0 },
        sequence: 1,
        payload: vec![0],
        route: None,
        fault_continuation: continuation,
    }];
    let retained = checkpoint_network_effect_state(&state, &pending, 30);
    validate_medium_pending_links(&retained, &pending)
        .unwrap_or_else(|error| panic!("joined medium checkpoint: {error}"));
    assert_eq!(retained.shared_media.len(), 1);
    assert!(
        checkpoint_network_effect_state(&state, &[], 30)
            .shared_media
            .is_empty()
    );
    assert!(validate_medium_pending_links(&state, &[]).is_err());

    let connection = NetworkConnectionEntry {
        machine: NetworkStateMachineRuntime {
            current: object_id("connected"),
            pending: Vec::new(),
            transition_sequence: 1,
        },
        created_by: opportunity,
        last_used_ticks: 30,
    };
    state
        .connection_tables
        .entry(key)
        .or_default()
        .insert(opportunity, connection);
    let checkpoint = NetworkAdapterCheckpoint {
        semantic_version: NETWORK_ADAPTER_CHECKPOINT_VERSION,
        coordinate: Some(30),
        coordinate_sequence: 1,
        per_coordinate_sequence: BTreeMap::from([(30, 1)]),
        journal_sequence: 2,
        observations: super::storage_faults::ProductionFaultObservationJournal::default(),
        effect_state: state.clone(),
        campaign_records: Vec::new(),
        campaign_replay_identity: None,
        campaign_marker_releases: Vec::new(),
    };
    let encoded = serde_json::to_vec(&checkpoint)
        .unwrap_or_else(|error| panic!("encode nonempty network checkpoint: {error}"));
    let decoded: NetworkAdapterCheckpoint = serde_json::from_slice(&encoded)
        .unwrap_or_else(|error| panic!("decode nonempty network checkpoint: {error}"));
    assert_eq!(decoded.effect_state.shared_media.len(), 1);
    assert_eq!(decoded.effect_state.connection_tables.len(), 1);

    let evidence = |state: &NetworkEffectRuntimeState| {
        let mut material = Vec::new();
        append_network_effect_state(&mut material, state)
            .unwrap_or_else(|error| panic!("medium state evidence: {error}"));
        ContentHash::from_bytes(&material)
    };
    let baseline = evidence(&retained);
    let mut changed = retained;
    changed
        .shared_media
        .values_mut()
        .next()
        .unwrap_or_else(|| panic!("retained medium state must exist"))
        .reservations[0]
        .transmit_power_femtowatts = 41;
    assert_ne!(baseline, evidence(&changed));
}

fn association_control_event(values: [i64; 2]) -> boundary::QueuedNetworkControlEvent {
    let mapping = ResolvedMappingOutput::ServiceProfile {
        service_profile: object_id("association-policy"),
        input_contracts: Vec::new(),
        inputs: values.into_iter().map(SignalValue::I64).collect(),
    };
    let mapped_digest = ContentHash::from_bytes(
        &serde_json::to_vec(&mapping)
            .unwrap_or_else(|error| panic!("encode test mapping: {error}")),
    );
    let action = ResolvedBindingAction {
        kind: BindingActionKind::Apply,
        binding: object_id("association-event"),
        target: ResolvedFaultTarget::NetworkAttachment {
            endpoint: object_id("endpoint-a"),
            interface: object_id("interface-a"),
            attachment: object_id("attachment-a"),
        },
        phase: FaultPhase::Boundary,
        effect: Arc::new(
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::StateMachine,
                EffectSpecification::Network(NetworkEffectSpecification::Association {
                    policy: object_id("association-policy"),
                }),
            )
            .unwrap_or_else(|error| panic!("association effect: {error}")),
        ),
        mapping_output: Arc::new(mapping),
        mapped_digest,
        transition_sequence: 1,
        opportunity: None,
        coordinate: FaultCoordinate {
            virtual_ticks: 0,
            retired_instructions: None,
        },
        cause: BindingActionCause::Signal,
        expected_precondition: None,
    };
    let bytes = values
        .into_iter()
        .flat_map(i64::to_be_bytes)
        .collect::<Vec<_>>();
    boundary::QueuedNetworkControlEvent {
        sequence: 0,
        operation: FaultOperation::NetworkAssociate,
        technology: object_id("network-wireless-v1"),
        result_schema: object_id("network-association-inputs-i64-v1"),
        result_digest: ContentHash::from_bytes(&bytes),
        release_ticks: 1,
        action,
    }
}

fn control_transform_action(
    kind: crucible_engine::model::NetworkControlResultKind,
    result: FaultObjectId,
) -> ResolvedBindingAction {
    typed_control_transform_action(
        object_id("network-wireless-v1"),
        FaultOperation::NetworkAssociate,
        kind,
        result,
        object_id("network-association-inputs-i64-v1"),
        association_control_event([0, 0]).action.target,
    )
}

fn typed_control_transform_action(
    technology: FaultObjectId,
    operation: FaultOperation,
    kind: crucible_engine::model::NetworkControlResultKind,
    result: FaultObjectId,
    result_schema: FaultObjectId,
    target: ResolvedFaultTarget,
) -> ResolvedBindingAction {
    ResolvedBindingAction {
        kind: BindingActionKind::Apply,
        binding: object_id("association-transform"),
        target,
        phase: FaultPhase::Resolve,
        effect: Arc::new(
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Opportunity,
                EffectSpecification::Network(NetworkEffectSpecification::ControlResultTransform {
                    technology: technology.clone(),
                    operations: crucible_engine::model::OperationSet::new(vec![operation])
                        .unwrap_or_else(|error| panic!("transform operations: {error}")),
                    kind,
                    result: Some(result),
                }),
            )
            .unwrap_or_else(|error| panic!("control transform effect: {error}")),
        ),
        mapping_output: Arc::new(ResolvedMappingOutput::Activation { active: true }),
        mapped_digest: ContentHash::from_bytes(b"transform"),
        transition_sequence: 1,
        opportunity: Some(ContentHash::from_bytes(b"control-opportunity")),
        coordinate: FaultCoordinate {
            virtual_ticks: 1,
            retired_instructions: None,
        },
        cause: BindingActionCause::Opportunity {
            identity: ContentHash::from_bytes(b"control-opportunity"),
            payload: OpportunityPayload::NetworkControl {
                technology: technology.clone(),
                event_sequence: 1,
                request_digest: ContentHash::from_bytes(b"request"),
                result_schema,
                result_digest: ContentHash::from_bytes(b"result"),
            },
        },
        expected_precondition: None,
    }
}

#[test]
fn control_outcome_evidence_excludes_locked_replay_authorization() {
    let action = association_control_event([0, 0]).action;
    let mut locked = action.clone();
    locked.expected_precondition = Some(ContentHash::from_bytes(b"recorded-network-state"));

    assert_ne!(action.id(), locked.id());
    assert_eq!(action.committed_state_id(), locked.committed_state_id());

    let recorded = boundary::ControlPlaneOutcome {
        action,
        kind: boundary::ControlPlaneOutcomeKind::TypedError,
        result: Some(object_id("network-control-error")),
    };
    let replayed = boundary::ControlPlaneOutcome {
        action: locked,
        kind: recorded.kind,
        result: recorded.result.clone(),
    };

    assert_eq!(
        control_plane_outcome_evidence(&recorded)
            .unwrap_or_else(|error| panic!("recorded evidence should encode: {error}")),
        control_plane_outcome_evidence(&replayed)
            .unwrap_or_else(|error| panic!("replayed evidence should encode: {error}")),
    );
}

#[test]
fn association_control_bias_and_replacement_preserve_digest_invariants() {
    let replacement_bytes = [30_i64, 40_i64]
        .into_iter()
        .flat_map(i64::to_be_bytes)
        .collect::<Vec<_>>();
    let mut topology = crucible_engine::model::WorldFaultTopology {
        network_policy_artifacts: vec![
            crucible_engine::model::WorldNetworkPolicyArtifact {
                id: object_id("association-bias"),
                semantic_version: 1,
                artifact: crucible_engine::model::NetworkPolicyArtifactKind::ControlResult {
                    schema: object_id("network-score-bias-i64-v1"),
                    bytes: 5_i64.to_be_bytes().to_vec(),
                },
            },
            crucible_engine::model::WorldNetworkPolicyArtifact {
                id: object_id("association-replacement"),
                semantic_version: 1,
                artifact: crucible_engine::model::NetworkPolicyArtifactKind::ControlResult {
                    schema: object_id("network-association-inputs-i64-v1"),
                    bytes: replacement_bytes.clone(),
                },
            },
        ],
        ..crucible_engine::model::WorldFaultTopology::default()
    };
    topology
        .network_policy_artifacts
        .sort_by(|left, right| left.id.cmp(&right.id));

    let biased = apply_network_control_transforms(
        association_control_event([10, 20]),
        &[control_transform_action(
            crucible_engine::model::NetworkControlResultKind::Bias,
            object_id("association-bias"),
        )],
        &topology,
    )
    .unwrap_or_else(|error| panic!("bias association result: {error}"))
    .unwrap_or_else(|| panic!("bias must retain the control result"));
    assert_eq!(
        route::mapped_network_integers(&biased.action),
        Ok(vec![15, 25])
    );
    assert_eq!(
        biased.result_digest,
        ContentHash::from_bytes(
            &[15_i64, 25_i64]
                .into_iter()
                .flat_map(i64::to_be_bytes)
                .collect::<Vec<_>>()
        )
    );
    assert_eq!(
        biased.action.mapped_digest,
        ContentHash::from_bytes(
            &serde_json::to_vec(biased.action.mapping_output.as_ref())
                .unwrap_or_else(|error| panic!("encode biased mapping: {error}"))
        )
    );

    let replaced = apply_network_control_transforms(
        association_control_event([10, 20]),
        &[control_transform_action(
            crucible_engine::model::NetworkControlResultKind::Replace,
            object_id("association-replacement"),
        )],
        &topology,
    )
    .unwrap_or_else(|error| panic!("replace association result: {error}"))
    .unwrap_or_else(|| panic!("replacement must retain the control result"));
    assert_eq!(
        route::mapped_network_integers(&replaced.action),
        Ok(vec![30, 40])
    );
    assert_eq!(
        replaced.result_digest,
        ContentHash::from_bytes(&replacement_bytes)
    );
    assert_eq!(
        replaced.action.mapped_digest,
        ContentHash::from_bytes(
            &serde_json::to_vec(replaced.action.mapping_output.as_ref())
                .unwrap_or_else(|error| panic!("encode replaced mapping: {error}"))
        )
    );
}

#[path = "tests/control_replacements.rs"]
mod control_replacements;
#[path = "tests/production_conformance.rs"]
mod production_conformance;
