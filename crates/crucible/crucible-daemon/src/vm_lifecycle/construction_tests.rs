//! Restored production scheduler event-log dependency tests.

use super::*;
use crucible_engine::model::{
    BindingMapPoint, BindingMapping, BindingObservabilityPolicy, BindingSampling,
    BindingSearchPolicy, EFFECT_SEMANTIC_VERSION, EffectLifetime, EffectRequest,
    EffectSpecification, FaultBinding, FaultCoordinate, FaultDirection, FaultObjectId, FaultPhase,
    FaultResourceLimits, FaultSignalPlan, HostFaultAdapterManifests, MappedEffectParameter,
    MemoryDagStore, NetworkEffectSpecification, NodeTemplate, Plan, PositiveU64, Properties,
    ReadyPoint, ResolvedFaultTarget, ResolvedTargetSet, SampleObservation,
    ScenarioSelectableLimits, ScenarioSelectables, SignalDomain, SignalId, SignalNode,
    SignalNodeKind, SignalOverflow, SignalProgram, SignalResourceLimits, SignalRounding,
    SignalShape, SignalUnit, SignalValue, SignalValueType, TargetSelector, WhiteBoxPolicy,
    WorldNode,
};
use crucible_qemu_host::{ProductionFaultRuntime, QemuNodeSet};

struct EmptySignalArtifacts;

impl crucible_engine::model::SignalArtifactProvider for EmptySignalArtifacts {
    fn inverse_cdf_table(
        &self,
        content: &ContentHash,
    ) -> Result<
        crucible_engine::model::InverseCdfTable,
        crucible_engine::model::SignalEvaluationError,
    > {
        Err(crucible_engine::model::SignalEvaluationError::ArtifactContentMismatch(*content))
    }

    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        _source: &crucible_engine::model::SignalSourceSpecification,
        _coordinate: &crucible_engine::model::SignalCoordinate,
        _same_coordinate_sequence: u64,
        _choice: &crucible_engine::model::SignalChoiceContext,
        _inputs: &[crucible_engine::model::EvaluatedSignal],
        _resource_limits: FaultResourceLimits,
    ) -> Result<
        crucible_engine::model::EvaluatedSignal,
        crucible_engine::model::SignalEvaluationError,
    > {
        Err(crucible_engine::model::SignalEvaluationError::ArtifactSourceRequired(node.id.clone()))
    }
}

fn test_host_manifests() -> HostFaultAdapterManifests {
    let network = fault_implementation::network_effect_implementation_registry()
        .unwrap_or_else(|error| panic!("network registry: {error}"));
    let storage = fault_implementation::storage_effect_implementation_registry()
        .unwrap_or_else(|error| panic!("storage registry: {error}"));
    HostFaultAdapterManifests::from_registries(&network, &storage)
        .unwrap_or_else(|error| panic!("host manifests: {error}"))
}

fn search_fault_plan() -> FaultSignalPlan {
    let target = ResolvedFaultTarget::NetworkSegment {
        segment: FaultObjectId::parse("restore-align-segment")
            .unwrap_or_else(|error| panic!("segment id: {error}")),
        direction: FaultDirection::AToB,
    };
    let output =
        SignalId::parse("restore-align-delay").unwrap_or_else(|error| panic!("signal id: {error}"));
    let program = SignalProgram::new(
        vec![SignalNode {
            id: output.clone(),
            domain: SignalDomain::VirtualTime,
            output: SignalShape::new(SignalValueType::U64, SignalUnit::VirtualNanoseconds, 0)
                .unwrap_or_else(|error| panic!("signal shape: {error}")),
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::U64(5),
            },
        }],
        vec![output],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("signal program: {error}"));
    let targets = ResolvedTargetSet::new(vec![target], false)
        .unwrap_or_else(|error| panic!("target set: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
            delay_nanos: Some(
                PositiveU64::new("delay_nanos", 1)
                    .unwrap_or_else(|error| panic!("delay_nanos: {error}")),
            ),
            distance_velocity_lookup: None,
        }),
    )
    .unwrap_or_else(|error| panic!("effect: {error}"));
    let binding = FaultBinding::new(
        FaultObjectId::parse("restore-align-binding")
            .unwrap_or_else(|error| panic!("binding id: {error}")),
        program.exported_outputs().to_vec(),
        BindingSampling::AtBoundary,
        BindingMapping::PiecewiseParameter {
            parameter: MappedEffectParameter::DurationNanos,
            points: vec![
                BindingMapPoint {
                    input: SignalValue::U64(0),
                    output: SignalValue::DurationNanos(10),
                },
                BindingMapPoint {
                    input: SignalValue::U64(10),
                    output: SignalValue::DurationNanos(30),
                },
            ],
            rounding: SignalRounding::NearestTiesToEven,
            overflow: SignalOverflow::Error,
        },
        TargetSelector::Exact(targets),
        [FaultPhase::Resolve].into_iter().collect(),
        effect,
        None,
        BindingSearchPolicy::BranchParameter {
            parameter: MappedEffectParameter::DurationNanos,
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
    .unwrap_or_else(|error| panic!("binding: {error}"));
    FaultSignalPlan::new(vec![program], vec![binding], FaultResourceLimits::default())
        .unwrap_or_else(|error| panic!("fault signal plan: {error}"))
}

fn synthetic_restore_checkpoint(
    source: &ScenarioDefForm,
    configuration: Configuration,
    frontier_ticks: u64,
    fault_checkpoint: Option<ProductionFaultRuntimeCheckpoint>,
) -> ProductionVmExactCheckpointSet {
    let runtime = SchedulerLivenessScenario::from_runnable_world(
        &source.scenario_def().id().to_hex(),
        frontier_ticks.max(1),
        SimInstant {
            ticks: frontier_ticks.max(100),
        },
        0,
        source.world(),
    )
    .with_scenario_def(source.scenario_def());
    let mut scheduler =
        SingleScheduler::new(runtime).unwrap_or_else(|error| panic!("scheduler: {error}"));
    if frontier_ticks > 0 {
        scheduler
            .set_branch_frontier_cap(VirtualTime {
                ticks: frontier_ticks,
            })
            .unwrap_or_else(|error| panic!("branch frontier cap: {error}"));
        for _ in 0..source.world().vm_nodes().len().max(1) {
            scheduler
                .drive_quantum(QuantumRequest {
                    configuration: scheduler.configuration().clone(),
                    control: Vec::new(),
                })
                .unwrap_or_else(|error| panic!("advance synthetic scheduler: {error}"));
        }
    }
    let scheduler_checkpoint = scheduler
        .checkpoint()
        .unwrap_or_else(|error| panic!("scheduler checkpoint: {error}"));
    assert_eq!(scheduler_checkpoint.frontier().ticks, frontier_ticks);
    ProductionVmExactCheckpointSet {
        identity: configuration.id(),
        configuration,
        scheduler: Arc::new(scheduler_checkpoint),
        event_log_objects: Arc::new(BTreeMap::new()),
        signal_artifact_objects: Arc::new(BTreeMap::new()),
        trigger_state: EventGraphState::default(),
        assertion_state: HostAssertionEvaluator::new(source.properties()).checkpoint(),
        terminal_verdict: None,
        terminal_cause: None,
        initial_lifecycle_observations_pending: false,
        branch: None,
        recorded_controls: Vec::new(),
        selectable_catalog_plans: BTreeMap::new(),
        fault_checkpoint,
        targets: BTreeMap::new(),
        failed_host_io: BTreeMap::new(),
        node_generations: BTreeMap::new(),
        node_service_states: BTreeMap::new(),
        repository_restore: None,
    }
}

#[test]
fn exact_restore_defers_network_fault_replay_to_checkpoint_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let world = World::from_nodes(vec![WorldNode {
        id: NodeId {
            name: String::from("router-a"),
        },
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("network-restore-guard-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: 1,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?;
    let base = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(20),
    )?;
    let scenario = base.with_selectables(ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::default(),
        vec![crucible_engine::NetworkFaultSelectable::declaration()?],
    )?)?;
    let parent = Configuration::genesis(scenario.scenario_def());
    let selectable = crucible_engine::NetworkFaultSelectable::next(
        &scenario,
        &parent,
        crucible_engine::NetworkFaultPhase::First,
        VirtualTime { ticks: 10_000 },
        &[],
    )?
    .ok_or("missing network fault group")?;
    let selected = selectable.branch_selection(selectable.declaration_ref().default().clone())?;
    let branch = selectable.resolve_branch(&selected)?;
    let replay = SignalFaultCampaignReplayPlan::empty(branch.selected().clone())
        .with_network_branches(vec![branch])?;

    let checkpoint = synthetic_restore_checkpoint(&scenario, parent, 0, None);
    let alignment = validate_restored_fault_replay_alignment(&checkpoint, &replay)?;
    assert!(alignment.future_branches.is_empty());
    assert!(alignment.future_overrides.is_empty());
    Ok(())
}

#[test]
fn validate_restored_fault_replay_alignment_accepts_matching_prefix_and_rejects_mismatch_or_retroactive()
-> Result<(), Box<dyn std::error::Error>> {
    let world = World::from_nodes(vec![
        WorldNode {
            id: NodeId {
                name: String::from("node-a"),
            },
            arch: NodeTemplate::DEFAULT_ARCH,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::from("signal-fault-restore-align"),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 1 },
            },
            white_box: WhiteBoxPolicy::Enabled,
            smp_vcpus: 1,
            kernel: None,
            root_image: None,
            initrd: None,
        },
        WorldNode {
            id: NodeId {
                name: String::from("node-b"),
            },
            arch: NodeTemplate::DEFAULT_ARCH,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::from("signal-fault-restore-align-b"),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 1 },
            },
            white_box: WhiteBoxPolicy::Enabled,
            smp_vcpus: 1,
            kernel: None,
            root_image: None,
            initrd: None,
        },
    ])?
    .with_fault_topology(crucible_engine::model::WorldFaultTopology {
        network_interfaces: vec![
            crucible_engine::model::WorldNetworkInterface {
                id: SignalId::parse("restore-align-if-a")?,
                endpoint: SignalId::parse("node-a")?,
                technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
            crucible_engine::model::WorldNetworkInterface {
                id: SignalId::parse("restore-align-if-b")?,
                endpoint: SignalId::parse("node-b")?,
                technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
        ],
        network_segments: vec![crucible_engine::model::WorldNetworkSegment {
            id: SignalId::parse("restore-align-segment")?,
            kind: crucible_engine::model::WorldNetworkSegmentKind::Ethernet,
            interface_a: SignalId::parse("restore-align-if-a")?,
            interface_b: SignalId::parse("restore-align-if-b")?,
            minimum_latency_nanos: 1,
            mtu_bytes: 1_500,
            medium: None,
            forwarders: Vec::new(),
            fault_domains: Vec::new(),
        }],
        ..crucible_engine::model::WorldFaultTopology::default()
    })?;
    let fault_plan = search_fault_plan();
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty().with_fault_signals(fault_plan.clone()),
        &Properties::empty(),
        Seed::from_u64(42),
    )?;
    let scenario_def = scenario.scenario_def();
    let seed = scenario_def.id();
    let mut nodes = QemuNodeSet::new();

    // Discover choice at t = 10 and build branch 1 (candidate 1).
    let mut discovery_10 = ProductionFaultRuntime::new(
        fault_plan.clone(),
        Some(Arc::new(EmptySignalArtifacts)),
        crucible_engine::model::SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
    )?;
    let eval_10 = discovery_10.evaluate_boundary(
        FaultCoordinate {
            virtual_ticks: 10,
            retired_instructions: None,
        },
        0,
        &mut nodes,
    )?;
    let _ = discovery_10.drain_search_choices();
    let genesis = Configuration::genesis(scenario_def.clone());
    let sel_10 = crucible_engine::SignalFaultSelectable::from_binding_choice(
        &genesis,
        VirtualTime { ticks: 10 },
        &eval_10.search_choices[0],
    )?;
    let branch_10 = sel_10.resolve_branch(&sel_10.branch_selection(&genesis, 1)?)?;
    let branch_10_alt = sel_10.resolve_branch(&sel_10.branch_selection(&genesis, 0)?)?;
    let (id_10, ov_10) = branch_10
        .expected_search_override()
        .ok_or("branch 10 must carry override")?;

    // Run anchor runtime through t = 10 with branch 10's override consumed,
    // capture checkpoint at T_anchor = 10, and discover choice at t = 20.
    let mut anchor_runtime = ProductionFaultRuntime::new_with_search_overrides(
        fault_plan.clone(),
        Some(Arc::new(EmptySignalArtifacts)),
        crucible_engine::model::SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
        BTreeMap::from([(id_10, ov_10.clone())]),
    )?;
    anchor_runtime.evaluate_boundary(
        FaultCoordinate {
            virtual_ticks: 10,
            retired_instructions: None,
        },
        0,
        &mut nodes,
    )?;
    let _ = anchor_runtime.drain_search_choices();
    let fault_cp_at_10 = anchor_runtime.checkpoint(&mut nodes)?;

    let eval_20 = anchor_runtime.evaluate_boundary(
        FaultCoordinate {
            virtual_ticks: 20,
            retired_instructions: None,
        },
        0,
        &mut nodes,
    )?;
    let _ = anchor_runtime.drain_search_choices();
    let sel_20 = crucible_engine::SignalFaultSelectable::from_binding_choice(
        branch_10.selected(),
        VirtualTime { ticks: 20 },
        &eval_20.search_choices[0],
    )?;
    let branch_20 = sel_20.resolve_branch(&sel_20.branch_selection(branch_10.selected(), 0)?)?;
    let (id_20, ov_20) = branch_20
        .expected_search_override()
        .ok_or("branch 20 must carry override")?;

    // 1. Happy path: anchor at (branch_10.selected(), T_anchor=10) with consumed ov_10,
    // target replay [branch_10 @ 10, branch_20 @ 20].
    let full_replay = SignalFaultCampaignReplayPlan::new(
        branch_20.selected().clone(),
        vec![branch_10.clone(), branch_20.clone()],
    )?;
    let anchor_cp = synthetic_restore_checkpoint(
        &scenario,
        branch_10.selected().clone(),
        10,
        Some(fault_cp_at_10.try_clone()?),
    );
    let alignment = validate_restored_fault_replay_alignment(&anchor_cp, &full_replay)?;
    assert_eq!(alignment.future_branches, vec![branch_20.clone()]);
    assert_eq!(
        alignment.future_overrides,
        vec![crucible_engine::model::FutureSearchOverride::at_frontier(
            id_20, ov_20, 20
        )]
    );

    // 2. Past prefix mismatch: replay claims candidate 0 at t = 10 while checkpoint
    // consumed candidate 1 -> fails closed!
    let mismatched_replay =
        SignalFaultCampaignReplayPlan::new(branch_10_alt.selected().clone(), vec![branch_10_alt])?;
    assert!(validate_restored_fault_replay_alignment(&anchor_cp, &mismatched_replay).is_err());

    // 3. Empty replay against a checkpoint that already consumed ov_10 -> fails closed!
    let empty_replay = SignalFaultCampaignReplayPlan::empty(branch_10.selected().clone());
    assert!(validate_restored_fault_replay_alignment(&anchor_cp, &empty_replay).is_err());

    // 4. Retroactive override: anchor at genesis with fault cursor already at t = 10
    // (default candidate taken, no consumed overrides) trying to install branch_10 @ 10 -> fails closed!
    let mut unoverridden_runtime = ProductionFaultRuntime::new(
        fault_plan,
        Some(Arc::new(EmptySignalArtifacts)),
        crucible_engine::model::SignalBoundarySnapshot::default(),
        seed,
        test_host_manifests(),
        &nodes,
    )?;
    unoverridden_runtime.evaluate_boundary(
        FaultCoordinate {
            virtual_ticks: 10,
            retired_instructions: None,
        },
        0,
        &mut nodes,
    )?;
    let _ = unoverridden_runtime.drain_search_choices();
    let unoverridden_cp_at_10 = unoverridden_runtime.checkpoint(&mut nodes)?;
    let retroactive_anchor =
        synthetic_restore_checkpoint(&scenario, genesis, 10, Some(unoverridden_cp_at_10));
    let branch_10_only =
        SignalFaultCampaignReplayPlan::new(branch_10.selected().clone(), vec![branch_10])?;
    assert!(
        validate_restored_fault_replay_alignment(&retroactive_anchor, &branch_10_only).is_err()
    );

    Ok(())
}

#[test]
fn resumed_capture_reads_authenticated_event_log_segments_from_new_run_store() {
    let scenario = ScenarioDef::from_canonical_material(
        "crucible.test.production-event-log-restore",
        "resumed-capture",
    );
    let runtime = SchedulerLivenessScenario::from_canonical_material(
        "resumed-capture-runtime",
        8,
        SimInstant { ticks: 8 },
        Vec::new(),
        Vec::new(),
    )
    .with_scenario_def(scenario);
    let source_store: Arc<dyn DagStore> = Arc::new(MemoryDagStore::new());
    let mut source = SingleScheduler::new_with_event_log_segment_store(
        runtime.clone(),
        Arc::clone(&source_store),
    )
    .unwrap_or_else(|error| panic!("source scheduler is valid: {error}"));

    QuantumLoop::append_backend_observable_events(
        &mut source,
        vec![ObservableEvent::console_output(
            VirtualTime { ticks: 0 },
            NodeId {
                name: String::from("resumed-node"),
            },
            b"retained-before-resume".to_vec(),
        )],
    )
    .unwrap_or_else(|error| panic!("source observation is retained: {error}"));
    let checkpoint = source
        .checkpoint()
        .unwrap_or_else(|error| panic!("source scheduler captures: {error}"));
    let expected_segments = source
        .event_log_dependency_objects()
        .unwrap_or_else(|error| panic!("source segments are readable: {error}"));
    assert!(!expected_segments.is_empty());
    let authenticated_objects = expected_segments
        .iter()
        .cloned()
        .collect::<BTreeMap<_, _>>();

    let resumed_store: Arc<dyn DagStore> = Arc::new(MemoryDagStore::new());
    let mut resumed =
        SingleScheduler::new_with_event_log_segment_store(runtime, Arc::clone(&resumed_store))
            .unwrap_or_else(|error| panic!("resumed scheduler is valid: {error}"));
    checkpoint
        .restore_into(&mut resumed)
        .unwrap_or_else(|error| panic!("scheduler continuation restores: {error}"));
    assert!(resumed.event_log_dependency_objects().is_err());

    hydrate_checkpoint_event_log_dependencies(
        &checkpoint,
        &authenticated_objects,
        resumed_store.as_ref(),
    )
    .unwrap_or_else(|error| panic!("authenticated segments hydrate the new run store: {error}"));
    let recaptured = resumed
        .checkpoint()
        .unwrap_or_else(|error| panic!("resumed scheduler captures: {error}"));
    assert_eq!(
        recaptured.event_log_segment_dependencies(),
        checkpoint.event_log_segment_dependencies(),
    );
    assert_eq!(
        resumed
            .event_log_dependency_objects()
            .unwrap_or_else(|error| {
                panic!("resumed capture reads the complete event-log closure: {error}")
            }),
        expected_segments,
    );
}

#[test]
fn event_log_hydration_rejects_changed_bytes_before_writing() {
    let runtime = SchedulerLivenessScenario::from_canonical_material(
        "changed-event-log-runtime",
        8,
        SimInstant { ticks: 8 },
        Vec::new(),
        Vec::new(),
    );
    let source_store: Arc<dyn DagStore> = Arc::new(MemoryDagStore::new());
    let mut source = SingleScheduler::new_with_event_log_segment_store(runtime, source_store)
        .unwrap_or_else(|error| panic!("source scheduler is valid: {error}"));
    QuantumLoop::append_backend_observable_events(
        &mut source,
        vec![ObservableEvent::console_output(
            VirtualTime { ticks: 0 },
            NodeId {
                name: String::from("resumed-node"),
            },
            b"retained-before-resume".to_vec(),
        )],
    )
    .unwrap_or_else(|error| panic!("source observation is retained: {error}"));
    let checkpoint = source
        .checkpoint()
        .unwrap_or_else(|error| panic!("source scheduler captures: {error}"));
    let mut objects = source
        .event_log_dependency_objects()
        .unwrap_or_else(|error| panic!("source segments are readable: {error}"))
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let identity = *checkpoint
        .event_log_segment_dependencies()
        .first()
        .unwrap_or_else(|| panic!("source checkpoint retains a segment"));
    objects
        .get_mut(&identity)
        .unwrap_or_else(|| panic!("segment exists"))
        .push(0);

    let resumed_store = MemoryDagStore::new();
    assert!(
        hydrate_checkpoint_event_log_dependencies(&checkpoint, &objects, &resumed_store).is_err()
    );
    assert!(resumed_store.get(&identity).is_err());
}
