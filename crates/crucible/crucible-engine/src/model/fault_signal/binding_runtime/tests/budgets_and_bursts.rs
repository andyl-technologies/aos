//! Per-path fault budgets, `BranchBurst`, budgeted boundary `BranchOutcome`,
//! `NodeLifecycleTransition::NoOp`, and `coupled_volatile_cache_loss` tests.

use super::*;

fn probability_program(
    name: &str,
    domain: SignalDomain,
    probability_millionths: u32,
) -> SignalProgram {
    let shape = SignalShape::new(
        SignalValueType::ProbabilityMillionths,
        SignalUnit::ProbabilityMillionths,
        0,
    )
    .unwrap_or_else(|error| panic!("probability shape should be valid: {error}"));
    SignalProgram::new(
        vec![SignalNode {
            id: signal_id(name),
            domain,
            output: shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::ProbabilityMillionths(probability_millionths),
            },
        }],
        vec![signal_id(name)],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("probability program should be valid: {error}"))
}

fn event_program(name: &str, event_ticks: &[u64]) -> SignalProgram {
    let schema = signal_id("fault-impulse-event");
    let shape = SignalShape::new(
        SignalValueType::Event(schema.clone()),
        SignalUnit::Dimensionless,
        0,
    )
    .unwrap_or_else(|error| panic!("event shape should be valid: {error}"));
    let events = event_ticks
        .iter()
        .enumerate()
        .map(|(index, ticks)| {
            let sequence = u64::try_from(index).unwrap_or(u64::MAX);
            SignalPoint {
                coordinate: SignalCoordinate::Event {
                    parent: Box::new(SignalCoordinate::VirtualTime { ticks: *ticks }),
                    sequence,
                },
                sequence,
                value: SignalValue::Event {
                    schema: schema.clone(),
                    payload: Vec::new(),
                },
            }
        })
        .collect();
    SignalProgram::new(
        vec![SignalNode {
            id: signal_id(name),
            domain: SignalDomain::Event,
            output: shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Source(SignalSourceSpecification::EventSequence { events }),
        }],
        vec![signal_id(name)],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("event program should be valid: {error}"))
}

fn hazard_frame_loss_binding(
    binding_name: &str,
    signal_name: &str,
    program: &SignalProgram,
    search: BindingSearchPolicy,
) -> FaultBinding {
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
            probability: Some(
                ProbabilityMillionths::new(50_000)
                    .unwrap_or_else(|error| panic!("probability should be valid: {error}")),
            ),
            outcome: None,
        }),
    )
    .unwrap_or_else(|error| panic!("frame-loss effect should be valid: {error}"));
    FaultBinding::new(
        object_id(binding_name),
        vec![signal_id(signal_name)],
        BindingSampling::AtOpportunity,
        BindingMapping::Hazard,
        TargetSelector::Exact(target_set()),
        [FaultPhase::Resolve].into_iter().collect(),
        effect,
        Some(OpportunityFilter {
            adapter: FaultAdapter::Network,
            operations: OperationSet::new(vec![FaultOperation::NetworkTraverse])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            phases: [FaultPhase::Resolve].into_iter().collect(),
            target_kinds: [FaultTargetKind::NetworkSegment].into_iter().collect(),
        }),
        search,
        observability(),
        program,
    )
    .unwrap_or_else(|error| panic!("hazard binding should be valid: {error}"))
}

fn network_opportunity(sequence: u64) -> FaultOpportunity {
    FaultOpportunity::new(
        target_set().targets()[0].clone(),
        FaultOperation::NetworkTraverse,
        FaultPhase::Resolve,
        coordinate(sequence + 1),
        sequence,
        Some(FaultDirection::AToB),
        OpportunityPayload::NetworkFrame {
            producer: object_id("node-a"),
            destination: object_id("node-b"),
            producer_sequence: sequence,
            protocol_expansion_path: Vec::new(),
            generated_response_depth: 0,
            generated_response_cause: None,
            forwarding_mutation_path: Vec::new(),
            length_bytes: 64,
            payload_digest: ContentHash::from_bytes(&sequence.to_be_bytes()),
        },
    )
    .unwrap_or_else(|error| panic!("opportunity should be valid: {error}"))
}

fn positive(name: &'static str, value: u64) -> PositiveU64 {
    PositiveU64::new(name, value)
        .unwrap_or_else(|error| panic!("positive integer {name}={value} should be valid: {error}"))
}

fn outcome_override(
    program: &SignalProgram,
    binding: &FaultBinding,
    opportunity: Option<&FaultOpportunity>,
    value_digest: ContentHash,
    coord: FaultCoordinate,
    transition_sequence: u64,
    fire: bool,
) -> (SearchChoiceId, SearchOverride) {
    let candidates_digest = ContentHash::from_canonical_material(
        "crucible.search-candidates.v1",
        "outcome=false;outcome=true",
    );
    let sample = search_decision_identity(binding, value_digest, coord, 0, transition_sequence);
    let id = SearchChoiceId::new(
        program.id(),
        binding.id(),
        opportunity.map(FaultOpportunity::id),
        sample,
        candidates_digest,
    );
    (
        id,
        SearchOverride {
            candidate_index: u32::from(fire),
            candidates_digest,
            candidate: BindingSearchCandidate::Outcome(fire),
            parent_branch: None,
        },
    )
}

fn burst_override(
    program: &SignalProgram,
    binding: &FaultBinding,
    opportunity: &FaultOpportunity,
    value_digest: ContentHash,
    transition_sequence: u64,
    lengths: &[u64],
    candidate_index: u32,
) -> (SearchChoiceId, SearchOverride) {
    let candidates_digest = burst_candidates_digest(lengths);
    let sample = search_decision_identity(
        binding,
        value_digest,
        opportunity.coordinate(),
        0,
        transition_sequence,
    );
    let id = SearchChoiceId::new(
        program.id(),
        binding.id(),
        Some(opportunity.id()),
        sample,
        candidates_digest,
    );
    let selected_length = lengths[usize::try_from(candidate_index).unwrap_or(0)];
    (
        id,
        SearchOverride {
            candidate_index,
            candidates_digest,
            candidate: BindingSearchCandidate::Burst(selected_length),
            parent_branch: None,
        },
    )
}

#[test]
fn per_binding_max_fires_per_path_enforces_cap_and_survives_checkpoint_restore() {
    let probability = 50_000_u32;
    let program = probability_program("budget-prob", SignalDomain::Operation, probability);
    let binding = hazard_frame_loss_binding(
        "budgeted-loss",
        "budget-prob",
        &program,
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: positive("maximum_branches", 16),
            max_fires_per_path: Some(positive("max_fires_per_path", 2)),
        },
    );
    let seed = ContentHash::from_bytes(b"per-binding-budget-seed");
    let value_digest = mapped_values_digest(
        &[SignalValue::ProbabilityMillionths(probability)],
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("value digest should succeed: {error}"));

    let opp0 = network_opportunity(0);
    let opp1 = network_opportunity(1);
    let opp2 = network_opportunity(2);
    let mut overrides = BTreeMap::new();
    let (id0, ov0) = outcome_override(
        &program,
        &binding,
        Some(&opp0),
        value_digest,
        opp0.coordinate(),
        0,
        true,
    );
    let (id1, ov1) = outcome_override(
        &program,
        &binding,
        Some(&opp1),
        value_digest,
        opp1.coordinate(),
        1,
        true,
    );
    overrides.insert(id0, ov0);
    overrides.insert(id1, ov1);

    let mut runtime = FaultBindingRuntime::new_with_search_overrides(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        FaultResourceLimits::default(),
        overrides,
    )
    .unwrap_or_else(|error| panic!("runtime should initialize: {error}"));
    runtime
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("boundary should succeed: {error}"));

    // Opportunity 0 fires (1/2)
    let eval0 = runtime
        .evaluate_opportunity(&opp0, 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp0 should succeed: {error}"));
    assert_eq!(eval0.actions.len(), 1);
    assert_eq!(runtime.states()[binding.id()].fires_committed, 1);
    assert_eq!(runtime.total_fires_committed(), 1);

    // Checkpoint & restore midway with 1 fire remaining
    let mid_checkpoint = runtime
        .checkpoint()
        .unwrap_or_else(|error| panic!("mid checkpoint should succeed: {error}"));
    let mut cbor = Vec::new();
    ciborium::into_writer(&mid_checkpoint, &mut cbor)
        .unwrap_or_else(|error| panic!("cbor encode should succeed: {error}"));
    let decoded: BindingRuntimeCheckpoint = ciborium::from_reader(cbor.as_slice())
        .unwrap_or_else(|error| panic!("cbor decode should succeed: {error}"));
    let mut restored = FaultBindingRuntime::restore(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        seed,
        FaultResourceLimits::default(),
        &decoded,
    )
    .unwrap_or_else(|error| panic!("mid restore should succeed: {error}"));
    assert_eq!(restored.states()[binding.id()].fires_committed, 1);
    assert_eq!(restored.total_fires_committed(), 1);

    // Opportunity 1 fires (2/2 — reaches cap)
    let eval1 = restored
        .evaluate_opportunity(&opp1, 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp1 should succeed: {error}"));
    assert_eq!(eval1.actions.len(), 1);
    assert_eq!(restored.states()[binding.id()].fires_committed, 2);
    assert_eq!(restored.total_fires_committed(), 2);

    // Checkpoint & restore at exhausted cap — opportunity 2 must fail-closed to NoAction with no search choice
    let exhausted_checkpoint = restored
        .checkpoint()
        .unwrap_or_else(|error| panic!("exhausted checkpoint should succeed: {error}"));
    let mut restored_exhausted = FaultBindingRuntime::restore(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        seed,
        FaultResourceLimits::default(),
        &exhausted_checkpoint,
    )
    .unwrap_or_else(|error| panic!("exhausted restore should succeed: {error}"));
    let eval2 = restored_exhausted
        .evaluate_opportunity(&opp2, 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp2 should succeed: {error}"));
    assert!(eval2.actions.is_empty());
    assert!(eval2.search_choices.is_empty());
    assert_eq!(restored_exhausted.states()[binding.id()].fires_committed, 2);
    assert_eq!(restored_exhausted.total_fires_committed(), 2);

    // Checkpoint validation rejects tampered fire counters and impossible burst counts
    let mut over_binding_cap = exhausted_checkpoint.clone();
    over_binding_cap
        .bindings
        .get_mut(binding.id())
        .unwrap_or_else(|| panic!("binding state must exist"))
        .fires_committed = 3;
    over_binding_cap.total_fires_committed = 3;
    assert!(matches!(
        FaultBindingRuntime::restore(
            &program,
            vec![binding.clone()],
            &NoArtifacts,
            seed,
            FaultResourceLimits::default(),
            &over_binding_cap,
        ),
        Err(BindingRuntimeError::CheckpointState)
    ));

    let mut mismatched_total = exhausted_checkpoint.clone();
    mismatched_total.total_fires_committed = 1;
    assert!(matches!(
        FaultBindingRuntime::restore(
            &program,
            vec![binding.clone()],
            &NoArtifacts,
            seed,
            FaultResourceLimits::default(),
            &mismatched_total,
        ),
        Err(BindingRuntimeError::CheckpointState)
    ));

    let mut illegal_burst = exhausted_checkpoint;
    illegal_burst
        .bindings
        .get_mut(binding.id())
        .unwrap_or_else(|| panic!("binding state must exist"))
        .burst_remaining = 1;
    assert!(matches!(
        FaultBindingRuntime::restore(
            &program,
            vec![binding],
            &NoArtifacts,
            seed,
            FaultResourceLimits::default(),
            &illegal_burst,
        ),
        Err(BindingRuntimeError::CheckpointState)
    ));
}

#[test]
fn plan_wide_max_total_fault_fires_per_path_caps_sum_across_bindings_and_roundtrips() {
    let program = probability_program("always-prob", SignalDomain::Operation, 1_000_000);
    let binding_a = hazard_frame_loss_binding(
        "binding-a",
        "always-prob",
        &program,
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: positive("maximum_branches", 16),
            max_fires_per_path: Some(positive("max_fires_per_path", 2)),
        },
    );
    let binding_b = hazard_frame_loss_binding(
        "binding-b",
        "always-prob",
        &program,
        BindingSearchPolicy::Fixed,
    );
    let plan = FaultSignalPlan::new_with_fire_budget(
        vec![program.clone()],
        vec![binding_a.clone(), binding_b.clone()],
        FaultResourceLimits::default(),
        Some(positive("max_total_fault_fires_per_path", 3)),
    )
    .unwrap_or_else(|error| panic!("budgeted plan should admit: {error}"));
    assert_eq!(
        plan.max_total_fault_fires_per_path().map(PositiveU64::get),
        Some(3)
    );

    // Wire round-trip preserves plan-wide and per-binding fire budgets
    let decoded_plan = FaultSignalPlan::from_wire_bytes(plan.wire_bytes())
        .unwrap_or_else(|error| panic!("wire round-trip should succeed: {error}"));
    assert_eq!(decoded_plan, plan);
    assert_eq!(
        decoded_plan
            .max_total_fault_fires_per_path()
            .map(PositiveU64::get),
        Some(3)
    );

    let seed = ContentHash::from_bytes(b"plan-wide-budget-seed");
    let mut runtime = FaultBindingRuntime::new_with_search_overrides_and_fire_budget(
        &program,
        vec![binding_a.clone(), binding_b.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        FaultResourceLimits::default(),
        BTreeMap::new(),
        plan.max_total_fault_fires_per_path(),
    )
    .unwrap_or_else(|error| panic!("runtime should initialize: {error}"));
    runtime
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("boundary should succeed: {error}"));

    // Opportunity 0: both binding-a and binding-b fire -> total = 2 (a=1, b=1)
    let eval0 = runtime
        .evaluate_opportunity(&network_opportunity(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp0 should succeed: {error}"));
    assert_eq!(eval0.actions.len(), 2);
    assert_eq!(runtime.total_fires_committed(), 2);

    // Opportunity 1: binding-a fires first in canonical binding order -> total = 3 (a=2, b=1),
    // exhausting plan cap so binding-b is fail-closed suppressed at the same opportunity!
    let eval1 = runtime
        .evaluate_opportunity(&network_opportunity(1), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp1 should succeed: {error}"));
    assert_eq!(eval1.actions.len(), 1);
    assert_eq!(eval1.actions[0].binding, *binding_a.id());
    assert_eq!(runtime.states()[binding_a.id()].fires_committed, 2);
    assert_eq!(runtime.states()[binding_b.id()].fires_committed, 1);
    assert_eq!(runtime.total_fires_committed(), 3);

    // Opportunity 2: plan cap exhausted -> neither binding fires
    let eval2 = runtime
        .evaluate_opportunity(&network_opportunity(2), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp2 should succeed: {error}"));
    assert!(eval2.actions.is_empty());
    assert_eq!(runtime.total_fires_committed(), 3);

    // Checkpoint round-trip validates fixed 100% hazard with fired=false once plan budget is exhausted
    let checkpoint = runtime
        .checkpoint()
        .unwrap_or_else(|error| panic!("checkpoint should succeed: {error}"));
    let restored = FaultBindingRuntime::restore(
        &program,
        vec![binding_a, binding_b],
        &NoArtifacts,
        seed,
        FaultResourceLimits::default(),
        &checkpoint,
    )
    .unwrap_or_else(|error| panic!("restore should succeed: {error}"));
    assert_eq!(restored.total_fires_committed(), 3);
    assert_eq!(
        restored
            .max_total_fault_fires_per_path()
            .map(PositiveU64::get),
        Some(3)
    );
}

#[test]
fn branch_burst_fires_bounded_window_and_preserves_burst_remaining_across_checkpoint_restore() {
    let probability = 50_000_u32;
    let program = probability_program("burst-prob", SignalDomain::Operation, probability);
    let binding = hazard_frame_loss_binding(
        "burst-loss",
        "burst-prob",
        &program,
        BindingSearchPolicy::BranchBurst {
            maximum_branches: positive("maximum_branches", 8),
            burst_lengths: vec![positive("burst_lengths", 4), positive("burst_lengths", 2)],
            max_fires_per_path: Some(positive("max_fires_per_path", 3)),
        },
    );
    // Validation canonicalizes burst_lengths to strictly ascending [2, 4]
    let BindingSearchPolicy::BranchBurst { burst_lengths, .. } = binding.search() else {
        panic!("expected BranchBurst policy");
    };
    assert_eq!(
        burst_lengths
            .iter()
            .map(|length| length.get())
            .collect::<Vec<_>>(),
        vec![2, 4]
    );

    let seed = ContentHash::from_bytes(b"branch-burst-seed");
    let value_digest = mapped_values_digest(
        &[SignalValue::ProbabilityMillionths(probability)],
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("value digest should succeed: {error}"));
    let candidate_lengths = [0_u64, 2, 4];

    // Select candidate index 2 (burst length 4), bounded by max_fires_per_path = 3 -> fires 3 times!
    let opp0 = network_opportunity(0);
    let (choice_id, choice_override) = burst_override(
        &program,
        &binding,
        &opp0,
        value_digest,
        0,
        &candidate_lengths,
        2,
    );
    let mut overrides = BTreeMap::new();
    overrides.insert(choice_id, choice_override);

    let mut runtime = FaultBindingRuntime::new_with_search_overrides(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        FaultResourceLimits::default(),
        overrides,
    )
    .unwrap_or_else(|error| panic!("burst runtime should initialize: {error}"));
    runtime
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("boundary should succeed: {error}"));

    // Opportunity 0: selects burst length 4, bounded by cap 3 -> fires (1/3), burst_remaining = 2
    let eval0 = runtime
        .evaluate_opportunity(&opp0, 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("opp0 should succeed: {error}"));
    assert_eq!(eval0.actions.len(), 1);
    assert_eq!(eval0.search_choices.len(), 1);
    assert_eq!(
        eval0.search_choices[0].candidate_semantics,
        BindingSearchCandidateSemantics::Burst(vec![0, 2, 4])
    );
    // Verify override_decisions round-trip through SearchOverride::from_override_decision
    let parent_branch = ContentHash::from_bytes(b"burst-parent-branch");
    let decisions = eval0.search_choices[0].override_decisions(parent_branch);
    assert_eq!(decisions.len(), 3);
    let (parsed_id, parsed_override) = SearchOverride::from_override_decision(&decisions[2])
        .unwrap_or_else(|| panic!("burst override decision must decode"));
    assert_eq!(parsed_id, choice_id);
    assert_eq!(parsed_override.candidate_index, 2);
    assert_eq!(parsed_override.candidate, BindingSearchCandidate::Burst(4));
    assert_eq!(runtime.states()[binding.id()].fires_committed, 1);
    assert_eq!(runtime.states()[binding.id()].burst_remaining, 2);

    // Checkpoint & restore MID-BURST
    let mid_burst_cp = runtime
        .checkpoint()
        .unwrap_or_else(|error| panic!("mid-burst checkpoint should succeed: {error}"));
    let mut restored = FaultBindingRuntime::restore(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        seed,
        FaultResourceLimits::default(),
        &mid_burst_cp,
    )
    .unwrap_or_else(|error| panic!("mid-burst restore should succeed: {error}"));
    assert_eq!(restored.states()[binding.id()].fires_committed, 1);
    assert_eq!(restored.states()[binding.id()].burst_remaining, 2);

    // Opportunities 1 and 2 fire consecutively without emitting new search choices
    for (seq, expected_fires, expected_rem) in [(1_u64, 2_u64, 1_u64), (2_u64, 3_u64, 0_u64)] {
        let eval = restored
            .evaluate_opportunity(&network_opportunity(seq), 0, &mut AcceptActions::default())
            .unwrap_or_else(|error| panic!("burst continuation opp{seq} should succeed: {error}"));
        assert_eq!(eval.actions.len(), 1);
        assert!(eval.search_choices.is_empty());
        assert_eq!(
            restored.states()[binding.id()].fires_committed,
            expected_fires
        );
        assert_eq!(
            restored.states()[binding.id()].burst_remaining,
            expected_rem
        );
    }

    // Opportunity 3: cap exhausted -> no fire, no search choice
    let eval3 = restored
        .evaluate_opportunity(&network_opportunity(3), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("post-burst opp3 should succeed: {error}"));
    assert!(eval3.actions.is_empty());
    assert!(eval3.search_choices.is_empty());
    assert_eq!(restored.states()[binding.id()].fires_committed, 3);
    assert_eq!(restored.states()[binding.id()].burst_remaining, 0);

    // Tampered checkpoint with fires_committed + burst_remaining > max_fires_per_path fails closed
    let mut tampered = mid_burst_cp;
    tampered
        .bindings
        .get_mut(binding.id())
        .unwrap_or_else(|| panic!("binding state must exist"))
        .burst_remaining = 3; // 1 + 3 = 4 > 3
    assert!(matches!(
        FaultBindingRuntime::restore(
            &program,
            vec![binding],
            &NoArtifacts,
            seed,
            FaultResourceLimits::default(),
            &tampered,
        ),
        Err(BindingRuntimeError::CheckpointState)
    ));
}

#[test]
fn node_lifecycle_noop_coupled_cache_loss_and_budgeted_boundary_branch_outcome() {
    // 1. Validate coupled_volatile_cache_loss rules and backward-compatible serde
    for valid_transition in [
        NodeLifecycleTransition::PowerCycle,
        NodeLifecycleTransition::Crash,
        NodeLifecycleTransition::PowerOff,
    ] {
        let spec = NodeEffectSpecification::Lifecycle {
            transition: valid_transition,
            downtime_nanos: 0,
            boot_policy: NodeBootPolicy::Immediate,
            volatile_state_policy: NodeStatePolicy::Clear,
            device_state_policy: NodeStatePolicy::DeviceReset,
            coupled_volatile_cache_loss: true,
        };
        assert!(
            spec.validate().is_ok(),
            "{valid_transition:?} must allow coupled cache loss"
        );
        let json = serde_json::to_string(&spec)
            .unwrap_or_else(|error| panic!("serialize coupled lifecycle: {error}"));
        assert!(json.contains("coupled_volatile_cache_loss"));
        let decoded: NodeEffectSpecification = serde_json::from_str(&json)
            .unwrap_or_else(|error| panic!("deserialize coupled lifecycle: {error}"));
        assert_eq!(decoded, spec);
    }

    for invalid_transition in [
        NodeLifecycleTransition::NoOp,
        NodeLifecycleTransition::Boot,
        NodeLifecycleTransition::Reset,
        NodeLifecycleTransition::PermanentFailure,
    ] {
        let spec = NodeEffectSpecification::Lifecycle {
            transition: invalid_transition,
            downtime_nanos: 0,
            boot_policy: NodeBootPolicy::Immediate,
            volatile_state_policy: NodeStatePolicy::Clear,
            device_state_policy: NodeStatePolicy::Clear,
            coupled_volatile_cache_loss: true,
        };
        assert!(
            spec.validate().is_err(),
            "{invalid_transition:?} must reject coupled_volatile_cache_loss = true"
        );
    }

    let uncoupled = NodeEffectSpecification::Lifecycle {
        transition: NodeLifecycleTransition::PowerCycle,
        downtime_nanos: 0,
        boot_policy: NodeBootPolicy::Immediate,
        volatile_state_policy: NodeStatePolicy::Clear,
        device_state_policy: NodeStatePolicy::DeviceReset,
        coupled_volatile_cache_loss: false,
    };
    let uncoupled_json = serde_json::to_string(&uncoupled)
        .unwrap_or_else(|error| panic!("serialize uncoupled lifecycle: {error}"));
    assert!(!uncoupled_json.contains("coupled_volatile_cache_loss"));

    // 2. Budgeted BranchOutcome on boundary/cadence/impulse node.lifecycle and storage.volatile_cache_loss
    let boundary_prob = probability_program("boundary-prob", SignalDomain::VirtualTime, 50_000);
    let node_target = ResolvedTargetSet::new(
        vec![ResolvedFaultTarget::Node {
            node: object_id("node-a"),
        }],
        false,
    )
    .unwrap_or_else(|error| panic!("node target set should be valid: {error}"));
    let power_cycle_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Impulse,
        EffectSpecification::Node(NodeEffectSpecification::Lifecycle {
            transition: NodeLifecycleTransition::PowerCycle,
            downtime_nanos: 0,
            boot_policy: NodeBootPolicy::Immediate,
            volatile_state_policy: NodeStatePolicy::Clear,
            device_state_policy: NodeStatePolicy::DeviceReset,
            coupled_volatile_cache_loss: true,
        }),
    )
    .unwrap_or_else(|error| panic!("power-cycle effect should be valid: {error}"));

    // Unbudgeted BranchOutcome on boundary node.lifecycle must fail closed
    assert!(
        FaultBinding::new(
            object_id("unbudgeted-power-cycle"),
            vec![signal_id("boundary-prob")],
            BindingSampling::AtBoundary,
            BindingMapping::Hazard,
            TargetSelector::Exact(node_target.clone()),
            [FaultPhase::Boundary].into_iter().collect(),
            power_cycle_effect.clone(),
            None,
            BindingSearchPolicy::BranchOutcome {
                maximum_branches: positive("maximum_branches", 4),
                max_fires_per_path: None,
            },
            observability(),
            &boundary_prob,
        )
        .is_err()
    );

    // Budgeted BranchOutcome on AtBoundary node.lifecycle is admitted
    let budgeted_power_cycle = FaultBinding::new(
        object_id("budgeted-power-cycle"),
        vec![signal_id("boundary-prob")],
        BindingSampling::AtBoundary,
        BindingMapping::Hazard,
        TargetSelector::Exact(node_target.clone()),
        [FaultPhase::Boundary].into_iter().collect(),
        power_cycle_effect,
        None,
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: positive("maximum_branches", 4),
            max_fires_per_path: Some(positive("max_fires_per_path", 1)),
        },
        observability(),
        &boundary_prob,
    )
    .unwrap_or_else(|error| panic!("budgeted boundary node.lifecycle should admit: {error}"));

    // Budgeted BranchOutcome on CadenceNanos storage.volatile_cache_loss is admitted
    let block_target = ResolvedTargetSet::new(
        vec![ResolvedFaultTarget::BlockDevice {
            device: ContentHash::from_bytes(b"block-dev-a"),
        }],
        false,
    )
    .unwrap_or_else(|error| panic!("block target set should be valid: {error}"));
    let cache_loss_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Impulse,
        EffectSpecification::Storage(StorageEffectSpecification::VolatileCacheLoss {
            selector: StorageVolatileCacheLossSelector::All,
            loss: StorageVolatileCacheLossKind::PowerLoss,
        }),
    )
    .unwrap_or_else(|error| panic!("volatile cache loss effect should be valid: {error}"));
    assert!(
        FaultBinding::new(
            object_id("budgeted-cache-loss-cadence"),
            vec![signal_id("boundary-prob")],
            BindingSampling::CadenceNanos(positive("cadence_nanos", 1_000)),
            BindingMapping::Hazard,
            TargetSelector::Exact(block_target.clone()),
            [FaultPhase::Boundary].into_iter().collect(),
            cache_loss_effect.clone(),
            None,
            BindingSearchPolicy::BranchOutcome {
                maximum_branches: positive("maximum_branches", 4),
                max_fires_per_path: Some(positive("max_fires_per_path", 2)),
            },
            observability(),
            &boundary_prob,
        )
        .is_ok()
    );

    // Budgeted BranchOutcome on ImpulseOnEvent (AtEvent(VirtualTime)) for storage.volatile_cache_loss is admitted
    let impulse_prog = event_program("cache-loss-event", &[100, 200]);
    assert!(
        FaultBinding::new(
            object_id("budgeted-cache-loss-impulse"),
            vec![signal_id("cache-loss-event")],
            BindingSampling::AtEvent(BindingEventParent::VirtualTime),
            BindingMapping::ImpulseOnEvent,
            TargetSelector::Exact(block_target),
            [FaultPhase::Boundary].into_iter().collect(),
            cache_loss_effect,
            None,
            BindingSearchPolicy::BranchOutcome {
                maximum_branches: positive("maximum_branches", 4),
                max_fires_per_path: Some(positive("max_fires_per_path", 1)),
            },
            observability(),
            &impulse_prog,
        )
        .is_ok()
    );

    // 3. Execute budgeted boundary BranchOutcome on node.lifecycle: override true fires once, next boundary skips!
    let value_digest = mapped_values_digest(
        &[SignalValue::ProbabilityMillionths(50_000)],
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("value digest should succeed: {error}"));
    let (choice_id, choice_override) = outcome_override(
        &boundary_prob,
        &budgeted_power_cycle,
        None,
        value_digest,
        coordinate(10),
        0,
        true,
    );
    let mut overrides = BTreeMap::new();
    overrides.insert(choice_id, choice_override);
    let mut runtime = FaultBindingRuntime::new_with_search_overrides(
        &boundary_prob,
        vec![budgeted_power_cycle.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"boundary-branch-outcome-seed"),
        FaultResourceLimits::default(),
        overrides,
    )
    .unwrap_or_else(|error| panic!("boundary runtime should initialize: {error}"));

    let eval_first = runtime
        .evaluate_boundary(coordinate(10), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("first boundary should succeed: {error}"));
    assert_eq!(eval_first.actions.len(), 1);
    assert_eq!(
        runtime.states()[budgeted_power_cycle.id()].fires_committed,
        1
    );

    let eval_second = runtime
        .evaluate_boundary(coordinate(20), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("second boundary should succeed: {error}"));
    assert!(eval_second.actions.is_empty());
    assert!(eval_second.search_choices.is_empty());
    assert_eq!(
        runtime.states()[budgeted_power_cycle.id()].fires_committed,
        1
    );

    // 4. NodeLifecycleTransition::NoOp evaluates to NoAction without emitting actions or consuming budget
    let noop_effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Impulse,
        EffectSpecification::Node(NodeEffectSpecification::Lifecycle {
            transition: NodeLifecycleTransition::NoOp,
            downtime_nanos: 0,
            boot_policy: NodeBootPolicy::Immediate,
            volatile_state_policy: NodeStatePolicy::Preserve,
            device_state_policy: NodeStatePolicy::Preserve,
            coupled_volatile_cache_loss: false,
        }),
    )
    .unwrap_or_else(|error| panic!("NoOp lifecycle effect should be valid: {error}"));
    let noop_binding = FaultBinding::new(
        object_id("node-lifecycle-noop"),
        vec![signal_id("cache-loss-event")],
        BindingSampling::AtEvent(BindingEventParent::VirtualTime),
        BindingMapping::ImpulseOnEvent,
        TargetSelector::Exact(node_target),
        [FaultPhase::Boundary].into_iter().collect(),
        noop_effect,
        None,
        BindingSearchPolicy::Fixed,
        observability(),
        &impulse_prog,
    )
    .unwrap_or_else(|error| panic!("NoOp lifecycle binding should admit: {error}"));
    let mut noop_runtime = FaultBindingRuntime::new(
        &impulse_prog,
        vec![noop_binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"noop-lifecycle-seed"),
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("NoOp runtime should initialize: {error}"));
    let noop_eval = noop_runtime
        .evaluate_boundary(coordinate(100), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("NoOp boundary should succeed: {error}"));
    assert!(noop_eval.actions.is_empty());
    assert_eq!(noop_runtime.states()[noop_binding.id()].fires_committed, 0);
    assert_eq!(noop_runtime.total_fires_committed(), 0);
}
