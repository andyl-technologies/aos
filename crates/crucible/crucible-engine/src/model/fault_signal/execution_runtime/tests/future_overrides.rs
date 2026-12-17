//! Future `SearchOverride` splicing and cold-genesis equivalence tests for
//! [`OwnedFaultExecutionRuntime`].

use std::collections::BTreeMap;

use super::*;

fn multi_boundary_search_plan(limits: FaultResourceLimits) -> FaultSignalPlan {
    let target = ResolvedFaultTarget::NetworkSegment {
        segment: object_id("future-splice-segment"),
        direction: FaultDirection::AToB,
    };
    let output = signal_id("network-delay");
    let program = SignalProgram::new(
        vec![SignalNode {
            id: output.clone(),
            domain: SignalDomain::VirtualTime,
            output: SignalShape::new(SignalValueType::U64, SignalUnit::VirtualNanoseconds, 0)
                .unwrap_or_else(|error| panic!("test signal shape: {error}")),
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::U64(5),
            },
        }],
        vec![output],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("test signal program: {error}"));
    let targets = ResolvedTargetSet::new(vec![target], false)
        .unwrap_or_else(|error| panic!("test target set: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
            delay_nanos: Some(
                PositiveU64::new("delay_nanos", 1)
                    .unwrap_or_else(|error| panic!("test delay: {error}")),
            ),
            distance_velocity_lookup: None,
        }),
    )
    .unwrap_or_else(|error| panic!("test effect: {error}"));
    let binding = FaultBinding::new(
        object_id("network-delay-binding"),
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
    .unwrap_or_else(|error| panic!("test binding: {error}"));
    FaultSignalPlan::new(vec![program], vec![binding], limits)
        .unwrap_or_else(|error| panic!("test plan: {error}"))
}

fn discover_choices(
    plan: &FaultSignalPlan,
    seed: ContentHash,
    ticks: &[u64],
    initial_overrides: BTreeMap<SearchChoiceId, SearchOverride>,
) -> Vec<(u64, BindingSearchChoice)> {
    let mut runtime = OwnedFaultExecutionRuntime::new_with_search_overrides(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
        initial_overrides,
    )
    .unwrap_or_else(|error| panic!("discovery runtime: {error}"));
    let mut backend = HostFaultActionSink::new(plan.resource_limits());
    let mut choices = Vec::with_capacity(ticks.len());
    for &tick in ticks {
        let eval = runtime
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: tick,
                    retired_instructions: None,
                },
                0,
                &mut backend,
            )
            .unwrap_or_else(|error| panic!("discovery boundary {tick}: {error}"));
        assert_eq!(eval.search_choices.len(), 1);
        choices.push((tick, eval.search_choices[0].clone()));
    }
    choices
}

fn override_for_candidate(
    choice: &BindingSearchChoice,
    parent_tag: &[u8],
    candidate_index: usize,
) -> (SearchChoiceId, SearchOverride) {
    let decisions = choice.override_decisions(ContentHash::from_bytes(parent_tag));
    SearchOverride::from_override_decision(&decisions[candidate_index])
        .unwrap_or_else(|| panic!("candidate decision {candidate_index} should decode"))
}

#[test]
fn install_future_search_overrides_restored_run_is_bit_identical_to_cold_genesis() {
    let plan = multi_boundary_search_plan(FaultResourceLimits::default());
    let seed = ContentHash::from_bytes(b"future-overrides-cold-genesis-equiv");

    // Step 1: discover choice at t = 10, choose candidate 1 as consumed prefix A.
    let first_discovery = discover_choices(&plan, seed, &[10], BTreeMap::new());
    let (id_10, ov_10) = override_for_candidate(&first_discovery[0].1, b"parent-10", 1);

    // Discover choices at t = 20 and t = 30 under prefix A so transition_sequence
    // matches the exact prefix execution path.
    let second_discovery = discover_choices(
        &plan,
        seed,
        &[10, 20],
        BTreeMap::from([(id_10, ov_10.clone())]),
    );
    let (id_20, ov_20) = override_for_candidate(&second_discovery[1].1, b"parent-20", 0);

    let third_discovery = discover_choices(
        &plan,
        seed,
        &[10, 20, 30],
        BTreeMap::from([(id_10, ov_10.clone()), (id_20, ov_20.clone())]),
    );
    let (id_30, ov_30) = override_for_candidate(&third_discovery[2].1, b"parent-30", 1);

    // Step 2: run anchor up to T_anchor = 10 with prefix A = {id_10 -> ov_10}
    // plus one stale unconsumed future override that splicing must cleanly replace.
    let stale_choice = discover_choices(
        &plan,
        seed,
        &[10, 20],
        BTreeMap::from([(id_10, ov_10.clone())]),
    );
    let (stale_id, stale_ov) =
        override_for_candidate(&stale_discovery_choice(&stale_choice[1].1), b"stale-20", 1);
    assert_eq!(stale_id, id_20);

    let mut anchor = OwnedFaultExecutionRuntime::new_with_search_overrides(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
        BTreeMap::from([(id_10, ov_10.clone()), (stale_id, stale_ov)]),
    )
    .unwrap_or_else(|error| panic!("anchor runtime: {error}"));
    let mut anchor_backend = HostFaultActionSink::new(plan.resource_limits());
    anchor
        .evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 10,
                retired_instructions: None,
            },
            0,
            &mut anchor_backend,
        )
        .unwrap_or_else(|error| panic!("anchor t=10: {error}"));
    let anchor_checkpoint = anchor.checkpoint().clone();
    let anchor_checkpoint_id = anchor_checkpoint
        .content_id()
        .unwrap_or_else(|error| panic!("anchor content_id: {error}"));

    // Step 3: restore from anchor, verify cached checkpoint, then splice strictly
    // future overrides F = {id_20 -> ov_20 @ 20, id_30 -> ov_30 @ 30}.
    let mut restored = OwnedFaultExecutionRuntime::restore(
        plan.clone(),
        Arc::new(NoArtifacts),
        seed,
        manifests(),
        anchor_checkpoint,
    )
    .unwrap_or_else(|error| panic!("restore anchor: {error}"));
    assert_eq!(
        restored.consumed_search_overrides(),
        BTreeMap::from([(id_10, ov_10.clone())])
    );
    assert_eq!(
        restored.scheduler_cursor(),
        Some(FaultSchedulerCursor {
            virtual_ticks: 10,
            same_coordinate_sequence: 0,
        })
    );
    assert_eq!(
        restored
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("pre-splice id: {error}")),
        anchor_checkpoint_id
    );

    restored
        .install_future_search_overrides([
            FutureSearchOverride::at_frontier(id_20, ov_20.clone(), 20),
            FutureSearchOverride::at_frontier(id_30, ov_30.clone(), 30),
        ])
        .unwrap_or_else(|error| panic!("install future overrides: {error}"));

    // Cached checkpoint MUST be invalidated and incremental size MUST stay exact.
    let post_splice_bytes = restored
        .checkpoint()
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("post-splice bytes: {error}"));
    assert_ne!(
        ContentHash::from_bytes(&post_splice_bytes),
        anchor_checkpoint_id
    );
    assert_eq!(
        restored
            .tracked_checkpoint_bytes()
            .unwrap_or_else(|error| panic!("tracked bytes: {error}")),
        u64::try_from(post_splice_bytes.len())
            .unwrap_or_else(|error| panic!("len fits u64: {error}"))
    );
    // Consumed prefix MUST remain intact.
    assert_eq!(
        restored.consumed_search_overrides(),
        BTreeMap::from([(id_10, ov_10.clone())])
    );

    // Advance restored runtime through suffix t = 20, 30.
    let mut restored_backend = anchor_backend;
    for tick in [20, 30] {
        restored
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: tick,
                    retired_instructions: None,
                },
                0,
                &mut restored_backend,
            )
            .unwrap_or_else(|error| panic!("restored t={tick}: {error}"));
    }
    restored
        .verify_search_overrides_consumed()
        .unwrap_or_else(|error| panic!("restored overrides consumed: {error}"));

    // Step 4: run cold genesis with S = A U F across t = 10, 20, 30.
    let mut cold = OwnedFaultExecutionRuntime::new_with_search_overrides(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
        BTreeMap::from([(id_10, ov_10), (id_20, ov_20), (id_30, ov_30)]),
    )
    .unwrap_or_else(|error| panic!("cold runtime: {error}"));
    let mut cold_backend = HostFaultActionSink::new(plan.resource_limits());
    for tick in [10, 20, 30] {
        cold.evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: tick,
                retired_instructions: None,
            },
            0,
            &mut cold_backend,
        )
        .unwrap_or_else(|error| panic!("cold t={tick}: {error}"));
    }
    cold.verify_search_overrides_consumed()
        .unwrap_or_else(|error| panic!("cold overrides consumed: {error}"));

    // Bit-exact cold-genesis equivalence.
    assert_eq!(restored.checkpoint(), cold.checkpoint());
    assert_eq!(
        restored
            .checkpoint()
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("restored final bytes: {error}")),
        cold.checkpoint()
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("cold final bytes: {error}")),
    );
    assert_eq!(restored_backend.state(), cold_backend.state());
}

fn stale_discovery_choice(choice: &BindingSearchChoice) -> BindingSearchChoice {
    choice.clone()
}

#[test]
fn install_future_search_overrides_fails_closed_on_poison_collision_retroactive_duplicate_and_limits()
 {
    let limits = FaultResourceLimits {
        search_choices_per_state: 2,
        ..FaultResourceLimits::default()
    };
    let discovery_plan = multi_boundary_search_plan(FaultResourceLimits::default());
    let plan = multi_boundary_search_plan(limits);
    let seed = ContentHash::from_bytes(b"future-overrides-fail-closed");

    let d1 = discover_choices(&discovery_plan, seed, &[10], BTreeMap::new());
    let (id_10, ov_10) = override_for_candidate(&d1[0].1, b"p10", 1);
    let d2 = discover_choices(
        &discovery_plan,
        seed,
        &[10, 20],
        BTreeMap::from([(id_10, ov_10.clone())]),
    );
    let (id_20, ov_20) = override_for_candidate(&d2[1].1, b"p20", 0);
    let d3 = discover_choices(
        &discovery_plan,
        seed,
        &[10, 20, 30],
        BTreeMap::from([(id_10, ov_10.clone()), (id_20, ov_20.clone())]),
    );
    let (id_30, ov_30) = override_for_candidate(&d3[2].1, b"p30", 1);

    let mut owner = OwnedFaultExecutionRuntime::new_with_search_overrides(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
        BTreeMap::from([(id_10, ov_10.clone())]),
    )
    .unwrap_or_else(|error| panic!("owner: {error}"));
    let mut backend = HostFaultActionSink::new(limits);
    owner
        .evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 10,
                retired_instructions: None,
            },
            0,
            &mut backend,
        )
        .unwrap_or_else(|error| panic!("owner t=10: {error}"));

    let baseline_id = owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("baseline id: {error}"));
    let baseline_bytes = owner
        .tracked_checkpoint_bytes()
        .unwrap_or_else(|error| panic!("baseline tracked bytes: {error}"));

    let assert_unchanged = |runtime: &OwnedFaultExecutionRuntime, case: &str| {
        assert_eq!(
            runtime
                .checkpoint()
                .content_id()
                .unwrap_or_else(|error| panic!("{case} content_id: {error}")),
            baseline_id,
            "{case} must leave checkpoint unchanged"
        );
        assert_eq!(
            runtime
                .tracked_checkpoint_bytes()
                .unwrap_or_else(|error| panic!("{case} tracked bytes: {error}")),
            baseline_bytes,
            "{case} must leave tracked bytes unchanged"
        );
    };

    // 1. Collision with consumed_search_overrides.
    assert!(matches!(
        owner.install_future_search_overrides([FutureSearchOverride::at_frontier(
            id_10,
            ov_10.clone(),
            20,
        )]),
        Err(FaultExecutionError::Binding(
            BindingRuntimeError::SearchChoice
        ))
    ));
    assert_unchanged(&owner, "consumed collision");

    // 2. Retroactive frontier (equal to cursor and strictly before cursor).
    assert!(matches!(
        owner.install_future_search_overrides([FutureSearchOverride::at_frontier(
            id_20,
            ov_20.clone(),
            10,
        )]),
        Err(FaultExecutionError::Binding(
            BindingRuntimeError::SearchChoice
        ))
    ));
    assert_unchanged(&owner, "retroactive equal frontier");

    assert!(matches!(
        owner.install_future_search_overrides([FutureSearchOverride::at_frontier(
            id_20,
            ov_20.clone(),
            5,
        )]),
        Err(FaultExecutionError::Binding(
            BindingRuntimeError::SearchChoice
        ))
    ));
    assert_unchanged(&owner, "retroactive earlier frontier");

    // 3. Duplicate SearchChoiceId keys.
    assert!(matches!(
        owner.install_future_search_overrides([
            FutureSearchOverride::at_frontier(id_20, ov_20.clone(), 20),
            FutureSearchOverride::at_frontier(id_20, ov_20.clone(), 25),
        ]),
        Err(FaultExecutionError::Binding(
            BindingRuntimeError::SearchChoice
        ))
    ));
    assert_unchanged(&owner, "duplicate future key");

    // 4. Resource limit exceeded (1 consumed + 2 future = 3 > search_choices_per_state = 2).
    assert!(matches!(
        owner.install_future_search_overrides([
            FutureSearchOverride::at_frontier(id_20, ov_20.clone(), 20),
            FutureSearchOverride::at_frontier(id_30, ov_30.clone(), 30),
        ]),
        Err(FaultExecutionError::Binding(
            BindingRuntimeError::ResourceLimit(FaultResourceLimitError::Exceeded {
                field: "search_choices_per_state",
                ..
            })
        ))
    ));
    assert_unchanged(&owner, "resource limit exceeded");

    // 5. fat_checkpoint_bytes exceeded leaves state unchanged.
    let baseline_empty = OwnedFaultExecutionRuntime::new(
        discovery_plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("baseline empty owner: {error}"));
    let empty_len = baseline_empty
        .checkpoint()
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("tight bytes: {error}"))
        .len();
    let tight_limits = FaultResourceLimits {
        fat_checkpoint_bytes: u64::try_from(empty_len + 8)
            .unwrap_or_else(|error| panic!("len fits u64: {error}")),
        ..FaultResourceLimits::default()
    };
    let tight_plan = multi_boundary_search_plan(tight_limits);
    let mut tight_owner = OwnedFaultExecutionRuntime::new(
        tight_plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("tight owner: {error}"));
    let tight_before = tight_owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("tight before: {error}"));
    assert!(
        tight_owner
            .install_future_search_overrides([
                FutureSearchOverride::at_frontier(id_20, ov_20.clone(), 20),
                FutureSearchOverride::at_frontier(id_30, ov_30, 30),
            ])
            .is_err()
    );
    assert_eq!(
        tight_owner
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("tight after: {error}")),
        tight_before
    );

    // 6. Poisoned runtime fails closed.
    let mut poisoned = owner.clone();
    poisoned.poison();
    assert!(matches!(
        poisoned.install_future_search_overrides([FutureSearchOverride::at_frontier(
            id_20, ov_20, 20,
        )]),
        Err(FaultExecutionError::Poisoned)
    ));
}
