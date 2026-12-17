//! Single-draw hazard resolution, `BranchOutcome` override, checkpoint, and replay regressions.

use super::*;

#[derive(Default)]
struct AcceptTracedActions {
    prepared: Option<PreparedActionBatch>,
}

impl FaultActionSink for AcceptTracedActions {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        let mut batch = prepared_actions(actions);
        for result in &mut batch.results {
            result.precondition = Some(ContentHash::from_bytes(b"hazard-test-precondition"));
        }
        self.prepared = Some(batch.clone());
        Ok(batch)
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        self.prepared
            .take()
            .filter(|prepared| prepared.transaction == transaction)
            .ok_or(FaultActionCommitError::Fatal(
                FaultRuntimeError::UnknownAdapterTransaction,
            ))
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        Ok(())
    }
}

fn hazard_program(probability_millionths: u32) -> SignalProgram {
    let shape = SignalShape::new(
        SignalValueType::ProbabilityMillionths,
        SignalUnit::ProbabilityMillionths,
        0,
    )
    .unwrap_or_else(|error| panic!("probability shape should be valid: {error}"));
    SignalProgram::new(
        vec![SignalNode {
            id: signal_id("hazard-prob"),
            domain: SignalDomain::Operation,
            output: shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::ProbabilityMillionths(probability_millionths),
            },
        }],
        vec![signal_id("hazard-prob")],
        SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("hazard program should be valid: {error}"))
}

fn hazard_binding(program: &SignalProgram, search: BindingSearchPolicy) -> FaultBinding {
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
    .unwrap_or_else(|error| panic!("hazard effect should be valid: {error}"));
    FaultBinding::new(
        object_id("hazard-single-draw"),
        vec![signal_id("hazard-prob")],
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

#[test]
fn hazard_branch_outcome_sets_authoritative_fired_and_roundtrips_trace_and_checkpoint() {
    let probability = 50_000_u32;
    let program = hazard_program(probability);
    let binding = hazard_binding(
        &program,
        BindingSearchPolicy::BranchOutcome {
            maximum_branches: PositiveU64::new("maximum_branches", 128)
                .unwrap_or_else(|error| panic!("branch bound should be valid: {error}")),
            max_fires_per_path: None,
        },
    );
    let seed = ContentHash::from_bytes(b"hazard-single-draw-seed");

    // 1. Compute exact SearchChoiceId for 100 sequential opportunities along the
    //    forced-Apply trajectory (transition_sequence = 0..100) and the forced-NoAction
    //    trajectory (transition_sequence = 0 for every opportunity).
    let opportunities: Vec<FaultOpportunity> = (0..100).map(network_opportunity).collect();
    let value_digest = mapped_values_digest(
        &[SignalValue::ProbabilityMillionths(probability)],
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("value digest should succeed: {error}"));
    let candidates_digest = ContentHash::from_canonical_material(
        "crucible.search-candidates.v1",
        "outcome=false;outcome=true",
    );
    let mut apply_overrides = BTreeMap::new();
    let mut no_action_overrides = BTreeMap::new();
    for (index, opportunity) in opportunities.iter().enumerate() {
        let apply_sample = search_decision_identity(
            &binding,
            value_digest,
            opportunity.coordinate(),
            0,
            u64::try_from(index).unwrap_or(u64::MAX),
        );
        let apply_choice_id = SearchChoiceId::new(
            program.id(),
            binding.id(),
            Some(opportunity.id()),
            apply_sample,
            candidates_digest,
        );
        apply_overrides.insert(
            apply_choice_id,
            SearchOverride {
                candidate_index: 1,
                candidates_digest,
                candidate: BindingSearchCandidate::Outcome(true),
                parent_branch: None,
            },
        );

        let no_action_sample =
            search_decision_identity(&binding, value_digest, opportunity.coordinate(), 0, 0);
        let no_action_choice_id = SearchChoiceId::new(
            program.id(),
            binding.id(),
            Some(opportunity.id()),
            no_action_sample,
            candidates_digest,
        );
        no_action_overrides.insert(
            no_action_choice_id,
            SearchOverride {
                candidate_index: 0,
                candidates_digest,
                candidate: BindingSearchCandidate::Outcome(false),
                parent_branch: None,
            },
        );
    }

    // 2. Forcing Apply must emit Hazard { probability_millionths: 50_000, fired: true } 100/100 times
    //    and record a replayable trace.
    let mut forced_apply = FaultBindingRuntime::new_with_search_overrides(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        FaultResourceLimits::default(),
        apply_overrides.clone(),
    )
    .unwrap_or_else(|error| panic!("forced-apply runtime should initialize: {error}"));
    let mut recorded_work_items = Vec::new();
    forced_apply
        .evaluate_boundary_traced(
            coordinate(0),
            0,
            &mut AcceptTracedActions::default(),
            None,
            &mut recorded_work_items,
        )
        .unwrap_or_else(|error| panic!("forced-apply boundary should succeed: {error}"));
    for opportunity in &opportunities {
        let evaluation = forced_apply
            .evaluate_opportunity_traced(
                opportunity,
                0,
                &mut AcceptTracedActions::default(),
                None,
                &mut recorded_work_items,
            )
            .unwrap_or_else(|error| panic!("forced-apply evaluation should succeed: {error}"));
        assert_eq!(evaluation.actions.len(), 1);
        assert_eq!(
            evaluation.actions[0].mapping_output.as_ref(),
            &ResolvedMappingOutput::Hazard {
                probability_millionths: probability,
                fired: true,
            }
        );
    }
    forced_apply
        .verify_search_overrides_consumed()
        .unwrap_or_else(|error| panic!("all Apply overrides must be consumed: {error}"));

    // 3. Forcing NoAction must suppress all 100 opportunities and record fired: false in state.
    let mut forced_no_action = FaultBindingRuntime::new_with_search_overrides(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        FaultResourceLimits::default(),
        no_action_overrides,
    )
    .unwrap_or_else(|error| panic!("forced-no-action runtime should initialize: {error}"));
    forced_no_action
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("forced-no-action boundary should succeed: {error}"));
    for opportunity in &opportunities {
        let evaluation = forced_no_action
            .evaluate_opportunity(opportunity, 0, &mut AcceptActions::default())
            .unwrap_or_else(|error| panic!("forced-no-action evaluation should succeed: {error}"));
        assert!(evaluation.actions.is_empty());
        assert_eq!(
            forced_no_action
                .states()
                .get(&object_id("hazard-single-draw"))
                .and_then(|state| state.mapping_output.as_ref()),
            Some(&ResolvedMappingOutput::Hazard {
                probability_millionths: probability,
                fired: false,
            })
        );
    }
    forced_no_action
        .verify_search_overrides_consumed()
        .unwrap_or_else(|error| panic!("all NoAction overrides must be consumed: {error}"));

    // 4. Canonical digest distinguishes fired=true vs fired=false; JSON & CBOR round-trip cleanly.
    let fired_output = ResolvedMappingOutput::Hazard {
        probability_millionths: probability,
        fired: true,
    };
    let quiet_output = ResolvedMappingOutput::Hazard {
        probability_millionths: probability,
        fired: false,
    };
    assert_ne!(
        resolved_mapping_output_digest(&fired_output, FaultResourceLimits::default())
            .unwrap_or_else(|error| panic!("fired digest should succeed: {error}")),
        resolved_mapping_output_digest(&quiet_output, FaultResourceLimits::default())
            .unwrap_or_else(|error| panic!("quiet digest should succeed: {error}")),
    );
    for output in [&fired_output, &quiet_output] {
        let json = serde_json::to_string(output)
            .unwrap_or_else(|error| panic!("hazard JSON encode failed: {error}"));
        let decoded_json: ResolvedMappingOutput = serde_json::from_str(&json)
            .unwrap_or_else(|error| panic!("hazard JSON decode failed: {error}"));
        assert_eq!(&decoded_json, output);

        let mut cbor = Vec::new();
        ciborium::into_writer(output, &mut cbor)
            .unwrap_or_else(|error| panic!("hazard CBOR encode failed: {error}"));
        let decoded_cbor: ResolvedMappingOutput = ciborium::from_reader(cbor.as_slice())
            .unwrap_or_else(|error| panic!("hazard CBOR decode failed: {error}"));
        assert_eq!(&decoded_cbor, output);
    }

    // 5. Checkpoint CBOR round-trip validates authoritative fired and rejects tampering.
    let checkpoint = forced_apply
        .checkpoint()
        .unwrap_or_else(|error| panic!("checkpoint should succeed: {error}"));
    let mut checkpoint_cbor = Vec::new();
    ciborium::into_writer(&checkpoint, &mut checkpoint_cbor)
        .unwrap_or_else(|error| panic!("checkpoint CBOR encode failed: {error}"));
    let checkpoint_decoded: BindingRuntimeCheckpoint =
        ciborium::from_reader(checkpoint_cbor.as_slice())
            .unwrap_or_else(|error| panic!("checkpoint CBOR decode failed: {error}"));
    FaultBindingRuntime::restore(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        seed,
        FaultResourceLimits::default(),
        &checkpoint_decoded,
    )
    .unwrap_or_else(|error| panic!("valid hazard checkpoint should restore: {error}"));

    let mut tampered = checkpoint;
    tampered
        .bindings
        .get_mut(&object_id("hazard-single-draw"))
        .unwrap_or_else(|| panic!("checkpoint must include hazard binding"))
        .mapping_output = Some(quiet_output);
    assert!(matches!(
        FaultBindingRuntime::restore(
            &program,
            vec![binding.clone()],
            &NoArtifacts,
            seed,
            FaultResourceLimits::default(),
            &tampered,
        ),
        Err(BindingRuntimeError::CheckpointState)
    ));

    // 6. ResolvedEffectTrace canonical_bytes + JSON round-trip replays cleanly in LockedEffect and RecomputedCause.
    let trace_json = serde_json::to_string(&recorded_work_items)
        .unwrap_or_else(|error| panic!("trace work items JSON encode failed: {error}"));
    let decoded_items: Vec<ResolvedReplayWorkItem> = serde_json::from_str(&trace_json)
        .unwrap_or_else(|error| panic!("trace work items JSON decode failed: {error}"));
    assert_eq!(decoded_items, recorded_work_items);

    for mode in [
        FaultReplayMode::LockedEffect,
        FaultReplayMode::RecomputedCause,
    ] {
        let trace_raw = ResolvedEffectTrace {
            mode,
            work_items: decoded_items.clone(),
            cursor: 0,
        };
        let trace_bytes = trace_raw
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("replay trace canonical_bytes failed: {error}"));
        let mut trace =
            ResolvedEffectTrace::from_canonical_bytes(&trace_bytes, FaultResourceLimits::default())
                .unwrap_or_else(|error| {
                    panic!("replay trace from_canonical_bytes failed: {error}")
                });
        assert_eq!(trace, trace_raw);
        let mut replay_runtime = FaultBindingRuntime::new_with_search_overrides(
            &program,
            vec![binding.clone()],
            &NoArtifacts,
            SignalBoundarySnapshot::default(),
            seed,
            FaultResourceLimits::default(),
            apply_overrides.clone(),
        )
        .unwrap_or_else(|error| panic!("replay runtime should initialize: {error}"));
        let mut ignored = Vec::new();
        replay_runtime
            .evaluate_boundary_traced(
                coordinate(0),
                0,
                &mut AcceptTracedActions::default(),
                Some(&mut trace),
                &mut ignored,
            )
            .unwrap_or_else(|error| panic!("trace boundary replay should succeed: {error}"));
        for opportunity in &opportunities {
            let evaluation = replay_runtime
                .evaluate_opportunity_traced(
                    opportunity,
                    0,
                    &mut AcceptTracedActions::default(),
                    Some(&mut trace),
                    &mut ignored,
                )
                .unwrap_or_else(|error| panic!("trace replay should succeed: {error}"));
            assert_eq!(evaluation.actions.len(), 1);
            assert_eq!(evaluation.actions[0].mapping_output.as_ref(), &fired_output);
        }
        assert_eq!(trace.cursor, trace.work_items.len());
    }
}
