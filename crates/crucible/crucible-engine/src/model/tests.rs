//! Model unit tests separated from production state and codec code.

use super::*;

#[test]
fn compact_schedule_rejects_collection_reservations_larger_than_remaining_input() {
    let mut outer = Schedule::empty().to_compact_binary();
    let outer_count = outer.len() - std::mem::size_of::<u64>();
    outer[outer_count..].copy_from_slice(&1_000_000_u64.to_le_bytes());
    let error = Schedule::from_compact_binary(&outer)
        .expect_err("a schedule count cannot reserve beyond its encoded input");
    assert!(error.to_string().contains("remaining binary input"));

    let schedule = Schedule::from_decisions([Decision::DeliveryOrder(DeliveryOrderDecision {
        at: VirtualTime { ticks: 0 },
        order: Vec::new(),
    })]);
    let mut nested = schedule.to_compact_binary();
    let delivery_count = nested.len() - std::mem::size_of::<u64>();
    nested[delivery_count..].copy_from_slice(&1_000_000_u64.to_le_bytes());
    let error = Schedule::from_compact_binary(&nested)
        .expect_err("a delivery-order count cannot reserve beyond its encoded input");
    assert!(error.to_string().contains("remaining binary input"));
}

#[test]
fn failure_findings_ledger_orders_signed_findings_and_rejects_conflicts() -> Result<(), EngineError>
{
    let artifact_a = ContentHash::from_bytes(b"signed-finding-artifact-a");
    let artifact_b = ContentHash::from_bytes(b"signed-finding-artifact-b");
    let signature_a = failure_signature_for_test("signed-ledger/property-a");
    let signature_b = failure_signature_for_test("signed-ledger/property-b");
    let ledger = FailureFindingsLedger::from_signed_findings([
        FailureClusterFinding::new(artifact_b, signature_b),
        FailureClusterFinding::new(artifact_a, signature_a.clone()),
        FailureClusterFinding::new(artifact_a, signature_a.clone()),
    ])?;

    let mut expected = vec![artifact_a, artifact_b];
    expected.sort();
    assert_eq!(ledger.artifact_count(), 2);
    assert!(ledger.artifacts.is_empty());
    assert_eq!(
        ledger
            .signed_findings()
            .iter()
            .map(|finding| finding.reproduction_artifact)
            .collect::<Vec<_>>(),
        expected
    );
    assert!(
        ledger
            .canonical_material()
            .contains("signed_finding_count=2")
    );
    assert!(
        ledger
            .canonical_material()
            .contains("finding.0.signature_BEGIN")
    );

    let error = FailureFindingsLedger::from_signed_findings([
        FailureClusterFinding::new(artifact_a, signature_a),
        FailureClusterFinding::new(
            artifact_a,
            failure_signature_for_test("signed-ledger/conflicting-property"),
        ),
    ])
    .expect_err("conflicting signed findings must be rejected");
    assert!(matches!(
        error,
        EngineError::UnifiedOperationEvidenceMismatch {
            operation: "failure-findings-ledger",
            ..
        }
    ));
    Ok(())
}

#[test]
fn sampled_search_offset_localizes_bisection_sequence() -> Result<(), EngineError> {
    let node = NodeId {
        name: String::from("sampled-offset-node"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("sampled-search-offset"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 222 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?;
    let scenario = world.scenario_def();
    let genesis = Configuration::genesis(scenario.clone());
    let decision = crate::test_support::typed_search_decision_for_test("sampled-offset/decision")?;
    let baked = baked_genesis_with_search_frontier(&world, vec![decision.clone()])?;
    let mut graph = TemporalGraph::empty().with_baked_genesis(&scenario, baked)?;
    let child = try_step(&genesis, decision)?;
    let corrupt_checkpoint = Checkpoint::from_recorded_configuration(
        &child,
        Some(&genesis),
        VirtualTime::default(),
        BTreeMap::from([(
            node.clone(),
            Icount {
                retired: 222 + child.schedule.len() as u64,
            },
        )]),
        CheckpointKind::Fat,
        BTreeMap::from([(
            node,
            NodeBlobRef::baked(ContentHash::from_canonical_material(
                "crucible.test.sampled-search-offset.v1",
                "wrong-fat-vm-blob",
            )),
        )]),
    )?;
    graph.cache_snapshot(&child, corrupt_checkpoint)?;
    let config = SearchReplayOracleSamplingConfig::new(
        1,
        1,
        "sampled-search-offset-localizes-bisection-sequence",
    )?;

    let error = match graph.search_with_replay_oracle_sampling_offset(
        &genesis,
        FrontierReductionPolicy::none(),
        MaterializationPolicy::with_budget(1),
        MaterializationTrigger::RepeatedForkSource,
        &config,
        3,
    ) {
        Ok(_) => panic!("sampled corrupt search materialization should fail with bisection"),
        Err(error) => error,
    };
    let EngineError::SearchReplayOracleMismatch { bisection, .. } = error else {
        panic!("sampled corrupt search materialization should request bisection");
    };

    assert_eq!(bisection.sequence, 3);
    assert_eq!(bisection.checkpoint, child.id());
    assert_eq!(
        bisection.reason,
        "sampled fat checkpoint differs from thin reconstruction"
    );
    Ok(())
}

fn failure_signature_for_test(property: &str) -> FailureSignature {
    let coverage = ContentHash::from_bytes(property.as_bytes());
    FailureSignature {
        failure_kind: FailureKind::PropertyViolation,
        property: Some(FailurePropertyKey {
            id: AssertionId::from_name(property),
            quantifier: AssertionQuantifierKind::Always,
        }),
        first_failing_point: FailureFirstFailingPoint {
            event_kind: String::from("assertion_state_changed"),
            faulting_node: None,
        },
        coverage_class: FailureCoverageClass::from_coverage_fingerprint(coverage),
        evidence_binding: coverage,
        causal_slice_hash: Some(coverage),
        causal_cone: Some(FailureCausalCone::from_canonical_material(property)),
        at_icount_report_only: None,
    }
}

fn baked_genesis_with_search_frontier(
    world: &World,
    decisions: Vec<Decision>,
) -> Result<GenesisCheckpoint, EngineError> {
    let mut baked = bake(world)?;
    let state = baked.checkpoint.state.as_ref().ok_or(
        EngineError::CheckpointMaterializedStateIncomplete {
            checkpoint: baked.checkpoint.id,
            reason: "missing-test-genesis-state",
        },
    )?;
    let mut scheduler = state.scheduler.clone();
    scheduler.search_frontier =
        SearchFrontierChoices::from_decision_sequences(decisions.into_iter().map(std::iter::once));
    baked.checkpoint.state = Some(MaterializedState::from_components_with_event_log_segments(
        state.vm_snapshots.clone(),
        state.device_overlays.clone(),
        scheduler,
        state.decision_rng.clone(),
        state.event_log,
        state.event_log_segments.clone(),
    ));
    Ok(baked)
}

struct PanickingSearchGraphSink;

impl crate::formal_trace::FormalEventSink for PanickingSearchGraphSink {
    fn channel_mask(&self) -> crate::formal_trace::TraceChannelMask {
        crate::formal_trace::TraceChannel::SEARCH_GRAPH.mask()
    }

    fn record(&self, _event: crate::formal_trace::FormalTraceEvent) {
        panic!("observer panic must never perturb temporal search graph reduction");
    }
}

#[test]
fn search_graph_formal_trace_is_zero_perturbation_across_expansion_and_por()
-> Result<(), EngineError> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::sync::Arc;

    use crate::formal_trace::{
        FormalEventSink, FormalTraceEvent, NoopFormalEventSink, TraceChannel, VecFormalEventSink,
    };

    let node_a = NodeId {
        name: String::from("node-a"),
    };
    let node_b = NodeId {
        name: String::from("node-b"),
    };
    let make_world_node = |id: NodeId| WorldNode {
        id,
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("search-graph-formal-trace"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 10 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    };
    let world = World::from_nodes(vec![
        make_world_node(node_a.clone()),
        make_world_node(node_b.clone()),
    ])?;
    let scenario = world.scenario_def();
    let genesis = Configuration::genesis(scenario.clone());
    let baked = bake(&world)?;

    let preemption_a = Decision::Preemption(PreemptionDecision {
        node: node_a.clone(),
        at: SimInstant { ticks: 10 },
        kind: PreemptionKind::VcpuSwitch {
            from_vcpu: VcpuId { index: 0 },
            to_vcpu: VcpuId { index: 0 },
        },
    });
    let preemption_b = Decision::Preemption(PreemptionDecision {
        node: node_b.clone(),
        at: SimInstant { ticks: 10 },
        kind: PreemptionKind::VcpuSwitch {
            from_vcpu: VcpuId { index: 0 },
            to_vcpu: VcpuId { index: 0 },
        },
    });
    // Pick the non-canonical first step so the second step triggers POR pruning.
    let (first_non_canonical, second_canonical) =
        if preemption_a.reduction_order_key() > preemption_b.reduction_order_key() {
            (preemption_a.clone(), preemption_b.clone())
        } else {
            (preemption_b.clone(), preemption_a.clone())
        };
    let por_policy = FrontierReductionPolicy::none().with_partial_order(
        PartialOrderReductionPolicy::new().with_independent_pair(&preemption_a, &preemption_b),
    );
    let peers_class = SymmetryClassId {
        name: String::from("peers"),
    };
    let sym_policy = FrontierReductionPolicy::none().with_symmetry_classes(
        SymmetryReductionClasses::new()
            .with_node_class(node_a.clone(), peers_class.clone())
            .with_node_class(node_b.clone(), peers_class),
    );

    let run_with_sink = |formal_sink: Arc<dyn FormalEventSink>| -> Result<_, EngineError> {
        let mut graph = TemporalGraph::empty()
            .with_baked_genesis(&scenario, baked.clone())?
            .with_formal_sink(formal_sink);

        // 1. Expand root with both independent preemptions (explored children).
        let root_report = graph.enumerate_frontier_reduced(
            &genesis,
            vec![first_non_canonical.clone(), second_canonical.clone()],
            por_policy.clone(),
        )?;
        assert_eq!(root_report.explored.len(), 2);
        assert!(root_report.covered.is_empty());

        // 2. From the non-canonical child, applying the canonical peer decision is POR-pruned.
        let non_canonical_child = try_step(&genesis, first_non_canonical.clone())?;
        let por_report = graph.enumerate_frontier_reduced(
            &non_canonical_child,
            vec![second_canonical.clone()],
            por_policy.clone(),
        )?;
        assert!(por_report.explored.is_empty());
        assert_eq!(por_report.covered.len(), 1);
        assert_eq!(
            por_report.covered[0].reason,
            FrontierReductionReason::PartialOrder
        );

        // 3. Symmetry reduction over materialized checkpoints of the two peer children.
        let child_a = try_step(&genesis, preemption_a.clone())?;
        let child_b = try_step(&genesis, preemption_b.clone())?;
        let _ = graph.materialize_hot_checkpoint(
            &child_a,
            MaterializationPolicy::with_budget(8),
            MaterializationTrigger::RepeatedForkSource,
        )?;
        let _ = graph.materialize_hot_checkpoint(
            &child_b,
            MaterializationPolicy::with_budget(8),
            MaterializationTrigger::RepeatedForkSource,
        )?;
        let sym_report = graph.enumerate_frontier_reduced(
            &genesis,
            vec![preemption_a.clone(), preemption_b.clone()],
            sym_policy.clone(),
        )?;

        let mut hasher = DefaultHasher::new();
        graph.hash(&mut hasher);
        let graph_hash = hasher.finish();
        Ok((graph, graph_hash, root_report, por_report, sym_report))
    };

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SEARCH_GRAPH.mask()));
    let (base_graph, base_hash, base_root, base_por, base_sym) =
        run_with_sink(Arc::new(NoopFormalEventSink))?;
    let (obs_graph, obs_hash, obs_root, obs_por, obs_sym) =
        run_with_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>)?;
    let (panic_graph, panic_hash, panic_root, panic_por, panic_sym) =
        run_with_sink(Arc::new(PanickingSearchGraphSink))?;

    assert_eq!(base_graph, obs_graph);
    assert_eq!(base_graph, panic_graph);
    assert_eq!(base_hash, obs_hash);
    assert_eq!(base_hash, panic_hash);
    assert_eq!(base_root, obs_root);
    assert_eq!(base_root, panic_root);
    assert_eq!(base_por, obs_por);
    assert_eq!(base_por, panic_por);
    assert_eq!(base_sym, obs_sym);
    assert_eq!(base_sym, panic_sym);

    let events = sink.snapshot();
    // Root admission has parent_id = None, reduction_kind = "none", pruned = false.
    assert!(matches!(
        events.first(),
        Some(FormalTraceEvent::SearchGraphFrontierEvent {
            parent_id: None,
            reduction_kind,
            pruned: false,
            ..
        }) if reduction_kind == "none"
    ));
    // At least one explored child with parent_id = Some(_), pruned = false.
    assert!(events.iter().any(|event| matches!(
        event,
        FormalTraceEvent::SearchGraphFrontierEvent {
            parent_id: Some(_),
            reduction_kind,
            pruned: false,
            ..
        } if reduction_kind == "none"
    )));
    // POR-pruned candidate emitted with reduction_kind = "partial_order", pruned = true.
    assert!(events.iter().any(|event| matches!(
        event,
        FormalTraceEvent::SearchGraphFrontierEvent {
            parent_id: Some(_),
            reduction_kind,
            pruned: true,
            ..
        } if reduction_kind == "partial_order"
    )));
    // If symmetry covered a peer child, verify reduction_kind = "symmetry", pruned = true.
    if !obs_sym.covered.is_empty() {
        assert!(events.iter().any(|event| matches!(
            event,
            FormalTraceEvent::SearchGraphFrontierEvent {
                parent_id: Some(_),
                reduction_kind,
                pruned: true,
                ..
            } if reduction_kind == "symmetry"
        )));
    }

    let ndjson = sink.to_ndjson().unwrap_or_else(|error| {
        panic!("search graph formal trace should encode as ndjson: {error}")
    });
    for line in ndjson.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should parse as json: {error}"));
        assert_eq!(value["kind"], "search_graph_frontier_event");
        let decoded: FormalTraceEvent = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should deserialize: {error}"));
        assert_eq!(decoded.channel(), TraceChannel::SEARCH_GRAPH);
    }
    Ok(())
}
