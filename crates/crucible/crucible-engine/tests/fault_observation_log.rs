//! Checks that signal-driven fault evidence uses the canonical event log.

#![forbid(unsafe_code)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup.
#![allow(clippy::expect_used)]

use crucible_engine::{
    ContentHash, ExactLocalEvent, NetworkLookahead, NodeCounter, NodeId, SchedulerEventLogClass,
    SchedulerEventLogPayload, SchedulerLivenessScenario, SchedulerNodeActivity, SchedulerNodeId,
    SchedulerScenarioNode, SchedulingNodeKind, SimInstant, SingleScheduler, VirtualTime,
    model::{FaultCoordinate, FaultObjectId, FaultObservation, FaultObservationKind},
};

#[test]
fn fault_observations_append_as_typed_causal_evidence() {
    let scenario = SchedulerLivenessScenario::from_canonical_material(
        "fault-observation-log",
        8,
        SimInstant { ticks: 100 },
        vec![SchedulerScenarioNode {
            id: SchedulerNodeId {
                node: NodeId {
                    name: String::from("node-a"),
                },
                kind: SchedulingNodeKind::Vm,
            },
            counter: NodeCounter { ticks: 0 },
            activity: SchedulerNodeActivity::Runnable,
            network_lookahead: NetworkLookahead::Infinite,
            exact_local_event: ExactLocalEvent::NoArmedTimer,
        }],
        Vec::new(),
    );
    let mut scheduler = SingleScheduler::new(scenario).expect("scenario should build");
    let observation = FaultObservation {
        semantic_version: 1,
        kind: FaultObservationKind::EffectApplied,
        coordinate: FaultCoordinate {
            virtual_ticks: 37,
            retired_instructions: Some(91),
        },
        binding: Some(FaultObjectId::parse("network-delay").expect("test binding id should parse")),
        target: None,
        opportunity: Some(ContentHash::from_bytes(b"opportunity")),
        evidence: ContentHash::from_bytes(b"applied evidence"),
    };

    let append = scheduler
        .append_fault_observations([observation.clone()])
        .expect("fault evidence should append");

    assert_eq!(append.entries.len(), 1);
    let entry = &append.entries[0];
    assert_eq!(entry.sequence(), 0);
    assert_eq!(entry.at(), VirtualTime { ticks: 37 });
    assert_eq!(entry.class(), SchedulerEventLogClass::Causal);
    assert_eq!(entry.event_payload().kind(), "effect_applied");
    assert_eq!(
        entry.payload(),
        &SchedulerEventLogPayload::FaultObservation(observation)
    );
    assert_eq!(
        entry.event_payload().string("binding"),
        Some("network-delay")
    );
    assert_eq!(
        entry.event_payload().string("evidence"),
        Some(
            ContentHash::from_bytes(b"applied evidence")
                .to_hex()
                .as_str()
        )
    );
    assert!(entry.has_valid_content_hash());
    assert!(
        append
            .segment_text
            .contains("entry.payload.kind=effect_applied")
    );
    assert!(append.segment_hash.is_some());
    assert_eq!(scheduler.event_log_offset(), append.offset);
}

#[test]
fn fault_observations_before_current_boundary_preserve_monotonic_condition_prefix() {
    let scenario = SchedulerLivenessScenario::from_canonical_material(
        "fault-observation-monotonic-prefix",
        8,
        SimInstant { ticks: 100 },
        vec![SchedulerScenarioNode {
            id: SchedulerNodeId {
                node: NodeId {
                    name: String::from("node-a"),
                },
                kind: SchedulingNodeKind::Vm,
            },
            counter: NodeCounter { ticks: 0 },
            activity: SchedulerNodeActivity::Runnable,
            network_lookahead: NetworkLookahead::Infinite,
            exact_local_event: ExactLocalEvent::NoArmedTimer,
        }],
        Vec::new(),
    );
    let mut scheduler = SingleScheduler::new(scenario).expect("scenario should build");
    scheduler
        .append_evaluation_boundary(
            VirtualTime { ticks: 100 },
            crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
        )
        .expect("advance condition prefix");

    let observation = FaultObservation {
        semantic_version: 1,
        kind: FaultObservationKind::EffectApplied,
        coordinate: FaultCoordinate {
            virtual_ticks: 37,
            retired_instructions: Some(91),
        },
        binding: Some(FaultObjectId::parse("storage-latency").expect("test binding id")),
        target: None,
        opportunity: Some(ContentHash::from_bytes(b"opportunity")),
        evidence: ContentHash::from_bytes(b"applied evidence"),
    };

    let append = scheduler
        .append_fault_observations([observation.clone()])
        .expect("earlier fault observation should preserve non-rewinding prefix");

    assert_eq!(append.entries.len(), 2);
    assert_eq!(append.entries[0].at(), VirtualTime { ticks: 37 });
    assert_eq!(
        append.entries[0].payload(),
        &SchedulerEventLogPayload::FaultObservation(observation)
    );
    assert_eq!(append.entries[1].at(), VirtualTime { ticks: 100 });
    assert_eq!(
        scheduler.condition_event_log_prefix().point().at(),
        VirtualTime { ticks: 100 }
    );

    // Offline assertion replay must accept backdated fault-observation batches
    // closed by an atomic evaluation boundary, including mixed [earlier, current]
    // batches followed by observable events.
    let current_observation = FaultObservation {
        semantic_version: 1,
        kind: FaultObservationKind::EffectApplied,
        coordinate: FaultCoordinate {
            virtual_ticks: 100,
            retired_instructions: Some(120),
        },
        binding: Some(FaultObjectId::parse("storage-latency").expect("test binding id")),
        target: None,
        opportunity: Some(ContentHash::from_bytes(b"opportunity-2")),
        evidence: ContentHash::from_bytes(b"applied evidence 2"),
    };
    let earlier_observation = FaultObservation {
        coordinate: FaultCoordinate {
            virtual_ticks: 55,
            retired_instructions: Some(95),
        },
        opportunity: Some(ContentHash::from_bytes(b"opportunity-3")),
        evidence: ContentHash::from_bytes(b"applied evidence 3"),
        ..current_observation.clone()
    };
    let mixed = scheduler
        .append_fault_observations([earlier_observation, current_observation])
        .expect("mixed backdated fault-observation batch should close with boundary");
    assert_eq!(mixed.entries.len(), 3);
    assert_eq!(mixed.entries[2].at(), VirtualTime { ticks: 100 });
    scheduler
        .append_observable_events([crucible_engine::ObservableEvent::node_state(
            VirtualTime { ticks: 105 },
            NodeId {
                name: String::from("node-a"),
            },
            crucible_engine::NodeLifecycle::Started,
        )])
        .expect("append trailing observable event");

    let properties = crucible_engine::Properties::empty();
    let report = crucible_engine::OfflineAssertionChecker::new()
        .check_run(&properties, scheduler.event_log().retained_entries())
        .expect("offline assertion checker must accept atomic backdated fault observations");
    assert_eq!(
        report.verdict(),
        &crucible_engine::AssertionRunVerdict::Passed
    );
}
