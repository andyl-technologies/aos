//! Trigger unit tests separated from production condition and event-graph code.

use std::collections::BTreeMap;

use super::*;
use crate::model::{NodeTemplate, RngDecision, VmArchitecture, WorldNode};
use crate::scheduler::EventDiagnosticPayload;

#[test]
fn ready_point_keeps_raw_retirement_separate_from_exact_time() {
    let node = NodeId {
        name: String::from("vm-a"),
    };
    let raw = Icount { retired: 20 };
    let fixed = resolution_from_icount(&node, ReadyPointResolutionKind::FixedIcount, raw)
        .unwrap_or_else(|error| panic!("fixed ready point should fit: {error}"));
    let clock = resolution_from_virtual_time(
        &node,
        ReadyPointResolutionKind::FirstNetworkIdle,
        VirtualTime { ticks: 1_001 },
    )
    .unwrap_or_else(|error| panic!("clock ready point should resolve: {error}"));

    assert_eq!(fixed.icount(), Some(raw));
    assert_eq!(fixed.virtual_time(), VirtualTime { ticks: 1_000 });
    assert_eq!(clock.icount(), None);
    assert_eq!(clock.virtual_time(), VirtualTime { ticks: 1_001 });
}

#[test]
fn backend_poll_boundary_preserves_physical_icount_and_moves_guest_pulses_forward() {
    let node = NodeId {
        name: String::from("vm-a"),
    };
    let boundary = VirtualTime { ticks: 10 };
    let console =
        ObservableEvent::console_output(VirtualTime { ticks: 5 }, node.clone(), b"ready".to_vec())
            .normalize_backend_poll_boundary(boundary);
    let coverage = ObservableEvent::coverage_block(Icount { retired: 5 }, node.clone(), 0x4010, 4)
        .normalize_backend_poll_boundary(boundary);
    let marker = ObservableEvent::guest_marker(
        Icount { retired: 5 },
        node.clone(),
        MarkerId::from_name("commit"),
    )
    .normalize_backend_poll_boundary(boundary);
    let network =
        ObservableEvent::network_delivered(VirtualTime { ticks: 5 }, None, b"frame".to_vec())
            .normalize_backend_poll_boundary(boundary);
    let completion = ObservableEvent::io_completion(
        VirtualTime { ticks: 5 },
        node.clone(),
        IoEventKind::BlockRead,
        b"done".to_vec(),
    )
    .normalize_backend_poll_boundary(boundary);
    let node_state =
        ObservableEvent::node_state(VirtualTime { ticks: 5 }, node, NodeLifecycle::Started)
            .normalize_backend_poll_boundary(boundary);

    assert_eq!(console.at(), boundary);
    assert_eq!(coverage.at(), boundary);
    assert_eq!(marker.at(), boundary);
    assert_eq!(network.at(), VirtualTime { ticks: 5 });
    assert_eq!(completion.at(), VirtualTime { ticks: 5 });
    assert_eq!(node_state.at(), VirtualTime { ticks: 5 });
    assert!(matches!(
        coverage.payload(),
        ObservableEventPayload::CoverageBlock {
            execution_icount: Icount { retired: 5 },
            ..
        }
    ));
    assert!(matches!(
        marker.payload(),
        ObservableEventPayload::GuestMarker {
            retired_icount: Icount { retired: 5 },
            ..
        }
    ));
}

#[test]
fn polled_guest_marker_after_a_later_boundary_reaches_assertion_and_graph() {
    let node = NodeId {
        name: String::from("vm-a"),
    };
    let marker = MarkerId::from_name("selected-fast-q7");
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("marker world should build");
    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: AssertionId::from_name("known-midpoint-failure"),
            message: String::from("selected fast recovery is unsafe"),
            property: Property::Always {
                predicate: Predicate::not(Predicate::guest_marker(marker.clone())),
            },
        }],
    )
    .expect("marker property should validate");
    let graph = EventGraph::new_for_world(
        vec![Event::once(
            EventId::from_name("marker-received"),
            Some(Predicate::once(Predicate::guest_marker(marker.clone()))),
            Action::Pass,
        )],
        &world,
    )
    .expect("marker graph should validate");

    let boundary = VirtualTime { ticks: 100 };
    let physical_marker = ObservableEvent::guest_marker(Icount { retired: 5 }, node, marker);
    let observed_marker = physical_marker.normalize_backend_poll_boundary(boundary);
    let entries = vec![
        SchedulerEventLogEntry::evaluation_boundary(
            0,
            boundary,
            SchedulerEvaluationBoundaryKind::Quantum,
        ),
        SchedulerEventLogEntry::with_payload_for_test(
            1,
            observed_marker.at(),
            SchedulerEventLogPayload::Observable(observed_marker.payload().clone()),
        ),
        SchedulerEventLogEntry::evaluation_boundary(
            2,
            boundary,
            SchedulerEvaluationBoundaryKind::Quantum,
        ),
    ];
    let prefix = ConditionEventLogPrefix::from_scheduler_event_log_entries(entries)
        .expect("atomic marker batch should form a checked prefix");

    let mut assertions =
        HostAssertionEvaluator::new(&properties).with_world_white_box_policies(&world);
    let outcomes = assertions.observe_prefix(&prefix, &mut BlackBoxHostOracle);
    assert!(outcomes.iter().any(|outcome| {
        outcome.assertion.name == "known-midpoint-failure"
            && outcome.kind == HostAssertionOutcomeKind::Violated
    }));

    let mut pass = ConditionEvaluationPass::from_log_prefix(prefix, false_condition_leaf)
        .with_world_white_box_policies(&world);
    let firings = pass.evaluate_event_graph(&graph, &mut EventGraphState::new());
    assert_eq!(firings.len(), 1);
    assert_eq!(firings[0].event().name, "marker-received");
}

#[test]
fn causal_projection_comparison_ignores_observational_entries() {
    let causal = SchedulerEventLogEntry::with_payload_for_test(
        0,
        VirtualTime { ticks: 0 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("causal-projection"),
            0,
            11,
        ))),
    );
    let diagnostic = SchedulerEventLogEntry::with_payload_for_test(
        1,
        VirtualTime { ticks: 0 },
        SchedulerEventLogPayload::Diagnostic(EventDiagnosticPayload::new(
            "executor.poll",
            EventLevel::Warn,
            BTreeMap::new(),
        )),
    );

    let expected = vec![causal.clone()];
    let reproduced = vec![diagnostic, causal];

    assert_ne!(expected, reproduced);
    assert!(event_log_causal_projections_match(&expected, &reproduced));
}

#[test]
fn facts_through_point_preserves_resumed_event_log_base_sequence() {
    let first = SchedulerEventLogEntry::with_payload_for_test(
        5,
        VirtualTime { ticks: 5 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("resumed-prefix-a"),
            0,
            17,
        ))),
    );
    let second = SchedulerEventLogEntry::with_payload_for_test(
        6,
        VirtualTime { ticks: 7 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("resumed-prefix-b"),
            0,
            23,
        ))),
    );
    let prefix = ConditionEventLogPrefix::from_scheduler_event_log_entries_with_base(
        vec![first.clone(), second],
        5,
    )
    .expect("resumed nonzero event-log sequence should build");

    let through_first = prefix
        .with_facts_through_point(EventEvaluationPoint::event_log_entry(&first))
        .expect("resumed prefix through first entry should be retained");

    assert_eq!(through_first.scheduler_entries.len(), 1);
    assert_eq!(through_first.scheduler_entries()[0].sequence(), 5);
    assert_eq!(through_first.base_sequence, 5);
    assert_eq!(through_first.event_log_offset().events, 6);
}

struct PanickingTriggersSink;

impl crate::formal_trace::FormalEventSink for PanickingTriggersSink {
    fn channel_mask(&self) -> crate::formal_trace::TraceChannelMask {
        crate::formal_trace::TraceChannel::TRIGGERS.mask()
    }

    fn record(&self, _event: crate::formal_trace::FormalTraceEvent) {
        panic!("observer panic must never perturb trigger or assertion evaluation");
    }
}

#[test]
fn trigger_assertion_and_eventually_obligation_formal_trace_is_zero_perturbation() {
    use std::sync::Arc;

    use crate::formal_trace::{
        FormalEventSink, FormalTraceEvent, NoopFormalEventSink, TraceChannel, VecFormalEventSink,
    };

    let world = World::from_nodes(vec![WorldNode {
        id: NodeId {
            name: String::from("vm-a"),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .unwrap_or_else(|error| panic!("world should build: {error}"));

    let properties = Properties::from_assertions_for_world(
        &world,
        vec![
            AssertionDef {
                id: AssertionId::from_name("always-ok"),
                message: String::from("safety invariant must hold"),
                property: Property::Always {
                    predicate: Predicate::named("safe"),
                },
            },
            AssertionDef {
                id: AssertionId::from_name("ev-satisfied"),
                message: String::from("liveness obligation discharged before deadline"),
                property: Property::Eventually {
                    trigger: Predicate::named("req_a"),
                    property: Predicate::named("ack_a"),
                    deadline: VirtualTime { ticks: 50 },
                },
            },
            AssertionDef {
                id: AssertionId::from_name("ev-expired"),
                message: String::from("liveness obligation misses deadline"),
                property: Property::Eventually {
                    trigger: Predicate::named("req_b"),
                    property: Predicate::named("ack_b"),
                    deadline: VirtualTime { ticks: 30 },
                },
            },
        ],
    )
    .unwrap_or_else(|error| panic!("properties should validate: {error}"));

    let event_graph = EventGraph::new(vec![Event::once(
        EventId::from_name("boot-hook"),
        None,
        Action::Pass,
    )])
    .unwrap_or_else(|error| panic!("event graph should validate: {error}"));

    let prefix_at = |sequence: u64, ticks: u64| {
        ConditionEventLogPrefix::from_evaluation_boundary(
            sequence,
            VirtualTime { ticks },
            crate::SchedulerEvaluationBoundaryKind::Quantum,
        )
        .unwrap_or_else(|error| panic!("boundary prefix should build: {error}"))
    };

    let run_with_sink = |formal_sink: Arc<dyn FormalEventSink>| {
        let mut evaluator =
            HostAssertionEvaluator::new(&properties).with_formal_sink(Arc::clone(&formal_sink));
        let mut graph_state = EventGraphState::new().with_formal_sink(formal_sink);

        // Genesis trigger fire via EventGraphState.
        let genesis_prefix = ConditionEventLogPrefix::genesis();
        let mut genesis_pass =
            ConditionEvaluationPass::from_log_prefix(genesis_prefix, |_leaf: ConditionLeaf<'_>| {
                false
            });
        let firings = genesis_pass.evaluate_event_graph(&event_graph, &mut graph_state);

        // t=10: safe=true, req_a=true (arms ev-satisfied deadline=60), req_b=true (arms ev-expired deadline=40).
        let p10 = prefix_at(1, 10);
        let t10 = SearchScheduleNamedPredicateTruths::new()
            .with_truth(
                SearchScheduleNamedPredicateKey::new(String::from("safe"), Vec::new()),
                true,
            )
            .with_truth(
                SearchScheduleNamedPredicateKey::new(String::from("req_a"), Vec::new()),
                true,
            )
            .with_truth(
                SearchScheduleNamedPredicateKey::new(String::from("req_b"), Vec::new()),
                true,
            );
        let mut o10 = SearchScheduleNamedPredicateHostOracle::new(&t10);
        let out10 = evaluator.observe_prefix(&p10, &mut o10);

        // t=25: safe=true, ack_a=true (satisfies ev-satisfied before deadline 60).
        let p25 = prefix_at(2, 25);
        let t25 = SearchScheduleNamedPredicateTruths::new()
            .with_truth(
                SearchScheduleNamedPredicateKey::new(String::from("safe"), Vec::new()),
                true,
            )
            .with_truth(
                SearchScheduleNamedPredicateKey::new(String::from("ack_a"), Vec::new()),
                true,
            );
        let mut o25 = SearchScheduleNamedPredicateHostOracle::new(&t25);
        let out25 = evaluator.observe_prefix(&p25, &mut o25);

        // t=50: safe=false (violates always-ok), ev-expired crosses deadline=40 and expires.
        let p50 = prefix_at(3, 50);
        let t50 = SearchScheduleNamedPredicateTruths::new();
        let mut o50 = SearchScheduleNamedPredicateHostOracle::new(&t50);
        let out50 = evaluator.observe_prefix(&p50, &mut o50);

        let report = evaluator.finalize_prefix(&p50, &mut o50);
        let checkpoint_bytes = evaluator
            .checkpoint()
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("assertion checkpoint bytes: {error}"));
        let graph_bytes = graph_state.to_compact_binary();

        (
            firings,
            graph_state,
            graph_bytes,
            out10,
            out25,
            out50,
            report,
            checkpoint_bytes,
        )
    };

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::TRIGGERS.mask()));
    let base = run_with_sink(Arc::new(NoopFormalEventSink));
    let obs = run_with_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);
    let panicking = run_with_sink(Arc::new(PanickingTriggersSink));

    assert_eq!(base, obs);
    assert_eq!(base, panicking);

    let events = sink.snapshot();
    // EventGraphState trigger fire emitted at genesis.
    assert!(
        events.contains(&FormalTraceEvent::TriggerAssertionTransition {
            assertion_id: String::from("boot-hook"),
            quantifier: String::from("trigger_once"),
            from_state: String::from("declared"),
            to_state: String::from("satisfied"),
            evaluation_boundary: 0,
        })
    );
    // Always assertion: declared -> passing at t=10, then passing -> violated at t=50.
    assert!(
        events.contains(&FormalTraceEvent::TriggerAssertionTransition {
            assertion_id: String::from("always-ok"),
            quantifier: String::from("always"),
            from_state: String::from("declared"),
            to_state: String::from("passing"),
            evaluation_boundary: 10,
        })
    );
    assert!(
        events.contains(&FormalTraceEvent::TriggerAssertionTransition {
            assertion_id: String::from("always-ok"),
            quantifier: String::from("always"),
            from_state: String::from("passing"),
            to_state: String::from("violated"),
            evaluation_boundary: 50,
        })
    );
    // Eventually satisfied: armed at t=10 (deadline=60), satisfied at t=25.
    assert!(
        events.contains(&FormalTraceEvent::EventuallyObligationTransition {
            obligation_id: String::from("ev-satisfied@10"),
            action: String::from("armed"),
            deadline_ticks: 60,
            current_ticks: 10,
        })
    );
    assert!(
        events.contains(&FormalTraceEvent::EventuallyObligationTransition {
            obligation_id: String::from("ev-satisfied@10"),
            action: String::from("satisfied"),
            deadline_ticks: 60,
            current_ticks: 25,
        })
    );
    assert!(
        events.contains(&FormalTraceEvent::TriggerAssertionTransition {
            assertion_id: String::from("ev-satisfied"),
            quantifier: String::from("eventually"),
            from_state: String::from("failing"),
            to_state: String::from("satisfied"),
            evaluation_boundary: 25,
        })
    );
    // Eventually expired: armed at t=10 (deadline=40), expired at deadline=40.
    assert!(
        events.contains(&FormalTraceEvent::EventuallyObligationTransition {
            obligation_id: String::from("ev-expired@10"),
            action: String::from("armed"),
            deadline_ticks: 40,
            current_ticks: 10,
        })
    );
    assert!(
        events.contains(&FormalTraceEvent::EventuallyObligationTransition {
            obligation_id: String::from("ev-expired@10"),
            action: String::from("expired"),
            deadline_ticks: 40,
            current_ticks: 40,
        })
    );
    assert!(
        events.contains(&FormalTraceEvent::TriggerAssertionTransition {
            assertion_id: String::from("ev-expired"),
            quantifier: String::from("eventually"),
            from_state: String::from("failing"),
            to_state: String::from("violated"),
            evaluation_boundary: 40,
        })
    );

    let ndjson = sink
        .to_ndjson()
        .unwrap_or_else(|error| panic!("triggers formal trace should encode as ndjson: {error}"));
    for line in ndjson.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should parse as json: {error}"));
        assert!(matches!(
            value["kind"].as_str(),
            Some("trigger_assertion_transition" | "eventually_obligation_transition")
        ));
        let decoded: FormalTraceEvent = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should deserialize: {error}"));
        assert_eq!(decoded.channel(), TraceChannel::TRIGGERS);
    }
}

#[test]
fn deferred_sub_boundary_pulses_fire_once_and_reset_on_subsequent_same_tick_boundary() {
    let node = NodeId {
        name: String::from("node-a"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .unwrap_or_else(|error| panic!("valid world: {error}"));

    let marker = MarkerId::from_name("deferred.marker");
    let code_point = CodePoint::GuestAddress { address: 0x4010 };
    let mem_place = MemPlace::Register {
        name: String::from("rax"),
        width: crate::MemoryWidth::U64,
    };

    let graph = EventGraph::new_for_world(
        vec![
            Event::repeatable(
                EventId::from_name("on-console"),
                Some(Condition::console_match(
                    node.clone(),
                    RegexProgram::from_pattern("CRUCIBLE_BUG_FOUND"),
                )),
                Action::Log {
                    level: LogLevel::Error,
                    message: String::from("console"),
                },
            ),
            Event::repeatable(
                EventId::from_name("on-network"),
                Some(Condition::network_match(
                    None,
                    FramePredicate::contains(b"ack".to_vec()),
                )),
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("network"),
                },
            ),
            Event::repeatable(
                EventId::from_name("on-io"),
                Some(Condition::io_pattern(node.clone(), IoEventKind::Fsync)),
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("io"),
                },
            ),
            Event::repeatable(
                EventId::from_name("on-node-state"),
                Some(Condition::node_state(node.clone(), NodeLifecycle::Crashed)),
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("state"),
                },
            ),
            Event::repeatable(
                EventId::from_name("on-marker"),
                Some(Condition::guest_marker(marker.clone())),
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("marker"),
                },
            ),
            Event::repeatable(
                EventId::from_name("on-coverage"),
                Some(Condition::coverage_point(node.clone(), code_point.clone())),
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("coverage"),
                },
            ),
            Event::repeatable(
                EventId::from_name("on-memory"),
                Some(Condition::memory_predicate(
                    node.clone(),
                    mem_place.clone(),
                    MemoryCmp::Eq,
                    0xdead_beef,
                )),
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("memory"),
                },
            ),
        ],
        &world,
    )
    .unwrap_or_else(|error| panic!("valid event graph: {error}"));

    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: AssertionId::from_name("sometimes-console-bug"),
            message: String::from("deferred console pulse satisfies assertion"),
            property: Property::Sometimes {
                predicate: Condition::console_match(
                    node.clone(),
                    RegexProgram::from_pattern("CRUCIBLE_BUG_FOUND"),
                ),
            },
        }],
    )
    .unwrap_or_else(|error| panic!("valid properties: {error}"));

    let mut log = crate::EventLog::new();
    let mut state = EventGraphState::new();
    let mut assertions =
        HostAssertionEvaluator::new(&properties).with_world_white_box_policies(&world);
    let mut oracle = BlackBoxHostOracle;

    // Leading sibling advances condition prefix to t=120.
    log.append_evaluation_boundary(
        VirtualTime { ticks: 120 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("leading boundary: {error}"));
    assertions.observe_prefix(log.condition_prefix(), &mut oracle);
    let initial =
        ConditionEvaluationPass::from_log_prefix_ref(log.condition_prefix(), false_condition_leaf)
            .with_world_white_box_policies(&world)
            .evaluate_event_graph(&graph, &mut state);
    assert!(initial.is_empty());

    // Lagging sibling drains deferred observations at t=40..50 behind boundary t=120.
    log.append_observations_at_boundary(
        vec![
            ObservableEvent::console_output(
                VirtualTime { ticks: 40 },
                node.clone(),
                b"CRUCIBLE_BUG_FOUND\n".to_vec(),
            ),
            ObservableEvent::network_delivered(VirtualTime { ticks: 42 }, None, b"ack".to_vec()),
            ObservableEvent::io_completion(
                VirtualTime { ticks: 44 },
                node.clone(),
                IoEventKind::Fsync,
                Vec::new(),
            ),
            ObservableEvent::node_state(
                VirtualTime { ticks: 46 },
                node.clone(),
                NodeLifecycle::Crashed,
            ),
            ObservableEvent::guest_marker(Icount { retired: 47 }, node.clone(), marker),
            ObservableEvent::coverage_block(Icount { retired: 48 }, node.clone(), 0x4010, 16),
            ObservableEvent::memory_sample(
                VirtualTime { ticks: 50 },
                Icount { retired: 50 },
                node.clone(),
                ResolvedMemPlace::register("rax", 8),
                0xdead_beef,
            ),
        ],
        VirtualTime { ticks: 120 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("deferred batch: {error}"));

    let assertion_outcomes = assertions.observe_prefix(log.condition_prefix(), &mut oracle);
    assert_eq!(assertion_outcomes.len(), 1);
    assert_eq!(
        assertion_outcomes[0].kind,
        HostAssertionOutcomeKind::Satisfied
    );

    let fired =
        ConditionEvaluationPass::from_log_prefix_ref(log.condition_prefix(), false_condition_leaf)
            .with_world_white_box_policies(&world)
            .evaluate_event_graph(&graph, &mut state);
    let fired_names = fired
        .iter()
        .map(|firing| firing.event().name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        fired_names,
        vec![
            "on-console",
            "on-network",
            "on-io",
            "on-node-state",
            "on-marker",
            "on-coverage",
            "on-memory",
        ]
    );

    // Another quantum at the same boundary t=120 with no new observations must
    // NOT double-fire any pulse, and must let Repeatable edges fall to false.
    log.append_evaluation_boundary(
        VirtualTime { ticks: 120 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("quiet boundary: {error}"));
    let quiet =
        ConditionEvaluationPass::from_log_prefix_ref(log.condition_prefix(), false_condition_leaf)
            .with_world_white_box_policies(&world)
            .evaluate_event_graph(&graph, &mut state);
    assert!(quiet.is_empty());

    // A second deferred ConsoleOutput at t=60 behind boundary t=120 fires the
    // Repeatable console trigger cleanly on its new rising edge, while the
    // second CoverageBlock hit at the same address remains suppressed (first-hit).
    log.append_observations_at_boundary(
        vec![
            ObservableEvent::console_output(
                VirtualTime { ticks: 60 },
                node.clone(),
                b"CRUCIBLE_BUG_FOUND\n".to_vec(),
            ),
            ObservableEvent::coverage_block(Icount { retired: 61 }, node, 0x4010, 16),
        ],
        VirtualTime { ticks: 120 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("second deferred batch: {error}"));
    let second =
        ConditionEvaluationPass::from_log_prefix_ref(log.condition_prefix(), false_condition_leaf)
            .with_world_white_box_policies(&world)
            .evaluate_event_graph(&graph, &mut state);
    let second_names = second
        .iter()
        .map(|firing| firing.event().name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(second_names, vec!["on-console"]);
}

#[test]
fn offline_assertion_checker_evaluates_incremental_prefixes_across_backwards_atomic_batches() {
    let node_a = NodeId {
        name: String::from("proxy"),
    };
    let node_b = NodeId {
        name: String::from("client"),
    };
    let make_node = |id: NodeId| WorldNode {
        id,
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    };
    let world = World::from_nodes(vec![make_node(node_a.clone()), make_node(node_b.clone())])
        .unwrap_or_else(|error| panic!("valid world: {error}"));

    let mut log = crate::EventLog::new();
    let mut batch_one = Vec::new();
    for pc in 0..8_u64 {
        let mut event = ObservableEvent::coverage_block(
            Icount {
                retired: 20_000 + pc,
            },
            node_a.clone(),
            0x4000 + pc * 16,
            8,
        );
        event.set_observation_time(VirtualTime { ticks: 100 });
        batch_one.push(event);
    }
    log.append_observations_at_boundary(
        batch_one,
        VirtualTime { ticks: 120 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("batch one: {error}"));

    // A lagging sibling drains at t=110 behind boundary t=120, followed by a
    // violating console match at t=150.
    let mut lagging_coverage =
        ObservableEvent::coverage_block(Icount { retired: 20_010 }, node_b, 0x5000, 8);
    lagging_coverage.set_observation_time(VirtualTime { ticks: 110 });
    log.append_observations_at_boundary(
        vec![lagging_coverage],
        VirtualTime { ticks: 120 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("lagging batch: {error}"));

    log.append_observations_at_boundary(
        vec![ObservableEvent::console_output(
            VirtualTime { ticks: 150 },
            node_a.clone(),
            b"CRUCIBLE_BUG_FOUND\n".to_vec(),
        )],
        VirtualTime { ticks: 150 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )
    .unwrap_or_else(|error| panic!("console violation batch: {error}"));

    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: AssertionId::from_name("no-proxy-bug"),
            property: Property::Always {
                predicate: Condition::not(Condition::console_match(
                    node_a,
                    RegexProgram::from_pattern("CRUCIBLE_BUG_FOUND"),
                )),
            },
            message: String::from("proxy must not log CRUCIBLE_BUG_FOUND"),
        }],
    )
    .unwrap_or_else(|error| panic!("build properties: {error}"));

    let report = OfflineAssertionChecker::new()
        .with_world_white_box_policies(&world)
        .check_prefix(&properties, log.condition_prefix().scheduler_entries())
        .unwrap_or_else(|error| panic!("offline check_prefix: {error}"));
    assert_eq!(report.violations().len(), 1);
    assert_eq!(
        report.violations()[0].at_virtual_time,
        VirtualTime { ticks: 150 }
    );
}
