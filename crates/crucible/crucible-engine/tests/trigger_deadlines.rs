//! Exact trigger deadline projection, pulse edges, and portable continuation.

use std::collections::BTreeMap;

use crucible_engine::{
    Action, Condition, ConditionEvaluationPass, ConditionEventLogPrefix, Event, EventFirings,
    EventGraph, EventGraphState, EventId, EventLog, Icount, NodeId, NodeLifecycle, NodeTemplate,
    ObservableEvent, ReadyPoint, SchedulerEvaluationBoundaryKind, SimDuration, TimerId,
    VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldNode,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn evaluate(
    graph: &EventGraph,
    state: &mut EventGraphState,
    at: u64,
    timers: &BTreeMap<TimerId, VirtualTime>,
) -> TestResult<EventFirings> {
    let prefix = ConditionEventLogPrefix::from_evaluation_boundary(
        0,
        VirtualTime { ticks: at },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut pass = ConditionEvaluationPass::from_log_prefix(
        prefix,
        |_leaf: crucible_engine::ConditionLeaf<'_>| false,
    )
    .with_timer_fires(timers.clone());
    Ok(pass.evaluate_event_graph(graph, state))
}

#[test]
fn relative_and_timer_deadlines_reconstruct_after_restore_cancel_and_rearm() -> TestResult {
    let begin = EventId::from_name("begin");
    let timer = TimerId {
        name: String::from("finish"),
    };
    let graph = EventGraph::new(vec![
        Event::once(
            begin.clone(),
            Some(Condition::at(VirtualTime { ticks: 0 })),
            Action::arm_timer(timer.clone(), SimDuration { ticks: 13 }),
        ),
        Event::once(
            EventId::from_name("relative"),
            Some(Condition::after(SimDuration { ticks: 7 }, begin)),
            Action::Group(Vec::new()),
        ),
        Event::once(
            EventId::from_name("timer"),
            Some(Condition::timer(timer.clone())),
            Action::Group(Vec::new()),
        ),
    ])?;
    let mut state = EventGraphState::new();
    let mut timers = BTreeMap::new();
    assert_eq!(evaluate(&graph, &mut state, 0, &timers)?.len(), 1);
    timers.insert(timer.clone(), VirtualTime { ticks: 13 });
    assert_eq!(
        state.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 0 })?,
        Some(VirtualTime { ticks: 7 })
    );
    assert_eq!(evaluate(&graph, &mut state, 7, &timers)?.len(), 1);

    let mut restored = EventGraphState::from_compact_binary(&state.to_compact_binary())?;
    assert_eq!(
        restored.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 7 })?,
        Some(VirtualTime { ticks: 13 })
    );
    timers.clear();
    assert_eq!(
        restored.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 7 })?,
        None
    );
    timers.insert(timer, VirtualTime { ticks: 29 });
    assert_eq!(
        restored.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 7 })?,
        Some(VirtualTime { ticks: 29 })
    );
    assert_eq!(evaluate(&graph, &mut restored, 29, &timers)?.len(), 1);
    assert_eq!(
        restored.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 29 })?,
        None
    );
    Ok(())
}

#[test]
fn repeatable_disjunction_observes_falling_edges_between_exact_pulses() -> TestResult {
    let graph = EventGraph::new(vec![Event::repeatable(
        EventId::from_name("pulses"),
        Some(Condition::AnyOf {
            predicates: vec![
                Condition::at(VirtualTime { ticks: 7 }),
                Condition::at(VirtualTime { ticks: 13 }),
            ],
        }),
        Action::Group(Vec::new()),
    )])?;
    let mut state = EventGraphState::new();
    let timers = BTreeMap::new();
    let mut at = 0;
    let mut fired = Vec::new();
    let mut boundaries = Vec::new();
    while let Some(next) =
        state.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: at })?
    {
        at = next.ticks;
        boundaries.push(at);
        if !evaluate(&graph, &mut state, at, &timers)?.is_empty() {
            fired.push(at);
        }
        assert!(boundaries.len() <= 4, "time projection must terminate");
    }
    assert_eq!(boundaries, vec![7, 8, 13, 14]);
    assert_eq!(fired, vec![7, 13]);
    Ok(())
}

#[test]
fn latched_once_predicates_do_not_keep_waking_the_scheduler() -> TestResult {
    let graph = EventGraph::new(vec![Event::repeatable(
        EventId::from_name("latched"),
        Some(Condition::Once {
            predicate: Box::new(Condition::at(VirtualTime { ticks: 8 })),
        }),
        Action::Group(Vec::new()),
    )])?;
    let mut state = EventGraphState::new();
    let timers = BTreeMap::new();
    assert_eq!(evaluate(&graph, &mut state, 8, &timers)?.len(), 1);
    assert_eq!(
        state.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 8 },)?,
        None
    );
    Ok(())
}

#[test]
fn activation_projection_distinguishes_negation_from_quiescent_bookkeeping() -> TestResult {
    let pulse = Condition::at(VirtualTime { ticks: 7 });
    let quiet = EventGraph::new(vec![Event::repeatable(
        EventId::from_name("quiet-at-seven"),
        Some(Condition::AllOf {
            predicates: vec![pulse.clone(), Condition::Quiescent],
        }),
        Action::Group(Vec::new()),
    )])?;
    let negated = EventGraph::new(vec![Event::repeatable(
        EventId::from_name("not-seven"),
        Some(Condition::Not {
            predicate: Box::new(pulse),
        }),
        Action::Group(Vec::new()),
    )])?;
    let state = EventGraphState::new();
    let timers = BTreeMap::new();
    let at = VirtualTime { ticks: 7 };
    assert_eq!(
        state.next_evaluation_deadline(&quiet, &timers, at)?,
        Some(VirtualTime { ticks: 8 })
    );
    assert_eq!(state.next_activation_deadline(&quiet, &timers, at)?, None);
    assert_eq!(
        state.next_activation_deadline(&negated, &timers, at)?,
        Some(VirtualTime { ticks: 8 })
    );
    Ok(())
}

#[test]
fn intervening_once_latches_preserve_later_activation_and_overflow_is_terminal() -> TestResult {
    let graph = EventGraph::new(vec![Event::once(
        EventId::from_name("later"),
        Some(Condition::AllOf {
            predicates: vec![
                Condition::Once {
                    predicate: Box::new(Condition::at(VirtualTime { ticks: 7 })),
                },
                Condition::at(VirtualTime { ticks: 13 }),
            ],
        }),
        Action::Group(Vec::new()),
    )])?;
    let mut state = EventGraphState::new();
    let timers = BTreeMap::new();
    assert_eq!(
        state.next_activation_deadline(&graph, &timers, VirtualTime { ticks: 0 })?,
        Some(VirtualTime { ticks: 13 })
    );
    assert_eq!(
        state.next_evaluation_deadline(&graph, &timers, VirtualTime { ticks: 0 })?,
        Some(VirtualTime { ticks: 7 })
    );
    assert!(evaluate(&graph, &mut state, 7, &timers)?.is_empty());
    assert_eq!(
        state.next_activation_deadline(&graph, &timers, VirtualTime { ticks: 7 })?,
        Some(VirtualTime { ticks: 13 })
    );
    assert_eq!(evaluate(&graph, &mut state, 13, &timers)?.len(), 1);

    let final_pulse = EventGraph::new(vec![Event::repeatable(
        EventId::from_name("final"),
        Some(Condition::at(VirtualTime { ticks: u64::MAX })),
        Action::Group(Vec::new()),
    )])?;
    assert_eq!(
        state.next_evaluation_deadline(&final_pulse, &timers, VirtualTime { ticks: u64::MAX })?,
        None
    );
    Ok(())
}

#[test]
fn leading_node_prefix_cannot_consume_a_global_time_trigger() -> TestResult {
    let graph = EventGraph::new(vec![Event::once(
        EventId::from_name("global"),
        Some(Condition::Once {
            predicate: Box::new(Condition::at(VirtualTime { ticks: 7 })),
        }),
        Action::Group(Vec::new()),
    )])?;
    let prefix = ConditionEventLogPrefix::from_evaluation_boundary(
        0,
        VirtualTime { ticks: 7 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut pass = ConditionEvaluationPass::from_log_prefix(
        prefix,
        |_leaf: crucible_engine::ConditionLeaf<'_>| false,
    );
    let mut state = EventGraphState::new();
    let before = state.to_compact_binary();
    assert!(
        pass.evaluate_event_graph_at_frontier(&graph, &mut state, VirtualTime { ticks: 0 })
            .is_empty()
    );
    assert_eq!(state.to_compact_binary(), before);
    assert_eq!(
        pass.evaluate_event_graph_at_frontier(&graph, &mut state, VirtualTime { ticks: 7 })
            .len(),
        1
    );
    assert!(
        pass.evaluate_event_graph_at_frontier(&graph, &mut state, VirtualTime { ticks: 7 })
            .is_empty()
    );
    Ok(())
}

#[test]
fn leading_node_prefix_latches_non_time_once_subpredicates_without_firing_early() -> TestResult {
    let probe = NodeId {
        name: String::from("io-probe"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: probe.clone(),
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
    }])?;
    let graph = EventGraph::new_for_world(
        vec![
            Event::once(
                EventId::from_name("crash-and-time"),
                Some(Condition::all_of(vec![
                    Condition::once(Condition::node_state(probe.clone(), NodeLifecycle::Crashed)),
                    Condition::at(VirtualTime { ticks: 15 }),
                ])),
                Action::pass(),
            ),
            Event::once(
                EventId::from_name("global-once-time"),
                Some(Condition::once(Condition::at(VirtualTime { ticks: 7 }))),
                Action::Group(Vec::new()),
            ),
        ],
        &world,
    )?;

    let mut log = EventLog::new();
    let crash_entries = log
        .append_observable_events([ObservableEvent::node_state(
            VirtualTime { ticks: 10 },
            probe,
            NodeLifecycle::Crashed,
        )])?
        .entries;
    let crash_prefix = ConditionEventLogPrefix::from_scheduler_event_log_entries(crash_entries)?;
    let mut crash_pass = ConditionEvaluationPass::from_log_prefix(
        crash_prefix,
        |_leaf: crucible_engine::ConditionLeaf<'_>| false,
    );

    let mut state = EventGraphState::new();
    assert!(
        crash_pass
            .evaluate_event_graph_at_frontier(&graph, &mut state, VirtualTime { ticks: 5 })
            .is_empty()
    );

    // Global time-dependent `Once(At(7))` must still not latch before frontier >= 7.
    let early_time_prefix = ConditionEventLogPrefix::from_evaluation_boundary(
        1,
        VirtualTime { ticks: 7 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut early_time_pass = ConditionEvaluationPass::from_log_prefix(
        early_time_prefix,
        |_leaf: crucible_engine::ConditionLeaf<'_>| false,
    );
    let before_early_time = state.to_compact_binary();
    assert!(
        early_time_pass
            .evaluate_event_graph_at_frontier(&graph, &mut state, VirtualTime { ticks: 5 })
            .is_empty()
    );
    assert_eq!(state.to_compact_binary(), before_early_time);

    // At t = 15 with frontier = 15, the latched `Once(NodeState)` combines with `At(15)`.
    let deadline_prefix = ConditionEventLogPrefix::from_evaluation_boundary(
        2,
        VirtualTime { ticks: 15 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut deadline_pass = ConditionEvaluationPass::from_log_prefix(
        deadline_prefix,
        |_leaf: crucible_engine::ConditionLeaf<'_>| false,
    );
    let firings = deadline_pass.evaluate_event_graph_at_frontier(
        &graph,
        &mut state,
        VirtualTime { ticks: 15 },
    );
    assert_eq!(firings.len(), 1);
    assert_eq!(
        firings.as_slice()[0].event(),
        &EventId::from_name("crash-and-time")
    );

    // Reaching frontier 7 still fires `Once(At(7))` cleanly once.
    assert_eq!(
        early_time_pass
            .evaluate_event_graph_at_frontier(&graph, &mut state, VirtualTime { ticks: 7 })
            .len(),
        1
    );
    Ok(())
}
