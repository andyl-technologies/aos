//! Zero-perturbation formal trace instrumentation tests for the scheduler and
//! Run Journal.

use std::sync::Arc;

use super::*;
use crate::formal_trace::{
    FormalEventSink, FormalTraceEvent, NoopFormalEventSink, TraceChannel, TraceChannelMask,
    VecFormalEventSink,
};

struct PanickingSchedulerSink;

impl FormalEventSink for PanickingSchedulerSink {
    fn channel_mask(&self) -> TraceChannelMask {
        TraceChannel::SCHEDULER.mask()
    }

    fn record(&self, _event: FormalTraceEvent) {
        panic!("observer panic must never perturb scheduler execution");
    }
}

fn two_node_scheduler() -> SingleScheduler {
    let node_a = scheduler_node("node-a", SchedulingNodeKind::Vm);
    let node_b = scheduler_node("node-b", SchedulingNodeKind::Vm);
    let mut scenario = SchedulerLivenessScenario::from_canonical_material(
        "test-scheduler-formal-trace",
        16,
        SimInstant { ticks: 400 },
        vec![
            test_scenario_node(
                "node-a",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
            test_scenario_node(
                "node-b",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
        ],
        vec![
            event(100, &node_b, &node_a, 0, b"ping"),
            event(200, &node_a, &node_b, 1, b"pong"),
        ],
    );
    scenario.effective_topology = SchedulerLookaheadGraph::from_edges(vec![
        SchedulerLookaheadEdge {
            from: node_a.clone(),
            to: node_b.clone(),
            minimum_latency: SimDuration { ticks: 100 },
        },
        SchedulerLookaheadEdge {
            from: node_b,
            to: node_a,
            minimum_latency: SimDuration { ticks: 100 },
        },
    ]);
    SingleScheduler::new(scenario)
        .unwrap_or_else(|error| panic!("test scheduler should build: {error}"))
}

fn drive_four_quanta_and_seal(
    scheduler: &mut SingleScheduler,
) -> (Vec<QuantumOutcome>, Option<RunJournalSegmentRef>) {
    let mut outcomes = Vec::with_capacity(4);
    for _ in 0..4 {
        let outcome = scheduler
            .drive_quantum(QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            })
            .unwrap_or_else(|error| panic!("scheduler quantum should succeed: {error}"));
        outcomes.push(outcome);
    }
    let sealed = scheduler
        .event_log
        .seal_journal_at_modeled_stop()
        .unwrap_or_else(|error| panic!("run journal modeled stop seal should succeed: {error}"));
    (outcomes, sealed)
}

#[test]
fn scheduler_formal_sink_is_zero_perturbation_and_emits_pick_commit_and_seal() {
    let mut baseline = two_node_scheduler().with_formal_sink(Arc::new(NoopFormalEventSink));

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let mut observed =
        two_node_scheduler().with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    let mut panicking = two_node_scheduler().with_formal_sink(Arc::new(PanickingSchedulerSink));

    let (base_outcomes, base_sealed) = drive_four_quanta_and_seal(&mut baseline);
    let (obs_outcomes, obs_sealed) = drive_four_quanta_and_seal(&mut observed);
    let (panic_outcomes, panic_sealed) = drive_four_quanta_and_seal(&mut panicking);

    assert_eq!(base_outcomes, obs_outcomes);
    assert_eq!(base_outcomes, panic_outcomes);
    assert_eq!(base_sealed, obs_sealed);
    assert_eq!(base_sealed, panic_sealed);
    assert_eq!(
        baseline.event_log.entry_prefix_digest(),
        observed.event_log.entry_prefix_digest()
    );
    assert_eq!(
        baseline.event_log.causal_prefix_digest(),
        observed.event_log.causal_prefix_digest()
    );
    assert_eq!(
        baseline.event_log.journal_position().segment_chain,
        observed.event_log.journal_position().segment_chain
    );

    let events = sink.snapshot();
    let picks: Vec<&FormalTraceEvent> = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerPick { .. }))
        .collect();
    let commits: Vec<&FormalTraceEvent> = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerCommit { .. }))
        .collect();
    let seals: Vec<&FormalTraceEvent> = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerRunJournalSealed { .. }))
        .collect();

    assert_eq!(picks.len(), 4);
    assert_eq!(commits.len(), 4);
    assert_eq!(seals.len(), 1);
    assert!(matches!(
        seals[0],
        FormalTraceEvent::SchedulerRunJournalSealed {
            segment_index: 0,
            byte_len,
            stop_reason,
        } if *byte_len > 0 && stop_reason == "modeled_stop"
    ));

    let ndjson = sink.to_ndjson().unwrap_or_else(|error| {
        panic!("scheduler formal trace should serialize to ndjson: {error}")
    });
    for line in ndjson.lines() {
        let decoded: FormalTraceEvent = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("emitted ndjson line should deserialize: {error}"));
        assert_eq!(decoded.channel(), TraceChannel::SCHEDULER);
    }
}

#[test]
fn scheduler_concurrent_quantum_emits_pick_and_commits_without_perturbation() {
    let mut baseline = two_node_scheduler().with_formal_sink(Arc::new(NoopFormalEventSink));

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let mut observed =
        two_node_scheduler().with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    let base_out = baseline
        .drive_concurrent_authoritative_quantum(QuantumRequest {
            configuration: baseline.configuration().clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("baseline concurrent quantum should succeed: {error}"));
    let obs_out = observed
        .drive_concurrent_authoritative_quantum(QuantumRequest {
            configuration: observed.configuration().clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("observed concurrent quantum should succeed: {error}"));

    assert_eq!(base_out, obs_out);
    assert_eq!(baseline.frontier, observed.frontier);

    let events = sink.snapshot();
    assert!(events.iter().any(|event| matches!(
        event,
        FormalTraceEvent::SchedulerPick { node_count, .. } if *node_count == base_out.run_set.candidates.len()
    )));
    let commit_count = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerCommit { .. }))
        .count();
    assert_eq!(commit_count, base_out.outcomes.len());
}

#[test]
fn backend_loop_held_stop_abort_emits_poisoned_scheduler_held_stop() {
    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let scheduler = two_node_scheduler();
    let mut adapter = BackendQuantumLoop::new(scheduler, MockSimulationBackend::default())
        .with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    adapter.abort_host_stop_settlement();

    assert!(adapter.has_unsettled_host_continuation());
    assert_eq!(
        sink.snapshot(),
        vec![FormalTraceEvent::SchedulerHeldStop {
            node_id: String::new(),
            reason: String::from("aborted_settlement"),
            poisoned: true,
        }]
    );
}
