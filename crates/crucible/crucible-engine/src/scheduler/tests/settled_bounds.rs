//! Fail-closed enforcement of attested settled gaps.

use super::*;
use crate::scheduler::settled_attestation::AttestedSettledGap;

fn bounded_pair() -> SingleScheduler {
    SingleScheduler::new(SchedulerLivenessScenario::from_canonical_material(
        "settled-bounds-pair",
        64,
        SimInstant { ticks: 200 },
        vec![
            test_scenario_node(
                "a",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
            test_scenario_node(
                "b",
                100,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
        ],
        Vec::new(),
    ))
    .unwrap_or_else(|error| panic!("settled-bounds pair should build: {error}"))
}

fn place_attested_gap(scheduler: &mut SingleScheduler, name: &str, counter: u64, settled: u64) {
    let node = scheduler
        .nodes
        .iter_mut()
        .find(|runtime| runtime.id.node.name == name)
        .unwrap_or_else(|| panic!("node `{name}` should exist"));
    node.counter = NodeCounter { ticks: counter };
    node.attested_settled_gap = (counter < settled).then_some(AttestedSettledGap {
        counter: NodeCounter { ticks: counter },
        settled: NodeCounter { ticks: settled },
    });
}

fn prepared_single_run(scheduler: &SingleScheduler) -> (SingleScheduler, PreparedHostRun) {
    let prepared = scheduler
        .prepare_host_concurrent_quantum_limited(
            QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            },
            1,
        )
        .unwrap_or_else(|error| panic!("single RUN should prepare: {error}"));
    assert_eq!(prepared.runs.len(), 1);
    let run = prepared
        .runs
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("prepared single RUN should contain one entry"));
    (prepared.next, run)
}

/// Commits `a`'s next RUN from a clock parked at 0 with attested settled gap
/// `(0, 20)`, reporting a stop at `reached`.
fn commit_after_settled_gap(reached: u64) -> Result<SingleScheduler, SchedulerError> {
    let mut scheduler = bounded_pair();
    place_attested_gap(&mut scheduler, "a", 0, 20);
    let (mut next, run) = prepared_single_run(&scheduler);
    assert_eq!(run.plan.node.node.name, "a");
    assert_eq!(run.plan.before, NodeCounter { ticks: 0 });
    let ceiling = run.plan.ceiling.max_advance_icount;
    assert!(
        ceiling > 25,
        "the RUN may cross the settled point: {ceiling}"
    );

    next.commit_prepared_host_run(run, reached, &[], Vec::new(), Vec::new())
        .map(|_| next)
}

#[test]
fn a_retirement_inside_an_attested_settled_gap_fails_closed() {
    // The park attested that nothing retires in (0, 20). A later RUN that
    // retires at 12 broke that attestation; the scheduler refuses it there.
    let error = match commit_after_settled_gap(12) {
        Ok(_) => panic!("a retirement inside the settled gap must refuse"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("node=a counter=0 settled=20 evidence=retirement sequence=none at=12"),
        "{error}"
    );

    // A time-only stop at the clock keeps the attestation and its gap; a stop
    // at or past the settled point clears it.
    let kept = commit_after_settled_gap(0)
        .unwrap_or_else(|error| panic!("stop at 0 keeps the attestation: {error}"));
    assert_eq!(
        kept.nodes[0].attested_settled_gap,
        Some(AttestedSettledGap {
            counter: NodeCounter { ticks: 0 },
            settled: NodeCounter { ticks: 20 },
        })
    );
    for reached in [20, 25] {
        let next = commit_after_settled_gap(reached)
            .unwrap_or_else(|error| panic!("stop at {reached} keeps the attestation: {error}"));
        assert_eq!(next.nodes[0].attested_settled_gap, None);
        assert_eq!(next.nodes[0].counter.ticks, reached);
    }
}

#[test]
fn an_output_inside_an_attested_settled_gap_fails_closed() {
    let mut scheduler = bounded_pair();
    place_attested_gap(&mut scheduler, "a", 0, 20);
    let node = NodeId {
        name: String::from("a"),
    };

    let error = scheduler
        .reject_output_inside_settled_gap(&node, 7, Icount { retired: 15 })
        .expect_err("an emission inside the settled gap must refuse");
    assert!(
        error
            .to_string()
            .contains("node=a counter=0 settled=20 evidence=emit sequence=7 at=15"),
        "{error}"
    );
    for emit in [0, 20, 25] {
        scheduler
            .reject_output_inside_settled_gap(&node, 7, Icount { retired: emit })
            .unwrap_or_else(|error| panic!("emission at {emit} keeps the attestation: {error}"));
    }
}

#[test]
fn idle_park_commit_records_settled_gap_and_refuses_later_emission_inside_it() {
    let mut scheduler = bounded_pair();
    let (mut next, run) = prepared_single_run(&scheduler);
    let ceiling = run.plan.ceiling.max_advance_icount;
    let index = run.plan.index;

    next.commit_prepared_host_run(run, ceiling, &[], Vec::new(), Vec::new())
        .unwrap_or_else(|error| panic!("idle park commit should succeed: {error}"));
    next.update_attested_settled_gap(
        index,
        NodeCounter { ticks: 10 },
        NodeCounter { ticks: ceiling },
        true,
    );
    assert_eq!(
        next.nodes[index].attested_settled_gap,
        Some(AttestedSettledGap {
            counter: NodeCounter { ticks: 10 },
            settled: NodeCounter { ticks: ceiling },
        })
    );

    let violating = ConcurrentBackendRunOutcome {
        node: NodeId {
            name: String::from("a"),
        },
        step: StepObservation {
            requested_ceiling: VirtualTime {
                ticks: ceiling + 20,
            },
            reached: VirtualTime { ticks: 25 },
            outcome: crate::AdvanceOutcome::Paused {
                at: Icount { retired: 25 },
            },
            physical_stop: crate::BackendPhysicalStop::NetworkOutput,
            applied_preemptions: Vec::new(),
        },
        rng_evidence: Vec::new(),
        network_outputs: vec![BackendNetworkOutput {
            source: NodeId {
                name: String::from("a"),
            },
            destination: NodeId {
                name: String::from("b"),
            },
            emit_icount: Icount { retired: 25 },
            sequence: 3,
            payload: vec![1],
            route: None,
            fault_continuation: BackendNetworkFaultContinuation::default(),
        }],
        observations: Vec::new(),
        block_ops: Vec::new(),
        ninep_ops: Vec::new(),
    };
    let error = next
        .reject_completed_run_inside_settled_gap(index, &violating)
        .expect_err("emission inside attested idle gap must refuse");
    assert!(
        error.to_string().contains(&format!(
            "node=a counter=10 settled={ceiling} evidence=emit sequence=3 at=25"
        )),
        "{error}"
    );

    // A later idle park still paused at 10 extends the settled endpoint without
    // violating the gap, and a physical arrival at or past it clears the gap.
    next.update_attested_settled_gap(
        index,
        NodeCounter { ticks: 10 },
        NodeCounter {
            ticks: ceiling + 10,
        },
        true,
    );
    assert_eq!(
        next.nodes[index].attested_settled_gap,
        Some(AttestedSettledGap {
            counter: NodeCounter { ticks: 10 },
            settled: NodeCounter {
                ticks: ceiling + 10,
            },
        })
    );
    next.update_attested_settled_gap(
        index,
        NodeCounter {
            ticks: ceiling + 10,
        },
        NodeCounter {
            ticks: ceiling + 10,
        },
        false,
    );
    assert_eq!(next.nodes[index].attested_settled_gap, None);
    let _ = &mut scheduler;
}
