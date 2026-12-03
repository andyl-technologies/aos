//! Fail-closed check of the attestation a settled gap carries.
//!
//! When an idle-parked node stops at a physical clock `counter` strictly below
//! the scheduler ceiling `settled` it settled through, the backend attests
//! that no retirement, no exact local event, and no emitted frame remain
//! strictly inside `(counter, settled)`. The scheduler has already published
//! at that settled time: it resolved the node's deliveries there and let peers
//! advance against it. A later RUN that retires or emits strictly inside the
//! gap therefore contradicts evidence the log already holds, and nothing it
//! carries can be placed in canonical order. The scheduler refuses it at once
//! as a boundary violation instead of admitting it and diverging later.
//!
//! A stop at the physical park clock (no retirement), at the settled point
//! itself, or past the settled point keeps the attestation and is admitted.

use super::*;

/// An active settled gap attested by a node's prior idle park.
///
/// While present, `counter < settled` and no retirement or emitted frame may
/// occur strictly between `counter` and `settled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AttestedSettledGap {
    /// Physical counter where the node parked idle.
    pub(super) counter: NodeCounter,
    /// Scheduler counter settled through by that park.
    pub(super) settled: NodeCounter,
}

/// What a RUN reported inside its node's attested settled gap.
#[derive(Clone, Copy, Debug)]
pub(super) enum SettledGapEvidence {
    /// The RUN's physical stop, a retirement.
    Retirement,
    /// A frame the RUN emitted, with its producer sequence.
    Emit { sequence: u64 },
}

impl SingleScheduler {
    /// Refuses `at` when it lies strictly inside the node's attested gap.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] naming the node, its
    /// physical park counter, its settled point, the offending evidence kind
    /// (`retirement` or `emit`), the frame sequence (`none` for a retirement),
    /// and `at` when `counter < at < settled`.
    pub(super) fn reject_inside_settled_gap(
        &self,
        index: usize,
        evidence: SettledGapEvidence,
        at: NodeCounter,
    ) -> Result<(), SchedulerError> {
        let node = &self.nodes[index];
        let Some(gap) = node.attested_settled_gap else {
            return Ok(());
        };
        if at <= gap.counter || at >= gap.settled {
            return Ok(());
        }

        let (kind, sequence) = match evidence {
            SettledGapEvidence::Retirement => ("retirement", String::from("none")),
            SettledGapEvidence::Emit { sequence } => ("emit", sequence.to_string()),
        };
        let message = format!(
            "settled gap violation: node={} counter={} settled={} evidence={kind} sequence={sequence} at={}",
            node.id.node.name, gap.counter.ticks, gap.settled.ticks, at.ticks,
        );

        Err(SchedulerError::BoundaryViolation { message })
    }

    /// Refuses a frame emitted inside its source's attested settled gap.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the source is not a VM node, or a
    /// [`SchedulerError::BoundaryViolation`] when `emit` lies strictly between
    /// the source's physical park counter and its settled point.
    pub(super) fn reject_output_inside_settled_gap(
        &self,
        source: &NodeId,
        sequence: u64,
        emit: Icount,
    ) -> Result<(), SchedulerError> {
        let index = self.vm_node_index(source)?;
        self.reject_inside_settled_gap(
            index,
            SettledGapEvidence::Emit { sequence },
            NodeCounter {
                ticks: emit.retired,
            },
        )
    }

    /// Refuses any frame emission or physical stop in a completed host RUN
    /// that contradicts its node's active settled-gap attestation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when any emitted frame or
    /// the RUN's physical stop falls strictly inside `(counter, settled)`.
    pub(super) fn reject_completed_run_inside_settled_gap(
        &self,
        index: usize,
        completed: &ConcurrentBackendRunOutcome,
    ) -> Result<(), SchedulerError> {
        for output in &completed.network_outputs {
            self.reject_output_inside_settled_gap(
                &output.source,
                output.sequence,
                output.emit_icount,
            )?;
        }
        let physical_stop = match completed.step.outcome {
            crate::AdvanceOutcome::Paused { at } => NodeCounter { ticks: at.retired },
            crate::AdvanceOutcome::ReachedHorizon => NodeCounter {
                ticks: completed.step.reached.ticks,
            },
        };
        self.reject_inside_settled_gap(index, SettledGapEvidence::Retirement, physical_stop)
    }

    /// Records, extends, or clears a node's attested settled gap on commit.
    ///
    /// An idle park whose physical pause lies strictly below `settled` records
    /// or extends the attested gap `(physical_stop, settled)`. A commit whose
    /// physical stop reaches or passes the attested settled endpoint clears
    /// the gap.
    pub(super) fn update_attested_settled_gap(
        &mut self,
        index: usize,
        physical_stop: NodeCounter,
        settled: NodeCounter,
        idle_parked: bool,
    ) {
        let node = &mut self.nodes[index];
        if idle_parked && physical_stop < settled {
            let counter = match node.attested_settled_gap {
                Some(existing) if physical_stop <= existing.counter => existing.counter,
                _ => physical_stop,
            };
            let settled = match node.attested_settled_gap {
                Some(existing) => settled.max(existing.settled),
                None => settled,
            };
            node.attested_settled_gap = Some(AttestedSettledGap { counter, settled });
        } else if node
            .attested_settled_gap
            .is_some_and(|existing| physical_stop >= existing.settled)
        {
            node.attested_settled_gap = None;
        }
    }
}
