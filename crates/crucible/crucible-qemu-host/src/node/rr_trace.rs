//! Zero-perturbation formal-trace emission for ordinary [`super::QemuNode`]
//! round-robin retirement and preemption-mailbox execution.
//!
//! Ordinary (non-fault) node steps publish scheduler preemptions into the
//! shared-memory `NodeSlot` mailbox, retire guest instructions across bounded
//! quanta, and observe plugin preemption acknowledgements. This module bridges
//! those host transitions onto [`TraceChannel::SHMEM_RR`] as
//! [`FormalTraceEvent::RrMachineTransition`] records validated by the Lean 4
//! `rr-clock` oracle (`Reference/RrClock.lean`).
//!
//! Every emission is gated behind [`FormalSinkSlot::emit`], so an absent or
//! channel-disabled sink performs zero allocation and leaves simulation state
//! and checkpoints byte-for-byte unchanged.

use std::sync::Arc;

use crucible_engine::formal_trace::{
    FormalEventSink, FormalSinkSlot, FormalTraceEvent, TraceChannel,
};
use crucible_engine::{BackendError, PreemptionDecision, PreemptionKind};
use crucible_qemu_shmem::{
    SchedulerPreemptionCommand, SchedulerPreemptionKind as ShmemSchedulerPreemptionKind,
};
use serde_json::{Map, Value, json};

/// Default deterministic RR switch quantum reported when a [`super::QemuNode`]
/// has not been pinned to a launch-profile quantum.
pub const DEFAULT_NODE_RR_SWITCH_QUANTUM: u64 = 4_096;

/// Fallback node identifier used when an observer sink is attached with an
/// empty node name and no preemption decision supplies one.
const FALLBACK_NODE_ID: &str = "qemu-node";

/// Validates one scheduler preemption decision against `[deadline_tick, ceiling_tick]`
/// and translates it into the shared-memory [`SchedulerPreemptionCommand`].
///
/// # Errors
///
/// Returns [`BackendError::Rejected`] when `decision.at.ticks` lies outside the
/// inclusive RUN authorization window `[deadline_tick, ceiling_tick]`.
pub fn build_scheduler_preemption_command(
    decision: &PreemptionDecision,
    deadline_tick: u64,
    ceiling_tick: u64,
) -> Result<SchedulerPreemptionCommand, BackendError> {
    if decision.at.ticks < deadline_tick || decision.at.ticks > ceiling_tick {
        return Err(BackendError::Rejected {
            message: format!(
                "scheduler preemption at {} is outside backend RUN window [{deadline_tick}, {ceiling_tick}]",
                decision.at.ticks
            ),
        });
    }

    let kind = match decision.kind {
        PreemptionKind::VcpuSwitch { from_vcpu, to_vcpu } => {
            ShmemSchedulerPreemptionKind::VcpuSwitch {
                from_vcpu: from_vcpu.index,
                to_vcpu: to_vcpu.index,
            }
        }
        PreemptionKind::InterruptAt { target_vcpu, irq } => {
            ShmemSchedulerPreemptionKind::InterruptAt {
                target_vcpu: target_vcpu.index,
                irq: irq.vector,
            }
        }
    };

    Ok(SchedulerPreemptionCommand {
        at_tick: decision.at.ticks,
        deadline_tick,
        ceiling_tick,
        kind,
    })
}

/// Encodes the optional `Reference/RrClock.lean::parseLivePreemptionKind` and
/// authorization-window fields for one published [`SchedulerPreemptionCommand`].
///
/// The returned JSON object map carries `preemption_kind` (`"vcpu_switch"` or
/// `"interrupt_at"`), `at_tick`, `deadline_tick`, `ceiling_tick`, and the
/// kind-specific vCPU/IRQ fields expected by `stepLiveRrTransition`.
#[must_use]
pub fn scheduler_preemption_rr_clock_fields(
    command: &SchedulerPreemptionCommand,
) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert(String::from("at_tick"), json!(command.at_tick));
    fields.insert(String::from("deadline_tick"), json!(command.deadline_tick));
    fields.insert(String::from("ceiling_tick"), json!(command.ceiling_tick));

    match command.kind {
        ShmemSchedulerPreemptionKind::VcpuSwitch { from_vcpu, to_vcpu } => {
            fields.insert(String::from("preemption_kind"), json!("vcpu_switch"));
            fields.insert(String::from("from_vcpu"), json!(from_vcpu));
            fields.insert(String::from("to_vcpu"), json!(to_vcpu));
        }
        ShmemSchedulerPreemptionKind::InterruptAt { target_vcpu, irq } => {
            fields.insert(String::from("preemption_kind"), json!("interrupt_at"));
            fields.insert(String::from("target_vcpu"), json!(target_vcpu));
            fields.insert(String::from("irq"), json!(irq));
        }
    }

    fields
}

/// Observer-only formal-trace bridge for ordinary [`super::QemuNode`] stepping
/// and preemption-mailbox transitions.
///
/// This helper is intentionally excluded from checkpoints and hot-fork
/// continuation state so attaching or detaching an external formal oracle never
/// perturbs deterministic execution.
#[derive(Clone, Debug)]
pub struct QemuNodeRrTraceObserver {
    sink: FormalSinkSlot,
    node_id: String,
    switch_quantum: u64,
    current_vcpu: u32,
}

impl QemuNodeRrTraceObserver {
    /// Creates a detached observer with [`DEFAULT_NODE_RR_SWITCH_QUANTUM`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sink: FormalSinkSlot::none(),
            node_id: String::new(),
            switch_quantum: DEFAULT_NODE_RR_SWITCH_QUANTUM,
            current_vcpu: 0,
        }
    }

    /// Replaces or clears the formal-trace sink and binds the observed node name.
    pub fn set_formal_sink(&mut self, node_id: &str, sink: Option<Arc<dyn FormalEventSink>>) {
        self.node_id.clear();
        self.node_id.push_str(node_id);
        self.sink.set(sink);
    }

    /// Pins the deterministic RR switch quantum reported in emitted transitions.
    ///
    /// Zero is clamped to `1` because `RrMachine` requires a strictly positive
    /// switch quantum.
    pub const fn set_switch_quantum(&mut self, switch_quantum: u64) {
        self.switch_quantum = if switch_quantum == 0 {
            1
        } else {
            switch_quantum
        };
    }

    /// Returns the strictly positive RR switch quantum reported by this observer.
    #[must_use]
    pub const fn switch_quantum(&self) -> u64 {
        self.switch_quantum
    }

    /// Returns the observer-tracked active vCPU index for retirement events.
    #[must_use]
    pub const fn current_vcpu(&self) -> u32 {
        self.current_vcpu
    }

    /// Lazily emits a `"publish_preemption"` [`FormalTraceEvent::RrMachineTransition`]
    /// immediately after `command` is published into the shared-memory mailbox
    /// under `sequence`.
    pub fn emit_publish_preemption(
        &self,
        command: &SchedulerPreemptionCommand,
        decision_node: &str,
        sequence: u32,
    ) {
        self.sink.emit(TraceChannel::SHMEM_RR, || {
            let switch_quantum = self.switch_quantum.max(1);
            let raw_retired = command.deadline_tick;
            let current_vcpu = match command.kind {
                ShmemSchedulerPreemptionKind::VcpuSwitch { to_vcpu, .. } => to_vcpu,
                ShmemSchedulerPreemptionKind::InterruptAt { target_vcpu, .. } => target_vcpu,
            };

            FormalTraceEvent::RrMachineTransition {
                node: self.resolved_node_name(Some(decision_node)),
                op: String::from("publish_preemption"),
                current_vcpu,
                cursor_position: raw_retired % switch_quantum,
                switch_quantum,
                raw_retired,
                idle_bias: 0,
                sequence: Some(u64::from(sequence)),
            }
        });
    }

    /// Lazily emits a `"retire"` [`FormalTraceEvent::RrMachineTransition`] when
    /// a bounded node step strictly advances retired execution
    /// (`reached_icount > before_icount`).
    ///
    /// Zero-delta and non-advancing pauses emit nothing, preserving
    /// `RrMachine.Allowed (.retire delta)` (`0 < delta`).
    pub fn emit_retire(&self, before_icount: u64, reached_icount: u64) {
        if reached_icount <= before_icount {
            return;
        }

        self.sink.emit(TraceChannel::SHMEM_RR, || {
            let switch_quantum = self.switch_quantum.max(1);
            FormalTraceEvent::RrMachineTransition {
                node: self.resolved_node_name(None),
                op: String::from("retire"),
                current_vcpu: self.current_vcpu,
                cursor_position: reached_icount % switch_quantum,
                switch_quantum,
                raw_retired: reached_icount,
                idle_bias: 0,
                sequence: None,
            }
        });
    }

    /// Lazily emits a `"consume_preemption"` [`FormalTraceEvent::RrMachineTransition`]
    /// when the live plugin acknowledges `sequence` and the scheduler observes
    /// `decision` in `StepObservation::applied_preemptions`.
    pub fn emit_consume_preemption(
        &mut self,
        decision: &PreemptionDecision,
        sequence: u32,
        reached_icount: u64,
    ) {
        let current_vcpu = match decision.kind {
            PreemptionKind::VcpuSwitch { to_vcpu, .. } => {
                self.current_vcpu = to_vcpu.index;
                to_vcpu.index
            }
            PreemptionKind::InterruptAt { target_vcpu, .. } => target_vcpu.index,
        };

        self.sink.emit(TraceChannel::SHMEM_RR, || {
            let switch_quantum = self.switch_quantum.max(1);
            FormalTraceEvent::RrMachineTransition {
                node: self.resolved_node_name(Some(&decision.node.name)),
                op: String::from("consume_preemption"),
                current_vcpu,
                cursor_position: reached_icount % switch_quantum,
                switch_quantum,
                raw_retired: reached_icount,
                idle_bias: 0,
                sequence: Some(u64::from(sequence)),
            }
        });
    }

    fn resolved_node_name(&self, fallback: Option<&str>) -> String {
        if !self.node_id.is_empty() {
            return self.node_id.clone();
        }
        if let Some(name) = fallback
            && !name.is_empty()
        {
            return name.to_owned();
        }
        String::from(FALLBACK_NODE_ID)
    }
}

impl Default for QemuNodeRrTraceObserver {
    fn default() -> Self {
        Self::new()
    }
}
