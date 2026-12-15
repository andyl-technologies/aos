//! `crucible.closed-world-tape.v1` schema and deterministic [`FormalTraceEvent`]
//! projection for sub-quantum differential verification.
//!
//! This submodule extends [`crate::guest_tape`] from quantum-level
//! `crucible.guest-tape.v1` recordings to full closed-world sub-quantum tapes
//! consumed by `crucible-model diff-run --resolution fault-boundary`.
//!
//! Every JSON field name matches `Reference/Accelerator.lean`
//! (`parseClosedWorldTape` and `parseClosedWorldStep`) so Rust-sealed tapes
//! hydrate deterministically into the Lean 4 `ClosedWorld` executable
//! specification with zero-byte divergence.
//!
//! # Wire Format (`crucible.closed-world-tape.v1`)
//!
//! ```json
//! {
//!   "schema": "crucible.closed-world-tape.v1",
//!   "resolution": "fault-boundary",
//!   "header": {
//!     "scenario_name": "live-closed-world",
//!     "root_seed": 42,
//!     "nodes": [{"node_id": "node-0", "initial_icount": 0, "ticks_per_instruction": 50}]
//!   },
//!   "submachines": {
//!     "architecture": "x86_64",
//!     "vcpu_count": 2,
//!     "rr_switch_quantum": 16,
//!     "memory_pages": 2,
//!     "accelerators": ["accelerator-0"]
//!   },
//!   "steps": [
//!     {
//!       "quantum_index": 0,
//!       "node_id": "node-0",
//!       "run_seq": 0,
//!       "before_icount": 0,
//!       "published_ceiling_icount": 100,
//!       "reached_icount": 100,
//!       "physical_stop": "horizon",
//!       "fault_engine_events": [],
//!       "clock_events": [],
//!       "memory_events": [],
//!       "expected_ram_merkle_digests": [{"page": 0, "digest_hex": "..."}]
//!     }
//!   ]
//! }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::formal_trace::FormalTraceEvent;
use crate::guest_tape::{
    GuestTapeError, GuestTapeExpectedCheckpoint, GuestTapeHeader, GuestTapeStateRootConfig,
    GuestTapeStepRecord,
};

/// Stable schema identifier for serialized closed-world differential tapes.
pub const CLOSED_WORLD_TAPE_SCHEMA: &str = "crucible.closed-world-tape.v1";

/// Default closed-world differential execution resolution (`"fault-boundary"`).
pub const DEFAULT_CLOSED_WORLD_RESOLUTION: &str = "fault-boundary";

fn default_closed_world_resolution() -> String {
    String::from(DEFAULT_CLOSED_WORLD_RESOLUTION)
}

fn default_architecture() -> String {
    String::from("x86_64")
}

const fn default_vcpu_count() -> u32 {
    2
}

const fn default_rr_switch_quantum() -> u64 {
    16
}

const fn default_memory_pages() -> u64 {
    4
}

/// Initial submachine configuration for a [`ClosedWorldTape`].
///
/// Mirrors `Reference/Accelerator.lean::parseClosedWorldTape`'s `"submachines"`
/// object so per-node `FaultEngine`, `RrMachine`, `ClockModel`,
/// `MemoryFaultBus`, `RegisterFile`, `InterruptModel`, `InstructionBoundary`,
/// inline `SignalProgram`, and co-simulated `AcceleratorExec` instances
/// initialize identically in Rust and Lean.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosedWorldSubmachinesConfig {
    /// Target guest architecture scope (`"x86_64"` or `"aarch64"`).
    #[serde(default = "default_architecture")]
    pub architecture: String,
    /// Fixed deterministic vCPU count per node (must be greater than zero).
    #[serde(default = "default_vcpu_count")]
    pub vcpu_count: u32,
    /// Deterministic round-robin switch quantum in retired instructions.
    #[serde(default = "default_rr_switch_quantum")]
    pub rr_switch_quantum: u64,
    /// Number of 4 KiB logical RAM pages provisioned in `MemoryFaultBus`.
    #[serde(default = "default_memory_pages")]
    pub memory_pages: u64,
    /// Named co-simulated accelerator device identifiers (serialized as
    /// `"accelerators"` to match `parseClosedWorldTape`).
    #[serde(
        rename = "accelerators",
        alias = "accelerator_devices",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub accelerator_devices: Vec<String>,
    /// Optional inline fault-signal DAG program evaluated at quantum boundaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_program: Option<Value>,
    /// Optional initial guest program counter for `InstructionBoundary`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_pc: Option<u64>,
}

impl Default for ClosedWorldSubmachinesConfig {
    fn default() -> Self {
        Self {
            architecture: default_architecture(),
            vcpu_count: default_vcpu_count(),
            rr_switch_quantum: default_rr_switch_quantum(),
            memory_pages: default_memory_pages(),
            accelerator_devices: Vec::new(),
            signal_program: None,
            start_pc: None,
        }
    }
}

/// Expected 4 KiB RAM Merkle page commitment verified against
/// `MemoryFaultBus.ram.toMerklePageDigests` at a quantum boundary.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosedWorldRamMerkleDigest {
    /// Zero-based 4 KiB logical page index.
    pub page: u64,
    /// 64-character lowercase hexadecimal BLAKE3-256 `PageDigest`.
    pub digest_hex: String,
}

/// One inline telemetry input injected into `signal_program` at a quantum boundary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosedWorldSignalInput {
    /// Telemetry field name bound under `(adapter = "closed_world", target = node_id)`.
    pub name: String,
    /// Tagged `SignalValue` JSON (`{"type": ..., "value": ...}`).
    pub value: Value,
}

/// Projected sub-quantum machine events for one node during a single quantum.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosedWorldStepSubmachineEvents {
    /// Sub-quantum `FaultEngine` command lifecycle, boundary batch, and VMState events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_engine_events: Vec<Value>,
    /// Sub-quantum `RrMachine` scheduling, preemption, IPI, and CPU/node fault events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rr_events: Vec<Value>,
    /// Sub-quantum `ClockModel` virtual clock transform and timer events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clock_events: Vec<Value>,
    /// Sub-quantum `MemoryFaultBus` mutation, access, ECC, and Merkle events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_events: Vec<Value>,
    /// Sub-quantum `RegisterFile` architectural register transform events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_events: Vec<Value>,
    /// Sub-quantum `InterruptModel` IRQ, storm, and exception injection events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupt_events: Vec<Value>,
    /// Sub-quantum `InstructionBoundary` rule, TB-chaining, and retire events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instruction_events: Vec<Value>,
    /// Sub-quantum co-simulated `AcceleratorExec` transport and fault events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accelerator_events: Vec<Value>,
}

/// One recorded quantum step inside a [`ClosedWorldTape`].
///
/// Flattens [`GuestTapeStepRecord`] at the top level alongside the sub-quantum
/// machine event arrays, inline signal inputs, and optional 4 KiB RAM Merkle
/// digests expected by `Reference/Accelerator.lean::parseClosedWorldStep`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosedWorldTapeStep {
    /// Underlying quantum-level guest step record and expected digests.
    #[serde(flatten)]
    pub base: GuestTapeStepRecord,
    /// Inline telemetry inputs injected before evaluating `submachines.signal_program`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signal_inputs: Vec<ClosedWorldSignalInput>,
    /// Sub-quantum `FaultEngine` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_engine_events: Vec<Value>,
    /// Sub-quantum `RrMachine` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rr_events: Vec<Value>,
    /// Sub-quantum `ClockModel` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clock_events: Vec<Value>,
    /// Sub-quantum `MemoryFaultBus` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_events: Vec<Value>,
    /// Sub-quantum `RegisterFile` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_events: Vec<Value>,
    /// Sub-quantum `InterruptModel` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupt_events: Vec<Value>,
    /// Sub-quantum `InstructionBoundary` events for `base.node_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instruction_events: Vec<Value>,
    /// Sub-quantum co-simulated `AcceleratorExec` events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accelerator_events: Vec<Value>,
    /// Optional expected 4 KiB RAM Merkle page digests checked after submachine stepping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_ram_merkle_digests: Option<Vec<ClosedWorldRamMerkleDigest>>,
}

impl ClosedWorldTapeStep {
    /// Builds a [`ClosedWorldTapeStep`] from a base quantum record, projected
    /// submachine events, and optional 4 KiB RAM Merkle page digests.
    #[must_use]
    pub fn from_parts(
        base: GuestTapeStepRecord,
        submachine_events: ClosedWorldStepSubmachineEvents,
        expected_ram_merkle_digests: Option<Vec<ClosedWorldRamMerkleDigest>>,
    ) -> Self {
        Self {
            base,
            signal_inputs: Vec::new(),
            fault_engine_events: submachine_events.fault_engine_events,
            rr_events: submachine_events.rr_events,
            clock_events: submachine_events.clock_events,
            memory_events: submachine_events.memory_events,
            register_events: submachine_events.register_events,
            interrupt_events: submachine_events.interrupt_events,
            instruction_events: submachine_events.instruction_events,
            accelerator_events: submachine_events.accelerator_events,
            expected_ram_merkle_digests,
        }
    }
}

/// Complete `crucible.closed-world-tape.v1` differential verification tape.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClosedWorldTape {
    /// Wire schema identifier; always [`CLOSED_WORLD_TAPE_SCHEMA`].
    pub schema: String,
    /// Differential execution resolution (`"fault-boundary"` or `"event"`).
    #[serde(default = "default_closed_world_resolution")]
    pub resolution: String,
    /// Scenario genesis header (seed, nodes, lookahead edges, links, and devices).
    pub header: GuestTapeHeader,
    /// Optional auxiliary `StateRootV0` world configuration for cross-tier verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root_config: Option<GuestTapeStateRootConfig>,
    /// Initial configuration for all per-node submachines and accelerators.
    #[serde(default)]
    pub submachines: ClosedWorldSubmachinesConfig,
    /// Ordered sequence of committed per-quantum closed-world step records.
    #[serde(default)]
    pub steps: Vec<ClosedWorldTapeStep>,
    /// Optional expected final run digests after all steps complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_final: Option<GuestTapeExpectedCheckpoint>,
}

impl ClosedWorldTape {
    /// Creates a new [`ClosedWorldTape`] tagged with [`CLOSED_WORLD_TAPE_SCHEMA`]
    /// and [`DEFAULT_CLOSED_WORLD_RESOLUTION`].
    #[must_use]
    pub fn new(
        header: GuestTapeHeader,
        submachines: ClosedWorldSubmachinesConfig,
        steps: Vec<ClosedWorldTapeStep>,
        expected_final: Option<GuestTapeExpectedCheckpoint>,
    ) -> Self {
        Self {
            schema: String::from(CLOSED_WORLD_TAPE_SCHEMA),
            resolution: default_closed_world_resolution(),
            header,
            state_root_config: None,
            submachines,
            steps,
            expected_final,
        }
    }

    /// Overrides the declared execution resolution on this tape.
    #[must_use]
    pub fn with_resolution(mut self, resolution: impl Into<String>) -> Self {
        self.resolution = resolution.into();
        self
    }

    /// Attaches auxiliary [`GuestTapeStateRootConfig`] context to this tape.
    #[must_use]
    pub fn with_state_root_config(mut self, config: GuestTapeStateRootConfig) -> Self {
        self.state_root_config = Some(config);
        self
    }

    /// Serializes this tape as canonical pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserializes a [`ClosedWorldTape`] from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if the JSON does not conform to the
    /// `crucible.closed-world-tape.v1` schema.
    pub fn from_json_str(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serializes and writes this tape to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestTapeError::Serialize`] if JSON encoding fails or
    /// [`GuestTapeError::Io`] if writing the file fails.
    pub fn write_to_path(&self, path: impl AsRef<Path>) -> Result<(), GuestTapeError> {
        let mut json = self.to_json_string()?;
        json.push('\n');
        std::fs::write(path, json)?;
        Ok(())
    }
}

/// Stateful per-node projector translating captured [`FormalTraceEvent`] slices
/// across consecutive quanta into [`ClosedWorldStepSubmachineEvents`].
///
/// Retaining per-node seen `FaultEngine` command sequences and cumulative RR /
/// clock counters across quanta avoids duplicate command-bootstrap prefixes and
/// ensures multi-quantum delta calculations remain monotonic and fail-closed.
#[derive(Clone, Debug, Default)]
pub struct ClosedWorldTraceProjector {
    nodes: BTreeMap<String, NodeProjectionState>,
}

#[derive(Clone, Debug, Default)]
struct NodeProjectionState {
    seen_fault_engine_sequences: BTreeSet<u64>,
    last_rr_raw_retired: u64,
    last_rr_idle_bias: u64,
    last_clock_base_ticks: BTreeMap<String, u64>,
}

impl ClosedWorldTraceProjector {
    /// Projects all submachine [`FormalTraceEvent`]s belonging to `node_id` in
    /// `events` into the closed-world sub-quantum step arrays, updating this
    /// projector's per-node tracking state.
    ///
    /// Non-submachine sibling events (such as `Barrier*` and `Scheduler*`) and
    /// events targeting other nodes are skipped cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`GuestTapeError::Projection`] if `node_id` is empty or any
    /// matching submachine event carries an unknown state, unknown operation,
    /// unknown CPU fault slice, malformed JSON `detail` payload, regressed
    /// cumulative counter, or inconsistent batch count.
    pub fn project_step(
        &mut self,
        events: &[FormalTraceEvent],
        node_id: &str,
    ) -> Result<ClosedWorldStepSubmachineEvents, GuestTapeError> {
        if node_id.is_empty() {
            return Err(GuestTapeError::Projection(String::from(
                "node_id must not be empty",
            )));
        }

        let state = self.nodes.entry(node_id.to_owned()).or_default();
        let mut projected = ClosedWorldStepSubmachineEvents::default();

        for event in events {
            match event {
                FormalTraceEvent::FaultEngineCommandTransition {
                    node,
                    sequence,
                    command_kind,
                    phase,
                    prepare_only,
                    from_state,
                    to_state,
                    target_icount,
                    ceiling_icount,
                    ..
                } if node == node_id => {
                    project_fault_engine_command(
                        state,
                        &mut projected.fault_engine_events,
                        FaultEngineCommandFields {
                            sequence: *sequence,
                            command_kind: *command_kind,
                            phase: *phase,
                            prepare_only: *prepare_only,
                            from_state,
                            to_state,
                            target_icount: *target_icount,
                            ceiling_icount: *ceiling_icount,
                        },
                    )?;
                }

                FormalTraceEvent::FaultEngineBoundaryBatch {
                    node,
                    command_count,
                    canonical_sequences,
                    committed,
                    ..
                } if node == node_id => {
                    if *command_count != canonical_sequences.len() {
                        return Err(GuestTapeError::Projection(format!(
                            "fault_engine_boundary_batch command_count ({command_count}) does not \
                             match canonical_sequences length ({})",
                            canonical_sequences.len()
                        )));
                    }
                    if *committed {
                        projected.fault_engine_events.push(json!({
                            "op": "commit_boundary_batch",
                            "sequences": canonical_sequences,
                        }));
                    }
                }

                FormalTraceEvent::FaultEngineVmStateEvent { node, op, .. } if node == node_id => {
                    let projected_op = match op.as_str() {
                        "save" | "snapshot" | "capture_snapshot" | "vmstate_save"
                        | "vmstate_snapshot" => "capture_snapshot",
                        "restore" | "restore_from_ledger" | "vmstate_restore" => {
                            "restore_from_ledger"
                        }
                        other => {
                            return Err(GuestTapeError::Projection(format!(
                                "unknown fault_engine_vmstate_event op `{other}`"
                            )));
                        }
                    };
                    projected
                        .fault_engine_events
                        .push(json!({ "op": projected_op }));
                }

                FormalTraceEvent::RrMachineTransition {
                    node,
                    op,
                    current_vcpu,
                    cursor_position,
                    switch_quantum,
                    raw_retired,
                    idle_bias,
                    sequence,
                } if node == node_id => {
                    project_rr_transition(
                        state,
                        &mut projected.rr_events,
                        RrTransitionFields {
                            op,
                            current_vcpu: *current_vcpu,
                            cursor_position: *cursor_position,
                            switch_quantum: *switch_quantum,
                            raw_retired: *raw_retired,
                            idle_bias: *idle_bias,
                            sequence: *sequence,
                        },
                    )?;
                }

                FormalTraceEvent::ClockModelTransition {
                    node,
                    source,
                    op,
                    base_ticks,
                    observed_nanos,
                    monotonicity,
                    source_state,
                } if node == node_id => {
                    project_clock_transition(
                        state,
                        &mut projected.clock_events,
                        ClockTransitionFields {
                            source,
                            op,
                            base_ticks: *base_ticks,
                            observed_nanos: *observed_nanos,
                            monotonicity,
                            source_state,
                        },
                    )?;
                }

                FormalTraceEvent::CpuFaultSliceTransition {
                    node,
                    slice,
                    op,
                    vcpu,
                    detail,
                    ..
                } if node == node_id => {
                    project_cpu_fault_slice(&mut projected, slice, op, *vcpu, detail)?;
                }

                FormalTraceEvent::AcceleratorTransition {
                    node,
                    device,
                    op,
                    sequence,
                    job_kind,
                    status,
                    detail,
                } if node == node_id => {
                    project_accelerator_transition(
                        &mut projected.accelerator_events,
                        device,
                        op,
                        *sequence,
                        *job_kind,
                        *status,
                        detail,
                    )?;
                }

                // Events belonging to other nodes or non-submachine sibling
                // channels (`Barrier*`, `Scheduler*`, etc.) are skipped cleanly.
                _ => {}
            }
        }

        Ok(projected)
    }
}

/// Projects one quantum's captured production [`FormalTraceEvent`]s for
/// `node_id` into strongly-aligned `crucible.closed-world-tape.v1` submachine
/// event arrays.
///
/// For multi-quantum sealing where `FaultEngine` command sequences or
/// cumulative RR/clock counters span consecutive quanta, use
/// [`ClosedWorldTraceProjector`] directly so per-node state carries across
/// quantum boundaries.
///
/// # Errors
///
/// Returns [`GuestTapeError::Projection`] on empty `node_id`, unknown state or
/// operation labels, unknown CPU fault slice names, invalid JSON `detail`
/// strings, regressed cumulative counters, or mismatched batch counts.
pub fn project_formal_trace_events_for_step(
    events: &[FormalTraceEvent],
    node_id: &str,
) -> Result<ClosedWorldStepSubmachineEvents, GuestTapeError> {
    let mut projector = ClosedWorldTraceProjector::default();
    projector.project_step(events, node_id)
}

struct FaultEngineCommandFields<'a> {
    sequence: u64,
    command_kind: u16,
    phase: u16,
    prepare_only: bool,
    from_state: &'a str,
    to_state: &'a str,
    target_icount: u64,
    ceiling_icount: u64,
}

fn project_fault_engine_command(
    state: &mut NodeProjectionState,
    out: &mut Vec<Value>,
    fields: FaultEngineCommandFields<'_>,
) -> Result<(), GuestTapeError> {
    let FaultEngineCommandFields {
        sequence,
        command_kind,
        phase,
        prepare_only,
        from_state,
        to_state,
        target_icount,
        ceiling_icount,
    } = fields;
    let make_receive = || {
        json!({
            "op": "receive",
            "sequence": sequence,
            "command_kind": command_kind,
            "phase": phase,
            "prepare_only": prepare_only,
            "target_icount": target_icount,
            "ceiling_icount": ceiling_icount,
        })
    };

    let already_seen = state.seen_fault_engine_sequences.contains(&sequence);
    if !already_seen {
        if to_state == "received" {
            if !matches!(from_state, "" | "none" | "received") {
                return Err(GuestTapeError::Projection(format!(
                    "invalid fault_engine from_state `{from_state}` for receive of sequence {sequence}"
                )));
            }
            out.push(make_receive());
            state.seen_fault_engine_sequences.insert(sequence);
            return Ok(());
        }

        // Production host sinks (`QemuFaultActionSink`) begin emitting at
        // `from_state = "reached"`. Bootstrap unseen sequences up to
        // `from_state` so Lean's `FaultEngine.machine` enters the exact state.
        match from_state {
            "received" => {
                out.push(make_receive());
            }
            "validated" => {
                out.push(make_receive());
                out.push(json!({ "op": "validate", "sequence": sequence }));
            }
            "armed" => {
                out.push(make_receive());
                out.push(json!({ "op": "validate", "sequence": sequence }));
                out.push(json!({ "op": "arm", "sequence": sequence }));
            }
            "reached" => {
                out.push(make_receive());
                out.push(json!({ "op": "validate", "sequence": sequence }));
                out.push(json!({ "op": "arm", "sequence": sequence }));
                out.push(json!({
                    "op": "reach",
                    "sequence": sequence,
                    "at_icount": target_icount,
                }));
            }
            "applying" => {
                out.push(make_receive());
                out.push(json!({ "op": "validate", "sequence": sequence }));
                out.push(json!({ "op": "arm", "sequence": sequence }));
                out.push(json!({
                    "op": "reach",
                    "sequence": sequence,
                    "at_icount": target_icount,
                }));
                out.push(json!({ "op": "begin_apply", "sequence": sequence }));
            }
            "applied" => {
                out.push(make_receive());
                out.push(json!({ "op": "validate", "sequence": sequence }));
                out.push(json!({ "op": "arm", "sequence": sequence }));
                out.push(json!({
                    "op": "reach",
                    "sequence": sequence,
                    "at_icount": target_icount,
                }));
                out.push(json!({ "op": "begin_apply", "sequence": sequence }));
                out.push(json!({
                    "op": "finish_apply",
                    "sequence": sequence,
                    "applied_icount": target_icount,
                    "after_hash": "h1",
                    "rule_key": sequence,
                    "rule_gen": 1,
                }));
            }
            other => {
                return Err(GuestTapeError::Projection(format!(
                    "invalid fault_engine from_state `{other}` for unseen sequence {sequence}"
                )));
            }
        }
        state.seen_fault_engine_sequences.insert(sequence);
    }

    let event_json = match to_state {
        "received" => make_receive(),
        "validated" => json!({ "op": "validate", "sequence": sequence }),
        "armed" => json!({ "op": "arm", "sequence": sequence }),
        "reached" => json!({
            "op": "reach",
            "sequence": sequence,
            "at_icount": target_icount,
        }),
        "applying" => json!({ "op": "begin_apply", "sequence": sequence }),
        "applied" => json!({
            "op": "finish_apply",
            "sequence": sequence,
            "applied_icount": target_icount,
            "after_hash": "h1",
            "rule_key": sequence,
            "rule_gen": 1,
        }),
        "acknowledged" => {
            if prepare_only && matches!(from_state, "reached" | "applying") {
                json!({ "op": "finish_prepare", "sequence": sequence })
            } else {
                json!({ "op": "acknowledge", "sequence": sequence })
            }
        }
        "canceled" | "cancelled" => json!({ "op": "cancel", "sequence": sequence }),
        "not_applicable" | "past_boundary" | "rejected" => json!({
            "op": "refuse",
            "sequence": sequence,
            "terminal": to_state,
        }),
        other => {
            return Err(GuestTapeError::Projection(format!(
                "unknown fault_engine to_state `{other}` for sequence {sequence}"
            )));
        }
    };
    out.push(event_json);
    Ok(())
}

struct RrTransitionFields<'a> {
    op: &'a str,
    current_vcpu: u32,
    cursor_position: u64,
    switch_quantum: u64,
    raw_retired: u64,
    idle_bias: u64,
    sequence: Option<u64>,
}

fn project_rr_transition(
    state: &mut NodeProjectionState,
    out: &mut Vec<Value>,
    fields: RrTransitionFields<'_>,
) -> Result<(), GuestTapeError> {
    let RrTransitionFields {
        op,
        current_vcpu,
        cursor_position,
        switch_quantum,
        raw_retired,
        idle_bias,
        sequence,
    } = fields;
    if switch_quantum == 0 {
        return Err(GuestTapeError::Projection(String::from(
            "rr_machine_transition switch_quantum must be > 0",
        )));
    }
    if cursor_position > switch_quantum {
        return Err(GuestTapeError::Projection(format!(
            "rr_machine_transition cursor_position ({cursor_position}) exceeds switch_quantum ({switch_quantum})"
        )));
    }
    if raw_retired < state.last_rr_raw_retired {
        return Err(GuestTapeError::Projection(format!(
            "rr_machine_transition raw_retired regressed from {} to {raw_retired}",
            state.last_rr_raw_retired
        )));
    }
    if idle_bias < state.last_rr_idle_bias {
        return Err(GuestTapeError::Projection(format!(
            "rr_machine_transition idle_bias regressed from {} to {idle_bias}",
            state.last_rr_idle_bias
        )));
    }

    let retired_delta = raw_retired - state.last_rr_raw_retired;
    let idle_delta = idle_bias - state.last_rr_idle_bias;

    match op {
        "retire" => {
            if idle_delta > 0 {
                out.push(json!({ "op": "advance_idle", "bias_ticks": idle_delta }));
            }
            out.push(json!({ "op": "retire", "insns": retired_delta }));
        }
        "advance_idle" => {
            if retired_delta > 0 {
                out.push(json!({ "op": "retire", "insns": retired_delta }));
            }
            out.push(json!({ "op": "advance_idle", "bias_ticks": idle_delta }));
        }
        "rr_switch" | "switch_vcpu" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            out.push(json!({ "op": "rr_switch", "to_vcpu": current_vcpu }));
        }
        "publish_preemption" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            let tick = raw_retired.saturating_add(idle_bias);
            out.push(json!({
                "op": "publish_preemption",
                "kind": {
                    "kind": "vcpu_switch",
                    "from_vcpu": 0,
                    "to_vcpu": current_vcpu,
                },
                "at_tick": tick,
                "deadline_tick": tick,
                "ceiling_tick": tick,
            }));
        }
        "consume_preemption" | "ack_preemption" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            let seq = sequence.ok_or_else(|| {
                GuestTapeError::Projection(format!(
                    "rr_machine_transition op `{op}` requires a preemption sequence"
                ))
            })?;
            out.push(json!({ "op": "consume_preemption", "seq": seq }));
        }
        "send_ipi" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            out.push(json!({
                "op": "send_ipi",
                "from_vcpu": 0,
                "to_vcpu": current_vcpu,
                "fixed_latency": 0,
            }));
        }
        "deliver_due_ipis" | "deliver_ipi" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            out.push(json!({ "op": "deliver_due_ipis" }));
        }
        "trigger_hang" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            out.push(json!({
                "op": "trigger_hang",
                "scope": "node",
                "watchdog": "disabled",
            }));
        }
        "recover_hang" => {
            sync_rr_deltas(out, retired_delta, idle_delta);
            out.push(json!({ "op": "recover_hang" }));
        }
        other => {
            return Err(GuestTapeError::Projection(format!(
                "unknown rr_machine_transition op `{other}`"
            )));
        }
    }

    state.last_rr_raw_retired = raw_retired;
    state.last_rr_idle_bias = idle_bias;
    Ok(())
}

fn sync_rr_deltas(out: &mut Vec<Value>, retired_delta: u64, idle_delta: u64) {
    if retired_delta > 0 {
        out.push(json!({ "op": "retire", "insns": retired_delta }));
    }
    if idle_delta > 0 {
        out.push(json!({ "op": "advance_idle", "bias_ticks": idle_delta }));
    }
}

struct ClockTransitionFields<'a> {
    source: &'a str,
    op: &'a str,
    base_ticks: u64,
    observed_nanos: u64,
    monotonicity: &'a str,
    source_state: &'a str,
}

fn project_clock_transition(
    state: &mut NodeProjectionState,
    out: &mut Vec<Value>,
    fields: ClockTransitionFields<'_>,
) -> Result<(), GuestTapeError> {
    let ClockTransitionFields {
        source,
        op,
        base_ticks,
        observed_nanos,
        monotonicity,
        source_state,
    } = fields;
    if !matches!(
        monotonicity,
        "allow_backward" | "clamp_monotonic" | "fault_on_backward"
    ) {
        return Err(GuestTapeError::Projection(format!(
            "unknown clock_model_transition monotonicity `{monotonicity}`"
        )));
    }
    if !matches!(
        source_state,
        "healthy" | "degraded" | "failed_stop" | "failed_read_error" | "fallback"
    ) {
        return Err(GuestTapeError::Projection(format!(
            "unknown clock_model_transition source_state `{source_state}`"
        )));
    }

    let prev_base = state
        .last_clock_base_ticks
        .get(source)
        .copied()
        .unwrap_or(0);
    if base_ticks < prev_base {
        return Err(GuestTapeError::Projection(format!(
            "clock_model_transition base_ticks regressed for `{source}` from {prev_base} to {base_ticks}"
        )));
    }
    let delta_ticks = base_ticks - prev_base;

    match op {
        "advance_base" => {
            out.push(json!({
                "op": "advance_base",
                "delta_ticks": delta_ticks,
            }));
        }
        "set_transform" | "transform" => {
            if delta_ticks > 0 {
                out.push(json!({
                    "op": "advance_base",
                    "delta_ticks": delta_ticks,
                }));
            }
            out.push(json!({
                "op": "set_transform",
                "mutation": "none",
                "monotonicity": monotonicity,
                "overdue_policy": "fire_at_boundary",
            }));
        }
        "transition_source" | "source_state" => {
            if delta_ticks > 0 {
                out.push(json!({
                    "op": "advance_base",
                    "delta_ticks": delta_ticks,
                }));
            }
            let transition = if source_state == "fallback" {
                json!({
                    "kind": "fallback",
                    "source": if source.is_empty() { "fallback" } else { source },
                })
            } else {
                Value::String(source_state.to_owned())
            };
            out.push(json!({
                "op": "transition_source",
                "transition": transition,
                "sync_policy": "step",
            }));
        }
        "read_clock" | "read" => {
            if delta_ticks > 0 {
                out.push(json!({
                    "op": "advance_base",
                    "delta_ticks": delta_ticks,
                }));
            }
            out.push(json!({
                "op": "read_clock",
                "source": source,
                "base_ticks": base_ticks,
            }));
        }
        "arm_timer" | "timer_rearm" => {
            if delta_ticks > 0 {
                out.push(json!({
                    "op": "advance_base",
                    "delta_ticks": delta_ticks,
                }));
            }
            out.push(json!({
                "op": "arm_timer",
                "deadline_nanos": observed_nanos,
                "period_nanos": 0,
            }));
        }
        "check_overdue_timer" => {
            if delta_ticks > 0 {
                out.push(json!({
                    "op": "advance_base",
                    "delta_ticks": delta_ticks,
                }));
            }
            out.push(json!({ "op": "check_overdue_timer" }));
        }
        other => {
            return Err(GuestTapeError::Projection(format!(
                "unknown clock_model_transition op `{other}`"
            )));
        }
    }

    state
        .last_clock_base_ticks
        .insert(source.to_owned(), base_ticks);
    Ok(())
}

fn project_cpu_fault_slice(
    projected: &mut ClosedWorldStepSubmachineEvents,
    slice: &str,
    op: &str,
    vcpu: u32,
    detail: &str,
) -> Result<(), GuestTapeError> {
    if op.is_empty() {
        return Err(GuestTapeError::Projection(String::from(
            "cpu_fault_slice_transition op must not be empty",
        )));
    }

    let mut payload = parse_detail_object(detail, "cpu_fault_slice_transition")?;
    payload
        .entry(String::from("op"))
        .or_insert_with(|| Value::String(op.to_owned()));
    payload
        .entry(String::from("vcpu"))
        .or_insert_with(|| json!(vcpu));

    let value = Value::Object(payload);
    match slice {
        "memory" => projected.memory_events.push(value),
        "register" => projected.register_events.push(value),
        "interrupt" => projected.interrupt_events.push(value),
        "instruction" => projected.instruction_events.push(value),
        other => {
            return Err(GuestTapeError::Projection(format!(
                "unknown cpu_fault_slice_transition slice `{other}`"
            )));
        }
    }
    Ok(())
}

fn project_accelerator_transition(
    out: &mut Vec<Value>,
    device: &str,
    op: &str,
    sequence: u64,
    job_kind: u16,
    status: u16,
    detail: &str,
) -> Result<(), GuestTapeError> {
    if device.is_empty() {
        return Err(GuestTapeError::Projection(String::from(
            "accelerator_transition device must not be empty",
        )));
    }
    if !matches!(
        op,
        "submit_job"
            | "submit"
            | "complete_next_job"
            | "complete"
            | "cancel_job"
            | "cancel"
            | "apply_lifecycle"
            | "lifecycle"
            | "arm_result_transform"
            | "result_transform"
            | "apply_memory_event"
            | "memory_event"
            | "configure_service"
            | "service"
    ) {
        return Err(GuestTapeError::Projection(format!(
            "unknown accelerator_transition op `{op}`"
        )));
    }

    let mut payload = parse_detail_object(detail, "accelerator_transition")?;
    payload
        .entry(String::from("accelerator_id"))
        .or_insert_with(|| Value::String(device.to_owned()));
    payload
        .entry(String::from("op"))
        .or_insert_with(|| Value::String(op.to_owned()));
    payload
        .entry(String::from("sequence"))
        .or_insert_with(|| json!(sequence));
    payload
        .entry(String::from("job_kind"))
        .or_insert_with(|| json!(job_kind));
    payload
        .entry(String::from("status"))
        .or_insert_with(|| json!(status));

    out.push(Value::Object(payload));
    Ok(())
}

fn parse_detail_object(
    detail: &str,
    event_kind: &str,
) -> Result<Map<String, Value>, GuestTapeError> {
    if detail.is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value = serde_json::from_str(detail).map_err(|err| {
        GuestTapeError::Projection(format!("{event_kind} detail is not valid JSON: {err}"))
    })?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(GuestTapeError::Projection(format!(
            "{event_kind} detail must be a JSON object"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_tape::{GuestTapeNodeInit, GuestTapePhysicalStop};

    #[test]
    fn closed_world_tape_roundtrips_json_and_renames_accelerators()
    -> Result<(), Box<dyn std::error::Error>> {
        let header = GuestTapeHeader {
            scenario_name: String::from("closed-world-unit"),
            root_seed: 9,
            nodes: vec![GuestTapeNodeInit {
                node_id: String::from("node-0"),
                initial_icount: 0,
                ticks_per_instruction: 50,
                activity: Some(String::from("runnable")),
                ..GuestTapeNodeInit::default()
            }],
            ..GuestTapeHeader::default()
        };
        let submachines = ClosedWorldSubmachinesConfig {
            architecture: String::from("x86_64"),
            vcpu_count: 2,
            rr_switch_quantum: 16,
            memory_pages: 2,
            accelerator_devices: vec![String::from("accelerator-0")],
            signal_program: None,
            start_pc: Some(0x1000),
        };
        let step = ClosedWorldTapeStep::from_parts(
            GuestTapeStepRecord {
                quantum_index: 0,
                node_id: String::from("node-0"),
                run_seq: 0,
                before_icount: 0,
                published_ceiling_icount: 100,
                reached_icount: 50,
                physical_stop: GuestTapePhysicalStop::Horizon,
                ..GuestTapeStepRecord::default()
            },
            ClosedWorldStepSubmachineEvents::default(),
            Some(vec![ClosedWorldRamMerkleDigest {
                page: 0,
                digest_hex: "00".repeat(32),
            }]),
        );

        let tape = ClosedWorldTape::new(header, submachines, vec![step], None);
        let raw = tape.to_json_string()?;
        let parsed_val: Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed_val["schema"], json!(CLOSED_WORLD_TAPE_SCHEMA));
        assert_eq!(
            parsed_val["submachines"]["accelerators"],
            json!(["accelerator-0"])
        );
        assert_eq!(parsed_val["steps"][0]["node_id"], json!("node-0"));
        assert_eq!(
            parsed_val["steps"][0]["expected_ram_merkle_digests"][0]["page"],
            json!(0)
        );

        let decoded = ClosedWorldTape::from_json_str(&raw)?;
        assert_eq!(decoded, tape);
        Ok(())
    }

    #[test]
    fn projects_all_submachine_events_and_skips_siblings() -> Result<(), Box<dyn std::error::Error>>
    {
        let events = vec![
            FormalTraceEvent::BarrierActivated {
                world_id: String::from("world/0"),
                barrier_epoch: 1,
                node_count: 1,
            },
            FormalTraceEvent::SchedulerPick {
                quantum_index: 0,
                floor_ticks: 0,
                horizon_ticks: 500,
                node_count: 1,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("reached"),
                to_state: String::from("applying"),
                status: None,
                target_icount: 50,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applying"),
                to_state: String::from("applied"),
                status: Some(String::from("applied")),
                target_icount: 50,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applied"),
                to_state: String::from("acknowledged"),
                status: Some(String::from("applied")),
                target_icount: 50,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineBoundaryBatch {
                node: String::from("node-0"),
                boundary_icount: 50,
                command_count: 1,
                canonical_sequences: vec![1],
                committed: true,
            },
            FormalTraceEvent::FaultEngineVmStateEvent {
                node: String::from("node-0"),
                op: String::from("save"),
                active_applying_count: 0,
                rule_count: 1,
            },
            FormalTraceEvent::RrMachineTransition {
                node: String::from("node-0"),
                op: String::from("retire"),
                current_vcpu: 0,
                cursor_position: 16,
                switch_quantum: 16,
                raw_retired: 16,
                idle_bias: 0,
                sequence: None,
            },
            FormalTraceEvent::ClockModelTransition {
                node: String::from("node-0"),
                source: String::from("x86_tsc"),
                op: String::from("read_clock"),
                base_ticks: 1000,
                observed_nanos: 1000,
                monotonicity: String::from("clamp_monotonic"),
                source_state: String::from("healthy"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("memory"),
                op: String::from("sync_merkle"),
                vcpu: 0,
                icount: 50,
                detail: String::from("{}"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("register"),
                op: String::from("reapply_stuck_rules"),
                vcpu: 0,
                icount: 50,
                detail: String::from("{}"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("interrupt"),
                op: String::from("step_storm"),
                vcpu: 0,
                icount: 50,
                detail: String::from("{}"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("instruction"),
                op: String::from("disarm_rule"),
                vcpu: 0,
                icount: 50,
                detail: String::from(r#"{"rule_id":1}"#),
            },
            FormalTraceEvent::AcceleratorTransition {
                node: String::from("node-0"),
                device: String::from("accelerator-0"),
                op: String::from("complete_next_job"),
                sequence: 1,
                job_kind: 1,
                status: 0,
                detail: String::from(r#"{"guest_icount":50}"#),
            },
            // Event for a different node must be ignored.
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-other"),
                slice: String::from("memory"),
                op: String::from("sync_merkle"),
                vcpu: 0,
                icount: 50,
                detail: String::from("{}"),
            },
        ];

        let projected = project_formal_trace_events_for_step(&events, "node-0")?;
        // 4 bootstrap (receive/validate/arm/reach) + begin_apply + finish_apply + acknowledge + batch + vmstate
        assert_eq!(projected.fault_engine_events.len(), 9);
        assert_eq!(projected.rr_events.len(), 1);
        assert_eq!(projected.clock_events.len(), 2); // advance_base + read_clock
        assert_eq!(projected.memory_events.len(), 1);
        assert_eq!(projected.register_events.len(), 1);
        assert_eq!(projected.interrupt_events.len(), 1);
        assert_eq!(projected.instruction_events.len(), 1);
        assert_eq!(projected.accelerator_events.len(), 1);
        Ok(())
    }

    #[test]
    fn fails_closed_on_unknown_slice_or_malformed_detail() {
        let bad_slice = vec![FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("cache"),
            op: String::from("flush"),
            vcpu: 0,
            icount: 10,
            detail: String::from("{}"),
        }];
        assert!(project_formal_trace_events_for_step(&bad_slice, "node-0").is_err());

        let bad_detail = vec![FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("memory"),
            op: String::from("commit_batch"),
            vcpu: 0,
            icount: 10,
            detail: String::from("not-json"),
        }];
        assert!(project_formal_trace_events_for_step(&bad_detail, "node-0").is_err());
    }
}
