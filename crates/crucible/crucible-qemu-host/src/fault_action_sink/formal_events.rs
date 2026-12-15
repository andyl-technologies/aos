//! Lazy domain-level formal trace event emission for applied QEMU fault actions.
//!
//! When an `APPLY` command succeeds with [`FaultResultStatus::Applied`], this
//! module translates the applied node effect into the matching domain-specific
//! [`FormalTraceEvent`] on [`TraceChannel::FAULT_SIGNAL`] or
//! [`TraceChannel::SHMEM_RR`]. Every emission is gated behind
//! [`FormalSinkSlot::emit`] so disabled sinks perform zero allocation and
//! introduce zero perturbation to simulation state.

use crucible_engine::model::{
    AcceleratorTransition as ModelAcceleratorTransition, ClockFailureBehavior,
    ClockMonotonicityPolicy, ClockSourceTransition, InstructionMutation, InterruptMutation,
    MemoryAccessClasses, MemoryAccessMutation, MemoryEccKind, MemoryEccVisibility,
    MemoryPoisonPolicy, MemoryRegionProcess, MemoryServiceScope, NodeException,
    NodeExceptionArchitecture, NodeExceptionRecord, NodeStatePolicy, RegisterMutation,
};
use serde_json::{Map, Value, json};

use super::*;

const DEFAULT_RR_SWITCH_QUANTUM: u64 = 4_096;

impl QemuFaultActionSink<'_> {
    /// Emits a `memory` [`FormalTraceEvent::CpuFaultSliceTransition`] when a
    /// live QEMU memory-mutation batch applies cleanly.
    pub(super) fn emit_memory_batch_domain_event(&self, prepared: &PreparedQemuNodeBatch) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let vcpu = prepared
                .actions
                .first()
                .map(|action| action.payload.vcpu_index)
                .filter(|&index| index != MEMORY_MUTATION_NO_VCPU)
                .unwrap_or(0);
            let actions = prepared
                .actions
                .iter()
                .map(memory_action_json)
                .collect::<Vec<_>>();
            FormalTraceEvent::CpuFaultSliceTransition {
                node: prepared.node.name.clone(),
                slice: String::from("memory"),
                op: String::from("commit_batch"),
                vcpu,
                icount: prepared.coordinate,
                detail: json!({ "actions": actions }).to_string(),
            }
        });
    }

    /// Emits the domain-specific [`FormalTraceEvent`] matching a committed
    /// typed QEMU node-fault `APPLY` command.
    pub(super) fn emit_typed_action_domain_event(
        &self,
        prepared: &PreparedTypedNodeAction,
        sequence: u64,
        evidence: &NodeFaultEvidenceV1,
    ) {
        match prepared.command_kind {
            FaultCommandKind::NodeLifecycle
            | FaultCommandKind::NodeHang
            | FaultCommandKind::CpuService
            | FaultCommandKind::CpuVcpuState => {
                self.emit_rr_machine_domain_event(prepared, sequence);
            }
            FaultCommandKind::ClockTransform | FaultCommandKind::ClockSourceState => {
                self.emit_clock_domain_event(prepared);
            }
            FaultCommandKind::MemoryMutation
            | FaultCommandKind::MemoryAccessTransform
            | FaultCommandKind::MemoryEccEvent
            | FaultCommandKind::MemoryRegionState
            | FaultCommandKind::MemoryService => {
                self.emit_memory_slice_domain_event(prepared, sequence);
            }
            FaultCommandKind::CpuRegisterTransform => {
                self.emit_register_slice_domain_event(prepared);
            }
            FaultCommandKind::CpuException
            | FaultCommandKind::InterruptDisposition
            | FaultCommandKind::InterruptStorm => {
                self.emit_interrupt_slice_domain_event(prepared, evidence);
            }
            FaultCommandKind::CpuInstructionTransform => {
                self.emit_instruction_slice_domain_event(prepared, sequence);
            }
            FaultCommandKind::AcceleratorLifecycle
            | FaultCommandKind::AcceleratorResultTransform
            | FaultCommandKind::AcceleratorMemoryEvent
            | FaultCommandKind::AcceleratorService => {
                self.emit_accelerator_domain_event(prepared, sequence);
            }
            FaultCommandKind::QueryCapabilities
            | FaultCommandKind::BoundaryProbe
            | FaultCommandKind::QueryTargetManifest => {}
        }
    }

    fn emit_rr_machine_domain_event(&self, prepared: &PreparedTypedNodeAction, sequence: u64) {
        self.formal_sink.emit(TraceChannel::SHMEM_RR, || {
            let current_vcpu = target_vcpu(&prepared.action.target).unwrap_or(0);
            let switch_quantum = match prepared.action.effect.specification() {
                EffectSpecification::Node(NodeEffectSpecification::CpuService {
                    quantum_instructions,
                    ..
                }) => quantum_instructions.get().max(1),
                _ => DEFAULT_RR_SWITCH_QUANTUM,
            };
            let op = match prepared.command_kind {
                FaultCommandKind::NodeHang => {
                    if prepared.action.kind == BindingActionKind::RemovePersistent {
                        "recover_hang"
                    } else {
                        "trigger_hang"
                    }
                }
                _ => "retire",
            };
            FormalTraceEvent::RrMachineTransition {
                node: prepared.node.name.clone(),
                op: op.to_owned(),
                current_vcpu,
                cursor_position: prepared.coordinate % switch_quantum,
                switch_quantum,
                raw_retired: prepared.coordinate,
                idle_bias: 0,
                sequence: Some(sequence),
            }
        });
    }

    fn emit_clock_domain_event(&self, prepared: &PreparedTypedNodeAction) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let (source, op, monotonicity, source_state) =
                match prepared.action.effect.specification() {
                    EffectSpecification::Node(NodeEffectSpecification::ClockTransform {
                        source,
                        monotonicity,
                        ..
                    }) => (
                        source.as_str().to_owned(),
                        "transform",
                        clock_monotonicity_name(*monotonicity),
                        "healthy",
                    ),
                    EffectSpecification::Node(NodeEffectSpecification::ClockSourceState {
                        sources,
                        transition,
                        ..
                    }) => {
                        let source = target_clock_source(&prepared.action.target)
                            .or_else(|| sources.as_slice().first().map(|id| id.as_str()))
                            .unwrap_or("clock-0")
                            .to_owned();
                        (
                            source,
                            "source_state",
                            "clamp_monotonic",
                            clock_source_transition_name(transition),
                        )
                    }
                    _ => (
                        target_clock_source(&prepared.action.target)
                            .unwrap_or("clock-0")
                            .to_owned(),
                        "transform",
                        "clamp_monotonic",
                        "healthy",
                    ),
                };

            FormalTraceEvent::ClockModelTransition {
                node: prepared.node.name.clone(),
                source,
                op: op.to_owned(),
                base_ticks: prepared.coordinate,
                observed_nanos: prepared.coordinate,
                monotonicity: monotonicity.to_owned(),
                source_state: source_state.to_owned(),
            }
        });
    }

    fn emit_memory_slice_domain_event(&self, prepared: &PreparedTypedNodeAction, sequence: u64) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let (op, vcpu, detail) = match prepared.action.effect.specification() {
                EffectSpecification::Node(NodeEffectSpecification::MemoryAccessTransform {
                    range,
                    accesses,
                    mutation,
                    ..
                }) => (
                    "install_access_rule",
                    target_vcpu(&prepared.action.target).unwrap_or(0),
                    json!({
                        "rule_id": sequence,
                        "start_addr": range.start(),
                        "length": range.length(),
                        "phase": memory_access_phase_name(*accesses),
                        "mutation": memory_access_mutation_json(mutation),
                    }),
                ),
                EffectSpecification::Node(NodeEffectSpecification::MemoryEccEvent {
                    target_vcpu: ecc_vcpu,
                    kind,
                    address,
                    syndrome,
                    guest_visibility,
                    ..
                }) => (
                    "record_ecc",
                    *ecc_vcpu,
                    json!({
                        "kind": ecc_kind_name(*kind),
                        "address": address,
                        "syndrome": syndrome,
                        "visibility": memory_ecc_visibility_json(guest_visibility),
                    }),
                ),
                EffectSpecification::Node(NodeEffectSpecification::MemoryRegionState {
                    range,
                    process,
                    ..
                }) => (
                    "install_region_rule",
                    target_vcpu(&prepared.action.target).unwrap_or(0),
                    json!({
                        "region_id": sequence,
                        "start_addr": range.start(),
                        "length": range.length(),
                        "region_kind": memory_region_process_json(process),
                    }),
                ),
                EffectSpecification::Node(NodeEffectSpecification::MemoryService {
                    latency_picoseconds,
                    bandwidth_bytes_per_second,
                    operations_per_second,
                    sharing_scope,
                }) => {
                    let mut obj = Map::new();
                    obj.insert(String::from("latency_ps"), json!(latency_picoseconds));
                    if let Some(bps) = bandwidth_bytes_per_second {
                        obj.insert(String::from("bandwidth_bps"), json!(bps.get()));
                    }
                    if let Some(ops) = operations_per_second {
                        obj.insert(String::from("ops_per_sec"), json!(ops.get()));
                    }
                    obj.insert(
                        String::from("scope"),
                        memory_service_scope_json(sharing_scope, &prepared.action.target),
                    );
                    (
                        "configure_service",
                        target_vcpu(&prepared.action.target).unwrap_or(0),
                        Value::Object(obj),
                    )
                }
                _ => (
                    "sync_merkle",
                    target_vcpu(&prepared.action.target).unwrap_or(0),
                    json!({}),
                ),
            };

            FormalTraceEvent::CpuFaultSliceTransition {
                node: prepared.node.name.clone(),
                slice: String::from("memory"),
                op: op.to_owned(),
                vcpu,
                icount: prepared.coordinate,
                detail: detail.to_string(),
            }
        });
    }

    fn emit_register_slice_domain_event(&self, prepared: &PreparedTypedNodeAction) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let vcpu = target_vcpu(&prepared.action.target).unwrap_or(0);
            let detail = match prepared.action.effect.specification() {
                EffectSpecification::Node(NodeEffectSpecification::RegisterTransform {
                    register,
                    mutation,
                    ..
                }) => {
                    let (kind, mask_hex, value_hex) = match mutation {
                        RegisterMutation::BitFlip { mask } => {
                            let raw = mask.decode();
                            ("bit_flip", encode_lower_hex(&raw), String::new())
                        }
                        RegisterMutation::Stuck { mask, value } => (
                            "stuck",
                            encode_lower_hex(&mask.decode()),
                            encode_lower_hex(&value.decode()),
                        ),
                        RegisterMutation::Replace { value } => {
                            let val = value.decode();
                            let mask = vec![0xff; val.len()];
                            ("replace", encode_lower_hex(&mask), encode_lower_hex(&val))
                        }
                    };
                    let reg_id = stable_object_u32(register.as_str());
                    let mut obj = Map::new();
                    obj.insert(String::from("reg_id"), json!(reg_id));
                    obj.insert(String::from("phase"), json!(11));
                    obj.insert(String::from("kind"), json!(kind));
                    obj.insert(String::from("mask_hex"), json!(mask_hex));
                    if !value_hex.is_empty() {
                        obj.insert(String::from("value_hex"), json!(value_hex));
                    }
                    obj.insert(String::from("rr_current_vcpu"), json!(vcpu));
                    obj.insert(String::from("rr_cursor"), json!(0));
                    obj.insert(String::from("rr_quantum"), json!(DEFAULT_RR_SWITCH_QUANTUM));
                    Value::Object(obj)
                }
                _ => json!({}),
            };

            FormalTraceEvent::CpuFaultSliceTransition {
                node: prepared.node.name.clone(),
                slice: String::from("register"),
                op: String::from("apply_transform"),
                vcpu,
                icount: prepared.coordinate,
                detail: detail.to_string(),
            }
        });
    }

    fn emit_interrupt_slice_domain_event(
        &self,
        prepared: &PreparedTypedNodeAction,
        evidence: &NodeFaultEvidenceV1,
    ) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let default_vcpu = target_vcpu(&prepared.action.target).unwrap_or(0);
            let (op, vcpu, detail) = match prepared.action.effect.specification() {
                EffectSpecification::Node(NodeEffectSpecification::CpuException { exception }) => {
                    let arch = exception_arch_name(exception.architecture);
                    let model_phase = if exception.before_instruction {
                        2_u16
                    } else {
                        3_u16
                    };
                    let mut ev_obj = Map::new();
                    ev_obj.insert(String::from("architecture"), json!(arch));
                    ev_obj.insert(String::from("model_phase"), json!(model_phase));
                    ev_obj.insert(String::from("vcpu_index"), json!(default_vcpu));
                    ev_obj.insert(String::from("vector"), json!(exception.vector));
                    ev_obj.insert(String::from("syndrome"), json!(exception.syndrome));
                    if let Some(addr) = exception.fault_address {
                        ev_obj.insert(String::from("fault_address"), json!(addr));
                    }
                    ev_obj.insert(
                        String::from("before_instruction"),
                        json!(exception.before_instruction),
                    );
                    ev_obj.insert(String::from("command_icount"), json!(prepared.coordinate));
                    ev_obj.insert(String::from("delivered_icount"), json!(prepared.coordinate));
                    ev_obj.insert(
                        String::from("before_sha256_hex"),
                        json!(encode_lower_hex(&evidence.before_sha256)),
                    );
                    ev_obj.insert(
                        String::from("after_sha256_hex"),
                        json!(encode_lower_hex(&evidence.after_sha256)),
                    );
                    (
                        "inject_exception",
                        default_vcpu,
                        json!({
                            "exception": node_exception_json(exception),
                            "evidence": Value::Object(ev_obj),
                        }),
                    )
                }
                EffectSpecification::Node(NodeEffectSpecification::InterruptDisposition {
                    mutation,
                }) => {
                    let line_id = match &prepared.action.target {
                        ResolvedFaultTarget::Interrupt { vector, .. } => *vector,
                        _ => 0,
                    };
                    (
                        "apply_disposition",
                        default_vcpu,
                        json!({
                            "line_id": line_id,
                            "mutation": interrupt_mutation_json(mutation),
                        }),
                    )
                }
                EffectSpecification::Node(NodeEffectSpecification::InterruptStorm {
                    source,
                    vector,
                    period_nanos,
                    burst,
                    count,
                    routing,
                }) => {
                    let vcpu = routing
                        .target_vcpus
                        .first()
                        .copied()
                        .unwrap_or(default_vcpu);
                    (
                        "arm_storm",
                        vcpu,
                        json!({
                            "source": source.as_str(),
                            "family": "x86_io_apic",
                            "vector": vector,
                            "period_nanos": period_nanos.get(),
                            "burst": burst.get(),
                            "count": count.get(),
                            "target_vcpus": routing.target_vcpus,
                            "priority": routing.priority,
                            "retain_pending": routing.retain_pending,
                        }),
                    )
                }
                _ => ("step_storm", default_vcpu, json!({})),
            };

            FormalTraceEvent::CpuFaultSliceTransition {
                node: prepared.node.name.clone(),
                slice: String::from("interrupt"),
                op: op.to_owned(),
                vcpu,
                icount: prepared.coordinate,
                detail: detail.to_string(),
            }
        });
    }

    fn emit_instruction_slice_domain_event(
        &self,
        prepared: &PreparedTypedNodeAction,
        sequence: u64,
    ) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let vcpu = target_vcpu(&prepared.action.target).unwrap_or(0);
            let is_remove = prepared.action.kind == BindingActionKind::RemovePersistent;
            let (op, detail) = if is_remove {
                ("disarm_rule", json!({ "rule_id": sequence }))
            } else {
                match prepared.action.effect.specification() {
                    EffectSpecification::Node(NodeEffectSpecification::InstructionTransform {
                        selector,
                        mutation,
                    }) => (
                        "arm_rule",
                        json!({
                            "rule_id": sequence,
                            "pc_start": selector.pc_start,
                            "pc_length": selector.pc_length.get(),
                            "mutation": instruction_mutation_json(mutation),
                        }),
                    ),
                    _ => ("disarm_rule", json!({ "rule_id": sequence })),
                }
            };

            FormalTraceEvent::CpuFaultSliceTransition {
                node: prepared.node.name.clone(),
                slice: String::from("instruction"),
                op: op.to_owned(),
                vcpu,
                icount: prepared.coordinate,
                detail: detail.to_string(),
            }
        });
    }

    fn emit_accelerator_domain_event(&self, prepared: &PreparedTypedNodeAction, sequence: u64) {
        self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
            let default_device = target_accelerator_device(&prepared.action.target)
                .unwrap_or("accelerator-0")
                .to_owned();
            let (device, op, job_kind, detail) = match prepared.action.effect.specification() {
                EffectSpecification::Node(NodeEffectSpecification::AcceleratorLifecycle {
                    device,
                    transition,
                    queue_policy,
                    memory_policy,
                }) => (
                    device.as_str().to_owned(),
                    "lifecycle",
                    0_u16,
                    json!({
                        "device_id": device.as_str(),
                        "transition": accelerator_transition_name(*transition),
                        "queue_policy": node_state_policy_name(*queue_policy),
                        "memory_policy": node_state_policy_name(*memory_policy),
                    }),
                ),
                EffectSpecification::Node(
                    NodeEffectSpecification::AcceleratorResultTransform {
                        job_selector,
                        transform,
                    },
                ) => {
                    let mut obj = Map::new();
                    obj.insert(String::from("job_kind"), json!(1_u16));
                    if let Some(queue) = job_selector.queue {
                        obj.insert(String::from("queue"), json!(queue));
                    }
                    obj.insert(String::from("offset"), json!(transform.offset));
                    obj.insert(
                        String::from("mask_hex"),
                        json!(encode_lower_hex(&transform.mask.decode())),
                    );
                    obj.insert(
                        String::from("value_hex"),
                        json!(encode_lower_hex(&transform.value.decode())),
                    );
                    (
                        default_device,
                        "result_transform",
                        1_u16,
                        Value::Object(obj),
                    )
                }
                EffectSpecification::Node(NodeEffectSpecification::AcceleratorMemoryEvent {
                    range,
                    ecc,
                    syndrome,
                    transform,
                }) => {
                    let mut obj = Map::new();
                    obj.insert(String::from("offset"), json!(range.start()));
                    obj.insert(String::from("length"), json!(range.length()));
                    if let Some(kind) = ecc {
                        obj.insert(String::from("ecc"), json!(ecc_kind_name(*kind)));
                    }
                    if let Some(syn) = syndrome {
                        obj.insert(String::from("syndrome"), json!(syn));
                    }
                    if let Some(bytes) = transform {
                        obj.insert(
                            String::from("transform_hex"),
                            json!(encode_lower_hex(&bytes.decode())),
                        );
                    }
                    (default_device, "memory_event", 0_u16, Value::Object(obj))
                }
                EffectSpecification::Node(NodeEffectSpecification::AcceleratorService {
                    capacity,
                    memory_bytes_per_second,
                    jobs_per_second,
                    thermal_power,
                }) => {
                    let mut obj = Map::new();
                    obj.insert(
                        String::from("capacity_numerator"),
                        json!(capacity.numerator()),
                    );
                    obj.insert(
                        String::from("capacity_denominator"),
                        json!(capacity.denominator()),
                    );
                    if let Some(bps) = memory_bytes_per_second {
                        obj.insert(String::from("memory_bps"), json!(bps.get()));
                    }
                    if let Some(jps) = jobs_per_second {
                        obj.insert(String::from("jobs_per_sec"), json!(jps.get()));
                    }
                    obj.insert(
                        String::from("temperature_millikelvin"),
                        json!(thermal_power.temperature_millikelvin),
                    );
                    obj.insert(
                        String::from("power_milliwatts"),
                        json!(thermal_power.power_milliwatts),
                    );
                    (default_device, "service", 0_u16, Value::Object(obj))
                }
                _ => (default_device, "service", 0_u16, json!({})),
            };

            FormalTraceEvent::AcceleratorTransition {
                node: prepared.node.name.clone(),
                device,
                op: op.to_owned(),
                sequence,
                job_kind,
                status: 0,
                detail: detail.to_string(),
            }
        });
    }
}

fn target_vcpu(target: &ResolvedFaultTarget) -> Option<u32> {
    match target {
        ResolvedFaultTarget::Vcpu { vcpu, .. } | ResolvedFaultTarget::Register { vcpu, .. } => {
            Some(*vcpu)
        }
        ResolvedFaultTarget::MemoryRange { vcpu, .. } => *vcpu,
        ResolvedFaultTarget::Interrupt { target_vcpu, .. } => Some(*target_vcpu),
        _ => None,
    }
}

fn target_clock_source(target: &ResolvedFaultTarget) -> Option<&str> {
    match target {
        ResolvedFaultTarget::ClockSource { source, .. } => Some(source.as_str()),
        _ => None,
    }
}

fn target_accelerator_device(target: &ResolvedFaultTarget) -> Option<&str> {
    match target {
        ResolvedFaultTarget::Accelerator { device, .. } => Some(device.as_str()),
        _ => None,
    }
}

fn memory_action_json(action: &PreparedMemoryAction) -> Value {
    let payload = &action.payload;
    let transform = match payload.transform {
        MemoryMutationTransformKind::BitFlip => json!({
            "kind": "bit_flip",
            "mask_hex": encode_lower_hex(&payload.mask),
        }),
        MemoryMutationTransformKind::Replace => json!({
            "kind": "replace",
            "mask_hex": encode_lower_hex(&payload.mask),
            "values_hex": encode_lower_hex(&payload.values),
        }),
    };
    json!({
        "address": payload.address,
        "length": payload.mask.len(),
        "is_gva": payload.address_space == MemoryMutationAddressSpace::GuestVirtual,
        "is_executable": false,
        "writable": true,
        "transform": transform,
    })
}

const fn clock_monotonicity_name(policy: ClockMonotonicityPolicy) -> &'static str {
    match policy {
        ClockMonotonicityPolicy::AllowBackward => "allow_backward",
        ClockMonotonicityPolicy::ClampMonotonic => "clamp_monotonic",
        ClockMonotonicityPolicy::FaultOnBackward => "fault_on_backward",
    }
}

const fn clock_source_transition_name(transition: &ClockSourceTransition) -> &'static str {
    match transition {
        ClockSourceTransition::Healthy => "healthy",
        ClockSourceTransition::Degraded => "degraded",
        ClockSourceTransition::Failed {
            behavior: ClockFailureBehavior::Stop,
        } => "failed_stop",
        ClockSourceTransition::Failed {
            behavior: ClockFailureBehavior::ReadError,
        } => "failed_read_error",
        ClockSourceTransition::Fallback { .. } => "fallback",
    }
}

const fn memory_access_phase_name(accesses: MemoryAccessClasses) -> &'static str {
    if accesses.fetch {
        "fetch"
    } else if accesses.cpu_load {
        "cpu_load"
    } else if accesses.cpu_store {
        "cpu_store"
    } else if accesses.dma_read {
        "dma_read"
    } else if accesses.dma_write {
        "dma_write"
    } else if accesses.page_table_walk {
        "page_table_walk"
    } else {
        "cpu_load"
    }
}

fn memory_poison_policy_json(policy: &MemoryPoisonPolicy) -> Value {
    match policy {
        MemoryPoisonPolicy::AccessError => json!("access_error"),
        MemoryPoisonPolicy::Corrected { xor_mask } => json!({
            "kind": "corrected",
            "xor_mask_hex": encode_lower_hex(&xor_mask.decode()),
        }),
        MemoryPoisonPolicy::Exception { exception } => json!({
            "kind": "exception",
            "vector": exception.vector,
        }),
    }
}

fn memory_access_mutation_json(mutation: &MemoryAccessMutation) -> Value {
    match mutation {
        MemoryAccessMutation::Stuck { mask, value } => json!({
            "kind": "stuck",
            "mask_hex": encode_lower_hex(&mask.decode()),
            "value_hex": encode_lower_hex(&value.decode()),
        }),
        MemoryAccessMutation::ReadCorrupt { mask } => json!({
            "kind": "read_corrupt",
            "mask_hex": encode_lower_hex(&mask.decode()),
        }),
        MemoryAccessMutation::LostWrite => json!("lost_write"),
        MemoryAccessMutation::TornWrite { selector } => {
            let kept = selector
                .decode()
                .iter()
                .take_while(|&&byte| byte != 0)
                .count()
                .max(1);
            json!({
                "kind": "torn_write",
                "kept_prefix_bytes": kept,
            })
        }
        MemoryAccessMutation::Poison { policy } => json!({
            "kind": "poison",
            "policy": memory_poison_policy_json(policy),
        }),
    }
}

fn memory_region_process_json(process: &MemoryRegionProcess) -> Value {
    match process {
        MemoryRegionProcess::Failed { policy } => json!({
            "kind": "failed",
            "policy": memory_poison_policy_json(policy),
        }),
        MemoryRegionProcess::Retention {
            interval_nanos,
            decay_mask,
        } => json!({
            "kind": "retention",
            "interval_nanos": interval_nanos.get(),
            "decay_mask_hex": encode_lower_hex(&decay_mask.decode()),
        }),
        MemoryRegionProcess::Rowhammer {
            row_bytes,
            threshold,
            victim_distance,
            flip_mask,
        } => json!({
            "kind": "rowhammer",
            "row_bytes": row_bytes.get(),
            "threshold": threshold.get(),
            "victim_distance": victim_distance.get(),
            "flip_mask_hex": encode_lower_hex(&flip_mask.decode()),
        }),
    }
}

fn memory_service_scope_json(scope: &MemoryServiceScope, target: &ResolvedFaultTarget) -> Value {
    match scope {
        MemoryServiceScope::Node => json!("node"),
        MemoryServiceScope::Range => match target {
            ResolvedFaultTarget::MemoryRange {
                guest_address,
                length_bytes,
                ..
            } => json!({
                "kind": "range",
                "start_addr": guest_address,
                "length": length_bytes,
            }),
            _ => json!("node"),
        },
        MemoryServiceScope::Controller(controller) => json!({
            "kind": "controller",
            "controller_id": stable_object_u32(controller.as_str()),
        }),
    }
}

const fn ecc_kind_name(kind: MemoryEccKind) -> &'static str {
    match kind {
        MemoryEccKind::Corrected => "corrected",
        MemoryEccKind::Uncorrectable => "uncorrectable",
    }
}

fn memory_ecc_visibility_json(visibility: &MemoryEccVisibility) -> Value {
    match visibility {
        MemoryEccVisibility::TelemetryOnly => json!("telemetry_only"),
        MemoryEccVisibility::CorrectedInterrupt { vector } => json!({
            "kind": "corrected_interrupt",
            "vector": vector,
        }),
        MemoryEccVisibility::Exception(exception) => json!({
            "kind": "exception",
            "vector": exception.vector,
        }),
    }
}

const fn exception_arch_name(arch: NodeExceptionArchitecture) -> &'static str {
    match arch {
        NodeExceptionArchitecture::X86_64 => "x86_64",
        NodeExceptionArchitecture::Aarch64 => "aarch64",
    }
}

fn node_exception_json(exception: &NodeException) -> Value {
    let record = match &exception.record {
        NodeExceptionRecord::ArchitectureDefault => json!("architecture_default"),
        NodeExceptionRecord::X86MachineCheck {
            bank,
            status,
            global_status,
            address,
            misc,
            corrected,
        } => json!({
            "kind": "x86_machine_check",
            "bank": bank,
            "status": status,
            "global_status": global_status,
            "addr": address.unwrap_or(0),
            "misc": misc.unwrap_or(0),
            "corrected": corrected,
        }),
        NodeExceptionRecord::Aarch64Ras {
            esr,
            far,
            disr,
            asynchronous,
            corrected,
            fatal,
        } => {
            let mut obj = Map::new();
            obj.insert(String::from("kind"), json!("aarch64_ras"));
            obj.insert(String::from("esr"), json!(esr));
            obj.insert(String::from("far"), json!(far.unwrap_or(0)));
            if let Some(disr_val) = disr {
                obj.insert(String::from("disr"), json!(disr_val));
            }
            obj.insert(String::from("asynchronous"), json!(asynchronous));
            obj.insert(String::from("corrected"), json!(corrected));
            obj.insert(String::from("fatal"), json!(fatal));
            Value::Object(obj)
        }
    };

    let mut obj = Map::new();
    obj.insert(
        String::from("architecture"),
        json!(exception_arch_name(exception.architecture)),
    );
    obj.insert(String::from("vector"), json!(exception.vector));
    obj.insert(String::from("syndrome"), json!(exception.syndrome));
    if let Some(addr) = exception.fault_address {
        obj.insert(String::from("fault_address"), json!(addr));
    }
    obj.insert(
        String::from("before_instruction"),
        json!(exception.before_instruction),
    );
    obj.insert(String::from("maskable"), json!(exception.maskable));
    obj.insert(String::from("record"), record);
    Value::Object(obj)
}

fn interrupt_mutation_json(mutation: &InterruptMutation) -> Value {
    match mutation {
        InterruptMutation::Drop => json!("drop"),
        InterruptMutation::Delay { delay_nanos } => json!({
            "kind": "delay",
            "delay_nanos": delay_nanos.get(),
        }),
        InterruptMutation::Duplicate { copies, gap_nanos } => json!({
            "kind": "duplicate",
            "copies": copies.get(),
            "gap_nanos": gap_nanos,
        }),
        InterruptMutation::Replace { vector } => json!({
            "kind": "replace",
            "vector": vector,
        }),
    }
}

fn instruction_mutation_json(mutation: &InstructionMutation) -> Value {
    match mutation {
        InstructionMutation::Skip => json!("skip"),
        InstructionMutation::Replay { count } => json!({
            "kind": "replay",
            "count": count.get(),
        }),
        InstructionMutation::ResultCorrupt { transform } => json!({
            "kind": "result_corrupt",
            "dest_reg": stable_object_u32(transform.destination.as_str()),
        }),
    }
}

const fn accelerator_transition_name(transition: ModelAcceleratorTransition) -> &'static str {
    match transition {
        ModelAcceleratorTransition::Disappear => "disappear",
        ModelAcceleratorTransition::Reset => "reset",
        ModelAcceleratorTransition::Reconnect => "reconnect",
    }
}

const fn node_state_policy_name(policy: NodeStatePolicy) -> &'static str {
    match policy {
        NodeStatePolicy::Preserve => "preserve",
        NodeStatePolicy::Clear => "clear",
        NodeStatePolicy::DeviceReset => "device_reset",
    }
}

fn stable_object_u32(name: &str) -> u32 {
    let hash = blake3::hash(name.as_bytes());
    let bytes = hash.as_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).max(1)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}
