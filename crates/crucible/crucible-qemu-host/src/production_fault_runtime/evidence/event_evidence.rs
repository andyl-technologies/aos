//! QEMU event-to-command matching and host-consumed event evidence validation.

use super::*;

pub(crate) fn qemu_event_matches_commit(
    event: &DequeuedFaultEvent,
    action: &ResolvedBindingAction,
    commit: &CommittedQemuActionEvidence,
) -> bool {
    // An accelerator result opportunity commits by installing an armed
    // one-shot. A rule-backed state-machine action commits by replacing the
    // keyed rule that performs its transition. Their events hash the later
    // effect-specific mutation rather than the generic rule-ledger update;
    // command sequence and kind still bind each event to the authenticated
    // APPLY transaction and issued action.
    let occurrence_hashes_match = event.header.command_kind
        == crucible_qemu_shmem::FaultCommandKind::AcceleratorResultTransform
        || (action.kind == BindingActionKind::Apply
            && crate::fault_action_sink::rule_backed_state_machine(event.header.command_kind))
        || (event.header.before_hash == commit.before_hash
            && event.header.after_hash == commit.after_hash);

    event.header.rule_command_sequence == commit.command_sequence
        && event.header.command_kind as u16 == commit.command_kind
        && (action.kind != BindingActionKind::Apply || occurrence_hashes_match)
}

pub(crate) fn validate_node_event_evidence(
    event: &DequeuedFaultEvent,
    action: &ResolvedBindingAction,
) -> Result<(), ProductionFaultRuntimeError> {
    let EffectSpecification::Node(effect) = action.effect.specification() else {
        return Ok(());
    };
    let expected_kind = node_effect_command_kind(effect);
    if event.header.command_kind != expected_kind {
        return Err(BackendError::Rejected {
            message: format!(
                "QEMU fault event {} command kind does not match its issued effect",
                event.header.event_sequence
            ),
        }
        .into());
    }

    // All causal and replay hashes live in `FaultEventHeaderV1`. The host only
    // inspects payloads it actually consumes: terminal error evidence,
    // `CRUCLIF2` lifecycle decisions, and hang records.
    let valid = if event.header.outcome == FaultEventOutcomeV1::Error
        && FaultTerminalEvidenceV1::has_magic(&event.payload)
    {
        FaultTerminalEvidenceV1::decode(&event.payload).is_ok()
    } else {
        match event.header.command_kind {
            crucible_qemu_shmem::FaultCommandKind::NodeLifecycle => {
                validate_lifecycle_evidence(event, effect)
            }
            crucible_qemu_shmem::FaultCommandKind::NodeHang
                if event.payload.get(0..8) == Some(b"CRUCLIF2") =>
            {
                validate_lifecycle_evidence(event, effect)
            }
            crucible_qemu_shmem::FaultCommandKind::NodeHang => {
                validate_hang_evidence(event, effect)
            }
            _ => true,
        }
    };

    if valid {
        Ok(())
    } else {
        Err(BackendError::Rejected {
            message: format!(
                "QEMU fault event {} contains malformed or inconsistent typed evidence",
                event.header.event_sequence
            ),
        }
        .into())
    }
}

fn node_effect_command_kind(
    effect: &NodeEffectSpecification,
) -> crucible_qemu_shmem::FaultCommandKind {
    use crucible_qemu_shmem::FaultCommandKind;
    match effect {
        NodeEffectSpecification::Lifecycle { .. } => FaultCommandKind::NodeLifecycle,
        NodeEffectSpecification::Hang { .. } => FaultCommandKind::NodeHang,
        NodeEffectSpecification::CpuService { .. } => FaultCommandKind::CpuService,
        NodeEffectSpecification::VcpuState { .. } => FaultCommandKind::CpuVcpuState,
        NodeEffectSpecification::RegisterTransform { .. } => FaultCommandKind::CpuRegisterTransform,
        NodeEffectSpecification::InstructionTransform { .. } => {
            FaultCommandKind::CpuInstructionTransform
        }
        NodeEffectSpecification::CpuException { .. } => FaultCommandKind::CpuException,
        NodeEffectSpecification::InterruptDisposition { .. } => {
            FaultCommandKind::InterruptDisposition
        }
        NodeEffectSpecification::InterruptStorm { .. } => FaultCommandKind::InterruptStorm,
        NodeEffectSpecification::MemoryMutation { .. } => FaultCommandKind::MemoryMutation,
        NodeEffectSpecification::MemoryAccessTransform { .. } => {
            FaultCommandKind::MemoryAccessTransform
        }
        NodeEffectSpecification::MemoryEccEvent { .. } => FaultCommandKind::MemoryEccEvent,
        NodeEffectSpecification::MemoryRegionState { .. } => FaultCommandKind::MemoryRegionState,
        NodeEffectSpecification::MemoryService { .. } => FaultCommandKind::MemoryService,
        NodeEffectSpecification::ClockTransform { .. } => FaultCommandKind::ClockTransform,
        NodeEffectSpecification::ClockSourceState { .. } => FaultCommandKind::ClockSourceState,
        NodeEffectSpecification::AcceleratorLifecycle { .. } => {
            FaultCommandKind::AcceleratorLifecycle
        }
        NodeEffectSpecification::AcceleratorResultTransform { .. } => {
            FaultCommandKind::AcceleratorResultTransform
        }
        NodeEffectSpecification::AcceleratorMemoryEvent { .. } => {
            FaultCommandKind::AcceleratorMemoryEvent
        }
        NodeEffectSpecification::AcceleratorService { .. } => FaultCommandKind::AcceleratorService,
    }
}
