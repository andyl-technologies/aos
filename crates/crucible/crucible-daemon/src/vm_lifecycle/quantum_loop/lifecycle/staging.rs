//! Preallocated lifecycle publication ownership and canonical field storage.

use super::*;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

pub(in crate::vm_lifecycle::quantum_loop) struct PreparedTerminalReplacement {
    pub(in crate::vm_lifecycle::quantum_loop) decision: QemuNodeLifecycleDecision,
    pub(in crate::vm_lifecycle::quantum_loop) snapshot: ExactSnapshotHandle,
    pub(in crate::vm_lifecycle::quantum_loop) terminal_fingerprint: Option<FingerprintSample>,
    pub(in crate::vm_lifecycle::quantum_loop) run_directory: PathBuf,
    pub(in crate::vm_lifecycle::quantum_loop) launch: QemuLiveNodeStepGateConfig,
    pub(in crate::vm_lifecycle::quantum_loop) generation: u64,
    pub(in crate::vm_lifecycle::quantum_loop) replacement: Option<ProductionVmNodeLaunch>,
    pub(in crate::vm_lifecycle::quantum_loop) service_state: ProductionNodeServiceState,
    pub(in crate::vm_lifecycle::quantum_loop) debug_backend_path: Option<PathBuf>,
    pub(in crate::vm_lifecycle::quantum_loop) process_owner: Option<PreparedLifecycleProcessOwner>,
    pub(in crate::vm_lifecycle::quantum_loop) backend_node: Option<NodeId>,
    pub(in crate::vm_lifecycle::quantum_loop) observed_exit_node: Option<NodeId>,
}

pub(in crate::vm_lifecycle::quantum_loop) struct PreparedLifecycleProcessOwner {
    pub(in crate::vm_lifecycle::quantum_loop) action: ContentHash,
    pub(in crate::vm_lifecycle::quantum_loop) decision_node: Option<NodeId>,
    pub(in crate::vm_lifecycle::quantum_loop) backend_node: Option<NodeId>,
    pub(in crate::vm_lifecycle::quantum_loop) observed_exit_node: Option<NodeId>,
    pub(in crate::vm_lifecycle::quantum_loop) terminal_ownership:
        Option<PreparedLifecycleTerminalOwnership>,
    pub(in crate::vm_lifecycle::quantum_loop) manifest_node: String,
    pub(in crate::vm_lifecycle::quantum_loop) manifest_identity: QemuProcessIdentity,
    pub(in crate::vm_lifecycle::quantum_loop) journal_identity: QemuProcessIdentity,
}

pub(in crate::vm_lifecycle::quantum_loop) struct PreparedLifecycleTerminal {
    pub(in crate::vm_lifecycle::quantum_loop) decision: QemuNodeLifecycleDecision,
    pub(in crate::vm_lifecycle::quantum_loop) process_owner: PreparedLifecycleProcessOwner,
}

pub(in crate::vm_lifecycle::quantum_loop) struct PreparedLifecyclePrecommit {
    pub(in crate::vm_lifecycle::quantum_loop) checkpoint: Arc<Checkpoint>,
    pub(in crate::vm_lifecycle::quantum_loop) actions: Vec<ContentHash>,
    pub(in crate::vm_lifecycle::quantum_loop) process_owners:
        Vec<Option<PreparedLifecycleProcessOwner>>,
    pub(in crate::vm_lifecycle::quantum_loop) terminal_decisions: Vec<PreparedLifecycleTerminal>,
    pub(in crate::vm_lifecycle::quantum_loop) prepared_replacements:
        Vec<PreparedTerminalReplacement>,
    pub(in crate::vm_lifecycle::quantum_loop) observed_exit_codes: Vec<(NodeId, i32)>,
    pub(in crate::vm_lifecycle::quantum_loop) block_handles:
        Vec<(ContentHash, QemuSharedBlockDevice)>,
    pub(in crate::vm_lifecycle::quantum_loop) replacement_nodes: Vec<NodeId>,
    pub(in crate::vm_lifecycle::quantum_loop) replacement_values: Vec<Option<QemuNode>>,
    pub(in crate::vm_lifecycle::quantum_loop) reserved_event_records: u64,
    pub(in crate::vm_lifecycle::quantum_loop) reserved_event_log_bytes: u64,
}

pub(in crate::vm_lifecycle::quantum_loop) fn lifecycle_resource_error(
    field: &'static str,
    current: usize,
    requested: usize,
    limits: FaultResourceLimits,
) -> SchedulerError {
    SchedulerError::ResourceLimit {
        field,
        current: u64::try_from(current).unwrap_or(u64::MAX),
        requested: u64::try_from(requested).unwrap_or(u64::MAX),
        configured: limits.configured(field).unwrap_or(0),
        hard: FaultResourceLimits::compiled_maximum()
            .configured(field)
            .unwrap_or(0),
    }
}

pub(in crate::vm_lifecycle::quantum_loop) fn lifecycle_transition_text(
    transition: crucible_engine::model::NodeLifecycleTransition,
) -> &'static str {
    match transition {
        crucible_engine::model::NodeLifecycleTransition::NoOp => "NoOp",
        crucible_engine::model::NodeLifecycleTransition::Boot => "Boot",
        crucible_engine::model::NodeLifecycleTransition::Crash => "Crash",
        crucible_engine::model::NodeLifecycleTransition::Reset => "Reset",
        crucible_engine::model::NodeLifecycleTransition::PowerOff => "PowerOff",
        crucible_engine::model::NodeLifecycleTransition::PowerCycle => "PowerCycle",
        crucible_engine::model::NodeLifecycleTransition::PermanentFailure => "PermanentFailure",
    }
}

/// Reports whether an intent can commit a transition that advances generation.
///
/// Boot is included because a bounded ready policy may exhaust into Crash or
/// PowerOff even though the originally requested transition does not itself
/// advance the generation. Permanent failure and no-op transitions never
/// require a successor process generation.
pub(in crate::vm_lifecycle::quantum_loop) fn lifecycle_intent_may_require_successor_generation(
    transition: crucible_engine::model::NodeLifecycleTransition,
) -> bool {
    !matches!(
        transition,
        crucible_engine::model::NodeLifecycleTransition::PermanentFailure
            | crucible_engine::model::NodeLifecycleTransition::NoOp
    )
}

pub(in crate::vm_lifecycle::quantum_loop) fn try_lifecycle_string(
    value: &str,
    current: usize,
    limits: FaultResourceLimits,
) -> Result<String, SchedulerError> {
    let mut owned = String::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| lifecycle_resource_error("nodes", current, 1, limits))?;
    owned.push_str(value);
    Ok(owned)
}

pub(in crate::vm_lifecycle::quantum_loop) fn try_lifecycle_path(
    value: &Path,
    current: usize,
    limits: FaultResourceLimits,
) -> Result<PathBuf, SchedulerError> {
    let bytes = value.as_os_str().as_bytes();
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| lifecycle_resource_error("event_log_bytes", current, bytes.len(), limits))?;
    owned.extend_from_slice(bytes);
    Ok(PathBuf::from(OsString::from_vec(owned)))
}

pub(in crate::vm_lifecycle::quantum_loop) fn try_lifecycle_hash(
    value: ContentHash,
    current: usize,
    limits: FaultResourceLimits,
) -> Result<String, SchedulerError> {
    let mut encoded = String::new();
    encoded
        .try_reserve_exact(64)
        .map_err(|_| lifecycle_resource_error("event_log_bytes", current, 64, limits))?;
    encoded.push_str(&aos_core::digest::encode_hex(&value.bytes));
    Ok(encoded)
}

pub(in crate::vm_lifecycle::quantum_loop) fn try_lifecycle_transition(
    transition: crucible_engine::model::NodeLifecycleTransition,
    current: usize,
    limits: FaultResourceLimits,
) -> Result<String, SchedulerError> {
    let mut storage = try_lifecycle_string("PermanentFailure", current, limits)?;
    storage.clear();
    storage.push_str(lifecycle_transition_text(transition));
    Ok(storage)
}

pub(in crate::vm_lifecycle::quantum_loop) fn replace_lifecycle_hash(
    storage: &mut String,
    value: ContentHash,
) {
    debug_assert!(storage.capacity() >= 64);
    storage.clear();
    storage.push_str(&aos_core::digest::encode_hex(&value.bytes));
}

pub(in crate::vm_lifecycle::quantum_loop) fn lifecycle_hash_matches(
    storage: &str,
    value: ContentHash,
) -> bool {
    aos_core::digest::decode_lower_hex_array::<32>(storage) == Ok(value.bytes)
}

#[cfg(test)]
mod tests {
    use super::lifecycle_intent_may_require_successor_generation;
    use crucible_engine::model::NodeLifecycleTransition;

    #[test]
    fn terminal_precommit_reserves_effective_successor_generation() {
        for transition in [
            NodeLifecycleTransition::Boot,
            NodeLifecycleTransition::Crash,
            NodeLifecycleTransition::Reset,
            NodeLifecycleTransition::PowerOff,
            NodeLifecycleTransition::PowerCycle,
        ] {
            assert!(lifecycle_intent_may_require_successor_generation(
                transition
            ));
        }
        assert!(!lifecycle_intent_may_require_successor_generation(
            NodeLifecycleTransition::PermanentFailure
        ));
    }
}
