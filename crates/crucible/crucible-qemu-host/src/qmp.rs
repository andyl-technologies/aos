//! Minimal typed QMP client.
//!
//! The host limits QMP use to capability negotiation, typed VM status/topology,
//! hot-fork-readiness observation, bounded QEMU-owned resource inventories, the
//! reversible plugin callback barrier, and QEMU's retained template-preparation
//! coordinator, plus crate-owned snapshot maintenance, snapshot job polling,
//! bounded standard `getfd`/`closefd` transfer plus QEMU-owned authenticated
//! private-ring retention, and graceful quit. The client parses JSON-line QMP
//! responses internally, skips asynchronous event objects while waiting for a
//! command response, and exposes no public arbitrary-command execution path.

use std::io::{self, BufReader, ErrorKind};
#[cfg(test)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::time::Duration;

use serde_json::{Value, json};
use thiserror::Error;

use crucible_qemu_shmem::SetupRegionBackingIdentity;

use crate::QemuNodeChannelError;

#[cfg(all(test, target_os = "linux"))]
mod checkpoint_delta_flight_tests;
mod command;
mod crucram;
#[path = "qmp/error.rs"]
mod error;
mod fingerprint_projection;
mod hot_fork;
mod hot_fork_barriers;
mod hot_fork_coordinator;
mod hot_fork_stages;
mod ram_delta;
mod snapshot_tag;
mod transport;
mod types;
#[cfg(target_os = "linux")]
mod unix_socket;
mod vmstate_control;

use command::{
    HotForkAsyncWorkerBarrierAction, HotForkBlockBarrierAction, HotForkChildConsoleAction,
    HotForkChildDiagnosticAction, HotForkChildQmpAction, HotForkPluginBarrierAction,
    HotForkPluginEndpointAction, HotForkPrivateRingAction, HotForkRcuBarrierAction,
    HotForkTemplateAction, QmpCommand,
};
pub use crucram::{
    CRUCRAM2_MAGIC, CRUCRAM2_VERSION, CrucramLayer, CrucramParseError, CrucramRecord,
    CrucramRegion, parse_crucram_layer, read_crucram_layer_bounded,
};
pub use error::QmpError;
use fingerprint_projection::{
    QMP_QUERY_FINGERPRINT_PROJECTION_MANIFEST_COMMAND, parse_fingerprint_projection_manifest,
};
pub(crate) use fingerprint_projection::{
    QmpFingerprintProjectionManifest, QmpFingerprintProjectionManifestRow,
};
pub(crate) use hot_fork::QmpHotForkAsyncWorkerBarrierState;
pub(crate) use hot_fork::source_mapping_extent;
use hot_fork::{
    HotForkChildFilesAction, HotForkChildProcessAction, HotForkChildProcessContractAction,
    parse_hot_fork_async_worker_barrier_state, parse_hot_fork_block_barrier_state,
    parse_hot_fork_block_seal_state, parse_hot_fork_child_console_state,
    parse_hot_fork_child_diagnostic_state, parse_hot_fork_child_files_state,
    parse_hot_fork_child_process_contract_state, parse_hot_fork_child_process_state,
    parse_hot_fork_child_qmp_state, parse_hot_fork_child_runtime_state,
    parse_hot_fork_plugin_barrier_state, parse_hot_fork_plugin_endpoint_state,
    parse_hot_fork_plugin_resource_inventory, parse_hot_fork_private_ring_state,
    parse_hot_fork_rcu_barrier_state, parse_hot_fork_source_graph, parse_hot_fork_state,
    parse_hot_fork_template_state,
};
pub use hot_fork::{
    QMP_HOT_FORK_ASYNC_WORKER_BARRIER_COMMAND, QMP_HOT_FORK_ASYNC_WORKER_BARRIER_SCHEMA_VERSION,
    QMP_HOT_FORK_BLOCK_BARRIER_COMMAND, QMP_HOT_FORK_BLOCK_BARRIER_SCHEMA_VERSION,
    QMP_HOT_FORK_BLOCK_NODE_NAME_MAX_BYTES, QMP_HOT_FORK_BLOCK_SEAL_COMMAND,
    QMP_HOT_FORK_BLOCK_SEAL_SCHEMA_VERSION, QMP_HOT_FORK_BLOCK_SOURCE_PROOF_SCHEMA_VERSION,
    QMP_HOT_FORK_CHILD_CONSOLE_COMMAND, QMP_HOT_FORK_CHILD_CONSOLE_SCHEMA_VERSION,
    QMP_HOT_FORK_CHILD_DIAGNOSTICS_COMMAND, QMP_HOT_FORK_CHILD_DIAGNOSTICS_SCHEMA_VERSION,
    QMP_HOT_FORK_CHILD_DIAGNOSTICS_TARGET_FD, QMP_HOT_FORK_CHILD_FILES_COMMAND,
    QMP_HOT_FORK_CHILD_FILES_MAX, QMP_HOT_FORK_CHILD_FILES_SCHEMA_VERSION,
    QMP_HOT_FORK_CHILD_PROCESS_COMMAND, QMP_HOT_FORK_CHILD_PROCESS_CONTRACT_COMMAND,
    QMP_HOT_FORK_CHILD_PROCESS_CONTRACT_SCHEMA_VERSION, QMP_HOT_FORK_CHILD_PROCESS_SCHEMA_VERSION,
    QMP_HOT_FORK_CHILD_QMP_COMMAND, QMP_HOT_FORK_CHILD_QMP_SCHEMA_VERSION,
    QMP_HOT_FORK_CHILD_RUNTIME_SCHEMA_VERSION, QMP_HOT_FORK_COMMAND,
    QMP_HOT_FORK_PLUGIN_BARRIER_COMMAND, QMP_HOT_FORK_PLUGIN_BARRIER_SCHEMA_VERSION,
    QMP_HOT_FORK_PLUGIN_ENDPOINTS_COMMAND, QMP_HOT_FORK_PLUGIN_ENDPOINTS_SCHEMA_VERSION,
    QMP_HOT_FORK_PLUGIN_RESOURCE_INVENTORY_SCHEMA_VERSION, QMP_HOT_FORK_PRIVATE_RINGS_COMMAND,
    QMP_HOT_FORK_PRIVATE_RINGS_SCHEMA_VERSION, QMP_HOT_FORK_RCU_BARRIER_COMMAND,
    QMP_HOT_FORK_RCU_BARRIER_SCHEMA_VERSION, QMP_HOT_FORK_SCHEMA_VERSION,
    QMP_HOT_FORK_SOURCE_GRAPH_SCHEMA_VERSION, QMP_HOT_FORK_TEMPLATE_COMMAND,
    QMP_HOT_FORK_TEMPLATE_REQUIRED_PROOFS, QMP_HOT_FORK_TEMPLATE_RESOURCE_STAGE_SCHEMA_VERSION,
    QMP_HOT_FORK_TEMPLATE_SCHEMA_VERSION, QMP_QUERY_HOT_FORK_BLOCK_SEAL_COMMAND,
    QMP_QUERY_HOT_FORK_CHILD_RUNTIME_COMMAND, QMP_QUERY_HOT_FORK_PLUGIN_RESOURCE_INVENTORY_COMMAND,
    QmpHotForkBlockBarrierState, QmpHotForkBlockSealCandidate, QmpHotForkBlockSealRequest,
    QmpHotForkBlockSealState, QmpHotForkBlockSealedRoot, QmpHotForkBlockSnapshotBinding,
    QmpHotForkBlockSnapshotBindingError, QmpHotForkBlockSnapshotRoot, QmpHotForkBlockSourceProof,
    QmpHotForkChildCgroupIdentity, QmpHotForkChildConsoleState, QmpHotForkChildDiagnosticState,
    QmpHotForkChildFile, QmpHotForkChildFileRoot, QmpHotForkChildFilesState,
    QmpHotForkChildProcessContractIdentity, QmpHotForkChildProcessContractNames,
    QmpHotForkChildProcessContractState, QmpHotForkChildProcessPhase, QmpHotForkChildProcessState,
    QmpHotForkChildQmpState, QmpHotForkChildRuntimePhase, QmpHotForkChildRuntimeState,
    QmpHotForkOutcome, QmpHotForkPluginBarrierState, QmpHotForkPluginEndpointDescriptorPlan,
    QmpHotForkPluginEndpointIdentity, QmpHotForkPluginEndpointState,
    QmpHotForkPluginResourceInventory, QmpHotForkPrivateRingState, QmpHotForkProof,
    QmpHotForkRcuBarrierState, QmpHotForkRequest, QmpHotForkRequestError,
    QmpHotForkSourceGraphMember, QmpHotForkSourceGraphReceipt, QmpHotForkState,
    QmpHotForkTemplateFailureStage, QmpHotForkTemplateOutcome,
    QmpHotForkTemplateResourceStageState, QmpHotForkTemplateState,
};
pub(crate) use ram_delta::{
    QMP_CHECKPOINT_ABORT_COMMAND, QMP_CHECKPOINT_CAPTURE_COMMAND, QMP_CHECKPOINT_COMMIT_COMMAND,
    QMP_CHECKPOINT_RESTORE_COMMAND, QMP_QUERY_CHECKPOINT_EPOCH_COMMAND,
};
pub(crate) use ram_delta::{
    QmpCheckpointCapture, QmpCheckpointCaptureRequest, QmpCheckpointRestore,
    QmpCheckpointRestoreLayer, QmpCheckpointRestoreRequest,
};
pub use ram_delta::{QmpCheckpointEpochState, QmpCheckpointIdentity, QmpCheckpointRamKind};
pub(crate) use snapshot_tag::QmpSnapshotTag;
use transport::{QmpOperationDeadline, snapshot_job_id};
use types::QmpCommandReturn;
pub use types::{
    QmpClientConfig, QmpCommandComplete, QmpCommandKind, QmpDescriptorName, QmpGreeting,
    QmpIoTimeoutPolicy, QmpJobPollPolicy, QmpRunState, QmpRunStateKind, QmpTimeoutStream,
};
pub use vmstate_control::QemuQmpVmStateControlChannel;

/// QMP command name used for capability negotiation.
pub const QMP_CAPABILITIES_COMMAND: &str = "qmp_capabilities";
/// QMP command name used for saving the QEMU VMState half of a checkpoint.
pub const QMP_SNAPSHOT_SAVE_COMMAND: &str = "snapshot-save";
/// QMP command name used for deleting the QEMU VMState half of a checkpoint.
pub const QMP_SNAPSHOT_DELETE_COMMAND: &str = "snapshot-delete";
/// QMP command name used for polling snapshot job completion.
pub const QMP_QUERY_JOBS_COMMAND: &str = "query-jobs";
/// QMP command name used to release one concluded snapshot job.
pub const QMP_JOB_DISMISS_COMMAND: &str = "job-dismiss";
/// QMP command name used for reading the VM run state.
pub const QMP_QUERY_STATUS_COMMAND: &str = "query-status";
/// QMP command used to stop guest execution at a lifecycle boundary.
pub const QMP_STOP_COMMAND: &str = "stop";
/// QMP command used to resume guest execution after a lifecycle boundary.
pub const QMP_CONT_COMMAND: &str = "cont";
/// QMP command that authorizes one authenticated terminal lifecycle exit.
pub const QMP_COMPLETE_TERMINAL_LIFECYCLE_COMMAND: &str = "crucible-complete-terminal-lifecycle";
/// QMP command name used for graceful QEMU termination.
pub const QMP_QUIT_COMMAND_NAME: &str = "quit";
/// Standard QMP command used to import one Unix descriptor under a stable name.
pub const QMP_GETFD_COMMAND: &str = "getfd";
/// Standard QMP command used to close one previously imported descriptor.
pub const QMP_CLOSEFD_COMMAND: &str = "closefd";
/// Patched QMP command that adopts the authenticated startup block roots.
pub const QMP_ADOPT_LAUNCH_FDSETS_COMMAND: &str = "x-crucible-adopt-launch-fdsets";
/// Maximum bytes in one descriptor name admitted by the typed QMP surface.
pub const QMP_DESCRIPTOR_NAME_MAX_BYTES: usize = 128;
/// Versioned token consumed by the dormant fixture-side debugger bootstrap.
pub const QMP_DEBUG_GUEST_ACTIVATION_TOKEN: &str = "CRUCIBLE_DEBUG_AGENT_V1\n";
/// QMP snapshot device name used for diskless VMState snapshots.
pub const QMP_SNAPSHOT_VMSTATE_DEVICE: &str = "vmstate";
/// Default maximum number of `query-jobs` polls for a snapshot operation.
pub const QMP_JOB_QUERY_LIMIT: usize = 1200;
/// Default delay between `query-jobs` polls for a snapshot operation.
pub const QMP_JOB_QUERY_INTERVAL: Duration = Duration::from_millis(250);
/// Default timeout for the initial QMP greeting.
pub const QMP_GREETING_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for one QMP command read or write.
pub const QMP_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum bytes in one QMP JSON line.
pub const QMP_MAX_LINE_BYTES: usize = 1024 * 1024;
/// Default maximum asynchronous QMP event objects skipped while awaiting a command.
pub const QMP_MAX_ASYNC_EVENTS_PER_COMMAND: usize = 1024;

/// Typed minimal QMP client over an established stream.
#[derive(Debug)]
pub struct QmpClient<S> {
    stream: BufReader<S>,
    greeting: QmpGreeting,
    job_poll_policy: QmpJobPollPolicy,
    io_timeout_policy: QmpIoTimeoutPolicy,
    predeclared_debug_guest_endpoint: bool,
    poisoned: bool,
}

impl<S> QmpClient<S>
where
    S: QmpTimeoutStream,
{
    /// Connects a client to an established QMP stream and negotiates capabilities.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the greeting cannot be read or decoded, when the
    /// greeting is not a QMP greeting, when the capabilities request cannot be
    /// written, or when QMP reports an error response.
    pub fn connect(stream: S) -> Result<Self, QmpError> {
        Self::connect_with_config(stream, QmpClientConfig::default())
    }

    /// Connects a client using an explicit [`QmpClientConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when any timeout or framing bound in `config` is
    /// zero, when the greeting cannot be read or decoded, when the greeting is
    /// not a QMP greeting, when the capabilities request cannot be written, or
    /// when QMP cannot enable the required OOB capability or reports another
    /// error response.
    pub fn connect_with_config(stream: S, config: QmpClientConfig) -> Result<Self, QmpError> {
        config.validate()?;
        Self::connect_with_policies(stream, config.job_poll_policy(), config.io_timeout_policy())
    }

    /// Connects a client with explicit snapshot-job and stream timeout policies.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when either timeout is zero, when the greeting cannot
    /// be read or decoded, when the greeting is not a QMP greeting, when the
    /// capabilities request cannot be written, or when QMP cannot enable the
    /// required OOB capability or reports another error response.
    pub fn connect_with_policies(
        stream: S,
        job_poll_policy: QmpJobPollPolicy,
        io_timeout_policy: QmpIoTimeoutPolicy,
    ) -> Result<Self, QmpError> {
        io_timeout_policy.validate()?;
        let mut client = Self {
            stream: BufReader::new(stream),
            greeting: QmpGreeting {
                version_present: false,
                capabilities_present: false,
            },
            job_poll_policy,
            io_timeout_policy,
            predeclared_debug_guest_endpoint: false,
            poisoned: false,
        };
        client.greeting = client.read_greeting()?;
        client.send_command(QmpCommand::Capabilities)?;
        Ok(client)
    }

    /// Returns the QMP greeting fields observed during connection setup.
    #[must_use]
    pub const fn greeting(&self) -> QmpGreeting {
        self.greeting
    }

    pub(crate) fn query_fingerprint_projection_manifest(
        &mut self,
    ) -> Result<QmpFingerprintProjectionManifest, QmpError> {
        let response = self.send_command_return(QmpCommand::QueryFingerprintProjectionManifest)?;
        parse_fingerprint_projection_manifest(&response.value)
    }

    pub(crate) fn adopt_guarded_launch_fdsets(
        &mut self,
        has_root_overlay: bool,
    ) -> Result<(), QmpError> {
        self.send_command(QmpCommand::AdoptLaunchFdsets { has_root_overlay })
            .map(|_complete| ())
    }

    /// Returns a client whose launch already contains the fixed inert endpoint.
    #[must_use]
    pub const fn with_predeclared_debug_guest_endpoint(mut self) -> Self {
        self.predeclared_debug_guest_endpoint = true;
        self
    }

    /// Saves the VMState snapshot under a tag derived from a checkpoint address.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the request cannot be written, when the response
    /// cannot be read or decoded, when QMP returns an error response, or when
    /// the snapshot job reports failure or does not conclude within
    /// [`QMP_JOB_QUERY_LIMIT`] polls.
    pub(crate) fn savevm(&mut self, tag: &QmpSnapshotTag) -> Result<QmpCommandComplete, QmpError> {
        let job_id = snapshot_job_id("save", tag);
        self.send_command(QmpCommand::SaveVm {
            tag,
            job_id: &job_id,
        })?;
        self.wait_for_job(QmpCommandKind::SaveVm, &job_id)
    }

    /// Deletes the VMState snapshot named by a checkpoint-derived tag.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the request cannot be written, when the response
    /// cannot be decoded, or when the delete job fails or exceeds its poll bound.
    pub(crate) fn delete_snapshot(
        &mut self,
        tag: &QmpSnapshotTag,
    ) -> Result<QmpCommandComplete, QmpError> {
        let job_id = snapshot_job_id("delete", tag);
        self.send_command(QmpCommand::DeleteSnapshot {
            tag,
            job_id: &job_id,
        })?;
        self.wait_for_job(QmpCommandKind::DeleteSnapshot, &job_id)
    }

    /// Captures one bounded direct or parent-relative exact checkpoint candidate.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the exchange fails or QEMU's response differs
    /// from the requested identity, kind, schema, or output ceilings.
    pub(crate) fn capture_checkpoint(
        &mut self,
        request: &QmpCheckpointCaptureRequest,
    ) -> Result<QmpCheckpointCapture, QmpError> {
        let response = self.send_command_return(QmpCommand::CheckpointCapture { request })?;
        ram_delta::parse_checkpoint_capture(&response.value, request)
    }

    /// Restores one authenticated direct-plus-delta checkpoint chain.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the exchange fails or QEMU's response differs
    /// from the requested identity, schema, layer count, or byte ceilings.
    pub(crate) fn restore_checkpoint(
        &mut self,
        request: &QmpCheckpointRestoreRequest,
    ) -> Result<QmpCheckpointRestore, QmpError> {
        let response = self.send_command_return(QmpCommand::CheckpointRestore { request })?;
        ram_delta::parse_checkpoint_restore(&response.value, request)
    }

    /// Commits the exact active checkpoint candidate.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the exchange fails or QEMU returns malformed
    /// epoch authority after committing `identity`.
    pub(crate) fn commit_checkpoint(
        &mut self,
        identity: QmpCheckpointIdentity,
    ) -> Result<QmpCheckpointEpochState, QmpError> {
        let response = self.send_command_return(QmpCommand::CheckpointCommit { identity })?;
        let state = ram_delta::parse_checkpoint_epoch_state(response.command, &response.value)?;
        if state.committed() != Some(identity) || state.candidate().is_some() {
            return Err(QmpError::MalformedTypedResponse {
                command: response.command,
                response: response.value.to_string(),
            });
        }
        Ok(state)
    }

    /// Aborts the exact active checkpoint candidate.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the exchange fails or QEMU returns malformed
    /// retained parent authority after aborting `identity`.
    pub(crate) fn abort_checkpoint(
        &mut self,
        identity: QmpCheckpointIdentity,
    ) -> Result<QmpCheckpointEpochState, QmpError> {
        let response = self.send_command_return(QmpCommand::CheckpointAbort { identity })?;
        let state = ram_delta::parse_checkpoint_epoch_state(response.command, &response.value)?;
        if state.candidate().is_some() {
            return Err(QmpError::MalformedTypedResponse {
                command: response.command,
                response: response.value.to_string(),
            });
        }
        Ok(state)
    }

    /// Queries QEMU's committed checkpoint and active candidate authority.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the exchange fails or the response violates
    /// the exact epoch schema.
    pub(crate) fn query_checkpoint_epoch(&mut self) -> Result<QmpCheckpointEpochState, QmpError> {
        let response = self.send_command_return(QmpCommand::QueryCheckpointEpoch)?;
        ram_delta::parse_checkpoint_epoch_state(response.command, &response.value)
    }

    /// Requests graceful QEMU termination over QMP.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the request cannot be written, when the response
    /// cannot be read or decoded, or when QMP returns an error response.
    pub fn quit(&mut self) -> Result<QmpCommandComplete, QmpError> {
        self.send_command(QmpCommand::Quit)
    }

    /// Imports one Unix descriptor into QEMU under an exact bounded name.
    ///
    /// The JSON command and `SCM_RIGHTS` descriptor are sent as one QMP stream
    /// operation. Any error after transfer begins poisons the client because
    /// neither the byte-stream boundary nor QEMU's ownership is then safe to
    /// infer. The caller continues to own its descriptor in every outcome.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the descriptor name is invalid, the transport
    /// cannot attach exactly one descriptor, the complete command cannot be
    /// written or acknowledged within the absolute command deadline, or QEMU
    /// rejects the standard `getfd` command. Every transfer-path error poisons
    /// this client.
    #[cfg(unix)]
    pub fn install_descriptor(
        &mut self,
        name: &QmpDescriptorName,
        descriptor: BorrowedFd<'_>,
    ) -> Result<QmpCommandComplete, QmpError> {
        self.ensure_usable()?;
        let command = QmpCommand::GetFd { name };
        let kind = command.kind();
        let deadline = QmpOperationDeadline::new(self.io_timeout_policy.command_timeout);
        let result = self
            .write_json_line_with_descriptor(
                kind.wire_name(),
                command.request(),
                descriptor,
                &deadline,
            )
            .and_then(|()| self.read_command_response(kind, &deadline))
            .map(|response| QmpCommandComplete {
                command: response.command,
            });
        if result.is_err() {
            self.poisoned = true;
            self.stream.get_mut().poison_qmp_stream();
        }
        result
    }

    /// Closes one descriptor previously imported with [`Self::install_descriptor`].
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the client is poisoned, the command cannot be
    /// exchanged within its absolute deadline, or QEMU does not own `name`.
    #[cfg(unix)]
    pub fn close_descriptor(
        &mut self,
        name: &QmpDescriptorName,
    ) -> Result<QmpCommandComplete, QmpError> {
        self.send_command(QmpCommand::CloseFd { name })
    }

    /// Returns the current VM run state.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the request or response fails, when QEMU omits
    /// a required field, reports an unknown QEMU run state, or contradicts
    /// the typed relationship between `running` and `status`.
    pub fn query_status(&mut self) -> Result<QmpRunState, QmpError> {
        let response = self.send_command_return(QmpCommand::QueryStatus)?;
        let running = response.value.get("running").and_then(Value::as_bool);
        let status = response
            .value
            .get("status")
            .and_then(Value::as_str)
            .and_then(QmpRunStateKind::from_wire);
        match (running, status) {
            (Some(running), Some(status)) if running == (status == QmpRunStateKind::Running) => {
                Ok(QmpRunState { running, status })
            }
            _ => Err(QmpError::MalformedTypedResponse {
                command: QmpCommandKind::QueryStatus,
                response: response.value.to_string(),
            }),
        }
    }

    /// Stops guest execution while leaving the QMP main loop responsive.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the command fails or QEMU does not report the
    /// typed paused state after acknowledging it.
    pub fn stop(&mut self) -> Result<QmpCommandComplete, QmpError> {
        let complete = self.send_command(QmpCommand::Stop)?;
        let state = self.query_status()?;
        if state.running || state.status != QmpRunStateKind::Paused {
            return Err(QmpError::UnexpectedRunState {
                command: QmpCommandKind::Stop,
                status: state.status,
                running: state.running,
            });
        }
        Ok(complete)
    }

    /// Resumes guest execution after a lifecycle boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the command fails or QEMU does not report the
    /// typed running state after acknowledging it.
    pub fn cont(&mut self) -> Result<QmpCommandComplete, QmpError> {
        let complete = self.send_command(QmpCommand::Cont)?;
        let state = self.query_status()?;
        if !state.running || state.status != QmpRunStateKind::Running {
            return Err(QmpError::UnexpectedRunState {
                command: QmpCommandKind::Cont,
                status: state.status,
                running: state.running,
            });
        }
        Ok(complete)
    }

    /// Resumes guest execution and returns after QEMU acknowledges `cont`.
    ///
    /// This narrower operation is for an exact restore whose simulator may
    /// immediately park on the plugin barrier. A follow-up QMP query would then
    /// create an ordering cycle: the query cannot run until the scheduler
    /// receives the restored node and publishes its next ceiling. The `cont`
    /// reply itself is emitted only after QEMU accepts the run-state change;
    /// the first bounded node step provides the subsequent execution proof.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when the command cannot be written, its response
    /// cannot be decoded, or QEMU rejects the run-state transition.
    pub(crate) fn cont_acknowledged(&mut self) -> Result<QmpCommandComplete, QmpError> {
        self.send_command(QmpCommand::Cont)
    }

    /// Completes an authenticated terminal lifecycle transition.
    ///
    /// This dedicated command never resumes guest execution. Patched QEMU
    /// validates the action, evidence, and process generation before scheduling
    /// the transition-specific exit. Repeating the same request is idempotent.
    /// The owning process supervisor must independently reap and verify that
    /// exact child after this method returns.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError`] when QEMU does not acknowledge the command.
    pub fn complete_terminal_lifecycle_exit(
        &mut self,
        action: crucible_engine::ContentHash,
        evidence: crucible_engine::ContentHash,
        process_generation: u64,
    ) -> Result<QmpCommandComplete, QmpError> {
        self.send_command(QmpCommand::CompleteTerminalLifecycle {
            action,
            evidence,
            process_generation,
        })
    }
}

#[cfg(test)]
mod tests;
