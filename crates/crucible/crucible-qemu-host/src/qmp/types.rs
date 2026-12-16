//! QMP stream contract, timeout/poll policies, run states, and command descriptors.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde_json::Value;

use super::*;

/// Stream contract required by the bounded QMP client.
pub trait QmpTimeoutStream: Read + Write + Send {
    /// Installs the read timeout used by the next QMP receive operation.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] when the stream cannot install the timeout.
    fn set_qmp_read_timeout(&mut self, timeout: Duration) -> io::Result<()>;

    /// Installs the write timeout used by the next QMP send operation.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] when the stream cannot install the timeout.
    fn set_qmp_write_timeout(&mut self, timeout: Duration) -> io::Result<()>;

    /// Sends one complete QMP request prefix with one attached Unix descriptor.
    ///
    /// Implementations must attach the descriptor with exactly one
    /// `SCM_RIGHTS` control message to the first returned byte. A successful
    /// short write may be completed by ordinary stream writes because the
    /// descriptor is already attached to that request prefix.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::Unsupported`] when this stream cannot transfer
    /// Unix descriptors, or another I/O error when the transfer fails.
    #[cfg(unix)]
    fn send_qmp_bytes_with_descriptor(
        &mut self,
        _bytes: &[u8],
        _descriptor: BorrowedFd<'_>,
    ) -> io::Result<usize> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "QMP stream does not support Unix descriptor transfer",
        ))
    }

    /// Permanently closes a stream whose command boundary became ambiguous.
    ///
    /// In-memory test transports may retain the default no-op implementation;
    /// production socket transports must prevent every subsequent exchange.
    fn poison_qmp_stream(&mut self) {}
}

impl QmpTimeoutStream for TcpStream {
    fn set_qmp_read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }

    fn set_qmp_write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
}

#[cfg(unix)]
impl QmpTimeoutStream for UnixStream {
    fn set_qmp_read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }

    fn set_qmp_write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }

    fn send_qmp_bytes_with_descriptor(
        &mut self,
        bytes: &[u8],
        descriptor: BorrowedFd<'_>,
    ) -> io::Result<usize> {
        unix_socket::send_bytes_with_descriptor(self, bytes, descriptor)
    }

    fn poison_qmp_stream(&mut self) {
        let _result = self.shutdown(std::net::Shutdown::Both);
    }
}

/// Exact bounded name assigned to one descriptor imported through QMP.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QmpDescriptorName(String);

impl QmpDescriptorName {
    /// Validates one descriptor name for the typed Crucible QMP subset.
    ///
    /// Names contain 1 through [`QMP_DESCRIPTOR_NAME_MAX_BYTES`] lowercase
    /// ASCII letters, digits, or hyphens. This deliberately narrower grammar
    /// keeps generated hot-fork resource names language-neutral and bounded.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError::InvalidDescriptorName`] when the length or grammar
    /// is outside the typed subset.
    pub fn new(name: impl AsRef<str>) -> Result<Self, QmpError> {
        let name = name.as_ref();
        let valid_length = !name.is_empty() && name.len() <= QMP_DESCRIPTOR_NAME_MAX_BYTES;
        let valid_bytes = name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !valid_length || !valid_bytes {
            return Err(QmpError::InvalidDescriptorName { length: name.len() });
        }
        Ok(Self(name.to_owned()))
    }

    /// Returns the exact wire name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Polling policy for QMP snapshot jobs and retained template acquisition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmpJobPollPolicy {
    /// Maximum exchanges before reporting an incomplete job or template barrier.
    pub max_polls: usize,
    /// Delay between polls.
    pub poll_interval: Duration,
}

impl QmpJobPollPolicy {
    /// Returns a zero-delay policy for deterministic unit tests.
    #[must_use]
    pub const fn fast_test(max_polls: usize) -> Self {
        Self {
            max_polls,
            poll_interval: Duration::ZERO,
        }
    }
}

impl Default for QmpJobPollPolicy {
    fn default() -> Self {
        Self {
            max_polls: QMP_JOB_QUERY_LIMIT,
            poll_interval: QMP_JOB_QUERY_INTERVAL,
        }
    }
}

/// Timeout policy for blocking QMP stream operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmpIoTimeoutPolicy {
    /// Timeout for the initial QMP greeting read.
    pub greeting_timeout: Duration,
    /// Timeout for each command write and response read.
    pub command_timeout: Duration,
    /// Maximum bytes accepted before a QMP newline.
    pub max_line_bytes: usize,
    /// Maximum asynchronous event objects skipped while awaiting one command.
    pub max_async_events_per_command: usize,
}

impl QmpIoTimeoutPolicy {
    /// Builds a QMP I/O timeout policy from explicit budgets.
    #[must_use]
    pub const fn new(greeting_timeout: Duration, command_timeout: Duration) -> Self {
        Self {
            greeting_timeout,
            command_timeout,
            max_line_bytes: QMP_MAX_LINE_BYTES,
            max_async_events_per_command: QMP_MAX_ASYNC_EVENTS_PER_COMMAND,
        }
    }

    /// Uses one QMP command budget for both greeting and command I/O.
    #[must_use]
    pub const fn from_command_timeout(command_timeout: Duration) -> Self {
        Self::new(command_timeout, command_timeout)
    }

    /// Validates that all QMP stream operations have nonzero timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError::UnboundedTimeout`] when either timeout is zero.
    pub fn validate(self) -> Result<(), QmpError> {
        if self.greeting_timeout.is_zero() {
            return Err(QmpError::UnboundedTimeout {
                operation: "read QMP greeting",
            });
        }
        if self.command_timeout.is_zero() {
            return Err(QmpError::UnboundedTimeout {
                operation: "QMP command",
            });
        }
        if self.max_line_bytes == 0 {
            return Err(QmpError::InvalidBound {
                operation: "QMP line bytes",
            });
        }
        if self.max_async_events_per_command == 0 {
            return Err(QmpError::InvalidBound {
                operation: "QMP async events",
            });
        }
        Ok(())
    }
}

impl Default for QmpIoTimeoutPolicy {
    fn default() -> Self {
        Self {
            greeting_timeout: QMP_GREETING_TIMEOUT,
            command_timeout: QMP_COMMAND_TIMEOUT,
            max_line_bytes: QMP_MAX_LINE_BYTES,
            max_async_events_per_command: QMP_MAX_ASYNC_EVENTS_PER_COMMAND,
        }
    }
}

/// Operational timeout, framing, and job-polling configuration for [`QmpClient`].
///
/// [`Default::default`] reproduces the crate's historical QMP bounds
/// ([`QMP_GREETING_TIMEOUT`], [`QMP_COMMAND_TIMEOUT`], [`QMP_JOB_QUERY_LIMIT`],
/// [`QMP_JOB_QUERY_INTERVAL`], [`QMP_MAX_LINE_BYTES`], and
/// [`QMP_MAX_ASYNC_EVENTS_PER_COMMAND`]). Callers can override any field without
/// affecting canonical guest execution state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmpClientConfig {
    /// Timeout for reading the initial QMP greeting.
    pub greeting_timeout: Duration,
    /// Timeout for each QMP command write and response read.
    pub command_timeout: Duration,
    /// Maximum `query-jobs` polls for a snapshot or retained-template operation.
    pub job_query_limit: usize,
    /// Delay between consecutive `query-jobs` polls.
    pub job_query_interval: Duration,
    /// Maximum bytes accepted in one QMP JSON line before newline.
    pub max_line_bytes: usize,
    /// Maximum asynchronous QMP event objects skipped while awaiting a command.
    pub max_async_events: usize,
}

impl QmpClientConfig {
    /// Builds a configuration using `timeout` for both greeting and command I/O.
    #[must_use]
    pub const fn from_timeout(timeout: Duration) -> Self {
        Self {
            greeting_timeout: timeout,
            command_timeout: timeout,
            job_query_limit: QMP_JOB_QUERY_LIMIT,
            job_query_interval: QMP_JOB_QUERY_INTERVAL,
            max_line_bytes: QMP_MAX_LINE_BYTES,
            max_async_events: QMP_MAX_ASYNC_EVENTS_PER_COMMAND,
        }
    }

    /// Returns this configuration with a different QMP greeting timeout.
    #[must_use]
    pub const fn with_greeting_timeout(mut self, timeout: Duration) -> Self {
        self.greeting_timeout = timeout;
        self
    }

    /// Returns this configuration with a different per-command QMP timeout.
    #[must_use]
    pub const fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// Returns this configuration with a different snapshot-job poll ceiling.
    #[must_use]
    pub const fn with_job_query_limit(mut self, limit: usize) -> Self {
        self.job_query_limit = limit;
        self
    }

    /// Returns this configuration with a different delay between job polls.
    #[must_use]
    pub const fn with_job_query_interval(mut self, interval: Duration) -> Self {
        self.job_query_interval = interval;
        self
    }

    /// Returns this configuration with a different QMP JSON-line byte ceiling.
    #[must_use]
    pub const fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Self {
        self.max_line_bytes = max_line_bytes;
        self
    }

    /// Returns this configuration with a different async-event skip ceiling.
    #[must_use]
    pub const fn with_max_async_events(mut self, max_async_events: usize) -> Self {
        self.max_async_events = max_async_events;
        self
    }

    /// Projects this configuration into a [`QmpJobPollPolicy`].
    #[must_use]
    pub const fn job_poll_policy(self) -> QmpJobPollPolicy {
        QmpJobPollPolicy {
            max_polls: self.job_query_limit,
            poll_interval: self.job_query_interval,
        }
    }

    /// Projects this configuration into a [`QmpIoTimeoutPolicy`].
    #[must_use]
    pub const fn io_timeout_policy(self) -> QmpIoTimeoutPolicy {
        QmpIoTimeoutPolicy {
            greeting_timeout: self.greeting_timeout,
            command_timeout: self.command_timeout,
            max_line_bytes: self.max_line_bytes,
            max_async_events_per_command: self.max_async_events,
        }
    }

    /// Validates that every required timeout and framing bound is nonzero.
    ///
    /// # Errors
    ///
    /// Returns [`QmpError::UnboundedTimeout`] when a timeout is zero or
    /// [`QmpError::InvalidBound`] when a framing or polling bound is zero.
    pub fn validate(self) -> Result<(), QmpError> {
        self.io_timeout_policy().validate()?;
        if self.job_query_limit == 0 {
            return Err(QmpError::InvalidBound {
                operation: "QMP job query limit",
            });
        }
        Ok(())
    }
}

impl Default for QmpClientConfig {
    fn default() -> Self {
        Self {
            greeting_timeout: QMP_GREETING_TIMEOUT,
            command_timeout: QMP_COMMAND_TIMEOUT,
            job_query_limit: QMP_JOB_QUERY_LIMIT,
            job_query_interval: QMP_JOB_QUERY_INTERVAL,
            max_line_bytes: QMP_MAX_LINE_BYTES,
            max_async_events: QMP_MAX_ASYNC_EVENTS_PER_COMMAND,
        }
    }
}

/// Fields observed in the QMP greeting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmpGreeting {
    /// Whether the greeting carried a `version` object.
    pub version_present: bool,
    /// Whether the greeting carried a `capabilities` array.
    pub capabilities_present: bool,
}

/// Current VM run state returned by typed `query-status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QmpRunState {
    /// Whether the VM is in QEMU's running state.
    pub running: bool,
    /// Exact typed QEMU run state.
    pub status: QmpRunStateKind,
}

/// QEMU run-state values admitted by typed `query-status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QmpRunStateKind {
    /// Execution stopped for debugger control.
    Debug,
    /// Execution stopped to finish migration.
    FinishMigrate,
    /// Waiting for incoming migration.
    InMigrate,
    /// Execution stopped by an internal error.
    InternalError,
    /// Execution stopped by a configured I/O error action.
    IoError,
    /// Execution explicitly paused.
    Paused,
    /// Execution stopped after migration.
    PostMigrate,
    /// VM started with `-S` and has not executed.
    Prelaunch,
    /// Restoring VM state.
    RestoreVm,
    /// Guest execution is running.
    Running,
    /// Saving VM state.
    SaveVm,
    /// Guest shut down under `-no-shutdown`.
    Shutdown,
    /// Guest entered hardware suspend.
    Suspended,
    /// Watchdog action paused execution.
    Watchdog,
    /// Guest panic paused execution.
    GuestPanicked,
    /// COLO checkpoint save or restore state.
    Colo,
}

impl QmpRunStateKind {
    pub(super) fn from_wire(value: &str) -> Option<Self> {
        Some(match value {
            "debug" => Self::Debug,
            "finish-migrate" => Self::FinishMigrate,
            "inmigrate" => Self::InMigrate,
            "internal-error" => Self::InternalError,
            "io-error" => Self::IoError,
            "paused" => Self::Paused,
            "postmigrate" => Self::PostMigrate,
            "prelaunch" => Self::Prelaunch,
            "restore-vm" => Self::RestoreVm,
            "running" => Self::Running,
            "save-vm" => Self::SaveVm,
            "shutdown" => Self::Shutdown,
            "suspended" => Self::Suspended,
            "watchdog" => Self::Watchdog,
            "guest-panicked" => Self::GuestPanicked,
            "colo" => Self::Colo,
            _ => return None,
        })
    }
}

/// Supported QMP command kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QmpCommandKind {
    /// QMP capability negotiation.
    Capabilities,
    /// VMState snapshot save.
    SaveVm,
    /// VMState snapshot deletion.
    DeleteSnapshot,
    /// Exact direct or delta checkpoint capture.
    CheckpointCapture,
    /// Exact direct-plus-delta checkpoint restore.
    CheckpointRestore,
    /// Exact checkpoint candidate commit.
    CheckpointCommit,
    /// Exact checkpoint candidate abort.
    CheckpointAbort,
    /// Exact checkpoint epoch query.
    QueryCheckpointEpoch,
    /// Exact realized fingerprint projection manifest query.
    QueryFingerprintProjectionManifest,
    /// Snapshot job status query.
    QueryJobs,
    /// Release a concluded snapshot job.
    JobDismiss,
    /// VM run-state query.
    QueryStatus,
    /// Stop guest execution.
    Stop,
    /// Resume guest execution.
    Cont,
    /// Authenticated terminal lifecycle completion.
    CompleteTerminalLifecycle,
    /// QEMU-owned sealed plugin-resource inventory query.
    QueryHotForkPluginResourceInventory,
    /// QEMU-owned registered fork-child runtime query.
    QueryHotForkChildRuntime,
    /// QEMU-owned reversible plugin callback-barrier operation.
    HotForkPluginBarrier,
    /// QEMU-owned reversible RCU admission/drain-barrier operation.
    HotForkRcuBarrier,
    /// QEMU-owned reversible asynchronous-worker barrier operation.
    HotForkAsyncWorkerBarrier,
    /// QEMU-owned reversible all-block drain-barrier operation.
    HotForkBlockBarrier,
    /// QEMU-owned complete original source graph and descriptor receipt.
    HotForkSourceGraph,
    /// QEMU-owned current root and retained block-seal query.
    QueryHotForkBlockSeal,
    /// QEMU-owned all-root block-seal transaction.
    HotForkBlockSeal,
    /// Creates one detached empty file-backed qcow2 node for the seal.
    HotForkDetachedBlockdevAdd,
    /// QEMU-owned retained hot-fork template coordinator operation.
    HotForkTemplate,
    /// QEMU-owned retained-template fork operation.
    HotFork,
    /// Source-QEMU child-process status query or release.
    HotForkChildProcess,
    /// One-shot target cgroup and cancellation contract operation.
    HotForkChildProcessContract,
    /// One-shot child-private native file plan operation.
    HotForkChildFiles,
    /// QEMU-owned branch-private ring descriptor retention operation.
    HotForkPrivateRings,
    /// QEMU-owned branch-private plugin endpoint retention operation.
    HotForkPluginEndpoints,
    /// QEMU-owned branch-private child diagnostics retention operation.
    HotForkChildDiagnostics,
    /// QEMU-owned branch-private child QMP retention operation.
    HotForkChildQmp,
    /// QEMU-owned branch-private child console retention operation.
    HotForkChildConsole,
    /// Graceful QEMU quit.
    Quit,
    /// Import one Unix descriptor under a stable name.
    GetFd,
    /// Close one previously imported Unix descriptor.
    CloseFd,
    /// Adopt and retire the authenticated startup descriptor sets.
    AdoptLaunchFdsets,
}

impl QmpCommandKind {
    pub(super) const fn wire_name(self) -> &'static str {
        match self {
            Self::Capabilities => QMP_CAPABILITIES_COMMAND,
            Self::SaveVm => QMP_SNAPSHOT_SAVE_COMMAND,
            Self::DeleteSnapshot => QMP_SNAPSHOT_DELETE_COMMAND,
            Self::CheckpointCapture => QMP_CHECKPOINT_CAPTURE_COMMAND,
            Self::CheckpointRestore => QMP_CHECKPOINT_RESTORE_COMMAND,
            Self::CheckpointCommit => QMP_CHECKPOINT_COMMIT_COMMAND,
            Self::CheckpointAbort => QMP_CHECKPOINT_ABORT_COMMAND,
            Self::QueryCheckpointEpoch => QMP_QUERY_CHECKPOINT_EPOCH_COMMAND,
            Self::QueryFingerprintProjectionManifest => {
                QMP_QUERY_FINGERPRINT_PROJECTION_MANIFEST_COMMAND
            }
            Self::QueryJobs => QMP_QUERY_JOBS_COMMAND,
            Self::JobDismiss => QMP_JOB_DISMISS_COMMAND,
            Self::QueryStatus => QMP_QUERY_STATUS_COMMAND,
            Self::Stop => QMP_STOP_COMMAND,
            Self::Cont => QMP_CONT_COMMAND,
            Self::CompleteTerminalLifecycle => QMP_COMPLETE_TERMINAL_LIFECYCLE_COMMAND,
            Self::QueryHotForkPluginResourceInventory => {
                QMP_QUERY_HOT_FORK_PLUGIN_RESOURCE_INVENTORY_COMMAND
            }
            Self::QueryHotForkChildRuntime => QMP_QUERY_HOT_FORK_CHILD_RUNTIME_COMMAND,
            Self::HotForkPluginBarrier => QMP_HOT_FORK_PLUGIN_BARRIER_COMMAND,
            Self::HotForkRcuBarrier => QMP_HOT_FORK_RCU_BARRIER_COMMAND,
            Self::HotForkAsyncWorkerBarrier => QMP_HOT_FORK_ASYNC_WORKER_BARRIER_COMMAND,
            Self::HotForkBlockBarrier => QMP_HOT_FORK_BLOCK_BARRIER_COMMAND,
            Self::HotForkSourceGraph => hot_fork::QMP_HOT_FORK_SOURCE_GRAPH_COMMAND,
            Self::QueryHotForkBlockSeal => QMP_QUERY_HOT_FORK_BLOCK_SEAL_COMMAND,
            Self::HotForkBlockSeal => QMP_HOT_FORK_BLOCK_SEAL_COMMAND,
            Self::HotForkDetachedBlockdevAdd => "blockdev-add",
            Self::HotForkTemplate => QMP_HOT_FORK_TEMPLATE_COMMAND,
            Self::HotFork => QMP_HOT_FORK_COMMAND,
            Self::HotForkChildProcess => QMP_HOT_FORK_CHILD_PROCESS_COMMAND,
            Self::HotForkChildProcessContract => QMP_HOT_FORK_CHILD_PROCESS_CONTRACT_COMMAND,
            Self::HotForkChildFiles => QMP_HOT_FORK_CHILD_FILES_COMMAND,
            Self::HotForkPrivateRings => QMP_HOT_FORK_PRIVATE_RINGS_COMMAND,
            Self::HotForkPluginEndpoints => QMP_HOT_FORK_PLUGIN_ENDPOINTS_COMMAND,
            Self::HotForkChildDiagnostics => QMP_HOT_FORK_CHILD_DIAGNOSTICS_COMMAND,
            Self::HotForkChildQmp => QMP_HOT_FORK_CHILD_QMP_COMMAND,
            Self::HotForkChildConsole => QMP_HOT_FORK_CHILD_CONSOLE_COMMAND,
            Self::Quit => QMP_QUIT_COMMAND_NAME,
            Self::GetFd => QMP_GETFD_COMMAND,
            Self::CloseFd => QMP_CLOSEFD_COMMAND,
            Self::AdoptLaunchFdsets => QMP_ADOPT_LAUNCH_FDSETS_COMMAND,
        }
    }
}

/// Successful response for a typed QMP command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmpCommandComplete {
    /// Command that completed successfully.
    pub command: QmpCommandKind,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct QmpCommandReturn {
    pub(super) command: QmpCommandKind,
    pub(super) value: Value,
}
