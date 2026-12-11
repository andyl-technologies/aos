//! Killable process supervision for the built-in canonical campaign planner.
//!
//! The authority-bearing daemon never executes the pure planner on its own
//! thread. It starts the packaged `crucible` executable in a hidden worker
//! mode and exchanges one bounded canonical [`PlannerRequest`] over nonblocking
//! pipes under one cancellation/deadline boundary. Cleanup signals the worker's
//! process group and reaps its direct child; a failed finite cleanup wait leaves
//! ownership with the supervisor's reaper and prevents overlapping evaluation.
//! The child returns only an unauthenticated [`PlannerStepProposal`]; measured
//! fuel and planner authority remain parent-owned.
//!
//! The private process frame is:
//!
//! ```text
//! magic[8] = "CRUCPP01"
//! kind[1]  = request(1) | proposal(2) | rejection(3)
//! reserved[3] = 0
//! body_len_be[4]
//! body[body_len]
//! ```

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process_group};
use rustix::time::Timespec;

use crate::supervision::ProcessDeadline;

use crucible_campaign::{
    CampaignCodecError, CanonicalBeamPlanner, CanonicalFrontierPlanner, CanonicalPuctPlanner,
    MAX_PLANNER_COMPONENT_MESSAGE_BYTES, PlannerEngineOutput, PlannerExecutionSupervisor,
    PlannerProposalDisposition, PlannerRequest, PlannerStepProposal, PurePlannerEngine,
    SupervisedPlannerExecution,
};

// crucible-lint: allow rust-allow -- one-shot owner methods remain active for direct subprocess regressions while production supervision uses the bounded persistent worker owner.
#[cfg_attr(not(test), allow(dead_code))]
mod owner;
#[cfg(test)]
mod pipes;

const FRAME_MAGIC: &[u8; 8] = b"CRUCPP01";
const FRAME_HEADER_BYTES: usize = 16;
const REQUEST_KIND: u8 = 1;
const PROPOSAL_KIND: u8 = 2;
const REJECTION_KIND: u8 = 3;
const MAX_REJECTION_BYTES: usize = 4 * 1024;
const MAX_EXECUTABLE_PATH_BYTES: usize = 4_095;
const MIN_EXECUTION_TIMEOUT: Duration = Duration::from_millis(1);
const MAX_EXECUTION_TIMEOUT: Duration = Duration::from_secs(60);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(5);
const PERSISTENT_CLEANUP_WAIT: Duration = Duration::from_secs(1);
const PERSISTENT_CLEANUP_RETRY: Duration = Duration::from_millis(10);
const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_PERSISTENT_WORKER_REQUESTS: usize = 1_000;
const WORKER_PEAK_RSS_PREFIX: &str = "campaign_planner_worker_vm_hwm_kib=";
const CANONICAL_PLANNER_WORKER_PERSISTENT_ENV: &str = "CRUCIBLE_PLANNER_WORKER_PERSISTENT";

/// Hidden argument selecting the one-request canonical planner worker.
pub const CANONICAL_PLANNER_WORKER_ARGUMENT: &str = "__crucible-campaign-planner-worker-v1";
/// Private worker environment switch for fail-closed Linux peak-RSS evidence.
pub const CANONICAL_PLANNER_WORKER_RSS_ENV: &str = "CRUCIBLE_PLANNER_WORKER_REPORT_RSS";

/// Immutable launch contract for one canonical planner worker process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalPlannerProcessConfig {
    executable: PathBuf,
    execution_timeout: Duration,
}

impl CanonicalPlannerProcessConfig {
    /// Builds a bounded exact worker launch contract.
    ///
    /// The executable path must be absolute, free of dot components and NUL,
    /// and at most 4,095 bytes. The executable itself is authenticated before
    /// every launch.
    ///
    /// # Errors
    ///
    /// Returns [`CanonicalPlannerProcessError::InvalidConfiguration`] when the
    /// path or timeout is outside the fixed production profile.
    pub fn new(
        executable: impl Into<PathBuf>,
        execution_timeout: Duration,
    ) -> Result<Self, CanonicalPlannerProcessError> {
        let executable = executable.into();
        if !valid_executable_path(&executable) {
            return Err(CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner executable path is invalid",
            ));
        }
        if !(MIN_EXECUTION_TIMEOUT..=MAX_EXECUTION_TIMEOUT).contains(&execution_timeout) {
            return Err(CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner timeout is outside 1ms..=60s",
            ));
        }
        Ok(Self {
            executable,
            execution_timeout,
        })
    }

    /// Builds a launch contract for the currently running packaged executable.
    ///
    /// # Errors
    ///
    /// Returns [`CanonicalPlannerProcessError`] when the current executable
    /// cannot be resolved or violates the exact launch profile.
    pub fn for_current_executable(
        execution_timeout: Duration,
    ) -> Result<Self, CanonicalPlannerProcessError> {
        let executable = std::env::current_exe()
            .map_err(|source| process_io("resolve-current-executable", source))?;
        Self::new(executable, execution_timeout)
    }

    /// Returns the exact worker executable path.
    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// Returns the finite wall-clock limit for one evaluation.
    #[must_use]
    pub const fn execution_timeout(&self) -> Duration {
        self.execution_timeout
    }
}

/// Sticky cancellation authority for one planner process supervisor.
#[derive(Clone, Debug)]
pub struct CanonicalPlannerProcessCancellation {
    canceled: Arc<AtomicBool>,
}

impl CanonicalPlannerProcessCancellation {
    /// Requests cancellation of the current or every future evaluation.
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }

    /// Returns whether sticky cancellation has been requested.
    #[must_use]
    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }
}

/// Killable supervisor for the built-in canonical frontier planner.
pub struct CanonicalPlannerProcessSupervisor {
    config: CanonicalPlannerProcessConfig,
    canceled: Arc<AtomicBool>,
    worker_owner: Option<PersistentWorkerOwner>,
    worker_pipes: Option<PersistentWorkerPipes>,
    worker_peak_rss_observer: Option<Arc<AtomicU64>>,
}

impl Drop for CanonicalPlannerProcessSupervisor {
    fn drop(&mut self) {
        // Drop pipes before the owner so stdin closes immediately while the
        // owner signals SIGKILL to the worker's process group and reaps it.
        self.worker_pipes = None;
    }
}

impl CanonicalPlannerProcessSupervisor {
    /// Creates one process supervisor and its cloneable cancellation handle.
    #[must_use]
    pub fn new(
        config: CanonicalPlannerProcessConfig,
    ) -> (Self, CanonicalPlannerProcessCancellation) {
        let canceled = Arc::new(AtomicBool::new(false));
        (
            Self {
                config,
                canceled: Arc::clone(&canceled),
                worker_owner: None,
                worker_pipes: None,
                worker_peak_rss_observer: None,
            },
            CanonicalPlannerProcessCancellation { canceled },
        )
    }

    /// Enables a fail-closed peak-RSS observation for every successful worker.
    ///
    /// The observer retains the maximum `VmHWM` reported by the protected
    /// process. Missing or malformed reports reject the proposal.
    #[must_use]
    pub fn with_worker_peak_rss_observer(mut self, observer: Arc<AtomicU64>) -> Self {
        self.worker_peak_rss_observer = Some(observer);
        self
    }

    fn retire_worker(&mut self) -> Result<(), CanonicalPlannerProcessError> {
        self.worker_pipes = None;
        if let Some(owner) = self.worker_owner.as_ref() {
            owner.kill_and_reap()?;
        }
        Ok(())
    }

    fn ensure_persistent_worker(
        &mut self,
        executable_before: &fs::Metadata,
    ) -> Result<(), CanonicalPlannerProcessError> {
        if self.worker_owner.is_none() {
            self.worker_owner = Some(PersistentWorkerOwner::new()?);
        }

        let reusable = if let (Some(owner), Some(pipes)) =
            (self.worker_owner.as_ref(), self.worker_pipes.as_ref())
        {
            pipes.executable_dev == executable_before.dev()
                && pipes.executable_ino == executable_before.ino()
                && pipes.requests_served < MAX_PERSISTENT_WORKER_REQUESTS
                && owner.observe_exit()?.is_none()
        } else {
            false
        };

        if reusable {
            return Ok(());
        }

        if self.worker_pipes.is_some() {
            self.retire_worker()?;
        }

        let mut command = Command::new(&self.config.executable);
        command
            .arg(CANONICAL_PLANNER_WORKER_ARGUMENT)
            .env_clear()
            .env(CANONICAL_PLANNER_WORKER_PERSISTENT_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.worker_peak_rss_observer.is_some() {
            command.env(CANONICAL_PLANNER_WORKER_RSS_ENV, "1");
        }

        let owner = self.worker_owner.as_ref().ok_or(
            CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner owner is unavailable",
            ),
        )?;
        let pipes = owner.spawn_worker(
            &mut command,
            executable_before.dev(),
            executable_before.ino(),
        )?;
        self.worker_pipes = Some(pipes);

        if let Err(error) = revalidate_executable(&self.config.executable, executable_before) {
            self.retire_worker()?;
            return Err(error);
        }
        Ok(())
    }

    fn execute_request(
        &mut self,
        request: &PlannerRequest,
    ) -> Result<PlannerEngineOutput, CanonicalPlannerProcessError> {
        if self.canceled.load(Ordering::Acquire) {
            let _ = self.retire_worker();
            return Err(CanonicalPlannerProcessError::Canceled);
        }
        let executable_before = match authenticated_executable(&self.config.executable) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.retire_worker()?;
                return Err(error);
            }
        };
        let request_bytes = request.canonical_bytes();
        if request_bytes.len() > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
            return Err(CanonicalPlannerProcessError::InvalidRequest(
                "canonical planner request exceeds 64 MiB",
            ));
        }
        let deadline = ProcessDeadline::after(self.config.execution_timeout).ok_or(
            CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner deadline overflow",
            ),
        )?;

        self.ensure_persistent_worker(&executable_before)?;

        let expect_rss = self.worker_peak_rss_observer.is_some();
        let exchange_result = {
            let owner = self.worker_owner.as_ref().ok_or(
                CanonicalPlannerProcessError::InvalidConfiguration(
                    "canonical planner owner is unavailable",
                ),
            )?;
            let pipes = self.worker_pipes.as_mut().ok_or(
                CanonicalPlannerProcessError::InvalidConfiguration(
                    "canonical planner worker pipes are unavailable",
                ),
            )?;
            let mut unwind_guard = owner.arm_unwind_cleanup();
            let result = exchange_persistent(
                owner,
                pipes,
                &request_bytes,
                deadline,
                &self.canceled,
                expect_rss,
            );
            unwind_guard.disarm();
            result
        };

        let (stdout, stderr) = match exchange_result {
            Ok(outputs) => outputs,
            Err(error) => {
                // Cleanup failure takes precedence over an execution error so
                // no subsequent call can overlap an unreaped process group.
                self.retire_worker()?;
                return Err(error);
            }
        };

        let (kind, body) = match parse_frame(&stdout.bytes) {
            Ok(frame) => frame,
            Err(error) => {
                self.retire_worker()?;
                return Err(error);
            }
        };
        match kind {
            PROPOSAL_KIND => {
                let proposal = match PlannerStepProposal::from_canonical_bytes(body) {
                    Ok(proposal) => proposal,
                    Err(error) => {
                        self.retire_worker()?;
                        return Err(error.into());
                    }
                };
                if let Some(observer) = &self.worker_peak_rss_observer {
                    let peak_rss_kib = match parse_worker_peak_rss(&stderr) {
                        Ok(peak_rss_kib) => peak_rss_kib,
                        Err(error) => {
                            self.retire_worker()?;
                            return Err(error);
                        }
                    };
                    observer.fetch_max(peak_rss_kib, Ordering::Release);
                }

                let reached_request_limit = if let Some(pipes) = self.worker_pipes.as_mut() {
                    pipes.requests_served = pipes.requests_served.saturating_add(1);
                    pipes.requests_served >= MAX_PERSISTENT_WORKER_REQUESTS
                } else {
                    false
                };
                if reached_request_limit {
                    self.retire_worker()?;
                }
                Ok(PlannerEngineOutput::new(proposal))
            }
            REJECTION_KIND => {
                self.retire_worker()?;
                Err(CanonicalPlannerProcessError::WorkerRejected(
                    String::from_utf8_lossy(body).into_owned(),
                ))
            }
            _ => {
                self.retire_worker()?;
                Err(CanonicalPlannerProcessError::ProtocolViolation(
                    "canonical planner returned an unexpected frame kind",
                ))
            }
        }
    }

    fn execute_supervised(
        &mut self,
        request: &PlannerRequest,
    ) -> Result<SupervisedPlannerExecution<CampaignCodecError>, CanonicalPlannerProcessError> {
        let scan_fuel = u64::try_from(request.invocation().scan_page().positions().len())
            .ok()
            .and_then(|positions| positions.checked_add(1))
            .ok_or(CanonicalPlannerProcessError::InvalidRequest(
                "canonical planner measured fuel overflow",
            ))?;
        if scan_fuel > request.invocation().budget().fuel() {
            return Err(CanonicalPlannerProcessError::InvalidRequest(
                "canonical planner measured fuel exceeds request budget",
            ));
        }
        let output = self.execute_request(request)?;
        // Meter the returned work by its decoded cardinality, independently of
        // the worker's usage claim. A vector Issue spends one unit per output.
        let output_count = match output.proposal().disposition() {
            PlannerProposalDisposition::Issue {
                branch_requests,
                proposals,
                ..
            } => branch_requests
                .len()
                .checked_add(proposals.len())
                .ok_or(CanonicalPlannerProcessError::InvalidRequest(
                    "canonical planner output count overflow",
                ))?
                .max(1),
            PlannerProposalDisposition::ContinueScan { .. }
            | PlannerProposalDisposition::NoWork => 1,
        };
        let extra_fuel = u64::try_from(output_count - 1).map_err(|_| {
            CanonicalPlannerProcessError::InvalidRequest("canonical planner output count overflow")
        })?;
        let measured_fuel = scan_fuel.checked_add(extra_fuel).ok_or(
            CanonicalPlannerProcessError::InvalidRequest(
                "canonical planner measured fuel overflow",
            ),
        )?;
        if measured_fuel > request.invocation().budget().fuel() {
            return Err(CanonicalPlannerProcessError::InvalidRequest(
                "canonical planner measured fuel exceeds request budget",
            ));
        }
        Ok(SupervisedPlannerExecution::new(Ok(output), measured_fuel))
    }
}

impl PlannerExecutionSupervisor<CanonicalFrontierPlanner> for CanonicalPlannerProcessSupervisor {
    type Error = CanonicalPlannerProcessError;

    fn execute(
        &mut self,
        _engine: &mut CanonicalFrontierPlanner,
        request: &PlannerRequest,
    ) -> Result<SupervisedPlannerExecution<CampaignCodecError>, Self::Error> {
        self.execute_supervised(request)
    }
}

impl PlannerExecutionSupervisor<CanonicalPuctPlanner> for CanonicalPlannerProcessSupervisor {
    type Error = CanonicalPlannerProcessError;

    fn execute(
        &mut self,
        _engine: &mut CanonicalPuctPlanner,
        request: &PlannerRequest,
    ) -> Result<SupervisedPlannerExecution<CampaignCodecError>, Self::Error> {
        self.execute_supervised(request)
    }
}

impl PlannerExecutionSupervisor<CanonicalBeamPlanner> for CanonicalPlannerProcessSupervisor {
    type Error = CanonicalPlannerProcessError;

    fn execute(
        &mut self,
        _engine: &mut CanonicalBeamPlanner,
        request: &PlannerRequest,
    ) -> Result<SupervisedPlannerExecution<CampaignCodecError>, Self::Error> {
        self.execute_supervised(request)
    }
}

/// Failure from canonical planner process configuration or supervision.
#[derive(Debug, thiserror::Error)]
pub enum CanonicalPlannerProcessError {
    /// Static worker configuration is outside the production profile.
    #[error("{0}")]
    InvalidConfiguration(&'static str),
    /// The canonical request cannot be executed within its own budget.
    #[error("{0}")]
    InvalidRequest(&'static str),
    /// Sticky cancellation stopped or rejected the evaluation.
    #[error("canonical planner evaluation was canceled")]
    Canceled,
    /// The exchange deadline expired and direct-child cleanup completed.
    #[error("canonical planner evaluation timed out")]
    TimedOut,
    /// Cleanup did not finish within one second; the owner retains the child
    /// and retries without permitting an overlapping evaluation.
    #[error("canonical planner process cleanup is still pending")]
    CleanupPending,
    /// The worker emitted more than the fixed response limit.
    #[error("canonical planner response exceeds 64 MiB")]
    OutputLimitExceeded,
    /// The worker rejected the request without producing a proposal.
    #[error("canonical planner worker rejected the request: {0}")]
    WorkerRejected(String),
    /// The worker exited unsuccessfully with bounded diagnostics.
    #[error("canonical planner worker failed with status {status:?}: {diagnostic}")]
    WorkerFailed {
        /// Platform exit status code, when available.
        status: Option<i32>,
        /// Bounded lossy UTF-8 diagnostic.
        diagnostic: String,
    },
    /// The worker violated the fixed process protocol.
    #[error("{0}")]
    ProtocolViolation(&'static str),
    /// A canonical request or proposal body was invalid.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// One process, pipe, or cleanup-worker operation failed.
    #[error("canonical planner process {operation} failed: {source}")]
    Io {
        /// Stable operation category.
        operation: &'static str,
        /// Underlying operating-system failure.
        #[source]
        source: io::Error,
    },
}

/// Serves canonical planner process requests over arbitrary byte streams.
///
/// In default one-shot mode, serves exactly one request frame and rejects
/// trailing bytes. When `CRUCIBLE_PLANNER_WORKER_PERSISTENT=1` is set by the
/// supervisor, serves up to `MAX_PERSISTENT_WORKER_REQUESTS` sequential
/// requests until clean EOF or limit completion. The worker owns no planner
/// authority and returns only an unauthenticated proposal or bounded rejection.
/// The parent is responsible for deadline, cancellation, metering, validation,
/// and authentication.
///
/// # Errors
///
/// Returns [`io::Error`] for malformed framing or a failed read or response
/// write. Invalid canonical requests and deterministic planner failures produce
/// a bounded rejection frame.
pub fn serve_canonical_planner_process_once(
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let report_rss = std::env::var_os(CANONICAL_PLANNER_WORKER_RSS_ENV).as_deref()
        == Some(std::ffi::OsStr::new("1"));
    if std::env::var_os(CANONICAL_PLANNER_WORKER_PERSISTENT_ENV).as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        return serve_canonical_planner_process_persistent(
            input,
            output,
            MAX_PERSISTENT_WORKER_REQUESTS,
            report_rss,
        );
    }

    let (kind, request_bytes) = read_frame(&mut input)?;
    if kind != REQUEST_KIND {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner worker expected a request frame",
        ));
    }
    let mut trailing = [0_u8; 1];
    if input.read(&mut trailing)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner worker received trailing input",
        ));
    }
    serve_canonical_planner_request(&request_bytes, &mut output, report_rss)
}

fn serve_canonical_planner_process_persistent(
    mut input: impl Read,
    mut output: impl Write,
    max_requests: usize,
    report_rss: bool,
) -> io::Result<()> {
    for _ in 0..max_requests {
        let Some((kind, request_bytes)) = read_frame_or_eof(&mut input)? else {
            return Ok(());
        };
        if kind != REQUEST_KIND {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "canonical planner worker expected a request frame",
            ));
        }
        serve_canonical_planner_request(&request_bytes, &mut output, report_rss)?;
    }
    Ok(())
}

fn serve_canonical_planner_request(
    request_bytes: &[u8],
    output: &mut impl Write,
    report_rss: bool,
) -> io::Result<()> {
    let request = match PlannerRequest::from_canonical_bytes(request_bytes) {
        Ok(request) => request,
        Err(error) => {
            let rejection = bounded_rejection(&error.to_string());
            return write_frame(output, REJECTION_KIND, rejection.as_bytes());
        }
    };
    let result = if CanonicalFrontierPlanner::supports_descriptor(request.engine())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
    {
        CanonicalFrontierPlanner.plan(&request)
    } else if CanonicalPuctPlanner::supports_descriptor(request.engine())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
    {
        CanonicalPuctPlanner.plan(&request)
    } else if CanonicalBeamPlanner::supports_descriptor(request.engine())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
    {
        CanonicalBeamPlanner.plan(&request)
    } else {
        Err(CampaignCodecError::InvalidValue {
            reason: "canonical planner worker received an unsupported engine",
        })
    };
    match result {
        Ok(result) => {
            // Emit and flush the peak-RSS diagnostic before the stdout frame so
            // a persistent supervisor polling both pipes observes the report on
            // the same wakeup as the proposal frame.
            if report_rss {
                report_worker_peak_rss(io::stderr().lock())?;
            }
            write_frame(output, PROPOSAL_KIND, &result.proposal().canonical_bytes())
        }
        Err(error) => {
            let rejection = bounded_rejection(&error.to_string());
            write_frame(output, REJECTION_KIND, rejection.as_bytes())
        }
    }
}

fn report_worker_peak_rss(mut diagnostic: impl Write) -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let peak_rss_kib = parse_linux_peak_rss(&status)?;
    writeln!(diagnostic, "{WORKER_PEAK_RSS_PREFIX}{peak_rss_kib}")?;
    diagnostic.flush()
}

fn parse_linux_peak_rss(status: &str) -> io::Result<u64> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing worker VmHWM"))?;
    let mut fields = line.split_whitespace();
    let value = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0);
    match (value, fields.next(), fields.next()) {
        (Some(value), Some("kB"), None) => Ok(value),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid worker VmHWM",
        )),
    }
}

fn parse_worker_peak_rss(stderr: &CapturedOutput) -> Result<u64, CanonicalPlannerProcessError> {
    if stderr.overflow {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner worker RSS report exceeded stderr limit",
        ));
    }
    let bytes = std::str::from_utf8(&stderr.bytes).map_err(|_| {
        CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner worker RSS report is not UTF-8",
        )
    })?;
    let value = bytes
        .strip_prefix(WORKER_PEAK_RSS_PREFIX)
        .and_then(|value| value.strip_suffix('\n'))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0);
    value.ok_or(CanonicalPlannerProcessError::ProtocolViolation(
        "canonical planner worker RSS report is missing or invalid",
    ))
}

#[derive(Debug)]
struct CapturedOutput {
    bytes: Vec<u8>,
    overflow: bool,
}

fn authenticated_executable(path: &Path) -> Result<fs::Metadata, CanonicalPlannerProcessError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|source| process_io("stat-canonical-planner-executable", source))?;
    if !metadata.is_file() || metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
        return Err(CanonicalPlannerProcessError::InvalidConfiguration(
            "canonical planner executable is not a protected executable regular file",
        ));
    }
    Ok(metadata)
}

fn revalidate_executable(
    path: &Path,
    original: &fs::Metadata,
) -> Result<(), CanonicalPlannerProcessError> {
    let current = authenticated_executable(path)?;
    if current.dev() != original.dev() || current.ino() != original.ino() {
        return Err(CanonicalPlannerProcessError::InvalidConfiguration(
            "canonical planner executable identity changed during spawn",
        ));
    }
    Ok(())
}

fn valid_executable_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    path.is_absolute()
        && path.file_name().is_some()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
        && !bytes.contains(&0)
        && bytes.len() <= MAX_EXECUTABLE_PATH_BYTES
}

fn write_frame(mut writer: impl Write, kind: u8, body: &[u8]) -> io::Result<()> {
    let body_len = u32::try_from(body.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "canonical planner frame body exceeds u32",
        )
    })?;
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    header[..8].copy_from_slice(FRAME_MAGIC);
    header[8] = kind;
    header[12..16].copy_from_slice(&body_len.to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(body)?;
    writer.flush()
}

fn read_frame(mut reader: impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    reader.read_exact(&mut header)?;
    if &header[..8] != FRAME_MAGIC || header[9..12] != [0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame header is invalid",
        ));
    }
    let length = u32::from_be_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid frame length"))?,
    ) as usize;
    if length > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame body exceeds 64 MiB",
        ));
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok((header[8], body))
}

fn parse_frame(bytes: &[u8]) -> Result<(u8, &[u8]), CanonicalPlannerProcessError> {
    if bytes.len() < FRAME_HEADER_BYTES || &bytes[..8] != FRAME_MAGIC || bytes[9..12] != [0, 0, 0] {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner response header is invalid",
        ));
    }
    let length = u32::from_be_bytes(bytes[12..16].try_into().map_err(|_| {
        CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner response length is invalid",
        )
    })?) as usize;
    if length > MAX_PLANNER_COMPONENT_MESSAGE_BYTES
        || bytes.len() != FRAME_HEADER_BYTES.saturating_add(length)
    {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner response body length is invalid",
        ));
    }
    if bytes[8] == REJECTION_KIND && length > MAX_REJECTION_BYTES {
        return Err(CanonicalPlannerProcessError::ProtocolViolation(
            "canonical planner rejection exceeds 4 KiB",
        ));
    }
    Ok((bytes[8], &bytes[FRAME_HEADER_BYTES..]))
}

fn bounded_rejection(error: &str) -> String {
    let mut end = error.len().min(MAX_REJECTION_BYTES);
    while !error.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    error[..end].to_owned()
}

fn worker_failed(status: ExitStatus, stderr: CapturedOutput) -> CanonicalPlannerProcessError {
    let mut diagnostic = String::from_utf8_lossy(&stderr.bytes).into_owned();
    if stderr.overflow {
        diagnostic.push_str(" [truncated]");
    }
    CanonicalPlannerProcessError::WorkerFailed {
        status: status.code(),
        diagnostic,
    }
}

fn process_io(operation: &'static str, source: io::Error) -> CanonicalPlannerProcessError {
    CanonicalPlannerProcessError::Io { operation, source }
}

fn read_frame_or_eof(reader: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    let mut filled = 0;
    while filled < FRAME_HEADER_BYTES {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "canonical planner frame header was truncated",
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if &header[..8] != FRAME_MAGIC || header[9..12] != [0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame header is invalid",
        ));
    }
    let length = u32::from_be_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid frame length"))?,
    ) as usize;
    if length > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical planner frame body exceeds 64 MiB",
        ));
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some((header[8], body)))
}

#[derive(Default)]
struct PersistentWorkerState {
    child: Option<Child>,
    reap_requested: bool,
    closed: bool,
}

#[derive(Default)]
struct PersistentWorkerShared {
    state: Mutex<PersistentWorkerState>,
    changed: Condvar,
}

struct PersistentWorkerPipes {
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    executable_dev: u64,
    executable_ino: u64,
    requests_served: usize,
}

struct PersistentWorkerOwner {
    shared: Arc<PersistentWorkerShared>,
}

struct UnwindCleanupGuard<'a> {
    shared: &'a PersistentWorkerShared,
    armed: bool,
}

impl UnwindCleanupGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnwindCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.reap_requested = true;
            self.shared.changed.notify_all();
        }
    }
}

impl PersistentWorkerOwner {
    fn new() -> Result<Self, CanonicalPlannerProcessError> {
        let shared = Arc::new(PersistentWorkerShared::default());
        let worker = Arc::clone(&shared);
        thread::Builder::new()
            .name(String::from("crucible-planner-reaper"))
            .spawn(move || persistent_reap_loop(worker))
            .map_err(|source| process_io("spawn-canonical-planner-reaper", source))?;
        Ok(Self { shared })
    }

    fn arm_unwind_cleanup(&self) -> UnwindCleanupGuard<'_> {
        UnwindCleanupGuard {
            shared: &self.shared,
            armed: true,
        }
    }

    fn spawn_worker(
        &self,
        command: &mut Command,
        executable_dev: u64,
        executable_ino: u64,
    ) -> Result<PersistentWorkerPipes, CanonicalPlannerProcessError> {
        let mut state = self.shared.state.lock().map_err(|_| {
            CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner owner is poisoned",
            )
        })?;
        if state.child.is_some() || state.closed {
            return Err(CanonicalPlannerProcessError::CleanupPending);
        }
        let mut child = command
            .process_group(0)
            .spawn()
            .map_err(|source| process_io("spawn-canonical-planner", source))?;
        let pipes = match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
            (Some(stdin), Some(stdout), Some(stderr)) => (stdin, stdout, stderr),
            _ => {
                state.child = Some(child);
                state.reap_requested = true;
                self.shared.changed.notify_all();
                drop(state);
                self.wait_reaped()?;
                return Err(CanonicalPlannerProcessError::InvalidConfiguration(
                    "canonical planner child pipe is unavailable",
                ));
            }
        };
        let (stdin, stdout, stderr) = pipes;
        let setup_result = set_nonblocking(&stdin)
            .and_then(|()| set_nonblocking(&stdout))
            .and_then(|()| set_nonblocking(&stderr));
        state.child = Some(child);
        if let Err(error) = setup_result {
            drop((stdin, stdout, stderr));
            state.reap_requested = true;
            self.shared.changed.notify_all();
            drop(state);
            self.wait_reaped()?;
            return Err(error);
        }
        Ok(PersistentWorkerPipes {
            stdin,
            stdout,
            stderr,
            executable_dev,
            executable_ino,
            requests_served: 0,
        })
    }

    fn observe_exit(&self) -> Result<Option<ExitStatus>, CanonicalPlannerProcessError> {
        let state = self.shared.state.lock().map_err(|_| {
            CanonicalPlannerProcessError::InvalidConfiguration(
                "canonical planner owner is poisoned",
            )
        })?;
        let Some(child) = state.child.as_ref() else {
            return Ok(None);
        };
        owner::observe_exit(child).map_err(|source| process_io("poll-canonical-planner", source))
    }

    fn kill_and_reap(&self) -> Result<(), CanonicalPlannerProcessError> {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state.child.is_none() {
                return Ok(());
            }
            state.reap_requested = true;
            self.shared.changed.notify_all();
        }
        self.wait_reaped()
    }

    fn wait_reaped(&self) -> Result<(), CanonicalPlannerProcessError> {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(state, PERSISTENT_CLEANUP_WAIT, |state| {
                state.child.is_some()
            })
            .unwrap_or_else(|error| error.into_inner());
        if state.child.is_some() {
            Err(CanonicalPlannerProcessError::CleanupPending)
        } else {
            Ok(())
        }
    }
}

impl Drop for PersistentWorkerOwner {
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        state.reap_requested = true;
        self.shared.changed.notify_all();
        let (_state, _) = self
            .shared
            .changed
            .wait_timeout_while(state, PERSISTENT_CLEANUP_WAIT, |state| {
                state.child.is_some()
            })
            .unwrap_or_else(|error| error.into_inner());
    }
}

fn persistent_reap_loop(shared: Arc<PersistentWorkerShared>) {
    let mut state = shared
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    loop {
        if !state.reap_requested && !state.closed {
            state = shared
                .changed
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
            continue;
        }
        let completed = match state.child.as_mut() {
            None => true,
            Some(child) => reap_process_group_once(child),
        };
        if completed {
            state.child = None;
            state.reap_requested = false;
            shared.changed.notify_all();
            if state.closed {
                return;
            }
        } else {
            let (next, _) = shared
                .changed
                .wait_timeout(state, PERSISTENT_CLEANUP_RETRY)
                .unwrap_or_else(|error| error.into_inner());
            state = next;
        }
    }
}

fn reap_process_group_once(child: &mut Child) -> bool {
    let Some(pid) = Pid::from_raw(child.id() as i32) else {
        return false;
    };
    // Keep the process-group leader waitable until after SIGKILL so a recycled
    // PID cannot identify an unrelated process group.
    match kill_process_group(pid, Signal::KILL) {
        Ok(()) | Err(Errno::SRCH) => {}
        Err(_) => return false,
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

fn set_nonblocking(fd: &impl AsFd) -> Result<(), CanonicalPlannerProcessError> {
    fcntl_getfl(fd)
        .and_then(|flags| fcntl_setfl(fd, flags | OFlags::NONBLOCK))
        .map_err(|source| process_io("configure-canonical-planner-pipe", source.into()))
}

fn check_persistent_boundary(
    deadline: ProcessDeadline,
    canceled: &AtomicBool,
) -> Result<(), CanonicalPlannerProcessError> {
    if canceled.load(Ordering::Acquire) {
        return Err(CanonicalPlannerProcessError::Canceled);
    }
    if deadline.expired() {
        return Err(CanonicalPlannerProcessError::TimedOut);
    }
    Ok(())
}

fn retryable_pipe_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

struct PersistentStderrCapture {
    output: CapturedOutput,
    maximum: usize,
    eof: bool,
}

impl PersistentStderrCapture {
    fn new(maximum: usize) -> Self {
        Self {
            output: CapturedOutput {
                bytes: Vec::with_capacity(maximum.min(4 * 1024)),
                overflow: false,
            },
            maximum,
            eof: false,
        }
    }

    fn read_once(&mut self, reader: &mut impl Read) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut buffer = [0_u8; 4 * 1024];
        match reader.read(&mut buffer) {
            Ok(0) => {
                self.eof = true;
                Ok(true)
            }
            Ok(count) => {
                let retained = count.min(self.maximum.saturating_sub(self.output.bytes.len()));
                self.output.bytes.extend_from_slice(&buffer[..retained]);
                self.output.overflow |= retained != count;
                Ok(true)
            }
            Err(error) if retryable_pipe_io(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

fn exchange_persistent(
    owner: &PersistentWorkerOwner,
    pipes: &mut PersistentWorkerPipes,
    request: &[u8],
    deadline: ProcessDeadline,
    canceled: &AtomicBool,
    expect_rss: bool,
) -> Result<(CapturedOutput, CapturedOutput), CanonicalPlannerProcessError> {
    let mut request_frame = Vec::with_capacity(FRAME_HEADER_BYTES + request.len());
    write_frame(&mut request_frame, REQUEST_KIND, request)
        .map_err(|source| process_io("frame-canonical-planner-request", source))?;

    let max_response_bytes = FRAME_HEADER_BYTES + MAX_PLANNER_COMPONENT_MESSAGE_BYTES;
    let mut written = 0;
    let mut write_broken_pipe = false;
    let mut stdout_bytes = Vec::with_capacity(4 * 1024);
    let mut stdout_eof = false;
    let mut expected_len: Option<usize> = None;
    let mut frame_kind: Option<u8> = None;
    let mut diagnostic = PersistentStderrCapture::new(MAX_STDERR_BYTES);
    let mut status: Option<ExitStatus> = None;
    let mut read_buf = [0_u8; 16 * 1024];

    loop {
        check_persistent_boundary(deadline, canceled)?;
        let mut progressed = false;

        if written < request_frame.len() && !write_broken_pipe {
            match pipes.stdin.write(&request_frame[written..]) {
                Ok(0) => {
                    return Err(process_io(
                        "write-canonical-planner-request",
                        io::ErrorKind::WriteZero.into(),
                    ));
                }
                Ok(count) => {
                    written += count;
                    progressed = true;
                }
                Err(error) if retryable_pipe_io(&error) => {}
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    write_broken_pipe = true;
                    progressed = true;
                }
                Err(source) => return Err(process_io("write-canonical-planner-request", source)),
            }
        }

        if !stdout_eof {
            match pipes.stdout.read(&mut read_buf) {
                Ok(0) => {
                    stdout_eof = true;
                    progressed = true;
                }
                Ok(count) => {
                    progressed = true;
                    if stdout_bytes.len().saturating_add(count) > max_response_bytes {
                        return Err(CanonicalPlannerProcessError::OutputLimitExceeded);
                    }
                    stdout_bytes.extend_from_slice(&read_buf[..count]);
                    if expected_len.is_none() && stdout_bytes.len() >= FRAME_HEADER_BYTES {
                        if &stdout_bytes[..8] != FRAME_MAGIC || stdout_bytes[9..12] != [0, 0, 0] {
                            return Err(CanonicalPlannerProcessError::ProtocolViolation(
                                "canonical planner response header is invalid",
                            ));
                        }
                        let kind = stdout_bytes[8];
                        let body_len =
                            u32::from_be_bytes(stdout_bytes[12..16].try_into().map_err(|_| {
                                CanonicalPlannerProcessError::ProtocolViolation(
                                    "canonical planner response length is invalid",
                                )
                            })?) as usize;
                        if body_len > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
                            return Err(CanonicalPlannerProcessError::ProtocolViolation(
                                "canonical planner response body length is invalid",
                            ));
                        }
                        if kind == REJECTION_KIND && body_len > MAX_REJECTION_BYTES {
                            return Err(CanonicalPlannerProcessError::ProtocolViolation(
                                "canonical planner rejection exceeds 4 KiB",
                            ));
                        }
                        expected_len = Some(FRAME_HEADER_BYTES.saturating_add(body_len));
                        frame_kind = Some(kind);
                    }
                    if let Some(expected) = expected_len
                        && stdout_bytes.len() > expected
                    {
                        return Err(CanonicalPlannerProcessError::ProtocolViolation(
                            "canonical planner response body length is invalid",
                        ));
                    }
                }
                Err(error) if retryable_pipe_io(&error) => {}
                Err(source) => return Err(process_io("read-canonical-planner-response", source)),
            }
        }

        progressed |= diagnostic
            .read_once(&mut pipes.stderr)
            .map_err(|source| process_io("read-canonical-planner-stderr", source))?;

        let frame_complete = written == request_frame.len()
            && expected_len.is_some_and(|expected| stdout_bytes.len() == expected);
        let rss_complete = !expect_rss
            || frame_kind != Some(PROPOSAL_KIND)
            || diagnostic.output.bytes.contains(&b'\n')
            || diagnostic.eof
            || diagnostic.output.overflow;
        if frame_complete && rss_complete {
            return Ok((
                CapturedOutput {
                    bytes: stdout_bytes,
                    overflow: false,
                },
                diagnostic.output,
            ));
        }

        if stdout_eof || write_broken_pipe {
            if status.is_none() {
                status = owner.observe_exit()?;
            }
            if let Some(exit_status) = status
                && diagnostic.eof
            {
                if !exit_status.success() {
                    return Err(worker_failed(exit_status, diagnostic.output));
                }
                return Err(CanonicalPlannerProcessError::ProtocolViolation(
                    "canonical planner response header is invalid",
                ));
            }
        }

        if !progressed {
            let need_stdin = written < request_frame.len() && !write_broken_pipe;
            let need_stdout =
                !stdout_eof && !expected_len.is_some_and(|expected| stdout_bytes.len() == expected);
            let need_stderr = !diagnostic.eof;
            wait_for_persistent_pipe_activity(
                need_stdin.then_some(&pipes.stdin),
                need_stdout.then_some(&pipes.stdout),
                need_stderr.then_some(&pipes.stderr),
                deadline,
            )?;
        }
    }
}

fn wait_for_persistent_pipe_activity(
    stdin: Option<&std::process::ChildStdin>,
    stdout: Option<&std::process::ChildStdout>,
    stderr: Option<&std::process::ChildStderr>,
    deadline: ProcessDeadline,
) -> Result<(), CanonicalPlannerProcessError> {
    let wait = CHILD_POLL_INTERVAL.min(deadline.remaining());
    if wait.is_zero() {
        return Ok(());
    }
    let mut descriptors = Vec::with_capacity(3);
    if let Some(pipe) = stdin {
        descriptors.push(PollFd::new(pipe, PollFlags::OUT));
    }
    if let Some(pipe) = stdout {
        descriptors.push(PollFd::new(pipe, PollFlags::IN));
    }
    if let Some(pipe) = stderr {
        descriptors.push(PollFd::new(pipe, PollFlags::IN));
    }
    if descriptors.is_empty() {
        deadline.pause(Duration::from_millis(1).min(wait));
        return Ok(());
    }
    let timeout = Timespec::try_from(wait).map_err(|source| {
        process_io(
            "poll-canonical-planner-pipes",
            io::Error::new(io::ErrorKind::InvalidInput, source),
        )
    })?;
    match poll(&mut descriptors, Some(&timeout)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(source) => Err(process_io("poll-canonical-planner-pipes", source.into())),
    }
}

#[cfg(test)]
mod tests;
