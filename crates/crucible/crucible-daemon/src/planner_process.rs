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
use std::io;
#[cfg(test)]
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::Duration;

use crate::supervision::ProcessDeadline;

use crucible_campaign::{
    CampaignCodecError, CanonicalBeamPlanner, CanonicalFrontierPlanner, CanonicalPuctPlanner,
    MAX_PLANNER_COMPONENT_MESSAGE_BYTES, PlannerEngineOutput, PlannerExecutionSupervisor,
    PlannerProposalDisposition, PlannerRequest, PlannerStepProposal, SupervisedPlannerExecution,
};

// crucible-lint: allow rust-allow -- one-shot owner methods remain active for direct subprocess regressions while production supervision uses the bounded persistent worker owner.
#[cfg_attr(not(test), allow(dead_code))]
mod owner;
mod persistent_worker;
#[cfg(test)]
mod pipes;
mod protocol;
#[cfg(test)]
mod tests;

pub use protocol::serve_canonical_planner_process_once;

use persistent_worker::{PersistentWorkerOwner, PersistentWorkerPipes, exchange_persistent};
#[cfg(test)]
use protocol::{
    CapturedOutput, parse_linux_peak_rss, read_frame, read_frame_or_eof,
    serve_canonical_planner_process_persistent, write_frame,
};
use protocol::{
    authenticated_executable, parse_frame, parse_worker_peak_rss, process_io,
    revalidate_executable, valid_executable_path,
};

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
