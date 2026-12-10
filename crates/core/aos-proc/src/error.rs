//! Structured error types returned by [`crate`] subprocess and validation
//! helpers.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

/// Failure returned by bounded subprocess execution, pipe reading, or
/// executable validation.
#[derive(Debug, Error)]
pub enum ProcError {
    /// Spawning the configured subprocess failed.
    #[error("failed to spawn {program}: {source}")]
    Spawn {
        /// Display name of the executable that failed to start.
        program: String,
        /// Underlying OS spawn error.
        #[source]
        source: io::Error,
    },

    /// Waiting on, polling, or performing pipe I/O for a subprocess failed.
    #[error("subprocess I/O error: {0}")]
    Io(#[from] io::Error),

    /// The subprocess exceeded its configured wall-clock timeout.
    #[error("subprocess timed out after {timeout:?}")]
    Timeout {
        /// Configured deadline that elapsed.
        timeout: Duration,
    },

    /// The subprocess was terminated because the caller's cancellation flag
    /// became `true`.
    #[error("subprocess was cancelled")]
    Cancelled,

    /// A captured stream exceeded its byte cap under
    /// [`crate::CapturePolicy::Reject`].
    #[error("subprocess {stream} exceeded the {limit}-byte limit")]
    OutputLimitExceeded {
        /// Stream name (`"stdout"`, `"stderr"`, or `"stream"`).
        stream: &'static str,
        /// Maximum permitted byte count.
        limit: usize,
    },

    /// A required standard stream pipe was missing on the spawned child.
    #[error("subprocess {stream} pipe is unavailable")]
    MissingPipe {
        /// Stream name (`"stdin"`, `"stdout"`, or `"stderr"`).
        stream: &'static str,
    },

    /// A helper thread responsible for pipe I/O panicked.
    #[error("subprocess {worker} worker panicked")]
    WorkerPanicked {
        /// Worker description (`"stdin"`, `"stdout"`, or `"stderr"`).
        worker: &'static str,
    },

    /// A candidate executable failed path, containment, or permission checks.
    #[error("invalid executable {}: {reason}", path.display())]
    InvalidExecutable {
        /// Candidate path that failed validation.
        path: PathBuf,
        /// Human-readable reason for rejection.
        reason: String,
    },

    /// The caller provided an invalid timeout value (such as instant overflow).
    #[error("invalid subprocess timeout: {reason}")]
    InvalidTimeout {
        /// Human-readable description of the timeout error.
        reason: &'static str,
    },
}
