//! Build progress events, replay ring buffer, and stderr log streaming.
//!
//! Defines [`BuildEvent`] / [`BuildEventKind`] for SSE and ConnectRPC streaming,
//! [`LogBuffer`] for gap-free replay to late joiners, and [`LogTail`] /
//! [`stream_build_stderr`] for O(1)-memory error diagnosis and daemon-retry
//! detection.

use std::collections::VecDeque;
use std::sync::RwLock;

use tokio::io::{AsyncRead, AsyncReadExt};

use super::manager::BuildHandle;

/// Maximum number of events retained in the log replay buffer.
/// Oldest events are dropped when this limit is reached.
const MAX_LOG_EVENTS: usize = 100_000;

/// Maximum bytes a delimiter-less log record may accumulate before being
/// flushed as a single oversized record.
pub(super) const MAX_PENDING_LOG_BYTES: usize = 16 * 1024;

/// Maximum number of builder stderr lines retained for terminal error reports.
pub(super) const MAX_ERROR_LOG_TAIL_LINES: usize = 50;

/// A single progress event for a build.
#[derive(Debug, Clone)]
pub struct BuildEvent {
    /// Monotonically increasing, per-build sequence number. Doubles as the
    /// SSE event id so clients can resume with `Last-Event-ID`.
    pub id: u64,
    /// The event payload.
    pub kind: BuildEventKind,
}

/// The payload of a [`BuildEvent`].
#[derive(Debug, Clone)]
pub enum BuildEventKind {
    /// Build phase transition (`queued` -> `building`).
    Status {
        /// Phase name: `"queued"` or `"building"`.
        phase: String,
        /// Derivation being built.
        drv: String,
    },
    /// One line of builder output (from `nix-store --realise` stderr).
    Log {
        /// The log line, without its trailing newline.
        line: String,
    },
    /// Terminal event: the build finished successfully.
    Complete {
        /// Always `true` (failures are reported as [`Error`](Self::Error)).
        success: bool,
        /// Output store paths of the derivation.
        outputs: Vec<String>,
        /// Wall-clock build duration in seconds.
        duration_secs: u64,
    },
    /// Terminal event: the build failed.
    Error {
        /// Derivation that failed.
        drv: String,
        /// Builder exit code, when the process ran to completion.
        exit_code: Option<i32>,
        /// Last lines of builder output (up to 50) for diagnosis.
        log_tail: String,
    },
    /// The Nix daemon could not be reached; the server is retrying with
    /// exponential backoff.
    DaemonUnavailable {
        /// Current attempt number (1-based).
        attempt: u32,
        /// Total number of attempts that will be made.
        max_attempts: u32,
        /// Human-readable description of the failure.
        message: String,
    },
    /// The server has entered drain mode and is shutting down.
    Drain {
        /// Human-readable drain notice.
        message: String,
    },
}

impl BuildEvent {
    /// Formats the event as an SSE text frame:
    /// `id: N\nevent: type\ndata: ...\n\n`.
    ///
    /// The `data` payload is JSON for structured events and the raw line
    /// for [`BuildEventKind::Log`] / [`BuildEventKind::Drain`].
    pub fn to_sse(&self) -> String {
        let (event_type, data) = match &self.kind {
            BuildEventKind::Status { phase, drv } => (
                "status",
                serde_json::json!({"phase": phase, "drv": drv}).to_string(),
            ),
            BuildEventKind::Log { line } => ("log", line.clone()),
            BuildEventKind::Complete {
                success,
                outputs,
                duration_secs,
            } => (
                "complete",
                serde_json::json!({
                    "success": success,
                    "outputs": outputs,
                    "duration_secs": duration_secs,
                })
                .to_string(),
            ),
            BuildEventKind::Error {
                drv,
                exit_code,
                log_tail,
            } => (
                "error",
                serde_json::json!({
                    "success": false,
                    "drv": drv,
                    "exit_code": exit_code,
                    "log_tail": log_tail,
                })
                .to_string(),
            ),
            BuildEventKind::DaemonUnavailable {
                attempt,
                max_attempts,
                message,
            } => (
                "daemon-unavailable",
                serde_json::json!({
                    "attempt": attempt,
                    "max_attempts": max_attempts,
                    "message": message,
                })
                .to_string(),
            ),
            BuildEventKind::Drain { message } => ("drain", message.clone()),
        };

        format!("id: {}\nevent: {event_type}\ndata: {data}\n\n", self.id)
    }
}

/// Ring buffer for replay of build events to late joiners.
///
/// Caps at `MAX_LOG_EVENTS`; oldest events are dropped when full. Clients
/// that connect (or reconnect) after a build has started read history from
/// here before switching to the live broadcast channel.
pub struct LogBuffer {
    events: RwLock<VecDeque<BuildEvent>>,
}

impl LogBuffer {
    /// Creates an empty buffer.
    pub(super) fn new() -> Self {
        Self {
            events: RwLock::new(VecDeque::with_capacity(1024)),
        }
    }

    /// Appends an event, evicting the oldest entry when at capacity.
    /// A poisoned lock drops the event with a warning instead of panicking.
    pub(super) fn append(&self, event: BuildEvent) {
        let Ok(mut events) = self.events.write() else {
            tracing::warn!("log buffer write lock poisoned, dropping event");
            return;
        };
        if events.len() >= MAX_LOG_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }

    /// Returns all buffered events with `id >= start_id`, in order.
    ///
    /// Uses binary search over the ring buffer's contiguous slices (event
    /// IDs are monotonically increasing). Pass `0` to replay everything
    /// still retained. Returns an empty vector if the lock is poisoned.
    pub fn events_from(&self, start_id: u64) -> Vec<BuildEvent> {
        let Ok(events) = self.events.read() else {
            tracing::warn!("log buffer read lock poisoned, returning empty");
            return Vec::new();
        };
        // Binary search on the contiguous slices since IDs are monotonically increasing.
        let (front, back) = events.as_slices();
        let skip_front = front.partition_point(|e| e.id < start_id);
        if skip_front < front.len() {
            front[skip_front..]
                .iter()
                .chain(back.iter())
                .cloned()
                .collect()
        } else {
            let skip_back = back.partition_point(|e| e.id < start_id);
            back[skip_back..].to_vec()
        }
    }

    /// Returns a snapshot of every buffered event, in order.
    /// Returns an empty vector if the lock is poisoned.
    pub fn all_events(&self) -> Vec<BuildEvent> {
        let Ok(events) = self.events.read() else {
            tracing::warn!("log buffer read lock poisoned, returning empty");
            return Vec::new();
        };
        events.iter().cloned().collect()
    }
}

/// Bounded ring buffer of the last 50 stderr lines plus streaming daemon-error
/// detection so arbitrarily verbose builds use O(1) memory.
#[derive(Default)]
pub(super) struct LogTail {
    pub(super) lines: VecDeque<String>,
    saw_daemon_error: bool,
    saw_no_such_file: bool,
    saw_daemon_socket: bool,
}

impl LogTail {
    pub(super) fn clear(&mut self) {
        self.lines.clear();
        self.saw_daemon_error = false;
        self.saw_no_such_file = false;
        self.saw_daemon_socket = false;
    }

    pub(super) fn push(&mut self, line: String) {
        if line.contains("error connecting to daemon") || line.contains("Connection refused") {
            self.saw_daemon_error = true;
        }
        if line.contains("No such file or directory") {
            self.saw_no_such_file = true;
        }
        if line.contains("daemon-socket") {
            self.saw_daemon_socket = true;
        }
        if self.lines.len() >= MAX_ERROR_LOG_TAIL_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    pub(super) fn is_daemon_error(&self) -> bool {
        self.saw_daemon_error || (self.saw_no_such_file && self.saw_daemon_socket)
    }

    pub(super) fn render(&self) -> String {
        self.lines.iter().cloned().collect::<Vec<_>>().join("\n")
    }
}

/// Records a builder log line both in the bounded in-memory tail (used for
/// error reporting) and as a broadcast [`BuildEventKind::Log`] event.
fn record_log_line(handle: &BuildHandle, log_tail: &mut LogTail, line: String) {
    log_tail.push(line.clone());
    handle.emit(BuildEventKind::Log { line });
}

/// Splits a raw stderr chunk into complete log records.
///
/// Records are delimited by `\n`, `\r`, or `\r\n` — Nix progress output
/// uses bare carriage returns, so newline-only splitting would hide
/// progress until the build exits. Incomplete trailing bytes are kept in
/// `pending` for the next chunk; if `pending` grows past
/// `MAX_PENDING_LOG_BYTES` without a delimiter it is flushed as one
/// oversized record.
pub(super) fn drain_log_records(pending: &mut Vec<u8>, chunk: &[u8]) -> Vec<String> {
    pending.extend_from_slice(chunk);

    let mut records = Vec::new();
    let mut start = 0;
    let mut idx = 0;

    while idx < pending.len() {
        let byte = pending[idx];
        if byte == b'\n' || byte == b'\r' {
            records.push(String::from_utf8_lossy(&pending[start..idx]).into_owned());
            idx += 1;
            if byte == b'\r' && idx < pending.len() && pending[idx] == b'\n' {
                idx += 1;
            }
            start = idx;
        } else {
            idx += 1;
        }
    }

    if start > 0 {
        pending.drain(..start);
    }

    if pending.len() >= MAX_PENDING_LOG_BYTES {
        records.push(String::from_utf8_lossy(pending).into_owned());
        pending.clear();
    }

    records
}

/// Streams the builder's stderr to completion, emitting each record as a
/// log event. Any unterminated tail is flushed as a final record at EOF.
pub(super) async fn stream_build_stderr<R>(
    mut stderr: R,
    handle: &BuildHandle,
    log_tail: &mut LogTail,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut pending = Vec::new();
    let mut buf = [0_u8; 8192];

    loop {
        let read = stderr.read(&mut buf).await?;
        if read == 0 {
            break;
        }

        for line in drain_log_records(&mut pending, &buf[..read]) {
            record_log_line(handle, log_tail, line);
        }
    }

    if !pending.is_empty() {
        record_log_line(
            handle,
            log_tail,
            String::from_utf8_lossy(&pending).into_owned(),
        );
    }

    Ok(())
}
