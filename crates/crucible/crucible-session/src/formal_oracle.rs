//! Unified `crucible.formal-oracle.v2` (and `v1`) sidecar client, hook trait,
//! and session trace buffer.
//!
//! This module manages external Lean 4 formal oracle processes (`crucible-model
//! serve <model>` or standalone workload oracles such as `spatial-pacing-oracle
//! serve`) over `stdin`/`stdout`. Both newline-delimited JSON (`ndjson`) and
//! binary length-prefixed framing (`binary_v1`: 4-byte big-endian length prefix
//! followed by UTF-8 JSON bytes) are supported, including in-band upgrade
//! during the `hello` handshake and automatic graceful fallback to
//! `crucible.formal-oracle.v1` when speaking to an older `v1` oracle binary.
//!
//! # Wire Protocol (`crucible.formal-oracle.v2`)
//!
//! ```json
//! {"op":"hello","protocol":"crucible.formal-oracle.v2","encoding":"binary_v1"}
//! {"op":"reset","config":{}}
//! {"op":"step_batch","events":[{"kind":"net_frame_observed","virtual_time_ticks":1000,"src_node":"sat-tx","dst_node":"ground-rx","link_id":"sat-ground-segment","priority":0,"seq":1,"bytes":256,"action":"tx","payload_prefix_hex":""}],"continue_on_error":false}
//! {"op":"checkpoint","checkpoint_id":"anchor-0"}
//! {"op":"score_choices","choices":[{"decision_kind":"fault_injection","binding_or_node":"sat-ground-segment","candidate_value":"drop_50pct"}]}
//! {"op":"restore","checkpoint_id":"anchor-0"}
//! {"op":"drop_checkpoint","checkpoint_id":"anchor-0"}
//! {"op":"query"}
//! ```
//!
//! # Fail-Closed Invariant
//!
//! Infrastructure failures (process spawn failure, unexpected exit, timeout,
//! truncated frame, malformed JSON, protocol mismatch, or unsatisfied channel
//! capability requirements) always return `Err(FormalOracleError::...)` and are
//! never silently ignored or fabricated into model violations.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crucible_engine::{
    AdversarialSeed, ChoiceCandidate, ContentHash, FORMAL_ORACLE_PROTOCOL_V1,
    FORMAL_ORACLE_PROTOCOL_V2, FailureSignature, FormalEventSink, FormalTraceCapabilityError,
    FormalTraceEvent, LeanWorkloadViolation, OracleEncoding, OracleGuidance,
    OracleHelloCapabilities, OracleProtocolVersion, SuggestedChoice, TraceChannelMask, TraceConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

/// Default per-request I/O timeout for external formal oracle RPC calls.
pub const DEFAULT_ORACLE_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum single length-prefixed JSON frame accepted from an oracle (64 MiB).
pub const MAX_ORACLE_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Maximum stderr bytes retained per sidecar process for crash diagnostics.
const MAX_CAPTURED_STDERR_BYTES: usize = 16 * 1024;

/// Enforcement mode governing how [`crate::SessionActor`] reacts to a formal
/// oracle invariant violation.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalOracleMode {
    /// Record violations without halting simulation execution.
    #[default]
    Observe,
    /// Halt immediately at the violating quantum boundary with
    /// [`crate::PauseReason::OracleViolation`] (zero quantum slip) so time-travel
    /// debugging (`reverse-step`, `goto`, inspection) remains operational.
    Break,
    /// Abort the run immediately with a terminal failed outcome that mints a
    /// deterministic [`LeanWorkloadViolation`] finding signature.
    FailClosed,
}

impl FormalOracleMode {
    /// Parses a mode name in `kebab-case` or `snake_case`.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "observe" => Some(Self::Observe),
            "break" => Some(Self::Break),
            "fail-closed" | "fail_closed" => Some(Self::FailClosed),
            _ => None,
        }
    }

    /// Returns the canonical `kebab-case` mode label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Break => "break",
            Self::FailClosed => "fail-closed",
        }
    }
}

impl fmt::Display for FormalOracleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown [`FormalOracleMode`] string.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("unknown formal oracle mode `{input}` (expected observe, break, or fail-closed)")]
pub struct ParseFormalOracleModeError {
    /// Unrecognized input string.
    pub input: String,
}

impl FromStr for FormalOracleMode {
    type Err = ParseFormalOracleModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s).ok_or_else(|| ParseFormalOracleModeError {
            input: s.to_owned(),
        })
    }
}

/// Structured model invariant violation reported by an attached formal oracle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalOracleViolation {
    /// Stable identifier advertised by the oracle during `hello`.
    pub oracle_id: String,
    /// Content digest advertised by the oracle during `hello`.
    pub oracle_digest: String,
    /// Zero-slip scheduler quantum index at which the violation occurred.
    pub quantum_index: u64,
    /// Oracle step index within the trace stream at which the violation fired.
    pub step_index: u64,
    /// Formal model or state machine name reporting the violation.
    pub machine: String,
    /// Name of the violated invariant.
    pub invariant: String,
    /// Name of the failed guard or refusal reason tag.
    pub failed_guard: String,
    /// Human- or machine-readable explanation returned by the oracle.
    pub reason: String,
    /// Optional causal event sequence numbers implicated by the violation.
    #[serde(default)]
    pub causal_event_seqs: Vec<u64>,
    /// Post-step oracle state snapshot reported alongside the refusal.
    #[serde(default)]
    pub state: Value,
}

impl FormalOracleViolation {
    /// Converts this live violation into a pure engine [`LeanWorkloadViolation`]
    /// record suitable for failure-signature construction.
    #[must_use]
    pub fn to_lean_workload_violation(&self) -> LeanWorkloadViolation {
        LeanWorkloadViolation::new(
            self.oracle_id.clone(),
            self.oracle_digest.clone(),
            self.invariant.clone(),
            self.failed_guard.clone(),
        )
    }

    /// Mints a deterministic [`FailureSignature`] for this violation bound to
    /// `coverage_fingerprint`.
    #[must_use]
    pub fn to_failure_signature(&self, coverage_fingerprint: ContentHash) -> FailureSignature {
        let causal_suffix = if self.causal_event_seqs.is_empty() {
            None
        } else {
            let joined = self
                .causal_event_seqs
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            Some(format!(
                "machine={};quantum={};step={};seqs={joined}",
                self.machine, self.quantum_index, self.step_index
            ))
        };
        FailureSignature::from_lean_workload_violation(
            &self.to_lean_workload_violation(),
            coverage_fingerprint,
            causal_suffix.as_deref(),
        )
    }

    /// Returns a compact, deterministic label recorded in terminal
    /// [`crate::Outcome::Failed`] violation lists.
    #[must_use]
    pub fn canonical_label(&self) -> String {
        format!(
            "formal-oracle:{}:{}:{}@q{}",
            self.oracle_id, self.invariant, self.failed_guard, self.quantum_index
        )
    }

    /// Serializes this violation to compact JSON bytes for control-plane wire
    /// transport.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::InvalidJson`] if serialization fails.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, FormalOracleError> {
        serde_json::to_vec(self).map_err(|error| FormalOracleError::InvalidJson {
            detail: error.to_string(),
        })
    }

    /// Deserializes a violation from compact JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::InvalidJson`] if the payload is malformed.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, FormalOracleError> {
        serde_json::from_slice(bytes).map_err(|error| FormalOracleError::InvalidJson {
            detail: error.to_string(),
        })
    }
}

/// Result of submitting one event or quantum batch to a formal oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OracleStepVerdict {
    /// Every submitted event satisfied the formal model's guards and invariants.
    Accepted {
        /// Latest oracle step index after applying the event or batch.
        step_index: u64,
        /// Post-step oracle state snapshot.
        state: Value,
        /// Optional Lean search guidance emitted alongside the accepted step.
        ///
        /// Always `None` for models that do not advertise or emit guidance.
        guidance: Option<OracleGuidance>,
    },
    /// The formal model rejected a transition with a concrete invariant violation.
    Violation(FormalOracleViolation),
}

impl OracleStepVerdict {
    /// Returns `true` when the oracle accepted all submitted events.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }

    /// Returns the optional search guidance emitted for an accepted step.
    #[must_use]
    pub const fn guidance(&self) -> Option<&OracleGuidance> {
        match self {
            Self::Accepted { guidance, .. } => guidance.as_ref(),
            Self::Violation(_) => None,
        }
    }

    /// Returns the structured violation when the oracle rejected a step.
    #[must_use]
    pub const fn violation(&self) -> Option<&FormalOracleViolation> {
        match self {
            Self::Accepted { .. } => None,
            Self::Violation(violation) => Some(violation),
        }
    }
}

/// Fail-closed infrastructure and protocol errors from an external formal oracle.
///
/// Oracle process crashes, timeouts, truncated frames, malformed JSON, and
/// capability mismatches always surface through this error type and are never
/// downgraded into `OracleStepVerdict::Violation` or silently ignored.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum FormalOracleError {
    /// Spawning the oracle executable failed.
    #[error("failed to spawn formal oracle `{program}`: {detail}")]
    SpawnFailed {
        /// Executable path or program name.
        program: String,
        /// OS error detail.
        detail: String,
    },
    /// Pipe I/O failed while writing a request or reading a response.
    #[error("formal oracle I/O error during {operation}: {detail}")]
    Io {
        /// Logical protocol operation in progress.
        operation: &'static str,
        /// Underlying I/O error detail.
        detail: String,
    },
    /// The oracle violated the `crucible.formal-oracle.v1` protocol contract.
    #[error("formal oracle protocol mismatch: {detail}")]
    ProtocolMismatch {
        /// Specific protocol contract violation.
        detail: String,
    },
    /// The oracle returned invalid UTF-8 or malformed JSON.
    #[error("formal oracle returned invalid JSON: {detail}")]
    InvalidJson {
        /// Parse or encoding failure detail.
        detail: String,
    },
    /// The oracle failed to reply within the configured timeout.
    #[error("formal oracle timed out after {timeout_ms}ms during {operation}")]
    Timeout {
        /// Logical protocol operation that timed out.
        operation: &'static str,
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },
    /// The oracle process exited unexpectedly before replying.
    #[error("formal oracle process exited unexpectedly (code={code:?}): {detail}")]
    ProcessExited {
        /// Process exit code, or `None` if terminated by signal.
        code: Option<i32>,
        /// Captured stderr or termination detail.
        detail: String,
    },
    /// The host's active [`TraceConfig`] does not satisfy the oracle's declared
    /// required channels or payload prefix minimums.
    #[error("formal oracle capability check failed: {0}")]
    CapabilityMismatch(#[from] FormalTraceCapabilityError),
}

/// Receipt returned by a `crucible.formal-oracle.v2` `checkpoint` RPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleCheckpointReceipt {
    /// Stable identifier under which the immutable snapshot is retained.
    pub checkpoint_id: String,
    /// Domain-separated 64-character hex BLAKE3 digest of the captured model state.
    pub state_digest: String,
    /// Accepted oracle step count at the captured checkpoint boundary.
    pub step_count: u64,
}

/// Receipt returned by a `crucible.formal-oracle.v2` `restore` RPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleRestoreReceipt {
    /// Identifier of the restored checkpoint snapshot.
    pub checkpoint_id: String,
    /// Accepted oracle step count restored from the checkpoint.
    pub step_count: u64,
    /// Restored oracle state snapshot rendered as JSON.
    pub state: Value,
}

/// Spawn and handshake options for [`FormalOracleClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalOracleSpawnConfig {
    /// Path or name of the oracle executable.
    pub program: OsString,
    /// Arguments passed to the executable (for example `["serve", "node-contract"]`).
    pub args: Vec<OsString>,
    /// Wire framing active before the `hello` handshake completes.
    pub initial_encoding: OracleEncoding,
    /// Wire framing requested during `hello` and used for all post-handshake RPCs.
    pub requested_encoding: OracleEncoding,
    /// Preferred wire protocol version (`V2` by default, with automatic
    /// fallback to `V1` when connecting to an older `v1`-only oracle binary).
    pub preferred_protocol: OracleProtocolVersion,
    /// Enforcement mode reported through [`FormalOracleHook::mode`].
    pub mode: FormalOracleMode,
    /// Per-request I/O timeout.
    pub io_timeout: Duration,
    /// Optional host [`TraceConfig`] validated fail-closed immediately after `hello`.
    pub trace_config: Option<TraceConfig>,
}

impl FormalOracleSpawnConfig {
    /// Creates a spawn configuration starting in NDJSON framing and requesting
    /// `requested_encoding` during `hello`.
    #[must_use]
    pub fn new(
        program: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            initial_encoding: OracleEncoding::Ndjson,
            requested_encoding: OracleEncoding::Ndjson,
            preferred_protocol: OracleProtocolVersion::V2,
            mode: FormalOracleMode::Observe,
            io_timeout: DEFAULT_ORACLE_IO_TIMEOUT,
            trace_config: None,
        }
    }

    /// Sets the framing used before the `hello` handshake.
    #[must_use]
    pub const fn with_initial_encoding(mut self, encoding: OracleEncoding) -> Self {
        self.initial_encoding = encoding;
        self
    }

    /// Sets the framing negotiated via `hello` for post-handshake traffic.
    #[must_use]
    pub const fn with_requested_encoding(mut self, encoding: OracleEncoding) -> Self {
        self.requested_encoding = encoding;
        self
    }

    /// Sets the preferred wire protocol version requested during `hello`.
    #[must_use]
    pub const fn with_preferred_protocol(mut self, protocol: OracleProtocolVersion) -> Self {
        self.preferred_protocol = protocol;
        self
    }

    /// Sets the session enforcement mode for this oracle client.
    #[must_use]
    pub const fn with_mode(mut self, mode: FormalOracleMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the per-request I/O timeout.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Configures a [`TraceConfig`] to validate fail-closed immediately after
    /// the `hello` handshake.
    #[must_use]
    pub const fn with_trace_config(mut self, config: TraceConfig) -> Self {
        self.trace_config = Some(config);
        self
    }
}

/// Request sent to the stdout reader thread to read one exact wire frame.
struct ReadFrameRequest {
    encoding: OracleEncoding,
    reply: SyncSender<Result<Option<Vec<u8>>, io::Error>>,
}

/// Live client speaking `crucible.formal-oracle.v2` (with automatic `v1`
/// fallback) to an external oracle process.
pub struct FormalOracleClient {
    child: Child,
    stdin: Option<ChildStdin>,
    reader_tx: Option<SyncSender<ReadFrameRequest>>,
    reader_thread: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    stderr_thread: Option<JoinHandle<()>>,
    encoding: OracleEncoding,
    protocol_version: OracleProtocolVersion,
    supports_checkpoints: bool,
    supports_score_choices: bool,
    advertised_ops: Vec<String>,
    mode: FormalOracleMode,
    io_timeout: Duration,
    model_name: String,
    capabilities: OracleHelloCapabilities,
    last_step_index: u64,
}

impl fmt::Debug for FormalOracleClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormalOracleClient")
            .field("oracle_id", &self.capabilities.oracle_id)
            .field("oracle_digest", &self.capabilities.oracle_digest)
            .field("model_name", &self.model_name)
            .field("protocol_version", &self.protocol_version)
            .field("supports_checkpoints", &self.supports_checkpoints)
            .field("supports_score_choices", &self.supports_score_choices)
            .field("encoding", &self.encoding)
            .field("mode", &self.mode)
            .field("last_step_index", &self.last_step_index)
            .finish_non_exhaustive()
    }
}

impl FormalOracleClient {
    /// Spawns an external oracle process, completes the `hello` handshake,
    /// negotiates framing, and optionally validates `config.trace_config`.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] if spawning fails, the `hello` handshake
    /// fails or times out, the process exits prematurely, or `trace_config`
    /// fails capability validation.
    pub fn spawn(config: FormalOracleSpawnConfig) -> Result<Self, FormalOracleError> {
        let mut command = Command::new(&config.program);
        command
            .args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .map_err(|error| FormalOracleError::SpawnFailed {
                program: OsStr::to_string_lossy(&config.program).into_owned(),
                detail: error.to_string(),
            })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| FormalOracleError::SpawnFailed {
                program: OsStr::to_string_lossy(&config.program).into_owned(),
                detail: String::from("oracle child stdin pipe unavailable"),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| FormalOracleError::SpawnFailed {
                program: OsStr::to_string_lossy(&config.program).into_owned(),
                detail: String::from("oracle child stdout pipe unavailable"),
            })?;
        let stderr = child.stderr.take();

        let (reader_tx, reader_rx) = mpsc::sync_channel::<ReadFrameRequest>(1);
        let reader_thread = thread::Builder::new()
            .name(String::from("crucible-formal-oracle-stdout"))
            .spawn(move || run_stdout_reader(stdout, reader_rx))
            .map_err(|error| {
                let _ = child.kill();
                let _ = child.wait();
                FormalOracleError::SpawnFailed {
                    program: OsStr::to_string_lossy(&config.program).into_owned(),
                    detail: format!("failed to spawn oracle reader thread: {error}"),
                }
            })?;

        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_thread = stderr.and_then(|mut pipe| {
            let captured = Arc::clone(&stderr_buf);
            thread::Builder::new()
                .name(String::from("crucible-formal-oracle-stderr"))
                .spawn(move || drain_stderr(&mut pipe, &captured))
                .ok()
        });

        let placeholder_caps = OracleHelloCapabilities {
            oracle_id: String::new(),
            oracle_digest: String::new(),
            encoding: config.initial_encoding,
            required_channels: Vec::new(),
            optional_channels: Vec::new(),
            supports_guidance: false,
        };

        let mut client = Self {
            child,
            stdin: Some(stdin),
            reader_tx: Some(reader_tx),
            reader_thread: Some(reader_thread),
            stderr_buf,
            stderr_thread,
            encoding: config.initial_encoding,
            protocol_version: config.preferred_protocol,
            supports_checkpoints: false,
            supports_score_choices: false,
            advertised_ops: Vec::new(),
            mode: config.mode,
            io_timeout: config.io_timeout,
            model_name: String::new(),
            capabilities: placeholder_caps,
            last_step_index: 0,
        };

        client.perform_hello(config.preferred_protocol, config.requested_encoding)?;

        if let Some(trace_config) = config.trace_config {
            client.validate_trace_config(&trace_config)?;
        }

        Ok(client)
    }

    /// Convenience constructor spawning an oracle starting in NDJSON and
    /// negotiating `encoding` in-band during `hello`.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on spawn or handshake failure.
    pub fn spawn_command(
        program: impl Into<OsString>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
        mode: FormalOracleMode,
        encoding: OracleEncoding,
    ) -> Result<Self, FormalOracleError> {
        Self::spawn(
            FormalOracleSpawnConfig::new(program, args)
                .with_mode(mode)
                .with_requested_encoding(encoding),
        )
    }

    /// Returns the capability advertisement negotiated during `hello`.
    #[must_use]
    pub const fn capabilities(&self) -> &OracleHelloCapabilities {
        &self.capabilities
    }

    /// Returns the model name reported during `hello`.
    #[must_use]
    pub fn model_name(&self) -> &str {
        &self.model_name
    }

    /// Returns the active wire encoding after handshake negotiation.
    #[must_use]
    pub const fn encoding(&self) -> OracleEncoding {
        self.encoding
    }

    /// Returns the negotiated wire protocol version (`V2` or downgraded `V1`).
    #[must_use]
    pub const fn protocol_version(&self) -> OracleProtocolVersion {
        self.protocol_version
    }

    /// Reports whether the connected oracle supports `v2` persistent
    /// `checkpoint` / `restore` / `drop_checkpoint` RPCs.
    #[must_use]
    pub const fn supports_checkpoints(&self) -> bool {
        self.supports_checkpoints
    }

    /// Reports whether the connected oracle supports `v2` pure `score_choices`.
    #[must_use]
    pub const fn supports_score_choices(&self) -> bool {
        self.supports_score_choices
    }

    /// Returns the list of RPC operation names advertised by the oracle in `hello`.
    #[must_use]
    pub fn advertised_ops(&self) -> &[String] {
        &self.advertised_ops
    }

    /// Returns the configured enforcement mode.
    #[must_use]
    pub const fn mode(&self) -> FormalOracleMode {
        self.mode
    }

    /// Updates the enforcement mode used when attached as a [`FormalOracleHook`].
    pub const fn set_mode(&mut self, mode: FormalOracleMode) {
        self.mode = mode;
    }

    /// Validates that `config` satisfies this oracle's required channels and
    /// payload-prefix minimums, failing closed on any gap.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::CapabilityMismatch`] when `config` omits a
    /// required channel or sets an insufficient payload prefix cap.
    pub fn validate_trace_config(&self, config: &TraceConfig) -> Result<(), FormalOracleError> {
        config.validate_against_oracle(&self.capabilities)?;
        Ok(())
    }

    /// Resets the oracle's internal model state with an optional JSON config.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, JSON, or protocol failure.
    pub fn reset(&mut self, config: Option<Value>) -> Result<Value, FormalOracleError> {
        let req = match config {
            Some(cfg) => json!({ "op": "reset", "config": cfg }),
            None => json!({ "op": "reset" }),
        };
        let resp = self.round_trip("reset", &req)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("reset", &resp));
        }
        self.last_step_index = resp.get("step_count").and_then(Value::as_u64).unwrap_or(0);
        Ok(resp.get("state").cloned().unwrap_or(Value::Null))
    }

    /// Submits one typed [`FormalTraceEvent`] to the oracle.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on serialization, transport, timeout,
    /// malformed JSON, or protocol error.
    pub fn step(
        &mut self,
        quantum_index: u64,
        event: &FormalTraceEvent,
    ) -> Result<OracleStepVerdict, FormalOracleError> {
        let event_json =
            serde_json::to_value(event).map_err(|error| FormalOracleError::InvalidJson {
                detail: format!("failed to serialize formal trace event: {error}"),
            })?;
        self.step_raw(quantum_index, event_json)
    }

    /// Submits one raw JSON event object to the oracle.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, malformed JSON, or
    /// protocol error (such as an unknown event kind returning `"error"`).
    pub fn step_raw(
        &mut self,
        quantum_index: u64,
        event: Value,
    ) -> Result<OracleStepVerdict, FormalOracleError> {
        let req = json!({ "op": "step", "event": event });
        let resp = self.round_trip("step", &req)?;

        let Some(ok) = resp.get("ok").and_then(Value::as_bool) else {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: String::from("oracle `step` response missing boolean `ok` field"),
            });
        };

        // Fail closed on oracle-side protocol or parse errors; never fabricate a violation.
        if !ok && resp.get("error").is_some() && !has_violation_fields(&resp) {
            return Err(protocol_error_from_response("step", &resp));
        }

        let step_index = resp
            .get("step_index")
            .and_then(Value::as_u64)
            .unwrap_or(self.last_step_index);
        let state = resp.get("state").cloned().unwrap_or(Value::Null);

        if ok {
            let guidance = parse_optional_guidance(&resp)?;
            self.last_step_index = step_index.saturating_add(1);
            Ok(OracleStepVerdict::Accepted {
                step_index,
                state,
                guidance,
            })
        } else {
            let violation = self.build_violation(quantum_index, step_index, &resp, state)?;
            Ok(OracleStepVerdict::Violation(violation))
        }
    }

    /// Submits a batch of [`FormalTraceEvent`] values emitted during one
    /// quantum boundary.
    ///
    /// An empty slice succeeds immediately without an unnecessary IPC round trip.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on serialization, transport, timeout,
    /// malformed JSON, or any protocol-level `"error"` entry in the batch.
    pub fn step_batch(
        &mut self,
        quantum_index: u64,
        events: &[FormalTraceEvent],
    ) -> Result<OracleStepVerdict, FormalOracleError> {
        if events.is_empty() {
            return Ok(OracleStepVerdict::Accepted {
                step_index: self.last_step_index,
                state: Value::Null,
                guidance: None,
            });
        }

        let mut encoded_events = Vec::with_capacity(events.len());
        for event in events {
            let value =
                serde_json::to_value(event).map_err(|error| FormalOracleError::InvalidJson {
                    detail: format!("failed to serialize batch formal trace event: {error}"),
                })?;
            encoded_events.push(value);
        }

        let req = json!({
            "op": "step_batch",
            "events": encoded_events,
            "continue_on_error": false,
        });
        let resp = self.round_trip("step_batch", &req)?;

        let Some(all_ok) = resp.get("ok").and_then(Value::as_bool) else {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: String::from("oracle `step_batch` response missing boolean `ok` field"),
            });
        };

        if !all_ok && resp.get("error").is_some() && resp.get("results").is_none() {
            return Err(protocol_error_from_response("step_batch", &resp));
        }

        let applied = resp.get("applied").and_then(Value::as_u64).unwrap_or(0);
        let state = resp.get("state").cloned().unwrap_or(Value::Null);

        if all_ok {
            let guidance = match parse_optional_guidance(&resp)? {
                Some(guidance) => Some(guidance),
                None => resp
                    .get("results")
                    .and_then(Value::as_array)
                    .and_then(|entries| {
                        entries
                            .iter()
                            .rev()
                            .find(|entry| entry.get("guidance").is_some())
                    })
                    .map(parse_optional_guidance)
                    .transpose()?
                    .flatten(),
            };
            self.last_step_index = self.last_step_index.saturating_add(applied);
            return Ok(OracleStepVerdict::Accepted {
                step_index: self.last_step_index,
                state,
                guidance,
            });
        }

        let Some(results) = resp.get("results").and_then(Value::as_array) else {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: String::from(
                    "oracle `step_batch` returned ok=false without a `results` array",
                ),
            });
        };

        for entry in results {
            if entry.get("ok").and_then(Value::as_bool) == Some(false) {
                if entry.get("error").is_some() && !has_violation_fields(entry) {
                    return Err(protocol_error_from_response("step_batch", entry));
                }
                let local_index = entry.get("index").and_then(Value::as_u64).unwrap_or(0);
                let step_index = self.last_step_index.saturating_add(local_index);
                self.last_step_index = self.last_step_index.saturating_add(applied);
                let violation = self.build_violation(quantum_index, step_index, entry, state)?;
                return Ok(OracleStepVerdict::Violation(violation));
            }
        }

        Err(FormalOracleError::ProtocolMismatch {
            detail: String::from(
                "oracle `step_batch` returned ok=false but every result entry reported ok=true",
            ),
        })
    }

    /// Queries the oracle's current state, or a single named state field.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, JSON, or protocol failure.
    pub fn query(&mut self, field: Option<&str>) -> Result<Value, FormalOracleError> {
        let req = match field {
            Some(field_name) => json!({ "op": "query", "field": field_name }),
            None => json!({ "op": "query" }),
        };
        let resp = self.round_trip("query", &req)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("query", &resp));
        }
        if field.is_some() {
            resp.get("value")
                .cloned()
                .ok_or_else(|| FormalOracleError::ProtocolMismatch {
                    detail: String::from("oracle `query` response missing `value` field"),
                })
        } else {
            resp.get("state")
                .cloned()
                .ok_or_else(|| FormalOracleError::ProtocolMismatch {
                    detail: String::from("oracle `query` response missing `state` field"),
                })
        }
    }

    /// Queries the oracle for deterministic adversarial seed traces via
    /// `{"op": "query", "field": "adversarial_seeds"}`.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, JSON, or protocol
    /// failure, including when the oracle does not expose `adversarial_seeds`
    /// or returns a malformed array.
    pub fn query_adversarial_seeds(&mut self) -> Result<Vec<AdversarialSeed>, FormalOracleError> {
        let value = self.query(Some("adversarial_seeds"))?;
        if value.is_null() {
            return Ok(Vec::new());
        }
        serde_json::from_value(value).map_err(|error| FormalOracleError::ProtocolMismatch {
            detail: format!("invalid `adversarial_seeds` query payload: {error}"),
        })
    }

    /// Captures an immutable O(1) persistent checkpoint of the oracle's active
    /// model state under `checkpoint_id` (`crucible.formal-oracle.v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::ProtocolMismatch`] if the connected oracle
    /// does not support `v2` checkpoints, if `checkpoint_id` is empty/duplicate,
    /// or if the oracle's checkpoint capacity is exceeded; returns transport,
    /// timeout, or JSON errors on infrastructure failure.
    pub fn checkpoint(
        &mut self,
        checkpoint_id: &str,
    ) -> Result<OracleCheckpointReceipt, FormalOracleError> {
        if self.protocol_version != OracleProtocolVersion::V2 || !self.supports_checkpoints {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "oracle `{}` (protocol `{}`) does not support `checkpoint`",
                    self.capabilities.oracle_id, self.protocol_version
                ),
            });
        }
        let req = json!({
            "op": "checkpoint",
            "checkpoint_id": checkpoint_id,
        });
        let resp = self.round_trip("checkpoint", &req)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("checkpoint", &resp));
        }
        let returned_id = resp
            .get("checkpoint_id")
            .and_then(Value::as_str)
            .unwrap_or(checkpoint_id)
            .to_owned();
        let state_digest = resp
            .get("state_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| FormalOracleError::ProtocolMismatch {
                detail: String::from("oracle `checkpoint` response missing `state_digest`"),
            })?
            .to_owned();
        let step_count = resp
            .get("step_count")
            .and_then(Value::as_u64)
            .unwrap_or(self.last_step_index);
        Ok(OracleCheckpointReceipt {
            checkpoint_id: returned_id,
            state_digest,
            step_count,
        })
    }

    /// Restores the oracle's active model state in O(1) from a previously
    /// captured `checkpoint_id` (`crucible.formal-oracle.v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::ProtocolMismatch`] if the oracle does not
    /// support checkpoints or `checkpoint_id` is unknown, or transport/timeout/
    /// JSON errors on infrastructure failure.
    pub fn restore(
        &mut self,
        checkpoint_id: &str,
    ) -> Result<OracleRestoreReceipt, FormalOracleError> {
        if self.protocol_version != OracleProtocolVersion::V2 || !self.supports_checkpoints {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "oracle `{}` (protocol `{}`) does not support `restore`",
                    self.capabilities.oracle_id, self.protocol_version
                ),
            });
        }
        let req = json!({
            "op": "restore",
            "checkpoint_id": checkpoint_id,
        });
        let resp = self.round_trip("restore", &req)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("restore", &resp));
        }
        let returned_id = resp
            .get("checkpoint_id")
            .and_then(Value::as_str)
            .unwrap_or(checkpoint_id)
            .to_owned();
        let step_count = resp
            .get("step_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| FormalOracleError::ProtocolMismatch {
                detail: String::from("oracle `restore` response missing `step_count`"),
            })?;
        let state = resp.get("state").cloned().unwrap_or(Value::Null);
        self.last_step_index = step_count;
        Ok(OracleRestoreReceipt {
            checkpoint_id: returned_id,
            step_count,
            state,
        })
    }

    /// Releases a previously captured checkpoint snapshot (`crucible.formal-oracle.v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::ProtocolMismatch`] if checkpoints are
    /// unsupported or `checkpoint_id` is unknown, or transport/timeout/JSON
    /// errors on infrastructure failure.
    pub fn drop_checkpoint(&mut self, checkpoint_id: &str) -> Result<(), FormalOracleError> {
        if self.protocol_version != OracleProtocolVersion::V2 || !self.supports_checkpoints {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "oracle `{}` (protocol `{}`) does not support `drop_checkpoint`",
                    self.capabilities.oracle_id, self.protocol_version
                ),
            });
        }
        let req = json!({
            "op": "drop_checkpoint",
            "checkpoint_id": checkpoint_id,
        });
        let resp = self.round_trip("drop_checkpoint", &req)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("drop_checkpoint", &resp));
        }
        Ok(())
    }

    /// Scores candidate controllable decisions against the oracle's current
    /// model state without mutating model state (`crucible.formal-oracle.v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::ProtocolMismatch`] if the oracle does not
    /// support `score_choices` or returns a malformed `scores` array, or
    /// transport/timeout/JSON errors on infrastructure failure.
    pub fn score_choices(
        &mut self,
        choices: &[ChoiceCandidate],
    ) -> Result<Vec<SuggestedChoice>, FormalOracleError> {
        if self.protocol_version != OracleProtocolVersion::V2 || !self.supports_score_choices {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "oracle `{}` (protocol `{}`) does not support `score_choices`",
                    self.capabilities.oracle_id, self.protocol_version
                ),
            });
        }
        let req = json!({
            "op": "score_choices",
            "choices": choices,
        });
        let resp = self.round_trip("score_choices", &req)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("score_choices", &resp));
        }
        let Some(raw_scores) = resp.get("scores").cloned() else {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: String::from("oracle `score_choices` response missing `scores` array"),
            });
        };
        serde_json::from_value(raw_scores).map_err(|error| FormalOracleError::ProtocolMismatch {
            detail: format!("invalid `score_choices` response payload: {error}"),
        })
    }

    /// Closes the oracle's stdin and waits cleanly for process termination.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError::Io`] if waiting on the child fails.
    pub fn shutdown(mut self) -> Result<(), FormalOracleError> {
        self.stdin.take();
        self.reader_tx.take();
        let _ = self.child.wait().map_err(|error| FormalOracleError::Io {
            operation: "shutdown",
            detail: error.to_string(),
        })?;
        self.join_helper_threads();
        Ok(())
    }

    fn perform_hello(
        &mut self,
        preferred_protocol: OracleProtocolVersion,
        requested_encoding: OracleEncoding,
    ) -> Result<(), FormalOracleError> {
        let req = json!({
            "op": "hello",
            "protocol": preferred_protocol.as_str(),
            "encoding": requested_encoding.as_str(),
        });
        let mut resp = self.round_trip("hello", &req)?;

        // Graceful automatic fallback: if we requested v2 and an older v1-only
        // oracle rejected the protocol string while remaining alive, retry once
        // with `crucible.formal-oracle.v1`.
        if resp.get("ok").and_then(Value::as_bool) != Some(true)
            && preferred_protocol == OracleProtocolVersion::V2
            && is_protocol_version_rejection(&resp)
        {
            let v1_req = json!({
                "op": "hello",
                "protocol": FORMAL_ORACLE_PROTOCOL_V1,
                "encoding": requested_encoding.as_str(),
            });
            resp = self.round_trip("hello", &v1_req)?;
        }

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(protocol_error_from_response("hello", &resp));
        }

        let protocol_raw = resp
            .get("protocol")
            .and_then(Value::as_str)
            .ok_or_else(|| FormalOracleError::ProtocolMismatch {
                detail: String::from("oracle `hello` response missing `protocol` string"),
            })?;
        let negotiated_protocol = OracleProtocolVersion::parse_wire(protocol_raw).ok_or_else(
            || FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "unsupported oracle protocol `{protocol_raw}`, expected `{FORMAL_ORACLE_PROTOCOL_V2}` or `{FORMAL_ORACLE_PROTOCOL_V1}`"
                ),
            },
        )?;

        let caps: OracleHelloCapabilities =
            serde_json::from_value(resp.clone()).map_err(|error| {
                FormalOracleError::ProtocolMismatch {
                    detail: format!("invalid `hello` capabilities payload: {error}"),
                }
            })?;

        if caps.oracle_id.is_empty() || caps.oracle_digest.is_empty() {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: String::from(
                    "oracle `hello` response must advertise non-empty `oracle_id` and `oracle_digest`",
                ),
            });
        }

        if caps.encoding != requested_encoding {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "oracle negotiated encoding `{}` instead of requested `{}`",
                    caps.encoding, requested_encoding
                ),
            });
        }

        let model_name = resp
            .get("model")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map_or_else(|| caps.oracle_id.clone(), str::to_owned);

        let advertised_ops: Vec<String> = resp
            .get("ops")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let (supports_checkpoints, supports_score_choices) = match negotiated_protocol {
            OracleProtocolVersion::V1 => (false, false),
            OracleProtocolVersion::V2 => {
                let ckpt = resp
                    .get("supports_checkpoints")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| {
                        advertised_ops.iter().any(|op| op == "checkpoint")
                            && advertised_ops.iter().any(|op| op == "restore")
                    });
                let score = resp
                    .get("supports_score_choices")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| advertised_ops.iter().any(|op| op == "score_choices"));
                (ckpt, score)
            }
        };

        self.capabilities = caps;
        self.model_name = model_name;
        self.protocol_version = negotiated_protocol;
        self.supports_checkpoints = supports_checkpoints;
        self.supports_score_choices = supports_score_choices;
        self.advertised_ops = advertised_ops;
        // Per `Reference.Protocol.serve`, the `hello` reply is sent in the
        // pre-switch framing and subsequent frames use `requested_encoding`.
        self.encoding = requested_encoding;
        Ok(())
    }

    fn build_violation(
        &self,
        quantum_index: u64,
        step_index: u64,
        entry: &Value,
        state: Value,
    ) -> Result<FormalOracleViolation, FormalOracleError> {
        let reason = entry
            .get("reason")
            .and_then(Value::as_str)
            .or_else(|| entry.get("failed_guard").and_then(Value::as_str))
            .or_else(|| entry.get("invariant").and_then(Value::as_str))
            .ok_or_else(|| FormalOracleError::ProtocolMismatch {
                detail: String::from(
                    "oracle rejection missing `reason`, `failed_guard`, or `invariant`",
                ),
            })?
            .to_owned();

        let invariant = entry
            .get("invariant")
            .and_then(Value::as_str)
            .map_or_else(|| reason.clone(), str::to_owned);
        let failed_guard = entry
            .get("failed_guard")
            .and_then(Value::as_str)
            .map_or_else(|| reason.clone(), str::to_owned);
        let machine = entry
            .get("machine")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map_or_else(|| self.model_name.clone(), str::to_owned);
        let causal_event_seqs = entry
            .get("causal_event_seqs")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();

        Ok(FormalOracleViolation {
            oracle_id: self.capabilities.oracle_id.clone(),
            oracle_digest: self.capabilities.oracle_digest.clone(),
            quantum_index,
            step_index,
            machine,
            invariant,
            failed_guard,
            reason,
            causal_event_seqs,
            state,
        })
    }

    fn round_trip(
        &mut self,
        operation: &'static str,
        request: &Value,
    ) -> Result<Value, FormalOracleError> {
        self.write_frame(operation, request)?;
        let raw = self.read_frame(operation)?;
        let text = String::from_utf8(raw).map_err(|error| FormalOracleError::InvalidJson {
            detail: format!("oracle response is not valid UTF-8: {error}"),
        })?;
        serde_json::from_str(&text).map_err(|error| FormalOracleError::InvalidJson {
            detail: format!("oracle returned malformed JSON during {operation}: {error}"),
        })
    }

    fn write_frame(
        &mut self,
        operation: &'static str,
        msg: &Value,
    ) -> Result<(), FormalOracleError> {
        let encoded = serde_json::to_vec(msg).map_err(|error| FormalOracleError::InvalidJson {
            detail: format!("failed to encode request for {operation}: {error}"),
        })?;
        if encoded.len() > MAX_ORACLE_FRAME_BYTES {
            return Err(FormalOracleError::ProtocolMismatch {
                detail: format!(
                    "encoded frame length {} exceeds limit {MAX_ORACLE_FRAME_BYTES}",
                    encoded.len()
                ),
            });
        }

        let Some(stdin) = self.stdin.as_mut() else {
            return Err(FormalOracleError::Io {
                operation,
                detail: String::from("oracle stdin pipe already closed"),
            });
        };

        let write_result = match self.encoding {
            OracleEncoding::Ndjson => stdin
                .write_all(&encoded)
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.flush()),
            OracleEncoding::BinaryV1 => {
                let len = u32::try_from(encoded.len()).map_err(|_| {
                    FormalOracleError::ProtocolMismatch {
                        detail: format!("frame length {} overflows u32", encoded.len()),
                    }
                })?;
                stdin
                    .write_all(&len.to_be_bytes())
                    .and_then(|()| stdin.write_all(&encoded))
                    .and_then(|()| stdin.flush())
            }
        };

        if let Err(error) = write_result {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(FormalOracleError::ProcessExited {
                    code: status.code(),
                    detail: self.stderr_summary(&error.to_string()),
                });
            }
            return Err(FormalOracleError::Io {
                operation,
                detail: error.to_string(),
            });
        }

        Ok(())
    }

    fn read_frame(&mut self, operation: &'static str) -> Result<Vec<u8>, FormalOracleError> {
        let Some(reader_tx) = self.reader_tx.as_ref() else {
            return Err(FormalOracleError::Io {
                operation,
                detail: String::from("oracle reader channel already closed"),
            });
        };

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if reader_tx
            .send(ReadFrameRequest {
                encoding: self.encoding,
                reply: reply_tx,
            })
            .is_err()
        {
            return Err(self.process_exited_error("oracle reader thread terminated"));
        }

        match reply_rx.recv_timeout(self.io_timeout) {
            Ok(Ok(Some(bytes))) => Ok(bytes),
            Ok(Ok(None)) => Err(self.process_exited_error("unexpected EOF reading oracle reply")),
            Ok(Err(error)) => {
                if error.kind() == io::ErrorKind::InvalidData {
                    Err(FormalOracleError::ProtocolMismatch {
                        detail: error.to_string(),
                    })
                } else {
                    Err(FormalOracleError::Io {
                        operation,
                        detail: error.to_string(),
                    })
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                self.kill_and_reap();
                let timeout_ms = u64::try_from(self.io_timeout.as_millis()).unwrap_or(u64::MAX);
                Err(FormalOracleError::Timeout {
                    operation,
                    timeout_ms,
                })
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(self.process_exited_error("oracle reader disconnected before replying"))
            }
        }
    }

    fn process_exited_error(&mut self, fallback: &str) -> FormalOracleError {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => Some(status),
            Ok(None) => self.child.wait().ok(),
            Err(_) => None,
        };
        let detail = self.stderr_summary(fallback);
        FormalOracleError::ProcessExited {
            code: status.and_then(|s| s.code()),
            detail,
        }
    }

    fn stderr_summary(&self, fallback: &str) -> String {
        let guard = self
            .stderr_buf
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let captured = String::from_utf8_lossy(&guard).trim().to_owned();
        if captured.is_empty() {
            fallback.to_owned()
        } else {
            format!("{fallback}; stderr: {captured}")
        }
    }

    fn kill_and_reap(&mut self) {
        self.stdin.take();
        self.reader_tx.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn join_helper_threads(&mut self) {
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FormalOracleClient {
    fn drop(&mut self) {
        self.stdin.take();
        self.reader_tx.take();
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        self.join_helper_threads();
    }
}

/// Session-attached formal oracle hook invoked at every quantum boundary.
pub trait FormalOracleHook: Send {
    /// Returns the enforcement mode (`Observe`, `Break`, or `FailClosed`).
    fn mode(&self) -> FormalOracleMode;

    /// Returns the capability advertisement negotiated with this oracle.
    fn capabilities(&self) -> &OracleHelloCapabilities;

    /// Validates the formal trace events emitted during `quantum_index`.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on any infrastructure, timeout, transport,
    /// or protocol error. Callers must fail closed on `Err`.
    fn on_quantum_boundary(
        &mut self,
        quantum_index: u64,
        events: &[FormalTraceEvent],
    ) -> Result<OracleStepVerdict, FormalOracleError>;
}

impl FormalOracleHook for FormalOracleClient {
    fn mode(&self) -> FormalOracleMode {
        self.mode
    }

    fn capabilities(&self) -> &OracleHelloCapabilities {
        &self.capabilities
    }

    fn on_quantum_boundary(
        &mut self,
        quantum_index: u64,
        events: &[FormalTraceEvent],
    ) -> Result<OracleStepVerdict, FormalOracleError> {
        self.step_batch(quantum_index, events)
    }
}

/// Computes the union of required and optional channels declared by `caps`.
#[must_use]
pub fn oracle_subscribed_mask(caps: &OracleHelloCapabilities) -> TraceChannelMask {
    let mut mask = TraceChannelMask::EMPTY;
    for req in &caps.required_channels {
        mask.insert(req.channel);
    }
    for opt in &caps.optional_channels {
        mask.insert(opt.channel);
    }
    mask
}

/// Session-owned [`FormalEventSink`] whose active [`TraceChannelMask`] can be
/// updated dynamically as formal oracles are attached.
#[derive(Debug)]
pub struct SessionFormalTraceSink {
    mask_bits: AtomicU64,
    events: Mutex<Vec<FormalTraceEvent>>,
}

impl Default for SessionFormalTraceSink {
    fn default() -> Self {
        Self::new(TraceChannelMask::EMPTY)
    }
}

impl SessionFormalTraceSink {
    /// Creates an empty session trace sink initialized to `mask`.
    #[must_use]
    pub fn new(mask: TraceChannelMask) -> Self {
        Self {
            mask_bits: AtomicU64::new(mask.bits()),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Replaces the active [`TraceChannelMask`] checked by emitters.
    pub fn set_mask(&self, mask: TraceChannelMask) {
        self.mask_bits.store(mask.bits(), Ordering::Release);
    }

    /// Drains all buffered events accumulated since the previous quantum boundary.
    #[must_use]
    pub fn drain(&self) -> Vec<FormalTraceEvent> {
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    /// Returns the number of events currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// Reports whether no events are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl FormalEventSink for SessionFormalTraceSink {
    fn channel_mask(&self) -> TraceChannelMask {
        TraceChannelMask::from_bits_truncate(self.mask_bits.load(Ordering::Acquire))
    }

    fn record(&self, event: FormalTraceEvent) {
        if !self.channel_mask().contains(event.channel()) {
            return;
        }
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(event);
    }
}

fn parse_optional_guidance(resp: &Value) -> Result<Option<OracleGuidance>, FormalOracleError> {
    let Some(raw) = resp.get("guidance") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    serde_json::from_value(raw.clone())
        .map(Some)
        .map_err(|error| FormalOracleError::ProtocolMismatch {
            detail: format!("invalid `guidance` payload in oracle response: {error}"),
        })
}

fn has_violation_fields(value: &Value) -> bool {
    value.get("reason").is_some()
        || value.get("invariant").is_some()
        || value.get("failed_guard").is_some()
}

fn is_protocol_version_rejection(resp: &Value) -> bool {
    let Some(err) = resp.get("error").and_then(Value::as_str) else {
        return false;
    };
    let lower = err.to_ascii_lowercase();
    lower.contains("protocol")
}

fn protocol_error_from_response(operation: &'static str, resp: &Value) -> FormalOracleError {
    let detail = resp.get("error").and_then(Value::as_str).map_or_else(
        || format!("oracle rejected `{operation}` with unexpected payload: {resp}"),
        |message| format!("oracle `{operation}` error: {message}"),
    );
    FormalOracleError::ProtocolMismatch { detail }
}

fn run_stdout_reader<R: Read>(stdout: R, requests: mpsc::Receiver<ReadFrameRequest>) {
    let mut reader = BufReader::new(stdout);
    while let Ok(request) = requests.recv() {
        let result = match request.encoding {
            OracleEncoding::Ndjson => read_ndjson_frame(&mut reader),
            OracleEncoding::BinaryV1 => read_length_prefixed_frame(&mut reader),
        };
        if request.reply.send(result).is_err() {
            break;
        }
    }
}

fn read_ndjson_frame<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, io::Error> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = reader
            .by_ref()
            .take((MAX_ORACLE_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)?;
        if read == 0 {
            return Ok(None);
        }
        if buf.len() > MAX_ORACLE_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "NDJSON frame length {} exceeds limit {MAX_ORACLE_FRAME_BYTES}",
                    buf.len()
                ),
            ));
        }
        while buf
            .last()
            .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
        {
            buf.pop();
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        return Ok(Some(buf));
    }
}

fn read_length_prefixed_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, io::Error> {
    let mut header = [0_u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        let n = reader.read(&mut header[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF inside length-prefixed frame header",
            ));
        }
        filled += n;
    }

    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "length-prefixed frame size overflows usize",
        )
    })?;
    if len > MAX_ORACLE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds limit {MAX_ORACLE_FRAME_BYTES}"),
        ));
    }

    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn drain_stderr<R: Read>(stderr: &mut R, captured: &Mutex<Vec<u8>>) {
    let mut chunk = [0_u8; 1024];
    loop {
        match stderr.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut guard = captured.lock().unwrap_or_else(PoisonError::into_inner);
                let remaining = MAX_CAPTURED_STDERR_BYTES.saturating_sub(guard.len());
                if remaining > 0 {
                    let take = remaining.min(n);
                    guard.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_oracle_mode_parses_kebab_and_snake_case() -> Result<(), ParseFormalOracleModeError> {
        assert_eq!(
            "observe".parse::<FormalOracleMode>()?,
            FormalOracleMode::Observe
        );
        assert_eq!(
            "break".parse::<FormalOracleMode>()?,
            FormalOracleMode::Break
        );
        assert_eq!(
            "fail-closed".parse::<FormalOracleMode>()?,
            FormalOracleMode::FailClosed
        );
        assert_eq!(
            "fail_closed".parse::<FormalOracleMode>()?,
            FormalOracleMode::FailClosed
        );
        assert_eq!(FormalOracleMode::FailClosed.as_str(), "fail-closed");
        assert!("invalid".parse::<FormalOracleMode>().is_err());
        Ok(())
    }

    #[test]
    fn formal_oracle_violation_roundtrips_json_and_mints_signature() -> Result<(), FormalOracleError>
    {
        let violation = FormalOracleViolation {
            oracle_id: String::from("crucible-workload/spatial-pacing"),
            oracle_digest: String::from("blake3:deadbeef"),
            quantum_index: 5,
            step_index: 12,
            machine: String::from("spatial-pacing"),
            invariant: String::from("qos_priority_preservation"),
            failed_guard: String::from("class0_ratio_below_class1"),
            reason: String::from("class0_ratio_below_class1"),
            causal_event_seqs: vec![10, 11, 12],
            state: json!({ "class0_rx": 10, "class1_rx": 40 }),
        };

        let bytes = violation.to_json_bytes()?;
        let decoded = FormalOracleViolation::from_json_bytes(&bytes)?;
        assert_eq!(decoded, violation);

        let coverage = ContentHash::from_bytes(b"test-coverage");
        let sig_a = violation.to_failure_signature(coverage);
        let sig_b = decoded.to_failure_signature(coverage);
        assert_eq!(sig_a.content_hash(), sig_b.content_hash());
        assert_eq!(
            violation.canonical_label(),
            "formal-oracle:crucible-workload/spatial-pacing:qos_priority_preservation:class0_ratio_below_class1@q5"
        );
        Ok(())
    }

    #[test]
    fn parse_optional_guidance_handles_absent_null_valid_and_malformed()
    -> Result<(), FormalOracleError> {
        assert_eq!(parse_optional_guidance(&json!({ "ok": true }))?, None);
        assert_eq!(
            parse_optional_guidance(&json!({ "ok": true, "guidance": null }))?,
            None
        );

        let valid = json!({
            "ok": true,
            "guidance": {
                "abstract_state_key": "beam=b1|inflight=critical",
                "transition_kind": "emit_high",
                "margins": { "bdp_headroom": 12 },
                "fork_interest": {
                    "priority": 900,
                    "tags": ["near_bdp_cliff"],
                    "recommended_anchor": true
                },
                "causally_relevant_seqs": [0, 3]
            }
        });
        let parsed = parse_optional_guidance(&valid)?;
        let Some(guidance) = parsed else {
            panic!("expected Some(OracleGuidance)");
        };
        assert_eq!(guidance.abstract_state_key, "beam=b1|inflight=critical");
        assert_eq!(guidance.margins.get("bdp_headroom"), Some(&12));
        assert_eq!(guidance.fork_interest.priority, 900);
        assert!(guidance.fork_interest.recommended_anchor);
        assert_eq!(guidance.causally_relevant_seqs, vec![0, 3]);

        let malformed = json!({ "ok": true, "guidance": { "fork_interest": "not-an-object" } });
        assert!(matches!(
            parse_optional_guidance(&malformed),
            Err(FormalOracleError::ProtocolMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn read_ndjson_frame_rejects_oversized_line_without_reading_past_limit() {
        struct CountingRepeatBufReader {
            chunk: [u8; 8192],
            bytes_consumed: usize,
        }

        impl Read for CountingRepeatBufReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(self.chunk.len());
                buf[..n].copy_from_slice(&self.chunk[..n]);
                self.bytes_consumed += n;
                Ok(n)
            }
        }

        impl BufRead for CountingRepeatBufReader {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                Ok(&self.chunk)
            }

            fn consume(&mut self, amt: usize) {
                self.bytes_consumed += amt;
            }
        }

        let mut reader = CountingRepeatBufReader {
            chunk: [b'a'; 8192],
            bytes_consumed: 0,
        };
        let error = match read_ndjson_frame(&mut reader) {
            Ok(other) => panic!("oversized unterminated NDJSON line must fail, got {other:?}"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            reader.bytes_consumed <= MAX_ORACLE_FRAME_BYTES + 1,
            "read_ndjson_frame read {} bytes, exceeding bounded cap {}",
            reader.bytes_consumed,
            MAX_ORACLE_FRAME_BYTES + 1
        );
        assert_eq!(reader.bytes_consumed, MAX_ORACLE_FRAME_BYTES + 1);
    }
}
