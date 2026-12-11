//! Daemon RPC client and CLI flag helpers for the `aos-sandbox` client.
//!
//! Encapsulates Unix-socket framing against `aos-sandboxd`, sandbox name
//! resolution via [`aos_sandbox_core::cli::pick`], wire-status error reporting,
//! optional freeze/thaw bracketing for consistent exports, and flag extraction
//! over parsed [`Invocation`] values.

use std::os::unix::net::UnixStream;
use std::path::Path;

use aos_sandbox_core::cli::{CliError, Invocation, pick};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::ipc::{read_json_frame, write_json_frame};

/// Connection and display context shared across CLI subcommand handlers.
pub(super) struct CliClient<'a> {
    /// Path to the `aos-sandboxd` Unix domain socket.
    pub(super) sock_path: &'a Path,
    /// Display program name used in diagnostics (for example `"aos-sandbox"` or `"aos sandbox"`).
    pub(super) program: &'a str,
    /// Whether machine-readable JSON output was requested globally or via `--json`.
    pub(super) json: bool,
}

impl<'a> CliClient<'a> {
    /// Creates a new CLI daemon client bound to `sock_path`.
    pub(super) fn new(sock_path: &'a Path, program: &'a str, json: bool) -> Self {
        Self {
            sock_path,
            program,
            json,
        }
    }

    /// Opens a fresh Unix stream connection to `aos-sandboxd`.
    pub(super) fn connect(&self) -> Result<UnixStream, (i32, String)> {
        connect_daemon(self.sock_path)
    }

    /// Sends a single framed JSON request and reads the framed JSON reply.
    pub(super) fn rpc_simple(&self, req: &Value) -> Result<Value, (i32, String)> {
        let mut stream = self.connect()?;
        write_json_frame(&mut stream, req).map_err(|e| (1, format!("write request: {e}")))?;
        read_json_frame(&mut stream).map_err(|e| (1, format!("read reply: {e}")))
    }

    /// Checks a daemon reply's `result` field, printing any diagnostic to stderr
    /// prefixed with `self.program`, and returns the mapped POSIX exit code.
    pub(super) fn check_reply(&self, reply: &Value) -> Result<i32, (i32, String)> {
        let res_name = reply
            .get("result")
            .and_then(Value::as_str)
            .unwrap_or("failed");
        let res = WireResult::parse(res_name).unwrap_or(WireResult::Failed);
        let code = i32::from(res.exit_code());
        if code != 0 {
            let prog = self.program;
            if let Some(msg) = reply.get("message").and_then(Value::as_str) {
                let step = reply.get("step").and_then(Value::as_str).unwrap_or("");
                if step.is_empty() {
                    eprintln!("{prog}: {res_name}: {msg}");
                } else {
                    eprintln!("{prog}: {res_name} ({step}): {msg}");
                }
            } else if let Some(problems) = reply.get("problems") {
                eprintln!("{prog}: {res_name}: {problems}");
            } else if let Some(refusals) = reply.get("refusals") {
                eprintln!("{prog}: {res_name}: {refusals}");
            } else {
                eprintln!("{prog}: {res_name}");
            }
        }
        Ok(code)
    }

    /// Resolves a user-supplied sandbox name or numeric ID against visible
    /// sandboxes returned by the daemon's `list` RPC.
    pub(super) fn resolve_sandbox_id(&self, typed: &str) -> Result<u64, (i32, String)> {
        let list_reply = self.rpc_simple(&json!({"version": 1, "do": "list"}))?;
        let mut visible = Vec::new();
        if let Some(arr) = list_reply.get("sandboxes").and_then(Value::as_array) {
            for item in arr {
                if let (Some(id), Some(name)) = (
                    item.get("id").and_then(Value::as_u64),
                    item.get("name").and_then(Value::as_str),
                ) {
                    visible.push((id, name.to_string()));
                }
            }
        }

        pick(&visible, typed).map_err(|err| {
            let exit = match &err {
                CliError::Ambiguous(_, _) => 2,
                _ => 4,
            };
            let (code, about) = err.code();
            (exit, format!("{code}: {}", about.join(" ")))
        })
    }

    /// Runs `op` while optionally holding a temporary cgroup freeze if the
    /// sandbox is currently `running`.
    ///
    /// When `want_freeze` is true and the sandbox is in the `running` phase,
    /// sends `freeze` before invoking `op` and always attempts `thaw` after
    /// `op` finishes (even if `op` returns an error). Returns `Ok(Err(code))`
    /// if the `freeze` RPC itself returned a non-zero wire exit code.
    pub(super) fn with_optional_freeze<T, F>(
        &self,
        id: u64,
        want_freeze: bool,
        op: F,
    ) -> Result<Result<T, i32>, (i32, String)>
    where
        F: FnOnce() -> Result<T, (i32, String)>,
    {
        let mut froze = false;
        if want_freeze {
            let st = self.rpc_simple(&json!({"version": 1, "do": "status", "sandbox": id}))?;
            if st.get("phase").and_then(Value::as_str) == Some("running") {
                let fr = self.rpc_simple(&json!({"version": 1, "do": "freeze", "sandbox": id}))?;
                let fc = self.check_reply(&fr)?;
                if fc != 0 {
                    return Ok(Err(fc));
                }
                froze = true;
            }
        }

        let result = op();
        if froze {
            let _ = self.rpc_simple(&json!({"version": 1, "do": "thaw", "sandbox": id}));
        }
        result.map(Ok)
    }
}

/// Connects to `aos-sandboxd` at `sock_path`, mapping connection failures to
/// exit code `8` (daemon unreachable).
pub(super) fn connect_daemon(sock_path: &Path) -> Result<UnixStream, (i32, String)> {
    UnixStream::connect(sock_path)
        .map_err(|e| (8, format!("connect daemon {}: {e}", sock_path.display())))
}

/// Returns whether boolean or valued flag `name` was supplied in `inv`.
pub(super) fn has_flag(inv: &Invocation, name: &str) -> bool {
    inv.flags.iter().any(|(k, _)| k == name)
}

/// Returns the first string value associated with flag `name`, if present.
pub(super) fn flag_value<'a>(inv: &'a Invocation, name: &str) -> Option<&'a str> {
    inv.flags
        .iter()
        .find_map(|(k, v)| (k == name).then_some(v.as_deref()).flatten())
}

/// Returns all string values associated with repeatable flag `name`.
pub(super) fn flag_values<'a>(inv: &'a Invocation, name: &str) -> Vec<&'a str> {
    inv.flags
        .iter()
        .filter_map(|(k, v)| (k == name).then_some(v.as_deref()).flatten())
        .collect()
}
