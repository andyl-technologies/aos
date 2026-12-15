//! Daemon Unix socket framing, requests, results, and JSON decoding.
//!
//! Mirrors `Sandbox.Wire` and `Reference.WireJson`.
//!
//! ```text
//! Frame: [u32 big-endian length <= 2_097_152] [UTF-8 JSON payload]
//! Request: {"version": 1, "do": VERB, ...}
//! Reply:   {"version": 1, "result": RESULT, ...}
//! ```

use serde_json::{Map, Value};

use crate::authz::{Grant, Response, Share, Subject};
use crate::init_proto::DEFAULT_LIMIT;
use crate::lifecycle::Op;
use crate::spec::{
    Allow, Attachment, MAX_ENV, SchemaError, Spec, as_object, field_err, get_array_items,
    get_bool_or, get_opt_str, get_opt_u32, get_str, get_str_list, get_u32, get_u64,
    parse_env_entry,
};

/// Maximum wire frame payload size in bytes (`2 MiB`).
pub const MAX_FRAME: usize = 2_097_152;

/// Every valid request verb (`do` field).
pub const VERBS: [&str; 38] = [
    "list",
    "limits",
    "create",
    "fork",
    "start",
    "stop",
    "freeze",
    "thaw",
    "remove",
    "status",
    "access",
    "logs",
    "stats",
    "wait",
    "events",
    "snapshots",
    "exports",
    "sessions",
    "exec",
    "job",
    "dial",
    "snapshot",
    "snapshot-publish",
    "restore",
    "snapshot-delete",
    "roots",
    "attach",
    "detach",
    "export",
    "export-delete",
    "export-view",
    "configure",
    "allow",
    "deny",
    "share",
    "cache-clear",
    "repair",
    "config-sync",
];

/// Encodes `payload` with its 4-byte big-endian length prefix.
#[must_use]
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Result of decoding one frame from a byte buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedFrame {
    /// Complete payload and remaining unread bytes.
    Frame {
        /// Decoded payload bytes.
        payload: Vec<u8>,
        /// Bytes following this frame.
        rest: Vec<u8>,
    },
    /// Fewer than `4 + length` bytes are available so far.
    Incomplete,
    /// Declared length exceeds [`MAX_FRAME`]; close the connection.
    TooLarge,
}

/// Decodes one length-prefixed frame from `bytes`.
#[must_use]
pub fn decode_frame(bytes: &[u8]) -> DecodedFrame {
    if bytes.len() < 4 {
        return DecodedFrame::Incomplete;
    }

    let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if length > MAX_FRAME {
        return DecodedFrame::TooLarge;
    }

    let rest = &bytes[4..];
    if rest.len() < length {
        return DecodedFrame::Incomplete;
    }

    DecodedFrame::Frame {
        payload: rest[..length].to_vec(),
        rest: rest[length..].to_vec(),
    }
}

/// Command parameters carried in an `exec` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCommand {
    /// Program and arguments.
    pub argv: Vec<String>,
    /// Extra environment variables overriding the spec's.
    pub env: Vec<(String, String)>,
    /// Optional UID override.
    pub user: Option<u32>,
    /// Optional GID override.
    pub group: Option<u32>,
    /// Optional working directory override.
    pub workdir: Option<String>,
    /// Whether to allocate a PTY inside the sandbox.
    pub tty: bool,
    /// Whether the command outlives its client connection.
    pub detach: bool,
    /// Capture limit in bytes for detached output.
    pub limit: u64,
}

/// Detached job sub-action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobAction {
    /// List jobs in the sandbox.
    List,
    /// Stream captured output for a job.
    Logs,
    /// Wait for a job to exit.
    Wait,
    /// Deliver a POSIX signal to a job.
    Kill(u32),
}

/// Decoded daemon request (`Sandbox.Wire.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// List sandboxes visible to the caller.
    List,
    /// Return host policy ceilings.
    Limits,
    /// Create a new sandbox.
    Create {
        /// Sandbox specification.
        spec: Spec,
        /// Initial grants.
        grants: Vec<Grant>,
        /// Whether a Terrane workspace seed pack follows on the socket.
        seed: bool,
    },
    /// Fork an existing sandbox.
    Fork {
        /// Parent sandbox ID.
        id: u64,
        /// Child sandbox name.
        name: String,
        /// Assigned child ID (`0` before daemon allocation).
        child: u64,
    },
    /// Start a stopped sandbox.
    Start {
        /// Sandbox ID.
        id: u64,
        /// Names of start-supplied secrets (values read separately from raw JSON).
        supplied: Vec<String>,
    },
    /// Stop a sandbox.
    Stop(u64),
    /// Freeze a running sandbox.
    Freeze(u64),
    /// Thaw a frozen sandbox.
    Thaw(u64),
    /// Remove a stopped sandbox.
    Remove(u64),
    /// Query sandbox status.
    Status(u64),
    /// Query sandbox grants and owner.
    Access(u64),
    /// Read sandbox console logs.
    Logs(u64),
    /// Read sandbox resource stats.
    Stats(u64),
    /// Wait for sandbox phase transition.
    Wait(u64),
    /// Stream sandbox events and audit records.
    Events(u64),
    /// List sandbox snapshots.
    Snapshots(u64),
    /// List sandbox exports.
    Exports(u64),
    /// List active attached sessions inside a running sandbox.
    Sessions(u64),
    /// Execute a command inside a running sandbox.
    Exec {
        /// Sandbox ID.
        id: u64,
        /// Command specification.
        command: ExecCommand,
    },
    /// Interact with detached jobs.
    Job {
        /// Sandbox ID.
        id: u64,
        /// Job ID (0 for `list`).
        job: u64,
        /// Action to perform.
        action: JobAction,
    },
    /// Dial a sandbox loopback TCP port.
    Dial {
        /// Sandbox ID.
        id: u64,
        /// Sandbox loopback port.
        port: u32,
    },
    /// Create a named snapshot.
    Snapshot {
        /// Sandbox ID.
        id: u64,
        /// Snapshot name.
        name: String,
    },
    /// Publish a named snapshot to a Terrane ref.
    SnapshotPublish {
        /// Sandbox ID.
        id: u64,
        /// Snapshot name.
        name: String,
    },
    /// Restore from a named snapshot or Terrane snapshot ref.
    Restore {
        /// Sandbox ID.
        id: u64,
        /// Snapshot name.
        name: String,
    },
    /// Delete a named snapshot.
    SnapshotDelete {
        /// Sandbox ID.
        id: u64,
        /// Snapshot name.
        name: String,
    },
    /// Update Nix store roots.
    Roots {
        /// Sandbox ID.
        id: u64,
        /// Roots to add.
        add: Vec<String>,
        /// Roots to remove.
        remove: Vec<String>,
    },
    /// Add or replace an attachment.
    Attach {
        /// Sandbox ID.
        id: u64,
        /// Attachment definition.
        attachment: Attachment,
        /// Whether replacing an existing attachment of the same name is allowed.
        replace: bool,
    },
    /// Remove an attachment.
    Detach {
        /// Sandbox ID.
        id: u64,
        /// Attachment name.
        name: String,
    },
    /// Publish an immutable workspace subtree export.
    Export {
        /// Sandbox ID.
        id: u64,
        /// Export name.
        name: String,
        /// Workspace relative subpath.
        subpath: String,
    },
    /// Delete an unattached export.
    ExportDelete {
        /// Sandbox ID.
        id: u64,
        /// Export name.
        name: String,
    },
    /// Mount and return the owner's read-only host view of an export.
    ExportView {
        /// Sandbox ID.
        id: u64,
        /// Export name.
        name: String,
    },
    /// Replace a stopped sandbox's spec.
    Configure {
        /// Sandbox ID.
        id: u64,
        /// Replacement spec.
        spec: Spec,
    },
    /// Add a network allow rule.
    Allow {
        /// Sandbox ID.
        id: u64,
        /// Allow rule to add.
        rule: Allow,
    },
    /// Remove a network allow rule.
    Deny {
        /// Sandbox ID.
        id: u64,
        /// Allow rule to remove.
        rule: Allow,
    },
    /// Replace a sandbox's grant list.
    Share {
        /// Sandbox ID.
        id: u64,
        /// New grants.
        grants: Vec<Grant>,
    },
    /// Empty private build caches.
    CacheClear(u64),
    /// Reconcile/tear down residue on a stopped sandbox.
    Repair(u64),
    /// Atomically stage and hot-swap host-layered Nix configuration modules.
    ConfigSync(u64),
}

/// Authorization dispatch classification for a request (`Sandbox.Wire.Kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// Answered for any host user in `users` or `admins`.
    Global,
    /// Creates a new sandbox.
    Create,
    /// Lifecycle operation on sandbox `id`.
    Operate(u64, Op),
    /// Grant replacement on sandbox `id` (owner/admin only).
    Share(u64),
}

impl Request {
    /// Wire verb string (`do` field).
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Limits => "limits",
            Self::Create { .. } => "create",
            Self::Fork { .. } => "fork",
            Self::Start { .. } => "start",
            Self::Stop(_) => "stop",
            Self::Freeze(_) => "freeze",
            Self::Thaw(_) => "thaw",
            Self::Remove(_) => "remove",
            Self::Status(_) => "status",
            Self::Access(_) => "access",
            Self::Logs(_) => "logs",
            Self::Stats(_) => "stats",
            Self::Wait(_) => "wait",
            Self::Events(_) => "events",
            Self::Snapshots(_) => "snapshots",
            Self::Exports(_) => "exports",
            Self::Sessions(_) => "sessions",
            Self::Exec { .. } => "exec",
            Self::Job { .. } => "job",
            Self::Dial { .. } => "dial",
            Self::Snapshot { .. } => "snapshot",
            Self::SnapshotPublish { .. } => "snapshot-publish",
            Self::Restore { .. } => "restore",
            Self::SnapshotDelete { .. } => "snapshot-delete",
            Self::Roots { .. } => "roots",
            Self::Attach { .. } => "attach",
            Self::Detach { .. } => "detach",
            Self::Export { .. } => "export",
            Self::ExportDelete { .. } => "export-delete",
            Self::ExportView { .. } => "export-view",
            Self::Configure { .. } => "configure",
            Self::Allow { .. } => "allow",
            Self::Deny { .. } => "deny",
            Self::Share { .. } => "share",
            Self::CacheClear(_) => "cache-clear",
            Self::Repair(_) => "repair",
            Self::ConfigSync(_) => "config-sync",
        }
    }

    /// Authorization decision class for this request.
    #[must_use]
    pub const fn kind(&self) -> RequestKind {
        match *self {
            Self::List | Self::Limits => RequestKind::Global,
            Self::Create { .. } => RequestKind::Create,
            Self::Fork { id, child, .. } => RequestKind::Operate(id, Op::Fork(child)),
            Self::Start { id, .. } => RequestKind::Operate(id, Op::Start),
            Self::Stop(id) | Self::Repair(id) => RequestKind::Operate(id, Op::Stop),
            Self::Freeze(id) => RequestKind::Operate(id, Op::Freeze),
            Self::Thaw(id) => RequestKind::Operate(id, Op::Thaw),
            Self::Remove(id) => RequestKind::Operate(id, Op::Remove),
            Self::Status(id)
            | Self::Access(id)
            | Self::Logs(id)
            | Self::Stats(id)
            | Self::Wait(id)
            | Self::Events(id)
            | Self::Snapshots(id)
            | Self::Exports(id)
            | Self::Sessions(id)
            | Self::ExportView { id, .. } => RequestKind::Operate(id, Op::View),
            Self::Exec { id, .. } => RequestKind::Operate(id, Op::Exec),
            Self::Job { id, .. } => RequestKind::Operate(id, Op::Job),
            Self::Dial { id, .. } => RequestKind::Operate(id, Op::Dial),
            Self::Snapshot { id, .. } => RequestKind::Operate(id, Op::Snapshot),
            Self::SnapshotPublish { id, .. } => RequestKind::Operate(id, Op::Export),
            Self::Restore { id, .. } => RequestKind::Operate(id, Op::Restore),
            Self::SnapshotDelete { id, .. } | Self::ExportDelete { id, .. } => {
                RequestKind::Operate(id, Op::Prune)
            }
            Self::Roots { id, .. } | Self::ConfigSync(id) => RequestKind::Operate(id, Op::Update),
            Self::Attach { id, .. } => RequestKind::Operate(id, Op::Attach),
            Self::Detach { id, .. } => RequestKind::Operate(id, Op::Detach),
            Self::Export { id, .. } => RequestKind::Operate(id, Op::Export),
            Self::Configure { id, .. } => RequestKind::Operate(id, Op::Configure),
            Self::Allow { id, .. } | Self::Deny { id, .. } => RequestKind::Operate(id, Op::Rules),
            Self::Share { id, .. } => RequestKind::Share(id),
            Self::CacheClear(id) => RequestKind::Operate(id, Op::CacheClear),
        }
    }

    /// Parses a [`Request`] from JSON following `Reference.WireJson.parseRequest`.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if `"version"` is not `1`, `"do"` is unknown, or
    /// any required request field is missing or invalid.
    pub fn from_json(value: &Value) -> Result<Self, SchemaError> {
        let obj = as_object(value, "request")?;
        if get_u64(obj, "version")? != 1 {
            return Err(field_err("version", "unknown version"));
        }
        let verb = get_str(obj, "do")?;

        match verb {
            "list" => Ok(Self::List),
            "limits" => Ok(Self::Limits),
            "create" => {
                let spec_val = obj
                    .get("spec")
                    .ok_or_else(|| field_err("spec", "missing"))?;
                let grants = get_array_items(obj, "grants")?
                    .into_iter()
                    .map(parse_grant_json)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::Create {
                    spec: Spec::from_json(spec_val)?,
                    grants,
                    seed: get_bool_or(obj, "seed", false)?,
                })
            }
            "fork" => Ok(Self::Fork {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
                child: 0,
            }),
            "start" => Ok(Self::Start {
                id: get_u64(obj, "sandbox")?,
                supplied: supplied_secret_names(obj),
            }),
            "stop" => Ok(Self::Stop(get_u64(obj, "sandbox")?)),
            "freeze" => Ok(Self::Freeze(get_u64(obj, "sandbox")?)),
            "thaw" => Ok(Self::Thaw(get_u64(obj, "sandbox")?)),
            "remove" => Ok(Self::Remove(get_u64(obj, "sandbox")?)),
            "status" => Ok(Self::Status(get_u64(obj, "sandbox")?)),
            "access" => Ok(Self::Access(get_u64(obj, "sandbox")?)),
            "logs" => Ok(Self::Logs(get_u64(obj, "sandbox")?)),
            "stats" => Ok(Self::Stats(get_u64(obj, "sandbox")?)),
            "wait" => Ok(Self::Wait(get_u64(obj, "sandbox")?)),
            "events" => Ok(Self::Events(get_u64(obj, "sandbox")?)),
            "snapshots" => Ok(Self::Snapshots(get_u64(obj, "sandbox")?)),
            "exports" => Ok(Self::Exports(get_u64(obj, "sandbox")?)),
            "sessions" => Ok(Self::Sessions(get_u64(obj, "sandbox")?)),
            "exec" => Ok(Self::Exec {
                id: get_u64(obj, "sandbox")?,
                command: parse_exec_command(obj)?,
            }),
            "job" => {
                let action_val = obj
                    .get("action")
                    .ok_or_else(|| field_err("action", "missing"))?;
                Ok(Self::Job {
                    id: get_u64(obj, "sandbox")?,
                    job: get_u64(obj, "job")?,
                    action: parse_job_action(action_val)?,
                })
            }
            "dial" => Ok(Self::Dial {
                id: get_u64(obj, "sandbox")?,
                port: get_u32(obj, "port")?,
            }),
            "snapshot" => Ok(Self::Snapshot {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
            }),
            "snapshot-publish" => Ok(Self::SnapshotPublish {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
            }),
            "restore" => {
                let id = get_u64(obj, "sandbox")?;
                let name = if let Some(n) = get_opt_str(obj, "name")? {
                    n.to_string()
                } else if let Some(ft) = obj.get("from_terrane") {
                    let ft_obj = as_object(ft, "from_terrane")?;
                    get_str(ft_obj, "ref")?.to_string()
                } else {
                    return Err(field_err("name", "missing restore name or from_terrane"));
                };
                Ok(Self::Restore { id, name })
            }
            "snapshot-delete" => Ok(Self::SnapshotDelete {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
            }),
            "roots" => Ok(Self::Roots {
                id: get_u64(obj, "sandbox")?,
                add: get_str_list(obj, "add")?,
                remove: get_str_list(obj, "remove")?,
            }),
            "attach" => {
                let att_val = obj
                    .get("attachment")
                    .ok_or_else(|| field_err("attachment", "missing"))?;
                Ok(Self::Attach {
                    id: get_u64(obj, "sandbox")?,
                    attachment: Attachment::from_json(att_val)?,
                    replace: get_bool_or(obj, "replace", false)?,
                })
            }
            "detach" => Ok(Self::Detach {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
            }),
            "export" => Ok(Self::Export {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
                subpath: get_opt_str(obj, "subpath")?.unwrap_or("").to_string(),
            }),
            "export-delete" => Ok(Self::ExportDelete {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
            }),
            "export-view" => Ok(Self::ExportView {
                id: get_u64(obj, "sandbox")?,
                name: get_str(obj, "name")?.to_string(),
            }),
            "configure" => {
                let spec_val = obj
                    .get("spec")
                    .ok_or_else(|| field_err("spec", "missing"))?;
                Ok(Self::Configure {
                    id: get_u64(obj, "sandbox")?,
                    spec: Spec::from_json(spec_val)?,
                })
            }
            "allow" => {
                let rule_val = obj
                    .get("rule")
                    .ok_or_else(|| field_err("rule", "missing"))?;
                Ok(Self::Allow {
                    id: get_u64(obj, "sandbox")?,
                    rule: Allow::from_json(rule_val)?,
                })
            }
            "deny" => {
                let rule_val = obj
                    .get("rule")
                    .ok_or_else(|| field_err("rule", "missing"))?;
                Ok(Self::Deny {
                    id: get_u64(obj, "sandbox")?,
                    rule: Allow::from_json(rule_val)?,
                })
            }
            "share" => {
                let grants = get_array_items(obj, "grants")?
                    .into_iter()
                    .map(parse_grant_json)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::Share {
                    id: get_u64(obj, "sandbox")?,
                    grants,
                })
            }
            "cache-clear" => Ok(Self::CacheClear(get_u64(obj, "sandbox")?)),
            "repair" => Ok(Self::Repair(get_u64(obj, "sandbox")?)),
            "config-sync" => Ok(Self::ConfigSync(get_u64(obj, "sandbox")?)),
            other => Err(field_err("do", &format!("unknown verb {other}"))),
        }
    }
}

/// Parses a single JSON grant object (`{"user": UID, "role": ROLE}` or `{"group": GID, "role": ROLE}`).
///
/// # Errors
/// Returns [`SchemaError`] if `role` is unknown or neither/both of `user` and `group` are set.
pub fn parse_grant_json(value: &Value) -> Result<Grant, SchemaError> {
    let obj = as_object(value, "grant")?;
    let share = match get_str(obj, "role")? {
        "viewer" => Share::Viewer,
        "operator" => Share::Operator,
        other => return Err(field_err("role", &format!("unknown role {other}"))),
    };
    let user = get_opt_u32(obj, "user")?;
    let group = get_opt_u32(obj, "group")?;
    match (user, group) {
        (Some(uid), None) => Ok(Grant {
            subject: Subject::User(uid),
            share,
        }),
        (None, Some(gid)) => Ok(Grant {
            subject: Subject::Group(gid),
            share,
        }),
        _ => Err(field_err(
            "grant",
            "a grant names exactly one of user and group",
        )),
    }
}

/// Serializes a [`Grant`] to its canonical JSON wire representation.
#[must_use]
pub fn grant_to_json(grant: &Grant) -> Value {
    let mut obj = Map::new();
    match grant.subject {
        Subject::User(uid) => {
            obj.insert("user".to_string(), Value::from(uid));
        }
        Subject::Group(gid) => {
            obj.insert("group".to_string(), Value::from(gid));
        }
    }
    obj.insert("role".to_string(), Value::from(grant.share.as_str()));
    Value::Object(obj)
}

fn parse_job_action(value: &Value) -> Result<JobAction, SchemaError> {
    match value {
        Value::String(s) => match s.as_str() {
            "list" => Ok(JobAction::List),
            "logs" => Ok(JobAction::Logs),
            "wait" => Ok(JobAction::Wait),
            other => Err(field_err("action", &format!("unknown action {other}"))),
        },
        Value::Object(obj) => Ok(JobAction::Kill(get_u32(obj, "kill")?)),
        _ => Err(field_err("action", "expected string or kill object")),
    }
}

/// Validates an `exec` command environment variable name.
///
/// Rejects empty names, names exceeding 128 bytes, `'='`, `'\0'`, and any
/// ASCII control character, while allowing valid lowercase and uppercase
/// names such as `http_proxy` or `LC_ALL`.
#[must_use]
pub fn valid_exec_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('=')
        && !name.contains('\0')
        && !name.chars().any(|c| c.is_ascii_control())
}

/// Validates an `exec` command environment variable value (`<= 4096` bytes, no NUL).
#[must_use]
pub fn valid_exec_env_value(value: &str) -> bool {
    value.len() <= 4096 && !value.contains('\0')
}

fn parse_exec_command(obj: &Map<String, Value>) -> Result<ExecCommand, SchemaError> {
    let limit = match obj.get("limit") {
        None | Some(Value::Null) => DEFAULT_LIMIT,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| field_err("limit", "expected non-negative integer"))?,
    };
    let env_items = get_array_items(obj, "env")?;
    if env_items.len() > MAX_ENV {
        return Err(field_err("env", "too many environment entries"));
    }
    let mut env = Vec::with_capacity(env_items.len());
    for item in env_items {
        let (name, value) = parse_env_entry(item)?;
        if !valid_exec_env_name(&name) {
            return Err(field_err("env", "invalid environment variable name"));
        }
        if !valid_exec_env_value(&value) {
            return Err(field_err("env", "invalid environment variable value"));
        }
        env.push((name, value));
    }
    Ok(ExecCommand {
        argv: get_str_list(obj, "argv")?,
        env,
        user: get_opt_u32(obj, "user")?,
        group: get_opt_u32(obj, "group")?,
        workdir: get_opt_str(obj, "workdir")?.map(str::to_string),
        tty: get_bool_or(obj, "tty", false)?,
        detach: get_bool_or(obj, "detach", false)?,
        limit,
    })
}

fn supplied_secret_names(obj: &Map<String, Value>) -> Vec<String> {
    match obj.get("secrets") {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// Wire reply outcome (`Sandbox.Wire.Result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireResult {
    /// Decision returned by `Authz`/`System`/`Observe`.
    Decided(Response),
    /// Malformed request or spec (`Spec.problems`).
    Invalid,
    /// Spec outside host policy (`HostPolicy.refusals`).
    Refused,
    /// Helper invocation failed; sandbox returned to `stopped`.
    Failed,
}

impl WireResult {
    /// Canonical wire `result` string.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Decided(resp) => resp.as_str(),
            Self::Invalid => "invalid",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }

    /// Parses a wire `result` string back into [`WireResult`].
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ok" => Some(Self::Decided(Response::Ok)),
            "denied" => Some(Self::Decided(Response::Denied)),
            "notFound" => Some(Self::Decided(Response::NotFound)),
            "conflict" => Some(Self::Decided(Response::Conflict)),
            "rejected" => Some(Self::Decided(Response::Rejected)),
            "exhausted" => Some(Self::Decided(Response::Exhausted)),
            "unavailable" => Some(Self::Decided(Response::Unavailable)),
            "invalid" => Some(Self::Invalid),
            "refused" => Some(Self::Refused),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    /// CLI exit status code (`Sandbox.Wire.Result.exitCode`).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Decided(Response::Ok) => 0,
            Self::Failed => 1,
            Self::Decided(Response::Denied) => 3,
            Self::Decided(Response::NotFound) => 4,
            Self::Decided(Response::Conflict) => 5,
            Self::Decided(Response::Rejected) => 6,
            Self::Decided(Response::Exhausted) => 7,
            Self::Decided(Response::Unavailable) => 8,
            Self::Invalid => 9,
            Self::Refused => 10,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_exec_command_validates_env_count_names_and_values() {
        let valid_req = json!({
            "version": 1,
            "do": "exec",
            "sandbox": 7,
            "argv": ["env"],
            "env": [
                {"name": "LC_ALL", "value": "C.UTF-8"},
                {"name": "http_proxy", "value": "http://10.207.0.1:3128"},
                {"name": "_CUSTOM_1", "value": ""}
            ]
        });
        assert!(Request::from_json(&valid_req).is_ok());

        // Count > MAX_ENV must be rejected.
        let too_many_env: Vec<Value> = (0..=MAX_ENV)
            .map(|i| json!({"name": format!("VAR_{i}"), "value": "x"}))
            .collect();
        let req = json!({
            "version": 1,
            "do": "exec",
            "sandbox": 7,
            "argv": ["env"],
            "env": too_many_env
        });
        assert!(Request::from_json(&req).is_err());

        // Malformed env names must be rejected.
        let overlong_name = "A".repeat(129);
        for bad_name in [
            "",
            "FOO=BAR",
            "FOO\0BAR",
            "FOO\nBAR",
            "FOO\rBAR",
            "FOO\x1bBAR",
            overlong_name.as_str(),
        ] {
            let req = json!({
                "version": 1,
                "do": "exec",
                "sandbox": 7,
                "argv": ["env"],
                "env": [{"name": bad_name, "value": "ok"}]
            });
            assert!(
                Request::from_json(&req).is_err(),
                "expected env name {bad_name:?} to be rejected"
            );
        }

        // Malformed env values (NUL or > 4096 bytes) must be rejected.
        let overlong_val = "x".repeat(4097);
        for bad_val in ["abc\0def", overlong_val.as_str()] {
            let req = json!({
                "version": 1,
                "do": "exec",
                "sandbox": 7,
                "argv": ["env"],
                "env": [{"name": "OK", "value": bad_val}]
            });
            assert!(
                Request::from_json(&req).is_err(),
                "expected env value len={} to be rejected",
                bad_val.len()
            );
        }

        // Exact 4096-byte value is permitted.
        let max_val = "x".repeat(4096);
        let req = json!({
            "version": 1,
            "do": "exec",
            "sandbox": 7,
            "argv": ["env"],
            "env": [{"name": "OK", "value": max_val}]
        });
        assert!(Request::from_json(&req).is_ok());
    }
}
