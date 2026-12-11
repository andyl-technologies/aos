//! PID 1 (`aos-sbx-init`) reply frames, control signals, PTY verification,
//! command environments, and job capture accounting.
//!
//! Mirrors `Sandbox.Init` and `Sandbox.Exec`.

use crate::lifecycle::{Op, Phase, next};
use crate::spec::Spec;
use crate::wire::ExecCommand;

/// Default capture limit for detached command output (`1 MiB`).
pub const DEFAULT_LIMIT: u64 = 1_048_576;

/// Maximum concurrent commands and finished job records in one sandbox.
pub const MAX_CMDS: usize = 32;

/// Linux `DEVPTS_SUPER_MAGIC` (`0x1cd1`).
pub const DEVPTS_SUPER_MAGIC: u64 = 7_377;

/// Signals a client may ask PID 1 to deliver to a command's process group.
pub const ALLOWED_SIGNALS: [u32; 9] = [1, 2, 3, 9, 10, 12, 15, 18, 19];

/// Fixed 8-byte reply frame sent from `aos-sbx-init` to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Command started (carrying detached job number, or `0` when attached).
    Started(u16),
    /// Command exited normally with exit code `0..=255`.
    Exited(u8),
    /// Command terminated by signal `1..=64`.
    Signaled(u8),
    /// Request failed with `errno` (`1..4096`).
    Failed(u16),
}

impl Reply {
    /// Returns whether the reply's payload number is within protocol bounds.
    #[must_use]
    pub const fn valid(self) -> bool {
        match self {
            Self::Started(_) => true,
            Self::Exited(_) => true,
            Self::Signaled(sig) => sig >= 1 && sig <= 64,
            Self::Failed(err) => err >= 1 && err < 4_096,
        }
    }

    /// Encodes this reply into its 8-byte wire frame.
    #[must_use]
    pub const fn encode(self) -> [u8; 8] {
        let (tag, num): (u8, u16) = match self {
            Self::Started(n) => (1, n),
            Self::Exited(n) => (2, n as u16),
            Self::Signaled(n) => (3, n as u16),
            Self::Failed(n) => (4, n),
        };
        let [hi, lo] = num.to_be_bytes();
        [tag, 0, 0, 0, 0, 0, hi, lo]
    }

    /// Decodes an 8-byte PID 1 reply frame, returning `None` on any malformed frame.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [tag, 0, 0, 0, 0, 0, high, low] = *bytes else {
            return None;
        };
        let number = u16::from_be_bytes([high, low]);
        let reply = match tag {
            1 => Self::Started(number),
            2 => Self::Exited(u8::try_from(number).ok()?),
            3 => Self::Signaled(u8::try_from(number).ok()?),
            4 => Self::Failed(number),
            _ => return None,
        };
        if reply.valid() { Some(reply) } else { None }
    }
}

/// Control frame sent from the client to PID 1 after the initial request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Deliver a signal to the command's process group.
    Signal(u8),
}

impl Control {
    /// Encodes this control frame into 8 bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; 8] {
        match self {
            Self::Signal(sig) => [16, 0, 0, 0, 0, 0, 0, sig],
        }
    }

    /// Decodes an 8-byte control frame from the client.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [16, 0, 0, 0, 0, 0, 0, sig] = *bytes else {
            return None;
        };
        if ALLOWED_SIGNALS.contains(&u32::from(sig)) {
            Some(Self::Signal(sig))
        } else {
            None
        }
    }
}

/// Maps the final PID 1 reply (or disconnect) to the CLI exit status byte.
#[must_use]
pub const fn exit_status(reply: Option<Reply>) -> u8 {
    match reply {
        Some(Reply::Exited(code)) => code,
        Some(Reply::Signaled(sig)) => 128 + sig,
        Some(Reply::Failed(_)) => 126,
        Some(Reply::Started(_)) | None => 255,
    }
}

/// Metadata extracted via `fstat`/`fstatfs` from a descriptor returned by PID 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    /// Whether `S_ISCHR(st_mode)`.
    pub character: bool,
    /// Device major number.
    pub major: u32,
    /// Device minor number.
    pub minor: u32,
    /// Filesystem `f_type` magic number.
    pub magic: u64,
}

/// Verifies that a received FD is a kernel `devpts` PTY master `(5, 2)`.
#[must_use]
pub const fn accept_pty(desc: Descriptor) -> bool {
    desc.character && desc.major == 5 && desc.minor == 2 && desc.magic == DEVPTS_SUPER_MAGIC
}

/// Value of one environment variable passed to PID 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvValue {
    /// Literal string value.
    Literal(String),
    /// Reference to a delivered credential file `/run/host/credentials/<name>`.
    Credential(String),
}

/// Target user account information resolved inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Login username.
    pub name: String,
    /// Home directory.
    pub home: String,
    /// Login shell.
    pub shell: String,
}

fn set_env(env: &mut Vec<(String, EnvValue)>, key: String, value: EnvValue) {
    env.retain(|(existing, _)| existing != &key);
    env.push((key, value));
}

/// Computes the exact environment for a command spawned in a sandbox.
#[must_use]
pub fn environment(
    spec: &Spec,
    account: &Account,
    command: &ExecCommand,
    term: Option<&str>,
) -> Vec<(String, EnvValue)> {
    let mut entries: Vec<(String, EnvValue)> = Vec::new();

    let fixed = [
        (
            "PATH",
            "/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin",
        ),
        ("HOME", account.home.as_str()),
        ("USER", account.name.as_str()),
        ("LOGNAME", account.name.as_str()),
        ("SHELL", account.shell.as_str()),
        ("CREDENTIALS_DIRECTORY", "/run/host/credentials"),
    ];
    for (k, v) in fixed {
        set_env(
            &mut entries,
            k.to_string(),
            EnvValue::Literal(v.to_string()),
        );
    }

    if command.tty
        && let Some(term_val) = term
    {
        set_env(
            &mut entries,
            "TERM".to_string(),
            EnvValue::Literal(term_val.to_string()),
        );
    }

    for secret in &spec.secrets {
        if let Some(env_name) = &secret.env {
            set_env(
                &mut entries,
                env_name.clone(),
                EnvValue::Credential(secret.name.clone()),
            );
        }
    }

    for socket in &spec.sockets {
        if let Some(env_name) = &socket.env {
            set_env(
                &mut entries,
                env_name.clone(),
                EnvValue::Literal(format!("/run/host/sockets/{}", socket.name)),
            );
        }
    }

    for (k, v) in &spec.env {
        set_env(&mut entries, k.clone(), EnvValue::Literal(v.clone()));
    }

    for (k, v) in &command.env {
        set_env(&mut entries, k.clone(), EnvValue::Literal(v.clone()));
    }

    entries
}

/// Resolves the command working directory (request override, else spec default).
#[must_use]
pub fn workdir<'a>(spec: &'a Spec, command: &'a ExecCommand) -> &'a str {
    command.workdir.as_deref().unwrap_or(spec.workdir.as_str())
}

/// Resolves the command `(uid, gid)` (request overrides, else spec defaults).
#[must_use]
pub const fn identity(spec: &Spec, command: &ExecCommand) -> (u32, u32) {
    let uid = match command.user {
        Some(u) => u,
        None => spec.user,
    };
    let gid = match command.group {
        Some(g) => g,
        None => spec.group,
    };
    (uid, gid)
}

// --- Abstract command / job capture model (`Sandbox.Exec`) ---

/// Running command or finished detached job record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdRecord {
    /// Monotonic command number within this sandbox run.
    pub id: u64,
    /// Whether the command outlives its client connection.
    pub detached: bool,
    /// Exit status once finished.
    pub done: Option<u64>,
    /// Output capture cap in bytes.
    pub limit: u64,
    /// Captured bytes kept so far.
    pub captured: u64,
    /// Overflow bytes discarded after `limit`.
    pub dropped: u64,
    /// Total bytes written by the command.
    pub written: u64,
}

impl CmdRecord {
    /// Accounts for `bytes` of newly produced output within `self.limit`.
    pub fn write(&mut self, bytes: u64) {
        let room = self.limit.saturating_sub(self.captured);
        let kept = bytes.min(room);
        self.captured += kept;
        self.dropped += bytes - kept;
        self.written += bytes;
    }
}

/// Command state tracked alongside sandbox lifecycle phase (`Sandbox.Exec.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecState {
    /// Current sandbox phase.
    pub phase: Phase,
    /// Next command ID.
    pub next_id: u64,
    /// Active commands and retained detached job records (newest first).
    pub cmds: Vec<CmdRecord>,
}

/// Event applied to [`ExecState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecEvent {
    /// Daemon lifecycle operation.
    Op(Op),
    /// Spawn a command.
    Spawn {
        /// Whether detached.
        detached: bool,
        /// Output capture limit.
        limit: u64,
    },
    /// Client disconnected from command `id`.
    Drop(u64),
    /// Command `id` wrote `bytes` of output.
    Write {
        /// Command ID.
        id: u64,
        /// Number of bytes written.
        bytes: u64,
    },
    /// Command `id` exited with `code`.
    Exit {
        /// Command ID.
        id: u64,
        /// Exit code.
        code: u64,
    },
    /// Sandbox PID 1 exited or unit was killed.
    UnitExit,
    /// Host rebooted.
    Boot,
}

impl ExecState {
    /// Initial stopped state with zero commands.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Stopped,
            next_id: 0,
            cmds: Vec::new(),
        }
    }

    /// Applies one [`ExecEvent`], returning `None` if invalid in the current phase.
    #[must_use]
    pub fn step(&self, event: ExecEvent) -> Option<Self> {
        let mut st = self.clone();
        match event {
            ExecEvent::Op(op) => {
                let next_phase = next(st.phase, op)?;
                st.phase = next_phase;
                if matches!(op, Op::Stop) {
                    st.cmds.clear();
                }
                Some(st)
            }
            ExecEvent::Spawn { detached, limit } => {
                if st.phase == Phase::Running && st.cmds.len() < MAX_CMDS {
                    let rec = CmdRecord {
                        id: st.next_id,
                        detached,
                        done: None,
                        limit,
                        captured: 0,
                        dropped: 0,
                        written: 0,
                    };
                    st.next_id += 1;
                    st.cmds.insert(0, rec);
                    Some(st)
                } else {
                    None
                }
            }
            ExecEvent::Drop(id) => {
                st.cmds.retain(|c| c.detached || c.id != id);
                Some(st)
            }
            ExecEvent::Write { id, bytes } => {
                if st.phase == Phase::Running {
                    for cmd in &mut st.cmds {
                        if cmd.id == id {
                            cmd.write(bytes);
                        }
                    }
                    Some(st)
                } else {
                    None
                }
            }
            ExecEvent::Exit { id, code } => {
                if st.phase == Phase::Running {
                    st.cmds.retain(|c| c.detached || c.id != id);
                    for cmd in &mut st.cmds {
                        if cmd.id == id {
                            cmd.done = Some(code);
                        }
                    }
                    Some(st)
                } else {
                    None
                }
            }
            ExecEvent::UnitExit => {
                st.phase = st.phase.on_exit();
                st.cmds.clear();
                Some(st)
            }
            ExecEvent::Boot => {
                st.phase = st.phase.on_boot();
                st.cmds.clear();
                Some(st)
            }
        }
    }
}

impl Default for ExecState {
    fn default() -> Self {
        Self::new()
    }
}
