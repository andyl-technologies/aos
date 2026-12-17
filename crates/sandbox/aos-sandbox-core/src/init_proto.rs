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
///
/// Precedence order (later entries override earlier ones):
/// 1. Account/default variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`)
/// 2. `TERM` (only when `command.tty` is `true` and `term` is `Some`)
/// 3. `spec.env`
/// 4. `command.env`
/// 5. Host-managed bindings (`spec.secrets` `secret.env`, `spec.sockets`
///    `socket.env`, and `CREDENTIALS_DIRECTORY`), applied last so callers
///    cannot shadow or overwrite them.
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

    for (k, v) in &spec.env {
        set_env(&mut entries, k.clone(), EnvValue::Literal(v.clone()));
    }

    for (k, v) in &command.env {
        set_env(&mut entries, k.clone(), EnvValue::Literal(v.clone()));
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

    set_env(
        &mut entries,
        "CREDENTIALS_DIRECTORY".to_string(),
        EnvValue::Literal("/run/host/credentials".to_string()),
    );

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nesting::NestingSpec;
    use crate::spec::{InitMode, Limits, Network, Secret, SecretSource, Socket};

    #[test]
    fn host_managed_env_vars_cannot_be_overwritten_by_spec_or_command() {
        let spec = Spec {
            version: 1,
            name: "s".to_string(),
            base: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string(),
            roots: Vec::new(),
            limits: Limits {
                memory: 268_435_456,
                cpu: 200,
                tasks: 256,
                disk: 1_073_741_824,
            },
            fuse: false,
            kvm: false,
            network: Network::default(),
            attachments: Vec::new(),
            secrets: vec![Secret {
                name: "token".to_string(),
                source: SecretSource::Supplied,
                env: Some("API_TOKEN".to_string()),
            }],
            sockets: vec![Socket {
                name: "agent".to_string(),
                path: "/run/user/1000/agent.sock".to_string(),
                env: Some("SSH_AUTH_SOCK".to_string()),
            }],
            caches: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: vec![
                (
                    "CREDENTIALS_DIRECTORY".to_string(),
                    "/tmp/fake-creds".to_string(),
                ),
                ("API_TOKEN".to_string(), "spec-spoof".to_string()),
                ("SSH_AUTH_SOCK".to_string(), "/tmp/spec-sock".to_string()),
                ("FOO".to_string(), "from-spec".to_string()),
            ],
            init_mode: InitMode::Systemd,
            nesting: NestingSpec::default(),
        };
        let account = Account {
            name: "dev".to_string(),
            home: "/home/dev".to_string(),
            shell: "/bin/sh".to_string(),
        };
        let command = ExecCommand {
            argv: vec!["env".to_string()],
            env: vec![
                (
                    "CREDENTIALS_DIRECTORY".to_string(),
                    "/tmp/cmd-creds".to_string(),
                ),
                ("API_TOKEN".to_string(), "cmd-spoof".to_string()),
                ("SSH_AUTH_SOCK".to_string(), "/tmp/cmd-sock".to_string()),
                ("FOO".to_string(), "from-cmd".to_string()),
            ],
            user: None,
            group: None,
            workdir: None,
            tty: false,
            detach: false,
            limit: DEFAULT_LIMIT,
        };

        let env = environment(&spec, &account, &command, None);
        let lookup =
            |key: &str| -> Option<&EnvValue> { env.iter().find(|(k, _)| k == key).map(|(_, v)| v) };

        assert_eq!(
            lookup("CREDENTIALS_DIRECTORY"),
            Some(&EnvValue::Literal("/run/host/credentials".to_string()))
        );
        assert_eq!(
            lookup("API_TOKEN"),
            Some(&EnvValue::Credential("token".to_string()))
        );
        assert_eq!(
            lookup("SSH_AUTH_SOCK"),
            Some(&EnvValue::Literal("/run/host/sockets/agent".to_string()))
        );
        assert_eq!(
            lookup("FOO"),
            Some(&EnvValue::Literal("from-cmd".to_string()))
        );
    }
}
