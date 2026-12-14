//! Host filesystem paths, systemd unit names, and network interface names.
//!
//! Mirrors `Sandbox.Layout`. Every path, unit, and interface is derived from
//! the numeric sandbox identifier so user-chosen sandbox names never enter
//! host paths or unit names.

/// Root directory for persistent sandbox state on the XFS pool.
pub const STATE_ROOT: &str = "/var/lib/aos-sandbox";

/// Root directory for ephemeral runtime sandbox state (`/run`).
pub const RUN_ROOT: &str = "/run/aos-sandbox";

/// Exclusive upper bound on sandbox identifiers (`10^12`), keeping `sbx<ID>`
/// within the Linux 15-character `IFNAMSIZ` limit.
pub const MAX_ID: u64 = 1_000_000_000_000;

/// Takes the next sandbox identifier and returns `(id, next_id)`, or `None`
/// once identifiers are exhausted (`Sandbox.Ids.take`).
#[must_use]
pub const fn take_id(next: u64) -> Option<(u64, u64)> {
    if next < MAX_ID {
        Some((next, next + 1))
    } else {
        None
    }
}

/// Slice holding every sandbox service unit.
pub const SLICE: &str = "aos-sandbox.slice";

/// Returns the nested systemd cgroupv2 slice name placing children of sandbox
/// `parent_id` directly beneath [`SLICE`] (`aos-sandbox-sbx-<P>.slice`),
/// hard-capping descendant RAM/CPU/tasks inside `parent_id`'s slice.
#[must_use]
pub fn child_slice(parent_id: u64) -> String {
    format!("aos-sandbox-sbx-{parent_id}.slice")
}

/// Interface name inside every sandbox's network namespace.
pub const GUEST_INTERFACE: &str = "host0";

/// Default host policy file path.
pub const POLICY_PATH: &str = "/etc/aos/sandbox/policy.json";

/// Persistent item within a sandbox's state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item<'a> {
    /// Per-sandbox `flock` file.
    Lock,
    /// Immutable creation metadata (`meta.json`).
    Record,
    /// Current sandbox spec (`spec.json`).
    Spec,
    /// Grant list (`access.json`).
    Access,
    /// Overlay upper layer directory.
    Upper,
    /// Overlay workdir.
    OverlayWork,
    /// Workspace directory mounted at `/work`.
    Work,
    /// Indirect Nix GC root symlinks.
    GcRoots,
    /// Host-layered Nix configuration modules bind-mounted read-only at `/run/host/config`.
    Config,
    /// Named snapshot directory.
    Snapshot(&'a str),
    /// Named immutable export directory.
    Exported(&'a str),
    /// Indexed build cache directory.
    Cache(usize),
}

impl Item<'_> {
    /// Returns the path relative to the sandbox's persistent directory.
    #[must_use]
    pub fn relative(&self) -> String {
        match self {
            Self::Lock => "lock".to_string(),
            Self::Record => "meta.json".to_string(),
            Self::Spec => "spec.json".to_string(),
            Self::Access => "access.json".to_string(),
            Self::Upper => "upper".to_string(),
            Self::OverlayWork => "overlay-work".to_string(),
            Self::Work => "work".to_string(),
            Self::GcRoots => "gcroots".to_string(),
            Self::Config => "config".to_string(),
            Self::Snapshot(name) => format!("snapshots/{name}"),
            Self::Exported(name) => format!("exports/{name}"),
            Self::Cache(index) => format!("caches/{index}"),
        }
    }

    /// Returns the absolute host path of this persistent item for `id`.
    #[must_use]
    pub fn path(&self, id: u64) -> String {
        format!("{}/{}", sandbox_dir(id), self.relative())
    }
}

/// Ephemeral runtime item under [`RUN_ROOT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Runtime<'a> {
    /// Mounted overlay root passed to `systemd-nspawn --directory=`.
    Root,
    /// Shared staging mount for the sandbox's writable XFS-quota `/nix/store` and lower closure submounts.
    Store,
    /// Shared staging directory for attachment mounts.
    Mnt,
    /// Shared staging directory for host-layered Nix configuration modules.
    Config,
    /// Shared staging directory for host-injected store root profile (`bin/`, `sbin/`).
    HostProfile,
    /// PID 1 command `SOCK_SEQPACKET` socket (host-only, mode `0600`).
    ExecSocket,
    /// Directory holding staged secrets during start.
    Secrets,
    /// Single staged secret file.
    Secret(&'a str),
    /// Directory holding forwarded socket listeners.
    Sockets,
    /// Single forwarded socket listener path.
    Socket(&'a str),
    /// Generated `/etc/resolv.conf` bind-mounted read-only.
    ResolvConf,
    /// Per-sandbox attenuated daemon socket bind-mounted at `/run/host/sandbox.sock`
    /// when `spec.nesting.max_depth > 0`.
    ChildSocket,
    /// Per-sandbox `aos-build-broker` Nix worker socket bind-mounted at
    /// `/run/host/build.sock` when `spec.nesting.build_broker` is enabled.
    BuildSocket,
    /// Per-sandbox `aos-build-broker` REAPI v2 + RemoteAsset gRPC socket
    /// bind-mounted at `/run/host/reapi.sock` when `spec.nesting.build_broker` is enabled.
    ReapiSocket,
}

impl Runtime<'_> {
    /// Returns the path relative to the sandbox's runtime directory.
    #[must_use]
    pub fn relative(&self) -> String {
        match self {
            Self::Root => "root".to_string(),
            Self::Store => "store".to_string(),
            Self::Mnt => "mnt".to_string(),
            Self::Config => "config".to_string(),
            Self::HostProfile => "host-profile".to_string(),
            Self::ExecSocket => "exec.sock".to_string(),
            Self::Secrets => "secrets".to_string(),
            Self::Secret(name) => format!("secrets/{name}"),
            Self::Sockets => "sockets".to_string(),
            Self::Socket(name) => format!("sockets/{name}"),
            Self::ResolvConf => "resolv.conf".to_string(),
            Self::ChildSocket => "child.sock".to_string(),
            Self::BuildSocket => "build.sock".to_string(),
            Self::ReapiSocket => "reapi.sock".to_string(),
        }
    }

    /// Returns the absolute host path of this runtime item for `id`.
    #[must_use]
    pub fn path(&self, id: u64) -> String {
        format!("{}/{}", run_dir(id), self.relative())
    }
}

/// Persistent directory for sandbox `id`.
#[must_use]
pub fn sandbox_dir(id: u64) -> String {
    format!("{STATE_ROOT}/sandboxes/{id}")
}

/// Runtime directory for sandbox `id`.
#[must_use]
pub fn run_dir(id: u64) -> String {
    format!("{RUN_ROOT}/{id}")
}

/// Path to the daemon's Unix domain socket.
#[must_use]
pub fn daemon_socket() -> String {
    format!("{RUN_ROOT}/daemon.sock")
}

/// Path to the host-level `aos-build-broker` Nix worker Unix domain socket.
#[must_use]
pub fn host_build_socket() -> String {
    format!("{RUN_ROOT}/host-build.sock")
}

/// Path to the monotonically increasing `next-id` counter file.
#[must_use]
pub fn next_id_file() -> String {
    format!("{STATE_ROOT}/next-id")
}

/// Path to the host-wide `flock` file.
#[must_use]
pub fn host_lock() -> String {
    format!("{STATE_ROOT}/lock")
}

/// Path to sandbox `id`'s bind-mounted network namespace.
#[must_use]
pub fn netns(id: u64) -> String {
    format!("{RUN_ROOT}/netns/{id}")
}

/// Path to the owner's read-only, `noexec` host view of export `name`.
#[must_use]
pub fn view(owner: u32, id: u64, name: &str) -> String {
    format!("{RUN_ROOT}/views/{owner}/{id}/{name}")
}

/// Systemd unit name for sandbox `id`.
#[must_use]
pub fn unit(id: u64) -> String {
    format!("aos-sandbox-{id}.service")
}

/// Systemd unit prefix (without `.socket`/`.service`) for published port `index`.
#[must_use]
pub fn publish_unit(id: u64, index: usize) -> String {
    format!("aos-sandbox-{id}-pub-{index}")
}

/// Systemd unit prefix (without `.socket`/`.service`) for forwarded socket `name`.
#[must_use]
pub fn socket_unit(id: u64, name: &str) -> String {
    format!("aos-sandbox-{id}-sock-{name}")
}

/// Host veth interface name for sandbox `id`.
#[must_use]
pub fn interface(id: u64) -> String {
    format!("sbx{id}")
}
