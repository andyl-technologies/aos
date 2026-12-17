//! Fixed sandbox confinement profile.
//!
//! Mirrors `Sandbox.Confine`. Standard (`InitMode::Systemd`) and direct-PID-1
//! ephemeral (`InitMode::Ephemeral`) sandboxes run under fixed capability,
//! syscall, address-family, PID 1 seccomp, and sysctl profiles; a spec may
//! optionally grant only `/dev/fuse`.

use crate::spec::InitMode;

/// Default bounding set given by `systemd-nspawn` 261 without private networking.
pub const NSPAWN_CAPS: [&str; 26] = [
    "CAP_AUDIT_CONTROL",
    "CAP_AUDIT_WRITE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_IPC_OWNER",
    "CAP_KILL",
    "CAP_LEASE",
    "CAP_LINUX_IMMUTABLE",
    "CAP_MKNOD",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_CHROOT",
    "CAP_SYS_NICE",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TTY_CONFIG",
];

/// Capabilities dropped via `--drop-capability=` in standard (`systemd`) mode.
pub const DROPPED_CAPS: [&str; 8] = [
    "CAP_AUDIT_CONTROL",
    "CAP_AUDIT_WRITE",
    "CAP_SYS_BOOT",
    "CAP_MKNOD",
    "CAP_NET_RAW",
    "CAP_NET_BROADCAST",
    "CAP_LINUX_IMMUTABLE",
    "CAP_SYS_TTY_CONFIG",
];

/// Capabilities dropped via `--drop-capability=` for direct-PID-1 ephemeral
/// build workers (`InitMode::Ephemeral`).
pub const EPHEMERAL_DROPPED_CAPS: [&str; 13] = [
    "CAP_AUDIT_CONTROL",
    "CAP_AUDIT_WRITE",
    "CAP_SYS_BOOT",
    "CAP_MKNOD",
    "CAP_NET_RAW",
    "CAP_NET_BROADCAST",
    "CAP_LINUX_IMMUTABLE",
    "CAP_SYS_TTY_CONFIG",
    "CAP_SYS_ADMIN",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RESOURCE",
    "CAP_SETFCAP",
    "CAP_SYS_CHROOT",
];

/// Returns the capability drop list for `mode`.
#[must_use]
pub const fn dropped_caps_for(mode: InitMode) -> &'static [&'static str] {
    match mode {
        InitMode::Systemd => &DROPPED_CAPS,
        InitMode::Ephemeral => &EPHEMERAL_DROPPED_CAPS,
    }
}

/// Capabilities forbidden from every sandbox bounding set.
pub const FORBIDDEN_CAPS: [&str; 18] = [
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_TIME",
    "CAP_SYS_BOOT",
    "CAP_BPF",
    "CAP_PERFMON",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_MKNOD",
    "CAP_AUDIT_CONTROL",
    "CAP_AUDIT_READ",
    "CAP_MAC_ADMIN",
    "CAP_MAC_OVERRIDE",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_CHECKPOINT_RESTORE",
    "CAP_SYS_PACCT",
];

/// System calls removed from nspawn's allow list (`--system-call-filter=~...`)
/// in standard (`systemd`) mode.
pub const DENIED_SYSCALLS: [&str; 7] = [
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "userfaultfd",
    "add_key",
    "keyctl",
    "request_key",
];

/// System calls removed from nspawn's allow list for direct-PID-1 ephemeral
/// build workers (`InitMode::Ephemeral`).
pub const EPHEMERAL_DENIED_SYSCALLS: [&str; 18] = [
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "userfaultfd",
    "add_key",
    "keyctl",
    "request_key",
    "unshare",
    "setns",
    "clone3",
    "bpf",
    "perf_event_open",
    "ptrace",
    "mount",
    "fsopen",
    "fsmount",
    "move_mount",
    "open_tree",
];

/// Linux `clone(2)` namespace-creation flags denied in ephemeral build workers
/// (`CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
/// CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`).
pub const EPHEMERAL_BLOCKED_CLONE_FLAGS: u32 =
    0x0002_0000 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;

/// Returns the denied system call list for `mode`.
#[must_use]
pub const fn denied_syscalls_for(mode: InitMode) -> &'static [&'static str] {
    match mode {
        InitMode::Systemd => &DENIED_SYSCALLS,
        InitMode::Ephemeral => &EPHEMERAL_DENIED_SYSCALLS,
    }
}

/// Socket address families allowed inside standard sandboxes
/// (`--restrict-address-families=`).
pub const FAMILIES: [&str; 4] = ["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"];

/// Socket address families allowed inside ephemeral build workers (blocks all
/// `AF_NETLINK` families).
pub const EPHEMERAL_FAMILIES: [&str; 3] = ["AF_UNIX", "AF_INET", "AF_INET6"];

/// Returns the allowed socket address families for `mode`.
#[must_use]
pub const fn families_for(mode: InitMode) -> &'static [&'static str] {
    match mode {
        InitMode::Systemd => &FAMILIES,
        InitMode::Ephemeral => &EPHEMERAL_FAMILIES,
    }
}

/// Seccomp rule installed by `aos-sbx-init` before reading any payload data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InitRule {
    /// Reject any non-x86-64 ABI (i386/x32) syscall with `EPERM`.
    ForeignAbi,
    /// Reject `socket(AF_NETLINK, _, NETLINK_NETFILTER)` with `EPERM`.
    NetfilterSocket,
    /// Reject `ioctl(_, TIOCSTI, _)` with `EPERM`.
    TerminalInject,
    /// Reject `clone3` (`ENOSYS`) and `clone` with any `CLONE_NEW*` namespace
    /// flag (`EPERM`) in ephemeral build workers.
    CloneNamespace,
}

/// Ordered seccomp filter rules installed by PID 1 in standard (`systemd`) mode.
pub const INIT_RULES: [InitRule; 3] = [
    InitRule::ForeignAbi,
    InitRule::NetfilterSocket,
    InitRule::TerminalInject,
];

/// Ordered seccomp filter rules installed by PID 1 in direct-PID-1 ephemeral
/// build workers (`InitMode::Ephemeral`).
pub const EPHEMERAL_INIT_RULES: [InitRule; 4] = [
    InitRule::ForeignAbi,
    InitRule::NetfilterSocket,
    InitRule::TerminalInject,
    InitRule::CloneNamespace,
];

/// Returns the PID 1 seccomp rule list for `mode`.
#[must_use]
pub const fn init_rules_for(mode: InitMode) -> &'static [InitRule] {
    match mode {
        InitMode::Systemd => &INIT_RULES,
        InitMode::Ephemeral => &EPHEMERAL_INIT_RULES,
    }
}

/// Device nodes permitted in a sandbox's `/dev`.
pub const DEVICES: [&str; 7] = ["null", "zero", "full", "random", "urandom", "tty", "ptmx"];

/// Host sysctls required by the sandbox profile.
pub const HOST_SYSCTLS: [(&str, &str); 6] = [
    ("dev.tty.legacy_tiocsti", "0"),
    ("kernel.unprivileged_bpf_disabled", "1"),
    ("kernel.dmesg_restrict", "1"),
    ("kernel.kptr_restrict", "1"),
    ("kernel.yama.ptrace_scope", "1"),
    ("net.ipv4.ip_forward", "1"),
];

/// Sysctls written inside each sandbox's network namespace by `aos-sbx-net`.
pub const GUEST_SYSCTLS: [(&str, &str); 3] = [
    ("net.ipv4.ip_unprivileged_port_start", "0"),
    ("net.ipv4.ping_group_range", "0 65535"),
    ("net.ipv6.conf.all.disable_ipv6", "1"),
];

/// Capabilities kept in the sandbox's bounding set (all 18 scoped to its userns).
#[must_use]
pub fn kept_caps() -> Vec<&'static str> {
    NSPAWN_CAPS
        .into_iter()
        .filter(|cap| !DROPPED_CAPS.contains(cap))
        .collect()
}

/// PID 1 hardening state machine (`Sandbox.Confine.Init`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InitHardening {
    /// Whether PID 1 has installed its seccomp filter.
    pub hardened: bool,
    /// Number of child processes started after hardening.
    pub spawned: u64,
}

/// Event accepted by [`InitHardening::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitEvent {
    /// Install the PID 1 seccomp filter.
    Harden,
    /// Spawn a child process (refused unless hardened).
    Spawn,
}

impl InitHardening {
    /// Applies one hardening/spawn event, returning `None` if a spawn is
    /// attempted before the seccomp filter is installed.
    #[must_use]
    pub const fn step(self, event: InitEvent) -> Option<Self> {
        match event {
            InitEvent::Harden => Some(Self {
                hardened: true,
                spawned: self.spawned,
            }),
            InitEvent::Spawn => {
                if self.hardened {
                    Some(Self {
                        hardened: true,
                        spawned: self.spawned + 1,
                    })
                } else {
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confinement_profile_is_consistent() {
        assert!(DROPPED_CAPS.iter().all(|cap| NSPAWN_CAPS.contains(cap)));
        assert!(
            EPHEMERAL_DROPPED_CAPS
                .iter()
                .all(|cap| NSPAWN_CAPS.contains(cap))
        );
        let kept = kept_caps();
        assert_eq!(kept.len(), 18);
        assert!(FORBIDDEN_CAPS.iter().all(|cap| !kept.contains(cap)));

        let ephemeral_kept: Vec<&str> = NSPAWN_CAPS
            .into_iter()
            .filter(|cap| !EPHEMERAL_DROPPED_CAPS.contains(cap))
            .collect();
        assert_eq!(ephemeral_kept.len(), 13);
        for dropped in [
            "CAP_SYS_ADMIN",
            "CAP_SYS_PTRACE",
            "CAP_SYS_RESOURCE",
            "CAP_SETFCAP",
            "CAP_SYS_CHROOT",
        ] {
            assert!(!ephemeral_kept.contains(&dropped));
        }
        assert!(!EPHEMERAL_FAMILIES.contains(&"AF_NETLINK"));
        for sc in [
            "unshare",
            "setns",
            "clone3",
            "bpf",
            "perf_event_open",
            "ptrace",
            "mount",
            "fsopen",
            "fsmount",
            "move_mount",
            "open_tree",
        ] {
            assert!(EPHEMERAL_DENIED_SYSCALLS.contains(&sc));
        }
        assert_eq!(EPHEMERAL_BLOCKED_CLONE_FLAGS, 0x7e02_0000);
        assert!(init_rules_for(InitMode::Ephemeral).contains(&InitRule::CloneNamespace));
        assert!(!init_rules_for(InitMode::Systemd).contains(&InitRule::CloneNamespace));
    }
}
