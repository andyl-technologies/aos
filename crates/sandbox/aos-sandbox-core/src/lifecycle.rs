//! Sandbox lifecycle phase table.
//!
//! Mirrors `Sandbox.Lifecycle`. A sandbox's phase is derived from its
//! persistent directory and systemd unit state; [`next`] defines every allowed
//! phase transition.

use serde::{Deserialize, Serialize};

/// Lifecycle phase of a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Directory exists; no systemd unit is running.
    Stopped,
    /// Directory and live systemd unit exist; cgroup is running.
    Running,
    /// Directory and live systemd unit exist; cgroup is frozen.
    Frozen,
    /// Sandbox directory has been deleted; identifier remains retired.
    Removed,
}

impl Phase {
    /// Canonical lowercase wire name of the phase.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Frozen => "frozen",
            Self::Removed => "removed",
        }
    }

    /// Whether the sandbox currently has an active systemd unit.
    #[must_use]
    pub const fn active(self) -> bool {
        matches!(self, Self::Running | Self::Frozen)
    }

    /// Whether a process inside the sandbox may currently write its layer.
    #[must_use]
    pub const fn writable(self) -> bool {
        matches!(self, Self::Running)
    }

    /// Phase after the payload exits or is OOM-killed.
    #[must_use]
    pub const fn on_exit(self) -> Self {
        match self {
            Self::Running | Self::Frozen => Self::Stopped,
            other => other,
        }
    }

    /// Phase after a host reboot (no transient unit survives).
    #[must_use]
    pub const fn on_boot(self) -> Self {
        match self {
            Self::Running | Self::Frozen => Self::Stopped,
            other => other,
        }
    }
}

/// Lifecycle operation performed on an existing sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    /// Start the sandbox unit and host resources.
    Start,
    /// Stop the sandbox unit (thawing first if frozen) and tear down resources.
    Stop,
    /// Freeze the sandbox cgroup.
    Freeze,
    /// Thaw a frozen sandbox cgroup.
    Thaw,
    /// Execute a command inside a running sandbox.
    Exec,
    /// Snapshot upper layer, workspace, and store roots.
    Snapshot,
    /// Fork the sandbox into a new sandbox `child`.
    Fork(u64),
    /// Replace upper layer, workspace, and store roots from a snapshot.
    Restore,
    /// Reconcile Nix store roots and mounts.
    Update,
    /// Read status, logs, access, stats, wait, events, snapshots, exports, or export view.
    View,
    /// Add or replace an attachment.
    Attach,
    /// Remove an attachment.
    Detach,
    /// Publish an immutable workspace subtree export.
    Export,
    /// Replace the sandbox spec while stopped.
    Configure,
    /// Empty private build cache layers.
    CacheClear,
    /// Dial a TCP port on the sandbox's loopback.
    Dial,
    /// Query, signal, or read a detached job.
    Job,
    /// Delete a snapshot or an export.
    Prune,
    /// Add or remove a network allow rule.
    Rules,
    /// Permanently remove a stopped sandbox.
    Remove,
}

impl Op {
    /// Canonical operation name used in wire decision reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Freeze => "freeze",
            Self::Thaw => "thaw",
            Self::Exec => "exec",
            Self::Snapshot => "snapshot",
            Self::Fork(_) => "fork",
            Self::Restore => "restore",
            Self::Update => "update",
            Self::View => "view",
            Self::Attach => "attach",
            Self::Detach => "detach",
            Self::Export => "export",
            Self::Configure => "configure",
            Self::CacheClear => "cacheClear",
            Self::Dial => "dial",
            Self::Job => "job",
            Self::Prune => "prune",
            Self::Rules => "rules",
            Self::Remove => "remove",
        }
    }
}

/// Computes the next phase after `op` in `phase`, or `None` if rejected.
#[must_use]
pub const fn next(phase: Phase, op: Op) -> Option<Phase> {
    match (phase, op) {
        (Phase::Stopped, Op::Start) => Some(Phase::Running),
        (Phase::Running | Phase::Frozen, Op::Stop) => Some(Phase::Stopped),
        (Phase::Running, Op::Freeze) => Some(Phase::Frozen),
        (Phase::Frozen, Op::Thaw) => Some(Phase::Running),
        (Phase::Running, Op::Exec | Op::Dial | Op::Job) => Some(Phase::Running),
        (Phase::Stopped, Op::Snapshot | Op::Fork(_) | Op::Export) => Some(Phase::Stopped),
        (Phase::Frozen, Op::Snapshot | Op::Fork(_) | Op::Export) => Some(Phase::Frozen),
        (Phase::Stopped, Op::Restore | Op::Configure | Op::CacheClear) => Some(Phase::Stopped),
        (
            Phase::Stopped,
            Op::Update | Op::View | Op::Attach | Op::Detach | Op::Prune | Op::Rules,
        ) => Some(Phase::Stopped),
        (
            Phase::Running,
            Op::Update | Op::View | Op::Attach | Op::Detach | Op::Prune | Op::Rules,
        ) => Some(Phase::Running),
        (
            Phase::Frozen,
            Op::Update | Op::View | Op::Attach | Op::Detach | Op::Prune | Op::Rules,
        ) => Some(Phase::Frozen),
        (Phase::Stopped, Op::Remove) => Some(Phase::Removed),
        _ => None,
    }
}
