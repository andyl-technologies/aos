//! Unified Linux attempt-host configuration and isolation-mode facade.
//!
//! Crucible supports two explicit attempt-host isolation modes on Linux:
//! - [`AttemptIsolationMode::Unprivileged`]: strictly non-root operation using
//!   a private `0o700` disk-backed attempt root, Landlock LSM confinement,
//!   resource limits, `PR_SET_PDEATHSIG(SIGKILL)`, and optional best-effort
//!   delegated user cgroup v2 attachment.
//! - [`AttemptIsolationMode::Guarded`]: operator-provisioned production custody
//!   combining a delegated cgroup v2 hierarchy, distinct non-root child
//!   UID/GID transitions, and an ext4 `prjquota` mount.
//!
//! [`QemuAttemptHostConfig`] unifies both validated configurations behind a
//! single enum so daemon entry points can dispatch cleanly without duplicating
//! request types or weakening either mode's invariants.

use std::path::Path;

use crate::linux_attempt_host::LinuxQemuAttemptHostConfig;
use crate::unprivileged_attempt_host::UnprivilegedAttemptHostConfig;

/// Host process- and filesystem-containment mode bound to a QEMU attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptIsolationMode {
    /// Strictly non-root host mode: same-UID child process confined with
    /// Landlock LSM, `RLIMIT_FSIZE`, `RLIMIT_CORE = 0`, `PR_SET_NO_NEW_PRIVS`,
    /// `PR_SET_PDEATHSIG(SIGKILL)`, private `0o700` disk-backed run root, and
    /// best-effort delegated user cgroup v2 limits when available.
    Unprivileged,
    /// Operator-provisioned production custody: delegated cgroup v2, distinct
    /// non-root child UID/GID credentials, and ext4 project-quota storage.
    Guarded,
}

impl AttemptIsolationMode {
    /// Returns the stable machine-readable label for this isolation mode.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unprivileged => "unprivileged",
            Self::Guarded => "guarded",
        }
    }
}

/// Unified validated host configuration for one Linux QEMU attempt namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QemuAttemptHostConfig {
    /// Strictly non-root attempt host configuration.
    Unprivileged(UnprivilegedAttemptHostConfig),
    /// Operator-provisioned guarded attempt host configuration.
    Guarded(LinuxQemuAttemptHostConfig),
}

impl QemuAttemptHostConfig {
    /// Returns the isolation mode enforced by this configuration.
    #[must_use]
    pub const fn isolation_mode(&self) -> AttemptIsolationMode {
        match self {
            Self::Unprivileged(_) => AttemptIsolationMode::Unprivileged,
            Self::Guarded(_) => AttemptIsolationMode::Guarded,
        }
    }

    /// Returns the distinct guarded child group identifier when configured.
    ///
    /// Returns `None` for [`Self::Unprivileged`] because unprivileged children
    /// run under the supervisor's own effective identity.
    #[must_use]
    pub const fn guarded_child_group_id(&self) -> Option<u32> {
        match self {
            Self::Unprivileged(_) => None,
            Self::Guarded(config) => Some(config.child_group_id()),
        }
    }

    /// Returns the configured attempt run-root path.
    #[must_use]
    pub fn run_root(&self) -> &Path {
        match self {
            Self::Unprivileged(config) => config.run_root(),
            Self::Guarded(config) => config.run_root(),
        }
    }

    /// Returns the configured attempt directory namespace prefix.
    #[must_use]
    pub fn attempt_namespace(&self) -> &str {
        match self {
            Self::Unprivileged(config) => config.attempt_namespace(),
            Self::Guarded(config) => config.attempt_namespace(),
        }
    }
}

impl From<LinuxQemuAttemptHostConfig> for QemuAttemptHostConfig {
    fn from(config: LinuxQemuAttemptHostConfig) -> Self {
        Self::Guarded(config)
    }
}

impl From<UnprivilegedAttemptHostConfig> for QemuAttemptHostConfig {
    fn from(config: UnprivilegedAttemptHostConfig) -> Self {
        Self::Unprivileged(config)
    }
}
