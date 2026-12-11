//! Confinement hook traits and Linux namespace + Landlock backend for
//! maintenance orchestration.
//!
//! Production callers use [`LinuxConfinementProvider`] (directly or through
//! [`crate::run_default`]) so candidate evaluation, gate runs, and repair
//! workers fail closed under Linux namespaces and Landlock. Unit tests can
//! inject a custom [`ConfinementProvider`] through [`crate::run`].

mod linux;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_package_maintenance::run::ConfinementEvidence;
use tokio::time::Instant;

pub use linux::LinuxConfinementProvider;

/// Named resource-ceiling profiles enforced on confined worker processes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfinementProfile {
    /// Ceilings suitable for controller-owned Nix gate and evaluation clients.
    Gates,
    /// Stricter ceilings suitable for an untrusted local repair adapter.
    Agent,
}

impl ConfinementProfile {
    /// Returns the controller wall-time ceiling in seconds for this profile.
    #[must_use]
    pub const fn wall_seconds(self) -> u64 {
        match self {
            Self::Gates => 8 * 60 * 60,
            Self::Agent => 60 * 60,
        }
    }
}

/// Verified confinement backend capable of constructing isolated commands.
pub trait ConfinementBackend: Send + Sync {
    /// Constructs a network-isolated command with explicit filesystem grants.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid grant paths, unresolvable executables, or
    /// confinement policy failures.
    fn command(
        &self,
        executable: &Path,
        arguments: &[OsString],
        read_only: &[PathBuf],
        read_write: &[PathBuf],
        allow_nix_daemon: bool,
        profile: ConfinementProfile,
    ) -> Result<(Command, ConfinementEvidence)>;
}

/// Factory hook supplying verified local confinement.
pub trait ConfinementProvider: Send + Sync {
    /// Detects and probes the active confinement backend, failing closed when
    /// unavailable.
    ///
    /// # Errors
    ///
    /// Returns an error when no verified confinement backend is available.
    fn detect(&self) -> Result<Box<dyn ConfinementBackend>>;

    /// Waits for a confined child process with a hard wall-time ceiling.
    ///
    /// Defaults to [`wait_with_timeout`].
    ///
    /// # Errors
    ///
    /// Returns an error when process observation or termination fails.
    fn wait_with_timeout(&self, child: &mut Child, wall_seconds: u64) -> Result<(ExitStatus, bool)> {
        wait_with_timeout(child, wall_seconds)
    }
}

/// Waits for a child process with a hard wall-time ceiling.
///
/// Returns `(status, timed_out)`.
///
/// # Errors
///
/// Returns an error when process observation or termination fails.
pub fn wait_with_timeout(child: &mut Child, wall_seconds: u64) -> Result<(ExitStatus, bool)> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(wall_seconds))
        .ok_or_else(|| anyhow::anyhow!("confinement wall-time deadline overflow"))?;
    let pgid = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .filter(|pid| rustix::process::getpgid(Some(*pid)) == Ok(*pid))
        .map(|_| child.id());
    loop {
        if let Some(status) = child.try_wait().context("observing confined worker")? {
            if let Some(pgid) = pgid {
                aos_proc::terminate_pgid_immediately(pgid);
            }
            return Ok((status, false));
        }
        if Instant::now() >= deadline {
            if let Some(pgid) = pgid {
                aos_proc::terminate_pgid_immediately(pgid);
            }
            child
                .kill()
                .context("terminating timed-out confined worker")?;
            return child
                .wait()
                .context("reaping timed-out confined worker")
                .map(|status| (status, true));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
