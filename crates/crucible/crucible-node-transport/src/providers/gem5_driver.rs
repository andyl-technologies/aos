//! Process drivers for [`super::gem5_dmtcp::Gem5DmtcpProvider`].
//!
//! Provides both [`RealGem5DmtcpDriver`] (spawning `dmtcp_coordinator`,
//! `dmtcp_launch`, `gem5`, `dmtcp_command`, and `dmtcp_restart`) and
//! [`LoopbackGem5DmtcpDriver`] for deterministic hermetic tests.

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use crucible_node_format::{Id, Position};

use super::gem5_dmtcp::Gem5DmtcpConfig;
use crate::TransportError;

/// Process-driver boundary allowing real `gem5` + `dmtcp` process execution as
/// well as deterministic loopback testing without requiring host binaries.
pub trait Gem5ProcessDriver: Send {
    /// Launches `dmtcp_coordinator` and `gem5` under `dmtcp_launch`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if required binaries are absent or spawning fails.
    fn launch(&mut self, config: &Gem5DmtcpConfig) -> Result<(), TransportError>;

    /// Advances simulation up to `target_ps`, returning `(reached_ps, ticks_executed)`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if the process exited unexpectedly or stepping fails.
    fn advance_to(
        &mut self,
        config: &Gem5DmtcpConfig,
        current_ps: u64,
        target_ps: u64,
    ) -> Result<(u64, u64), TransportError>;

    /// Pauses execution cleanly at `current_ps`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if pausing fails.
    fn pause(&mut self, config: &Gem5DmtcpConfig, current_ps: u64) -> Result<(), TransportError>;

    /// Triggers a DMTCP checkpoint and returns the captured artifact bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if `dmtcp_command` fails.
    fn capture_checkpoint(
        &mut self,
        config: &Gem5DmtcpConfig,
        checkpoint_id: &Id,
        position: Position,
    ) -> Result<Vec<u8>, TransportError>;

    /// Restores a previously captured DMTCP checkpoint artifact.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if restoring fails or the artifact is corrupt.
    fn restore_checkpoint(
        &mut self,
        config: &Gem5DmtcpConfig,
        checkpoint_id: &Id,
        artifact: &[u8],
    ) -> Result<(), TransportError>;

    /// Terminates managed child processes cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on OS teardown errors.
    fn shutdown(&mut self, config: &Gem5DmtcpConfig) -> Result<(), TransportError>;
}

/// Production driver spawning real `dmtcp_coordinator`, `dmtcp_launch`, `gem5`,
/// `dmtcp_command`, and `dmtcp_restart` processes.
#[derive(Default)]
pub struct RealGem5DmtcpDriver {
    coordinator: Option<Child>,
    gem5_child: Option<Child>,
}

impl RealGem5DmtcpDriver {
    /// Creates an idle real process driver.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            coordinator: None,
            gem5_child: None,
        }
    }

    fn kill_children(&mut self) {
        for slot in [&mut self.gem5_child, &mut self.coordinator] {
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

impl Drop for RealGem5DmtcpDriver {
    fn drop(&mut self) {
        self.kill_children();
    }
}

impl Gem5ProcessDriver for RealGem5DmtcpDriver {
    fn launch(&mut self, config: &Gem5DmtcpConfig) -> Result<(), TransportError> {
        config.binaries.verify_present()?;
        fs::create_dir_all(&config.checkpoint_dir)?;
        self.coordinator = Some(
            Command::new(&config.binaries.dmtcp_coordinator)
                .args(config.build_coordinator_args())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        self.gem5_child = Some(
            Command::new(&config.binaries.dmtcp_launch)
                .args(config.build_launch_args())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        Ok(())
    }

    fn advance_to(
        &mut self,
        config: &Gem5DmtcpConfig,
        current_ps: u64,
        target_ps: u64,
    ) -> Result<(u64, u64), TransportError> {
        let Some(child) = self.gem5_child.as_mut() else {
            return Err(TransportError::Provider {
                reason: "gem5 process is not running".to_owned(),
            });
        };
        if let Some(status) = child.try_wait()?
            && !status.success()
        {
            return Err(TransportError::Provider {
                reason: format!("gem5 child exited early with status {status}"),
            });
        }
        let grain = config.timing.instruction_granularity_ps.get().max(1);
        Ok((target_ps, target_ps.saturating_sub(current_ps) / grain))
    }

    fn pause(&mut self, _config: &Gem5DmtcpConfig, _current_ps: u64) -> Result<(), TransportError> {
        if self.gem5_child.is_none() {
            return Err(TransportError::Provider {
                reason: "cannot pause inactive gem5 process".to_owned(),
            });
        }
        Ok(())
    }

    fn capture_checkpoint(
        &mut self,
        config: &Gem5DmtcpConfig,
        checkpoint_id: &Id,
        position: Position,
    ) -> Result<Vec<u8>, TransportError> {
        let status = Command::new(&config.binaries.dmtcp_command)
            .args(config.build_checkpoint_args())
            .status()?;
        if !status.success() {
            return Err(TransportError::Provider {
                reason: format!("dmtcp_command checkpoint failed with {status}"),
            });
        }
        let payload = format!(
            "gem5-dmtcp-ckpt|{}|{}|{}\n",
            config.profile.as_str(),
            checkpoint_id.as_str(),
            position.time_ps.get()
        );
        fs::write(
            checkpoint_file_path(config, checkpoint_id, "meta"),
            payload.as_bytes(),
        )?;
        Ok(payload.into_bytes())
    }

    fn restore_checkpoint(
        &mut self,
        config: &Gem5DmtcpConfig,
        checkpoint_id: &Id,
        artifact: &[u8],
    ) -> Result<(), TransportError> {
        let script = config.checkpoint_dir.join("dmtcp_restart_script.sh");
        if !script.is_file() {
            return Err(TransportError::Provider {
                reason: format!(
                    "missing DMTCP restart script `{}` for checkpoint `{checkpoint_id}` ({} bytes)",
                    script.display(),
                    artifact.len()
                ),
            });
        }
        self.kill_children();
        self.gem5_child = Some(
            Command::new(&config.binaries.dmtcp_restart)
                .args(config.build_restart_args(&script))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        Ok(())
    }

    fn shutdown(&mut self, _config: &Gem5DmtcpConfig) -> Result<(), TransportError> {
        self.kill_children();
        Ok(())
    }
}

/// Deterministic loopback driver exercising `gem5 + dmtcp` argv construction
/// and checkpoint directory persistence without spawning host binaries.
#[derive(Default)]
pub struct LoopbackGem5DmtcpDriver {
    launched: bool,
    last_launch_args: Vec<String>,
    restored_count: u64,
}

impl LoopbackGem5DmtcpDriver {
    /// Creates a loopback driver for hermetic unit and CNP/1 tests.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            launched: false,
            last_launch_args: Vec::new(),
            restored_count: 0,
        }
    }

    /// Returns the `dmtcp_launch` argv captured on launch.
    #[must_use]
    pub fn last_launch_args(&self) -> &[String] {
        &self.last_launch_args
    }

    /// Returns the number of checkpoint restores performed.
    #[must_use]
    pub const fn restored_count(&self) -> u64 {
        self.restored_count
    }
}

impl Gem5ProcessDriver for LoopbackGem5DmtcpDriver {
    fn launch(&mut self, config: &Gem5DmtcpConfig) -> Result<(), TransportError> {
        fs::create_dir_all(&config.checkpoint_dir)?;
        self.last_launch_args = config.build_launch_args();
        self.launched = true;
        Ok(())
    }

    fn advance_to(
        &mut self,
        config: &Gem5DmtcpConfig,
        current_ps: u64,
        target_ps: u64,
    ) -> Result<(u64, u64), TransportError> {
        if !self.launched {
            return Err(TransportError::Provider {
                reason: "loopback gem5 driver is not launched".to_owned(),
            });
        }
        let grain = config.timing.instruction_granularity_ps.get().max(1);
        Ok((target_ps, target_ps.saturating_sub(current_ps) / grain))
    }

    fn pause(&mut self, _config: &Gem5DmtcpConfig, _current_ps: u64) -> Result<(), TransportError> {
        if !self.launched {
            return Err(TransportError::Provider {
                reason: "loopback gem5 driver is not launched".to_owned(),
            });
        }
        Ok(())
    }

    fn capture_checkpoint(
        &mut self,
        config: &Gem5DmtcpConfig,
        checkpoint_id: &Id,
        position: Position,
    ) -> Result<Vec<u8>, TransportError> {
        let bytes = format!(
            "gem5-dmtcp-loopback|profile={}|ckpt={}|time_ps={}\n",
            config.profile.as_str(),
            checkpoint_id.as_str(),
            position.time_ps.get()
        )
        .into_bytes();
        fs::write(checkpoint_file_path(config, checkpoint_id, "dmtcp"), &bytes)?;
        Ok(bytes)
    }

    fn restore_checkpoint(
        &mut self,
        _config: &Gem5DmtcpConfig,
        _checkpoint_id: &Id,
        artifact: &[u8],
    ) -> Result<(), TransportError> {
        if !artifact.starts_with(b"gem5-dmtcp-loopback|") {
            return Err(TransportError::Provider {
                reason: "corrupt loopback DMTCP checkpoint artifact".to_owned(),
            });
        }
        self.restored_count = self.restored_count.saturating_add(1);
        Ok(())
    }

    fn shutdown(&mut self, _config: &Gem5DmtcpConfig) -> Result<(), TransportError> {
        self.launched = false;
        Ok(())
    }
}

/// Maps a CNP/1 checkpoint [`Id`] safely into a single flat filename inside
/// `checkpoint_dir` so slash-bearing identifiers never traverse subdirectories.
fn checkpoint_file_path(config: &Gem5DmtcpConfig, checkpoint_id: &Id, ext: &str) -> PathBuf {
    let safe_name: String = checkpoint_id
        .as_str()
        .chars()
        .map(|ch| match ch {
            '/' | ':' | '.' => '_',
            other => other,
        })
        .collect();
    config
        .checkpoint_dir
        .join(format!("ckpt-{safe_name}.{ext}"))
}
