//! CNP/1 provider driving `gem5` under `dmtcp` checkpoint/restart.
//!
//! Supports freestanding x86_64/AArch64 syscall-emulation (`SE`) workloads and
//! ARM PL011 boot-prefix full-system runs, with configurable binary paths
//! matching AOS's `gem5` and `dmtcp` packages.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crucible_node_format::{
    CaptureCheckpointRequest, CaptureCheckpointResponse, CaptureOwnerId, CnpErrorCode, ContentRef,
    ErrorFrame, ExactTiming, ExecutionOwnerId, HashRef, Id, NodeDescriptor, NodeId, PauseRequest,
    PauseResponse, Position, ProviderKind, RestoreCheckpointRequest, RestoreCheckpointResponse,
    ShutdownRequest, ShutdownResponse, StepRequest, StepResponse, StepStopReason, Tick,
    TimingModel, U64, Validate, WorldActivationRequest, WorldActivationResponse, content_ref, hash,
    json_hash,
};

pub use super::gem5_driver::{Gem5ProcessDriver, LoopbackGem5DmtcpDriver, RealGem5DmtcpDriver};
use crate::TransportError;
use crate::handler::CnpServiceHandler;

/// Configurable binary paths for the `gem5` and `dmtcp` executables.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gem5DmtcpBinaries {
    /// Path to `gem5` (e.g. `gem5.opt` or `gem5.fast`).
    pub gem5: PathBuf,
    /// Path to `dmtcp_coordinator`.
    pub dmtcp_coordinator: PathBuf,
    /// Path to `dmtcp_launch`.
    pub dmtcp_launch: PathBuf,
    /// Path to `dmtcp_command`.
    pub dmtcp_command: PathBuf,
    /// Path to `dmtcp_restart`.
    pub dmtcp_restart: PathBuf,
}

impl Gem5DmtcpBinaries {
    /// Constructs a binary set located beneath explicit `gem5` and `dmtcp` prefixes.
    #[must_use]
    pub fn from_prefixes(gem5_bin: impl Into<PathBuf>, dmtcp_bin_dir: impl AsRef<Path>) -> Self {
        let dir = dmtcp_bin_dir.as_ref();
        Self {
            gem5: gem5_bin.into(),
            dmtcp_coordinator: dir.join("dmtcp_coordinator"),
            dmtcp_launch: dir.join("dmtcp_launch"),
            dmtcp_command: dir.join("dmtcp_command"),
            dmtcp_restart: dir.join("dmtcp_restart"),
        }
    }

    /// Verifies that every configured executable path exists as a file on disk.
    ///
    /// # Errors
    ///
    /// Fails closed naming the first missing binary.
    pub fn verify_present(&self) -> Result<(), TransportError> {
        for (label, path) in [
            ("gem5", &self.gem5),
            ("dmtcp_coordinator", &self.dmtcp_coordinator),
            ("dmtcp_launch", &self.dmtcp_launch),
            ("dmtcp_command", &self.dmtcp_command),
            ("dmtcp_restart", &self.dmtcp_restart),
        ] {
            if !path.is_file() {
                return Err(TransportError::Provider {
                    reason: format!("missing required {label} binary at `{}`", path.display()),
                });
            }
        }
        Ok(())
    }
}

/// Supported `gem5` workload execution profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Gem5TargetProfile {
    /// Freestanding x86_64 syscall-emulation mode.
    X86_64Se,
    /// Freestanding AArch64 syscall-emulation mode.
    AArch64Se,
    /// Full-system ARM PL011 UART boot-prefix execution.
    ArmPl011Boot,
}

impl Gem5TargetProfile {
    /// Stable profile tag used in command construction and checkpoint manifests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64Se => "x86_64-se",
            Self::AArch64Se => "aarch64-se",
            Self::ArmPl011Boot => "arm-pl011-boot",
        }
    }
}

/// Configuration for a [`Gem5DmtcpProvider`] node instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gem5DmtcpConfig {
    /// Logical simulation node identifier.
    pub node_id: NodeId,
    /// Execution owner identifier.
    pub execution_owner_id: ExecutionOwnerId,
    /// Capture owner identifier.
    pub capture_owner_id: CaptureOwnerId,
    /// Configured `gem5` and `dmtcp` executable paths.
    pub binaries: Gem5DmtcpBinaries,
    /// Target `gem5` architecture and execution profile.
    pub profile: Gem5TargetProfile,
    /// Directory where `dmtcp` writes checkpoint images and coordinator state.
    pub checkpoint_dir: PathBuf,
    /// Local TCP port bound by `dmtcp_coordinator` on `127.0.0.1`.
    pub coordinator_port: u16,
    /// Workload ELF binary or kernel image executed inside `gem5`.
    pub workload_binary: PathBuf,
    /// Optional `gem5` configuration script path.
    pub script_path: Option<PathBuf>,
    /// Additional arguments passed to the workload or `gem5` script.
    pub workload_args: Vec<String>,
    /// Exact timing model advertised for this `gem5` node.
    pub timing: ExactTiming,
}

impl Gem5DmtcpConfig {
    /// Validates configuration paths, port, and timing invariants.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on invalid timing or zero coordinator port.
    pub fn validate(&self) -> Result<(), TransportError> {
        self.timing.validate()?;
        if self.coordinator_port == 0 {
            return Err(TransportError::Provider {
                reason: "dmtcp coordinator_port must be non-zero".to_owned(),
            });
        }
        Ok(())
    }

    /// Builds deterministic argv for `dmtcp_coordinator`.
    #[must_use]
    pub fn build_coordinator_args(&self) -> Vec<String> {
        vec![
            "--coord-host".to_owned(),
            "127.0.0.1".to_owned(),
            "--coord-port".to_owned(),
            self.coordinator_port.to_string(),
            "--ckptdir".to_owned(),
            self.checkpoint_dir.display().to_string(),
            "--exit-on-last".to_owned(),
            "--quiet".to_owned(),
        ]
    }

    /// Builds deterministic argv for `dmtcp_launch` wrapping `gem5`.
    #[must_use]
    pub fn build_launch_args(&self) -> Vec<String> {
        let mut args = vec![
            "--coord-host".to_owned(),
            "127.0.0.1".to_owned(),
            "--coord-port".to_owned(),
            self.coordinator_port.to_string(),
            "--ckptdir".to_owned(),
            self.checkpoint_dir.display().to_string(),
            "--disable-alloc-plugin".to_owned(),
            "--".to_owned(),
            self.binaries.gem5.display().to_string(),
            "--outdir".to_owned(),
            self.checkpoint_dir.join("m5out").display().to_string(),
        ];
        if let Some(script) = &self.script_path {
            args.push(script.display().to_string());
        }
        match self.profile {
            Gem5TargetProfile::X86_64Se | Gem5TargetProfile::AArch64Se => {
                args.push("--cmd".to_owned());
                args.push(self.workload_binary.display().to_string());
            }
            Gem5TargetProfile::ArmPl011Boot => {
                args.push("--kernel".to_owned());
                args.push(self.workload_binary.display().to_string());
                args.push("--uart".to_owned());
                args.push("pl011".to_owned());
            }
        }
        args.extend(self.workload_args.iter().cloned());
        args
    }

    /// Builds deterministic argv for `dmtcp_command` checkpoint capture.
    #[must_use]
    pub fn build_checkpoint_args(&self) -> Vec<String> {
        vec![
            "--coord-host".to_owned(),
            "127.0.0.1".to_owned(),
            "--coord-port".to_owned(),
            self.coordinator_port.to_string(),
            "--bcheckpoint".to_owned(),
        ]
    }

    /// Builds deterministic argv for `dmtcp_restart` given a checkpoint script.
    #[must_use]
    pub fn build_restart_args(&self, restart_script: &Path) -> Vec<String> {
        vec![
            "--coord-host".to_owned(),
            "127.0.0.1".to_owned(),
            "--coord-port".to_owned(),
            self.coordinator_port.to_string(),
            "--ckptdir".to_owned(),
            self.checkpoint_dir.display().to_string(),
            restart_script.display().to_string(),
        ]
    }
}

struct StoredCheckpoint {
    position: Position,
    manifest_hash: HashRef,
    bytes: Vec<u8>,
}

/// CNP/1 provider serving a single `gem5 + dmtcp` simulation node.
pub struct Gem5DmtcpProvider<D: Gem5ProcessDriver = RealGem5DmtcpDriver> {
    config: Gem5DmtcpConfig,
    driver: D,
    activated: bool,
    position: Position,
    checkpoints: BTreeMap<Id, StoredCheckpoint>,
    blobs: BTreeMap<String, (ContentRef, Vec<u8>)>,
}

impl<D: Gem5ProcessDriver> Gem5DmtcpProvider<D> {
    /// Creates a new `gem5 + dmtcp` CNP/1 provider with an explicit process driver.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if `config` fails validation.
    pub fn new(config: Gem5DmtcpConfig, driver: D) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            config,
            driver,
            activated: false,
            position: Position::ZERO,
            checkpoints: BTreeMap::new(),
            blobs: BTreeMap::new(),
        })
    }

    /// Returns the static [`NodeDescriptor`] for this provider.
    #[must_use]
    pub fn descriptor(&self) -> NodeDescriptor {
        NodeDescriptor {
            node_id: self.config.node_id.clone(),
            execution_owner_id: self.config.execution_owner_id.clone(),
            capture_owner_id: self.config.capture_owner_id.clone(),
            provider: ProviderKind::Gem5Dmtcp,
            timing: TimingModel::Exact(self.config.timing.clone()),
            supports_checkpoint: true,
            supports_restore: true,
        }
    }

    fn check_node(&self, node_id: &NodeId) -> Result<(), ErrorFrame> {
        if node_id != &self.config.node_id {
            return Err(error_frame(
                CnpErrorCode::UnknownNode,
                format!("unknown gem5 node `{node_id}`"),
            ));
        }
        Ok(())
    }
}

impl<D: Gem5ProcessDriver> CnpServiceHandler for Gem5DmtcpProvider<D> {
    fn provider_name(&self) -> &str {
        "crucible-gem5-dmtcp"
    }

    fn descriptors(&self) -> Vec<NodeDescriptor> {
        vec![self.descriptor()]
    }

    fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        if self.activated {
            return Err(error_frame(
                CnpErrorCode::InvalidState,
                format!("node `{}` is already activated", request.node_id),
            ));
        }
        let timing = TimingModel::Exact(self.config.timing.clone());
        if let Err(err) = self.driver.launch(&self.config) {
            return Ok(WorldActivationResponse {
                world_id: request.world_id,
                barrier_epoch: request.barrier_epoch,
                node_id: request.node_id,
                ready: false,
                active_position: request.initial_position,
                timing,
                diagnostic: Some(err.to_string()),
            });
        }
        self.activated = true;
        self.position = request.initial_position;
        Ok(WorldActivationResponse {
            world_id: request.world_id,
            barrier_epoch: request.barrier_epoch,
            node_id: request.node_id,
            ready: true,
            active_position: self.position,
            timing,
            diagnostic: None,
        })
    }

    fn step(&mut self, request: StepRequest) -> Result<StepResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        if !self.activated {
            return Err(error_frame(
                CnpErrorCode::InvalidState,
                "gem5 node must be activated before stepping",
            ));
        }
        if request.target_ceiling < self.position {
            return Err(error_frame(
                CnpErrorCode::TimingMismatch,
                "target_ceiling precedes current gem5 node position",
            ));
        }
        let (reached_ps, executed) = self
            .driver
            .advance_to(
                &self.config,
                self.position.time_ps.get(),
                request.target_ceiling.time_ps.get(),
            )
            .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;
        self.position = Position::new(
            Tick::new(reached_ps),
            request.target_ceiling.microstep,
            request.target_ceiling.phase,
        );
        let state_hash = hash(
            "cnp.gem5-state.v1",
            format!("{}:{}", self.config.profile.as_str(), reached_ps).as_bytes(),
        )
        .ok();
        Ok(StepResponse {
            node_id: request.node_id,
            reached: self.position,
            stop_reason: StepStopReason::ReachedCeiling,
            steps_executed: U64::new(executed),
            state_hash,
        })
    }

    fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        if !self.activated {
            return Err(error_frame(
                CnpErrorCode::InvalidState,
                "gem5 node is not active",
            ));
        }
        self.driver
            .pause(&self.config, self.position.time_ps.get())
            .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;
        Ok(PauseResponse {
            node_id: request.node_id,
            position: self.position,
        })
    }

    fn capture_checkpoint(
        &mut self,
        request: CaptureCheckpointRequest,
    ) -> Result<CaptureCheckpointResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        if !self.activated {
            return Err(error_frame(
                CnpErrorCode::InvalidState,
                "gem5 node is not active",
            ));
        }
        let bytes = self
            .driver
            .capture_checkpoint(&self.config, &request.checkpoint_id, self.position)
            .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;
        let blob = content_ref(&bytes, "application/octet-stream")
            .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;
        let manifest_hash = json_hash(
            "cnp.gem5-ckpt.v1",
            &serde_json::json!({
                "checkpoint_id": request.checkpoint_id.as_str(),
                "position": self.position,
                "profile": self.config.profile.as_str(),
                "blob_digest": blob.hash.digest,
            }),
        )
        .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;

        self.blobs
            .insert(blob.hash.digest.clone(), (blob.clone(), bytes.clone()));
        self.checkpoints.insert(
            request.checkpoint_id.clone(),
            StoredCheckpoint {
                position: self.position,
                manifest_hash: manifest_hash.clone(),
                bytes,
            },
        );
        Ok(CaptureCheckpointResponse {
            node_id: request.node_id,
            checkpoint_id: request.checkpoint_id,
            position: self.position,
            manifest_hash,
            blob: request.include_blob.then_some(blob),
        })
    }

    fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let Some(stored) = self.checkpoints.get(&request.checkpoint_id) else {
            return Err(error_frame(
                CnpErrorCode::NotFound,
                format!("checkpoint `{}` not found", request.checkpoint_id),
            ));
        };
        if stored.manifest_hash != request.manifest_hash {
            return Err(error_frame(
                CnpErrorCode::ProtocolViolation,
                "checkpoint manifest_hash mismatch",
            ));
        }
        let (expected_pos, bytes) = (stored.position, stored.bytes.clone());
        self.driver
            .restore_checkpoint(&self.config, &request.checkpoint_id, &bytes)
            .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;
        self.position = expected_pos;
        self.activated = true;
        Ok(RestoreCheckpointResponse {
            node_id: request.node_id,
            checkpoint_id: request.checkpoint_id,
            restored_position: self.position,
        })
    }

    fn shutdown(&mut self, request: ShutdownRequest) -> Result<ShutdownResponse, ErrorFrame> {
        if let Some(node_id) = &request.node_id {
            self.check_node(node_id)?;
        }
        self.driver
            .shutdown(&self.config)
            .map_err(|err| error_frame(CnpErrorCode::InternalError, err.to_string()))?;
        self.activated = false;
        Ok(ShutdownResponse {
            node_id: request.node_id,
            clean: true,
        })
    }

    fn get_blob(&mut self, hash: &HashRef) -> Result<(ContentRef, Vec<u8>), ErrorFrame> {
        self.blobs.get(&hash.digest).cloned().ok_or_else(|| {
            error_frame(
                CnpErrorCode::NotFound,
                format!("gem5 checkpoint blob {} not found", hash.digest),
            )
        })
    }
}

fn error_frame(code: CnpErrorCode, message: impl Into<String>) -> ErrorFrame {
    ErrorFrame {
        code,
        message: message.into(),
        retryable: false,
    }
}
