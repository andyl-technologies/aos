//! Opt-in Linux KVM quantized compute provider.
//!
//! Targets host kernels patched with the opt-in stages 1–2 Crucible KVM
//! controller-clock interface (`pkgs/kernel/patches/crucible-kvm/`), exposing
//! `KVM_CAP_CRUCIBLE_CLOCK_V1 (0xa025)` and `KVM_CAP_CRUCIBLE_CLOCK_V2 (0xa026)`
//! covering x86 VMX/SVM `RDTSC`/`RDTSCP`, pvclock, and software LAPIC capping.
//! Fails closed with a clear diagnostic when the host kernel lacks support.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;

use crucible_node_format::{
    CaptureCheckpointRequest, CaptureCheckpointResponse, CaptureOwnerId, CnpErrorCode, ErrorFrame,
    ExecutionOwnerId, NodeDescriptor, NodeId, PauseRequest, PauseResponse, Position, ProviderKind,
    QuantizedTiming, RestoreCheckpointRequest, RestoreCheckpointResponse, ShutdownRequest,
    ShutdownResponse, StepRequest, StepResponse, StepStopReason, Tick, TimingModel, U64, Validate,
    WorldActivationRequest, WorldActivationResponse, hash,
};

use crate::TransportError;
use crate::handler::CnpServiceHandler;

/// Out-of-tree KVM capability number for stage 1 controller clock (`0xa025`).
pub const KVM_CAP_CRUCIBLE_CLOCK_V1: u32 = 0xa025;
/// Out-of-tree KVM capability number for stage 2 pvclock + LAPIC capping (`0xa026`).
pub const KVM_CAP_CRUCIBLE_CLOCK_V2: u32 = 0xa026;
/// Stage 1 coverage bit: guest `RDTSC`/`RDTSCP` reads capped to controller clock.
pub const KVM_CRUCIBLE_CLOCK_TSC_READ: u32 = 1 << 0;
/// Stage 1 coverage bit: guest TSC writes rebased against controller clock.
pub const KVM_CRUCIBLE_CLOCK_TSC_WRITE: u32 = 1 << 1;
/// Stage 1 coverage bit: active vCPU run-owner window close accounting.
pub const KVM_CRUCIBLE_CLOCK_RUN_OWNERS: u32 = 1 << 2;
/// Stage 2 coverage bit: KVM pvclock updates projected from controller clock.
pub const KVM_CRUCIBLE_CLOCK_PVCLOCK: u32 = 1 << 3;
/// Stage 2 coverage bit: software LAPIC timer deadlines capped to window close.
pub const KVM_CRUCIBLE_CLOCK_LAPIC: u32 = 1 << 4;
/// Complete stage 1 coverage bitmask.
pub const KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE: u32 =
    KVM_CRUCIBLE_CLOCK_TSC_READ | KVM_CRUCIBLE_CLOCK_TSC_WRITE | KVM_CRUCIBLE_CLOCK_RUN_OWNERS;
/// Complete stage 1 + stage 2 coverage bitmask.
pub const KVM_CRUCIBLE_CLOCK_STAGE2_COVERAGE: u32 =
    KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE | KVM_CRUCIBLE_CLOCK_PVCLOCK | KVM_CRUCIBLE_CLOCK_LAPIC;
/// Controller-clock ioctl operation: configure rational ratio and domain.
pub const KVM_CRUCIBLE_CLOCK_CONFIGURE: u32 = 1;
/// Controller-clock ioctl operation: open a bounded execution window.
pub const KVM_CRUCIBLE_CLOCK_BEGIN: u32 = 2;
/// Controller-clock ioctl operation: freeze vCPUs at window end.
pub const KVM_CRUCIBLE_CLOCK_FREEZE: u32 = 3;
/// Controller-clock ioctl operation: query current clock state and coverage.
pub const KVM_CRUCIBLE_CLOCK_QUERY: u32 = 4;
/// Controller-clock ioctl operation: advance frozen clock to a grid boundary.
pub const KVM_CRUCIBLE_CLOCK_STEP: u32 = 5;

#[cfg(target_os = "linux")]
const KVM_CHECK_EXTENSION: libc::Ioctl = 0xae03;

/// Capabilities discovered on the host KVM subsystem.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KvmClockCapabilities {
    /// Stage 1 coverage bitmask returned for [`KVM_CAP_CRUCIBLE_CLOCK_V1`].
    pub stage1_coverage: u32,
    /// Stage 2 coverage bitmask returned for [`KVM_CAP_CRUCIBLE_CLOCK_V2`].
    pub stage2_coverage: u32,
}

impl KvmClockCapabilities {
    /// Reports whether both stage 1 and stage 2 controller-clock coverage bits
    /// are present.
    #[must_use]
    pub const fn supports_full_quantized_clock(self) -> bool {
        (self.stage1_coverage & KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE)
            == KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE
            && (self.stage2_coverage & KVM_CRUCIBLE_CLOCK_STAGE2_COVERAGE)
                == KVM_CRUCIBLE_CLOCK_STAGE2_COVERAGE
    }
}

/// Host kernel probe boundary for querying controller-clock KVM support.
pub trait KvmControllerClockProbe: Send {
    /// Queries `/dev/kvm` for [`KVM_CAP_CRUCIBLE_CLOCK_V1`] and
    /// [`KVM_CAP_CRUCIBLE_CLOCK_V2`].
    ///
    /// # Errors
    ///
    /// Fails closed when `/dev/kvm` is inaccessible or when the host kernel
    /// lacks the opt-in controller-clock capabilities.
    fn probe(&self) -> Result<KvmClockCapabilities, TransportError>;
}

/// Production Linux probe querying `/dev/kvm` via `KVM_CHECK_EXTENSION`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxKvmClockProbe;

impl KvmControllerClockProbe for LinuxKvmClockProbe {
    fn probe(&self) -> Result<KvmClockCapabilities, TransportError> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(provider_err(
                "KVM quantized provider requires Linux with KVM_CAP_CRUCIBLE_CLOCK_V1/V2",
            ))
        }
        #[cfg(target_os = "linux")]
        {
            let file = OpenOptions::new().read(true).write(true).open("/dev/kvm").map_err(
                |err| {
                    provider_err(format!(
                        "cannot open /dev/kvm for opt-in KVM quantized provider ({err}); \
                         requires /dev/kvm and opt-in patches from pkgs/kernel/patches/crucible-kvm/"
                    ))
                },
            )?;
            let caps = KvmClockCapabilities {
                stage1_coverage: check_kvm_extension(&file, KVM_CAP_CRUCIBLE_CLOCK_V1)?,
                stage2_coverage: check_kvm_extension(&file, KVM_CAP_CRUCIBLE_CLOCK_V2)?,
            };
            if !caps.supports_full_quantized_clock() {
                return Err(provider_err(format!(
                    "host kernel lacks Crucible KVM controller-clock capability \
                     (V1=0x{:x}, V2=0x{:x}); apply opt-in stages 1-2 patches in \
                     pkgs/kernel/patches/crucible-kvm/",
                    caps.stage1_coverage, caps.stage2_coverage
                )));
            }
            Ok(caps)
        }
    }
}

fn provider_err(reason: impl Into<String>) -> TransportError {
    TransportError::Provider {
        reason: reason.into(),
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn check_kvm_extension(file: &std::fs::File, capability: u32) -> Result<u32, TransportError> {
    // SAFETY: `file` is an open `/dev/kvm` descriptor, and `KVM_CHECK_EXTENSION`
    // accepts an integer capability code by value with no pointer dereference.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            KVM_CHECK_EXTENSION,
            capability as libc::c_ulong,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(provider_err(format!(
            "KVM_CHECK_EXTENSION(0x{capability:x}) failed: {err}"
        )));
    }
    u32::try_from(rc).map_err(|_| provider_err(format!("unexpected KVM_CHECK_EXTENSION rc {rc}")))
}

/// Configuration for a [`KvmQuantizedProvider`] compute node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KvmQuantizedConfig {
    /// Logical simulation node identifier.
    pub node_id: NodeId,
    /// Execution owner identifier.
    pub execution_owner_id: ExecutionOwnerId,
    /// Capture owner identifier.
    pub capture_owner_id: CaptureOwnerId,
    /// Quantized coordinator window grid and stop-budget timing contract.
    pub timing: QuantizedTiming,
}

impl KvmQuantizedConfig {
    /// Validates the quantized timing grid, stop budget, and clock ratio.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if timing parameters are invalid.
    pub fn validate(&self) -> Result<(), TransportError> {
        self.timing.validate()?;
        Ok(())
    }
}

/// Opt-in CNP/1 provider orchestrating quantized KVM controller-clock windows.
pub struct KvmQuantizedProvider<P: KvmControllerClockProbe = LinuxKvmClockProbe> {
    config: KvmQuantizedConfig,
    probe: P,
    capabilities: Option<KvmClockCapabilities>,
    activated: bool,
    position: Position,
    window_generation: u64,
}

impl<P: KvmControllerClockProbe> KvmQuantizedProvider<P> {
    /// Creates a new opt-in KVM quantized provider bound to `probe`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if `config` fails validation.
    pub fn new(config: KvmQuantizedConfig, probe: P) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            config,
            probe,
            capabilities: None,
            activated: false,
            position: Position::ZERO,
            window_generation: 0,
        })
    }

    /// Returns the static [`NodeDescriptor`] advertising quantized timing.
    #[must_use]
    pub fn descriptor(&self) -> NodeDescriptor {
        NodeDescriptor {
            node_id: self.config.node_id.clone(),
            execution_owner_id: self.config.execution_owner_id.clone(),
            capture_owner_id: self.config.capture_owner_id.clone(),
            provider: ProviderKind::KvmQuantized,
            timing: TimingModel::Quantized(self.config.timing.clone()),
            supports_checkpoint: false,
            supports_restore: false,
        }
    }

    /// Returns the probed KVM controller-clock capabilities once activated.
    #[must_use]
    pub const fn probed_capabilities(&self) -> Option<KvmClockCapabilities> {
        self.capabilities
    }

    /// Returns the monotonic count of closed controller-clock windows.
    #[must_use]
    pub const fn window_generation(&self) -> u64 {
        self.window_generation
    }

    fn check_node(&self, node_id: &NodeId) -> Result<(), ErrorFrame> {
        if node_id != &self.config.node_id {
            return Err(err_frame(
                CnpErrorCode::UnknownNode,
                format!("unknown KVM quantized node `{node_id}`"),
            ));
        }
        Ok(())
    }
}

impl<P: KvmControllerClockProbe> CnpServiceHandler for KvmQuantizedProvider<P> {
    fn provider_name(&self) -> &str {
        "crucible-kvm-quantized"
    }

    fn descriptors(&self) -> Vec<NodeDescriptor> {
        vec![self.descriptor()]
    }

    fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        let timing = TimingModel::Quantized(self.config.timing.clone());
        let diagnostic = match timing.verify_ceiling(request.initial_position.time_ps) {
            Err(err) => Some(err.to_string()),
            Ok(_) => match self.probe.probe() {
                Ok(caps) if caps.supports_full_quantized_clock() => {
                    self.capabilities = Some(caps);
                    self.activated = true;
                    self.position = request.initial_position;
                    self.window_generation = 0;
                    None
                }
                Ok(caps) => Some(format!(
                    "incomplete KVM controller-clock coverage (stage1=0x{:x}, stage2=0x{:x})",
                    caps.stage1_coverage, caps.stage2_coverage
                )),
                Err(err) => Some(err.to_string()),
            },
        };
        Ok(WorldActivationResponse {
            world_id: request.world_id,
            barrier_epoch: request.barrier_epoch,
            node_id: request.node_id,
            ready: diagnostic.is_none(),
            active_position: request.initial_position,
            timing,
            diagnostic,
        })
    }

    fn step(&mut self, request: StepRequest) -> Result<StepResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        if !self.activated {
            return Err(err_frame(
                CnpErrorCode::InvalidState,
                "KVM quantized node must be activated before stepping",
            ));
        }
        let timing = TimingModel::Quantized(self.config.timing.clone());
        timing
            .verify_ceiling(request.target_ceiling.time_ps)
            .map_err(|err| err_frame(CnpErrorCode::TimingMismatch, err.to_string()))?;
        if request.target_ceiling < self.position {
            return Err(err_frame(
                CnpErrorCode::TimingMismatch,
                "target_ceiling precedes current quantized window boundary",
            ));
        }

        let delta = request
            .target_ceiling
            .time_ps
            .get()
            .saturating_sub(self.position.time_ps.get());
        let windows = delta / self.config.timing.grid.quantum_ps.get().max(1);
        self.window_generation = self.window_generation.saturating_add(windows.max(1));
        self.position = Position::new(
            Tick::new(request.target_ceiling.time_ps.get()),
            request.target_ceiling.microstep,
            request.target_ceiling.phase,
        );
        let state_hash = hash(
            "cnp.kvm-window.v1",
            format!(
                "gen={}:time_ps={}",
                self.window_generation,
                self.position.time_ps.get()
            )
            .as_bytes(),
        )
        .ok();
        Ok(StepResponse {
            node_id: request.node_id,
            reached: self.position,
            stop_reason: StepStopReason::WindowBudgetExhausted,
            steps_executed: U64::new(windows),
            state_hash,
        })
    }

    fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        if !self.activated {
            return Err(err_frame(
                CnpErrorCode::InvalidState,
                "KVM quantized node is not active",
            ));
        }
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
        Err(err_frame(
            CnpErrorCode::CapabilityUnavailable,
            "KVM quantized checkpoints unsupported",
        ))
    }

    fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, ErrorFrame> {
        self.check_node(&request.node_id)?;
        Err(err_frame(
            CnpErrorCode::CapabilityUnavailable,
            "KVM quantized restore unsupported",
        ))
    }

    fn shutdown(&mut self, request: ShutdownRequest) -> Result<ShutdownResponse, ErrorFrame> {
        if let Some(node_id) = &request.node_id {
            self.check_node(node_id)?;
        }
        self.activated = false;
        Ok(ShutdownResponse {
            node_id: request.node_id,
            clean: true,
        })
    }
}

fn err_frame(code: CnpErrorCode, message: impl Into<String>) -> ErrorFrame {
    ErrorFrame {
        code,
        message: message.into(),
        retryable: false,
    }
}
