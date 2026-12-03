//! Reference CNP/1 simulation node providers.
//!
//! - [`gem5_dmtcp`]: launches and checkpoints `gem5` under `dmtcp` for
//!   freestanding x86_64/AArch64 SE and ARM PL011 boot-prefix workloads.
//! - [`kvm_quantized`]: opt-in Linux KVM quantized-timing provider using the
//!   out-of-tree controller-clock stages 1–2 kernel interface, failing closed
//!   when the host kernel lacks the capability.

pub mod gem5_dmtcp;
pub mod gem5_driver;
pub mod kvm_quantized;

pub use gem5_dmtcp::{
    Gem5DmtcpBinaries, Gem5DmtcpConfig, Gem5DmtcpProvider, Gem5ProcessDriver, Gem5TargetProfile,
    LoopbackGem5DmtcpDriver, RealGem5DmtcpDriver,
};
pub use kvm_quantized::{
    KVM_CAP_CRUCIBLE_CLOCK_V1, KVM_CAP_CRUCIBLE_CLOCK_V2, KVM_CRUCIBLE_CLOCK_BEGIN,
    KVM_CRUCIBLE_CLOCK_CONFIGURE, KVM_CRUCIBLE_CLOCK_FREEZE, KVM_CRUCIBLE_CLOCK_LAPIC,
    KVM_CRUCIBLE_CLOCK_PVCLOCK, KVM_CRUCIBLE_CLOCK_QUERY, KVM_CRUCIBLE_CLOCK_RUN_OWNERS,
    KVM_CRUCIBLE_CLOCK_STAGE1_COVERAGE, KVM_CRUCIBLE_CLOCK_STAGE2_COVERAGE,
    KVM_CRUCIBLE_CLOCK_STEP, KVM_CRUCIBLE_CLOCK_TSC_READ, KVM_CRUCIBLE_CLOCK_TSC_WRITE,
    KvmClockCapabilities, KvmControllerClockProbe, KvmQuantizedConfig, KvmQuantizedProvider,
    LinuxKvmClockProbe,
};
