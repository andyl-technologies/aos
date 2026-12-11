//! Command-line arguments for running downloaded AOS images locally.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

#[derive(Subcommand)]
pub enum VmCommand {
    /// Prepare and run an AOS image with QEMU.
    Run(Box<VmRunArgs>),
    /// List local VM state directories and running status.
    List(VmListArgs),
    /// Stop a running local VM by name.
    Stop(VmStopArgs),
    /// Remove a stopped local VM's persistent disk and firmware state.
    #[command(visible_alias = "remove")]
    Rm(VmRmArgs),
}

#[derive(Args)]
pub struct VmListArgs {
    /// Override the parent directory containing local VM state directories.
    #[arg(long)]
    pub state_root: Option<PathBuf>,
}

#[derive(Args)]
pub struct VmStopArgs {
    /// Name of the local VM to stop.
    pub name: String,
    /// Explicit VM state directory (overrides default state root lookup).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Send SIGKILL instead of SIGTERM.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct VmRmArgs {
    /// Name of the local VM to remove.
    pub name: String,
    /// Explicit VM state directory (overrides default state root lookup).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Remove even if the directory is missing expected VM metadata files.
    #[arg(long)]
    pub force: bool,
}

/// Selects the QEMU virtualization accelerator used by `aos vm run`.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum VmAcceleration {
    /// Use KVM on Linux or HVF on macOS, otherwise use software emulation.
    #[default]
    Auto,
    /// Require hardware acceleration through KVM.
    Kvm,
    /// Require hardware acceleration through macOS Hypervisor.framework.
    Hvf,
    /// Use portable software emulation.
    Tcg,
}

#[derive(Args)]
pub struct VmRunArgs {
    /// Downloaded raw or QCOW2 AOS disk image.
    pub image: PathBuf,
    /// Stable VM name used for persistent disk and firmware state.
    #[arg(long)]
    pub name: Option<String>,
    /// Literal host.nix supplied through QEMU fw_cfg.
    #[arg(long)]
    pub host_config: Option<PathBuf>,
    /// Detached signature supplied beside host.nix through QEMU fw_cfg.
    #[arg(long, requires = "host_config")]
    pub host_config_signature: Option<PathBuf>,
    /// Virtual disk capacity in GiB.
    #[arg(long, default_value_t = 16)]
    pub disk_size_gib: u64,
    /// Guest memory in MiB.
    #[arg(long, default_value_t = 4096)]
    pub memory_mib: u64,
    /// Number of virtual CPUs.
    #[arg(long, default_value_t = 2)]
    pub cpus: u32,
    /// Forward this host TCP port to guest SSH port 22.
    #[arg(long, default_value_t = 2222)]
    pub ssh_port: u16,
    /// Select hardware acceleration or software emulation.
    #[arg(long, value_enum, default_value_t)]
    pub accel: VmAcceleration,
    /// Directory that retains the writable disk and UEFI variable state.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Read-only UEFI firmware code image for the host architecture.
    #[arg(long, env = "AOS_OVMF_CODE")]
    pub firmware_code: Option<PathBuf>,
    /// UEFI variable-state template copied for this VM.
    #[arg(long, env = "AOS_OVMF_VARS")]
    pub firmware_vars: Option<PathBuf>,
    /// QEMU system emulator executable for the host architecture.
    #[arg(long, env = "AOS_QEMU")]
    pub qemu: Option<PathBuf>,
    /// QEMU disk conversion executable.
    #[arg(long, env = "AOS_QEMU_IMG")]
    pub qemu_img: Option<PathBuf>,
    /// GPT repair executable.
    #[arg(long, env = "AOS_SGDISK")]
    pub sgdisk: Option<PathBuf>,
    /// Print the resolved launch configuration without changing VM state.
    #[arg(long)]
    pub dry_run: bool,
}
