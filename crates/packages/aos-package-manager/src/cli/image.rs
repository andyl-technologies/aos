//! Operating-system image staging and transition subcommands for `apm image`.

use clap::Subcommand;

#[derive(Subcommand)]
pub enum ImageCommand {
    /// Authenticate and physically stage a candidate without changing boot selection
    Prepare {
        /// Resolve this sysroot package from signed registry metadata
        package: String,
        /// Select this configured registry
        #[arg(long)]
        registry: Option<String>,
        /// Require candidate health admission for a later qualified rollout
        #[arg(long)]
        qualified: bool,
    },
    /// Download and stage an operating-system image
    Install {
        /// Image package name
        package: String,
        /// Select a registry
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        transition: ImageTransitionOptions,
    },
    /// Stage the latest version of the installed operating-system image
    Upgrade {
        #[command(flatten)]
        transition: ImageTransitionOptions,
    },
    /// Select a previous operating-system image generation
    Rollback {
        #[arg(long)]
        generation: Option<u32>,
        #[command(flatten)]
        transition: ImageTransitionOptions,
    },
    /// List operating-system image generations
    List,
    /// Download a precompiled image without staging it
    Download {
        package: String,
        #[arg(long)]
        format: String,
        #[arg(long)]
        output: Option<String>,
        #[arg(long)]
        registry: Option<String>,
        /// Read machine-wide registries instead of personal registries
        #[arg(long)]
        system: bool,
    },
}

#[derive(clap::Args)]
pub struct ImageTransitionOptions {
    /// Reboot after selecting the image
    #[arg(long, group = "kernel_mode")]
    pub reboot: bool,
    /// Drain workloads before rebooting
    #[arg(long)]
    pub drain: bool,
    /// Reject unsupported kexec transitions
    #[arg(long, group = "kernel_mode", hide = true)]
    pub kexec: bool,
    /// Reject unsupported userspace-only transitions
    #[arg(long, group = "kernel_mode", hide = true)]
    pub live: bool,
}
