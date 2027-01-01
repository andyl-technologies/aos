//! Clap CLI command vocabulary for `apm`.
//!
//! Defines [`PackageCommand`] and its nested subcommand enums and option
//! structs, together with [`ENVIRONMENT_HELP`] appended to long help output.

mod attest;
mod config;
mod docs;
mod image;
mod registry;

use std::path::PathBuf;

use clap::Subcommand;

use crate::{container_runtime, environment, native_deployment};

pub use attest::{AttestCommand, AttestEnrollmentMethod};
pub use config::{CredentialCommand, RuntimeConfigCommand};
pub use docs::{
    DocumentationCacheCommand, DocumentationCommand, DocumentationOutput, OptionsCommand,
};
pub use image::{ImageCommand, ImageTransitionOptions};
pub use registry::{ApmRegistryCommand, TrustCommand};

/// Environment-variable documentation appended to `apm`/`apr` long help.
pub const ENVIRONMENT_HELP: &str = "Environment:
  AOS_RUNTIME            Runtime kind. AOS containers set this to `container`;
                         host boot and TPM operations are unavailable.
                         Package handlers validate their required facilities.
  AOS_CONTAINER_READ_ONLY
                         Set to `1` by container init when package state cannot
                         be mutated. Read-only package queries remain available.
  APM_SYSTEM_CONFIG_DIR  Override the system configuration root (default
                         /etc/apm). Affects every derived system path,
                         including registries.d and trusted-keys.d, in both
                         the user and system profile scopes. Must be an
                         absolute path; intended for development on non-AOS
                         hosts.
  AOS_TARGET_ROOT        Override the AOS target root filesystem (legacy
                         fallback: AOS_ROOT). System-scope APM state is written
                         under <AOS_TARGET_ROOT>/var/lib/apm, and Nix commands
                         use the target-relative store.";

/// Package-consumer operations implemented for `apm`.
#[derive(Subcommand)]
pub enum PackageCommand {
    /// Apply the complete operator configuration worktree
    Switch {
        /// Preview changes without activating them
        #[arg(long)]
        dry_run: bool,
        /// Read operator modules from this directory
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
        /// Stage immutable evaluation inputs in this directory
        #[arg(long, default_value = "/var/lib/aos/evaluation")]
        eval_root: PathBuf,
    },
    /// Manage runtime configuration modules
    Config {
        /// Select the configuration operation
        #[command(subcommand)]
        command: RuntimeConfigCommand,
    },
    /// Hidden: inspect the authoritative committed profile publication.
    #[command(name = "deployment-current", hide = true)]
    DeploymentCurrent {
        /// Read the native profile at this path
        #[arg(long)]
        profile: PathBuf,
        /// Inspect committed state while later work is pending
        #[arg(long)]
        committed_during_recovery: bool,
    },
    /// Hidden: apply an image-authenticated native deployment.
    #[command(name = "apply-deployment", hide = true)]
    ApplyDeployment(native_deployment::NativeDeploymentArgs),
    /// Hidden: prepare or activate the retained container root profile.
    #[command(name = "container-startup", hide = true)]
    ContainerStartup(container_runtime::ContainerStartupArgs),
    /// Hidden: verify durable completion of a native deployment.
    #[command(name = "verify-deployment", hide = true)]
    VerifyDeployment(native_deployment::NativeDeploymentArgs),
    /// Hidden: export authenticated retained native effect authority.
    #[command(name = "deployment-retained-effects", hide = true)]
    DeploymentRetainedEffects {
        /// Read this package profile's native journals.
        #[arg(long)]
        profile: PathBuf,
    },
    /// Hidden: read an explicitly selected committed native profile result.
    #[command(name = "deployment-result", hide = true)]
    DeploymentResult {
        /// Read this package profile's native journals.
        #[arg(long)]
        profile: PathBuf,
        /// Select the committed package profile generation.
        #[arg(long)]
        generation: u32,
        /// Select this exact effect identity.
        #[arg(long)]
        effect: String,
        /// Read prior committed state while a later activation is pending.
        #[arg(long)]
        committed_during_recovery: bool,
    },
    /// Install one or more packages
    Install {
        /// Package names to install
        packages: Vec<String>,
        /// Install from a specific registry
        #[arg(long)]
        registry: Option<String>,
        /// Download NARs but don't install
        #[arg(long)]
        download_only: bool,
        /// Reinstall even if already at target version
        #[arg(long)]
        reinstall: bool,
        /// Skip automatic dependency installation
        #[arg(long)]
        no_deps: bool,
        /// Install machine-wide packages
        #[arg(long)]
        system: bool,
        /// Bypass sysroot-lock check for specific packages (comma-separated) or "all"
        #[arg(long, value_name = "NAMES", num_args = 0..=1, default_missing_value = "all")]
        ignore_sysroot_lock: Option<String>,
    },
    /// Apply a complete desired machine-wide package set
    Apply {
        /// Desired-package TOML file (omitted packages are removed)
        #[arg(long = "from")]
        from: PathBuf,
        /// Manage the machine-wide package set
        #[arg(long, required = true)]
        system: bool,
    },
    /// Manage immutable operating-system images
    Image {
        #[command(subcommand)]
        command: ImageCommand,
    },
    /// Remove packages (keep deps)
    Remove {
        /// Package names to remove
        packages: Vec<String>,
        /// Also remove orphaned dependencies
        #[arg(long)]
        autoremove: bool,
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Remove orphaned dependency packages
    Autoremove {
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Re-download and reinstall packages
    Reinstall {
        /// Package names to reinstall
        packages: Vec<String>,
        /// Bypass sysroot-lock check for specific packages (comma-separated) or "all"
        #[arg(long, value_name = "NAMES", num_args = 0..=1, default_missing_value = "all")]
        ignore_sysroot_lock: Option<String>,
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Fetch latest registry metadata
    Update {
        /// Update only this registry
        #[arg(long)]
        registry: Option<String>,
        /// Sync the system registries (/var/lib/apm, state in /etc/apm)
        #[arg(long)]
        system: bool,
    },
    /// Upgrade installed packages to latest
    Upgrade {
        /// Specific packages to upgrade (default: all)
        packages: Vec<String>,
        /// Skip specific packages
        #[arg(long)]
        exclude: Vec<String>,
        /// Upgrade machine-wide packages
        #[arg(long)]
        system: bool,
        /// Bypass sysroot-lock check for specific packages (comma-separated) or "all"
        #[arg(long, value_name = "NAMES", num_args = 0..=1, default_missing_value = "all")]
        ignore_sysroot_lock: Option<String>,
    },
    /// Upgrade all packages with dependency resolution changes
    FullUpgrade {
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Search package names and descriptions
    Search {
        /// Search pattern
        pattern: String,
        /// Search only package names
        #[arg(long)]
        names_only: bool,
        /// Search only installed packages
        #[arg(long)]
        installed: bool,
        /// Search only this registry
        #[arg(long)]
        registry: Option<String>,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Show detailed package information
    Show {
        /// Package name
        package: String,
        /// Show package from this registry
        #[arg(long)]
        registry: Option<String>,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Browse canonical package documentation and editor metadata
    Docs {
        /// Documentation operation to run
        #[command(subcommand)]
        command: DocumentationCommand,
    },
    /// Search, inspect, and compare typed package options
    Options {
        /// Option operation to run
        #[command(subcommand)]
        command: OptionsCommand,
    },
    /// Export one exact signed package reference
    Schema {
        /// Installed package whose exact signed package reference should be exported
        package: String,
        /// Hub root URL for a remote package lookup
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote package lookup
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Exact package version
        #[arg(long)]
        version: Option<String>,
        /// Exact package platform
        #[arg(long)]
        platform: Option<String>,
        /// Hub access token (used only with --hub)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// List packages
    List {
        /// Only installed packages
        #[arg(long)]
        installed: bool,
        /// Only packages with available upgrades
        #[arg(long)]
        upgradable: bool,
        /// Only held packages
        #[arg(long)]
        held: bool,
        /// Only from this registry
        #[arg(long)]
        registry: Option<String>,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Show closure tree (store references)
    Depends {
        /// Package name
        package: String,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Show reverse dependencies
    Rdepends {
        /// Package name
        package: String,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Show available versions and registry origins
    Policy {
        /// Package name
        package: String,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// List files installed by a package
    Files {
        /// Package name
        package: String,
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Produce and verify package runtime attestations
    Attest {
        /// The attestation operation to run
        #[command(subcommand)]
        command: AttestCommand,
    },
    /// Prevent a package from being upgraded
    Hold {
        /// Package name
        package: String,
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Remove upgrade hold
    Unhold {
        /// Package name
        package: String,
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// List held packages
    Held {
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// List installed packages whose source registry is no longer configured
    Orphans {
        /// Query the system scope instead of the user scope
        #[arg(long)]
        system: bool,
    },
    /// Remove cached NAR downloads
    Clean {
        /// Also remove old profile generations
        #[arg(long)]
        generations: bool,
        /// Number of generations to retain (with --generations)
        #[arg(long, default_value = "3")]
        keep: u32,
        /// Clean system package and configuration generations
        #[arg(long)]
        system: bool,
    },
    /// Run Nix garbage collection on unreachable paths
    Gc {
        /// Use machine-wide package metadata for cleanup
        #[arg(long)]
        system: bool,
    },
    /// Verify installed package against registry hash
    Verify {
        /// Package name
        package: String,
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Show/fetch the source derivation for a package
    Source {
        /// Package name
        package: String,
        /// Print the source derivation path
        #[arg(long)]
        show_drv: bool,
        /// Download the source derivation and all source inputs
        #[arg(long)]
        fetch: bool,
        /// Rebuild from source and compare hash with installed binary
        #[arg(long)]
        verify: bool,
        /// Manage machine-wide packages
        #[arg(long)]
        system: bool,
    },
    /// Roll back to a previous profile generation
    Rollback {
        /// Roll back to a specific generation number
        #[arg(long)]
        generation: Option<u32>,
        /// Roll back machine-wide packages
        #[arg(long)]
        system: bool,
        /// List package profile generations
        #[arg(long)]
        list: bool,
    },
    /// Prepare package credential payloads
    #[command(subcommand)]
    Credential(CredentialCommand),
    /// Manage registries
    #[command(after_long_help = ENVIRONMENT_HELP)]
    Registry {
        /// Manage system-wide registries instead of user registries
        #[arg(long)]
        system: bool,
        /// The registry operation to run
        #[command(subcommand)]
        command: ApmRegistryCommand,
    },
}

impl PackageCommand {
    /// Returns whether the command belongs to the private on-host runtime.
    pub fn is_runtime_internal(&self) -> bool {
        matches!(
            self,
            PackageCommand::ContainerStartup(..)
                | PackageCommand::ApplyDeployment(..)
                | PackageCommand::VerifyDeployment(..)
                | PackageCommand::DeploymentCurrent { .. }
                | PackageCommand::DeploymentRetainedEffects { .. }
                | PackageCommand::DeploymentResult { .. }
        )
    }

    /// Returns the runtime environment the command must establish before I/O.
    pub fn runtime_requirement(&self) -> environment::RuntimeRequirement {
        use environment::RuntimeRequirement::{AosRoot, Portable};

        if self.is_system() && !matches!(self, PackageCommand::Image { .. }) {
            return AosRoot;
        }

        match self {
            PackageCommand::Image {
                command: ImageCommand::Download { system, .. },
            } => {
                if *system {
                    AosRoot
                } else {
                    Portable
                }
            }
            PackageCommand::Image { .. } => environment::RuntimeRequirement::LiveAos,
            PackageCommand::ContainerStartup(..)
            | PackageCommand::ApplyDeployment(..)
            | PackageCommand::VerifyDeployment(..)
            | PackageCommand::DeploymentCurrent { .. }
            | PackageCommand::DeploymentRetainedEffects { .. }
            | PackageCommand::DeploymentResult { .. } => Portable,
            PackageCommand::Switch { .. }
            | PackageCommand::Config {
                command: RuntimeConfigCommand::Rollback { .. },
            } => AosRoot,
            PackageCommand::Install { .. }
            | PackageCommand::Apply { .. }
            | PackageCommand::Remove { .. }
            | PackageCommand::Autoremove { .. }
            | PackageCommand::Reinstall { .. }
            | PackageCommand::Update { .. }
            | PackageCommand::Upgrade { .. }
            | PackageCommand::FullUpgrade { .. }
            | PackageCommand::Search { .. }
            | PackageCommand::Show { .. }
            | PackageCommand::Docs { .. }
            | PackageCommand::Options { .. }
            | PackageCommand::Schema { .. }
            | PackageCommand::List { .. }
            | PackageCommand::Depends { .. }
            | PackageCommand::Rdepends { .. }
            | PackageCommand::Policy { .. }
            | PackageCommand::Files { .. }
            | PackageCommand::Attest { .. }
            | PackageCommand::Hold { .. }
            | PackageCommand::Unhold { .. }
            | PackageCommand::Held { .. }
            | PackageCommand::Orphans { .. }
            | PackageCommand::Clean { .. }
            | PackageCommand::Gc { .. }
            | PackageCommand::Verify { .. }
            | PackageCommand::Source { .. }
            | PackageCommand::Rollback { .. }
            | PackageCommand::Credential(..)
            | PackageCommand::Registry { .. }
            | PackageCommand::Config { .. } => Portable,
        }
    }

    /// Returns whether the command uses machine-wide registry and profile state.
    ///
    /// Package commands select it with `--system`. Image staging, upgrades,
    /// rollback, and generation listing implicitly select machine-wide state;
    /// image downloads select personal registries unless passed `--system`.
    pub fn is_system(&self) -> bool {
        match self {
            PackageCommand::Image {
                command: ImageCommand::Download { system, .. },
            } => *system,
            PackageCommand::Image { .. } => true,
            PackageCommand::Apply { system, .. }
            | PackageCommand::Remove { system, .. }
            | PackageCommand::Autoremove { system }
            | PackageCommand::Reinstall { system, .. }
            | PackageCommand::FullUpgrade { system }
            | PackageCommand::Hold { system, .. }
            | PackageCommand::Unhold { system, .. }
            | PackageCommand::Verify { system, .. }
            | PackageCommand::Source { system, .. }
            | PackageCommand::Gc { system } => *system,
            PackageCommand::Install { system, .. } => *system,
            PackageCommand::Upgrade { system, .. } => *system,
            PackageCommand::Rollback { system, .. } => *system,
            PackageCommand::Update { system, .. } => *system,
            PackageCommand::Registry { system, .. } => *system,
            PackageCommand::Search { system, .. } => *system,
            PackageCommand::Show { system, .. } => *system,
            PackageCommand::List { system, .. } => *system,
            PackageCommand::Depends { system, .. } => *system,
            PackageCommand::Rdepends { system, .. } => *system,
            PackageCommand::Policy { system, .. } => *system,
            PackageCommand::Files { system, .. } => *system,
            PackageCommand::Attest { command } => command.is_system(),
            PackageCommand::Held { system, .. } => *system,
            PackageCommand::Orphans { system, .. } => *system,
            PackageCommand::Clean { system, .. } => *system,
            PackageCommand::Schema { system, .. } => *system,
            _ => false,
        }
    }
}
