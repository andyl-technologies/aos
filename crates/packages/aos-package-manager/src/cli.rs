//! Clap CLI command vocabulary for `apm`.
//!
//! Defines [`PackageCommand`] and its nested subcommand enums and option
//! structs, together with [`ENVIRONMENT_HELP`] appended to long help output.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

use crate::{container_runtime, environment, native_deployment};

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
        /// Hub access token
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true, requires = "hub")]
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

/// Canonical package-documentation operations.
#[derive(Subcommand)]
pub enum DocumentationCommand {
    /// Search installed documentation or a Hub index
    Search {
        /// Terms to search for; omit to browse documented packages
        #[arg(default_value = "")]
        query: String,
        /// Restrict results to package, option, or operation
        #[arg(long)]
        kind: Option<String>,
        /// Maximum number of results
        #[arg(long, default_value = "25")]
        limit: usize,
        /// Hub root URL for a remote search
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote search
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token for private registries
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true, requires = "hub")]
        token: Option<String>,
        /// Search the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// Render one exact package document
    Show {
        /// Package name
        package: String,
        /// Exact version for a remote selection
        #[arg(long)]
        version: Option<String>,
        /// Exact platform for a remote selection
        #[arg(long)]
        platform: Option<String>,
        /// Plain text, canonical JSON, standalone HTML, or roff
        #[arg(long, value_enum)]
        format: Option<DocumentationOutput>,
        /// Write rendered bytes to this file instead of stdout
        #[arg(long)]
        output: Option<PathBuf>,
        /// Hub root URL for a remote lookup
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote lookup
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token for private registries
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true, requires = "hub")]
        token: Option<String>,
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// Print the generated package metadata JSON Schema
    Schema {
        /// Fetch the schema from this Hub instead of using the checked local schema
        #[arg(long)]
        hub: Option<String>,
        /// Hub access token
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true, requires = "hub")]
        token: Option<String>,
    },
    /// Render or install an offline package manpage
    Man {
        /// Installed package name
        package: String,
        /// Install the generated manpage into APM's profile-scoped cache
        #[arg(long)]
        install: bool,
        /// Print only the installed cache path
        #[arg(long, requires = "install")]
        print_path: bool,
        /// Use the system package profile and cache
        #[arg(long)]
        system: bool,
    },
    /// Serve completion, hover, diagnostics, and schema over LSP stdio
    Lsp {
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
        /// Add a canonical documentation JSON file outside the installed profile
        #[arg(long = "document")]
        documents: Vec<PathBuf>,
    },
    /// Serve the installed documentation browser on a loopback HTTP listener
    Serve {
        /// Listener address; non-loopback addresses are rejected
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// Exit after serving one request (useful for automation)
        #[arg(long, hide = true)]
        once: bool,
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// Explain or collect the profile-scoped generated documentation cache
    Cache {
        /// Cache operation to run
        #[command(subcommand)]
        command: DocumentationCacheCommand,
    },
}

/// Typed option discovery and comparison operations.
#[derive(Subcommand)]
pub enum OptionsCommand {
    /// Search option paths and descriptions
    Search {
        /// Terms to search for
        query: String,
        /// Maximum number of results
        #[arg(long, default_value = "25")]
        limit: usize,
        /// Hub root URL for a remote search
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote search
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true, requires = "hub")]
        token: Option<String>,
        /// Search the system profile
        #[arg(long)]
        system: bool,
    },
    /// Show one exact option path
    Show {
        /// Exact display path, including `<wildcard>` segments
        path: String,
        /// Restrict the lookup to this package
        #[arg(long)]
        package: Option<String>,
        /// Hub root URL for a remote lookup
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote lookup
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true, requires = "hub")]
        token: Option<String>,
        /// Search the system profile
        #[arg(long)]
        system: bool,
    },
    /// Compare option semantics between two exact package versions
    Compare {
        /// Package name
        package: String,
        /// Source version
        #[arg(long)]
        from: String,
        /// Destination version
        #[arg(long)]
        to: String,
        /// Exact platform
        #[arg(long)]
        platform: String,
        /// Hub root URL
        #[arg(long)]
        hub: String,
        /// Hub registry slug
        #[arg(long)]
        registry: String,
        /// Hub access token
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Emit exact option paths for shell and editor completion
    Complete {
        /// Path prefix
        prefix: String,
        /// Search the system profile
        #[arg(long)]
        system: bool,
    },
}

/// Generated documentation cache operations.
#[derive(Subcommand)]
pub enum DocumentationCacheCommand {
    /// Report retained documentation and generated manpage cache entries
    Status {
        /// Inspect the system profile cache
        #[arg(long)]
        system: bool,
    },
    /// Remove generated cache entries not serving as canonical package roots
    Gc {
        /// Collect the system profile cache
        #[arg(long)]
        system: bool,
    },
}

/// Supported package-document renderers.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DocumentationOutput {
    /// Human-readable terminal reference
    Plain,
    /// Exact canonical JSON
    Json,
    /// Standalone safe HTML
    Html,
    /// Troff/groff manpage source
    Man,
}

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
    pub(crate) reboot: bool,
    /// Drain workloads before rebooting
    #[arg(long)]
    pub(crate) drain: bool,
    /// Reject unsupported kexec transitions
    #[arg(long, group = "kernel_mode", hide = true)]
    pub(crate) kexec: bool,
    /// Reject unsupported userspace-only transitions
    #[arg(long, group = "kernel_mode", hide = true)]
    pub(crate) live: bool,
}

#[derive(Subcommand)]
pub enum RuntimeConfigCommand {
    /// Restore a previous configuration generation
    Rollback {
        #[arg(long)]
        generation: Option<u32>,
        /// List configuration generations
        #[arg(long)]
        list: bool,
    },
    /// Show the active immutable set and mutable worktree state.
    Status {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// List discoverable worktree module entrypoints.
    List {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Add a new module to the worktree.
    Add {
        source: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Atomically replace an existing worktree module.
    Replace {
        name: String,
        source: PathBuf,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Move a worktree module to the recoverable sibling trash directory.
    Remove {
        name: String,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Evaluate and optionally activate the complete worktree transaction.
    Apply {
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
        #[arg(long = "eval-root", default_value = "/var/lib/aos/evaluation")]
        eval_root: PathBuf,
        #[arg(long = "allow-unprivileged-worktree", hide = true)]
        allow_unprivileged_worktree: bool,
    },
    /// Preview the complete worktree transaction without activation.
    Diff {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
        #[arg(long = "eval-root", default_value = "/var/lib/aos/evaluation")]
        eval_root: PathBuf,
        #[arg(long = "allow-unprivileged-worktree", hide = true)]
        allow_unprivileged_worktree: bool,
    },
    /// Restore the worktree from the active immutable set.
    Discard {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
}

/// Package credential helper operations.
#[derive(Subcommand)]
pub enum CredentialCommand {
    /// Encrypt plaintext for a typed configuration credential declaration.
    Encrypt {
        /// systemd credential name
        name: String,
        /// Plaintext credential file
        input: PathBuf,
        /// Write encrypted payload to this file
        #[arg(long)]
        output: Option<PathBuf>,
        /// Signed PCR public key
        #[arg(long = "pcr-public-key")]
        pcr_public_key: Option<PathBuf>,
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

#[derive(Subcommand)]
pub enum AttestCommand {
    /// Produce a TPM quote over the package PCR set
    Quote {
        /// Verifier nonce as an even-length hex string
        #[arg(long)]
        nonce: Option<String>,
        /// File containing the verifier nonce as hex
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        /// Directory where quote artifacts are written
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Enroll a quote identity into a verifier trust catalog
    Enroll {
        /// Directory containing a quote bundle with AK/EK identity files
        #[arg(long)]
        quote_dir: PathBuf,
        /// Human-readable fleet node or TPM label
        #[arg(long)]
        label: String,
        /// Enrollment proof workflow used for this identity
        #[arg(long, value_enum)]
        method: AttestEnrollmentMethod,
        /// File containing the credential-activation, privacy-CA, or OOB proof
        #[arg(long = "evidence-file")]
        evidence_file: PathBuf,
        /// Verifier quote identity catalog to create or update
        #[arg(long = "catalog-file")]
        catalog_file: PathBuf,
    },
    /// Verify a package event log against a PCR 15 value or quote bundle
    Verify {
        /// Use system registry metadata
        #[arg(long)]
        system: bool,
        /// Package event log JSONL path
        #[arg(long)]
        event_log: PathBuf,
        /// Quoted PCR 15 value as SHA-256 hex
        #[arg(long)]
        pcr15: Option<String>,
        /// Directory containing an unauthenticated quote bundle
        #[arg(long)]
        quote_dir: Option<PathBuf>,
        /// Verifier nonce as an even-length hex string
        #[arg(long)]
        nonce: Option<String>,
        /// File containing the verifier nonce as hex
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        /// Pinned quote identity catalog JSON file
        #[arg(long = "quote-identity-file")]
        quote_identity_files: Vec<PathBuf>,
        /// Additional golden measurement catalog JSON file
        #[arg(long = "catalog-file")]
        catalog_files: Vec<PathBuf>,
        /// Expected PCR 15 value before package measurements
        #[arg(long, conflicts_with = "pcr15_baseline_file")]
        pcr15_baseline: Option<String>,
        /// File containing the expected PCR 15 value before package measurements
        #[arg(long, conflicts_with = "pcr15_baseline")]
        pcr15_baseline_file: Option<PathBuf>,
        /// Atomically replace this file with the JSON verification result
        #[arg(long, requires = "json")]
        result_file: Option<PathBuf>,
        /// Generation-attestation JSON record to verify after CEL replay
        #[arg(long)]
        generation_attestation: Option<PathBuf>,
        /// Verifier-owned boot and host-trust policy for generation evidence
        #[arg(long, requires = "generation_attestation")]
        generation_policy_file: Option<PathBuf>,
    },
    /// Print the package golden measurement catalog
    Catalog {
        /// Use system registry metadata
        #[arg(long)]
        system: bool,
        /// Additional golden measurement catalog JSON file
        #[arg(long = "catalog-file")]
        catalog_files: Vec<PathBuf>,
    },
}

impl AttestCommand {
    fn is_system(&self) -> bool {
        match self {
            AttestCommand::Verify { system, .. } => *system,
            AttestCommand::Catalog { system, .. } => *system,
            AttestCommand::Quote { .. } | AttestCommand::Enroll { .. } => false,
        }
    }
}

/// Enrollment proof workflows accepted by `apm attest enroll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AttestEnrollmentMethod {
    /// TPM credential activation was completed outside this verifier.
    CredentialActivation,
    /// A privacy CA certified the AK/EK binding.
    PrivacyCa,
    /// An operator supplied an equivalent out-of-band TPM enrollment proof.
    OutOfBand,
}

impl AttestEnrollmentMethod {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            AttestEnrollmentMethod::CredentialActivation => "credential-activation",
            AttestEnrollmentMethod::PrivacyCa => "privacy-ca",
            AttestEnrollmentMethod::OutOfBand => "out-of-band",
        }
    }
}

/// Consumer registry configuration commands exposed by `apm registry`.
#[derive(Subcommand)]
pub enum ApmRegistryCommand {
    /// List configured registries and priorities
    List,
    /// Add a registry and optionally synchronize it immediately
    Add {
        /// Registry URL
        url: String,
        /// Registry name (derived from URL if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Priority (higher = preferred)
        #[arg(long, default_value = "500")]
        priority: u32,
        /// Pin to exact commit hash
        #[arg(long, group = "tracking")]
        commit: Option<String>,
        /// Track a branch HEAD
        #[arg(long, group = "tracking")]
        branch: Option<String>,
        /// Track a signed rollout channel
        #[arg(long, group = "tracking")]
        channel: Option<String>,
        /// Pin to exact tag name
        #[arg(long, group = "tracking")]
        tag: Option<String>,
        /// Select tags with a semantic-version constraint
        #[arg(long, group = "tracking")]
        version: Option<String>,
        /// Pin an exact trusted registry signing key; repeat for rotations
        #[arg(long = "trust-key", conflicts_with = "no_verify")]
        trust_key: Vec<String>,
        /// Disable signature verification for local development
        #[arg(long = "no-verify")]
        no_verify: bool,
        /// Write configuration without cloning the registry
        #[arg(long = "no-clone")]
        no_clone: bool,
    },
    /// Remove a configured registry
    Remove {
        /// Registry name
        name: String,
        /// Keep the local checkout
        #[arg(long)]
        keep_local: bool,
        /// Remove a checkout with unpublished or uncommitted authoring work
        #[arg(long)]
        force: bool,
    },
    /// Enable a configured registry
    Enable {
        /// Registry name
        name: String,
    },
    /// Disable a configured registry without deleting it
    Disable {
        /// Registry name
        name: String,
    },
    /// Manage trusted consumer keys
    Trust {
        /// Trust-store operation
        #[command(subcommand)]
        command: TrustCommand,
    },
}

/// Consumer registry trust-store operations (`apm registry trust`).
#[derive(Subcommand)]
pub enum TrustCommand {
    /// Pin a trusted registry signing key in trusted-keys.d
    Pin {
        /// Registry name
        registry: String,
        /// Public key to pin, in <registry>:Ed25519:<base64> form
        #[arg(value_name = "PUBLIC_KEY")]
        key: String,
        /// Replace existing pinned keys for this registry before pinning
        #[arg(long)]
        replace: bool,
    },
    /// List pinned trusted keys
    List {
        /// Registry name to inspect
        registry: Option<String>,
    },
    /// Remove pinned trusted keys for a registry
    #[command(alias = "unpin")]
    Remove {
        /// Registry name
        registry: String,
    },
}

