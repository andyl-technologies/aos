//! Clap definitions for the `aos` command-line interface.
//!
//! `Cli` is the top-level parser (global `--verbose`/`--quiet`/`--json`
//! flags) and `Commands` enumerates every subcommand. Most subcommands
//! carry their arguments inline in the `Commands` variant; larger
//! argument sets live in the sibling modules (`cache`, `package`,
//! `server`, `test`) and are re-exported here.
//!
//! The doc comments on clap enum variants and fields double as the
//! `--help` text — keep them short, imperative, and user-facing. Do NOT
//! add doc comments to the `#[derive(Parser)]`/`#[derive(Subcommand)]`
//! containers themselves: clap applies container docs to the parent
//! command's `about`/`long_about`, silently changing help output.
//! Command *implementations* live in the `commands` module, keyed by the
//! same names.

mod ability;
mod build;
mod cache;
mod container;
mod doc;
mod gc;
mod hub;
mod hub_container;
mod hub_delivery;
mod hub_retained_control;
mod image;
mod maintain;
mod prefetch;
mod release;
mod server;
mod test;
mod vm;

pub use ability::*;
pub use cache::*;
pub use container::*;
pub use doc::*;
pub use gc::*;
pub use hub::*;
pub use hub_container::*;
pub use hub_delivery::*;
pub use hub_retained_control::*;
pub use image::*;
pub use maintain::*;
pub use release::*;
pub use server::*;
pub use test::*;
pub use vm::*;

use std::ops::Deref;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

#[derive(Args, Debug, Clone, Default)]
pub struct DirectUploadArgs {
    /// Read an explicit direct-provider origin/CIDR/public-CA policy
    #[arg(long, value_name = "FILE")]
    pub direct_provider_policy: Option<std::path::PathBuf>,
    /// Resume or create this owner-private direct upload journal
    #[arg(long, value_name = "FILE")]
    pub direct_upload_journal: Option<std::path::PathBuf>,
    /// Use a new direct upload run while preserving prior journals
    #[arg(long)]
    pub new_direct_upload_run: bool,
}

impl DirectUploadArgs {
    /// Converts explicit CLI custody/reachability flags into direct-upload options.
    #[cfg(unix)]
    pub fn options(&self) -> aos_hub_client::DirectUploadOptions {
        aos_hub_client::DirectUploadOptions {
            journal: self.direct_upload_journal.clone(),
            provider_policy: self.direct_provider_policy.clone(),
            new_run: self.new_direct_upload_run,
            ..aos_hub_client::DirectUploadOptions::default()
        }
    }
}

/// Selects the installed command whose parser supplies completion metadata.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum CompletionCommand {
    /// Generate completions for the system and development CLI.
    #[default]
    Aos,
    /// Generate completions for the package consumer CLI.
    Apm,
    /// Generate completions for the package registry author CLI.
    Apr,
    /// Generate completions for the local sandbox CLI (`aos-sandbox`).
    AosSandbox,
}

/// Selects how CLI progress updates are rendered to standard error.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum ProgressChoice {
    /// Select terminal or stable-line rendering automatically.
    #[default]
    Auto,
    /// Always render an updating terminal display.
    Tty,
    /// Always emit stable newline-delimited updates.
    Plain,
    /// Disable progress updates.
    Off,
}

/// Selects when ANSI terminal color output is enabled on standard error.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum ColorChoice {
    /// Use color only when standard error is an interactive terminal.
    #[default]
    Auto,
    /// Always emit terminal colors.
    Always,
    /// Never emit terminal colors.
    Never,
}

/// Global presentation and verbosity flags shared across `aos`, `apm`, and `apr`.
#[derive(Args, Debug, Clone, Default)]
pub struct CommonGlobalArgs {
    /// Increase verbosity (-v, -vv, -vvv)
    #[arg(short, long, action = ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Suppress non-error output
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Output as JSON
    #[arg(long, global = true)]
    pub json: bool,

    /// Control progress rendering.
    #[arg(long, global = true, value_enum, default_value_t)]
    pub progress: ProgressChoice,

    /// Control terminal color output.
    #[arg(long, global = true, value_enum, default_value_t)]
    pub color: ColorChoice,
}

#[derive(Parser)]
#[command(name = "aos", bin_name = "aos", about = "AOS build tool", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    #[command(flatten)]
    pub global: CommonGlobalArgs,
}

impl Deref for Cli {
    type Target = CommonGlobalArgs;

    fn deref(&self) -> &Self::Target {
        &self.global
    }
}

#[derive(Subcommand)]
pub enum ApmCommand {
    #[command(flatten)]
    Package(Box<aos_package_manager::PackageCommand>),
    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
    },
}

impl ApmCommand {
    /// Returns whether the command belongs to the private on-host runtime.
    pub fn is_runtime_internal(&self) -> bool {
        match self {
            Self::Package(command) => command.is_runtime_internal(),
            Self::Completions { .. } => false,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "apm",
    bin_name = "apm",
    about = "Consume and manage AOS packages",
    version,
    after_long_help = aos_package_manager::ENVIRONMENT_HELP
)]
pub struct ApmCli {
    #[command(subcommand)]
    pub command: ApmCommand,

    /// Show what would be done without doing it
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Assume yes to all prompts
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,

    #[command(flatten)]
    pub global: CommonGlobalArgs,
}

impl Deref for ApmCli {
    type Target = CommonGlobalArgs;

    fn deref(&self) -> &Self::Target {
        &self.global
    }
}

#[derive(Subcommand)]
pub enum AprCommand {
    #[command(flatten)]
    Registry(Box<aos_registry_authoring::RegistryCommand>),
    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
    },
}

#[derive(Parser)]
#[command(
    name = "apr",
    bin_name = "apr",
    about = "Author and publish AOS package registries",
    version,
    after_long_help = aos_package_manager::ENVIRONMENT_HELP
)]
pub struct AprCli {
    #[command(subcommand)]
    pub command: AprCommand,

    /// Use system-wide registry configuration
    #[arg(long, global = true)]
    pub system: bool,

    /// Show what would be done without doing it
    #[arg(long, global = true)]
    pub dry_run: bool,

    #[command(flatten)]
    pub global: CommonGlobalArgs,
}

impl Deref for AprCli {
    type Target = CommonGlobalArgs;

    fn deref(&self) -> &Self::Target {
        &self.global
    }
}

#[derive(Subcommand)]
pub enum Commands {
    /// Inspect native declarations, desired effects, and retained outputs
    Ability {
        #[command(subcommand)]
        command: Box<AbilityCommand>,
    },
    /// Build a package from source
    Build {
        /// Package name
        package: Option<String>,
        /// Build all packages
        #[arg(long)]
        all: bool,
        /// Cross-compile for this Nix platform
        #[arg(long, visible_alias = "system", value_name = "PLATFORM")]
        target: Option<String>,
        /// Remote build server URL (enables remote mode)
        #[arg(long, env = "AOS_REMOTE")]
        remote: Option<String>,
        /// View on the remote server
        #[arg(long, env = "AOS_VIEW", default_value = "default")]
        view: String,
        /// Provisioning token for the remote server (AOS_BUILD_TOKEN or AOS_TOKEN env)
        #[arg(long, env = "AOS_BUILD_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Show repository summary or package metadata
    #[command(visible_alias = "describe")]
    Show {
        /// Package name (omit to show repository summary)
        package: Option<String>,
    },
    /// Show dependency graph
    Graph {
        /// Package name
        package: String,
        /// Output in DOT format for graphviz
        #[arg(long)]
        dot: bool,
    },
    /// Validate package definitions
    Lint {
        /// Package name (omit to lint all)
        package: Option<String>,
    },
    /// Run tests
    Test {
        #[command(subcommand)]
        command: Option<TestCmd>,
        /// Cap concurrent test-derivation builds. Threaded to
        /// `nix-build --max-jobs <N>`. Defaults to the host's CPU
        /// count (`nproc`); the harness is race-free at any
        /// concurrency, so the default just makes the most of the box.
        /// Pass a smaller number to tame I/O bursts on a slow disk.
        #[arg(long, short = 'j', global = false)]
        jobs: Option<usize>,
    },
    /// Interactive Nix REPL
    Repl,
    /// Garbage collection (host store, system generations, server views, or remote)
    Gc {
        #[command(subcommand)]
        command: Box<GcCmd>,
    },
    /// Debug dependency chains
    WhyDepends {
        /// Package that has the dependency
        package: String,
        /// Dependency to trace
        dependency: String,
    },
    /// Prefetch source hashes (parallel downloads with mirror failover)
    Prefetch {
        /// Only prefetch specific packages (repeatable)
        #[arg(short, long, conflicts_with = "all")]
        package: Vec<String>,
        /// Prefetch all packages, not just placeholders
        #[arg(long)]
        all: bool,
        /// Write computed hashes back into package .nix files
        #[arg(short, long)]
        update: bool,
        /// Number of parallel downloads
        #[arg(short, long, default_value_t = 8)]
        jobs: usize,
        /// Per-mirror connect timeout in seconds
        #[arg(long, default_value_t = 10)]
        connect_timeout: u64,
        /// Minimum download speed in bytes/sec (0 to disable)
        #[arg(long, default_value_t = 10240)]
        min_speed: u64,
    },
    /// Format repository Nix (alejandra) and Rust files
    Fmt {
        /// Check formatting without modifying files
        #[arg(long)]
        check: bool,
        /// Format Nix files with embedded alejandra (default when no scope flag is given)
        #[arg(long)]
        nix: bool,
        /// Format Rust workspace files with cargo fmt
        #[arg(long)]
        rust: bool,
        /// Format both Nix and Rust files
        #[arg(long)]
        all: bool,
        /// Specific .nix files to format (default: all .nix files)
        files: Vec<String>,
    },
    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
        /// Command whose parser supplies completions
        #[arg(long, value_enum, default_value_t)]
        command: CompletionCommand,
    },
    /// Start the HTTP binary cache server
    Serve {
        /// Path to server configuration file
        #[arg(long, default_value = "/etc/aos/serve.toml")]
        config: std::path::PathBuf,
    },
    /// Manage local aos-serve provisioning tokens
    #[command(
        after_help = "Related commands:\n  aos hub access-token  Manage personal access tokens on an AOS Hub"
    )]
    Token(Box<TokenArgs>),
    /// Binary cache client (push, pull, prefetch, list)
    #[command(
        after_help = "Related commands:\n  apr cache      Generate or garbage-collect static caches from a registry checkout\n  aos hub cache  Inspect or administer Hub-hosted cache entries and origins"
    )]
    Cache {
        #[command(subcommand)]
        command: Box<CacheCmd>,
    },
    /// Registry hub client (interacts with an aos-hub via its API)
    Hub {
        #[command(subcommand)]
        command: Box<HubCmd>,
    },
    /// Discover and download signed AOS system images
    Image {
        #[command(subcommand)]
        command: Box<ImageCommand>,
    },
    /// Build, inspect, and transfer OCI container images
    Container {
        #[command(subcommand)]
        command: Box<ContainerCommand>,
    },
    /// Inspect and advance package maintenance and canonical releases
    Maintain(Box<MaintainArgs>),
    /// Run downloaded AOS images locally with QEMU
    Vm {
        #[command(subcommand)]
        command: Box<VmCommand>,
    },
    /// Create and manage isolated local Linux sandboxes
    #[command(disable_help_flag = true)]
    Sandbox {
        /// Arguments forwarded directly to the local sandbox CLI
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Interact with the Terrane content-addressed tree store
    #[command(disable_help_flag = true)]
    Terrane {
        /// Arguments forwarded directly to the Terrane CLI
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Profile a closure for leaked build/dev artifacts
    Profile {
        #[command(subcommand)]
        command: ProfileCmd,
    },
    /// Browse repository, package, Hub, and native runtime documentation
    #[command(
        visible_alias = "docs",
        after_help = "Examples:\n  aos doc repo . --search services\n  aos doc package nginx\n  aos doc package --search listener\n  aos doc hub listener --hub https://hub.example --registry org/main\n  aos docs runtime options.json --format html --output execution.html"
    )]
    Doc {
        #[command(subcommand)]
        command: Box<DocCmd>,
    },
    /// Serve canonical package option hints over Language Server Protocol stdio
    LanguageServer {
        /// Read the system installed-package profile
        #[arg(long)]
        system: bool,
        /// Add an exact canonical documentation object
        #[arg(long = "document")]
        documents: Vec<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ProfileCmd {
    /// Profile a target's runtime closure for build/dev artifacts
    Closure {
        /// Package name, attribute path, or store path to profile
        target: String,
        /// Number of largest paths to list
        #[arg(long, default_value_t = 15)]
        top: usize,
        /// Only print confirmed leaks (dev-leak / spurious verdicts)
        #[arg(long)]
        suspects_only: bool,
        /// Also flag any path shipping no library/executable (slower:
        /// scans much more of the closure, catches leaks of any name)
        #[arg(long)]
        deep: bool,
    },
    /// Explain why one package references another, with evidence
    Refs {
        /// Package that holds the reference
        package: String,
        /// Referenced dependency to justify
        dependency: String,
    },
}

#[cfg(test)]
mod common_cli_tests {
    use super::*;

    #[test]
    fn common_global_args_are_shared_across_all_three_clis() {
        let aos = Cli::try_parse_from(["aos", "-vv", "--json", "--color", "never", "show"])
            .expect("aos global flags");
        assert_eq!(aos.verbose, 2);
        assert!(aos.json);
        assert_eq!(aos.color, ColorChoice::Never);

        let apm = ApmCli::try_parse_from(["apm", "-q", "--json", "completions", "bash"])
            .expect("apm global flags");
        assert!(apm.quiet);
        assert!(apm.json);

        let apr =
            AprCli::try_parse_from(["apr", "--json", "--color", "always", "completions", "zsh"])
                .expect("apr global flags and completions subcommand");
        assert!(apr.json);
        assert_eq!(apr.color, ColorChoice::Always);
        assert!(matches!(
            apr.command,
            AprCommand::Completions {
                shell: clap_complete::Shell::Zsh
            }
        ));
    }
}
