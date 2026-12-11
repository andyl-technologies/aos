//! Typed Rust command and invocation options for package maintenance workflows.
//!
//! Decouples `aos-maintain-engine` from CLI argument parsing (`clap`) by
//! default so library callers and tests construct explicit typed requests. When
//! the optional `clap` feature is enabled, the same structs and enums derive
//! `clap::Args`, `clap::Subcommand`, and `clap::ValueEnum` directly so `aos-cli`
//! needs no duplicate option mirrors.

mod advisory;
mod assess;
mod lifecycle;
mod migrate;

use std::path::PathBuf;

pub use advisory::{
    MaintainAdvisoryArgs, MaintainAdvisoryCheckArgs, MaintainAdvisoryCommand,
    MaintainAdvisoryGenerateDispositionArgs, MaintainAdvisoryRefreshInventoryArgs,
    MaintainAdvisoryRefreshSnapshotArgs, MaintainAdvisoryScanArgs, MaintainAdvisoryStatusArgs,
    MaintainAdvisoryVerifyDispositionArgs,
};
pub use assess::{
    MaintainAssessArgs, MaintainAssessCommand, MaintainAssessReproduceArgs, MaintainAssessRunArgs,
    MaintainAssessStatusArgs,
};
pub use lifecycle::{
    MaintainAcceptArgs, MaintainAgentMode, MaintainCleanArgs, MaintainCommitArgs, MaintainDiffArgs,
    MaintainHandoffArgs, MaintainInspectArgs, MaintainInventoryArgs, MaintainObservePrArgs,
    MaintainPlanArgs, MaintainPublishPrArgs, MaintainRefreshHashesArgs, MaintainRepairArgs,
    MaintainReportArgs, MaintainResumeArgs, MaintainRunArgs, MaintainRunIdentityArgs,
    MaintainRunUntil, MaintainScanArgs, MaintainStatusArgs, MaintainTestArgs, MaintainUiArgs,
};
pub use migrate::{MaintainMigrateArgs, MaintainMigrateRisk};

/// Color output mode mirroring the CLI global flag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ColorChoice {
    /// Enable color automatically on capable terminals.
    #[default]
    Auto,
    /// Always emit ANSI color escapes.
    Always,
    /// Never emit ANSI color escapes.
    Never,
}

/// Progress indicator mode mirroring the CLI global flag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProgressChoice {
    /// Show interactive progress automatically when stderr is a terminal.
    #[default]
    Auto,
    /// Force interactive TTY progress.
    Tty,
    /// Emit plain line-oriented progress.
    Plain,
    /// Suppress progress output.
    Off,
}

/// Minimal global CLI invocation context needed by maintenance operations.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cli {
    /// Emit machine-readable JSON output.
    pub json: bool,
    /// Verbosity level forwarded to Nix evaluations.
    pub verbose: u8,
    /// Suppress routine output.
    pub quiet: bool,
    /// Requested color output mode.
    pub color: ColorChoice,
    /// Requested progress output mode.
    pub progress: ProgressChoice,
}

/// Top-level maintenance invocation arguments.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainArgs {
    /// Selected maintenance subcommand, or `None` for the cached inbox home view.
    #[cfg_attr(feature = "clap", command(subcommand))]
    pub command: Option<MaintainCommand>,
    /// Stream typed events and one terminal result as JSON Lines
    #[cfg_attr(feature = "clap", arg(long))]
    pub jsonl: bool,
    /// Use stable ASCII output ordered for assistive technology
    #[cfg_attr(feature = "clap", arg(long))]
    pub screen_reader: bool,
    /// Override the repository-bound durable maintenance state root
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub state_dir: Option<PathBuf>,
    /// Branch namespace prefix for managed update branches (e.g. `alice/`)
    #[cfg_attr(
        feature = "clap",
        arg(long, env = "AOS_BRANCH_PREFIX", value_name = "PREFIX", global = true)
    )]
    pub branch_prefix: Option<String>,
}

/// Selected maintenance subcommand.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum MaintainCommand {
    /// Evaluate and validate the repository-bound maintenance inventory
    Inventory(MaintainInventoryArgs),
    /// Refresh bounded direct-upstream and advisory evidence
    Scan(MaintainScanArgs),
    /// Report cached package-update discovery as a maintainer inbox
    Report(MaintainReportArgs),
    /// Show concise cached maintenance and active-run state
    Status(MaintainStatusArgs),
    /// Open the read-only interactive maintainer cockpit
    Ui(MaintainUiArgs),
    /// Create an immutable update plan without modifying repository source
    Plan(MaintainPlanArgs),
    /// Refresh fixed-output hashes after editing one package version
    RefreshHashes(MaintainRefreshHashesArgs),
    /// Execute an immutable plan in a managed isolated worktree
    Run(MaintainRunArgs),
    /// Resume a durable run from its last verified boundary
    Resume(MaintainResumeArgs),
    /// Inspect a durable run or immutable plan in detail
    Inspect(MaintainInspectArgs),
    /// Print the exact retained candidate patch for a run
    Diff(MaintainDiffArgs),
    /// Mark a run abandoned while retaining its evidence and worktree
    Abandon(MaintainRunIdentityArgs),
    /// Remove a terminal run's clean managed worktree after exact confirmation
    Clean(MaintainCleanArgs),
    /// Record explicit maintainer acceptance of the exact quick-gated patch
    Accept(MaintainAcceptArgs),
    /// Commit an accepted candidate with maintainer Git identity and policy
    Commit(MaintainCommitArgs),
    /// Run or rerun the immutable quick or final gate plan
    Test(MaintainTestArgs),
    /// Run or accept one bounded local repair-agent proposal
    Repair(MaintainRepairArgs),
    /// Verify a final-gated candidate and render its pull-request text offline
    PreparePr(MaintainRunIdentityArgs),
    /// Publish only the exact final-gated branch and matching pull request
    PublishPr(MaintainPublishPrArgs),
    /// Refresh exact-head pull-request checks, reviews, and merge state
    ObservePr(MaintainObservePrArgs),
    /// Record the observed protected merge as ready for release consumption
    Handoff(MaintainHandoffArgs),
    /// Inspect and verify dependency advisories, native inventory, and release dispositions
    Advisory(Box<MaintainAdvisoryArgs>),
    /// Run deterministic update and vulnerability assessments and reproduce evidence bundles
    Assess(MaintainAssessArgs),
    /// Migrate legacy package recipes to `mkUpstream` or `mkGithubUpstream`
    Migrate(MaintainMigrateArgs),
}
