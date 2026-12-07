//! Typed Rust command and invocation options for package maintenance workflows.
//!
//! Decouples `aos-maintain-engine` from CLI argument parsing (`clap`) by
//! default so library callers and tests construct explicit typed requests. When
//! the optional `clap` feature is enabled, the same structs and enums derive
//! `clap::Args`, `clap::Subcommand`, and `clap::ValueEnum` directly so `aos-cli`
//! needs no duplicate option mirrors.

use std::path::PathBuf;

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

/// Options for evaluating and auditing the maintenance inventory.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainInventoryArgs {
    /// Fail unless every emitted association satisfies the closed contract
    #[cfg_attr(feature = "clap", arg(long))]
    pub check: bool,
    /// Evaluate one explicit Nix target platform
    #[cfg_attr(
        feature = "clap",
        arg(long, visible_alias = "system", value_name = "PLATFORM")
    )]
    pub target: Option<String>,
}

/// Options for scanning direct upstream and advisory evidence.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainScanArgs {
    /// Use only sufficiently fresh cached observations
    #[cfg_attr(feature = "clap", arg(long))]
    pub offline: bool,
    /// Evaluate one explicit Nix target platform
    #[cfg_attr(
        feature = "clap",
        arg(long, visible_alias = "system", value_name = "PLATFORM")
    )]
    pub target: Option<String>,
    /// Environment variable holding an optional read-only GitHub discovery token
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Probe matching Repology project names when no explicit advisor exists
    #[cfg_attr(feature = "clap", arg(long))]
    pub repology_fallback: bool,
    /// Bound the number of uncached Repology fallback requests
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            default_value_t = 100,
            value_name = "COUNT",
            requires = "repology_fallback"
        )
    )]
    pub repology_limit: usize,
}

/// Options for filtering cached package-update discovery reports.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainReportArgs {
    /// Show only units with a selectable newer release
    #[cfg_attr(
        feature = "clap",
        arg(long, conflicts_with_all = ["unknown", "advisory", "vulnerable", "license_change"])
    )]
    pub outdated: bool,
    /// Show only units whose required upstream evidence is incomplete
    #[cfg_attr(
        feature = "clap",
        arg(long, conflicts_with_all = ["outdated", "advisory", "vulnerable", "license_change"])
    )]
    pub unknown: bool,
    /// Show units with any non-authoritative provider finding
    #[cfg_attr(
        feature = "clap",
        arg(long, conflicts_with_all = ["outdated", "unknown", "vulnerable", "license_change"])
    )]
    pub advisory: bool,
    /// Show units whose current version is reported vulnerable
    #[cfg_attr(
        feature = "clap",
        arg(long, conflicts_with_all = ["outdated", "unknown", "advisory", "license_change"])
    )]
    pub vulnerable: bool,
    /// Show units with a corroborated license-set difference
    #[cfg_attr(
        feature = "clap",
        arg(long, conflicts_with_all = ["outdated", "unknown", "advisory", "vulnerable"])
    )]
    pub license_change: bool,
    /// Restrict the report to one upstream family
    #[cfg_attr(feature = "clap", arg(long, value_name = "FAMILY"))]
    pub family: Option<String>,
}

/// Options for displaying concise maintenance status.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainStatusArgs {
    /// Exact or unambiguous local run identity
    pub run: Option<String>,
    /// Show only nonterminal runs
    #[cfg_attr(feature = "clap", arg(long))]
    pub active: bool,
}

/// Options for launching the interactive maintainer cockpit.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainUiArgs {
    /// Select one exact or unambiguous local run on entry
    pub run: Option<String>,
}

/// Options for creating an immutable update plan.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainPlanArgs {
    /// Exact update-unit identity
    #[cfg_attr(
        feature = "clap",
        arg(required_unless_present = "campaign", conflicts_with = "campaign")
    )]
    pub unit: Option<String>,
    /// Plan every update-ready unit in an explicit atomic cohort
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "COHORT", required_unless_present = "unit")
    )]
    pub campaign: Option<String>,
    /// Select an exact observed target for a one-component unit
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "VERSION",
            requires = "unit",
            conflicts_with = "campaign"
        )
    )]
    pub target: Option<String>,
    /// Select the exact observed identity for every component as NAME=IDENTITY
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "NAME=IDENTITY",
            conflicts_with_all = ["target", "campaign"],
            requires = "unit"
        )
    )]
    pub component: Vec<String>,
    /// Bypass `minimumAgeDays` stabilization for urgent security or CVE updates
    #[cfg_attr(feature = "clap", arg(long, requires = "reason"))]
    pub expedite: bool,
    /// Recorded security or CVE justification for `--expedite`
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "TEXT", requires = "expedite")
    )]
    pub reason: Option<String>,
}

/// Options for refreshing fixed-output hashes after a version edit.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainRefreshHashesArgs {
    /// Update unit whose package definition contains stale fixed-output hashes
    pub unit: String,
    /// Instantiate the package for one explicit Nix target platform
    #[cfg_attr(
        feature = "clap",
        arg(long, visible_alias = "system", value_name = "PLATFORM")
    )]
    pub target: Option<String>,
    /// Verify hashes without retaining refreshed values
    #[cfg_attr(feature = "clap", arg(long))]
    pub check: bool,
}

/// Durable stop boundary for `run` and `resume`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum MaintainRunUntil {
    /// Stop as soon as the isolated worktree is ready
    WorktreeReady,
    /// Stop after deterministic source and metadata materialization
    Materialized,
    /// Stop after deterministic materialization and policy validation
    PolicyValid,
    /// Stop after the quick gate plan completes
    QuickGated,
}

/// Options for executing an immutable plan in an isolated worktree.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainRunArgs {
    /// Update unit to plan and execute
    #[cfg_attr(
        feature = "clap",
        arg(required_unless_present_any = ["plan", "campaign"], conflicts_with_all = ["plan", "campaign"])
    )]
    pub unit: Option<String>,
    /// Plan and execute every update-ready unit in an explicit atomic cohort
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "COHORT", required_unless_present_any = ["unit", "plan"], conflicts_with_all = ["unit", "plan"])
    )]
    pub campaign: Option<String>,
    /// Execute one exact previously created immutable plan
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "PLAN", required_unless_present_any = ["unit", "campaign"])
    )]
    pub plan: Option<String>,
    /// Confirm the exact immutable plan digest before creating a worktree
    #[cfg_attr(feature = "clap", arg(long, value_name = "DIGEST"))]
    pub confirm_plan: Option<String>,
    /// Stop after reaching this durable boundary
    #[cfg_attr(
        feature = "clap",
        arg(long, value_enum, default_value_t = MaintainRunUntil::QuickGated)
    )]
    pub until: MaintainRunUntil,
    /// Use an explicit empty destination instead of the managed state path
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub worktree: Option<PathBuf>,
}

/// Options for resuming an existing maintenance run.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainResumeArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Stop after reaching this durable boundary
    #[cfg_attr(
        feature = "clap",
        arg(long, value_enum, default_value_t = MaintainRunUntil::QuickGated)
    )]
    pub until: MaintainRunUntil,
}

/// Options for inspecting a local run or immutable plan.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainInspectArgs {
    /// Exact or unambiguous local run identity
    #[cfg_attr(
        feature = "clap",
        arg(required_unless_present = "plan", conflicts_with = "plan")
    )]
    pub run: Option<String>,
    /// Inspect one exact immutable plan without executing it
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "PLAN", required_unless_present = "run")
    )]
    pub plan: Option<String>,
    /// Focus the latest retained failed gate set
    #[cfg_attr(
        feature = "clap",
        arg(long, conflicts_with_all = ["plan", "log", "log_file"])
    )]
    pub failure: bool,
    /// Print the bounded retained output for one gate
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "GATE", conflicts_with_all = ["plan", "failure", "log_file"])
    )]
    pub log: Option<String>,
    /// Print only the retained local path for one gate log
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "GATE", conflicts_with_all = ["plan", "failure", "log"])
    )]
    pub log_file: Option<String>,
}

/// Options for displaying a run's candidate patch or semantic diff.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainDiffArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Print only the semantic plan and changed-field view
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "patch"))]
    pub semantic: bool,
    /// Print only exact unified patch bytes to standard output
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "semantic"))]
    pub patch: bool,
}

/// Options naming a single maintenance run.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainRunIdentityArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
}

/// Options for publishing a final-gated branch and pull request.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainPublishPrArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Expected source branch head, or `absent` for first publication
    #[cfg_attr(feature = "clap", arg(long, value_name = "ABSENT_OR_COMMIT"))]
    pub expected_remote_head: String,
    /// Confirm the complete publication request digest shown by the preview
    #[cfg_attr(feature = "clap", arg(long, value_name = "DIGEST"))]
    pub confirm: Option<String>,
    /// Environment variable holding a GitHub API token for this invocation
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
}

/// Options for observing remote PR checks, reviews, and merge state.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainObservePrArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Required contributor-authorization check context (defaults to git config `aos.authorizationCheck` or `contributor-authorization`)
    #[cfg_attr(feature = "clap", arg(long, value_name = "NAME"))]
    pub authorization_check: Option<String>,
    /// Environment variable holding a least-privilege GitHub read token
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
}

/// Options for recording release identity handoff after a protected merge.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainHandoffArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Confirm handoff with the exact observed protected merge commit
    #[cfg_attr(feature = "clap", arg(long, value_name = "COMMIT"))]
    pub confirm: Option<String>,
}

/// Options for removing a terminal run's clean managed worktree.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainCleanArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Confirm removal by repeating the resolved run identity
    #[cfg_attr(feature = "clap", arg(long, value_name = "RUN"))]
    pub confirm: Option<String>,
}

/// Options for recording explicit maintainer acceptance of a candidate patch.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAcceptArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Confirm the exact candidate patch digest shown by the preview
    #[cfg_attr(feature = "clap", arg(long, value_name = "DIGEST"))]
    pub confirm: Option<String>,
    /// Adopt validated maintainer edits as a new candidate attempt
    #[cfg_attr(feature = "clap", arg(long))]
    pub adopt_worktree: bool,
}

/// Options for committing an accepted candidate.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainCommitArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Confirm commit creation by repeating the resolved run identity
    #[cfg_attr(feature = "clap", arg(long, value_name = "RUN"))]
    pub confirm: Option<String>,
}

/// Options for running or rerunning the quick or final gate plan.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainTestArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Run the attempt-bound quick gate set
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "final_gate"))]
    pub quick: bool,
    /// Run the exact-commit final gate set
    #[cfg_attr(feature = "clap", arg(long = "final", conflicts_with = "quick"))]
    pub final_gate: bool,
}

/// Repair agent execution mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum MaintainAgentMode {
    /// Do not invoke a model; return typed manual repair instructions
    None,
    /// Invoke one explicit local adapter inside the verified boundary
    Local,
}

/// Options for running or accepting a bounded local repair-agent proposal.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainRepairArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
    /// Select deterministic manual handoff or a confined local adapter
    #[cfg_attr(
        feature = "clap",
        arg(long, value_enum, default_value_t = MaintainAgentMode::None)
    )]
    pub agent: MaintainAgentMode,
    /// Absolute executable implementing the closed JSON stdin/stdout adapter
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "PATH",
            required_if_eq("agent", "local"),
            conflicts_with = "confirm"
        )
    )]
    pub adapter: Option<PathBuf>,
    /// Apply a retained proposal by confirming its exact patch digest
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "DIGEST", conflicts_with = "adapter")
    )]
    pub confirm: Option<String>,
}

/// Wrapper for advisory subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryArgs {
    /// Selected advisory subcommand.
    #[cfg_attr(feature = "clap", command(subcommand))]
    pub command: MaintainAdvisoryCommand,
}

/// Dependency advisory subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum MaintainAdvisoryCommand {
    /// Summarize advisory snapshot freshness, native inventory, exceptions, and cached findings
    Status(MaintainAdvisoryStatusArgs),
    /// Run live advisory freshness, exception, native-inventory, and gate verification
    Check(MaintainAdvisoryCheckArgs),
    /// Scan SBOM or native-inventory packages against offline reports or live OSV/GHSA databases
    Scan(MaintainAdvisoryScanArgs),
    /// Recompute native inventory versions and patch SHA-256 digests from repository files
    RefreshInventory(MaintainAdvisoryRefreshInventoryArgs),
    /// Validate or update advisory snapshot metadata in security/advisories/snapshot.json
    RefreshSnapshot(MaintainAdvisoryRefreshSnapshotArgs),
    /// Generate a canonical release advisory-disposition.json bound to a plan and SBOM
    GenerateDisposition(MaintainAdvisoryGenerateDispositionArgs),
    /// Verify an existing advisory-disposition.json offline against a plan and SBOM
    VerifyDisposition(MaintainAdvisoryVerifyDispositionArgs),
}

/// Options for `advisory status`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryStatusArgs {
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
}

/// Options for `advisory check`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryCheckArgs {
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
    /// Run offline checks only without invoking `nix-build -A checks.advisories`
    #[cfg_attr(feature = "clap", arg(long))]
    pub offline: bool,
}

/// Options for `advisory scan`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryScanArgs {
    /// Path to an SPDX JSON SBOM (defaults to security/advisories/native-inventory.json)
    #[cfg_attr(feature = "clap", arg(long, value_name = "SPDX_JSON"))]
    pub sbom: Option<PathBuf>,
    /// Query live OSV (and optional GHSA) advisory APIs
    #[cfg_attr(feature = "clap", arg(long))]
    pub live: bool,
    /// Override the OSV API base URL (default: <https://api.osv.dev>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "live",
            help = "Override the OSV API base URL (default: https://api.osv.dev)"
        )
    )]
    pub osv_url: Option<String>,
    /// Also query the GitHub Advisory Database in live mode
    #[cfg_attr(feature = "clap", arg(long, requires = "live"))]
    pub ghsa: bool,
    /// Override the GitHub Advisory API base URL (default: <https://api.github.com>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "ghsa",
            help = "Override the GitHub Advisory API base URL (default: https://api.github.com)"
        )
    )]
    pub ghsa_url: Option<String>,
    /// Environment variable holding an optional read-only GitHub token for `--ghsa`
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Evaluate an offline OSV JSON report alongside local advisory files
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub osv_report: Option<PathBuf>,
    /// Write an OSV-format JSON report consumable by `generate-disposition --osv-report`
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub output: Option<PathBuf>,
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
}

/// Options for `advisory refresh-inventory`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryRefreshInventoryArgs {
    /// Report native inventory drift and fail without modifying files
    #[cfg_attr(feature = "clap", arg(long))]
    pub check: bool,
}

/// Options for `advisory refresh-snapshot`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryRefreshSnapshotArgs {
    /// Target UTC calendar date for `generated_on` (YYYY-MM-DD; defaults to today)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
    /// Update `rustsec_revision` to this 40-character lowercase hex Git commit SHA
    #[cfg_attr(feature = "clap", arg(long, value_name = "COMMIT"))]
    pub rustsec_rev: Option<String>,
    /// Override `maximum_age_days` (1..=90)
    #[cfg_attr(feature = "clap", arg(long, value_name = "DAYS"))]
    pub maximum_age_days: Option<i64>,
    /// Validate snapshot metadata and drift without modifying snapshot.json
    #[cfg_attr(feature = "clap", arg(long))]
    pub check: bool,
}

/// Options for `advisory generate-disposition`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryGenerateDispositionArgs {
    /// Path to the canonical release plan JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "PLAN_JSON"))]
    pub plan: PathBuf,
    /// Path to the canonical SPDX release SBOM JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "SBOM_SPDX_JSON"))]
    pub sbom: PathBuf,
    /// Destination path for the canonical advisory-disposition.json
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub output: PathBuf,
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
    /// Optional external OSV scan report JSON to merge into the disposition
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub osv_report: Option<PathBuf>,
    /// Query live OSV advisories for SBOM packages before generating the disposition
    #[cfg_attr(feature = "clap", arg(long))]
    pub live: bool,
    /// Override the OSV API base URL for `--live` (default: <https://api.osv.dev>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "live",
            help = "Override the OSV API base URL for `--live` (default: https://api.osv.dev)"
        )
    )]
    pub osv_url: Option<String>,
    /// Also query the GitHub Advisory Database in `--live` mode
    #[cfg_attr(feature = "clap", arg(long, requires = "live"))]
    pub ghsa: bool,
    /// Override the GitHub Advisory API base URL (default: <https://api.github.com>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "ghsa",
            help = "Override the GitHub Advisory API base URL (default: https://api.github.com)"
        )
    )]
    pub ghsa_url: Option<String>,
    /// Environment variable holding an optional read-only GitHub token for `--ghsa`
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Allow writing a draft disposition even when unresolved advisories remain
    #[cfg_attr(feature = "clap", arg(long))]
    pub allow_unresolved: bool,
    /// Authority identifier recorded in the generated disposition
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "release-security-review", value_name = "ID")
    )]
    pub authority: String,
}

/// Options for `advisory verify-disposition`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryVerifyDispositionArgs {
    /// Path to the canonical release plan JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "PLAN_JSON"))]
    pub plan: PathBuf,
    /// Path to the canonical SPDX release SBOM JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "SBOM_SPDX_JSON"))]
    pub sbom: PathBuf,
    /// Path to the advisory-disposition.json to verify
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub disposition: PathBuf,
}

/// Minimum risk floor for recipe migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum MaintainMigrateRisk {
    /// Low-risk package
    Low,
    /// Standard-risk package
    Normal,
    /// High-risk package
    High,
    /// Security-critical package
    Critical,
}

/// Options for migrating legacy package recipes.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainMigrateArgs {
    /// Package attribute names or repository-relative `.nix` recipe paths
    #[cfg_attr(feature = "clap", arg(required = true, value_name = "TARGET"))]
    pub targets: Vec<String>,
    /// Write migrated recipe files atomically after verifying syntax round-trip
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "check"))]
    pub write: bool,
    /// Fail non-zero unless every target already uses `mkUpstream` or `mkGithubUpstream`
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "write"))]
    pub check: bool,
    /// Minimum risk floor written to the generated contract
    #[cfg_attr(feature = "clap", arg(long, value_enum, value_name = "RISK"))]
    pub risk: Option<MaintainMigrateRisk>,
    /// Explicit major or major.minor series line (for example `1` or `1.24`)
    #[cfg_attr(feature = "clap", arg(long, value_name = "SERIES"))]
    pub series: Option<String>,
    /// Explicit Repology advisory project name
    #[cfg_attr(feature = "clap", arg(long, value_name = "PROJECT"))]
    pub repology: Option<String>,
}

/// Top-level options for local package assessment subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessArgs {
    /// Selected assessment subcommand.
    #[cfg_attr(feature = "clap", command(subcommand))]
    pub command: MaintainAssessCommand,
}

/// Selected local package assessment subcommand.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
#[allow(clippy::large_enum_variant)]
pub enum MaintainAssessCommand {
    /// Evaluate update currency and vulnerability advisories across local packages
    Run(MaintainAssessRunArgs),
    /// Reproduce and verify an assessment offline from a portable evidence bundle
    Reproduce(MaintainAssessReproduceArgs),
    /// Show the latest locally retained package assessment summary
    Status(MaintainAssessStatusArgs),
}

/// Options for running a local package assessment.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessRunArgs {
    /// Restrict assessment to one or more explicit update unit IDs
    #[cfg_attr(feature = "clap", arg(long = "unit", value_name = "UNIT"))]
    pub units: Vec<String>,
    /// Comma-separated profiles to evaluate: updates, vulnerabilities, or all
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "all", value_name = "PROFILES")
    )]
    pub profile: String,
    /// Comma-separated automation gate conditions returning exit code 20: updates, vulnerabilities, coverage
    #[cfg_attr(feature = "clap", arg(long, value_name = "CONDITIONS"))]
    pub fail_on: Option<String>,
    /// Minimum severity matched by `--fail-on vulnerabilities` (low, medium, high, critical)
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "low", value_name = "SEVERITY")
    )]
    pub min_severity: String,
    /// Evaluate without network requests; missing observations stay explicitly unassessed
    #[cfg_attr(feature = "clap", arg(long))]
    pub offline: bool,
    /// Freshness window in seconds before cached observations become stale
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value_t = 86_400, value_name = "SECONDS")
    )]
    pub freshness_seconds: u64,
    /// Evaluate one explicit Nix target platform
    #[cfg_attr(
        feature = "clap",
        arg(long, visible_alias = "system", value_name = "PLATFORM")
    )]
    pub target: Option<String>,
    /// Environment variable holding an optional read-only GitHub token
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Override OSV API base URL
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "https://api.osv.dev", value_name = "URL")
    )]
    pub osv_url: String,
    /// Override NVD CVE API v2 base URL
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            default_value = "https://services.nvd.nist.gov/rest/json/cves/2.0",
            value_name = "URL"
        )
    )]
    pub nvd_url: String,
    /// Override CISA KEV catalog URL
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            default_value = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            value_name = "URL"
        )
    )]
    pub kev_url: String,
    /// Write a self-contained offline evidence bundle to this path
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub export_bundle: Option<PathBuf>,
    /// Write a portable update handoff intent document to this path
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub export_intent: Option<PathBuf>,
}

/// Options for reproducing a saved assessment bundle offline.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessReproduceArgs {
    /// Path to an `aos.assessment-bundle/v1` JSON file
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub bundle: PathBuf,
    /// Comma-separated automation gate conditions returning exit code 20
    #[cfg_attr(feature = "clap", arg(long, value_name = "CONDITIONS"))]
    pub fail_on: Option<String>,
    /// Minimum severity matched by `--fail-on vulnerabilities`
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "low", value_name = "SEVERITY")
    )]
    pub min_severity: String,
}

/// Options for viewing the latest retained local assessment summary.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessStatusArgs {
    /// Restrict output to one or more explicit update unit IDs
    #[cfg_attr(feature = "clap", arg(long = "unit", value_name = "UNIT"))]
    pub units: Vec<String>,
}
