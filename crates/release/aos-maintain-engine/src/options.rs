//! Typed Rust command and invocation options for package maintenance workflows.
//!
//! Decouples `aos-maintain-engine` from CLI argument parsing (`clap`) so
//! library callers, tests, and thin CLI adapters all construct explicit typed
//! requests.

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
pub struct MaintainArgs {
    /// Selected maintenance subcommand, or `None` for the cached inbox home view.
    pub command: Option<MaintainCommand>,
    /// Stream typed events and one terminal result as JSON Lines.
    pub jsonl: bool,
    /// Use stable ASCII output ordered for assistive technology.
    pub screen_reader: bool,
    /// Override the repository-bound durable maintenance state root.
    pub state_dir: Option<PathBuf>,
    /// Branch namespace prefix for managed update branches.
    pub branch_prefix: Option<String>,
}

/// Selected maintenance subcommand.
#[derive(Clone, Debug)]
pub enum MaintainCommand {
    /// Evaluate and validate the repository-bound maintenance inventory.
    Inventory(MaintainInventoryArgs),
    /// Refresh bounded direct-upstream and advisory evidence.
    Scan(MaintainScanArgs),
    /// Report cached package-update discovery as a maintainer inbox.
    Report(MaintainReportArgs),
    /// Show concise cached maintenance and active-run state.
    Status(MaintainStatusArgs),
    /// Open the read-only interactive maintainer cockpit.
    Ui(MaintainUiArgs),
    /// Create an immutable update plan without modifying repository source.
    Plan(MaintainPlanArgs),
    /// Refresh fixed-output hashes after editing one package version.
    RefreshHashes(MaintainRefreshHashesArgs),
    /// Execute an immutable plan in a managed isolated worktree.
    Run(MaintainRunArgs),
    /// Resume a durable run from its last verified boundary.
    Resume(MaintainResumeArgs),
    /// Inspect a durable run or immutable plan in detail.
    Inspect(MaintainInspectArgs),
    /// Print the exact retained candidate patch for a run.
    Diff(MaintainDiffArgs),
    /// Mark a run abandoned while retaining its evidence and worktree.
    Abandon(MaintainRunIdentityArgs),
    /// Remove a terminal run's clean managed worktree after exact confirmation.
    Clean(MaintainCleanArgs),
    /// Record explicit maintainer acceptance of the exact quick-gated patch.
    Accept(MaintainAcceptArgs),
    /// Commit an accepted candidate with maintainer Git identity and policy.
    Commit(MaintainCommitArgs),
    /// Run or rerun the immutable quick or final gate plan.
    Test(MaintainTestArgs),
    /// Run or accept one bounded local repair-agent proposal.
    Repair(MaintainRepairArgs),
    /// Verify a final-gated candidate and render its pull-request text offline.
    PreparePr(MaintainRunIdentityArgs),
    /// Publish only the exact final-gated branch and matching pull request.
    PublishPr(MaintainPublishPrArgs),
    /// Refresh exact-head pull-request checks, reviews, and merge state.
    ObservePr(MaintainObservePrArgs),
    /// Record the observed protected merge as ready for release consumption.
    Handoff(MaintainHandoffArgs),
    /// Inspect and verify dependency advisories, native inventory, and release dispositions.
    Advisory(Box<MaintainAdvisoryArgs>),
    /// Evaluate update currency and vulnerability advisories across local packages.
    Assess(MaintainAssessArgs),
    /// Migrate legacy package recipes to `mkUpstream` or `mkGithubUpstream`.
    Migrate(MaintainMigrateArgs),
}

/// Options for evaluating and auditing the maintenance inventory.
#[derive(Clone, Debug, Default)]
pub struct MaintainInventoryArgs {
    /// Fail unless every emitted association satisfies the closed contract.
    pub check: bool,
    /// Optional explicit Nix target platform.
    pub target: Option<String>,
}

/// Options for scanning direct upstream and advisory evidence.
#[derive(Clone, Debug)]
pub struct MaintainScanArgs {
    /// Use only sufficiently fresh cached observations.
    pub offline: bool,
    /// Optional explicit Nix target platform.
    pub target: Option<String>,
    /// Environment variable holding an optional read-only GitHub discovery token.
    pub token_env: String,
    /// Probe matching Repology project names when no explicit advisor exists.
    pub repology_fallback: bool,
    /// Bound the number of uncached Repology fallback requests.
    pub repology_limit: usize,
}

/// Options for filtering cached package-update discovery reports.
#[derive(Clone, Debug, Default)]
pub struct MaintainReportArgs {
    /// Show only units with a selectable newer release.
    pub outdated: bool,
    /// Show only units whose required upstream evidence is incomplete.
    pub unknown: bool,
    /// Show units with any non-authoritative provider finding.
    pub advisory: bool,
    /// Show units whose current version is reported vulnerable.
    pub vulnerable: bool,
    /// Show units with a corroborated license-set difference.
    pub license_change: bool,
    /// Restrict the report to one upstream family.
    pub family: Option<String>,
}

/// Options for displaying concise maintenance status.
#[derive(Clone, Debug, Default)]
pub struct MaintainStatusArgs {
    /// Optional exact or unambiguous local run identity.
    pub run: Option<String>,
    /// Show only nonterminal runs.
    pub active: bool,
}

/// Options for launching the interactive maintainer cockpit.
#[derive(Clone, Debug, Default)]
pub struct MaintainUiArgs {
    /// Optional run identity selected on entry.
    pub run: Option<String>,
}

/// Options for creating an immutable update plan.
#[derive(Clone, Debug, Default)]
pub struct MaintainPlanArgs {
    /// Exact update-unit identity.
    pub unit: Option<String>,
    /// Plan every update-ready unit in an explicit atomic cohort.
    pub campaign: Option<String>,
    /// Select an exact observed target for a one-component unit.
    pub target: Option<String>,
    /// Select exact observed identities as `NAME=IDENTITY`.
    pub component: Vec<String>,
    /// Bypass `minimumAgeDays` stabilization for urgent security updates.
    pub expedite: bool,
    /// Recorded justification for `expedite`.
    pub reason: Option<String>,
}

/// Options for refreshing fixed-output hashes after a version edit.
#[derive(Clone, Debug)]
pub struct MaintainRefreshHashesArgs {
    /// Update unit identity.
    pub unit: String,
    /// Optional explicit Nix target platform.
    pub target: Option<String>,
    /// Verify hashes without retaining refreshed values.
    pub check: bool,
}

/// Durable stop boundary for `run` and `resume`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintainRunUntil {
    /// Stop as soon as the isolated worktree is ready.
    WorktreeReady,
    /// Stop after deterministic source and metadata materialization.
    Materialized,
    /// Stop after deterministic materialization and policy validation.
    PolicyValid,
    /// Stop after the quick gate plan completes.
    QuickGated,
}

/// Options for executing an immutable plan in an isolated worktree.
#[derive(Clone, Debug)]
pub struct MaintainRunArgs {
    /// Optional update unit to plan and execute.
    pub unit: Option<String>,
    /// Optional atomic cohort campaign to plan and execute.
    pub campaign: Option<String>,
    /// Optional previously created immutable plan identity.
    pub plan: Option<String>,
    /// Optional exact immutable plan digest confirmation.
    pub confirm_plan: Option<String>,
    /// Stop boundary.
    pub until: MaintainRunUntil,
    /// Optional explicit empty worktree destination path.
    pub worktree: Option<PathBuf>,
}

/// Options for resuming an existing maintenance run.
#[derive(Clone, Debug)]
pub struct MaintainResumeArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Stop boundary.
    pub until: MaintainRunUntil,
}

/// Options for inspecting a local run or immutable plan.
#[derive(Clone, Debug, Default)]
pub struct MaintainInspectArgs {
    /// Exact or unambiguous local run identity.
    pub run: Option<String>,
    /// Immutable plan identity.
    pub plan: Option<String>,
    /// Focus the latest retained failed gate set.
    pub failure: bool,
    /// Print bounded retained output for one gate.
    pub log: Option<String>,
    /// Print only the retained local path for one gate log.
    pub log_file: Option<String>,
}

/// Options for displaying a run's candidate patch or semantic diff.
#[derive(Clone, Debug)]
pub struct MaintainDiffArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Print only the semantic plan and changed-field view.
    pub semantic: bool,
    /// Print only exact unified patch bytes.
    pub patch: bool,
}

/// Options naming a single maintenance run.
#[derive(Clone, Debug)]
pub struct MaintainRunIdentityArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
}

/// Options for publishing a final-gated branch and pull request.
#[derive(Clone, Debug)]
pub struct MaintainPublishPrArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Expected source branch head, or `"absent"` for first publication.
    pub expected_remote_head: String,
    /// Optional confirmation of the complete publication request digest.
    pub confirm: Option<String>,
    /// Environment variable holding a GitHub API token.
    pub token_env: String,
}

/// Options for observing remote PR checks, reviews, and merge state.
#[derive(Clone, Debug)]
pub struct MaintainObservePrArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Optional required contributor-authorization check context.
    pub authorization_check: Option<String>,
    /// Environment variable holding a least-privilege GitHub read token.
    pub token_env: String,
}

/// Options for recording release identity handoff after a protected merge.
#[derive(Clone, Debug)]
pub struct MaintainHandoffArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Optional exact observed protected merge commit confirmation.
    pub confirm: Option<String>,
}

/// Options for removing a terminal run's clean managed worktree.
#[derive(Clone, Debug)]
pub struct MaintainCleanArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Optional exact run identity confirmation.
    pub confirm: Option<String>,
}

/// Options for recording explicit maintainer acceptance of a candidate patch.
#[derive(Clone, Debug)]
pub struct MaintainAcceptArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Optional candidate patch digest confirmation.
    pub confirm: Option<String>,
    /// Adopt validated maintainer edits as a new candidate attempt.
    pub adopt_worktree: bool,
}

/// Options for committing an accepted candidate.
#[derive(Clone, Debug)]
pub struct MaintainCommitArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Optional exact run identity confirmation.
    pub confirm: Option<String>,
}

/// Options for running or rerunning the quick or final gate plan.
#[derive(Clone, Debug)]
pub struct MaintainTestArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Run the attempt-bound quick gate set.
    pub quick: bool,
    /// Run the exact-commit final gate set.
    pub final_gate: bool,
}

/// Repair agent execution mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintainAgentMode {
    /// Do not invoke a model; return typed manual repair instructions.
    None,
    /// Invoke one explicit local adapter inside the verified boundary.
    Local,
}

/// Options for running or accepting a bounded local repair-agent proposal.
#[derive(Clone, Debug)]
pub struct MaintainRepairArgs {
    /// Exact or unambiguous local run identity.
    pub run: String,
    /// Repair agent execution mode.
    pub agent: MaintainAgentMode,
    /// Optional absolute executable implementing the closed JSON adapter.
    pub adapter: Option<PathBuf>,
    /// Optional patch digest confirmation to apply a retained proposal.
    pub confirm: Option<String>,
}

/// Wrapper for advisory subcommands.
#[derive(Clone, Debug)]
pub struct MaintainAdvisoryArgs {
    /// Selected advisory subcommand.
    pub command: MaintainAdvisoryCommand,
}

/// Dependency advisory subcommands.
#[derive(Clone, Debug)]
pub enum MaintainAdvisoryCommand {
    /// Summarize advisory snapshot freshness, native inventory, and exceptions.
    Status(MaintainAdvisoryStatusArgs),
    /// Run advisory freshness, exception, native-inventory, and gate verification.
    Check(MaintainAdvisoryCheckArgs),
    /// Scan SBOM or native-inventory packages against offline or live advisory DBs.
    Scan(MaintainAdvisoryScanArgs),
    /// Recompute native inventory versions and patch digests from repository files.
    RefreshInventory(MaintainAdvisoryRefreshInventoryArgs),
    /// Validate or update advisory snapshot metadata.
    RefreshSnapshot(MaintainAdvisoryRefreshSnapshotArgs),
    /// Generate a canonical release `advisory-disposition.json`.
    GenerateDisposition(MaintainAdvisoryGenerateDispositionArgs),
    /// Verify an existing `advisory-disposition.json` offline.
    VerifyDisposition(MaintainAdvisoryVerifyDispositionArgs),
}

/// Options for `advisory status`.
#[derive(Clone, Debug, Default)]
pub struct MaintainAdvisoryStatusArgs {
    /// Optional UTC calendar date override (`YYYY-MM-DD`).
    pub today: Option<String>,
}

/// Options for `advisory check`.
#[derive(Clone, Debug, Default)]
pub struct MaintainAdvisoryCheckArgs {
    /// Optional UTC calendar date override (`YYYY-MM-DD`).
    pub today: Option<String>,
    /// Run offline checks only without invoking `nix-build -A checks.advisories`.
    pub offline: bool,
}

/// Options for `advisory scan`.
#[derive(Clone, Debug)]
pub struct MaintainAdvisoryScanArgs {
    /// Optional SPDX JSON SBOM path.
    pub sbom: Option<PathBuf>,
    /// Query live OSV (and optional GHSA) advisory APIs.
    pub live: bool,
    /// Optional OSV API base URL override.
    pub osv_url: Option<String>,
    /// Also query the GitHub Advisory Database in live mode.
    pub ghsa: bool,
    /// Optional GitHub Advisory API base URL override.
    pub ghsa_url: Option<String>,
    /// Environment variable holding an optional read-only GitHub token.
    pub token_env: String,
    /// Optional offline OSV JSON report path.
    pub osv_report: Option<PathBuf>,
    /// Optional output OSV JSON report path.
    pub output: Option<PathBuf>,
    /// Optional UTC calendar date override (`YYYY-MM-DD`).
    pub today: Option<String>,
}

/// Options for `advisory refresh-inventory`.
#[derive(Clone, Debug, Default)]
pub struct MaintainAdvisoryRefreshInventoryArgs {
    /// Report drift and fail without modifying files.
    pub check: bool,
}

/// Options for `advisory refresh-snapshot`.
#[derive(Clone, Debug, Default)]
pub struct MaintainAdvisoryRefreshSnapshotArgs {
    /// Optional UTC calendar date override (`YYYY-MM-DD`).
    pub today: Option<String>,
    /// Optional 40-character lowercase hex RustSec revision override.
    pub rustsec_rev: Option<String>,
    /// Optional `maximum_age_days` override (`1..=90`).
    pub maximum_age_days: Option<i64>,
    /// Validate without modifying `snapshot.json`.
    pub check: bool,
}

/// Options for `advisory generate-disposition`.
#[derive(Clone, Debug)]
pub struct MaintainAdvisoryGenerateDispositionArgs {
    /// Canonical release plan JSON path.
    pub plan: PathBuf,
    /// Canonical SPDX release SBOM JSON path.
    pub sbom: PathBuf,
    /// Destination path for `advisory-disposition.json`.
    pub output: PathBuf,
    /// Optional UTC calendar date override (`YYYY-MM-DD`).
    pub today: Option<String>,
    /// Optional external OSV scan report JSON path.
    pub osv_report: Option<PathBuf>,
    /// Query live OSV advisories before generating the disposition.
    pub live: bool,
    /// Optional OSV API base URL override.
    pub osv_url: Option<String>,
    /// Also query the GitHub Advisory Database in live mode.
    pub ghsa: bool,
    /// Optional GitHub Advisory API base URL override.
    pub ghsa_url: Option<String>,
    /// Environment variable holding an optional read-only GitHub token.
    pub token_env: String,
    /// Allow writing a draft disposition even when unresolved advisories remain.
    pub allow_unresolved: bool,
    /// Authority identifier recorded in the generated disposition.
    pub authority: String,
}

/// Options for `advisory verify-disposition`.
#[derive(Clone, Debug)]
pub struct MaintainAdvisoryVerifyDispositionArgs {
    /// Canonical release plan JSON path.
    pub plan: PathBuf,
    /// Canonical SPDX release SBOM JSON path.
    pub sbom: PathBuf,
    /// Path to `advisory-disposition.json` to verify.
    pub disposition: PathBuf,
}

/// Minimum risk floor for recipe migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintainMigrateRisk {
    /// Low-risk package.
    Low,
    /// Standard-risk package.
    Normal,
    /// High-risk package.
    High,
    /// Security-critical package.
    Critical,
}

/// Options for migrating legacy package recipes.
#[derive(Clone, Debug)]
pub struct MaintainMigrateArgs {
    /// Package attribute names or repository-relative `.nix` recipe paths.
    pub targets: Vec<String>,
    /// Write migrated recipe files atomically after verifying syntax round-trip.
    pub write: bool,
    /// Fail non-zero unless every target already uses `mkUpstream` or `mkGithubUpstream`.
    pub check: bool,
    /// Optional minimum risk floor.
    pub risk: Option<MaintainMigrateRisk>,
    /// Optional explicit major or major.minor series line.
    pub series: Option<String>,
    /// Optional explicit Repology advisory project name.
    pub repology: Option<String>,
}

/// Top-level options for local package assessment subcommands.
#[derive(Clone, Debug)]
pub struct MaintainAssessArgs {
    /// Selected assessment subcommand.
    pub command: MaintainAssessCommand,
}

/// Selected local package assessment subcommand.
#[derive(Clone, Debug)]
pub enum MaintainAssessCommand {
    /// Evaluate update currency and vulnerability advisories across local packages.
    Run(MaintainAssessRunArgs),
    /// Reproduce and verify an assessment offline from a portable evidence bundle.
    Reproduce(MaintainAssessReproduceArgs),
    /// Show the latest locally retained package assessment summary.
    Status(MaintainAssessStatusArgs),
}

/// Options for running a local package assessment.
#[derive(Clone, Debug)]
pub struct MaintainAssessRunArgs {
    /// Restrict assessment to one or more explicit update unit IDs.
    pub units: Vec<String>,
    /// Comma-separated profiles to evaluate: `updates`, `vulnerabilities`, or `all`.
    pub profile: String,
    /// Comma-separated automation gate conditions returning exit code 20.
    pub fail_on: Option<String>,
    /// Minimum severity matched by `--fail-on vulnerabilities`.
    pub min_severity: String,
    /// Evaluate without network requests; missing observations stay explicitly unassessed.
    pub offline: bool,
    /// Freshness window in seconds before cached observations become stale.
    pub freshness_seconds: u64,
    /// Evaluate one explicit Nix target platform.
    pub target: Option<String>,
    /// Environment variable holding an optional read-only GitHub token.
    pub token_env: String,
    /// Override OSV API base URL.
    pub osv_url: String,
    /// Override NVD CVE API v2 base URL.
    pub nvd_url: String,
    /// Override CISA KEV catalog URL.
    pub kev_url: String,
    /// Write a self-contained offline evidence bundle to this path.
    pub export_bundle: Option<PathBuf>,
    /// Write a portable update handoff intent document to this path.
    pub export_intent: Option<PathBuf>,
}

/// Options for reproducing a saved assessment bundle offline.
#[derive(Clone, Debug)]
pub struct MaintainAssessReproduceArgs {
    /// Path to an `aos.assessment-bundle/v1` JSON file.
    pub bundle: PathBuf,
    /// Comma-separated automation gate conditions returning exit code 20.
    pub fail_on: Option<String>,
    /// Minimum severity matched by `--fail-on vulnerabilities`.
    pub min_severity: String,
}

/// Options for viewing the latest retained local assessment summary.
#[derive(Clone, Debug)]
pub struct MaintainAssessStatusArgs {
    /// Restrict output to one or more explicit update unit IDs.
    pub units: Vec<String>,
}
