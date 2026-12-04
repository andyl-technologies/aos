//! Command-line contract for local package-maintenance automation.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

#[derive(Args)]
pub struct MaintainArgs {
    #[command(subcommand)]
    pub command: Option<MaintainCommand>,

    /// Stream typed events and one terminal result as JSON Lines
    #[arg(long)]
    pub jsonl: bool,

    /// Use stable ASCII output ordered for assistive technology
    #[arg(long)]
    pub screen_reader: bool,

    /// Override the repository-bound durable maintenance state root
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,

    /// Branch namespace prefix for managed update branches (e.g. `alice/`)
    #[arg(long, env = "AOS_BRANCH_PREFIX", value_name = "PREFIX", global = true)]
    pub branch_prefix: Option<String>,
}

#[derive(Subcommand)]
pub enum MaintainCommand {
    /// Plan, build, verify, and publish canonical AOS releases
    Release {
        #[command(subcommand)]
        command: Box<super::ReleaseCommand>,
    },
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

#[derive(Args)]
pub struct MaintainInventoryArgs {
    /// Fail unless every emitted association satisfies the closed contract
    #[arg(long)]
    pub check: bool,

    /// Evaluate one explicit Nix target platform
    #[arg(long, visible_alias = "system", value_name = "PLATFORM")]
    pub target: Option<String>,
}

#[derive(Args)]
pub struct MaintainScanArgs {
    /// Use only sufficiently fresh cached observations
    #[arg(long)]
    pub offline: bool,

    /// Evaluate one explicit Nix target platform
    #[arg(long, visible_alias = "system", value_name = "PLATFORM")]
    pub target: Option<String>,

    /// Environment variable holding an optional read-only GitHub discovery token
    #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
    pub token_env: String,

    /// Probe matching Repology project names when no explicit advisor exists
    #[arg(long)]
    pub repology_fallback: bool,

    /// Bound the number of uncached Repology fallback requests
    #[arg(
        long,
        default_value_t = 100,
        value_name = "COUNT",
        requires = "repology_fallback"
    )]
    pub repology_limit: usize,
}

#[derive(Args)]
pub struct MaintainReportArgs {
    /// Show only units with a selectable newer release
    #[arg(long, conflicts_with_all = ["unknown", "advisory", "vulnerable", "license_change"])]
    pub outdated: bool,

    /// Show only units whose required upstream evidence is incomplete
    #[arg(long, conflicts_with_all = ["outdated", "advisory", "vulnerable", "license_change"])]
    pub unknown: bool,

    /// Show units with any non-authoritative provider finding
    #[arg(long, conflicts_with_all = ["outdated", "unknown", "vulnerable", "license_change"])]
    pub advisory: bool,

    /// Show units whose current version is reported vulnerable
    #[arg(long, conflicts_with_all = ["outdated", "unknown", "advisory", "license_change"])]
    pub vulnerable: bool,

    /// Show units with a corroborated license-set difference
    #[arg(long, conflicts_with_all = ["outdated", "unknown", "advisory", "vulnerable"])]
    pub license_change: bool,

    /// Restrict the report to one upstream family
    #[arg(long, value_name = "FAMILY")]
    pub family: Option<String>,
}

#[derive(Args)]
pub struct MaintainStatusArgs {
    /// Exact or unambiguous local run identity
    pub run: Option<String>,

    /// Show only nonterminal runs
    #[arg(long)]
    pub active: bool,
}

#[derive(Args)]
pub struct MaintainUiArgs {
    /// Select one exact or unambiguous local run on entry
    pub run: Option<String>,
}

#[derive(Args)]
pub struct MaintainPlanArgs {
    /// Exact update-unit identity
    #[arg(required_unless_present = "campaign", conflicts_with = "campaign")]
    pub unit: Option<String>,

    /// Plan every update-ready unit in an explicit atomic cohort
    #[arg(long, value_name = "COHORT", required_unless_present = "unit")]
    pub campaign: Option<String>,

    /// Select an exact observed target for a one-component unit
    #[arg(
        long,
        value_name = "VERSION",
        requires = "unit",
        conflicts_with = "campaign"
    )]
    pub target: Option<String>,

    /// Select the exact observed identity for every component as NAME=IDENTITY
    #[arg(
        long,
        value_name = "NAME=IDENTITY",
        conflicts_with_all = ["target", "campaign"],
        requires = "unit"
    )]
    pub component: Vec<String>,

    /// Bypass `minimumAgeDays` stabilization for urgent security or CVE updates
    #[arg(long, requires = "reason")]
    pub expedite: bool,

    /// Recorded security or CVE justification for `--expedite`
    #[arg(long, value_name = "TEXT", requires = "expedite")]
    pub reason: Option<String>,
}

#[derive(Args)]
pub struct MaintainRefreshHashesArgs {
    /// Update unit whose package definition contains stale fixed-output hashes
    pub unit: String,

    /// Instantiate the package for one explicit Nix target platform
    #[arg(long, visible_alias = "system", value_name = "PLATFORM")]
    pub target: Option<String>,

    /// Verify hashes without retaining refreshed values
    #[arg(long)]
    pub check: bool,
}

#[derive(Args)]
pub struct MaintainRunArgs {
    /// Update unit to plan and execute
    #[arg(required_unless_present_any = ["plan", "campaign"], conflicts_with_all = ["plan", "campaign"])]
    pub unit: Option<String>,

    /// Plan and execute every update-ready unit in an explicit atomic cohort
    #[arg(long, value_name = "COHORT", required_unless_present_any = ["unit", "plan"], conflicts_with_all = ["unit", "plan"])]
    pub campaign: Option<String>,

    /// Execute one exact previously created immutable plan
    #[arg(long, value_name = "PLAN", required_unless_present_any = ["unit", "campaign"])]
    pub plan: Option<String>,

    /// Confirm the exact immutable plan digest before creating a worktree
    #[arg(long, value_name = "DIGEST")]
    pub confirm_plan: Option<String>,

    /// Stop after reaching this durable boundary
    #[arg(long, value_enum, default_value_t = MaintainRunUntil::QuickGated)]
    pub until: MaintainRunUntil,

    /// Use an explicit empty destination instead of the managed state path
    #[arg(long, value_name = "PATH")]
    pub worktree: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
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

#[derive(Args)]
pub struct MaintainResumeArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Stop after reaching this durable boundary
    #[arg(long, value_enum, default_value_t = MaintainRunUntil::QuickGated)]
    pub until: MaintainRunUntil,
}

#[derive(Args)]
pub struct MaintainInspectArgs {
    /// Exact or unambiguous local run identity
    #[arg(required_unless_present = "plan", conflicts_with = "plan")]
    pub run: Option<String>,

    /// Inspect one exact immutable plan without executing it
    #[arg(long, value_name = "PLAN", required_unless_present = "run")]
    pub plan: Option<String>,

    /// Focus the latest retained failed gate set
    #[arg(long, conflicts_with_all = ["plan", "log", "log_file"])]
    pub failure: bool,

    /// Print the bounded retained output for one gate
    #[arg(long, value_name = "GATE", conflicts_with_all = ["plan", "failure", "log_file"])]
    pub log: Option<String>,

    /// Print only the retained local path for one gate log
    #[arg(long, value_name = "GATE", conflicts_with_all = ["plan", "failure", "log"])]
    pub log_file: Option<String>,
}

#[derive(Args)]
pub struct MaintainDiffArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Print only the semantic plan and changed-field view
    #[arg(long, conflicts_with = "patch")]
    pub semantic: bool,

    /// Print only exact unified patch bytes to standard output
    #[arg(long, conflicts_with = "semantic")]
    pub patch: bool,
}

#[derive(Args)]
pub struct MaintainRunIdentityArgs {
    /// Exact or unambiguous local run identity
    pub run: String,
}

#[derive(Args)]
pub struct MaintainPublishPrArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Expected source branch head, or `absent` for first publication
    #[arg(long, value_name = "ABSENT_OR_COMMIT")]
    pub expected_remote_head: String,

    /// Confirm the complete publication request digest shown by the preview
    #[arg(long, value_name = "DIGEST")]
    pub confirm: Option<String>,

    /// Environment variable holding a GitHub API token for this invocation
    #[arg(long, default_value = "AOS_GITHUB_TOKEN", value_name = "NAME")]
    pub token_env: String,
}

#[derive(Args)]
pub struct MaintainObservePrArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Required contributor-authorization check context (defaults to git config `aos.authorizationCheck` or `contributor-authorization`)
    #[arg(long, value_name = "NAME")]
    pub authorization_check: Option<String>,

    /// Environment variable holding a least-privilege GitHub read token
    #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
    pub token_env: String,
}

#[derive(Args)]
pub struct MaintainHandoffArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Confirm handoff with the exact observed protected merge commit
    #[arg(long, value_name = "COMMIT")]
    pub confirm: Option<String>,
}

#[derive(Args)]
pub struct MaintainCleanArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Confirm removal by repeating the resolved run identity
    #[arg(long, value_name = "RUN")]
    pub confirm: Option<String>,
}

#[derive(Args)]
pub struct MaintainAcceptArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Confirm the exact candidate patch digest shown by the preview
    #[arg(long, value_name = "DIGEST")]
    pub confirm: Option<String>,

    /// Adopt validated maintainer edits as a new candidate attempt
    #[arg(long)]
    pub adopt_worktree: bool,
}

#[derive(Args)]
pub struct MaintainCommitArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Confirm commit creation by repeating the resolved run identity
    #[arg(long, value_name = "RUN")]
    pub confirm: Option<String>,
}

#[derive(Args)]
pub struct MaintainTestArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Run the attempt-bound quick gate set
    #[arg(long, conflicts_with = "final_gate")]
    pub quick: bool,

    /// Run the exact-commit final gate set
    #[arg(long = "final", conflicts_with = "quick")]
    pub final_gate: bool,
}

#[derive(Args)]
pub struct MaintainRepairArgs {
    /// Exact or unambiguous local run identity
    pub run: String,

    /// Select deterministic manual handoff or a confined local adapter
    #[arg(long, value_enum, default_value_t = MaintainAgentMode::None)]
    pub agent: MaintainAgentMode,

    /// Absolute executable implementing the closed JSON stdin/stdout adapter
    #[arg(
        long,
        value_name = "PATH",
        required_if_eq("agent", "local"),
        conflicts_with = "confirm"
    )]
    pub adapter: Option<PathBuf>,

    /// Apply a retained proposal by confirming its exact patch digest
    #[arg(long, value_name = "DIGEST", conflicts_with = "adapter")]
    pub confirm: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum MaintainAgentMode {
    /// Do not invoke a model; return typed manual repair instructions
    None,
    /// Invoke one explicit local adapter inside the verified boundary
    Local,
}

#[derive(Args)]
pub struct MaintainAdvisoryArgs {
    #[command(subcommand)]
    pub command: MaintainAdvisoryCommand,
}

#[derive(Subcommand)]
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

#[derive(Args)]
pub struct MaintainAdvisoryStatusArgs {
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub today: Option<String>,
}

#[derive(Args)]
pub struct MaintainAdvisoryCheckArgs {
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub today: Option<String>,

    /// Run offline checks only without invoking `nix-build -A checks.advisories`
    #[arg(long)]
    pub offline: bool,
}

#[derive(Args)]
pub struct MaintainAdvisoryScanArgs {
    /// Path to an SPDX JSON SBOM (defaults to security/advisories/native-inventory.json)
    #[arg(long, value_name = "SPDX_JSON")]
    pub sbom: Option<PathBuf>,

    /// Query live OSV (and optional GHSA) advisory APIs
    #[arg(long)]
    pub live: bool,

    /// Override the OSV API base URL (default: https://api.osv.dev)
    #[arg(long, value_name = "URL", requires = "live")]
    pub osv_url: Option<String>,

    /// Also query the GitHub Advisory Database in live mode
    #[arg(long, requires = "live")]
    pub ghsa: bool,

    /// Override the GitHub Advisory API base URL (default: https://api.github.com)
    #[arg(long, value_name = "URL", requires = "ghsa")]
    pub ghsa_url: Option<String>,

    /// Environment variable holding an optional read-only GitHub token for `--ghsa`
    #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
    pub token_env: String,

    /// Evaluate an offline OSV JSON report alongside local advisory files
    #[arg(long, value_name = "PATH")]
    pub osv_report: Option<PathBuf>,

    /// Write an OSV-format JSON report consumable by `generate-disposition --osv-report`
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub today: Option<String>,
}

#[derive(Args)]
pub struct MaintainAdvisoryRefreshInventoryArgs {
    /// Report native inventory drift and fail without modifying files
    #[arg(long)]
    pub check: bool,
}

#[derive(Args)]
pub struct MaintainAdvisoryRefreshSnapshotArgs {
    /// Target UTC calendar date for `generated_on` (YYYY-MM-DD; defaults to today)
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub today: Option<String>,

    /// Update `rustsec_revision` to this 40-character lowercase hex Git commit SHA
    #[arg(long, value_name = "COMMIT")]
    pub rustsec_rev: Option<String>,

    /// Override `maximum_age_days` (1..=90)
    #[arg(long, value_name = "DAYS")]
    pub maximum_age_days: Option<i64>,

    /// Validate snapshot metadata and drift without modifying snapshot.json
    #[arg(long)]
    pub check: bool,
}

#[derive(Args)]
pub struct MaintainAdvisoryGenerateDispositionArgs {
    /// Path to the canonical release plan JSON
    #[arg(long, value_name = "PLAN_JSON")]
    pub plan: PathBuf,

    /// Path to the canonical SPDX release SBOM JSON
    #[arg(long, value_name = "SBOM_SPDX_JSON")]
    pub sbom: PathBuf,

    /// Destination path for the canonical advisory-disposition.json
    #[arg(long, value_name = "PATH")]
    pub output: PathBuf,

    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub today: Option<String>,

    /// Optional external OSV scan report JSON to merge into the disposition
    #[arg(long, value_name = "PATH")]
    pub osv_report: Option<PathBuf>,

    /// Query live OSV advisories for SBOM packages before generating the disposition
    #[arg(long)]
    pub live: bool,

    /// Override the OSV API base URL for `--live` (default: https://api.osv.dev)
    #[arg(long, value_name = "URL", requires = "live")]
    pub osv_url: Option<String>,

    /// Also query the GitHub Advisory Database in `--live` mode
    #[arg(long, requires = "live")]
    pub ghsa: bool,

    /// Override the GitHub Advisory API base URL (default: https://api.github.com)
    #[arg(long, value_name = "URL", requires = "ghsa")]
    pub ghsa_url: Option<String>,

    /// Environment variable holding an optional read-only GitHub token for `--ghsa`
    #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
    pub token_env: String,

    /// Allow writing a draft disposition even when unresolved advisories remain
    #[arg(long)]
    pub allow_unresolved: bool,

    /// Authority identifier recorded in the generated disposition
    #[arg(long, default_value = "release-security-review", value_name = "ID")]
    pub authority: String,
}

#[derive(Args)]
pub struct MaintainAdvisoryVerifyDispositionArgs {
    /// Path to the canonical release plan JSON
    #[arg(long, value_name = "PLAN_JSON")]
    pub plan: PathBuf,

    /// Path to the canonical SPDX release SBOM JSON
    #[arg(long, value_name = "SBOM_SPDX_JSON")]
    pub sbom: PathBuf,

    /// Path to the advisory-disposition.json to verify
    #[arg(long, value_name = "PATH")]
    pub disposition: PathBuf,
}

#[derive(Args)]
pub struct MaintainMigrateArgs {
    /// Package attribute names or repository-relative `.nix` recipe paths
    #[arg(required = true, value_name = "TARGET")]
    pub targets: Vec<String>,

    /// Write migrated recipe files atomically after verifying syntax round-trip
    #[arg(long, conflicts_with = "check")]
    pub write: bool,

    /// Fail non-zero unless every target already uses `mkUpstream` or `mkGithubUpstream`
    #[arg(long, conflicts_with = "write")]
    pub check: bool,

    /// Minimum risk floor written to the generated contract
    #[arg(long, value_enum, value_name = "RISK")]
    pub risk: Option<MaintainMigrateRisk>,

    /// Explicit major or major.minor series line (for example `1` or `1.24`)
    #[arg(long, value_name = "SERIES")]
    pub series: Option<String>,

    /// Explicit Repology advisory project name
    #[arg(long, value_name = "PROJECT")]
    pub repology: Option<String>,
}

#[derive(Args)]
pub struct MaintainAssessArgs {
    #[command(subcommand)]
    pub command: MaintainAssessCommand,
}

#[derive(Subcommand)]
pub enum MaintainAssessCommand {
    /// Evaluate update currency and vulnerability advisories across local packages
    Run(MaintainAssessRunArgs),
    /// Reproduce and verify an assessment offline from a portable evidence bundle
    Reproduce(MaintainAssessReproduceArgs),
    /// Show the latest locally retained package assessment summary
    Status(MaintainAssessStatusArgs),
}

#[derive(Args)]
pub struct MaintainAssessRunArgs {
    /// Restrict assessment to one or more explicit update unit IDs
    #[arg(long = "unit", value_name = "UNIT")]
    pub units: Vec<String>,

    /// Comma-separated profiles to evaluate: updates, vulnerabilities, or all
    #[arg(long, default_value = "all", value_name = "PROFILES")]
    pub profile: String,

    /// Comma-separated automation gate conditions returning exit code 20: updates, vulnerabilities, coverage
    #[arg(long, value_name = "CONDITIONS")]
    pub fail_on: Option<String>,

    /// Minimum severity matched by `--fail-on vulnerabilities` (low, medium, high, critical)
    #[arg(long, default_value = "low", value_name = "SEVERITY")]
    pub min_severity: String,

    /// Evaluate without network requests; missing observations stay explicitly unassessed
    #[arg(long)]
    pub offline: bool,

    /// Freshness window in seconds before cached observations become stale
    #[arg(long, default_value_t = 86_400, value_name = "SECONDS")]
    pub freshness_seconds: u64,

    /// Evaluate one explicit Nix target platform
    #[arg(long, visible_alias = "system", value_name = "PLATFORM")]
    pub target: Option<String>,

    /// Environment variable holding an optional read-only GitHub token
    #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
    pub token_env: String,

    /// Override OSV API base URL
    #[arg(long, default_value = "https://api.osv.dev", value_name = "URL")]
    pub osv_url: String,

    /// Override NVD CVE API v2 base URL
    #[arg(
        long,
        default_value = "https://services.nvd.nist.gov/rest/json/cves/2.0",
        value_name = "URL"
    )]
    pub nvd_url: String,

    /// Override CISA KEV catalog URL
    #[arg(
        long,
        default_value = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        value_name = "URL"
    )]
    pub kev_url: String,

    /// Write a self-contained offline evidence bundle to this path
    #[arg(long, value_name = "PATH")]
    pub export_bundle: Option<PathBuf>,

    /// Write a portable update handoff intent document to this path
    #[arg(long, value_name = "PATH")]
    pub export_intent: Option<PathBuf>,
}

#[derive(Args)]
pub struct MaintainAssessReproduceArgs {
    /// Path to an `aos.assessment-bundle/v1` JSON file
    #[arg(long, value_name = "PATH")]
    pub bundle: PathBuf,

    /// Comma-separated automation gate conditions returning exit code 20
    #[arg(long, value_name = "CONDITIONS")]
    pub fail_on: Option<String>,

    /// Minimum severity matched by `--fail-on vulnerabilities`
    #[arg(long, default_value = "low", value_name = "SEVERITY")]
    pub min_severity: String,
}

#[derive(Args)]
pub struct MaintainAssessStatusArgs {
    /// Restrict output to one or more explicit update unit IDs
    #[arg(long = "unit", value_name = "UNIT")]
    pub units: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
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

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Commands};

    #[test]
    fn parses_inventory_check_with_an_explicit_target() {
        let cli = Cli::try_parse_from([
            "aos",
            "maintain",
            "inventory",
            "--check",
            "--target",
            "aarch64-linux",
        ])
        .expect("maintenance inventory arguments should parse");

        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Inventory(inventory)) = args.command else {
            panic!("expected inventory command");
        };
        assert!(inventory.check);
        assert_eq!(inventory.target.as_deref(), Some("aarch64-linux"));
    }

    #[test]
    fn run_requires_exactly_one_unit_or_plan() {
        assert!(Cli::try_parse_from(["aos", "maintain", "run"]).is_err());
        assert!(
            Cli::try_parse_from(["aos", "maintain", "run", "zlib-1", "--plan", "plan-fixture"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "run",
                "--plan",
                "plan-fixture",
                "--until",
                "worktree-ready"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["aos", "maintain", "run", "--campaign", "llvm-suite"]).is_ok()
        );
        let confirmed = Cli::try_parse_from([
            "aos",
            "maintain",
            "run",
            "--plan",
            "plan-fixture",
            "--confirm-plan",
            "sha256:fixture",
        ])
        .expect("plan confirmation should parse");
        let Commands::Maintain(args) = confirmed.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Run(run)) = args.command else {
            panic!("expected run command");
        };
        assert_eq!(run.confirm_plan.as_deref(), Some("sha256:fixture"));
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "run",
                "zlib-1",
                "--campaign",
                "llvm-suite",
            ])
            .is_err()
        );
    }

    #[test]
    fn plan_accepts_complete_component_selectors_and_diff_modes_conflict() {
        assert!(
            Cli::try_parse_from(["aos", "maintain", "plan", "--campaign", "llvm-suite"]).is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "--campaign",
                "llvm-suite",
                "--target",
                "20.1.0",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "compound-1",
                "--component",
                "server=v1",
                "--component",
                "client=v2",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "compound-1",
                "--target",
                "1.2.3",
                "--component",
                "main=1.2.3",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "diff",
                "run-example",
                "--semantic",
                "--patch",
            ])
            .is_err()
        );
    }

    #[test]
    fn repair_defaults_to_no_agent_and_requires_an_explicit_local_adapter() {
        let cli = Cli::try_parse_from(["aos", "maintain", "repair", "run-fixture"])
            .expect("no-agent repair should parse");
        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Repair(repair)) = args.command else {
            panic!("expected repair command");
        };
        assert_eq!(repair.agent, MaintainAgentMode::None);
        assert!(repair.adapter.is_none());

        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "repair",
                "run-fixture",
                "--agent",
                "local"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "repair",
                "run-fixture",
                "--agent",
                "local",
                "--adapter",
                "/nix/store/adapter"
            ])
            .is_ok()
        );
    }

    #[test]
    fn worktree_adoption_is_an_explicit_accept_mode() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "accept",
                "run-fixture",
                "--adopt-worktree",
                "--confirm",
                "sha256-fixture",
            ])
            .is_ok()
        );
    }

    #[test]
    fn remote_effects_require_specific_confirmation_inputs() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "publish-pr",
                "run-fixture",
                "--expected-remote-head",
                "absent"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "publish-pr", "run-fixture"]).is_err());
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "observe-pr",
                "run-fixture",
                "--authorization-check",
                "contributor-authorization"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "observe-pr", "run-fixture"]).is_ok());
    }

    #[test]
    fn branch_prefix_and_expedite_plan_options_parse_and_validate_pairs() {
        let cli = Cli::try_parse_from([
            "aos",
            "maintain",
            "--branch-prefix",
            "alice/",
            "plan",
            "zlib-1",
            "--expedite",
            "--reason",
            "CVE-2026-0001 remote DoS",
        ])
        .expect("branch prefix and expedited plan should parse");
        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        assert_eq!(args.branch_prefix.as_deref(), Some("alice/"));
        let Some(MaintainCommand::Plan(plan)) = args.command else {
            panic!("expected plan command");
        };
        assert!(plan.expedite);
        assert_eq!(plan.reason.as_deref(), Some("CVE-2026-0001 remote DoS"));

        // `--expedite` and `--reason` must be paired.
        assert!(Cli::try_parse_from(["aos", "maintain", "plan", "zlib-1", "--expedite"]).is_err());
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "zlib-1",
                "--reason",
                "CVE-2026-0001"
            ])
            .is_err()
        );
    }

    #[test]
    fn advisory_subcommands_parse_cleanly() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "status",
                "--today",
                "2026-10-22"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "check",
                "--offline",
                "--today",
                "2026-10-22"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "refresh-inventory",
                "--check"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "generate-disposition",
                "--plan",
                "plan.json",
                "--sbom",
                "sbom.spdx.json",
                "--output",
                "advisory-disposition.json",
                "--osv-report",
                "osv.json",
                "--allow-unresolved"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "verify-disposition",
                "--plan",
                "plan.json",
                "--sbom",
                "sbom.spdx.json",
                "--disposition",
                "advisory-disposition.json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "scan",
                "--sbom",
                "sbom.spdx.json",
                "--live",
                "--osv-url",
                "http://127.0.0.1:8080",
                "--ghsa",
                "--output",
                "osv-report.json"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "advisory", "scan"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "scan",
                "--osv-url",
                "https://api.osv.dev"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "generate-disposition",
                "--plan",
                "plan.json",
                "--sbom",
                "sbom.spdx.json",
                "--output",
                "advisory-disposition.json",
                "--live",
                "--osv-url",
                "http://127.0.0.1:8080"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "refresh-snapshot",
                "--today",
                "2026-10-25",
                "--rustsec-rev",
                "640bf5a9f06e66d8721e8772766531fe77c8630d",
                "--check"
            ])
            .is_ok()
        );
    }

    #[test]
    fn migrate_subcommand_parses_targets_and_rejects_conflicting_modes() {
        let cli = Cli::try_parse_from([
            "aos",
            "maintain",
            "migrate",
            "openssl",
            "pkgs/tools/curl.nix",
            "--write",
            "--risk",
            "critical",
            "--series",
            "4",
            "--repology",
            "openssl",
        ])
        .expect("migrate invocation should parse");
        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Migrate(migrate)) = args.command else {
            panic!("expected migrate command");
        };
        assert_eq!(migrate.targets, vec!["openssl", "pkgs/tools/curl.nix"]);
        assert!(migrate.write);
        assert!(!migrate.check);
        assert_eq!(migrate.risk, Some(MaintainMigrateRisk::Critical));
        assert_eq!(migrate.series.as_deref(), Some("4"));
        assert_eq!(migrate.repology.as_deref(), Some("openssl"));

        assert!(Cli::try_parse_from(["aos", "maintain", "migrate"]).is_err());
        assert!(
            Cli::try_parse_from([
                "aos", "maintain", "migrate", "openssl", "--write", "--check"
            ])
            .is_err()
        );
    }

    #[test]
    fn assess_subcommands_parse_cleanly() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "assess",
                "run",
                "--unit",
                "zlib-1",
                "--profile",
                "updates,vulnerabilities",
                "--fail-on",
                "vulnerabilities,coverage",
                "--min-severity",
                "high",
                "--offline",
                "--export-bundle",
                "bundle.json",
                "--export-intent",
                "intent.json",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "assess",
                "reproduce",
                "--bundle",
                "bundle.json",
                "--fail-on",
                "vulnerabilities",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "assess", "status"]).is_ok());
    }
}
