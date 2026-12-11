//! Maintenance workflow lifecycle command options (`inventory` through `handoff` and `repair`).

use std::path::PathBuf;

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
