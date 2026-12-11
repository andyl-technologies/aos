//! Campaign mutation, query, branch, explain, and control CLI argument definitions.

use super::*;

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignCreateArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Canonical binary CampaignLineage record whose artifacts are already imported.
    #[arg(long, value_name = "FILE", required = true)]
    pub(crate) lineage: PathBuf,
    /// Canonical binary CampaignPolicy record whose generators are already imported.
    #[arg(long, value_name = "FILE", required = true)]
    pub(crate) policy: PathBuf,
    /// Resume the new campaign immediately after creation with this idempotency key.
    #[arg(long, value_name = "COMMAND")]
    pub(crate) start_command: Option<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignDeriveArgs {
    /// Existing source campaign name.
    #[arg(value_name = "SOURCE")]
    pub(crate) source: String,
    /// Exact authenticated source snapshot.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// New target campaign name.
    #[arg(value_name = "TARGET")]
    pub(crate) target: String,
    /// Optional canonical binary CampaignPolicy to activate in the derived campaign.
    #[arg(long, value_name = "FILE")]
    pub(crate) policy: Option<PathBuf>,
}

#[derive(Args, Clone, Debug, PartialEq, Eq)]
pub(crate) struct CampaignBranchArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Snapshot this additive request expects to advance.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) expected: String,
    /// Exact operator idempotency key; omitted for exhaustive-policy `--all`.
    #[arg(
        long,
        value_name = "COMMAND",
        required_unless_present = "all",
        conflicts_with = "all"
    )]
    pub(crate) command: Option<String>,
    /// Semantic branch-point ID.
    #[arg(long, value_name = "BRANCH_POINT", required = true)]
    pub(crate) branch_point: String,
    /// Exact parent configuration-artifact ID.
    #[arg(long, value_name = "CONFIGURATION_ARTIFACT", required = true)]
    pub(crate) parent: String,
    /// Exact choice-opportunity ID reached at the parent.
    #[arg(
        long,
        value_name = "OPPORTUNITY",
        required_unless_present = "selector",
        requires = "domain",
        conflicts_with = "selector"
    )]
    pub(crate) opportunity: Option<String>,
    /// Exact effective choice-domain ID.
    #[arg(
        long,
        value_name = "DOMAIN",
        required_unless_present = "selector",
        requires = "opportunity",
        conflicts_with = "selector"
    )]
    pub(crate) domain: Option<String>,
    /// Resolve one opportunity by conjunctive declaration names, IDs, or tags.
    #[arg(long, value_name = "SELECTOR", action = ArgAction::Append)]
    pub(crate) selector: Vec<String>,
    /// Optional exact opportunity instance filter used with --selector.
    #[arg(long, value_name = "INSTANCE", requires = "selector")]
    pub(crate) instance: Option<String>,
    /// Maximum authenticated opportunities examined during selector resolution.
    #[arg(long, value_name = "COUNT", default_value_t = 256)]
    pub(crate) selector_scan_limit: u32,
    /// Finite value: true, false, i64:N, u64:N, discrete:ID, or group:HEX.
    #[arg(
        long = "value",
        value_name = "VALUE",
        required_unless_present_any = ["generator", "all"],
        conflicts_with_all = ["generator", "all"],
        action = ArgAction::Append
    )]
    pub(crate) values: Vec<String>,
    /// Deterministic candidate-generator ID instead of finite values.
    #[arg(
        long,
        value_name = "GENERATOR",
        conflicts_with_all = ["values", "all"]
    )]
    pub(crate) generator: Option<String>,
    /// Exhaust the authenticated finite domain under the active exhaustive policy.
    #[arg(long, conflicts_with_all = ["values", "generator", "proposals"])]
    pub(crate) all: bool,
    /// Maximum proposals; required for a generator, otherwise defaults to value count.
    #[arg(long, value_name = "COUNT")]
    pub(crate) proposals: Option<u64>,
    /// Maximum newly admitted attempts.
    #[arg(long, value_name = "COUNT", default_value_t = 1)]
    pub(crate) attempts: u64,
    /// Primary stop: next-choice, terminal, boundary:NAME, virtual-time-ps:N, events:N, execution-quanta:N, or virtual-time-or-execution-quanta:TIME:QUANTA.
    /// The active policy's attempt deadlines also apply.
    #[arg(long, value_name = "CONDITION", default_value = "next-choice")]
    pub(crate) stop: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignStatusArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignReportArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact current snapshot that anchors every reported fact.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exclusive one-based endpoint cursor returned by the preceding page.
    #[arg(long, value_name = "CURSOR")]
    pub(crate) after: Option<u32>,
    /// Maximum estimator endpoints returned per page.
    #[arg(long, value_name = "COUNT", default_value_t = 8)]
    pub(crate) limit: u32,
    /// Maximum authenticated estimator pages followed from the supplied cursor.
    #[arg(long, value_name = "COUNT", default_value_t = 1)]
    pub(crate) pages: u32,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignWatchArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Last observed campaign snapshot cursor.
    #[arg(long, value_name = "SNAPSHOT")]
    pub(crate) after: Option<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignSnapshotArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact historical snapshot to inspect.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignCompareArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// First exact historical snapshot.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) left: String,
    /// Second exact historical snapshot.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) right: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignExplainArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact historical snapshot containing both records.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact choice opportunity whose legality is explained.
    #[arg(long, value_name = "OPPORTUNITY", required = true)]
    pub(crate) opportunity: String,
    /// Exact frontier request whose cause is explained.
    #[arg(long, value_name = "REQUEST", required = true)]
    pub(crate) request: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingExplainArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact historical snapshot containing the finding.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact finding whose evidence and reproduction basis are explained.
    #[arg(long, value_name = "FINDING", required = true)]
    pub(crate) finding: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignAttemptExplainArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact historical snapshot containing the attempt.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact semantic attempt whose execution basis is explained.
    #[arg(long, value_name = "ATTEMPT", required = true)]
    pub(crate) attempt: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignCaptureAttemptArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact current snapshot containing a completed next-choice attempt.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Completed attempt to replay at its pending-choice stop.
    #[arg(long, value_name = "ATTEMPT", required = true)]
    pub(crate) attempt: String,
    /// Stable idempotency command identity.
    #[arg(long, value_name = "COMMAND", required = true)]
    pub(crate) command: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignCaptureStatusArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact current snapshot containing the capture request.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Immutable capture request fact.
    #[arg(long, value_name = "REQUEST", required = true)]
    pub(crate) request: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignSelectCaptureArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact current snapshot containing a Ready capture.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Immutable Ready capture request fact.
    #[arg(long, value_name = "REQUEST", required = true)]
    pub(crate) request: String,
    /// Stable idempotency command identity.
    #[arg(long, value_name = "COMMAND", required = true)]
    pub(crate) command: String,
    /// Later stop reached after restoring and answering the pending choice.
    #[arg(long, value_name = "CONDITION", required = true)]
    pub(crate) stop: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignRankingsArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact current snapshot that authenticates every planner step.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Newest accepted planner step included in the ranking chain.
    #[arg(long, value_name = "STEP", required = true)]
    pub(crate) step: String,
    /// Maximum planner-step pages followed through parent links.
    #[arg(long, value_name = "COUNT", default_value_t = 16)]
    pub(crate) pages: u32,
    /// Continue across policy boundaries and rank each exact basis separately.
    #[arg(long)]
    pub(crate) policy_groups: bool,
    /// Keep only candidates for this exact semantic branch point.
    #[arg(long, value_name = "BRANCH_POINT")]
    pub(crate) branch_point: Option<String>,
    /// Keep only candidates produced from this exact branch request.
    #[arg(long, value_name = "REQUEST")]
    pub(crate) source: Option<String>,
    /// Return this many matches globally, or per exact basis with --policy-groups.
    #[arg(long, value_name = "COUNT")]
    pub(crate) top: Option<u32>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignPageArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact campaign snapshot that anchors the immutable page.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exclusive cursor returned by the preceding page.
    #[arg(long, value_name = "CURSOR")]
    pub(crate) after: Option<String>,
    /// Maximum entries returned in this page.
    #[arg(long, value_name = "COUNT", default_value_t = 8)]
    pub(crate) limit: u32,
    /// Maximum authenticated pages followed from the supplied cursor.
    #[arg(long, value_name = "COUNT", default_value_t = 1)]
    pub(crate) pages: u32,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignRequestAttemptsArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact campaign snapshot that anchors the immutable page.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Accepted branch request whose admissions are queried.
    #[arg(long, value_name = "REQUEST", required = true)]
    pub(crate) request: String,
    /// Exclusive proposal cursor returned by the preceding page.
    #[arg(long, value_name = "PROPOSAL")]
    pub(crate) after: Option<String>,
    /// Maximum admissions returned in this page.
    #[arg(long, value_name = "COUNT", default_value_t = 8)]
    pub(crate) limit: u32,
    /// Maximum authenticated pages followed from the supplied cursor.
    #[arg(long, value_name = "COUNT", default_value_t = 1)]
    pub(crate) pages: u32,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignGraphObjectArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact campaign snapshot that authenticates the graph object.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact graph key returned by `campaign graph`.
    #[arg(long, value_name = "KEY", required = true)]
    pub(crate) key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CampaignChoiceObjectKindArg {
    /// Inspect the reusable selectable declaration.
    Declaration,
    /// Inspect the exact effective choice domain.
    Domain,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignChoiceObjectArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact campaign snapshot that authenticates the opportunity.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact choice-opportunity ID returned by `campaign choices`.
    #[arg(long, value_name = "OPPORTUNITY", required = true)]
    pub(crate) opportunity: String,
    /// Selects the referenced object body to inspect.
    #[arg(long, value_enum, value_name = "declaration|domain", required = true)]
    pub(crate) kind: CampaignChoiceObjectKindArg,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignChoiceValueArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignChoiceValueCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignChoiceValueCommand {
    /// Resolve named members against an authenticated group domain.
    Encode(CampaignChoiceValueEncodeArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignChoiceValueEncodeArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact campaign snapshot that authenticates the opportunity.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact choice-opportunity ID returned by `campaign choices`.
    #[arg(long, value_name = "OPPORTUNITY", required = true)]
    pub(crate) opportunity: String,
    /// Complete member assignment, such as fault.kind=packet_loss.
    #[arg(long, value_name = "NAME=VALUE", action = ArgAction::Append, required = true)]
    pub(crate) member: Vec<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFrontierObjectArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact campaign snapshot that authenticates the continuation.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact branch-request ID returned by `campaign frontier`.
    #[arg(long, value_name = "REQUEST", required = true)]
    pub(crate) request: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignMutationBasisArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Snapshot this mutation expects to advance.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) expected: String,
    /// Stable lowercase hexadecimal idempotency key.
    #[arg(long, value_name = "COMMAND", required = true)]
    pub(crate) command: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum CampaignPausePolicyArg {
    /// Let accepted attempts drain before durable pause.
    #[default]
    Drain,
    /// Capture exact checkpoints for accepted attempts before durable pause.
    Checkpoint,
    /// Cancel accepted attempts and leave their semantic work retryable.
    Retry,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignPauseArgs {
    #[command(flatten)]
    pub(crate) basis: CampaignMutationBasisArgs,
    /// Select how accepted attempts reach the paused boundary.
    #[arg(
        long,
        value_enum,
        value_name = "drain|checkpoint|retry",
        default_value_t = CampaignPausePolicyArg::Drain
    )]
    pub(crate) active: CampaignPausePolicyArg,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignStopArgs {
    #[command(flatten)]
    pub(crate) basis: CampaignMutationBasisArgs,
    /// Seal the campaign against accidental future mutation.
    #[arg(long)]
    pub(crate) seal: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignBudgetArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Snapshot this mutation expects to advance.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) expected: String,
    /// Stable lowercase hexadecimal idempotency key.
    #[arg(long, value_name = "COMMAND", required = true)]
    pub(crate) command: String,
    #[command(subcommand)]
    pub(crate) operation: CampaignBudgetCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignBudgetCommand {
    /// Add bounded proposal and semantic-attempt allowances.
    Add(CampaignBudgetAddArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignBudgetAddArgs {
    /// Additional semantic attempts permitted.
    #[arg(value_name = "ATTEMPTS")]
    pub(crate) attempts: u64,
    /// Additional planner proposals permitted.
    #[arg(long, value_name = "PROPOSALS", default_value_t = 0)]
    pub(crate) proposals: u64,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignSteerArgs {
    #[command(flatten)]
    pub(crate) basis: CampaignMutationBasisArgs,
    /// Imported compatible policy to activate.
    #[arg(long, value_name = "POLICY", required = true)]
    pub(crate) policy: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum CampaignPinRetentionArg {
    /// Retain semantic replay inputs.
    #[default]
    Thin,
    /// Retain the complete portable exact closure.
    Exact,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignPinArgs {
    #[command(flatten)]
    pub(crate) basis: CampaignMutationBasisArgs,
    /// Semantic configuration ID to retain.
    #[arg(value_name = "CONFIGURATION")]
    pub(crate) configuration: String,
    /// Semantic retention tier.
    #[arg(long, value_enum, value_name = "thin|exact", default_value_t)]
    pub(crate) tier: CampaignPinRetentionArg,
    /// Bounded operator-facing history reason.
    #[arg(long, value_name = "TEXT", default_value = "")]
    pub(crate) reason: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignUnpinArgs {
    #[command(flatten)]
    pub(crate) basis: CampaignMutationBasisArgs,
    /// Semantic configuration ID whose current pin is removed.
    #[arg(value_name = "CONFIGURATION")]
    pub(crate) configuration: String,
    /// Bounded operator-facing history reason.
    #[arg(long, value_name = "TEXT", default_value = "")]
    pub(crate) reason: String,
}
