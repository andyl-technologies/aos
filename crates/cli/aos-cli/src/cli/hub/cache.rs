//! Arguments for `aos hub cache` subcommands.

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd, ReviewedOpCmd};
use crate::cli::{HubReviewedOperationApplyArgs, HubReviewedPlanArgs};

#[derive(Subcommand)]
pub enum HubCacheCmd {
    /// List binary-cache definitions
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        org: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one qualified binary-cache definition
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
    },
    /// Create one qualified binary-cache definition through immutable review
    Create {
        #[command(subcommand)]
        command: HubCacheCreateCmd,
    },
    /// Update cache identity or access posture through immutable review
    Update {
        #[command(subcommand)]
        command: HubCacheUpdateCmd,
    },
    /// Delete a cache definition through immutable review
    Delete {
        #[command(subcommand)]
        command: HubCacheDeleteCmd,
    },
    /// Manage registry-derived retention subscriptions
    Retention {
        #[command(subcommand)]
        command: HubCacheRetentionCmd,
    },
    /// Manage manual roots
    Root {
        #[command(subcommand)]
        command: HubCacheRootCmd,
    },
    /// Search and inspect cached store objects and closures
    Objects {
        #[command(subcommand)]
        command: HubCacheObjectsCmd,
    },
    /// Manage manual-root leases
    Lease {
        #[command(subcommand)]
        command: HubCacheLeaseCmd,
    },
    /// Manage population targets and runs
    Population {
        #[command(subcommand)]
        command: HubCachePopulationCmd,
    },
    /// Inspect and repair population coverage
    Coverage {
        #[command(subcommand)]
        command: HubCacheCoverageCmd,
    },
    /// Plan and apply logical garbage collection
    Gc {
        #[command(subcommand)]
        command: HubCacheGcCmd,
    },
    /// Inspect one cache's registry integrations
    Integration {
        #[command(subcommand)]
        command: HubCacheIntegrationCmd,
    },
    /// Preview independent publication, retention, and population plans
    Integrate {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref or stable id
        cache: String,
        /// Qualified registry ref
        #[arg(long)]
        registry: String,
        /// Preview adding this cache to the signed consumer stack
        #[arg(long)]
        use_for_clients: bool,
        /// Retain the registry's current catalog closure
        #[arg(long)]
        retain_current_catalog: bool,
        /// Retain the current target of this channel (repeatable)
        #[arg(long = "retain-channel")]
        retain_channels: Vec<String>,
        /// Retain this many newest releases
        #[arg(long)]
        retain_recent_releases: Option<u32>,
        /// Include prereleases in the recent-release selector
        #[arg(long, requires = "retain_recent_releases")]
        recent_include_prereleases: bool,
        /// Retain one exact release tag (repeatable)
        #[arg(long = "retain-release")]
        retain_releases: Vec<String>,
        /// Retain releases matching this semver requirement
        #[arg(long)]
        retain_semver: Option<String>,
        /// Include prereleases in the semver selector
        #[arg(long, requires = "retain_semver")]
        semver_include_prereleases: bool,
        /// Retain every indexed release
        #[arg(long)]
        retain_all_releases: bool,
        /// Preview a required or best-effort population target
        #[arg(long, value_parser = ["required", "best-effort"])]
        populate: Option<String>,
        /// Select when population runs
        #[arg(long, value_parser = ["release", "manual", "continuous"])]
        population_trigger: Option<String>,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// New qualified cache ref (`<org>/<cache>`)
    pub cache: String,
    /// Human-readable cache name
    #[arg(long)]
    pub name: String,
    /// Initial access posture
    #[arg(long, value_parser = ["public", "internal", "private"])]
    pub visibility: String,
    /// Nix substituter priority (lower is preferred)
    #[arg(long, default_value_t = 40)]
    pub nix_priority: u32,
    /// NAR compression advertised by this cache
    #[arg(long, value_parser = ["zstd", "xz", "none"], default_value = "zstd")]
    pub compression: String,
    /// Enable or disable Nix mass-query support
    #[arg(long, value_parser = ["enabled", "disabled"], default_value = "disabled")]
    pub mass_query: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheCreateCmd = ReviewedCmd<HubCacheCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Qualified cache ref or stable id
    pub cache: String,
    /// Replace the human-readable name
    #[arg(long)]
    pub name: Option<String>,
    /// Replace the access posture
    #[arg(long, value_parser = ["public", "internal", "private"])]
    pub visibility: Option<String>,
    /// Replace the Nix substituter priority
    #[arg(long)]
    pub nix_priority: Option<u32>,
    /// Replace the advertised NAR compression
    #[arg(long, value_parser = ["zstd", "xz", "none"])]
    pub compression: Option<String>,
    /// Enable or disable Nix mass-query support
    #[arg(long, value_parser = ["enabled", "disabled"])]
    pub mass_query: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheUpdateCmd = ReviewedCmd<HubCacheUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Qualified cache ref or stable id
    pub cache: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubCacheDeleteCmd = ReviewedCmd<HubCacheDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheRetentionCmd {
    /// List retention subscriptions
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Replace one registry retention subscription through immutable review
    Set {
        #[command(subcommand)]
        command: HubCacheRetentionSetCmd,
    },
    /// Remove one registry retention subscription through immutable review
    Remove {
        #[command(subcommand)]
        command: HubCacheRetentionRemoveCmd,
    },
    /// Refresh one registry subscription through immutable review
    Refresh {
        #[command(subcommand)]
        command: HubCacheRetentionRefreshCmd,
    },
    /// Refresh all registry subscriptions on a cache through immutable review
    RefreshAll {
        #[command(subcommand)]
        command: HubCacheRetentionRefreshAllCmd,
    },
    /// Explain all active retention reasons for an object
    Explain {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        store_hash: String,
    },
    /// List active root reasons
    Roots {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheRetentionSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: String,
    #[arg(long)]
    pub current_catalog: bool,
    #[arg(long = "channel", conflicts_with = "all_channel_targets")]
    pub channels: Vec<String>,
    #[arg(long, conflicts_with = "channels")]
    pub all_channel_targets: bool,
    #[arg(long)]
    pub recent_releases: Option<u32>,
    #[arg(long, requires = "recent_releases")]
    pub recent_include_prereleases: bool,
    #[arg(long = "release")]
    pub releases: Vec<String>,
    #[arg(long)]
    pub semver: Option<String>,
    #[arg(long, requires = "semver")]
    pub semver_include_prereleases: bool,
    #[arg(long)]
    pub all_releases: bool,
    #[arg(long)]
    pub removal_grace: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheRetentionSetCmd = ReviewedCmd<HubCacheRetentionSetPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheRetentionRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheRetentionRemoveCmd = ReviewedCmd<HubCacheRetentionRemovePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheRetentionRefreshPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubCacheRetentionRefreshCmd = ReviewedOpCmd<HubCacheRetentionRefreshPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheRetentionRefreshAllPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubCacheRetentionRefreshAllCmd = ReviewedOpCmd<HubCacheRetentionRefreshAllPlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheRootCmd {
    /// List manual retention roots
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one manual retention root
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        root_id: String,
    },
    /// Create an indefinite or leased manual root through immutable review
    Create {
        #[command(subcommand)]
        command: HubCacheRootCreateCmd,
    },
    /// Delete a manual root through immutable review
    Delete {
        #[command(subcommand)]
        command: HubCacheRootDeleteCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheRootCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    pub store_hash: String,
    #[arg(long)]
    pub reason: String,
    #[arg(long)]
    pub lease_until: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheRootCreateCmd = ReviewedCmd<HubCacheRootCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheRootDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    pub root_id: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheRootDeleteCmd = ReviewedCmd<HubCacheRootDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheLeaseCmd {
    /// Renew a root lease by creating a successor record through immutable review
    Renew {
        #[command(subcommand)]
        command: HubCacheLeaseRenewCmd,
    },
    /// Revoke an active lease through immutable review
    Revoke {
        #[command(subcommand)]
        command: HubCacheLeaseRevokeCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheLeaseRenewPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    pub root_id: String,
    #[arg(long)]
    pub expires: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheLeaseRenewCmd = ReviewedCmd<HubCacheLeaseRenewPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheLeaseRevokePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    pub lease_id: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheLeaseRevokeCmd = ReviewedCmd<HubCacheLeaseRevokePlanArgs>;

#[derive(Subcommand)]
pub enum HubCachePopulationCmd {
    /// List population targets
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Replace one population target through immutable review
    Set {
        #[command(subcommand)]
        command: HubCachePopulationSetCmd,
    },
    /// Trigger a population operation through immutable review
    Run {
        #[command(subcommand)]
        command: HubCachePopulationRunCmd,
    },
    /// Remove one population target through immutable review
    Remove {
        #[command(subcommand)]
        command: HubCachePopulationRemoveCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCachePopulationSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: String,
    #[arg(long, value_parser = ["release", "manual", "continuous"])]
    pub trigger: String,
    #[arg(
        long,
        conflicts_with = "best_effort",
        required_unless_present = "best_effort"
    )]
    pub required: bool,
    #[arg(
        long,
        conflicts_with = "required",
        required_unless_present = "required"
    )]
    pub best_effort: bool,
    #[arg(long)]
    pub placement_policy: Option<String>,
    #[arg(long, value_parser = ["presence", "integrity", "none"])]
    pub validation_gate: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCachePopulationSetCmd = ReviewedCmd<HubCachePopulationSetPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCachePopulationRunPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: String,
    #[arg(long)]
    pub release: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubCachePopulationRunCmd = ReviewedOpCmd<HubCachePopulationRunPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCachePopulationRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCachePopulationRemoveCmd = ReviewedCmd<HubCachePopulationRemovePlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheCoverageCmd {
    /// Show current coverage state
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Run coverage validation through immutable review
    Validate {
        #[command(subcommand)]
        command: HubCacheCoverageOperationCmd,
    },
    /// Trigger coverage repair through immutable review
    Repair {
        #[command(subcommand)]
        command: HubCacheCoverageOperationCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheCoverageOperationPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub registry: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubCacheCoverageOperationCmd = ReviewedOpCmd<HubCacheCoverageOperationPlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheGcCmd {
    /// Manage cache-global collection policy
    Policy {
        #[command(subcommand)]
        command: HubCacheGcPolicyCmd,
    },
    /// Create or inspect an immutable GC plan
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Plan {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        #[arg(required = true)]
        cache: Option<String>,
        /// Stable key reused for every retry of this plan request
        #[arg(long, value_name = "KEY", required = true)]
        idempotency_key: Option<String>,
        #[command(subcommand)]
        command: Option<HubCacheGcPlanCmd>,
    },
    /// Acknowledge the first destructive sweep gate through immutable review
    FirstSweep {
        #[command(subcommand)]
        command: HubCacheGcFirstSweepCmd,
    },
    /// Apply a reviewed immutable GC plan
    Apply(HubReviewedOperationApplyArgs),
    /// Inspect GC operations
    Runs {
        #[command(subcommand)]
        command: HubCacheGcRunsCmd,
    },
    /// Inspect and manage physical deletion jobs
    Jobs {
        #[command(subcommand)]
        command: HubCacheGcJobsCmd,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum HubCacheGcPolicyCmd {
    /// Show cache-global collection policy
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
    },
    /// Replace cache-global collection policy through immutable review
    Set {
        #[command(subcommand)]
        command: HubCacheGcPolicySetCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheGcPolicySetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub unreferenced_grace: String,
    #[arg(long, conflicts_with = "clear_soft_max_bytes")]
    pub soft_max_bytes: Option<u64>,
    #[arg(long, conflicts_with = "soft_max_bytes")]
    pub clear_soft_max_bytes: bool,
    #[arg(long, conflicts_with = "clear_soft_max_objects")]
    pub soft_max_objects: Option<u64>,
    #[arg(long, conflicts_with = "soft_max_objects")]
    pub clear_soft_max_objects: bool,
    #[arg(long)]
    pub schedule: String,
    #[arg(long)]
    pub deletion_concurrency: u32,
    #[arg(long)]
    pub retry_initial: String,
    #[arg(long)]
    pub retry_max: String,
    #[arg(long)]
    pub retry_max_attempts: u32,
    #[arg(long)]
    pub tombstone_retention: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheGcPolicySetCmd = ReviewedCmd<HubCacheGcPolicySetPlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheGcPlanCmd {
    /// Show one immutable GC plan
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        plan_id: String,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheGcFirstSweepPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    #[arg(long)]
    pub gc_plan_id: String,
}

pub type HubCacheGcFirstSweepCmd = ReviewedCmd<HubCacheGcFirstSweepPlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheGcRunsCmd {
    /// List GC runs
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one GC run
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        operation_id: String,
    },
    /// Watch one GC run until terminal
    Watch {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        operation_id: String,
        #[arg(long)]
        timeout: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum HubCacheGcJobsCmd {
    /// List deletion jobs for a GC run
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        operation_id: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one deletion job
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        job_id: String,
    },
    /// Retry a failed deletion job through immutable review
    Retry {
        #[command(subcommand)]
        command: HubCacheGcJobRetryCmd,
    },
    /// Abandon a terminally blocked deletion job through immutable review
    Abandon {
        #[command(subcommand)]
        command: HubCacheGcJobAbandonCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubCacheGcJobRetryPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    pub job_id: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubCacheGcJobRetryCmd = ReviewedOpCmd<HubCacheGcJobRetryPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubCacheGcJobAbandonPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub cache: String,
    pub job_id: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubCacheGcJobAbandonCmd = ReviewedCmd<HubCacheGcJobAbandonPlanArgs>;

#[derive(Subcommand)]
pub enum HubCacheIntegrationCmd {
    /// List registry integrations and independent effects
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one registry integration
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: String,
    },
}

#[derive(Subcommand)]
pub enum HubCacheObjectsCmd {
    /// Search cached store objects by hash or store-path substring
    Search {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
        /// Optional search substring
        #[arg(long, default_value = "")]
        query: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show metadata for one cached store object
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
        /// Nix store hash (32-char nixbase32)
        store_hash: String,
    },
    /// Inspect the transitive reference closure of one cached store object
    Closure {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
        /// Nix store hash (32-char nixbase32)
        store_hash: String,
    },
}
