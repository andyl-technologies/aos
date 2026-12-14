//! Arguments for `aos hub cache` retention, roots, leases, population, and coverage subcommands.

use clap::{Args, Subcommand};

use super::super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd, ReviewedOpCmd};
use crate::cli::HubReviewedPlanArgs;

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
