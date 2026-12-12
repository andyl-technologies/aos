//! Arguments for `aos hub cache` subcommands.

mod gc;
mod retention;

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd};
use crate::cli::HubReviewedPlanArgs;

pub use gc::{
    HubCacheGcCmd, HubCacheGcFirstSweepCmd, HubCacheGcFirstSweepPlanArgs, HubCacheGcJobAbandonCmd,
    HubCacheGcJobAbandonPlanArgs, HubCacheGcJobRetryCmd, HubCacheGcJobRetryPlanArgs,
    HubCacheGcJobsCmd, HubCacheGcPlanCmd, HubCacheGcPolicyCmd, HubCacheGcPolicySetCmd,
    HubCacheGcPolicySetPlanArgs, HubCacheGcRunsCmd,
};
pub use retention::{
    HubCacheCoverageCmd, HubCacheCoverageOperationCmd, HubCacheCoverageOperationPlanArgs,
    HubCacheLeaseCmd, HubCacheLeaseRenewCmd, HubCacheLeaseRenewPlanArgs, HubCacheLeaseRevokeCmd,
    HubCacheLeaseRevokePlanArgs, HubCachePopulationCmd, HubCachePopulationRemoveCmd,
    HubCachePopulationRemovePlanArgs, HubCachePopulationRunCmd, HubCachePopulationRunPlanArgs,
    HubCachePopulationSetCmd, HubCachePopulationSetPlanArgs, HubCacheRetentionCmd,
    HubCacheRetentionRefreshAllCmd, HubCacheRetentionRefreshAllPlanArgs,
    HubCacheRetentionRefreshCmd, HubCacheRetentionRefreshPlanArgs, HubCacheRetentionRemoveCmd,
    HubCacheRetentionRemovePlanArgs, HubCacheRetentionSetCmd, HubCacheRetentionSetPlanArgs,
    HubCacheRootCmd, HubCacheRootCreateCmd, HubCacheRootCreatePlanArgs, HubCacheRootDeleteCmd,
    HubCacheRootDeletePlanArgs,
};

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
