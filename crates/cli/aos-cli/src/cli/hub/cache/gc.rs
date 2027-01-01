//! Arguments for `aos hub cache gc` subcommands.

use clap::{Args, Subcommand};

use super::super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd, ReviewedOpCmd};
use crate::cli::{HubReviewedOperationApplyArgs, HubReviewedPlanArgs};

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
        /// Stable key reused for every retry of this plan request (auto-generated when omitted)
        #[arg(long, value_name = "KEY")]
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
        command: Box<HubCacheGcPolicySetCmd>,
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
