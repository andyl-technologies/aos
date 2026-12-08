//! Arguments for `aos hub placement`, placement-policy, and equivalence subcommands.

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd, ReviewedOpCmd};
use crate::cli::{HubReviewedApplyArgs, HubReviewedOperationApplyArgs, HubReviewedPlanArgs};

#[derive(Subcommand)]
pub enum HubPlacementCmd {
    /// List a surface's physical placements
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Typed surface: registry:<slug> or cache:<slug>
        surface: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one placement by its stable name
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Typed surface: registry:<slug> or cache:<org>/<cache>
        surface: String,
        /// Stable placement name within the surface
        name: String,
    },
    /// List placement presence observations for one object
    Presence {
        #[command(flatten)]
        access: HubAccessArgs,
        surface: String,
        object: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Add a provisioning/unknown placement through immutable review
    Add {
        #[command(subcommand)]
        command: HubPlacementAddCmd,
    },
    /// Replace desired selection fields through immutable review
    Update {
        #[command(subcommand)]
        command: HubPlacementUpdateCmd,
    },
    /// Scan one placement and refresh its observations through immutable review
    Scan {
        #[command(subcommand)]
        command: HubPlacementScanCmd,
    },
    /// Replicate objects between two placements through immutable review
    Replicate {
        #[command(subcommand)]
        command: HubPlacementReplicateCmd,
    },
    /// Repair one placement from another healthy placement through immutable review
    Repair {
        #[command(subcommand)]
        command: HubPlacementRepairCmd,
    },
    /// Promote write authority through immutable review
    Promote {
        #[command(subcommand)]
        command: HubPlacementPromoteCmd,
    },
    /// Manage an in-flight placement promotion
    Promotion {
        #[command(subcommand)]
        command: HubPlacementPromotionCmd,
    },
    /// Inspect or explicitly clear a surface's write authority
    WriteAuthority {
        #[command(subcommand)]
        command: HubPlacementWriteAuthorityCmd,
    },
    /// Drain a placement or cancel a drain through immutable review
    Drain {
        #[command(subcommand)]
        command: HubPlacementDrainCmd,
    },
    /// Delete placement metadata through immutable review
    Remove {
        #[command(subcommand)]
        command: HubPlacementRemoveCmd,
    },
    /// Plan or apply physical eviction from one placement
    Eviction {
        #[command(subcommand)]
        command: HubPlacementEvictionCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubPlacementAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Typed surface: registry:<slug> or cache:<slug>
    pub surface: String,
    /// Stable placement name within the surface
    pub name: String,
    /// Stable storage-binding name
    #[arg(long = "binding")]
    pub binding: String,
    /// Binding-relative object prefix
    #[arg(long)]
    pub prefix: String,
    /// Placement kind: complete, shard, or archive
    #[arg(long, value_parser = ["complete", "shard", "archive"], default_value = "complete")]
    pub kind: String,
    /// Initial desired lifecycle: active or offline
    #[arg(long, value_parser = ["active", "offline"], default_value = "active")]
    pub desired_state: String,
    /// Enable or disable desired reads (defaults off for archive, on otherwise)
    #[arg(long, value_parser = ["enabled", "disabled"])]
    pub read: Option<String>,
    /// Read-selection priority (lower is preferred)
    #[arg(long, default_value_t = 0)]
    pub read_order: i64,
    /// Half-open 16-bit shard range in <start>-<end> form
    #[arg(long)]
    pub hash_range: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubPlacementAddCmd = ReviewedCmd<HubPlacementAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Typed surface: registry:<slug> or cache:<slug>
    pub surface: String,
    /// Stable placement name within the surface
    pub name: String,
    /// Desired lifecycle: active or offline
    #[arg(long, value_parser = ["active", "offline"])]
    pub desired_state: Option<String>,
    /// Desired read selection
    #[arg(long, value_parser = ["enabled", "disabled"])]
    pub read: Option<String>,
    /// Read-selection priority (lower is preferred)
    #[arg(long)]
    pub read_order: Option<i64>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementUpdateCmd = ReviewedCmd<HubPlacementUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementScanPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    pub name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementScanCmd = ReviewedOpCmd<HubPlacementScanPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementReplicatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    #[arg(long = "from")]
    pub source: String,
    #[arg(long = "to")]
    pub destination: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementReplicateCmd = ReviewedOpCmd<HubPlacementReplicatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementRepairPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    pub name: String,
    #[arg(long = "from")]
    pub source: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementRepairCmd = ReviewedOpCmd<HubPlacementRepairPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementPromotePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    pub name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementPromoteCmd = ReviewedCmd<HubPlacementPromotePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Typed surface: registry:<slug> or cache:<slug>
    pub surface: String,
    /// Stable placement name within the surface
    pub name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementRemoveCmd = ReviewedCmd<HubPlacementRemovePlanArgs>;

#[derive(Subcommand)]
pub enum HubPlacementDrainCmd {
    /// Create and print an immutable placement-drain plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Typed surface to drain
        surface: String,
        /// Placement name within the surface
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-drain plan
    Apply(HubReviewedOperationApplyArgs),
    /// Cancel a planned or active placement drain through immutable review
    Cancel {
        #[command(subcommand)]
        command: HubPlacementDrainCancelCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubPlacementDrainCancelPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    pub name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementDrainCancelCmd = ReviewedCmd<HubPlacementDrainCancelPlanArgs>;

#[derive(Subcommand)]
pub enum HubPlacementPromotionCmd {
    /// Cancel a pending placement promotion through immutable review
    Cancel {
        #[command(subcommand)]
        command: HubPlacementPromotionCancelCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubPlacementPromotionCancelPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementPromotionCancelCmd = ReviewedCmd<HubPlacementPromotionCancelPlanArgs>;

#[derive(Subcommand)]
pub enum HubPlacementPolicyCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        surface: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        surface: String,
        policy: String,
        #[arg(long)]
        revision: Option<i64>,
    },
    Revisions {
        #[command(flatten)]
        access: HubAccessArgs,
        surface: String,
        policy: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Create a placement policy through immutable review
    Create {
        #[command(subcommand)]
        command: HubPlacementPolicyMutationCmd,
    },
    /// Create a new placement-policy revision through immutable review
    Revise {
        #[command(subcommand)]
        command: HubPlacementPolicyMutationCmd,
    },
    Test {
        #[command(flatten)]
        access: HubAccessArgs,
        surface: String,
        policy: String,
        #[arg(long)]
        revision: i64,
        #[arg(long)]
        object: String,
        #[arg(long, value_parser = ["local", "remote"])]
        access_class: Option<String>,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubPlacementPolicyMutationPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    pub policy: String,
    #[arg(long, value_parser = ["ordered-failover", "local-then-remote", "hash-partition"])]
    pub kind: String,
    #[arg(long = "member")]
    pub members: Vec<String>,
    #[arg(long)]
    pub local_boundary: Option<String>,
    #[arg(long = "local")]
    pub local: Vec<String>,
    #[arg(long = "remote")]
    pub remote: Vec<String>,
    #[arg(long = "range")]
    pub ranges: Vec<String>,
    #[arg(long = "complete-fallback")]
    pub complete_fallback: Vec<String>,
    #[arg(long)]
    pub allow_remote_fallback: bool,
    #[arg(
        long = "retry-on",
        value_parser = [
            "connect-failure",
            "timeout-before-headers",
            "origin-429",
            "origin-502",
            "origin-503",
            "origin-504",
            "presence-mismatch",
            "verified-corruption"
        ]
    )]
    pub retry_on: Vec<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementPolicyMutationCmd = ReviewedCmd<HubPlacementPolicyMutationPlanArgs>;

#[derive(Subcommand)]
pub enum HubPlacementEquivalenceCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        surface: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Confirm equivalence between two placements through immutable review
    Confirm {
        #[command(subcommand)]
        command: HubPlacementEquivalenceConfirmCmd,
    },
    /// Remove a placement equivalence through immutable review
    Remove {
        #[command(subcommand)]
        command: HubPlacementEquivalenceRemoveCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubPlacementEquivalenceConfirmPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface: String,
    pub placement_a: String,
    pub placement_b: String,
    #[arg(long)]
    pub if_a_version: String,
    #[arg(long)]
    pub if_b_version: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubPlacementEquivalenceConfirmCmd = ReviewedCmd<HubPlacementEquivalenceConfirmPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementEquivalenceRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub equivalence: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementEquivalenceRemoveCmd = ReviewedCmd<HubPlacementEquivalenceRemovePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubPlacementEvictionPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface_ref: String,
    pub placement: String,
    /// Require this placement resource version
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubPlacementEvictionCmd = ReviewedOpCmd<HubPlacementEvictionPlanArgs>;

#[derive(Subcommand)]
pub enum HubPlacementWriteAuthorityCmd {
    /// Show a surface's desired and observed write authority
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Typed surface: registry:<slug> or cache:<slug>
        surface: String,
    },
    /// Explicitly remove write authority (read-only surface) through immutable review
    Remove {
        #[command(subcommand)]
        command: HubPlacementWriteAuthorityRemoveCmd,
    },
}

#[derive(Subcommand)]
pub enum HubPlacementWriteAuthorityRemoveCmd {
    /// Create and print an immutable write-authority removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Typed surface: registry:<slug> or cache:<slug>
        surface: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed write-authority removal plan
    Apply(HubReviewedApplyArgs),
}
