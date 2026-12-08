//! Arguments for `aos hub route` subcommands.

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubAccessPolicyArgs, HubPaginationArgs, ReviewedCmd};
use crate::cli::HubReviewedPlanArgs;

#[derive(Args, Debug, Clone)]
pub struct HubRouteSpecArgs {
    /// Select a stable endpoint identity
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Pin an endpoint generation for update workflows
    #[arg(long)]
    pub endpoint_generation: Option<u64>,
    /// Set the Hub-route path; direct paths are derived
    #[arg(long)]
    pub base_path: Option<String>,
    /// Select hub-proxy, hub-redirect, or direct delivery
    #[arg(long, value_parser = ["hub-proxy", "hub-redirect", "direct"])]
    pub mode: Option<String>,
    /// Pin a complete placement
    #[arg(long, conflicts_with = "placement_policy")]
    pub placement: Option<String>,
    /// Pin a placement-policy name@revision
    #[arg(long, conflicts_with_all = ["placement", "gateway"])]
    pub placement_policy: Option<String>,
    /// Pin an exact gateway generation for direct delivery
    #[arg(long)]
    pub gateway: Option<String>,
    /// Replace the complete route capability set
    #[arg(long = "serves", value_parser = ["git", "cache", "web", "oci"])]
    pub serves: Vec<String>,
    #[command(flatten)]
    pub policy: HubAccessPolicyArgs,
}

#[derive(Subcommand)]
pub enum HubRouteCmd {
    /// List routes for one typed surface
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        surface_ref: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Add a disabled, non-route advertisement through immutable review
    Add {
        #[command(subcommand)]
        command: HubRouteAddCmd,
    },
    /// Update a route without changing its rendered URL identity through immutable review
    Update {
        #[command(subcommand)]
        command: HubRouteUpdateCmd,
    },
    /// Create a replacement route with a distinct URL reservation through immutable review
    Replace {
        #[command(subcommand)]
        command: HubRouteReplaceCmd,
    },
    /// Explain routing, access, publication, and placement selection
    Explain {
        #[command(flatten)]
        access: HubAccessArgs,
        route: String,
        #[arg(long)]
        path: Option<String>,
        /// Select the route capability to explain
        #[arg(long, value_parser = ["web", "git", "nix_cache"], default_value = "web")]
        access_class: String,
    },
    /// Enable a route and queue its current configuration probe through immutable review
    Enable {
        #[command(subcommand)]
        command: HubRouteEnableCmd,
    },
    /// Disable a route after signed-stack references are removed through immutable review
    Disable {
        #[command(subcommand)]
        command: HubRouteDisableCmd,
    },
    /// Delete an unreferenced disabled route through immutable review
    Remove {
        #[command(subcommand)]
        command: HubRouteRemoveCmd,
    },
    /// Set the route as canonical for one audience through immutable review
    Canonical {
        #[command(subcommand)]
        command: HubRouteCanonicalCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubRouteAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub surface_ref: String,
    /// Use this stable identity instead of generating one
    #[arg(long)]
    pub stable_id: Option<String>,
    #[command(flatten)]
    pub spec: HubRouteSpecArgs,
}

pub type HubRouteAddCmd = ReviewedCmd<HubRouteAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRouteUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    #[command(flatten)]
    pub spec: HubRouteSpecArgs,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRouteUpdateCmd = ReviewedCmd<HubRouteUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRouteReplacePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    #[command(flatten)]
    pub spec: HubRouteSpecArgs,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRouteReplaceCmd = ReviewedCmd<HubRouteReplacePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRouteEnablePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubRouteEnableCmd = ReviewedCmd<HubRouteEnablePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRouteDisablePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubRouteDisableCmd = ReviewedCmd<HubRouteDisablePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRouteRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubRouteRemoveCmd = ReviewedCmd<HubRouteRemovePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRouteCanonicalPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Typed surface ref (`registry:<slug>` or `cache:<slug>`)
    pub surface_ref: String,
    pub route: String,
    #[arg(long, value_parser = ["git", "nix_cache", "web"])]
    pub audience: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRouteCanonicalCmd = ReviewedCmd<HubRouteCanonicalPlanArgs>;
