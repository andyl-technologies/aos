//! Arguments for `aos hub gateway` subcommands.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubAccessPolicyArgs, HubPaginationArgs, ReviewedCmd};
use crate::cli::HubReviewedPlanArgs;

#[derive(Subcommand)]
pub enum HubGatewayCmd {
    /// List visible gateways by owner scope or binding
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Restrict results to an instance or organization binding reference
        #[arg(long, conflicts_with = "scope")]
        binding: Option<String>,
        /// Select an immutable owner scope, such as instance or org:ID
        #[arg(long)]
        scope: Option<String>,
        /// Include current gateway generations explicitly granted to this scope
        #[arg(long, requires = "scope")]
        include_granted: bool,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one gateway and its desired generation
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        gateway: String,
    },
    /// Add a gateway through immutable review
    Add {
        #[command(subcommand)]
        command: HubGatewayAddCmd,
    },
    /// Create a new immutable gateway generation through immutable review
    Update {
        #[command(subcommand)]
        command: HubGatewayUpdateCmd,
    },
    /// Grant an exact gateway generation to a consumer scope through immutable review
    Grant {
        #[command(subcommand)]
        command: HubGatewayGrantCmd,
    },
    /// Revoke an exact gateway-generation grant through immutable review
    Revoke {
        #[command(subcommand)]
        command: HubGatewayRevokeCmd,
    },
    /// Preview explicit direct-route plans without creating routes
    Preview {
        #[command(flatten)]
        access: HubAccessArgs,
        gateway: String,
    },
    /// Enable a gateway generation for route use through immutable review
    Enable {
        #[command(subcommand)]
        command: HubGatewayEnableCmd,
    },
    /// Disable a gateway after its live route pins reach zero through immutable review
    Disable {
        #[command(subcommand)]
        command: HubGatewayDisableCmd,
    },
    /// Remove an unused gateway through immutable review
    Remove {
        #[command(subcommand)]
        command: HubGatewayRemoveCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubGatewayAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Use this stable identity instead of generating one
    #[arg(long)]
    pub stable_id: Option<String>,
    #[arg(long)]
    pub binding: String,
    #[arg(long)]
    pub endpoint: String,
    #[arg(long, default_value = "/")]
    pub client_base_path: String,
    #[arg(long, default_value = "/")]
    pub origin_prefix: String,
    #[command(flatten)]
    pub policy: HubAccessPolicyArgs,
}

pub type HubGatewayAddCmd = ReviewedCmd<HubGatewayAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubGatewayUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub gateway: String,
    #[arg(long)]
    pub endpoint_generation: Option<u64>,
    #[arg(long)]
    pub client_base_path: Option<String>,
    #[arg(long)]
    pub origin_prefix: Option<String>,
    #[command(flatten)]
    pub policy: HubAccessPolicyArgs,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubGatewayUpdateCmd = ReviewedCmd<HubGatewayUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubGatewayGrantPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub gateway_generation: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubGatewayGrantCmd = ReviewedCmd<HubGatewayGrantPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubGatewayRevokePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub gateway_generation: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubGatewayRevokeCmd = ReviewedCmd<HubGatewayRevokePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubGatewayEnablePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub gateway: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubGatewayEnableCmd = ReviewedCmd<HubGatewayEnablePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubGatewayDisablePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub gateway: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubGatewayDisableCmd = ReviewedCmd<HubGatewayDisablePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubGatewayRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub gateway: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubGatewayRemoveCmd = ReviewedCmd<HubGatewayRemovePlanArgs>;
