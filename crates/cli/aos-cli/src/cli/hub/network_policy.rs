//! Arguments for `aos hub network-policy` subcommands.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd};
use crate::cli::HubReviewedPlanArgs;

#[derive(Subcommand)]
pub enum HubNetworkPolicyCmd {
    /// List stable boundary identities
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        org: Option<String>,
        /// Include network policies explicitly granted to the selected scope
        #[arg(long)]
        include_granted: bool,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show a boundary and its default revision
    #[command(alias = "status")]
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        boundary: String,
    },
    /// Add a typed immutable boundary identity through immutable review
    Add {
        #[command(subcommand)]
        command: HubNetworkPolicyAddCmd,
    },
    /// Create a staged immutable boundary revision through immutable review
    Revise {
        #[command(subcommand)]
        command: HubNetworkPolicyReviseCmd,
    },
    /// Grant the boundary identity to a consumer scope through immutable review
    Grant {
        #[command(subcommand)]
        command: HubNetworkPolicyGrantCmd,
    },
    /// Revoke a boundary grant after its live pins reach zero through immutable review
    Revoke {
        #[command(subcommand)]
        command: HubNetworkPolicyRevokeCmd,
    },
    /// Manage immutable boundary revisions
    Revision {
        #[command(subcommand)]
        command: HubNetworkPolicyRevisionCmd,
    },
    /// Remove an unused non-public boundary through immutable review
    Remove {
        #[command(subcommand)]
        command: HubNetworkPolicyRemoveCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub name: String,
    /// Use this stable identity instead of generating one
    #[arg(long)]
    pub stable_id: Option<String>,
    #[arg(long, value_parser = ["vpn", "vpc", "tunnel", "source-allowlist", "trusted-ingress"])]
    pub kind: String,
    #[arg(long)]
    pub org: Option<String>,
    #[arg(long)]
    pub provider: Option<String>,
    #[arg(long)]
    pub provider_account: Option<String>,
    #[arg(long)]
    pub resource_id: Option<String>,
    #[arg(long)]
    pub allowlist_id: Option<String>,
    #[arg(long)]
    pub listener_id: Option<String>,
    /// Require or waive protected transport for the initial revision
    #[arg(long, value_parser = ["required", "not-required"])]
    pub protected_transport: String,
    /// Probe-location configuration for the initial revision
    #[arg(long)]
    pub probe_location: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubNetworkPolicyAddCmd = ReviewedCmd<HubNetworkPolicyAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyRevisePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub boundary: String,
    #[arg(long, value_parser = ["required", "not-required"])]
    pub protected_transport: Option<String>,
    #[arg(long, value_parser = ["none", "mtls", "signed-assertion"])]
    pub trusted_ingress: Option<String>,
    #[arg(long)]
    pub ca_secret_ref: Option<String>,
    #[arg(long = "client-san", conflicts_with = "clear_client_sans")]
    pub client_sans: Vec<String>,
    /// Replace the mTLS client-SAN set with an empty set
    #[arg(long, conflicts_with = "client_sans")]
    pub clear_client_sans: bool,
    #[arg(long)]
    pub issuer: Option<String>,
    #[arg(long)]
    pub audience: Option<String>,
    #[arg(long)]
    pub verification_key_secret_ref: Option<String>,
    #[arg(long = "cidr", conflicts_with = "clear_cidrs")]
    pub cidrs: Vec<String>,
    #[arg(long, conflicts_with = "cidrs")]
    pub clear_cidrs: bool,
    #[arg(long, conflicts_with = "clear_probe_location")]
    pub probe_location: Option<String>,
    #[arg(long, conflicts_with = "probe_location")]
    pub clear_probe_location: bool,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubNetworkPolicyReviseCmd = ReviewedCmd<HubNetworkPolicyRevisePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyGrantPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub boundary: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubNetworkPolicyGrantCmd = ReviewedCmd<HubNetworkPolicyGrantPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyRevokePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub boundary: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubNetworkPolicyRevokeCmd = ReviewedCmd<HubNetworkPolicyRevokePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub boundary: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubNetworkPolicyRemoveCmd = ReviewedCmd<HubNetworkPolicyRemovePlanArgs>;

#[derive(Subcommand)]
pub enum HubNetworkPolicyRevisionCmd {
    /// List immutable revisions and lifecycle state
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        boundary: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one exact boundary revision
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        boundary_revision: String,
    },
    /// Activate a staged revision through immutable review
    Activate {
        #[command(subcommand)]
        command: HubNetworkPolicyRevisionActivateCmd,
    },
    /// Retire an active or retiring revision through immutable review
    Retire {
        #[command(subcommand)]
        command: HubNetworkPolicyRevisionRetireCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyRevisionActivatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub boundary_revision: String,
    #[arg(long, value_parser = ["overlap", "coordinated"])]
    pub mode: String,
    #[arg(long, value_parser = ["yes", "no"])]
    pub default_for_new_plans: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubNetworkPolicyRevisionActivateCmd = ReviewedCmd<HubNetworkPolicyRevisionActivatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubNetworkPolicyRevisionRetirePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub boundary_revision: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubNetworkPolicyRevisionRetireCmd = ReviewedCmd<HubNetworkPolicyRevisionRetirePlanArgs>;
