//! Arguments for `aos hub endpoint` subcommands.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd};
use crate::cli::HubReviewedPlanArgs;

#[derive(Subcommand)]
pub enum HubEndpointCmd {
    /// List endpoints
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        org: Option<String>,
        /// Include endpoints explicitly granted to the selected scope
        #[arg(long)]
        include_granted: bool,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show typed origin and desired/observed state
    #[command(alias = "status")]
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        endpoint: String,
    },
    /// List every immutable generation of an endpoint
    Generations {
        #[command(flatten)]
        access: HubAccessArgs,
        endpoint: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one immutable endpoint generation
    Generation {
        #[command(flatten)]
        access: HubAccessArgs,
        endpoint: String,
        generation: i64,
    },
    /// Add an endpoint with an exact network policy through immutable review
    Add {
        #[command(subcommand)]
        command: HubEndpointAddCmd,
    },
    /// Stage a new immutable endpoint generation through immutable review
    Stage {
        #[command(subcommand)]
        command: HubEndpointStageCmd,
    },
    /// Select one previously staged endpoint generation through immutable review
    Activate {
        #[command(subcommand)]
        command: HubEndpointActivateCmd,
    },
    /// Grant the desired endpoint generation to a consumer scope through immutable review
    Grant {
        #[command(subcommand)]
        command: HubEndpointGrantCmd,
    },
    /// Revoke an exact endpoint-generation grant through immutable review
    Revoke {
        #[command(subcommand)]
        command: HubEndpointRevokeCmd,
    },
    /// Remove an unused endpoint identity through immutable review
    Remove {
        #[command(subcommand)]
        command: HubEndpointRemoveCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubEndpointAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub origin: String,
    /// Use this stable identity instead of generating one
    #[arg(long)]
    pub stable_id: Option<String>,
    #[arg(long)]
    pub org: Option<String>,
    #[arg(long)]
    pub acknowledge_cleartext: bool,
    #[arg(long)]
    pub network_policy: String,
    #[arg(long, value_parser = ["hub", "external", "layer7"])]
    pub ingress: String,
    #[arg(long, value_parser = ["hub-native", "hub-worker", "external", "layer7"])]
    pub listener_provider: String,
    #[arg(long)]
    pub listener_resource_id: String,
    /// Record the HTTPS termination provider
    #[arg(long, value_parser = ["hub-managed", "external"])]
    pub tls_provider: Option<String>,
    /// Pin the certificate identity used by the termination provider
    #[arg(long)]
    pub certificate_ref: Option<String>,
    #[arg(long, value_parser = ["native-file", "worker-secret", "external"])]
    pub probe_provider: String,
    #[arg(long)]
    pub probe_signer_secret_ref: String,
    /// Pin the base64url-no-padding Ed25519 probe public key
    #[arg(long)]
    pub probe_public_key: String,
}

pub type HubEndpointAddCmd = ReviewedCmd<HubEndpointAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubEndpointStagePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub endpoint: String,
    #[arg(long, value_parser = ["hub", "external", "layer7"])]
    pub ingress: Option<String>,
    #[arg(long)]
    pub boundary_revision: Option<u64>,
    #[arg(long, value_parser = ["hub-native", "hub-worker", "external", "layer7"])]
    pub listener_provider: Option<String>,
    #[arg(long)]
    pub listener_resource_id: Option<String>,
    #[arg(long, value_parser = ["hub-managed", "external"])]
    pub tls_provider: Option<String>,
    #[arg(long)]
    pub certificate_ref: Option<String>,
    #[arg(long, value_parser = ["native-file", "worker-secret", "external"])]
    pub probe_provider: Option<String>,
    #[arg(long)]
    pub probe_signer_secret_ref: Option<String>,
    /// Pin the base64url-no-padding Ed25519 probe public key
    #[arg(long)]
    pub probe_public_key: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubEndpointStageCmd = ReviewedCmd<HubEndpointStagePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubEndpointActivatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub endpoint: String,
    pub generation: i64,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubEndpointActivateCmd = ReviewedCmd<HubEndpointActivatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubEndpointGrantPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub endpoint: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubEndpointGrantCmd = ReviewedCmd<HubEndpointGrantPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubEndpointRevokePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub endpoint: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubEndpointRevokeCmd = ReviewedCmd<HubEndpointRevokePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubEndpointRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub endpoint: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubEndpointRemoveCmd = ReviewedCmd<HubEndpointRemovePlanArgs>;
