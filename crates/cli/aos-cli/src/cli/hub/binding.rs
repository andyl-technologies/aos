//! Arguments for `aos hub binding` subcommands.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd, ReviewedOpCmd};
use crate::cli::HubReviewedPlanArgs;

#[derive(Subcommand)]
pub enum HubBindingCmd {
    /// List the bindings under an org
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Organization slug; omit for instance-owned bindings
        #[arg(long)]
        org: Option<String>,
        /// Include bindings explicitly granted to the selected scope
        #[arg(long)]
        include_granted: bool,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Create an instance or organization binding through immutable review
    Create {
        #[command(subcommand)]
        command: HubBindingCreateCmd,
    },
    /// Show one binding
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Stable storage-binding reference
        binding_ref: String,
    },
    /// Manage purpose-scoped binding credentials
    Credential {
        #[command(subcommand)]
        command: HubBindingCredentialCmd,
    },
    /// Inspect immutable binding write revisions
    WriteRevision {
        #[command(subcommand)]
        command: HubBindingWriteRevisionCmd,
    },
    /// Grant a consumer scope access to a binding through immutable review
    Grant {
        #[command(subcommand)]
        command: HubBindingGrantCmd,
    },
    /// Revoke a consumer-scope grant through immutable review
    Revoke {
        #[command(subcommand)]
        command: HubBindingRevokeCmd,
    },
    /// Delete an unused organization binding through immutable review
    Delete {
        #[command(subcommand)]
        command: HubBindingDeleteCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubBindingCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Org slug; omit for an instance binding
    #[arg(long)]
    pub org: Option<String>,
    /// Binding name
    #[arg(long)]
    pub name: String,
    /// Stable resource identity (generated when omitted)
    #[arg(long)]
    pub stable_id: Option<String>,
    /// Backend kind: local-fs, s3, r2, or deployment-r2
    #[arg(long, value_parser = ["local-fs", "s3", "r2", "deployment-r2"])]
    pub kind: String,
    /// Absolute local-filesystem root
    #[arg(long)]
    pub root: Option<String>,
    /// Object-storage bucket
    #[arg(long)]
    pub bucket: Option<String>,
    /// Optional object prefix within the bucket
    #[arg(long)]
    pub prefix: Option<String>,
    /// Endpoint origin URL for s3/r2 (e.g. https://<acct>.r2.cloudflarestorage.com)
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Signing region for s3/r2
    #[arg(long)]
    pub region: Option<String>,
    /// Access mode for s3/r2: private (default) or public
    #[arg(long = "access", value_parser = ["public", "private"])]
    pub access_mode: Option<String>,
    /// Cloudflare Worker R2 attachment (REGISTRY_BUCKET) for deployment-r2
    #[arg(long)]
    pub bucket_binding: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubBindingCreateCmd = ReviewedCmd<HubBindingCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubBindingGrantPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub binding_ref: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubBindingGrantCmd = ReviewedCmd<HubBindingGrantPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubBindingRevokePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub binding_ref: String,
    #[arg(long)]
    pub consumer_scope: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
    /// Read a versioned exact-pin resolution document
    #[arg(long = "pin-resolution-file", value_name = "FILE")]
    pub pin_resolution_file: Option<PathBuf>,
}

pub type HubBindingRevokeCmd = ReviewedCmd<HubBindingRevokePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubBindingDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub binding_ref: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubBindingDeleteCmd = ReviewedCmd<HubBindingDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubBindingCredentialCmd {
    /// Set the current credential reference for one purpose through immutable review
    Set {
        #[command(subcommand)]
        command: HubBindingCredentialSetCmd,
    },
    /// Rotate one credential from an exact generation through immutable review
    Rotate {
        #[command(subcommand)]
        command: HubBindingCredentialRotateCmd,
    },
    /// Validate one or all purpose-scoped credentials through immutable review
    Validate {
        #[command(subcommand)]
        command: HubBindingCredentialValidateCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubBindingCredentialSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub binding_ref: String,
    #[arg(long, value_parser = ["read", "write", "delete", "list", "presign"])]
    pub purpose: String,
    /// Use this immutable operator-managed secret-provider version.
    #[arg(long)]
    pub secret_version_ref: String,
    /// Require the resolved credential to have this SHA-256 digest.
    #[arg(long)]
    pub credential_fingerprint: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubBindingCredentialSetCmd = ReviewedCmd<HubBindingCredentialSetPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubBindingCredentialRotatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub binding_ref: String,
    #[arg(long, value_parser = ["read", "write", "delete", "list", "presign"])]
    pub purpose: String,
    #[arg(long)]
    pub from_generation: u64,
    /// Use this immutable operator-managed secret-provider version.
    #[arg(long)]
    pub secret_version_ref: String,
    /// Require the resolved credential to have this SHA-256 digest.
    #[arg(long)]
    pub credential_fingerprint: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubBindingCredentialRotateCmd = ReviewedCmd<HubBindingCredentialRotatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubBindingCredentialValidatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub binding_ref: String,
    #[arg(long, value_parser = ["read", "write", "delete", "list", "presign"])]
    pub purpose: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubBindingCredentialValidateCmd = ReviewedOpCmd<HubBindingCredentialValidatePlanArgs>;

#[derive(Subcommand)]
pub enum HubBindingWriteRevisionCmd {
    /// List immutable write revisions
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        binding_ref: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one immutable write revision
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        binding_ref: String,
        revision: u64,
    },
}
