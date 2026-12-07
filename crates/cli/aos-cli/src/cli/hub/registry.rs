//! Arguments for `aos hub registry` subcommands.

use clap::{Args, Subcommand};

use super::{
    HubAccessArgs, HubChannelCmd, HubConfigCmd, HubPackageCmd, HubPaginationArgs, HubPublishCmd,
    ReviewedCmd, ReviewedOpCmd,
};
use crate::cli::{HubContainerCmd, HubReviewedApplyArgs, HubReviewedPlanArgs};

#[derive(Subcommand)]
pub enum HubRegistryCmd {
    /// List visible registries
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one registry
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
    /// List releases in one registry
    Releases {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Create a registry through immutable review
    Create {
        #[command(subcommand)]
        command: HubRegistryCreateCmd,
    },
    /// Update registry configuration through immutable review
    Update {
        #[command(subcommand)]
        command: HubRegistryUpdateCmd,
    },
    /// Delete a registry through immutable review
    Delete {
        #[command(subcommand)]
        command: HubRegistryDeleteCmd,
    },
    /// Manage the signed consumer cache stack
    CacheStack {
        #[command(subcommand)]
        command: HubRegistryCacheStackCmd,
    },
    /// Configure an upstream registry mirror
    Mirror {
        #[command(subcommand)]
        command: HubRegistryMirrorCmd,
    },
    /// Inspect packages in a registry
    Package {
        #[command(subcommand)]
        command: HubPackageCmd,
    },
    /// Inspect channels in a registry
    Channel {
        #[command(subcommand)]
        command: HubChannelCmd,
    },
    /// Manage registry publication sessions
    Publish {
        #[command(subcommand)]
        command: HubPublishCmd,
    },
    /// Inspect and review registry configuration changes
    Configuration {
        #[command(subcommand)]
        command: HubConfigCmd,
    },
    /// Show or draft committed registry metadata (name, description, README, support)
    Metadata {
        #[command(subcommand)]
        command: HubRegistryMetadataCmd,
    },
    /// Inspect and administer OCI container repositories
    Container {
        #[command(subcommand)]
        command: Box<HubContainerCmd>,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubRegistryCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    #[arg(long)]
    pub org: String,
    #[arg(long, default_value = "")]
    pub project: String,
    #[arg(long)]
    pub name: String,
    #[arg(long, value_parser = ["public", "internal", "private"])]
    pub visibility: Option<String>,
    #[arg(long = "trust-key")]
    pub trust_keys: Vec<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryCreateCmd = ReviewedCmd<HubRegistryCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRegistryUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    #[arg(long, value_parser = ["public", "internal", "private"])]
    pub visibility: Option<String>,
    #[arg(long, value_parser = ["allow_all", "allow_no_ai", "deny_all"])]
    pub crawl_policy: Option<String>,
    #[arg(long, conflicts_with = "clear_llms_txt")]
    pub llms_txt_body: Option<String>,
    #[arg(long, conflicts_with = "llms_txt_body")]
    pub clear_llms_txt: bool,
    #[arg(long = "trust-key", conflicts_with = "clear_trust_keys")]
    pub trust_keys: Vec<String>,
    #[arg(long, conflicts_with = "trust_keys")]
    pub clear_trust_keys: bool,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryUpdateCmd = ReviewedCmd<HubRegistryUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRegistryDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryDeleteCmd = ReviewedOpCmd<HubRegistryDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubRegistryMirrorCmd {
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
    /// Configure an upstream registry mirror through immutable review
    Set {
        #[command(subcommand)]
        command: HubRegistryMirrorSetCmd,
    },
    /// Remove an upstream registry mirror through immutable review
    Remove {
        #[command(subcommand)]
        command: HubRegistryMirrorRemoveCmd,
    },
    /// Trigger an upstream mirror sync through immutable review
    Sync {
        #[command(subcommand)]
        command: HubRegistryMirrorSyncCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubRegistryMirrorSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    #[arg(long)]
    pub source: String,
    #[arg(long)]
    pub refspec: Option<String>,
    #[arg(long)]
    pub auth_secret_ref: Option<String>,
    #[arg(long)]
    pub interval: Option<String>,
    #[arg(long, value_parser = ["required", "optional", "disabled"])]
    pub signature_policy: Option<String>,
    #[arg(long, value_parser = ["full", "pull-through"], default_value = "full")]
    pub mode: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryMirrorSetCmd = ReviewedCmd<HubRegistryMirrorSetPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRegistryMirrorRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubRegistryMirrorRemoveCmd = ReviewedCmd<HubRegistryMirrorRemovePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRegistryMirrorSyncPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubRegistryMirrorSyncCmd = ReviewedOpCmd<HubRegistryMirrorSyncPlanArgs>;

#[derive(Subcommand)]
pub enum HubRegistryCacheStackCmd {
    /// Show signed and pending consumer cache entries
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
    /// Add a managed or external consumer cache entry through immutable review
    Add {
        #[command(subcommand)]
        command: HubRegistryCacheStackAddCmd,
    },
    /// Move one cache entry before another through immutable review
    Move {
        #[command(subcommand)]
        command: HubRegistryCacheStackMoveCmd,
    },
    /// Remove one consumer cache entry through immutable review
    Remove {
        #[command(subcommand)]
        command: HubRegistryCacheStackRemoveCmd,
    },
    /// Validate the current signed stack and route pins
    Validate {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubRegistryCacheStackAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    #[arg(long, conflicts_with = "url", required_unless_present = "url")]
    pub cache: Option<String>,
    #[arg(long, conflicts_with = "cache", required_unless_present = "cache")]
    pub url: Option<String>,
    #[arg(long)]
    pub before: Option<String>,
    #[arg(long)]
    pub mirror_with: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryCacheStackAddCmd = ReviewedCmd<HubRegistryCacheStackAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRegistryCacheStackMovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    pub entry: String,
    #[arg(long)]
    pub before: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryCacheStackMoveCmd = ReviewedCmd<HubRegistryCacheStackMovePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubRegistryCacheStackRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub registry: String,
    pub entry: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubRegistryCacheStackRemoveCmd = ReviewedCmd<HubRegistryCacheStackRemovePlanArgs>;

#[derive(Subcommand)]
pub enum HubRegistryMetadataCmd {
    /// Show committed registry metadata and its Git commit resource version
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
    /// Draft a metadata changeset for a registry through immutable review
    Update {
        #[command(subcommand)]
        command: HubRegistryMetadataUpdateCmd,
    },
}

#[derive(Subcommand)]
pub enum HubRegistryMetadataUpdateCmd {
    /// Create and print an immutable registry-metadata update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        readme: Option<String>,
        #[arg(long)]
        default_release: Option<String>,
        #[arg(long)]
        support_toml: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed registry-metadata update plan
    Apply(HubReviewedApplyArgs),
}
