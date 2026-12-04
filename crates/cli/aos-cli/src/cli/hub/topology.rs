//! Arguments for `aos hub topology`, `surface`, and `instance` subcommands.

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubAccessPolicyArgs, ReviewedCmd};
use crate::cli::{HubInstanceSettingsSectionCmd, HubReviewedPlanArgs};

#[derive(Subcommand)]
pub enum HubTopologyCmd {
    /// Operate on one-shot topology cutover artifacts
    Cutover {
        #[command(subcommand)]
        command: HubTopologyCutoverCmd,
    },
}

#[derive(Subcommand)]
pub enum HubTopologyCutoverCmd {
    /// Install the exact running verifier bytes into a fresh bundle path
    MaterializeVerifier(HubTopologyCutoverMaterializeVerifierArgs),
    /// Canonicalize, digest, and sign a cutover bundle
    Generate(HubTopologyCutoverGenerateArgs),
    /// Verify schemas, canonical digests, signatures, fixtures, and semantics
    Verify(HubTopologyCutoverVerifyArgs),
}

pub use aos_hub_cutover::{
    GenerateArgs as HubTopologyCutoverGenerateArgs,
    MaterializeVerifierArgs as HubTopologyCutoverMaterializeVerifierArgs,
    VerifyArgs as HubTopologyCutoverVerifyArgs,
};

#[derive(Subcommand)]
pub enum HubInstanceCmd {
    /// Manage identity, signup, and session settings
    Identity {
        #[command(subcommand)]
        command: HubInstanceSettingsSectionCmd,
    },
    /// Manage defaults inherited by newly created resources
    ResourceDefaults {
        #[command(subcommand)]
        command: HubInstanceSettingsSectionCmd,
    },
    /// Manage site branding, announcements, and footer links
    Branding {
        #[command(subcommand)]
        command: HubInstanceSettingsSectionCmd,
    },
    /// Manage instance topology defaults
    TopologyDefaults {
        #[command(subcommand)]
        command: HubInstanceTopologyDefaultsCmd,
    },
    /// Run scheduled maintenance jobs on demand
    Maintenance {
        #[command(subcommand)]
        command: HubInstanceMaintenanceCmd,
    },
    /// Manage instance-owned OCI root routes that serve registry namespaces
    OciRoute {
        #[command(subcommand)]
        command: HubInstanceOciRouteCmd,
    },
}

#[derive(Subcommand)]
pub enum HubInstanceOciRouteCmd {
    /// List instance OCI routes
    List {
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Show one instance OCI route
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        route: String,
    },
    /// Add an instance OCI route at an endpoint's host root through immutable review
    Add {
        #[command(subcommand)]
        command: HubInstanceOciRouteAddCmd,
    },
    /// Update an instance OCI route without changing its URL through immutable review
    Update {
        #[command(subcommand)]
        command: HubInstanceOciRouteUpdateCmd,
    },
    /// Remove a disabled instance OCI route through immutable review
    Remove {
        #[command(subcommand)]
        command: HubInstanceOciRouteRemoveCmd,
    },
    /// Convert a registry-bound root OCI route into an instance OCI route through immutable review
    Convert {
        #[command(subcommand)]
        command: HubInstanceOciRouteConvertCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubInstanceOciRouteAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Use this stable identity instead of generating one
    #[arg(long)]
    pub stable_id: Option<String>,
    /// Select a stable endpoint identity
    #[arg(long)]
    pub endpoint: String,
    /// Pin an endpoint generation; defaults to the endpoint's desired generation
    #[arg(long)]
    pub endpoint_generation: Option<u64>,
    /// Serve this registry for repository names without a namespace prefix
    #[arg(long)]
    pub default_registry: Option<String>,
    /// Create the route enabled
    #[arg(long)]
    pub enabled: bool,
    /// Bind the host root's existing URL reservation instead of refusing it
    #[arg(long)]
    pub bind_existing_reservation: bool,
    #[command(flatten)]
    pub policy: HubAccessPolicyArgs,
}

pub type HubInstanceOciRouteAddCmd = ReviewedCmd<HubInstanceOciRouteAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubInstanceOciRouteUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    /// Move to another generation of the same endpoint
    #[arg(long)]
    pub endpoint_generation: Option<u64>,
    /// Serve this registry for repository names without a namespace prefix
    #[arg(long, conflicts_with = "clear_default_registry")]
    pub default_registry: Option<String>,
    /// Stop serving a default registry
    #[arg(long)]
    pub clear_default_registry: bool,
    /// Enable the route
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,
    /// Disable the route
    #[arg(long)]
    pub disable: bool,
    #[command(flatten)]
    pub policy: HubAccessPolicyArgs,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubInstanceOciRouteUpdateCmd = ReviewedCmd<HubInstanceOciRouteUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubInstanceOciRouteRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub route: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubInstanceOciRouteRemoveCmd = ReviewedCmd<HubInstanceOciRouteRemovePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubInstanceOciRouteConvertPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Registry-bound hub-proxy route that serves only OCI at a host root
    pub route: String,
    /// Use this stable identity for the new instance route
    #[arg(long)]
    pub stable_id: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubInstanceOciRouteConvertCmd = ReviewedCmd<HubInstanceOciRouteConvertPlanArgs>;

#[derive(Subcommand)]
pub enum HubInstanceMaintenanceCmd {
    /// Enqueue one scheduled maintenance job now instead of waiting for the tick
    Trigger {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Maintenance job to enqueue immediately
        #[arg(long, value_parser = [
            "dispatch_maintenance",
            "run_topology_probes",
            "recover_cache_writes",
            "recover_oci_uploads",
            "run_cache_gc",
            "rebuild_directory",
            "inventory_oci_providers",
            "probe_oci_conditional_deletes",
            "run_oci_gc",
        ])]
        job: String,
    },
}

#[derive(Subcommand)]
pub enum HubInstanceTopologyDefaultsCmd {
    /// Show exact default delivery generations
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Set one or more topology defaults through immutable review
    Set {
        #[command(subcommand)]
        command: HubInstanceTopologyDefaultsSetCmd,
    },
    /// Clear one or more topology defaults through immutable review
    Clear {
        #[command(subcommand)]
        command: HubInstanceTopologyDefaultsClearCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubInstanceTopologyDefaultsSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    #[arg(long)]
    pub domain: Option<String>,
    #[arg(long)]
    pub endpoint: Option<String>,
    #[arg(long)]
    pub gateway: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubInstanceTopologyDefaultsSetCmd = ReviewedCmd<HubInstanceTopologyDefaultsSetPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubInstanceTopologyDefaultsClearPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    #[arg(long)]
    pub domain: bool,
    #[arg(long)]
    pub endpoint: bool,
    #[arg(long)]
    pub gateway: bool,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubInstanceTopologyDefaultsClearCmd = ReviewedCmd<HubInstanceTopologyDefaultsClearPlanArgs>;

#[derive(Subcommand)]
pub enum HubSurfaceCmd {
    /// Show one surface and its resource version
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Typed registry:<slug> or cache:<slug> reference
        surface_ref: String,
    },
    /// Show placements, policies, routes, endpoints, and health as a tree
    Topology {
        #[command(flatten)]
        access: HubAccessArgs,
        surface_ref: String,
    },
    /// Explain how a URL and optional machine path resolve
    Explain {
        #[command(flatten)]
        access: HubAccessArgs,
        surface_ref: String,
        #[arg(long)]
        url: String,
        #[arg(long)]
        path: Option<String>,
        /// Select the route capability to explain
        #[arg(long, value_parser = ["web", "git", "nix_cache"], default_value = "web")]
        access_class: String,
    },
}
