//! Arguments for `aos hub` — the registry-hub control-plane client.
//!
//! These subcommands interact with a running `aos-hub` purely through
//! its public ConnectRPC API, never by touching the hub's database
//! directly. `login` uses browser-approved device authorization by default.
//! Public topology reads run anonymously; private inventory and all desired-state
//! writes use an explicit bearer or the active stored Hub profile. Mutations use typed resource
//! references, optimistic concurrency, and the shared immutable plan/apply
//! contract.
//!
//! Doc comments here are clap `--help` text; the implementation lives in
//! `commands::hub`, which drives `aos_hub_client::HubClient`.

mod auth;
mod binding;
mod cache;
mod docs;
mod domain;
mod endpoint;
mod gateway;
mod maintain;
mod network_policy;
mod org;
mod placement;
mod publication;
mod registry;
mod route;
mod topology;

#[cfg(test)]
mod tests;

pub use auth::*;
pub use binding::*;
pub use cache::*;
pub use docs::*;
pub use domain::*;
pub use endpoint::*;
pub use gateway::*;
pub use maintain::*;
pub use network_policy::*;
pub use org::*;
pub use placement::*;
pub use publication::*;
pub use registry::*;
pub use route::*;
pub use topology::*;

use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::{
    HubAccessTokenCmd, HubReviewedApplyArgs, HubReviewedOperationApplyArgs, HubSigningKeyCmd,
};

/// Generic two-step immutable review command (`plan` / `apply`) for synchronous
/// desired-state mutations.
#[derive(Subcommand)]
pub enum ReviewedCmd<P: Args> {
    /// Create and print an immutable reviewed plan
    Plan(P),
    /// Apply an exact previously reviewed plan
    Apply(HubReviewedApplyArgs),
}

/// Generic two-step immutable review command (`plan` / `apply`) for mutations
/// whose `apply` phase returns a long-running Hub operation.
#[derive(Subcommand)]
pub enum ReviewedOpCmd<P: Args> {
    /// Create and print an immutable reviewed plan
    Plan(P),
    /// Apply an exact previously reviewed plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Args, Debug, Clone, Default)]
pub struct HubAccessArgs {
    /// Hub base URL; defaults to the active profile
    #[arg(long, env = "AOS_HUB")]
    pub hub: Option<String>,
    /// Hub access JWT; defaults to AOS_HUB_TOKEN, AOS_TOKEN, or the matching stored profile
    #[arg(long, env = "AOS_HUB_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct HubPaginationArgs {
    /// Limit the number of resources returned
    #[arg(long)]
    pub page_size: Option<u32>,
    /// Continue from an opaque page token
    #[arg(long)]
    pub page_token: Option<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct HubOperationArgs {
    /// Watch the returned operation until it reaches a terminal state
    #[arg(long)]
    pub wait: bool,
    /// Stop waiting after this duration
    #[arg(long, requires = "wait")]
    pub timeout: Option<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct HubAccessPolicyArgs {
    /// Select public, hub-auth, external-provider, or private-network access
    #[arg(long, value_parser = ["public", "hub-auth", "external-provider", "private-network"])]
    pub access: Option<String>,
    /// Permit this Hub principal (repeatable)
    #[arg(long = "hub-principal")]
    pub hub_principals: Vec<String>,
    /// Permit this Hub client class (repeatable)
    #[arg(long = "hub-client-class")]
    pub hub_client_classes: Vec<String>,
    /// Select the external authorization provider kind
    #[arg(long)]
    pub external_provider_kind: Option<String>,
    /// Select the external authorization provider resource
    #[arg(long)]
    pub external_provider_resource_id: Option<String>,
    /// Pin the external authorization provider revision
    #[arg(long)]
    pub external_provider_revision: Option<String>,
    /// Add mechanism=verification-secret-ref (repeatable)
    #[arg(long = "external-client-mechanism")]
    pub external_client_mechanisms: Vec<String>,
    /// Permit this external client class (repeatable)
    #[arg(long = "external-client-class")]
    pub external_client_classes: Vec<String>,
    /// Pin the private network policy revision
    #[arg(long)]
    pub access_boundary: Option<String>,
}

#[derive(Subcommand)]
pub enum HubCmd {
    /// Set up, verify, and activate a delivery destination.
    Delivery {
        #[command(subcommand)]
        command: Box<super::HubDeliveryCmd>,
    },
    /// Sign in through browser-approved device authorization
    Login {
        /// Hub base URL (http:// or https://)
        #[arg(long, env = "AOS_HUB")]
        hub: String,
        /// Exchange a provisioning secret for a short-lived access token printed to stdout (not saved as a local profile)
        #[arg(long)]
        provisioning_token: Option<String>,
        /// Request authority at this canonical stable scope
        #[arg(long)]
        scope: Option<String>,
    },
    /// Revoke and remove a stored Hub profile
    Logout {
        /// Hub base URL; defaults to the active profile
        #[arg(long, env = "AOS_HUB")]
        hub: Option<String>,
        /// Remove the local profile without calling the remote revocation endpoint
        #[arg(long)]
        local: bool,
    },
    /// Manage stored local Hub authentication profiles
    Profile {
        #[command(subcommand)]
        command: HubProfileCmd,
    },
    /// Print starter templates for reviewed pin-resolution documents
    PinResolution {
        #[command(subcommand)]
        command: HubPinResolutionCmd,
    },
    /// Show the authenticated principal, live grants, and token authority
    Whoami {
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Diagnose Hub connectivity, credentials, server capabilities, and active operations
    Doctor {
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Declaratively plan or apply a Hub registry, storage, placement, and delivery workflow
    Setup {
        #[command(subcommand)]
        command: HubSetupCmd,
    },
    /// Inspect and govern physical storage-authority decisions
    StorageAuthority {
        #[command(subcommand)]
        command: HubStorageAuthorityCmd,
    },
    /// Manage scoped access-token generations
    AccessToken {
        #[command(subcommand)]
        command: Box<HubAccessTokenCmd>,
    },
    /// View and edit deployment-wide instance settings (needs instance admin)
    Instance {
        #[command(subcommand)]
        command: Box<HubInstanceCmd>,
    },
    /// Manage organizations (the tenant boundary)
    Org {
        #[command(subcommand)]
        command: Box<HubOrgCmd>,
    },
    /// Manage signer identity, custody, generations, and usages
    SigningKey {
        #[command(subcommand)]
        command: Box<HubSigningKeyCmd>,
    },
    /// Inspect and manage registries
    Registry {
        #[command(subcommand)]
        command: Box<HubRegistryCmd>,
    },
    /// Browse canonical package documentation through the Hub API
    Docs {
        #[command(subcommand)]
        command: Box<HubDocumentationCmd>,
    },
    /// Manage binary-cache definitions, retention, population, and garbage collection
    Cache {
        #[command(subcommand)]
        command: Box<HubCacheCmd>,
    },
    /// Manage bindings
    Binding {
        #[command(subcommand)]
        command: Box<HubBindingCmd>,
    },
    /// Inspect a registry or binary-cache surface
    Surface {
        #[command(subcommand)]
        command: Box<HubSurfaceCmd>,
    },
    /// Inspect and manage registry and binary-cache placements
    Placement {
        #[command(subcommand)]
        command: Box<HubPlacementCmd>,
    },
    /// Manage immutable placement-policy revisions
    PlacementPolicy {
        #[command(subcommand)]
        command: Box<HubPlacementPolicyCmd>,
    },
    /// Manage verified equivalence between physical placements
    PlacementEquivalence {
        #[command(subcommand)]
        command: Box<HubPlacementEquivalenceCmd>,
    },
    /// Manage DNS domains
    Domain {
        #[command(subcommand)]
        command: Box<HubDomainCmd>,
    },
    /// Manage network-boundary identities and revisions
    NetworkPolicy {
        #[command(subcommand)]
        command: Box<HubNetworkPolicyCmd>,
    },
    /// Manage endpoints
    Endpoint {
        #[command(subcommand)]
        command: Box<HubEndpointCmd>,
    },
    /// Manage gateways
    Gateway {
        #[command(subcommand)]
        command: Box<HubGatewayCmd>,
    },
    /// Manage surface routes
    Route {
        #[command(subcommand)]
        command: Box<HubRouteCmd>,
    },
    /// Inspect and control long-running Hub operations
    Operation {
        #[command(subcommand)]
        command: Box<HubOperationCmd>,
    },
    /// Inspect package assessments, scans, alerts, schedules, and dispositions on Hub
    Maintain {
        #[command(subcommand)]
        command: Box<HubMaintainCmd>,
    },
}

#[derive(Subcommand)]
pub enum HubSetupCmd {
    /// Preview the reviewed plans required by a declarative setup TOML file
    Plan {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Path to the declarative Hub setup TOML file
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
    },
    /// Execute the reviewed plan/apply workflow described by a declarative setup TOML file
    Apply {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Path to the declarative Hub setup TOML file
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
        /// Confirm non-interactive application of each generated plan
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum HubStorageAuthorityCmd {
    /// Show a physical storage authority and its desired admission state
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Stable storage-authority identifier
        authority_id: String,
    },
    /// Create a reviewed plan for a JSON-encoded StorageAuthorityDecision
    Plan {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Path to a JSON file containing a StorageAuthorityDecision object
        #[arg(short = 'f', long = "decision-file", value_name = "FILE")]
        decision_file: PathBuf,
        /// Expected authority/binding/admission version (empty or "absent" for creation)
        #[arg(long, default_value = "")]
        if_version: String,
        /// Stable idempotency key for retrying this plan request
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Apply a reviewed storage-authority decision plan
    Apply(HubReviewedApplyArgs),
}
