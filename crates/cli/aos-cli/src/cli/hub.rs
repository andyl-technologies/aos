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

use clap::{Args, Subcommand};
use std::path::PathBuf;

use super::{
    HubAccessTokenCmd, HubContainerCmd, HubIdentityProviderCmd, HubInstanceSettingsSectionCmd,
    HubInvitationCmd, HubOrgMemberCmd, HubOrganizationDomainCmd, HubReviewedApplyArgs,
    HubReviewedOperationApplyArgs, HubReviewedPlanArgs, HubServiceAccountCmd, HubSigningKeyCmd,
};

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
pub struct HubDirectUploadArgs {
    /// Read an explicit direct-provider origin/CIDR/public-CA policy
    #[arg(long, value_name = "FILE")]
    pub direct_provider_policy: Option<PathBuf>,
    /// Resume or create this owner-private direct upload journal
    #[arg(long, value_name = "FILE")]
    pub direct_upload_journal: Option<PathBuf>,
    /// Use a new direct upload run while preserving prior journals
    #[arg(long)]
    pub new_direct_upload_run: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct HubOptionalAccessArgs {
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
        command: super::HubDeliveryCmd,
    },
    /// Sign in through browser-approved device authorization
    Login {
        /// Hub base URL (http:// or https://)
        #[arg(long, env = "AOS_HUB")]
        hub: String,
        /// Bootstrap with an administrator-issued provisioning secret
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
        command: HubAccessTokenCmd,
    },
    /// Generate or verify topology cutover artifacts offline
    Topology {
        #[command(subcommand)]
        command: HubTopologyCmd,
    },
    /// View and edit deployment-wide instance settings (needs instance admin)
    Instance {
        #[command(subcommand)]
        command: HubInstanceCmd,
    },
    /// Manage organizations (the tenant boundary)
    Org {
        #[command(subcommand)]
        command: HubOrgCmd,
    },
    /// Manage signer identity, custody, generations, and usages
    SigningKey {
        #[command(subcommand)]
        command: HubSigningKeyCmd,
    },
    /// Inspect and manage registries
    Registry {
        #[command(subcommand)]
        command: HubRegistryCmd,
    },
    /// Browse canonical package documentation through the Hub API
    Docs {
        #[command(subcommand)]
        command: HubDocumentationCmd,
    },
    /// Manage binary-cache definitions, retention, population, and garbage collection
    Cache {
        #[command(subcommand)]
        command: HubCacheCmd,
    },
    /// Manage bindings
    Binding {
        #[command(subcommand)]
        command: HubBindingCmd,
    },
    /// Inspect a registry or binary-cache surface
    Surface {
        #[command(subcommand)]
        command: HubSurfaceCmd,
    },
    /// Inspect and manage registry and binary-cache placements
    Placement {
        #[command(subcommand)]
        command: HubPlacementCmd,
    },
    /// Manage immutable placement-policy revisions
    PlacementPolicy {
        #[command(subcommand)]
        command: HubPlacementPolicyCmd,
    },
    /// Manage verified equivalence between physical placements
    PlacementEquivalence {
        #[command(subcommand)]
        command: HubPlacementEquivalenceCmd,
    },
    /// Manage DNS domains
    Domain {
        #[command(subcommand)]
        command: HubDomainCmd,
    },
    /// Manage network-boundary identities and revisions
    NetworkPolicy {
        #[command(subcommand)]
        command: HubNetworkPolicyCmd,
    },
    /// Manage endpoints
    Endpoint {
        #[command(subcommand)]
        command: HubEndpointCmd,
    },
    /// Manage gateways
    Gateway {
        #[command(subcommand)]
        command: HubGatewayCmd,
    },
    /// Manage surface routes
    Route {
        #[command(subcommand)]
        command: HubRouteCmd,
    },
    /// Inspect and control long-running Hub operations
    Operation {
        #[command(subcommand)]
        command: HubOperationCmd,
    },
}

#[derive(Subcommand)]
pub enum HubProfileCmd {
    /// List stored local Hub profiles
    List,
    /// Show metadata for one stored Hub profile or the active profile
    Show {
        /// Hub base URL; defaults to the active profile
        origin: Option<String>,
    },
    /// Select the default active Hub profile
    Use {
        /// Hub base URL of a stored profile
        origin: String,
    },
    /// Remove a stored Hub profile locally without contacting the Hub
    Remove {
        /// Hub base URL of the stored profile to remove
        origin: String,
    },
}

#[derive(Subcommand)]
pub enum HubPinResolutionCmd {
    /// Print a ready-to-edit pin-resolution JSON template
    Template,
}

#[derive(Subcommand)]
pub enum HubDocumentationCmd {
    /// Browse native operation declarations across one release
    Abilities {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        release: Option<String>,
        #[arg(long)]
        platform: Option<String>,
    },
    /// Submit a checked desired graph and optional reporter result assertions
    Report {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Native desired package transaction
        #[arg(long)]
        transaction: PathBuf,
        /// Independent expected digest of the native transaction
        #[arg(long)]
        expected_digest: Option<String>,
        /// Optional reporter assertions of named native effect results
        #[arg(long)]
        outputs: Option<PathBuf>,
        /// Registry containing the authenticated package reference
        #[arg(long)]
        registry: String,
        /// Release pin for the package reference
        #[arg(long)]
        release: Option<String>,
        /// Package whose planned exports will be reported
        #[arg(long)]
        package: String,
        /// Exact package version
        #[arg(long)]
        version: String,
        /// Exact package platform
        #[arg(long)]
        platform: String,
        /// Enrolled deployment reporter slot
        #[arg(long)]
        deployment: String,
        /// Next strictly increasing sequence for this reporter slot
        #[arg(long)]
        sequence: u64,
        /// Current enrollment resource version of this reporter slot
        #[arg(long)]
        reporter_resource_version: u64,
        /// Report lifetime in seconds, at most 300
        #[arg(long, default_value_t = 60)]
        valid_for_seconds: u64,
    },
    /// Search package documentation
    Search {
        #[command(flatten)]
        access: HubAccessArgs,
        query: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        kind: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Fetch one exact package documentation object
    Package {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
    },
    /// List or select an exact typed option
    Option {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long = "type")]
        option_type: Option<String>,
        #[arg(long)]
        extensible: Option<bool>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Compare two package documentation versions
    Compare {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        platform: String,
    },
    /// Verify and write one exact canonical documentation object
    Fetch {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Print the canonical browser URL for one package
    Open {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
    },
    /// Configure ability deployment reporters and inspect reported overlays
    Reporter {
        #[command(subcommand)]
        command: HubDocumentationReporterCmd,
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
    Apply {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        plan_id: String,
        #[arg(long)]
        confirm_hash: String,
        #[arg(long)]
        idempotency_key: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum HubDocumentationReporterCmd {
    /// Configure an ability deployment reporter slot through immutable review
    Configure {
        #[command(subcommand)]
        command: HubDocumentationReporterConfigureCmd,
    },
    /// Fetch one reported package ability deployment overlay
    Overlay {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        deployment: String,
        #[arg(long)]
        registry_commit: String,
        #[arg(long)]
        package: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        platform: String,
    },
}

#[derive(Subcommand)]
pub enum HubDocumentationReporterConfigureCmd {
    /// Create and print an immutable ability-deployment-reporter configuration plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        deployment: String,
        #[arg(long, value_parser = ["user", "service_account"])]
        principal_kind: String,
        #[arg(long)]
        principal: String,
        #[arg(long, default_value_t = true)]
        enabled: bool,
        #[arg(long)]
        disabled: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed ability-deployment-reporter configuration plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Args, Debug, Clone)]
pub struct HubTopologyCutoverMaterializeVerifierArgs {
    /// Fresh cutover bundle directory
    #[arg(long)]
    pub bundle: PathBuf,
    /// Immutable generation recipe declaring the verifier node and path
    #[arg(long)]
    pub bundle_recipe: PathBuf,
}

#[derive(Args, Debug, Clone)]
pub struct HubTopologyCutoverVerifyArgs {
    /// Closed cutover bundle directory
    #[arg(long)]
    pub bundle: PathBuf,
    /// Bundle manifest JSON, outside the bundle directory
    #[arg(long)]
    pub bundle_manifest: PathBuf,
    /// Out-of-band Ed25519 root public key
    #[arg(long)]
    pub trusted_root_public_key: PathBuf,
    /// Out-of-band SHA-256 fingerprint of the exact root-key file bytes
    #[arg(long, value_name = "HEX")]
    pub trusted_root_sha256: String,
}

#[derive(Args, Debug, Clone)]
pub struct HubTopologyCutoverGenerateArgs {
    /// Closed cutover bundle directory
    #[arg(long)]
    pub bundle: PathBuf,
    /// Immutable source tree for generated bundle documents and schemas
    #[arg(long)]
    pub bundle_source: PathBuf,
    /// Immutable generation recipe JSON, outside the bundle directory
    #[arg(long)]
    pub bundle_recipe: PathBuf,
    /// Fresh final manifest output, outside the bundle directory
    #[arg(long)]
    pub bundle_manifest_output: PathBuf,
    /// Ed25519 PKCS#8 root signing key, outside the bundle directory
    #[arg(long)]
    pub root_signing_key: PathBuf,
    /// Ed25519 PKCS#8 plan/report signing key, outside the bundle directory
    #[arg(long)]
    pub document_signing_key: PathBuf,
    /// Ed25519 PKCS#8 verification signing key, outside the bundle directory
    #[arg(long)]
    pub verification_signing_key: PathBuf,
    /// Out-of-band Ed25519 root public key, outside the bundle directory
    #[arg(long)]
    pub trusted_root_public_key: PathBuf,
    /// Root signer identity used for the key map and final bundle
    #[arg(long)]
    pub root_signer_key_id: String,
    /// Plan/report signer identity present in the authenticated key map
    #[arg(long)]
    pub document_signer_key_id: String,
    /// Verification signer identity present in the authenticated key map
    #[arg(long)]
    pub verification_signer_key_id: String,
}

#[derive(Subcommand)]
pub enum HubProjectCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one project by materialized path
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[arg(long, default_value = "")]
        path: String,
    },
    /// Create a project through immutable review
    Create {
        #[command(subcommand)]
        command: HubProjectCreateCmd,
    },
    /// Delete an empty project through immutable review
    Delete {
        #[command(subcommand)]
        command: HubProjectDeleteCmd,
    },
}

#[derive(Subcommand)]
pub enum HubProjectCreateCmd {
    /// Create and print an immutable project-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long, default_value = "")]
        path: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed project-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubProjectDeleteCmd {
    /// Create and print an immutable project-deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long, default_value = "")]
        path: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed project-deletion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubAuditCmd {
    /// List audit log entries for an organization or explicit scope
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Organization slug to audit
        #[arg(conflicts_with = "scope", required_unless_present = "scope")]
        org: Option<String>,
        /// Canonical scope key (for example instance or org:<id>)
        #[arg(long, conflicts_with = "org", required_unless_present = "org")]
        scope: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubWebhookCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Create a webhook through immutable review
    Create {
        #[command(subcommand)]
        command: HubWebhookCreateCmd,
    },
    /// Delete a webhook through immutable review
    Delete {
        #[command(subcommand)]
        command: HubWebhookDeleteCmd,
    },
}

#[derive(Subcommand)]
pub enum HubWebhookCreateCmd {
    /// Create and print an immutable webhook-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long)]
        url: String,
        /// Subscribe to one supported event; repeat, or omit to receive all.
        #[arg(long = "event")]
        events: Vec<String>,
        /// Use this immutable operator-managed secret-provider version.
        #[arg(long)]
        secret_version_ref: String,
        /// Require the resolved signing secret to have this SHA-256 digest.
        #[arg(long)]
        credential_fingerprint: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed webhook-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubWebhookDeleteCmd {
    /// Create and print an immutable webhook-deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        id: i64,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed webhook-deletion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPackageCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        name: String,
    },
}

#[derive(Subcommand)]
pub enum HubChannelCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        name: String,
    },
}

#[derive(Subcommand)]
pub enum HubPublishCmd {
    /// List publication sessions newest first
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        /// Filter by an exact publication lifecycle state
        #[arg(long, value_parser = ["preparing", "writing_pointers", "ready", "failed", "retired"])]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Atomically publish a complete APR surface to every required placement
    Upload {
        #[command(flatten)]
        access: HubAccessArgs,
        #[command(flatten)]
        direct_upload: HubDirectUploadArgs,
        registry: String,
        /// Read a reviewed publication manifest instead of deriving one from --root.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Read every declared object below this surface root.
        #[arg(long)]
        root: PathBuf,
    },
    Begin {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        /// Read the exact publication manifest from this JSON file.
        #[arg(long)]
        manifest: PathBuf,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        publication_id: String,
    },
    Commit {
        #[command(flatten)]
        access: HubAccessArgs,
        publication_id: String,
    },
    Abort {
        #[command(flatten)]
        access: HubAccessArgs,
        publication_id: String,
    },
}

#[derive(Subcommand)]
pub enum HubConfigCmd {
    Changesets {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long, default_value = "")]
        scope: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        change_id: String,
    },
    Log {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Diff {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
    ChangeRequests {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubOperationCmd {
    /// Show one operation
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
    },
    /// List operations for one target or authorization scope
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified target, for example registry:andyl/main or cache:andyl/shared
        #[arg(
            long,
            value_name = "KIND:ID",
            conflicts_with = "scope",
            required_unless_present = "scope"
        )]
        target: Option<String>,
        /// Immutable scope, including all descendant-owned operations
        #[arg(
            long,
            value_name = "SCOPE",
            conflicts_with = "target",
            required_unless_present = "target"
        )]
        scope: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Watch an operation until terminal or timeout
    Watch {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
        #[arg(long)]
        timeout: Option<String>,
    },
    /// Request best-effort cancellation
    Cancel {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
        #[arg(long)]
        if_version: Option<String>,
    },
    /// Retry a retryable terminal operation
    Retry {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
        #[arg(long)]
        if_version: Option<String>,
        #[command(flatten)]
        operation: HubOperationArgs,
    },
}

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

#[derive(Subcommand)]
pub enum HubInstanceOciRouteAddCmd {
    /// Create and print an immutable instance-OCI-route plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Use this stable identity instead of generating one
        #[arg(long)]
        stable_id: Option<String>,
        /// Select a stable endpoint identity
        #[arg(long)]
        endpoint: String,
        /// Pin an endpoint generation; defaults to the endpoint's desired generation
        #[arg(long)]
        endpoint_generation: Option<u64>,
        /// Serve this registry for repository names without a namespace prefix
        #[arg(long)]
        default_registry: Option<String>,
        /// Create the route enabled
        #[arg(long)]
        enabled: bool,
        /// Bind the host root's existing URL reservation instead of refusing it
        #[arg(long)]
        bind_existing_reservation: bool,
        #[command(flatten)]
        policy: HubAccessPolicyArgs,
    },
    /// Apply an exact previously reviewed instance-OCI-route plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInstanceOciRouteUpdateCmd {
    /// Create and print an immutable instance-OCI-route update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        /// Move to another generation of the same endpoint
        #[arg(long)]
        endpoint_generation: Option<u64>,
        /// Serve this registry for repository names without a namespace prefix
        #[arg(long, conflicts_with = "clear_default_registry")]
        default_registry: Option<String>,
        /// Stop serving a default registry
        #[arg(long)]
        clear_default_registry: bool,
        /// Enable the route
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Disable the route
        #[arg(long)]
        disable: bool,
        #[command(flatten)]
        policy: HubAccessPolicyArgs,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed instance-OCI-route update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInstanceOciRouteRemoveCmd {
    /// Create and print an immutable instance-OCI-route removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed instance-OCI-route removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInstanceOciRouteConvertCmd {
    /// Create and print an immutable route-conversion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Registry-bound hub-proxy route that serves only OCI at a host root
        route: String,
        /// Use this stable identity for the new instance route
        #[arg(long)]
        stable_id: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed route-conversion plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubInstanceTopologyDefaultsSetCmd {
    /// Create and print an immutable instance-topology-defaults plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        gateway: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed instance-topology-defaults plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInstanceTopologyDefaultsClearCmd {
    /// Create and print an immutable instance-topology-defaults clear plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        #[arg(long)]
        domain: bool,
        #[arg(long)]
        endpoint: bool,
        #[arg(long)]
        gateway: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed instance-topology-defaults clear plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrgCmd {
    /// List visible organizations
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one organization
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
    },
    /// Create an organization through immutable review
    Create {
        #[command(subcommand)]
        command: HubOrgCreateCmd,
    },
    /// Update organization profile metadata through immutable review
    Update {
        #[command(subcommand)]
        command: HubOrgUpdateCmd,
    },
    /// Delete an organization through immutable review
    Delete {
        #[command(subcommand)]
        command: HubOrgDeleteCmd,
    },
    /// Manage organization topology defaults
    TopologyDefaults {
        #[command(subcommand)]
        command: HubOrgTopologyDefaultsCmd,
    },
    /// Manage projects owned by an organization
    Project {
        #[command(subcommand)]
        command: HubProjectCmd,
    },
    /// Inspect the organization's audit log
    Audit {
        #[command(subcommand)]
        command: HubAuditCmd,
    },
    /// Manage organization webhooks
    Webhook {
        #[command(subcommand)]
        command: HubWebhookCmd,
    },
    /// Manage organization memberships
    Member {
        #[command(subcommand)]
        command: HubOrgMemberCmd,
    },
    /// Manage organization-owned service accounts
    ServiceAccount {
        #[command(subcommand)]
        command: HubServiceAccountCmd,
    },
    /// Manage organization invitations
    Invitation {
        #[command(subcommand)]
        command: HubInvitationCmd,
    },
    /// Manage the organization OIDC identity provider
    IdentityProvider {
        #[command(subcommand)]
        command: HubIdentityProviderCmd,
    },
    /// Manage organization email-domain claims
    Domain {
        #[command(subcommand)]
        command: HubOrganizationDomainCmd,
    },
}

#[derive(Subcommand)]
pub enum HubOrgCreateCmd {
    /// Create and print an immutable organization-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        display_name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed organization-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrgUpdateCmd {
    /// Create and print an immutable organization-update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Organization slug
        org: String,
        /// Replace the display name
        #[arg(long)]
        display_name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed organization-update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrgDeleteCmd {
    /// Create and print an immutable organization-deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed organization-deletion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrgTopologyDefaultsCmd {
    /// Show exact organization topology defaults
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
    },
    /// Set one or more topology defaults through immutable review
    Set {
        #[command(subcommand)]
        command: HubOrgTopologyDefaultsSetCmd,
    },
    /// Clear one or more topology defaults through immutable review
    Clear {
        #[command(subcommand)]
        command: HubOrgTopologyDefaultsClearCmd,
    },
}

#[derive(Subcommand)]
pub enum HubOrgTopologyDefaultsSetCmd {
    /// Create and print an immutable organization-topology-defaults plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long)]
        binding: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        gateway: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed organization-topology-defaults plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrgTopologyDefaultsClearCmd {
    /// Create and print an immutable organization-topology-defaults clear plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long)]
        binding: bool,
        #[arg(long)]
        domain: bool,
        #[arg(long)]
        endpoint: bool,
        #[arg(long)]
        gateway: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed organization-topology-defaults clear plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubBindingCreateCmd {
    /// Create and print an immutable binding-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Org slug; omit for an instance binding
        #[arg(long)]
        org: Option<String>,
        /// Binding name
        #[arg(long)]
        name: String,
        /// Stable resource identity (generated when omitted)
        #[arg(long)]
        stable_id: Option<String>,
        /// Backend kind: local-fs, s3, r2, or deployment-r2
        #[arg(long, value_parser = ["local-fs", "s3", "r2", "deployment-r2"])]
        kind: String,
        /// Absolute local-filesystem root
        #[arg(long)]
        root: Option<String>,
        /// Object-storage bucket
        #[arg(long)]
        bucket: Option<String>,
        /// Optional object prefix within the bucket
        #[arg(long)]
        prefix: Option<String>,
        /// Endpoint origin URL for s3/r2 (e.g. https://<acct>.r2.cloudflarestorage.com)
        #[arg(long)]
        endpoint: Option<String>,
        /// Signing region for s3/r2
        #[arg(long)]
        region: Option<String>,
        /// Access mode for s3/r2: private (default) or public
        #[arg(long = "access", value_parser = ["public", "private"])]
        access_mode: Option<String>,
        /// Cloudflare Worker R2 attachment (REGISTRY_BUCKET) for deployment-r2
        #[arg(long)]
        bucket_binding: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed binding-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubBindingGrantCmd {
    /// Create and print an immutable binding-grant plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        binding_ref: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed binding-grant plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubBindingRevokeCmd {
    /// Create and print an immutable binding-revoke plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        binding_ref: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed binding-revoke plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubBindingDeleteCmd {
    /// Create and print an immutable binding-deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        binding_ref: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed binding-deletion plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubBindingCredentialSetCmd {
    /// Create and print an immutable binding-credential plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        binding_ref: String,
        #[arg(long, value_parser = ["read", "write", "delete", "list", "presign"])]
        purpose: String,
        /// Use this immutable operator-managed secret-provider version.
        #[arg(long)]
        secret_version_ref: String,
        /// Require the resolved credential to have this SHA-256 digest.
        #[arg(long)]
        credential_fingerprint: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed binding-credential plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubBindingCredentialRotateCmd {
    /// Create and print an immutable binding-credential rotation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        binding_ref: String,
        #[arg(long, value_parser = ["read", "write", "delete", "list", "presign"])]
        purpose: String,
        #[arg(long)]
        from_generation: u64,
        /// Use this immutable operator-managed secret-provider version.
        #[arg(long)]
        secret_version_ref: String,
        /// Require the resolved credential to have this SHA-256 digest.
        #[arg(long)]
        credential_fingerprint: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed binding-credential rotation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubBindingCredentialValidateCmd {
    /// Create and print an immutable binding-credential validation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        binding_ref: String,
        #[arg(long, value_parser = ["read", "write", "delete", "list", "presign"])]
        purpose: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed binding-credential validation plan
    Apply(HubReviewedOperationApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubDomainCmd {
    /// List domains visible at an optional organization scope
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Limit results to one organization
        #[arg(long)]
        org: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show desired and observed domain state
    #[command(alias = "status")]
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        hostname: String,
    },
    /// Add an immutable DNS hostname through immutable review
    Add {
        #[command(subcommand)]
        command: HubDomainAddCmd,
    },
    /// Configure domain DNS ownership and records
    Dns {
        #[command(subcommand)]
        command: HubDomainDnsCmd,
    },
    /// Configure domain certificate issuance
    Certificate {
        #[command(subcommand)]
        command: HubDomainCertificateCmd,
    },
    /// Verify DNS-name ownership through immutable review
    Verify {
        #[command(subcommand)]
        command: HubDomainVerifyCmd,
    },
    /// Remove an unused domain through immutable review
    Remove {
        #[command(subcommand)]
        command: HubDomainRemoveCmd,
    },
}

#[derive(Subcommand)]
pub enum HubDomainAddCmd {
    /// Create and print an immutable domain-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        hostname: String,
        #[arg(long)]
        org: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed domain-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubDomainVerifyCmd {
    /// Create and print an immutable domain-verification plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Select the domain by DNS hostname or stable identity
        #[arg(value_name = "HOSTNAME_OR_ID")]
        hostname: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed domain-verification plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubDomainRemoveCmd {
    /// Create and print an immutable domain-removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        hostname: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed domain-removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubDomainDnsCmd {
    /// Configure Hub-managed or external DNS through immutable review
    Configure {
        #[command(subcommand)]
        command: HubDomainDnsConfigureCmd,
    },
}

#[derive(Subcommand)]
pub enum HubDomainDnsConfigureCmd {
    /// Create and print an immutable domain-DNS configuration plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        hostname: String,
        #[arg(long, value_parser = ["hub-managed", "external"])]
        mode: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        zone_id: Option<String>,
        #[arg(long)]
        record_ttl: Option<u32>,
        #[arg(long)]
        expected_target: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed domain-DNS configuration plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubDomainCertificateCmd {
    /// Configure Hub-managed or external certificate issuance through immutable review
    Configure {
        #[command(subcommand)]
        command: HubDomainCertificateConfigureCmd,
    },
}

#[derive(Subcommand)]
pub enum HubDomainCertificateConfigureCmd {
    /// Create and print an immutable domain-certificate configuration plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        hostname: String,
        #[arg(long, value_parser = ["hub-managed", "external"])]
        mode: String,
        #[arg(long)]
        certificate_ref: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed domain-certificate configuration plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubNetworkPolicyAddCmd {
    /// Create and print an immutable network-policy creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        name: String,
        /// Use this stable identity instead of generating one
        #[arg(long)]
        stable_id: Option<String>,
        #[arg(long, value_parser = ["vpn", "vpc", "tunnel", "source-allowlist", "trusted-ingress"])]
        kind: String,
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        provider_account: Option<String>,
        #[arg(long)]
        resource_id: Option<String>,
        #[arg(long)]
        allowlist_id: Option<String>,
        #[arg(long)]
        listener_id: Option<String>,
        /// Require or waive protected transport for the initial revision
        #[arg(long, value_parser = ["required", "not-required"])]
        protected_transport: String,
        /// Probe-location configuration for the initial revision
        #[arg(long)]
        probe_location: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed network-policy creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubNetworkPolicyReviseCmd {
    /// Create and print an immutable network-policy revision plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        boundary: String,
        #[arg(long, value_parser = ["required", "not-required"])]
        protected_transport: Option<String>,
        #[arg(long, value_parser = ["none", "mtls", "signed-assertion"])]
        trusted_ingress: Option<String>,
        #[arg(long)]
        ca_secret_ref: Option<String>,
        #[arg(long = "client-san", conflicts_with = "clear_client_sans")]
        client_sans: Vec<String>,
        /// Replace the mTLS client-SAN set with an empty set
        #[arg(long, conflicts_with = "client_sans")]
        clear_client_sans: bool,
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        audience: Option<String>,
        #[arg(long)]
        verification_key_secret_ref: Option<String>,
        #[arg(long = "cidr", conflicts_with = "clear_cidrs")]
        cidrs: Vec<String>,
        #[arg(long, conflicts_with = "cidrs")]
        clear_cidrs: bool,
        #[arg(long, conflicts_with = "clear_probe_location")]
        probe_location: Option<String>,
        #[arg(long, conflicts_with = "probe_location")]
        clear_probe_location: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed network-policy revision plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubNetworkPolicyGrantCmd {
    /// Create and print an immutable network-policy grant plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        boundary: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed network-policy grant plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubNetworkPolicyRevokeCmd {
    /// Create and print an immutable network-policy revoke plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        boundary: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed network-policy revoke plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubNetworkPolicyRemoveCmd {
    /// Create and print an immutable network-policy removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        boundary: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed network-policy removal plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubNetworkPolicyRevisionActivateCmd {
    /// Create and print an immutable revision-activation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        boundary_revision: String,
        #[arg(long, value_parser = ["overlap", "coordinated"])]
        mode: String,
        #[arg(long, value_parser = ["yes", "no"])]
        default_for_new_plans: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed revision-activation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubNetworkPolicyRevisionRetireCmd {
    /// Create and print an immutable revision-retirement plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        boundary_revision: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed revision-retirement plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubEndpointAddCmd {
    /// Create and print an immutable endpoint-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        origin: String,
        /// Use this stable identity instead of generating one
        #[arg(long)]
        stable_id: Option<String>,
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        acknowledge_cleartext: bool,
        #[arg(long)]
        network_policy: String,
        #[arg(long, value_parser = ["hub", "external", "layer7"])]
        ingress: String,
        #[arg(long, value_parser = ["hub-native", "hub-worker", "external", "layer7"])]
        listener_provider: String,
        #[arg(long)]
        listener_resource_id: String,
        /// Record the HTTPS termination provider
        #[arg(long, value_parser = ["hub-managed", "external"])]
        tls_provider: Option<String>,
        /// Pin the certificate identity used by the termination provider
        #[arg(long)]
        certificate_ref: Option<String>,
        #[arg(long, value_parser = ["native-file", "worker-secret", "external"])]
        probe_provider: String,
        #[arg(long)]
        probe_signer_secret_ref: String,
        /// Pin the base64url-no-padding Ed25519 probe public key
        #[arg(long)]
        probe_public_key: String,
    },
    /// Apply an exact previously reviewed endpoint-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubEndpointStageCmd {
    /// Create and print an immutable endpoint-generation staging plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        endpoint: String,
        #[arg(long, value_parser = ["hub", "external", "layer7"])]
        ingress: Option<String>,
        #[arg(long)]
        boundary_revision: Option<u64>,
        #[arg(long, value_parser = ["hub-native", "hub-worker", "external", "layer7"])]
        listener_provider: Option<String>,
        #[arg(long)]
        listener_resource_id: Option<String>,
        #[arg(long, value_parser = ["hub-managed", "external"])]
        tls_provider: Option<String>,
        #[arg(long)]
        certificate_ref: Option<String>,
        #[arg(long, value_parser = ["native-file", "worker-secret", "external"])]
        probe_provider: Option<String>,
        #[arg(long)]
        probe_signer_secret_ref: Option<String>,
        /// Pin the base64url-no-padding Ed25519 probe public key
        #[arg(long)]
        probe_public_key: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed endpoint-generation staging plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubEndpointActivateCmd {
    /// Create and print an immutable endpoint-activation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        endpoint: String,
        generation: i64,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed endpoint-activation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubEndpointGrantCmd {
    /// Create and print an immutable endpoint-grant plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        endpoint: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed endpoint-grant plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubEndpointRevokeCmd {
    /// Create and print an immutable endpoint-revoke plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        endpoint: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed endpoint-revoke plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubEndpointRemoveCmd {
    /// Create and print an immutable endpoint-removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        endpoint: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed endpoint-removal plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubGatewayAddCmd {
    /// Create and print an immutable gateway-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Use this stable identity instead of generating one
        #[arg(long)]
        stable_id: Option<String>,
        #[arg(long)]
        binding: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long, default_value = "/")]
        client_base_path: String,
        #[arg(long, default_value = "/")]
        origin_prefix: String,
        #[command(flatten)]
        policy: HubAccessPolicyArgs,
    },
    /// Apply an exact previously reviewed gateway-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubGatewayUpdateCmd {
    /// Create and print an immutable gateway-update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        gateway: String,
        #[arg(long)]
        endpoint_generation: Option<u64>,
        #[arg(long)]
        client_base_path: Option<String>,
        #[arg(long)]
        origin_prefix: Option<String>,
        #[command(flatten)]
        policy: HubAccessPolicyArgs,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed gateway-update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubGatewayGrantCmd {
    /// Create and print an immutable gateway-grant plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        gateway_generation: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed gateway-grant plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubGatewayRevokeCmd {
    /// Create and print an immutable gateway-revoke plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        gateway_generation: String,
        #[arg(long)]
        consumer_scope: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
        /// Read a versioned exact-pin resolution document
        #[arg(long = "pin-resolution-file", value_name = "FILE")]
        pin_resolution_file: Option<PathBuf>,
    },
    /// Apply an exact previously reviewed gateway-revoke plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubGatewayEnableCmd {
    /// Create and print an immutable gateway-enable plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        gateway: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed gateway-enable plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubGatewayDisableCmd {
    /// Create and print an immutable gateway-disable plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        gateway: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed gateway-disable plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubGatewayRemoveCmd {
    /// Create and print an immutable gateway-removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        gateway: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed gateway-removal plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubRouteAddCmd {
    /// Create and print an immutable route-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface_ref: String,
        /// Use this stable identity instead of generating one
        #[arg(long)]
        stable_id: Option<String>,
        #[command(flatten)]
        spec: HubRouteSpecArgs,
    },
    /// Apply an exact previously reviewed route-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRouteUpdateCmd {
    /// Create and print an immutable route-update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        #[command(flatten)]
        spec: HubRouteSpecArgs,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed route-update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRouteReplaceCmd {
    /// Create and print an immutable route-replacement plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        #[command(flatten)]
        spec: HubRouteSpecArgs,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed route-replacement plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRouteEnableCmd {
    /// Create and print an immutable route-enable plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed route-enable plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRouteDisableCmd {
    /// Create and print an immutable route-disable plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed route-disable plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRouteRemoveCmd {
    /// Create and print an immutable route-removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        route: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed route-removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRouteCanonicalCmd {
    /// Create and print an immutable canonical-route advertisement plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Typed surface ref (`registry:<slug>` or `cache:<slug>`)
        surface_ref: String,
        route: String,
        #[arg(long, value_parser = ["git", "nix_cache", "web"])]
        audience: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed canonical-route advertisement plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheCmd {
    /// List binary-cache definitions
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        org: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one qualified binary-cache definition
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
    },
    /// Create one qualified binary-cache definition through immutable review
    Create {
        #[command(subcommand)]
        command: HubCacheCreateCmd,
    },
    /// Update cache identity or access posture through immutable review
    Update {
        #[command(subcommand)]
        command: HubCacheUpdateCmd,
    },
    /// Delete a cache definition through immutable review
    Delete {
        #[command(subcommand)]
        command: HubCacheDeleteCmd,
    },
    /// Manage registry-derived retention subscriptions
    Retention {
        #[command(subcommand)]
        command: HubCacheRetentionCmd,
    },
    /// Manage manual roots
    Root {
        #[command(subcommand)]
        command: HubCacheRootCmd,
    },
    /// Search and inspect cached store objects and closures
    Objects {
        #[command(subcommand)]
        command: HubCacheObjectsCmd,
    },
    /// Manage manual-root leases
    Lease {
        #[command(subcommand)]
        command: HubCacheLeaseCmd,
    },
    /// Manage population targets and runs
    Population {
        #[command(subcommand)]
        command: HubCachePopulationCmd,
    },
    /// Inspect and repair population coverage
    Coverage {
        #[command(subcommand)]
        command: HubCacheCoverageCmd,
    },
    /// Plan and apply logical garbage collection
    Gc {
        #[command(subcommand)]
        command: HubCacheGcCmd,
    },
    /// Inspect one cache's registry integrations
    Integration {
        #[command(subcommand)]
        command: HubCacheIntegrationCmd,
    },
    /// Preview independent publication, retention, and population plans
    Integrate {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref or stable id
        cache: String,
        /// Qualified registry ref
        #[arg(long)]
        registry: String,
        /// Preview adding this cache to the signed consumer stack
        #[arg(long)]
        use_for_clients: bool,
        /// Retain the registry's current catalog closure
        #[arg(long)]
        retain_current_catalog: bool,
        /// Retain the current target of this channel (repeatable)
        #[arg(long = "retain-channel")]
        retain_channels: Vec<String>,
        /// Retain this many newest releases
        #[arg(long)]
        retain_recent_releases: Option<u32>,
        /// Include prereleases in the recent-release selector
        #[arg(long, requires = "retain_recent_releases")]
        recent_include_prereleases: bool,
        /// Retain one exact release tag (repeatable)
        #[arg(long = "retain-release")]
        retain_releases: Vec<String>,
        /// Retain releases matching this semver requirement
        #[arg(long)]
        retain_semver: Option<String>,
        /// Include prereleases in the semver selector
        #[arg(long, requires = "retain_semver")]
        semver_include_prereleases: bool,
        /// Retain every indexed release
        #[arg(long)]
        retain_all_releases: bool,
        /// Preview a required or best-effort population target
        #[arg(long, value_parser = ["required", "best-effort"])]
        populate: Option<String>,
        /// Select when population runs
        #[arg(long, value_parser = ["release", "manual", "continuous"])]
        population_trigger: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum HubCacheCreateCmd {
    /// Create and print an immutable binary-cache creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// New qualified cache ref (`<org>/<cache>`)
        cache: String,
        /// Human-readable cache name
        #[arg(long)]
        name: String,
        /// Initial access posture
        #[arg(long, value_parser = ["public", "internal", "private"])]
        visibility: String,
        /// Nix substituter priority (lower is preferred)
        #[arg(long, default_value_t = 40)]
        nix_priority: u32,
        /// NAR compression advertised by this cache
        #[arg(long, value_parser = ["zstd", "xz", "none"], default_value = "zstd")]
        compression: String,
        /// Enable or disable Nix mass-query support
        #[arg(long, value_parser = ["enabled", "disabled"], default_value = "disabled")]
        mass_query: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed binary-cache creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheUpdateCmd {
    /// Create and print an immutable binary-cache update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Qualified cache ref or stable id
        cache: String,
        /// Replace the human-readable name
        #[arg(long)]
        name: Option<String>,
        /// Replace the access posture
        #[arg(long, value_parser = ["public", "internal", "private"])]
        visibility: Option<String>,
        /// Replace the Nix substituter priority
        #[arg(long)]
        nix_priority: Option<u32>,
        /// Replace the advertised NAR compression
        #[arg(long, value_parser = ["zstd", "xz", "none"])]
        compression: Option<String>,
        /// Enable or disable Nix mass-query support
        #[arg(long, value_parser = ["enabled", "disabled"])]
        mass_query: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed binary-cache update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheDeleteCmd {
    /// Create and print an immutable binary-cache deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Qualified cache ref or stable id
        cache: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed binary-cache deletion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheRetentionCmd {
    /// List retention subscriptions
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Replace one registry retention subscription through immutable review
    Set {
        #[command(subcommand)]
        command: HubCacheRetentionSetCmd,
    },
    /// Remove one registry retention subscription through immutable review
    Remove {
        #[command(subcommand)]
        command: HubCacheRetentionRemoveCmd,
    },
    /// Refresh one registry subscription through immutable review
    Refresh {
        #[command(subcommand)]
        command: HubCacheRetentionRefreshCmd,
    },
    /// Refresh all registry subscriptions on a cache through immutable review
    RefreshAll {
        #[command(subcommand)]
        command: HubCacheRetentionRefreshAllCmd,
    },
    /// Explain all active retention reasons for an object
    Explain {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        store_hash: String,
    },
    /// List active root reasons
    Roots {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubCacheRetentionSetCmd {
    /// Create and print an immutable retention-subscription plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        current_catalog: bool,
        #[arg(long = "channel", conflicts_with = "all_channel_targets")]
        channels: Vec<String>,
        #[arg(long, conflicts_with = "channels")]
        all_channel_targets: bool,
        #[arg(long)]
        recent_releases: Option<u32>,
        #[arg(long, requires = "recent_releases")]
        recent_include_prereleases: bool,
        #[arg(long = "release")]
        releases: Vec<String>,
        #[arg(long)]
        semver: Option<String>,
        #[arg(long, requires = "semver")]
        semver_include_prereleases: bool,
        #[arg(long)]
        all_releases: bool,
        #[arg(long)]
        removal_grace: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed retention-subscription plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheRetentionRemoveCmd {
    /// Create and print an immutable retention-removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed retention-removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheRetentionRefreshCmd {
    /// Create and print an immutable retention-refresh plan for one registry
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed retention-refresh plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheRetentionRefreshAllCmd {
    /// Create and print an immutable cache-wide retention-refresh plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed cache-wide retention-refresh plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheRootCmd {
    /// List manual retention roots
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one manual retention root
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        root_id: String,
    },
    /// Create an indefinite or leased manual root through immutable review
    Create {
        #[command(subcommand)]
        command: HubCacheRootCreateCmd,
    },
    /// Delete a manual root through immutable review
    Delete {
        #[command(subcommand)]
        command: HubCacheRootDeleteCmd,
    },
}

#[derive(Subcommand)]
pub enum HubCacheRootCreateCmd {
    /// Create and print an immutable manual-root creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        store_hash: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        lease_until: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed manual-root creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheRootDeleteCmd {
    /// Create and print an immutable manual-root deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        root_id: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed manual-root deletion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheLeaseCmd {
    /// Renew a root lease by creating a successor record through immutable review
    Renew {
        #[command(subcommand)]
        command: HubCacheLeaseRenewCmd,
    },
    /// Revoke an active lease through immutable review
    Revoke {
        #[command(subcommand)]
        command: HubCacheLeaseRevokeCmd,
    },
}

#[derive(Subcommand)]
pub enum HubCacheLeaseRenewCmd {
    /// Create and print an immutable lease-renewal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        root_id: String,
        #[arg(long)]
        expires: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed lease-renewal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheLeaseRevokeCmd {
    /// Create and print an immutable lease-revocation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        lease_id: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed lease-revocation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCachePopulationCmd {
    /// List population targets
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Replace one population target through immutable review
    Set {
        #[command(subcommand)]
        command: HubCachePopulationSetCmd,
    },
    /// Trigger a population operation through immutable review
    Run {
        #[command(subcommand)]
        command: HubCachePopulationRunCmd,
    },
    /// Remove one population target through immutable review
    Remove {
        #[command(subcommand)]
        command: HubCachePopulationRemoveCmd,
    },
}

#[derive(Subcommand)]
pub enum HubCachePopulationSetCmd {
    /// Create and print an immutable population-target plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: String,
        #[arg(long, value_parser = ["release", "manual", "continuous"])]
        trigger: String,
        #[arg(
            long,
            conflicts_with = "best_effort",
            required_unless_present = "best_effort"
        )]
        required: bool,
        #[arg(
            long,
            conflicts_with = "required",
            required_unless_present = "required"
        )]
        best_effort: bool,
        #[arg(long)]
        placement_policy: Option<String>,
        #[arg(long, value_parser = ["presence", "integrity", "none"])]
        validation_gate: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed population-target plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCachePopulationRunCmd {
    /// Create and print an immutable population-run plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        release: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed population-run plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCachePopulationRemoveCmd {
    /// Create and print an immutable population-target removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed population-target removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheCoverageCmd {
    /// Show current coverage state
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Run coverage validation through immutable review
    Validate {
        #[command(subcommand)]
        command: HubCacheCoverageOperationCmd,
    },
    /// Trigger coverage repair through immutable review
    Repair {
        #[command(subcommand)]
        command: HubCacheCoverageOperationCmd,
    },
}

#[derive(Subcommand)]
pub enum HubCacheCoverageOperationCmd {
    /// Create and print an immutable coverage-operation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed coverage-operation plan
    Apply(HubReviewedOperationApplyArgs),
}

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
        /// Stable key reused for every retry of this plan request
        #[arg(long, value_name = "KEY", required = true)]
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
        command: HubCacheGcPolicySetCmd,
    },
}

#[derive(Subcommand)]
pub enum HubCacheGcPolicySetCmd {
    /// Create and print an immutable GC-policy plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        unreferenced_grace: String,
        #[arg(long, conflicts_with = "clear_soft_max_bytes")]
        soft_max_bytes: Option<u64>,
        #[arg(long, conflicts_with = "soft_max_bytes")]
        clear_soft_max_bytes: bool,
        #[arg(long, conflicts_with = "clear_soft_max_objects")]
        soft_max_objects: Option<u64>,
        #[arg(long, conflicts_with = "soft_max_objects")]
        clear_soft_max_objects: bool,
        #[arg(long)]
        schedule: String,
        #[arg(long)]
        deletion_concurrency: u32,
        #[arg(long)]
        retry_initial: String,
        #[arg(long)]
        retry_max: String,
        #[arg(long)]
        retry_max_attempts: u32,
        #[arg(long)]
        tombstone_retention: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed GC-policy plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheObjectsCmd {
    /// Search cached store objects by hash or store-path substring
    Search {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
        /// Optional search substring
        #[arg(long, default_value = "")]
        query: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show metadata for one cached store object
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
        /// Nix store hash (32-char nixbase32)
        store_hash: String,
    },
    /// Inspect the transitive reference closure of one cached store object
    Closure {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified cache ref (`<org>/<cache>`) or stable id
        cache: String,
        /// Nix store hash (32-char nixbase32)
        store_hash: String,
    },
}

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

#[derive(Subcommand)]
pub enum HubCacheGcFirstSweepCmd {
    /// Create and print an immutable first-sweep acknowledgement plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        #[arg(long)]
        gc_plan_id: String,
    },
    /// Apply an exact previously reviewed first-sweep acknowledgement plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubCacheGcJobRetryCmd {
    /// Create and print an immutable deletion-job retry plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        job_id: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed deletion-job retry plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheGcJobAbandonCmd {
    /// Create and print an immutable deletion-job abandonment plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        cache: String,
        job_id: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed deletion-job abandonment plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubCacheIntegrationCmd {
    /// List registry integrations and independent effects
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one registry integration
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        cache: String,
        #[arg(long)]
        registry: String,
    },
}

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

#[derive(Subcommand)]
pub enum HubPlacementAddCmd {
    /// Create and print an immutable placement-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Typed surface: registry:<slug> or cache:<slug>
        surface: String,
        /// Stable placement name within the surface
        name: String,
        /// Stable storage-binding name
        #[arg(long = "binding")]
        binding: String,
        /// Binding-relative object prefix
        #[arg(long)]
        prefix: String,
        /// Placement kind: complete, shard, or archive
        #[arg(long, value_parser = ["complete", "shard", "archive"], default_value = "complete")]
        kind: String,
        /// Initial desired lifecycle: active or offline
        #[arg(long, value_parser = ["active", "offline"], default_value = "active")]
        desired_state: String,
        /// Enable or disable desired reads (defaults off for archive, on otherwise)
        #[arg(long, value_parser = ["enabled", "disabled"])]
        read: Option<String>,
        /// Read-selection priority (lower is preferred)
        #[arg(long, default_value_t = 0)]
        read_order: i64,
        /// Half-open 16-bit shard range in <start>-<end> form
        #[arg(long)]
        hash_range: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed placement-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementUpdateCmd {
    /// Create and print an immutable placement-update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Typed surface: registry:<slug> or cache:<slug>
        surface: String,
        /// Stable placement name within the surface
        name: String,
        /// Desired lifecycle: active or offline
        #[arg(long, value_parser = ["active", "offline"])]
        desired_state: Option<String>,
        /// Desired read selection
        #[arg(long, value_parser = ["enabled", "disabled"])]
        read: Option<String>,
        /// Read-selection priority (lower is preferred)
        #[arg(long)]
        read_order: Option<i64>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementScanCmd {
    /// Create and print an immutable placement-scan plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-scan plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementReplicateCmd {
    /// Create and print an immutable placement-replication plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        #[arg(long = "from")]
        source: String,
        #[arg(long = "to")]
        destination: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-replication plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementRepairCmd {
    /// Create and print an immutable placement-repair plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        name: String,
        #[arg(long = "from")]
        source: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-repair plan
    Apply(HubReviewedOperationApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementPromoteCmd {
    /// Create and print an immutable placement-promotion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-promotion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementRemoveCmd {
    /// Create and print an immutable placement-removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Typed surface: registry:<slug> or cache:<slug>
        surface: String,
        /// Stable placement name within the surface
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-removal plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubPlacementDrainCancelCmd {
    /// Create and print an immutable placement-drain cancellation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-drain cancellation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementPromotionCmd {
    /// Cancel a pending placement promotion through immutable review
    Cancel {
        #[command(subcommand)]
        command: HubPlacementPromotionCancelCmd,
    },
}

#[derive(Subcommand)]
pub enum HubPlacementPromotionCancelCmd {
    /// Create and print an immutable placement-promotion cancellation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-promotion cancellation plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubPlacementPolicyMutationCmd {
    /// Create and print an immutable placement-policy plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        policy: String,
        #[arg(long, value_parser = ["ordered-failover", "local-then-remote", "hash-partition"])]
        kind: String,
        #[arg(long = "member")]
        members: Vec<String>,
        #[arg(long)]
        local_boundary: Option<String>,
        #[arg(long = "local")]
        local: Vec<String>,
        #[arg(long = "remote")]
        remote: Vec<String>,
        #[arg(long = "range")]
        ranges: Vec<String>,
        #[arg(long = "complete-fallback")]
        complete_fallback: Vec<String>,
        #[arg(long)]
        allow_remote_fallback: bool,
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
        retry_on: Vec<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-policy plan
    Apply(HubReviewedApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubPlacementEquivalenceConfirmCmd {
    /// Create and print an immutable placement-equivalence confirmation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface: String,
        placement_a: String,
        placement_b: String,
        #[arg(long)]
        if_a_version: String,
        #[arg(long)]
        if_b_version: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed placement-equivalence confirmation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementEquivalenceRemoveCmd {
    /// Create and print an immutable placement-equivalence removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        equivalence: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed placement-equivalence removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubPlacementEvictionCmd {
    /// Create an immutable placement-eviction plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        surface_ref: String,
        placement: String,
        /// Require this placement resource version
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply a reviewed placement-eviction plan
    Apply(HubReviewedOperationApplyArgs),
}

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
        command: HubContainerCmd,
    },
}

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

#[derive(Subcommand)]
pub enum HubRegistryCreateCmd {
    /// Create and print an immutable registry-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        #[arg(long)]
        org: String,
        #[arg(long, default_value = "")]
        project: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_parser = ["public", "internal", "private"])]
        visibility: Option<String>,
        #[arg(long = "trust-key")]
        trust_keys: Vec<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed registry-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRegistryUpdateCmd {
    /// Create and print an immutable registry-update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, value_parser = ["public", "internal", "private"])]
        visibility: Option<String>,
        #[arg(long, value_parser = ["allow_all", "allow_no_ai", "deny_all"])]
        crawl_policy: Option<String>,
        #[arg(long, conflicts_with = "clear_llms_txt")]
        llms_txt_body: Option<String>,
        #[arg(long, conflicts_with = "llms_txt_body")]
        clear_llms_txt: bool,
        #[arg(long = "trust-key", conflicts_with = "clear_trust_keys")]
        trust_keys: Vec<String>,
        #[arg(long, conflicts_with = "trust_keys")]
        clear_trust_keys: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed registry-update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRegistryDeleteCmd {
    /// Create and print an immutable registry-deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed registry-deletion plan
    Apply(HubReviewedOperationApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubRegistryMirrorSetCmd {
    /// Create and print an immutable registry-mirror plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long)]
        source: String,
        #[arg(long)]
        refspec: Option<String>,
        #[arg(long)]
        auth_secret_ref: Option<String>,
        #[arg(long)]
        interval: Option<String>,
        #[arg(long, value_parser = ["required", "optional", "disabled"])]
        signature_policy: Option<String>,
        #[arg(long, value_parser = ["full", "pull-through"], default_value = "full")]
        mode: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed registry-mirror plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRegistryMirrorRemoveCmd {
    /// Create and print an immutable registry-mirror removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed registry-mirror removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRegistryMirrorSyncCmd {
    /// Create and print an immutable registry-mirror sync plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed registry-mirror sync plan
    Apply(HubReviewedOperationApplyArgs),
}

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

#[derive(Subcommand)]
pub enum HubRegistryCacheStackAddCmd {
    /// Create and print an immutable cache-stack add plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, conflicts_with = "url", required_unless_present = "url")]
        cache: Option<String>,
        #[arg(long, conflicts_with = "cache", required_unless_present = "cache")]
        url: Option<String>,
        #[arg(long)]
        before: Option<String>,
        #[arg(long)]
        mirror_with: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed cache-stack add plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRegistryCacheStackMoveCmd {
    /// Create and print an immutable cache-stack move plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        entry: String,
        #[arg(long)]
        before: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed cache-stack move plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubRegistryCacheStackRemoveCmd {
    /// Create and print an immutable cache-stack remove plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        entry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed cache-stack remove plan
    Apply(HubReviewedApplyArgs),
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use clap::Parser as _;

    use crate::cli::{
        Cli, Commands, HubAccessTokenCmd, HubAccessTokenIssueCmd, HubAuditCmd, HubBindingCmd,
        HubBindingCreateCmd, HubCacheCmd, HubCacheCreateCmd, HubCacheGcCmd, HubCacheGcPlanCmd,
        HubCacheRetentionCmd, HubCacheRetentionSetCmd, HubCmd, HubDomainCmd, HubEndpointCmd,
        HubIdentityProviderCmd, HubIdentityProviderSetCmd, HubInvitationCmd,
        HubInvitationCreateCmd, HubNetworkPolicyCmd, HubNetworkPolicyRevisionActivateCmd,
        HubNetworkPolicyRevisionCmd, HubOperationCmd, HubOrgCmd, HubOrganizationDomainCmd,
        HubOrganizationDomainVerifyCmd, HubPinResolutionCmd, HubPlacementAddCmd, HubPlacementCmd,
        HubPlacementDrainCancelCmd, HubPlacementDrainCmd, HubPlacementRemoveCmd, HubProfileCmd,
        HubRegistryCacheStackAddCmd, HubRegistryCacheStackCmd, HubRegistryCmd, HubRouteAddCmd,
        HubRouteCanonicalCmd, HubRouteCmd, HubServiceAccountCmd, HubServiceAccountUpdateCmd,
        HubSurfaceCmd,
    };

    fn parse_cli<I, T>(args: I) -> Result<Cli, clap::Error>
    where
        I: IntoIterator<Item = T> + Send + 'static,
        I::IntoIter: Send,
        T: Into<OsString> + Clone + Send + 'static,
    {
        std::thread::Builder::new()
            .name("hub-cli-parser".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || Cli::try_parse_from(args))
            .expect("CLI parser test thread must start")
            .join()
            .expect("CLI parser test thread must complete")
    }

    #[test]
    fn placement_list_parses_typed_surface() {
        let cli = parse_cli([
            "aos",
            "hub",
            "placement",
            "list",
            "--hub",
            "https://aos.example",
            "registry:andyl/main",
        ])
        .unwrap();
        match cli.command {
            Commands::Hub {
                command:
                    HubCmd::Placement {
                        command:
                            HubPlacementCmd::List {
                                access, surface, ..
                            },
                    },
            } => {
                assert_eq!(access.hub.as_deref(), Some("https://aos.example"));
                assert!(access.token.is_none());
                assert_eq!(surface, "registry:andyl/main");
            }
            _ => panic!("unexpected command shape"),
        }
    }

    #[test]
    fn placement_show_accepts_global_json_flag() {
        let cli = parse_cli([
            "aos",
            "--json",
            "hub",
            "placement",
            "show",
            "--hub",
            "https://aos.example",
            "cache:andyl/nix",
            "primary",
        ])
        .unwrap();
        assert!(cli.json);
        match cli.command {
            Commands::Hub {
                command:
                    HubCmd::Placement {
                        command: HubPlacementCmd::Show { surface, name, .. },
                    },
            } => {
                assert_eq!(surface, "cache:andyl/nix");
                assert_eq!(name, "primary");
            }
            _ => panic!("unexpected command shape"),
        }
    }

    #[test]
    fn placement_add_plan_accepts_normalized_desired_spec() {
        let cli = parse_cli([
            "aos",
            "hub",
            "placement",
            "add",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "placement-add-1",
            "registry:andyl/main",
            "replica-west",
            "--binding",
            "west",
            "--prefix",
            "registries/main",
            "--kind",
            "complete",
            "--read",
            "enabled",
            "--read-order",
            "20",
        ])
        .unwrap();
        match cli.command {
            Commands::Hub {
                command:
                    HubCmd::Placement {
                        command:
                            HubPlacementCmd::Add {
                                command:
                                    HubPlacementAddCmd::Plan {
                                        surface,
                                        name,
                                        kind,
                                        read,
                                        ..
                                    },
                            },
                    },
            } => {
                assert_eq!(surface, "registry:andyl/main");
                assert_eq!(name, "replica-west");
                assert_eq!(kind, "complete");
                assert_eq!(read.as_deref(), Some("enabled"));
            }
            _ => panic!("unexpected command shape"),
        }
    }

    #[test]
    fn placement_remove_plan_requires_version_and_idempotency_key() {
        let cli = parse_cli([
            "aos",
            "hub",
            "placement",
            "remove",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "remove-cold-1",
            "cache:andyl/nix",
            "cold",
            "--if-version",
            "7",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                command: HubCmd::Placement {
                    command: HubPlacementCmd::Remove {
                        command: HubPlacementRemoveCmd::Plan { .. },
                    },
                },
            }
        ));
    }

    #[test]
    fn surface_explain_requires_a_supported_access_class() {
        let cli = parse_cli([
            "aos",
            "hub",
            "surface",
            "explain",
            "cache:andyl/nix",
            "--url",
            "https://cache.example/nar/object.nar.zst",
            "--access-class",
            "nix_cache",
        ])
        .unwrap();
        match cli.command {
            Commands::Hub {
                command:
                    HubCmd::Surface {
                        command: HubSurfaceCmd::Explain { access_class, .. },
                    },
            } => assert_eq!(access_class, "nix_cache"),
            _ => panic!("unexpected command shape"),
        }

        assert!(
            parse_cli([
                "aos",
                "hub",
                "surface",
                "explain",
                "cache:andyl/nix",
                "--url",
                "https://cache.example",
                "--access-class",
                "smtp",
            ])
            .is_err()
        );
    }

    #[test]
    fn plan_rejects_apply_flags_and_apply_is_sealed() {
        assert!(
            parse_cli([
                "aos",
                "hub",
                "placement",
                "remove",
                "plan",
                "--hub",
                "https://aos.example",
                "cache:andyl/nix",
                "cold",
                "--if-version",
                "7",
                "--idempotency-key",
                "plan-1",
                "--yes",
            ])
            .is_err(),
            "plan subcommand must reject --yes"
        );

        assert!(
            parse_cli([
                "aos",
                "hub",
                "placement",
                "remove",
                "apply",
                "--hub",
                "https://aos.example",
                "--plan-id",
                "plan-1",
                "--confirm-hash",
                "sha256:abc",
                "--idempotency-key",
                "apply-1",
                "--yes",
            ])
            .is_ok()
        );

        assert!(
            parse_cli([
                "aos",
                "hub",
                "placement",
                "remove",
                "apply",
                "--hub",
                "https://aos.example",
                "cache:andyl/nix",
                "cold",
                "--plan-id",
                "plan-1",
                "--confirm-hash",
                "sha256:abc",
                "--idempotency-key",
                "apply-1",
                "--yes",
            ])
            .is_err(),
            "apply subcommand must reject positional planning arguments"
        );
    }

    #[test]
    fn retention_and_specialized_apply_accept_only_sealed_confirmation_flags() {
        for arguments in [
            vec!["cache", "retention", "set", "apply"],
            vec!["org", "update", "apply"],
            vec!["registry", "mirror", "set", "apply"],
        ] {
            let mut command = vec!["aos", "hub"];
            command.extend(arguments);
            command.extend([
                "--hub",
                "https://aos.example",
                "--plan-id",
                "plan-1",
                "--confirm-hash",
                "sha256:abc",
                "--idempotency-key",
                "apply-1",
                "--yes",
            ]);
            parse_cli(command).unwrap();
        }
    }

    #[test]
    fn placement_drain_and_cancel_expose_sealed_plan_and_apply() {
        parse_cli([
            "aos",
            "hub",
            "placement",
            "drain",
            "plan",
            "cache:andyl/nix",
            "cold",
            "--if-version",
            "7",
            "--idempotency-key",
            "drain-plan-1",
        ])
        .unwrap();

        let cli = parse_cli([
            "aos",
            "hub",
            "placement",
            "drain",
            "cancel",
            "plan",
            "--hub",
            "https://aos.example",
            "cache:andyl/nix",
            "cold",
            "--if-version",
            "7",
            "--idempotency-key",
            "drain-cancel-plan-1",
        ])
        .unwrap();
        match cli.command {
            Commands::Hub {
                command:
                    HubCmd::Placement {
                        command:
                            HubPlacementCmd::Drain {
                                command:
                                    HubPlacementDrainCmd::Cancel {
                                        command:
                                            HubPlacementDrainCancelCmd::Plan { surface, name, .. },
                                    },
                            },
                    },
            } => {
                assert_eq!(surface, "cache:andyl/nix");
                assert_eq!(name, "cold");
            }
            _ => panic!("unexpected command shape"),
        }

        assert!(
            parse_cli([
                "aos",
                "hub",
                "placement",
                "promotion",
                "cancel",
                "plan",
                "cache:andyl/nix",
                "--idempotency-key",
                "promo-cancel-1",
            ])
            .is_err(),
            "promotion cancel plan must require --if-version"
        );
    }

    #[test]
    fn binding_replaces_the_legacy_storage_binding_command() {
        let cli = parse_cli([
            "aos",
            "hub",
            "binding",
            "list",
            "--hub",
            "https://aos.example",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                command: HubCmd::Binding {
                    command: HubBindingCmd::List { .. }
                }
            }
        ));
        assert!(
            parse_cli([
                "aos",
                "hub",
                "storage-binding",
                "list",
                "--hub",
                "https://aos.example",
                "--org",
                "andyl",
            ])
            .is_err()
        );
    }

    #[test]
    fn binding_accepts_worker_native_r2_bindings() {
        let cli = parse_cli([
            "aos",
            "hub",
            "binding",
            "create",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "binding-r2-1",
            "--name",
            "worker-objects",
            "--stable-id",
            "storage-binding:worker-objects",
            "--kind",
            "deployment-r2",
            "--bucket-binding",
            "REGISTRY_BUCKET",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                command: HubCmd::Binding {
                    command: HubBindingCmd::Create {
                        command: HubBindingCreateCmd::Plan {
                            stable_id: Some(ref stable_id),
                            bucket_binding: Some(ref binding),
                            org: None,
                            ..
                        }
                    }
                }
            } if stable_id == "storage-binding:worker-objects" && binding == "REGISTRY_BUCKET"
        ));
    }

    #[test]
    fn binding_list_accepts_instance_scope_without_an_organization() {
        let list = parse_cli([
            "aos",
            "hub",
            "binding",
            "list",
            "--hub",
            "https://aos.example",
        ])
        .unwrap();
        assert!(matches!(
            list.command,
            Commands::Hub {
                command: HubCmd::Binding {
                    command: HubBindingCmd::List { org: None, .. }
                }
            }
        ));

        let create = parse_cli([
            "aos",
            "hub",
            "binding",
            "create",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "binding-fs-1",
            "--name",
            "native-storage",
            "--kind",
            "local-fs",
            "--root",
            "/var/lib/aos-hub/storage",
        ])
        .unwrap();
        assert!(matches!(
            create.command,
            Commands::Hub {
                command: HubCmd::Binding {
                    command: HubBindingCmd::Create {
                        command: HubBindingCreateCmd::Plan { org: None, .. }
                    }
                }
            }
        ));
    }

    #[test]
    fn direct_route_accepts_exact_gateway_generation() {
        let cli = parse_cli([
            "aos",
            "hub",
            "route",
            "add",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "route-direct-1",
            "cache:andyl/main",
            "--endpoint",
            "cache.example@3",
            "--mode",
            "direct",
            "--placement",
            "primary",
            "--gateway",
            "r2-public@7",
            "--serves",
            "cache",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                command: HubCmd::Route {
                    command: HubRouteCmd::Add {
                        command: HubRouteAddCmd::Plan { .. }
                    }
                }
            }
        ));
    }

    #[test]
    fn route_accepts_oci_capability() {
        let cli = parse_cli([
            "aos",
            "hub",
            "route",
            "add",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "route-oci-1",
            "registry:andyl/main",
            "--endpoint",
            "registry.example@3",
            "--mode",
            "hub-proxy",
            "--placement",
            "primary",
            "--serves",
            "oci",
        ])
        .unwrap();
        let Commands::Hub {
            command:
                HubCmd::Route {
                    command:
                        HubRouteCmd::Add {
                            command: HubRouteAddCmd::Plan { spec, .. },
                        },
                },
        } = cli.command
        else {
            panic!("expected route add plan command");
        };
        assert_eq!(spec.serves, vec!["oci"]);
    }

    #[test]
    fn route_advertisement_requires_a_typed_surface() {
        let cli = parse_cli([
            "aos",
            "hub",
            "route",
            "canonical",
            "plan",
            "registry:andyl/main",
            "route:public",
            "--audience",
            "nix_cache",
            "--idempotency-key",
            "route-canonical-1",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                command: HubCmd::Route {
                    command: HubRouteCmd::Canonical {
                        command: HubRouteCanonicalCmd::Plan {
                            ref surface_ref,
                            ref route,
                            ref audience,
                            ..
                        }
                    }
                }
            } if surface_ref == "registry:andyl/main"
                && route == "route:public"
                && audience == "nix_cache"
        ));
    }

    #[test]
    fn boundary_activation_requires_an_explicit_default_choice() {
        assert!(
            parse_cli([
                "aos",
                "hub",
                "network-policy",
                "revision",
                "activate",
                "plan",
                "--hub",
                "https://aos.example",
                "--idempotency-key",
                "boundary-activate-1",
                "corp@2",
                "--mode",
                "overlap",
            ])
            .is_err()
        );
        let parsed = parse_cli([
            "aos",
            "hub",
            "network-policy",
            "revision",
            "activate",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "boundary-activate-1",
            "corp@2",
            "--mode",
            "overlap",
            "--default-for-new-plans",
            "yes",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::NetworkPolicy {
                    command: HubNetworkPolicyCmd::Revision {
                        command: HubNetworkPolicyRevisionCmd::Activate {
                            command: HubNetworkPolicyRevisionActivateCmd::Plan { .. }
                        }
                    }
                }
            }
        ));
    }

    #[test]
    fn cache_retention_is_independent_from_consumer_publication() {
        let parsed = parse_cli([
            "aos",
            "hub",
            "cache",
            "retention",
            "set",
            "plan",
            "nix",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "retention-set-1",
            "--registry",
            "andyl/main",
            "--recent-releases",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::Cache {
                    command: HubCacheCmd::Retention {
                        command: HubCacheRetentionCmd::Set {
                            command: HubCacheRetentionSetCmd::Plan { .. }
                        }
                    }
                }
            }
        ));
    }

    #[test]
    fn binary_cache_definition_has_plan_apply_crud() {
        let parsed = parse_cli([
            "aos",
            "hub",
            "cache",
            "create",
            "plan",
            "andyl/nix",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "cache-create-1",
            "--name",
            "Nix cache",
            "--visibility",
            "private",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::Cache {
                    command: HubCacheCmd::Create {
                        command: HubCacheCreateCmd::Plan { .. }
                    }
                }
            }
        ));
    }

    #[test]
    fn cache_gc_supports_plan_plan_show_and_sealed_apply() {
        let planned = parse_cli([
            "aos",
            "hub",
            "cache",
            "gc",
            "plan",
            "andyl/nix",
            "--idempotency-key",
            "gc-plan-1",
        ])
        .unwrap();
        assert!(matches!(
            planned.command,
            Commands::Hub {
                command: HubCmd::Cache {
                    command: HubCacheCmd::Gc {
                        command: HubCacheGcCmd::Plan {
                            cache: Some(ref cache),
                            idempotency_key: Some(ref key),
                            command: None,
                            ..
                        }
                    }
                }
            } if cache == "andyl/nix" && key == "gc-plan-1"
        ));

        let shown = parse_cli([
            "aos",
            "hub",
            "cache",
            "gc",
            "plan",
            "show",
            "andyl/nix",
            "plan-42",
        ])
        .unwrap();
        assert!(matches!(
            shown.command,
            Commands::Hub {
                command: HubCmd::Cache {
                    command: HubCacheCmd::Gc {
                        command: HubCacheGcCmd::Plan {
                            command: Some(HubCacheGcPlanCmd::Show {
                                ref cache,
                                ref plan_id,
                                ..
                            }),
                            ..
                        }
                    }
                }
            } if cache == "andyl/nix" && plan_id == "plan-42"
        ));

        parse_cli([
            "aos",
            "hub",
            "cache",
            "gc",
            "apply",
            "--plan-id",
            "plan-42",
            "--confirm-hash",
            "sha256:abc",
            "--idempotency-key",
            "gc-apply-1",
            "--yes",
            "--wait",
        ])
        .unwrap();
    }

    #[test]
    fn registry_cache_stack_accepts_one_typed_source() {
        let parsed = parse_cli([
            "aos",
            "hub",
            "registry",
            "cache-stack",
            "add",
            "plan",
            "andyl/main",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "stack-add-1",
            "--cache",
            "nix",
            "--before",
            "cache-entry-2",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::Registry {
                    command: HubRegistryCmd::CacheStack {
                        command: HubRegistryCacheStackCmd::Add {
                            command: HubRegistryCacheStackAddCmd::Plan { .. }
                        }
                    }
                }
            }
        ));
        assert!(
            parse_cli([
                "aos",
                "hub",
                "registry",
                "cache-stack",
                "add",
                "plan",
                "andyl/main",
                "--hub",
                "https://aos.example",
                "--idempotency-key",
                "stack-add-2",
                "--cache",
                "nix",
                "--url",
                "https://cache.example",
            ])
            .is_err()
        );
    }

    #[test]
    fn profile_and_pin_resolution_template_commands_parse() {
        assert!(matches!(
            parse_cli(["aos", "hub", "profile", "list"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Profile {
                    command: HubProfileCmd::List
                }
            }
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "profile", "show"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Profile {
                    command: HubProfileCmd::Show { origin: None }
                }
            }
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "profile", "use", "https://hub.staging.example"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Profile {
                    command: HubProfileCmd::Use { ref origin }
                }
            } if origin == "https://hub.staging.example"
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "profile", "remove", "https://hub.staging.example"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Profile {
                    command: HubProfileCmd::Remove { ref origin }
                }
            } if origin == "https://hub.staging.example"
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "pin-resolution", "template"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::PinResolution {
                    command: HubPinResolutionCmd::Template
                }
            }
        ));
    }

    #[test]
    fn org_audit_list_requires_org_or_explicit_scope() {
        assert!(parse_cli(["aos", "hub", "org", "audit", "list"]).is_err());
        assert!(matches!(
            parse_cli(["aos", "hub", "org", "audit", "list", "andyl"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Org {
                    command: HubOrgCmd::Audit {
                        command: HubAuditCmd::List {
                            org: Some(ref org),
                            scope: None,
                            ..
                        }
                    }
                }
            } if org == "andyl"
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "org", "audit", "list", "--scope", "instance"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Org {
                    command: HubOrgCmd::Audit {
                        command: HubAuditCmd::List {
                            org: None,
                            scope: Some(ref scope),
                            ..
                        }
                    }
                }
            } if scope == "instance"
        ));
    }

    #[test]
    fn status_is_a_hidden_alias_for_show_on_domain_endpoint_and_network_policy() {
        assert!(matches!(
            parse_cli(["aos", "hub", "domain", "status", "cdn.example"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Domain {
                    command: HubDomainCmd::Show { ref hostname, .. }
                }
            } if hostname == "cdn.example"
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "endpoint", "status", "endpoint:1"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::Endpoint {
                    command: HubEndpointCmd::Show { ref endpoint, .. }
                }
            } if endpoint == "endpoint:1"
        ));
        assert!(matches!(
            parse_cli(["aos", "hub", "network-policy", "status", "corp"])
                .unwrap()
                .command,
            Commands::Hub {
                command: HubCmd::NetworkPolicy {
                    command: HubNetworkPolicyCmd::Show { ref boundary, .. }
                }
            } if boundary == "corp"
        ));
    }

    #[test]
    fn legacy_cache_commands_are_removed_at_the_parser_boundary() {
        for removed in [
            "link",
            "unlink",
            "change-storage",
            "gc-policy",
            "pin",
            "unpin",
        ] {
            assert!(
                parse_cli([
                    "aos",
                    "hub",
                    "cache",
                    removed,
                    "nix",
                    "--hub",
                    "https://aos.example",
                ])
                .is_err(),
                "legacy cache command unexpectedly parsed: {removed}"
            );
        }
    }

    #[test]
    fn access_tokens_are_scope_owned_and_registry_token_nesting_is_removed() {
        let parsed = parse_cli([
            "aos",
            "hub",
            "access-token",
            "issue",
            "plan",
            "registry:0123456789abcdef0123456789abcdef",
            "--hub",
            "https://aos.example",
            "--owner",
            "service_account:andyl/publisher",
            "--permission",
            "publish",
            "--comment",
            "release publisher",
            "--idempotency-key",
            "plan-release-publisher",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::AccessToken {
                    command: HubAccessTokenCmd::Issue {
                        command: HubAccessTokenIssueCmd::Plan { .. }
                    }
                }
            }
        ));
        assert!(parse_cli(["aos", "hub", "registry", "token"]).is_err());
    }

    #[test]
    fn service_accounts_expose_inventory_and_reviewed_lifecycle_commands() {
        let parsed = parse_cli([
            "aos",
            "hub",
            "org",
            "service-account",
            "update",
            "plan",
            "andyl",
            "publisher",
            "--new-name",
            "release-publisher",
            "--if-version",
            "sha256:0123456789abcdef",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "rename-release-publisher",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::Org {
                    command: HubOrgCmd::ServiceAccount {
                        command: HubServiceAccountCmd::Update {
                            command: HubServiceAccountUpdateCmd::Plan { .. }
                        }
                    },
                    ..
                }
            }
        ));

        for command in ["list", "show", "create", "update", "delete"] {
            assert!(
                parse_cli(["aos", "hub", "service-account", command]).is_err(),
                "top-level service-account command unexpectedly parsed: {command}"
            );
        }
    }

    #[test]
    fn invitations_are_organization_scoped_and_reviewed() {
        let parsed = parse_cli([
            "aos",
            "hub",
            "org",
            "invitation",
            "create",
            "plan",
            "andyl",
            "new.member@example.test",
            "--scope",
            "org:0123456789abcdef0123456789abcdef",
            "--role",
            "developer",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "invite-new-member",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Commands::Hub {
                command: HubCmd::Org {
                    command: HubOrgCmd::Invitation {
                        command: HubInvitationCmd::Create {
                            command: HubInvitationCreateCmd::Plan { .. }
                        }
                    },
                    ..
                }
            }
        ));
        assert!(parse_cli(["aos", "hub", "invitation", "list"]).is_err());
    }

    #[test]
    fn organization_sso_has_separate_provider_and_domain_resources() {
        let provider = parse_cli([
            "aos",
            "hub",
            "org",
            "identity-provider",
            "set",
            "plan",
            "andyl",
            "--issuer",
            "https://idp.example.test",
            "--authorization-endpoint",
            "https://idp.example.test/authorize",
            "--token-endpoint",
            "https://idp.example.test/token",
            "--jwks-uri",
            "https://idp.example.test/jwks",
            "--client-id",
            "hub",
            "--if-version",
            "absent",
            "--idempotency-key",
            "plan-idp",
        ])
        .unwrap();
        assert!(matches!(
            provider.command,
            Commands::Hub {
                command: HubCmd::Org {
                    command: HubOrgCmd::IdentityProvider {
                        command: HubIdentityProviderCmd::Set {
                            command: HubIdentityProviderSetCmd::Plan { .. }
                        }
                    },
                    ..
                }
            }
        ));

        let domain = parse_cli([
            "aos",
            "hub",
            "org",
            "domain",
            "verify",
            "plan",
            "andyl",
            "login.example.test",
            "--if-version",
            "1",
            "--idempotency-key",
            "plan-domain-verify",
        ])
        .unwrap();
        assert!(matches!(
            domain.command,
            Commands::Hub {
                command: HubCmd::Org {
                    command: HubOrgCmd::Domain {
                        command: HubOrganizationDomainCmd::Verify {
                            command: HubOrganizationDomainVerifyCmd::Plan { .. }
                        }
                    },
                    ..
                }
            }
        ));
        assert!(parse_cli(["aos", "hub", "org", "sso"]).is_err());
    }

    #[test]
    fn operation_inventory_requires_one_explicit_selector() {
        let target = parse_cli([
            "aos",
            "hub",
            "operation",
            "list",
            "--target",
            "registry:andyl/main",
        ])
        .unwrap();
        assert!(matches!(
            target.command,
            Commands::Hub {
                command: HubCmd::Operation {
                    command: HubOperationCmd::List {
                        target: Some(_),
                        scope: None,
                        ..
                    }
                }
            }
        ));

        let scope = parse_cli([
            "aos",
            "hub",
            "operation",
            "list",
            "--scope",
            "org:0123456789abcdef0123456789abcdef",
        ])
        .unwrap();
        assert!(matches!(
            scope.command,
            Commands::Hub {
                command: HubCmd::Operation {
                    command: HubOperationCmd::List {
                        target: None,
                        scope: Some(_),
                        ..
                    }
                }
            }
        ));

        assert!(parse_cli(["aos", "hub", "operation", "list", "registry:andyl/main"]).is_err());
        assert!(
            parse_cli([
                "aos",
                "hub",
                "operation",
                "list",
                "--target",
                "registry:andyl/main",
                "--scope",
                "instance",
            ])
            .is_err()
        );
    }

    #[test]
    fn owner_scoped_families_have_no_top_level_aliases() {
        for removed in [
            "project", "audit", "webhook", "identity", "package", "channel", "publish", "config",
        ] {
            let error = parse_cli(["aos", "hub", removed])
                .err()
                .expect("removed top-level family must be rejected");
            assert!(
                error.to_string().contains("unrecognized subcommand"),
                "removed top-level family unexpectedly parsed: {removed}"
            );
        }

        parse_cli([
            "aos",
            "hub",
            "org",
            "project",
            "list",
            "--hub",
            "https://aos.example",
            "andyl",
        ])
        .unwrap();
        parse_cli([
            "aos",
            "hub",
            "registry",
            "package",
            "list",
            "--hub",
            "https://aos.example",
            "andyl/main",
        ])
        .unwrap();
    }

    #[test]
    fn direct_upload_flags_are_scoped_to_upload_and_release_commands() {
        assert!(
            parse_cli([
                "aos",
                "hub",
                "whoami",
                "--hub",
                "https://aos.example",
                "--direct-provider-policy",
                "preferred",
            ])
            .is_err(),
            "direct-upload flags must not leak onto non-upload commands"
        );

        parse_cli([
            "aos",
            "hub",
            "registry",
            "publish",
            "upload",
            "--hub",
            "https://aos.example",
            "--root",
            "/tmp/surface",
            "andyl/main",
            "--direct-provider-policy",
            "preferred",
            "--new-direct-upload-run",
        ])
        .unwrap();

        parse_cli([
            "aos",
            "maintain",
            "release",
            "advance",
            "--to",
            "staging",
            "--direct-provider-policy",
            "required",
        ])
        .unwrap();
    }

    #[test]
    fn parity_profile_setup_and_doctor_commands_parse() {
        for argv in [
            vec!["aos", "hub", "profile", "list"],
            vec!["aos", "hub", "profile", "show"],
            vec!["aos", "hub", "profile", "use", "https://hub.example"],
            vec!["aos", "hub", "profile", "remove", "https://hub.example"],
            vec!["aos", "hub", "logout", "--local"],
            vec!["aos", "hub", "doctor", "--hub", "https://hub.example"],
            vec![
                "aos",
                "hub",
                "setup",
                "plan",
                "-f",
                "hub.toml",
                "--hub",
                "https://hub.example",
            ],
            vec![
                "aos",
                "hub",
                "setup",
                "apply",
                "-f",
                "hub.toml",
                "--hub",
                "https://hub.example",
            ],
            vec![
                "aos",
                "hub",
                "org",
                "member",
                "list",
                "--scope",
                "org:andyl",
                "--principal-kind",
                "user",
            ],
            vec!["aos", "hub", "org", "audit", "list", "--scope", "instance"],
            vec!["aos", "hub", "org", "audit", "list", "andyl"],
            vec!["aos", "hub", "storage-authority", "show", "primary"],
            vec![
                "aos",
                "hub",
                "registry",
                "metadata",
                "show",
                "andyl/main",
            ],
            vec![
                "aos",
                "hub",
                "registry",
                "metadata",
                "update",
                "plan",
                "andyl/main",
                "--name",
                "Main Registry",
                "--if-version",
                "deadbeef",
                "--idempotency-key",
                "k1",
            ],
            vec![
                "aos",
                "hub",
                "registry",
                "metadata",
                "update",
                "apply",
                "--plan-id",
                "p1",
                "--confirm-hash",
                "h1",
                "--idempotency-key",
                "k1",
            ],
            vec![
                "aos",
                "hub",
                "cache",
                "objects",
                "search",
                "andyl/cache",
                "--query",
                "glibc",
            ],
            vec![
                "aos",
                "hub",
                "placement",
                "write-authority",
                "show",
                "registry:andyl/main",
            ],
            vec![
                "aos",
                "hub",
                "placement",
                "write-authority",
                "remove",
                "plan",
                "registry:andyl/main",
                "--if-version",
                "7",
                "--idempotency-key",
                "k1",
            ],
            vec![
                "aos",
                "hub",
                "placement",
                "write-authority",
                "remove",
                "apply",
                "--plan-id",
                "p1",
                "--confirm-hash",
                "h1",
                "--idempotency-key",
                "k1",
            ],
            vec![
                "aos",
                "hub",
                "docs",
                "reporter",
                "configure",
                "plan",
                "--registry",
                "andyl/main",
                "--deployment",
                "prod",
                "--principal-kind",
                "service_account",
                "--principal",
                "andyl/reporter",
                "--idempotency-key",
                "k1",
            ],
            vec![
                "aos",
                "hub",
                "docs",
                "reporter",
                "configure",
                "apply",
                "--plan-id",
                "p1",
                "--confirm-hash",
                "h1",
                "--idempotency-key",
                "k1",
            ],
            vec![
                "aos",
                "hub",
                "registry",
                "container",
                "gc",
                "apply",
                "--plan-id",
                "p1",
                "--confirm-hash",
                "h1",
                "--idempotency-key",
                "k1",
                "--wait",
                "--timeout",
                "2m",
            ],
        ] {
            parse_cli(argv.clone()).unwrap_or_else(|err| {
                panic!("failed to parse parity command {argv:?}: {err}")
            });
        }
    }
}
