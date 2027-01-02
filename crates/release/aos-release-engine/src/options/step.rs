//! Explicit leaf release step options for planning, building, finalization, and verification.

use std::path::PathBuf;

use super::{
    ReleaseBootstrapArgs, ReleaseChannelCommand, ReleaseComposeSurfaceArgs, ReleasePublishArgs,
    ReleaseQualifyRunArgs, ReleaseRecordArgs, ReleaseTimestampCommand, ReleaseTufArgs,
};

/// Explicit leaf release step subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseStepCommand {
    /// Inspect cases or execute an exact qualification request
    #[cfg_attr(feature = "clap", command(subcommand))]
    Qualification(ReleaseQualificationCommand),
    /// Print the destination table, or one destination's profile and gates
    Contract(ReleaseContractArgs),
    /// Derive and freeze a release plan from Git and the Nix inventory
    Plan(ReleasePlanArgs),
    /// Realize and repeat-check every planned Nix output
    Build(ReleaseBuildArgs),
    /// Assemble finalized release inputs into a closed unsigned payload
    Assemble(ReleaseAssembleArgs),
    /// Reconcile and display an append-only release journal
    Status(ReleaseStatusArgs),
    /// Exercise and audit a configured external signing provider
    #[cfg_attr(feature = "clap", command(subcommand))]
    Signer(ReleaseSignerCommand),
    /// Sign one multi-party threshold signing request with a single key
    SignShare(ReleaseSignShareArgs),
    /// Finalize one Linux image assembly through external signers
    FinalizeImage(ReleaseFinalizeImageArgs),
    /// Author one isolated registry tree and emit its review transaction
    PrepareRegistry(ReleasePrepareRegistryArgs),
    /// Commit and sign one reviewed isolated canonical registry release
    FinalizeRegistry(ReleaseFinalizeRegistryArgs),
    /// Close and threshold-sign one release bundle
    Finalize(ReleaseFinalizeArgs),
    /// Generate and externally sign the complete static Nix cache
    FinalizeCache(ReleaseFinalizeCacheArgs),
    /// Renew or publish short-lived TUF timestamp metadata
    #[cfg_attr(feature = "clap", command(subcommand))]
    Timestamp(ReleaseTimestampCommand),
    /// Construct immutable role-separated TUF repository metadata
    Tuf(ReleaseTufArgs),
    /// Compose registry, release target, and TUF bytes for one destination
    ComposeSurface(ReleaseComposeSurfaceArgs),
    /// Publish the finalized bundle to one destination's surface
    Publish(ReleasePublishArgs),
    /// Execute and sign one destination's qualification phase
    QualifyRun(ReleaseQualifyRunArgs),
    /// Compose the public release record from signed staging qualification
    Record(ReleaseRecordArgs),
    /// Install one approved first registry base on an empty surface
    Bootstrap(ReleaseBootstrapArgs),
    /// Advance a rollout ring or complete a destination's rollout
    #[cfg_attr(feature = "clap", command(subcommand))]
    Channel(ReleaseChannelCommand),
    /// Verify a captured release bundle using only public trust inputs
    Verify(ReleaseVerifyArgs),
}

/// Qualification case inspection and native executor subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseQualificationCommand {
    /// Expand the applicable cases in an exported plan and manifest
    Cases(ReleaseQualificationCasesArgs),
    /// Download exact public objects and run a configured scenario
    Execute(ReleaseQualificationExecuteArgs),
    /// Bind one scenario report to its exact executor request
    Respond(ReleaseQualificationRespondArgs),
}

/// Options for expanding applicable qualification cases.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseQualificationCasesArgs {
    /// Destination whose profile selects the cases; omit for every destination
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: Option<String>,
    /// Canonical frozen release plan
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Canonical manifest payload or signed manifest envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub manifest: PathBuf,
    /// Select the release hold point
    #[cfg_attr(
        feature = "clap",
        arg(long, value_parser = ["build", "staging", "rollout", "complete"])
    )]
    pub phase: String,
}

/// Options for executing a native qualification scenario request.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseQualificationExecuteArgs {
    /// Immutable scenario registry produced by the Nix qualification builder
    #[cfg_attr(feature = "clap", arg(long))]
    pub scenarios: PathBuf,
    /// Public executor identity expected by the coordinator
    #[cfg_attr(feature = "clap", arg(long))]
    pub identity: String,
    /// Parent directory for retained requests, objects, observations, and diagnostics
    #[cfg_attr(feature = "clap", arg(long))]
    pub work_root: PathBuf,
    /// Maximum duration of a scenario in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 1800))]
    pub timeout_seconds: u64,
}

/// Options for binding a scenario report to an executor request.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseQualificationRespondArgs {
    /// Canonical executor request retained by the native runner
    #[cfg_attr(feature = "clap", arg(long))]
    pub request: PathBuf,
    /// Canonical scenario registry retained by the native runner
    #[cfg_attr(feature = "clap", arg(long))]
    pub scenarios: PathBuf,
    /// Canonical report produced by the scenario exercise
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            conflicts_with = "report_root",
            required_unless_present = "report_root"
        )
    )]
    pub report: Option<PathBuf>,
    /// Directory of case-digest-named canonical scenario reports
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "report"))]
    pub report_root: Option<PathBuf>,
    /// Public executor identity expected by the coordinator
    #[cfg_attr(feature = "clap", arg(long))]
    pub identity: String,
}

/// Options for inspecting or exporting a release qualification contract.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseContractArgs {
    /// Registry whose destination table is displayed
    #[cfg_attr(feature = "clap", arg(long, default_value = "andyl/main"))]
    pub registry: String,
    /// Pipeline assurance tier (`production` or `testing`); required for self-hosted registries
    #[cfg_attr(
        feature = "clap",
        arg(long, value_parser = ["production", "testing"])
    )]
    pub tier: Option<String>,
    /// Show one destination's profile and gates, such as production/stable
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: Option<String>,
    /// Read an exported contract offline instead of evaluating Nix
    #[cfg_attr(feature = "clap", arg(long))]
    pub input: Option<PathBuf>,
    /// Write canonical contract bytes to a new file
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: Option<PathBuf>,
}

/// Options for finalizing one Linux image assembly through external signers.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFinalizeImageArgs {
    /// Canonical release plan authorizing the image and signer policies
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Nix-produced public unsigned-image assembly directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub assembly: PathBuf,
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub signer_executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Exact role key as ROLE=KEY_ID; repeat for all three image roles
    #[cfg_attr(
        feature = "clap",
        arg(long = "signer-key", value_name = "ROLE=KEY_ID", required = true)
    )]
    pub signer_keys: Vec<String>,
    /// Maximum duration of each external signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 300))]
    pub signer_timeout_seconds: u64,
    /// Optional verified predecessor release bundle directory for unchanged image reuse
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_bundle: Option<PathBuf>,
    /// Trusted release-evidence public key as KEY_ID=PATH for verifying --predecessor-bundle
    #[cfg_attr(
        feature = "clap",
        arg(long = "predecessor-trusted-key", value_name = "KEY_ID=PATH")
    )]
    pub predecessor_trusted_keys: Vec<String>,
    /// Force fresh image finalization even when a matching predecessor image exists
    #[cfg_attr(feature = "clap", arg(long))]
    pub no_delta_reuse: bool,
    /// New private finalization work directory containing the final output
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: PathBuf,
}

/// Options for authoring one isolated registry tree and review transaction.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleasePrepareRegistryArgs {
    /// Canonical release plan authorizing the registry transaction
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Validated build report containing every transaction store output
    #[cfg_attr(feature = "clap", arg(long))]
    pub build_report: PathBuf,
    /// Externally signed canonical container-release sidecar to commit
    #[cfg_attr(
        feature = "clap",
        arg(long, requires_all = ["container_signature_input", "container_layout"])
    )]
    pub container_release: Option<PathBuf>,
    /// Nix-produced signature input paired with --container-release
    #[cfg_attr(feature = "clap", arg(long, requires = "container_release"))]
    pub container_signature_input: Option<PathBuf>,
    /// OCI image layout whose graph is captured with the container candidate
    #[cfg_attr(feature = "clap", arg(long, requires = "container_release"))]
    pub container_layout: Option<PathBuf>,
    /// Distribution repository for the signed container image
    #[cfg_attr(feature = "clap", arg(long, requires = "container_layout"))]
    pub container_repository: Option<String>,
    /// Clean authoring registry at the exact planned base commit
    #[cfg_attr(feature = "clap", arg(long))]
    pub source_registry: PathBuf,
    /// New isolated registry directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
    /// New generated transaction JSON for review before finalization
    #[cfg_attr(feature = "clap", arg(long))]
    pub transaction: PathBuf,
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub signer_executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Provenance roster key and public trust line as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub provenance_key: String,
    /// Active registry roster key for canonical catalog metadata as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub registry_key: String,
    /// Provider verification identity expected for catalog metadata operations
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry_verification_identity: String,
    /// Provider verification identity expected for provenance operations
    #[cfg_attr(feature = "clap", arg(long))]
    pub provenance_verification_identity: String,
    /// Maximum duration of each external signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub signer_timeout_seconds: u64,
    /// Verified predecessor release bundle whose unchanged packages may be reused
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_bundle: Option<PathBuf>,
    /// Trusted manifest key as KEY_ID=PATH for verifying --predecessor-bundle
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "predecessor-trusted-key",
            value_name = "KEY_ID=PATH",
            requires = "predecessor_bundle"
        )
    )]
    pub predecessor_trusted_keys: Vec<String>,
    /// Force fresh registry entry authoring even when matching predecessor entries exist
    #[cfg_attr(feature = "clap", arg(long))]
    pub no_delta_reuse: bool,
}

/// Options for committing and signing a reviewed isolated registry release.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFinalizeRegistryArgs {
    /// Canonical release plan authorizing the reviewed transaction
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Validated build report containing every transaction store output
    #[cfg_attr(feature = "clap", arg(long))]
    pub build_report: PathBuf,
    /// Reviewed generated transaction with exact prepared surface digests
    #[cfg_attr(feature = "clap", arg(long))]
    pub transaction: PathBuf,
    /// Prepared isolated registry directory bound by the transaction
    #[cfg_attr(feature = "clap", arg(long))]
    pub prepared_registry: PathBuf,
    /// Externally signed canonical container-release sidecar that was prepared
    #[cfg_attr(feature = "clap", arg(long, requires = "container_signature_input"))]
    pub container_release: Option<PathBuf>,
    /// Nix-produced signature input paired with --container-release
    #[cfg_attr(feature = "clap", arg(long, requires = "container_release"))]
    pub container_signature_input: Option<PathBuf>,
    /// New canonical finalization result JSON
    #[cfg_attr(feature = "clap", arg(long))]
    pub result: PathBuf,
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub signer_executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Registry roster key and public trust line as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub registry_key: String,
    /// Provider verification identity expected for registry operations
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry_verification_identity: String,
    /// Maximum duration of each external signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub signer_timeout_seconds: u64,
    /// Public Git author and tagger name
    #[cfg_attr(feature = "clap", arg(long))]
    pub git_name: String,
    /// Public Git author and tagger email
    #[cfg_attr(feature = "clap", arg(long))]
    pub git_email: String,
    /// Frozen Git author and tagger time as Unix seconds
    #[cfg_attr(feature = "clap", arg(long))]
    pub git_unix_seconds: i64,
    /// Frozen timezone offset in minutes east of UTC
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 0))]
    pub git_offset_minutes: i32,
    /// Optional local static cache or predecessor bundle directory for resolving
    /// documentation NARs absent from the host Nix store
    #[cfg_attr(feature = "clap", arg(long))]
    pub cache_dir: Option<PathBuf>,
    /// Optional verified predecessor signed release-catalog.json for carrying
    /// forward unchanged pre-extracted documentation search rows
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_catalog: Option<PathBuf>,
}

/// Options for closing and threshold-signing one release bundle.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFinalizeArgs {
    /// Canonical release plan copied into the closed bundle
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Payload tree containing every manifest artifact except the release plan
    #[cfg_attr(feature = "clap", arg(long))]
    pub payload: PathBuf,
    /// Canonical unsigned release-manifest payload
    #[cfg_attr(feature = "clap", arg(long))]
    pub manifest_payload: PathBuf,
    /// Built-state append-only release journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: PathBuf,
    /// Release-evidence public key as KEY_ID=PATH; repeat to threshold
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "signing-key",
            value_name = "KEY_ID=PATH",
            required_unless_present = "prepare_only"
        )
    )]
    pub signing_keys: Vec<String>,
    /// Independently pinned provider identity as KEY_ID=IDENTITY
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "verification-identity",
            value_name = "KEY_ID=IDENTITY",
            required_unless_present = "prepare_only"
        )
    )]
    pub verification_identities: Vec<String>,
    /// Emit a canonical threshold signing request without invoking the signer
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "signature_shares"))]
    pub prepare_only: bool,
    /// Verified co-signer signature share JSON; repeat to satisfy the release-evidence threshold
    #[cfg_attr(feature = "clap", arg(long = "signature-share", value_name = "PATH"))]
    pub signature_shares: Vec<PathBuf>,
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub signer_executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each external signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub signer_timeout_seconds: u64,
    /// RFC 3339 UTC finalization time recorded in the journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub recorded_at: String,
    /// New directory containing bundle and finalized journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for generating and externally signing the static Nix cache.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFinalizeCacheArgs {
    /// Canonical release plan authorizing cache signing
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Validated build report for the exact package matrix
    #[cfg_attr(feature = "clap", arg(long))]
    pub build_report: PathBuf,
    /// Finalized isolated registry directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry: PathBuf,
    /// Cache-role public Ed25519 key as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub cache_key: String,
    /// Independently pinned provider identity for the cache key
    #[cfg_attr(feature = "clap", arg(long))]
    pub verification_identity: String,
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub signer_executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each external signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub signer_timeout_seconds: u64,
    /// Cache priority written into nix-cache-info
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 40))]
    pub priority: u32,
    /// Maximum parallel NAR compression jobs
    #[cfg_attr(feature = "clap", arg(long))]
    pub jobs: Option<usize>,
    /// Optional predecessor release bundle or static cache directory for verified NAR and narinfo reuse
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_cache: Option<PathBuf>,
    /// Force fresh narinfo signing even when a verified predecessor narinfo matches
    #[cfg_attr(feature = "clap", arg(long))]
    pub no_delta_reuse: bool,
    /// New externally signed static-cache directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// External signer audit subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseSignerCommand {
    /// Submit one canonical request and verify its detached Ed25519 response
    Invoke(ReleaseSignerInvokeArgs),
}

/// Options for invoking an external signer once with an explicit request and payload.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseSignerInvokeArgs {
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Canonical signing-request JSON
    #[cfg_attr(feature = "clap", arg(long))]
    pub request: PathBuf,
    /// Exact payload whose digest is bound by the signing request
    #[cfg_attr(feature = "clap", arg(long))]
    pub payload: PathBuf,
    /// Trusted Ed25519 public key as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub trusted_key: String,
    /// Independently pinned device, certificate, or provider identity
    #[cfg_attr(feature = "clap", arg(long))]
    pub verification_identity: String,
    /// Maximum provider call time in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub timeout_seconds: u64,
    /// New canonical response path; existing files are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for signing one multi-party threshold signing request with a single key.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseSignShareArgs {
    /// Canonical threshold signing-request JSON to sign
    #[cfg_attr(feature = "clap", arg(long))]
    pub request: PathBuf,
    /// Eligible key id held by this signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub key_id: String,
    /// Maintainer configuration supplying signer executable, config, public key, and identity
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
    /// Public Ed25519 key path for --key-id (overrides or substitutes for --config)
    #[cfg_attr(feature = "clap", arg(long))]
    pub public_key: Option<PathBuf>,
    /// Independently pinned provider verification identity for --key-id
    #[cfg_attr(feature = "clap", arg(long))]
    pub verification_identity: Option<String>,
    /// Absolute path to an external signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub signer_executable: Option<PathBuf>,
    /// Signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each external signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub signer_timeout_seconds: u64,
    /// New canonical signature-share JSON path; existing files are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for displaying an append-only release journal.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseStatusArgs {
    /// Canonical append-only release journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: PathBuf,
    /// Frozen plan, to list destinations not yet published
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: Option<PathBuf>,
}

/// Options for realizing and repeat-checking every planned Nix output.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseBuildArgs {
    /// Canonical release plan produced by `aos maintain release step plan`
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// New build-evidence directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
    /// RFC 3339 UTC time at which the build operation began
    #[cfg_attr(feature = "clap", arg(long))]
    pub started_at: String,
    /// Optional verified predecessor release bundle for delta --check attestation reuse
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_bundle: Option<PathBuf>,
    /// Trusted release-evidence public key as KEY_ID=PATH for verifying --predecessor-bundle
    #[cfg_attr(
        feature = "clap",
        arg(long = "predecessor-trusted-key", value_name = "KEY_ID=PATH")
    )]
    pub predecessor_trusted_keys: Vec<String>,
    /// Force a full Nix --check repeat build of every derivation without predecessor delta reuse
    #[cfg_attr(feature = "clap", arg(long))]
    pub no_delta_reuse: bool,
}

/// Options for assembling finalized release inputs into a closed unsigned payload.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseAssembleArgs {
    /// Canonical release plan produced by `aos maintain release step plan`
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Validated build report for the exact package matrix
    #[cfg_attr(feature = "clap", arg(long))]
    pub build_report: PathBuf,
    /// SPDX document emitted beside the build report
    #[cfg_attr(feature = "clap", arg(long))]
    pub sbom: PathBuf,
    /// Public contributor-authorization summary bound by the plan
    #[cfg_attr(feature = "clap", arg(long))]
    pub contributor_authorization: PathBuf,
    /// Reviewed canonical advisory disposition for the exact SBOM
    #[cfg_attr(feature = "clap", arg(long))]
    pub advisory_disposition: PathBuf,
    /// Externally signed static Nix cache
    #[cfg_attr(feature = "clap", arg(long))]
    pub cache: PathBuf,
    /// Cache-role public Ed25519 key as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub cache_key: String,
    /// Finalized isolated registry directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry: PathBuf,
    /// Canonical registry finalization result
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry_result: PathBuf,
    /// Finalized image-set root; repeat for every planned Linux image cell
    #[cfg_attr(feature = "clap", arg(long = "image-set"))]
    pub image_sets: Vec<PathBuf>,
    /// Final externally signed container publication bundle
    #[cfg_attr(feature = "clap", arg(long))]
    pub container: Option<PathBuf>,
    /// RFC 3339 UTC time at which assembly validation completed
    #[cfg_attr(feature = "clap", arg(long))]
    pub completed_at: String,
    /// New directory containing payload and canonical unsigned manifest
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for deriving and freezing a release plan.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleasePlanArgs {
    /// Canonical reviewed planner-input JSON
    #[cfg_attr(feature = "clap", arg(long))]
    pub request: PathBuf,
    /// Public contributor-authorization evidence bound by the request
    #[cfg_attr(feature = "clap", arg(long = "contributor-authorization"))]
    pub contributor_authorization: PathBuf,
    /// Predecessor manifest (payload or envelope) used to compute the change scope
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_manifest: Option<PathBuf>,
    /// Directory of signed profile-override envelopes; repeatable
    #[cfg_attr(feature = "clap", arg(long = "override"))]
    pub overrides: Vec<PathBuf>,
    /// Release-evidence key as KEY_ID=PATH that may approve overrides
    #[cfg_attr(
        feature = "clap",
        arg(long = "override-key", value_name = "KEY_ID=PATH")
    )]
    pub override_keys: Vec<String>,
    /// Maintainer branch prefix for overridden hotfix branches [env: AOS_BRANCH_PREFIX]
    #[cfg_attr(feature = "clap", arg(long))]
    pub branch_prefix: Option<String>,
    /// New canonical release-plan path; existing files are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for verifying a captured release bundle offline.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseVerifyArgs {
    /// Closed release bundle directory
    pub bundle: PathBuf,
    /// Trusted manifest key as KEY_ID=PATH; repeat to satisfy thresholds
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_keys: Vec<String>,
    /// Optional append-only canonical JSONL release journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: Option<PathBuf>,
}
