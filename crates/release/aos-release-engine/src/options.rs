//! Typed Rust command and operation options for canonical AOS release execution.
//!
//! These structs decouple the release orchestration engine from CLI argument
//! parsing so workflow drivers, library callers, and thin CLI adapters all
//! invoke the exact same typed operations without constructing Clap types.

use std::path::PathBuf;

/// Top-level release workflow or explicit leaf-step command.
#[derive(Clone, Debug)]
pub enum ReleaseCommand {
    /// Derive a release's plan request from maintainer configuration and freeze the plan.
    New(ReleaseNewArgs),
    /// Run automated steps toward a destination until completion or human action.
    Advance(ReleaseAdvanceArgs),
    /// Publish a fully uploaded destination after explicit review.
    Publish(ReleaseDestinationArgs),
    /// Show the release state, each destination's state, and the next step.
    Status(ReleaseWorkArgs),
    /// List all releases under `work_root` with their states and pending actions.
    List(ReleaseListArgs),
    /// List a destination's obligations, qualification cases, and status.
    Explain(ReleaseExplainArgs),
    /// Inspect or sign the pending qualification review or completion approval.
    Review(ReleaseReviewArgs),
    /// Prepare, inspect, contribute, or collect multi-party threshold signature shares.
    Sign(ReleaseSignCommand),
    /// Record a terminal failure in the release journal with a reason.
    Abort(ReleaseAbortArgs),
    /// Discard an uploaded unreleased candidate for a destination.
    Discard(ReleaseDiscardArgs),
    /// Atomically move a stale or failed work directory aside without clobbering.
    Retire(ReleaseRetireArgs),
    /// Emit starter canonical JSON templates for release inputs and overrides.
    Template(ReleaseTemplateCommand),
    /// Record and inspect environment fitness attestations.
    Fitness(ReleaseFitnessCommand),
    /// Run one explicit leaf release operation.
    Step(Box<ReleaseStepCommand>),
}

/// Options for deriving a plan request and freezing a new release plan.
#[derive(Clone, Debug)]
pub struct ReleaseNewArgs {
    /// Registry to release; must equal the configuration's registry.
    pub registry: String,
    /// Calendar release version, such as `2026.9.0-dev.20260929.1`.
    pub version: String,
    /// Optional explicit release identity (`release-<version>` by default).
    pub release_id: Option<String>,
    /// Reviewed Linux image decisions JSON path.
    pub images: PathBuf,
    /// Optional maintainer branch prefix for overridden hotfix branches.
    pub branch_prefix: Option<String>,
    /// Optional directory of signed profile-override envelopes.
    pub override_dir: Option<PathBuf>,
    /// Whether to plan a registry's first release from its root commit.
    pub first_release: bool,
    /// Clean single-commit authoring clone for first-release planning.
    pub source_registry: Option<PathBuf>,
    /// Derive and write `request.json` without freezing the plan.
    pub request_only: bool,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for advancing a release toward one destination.
#[derive(Clone, Debug)]
pub struct ReleaseAdvanceArgs {
    /// Destination to advance, such as `staging/edge` or `production/stable`.
    pub to: String,
    /// Optional one-based rollout ring stop boundary.
    pub ring: Option<u16>,
    /// Optional directory of signed profile-override envelopes to re-freeze before build.
    pub override_dir: Option<PathBuf>,
    /// Stop after uploading immutable artifacts, before release visibility changes.
    pub stop_after_upload: bool,
    /// Expected current candidate revision when updating an immutable upload.
    pub stage_revision: Option<u64>,
    /// Accept the reviewed isolated registry transaction and continue.
    pub accept_transaction: bool,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    pub direct_upload: aos_hub_client::DirectUploadOptions,
}

/// Options for publishing a previously uploaded destination.
#[derive(Clone, Debug)]
pub struct ReleaseDestinationArgs {
    /// Exact candidate revision selected for publication.
    pub stage_revision: Option<u64>,
    /// Destination to publish.
    pub to: String,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    pub direct_upload: aos_hub_client::DirectUploadOptions,
}

/// Options selecting a release work directory and maintainer configuration.
#[derive(Clone, Debug, Default)]
pub struct ReleaseWorkArgs {
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for listing all releases under `work_root`.
#[derive(Clone, Debug, Default)]
pub struct ReleaseListArgs {
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for explaining a destination's obligations and qualification status.
#[derive(Clone, Debug)]
pub struct ReleaseExplainArgs {
    /// Destination to explain.
    pub to: String,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for inspecting or signing a pending review or completion approval.
#[derive(Clone, Debug)]
pub struct ReleaseReviewArgs {
    /// Optional destination filter.
    pub to: Option<String>,
    /// Optional hold-point filter (`staging`, `rollout-<ring>`, or `complete`).
    pub phase: Option<String>,
    /// Inspect without signing.
    pub dry_run: bool,
    /// Skip interactive confirmation.
    pub yes: bool,
    /// Sign a rejection instead of an approval.
    pub reject: bool,
    /// Reason recorded beside a rejection.
    pub reason: Option<String>,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Multi-party threshold signing subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseSignCommand {
    /// Show pending signing requests, collected shares, and remaining thresholds.
    Status(ReleaseWorkArgs),
    /// Write pending threshold signing requests into the work directory.
    Prepare(ReleaseSignPrepareArgs),
    /// Inspect and sign one threshold signing request with this maintainer's key.
    Contribute(ReleaseSignContributeArgs),
    /// Validate and install co-signer signature shares into the work directory.
    Collect(ReleaseSignCollectArgs),
}

/// Options for preparing threshold signing requests.
#[derive(Clone, Debug)]
pub struct ReleaseSignPrepareArgs {
    /// Optional destination filter.
    pub to: Option<String>,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for contributing a local co-signer signature share.
#[derive(Clone, Debug)]
pub struct ReleaseSignContributeArgs {
    /// Canonical threshold signing-request JSON path.
    pub request: PathBuf,
    /// Optional explicit eligible key id.
    pub key_id: Option<String>,
    /// Optional explicit output signature-share path.
    pub output: Option<PathBuf>,
    /// Inspect without invoking the signer.
    pub dry_run: bool,
    /// Skip interactive confirmation.
    pub yes: bool,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for collecting co-signer signature shares into the work directory.
#[derive(Clone, Debug)]
pub struct ReleaseSignCollectArgs {
    /// Co-signer signature-share JSON paths to verify and install.
    pub shares: Vec<PathBuf>,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for recording a terminal abort in the release journal.
#[derive(Clone, Debug)]
pub struct ReleaseAbortArgs {
    /// Reason recorded for aborting the release.
    pub reason: String,
    /// Skip interactive confirmation.
    pub yes: bool,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for discarding an uploaded unreleased candidate.
#[derive(Clone, Debug)]
pub struct ReleaseDiscardArgs {
    /// Destination whose uploaded candidate is discarded.
    pub to: String,
    /// Optional expected candidate revision to discard.
    pub stage_revision: Option<u64>,
    /// Skip interactive confirmation.
    pub yes: bool,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Work-directory target eligible for atomic no-clobber retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseRetireTarget {
    /// Failed or stale image finalization work directory.
    Image,
    /// Prepared isolated registry directory and transaction.
    Registry,
    /// Qualification attempt directory for one destination and phase.
    Qualification,
    /// Unpublished timestamp attempt directory for one destination.
    Timestamp,
}

/// Options for retiring a failed or stale work-directory area.
#[derive(Clone, Debug)]
pub struct ReleaseRetireArgs {
    /// Work directory area to move aside.
    pub target: ReleaseRetireTarget,
    /// Destination for qualification or timestamp targets.
    pub to: Option<String>,
    /// Qualification hold point (`staging`, `rollout-<ring>`, or `complete`).
    pub phase: Option<String>,
    /// Image platform when retiring a specific image cell.
    pub platform: Option<String>,
    /// System variant when retiring a specific image cell.
    pub variant: Option<String>,
    /// Skip interactive confirmation.
    pub yes: bool,
    /// Explicit work directory override.
    pub work: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Starter template generation subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseTemplateCommand {
    /// Print a starter `--images` JSON array.
    Images(ReleaseTemplateImagesArgs),
    /// Print a canonical profile-override payload JSON.
    Override(ReleaseTemplateOverrideArgs),
}

/// Options for generating a starter `--images` template.
#[derive(Clone, Debug)]
pub struct ReleaseTemplateImagesArgs {
    /// Target registry for the starter image matrix.
    pub registry: String,
}

/// Relaxation kind for a profile-override template.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseOverrideTemplateKind {
    /// Relax only the observation soak window.
    Soak,
    /// Relax only the rollout ring schedule.
    Rings,
    /// Relax both the soak window and rollout ring schedule.
    SoakAndRings,
}

/// Options for generating a canonical profile-override template payload.
#[derive(Clone, Debug)]
pub struct ReleaseTemplateOverrideArgs {
    /// Override relaxation kind.
    pub kind: ReleaseOverrideTemplateKind,
    /// Incident reference or reason justifying the override.
    pub reason: String,
    /// Registry trust domain.
    pub registry: String,
    /// Immutable release identity.
    pub release_id: String,
    /// Destination name.
    pub destination: String,
    /// Release-evidence signer key id approving the override.
    pub authority_id: String,
    /// Optional replacement soak duration in seconds.
    pub soak_seconds: Option<u64>,
    /// Rollout rings formatted as `PARTITIONS:OBSERVE_SECONDS`.
    pub rings: Vec<String>,
    /// Optional RFC 3339 UTC approval time.
    pub approved_at: Option<String>,
}

/// Environment fitness attestation subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseFitnessCommand {
    /// Sign and record an attestation from one exercise report.
    Run(ReleaseFitnessRunArgs),
    /// Show each fitness kind's newest attestation, age, and bindings.
    Status(ReleaseFitnessStatusArgs),
}

/// Options for recording a fitness attestation.
#[derive(Clone, Debug)]
pub struct ReleaseFitnessRunArgs {
    /// Fitness kind, such as `storage-restore` or `hub-restore`.
    pub kind: String,
    /// Exercise report path, or standard input when omitted.
    pub report: Option<PathBuf>,
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Options for inspecting recorded fitness attestations.
#[derive(Clone, Debug, Default)]
pub struct ReleaseFitnessStatusArgs {
    /// Explicit maintainer configuration file override.
    pub config: Option<PathBuf>,
}

/// Explicit leaf release step subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseStepCommand {
    /// Inspect cases or execute an exact qualification request.
    Qualification(ReleaseQualificationCommand),
    /// Print the destination table or one destination's profile and gates.
    Contract(ReleaseContractArgs),
    /// Derive and freeze a release plan from Git and the Nix inventory.
    Plan(ReleasePlanArgs),
    /// Realize and repeat-check every planned Nix output.
    Build(ReleaseBuildArgs),
    /// Assemble finalized release inputs into a closed unsigned payload.
    Assemble(ReleaseAssembleArgs),
    /// Reconcile and display an append-only release journal.
    Status(ReleaseStatusArgs),
    /// Exercise and audit a configured external signing provider.
    Signer(ReleaseSignerCommand),
    /// Sign one multi-party threshold signing request with a single key.
    SignShare(ReleaseSignShareArgs),
    /// Finalize one Linux image assembly through external signers.
    FinalizeImage(ReleaseFinalizeImageArgs),
    /// Author one isolated registry tree and emit its review transaction.
    PrepareRegistry(ReleasePrepareRegistryArgs),
    /// Commit and sign one reviewed isolated canonical registry release.
    FinalizeRegistry(ReleaseFinalizeRegistryArgs),
    /// Close and threshold-sign one release bundle.
    Finalize(ReleaseFinalizeArgs),
    /// Generate and externally sign the complete static Nix cache.
    FinalizeCache(ReleaseFinalizeCacheArgs),
    /// Renew or publish short-lived TUF timestamp metadata.
    Timestamp(ReleaseTimestampCommand),
    /// Construct immutable role-separated TUF repository metadata.
    Tuf(ReleaseTufArgs),
    /// Compose registry, release target, and TUF bytes for one destination.
    ComposeSurface(ReleaseComposeSurfaceArgs),
    /// Publish the finalized bundle to one destination's surface.
    Publish(ReleasePublishArgs),
    /// Execute and sign one destination's qualification phase.
    QualifyRun(ReleaseQualifyRunArgs),
    /// Compose the public release record from signed staging qualification.
    Record(ReleaseRecordArgs),
    /// Install one approved first registry base on an empty surface.
    Bootstrap(ReleaseBootstrapArgs),
    /// Advance a rollout ring or complete a destination's rollout.
    Channel(ReleaseChannelCommand),
    /// Verify a captured release bundle using only public trust inputs.
    Verify(ReleaseVerifyArgs),
}

/// Qualification case inspection and native executor subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseQualificationCommand {
    /// Expand the applicable cases in an exported plan and manifest.
    Cases(ReleaseQualificationCasesArgs),
    /// Download exact public objects and run a configured scenario.
    Execute(ReleaseQualificationExecuteArgs),
    /// Bind one scenario report to its exact executor request.
    Respond(ReleaseQualificationRespondArgs),
}

/// Options for expanding applicable qualification cases.
#[derive(Clone, Debug)]
pub struct ReleaseQualificationCasesArgs {
    /// Optional destination filter.
    pub to: Option<String>,
    /// Canonical frozen release plan path.
    pub plan: PathBuf,
    /// Canonical manifest payload or signed manifest envelope path.
    pub manifest: PathBuf,
    /// Release hold point (`build`, `staging`, `rollout`, or `complete`).
    pub phase: String,
}

/// Options for executing a native qualification scenario request.
#[derive(Clone, Debug)]
pub struct ReleaseQualificationExecuteArgs {
    /// Immutable scenario registry JSON path.
    pub scenarios: PathBuf,
    /// Public executor identity expected by the coordinator.
    pub identity: String,
    /// Parent directory for retained requests, objects, and diagnostics.
    pub work_root: PathBuf,
    /// Maximum duration of a scenario in seconds.
    pub timeout_seconds: u64,
}

/// Options for binding a scenario report to an executor request.
#[derive(Clone, Debug)]
pub struct ReleaseQualificationRespondArgs {
    /// Canonical executor request JSON path.
    pub request: PathBuf,
    /// Canonical scenario registry JSON path.
    pub scenarios: PathBuf,
    /// Optional single scenario report path.
    pub report: Option<PathBuf>,
    /// Optional directory of case-digest-named scenario reports.
    pub report_root: Option<PathBuf>,
    /// Public executor identity expected by the coordinator.
    pub identity: String,
}

/// Options for inspecting or exporting a release qualification contract.
#[derive(Clone, Debug)]
pub struct ReleaseContractArgs {
    /// Registry whose destination table is displayed.
    pub registry: String,
    /// Optional destination filter.
    pub to: Option<String>,
    /// Optional exported contract file to read offline.
    pub input: Option<PathBuf>,
    /// Optional output path for canonical contract bytes.
    pub output: Option<PathBuf>,
}

/// Options for installing a first approved registry base on an empty surface.
#[derive(Clone, Debug)]
pub struct ReleaseBootstrapArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Complete static registry surface path at the planned base commit.
    pub registry_surface: PathBuf,
    /// Target surface environment (`staging` or `production`).
    pub environment: String,
    /// Identical signed bootstrap intent files.
    pub signed_intents: Vec<PathBuf>,
    /// Release-evidence approval keys formatted as `KEY_ID=PATH`.
    pub approval_keys: Vec<String>,
    /// Optional short-lived access token for a Hub surface.
    pub token: Option<String>,
    /// Optional maintainer configuration path.
    pub config: Option<PathBuf>,
    /// New bootstrap evidence output directory.
    pub output: PathBuf,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    pub direct_upload: aos_hub_client::DirectUploadOptions,
}

/// TUF timestamp renewal and publication subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseTimestampCommand {
    /// Sign a fresh pointer to one already-authorized snapshot.
    Refresh(ReleaseTimestampRefreshArgs),
    /// Publish and publicly verify one exact signed timestamp pointer.
    Publish(ReleaseTimestampPublishArgs),
}

/// Options for publishing a signed TUF timestamp.
#[derive(Clone, Debug)]
pub struct ReleaseTimestampPublishArgs {
    /// Destination whose surface receives the timestamp.
    pub to: String,
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Current signed TUF root envelope path.
    pub root: PathBuf,
    /// Current signed immutable snapshot envelope path.
    pub snapshot: PathBuf,
    /// Fresh signed timestamp envelope path.
    pub timestamp: PathBuf,
    /// Previous timestamp version, or zero for the first publication.
    pub previous_version: u64,
    /// Independently trusted root keys formatted as `KEY_ID=PATH`.
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count.
    pub trusted_root_threshold: u16,
    /// Complete registry surface containing timestamp and snapshot paths.
    pub registry_surface: PathBuf,
    /// Optional short-lived access token for a Hub surface.
    pub token: Option<String>,
    /// Optional maintainer configuration path.
    pub config: Option<PathBuf>,
    /// New timestamp publication evidence directory.
    pub output: PathBuf,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    pub direct_upload: aos_hub_client::DirectUploadOptions,
}

/// Options for signing a fresh TUF timestamp.
#[derive(Clone, Debug)]
pub struct ReleaseTimestampRefreshArgs {
    /// Destination whose surface will serve the timestamp.
    pub to: String,
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Current signed TUF root envelope path.
    pub root: PathBuf,
    /// Current signed immutable snapshot envelope path.
    pub snapshot: PathBuf,
    /// Optional currently served timestamp envelope path.
    pub previous_timestamp: Option<PathBuf>,
    /// Independently trusted root keys formatted as `KEY_ID=PATH`.
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count.
    pub trusted_root_threshold: u16,
    /// Timestamp signing keys formatted as `KEY_ID=PATH`.
    pub signing_keys: Vec<String>,
    /// Emit a canonical threshold signing request without invoking the signer.
    pub prepare_only: bool,
    /// Verified co-signer signature share paths.
    pub signature_shares: Vec<PathBuf>,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each external signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// Strictly increasing timestamp metadata version.
    pub version: u64,
    /// RFC 3339 UTC issuance time.
    pub issued_at: String,
    /// RFC 3339 UTC expiry time.
    pub expires: String,
    /// New canonical signed timestamp output path.
    pub output: PathBuf,
}

/// Options for constructing immutable role-separated TUF repository metadata.
#[derive(Clone, Debug)]
pub struct ReleaseTufArgs {
    /// Optional destination name bound into multi-party signing requests.
    pub to: Option<String>,
    /// Optional public release record path.
    pub release_record: Option<PathBuf>,
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Finalized release bundle directory path.
    pub bundle: PathBuf,
    /// Manifest verification keys formatted as `KEY_ID=PATH`.
    pub manifest_keys: Vec<String>,
    /// Current signed TUF root envelope path.
    pub root: PathBuf,
    /// Optional previous signed root envelope path for rotations.
    pub previous_root: Option<PathBuf>,
    /// Independently trusted root keys formatted as `KEY_ID=PATH`.
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count.
    pub trusted_root_threshold: u16,
    /// Top-level targets signing keys formatted as `KEY_ID=PATH`.
    pub targets_keys: Vec<String>,
    /// Release-class delegated signing keys formatted as `KEY_ID=PATH`.
    pub delegated_keys: Vec<String>,
    /// Snapshot signing keys formatted as `KEY_ID=PATH`.
    pub snapshot_keys: Vec<String>,
    /// Emit canonical TUF threshold signing requests without invoking the signer.
    pub prepare_only: bool,
    /// Verified co-signer signature share paths.
    pub signature_shares: Vec<PathBuf>,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each external signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// Top-level targets metadata version.
    pub targets_version: u64,
    /// Release-class delegated metadata version.
    pub delegated_version: u64,
    /// Snapshot metadata version.
    pub snapshot_version: u64,
    /// RFC 3339 UTC top-level targets expiry.
    pub targets_expires: String,
    /// RFC 3339 UTC delegated targets expiry.
    pub delegated_expires: String,
    /// RFC 3339 UTC snapshot expiry.
    pub snapshot_expires: String,
    /// RFC 3339 UTC verification time.
    pub now: String,
    /// New immutable TUF metadata output directory.
    pub output: PathBuf,
}

/// Options for composing registry, release target, and TUF bytes for one destination.
#[derive(Clone, Debug)]
pub struct ReleaseComposeSurfaceArgs {
    /// Destination whose surface is composed.
    pub to: String,
    /// Optional public release record path.
    pub release_record: Option<PathBuf>,
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Finalized release bundle directory path.
    pub bundle: PathBuf,
    /// Manifest verification keys formatted as `KEY_ID=PATH`.
    pub manifest_keys: Vec<String>,
    /// Existing immutable registry/cache publication surface path.
    pub base_surface: PathBuf,
    /// Current signed TUF root envelope path.
    pub root: PathBuf,
    /// Optional previous signed root envelope path for rotations.
    pub previous_root: Option<PathBuf>,
    /// Signed top-level TUF targets envelope path.
    pub targets: PathBuf,
    /// Signed release-class delegated targets envelope path.
    pub delegated: PathBuf,
    /// Signed immutable TUF snapshot envelope path.
    pub snapshot: PathBuf,
    /// Fresh signed TUF timestamp envelope path.
    pub timestamp: PathBuf,
    /// Independently trusted root keys formatted as `KEY_ID=PATH`.
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count.
    pub trusted_root_threshold: u16,
    /// Prior timestamp version, or zero for the first timestamp.
    pub previous_timestamp_version: u64,
    /// RFC 3339 UTC verification time.
    pub now: String,
    /// New complete publication surface output directory.
    pub output: PathBuf,
}

/// Options for finalizing one Linux image assembly through external signers.
#[derive(Clone, Debug)]
pub struct ReleaseFinalizeImageArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Nix-produced unsigned image assembly directory.
    pub assembly: PathBuf,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Exact role keys formatted as `ROLE=KEY_ID`.
    pub signer_keys: Vec<String>,
    /// Maximum duration of each external signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// New private finalization work directory.
    pub work: PathBuf,
}

/// Options for authoring one isolated registry tree and review transaction.
#[derive(Clone, Debug)]
pub struct ReleasePrepareRegistryArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Validated build report path.
    pub build_report: PathBuf,
    /// Optional externally signed canonical container-release sidecar path.
    pub container_release: Option<PathBuf>,
    /// Optional Nix-produced signature input path paired with `container_release`.
    pub container_signature_input: Option<PathBuf>,
    /// Optional OCI image layout directory path.
    pub container_layout: Option<PathBuf>,
    /// Optional distribution repository for the signed container image.
    pub container_repository: Option<String>,
    /// Clean authoring registry directory at the exact planned base commit.
    pub source_registry: PathBuf,
    /// New isolated registry output directory.
    pub output: PathBuf,
    /// New generated transaction JSON output path.
    pub transaction: PathBuf,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Provenance roster key formatted as `KEY_ID=PATH`.
    pub provenance_key: String,
    /// Active registry roster key formatted as `KEY_ID=PATH`.
    pub registry_key: String,
    /// Expected provider verification identity for catalog metadata operations.
    pub registry_verification_identity: String,
    /// Expected provider verification identity for provenance operations.
    pub provenance_verification_identity: String,
    /// Maximum duration of each external signer operation in seconds.
    pub signer_timeout_seconds: u64,
}

/// Options for committing and signing a reviewed isolated registry release.
#[derive(Clone, Debug)]
pub struct ReleaseFinalizeRegistryArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Validated build report path.
    pub build_report: PathBuf,
    /// Reviewed generated transaction JSON path.
    pub transaction: PathBuf,
    /// Prepared isolated registry directory bound by the transaction.
    pub prepared_registry: PathBuf,
    /// Optional externally signed canonical container-release sidecar path.
    pub container_release: Option<PathBuf>,
    /// Optional Nix-produced signature input path paired with `container_release`.
    pub container_signature_input: Option<PathBuf>,
    /// New canonical finalization result JSON output path.
    pub result: PathBuf,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Registry roster key formatted as `KEY_ID=PATH`.
    pub registry_key: String,
    /// Expected provider verification identity for registry operations.
    pub registry_verification_identity: String,
    /// Maximum duration of each external signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// Public Git author and tagger name.
    pub git_name: String,
    /// Public Git author and tagger email.
    pub git_email: String,
    /// Frozen Git author and tagger time as Unix seconds.
    pub git_unix_seconds: i64,
    /// Frozen timezone offset in minutes east of UTC.
    pub git_offset_minutes: i32,
}

/// Options for closing and threshold-signing one release bundle.
#[derive(Clone, Debug)]
pub struct ReleaseFinalizeArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Payload tree directory path.
    pub payload: PathBuf,
    /// Canonical unsigned release-manifest payload path.
    pub manifest_payload: PathBuf,
    /// Built-state append-only release journal path.
    pub journal: PathBuf,
    /// Release-evidence public keys formatted as `KEY_ID=PATH`.
    pub signing_keys: Vec<String>,
    /// Independently pinned provider identities formatted as `KEY_ID=IDENTITY`.
    pub verification_identities: Vec<String>,
    /// Emit a canonical threshold signing request without invoking the signer.
    pub prepare_only: bool,
    /// Verified co-signer signature share paths.
    pub signature_shares: Vec<PathBuf>,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each external signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// RFC 3339 UTC finalization time recorded in the journal.
    pub recorded_at: String,
    /// New output directory containing bundle and finalized journal.
    pub output: PathBuf,
}

/// Options for generating and externally signing the static Nix cache.
#[derive(Clone, Debug)]
pub struct ReleaseFinalizeCacheArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Validated build report path.
    pub build_report: PathBuf,
    /// Finalized isolated registry directory path.
    pub registry: PathBuf,
    /// Cache-role public Ed25519 key formatted as `KEY_ID=PATH`.
    pub cache_key: String,
    /// Independently pinned provider identity for the cache key.
    pub verification_identity: String,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of each signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// Cache priority written into `nix-cache-info`.
    pub priority: u32,
    /// Optional maximum parallel NAR compression jobs.
    pub jobs: Option<usize>,
    /// New externally signed static-cache output directory.
    pub output: PathBuf,
}

/// Fitness attestation gate inputs shared across publication and channel steps.
#[derive(Clone, Debug, Default)]
pub struct ReleaseFitnessInputArgs {
    /// Optional directory of signed fitness attestations.
    pub fitness: Option<PathBuf>,
    /// Optional live tooling-closure digest bound by tooling fitness.
    pub tooling_digest: Option<String>,
    /// Optional live alert-configuration digest bound by alert-config fitness.
    pub alert_config_digest: Option<String>,
    /// Optional live Hub schema version bound by hub-schema fitness.
    pub hub_schema: Option<String>,
}

/// Options for publishing a finalized bundle to one destination's surface.
#[derive(Clone, Debug)]
pub struct ReleasePublishArgs {
    /// Optional expected candidate revision.
    pub stage_revision: Option<u64>,
    /// Upload immutable artifacts and retain an unpublished candidate.
    pub stage_only: bool,
    /// Optional completed candidate upload directory path.
    pub staged_upload: Option<PathBuf>,
    /// Destination to publish.
    pub to: String,
    /// Closed finalized bundle directory path.
    pub bundle: PathBuf,
    /// Current append-only journal path.
    pub journal: PathBuf,
    /// Optional composed surface overlay directory path.
    pub surface: Option<PathBuf>,
    /// Independently trusted TUF root keys formatted as `KEY_ID=PATH`.
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted TUF root signature count.
    pub trusted_root_threshold: u16,
    /// Trusted manifest keys formatted as `KEY_ID=PATH`.
    pub trusted_keys: Vec<String>,
    /// Destination surface receipt keys formatted as `KEY_ID=PATH`.
    pub receipt_keys: Vec<String>,
    /// Optional staging publication receipt path.
    pub predecessor_receipt: Option<PathBuf>,
    /// Staging surface receipt keys formatted as `KEY_ID=PATH`.
    pub predecessor_receipt_keys: Vec<String>,
    /// Signed staging-phase qualification directories.
    pub evidence: Vec<PathBuf>,
    /// Qualification authority keys formatted as `KEY_ID=PATH`.
    pub qualification_keys: Vec<String>,
    /// Environment fitness gate inputs.
    pub fitness: ReleaseFitnessInputArgs,
    /// Optional short-lived access token for a Hub surface.
    pub token: Option<String>,
    /// Optional maintainer configuration path.
    pub config: Option<PathBuf>,
    /// New receipt-and-journal output directory.
    pub output: PathBuf,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    pub direct_upload: aos_hub_client::DirectUploadOptions,
}

/// Options for executing and signing one destination's qualification phase.
#[derive(Clone, Debug)]
pub struct ReleaseQualifyRunArgs {
    /// Destination whose profile selects the cases.
    pub to: String,
    /// Collect a report for independent review without invoking the signer.
    pub prepare_only: bool,
    /// Optional already-collected canonical report path to admit.
    pub report_input: Option<PathBuf>,
    /// Qualification hold point (`staging`, `rollout`, or `complete`).
    pub phase: String,
    /// Rollout ring being admitted when `phase == "rollout"`.
    pub ring: Option<u16>,
    /// Expected channel generation before the ring when `phase == "rollout"`.
    pub prior_generation: Option<u64>,
    /// Current journal path for rollout and completion qualification.
    pub journal: Option<PathBuf>,
    /// Independent signed report review receipt paths.
    pub review_receipts: Vec<PathBuf>,
    /// Closed finalized bundle directory path.
    pub bundle: PathBuf,
    /// Publication receipt of the surface under test.
    pub staging_receipt: PathBuf,
    /// Optional verified prior release bundle for image update scenarios.
    pub predecessor_bundle: Option<PathBuf>,
    /// Trusted manifest keys formatted as `KEY_ID=PATH`.
    pub trusted_keys: Vec<String>,
    /// Receipt keys of the surface under test formatted as `KEY_ID=PATH`.
    pub hub_receipt_keys: Vec<String>,
    /// Native executors formatted as `PLATFORM=ABSOLUTE_PATH`.
    pub executors: Vec<String>,
    /// Expected executor identities formatted as `PLATFORM=IDENTITY`.
    pub executor_identities: Vec<String>,
    /// Maximum duration of each native executor operation in seconds.
    pub executor_timeout_seconds: u64,
    /// Optional explicit authority signer executable path.
    pub authority_executable: Option<PathBuf>,
    /// Optional explicit authority signer configuration path.
    pub authority_config: Option<PathBuf>,
    /// Qualification authority public key formatted as `KEY_ID=PATH`.
    pub authority_key: String,
    /// Independently pinned qualification signer provider identity.
    pub authority_verification_identity: String,
    /// Maximum duration of the authority signer operation in seconds.
    pub authority_timeout_seconds: u64,
    /// Lowercase 32-byte hexadecimal nonce seed for executor requests.
    pub executor_nonce: String,
    /// Lowercase 32-byte hexadecimal nonce for aggregate authority signing.
    pub authority_nonce: String,
    /// RFC 3339 admission time, or `"now"`.
    pub qualified_at: String,
    /// New qualification result output directory.
    pub output: PathBuf,
}

/// Options for composing a public release record from signed staging qualification.
#[derive(Clone, Debug)]
pub struct ReleaseRecordArgs {
    /// Production destination whose staging qualification is recorded.
    pub to: String,
    /// Closed finalized bundle directory path.
    pub bundle: PathBuf,
    /// Exact signed qualification envelope path.
    pub signed_qualification: PathBuf,
    /// Canonical staging-phase qualification report path.
    pub qualification_report: PathBuf,
    /// Exact staging publication receipt path.
    pub staging_receipt: PathBuf,
    /// Trusted manifest keys formatted as `KEY_ID=PATH`.
    pub trusted_keys: Vec<String>,
    /// Independently trusted qualification keys formatted as `KEY_ID=PATH`.
    pub qualification_keys: Vec<String>,
    /// Output path for the canonical release record JSON.
    pub output: PathBuf,
}

/// Channel rollout subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseChannelCommand {
    /// Compare-and-swap one planned channel partition range.
    Advance(ReleaseChannelAdvanceArgs),
    /// Verify rollout, retention, and operational handoff as complete.
    Complete(ReleaseChannelCompleteArgs),
}

/// Options for advancing one rollout ring of a destination channel.
#[derive(Clone, Debug)]
pub struct ReleaseChannelAdvanceArgs {
    /// Destination whose channel advances.
    pub to: String,
    /// One-based rollout ring to advance.
    pub ring: u16,
    /// Optional expected channel generation.
    pub prior_generation: Option<u64>,
    /// Optional signed rollout qualification directory path.
    pub qualification: Option<PathBuf>,
    /// Qualification authority keys formatted as `KEY_ID=PATH`.
    pub qualification_keys: Vec<String>,
    /// Closed finalized bundle directory path.
    pub bundle: PathBuf,
    /// Current append-only journal path.
    pub journal: PathBuf,
    /// Destination surface publication receipt path.
    pub publication_receipt: PathBuf,
    /// Earlier ring channel receipt paths.
    pub channel_receipts: Vec<PathBuf>,
    /// Trusted manifest keys formatted as `KEY_ID=PATH`.
    pub trusted_keys: Vec<String>,
    /// Destination surface receipt keys formatted as `KEY_ID=PATH`.
    pub receipt_keys: Vec<String>,
    /// Optional explicit channel receipt keys formatted as `KEY_ID=PATH`.
    pub channel_receipt_keys: Vec<String>,
    /// Environment fitness gate inputs.
    pub fitness: ReleaseFitnessInputArgs,
    /// Optional short-lived access token for a Hub surface.
    pub token: Option<String>,
    /// Optional maintainer configuration path.
    pub config: Option<PathBuf>,
    /// New channel evidence output directory.
    pub output: PathBuf,
}

/// Options for marking a destination's channel rollout complete.
#[derive(Clone, Debug)]
pub struct ReleaseChannelCompleteArgs {
    /// Destination whose rollout completes.
    pub to: String,
    /// Optional signed completion qualification directory path.
    pub qualification: Option<PathBuf>,
    /// Qualification authority keys formatted as `KEY_ID=PATH`.
    pub qualification_keys: Vec<String>,
    /// Closed finalized bundle directory path.
    pub bundle: PathBuf,
    /// Rolling append-only journal path.
    pub journal: PathBuf,
    /// Destination surface publication receipt path.
    pub publication_receipt: PathBuf,
    /// Signed channel receipt paths for every planned ring.
    pub channel_receipts: Vec<PathBuf>,
    /// Identical signed completion decision paths.
    pub completion_receipts: Vec<PathBuf>,
    /// Trusted manifest keys formatted as `KEY_ID=PATH`.
    pub trusted_keys: Vec<String>,
    /// Destination surface receipt keys formatted as `KEY_ID=PATH`.
    pub receipt_keys: Vec<String>,
    /// Optional explicit channel receipt keys formatted as `KEY_ID=PATH`.
    pub channel_receipt_keys: Vec<String>,
    /// Release-evidence completion approval keys formatted as `KEY_ID=PATH`.
    pub completion_keys: Vec<String>,
    /// New completion evidence output directory.
    pub output: PathBuf,
}

/// External signer audit subcommands.
#[derive(Clone, Debug)]
pub enum ReleaseSignerCommand {
    /// Submit one canonical request and verify its detached Ed25519 response.
    Invoke(ReleaseSignerInvokeArgs),
}

/// Options for invoking an external signer once with an explicit request and payload.
#[derive(Clone, Debug)]
pub struct ReleaseSignerInvokeArgs {
    /// Optional explicit external signer executable path.
    pub executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Canonical signing-request JSON path.
    pub request: PathBuf,
    /// Exact payload file path.
    pub payload: PathBuf,
    /// Trusted Ed25519 public key formatted as `KEY_ID=PATH`.
    pub trusted_key: String,
    /// Independently pinned provider identity.
    pub verification_identity: String,
    /// Maximum provider call time in seconds.
    pub timeout_seconds: u64,
    /// New canonical response output path.
    pub output: PathBuf,
}

/// Options for signing one multi-party threshold signing request with a single key.
#[derive(Clone, Debug)]
pub struct ReleaseSignShareArgs {
    /// Canonical threshold signing-request JSON path.
    pub request: PathBuf,
    /// Eligible key id held by this signer.
    pub key_id: String,
    /// Optional maintainer configuration path.
    pub config: Option<PathBuf>,
    /// Optional explicit public Ed25519 key path.
    pub public_key: Option<PathBuf>,
    /// Optional independently pinned provider verification identity.
    pub verification_identity: Option<String>,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional explicit external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Maximum duration of the external signer operation in seconds.
    pub signer_timeout_seconds: u64,
    /// New canonical signature-share JSON output path.
    pub output: PathBuf,
}

/// Options for displaying an append-only release journal.
#[derive(Clone, Debug)]
pub struct ReleaseStatusArgs {
    /// Canonical append-only release journal path.
    pub journal: PathBuf,
    /// Optional frozen plan path to list unpublished destinations.
    pub plan: Option<PathBuf>,
}

/// Options for realizing and repeat-checking every planned Nix output.
#[derive(Clone, Debug)]
pub struct ReleaseBuildArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// New build-evidence output directory.
    pub output: PathBuf,
    /// RFC 3339 UTC time at which the build operation began.
    pub started_at: String,
}

/// Options for assembling finalized release inputs into a closed unsigned payload.
#[derive(Clone, Debug)]
pub struct ReleaseAssembleArgs {
    /// Canonical release plan path.
    pub plan: PathBuf,
    /// Validated build report path.
    pub build_report: PathBuf,
    /// SPDX SBOM document path.
    pub sbom: PathBuf,
    /// Public contributor-authorization summary path.
    pub contributor_authorization: PathBuf,
    /// Reviewed canonical advisory disposition path.
    pub advisory_disposition: PathBuf,
    /// Externally signed static Nix cache directory path.
    pub cache: PathBuf,
    /// Cache-role public Ed25519 key formatted as `KEY_ID=PATH`.
    pub cache_key: String,
    /// Finalized isolated registry directory path.
    pub registry: PathBuf,
    /// Canonical registry finalization result JSON path.
    pub registry_result: PathBuf,
    /// Finalized image-set root directories.
    pub image_sets: Vec<PathBuf>,
    /// Optional final externally signed container publication bundle directory.
    pub container: Option<PathBuf>,
    /// RFC 3339 UTC time at which assembly validation completed.
    pub completed_at: String,
    /// New directory containing payload and canonical unsigned manifest.
    pub output: PathBuf,
}

/// Options for deriving and freezing a release plan.
#[derive(Clone, Debug)]
pub struct ReleasePlanArgs {
    /// Canonical reviewed planner-input JSON path.
    pub request: PathBuf,
    /// Public contributor-authorization evidence path.
    pub contributor_authorization: PathBuf,
    /// Optional predecessor manifest path for computing the change scope.
    pub predecessor_manifest: Option<PathBuf>,
    /// Directories of signed profile-override envelopes.
    pub overrides: Vec<PathBuf>,
    /// Release-evidence override approval keys formatted as `KEY_ID=PATH`.
    pub override_keys: Vec<String>,
    /// Optional maintainer branch prefix for overridden hotfix branches.
    pub branch_prefix: Option<String>,
    /// New canonical release-plan output path.
    pub output: PathBuf,
}

/// Options for verifying a captured release bundle offline.
#[derive(Clone, Debug)]
pub struct ReleaseVerifyArgs {
    /// Closed release bundle directory path.
    pub bundle: PathBuf,
    /// Trusted manifest keys formatted as `KEY_ID=PATH`.
    pub trusted_keys: Vec<String>,
    /// Optional append-only canonical JSONL release journal path.
    pub journal: Option<PathBuf>,
}
