//! Top-level porcelain workflow options for `aos maintain release`.

use std::path::PathBuf;

use super::{ReleaseDirectUploadArgs, ReleaseStepCommand};

/// Top-level release workflow or explicit leaf-step command.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseCommand {
    /// Derive a release's plan request from the maintainer configuration and freeze the plan
    New(ReleaseNewArgs),
    /// Run every automated step toward a destination until it completes or needs a person
    Advance(ReleaseAdvanceArgs),
    /// Publish a fully uploaded destination after explicit review
    Publish(ReleaseDestinationArgs),
    /// Show the release state, each destination's state, and the next step
    Status(ReleaseWorkArgs),
    /// List all releases under work_root with their states and pending actions
    List(ReleaseListArgs),
    /// List a destination's obligations, qualification cases, and whether each is met
    Explain(ReleaseExplainArgs),
    /// Inspect or sign the pending qualification review or completion approval
    Review(ReleaseReviewArgs),
    /// Prepare, inspect, contribute, or collect multi-party threshold signature shares
    #[cfg_attr(feature = "clap", command(subcommand))]
    Sign(ReleaseSignCommand),
    /// Record a terminal failure in the release journal with a reason
    Abort(ReleaseAbortArgs),
    /// Discard an uploaded unreleased candidate for a destination
    Discard(ReleaseDiscardArgs),
    /// Atomically move a stale or failed work directory aside without clobbering
    Retire(ReleaseRetireArgs),
    /// Emit starter canonical JSON templates for release inputs and overrides
    #[cfg_attr(feature = "clap", command(subcommand))]
    Template(ReleaseTemplateCommand),
    /// Record and inspect environment fitness attestations
    #[cfg_attr(feature = "clap", command(subcommand))]
    Fitness(ReleaseFitnessCommand),
    /// Run one explicit release operation
    #[cfg_attr(feature = "clap", command(subcommand))]
    Step(Box<ReleaseStepCommand>),
}

/// Options for deriving a plan request and freezing a new release plan.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseNewArgs {
    /// Registry to release; must equal the configuration's registry
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry: String,

    /// Calendar release version, such as 2026.9.0-dev.20260929.1
    #[cfg_attr(feature = "clap", arg(long))]
    pub version: String,

    /// Release identity (defaults to `release-<version>`).
    #[cfg_attr(
        feature = "clap",
        arg(long, help = "Release identity [default: release-<version>]")
    )]
    pub release_id: Option<String>,

    /// Reviewed Linux image decisions (JSON array of image plans; omit to auto-derive from Nix)
    #[cfg_attr(feature = "clap", arg(long))]
    pub images: Option<PathBuf>,

    /// Maintainer branch prefix for overridden hotfix branches [env: AOS_BRANCH_PREFIX]
    #[cfg_attr(feature = "clap", arg(long))]
    pub branch_prefix: Option<String>,

    /// Directory of signed profile-override envelopes to plan with
    #[cfg_attr(feature = "clap", arg(long = "override", value_name = "DIR"))]
    pub override_dir: Option<PathBuf>,

    /// Plan a registry's first release from its root commit; staging must hold no publication
    #[cfg_attr(feature = "clap", arg(long, requires = "source_registry"))]
    pub first_release: bool,

    /// Clean single-commit authoring clone whose root commit is the first release's base
    #[cfg_attr(
        feature = "clap",
        arg(long, value_name = "DIR", requires = "first_release")
    )]
    pub source_registry: Option<PathBuf>,

    /// Derive and write request.json, then stop before planning
    #[cfg_attr(feature = "clap", arg(long))]
    pub request_only: bool,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for advancing a release toward one destination.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseAdvanceArgs {
    /// Destination to advance, such as staging/edge or production/stable
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,

    /// Stop after this one-based rollout ring
    #[cfg_attr(feature = "clap", arg(long))]
    pub ring: Option<u16>,

    /// Re-freeze the unbuilt plan with the signed override envelopes in DIR
    #[cfg_attr(feature = "clap", arg(long = "override", value_name = "DIR"))]
    pub override_dir: Option<PathBuf>,

    /// Stop after uploading immutable artifacts, before release visibility changes
    #[cfg_attr(feature = "clap", arg(long))]
    pub stop_after_upload: bool,

    /// Expected current candidate revision when updating an immutable upload
    #[cfg_attr(feature = "clap", arg(long, requires = "stop_after_upload"))]
    pub stage_revision: Option<u64>,

    /// Accept the reviewed isolated registry transaction and continue
    #[cfg_attr(feature = "clap", arg(long))]
    pub accept_transaction: bool,

    /// Verify every published object byte-for-byte on public read-back instead of
    /// sampling immutable payloads
    #[cfg_attr(feature = "clap", arg(long, alias = "full-readback"))]
    pub verify_all_objects: bool,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,

    /// Optional Hub direct-upload policy and retry-journal overrides.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub direct_upload: ReleaseDirectUploadArgs,
}

/// Options for publishing a previously uploaded destination.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseDestinationArgs {
    /// Exact candidate revision selected for publication
    #[cfg_attr(feature = "clap", arg(long))]
    pub stage_revision: Option<u64>,

    /// Destination to publish, such as staging/edge or production/stable
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,

    /// Verify every published object byte-for-byte on public read-back instead of
    /// sampling immutable payloads
    #[cfg_attr(feature = "clap", arg(long, alias = "full-readback"))]
    pub verify_all_objects: bool,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,

    /// Optional Hub direct-upload policy and retry-journal overrides.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub direct_upload: ReleaseDirectUploadArgs,
}

/// Options selecting a release work directory and maintainer configuration.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseWorkArgs {
    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for listing all releases under `work_root`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseListArgs {
    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for explaining a destination's obligations and qualification status.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseExplainArgs {
    /// Destination to explain, such as production/stable
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for inspecting or signing a pending review or completion approval.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseReviewArgs {
    /// Destination to review, such as production/stable
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: Option<String>,

    /// Hold point to review (`staging`, `rollout-<ring>`, or `complete`).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            help = "Hold point to review (staging, rollout-<ring>, or complete)"
        )
    )]
    pub phase: Option<String>,

    /// Inspect the pending review or completion approval without signing
    #[cfg_attr(feature = "clap", arg(long))]
    pub dry_run: bool,

    /// Skip interactive confirmation before invoking the signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub yes: bool,

    /// Sign a rejection instead of an approval
    #[cfg_attr(feature = "clap", arg(long, requires = "reason"))]
    pub reject: bool,

    /// Reason recorded beside a rejection
    #[cfg_attr(feature = "clap", arg(long, requires = "reject"))]
    pub reason: Option<String>,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Multi-party threshold signing subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseSignCommand {
    /// Show pending signing requests, collected shares, and remaining thresholds
    Status(ReleaseWorkArgs),
    /// Write pending threshold signing request(s) into the work directory
    Prepare(ReleaseSignPrepareArgs),
    /// Inspect and sign one threshold signing request with this maintainer's key
    Contribute(ReleaseSignContributeArgs),
    /// Validate and install co-signer signature share(s) into the work directory
    Collect(ReleaseSignCollectArgs),
}

/// Options for preparing threshold signing requests.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseSignPrepareArgs {
    /// Destination whose TUF or timestamp signing request is prepared
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: Option<String>,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for contributing a local co-signer signature share.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseSignContributeArgs {
    /// Canonical threshold signing-request JSON to inspect and sign
    #[cfg_attr(feature = "clap", arg(long))]
    pub request: PathBuf,

    /// Eligible key id to sign with [default: configured reviewer or sole matching role key]
    #[cfg_attr(feature = "clap", arg(long))]
    pub key_id: Option<String>,

    /// New canonical signature-share path [default: share-<key_id>.json]
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: Option<PathBuf>,

    /// Inspect the signing request without prompting or invoking the signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub dry_run: bool,

    /// Skip interactive confirmation before invoking the signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub yes: bool,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for collecting co-signer signature shares into the work directory.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseSignCollectArgs {
    /// Co-signer signature-share JSON to verify and install; repeatable
    #[cfg_attr(
        feature = "clap",
        arg(long = "share", value_name = "PATH", required = true)
    )]
    pub shares: Vec<PathBuf>,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for recording a terminal abort in the release journal.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseAbortArgs {
    /// Reason recorded for aborting the release
    #[cfg_attr(feature = "clap", arg(long))]
    pub reason: String,

    /// Skip interactive confirmation
    #[cfg_attr(feature = "clap", arg(long))]
    pub yes: bool,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for discarding an uploaded unreleased candidate.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseDiscardArgs {
    /// Destination whose uploaded candidate is discarded
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,

    /// Expected candidate revision to discard
    #[cfg_attr(feature = "clap", arg(long))]
    pub stage_revision: Option<u64>,

    /// Skip interactive confirmation
    #[cfg_attr(feature = "clap", arg(long))]
    pub yes: bool,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Work-directory target eligible for atomic no-clobber retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum ReleaseRetireTarget {
    /// Failed or stale image finalization work directory
    Image,
    /// Prepared isolated registry directory and transaction
    Registry,
    /// Qualification attempt directory for one destination and phase
    Qualification,
    /// Unpublished timestamp attempt directory for one destination
    Timestamp,
}

/// Options for retiring a failed or stale work-directory area.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseRetireArgs {
    /// Work directory area to move aside
    #[cfg_attr(feature = "clap", arg(long, value_enum))]
    pub target: ReleaseRetireTarget,

    /// Destination for qualification or timestamp targets
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: Option<String>,

    /// Qualification hold point (`staging`, `rollout-<ring>`, or `complete`).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            help = "Qualification hold point (staging, rollout-<ring>, or complete)"
        )
    )]
    pub phase: Option<String>,

    /// Image platform (for example x86_64-linux) when retiring a specific image cell
    #[cfg_attr(feature = "clap", arg(long))]
    pub platform: Option<String>,

    /// System variant (for example server) when retiring a specific image cell
    #[cfg_attr(feature = "clap", arg(long))]
    pub variant: Option<String>,

    /// Skip interactive confirmation
    #[cfg_attr(feature = "clap", arg(long))]
    pub yes: bool,

    /// Work directory [default: sole active release under work_root]
    #[cfg_attr(feature = "clap", arg(long))]
    pub work: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Starter template generation subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseTemplateCommand {
    /// Print a starter --images JSON array for `aos maintain release new`
    Images(ReleaseTemplateImagesArgs),
    /// Print a canonical profile-override payload JSON ready for `aos-release-signer sign-evidence`
    Override(ReleaseTemplateOverrideArgs),
}

/// Options for generating a starter `--images` template.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseTemplateImagesArgs {
    /// Target registry for the starter image matrix [default: andyl/experimental]
    #[cfg_attr(feature = "clap", arg(long, default_value = "andyl/experimental"))]
    pub registry: String,
}

/// Relaxation kind for a profile-override template.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum ReleaseOverrideTemplateKind {
    /// Relax only the observation soak window
    Soak,
    /// Relax only the rollout ring schedule
    Rings,
    /// Relax both the soak window and rollout ring schedule
    SoakAndRings,
}

/// Options for generating a canonical profile-override template payload.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseTemplateOverrideArgs {
    /// Override relaxation kind
    #[cfg_attr(feature = "clap", arg(long, value_enum))]
    pub kind: ReleaseOverrideTemplateKind,

    /// Incident reference or reason justifying the override
    #[cfg_attr(feature = "clap", arg(long, alias = "incident"))]
    pub reason: String,

    /// Registry trust domain [default: andyl/main]
    #[cfg_attr(feature = "clap", arg(long, default_value = "andyl/main"))]
    pub registry: String,

    /// Immutable release identity, such as release-2026.10.1
    #[cfg_attr(feature = "clap", arg(long))]
    pub release_id: String,

    /// Destination name [default: production/stable]
    #[cfg_attr(feature = "clap", arg(long, default_value = "production/stable"))]
    pub destination: String,

    /// Release-evidence signer key id approving the override
    #[cfg_attr(feature = "clap", arg(long))]
    pub authority_id: String,

    /// Replacement soak duration in seconds (minimum 86400)
    #[cfg_attr(feature = "clap", arg(long))]
    pub soak_seconds: Option<u64>,

    /// Rollout ring as PARTITIONS:OBSERVE_SECONDS; repeatable (must end at 256)
    #[cfg_attr(
        feature = "clap",
        arg(long = "ring", value_name = "PARTITIONS:OBSERVE_SECONDS")
    )]
    pub rings: Vec<String>,

    /// RFC 3339 UTC approval time [default: now]
    #[cfg_attr(feature = "clap", arg(long))]
    pub approved_at: Option<String>,
}

/// Environment fitness attestation subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseFitnessCommand {
    /// Sign and record an attestation from one exercise report
    Run(ReleaseFitnessRunArgs),
    /// Show each fitness kind's newest attestation, age, and bindings
    Status(ReleaseFitnessStatusArgs),
}

/// Options for recording a fitness attestation.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFitnessRunArgs {
    /// Fitness kind, such as storage-restore or hub-restore
    pub kind: String,

    /// Exercise report (aos.release.fitness-report/v1) [default: standard input]
    #[cfg_attr(feature = "clap", arg(long))]
    pub report: Option<PathBuf>,

    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}

/// Options for inspecting recorded fitness attestations.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFitnessStatusArgs {
    /// Maintainer configuration [default: $AOS_RELEASE_CONFIG or the standard search]
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
}
