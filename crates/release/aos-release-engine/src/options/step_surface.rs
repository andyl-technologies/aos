//! Explicit leaf release step options for TUF, publication, qualification, and channel rollout.

use std::path::PathBuf;

use super::ReleaseDirectUploadArgs;

/// Options for installing a first approved registry base on an empty surface.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseBootstrapArgs {
    /// Canonical release plan whose registry base is being installed
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Complete static registry surface at the exact planned base commit
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry_surface: PathBuf,
    /// Surface receiving the base
    #[cfg_attr(
        feature = "clap",
        arg(long, value_parser = ["staging", "production"])
    )]
    pub environment: String,
    /// Identical signed bootstrap intent; repeat to satisfy its threshold
    #[cfg_attr(feature = "clap", arg(long = "signed-intent", required = true))]
    pub signed_intents: Vec<PathBuf>,
    /// Release-evidence key as KEY_ID=PATH; repeat for the planned threshold
    #[cfg_attr(
        feature = "clap",
        arg(long = "approval-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub approval_keys: Vec<String>,
    /// Short-lived access token for a Hub surface
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_TOKEN", hide_env_values = true))]
    pub token: Option<String>,
    /// Maintainer configuration with static-surface credentials and signers
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
    /// New bootstrap evidence directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub direct_upload: ReleaseDirectUploadArgs,
}

/// TUF timestamp renewal and publication subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseTimestampCommand {
    /// Sign a fresh pointer to one already-authorized snapshot
    Refresh(ReleaseTimestampRefreshArgs),
    /// Publish and publicly verify one exact signed timestamp pointer
    Publish(ReleaseTimestampPublishArgs),
}

/// Options for publishing a signed TUF timestamp.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseTimestampPublishArgs {
    /// Destination whose surface receives or serves the timestamp
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Canonical release plan governing the timestamp operation
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Current signed TUF root envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub root: PathBuf,
    /// Current signed immutable snapshot envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub snapshot: PathBuf,
    /// Fresh signed timestamp envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub timestamp: PathBuf,
    /// Previous timestamp version, or zero for the first publication
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 0))]
    pub previous_version: u64,
    /// Independently trusted root key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-root-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 2))]
    pub trusted_root_threshold: u16,
    /// Complete registry surface containing the timestamp and snapshot paths
    #[cfg_attr(feature = "clap", arg(long))]
    pub registry_surface: PathBuf,
    /// Short-lived access token for a Hub surface
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_TOKEN", hide_env_values = true))]
    pub token: Option<String>,
    /// Maintainer configuration with static-surface credentials and signers
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
    /// New timestamp publication evidence directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub direct_upload: ReleaseDirectUploadArgs,
}

/// Options for signing a fresh TUF timestamp.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseTimestampRefreshArgs {
    /// Destination whose surface receives or serves the timestamp
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Canonical release plan governing the timestamp operation
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Current signed TUF root envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub root: PathBuf,
    /// Current signed immutable snapshot envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub snapshot: PathBuf,
    /// Timestamp the surface serves now, over this or an older snapshot
    #[cfg_attr(feature = "clap", arg(long))]
    pub previous_timestamp: Option<PathBuf>,
    /// Independently trusted root key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-root-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 2))]
    pub trusted_root_threshold: u16,
    /// Timestamp signing key as KEY_ID=PATH; repeat to satisfy its threshold
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "signing-key",
            value_name = "KEY_ID=PATH",
            required_unless_present = "prepare_only"
        )
    )]
    pub signing_keys: Vec<String>,
    /// Emit a canonical timestamp threshold signing request without invoking the signer
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "signature_shares"))]
    pub prepare_only: bool,
    /// Verified co-signer signature share JSON; repeat to satisfy the timestamp threshold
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
    /// Strictly increasing timestamp metadata version
    #[cfg_attr(feature = "clap", arg(long))]
    pub version: u64,
    /// RFC 3339 UTC issuance time
    #[cfg_attr(feature = "clap", arg(long))]
    pub issued_at: String,
    /// RFC 3339 UTC expiry no more than 48 hours after issuance
    #[cfg_attr(feature = "clap", arg(long))]
    pub expires: String,
    /// New canonical signed timestamp path
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for constructing immutable role-separated TUF repository metadata.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseTufArgs {
    /// Optional destination name bound into multi-party signing requests
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: Option<String>,
    /// Public release record authorized by the delegated targets
    #[cfg_attr(feature = "clap", arg(long))]
    pub release_record: Option<PathBuf>,
    /// Canonical release plan governing the metadata
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Finalized release bundle whose signed manifest is authorized
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Manifest verification key as KEY_ID=PATH; repeat to threshold
    #[cfg_attr(
        feature = "clap",
        arg(long = "manifest-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub manifest_keys: Vec<String>,
    /// Current signed TUF root envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub root: PathBuf,
    /// Previous signed root when the current root is a rotation
    #[cfg_attr(feature = "clap", arg(long))]
    pub previous_root: Option<PathBuf>,
    /// Independently trusted root key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-root-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 2))]
    pub trusted_root_threshold: u16,
    /// Top-level targets signing key as KEY_ID=PATH; repeat to threshold
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "targets-key",
            value_name = "KEY_ID=PATH",
            required_unless_present = "prepare_only"
        )
    )]
    pub targets_keys: Vec<String>,
    /// Release-class delegated signing key as KEY_ID=PATH; repeat to threshold
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "delegated-key",
            value_name = "KEY_ID=PATH",
            required_unless_present = "prepare_only"
        )
    )]
    pub delegated_keys: Vec<String>,
    /// Snapshot signing key as KEY_ID=PATH; repeat to threshold
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "snapshot-key",
            value_name = "KEY_ID=PATH",
            required_unless_present = "prepare_only"
        )
    )]
    pub snapshot_keys: Vec<String>,
    /// Emit canonical TUF threshold signing request(s) without invoking the signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub prepare_only: bool,
    /// Verified co-signer signature share JSON; repeat for targets, delegated, and snapshot roles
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
    /// Top-level targets metadata version
    #[cfg_attr(feature = "clap", arg(long))]
    pub targets_version: u64,
    /// Release-class delegated metadata version
    #[cfg_attr(feature = "clap", arg(long))]
    pub delegated_version: u64,
    /// Snapshot metadata version
    #[cfg_attr(feature = "clap", arg(long))]
    pub snapshot_version: u64,
    /// RFC 3339 UTC top-level targets expiry
    #[cfg_attr(feature = "clap", arg(long))]
    pub targets_expires: String,
    /// RFC 3339 UTC delegated targets expiry
    #[cfg_attr(feature = "clap", arg(long))]
    pub delegated_expires: String,
    /// RFC 3339 UTC snapshot expiry
    #[cfg_attr(feature = "clap", arg(long))]
    pub snapshot_expires: String,
    /// RFC 3339 UTC verification time
    #[cfg_attr(feature = "clap", arg(long))]
    pub now: String,
    /// New immutable TUF metadata directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for composing registry, release target, and TUF bytes for one destination.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseComposeSurfaceArgs {
    /// Destination whose surface is composed
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Public release record authorized by the delegated targets
    #[cfg_attr(feature = "clap", arg(long))]
    pub release_record: Option<PathBuf>,
    /// Canonical release plan governing the metadata
    #[cfg_attr(feature = "clap", arg(long))]
    pub plan: PathBuf,
    /// Finalized release bundle whose signed manifest is authorized
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Manifest verification key as KEY_ID=PATH; repeat to threshold
    #[cfg_attr(
        feature = "clap",
        arg(long = "manifest-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub manifest_keys: Vec<String>,
    /// Existing immutable registry/cache publication surface
    #[cfg_attr(feature = "clap", arg(long))]
    pub base_surface: PathBuf,
    /// Current signed TUF root envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub root: PathBuf,
    /// Previous signed root when the current root is a rotation
    #[cfg_attr(feature = "clap", arg(long))]
    pub previous_root: Option<PathBuf>,
    /// Signed top-level TUF targets envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub targets: PathBuf,
    /// Signed release-class delegated targets envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub delegated: PathBuf,
    /// Signed immutable TUF snapshot envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub snapshot: PathBuf,
    /// Fresh signed TUF timestamp envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub timestamp: PathBuf,
    /// Independently trusted root key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-root-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted root signature count
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 2))]
    pub trusted_root_threshold: u16,
    /// Prior timestamp version, or zero for the first timestamp
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 0))]
    pub previous_timestamp_version: u64,
    /// RFC 3339 UTC verification time
    #[cfg_attr(feature = "clap", arg(long))]
    pub now: String,
    /// New complete publication surface; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Fitness attestation gate inputs shared across publication and channel steps.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseFitnessInputArgs {
    /// Directory of signed fitness attestations, as `<kind>/<performed_at>.json`.
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            help = "Directory of signed fitness attestations, as <kind>/<performed_at>.json"
        )
    )]
    pub fitness: Option<PathBuf>,
    /// Live tooling-closure digest bound by tooling fitness
    #[cfg_attr(feature = "clap", arg(long))]
    pub tooling_digest: Option<String>,
    /// Live alert-configuration digest bound by alert-config fitness
    #[cfg_attr(feature = "clap", arg(long))]
    pub alert_config_digest: Option<String>,
    /// Live Hub schema version bound by hub-schema fitness
    #[cfg_attr(feature = "clap", arg(long))]
    pub hub_schema: Option<String>,
}

/// Options for publishing a finalized bundle to one destination's surface.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleasePublishArgs {
    /// Expected candidate revision for an upload update or publication
    #[cfg_attr(feature = "clap", arg(long))]
    pub stage_revision: Option<u64>,
    /// Upload immutable artifacts and retain an unpublished candidate
    #[cfg_attr(feature = "clap", arg(long))]
    pub stage_only: bool,
    /// Completed candidate upload directory whose exact revision is being published
    #[cfg_attr(feature = "clap", arg(long))]
    pub staged_upload: Option<PathBuf>,
    /// Destination to publish, such as staging/edge or production/stable
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Closed finalized bundle
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Current append-only journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: PathBuf,
    /// Composed surface (TUF metadata, release record) to publish with the bundle
    #[cfg_attr(feature = "clap", arg(long, requires = "trusted_root_keys"))]
    pub surface: Option<PathBuf>,
    /// Independently trusted TUF root key as KEY_ID=PATH, verifying --surface
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "trusted-root-key",
            value_name = "KEY_ID=PATH",
            requires = "surface"
        )
    )]
    pub trusted_root_keys: Vec<String>,
    /// Required independently trusted TUF root signature count
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 2))]
    pub trusted_root_threshold: u16,
    /// Trusted manifest key as KEY_ID=PATH; repeat to satisfy thresholds
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_keys: Vec<String>,
    /// Destination surface receipt key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "receipt-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub receipt_keys: Vec<String>,
    /// Staging publication receipt, required for production destinations
    #[cfg_attr(feature = "clap", arg(long))]
    pub predecessor_receipt: Option<PathBuf>,
    /// Staging surface receipt key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "predecessor-receipt-key", value_name = "KEY_ID=PATH")
    )]
    pub predecessor_receipt_keys: Vec<String>,
    /// Signed staging-phase qualification directory; repeatable
    #[cfg_attr(feature = "clap", arg(long = "evidence"))]
    pub evidence: Vec<PathBuf>,
    /// Qualification authority key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "qualification-key", value_name = "KEY_ID=PATH")
    )]
    pub qualification_keys: Vec<String>,
    /// Environment fitness gate inputs.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub fitness: ReleaseFitnessInputArgs,
    /// Short-lived access token for a Hub surface
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_TOKEN", hide_env_values = true))]
    pub token: Option<String>,
    /// Maintainer configuration with static-surface credentials and signers
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
    /// New receipt-and-journal directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
    /// Optional Hub direct-upload policy and retry-journal overrides.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub direct_upload: ReleaseDirectUploadArgs,
}

/// Options for executing and signing one destination's qualification phase.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseQualifyRunArgs {
    /// Destination whose profile selects the cases
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Collect a report for independent review without invoking the signer
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "report_input"))]
    pub prepare_only: bool,
    /// Admit an already collected canonical report after independent review
    #[cfg_attr(feature = "clap", arg(long))]
    pub report_input: Option<PathBuf>,
    /// Select the hold point whose exact public objects are qualified
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "staging", value_parser = ["staging", "rollout", "complete"])
    )]
    pub phase: String,
    /// Rollout ring being admitted, required for the rollout phase
    #[cfg_attr(feature = "clap", arg(long, required_if_eq("phase", "rollout")))]
    pub ring: Option<u16>,
    /// Expected channel generation before the ring, required for the rollout phase
    #[cfg_attr(feature = "clap", arg(long, required_if_eq("phase", "rollout")))]
    pub prior_generation: Option<u64>,
    /// Current journal, required for rollout and completion qualification
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: Option<PathBuf>,
    /// Independent signed report review; repeat to the release-evidence threshold
    #[cfg_attr(feature = "clap", arg(long = "review-receipt"))]
    pub review_receipts: Vec<PathBuf>,
    /// Closed finalized bundle whose public staging objects are tested
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Publication receipt of the surface under test
    #[cfg_attr(feature = "clap", arg(long, alias = "publication-receipt"))]
    pub staging_receipt: PathBuf,
    /// Verified prior release bundle used by image update scenarios
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "report_input"))]
    pub predecessor_bundle: Option<PathBuf>,
    /// Trusted manifest key as KEY_ID=PATH; repeat to satisfy thresholds
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_keys: Vec<String>,
    /// Receipt key of the surface under test as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "hub-receipt-key",
            alias = "receipt-key",
            value_name = "KEY_ID=PATH",
            required = true
        )
    )]
    pub hub_receipt_keys: Vec<String>,
    /// Executor as PLATFORM=ABSOLUTE_PATH for each applicable platform
    #[cfg_attr(
        feature = "clap",
        arg(long = "executor", value_name = "PLATFORM=PATH", required = true)
    )]
    pub executors: Vec<String>,
    /// Expected executor identity as PLATFORM=IDENTITY for each applicable platform
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "executor-identity",
            value_name = "PLATFORM=IDENTITY",
            required = true
        )
    )]
    pub executor_identities: Vec<String>,
    /// Maximum duration of each native executor operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 1800))]
    pub executor_timeout_seconds: u64,
    /// Absolute path to an external authority signer; defaults to the bundled signer
    #[cfg_attr(feature = "clap", arg(long))]
    pub authority_executable: Option<PathBuf>,
    /// Authority signer configuration, passed as AOS_RELEASE_SIGNER_CONFIG
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub authority_config: Option<PathBuf>,
    /// Qualification authority public key as KEY_ID=PATH
    #[cfg_attr(feature = "clap", arg(long, value_name = "KEY_ID=PATH"))]
    pub authority_key: String,
    /// Independently pinned qualification signer provider identity
    #[cfg_attr(feature = "clap", arg(long))]
    pub authority_verification_identity: String,
    /// Maximum duration of the authority signer operation in seconds
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 120))]
    pub authority_timeout_seconds: u64,
    /// Lowercase 32-byte hexadecimal nonce seed for executor requests
    #[cfg_attr(feature = "clap", arg(long))]
    pub executor_nonce: String,
    /// Lowercase 32-byte hexadecimal nonce for aggregate authority signing
    #[cfg_attr(feature = "clap", arg(long))]
    pub authority_nonce: String,
    /// RFC 3339 admission time, or now after observations have been collected
    #[cfg_attr(feature = "clap", arg(long, default_value = "now"))]
    pub qualified_at: String,
    /// New qualification result directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for composing a public release record from signed staging qualification.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseRecordArgs {
    /// Production destination whose staging qualification is recorded
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Closed finalized bundle already qualified in staging
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Exact signed qualification envelope
    #[cfg_attr(feature = "clap", arg(long))]
    pub signed_qualification: PathBuf,
    /// Canonical staging-phase qualification report
    #[cfg_attr(feature = "clap", arg(long))]
    pub qualification_report: PathBuf,
    /// Exact staging publication receipt the qualification binds
    #[cfg_attr(feature = "clap", arg(long))]
    pub staging_receipt: PathBuf,
    /// Trusted manifest key as KEY_ID=PATH; repeat to satisfy thresholds
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_keys: Vec<String>,
    /// Independently trusted qualification key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "qualification-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub qualification_keys: Vec<String>,
    /// Destination for the canonical release record JSON
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Channel rollout subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum ReleaseChannelCommand {
    /// Compare-and-swap one planned channel partition range
    Advance(ReleaseChannelAdvanceArgs),
    /// Verify rollout, retention, and operational handoff as complete
    Complete(ReleaseChannelCompleteArgs),
}

/// Options for advancing one rollout ring of a destination channel.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseChannelAdvanceArgs {
    /// Destination whose channel advances
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// One-based rollout ring to advance
    #[cfg_attr(feature = "clap", arg(long))]
    pub ring: u16,
    /// Expected channel generation; read from a static surface when omitted
    #[cfg_attr(feature = "clap", arg(long))]
    pub prior_generation: Option<u64>,
    /// Signed rollout or completion qualification directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub qualification: Option<PathBuf>,
    /// Qualification authority key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "qualification-key", value_name = "KEY_ID=PATH")
    )]
    pub qualification_keys: Vec<String>,
    /// Closed finalized bundle
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Current append-only journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: PathBuf,
    /// Destination surface publication receipt
    #[cfg_attr(feature = "clap", arg(long))]
    pub publication_receipt: PathBuf,
    /// Channel receipt of an earlier ring of this destination; repeatable
    #[cfg_attr(feature = "clap", arg(long = "channel-receipt"))]
    pub channel_receipts: Vec<PathBuf>,
    /// Trusted manifest key as KEY_ID=PATH; repeat to satisfy thresholds
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_keys: Vec<String>,
    /// Destination surface receipt key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "receipt-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub receipt_keys: Vec<String>,
    /// Channel receipt key as KEY_ID=PATH; defaults to the receipt keys
    #[cfg_attr(
        feature = "clap",
        arg(long = "channel-receipt-key", value_name = "KEY_ID=PATH")
    )]
    pub channel_receipt_keys: Vec<String>,
    /// Environment fitness gate inputs.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub fitness: ReleaseFitnessInputArgs,
    /// Short-lived access token for a Hub surface
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_TOKEN", hide_env_values = true))]
    pub token: Option<String>,
    /// Maintainer configuration with static-surface credentials and signers
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
    /// New channel evidence directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}

/// Options for marking a destination's channel rollout complete.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseChannelCompleteArgs {
    /// Destination whose rollout completes
    #[cfg_attr(feature = "clap", arg(long))]
    pub to: String,
    /// Signed rollout or completion qualification directory
    #[cfg_attr(feature = "clap", arg(long))]
    pub qualification: Option<PathBuf>,
    /// Qualification authority key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "qualification-key", value_name = "KEY_ID=PATH")
    )]
    pub qualification_keys: Vec<String>,
    /// Closed finalized bundle
    #[cfg_attr(feature = "clap", arg(long))]
    pub bundle: PathBuf,
    /// Current append-only journal
    #[cfg_attr(feature = "clap", arg(long))]
    pub journal: PathBuf,
    /// Destination surface publication receipt
    #[cfg_attr(feature = "clap", arg(long))]
    pub publication_receipt: PathBuf,
    /// Signed channel receipt; repeat for every planned ring
    #[cfg_attr(feature = "clap", arg(long = "channel-receipt", required = true))]
    pub channel_receipts: Vec<PathBuf>,
    /// Identical signed completion decision; repeat to satisfy its threshold
    #[cfg_attr(feature = "clap", arg(long = "completion-receipt", required = true))]
    pub completion_receipts: Vec<PathBuf>,
    /// Trusted manifest key as KEY_ID=PATH; repeat to satisfy thresholds
    #[cfg_attr(
        feature = "clap",
        arg(long = "trusted-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub trusted_keys: Vec<String>,
    /// Destination surface receipt key as KEY_ID=PATH
    #[cfg_attr(
        feature = "clap",
        arg(long = "receipt-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub receipt_keys: Vec<String>,
    /// Channel receipt key as KEY_ID=PATH; defaults to the receipt keys
    #[cfg_attr(
        feature = "clap",
        arg(long = "channel-receipt-key", value_name = "KEY_ID=PATH")
    )]
    pub channel_receipt_keys: Vec<String>,
    /// Release-evidence key as KEY_ID=PATH; repeat for the planned threshold
    #[cfg_attr(
        feature = "clap",
        arg(long = "completion-key", value_name = "KEY_ID=PATH", required = true)
    )]
    pub completion_keys: Vec<String>,
    /// New completion evidence directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
}
