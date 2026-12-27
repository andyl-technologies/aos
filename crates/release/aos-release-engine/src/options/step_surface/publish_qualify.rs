//! Leaf release step options for publication, qualification, release records, and channel rollout.

use std::path::PathBuf;

use super::super::ReleaseDirectUploadArgs;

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
    /// Staging publication receipt, required when the destination follows staging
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
    /// Production Hub origin URL; must match the frozen plan's Hub origin [env: AOS_HUB]
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_HUB", value_name = "URL"))]
    pub hub: Option<String>,
    /// Short-lived access token for a Hub surface
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_TOKEN", hide_env_values = true))]
    pub token: Option<String>,
    /// Maintainer configuration with static-surface credentials and signers
    #[cfg_attr(feature = "clap", arg(long))]
    pub config: Option<PathBuf>,
    /// New receipt-and-journal directory; existing paths are never replaced
    #[cfg_attr(feature = "clap", arg(long))]
    pub output: PathBuf,
    /// Verify every published object byte-for-byte on public read-back instead of
    /// sampling immutable payloads
    #[cfg_attr(feature = "clap", arg(long, alias = "full-readback"))]
    pub verify_all_objects: bool,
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
        arg(
            long = "qualification-key",
            value_name = "KEY_ID=PATH",
            required = true
        )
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
    /// Production Hub origin URL; must match the frozen plan's Hub origin [env: AOS_HUB]
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_HUB", value_name = "URL"))]
    pub hub: Option<String>,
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
