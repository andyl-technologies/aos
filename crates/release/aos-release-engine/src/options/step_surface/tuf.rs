//! Leaf release step options for surface bootstrap, TUF metadata, timestamps, and surface composition.

use std::path::PathBuf;

use super::super::ReleaseDirectUploadArgs;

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
    /// Production Hub origin URL; must match the frozen plan's Hub origin [env: AOS_HUB]
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_HUB", value_name = "URL"))]
    pub hub: Option<String>,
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
    /// Production Hub origin URL; must match the frozen plan's Hub origin [env: AOS_HUB]
    #[cfg_attr(feature = "clap", arg(long, env = "AOS_HUB", value_name = "URL"))]
    pub hub: Option<String>,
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
