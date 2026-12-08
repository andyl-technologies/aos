//! Package publish and producer release argument structs for `apr`.

use std::path::PathBuf;

use clap::Args;

use super::distribution::CacheUploadAuthArgs;

/// Arguments for `apr publish`.
#[derive(Args)]
pub struct RegistryPublishArgs {
    /// Nix store path to publish
    pub store_path: String,
    /// Package name for a manually described sysroot
    #[arg(long)]
    pub name: Option<String>,
    /// Package version for a manually described sysroot
    #[arg(long)]
    pub version: Option<String>,
    /// Platform override
    #[arg(long)]
    pub platform: Option<String>,
    /// Package description for a manually described sysroot
    #[arg(long)]
    pub description: Option<String>,
    /// Package homepage for a manually described sysroot
    #[arg(long)]
    pub homepage: Option<String>,
    /// Package license for a manually described sysroot
    #[arg(long)]
    pub license: Option<String>,
    /// Package maintainer for a manually described sysroot
    #[arg(long)]
    pub maintainer: Option<String>,
    /// Mark this package as a system toplevel (sysroot)
    #[arg(long)]
    pub sysroot: bool,
    /// Previous version in the version chain
    #[arg(long)]
    pub previous: Option<String>,
    /// Source derivation or source store path to record for this package
    #[arg(long = "source-drv")]
    pub source_drv: Option<String>,
    /// Image payload bundle used to verify layout and recovery facts
    #[arg(long = "image-payload")]
    pub image_payloads: Vec<String>,
    /// Regular-file disk store output for each image payload
    #[arg(long = "image-disk")]
    pub image_disks: Vec<String>,
    /// Regular-file image-info store output for each image payload
    #[arg(long = "image-info")]
    pub image_infos: Vec<String>,
    /// Image format for each image artifact group
    #[arg(long = "image-format")]
    pub image_formats: Vec<String>,
    /// Provider-owned contract schema for each image artifact group
    #[arg(long = "image-contract-schema")]
    pub image_contract_schemas: Vec<String>,
    /// Bless additional content for paths already recorded with different
    /// bits in the store/ graph instead of failing
    #[arg(long)]
    pub bless: bool,
    /// Write input-addressed records only, even on a content-addressed
    /// registry (skip computing CA realisations for this publish)
    #[arg(long = "no-ca")]
    pub no_ca: bool,
    /// Skip creating a git commit
    #[arg(long)]
    pub no_commit: bool,
    /// Custom commit message
    #[arg(long)]
    pub message: Option<String>,
    /// Private key path used to sign the publish commit
    #[arg(long)]
    pub key: Option<String>,
    /// Active key id whose configured private key signs the publish commit and provenance
    #[arg(long = "key-id")]
    pub key_id: Option<String>,
    /// Registry to operate on
    #[arg(long)]
    pub registry: Option<String>,
}

/// Arguments for `apr release`.
#[derive(Args)]
#[command(group(clap::ArgGroup::new("stage_identity").args(["stage", "from_stage"]).multiple(false)))]
pub struct RegistryReleaseArgs {
    /// Semver release tag, with no `v` prefix
    pub semver: String,
    /// Create or update an unpublished candidate with this identity
    #[arg(long, conflicts_with = "from_stage")]
    pub stage: Option<String>,
    /// Expected candidate revision for an update, resume, or finalization
    #[arg(long, requires = "stage_identity")]
    pub stage_revision: Option<u64>,
    /// Finalize this exact unpublished candidate
    #[arg(long, conflicts_with = "stage", requires = "stage_revision")]
    pub from_stage: Option<String>,
    /// Canonical signed container release sidecar to commit in the release
    #[arg(long = "container-release")]
    pub container_release: Option<PathBuf>,
    /// OCI image layout whose exact graph belongs to the container candidate
    #[arg(long = "container-layout", requires = "container_release")]
    pub container_layout: Option<PathBuf>,
    /// Distribution repository for the signed container image
    #[arg(long = "container-repository", requires = "container_layout")]
    pub container_repository: Option<String>,
    /// Canonical Nix signature input bound by the container release
    #[arg(long = "container-signature-input")]
    pub container_signature_input: Option<PathBuf>,
    /// Optional Nix store path to publish before tagging
    #[arg(long)]
    pub store_path: Option<String>,
    /// Package name override when --store-path is used
    #[arg(long)]
    pub name: Option<String>,
    /// Package version override when --store-path is used
    #[arg(long)]
    pub version: Option<String>,
    /// Platform override when --store-path is used
    #[arg(long)]
    pub platform: Option<String>,
    /// Package description when --store-path is used
    #[arg(long)]
    pub description: Option<String>,
    /// Package homepage when --store-path is used
    #[arg(long)]
    pub homepage: Option<String>,
    /// Package license when --store-path is used
    #[arg(long)]
    pub license: Option<String>,
    /// Package maintainer when --store-path is used
    #[arg(long)]
    pub maintainer: Option<String>,
    /// Mark this package as a system toplevel when --store-path is used
    #[arg(long)]
    pub sysroot: bool,
    /// Previous version in the version chain when --store-path is used
    #[arg(long)]
    pub previous: Option<String>,
    /// Source derivation or source store path when --store-path is used
    #[arg(long = "source-drv")]
    pub source_drv: Option<String>,
    /// Image payload bundle used to verify layout and recovery facts
    #[arg(long = "image-payload")]
    pub image_payloads: Vec<String>,
    /// Regular-file disk store output for each image payload
    #[arg(long = "image-disk")]
    pub image_disks: Vec<String>,
    /// Regular-file image-info store output for each image payload
    #[arg(long = "image-info")]
    pub image_infos: Vec<String>,
    /// Image format for each image artifact group
    #[arg(long = "image-format")]
    pub image_formats: Vec<String>,
    /// Provider-owned contract schema for each image artifact group
    #[arg(long = "image-contract-schema")]
    pub image_contract_schemas: Vec<String>,
    /// Bless additional content for paths already recorded with different
    /// bits in the store/ graph when --store-path is used
    #[arg(long)]
    pub bless: bool,
    /// Custom publish commit message when --store-path is used
    #[arg(long)]
    pub message: Option<String>,
    /// Channel to initialize or advance after immutable artifacts are ready
    #[arg(long)]
    pub channel: Option<String>,
    /// Initialize all 256 channel partitions at this release
    #[arg(long)]
    pub init_channel: bool,
    /// Number of channel partitions to advance by ascending fill
    #[arg(long)]
    pub count: Option<usize>,
    /// Explicit comma-separated partition list, decimal or hex
    #[arg(long)]
    pub partitions: Option<String>,
    /// Signing key
    #[arg(long)]
    pub key: Option<String>,
    /// Resolve signing key path from [registry.signing_keys] by keys.toml id
    #[arg(long = "key-id")]
    pub key_id: Option<String>,
    /// Previous root key to co-sign a TUF root rotation (the key being rotated away from)
    #[arg(long = "rotate-from")]
    pub rotate_from: Option<PathBuf>,
    /// Nix narinfo signing key file in `name:base64-secret` form
    #[arg(long = "cache-key")]
    pub cache_key: Option<PathBuf>,
    /// Public cache URL to add to the committed registry cache stack.
    #[arg(long = "cache-url")]
    pub cache_url: Option<String>,
    /// Priority for generated nix-cache-info.
    #[arg(long = "cache-priority")]
    pub cache_priority: Option<u32>,
    /// Regenerate and re-upload paths even when local or remote entries exist
    #[arg(long = "no-skip")]
    pub no_skip: bool,
    /// Backend URL to upload the static origin to; repeat for multiple destinations
    /// (default: the upload_urls persisted by `origin config`)
    #[arg(long = "upload-url")]
    pub upload_urls: Vec<String>,
    /// Authentication and backend-specific upload options
    #[command(flatten)]
    pub auth: CacheUploadAuthArgs,
    /// Print the ordered plan without mutating the registry
    #[arg(long)]
    pub dry_run: bool,
    /// Resume an interrupted release by skipping already-present immutable artifacts
    #[arg(long)]
    pub resume: bool,
    /// Registry to operate on
    #[arg(long)]
    pub registry: Option<String>,
    /// Parallel compression jobs for the static cache (default: CPU count)
    #[arg(long)]
    pub jobs: Option<usize>,
}
