//! Portable registry package records, source configuration, and validation.
//!
//! Submodules:
//! - `validate`: registry/ref/platform/attestation/image/metadata validators.
//! - `config`: `registries.d/*.toml` schemas and signing/upload/cache configs.
//! - `state`: mutable sync state, transport detection, and tracking modes.

mod config;
mod state;
mod validate;

use serde::{Deserialize, Serialize};

/// Current registry package metadata format understood by this crate.
pub const PACKAGE_META_FORMAT: u32 = 1;

/// Registry feature flag for package attestation metadata.
pub const FEATURE_ATTESTATION_V1: &str = "attestation-v1";

/// Registry feature flag for opaque provider-owned image artifact contracts.
pub const FEATURE_IMAGE_ARTIFACT_CONTRACT_V1: &str = "image-artifact-contract-v1";

pub use crate::manifest::{
    AttestationMeta, CacheEntry, CachesConfig, FEATURE_NATIVE_PACKAGE_MODULES_V1,
    ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageCompression,
    ImageDelivery, ImageStoreReference, ImageTarget, NativeArtifactMeta, RegistryRootConfig,
    RegistryRootMeta, SysrootImageEntry, package_name_bucket, validate_package_name,
};

pub use config::{
    DEFAULT_REGISTRY_CACHE_MAX_AGE_DAYS, RegistryCacheConfig, RegistryConfig, RegistryFile,
    RegistryFileInner, RegistryUploadAuthConfig, SigningConfig, SigningKeySource, SigningKeySpec,
};
pub use state::{RegistryState, TrackingMode, Transport};
pub use validate::{
    supported_package_features, validate_attestation_meta, validate_attestation_provenance_ref,
    validate_branch_name, validate_channel_name, validate_commit_hash,
    validate_credential_ciphertext, validate_git_ref_name, validate_platform_name,
    validate_registry_name, validate_supported_package_meta, validate_supported_package_meta_with,
};

/// A package version entry for a specific platform, as found in a registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMeta {
    /// Package name (the registry TOML file name and `apm install` argument).
    pub name: String,
    /// Package version string.
    pub version: String,
    /// One-line human-readable description.
    pub description: String,
    /// Upstream homepage URL, if recorded.
    #[serde(default)]
    pub homepage: Option<String>,
    /// SPDX-style license identifier or free-form license string.
    pub license: String,
    /// Maintainer contact recorded at publish time.
    pub maintainer: String,
    /// Target platform (e.g. `x86_64-linux`).
    pub platform: String,
    /// Full store path of the package output.
    pub store_path: String,
    /// Authenticated available named outputs and their output-specific evidence.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub named_outputs: std::collections::BTreeMap<String, crate::manifest::OutputMeta>,
    /// Hash of the uncompressed NAR: `"sha256:..."`.
    pub nar_hash: String,
    /// Size of the uncompressed NAR in bytes.
    pub nar_size: u64,
    /// Store path hashes of direct runtime references.
    pub references: Vec<String>,
    /// Source derivation store path.
    pub source_drv: String,
    /// Hash of the source derivation NAR.
    pub source_nar_hash: String,
    /// Total NAR size of the full closure.
    pub closure_size: u64,
    /// Whether this package is a system toplevel (sysroot).
    #[serde(default)]
    pub sysroot: bool,
    /// Previous version in the version chain (for sysroot packages).
    #[serde(default)]
    pub previous: Option<String>,
    /// Pre-compiled images (only for sysroot packages).
    #[serde(default)]
    pub images: Vec<SysrootImageEntry>,
    /// Minimum package metadata format required to safely consume this entry.
    #[serde(
        default,
        rename = "min-format",
        skip_serializing_if = "Option::is_none"
    )]
    pub min_format: Option<u32>,
    /// Feature flags a consumer must understand before installing this entry.
    #[serde(
        default,
        rename = "requires-features",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub requires_features: Vec<String>,
    /// Authenticated native package deployment envelope directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<NativeArtifactMeta>,
    /// Retains the generated compatibility requirement for this package release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_requirement: Option<String>,
    /// Host operating system release compatibility requirement.
    #[serde(rename = "osVersion", default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// Exact and ranged native module dependencies projected from that same document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_dependencies: Vec<crate::native_dependencies::ModuleDependency>,
    /// Authenticated module-generated reference directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_documentation: Option<NativeArtifactMeta>,
    /// Authenticated native package qualification companion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification: Option<NativeArtifactMeta>,
    /// Runtime integrity, attestation, and provenance facts for this package.
    #[serde(default, skip_serializing_if = "AttestationMeta::is_empty")]
    pub attestation: AttestationMeta,
}
