//! The registry package-manifest (`package.toml`) schema.
//!
//! These are the pure, deserialize-only structs describing a registry's
//! `packages/<letter>/<name>.toml` documents: the `[package]` header, its
//! `[[versions]]`, and each version's per-platform artifacts and pre-compiled
//! images. They carry no I/O and no dependency on the package manager itself,
//! so they live in this wasm-clean surface crate and are shared by
//! `aos-registry-client` (which provides the directory parsers), the registry
//! hub's `Database`/indexer, and the Cloudflare Worker.
//!
//! ```toml
//! [package]
//! name = "curl"
//! description = "command-line URL transfer tool"
//! license = "curl"
//! maintainer = "aos-core"
//!
//! [[versions]]
//! version = "8.7.1"
//!
//! [versions.platforms.x86_64-linux]
//! store_path = "/aos/store/…-curl-8.7.1"
//! nar_hash = "sha256:…"
//! nar_size = 1234
//! closure_size = 5678
//! source_drv = "/aos/store/…-curl-8.7.1.drv"
//! source_nar_hash = "sha256:…"
//! ```

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Computes the deterministic identity of a registry's signed image catalog.
///
/// The digest is domain-separated and length-frames every field, so it cannot
/// be replayed across registry identities or reinterpreted through ambiguous
/// concatenation. Object order does not affect the result.
#[must_use]
pub fn image_catalog_digest<'a, I>(registry: &str, objects: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str, u64, &'a str)>,
{
    let mut objects = objects.into_iter().collect::<Vec<_>>();
    objects.sort_unstable();
    let mut hasher = Sha256::new();
    hash_catalog_field(&mut hasher, b"aos.signed-image-catalog.v1");
    hash_catalog_field(&mut hasher, registry.as_bytes());
    for (key, role, byte_size, sha256) in objects {
        hash_catalog_field(&mut hasher, key.as_bytes());
        hash_catalog_field(&mut hasher, role.as_bytes());
        hasher.update(byte_size.to_be_bytes());
        hash_catalog_field(&mut hasher, sha256.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn hash_catalog_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

/// Top-level package TOML file from a registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageToml {
    /// The `[package]` header with name and descriptive metadata.
    pub package: PackageHeader,
    /// All published `[[versions]]` entries, oldest layout order preserved.
    #[serde(default)]
    pub versions: Vec<VersionEntry>,
}

/// The `[package]` header section of a package TOML file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageHeader {
    /// Package name; must match the TOML file's basename.
    pub name: String,
    /// One-line human-readable description, searched by `apm search`.
    pub description: String,
    /// Optional upstream homepage URL.
    #[serde(default)]
    pub homepage: Option<String>,
    /// SPDX-style license identifier.
    pub license: String,
    /// Maintainer name or team handle.
    pub maintainer: String,
    /// Whether this package is a system toplevel (sysroot).
    #[serde(default)]
    pub sysroot: bool,
}

/// One `[[versions]]` entry of a package TOML file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionEntry {
    /// Version string; semver when possible, calver otherwise.
    pub version: String,
    /// Previous version in the version chain (for sysroot packages).
    #[serde(default)]
    pub previous: Option<String>,
    /// Per-platform artifacts, keyed by platform triple
    /// (e.g. `x86_64-linux` or `aarch64-darwin`).
    #[serde(default)]
    pub platforms: BTreeMap<String, PlatformEntry>,
}

/// Authenticates one explicitly selectable named package output.
///
/// NAR identity and dependency edges remain authoritative in the signed store graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputMeta {
    /// Exact immutable payload root selected by this output name.
    pub store_path: String,
    /// Native envelope whose package path selects this output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<NativeArtifactMeta>,
    /// Output-specific root measurement and signed build provenance.
    #[serde(default, skip_serializing_if = "AttestationMeta::is_empty")]
    pub attestation: AttestationMeta,
}

/// A `[versions.platforms.<platform>]` artifact entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformEntry {
    /// Absolute store path of the installable `out` output.
    pub store_path: String,
    /// Available derivation outputs, keyed by Nix output name.
    ///
    /// Publication authenticates every output independently. Installation
    /// retains only selected payloads and outputs referenced by the native graph.
    #[serde(default)]
    pub named_outputs: BTreeMap<String, OutputMeta>,
    /// NAR hash of the output (`sha256:...`).
    ///
    /// Legacy field: registries with a `store/` graph publish the hash in
    /// the `store/` graph instead, and consumers backfill it from there.
    #[serde(default)]
    pub nar_hash: String,
    /// Uncompressed NAR size in bytes.
    ///
    /// Legacy field, superseded by the `store/` graph like
    /// `nar_hash`.
    #[serde(default)]
    pub nar_size: u64,
    /// Total uncompressed size of the runtime closure in bytes.
    pub closure_size: u64,
    /// Store path of the derivation that produced the output.
    pub source_drv: String,
    /// NAR hash of the source derivation closure.
    pub source_nar_hash: String,
    /// Store path hashes of direct runtime references, or a structural feature
    /// gate for authenticated package metadata.
    #[serde(default)]
    pub references: ReferenceField,
    /// Pre-compiled images (only for sysroot packages).
    #[serde(default)]
    pub images: Vec<ImageEntry>,
    /// Minimum package metadata format required to safely consume this entry.
    #[serde(default, rename = "min-format")]
    pub min_format: Option<u32>,
    /// Feature flags a consumer must understand before installing this entry.
    #[serde(default, rename = "requires-features")]
    pub requires_features: Vec<String>,
    /// Digest used as the package-root input to TPM measurements.
    #[serde(default)]
    pub root_digest: Option<String>,
    /// dm-verity Merkle root hash for this package root.
    #[serde(default)]
    pub root_hash: Option<String>,
    /// Registry-served PKCS#7 signature over `root_hash`.
    #[serde(default)]
    pub root_hash_sig: Option<String>,
    /// Registry-served in-toto/SLSA provenance attestation reference.
    #[serde(default)]
    pub provenance: Option<String>,
    /// Golden package measurement tuple.
    #[serde(default)]
    pub measurement: Option<String>,
    /// Native package deployment envelope retained by this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<NativeArtifactMeta>,
    /// Retains the generated compatibility requirement for this package release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_requirement: Option<String>,
    /// Host operating system release compatibility requirement.
    #[serde(rename = "osVersion", default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// Declaration-derived exact or ranged module dependency requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_dependencies: Vec<crate::native_dependencies::ModuleDependency>,
    /// Module-generated options and operation reference retained by this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_documentation: Option<NativeArtifactMeta>,
    /// Authenticated native package qualification companion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification: Option<NativeArtifactMeta>,
}

impl PlatformEntry {
    /// Collects this entry's runtime integrity, attestation, and provenance
    /// facts into an [`AttestationMeta`].
    pub fn attestation(&self) -> AttestationMeta {
        AttestationMeta {
            root_digest: self.root_digest.clone(),
            root_hash: self.root_hash.clone(),
            root_hash_sig: self.root_hash_sig.clone(),
            provenance: self.provenance.clone(),
            measurement: self.measurement.clone(),
        }
    }
}

/// Store path hashes of a platform entry's direct runtime references, or a
/// structural feature gate for authenticated package metadata.
///
/// Old clients that expected a plain list reject the structural gate form,
/// which is the intended fail-closed behavior for gated metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReferenceField {
    /// Legacy list of direct store-path hashes.
    Hashes(Vec<String>),
    /// Structural gate table that old clients reject because they expected a list.
    Gate(ReferenceGate),
}

impl Default for ReferenceField {
    fn default() -> Self {
        Self::Hashes(Vec::new())
    }
}

impl ReferenceField {
    /// Returns the direct store-path hashes regardless of representation.
    pub fn hashes(&self) -> &[String] {
        match self {
            Self::Hashes(hashes) => hashes,
            Self::Gate(gate) => &gate.hashes,
        }
    }

    /// Returns the structural gate's minimum metadata format, if any.
    pub fn min_format(&self) -> Option<u32> {
        match self {
            Self::Hashes(_) => None,
            Self::Gate(gate) => gate.min_format,
        }
    }

    /// Returns the structural gate's required feature flags, if any.
    pub fn requires_features(&self) -> &[String] {
        match self {
            Self::Hashes(_) => &[],
            Self::Gate(gate) => &gate.requires_features,
        }
    }

    /// Returns whether the references are expressed as a structural gate table.
    pub fn is_gate(&self) -> bool {
        matches!(self, Self::Gate(_))
    }
}

/// A structural references feature-gate table.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceGate {
    /// Store path hashes of direct runtime references.
    #[serde(default)]
    pub hashes: Vec<String>,
    /// Minimum package metadata format required to safely consume this entry.
    #[serde(default, rename = "min-format")]
    pub min_format: Option<u32>,
    /// Feature flags a consumer must understand before installing this entry.
    #[serde(default, rename = "requires-features")]
    pub requires_features: Vec<String>,
}

mod image;
#[cfg(test)]
mod image_tests;
mod root;
#[cfg(test)]
mod tests;

use image::validate_sha256;
pub use image::{
    CanonicalReleaseImagePath, DirectImageFormatSpec, ImageArtifactContractDocumentReference,
    ImageArtifactContractReference, ImageCompression, ImageDelivery, ImageEntry,
    ImageStoreReference, ImageTarget, canonical_release_image_metadata_object_key,
    canonical_release_image_object_key, direct_image_format_spec,
    immutable_image_contract_object_key, immutable_image_object_key, immutable_image_object_sha256,
    parse_canonical_release_image_object_key,
};
pub use root::{
    AttestationMeta, CacheEntry, CachesConfig, KEYS_TOML_SCHEMA, KeysToml, RegistryRootConfig,
    RegistryRootMeta, RevokedKey, RosterKey, SysrootImageEntry, package_name_bucket,
    parse_keys_toml, parse_package_file, validate_package_name,
};

/// Gates package consumption through native envelopes and ordinary modules.
pub const FEATURE_NATIVE_PACKAGE_MODULES_V1: &str = "native-package-modules-v1";

/// Authenticated directory artifact containing one native JSON document.
///
/// The signed store graph authenticates the directory and its retained source
/// closure. The document digest binds the exact JSON bytes within that root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeArtifactMeta {
    /// Immutable directory root retained by the release.
    pub store_path: String,
    /// Hash of the directory's uncompressed NAR.
    pub nar_hash: String,
    /// Size of the directory's uncompressed NAR.
    pub nar_size: u64,
    /// Sorted unique direct references, encoded as 32-character Nix store hashes.
    pub references: Vec<String>,
    /// SHA-256 identity of the JSON document bytes.
    pub document_sha256: String,
    /// Exact JSON document size in bytes.
    pub document_size: u64,
}

impl NativeArtifactMeta {
    /// Checks the signed locator before any document is opened.
    ///
    /// # Errors
    /// Returns an error for an invalid store root, digest, size, or reference.
    pub fn validate(&self) -> anyhow::Result<()> {
        if crate::store::store_path_hash(&self.store_path)?.len() != 32 {
            anyhow::bail!("native artifact root has an invalid store hash");
        }
        validate_sha256(
            self.document_sha256.strip_prefix("sha256:").unwrap_or(""),
            "native document",
        )?;
        crate::store::normalize_digest(&self.nar_hash)?;
        if self.document_size == 0 || self.document_size > 16 * 1024 * 1024 || self.nar_size == 0 {
            anyhow::bail!("native artifact has invalid document or NAR bounds");
        }
        for reference in &self.references {
            if !aos_core::nix_base32::is_store_hash(reference) {
                anyhow::bail!("native artifact has invalid store reference");
            }
        }
        if self.references.windows(2).any(|pair| pair[0] >= pair[1]) {
            anyhow::bail!("native artifact references must be unique and sorted");
        }
        Ok(())
    }
}
