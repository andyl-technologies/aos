//! Sysroot entries, registry root configuration, key rosters, and package TOML parsing.

use super::*;

/// A pre-compiled image format entry within a sysroot package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysrootImageEntry {
    /// Image format identifier (e.g. `qcow2`, `raw`), matched against
    /// `apm image download NAME --format <FMT>`.
    pub format: String,
    /// Store path containing the image file.
    pub store_path: String,
    /// Hash of the image's uncompressed NAR: `"sha256:..."`.
    pub nar_hash: String,
    /// Size of the image's uncompressed NAR in bytes.
    pub nar_size: u64,
    /// Immutable direct-download contract from the signed image catalog.
    #[serde(
        default = "ImageDelivery::store_only",
        skip_serializing_if = "ImageDelivery::is_store_only"
    )]
    pub delivery: ImageDelivery,
}

/// Registry-published runtime integrity, attestation, and provenance facts.
///
/// These are catalog facts, not runtime authority. The registry distributes
/// signed root hashes and provenance references, while dm-verity is enforced by
/// the kernel against the platform keyring and TPM measurements are verified by
/// a fleet verifier against the golden tuple.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationMeta {
    /// Digest used as the package-root input to the TPM measurement tuple.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_digest: Option<String>,
    /// dm-verity Merkle root hash for the package root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_hash: Option<String>,
    /// Registry-served PKCS#7 signature over [`AttestationMeta::root_hash`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_hash_sig: Option<String>,
    /// Registry-served in-toto/SLSA provenance attestation reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    /// Golden package measurement tuple extended into the package-set PCR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<String>,
}

impl AttestationMeta {
    /// Returns whether no attestation facts are declared.
    pub fn is_empty(&self) -> bool {
        self.root_digest.is_none()
            && self.root_hash.is_none()
            && self.root_hash_sig.is_none()
            && self.provenance.is_none()
            && self.measurement.is_none()
    }
}

// ---------------------------------------------------------------------------
// Committed root config (`registry.toml`)
// ---------------------------------------------------------------------------

use anyhow::{Context, Result, bail};

use crate::stack::{self, StackNode};

/// The committed `registry.toml` root configuration.
///
/// Lives at the repository root; carries the registry's display metadata and
/// the unified `[caches]` cache stack — the single source of truth
/// for which binary caches the registry advertises to consumers. A pure,
/// deserialize-only schema with no I/O, so the wasm-clean indexer and the
/// Cloudflare Worker share it with `aos-registry-client`'s native git path (which
/// re-exports it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRootConfig {
    /// The `[registry]` metadata table.
    pub registry: RegistryRootMeta,
    /// The committed `[support]` release-train support policy, copied
    /// verbatim from the qualification contract's `support` export.
    ///
    /// Absent registries make no support statement; the public browser then
    /// falls back to treating the newest two stable trains as supported. See
    /// [`crate::support`] for the schema and its invariants.
    #[serde(
        default,
        deserialize_with = "deserialize_support",
        skip_serializing_if = "Option::is_none"
    )]
    pub support: Option<crate::support::SupportPolicy>,
    /// The committed `[caches]` cache stack: the binary caches every consumer
    /// of this registry should use, in preference order.
    ///
    /// Absent when the registry advertises no caches. The hard-cutover schema
    /// accepts only the `[caches]` stack table; array-shaped cache lists are a
    /// schema error. Resolve the effective list with
    /// [`RegistryRootConfig::cache_entries`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caches: Option<CachesConfig>,
}

/// The committed `[caches]` stack table.
///
/// The table-only representation deliberately rejects an array during TOML
/// deserialization. There is no legacy list branch after the topology cutover.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CachesConfig(pub toml::map::Map<String, toml::Value>);

impl RegistryRootConfig {
    /// Returns the flattened `(url, priority)` list consumers resolve.
    ///
    /// The stack is parsed and flattened with [`stack::to_priority_caches`]
    /// (priority descending by depth-first order, base `100`). A malformed
    /// stack yields an empty list rather than panicking — callers log the
    /// omission.
    #[must_use]
    pub fn cache_entries(&self) -> Vec<CacheEntry> {
        match &self.caches {
            None => Vec::new(),
            Some(CachesConfig(value)) => {
                match stack::parse_cache_stack(toml::Value::Table(value.clone())) {
                    Ok(node) => stack::to_priority_caches(&node, default_cache_priority())
                        .into_iter()
                        .map(|(url, priority)| CacheEntry { url, priority })
                        .collect(),
                    Err(_) => Vec::new(),
                }
            }
        }
    }

    /// Returns the parsed cache stack when `[caches]` is in stack form.
    ///
    /// `None` for an absent or malformed stack — mirror validation treats a
    /// missing or unparseable stack as "no mirror groups to enforce" rather
    /// than panicking.
    #[must_use]
    pub fn cache_stack(&self) -> Option<StackNode> {
        match &self.caches {
            Some(CachesConfig(value)) => {
                stack::parse_cache_stack(toml::Value::Table(value.clone())).ok()
            }
            _ => None,
        }
    }
}

/// Registry metadata in `registry.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRootMeta {
    /// Canonical registry name.
    pub name: String,
    /// Optional one-line human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional longer README-style preamble (a paragraph or three), shown
    /// above the registry home. Blank lines separate paragraphs.
    #[serde(default)]
    pub readme: Option<String>,
    /// Exact release initially selected by the public registry browser.
    ///
    /// This preference does not change package-manager tracking or channel
    /// assignments. When absent, the browser prefers the highest verified
    /// non-prerelease version, then the highest verified prerelease.
    #[serde(
        default,
        deserialize_with = "deserialize_default_release",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_release: Option<String>,
    /// Whether the producer records content addresses in the `store/`
    /// realisation graph, so the registry serves both
    /// input-addressed and content-addressed consumers. Default `true`;
    /// set `false` for a pure input-addressed registry.
    #[serde(default = "default_content_addressed")]
    pub content_addressed: bool,
}

/// Validates the committed support policy when reading registry metadata.
fn deserialize_support<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<crate::support::SupportPolicy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<crate::support::SupportPolicy>::deserialize(deserializer)?;
    if let Some(policy) = &value {
        policy.validate().map_err(serde::de::Error::custom)?;
    }
    Ok(value)
}

/// Validates the optional browser preference when reading committed metadata.
fn deserialize_default_release<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(version) = &value {
        semver::Version::parse(version).map_err(serde::de::Error::custom)?;
    }
    Ok(value)
}

/// Serde default for [`RegistryRootMeta::content_addressed`].
fn default_content_addressed() -> bool {
    true
}

/// A binary cache entry in `registry.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    /// Base URL of the binary cache.
    pub url: String,
    /// Cache selection priority — higher is tried first (default 100).
    #[serde(default = "default_cache_priority")]
    pub priority: u32,
}

/// Serde default for [`CacheEntry::priority`].
fn default_cache_priority() -> u32 {
    100
}

// ---------------------------------------------------------------------------
// Committed trust roster (`keys.toml`)
// ---------------------------------------------------------------------------

/// The `keys.toml` schema version this build reads and writes.
pub const KEYS_TOML_SCHEMA: u32 = 1;

/// A currently active registry signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterKey {
    /// Human-chosen stable identifier used by revocation entries.
    pub id: String,
    /// Key in `registry:Ed25519:<base64>` form.
    pub key: String,
}

/// A planned retired key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedKey {
    /// Identifier of the roster key being revoked.
    pub id: String,
    /// Retired public key, retained for historical provenance verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// First transparency sequence that must not trust this retired key.
    #[serde(
        default,
        rename = "provenance-before-sequence",
        skip_serializing_if = "Option::is_none"
    )]
    pub provenance_before_sequence: Option<u64>,
    /// Optional human-readable revocation reason.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Trust roster stored as the committed tree file `keys.toml`.
///
/// A pure, serde-only schema (no I/O, no key parsing) so the wasm-clean
/// indexer can deserialize a committed roster and extend its trusted set;
/// `aos-registry-client` layers the native load/validate/pin
/// helpers on top.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysToml {
    /// Schema version; must equal [`KEYS_TOML_SCHEMA`].
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Currently active signing keys (`[[keys]]` in the file).
    #[serde(default, rename = "keys")]
    pub active: Vec<RosterKey>,
    /// Keys declared revoked (`[[revoked]]` in the file).
    #[serde(default)]
    pub revoked: Vec<RevokedKey>,
}

impl Default for KeysToml {
    fn default() -> Self {
        Self {
            schema: KEYS_TOML_SCHEMA,
            active: Vec::new(),
            revoked: Vec::new(),
        }
    }
}

/// Serde default for [`KeysToml::schema`].
fn default_schema() -> u32 {
    KEYS_TOML_SCHEMA
}

/// Parses a committed `keys.toml` trust roster using the canonical TOML parser.
///
/// # Errors
///
/// Returns an error if `content` is not valid `keys.toml` TOML or specifies an
/// unsupported `schema` version.
pub fn parse_keys_toml(content: &str) -> Result<KeysToml> {
    let roster: KeysToml = toml::from_str(content).context("invalid keys.toml")?;
    if roster.schema != KEYS_TOML_SCHEMA {
        bail!(
            "unsupported keys.toml schema version {} (expected {KEYS_TOML_SCHEMA})",
            roster.schema
        );
    }
    Ok(roster)
}

// ---------------------------------------------------------------------------
// Package name validation and document parsing
// ---------------------------------------------------------------------------

/// Validate a registry package name for path and schema safety.
///
/// Package names form the `packages/<bucket>/<name>.toml` path and embed in
/// store path names, require an alphanumeric leading character so bucketing
/// stays stable, and reject anything that could be interpreted as a path,
/// shell word, or TOML delimiter.
///
/// # Errors
///
/// Returns an error when `name` is empty, starts with a non-alphanumeric
/// character, or contains any byte outside ASCII letters, digits, `+`, `.`,
/// `_`, `=`, and `-`.
pub fn validate_package_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("package name must not be empty");
    }

    if !name
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '_' | '=' | '-'))
    {
        bail!(
            "invalid package name '{name}': use only ASCII letters, digits, '+', '.', '_', '=' and '-', starting with a letter or digit"
        );
    }

    Ok(())
}

/// Return the registry package bucket for a validated package name.
///
/// Package metadata files live under `packages/<bucket>/<name>.toml`, where
/// the bucket is the lowercase first ASCII character of the package name.
/// Call [`validate_package_name`] before using this for path construction.
#[must_use]
pub fn package_name_bucket(name: &str) -> String {
    name.chars()
        .next()
        .map(|ch| ch.to_ascii_lowercase().to_string())
        .unwrap_or_else(|| "_".to_string())
}

/// Parse a whole committed package TOML document, validating its declared name.
///
/// Unlike a flatten-to-newest install resolver, this returns the complete
/// file: every version and every platform entry, exactly as committed —
/// the unflattened view the registry hub's indexer needs.
///
/// # Errors
///
/// Returns an error if `content` is not valid package TOML or the declared
/// package name is not path-safe.
pub fn parse_package_file(content: &str) -> Result<PackageToml> {
    let toml: PackageToml = toml::from_str(content).context("invalid package TOML")?;
    validate_package_name(&toml.package.name)?;
    for version in &toml.versions {
        for (platform, entry) in &version.platforms {
            crate::native_dependencies::check_version_requirement(
                &version.version,
                entry.version_requirement.as_deref(),
            )?;
            crate::native_dependencies::check_resolution_metadata(
                entry.os_version.as_deref(),
                &entry.module_dependencies,
            )?;
            if (entry.version_requirement.is_some()
                || entry.os_version.is_some()
                || !entry.module_dependencies.is_empty())
                && entry.deployment.is_none()
            {
                bail!("native resolution catalog lacks its authenticated deployment document");
            }
            let native = entry.deployment.is_some()
                || entry.module_documentation.is_some()
                || entry.qualification.is_some()
                || entry
                    .named_outputs
                    .values()
                    .any(|output| output.deployment.is_some())
                || entry
                    .requires_features
                    .iter()
                    .any(|feature| feature == FEATURE_NATIVE_PACKAGE_MODULES_V1);
            if native {
                if entry.deployment.is_none() {
                    bail!(
                        "native package artifact bindings are missing or contain obsolete projections"
                    );
                }
                if !entry
                    .requires_features
                    .iter()
                    .any(|feature| feature == FEATURE_NATIVE_PACKAGE_MODULES_V1)
                    || !entry
                        .references
                        .requires_features()
                        .iter()
                        .any(|feature| feature == FEATURE_NATIVE_PACKAGE_MODULES_V1)
                {
                    bail!("native package artifacts lack their structural feature gate");
                }
                for artifact in [
                    &entry.deployment,
                    &entry.module_documentation,
                    &entry.qualification,
                ]
                .into_iter()
                .flatten()
                {
                    artifact.validate()?;
                }
            }
            let mut output_paths = BTreeSet::from([entry.store_path.as_str()]);
            for (output, metadata) in &entry.named_outputs {
                let store_path = &metadata.store_path;
                if let Some(deployment) = &metadata.deployment {
                    deployment.validate()?;
                }
                if output == "out"
                    || output.is_empty()
                    || output.len() > 256
                    || !output.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+')
                    })
                {
                    bail!(
                        "release '{}' platform '{}' contains invalid named output '{}'",
                        version.version,
                        platform,
                        output
                    );
                }
                if !store_path.starts_with('/')
                    || store_path.ends_with('/')
                    || store_path.contains("//")
                    || store_path.split('/').any(|part| matches!(part, "." | ".."))
                {
                    bail!(
                        "release '{}' platform '{}' named output '{}' has an invalid store path",
                        version.version,
                        platform,
                        output
                    );
                }
                if !output_paths.insert(store_path) {
                    bail!(
                        "release '{}' platform '{}' repeats output store path '{}'",
                        version.version,
                        platform,
                        store_path
                    );
                }
            }

            let mut formats = BTreeSet::new();
            for image in &entry.images {
                if !formats.insert(image.format.as_str()) {
                    bail!(
                        "release '{}' platform '{}' contains duplicate '{}' image encodings",
                        version.version,
                        platform,
                        image.format
                    );
                }
                if !image.delivery.is_store_only() {
                    image
                        .validate_delivery(&version.version, platform)
                        .with_context(|| {
                            format!(
                                "validating image '{}' for release '{}' platform '{}'",
                                image.format, version.version, platform
                            )
                        })?;
                }
            }
            let direct_images = entry
                .images
                .iter()
                .filter(|image| !image.delivery.is_store_only())
                .collect::<Vec<_>>();
            if !direct_images.is_empty() {
                let Some(first_image) = direct_images.first().copied() else {
                    continue;
                };
                let first = &first_image.delivery;
                for image in direct_images.iter().skip(1).copied() {
                    let delivery = &image.delivery;
                    anyhow::ensure!(
                        delivery.logical_image_id == first.logical_image_id,
                        "release '{}' platform '{}' image encodings have different logical identities",
                        version.version,
                        platform
                    );
                    anyhow::ensure!(
                        delivery.artifact_contract.schema == first.artifact_contract.schema
                            && delivery.artifact_contract.artifacts
                                == first.artifact_contract.artifacts,
                        "release '{}' platform '{}' image encodings have different artifact contracts",
                        version.version,
                        platform
                    );
                    // The provider contract document may bind format-specific
                    // metadata while every encoding shares one artifact set.
                }
            }
        }
    }
    Ok(toml)
}

