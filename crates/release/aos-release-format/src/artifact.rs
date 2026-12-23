//! Immutable release artifact identities and bundle-path relationships.
//!
//! Artifact records use this shape:
//!
//! ```json
//! {"id":"package/example/x86_64-linux","kind":"package-nar",
//!  "platform":"x86_64-linux","path":"packages/example.nar.zst",
//!  "size_bytes":123,"sha256":"sha256:...","media_type":"application/x-nix-nar",
//!  "compression":"zstd","relationships":[]}
//! ```

use std::fmt;

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::digest::Sha256Digest;
use crate::platform::Platform;

/// Maximum exact file size representable by the integer-only I-JSON contract.
pub const MAX_ARTIFACT_SIZE: u64 = aos_core::json::MAX_EXACT_INTEGER;

/// A normalized relative path beneath a captured release bundle.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BundlePath(String);

impl BundlePath {
    /// Parses a bundle-relative path without platform-dependent normalization.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, absolute, backslash-containing, repeated
    /// separator, current-directory, parent-directory, control-character, or
    /// overlong paths.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() || value.len() > 4096 {
            bail!("bundle path must contain 1 through 4096 bytes");
        }
        if value.starts_with('/') || value.ends_with('/') || value.contains("//") {
            bail!("bundle path must be normalized and relative: {value}");
        }
        if value.contains('\\') || value.chars().any(char::is_control) {
            bail!("bundle path contains a forbidden character: {value}");
        }
        if value
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
        {
            bail!("bundle path contains a forbidden component: {value}");
        }
        Ok(Self(value))
    }

    /// Returns the exact normalized path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BundlePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for BundlePath {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BundlePath {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

/// Provider-neutral kinds of files admitted to a release bundle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    /// Signed OCI multi-platform index included in a qualified release.
    OciIndex,
    /// OCI manifest for one exact Linux platform.
    OciManifest,
    /// OCI configuration or layer blob for a platform manifest.
    OciBlob,
    /// Frozen canonical release plan.
    ReleasePlan,
    /// Nix archive containing a package or dependency output.
    PackageNar,
    /// Signed Nix cache narinfo metadata.
    NarInfo,
    /// Registry catalog or Git object.
    RegistryObject,
    /// TUF root, delegated targets, snapshot, or timestamp metadata.
    TufMetadata,
    /// Authenticated package documentation.
    Documentation,
    /// Complete corresponding source or source archive.
    Source,
    /// Signed build provenance.
    Provenance,
    /// SPDX JSON software bill of materials.
    Sbom,
    /// License text or machine-readable license inventory.
    License,
    /// Public qualification or policy evidence.
    Evidence,
    /// One artifact interpreted by its selected image-provider contract.
    Image,
}

/// Delivery compression applied to the exact file bytes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Compression {
    /// Bytes are not compressed.
    None,
    /// Bytes use deterministic Zstandard compression.
    Zstd,
    /// Bytes use deterministic gzip compression.
    Gzip,
    /// Bytes use XZ compression.
    Xz,
}

/// A typed edge between two logical artifacts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRelationship {
    /// Closed relationship meaning.
    pub relation: ArtifactRelation,
    /// Logical id of the related artifact.
    pub target: String,
}

/// Closed relationship meanings used by final-byte verification.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactRelation {
    /// Final signed bytes were derived from this unsigned predecessor.
    Finalizes,
    /// Delivery encoding reconstructs this logical disk.
    Encodes,
    /// The target is signed Nix cache metadata authenticating this NAR.
    AuthenticatedBy,
    /// Evidence verifies this artifact.
    Verifies,
    /// Artifact contains this dependency or source.
    Contains,
    /// Artifact is distributed under the target license record.
    LicensedBy,
    /// The target is complete corresponding source for this artifact.
    CorrespondingSource,
    /// The target documents this artifact.
    Documents,
}

/// Provider-authored semantic identity for one opaque image artifact.
///
/// The generic release manifest binds the identity to an authenticated
/// contract artifact without interpreting the provider's role vocabulary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageArtifactIdentity {
    /// Provider-owned schema of the contract that defines this role.
    pub contract_schema: String,
    /// Artifact id of the authenticated provider contract document.
    pub contract_artifact: String,
    /// Provider-owned role within that contract.
    pub role: String,
}

/// One exact regular file in the closed release bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRecord {
    /// Stable logical identity unique within the release.
    pub id: String,
    /// Closed artifact kind.
    pub kind: ArtifactKind,
    /// Target identity, absent only for truly target-independent metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    /// System variant for image artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_variant: Option<String>,
    /// Opaque provider contract identity, present only for image artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageArtifactIdentity>,
    /// Exact regular-file path below the bundle root.
    pub path: BundlePath,
    /// Exact file length.
    pub size_bytes: u64,
    /// SHA-256 over exact file bytes.
    pub sha256: Sha256Digest,
    /// Exact public media type.
    pub media_type: String,
    /// Delivery compression.
    pub compression: Compression,
    /// Nix derivation path when the artifact is a derivation output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation: Option<String>,
    /// Nix output name when the artifact is a derivation output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// Nix store path when the artifact has a realized store identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_path: Option<String>,
    /// NAR identity when the artifact represents a store path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nar_hash: Option<Sha256Digest>,
    /// Typed relationships to other logical artifacts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<ArtifactRelationship>,
}

impl ArtifactRecord {
    /// Validates shape and platform-specific invariants.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identifiers, sizes, media types, Nix field
    /// combinations, image platforms, variants, or relationship targets.
    pub fn validate(&self) -> Result<()> {
        require_identifier(&self.id, "artifact id")?;
        if self.size_bytes > MAX_ARTIFACT_SIZE {
            bail!("artifact {} exceeds the exact I-JSON size limit", self.id);
        }
        if self.media_type.trim().is_empty()
            || !self.media_type.is_ascii()
            || self.media_type.chars().any(char::is_whitespace)
        {
            bail!("artifact {} has an invalid media type", self.id);
        }
        if self.kind == ArtifactKind::Image {
            let platform = self
                .platform
                .ok_or_else(|| anyhow::anyhow!("image artifact {} lacks a platform", self.id))?;
            if !platform.supports_images() {
                bail!("Darwin artifact {} cannot have image kind", self.id);
            }
            let variant = self.system_variant.as_deref().unwrap_or_default();
            require_identifier(variant, "system variant")?;
            let image = self.image.as_ref().ok_or_else(|| {
                anyhow::anyhow!("image artifact {} lacks its provider identity", self.id)
            })?;
            require_identifier(&image.contract_schema, "image artifact contract schema")?;
            if !image.contract_schema.contains('/') {
                bail!("image artifact contract schema must be domain separated");
            }
            require_identifier(&image.contract_artifact, "image artifact contract")?;
            require_identifier(&image.role, "image artifact role")?;
            if !image.role.contains('/') {
                bail!("image artifact role must be domain separated");
            }
        } else if self.system_variant.is_some() {
            bail!(
                "non-image artifact {} cannot name a system variant",
                self.id
            );
        } else if self.image.is_some() {
            bail!(
                "non-image artifact {} cannot name an image contract",
                self.id
            );
        }

        match (
            &self.derivation,
            &self.output,
            &self.store_path,
            &self.nar_hash,
        ) {
            (None, None, None, None) => {}
            // Retained corresponding sources are Nix store paths without a
            // build derivation or derivation output name.
            (None, None, Some(store_path), Some(_)) if self.kind == ArtifactKind::Source => {
                require_store_path(store_path, false)?;
            }
            (Some(derivation), Some(output), Some(store_path), Some(_)) => {
                require_store_path(derivation, true)?;
                require_identifier(output, "artifact output name")?;
                require_store_path(store_path, false)?;
            }
            _ => bail!("artifact {} has an incomplete Nix identity", self.id),
        }
        for relationship in &self.relationships {
            require_identifier(&relationship.target, "artifact relationship target")?;
        }
        Ok(())
    }
}

/// Validates one canonical Nix store path without consulting the store.
///
/// # Errors
///
/// Returns an error unless the path has an exact Nix base-32 store hash, a
/// name accepted by Nix, and the requested derivation suffix policy.
pub fn require_store_path(value: &str, derivation: bool) -> Result<()> {
    let parsed = aos_core::store_path::StorePathRef::parse_root(value)?;
    parsed.require_derivation(derivation)?;
    Ok(())
}

/// Validates a stable public identifier used by the release schemas.
///
/// # Errors
///
/// Returns an error when the value is empty, overlong, non-ASCII, or contains
/// characters outside the conservative public identifier alphabet.
pub fn require_identifier(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 {
        bail!("{label} must contain 1 through 256 bytes");
    }
    if !value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b'+')
    }) {
        bail!("{label} contains a forbidden character: {value}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_roots_reject_member_paths_and_traversal() {
        let root = "/nix/store/00000000000000000000000000000000-source";
        assert!(require_store_path(root, false).is_ok());
        assert!(require_store_path(&format!("{root}.drv"), true).is_ok());

        for suffix in ["/file.json", "/../other", "/./file", "/", "//member"] {
            assert!(require_store_path(&format!("{root}{suffix}"), false).is_err());
        }
        assert!(require_store_path(&format!("{root}/nested.drv"), true).is_err());
    }

    #[test]
    fn bundle_paths_reject_aliases_and_traversal() {
        for invalid in [
            "",
            "/absolute",
            "../escape",
            "a/../b",
            "a//b",
            "a\\b",
            "a/./b",
        ] {
            assert!(BundlePath::parse(invalid).is_err(), "accepted {invalid}");
        }
        assert!(BundlePath::parse("packages/a.nar.zst").is_ok());
    }

    fn sample_artifact(kind: ArtifactKind) -> ArtifactRecord {
        ArtifactRecord {
            id: "source/00000000000000000000000000000000".to_owned(),
            kind,
            platform: None,
            system_variant: None,
            image: None,
            path: BundlePath::parse("sources/00000000000000000000000000000000.nar.zst")
                .expect("valid bundle path"),
            size_bytes: 128,
            sha256: Sha256Digest::of_bytes(b"source-nar"),
            media_type: "application/x-nix-nar".to_owned(),
            compression: Compression::Zstd,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        }
    }

    #[test]
    fn source_artifacts_accept_store_path_and_nar_hash_without_derivation() {
        let store_path = "/nix/store/00000000000000000000000000000000-source";
        let nar_hash = Sha256Digest::of_bytes(b"uncompressed-source");

        let mut source = sample_artifact(ArtifactKind::Source);
        assert!(source.validate().is_ok());

        source.store_path = Some(store_path.to_owned());
        source.nar_hash = Some(nar_hash);
        assert!(source.validate().is_ok());

        source.derivation = Some(format!("{store_path}.drv"));
        source.output = Some("out".to_owned());
        assert!(source.validate().is_ok());
    }

    #[test]
    fn source_artifacts_reject_incomplete_or_derivation_store_path_nix_identities() {
        let store_path = "/nix/store/00000000000000000000000000000000-source";
        let nar_hash = Sha256Digest::of_bytes(b"uncompressed-source");

        let mut store_path_only = sample_artifact(ArtifactKind::Source);
        store_path_only.store_path = Some(store_path.to_owned());
        assert!(
            store_path_only
                .validate()
                .unwrap_err()
                .to_string()
                .contains("incomplete Nix identity")
        );

        let mut nar_hash_only = sample_artifact(ArtifactKind::Source);
        nar_hash_only.nar_hash = Some(nar_hash);
        assert!(
            nar_hash_only
                .validate()
                .unwrap_err()
                .to_string()
                .contains("incomplete Nix identity")
        );

        let mut drv_store_path = sample_artifact(ArtifactKind::Source);
        drv_store_path.store_path = Some(format!("{store_path}.drv"));
        drv_store_path.nar_hash = Some(nar_hash);
        assert!(drv_store_path.validate().is_err());

        let mut derivation_without_output = sample_artifact(ArtifactKind::Source);
        derivation_without_output.derivation = Some(format!("{store_path}.drv"));
        derivation_without_output.store_path = Some(store_path.to_owned());
        derivation_without_output.nar_hash = Some(nar_hash);
        assert!(
            derivation_without_output
                .validate()
                .unwrap_err()
                .to_string()
                .contains("incomplete Nix identity")
        );
    }

    #[test]
    fn non_source_artifacts_still_require_complete_nix_identity() {
        let mut package = sample_artifact(ArtifactKind::PackageNar);
        package.id = "package/example/x86_64-linux/out".to_owned();
        package.platform = Some(Platform::X86_64Linux);
        package.store_path = Some("/nix/store/00000000000000000000000000000000-example".to_owned());
        package.nar_hash = Some(Sha256Digest::of_bytes(b"package-nar"));

        assert!(
            package
                .validate()
                .unwrap_err()
                .to_string()
                .contains("incomplete Nix identity")
        );
    }

    #[test]
    fn artifact_record_omits_empty_optional_fields_and_decodes_legacy_nulls() -> Result<()> {
        let compact = sample_artifact(ArtifactKind::NarInfo);
        let serialized = crate::canonical::to_vec(&compact)?;
        let text = std::str::from_utf8(&serialized)?;
        for omitted in [
            "\"platform\"",
            "\"system_variant\"",
            "\"image\"",
            "\"derivation\"",
            "\"output\"",
            "\"store_path\"",
            "\"nar_hash\"",
            "\"relationships\"",
        ] {
            assert!(
                !text.contains(omitted),
                "compact artifact record should omit {omitted}: {text}"
            );
        }
        let round_trip: ArtifactRecord = serde_json::from_slice(&serialized)?;
        assert_eq!(round_trip, compact);

        // Older manifests that serialized explicit null fields and empty relationships still decode.
        let legacy = serde_json::json!({
            "id": compact.id,
            "kind": "nar-info",
            "platform": null,
            "system_variant": null,
            "image": null,
            "path": compact.path.as_str(),
            "size_bytes": compact.size_bytes,
            "sha256": compact.sha256,
            "media_type": compact.media_type,
            "compression": "zstd",
            "derivation": null,
            "output": null,
            "store_path": null,
            "nar_hash": null,
            "relationships": [],
        });
        let decoded: ArtifactRecord = serde_json::from_value(legacy)?;
        assert_eq!(decoded, compact);
        Ok(())
    }
}
