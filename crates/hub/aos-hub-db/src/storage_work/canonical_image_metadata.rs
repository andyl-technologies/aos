//! Compact projection of canonical release-surface OS image metadata documents.
//!
//! Real `aos.image.metadata/v2` documents regularly range from 400 KiB to
//! 1.5 MiB+ because they embed full image assembly, capability, and root
//! metadata alongside disk descriptors. To keep raw multi-hundred-KiB JSON off
//! the Native-Worker storage-work boundary, the storage Worker reads and hashes
//! the bounded raw object (up to [`MAX_CANONICAL_IMAGE_METADATA_BYTES`], 4 MiB)
//! beside storage and returns only [`ProjectedCanonicalImageMetadata`] (~1 KiB)
//! together with the exact raw SHA-256 and [`StorageObjectIdentity`](super::StorageObjectIdentity).

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};

use super::valid_relative_path;

/// Upper bound on one canonical `aos.image.metadata/v2` document read beside
/// storage before projecting only the compact indexer fields (4 MiB).
pub const MAX_CANONICAL_IMAGE_METADATA_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of format descriptors accepted in one projected document.
const MAX_PROJECTED_FORMATS: usize = 16;

/// Maximum byte length of one short identifier or coordinate field in the projection.
const MAX_FIELD_BYTES: usize = 128;

/// Maximum byte length of one relative artifact filename in the projection.
const MAX_FILENAME_BYTES: usize = 256;

/// Compact projected descriptor for one disk or downloadable image format
/// extracted from `aos.image.metadata/v2` (or `v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedCanonicalImageArtifactFact {
    /// Artifact identifier (`"logical-disk"`, `"raw"`, `"raw-xz"`, `"qcow2"`,
    /// `"qcow2-xz"`, `"vmdk"`, `"vmdk-xz"`, `"vhd"`, or `"vhd-xz"`).
    pub id: String,
    /// Relative artifact filename declared by the image metadata document.
    pub path: String,
    /// Exact artifact byte length declared by the image metadata document.
    pub size_bytes: u64,
    /// Artifact SHA-256 digest declared by the image metadata document.
    pub sha256: String,
}

/// Compact projected logical-disk section extracted from `aos.image.metadata/v2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedCanonicalImageDiskMetadata {
    /// Logical disk descriptor (`id == "logical-disk"`).
    pub logical: ProjectedCanonicalImageArtifactFact,
}

/// Compact projection of one canonical release-surface `aos.image.metadata/v2`
/// document containing only the fields required by the Hub image indexer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedCanonicalImageMetadata {
    /// Metadata schema version (`"aos.image.metadata/v2"` or `"aos.image.metadata/v1"`).
    pub schema_version: String,
    /// Release version declared by the image metadata document.
    pub version: String,
    /// Target platform declared by the image metadata document (e.g. `"x86_64-linux"`).
    pub platform: String,
    /// System variant declared by the image metadata document (e.g. `"server"`).
    pub system_variant: String,
    /// Logical disk descriptor block.
    pub disk: ProjectedCanonicalImageDiskMetadata,
    /// Downloadable disk format artifacts declared by the image metadata document.
    pub formats: Vec<ProjectedCanonicalImageArtifactFact>,
}

/// Permissive raw parser matching only the fields needed from full
/// `aos.image.metadata/v2` documents while ignoring extra assembly, capability,
/// EFI, and root sections.
#[derive(Debug, Deserialize)]
struct RawCanonicalImageMetadata {
    schema_version: String,
    version: String,
    platform: String,
    system_variant: String,
    disk: RawCanonicalImageDiskMetadata,
    formats: Vec<RawCanonicalImageArtifactFact>,
}

#[derive(Debug, Deserialize)]
struct RawCanonicalImageDiskMetadata {
    logical: RawCanonicalImageArtifactFact,
}

#[derive(Debug, Deserialize)]
struct RawCanonicalImageArtifactFact {
    id: String,
    path: String,
    size_bytes: u64,
    sha256: String,
}

impl From<RawCanonicalImageArtifactFact> for ProjectedCanonicalImageArtifactFact {
    fn from(raw: RawCanonicalImageArtifactFact) -> Self {
        Self {
            id: raw.id,
            path: raw.path,
            size_bytes: raw.size_bytes,
            sha256: raw.sha256,
        }
    }
}

impl ProjectedCanonicalImageMetadata {
    /// Validates every projected field fail-closed before crossing or leaving
    /// the storage-work boundary.
    ///
    /// # Errors
    ///
    /// Returns an error if the schema version is unsupported, required
    /// coordinates or filenames are empty or oversized, the logical disk
    /// descriptor is missing or invalid, format entries are empty, repeated,
    /// or unsupported, or any artifact SHA-256 digest is malformed.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(
                self.schema_version.as_str(),
                "aos.image.metadata/v2" | "aos.image.metadata/v1"
            ),
            "unsupported canonical image metadata schema '{}'",
            self.schema_version
        );
        ensure!(
            !self.version.is_empty() && self.version.len() <= MAX_FIELD_BYTES,
            "canonical image metadata version is empty or exceeds bound"
        );
        ensure!(
            !self.platform.is_empty() && self.platform.len() <= MAX_FIELD_BYTES,
            "canonical image metadata platform is empty or exceeds bound"
        );
        ensure!(
            !self.system_variant.is_empty() && self.system_variant.len() <= MAX_FIELD_BYTES,
            "canonical image metadata system_variant is empty or exceeds bound"
        );
        ensure!(
            self.disk.logical.id == "logical-disk"
                && !self.disk.logical.path.is_empty()
                && self.disk.logical.path.len() <= MAX_FILENAME_BYTES
                && self.disk.logical.size_bytes > 0,
            "canonical image metadata lacks a valid logical disk descriptor"
        );
        aos_core::digest::Sha256Digest::parse(&self.disk.logical.sha256)
            .context("canonical image metadata has invalid logical disk SHA-256")?;

        ensure!(
            !self.formats.is_empty() && self.formats.len() <= MAX_PROJECTED_FORMATS,
            "canonical image metadata format count is empty or exceeds bound"
        );
        let mut seen_formats = BTreeSet::new();
        for format in &self.formats {
            ensure!(
                aos_registry_format::manifest::direct_image_format_spec(format.id.as_str())
                    .is_some(),
                "canonical image metadata declares unsupported format '{}'",
                format.id
            );
            ensure!(
                seen_formats.insert(format.id.as_str()),
                "canonical image metadata repeats format '{}'",
                format.id
            );
            ensure!(
                !format.path.is_empty() && format.path.len() <= MAX_FILENAME_BYTES,
                "canonical image metadata format '{}' has invalid filename",
                format.id
            );
            ensure!(
                format.size_bytes > 0,
                "canonical image metadata format '{}' has zero byte size",
                format.id
            );
            aos_core::digest::Sha256Digest::parse(&format.sha256).with_context(|| {
                format!(
                    "canonical image metadata format '{}' has invalid SHA-256",
                    format.id
                )
            })?;
        }
        Ok(())
    }
}

/// Reports whether `path` is a canonical release-surface OS image metadata key
/// (`releases/<stable|candidate|edge>/<release>/images/<variant>/<platform>/metadata`).
#[must_use]
pub fn admitted_canonical_image_metadata_path(path: &str) -> bool {
    valid_relative_path(path, false)
        && aos_registry_format::manifest::parse_canonical_release_image_object_key(path)
            .is_ok_and(|parsed| parsed.artifact == "metadata")
}

/// Parses raw canonical `aos.image.metadata/v2` (or `v1`) JSON bytes into a
/// validated compact [`ProjectedCanonicalImageMetadata`].
///
/// Extra top-level and nested sections (such as assembly, capabilities, EFI,
/// and root metadata) are ignored so only the compact indexer fields cross the
/// storage-work boundary.
///
/// # Errors
///
/// Returns an error if `bytes` is empty or exceeds
/// [`MAX_CANONICAL_IMAGE_METADATA_BYTES`], if JSON deserialization fails, or if
/// any projected field violates [`ProjectedCanonicalImageMetadata::validate`].
pub fn project_canonical_image_metadata(bytes: &[u8]) -> Result<ProjectedCanonicalImageMetadata> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_CANONICAL_IMAGE_METADATA_BYTES,
        "canonical image metadata length {} is outside the 4 MiB bound",
        bytes.len()
    );
    let raw: RawCanonicalImageMetadata =
        serde_json::from_slice(bytes).context("parsing canonical image metadata JSON")?;
    let projected = ProjectedCanonicalImageMetadata {
        schema_version: raw.schema_version,
        version: raw.version,
        platform: raw.platform,
        system_variant: raw.system_variant,
        disk: ProjectedCanonicalImageDiskMetadata {
            logical: raw.disk.logical.into(),
        },
        formats: raw.formats.into_iter().map(Into::into).collect(),
    };
    projected.validate()?;
    Ok(projected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_work::{
        MAX_RESULT_BYTES, StorageWorkError, StorageWorkOperation, StorageWorkPlan,
    };

    fn sample_metadata_json(extra_padding_bytes: usize) -> Vec<u8> {
        let padding = "x".repeat(extra_padding_bytes);
        let sha = format!("sha256:{}", "a".repeat(64));
        serde_json::to_vec(&serde_json::json!({
            "schema_version": "aos.image.metadata/v2",
            "version": "2026.9.0",
            "release_id": "2026.9.0",
            "platform": "x86_64-linux",
            "system_variant": "server",
            "capabilities": {
                "padding": padding,
                "packages": ["a", "b", "c"],
            },
            "root": {
                "filesystem_sha256": sha,
                "filesystem_size_bytes": 1024,
            },
            "disk": {
                "disk_guid": "00000000-0000-0000-0000-000000000000",
                "logical": {
                    "id": "logical-disk",
                    "path": "image.logical.raw",
                    "size_bytes": 4096,
                    "sha256": sha,
                    "extra_ignored": true,
                }
            },
            "formats": [
                {
                    "id": "raw",
                    "path": "aos.raw.zst",
                    "size_bytes": 1024,
                    "sha256": sha,
                },
                {
                    "id": "qcow2",
                    "path": "aos.qcow2",
                    "size_bytes": 2048,
                    "sha256": sha,
                }
            ]
        }))
        .unwrap()
    }

    fn plan_for_path(path: &str) -> StorageWorkPlan {
        StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 12,
            placement_resource_version: 4,
            binding_id: 3,
            binding_resource_version: 2,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "tenant/registry/".into(),
            operation: StorageWorkOperation::InspectCanonicalImageMetadata { path: path.into() },
        }
    }

    #[test]
    fn plan_validation_accepts_only_canonical_release_image_metadata_paths() {
        for valid in [
            "releases/stable/2026.9.0/images/server/x86_64-linux/metadata",
            "releases/candidate/2026.9.0-rc.1/images/workstation/aarch64-linux/metadata",
            "releases/edge/2026.9.0-dev.20260929.1/images/server/x86_64-linux/metadata",
        ] {
            assert!(admitted_canonical_image_metadata_path(valid), "{valid}");
            let plan = plan_for_path(valid);
            assert!(plan.validate("deployment-1", 101).is_ok(), "{valid}");
            assert_eq!(plan.operation.kind(), "inspect_canonical_image_metadata");
            assert_eq!(plan.operation.credential_purposes(), &["read"]);
            assert_eq!(plan.operation.deterministic_operation_id(12, 3), None);
            assert_eq!(plan.operation.maximum_result_bytes(), MAX_RESULT_BYTES);
        }

        for invalid in [
            "releases/stable/2026.9.0/images/server/x86_64-linux/raw",
            "releases/stable/2026.9.0/images/server/x86_64-linux/raw-xz",
            "releases/stable/2026.9.0/images/server/x86_64-linux/qcow2",
            "releases/stable/2026.9.0/images/server/x86_64-linux/qcow2-xz",
            "releases/stable/2026.9.0/images/server/x86_64-linux/vmdk",
            "releases/stable/2026.9.0/images/server/x86_64-linux/vmdk-xz",
            "releases/stable/2026.9.0/images/server/x86_64-linux/vhd",
            "releases/stable/2026.9.0/images/server/x86_64-linux/vhd-xz",
            "releases/stable/2026.9.0/images/server/x86_64-linux/logical-disk",
            "releases/nightly/2026.9.0/images/server/x86_64-linux/metadata",
            "releases/stable/2026.9.0/release-catalog.json",
            "releases/stable/../edge/images/server/x86_64-linux/metadata",
            "/releases/stable/2026.9.0/images/server/x86_64-linux/metadata",
            "releases/stable/2026.9.0/images/server/x86_64-linux/metadata/",
            "releases/stable/2026.9.0/images/server/x86_64-linux/metadata?raw=1",
            "releases/stable/2026.9.0/images/server/x86_64-linux/metadata%2fextra",
            "info/refs",
            "HEAD",
        ] {
            assert!(
                !admitted_canonical_image_metadata_path(invalid),
                "{invalid}"
            );
            let plan = plan_for_path(invalid);
            assert_eq!(
                plan.validate("deployment-1", 101),
                Err(StorageWorkError::InvalidPlan),
                "{invalid}"
            );
        }
    }

    #[test]
    fn projection_strips_large_extra_fields_and_enforces_4mib_and_schema_bounds() {
        let large_bytes = sample_metadata_json(512 * 1024);
        assert!(large_bytes.len() > 512 * 1024);
        let projected = project_canonical_image_metadata(&large_bytes).unwrap();
        assert_eq!(projected.schema_version, "aos.image.metadata/v2");
        assert_eq!(projected.version, "2026.9.0");
        assert_eq!(projected.platform, "x86_64-linux");
        assert_eq!(projected.system_variant, "server");
        assert_eq!(projected.disk.logical.id, "logical-disk");
        assert_eq!(projected.formats.len(), 2);

        let wire_bytes = serde_json::to_vec(&projected).unwrap();
        assert!(
            wire_bytes.len() < 2048,
            "projected metadata must stay compact, got {} bytes",
            wire_bytes.len()
        );

        // Oversized (> 4 MiB) input fails closed before JSON parsing.
        let oversized = vec![b' '; MAX_CANONICAL_IMAGE_METADATA_BYTES + 1];
        assert!(project_canonical_image_metadata(&oversized).is_err());

        // Malformed JSON and missing fields fail closed.
        assert!(project_canonical_image_metadata(b"").is_err());
        assert!(project_canonical_image_metadata(b"not-json").is_err());
        assert!(project_canonical_image_metadata(b"{\"tampered\":true}").is_err());

        // Unsupported schema, duplicate formats, zero sizes, and bad digests fail closed.
        let mut bad_schema = projected.clone();
        bad_schema.schema_version = "aos.image.metadata/v99".into();
        assert!(bad_schema.validate().is_err());

        let mut dup_format = projected.clone();
        dup_format.formats.push(dup_format.formats[0].clone());
        assert!(dup_format.validate().is_err());

        let mut unknown_format = projected.clone();
        unknown_format.formats[0].id = "iso".into();
        assert!(unknown_format.validate().is_err());

        let mut zero_size = projected.clone();
        zero_size.formats[0].size_bytes = 0;
        assert!(zero_size.validate().is_err());

        let mut with_xz = projected.clone();
        let sha = format!("sha256:{}", "a".repeat(64));
        for (id, path) in [
            ("raw-xz", "aos.raw.xz"),
            ("qcow2-xz", "aos.qcow2.xz"),
            ("vmdk-xz", "aos.vmdk.xz"),
            ("vhd-xz", "aos.vhd.xz"),
        ] {
            with_xz.formats.push(ProjectedCanonicalImageArtifactFact {
                id: id.into(),
                path: path.into(),
                size_bytes: 512,
                sha256: sha.clone(),
            });
        }
        assert!(with_xz.validate().is_ok());

        let mut bad_digest = projected;
        bad_digest.disk.logical.sha256 = "not-a-digest".into();
        assert!(bad_digest.validate().is_err());
    }
}
