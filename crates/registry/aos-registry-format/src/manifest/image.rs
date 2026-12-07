//! Image delivery metadata, artifact contract references, and immutable object-key codecs.

use anyhow::Context as _;
use super::*;

/// A pre-compiled image entry within a platform entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageEntry {
    /// Image format identifier (e.g. `qcow2`).
    pub format: String,
    /// Absolute store path of the image artifact.
    pub store_path: String,
    /// NAR hash of the image (`sha256:...`).
    pub nar_hash: String,
    /// Uncompressed NAR size of the image in bytes.
    pub nar_size: u64,
    /// Immutable direct-download contract signed with the containing release.
    ///
    /// Catalog entries written before schema v1 omit this field. They remain
    /// installable through their signed NAR/store metadata, but are not eligible
    /// for direct disk-byte discovery until republished with delivery metadata.
    #[serde(
        default = "ImageDelivery::store_only",
        skip_serializing_if = "ImageDelivery::is_store_only"
    )]
    pub delivery: ImageDelivery,
}

impl ImageEntry {
    /// Validates this image's immutable direct-delivery contract against its
    /// signed containing release and platform.
    ///
    /// # Errors
    ///
    /// Returns an error when the contract is incomplete, internally
    /// inconsistent, path-unsafe, or does not match its signed parent.
    pub fn validate_delivery(&self, release: &str, platform: &str) -> anyhow::Result<()> {
        crate::store::store_path_hash(&self.store_path)
            .context("validating signed image store path")?;
        anyhow::ensure!(self.nar_size > 0, "image NAR size must be non-zero");
        crate::store::NarBytes::from_hash(&self.nar_hash, self.nar_size)
            .context("validating signed image NAR identity")?;
        let delivery = &self.delivery;
        anyhow::ensure!(
            !delivery.is_store_only(),
            "legacy store-only image has no direct-delivery contract"
        );
        delivery.validate(&self.format, release, platform)?;
        Ok(())
    }
}

/// Immutable artifact-delivery metadata signed inside an [`ImageEntry`].
///
/// The containing version and platform remain authoritative. The duplicated
/// identity fields below make resolved API objects self-describing and are
/// required to match their parents. Mutable channel membership is deliberately
/// not included: a signed channel payload resolves to the signed release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageDelivery {
    /// Delivery contract version.
    pub schema_version: u32,
    /// Signed logical release identity, equal to the containing version.
    pub release: String,
    /// Complete platform triple, equal to the containing platform key.
    pub platform: String,
    /// Architecture component derived from [`ImageDelivery::platform`].
    pub architecture: String,
    /// Stable identity shared by every encoding of the same logical disk.
    pub logical_image_id: String,
    /// SHA-256 of the canonical raw logical disk shared by all encodings.
    pub logical_disk_sha256: String,
    /// Exact useful filename assigned when the restored store output is copied.
    pub filename: String,
    /// Legacy content-addressed object key for direct disk bytes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_key: String,
    /// Media type of the encoded disk-image bytes.
    pub media_type: String,
    /// Compression applied to the disk-image encoding.
    pub compression: ImageCompression,
    /// Exact number of encoded disk-image bytes.
    pub byte_size: u64,
    /// Lowercase hexadecimal SHA-256 of the encoded disk-image bytes.
    pub sha256: String,
    /// End-user targets compatible with this image encoding.
    pub compatible_targets: Vec<ImageTarget>,
    /// Provider-owned boot artifact contract and immutable artifact location.
    pub artifact_contract: ImageArtifactContractReference,
}

impl ImageDelivery {
    /// Returns the internal marker used when reading pre-delivery catalogs.
    ///
    /// This value is never a valid direct-download contract and is omitted
    /// again when serialized. Current producers must emit schema v2 metadata.
    #[must_use]
    pub fn store_only() -> Self {
        Self {
            schema_version: 0,
            release: String::new(),
            platform: String::new(),
            architecture: String::new(),
            logical_image_id: String::new(),
            logical_disk_sha256: String::new(),
            filename: String::new(),
            object_key: String::new(),
            media_type: String::new(),
            compression: ImageCompression::None,
            byte_size: 0,
            sha256: String::new(),
            compatible_targets: Vec::new(),
            artifact_contract: ImageArtifactContractReference::empty(),
        }
    }

    /// Returns whether this value represents a pre-delivery store-only entry.
    #[must_use]
    pub fn is_store_only(&self) -> bool {
        self.schema_version == 0
    }

    /// Returns whether the artifact uses the unified Nix-cache data plane.
    #[must_use]
    pub fn is_store_backed(&self) -> bool {
        self.schema_version == 2
    }
}

impl ImageDelivery {
    /// Validates the complete contract against its signed parent identity.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown format mappings, unsafe paths, invalid
    /// digests or sizes, target/media mismatches, or parent identity drift.
    pub fn validate(&self, format: &str, release: &str, platform: &str) -> anyhow::Result<()> {
        use anyhow::{bail, ensure};

        ensure!(
            matches!(self.schema_version, 1 | 2),
            "unsupported image delivery schema"
        );
        ensure!(
            self.release == release,
            "image release does not match containing version"
        );
        ensure!(
            self.platform == platform,
            "image platform does not match containing platform"
        );
        let architecture = platform
            .split_once('-')
            .map(|(architecture, _)| architecture)
            .filter(|architecture| !architecture.is_empty())
            .ok_or_else(|| anyhow::anyhow!("image platform has no architecture component"))?;
        ensure!(
            self.architecture == architecture,
            "image architecture does not match containing platform"
        );
        validate_image_filename(&self.filename)?;
        validate_sha256(&self.logical_image_id, "logical image")?;
        validate_sha256(&self.logical_disk_sha256, "logical disk")?;
        validate_sha256(&self.sha256, "image")?;
        ensure!(self.byte_size > 0, "image byte size must be non-zero");
        if self.schema_version == 1 {
            ensure!(
                self.object_key == immutable_image_object_key(&self.sha256, &self.filename),
                "image object key is not the canonical content-addressed key"
            );
        } else {
            ensure!(
                self.object_key.is_empty(),
                "store-backed image must not declare a direct object key"
            );
        }
        let (extension, media_type, targets): (&str, &str, &[ImageTarget]) = match format {
            "raw" => (
                "img.zst",
                "application/vnd.aos.disk-image.raw+zstd",
                &[ImageTarget::BareMetal],
            ),
            "qcow2" => (
                "qcow2",
                "application/vnd.aos.disk-image.qcow2",
                &[ImageTarget::QemuKvm, ImageTarget::Openstack],
            ),
            "vmdk" => ("vmdk", "application/x-vmdk", &[ImageTarget::Vmware]),
            "vhd" => (
                "vhd",
                "application/vnd.aos.disk-image.vhd",
                &[ImageTarget::HyperV],
            ),
            _ => bail!("unsupported direct image format '{format}'"),
        };
        if format == "raw" {
            ensure!(
                self.compression == ImageCompression::Zstd,
                "raw image must use zstd delivery compression"
            );
        } else {
            ensure!(
                self.compression == ImageCompression::None,
                "converted disk images must not declare outer compression"
            );
        }
        ensure!(
            self.filename.ends_with(&format!(".{extension}")),
            "image filename extension does not match format"
        );
        ensure!(
            self.media_type == media_type,
            "image media type does not match format"
        );
        ensure!(
            self.compatible_targets.as_slice() == targets,
            "image compatible targets do not match format"
        );
        self.artifact_contract
            .validate(self.schema_version, &self.sha256)?;
        Ok(())
    }
}

/// Opaque provider-owned contract for the boot artifacts carried by an image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageArtifactContractReference {
    /// Provider-owned schema identifier used to select a compatible consumer.
    pub schema: String,
    /// Immutable contract document containing provider-specific artifact facts.
    pub document: ImageArtifactContractDocumentReference,
    /// Store-backed artifact set interpreted by the selected provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ImageStoreReference>,
}

impl ImageArtifactContractReference {
    fn empty() -> Self {
        Self {
            schema: String::new(),
            document: ImageArtifactContractDocumentReference {
                filename: String::new(),
                object_key: String::new(),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                media_type: String::new(),
                byte_size: 0,
                sha256: String::new(),
            },
            artifacts: None,
        }
    }

    fn validate(&self, delivery_schema: u32, image_sha256: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.schema.is_empty()
                && self.schema.len() <= 128
                && self.schema.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/')
                }),
            "image artifact contract schema is not a bounded portable identifier"
        );
        self.document.validate(delivery_schema, image_sha256)?;
        if delivery_schema == 2 {
            self.artifacts
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("store-backed image lacks an artifact set"))?
                .validate("image artifact contract")?;
        } else {
            anyhow::ensure!(
                self.artifacts.is_none(),
                "direct image contract must not declare a store-backed artifact set"
            );
        }
        Ok(())
    }
}

/// Authenticated identity of one artifact in the unified Nix-cache data plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageStoreReference {
    /// Canonical Nix store path restored from the cache.
    pub store_path: String,
    /// Hash of the artifact's uncompressed NAR.
    pub nar_hash: String,
    /// Size of the artifact's uncompressed NAR in bytes.
    pub nar_size: u64,
}

impl ImageStoreReference {
    /// Validates the complete Nix store identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the store path, hash, or size is malformed.
    pub fn validate(&self, label: &str) -> anyhow::Result<()> {
        crate::store::store_path_hash(&self.store_path)
            .with_context(|| format!("validating {label} store path"))?;
        anyhow::ensure!(self.nar_size > 0, "{label} NAR size must be non-zero");
        crate::store::NarBytes::from_hash(&self.nar_hash, self.nar_size)
            .with_context(|| format!("validating {label} NAR identity"))?;
        Ok(())
    }
}

/// Compression applied to encoded disk-image bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImageCompression {
    /// No outer compression; the bytes are the named disk encoding.
    None,
    /// Zstandard compression of the complete named disk encoding.
    Zstd,
}

/// End-user execution or installation target for an AOS system image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImageTarget {
    /// A physical disk written directly from a raw image.
    BareMetal,
    /// QEMU or KVM virtual machines.
    QemuKvm,
    /// OpenStack virtual machines.
    Openstack,
    /// VMware or vSphere virtual machines.
    Vmware,
    /// Microsoft Hyper-V virtual machines.
    HyperV,
}

/// Content-bound reference to a provider-owned image artifact contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageArtifactContractDocumentReference {
    /// Exact metadata filename.
    pub filename: String,
    /// Legacy content-addressed object key for direct metadata bytes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_key: String,
    /// Canonical Nix store path containing the metadata as one regular file.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub store_path: String,
    /// Signed NAR hash of [`ImageArtifactContractDocumentReference::store_path`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nar_hash: String,
    /// Exact uncompressed NAR size of [`ImageArtifactContractDocumentReference::store_path`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub nar_size: u64,
    /// Media type of the metadata document.
    pub media_type: String,
    /// Exact metadata byte length.
    pub byte_size: u64,
    /// Lowercase hexadecimal SHA-256 of the metadata bytes.
    pub sha256: String,
}

impl ImageArtifactContractDocumentReference {
    fn validate(&self, schema_version: u32, image_sha256: &str) -> anyhow::Result<()> {
        use anyhow::ensure;

        validate_image_filename(&self.filename)?;
        ensure!(
            !self.media_type.is_empty()
                && self.media_type.len() <= 128
                && self.media_type.is_ascii()
                && self.media_type.contains('/')
                && !self
                    .media_type
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace()),
            "invalid image artifact contract media type"
        );
        ensure!(
            self.byte_size > 0,
            "image artifact contract byte size must be non-zero"
        );
        validate_sha256(&self.sha256, "image artifact contract")?;
        if schema_version == 1 {
            ensure!(
                self.object_key
                    == immutable_image_contract_object_key(
                        image_sha256,
                        &self.sha256,
                        &self.filename,
                    ),
                "image artifact contract object key is not canonical"
            );
            ensure!(
                self.store_path.is_empty() && self.nar_hash.is_empty() && self.nar_size == 0,
                "direct image artifact contract must not declare store delivery"
            );
        } else {
            ensure!(
                self.object_key.is_empty(),
                "store-backed image artifact contract must not declare a direct object key"
            );
            crate::store::store_path_hash(&self.store_path)
                .context("validating image artifact contract store path")?;
            ensure!(
                self.nar_size > 0,
                "image artifact contract NAR size must be non-zero"
            );
            crate::store::NarBytes::from_hash(&self.nar_hash, self.nar_size)
                .context("validating image artifact contract NAR identity")?;
        }
        Ok(())
    }
}

/// Returns the canonical immutable object key for direct disk-image bytes.
pub fn immutable_image_object_key(sha256: &str, filename: &str) -> String {
    format!("images/sha256/{sha256}/{filename}")
}

/// Returns the canonical immutable object key for an image artifact contract.
pub fn immutable_image_contract_object_key(
    image_sha256: &str,
    contract_sha256: &str,
    filename: &str,
) -> String {
    format!("images/sha256/{image_sha256}/contracts/{contract_sha256}/{filename}")
}

/// Returns the content digest encoded by a canonical immutable image object key.
///
/// Disk keys encode the disk digest. Contract keys encode both the parent disk
/// digest and the contract digest, and return the latter because it authenticates
/// the bytes stored at that key.
///
/// # Errors
///
/// Returns an error when an image key has a non-canonical shape, digest, or
/// filename.
pub fn immutable_image_object_sha256(object_key: &str) -> anyhow::Result<Option<String>> {
    let Some(rest) = object_key.strip_prefix("images/sha256/") else {
        return Ok(None);
    };
    let parts = rest.split('/').collect::<Vec<_>>();
    let (image_sha256, content_sha256, filename) = match parts.as_slice() {
        [image_sha256, filename] => (*image_sha256, *image_sha256, *filename),
        [image_sha256, "contracts", contract_sha256, filename] => {
            (*image_sha256, *contract_sha256, *filename)
        }
        _ => anyhow::bail!("non-canonical immutable image object key '{object_key}'"),
    };

    validate_sha256(image_sha256, "image object")?;
    validate_sha256(content_sha256, "image object content")?;
    validate_image_filename(filename)?;

    Ok(Some(content_sha256.to_string()))
}

pub(super) fn validate_sha256(value: &str, label: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{label} SHA-256 must be 64 lowercase hexadecimal characters"
    );
    Ok(())
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn validate_image_filename(filename: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !filename.is_empty() && filename.len() <= 128,
        "image filename must contain between 1 and 128 ASCII bytes"
    );
    anyhow::ensure!(
        filename.is_ascii()
            && filename.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
            })
            && filename
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && !filename.contains(".."),
        "image filename must be a portable ASCII basename"
    );
    let stem = filename.split('.').next().unwrap_or_default();
    anyhow::ensure!(
        !matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ),
        "image filename uses a reserved portable basename"
    );
    Ok(())
}

#[cfg(test)]
mod image_delivery_tests {
    use super::*;

    #[test]
    fn catalog_digest_binds_registry_and_is_order_independent() {
        let first = [
            ("images/b", "disk", 2, "b"),
            ("images/a", "image-info", 1, "a"),
        ];
        let reversed = [first[1], first[0]];
        let digest = image_catalog_digest("andyl", first);
        assert_eq!(digest, image_catalog_digest("andyl", reversed));
        assert_ne!(digest, image_catalog_digest("another", first));
        assert_ne!(
            digest,
            image_catalog_digest("andyl", [("images/b", "disk", 3, "b"), first[1]])
        );
    }

    fn delivery(format: &str) -> ImageDelivery {
        let image_sha256 = "a".repeat(64);
        let info_sha256 = "b".repeat(64);
        let (extension, media_type, targets) = match format {
            "raw" => (
                "img.zst",
                "application/vnd.aos.disk-image.raw+zstd",
                vec![ImageTarget::BareMetal],
            ),
            "qcow2" => (
                "qcow2",
                "application/vnd.aos.disk-image.qcow2",
                vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
            ),
            "vmdk" => ("vmdk", "application/x-vmdk", vec![ImageTarget::Vmware]),
            "vhd" => (
                "vhd",
                "application/vnd.aos.disk-image.vhd",
                vec![ImageTarget::HyperV],
            ),
            other => panic!("unsupported fixture format {other}"),
        };
        let filename = format!("aos-server.{extension}");
        ImageDelivery {
            schema_version: 1,
            release: "2026.08".to_string(),
            platform: "x86_64-linux".to_string(),
            architecture: "x86_64".to_string(),
            logical_image_id: "c".repeat(64),
            logical_disk_sha256: image_sha256.clone(),
            filename: filename.clone(),
            object_key: immutable_image_object_key(&image_sha256, &filename),
            media_type: media_type.to_string(),
            compression: if format == "raw" {
                ImageCompression::Zstd
            } else {
                ImageCompression::None
            },
            byte_size: 4096,
            sha256: image_sha256.clone(),
            compatible_targets: targets,
            artifact_contract: ImageArtifactContractReference {
                schema: "aos.test-image/v1".to_string(),
                document: ImageArtifactContractDocumentReference {
                    filename: "image-info.json".to_string(),
                    object_key: immutable_image_contract_object_key(
                        &image_sha256,
                        &info_sha256,
                        "image-info.json",
                    ),
                    store_path: String::new(),
                    nar_hash: String::new(),
                    nar_size: 0,
                    media_type: "application/vnd.aos.image-info+json".to_string(),
                    byte_size: 512,
                    sha256: info_sha256,
                },
                artifacts: None,
            },
        }
    }

    fn package_with_images(images: &str) -> String {
        format!(
            r#"[package]
name = "server"
description = "test"
license = "MIT"
maintainer = "test"
sysroot = true

[[versions]]
version = "2026.08"

[versions.platforms.x86_64-linux]
store_path = "/aos/store/server"
closure_size = 1
source_drv = ""
source_nar_hash = ""
{images}
"#
        )
    }

    fn raw_image_block(with_delivery: bool) -> String {
        #[derive(Serialize)]
        struct DeliveryWrapper<'a> {
            delivery: &'a ImageDelivery,
        }
        let image = delivery("raw");
        let base = r#"
[[versions.platforms.x86_64-linux.images]]
format = "raw"
store_path = "/aos/store/00000000000000000000000000000000-server-raw"
nar_hash = "sha256:0000000000000000000000000000000000000000000000000000"
nar_size = 1
"#;
        if with_delivery {
            let encoded = toml::to_string(&DeliveryWrapper { delivery: &image })
                .unwrap()
                .replace(
                    "[delivery]",
                    "[versions.platforms.x86_64-linux.images.delivery]",
                )
                .replace(
                    "[delivery.artifact_contract]",
                    "[versions.platforms.x86_64-linux.images.delivery.artifact_contract]",
                )
                .replace(
                    "[delivery.artifact_contract.document]",
                    "[versions.platforms.x86_64-linux.images.delivery.artifact_contract.document]",
                );
            format!("{base}\n{}", encoded)
        } else {
            base.to_string()
        }
    }

    #[test]
    fn every_supported_format_has_one_canonical_target_mapping() {
        for format in ["raw", "qcow2", "vmdk", "vhd"] {
            delivery(format)
                .validate(format, "2026.08", "x86_64-linux")
                .unwrap();
        }
    }

    #[test]
    fn delivery_contract_round_trips_without_losing_integrity_fields() {
        let original = delivery("qcow2");
        let encoded = toml::to_string(&original).unwrap();
        let decoded: ImageDelivery = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn store_backed_delivery_requires_metadata_nar_identity_and_no_direct_keys() {
        let mut image = delivery("qcow2");
        image.schema_version = 2;
        image.object_key.clear();
        image.artifact_contract.document.object_key.clear();
        image.artifact_contract.document.store_path =
            "/nix/store/11111111111111111111111111111111-image-info".to_string();
        image.artifact_contract.document.nar_hash =
            "sha256:1111111111111111111111111111111111111111111111111111".to_string();
        image.artifact_contract.document.nar_size = 512;
        image.artifact_contract.artifacts = Some(ImageStoreReference {
            store_path: "/nix/store/22222222222222222222222222222222-image-artifacts".to_string(),
            nar_hash: format!("sha256:{}", "2".repeat(52)),
            nar_size: 4096,
        });
        image.validate("qcow2", "2026.08", "x86_64-linux").unwrap();

        image.object_key = immutable_image_object_key(&image.sha256, &image.filename);
        assert!(image.validate("qcow2", "2026.08", "x86_64-linux").is_err());
    }

    #[test]
    fn store_backed_delivery_authenticates_artifact_contract_identity() {
        let mut image = delivery("raw");
        image.schema_version = 2;
        image.object_key.clear();
        image.artifact_contract.document.object_key.clear();
        image.artifact_contract.document.store_path =
            "/nix/store/11111111111111111111111111111111-image-info".to_string();
        image.artifact_contract.document.nar_hash = format!("sha256:{}", "1".repeat(52));
        image.artifact_contract.document.nar_size = 512;
        image.artifact_contract.artifacts = Some(ImageStoreReference {
            store_path: "/nix/store/22222222222222222222222222222222-update-payload".to_string(),
            nar_hash: format!("sha256:{}", "2".repeat(52)),
            nar_size: 4096,
        });
        image.validate("raw", "2026.08", "x86_64-linux").unwrap();

        image.artifact_contract.artifacts.as_mut().unwrap().nar_size = 0;
        assert!(image.validate("raw", "2026.08", "x86_64-linux").is_err());
    }

    #[test]
    fn delivery_contract_rejects_path_traversal_and_tampering() {
        let mut traversal = delivery("raw");
        traversal.filename = "../server.img".to_string();
        assert!(
            traversal
                .validate("raw", "2026.08", "x86_64-linux")
                .is_err()
        );

        let mut tampered = delivery("raw");
        tampered.sha256 = "A".repeat(64);
        assert!(tampered.validate("raw", "2026.08", "x86_64-linux").is_err());

        let mut wrong_target = delivery("qcow2");
        wrong_target.compatible_targets = vec![ImageTarget::BareMetal];
        assert!(
            wrong_target
                .validate("qcow2", "2026.08", "x86_64-linux")
                .is_err()
        );

        let mut uncompressed_raw = delivery("raw");
        uncompressed_raw.compression = ImageCompression::None;
        assert!(
            uncompressed_raw
                .validate("raw", "2026.08", "x86_64-linux")
                .is_err()
        );

        let mut compressed_qcow2 = delivery("qcow2");
        compressed_qcow2.compression = ImageCompression::Zstd;
        assert!(
            compressed_qcow2
                .validate("qcow2", "2026.08", "x86_64-linux")
                .is_err()
        );
    }

    #[test]
    fn delivery_contract_rejects_parent_identity_drift() {
        let contract = delivery("vmdk");
        assert!(
            contract
                .validate("vmdk", "2026.09", "x86_64-linux")
                .is_err()
        );
        assert!(
            contract
                .validate("vmdk", "2026.08", "aarch64-linux")
                .is_err()
        );
    }

    #[test]
    fn shared_parser_accepts_store_only_entries_but_rejects_duplicate_formats() {
        let without_delivery = raw_image_block(false);
        let legacy = package_with_images(&without_delivery);
        let parsed = parse_package_file(&legacy).unwrap();
        let image = &parsed.versions[0].platforms["x86_64-linux"].images[0];
        assert!(image.delivery.is_store_only());
        assert!(!toml::to_string(&parsed).unwrap().contains("delivery"));

        let duplicate = package_with_images(&format!("{without_delivery}{without_delivery}"));
        assert!(parse_package_file(&duplicate).is_err());

        let direct = raw_image_block(true);
        let mixed = package_with_images(&format!("{without_delivery}{direct}"));
        assert!(parse_package_file(&mixed).is_err());
    }

    #[test]
    fn shared_parser_validates_named_output_identity() {
        let valid = package_with_images(
            r#"
[versions.platforms.x86_64-linux.named_outputs]
dev = {store_path = "/aos/store/server-dev"}
tools = {store_path = "/aos/store/server-tools"}
"#,
        );
        let parsed = parse_package_file(&valid).expect("valid named outputs");
        assert_eq!(
            parsed.versions[0].platforms["x86_64-linux"]
                .named_outputs
                .len(),
            2
        );

        let reserved = valid.replace("dev =", "out =");
        assert!(parse_package_file(&reserved).is_err());

        let repeated = valid.replace("/aos/store/server-dev", "/aos/store/server");
        assert!(parse_package_file(&repeated).is_err());
    }

    #[test]
    fn shared_parser_requires_one_logical_identity_across_encodings() {
        let raw = raw_image_block(true);
        let qcow2 = raw_image_block(true)
            .replace("format = \"raw\"", "format = \"qcow2\"")
            .replace("server-raw", "server-qcow2")
            .replace("aos-server.img.zst", "aos-server.qcow2")
            .replace(
                "application/vnd.aos.disk-image.raw+zstd",
                "application/vnd.aos.disk-image.qcow2",
            )
            .replace("compression = \"zstd\"", "compression = \"none\"")
            .replace(
                "compatible_targets = [\"bare-metal\"]",
                "compatible_targets = [\"qemu-kvm\", \"openstack\"]",
            );
        assert!(parse_package_file(&package_with_images(&format!("{raw}{qcow2}"))).is_ok());

        let drifted = qcow2.replace(
            &format!("logical_image_id = \"{}\"", "c".repeat(64)),
            &format!("logical_image_id = \"{}\"", "e".repeat(64)),
        );
        let error =
            parse_package_file(&package_with_images(&format!("{raw}{drifted}"))).unwrap_err();
        assert!(format!("{error:#}").contains("different logical identities"));
    }

    #[test]
    fn filename_policy_rejects_header_and_url_ambiguity() {
        for filename in [
            "server%2fescape.img",
            "server;attachment.img",
            "server?.img",
            "server#.img",
            "server\".img",
            "sérver.img",
            "CON.img",
        ] {
            let mut contract = delivery("raw");
            contract.filename = filename.to_string();
            contract.object_key = immutable_image_object_key(&contract.sha256, filename);
            assert!(contract.validate("raw", "2026.08", "x86_64-linux").is_err());
        }
    }
}

// ---------------------------------------------------------------------------
// Package metadata
// ---------------------------------------------------------------------------
//
// These pure serde structs and their inherent helpers moved here from the
// former package monolith so the wasm-clean indexer and the Cloudflare Worker
// can deserialize the package metadata that the producer publishes. Native
// readers and producers import these shared types directly.

