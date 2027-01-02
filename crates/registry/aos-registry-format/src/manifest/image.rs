//! Image delivery metadata, artifact contract references, and immutable object-key codecs.

use super::*;
use anyhow::Context as _;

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
        anyhow::ensure!(
            !delivery.is_release_surface_direct(),
            "package manifest image entry cannot use release-surface direct schema v3"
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
    /// Exact useful filename assigned when the restored store output is copied
    /// or downloaded directly from a release surface.
    pub filename: String,
    /// Immutable object key for direct disk bytes (`images/sha256/...` for
    /// schema v1, `releases/<class>/<version>/images/<variant>/<platform>/<format>`
    /// for schema v3).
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

    /// Returns whether the artifact uses canonical release-surface direct delivery.
    #[must_use]
    pub fn is_release_surface_direct(&self) -> bool {
        self.schema_version == 3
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
            matches!(self.schema_version, 1 | 2 | 3),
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
        match self.schema_version {
            1 => {
                ensure!(
                    self.object_key == immutable_image_object_key(&self.sha256, &self.filename),
                    "image object key is not the canonical content-addressed key"
                );
            }
            2 => {
                ensure!(
                    self.object_key.is_empty(),
                    "store-backed image must not declare a direct object key"
                );
            }
            3 => {
                let parsed = parse_canonical_release_image_object_key(&self.object_key)
                    .context("validating canonical release image object key")?;
                ensure!(
                    parsed.release == release,
                    "canonical release image object key release does not match containing version"
                );
                ensure!(
                    parsed.platform == platform,
                    "canonical release image object key platform does not match containing platform"
                );
                ensure!(
                    parsed.artifact == format,
                    "canonical release image object key format does not match image format"
                );
            }
            _ => bail!("unsupported image delivery schema"),
        }
        let spec = direct_image_format_spec(format)
            .ok_or_else(|| anyhow::anyhow!("unsupported direct image format '{format}'"))?;
        ensure!(
            self.compression == spec.compression,
            "image compression does not match format '{format}'"
        );
        ensure!(
            spec.extensions
                .iter()
                .any(|extension| self.filename.ends_with(&format!(".{extension}"))),
            "image filename extension does not match format"
        );
        ensure!(
            self.media_type == spec.media_type,
            "image media type does not match format"
        );
        ensure!(
            self.compatible_targets.as_slice() == spec.compatible_targets,
            "image compatible targets do not match format"
        );
        self.artifact_contract
            .validate(self.schema_version, &self.sha256, &self.object_key)?;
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

    fn validate(
        &self,
        delivery_schema: u32,
        image_sha256: &str,
        disk_object_key: &str,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.schema.is_empty()
                && self.schema.len() <= 128
                && self.schema.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/')
                }),
            "image artifact contract schema is not a bounded portable identifier"
        );
        self.document
            .validate(delivery_schema, image_sha256, disk_object_key)?;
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
    /// XZ (LZMA2) compression of the complete named disk encoding.
    Xz,
}

/// Canonical delivery contract invariants for one direct disk-image format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectImageFormatSpec {
    /// Allowed portable filename suffixes without the leading dot.
    pub extensions: &'static [&'static str],
    /// Exact HTTP and catalog media type for the encoded disk bytes.
    pub media_type: &'static str,
    /// Required outer delivery compression for this format.
    pub compression: ImageCompression,
    /// Compatible end-user execution or installation targets.
    pub compatible_targets: &'static [ImageTarget],
}

/// Returns the canonical delivery contract invariants for a direct image format.
#[must_use]
pub fn direct_image_format_spec(format: &str) -> Option<DirectImageFormatSpec> {
    const BARE_METAL: &[ImageTarget] = &[ImageTarget::BareMetal];
    const QEMU_OPENSTACK: &[ImageTarget] = &[ImageTarget::QemuKvm, ImageTarget::Openstack];
    const VMWARE: &[ImageTarget] = &[ImageTarget::Vmware];
    const HYPER_V: &[ImageTarget] = &[ImageTarget::HyperV];

    match format {
        "raw" => Some(DirectImageFormatSpec {
            extensions: &["img.zst", "raw.zst"],
            media_type: "application/vnd.aos.disk-image.raw+zstd",
            compression: ImageCompression::Zstd,
            compatible_targets: BARE_METAL,
        }),
        "raw-xz" => Some(DirectImageFormatSpec {
            extensions: &["img.xz", "raw.xz"],
            media_type: "application/vnd.aos.disk-image.raw+xz",
            compression: ImageCompression::Xz,
            compatible_targets: BARE_METAL,
        }),
        "qcow2" => Some(DirectImageFormatSpec {
            extensions: &["qcow2"],
            media_type: "application/vnd.aos.disk-image.qcow2",
            compression: ImageCompression::None,
            compatible_targets: QEMU_OPENSTACK,
        }),
        "qcow2-xz" => Some(DirectImageFormatSpec {
            extensions: &["qcow2.xz"],
            media_type: "application/vnd.aos.disk-image.qcow2+xz",
            compression: ImageCompression::Xz,
            compatible_targets: QEMU_OPENSTACK,
        }),
        "vmdk" => Some(DirectImageFormatSpec {
            extensions: &["vmdk"],
            media_type: "application/x-vmdk",
            compression: ImageCompression::None,
            compatible_targets: VMWARE,
        }),
        "vmdk-xz" => Some(DirectImageFormatSpec {
            extensions: &["vmdk.xz"],
            media_type: "application/vnd.aos.disk-image.vmdk+xz",
            compression: ImageCompression::Xz,
            compatible_targets: VMWARE,
        }),
        "vhd" => Some(DirectImageFormatSpec {
            extensions: &["vhd"],
            media_type: "application/vnd.aos.disk-image.vhd",
            compression: ImageCompression::None,
            compatible_targets: HYPER_V,
        }),
        "vhd-xz" => Some(DirectImageFormatSpec {
            extensions: &["vhd.xz"],
            media_type: "application/vnd.aos.disk-image.vhd+xz",
            compression: ImageCompression::Xz,
            compatible_targets: HYPER_V,
        }),
        _ => None,
    }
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
    /// Immutable object key for direct metadata bytes (`images/sha256/...` for
    /// schema v1, `releases/<class>/<version>/images/<variant>/<platform>/metadata`
    /// for schema v3).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_key: String,
    /// Canonical Nix store path containing the metadata as one regular file.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub store_path: String,
    /// Signed NAR hash of [`ImageArtifactContractDocumentReference::store_path`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nar_hash: String,
    /// Exact uncompressed NAR size of [`ImageArtifactContractDocumentReference::store_path`].
    #[serde(default, skip_serializing_if = "aos_core::serde_helpers::is_zero_u64")]
    pub nar_size: u64,
    /// Media type of the metadata document.
    pub media_type: String,
    /// Exact metadata byte length.
    pub byte_size: u64,
    /// Lowercase hexadecimal SHA-256 of the metadata bytes.
    pub sha256: String,
}

impl ImageArtifactContractDocumentReference {
    fn validate(
        &self,
        schema_version: u32,
        image_sha256: &str,
        disk_object_key: &str,
    ) -> anyhow::Result<()> {
        use anyhow::{bail, ensure};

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
        match schema_version {
            1 => {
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
            }
            2 => {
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
            3 => {
                let disk = parse_canonical_release_image_object_key(disk_object_key)
                    .context("validating canonical release disk object key")?;
                let document = parse_canonical_release_image_object_key(&self.object_key)
                    .context("validating canonical release metadata object key")?;
                ensure!(
                    document.artifact == "metadata",
                    "canonical release image contract document must address metadata"
                );
                ensure!(
                    document.release_class == disk.release_class
                        && document.release == disk.release
                        && document.variant == disk.variant
                        && document.platform == disk.platform,
                    "canonical release image metadata path does not match disk path"
                );
                ensure!(
                    self.store_path.is_empty() && self.nar_hash.is_empty() && self.nar_size == 0,
                    "direct image artifact contract must not declare store delivery"
                );
            }
            _ => bail!("unsupported image delivery schema"),
        }
        Ok(())
    }
}

/// Parsed components of a canonical release-surface image object key:
/// `releases/<class>/<release>/images/<variant>/<platform>/<artifact>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalReleaseImagePath<'a> {
    /// Delegated TUF release class (`stable`, `candidate`, or `edge`).
    pub release_class: &'a str,
    /// Immutable release version string.
    pub release: &'a str,
    /// System policy variant (for example `server` or `workstation`).
    pub variant: &'a str,
    /// Complete target platform triple (for example `x86_64-linux`).
    pub platform: &'a str,
    /// Artifact leaf (`raw`, `raw-xz`, `qcow2`, `qcow2-xz`, `vmdk`, `vmdk-xz`,
    /// `vhd`, `vhd-xz`, or `metadata`).
    pub artifact: &'a str,
}

/// Returns the canonical release-surface object key for one direct disk encoding.
///
/// # Errors
///
/// Returns an error when any path component violates the canonical release
/// image path contract or names an unsupported format.
pub fn canonical_release_image_object_key(
    release_class: &str,
    release: &str,
    variant: &str,
    platform: &str,
    format: &str,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        direct_image_format_spec(format).is_some(),
        "unsupported direct image format '{format}'"
    );
    let key = format!("releases/{release_class}/{release}/images/{variant}/{platform}/{format}");
    parse_canonical_release_image_object_key(&key)?;
    Ok(key)
}

/// Returns the canonical release-surface object key for one image metadata document.
///
/// # Errors
///
/// Returns an error when any path component violates the canonical release
/// image path contract.
pub fn canonical_release_image_metadata_object_key(
    release_class: &str,
    release: &str,
    variant: &str,
    platform: &str,
) -> anyhow::Result<String> {
    let key = format!("releases/{release_class}/{release}/images/{variant}/{platform}/metadata");
    parse_canonical_release_image_object_key(&key)?;
    Ok(key)
}

/// Parses and validates a canonical release-surface image object key.
///
/// The accepted shape is strictly:
/// `releases/<stable|candidate|edge>/<release>/images/<variant>/<platform>/<format|metadata>`,
/// where `<format>` is one of the supported direct image formats (`raw`,
/// `raw-xz`, `qcow2`, `qcow2-xz`, `vmdk`, `vmdk-xz`, `vhd`, `vhd-xz`).
///
/// # Errors
///
/// Returns an error when the key does not match the exact 7-segment layout,
/// uses an unknown release class or artifact leaf, contains path traversal, or
/// carries non-portable segment characters.
pub fn parse_canonical_release_image_object_key(
    object_key: &str,
) -> anyhow::Result<CanonicalReleaseImagePath<'_>> {
    let parts = object_key.split('/').collect::<Vec<_>>();
    let [
        "releases",
        release_class,
        release,
        "images",
        variant,
        platform,
        artifact,
    ] = parts.as_slice()
    else {
        anyhow::bail!("non-canonical release image object key '{object_key}'");
    };
    anyhow::ensure!(
        matches!(*release_class, "stable" | "candidate" | "edge"),
        "unsupported release class '{release_class}' in release image object key"
    );
    validate_canonical_path_segment(release, "release", true)?;
    validate_canonical_path_segment(variant, "system variant", false)?;
    validate_canonical_path_segment(platform, "platform", false)?;
    anyhow::ensure!(
        platform
            .split_once('-')
            .is_some_and(|(arch, os)| !arch.is_empty() && !os.is_empty()),
        "release image platform '{platform}' must include architecture and OS"
    );
    anyhow::ensure!(
        *artifact == "metadata" || direct_image_format_spec(artifact).is_some(),
        "unsupported release image artifact '{artifact}'"
    );
    Ok(CanonicalReleaseImagePath {
        release_class,
        release,
        variant,
        platform,
        artifact,
    })
}

fn validate_canonical_path_segment(
    segment: &str,
    label: &str,
    allow_plus: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !segment.is_empty() && segment.len() <= 128,
        "release image {label} segment must contain between 1 and 128 ASCII bytes"
    );
    anyhow::ensure!(
        segment.is_ascii()
            && segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && !segment.contains("..")
            && segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b'-')
                    || (allow_plus && byte == b'+')
            }),
        "release image {label} segment '{segment}' is not a portable path component"
    );
    Ok(())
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
        aos_core::digest::is_lower_hex_len(value, 64),
        "{label} SHA-256 must be 64 lowercase hexadecimal characters"
    );
    Ok(())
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
