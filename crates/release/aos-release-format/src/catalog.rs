//! Canonical signed release catalog (`aos.release.catalog/v1`).
//!
//! A release catalog consolidates one release's complete package metadata,
//! pre-extracted native documentation search index, container release root,
//! and system OS image delivery contracts into a single bounded, deterministic,
//! SSHSIG-signed JSON document published at
//! `releases/<class>/<version>/release-catalog.json`.
//!
//! ```json
//! {
//!   "schema_version": "aos.release.catalog-envelope/v1",
//!   "payload": {
//!     "schema_version": "aos.release.catalog/v1",
//!     "registry": "andyl/main",
//!     "release_id": "release-2026.9.0",
//!     "version": "2026.9.0",
//!     "release_class": "stable",
//!     "registry_commit": "0123456789abcdef...",
//!     "packages": [],
//!     "native_documentation": [],
//!     "system_images": []
//!   },
//!   "payload_sha256": "...",
//!   "signature": "-----BEGIN SSH SIGNATURE-----\n...\n-----END SSH SIGNATURE-----\n"
//! }
//! ```
//!
//! Hub indexers verify the envelope signature against the registry's active
//! trust roster, verify `(registry, version, registry_commit, release_class)`
//! binding to the signed Git release tag, cross-check referenced object digests
//! against committed publication evidence, and bulk-upsert all derived SQL
//! projections in a single fast pass with zero remote `.nar` decompression.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use aos_oci_types::ContainerRelease;
use aos_registry_format::manifest::{
    ImageCompression, ImageDelivery, ImageTarget, NativeArtifactMeta, PackageToml,
    parse_canonical_release_image_object_key,
};
use aos_registry_format::sshsig;
use aos_registry_format::store;
use serde::{Deserialize, Serialize};

use crate::canonical;
use crate::digest::Sha256Digest;
use crate::plan::ReleaseClass;
use crate::tuf::TufRole;

/// Exact payload schema identifier for a release catalog.
pub const RELEASE_CATALOG_V1: &str = "aos.release.catalog/v1";

/// Exact signed envelope schema identifier for a served `release-catalog.json`.
pub const SIGNED_RELEASE_CATALOG_V1: &str = "aos.release.catalog-envelope/v1";

/// Dedicated SSHSIG namespace binding signatures strictly to release catalogs.
pub const RELEASE_CATALOG_SIGNATURE_NAMESPACE: &str = "aos-release-catalog-v1";

/// Hard upper bound on serialized `release-catalog.json` bytes (64 MiB).
pub const MAX_RELEASE_CATALOG_BYTES: usize = 64 * 1024 * 1024;

/// Returns the served surface path for a release's signed catalog document.
#[must_use]
pub fn catalog_path(class: ReleaseClass, version: &str) -> String {
    format!(
        "releases/{}/{version}/release-catalog.json",
        TufRole::for_release(class).as_str()
    )
}

/// Optional snapshot of committed `registry.toml` display and cache metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRegistryMetadataV1 {
    /// Registry display name from `registry.toml`.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional README body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readme: Option<String>,
    /// Optional default browse release version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_release: Option<String>,
}

/// One pre-extracted deterministic search row from a package's native
/// `options.json` documentation document.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSearchDocumentV1 {
    /// Result kind (`package`, `option`, or `operation`).
    pub kind: String,
    /// Stable document-local key.
    pub key: String,
    /// Human-readable title.
    pub title: String,
    /// Bounded plain-text summary.
    pub summary: String,
    /// Normalized deterministic search terms with integer weights.
    pub terms: BTreeMap<String, u16>,
}

/// Pre-extracted native documentation metadata and search index for one
/// `(package, version, platform)` coordinate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogNativeDocumentationV1 {
    /// Package name.
    pub package: String,
    /// Package version.
    pub version: String,
    /// Target platform (for example `x86_64-linux`).
    pub platform: String,
    /// Immutable documentation directory store path.
    pub store_path: String,
    /// Digest of the directory's uncompressed NAR.
    pub nar_hash: String,
    /// Byte length of the directory's uncompressed NAR.
    pub nar_size: u64,
    /// SHA-256 digest of the canonical `options.json` bytes.
    pub document_sha256: String,
    /// Byte length of `options.json`.
    pub document_size: u64,
    /// Whether this documentation document declares at least one native ability
    /// operation (`kind == "operation"`).
    pub has_ability_operations: bool,
    /// Pre-extracted deterministic search rows for SQL ingestion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_documents: Vec<CatalogSearchDocumentV1>,
}

/// Container release root embedded in a release catalog.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogContainerReleaseV1 {
    /// Strict signed container-release document (`containers/v1/index.json`).
    pub document: ContainerRelease,
    /// Lowercase hex SHA-256 of the canonical `containers/v1/index.json` bytes.
    pub catalog_digest: String,
}

/// Content-addressed object reference carried inside a release catalog.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogObjectRefV1 {
    /// Surface-relative object key (or empty when store-backed only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_key: String,
    /// Store path when store-backed (or empty when direct-delivery).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub store_path: String,
    /// Lowercase hex SHA-256 of the object bytes (or empty when store-backed).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Exact byte size of the object (or 0 when store-backed).
    #[serde(default)]
    pub byte_size: u64,
    /// Media type of the object.
    pub media_type: String,
}

/// One downloadable system-image format (`raw`, `qcow2`, `vmdk`, `vhd`, ...).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogImageFormatV1 {
    /// Image format identifier (`raw`, `qcow2`, `vmdk`, `vhd`, ...).
    pub format: String,
    /// Store path of the image derivation output.
    pub store_path: String,
    /// NAR digest of the image derivation output.
    pub nar_hash: String,
    /// NAR size of the image derivation output.
    pub nar_size: u64,
    /// Surface-relative direct-delivery object key (or empty when store-backed).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_key: String,
    /// Lowercase hex SHA-256 of the downloadable bytes (or empty when store-backed).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Exact byte length of the downloadable file (or 0 when store-backed).
    #[serde(default)]
    pub byte_size: u64,
    /// Media type of the downloadable format.
    pub media_type: String,
    /// Canonical download filename.
    pub filename: String,
    /// Transfer compression (`none`, `zstd`, or `xz`).
    pub compression: ImageCompression,
    /// Compatible virtualization/hardware targets.
    pub compatible_targets: Vec<ImageTarget>,
    /// Complete canonical [`ImageDelivery`] contract projected into Hub SQL.
    pub delivery: ImageDelivery,
}

/// One system OS image variant and platform with its metadata document and
/// downloadable formats.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSystemImageV1 {
    /// System variant / sysroot package name (for example `aos-system`).
    pub system_variant: String,
    /// Target Linux platform (for example `x86_64-linux`).
    pub platform: String,
    /// Lowercase hex SHA-256 of the logical uncompressed disk image.
    pub logical_disk_sha256: String,
    /// Reference to the primary `image-info.json` metadata document.
    pub metadata: CatalogObjectRefV1,
    /// Downloadable image formats sorted deterministically by `format`.
    pub formats: Vec<CatalogImageFormatV1>,
}

/// Complete unsigned release catalog payload (`aos.release.catalog/v1`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCatalogV1 {
    /// Exact schema identifier (`aos.release.catalog/v1`).
    pub schema_version: String,
    /// Canonical registry identity (matches `registry.toml` name or Hub slug).
    pub registry: String,
    /// Immutable release identifier (for example `release-2026.9.0`).
    pub release_id: String,
    /// Exact SemVer release version bound to the signed Git release tag.
    pub version: String,
    /// Release maturity class (`edge`, `candidate`, or `stable`).
    pub release_class: ReleaseClass,
    /// Exact lowercase hex Git commit OID targeted by the signed release tag.
    pub registry_commit: String,
    /// Optional default browse release declared by `registry.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_release: Option<String>,
    /// Optional snapshot of committed `registry.toml` metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_metadata: Option<CatalogRegistryMetadataV1>,
    /// Complete canonical package definitions committed by this release,
    /// sorted strictly by `package.name`.
    pub packages: Vec<PackageToml>,
    /// Pre-extracted native documentation metadata and search documents,
    /// sorted strictly by `(package, version, platform)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_documentation: Vec<CatalogNativeDocumentationV1>,
    /// Signed container release sidecar, when this release carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_release: Option<CatalogContainerReleaseV1>,
    /// System OS images published by this release, sorted strictly by
    /// `(system_variant, platform)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_images: Vec<CatalogSystemImageV1>,
}

impl ReleaseCatalogV1 {
    /// Encodes the payload as canonical JSON and enforces
    /// [`MAX_RELEASE_CATALOG_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, canonical serialization fails, or
    /// the encoded document exceeds [`MAX_RELEASE_CATALOG_BYTES`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = canonical::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_RELEASE_CATALOG_BYTES,
            "release catalog payload ({} bytes) exceeds the {} byte limit",
            bytes.len(),
            MAX_RELEASE_CATALOG_BYTES
        );
        Ok(bytes)
    }

    /// Validates all internal structural invariants, canonical ordering,
    /// documentation coverage, container release digest binding, and image
    /// delivery contracts.
    ///
    /// # Errors
    ///
    /// Returns an error on unsupported schema, malformed version or commit OID,
    /// unsorted or duplicate entries, missing or mismatched documentation
    /// bindings, invalid container release metadata, or invalid image delivery
    /// contracts.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == RELEASE_CATALOG_V1,
            "unsupported release catalog schema '{}'",
            self.schema_version
        );
        ensure!(
            !self.registry.trim().is_empty(),
            "release catalog registry identity is empty"
        );
        ensure!(
            !self.release_id.trim().is_empty(),
            "release catalog release_id is empty"
        );
        semver::Version::parse(&self.version)
            .with_context(|| format!("invalid release catalog version '{}'", self.version))?;
        ensure!(
            is_lowercase_git_oid(&self.registry_commit),
            "release catalog registry_commit must be a 40- or 64-character lowercase hex Git OID"
        );
        if let Some(default_release) = self.default_release.as_deref() {
            semver::Version::parse(default_release)
                .context("invalid release catalog default_release")?;
        }

        // Verify strictly increasing package ordering and collect expected
        // documentation locators declared in packages.
        let mut prior_package: Option<&str> = None;
        let mut expected_docs: BTreeMap<(&str, &str, &str), &NativeArtifactMeta> = BTreeMap::new();
        for package in &self.packages {
            ensure!(
                !package.package.name.is_empty(),
                "release catalog contains an unnamed package"
            );
            ensure!(
                prior_package.is_none_or(|prior| prior < package.package.name.as_str()),
                "release catalog packages must be strictly sorted by package name"
            );
            prior_package = Some(package.package.name.as_str());
            for version in &package.versions {
                for (platform, entry) in &version.platforms {
                    if let Some(artifact) = &entry.module_documentation {
                        artifact.validate().with_context(|| {
                            format!(
                                "invalid module_documentation metadata for {}@{} ({platform})",
                                package.package.name, version.version
                            )
                        })?;
                        let key = (
                            package.package.name.as_str(),
                            version.version.as_str(),
                            platform.as_str(),
                        );
                        ensure!(
                            expected_docs.insert(key, artifact).is_none(),
                            "release catalog repeats package documentation coordinate {}@{} ({platform})",
                            package.package.name,
                            version.version
                        );
                    }
                }
            }
        }

        // Verify native_documentation matches the exact declared package
        // documentation locators 1:1 in strictly sorted order.
        let mut prior_doc: Option<(&str, &str, &str)> = None;
        for doc in &self.native_documentation {
            let key = (
                doc.package.as_str(),
                doc.version.as_str(),
                doc.platform.as_str(),
            );
            ensure!(
                prior_doc.is_none_or(|prior| prior < key),
                "release catalog native_documentation entries must be strictly sorted"
            );
            prior_doc = Some(key);
            let declared = expected_docs.remove(&key).with_context(|| {
                format!(
                    "release catalog native_documentation entry {}@{} ({}) has no matching package locator",
                    doc.package, doc.version, doc.platform
                )
            })?;
            ensure!(
                doc.store_path == declared.store_path
                    && doc.nar_hash == declared.nar_hash
                    && doc.nar_size == declared.nar_size
                    && doc.document_sha256 == declared.document_sha256
                    && doc.document_size == declared.document_size,
                "release catalog native_documentation entry {}@{} ({}) disagrees with its signed package locator",
                doc.package,
                doc.version,
                doc.platform
            );
            let has_ops = doc
                .search_documents
                .iter()
                .any(|row| row.kind == "operation");
            ensure!(
                doc.has_ability_operations == has_ops,
                "release catalog native_documentation ability flag disagrees with search_documents"
            );
        }
        ensure!(
            expected_docs.is_empty(),
            "release catalog omits {} pre-extracted native_documentation entries",
            expected_docs.len()
        );

        // Verify container release sidecar binding when present.
        if let Some(container) = &self.container_release {
            container.document.validate()?;
            ensure!(
                container.document.identity.release == self.version,
                "release catalog container_release identity differs from catalog version"
            );
            let canonical_container = aos_oci_types::to_canonical_json(&container.document)?;
            let expected_digest = Sha256Digest::of_bytes(&canonical_container).hex();
            ensure!(
                container.catalog_digest == expected_digest,
                "release catalog container_release digest does not match canonical JSON"
            );
        }

        // Verify system images ordering, delivery contracts, metadata symmetry,
        // schema v1/v2 vs v3 store-identity invariants, and 1:1 agreement with
        // package-embedded sysroot images.
        let mut prior_image: Option<(&str, &str)> = None;
        let mut seen_non_v3_images: BTreeMap<
            (&str, &str),
            (&str, &CatalogObjectRefV1, Vec<&CatalogImageFormatV1>),
        > = BTreeMap::new();
        let mut seen_image_cells: std::collections::BTreeSet<(&str, &str, &str)> =
            std::collections::BTreeSet::new();
        let expected_class_str = TufRole::for_release(self.release_class).as_str();

        for image in &self.system_images {
            let key = (image.system_variant.as_str(), image.platform.as_str());
            ensure!(
                !image.system_variant.is_empty() && !image.platform.is_empty(),
                "release catalog system_image has an empty variant or platform"
            );
            ensure!(
                prior_image.is_none_or(|prior| prior < key),
                "release catalog system_images must be strictly sorted by (system_variant, platform)"
            );
            prior_image = Some(key);
            ensure!(
                is_lowercase_sha256_hex(&image.logical_disk_sha256),
                "release catalog system_image logical_disk_sha256 must be lowercase 64-hex SHA-256"
            );
            ensure!(
                !image.formats.is_empty(),
                "release catalog system_image {} ({}) must list at least one format",
                image.system_variant,
                image.platform
            );
            let mut prior_format: Option<&str> = None;
            let mut non_v3_formats = Vec::new();
            for format in &image.formats {
                ensure!(
                    prior_format.is_none_or(|prior| prior < format.format.as_str()),
                    "release catalog system_image formats must be strictly sorted"
                );
                prior_format = Some(format.format.as_str());
                ensure!(
                    seen_image_cells.insert((
                        image.system_variant.as_str(),
                        image.platform.as_str(),
                        format.format.as_str(),
                    )),
                    "release catalog repeats system image cell {}/{}/{}",
                    image.system_variant,
                    image.platform,
                    format.format
                );
                format
                    .delivery
                    .validate(&format.format, &self.version, &image.platform)
                    .with_context(|| {
                        format!(
                            "invalid delivery contract for image {} ({}/{})",
                            image.system_variant, image.platform, format.format
                        )
                    })?;
                ensure!(
                    format.delivery.logical_disk_sha256 == image.logical_disk_sha256
                        && format.object_key == format.delivery.object_key
                        && format.sha256 == format.delivery.sha256
                        && format.byte_size == format.delivery.byte_size
                        && format.media_type == format.delivery.media_type
                        && format.filename == format.delivery.filename
                        && format.compression == format.delivery.compression
                        && format.compatible_targets == format.delivery.compatible_targets,
                    "release catalog image format {} ({}) disagrees with its delivery contract",
                    image.system_variant,
                    format.format
                );
                let doc = &format.delivery.artifact_contract.document;
                let format_metadata = CatalogObjectRefV1 {
                    object_key: doc.object_key.clone(),
                    store_path: doc.store_path.clone(),
                    sha256: doc.sha256.clone(),
                    byte_size: doc.byte_size,
                    media_type: doc.media_type.clone(),
                };
                ensure!(
                    image.metadata == format_metadata,
                    "release catalog system_image {} ({}/{}) metadata disagrees with delivery contract document",
                    image.system_variant,
                    image.platform,
                    format.format
                );

                if format.delivery.is_release_surface_direct() {
                    ensure!(
                        format.store_path.is_empty()
                            && format.nar_hash.is_empty()
                            && format.nar_size == 0,
                        "release catalog schema v3 image {} ({}/{}) must not declare store NAR metadata",
                        image.system_variant,
                        image.platform,
                        format.format
                    );
                    let parsed = parse_canonical_release_image_object_key(&format.object_key)
                        .with_context(|| {
                            format!(
                                "validating canonical release image key for {} ({}/{})",
                                image.system_variant, image.platform, format.format
                            )
                        })?;
                    ensure!(
                        parsed.release_class == expected_class_str
                            && parsed.release == self.version
                            && parsed.variant == image.system_variant
                            && parsed.platform == image.platform
                            && parsed.artifact == format.format,
                        "release catalog schema v3 image key '{}' disagrees with catalog release identity",
                        format.object_key
                    );
                } else {
                    store::store_path_hash(&format.store_path).with_context(|| {
                        format!(
                            "validating store_path for image {} ({}/{})",
                            image.system_variant, image.platform, format.format
                        )
                    })?;
                    ensure!(
                        format.nar_size > 0,
                        "release catalog image {} ({}/{}) nar_size must be non-zero",
                        image.system_variant,
                        image.platform,
                        format.format
                    );
                    store::NarBytes::from_hash(&format.nar_hash, format.nar_size).with_context(
                        || {
                            format!(
                                "validating nar_hash for image {} ({}/{})",
                                image.system_variant, image.platform, format.format
                            )
                        },
                    )?;
                    non_v3_formats.push(format);
                }
            }
            if !non_v3_formats.is_empty() {
                seen_non_v3_images.insert(
                    key,
                    (
                        image.logical_disk_sha256.as_str(),
                        &image.metadata,
                        non_v3_formats,
                    ),
                );
            }
        }

        // Cross-check non-v3 package-embedded sysroot images against
        // `self.system_images` 1:1 so neither side can omit or alter an image.
        let mut expected_pkg_images: BTreeMap<
            (&str, &str),
            (String, CatalogObjectRefV1, Vec<CatalogImageFormatV1>),
        > = BTreeMap::new();
        for package in self
            .packages
            .iter()
            .filter(|package| package.package.sysroot)
        {
            for version in &package.versions {
                if version.version != self.version {
                    continue;
                }
                for (platform, entry) in &version.platforms {
                    for image in &entry.images {
                        if image.delivery.is_store_only() {
                            continue;
                        }
                        image.validate_delivery(&version.version, platform)?;
                        let key = (package.package.name.as_str(), platform.as_str());
                        let doc = &image.delivery.artifact_contract.document;
                        let metadata_ref = CatalogObjectRefV1 {
                            object_key: doc.object_key.clone(),
                            store_path: doc.store_path.clone(),
                            sha256: doc.sha256.clone(),
                            byte_size: doc.byte_size,
                            media_type: doc.media_type.clone(),
                        };
                        let format_entry = CatalogImageFormatV1 {
                            format: image.format.clone(),
                            store_path: image.store_path.clone(),
                            nar_hash: image.nar_hash.clone(),
                            nar_size: image.nar_size,
                            object_key: image.delivery.object_key.clone(),
                            sha256: image.delivery.sha256.clone(),
                            byte_size: image.delivery.byte_size,
                            media_type: image.delivery.media_type.clone(),
                            filename: image.delivery.filename.clone(),
                            compression: image.delivery.compression,
                            compatible_targets: image.delivery.compatible_targets.clone(),
                            delivery: image.delivery.clone(),
                        };
                        match expected_pkg_images.entry(key) {
                            std::collections::btree_map::Entry::Vacant(slot) => {
                                slot.insert((
                                    image.delivery.logical_disk_sha256.clone(),
                                    metadata_ref,
                                    vec![format_entry],
                                ));
                            }
                            std::collections::btree_map::Entry::Occupied(mut slot) => {
                                ensure!(
                                    slot.get().0 == image.delivery.logical_disk_sha256
                                        && slot.get().1 == metadata_ref,
                                    "package {} ({platform}) image formats disagree on logical_disk_sha256 or metadata",
                                    package.package.name
                                );
                                slot.get_mut().2.push(format_entry);
                            }
                        }
                    }
                }
            }
        }
        ensure!(
            seen_non_v3_images.len() == expected_pkg_images.len(),
            "release catalog system_images count ({}) disagrees with package sysroot images ({})",
            seen_non_v3_images.len(),
            expected_pkg_images.len()
        );
        for (key, (expected_disk, expected_meta, mut expected_formats)) in expected_pkg_images {
            let (actual_disk, actual_meta, actual_formats) =
                seen_non_v3_images.remove(&key).with_context(|| {
                    format!(
                        "release catalog omits package sysroot image {} ({})",
                        key.0, key.1
                    )
                })?;
            expected_formats.sort_by(|left, right| left.format.cmp(&right.format));
            let actual_owned: Vec<&CatalogImageFormatV1> = actual_formats;
            let expected_refs: Vec<&CatalogImageFormatV1> = expected_formats.iter().collect();
            ensure!(
                actual_disk == expected_disk
                    && actual_meta == &expected_meta
                    && actual_owned == expected_refs,
                "release catalog system_image {} ({}) disagrees with package image delivery metadata",
                key.0,
                key.1
            );
        }

        Ok(())
    }
}

/// Signed canonical envelope stored at `releases/<class>/<version>/release-catalog.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseCatalogV1 {
    /// Exact envelope schema (`aos.release.catalog-envelope/v1`).
    pub schema_version: String,
    /// Canonical release catalog payload.
    pub payload: ReleaseCatalogV1,
    /// Lowercase 64-hex SHA-256 of canonical JSON bytes of `payload`.
    pub payload_sha256: String,
    /// Armored SSHSIG Ed25519 signature over canonical `payload` bytes under
    /// [`RELEASE_CATALOG_SIGNATURE_NAMESPACE`].
    pub signature: String,
}

impl SignedReleaseCatalogV1 {
    /// Signs `payload` locally with an Ed25519 signing key under
    /// [`RELEASE_CATALOG_SIGNATURE_NAMESPACE`].
    ///
    /// # Errors
    ///
    /// Returns an error if `payload` fails validation or exceeds
    /// [`MAX_RELEASE_CATALOG_BYTES`].
    pub fn sign_with_key(
        payload: ReleaseCatalogV1,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<Self> {
        let payload_bytes = payload.canonical_bytes()?;
        let signature = sshsig::sign_armored_namespace(
            &payload_bytes,
            signing_key,
            RELEASE_CATALOG_SIGNATURE_NAMESPACE,
        );
        Self::from_signature(payload, signature)
    }

    /// Wraps `payload` with an externally produced SSHSIG armored signature.
    ///
    /// # Errors
    ///
    /// Returns an error if `payload` fails validation, the signature is empty,
    /// or the resulting envelope exceeds [`MAX_RELEASE_CATALOG_BYTES`].
    pub fn from_signature(payload: ReleaseCatalogV1, signature: String) -> Result<Self> {
        ensure!(
            !signature.trim().is_empty(),
            "release catalog signature is empty"
        );
        let payload_bytes = payload.canonical_bytes()?;
        let payload_sha256 = Sha256Digest::of_bytes(&payload_bytes).hex();
        let envelope = Self {
            schema_version: SIGNED_RELEASE_CATALOG_V1.to_owned(),
            payload,
            payload_sha256,
            signature,
        };
        let encoded = canonical::to_vec(&envelope)?;
        ensure!(
            encoded.len() <= MAX_RELEASE_CATALOG_BYTES,
            "signed release catalog envelope ({} bytes) exceeds the {} byte limit",
            encoded.len(),
            MAX_RELEASE_CATALOG_BYTES
        );
        Ok(envelope)
    }

    /// Encodes the signed envelope as canonical JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails or exceeds
    /// [`MAX_RELEASE_CATALOG_BYTES`].
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let bytes = canonical::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_RELEASE_CATALOG_BYTES,
            "signed release catalog envelope ({} bytes) exceeds the {} byte limit",
            bytes.len(),
            MAX_RELEASE_CATALOG_BYTES
        );
        Ok(bytes)
    }

    /// Parses, validates, and cryptographically verifies a served
    /// `release-catalog.json` against `trusted_keys` and exact release-tag
    /// bindings, returning the verified envelope and signer key blob.
    ///
    /// # Errors
    ///
    /// Returns an error if the document exceeds [`MAX_RELEASE_CATALOG_BYTES`],
    /// is non-canonical or malformed JSON, has an unknown schema, fails
    /// internal validation, has a mismatched `payload_sha256`, fails Ed25519
    /// SSHSIG verification under [`RELEASE_CATALOG_SIGNATURE_NAMESPACE`], or
    /// disagrees with the expected `(registry, version, commit, class)` binding.
    pub fn parse_and_verify(
        bytes: &[u8],
        expected_registries: &[&str],
        expected_version: &str,
        expected_commit: &str,
        expected_class: Option<ReleaseClass>,
        trusted_keys: &[String],
    ) -> Result<(Self, String)> {
        ensure!(
            bytes.len() <= MAX_RELEASE_CATALOG_BYTES,
            "signed release catalog ({} bytes) exceeds the {} byte limit",
            bytes.len(),
            MAX_RELEASE_CATALOG_BYTES
        );
        ensure!(
            !trusted_keys.is_empty(),
            "release catalog verification requires at least one trusted Ed25519 key"
        );
        ensure!(
            !expected_registries.is_empty(),
            "release catalog verification requires at least one expected registry identity"
        );
        canonical::require_canonical(bytes, "signed release catalog")?;
        let envelope: Self = canonical::from_slice(bytes, "signed release catalog")?;
        ensure!(
            envelope.schema_version == SIGNED_RELEASE_CATALOG_V1,
            "unsupported signed release catalog envelope schema '{}'",
            envelope.schema_version
        );
        envelope.payload.validate()?;
        ensure!(
            envelope.to_canonical_bytes()? == bytes,
            "signed release catalog envelope is not in canonical JSON form"
        );

        let payload_bytes = envelope.payload.canonical_bytes()?;
        let computed_sha256 = Sha256Digest::of_bytes(&payload_bytes).hex();
        ensure!(
            envelope.payload_sha256 == computed_sha256,
            "signed release catalog payload_sha256 does not match canonical payload"
        );

        let signer = sshsig::verify_armored_namespace(
            &envelope.signature,
            &payload_bytes,
            trusted_keys,
            RELEASE_CATALOG_SIGNATURE_NAMESPACE,
        )
        .context("verifying signed release catalog Ed25519 SSHSIG")?;

        ensure!(
            envelope.payload.version == expected_version,
            "signed release catalog version '{}' does not match release tag '{}'",
            envelope.payload.version,
            expected_version
        );
        ensure!(
            envelope.payload.registry_commit == expected_commit,
            "signed release catalog commit '{}' does not match release tag commit '{}'",
            envelope.payload.registry_commit,
            expected_commit
        );
        ensure!(
            expected_registries
                .iter()
                .any(|candidate| *candidate == envelope.payload.registry),
            "signed release catalog registry '{}' does not match expected registry",
            envelope.payload.registry
        );
        if let Some(class) = expected_class {
            ensure!(
                TufRole::for_release(envelope.payload.release_class) == TufRole::for_release(class),
                "signed release catalog class '{:?}' does not match served path class '{:?}'",
                envelope.payload.release_class,
                class
            );
        }

        Ok((envelope, signer))
    }
}

fn is_lowercase_git_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn sample_package_with_doc() -> (PackageToml, CatalogNativeDocumentationV1) {
        let store_hash = "1".repeat(32);
        let nar_sha = "a".repeat(64);
        let doc_sha = "b".repeat(64);
        let pkg: PackageToml = aos_registry_format::manifest::parse_package_file(&format!(
            r#"
[package]
name = "sample"
description = "Sample package"
license = "MIT"
maintainer = "test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/{store_hash}-sample"
nar_hash = "sha256:{nar_sha}"
nar_size = 100
closure_size = 100
source_drv = ""
source_nar_hash = ""
requires-features = ["native-package-modules-v1"]

[versions.platforms.x86_64-linux.references]
requires-features = ["native-package-modules-v1"]
hashes = []

[versions.platforms.x86_64-linux.deployment]
store_path = "/nix/store/{store_hash}-sample-docs"
nar_hash = "sha256:{nar_sha}"
nar_size = 64
references = []
document_sha256 = "sha256:{doc_sha}"
document_size = 32

[versions.platforms.x86_64-linux.module_documentation]
store_path = "/nix/store/{store_hash}-sample-docs"
nar_hash = "sha256:{nar_sha}"
nar_size = 64
references = []
document_sha256 = "sha256:{doc_sha}"
document_size = 32
"#
        ))
        .unwrap();
        let doc = CatalogNativeDocumentationV1 {
            package: "sample".into(),
            version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            store_path: format!("/nix/store/{store_hash}-sample-docs"),
            nar_hash: format!("sha256:{nar_sha}"),
            nar_size: 64,
            document_sha256: format!("sha256:{doc_sha}"),
            document_size: 32,
            has_ability_operations: true,
            search_documents: vec![CatalogSearchDocumentV1 {
                kind: "operation".into(),
                key: "sample.restart".into(),
                title: "Restart sample".into(),
                summary: "Restarts the sample service".into(),
                terms: BTreeMap::from([("restart".into(), 10)]),
            }],
        };
        (pkg, doc)
    }

    #[test]
    fn signed_release_catalog_verifies_bindings_and_rejects_tampering() {
        let key = SigningKey::from_bytes(&[73; 32]);
        let wrong_key = SigningKey::from_bytes(&[74; 32]);
        let trusted = vec![sshsig::trusted_key_line("release", &key.verifying_key())];
        let commit = "c".repeat(64);
        let (pkg, doc) = sample_package_with_doc();

        let catalog = ReleaseCatalogV1 {
            schema_version: RELEASE_CATALOG_V1.into(),
            registry: "andyl/main".into(),
            release_id: "release-2026.9.0".into(),
            version: "2026.9.0".into(),
            release_class: ReleaseClass::Stable,
            registry_commit: commit.clone(),
            default_release: None,
            registry_metadata: Some(CatalogRegistryMetadataV1 {
                name: "andyl/main".into(),
                description: Some("Main catalog".into()),
                readme: None,
                default_release: None,
            }),
            packages: vec![pkg],
            native_documentation: vec![doc],
            container_release: None,
            system_images: Vec::new(),
        };

        let signed = SignedReleaseCatalogV1::sign_with_key(catalog.clone(), &key).unwrap();
        let bytes = signed.to_canonical_bytes().unwrap();

        let (verified, signer) = SignedReleaseCatalogV1::parse_and_verify(
            &bytes,
            &["andyl/main"],
            "2026.9.0",
            &commit,
            Some(ReleaseClass::Stable),
            &trusted,
        )
        .unwrap();
        assert_eq!(
            verified.payload.canonical_bytes().unwrap(),
            catalog.canonical_bytes().unwrap()
        );
        assert!(!signer.is_empty());

        // Wrong commit, version, registry, or class must fail closed.
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &bytes,
                &["andyl/main"],
                "2026.9.1",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &bytes,
                &["andyl/main"],
                "2026.9.0",
                &"d".repeat(64),
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &bytes,
                &["other/registry"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &bytes,
                &["andyl/main"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Edge),
                &trusted,
            )
            .is_err()
        );

        // Untrusted signer key must fail closed.
        let wrong_signed = SignedReleaseCatalogV1::sign_with_key(catalog.clone(), &wrong_key)
            .unwrap()
            .to_canonical_bytes()
            .unwrap();
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &wrong_signed,
                &["andyl/main"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );

        // Tampered payload bytes with original signature must fail closed.
        let mut tampered = signed.clone();
        tampered.payload.registry_metadata = None;
        let tampered_bytes = canonical::to_vec(&tampered).unwrap();
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &tampered_bytes,
                &["andyl/main"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );

        // Omitting a declared package's pre-extracted documentation fails validation.
        let mut incomplete = catalog.clone();
        incomplete.native_documentation.clear();
        assert!(incomplete.validate().is_err());

        // Empty `expected_registries` must fail closed.
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &bytes,
                &[],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );

        // Pretty-printed / non-canonical JSON must fail closed.
        let pretty = serde_json::to_vec_pretty(&signed).unwrap();
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &pretty,
                &["andyl/main"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );

        // Explicit default empty fields (`"system_images":[]`) that canonical
        // encoding omits must fail closed even if key-sorted and compact.
        let mut raw_value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        raw_value["payload"]["system_images"] = serde_json::json!([]);
        let with_default_field = canonical::to_vec(&raw_value).unwrap();
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &with_default_field,
                &["andyl/main"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );

        // Oversized (> MAX_RELEASE_CATALOG_BYTES) input must fail closed.
        let oversized = vec![b' '; MAX_RELEASE_CATALOG_BYTES + 1];
        assert!(
            SignedReleaseCatalogV1::parse_and_verify(
                &oversized,
                &["andyl/main"],
                "2026.9.0",
                &commit,
                Some(ReleaseClass::Stable),
                &trusted,
            )
            .is_err()
        );

        // Schema v3 canonical release-surface image validates cleanly, while a
        // wrong class or non-empty store_path fails closed.
        let disk_sha = "e".repeat(64);
        let meta_sha = "f".repeat(64);
        let meta_key = "releases/stable/2026.9.0/images/server/x86_64-linux/metadata".to_owned();
        let disk_key = "releases/stable/2026.9.0/images/server/x86_64-linux/qcow2".to_owned();
        let v3_delivery = ImageDelivery {
            schema_version: 3,
            release: "2026.9.0".into(),
            platform: "x86_64-linux".into(),
            architecture: "x86_64".into(),
            logical_image_id: disk_sha.clone(),
            logical_disk_sha256: disk_sha.clone(),
            filename: "aos-server.qcow2".into(),
            object_key: disk_key.clone(),
            media_type: "application/vnd.aos.disk-image.qcow2".into(),
            compression: ImageCompression::None,
            byte_size: 4096,
            sha256: disk_sha.clone(),
            compatible_targets: vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
            artifact_contract: aos_registry_format::manifest::ImageArtifactContractReference {
                schema: "aos.image.metadata/v2".into(),
                document: aos_registry_format::manifest::ImageArtifactContractDocumentReference {
                    filename: "image-info.json".into(),
                    object_key: meta_key.clone(),
                    store_path: String::new(),
                    nar_hash: String::new(),
                    nar_size: 0,
                    media_type: "application/vnd.aos.image-info+json".into(),
                    byte_size: 256,
                    sha256: meta_sha.clone(),
                },
                artifacts: None,
            },
        };
        let mut with_v3 = catalog;
        with_v3.system_images = vec![CatalogSystemImageV1 {
            system_variant: "server".into(),
            platform: "x86_64-linux".into(),
            logical_disk_sha256: disk_sha.clone(),
            metadata: CatalogObjectRefV1 {
                object_key: meta_key,
                store_path: String::new(),
                sha256: meta_sha,
                byte_size: 256,
                media_type: "application/vnd.aos.image-info+json".into(),
            },
            formats: vec![CatalogImageFormatV1 {
                format: "qcow2".into(),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                object_key: disk_key,
                sha256: disk_sha,
                byte_size: 4096,
                media_type: "application/vnd.aos.disk-image.qcow2".into(),
                filename: "aos-server.qcow2".into(),
                compression: ImageCompression::None,
                compatible_targets: vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
                delivery: v3_delivery,
            }],
        }];
        with_v3.validate().unwrap();

        let mut bad_v3_store = with_v3.clone();
        bad_v3_store.system_images[0].formats[0].store_path =
            format!("/nix/store/{}-server", "1".repeat(32));
        assert!(bad_v3_store.validate().is_err());

        let mut bad_v3_meta = with_v3;
        bad_v3_meta.system_images[0].metadata.byte_size = 999;
        assert!(bad_v3_meta.validate().is_err());
    }

    #[test]
    fn release_catalog_size_limit_admits_above_8mib_and_reports_oversized_length() {
        assert_eq!(MAX_RELEASE_CATALOG_BYTES, 64 * 1024 * 1024);

        let key = SigningKey::from_bytes(&[75; 32]);
        let trusted = vec![sshsig::trusted_key_line("release", &key.verifying_key())];
        let commit = "e".repeat(64);
        let (pkg, doc) = sample_package_with_doc();

        // A ~9 MiB catalog exceeds the historical 8 MiB ceiling and must
        // encode, sign, and verify cleanly under the 64 MiB limit.
        let large_catalog = ReleaseCatalogV1 {
            schema_version: RELEASE_CATALOG_V1.into(),
            registry: "andyl/main".into(),
            release_id: "release-2026.9.0".into(),
            version: "2026.9.0".into(),
            release_class: ReleaseClass::Stable,
            registry_commit: commit.clone(),
            default_release: None,
            registry_metadata: Some(CatalogRegistryMetadataV1 {
                name: "andyl/main".into(),
                description: Some("Large full-tree catalog".into()),
                readme: Some("x".repeat(9 * 1024 * 1024)),
                default_release: None,
            }),
            packages: vec![pkg],
            native_documentation: vec![doc],
            container_release: None,
            system_images: Vec::new(),
        };

        let signed = SignedReleaseCatalogV1::sign_with_key(large_catalog.clone(), &key).unwrap();
        let bytes = signed.to_canonical_bytes().unwrap();
        assert!(bytes.len() > 8 * 1024 * 1024);
        assert!(bytes.len() <= MAX_RELEASE_CATALOG_BYTES);

        let (verified, _) = SignedReleaseCatalogV1::parse_and_verify(
            &bytes,
            &["andyl/main"],
            "2026.9.0",
            &commit,
            Some(ReleaseClass::Stable),
            &trusted,
        )
        .unwrap();
        assert_eq!(verified.payload.version, "2026.9.0");

        // Oversized input (> MAX_RELEASE_CATALOG_BYTES) must fail closed and
        // include both the observed byte length and the active limit.
        let oversized_len = MAX_RELEASE_CATALOG_BYTES + 1;
        let oversized_raw = vec![b' '; oversized_len];
        let parse_err = SignedReleaseCatalogV1::parse_and_verify(
            &oversized_raw,
            &["andyl/main"],
            "2026.9.0",
            &commit,
            Some(ReleaseClass::Stable),
            &trusted,
        )
        .unwrap_err()
        .to_string();
        assert!(parse_err.contains(&format!("{oversized_len} bytes")));
        assert!(parse_err.contains(&format!("{MAX_RELEASE_CATALOG_BYTES} byte limit")));

        // An oversized payload also reports its encoded byte length on
        // `canonical_bytes()`.
        let mut oversized_catalog = large_catalog;
        oversized_catalog.registry_metadata.as_mut().unwrap().readme =
            Some("y".repeat(MAX_RELEASE_CATALOG_BYTES));
        let encode_err = oversized_catalog.canonical_bytes().unwrap_err().to_string();
        assert!(encode_err.contains("release catalog payload ("));
        assert!(encode_err.contains(&format!("{MAX_RELEASE_CATALOG_BYTES} byte limit")));
    }
}
