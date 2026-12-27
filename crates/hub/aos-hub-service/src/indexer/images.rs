//! System image catalog, narinfo, and publication receipt verification.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use aos_hub_db::db::Database;
use aos_registry_format::manifest::{
    ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageCompression,
    ImageDelivery, ImageTarget, canonical_release_image_object_key,
    parse_canonical_release_image_object_key,
};
use futures_util::TryStreamExt as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::fetch::SurfaceFetch;

/// Delegated TUF release classes that may host canonical release-surface images.
const CANONICAL_RELEASE_CLASSES: [&str; 3] = ["stable", "candidate", "edge"];

/// Upper bound on one canonical `aos.image.metadata/v2` document read from the
/// surface during indexing.
const MAX_CANONICAL_IMAGE_METADATA_BYTES: usize = 4 * 1024 * 1024;
#[derive(Debug)]
pub(super) struct VerifiedSystemImageCatalog {
    pub(super) digest: String,
    pub(super) images: Vec<aos_hub_db::db::IndexedSystemImage>,
    pub(super) objects: Vec<aos_hub_db::db::VerifiedRegistryImageObject>,
}

/// Reports whether the current committed publication declares any canonical
/// release-surface image metadata object for `selected_release`.
pub(super) async fn has_canonical_release_image_metadata(
    db: &Database,
    publication: Option<&(String, i64)>,
    selected_release: &str,
) -> Result<bool> {
    if selected_release.len() > 128 {
        return Ok(false);
    }
    let Some((publication_id, _placement_id)) = publication else {
        return Ok(false);
    };
    for class in CANONICAL_RELEASE_CLASSES {
        let prefix = format!("releases/{class}/{selected_release}/images/");
        let objects = db
            .registry_publication_objects_by_prefix(publication_id, &prefix)
            .await?;
        if objects.iter().any(|(key, _, _)| {
            parse_canonical_release_image_object_key(key).is_ok_and(|parsed| {
                parsed.release_class == class
                    && parsed.release == selected_release
                    && parsed.artifact == "metadata"
            })
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Debug, Deserialize)]
struct CanonicalImageMetadata {
    schema_version: String,
    version: String,
    platform: String,
    system_variant: String,
    disk: CanonicalImageDiskMetadata,
    formats: Vec<CanonicalImageArtifactFact>,
}

#[derive(Debug, Deserialize)]
struct CanonicalImageDiskMetadata {
    logical: CanonicalImageArtifactFact,
}

#[derive(Debug, Deserialize)]
struct CanonicalImageArtifactFact {
    id: String,
    path: String,
    size_bytes: u64,
    sha256: String,
}

/// Discovers and fail-closed verifies canonical release-surface system images
/// published under `releases/<class>/<release>/images/<variant>/<platform>/`.
///
/// Only objects declared in the current committed (`ready`) publication and
/// backed by durable placement evidence with matching strong ETags are
/// admitted. Multi-gigabyte disk encodings are never streamed during indexing:
/// only the bounded `metadata` JSON document (`<= 4 MiB`) is fetched and hashed
/// against its committed publication identity, while every disk encoding is
/// verified via [`verify_published_system_image_object`].
pub(super) async fn verify_canonical_release_system_images(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication: &(String, i64),
    registry_identity: &str,
    selected_release: &str,
    scrub_storage: bool,
) -> Result<Option<VerifiedSystemImageCatalog>> {
    let (publication_id, placement_id) = publication;
    let mut published_objects = BTreeMap::<String, (String, i64)>::new();
    let mut metadata_entries = Vec::<(String, String, i64, &'static str, String, String)>::new();
    let mut seen_cells = BTreeSet::<(String, String)>::new();

    for class in CANONICAL_RELEASE_CLASSES {
        let prefix = format!("releases/{class}/{selected_release}/images/");
        for (object_key, expected_hash, expected_size) in db
            .registry_publication_objects_by_prefix(publication_id, &prefix)
            .await?
        {
            if let Ok(parsed) = parse_canonical_release_image_object_key(&object_key)
                && parsed.release_class == class
                && parsed.release == selected_release
                && parsed.artifact == "metadata"
            {
                let variant = parsed.variant.to_owned();
                let platform = parsed.platform.to_owned();
                anyhow::ensure!(
                    seen_cells.insert((variant.clone(), platform.clone())),
                    "canonical release '{selected_release}' declares duplicate image metadata for {variant}/{platform} across release classes"
                );
                metadata_entries.push((
                    object_key.clone(),
                    expected_hash.clone(),
                    expected_size,
                    class,
                    variant,
                    platform,
                ));
            }
            published_objects.insert(object_key, (expected_hash, expected_size));
        }
    }

    if metadata_entries.is_empty() {
        return Ok(None);
    }

    let mut catalog_artifacts = BTreeMap::<String, ExpectedImageObject>::new();
    let mut images = Vec::new();
    let mut verified_objects = Vec::new();

    for (metadata_key, expected_meta_hash, expected_meta_size, class, variant, platform) in
        metadata_entries
    {
        anyhow::ensure!(
            expected_meta_size > 0
                && expected_meta_size <= MAX_CANONICAL_IMAGE_METADATA_BYTES as i64,
            "canonical release image metadata '{metadata_key}' size {expected_meta_size} is outside the 4 MiB bound"
        );
        let verified_meta = verify_published_system_image_object(
            db,
            fetch,
            publication_id,
            *placement_id,
            metadata_key.clone(),
            expected_meta_hash.clone(),
            expected_meta_size,
            scrub_storage,
        )
        .await
        .with_context(|| format!("verifying canonical image metadata '{metadata_key}'"))?;

        let meta_bytes = fetch
            .fetch_bounded(&metadata_key, MAX_CANONICAL_IMAGE_METADATA_BYTES)
            .await?
            .with_context(|| format!("canonical image metadata '{metadata_key}' is unavailable"))?;
        let actual_meta_size = i64::try_from(meta_bytes.len())
            .context("canonical image metadata length exceeds database range")?;
        let actual_meta_hash = hex::encode(Sha256::digest(&meta_bytes));
        anyhow::ensure!(
            actual_meta_size == expected_meta_size && actual_meta_hash == expected_meta_hash,
            "canonical image metadata '{metadata_key}' bytes disagree with committed publication identity"
        );

        let metadata: CanonicalImageMetadata = serde_json::from_slice(&meta_bytes)
            .with_context(|| format!("parsing canonical image metadata '{metadata_key}'"))?;
        anyhow::ensure!(
            matches!(
                metadata.schema_version.as_str(),
                "aos.image.metadata/v2" | "aos.image.metadata/v1"
            ),
            "unsupported canonical image metadata schema '{}'",
            metadata.schema_version
        );
        anyhow::ensure!(
            metadata.version == selected_release,
            "canonical image metadata '{metadata_key}' version '{}' does not match release '{selected_release}'",
            metadata.version
        );
        anyhow::ensure!(
            metadata.platform == platform,
            "canonical image metadata '{metadata_key}' platform '{}' does not match path platform '{platform}'",
            metadata.platform
        );
        let parsed_platform: aos_release_format::platform::Platform =
            metadata.platform.parse().with_context(|| {
                format!("invalid platform in canonical image metadata '{metadata_key}'")
            })?;
        anyhow::ensure!(
            parsed_platform.supports_images(),
            "canonical image metadata '{metadata_key}' targets non-image platform '{platform}'"
        );
        anyhow::ensure!(
            metadata.system_variant == variant,
            "canonical image metadata '{metadata_key}' system_variant '{}' does not match path variant '{variant}'",
            metadata.system_variant
        );
        anyhow::ensure!(
            metadata.disk.logical.id == "logical-disk" && metadata.disk.logical.size_bytes > 0,
            "canonical image metadata '{metadata_key}' lacks a valid logical disk descriptor"
        );
        let logical_disk_sha256 =
            aos_release_format::digest::Sha256Digest::parse(&metadata.disk.logical.sha256)
                .with_context(|| {
                    format!(
                        "canonical image metadata '{metadata_key}' has invalid logical disk SHA-256"
                    )
                })?
                .hex();
        anyhow::ensure!(
            !metadata.formats.is_empty(),
            "canonical image metadata '{metadata_key}' declares no downloadable formats"
        );

        let architecture = platform
            .split_once('-')
            .map(|(arch, _)| arch)
            .filter(|arch| !arch.is_empty())
            .with_context(|| {
                format!("canonical image platform '{platform}' has no architecture")
            })?;
        let meta_byte_size = u64::try_from(expected_meta_size)
            .context("canonical image metadata size cannot be negative")?;

        insert_expected_image_artifact(
            &mut catalog_artifacts,
            &metadata_key,
            ExpectedImageObject {
                sha256: expected_meta_hash.clone(),
                byte_size: expected_meta_size,
                role: ImageObjectRole::ImageInfo,
            },
        )?;
        verified_objects.push(verified_meta);

        let mut seen_formats = BTreeSet::new();
        for format in &metadata.formats {
            let format_id = format.id.as_str();
            anyhow::ensure!(
                seen_formats.insert(format_id),
                "canonical image metadata '{metadata_key}' repeats format '{format_id}'"
            );
            let (media_type, compression, compatible_targets) = match format_id {
                "raw" => (
                    "application/vnd.aos.disk-image.raw+zstd",
                    ImageCompression::Zstd,
                    vec![ImageTarget::BareMetal],
                ),
                "qcow2" => (
                    "application/vnd.aos.disk-image.qcow2",
                    ImageCompression::None,
                    vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
                ),
                "vmdk" => (
                    "application/x-vmdk",
                    ImageCompression::None,
                    vec![ImageTarget::Vmware],
                ),
                "vhd" => (
                    "application/vnd.aos.disk-image.vhd",
                    ImageCompression::None,
                    vec![ImageTarget::HyperV],
                ),
                _ => bail!(
                    "canonical image metadata '{metadata_key}' declares unsupported format '{format_id}'"
                ),
            };
            anyhow::ensure!(
                format.size_bytes > 0,
                "canonical image metadata '{metadata_key}' format '{format_id}' has zero byte size"
            );
            let format_size = i64::try_from(format.size_bytes)
                .context("canonical image format size exceeds database range")?;
            let format_sha256 = aos_release_format::digest::Sha256Digest::parse(&format.sha256)
                .with_context(|| {
                    format!(
                        "canonical image metadata '{metadata_key}' format '{format_id}' has invalid SHA-256"
                    )
                })?
                .hex();
            let disk_key = canonical_release_image_object_key(
                class,
                selected_release,
                &variant,
                &platform,
                format_id,
            )?;
            let (published_hash, published_size) = published_objects
                .get(&disk_key)
                .with_context(|| {
                    format!(
                        "canonical release image object '{disk_key}' is missing from committed publication"
                    )
                })?;
            anyhow::ensure!(
                published_hash == &format_sha256 && *published_size == format_size,
                "canonical release image object '{disk_key}' disagrees with committed publication identity"
            );

            let verified_disk = verify_published_system_image_object(
                db,
                fetch,
                publication_id,
                *placement_id,
                disk_key.clone(),
                format_sha256.clone(),
                format_size,
                scrub_storage,
            )
            .await
            .with_context(|| format!("verifying canonical image object '{disk_key}'"))?;

            let delivery = ImageDelivery {
                schema_version: 3,
                release: selected_release.to_owned(),
                platform: platform.clone(),
                architecture: architecture.to_owned(),
                logical_image_id: logical_disk_sha256.clone(),
                logical_disk_sha256: logical_disk_sha256.clone(),
                filename: format.path.clone(),
                object_key: disk_key.clone(),
                media_type: media_type.to_owned(),
                compression,
                byte_size: format.size_bytes,
                sha256: format_sha256.clone(),
                compatible_targets,
                artifact_contract: ImageArtifactContractReference {
                    schema: metadata.schema_version.clone(),
                    document: ImageArtifactContractDocumentReference {
                        filename: "image-info.json".to_owned(),
                        object_key: metadata_key.clone(),
                        store_path: String::new(),
                        nar_hash: String::new(),
                        nar_size: 0,
                        media_type: "application/vnd.aos.image-info+json".to_owned(),
                        byte_size: meta_byte_size,
                        sha256: expected_meta_hash.clone(),
                    },
                    artifacts: None,
                },
            };
            delivery
                .validate(format_id, selected_release, &platform)
                .with_context(|| {
                    format!("validating canonical image delivery contract for '{disk_key}'")
                })?;

            insert_expected_image_artifact(
                &mut catalog_artifacts,
                &disk_key,
                ExpectedImageObject {
                    sha256: format_sha256,
                    byte_size: format_size,
                    role: ImageObjectRole::Disk,
                },
            )?;
            verified_objects.push(verified_disk);
            images.push(aos_hub_db::db::IndexedSystemImage {
                package: metadata.system_variant.clone(),
                release: selected_release.to_owned(),
                platform: platform.clone(),
                format: format_id.to_owned(),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                delivery,
            });
        }
    }

    images.sort_by(|left, right| {
        (&left.package, &left.release, &left.platform, &left.format).cmp(&(
            &right.package,
            &right.release,
            &right.platform,
            &right.format,
        ))
    });

    Ok(Some(VerifiedSystemImageCatalog {
        digest: image_catalog_digest(registry_identity, &catalog_artifacts)?,
        images,
        objects: verified_objects,
    }))
}

/// Combines legacy `PackageToml` and canonical release-surface image catalogs
/// for one release, rejecting any `(package, release, platform, format)` or
/// object-identity collision fail-closed.
pub(super) fn merge_verified_system_image_catalogs(
    registry_identity: &str,
    legacy: Option<VerifiedSystemImageCatalog>,
    canonical: Option<VerifiedSystemImageCatalog>,
) -> Result<Option<VerifiedSystemImageCatalog>> {
    match (legacy, canonical) {
        (None, None) => Ok(None),
        (Some(catalog), None) | (None, Some(catalog)) => Ok(Some(catalog)),
        (Some(mut legacy), Some(canonical)) => {
            let mut seen = legacy
                .images
                .iter()
                .map(|image| {
                    (
                        image.package.clone(),
                        image.release.clone(),
                        image.platform.clone(),
                        image.format.clone(),
                    )
                })
                .collect::<BTreeSet<_>>();
            for image in canonical.images {
                let identity = (
                    image.package.clone(),
                    image.release.clone(),
                    image.platform.clone(),
                    image.format.clone(),
                );
                anyhow::ensure!(
                    seen.insert(identity),
                    "release '{}' collides between legacy and canonical system image {}/{}/{}",
                    image.release,
                    image.package,
                    image.platform,
                    image.format
                );
                legacy.images.push(image);
            }
            let mut objects_by_key =
                BTreeMap::<String, aos_hub_db::db::VerifiedRegistryImageObject>::new();
            for object in legacy.objects.into_iter().chain(canonical.objects) {
                match objects_by_key.entry(object.object_key.clone()) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(object);
                    }
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        anyhow::ensure!(
                            entry.get() == &object,
                            "signed image object '{}' has conflicting identities",
                            object.object_key
                        );
                    }
                }
            }
            let mut combined_digest_input = BTreeMap::<String, ExpectedImageObject>::new();
            for image in &legacy.images {
                if image.delivery.is_store_backed() {
                    let mut store_artifacts = vec![
                        (
                            image.store_path.as_str(),
                            image.nar_hash.as_str(),
                            image.nar_size,
                            ImageObjectRole::Disk,
                        ),
                        (
                            image
                                .delivery
                                .artifact_contract
                                .document
                                .store_path
                                .as_str(),
                            image.delivery.artifact_contract.document.nar_hash.as_str(),
                            image.delivery.artifact_contract.document.nar_size,
                            ImageObjectRole::ImageInfo,
                        ),
                    ];
                    if let Some(payload) = &image.delivery.artifact_contract.artifacts {
                        store_artifacts.push((
                            payload.store_path.as_str(),
                            payload.nar_hash.as_str(),
                            payload.nar_size,
                            ImageObjectRole::UpdatePayload,
                        ));
                    }
                    for (path, hash, size, role) in store_artifacts {
                        insert_expected_image_artifact(
                            &mut combined_digest_input,
                            path,
                            ExpectedImageObject {
                                sha256: aos_registry_format::store::normalize_digest(hash)?,
                                byte_size: i64::try_from(size)
                                    .context("signed image NAR size exceeds database range")?,
                                role,
                            },
                        )?;
                    }
                } else {
                    insert_expected_image_artifact(
                        &mut combined_digest_input,
                        &image.delivery.object_key,
                        ExpectedImageObject {
                            sha256: image.delivery.sha256.clone(),
                            byte_size: i64::try_from(image.delivery.byte_size)
                                .context("signed image size exceeds database range")?,
                            role: ImageObjectRole::Disk,
                        },
                    )?;
                    insert_expected_image_artifact(
                        &mut combined_digest_input,
                        &image.delivery.artifact_contract.document.object_key,
                        ExpectedImageObject {
                            sha256: image.delivery.artifact_contract.document.sha256.clone(),
                            byte_size: i64::try_from(
                                image.delivery.artifact_contract.document.byte_size,
                            )
                            .context("signed image metadata size exceeds database range")?,
                            role: ImageObjectRole::ImageInfo,
                        },
                    )?;
                }
            }
            legacy.images.sort_by(|left, right| {
                (&left.package, &left.release, &left.platform, &left.format).cmp(&(
                    &right.package,
                    &right.release,
                    &right.platform,
                    &right.format,
                ))
            });
            Ok(Some(VerifiedSystemImageCatalog {
                digest: image_catalog_digest(registry_identity, &combined_digest_input)?,
                images: legacy.images,
                objects: objects_by_key.into_values().collect(),
            }))
        }
    }
}

/// Proves that every signed direct-delivery object exists with its exact identity.
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_system_image_objects(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry_id: i64,
    indexed_placement_id: Option<i64>,
    advertised_commit: &str,
    refs_digest: &str,
    commit: &str,
    registry_identity: &str,
    packages: &[aos_registry_format::manifest::PackageToml],
    selected_release: &str,
    snapshot_leases: &mut Vec<String>,
    scrub_storage: bool,
) -> Result<VerifiedSystemImageCatalog> {
    let mut expected = BTreeMap::<String, ExpectedImageObject>::new();
    let mut catalog_artifacts = BTreeMap::<String, ExpectedImageObject>::new();
    let mut images = Vec::new();
    for package in packages.iter().filter(|package| package.package.sysroot) {
        for version in &package.versions {
            for (platform, artifact) in &version.platforms {
                for image in &artifact.images {
                    if image.delivery.is_store_only() {
                        continue;
                    }
                    image.validate_delivery(&version.version, platform)?;
                    let indexed_image = aos_hub_db::db::IndexedSystemImage {
                        package: package.package.name.clone(),
                        release: version.version.clone(),
                        platform: platform.clone(),
                        format: image.format.clone(),
                        store_path: image.store_path.clone(),
                        nar_hash: image.nar_hash.clone(),
                        nar_size: image.nar_size,
                        delivery: image.delivery.clone(),
                    };
                    let selected = version.version == selected_release;
                    if selected {
                        images.push(indexed_image);
                    }
                    if image.delivery.is_store_backed() {
                        let mut store_artifacts = vec![
                            (
                                image.store_path.as_str(),
                                image.nar_hash.as_str(),
                                image.nar_size,
                                ImageObjectRole::Disk,
                            ),
                            (
                                image
                                    .delivery
                                    .artifact_contract
                                    .document
                                    .store_path
                                    .as_str(),
                                image.delivery.artifact_contract.document.nar_hash.as_str(),
                                image.delivery.artifact_contract.document.nar_size,
                                ImageObjectRole::ImageInfo,
                            ),
                        ];
                        if let Some(payload) = &image.delivery.artifact_contract.artifacts {
                            store_artifacts.push((
                                payload.store_path.as_str(),
                                payload.nar_hash.as_str(),
                                payload.nar_size,
                                ImageObjectRole::UpdatePayload,
                            ));
                        }
                        for (path, hash, size, role) in store_artifacts {
                            insert_expected_image_artifact(
                                &mut catalog_artifacts,
                                path,
                                ExpectedImageObject {
                                    sha256: aos_registry_format::store::normalize_digest(hash)?,
                                    byte_size: i64::try_from(size)
                                        .context("signed image NAR size exceeds database range")?,
                                    role,
                                },
                            )?;
                        }
                        continue;
                    }
                    for (key, hash, size, role) in [
                        (
                            image.delivery.object_key.as_str(),
                            image.delivery.sha256.as_str(),
                            image.delivery.byte_size,
                            ImageObjectRole::Disk,
                        ),
                        (
                            image
                                .delivery
                                .artifact_contract
                                .document
                                .object_key
                                .as_str(),
                            image.delivery.artifact_contract.document.sha256.as_str(),
                            image.delivery.artifact_contract.document.byte_size,
                            ImageObjectRole::ImageInfo,
                        ),
                    ] {
                        let size = i64::try_from(size)
                            .context("signed image object size exceeds database range")?;
                        let identity = ExpectedImageObject {
                            sha256: hash.to_string(),
                            byte_size: size,
                            role,
                        };
                        if selected {
                            insert_expected_image_artifact(&mut expected, key, identity.clone())?;
                        }
                        insert_expected_image_artifact(&mut catalog_artifacts, key, identity)?;
                    }
                }
            }
        }
    }

    let publication = current_verified_publication(
        db,
        registry_id,
        indexed_placement_id,
        advertised_commit,
        refs_digest,
    )
    .await?;
    verify_system_image_cache_objects(
        db,
        fetch,
        publication.as_ref(),
        &images,
        snapshot_leases,
        scrub_storage,
    )
    .await?;

    if expected.is_empty() {
        return Ok(VerifiedSystemImageCatalog {
            digest: image_catalog_digest(registry_identity, &catalog_artifacts)?,
            images,
            objects: Vec::new(),
        });
    }
    // The receipt still proves the complete catalog committed by this release
    // tree. Only objects exposed by this tag need placement evidence here;
    // historical versions are verified when their own retained tags are
    // indexed instead of being redundantly revalidated for every newer tag.
    verify_image_publication_receipt(fetch, commit, registry_identity, &catalog_artifacts).await?;
    let digest = image_catalog_digest(registry_identity, &catalog_artifacts)?;

    let verified = match &publication {
        Some((publication_id, placement_id)) => {
            verify_published_system_image_objects(
                db,
                fetch,
                publication_id,
                *placement_id,
                &expected,
                scrub_storage,
            )
            .await?
        }
        None => {
            let mut verified = Vec::with_capacity(expected.len());
            for (object_key, identity) in expected {
                verified.push(
                    verify_system_image_object(
                        fetch,
                        object_key,
                        identity.sha256,
                        identity.byte_size,
                        snapshot_leases,
                    )
                    .await?,
                );
            }
            verified
        }
    };
    Ok(VerifiedSystemImageCatalog {
        digest,
        images,
        objects: verified,
    })
}

pub(super) fn insert_expected_image_artifact(
    artifacts: &mut BTreeMap<String, ExpectedImageObject>,
    key: &str,
    identity: ExpectedImageObject,
) -> Result<()> {
    match artifacts.entry(key.to_string()) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(identity);
        }
        std::collections::btree_map::Entry::Occupied(entry) if entry.get() == &identity => {}
        std::collections::btree_map::Entry::Occupied(_) => {
            bail!("signed image artifact '{key}' has conflicting identities");
        }
    }
    Ok(())
}

use super::native_documentation::MAX_IMAGE_NARINFO_BYTES;

struct ImageNarInfo {
    store_path: String,
    url: String,
    file_hash: String,
    file_size: u64,
    nar_hash: String,
    nar_size: u64,
}

fn parse_image_narinfo(text: &str) -> Result<ImageNarInfo> {
    let mut fields = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if matches!(
            name,
            "StorePath" | "URL" | "FileHash" | "FileSize" | "NarHash" | "NarSize"
        ) && fields.insert(name, value.trim()).is_some()
        {
            bail!("image narinfo repeats {name}");
        }
    }
    let required = |name| {
        fields
            .get(name)
            .copied()
            .with_context(|| format!("image narinfo has no {name}"))
    };
    Ok(ImageNarInfo {
        store_path: required("StorePath")?.to_string(),
        url: required("URL")?.to_string(),
        file_hash: required("FileHash")?.to_string(),
        file_size: required("FileSize")?
            .parse()
            .context("image narinfo has an invalid FileSize")?,
        nar_hash: required("NarHash")?.to_string(),
        nar_size: required("NarSize")?
            .parse()
            .context("image narinfo has an invalid NarSize")?,
    })
}

pub(super) async fn verify_system_image_cache_objects(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication: Option<&(String, i64)>,
    images: &[aos_hub_db::db::IndexedSystemImage],
    snapshot_leases: &mut Vec<String>,
    scrub_storage: bool,
) -> Result<()> {
    let mut verified_store_paths = std::collections::BTreeSet::new();
    for image in images {
        if image.delivery.is_release_surface_direct() {
            anyhow::ensure!(
                image.store_path.is_empty() && image.nar_hash.is_empty() && image.nar_size == 0,
                "canonical release-surface image must not declare store-backed NAR metadata"
            );
            continue;
        }
        let mut artifacts = vec![(
            image.store_path.as_str(),
            image.nar_hash.as_str(),
            image.nar_size,
            "image disk",
        )];
        if image.delivery.is_store_backed() {
            artifacts.push((
                image
                    .delivery
                    .artifact_contract
                    .document
                    .store_path
                    .as_str(),
                image.delivery.artifact_contract.document.nar_hash.as_str(),
                image.delivery.artifact_contract.document.nar_size,
                "image metadata",
            ));
            if let Some(payload) = &image.delivery.artifact_contract.artifacts {
                artifacts.push((
                    payload.store_path.as_str(),
                    payload.nar_hash.as_str(),
                    payload.nar_size,
                    "image update payload",
                ));
            }
        }
        for (store_path, signed_nar_hash, signed_nar_size, label) in artifacts {
            if !verified_store_paths.insert(store_path) {
                continue;
            }
            let store_hash = aos_registry_format::store::store_path_hash(store_path)?;
            let narinfo_key = format!("{store_hash}.narinfo");
            let narinfo_bytes = fetch
                .fetch_bounded(&narinfo_key, MAX_IMAGE_NARINFO_BYTES)
                .await?
                .with_context(|| format!("{label} narinfo '{narinfo_key}' is unavailable"))?;
            let narinfo_text = std::str::from_utf8(&narinfo_bytes)
                .with_context(|| format!("image narinfo '{narinfo_key}' is not UTF-8"))?;
            let narinfo = parse_image_narinfo(narinfo_text)
                .with_context(|| format!("parsing image narinfo '{narinfo_key}'"))?;
            anyhow::ensure!(
                narinfo.store_path == store_path
                    && aos_registry_format::store::normalize_digest(&narinfo.nar_hash)?
                        == aos_registry_format::store::normalize_digest(signed_nar_hash)?
                    && narinfo.nar_size == signed_nar_size,
                "{label} narinfo '{narinfo_key}' disagrees with the signed store identity"
            );
            anyhow::ensure!(
                narinfo.url.starts_with("nar/")
                    && !narinfo.url.starts_with('/')
                    && narinfo.url.split('/').all(|component| !component.is_empty()
                        && component != "."
                        && component != ".."),
                "image narinfo '{narinfo_key}' carries an unsafe NAR URL"
            );
            let file_hash = aos_registry_format::store::canonical_digest_hex(&narinfo.file_hash)?;
            let file_size = narinfo.file_size;
            let file_size =
                i64::try_from(file_size).context("image NAR size exceeds database range")?;
            let narinfo_hash = hex::encode(Sha256::digest(&narinfo_bytes));
            let narinfo_size = i64::try_from(narinfo_bytes.len())
                .context("image narinfo size exceeds database range")?;

            if let Some((publication_id, placement_id)) = publication {
                verify_published_system_image_object(
                    db,
                    fetch,
                    publication_id,
                    *placement_id,
                    narinfo_key,
                    narinfo_hash,
                    narinfo_size,
                    scrub_storage,
                )
                .await?;
                verify_published_system_image_object(
                    db,
                    fetch,
                    publication_id,
                    *placement_id,
                    narinfo.url,
                    file_hash,
                    file_size,
                    scrub_storage,
                )
                .await?;
            } else {
                verify_system_image_object(
                    fetch,
                    narinfo_key,
                    narinfo_hash,
                    narinfo_size,
                    snapshot_leases,
                )
                .await?;
                verify_system_image_object(
                    fetch,
                    narinfo.url,
                    file_hash,
                    file_size,
                    snapshot_leases,
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Resolves the exact ready publication that supplied this index generation.
pub(super) async fn current_verified_publication(
    db: &Database,
    registry_id: i64,
    indexed_placement_id: Option<i64>,
    advertised_commit: &str,
    refs_digest: &str,
) -> Result<Option<(String, i64)>> {
    let Some(placement_id) = indexed_placement_id else {
        return Ok(None);
    };
    let Some(state) = db.registry_publication_state(registry_id).await? else {
        return Ok(None);
    };
    let Some(publication_id) = state.current_publication_id else {
        return Ok(None);
    };
    let publication = db
        .registry_publication(&publication_id)
        .await?
        .context("current registry publication is unavailable")?;
    anyhow::ensure!(
        publication.state == "ready"
            && publication.default_commit.as_deref() == Some(advertised_commit)
            && publication.refs_digest == refs_digest,
        "current registry publication does not match the advertised generation"
    );
    Ok(Some((publication_id, placement_id)))
}

/// Revalidates a Hub-published image from durable `registry_publication_objects`
/// upload evidence in SQL.
///
/// When `scrub_storage` is `false`, the committed `ready` publication row in
/// SQL already attests `(object_key, sha256, byte_size, strong_etag)` at
/// `placement_id`, avoiding redundant remote storage-work probes. When
/// `scrub_storage` is `true`, the physical backend's current strong ETag is
/// also probed to detect out-of-band storage drift.
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_published_system_image_object(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication_id: &str,
    placement_id: i64,
    object_key: String,
    sha256: String,
    byte_size: i64,
    scrub_storage: bool,
) -> Result<aos_hub_db::db::VerifiedRegistryImageObject> {
    let evidence = db
        .registry_publication_verified_object_at_placement(
            publication_id,
            placement_id,
            &object_key,
        )
        .await?
        .with_context(|| {
            format!("signed image object '{object_key}' has no exact publication evidence")
        })?;
    anyhow::ensure!(
        evidence.sha256 == sha256 && evidence.byte_size == byte_size,
        "signed image object '{object_key}' publication evidence does not match the catalog"
    );
    if scrub_storage {
        let current_etag = fetch
            .inventory_strong_etag(&object_key)
            .await?
            .with_context(|| {
                format!(
                    "signed image object '{object_key}' backend does not expose a strong version"
                )
            })?;
        let current_etag = aos_hub_model::delivery_http::strong_if_match_etag(&current_etag)?;
        let published_etag =
            aos_hub_model::delivery_http::strong_if_match_etag(&evidence.strong_etag)?;
        anyhow::ensure!(
            current_etag == published_etag,
            "signed image object '{object_key}' changed after publication verification"
        );
    }
    Ok(evidence)
}

/// Batch-verifies a set of Hub-published image objects against committed
/// `registry_publication_objects` evidence in SQL, probing physical strong
/// ETags only when `scrub_storage` is `true`.
pub(super) async fn verify_published_system_image_objects(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication_id: &str,
    placement_id: i64,
    expected: &BTreeMap<String, ExpectedImageObject>,
    scrub_storage: bool,
) -> Result<Vec<aos_hub_db::db::VerifiedRegistryImageObject>> {
    let keys = expected.keys().cloned().collect::<Vec<_>>();
    let mut evidence_map = db
        .registry_publication_verified_objects_at_placement(publication_id, placement_id, &keys)
        .await?;
    let mut verified = Vec::with_capacity(expected.len());
    for (object_key, identity) in expected {
        let evidence = evidence_map.remove(object_key).with_context(|| {
            format!("signed image object '{object_key}' has no exact publication evidence")
        })?;
        anyhow::ensure!(
            evidence.sha256 == identity.sha256 && evidence.byte_size == identity.byte_size,
            "signed image object '{object_key}' publication evidence does not match the catalog"
        );
        if scrub_storage {
            let current_etag = fetch
                .inventory_strong_etag(object_key)
                .await?
                .with_context(|| {
                    format!(
                        "signed image object '{object_key}' backend does not expose a strong version"
                    )
                })?;
            let current_etag = aos_hub_model::delivery_http::strong_if_match_etag(&current_etag)?;
            let published_etag =
                aos_hub_model::delivery_http::strong_if_match_etag(&evidence.strong_etag)?;
            anyhow::ensure!(
                current_etag == published_etag,
                "signed image object '{object_key}' changed after publication verification"
            );
        }
        verified.push(evidence);
    }
    Ok(verified)
}

const MAX_IMAGE_PUBLICATION_RECEIPT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ImageObjectRole {
    Disk,
    ImageInfo,
    UpdatePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExpectedImageObject {
    pub(super) sha256: String,
    pub(super) byte_size: i64,
    pub(super) role: ImageObjectRole,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImagePublicationReceipt {
    schema_version: u32,
    commit: String,
    registry: String,
    catalog_digest: String,
    objects: Vec<ImagePublicationReceiptObject>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImagePublicationReceiptObject {
    key: String,
    role: String,
    byte_size: u64,
    sha256: String,
}

/// Requires a complete transaction marker for the exact signed image catalog.
///
/// `fetch` is already scoped to the placement selected for this index run. The
/// receipt and every object it names are therefore proven through one physical
/// placement, and the resulting presence rows retain that placement identity;
/// a receipt observed elsewhere cannot confer availability on this placement.
pub(super) async fn verify_image_publication_receipt(
    fetch: &dyn SurfaceFetch,
    commit: &str,
    registry_identity: &str,
    expected: &BTreeMap<String, ExpectedImageObject>,
) -> Result<()> {
    let path = format!("publication-receipts/{commit}.json");
    let bytes = fetch
        .fetch_bounded(&path, MAX_IMAGE_PUBLICATION_RECEIPT_BYTES)
        .await?
        .with_context(|| format!("image publication receipt '{path}' is unavailable"))?;
    validate_image_publication_receipt(&bytes, commit, registry_identity, expected)
}

pub(super) fn validate_image_publication_receipt(
    bytes: &[u8],
    commit: &str,
    registry_identity: &str,
    expected: &BTreeMap<String, ExpectedImageObject>,
) -> Result<()> {
    let receipt: ImagePublicationReceipt =
        serde_json::from_slice(bytes).context("parsing image publication receipt")?;
    if receipt.schema_version != 1 {
        bail!("unsupported image publication receipt schema");
    }
    if receipt.commit != commit {
        bail!("image publication receipt does not match the indexed commit");
    }
    if receipt.registry != registry_identity {
        bail!("image publication receipt does not match the signed registry identity");
    }
    let catalog_digest = image_catalog_digest(registry_identity, expected)?;
    if receipt.catalog_digest != catalog_digest {
        bail!("image publication receipt catalog digest does not match signed metadata");
    }
    if receipt.objects.len() != expected.len() {
        bail!("image publication receipt does not cover the signed image catalog");
    }

    let mut observed = BTreeMap::new();
    for object in receipt.objects {
        let byte_size = i64::try_from(object.byte_size)
            .context("publication receipt object size exceeds database range")?;
        let identity = ExpectedImageObject {
            sha256: object.sha256,
            byte_size,
            role: match object.role.as_str() {
                "disk" => ImageObjectRole::Disk,
                "image-info" => ImageObjectRole::ImageInfo,
                "update-payload" => ImageObjectRole::UpdatePayload,
                _ => bail!("image publication receipt contains an unknown object role"),
            },
        };
        if observed.insert(object.key.clone(), identity).is_some() {
            bail!(
                "image publication receipt repeats object key '{}'",
                object.key
            );
        }
    }
    if &observed != expected {
        bail!("image publication receipt identities do not match the signed image catalog");
    }
    Ok(())
}

pub(super) fn image_catalog_digest(
    registry_identity: &str,
    expected: &BTreeMap<String, ExpectedImageObject>,
) -> Result<String> {
    let mut catalog_objects = Vec::with_capacity(expected.len());
    for (key, identity) in expected {
        catalog_objects.push((
            key.as_str(),
            match identity.role {
                ImageObjectRole::Disk => "disk",
                ImageObjectRole::ImageInfo => "image-info",
                ImageObjectRole::UpdatePayload => "update-payload",
            },
            u64::try_from(identity.byte_size)
                .context("signed image catalog contains a negative object size")?,
            identity.sha256.as_str(),
        ));
    }
    Ok(aos_registry_format::manifest::image_catalog_digest(
        registry_identity,
        catalog_objects,
    ))
}

/// Streams one signed image object with a catalog-sized hard bound.
///
/// This intentionally does not use [`SurfaceFetch::inventory_evidence`]. That
/// generic inventory path trusts the backend-declared object length until the
/// stream ends, whereas an image catalog already supplies the exact signed
/// length. Rejecting a different declaration before polling the body and
/// stopping as soon as the stream exceeds the signed length prevents a hostile
/// placement from turning indexing into an unbounded transfer.
pub(super) async fn verify_system_image_object(
    fetch: &dyn SurfaceFetch,
    object_key: String,
    sha256: String,
    byte_size: i64,
    snapshot_leases: &mut Vec<String>,
) -> Result<aos_hub_db::db::VerifiedRegistryImageObject> {
    let expected_size =
        u64::try_from(byte_size).context("signed image object size cannot be negative")?;

    if fetch.storage_local_sha256() {
        let evidence = fetch
            .inventory_evidence_bounded(&object_key, expected_size)
            .await?
            .with_context(|| format!("signed image object '{object_key}' is unavailable"))?;
        let strong_etag = evidence.strong_etag.context(format!(
            "signed image object '{object_key}' backend does not expose a strong version"
        ))?;
        anyhow::ensure!(
            evidence.size == byte_size && hex::encode(evidence.sha256) == sha256,
            "signed image object '{object_key}' does not match its catalog identity"
        );
        return Ok(aos_hub_db::db::VerifiedRegistryImageObject {
            object_key,
            sha256,
            byte_size,
            strong_etag,
        });
    }

    let before_etag = fetch.inventory_strong_etag(&object_key).await?;
    let read = fetch
        .fetch_stream(&object_key, None)
        .await?
        .with_context(|| format!("signed image object '{object_key}' is unavailable"))?;
    if let Some(lease_id) = read.snapshot_lease_id.clone() {
        snapshot_leases.push(lease_id);
    }
    if read.total != expected_size || read.range.is_some() {
        bail!(
            "signed image object '{object_key}' does not match catalog size: expected {expected_size} bytes, backend declared {}",
            read.total
        );
    }
    let streamed_etag = read.strong_etag.clone();

    let mut stream = read.body.into_data_stream();
    let mut hasher = Sha256::new();
    let mut observed_size = 0_u64;
    while let Some(chunk) = stream.try_next().await? {
        observed_size = observed_size
            .checked_add(chunk.len() as u64)
            .with_context(|| format!("signed image object '{object_key}' size overflowed"))?;
        if observed_size > expected_size {
            bail!(
                "signed image object '{object_key}' exceeded its signed {expected_size} byte size"
            );
        }
        hasher.update(&chunk);
    }
    if observed_size != expected_size {
        bail!(
            "signed image object '{object_key}' ended at {observed_size} bytes, expected {expected_size}"
        );
    }
    let after_etag = fetch.inventory_strong_etag(&object_key).await?;
    if before_etag != after_etag || streamed_etag != after_etag {
        bail!("signed image object '{object_key}' changed while it was verified");
    }
    let observed_sha256 = hex::encode(hasher.finalize());
    if observed_sha256 != sha256 {
        bail!("signed image object '{object_key}' does not match catalog SHA-256");
    }
    let strong_etag = after_etag.context(format!(
        "signed image object '{object_key}' backend does not expose a strong version"
    ))?;

    Ok(aos_hub_db::db::VerifiedRegistryImageObject {
        object_key,
        sha256,
        byte_size,
        strong_etag,
    })
}
