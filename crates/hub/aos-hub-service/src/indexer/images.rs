//! System image catalog, narinfo, and publication receipt verification.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use aos_hub_db::db::Database;
use futures_util::TryStreamExt as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::fetch::SurfaceFetch;

use super::native_documentation;

#[derive(Debug)]
pub(super) struct VerifiedSystemImageCatalog {
    pub(super) digest: String,
    pub(super) images: Vec<aos_hub_db::db::IndexedSystemImage>,
    pub(super) objects: Vec<aos_hub_db::db::VerifiedRegistryImageObject>,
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
    verify_system_image_cache_objects(db, fetch, publication.as_ref(), &images, snapshot_leases)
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

    let mut verified = Vec::with_capacity(expected.len());
    for (object_key, identity) in expected {
        let object = match &publication {
            Some((publication_id, placement_id)) => {
                verify_published_system_image_object(
                    db,
                    fetch,
                    publication_id,
                    *placement_id,
                    object_key,
                    identity.sha256,
                    identity.byte_size,
                )
                .await?
            }
            None => {
                verify_system_image_object(
                    fetch,
                    object_key,
                    identity.sha256,
                    identity.byte_size,
                    snapshot_leases,
                )
                .await?
            }
        };
        verified.push(object);
    }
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

pub(super) const MAX_IMAGE_NARINFO_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub(super) struct DocumentationNarInfo {
    pub(super) store_path: String,
    pub(super) url: String,
    pub(super) compression: String,
    pub(super) file_hash: String,
    pub(super) file_size: u64,
    pub(super) nar_hash: String,
    pub(super) nar_size: u64,
    pub(super) references: Vec<String>,
}

pub(super) fn parse_documentation_narinfo(text: &str) -> Result<DocumentationNarInfo> {
    let mut fields = BTreeMap::<&str, &str>::new();
    let mut references = Vec::new();
    let mut references_seen = false;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name == "References" {
            anyhow::ensure!(!references_seen, "documentation narinfo repeats References");
            references_seen = true;
            // Signed locators retain hashes; narinfo normally adds store names.
            references = value
                .split_whitespace()
                .map(native_documentation::narinfo_reference_hash)
                .collect::<Result<Vec<_>>>()?;
            continue;
        }
        if matches!(
            name,
            "StorePath" | "URL" | "Compression" | "FileHash" | "FileSize" | "NarHash" | "NarSize"
        ) {
            anyhow::ensure!(
                fields.insert(name, value).is_none(),
                "documentation narinfo repeats {name}"
            );
        }
    }
    let required = |name| {
        fields
            .get(name)
            .copied()
            .with_context(|| format!("documentation narinfo has no {name}"))
    };
    Ok(DocumentationNarInfo {
        store_path: required("StorePath")?.to_string(),
        url: required("URL")?.to_string(),
        compression: required("Compression")?.to_string(),
        file_hash: required("FileHash")?.to_string(),
        file_size: required("FileSize")?
            .parse()
            .context("documentation narinfo has an invalid FileSize")?,
        nar_hash: required("NarHash")?.to_string(),
        nar_size: required("NarSize")?
            .parse()
            .context("documentation narinfo has an invalid NarSize")?,
        references,
    })
}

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
) -> Result<()> {
    let mut verified_store_paths = std::collections::BTreeSet::new();
    for image in images {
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

/// Revalidates a Hub-published image from durable upload evidence and version.
pub(super) async fn verify_published_system_image_object(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication_id: &str,
    placement_id: i64,
    object_key: String,
    sha256: String,
    byte_size: i64,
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
    let current_etag = fetch
        .inventory_strong_etag(&object_key)
        .await?
        .with_context(|| {
            format!("signed image object '{object_key}' backend does not expose a strong version")
        })?;
    let current_etag = aos_hub_model::delivery_http::strong_if_match_etag(&current_etag)?;
    let published_etag = aos_hub_model::delivery_http::strong_if_match_etag(&evidence.strong_etag)?;
    anyhow::ensure!(
        current_etag == published_etag,
        "signed image object '{object_key}' changed after publication verification"
    );
    Ok(evidence)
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

fn image_catalog_digest(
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
