//! Fast single-fetch ingestion of signed release catalogs (`aos.release.catalog/v1`).
//!
//! When a release publishes `releases/<class>/<version>/release-catalog.json`,
//! the Hub indexer verifies its Ed25519 SSHSIG envelope against the registry's
//! active trust roster, checks exact `(registry, version, registry_commit,
//! release_class)` binding to the signed Git release tag, cross-checks every
//! referenced documentation `.narinfo` + `.nar` and canonical schema v3 system
//! image against committed `registry_publication_objects` in SQL (or bounded
//! surface checks when not publication-backed), and builds all derived release
//! projections with zero remote `.nar` decompression and zero Git tree walks
//! for that release.
//!
//! Legacy pre-catalog releases that do not serve `release-catalog.json` return
//! `Ok(None)` and seamlessly fall back to the Git-tree and `.nar` extraction
//! pipeline.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use aos_hub_db::db::{Database, IndexedSystemImage, NativeDocumentationIndex};
use aos_module_docs::SearchDocument;
use aos_registry_format::manifest::{NativeArtifactMeta, PackageToml, RegistryRootConfig};
use aos_registry_format::store;
use aos_release_format::catalog::{
    CatalogNativeDocumentationV1, CatalogSystemImageV1, MAX_RELEASE_CATALOG_BYTES,
    SignedReleaseCatalogV1, catalog_path,
};
use aos_release_format::plan::ReleaseClass;
use aos_release_format::tuf::TufRole;
use futures_util::future::try_join_all;
use sha2::{Digest as _, Sha256};

use crate::fetch::SurfaceFetch;

use super::images::{
    ExpectedImageObject, ImageObjectRole, VerifiedSystemImageCatalog, image_catalog_digest,
    insert_expected_image_artifact, verify_published_system_image_objects,
};
use super::load::{LoadedContainerRelease, LoadedTree};
use super::native_documentation::{MAX_IMAGE_NARINFO_BYTES, parse_documentation_narinfo};

// Keep the producer catalog size ceiling and Hub hybrid storage-work ceiling
// strictly identical so full-tree releases cannot drift out of sync.
const _: () =
    assert!(MAX_RELEASE_CATALOG_BYTES == aos_hub_db::storage_work::MAX_RELEASE_CATALOG_BYTES);

/// Maximum concurrent fallback `HEAD` checks when verifying catalog
/// documentation NAR sizes outside a SQL-committed publication.
const DOC_CROSSCHECK_CONCURRENCY: usize = 16;

/// Verified projections extracted from a single signed `release-catalog.json`.
pub(super) struct VerifiedReleaseCatalog {
    /// Materialized release tree constructed directly from the signed catalog.
    pub(super) tree: LoadedTree,
    /// Pre-extracted native documentation projections ready for SQL upsert.
    pub(super) native_documentation: Vec<NativeDocumentationIndex>,
    /// Verified canonical schema v3 release-surface system images declared in
    /// the catalog, when present.
    pub(super) canonical_images: Option<VerifiedSystemImageCatalog>,
}

/// Fetches and cryptographically verifies `releases/<class>/<version>/release-catalog.json`
/// for one signed release tag, returning `Ok(None)` only when no catalog exists
/// on the surface (legacy pre-catalog release).
///
/// Any served catalog that is malformed, non-canonical, oversized, untrusted,
/// tampered, bound to a different release/commit/registry/class, or missing
/// referenced documentation or image objects fails closed.
///
/// # Errors
///
/// Returns an error on transport failure, signature verification failure,
/// release-tag binding mismatch, internal catalog inconsistency, or missing /
/// mismatched referenced documentation or image objects.
#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_and_verify_release_catalog(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication: Option<&(String, i64)>,
    head_root: &RegistryRootConfig,
    registry_slug: &str,
    tag_name: &str,
    source_commit: &str,
    trusted_keys: &[String],
    scrub_storage: bool,
) -> Result<Option<VerifiedReleaseCatalog>> {
    let mut fetched = None;
    for class in candidate_classes(tag_name) {
        let path = catalog_path(class, tag_name);
        if let Some(bytes) = fetch
            .fetch_bounded(&path, MAX_RELEASE_CATALOG_BYTES)
            .await
            .with_context(|| format!("fetching signed release catalog '{path}'"))?
        {
            fetched = Some((class, path, bytes));
            break;
        }
    }
    let Some((class, path, bytes)) = fetched else {
        return Ok(None);
    };

    let expected_registries = [head_root.registry.name.as_str(), registry_slug];
    let (envelope, _signer) = SignedReleaseCatalogV1::parse_and_verify(
        &bytes,
        &expected_registries,
        tag_name,
        source_commit,
        Some(class),
        trusted_keys,
    )
    .with_context(|| format!("verifying signed release catalog '{path}'"))?;

    let payload = envelope.payload;
    let native_documentation = verify_catalog_native_documentation(
        db,
        fetch,
        publication,
        &payload.packages,
        &payload.native_documentation,
        scrub_storage,
    )
    .await
    .with_context(|| {
        format!("cross-checking documentation artifacts in signed release catalog '{path}'")
    })?;

    let mut root = head_root.clone();
    if let Some(meta) = payload.registry_metadata {
        root.registry.name = meta.name;
        root.registry.description = meta.description;
        root.registry.readme = meta.readme;
        root.registry.default_release = meta.default_release;
    }
    if payload.default_release.is_some() {
        root.registry.default_release = payload.default_release;
    }

    let canonical_images = verify_catalog_canonical_v3_images(
        db,
        fetch,
        publication,
        &root.registry.name,
        tag_name,
        &payload.system_images,
        scrub_storage,
    )
    .await
    .with_context(|| {
        format!("cross-checking canonical release images in signed release catalog '{path}'")
    })?;

    let container_release = payload
        .container_release
        .map(|sidecar| LoadedContainerRelease {
            document: sidecar.document,
            catalog_digest: sidecar.catalog_digest,
        });

    let tree = LoadedTree {
        root,
        keys: None,
        packages: payload.packages,
        closures: BTreeMap::new(),
        container_release,
    };

    tracing::info!(
        release = %tag_name,
        catalog_path = %path,
        packages = tree.packages.len(),
        docs = native_documentation.len(),
        canonical_images = canonical_images.as_ref().map_or(0, |cat| cat.images.len()),
        "ingested signed release catalog without Git tree walk or NAR decompression"
    );

    Ok(Some(VerifiedReleaseCatalog {
        tree,
        native_documentation,
        canonical_images,
    }))
}

/// Orders release-class probe paths with the SemVer-inferred class first so
/// canonical releases hit on the very first fetch.
fn candidate_classes(version: &str) -> Vec<ReleaseClass> {
    let mut classes = Vec::with_capacity(3);
    if let Ok(inferred) = ReleaseClass::from_version(version) {
        classes.push(inferred);
    }
    for class in [
        ReleaseClass::Stable,
        ReleaseClass::Candidate,
        ReleaseClass::Edge,
    ] {
        if !classes
            .iter()
            .any(|existing| TufRole::for_release(*existing) == TufRole::for_release(class))
        {
            classes.push(class);
        }
    }
    classes
}

/// Verifies every schema v3 canonical release-surface direct image declared in
/// `system_images` against committed `registry_publication_objects` in SQL
/// without re-fetching per-variant `metadata` documents over HTTP.
async fn verify_catalog_canonical_v3_images(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication: Option<&(String, i64)>,
    registry_identity: &str,
    release_tag: &str,
    system_images: &[CatalogSystemImageV1],
    scrub_storage: bool,
) -> Result<Option<VerifiedSystemImageCatalog>> {
    let mut expected = BTreeMap::<String, ExpectedImageObject>::new();
    let mut images = Vec::new();

    for image in system_images {
        for format in &image.formats {
            if !format.delivery.is_release_surface_direct() {
                continue;
            }
            let disk_size = i64::try_from(format.byte_size)
                .context("canonical release image disk size exceeds database range")?;
            let meta_size = i64::try_from(image.metadata.byte_size)
                .context("canonical release image metadata size exceeds database range")?;
            insert_expected_image_artifact(
                &mut expected,
                &format.object_key,
                ExpectedImageObject {
                    sha256: format.sha256.clone(),
                    byte_size: disk_size,
                    role: ImageObjectRole::Disk,
                },
            )?;
            insert_expected_image_artifact(
                &mut expected,
                &image.metadata.object_key,
                ExpectedImageObject {
                    sha256: image.metadata.sha256.clone(),
                    byte_size: meta_size,
                    role: ImageObjectRole::ImageInfo,
                },
            )?;
            images.push(IndexedSystemImage {
                package: image.system_variant.clone(),
                release: release_tag.to_owned(),
                platform: image.platform.clone(),
                format: format.format.clone(),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                delivery: format.delivery.clone(),
            });
        }
    }

    if images.is_empty() {
        return Ok(None);
    }

    let (publication_id, placement_id) = publication
        .context("canonical release-surface images require an exact current publication")?;
    let verified_objects = verify_published_system_image_objects(
        db,
        fetch,
        publication_id,
        *placement_id,
        &expected,
        scrub_storage,
    )
    .await?;

    images.sort_by(|left, right| {
        (&left.package, &left.release, &left.platform, &left.format).cmp(&(
            &right.package,
            &right.release,
            &right.platform,
            &right.format,
        ))
    });

    Ok(Some(VerifiedSystemImageCatalog {
        digest: image_catalog_digest(registry_identity, &expected)?,
        images,
        objects: verified_objects,
    }))
}

/// Cross-checks every pre-extracted documentation coordinate's `.narinfo`
/// metadata AND both `.narinfo` and `nar/...` object identities against
/// committed `registry_publication_objects` in SQL (or bounded `HEAD` size
/// checks when not publication-backed) without downloading or decompressing any
/// `.nar` payload.
async fn verify_catalog_native_documentation(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    publication: Option<&(String, i64)>,
    packages: &[PackageToml],
    docs: &[CatalogNativeDocumentationV1],
    scrub_storage: bool,
) -> Result<Vec<NativeDocumentationIndex>> {
    if docs.is_empty() {
        return Ok(Vec::new());
    }

    // Index the signed package documentation locators so we can verify every
    // `.narinfo` `References` header against the exact signed locator.
    let mut locators: BTreeMap<(&str, &str, &str), &NativeArtifactMeta> = BTreeMap::new();
    for package in packages {
        for version in &package.versions {
            for (platform, entry) in &version.platforms {
                if let Some(artifact) = &entry.module_documentation {
                    locators.insert(
                        (
                            package.package.name.as_str(),
                            version.version.as_str(),
                            platform.as_str(),
                        ),
                        artifact,
                    );
                }
            }
        }
    }

    // Deduplicate by `store_path`, failing closed if two entries share a store
    // path with conflicting archive, document, or reference identities.
    struct UniqueDoc<'a> {
        doc: &'a CatalogNativeDocumentationV1,
        references: &'a [String],
        narinfo_key: String,
    }
    let mut unique_by_store_path: BTreeMap<&str, UniqueDoc<'_>> = BTreeMap::new();
    for doc in docs {
        let locator = locators
            .get(&(
                doc.package.as_str(),
                doc.version.as_str(),
                doc.platform.as_str(),
            ))
            .copied()
            .with_context(|| {
                format!(
                    "release catalog documentation {}@{} ({}) has no matching package locator",
                    doc.package, doc.version, doc.platform
                )
            })?;
        match unique_by_store_path.entry(doc.store_path.as_str()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                let store_hash = store::store_path_hash(&doc.store_path)?;
                slot.insert(UniqueDoc {
                    doc,
                    references: locator.references.as_slice(),
                    narinfo_key: format!("{store_hash}.narinfo"),
                });
            }
            std::collections::btree_map::Entry::Occupied(slot) => {
                let existing = slot.get();
                ensure!(
                    existing.doc.nar_hash == doc.nar_hash
                        && existing.doc.nar_size == doc.nar_size
                        && existing.doc.document_sha256 == doc.document_sha256
                        && existing.doc.document_size == doc.document_size
                        && existing.references == locator.references.as_slice(),
                    "release catalog documentation store path '{}' has conflicting identities",
                    doc.store_path
                );
            }
        }
    }

    let unique_docs: Vec<UniqueDoc<'_>> = unique_by_store_path.into_values().collect();
    let narinfo_keys: Vec<String> = unique_docs
        .iter()
        .map(|entry| entry.narinfo_key.clone())
        .collect();
    let fetched_narinfos = fetch.fetch_metadata_batch(&narinfo_keys).await?;
    ensure!(
        fetched_narinfos.len() == unique_docs.len(),
        "metadata batch returned an incomplete set of documentation narinfos"
    );

    let mut expected_objects = BTreeMap::<String, ExpectedImageObject>::new();
    let mut fallback_nars: Vec<(String, u64)> = Vec::new();
    for (entry, maybe_bytes) in unique_docs.iter().zip(fetched_narinfos) {
        let narinfo_bytes = maybe_bytes.with_context(|| {
            format!(
                "native documentation narinfo '{}' is unavailable",
                entry.narinfo_key
            )
        })?;
        ensure!(
            narinfo_bytes.len() <= MAX_IMAGE_NARINFO_BYTES,
            "native documentation narinfo '{}' exceeds size limit",
            entry.narinfo_key
        );
        let narinfo_text = std::str::from_utf8(&narinfo_bytes).with_context(|| {
            format!(
                "native documentation narinfo '{}' is not UTF-8",
                entry.narinfo_key
            )
        })?;
        let narinfo = parse_documentation_narinfo(narinfo_text).with_context(|| {
            format!(
                "parsing native documentation narinfo '{}'",
                entry.narinfo_key
            )
        })?;
        let mut sorted_refs = narinfo.references;
        sorted_refs.sort();
        let expected_nar_hex = store::canonical_digest_hex(&entry.doc.nar_hash)?;
        ensure!(
            narinfo.store_path == entry.doc.store_path
                && narinfo.compression == "none"
                && sorted_refs == entry.references
                && narinfo.nar_size == entry.doc.nar_size
                && narinfo.file_size == entry.doc.nar_size
                && store::canonical_digest_hex(&narinfo.nar_hash)? == expected_nar_hex
                && store::canonical_digest_hex(&narinfo.file_hash)? == expected_nar_hex,
            "native documentation narinfo '{}' disagrees with signed release catalog",
            entry.narinfo_key
        );
        ensure!(
            narinfo.url.starts_with("nar/")
                && narinfo.url.ends_with(".nar")
                && narinfo.url.split('/').all(|component| !component.is_empty()
                    && component != "."
                    && component != ".."),
            "native documentation narinfo '{}' carries an unsafe NAR URL",
            entry.narinfo_key
        );

        let narinfo_hash = hex::encode(Sha256::digest(&narinfo_bytes));
        let narinfo_size = i64::try_from(narinfo_bytes.len())
            .context("documentation narinfo size exceeds database range")?;
        let nar_size = i64::try_from(entry.doc.nar_size)
            .context("documentation NAR size exceeds database range")?;

        insert_expected_image_artifact(
            &mut expected_objects,
            &entry.narinfo_key,
            ExpectedImageObject {
                sha256: narinfo_hash,
                byte_size: narinfo_size,
                role: ImageObjectRole::ImageInfo,
            },
        )?;
        insert_expected_image_artifact(
            &mut expected_objects,
            &narinfo.url,
            ExpectedImageObject {
                sha256: expected_nar_hex,
                byte_size: nar_size,
                role: ImageObjectRole::Disk,
            },
        )?;
        if publication.is_none() {
            fallback_nars.push((narinfo.url, entry.doc.nar_size));
        }
    }

    if let Some((publication_id, placement_id)) = publication {
        // Verify BOTH every `{store_hash}.narinfo` AND every `nar/...` object's
        // exact `(sha256, byte_size)` against committed `registry_publication_objects`
        // in SQL with zero `.nar` downloads/decompressions and zero remote ETag
        // probes when `!scrub_storage`.
        verify_published_system_image_objects(
            db,
            fetch,
            publication_id,
            *placement_id,
            &expected_objects,
            scrub_storage,
        )
        .await?;
    } else {
        for batch in fallback_nars.chunks(DOC_CROSSCHECK_CONCURRENCY) {
            try_join_all(batch.iter().map(|(nar_url, expected_size)| async move {
                let observed = fetch
                    .size(nar_url)
                    .await?
                    .with_context(|| format!("native documentation NAR '{nar_url}' is unavailable"))?;
                ensure!(
                    observed == *expected_size,
                    "native documentation NAR '{nar_url}' size ({observed}) disagrees with signed release catalog ({expected_size})"
                );
                Ok::<(), anyhow::Error>(())
            }))
            .await?;
        }
    }

    Ok(docs
        .iter()
        .map(|doc| NativeDocumentationIndex {
            package: doc.package.clone(),
            version: doc.version.clone(),
            platform: doc.platform.clone(),
            document_sha256: doc.document_sha256.clone(),
            store_path: doc.store_path.clone(),
            search: doc
                .search_documents
                .iter()
                .map(|row| SearchDocument {
                    kind: row.kind.clone(),
                    key: row.key.clone(),
                    title: row.title.clone(),
                    summary: row.summary.clone(),
                    terms: row.terms.clone(),
                    owner: None,
                    path: None,
                })
                .collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_catalog_size_limits_match_between_producer_and_hub_storage_work() {
        assert_eq!(
            MAX_RELEASE_CATALOG_BYTES,
            aos_hub_db::storage_work::MAX_RELEASE_CATALOG_BYTES
        );
        assert_eq!(MAX_RELEASE_CATALOG_BYTES, 64 * 1024 * 1024);
    }
}
