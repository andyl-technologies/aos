//! Bounded git, documentation, and OCI range inspection over surface fetchers.

use anyhow::{Context as _, Result};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

use aos_hub_db::storage_work::{
    MAX_CANONICAL_IMAGE_METADATA_BYTES, MAX_GIT_INSPECTION_CONTENT_BYTES, MAX_METADATA_BYTES,
    MAX_OCI_HASH_RANGE_BYTES, MAX_OCI_RANGE_BYTES, StorageDocumentationBatchCursor,
    StorageDocumentationItem, StorageDocumentationPage, StorageGitObjectProjection,
    StorageObjectIdentity, StorageWorkOutcome, StorageWorkPlan, StorageWorkResult,
    paged_documentation_result, project_canonical_image_metadata,
};
use aos_hub_model::storage::DocumentationInspection;
use aos_hub_service::fetch::SurfaceFetch;
use aos_registry_format::{object, object_bundle};

/// Maximum bundle shards read concurrently inside one Worker Git batch plan.
const WORKER_GIT_SHARD_CONCURRENCY: usize = 8;

/// Maximum loose Git fallback reads issued concurrently for one bundle shard.
const WORKER_GIT_LOOSE_CONCURRENCY: usize = 8;

pub(crate) async fn inspect_git_objects(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oids: &[String],
) -> Result<(StorageWorkOutcome, u64)> {
    use futures_util::{StreamExt as _, TryStreamExt as _};

    let mut shards = std::collections::BTreeMap::<&str, Vec<&str>>::new();
    for oid in oids {
        shards.entry(&oid[..2]).or_default().push(oid);
    }
    let inspections: Vec<(Vec<Option<StorageGitObjectProjection>>, u64)> =
        futures_util::stream::iter(
            shards
                .into_iter()
                .map(|(shard, oids)| inspect_git_shard(fetcher, plan, shard, oids)),
        )
        .buffered(WORKER_GIT_SHARD_CONCURRENCY)
        .try_collect()
        .await?;
    let mut objects = Vec::with_capacity(oids.len());
    let mut source_bytes = 0_u64;
    let mut missing = false;
    for (projections, observed_bytes) in inspections {
        source_bytes = source_bytes
            .checked_add(observed_bytes)
            .context("Git batch source byte count overflowed")?;
        for projection in projections {
            match projection {
                Some(projection) => objects.push(projection),
                None => missing = true,
            }
        }
    }
    let outcome = if missing {
        StorageWorkOutcome::NotFound
    } else {
        StorageWorkOutcome::GitObjects { objects }
    };
    Ok((outcome, source_bytes))
}

pub(crate) async fn inspect_git_object(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oid: &str,
) -> Result<(Option<StorageGitObjectProjection>, u64)> {
    let oid_value = object::Oid::from_hex(oid)?;
    let shard = &oid[..2];
    let shard_path = object_bundle::shard_path(shard)?;
    let bundled =
        read_bounded_source(fetcher, plan, &shard_path, object_bundle::MAX_BUNDLE_BYTES).await?;
    let bundle_bytes = bundled.as_ref().map_or(0, |(_, source)| source.size);
    let selected = bundled.as_ref().and_then(|(bytes, _)| {
        match object_bundle::decode(shard, bytes) {
            Ok(entries) => entries.into_iter().find(|(entry, _)| *entry == oid_value),
            Err(error) => {
                tracing::warn!(%shard_path, error = %format!("{error:#}"), "ignoring invalid Git bundle shard");
                None
            }
        }
    }).filter(|(_, loose)| {
        object::decode_loose_with_limit(loose, Some(oid_value),
            object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES).is_ok()
    });
    let (loose, source) = match selected {
        Some((_, loose)) => {
            let source = bundled
                .as_ref()
                .map(|(_, source)| source.clone())
                .context("selected Git bundle source disappeared")?;
            (loose, source)
        }
        None => {
            let path = oid_value.loose_path();
            let Some((loose, source)) = read_bounded_source(
                fetcher,
                plan,
                &path,
                object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES as usize,
            )
            .await?
            else {
                return Ok((None, bundle_bytes));
            };
            (loose, source)
        }
    };
    let source_bytes = if source.key == plan.object_key(&shard_path)? {
        bundle_bytes
    } else {
        bundle_bytes
            .checked_add(source.size)
            .context("Git inspection source byte count overflowed")?
    };
    Ok((Some(project_git_loose(oid, &loose, source)?), source_bytes))
}

async fn inspect_git_shard(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    shard: &str,
    oids: Vec<&str>,
) -> Result<(Vec<Option<StorageGitObjectProjection>>, u64)> {
    use futures_util::{StreamExt as _, TryStreamExt as _};

    let parsed_oids = oids
        .into_iter()
        .map(|oid| Ok::<_, anyhow::Error>((oid, object::Oid::from_hex(oid)?)))
        .collect::<Result<Vec<_>>>()?;
    let wanted: std::collections::BTreeSet<object::Oid> =
        parsed_oids.iter().map(|(_, oid)| *oid).collect();

    let shard_path = object_bundle::shard_path(shard)?;
    let bundled =
        read_bounded_source(fetcher, plan, &shard_path, object_bundle::MAX_BUNDLE_BYTES).await?;
    let (bundle_bytes, bundle_source, entries) = match bundled {
        Some((bytes, source)) => {
            let size = source.size;
            let decoded = match object_bundle::decode(shard, &bytes) {
                Ok(entries) => entries
                    .into_iter()
                    .filter(|(oid, _)| wanted.contains(oid))
                    .collect::<std::collections::BTreeMap<_, _>>(),
                Err(error) => {
                    tracing::warn!(%shard_path, error = %format!("{error:#}"), "ignoring invalid Git bundle shard");
                    std::collections::BTreeMap::new()
                }
            };
            // Drop raw compressed shard bytes before projecting/fetching loose fallbacks.
            (size, Some(source), decoded)
        }
        None => (0, None, std::collections::BTreeMap::new()),
    };
    let entries_ref = &entries;
    let bundle_source_ref = &bundle_source;
    let inspections: Vec<(Option<StorageGitObjectProjection>, u64)> =
        futures_util::stream::iter(parsed_oids.into_iter().map(|(oid, oid_value)| async move {
            if let (Some(loose), Some(source)) =
                (entries_ref.get(&oid_value), bundle_source_ref.as_ref())
            {
                return Ok::<_, anyhow::Error>((
                    Some(project_git_loose(oid, loose, source.clone())?),
                    0_u64,
                ));
            }
            let path = oid_value.loose_path();
            let Some((loose, source)) = read_bounded_source(
                fetcher,
                plan,
                &path,
                object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES as usize,
            )
            .await?
            else {
                return Ok((None, 0));
            };
            let source_bytes = source.size;
            Ok((Some(project_git_loose(oid, &loose, source)?), source_bytes))
        }))
        .buffered(WORKER_GIT_LOOSE_CONCURRENCY)
        .try_collect()
        .await?;
    let mut projections = Vec::with_capacity(inspections.len());
    let mut source_bytes = bundle_bytes;
    for (projection, loose_bytes) in inspections {
        projections.push(projection);
        source_bytes = source_bytes
            .checked_add(loose_bytes)
            .context("Git shard source byte count overflowed")?;
    }
    Ok((projections, source_bytes))
}

fn project_git_loose(
    oid: &str,
    loose: &[u8],
    source: StorageObjectIdentity,
) -> Result<StorageGitObjectProjection> {
    let oid_value = object::Oid::from_hex(oid)?;
    let (kind, content) = object::decode_loose(loose, Some(oid_value))?;
    anyhow::ensure!(
        content.len() <= MAX_GIT_INSPECTION_CONTENT_BYTES,
        "Git object projection exceeds the semantic response limit"
    );
    Ok(StorageGitObjectProjection {
        source,
        oid: oid.to_owned(),
        object_kind: kind.as_str().into(),
        content_base64: base64::engine::general_purpose::STANDARD.encode(content),
    })
}

pub(crate) async fn inspect_canonical_image_metadata(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
) -> Result<(StorageWorkOutcome, u64)> {
    let Some((bytes, source)) =
        read_bounded_source(fetcher, plan, path, MAX_CANONICAL_IMAGE_METADATA_BYTES).await?
    else {
        return Ok((StorageWorkOutcome::NotFound, 0));
    };
    let source_bytes = source.size;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let metadata = project_canonical_image_metadata(&bytes)?;
    Ok((
        StorageWorkOutcome::CanonicalImageMetadata {
            source,
            sha256,
            metadata,
        },
        source_bytes,
    ))
}

pub(crate) async fn read_bounded_source(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
    maximum: usize,
) -> Result<Option<(Vec<u8>, StorageObjectIdentity)>> {
    use futures_util::TryStreamExt as _;

    let Some(read) = fetcher.fetch_stream(path, None).await? else {
        return Ok(None);
    };
    anyhow::ensure!(
        read.total <= maximum as u64,
        "storage source exceeds its byte limit"
    );
    let etag = read
        .strong_etag
        .context("storage source has no strong R2 ETag")?;
    let expected = read.total;
    let mut bytes = Vec::new();
    let mut stream = read.body.into_data_stream();
    while let Some(chunk) = stream.try_next().await? {
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .context("storage source size overflow")?;
        anyhow::ensure!(
            next <= maximum && next as u64 <= expected,
            "storage source exceeded its declared size"
        );
        bytes.extend_from_slice(&chunk);
    }
    anyhow::ensure!(
        bytes.len() as u64 == expected,
        "storage source ended before its declared size"
    );
    let provider_version = fetcher
        .inspection_provider_version(path, expected, &etag)
        .await?;
    let source = StorageObjectIdentity {
        key: plan.object_key(path)?,
        size: expected,
        etag,
        provider_version,
    };
    Ok(Some((bytes, source)))
}

/// Maximum documentation artifacts verified concurrently inside one Worker
/// batch invocation, staying within Worker subrequest and memory budgets.
const WORKER_DOCUMENTATION_BATCH_CONCURRENCY: usize = 8;

/// Wrapper that records exact narinfo + NAR source bytes consumed while
/// parsing one documentation artifact without issuing a redundant HEAD.
struct CountingDocFetch<'a> {
    fetcher: &'a dyn SurfaceFetch,
    bytes: std::sync::Mutex<u64>,
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl SurfaceFetch for CountingDocFetch<'_> {
    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        anyhow::bail!("documentation inspection requires bounded reads")
    }

    async fn fetch_bounded(&self, path: &str, maximum: usize) -> Result<Option<Vec<u8>>> {
        let body = self.fetcher.fetch_bounded(path, maximum).await?;
        if let Some(body) = &body {
            let mut total = self
                .bytes
                .lock()
                .map_err(|_| anyhow::anyhow!("documentation byte-counter lock is poisoned"))?;
            *total = total
                .checked_add(body.len() as u64)
                .context("documentation source byte count overflowed")?;
        }
        Ok(body)
    }

    fn describe(&self) -> String {
        self.fetcher.describe()
    }
}

async fn inspect_one_documentation(
    fetcher: &dyn SurfaceFetch,
    package_name: &str,
    package_version: &str,
    platform: &str,
    artifact: &aos_registry_format::manifest::NativeArtifactMeta,
) -> Result<(DocumentationInspection, u64)> {
    let counting = CountingDocFetch {
        fetcher,
        bytes: std::sync::Mutex::new(0),
    };
    let (_, document) =
        aos_hub_service::indexer::native_documentation::fetch_native_documentation_content(
            &counting,
            package_name,
            package_version,
            platform,
            artifact,
        )
        .await?;
    let source_bytes = *counting
        .bytes
        .lock()
        .map_err(|_| anyhow::anyhow!("documentation byte-counter lock is poisoned"))?;
    let max_source_bytes = artifact
        .nar_size
        .checked_add(MAX_METADATA_BYTES as u64)
        .context("documentation source byte limit overflowed")?;
    anyhow::ensure!(
        source_bytes >= artifact.nar_size && source_bytes <= max_source_bytes,
        "documentation source byte count is outside signed bounds"
    );
    Ok((
        DocumentationInspection {
            document_sha256: artifact.document_sha256.clone(),
            search: document.search_documents(),
        },
        source_bytes,
    ))
}

pub(crate) async fn inspect_documentation(
    fetcher: &dyn SurfaceFetch,
    package_name: &str,
    package_version: &str,
    platform: &str,
    artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    cursor: usize,
) -> Result<(StorageWorkOutcome, u64)> {
    let (inspection, source_bytes) =
        inspect_one_documentation(fetcher, package_name, package_version, platform, artifact)
            .await?;
    let page = StorageDocumentationPage::from_inspection(&inspection, cursor)?;
    Ok((StorageWorkOutcome::Documentation { page }, source_bytes))
}

/// Verifies a bounded ordered batch of signed documentation artifacts beside
/// storage using bounded concurrency and packs one paginated response.
///
/// # Errors
///
/// Returns an error for an invalid cursor, missing or corrupted narinfo/NAR
/// bytes, mismatched document identity, or source-byte overflow.
pub(crate) async fn inspect_documentation_objects(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    items: &[StorageDocumentationItem],
    cursor: StorageDocumentationBatchCursor,
) -> Result<StorageWorkResult> {
    use futures_util::{StreamExt as _, TryStreamExt as _};

    anyhow::ensure!(
        cursor.item_index < items.len(),
        "documentation batch cursor is outside its item set"
    );

    if cursor.row_cursor > 0 {
        // When resuming mid-item, inspect only the current item first so a
        // multi-page document does not re-fetch all trailing items on every
        // continuation round-trip.
        let current = &items[cursor.item_index];
        let (first_inspection, first_bytes) = inspect_one_documentation(
            fetcher,
            &current.package_name,
            &current.package_version,
            &current.platform,
            &current.artifact,
        )
        .await?;
        let single_page =
            StorageDocumentationPage::from_inspection(&first_inspection, cursor.row_cursor)?;
        if single_page.next_cursor.is_some() || cursor.item_index + 1 == items.len() {
            return paged_documentation_result(plan, &[first_inspection], first_bytes);
        }

        let rest: Vec<(DocumentationInspection, u64)> =
            futures_util::stream::iter(items[cursor.item_index + 1..].iter().map(
                |item| async move {
                    inspect_one_documentation(
                        fetcher,
                        &item.package_name,
                        &item.package_version,
                        &item.platform,
                        &item.artifact,
                    )
                    .await
                },
            ))
            .buffered(WORKER_DOCUMENTATION_BATCH_CONCURRENCY)
            .try_collect()
            .await?;

        let mut inspections = Vec::with_capacity(1 + rest.len());
        inspections.push(first_inspection);
        let mut source_bytes = first_bytes;
        for (inspection, bytes) in rest {
            source_bytes = source_bytes
                .checked_add(bytes)
                .context("documentation batch source byte count overflowed")?;
            inspections.push(inspection);
        }
        return paged_documentation_result(plan, &inspections, source_bytes);
    }

    let results: Vec<(DocumentationInspection, u64)> =
        futures_util::stream::iter(items[cursor.item_index..].iter().map(|item| async move {
            inspect_one_documentation(
                fetcher,
                &item.package_name,
                &item.package_version,
                &item.platform,
                &item.artifact,
            )
            .await
        }))
        .buffered(WORKER_DOCUMENTATION_BATCH_CONCURRENCY)
        .try_collect()
        .await?;

    let mut inspections = Vec::with_capacity(results.len());
    let mut source_bytes = 0_u64;
    for (inspection, bytes) in results {
        source_bytes = source_bytes
            .checked_add(bytes)
            .context("documentation batch source byte count overflowed")?;
        inspections.push(inspection);
    }
    paged_documentation_result(plan, &inspections, source_bytes)
}

pub(super) async fn inspect_oci_range(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
    start: u64,
    end: u64,
) -> Result<(StorageWorkOutcome, u64)> {
    inspect_bounded_range(fetcher, plan, path, start, end, false).await
}

pub(super) async fn inspect_release_catalog_range(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
    start: u64,
    end: u64,
) -> Result<(StorageWorkOutcome, u64)> {
    inspect_bounded_range(fetcher, plan, path, start, end, true).await
}

async fn inspect_bounded_range(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
    start: u64,
    end: u64,
    release_catalog: bool,
) -> Result<(StorageWorkOutcome, u64)> {
    use futures_util::TryStreamExt as _;

    let Some(read) = fetcher.fetch_stream(path, Some((start, end))).await? else {
        return Ok((StorageWorkOutcome::NotFound, 0));
    };
    anyhow::ensure!(
        read.range == Some((start, end)) && end < read.total,
        "storage provider returned a different bounded range"
    );
    if release_catalog {
        anyhow::ensure!(
            read.total <= aos_hub_db::storage_work::MAX_RELEASE_CATALOG_BYTES as u64,
            "release catalog ({} bytes) exceeds its {} byte storage-work size limit",
            read.total,
            aos_hub_db::storage_work::MAX_RELEASE_CATALOG_BYTES
        );
    }
    let etag = read
        .strong_etag
        .context("storage bounded range has no strong ETag")?;
    let expected = end - start + 1;
    let mut bytes = Vec::new();
    let mut stream = read.body.into_data_stream();
    while let Some(chunk) = stream.try_next().await? {
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .context("bounded range size overflow")?;
        anyhow::ensure!(
            next <= MAX_OCI_RANGE_BYTES && next as u64 <= expected,
            "bounded range exceeded its signed length"
        );
        bytes.extend_from_slice(&chunk);
    }
    anyhow::ensure!(
        bytes.len() as u64 == expected,
        "bounded range ended before its signed length"
    );
    let source = StorageObjectIdentity {
        key: plan.object_key(path)?,
        size: read.total,
        etag,
        provider_version: None,
    };
    let content_base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let outcome = if release_catalog {
        StorageWorkOutcome::ReleaseCatalogRange {
            guarded_source: None,
            source,
            start,
            end,
            content_base64,
        }
    } else {
        StorageWorkOutcome::OciRange {
            guarded_source: None,
            source,
            start,
            end,
            content_base64,
        }
    };
    Ok((outcome, expected))
}

pub(super) async fn hash_oci_range(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
    start: u64,
    end: u64,
    total: u64,
    strong_etag: &str,
    expected_provider_version: Option<&str>,
    sha256_state: &aos_hub_db::db::OciSha256State,
) -> Result<(StorageWorkOutcome, u64)> {
    let requested_bytes = end - start + 1;
    let Some(chunk) = fetcher
        .inventory_chunk_bounded(path, start, total, requested_bytes)
        .await?
    else {
        return Ok((StorageWorkOutcome::NotFound, 0));
    };
    anyhow::ensure!(
        chunk.total == total
            && chunk.range == (start, end)
            && chunk.strong_etag == strong_etag
            && chunk.provider_version.as_deref() == expected_provider_version
            && chunk.bytes.len() as u64 == requested_bytes
            && chunk.bytes.len() <= MAX_OCI_HASH_RANGE_BYTES,
        "storage OCI inventory range changed identity or length"
    );
    let mut next_state = sha256_state.clone();
    next_state.update(&chunk.bytes)?;
    Ok((
        StorageWorkOutcome::OciRangeHashed {
            guarded_source: None,
            source: StorageObjectIdentity {
                key: plan.object_key(path)?,
                size: chunk.total,
                etag: chunk.strong_etag,
                provider_version: chunk.provider_version,
            },
            start,
            end,
            sha256_state: next_state,
        },
        requested_bytes,
    ))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod documentation_batch_tests {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSurface {
        objects: BTreeMap<String, Vec<u8>>,
        fetches_by_path: std::sync::Mutex<BTreeMap<String, usize>>,
        head_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for CountingSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            panic!("unexpected unbounded fetch for {path}")
        }

        async fn size(&self, _path: &str) -> Result<Option<u64>> {
            self.head_calls.fetch_add(1, Ordering::SeqCst);
            panic!("documentation inspection must not issue redundant HEAD calls")
        }

        async fn fetch_bounded(&self, path: &str, max_bytes: usize) -> Result<Option<Vec<u8>>> {
            *self
                .fetches_by_path
                .lock()
                .unwrap()
                .entry(path.to_owned())
                .or_insert(0) += 1;
            match self.objects.get(path) {
                Some(bytes) => {
                    anyhow::ensure!(bytes.len() <= max_bytes, "oversized object {path}");
                    Ok(Some(bytes.clone()))
                }
                None => Ok(None),
            }
        }

        fn describe(&self) -> String {
            "worker-doc-batch-test".into()
        }
    }

    fn nar_string(nar: &mut Vec<u8>, bytes: &[u8]) {
        nar.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        nar.extend_from_slice(bytes);
        while nar.len() % 8 != 0 {
            nar.push(0);
        }
    }

    fn build_doc_item(
        objects: &mut BTreeMap<String, Vec<u8>>,
        pkg: &str,
        hash_char: char,
        option_count: usize,
        desc_pad: usize,
    ) -> (StorageDocumentationItem, u64) {
        let mut options = Vec::with_capacity(option_count);
        let pad = "x".repeat(desc_pad);
        for i in 0..option_count {
            options.push(format!(
                r#"{{"path":["services","{pkg}","opt{i}"],"owner":"{pkg}","description":"Option {i} {pad}","type":{{"kind":"bool"}},"visibility":"public","readOnly":false,"extensible":false,"hasDefault":true}}"#
            ));
        }
        let doc_json = format!(
            r#"{{"schema":"aos.module.documentation","scope":["package","{pkg}"],"system":"x86_64-linux","packages":[{{"name":"{pkg}","version":"1.0.0"}}],"options":[{}],"abilities":{{}}}}"#,
            options.join(",")
        )
        .into_bytes();
        let mut nar = Vec::new();
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"options.json",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"contents",
            doc_json.as_slice(),
            b")",
            b")",
            b")",
        ] {
            nar_string(&mut nar, token);
        }
        let store_hash: String = std::iter::repeat_n(hash_char, 32).collect();
        let store_path = format!("/nix/store/{store_hash}-{pkg}-options");
        let nar_digest = hex::encode(Sha256::digest(&nar));
        let nar_hash = format!("sha256:{nar_digest}");
        let doc_sha = format!("sha256:{}", hex::encode(Sha256::digest(&doc_json)));
        let nar_url = format!("nar/{store_hash}.nar");
        let narinfo = format!(
            "StorePath: {store_path}\nURL: {nar_url}\nCompression: none\nFileHash: {nar_hash}\nFileSize: {}\nNarHash: {nar_hash}\nNarSize: {}\nReferences:\n",
            nar.len(),
            nar.len()
        )
        .into_bytes();
        let total_source_bytes = (narinfo.len() + nar.len()) as u64;
        objects.insert(format!("{store_hash}.narinfo"), narinfo);
        objects.insert(nar_url, nar.clone());

        (
            StorageDocumentationItem {
                package_name: pkg.to_owned(),
                package_version: "1.0.0".to_owned(),
                platform: "x86_64-linux".to_owned(),
                artifact: aos_registry_format::manifest::NativeArtifactMeta {
                    store_path,
                    nar_hash,
                    nar_size: nar.len() as u64,
                    references: Vec::new(),
                    document_sha256: doc_sha,
                    document_size: doc_json.len() as u64,
                },
            },
            total_source_bytes,
        )
    }

    fn batch_plan(
        items: &[StorageDocumentationItem],
        cursor: StorageDocumentationBatchCursor,
    ) -> StorageWorkPlan {
        StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "worker-doc-test".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 1,
            placement_resource_version: 1,
            binding_id: 1,
            binding_resource_version: 1,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "reg".into(),
            operation: StorageWorkOperation::InspectDocumentationObjects {
                items: items.to_vec(),
                cursor,
            },
        }
    }

    #[tokio::test]
    async fn inspect_documentation_objects_batches_counts_source_bytes_and_avoids_head() {
        let mut objects = BTreeMap::new();
        let (item_a, bytes_a) = build_doc_item(&mut objects, "alpha", '1', 3, 16);
        let (item_b, bytes_b) = build_doc_item(&mut objects, "beta", '2', 2, 16);
        let surface = CountingSurface {
            objects,
            fetches_by_path: std::sync::Mutex::new(BTreeMap::new()),
            head_calls: AtomicUsize::new(0),
        };
        let items = vec![item_a, item_b];
        let plan = batch_plan(&items, StorageDocumentationBatchCursor::default());

        let result = inspect_documentation_objects(
            &surface,
            &plan,
            &items,
            StorageDocumentationBatchCursor::default(),
        )
        .await
        .unwrap();
        assert_eq!(surface.head_calls.load(Ordering::SeqCst), 0);
        assert_eq!(result.source_bytes, bytes_a + bytes_b);
        let StorageWorkOutcome::DocumentationObjects { page } = result.outcome else {
            panic!("expected DocumentationObjects outcome");
        };
        page.validate(&plan, result.source_bytes).unwrap();
        assert_eq!(page.entries.len(), 2);
        assert!(page.next_cursor.is_none());
        assert!(page.entries.iter().all(|entry| entry.complete));
    }

    #[tokio::test]
    async fn inspect_documentation_objects_mid_item_continuation_skips_trailing_items() {
        let mut objects = BTreeMap::new();
        // ~280 options x ~1.1 KiB each = ~300 KiB > 2 pages for item 0 alone.
        let (item_large, _) = build_doc_item(&mut objects, "large", '3', 280, 900);
        let (item_trailing, _) = build_doc_item(&mut objects, "trailing", '4', 2, 16);
        let trailing_narinfo = format!("{}.narinfo", "4".repeat(32));
        let surface = CountingSurface {
            objects,
            fetches_by_path: std::sync::Mutex::new(BTreeMap::new()),
            head_calls: AtomicUsize::new(0),
        };
        let items = vec![item_large, item_trailing];

        // Page 1 starts at (0, 0).
        let plan1 = batch_plan(&items, StorageDocumentationBatchCursor::default());
        let res1 = inspect_documentation_objects(
            &surface,
            &plan1,
            &items,
            StorageDocumentationBatchCursor::default(),
        )
        .await
        .unwrap();
        let StorageWorkOutcome::DocumentationObjects { page: page1 } = res1.outcome else {
            panic!("expected DocumentationObjects outcome");
        };
        page1.validate(&plan1, res1.source_bytes).unwrap();
        let cursor2 = page1
            .next_cursor
            .expect("large doc must span multiple pages");
        assert_eq!(cursor2.item_index, 0);
        assert!(cursor2.row_cursor > 0);

        // Reset fetch counters and request mid-item continuation page 2.
        surface.fetches_by_path.lock().unwrap().clear();
        let plan2 = batch_plan(&items, cursor2);
        let res2 = inspect_documentation_objects(&surface, &plan2, &items, cursor2)
            .await
            .unwrap();
        let StorageWorkOutcome::DocumentationObjects { page: page2 } = res2.outcome else {
            panic!("expected DocumentationObjects outcome");
        };
        page2.validate(&plan2, res2.source_bytes).unwrap();
        assert_eq!(page2.entries.len(), 1);
        assert!(!page2.entries[0].complete);
        assert_eq!(
            surface
                .fetches_by_path
                .lock()
                .unwrap()
                .get(&trailing_narinfo)
                .copied()
                .unwrap_or(0),
            0,
            "mid-item continuation that fills a page must not re-fetch trailing batch items"
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod canonical_image_metadata_tests {
    use super::*;
    use aos_hub_db::storage_work::{MAX_RESULT_BYTES, StorageWorkOperation};
    use aos_hub_service::fetch::StreamedRead;
    use std::collections::BTreeMap;

    struct StreamSurface {
        objects: BTreeMap<String, Vec<u8>>,
        oversized_declared: Option<(String, u64)>,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for StreamSurface {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            panic!("canonical image metadata inspection must stream bounded source for {path}")
        }

        async fn fetch_stream(
            &self,
            path: &str,
            range: Option<(u64, u64)>,
        ) -> Result<Option<StreamedRead>> {
            assert!(range.is_none());
            if let Some((oversized_path, total)) = &self.oversized_declared
                && oversized_path == path
            {
                return Ok(Some(StreamedRead {
                    body: axum::body::Body::empty(),
                    total: *total,
                    range: None,
                    strong_etag: Some("\"etag-oversized\"".into()),
                    snapshot_lease_id: None,
                }));
            }
            let Some(bytes) = self.objects.get(path) else {
                return Ok(None);
            };
            Ok(Some(StreamedRead {
                body: axum::body::Body::from(bytes.clone()),
                total: bytes.len() as u64,
                range: None,
                strong_etag: Some("\"etag-canonical-meta\"".into()),
                snapshot_lease_id: None,
            }))
        }

        fn describe(&self) -> String {
            "worker-canonical-image-meta-test".into()
        }
    }

    fn metadata_plan(path: &str) -> StorageWorkPlan {
        StorageWorkPlan {
            version: 1,
            plan_id: "b".repeat(32),
            operation_id: None,
            deployment_id: "worker-meta-test".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 2,
            placement_resource_version: 3,
            binding_id: 4,
            binding_resource_version: 5,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "tenant/main".into(),
            operation: StorageWorkOperation::InspectCanonicalImageMetadata { path: path.into() },
        }
    }

    fn large_canonical_metadata(extra_bytes: usize) -> Vec<u8> {
        let sha = format!("sha256:{}", "c".repeat(64));
        serde_json::to_vec(&serde_json::json!({
            "schema_version": "aos.image.metadata/v2",
            "version": "2026.9.0",
            "release_id": "2026.9.0",
            "platform": "x86_64-linux",
            "system_variant": "server",
            "capabilities": {
                "embedded_manifest_blob": "a".repeat(extra_bytes),
            },
            "disk": {
                "disk_guid": "11111111-1111-1111-1111-111111111111",
                "logical": {
                    "id": "logical-disk",
                    "path": "image.logical.raw",
                    "size_bytes": 10_000_000_u64,
                    "sha256": sha,
                }
            },
            "formats": [
                {
                    "id": "raw",
                    "path": "aos.raw.zst",
                    "size_bytes": 2_000_000_u64,
                    "sha256": sha,
                },
                {
                    "id": "qcow2",
                    "path": "aos.qcow2",
                    "size_bytes": 3_000_000_u64,
                    "sha256": sha,
                }
            ]
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn inspect_canonical_image_metadata_projects_large_document_and_validates_bounds() {
        let path = "releases/edge/2026.9.0/images/server/x86_64-linux/metadata";
        let raw = large_canonical_metadata(512 * 1024);
        assert!(raw.len() > 512 * 1024);
        let expected_sha256 = hex::encode(Sha256::digest(&raw));

        let mut objects = BTreeMap::new();
        objects.insert(path.to_owned(), raw.clone());
        let surface = StreamSurface {
            objects,
            oversized_declared: None,
        };
        let plan = metadata_plan(path);

        let (outcome, source_bytes) = inspect_canonical_image_metadata(&surface, &plan, path)
            .await
            .unwrap();
        assert_eq!(source_bytes, raw.len() as u64);

        let result = StorageWorkResult {
            plan_id: plan.plan_id.clone(),
            placement_id: plan.placement_id,
            placement_resource_version: plan.placement_resource_version,
            binding_id: plan.binding_id,
            binding_resource_version: plan.binding_resource_version,
            source_bytes,
            versioned_sources: Vec::new(),
            outcome,
        };
        let wire = serde_json::to_vec(&result).unwrap();
        assert!(
            wire.len() < 4096 && wire.len() <= MAX_RESULT_BYTES,
            "projected response must remain compact ({} bytes)",
            wire.len()
        );
        aos_hub_native::storage_work::validate_result_for_test(&plan, &result).unwrap();

        let StorageWorkOutcome::CanonicalImageMetadata {
            source,
            sha256,
            metadata,
        } = result.outcome
        else {
            panic!("expected CanonicalImageMetadata outcome");
        };
        assert_eq!(source.size, raw.len() as u64);
        assert_eq!(source.key, format!("tenant/main/{path}"));
        assert_eq!(sha256, expected_sha256);
        assert_eq!(metadata.version, "2026.9.0");
        assert_eq!(metadata.platform, "x86_64-linux");
        assert_eq!(metadata.system_variant, "server");
        assert_eq!(metadata.formats.len(), 2);

        // Missing object returns NotFound with zero source bytes.
        let missing = StreamSurface {
            objects: BTreeMap::new(),
            oversized_declared: None,
        };
        let (outcome, missing_bytes) = inspect_canonical_image_metadata(&missing, &plan, path)
            .await
            .unwrap();
        assert_eq!(outcome, StorageWorkOutcome::NotFound);
        assert_eq!(missing_bytes, 0);

        // Object declared larger than 4 MiB fails closed before buffering.
        let oversized = StreamSurface {
            objects: BTreeMap::new(),
            oversized_declared: Some((
                path.to_owned(),
                MAX_CANONICAL_IMAGE_METADATA_BYTES as u64 + 1,
            )),
        };
        assert!(
            inspect_canonical_image_metadata(&oversized, &plan, path)
                .await
                .is_err()
        );

        // Malformed JSON fails closed.
        let mut malformed_objects = BTreeMap::new();
        malformed_objects.insert(path.to_owned(), b"{not valid json".to_vec());
        let malformed = StreamSurface {
            objects: malformed_objects,
            oversized_declared: None,
        };
        assert!(
            inspect_canonical_image_metadata(&malformed, &plan, path)
                .await
                .is_err()
        );
    }
}
