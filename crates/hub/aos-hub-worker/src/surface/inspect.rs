//! Bounded git, documentation, and OCI range inspection over surface fetchers.

use anyhow::{Context as _, Result};
use base64::Engine as _;

use aos_hub_db::storage_work::{
    StorageDocumentationPage, StorageGitObjectProjection, StorageObjectIdentity,
    StorageWorkOutcome, StorageWorkPlan, MAX_GIT_INSPECTION_CONTENT_BYTES, MAX_METADATA_BYTES,
    MAX_OCI_HASH_RANGE_BYTES, MAX_OCI_RANGE_BYTES,
};
use aos_hub_model::storage::DocumentationInspection;
use aos_hub_service::fetch::SurfaceFetch;
use aos_registry_format::{object, object_bundle};

pub(crate) async fn inspect_git_objects(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oids: &[String],
) -> Result<(StorageWorkOutcome, u64)> {
    inspect_git_objects_with_policy(fetcher, plan, oids, false).await
}

/// Projects a guarded batch within its retained source buffer budget.
///
/// # Errors
/// Propagates source, OID, decoding and bounded result failures.
pub(crate) async fn inspect_guarded_git_objects(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oids: &[String],
) -> Result<(StorageWorkOutcome, u64)> {
    inspect_git_objects_with_policy(fetcher, plan, oids, true).await
}

async fn inspect_git_objects_with_policy(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oids: &[String],
    guarded: bool,
) -> Result<(StorageWorkOutcome, u64)> {
    let mut shards = std::collections::BTreeMap::<&str, Vec<&str>>::new();
    for oid in oids {
        shards.entry(&oid[..2]).or_default().push(oid);
    }
    let reads = shards
        .into_iter()
        .map(|(shard, oids)| inspect_git_shard(fetcher, plan, shard, oids, guarded));
    let inspections = if guarded {
        crate::external_object::collect_guarded_git_reads(reads, 2).await?
    } else {
        futures_util::future::try_join_all(reads).await?
    };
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
    inspect_git_object_with_policy(fetcher, plan, oid, false).await
}

/// Projects one guarded Git object within the compact reply's content limit.
///
/// # Errors
/// Propagates source, OID, decoding and bounded result failures.
pub(crate) async fn inspect_guarded_git_object(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oid: &str,
) -> Result<(Option<StorageGitObjectProjection>, u64)> {
    inspect_git_object_with_policy(fetcher, plan, oid, true).await
}

async fn inspect_git_object_with_policy(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    oid: &str,
    guarded: bool,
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
    Ok((
        Some(project_git_loose(oid, &loose, source, guarded)?),
        source_bytes,
    ))
}

async fn inspect_git_shard(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    shard: &str,
    oids: Vec<&str>,
    guarded: bool,
) -> Result<(Vec<Option<StorageGitObjectProjection>>, u64)> {
    let shard_path = object_bundle::shard_path(shard)?;
    let bundled =
        read_bounded_source(fetcher, plan, &shard_path, object_bundle::MAX_BUNDLE_BYTES).await?;
    let bundle_bytes = bundled.as_ref().map_or(0, |(_, source)| source.size);
    let entries = match bundled.as_ref() {
        Some((bytes, _)) => match object_bundle::decode(shard, bytes) {
            Ok(entries) => entries
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
            Err(error) => {
                tracing::warn!(%shard_path, error = %format!("{error:#}"), "ignoring invalid Git bundle shard");
                std::collections::BTreeMap::new()
            }
        },
        None => std::collections::BTreeMap::new(),
    };
    let reads = oids.into_iter().map(|oid| async {
        let oid_value = object::Oid::from_hex(oid)?;
        if let (Some(loose), Some((_, source))) = (entries.get(&oid_value), bundled.as_ref()) {
            return Ok::<_, anyhow::Error>((
                Some(project_git_loose(oid, loose, source.clone(), guarded)?),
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
        Ok((
            Some(project_git_loose(oid, &loose, source, guarded)?),
            source_bytes,
        ))
    });
    let inspections = if guarded {
        crate::external_object::collect_guarded_git_reads(reads, 1).await?
    } else {
        futures_util::future::try_join_all(reads).await?
    };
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
    guarded: bool,
) -> Result<StorageGitObjectProjection> {
    let oid_value = object::Oid::from_hex(oid)?;
    // A successful projection already requires this content bound. Guarded
    // readers reserve framing space before inflation instead of allocating a
    // full 64MiB object just to reject its oversized compact reply afterwards.
    let (kind, content) = if guarded {
        crate::external_object::decode_guarded_git_projection(loose, oid_value)?
    } else {
        object::decode_loose(loose, Some(oid_value))?
    };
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

pub(crate) async fn inspect_documentation(
    fetcher: &dyn SurfaceFetch,
    package_name: &str,
    package_version: &str,
    platform: &str,
    artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    cursor: usize,
) -> Result<(StorageWorkOutcome, u64)> {
    let store_hash = aos_registry_format::store::store_path_hash(&artifact.store_path)?;
    let narinfo_key = format!("{store_hash}.narinfo");
    let narinfo_size = fetcher
        .size(&narinfo_key)
        .await?
        .context("documentation narinfo disappeared before inspection")?;
    anyhow::ensure!(
        narinfo_size <= MAX_METADATA_BYTES as u64,
        "documentation narinfo exceeds the metadata limit"
    );
    let (_, document) =
        aos_hub_service::indexer::native_documentation::fetch_native_documentation_content(
            fetcher,
            package_name,
            package_version,
            platform,
            artifact,
        )
        .await?;
    let source_bytes = narinfo_size
        .checked_add(artifact.nar_size)
        .context("documentation source byte count overflowed")?;
    let inspection = DocumentationInspection {
        document_sha256: artifact.document_sha256.clone(),
        search: document.search_documents(),
    };
    let page = StorageDocumentationPage::from_inspection(&inspection, cursor)?;
    Ok((StorageWorkOutcome::Documentation { page }, source_bytes))
}

pub(super) async fn inspect_oci_range(
    fetcher: &dyn SurfaceFetch,
    plan: &StorageWorkPlan,
    path: &str,
    start: u64,
    end: u64,
) -> Result<(StorageWorkOutcome, u64)> {
    use futures_util::TryStreamExt as _;

    let Some(read) = fetcher.fetch_stream(path, Some((start, end))).await? else {
        return Ok((StorageWorkOutcome::NotFound, 0));
    };
    anyhow::ensure!(
        read.range == Some((start, end)) && end < read.total,
        "storage provider returned a different OCI range"
    );
    let etag = read
        .strong_etag
        .context("storage OCI range has no strong ETag")?;
    let expected = end - start + 1;
    let mut bytes = Vec::new();
    let mut stream = read.body.into_data_stream();
    while let Some(chunk) = stream.try_next().await? {
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .context("OCI range size overflow")?;
        anyhow::ensure!(
            next <= MAX_OCI_RANGE_BYTES && next as u64 <= expected,
            "OCI range exceeded its signed length"
        );
        bytes.extend_from_slice(&chunk);
    }
    anyhow::ensure!(
        bytes.len() as u64 == expected,
        "OCI range ended before its signed length"
    );
    Ok((
        StorageWorkOutcome::OciRange {
            guarded_source: None,
            source: StorageObjectIdentity {
                key: plan.object_key(path)?,
                size: read.total,
                etag,
                provider_version: None,
            },
            start,
            end,
            content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        },
        expected,
    ))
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

