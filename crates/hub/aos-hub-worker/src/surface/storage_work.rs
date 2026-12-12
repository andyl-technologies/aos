//! Storage-work execution for deployment R2 and external S3-compatible placements.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use worker::Env;

use aos_hub_db::storage_work::{
    MAX_METADATA_BYTES, StorageBindingPublication, StorageObjectIdentity, StorageWorkOperation,
    StorageWorkOutcome, StorageWorkPlan, StorageWorkResult,
};
use aos_hub_service::fetch::SurfaceFetch;
use aos_hub_service::s3surface::{Method as S3Method, S3Surface};
use aos_hub_service::surface_write::SurfaceWrite;

use crate::consoleports::WorkerEgressClient;
use crate::keymap;
use crate::r2_adapter::{R2Contract, R2HeadObject};

use super::inspect::{
    hash_oci_range, inspect_documentation, inspect_git_object, inspect_git_objects,
    inspect_oci_range, read_bounded_source,
};
use super::metadata_batch;
use super::r2::{R2SurfaceFetch, WorkerR2BucketAdapter, r2_copy_stream};
use super::s3::{S3SurfaceFetch, S3Write};

/// Executes admitted external-storage work through the same S3 signing path
/// used by Worker-only mode. The bounded metadata and probe writes are
/// idempotent; multipart creation returns the provider upload identity to its
/// caller for durable recovery.
///
/// # Errors
///
/// Returns an error when the published binding, selected credential, provider
/// response, or observed object identity violates its signed plan.
pub(crate) async fn execute_external_storage_work(
    env: &Env,
    plan: &StorageWorkPlan,
    publication: &StorageBindingPublication,
    signal: &worker::web_sys::AbortSignal,
) -> Result<Option<StorageWorkResult>> {
    if matches!(plan.operation, StorageWorkOperation::DeleteIfMatches { .. }) {
        return crate::external_object::execute_delete_plan(
            env,
            plan,
            publication,
            Some(signal.clone()),
        )
        .await
        .map(Some);
    }
    let probe = match &plan.operation {
        StorageWorkOperation::PutProbe { path, .. }
        | StorageWorkOperation::Head { path }
        | StorageWorkOperation::InspectSha256 { path, .. } => {
            aos_hub_db::storage_work::admitted_probe_path(path)
        }
        _ => false,
    };
    if probe {
        if let Some(result) =
            crate::external_object::execute_probe_plan(env, plan, publication, Some(signal.clone()))
                .await?
        {
            return Ok(Some(result));
        }
    }
    if let Some(result) =
        crate::external_object::execute_inspection(env, plan, publication, signal).await?
    {
        return Ok(Some(result));
    }
    if let Some(result) =
        crate::external_object::execute_scan_read(env, plan, publication, signal).await?
    {
        return Ok(Some(result));
    }
    crate::external_object::deny_legacy(env, &publication.snapshot)?;
    let now = aos_hub_model::clock::now_unix_secs();
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    publication.snapshot.authorizes(plan, &deployment_id, now)?;
    let purpose = match &plan.operation {
        StorageWorkOperation::ListPage { .. } => "list",
        StorageWorkOperation::Head { .. }
        | StorageWorkOperation::InspectSha256 { .. }
        | StorageWorkOperation::InspectMetadata { .. }
        | StorageWorkOperation::InspectMetadataObjects { .. }
        | StorageWorkOperation::InspectGitObject { .. }
        | StorageWorkOperation::InspectGitObjects { .. }
        | StorageWorkOperation::FilterGitTreeEntries { .. }
        | StorageWorkOperation::InspectDocumentation { .. }
        | StorageWorkOperation::InspectDocumentationContent { .. }
        | StorageWorkOperation::InspectOciRange { .. }
        | StorageWorkOperation::HashOciRange { .. } => "read",
        StorageWorkOperation::PutMetadata { .. }
        | StorageWorkOperation::PutProbe { .. }
        | StorageWorkOperation::CreateMultipart { .. }
        | StorageWorkOperation::CompleteMultipart { .. }
        | StorageWorkOperation::AbortMultipart { .. } => "write",
        StorageWorkOperation::DeleteProbe { .. } => "delete",
        _ => return Ok(None),
    };
    let credential = if publication.snapshot.access_mode == "private" {
        let selector = plan
            .credential_references
            .iter()
            .find(|selector| selector.purpose == purpose)
            .context("external storage plan has no purpose credential")?;
        Some(publication.credential_text(selector, &deployment_id, now)?)
    } else {
        None
    };
    let surface = S3Surface::from_snapshot(
        &publication.snapshot,
        &deployment_id,
        &plan.placement_prefix,
        credential.as_ref().map(|value| value.as_str()),
        now,
    )?;

    let egress = Arc::new(WorkerEgressClient::direct());
    if matches!(purpose, "write" | "delete") {
        let writer = S3Write { surface, egress };
        let outcome = match &plan.operation {
            StorageWorkOperation::PutMetadata {
                path,
                content_base64,
                ..
            } => {
                let bytes = base64::engine::general_purpose::STANDARD.decode(content_base64)?;
                writer.write(path, &bytes).await?;
                StorageWorkOutcome::MetadataWritten
            }
            StorageWorkOperation::PutProbe {
                path,
                content_base64,
            } => {
                let bytes = base64::engine::general_purpose::STANDARD.decode(content_base64)?;
                writer.write(path, &bytes).await?;
                StorageWorkOutcome::ProbeAcknowledged
            }
            StorageWorkOperation::DeleteProbe { path } => {
                writer.delete(path).await?;
                StorageWorkOutcome::ProbeAcknowledged
            }
            StorageWorkOperation::CreateMultipart { path } => {
                let upload_id = writer.create_multipart(path).await?;
                StorageWorkOutcome::MultipartCreated { upload_id }
            }
            StorageWorkOperation::CompleteMultipart {
                path,
                upload_id,
                parts,
            } => {
                writer.complete_multipart(path, upload_id, parts).await?;
                let read_credential = if publication.snapshot.access_mode == "private" {
                    let selector = plan
                        .credential_references
                        .iter()
                        .find(|selector| selector.purpose == "read")
                        .context("external multipart completion has no read credential")?;
                    Some(publication.credential_text(selector, &deployment_id, now)?)
                } else {
                    None
                };
                let read_surface = S3Surface::from_snapshot(
                    &publication.snapshot,
                    &deployment_id,
                    &plan.placement_prefix,
                    read_credential.as_ref().map(|value| value.as_str()),
                    now,
                )?;
                let fetcher = S3SurfaceFetch {
                    surface: read_surface,
                    egress: Arc::clone(&writer.egress),
                };
                let object = fetcher
                    .delivery_head(path)
                    .await?
                    .context("completed S3 multipart object is missing")?;
                StorageWorkOutcome::MultipartCompleted {
                    object: StorageObjectIdentity {
                        key: plan.object_key(path)?,
                        size: object.size,
                        etag: object.strong_etag,
                        provider_version: None,
                    },
                }
            }
            StorageWorkOperation::AbortMultipart { path, upload_id } => {
                let outcome = writer.abort_multipart(path, upload_id).await?;
                StorageWorkOutcome::MultipartAborted { outcome }
            }
            _ => anyhow::bail!("external mutation purpose differs from its operation"),
        };
        return Ok(Some(storage_work_result(plan, outcome, 0)));
    }
    let fetcher = S3SurfaceFetch {
        surface,
        egress: Arc::clone(&egress),
    };
    let (outcome, source_bytes) = match &plan.operation {
        StorageWorkOperation::VerifyPreparedGitIndex { .. }
        | StorageWorkOperation::PutPreparedControl { .. } => {
            anyhow::bail!("prepared controls require their framed signed request");
        }
        StorageWorkOperation::Head { path } => {
            let url = fetcher.surface.object_url(S3Method::Head, path, now)?;
            let response = egress
                .send(&url, "HEAD", None, None, None, None, None)
                .await
                .context("external storage HEAD failed")?;
            let outcome = if response.status_code() == 404 {
                StorageWorkOutcome::NotFound
            } else {
                anyhow::ensure!(
                    response.status_code() == 200,
                    "external storage HEAD returned HTTP {}",
                    response.status_code()
                );
                let size = response
                    .headers()
                    .get("content-length")?
                    .context("external storage HEAD has no Content-Length")?
                    .parse::<u64>()
                    .context("external storage HEAD has an invalid Content-Length")?;
                let etag = response
                    .headers()
                    .get("etag")?
                    .context("external storage HEAD has no ETag")?;
                let etag = aos_hub_model::delivery_http::strong_if_match_etag(&etag)?;
                StorageWorkOutcome::Head {
                    guarded_source: None,
                    guard_incarnation: None,
                    object: StorageObjectIdentity {
                        key: plan.object_key(path)?,
                        size,
                        etag,
                        provider_version: None,
                    },
                }
            };
            (outcome, 0)
        }
        StorageWorkOperation::ListPage {
            prefix,
            cursor,
            limit,
        } => {
            let url =
                fetcher
                    .surface
                    .list_url_with_prefix(prefix, cursor.as_deref(), *limit, now)?;
            let mut response = egress
                .send(&url, "GET", None, None, None, None, None)
                .await
                .context("external storage listing failed")?;
            anyhow::ensure!(
                response.status_code() == 200,
                "external storage listing returned HTTP {}",
                response.status_code()
            );
            let body = crate::consoleports::read_response_capped(
                &mut response,
                aos_hub_service::s3surface::WORKER_MAX_S3_LIST_PAGE_BYTES,
                "external S3 ListObjectsV2",
            )
            .await?;
            let xml = std::str::from_utf8(&body).context("external S3 listing is not UTF-8")?;
            let (listed, next, truncated) =
                aos_hub_service::s3surface::parse_list_objects_v2_evidence(xml)?;
            anyhow::ensure!(
                listed.len() <= *limit,
                "external S3 listing exceeds the signed page limit"
            );
            let mut objects = Vec::with_capacity(listed.len());
            for listed_object in listed {
                let relative = fetcher
                    .surface
                    .relative_from_key(&listed_object.key)
                    .context("external S3 listing escaped the placement prefix")?;
                anyhow::ensure!(
                    relative.starts_with(prefix),
                    "external S3 listing escaped the signed key prefix"
                );
                if relative.is_empty() {
                    continue;
                }
                objects.push(StorageObjectIdentity {
                    key: plan.object_key(&relative)?,
                    size: listed_object.size,
                    etag: listed_object.strong_etag,
                    provider_version: None,
                });
            }
            let cursor = if truncated {
                Some(next.context("external S3 listing has no continuation token")?)
            } else {
                None
            };
            (StorageWorkOutcome::ListPage { objects, cursor }, 0)
        }
        StorageWorkOperation::InspectSha256 {
            path,
            expected_sha256,
            max_source_bytes,
        } => {
            let Some(evidence) = fetcher
                .inventory_evidence_bounded(path, *max_source_bytes)
                .await?
            else {
                return Ok(Some(storage_work_result(
                    plan,
                    StorageWorkOutcome::NotFound,
                    0,
                )));
            };
            let sha256 = hex::encode(evidence.sha256);
            if let Some(expected) = expected_sha256 {
                anyhow::ensure!(
                    sha256.eq_ignore_ascii_case(expected),
                    "external object SHA-256 does not match the plan"
                );
            }
            let size = u64::try_from(evidence.size).context("external object size is negative")?;
            let etag = evidence
                .strong_etag
                .context("external object has no strong ETag")?;
            (
                StorageWorkOutcome::Sha256Evidence {
                    object: StorageObjectIdentity {
                        key: plan.object_key(path)?,
                        size,
                        etag,
                        provider_version: evidence.provider_version,
                    },
                    sha256,
                },
                size,
            )
        }
        StorageWorkOperation::InspectMetadata { path } => {
            let Some((bytes, source)) =
                read_bounded_source(&fetcher, plan, path, MAX_METADATA_BYTES).await?
            else {
                return Ok(Some(storage_work_result(
                    plan,
                    StorageWorkOutcome::NotFound,
                    0,
                )));
            };
            let source_bytes = source.size;
            (
                StorageWorkOutcome::Metadata {
                    source,
                    content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                },
                source_bytes,
            )
        }
        StorageWorkOperation::InspectMetadataObjects { paths, cursor } => {
            return Ok(Some(
                metadata_batch::inspect(&fetcher, plan, paths, *cursor).await?,
            ));
        }
        StorageWorkOperation::InspectGitObject { oid } => {
            let (projection, source_bytes) = inspect_git_object(&fetcher, plan, oid).await?;
            let Some(projection) = projection else {
                return Ok(Some(storage_work_result(
                    plan,
                    StorageWorkOutcome::NotFound,
                    source_bytes,
                )));
            };
            (
                StorageWorkOutcome::GitObject {
                    source: projection.source,
                    oid: projection.oid,
                    object_kind: projection.object_kind,
                    content_base64: projection.content_base64,
                },
                source_bytes,
            )
        }
        StorageWorkOperation::InspectGitObjects { oids } => {
            let (outcome, source_bytes) = inspect_git_objects(&fetcher, plan, oids).await?;
            (outcome, source_bytes)
        }
        StorageWorkOperation::FilterGitTreeEntries { oid, names, cursor } => {
            crate::tree_projection::inspect(&fetcher, plan, oid, names, cursor.as_ref()).await?
        }
        StorageWorkOperation::InspectDocumentation {
            package_name,
            package_version,
            platform,
            artifact,
            cursor,
        } => {
            inspect_documentation(
                &fetcher,
                package_name,
                package_version,
                platform,
                artifact,
                *cursor,
            )
            .await?
        }
        StorageWorkOperation::InspectDocumentationContent {
            package_name,
            package_version,
            platform,
            artifact,
        } => {
            crate::documentation_projection::inspect_content(
                &fetcher,
                package_name,
                package_version,
                platform,
                artifact,
            )
            .await?
        }
        StorageWorkOperation::InspectOciRange { path, start, end } => {
            inspect_oci_range(&fetcher, plan, path, *start, *end).await?
        }
        StorageWorkOperation::HashOciRange {
            path,
            start,
            end,
            total,
            strong_etag,
            expected_provider_version,
            sha256_state,
            ..
        } => {
            hash_oci_range(
                &fetcher,
                plan,
                path,
                *start,
                *end,
                *total,
                strong_etag,
                expected_provider_version.as_deref(),
                sha256_state,
            )
            .await?
        }
        _ => return Ok(None),
    };
    Ok(Some(storage_work_result(plan, outcome, source_bytes)))
}

/// Executes a signed, validated storage plan against the deployment R2 bucket.
///
/// The Worker reads object bodies locally for verification and returns only
/// bounded identity or digest evidence to Native. This function has no SQL
/// access and cannot select a placement outside the signed plan.
///
/// # Errors
///
/// Returns an error for an unavailable object store, a source limit, or an
/// object identity that fails the plan's digest check.
pub(crate) async fn execute_r2_storage_work(
    env: &Env,
    plan: &StorageWorkPlan,
    context: &worker::Context,
) -> Result<StorageWorkResult> {
    anyhow::ensure!(
        plan.binding_kind == "deployment_r2"
            && plan.binding_snapshot_revision.is_none()
            && plan.credential_references.is_empty(),
        "deployment R2 executor requires its exact bound storage kind"
    );
    let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
    #[cfg(feature = "do-e2e")]
    let sdk_trace = match &plan.operation {
        StorageWorkOperation::HashOciRange { path, .. } => {
            plan.object_key(path).ok().and_then(|key| {
                crate::managed_gc_sdk_observer::from_env(
                    env,
                    crate::managed_gc_sdk_observer::Scope::ManagedInventoryRange,
                    &key,
                    &plan.plan_id,
                )
            })
        }
        _ => None,
    };
    let fetcher = R2SurfaceFetch {
        #[cfg(feature = "do-e2e")]
        sdk_trace: sdk_trace.clone(),
        contract: R2Contract::new(WorkerR2BucketAdapter {
            bucket: bucket.as_ref().clone(),
        }),
        bucket,
        prefix: plan.placement_prefix.clone(),
    };
    let (outcome, source_bytes) = match &plan.operation {
        StorageWorkOperation::VerifyPreparedGitIndex { .. }
        | StorageWorkOperation::PutPreparedControl { .. } => {
            anyhow::bail!("prepared controls require their framed signed request");
        }
        StorageWorkOperation::Head { path } => {
            let key = plan.object_key(path)?;
            // Frozen R2 GC uses this same metadata plan. Observe through the
            // physical-key guard so unknown writes/deletes cannot prove absence.
            let outcome = match crate::hybrid_object::head(env, &key).await? {
                Some(head) => {
                    let guard_incarnation = head.guard_incarnation;
                    StorageWorkOutcome::Head {
                        guarded_source: None,
                        guard_incarnation,
                        object: storage_object_identity(key, head),
                    }
                }
                None => StorageWorkOutcome::NotFound,
            };
            (outcome, 0)
        }
        StorageWorkOperation::ListPage {
            prefix,
            cursor,
            limit,
        } => {
            let key_prefix = plan.object_key(prefix)?;
            let page = fetcher
                .contract
                .list(&key_prefix, cursor.as_deref(), *limit)
                .await?;
            anyhow::ensure!(
                page.objects
                    .iter()
                    .all(|object| object.key.starts_with(&key_prefix)),
                "R2 listing escaped the selected placement prefix"
            );
            let objects = page
                .objects
                .into_iter()
                .map(|object| StorageObjectIdentity {
                    key: object.key,
                    size: object.size,
                    etag: object.etag,
                    provider_version: Some(object.version),
                })
                .collect();
            (
                StorageWorkOutcome::ListPage {
                    objects,
                    cursor: page.cursor,
                },
                0,
            )
        }
        StorageWorkOperation::InspectSha256 {
            path,
            expected_sha256,
            max_source_bytes,
        } => {
            let key = plan.object_key(path)?;
            let Some(evidence) = fetcher
                .inventory_evidence_bounded(path, *max_source_bytes)
                .await?
            else {
                return Ok(storage_work_result(plan, StorageWorkOutcome::NotFound, 0));
            };
            let sha256 = hex::encode(evidence.sha256);
            if let Some(expected_sha256) = expected_sha256 {
                anyhow::ensure!(
                    sha256.eq_ignore_ascii_case(expected_sha256),
                    "R2 object SHA-256 does not match the plan"
                );
            }
            let size = u64::try_from(evidence.size).context("R2 object size is negative")?;
            let etag = evidence
                .strong_etag
                .context("R2 verification returned no strong ETag")?;
            (
                StorageWorkOutcome::Sha256Evidence {
                    object: StorageObjectIdentity {
                        key,
                        size,
                        etag,
                        provider_version: evidence.provider_version,
                    },
                    sha256,
                },
                size,
            )
        }
        StorageWorkOperation::InspectGitObject { oid } => {
            let (projection, source_bytes) = inspect_git_object(&fetcher, plan, oid).await?;
            let Some(projection) = projection else {
                return Ok(storage_work_result(
                    plan,
                    StorageWorkOutcome::NotFound,
                    source_bytes,
                ));
            };
            (
                StorageWorkOutcome::GitObject {
                    source: projection.source,
                    oid: projection.oid,
                    object_kind: projection.object_kind,
                    content_base64: projection.content_base64,
                },
                source_bytes,
            )
        }
        StorageWorkOperation::InspectGitObjects { oids } => {
            inspect_git_objects(&fetcher, plan, oids).await?
        }
        StorageWorkOperation::FilterGitTreeEntries { oid, names, cursor } => {
            crate::tree_projection::inspect(&fetcher, plan, oid, names, cursor.as_ref()).await?
        }
        StorageWorkOperation::InspectMetadata { path } => {
            let Some((bytes, source)) =
                read_bounded_source(&fetcher, plan, path, MAX_METADATA_BYTES).await?
            else {
                return Ok(storage_work_result(plan, StorageWorkOutcome::NotFound, 0));
            };
            let source_bytes = source.size;
            (
                StorageWorkOutcome::Metadata {
                    source,
                    content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                },
                source_bytes,
            )
        }
        StorageWorkOperation::InspectMetadataObjects { paths, cursor } => {
            return metadata_batch::inspect(&fetcher, plan, paths, *cursor).await;
        }
        StorageWorkOperation::InspectDocumentationContent {
            package_name,
            package_version,
            platform,
            artifact,
        } => {
            crate::documentation_projection::inspect_content(
                &fetcher,
                package_name,
                package_version,
                platform,
                artifact,
            )
            .await?
        }
        StorageWorkOperation::InspectDocumentation {
            package_name,
            package_version,
            platform,
            artifact,
            cursor,
        } => {
            inspect_documentation(
                &fetcher,
                package_name,
                package_version,
                platform,
                artifact,
                *cursor,
            )
            .await?
        }
        StorageWorkOperation::InspectOciRange { path, start, end } => {
            inspect_oci_range(&fetcher, plan, path, *start, *end).await?
        }
        StorageWorkOperation::HashOciRange {
            path,
            start,
            end,
            total,
            strong_etag,
            expected_provider_version,
            sha256_state,
            ..
        } => {
            hash_oci_range(
                &fetcher,
                plan,
                path,
                *start,
                *end,
                *total,
                strong_etag,
                expected_provider_version.as_deref(),
                sha256_state,
            )
            .await?
        }
        StorageWorkOperation::CopyObject {
            source_binding_id,
            source_prefix,
            path,
            expected_size,
            expected_etag,
            ..
        } => {
            anyhow::ensure!(
                source_binding_id.is_none(),
                "generic copy lacks independent source binding authority"
            );
            anyhow::ensure!(
                source_binding_id.is_none(),
                "generic copy lacks independent source binding authority"
            );
            let source_key = keymap::r2_key(source_prefix, path);
            let destination_key = plan.object_key(path)?;
            let source = fetcher
                .contract
                .head(&source_key)
                .await?
                .context("placement copy source disappeared")?;
            anyhow::ensure!(
                source.size == *expected_size && source.etag == expected_etag.as_str(),
                "placement copy source differs from its listed identity"
            );
            r2_copy_stream(
                env,
                fetcher.bucket.as_ref(),
                &source_key,
                &destination_key,
                *expected_size,
                expected_etag,
            )
            .await?;
            let after = fetcher
                .contract
                .head(&source_key)
                .await?
                .context("placement copy source disappeared after streaming")?;
            let destination = fetcher
                .contract
                .head(&destination_key)
                .await?
                .context("placement copy destination disappeared")?;
            anyhow::ensure!(
                after.size == *expected_size
                    && after.etag == expected_etag.as_str()
                    && destination.size == *expected_size,
                "placement copy source or destination changed during streaming"
            );
            (
                StorageWorkOutcome::ObjectCopied {
                    source: storage_object_identity(source_key, source),
                    destination: storage_object_identity(destination_key, destination),
                },
                *expected_size,
            )
        }
        StorageWorkOperation::ComposeOciBlob {
            path,
            staging_prefix,
            chunks,
            expected_size,
            expected_sha256,
            managed_effect,
        } => {
            let object_key = plan.object_key(path)?;
            let object = compose_oci_blob(
                env,
                &fetcher.contract,
                &object_key,
                staging_prefix,
                chunks,
                *expected_size,
                expected_sha256,
                managed_effect.as_ref(),
                context,
            )
            .await?;
            (
                StorageWorkOutcome::OciBlobComposed {
                    object,
                    sha256: expected_sha256.clone(),
                },
                *expected_size,
            )
        }
        StorageWorkOperation::DeleteOciStaging { path } => {
            let object_key = plan.object_key(path)?;
            let op_id = plan.operation_id.as_deref().unwrap_or(&plan.plan_id);
            crate::hybrid_object::delete_staging_with_operation(env, &object_key, op_id).await?;
            (StorageWorkOutcome::OciStagingDeleted, 0)
        }
        StorageWorkOperation::DeleteDirectStaging { path } => {
            anyhow::ensure!(
                aos_hub_db::storage_work::admitted_direct_staging_path(path),
                "direct staging path is not admitted"
            );
            let op_id = plan.operation_id.as_deref().unwrap_or(&plan.plan_id);
            crate::hybrid_object::delete_staging_with_operation(env, path, op_id).await?;
            (StorageWorkOutcome::DirectStagingDeleted, 0)
        }
        StorageWorkOperation::ReapDirectUpload {
            admission,
            abort_operation_id,
        } => {
            let external_open_uploads =
                crate::direct_upload::reap_expired_session(env, admission, abort_operation_id)
                    .await?;
            (
                StorageWorkOutcome::DirectUploadReaped {
                    external_open_uploads,
                },
                0,
            )
        }
        StorageWorkOperation::CheckDirectUploadReapFence { admission } => {
            let status = crate::direct_upload::inspect_reap_fence(env, admission).await?;
            (StorageWorkOutcome::DirectUploadReapFence { status }, 0)
        }
        StorageWorkOperation::DeleteIfMatches {
            path,
            claim_id,
            expected_etag,
            expected_size,
            expected_hash,
            expected_provider_version,
            expected_incarnation,
            ..
        } => {
            let object_key = plan.object_key(path)?;
            let claim = crate::hybrid_object::DeleteClaim {
                claim_id: claim_id.clone(),
                expected_etag: expected_etag.clone(),
                expected_size: *expected_size,
                expected_hash: expected_hash.clone(),
                expected_provider_version: expected_provider_version.clone(),
                expected_incarnation: *expected_incarnation,
            };
            let outcome = crate::hybrid_object::delete_if_matches(env, &object_key, &claim).await?;
            let outcome = match outcome {
                crate::hybrid_object::DeleteOutcome::Deleted { etag } => {
                    StorageWorkOutcome::ObjectDeleted { etag }
                }
                crate::hybrid_object::DeleteOutcome::NotFound => StorageWorkOutcome::NotFound,
                crate::hybrid_object::DeleteOutcome::PreconditionFailed => {
                    StorageWorkOutcome::DeletePreconditionFailed
                }
                crate::hybrid_object::DeleteOutcome::NotPerformed => {
                    anyhow::bail!("guarded R2 deletion was settled as not performed")
                }
            };
            (outcome, 0)
        }
        StorageWorkOperation::PutMetadata {
            path,
            content_base64,
            ..
        } => {
            use base64::Engine as _;
            let object_key = plan.object_key(path)?;
            let bytes = base64::engine::general_purpose::STANDARD.decode(content_base64)?;
            let op_id = plan.operation_id.as_deref().unwrap_or(&plan.plan_id);
            crate::hybrid_object::put_with_operation(env, &object_key, &bytes, op_id).await?;
            (StorageWorkOutcome::MetadataWritten, 0)
        }
        StorageWorkOperation::PutProbe {
            path,
            content_base64,
        } => {
            use base64::Engine as _;
            let object_key = plan.object_key(path)?;
            let bytes = base64::engine::general_purpose::STANDARD.decode(content_base64)?;
            let op_id = plan.operation_id.as_deref().unwrap_or(&plan.plan_id);
            crate::hybrid_object::put_with_operation(env, &object_key, &bytes, op_id).await?;
            (StorageWorkOutcome::ProbeAcknowledged, 0)
        }
        StorageWorkOperation::DeleteProbe { path } => {
            let object_key = plan.object_key(path)?;
            let op_id = plan.operation_id.as_deref().unwrap_or(&plan.plan_id);
            crate::hybrid_object::delete_staging_with_operation(env, &object_key, op_id).await?;
            (StorageWorkOutcome::ProbeAcknowledged, 0)
        }
        StorageWorkOperation::CreateMultipart { path } => {
            let object_key = plan.object_key(path)?;
            let upload_id = fetcher.contract.create_multipart(&object_key).await?;
            (StorageWorkOutcome::MultipartCreated { upload_id }, 0)
        }
        StorageWorkOperation::CompleteMultipart {
            path,
            upload_id,
            parts,
        } => {
            let object_key = plan.object_key(path)?;
            crate::hybrid_object::complete(env, &object_key, upload_id, parts).await?;
            let head = fetcher
                .contract
                .head(&object_key)
                .await?
                .context("completed multipart object is missing")?;
            (
                StorageWorkOutcome::MultipartCompleted {
                    object: StorageObjectIdentity {
                        key: object_key,
                        size: head.size,
                        etag: head.etag,
                        provider_version: Some(head.version),
                    },
                },
                0,
            )
        }
        StorageWorkOperation::AbortMultipart { path, upload_id } => {
            let object_key = plan.object_key(path)?;
            let outcome = fetcher
                .contract
                .abort_multipart(&object_key, upload_id)
                .await?;
            (StorageWorkOutcome::MultipartAborted { outcome }, 0)
        }
        StorageWorkOperation::MirrorTransfer { .. }
        | StorageWorkOperation::InspectMirrorLiveMetadata { .. }
        | StorageWorkOperation::InspectMirrorLiveMetadataBatch { .. }
        | StorageWorkOperation::MirrorTransferBatch { .. }
        | StorageWorkOperation::InspectMirrorPack { .. }
        | StorageWorkOperation::InspectMirrorTreeInventory { .. }
        | StorageWorkOperation::InspectMirrorMembership { .. }
        | StorageWorkOperation::InspectStoredGitPack { .. } => {
            anyhow::bail!("mirror requires its exact signed control transport")
        }
        StorageWorkOperation::FilterStoredGitPackTree { .. } => {
            anyhow::bail!("mirror requires its exact signed control transport")
        }
    };
    #[cfg(feature = "do-e2e")]
    if let Some(trace) = &sdk_trace {
        trace.finish();
    }
    Ok(storage_work_result(plan, outcome, source_bytes))
}

async fn compose_oci_blob(
    env: &Env,
    contract: &R2Contract<WorkerR2BucketAdapter>,
    object_key: &str,
    staging_prefix: &str,
    chunks: &[aos_hub_db::storage_work::StorageOciChunkSource],
    expected_size: u64,
    expected_sha256: &str,
    managed_effect: Option<&aos_hub_db::hybrid_ingress::OciDocumentEffect>,
    context: &worker::Context,
) -> Result<StorageObjectIdentity> {
    const PART_BYTES: usize = 8 * 1024 * 1024;

    if let Some(effect) = managed_effect {
        anyhow::ensure!(
            chunks.len() == 1
                && expected_size > 0
                && expected_size
                    <= aos_hub_db::hybrid_ingress::MAX_HYBRID_OCI_MANIFEST_BYTES as u64,
            "Managed OCI document composition must retain its one bounded original"
        );
        let accepted = crate::oci_sdk_emulation::OciProviderConfig::load(env).await?;
        accepted.check_effect(env, effect)?;
        accepted.verify_anchor(env, Some(effect.expires_at)).await?;
        let memory = std::rc::Rc::new(
            crate::mirror_import::buffers::acquire(false, || accepted.check_effect(env, effect))
                .await?,
        );
        let chunk = &chunks[0];
        let staging_key = aos_hub_model::keymap::r2_key(staging_prefix, &chunk.path);
        let bytes = crate::oci_document_effect::read::staged_document(
            env,
            context,
            &staging_key,
            effect,
            &accepted,
            std::rc::Rc::clone(&memory),
        )
        .await?;
        anyhow::ensure!(
            bytes.len() as u64 == expected_size
                && chunk.size == expected_size
                && chunk.sha256 == expected_sha256
                && hex::encode(Sha256::digest(&bytes)) == expected_sha256,
            "staged OCI document differs from its retained byte identity"
        );
        // The same tested stage sequence rechecks after Create and Part awaits;
        // the guard separately rechecks after its turn and journal awaits.
        crate::hybrid_object::put_oci_document(
            env, object_key, &bytes, &accepted, effect, context, memory,
        )
        .await?;
    } else if expected_size == 0 {
        anyhow::ensure!(
            expected_sha256 == hex::encode(Sha256::digest(b"")),
            "empty OCI blob digest differs from its signed plan"
        );
        let op_id = format!("oci-empty:{expected_sha256}");
        crate::hybrid_object::put_with_operation(env, object_key, &[], &op_id).await?;
    } else {
        let upload_id = contract.create_multipart(object_key).await?;
        let materialized = async {
            let mut parts = Vec::new();
            let mut pending = Vec::new();
            let mut hasher = Sha256::new();
            let mut observed_size = 0_u64;

            for chunk in chunks {
                let staging_key = aos_hub_model::keymap::r2_key(staging_prefix, &chunk.path);
                let bytes = contract
                    .read_bounded(
                        &staging_key,
                        aos_hub_db::hybrid_ingress::MAX_HYBRID_OCI_CHUNK_BYTES,
                    )
                    .await?
                    .context("staged OCI chunk is missing")?;
                anyhow::ensure!(
                    bytes.len() as u64 == chunk.size
                        && hex::encode(Sha256::digest(&bytes)) == chunk.sha256,
                    "staged OCI chunk differs from the SQL-frozen digest and length"
                );
                observed_size = observed_size
                    .checked_add(chunk.size)
                    .context("OCI composition size overflowed")?;
                hasher.update(&bytes);
                pending.extend_from_slice(&bytes);

                while pending.len() >= PART_BYTES {
                    let remaining = pending.split_off(PART_BYTES);
                    let part_number = u32::try_from(parts.len() + 1)?;
                    parts.push(
                        contract
                            .upload_part(object_key, &upload_id, part_number, &pending)
                            .await?,
                    );
                    pending = remaining;
                }
            }
            anyhow::ensure!(
                observed_size == expected_size && hex::encode(hasher.finalize()) == expected_sha256,
                "assembled OCI blob differs from the claimed digest and length"
            );
            if !pending.is_empty() {
                let part_number = u32::try_from(parts.len() + 1)?;
                parts.push(
                    contract
                        .upload_part(object_key, &upload_id, part_number, &pending)
                        .await?,
                );
            }
            crate::hybrid_object::complete(env, object_key, &upload_id, &parts).await
        }
        .await;
        if materialized.is_err() {
            let _ = contract.abort_multipart(object_key, &upload_id).await;
        }
        materialized?;
    }

    let head = contract
        .head(object_key)
        .await?
        .context("materialized OCI blob is missing")?;
    anyhow::ensure!(
        head.size == expected_size,
        "materialized OCI blob has the wrong length"
    );
    Ok(StorageObjectIdentity {
        key: object_key.to_string(),
        size: head.size,
        etag: head.etag,
        provider_version: Some(head.version),
    })
}

fn storage_object_identity(key: String, head: R2HeadObject) -> StorageObjectIdentity {
    StorageObjectIdentity {
        key,
        size: head.size,
        etag: head.etag,
        provider_version: Some(head.version),
    }
}

pub(crate) fn storage_work_result(
    plan: &StorageWorkPlan,
    outcome: StorageWorkOutcome,
    source_bytes: u64,
) -> StorageWorkResult {
    StorageWorkResult {
        versioned_sources: Vec::new(),
        plan_id: plan.plan_id.clone(),
        placement_id: plan.placement_id,
        placement_resource_version: plan.placement_resource_version,
        binding_id: plan.binding_id,
        binding_resource_version: plan.binding_resource_version,
        source_bytes,
        outcome,
    }
}
