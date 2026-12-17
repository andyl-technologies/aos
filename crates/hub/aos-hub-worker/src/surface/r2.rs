//! Cloudflare R2 bucket adapter, surface providers, and hybrid R2 object helpers.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use worker::{Bucket, Env};

#[cfg(feature = "worker-only")]
use aos_hub_db::db::{BindingWriteRevisionRecord, Database, SurfacePlacementRecord};
use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;
#[cfg(feature = "worker-only")]
use aos_hub_model::secret_version::SecretVersionResolver;
#[cfg(feature = "worker-only")]
use aos_hub_model::storage::FrozenSurfaceAccess;
use aos_hub_model::storage::{MultipartAbortOutcome, PartTag};
#[cfg(feature = "worker-only")]
use aos_hub_service::fetch::SurfaceProvider;
use aos_hub_service::fetch::{
    StreamedRead, SurfaceFetch, SurfaceInventoryChunk, SurfaceInventoryHead, SurfaceListPage,
    SurfaceListedEvidence, SurfaceObjectEvidence,
};
#[cfg(feature = "worker-only")]
use aos_hub_service::s3surface::S3Surface;
#[cfg(feature = "worker-only")]
use aos_hub_service::storage_credential::{
    DatabaseStorageCredentialResolver, StorageCredentialResolver,
};
#[cfg(feature = "worker-only")]
use aos_hub_service::surface_write::SurfaceWriteProvider;
use aos_hub_service::surface_write::SurfaceWrite;

#[cfg(feature = "worker-only")]
use crate::consoleports::WorkerEgressClient;
#[cfg(feature = "worker-only")]
use crate::frozen_surface_access::{
    binding as frozen_access_binding, delete_credential as frozen_delete_credential,
};
use crate::keymap;
use crate::r2_adapter::{R2BucketAdapter, R2Contract, R2HeadObject, R2ListObject, R2ListPage};

#[cfg(feature = "worker-only")]
use super::s3::{S3SurfaceFetch, S3Write, placement_s3_delete_surface, placement_s3_surface};

#[derive(Clone)]
pub(super) struct WorkerR2BucketAdapter {
    /// Raw JavaScript R2 binding. Keeping reflection behind this exact value
    /// makes the production adapter executable against a JS-shape fixture.
    pub(super) bucket: wasm_bindgen::JsValue,
}

pub(super) fn r2_object_version(object: &wasm_bindgen::JsValue, key: &str) -> Result<String> {
    let version = js_sys::Reflect::get(object, &wasm_bindgen::JsValue::from_str("version"))
        .map_err(|error| anyhow::anyhow!("R2 metadata {key}: version: {error:?}"))?
        .as_string()
        .context("R2 object has no string upload version")?;
    anyhow::ensure!(
        aos_hub_db::storage_work::valid_provider_version(&version),
        "R2 object has an invalid upload version"
    );
    Ok(version)
}

#[async_trait(?Send)]
impl R2BucketAdapter for WorkerR2BucketAdapter {
    async fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.put_with_metadata(key, bytes, &[]).await
    }

    async fn put_conditional(
        &self,
        key: &str,
        bytes: &[u8],
        precondition: &aos_hub_service::surface_write::ConditionalWritePrecondition,
    ) -> Result<aos_hub_service::surface_write::ConditionalWriteOutcome> {
        use aos_hub_service::surface_write::{
            ConditionalWriteOutcome, ConditionalWritePrecondition,
        };
        use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        use wasm_bindgen_futures::JsFuture;

        let bucket = &self.bucket;
        let put: Function = Reflect::get(bucket, &JsValue::from_str("put"))
            .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: method: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: not a function: {e:?}"))?;
        let bytes = Uint8Array::from(bytes);
        let options = Object::new();
        let only_if = Object::new();
        match precondition {
            ConditionalWritePrecondition::IfAbsent => {
                Reflect::set(
                    &only_if,
                    &JsValue::from_str("etagDoesNotMatch"),
                    &JsValue::from_str("*"),
                )
                .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: onlyIf: {e:?}"))?;
            }
            ConditionalWritePrecondition::IfMatch(etag) => {
                let normalized = aos_hub_model::delivery_http::strong_if_match_etag(etag)?;
                // R2's `R2Conditional.etagMatches` accepts the unquoted entity tag
                // (or quoted ETag); strip surrounding double quotes to match R2's
                // `R2Object.etag` representation consistently.
                let bare = normalized.trim_matches('"');
                Reflect::set(
                    &only_if,
                    &JsValue::from_str("etagMatches"),
                    &JsValue::from_str(bare),
                )
                .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: onlyIf: {e:?}"))?;
            }
        }
        Reflect::set(&options, &JsValue::from_str("onlyIf"), &only_if)
            .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: options.onlyIf: {e:?}"))?;
        let promise: Promise = put
            .call3(bucket, &JsValue::from_str(key), bytes.as_ref(), &options)
            .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: call: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: not a promise: {e:?}"))?;
        let written = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 conditional put {key}: {e:?}"))?;
        if written.is_null() || written.is_undefined() {
            return Ok(ConditionalWriteOutcome::PreconditionFailed);
        }
        Ok(ConditionalWriteOutcome::Written)
    }

    async fn put_with_metadata(
        &self,
        key: &str,
        bytes: &[u8],
        custom_metadata: &[(&str, &str)],
    ) -> Result<()> {
        use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        use wasm_bindgen_futures::JsFuture;
        let bucket = &self.bucket;
        let put: Function = Reflect::get(bucket, &JsValue::from_str("put"))
            .map_err(|e| anyhow::anyhow!("R2 put {key}: method: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 put {key}: not a function: {e:?}"))?;
        let bytes = Uint8Array::from(bytes);
        let promise: Promise = if custom_metadata.is_empty() {
            put.call2(bucket, &JsValue::from_str(key), bytes.as_ref())
        } else {
            let options = Object::new();
            let metadata = Object::new();
            for (k, v) in custom_metadata {
                Reflect::set(&metadata, &JsValue::from_str(k), &JsValue::from_str(v))
                    .map_err(|e| anyhow::anyhow!("R2 put {key}: customMetadata.{k}: {e:?}"))?;
            }
            Reflect::set(&options, &JsValue::from_str("customMetadata"), &metadata)
                .map_err(|e| anyhow::anyhow!("R2 put {key}: customMetadata: {e:?}"))?;
            put.call3(bucket, &JsValue::from_str(key), bytes.as_ref(), &options)
        }
        .map_err(|e| anyhow::anyhow!("R2 put {key}: call: {e:?}"))?
        .dyn_into()
        .map_err(|e| anyhow::anyhow!("R2 put {key}: not a promise: {e:?}"))?;
        JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 put {key}: {e:?}"))?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;
        let promise = js_promise(
            js_method(&self.bucket, "delete")?.call1(&self.bucket, &JsValue::from_str(key)),
            key,
            "delete",
        )?;
        JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 delete {key}: {e:?}"))?;
        Ok(())
    }

    async fn list(&self, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<R2ListPage> {
        use js_sys::{Array, Function, Object, Promise, Reflect};
        use wasm_bindgen::{JsCast, JsValue};
        use wasm_bindgen_futures::JsFuture;
        let bucket = &self.bucket;
        let list: Function = Reflect::get(bucket, &JsValue::from_str("list"))
            .map_err(|e| anyhow::anyhow!("R2 list: method: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 list: not a function: {e:?}"))?;
        let options = Object::new();
        Reflect::set(
            &options,
            &JsValue::from_str("prefix"),
            &JsValue::from_str(prefix),
        )
        .map_err(|e| anyhow::anyhow!("R2 list: prefix: {e:?}"))?;
        Reflect::set(
            &options,
            &JsValue::from_str("limit"),
            &JsValue::from_f64(limit as f64),
        )
        .map_err(|e| anyhow::anyhow!("R2 list: limit: {e:?}"))?;
        if let Some(cursor) = cursor {
            Reflect::set(
                &options,
                &JsValue::from_str("cursor"),
                &JsValue::from_str(cursor),
            )
            .map_err(|e| anyhow::anyhow!("R2 list: cursor: {e:?}"))?;
        }
        let promise: Promise = list
            .call1(bucket, &options)
            .map_err(|e| anyhow::anyhow!("R2 list: call: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 list: not a promise: {e:?}"))?;
        let result = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 list: {e:?}"))?;
        let objects: Array = Reflect::get(&result, &JsValue::from_str("objects"))
            .map_err(|e| anyhow::anyhow!("R2 list: objects: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 list: objects not an array: {e:?}"))?;
        let mut listed = Vec::with_capacity(objects.length() as usize);
        for object in objects.iter() {
            let key = Reflect::get(&object, &JsValue::from_str("key"))
                .map_err(|e| anyhow::anyhow!("R2 list: key: {e:?}"))?
                .as_string()
                .context("R2 list object has no string key")?;
            let size = Reflect::get(&object, &JsValue::from_str("size"))
                .map_err(|e| anyhow::anyhow!("R2 list {key}: size: {e:?}"))?
                .as_f64()
                .filter(|value| {
                    value.is_finite()
                        && *value >= 0.0
                        && value.fract() == 0.0
                        && *value <= ((1_u64 << 53) - 1) as f64
                })
                .context("R2 list object has an invalid size")? as u64;
            let etag = Reflect::get(&object, &JsValue::from_str("etag"))
                .map_err(|e| anyhow::anyhow!("R2 list {key}: etag: {e:?}"))?
                .as_string()
                .context("R2 list object has no string etag")?;
            let etag = aos_hub_model::delivery_http::strong_if_match_etag(&etag)
                .with_context(|| format!("R2 list {key} returned an invalid strong ETag"))?;
            let version = r2_object_version(&object, &key)?;
            listed.push(R2ListObject {
                key,
                size,
                etag,
                version,
            });
        }
        let truncated = Reflect::get(&result, &JsValue::from_str("truncated"))
            .ok()
            .map(|value| value.is_truthy())
            .unwrap_or(false);
        let cursor = if truncated {
            Some(
                Reflect::get(&result, &JsValue::from_str("cursor"))
                    .ok()
                    .and_then(|value| value.as_string())
                    .context("truncated R2 page has no cursor")?,
            )
        } else {
            None
        };
        Ok(R2ListPage {
            objects: listed,
            cursor,
        })
    }

    async fn head(&self, key: &str) -> Result<Option<R2HeadObject>> {
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;
        let promise = js_promise(
            js_method(&self.bucket, "head")?.call1(&self.bucket, &JsValue::from_str(key)),
            key,
            "head",
        )?;
        let object = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 head {key}: {e:?}"))?;
        if object.is_null() || object.is_undefined() {
            return Ok(None);
        }
        let size = js_sys::Reflect::get(&object, &JsValue::from_str("size"))
            .map_err(|e| anyhow::anyhow!("R2 head {key}: size: {e:?}"))?
            .as_f64()
            .context("R2 HEAD object has no numeric size")?;
        anyhow::ensure!(
            size.is_finite() && size >= 0.0 && size < (u64::MAX as f64) && size.fract() == 0.0,
            "R2 HEAD object size is invalid"
        );
        let etag = js_sys::Reflect::get(&object, &JsValue::from_str("etag"))
            .map_err(|e| anyhow::anyhow!("R2 head {key}: etag: {e:?}"))?
            .as_string()
            .context("R2 HEAD object has no string etag")?;
        let guard_attempt = js_sys::Reflect::get(&object, &JsValue::from_str("customMetadata"))
            .ok()
            .filter(|meta| !meta.is_null() && !meta.is_undefined())
            .and_then(|meta| {
                js_sys::Reflect::get(
                    &meta,
                    &JsValue::from_str(crate::r2_adapter::GUARD_ATTEMPT_METADATA_KEY),
                )
                .ok()
            })
            .and_then(|value| value.as_string())
            .and_then(|raw| raw.parse::<u64>().ok())
            .filter(|&attempt| attempt > 0);
        Ok(Some(R2HeadObject {
            size: size as u64,
            etag,
            version: r2_object_version(&object, key)?,
            guard_attempt,
            guard_incarnation: None,
        }))
    }

    async fn read(&self, key: &str) -> Result<Option<Vec<u8>>> {
        use js_sys::{Function, Promise, Reflect, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};
        use wasm_bindgen_futures::JsFuture;
        let Some(object) = r2_get(&self.bucket, key).await? else {
            return Ok(None);
        };
        let read: Function = Reflect::get(&object, &JsValue::from_str("arrayBuffer"))
            .map_err(|e| anyhow::anyhow!("R2 read {key}: method: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 read {key}: not a function: {e:?}"))?;
        let promise: Promise = read
            .call0(&object)
            .map_err(|e| anyhow::anyhow!("R2 read {key}: call: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 read {key}: not a promise: {e:?}"))?;
        let buffer = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 read {key}: {e:?}"))?;
        Ok(Some(Uint8Array::new(&buffer).to_vec()))
    }

    async fn create_multipart(&self, key: &str) -> Result<String> {
        self.create_multipart_with_metadata(key, &[]).await
    }

    async fn create_multipart_with_metadata(
        &self,
        key: &str,
        custom_metadata: &[(&str, &str)],
    ) -> Result<String> {
        use js_sys::{Object, Reflect};
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;
        let bucket = &self.bucket;
        let call = if custom_metadata.is_empty() {
            js_method(bucket, "createMultipartUpload")?.call1(bucket, &JsValue::from_str(key))
        } else {
            let options = Object::new();
            let metadata = Object::new();
            for (k, v) in custom_metadata {
                Reflect::set(&metadata, &JsValue::from_str(k), &JsValue::from_str(v))
                    .map_err(|e| anyhow::anyhow!("R2 create {key}: customMetadata.{k}: {e:?}"))?;
            }
            Reflect::set(&options, &JsValue::from_str("customMetadata"), &metadata)
                .map_err(|e| anyhow::anyhow!("R2 create {key}: customMetadata: {e:?}"))?;
            js_method(bucket, "createMultipartUpload")?.call2(
                bucket,
                &JsValue::from_str(key),
                &options,
            )
        };
        let promise = js_promise(call, key, "createMultipartUpload")?;
        let upload = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 create {key}: {e:?}"))?;
        Reflect::get(&upload, &JsValue::from_str("uploadId"))
            .ok()
            .and_then(|v| v.as_string())
            .context("R2 multipart create returned no upload id")
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<String> {
        use js_sys::Uint8Array;
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;
        let upload = resume_r2_multipart(&self.bucket, key, upload_id)?;
        let bytes = Uint8Array::from(bytes);
        let promise = js_promise(
            js_method(&upload, "uploadPart")?.call2(
                &upload,
                &JsValue::from(part_number),
                bytes.as_ref(),
            ),
            key,
            "uploadPart",
        )?;
        let part = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 part {key}: {e:?}"))?;
        js_sys::Reflect::get(&part, &JsValue::from_str("etag"))
            .ok()
            .and_then(|v| v.as_string())
            .context("R2 multipart part returned no ETag")
    }

    async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[PartTag],
    ) -> Result<String> {
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;
        let upload = resume_r2_multipart(&self.bucket, key, upload_id)?;
        let array = js_sys::Array::new();
        for part in parts {
            let value = js_sys::Object::new();
            js_sys::Reflect::set(
                &value,
                &JsValue::from_str("partNumber"),
                &JsValue::from(part.part_number),
            )
            .map_err(|e| anyhow::anyhow!("R2 complete part: {e:?}"))?;
            js_sys::Reflect::set(
                &value,
                &JsValue::from_str("etag"),
                &JsValue::from_str(&part.etag),
            )
            .map_err(|e| anyhow::anyhow!("R2 complete ETag: {e:?}"))?;
            array.push(&value);
        }
        let promise = js_promise(
            js_method(&upload, "complete")?.call1(&upload, array.as_ref()),
            key,
            "complete",
        )?;
        let object = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 complete {key}: {e:?}"))?;
        js_sys::Reflect::get(&object, &JsValue::from_str("etag"))
            .ok()
            .and_then(|value| value.as_string())
            .context("R2 multipart completion returned no ETag")
    }

    async fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<()> {
        use wasm_bindgen_futures::JsFuture;
        let upload = resume_r2_multipart(&self.bucket, key, upload_id)?;
        let promise = js_promise(js_method(&upload, "abort")?.call0(&upload), key, "abort")?;
        JsFuture::from(promise)
            .await
            .map_err(|e| anyhow::anyhow!("R2 abort {key}: {e:?}"))?;
        Ok(())
    }
}

pub(crate) fn resume_r2_multipart(
    bucket: &wasm_bindgen::JsValue,
    key: &str,
    upload_id: &str,
) -> Result<wasm_bindgen::JsValue> {
    use wasm_bindgen::JsValue;
    js_method(bucket, "resumeMultipartUpload")?
        .call2(
            bucket,
            &JsValue::from_str(key),
            &JsValue::from_str(upload_id),
        )
        .map_err(|e| anyhow::anyhow!("R2 resumeMultipartUpload {key}: {e:?}"))
}

/// Resolves one explicit placement to an external object store.
///
/// The instance-default binding maps to the Worker's bound R2 bucket and thus
/// returns `None`; external S3/R2 bindings return a signed surface scoped to the
/// placement prefix.

pub(super) fn is_transient_r2(message: &str) -> bool {
    message.contains("(10001)") || message.contains("Please try again")
}

/// Streams one R2 snapshot directly into another key in the same binding.
pub(super) async fn r2_copy_stream(
    env: &Env,
    bucket: &wasm_bindgen::JsValue,
    source_key: &str,
    destination_key: &str,
    expected_size: u64,
    expected_etag: &str,
) -> Result<()> {
    if expected_size == 0 {
        return crate::hybrid_object::put(env, destination_key, &[]).await;
    }

    // The final multipart commit is the visible mutation and is serialized
    // through the destination key's object guard. Parts stream within R2.
    r2_copy_multipart(
        env,
        bucket,
        source_key,
        destination_key,
        expected_size,
        expected_etag,
    )
    .await
}

/// Copies bounded R2 ranges into a multipart upload without materializing a part in WASM.
pub(super) async fn r2_copy_multipart(
    env: &Env,
    bucket: &wasm_bindgen::JsValue,
    source_key: &str,
    destination_key: &str,
    expected_size: u64,
    expected_etag: &str,
) -> Result<()> {
    use wasm_bindgen::JsValue;

    const SMALL_PART_BYTES: u64 = 8 * 1024 * 1024;
    const LARGE_PART_BYTES: u64 = 64 * 1024 * 1024;
    const LARGE_COPY_THRESHOLD: u64 = 128 * 1024 * 1024;

    let adapter = WorkerR2BucketAdapter {
        bucket: bucket.clone(),
    };
    let upload_id = adapter.create_multipart(destination_key).await?;
    let part_bytes = if expected_size <= LARGE_COPY_THRESHOLD {
        SMALL_PART_BYTES
    } else {
        LARGE_PART_BYTES
    };

    let copy: Result<()> = async {
        let mut offset = 0_u64;
        let mut parts = Vec::new();
        while offset < expected_size {
            let length = (expected_size - offset).min(part_bytes);
            let object = r2_get_range(bucket, source_key, offset, length)
                .await?
                .context("placement copy source range disappeared")?;
            let etag = js_sys::Reflect::get(&object, &JsValue::from_str("etag"))
                .ok()
                .and_then(|value| value.as_string())
                .context("placement copy source range has no ETag")?;
            anyhow::ensure!(
                aos_hub_model::delivery_http::strong_if_match_etag(&etag)? == expected_etag,
                "placement copy source changed between ranges"
            );

            let body = js_sys::Reflect::get(&object, &JsValue::from_str("body"))
                .map_err(|error| anyhow::anyhow!("placement copy range body: {error:?}"))?;
            anyhow::ensure!(
                !body.is_null() && !body.is_undefined(),
                "placement copy source range has no stream"
            );
            let part_number = u32::try_from(parts.len() + 1)
                .context("placement copy exceeds R2 multipart part limit")?;
            let upload = resume_r2_multipart(bucket, destination_key, &upload_id)?;
            let promise = js_promise(
                js_method(&upload, "uploadPart")?.call2(
                    &upload,
                    &JsValue::from(part_number),
                    &body,
                ),
                destination_key,
                "uploadPart",
            )?;
            let stored = wasm_bindgen_futures::JsFuture::from(promise)
                .await
                .map_err(|error| anyhow::anyhow!("R2 copy part {part_number}: {error:?}"))?;
            let etag = js_sys::Reflect::get(&stored, &JsValue::from_str("etag"))
                .ok()
                .and_then(|value| value.as_string())
                .context("R2 copy part returned no ETag")?;
            parts.push(PartTag { part_number, etag });
            offset += length;
        }
        crate::hybrid_object::complete(env, destination_key, &upload_id, &parts).await?;
        Ok(())
    }
    .await;

    if copy.is_err() {
        // Incomplete uploads are otherwise retained by R2 for several days.
        let _ = adapter.abort_multipart(destination_key, &upload_id).await;
    }
    copy
}

/// Run an R2 `get`, retrying a few times on a transient R2 internal error
/// ([`is_transient_r2`]).
///
/// A missing object (`Ok(None)`) and a non-transient error return immediately;
/// only a transient `10001`-class fault is retried (up to three attempts total),
/// so a brief R2 hiccup does not, for example, mark a registry's index `failed`.
///
/// # Errors
///
/// Returns an error if a non-transient error occurs or every attempt fails (the
/// last error is reported, prefixed with the key).
pub(super) async fn r2_get(
    bucket: &wasm_bindgen::JsValue,
    key: &str,
) -> Result<Option<wasm_bindgen::JsValue>> {
    // Call the R2 binding's `get` method directly with *only* the key, rather
    // than via worker-rs `Bucket::get(key).execute()`. The 0.8 `GetOptionsBuilder`
    // always serializes an options object whose `onlyIf`/`range` keys are present
    // and set to JS `undefined` even when unset (`js_object!` does an
    // unconditional `Reflect::set`), and the current workerd/R2 rejects those
    // present-but-`undefined` option keys by failing the GET with a *persistent*
    // `10001` "internal error" — the same class of 0.8 R2 option-serialization
    // bug worked around in [`R2SurfaceFetch::list_page`] (unset `cursor`) and the
    // ranged read in [`R2SurfaceFetch::fetch_stream`] (`suffix: undefined`).
    // Passing no options object at all avoids it; the returned value is the raw
    // R2 object (or `null`/`undefined` for a miss), read via `js_sys` since
    // worker-rs `Object` has no public constructor from a `JsValue`.
    use js_sys::{Function, Promise, Reflect};
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    let get_fn: Function = Reflect::get(bucket, &JsValue::from_str("get"))
        .map_err(|e| anyhow::anyhow!("R2 get {key}: get method: {e:?}"))?
        .dyn_into()
        .map_err(|e| anyhow::anyhow!("R2 get {key}: get is not a function: {e:?}"))?;
    let mut attempt = 0u32;
    loop {
        let promise: Promise = get_fn
            .call1(bucket, &JsValue::from_str(key))
            .map_err(|e| anyhow::anyhow!("R2 get {key}: call: {e:?}"))?
            .dyn_into()
            .map_err(|e| anyhow::anyhow!("R2 get {key}: get did not return a promise: {e:?}"))?;
        match JsFuture::from(promise).await {
            Ok(v) if v.is_null() || v.is_undefined() => return Ok(None),
            Ok(v) => return Ok(Some(v)),
            Err(e) if attempt < 2 && is_transient_r2(&format!("{e:?}")) => attempt += 1,
            Err(e) if is_transient_r2(&format!("{e:?}")) => {
                return Err(aos_hub_service::placement_read::retryable_read_error(
                    format!("R2 get {key}: {e:?}"),
                ));
            }
            Err(e) => {
                return Err(aos_hub_service::placement_read::terminal_read_error(
                    format!("R2 get {key}: {e:?}"),
                ));
            }
        }
    }
}

/// Run an R2 ranged `get` without worker-rs's invalid `suffix: undefined` field.
pub(super) async fn r2_get_range(
    bucket: &wasm_bindgen::JsValue,
    key: &str,
    offset: u64,
    length: u64,
) -> Result<Option<wasm_bindgen::JsValue>> {
    use js_sys::{Function, Object, Promise, Reflect};
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    if offset > aos_core::json::MAX_EXACT_INTEGER || length > aos_core::json::MAX_EXACT_INTEGER {
        return Err(aos_hub_service::placement_read::terminal_read_error(
            format!("R2 range for {key} exceeds JavaScript's exact integer range"),
        ));
    }

    let range = Object::new();
    Reflect::set(
        &range,
        &JsValue::from_str("offset"),
        &JsValue::from_f64(offset as f64),
    )
    .map_err(|e| anyhow::anyhow!("R2 get {key}: range offset: {e:?}"))?;
    Reflect::set(
        &range,
        &JsValue::from_str("length"),
        &JsValue::from_f64(length as f64),
    )
    .map_err(|e| anyhow::anyhow!("R2 get {key}: range length: {e:?}"))?;
    let options = Object::new();
    Reflect::set(&options, &JsValue::from_str("range"), &range)
        .map_err(|e| anyhow::anyhow!("R2 get {key}: range options: {e:?}"))?;

    let get_fn: Function = Reflect::get(bucket, &JsValue::from_str("get"))
        .map_err(|e| anyhow::anyhow!("R2 get {key}: get method: {e:?}"))?
        .dyn_into()
        .map_err(|e| anyhow::anyhow!("R2 get {key}: get is not a function: {e:?}"))?;
    let mut attempt = 0u32;
    loop {
        let promise: Promise = get_fn
            .call2(bucket, &JsValue::from_str(key), &options)
            .map_err(|e| anyhow::anyhow!("R2 get {key}: ranged call: {e:?}"))?
            .dyn_into()
            .map_err(|e| {
                anyhow::anyhow!("R2 get {key}: ranged get did not return a promise: {e:?}")
            })?;
        let result = JsFuture::from(promise).await;
        match result {
            Ok(v) if v.is_null() || v.is_undefined() => return Ok(None),
            Ok(v) => return Ok(Some(v)),
            Err(e) if attempt < 2 && is_transient_r2(&format!("{e:?}")) => attempt += 1,
            Err(e) if is_transient_r2(&format!("{e:?}")) => {
                return Err(aos_hub_service::placement_read::retryable_read_error(
                    format!("R2 ranged get {key}: {e:?}"),
                ));
            }
            Err(e) => {
                return Err(aos_hub_service::placement_read::terminal_read_error(
                    format!("R2 ranged get {key}: {e:?}"),
                ));
            }
        }
    }
}

/// Adapts an R2 object's raw `ReadableStream` body into Rust byte chunks.
///
/// The raw reflected object cannot be converted into worker-rs's private
/// `ObjectBody`, but its public [`worker::ByteStream`] accepts the same
/// `ReadableStream`. Reusing that adapter keeps stream locking, promise
/// polling, cancellation, and JavaScript exception handling aligned with the
/// Workers runtime instead of maintaining a second hand-written reader.
pub(super) fn r2_body_stream(
    body: wasm_bindgen::JsValue,
) -> Result<impl futures_util::Stream<Item = std::result::Result<Vec<u8>, std::io::Error>>> {
    use futures_util::TryStreamExt as _;
    use wasm_bindgen::JsCast as _;

    let stream = body
        .dyn_into::<worker::web_sys::ReadableStream>()
        .map_err(|value| anyhow::anyhow!("R2 body is not a ReadableStream: {value:?}"))?;
    Ok(worker::ByteStream::from(stream)
        .map_err(|error| std::io::Error::other(format!("R2 body stream: {error}"))))
}

/// A [`SurfaceProvider`] that serves every registry from one R2 bucket, or from
/// an external S3/R2 origin when the resource names an `s3`/`r2` storage
/// binding.
///
/// Holds the hub-owned bucket binding plus the shared [`Database`] and
/// [`SecretVersionResolver`] needed to resolve a per-resource binding;
/// [`fetcher`](SurfaceProvider::fetcher) scopes a reader to the requested
/// registry's prefix — proxying to the external origin via signed URLs when the
/// binding is external ([`S3SurfaceFetch`]), else reading the hub R2 bucket
/// ([`R2SurfaceFetch`]).
#[cfg(feature = "worker-only")]
pub struct R2SurfaceProvider {
    bucket: Bucket,
    db: Arc<Database>,
    credentials: Arc<dyn StorageCredentialResolver>,
    egress: Arc<WorkerEgressClient>,
}

#[cfg(feature = "worker-only")]
impl R2SurfaceProvider {
    /// Wrap a bound R2 bucket (`env.bucket(binding)`) as a surface provider,
    /// with the HubDb [`Database`] and [`SecretVersionResolver`] used to resolve external
    /// S3/R2 bindings.
    #[must_use]
    pub fn new(
        bucket: Bucket,
        db: Arc<Database>,
        secrets: Arc<dyn SecretVersionResolver>,
        egress: Arc<WorkerEgressClient>,
    ) -> R2SurfaceProvider {
        let credentials = Arc::new(DatabaseStorageCredentialResolver::new(
            Arc::clone(&db),
            secrets,
        ));
        R2SurfaceProvider {
            bucket,
            db,
            credentials,
            egress,
        }
    }
}

#[cfg(feature = "worker-only")]
#[async_trait(?Send)]
impl SurfaceProvider for R2SurfaceProvider {
    async fn placement_fetcher(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>> {
        if let Some(surface) =
            placement_s3_surface(&self.db, self.credentials.as_ref(), placement, None).await?
        {
            return Ok(Box::new(S3SurfaceFetch {
                surface,
                egress: Arc::clone(&self.egress),
            }));
        }
        Ok(Box::new(R2SurfaceFetch {
            bucket: self.bucket.clone(),
            contract: R2Contract::new(WorkerR2BucketAdapter {
                bucket: self.bucket.as_ref().clone(),
            }),
            prefix: placement.prefix.clone(),
        }))
    }

    async fn frozen_placement_fetcher(
        &self,
        access: &FrozenSurfaceAccess,
    ) -> Result<Box<dyn SurfaceFetch>> {
        let binding = frozen_access_binding(&self.db, access).await?;
        if binding.is_instance_default || binding.kind == "deployment_r2" {
            anyhow::bail!(
                "deployment R2 has no atomic conditional-delete capability for GC access"
            );
        }
        anyhow::ensure!(
            matches!(binding.kind.as_str(), "s3" | "r2"),
            "frozen placement uses unsupported Worker storage"
        );
        let credential = frozen_delete_credential(self.credentials.as_ref(), access).await?;
        let surface = S3Surface::from_binding(
            &binding,
            &access.placement_prefix,
            credential
                .as_ref()
                .map(|credential| credential.secret())
                .transpose()?,
        )?
        .context("frozen placement object-store binding cannot be resolved")?;
        Ok(Box::new(S3SurfaceFetch {
            surface,
            egress: Arc::clone(&self.egress),
        }))
    }
}

/// A [`SurfaceFetch`] reading one registry's prefix from an R2 bucket.
pub(super) struct R2SurfaceFetch {
    pub(super) bucket: Bucket,
    pub(super) contract: R2Contract<WorkerR2BucketAdapter>,
    pub(super) prefix: String,
}

/// Opens the exact R2 snapshot admitted by the Native hybrid origin.
///
/// # Errors
///
/// Returns an error if the object disappeared, changed version, or R2 failed.
pub(crate) async fn hybrid_delivery_read(
    bucket: Bucket,
    target: &HybridDeliveryTarget,
    range: Option<(u64, u64)>,
) -> Result<StreamedRead> {
    let fetcher = R2SurfaceFetch {
        contract: R2Contract::new(WorkerR2BucketAdapter {
            bucket: bucket.as_ref().clone(),
        }),
        bucket,
        prefix: String::new(),
    };
    let read = fetcher
        .fetch_stream(&target.object_key, range)
        .await?
        .context("authorized R2 delivery object disappeared")?;
    anyhow::ensure!(
        read.total == target.object_size
            && read.strong_etag.as_deref() == Some(target.object_etag.as_str()),
        "authorized R2 delivery object changed after Native admission"
    );
    Ok(read)
}

/// Confirms a bodyless HEAD against the exact Native-authorized R2 snapshot.
///
/// # Errors
///
/// Returns an error if the object disappeared, changed version, or R2 failed.
pub(crate) async fn hybrid_delivery_head(
    bucket: Bucket,
    target: &HybridDeliveryTarget,
) -> Result<()> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    let head = contract
        .head(&target.object_key)
        .await?
        .context("authorized R2 delivery object disappeared")?;
    anyhow::ensure!(
        head.size == target.object_size && head.etag == target.object_etag,
        "authorized R2 delivery object changed after Native admission"
    );
    Ok(())
}

pub(crate) async fn hybrid_r2_put(bucket: Bucket, object_key: &str, bytes: &[u8]) -> Result<()> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract.put(object_key, bytes).await
}

/// Writes an object stamped with the guard's monotonic `x-aos-guard-attempt`
/// metadata so unknown-outcome read-back can disambiguate identical-byte writes.
pub(crate) async fn hybrid_r2_put_with_attempt(
    bucket: Bucket,
    object_key: &str,
    bytes: &[u8],
    attempt: u64,
) -> Result<()> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract.put_with_attempt(object_key, bytes, attempt).await
}

/// Stages an object body before the guard makes the multipart object visible.
pub(crate) async fn hybrid_r2_create_multipart(bucket: Bucket, object_key: &str) -> Result<String> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract.create_multipart(object_key).await
}

/// Aborts a staged body after the guarded completion fails.
pub(crate) async fn hybrid_r2_abort_multipart(
    bucket: Bucket,
    object_key: &str,
    upload_id: &str,
) -> Result<()> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract.abort_multipart(object_key, upload_id).await?;
    Ok(())
}

/// Reads provider identity for an object-scoped hybrid delete guard.
pub(crate) async fn hybrid_r2_head(
    bucket: Bucket,
    object_key: &str,
) -> Result<Option<crate::r2_adapter::R2HeadObject>> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract.head(object_key).await
}

/// Deletes a key while its object-scoped guard holds the mutation turn.
pub(crate) async fn hybrid_r2_delete(bucket: Bucket, object_key: &str) -> Result<()> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract.delete(object_key).await
}

/// Completes a multipart write while its object-scoped guard holds the turn.
pub(crate) async fn hybrid_r2_complete(
    bucket: Bucket,
    object_key: &str,
    upload_id: &str,
    parts: &[PartTag],
) -> Result<String> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract
        .complete_multipart(object_key, upload_id, parts)
        .await
}

/// Writes one SQL-admitted multipart part directly into deployment R2.
///
/// # Errors
///
/// Returns an error if the provider rejects the upload identity or part body.
pub(crate) async fn hybrid_r2_upload_part(
    bucket: Bucket,
    object_key: &str,
    upload_id: &str,
    part_number: u32,
    bytes: &[u8],
) -> Result<String> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    Ok(contract
        .upload_part(object_key, upload_id, part_number, bytes)
        .await?
        .etag)
}

/// Reads a Git pack beside R2 for semantic pack-index validation.
///
/// # Errors
///
/// Returns an error when the companion is absent, oversized, or unreadable.
pub(crate) async fn hybrid_publication_companion_pack(
    bucket: Bucket,
    object_key: &str,
) -> Result<Vec<u8>> {
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket.as_ref().clone(),
    });
    contract
        .read_bounded(
            object_key,
            aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES as usize,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("publication companion pack is absent"))
}

/// Reads one immutable deployment-R2 object snapshot up to `max_bytes` along
/// with its exact size, strong ETag, and provider upload version.
///
/// # Errors
///
/// Returns an error if the R2 read fails, returns invalid object metadata, or
/// exceeds `max_bytes` or the reported object length.
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) async fn hybrid_r2_read_exact_snapshot(
    bucket: Bucket,
    key: &str,
    max_bytes: usize,
) -> Result<Option<(aos_hub_db::storage_work::StorageObjectIdentity, Vec<u8>)>> {
    use futures_util::StreamExt as _;

    let Some(object) = r2_get(bucket.as_ref(), key).await? else {
        return Ok(None);
    };
    let provider_version = r2_object_version(&object, key)?;
    let size_value = js_sys::Reflect::get(&object, &wasm_bindgen::JsValue::from_str("size"))
        .ok()
        .and_then(|value| value.as_f64())
        .filter(|value| {
            value.is_finite()
                && *value >= 0.0
                && value.fract() == 0.0
                && *value <= ((1_u64 << 53) - 1) as f64
        })
        .context("R2 get returned an invalid object size")?;
    let size = size_value as u64;
    anyhow::ensure!(
        size <= max_bytes as u64,
        "R2 object size exceeds bounded snapshot limit"
    );
    let raw_etag = js_sys::Reflect::get(&object, &wasm_bindgen::JsValue::from_str("etag"))
        .ok()
        .and_then(|value| value.as_string())
        .context("R2 get returned no ETag")?;
    let etag = aos_hub_model::delivery_http::strong_if_match_etag(&raw_etag)
        .with_context(|| format!("R2 get {key} returned an invalid strong ETag"))?;

    let body_js = js_sys::Reflect::get(&object, &wasm_bindgen::JsValue::from_str("body"))
        .unwrap_or(wasm_bindgen::JsValue::UNDEFINED);
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0).min(max_bytes));
    if !body_js.is_null() && !body_js.is_undefined() {
        let mut stream = r2_body_stream(body_js)?;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("reading R2 snapshot body stream")?;
            let next_len = bytes
                .len()
                .checked_add(chunk.len())
                .context("R2 snapshot body length overflow")?;
            anyhow::ensure!(
                next_len <= max_bytes,
                "R2 snapshot body exceeds bounded limit"
            );
            bytes.extend_from_slice(&chunk);
        }
    }
    anyhow::ensure!(
        bytes.len() as u64 == size,
        "R2 snapshot body length differs from object metadata size"
    );

    Ok(Some((
        aos_hub_db::storage_work::StorageObjectIdentity {
            key: key.to_owned(),
            size,
            etag,
            provider_version: Some(provider_version),
        },
        bytes,
    )))
}

impl R2SurfaceFetch {
    async fn fetch_snapshot(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<(aos_hub_service::fetch::StreamedRead, String)>> {
        use futures_util::StreamExt as _;

        let key = keymap::r2_key(&self.prefix, path);
        // Construct range options through raw JS so absent fields are genuinely
        // absent: worker-rs 0.8.5 emits an invalid `suffix: undefined` alongside
        // offset/length. R2 returns the full object size on the same GET object,
        // keeping range metadata and the body on one object snapshot.
        let object = match range {
            Some((start, end)) if start <= end => {
                let length = end
                    .checked_sub(start)
                    .and_then(|span| span.checked_add(1))
                    .ok_or_else(|| {
                        aos_hub_service::placement_read::terminal_read_error(format!(
                            "R2 range length for {key} overflows u64"
                        ))
                    })?;
                r2_get_range(self.bucket.as_ref(), &key, start, length).await?
            }
            None => r2_get(self.bucket.as_ref(), &key).await?,
            Some(_) => r2_get(self.bucket.as_ref(), &key).await?,
        };
        let Some(object) = object else {
            return Ok(None);
        };
        let provider_version = r2_object_version(&object, &key)?;
        let total_value = js_sys::Reflect::get(&object, &wasm_bindgen::JsValue::from_str("size"))
            .ok()
            .and_then(|value| value.as_f64())
            .filter(|value| {
                value.is_finite()
                    && *value >= 0.0
                    && value.fract() == 0.0
                    && *value <= ((1_u64 << 53) - 1) as f64
            })
            .ok_or_else(|| {
                aos_hub_service::placement_read::terminal_read_error(format!(
                    "R2 get {key} returned an invalid object size"
                ))
            })?;
        let total = total_value as u64;
        let served = match range {
            Some((start, end)) if start < total => Some((start, end.min(total.saturating_sub(1)))),
            _ => None,
        };
        let strong_etag = js_sys::Reflect::get(&object, &wasm_bindgen::JsValue::from_str("etag"))
            .ok()
            .and_then(|value| value.as_string())
            .map(|value| aos_hub_model::delivery_http::strong_if_match_etag(&value))
            .transpose()
            .with_context(|| format!("R2 get {key} returned an invalid strong ETag"))?;
        let body_js = js_sys::Reflect::get(&object, &wasm_bindgen::JsValue::from_str("body"))
            .unwrap_or(wasm_bindgen::JsValue::UNDEFINED);
        if body_js.is_null() || body_js.is_undefined() {
            // A bodyless R2 object is zero-length, so there is nothing to range
            // over — serve a whole-object empty body (`range: None`) regardless of
            // what was requested, so `cache_serve` emits `Content-Length: 0`
            // rather than a positive length against an empty body.
            return Ok(Some((
                aos_hub_service::fetch::StreamedRead {
                    body: aos_hub_service::fetch::StreamBody::empty(),
                    total,
                    range: None,
                    strong_etag,
                    snapshot_lease_id: None,
                },
                provider_version,
            )));
        }
        let stream = r2_body_stream(body_js)?;
        // Bound a ranged R2 body to the exact requested length. The R2 read
        // already starts at `start`, so no leading bytes are discarded.
        let (skip, remaining) = match served {
            Some((start, end)) => (0, end - start + 1),
            None => (0, u64::MAX),
        };
        let trimmed = futures_util::stream::try_unfold(
            (stream.boxed_local(), skip, remaining),
            |(mut stream, mut skip, mut remaining)| async move {
                if remaining == 0 {
                    return Ok(None);
                }
                loop {
                    match stream.next().await {
                        None => return Ok(None),
                        Some(Err(err)) => return Err(err),
                        Some(Ok(mut chunk)) => {
                            if skip > 0 {
                                // `skip as usize` is sound on wasm32 (32-bit
                                // usize) because `.min(chunk.len())` bounds it
                                // below `usize::MAX` before the cast.
                                let drop = (skip as usize).min(chunk.len());
                                chunk.drain(..drop);
                                skip -= drop as u64;
                                if chunk.is_empty() {
                                    continue;
                                }
                            }
                            // Compare/clamp in `u64`: `remaining` can exceed
                            // `u32::MAX` for a multi-GiB range, so `remaining as
                            // usize` on wasm32 would truncate the high bits and
                            // wrongly truncate the chunk. `chunk.len()` fits a
                            // u32, so the *bounded* `take` casts back safely.
                            let take = remaining.min(chunk.len() as u64) as usize;
                            chunk.truncate(take);
                            remaining -= take as u64;
                            return Ok(Some((chunk, (stream, skip, remaining))));
                        }
                    }
                }
            },
        );
        // `axum::body::Body::from_stream` requires `Send`; the R2 `ByteStream` is
        // `!Send`. `SendWrapper` makes it `Send` (sound on the single-threaded
        // Worker), so the *same* `StreamedRead` the native file path returns
        // flows through the shared `cache_serve` and the streaming bridge.
        let body =
            aos_hub_service::fetch::StreamBody::from_stream(send_wrapper::SendWrapper::new(trimmed));
        Ok(Some((
            aos_hub_service::fetch::StreamedRead {
                body,
                total,
                range: served,
                strong_etag,
                snapshot_lease_id: None,
            },
            provider_version,
        )))
    }
}

#[async_trait(?Send)]
impl SurfaceFetch for R2SurfaceFetch {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let key = keymap::r2_key(&self.prefix, path);
        self.contract
            .read_bounded(
                &key,
                usize::try_from(aos_hub_service::s3surface::MAX_S3_BUFFERED_OBJECT_BYTES)
                    .context("R2 buffered-object cap exceeds usize")?,
            )
            .await
    }

    async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<SurfaceListPage> {
        anyhow::ensure!(
            limit > 0 && limit <= aos_hub_service::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS,
            "invalid R2 listing page limit"
        );
        aos_hub_service::fetch::validate_surface_list_prefix(prefix)?;
        let listing_prefix = keymap::r2_key(&self.prefix, prefix);
        let page = self.contract.list(&listing_prefix, cursor, limit).await?;
        let mut entries = Vec::with_capacity(page.objects.len());
        for object in page.objects {
            if let Some(rel) = keymap::relative_key(&self.prefix, &object.key) {
                if !rel.is_empty() {
                    entries.push((
                        rel,
                        SurfaceListedEvidence {
                            size: i64::try_from(object.size)
                                .context("R2 listed object size exceeds i64")?,
                            strong_etag: object.etag,
                            provider_version: Some(object.version),
                        },
                    ));
                }
            }
        }
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        anyhow::ensure!(
            !entries.windows(2).any(|pair| pair[0].0 == pair[1].0),
            "R2 listing returned a duplicate relative key"
        );
        let paths = entries.iter().map(|(path, _)| path.clone()).collect();
        let evidence = entries.into_iter().collect();
        Ok(SurfaceListPage {
            paths,
            evidence,
            next_cursor: page.cursor,
        })
    }

    async fn inventory_evidence_bounded(
        &self,
        path: &str,
        maximum_bytes: u64,
    ) -> Result<Option<SurfaceObjectEvidence>> {
        use futures_util::TryStreamExt as _;

        // R2 binds the body, size, and ETag to one GET object snapshot. Hashing
        // that body is stronger and cheaper than issuing separate GETs before
        // and after it, whose bodies would be discarded merely to read ETags.
        let Some((read, provider_version)) = self.fetch_snapshot(path, None).await? else {
            return Ok(None);
        };
        let expected_size = read.total;
        anyhow::ensure!(
            expected_size <= maximum_bytes,
            "R2 object '{path}' declares {expected_size} bytes, exceeding the {maximum_bytes}-byte inventory limit"
        );
        let strong_etag = read.strong_etag;
        let mut stream = read.body.into_data_stream();
        let mut hasher = Sha256::new();
        let mut observed_size = 0_u64;
        while let Some(chunk) = stream.try_next().await? {
            observed_size = observed_size
                .checked_add(chunk.len() as u64)
                .with_context(|| format!("R2 object '{path}' size overflowed"))?;
            anyhow::ensure!(
                observed_size <= expected_size && observed_size <= maximum_bytes,
                "R2 object '{path}' exceeded its bounded inventory length while streaming"
            );
            hasher.update(&chunk);
        }
        anyhow::ensure!(
            observed_size == expected_size,
            "R2 object '{path}' snapshot declared {expected_size} bytes but streamed {observed_size}"
        );

        Ok(Some(SurfaceObjectEvidence {
            sha256: hasher.finalize().into(),
            size: i64::try_from(observed_size).context("R2 object size exceeds i64")?,
            strong_etag,
            provider_version: Some(provider_version),
        }))
    }

    async fn inventory_head(&self, path: &str) -> Result<Option<SurfaceInventoryHead>> {
        let key = keymap::r2_key(&self.prefix, path);
        self.contract
            .head(&key)
            .await?
            .map(|head| {
                Ok(SurfaceInventoryHead {
                    guarded_source: None,
                    size: i64::try_from(head.size).context("R2 object size exceeds i64")?,
                    strong_etag: Some(head.etag),
                    provider_version: Some(head.version),
                })
            })
            .transpose()
    }

    async fn inventory_chunk_bounded(
        &self,
        path: &str,
        offset: u64,
        expected_total: u64,
        maximum_bytes: u64,
    ) -> Result<Option<SurfaceInventoryChunk>> {
        use futures_util::TryStreamExt as _;

        anyhow::ensure!(
            maximum_bytes > 0 && offset < expected_total,
            "invalid R2 inventory range"
        );
        let length = maximum_bytes.min(expected_total - offset);
        let end = offset + length - 1;
        let Some((read, provider_version)) = self.fetch_snapshot(path, Some((offset, end))).await?
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            read.total == expected_total && read.range == Some((offset, end)),
            "R2 inventory range changed size or range"
        );
        let strong_etag = read
            .strong_etag
            .context("R2 inventory range has no strong ETag")?;
        let mut bytes = Vec::new();
        let mut stream = read.body.into_data_stream();
        while let Some(chunk) = stream.try_next().await? {
            anyhow::ensure!(
                (bytes.len() as u64).saturating_add(chunk.len() as u64) <= length,
                "R2 inventory range exceeded its bound"
            );
            bytes.extend_from_slice(&chunk);
        }
        anyhow::ensure!(
            bytes.len() as u64 == length,
            "R2 inventory range was truncated"
        );
        Ok(Some(SurfaceInventoryChunk {
            bytes,
            total: read.total,
            range: (offset, end),
            strong_etag,
            provider_version: Some(provider_version),
        }))
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        let key = keymap::r2_key(&self.prefix, path);
        Ok(self.contract.head(&key).await?.map(|object| object.etag))
    }

    async fn inventory_size(&self, path: &str) -> Result<Option<i64>> {
        let key = keymap::r2_key(&self.prefix, path);
        self.contract
            .head(&key)
            .await?
            .map(|object| i64::try_from(object.size).context("R2 object size exceeds i64"))
            .transpose()
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        Ok(self
            .fetch_snapshot(path, range)
            .await?
            .map(|(read, _)| read))
    }

    async fn size(&self, path: &str) -> Result<Option<u64>> {
        let key = keymap::r2_key(&self.prefix, path);
        Ok(self.contract.head(&key).await?.map(|object| object.size))
    }

    fn describe(&self) -> String {
        format!("r2://{}", self.prefix)
    }
}

/// A [`SurfaceFetch`] reading one resource's surface from an external
/// S3-compatible origin via per-object signed URLs.
///
/// The external-binding counterpart of [`R2SurfaceFetch`]: instead of an R2
/// `get`/`head`, each operation mints a short-lived presigned URL with
/// [`S3Surface::object_url`] and sends it through [`WorkerEgressClient`], whose
/// selected transport is Worker Fetch or the optional native router. Response
/// bodies stream through the isolate exactly like [`WorkerOriginFetch`] (so a
/// large NAR never buffers). A presigned URL signs only the `Host` header, so a
/// `Range` request header may be added freely on the streaming path.

#[cfg(feature = "worker-only")]
pub struct R2SurfaceWriteProvider {
    bucket: Bucket,
    db: Arc<Database>,
    credentials: Arc<dyn StorageCredentialResolver>,
    egress: Arc<WorkerEgressClient>,
    guard_env: Option<Env>,
}

#[cfg(feature = "worker-only")]
impl R2SurfaceWriteProvider {
    /// Wrap a bound R2 bucket (`env.bucket(binding)`) as a surface write
    /// provider, with the HubDb [`Database`] and [`SecretVersionResolver`] used to resolve
    /// external S3/R2 bindings.
    #[must_use]
    pub fn new(
        bucket: Bucket,
        db: Arc<Database>,
        secrets: Arc<dyn SecretVersionResolver>,
        egress: Arc<WorkerEgressClient>,
    ) -> R2SurfaceWriteProvider {
        let credentials = Arc::new(DatabaseStorageCredentialResolver::new(
            Arc::clone(&db),
            secrets,
        ));
        R2SurfaceWriteProvider {
            bucket,
            db,
            credentials,
            egress,
            guard_env: None,
        }
    }

    /// Attaches the Worker [`Env`] so writes, multipart completions, and
    /// deletions on the deployment R2 bucket route through the object-scoped
    /// [`crate::hybrid_object::HybridObjectGuard`] durable object.
    #[must_use]
    pub fn with_guard_env(mut self, env: Env) -> Self {
        self.guard_env = Some(env);
        self
    }
}

#[cfg(feature = "worker-only")]
#[async_trait(?Send)]
impl SurfaceWriteProvider for R2SurfaceWriteProvider {
    async fn placement_writer(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        let revision = self
            .db
            .placement_publication_write_revision(placement.id)
            .await?
            .with_context(|| {
                format!(
                    "placement '{}' has no validated publication write capability",
                    placement.name
                )
            })?;
        self.placement_writer_at_revision(placement, &revision)
            .await
    }

    async fn placement_writer_at_revision(
        &self,
        placement: &SurfacePlacementRecord,
        revision: &BindingWriteRevisionRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        anyhow::ensure!(
            placement.binding_id == revision.binding_id,
            "placement '{}' does not match frozen binding revision",
            placement.name
        );
        if let Some(surface) = placement_s3_surface(
            &self.db,
            self.credentials.as_ref(),
            placement,
            Some(revision),
        )
        .await?
        {
            return Ok(Box::new(S3Write {
                surface,
                egress: Arc::clone(&self.egress),
            }));
        }
        Ok(Box::new(self.deployment_r2_writer(&placement.prefix)))
    }

    async fn placement_deleter(
        &self,
        placement: &SurfacePlacementRecord,
        expected_binding_resource_version: i64,
        delete_credential_generation: i64,
    ) -> Result<Box<dyn SurfaceWrite>> {
        // The deployment bucket is deleted through the Worker binding itself;
        // every other object store needs exact external delete credentials.
        if let Some(deleter) = self
            .deployment_r2_deleter(
                placement.binding_id,
                expected_binding_resource_version,
                &placement.prefix,
            )
            .await?
        {
            return Ok(deleter);
        }
        let surface = placement_s3_delete_surface(
            &self.db,
            self.credentials.as_ref(),
            placement,
            expected_binding_resource_version,
            delete_credential_generation,
        )
        .await?;
        Ok(Box::new(S3Write {
            surface,
            egress: Arc::clone(&self.egress),
        }))
    }

    async fn frozen_placement_deleter(
        &self,
        access: &FrozenSurfaceAccess,
    ) -> Result<Box<dyn SurfaceWrite>> {
        let binding = frozen_access_binding(&self.db, access).await?;
        if binding.kind == "deployment_r2" {
            return Ok(Box::new(
                self.deployment_r2_writer(&access.placement_prefix),
            ));
        }
        if binding.is_instance_default {
            anyhow::bail!("instance-default object stores cannot enforce conditional deletion");
        }
        anyhow::ensure!(
            matches!(binding.kind.as_str(), "s3" | "r2"),
            "frozen placement uses unsupported Worker storage"
        );
        let credential = frozen_delete_credential(self.credentials.as_ref(), access)
            .await?
            .context("object-store frozen deletion requires exact credentials")?;
        let surface = S3Surface::from_binding(
            &binding,
            &access.placement_prefix,
            Some(credential.secret()?),
        )?
        .context("frozen deletion object-store binding cannot be resolved")?;
        Ok(Box::new(S3Write {
            surface,
            egress: Arc::clone(&self.egress),
        }))
    }
}

#[cfg(feature = "worker-only")]
impl R2SurfaceWriteProvider {
    /// Returns the bound deployment bucket as a fenced deleter when the
    /// placement's binding is the Worker's own `deployment_r2` binding.
    ///
    /// The binding resource version is checked exactly like the external
    /// object-store path so a retargeted binding cannot reuse a reviewed plan.
    async fn deployment_r2_deleter(
        &self,
        binding_id: i64,
        expected_binding_resource_version: i64,
        prefix: &str,
    ) -> Result<Option<Box<dyn SurfaceWrite>>> {
        let binding = self
            .db
            .binding(binding_id)
            .await?
            .context("deletion placement references a missing binding")?;
        if binding.kind != "deployment_r2" {
            return Ok(None);
        }
        anyhow::ensure!(
            binding.resource_version == expected_binding_resource_version,
            "deployment R2 binding changed after deletion was planned"
        );
        Ok(Some(Box::new(self.deployment_r2_writer(prefix))))
    }

    fn deployment_r2_writer(&self, prefix: &str) -> R2Write {
        R2Write {
            contract: R2Contract::new(WorkerR2BucketAdapter {
                bucket: self.bucket.as_ref().clone(),
            }),
            prefix: prefix.to_string(),
            guard_env: self.guard_env.clone(),
        }
    }
}

/// A [`SurfaceWrite`] writing one registry's prefix into an R2 bucket.
///
/// Logical surface paths map to R2 keys through the same
/// [`crate::keymap::r2_key`] mapping the read side
/// ([`R2SurfaceFetch`]) uses, so a draft written here is read back by the same
/// key. R2 puts are atomic per object, so no temp-file + rename dance is needed;
/// R2 keys are a flat namespace, so there is no traversal/symlink escape to
/// guard against (the key map normalizes the prefix join).
pub(super) struct R2Write {
    pub(super) contract: R2Contract<WorkerR2BucketAdapter>,
    pub(super) prefix: String,
    pub(super) guard_env: Option<Env>,
}

#[async_trait(?Send)]
impl SurfaceWrite for R2Write {
    fn multipart_protocol_version(&self) -> Option<u32> {
        Some(1)
    }

    fn abandoned_multipart_lifetime_secs(&self) -> Option<u64> {
        // The deployment reconciles an all-prefix lifecycle rule before this
        // Worker is installed, bounding an upload whose opaque creation
        // response never reached the caller.
        Some(7 * 24 * 60 * 60)
    }

    fn expected_multipart_etag(&self, parts: &[PartTag]) -> Result<Option<String>> {
        aos_hub_service::surface_write::md5_multipart_etag(parts)
    }

    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let key = keymap::r2_key(&self.prefix, path);
        if let Some(env) = self.guard_env.as_ref() {
            return crate::hybrid_object::put(env, &key, bytes).await;
        }
        self.contract.put(&key, bytes).await
    }

    fn supports_conditional_write(&self) -> bool {
        self.guard_env.is_none()
    }

    async fn write_conditional(
        &self,
        path: &str,
        bytes: &[u8],
        precondition: &aos_hub_service::surface_write::ConditionalWritePrecondition,
    ) -> Result<aos_hub_service::surface_write::ConditionalWriteOutcome> {
        let key = keymap::r2_key(&self.prefix, path);
        if self.guard_env.is_some() {
            anyhow::bail!("hybrid guarded R2 path does not expose direct conditional writes");
        }
        self.contract
            .put_conditional(&key, bytes, precondition)
            .await
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let key = if aos_hub_db::storage_work::admitted_direct_staging_path(path) {
            path.to_owned()
        } else {
            keymap::r2_key(&self.prefix, path)
        };
        if let Some(env) = self.guard_env.as_ref() {
            return crate::hybrid_object::delete_staging(env, &key).await;
        }
        self.contract.delete(&key).await
    }

    async fn delete_if_matches(
        &self,
        path: &str,
        expected: &aos_hub_service::surface_write::SurfaceDeletePrecondition,
    ) -> Result<aos_hub_service::surface_write::SurfaceDeleteOutcome> {
        if self.guard_env.is_some() {
            let claim_id = format!("r2-del:{}", uuid::Uuid::new_v4().simple());
            return self
                .delete_if_matches_claimed(path, expected, &claim_id)
                .await;
        }
        let key = keymap::r2_key(&self.prefix, path);
        self.contract.delete_if_matches(&key, expected).await
    }

    async fn delete_if_matches_claimed(
        &self,
        path: &str,
        expected: &aos_hub_service::surface_write::SurfaceDeletePrecondition,
        claim_id: &str,
    ) -> Result<aos_hub_service::surface_write::SurfaceDeleteOutcome> {
        let key = keymap::r2_key(&self.prefix, path);
        if let Some(env) = self.guard_env.as_ref() {
            // Fail closed when guard metadata is incomplete; never silently
            // fall back to unguarded `R2Contract` on a guarded deployment bucket.
            let etag = expected
                .etag
                .as_deref()
                .filter(|value| !value.is_empty())
                .context("guarded R2 deletion requires a strong ETag")?;
            let size = expected
                .size
                .and_then(|value| u64::try_from(value).ok())
                .context("guarded R2 deletion requires a reviewed object size")?;
            let version = expected
                .expected_provider_version
                .as_deref()
                .filter(|value| !value.is_empty())
                .context("guarded R2 deletion requires an upload version")?;
            anyhow::ensure!(
                aos_hub_db::storage_work::valid_provider_version(version),
                "guarded R2 deletion received an invalid upload version"
            );
            let canonical_etag = aos_hub_model::delivery_http::strong_if_match_etag(etag)?;
            let claim = crate::hybrid_object::DeleteClaim {
                claim_id: claim_id.to_owned(),
                expected_etag: canonical_etag,
                expected_size: size,
                expected_hash: expected.content_hash.clone(),
                expected_provider_version: Some(version.to_owned()),
                expected_incarnation: expected.expected_incarnation,
            };
            let outcome = crate::hybrid_object::delete_if_matches(env, &key, &claim).await?;
            return match outcome {
                crate::hybrid_object::DeleteOutcome::Deleted { .. } => Ok(
                    aos_hub_service::surface_write::SurfaceDeleteOutcome::ConditionalDeleteAcknowledged {
                        etag: etag.to_owned(),
                    },
                ),
                crate::hybrid_object::DeleteOutcome::NotFound => {
                    Ok(aos_hub_service::surface_write::SurfaceDeleteOutcome::NotFound)
                }
                crate::hybrid_object::DeleteOutcome::PreconditionFailed => Ok(
                    aos_hub_service::surface_write::SurfaceDeleteOutcome::PreconditionFailed {
                        detail: "backend object identity changed after inventory".to_string(),
                    },
                ),
                crate::hybrid_object::DeleteOutcome::NotPerformed => {
                    anyhow::bail!("guarded R2 deletion was settled as not performed")
                }
            };
        }
        self.contract.delete_if_matches(&key, expected).await
    }

    async fn create_multipart(&self, path: &str) -> Result<String> {
        let key = keymap::r2_key(&self.prefix, path);
        self.contract.create_multipart(&key).await
    }

    async fn upload_part(
        &self,
        path: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<PartTag> {
        let key = keymap::r2_key(&self.prefix, path);
        self.contract
            .upload_part(&key, upload_id, part_number, bytes)
            .await
    }

    async fn complete_multipart(
        &self,
        path: &str,
        upload_id: &str,
        parts: &[PartTag],
    ) -> Result<String> {
        let key = keymap::r2_key(&self.prefix, path);
        if let Some(env) = self.guard_env.as_ref() {
            return crate::hybrid_object::complete(env, &key, upload_id, parts).await;
        }
        self.contract
            .complete_multipart(&key, upload_id, parts)
            .await
    }

    async fn abort_multipart(&self, path: &str, upload_id: &str) -> Result<MultipartAbortOutcome> {
        let key = keymap::r2_key(&self.prefix, path);
        self.contract.abort_multipart(&key, upload_id).await
    }
}

/// Executes the production reflection adapter against an exact R2 JavaScript
/// object shape inside workerd.
///
/// Open-source workerd cannot provision a real R2 binding, so the `do-e2e`
/// artifact supplies the JavaScript methods and response objects that the
/// production adapter reflects. This catches method-name, argument-shape,
/// response-field, promise, and multipart-resume drift without substituting a
/// second Rust implementation of [`R2BucketAdapter`].
///
/// # Errors
///
/// Returns an error when the production adapter rejects the fixture shape or
/// emits any argument sequence other than the Cloudflare R2 contract.

pub(super) fn js_method(obj: &wasm_bindgen::JsValue, name: &str) -> Result<js_sys::Function> {
    use wasm_bindgen::JsCast;
    js_sys::Reflect::get(obj, &wasm_bindgen::JsValue::from_str(name))
        .map_err(|e| anyhow::anyhow!("missing JS method {name}: {e:?}"))?
        .dyn_into::<js_sys::Function>()
        .map_err(|e| anyhow::anyhow!("JS {name} is not a function: {e:?}"))
}

/// Coerce a JS call result into a `Promise`, tagging errors with `key`/`op`.
pub(super) fn js_promise(
    result: std::result::Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>,
    key: &str,
    op: &str,
) -> Result<js_sys::Promise> {
    use wasm_bindgen::JsCast;
    result
        .map_err(|e| anyhow::anyhow!("R2 {op} {key}: call: {e:?}"))?
        .dyn_into::<js_sys::Promise>()
        .map_err(|e| anyhow::anyhow!("R2 {op} {key}: did not return a promise: {e:?}"))
}
