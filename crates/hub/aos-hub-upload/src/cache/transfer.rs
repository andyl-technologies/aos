//! Sends one file to a binary cache.
//!
//! The Hub's policy picks the route, never the browser. Direct uploads go to
//! storage and resume after a reload. When the Hub receives the bytes itself,
//! small files travel in one request and larger ones in parts. Those parts are
//! remembered only while this page stays open.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use aos_hub_api::direct_upload::DirectCapabilitiesTarget;
use aos_hub_api::{
    AbortCacheMultipartUploadRequest, BINARY_CACHE_SERVICE_ABORT_CACHE_MULTIPART_UPLOAD_PATH,
    BINARY_CACHE_SERVICE_BEGIN_CACHE_MULTIPART_UPLOAD_PATH,
    BINARY_CACHE_SERVICE_COMPLETE_CACHE_MULTIPART_UPLOAD_PATH,
    BINARY_CACHE_SERVICE_CREATE_CACHE_OBJECT_UPLOADS_PATH, BeginCacheMultipartUploadRequest,
    BeginCacheMultipartUploadResponse, CacheMultipartPart, CacheMultipartUploadResponse,
    CompleteCacheMultipartUploadRequest, CreateCacheObjectUploadsRequest,
    CreateCacheObjectUploadsResponse,
};
use web_sys::File;

use crate::direct;
use crate::progress::{Phase, Progress};
use crate::transport::ApiClient;

/// Identifies the same chosen file for the same place in a cache.
type SourceKey = (String, String, u64, u64);

struct PartialUpload {
    upload: BeginCacheMultipartUploadResponse,
    parts: Vec<CacheMultipartPart>,
}

/// Unfinished multipart uploads of this page, so a retry continues them.
#[derive(Clone, Default)]
pub(crate) struct PartialUploads(Rc<RefCell<HashMap<SourceKey, PartialUpload>>>);

impl PartialUploads {
    fn progress(&self, key: &SourceKey) -> Option<(BeginCacheMultipartUploadResponse, usize, u64)> {
        let uploads = self.0.borrow();
        let partial = uploads.get(key)?;
        let done = partial.parts.len();
        Some((
            partial.upload.clone(),
            done,
            partial.upload.part_size.saturating_mul(done as u64),
        ))
    }

    fn start(&self, key: SourceKey, upload: BeginCacheMultipartUploadResponse) {
        let parts = Vec::new();
        self.0
            .borrow_mut()
            .insert(key, PartialUpload { upload, parts });
    }

    fn add(&self, key: &SourceKey, part: CacheMultipartPart) {
        if let Some(partial) = self.0.borrow_mut().get_mut(key) {
            partial.parts.push(part);
        }
    }

    fn take(&self, key: &SourceKey) -> Option<PartialUpload> {
        self.0.borrow_mut().remove(key)
    }

    fn take_path(&self, cache_id: &str, path: &str) -> Vec<PartialUpload> {
        let mut uploads = self.0.borrow_mut();
        let keys: Vec<SourceKey> = uploads
            .keys()
            .filter(|(cache, item, _, _)| cache == cache_id && item == path)
            .cloned()
            .collect();
        keys.iter().filter_map(|key| uploads.remove(key)).collect()
    }
}

/// Uploads `file` to `path` in one cache, continuing earlier progress.
///
/// # Errors
///
/// Returns display-safe text. Progress that can be continued is kept.
pub(crate) async fn upload(
    client: &ApiClient,
    partial: &PartialUploads,
    cache_id: String,
    path: String,
    file: File,
    progress: &Progress,
) -> Result<(), String> {
    let target = DirectCapabilitiesTarget::Cache {
        cache_id: cache_id.clone(),
    };
    let capabilities = client
        .discover_upload(&target)
        .await
        .map_err(|error| error.to_string())?;
    if let Some(capabilities) = capabilities {
        direct::upload(client.clone(), capabilities, path, file, progress).await?;
        return Ok(());
    }

    // The older route stays pinned to a positive policy answer. A refreshed
    // session cannot switch a body in flight to an account that requires
    // direct uploads.
    upload_through_hub(
        &client.for_legacy_upload(),
        partial,
        cache_id,
        path,
        &file,
        progress,
    )
    .await
}

async fn upload_through_hub(
    client: &ApiClient,
    partial: &PartialUploads,
    cache_id: String,
    path: String,
    file: &File,
    progress: &Progress,
) -> Result<(), String> {
    let size = direct::source::file_size(file)?;
    let key = (
        cache_id.clone(),
        path.clone(),
        size,
        file.last_modified() as u64,
    );
    if partial.progress(&key).is_some() {
        return send_parts(client, partial, &key, file, progress).await;
    }

    progress.report(Phase::Admitting, 0, 0, 0, size);
    let admission: CreateCacheObjectUploadsResponse = client
        .call(
            BINARY_CACHE_SERVICE_CREATE_CACHE_OBJECT_UPLOADS_PATH,
            &CreateCacheObjectUploadsRequest {
                cache_id: cache_id.clone(),
                path: path.clone(),
                paths: Vec::new(),
                size,
                sizes: Vec::new(),
                delivery_url: String::new(),
            },
        )
        .await
        .map_err(|error| error.to_string())?;
    if !admission.upload_url.is_empty() {
        progress.report(Phase::Sending, 0, 1, 0, size);
        client
            .put_cache_object(
                &admission.upload_url,
                file,
                &progress.sending(0, 1, 0, size),
            )
            .await
            .map_err(|error| explain_refusal(error.to_string()))?;
        progress.report(Phase::Finishing, 1, 1, size, size);
        return Ok(());
    }

    if size == 0 {
        return Err("This Hub can't store an empty file here. Choose a file with contents.".into());
    }
    let upload: BeginCacheMultipartUploadResponse = client
        .call(
            BINARY_CACHE_SERVICE_BEGIN_CACHE_MULTIPART_UPLOAD_PATH,
            &BeginCacheMultipartUploadRequest {
                cache_id,
                delivery_url: String::new(),
                path,
                byte_size: size,
                sha256: String::new(),
            },
        )
        .await
        .map_err(|error| explain_refusal(error.to_string()))?;
    if upload.upload_id.is_empty() || upload.part_size == 0 || upload.part_upload_url.is_empty() {
        return Err("The Hub returned an incomplete upload.".into());
    }
    partial.start(key.clone(), upload);
    send_parts(client, partial, &key, file, progress).await
}

/// Explains the refusals that depend on the cache instead of the file.
///
/// The Hub words them for operators. Every other message is already specific.
fn explain_refusal(message: String) -> String {
    // Files above the limit for one request are sent in parts, which storage
    // without a cleanup rule for unfinished uploads does not support.
    if message.contains("abandoned-upload lifecycle") {
        return "This file is too large to send in one piece, and this cache's storage can't take \
                it in parts because it never cleans up unfinished uploads. Ask an administrator \
                to give the cache S3-compatible storage with a cleanup rule."
            .into();
    }
    if message.contains("referenced store paths are missing") {
        return "The cache doesn't have the archive this file describes, or a package it refers \
                to. Upload those first, then retry."
            .into();
    }
    message
}

/// Sends the remaining parts in order, then asks the Hub to assemble them.
///
/// A lost connection keeps the confirmed parts for the next attempt. Any other
/// failure abandons the upload, because the Hub will not accept it any more.
async fn send_parts(
    client: &ApiClient,
    partial: &PartialUploads,
    key: &SourceKey,
    file: &File,
    progress: &Progress,
) -> Result<(), String> {
    match send_remaining_parts(client, partial, key, file, progress).await {
        Ok(()) => Ok(()),
        Err(error) if client.fault().is_some() => Err(error),
        Err(error) => {
            if let Some(abandoned) = partial.take(key) {
                abort(client, &abandoned.upload.upload_id).await;
            }
            Err(error)
        }
    }
}

async fn send_remaining_parts(
    client: &ApiClient,
    partial: &PartialUploads,
    key: &SourceKey,
    file: &File,
    progress: &Progress,
) -> Result<(), String> {
    let size = key.2;
    let (upload, done, mut start) = partial
        .progress(key)
        .ok_or("The upload is no longer in progress.")?;
    let total = u32::try_from(size.div_ceil(upload.part_size))
        .map_err(|_| "This file needs too many parts for a browser upload.")?;
    let mut number = u32::try_from(done).unwrap_or(total);

    progress.report(Phase::Sending, number, total, start.min(size), size);
    while start < size {
        let end = start.saturating_add(upload.part_size).min(size);
        let body = file
            .slice_with_f64_and_f64(start as f64, end as f64)
            .map_err(|_| "The browser could not read the file. Choose it again.")?;
        let url = format!(
            "{}/{}",
            upload.part_upload_url.trim_end_matches('/'),
            number + 1
        );
        let part = client
            .put_cache_object(&url, &body, &progress.sending(number, total, start, size))
            .await
            .map_err(|error| error.to_string())?
            .filter(|part| part.part_number == number + 1 && !part.etag.is_empty())
            .ok_or("The Hub did not confirm an uploaded part.")?;

        partial.add(key, part);
        start = end;
        number += 1;
        progress.report(Phase::Sending, number, total, end, size);
    }

    progress.report(Phase::Finishing, total, total, size, size);
    let parts = partial
        .0
        .borrow()
        .get(key)
        .map(|item| item.parts.clone())
        .unwrap_or_default();
    client
        .call::<_, CacheMultipartUploadResponse>(
            BINARY_CACHE_SERVICE_COMPLETE_CACHE_MULTIPART_UPLOAD_PATH,
            &CompleteCacheMultipartUploadRequest {
                upload_id: upload.upload_id,
                parts,
            },
        )
        .await
        .map_err(|error| error.to_string())?;
    partial.take(key);
    Ok(())
}

/// Discards what this page has sent for `path`, if anything.
pub(crate) async fn discard(
    client: &ApiClient,
    partial: &PartialUploads,
    cache_id: &str,
    path: &str,
) {
    for abandoned in partial.take_path(cache_id, path) {
        abort(client, &abandoned.upload.upload_id).await;
    }
}

/// Asks the Hub to drop an unfinished upload.
///
/// Best effort: the Hub expires unfinished uploads by itself, and the failure
/// that led here matters more to the person than this one.
async fn abort(client: &ApiClient, upload_id: &str) {
    let _ = client
        .call::<_, CacheMultipartUploadResponse>(
            BINARY_CACHE_SERVICE_ABORT_CACHE_MULTIPART_UPLOAD_PATH,
            &AbortCacheMultipartUploadRequest {
                upload_id: upload_id.to_owned(),
            },
        )
        .await;
}
