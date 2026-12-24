//! Hybrid registry publication and binary-cache upload handlers.
//!
//! Coordinates preflight, admission, storage-local R2 writes, and completion
//! phases for registry objects/parts and binary-cache objects/parts without
//! relaying object bytes to the Native control plane.

use aos_hub_db::hybrid_ingress::{
    HybridCachePartAdmission, HybridCachePartAdmissionRequest, HybridCachePartCompletionRequest,
    HybridCachePartPreflight, HybridCacheUploadAdmission, HybridCacheUploadAdmissionRequest,
    HybridCacheUploadCompletionRequest, HybridCacheUploadPreflight, HybridPublicationPartAdmission,
    HybridPublicationPartAdmissionRequest, HybridPublicationPartCompletionRequest,
    HybridPublicationPartPreflight, HybridPublicationPartTag, HybridPublicationUploadAdmission,
    HybridPublicationUploadCompletionRequest, MAX_HYBRID_PUBLICATION_PLACEMENTS,
};
use base64::Engine as _;
use wasm_bindgen::JsValue;
use worker::{Env, Headers, Request, RequestInit, RequestRedirect, Response, Result};

use super::proxy::{
    is_forwarded_header, proxy_upload_phase, read_bounded_body, read_bounded_response,
};
use super::{MAX_CONTROL_BODY_BYTES, acquire_upload_permit, upload_capacity_exhausted_response};

pub(super) async fn upload_registry_part(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Put {
        return Response::error("method not allowed", 405);
    }
    let url = request.url()?;
    let Some((upload_id, part_number)) = url
        .path()
        .strip_prefix("/aos.hub.v1.PublishService/UploadPart/")
        .and_then(|suffix| suffix.split_once('/'))
    else {
        return Response::error("invalid publication multipart path", 400);
    };
    if upload_id.is_empty() || upload_id.len() > 64 || part_number.contains('/') {
        return Response::error("invalid publication multipart identity", 400);
    }
    let Ok(part_number) = part_number.parse::<u32>() else {
        return Response::error("invalid publication multipart part number", 400);
    };
    if part_number == 0 {
        return Response::error("invalid publication multipart part number", 400);
    }

    let preflight_request = upload_phase_request(&request, &[])?;
    let preflight_response = proxy_upload_phase(preflight_request, env, "preflight").await?;
    if preflight_response.status_code() != 200 {
        return Ok(preflight_response);
    }
    let Some(preflight_body) = read_bounded_response(preflight_response, 4096).await? else {
        return Response::error("publication multipart preflight is too large", 502);
    };
    let preflight: HybridPublicationPartPreflight = match serde_json::from_slice(&preflight_body) {
        Ok(preflight) => preflight,
        Err(_) => return Response::error("publication multipart preflight is invalid", 502),
    };
    let valid_digest = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if preflight.expected_part_size == 0
        || preflight.expected_part_size > MAX_CONTROL_BODY_BYTES as u64
        || !valid_digest(&preflight.sha256_state)
        || !valid_digest(&preflight.expected_sha256)
    {
        return Response::error("publication multipart part shape is invalid", 502);
    }
    let cumulative_bytes = preflight
        .prior_hashed_size
        .saturating_add(preflight.expected_part_size);
    if let Err(message) =
        crate::hybrid_control_stream::validate_worker_proxy_upload_size(upload_id, cumulative_bytes)
    {
        return Response::error(message, 413);
    }
    let Some(permit) = acquire_upload_permit(preflight.expected_part_size as usize).await else {
        return upload_capacity_exhausted_response();
    };
    let read_started_ms = js_sys::Date::now();
    let Some(bytes) =
        read_bounded_body(&mut request, preflight.expected_part_size as usize).await?
    else {
        return Response::error("publication multipart part is too large", 413);
    };
    if bytes.len() as u64 != preflight.expected_part_size {
        return Response::error("publication multipart part has the wrong size", 400);
    }
    let read_elapsed_ms = (js_sys::Date::now() - read_started_ms).max(0.0) as u64;
    let hash_started_ms = js_sys::Date::now();
    let Some(hashed_size) = preflight.prior_hashed_size.checked_add(bytes.len() as u64) else {
        return Response::error("publication multipart hash length overflowed", 502);
    };
    let next_sha256_state = match aos_hub_service::service::advance_multipart_sha256(
        &preflight.sha256_state,
        &bytes,
        hashed_size,
        preflight.final_part,
    ) {
        Ok(state) => state,
        Err(_) => return Response::error("publication multipart hash state is invalid", 502),
    };
    if preflight.final_part && next_sha256_state != preflight.expected_sha256 {
        return Response::error("publication multipart bytes have the wrong digest", 400);
    }
    let body_sha256 =
        crate::digest::sha256_hex(&bytes, preflight.expected_part_size as usize).await?;
    let hash_elapsed_ms = (js_sys::Date::now() - hash_started_ms).max(0.0) as u64;
    let admission_body = serde_json::to_vec(&HybridPublicationPartAdmissionRequest {
        size: bytes.len() as u64,
        body_sha256: body_sha256.clone(),
        prior_hashed_size: preflight.prior_hashed_size,
        next_sha256_state: next_sha256_state.clone(),
    })
    .map_err(|error| {
        worker::Error::RustError(format!("publication part admission JSON: {error}"))
    })?;
    let admission_request = upload_phase_request(&request, &admission_body)?;
    let admission_response = proxy_upload_phase(admission_request, env, "admit").await?;
    if admission_response.status_code() != 200 {
        return Ok(admission_response);
    }
    let Some(admission_body) = read_bounded_response(admission_response, 128 * 1024).await? else {
        return Response::error("publication multipart admission is too large", 502);
    };
    let admission: HybridPublicationPartAdmission = match serde_json::from_slice(&admission_body) {
        Ok(admission) => admission,
        Err(_) => return Response::error("publication multipart admission is invalid", 502),
    };
    if admission.claim_token.len() != 32
        || !admission
            .claim_token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || admission.destinations.is_empty()
        || admission.destinations.len() > MAX_HYBRID_PUBLICATION_PLACEMENTS
        || admission
            .destinations
            .windows(2)
            .any(|pair| pair[0].placement_id >= pair[1].placement_id)
        || admission.destinations.iter().any(|destination| {
            destination.placement_id <= 0
                || !valid_r2_key(&destination.object_key)
                || destination.backend_upload_id.is_empty()
                || destination.backend_upload_id.len() > 1024
        })
    {
        return Response::error("publication multipart destinations are invalid", 502);
    }
    let storage_started_ms = js_sys::Date::now();
    let mut placements = Vec::with_capacity(admission.destinations.len());
    for destination in &admission.destinations {
        let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
        let etag = match crate::surface::hybrid_r2_upload_part(
            bucket,
            &destination.object_key,
            &destination.backend_upload_id,
            part_number,
            &bytes,
        )
        .await
        {
            Ok(etag) => etag,
            Err(error) => {
                worker::console_error!("hybrid_publication_part_put_failed: {error:#}");
                return Response::error("publication multipart storage write failed", 503);
            }
        };
        placements.push(HybridPublicationPartTag {
            placement_id: destination.placement_id,
            etag,
        });
    }
    let size = bytes.len() as u64;
    drop(bytes);
    drop(permit);

    let storage_elapsed_ms = (js_sys::Date::now() - storage_started_ms).max(0.0) as u64;
    // Report byte-path costs separately from Native control calls without
    // logging object identifiers, provider URLs, or authorization material.
    worker::console_log!(
        "hybrid_publication_part_stored bytes={} placements={} read_ms={} hash_ms={} storage_ms={}",
        size,
        placements.len(),
        read_elapsed_ms,
        hash_elapsed_ms,
        storage_elapsed_ms,
    );
    let completion_body = serde_json::to_vec(&HybridPublicationPartCompletionRequest {
        admission,
        size,
        body_sha256,
        prior_hashed_size: preflight.prior_hashed_size,
        next_sha256_state,
        placements,
    })
    .map_err(|error| {
        worker::Error::RustError(format!("publication part completion JSON: {error}"))
    })?;
    let completion_request = upload_phase_request(&request, &completion_body)?;
    proxy_upload_phase(completion_request, env, "complete").await
}

pub(super) async fn upload_cache_part(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Put {
        return Response::error("method not allowed", 405);
    }
    let url = request.url()?;
    let Some((upload_id, part_number)) = url
        .path()
        .strip_prefix("/aos.hub.v1.BinaryCacheService/UploadPart/")
        .and_then(|suffix| suffix.split_once('/'))
    else {
        return Response::error("invalid cache multipart path", 400);
    };
    if upload_id.is_empty() || upload_id.len() > 128 || part_number.contains('/') {
        return Response::error("invalid cache multipart identity", 400);
    }
    let Ok(part_number) = part_number.parse::<u32>() else {
        return Response::error("invalid cache multipart part number", 400);
    };
    if part_number == 0 {
        return Response::error("invalid cache multipart part number", 400);
    }

    let preflight_request = upload_phase_request(&request, &[])?;
    let preflight_response = proxy_upload_phase(preflight_request, env, "preflight").await?;
    if preflight_response.status_code() != 200 {
        return Ok(preflight_response);
    }
    let Some(preflight_body) = read_bounded_response(preflight_response, 1024).await? else {
        return Response::error("cache multipart preflight is too large", 502);
    };
    let preflight: HybridCachePartPreflight = match serde_json::from_slice(&preflight_body) {
        Ok(preflight) => preflight,
        Err(_) => return Response::error("cache multipart preflight is invalid", 502),
    };
    if preflight.maximum_part_bytes == 0
        || preflight.maximum_part_bytes > MAX_CONTROL_BODY_BYTES as u64
    {
        return Response::error("cache multipart body limit is invalid", 502);
    }
    if let Err(message) = crate::hybrid_control_stream::validate_worker_proxy_upload_size(
        upload_id,
        preflight.declared_object_bytes,
    ) {
        return Response::error(message, 413);
    }
    if let Err(message) = crate::hybrid_control_stream::validate_worker_proxy_upload_size(
        upload_id,
        preflight.prior_uploaded_bytes,
    ) {
        return Response::error(message, 413);
    }
    let Some(permit) = acquire_upload_permit(preflight.maximum_part_bytes as usize).await else {
        return upload_capacity_exhausted_response();
    };
    let Some(bytes) =
        read_bounded_body(&mut request, preflight.maximum_part_bytes as usize).await?
    else {
        return Response::error("cache multipart part is too large", 413);
    };
    if bytes.is_empty() {
        return Response::error("cache multipart part is empty", 400);
    }
    let size = bytes.len() as u64;
    if let Err(message) = crate::hybrid_control_stream::validate_worker_proxy_upload_size(
        upload_id,
        preflight.prior_uploaded_bytes.saturating_add(size),
    ) {
        return Response::error(message, 413);
    }
    let sha256 = crate::digest::sha256_hex(&bytes, preflight.maximum_part_bytes as usize).await?;
    let admission_body = serde_json::to_vec(&HybridCachePartAdmissionRequest {
        size,
        sha256: sha256.clone(),
    })
    .map_err(|error| worker::Error::RustError(format!("cache part admission JSON: {error}")))?;
    let admission_request = upload_phase_request(&request, &admission_body)?;
    let admission_response = proxy_upload_phase(admission_request, env, "admit").await?;
    if admission_response.status_code() != 200 {
        return Ok(admission_response);
    }
    let Some(admission_body) = read_bounded_response(admission_response, 4096).await? else {
        return Response::error("cache multipart admission is too large", 502);
    };
    let admission: HybridCachePartAdmission = match serde_json::from_slice(&admission_body) {
        Ok(admission) => admission,
        Err(_) => return Response::error("cache multipart admission is invalid", 502),
    };
    if !valid_r2_key(&admission.object_key)
        || admission.backend_upload_id.is_empty()
        || admission.backend_upload_id.len() > 1024
    {
        return Response::error("cache multipart target is invalid", 502);
    }
    let etag = match admission.confirmed_etag {
        Some(etag) => etag,
        None => {
            let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
            match crate::surface::hybrid_r2_upload_part(
                bucket,
                &admission.object_key,
                &admission.backend_upload_id,
                part_number,
                &bytes,
            )
            .await
            {
                Ok(etag) => etag,
                Err(error) => {
                    worker::console_error!("hybrid_cache_part_put_failed: {error:#}");
                    return Response::error("cache multipart storage write failed", 503);
                }
            }
        }
    };
    drop(bytes);
    drop(permit);

    let completion_body =
        serde_json::to_vec(&HybridCachePartCompletionRequest { size, sha256, etag }).map_err(
            |error| worker::Error::RustError(format!("cache part completion JSON: {error}")),
        )?;
    let completion_request = upload_phase_request(&request, &completion_body)?;
    proxy_upload_phase(completion_request, env, "complete").await
}

pub(super) async fn upload_registry_object(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Put {
        return Response::error("method not allowed", 405);
    }
    // Authenticate and freeze the SQL destinations before consuming client bytes.
    let admission_request = upload_phase_request(&request, &[])?;
    let admission_response = proxy_upload_phase(admission_request, env, "admit").await?;
    if admission_response.status_code() != 200 {
        return Ok(admission_response);
    }
    let Some(admission_body) = read_bounded_response(admission_response, 64 * 1024).await? else {
        return Response::error("publication admission is too large", 502);
    };
    let admission: HybridPublicationUploadAdmission = match serde_json::from_slice(&admission_body)
    {
        Ok(admission) => admission,
        Err(_) => return Response::error("publication admission is invalid", 502),
    };
    if admission.size < 0
        || admission.size > MAX_CONTROL_BODY_BYTES as i64
        || admission.placements.is_empty()
        || admission.placements.len() > MAX_HYBRID_PUBLICATION_PLACEMENTS
        || admission
            .placements
            .windows(2)
            .any(|pair| pair[0].placement_id >= pair[1].placement_id)
    {
        return Response::error("publication admission identity is invalid", 502);
    }
    let Some(permit) = acquire_upload_permit(admission.size as usize).await else {
        return upload_capacity_exhausted_response();
    };
    let Some(bytes) = read_bounded_body(&mut request, MAX_CONTROL_BODY_BYTES).await? else {
        return Response::error("publication upload body is too large", 413);
    };
    let size = bytes.len() as u64;
    let sha256 = crate::digest::sha256_hex(&bytes, MAX_CONTROL_BODY_BYTES).await?;
    if aos_hub_service::service::verify_registry_publication_object_bytes(
        &admission.path,
        admission.size,
        &admission.sha256,
        &bytes,
    )
    .is_err()
    {
        return Response::error("publication object bytes are invalid", 400);
    }

    let needs_companion = aos_hub_model::keymap::is_git_pack_index_path(&admission.path);
    for placement in &admission.placements {
        if placement.placement_id <= 0
            || placement.placement_resource_version <= 0
            || placement.binding_id <= 0
            || placement.binding_resource_version <= 0
            || placement.companion_pack_key.is_some() != needs_companion
            || !valid_r2_key(&placement.object_key)
            || placement
                .companion_pack_key
                .as_ref()
                .is_some_and(|key| !valid_r2_key(key))
        {
            return Response::error("publication placement key is invalid", 502);
        }
        if let Some(companion_key) = &placement.companion_pack_key {
            let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
            let pack = match crate::surface::hybrid_publication_companion_pack(
                bucket,
                companion_key,
            )
            .await
            {
                Ok(pack) => pack,
                Err(error) => {
                    worker::console_error!("publication_companion_read_failed: {error:#}");
                    return Response::error("publication companion pack is unavailable", 503);
                }
            };
            if aos_registry_format::pack_index::validate_against_pack(
                &admission.path,
                &bytes,
                &pack,
            )
            .is_err()
            {
                return Response::error("publication pack index is invalid", 400);
            }
        }
    }
    for placement in &admission.placements {
        if let Err(error) = crate::hybrid_object::put(env, &placement.object_key, &bytes).await {
            worker::console_error!("publication_r2_put_failed: {error:#}");
            return Response::error("publication storage write failed", 503);
        }
    }
    drop(bytes);
    drop(permit);

    let completion_body = serde_json::to_vec(&HybridPublicationUploadCompletionRequest {
        size,
        sha256,
        placements: admission.placements,
    })
    .map_err(|error| worker::Error::RustError(format!("publication completion JSON: {error}")))?;
    let completion_request = upload_phase_request(&request, &completion_body)?;
    proxy_upload_phase(completion_request, env, "complete").await
}

pub(super) fn valid_r2_key(key: &str) -> bool {
    !key.is_empty()
        && !key.starts_with('/')
        && key.len() <= 1024
        && key
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

pub(super) async fn upload_cache_object(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Put {
        return Response::error("method not allowed", 405);
    }
    let url = request.url()?;
    let Some(encoded_path) = url.path().rsplit('/').next() else {
        return Response::error("invalid cache upload path", 400);
    };
    let path = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded_path)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let Some(path) = path else {
        return Response::error("invalid cache upload path", 400);
    };
    let preflight_request = upload_phase_request(&request, &[])?;
    let preflight_response = proxy_upload_phase(preflight_request, env, "preflight").await?;
    if preflight_response.status_code() != 200 {
        return Ok(preflight_response);
    }
    let Some(preflight_body) = read_bounded_response(preflight_response, 1024).await? else {
        return Response::error("cache upload preflight is too large", 502);
    };
    let preflight: HybridCacheUploadPreflight = match serde_json::from_slice(&preflight_body) {
        Ok(preflight) => preflight,
        Err(_) => return Response::error("cache upload preflight is invalid", 502),
    };
    if preflight.expected_size > MAX_CONTROL_BODY_BYTES as u64 {
        return Response::error("cache upload preflight size is invalid", 502);
    }
    let Some(permit) = acquire_upload_permit(preflight.expected_size as usize).await else {
        return upload_capacity_exhausted_response();
    };
    let Some(bytes) = read_bounded_body(&mut request, preflight.expected_size as usize).await?
    else {
        return Response::error("cache upload body is too large", 413);
    };
    if bytes.len() as u64 != preflight.expected_size {
        return Response::error("cache upload body size differs from its ticket", 400);
    }
    let sha256 = crate::digest::sha256_hex(&bytes, preflight.expected_size as usize).await?;
    let size = bytes.len() as u64;
    let projection = if path.ends_with(".narinfo") {
        let projection =
            match aos_hub_db::hybrid_ingress::projection::HybridNarinfoProjection::from_bytes(
                &bytes,
            ) {
                Ok(projection) => projection,
                Err(_) => {
                    return Response::error(
                        "narinfo semantic projection is invalid or too large",
                        400,
                    );
                }
            };
        if projection.validate_cache_path(&path).is_err() {
            return Response::error("narinfo does not match its selected cache path", 400);
        }
        Some(projection)
    } else {
        None
    };
    let admission_request = HybridCacheUploadAdmissionRequest {
        size,
        sha256: sha256.clone(),
        projection,
    };
    let admission_body = serde_json::to_vec(&admission_request)
        .map_err(|error| worker::Error::RustError(format!("cache admission JSON: {error}")))?;
    let admission_request = upload_phase_request(&request, &admission_body)?;
    let admission_response = proxy_upload_phase(admission_request, env, "admit").await?;
    if admission_response.status_code() != 200 {
        return Ok(admission_response);
    }
    let Some(admission_body) = read_bounded_response(admission_response, 4096).await? else {
        return Response::error("cache upload admission is too large", 502);
    };
    let admission: HybridCacheUploadAdmission = match serde_json::from_slice(&admission_body) {
        Ok(admission) => admission,
        Err(_) => return Response::error("cache upload admission is invalid", 502),
    };
    if admission.completed && admission.object_key.is_none() {
        return Response::empty().map(|response| response.with_status(201));
    }
    let Some(object_key) = admission.object_key.filter(|_| !admission.completed) else {
        return Response::error("cache upload admission is invalid", 502);
    };
    if object_key.is_empty()
        || object_key.starts_with('/')
        || object_key
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Response::error("cache upload key is invalid", 502);
    }
    if let Err(error) = crate::hybrid_object::put(env, &object_key, &bytes).await {
        worker::console_error!("hybrid_cache_upload_put_failed: {error:#}");
        return Response::error("cache upload storage write failed", 503);
    }
    drop(bytes);
    drop(permit);

    let completion = HybridCacheUploadCompletionRequest { size, sha256 };
    let completion_body = serde_json::to_vec(&completion)
        .map_err(|error| worker::Error::RustError(format!("cache completion JSON: {error}")))?;
    let completion_request = upload_phase_request(&request, &completion_body)?;
    proxy_upload_phase(completion_request, env, "complete").await
}

pub(super) fn upload_phase_request(original: &Request, body: &[u8]) -> Result<Request> {
    upload_phase_request_with_method(original, body, worker::Method::Put)
}

pub(super) fn upload_phase_request_with_method(
    original: &Request,
    body: &[u8],
    method: worker::Method,
) -> Result<Request> {
    upload_phase_request_with_url(original, body, method, original.url()?.as_str())
}

pub(super) fn upload_phase_request_with_url(
    original: &Request,
    body: &[u8],
    method: worker::Method,
    target_url: &str,
) -> Result<Request> {
    let headers = Headers::new();
    for (name, value) in original.headers().entries() {
        if is_forwarded_header(&name) && name != "cf-connecting-ip" {
            continue;
        }
        headers.append(&name, &value)?;
    }
    headers.set("content-type", "application/json")?;
    headers.delete("content-length")?;
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual);
    let js_body: JsValue = js_sys::Uint8Array::from(body).into();
    init.with_body(Some(js_body));
    Request::new_with_init(target_url, &init)
}
