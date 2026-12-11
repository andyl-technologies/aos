//! Hybrid OCI manifest and chunked blob upload ingress.
//!
//! Keeps OCI object and manifest bytes on the Worker storage data plane while
//! exchanging only bounded authorization, preflight, and completion control
//! messages with Native.

use aos_hub_db::hybrid_ingress::{
    HYBRID_OCI_MANIFEST_UPLOAD_QUERY, HybridOciChunkAdmission, HybridOciChunkCompletionRequest,
    HybridOciManifestAdmission, HybridOciManifestPreflight, MAX_HYBRID_OCI_CHUNK_BYTES,
    MAX_HYBRID_OCI_MANIFEST_BYTES, oci_chunk_range_matches,
};
use worker::{Env, Headers, Request, RequestInit, RequestRedirect, Response, Result};

use super::acquire_upload_permit;
use super::oci_final;
use super::proxy::{
    is_forwarded_header, proxy_control, proxy_upload_phase, proxy_with_upload_phase,
    read_bounded_body, read_bounded_response,
};
use super::uploads::{
    upload_phase_request, upload_phase_request_with_method, upload_phase_request_with_url,
    valid_r2_key,
};

pub(super) fn is_oci_upload_collection(path: &str) -> bool {
    path.split_once("/v2/")
        .is_some_and(|(_, route_path)| route_path.ends_with("/blobs/uploads/"))
}

pub(super) fn is_oci_upload_session(path: &str) -> bool {
    path.split_once("/v2/")
        .and_then(|(_, route_path)| route_path.rsplit_once("/blobs/uploads/"))
        .is_some_and(|(repository, upload_id)| {
            !repository.is_empty() && !upload_id.is_empty() && !upload_id.contains('/')
        })
}

pub(super) fn is_oci_manifest(path: &str) -> bool {
    path.split_once("/v2/")
        .and_then(|(_, route)| route.rsplit_once("/manifests/"))
        .is_some_and(|(repository, reference)| {
            !repository.is_empty() && !reference.is_empty() && !reference.contains('/')
        })
}

pub(super) async fn put_oci_manifest(
    mut request: Request,
    env: &Env,
    context: &worker::Context,
) -> Result<Response> {
    let _permit = acquire_upload_permit().await;
    let mut completion_url = request.url()?;
    if completion_url
        .query_pairs()
        .any(|(key, _)| key == HYBRID_OCI_MANIFEST_UPLOAD_QUERY)
    {
        return Response::error("private manifest upload query is unavailable", 400);
    }
    let authorization_request = upload_phase_request(&request, &[])?;
    let authorization = proxy_upload_phase(authorization_request, env, "authorize").await?;
    if authorization.status_code() != 204 {
        return Ok(authorization);
    }
    let external_writer = match authorization
        .headers()
        .get("x-aos-oci-writer-kind")?
        .as_deref()
    {
        Some("external") => true,
        Some("managed") => false,
        _ => return Response::error("manifest writer selection is invalid", 502),
    };
    // Managed SDK promises retain this shared memory admission until settlement.
    // External has at most two bounded document ingress gates and its physical
    // producer independently owns the sole 8 MiB part admission.
    let memory = if external_writer {
        None
    } else {
        Some(std::rc::Rc::new(
            crate::mirror_import::buffers::acquire(false, || Ok(()))
                .await
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
        ))
    };
    let bytes = match read_bounded_body(&mut request, MAX_HYBRID_OCI_MANIFEST_BYTES).await? {
        Some(bytes) => bytes,
        None => return Response::error("manifest body exceeds the 4 MiB limit", 413),
    };
    if bytes.is_empty() {
        return Response::error("manifest body must not be empty", 400);
    }
    let media_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| aos_oci_types::MediaType::parse(&value).ok());
    let Some(media_type) = media_type else {
        return Response::error("manifest Content-Type is unsupported", 400);
    };
    let descriptor = aos_oci_types::Descriptor {
        media_type,
        digest: aos_oci_types::Sha256Digest::digest(&bytes),
        size: bytes.len() as u64,
        urls: Vec::new(),
        annotations: aos_oci_types::Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    };
    if aos_hub_db::oci_projection::OciDocumentProjection::from_stored_bytes(&descriptor, &bytes)
        .is_err()
        || (!media_type.is_image_manifest() && !media_type.is_image_index())
    {
        return Response::error("manifest semantic projection is invalid", 400);
    }
    let qualified = if external_writer {
        None
    } else {
        let qualified = match crate::oci_sdk_emulation::OciProviderConfig::load(env).await {
            Ok(qualified) => qualified,
            Err(_) => {
                return Response::error("manifest provider qualification is unavailable", 503);
            }
        };
        if qualified.verify_anchor(env, None).await.is_err() {
            return Response::error(
                "manifest managed provider qualification is unavailable",
                503,
            );
        }
        Some(qualified)
    };
    let mut sha256_state = aos_hub_db::db::OciSha256State::initial();
    sha256_state
        .update(&bytes)
        .map_err(|error| worker::Error::RustError(format!("manifest digest state: {error}")))?;
    let sha256 = crate::digest::sha256_hex(&bytes, MAX_HYBRID_OCI_MANIFEST_BYTES).await?;
    let preflight = serde_json::to_vec(&HybridOciManifestPreflight {
        media_type,
        sha256_state,
        managed_effect: qualified
            .as_ref()
            .map(|qualified| qualified.effect(env))
            .transpose()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    })
    .map_err(|error| worker::Error::RustError(format!("manifest preflight JSON: {error}")))?;
    let preflight_request = upload_phase_request(&request, &preflight)?;
    let response = match proxy_with_upload_phase(preflight_request, env, Some("preflight")).await {
        Ok(response) => response,
        Err(error) => {
            worker::console_error!("hybrid_manifest_preflight_failed: {error:#}");
            return Response::error("manifest upload origin is unavailable", 503);
        }
    };
    if response.status_code() != 200 {
        return Ok(response);
    }
    let Some(admission_body) = read_bounded_response(response, 16 * 1024).await? else {
        return Response::error("manifest admission is too large", 502);
    };
    let admission: HybridOciManifestAdmission = match serde_json::from_slice(&admission_body) {
        Ok(admission) => admission,
        Err(_) => return Response::error("manifest admission is invalid", 502),
    };
    let staging_prefix = format!("oci/uploads/{}/chunks/0-", admission.upload_id);
    let valid_key = admission
        .staging_object_key
        .strip_prefix(&staging_prefix)
        .and_then(|suffix| suffix.strip_suffix(&format!("-{sha256}")))
        .is_some_and(|attempt| {
            attempt.len() == 32
                && attempt
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    if admission.upload_id.len() != 32
        || !admission
            .upload_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || !aos_hub_db::direct_upload::valid_direct_digest(&admission.original_digest)
        || admission.byte_size != bytes.len() as u64
        || admission.sha256 != sha256
        || !valid_key
    {
        return Response::error("manifest admission identity is invalid", 502);
    }
    if external_writer != admission.external.is_some()
        || (external_writer && admission.managed_effect.is_some())
    {
        return Response::error("manifest writer selection changed during admission", 502);
    }
    if let Some(permit) = &admission.external {
        if permit.validate_shape().is_err()
            || permit.request.original.upload.upload_id != admission.upload_id
            || permit.request.original.writer.placement_prefix != admission.placement_prefix
            || permit.request.original.scope.full_key
                != aos_hub_model::keymap::r2_key(
                    &aos_hub_model::keymap::r2_key(
                        &permit.request.original.writer.binding_prefix,
                        &admission.placement_prefix,
                    ),
                    &admission.staging_object_key,
                )
            || permit.request.original.object
                != (aos_hub_db::storage_authority::external_object::oci::OciObjectOriginal::Chunk {
                    ordinal: 0,
                    offset: 0,
                    maximum_bytes: admission.byte_size,
                    prior_sha256: aos_hub_db::db::OciSha256State::initial(),
                    expected: Some(
                        aos_hub_db::storage_authority::external_object::oci::OciBytes {
                            sha256: admission.sha256.clone(),
                            size: admission.byte_size,
                        },
                    ),
                })
        {
            return Response::error(
                "external manifest admission differs from exact original bytes",
                502,
            );
        }
        let control = serde_json::to_vec(&permit.request).map_err(|_| {
            worker::Error::RustError("external OCI control encoding refused".into())
        })?;
        // Only the already bounded 4 MiB manifest uses this native body source.
        // Public blob chunks retain their streaming ingress path separately.
        let mut bytes = bytes;
        let source = worker::web_sys::Response::new_with_opt_u8_array(Some(bytes.as_mut_slice()))?
            .body()
            .ok_or_else(|| {
                worker::Error::RustError("external OCI manifest stream absent".into())
            })?;
        drop(bytes);
        match crate::external_object::stage_oci(env, source, &control, &permit.signature).await {
            Ok(reply)
                if reply.pending_effect_digest.is_none()
                    && reply.closed.as_ref().is_some_and(|closed| {
                        closed.bytes.size == admission.byte_size
                            && closed.bytes.sha256 == admission.sha256
                    }) => {}
            _ => return Response::error("external manifest stage is unsettled", 503),
        }
    } else {
        let qualified = qualified
            .as_ref()
            .ok_or_else(|| worker::Error::RustError("Managed OCI qualification absent".into()))?;
        let memory = memory.ok_or_else(|| {
            worker::Error::RustError("Managed OCI memory admission absent".into())
        })?;
        let object_key = aos_hub_model::keymap::r2_key(
            &admission.placement_prefix,
            &admission.staging_object_key,
        );
        if !valid_r2_key(&object_key) {
            return Response::error("manifest placement key is invalid", 502);
        }
        let Some(effect) = admission.managed_effect.as_ref() else {
            return Response::error("manifest effect original is absent", 502);
        };
        if qualified.check_effect(env, effect).is_err() {
            return Response::error(
                "manifest provider qualification expired before storage dispatch",
                503,
            );
        }
        if let Err(error) = crate::hybrid_object::put_oci_document(
            env,
            &object_key,
            &bytes,
            &qualified,
            effect,
            context,
            memory,
        )
        .await
        {
            worker::console_error!("hybrid_manifest_put_failed: {error:#}");
            return Response::error("manifest storage write failed", 503);
        }
        // The Managed SDK owner has settled; External has handed off its bounded
        // native source and released its Rust bytes before the physical stage wait.
        drop(bytes);
    }

    completion_url
        .query_pairs_mut()
        .append_pair(HYBRID_OCI_MANIFEST_UPLOAD_QUERY, &admission.upload_id);
    let completion = upload_phase_request_with_url(
        &request,
        b"{}",
        worker::Method::Put,
        completion_url.as_str(),
    )?;
    // Native independently reads closed metadata from the exact guarded stored original.
    if let Some(content_type) = request.headers().get("content-type")? {
        completion.headers().set("content-type", &content_type)?;
    } else {
        completion.headers().delete("content-type")?;
    }
    match proxy_with_upload_phase(completion, env, Some("complete")).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("hybrid_manifest_completion_failed: {error:#}");
            Response::error("manifest upload completion is unavailable", 503)
        }
    }
}

pub(super) async fn append_oci_upload_chunk(mut request: Request, env: &Env) -> Result<Response> {
    let _permit = acquire_upload_permit().await;
    let preflight_request = upload_phase_request_with_method(&request, &[], worker::Method::Patch)?;
    let preflight_response =
        match proxy_with_upload_phase(preflight_request, env, Some("preflight")).await {
            Ok(response) => response,
            Err(error) => {
                worker::console_error!("hybrid_oci_preflight_failed: {error:#}");
                return Response::error("OCI upload origin is unavailable", 503);
            }
        };
    if preflight_response.status_code() != 200 {
        return Ok(preflight_response);
    }
    let Some(preflight_body) = read_bounded_response(preflight_response, 16 * 1024).await? else {
        return Response::error("OCI chunk admission is too large", 502);
    };
    let admission: HybridOciChunkAdmission = match serde_json::from_slice(&preflight_body) {
        Ok(admission) => admission,
        Err(_) => return Response::error("OCI chunk admission is invalid", 502),
    };
    let request_url = request.url()?;
    let Some((_, upload_id)) = request_url.path().rsplit_once("/blobs/uploads/") else {
        return Response::error("OCI upload path is invalid", 400);
    };
    let staging_prefix = format!("oci/uploads/{upload_id}/chunks/{}-", admission.ordinal);
    let valid_staging_key = admission
        .staging_object_key
        .strip_prefix(&staging_prefix)
        .is_some_and(|attempt| {
            attempt.len() == 32
                && attempt
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    if admission.maximum_chunk_bytes == 0
        || admission.maximum_chunk_bytes > MAX_HYBRID_OCI_CHUNK_BYTES as u64
        || admission.sha256_state.validate().is_err()
        || admission.sha256_state.total_bytes != admission.offset
        || !valid_staging_key
    {
        return Response::error("OCI chunk admission identity is invalid", 502);
    }
    let object_key =
        aos_hub_model::keymap::r2_key(&admission.placement_prefix, &admission.staging_object_key);
    if !valid_r2_key(&object_key) {
        return Response::error("OCI chunk placement key is invalid", 502);
    }

    if let Some(permit) = &admission.external {
        use aos_hub_db::storage_authority::external_object::oci::OciObjectOriginal;
        if permit.validate_shape().is_err()
            || permit.request.original.upload.upload_id != upload_id
            || permit.request.original.upload.resource_version.get()
                != admission.upload_resource_version
            || permit.request.original.writer.placement_id.get() != admission.placement_id
            || permit
                .request
                .original
                .writer
                .placement_resource_version
                .get()
                != admission.placement_resource_version
            || permit.request.original.writer.binding_id.get() != admission.binding_id
            || permit.request.original.writer.binding_write_revision.get()
                != admission.binding_write_revision
            || permit.request.original.writer.placement_prefix != admission.placement_prefix
            || permit.request.original.scope.full_key
                != aos_hub_model::keymap::r2_key(
                    &permit.request.original.writer.binding_prefix,
                    &object_key,
                )
            || permit.request.original.object
                != (OciObjectOriginal::Chunk {
                    ordinal: admission.ordinal,
                    offset: admission.offset,
                    maximum_bytes: admission.maximum_chunk_bytes,
                    prior_sha256: admission.sha256_state.clone(),
                    expected: None,
                })
        {
            return Response::error("external OCI chunk admission differs from its upload", 502);
        }
        let source = request
            .inner()
            .body()
            .ok_or_else(|| worker::Error::RustError("OCI chunk stream is absent".into()))?;
        let control = serde_json::to_vec(&permit.request).map_err(|_| {
            worker::Error::RustError("external OCI control encoding refused".into())
        })?;
        let reply =
            match crate::external_object::stage_oci(env, source, &control, &permit.signature).await
            {
                Ok(reply) if reply.pending_effect_digest.is_none() => reply,
                _ => return Response::error("external OCI chunk stage is unsettled", 503),
            };
        let Some(closed) = reply.closed else {
            return Response::error("external OCI chunk lacks positive closure", 503);
        };
        let requested_range = request.headers().get("content-range")?;
        let length = usize::try_from(closed.bytes.size)
            .map_err(|_| worker::Error::RustError("OCI counted chunk size overflows".into()))?;
        if !oci_chunk_range_matches(requested_range.as_deref(), admission.offset, length) {
            return Response::error("OCI counted chunk range is not contiguous", 416);
        }
        let completion = HybridOciChunkCompletionRequest {
            admission,
            byte_size: closed.bytes.size,
            chunk_sha256: closed.bytes.sha256,
            next_sha256_state: reply.upload_sha256,
        };
        let bytes = serde_json::to_vec(&completion)
            .map_err(|_| worker::Error::RustError("OCI completion encoding refused".into()))?;
        let completion_request =
            upload_phase_request_with_method(&request, &bytes, worker::Method::Patch)?;
        return proxy_with_upload_phase(completion_request, env, Some("complete")).await;
    }

    let Some(bytes) =
        read_bounded_body(&mut request, admission.maximum_chunk_bytes as usize).await?
    else {
        return Response::error("OCI chunk body is too large", 413);
    };
    if bytes.is_empty() {
        return Response::error("OCI chunk body is empty", 400);
    }
    let requested_range = request.headers().get("content-range")?;
    if !oci_chunk_range_matches(requested_range.as_deref(), admission.offset, bytes.len()) {
        return Response::error("OCI chunk content range is not contiguous", 416);
    }
    let mut next_sha256_state = admission.sha256_state.clone();
    if next_sha256_state.update(&bytes).is_err() {
        return Response::error("OCI chunk digest state is invalid", 502);
    }
    let chunk_sha256 =
        crate::digest::sha256_hex(&bytes, admission.maximum_chunk_bytes as usize).await?;
    let byte_size = bytes.len() as u64;
    if let Err(error) = crate::hybrid_object::put(env, &object_key, &bytes).await {
        worker::console_error!("hybrid_oci_chunk_put_failed: {error:#}");
        return Response::error("OCI chunk storage write failed", 503);
    }

    let completion = HybridOciChunkCompletionRequest {
        admission,
        byte_size,
        chunk_sha256,
        next_sha256_state,
    };
    let completion_body = serde_json::to_vec(&completion)
        .map_err(|error| worker::Error::RustError(format!("OCI chunk completion JSON: {error}")))?;
    let completion_request =
        upload_phase_request_with_method(&request, &completion_body, worker::Method::Patch)?;
    match proxy_with_upload_phase(completion_request, env, Some("complete")).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("hybrid_oci_completion_failed: {error:#}");
            Response::error("OCI upload completion is unavailable", 503)
        }
    }
}

pub(super) async fn finalize_oci_upload(mut request: Request, env: &Env) -> Result<Response> {
    let control = upload_phase_request_with_method(&request, &[], worker::Method::Patch)?;
    let admission = proxy_with_upload_phase(
        control,
        env,
        Some(aos_hub_db::hybrid_ingress::HYBRID_OCI_FINAL_AUTHORIZATION_PHASE),
    )
    .await?;
    if admission.status_code() != 200 {
        return Ok(admission);
    }
    let Some(bytes) = read_bounded_response(admission, 1024).await? else {
        return Response::error("OCI final authorization is oversized", 502);
    };
    let admission: aos_hub_db::hybrid_ingress::HybridOciFinalAdmission =
        match serde_json::from_slice(&bytes) {
            Ok(admission) => admission,
            Err(_) => return Response::error("OCI final authorization is invalid", 502),
        };
    if admission.completion_only {
        if !oci_final::is_empty(&request)
            .await
            .map_err(|_| worker::Error::RustError("OCI completion replay body refused".into()))?
        {
            return Response::error("OCI completion replay requires an empty body", 409);
        }
        let completion = upload_phase_request_with_method(&request, &[], worker::Method::Put)?;
        return proxy_control(completion, env).await;
    }

    if admission.external {
        let patch = oci_final::patch(&request)
            .await
            .map_err(|_| worker::Error::RustError("OCI final body stream refused".into()))?;
        if let Some(patch) = patch {
            let appended = append_oci_upload_chunk(patch, env).await?;
            if appended.status_code() != 202 {
                return Ok(appended);
            }
        }
        let completion = upload_phase_request_with_method(&request, &[], worker::Method::Put)?;
        return proxy_control(completion, env).await;
    }

    let Some(final_bytes) = read_bounded_body(&mut request, MAX_HYBRID_OCI_CHUNK_BYTES).await?
    else {
        return Response::error("final OCI chunk body is too large", 413);
    };
    if !final_bytes.is_empty() {
        // Native accepts a digest query only for final authorization and PUT.
        // The internal chunk PATCH must keep its ordinary query-free contract.
        let patch_url = oci_final::chunk_url(request.url()?);
        let patch = upload_phase_request_with_url(
            &request,
            &final_bytes,
            worker::Method::Patch,
            patch_url.as_str(),
        )?;
        let appended = append_oci_upload_chunk(patch, env).await?;
        if appended.status_code() != 202 {
            return Ok(appended);
        }
    }

    let completion = upload_phase_request_with_method(&request, &[], worker::Method::Put)?;
    match proxy_control(completion, env).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("hybrid_oci_finalization_failed: {error:#}");
            Response::error("OCI upload finalization is unavailable", 503)
        }
    }
}

pub(super) async fn begin_oci_upload(mut request: Request, env: &Env) -> Result<Response> {
    if read_bounded_body(&mut request, 0).await?.is_none() {
        return Response::error("OCI upload creation body must be empty", 400);
    }

    let headers = Headers::new();
    for (name, value) in request.headers().entries() {
        if is_forwarded_header(&name) && name != "cf-connecting-ip" {
            continue;
        }
        headers.append(&name, &value)?;
    }
    let mut init = RequestInit::new();
    init.with_method(worker::Method::Post)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual);
    let control = Request::new_with_init(request.url()?.as_str(), &init)?;
    proxy_control(control, env).await
}

pub(super) fn is_unrouted_oci_upload(method: &worker::Method, path: &str) -> bool {
    if *method != worker::Method::Put
        && *method != worker::Method::Post
        && *method != worker::Method::Patch
    {
        return false;
    }

    // Unhandled OCI upload variants must not relay object bytes to Native.
    path.split_once("/v2/")
        .is_some_and(|(_, route_path)| route_path.contains("/blobs/uploads"))
}
