//! Authenticated internal storage-work endpoints for Hybrid Worker.
//!
//! Handles signed capability challenges, credential probes, monotonic binding
//! control updates, frozen cleanup HEAD checks, and storage-work plan
//! execution across deployment R2 and external S3 surfaces.

use aos_hub_db::storage_work::{
    MAX_BINDING_CONTROL_BYTES, MAX_CREDENTIAL_PROBE_BYTES, MAX_FROZEN_CLEANUP_BYTES,
    MAX_PLAN_BYTES, MAX_RESULT_BYTES, MAX_VERIFY_SOURCE_BYTES, STORAGE_BINDING_CONTROL_PATH,
    STORAGE_CAPABILITIES_CHALLENGE, STORAGE_CAPABILITIES_PATH,
    STORAGE_CREDENTIAL_PROBE_FAILURE_STAGES, STORAGE_WORK_SIGNATURE_HEADER, StorageBindingControl,
    StorageCapabilities, StorageCredentialProbeRequest, StorageWorkKey,
};
use worker::{Env, Fetch, Headers, Request, RequestInit, RequestRedirect, Response, Result};

use super::proxy::read_bounded_body;

pub(super) async fn storage_capabilities(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Post {
        return Response::error("method not allowed", 405);
    }
    // Workerd reserves getAll for Set-Cookie; hex decoding rejects joined duplicates.
    let Some(signature) = request.headers().get(STORAGE_WORK_SIGNATURE_HEADER)? else {
        return Response::error("storage work signature is required", 401);
    };
    let Some(body) = read_bounded_body(
        &mut request,
        aos_hub_db::direct_upload::MAX_DIRECT_CAPABILITY_BYTES,
    )
    .await?
    else {
        return Response::error("storage capability challenge is invalid", 401);
    };
    let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if body != STORAGE_CAPABILITIES_CHALLENGE {
        return crate::direct_upload::broker::capabilities(&request, env, &key, &signature, &body)
            .await;
    }
    if key.verify_body(&signature, &body).is_err() {
        return Response::error("storage capability challenge is invalid", 401);
    }
    let _bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
    let capabilities = StorageCapabilities {
        version: 1,
        deployment_id: env.var("HUB_DEPLOYMENT_ID")?.to_string(),
        binding_kind: "deployment_r2".into(),
        r2_gc_incarnation_v1: true,
        console_asset_version: Some(aos_hub_service::web::assets::asset_version().into()),
        operations: vec![
            "inspect_mirror_pack_v1".into(),
            "inspect_mirror_live_metadata_v1".into(),
            aos_hub_db::storage_work::live_metadata_batch::OPERATION.into(),
            "inspect_mirror_tree_inventory_v1".into(),
            "mirror_transfer_batch_v1".into(),
            "inspect_stored_git_pack_v1".into(),
            "filter_stored_git_pack_tree_v1".into(),
            "mirror_transfer".into(),
            "head".into(),
            "list_page".into(),
            "inspect_sha256".into(),
            "inspect_git_object".into(),
            "inspect_git_objects".into(),
            "filter_git_tree_entries_v1".into(),
            "inspect_metadata".into(),
            "inspect_metadata_objects".into(),
            "inspect_documentation".into(),
            "inspect_documentation_content".into(),
            "inspect_oci_range".into(),
            "hash_oci_range".into(),
            "copy_object".into(),
            "compose_oci_blob".into(),
            "stage_oci_manifest".into(),
            "delete_oci_staging".into(),
            "delete_if_matches".into(),
            "put_metadata".into(),
            "verify_prepared_git_index_v1".into(),
            "put_prepared_control_v1".into(),
            "put_probe".into(),
            "delete_probe".into(),
            "create_multipart".into(),
            "complete_multipart".into(),
            "abort_multipart".into(),
            "credential_probe".into(),
        ],
        max_result_bytes: MAX_RESULT_BYTES,
        max_verify_source_bytes: MAX_VERIFY_SOURCE_BYTES,
    };
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "private, no-store")?;
    let response = Response::from_json(&capabilities)?.with_headers(headers);
    crate::control_receipt::emit_buffered_response(STORAGE_CAPABILITIES_PATH, &body, &response)
        .await;
    Ok(response)
}

pub(super) async fn probe_storage_credential(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Post {
        return Response::error("method not allowed", 405);
    }
    let Some(signature) = request.headers().get(STORAGE_WORK_SIGNATURE_HEADER)? else {
        return Response::error("credential probe signature is required", 401);
    };
    let Some(body) = read_bounded_body(&mut request, MAX_CREDENTIAL_PROBE_BYTES).await? else {
        return Response::error("credential probe body is too large", 413);
    };
    let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if key.verify_body(&signature, &body).is_err() {
        return Response::error("credential probe signature is invalid", 401);
    }
    let Ok(probe) = serde_json::from_slice::<StorageCredentialProbeRequest>(&body) else {
        return Response::error("credential probe body is invalid", 400);
    };
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let now = aos_hub_model::clock::now_unix_secs();
    if probe.validate(&deployment_id, now).is_err() {
        return Response::error("credential probe is not authorized", 400);
    }
    if crate::external_object::deny_legacy(env, &probe.publication.snapshot).is_err() {
        return Response::error("managed external credential probe unavailable", 409);
    }
    let credential = &probe.publication.snapshot.credentials[0];
    let selector = aos_hub_db::storage_work::StorageCredentialSelector {
        purpose: credential.purpose.clone(),
        generation: credential.generation,
    };
    let secret = probe
        .publication
        .credential_text(&selector, &deployment_id, now)
        .map_err(|_| worker::Error::RustError("credential material is invalid".into()))?;
    let surface = aos_hub_service::s3surface::S3Surface::from_snapshot(
        &probe.publication.snapshot,
        &deployment_id,
        "",
        Some(&secret),
        now,
    )
    .map_err(|_| worker::Error::RustError("credential surface is invalid".into()))?;
    let egress = crate::consoleports::WorkerEgressClient::direct();
    let evidence = match crate::consoleports::probe_storage_credential(
        &egress,
        &surface,
        &credential.purpose,
        credential.generation,
        &probe.probe_token,
    )
    .await
    {
        Ok(evidence) => evidence,
        Err(error) => {
            let message = error.to_string();
            let stage = STORAGE_CREDENTIAL_PROBE_FAILURE_STAGES
                .iter()
                .copied()
                .find(|stage| *stage == message)
                .unwrap_or("provider request failed");
            worker::console_error!(
                "hybrid_credential_probe_failed purpose={} stage={}",
                credential.purpose,
                stage,
            );
            return Response::error(stage, 503);
        }
    };
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "private, no-store")?;
    Ok(Response::from_json(&evidence)?.with_headers(headers))
}

pub(super) async fn control_storage_binding(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Post {
        return Response::error("method not allowed", 405);
    }
    let Some(signature) = request.headers().get(STORAGE_WORK_SIGNATURE_HEADER)? else {
        return Response::error("binding control signature is required", 401);
    };
    let Some(body) = read_bounded_body(&mut request, MAX_BINDING_CONTROL_BYTES).await? else {
        return Response::error("binding control body is too large", 413);
    };
    let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if key.verify_body(&signature, &body).is_err() {
        return Response::error("binding control signature is invalid", 401);
    }
    let Ok(control) = serde_json::from_slice::<StorageBindingControl>(&body) else {
        return Response::error("binding control body is invalid", 400);
    };
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    if control
        .validate(&deployment_id, aos_hub_model::clock::now_unix_secs())
        .is_err()
    {
        return Response::error("binding control is not authorized", 400);
    }

    let acknowledgement =
        match crate::hybrid_binding::apply_control(env, control.binding_id(), &body).await {
            Ok(acknowledgement) => acknowledgement,
            Err(error) => {
                worker::console_error!("hybrid_binding_control_failed: {error:#}");
                return Response::error("binding state is unavailable", 503);
            }
        };
    worker::console_log!(
        "hybrid_binding_control_complete binding={} revision={} body_bytes={}",
        control.binding_id(),
        acknowledgement.revision,
        body.len(),
    );
    let headers = Headers::new();
    headers.set("cache-control", "private, no-store")?;
    let response = Response::from_json(&acknowledgement)?.with_headers(headers);
    crate::control_receipt::emit_buffered_response(STORAGE_BINDING_CONTROL_PATH, &body, &response)
        .await;
    Ok(response)
}

pub(super) async fn frozen_cleanup_head(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != worker::Method::Post {
        return Response::error("method not allowed", 405);
    }
    let Some(signature) = request.headers().get(STORAGE_WORK_SIGNATURE_HEADER)? else {
        return Response::error("frozen cleanup signature is required", 401);
    };
    let Some(body) = read_bounded_body(&mut request, MAX_FROZEN_CLEANUP_BYTES).await? else {
        return Response::error("frozen cleanup body is too large", 413);
    };
    let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let grant = match crate::hybrid_frozen_cleanup::FrozenCleanupHead::authorize(
        &key,
        &signature,
        &body,
        &deployment_id,
        aos_hub_model::clock::now_unix_secs(),
    ) {
        Ok(grant) => grant,
        Err(_) => return Response::error("frozen cleanup HEAD is not authorized", 401),
    };

    if crate::external_object::deny_legacy(env, grant.snapshot()).is_err() {
        return Response::error("managed external cleanup HEAD unavailable", 409);
    }
    // This retained credential must never enter monotonic binding publication.
    // HEAD cannot alter provider state or leave an ambiguous mutation receipt.
    // Redirects cannot establish absence for the exact claimed key.
    if aos_hub_model::url_guard::is_safe_remote_url(grant.signed_url()).is_err() {
        return Response::error("frozen cleanup provider is unavailable", 503);
    }
    let mut init = RequestInit::new();
    init.with_method(worker::Method::Head)
        .with_redirect(RequestRedirect::Manual);
    let provider_request = Request::new_with_init(grant.signed_url(), &init)?;
    let response = match Fetch::Request(provider_request).send().await {
        Ok(response) => response,
        Err(_) => return Response::error("frozen cleanup HEAD is unavailable", 503),
    };
    let length = response.headers().get("content-length")?;
    let etag = response.headers().get("etag")?;
    let bytes = match grant.result(response.status_code(), length.as_deref(), etag.as_deref()) {
        Ok(bytes) => bytes,
        Err(_) => return Response::error("frozen cleanup HEAD metadata is unavailable", 503),
    };
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "private, no-store")?;
    Ok(Response::from_bytes(bytes)?.with_headers(headers))
}

pub(super) async fn execute_storage_work(
    mut request: Request,
    env: &Env,
    context: &worker::Context,
) -> Result<Response> {
    if request.method() != worker::Method::Post {
        return Response::error("method not allowed", 405);
    }
    let Some(signature) = request.headers().get(STORAGE_WORK_SIGNATURE_HEADER)? else {
        return Response::error("storage work signature is required", 401);
    };
    let framed = request.headers().get("content-type")?.as_deref()
        == Some(aos_hub_db::storage_work::prepared_control::CONTENT_TYPE);
    let maximum = if framed {
        aos_hub_db::storage_work::prepared_control::MAX_FRAME_BYTES
    } else {
        MAX_PLAN_BYTES
    };
    let Some(wire_body) = read_bounded_body(&mut request, maximum).await? else {
        return Response::error("storage work request is too large", 413);
    };
    let (body, control) = if framed {
        match aos_hub_db::storage_work::prepared_control::split_frame(&wire_body) {
            Ok((plan, control)) => (plan, Some(control)),
            Err(_) => return Response::error("storage work control frame is invalid", 400),
        }
    } else {
        (wire_body.as_slice(), None)
    };
    let key = StorageWorkKey::new(env.secret("HUB_STORAGE_WORK_KEY")?.to_string())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let plan = match key.verify_plan(
        &signature,
        body,
        &deployment_id,
        aos_hub_model::clock::now_unix_secs(),
    ) {
        Ok(plan) => plan,
        Err(_) => return Response::error("storage work plan is not authorized", 401),
    };
    let prepared_operation = matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::VerifyPreparedGitIndex { .. }
            | aos_hub_db::storage_work::StorageWorkOperation::PutPreparedControl { .. }
    );
    if prepared_operation != control.is_some()
        || control.is_some_and(|control| {
            aos_hub_db::storage_work::prepared_control::validate_body(&plan.operation, control)
                .is_err()
        })
    {
        return Response::error("storage work control does not match its signed plan", 400);
    }
    let operation_kind = plan.operation.kind();

    let guarded_pack = if plan.binding_kind != "deployment_r2"
        && matches!(
            plan.operation,
            aos_hub_db::storage_work::StorageWorkOperation::InspectStoredGitPack { .. }
                | aos_hub_db::storage_work::StorageWorkOperation::FilterStoredGitPackTree { .. }
        ) {
        let publication = match crate::hybrid_binding::resolve_for_plan(env, &plan).await {
            Ok(publication) => publication,
            Err(_) => return Response::error("binding snapshot is unavailable", 409),
        };
        match crate::external_object::execute_inspection(
            env,
            &plan,
            &publication,
            &request.inner().signal(),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => return Response::error("protected pair inspection refused", 409),
        }
    } else {
        None
    };
    let execution = if let Some(control) = control {
        crate::surface::prepared_control::execute(env, &plan, control, &request.inner().signal())
            .await
    } else if let Some(result) = guarded_pack {
        Ok(result)
    } else if matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::InspectMirrorLiveMetadataBatch { .. }
    ) {
        crate::mirror_live::batch::inspect(env, &plan).await
    } else if matches!(
        &plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::InspectMirrorLiveMetadata { .. }
    ) {
        crate::mirror_live::inspect_metadata(env, &plan).await
    } else if matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::InspectMirrorMembership { .. }
    ) {
        crate::mirror_import::membership::dispatch(env, &plan, body, &signature).await
    } else if matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::InspectMirrorTreeInventory { .. }
    ) {
        crate::mirror_import::inventory::dispatch(env, &plan, body, &signature).await
    } else if matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::MirrorTransferBatch { .. }
    ) {
        crate::mirror_import::batch::execute(env, &plan, body, &signature, false).await
    } else if matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::InspectMirrorPack { .. }
            | aos_hub_db::storage_work::StorageWorkOperation::InspectStoredGitPack { .. }
            | aos_hub_db::storage_work::StorageWorkOperation::FilterStoredGitPackTree { .. }
    ) {
        crate::mirror_import::inspection::execute(env, &plan).await
    } else if matches!(
        plan.operation,
        aos_hub_db::storage_work::StorageWorkOperation::MirrorTransfer { .. }
    ) {
        crate::mirror_import::runtime::dispatch(env, &plan, body, &signature)
            .await
            .map(|(progress, source_bytes)| {
                crate::surface::storage_work_result(
                    &plan,
                    aos_hub_db::storage_work::StorageWorkOutcome::MirrorProgress { progress },
                    source_bytes,
                )
            })
    } else if plan.binding_kind == "deployment_r2" {
        crate::surface::execute_r2_storage_work(env, &plan, context).await
    } else {
        let publication = match crate::hybrid_binding::resolve_for_plan(env, &plan).await {
            Ok(publication) => publication,
            Err(_) => return Response::error("binding snapshot is unavailable", 409),
        };
        match crate::surface::execute_external_storage_work(
            env,
            &plan,
            &publication,
            &request.inner().signal(),
        )
        .await
        {
            Ok(Some(result)) => Ok(result),
            Ok(None) => return Response::error("external storage operation is unavailable", 501),
            Err(error) => Err(error),
        }
    };
    let result = match execution {
        Ok(result) => result,
        Err(_error) => {
            worker::console_error!(
                "storage_work_failed plan={} operation={}",
                plan.plan_id,
                operation_kind,
            );
            return Response::error("storage work failed", 503);
        }
    };
    let bytes = serde_json::to_vec(&result)
        .map_err(|error| worker::Error::RustError(format!("storage result encoding: {error}")))?;
    if bytes.len() > plan.operation.maximum_result_bytes() {
        return Response::error("storage work result exceeds its limit", 413);
    }
    worker::console_log!(
        "storage_work_complete plan={} operation={} plan_bytes={} source_bytes={} result_bytes={}",
        plan.plan_id,
        operation_kind,
        body.len(),
        result.source_bytes,
        bytes.len(),
    );
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "private, no-store")?;
    Ok(Response::from_bytes(bytes)?.with_headers(headers))
}
