//! Binary cache and registry cache-integration Connect RPC routes.

use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::put;
use axum::{Json, Router};

use super::super::transport::{
    auth_header, error_response, from_state, rpc_route, send_bridge, SharedState,
    CONNECT_REQUEST_BODY_LIMIT_BYTES,
};

/// Mounts binary cache and cache-integration RPC handlers onto `r`.
pub(super) fn mount(mut r: Router<SharedState>) -> Router<SharedState> {
    // BinaryCacheService
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListBinaryCaches",
        list_binary_caches
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetBinaryCache",
        get_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanCreateBinaryCache",
        plan_create_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CreateBinaryCache",
        create_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanUpdateBinaryCache",
        plan_update_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/UpdateBinaryCache",
        update_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanDeleteBinaryCache",
        plan_delete_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/DeleteBinaryCache",
        delete_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcPolicy",
        get_cache_gc_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanSetCacheGcPolicy",
        plan_set_cache_gc_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/SetCacheGcPolicy",
        set_cache_gc_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRunCacheGc",
        plan_run_cache_gc
    );
    r = rpc_route!(r, "/aos.hub.v1.BinaryCacheService/RunCacheGc", run_cache_gc);
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanAcknowledgeCacheGcFirstSweep",
        plan_acknowledge_cache_gc_first_sweep
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/AcknowledgeCacheGcFirstSweep",
        acknowledge_cache_gc_first_sweep
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcPlan",
        get_cache_gc_plan
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcRun",
        get_cache_gc_run
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListCacheGcRuns",
        list_cache_gc_runs
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcDeletionJob",
        get_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListCacheGcDeletionJobs",
        list_cache_gc_deletion_jobs
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRetryCacheGcDeletionJob",
        plan_retry_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RetryCacheGcDeletionJob",
        retry_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanAbandonCacheGcDeletionJob",
        plan_abandon_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/AbandonCacheGcDeletionJob",
        abandon_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListRootReasons",
        list_root_reasons
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetRetentionRoot",
        get_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListRetentionRoots",
        list_retention_roots
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanCreateManualRetentionRoot",
        plan_create_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CreateManualRetentionRoot",
        create_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRenewRetentionLease",
        plan_renew_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RenewRetentionLease",
        renew_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRevokeRetentionLease",
        plan_revoke_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RevokeRetentionLease",
        revoke_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanDeleteManualRetentionRoot",
        plan_delete_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/DeleteManualRetentionRoot",
        delete_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRefreshAllRetention",
        plan_refresh_all_retention
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RefreshAllRetention",
        refresh_all_retention
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRunPlacementEviction",
        plan_run_placement_eviction
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RunPlacementEviction",
        run_placement_eviction
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/SearchCache",
        search_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheObject",
        get_cache_object
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CacheClosure",
        cache_closure
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CreateCacheObjectUploads",
        create_cache_object_uploads
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RegisterCacheNarinfos",
        register_cache_narinfos
    );
    r = r.route(
        "/aos.hub.v1.BinaryCacheService/UploadObject/{cache_id}/{ticket_id}/{encoded_path}",
        put(
            |State(state): State<SharedState>,
             Path((cache_id, ticket_id, encoded_path)): Path<(String, String, String)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             body: Bytes| {
                let svc = from_state(state);
                send_bridge(async move {
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        return match phase {
                            "preflight" => {
                                if !body.is_empty() {
                                    return StatusCode::BAD_REQUEST.into_response();
                                }
                                match svc
                                    .preflight_hybrid_cache_upload(
                                        auth_header(&headers).as_deref(),
                                        &cache_id,
                                        &ticket_id,
                                        &encoded_path,
                                    )
                                    .await
                                {
                                    Ok(preflight) => Json(preflight).into_response(),
                                    Err(error) => error_response(&error),
                                }
                            }
                            "admit" => {
                                let request = serde_json::from_slice::<
                                    aos_hub_db::hybrid_ingress::HybridCacheUploadAdmissionRequest,
                                >(&body);
                                match request {
                                    Ok(request) => match svc
                                        .admit_hybrid_cache_upload(
                                            auth_header(&headers).as_deref(),
                                            &cache_id,
                                            &ticket_id,
                                            &encoded_path,
                                            request,
                                        )
                                        .await
                                    {
                                        Ok(admission) => Json(admission).into_response(),
                                        Err(error) => error_response(&error),
                                    },
                                    Err(_) => StatusCode::BAD_REQUEST.into_response(),
                                }
                            }
                            "complete" => {
                                let request = serde_json::from_slice::<
                                    aos_hub_db::hybrid_ingress::HybridCacheUploadCompletionRequest,
                                >(&body);
                                match request {
                                    Ok(request) => match svc
                                        .complete_hybrid_cache_upload(
                                            auth_header(&headers).as_deref(),
                                            &cache_id,
                                            &ticket_id,
                                            &encoded_path,
                                            request,
                                        )
                                        .await
                                    {
                                        Ok(()) => StatusCode::CREATED.into_response(),
                                        Err(error) => error_response(&error),
                                    },
                                    Err(_) => StatusCode::BAD_REQUEST.into_response(),
                                }
                            }
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        };
                    }
                    if hybrid_origin.is_some() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    match svc
                        .upload_cache_object(
                            auth_header(&headers).as_deref(),
                            &cache_id,
                            &ticket_id,
                            &encoded_path,
                            &body,
                        )
                        .await
                    {
                        Ok(()) => StatusCode::CREATED.into_response(),
                        Err(error) => error_response(&error),
                    }
                })
            },
        ),
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/BeginCacheMultipartUpload",
        begin_cache_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CompleteCacheMultipartUpload",
        complete_cache_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/AbortCacheMultipartUpload",
        abort_cache_multipart_upload
    );
    r = r.route(
        "/aos.hub.v1.BinaryCacheService/UploadPart/{upload_id}/{part_number}",
        put(
            |State(state): State<SharedState>,
             Path((upload_id, part_number)): Path<(String, u32)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             request: Request| {
                let svc = from_state(state);
                send_bridge(async move {
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        let body = match axum::body::to_bytes(request.into_body(), 4096).await {
                            Ok(body) => body,
                            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                        };
                        return match phase {
                            "preflight" if body.is_empty() => match svc
                                .preflight_hybrid_cache_part(
                                    auth_header(&headers).as_deref(),
                                    &upload_id,
                                    part_number,
                                )
                                .await
                            {
                                Ok(preflight) => Json(preflight).into_response(),
                                Err(error) => error_response(&error),
                            },
                            "admit" => match serde_json::from_slice::<
                                aos_hub_db::hybrid_ingress::HybridCachePartAdmissionRequest,
                            >(&body)
                            {
                                Ok(admission) => match svc
                                    .admit_hybrid_cache_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        admission,
                                    )
                                    .await
                                {
                                    Ok(admitted) => Json(admitted).into_response(),
                                    Err(error) => error_response(&error),
                                },
                                Err(_) => StatusCode::BAD_REQUEST.into_response(),
                            },
                            "complete" => match serde_json::from_slice::<
                                aos_hub_db::hybrid_ingress::HybridCachePartCompletionRequest,
                            >(&body)
                            {
                                Ok(completion) => match svc
                                    .complete_hybrid_cache_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        completion,
                                    )
                                    .await
                                {
                                    Ok(part) => Json(aos_hub_api::CacheMultipartPart {
                                        part_number: part.part_number,
                                        etag: part.etag,
                                    })
                                    .into_response(),
                                    Err(error) => error_response(&error),
                                },
                                Err(_) => StatusCode::BAD_REQUEST.into_response(),
                            },
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        };
                    }
                    if hybrid_origin.is_some() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    let body = match axum::body::to_bytes(
                        request.into_body(),
                        CONNECT_REQUEST_BODY_LIMIT_BYTES,
                    )
                    .await
                    {
                        Ok(body) => body,
                        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                    };
                    match svc
                        .upload_cache_multipart_part(
                            auth_header(&headers).as_deref(),
                            &upload_id,
                            part_number,
                            &body,
                        )
                        .await
                    {
                        Ok(part) => Json(part).into_response(),
                        Err(error) => error_response(&error),
                    }
                })
            },
        ),
    );
    // CacheIntegrationService — independent publication, retention, and population facts.
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListRegistryCacheIntegrations",
        list_registry_cache_integrations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListCacheRegistryIntegrations",
        list_cache_registry_integrations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetCacheRegistryIntegration",
        get_cache_registry_integration
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PreviewCacheIntegration",
        preview_cache_integration
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetConsumerCacheStack",
        get_consumer_cache_stack
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ValidateConsumerCacheStack",
        validate_consumer_cache_stack
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanCreateConsumerCacheChangeset",
        plan_create_consumer_cache_changeset
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/CreateConsumerCacheChangeset",
        create_consumer_cache_changeset
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetRetentionSubscription",
        get_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListRetentionSubscriptions",
        list_retention_subscriptions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanSetRetentionSubscription",
        plan_set_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/SetRetentionSubscription",
        set_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanDeleteRetentionSubscription",
        plan_delete_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/DeleteRetentionSubscription",
        delete_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRefreshRetentionSubscription",
        plan_refresh_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RefreshRetentionSubscription",
        refresh_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ExplainRetention",
        explain_retention
    );
    // CacheIntegrationService population and coverage
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetPopulationTarget",
        get_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListPopulationTargets",
        list_population_targets
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanSetPopulationTarget",
        plan_set_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/SetPopulationTarget",
        set_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanDeletePopulationTarget",
        plan_delete_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/DeletePopulationTarget",
        delete_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRunPopulation",
        plan_run_population
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RunPopulation",
        run_population
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetCoverage",
        get_coverage
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRunCoverageValidation",
        plan_run_coverage_validation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RunCoverageValidation",
        run_coverage_validation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRunCoverageRepair",
        plan_run_coverage_repair
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RunCoverageRepair",
        run_coverage_repair
    );
    r
}
