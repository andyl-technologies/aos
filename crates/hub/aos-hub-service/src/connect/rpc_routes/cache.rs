//! Binary-cache, retention, and cache-integration Connect RPC routes.

use std::sync::Arc;

use axum::body::Bytes;

use crate::service::RpcService;

use super::super::transport::{RpcFuture, rpc_dispatch, rpc_known};

macro_rules! routes {
    ($macro:ident $(, $arg:expr)*) => {
        $macro!($($arg,)* {
            ("BinaryCacheService", "ListBinaryCaches") => list_binary_caches,
            ("BinaryCacheService", "GetBinaryCache") => get_binary_cache,
            ("BinaryCacheService", "PlanCreateBinaryCache") => plan_create_binary_cache,
            ("BinaryCacheService", "CreateBinaryCache") => create_binary_cache,
            ("BinaryCacheService", "PlanUpdateBinaryCache") => plan_update_binary_cache,
            ("BinaryCacheService", "UpdateBinaryCache") => update_binary_cache,
            ("BinaryCacheService", "PlanDeleteBinaryCache") => plan_delete_binary_cache,
            ("BinaryCacheService", "DeleteBinaryCache") => delete_binary_cache,
            ("BinaryCacheService", "GetCacheGcPolicy") => get_cache_gc_policy,
            ("BinaryCacheService", "PlanSetCacheGcPolicy") => plan_set_cache_gc_policy,
            ("BinaryCacheService", "SetCacheGcPolicy") => set_cache_gc_policy,
            ("BinaryCacheService", "PlanRunCacheGc") => plan_run_cache_gc,
            ("BinaryCacheService", "RunCacheGc") => run_cache_gc,
            ("BinaryCacheService", "PlanAcknowledgeCacheGcFirstSweep") => plan_acknowledge_cache_gc_first_sweep,
            ("BinaryCacheService", "AcknowledgeCacheGcFirstSweep") => acknowledge_cache_gc_first_sweep,
            ("BinaryCacheService", "GetCacheGcPlan") => get_cache_gc_plan,
            ("BinaryCacheService", "GetCacheGcRun") => get_cache_gc_run,
            ("BinaryCacheService", "ListCacheGcRuns") => list_cache_gc_runs,
            ("BinaryCacheService", "GetCacheGcDeletionJob") => get_cache_gc_deletion_job,
            ("BinaryCacheService", "ListCacheGcDeletionJobs") => list_cache_gc_deletion_jobs,
            ("BinaryCacheService", "PlanRetryCacheGcDeletionJob") => plan_retry_cache_gc_deletion_job,
            ("BinaryCacheService", "RetryCacheGcDeletionJob") => retry_cache_gc_deletion_job,
            ("BinaryCacheService", "PlanAbandonCacheGcDeletionJob") => plan_abandon_cache_gc_deletion_job,
            ("BinaryCacheService", "AbandonCacheGcDeletionJob") => abandon_cache_gc_deletion_job,
            ("BinaryCacheService", "ListRootReasons") => list_root_reasons,
            ("BinaryCacheService", "GetRetentionRoot") => get_retention_root,
            ("BinaryCacheService", "ListRetentionRoots") => list_retention_roots,
            ("BinaryCacheService", "PlanCreateManualRetentionRoot") => plan_create_manual_retention_root,
            ("BinaryCacheService", "CreateManualRetentionRoot") => create_manual_retention_root,
            ("BinaryCacheService", "PlanRenewRetentionLease") => plan_renew_retention_lease,
            ("BinaryCacheService", "RenewRetentionLease") => renew_retention_lease,
            ("BinaryCacheService", "PlanRevokeRetentionLease") => plan_revoke_retention_lease,
            ("BinaryCacheService", "RevokeRetentionLease") => revoke_retention_lease,
            ("BinaryCacheService", "PlanDeleteManualRetentionRoot") => plan_delete_manual_retention_root,
            ("BinaryCacheService", "DeleteManualRetentionRoot") => delete_manual_retention_root,
            ("BinaryCacheService", "PlanRefreshAllRetention") => plan_refresh_all_retention,
            ("BinaryCacheService", "RefreshAllRetention") => refresh_all_retention,
            ("BinaryCacheService", "PlanRunPlacementEviction") => plan_run_placement_eviction,
            ("BinaryCacheService", "RunPlacementEviction") => run_placement_eviction,
            ("BinaryCacheService", "SearchCache") => search_cache,
            ("BinaryCacheService", "GetCacheObject") => get_cache_object,
            ("BinaryCacheService", "CacheClosure") => cache_closure,
            ("BinaryCacheService", "CreateCacheObjectUploads") => create_cache_object_uploads,
            ("BinaryCacheService", "RegisterCacheNarinfos") => register_cache_narinfos,
            ("BinaryCacheService", "BeginCacheMultipartUpload") => begin_cache_multipart_upload,
            ("BinaryCacheService", "CompleteCacheMultipartUpload") => complete_cache_multipart_upload,
            ("BinaryCacheService", "AbortCacheMultipartUpload") => abort_cache_multipart_upload,
            ("CacheIntegrationService", "ListRegistryCacheIntegrations") => list_registry_cache_integrations,
            ("CacheIntegrationService", "ListCacheRegistryIntegrations") => list_cache_registry_integrations,
            ("CacheIntegrationService", "GetCacheRegistryIntegration") => get_cache_registry_integration,
            ("CacheIntegrationService", "PreviewCacheIntegration") => preview_cache_integration,
            ("CacheIntegrationService", "GetConsumerCacheStack") => get_consumer_cache_stack,
            ("CacheIntegrationService", "ValidateConsumerCacheStack") => validate_consumer_cache_stack,
            ("CacheIntegrationService", "PlanCreateConsumerCacheChangeset") => plan_create_consumer_cache_changeset,
            ("CacheIntegrationService", "CreateConsumerCacheChangeset") => create_consumer_cache_changeset,
            ("CacheIntegrationService", "GetRetentionSubscription") => get_retention_subscription,
            ("CacheIntegrationService", "ListRetentionSubscriptions") => list_retention_subscriptions,
            ("CacheIntegrationService", "PlanSetRetentionSubscription") => plan_set_retention_subscription,
            ("CacheIntegrationService", "SetRetentionSubscription") => set_retention_subscription,
            ("CacheIntegrationService", "PlanDeleteRetentionSubscription") => plan_delete_retention_subscription,
            ("CacheIntegrationService", "DeleteRetentionSubscription") => delete_retention_subscription,
            ("CacheIntegrationService", "PlanRefreshRetentionSubscription") => plan_refresh_retention_subscription,
            ("CacheIntegrationService", "RefreshRetentionSubscription") => refresh_retention_subscription,
            ("CacheIntegrationService", "ExplainRetention") => explain_retention,
            ("CacheIntegrationService", "GetPopulationTarget") => get_population_target,
            ("CacheIntegrationService", "ListPopulationTargets") => list_population_targets,
            ("CacheIntegrationService", "PlanSetPopulationTarget") => plan_set_population_target,
            ("CacheIntegrationService", "SetPopulationTarget") => set_population_target,
            ("CacheIntegrationService", "PlanDeletePopulationTarget") => plan_delete_population_target,
            ("CacheIntegrationService", "DeletePopulationTarget") => delete_population_target,
            ("CacheIntegrationService", "PlanRunPopulation") => plan_run_population,
            ("CacheIntegrationService", "RunPopulation") => run_population,
            ("CacheIntegrationService", "GetCoverage") => get_coverage,
            ("CacheIntegrationService", "PlanRunCoverageValidation") => plan_run_coverage_validation,
            ("CacheIntegrationService", "RunCoverageValidation") => run_coverage_validation,
            ("CacheIntegrationService", "PlanRunCoverageRepair") => plan_run_coverage_repair,
            ("CacheIntegrationService", "RunCoverageRepair") => run_coverage_repair,
        })
    };
}

pub(super) fn is_known(service: &str, method: &str) -> bool {
    routes!(rpc_known, service, method)
}

pub(super) fn dispatch(
    service: &str,
    method: &str,
    svc: Arc<RpcService>,
    auth: Option<String>,
    body: Bytes,
) -> Option<RpcFuture> {
    routes!(rpc_dispatch, service, method, svc, auth, body)
}

/// Mounts streaming binary-cache upload PUT routes onto `r`.
pub(super) fn mount_uploads(
    mut r: axum::Router<super::super::transport::SharedState>,
) -> axum::Router<super::super::transport::SharedState> {
    use super::super::transport::{
        CONNECT_REQUEST_BODY_LIMIT_BYTES, SharedState, auth_header, error_response, from_state,
        send_bridge,
    };
    use axum::Json;
    use axum::extract::{Path, Request, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse as _;
    use axum::routing::put;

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
    r
}
