//! Tenancy, identity, auth, registry, publication, and webhook Connect RPC routes.

use std::sync::Arc;

use axum::body::Bytes;

use crate::service::RpcService;

use super::super::transport::{RpcFuture, rpc_dispatch, rpc_known};

macro_rules! routes {
    ($macro:ident $(, $arg:expr)*) => {
        $macro!($($arg,)* {
            ("RegistryService", "ListRegistries") => list_registries,
            ("RegistryService", "GetRegistry") => get_registry,
            ("RegistryService", "GetRegistryIndexStatus") => get_registry_index_status,
            ("RegistryService", "GetRegistryMetadata") => get_registry_metadata,
            ("RegistryService", "PlanUpdateRegistryMetadata") => plan_update_registry_metadata,
            ("RegistryService", "UpdateRegistryMetadata") => update_registry_metadata,
            ("RegistryService", "ListReleases") => list_releases,
            ("RegistryService", "PlanCreateRegistry") => plan_create_registry,
            ("RegistryService", "CreateRegistry") => apply_create_registry,
            ("RegistryService", "PlanUpdateRegistry") => plan_update_registry,
            ("RegistryService", "UpdateRegistry") => apply_update_registry,
            ("RegistryService", "PlanDeleteRegistry") => plan_delete_registry,
            ("RegistryService", "DeleteRegistry") => apply_delete_registry,
            ("OrganizationService", "ListOrganizations") => list_organizations,
            ("OrganizationService", "GetOrganization") => get_organization,
            ("OrganizationService", "PlanCreateOrganization") => plan_create_organization,
            ("OrganizationService", "CreateOrganization") => apply_create_organization,
            ("OrganizationService", "PlanUpdateOrganization") => plan_update_organization,
            ("OrganizationService", "UpdateOrganization") => apply_update_organization,
            ("OrganizationService", "PlanDeleteOrganization") => plan_delete_organization,
            ("OrganizationService", "DeleteOrganization") => apply_delete_organization,
            ("SigningKeyService", "ListSigningKeys") => list_signing_keys,
            ("SigningKeyService", "GetSigningKey") => get_signing_key,
            ("SigningKeyService", "GetSigningKeyUsage") => get_signing_key_usage,
            ("SigningKeyService", "PlanEnrollSigningKey") => plan_enroll_signing_key,
            ("SigningKeyService", "EnrollSigningKey") => apply_enroll_signing_key,
            ("SigningKeyService", "PlanRotateSigningKey") => plan_rotate_signing_key,
            ("SigningKeyService", "RotateSigningKey") => apply_rotate_signing_key,
            ("SigningKeyService", "PlanRetireSigningKey") => plan_retire_signing_key,
            ("SigningKeyService", "RetireSigningKey") => apply_retire_signing_key,
            ("SigningKeyService", "PlanSetSigningKeyUsage") => plan_set_signing_key_usage,
            ("SigningKeyService", "SetSigningKeyUsage") => apply_set_signing_key_usage,
            ("RegistryMirrorService", "GetRegistryMirror") => get_registry_mirror,
            ("RegistryMirrorService", "PlanSetRegistryMirror") => plan_set_registry_mirror,
            ("RegistryMirrorService", "SetRegistryMirror") => set_registry_mirror,
            ("RegistryMirrorService", "PlanDeleteRegistryMirror") => plan_delete_registry_mirror,
            ("RegistryMirrorService", "DeleteRegistryMirror") => delete_registry_mirror,
            ("RegistryMirrorService", "PlanSyncRegistryMirror") => plan_sync_registry_mirror,
            ("RegistryMirrorService", "SyncRegistryMirror") => sync_registry_mirror,
            ("ProjectService", "ListProjects") => list_projects,
            ("ProjectService", "GetProject") => get_project,
            ("ProjectService", "PlanCreateProject") => plan_create_project,
            ("ProjectService", "CreateProject") => apply_create_project,
            ("ProjectService", "PlanDeleteProject") => plan_delete_project,
            ("ProjectService", "DeleteProject") => apply_delete_project,
            ("AuditService", "ListAudit") => list_audit,
            ("InstanceService", "GetInstanceSettings") => get_instance_settings,
            ("InstanceService", "PlanSetInstanceSettings") => plan_set_instance_settings,
            ("InstanceService", "SetInstanceSettings") => apply_set_instance_settings,
            ("InstanceService", "TriggerInstanceMaintenance") => trigger_instance_maintenance,
            ("InstanceService", "ListInstanceOciRoutes") => list_instance_oci_routes,
            ("InstanceService", "GetInstanceOciRoute") => get_instance_oci_route,
            ("InstanceService", "PlanCreateInstanceOciRoute") => plan_create_instance_oci_route,
            ("InstanceService", "CreateInstanceOciRoute") => create_instance_oci_route,
            ("InstanceService", "PlanUpdateInstanceOciRoute") => plan_update_instance_oci_route,
            ("InstanceService", "UpdateInstanceOciRoute") => update_instance_oci_route,
            ("InstanceService", "PlanDeleteInstanceOciRoute") => plan_delete_instance_oci_route,
            ("InstanceService", "DeleteInstanceOciRoute") => delete_instance_oci_route,
            ("InstanceService", "PlanConvertRouteToInstanceOciRoute") => plan_convert_route_to_instance_oci_route,
            ("InstanceService", "ConvertRouteToInstanceOciRoute") => convert_route_to_instance_oci_route,
            ("RegistryConfigurationService", "ListChangesets") => list_changesets,
            ("RegistryConfigurationService", "GetChangeset") => get_changeset,
            ("IdentityService", "WhoAmI") => who_am_i,
            ("IdentityService", "ListServiceAccounts") => list_service_accounts,
            ("IdentityService", "GetServiceAccount") => get_service_account,
            ("IdentityService", "PlanCreateServiceAccount") => plan_create_service_account,
            ("IdentityService", "CreateServiceAccount") => apply_create_service_account,
            ("IdentityService", "PlanUpdateServiceAccount") => plan_update_service_account,
            ("IdentityService", "UpdateServiceAccount") => apply_update_service_account,
            ("IdentityService", "PlanDeleteServiceAccount") => plan_delete_service_account,
            ("IdentityService", "DeleteServiceAccount") => apply_delete_service_account,
            ("IdentityService", "ListMemberships") => list_memberships,
            ("IdentityService", "GetMembership") => get_membership,
            ("IdentityService", "PlanSetMembership") => plan_set_membership,
            ("IdentityService", "SetMembership") => apply_set_membership,
            ("IdentityService", "ListInvitations") => list_invitations,
            ("IdentityService", "GetInvitation") => get_invitation,
            ("IdentityService", "PlanCreateInvitation") => plan_create_invitation,
            ("IdentityService", "CreateInvitation") => apply_create_invitation,
            ("IdentityService", "PlanCancelInvitation") => plan_cancel_invitation,
            ("IdentityService", "CancelInvitation") => apply_cancel_invitation,
            ("IdentityService", "AcceptInvitation") => accept_invitation,
            ("IdentityService", "GetIdentityProvider") => get_identity_provider,
            ("IdentityService", "PlanSetIdentityProvider") => plan_set_identity_provider,
            ("IdentityService", "SetIdentityProvider") => apply_set_identity_provider,
            ("IdentityService", "PlanRemoveIdentityProvider") => plan_remove_identity_provider,
            ("IdentityService", "RemoveIdentityProvider") => apply_remove_identity_provider,
            ("IdentityService", "ListOrganizationDomains") => list_organization_domains,
            ("IdentityService", "GetOrganizationDomain") => get_organization_domain,
            ("IdentityService", "PlanClaimOrganizationDomain") => plan_claim_organization_domain,
            ("IdentityService", "ClaimOrganizationDomain") => apply_claim_organization_domain,
            ("IdentityService", "PlanVerifyOrganizationDomain") => plan_verify_organization_domain,
            ("IdentityService", "VerifyOrganizationDomain") => apply_verify_organization_domain,
            ("IdentityService", "PlanReleaseOrganizationDomain") => plan_release_organization_domain,
            ("IdentityService", "ReleaseOrganizationDomain") => apply_release_organization_domain,
            ("IdentityService", "PlanIssueAccessToken") => plan_issue_access_token,
            ("IdentityService", "IssueAccessToken") => apply_issue_access_token,
            ("IdentityService", "PlanRetireAccessToken") => plan_retire_access_token,
            ("IdentityService", "RetireAccessToken") => apply_retire_access_token,
            ("IdentityService", "ListAccessTokens") => list_access_tokens,
            ("WebhookService", "ListWebhooks") => list_webhooks,
            ("WebhookService", "PlanCreateWebhook") => plan_create_webhook,
            ("WebhookService", "CreateWebhook") => apply_create_webhook,
            ("WebhookService", "PlanDeleteWebhook") => plan_delete_webhook,
            ("WebhookService", "DeleteWebhook") => apply_delete_webhook,
            ("PublishService", "UpsertStagedRelease") => upsert_staged_release,
            ("PublishService", "GetStagedRelease") => get_staged_release,
            ("PublishService", "ListStagedReleases") => list_staged_releases,
            ("PublishService", "FinalizeStagedRelease") => finalize_staged_release,
            ("PublishService", "DiscardStagedRelease") => discard_staged_release,
            ("PublishService", "BeginRegistryPublication") => begin_registry_publication,
            ("PublishService", "BeginRegistryPublicationManifest") => begin_registry_publication_manifest,
            ("PublishService", "AppendRegistryPublicationManifest") => append_registry_publication_manifest,
            ("PublishService", "SealRegistryPublicationManifest") => seal_registry_publication_manifest,
            ("PublishService", "BeginDeltaRegistryPublication") => begin_delta_registry_publication,
            ("PublishService", "BeginRegistryPublicationMultipartUpload") => begin_registry_publication_multipart_upload,
            ("PublishService", "CompleteRegistryPublicationMultipartUpload") => complete_registry_publication_multipart_upload,
            ("PublishService", "AbortRegistryPublicationMultipartUpload") => abort_registry_publication_multipart_upload,
            ("PublishService", "ListRegistryPublications") => list_registry_publications,
            ("PublishService", "GetRegistryPublication") => get_registry_publication,
            ("PublishService", "CommitRegistryPublication") => commit_registry_publication,
            ("PublishService", "AbortRegistryPublication") => abort_registry_publication,
            ("PublishService", "BeginReleasePublication") => begin_release_publication,
            ("PublishService", "CommitReleasePublication") => commit_release_publication,
            ("PublishService", "RecordReleaseQualification") => record_release_qualification,
            ("PublishService", "PromoteReleasePublication") => promote_release_publication,
            ("PublishService", "GetReleaseReceipt") => get_release_receipt,
            ("PublishService", "PublishReleaseTimestamp") => publish_release_timestamp,
            ("PublishService", "AdvanceReleaseChannel") => advance_release_channel,
            ("GitService", "GitLog") => git_log,
            ("GitService", "GitDiff") => git_diff,
            ("GitService", "ListChangeRequests") => list_change_requests,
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

/// Mounts streaming publication upload PUT routes onto `r`.
pub(super) fn mount_uploads(
    mut r: axum::Router<super::super::transport::SharedState>,
) -> axum::Router<super::super::transport::SharedState> {
    use super::super::CONNECT_REQUEST_BODY_LIMIT_BYTES;
    use super::super::transport::{
        SharedState, auth_header, error_response, from_state, send_bridge,
    };
    use axum::Json;
    use axum::extract::{Path, Request, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse as _;
    use axum::routing::put;

    r = r.route(
        "/aos.hub.v1.PublishService/UploadObject/{publication_id}/{object_id}",
        put(
            |State(state): State<SharedState>,
             Path((publication_id, object_id)): Path<(String, i64)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             request: Request| {
                let svc = from_state(state);
                send_bridge(async move {
                    let body = request.into_body();
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        let body = match axum::body::to_bytes(body, 64 * 1024).await {
                            Ok(body) => body,
                            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                        };
                        return match phase {
                            "admit" => {
                                if !body.is_empty() {
                                    return StatusCode::BAD_REQUEST.into_response();
                                }
                                match svc
                                    .admit_hybrid_registry_publication_object(
                                        auth_header(&headers).as_deref(),
                                        &publication_id,
                                        object_id,
                                    )
                                    .await
                                {
                                    Ok(admission) => Json(admission).into_response(),
                                    Err(error) => error_response(&error),
                                }
                            }
                            "complete" => {
                                let request = serde_json::from_slice::<
                                    aos_hub_db::hybrid_ingress::HybridPublicationUploadCompletionRequest,
                                >(&body);
                                match request {
                                    Ok(request) => match svc
                                        .complete_hybrid_registry_publication_object(
                                            auth_header(&headers).as_deref(),
                                            &publication_id,
                                            object_id,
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
                        .upload_registry_publication_object(
                            auth_header(&headers).as_deref(),
                            &publication_id,
                            object_id,
                            body,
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
        "/aos.hub.v1.PublishService/UploadPart/{upload_id}/{part_number}",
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
                        let body = match axum::body::to_bytes(request.into_body(), 256 * 1024).await
                        {
                            Ok(body) => body,
                            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                        };
                        return match phase {
                            "preflight" if body.is_empty() => match svc
                                .preflight_hybrid_registry_publication_part(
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
                                aos_hub_db::hybrid_ingress::HybridPublicationPartAdmissionRequest,
                            >(&body)
                            {
                                Ok(admission) => match svc
                                    .admit_hybrid_registry_publication_part(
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
                                aos_hub_db::hybrid_ingress::HybridPublicationPartCompletionRequest,
                            >(&body)
                            {
                                Ok(completion) => match svc
                                    .complete_hybrid_registry_publication_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        completion,
                                    )
                                    .await
                                {
                                    Ok(part) => Json(part).into_response(),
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
                        .upload_registry_publication_multipart_part(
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
