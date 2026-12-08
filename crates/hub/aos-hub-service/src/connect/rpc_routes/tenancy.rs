//! Tenancy, registry, identity, audit, publishing, and git Connect RPC routes.

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{post, put};
use axum::{Json, Router};

use super::super::transport::{
    auth_header, error_response, from_state, protected_direct_upload_required, rpc_route,
    send_bridge, SharedState, CONNECT_REQUEST_BODY_LIMIT_BYTES,
};

/// Mounts registry, organization, identity, publishing, and git RPC handlers onto `r`.
pub(super) fn mount(mut r: Router<SharedState>) -> Router<SharedState> {
    // RegistryService
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/ListRegistries",
        list_registries
    );
    r = rpc_route!(r, "/aos.hub.v1.RegistryService/GetRegistry", get_registry);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/GetRegistryMetadata",
        get_registry_metadata
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanUpdateRegistryMetadata",
        plan_update_registry_metadata
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/UpdateRegistryMetadata",
        update_registry_metadata
    );
    r = rpc_route!(r, "/aos.hub.v1.RegistryService/ListReleases", list_releases);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanCreateRegistry",
        plan_create_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/CreateRegistry",
        apply_create_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanUpdateRegistry",
        plan_update_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/UpdateRegistry",
        apply_update_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanDeleteRegistry",
        plan_delete_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/DeleteRegistry",
        apply_delete_registry
    );
    // OrganizationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/ListOrganizations",
        list_organizations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/GetOrganization",
        get_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/PlanCreateOrganization",
        plan_create_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/CreateOrganization",
        apply_create_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/PlanUpdateOrganization",
        plan_update_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/UpdateOrganization",
        apply_update_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/PlanDeleteOrganization",
        plan_delete_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/DeleteOrganization",
        apply_delete_organization
    );
    // SigningKeyService — immutable public generations and typed usage pins.
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/ListSigningKeys",
        list_signing_keys
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/GetSigningKey",
        get_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/GetSigningKeyUsage",
        get_signing_key_usage
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanEnrollSigningKey",
        plan_enroll_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/EnrollSigningKey",
        apply_enroll_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanRotateSigningKey",
        plan_rotate_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/RotateSigningKey",
        apply_rotate_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanRetireSigningKey",
        plan_retire_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/RetireSigningKey",
        apply_retire_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanSetSigningKeyUsage",
        plan_set_signing_key_usage
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/SetSigningKeyUsage",
        apply_set_signing_key_usage
    );
    // DirectUploadService uses the deployment's protected metadata dispatch.
    r = r.route(
        "/aos.hub.v1.DirectUploadService/GetCapabilities",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/BeginBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/StatusBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/GrantPartsBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/ReportPartsBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/CompleteBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/Abort",
        post(protected_direct_upload_required),
    );
    // RegistryMirrorService — registry-owned upstream synchronization.
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/GetRegistryMirror",
        get_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/PlanSetRegistryMirror",
        plan_set_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/SetRegistryMirror",
        set_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/PlanDeleteRegistryMirror",
        plan_delete_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/DeleteRegistryMirror",
        delete_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/PlanSyncRegistryMirror",
        plan_sync_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/SyncRegistryMirror",
        sync_registry_mirror
    );
    // ProjectService
    r = rpc_route!(r, "/aos.hub.v1.ProjectService/ListProjects", list_projects);
    r = rpc_route!(r, "/aos.hub.v1.ProjectService/GetProject", get_project);
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/PlanCreateProject",
        plan_create_project
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/CreateProject",
        apply_create_project
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/PlanDeleteProject",
        plan_delete_project
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/DeleteProject",
        apply_delete_project
    );
    // AuditService
    r = rpc_route!(r, "/aos.hub.v1.AuditService/ListAudit", list_audit);
    // InstanceService
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/GetInstanceSettings",
        get_instance_settings
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanSetInstanceSettings",
        plan_set_instance_settings
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/SetInstanceSettings",
        apply_set_instance_settings
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/TriggerInstanceMaintenance",
        trigger_instance_maintenance
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/ListInstanceOciRoutes",
        list_instance_oci_routes
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/GetInstanceOciRoute",
        get_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanCreateInstanceOciRoute",
        plan_create_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/CreateInstanceOciRoute",
        create_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanUpdateInstanceOciRoute",
        plan_update_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/UpdateInstanceOciRoute",
        update_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanDeleteInstanceOciRoute",
        plan_delete_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/DeleteInstanceOciRoute",
        delete_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanConvertRouteToInstanceOciRoute",
        plan_convert_route_to_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/ConvertRouteToInstanceOciRoute",
        convert_route_to_instance_oci_route
    );
    // RegistryConfigurationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryConfigurationService/ListChangesets",
        list_changesets
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryConfigurationService/GetChangeset",
        get_changeset
    );
    // IdentityService — service-account / grant / token management (the machine API
    // behind the console's identity settings).
    r = rpc_route!(r, "/aos.hub.v1.IdentityService/WhoAmI", who_am_i);
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListServiceAccounts",
        list_service_accounts
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetServiceAccount",
        get_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanCreateServiceAccount",
        plan_create_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/CreateServiceAccount",
        apply_create_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanUpdateServiceAccount",
        plan_update_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/UpdateServiceAccount",
        apply_update_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanDeleteServiceAccount",
        plan_delete_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/DeleteServiceAccount",
        apply_delete_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListMemberships",
        list_memberships
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetMembership",
        get_membership
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanSetMembership",
        plan_set_membership
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/SetMembership",
        apply_set_membership
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListInvitations",
        list_invitations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetInvitation",
        get_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanCreateInvitation",
        plan_create_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/CreateInvitation",
        apply_create_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanCancelInvitation",
        plan_cancel_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/CancelInvitation",
        apply_cancel_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/AcceptInvitation",
        accept_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetIdentityProvider",
        get_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanSetIdentityProvider",
        plan_set_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/SetIdentityProvider",
        apply_set_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanRemoveIdentityProvider",
        plan_remove_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/RemoveIdentityProvider",
        apply_remove_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListOrganizationDomains",
        list_organization_domains
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetOrganizationDomain",
        get_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanClaimOrganizationDomain",
        plan_claim_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ClaimOrganizationDomain",
        apply_claim_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanVerifyOrganizationDomain",
        plan_verify_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/VerifyOrganizationDomain",
        apply_verify_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanReleaseOrganizationDomain",
        plan_release_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ReleaseOrganizationDomain",
        apply_release_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanIssueAccessToken",
        plan_issue_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/IssueAccessToken",
        apply_issue_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanRetireAccessToken",
        plan_retire_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/RetireAccessToken",
        apply_retire_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListAccessTokens",
        list_access_tokens
    );
    // WebhookService
    r = rpc_route!(r, "/aos.hub.v1.WebhookService/ListWebhooks", list_webhooks);
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/PlanCreateWebhook",
        plan_create_webhook
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/CreateWebhook",
        apply_create_webhook
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/PlanDeleteWebhook",
        plan_delete_webhook
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/DeleteWebhook",
        apply_delete_webhook
    );
    // PublishService
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/UpsertStagedRelease",
        upsert_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/GetStagedRelease",
        get_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/ListStagedReleases",
        list_staged_releases
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/FinalizeStagedRelease",
        finalize_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/DiscardStagedRelease",
        discard_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginRegistryPublication",
        begin_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginRegistryPublicationManifest",
        begin_registry_publication_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AppendRegistryPublicationManifest",
        append_registry_publication_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/SealRegistryPublicationManifest",
        seal_registry_publication_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginRegistryPublicationMultipartUpload",
        begin_registry_publication_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/CompleteRegistryPublicationMultipartUpload",
        complete_registry_publication_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AbortRegistryPublicationMultipartUpload",
        abort_registry_publication_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/ListRegistryPublications",
        list_registry_publications
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/GetRegistryPublication",
        get_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/CommitRegistryPublication",
        commit_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AbortRegistryPublication",
        abort_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginReleasePublication",
        begin_release_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/CommitReleasePublication",
        commit_release_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/RecordReleaseQualification",
        record_release_qualification
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/PromoteReleasePublication",
        promote_release_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/GetReleaseReceipt",
        get_release_receipt
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/PublishReleaseTimestamp",
        publish_release_timestamp
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AdvanceReleaseChannel",
        advance_release_channel
    );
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
    // GitService
    r = rpc_route!(r, "/aos.hub.v1.GitService/GitLog", git_log);
    r = rpc_route!(r, "/aos.hub.v1.GitService/GitDiff", git_diff);
    r = rpc_route!(
        r,
        "/aos.hub.v1.GitService/ListChangeRequests",
        list_change_requests
    );
    r
}
