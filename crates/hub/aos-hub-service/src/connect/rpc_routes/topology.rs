//! Storage authority, binding, domain, network policy, delivery, route, and topology Connect RPC routes.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::Router;

use super::super::transport::{from_state, rpc_route, send_bridge, unary, SharedState};

/// Canonical Connect namespace for placement collection reads.
pub(crate) const LIST_PLACEMENTS_PATH: &str = "/aos.hub.v1.TopologyService/ListPlacements";
/// Canonical Connect namespace for one placement read.
pub(crate) const GET_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/GetPlacement";
/// Canonical Connect namespace for placement creation.
pub(crate) const PLAN_CREATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanCreatePlacement";
/// Canonical Connect namespace for placement creation-plan application.
pub(crate) const CREATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/CreatePlacement";
/// Canonical Connect namespace for mutable placement updates.
pub(crate) const PLAN_UPDATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanUpdatePlacement";
/// Canonical Connect namespace for placement update-plan application.
pub(crate) const UPDATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/UpdatePlacement";
/// Canonical Connect namespace for the desired/observed authority view.
pub(crate) const GET_WRITE_AUTHORITY_PATH: &str = "/aos.hub.v1.TopologyService/GetWriteAuthority";
/// Canonical Connect namespace for immutable promotion planning.
pub(crate) const PLAN_PROMOTE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanPromotePlacement";
/// Canonical Connect namespace for promotion-plan application.
pub(crate) const PROMOTE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PromotePlacement";
/// Canonical Connect namespace for controller authority observations.
pub(crate) const REPORT_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyControllerService/ReportWriteAuthority";
/// Canonical Connect namespace for explicit read-only planning.
pub(crate) const PLAN_REMOVE_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanRemoveWriteAuthority";
/// Canonical Connect namespace for explicit read-only plan application.
pub(crate) const REMOVE_WRITE_AUTHORITY_PATH: &str = "/aos.hub.v1.TopologyService/RemoveWriteAuthority";
/// Canonical Connect namespace for placement drain planning.
pub(crate) const PLAN_DRAIN_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanDrainPlacement";
/// Canonical Connect namespace for placement drain application.
pub(crate) const DRAIN_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/DrainPlacement";
/// Canonical Connect namespace for placement drain-cancellation planning.
pub(crate) const PLAN_CANCEL_PLACEMENT_DRAIN_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanCancelPlacementDrain";
/// Canonical Connect namespace for placement drain-cancellation application.
pub(crate) const CANCEL_PLACEMENT_DRAIN_PATH: &str = "/aos.hub.v1.TopologyService/CancelPlacementDrain";
/// Canonical Connect namespace for placement deletion plans/applies.
pub(crate) const PLAN_DELETE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanDeletePlacement";
/// Canonical Connect namespace for placement deletion-plan application.
pub(crate) const DELETE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/DeletePlacement";

/// Mounts storage-authority, delivery, routing, and placement-topology RPC handlers onto `r`.
pub(super) fn mount(mut r: Router<SharedState>) -> Router<SharedState> {
    // Permanent physical authority decisions remain instance-root only.
    r = rpc_route!(
        r,
        "/aos.hub.v1.StorageAuthorityService/PlanStorageAuthorityDecision",
        plan_storage_authority_decision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.StorageAuthorityService/StorageAuthorityDecision",
        apply_storage_authority_decision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.StorageAuthorityService/GetAuthority",
        get_storage_authority
    );
    // BindingService — final topology identity/spec lifecycle.
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/ListBindings",
        list_bindings_v1
    );
    r = rpc_route!(r, "/aos.hub.v1.BindingService/GetBinding", get_binding_v1);
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanCreateBinding",
        plan_create_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/CreateBinding",
        apply_create_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanDeleteBinding",
        plan_delete_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/DeleteBinding",
        apply_delete_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanSetBindingCredential",
        plan_set_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/SetBindingCredential",
        apply_set_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanRotateBindingCredential",
        plan_rotate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/RotateBindingCredential",
        apply_rotate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanValidateBindingCredential",
        plan_validate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/ValidateBindingCredential",
        validate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanGrantBindingScope",
        plan_grant_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GrantBindingScope",
        apply_grant_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanRevokeBindingScope",
        plan_revoke_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/RevokeBindingScope",
        apply_revoke_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/ListBindingWriteRevisions",
        list_binding_write_revisions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GetBindingWriteRevision",
        get_binding_write_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GetInstanceTopologyDefaults",
        get_instance_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanSetInstanceTopologyDefaults",
        plan_set_instance_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/SetInstanceTopologyDefaults",
        apply_set_instance_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GetOrganizationTopologyDefaults",
        get_organization_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanSetOrganizationTopologyDefaults",
        plan_set_organization_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/SetOrganizationTopologyDefaults",
        apply_set_organization_topology_defaults
    );
    // DomainService — immutable hostname identity and explicit desired/observed posture.
    r = rpc_route!(r, "/aos.hub.v1.DomainService/ListDomains", list_domains);
    r = rpc_route!(r, "/aos.hub.v1.DomainService/GetDomain", get_domain);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanCreateDomain",
        plan_create_domain
    );
    r = rpc_route!(r, "/aos.hub.v1.DomainService/CreateDomain", create_domain);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanConfigureDomainDns",
        plan_configure_domain_dns
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/ConfigureDomainDns",
        configure_domain_dns
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanConfigureDomainCertificate",
        plan_configure_domain_certificate
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/ConfigureDomainCertificate",
        configure_domain_certificate
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanVerifyDomain",
        plan_verify_domain
    );
    r = rpc_route!(r, "/aos.hub.v1.DomainService/VerifyDomain", verify_domain);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanDeleteDomain",
        plan_delete_domain
    );
    r = rpc_route!(r, "/aos.hub.v1.DomainService/DeleteDomain", delete_domain);
    // NetworkPolicyService — immutable identity, revision, and controller views.
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ListNetworkPolicies",
        list_network_policies
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/GetNetworkPolicy",
        get_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanCreateNetworkPolicy",
        plan_create_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/CreateNetworkPolicy",
        create_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ListNetworkPolicyRevisions",
        list_network_policy_revisions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/GetNetworkPolicyRevision",
        get_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanReviseNetworkPolicy",
        plan_revise_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ReviseNetworkPolicy",
        revise_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanActivateNetworkPolicyRevision",
        plan_activate_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ActivateNetworkPolicyRevision",
        activate_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanRetireNetworkPolicyRevision",
        plan_retire_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/RetireNetworkPolicyRevision",
        retire_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanGrantNetworkPolicyScope",
        plan_grant_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/GrantNetworkPolicyScope",
        apply_grant_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanRevokeNetworkPolicyScope",
        plan_revoke_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/RevokeNetworkPolicyScope",
        apply_revoke_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanDeleteNetworkPolicy",
        plan_delete_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/DeleteNetworkPolicy",
        delete_network_policy
    );
    // DeliveryService — endpoint identity and controller-observation reads.
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDeliveryDestination",
        plan_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ApplyDeliveryDestination",
        apply_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GetDeliveryWorkflow",
        get_delivery_workflow
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ListDeliveryWorkflows",
        list_delivery_workflows
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ResumeDeliveryDestination",
        resume_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanActivateDeliveryDestination",
        plan_activate_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ActivateDeliveryDestination",
        activate_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ListEndpoints",
        list_endpoints
    );
    r = rpc_route!(r, "/aos.hub.v1.DeliveryService/GetEndpoint", get_endpoint);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanCreateEndpoint",
        plan_create_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/CreateEndpoint",
        apply_create_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ListEndpointGenerations",
        list_endpoint_generations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GetEndpointGeneration",
        get_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanStageEndpointGeneration",
        plan_stage_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/StageEndpointGeneration",
        stage_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanActivateEndpointGeneration",
        plan_activate_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ActivateEndpointGeneration",
        activate_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanGrantEndpointScope",
        plan_grant_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GrantEndpointScope",
        apply_grant_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanRevokeEndpointScope",
        plan_revoke_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/RevokeEndpointScope",
        apply_revoke_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDeleteEndpoint",
        plan_delete_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/DeleteEndpoint",
        delete_endpoint
    );
    r = rpc_route!(r, "/aos.hub.v1.DeliveryService/ListGateways", list_gateways);
    r = rpc_route!(r, "/aos.hub.v1.DeliveryService/GetGateway", get_gateway);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanCreateGateway",
        plan_create_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/CreateGateway",
        create_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanUpdateGateway",
        plan_update_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/UpdateGateway",
        update_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanGrantGatewayScope",
        plan_grant_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GrantGatewayScope",
        grant_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanRevokeGatewayScope",
        plan_revoke_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/RevokeGatewayScope",
        revoke_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PreviewGatewayRoutes",
        preview_gateway_routes
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanEnableGateway",
        plan_enable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/EnableGateway",
        enable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDisableGateway",
        plan_disable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/DisableGateway",
        disable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDeleteGateway",
        plan_delete_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/DeleteGateway",
        delete_gateway
    );
    // RouteService — explicit immutable route identities and plan/apply mutations.
    r = rpc_route!(r, "/aos.hub.v1.RouteService/ListRoutes", list_routes);
    r = rpc_route!(r, "/aos.hub.v1.RouteService/GetRoute", get_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanCreateRoute",
        plan_create_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/CreateRoute", create_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanUpdateRoute",
        plan_update_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/UpdateRoute", update_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanReplaceRoute",
        plan_replace_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/ReplaceRoute", replace_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanEnableRoute",
        plan_enable_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/EnableRoute", enable_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanDisableRoute",
        plan_disable_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/DisableRoute", disable_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanDeleteRoute",
        plan_delete_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/DeleteRoute", delete_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanSetRouteAdvertisement",
        plan_set_route_advertisement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/SetRouteAdvertisement",
        set_route_advertisement
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/ExplainRoute", explain_route);
    // TopologyService — typed registry/cache placement inventory.
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/GetSurfaceTopology",
        get_surface_topology
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ExplainSurfaceRequest",
        explain_surface_request
    );
    r = r.route(
        LIST_PLACEMENTS_PATH,
        post(
            |State(state): State<SharedState>, headers: HeaderMap, body: Bytes| {
                let svc = from_state(state);
                send_bridge(unary(svc, headers, body, |svc, auth, req| async move {
                    svc.list_placements(auth.as_deref(), req).await
                }))
            },
        ),
    );
    r = r.route(
        GET_PLACEMENT_PATH,
        post(
            |State(state): State<SharedState>, headers: HeaderMap, body: Bytes| {
                let svc = from_state(state);
                send_bridge(unary(svc, headers, body, |svc, auth, req| async move {
                    svc.get_placement(auth.as_deref(), req).await
                }))
            },
        ),
    );
    r = rpc_route!(r, PLAN_CREATE_PLACEMENT_PATH, plan_create_placement);
    r = rpc_route!(r, CREATE_PLACEMENT_PATH, apply_create_placement);
    r = rpc_route!(r, PLAN_UPDATE_PLACEMENT_PATH, plan_update_placement);
    r = rpc_route!(r, UPDATE_PLACEMENT_PATH, apply_update_placement);
    r = rpc_route!(r, GET_WRITE_AUTHORITY_PATH, get_write_authority);
    r = rpc_route!(r, PLAN_PROMOTE_PLACEMENT_PATH, plan_promote_placement);
    r = rpc_route!(r, PROMOTE_PLACEMENT_PATH, promote_placement);
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanCancelPlacementPromotion",
        plan_cancel_placement_promotion
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/CancelPlacementPromotion",
        cancel_placement_promotion
    );
    r = rpc_route!(
        r,
        PLAN_REMOVE_WRITE_AUTHORITY_PATH,
        plan_remove_write_authority
    );
    r = rpc_route!(r, REMOVE_WRITE_AUTHORITY_PATH, remove_write_authority);
    r = rpc_route!(r, PLAN_DRAIN_PLACEMENT_PATH, plan_drain_placement);
    r = rpc_route!(r, DRAIN_PLACEMENT_PATH, drain_placement);
    r = rpc_route!(
        r,
        PLAN_CANCEL_PLACEMENT_DRAIN_PATH,
        plan_cancel_placement_drain
    );
    r = rpc_route!(r, CANCEL_PLACEMENT_DRAIN_PATH, cancel_placement_drain);
    r = rpc_route!(r, PLAN_DELETE_PLACEMENT_PATH, plan_delete_placement);
    r = rpc_route!(r, DELETE_PLACEMENT_PATH, apply_delete_placement);
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanScanPlacement",
        plan_scan_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ScanPlacement",
        scan_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanReplicatePlacement",
        plan_replicate_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ReplicatePlacement",
        replicate_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanRepairPlacement",
        plan_repair_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/RepairPlacement",
        repair_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListObjectPresence",
        list_object_presence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListPlacementPolicies",
        list_placement_policies
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/GetPlacementPolicy",
        get_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListPlacementPolicyRevisions",
        list_placement_policy_revisions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/GetPlacementPolicyRevision",
        get_placement_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanCreatePlacementPolicy",
        plan_create_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/CreatePlacementPolicy",
        create_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanRevisePlacementPolicy",
        plan_revise_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/RevisePlacementPolicy",
        revise_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/TestPlacementPolicyRevision",
        test_placement_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListPlacementEquivalences",
        list_placement_equivalences
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanConfirmPlacementEquivalence",
        plan_confirm_placement_equivalence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ConfirmPlacementEquivalence",
        confirm_placement_equivalence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanDeletePlacementEquivalence",
        plan_delete_placement_equivalence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/DeletePlacementEquivalence",
        delete_placement_equivalence
    );
    r
}
