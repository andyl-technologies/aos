//! Storage authority, binding, domain, network policy, delivery, route, and topology Connect RPC routes.

use std::sync::Arc;

use axum::body::Bytes;

use crate::service::RpcService;

use super::super::transport::{RpcFuture, rpc_dispatch, rpc_known};

/// Canonical Connect namespace for placement collection reads.
pub(crate) const LIST_PLACEMENTS_PATH: &str = "/aos.hub.v1.TopologyService/ListPlacements";
/// Canonical Connect namespace for one placement read.
pub(crate) const GET_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/GetPlacement";
/// Canonical Connect namespace for placement creation.
pub(crate) const PLAN_CREATE_PLACEMENT_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanCreatePlacement";
/// Canonical Connect namespace for placement creation-plan application.
pub(crate) const CREATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/CreatePlacement";
/// Canonical Connect namespace for mutable placement updates.
pub(crate) const PLAN_UPDATE_PLACEMENT_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanUpdatePlacement";
/// Canonical Connect namespace for placement update-plan application.
pub(crate) const UPDATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/UpdatePlacement";
/// Canonical Connect namespace for the desired/observed authority view.
pub(crate) const GET_WRITE_AUTHORITY_PATH: &str = "/aos.hub.v1.TopologyService/GetWriteAuthority";
/// Canonical Connect namespace for immutable promotion planning.
pub(crate) const PLAN_PROMOTE_PLACEMENT_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanPromotePlacement";
/// Canonical Connect namespace for promotion-plan application.
pub(crate) const PROMOTE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PromotePlacement";
/// Canonical Connect namespace for controller authority observations.
pub(crate) const REPORT_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyControllerService/ReportWriteAuthority";
/// Canonical Connect namespace for explicit read-only planning.
pub(crate) const PLAN_REMOVE_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanRemoveWriteAuthority";
/// Canonical Connect namespace for explicit read-only plan application.
pub(crate) const REMOVE_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyService/RemoveWriteAuthority";
/// Canonical Connect namespace for placement drain planning.
pub(crate) const PLAN_DRAIN_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanDrainPlacement";
/// Canonical Connect namespace for placement drain application.
pub(crate) const DRAIN_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/DrainPlacement";
/// Canonical Connect namespace for placement drain-cancellation planning.
pub(crate) const PLAN_CANCEL_PLACEMENT_DRAIN_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanCancelPlacementDrain";
/// Canonical Connect namespace for placement drain-cancellation application.
pub(crate) const CANCEL_PLACEMENT_DRAIN_PATH: &str =
    "/aos.hub.v1.TopologyService/CancelPlacementDrain";
/// Canonical Connect namespace for placement deletion plans/applies.
pub(crate) const PLAN_DELETE_PLACEMENT_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanDeletePlacement";
/// Canonical Connect namespace for placement deletion-plan application.
pub(crate) const DELETE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/DeletePlacement";

macro_rules! routes {
    ($macro:ident $(, $arg:expr)*) => {
        $macro!($($arg,)* {
            ("StorageAuthorityService", "PlanStorageAuthorityDecision") => plan_storage_authority_decision,
            ("StorageAuthorityService", "StorageAuthorityDecision") => apply_storage_authority_decision,
            ("StorageAuthorityService", "GetAuthority") => get_storage_authority,
            ("BindingService", "ListBindings") => list_bindings_v1,
            ("BindingService", "GetBinding") => get_binding_v1,
            ("BindingService", "PlanCreateBinding") => plan_create_binding,
            ("BindingService", "CreateBinding") => apply_create_binding,
            ("BindingService", "PlanDeleteBinding") => plan_delete_binding,
            ("BindingService", "DeleteBinding") => apply_delete_binding,
            ("BindingService", "PlanSetBindingCredential") => plan_set_binding_credential,
            ("BindingService", "SetBindingCredential") => apply_set_binding_credential,
            ("BindingService", "PlanRotateBindingCredential") => plan_rotate_binding_credential,
            ("BindingService", "RotateBindingCredential") => apply_rotate_binding_credential,
            ("BindingService", "PlanValidateBindingCredential") => plan_validate_binding_credential,
            ("BindingService", "ValidateBindingCredential") => validate_binding_credential,
            ("BindingService", "PlanGrantBindingScope") => plan_grant_binding_scope,
            ("BindingService", "GrantBindingScope") => apply_grant_binding_scope,
            ("BindingService", "PlanRevokeBindingScope") => plan_revoke_binding_scope,
            ("BindingService", "RevokeBindingScope") => apply_revoke_binding_scope,
            ("BindingService", "ListBindingWriteRevisions") => list_binding_write_revisions,
            ("BindingService", "GetBindingWriteRevision") => get_binding_write_revision,
            ("BindingService", "GetInstanceTopologyDefaults") => get_instance_topology_defaults,
            ("BindingService", "PlanSetInstanceTopologyDefaults") => plan_set_instance_topology_defaults,
            ("BindingService", "SetInstanceTopologyDefaults") => apply_set_instance_topology_defaults,
            ("BindingService", "GetOrganizationTopologyDefaults") => get_organization_topology_defaults,
            ("BindingService", "PlanSetOrganizationTopologyDefaults") => plan_set_organization_topology_defaults,
            ("BindingService", "SetOrganizationTopologyDefaults") => apply_set_organization_topology_defaults,
            ("DomainService", "ListDomains") => list_domains,
            ("DomainService", "GetDomain") => get_domain,
            ("DomainService", "PlanCreateDomain") => plan_create_domain,
            ("DomainService", "CreateDomain") => create_domain,
            ("DomainService", "PlanConfigureDomainDns") => plan_configure_domain_dns,
            ("DomainService", "ConfigureDomainDns") => configure_domain_dns,
            ("DomainService", "PlanConfigureDomainCertificate") => plan_configure_domain_certificate,
            ("DomainService", "ConfigureDomainCertificate") => configure_domain_certificate,
            ("DomainService", "PlanVerifyDomain") => plan_verify_domain,
            ("DomainService", "VerifyDomain") => verify_domain,
            ("DomainService", "PlanDeleteDomain") => plan_delete_domain,
            ("DomainService", "DeleteDomain") => delete_domain,
            ("NetworkPolicyService", "ListNetworkPolicies") => list_network_policies,
            ("NetworkPolicyService", "GetNetworkPolicy") => get_network_policy,
            ("NetworkPolicyService", "PlanCreateNetworkPolicy") => plan_create_network_policy,
            ("NetworkPolicyService", "CreateNetworkPolicy") => create_network_policy,
            ("NetworkPolicyService", "ListNetworkPolicyRevisions") => list_network_policy_revisions,
            ("NetworkPolicyService", "GetNetworkPolicyRevision") => get_network_policy_revision,
            ("NetworkPolicyService", "PlanReviseNetworkPolicy") => plan_revise_network_policy,
            ("NetworkPolicyService", "ReviseNetworkPolicy") => revise_network_policy,
            ("NetworkPolicyService", "PlanActivateNetworkPolicyRevision") => plan_activate_network_policy_revision,
            ("NetworkPolicyService", "ActivateNetworkPolicyRevision") => activate_network_policy_revision,
            ("NetworkPolicyService", "PlanRetireNetworkPolicyRevision") => plan_retire_network_policy_revision,
            ("NetworkPolicyService", "RetireNetworkPolicyRevision") => retire_network_policy_revision,
            ("NetworkPolicyService", "PlanGrantNetworkPolicyScope") => plan_grant_network_policy_scope,
            ("NetworkPolicyService", "GrantNetworkPolicyScope") => apply_grant_network_policy_scope,
            ("NetworkPolicyService", "PlanRevokeNetworkPolicyScope") => plan_revoke_network_policy_scope,
            ("NetworkPolicyService", "RevokeNetworkPolicyScope") => apply_revoke_network_policy_scope,
            ("NetworkPolicyService", "PlanDeleteNetworkPolicy") => plan_delete_network_policy,
            ("NetworkPolicyService", "DeleteNetworkPolicy") => delete_network_policy,
            ("DeliveryService", "PlanDeliveryDestination") => plan_delivery_destination,
            ("DeliveryService", "ApplyDeliveryDestination") => apply_delivery_destination,
            ("DeliveryService", "GetDeliveryWorkflow") => get_delivery_workflow,
            ("DeliveryService", "ListDeliveryWorkflows") => list_delivery_workflows,
            ("DeliveryService", "ResumeDeliveryDestination") => resume_delivery_destination,
            ("DeliveryService", "PlanActivateDeliveryDestination") => plan_activate_delivery_destination,
            ("DeliveryService", "ActivateDeliveryDestination") => activate_delivery_destination,
            ("DeliveryService", "ListEndpoints") => list_endpoints,
            ("DeliveryService", "GetEndpoint") => get_endpoint,
            ("DeliveryService", "PlanCreateEndpoint") => plan_create_endpoint,
            ("DeliveryService", "CreateEndpoint") => apply_create_endpoint,
            ("DeliveryService", "ListEndpointGenerations") => list_endpoint_generations,
            ("DeliveryService", "GetEndpointGeneration") => get_endpoint_generation,
            ("DeliveryService", "PlanStageEndpointGeneration") => plan_stage_endpoint_generation,
            ("DeliveryService", "StageEndpointGeneration") => stage_endpoint_generation,
            ("DeliveryService", "PlanActivateEndpointGeneration") => plan_activate_endpoint_generation,
            ("DeliveryService", "ActivateEndpointGeneration") => activate_endpoint_generation,
            ("DeliveryService", "PlanGrantEndpointScope") => plan_grant_endpoint_scope,
            ("DeliveryService", "GrantEndpointScope") => apply_grant_endpoint_scope,
            ("DeliveryService", "PlanRevokeEndpointScope") => plan_revoke_endpoint_scope,
            ("DeliveryService", "RevokeEndpointScope") => apply_revoke_endpoint_scope,
            ("DeliveryService", "PlanDeleteEndpoint") => plan_delete_endpoint,
            ("DeliveryService", "DeleteEndpoint") => delete_endpoint,
            ("DeliveryService", "ListGateways") => list_gateways,
            ("DeliveryService", "GetGateway") => get_gateway,
            ("DeliveryService", "PlanCreateGateway") => plan_create_gateway,
            ("DeliveryService", "CreateGateway") => create_gateway,
            ("DeliveryService", "PlanUpdateGateway") => plan_update_gateway,
            ("DeliveryService", "UpdateGateway") => update_gateway,
            ("DeliveryService", "PlanGrantGatewayScope") => plan_grant_gateway_scope,
            ("DeliveryService", "GrantGatewayScope") => grant_gateway_scope,
            ("DeliveryService", "PlanRevokeGatewayScope") => plan_revoke_gateway_scope,
            ("DeliveryService", "RevokeGatewayScope") => revoke_gateway_scope,
            ("DeliveryService", "PreviewGatewayRoutes") => preview_gateway_routes,
            ("DeliveryService", "PlanEnableGateway") => plan_enable_gateway,
            ("DeliveryService", "EnableGateway") => enable_gateway,
            ("DeliveryService", "PlanDisableGateway") => plan_disable_gateway,
            ("DeliveryService", "DisableGateway") => disable_gateway,
            ("DeliveryService", "PlanDeleteGateway") => plan_delete_gateway,
            ("DeliveryService", "DeleteGateway") => delete_gateway,
            ("RouteService", "ListRoutes") => list_routes,
            ("RouteService", "GetRoute") => get_route,
            ("RouteService", "PlanCreateRoute") => plan_create_route,
            ("RouteService", "CreateRoute") => create_route,
            ("RouteService", "PlanUpdateRoute") => plan_update_route,
            ("RouteService", "UpdateRoute") => update_route,
            ("RouteService", "PlanReplaceRoute") => plan_replace_route,
            ("RouteService", "ReplaceRoute") => replace_route,
            ("RouteService", "PlanEnableRoute") => plan_enable_route,
            ("RouteService", "EnableRoute") => enable_route,
            ("RouteService", "PlanDisableRoute") => plan_disable_route,
            ("RouteService", "DisableRoute") => disable_route,
            ("RouteService", "PlanDeleteRoute") => plan_delete_route,
            ("RouteService", "DeleteRoute") => delete_route,
            ("RouteService", "PlanSetRouteAdvertisement") => plan_set_route_advertisement,
            ("RouteService", "SetRouteAdvertisement") => set_route_advertisement,
            ("RouteService", "ExplainRoute") => explain_route,
            ("TopologyService", "GetSurfaceTopology") => get_surface_topology,
            ("TopologyService", "ExplainSurfaceRequest") => explain_surface_request,
            ("TopologyService", "PlanCreatePlacement") => plan_create_placement,
            ("TopologyService", "CreatePlacement") => apply_create_placement,
            ("TopologyService", "PlanUpdatePlacement") => plan_update_placement,
            ("TopologyService", "UpdatePlacement") => apply_update_placement,
            ("TopologyService", "GetWriteAuthority") => get_write_authority,
            ("TopologyService", "PlanPromotePlacement") => plan_promote_placement,
            ("TopologyService", "PromotePlacement") => promote_placement,
            ("TopologyService", "PlanCancelPlacementPromotion") => plan_cancel_placement_promotion,
            ("TopologyService", "CancelPlacementPromotion") => cancel_placement_promotion,
            ("TopologyService", "PlanRemoveWriteAuthority") => plan_remove_write_authority,
            ("TopologyService", "RemoveWriteAuthority") => remove_write_authority,
            ("TopologyService", "PlanDrainPlacement") => plan_drain_placement,
            ("TopologyService", "DrainPlacement") => drain_placement,
            ("TopologyService", "PlanCancelPlacementDrain") => plan_cancel_placement_drain,
            ("TopologyService", "CancelPlacementDrain") => cancel_placement_drain,
            ("TopologyService", "PlanDeletePlacement") => plan_delete_placement,
            ("TopologyService", "DeletePlacement") => apply_delete_placement,
            ("TopologyService", "PlanScanPlacement") => plan_scan_placement,
            ("TopologyService", "ScanPlacement") => scan_placement,
            ("TopologyService", "PlanReplicatePlacement") => plan_replicate_placement,
            ("TopologyService", "ReplicatePlacement") => replicate_placement,
            ("TopologyService", "PlanRepairPlacement") => plan_repair_placement,
            ("TopologyService", "RepairPlacement") => repair_placement,
            ("TopologyService", "ListObjectPresence") => list_object_presence,
            ("TopologyService", "ListPlacementPolicies") => list_placement_policies,
            ("TopologyService", "GetPlacementPolicy") => get_placement_policy,
            ("TopologyService", "ListPlacementPolicyRevisions") => list_placement_policy_revisions,
            ("TopologyService", "GetPlacementPolicyRevision") => get_placement_policy_revision,
            ("TopologyService", "PlanCreatePlacementPolicy") => plan_create_placement_policy,
            ("TopologyService", "CreatePlacementPolicy") => create_placement_policy,
            ("TopologyService", "PlanRevisePlacementPolicy") => plan_revise_placement_policy,
            ("TopologyService", "RevisePlacementPolicy") => revise_placement_policy,
            ("TopologyService", "TestPlacementPolicyRevision") => test_placement_policy_revision,
            ("TopologyService", "ListPlacementEquivalences") => list_placement_equivalences,
            ("TopologyService", "PlanConfirmPlacementEquivalence") => plan_confirm_placement_equivalence,
            ("TopologyService", "ConfirmPlacementEquivalence") => confirm_placement_equivalence,
            ("TopologyService", "PlanDeletePlacementEquivalence") => plan_delete_placement_equivalence,
            ("TopologyService", "DeletePlacementEquivalence") => delete_placement_equivalence,
            ("TopologyService", "ListPlacements") => list_placements,
            ("TopologyService", "GetPlacement") => get_placement,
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
