import Hub.Control.MethodManifest

/-!
# The method table: every API method and its class

This is the specification's classification of the Hub API: one row for each
of the 476 methods of the 37 services, giving its class
(`Hub.Control.Method`), its exposure, whether it is durable, whether it has
external effects, and the kinds of field its request has. The rules of
`Hub.Control.Method` and `Hub.Control.MethodManifest` are checked against
every row when this file is compiled, so a row that breaks a rule, a
duplicate, an unpaired plan, or a changed count stops the build.

## Where the rows come from

The rows are transcribed mechanically, not written by hand, from three files
of the implementation:

* `crates/hub/aos-hub-api/contracts/hub-api-manifest-v1.json`: the generated
  list of API methods (`rpc_count` 476). It fixes which rows exist, their
  order, and each method's request message.
* `crates/hub/aos-hub-model/tests/fixtures/retained-control-method-classification-v1.json`:
  the implementation's classification (476 rows). It gives the exposure,
  durability, class, pair identity, apply outcome, and external effects.
* `api/proto/aos/hub/v1/hub.proto`: the fields of each request message,
  mapped to field kinds by the table in `Hub.Control.Method`.

The specification adds two things those files do not have:

* **The admission kind of each of the 32 data-plane writes**: 6 open a
  session or issue tickets, 21 act within a named session, 3 are
  compare-and-swaps, 2 are content addressed.
* **The kind of each of the 2 maintenance replays**: one replays a frozen
  action, one triggers a named scheduled job.

## Expected counts

476 rows: 155 read, 135 plan, 135 apply (116 immediate, 18 operation, 1
workflow), 0 append-only, 32 data-plane write, 10 controller observation, 6
operation lifecycle, 2 maintenance replay, 1 identity ceremony. 10 rows are
internal to controllers, all of them observations. `table_counts`,
`table_outcomes`, `table_admissions`, and `table_internal` fail if any of
these changes.

## Reading a row

Rows are grouped by service. Each line is one method, written with the
constructor of its class (`Hub.Control.Method.Entry`):

```text
.read      method fields                         public, not durable
.plan      method pair fields                    public, durable
.apply     method pair outcome external fields   public, durable
.write     method admission external fields      public, durable
.observe   method fields                         internal, durable
.lifecycle method external fields                public, durable
.replay    method kind fields                    public, durable
.ceremony  method fields                         public, durable
```

`external` is whether the method has external effects. `classify` is the
table as a function of the service and method names a request arrives with.

## Theorems

* `table_length`: the table has 476 rows.
* `table_distinct`: no method is in the table twice.
* `table_checked`, `table_classified`, `table_class_ok`: every row satisfies
  its class's rules and carries what its protocol needs.
* `table_paired`: every pair identity has exactly one plan and one apply, in
  one service, with one exposure and matching names.
* `table_counts`, `table_outcomes`, `table_admissions`, `table_internal`:
  the number of rows of each class, apply outcome, admission kind, and
  exposure.
* `table_lookup`: looking up a row's service and method returns the row.
* `classify_sound`, `classify_of_mem`: `classify` returns exactly the rows
  of the table, by name.
* `list_memberships_read`: `IdentityService/ListMemberships` is classified,
  as a read.
* `table_read_inert`: no read is durable or has external effects.
* `table_durable_iff`: a row is durable exactly when it is not a read.
* `table_no_append_only`: no row is an append-only event.
* `table_apply_no_intent`: no apply's request has a field other than the
  plan identity, the hash, the key, and (for the two named exceptions) a
  version.
* `table_plan_has_apply`, `table_apply_has_plan`: each plan has exactly one
  apply and each apply exactly one plan.
-/

namespace Hub.Control.Method

/-! ## The rows -/

/-- The 3 methods of `StorageAuthorityService`. -/
def storageAuthority : List Row := rows .storageAuthority [
  .plan "PlanStorageAuthorityDecision" "storage_authority_decision" [.key, .version, .payload],
  .apply "StorageAuthorityDecision" "storage_authority_decision" .immediate false [.planId, .hash, .key],
  .read "GetAuthority" [.payload]]

/-- The 12 methods of `RegistryService`. -/
def registry : List Row := rows .registry [
  .read "GetRegistryMetadata" [.payload],
  .plan "PlanUpdateRegistryMetadata" "update_registry_metadata" [.key, .version, .payload],
  .apply "UpdateRegistryMetadata" "update_registry_metadata" .immediate false [.planId, .hash, .key],
  .read "ListRegistries" [.payload],
  .read "GetRegistry" [.payload],
  .read "ListReleases" [.payload],
  .plan "PlanCreateRegistry" "create_registry" [.key, .version, .target, .payload],
  .apply "CreateRegistry" "create_registry" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateRegistry" "update_registry" [.key, .version, .payload],
  .apply "UpdateRegistry" "update_registry" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteRegistry" "delete_registry" [.key, .version, .payload],
  .apply "DeleteRegistry" "delete_registry" .operation true [.planId, .hash, .key]]

/-- The 40 methods of `DeliveryService`. -/
def delivery : List Row := rows .delivery [
  .plan "PlanDeliveryDestination" "delivery_destination" [.key, .version, .payload],
  .apply "ApplyDeliveryDestination" "delivery_destination" .workflow true [.planId, .hash, .key],
  .read "GetDeliveryWorkflow" [.session],
  .read "ListDeliveryWorkflows" [.payload],
  .lifecycle "ResumeDeliveryDestination" true [.key, .version, .session],
  .plan "PlanActivateDeliveryDestination" "activate_delivery_destination" [.key, .version, .session],
  .apply "ActivateDeliveryDestination" "activate_delivery_destination" .immediate false [.planId, .hash, .key],
  .read "ListEndpoints" [.payload],
  .read "GetEndpoint" [.payload],
  .plan "PlanCreateEndpoint" "create_endpoint" [.key, .version, .payload],
  .apply "CreateEndpoint" "create_endpoint" .immediate false [.planId, .hash, .key],
  .read "ListEndpointGenerations" [.payload],
  .read "GetEndpointGeneration" [.payload],
  .plan "PlanStageEndpointGeneration" "stage_endpoint_generation" [.key, .version, .payload],
  .apply "StageEndpointGeneration" "stage_endpoint_generation" .immediate false [.planId, .hash, .key],
  .plan "PlanActivateEndpointGeneration" "activate_endpoint_generation" [.key, .version, .payload],
  .apply "ActivateEndpointGeneration" "activate_endpoint_generation" .immediate false [.planId, .hash, .key],
  .plan "PlanGrantEndpointScope" "grant_endpoint_scope" [.key, .version, .payload],
  .apply "GrantEndpointScope" "grant_endpoint_scope" .immediate false [.planId, .hash, .key],
  .plan "PlanRevokeEndpointScope" "revoke_endpoint_scope" [.key, .version, .payload],
  .apply "RevokeEndpointScope" "revoke_endpoint_scope" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteEndpoint" "delete_endpoint" [.key, .version, .payload],
  .apply "DeleteEndpoint" "delete_endpoint" .immediate false [.planId, .hash, .key],
  .read "ListGateways" [.payload],
  .read "GetGateway" [.payload],
  .plan "PlanCreateGateway" "create_gateway" [.key, .version, .payload],
  .apply "CreateGateway" "create_gateway" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateGateway" "update_gateway" [.key, .version, .payload],
  .apply "UpdateGateway" "update_gateway" .immediate false [.planId, .hash, .key],
  .plan "PlanGrantGatewayScope" "grant_gateway_scope" [.key, .version, .payload],
  .apply "GrantGatewayScope" "grant_gateway_scope" .immediate false [.planId, .hash, .key],
  .plan "PlanRevokeGatewayScope" "revoke_gateway_scope" [.key, .version, .payload],
  .apply "RevokeGatewayScope" "revoke_gateway_scope" .immediate false [.planId, .hash, .key],
  .read "PreviewGatewayRoutes" [.payload],
  .plan "PlanEnableGateway" "enable_gateway" [.key, .version, .payload],
  .apply "EnableGateway" "enable_gateway" .immediate false [.planId, .hash, .key],
  .plan "PlanDisableGateway" "disable_gateway" [.key, .version, .payload],
  .apply "DisableGateway" "disable_gateway" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteGateway" "delete_gateway" [.key, .version, .payload],
  .apply "DeleteGateway" "delete_gateway" .immediate false [.planId, .hash, .key]]

/-- The 3 methods of `ImageService`. -/
def image : List Row := rows .image [
  .read "ListImages" [.payload],
  .read "GetImage" [.payload],
  .read "ResolveImage" [.payload]]

/-- The 50 methods of `ContainerService`. -/
def container : List Row := rows .container [
  .read "ListContainerRepositories" [.target, .payload],
  .read "GetContainerRepository" [.target, .payload],
  .plan "PlanCreateContainerRepository" "create_container_repository" [.key, .version, .target, .payload],
  .apply "CreateContainerRepository" "create_container_repository" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateContainerRepository" "update_container_repository" [.key, .version, .target, .payload],
  .apply "UpdateContainerRepository" "update_container_repository" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteContainerRepository" "delete_container_repository" [.key, .version, .target, .payload],
  .apply "DeleteContainerRepository" "delete_container_repository" .immediate false [.planId, .hash, .key],
  .read "ListContainerTags" [.target, .payload],
  .read "GetContainerTag" [.target, .payload],
  .read "ResolveContainerTag" [.target, .payload],
  .read "ListContainerTagHistory" [.target, .payload],
  .plan "PlanSetContainerTag" "set_container_tag" [.key, .version, .digest, .target, .payload],
  .apply "SetContainerTag" "set_container_tag" .immediate false [.planId, .hash, .key],
  .plan "PlanUnsetContainerTag" "unset_container_tag" [.key, .version, .digest, .target, .payload],
  .apply "UnsetContainerTag" "unset_container_tag" .immediate false [.planId, .hash, .key],
  .read "GetContainerManifest" [.digest, .target, .payload],
  .read "ListContainerPlatforms" [.digest, .target, .payload],
  .read "GetContainerPlatform" [.digest, .target, .payload],
  .read "ListContainerLayers" [.digest, .target, .payload],
  .read "GetContainerLayer" [.digest, .target, .payload],
  .read "ListContainerReferrers" [.digest, .target, .payload],
  .read "ListContainerPublications" [.target, .payload],
  .read "GetContainerProvenance" [.digest, .target, .payload],
  .read "GetContainerRetentionPolicy" [.target],
  .plan "PlanSetContainerRetentionPolicy" "set_container_retention_policy" [.key, .version, .target, .payload],
  .apply "SetContainerRetentionPolicy" "set_container_retention_policy" .immediate false [.planId, .hash, .key],
  .read "GetContainerNamespace" [.target],
  .plan "PlanSetContainerNamespace" "set_container_namespace" [.key, .version, .target, .payload],
  .apply "SetContainerNamespace" "set_container_namespace" .immediate false [.planId, .hash, .key],
  .plan "PlanRunContainerGc" "run_container_gc" [.key, .version, .target, .payload],
  .apply "RunContainerGc" "run_container_gc" .operation true [.planId, .hash, .key],
  .lifecycle "CancelContainerGcRun" false [.key, .version, .session, .target],
  .read "GetContainerGcRun" [.session, .target],
  .read "ListContainerGcRuns" [.target, .payload],
  .read "ListContainerGcCandidates" [.session, .target, .payload],
  .read "ListContainerGcBlockers" [.session, .target, .payload],
  .read "ListContainerGcPlacementActions" [.session, .target, .payload],
  .replay "RequeueContainerGcPlacementAction" .frozenAction [.key, .version, .session, .target],
  .read "ListContainerUntrackedInventory" [.target, .payload],
  .plan "PlanRepairContainerUntrackedObject" "repair_container_untracked_object" [.key, .version, .target, .payload],
  .apply "RepairContainerUntrackedObject" "repair_container_untracked_object" .operation true [.planId, .hash, .key, .version],
  .read "GetContainerUntrackedRepair" [.planId],
  .plan "PlanContainerRegistryPurgeFence" "container_registry_purge_fence" [.key, .version, .target, .payload],
  .apply "ApplyContainerRegistryPurgeFence" "container_registry_purge_fence" .immediate false [.planId, .hash, .key, .version],
  .read "GetContainerRegistryPurgeFence" [.planId],
  .write "BeginContainerPublication" .opens false [.key, .version, .target, .payload],
  .read "GetContainerPublication" [.session, .target],
  .write "CommitContainerPublication" .within false [.hash, .key, .version, .session],
  .write "AbortContainerPublication" .within false [.key, .version, .session]]

/-- The 8 methods of `OrganizationService`. -/
def organization : List Row := rows .organization [
  .read "ListOrganizations" [.payload],
  .read "GetOrganization" [.payload],
  .plan "PlanCreateOrganization" "create_organization" [.key, .version, .payload],
  .apply "CreateOrganization" "create_organization" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateOrganization" "update_organization" [.key, .version, .payload],
  .apply "UpdateOrganization" "update_organization" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteOrganization" "delete_organization" [.key, .version, .payload],
  .apply "DeleteOrganization" "delete_organization" .immediate false [.planId, .hash, .key]]

/-- The 11 methods of `SigningKeyService`. -/
def signingKey : List Row := rows .signingKey [
  .read "ListSigningKeys" [.payload],
  .read "GetSigningKey" [.payload],
  .read "GetSigningKeyUsage" [.payload],
  .plan "PlanEnrollSigningKey" "enroll_signing_key" [.key, .version, .payload],
  .apply "EnrollSigningKey" "enroll_signing_key" .immediate false [.planId, .hash, .key],
  .plan "PlanRotateSigningKey" "rotate_signing_key" [.key, .version, .payload],
  .apply "RotateSigningKey" "rotate_signing_key" .immediate false [.planId, .hash, .key],
  .plan "PlanRetireSigningKey" "retire_signing_key" [.key, .version, .payload],
  .apply "RetireSigningKey" "retire_signing_key" .immediate false [.planId, .hash, .key],
  .plan "PlanSetSigningKeyUsage" "set_signing_key_usage" [.key, .version, .payload],
  .apply "SetSigningKeyUsage" "set_signing_key_usage" .immediate false [.planId, .hash, .key]]

/-- The 6 methods of `ProjectService`. -/
def project : List Row := rows .project [
  .read "ListProjects" [.target, .payload],
  .read "GetProject" [.target, .payload],
  .plan "PlanCreateProject" "create_project" [.key, .version, .target, .payload],
  .apply "CreateProject" "create_project" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteProject" "delete_project" [.key, .version, .target, .payload],
  .apply "DeleteProject" "delete_project" .immediate false [.planId, .hash, .key]]

/-- The 24 methods of `BindingService`. -/
def binding : List Row := rows .binding [
  .read "ListBindings" [.payload],
  .read "GetBinding" [.payload],
  .plan "PlanCreateBinding" "create_binding" [.key, .version, .payload],
  .apply "CreateBinding" "create_binding" .immediate false [.planId, .hash, .key],
  .plan "PlanSetBindingCredential" "set_binding_credential" [.key, .version, .payload],
  .apply "SetBindingCredential" "set_binding_credential" .immediate false [.planId, .hash, .key],
  .plan "PlanRotateBindingCredential" "rotate_binding_credential" [.key, .version, .payload],
  .apply "RotateBindingCredential" "rotate_binding_credential" .immediate false [.planId, .hash, .key],
  .plan "PlanValidateBindingCredential" "validate_binding_credential" [.key, .version, .payload],
  .apply "ValidateBindingCredential" "validate_binding_credential" .operation true [.planId, .hash, .key],
  .plan "PlanGrantBindingScope" "grant_binding_scope" [.key, .version, .payload],
  .apply "GrantBindingScope" "grant_binding_scope" .immediate false [.planId, .hash, .key],
  .plan "PlanRevokeBindingScope" "revoke_binding_scope" [.key, .version, .payload],
  .apply "RevokeBindingScope" "revoke_binding_scope" .immediate false [.planId, .hash, .key],
  .read "ListBindingWriteRevisions" [.payload],
  .read "GetBindingWriteRevision" [.payload],
  .plan "PlanDeleteBinding" "delete_binding" [.key, .version, .payload],
  .apply "DeleteBinding" "delete_binding" .immediate false [.planId, .hash, .key],
  .read "GetInstanceTopologyDefaults" [],
  .plan "PlanSetInstanceTopologyDefaults" "set_instance_topology_defaults" [.key, .version, .payload],
  .apply "SetInstanceTopologyDefaults" "set_instance_topology_defaults" .immediate false [.planId, .hash, .key],
  .read "GetOrganizationTopologyDefaults" [.target],
  .plan "PlanSetOrganizationTopologyDefaults" "set_organization_topology_defaults" [.key, .version, .payload],
  .apply "SetOrganizationTopologyDefaults" "set_organization_topology_defaults" .immediate false [.planId, .hash, .key]]

/-- The 1 methods of `BindingControllerService`. -/
def bindingController : List Row := rows .bindingController [
  .observe "ReportBindingWriteRevision" [.lease, .generation, .observation, .payload]]

/-- The 12 methods of `DomainService`. -/
def domain : List Row := rows .domain [
  .read "ListDomains" [.payload],
  .read "GetDomain" [.payload],
  .plan "PlanCreateDomain" "create_domain" [.key, .version, .payload],
  .apply "CreateDomain" "create_domain" .immediate false [.planId, .hash, .key],
  .plan "PlanConfigureDomainDns" "configure_domain_dns" [.key, .version, .payload],
  .apply "ConfigureDomainDns" "configure_domain_dns" .immediate false [.planId, .hash, .key],
  .plan "PlanConfigureDomainCertificate" "configure_domain_certificate" [.key, .version, .payload],
  .apply "ConfigureDomainCertificate" "configure_domain_certificate" .immediate false [.planId, .hash, .key],
  .plan "PlanVerifyDomain" "verify_domain" [.key, .version, .payload],
  .apply "VerifyDomain" "verify_domain" .operation true [.planId, .hash, .key],
  .plan "PlanDeleteDomain" "delete_domain" [.key, .version, .payload],
  .apply "DeleteDomain" "delete_domain" .immediate false [.planId, .hash, .key]]

/-- The 18 methods of `NetworkPolicyService`. -/
def networkPolicy : List Row := rows .networkPolicy [
  .read "ListNetworkPolicies" [.payload],
  .read "GetNetworkPolicy" [.payload],
  .plan "PlanCreateNetworkPolicy" "create_network_policy" [.key, .version, .payload],
  .apply "CreateNetworkPolicy" "create_network_policy" .immediate false [.planId, .hash, .key],
  .read "ListNetworkPolicyRevisions" [.payload],
  .read "GetNetworkPolicyRevision" [.payload],
  .plan "PlanReviseNetworkPolicy" "revise_network_policy" [.key, .version, .payload],
  .apply "ReviseNetworkPolicy" "revise_network_policy" .immediate false [.planId, .hash, .key],
  .plan "PlanActivateNetworkPolicyRevision" "activate_network_policy_revision" [.key, .version, .payload],
  .apply "ActivateNetworkPolicyRevision" "activate_network_policy_revision" .immediate false [.planId, .hash, .key],
  .plan "PlanRetireNetworkPolicyRevision" "retire_network_policy_revision" [.key, .version, .payload],
  .apply "RetireNetworkPolicyRevision" "retire_network_policy_revision" .immediate false [.planId, .hash, .key],
  .plan "PlanGrantNetworkPolicyScope" "grant_network_policy_scope" [.key, .version, .payload],
  .apply "GrantNetworkPolicyScope" "grant_network_policy_scope" .immediate false [.planId, .hash, .key],
  .plan "PlanRevokeNetworkPolicyScope" "revoke_network_policy_scope" [.key, .version, .payload],
  .apply "RevokeNetworkPolicyScope" "revoke_network_policy_scope" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteNetworkPolicy" "delete_network_policy" [.key, .version, .payload],
  .apply "DeleteNetworkPolicy" "delete_network_policy" .immediate false [.planId, .hash, .key]]

/-- The 2 methods of `NetworkPolicyControllerService`. -/
def networkPolicyController : List Row := rows .networkPolicyController [
  .observe "CompleteNetworkPolicyRevisionProbe" [.lease, .generation, .observation, .payload],
  .observe "ReportNetworkPolicyRevision" [.lease, .generation, .observation, .payload]]

/-- The 3 methods of `DeliveryControllerService`. -/
def deliveryController : List Row := rows .deliveryController [
  .observe "CompleteEndpointProbe" [.lease, .generation, .observation, .payload],
  .observe "ReportEndpoint" [.lease, .generation, .observation, .payload],
  .observe "ReportGateway" [.lease, .generation, .observation, .payload]]

/-- The 17 methods of `RouteService`. -/
def route : List Row := rows .route [
  .read "ListRoutes" [.payload],
  .read "GetRoute" [.payload],
  .plan "PlanCreateRoute" "create_route" [.key, .version, .payload],
  .apply "CreateRoute" "create_route" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateRoute" "update_route" [.key, .version, .payload],
  .apply "UpdateRoute" "update_route" .immediate false [.planId, .hash, .key],
  .plan "PlanReplaceRoute" "replace_route" [.key, .version, .payload],
  .apply "ReplaceRoute" "replace_route" .immediate false [.planId, .hash, .key],
  .plan "PlanEnableRoute" "enable_route" [.key, .version, .payload],
  .apply "EnableRoute" "enable_route" .immediate false [.planId, .hash, .key],
  .plan "PlanDisableRoute" "disable_route" [.key, .version, .payload],
  .apply "DisableRoute" "disable_route" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteRoute" "delete_route" [.key, .version, .payload],
  .apply "DeleteRoute" "delete_route" .immediate false [.planId, .hash, .key],
  .plan "PlanSetRouteAdvertisement" "set_route_advertisement" [.key, .version, .payload],
  .apply "SetRouteAdvertisement" "set_route_advertisement" .immediate false [.planId, .hash, .key],
  .read "ExplainRoute" [.payload]]

/-- The 1 methods of `RouteControllerService`. -/
def routeController : List Row := rows .routeController [
  .observe "CompleteRouteProbe" [.lease, .generation, .observation, .payload]]

/-- The 42 methods of `TopologyService`. -/
def topology : List Row := rows .topology [
  .read "GetSurfaceTopology" [.payload],
  .read "ExplainSurfaceRequest" [.payload],
  .read "ListPlacements" [.payload],
  .read "GetPlacement" [.payload],
  .plan "PlanCreatePlacement" "create_placement" [.key, .version, .payload],
  .apply "CreatePlacement" "create_placement" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdatePlacement" "update_placement" [.key, .version, .payload],
  .apply "UpdatePlacement" "update_placement" .immediate false [.planId, .hash, .key],
  .read "GetWriteAuthority" [.payload],
  .plan "PlanPromotePlacement" "promote_placement" [.key, .version, .payload],
  .apply "PromotePlacement" "promote_placement" .immediate false [.planId, .hash, .key],
  .plan "PlanCancelPlacementPromotion" "cancel_placement_promotion" [.key, .version, .payload],
  .apply "CancelPlacementPromotion" "cancel_placement_promotion" .immediate false [.planId, .hash, .key],
  .plan "PlanRemoveWriteAuthority" "remove_write_authority" [.key, .version, .payload],
  .apply "RemoveWriteAuthority" "remove_write_authority" .immediate false [.planId, .hash, .key],
  .plan "PlanDrainPlacement" "drain_placement" [.key, .version, .payload],
  .apply "DrainPlacement" "drain_placement" .operation true [.planId, .hash, .key],
  .plan "PlanCancelPlacementDrain" "cancel_placement_drain" [.key, .version, .payload],
  .apply "CancelPlacementDrain" "cancel_placement_drain" .immediate false [.planId, .hash, .key],
  .plan "PlanDeletePlacement" "delete_placement" [.key, .version, .payload],
  .apply "DeletePlacement" "delete_placement" .immediate false [.planId, .hash, .key],
  .plan "PlanScanPlacement" "scan_placement" [.key, .version, .payload],
  .apply "ScanPlacement" "scan_placement" .operation true [.planId, .hash, .key],
  .plan "PlanReplicatePlacement" "replicate_placement" [.key, .version, .payload],
  .apply "ReplicatePlacement" "replicate_placement" .operation true [.planId, .hash, .key],
  .plan "PlanRepairPlacement" "repair_placement" [.key, .version, .payload],
  .apply "RepairPlacement" "repair_placement" .operation true [.planId, .hash, .key],
  .read "ListObjectPresence" [.payload],
  .read "ListPlacementPolicies" [.payload],
  .read "GetPlacementPolicy" [.payload],
  .read "ListPlacementPolicyRevisions" [.payload],
  .read "GetPlacementPolicyRevision" [.payload],
  .plan "PlanCreatePlacementPolicy" "create_placement_policy" [.key, .version, .payload],
  .apply "CreatePlacementPolicy" "create_placement_policy" .immediate false [.planId, .hash, .key],
  .plan "PlanRevisePlacementPolicy" "revise_placement_policy" [.key, .version, .payload],
  .apply "RevisePlacementPolicy" "revise_placement_policy" .immediate false [.planId, .hash, .key],
  .read "TestPlacementPolicyRevision" [.payload],
  .read "ListPlacementEquivalences" [.payload],
  .plan "PlanConfirmPlacementEquivalence" "confirm_placement_equivalence" [.key, .version, .payload],
  .apply "ConfirmPlacementEquivalence" "confirm_placement_equivalence" .immediate false [.planId, .hash, .key],
  .plan "PlanDeletePlacementEquivalence" "delete_placement_equivalence" [.key, .version, .payload],
  .apply "DeletePlacementEquivalence" "delete_placement_equivalence" .immediate false [.planId, .hash, .key]]

/-- The 1 methods of `TopologyControllerService`. -/
def topologyController : List Row := rows .topologyController [
  .observe "ReportWriteAuthority" [.lease, .generation, .observation, .payload]]

/-- The 7 methods of `RegistryMirrorService`. -/
def registryMirror : List Row := rows .registryMirror [
  .read "GetRegistryMirror" [.payload],
  .plan "PlanSetRegistryMirror" "set_registry_mirror" [.key, .version, .payload],
  .apply "SetRegistryMirror" "set_registry_mirror" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteRegistryMirror" "delete_registry_mirror" [.key, .version, .payload],
  .apply "DeleteRegistryMirror" "delete_registry_mirror" .immediate false [.planId, .hash, .key],
  .plan "PlanSyncRegistryMirror" "sync_registry_mirror" [.key, .version, .payload],
  .apply "SyncRegistryMirror" "sync_registry_mirror" .operation true [.planId, .hash, .key]]

/-- The 1 methods of `AuditService`. -/
def audit : List Row := rows .audit [
  .read "ListAudit" [.payload]]

/-- The 14 methods of `InstanceService`. -/
def hubInstance : List Row := rows .hubInstance [
  .read "GetInstanceSettings" [],
  .plan "PlanSetInstanceSettings" "set_instance_settings" [.key, .version, .payload],
  .apply "SetInstanceSettings" "set_instance_settings" .immediate false [.planId, .hash, .key],
  .replay "TriggerInstanceMaintenance" .scheduledJob [.job],
  .read "ListInstanceOciRoutes" [.payload],
  .read "GetInstanceOciRoute" [.payload],
  .plan "PlanCreateInstanceOciRoute" "create_instance_oci_route" [.key, .version, .payload],
  .apply "CreateInstanceOciRoute" "create_instance_oci_route" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateInstanceOciRoute" "update_instance_oci_route" [.key, .version, .payload],
  .apply "UpdateInstanceOciRoute" "update_instance_oci_route" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteInstanceOciRoute" "delete_instance_oci_route" [.key, .version, .payload],
  .apply "DeleteInstanceOciRoute" "delete_instance_oci_route" .immediate false [.planId, .hash, .key],
  .plan "PlanConvertRouteToInstanceOciRoute" "convert_route_to_instance_oci_route" [.key, .version, .payload],
  .apply "ConvertRouteToInstanceOciRoute" "convert_route_to_instance_oci_route" .immediate false [.planId, .hash, .key]]

/-- The 2 methods of `RegistryConfigurationService`. -/
def registryConfiguration : List Row := rows .registryConfiguration [
  .read "ListChangesets" [.payload],
  .read "GetChangeset" [.payload]]

/-- The 2 methods of `PackageService`. -/
def package : List Row := rows .package [
  .read "ListPackages" [.payload],
  .read "GetPackage" [.payload]]

/-- The 15 methods of `AssessmentService`. -/
def assessment : List Row := rows .assessment [
  .read "GetAssessmentStatus" [.target, .payload],
  .read "GetAssessment" [.session, .digest, .target],
  .read "ListAssessmentAlerts" [.target, .payload],
  .plan "PlanAcknowledgeAssessmentAlert" "acknowledge_assessment_alert" [.key, .version, .target, .payload],
  .apply "AcknowledgeAssessmentAlert" "acknowledge_assessment_alert" .immediate false [.planId, .hash, .key],
  .read "ListAssessmentSchedules" [.target],
  .plan "PlanUpsertAssessmentSchedule" "upsert_assessment_schedule" [.key, .version, .target, .payload],
  .apply "UpsertAssessmentSchedule" "upsert_assessment_schedule" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteAssessmentSchedule" "delete_assessment_schedule" [.key, .version, .target, .payload],
  .apply "DeleteAssessmentSchedule" "delete_assessment_schedule" .immediate false [.planId, .hash, .key],
  .read "ListAssessmentDispositions" [.target, .payload],
  .plan "PlanCreateAssessmentDisposition" "create_assessment_disposition" [.key, .version, .target, .payload],
  .apply "CreateAssessmentDisposition" "create_assessment_disposition" .immediate false [.planId, .hash, .key],
  .plan "PlanRevokeAssessmentDisposition" "revoke_assessment_disposition" [.key, .version, .target, .payload],
  .apply "RevokeAssessmentDisposition" "revoke_assessment_disposition" .immediate false [.planId, .hash, .key]]

/-- The 6 methods of `ScanService`. -/
def scan : List Row := rows .scan [
  .plan "PlanRequestScan" "request_assessment_scan" [.key, .version, .target, .payload],
  .apply "RequestScan" "request_assessment_scan" .immediate false [.planId, .hash, .key],
  .read "GetScan" [.session, .target],
  .read "ListScans" [.target, .payload],
  .lifecycle "CancelScan" false [.session, .target],
  .lifecycle "RetryScan" true [.key, .session, .target]]

/-- The 9 methods of `DocumentationService`. -/
def documentation : List Row := rows .documentation [
  .read "GetPackageDocumentation" [.target, .payload],
  .read "GetPackageAbilityReference" [.target, .payload],
  .read "GetReleaseAbilityGraph" [.target, .payload],
  .read "SearchPackageDocumentation" [.target, .payload],
  .read "ListPackageOptions" [.target, .payload],
  .read "GetPackageOption" [.target, .payload],
  .read "ComparePackageDocumentation" [.target, .payload],
  .read "GetDocumentationArtifact" [.digest, .target],
  .read "GetPackageDocumentationSchema" [.target, .payload]]

/-- The 4 methods of `AbilityDeploymentService`. -/
def abilityDeployment : List Row := rows .abilityDeployment [
  .plan "PlanConfigureReporter" "configure_ability_deployment_reporter" [.key, .version, .target, .payload],
  .apply "ConfigureReporter" "configure_ability_deployment_reporter" .immediate false [.planId, .hash, .key],
  .write "ReportPackageOverlay" .compare false [.version, .target, .payload],
  .read "GetPackageOverlay" [.target, .payload]]

/-- The 2 methods of `ChannelService`. -/
def channel : List Row := rows .channel [
  .read "ListChannels" [.payload],
  .read "GetChannel" [.payload]]

/-- The 23 methods of `PublishService`. -/
def publish : List Row := rows .publish [
  .write "UpsertStagedRelease" .compare false [.version, .session, .target, .payload],
  .read "GetStagedRelease" [.session, .target],
  .read "ListStagedReleases" [.target, .payload],
  .write "FinalizeStagedRelease" .within true [.version, .session, .target, .payload],
  .write "DiscardStagedRelease" .within true [.version, .session, .target],
  .write "BeginRegistryPublication" .opens false [.digest, .target, .payload],
  .write "BeginRegistryPublicationManifest" .opens false [.digest, .target, .payload],
  .write "AppendRegistryPublicationManifest" .within false [.session, .digest, .payload],
  .write "SealRegistryPublicationManifest" .within false [.session],
  .write "BeginRegistryPublicationMultipartUpload" .within true [.session, .payload],
  .write "CompleteRegistryPublicationMultipartUpload" .within true [.session, .payload],
  .write "AbortRegistryPublicationMultipartUpload" .within true [.session],
  .read "ListRegistryPublications" [.target, .payload],
  .read "GetRegistryPublication" [.session],
  .write "CommitRegistryPublication" .within true [.session],
  .write "AbortRegistryPublication" .within true [.session],
  .write "BeginReleasePublication" .opens false [.digest, .target, .payload],
  .write "CommitReleasePublication" .within false [.session, .digest, .target, .payload],
  .write "RecordReleaseQualification" .content false [.digest, .target, .payload],
  .write "PromoteReleasePublication" .within false [.session, .digest, .target, .payload],
  .read "GetReleaseReceipt" [.digest, .payload],
  .write "PublishReleaseTimestamp" .within false [.session, .digest, .target, .payload],
  .write "AdvanceReleaseChannel" .compare false [.version, .digest, .target, .payload]]

/-- The 3 methods of `GitService`. -/
def git : List Row := rows .git [
  .read "GitLog" [.payload],
  .read "GitDiff" [.payload],
  .read "ListChangeRequests" [.payload]]

/-- The 5 methods of `WebhookService`. -/
def webhook : List Row := rows .webhook [
  .read "ListWebhooks" [.target, .payload],
  .plan "PlanCreateWebhook" "create_webhook" [.key, .version, .target, .payload],
  .apply "CreateWebhook" "create_webhook" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteWebhook" "delete_webhook" [.key, .version, .payload],
  .apply "DeleteWebhook" "delete_webhook" .immediate false [.planId, .hash, .key]]

/-- The 47 methods of `BinaryCacheService`. -/
def binaryCache : List Row := rows .binaryCache [
  .read "ListBinaryCaches" [.payload],
  .read "GetBinaryCache" [.target],
  .plan "PlanCreateBinaryCache" "create_binary_cache" [.key, .version, .payload],
  .apply "CreateBinaryCache" "create_binary_cache" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateBinaryCache" "update_binary_cache" [.key, .version, .payload],
  .apply "UpdateBinaryCache" "update_binary_cache" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteBinaryCache" "delete_binary_cache" [.key, .version, .payload],
  .apply "DeleteBinaryCache" "delete_binary_cache" .immediate false [.planId, .hash, .key],
  .read "GetCacheGcPolicy" [.target],
  .plan "PlanSetCacheGcPolicy" "set_cache_gc_policy" [.key, .version, .target, .payload],
  .apply "SetCacheGcPolicy" "set_cache_gc_policy" .immediate false [.planId, .hash, .key],
  .plan "PlanRunCacheGc" "run_cache_gc" [.key, .version, .target],
  .apply "RunCacheGc" "run_cache_gc" .operation true [.planId, .hash, .key],
  .plan "PlanAcknowledgeCacheGcFirstSweep" "acknowledge_cache_gc_first_sweep" [.key, .version, .target, .payload],
  .apply "AcknowledgeCacheGcFirstSweep" "acknowledge_cache_gc_first_sweep" .immediate false [.planId, .hash, .key],
  .read "GetCacheGcPlan" [.planId, .target],
  .read "GetCacheGcRun" [.session, .target],
  .read "SearchCache" [.target, .payload],
  .read "GetCacheObject" [.target, .payload],
  .read "ListCacheGcRuns" [.target, .payload],
  .read "GetCacheGcDeletionJob" [.target, .payload],
  .read "ListCacheGcDeletionJobs" [.session, .target, .payload],
  .plan "PlanRetryCacheGcDeletionJob" "retry_cache_gc_deletion_job" [.key, .version, .target, .payload],
  .apply "RetryCacheGcDeletionJob" "retry_cache_gc_deletion_job" .operation true [.planId, .hash, .key],
  .plan "PlanAbandonCacheGcDeletionJob" "abandon_cache_gc_deletion_job" [.key, .version, .target, .payload],
  .apply "AbandonCacheGcDeletionJob" "abandon_cache_gc_deletion_job" .immediate false [.planId, .hash, .key],
  .read "ListRootReasons" [.target, .payload],
  .read "GetRetentionRoot" [.target, .payload],
  .read "ListRetentionRoots" [.target, .payload],
  .plan "PlanCreateManualRetentionRoot" "create_manual_retention_root" [.key, .version, .target, .payload],
  .apply "CreateManualRetentionRoot" "create_manual_retention_root" .immediate false [.planId, .hash, .key],
  .plan "PlanRenewRetentionLease" "renew_retention_lease" [.key, .version, .target, .payload],
  .apply "RenewRetentionLease" "renew_retention_lease" .immediate false [.planId, .hash, .key],
  .plan "PlanRevokeRetentionLease" "revoke_retention_lease" [.key, .version, .target, .payload],
  .apply "RevokeRetentionLease" "revoke_retention_lease" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteManualRetentionRoot" "delete_manual_retention_root" [.key, .version, .target, .payload],
  .apply "DeleteManualRetentionRoot" "delete_manual_retention_root" .immediate false [.planId, .hash, .key],
  .plan "PlanRefreshAllRetention" "refresh_all_retention" [.key, .version, .target],
  .apply "RefreshAllRetention" "refresh_all_retention" .operation true [.planId, .hash, .key],
  .plan "PlanRunPlacementEviction" "run_placement_eviction" [.key, .version, .payload],
  .apply "RunPlacementEviction" "run_placement_eviction" .operation true [.planId, .hash, .key],
  .read "CacheClosure" [.target, .payload],
  .write "CreateCacheObjectUploads" .opens false [.target, .payload],
  .write "RegisterCacheNarinfos" .content true [.target, .payload],
  .write "BeginCacheMultipartUpload" .opens true [.digest, .target, .payload],
  .write "CompleteCacheMultipartUpload" .within true [.session, .payload],
  .write "AbortCacheMultipartUpload" .within true [.session]]

/-- The 2 methods of `BinaryCacheUploadControllerService`. -/
def binaryCacheUploadController : List Row := rows .binaryCacheUploadController [
  .observe "ReportCacheUpload" [.lease, .generation, .observation, .target, .payload],
  .observe "ReportCacheNarinfos" [.lease, .generation, .observation, .target, .payload]]

/-- The 30 methods of `CacheIntegrationService`. -/
def cacheIntegration : List Row := rows .cacheIntegration [
  .read "ListRegistryCacheIntegrations" [.payload],
  .read "ListCacheRegistryIntegrations" [.target, .payload],
  .read "GetCacheRegistryIntegration" [.target, .payload],
  .read "PreviewCacheIntegration" [.target, .payload],
  .read "GetConsumerCacheStack" [.payload],
  .read "ValidateConsumerCacheStack" [.payload],
  .plan "PlanCreateConsumerCacheChangeset" "create_consumer_cache_changeset" [.key, .version, .payload],
  .apply "CreateConsumerCacheChangeset" "create_consumer_cache_changeset" .immediate false [.planId, .hash, .key],
  .read "GetRetentionSubscription" [.target, .payload],
  .read "ListRetentionSubscriptions" [.target, .payload],
  .plan "PlanSetRetentionSubscription" "set_retention_subscription" [.key, .version, .target, .payload],
  .apply "SetRetentionSubscription" "set_retention_subscription" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteRetentionSubscription" "delete_retention_subscription" [.key, .version, .target, .payload],
  .apply "DeleteRetentionSubscription" "delete_retention_subscription" .immediate false [.planId, .hash, .key],
  .plan "PlanRefreshRetentionSubscription" "refresh_retention_subscription" [.key, .version, .target, .payload],
  .apply "RefreshRetentionSubscription" "refresh_retention_subscription" .operation true [.planId, .hash, .key],
  .read "ExplainRetention" [.target, .payload],
  .read "GetPopulationTarget" [.target, .payload],
  .read "ListPopulationTargets" [.target, .payload],
  .plan "PlanSetPopulationTarget" "set_population_target" [.key, .version, .target, .payload],
  .apply "SetPopulationTarget" "set_population_target" .immediate false [.planId, .hash, .key],
  .plan "PlanDeletePopulationTarget" "delete_population_target" [.key, .version, .target, .payload],
  .apply "DeletePopulationTarget" "delete_population_target" .immediate false [.planId, .hash, .key],
  .plan "PlanRunPopulation" "run_population" [.key, .version, .target, .payload],
  .apply "RunPopulation" "run_population" .operation true [.planId, .hash, .key],
  .read "GetCoverage" [.target, .payload],
  .plan "PlanRunCoverageValidation" "run_coverage_validation" [.key, .version, .target, .payload],
  .apply "RunCoverageValidation" "run_coverage_validation" .operation true [.planId, .hash, .key],
  .plan "PlanRunCoverageRepair" "run_coverage_repair" [.key, .version, .target, .payload],
  .apply "RunCoverageRepair" "run_coverage_repair" .operation true [.planId, .hash, .key]]

/-- The 5 methods of `OperationService`. -/
def operation : List Row := rows .operation [
  .read "GetOperation" [.session],
  .read "ListOperations" [.payload],
  .read "WatchOperation" [.session, .payload],
  .lifecycle "CancelOperation" false [.key, .version, .session],
  .lifecycle "RetryOperation" false [.key, .version, .session]]

/-- The 38 methods of `IdentityService`. -/
def identity : List Row := rows .identity [
  .read "WhoAmI" [],
  .read "ListServiceAccounts" [.target, .payload],
  .read "GetServiceAccount" [.target, .payload],
  .plan "PlanCreateServiceAccount" "create_service_account" [.key, .version, .target, .payload],
  .apply "CreateServiceAccount" "create_service_account" .immediate false [.planId, .hash, .key],
  .plan "PlanUpdateServiceAccount" "update_service_account" [.key, .version, .target, .payload],
  .apply "UpdateServiceAccount" "update_service_account" .immediate false [.planId, .hash, .key],
  .plan "PlanDeleteServiceAccount" "delete_service_account" [.key, .version, .target, .payload],
  .apply "DeleteServiceAccount" "delete_service_account" .immediate false [.planId, .hash, .key],
  .read "ListMemberships" [.payload],
  .read "GetMembership" [.payload],
  .plan "PlanSetMembership" "set_membership" [.key, .version, .payload],
  .apply "SetMembership" "set_membership" .immediate false [.planId, .hash, .key],
  .read "ListInvitations" [.target, .payload],
  .read "GetInvitation" [.target, .payload],
  .plan "PlanCreateInvitation" "create_invitation" [.key, .version, .target, .payload],
  .apply "CreateInvitation" "create_invitation" .immediate false [.planId, .hash, .key],
  .plan "PlanCancelInvitation" "cancel_invitation" [.key, .version, .target, .payload],
  .apply "CancelInvitation" "cancel_invitation" .immediate false [.planId, .hash, .key],
  .ceremony "AcceptInvitation" [.secret, .target],
  .read "GetIdentityProvider" [.target],
  .plan "PlanSetIdentityProvider" "set_identity_provider" [.key, .version, .target, .payload],
  .apply "SetIdentityProvider" "set_identity_provider" .immediate false [.planId, .hash, .key],
  .plan "PlanRemoveIdentityProvider" "remove_identity_provider" [.key, .version, .target],
  .apply "RemoveIdentityProvider" "remove_identity_provider" .immediate false [.planId, .hash, .key],
  .read "ListOrganizationDomains" [.target, .payload],
  .read "GetOrganizationDomain" [.target, .payload],
  .plan "PlanClaimOrganizationDomain" "claim_organization_domain" [.key, .version, .target, .payload],
  .apply "ClaimOrganizationDomain" "claim_organization_domain" .immediate false [.planId, .hash, .key],
  .plan "PlanVerifyOrganizationDomain" "verify_organization_domain" [.key, .version, .target, .payload],
  .apply "VerifyOrganizationDomain" "verify_organization_domain" .immediate false [.planId, .hash, .key],
  .plan "PlanReleaseOrganizationDomain" "release_organization_domain" [.key, .version, .target, .payload],
  .apply "ReleaseOrganizationDomain" "release_organization_domain" .immediate false [.planId, .hash, .key],
  .plan "PlanIssueAccessToken" "issue_access_token" [.key, .version, .payload],
  .apply "IssueAccessToken" "issue_access_token" .immediate false [.planId, .hash, .key],
  .plan "PlanRetireAccessToken" "retire_access_token" [.key, .version, .payload],
  .apply "RetireAccessToken" "retire_access_token" .immediate false [.planId, .hash, .key],
  .read "ListAccessTokens" [.payload]]

/-- The 7 methods of `DirectUploadService`. -/
def directUpload : List Row := rows .directUpload [
  .read "GetCapabilities" [.payload],
  .write "BeginBatch" .within true [.session, .payload],
  .read "StatusBatch" [.session, .payload],
  .write "GrantPartsBatch" .within true [.session, .payload],
  .write "ReportPartsBatch" .within false [.session, .payload],
  .write "CompleteBatch" .within true [.session, .payload],
  .write "Abort" .within true [.session, .payload]]

/-- Every method of the API with its class, service by service. -/
def table : List Row :=
  storageAuthority ++ registry ++ delivery ++ image ++ container ++ organization ++
    signingKey ++ project ++ binding ++ bindingController ++ domain ++ networkPolicy ++
    networkPolicyController ++ deliveryController ++ route ++ routeController ++ topology ++
    topologyController ++ registryMirror ++ audit ++ hubInstance ++ registryConfiguration ++
    package ++ assessment ++ scan ++ documentation ++ abilityDeployment ++ channel ++ publish ++
    git ++ webhook ++ binaryCache ++ binaryCacheUploadController ++ cacheIntegration ++
    operation ++ identity ++ directUpload

/-- The row of the method a request names, if the method is classified. A
service or method the table does not have is unclassified. -/
def classify (service method : String) : Option Row :=
  (Service.ofName? service).bind fun known => lookup table known method

/-! ## The checks -/

/-- The apply outcomes of a list, one per apply. -/
def outcomes (table : List Row) : List Outcome :=
  table.filterMap fun r =>
    match r.cls with
    | .apply _ outcome => some outcome
    | _ => none

/-- The admission kinds of a list, one per data-plane write. -/
def admissions (table : List Row) : List Admission :=
  table.filterMap fun r =>
    match r.cls with
    | .dataPlane admission => some admission
    | _ => none

/-- The table has 476 rows. -/
theorem table_length : table.length = 476 := by
  decide +kernel

/-- No method is in the table twice. -/
theorem table_distinct : distinct table = true := by
  decide +kernel

/-- Every row satisfies its class's rules and carries what its protocol
needs, as one check. -/
theorem table_checked : table.all rowOk = true := by
  decide +kernel

/-- Every pair identity has exactly one plan and one apply, in one service,
with one exposure and matching names. -/
theorem table_paired : pairsOk table = true := by
  decide +kernel

/-- The number of rows of each class: 155 read, 135 plan, 135 apply, 0
append-only, 32 data-plane write, 10 observation, 6 lifecycle, 2 replay, 1
ceremony. -/
theorem table_counts : counts table = [155, 135, 135, 0, 32, 10, 6, 2, 1] := by
  decide +kernel

/-- The applies by outcome: 116 immediate, 18 operation, 1 workflow. -/
theorem table_outcomes :
    [Outcome.immediate, .operation, .workflow].map (fun o => (outcomes table).count o) =
      [116, 18, 1] := by
  decide +kernel

/-- The data-plane writes by admission kind: 6 open, 21 within, 3 compare,
2 content addressed. -/
theorem table_admissions :
    [Admission.opens, .within, .compare, .content].map (fun a => (admissions table).count a) =
      [6, 21, 3, 2] := by
  decide +kernel

/-- Ten rows are internal to controllers, and all ten are observations. -/
theorem table_internal :
    (table.filter fun r => r.exposure == .internalController).length = 10 ∧
      (table.all fun r => r.exposure != .internalController || r.cls == .observation) = true := by
  decide +kernel

/-! ## What the checks mean -/

/-- Every row satisfies its class's rules and carries what its protocol
needs. -/
theorem table_classified {r : Row} (member : r ∈ table) : rowOk r = true :=
  List.all_eq_true.mp table_checked r member

/-- A row of the table satisfies its class's rules. -/
theorem table_class_ok {r : Row} (member : r ∈ table) : classOk r = true := by
  have ok := table_classified member
  simp only [rowOk, Bool.and_eq_true] at ok
  exact ok.1

/-- **Every method is found.** Looking up a row's service and method returns
the row. -/
theorem table_lookup {r : Row} (member : r ∈ table) : lookup table r.service r.method = some r :=
  lookup_of_mem table_distinct member

/-- A classified method's row is a row of the table with that service and
method name. -/
theorem classify_sound {service method : String} {r : Row}
    (found : classify service method = some r) :
    r ∈ table ∧ r.service.name = service ∧ r.method = method := by
  unfold classify at found
  cases known : Service.ofName? service with
  | none => simp [known] at found
  | some s =>
    simp only [known, Option.bind_some] at found
    obtain ⟨member, sameService, sameMethod⟩ := lookup_sound found
    have named : s.name = service := by
      unfold Service.ofName? at known
      simpa using List.find?_some known
    exact ⟨member, by rw [sameService, named], sameMethod⟩

/-- Every row of the table is the classification of its own service and
method name. -/
theorem classify_of_mem {r : Row} (member : r ∈ table) :
    classify r.service.name r.method = some r := by
  simp [classify, Service.ofName?_name, table_lookup member]

/-- `IdentityService/ListMemberships` is classified, as a read. -/
theorem list_memberships_read :
    (classify "IdentityService" "ListMemberships").map (·.cls) = some .read := by
  decide +kernel

/-- No read is durable or has external effects. -/
theorem table_read_inert {r : Row} (member : r ∈ table) (isRead : r.cls = .read) :
    r.durable = false ∧ r.externalEffects = false :=
  read_inert (table_class_ok member) isRead

/-- A row is durable exactly when it is not a read. -/
theorem table_durable_iff {r : Row} (member : r ∈ table) : r.durable = true ↔ r.cls ≠ .read :=
  classOk_durable (table_class_ok member)

/-- No row is an append-only event. -/
theorem table_no_append_only {r : Row} (member : r ∈ table) (kind : EventKind) :
    r.cls ≠ .appendOnly kind := by
  intro claimed
  have ok := table_class_ok member
  unfold classOk at ok
  simp [claimed] at ok

/-- **No apply carries intent.** Every field of every apply's request is the
plan identity, the confirmation hash, the idempotency key, or (for the two
named exceptions) a version. -/
theorem table_apply_no_intent {r : Row} (member : r ∈ table) {pair : String} {outcome : Outcome}
    (isApply : r.cls = .apply pair outcome) {field : Field} (carried : field ∈ r.fields) :
    field = .planId ∨ field = .hash ∨ field = .key ∨
      (field = .version ∧ r.reviewedCas = true) :=
  apply_carries_no_intent (table_class_ok member) isApply carried

/-- Each plan has exactly one apply, in its service, with its exposure. -/
theorem table_plan_has_apply {p : Row} (member : p ∈ table) {pair : String}
    (isPlan : p.cls = .plan pair) :
    ∃ a ∈ table, (∃ outcome, a.cls = .apply pair outcome) ∧ a.service = p.service ∧
      a.exposure = p.exposure ∧
      ∀ b ∈ table, (∃ outcome, b.cls = .apply pair outcome) → b = a :=
  plan_has_apply table_paired member isPlan

/-- Each apply has exactly one plan, in its service, with its exposure. -/
theorem table_apply_has_plan {a : Row} (member : a ∈ table) {pair : String} {outcome : Outcome}
    (isApply : a.cls = .apply pair outcome) :
    ∃ p ∈ table, p.cls = .plan pair ∧ p.service = a.service ∧ p.exposure = a.exposure ∧
      ∀ q ∈ table, q.cls = .plan pair → q = p :=
  apply_has_plan table_paired member isApply

end Hub.Control.Method
