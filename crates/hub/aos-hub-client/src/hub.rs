//! A Connect-JSON client for the AOS registry hub.
//!
//! Where the build client talks to an `aos-build-server` (cache /
//! build / GC / auth) over ConnectRPC, this talks to an **`aos-hub`** —
//! the multi-tenant registry control plane. It is the client the
//! `aos hub …` CLI subcommands use so the CLI interacts with a hub purely
//! through its public API, never by touching the hub's database directly.
//!
//! The native hub and the Cloudflare Worker share one transport:
//! **Connect-JSON** — plain JSON over HTTP. Each method is one POST route,
//! `POST {base}/aos.hub.v1.{Service}/{Method}`, with the JSON-encoded request
//! message as the body and the JSON-encoded response message as a `200` body.
//! Errors are the Connect error envelope with a matching non-2xx status:
//!
//! ```text
//! POST /aos.hub.v1.TopologyService/GetSurfaceTopology
//! Content-Type: application/json
//! Connect-Protocol-Version: 1
//! { "surface": { "registrySlug": "acme/cdn" } }
//!   -> 200 { "surface": { "registrySlug": "acme/cdn" }, "placements": [] }
//!   -> 404 { "code": "not_found", "message": "surface not found" }
//! ```
//!
//! This client speaks that transport directly with `reqwest`, exchanging the
//! [`aos_hub_api`] message structs as JSON. Construct one with
//! [`HubClient::connect_anonymous`] for public reads, or
//! [`HubClient::connect_with_token`] to attach a hub access JWT for private
//! inventory and authorized placement lifecycle calls.

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::str::FromStr;

use aos_hub_api::{CONNECT_PROTOCOL_VERSION, CONNECT_PROTOCOL_VERSION_HEADER, SurfaceRef};

use crate::validate_base_url;

mod direct_upload;
mod staged_finalization;

#[cfg(test)]
mod finalization_tests;

#[cfg(test)]
mod publication_upload_tests;

pub use direct_upload::DirectHubControl;
#[cfg(unix)]
pub use direct_upload::{
    DirectHubAuthentication, DirectInlineFile, DirectInlineOutcome,
    DirectProvisioningAuthentication, DirectStageFile, DirectStagePath, DirectUploadCoordinator,
    DirectUploadOptions, DirectVerifiedObject, PinnedLegacyBearer, PreparedDirectPublication,
    PublicationTransferDiscovery, checkpoint_namespace, commit_direct_publication,
    discover_publication_transport, prepare_direct_publication, publication_inventory_digest,
};

/// Default per-request timeout for hub RPC calls.
const HUB_TIMEOUT_SECS: u64 = 30;
/// Deadline for heavy publication control RPCs that scan or commit full
/// release inventories (up to tens of thousands of objects).
const HEAVY_PUBLICATION_CONTROL_TIMEOUT_SECS: u64 = 120;
/// Deadline for one bounded publication object or multipart part.
const PUBLICATION_UPLOAD_TIMEOUT_SECS: u64 = 120;
/// Deadline for checking and installing an entire staged release inventory.
const STAGED_FINALIZATION_TIMEOUT_SECS: u64 = 600;

/// Reports whether a Hub Connect method operates on a full publication
/// inventory and requires [`HEAVY_PUBLICATION_CONTROL_TIMEOUT_SECS`].
fn uses_heavy_publication_timeout(full_method: &str) -> bool {
    matches!(
        full_method,
        "aos.hub.v1.PublishService/BeginRegistryPublicationManifest"
            | "aos.hub.v1.PublishService/SealRegistryPublicationManifest"
            | "aos.hub.v1.PublishService/BeginDeltaRegistryPublication"
            | "aos.hub.v1.PublishService/CommitRegistryPublication"
            | "aos.hub.v1.PublishService/GetRegistryPublication"
            | "aos.hub.v1.PublishService/PublishReleaseTimestamp"
    )
}

/// Non-success HTTP response returned by a Hub publication upload endpoint.
///
/// Preserves the HTTP status code in the `anyhow` error chain so callers can
/// distinguish transient edge or origin failures (`429`, `502`, `503`, `504`)
/// from permanent client rejections without parsing formatted error strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationUploadHttpError {
    /// Human-readable operation label used in formatted error messages.
    operation: &'static str,
    /// Target Hub upload URL that rejected the request.
    pub target: String,
    /// HTTP status code returned by the Hub or edge proxy.
    pub status: reqwest::StatusCode,
    /// Trimmed response body detail, if the server included one.
    pub detail: String,
}

impl PublicationUploadHttpError {
    fn new(
        operation: &'static str,
        target: &url::Url,
        status: reqwest::StatusCode,
        detail: String,
    ) -> Self {
        Self {
            operation,
            target: target.to_string(),
            status,
            detail: detail.trim().to_string(),
        }
    }

    /// Returns whether this HTTP status represents a transient failure that is
    /// safe to retry on an idempotent publication upload (`429`, `502`, `503`,
    /// or `504`).
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self.status.as_u16(), 429 | 502 | 503 | 504)
    }
}

impl fmt::Display for PublicationUploadHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} to {} failed ({})",
            self.operation, self.target, self.status
        )?;
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for PublicationUploadHttpError {}

/// A Connect-JSON client for an `aos-hub`'s services.
///
/// Cheap to clone (the inner `reqwest` client is reference counted). Anonymous
/// instances see only public registries; a token-bearing instance (see
/// [`HubClient::connect_with_token`]) additionally sees what the
/// token's scope/permissions allow.
#[derive(Clone)]
pub struct HubClient {
    /// The shared `reqwest` client (rustls TLS for `https://`).
    http: reqwest::Client,
    /// Streaming transfer client without the unary RPC deadline.
    upload_http: reqwest::Client,
    /// The hub root with a single trailing slash, e.g. `https://hub.example/`.
    base: String,
    /// The hub access JWT to send as `Authorization: Bearer …`, when present.
    token: Option<String>,
}

mod sealed {
    pub trait Sealed {
        fn method() -> &'static str;
    }
}

/// Describes one closed, request/response-typed Hub Connect operation.
///
/// The trait is sealed. Callers select one of the zero-sized markers in
/// [`hub_rpc`], so a request can never be paired with another method's path or
/// response type.
pub trait HubRpc: sealed::Sealed {
    /// Generated protobuf request accepted by this operation.
    type Request: Serialize;
    /// Generated protobuf response returned by this operation.
    type Response: DeserializeOwned;
}

macro_rules! typed_hub_rpcs {
    (
        $(
            service $service:ident {
                $(
                    $name:ident $(as $wire_method:ident)? : $request:ident => $response:ident;
                )*
            }
        )*
    ) => {
        $(
            $(
                typed_hub_rpcs!(@method $service, $name $(as $wire_method)?, $request, $response);
            )*
        )*
    };
    (@method $service:ident, $name:ident, $request:ident, $response:ident) => {
        typed_hub_rpcs!(@method $service, $name as $name, $request, $response);
    };
    (@method $service:ident, $name:ident as $wire_method:ident, $request:ident, $response:ident) => {
        #[doc = concat!("Selects the typed `", stringify!($name), "` Hub operation.")]
        #[derive(Debug, Clone, Copy)]
        pub struct $name;

        impl super::sealed::Sealed for $name {
            fn method() -> &'static str {
                concat!("aos.hub.v1.", stringify!($service), "/", stringify!($wire_method))
            }
        }

        impl super::HubRpc for $name {
            type Request = aos_hub_api::$request;
            type Response = aos_hub_api::$response;
        }
    };
}

/// Closed typed selectors for normalized Hub Connect operations.
pub mod hub_rpc {
    typed_hub_rpcs! {
        service DirectUploadService {
            DirectUploadGetCapabilities as GetCapabilities: DirectGetCapabilities => DirectUploadCapabilities;
            DirectUploadBeginBatch as BeginBatch: DirectBeginBatch => DirectUploadResponse;
            DirectUploadStatusBatch as StatusBatch: DirectStatusBatch => DirectUploadResponse;
            DirectUploadGrantPartsBatch as GrantPartsBatch: DirectGrantPartsBatch => DirectUploadResponse;
            DirectUploadReportPartsBatch as ReportPartsBatch: DirectReportPartsBatch => DirectUploadResponse;
            DirectUploadCompleteBatch as CompleteBatch: DirectCompleteBatch => DirectUploadResponse;
            DirectUploadAbort as Abort: DirectAbortBatch => DirectUploadResponse;
        }

        service PublishService {
            UpsertStagedRelease: UpsertStagedReleaseRequest => StagedRelease;
            GetStagedRelease: GetStagedReleaseRequest => StagedRelease;
            ListStagedReleases: ListStagedReleasesRequest => ListStagedReleasesResponse;
            FinalizeStagedRelease: FinalizeStagedReleaseRequest => StagedRelease;
            DiscardStagedRelease: DiscardStagedReleaseRequest => StagedRelease;
            BeginRegistryPublication: BeginRegistryPublicationRequest => RegistryPublication;
            BeginRegistryPublicationManifest: BeginRegistryPublicationManifestRequest => RegistryPublicationManifestSession;
            AppendRegistryPublicationManifest: AppendRegistryPublicationManifestRequest => RegistryPublicationManifestSession;
            SealRegistryPublicationManifest: SealRegistryPublicationManifestRequest => RegistryPublication;
            BeginDeltaRegistryPublication: BeginDeltaRegistryPublicationRequest => BeginDeltaRegistryPublicationResponse;
            BeginRegistryPublicationMultipartUpload: BeginRegistryPublicationMultipartUploadRequest => BeginRegistryPublicationMultipartUploadResponse;
            AbortRegistryPublicationMultipartUpload: AbortRegistryPublicationMultipartUploadRequest => RegistryPublicationMultipartUploadResponse;
            ListRegistryPublications: ListRegistryPublicationsRequest => ListRegistryPublicationsResponse;
            GetRegistryPublication: GetRegistryPublicationRequest => RegistryPublication;
            CommitRegistryPublication: CommitRegistryPublicationRequest => RegistryPublication;
            AbortRegistryPublication: AbortRegistryPublicationRequest => RegistryPublication;
            BeginReleasePublication: BeginReleasePublicationRequest => ReleasePublicationState;
            CommitReleasePublication: CommitReleasePublicationRequest => ReleaseReceipt;
            RecordReleaseQualification: RecordReleaseQualificationRequest => ReleaseQualificationState;
            PromoteReleasePublication: PromoteReleasePublicationRequest => ReleaseReceipt;
            GetReleaseReceipt: GetReleaseReceiptRequest => ReleaseReceipt;
            PublishReleaseTimestamp: PublishReleaseTimestampRequest => ReleaseTimestampState;
            AdvanceReleaseChannel: AdvanceReleaseChannelRequest => ReleaseReceipt;
        }

        service DeliveryService {
            PlanDeliveryDestination: PlanDeliveryDestinationRequest => TopologyPlanResponse;
            ApplyDeliveryDestination: ApplyDeliveryDestinationRequest => DeliveryWorkflowResponse;
            GetDeliveryWorkflow: GetDeliveryWorkflowRequest => DeliveryWorkflowResponse;
            ListDeliveryWorkflows: ListDeliveryWorkflowsRequest => ListDeliveryWorkflowsResponse;
            ResumeDeliveryDestination: ResumeDeliveryDestinationRequest => DeliveryWorkflowResponse;
            PlanActivateDeliveryDestination: PlanActivateDeliveryDestinationRequest => TopologyPlanResponse;
            ActivateDeliveryDestination: ApplyDeliveryDestinationRequest => DeliveryWorkflowResponse;
            ListEndpoints: ListTopologyResourcesRequest => ListEndpointsResponse;
            GetEndpoint: GetTopologyResourceRequest => EndpointResponse;
            PlanCreateEndpoint: PlanEndpointMutationRequest => TopologyPlanResponse;
            CreateEndpoint: ApplyEndpointMutationRequest => EndpointResponse;
            ListEndpointGenerations: ListEndpointGenerationsRequest => ListEndpointGenerationsResponse;
            GetEndpointGeneration: GetEndpointGenerationRequest => EndpointGenerationResponse;
            PlanStageEndpointGeneration: PlanStageEndpointGenerationRequest => TopologyPlanResponse;
            StageEndpointGeneration: ApplyEndpointGenerationRequest => EndpointGenerationResponse;
            PlanActivateEndpointGeneration: PlanActivateEndpointGenerationRequest => TopologyPlanResponse;
            ActivateEndpointGeneration: ApplyEndpointGenerationRequest => EndpointResponse;
            PlanGrantEndpointScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            GrantEndpointScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PlanRevokeEndpointScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            RevokeEndpointScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PlanDeleteEndpoint: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteEndpoint: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            ListGateways: ListGatewaysRequest => ListGatewaysResponse;
            GetGateway: GetTopologyResourceRequest => GatewayResponse;
            PlanCreateGateway: PlanGatewayMutationRequest => TopologyPlanResponse;
            CreateGateway: ApplyGatewayMutationRequest => GatewayResponse;
            PlanUpdateGateway: PlanGatewayMutationRequest => TopologyPlanResponse;
            UpdateGateway: ApplyGatewayMutationRequest => GatewayResponse;
            PlanGrantGatewayScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            GrantGatewayScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PlanRevokeGatewayScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            RevokeGatewayScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PreviewGatewayRoutes: GetTopologyResourceRequest => GatewayRoutePreviewResponse;
            PlanEnableGateway: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            EnableGateway: ApplyDeleteTopologyResourceRequest => GatewayResponse;
            PlanDisableGateway: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DisableGateway: ApplyDeleteTopologyResourceRequest => GatewayResponse;
            PlanDeleteGateway: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteGateway: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
        }

        service OrganizationService {
            PlanUpdateOrganization: PlanUpdateOrganizationRequest => TopologyPlanResponse;
            UpdateOrganization: ApplyOrganizationMutationRequest => OrganizationResponse;
            ListOrganizations: ListOrganizationsRequest => ListOrganizationsResponse;
            GetOrganization: GetOrganizationRequest => OrganizationResponse;
            PlanCreateOrganization: PlanCreateOrganizationRequest => TopologyPlanResponse;
            CreateOrganization: ApplyOrganizationMutationRequest => OrganizationResponse;
            PlanDeleteOrganization: PlanDeleteOrganizationRequest => TopologyPlanResponse;
            DeleteOrganization: ApplyOrganizationMutationRequest => DeleteTopologyResourceResponse;
        }

        service BindingService {
            ListBindings: ListBindingsRequest => ListBindingsResponse;
            GetBinding: GetBindingRequest => GetBindingResponse;
            PlanCreateBinding: PlanBindingMutationRequest => TopologyPlanResponse;
            CreateBinding: ApplyBindingMutationRequest => BindingResponse;
            PlanSetBindingCredential: PlanBindingCredentialRequest => TopologyPlanResponse;
            SetBindingCredential: ApplyBindingCredentialRequest => BindingCredentialResponse;
            PlanRotateBindingCredential: PlanBindingCredentialRequest => TopologyPlanResponse;
            RotateBindingCredential: ApplyBindingCredentialRequest => BindingCredentialResponse;
            PlanValidateBindingCredential: PlanValidateBindingCredentialRequest => TopologyPlanResponse;
            ValidateBindingCredential: ApplyTopologyPlanRequest => OperationResponse;
            PlanGrantBindingScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            GrantBindingScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PlanRevokeBindingScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            RevokeBindingScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            ListBindingWriteRevisions: ListBindingWriteRevisionsRequest => ListBindingWriteRevisionsResponse;
            GetBindingWriteRevision: GetBindingWriteRevisionRequest => BindingWriteRevisionResponse;
            PlanDeleteBinding: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteBinding: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            GetInstanceTopologyDefaults: GetInstanceTopologyDefaultsRequest => TopologyDefaultsResponse;
            PlanSetInstanceTopologyDefaults: PlanSetTopologyDefaultsRequest => TopologyPlanResponse;
            SetInstanceTopologyDefaults: ApplySetTopologyDefaultsRequest => TopologyDefaultsResponse;
            GetOrganizationTopologyDefaults: GetOrganizationTopologyDefaultsRequest => TopologyDefaultsResponse;
            PlanSetOrganizationTopologyDefaults: PlanSetTopologyDefaultsRequest => TopologyPlanResponse;
            SetOrganizationTopologyDefaults: ApplySetTopologyDefaultsRequest => TopologyDefaultsResponse;
        }

        service BindingControllerService {
            ReportBindingWriteRevision: ReportBindingWriteRevisionRequest => BindingWriteRevisionResponse;
        }

        service DomainService {
            ListDomains: ListDomainsRequest => ListDomainsResponse;
            GetDomain: GetTopologyResourceRequest => DomainResponse;
            PlanCreateDomain: PlanDomainMutationRequest => TopologyPlanResponse;
            CreateDomain: ApplyDomainMutationRequest => DomainResponse;
            PlanConfigureDomainDns: PlanDomainDnsRequest => TopologyPlanResponse;
            ConfigureDomainDns: ApplyDomainConfigurationRequest => DomainResponse;
            PlanConfigureDomainCertificate: PlanDomainCertificateRequest => TopologyPlanResponse;
            ConfigureDomainCertificate: ApplyDomainConfigurationRequest => DomainResponse;
            PlanVerifyDomain: PlanVerifyDomainRequest => TopologyPlanResponse;
            VerifyDomain: ApplyTopologyPlanRequest => OperationResponse;
            PlanDeleteDomain: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteDomain: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
        }

        service NetworkPolicyService {
            ListNetworkPolicies: ListTopologyResourcesRequest => ListNetworkPoliciesResponse;
            GetNetworkPolicy: GetTopologyResourceRequest => NetworkPolicyResponse;
            PlanCreateNetworkPolicy: PlanNetworkPolicyMutationRequest => TopologyPlanResponse;
            CreateNetworkPolicy: ApplyNetworkPolicyMutationRequest => NetworkPolicyResponse;
            ListNetworkPolicyRevisions: ListNetworkPolicyRevisionsRequest => ListNetworkPolicyRevisionsResponse;
            GetNetworkPolicyRevision: GetNetworkPolicyRevisionRequest => NetworkPolicyRevisionResponse;
            PlanReviseNetworkPolicy: PlanNetworkPolicyRevisionRequest => TopologyPlanResponse;
            ReviseNetworkPolicy: ApplyNetworkPolicyRevisionRequest => NetworkPolicyRevisionResponse;
            PlanActivateNetworkPolicyRevision: PlanNetworkPolicyLifecycleRequest => TopologyPlanResponse;
            ActivateNetworkPolicyRevision: ApplyNetworkPolicyLifecycleRequest => NetworkPolicyRevisionResponse;
            PlanRetireNetworkPolicyRevision: PlanNetworkPolicyLifecycleRequest => TopologyPlanResponse;
            RetireNetworkPolicyRevision: ApplyNetworkPolicyLifecycleRequest => NetworkPolicyRevisionResponse;
            PlanGrantNetworkPolicyScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            GrantNetworkPolicyScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PlanRevokeNetworkPolicyScope: PlanConsumerScopeGrantRequest => TopologyPlanResponse;
            RevokeNetworkPolicyScope: ApplyConsumerScopeGrantRequest => ConsumerScopeGrantResponse;
            PlanDeleteNetworkPolicy: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteNetworkPolicy: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
        }

        service NetworkPolicyControllerService {
            CompleteNetworkPolicyRevisionProbe: CompleteNetworkPolicyRevisionProbeRequest => NetworkPolicyRevisionResponse;
            ReportNetworkPolicyRevision: ReportNetworkPolicyRevisionRequest => NetworkPolicyRevisionResponse;
        }

        service DeliveryControllerService {
            CompleteEndpointProbe: CompleteEndpointProbeRequest => EndpointResponse;
            ReportEndpoint: ReportEndpointRequest => EndpointResponse;
            ReportGateway: ReportGatewayRequest => GatewayResponse;
        }

        service RouteService {
            ListRoutes: ListRoutesRequest => ListRoutesResponse;
            GetRoute: GetTopologyResourceRequest => RouteResponse;
            PlanCreateRoute: PlanRouteMutationRequest => TopologyPlanResponse;
            CreateRoute: ApplyRouteMutationRequest => RouteResponse;
            PlanUpdateRoute: PlanRouteMutationRequest => TopologyPlanResponse;
            UpdateRoute: ApplyRouteMutationRequest => RouteResponse;
            PlanReplaceRoute: PlanReplaceRouteRequest => TopologyPlanResponse;
            ReplaceRoute: ApplyRouteMutationRequest => RouteResponse;
            PlanEnableRoute: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            EnableRoute: ApplyDeleteTopologyResourceRequest => RouteResponse;
            PlanDisableRoute: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DisableRoute: ApplyDeleteTopologyResourceRequest => RouteResponse;
            PlanDeleteRoute: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteRoute: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            PlanSetRouteAdvertisement: PlanRouteAdvertisementRequest => TopologyPlanResponse;
            SetRouteAdvertisement: ApplyRouteAdvertisementRequest => RouteAdvertisementResponse;
            ExplainRoute: ExplainRouteRequest => ExplainRouteResponse;
        }

        service RouteControllerService {
            CompleteRouteProbe: CompleteRouteProbeRequest => OperationResponse;
        }

        service TopologyService {
            GetSurfaceTopology: GetSurfaceTopologyRequest => GetSurfaceTopologyResponse;
            ExplainSurfaceRequest: ExplainSurfaceRequestRequest => ExplainSurfaceRequestResponse;
            PlanCreatePlacement: PlanCreatePlacementRequest => TopologyPlanResponse;
            CreatePlacement: ApplyTopologyPlanRequest => PlacementResponse;
            PlanUpdatePlacement: PlanUpdatePlacementRequest => TopologyPlanResponse;
            UpdatePlacement: ApplyTopologyPlanRequest => PlacementResponse;
            PlanCancelPlacementPromotion: SurfaceMutationRequest => TopologyPlanResponse;
            CancelPlacementPromotion: ApplyTopologyPlanRequest => GetWriteAuthorityResponse;
            PlanPromotePlacement: PlacementMutationRequest => TopologyPlanResponse;
            PromotePlacement: ApplyTopologyPlanRequest => GetWriteAuthorityResponse;
            PlanDrainPlacement: PlacementMutationRequest => TopologyPlanResponse;
            DrainPlacement: ApplyTopologyPlanRequest => OperationResponse;
            PlanCancelPlacementDrain: PlacementMutationRequest => TopologyPlanResponse;
            CancelPlacementDrain: ApplyTopologyPlanRequest => PlacementResponse;
            PlanDeletePlacement: PlacementMutationRequest => TopologyPlanResponse;
            DeletePlacement: ApplyTopologyPlanRequest => DeleteTopologyResourceResponse;
            PlanScanPlacement: PlanScanPlacementRequest => TopologyPlanResponse;
            ScanPlacement: ApplyTopologyPlanRequest => OperationResponse;
            PlanReplicatePlacement: PlanReplicatePlacementRequest => TopologyPlanResponse;
            ReplicatePlacement: ApplyTopologyPlanRequest => OperationResponse;
            PlanRepairPlacement: PlanRepairPlacementRequest => TopologyPlanResponse;
            RepairPlacement: ApplyTopologyPlanRequest => OperationResponse;
            ListObjectPresence: ListObjectPresenceRequest => ListObjectPresenceResponse;
            ListPlacementPolicies: SurfaceListRequest => ListPlacementPoliciesResponse;
            GetPlacementPolicy: GetPlacementPolicyRequest => PlacementPolicyResponse;
            ListPlacementPolicyRevisions: ListPlacementPolicyRevisionsRequest => ListPlacementPolicyRevisionsResponse;
            GetPlacementPolicyRevision: GetPlacementPolicyRevisionRequest => PlacementPolicyRevisionResponse;
            PlanCreatePlacementPolicy: PlanPlacementPolicyMutationRequest => TopologyPlanResponse;
            CreatePlacementPolicy: ApplyTopologyPlanRequest => PlacementPolicyResponse;
            PlanRevisePlacementPolicy: PlanPlacementPolicyMutationRequest => TopologyPlanResponse;
            RevisePlacementPolicy: ApplyTopologyPlanRequest => PlacementPolicyRevisionResponse;
            TestPlacementPolicyRevision: TestPlacementPolicyRevisionRequest => TestPlacementPolicyRevisionResponse;
            ListPlacementEquivalences: SurfaceListRequest => ListPlacementEquivalencesResponse;
            PlanConfirmPlacementEquivalence: PlanPlacementEquivalenceRequest => TopologyPlanResponse;
            ConfirmPlacementEquivalence: ApplyTopologyPlanRequest => PlacementEquivalenceResponse;
            PlanDeletePlacementEquivalence: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeletePlacementEquivalence: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            ListPlacements: ListPlacementsRequest => ListPlacementsResponse;
            GetPlacement: GetPlacementRequest => GetPlacementResponse;
            GetWriteAuthority: GetWriteAuthorityRequest => GetWriteAuthorityResponse;
            PlanRemoveWriteAuthority: SurfaceMutationRequest => TopologyPlanResponse;
            RemoveWriteAuthority: ApplyTopologyPlanRequest => RemoveWriteAuthorityResponse;
        }

        service BinaryCacheService {
            ListBinaryCaches: ListBinaryCachesRequest => ListBinaryCachesResponse;
            GetBinaryCache: GetBinaryCacheRequest => BinaryCacheResponse;
            PlanCreateBinaryCache: PlanBinaryCacheMutationRequest => TopologyPlanResponse;
            CreateBinaryCache: ApplyBinaryCacheMutationRequest => BinaryCacheResponse;
            PlanUpdateBinaryCache: PlanBinaryCacheMutationRequest => TopologyPlanResponse;
            UpdateBinaryCache: ApplyBinaryCacheMutationRequest => BinaryCacheResponse;
            PlanDeleteBinaryCache: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteBinaryCache: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            GetCacheGcPolicy: GetCacheGcPolicyRequest => GetCacheGcPolicyResponse;
            PlanSetCacheGcPolicy: PlanSetCacheGcPolicyRequest => TopologyPlanResponse;
            SetCacheGcPolicy: ApplyCachePlanRequest => GetCacheGcPolicyResponse;
            PlanRunCacheGc: PlanRunCacheGcRequest => TopologyPlanResponse;
            RunCacheGc: ApplyCachePlanRequest => OperationResponse;
            PlanAcknowledgeCacheGcFirstSweep: PlanAcknowledgeCacheGcFirstSweepRequest => TopologyPlanResponse;
            AcknowledgeCacheGcFirstSweep: ApplyCachePlanRequest => CacheGcGenerationResponse;
            GetCacheGcPlan: GetCacheGcPlanRequest => CacheGcPlanResponse;
            GetCacheGcRun: GetCacheOperationRequest => CacheGcRunResponse;
            ListCacheGcRuns: ListCacheGcRunsRequest => ListCacheGcRunsResponse;
            GetCacheGcDeletionJob: GetCacheGcDeletionJobRequest => CacheGcDeletionJobResponse;
            ListCacheGcDeletionJobs: ListCacheGcDeletionJobsRequest => ListCacheGcDeletionJobsResponse;
            PlanRetryCacheGcDeletionJob: PlanRetryCacheGcDeletionJobRequest => TopologyPlanResponse;
            RetryCacheGcDeletionJob: ApplyTopologyPlanRequest => OperationResponse;
            PlanAbandonCacheGcDeletionJob: PlanAbandonCacheGcDeletionJobRequest => TopologyPlanResponse;
            AbandonCacheGcDeletionJob: ApplyCachePlanRequest => CacheGcDeletionJobResponse;
            ListRootReasons: ListRootReasonsRequest => ListRootReasonsResponse;
            PlanCreateManualRetentionRoot: PlanManualRetentionRootRequest => TopologyPlanResponse;
            CreateManualRetentionRoot: ApplyCachePlanRequest => RetentionRootResponse;
            PlanRenewRetentionLease: PlanRetentionLeaseRequest => TopologyPlanResponse;
            RenewRetentionLease: ApplyCachePlanRequest => RetentionLeaseResponse;
            PlanRevokeRetentionLease: PlanRevokeRetentionLeaseRequest => TopologyPlanResponse;
            RevokeRetentionLease: ApplyCachePlanRequest => RetentionLeaseResponse;
            PlanDeleteManualRetentionRoot: PlanDeleteManualRetentionRootRequest => TopologyPlanResponse;
            DeleteManualRetentionRoot: ApplyCachePlanRequest => DeleteTopologyResourceResponse;
            PlanRefreshAllRetention: PlanRefreshAllRetentionRequest => TopologyPlanResponse;
            RefreshAllRetention: ApplyTopologyPlanRequest => OperationResponse;
            PlanRunPlacementEviction: PlanRunPlacementEvictionRequest => TopologyPlanResponse;
            RunPlacementEviction: ApplyTopologyPlanRequest => OperationResponse;
            SearchCache: SearchCacheRequest => SearchCacheResponse;
            GetCacheObject: GetCacheObjectRequest => GetCacheObjectResponse;
            GetRetentionRoot: GetRetentionRootRequest => RetentionRootResponse;
            ListRetentionRoots: ListRetentionRootsRequest => ListRetentionRootsResponse;
            CacheClosure: CacheClosureRequest => CacheClosureResponse;
            CreateCacheObjectUploads: CreateCacheObjectUploadsRequest => CreateCacheObjectUploadsResponse;
            BeginCacheMultipartUpload: BeginCacheMultipartUploadRequest => BeginCacheMultipartUploadResponse;
            CompleteCacheMultipartUpload: CompleteCacheMultipartUploadRequest => CacheMultipartUploadResponse;
            AbortCacheMultipartUpload: AbortCacheMultipartUploadRequest => CacheMultipartUploadResponse;
        }

        service CacheIntegrationService {
            ListRegistryCacheIntegrations: ListRegistryCacheIntegrationsRequest => ListCacheIntegrationsResponse;
            ListCacheRegistryIntegrations: ListCacheRegistryIntegrationsRequest => ListCacheIntegrationsResponse;
            GetCacheRegistryIntegration: GetCacheRegistryIntegrationRequest => CacheIntegrationResponse;
            PreviewCacheIntegration: PreviewCacheIntegrationRequest => PreviewCacheIntegrationResponse;
            GetConsumerCacheStack: GetConsumerCacheStackRequest => ConsumerCacheStackResponse;
            ValidateConsumerCacheStack: GetConsumerCacheStackRequest => ConsumerCacheStackValidationResponse;
            PlanCreateConsumerCacheChangeset: PlanCreateConsumerCacheChangesetRequest => TopologyPlanResponse;
            CreateConsumerCacheChangeset: ApplyTopologyPlanRequest => ConsumerCacheChangesetResponse;
            ListRetentionSubscriptions: ListRetentionSubscriptionsRequest => ListRetentionSubscriptionsResponse;
            PlanSetRetentionSubscription: PlanRetentionSubscriptionRequest => TopologyPlanResponse;
            SetRetentionSubscription: ApplyCachePlanRequest => RetentionSubscriptionResponse;
            PlanDeleteRetentionSubscription: PlanDeleteRetentionSubscriptionRequest => TopologyPlanResponse;
            DeleteRetentionSubscription: ApplyCachePlanRequest => DeleteTopologyResourceResponse;
            PlanRefreshRetentionSubscription: PlanRefreshRetentionSubscriptionRequest => TopologyPlanResponse;
            RefreshRetentionSubscription: ApplyTopologyPlanRequest => OperationResponse;
            ExplainRetention: ExplainRetentionRequest => ExplainRetentionResponse;
            ListPopulationTargets: ListPopulationTargetsRequest => ListPopulationTargetsResponse;
            PlanSetPopulationTarget: PlanPopulationTargetRequest => TopologyPlanResponse;
            SetPopulationTarget: ApplyCachePlanRequest => PopulationTargetResponse;
            PlanDeletePopulationTarget: PlanDeletePopulationTargetRequest => TopologyPlanResponse;
            DeletePopulationTarget: ApplyCachePlanRequest => DeleteTopologyResourceResponse;
            PlanRunPopulation: PlanRunPopulationRequest => TopologyPlanResponse;
            RunPopulation: ApplyTopologyPlanRequest => OperationResponse;
            GetCoverage: GetPopulationTargetRequest => CoverageResponse;
            PlanRunCoverageValidation: PlanCoverageOperationRequest => TopologyPlanResponse;
            RunCoverageValidation: ApplyTopologyPlanRequest => OperationResponse;
            PlanRunCoverageRepair: PlanCoverageOperationRequest => TopologyPlanResponse;
            RunCoverageRepair: ApplyTopologyPlanRequest => OperationResponse;
            GetRetentionSubscription: GetRetentionSubscriptionRequest => RetentionSubscriptionResponse;
            GetPopulationTarget: GetPopulationTargetRequest => PopulationTargetResponse;
        }

        service OperationService {
            GetOperation: GetOperationRequest => OperationDetailResponse;
            ListOperations: ListOperationsRequest => ListOperationsResponse;
            WatchOperation: WatchOperationRequest => WatchOperationResponse;
            CancelOperation: MutateOperationRequest => OperationDetailResponse;
            RetryOperation: MutateOperationRequest => OperationDetailResponse;
        }

        service RegistryMirrorService {
            GetRegistryMirror: GetRegistryMirrorRequest => RegistryMirrorResponse;
            PlanSetRegistryMirror: PlanRegistryMirrorMutationRequest => TopologyPlanResponse;
            SetRegistryMirror: ApplyTopologyPlanRequest => RegistryMirrorResponse;
            PlanDeleteRegistryMirror: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteRegistryMirror: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            PlanSyncRegistryMirror: PlanSyncRegistryMirrorRequest => TopologyPlanResponse;
            SyncRegistryMirror: ApplyTopologyPlanRequest => OperationResponse;
        }

        service RegistryService {
            ListRegistries: ListRegistriesRequest => ListRegistriesResponse;
            GetRegistry: GetRegistryRequest => GetRegistryResponse;
            GetRegistryIndexStatus: GetRegistryIndexStatusRequest => GetRegistryIndexStatusResponse;
            ListReleases: ListReleasesRequest => ListReleasesResponse;
            PlanCreateRegistry: PlanCreateRegistryRequest => TopologyPlanResponse;
            CreateRegistry: ApplyRegistryMutationRequest => RegistryResponse;
            GetRegistryMetadata: GetRegistryRequest => RegistryMetadataResponse;
            PlanUpdateRegistryMetadata: PlanUpdateRegistryMetadataRequest => TopologyPlanResponse;
            UpdateRegistryMetadata: ApplyRegistryMutationRequest => RegistryMetadataChangeResponse;
            PlanUpdateRegistry: PlanUpdateRegistryRequest => TopologyPlanResponse;
            UpdateRegistry: ApplyRegistryMutationRequest => RegistryResponse;
            PlanDeleteRegistry: PlanDeleteTopologyResourceRequest => RegistryDeletePlanResponse;
            DeleteRegistry: ApplyDeleteTopologyResourceRequest => OperationResponse;
        }

        service SigningKeyService {
            ListSigningKeys: ListSigningKeysRequest => ListSigningKeysResponse;
            GetSigningKey: GetSigningKeyRequest => SigningKeyResponse;
            GetSigningKeyUsage: GetSigningKeyUsageRequest => SigningKeyUsageResponse;
            PlanEnrollSigningKey: PlanSigningKeyMutationRequest => TopologyPlanResponse;
            EnrollSigningKey: ApplyTopologyPlanRequest => SigningKeyResponse;
            PlanRotateSigningKey: PlanSigningKeyMutationRequest => TopologyPlanResponse;
            RotateSigningKey: ApplyTopologyPlanRequest => SigningKeyResponse;
            PlanRetireSigningKey: PlanRetireSigningKeyRequest => TopologyPlanResponse;
            RetireSigningKey: ApplyTopologyPlanRequest => SigningKeyResponse;
            PlanSetSigningKeyUsage: PlanSigningKeyUsageRequest => TopologyPlanResponse;
            SetSigningKeyUsage: ApplyTopologyPlanRequest => SigningKeyUsageResponse;
        }

        service ProjectService {
            ListProjects: ListProjectsRequest => ListProjectsResponse;
            GetProject: GetProjectRequest => ProjectResponse;
            PlanCreateProject: PlanCreateProjectRequest => TopologyPlanResponse;
            CreateProject: ApplyProjectMutationRequest => ProjectResponse;
            PlanDeleteProject: PlanDeleteProjectRequest => TopologyPlanResponse;
            DeleteProject: ApplyProjectMutationRequest => DeleteTopologyResourceResponse;
        }

        service TopologyControllerService {
            ReportWriteAuthority: ReportWriteAuthorityRequest => WriteAuthorityObservationResponse;
        }

        service AuditService {
            ListAudit: ListAuditRequest => ListAuditResponse;
        }

        service InstanceService {
            GetInstanceSettings: GetInstanceSettingsRequest => GetInstanceSettingsResponse;
            PlanSetInstanceSettings: PlanSetInstanceSettingsRequest => TopologyPlanResponse;
            SetInstanceSettings: ApplyTopologyPlanRequest => GetInstanceSettingsResponse;
            TriggerInstanceMaintenance: TriggerInstanceMaintenanceRequest => InstanceMaintenanceTriggerResponse;
            ListInstanceOciRoutes: ListInstanceOciRoutesRequest => ListInstanceOciRoutesResponse;
            GetInstanceOciRoute: GetTopologyResourceRequest => InstanceOciRouteResponse;
            PlanCreateInstanceOciRoute: PlanInstanceOciRouteMutationRequest => TopologyPlanResponse;
            CreateInstanceOciRoute: ApplyTopologyPlanRequest => InstanceOciRouteResponse;
            PlanUpdateInstanceOciRoute: PlanInstanceOciRouteMutationRequest => TopologyPlanResponse;
            UpdateInstanceOciRoute: ApplyTopologyPlanRequest => InstanceOciRouteResponse;
            PlanDeleteInstanceOciRoute: PlanDeleteTopologyResourceRequest => TopologyPlanResponse;
            DeleteInstanceOciRoute: ApplyDeleteTopologyResourceRequest => DeleteTopologyResourceResponse;
            PlanConvertRouteToInstanceOciRoute: PlanConvertRouteToInstanceOciRouteRequest => TopologyPlanResponse;
            ConvertRouteToInstanceOciRoute: ApplyTopologyPlanRequest => InstanceOciRouteResponse;
        }

        service RegistryConfigurationService {
            ListChangesets: ListChangesetsRequest => ListChangesetsResponse;
            GetChangeset: GetChangesetRequest => GetChangesetResponse;
        }

        service PackageService {
            ListPackages: ListPackagesRequest => ListPackagesResponse;
            GetPackage: GetPackageRequest => GetPackageResponse;
        }

        service DocumentationService {
            GetPackageDocumentation: GetPackageDocumentationRequest => GetPackageDocumentationResponse;
            GetPackageAbilityReference: GetPackageAbilityReferenceRequest => GetPackageAbilityReferenceResponse;
            GetReleaseAbilityGraph: GetReleaseAbilityGraphRequest => GetReleaseAbilityGraphResponse;
            SearchPackageDocumentation: SearchPackageDocumentationRequest => SearchPackageDocumentationResponse;
            ListPackageOptions: ListPackageOptionsRequest => ListPackageOptionsResponse;
            GetPackageOption: GetPackageOptionRequest => GetPackageOptionResponse;
            ComparePackageDocumentation: ComparePackageDocumentationRequest => ComparePackageDocumentationResponse;
            GetDocumentationArtifact: GetDocumentationArtifactRequest => GetPackageDocumentationResponse;
            GetPackageDocumentationSchema: GetPackageDocumentationSchemaRequest => GetPackageDocumentationSchemaResponse;
        }

        service AbilityDeploymentService {
            PlanConfigureAbilityDeploymentReporter as PlanConfigureReporter: PlanConfigureAbilityDeploymentReporterRequest => TopologyPlanResponse;
            ConfigureAbilityDeploymentReporter as ConfigureReporter: ApplyTopologyPlanRequest => AbilityDeploymentReporter;
            ReportPackageAbilityDeployment as ReportPackageOverlay: ReportPackageAbilityDeploymentRequest => PackageAbilityDeploymentResponse;
            GetPackageAbilityDeployment as GetPackageOverlay: GetPackageAbilityDeploymentRequest => PackageAbilityDeploymentResponse;
        }

        service ChannelService {
            ListChannels: ListChannelsRequest => ListChannelsResponse;
            GetChannel: GetChannelRequest => GetChannelResponse;
        }

        service ImageService {
            ListImages: ListImagesRequest => ListImagesResponse;
            GetImage: GetImageRequest => GetImageResponse;
            ResolveImage: ResolveImageRequest => GetImageResponse;
        }

        service GitService {
            GitLog: GitLogRequest => GitLogResponse;
            GitDiff: GitDiffRequest => GitDiffResponse;
            ListChangeRequests: ListChangeRequestsRequest => ListChangeRequestsResponse;
        }

        service WebhookService {
            ListWebhooks: ListWebhooksRequest => ListWebhooksResponse;
            PlanCreateWebhook: PlanCreateWebhookRequest => TopologyPlanResponse;
            CreateWebhook: ApplyWebhookMutationRequest => CreateWebhookResponse;
            PlanDeleteWebhook: PlanDeleteWebhookRequest => TopologyPlanResponse;
            DeleteWebhook: ApplyWebhookMutationRequest => DeleteTopologyResourceResponse;
        }

        service IdentityService {
            WhoAmI: WhoAmIRequest => WhoAmIResponse;
            ListServiceAccounts: ListServiceAccountsRequest => ListServiceAccountsResponse;
            GetServiceAccount: GetServiceAccountRequest => ServiceAccountResponse;
            PlanCreateServiceAccount: PlanCreateServiceAccountRequest => TopologyPlanResponse;
            CreateServiceAccount: ApplyTopologyPlanRequest => ServiceAccountResponse;
            PlanUpdateServiceAccount: PlanUpdateServiceAccountRequest => TopologyPlanResponse;
            UpdateServiceAccount: ApplyTopologyPlanRequest => ServiceAccountResponse;
            PlanDeleteServiceAccount: PlanDeleteServiceAccountRequest => TopologyPlanResponse;
            DeleteServiceAccount: ApplyTopologyPlanRequest => DeleteTopologyResourceResponse;
            ListMemberships: ListMembershipsRequest => ListMembershipsResponse;
            GetMembership: GetMembershipRequest => MembershipResponse;
            PlanSetMembership: PlanSetMembershipRequest => TopologyPlanResponse;
            SetMembership: ApplyTopologyPlanRequest => MembershipResponse;
            ListInvitations: ListInvitationsRequest => ListInvitationsResponse;
            GetInvitation: GetInvitationRequest => InvitationResponse;
            PlanCreateInvitation: PlanCreateInvitationRequest => TopologyPlanResponse;
            CreateInvitation: ApplyTopologyPlanRequest => InvitationResponse;
            PlanCancelInvitation: PlanCancelInvitationRequest => TopologyPlanResponse;
            CancelInvitation: ApplyTopologyPlanRequest => InvitationResponse;
            AcceptInvitation: AcceptInvitationRequest => AcceptInvitationResponse;
            GetIdentityProvider: GetIdentityProviderRequest => IdentityProviderResponse;
            PlanSetIdentityProvider: PlanSetIdentityProviderRequest => TopologyPlanResponse;
            SetIdentityProvider: ApplyTopologyPlanRequest => IdentityProviderResponse;
            PlanRemoveIdentityProvider: PlanRemoveIdentityProviderRequest => TopologyPlanResponse;
            RemoveIdentityProvider: ApplyTopologyPlanRequest => DeleteTopologyResourceResponse;
            ListOrganizationDomains: ListOrganizationDomainsRequest => ListOrganizationDomainsResponse;
            GetOrganizationDomain: GetOrganizationDomainRequest => OrganizationDomainResponse;
            PlanClaimOrganizationDomain: PlanClaimOrganizationDomainRequest => TopologyPlanResponse;
            ClaimOrganizationDomain: ApplyTopologyPlanRequest => OrganizationDomainResponse;
            PlanVerifyOrganizationDomain: PlanVerifyOrganizationDomainRequest => TopologyPlanResponse;
            VerifyOrganizationDomain: ApplyTopologyPlanRequest => OrganizationDomainResponse;
            PlanReleaseOrganizationDomain: PlanReleaseOrganizationDomainRequest => TopologyPlanResponse;
            ReleaseOrganizationDomain: ApplyTopologyPlanRequest => DeleteTopologyResourceResponse;
            PlanIssueAccessToken: PlanIssueAccessTokenRequest => TopologyPlanResponse;
            IssueAccessToken: ApplyTopologyPlanRequest => AccessTokenResponse;
            PlanRetireAccessToken: PlanRetireAccessTokenRequest => TopologyPlanResponse;
            RetireAccessToken: ApplyTopologyPlanRequest => AccessTokenRetirementResponse;
            ListAccessTokens: ListAccessTokensRequest => ListAccessTokensResponse;
        }

        service BinaryCacheUploadControllerService {
            ReportCacheUpload: ReportCacheUploadRequest => CacheUploadObservationResponse;
            ReportCacheNarinfos: ReportCacheNarinfosRequest => CacheNarinfoRegistrationResponse;
        }

        service StorageAuthorityService {
            GetStorageAuthority as GetAuthority: GetStorageAuthorityRequest => StorageAuthorityProjection;
            PlanStorageAuthorityDecision: PlanStorageAuthorityDecisionRequest => TopologyPlanResponse;
            StorageAuthorityDecision: ApplyStorageAuthorityDecisionRequest => StorageAuthorityDecisionResponse;
        }

        service ContainerService {
            ListContainerRepositories: ListContainerRepositoriesRequest => ListContainerRepositoriesResponse;
            GetContainerRepository: GetContainerRepositoryRequest => ContainerRepositoryResponse;
            PlanCreateContainerRepository: PlanCreateContainerRepositoryRequest => TopologyPlanResponse;
            CreateContainerRepository: ApplyContainerMutationRequest => ContainerRepositoryResponse;
            PlanUpdateContainerRepository: PlanUpdateContainerRepositoryRequest => TopologyPlanResponse;
            UpdateContainerRepository: ApplyContainerMutationRequest => ContainerRepositoryResponse;
            PlanDeleteContainerRepository: PlanDeleteContainerRepositoryRequest => TopologyPlanResponse;
            DeleteContainerRepository: ApplyContainerMutationRequest => ContainerDeletionResponse;
            ListContainerTags: ListContainerTagsRequest => ListContainerTagsResponse;
            GetContainerTag: GetContainerTagRequest => ContainerTagResponse;
            ResolveContainerTag: ResolveContainerTagRequest => ContainerTagResolutionResponse;
            ListContainerTagHistory: ListContainerTagHistoryRequest => ListContainerTagHistoryResponse;
            PlanSetContainerTag: PlanSetContainerTagRequest => TopologyPlanResponse;
            SetContainerTag: ApplyContainerMutationRequest => ContainerTagResponse;
            PlanUnsetContainerTag: PlanUnsetContainerTagRequest => TopologyPlanResponse;
            UnsetContainerTag: ApplyContainerMutationRequest => ContainerDeletionResponse;
            GetContainerManifest: GetContainerManifestRequest => ContainerManifestResponse;
            ListContainerPlatforms: ListContainerPlatformsRequest => ListContainerPlatformsResponse;
            GetContainerPlatform: GetContainerPlatformRequest => ContainerPlatformResponse;
            ListContainerLayers: ListContainerLayersRequest => ListContainerLayersResponse;
            GetContainerLayer: GetContainerLayerRequest => ContainerLayerResponse;
            ListContainerReferrers: ListContainerReferrersRequest => ListContainerReferrersResponse;
            ListContainerPublications: ListContainerPublicationsRequest => ListContainerPublicationsResponse;
            GetContainerProvenance: GetContainerProvenanceRequest => ContainerProvenanceResponse;
            GetContainerRetentionPolicy: GetContainerRetentionPolicyRequest => ContainerRetentionPolicyResponse;
            PlanSetContainerRetentionPolicy: PlanSetContainerRetentionPolicyRequest => TopologyPlanResponse;
            SetContainerRetentionPolicy: ApplyContainerMutationRequest => ContainerRetentionPolicyResponse;
            GetContainerNamespace: GetContainerNamespaceRequest => ContainerNamespaceResponse;
            PlanSetContainerNamespace: PlanSetContainerNamespaceRequest => TopologyPlanResponse;
            SetContainerNamespace: ApplyTopologyPlanRequest => ContainerNamespaceResponse;
            PlanRunContainerGc: PlanRunContainerGcRequest => ContainerGcPlanResponse;
            RunContainerGc: ApplyContainerMutationRequest => OperationResponse;
            CancelContainerGcRun: CancelContainerGcRunRequest => ContainerGcRunResponse;
            GetContainerGcRun: GetContainerGcRunRequest => ContainerGcRunResponse;
            ListContainerGcRuns: ListContainerGcRunsRequest => ListContainerGcRunsResponse;
            ListContainerGcCandidates: ListContainerGcCandidatesRequest => ListContainerGcCandidatesResponse;
            ListContainerGcBlockers: ListContainerGcBlockersRequest => ListContainerGcBlockersResponse;
            ListContainerGcPlacementActions: ListContainerGcPlacementActionsRequest => ListContainerGcPlacementActionsResponse;
            RequeueContainerGcPlacementAction: RequeueContainerGcPlacementActionRequest => ContainerGcPlacementActionResponse;
            ListContainerUntrackedInventory: ListContainerUntrackedInventoryRequest => ListContainerUntrackedInventoryResponse;
            PlanRepairContainerUntrackedObject: PlanRepairContainerUntrackedObjectRequest => TopologyPlanResponse;
            RepairContainerUntrackedObject: RepairContainerUntrackedObjectRequest => OperationResponse;
            GetContainerUntrackedRepair: GetContainerUntrackedRepairRequest => ContainerUntrackedRepairResponse;
            PlanContainerRegistryPurgeFence: PlanContainerRegistryPurgeFenceRequest => TopologyPlanResponse;
            ApplyContainerRegistryPurgeFence: ApplyContainerRegistryPurgeFenceRequest => ContainerRegistryPurgeFenceResponse;
            GetContainerRegistryPurgeFence: GetContainerRegistryPurgeFenceRequest => ContainerRegistryPurgeFenceResponse;
            BeginContainerPublication: BeginContainerPublicationRequest => ContainerPublication;
            GetContainerPublication: GetContainerPublicationRequest => ContainerPublication;
            CommitContainerPublication: CommitContainerPublicationRequest => ContainerPublication;
            AbortContainerPublication: AbortContainerPublicationRequest => ContainerPublication;
        }
    }
}

/// A typed registry or binary-cache surface accepted by Hub topology APIs.
///
/// The command-line spelling is `registry:<slug>` or `cache:<slug>`. Keeping
/// the kind explicit prevents a same-looking slug from being resolved against
/// the wrong resource namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubSurfaceRef {
    /// A registry addressed by its canonical slug.
    Registry(String),
    /// A managed binary cache addressed by its slug.
    Cache(String),
}

impl HubSurfaceRef {
    /// Converts the ergonomic reference into the public protobuf oneof.
    #[must_use]
    pub fn to_message(&self) -> SurfaceRef {
        let target = match self {
            Self::Registry(slug) => aos_hub_api::surface_ref::Target::RegistrySlug(slug.clone()),
            Self::Cache(slug) => aos_hub_api::surface_ref::Target::CacheSlug(slug.clone()),
        };
        SurfaceRef {
            target: Some(target),
        }
    }
}

impl fmt::Display for HubSurfaceRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registry(slug) => write!(formatter, "registry:{slug}"),
            Self::Cache(slug) => write!(formatter, "cache:{slug}"),
        }
    }
}

impl FromStr for HubSurfaceRef {
    type Err = anyhow::Error;

    /// Parses `registry:<slug>` or `cache:<slug>` into a typed surface.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown kind or an empty slug.
    fn from_str(value: &str) -> Result<Self> {
        let (kind, slug) = value.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("invalid surface '{value}': expected registry:<slug> or cache:<slug>")
        })?;
        if slug.is_empty() {
            anyhow::bail!("invalid surface '{value}': slug must not be empty");
        }
        match kind {
            "registry" => Ok(Self::Registry(slug.to_string())),
            "cache" => {
                let (org, name) = slug.split_once('/').ok_or_else(|| {
                    anyhow::anyhow!("invalid cache surface '{value}': expected cache:<org>/<cache>")
                })?;
                if org.is_empty() || name.is_empty() || name.contains('/') {
                    anyhow::bail!("invalid cache surface '{value}': expected cache:<org>/<cache>");
                }
                Ok(Self::Cache(slug.to_string()))
            }
            _ => {
                anyhow::bail!("invalid surface '{value}': expected registry:<slug> or cache:<slug>")
            }
        }
    }
}

impl HubClient {
    /// Calls one normalized storage or delivery topology method.
    ///
    /// Request and response types should be the generated
    /// [`aos_hub_api`] messages declared by the selected method. The closed
    /// [`HubRpc`] selector owns the Connect service path and its generated
    /// request/response pair, so callers cannot combine an operation with the
    /// wrong message types or reach a removed legacy descriptor accidentally.
    ///
    /// # Errors
    ///
    /// Returns an error if the Hub is unreachable, rejects the request, or
    /// returns a response that does not decode as the selected response type.
    pub async fn call_topology<M>(&self, _method: M, request: &M::Request) -> Result<M::Response>
    where
        M: HubRpc,
    {
        self.call(M::method(), request).await
    }

    /// Calls one normalized read method whose selected resource may be absent.
    ///
    /// Only the Hub's exact Connect `not_found` envelope becomes `None`.
    /// Authentication, authorization, transport, and decoding failures remain
    /// errors so an optional projection cannot hide a failed access check.
    ///
    /// # Errors
    ///
    /// Returns an error if the Hub is unreachable, rejects the request for a
    /// reason other than `not_found`, or returns a malformed response.
    pub async fn call_topology_optional<M>(
        &self,
        _method: M,
        request: &M::Request,
    ) -> Result<Option<M::Response>>
    where
        M: HubRpc,
    {
        self.call_optional(M::method(), request).await
    }

    /// Completes one publication multipart upload without a unary RPC deadline.
    ///
    /// Completion performs exact streaming read-after-write verification of the
    /// assembled object. Large release artifacts can legitimately take longer
    /// than the ordinary control-plane deadline, so this operation uses the
    /// same connect-only timeout as streaming uploads.
    ///
    /// # Errors
    ///
    /// Returns an error if the Hub is unreachable, rejects completion, or
    /// returns a response that cannot be decoded.
    pub async fn complete_registry_publication_multipart_upload(
        &self,
        request: &aos_hub_api::CompleteRegistryPublicationMultipartUploadRequest,
    ) -> Result<aos_hub_api::RegistryPublicationMultipartUploadResponse> {
        let method = "aos.hub.v1.PublishService/CompleteRegistryPublicationMultipartUpload";
        let url = format!("{}{method}", self.base);
        let mut request_builder = self
            .upload_http
            .post(&url)
            .header(CONNECT_PROTOCOL_VERSION_HEADER, CONNECT_PROTOCOL_VERSION)
            .json(request);
        if let Some(token) = &self.token {
            request_builder = request_builder.bearer_auth(token);
        }
        let response = request_builder
            .send()
            .await
            .with_context(|| format!("contacting the hub at {url}"))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .with_context(|| format!("reading the hub response from {url}"))?;
        if !status.is_success() {
            if let Ok(envelope) = serde_json::from_slice::<ConnectError>(&body) {
                anyhow::bail!("hub error [{}]: {}", envelope.code, envelope.message);
            }
            anyhow::bail!("hub request to {url} failed ({status})");
        }
        serde_json::from_slice(&body)
            .with_context(|| format!("decoding the hub response from {url}"))
    }

    /// Streams one declared publication object to its exact Hub upload URL.
    ///
    /// The URL must share the configured Hub origin and use the typed
    /// `PublishService/UploadObject` namespace. This prevents a malicious or
    /// corrupted response from redirecting the bearer credential elsewhere.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-Hub URL, unreadable input, transport failure,
    /// or a non-success response from the Hub.
    pub async fn upload_publication_object(
        &self,
        upload_url: &str,
        mut file: std::fs::File,
        label: &str,
    ) -> Result<()> {
        use std::io::{Seek as _, SeekFrom};

        let base = url::Url::parse(&self.base).context("parsing configured Hub URL")?;
        let target = url::Url::parse(upload_url).context("parsing publication upload URL")?;
        anyhow::ensure!(
            target.scheme() == base.scheme()
                && target.host_str() == base.host_str()
                && target.port_or_known_default() == base.port_or_known_default()
                && target.query().is_none()
                && target.fragment().is_none()
                && target
                    .path()
                    .starts_with("/aos.hub.v1.PublishService/UploadObject/"),
            "publication upload URL is outside the configured Hub origin"
        );
        file.seek(SeekFrom::Start(0))
            .with_context(|| format!("rewinding publication object {label}"))?;
        let file = tokio::fs::File::from_std(file);
        let size = file
            .metadata()
            .await
            .with_context(|| format!("reading publication object metadata {label}"))?
            .len();
        aos_hub_api::limits::validate_worker_proxy_object_bytes(label, size)
            .map_err(anyhow::Error::msg)?;
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(file));
        let mut request = self
            .upload_http
            .put(target.clone())
            // Complete-object URLs admit only bounded request bodies. A lost
            // response must release the caller's upload budget so its existing
            // idempotent transport retry can replay the declared bytes.
            .timeout(std::time::Duration::from_secs(
                PUBLICATION_UPLOAD_TIMEOUT_SECS,
            ))
            .header(reqwest::header::CONTENT_LENGTH, size)
            .body(body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("uploading publication object to {target}"))?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            return Err(anyhow::Error::new(PublicationUploadHttpError::new(
                "publication upload",
                &target,
                status,
                detail,
            )));
        }
        Ok(())
    }

    /// Uploads one bounded part to an admitted publication multipart URL.
    ///
    /// The URL is constrained to this client's Hub origin and exact typed
    /// publication-part namespace before the bearer credential is attached.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid URL, transport failure, Hub rejection,
    /// or malformed part response.
    pub async fn upload_publication_part(
        &self,
        part_upload_url: &str,
        upload_id: &str,
        part_number: u32,
        bytes: Vec<u8>,
    ) -> Result<aos_hub_api::RegistryPublicationMultipartPart> {
        anyhow::ensure!(part_number > 0, "multipart part numbers are 1-based");
        let base = url::Url::parse(&self.base).context("parsing configured Hub URL")?;
        let mut target =
            url::Url::parse(part_upload_url).context("parsing publication part upload URL")?;
        anyhow::ensure!(
            target.scheme() == base.scheme()
                && target.host_str() == base.host_str()
                && target.port_or_known_default() == base.port_or_known_default()
                && target.query().is_none()
                && target.fragment().is_none()
                && target.path() == format!("/aos.hub.v1.PublishService/UploadPart/{upload_id}"),
            "publication part upload URL is outside the configured Hub origin"
        );
        target
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("publication part upload URL cannot accept a part"))?
            .push(&part_number.to_string());
        let size = bytes.len();
        let mut request = self
            .upload_http
            .put(target.clone())
            .timeout(std::time::Duration::from_secs(
                PUBLICATION_UPLOAD_TIMEOUT_SECS,
            ))
            .header(reqwest::header::CONTENT_LENGTH, size)
            .body(bytes);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("uploading publication part to {target}"))?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            return Err(anyhow::Error::new(PublicationUploadHttpError::new(
                "publication part upload",
                &target,
                status,
                detail,
            )));
        }
        response
            .json()
            .await
            .context("decoding publication multipart part response")
    }

    /// Connects to a hub for **unauthenticated** public reads.
    ///
    /// No credential is attached, so calls see only public registries and
    /// their public data — exactly the anonymous browse surface. Use
    /// [`connect_with_token`](Self::connect_with_token) for authenticated
    /// access.
    ///
    /// # Errors
    ///
    /// Returns an error if `base_url` is not a valid `http://`/`https://` URL,
    /// or if the underlying HTTP client cannot be built.
    pub fn connect_anonymous(base_url: &str) -> Result<Self> {
        Self::build(base_url, None)
    }

    /// Connects to a hub with a hub access JWT attached as `Bearer`.
    ///
    /// The token is sent on every call; the hub authorizes each request against
    /// the token's scope and permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if `base_url` is not a valid `http://`/`https://` URL,
    /// or if the underlying HTTP client cannot be built.
    pub fn connect_with_token(base_url: &str, access_token: &str) -> Result<Self> {
        Self::build(base_url, Some(access_token))
    }

    /// Builds the client, optionally retaining a bearer token.
    fn build(base_url: &str, access_token: Option<&str>) -> Result<Self> {
        // Reuse the shared base-URL validation (http(s) scheme, parseable) so a
        // typo fails fast with the same message as the other clients.
        let base = validate_base_url(base_url)?;
        let http = aos_http::client::build_client(
            &aos_http::client::HttpClientConfig::default()
                .with_timeout(Some(std::time::Duration::from_secs(HUB_TIMEOUT_SECS))),
        )
        .context("building the hub HTTP client")?;
        let upload_http = aos_http::client::build_client(
            &aos_http::client::HttpClientConfig::default()
                .with_connect_timeout(std::time::Duration::from_secs(HUB_TIMEOUT_SECS))
                .with_read_timeout(None),
        )
        .context("building the hub upload HTTP client")?;
        Ok(Self {
            http,
            upload_http,
            base: aos_http::url::ensure_trailing_slash(base.as_str()),
            token: access_token.map(str::to_owned),
        })
    }

    /// Performs one unary Connect-JSON call against the hub.
    ///
    /// POSTs `req` as a JSON body to `{base}{full_method}` (e.g.
    /// `aos.hub.v1.TopologyService/GetSurfaceTopology`), attaching the bearer
    /// token and required `Connect-Protocol-Version: 1` header, then decodes the
    /// JSON response message. A non-2xx status is parsed as the Connect error
    /// envelope `{ code, message }`.
    ///
    /// # Errors
    ///
    /// Returns an error if the hub is unreachable, the request cannot be
    /// serialized, the hub returns a non-2xx status (the envelope's `code` and
    /// `message` are surfaced), or the success body cannot be decoded as `Resp`.
    pub(crate) async fn call<Req, Resp>(&self, full_method: &str, req: &Req) -> Result<Resp>
    where
        Req: Serialize + ?Sized,
        Resp: DeserializeOwned,
    {
        /// Maximum Connect-JSON unary RPC response body accepted from the hub (64 MiB).
        const MAX_HUB_RPC_RESPONSE_BYTES: u64 =
            aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES as u64;

        let url = format!("{}{full_method}", self.base);
        let mut request = self.connect_json_request(&url, req);
        if full_method == "aos.hub.v1.PublishService/FinalizeStagedRelease" {
            return staged_finalization::call(request, &url).await;
        }
        if uses_heavy_publication_timeout(full_method) {
            request = request.timeout(std::time::Duration::from_secs(
                HEAVY_PUBLICATION_CONTROL_TIMEOUT_SECS,
            ));
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("contacting the hub at {url}"))?;

        let status = response.status();
        let body = aos_http::body::read_body_capped(response, MAX_HUB_RPC_RESPONSE_BYTES)
            .await
            .with_context(|| format!("reading the hub response from {url}"))?;

        if !status.is_success() {
            // Connect's error envelope is `{ "code": "...", "message": "..." }`.
            // Surface its message (and code) when present; otherwise fall back
            // to the HTTP status and any raw body text.
            if let Ok(envelope) = serde_json::from_slice::<ConnectError>(&body) {
                anyhow::bail!("hub error [{}]: {}", envelope.code, envelope.message);
            }
            let detail = String::from_utf8_lossy(&body);
            let detail = detail.trim();
            anyhow::bail!(
                "hub request to {url} failed ({status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }

        serde_json::from_slice(&body)
            .with_context(|| format!("decoding the hub response from {url}"))
    }

    async fn call_optional<Req, Resp>(&self, full_method: &str, req: &Req) -> Result<Option<Resp>>
    where
        Req: Serialize + ?Sized,
        Resp: DeserializeOwned,
    {
        const MAX_HUB_RPC_RESPONSE_BYTES: u64 =
            aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES as u64;

        let url = format!("{}{full_method}", self.base);
        let response = self
            .connect_json_request(&url, req)
            .send()
            .await
            .with_context(|| format!("contacting the hub at {url}"))?;

        let status = response.status();
        let body = aos_http::body::read_body_capped(response, MAX_HUB_RPC_RESPONSE_BYTES)
            .await
            .with_context(|| format!("reading the hub response from {url}"))?;
        decode_optional_response(status, &body, &url)
    }

    /// Returns the current index state and latest durable index job for
    /// `registry`, optionally filtered to one `publication_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if the hub is unreachable, authorization fails, or the
    /// response cannot be decoded.
    pub async fn get_registry_index_status(
        &self,
        registry: &str,
        publication_id: Option<&str>,
    ) -> Result<aos_hub_api::GetRegistryIndexStatusResponse> {
        self.call_topology(
            hub_rpc::GetRegistryIndexStatus,
            &aos_hub_api::GetRegistryIndexStatusRequest {
                registry: registry.to_owned(),
                publication_id: publication_id.unwrap_or_default().to_owned(),
            },
        )
        .await
    }

    /// Polls `RegistryService/GetRegistryIndexStatus` until the registry index
    /// converges for `publication_id` (or the registry generally), failing
    /// closed immediately with the indexer's error message on failure.
    ///
    /// # Errors
    ///
    /// Returns an error when the durable index job (or registry index) enters
    /// the `failed` state, when the RPC fails, or when `timeout` expires before
    /// convergence.
    pub async fn wait_registry_index(
        &self,
        registry: &str,
        publication_id: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<aos_hub_api::GetRegistryIndexStatusResponse> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut backoff = std::time::Duration::from_millis(100);
        let max_backoff = std::time::Duration::from_secs(1);

        loop {
            let status = self
                .get_registry_index_status(registry, publication_id)
                .await?;
            if let Some(job) = status.latest_job.as_ref() {
                match job.state.as_str() {
                    "succeeded" => return Ok(status),
                    "failed" => {
                        let detail = if job.error_message.is_empty() {
                            if status.index_error.is_empty() {
                                "unknown indexing failure"
                            } else {
                                status.index_error.as_str()
                            }
                        } else {
                            job.error_message.as_str()
                        };
                        anyhow::bail!(
                            "registry '{registry}' index job '{}' failed: {detail}",
                            job.id
                        );
                    }
                    _ => {}
                }
            } else if publication_id.is_none() {
                if status.index_state == "fresh" || status.index_state == "empty" {
                    return Ok(status);
                }
                if status.index_state == "failed" {
                    let detail = if status.index_error.is_empty() {
                        "unknown indexing failure"
                    } else {
                        status.index_error.as_str()
                    };
                    anyhow::bail!("registry '{registry}' indexing failed: {detail}");
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                let job_state = status
                    .latest_job
                    .as_ref()
                    .map(|job| job.state.as_str())
                    .unwrap_or("none");
                anyhow::bail!(
                    "timed out waiting for registry '{registry}' index convergence \
                     (publication_id={}, index_state={}, job_state={job_state})",
                    publication_id.unwrap_or("latest"),
                    status.index_state,
                );
            }
            let sleep_for = backoff.min(deadline.saturating_duration_since(now));
            tokio::time::sleep(sleep_for).await;
            backoff = (backoff * 2).min(max_backoff);
        }
    }

    /// Submits a delta registry publication relative to a committed
    /// `parent_publication_id`, classifying `UNIMPLEMENTED` responses from
    /// older Hub servers distinctly from precondition/digest errors.
    ///
    /// # Errors
    ///
    /// Returns [`DeltaPublicationError::Unimplemented`] when the remote Hub
    /// does not implement `PublishService/BeginDeltaRegistryPublication`,
    /// [`DeltaPublicationError::Precondition`] for stale parent or inventory
    /// digest mismatches, and [`DeltaPublicationError::Other`] for framing,
    /// authorization, validation, or transport failures.
    pub async fn begin_delta_registry_publication(
        &self,
        req: &aos_hub_api::BeginDeltaRegistryPublicationRequest,
    ) -> std::result::Result<
        aos_hub_api::BeginDeltaRegistryPublicationResponse,
        DeltaPublicationError,
    > {
        const MAX_FRAME_BYTES: usize = aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES;

        let encoded = serde_json::to_vec(req)
            .context("serializing BeginDeltaRegistryPublication request")
            .map_err(DeltaPublicationError::Other)?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err(DeltaPublicationError::Other(anyhow::anyhow!(
                "BeginDeltaRegistryPublication request ({} bytes) exceeds the {MAX_FRAME_BYTES}-byte frame limit",
                encoded.len()
            )));
        }

        let url = format!(
            "{}{}",
            self.base,
            <hub_rpc::BeginDeltaRegistryPublication as sealed::Sealed>::method()
        );
        let mut request = self
            .http
            .post(&url)
            .timeout(std::time::Duration::from_secs(
                HEAVY_PUBLICATION_CONTROL_TIMEOUT_SECS,
            ))
            .header(CONNECT_PROTOCOL_VERSION_HEADER, CONNECT_PROTOCOL_VERSION)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("contacting the hub at {url}"))
            .map_err(DeltaPublicationError::Other)?;
        let status = response.status();
        let body = aos_http::body::read_body_capped(response, MAX_FRAME_BYTES as u64)
            .await
            .with_context(|| format!("reading the hub response from {url}"))
            .map_err(DeltaPublicationError::Other)?;

        if status.is_success() {
            return serde_json::from_slice(&body)
                .with_context(|| format!("decoding the hub response from {url}"))
                .map_err(DeltaPublicationError::Other);
        }

        if let Ok(envelope) = serde_json::from_slice::<ConnectError>(&body) {
            if envelope.code == "unimplemented" {
                return Err(DeltaPublicationError::Unimplemented(envelope.message));
            }
            if matches!(
                envelope.code.as_str(),
                "failed_precondition" | "aborted" | "already_exists"
            ) {
                return Err(DeltaPublicationError::Precondition {
                    code: envelope.code,
                    message: envelope.message,
                });
            }
            return Err(DeltaPublicationError::Other(anyhow::anyhow!(
                "hub error [{}]: {}",
                envelope.code,
                envelope.message
            )));
        }

        // Older Hub Connect routers return a bare 404 (no Connect JSON
        // envelope) for unknown RPC methods, while standard Connect proxies
        // may return 501 Not Implemented.
        if status == reqwest::StatusCode::NOT_IMPLEMENTED
            || status == reqwest::StatusCode::NOT_FOUND
        {
            return Err(DeltaPublicationError::Unimplemented(format!(
                "HTTP {status} from {url}"
            )));
        }

        let detail = String::from_utf8_lossy(&body);
        let detail = detail.trim();
        Err(DeltaPublicationError::Other(anyhow::anyhow!(
            "hub request to {url} failed ({status}){}",
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        )))
    }

    /// Builds one conforming Connect unary JSON request.
    fn connect_json_request<Req>(&self, url: &str, req: &Req) -> reqwest::RequestBuilder
    where
        Req: Serialize + ?Sized,
    {
        let mut request = self
            .http
            .post(url)
            .header(CONNECT_PROTOCOL_VERSION_HEADER, CONNECT_PROTOCOL_VERSION)
            .json(req);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        request
    }
}

/// Error classification returned by
/// [`HubClient::begin_delta_registry_publication`].
#[derive(Debug)]
pub enum DeltaPublicationError {
    /// The Hub server does not implement `BeginDeltaRegistryPublication`
    /// (`UNIMPLEMENTED` or unknown-route 404); callers may fall back to the
    /// full chunked manifest admission path.
    Unimplemented(String),
    /// The Hub rejected the delta request due to a precondition or inventory
    /// digest conflict (for example, stale parent or digest mismatch).
    Precondition {
        /// Connect error code (`failed_precondition`, `aborted`, `already_exists`).
        code: String,
        /// Server diagnostic message.
        message: String,
    },
    /// The request failed validation, authorization, framing, or transport.
    Other(anyhow::Error),
}

impl fmt::Display for DeltaPublicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented(detail) => {
                write!(
                    formatter,
                    "hub does not implement BeginDeltaRegistryPublication: {detail}"
                )
            }
            Self::Precondition { code, message } => {
                write!(
                    formatter,
                    "delta publication precondition failed [{code}]: {message}"
                )
            }
            Self::Other(error) => write!(formatter, "{error:#}"),
        }
    }
}

impl std::error::Error for DeltaPublicationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Other(error) => Some(error.as_ref()),
            Self::Unimplemented(_) | Self::Precondition { .. } => None,
        }
    }
}

/// Minimal delta computed between a committed parent publication's inventory
/// and a new target publication's complete inventory.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicationDelta {
    /// New or modified objects (sorted by `path`).
    pub added_or_updated_objects: Vec<aos_hub_api::RegistryPublicationObjectInput>,
    /// Paths present in the parent publication that are absent from the target
    /// publication (sorted lexicographically).
    pub removed_paths: Vec<String>,
    /// Number of unchanged parent objects carried forward without upload.
    pub reused_object_count: usize,
}

/// Computes the exact minimal delta from `parent_objects` to `target_objects`.
///
/// An object is carried forward unchanged only when its `path`, `sha256`,
/// `byte_size`, `kind`, and `media_type` match the parent publication entry
/// identically.
#[must_use]
pub fn compute_publication_delta(
    parent_objects: &[aos_hub_api::RegistryPublicationObject],
    target_objects: &[aos_hub_api::RegistryPublicationObjectInput],
) -> PublicationDelta {
    let parent_by_path: std::collections::BTreeMap<&str, &aos_hub_api::RegistryPublicationObject> =
        parent_objects
            .iter()
            .map(|object| (object.path.as_str(), object))
            .collect();
    let target_paths: std::collections::BTreeSet<&str> = target_objects
        .iter()
        .map(|object| object.path.as_str())
        .collect();

    let mut added_or_updated_objects = Vec::new();
    let mut reused_object_count = 0usize;
    for target in target_objects {
        let unchanged = parent_by_path
            .get(target.path.as_str())
            .is_some_and(|prev| {
                prev.sha256 == target.sha256
                    && prev.byte_size == target.byte_size
                    && prev.kind == target.kind
                    && prev.media_type == target.media_type
            });
        if unchanged {
            reused_object_count += 1;
        } else {
            added_or_updated_objects.push(target.clone());
        }
    }
    added_or_updated_objects.sort_by(|left, right| left.path.cmp(&right.path));

    let mut removed_paths = parent_by_path
        .keys()
        .filter(|path| !target_paths.contains(*path))
        .map(|path| (*path).to_owned())
        .collect::<Vec<_>>();
    removed_paths.sort();

    PublicationDelta {
        added_or_updated_objects,
        removed_paths,
        reused_object_count,
    }
}

/// The Connect-JSON error envelope: a stable error `code` and human `message`.
///
/// Returned with a non-2xx HTTP status on failure; see the hub's
/// `aos-hub-service` `RpcError`.
#[derive(serde::Deserialize)]
struct ConnectError {
    /// The Connect error code (e.g. `not_found`, `permission_denied`).
    code: String,
    /// The human-readable error message.
    message: String,
}

fn decode_optional_response<Resp>(
    status: reqwest::StatusCode,
    body: &[u8],
    url: &str,
) -> Result<Option<Resp>>
where
    Resp: DeserializeOwned,
{
    if status.is_success() {
        return serde_json::from_slice(body)
            .with_context(|| format!("decoding the hub response from {url}"))
            .map(Some);
    }
    if status == reqwest::StatusCode::NOT_FOUND
        && serde_json::from_slice::<ConnectError>(body)
            .is_ok_and(|envelope| envelope.code == "not_found")
    {
        return Ok(None);
    }
    if let Ok(envelope) = serde_json::from_slice::<ConnectError>(body) {
        anyhow::bail!("hub error [{}]: {}", envelope.code, envelope.message);
    }

    let detail = String::from_utf8_lossy(body);
    let detail = detail.trim();
    anyhow::bail!(
        "hub request to {url} failed ({status}){}",
        if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        }
    );
}

#[cfg(test)]
mod tests {
    use super::{HubClient, HubRpc, HubSurfaceRef, decode_optional_response, hub_rpc};
    use aos_hub_api::surface_ref::Target;
    use aos_hub_api::{
        CONNECT_PROTOCOL_VERSION_HEADER, PlanCreatePlacementRequest, PlanUpdatePlacementRequest,
    };
    use std::str::FromStr as _;

    fn rpc_path<M: HubRpc>(_method: M) -> &'static str {
        M::method()
    }

    #[test]
    fn requests_include_connect_protocol_and_json_headers() {
        let client = HubClient::connect_anonymous("https://hub.example").unwrap();
        let request = client
            .connect_json_request(
                "https://hub.example/aos.hub.v1.RegistryService/ListRegistries",
                &serde_json::json!({}),
            )
            .build()
            .unwrap();
        assert_eq!(request.headers()[CONNECT_PROTOCOL_VERSION_HEADER], "1");
        assert_eq!(
            request.headers()[reqwest::header::CONTENT_TYPE],
            "application/json"
        );
    }

    #[test]
    fn optional_reads_only_suppress_exact_not_found_envelopes() {
        let missing = decode_optional_response::<serde_json::Value>(
            reqwest::StatusCode::NOT_FOUND,
            br#"{"code":"not_found","message":"reference not found"}"#,
            "https://hub.example/reference",
        )
        .unwrap();
        assert!(missing.is_none());

        let denied = decode_optional_response::<serde_json::Value>(
            reqwest::StatusCode::FORBIDDEN,
            br#"{"code":"permission_denied","message":"denied"}"#,
            "https://hub.example/reference",
        )
        .unwrap_err();
        assert!(denied.to_string().contains("permission_denied"));

        let disguised_denial = decode_optional_response::<serde_json::Value>(
            reqwest::StatusCode::NOT_FOUND,
            br#"{"code":"permission_denied","message":"denied"}"#,
            "https://hub.example/reference",
        )
        .unwrap_err();
        assert!(disguised_denial.to_string().contains("permission_denied"));

        for status in [
            reqwest::StatusCode::UNAUTHORIZED,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let false_missing = decode_optional_response::<serde_json::Value>(
                status,
                br#"{"code":"not_found","message":"misleading"}"#,
                "https://hub.example/reference",
            )
            .unwrap_err();
            assert!(false_missing.to_string().contains("not_found"));
        }

        let value = decode_optional_response::<serde_json::Value>(
            reqwest::StatusCode::OK,
            br#"{"value":1}"#,
            "https://hub.example/reference",
        )
        .unwrap();
        assert_eq!(value, Some(serde_json::json!({ "value": 1 })));
    }

    #[test]
    fn container_methods_use_the_distinct_service() {
        for (path, name) in [
            (
                rpc_path(hub_rpc::ListContainerRepositories),
                "ListContainerRepositories",
            ),
            (
                rpc_path(hub_rpc::GetContainerRepository),
                "GetContainerRepository",
            ),
            (
                rpc_path(hub_rpc::PlanCreateContainerRepository),
                "PlanCreateContainerRepository",
            ),
            (
                rpc_path(hub_rpc::CreateContainerRepository),
                "CreateContainerRepository",
            ),
            (
                rpc_path(hub_rpc::PlanUpdateContainerRepository),
                "PlanUpdateContainerRepository",
            ),
            (
                rpc_path(hub_rpc::UpdateContainerRepository),
                "UpdateContainerRepository",
            ),
            (
                rpc_path(hub_rpc::PlanDeleteContainerRepository),
                "PlanDeleteContainerRepository",
            ),
            (
                rpc_path(hub_rpc::DeleteContainerRepository),
                "DeleteContainerRepository",
            ),
            (rpc_path(hub_rpc::ListContainerTags), "ListContainerTags"),
            (rpc_path(hub_rpc::GetContainerTag), "GetContainerTag"),
            (
                rpc_path(hub_rpc::ResolveContainerTag),
                "ResolveContainerTag",
            ),
            (
                rpc_path(hub_rpc::ListContainerTagHistory),
                "ListContainerTagHistory",
            ),
            (
                rpc_path(hub_rpc::PlanSetContainerTag),
                "PlanSetContainerTag",
            ),
            (rpc_path(hub_rpc::SetContainerTag), "SetContainerTag"),
            (
                rpc_path(hub_rpc::PlanUnsetContainerTag),
                "PlanUnsetContainerTag",
            ),
            (rpc_path(hub_rpc::UnsetContainerTag), "UnsetContainerTag"),
            (
                rpc_path(hub_rpc::GetContainerManifest),
                "GetContainerManifest",
            ),
            (
                rpc_path(hub_rpc::ListContainerPlatforms),
                "ListContainerPlatforms",
            ),
            (
                rpc_path(hub_rpc::GetContainerPlatform),
                "GetContainerPlatform",
            ),
            (
                rpc_path(hub_rpc::ListContainerLayers),
                "ListContainerLayers",
            ),
            (rpc_path(hub_rpc::GetContainerLayer), "GetContainerLayer"),
            (
                rpc_path(hub_rpc::ListContainerReferrers),
                "ListContainerReferrers",
            ),
            (
                rpc_path(hub_rpc::ListContainerPublications),
                "ListContainerPublications",
            ),
            (
                rpc_path(hub_rpc::GetContainerProvenance),
                "GetContainerProvenance",
            ),
            (
                rpc_path(hub_rpc::GetContainerRetentionPolicy),
                "GetContainerRetentionPolicy",
            ),
            (
                rpc_path(hub_rpc::PlanSetContainerRetentionPolicy),
                "PlanSetContainerRetentionPolicy",
            ),
            (
                rpc_path(hub_rpc::SetContainerRetentionPolicy),
                "SetContainerRetentionPolicy",
            ),
            (
                rpc_path(hub_rpc::GetContainerNamespace),
                "GetContainerNamespace",
            ),
            (
                rpc_path(hub_rpc::PlanSetContainerNamespace),
                "PlanSetContainerNamespace",
            ),
            (
                rpc_path(hub_rpc::SetContainerNamespace),
                "SetContainerNamespace",
            ),
            (rpc_path(hub_rpc::PlanRunContainerGc), "PlanRunContainerGc"),
            (rpc_path(hub_rpc::RunContainerGc), "RunContainerGc"),
            (
                rpc_path(hub_rpc::CancelContainerGcRun),
                "CancelContainerGcRun",
            ),
            (rpc_path(hub_rpc::GetContainerGcRun), "GetContainerGcRun"),
            (
                rpc_path(hub_rpc::ListContainerGcRuns),
                "ListContainerGcRuns",
            ),
            (
                rpc_path(hub_rpc::ListContainerGcCandidates),
                "ListContainerGcCandidates",
            ),
            (
                rpc_path(hub_rpc::ListContainerGcBlockers),
                "ListContainerGcBlockers",
            ),
            (
                rpc_path(hub_rpc::ListContainerGcPlacementActions),
                "ListContainerGcPlacementActions",
            ),
            (
                rpc_path(hub_rpc::RequeueContainerGcPlacementAction),
                "RequeueContainerGcPlacementAction",
            ),
            (
                rpc_path(hub_rpc::ListContainerUntrackedInventory),
                "ListContainerUntrackedInventory",
            ),
            (
                rpc_path(hub_rpc::PlanRepairContainerUntrackedObject),
                "PlanRepairContainerUntrackedObject",
            ),
            (
                rpc_path(hub_rpc::RepairContainerUntrackedObject),
                "RepairContainerUntrackedObject",
            ),
            (
                rpc_path(hub_rpc::GetContainerUntrackedRepair),
                "GetContainerUntrackedRepair",
            ),
            (
                rpc_path(hub_rpc::PlanContainerRegistryPurgeFence),
                "PlanContainerRegistryPurgeFence",
            ),
            (
                rpc_path(hub_rpc::ApplyContainerRegistryPurgeFence),
                "ApplyContainerRegistryPurgeFence",
            ),
            (
                rpc_path(hub_rpc::GetContainerRegistryPurgeFence),
                "GetContainerRegistryPurgeFence",
            ),
            (
                rpc_path(hub_rpc::BeginContainerPublication),
                "BeginContainerPublication",
            ),
            (
                rpc_path(hub_rpc::GetContainerPublication),
                "GetContainerPublication",
            ),
            (
                rpc_path(hub_rpc::CommitContainerPublication),
                "CommitContainerPublication",
            ),
            (
                rpc_path(hub_rpc::AbortContainerPublication),
                "AbortContainerPublication",
            ),
        ] {
            assert_eq!(path, format!("aos.hub.v1.ContainerService/{name}"));
        }
    }

    #[test]
    fn surface_ref_parser_preserves_kind_and_nested_slug() {
        assert_eq!(
            HubSurfaceRef::from_str("registry:andyl/infra/main").unwrap(),
            HubSurfaceRef::Registry("andyl/infra/main".to_string())
        );
        assert_eq!(
            HubSurfaceRef::from_str("cache:andyl/release-cache").unwrap(),
            HubSurfaceRef::Cache("andyl/release-cache".to_string())
        );
    }

    #[test]
    fn surface_ref_parser_rejects_ambiguous_or_empty_values() {
        for value in [
            "andyl/main",
            "registry:",
            "cache:",
            "cache:release-cache",
            "bucket:main",
        ] {
            assert!(HubSurfaceRef::from_str(value).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn surface_refs_round_trip_as_canonical_oneofs() {
        for (surface, key, slug) in [
            (
                HubSurfaceRef::Registry("andyl/main".to_string()),
                "registrySlug",
                "andyl/main",
            ),
            (
                HubSurfaceRef::Cache("andyl/release-cache".to_string()),
                "cacheSlug",
                "andyl/release-cache",
            ),
        ] {
            let json = serde_json::to_value(surface.to_message()).unwrap();
            assert_eq!(json[key], slug);
            assert!(json.get("target").is_none());
            let decoded: aos_hub_api::SurfaceRef = serde_json::from_value(json).unwrap();
            let expected = match surface {
                HubSurfaceRef::Registry(slug) => Target::RegistrySlug(slug),
                HubSurfaceRef::Cache(slug) => Target::CacheSlug(slug),
            };
            assert_eq!(decoded.target, Some(expected));
        }
    }

    #[test]
    fn placement_mutations_serialize_normalized_specs_and_camel_case_fields() {
        let surface = Some(HubSurfaceRef::Cache("andyl/nix".to_string()).to_message());
        let create = serde_json::to_value(PlanCreatePlacementRequest {
            surface: surface.clone(),
            name: "replica".to_string(),
            binding_id: "origin".to_string(),
            prefix: "cache/replica".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            desired_read_enabled: Some(true),
            read_order: Some(10),
            hash_range: None,
            requires_conditional_writes: false,
            idempotency_key: "create-1".into(),
            expected_resource_version: String::new(),
        })
        .unwrap();
        assert_eq!(create["surface"]["cacheSlug"], "andyl/nix");
        assert_eq!(create["bindingId"], "origin");
        assert_eq!(create["kind"], "complete");
        assert_eq!(create["desiredReadEnabled"], true);
        assert!(create.get("writeEnabled").is_none());
        assert!(create.get("writeOrder").is_none());
        assert!(create.get("binding_id").is_none());
        assert!(create.get("state").is_none());
        assert!(create.get("completeness").is_none());

        let update = serde_json::to_value(PlanUpdatePlacementRequest {
            surface,
            name: "replica".to_string(),
            expected_resource_version: "7".to_string(),
            desired_state: "active".to_string(),
            desired_read_enabled: Some(true),
            read_order: Some(30),
            update_mask: vec!["desired_read_enabled".into(), "read_order".into()],
            idempotency_key: "update-1".into(),
        })
        .unwrap();
        assert_eq!(update["expectedResourceVersion"], "7");
        assert_eq!(update["desiredReadEnabled"], true);
        assert!(update.get("writeEnabled").is_none());
        assert!(update.get("state").is_none());
        assert!(update.get("completeness").is_none());
    }

    #[test]
    fn publication_upload_http_error_classifies_transient_statuses() {
        let target = url::Url::parse(
            "https://hub.example/aos.hub.v1.PublishService/UploadObject/pub-1/obj-1",
        )
        .unwrap();
        for status in [
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            reqwest::StatusCode::BAD_GATEWAY,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            reqwest::StatusCode::GATEWAY_TIMEOUT,
        ] {
            let err = super::PublicationUploadHttpError::new(
                "publication upload",
                &target,
                status,
                "  busy  ".into(),
            );
            assert!(err.is_retryable(), "expected {status} to be retryable");
            assert_eq!(
                err.to_string(),
                format!("publication upload to {target} failed ({status}): busy")
            );
        }

        for status in [
            reqwest::StatusCode::BAD_REQUEST,
            reqwest::StatusCode::UNAUTHORIZED,
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::NOT_FOUND,
            reqwest::StatusCode::CONFLICT,
            reqwest::StatusCode::PAYLOAD_TOO_LARGE,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let err = super::PublicationUploadHttpError::new(
                "publication upload",
                &target,
                status,
                String::new(),
            );
            assert!(!err.is_retryable(), "expected {status} not to be retryable");
            assert_eq!(
                err.to_string(),
                format!("publication upload to {target} failed ({status})")
            );
        }
    }

    #[test]
    fn cache_and_operation_methods_use_only_the_cutover_package() {
        assert_eq!(
            rpc_path(hub_rpc::PlanSetRetentionSubscription),
            "aos.hub.v1.CacheIntegrationService/PlanSetRetentionSubscription"
        );
        assert_eq!(
            rpc_path(hub_rpc::RunCacheGc),
            "aos.hub.v1.BinaryCacheService/RunCacheGc"
        );
        assert_eq!(
            rpc_path(hub_rpc::WatchOperation),
            "aos.hub.v1.OperationService/WatchOperation"
        );
        assert_eq!(
            rpc_path(hub_rpc::DirectUploadGetCapabilities),
            "aos.hub.v1.DirectUploadService/GetCapabilities"
        );
        assert_eq!(
            rpc_path(hub_rpc::GetStorageAuthority),
            "aos.hub.v1.StorageAuthorityService/GetAuthority"
        );
        assert_eq!(
            rpc_path(hub_rpc::ReportPackageAbilityDeployment),
            "aos.hub.v1.AbilityDeploymentService/ReportPackageOverlay"
        );
    }

    #[test]
    fn heavy_publication_control_rpcs_receive_extended_timeout() {
        for method in [
            rpc_path(hub_rpc::BeginRegistryPublicationManifest),
            rpc_path(hub_rpc::SealRegistryPublicationManifest),
            rpc_path(hub_rpc::BeginDeltaRegistryPublication),
            rpc_path(hub_rpc::CommitRegistryPublication),
            rpc_path(hub_rpc::GetRegistryPublication),
            rpc_path(hub_rpc::PublishReleaseTimestamp),
        ] {
            assert!(
                super::uses_heavy_publication_timeout(method),
                "expected extended timeout for {method}"
            );
        }

        for ordinary in [
            rpc_path(hub_rpc::WhoAmI),
            rpc_path(hub_rpc::GetRegistry),
            rpc_path(hub_rpc::ListRegistries),
            rpc_path(hub_rpc::GetRegistryIndexStatus),
        ] {
            assert!(
                !super::uses_heavy_publication_timeout(ordinary),
                "unexpected extended timeout for {ordinary}"
            );
        }
    }
}
