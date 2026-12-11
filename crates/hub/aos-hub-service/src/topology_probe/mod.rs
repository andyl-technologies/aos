//! Durable scheduling for topology probes that perform external I/O.
//!
//! User-facing verification methods enqueue one of the closed [`TopologyProbe`]
//! variants as a pending generic topology operation. Controllers consume those
//! operations and report measured state through the corresponding reconcile
//! RPC; scheduling never mutates an observation inline.

use anyhow::Result;
use aos_hub_model::storage::StorageCredentialProbeResult;

mod controller;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod credential_fence_tests;
mod dns;
mod routes;
mod scheduler;
mod storage_coordination;
#[cfg(test)]
mod tests;
mod tls_probe;

pub use controller::DomainProbeController;
pub use dns::{DnsJsonIdentityDomainVerifier, IdentityDomainVerifier};
pub use routes::{
    CloudflareRouteControlPlane, ControllerOwnedRouteObservationProvider,
    SignedManifestRouteObservationProvider, UnavailableRouteObservationProvider,
};
pub use scheduler::{DatabaseTopologyProbeScheduler, TopologyProbe, TopologyProbeScheduler};
pub use tls_probe::{
    DnsProbeRecord, DomainProbeResponseInput, DomainProbeTerminatorMaterial,
    DomainProbeTerminatorProvider, DomainTlsProbeVerifier, ManifestDomainProbeTerminatorProvider,
    respond_to_domain_probe, sign_domain_probe_response,
};

/// Typed measurements produced by the shared domain controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainProbeResult {
    /// Typed, canonical DNS answers observed across A, AAAA, and CNAME queries.
    pub dns_records: Vec<DnsProbeRecord>,
    /// Whether the runtime completed a verified TLS handshake for the hostname.
    pub tls_handshake_valid: bool,
    /// Exact endpoint identity proven by the pinned responder key.
    pub responder_endpoint_id: String,
    /// Exact immutable endpoint generation proven by the responder.
    pub responder_endpoint_generation: i64,
    /// SHA-256 identity of the pinned responder public key.
    pub responder_key_identity_sha256: String,
    /// Unix timestamp at which the measurements were completed.
    pub observed_at: i64,
    /// Stable runtime/vantage identifier.
    pub probe_location: String,
}

/// Exact active observation returned by a controller-owned route adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteProbeResult {
    /// Stable route identity.
    pub route_id: String,
    /// Exact desired route generation.
    pub configuration_generation: i64,
    /// Exact desired route digest.
    pub configuration_digest: String,
    /// Exact endpoint identity observed at the edge.
    pub endpoint_id: String,
    /// Exact endpoint generation observed at the edge.
    pub endpoint_generation: i64,
    /// Exact access-policy digest.
    pub access_policy_digest: String,
    /// Exact current publication manifest for direct delivery.
    pub publication_manifest_id: Option<String>,
    /// External provider implementation kind, when applicable.
    pub external_provider_kind: Option<String>,
    /// External provider resource identity, when applicable.
    pub external_provider_resource_id: Option<String>,
    /// Exact deployed external provider revision, when applicable.
    pub external_provider_revision: Option<String>,
    /// Whether provider configuration was observed live.
    pub provider_configuration_observed: bool,
    /// Whether the exact deployment revision was observed live.
    pub deployment_observed: bool,
    /// Whether the exact access policy was observed live.
    pub access_observed: bool,
    /// Whether traffic reached the active serving edge.
    pub edge_observed: bool,
}

/// Typed fail-closed port for direct and external/CDN route observations.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait RouteObservationProvider: aos_hub_db::backend::BackendBounds {
    /// Observes one exact immutable desired route at its live edge.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider cannot attest exact configuration,
    /// deployment, access, edge, and publication-manifest evidence.
    async fn observe(
        &self,
        target: &aos_hub_db::db::RouteReconciliationTarget,
    ) -> Result<RouteProbeResult>;
}

/// Controller-owned adapter for real, purpose-specific storage probes.
///
/// Implementations own the configured execution boundary and provider transport.
/// Native-only adapters resolve local material; Hybrid adapters authenticate
/// Worker custody without receiving material. Public RPC callers never supply
/// validation results or credential material.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait StorageCredentialProbeProvider: aos_hub_db::backend::BackendBounds {
    /// Exercises one exact credential revision against its configured origin.
    /// The operation identity and token name the original controller-owned task.
    ///
    /// # Errors
    ///
    /// Returns an error when the controller cannot perform a trustworthy probe.
    async fn probe(
        &self,
        binding: &aos_hub_db::db::BindingRecord,
        credential: &aos_hub_db::db::BindingCredentialRevisionRecord,
        operation_id: &str,
        probe_token: &str,
    ) -> Result<StorageCredentialProbeResult>;
}

struct UnavailableStorageCredentialProbeProvider;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl StorageCredentialProbeProvider for UnavailableStorageCredentialProbeProvider {
    async fn probe(
        &self,
        _binding: &aos_hub_db::db::BindingRecord,
        _credential: &aos_hub_db::db::BindingCredentialRevisionRecord,
        _operation_id: &str,
        _probe_token: &str,
    ) -> Result<StorageCredentialProbeResult> {
        anyhow::bail!("no controller-owned storage credential probe adapter is configured")
    }
}

/// Controller-owned authenticated provider-control-plane adapter.
///
/// Implementations query the CDN/provider API with controller credentials and
/// return typed evidence for the exact resource revision. Origin responses are
/// not evidence and must never be used to implement this port.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait ExternalRouteControlPlane: aos_hub_db::backend::BackendBounds {
    /// Observes one exact external-provider resource and deployed revision.
    ///
    /// # Errors
    ///
    /// Returns an error when authenticated control-plane evidence is absent,
    /// stale, or disagrees with the exact desired route generation.
    async fn observe_external(
        &self,
        target: &aos_hub_db::db::RouteReconciliationTarget,
    ) -> Result<RouteProbeResult>;
}

/// Authenticated transport for the fixed Cloudflare v4 control-plane API.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait CloudflareControlPlaneClient: aos_hub_db::backend::BackendBounds {
    /// GETs one absolute-path Cloudflare API resource with controller credentials.
    async fn get(&self, path: &str) -> Result<Vec<u8>>;
}
