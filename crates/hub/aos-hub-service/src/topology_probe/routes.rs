//! External route control-plane and signed-manifest route observation providers.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::web::console::ports::HttpClient;
use aos_hub_model::clock;

use super::{
    CloudflareControlPlaneClient, ExternalRouteControlPlane, RouteObservationProvider,
    RouteProbeResult,
};

/// Cloudflare CDN adapter using authenticated hostname and Access API state.
pub struct CloudflareRouteControlPlane {
    api: Arc<dyn CloudflareControlPlaneClient>,
    edge: Arc<dyn HttpClient>,
}

impl CloudflareRouteControlPlane {
    /// Creates an adapter over authenticated control-plane and hardened edge ports.
    #[must_use]
    pub fn new(api: Arc<dyn CloudflareControlPlaneClient>, edge: Arc<dyn HttpClient>) -> Self {
        Self { api, edge }
    }
}

#[derive(Deserialize)]
struct CloudflareEnvelope {
    success: bool,
    result: serde_json::Value,
}

pub(super) fn cloudflare_snapshot_revision(snapshot: &serde_json::Value) -> Result<String> {
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(serde_json::to_vec(snapshot)?))
    ))
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl ExternalRouteControlPlane for CloudflareRouteControlPlane {
    async fn observe_external(
        &self,
        target: &aos_hub_db::db::RouteReconciliationTarget,
    ) -> Result<RouteProbeResult> {
        anyhow::ensure!(
            target.external_provider_kind.as_deref() == Some("cloudflare"),
            "Cloudflare adapter cannot observe another provider"
        );
        let resource = target
            .external_provider_resource_id
            .as_deref()
            .context("Cloudflare resource identity is absent")?;
        let parts = resource.split('/').collect::<Vec<_>>();
        anyhow::ensure!(
            parts.len() == 8
                && parts[0] == "accounts"
                && parts[2] == "zones"
                && parts[4] == "custom_hostnames"
                && parts[6] == "access_apps"
                && parts.iter().all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                }),
            "Cloudflare resource identity must be accounts/<id>/zones/<id>/custom_hostnames/<id>/access_apps/<id>"
        );
        let hostname_path = format!(
            "/client/v4/zones/{}/custom_hostnames/{}",
            parts[3], parts[5]
        );
        let access_path = format!(
            "/client/v4/accounts/{}/access/apps/{}/policies",
            parts[1], parts[7]
        );
        let (hostname, access) =
            futures_util::try_join!(self.api.get(&hostname_path), self.api.get(&access_path),)?;
        anyhow::ensure!(
            hostname.len() <= 1024 * 1024 && access.len() <= 1024 * 1024,
            "Cloudflare API response exceeds 1 MiB"
        );
        let hostname: CloudflareEnvelope = serde_json::from_slice(&hostname)?;
        let access: CloudflareEnvelope = serde_json::from_slice(&access)?;
        anyhow::ensure!(
            hostname.success && access.success,
            "Cloudflare control-plane request failed"
        );
        let snapshot =
            serde_json::json!({ "hostname": hostname.result, "accessPolicies": access.result });
        let revision = cloudflare_snapshot_revision(&snapshot)?;
        anyhow::ensure!(
            target.external_provider_revision.as_deref() == Some(revision.as_str()),
            "Cloudflare control-plane revision does not match desired revision"
        );
        let metadata = snapshot["hostname"]["custom_metadata"]
            .as_object()
            .context("Cloudflare custom hostname lacks AOS controller metadata")?;
        let field = |name: &str| {
            metadata
                .get(name)
                .and_then(serde_json::Value::as_str)
                .context("Cloudflare AOS metadata field is absent")
        };
        anyhow::ensure!(
            field("aos_route_id")? == target.id
                && field("aos_configuration_generation")?.parse::<i64>()?
                    == target.configuration_generation
                && field("aos_configuration_digest")? == target.configuration_digest
                && field("aos_endpoint_id")? == target.endpoint_id
                && field("aos_endpoint_generation")?.parse::<i64>()? == target.endpoint_generation
                && field("aos_access_policy_digest")? == target.access_policy_digest,
            "Cloudflare controller metadata does not match exact desired topology"
        );
        let liveness =
            validated_route_liveness_url(&target.canonical_url, field("aos_liveness_url")?)?;
        let body = self.edge.get(liveness.as_str()).await?;
        anyhow::ensure!(
            hex::encode(Sha256::digest(&body)) == field("aos_liveness_sha256")?,
            "Cloudflare edge bytes do not match authenticated control-plane metadata"
        );
        Ok(RouteProbeResult {
            route_id: target.id.clone(),
            configuration_generation: target.configuration_generation,
            configuration_digest: target.configuration_digest.clone(),
            endpoint_id: target.endpoint_id.clone(),
            endpoint_generation: target.endpoint_generation,
            access_policy_digest: target.access_policy_digest.clone(),
            publication_manifest_id: target.publication_manifest_id.clone(),
            external_provider_kind: target.external_provider_kind.clone(),
            external_provider_resource_id: target.external_provider_resource_id.clone(),
            external_provider_revision: target.external_provider_revision.clone(),
            provider_configuration_observed: true,
            deployment_observed: true,
            access_observed: true,
            edge_observed: true,
        })
    }
}

/// Dispatches direct and external routes to distinct typed trust adapters.
pub struct ControllerOwnedRouteObservationProvider {
    direct: Option<Arc<dyn RouteObservationProvider>>,
    external: Option<Arc<dyn ExternalRouteControlPlane>>,
}

impl ControllerOwnedRouteObservationProvider {
    /// Creates a fail-closed adapter set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            direct: None,
            external: None,
        }
    }

    /// Installs signed-publication evidence for direct delivery.
    #[must_use]
    pub fn with_direct(mut self, direct: Arc<dyn RouteObservationProvider>) -> Self {
        self.direct = Some(direct);
        self
    }

    /// Installs authenticated provider-control-plane evidence for CDN delivery.
    #[must_use]
    pub fn with_external(mut self, external: Arc<dyn ExternalRouteControlPlane>) -> Self {
        self.external = Some(external);
        self
    }
}

impl Default for ControllerOwnedRouteObservationProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl RouteObservationProvider for ControllerOwnedRouteObservationProvider {
    async fn observe(
        &self,
        target: &aos_hub_db::db::RouteReconciliationTarget,
    ) -> Result<RouteProbeResult> {
        if target.mode == "direct" {
            return self
                .direct
                .as_deref()
                .context("direct-route signed-publication adapter is not configured")?
                .observe(target)
                .await;
        }
        if target.access_policy_kind == "external_provider" {
            return self
                .external
                .as_deref()
                .context("external provider control-plane adapter is not configured")?
                .observe_external(target)
                .await;
        }
        anyhow::bail!("route does not require an external observation adapter")
    }
}

/// Fail-closed route adapter used until a runtime installs controller-owned evidence.
pub struct UnavailableRouteObservationProvider;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl RouteObservationProvider for UnavailableRouteObservationProvider {
    async fn observe(
        &self,
        _target: &aos_hub_db::db::RouteReconciliationTarget,
    ) -> Result<RouteProbeResult> {
        anyhow::bail!("no controller-owned delivery-route observation adapter is configured")
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SignedPublicationManifestEnvelope {
    payload: String,
    signature: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PublicationManifestSet {
    version: u8,
    issued_at: i64,
    expires_at: i64,
    routes: Vec<PublicationManifestRoute>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PublicationManifestRoute {
    route_id: String,
    configuration_generation: i64,
    configuration_digest: String,
    endpoint_id: String,
    endpoint_generation: i64,
    access_policy_digest: String,
    publication_manifest_id: String,
    liveness_url: String,
    liveness_sha256: String,
}

/// Longest validity window a signed publication manifest may declare.
#[allow(clippy::type_complexity)]
pub(super) const MAX_PUBLICATION_MANIFEST_VALIDITY_SECS: i64 = 24 * 60 * 60;

/// Source of verified signed publication manifests.
///
/// Static deployments (such as Worker bindings) embed a single parsed manifest.
/// Native file-backed deployments supply a reloadable loader so 24-hour
/// operator manifests can be refreshed on disk without restarting the server.
enum RouteManifestSource {
    Static(PublicationManifestSet),
    Reloadable {
        verifying_key: String,
        #[allow(clippy::type_complexity)]
        loader: Arc<dyn Fn() -> Result<Option<(String, String)>> + Send + Sync>,
        cached: std::sync::Mutex<CachedRouteManifest>,
    },
}

struct CachedRouteManifest {
    fingerprint: String,
    manifest: PublicationManifestSet,
}

/// Direct-route adapter backed by a controller-pinned signed publication manifest.
///
/// The manifest is controller configuration, not content read from the probed
/// origin. A route becomes observable only when its exact immutable identity is
/// signed and bytes fetched from that route match the signed liveness digest.
pub struct SignedManifestRouteObservationProvider {
    http: Arc<dyn HttpClient>,
    source: RouteManifestSource,
}

impl SignedManifestRouteObservationProvider {
    /// Verifies and parses a signed direct-publication manifest envelope.
    fn parse_signed_json(json: &str, verifying_key: &str) -> Result<PublicationManifestSet> {
        anyhow::ensure!(
            json.len() <= 1024 * 1024,
            "publication manifest exceeds 1 MiB"
        );
        let envelope: SignedPublicationManifestEnvelope =
            serde_json::from_str(json).context("decoding signed publication manifest envelope")?;
        let payload = URL_SAFE_NO_PAD
            .decode(&envelope.payload)
            .context("publication manifest payload is not base64url")?;
        anyhow::ensure!(
            URL_SAFE_NO_PAD.encode(&payload) == envelope.payload,
            "publication manifest payload is not canonical base64url"
        );
        let signature = aos_crypto::ed25519::parse_signature_base64url(&envelope.signature)
            .context("publication manifest signature is malformed or non-canonical base64url")?;
        let public_key = aos_crypto::ed25519::parse_verifying_key_base64url(verifying_key)
            .context("publication manifest public key is invalid")?;
        aos_crypto::ed25519::verify_strict(&public_key, &payload, &signature)
            .context("publication manifest signature is invalid")?;
        let manifest: PublicationManifestSet =
            serde_json::from_slice(&payload).context("decoding publication manifest payload")?;
        anyhow::ensure!(
            manifest.version == 1,
            "publication manifest version is unsupported"
        );
        anyhow::ensure!(
            manifest.issued_at <= manifest.expires_at
                && manifest.expires_at - manifest.issued_at
                    <= MAX_PUBLICATION_MANIFEST_VALIDITY_SECS,
            "publication manifest validity window is invalid"
        );
        anyhow::ensure!(
            manifest.routes.len() <= 4096,
            "publication manifest has too many routes"
        );
        let mut identities = std::collections::BTreeSet::new();
        for route in &manifest.routes {
            anyhow::ensure!(
                route.configuration_generation > 0
                    && route.endpoint_generation > 0
                    && route.configuration_digest.len() == 64
                    && route.access_policy_digest.len() == 64
                    && route.liveness_sha256.len() == 64
                    && !route.publication_manifest_id.is_empty(),
                "publication manifest route has invalid identity bounds"
            );
            anyhow::ensure!(
                identities.insert((route.route_id.clone(), route.configuration_generation)),
                "publication manifest contains a duplicate route generation"
            );
        }
        Ok(manifest)
    }

    /// Verifies and loads a static signed direct-publication manifest.
    ///
    /// Loading checks authenticity and structure only. The validity window is
    /// evaluated by [`RouteObservationProvider::observe`] against the probe
    /// time, so an operator proof that has lapsed makes direct routes
    /// unobservable without failing the runtime that is built around it.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or non-canonical base64url, an invalid
    /// Ed25519 signature, an unsupported version, a validity window that is
    /// inverted or longer than one day, duplicate route generations, or
    /// invalid bounds.
    pub fn from_signed_json(
        json: &str,
        verifying_key: &str,
        http: Arc<dyn HttpClient>,
    ) -> Result<Self> {
        let manifest = Self::parse_signed_json(json, verifying_key)?;
        Ok(Self {
            http,
            source: RouteManifestSource::Static(manifest),
        })
    }

    /// Creates a dynamically reloadable signed direct-publication manifest
    /// provider.
    ///
    /// `loader` returns `Ok(Some((fingerprint, json)))` when the underlying
    /// manifest source is readable (e.g., `(mtime+size, contents)` from a
    /// secure secret-file reader), or `Ok(None)` when unchanged. The initial
    /// manifest is validated eagerly at construction; subsequent reloads occur
    /// automatically when `fingerprint` changes so 24-hour manifests can rotate
    /// without restarting the process.
    ///
    /// # Errors
    ///
    /// Returns an error if the initial manifest cannot be read, parsed, or
    /// verified.
    #[allow(clippy::type_complexity)]
    pub fn from_reloadable_loader(
        verifying_key: String,
        http: Arc<dyn HttpClient>,
        loader: Arc<dyn Fn() -> Result<Option<(String, String)>> + Send + Sync>,
    ) -> Result<Self> {
        let (fingerprint, json) = loader()?
            .context("reloadable route publication manifest loader returned empty initial state")?;
        let manifest = Self::parse_signed_json(&json, &verifying_key)?;
        Ok(Self {
            http,
            source: RouteManifestSource::Reloadable {
                verifying_key,
                loader,
                cached: std::sync::Mutex::new(CachedRouteManifest {
                    fingerprint,
                    manifest,
                }),
            },
        })
    }

    fn current_manifest(&self) -> Result<PublicationManifestSet> {
        match &self.source {
            RouteManifestSource::Static(manifest) => Ok(manifest.clone()),
            RouteManifestSource::Reloadable {
                verifying_key,
                loader,
                cached,
            } => {
                let mut guard = cached
                    .lock()
                    .map_err(|_| anyhow::anyhow!("route publication manifest cache poisoned"))?;
                match loader() {
                    Ok(Some((fingerprint, json))) if fingerprint != guard.fingerprint => {
                        match Self::parse_signed_json(&json, verifying_key) {
                            Ok(fresh) => {
                                tracing::info!(
                                    routes = fresh.routes.len(),
                                    expires_at = fresh.expires_at,
                                    "reloaded signed route publication manifest"
                                );
                                guard.fingerprint = fingerprint;
                                guard.manifest = fresh;
                            }
                            Err(error) => {
                                tracing::warn!(
                                    error = %format!("{error:#}"),
                                    "ignoring invalid updated route publication manifest; retaining prior verified manifest"
                                );
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "failed reading updated route publication manifest; retaining prior verified manifest"
                        );
                    }
                }
                Ok(guard.manifest.clone())
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl RouteObservationProvider for SignedManifestRouteObservationProvider {
    async fn observe(
        &self,
        target: &aos_hub_db::db::RouteReconciliationTarget,
    ) -> Result<RouteProbeResult> {
        anyhow::ensure!(
            target.mode == "direct",
            "signed publication adapter only observes direct routes"
        );
        let manifest = self.current_manifest()?;
        let now = clock::now_unix_secs();
        anyhow::ensure!(
            manifest.issued_at <= now && manifest.expires_at >= now,
            "signed publication manifest is not currently valid"
        );
        let route = manifest
            .routes
            .iter()
            .find(|route| {
                route.route_id == target.id
                    && route.configuration_generation == target.configuration_generation
            })
            .context("signed publication manifest has no exact route generation")?;
        anyhow::ensure!(
            route.configuration_digest == target.configuration_digest
                && route.endpoint_id == target.endpoint_id
                && route.endpoint_generation == target.endpoint_generation
                && route.access_policy_digest == target.access_policy_digest
                && Some(route.publication_manifest_id.as_str())
                    == target.publication_manifest_id.as_deref(),
            "signed publication manifest does not match exact desired route state"
        );
        let liveness = validated_route_liveness_url(&target.canonical_url, &route.liveness_url)?;
        let body = self.http.get(liveness.as_str()).await?;
        anyhow::ensure!(
            hex::encode(Sha256::digest(&body)) == route.liveness_sha256,
            "live edge bytes do not match the signed publication manifest"
        );
        Ok(RouteProbeResult {
            route_id: route.route_id.clone(),
            configuration_generation: route.configuration_generation,
            configuration_digest: route.configuration_digest.clone(),
            endpoint_id: route.endpoint_id.clone(),
            endpoint_generation: route.endpoint_generation,
            access_policy_digest: route.access_policy_digest.clone(),
            publication_manifest_id: Some(route.publication_manifest_id.clone()),
            external_provider_kind: None,
            external_provider_resource_id: None,
            external_provider_revision: None,
            provider_configuration_observed: true,
            deployment_observed: true,
            access_observed: true,
            edge_observed: true,
        })
    }
}

pub(super) fn validated_route_liveness_url(
    canonical_url: &str,
    liveness_url: &str,
) -> Result<url::Url> {
    let canonical = url::Url::parse(canonical_url).context("route canonical URL is malformed")?;
    let liveness = url::Url::parse(liveness_url).context("manifest liveness URL is malformed")?;
    let canonical_base = canonical.path().trim_end_matches('/');
    let path_contained = liveness.path() == canonical_base
        || liveness
            .path()
            .strip_prefix(canonical_base)
            .is_some_and(|suffix| suffix.starts_with('/'));
    anyhow::ensure!(
        canonical.scheme() == liveness.scheme()
            && canonical.host_str() == liveness.host_str()
            && canonical.port_or_known_default() == liveness.port_or_known_default()
            && canonical.username().is_empty()
            && canonical.password().is_none()
            && canonical.query().is_none()
            && canonical.fragment().is_none()
            && liveness.username().is_empty()
            && liveness.password().is_none()
            && liveness.query().is_none()
            && liveness.fragment().is_none()
            && path_contained,
        "manifest liveness URL is outside the exact route origin and base path"
    );
    Ok(liveness)
}

pub(super) fn validate_route_evidence(
    target: &aos_hub_db::db::RouteReconciliationTarget,
    evidence: &RouteProbeResult,
) -> Result<()> {
    anyhow::ensure!(
        evidence.route_id == target.id
            && evidence.configuration_generation == target.configuration_generation
            && evidence.configuration_digest == target.configuration_digest
            && evidence.endpoint_id == target.endpoint_id
            && evidence.endpoint_generation == target.endpoint_generation
            && evidence.access_policy_digest == target.access_policy_digest
            && evidence.publication_manifest_id == target.publication_manifest_id
            && evidence.external_provider_kind == target.external_provider_kind
            && evidence.external_provider_resource_id == target.external_provider_resource_id
            && evidence.external_provider_revision == target.external_provider_revision
            && evidence.provider_configuration_observed
            && evidence.deployment_observed
            && evidence.access_observed
            && evidence.edge_observed,
        "delivery-route probe did not attest the exact desired topology"
    );
    Ok(())
}
