//! Shared asynchronous controller executing durable domain, route, and coordination probes.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};

use crate::web::console::ports::HttpClient;
use aos_hub_db::db::{Database, TopologyOperationRecord};
use aos_hub_model::clock;

use super::dns::{dns_target_eq, measure_domain_once};
use super::routes::{UnavailableRouteObservationProvider, validate_route_evidence};
use super::tls_probe::DomainTlsProbeVerifier;
use super::{
    DomainProbeResult, RouteObservationProvider, StorageCredentialProbeProvider,
    UnavailableStorageCredentialProbeProvider,
};

/// Shared asynchronous executor for durable domain probes.
pub struct DomainProbeController {
    pub(super) db: Arc<Database>,
    pub(super) http: Arc<dyn HttpClient>,
    pub(super) tls_verifier: DomainTlsProbeVerifier,
    pub(super) dns_json_endpoint: String,
    pub(super) probe_location: String,
    pub(super) route_observer: Arc<dyn RouteObservationProvider>,
    pub(super) storage_credential_probe: Arc<dyn StorageCredentialProbeProvider>,
}

impl DomainProbeController {
    /// Creates a controller with explicit DNS and TLS-attestation trust roots.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe resolver URL or empty probe location.
    pub fn new(
        db: Arc<Database>,
        http: Arc<dyn HttpClient>,
        tls_verifier: DomainTlsProbeVerifier,
        dns_json_endpoint: impl Into<String>,
        probe_location: impl Into<String>,
    ) -> Result<Self> {
        let dns_json_endpoint = dns_json_endpoint.into();
        aos_hub_model::url_guard::is_safe_remote_url(&dns_json_endpoint)
            .context("unsafe domain-probe DNS JSON endpoint")?;
        let endpoint = url::Url::parse(&dns_json_endpoint)
            .context("invalid domain-probe DNS JSON endpoint")?;
        anyhow::ensure!(
            endpoint.scheme() == "https",
            "DNS JSON endpoint must use HTTPS"
        );
        anyhow::ensure!(
            endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "DNS JSON endpoint cannot contain credentials, query, or fragment"
        );
        let probe_location = probe_location.into();
        anyhow::ensure!(!probe_location.is_empty(), "domain probe location is empty");
        let route_observer = Arc::new(UnavailableRouteObservationProvider);
        let storage_credential_probe = Arc::new(UnavailableStorageCredentialProbeProvider);
        Ok(Self {
            db,
            http,
            tls_verifier,
            dns_json_endpoint,
            probe_location,
            route_observer,
            storage_credential_probe,
        })
    }

    /// Creates a development-only controller bound to an explicit loopback
    /// HTTP DNS-JSON stub (`http://127.0.0.1:<port>/...`).
    ///
    /// Production callers MUST use [`DomainProbeController::new`], which
    /// enforces HTTPS and remote-URL SSRF checks.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint is not an IPv4 loopback HTTP URL with
    /// no credentials, query, or fragment, or if `probe_location` is empty.
    pub fn new_dev_loopback(
        db: Arc<Database>,
        http: Arc<dyn HttpClient>,
        tls_verifier: DomainTlsProbeVerifier,
        dns_json_endpoint: impl Into<String>,
        probe_location: impl Into<String>,
    ) -> Result<Self> {
        let dns_json_endpoint = dns_json_endpoint.into();
        let endpoint = url::Url::parse(&dns_json_endpoint)
            .context("invalid dev domain-probe DNS JSON endpoint")?;
        anyhow::ensure!(
            endpoint.scheme() == "http" && endpoint.host_str() == Some("127.0.0.1"),
            "dev loopback DNS JSON endpoint must use http://127.0.0.1"
        );
        anyhow::ensure!(
            endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "DNS JSON endpoint cannot contain credentials, query, or fragment"
        );
        let probe_location = probe_location.into();
        anyhow::ensure!(!probe_location.is_empty(), "domain probe location is empty");
        Ok(Self {
            db,
            http,
            tls_verifier,
            dns_json_endpoint,
            probe_location,
            route_observer: Arc::new(UnavailableRouteObservationProvider),
            storage_credential_probe: Arc::new(UnavailableStorageCredentialProbeProvider),
        })
    }

    /// Installs the controller-owned direct/CDN observation adapter.
    ///
    /// Without this explicit port, non-Hub route probes fail closed. Runtime
    /// shells must never substitute an origin-served self-attestation endpoint.
    #[must_use]
    pub fn with_route_observer(
        mut self,
        route_observer: Arc<dyn RouteObservationProvider>,
    ) -> Self {
        self.route_observer = route_observer;
        self
    }

    /// Installs the controller-owned, purpose-specific storage probe adapter.
    #[must_use]
    pub fn with_storage_credential_probe(
        mut self,
        probe: Arc<dyn StorageCredentialProbeProvider>,
    ) -> Self {
        self.storage_credential_probe = probe;
        self
    }

    /// Claims and executes at most `limit` due domain probes.
    pub async fn run_due(&self, limit: usize) -> Result<usize> {
        const LEASE_SECONDS: i64 = 120;
        let mut completed = reconcile_colocated_write_authorities(&self.db, limit).await?;
        let remaining = limit.saturating_sub(completed);
        let due = self
            .db
            .due_domain_probe_operations(clock::now_unix_secs() - LEASE_SECONDS, remaining)
            .await?;
        for operation in due {
            let Some(claimed) = self
                .db
                .claim_domain_probe_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    LEASE_SECONDS,
                )
                .await?
            else {
                continue;
            };
            if let Err(error) = self.run_claimed(&claimed).await {
                let now = clock::now_unix_secs();
                let detail = serde_json::json!({ "attempts": 3 }).to_string();
                let message = crate::jobs::redacted_operation_failure(&format!("{error:#}"));
                let failure_update = self
                    .db
                    .update_topology_operation(
                        &claimed.operation_id,
                        claimed.resource_version,
                        "failed",
                        0,
                        None,
                        &detail,
                        Some(&message),
                        Some(now),
                        Some(now),
                    )
                    .await;
                if let Err(update_error) = failure_update {
                    let current = self.db.topology_operation(&claimed.operation_id).await?;
                    if current.as_ref().is_some_and(|current| {
                        current.resource_version != claimed.resource_version
                            || current.state != "running"
                    }) {
                        tracing::info!(
                            operation_id = %claimed.operation_id,
                            "domain probe lease was superseded before failure recording"
                        );
                    } else {
                        return Err(update_error);
                    }
                }
            }
            completed += 1;
        }
        let remaining = limit.saturating_sub(completed);
        let due_routes = self
            .db
            .due_route_probe_operations(clock::now_unix_secs() - LEASE_SECONDS, remaining)
            .await?;
        for operation in due_routes {
            let Some(claimed) = self
                .db
                .claim_route_probe_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    LEASE_SECONDS,
                )
                .await?
            else {
                continue;
            };
            if let Err(error) = self.run_route_claimed(&claimed).await {
                tracing::warn!(
                    operation_id = %claimed.operation_id,
                    error = %format!("{error:#}"),
                    "route probe operation failed; continuing controller pass"
                );
            }
            completed += 1;
        }
        let remaining = limit.saturating_sub(completed);
        let due_credentials = self
            .db
            .due_storage_credential_probe_operations(
                clock::now_unix_secs() - LEASE_SECONDS,
                remaining,
            )
            .await?;
        for operation in due_credentials {
            let Some(claimed) = self
                .db
                .claim_storage_credential_probe_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    LEASE_SECONDS,
                )
                .await?
            else {
                continue;
            };
            if let Err(error) = self.run_storage_credential_claimed(&claimed).await {
                let now = clock::now_unix_secs();
                let message = crate::jobs::redacted_operation_failure(&format!("{error:#}"));
                let failure_update = self
                    .db
                    .update_topology_operation(
                        &claimed.operation_id,
                        claimed.resource_version,
                        "failed",
                        0,
                        Some(1),
                        &claimed.detail_json,
                        Some(&message),
                        claimed.started_at.or(Some(now)),
                        Some(now),
                    )
                    .await;
                if let Err(update_error) = failure_update {
                    let current = self.db.topology_operation(&claimed.operation_id).await?;
                    if current.as_ref().is_some_and(|current| {
                        current.resource_version != claimed.resource_version
                            || current.state != "running"
                    }) {
                        tracing::info!(
                            operation_id = %claimed.operation_id,
                            "storage credential probe lease was superseded before failure recording"
                        );
                    } else {
                        return Err(update_error);
                    }
                }
            }
            completed += 1;
        }
        let remaining = limit.saturating_sub(completed);
        let due_coordinations = self
            .db
            .due_network_policy_coordination_operations(
                clock::now_unix_secs() - LEASE_SECONDS,
                remaining,
            )
            .await?;
        for operation in due_coordinations {
            let Some(claimed) = self
                .db
                .claim_network_policy_coordination_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    LEASE_SECONDS,
                )
                .await?
            else {
                continue;
            };
            if let Err(error) = self.run_boundary_coordination_claimed(&claimed).await {
                tracing::warn!(
                    operation_id = %claimed.operation_id,
                    error = %format!("{error:#}"),
                    "boundary coordination operation failed; continuing controller pass"
                );
            }
            completed += 1;
        }
        let remaining = limit.saturating_sub(completed);
        let due_revocations = self
            .db
            .due_consumer_scope_grant_revocation_operations(
                clock::now_unix_secs() - LEASE_SECONDS,
                remaining,
            )
            .await?;
        for operation in due_revocations {
            let Some(claimed) = self
                .db
                .claim_consumer_scope_grant_revocation_operation(
                    &operation.operation_id,
                    operation.resource_version,
                    LEASE_SECONDS,
                )
                .await?
            else {
                continue;
            };
            if let Err(error) = self.run_grant_revocation_claimed(&claimed).await {
                let now = clock::now_unix_secs();
                let message = crate::jobs::redacted_operation_failure(&format!("{error:#}"));
                self.db
                    .update_topology_operation(
                        &claimed.operation_id,
                        claimed.resource_version,
                        "failed",
                        claimed.progress_current,
                        claimed.progress_total,
                        &claimed.detail_json,
                        Some(&message),
                        claimed.started_at.or(Some(now)),
                        Some(now),
                    )
                    .await?;
            }
            completed += 1;
        }
        Ok(completed)
    }

    async fn run_route_claimed(&self, operation: &TopologyOperationRecord) -> Result<()> {
        let target_ref = self
            .db
            .topology_operation_targets(&operation.operation_id)
            .await?
            .into_iter()
            .find(|target| target.role == "primary" && target.target_kind == "route")
            .context("delivery-route probe has no primary route target")?;
        let target = self
            .db
            .route_reconciliation_target(&target_ref.stable_id)
            .await?
            .context("delivery-route probe target no longer exists")?;
        anyhow::ensure!(
            target.configuration_generation == target_ref.generation_key
                && target.configuration_digest == target_ref.configuration_digest,
            "delivery-route desired state changed before its probe ran"
        );
        let now = clock::now_unix_secs();
        let internal = matches!(target.mode.as_str(), "hub_proxy" | "hub_redirect")
            && target.access_policy_kind != "external_provider";
        let observation = if internal {
            self.db
                .hub_route_state_ready(
                    &target.id,
                    target.configuration_generation,
                    &target.configuration_digest,
                )
                .await?
                .then(|| target.publication_manifest_id.clone())
                .ok_or_else(|| anyhow::anyhow!("Hub endpoint or access state is not ready"))
        } else {
            self.route_observer
                .observe(&target)
                .await
                .and_then(|evidence| {
                    validate_route_evidence(&target, &evidence)?;
                    Ok(evidence.publication_manifest_id)
                })
        };
        let (route_state, access_state, error, manifest) = match observation {
            Ok(manifest) => ("healthy", "verified", None, manifest),
            Err(error) => (
                "degraded",
                "failed",
                Some(crate::jobs::redacted_operation_failure(&format!(
                    "{error:#}"
                ))),
                None,
            ),
        };
        self.db
            .reconcile_route(
                &target.id,
                target.configuration_generation,
                &target.configuration_digest,
                &target.access_policy_digest,
                route_state,
                access_state,
                error.as_deref(),
                if target.mode == "direct" {
                    manifest.as_deref()
                } else {
                    None
                },
                now,
            )
            .await?;
        let detail = serde_json::json!({
            "routeId": target.id,
            "configurationGeneration": target.configuration_generation,
            "configurationDigest": target.configuration_digest,
            "accessPolicyDigest": target.access_policy_digest,
            "ready": error.is_none(),
            "publicationManifestId": manifest,
        })
        .to_string();
        self.db
            .update_topology_operation(
                &operation.operation_id,
                operation.resource_version,
                if error.is_none() {
                    "succeeded"
                } else {
                    "failed"
                },
                1,
                Some(1),
                &detail,
                error.as_deref(),
                operation.started_at,
                Some(now),
            )
            .await?;
        Ok(())
    }

    async fn run_claimed(&self, operation: &TopologyOperationRecord) -> Result<()> {
        let target = self
            .db
            .topology_operation_targets(&operation.operation_id)
            .await?
            .into_iter()
            .find(|target| target.role == "primary" && target.target_kind == "domain")
            .context("domain probe has no primary domain target")?;
        let domain = self
            .db
            .delivery_domain(&target.stable_id)
            .await?
            .context("domain probe target no longer exists")?;
        anyhow::ensure!(
            target.generation_key == domain.resource_version,
            "domain desired state changed before its probe ran"
        );
        let evidence = self
            .measure_domain(
                &operation.operation_id,
                target.generation_key,
                domain.id,
                &domain.hostname,
            )
            .await?;
        let dns_state = match domain.dns_configuration_json.as_deref() {
            None => "unconfigured",
            Some(json) => {
                let desired: aos_hub_db::db::DeliveryDnsConfigurationSpec =
                    serde_json::from_str(json)?;
                let expected = match desired {
                    aos_hub_db::db::DeliveryDnsConfigurationSpec::HubManaged { target, .. } => {
                        target
                    }
                    aos_hub_db::db::DeliveryDnsConfigurationSpec::External { expected_target } => {
                        expected_target
                    }
                };
                if evidence
                    .dns_records
                    .iter()
                    .any(|record| dns_target_eq(&record.target, &expected))
                {
                    "verified"
                } else {
                    "failed"
                }
            }
        };
        let certificate_state = match domain.certificate_configuration_json.as_deref() {
            None => "unconfigured",
            // The HTTPS client independently validates hostname coverage,
            // trust, and validity on this exact connection. Neither reqwest nor
            // Worker Fetch exposes portable leaf-certificate metadata, so the
            // responder deliberately makes no self-attested fingerprint,
            // issuer-mode, SAN, or configuration-digest claims.
            Some(_) if evidence.tls_handshake_valid => "active",
            Some(_) => "failed",
        };
        let error = match (dns_state == "failed", certificate_state == "failed") {
            (true, true) => Some("DNS target and TLS verification did not match desired state"),
            (true, false) => Some("DNS target did not match desired state"),
            (false, true) => Some("TLS verification failed"),
            (false, false) => None,
        };
        let evidence_json = serde_json::to_string(&serde_json::json!({
            "dnsRecords": evidence.dns_records,
            "tlsHandshakeValid": evidence.tls_handshake_valid,
            "responderEndpointId": evidence.responder_endpoint_id,
            "responderEndpointGeneration": evidence.responder_endpoint_generation,
            "responderKeyIdentitySha256": evidence.responder_key_identity_sha256,
            "observedAt": evidence.observed_at,
            "probeLocation": evidence.probe_location,
        }))?;
        let digest = hex::encode(Sha256::digest(evidence_json.as_bytes()));
        self.db
            .complete_delivery_domain_probe(
                &operation.operation_id,
                operation.resource_version,
                &domain.stable_id,
                dns_state,
                certificate_state,
                error,
                domain.resource_version,
                &evidence_json,
                &digest,
                &evidence.probe_location,
                evidence.observed_at,
                &evidence.responder_endpoint_id,
                evidence.responder_endpoint_generation,
            )
            .await?;
        Ok(())
    }

    async fn measure_domain(
        &self,
        operation_id: &str,
        generation: i64,
        domain_id: i64,
        hostname: &str,
    ) -> Result<DomainProbeResult> {
        let (endpoint_id, endpoint_generation, signing_identity) =
            self.db.domain_probe_signing_identity(domain_id).await?;
        let mut last_error = None;
        for attempt in 0..3 {
            let nonce = self
                .db
                .issue_domain_probe_challenge(
                    operation_id,
                    generation,
                    attempt,
                    &endpoint_id,
                    endpoint_generation,
                    clock::now_unix_secs(),
                )
                .await?;
            match measure_domain_once(
                self.http.as_ref(),
                &self.tls_verifier,
                hostname,
                &nonce,
                &endpoint_id,
                endpoint_generation,
                &signing_identity,
                &self.dns_json_endpoint,
                &self.probe_location,
            )
            .await
            {
                Ok(evidence) => return Ok(evidence),
                Err(error) => {
                    last_error = Some(error);
                    if attempt < 2 {
                        clock::sleep(std::time::Duration::from_millis(100 * (attempt + 1) as u64))
                            .await;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("domain probe did not run")))
    }
}

/// Confirms pending authority moves that remain on one physical binding.
///
/// A same-binding move changes only the Hub-selected placement prefix. The
/// guarded authority CAS is therefore the physical fencing operation: no
/// external provider has a writer lease or policy to update. Cross-binding
/// moves remain pending for an authenticated external controller report.
pub(crate) async fn reconcile_colocated_write_authorities(
    db: &Database,
    limit: usize,
) -> Result<usize> {
    let pending = db.pending_surface_write_authorities(limit).await?;
    let mut reconciled = 0;
    for authority in pending {
        let Some(observed_id) = authority.observed_placement_id else {
            continue;
        };
        let desired = db
            .surface_placement(authority.desired_placement_id)
            .await?
            .context("pending write-authority desired placement disappeared")?;
        let observed = db
            .surface_placement(observed_id)
            .await?
            .context("pending write-authority observed placement disappeared")?;
        if desired.binding_id != observed.binding_id {
            continue;
        }
        // PUB-A1: Persist the per-surface fenced generation floor before
        // confirming promotion through `confirm_surface_write_authority_after_fence`.
        let confirmed = async {
            let fenced_generation = db
                .record_surface_write_authority_fence(
                    authority.id,
                    authority.desired_generation,
                    None,
                )
                .await?;
            db.confirm_surface_write_authority_after_fence(
                authority.id,
                authority.resource_version,
                authority.desired_generation,
                fenced_generation,
                None,
            )
            .await
        }
        .await;
        match confirmed {
            Ok(_) => reconciled += 1,
            Err(error) => {
                let current = db.surface_write_authority_by_id(authority.id).await?;
                if current.as_ref().is_some_and(|current| {
                    current.resource_version != authority.resource_version
                        || current.reconciliation_state != "pending"
                }) {
                    tracing::info!(
                        authority_id = authority.id,
                        "write-authority generation was superseded during reconciliation"
                    );
                } else {
                    return Err(error);
                }
            }
        }
    }
    Ok(reconciled)
}
