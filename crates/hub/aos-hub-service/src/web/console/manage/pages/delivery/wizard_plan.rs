//! Plans and reviews for guided route setup.

use aos_hub_api as pb;

use super::super::placements::describe::planned_or_blocked;
use super::super::placements::surface::is_complete_and_ready;
use super::access;
use super::address::{normalize_folder, normalize_hostname};
use super::describe::{audience_label, capabilities, labels};
use super::options::{HOSTNAME, Options, PROVIDER};
use crate::service::RpcError;
use crate::web::console::manage::action::{Change, Review};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::values::Values;

use pb::delivery_destination_intent::Endpoint as Destination;
use pb::delivery_endpoint_input::HostnameSource;

impl Options {
    /// Plans a Hub-served route.
    ///
    /// # Errors
    ///
    /// Returns a field correction or service failure.
    pub(super) async fn plan_hub(
        &self,
        cx: &Cx,
        values: &Values,
        key: &str,
    ) -> Result<Review, ActionError> {
        let endpoint = self
            .chosen_endpoint(values)
            .ok_or_else(|| ActionError::field("hub_endpoint", "Select an endpoint."))?;
        let folder = normalize_folder(values.get("folder"))
            .map_err(|message| ActionError::field("folder", message))?;
        let serves = values.list("serves");
        let copy = values.get("copy").to_string();
        let policy = access::read(values, &self.infrastructure);
        let url = self
            .address(values)
            .unwrap_or_else(|| "new route".to_string());

        let spec = pb::RouteSpec {
            surface: Some(self.topology.surface.reference()),
            endpoint_id: endpoint.stable_id.clone(),
            endpoint_generation: endpoint.desired_generation,
            base_path: folder,
            target: Some(pb::RouteTarget {
                target: Some(pb::route_target::Target::HubPlacement(
                    pb::HubPlacementTarget {
                        placement_name: copy.clone(),
                        delivery_kind: pb::HubDeliveryKind::Proxy as i32,
                    },
                )),
            }),
            access_policy: Some(policy.clone()),
            capabilities: Some(capabilities(&serves)),
            enabled: true,
        };
        let response = cx
            .svc
            .plan_create_route(
                cx.auth(),
                pb::PlanRouteMutationRequest {
                    stable_id: super::new_address_id(),
                    spec: Some(spec),
                    idempotency_key: key.to_string(),
                    ..Default::default()
                },
            )
            .await;
        let review = planned_or_blocked(
            response,
            format!("add route {url} for {}.", self.topology.surface.slug),
        )?
        .confirm("Add route");
        Ok(self
            .describe_draft(review, values, &url, &policy)
            .consequence("Route activates immediately and begins probing.")
            .consequence("Not advertised to clients until published.")
            .consequence("Route URL remains permanently reserved, even after deletion."))
    }

    /// Plans a provider-served delivery setup workflow.
    ///
    /// # Errors
    ///
    /// Returns a field correction or service failure.
    pub(super) async fn plan_provider(
        &self,
        cx: &Cx,
        values: &Values,
        key: &str,
    ) -> Result<Review, ActionError> {
        let policy = access::read(values, &self.infrastructure);
        let intent = pb::DeliveryDestinationIntent {
            surface: Some(self.topology.surface.reference()),
            owner_scope_key: self.topology.surface.owner_scope_key.clone(),
            endpoint: Some(self.destination(values)?),
            placement_name: values.get("copy").to_string(),
            client_base_path: match normalize_folder(values.get("prefix")) {
                Ok(prefix) if prefix.is_empty() => "/".to_string(),
                Ok(prefix) => prefix,
                Err(message) => return Err(ActionError::field("prefix", message)),
            },
            access_policy: Some(policy.clone()),
            capabilities: Some(capabilities(&values.list("serves"))),
            audiences: values.list("official"),
        };
        let response = cx
            .svc
            .plan_delivery_destination(
                cx.auth(),
                pb::PlanDeliveryDestinationRequest {
                    intent: Some(intent),
                    idempotency_key: key.to_string(),
                    ..Default::default()
                },
            )
            .await;
        if let Err(RpcError::AlreadyExists(_)) = &response
            && values.get("via") == HOSTNAME
        {
            return Err(ActionError::field(
                "hostname",
                "Hostname already registered on this Hub. Choose another or ask an admin to share it.",
            ));
        }

        let url = self
            .address(values)
            .unwrap_or_else(|| "new route".to_string());
        let mut review = planned_or_blocked(
            response,
            format!(
                "start route setup for {url} on {}.",
                self.topology.surface.slug
            ),
        )?;
        review.warnings.clear();
        let mut review = self
            .describe_draft(review, values, &url, &policy)
            .change(Change::add("Publish for", labels(&values.list("official"))))
            .consequence("Live traffic is unchanged until activation.")
            .consequence("Waits for provider verification before activation.")
            .consequence("Route URL is permanently reserved; started setups cannot be deleted.")
            .confirm("Start setup");
        if values.get("via") == HOSTNAME {
            review = review
                .change(Change::add(
                    "Domain",
                    if self.manages_domain(values.get("hostname")) {
                        "Existing managed domain"
                    } else {
                        "New domain (requires verification)"
                    },
                ))
                .warning("Configure matching DNS, TLS, and gateway settings at your provider.");
        }
        for audience in values.list("official") {
            if let Some(current) = super::published_address(&self.topology, &audience) {
                review = review.consequence(format!(
                    "Activation switches {} from {current} to {url}.",
                    audience_label(&audience)
                ));
            }
        }
        Ok(review)
    }

    fn describe_draft(
        &self,
        review: Review,
        values: &Values,
        url: &str,
        policy: &pb::DeliveryAccessPolicy,
    ) -> Review {
        let copy = values.get("copy");
        let mut review = review
            .change(Change::add("Route", url))
            .change(Change::add("Serves", labels(&values.list("serves"))))
            .change(Change::add("Replica", copy))
            .change(Change::add(
                "Access",
                access::describe(
                    Some(policy),
                    Some(&self.infrastructure),
                    self.topology.surface.public,
                ),
            ))
            .illustration(self.path(values));
        let ready = self
            .topology
            .placement(copy)
            .is_some_and(is_complete_and_ready);
        if !ready {
            review = review.warning(format!(
                "Replica {copy} is not verified complete; downloads may fail until synced."
            ));
        }
        review
    }

    fn destination(&self, values: &Values) -> Result<Destination, ActionError> {
        if values.get("via") == PROVIDER {
            let endpoint = self
                .chosen_endpoint(values)
                .ok_or_else(|| ActionError::field("provider_endpoint", "Select an endpoint."))?;
            return Ok(Destination::ExistingEndpoint(
                pb::DeliveryEndpointReference {
                    endpoint_id: endpoint.stable_id.clone(),
                    generation: endpoint.desired_generation,
                },
            ));
        }

        let network = self
            .infrastructure
            .network(values.get("network"))
            .ok_or_else(|| ActionError::field("network", "Select a network policy."))?;
        let hostname = values.get("hostname");
        let source = self.domain(hostname).map_or_else(
            || HostnameSource::Hostname(normalize_hostname(hostname)),
            |domain| HostnameSource::DomainId(domain.stable_id.clone()),
        );
        Ok(Destination::NewEndpoint(pb::DeliveryEndpointInput {
            hostname_source: Some(source),
            network_policy_id: network.stable_id.clone(),
            revision: Some(pb::EndpointRevisionSpec {
                boundary_revision: network.default_revision,
                ingress_kind: pb::EndpointIngressKind::External as i32,
                listener_configuration_ref: values.get("listener").to_string(),
                tls: Some(pb::TlsConfiguration {
                    provider: values.get("tls_provider").to_string(),
                    certificate_ref: values.get("certificate").to_string(),
                    require_client_certificate: values.flag("client_certificate"),
                }),
                probe_configuration_ref: probe(values)?,
            }),
        }))
    }
}

/// Serializes the endpoint probe signing identity in canonical JSON field order.
fn probe(values: &Values) -> Result<String, ActionError> {
    let identity = aos_hub_db::db::EndpointProbeSigningIdentity {
        provider: values.get("signer").to_string(),
        signer_secret_ref: values.get("signer_secret").to_string(),
        public_key: values.get("signer_key").to_string(),
    };
    serde_json::to_string(&identity).map_err(|error| RpcError::internal(error).into())
}
