//! Turns a finished setup draft into a plan and a review.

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
    /// Plans an address that the Hub serves itself.
    ///
    /// # Errors
    ///
    /// Returns a field correction or the service failure.
    pub(super) async fn plan_hub(
        &self,
        cx: &Cx,
        values: &Values,
        key: &str,
    ) -> Result<Review, ActionError> {
        let endpoint = self.chosen_endpoint(values).ok_or_else(|| {
            ActionError::field("hub_endpoint", "Choose a hostname from the list.")
        })?;
        let folder = normalize_folder(values.get("folder"))
            .map_err(|message| ActionError::field("folder", message))?;
        let serves = values.list("serves");
        let copy = values.get("copy").to_string();
        let policy = access::read(values, &self.infrastructure);
        let address = self
            .address(values)
            .unwrap_or_else(|| "the new address".to_string());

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
            format!(
                "make {} available at {address}.",
                self.topology.surface.slug
            ),
        )?
        .confirm("Set up address");
        Ok(self
            .describe_draft(review, values, &address, &policy)
            .consequence("The Hub starts answering on this address right away and checks that it works.")
            .consequence("Clients are only told to use it once you publish it, which is the next step.")
            .consequence("The address stays reserved for you. Nobody else can take it, even if you remove it."))
    }

    /// Plans the preparation of an address that a provider serves.
    ///
    /// # Errors
    ///
    /// Returns a field correction or the service failure.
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
        // Hostnames are unique across the whole Hub, including those that the
        // viewer isn't allowed to see.
        if let Err(RpcError::AlreadyExists(_)) = &response
            && values.get("via") == HOSTNAME
        {
            return Err(ActionError::field(
                "hostname",
                "This hostname is already registered on this Hub. If it's yours, ask an administrator to share its domain. Otherwise choose another.",
            ));
        }

        let address = self
            .address(values)
            .unwrap_or_else(|| "the new address".to_string());
        let mut review = planned_or_blocked(
            response,
            format!(
                "start setting up {address} for {}.",
                self.topology.surface.slug
            ),
        )?;
        // The service's caution assumes its own vocabulary; say it plainly.
        review.warnings.clear();
        let mut review = self
            .describe_draft(review, values, &address, &policy)
            .change(Change::add(
                "Published address for",
                labels(&values.list("official")),
            ))
            .consequence("Current downloads don't change. This only prepares the address.")
            .consequence("The Hub then waits until it sees your provider answer correctly. After that, you activate the address in a second step.")
            .consequence("The address stays reserved for you. A setup can't be deleted once it has started, only left unfinished.")
            .confirm("Start setup");
        if values.get("via") == HOSTNAME {
            review = review
                .change(Change::add(
                    "Domain",
                    if self.manages_domain(values.get("hostname")) {
                        "Uses the domain you already manage"
                    } else {
                        "Adds a new domain, which you verify next"
                    },
                ))
                .warning("The hostname has to be connected at your provider with exactly the details you entered. The Hub checks this but can't set it up for you");
        }
        for audience in values.list("official") {
            if let Some(current) = super::published_address(&self.topology, &audience) {
                review = review.consequence(format!(
                    "On activation, clients move from {current} to this address for {}.",
                    audience_label(&audience).to_lowercase()
                ));
            }
        }
        Ok(review)
    }

    /// Adds what both kinds of address have in common.
    fn describe_draft(
        &self,
        review: Review,
        values: &Values,
        address: &str,
        policy: &pb::DeliveryAccessPolicy,
    ) -> Review {
        let copy = values.get("copy");
        let mut review = review
            .change(Change::add("Address", address))
            .change(Change::add("Serves", labels(&values.list("serves"))))
            .change(Change::add("From the copy", copy))
            .change(Change::add(
                "Who can download",
                access::describe(Some(policy), Some(&self.infrastructure)),
            ))
            .illustration(self.path(values));
        let ready = self
            .topology
            .placement(copy)
            .is_some_and(is_complete_and_ready);
        if !ready {
            review = review.warning(format!(
                "The copy {copy} isn't known to be complete, so some downloads may fail. Check its contents or fill it first"
            ));
        }
        review
    }

    fn destination(&self, values: &Values) -> Result<Destination, ActionError> {
        if values.get("via") == PROVIDER {
            let endpoint = self.chosen_endpoint(values).ok_or_else(|| {
                ActionError::field("provider_endpoint", "Choose a hostname from the list.")
            })?;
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
            .ok_or_else(|| ActionError::field("network", "Choose a network from the list."))?;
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

/// Builds the signed-probe settings in the service's JSON form.
///
/// The service compares the text with its own rendering of the same type, so
/// field order matters and must not be assembled by hand.
fn probe(values: &Values) -> Result<String, ActionError> {
    let identity = aos_hub_db::db::EndpointProbeSigningIdentity {
        provider: values.get("signer").to_string(),
        signer_secret_ref: values.get("signer_secret").to_string(),
        public_key: values.get("signer_key").to_string(),
    };
    serde_json::to_string(&identity).map_err(|error| RpcError::internal(error).into())
}
