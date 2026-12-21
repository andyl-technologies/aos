//! Shared delivery infrastructure that addresses are built from.
//!
//! An address combines an endpoint (a hostname and how it's reached), often a
//! gateway (a provider's connection to storage), and a stored copy. Each is
//! optional to see, so missing access leaves a list empty instead of failing
//! the page.

use std::collections::BTreeMap;

use aos_hub_api as pb;

use super::super::placements::surface::{Surface, Topology, bindings, without_access};
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui;

use pb::EndpointIngressKind as Ingress;
use pb::endpoint_host::Host;

/// Everything that an address of this registry or cache may use.
#[derive(Debug, Default)]
pub(super) struct Infrastructure {
    /// Hostnames and how they're reached.
    pub(super) endpoints: Vec<pb::Endpoint>,
    /// Connections from a provider to storage.
    pub(super) gateways: Vec<pb::Gateway>,
    /// Hostnames owned by the organization.
    pub(super) domains: Vec<pb::Domain>,
    /// Networks that can reach an endpoint.
    pub(super) networks: Vec<pb::NetworkPolicy>,
    /// Storage connections.
    pub(super) bindings: Vec<pb::Binding>,
    /// Hostname by domain ID, including shared domains that aren't listed.
    hostnames: BTreeMap<String, String>,
}

impl Infrastructure {
    /// Loads what the viewer may see.
    ///
    /// # Errors
    ///
    /// Returns service failures other than missing access.
    pub(super) async fn load(cx: &Cx, surface: &Surface) -> Result<Self, PageError> {
        let scope = &surface.owner_scope_key;
        let mut infrastructure = Self::default();
        if cx.allows("endpoint.read") {
            infrastructure.endpoints = endpoints(cx, scope).await?;
        }
        if cx.allows("gateway.read") {
            infrastructure.gateways = gateways(cx, scope).await?;
        }
        if cx.allows("domain.read") {
            infrastructure.domains = domains(cx, scope).await?;
        }
        if cx.allows("network_policy.read") {
            infrastructure.networks = networks(cx, scope).await?;
        }
        if cx.allows("binding.read") {
            infrastructure.bindings = bindings(cx, surface).await?;
        }
        infrastructure.hostnames = infrastructure
            .domains
            .iter()
            .map(|domain| (domain.stable_id.clone(), domain.hostname.clone()))
            .collect();
        infrastructure.name_shared_domains(cx).await;
        Ok(infrastructure)
    }

    /// Looks up hostnames of shared endpoints whose domains belong elsewhere.
    ///
    /// A failure only costs a friendlier label, so it is ignored.
    async fn name_shared_domains(&mut self, cx: &Cx) {
        for endpoint in &self.endpoints {
            let Some(Host::DomainId(id)) = host(endpoint) else {
                continue;
            };
            if self.hostnames.contains_key(id) {
                continue;
            }
            let request = pb::GetTopologyResourceRequest {
                stable_id: id.clone(),
            };
            if let Ok(response) = cx.svc.get_domain(cx.auth(), request).await
                && let Some(domain) = response.domain
            {
                self.hostnames.insert(id.clone(), domain.hostname);
            }
        }
    }

    /// Finds an endpoint by its ID.
    pub(super) fn endpoint(&self, id: &str) -> Option<&pb::Endpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.stable_id == id)
    }

    /// Finds a gateway by its ID.
    pub(super) fn gateway(&self, id: &str) -> Option<&pb::Gateway> {
        self.gateways.iter().find(|gateway| gateway.stable_id == id)
    }

    /// Returns an endpoint's origin, such as `https://cdn.example.com`.
    ///
    /// Shared endpoints may hide their hostname, in which case an address that
    /// already uses the endpoint reveals it.
    pub(super) fn origin(&self, topology: &Topology, endpoint: &pb::Endpoint) -> Option<String> {
        let name = match host(endpoint)? {
            Host::DomainId(id) => self.hostnames.get(id).cloned(),
            Host::Ipv4(bytes) => <[u8; 4]>::try_from(bytes.as_ref())
                .ok()
                .map(|octets| std::net::Ipv4Addr::from(octets).to_string()),
            Host::Ipv6(bytes) => <[u8; 16]>::try_from(bytes.as_ref())
                .ok()
                .map(|octets| format!("[{}]", std::net::Ipv6Addr::from(octets))),
        };
        name.map(|name| origin_of(&endpoint.scheme, &name, endpoint.effective_port))
            .or_else(|| origin_in_use(topology, &endpoint.stable_id))
    }

    /// Returns a label for an endpoint that is never a bare ID.
    pub(super) fn endpoint_label(&self, topology: &Topology, endpoint: &pb::Endpoint) -> String {
        self.origin(topology, endpoint)
            .unwrap_or_else(|| "Shared endpoint (hostname hidden)".to_string())
    }

    /// Offers endpoints that accept `delivery`.
    pub(super) fn endpoint_choices(
        &self,
        topology: &Topology,
        delivery: Option<Delivery>,
    ) -> Vec<Choice> {
        self.endpoints
            .iter()
            .filter(|endpoint| delivery.is_none_or(|delivery| delivery.suits(endpoint)))
            .map(|endpoint| {
                let used = topology
                    .routes
                    .iter()
                    .filter(|route| {
                        route
                            .spec
                            .as_ref()
                            .is_some_and(|spec| spec.endpoint_id == endpoint.stable_id)
                    })
                    .count();
                let mut about = match ingress(endpoint) {
                    Ingress::Hub => "served by the Hub".to_string(),
                    Ingress::External => "served by a CDN or provider".to_string(),
                    Ingress::Layer7 => "served by the Hub or a provider".to_string(),
                    Ingress::Unspecified => "not set up yet".to_string(),
                };
                if used > 0 {
                    about.push_str(", already used here");
                }
                if !is_endpoint_ready(endpoint) {
                    about.push_str(", not confirmed to work yet");
                }
                Choice::new(&endpoint.stable_id, self.endpoint_label(topology, endpoint))
                    .about(about)
            })
            .collect()
    }

    /// Picks an endpoint to preselect: the preferred one if it suits, then one
    /// that works, then any.
    pub(super) fn suggested_endpoint(&self, delivery: Delivery, preferred: &str) -> String {
        let suitable = || {
            self.endpoints
                .iter()
                .filter(move |endpoint| delivery.suits(endpoint))
        };
        suitable()
            .find(|endpoint| endpoint.stable_id == preferred)
            .or_else(|| suitable().find(|endpoint| is_endpoint_ready(endpoint)))
            .or_else(|| suitable().next())
            .map(|endpoint| endpoint.stable_id.clone())
            .unwrap_or_default()
    }

    /// Suggests a folder on an endpoint that this surface doesn't use yet.
    pub(super) fn free_folder(&self, topology: &Topology, endpoint_id: &str) -> String {
        let base = format!("/{}", topology.surface.slug);
        let origin = self
            .endpoint(endpoint_id)
            .and_then(|endpoint| self.origin(topology, endpoint))
            .unwrap_or_default();
        let is_free = |folder: &String| {
            let address = format!("{origin}{folder}");
            !topology
                .routes
                .iter()
                .any(|route| route.canonical_rendered_url == address)
        };
        std::iter::once(base.clone())
            .chain((2..100).map(|number| format!("{base}-{number}")))
            .find(is_free)
            .unwrap_or(base)
    }

    /// Names a storage connection, or returns an empty string.
    pub(super) fn binding_name(&self, id: &str) -> String {
        self.bindings
            .iter()
            .find(|binding| binding.stable_id == id)
            .and_then(|binding| binding.spec.as_ref())
            .map(|spec| spec.name.clone())
            .unwrap_or_default()
    }

    /// Describes a gateway by what it connects.
    pub(super) fn gateway_label(&self, topology: &Topology, gateway: &pb::Gateway) -> String {
        let desired = gateway.desired.clone().unwrap_or_default();
        let origin = self
            .endpoint(&desired.endpoint_id)
            .and_then(|endpoint| self.origin(topology, endpoint))
            .or_else(|| origin_in_use(topology, &desired.endpoint_id))
            .unwrap_or_else(|| "Shared endpoint".to_string());
        let path = desired.client_base_path.trim_end_matches('/');
        let storage = self.binding_name(&desired.binding_id);
        if storage.is_empty() {
            format!("{origin}{path}")
        } else {
            format!("{origin}{path} from {storage}")
        }
    }

    /// Offers gateways that are turned on.
    pub(super) fn gateway_choices(&self, topology: &Topology) -> Vec<Choice> {
        self.gateways
            .iter()
            .filter(|gateway| gateway.enabled)
            .map(|gateway| {
                let about = if gateway.reconciliation_state == "ready" {
                    "working".to_string()
                } else {
                    ui::humanize(&gateway.reconciliation_state).to_lowercase()
                };
                Choice::new(&gateway.stable_id, self.gateway_label(topology, gateway)).about(about)
            })
            .collect()
    }

    /// Offers networks, with the open internet first.
    pub(super) fn network_choices(&self) -> Vec<Choice> {
        let mut networks: Vec<_> = self.networks.iter().collect();
        networks.sort_by_key(|network| (!is_open(network), network.name.clone()));
        networks
            .into_iter()
            .map(|network| {
                let about = if is_open(network) {
                    "anyone on the internet can connect".to_string()
                } else {
                    format!(
                        "{}, only from inside it",
                        ui::humanize(&network.kind).to_lowercase()
                    )
                };
                Choice::new(&network.stable_id, &network.name).about(about)
            })
            .collect()
    }

    /// Finds a network by its ID.
    pub(super) fn network(&self, id: &str) -> Option<&pb::NetworkPolicy> {
        self.networks.iter().find(|network| network.stable_id == id)
    }
}

/// Who sends the bytes for an address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Delivery {
    /// The Hub, or a redirect that the Hub answers with.
    Hub,
    /// A CDN or storage provider, without the Hub in between.
    Provider,
}

impl Delivery {
    /// Returns whether an endpoint can deliver this way.
    pub(super) fn suits(self, endpoint: &pb::Endpoint) -> bool {
        match (self, ingress(endpoint)) {
            (_, Ingress::Layer7)
            | (Self::Hub, Ingress::Hub)
            | (Self::Provider, Ingress::External) => true,
            _ => false,
        }
    }
}

/// Returns how an endpoint's traffic arrives.
pub(super) fn ingress(endpoint: &pb::Endpoint) -> Ingress {
    endpoint
        .desired
        .as_ref()
        .map_or(Ingress::Unspecified, |desired| desired.ingress_kind())
}

/// Returns whether the Hub has seen an endpoint work as configured.
pub(super) fn is_endpoint_ready(endpoint: &pb::Endpoint) -> bool {
    endpoint.observed.as_ref().is_some_and(|observed| {
        observed.observed_generation == endpoint.desired_generation && observed.state == "healthy"
    })
}

/// Returns whether a network is the open internet.
pub(super) fn is_open(network: &pb::NetworkPolicy) -> bool {
    network.kind == "public"
}

fn host(endpoint: &pb::Endpoint) -> Option<&Host> {
    endpoint.host.as_ref()?.host.as_ref()
}

/// Joins an origin, leaving out the port that its scheme implies.
fn origin_of(scheme: &str, host: &str, port: u32) -> String {
    match (scheme, port) {
        ("https", 0 | 443) | ("http", 0 | 80) => format!("{scheme}://{host}"),
        _ => format!("{scheme}://{host}:{port}"),
    }
}

/// Recovers an endpoint's origin from an address that already uses it.
fn origin_in_use(topology: &Topology, endpoint_id: &str) -> Option<String> {
    topology
        .routes
        .iter()
        .find(|route| {
            route
                .spec
                .as_ref()
                .is_some_and(|spec| spec.endpoint_id == endpoint_id)
        })
        .and_then(|route| url::Url::parse(&route.canonical_rendered_url).ok())
        .map(|url| url.origin().ascii_serialization())
}

fn list(scope: &str, page_token: String) -> pb::ListTopologyResourcesRequest {
    pb::ListTopologyResourcesRequest {
        owner_scope_key: scope.to_string(),
        page_size: PAGE_SIZE,
        page_token,
        include_granted: true,
    }
}

async fn endpoints(cx: &Cx, scope: &str) -> Result<Vec<pb::Endpoint>, RpcError> {
    let endpoints = collect(|page_token| {
        let request = list(scope, page_token);
        async move {
            let page = cx.svc.list_endpoints(cx.auth(), request).await?;
            Ok((page.endpoints, page.next_page_token))
        }
    })
    .await;
    without_access(endpoints)
}

async fn networks(cx: &Cx, scope: &str) -> Result<Vec<pb::NetworkPolicy>, RpcError> {
    let networks = collect(|page_token| {
        let request = list(scope, page_token);
        async move {
            let page = cx.svc.list_network_policies(cx.auth(), request).await?;
            Ok((page.network_policies, page.next_page_token))
        }
    })
    .await;
    without_access(networks)
}

async fn gateways(cx: &Cx, scope: &str) -> Result<Vec<pb::Gateway>, RpcError> {
    let gateways = collect(|page_token| {
        let request = pb::ListGatewaysRequest {
            binding: None,
            page_size: PAGE_SIZE,
            page_token,
            owner_scope_key: scope.to_string(),
            include_granted: true,
        };
        async move {
            let page = cx.svc.list_gateways(cx.auth(), request).await?;
            Ok((page.gateways, page.next_page_token))
        }
    })
    .await;
    without_access(gateways)
}

async fn domains(cx: &Cx, scope: &str) -> Result<Vec<pb::Domain>, RpcError> {
    let domains = collect(|page_token| {
        let request = pb::ListDomainsRequest {
            owner_scope_key: scope.to_string(),
            page_size: PAGE_SIZE,
            page_token,
        };
        async move {
            let page = cx.svc.list_domains(cx.auth(), request).await?;
            Ok((page.domains, page.next_page_token))
        }
    })
    .await;
    without_access(domains)
}

#[cfg(test)]
pub(super) mod fixtures {
    //! Small infrastructure for tests of the delivery pages.

    use super::*;

    /// Builds an HTTPS endpoint named by a domain with the same ID.
    pub(crate) fn endpoint(id: &str, ingress: Ingress) -> pb::Endpoint {
        pb::Endpoint {
            stable_id: id.into(),
            scheme: "https".into(),
            effective_port: 443,
            desired_generation: 1,
            host: Some(pb::EndpointHost {
                host: Some(Host::DomainId(id.into())),
            }),
            desired: Some(pb::EndpointRevisionSpec {
                ingress_kind: ingress as i32,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Builds infrastructure whose hostnames are `<id>.example.com`.
    pub(crate) fn infrastructure(endpoints: Vec<pb::Endpoint>) -> Infrastructure {
        let hostnames = endpoints
            .iter()
            .map(|endpoint| {
                (
                    endpoint.stable_id.clone(),
                    format!("{}.example.com", endpoint.stable_id),
                )
            })
            .collect();
        Infrastructure {
            endpoints,
            hostnames,
            ..Infrastructure::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::placements::surface::fixtures::topology;
    use super::fixtures::{endpoint, infrastructure};
    use super::*;

    #[test]
    fn origins_leave_out_implied_ports() {
        assert_eq!(origin_of("https", "a.example", 443), "https://a.example");
        assert_eq!(
            origin_of("http", "a.example", 8080),
            "http://a.example:8080"
        );
    }

    #[test]
    fn endpoints_are_offered_only_for_deliveries_they_support() {
        let shared = infrastructure(vec![
            endpoint("hub", Ingress::Hub),
            endpoint("cdn", Ingress::External),
            endpoint("both", Ingress::Layer7),
        ]);
        let state = topology(Vec::new(), "");
        let labels = |delivery| {
            shared
                .endpoint_choices(&state, Some(delivery))
                .into_iter()
                .map(|choice| choice.value)
                .collect::<Vec<_>>()
        };
        assert_eq!(labels(Delivery::Hub), ["hub", "both"]);
        assert_eq!(labels(Delivery::Provider), ["cdn", "both"]);
    }

    #[test]
    fn a_hidden_hostname_never_shows_an_id() {
        let mut shared = infrastructure(vec![endpoint("secret-id", Ingress::Hub)]);
        shared.hostnames.clear();
        let label = shared.endpoint_label(&topology(Vec::new(), ""), &shared.endpoints[0]);
        assert!(!label.contains("secret-id"));
    }
}
