//! What a setup can choose from, and what each answer leads to.
//!
//! The form, its live preview, its checks, and the review all ask [`Options`],
//! so they can't disagree about the resulting address.

use aos_hub_api as pb;
use aos_hub_ui::{DeliverySetupAccess, delivery_public_path, delivery_setup_access};
use maud::{Html, html};

use super::super::placements::describe::copy_choices;
use super::super::placements::surface::{Topology, desired_state, infrastructure_href, kind};
use super::access::{self, AccessForm};
use super::address::{check_folder, normalize_folder, normalize_hostname};
use super::describe::{audience_label, copy_stops, host_of, hub_stop};
use super::infra::{Delivery, Infrastructure, is_endpoint_ready};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Suggestion};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::Tone;
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop, Task};

/// The Hub serves an address on one of its own endpoints.
pub(super) const HUB: &str = "hub";
/// A provider serves an address on an endpoint that exists.
pub(super) const PROVIDER: &str = "provider";
/// A provider serves an address on a hostname that is new here.
pub(super) const HOSTNAME: &str = "hostname";

/// What the viewer can choose from.
pub(super) struct Options {
    /// Storage and existing addresses.
    pub(super) topology: Topology,
    /// Endpoints, networks, and domains.
    pub(super) infrastructure: Infrastructure,
    /// What the viewer may set up.
    access: DeliverySetupAccess,
    /// The organization's preferred endpoint; empty when none is set.
    preferred_endpoint: String,
}

impl Options {
    /// Loads everything the setup needs.
    ///
    /// # Errors
    ///
    /// Returns the failure to load storage or infrastructure.
    pub(super) async fn load(cx: &Cx) -> Result<Self, PageError> {
        let topology = Topology::load(cx).await?;
        let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
        Ok(Self {
            access: delivery_setup_access(cx.permissions()),
            preferred_endpoint: preferred_endpoint(cx).await,
            topology,
            infrastructure,
        })
    }

    /// Offers endpoints that suit who does the serving.
    pub(super) fn endpoints(&self, delivery: Delivery) -> Vec<Choice> {
        self.infrastructure
            .endpoint_choices(&self.topology, Some(delivery))
    }

    /// Returns the ways to serve an address that can work right now.
    pub(super) fn ways(&self) -> Vec<&'static str> {
        if self.copies().is_empty() {
            return Vec::new();
        }
        let mut ways = Vec::new();
        if !self.endpoints(Delivery::Hub).is_empty() {
            ways.push(HUB);
        }
        if self.access.can_use_existing_endpoint && !self.endpoints(Delivery::Provider).is_empty() {
            ways.push(PROVIDER);
        }
        if self.can_add_hostname() && !self.infrastructure.networks.is_empty() {
            ways.push(HOSTNAME);
        }
        ways
    }

    fn can_add_hostname(&self) -> bool {
        self.access.can_create_hostname_endpoint || self.access.can_create_managed_domain_endpoint
    }

    /// Recommends what needs the least work and suits who may download.
    pub(super) fn recommended_way(&self) -> &'static str {
        let ways = self.ways();
        let works = |delivery: Delivery| {
            self.infrastructure
                .endpoints
                .iter()
                .any(|endpoint| delivery.suits(endpoint) && is_endpoint_ready(endpoint))
        };
        // Only the Hub can check who may see private content by itself.
        let order: &[&'static str] = if self.topology.surface.public && works(Delivery::Provider) {
            &[PROVIDER, HUB, HOSTNAME]
        } else {
            &[HUB, PROVIDER, HOSTNAME]
        };
        order
            .iter()
            .copied()
            .find(|way| ways.contains(way))
            .unwrap_or(HUB)
    }

    /// Picks the endpoint to preselect: the organization's choice, then one
    /// that works, then any.
    pub(super) fn recommended_endpoint(&self, delivery: Delivery) -> String {
        self.infrastructure
            .suggested_endpoint(delivery, &self.preferred_endpoint)
    }

    /// Offers copies that can answer any request.
    pub(super) fn copies(&self) -> Vec<Choice> {
        copy_choices(
            &self.topology,
            self.topology
                .placements
                .iter()
                .filter(|copy| kind(copy) == "complete" && desired_state(copy) == "active"),
        )
    }

    /// Picks the main copy, or else one that is known to be complete.
    pub(super) fn recommended_copy(&self) -> String {
        let copies = self.copies();
        self.topology
            .writer()
            .filter(|writer| copies.iter().any(|copy| copy.value == *writer))
            .map(str::to_string)
            .or_else(|| {
                self.topology
                    .sources()
                    .find(|source| copies.iter().any(|copy| copy.value == source.name))
                    .map(|source| source.name.clone())
            })
            .or_else(|| copies.first().map(|copy| copy.value.clone()))
            .unwrap_or_default()
    }

    /// Explains what's missing when no way to serve an address can work.
    pub(super) fn nothing_usable(&self, cx: &Cx) -> Html {
        let mut tasks = Vec::new();
        if self.copies().is_empty() {
            tasks.push(Task {
                title: "Store the content somewhere".into(),
                about: "An address serves a full, active copy, and there isn't one yet.".into(),
                done: false,
                action: Some(("Open storage".into(), cx.page_href("placements"))),
            });
        }
        if self.infrastructure.endpoints.is_empty() {
            tasks.push(Task {
                title: "Get an endpoint".into(),
                about: "An endpoint is a hostname that the Hub or a provider answers on. Add one, or ask an administrator to share one with you.".into(),
                done: false,
                action: Some(("Open endpoints".into(), infrastructure_href(cx, "endpoints"))),
            });
        }
        if self.can_add_hostname() && self.infrastructure.networks.is_empty() {
            tasks.push(Task {
                title: "Or get a network, to use a new hostname".into(),
                about: "A network says who can connect to a hostname, such as the whole internet."
                    .into(),
                done: false,
                action: Some((
                    "Open networks".into(),
                    infrastructure_href(cx, "network-policies"),
                )),
            });
        }
        if !self.can_add_hostname() {
            tasks.push(Task {
                title: "Or get more access, to use a new hostname".into(),
                about: "That needs permission to manage gateways, endpoints, and domains, and to view networks and storage bindings.".into(),
                done: false,
                action: None,
            });
        }
        html! {
            p { "This needs a little preparation first." }
            (viz::checklist(&tasks))
        }
    }

    /// Returns which ways to limit access apply here.
    pub(super) fn access_form(&self) -> AccessForm {
        AccessForm {
            sign_in: true,
            public: self.topology.surface.public,
        }
    }

    /// Suggests managed domains that aren't in use yet.
    pub(super) fn suggested_hostnames(&self, query: &str) -> Vec<Suggestion> {
        let query = normalize_hostname(query);
        self.infrastructure
            .domains
            .iter()
            .filter(|domain| domain.hostname.contains(&query))
            .filter(|domain| self.endpoint_on(&domain.hostname).is_none())
            .take(8)
            .map(|domain| {
                let verified = domain
                    .observed
                    .as_ref()
                    .is_some_and(|observed| observed.dns_state == "verified");
                Suggestion {
                    value: domain.hostname.clone(),
                    label: domain.hostname.clone(),
                    about: if verified {
                        "Yours, verified"
                    } else {
                        "Yours, not verified yet"
                    }
                    .into(),
                }
            })
            .collect()
    }

    /// Finds an endpoint that already answers on a hostname.
    fn endpoint_on(&self, hostname: &str) -> Option<&pb::Endpoint> {
        let wanted = format!("https://{}", normalize_hostname(hostname));
        self.infrastructure.endpoints.iter().find(|endpoint| {
            self.infrastructure
                .origin(&self.topology, endpoint)
                .as_deref()
                == Some(&wanted)
        })
    }

    /// Returns the existing endpoint a draft uses, if it uses one.
    pub(super) fn chosen_endpoint(&self, values: &Values) -> Option<&pb::Endpoint> {
        let id = match values.get("via") {
            HUB => values.get("hub_endpoint"),
            PROVIDER => values.get("provider_endpoint"),
            _ => return None,
        };
        self.infrastructure.endpoint(id)
    }

    /// Works out the final address, as soon as the draft says enough.
    pub(super) fn address(&self, values: &Values) -> Option<String> {
        let origin = if values.get("via") == HOSTNAME {
            let hostname = normalize_hostname(values.get("hostname"));
            if hostname.is_empty() {
                return None;
            }
            format!("https://{hostname}")
        } else {
            self.infrastructure
                .origin(&self.topology, self.chosen_endpoint(values)?)?
        };
        let path = if values.get("via") == HUB {
            normalize_folder(values.get("folder")).ok()?
        } else {
            let copy = self.topology.placement(values.get("copy"))?;
            let prefix = normalize_folder(values.get("prefix")).ok()?;
            let path = delivery_public_path(&prefix, &copy.prefix);
            path.trim_end_matches('/').to_string()
        };
        Some(format!("{origin}{path}"))
    }

    /// Suggests a folder on the recommended endpoint that isn't taken yet.
    pub(super) fn free_folder(&self) -> String {
        self.infrastructure
            .free_folder(&self.topology, &self.recommended_endpoint(Delivery::Hub))
    }

    /// Fills in what the form suggests, so the first preview isn't empty.
    pub(super) fn with_defaults(&self, values: &Values) -> Values {
        if values.submitted() {
            return values.clone();
        }
        let mut draft = values.clone();
        let defaults = [
            ("via", self.recommended_way().to_string()),
            ("hub_endpoint", self.recommended_endpoint(Delivery::Hub)),
            (
                "provider_endpoint",
                self.recommended_endpoint(Delivery::Provider),
            ),
            ("folder", self.free_folder()),
            ("copy", self.recommended_copy()),
        ];
        for (name, value) in defaults {
            if !draft.contains(name) {
                draft.set(name, value);
            }
        }
        draft
    }

    /// Checks answers against each other and against what exists.
    pub(super) fn errors(&self, values: &Values) -> Errors {
        let mut errors = Errors::new();
        let way = values.get("via");
        let serves = values.list("serves");
        let address = self.address(values);

        if way == HUB {
            let container = serves.iter().any(|key| key == "oci");
            check_folder(
                "folder",
                values.get("folder"),
                address.as_deref(),
                &self.topology,
                &mut errors,
            );
            let has_folder =
                normalize_folder(values.get("folder")).is_ok_and(|path| !path.is_empty());
            if container && has_folder {
                errors.insert(
                    "folder".into(),
                    "Container images only work without a folder. Leave this empty, or serve them from another address.".into(),
                );
            }
        } else {
            check_folder(
                "prefix",
                values.get("prefix"),
                address.as_deref(),
                &self.topology,
                &mut errors,
            );
            if serves.iter().any(|key| key == "oci") {
                errors.insert(
                    "serves".into(),
                    "Only the Hub can serve container images. Set up a separate address for them."
                        .into(),
                );
            }
            let official = values.list("official");
            if let Some(extra) = official.iter().find(|key| !serves.contains(key)) {
                errors.insert(
                    "official".into(),
                    format!(
                        "This address doesn't serve {}. Add it above, or clear it here.",
                        audience_label(extra).to_lowercase()
                    ),
                );
            }
            if values.get("access") == "sign_in" {
                errors.insert(
                    "access".into(),
                    "The Hub can't check sign-ins when a provider serves the files. Let the provider check, or serve the address from the Hub.".into(),
                );
            }
        }

        if way == HOSTNAME {
            self.hostname_errors(values, &mut errors);
        }
        access::check(values, self.access_form(), &mut errors);
        errors
    }

    fn hostname_errors(&self, values: &Values, errors: &mut Errors) {
        let hostname = values.get("hostname");
        if let Some(endpoint) = self.endpoint_on(hostname) {
            let advice = if Delivery::Provider.suits(endpoint) {
                "This hostname is already set up. Go back and choose the provider that's already connected."
            } else {
                "The Hub already answers on this hostname. Choose a different one for your provider."
            };
            errors.insert("hostname".into(), advice.into());
        } else if !self.manages_domain(hostname) && !self.access.can_create_hostname_endpoint {
            errors.insert(
                "hostname".into(),
                "You can only use domains that are already listed. Choose one of the suggestions."
                    .into(),
            );
        }
        if !is_public_key(values.get("signer_key")) {
            errors.insert(
                "signer_key".into(),
                "Enter the 43-character public key, without spaces or an = at the end.".into(),
            );
        }
    }

    /// Returns whether a hostname is a domain the organization manages.
    pub(super) fn manages_domain(&self, hostname: &str) -> bool {
        self.domain(hostname).is_some()
    }

    /// Finds the managed domain for a hostname.
    pub(super) fn domain(&self, hostname: &str) -> Option<&pb::Domain> {
        let hostname = normalize_hostname(hostname);
        self.infrastructure
            .domains
            .iter()
            .find(|domain| normalize_hostname(&domain.hostname) == hostname)
    }

    /// Draws the request path for a draft.
    pub(super) fn path(&self, values: &Values) -> Html {
        let host = match values.get("via") {
            HOSTNAME => normalize_hostname(values.get("hostname")),
            _ => self
                .address(values)
                .map(|address| host_of(&address))
                .unwrap_or_default(),
        };
        let mut stops = vec![
            if host.is_empty() {
                Stop::missing("Request to")
            } else {
                Stop::new("Request to", host, Tone::Good)
            },
            if values.get("via") == HUB {
                hub_stop(pb::HubDeliveryKind::Proxy as i32, Tone::Good)
            } else {
                Stop::new("Served by", "CDN or provider", Tone::Good)
            },
        ];
        stops.extend(copy_stops(&self.topology, values.get("copy")));
        viz::path("How a download will travel", &stops)
    }
}

/// Returns whether text is a usable Ed25519 public key.
fn is_public_key(text: &str) -> bool {
    aos_crypto::ed25519::parse_verifying_key_base64url(text).is_ok()
}

/// Returns the endpoint the organization prefers for new addresses.
///
/// Reading it needs more access than using it, so a failure means no
/// preference rather than an error.
async fn preferred_endpoint(cx: &Cx) -> String {
    let Ok(slug) = cx.org_slug() else {
        return String::new();
    };
    cx.svc
        .get_organization_topology_defaults(
            cx.auth(),
            pb::GetOrganizationTopologyDefaultsRequest {
                org_slug: slug.to_string(),
            },
        )
        .await
        .ok()
        .and_then(|response| response.defaults)
        .map(|defaults| defaults.endpoint_id)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::super::super::placements::surface::fixtures::{copy, topology};
    use super::super::describe::fixtures::route;
    use super::super::infra::fixtures::{endpoint, infrastructure};
    use super::*;

    use pb::EndpointIngressKind as Ingress;

    fn options(endpoints: Vec<pb::Endpoint>) -> Options {
        let all = [
            "read",
            "binding.read",
            "route.manage",
            "gateway.manage",
            "endpoint.read",
            "endpoint.manage",
            "domain.read",
            "domain.manage",
            "network_policy.read",
        ]
        .map(String::from);
        Options {
            topology: topology(vec![copy("main", 0, "ready", "complete")], "main"),
            infrastructure: infrastructure(endpoints),
            access: delivery_setup_access(&all),
            preferred_endpoint: String::new(),
        }
    }

    #[test]
    fn the_preview_matches_who_serves_the_address() {
        let options = options(vec![
            endpoint("hub", Ingress::Hub),
            endpoint("cdn", Ingress::External),
        ]);
        let hub = Values::from_body(b"via=hub&hub_endpoint=hub&folder=tools&copy=main");
        assert_eq!(
            options.address(&hub).as_deref(),
            Some("https://hub.example.com/tools")
        );
        // A provider address always ends with the copy's own folder.
        let provider = Values::from_body(b"via=provider&provider_endpoint=cdn&prefix=x&copy=main");
        assert_eq!(
            options.address(&provider).as_deref(),
            Some("https://cdn.example.com/x/acme/tools")
        );
        let hostname = Values::from_body(b"via=hostname&hostname=New.Example.org.&copy=main");
        assert_eq!(
            options.address(&hostname).as_deref(),
            Some("https://new.example.org/acme/tools")
        );
    }

    #[test]
    fn a_working_provider_is_recommended_only_for_public_content() {
        let mut cdn = endpoint("cdn", Ingress::External);
        cdn.observed = Some(pb::EndpointObservedState {
            observed_generation: 1,
            state: "healthy".into(),
            ..Default::default()
        });
        let mut options = options(vec![endpoint("hub", Ingress::Hub), cdn]);
        assert_eq!(options.recommended_way(), PROVIDER);
        options.topology.surface.public = false;
        assert_eq!(options.recommended_way(), HUB);
    }

    #[test]
    fn a_hostname_that_is_in_use_is_caught_early() {
        let options = options(vec![endpoint("cdn", Ingress::External)]);
        let errors = options.errors(&Values::from_body(
            b"via=hostname&hostname=cdn.example.com&copy=main&serves=git&official=git&access=public",
        ));
        assert!(errors["hostname"].contains("already set up"));
    }

    #[test]
    fn conflicting_answers_are_corrected_where_they_were_given() {
        let mut options = options(vec![
            endpoint("hub", Ingress::Hub),
            endpoint("cdn", Ingress::External),
        ]);
        options.topology.routes = vec![route("r", "https://hub.example.com/tools", "main")];
        let taken = options.errors(&Values::from_body(
            b"via=hub&hub_endpoint=hub&folder=/tools&copy=main&serves=git&access=public",
        ));
        assert!(taken.contains_key("folder"));

        let provider = options.errors(&Values::from_body(
            b"via=provider&provider_endpoint=cdn&copy=main&serves=git&serves=oci&official=web&access=sign_in",
        ));
        assert_eq!(
            provider.keys().collect::<Vec<_>>(),
            ["access", "official", "serves"]
        );
    }

    #[test]
    fn without_a_copy_there_is_nothing_to_set_up() {
        let mut options = options(vec![endpoint("hub", Ingress::Hub)]);
        assert_eq!(options.ways(), [HUB]);
        options.topology.placements.clear();
        assert!(options.ways().is_empty());
    }

    #[test]
    fn public_keys_have_an_exact_length() {
        let key = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        assert!(is_public_key(key));
        assert!(!is_public_key(&format!("{key}=")));
    }
}
