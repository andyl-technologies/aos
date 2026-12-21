//! Plain words and pictures for addresses.

use aos_hub_api as pb;
use maud::Html;

use super::super::placements::surface::{Topology, is_enabled, target};
use super::infra::{Infrastructure, is_endpoint_ready};
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::ui::Tone;
use crate::web::console::manage::viz::{self, Stop};

use pb::HubDeliveryKind;
use pb::route_target::Target;

/// Something people download: wire name, label, and explanation.
pub(super) struct Audience {
    /// Name used by the service.
    pub(super) key: &'static str,
    /// Short label.
    pub(super) label: &'static str,
    /// What it's for.
    pub(super) about: &'static str,
}

/// Everything an address can serve.
pub(super) const AUDIENCES: [Audience; 4] = [
    Audience {
        key: "nix_cache",
        label: "Built packages",
        about: "Nix and AOS clients download packages from here.",
    },
    Audience {
        key: "git",
        label: "Registry data",
        about: "Clients fetch the package index with Git.",
    },
    Audience {
        key: "web",
        label: "Web pages",
        about: "People browse packages and documentation.",
    },
    Audience {
        key: "oci",
        label: "Container images",
        about: "Docker, Podman, and Kubernetes pull images.",
    },
];

/// Returns the label for a wire audience.
pub(super) fn audience_label(key: &str) -> &'static str {
    AUDIENCES
        .iter()
        .find(|audience| audience.key == key)
        .map_or("Other downloads", |audience| audience.label)
}

/// Returns what a cache or registry can serve, in display order.
///
/// Container images come only from registries, straight from the Hub.
pub(super) fn audiences(
    is_cache: bool,
    through_hub: bool,
) -> impl Iterator<Item = &'static Audience> {
    AUDIENCES.iter().filter(move |audience| match audience.key {
        "git" => !is_cache,
        "oci" => !is_cache && through_hub,
        _ => true,
    })
}

/// Offers what an address can serve.
pub(super) fn audience_choices(is_cache: bool, through_hub: bool) -> Vec<Choice> {
    audiences(is_cache, through_hub)
        .map(|audience| Choice::new(audience.key, audience.label).about(audience.about))
        .collect()
}

/// Returns the wire names of everything an address serves.
pub(super) fn served(capabilities: Option<&pb::RouteCapabilities>) -> Vec<&'static str> {
    let Some(capabilities) = capabilities else {
        return Vec::new();
    };
    [
        ("nix_cache", capabilities.serves_cache),
        ("git", capabilities.serves_git),
        ("web", capabilities.serves_web),
        ("oci", capabilities.serves_oci),
    ]
    .into_iter()
    .filter_map(|(key, on)| on.then_some(key))
    .collect()
}

/// Builds capabilities from wire names.
pub(super) fn capabilities(served: &[String]) -> pb::RouteCapabilities {
    let has = |key: &str| served.iter().any(|value| value == key);
    pb::RouteCapabilities {
        serves_git: has("git"),
        serves_cache: has("nix_cache"),
        serves_web: has("web"),
        serves_oci: has("oci"),
    }
}

/// Joins the labels of wire names in display order, such as "Built packages,
/// Web pages".
pub(super) fn labels<S: AsRef<str>>(served: &[S]) -> String {
    AUDIENCES
        .iter()
        .filter(|audience| served.iter().any(|key| key.as_ref() == audience.key))
        .map(|audience| audience.label)
        .collect::<Vec<_>>()
        .join(", ")
}

/// How an address is doing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Health {
    /// Color and icon.
    pub(super) tone: Tone,
    /// Short label.
    pub(super) label: &'static str,
    /// The reported problem, if any.
    pub(super) error: String,
}

/// Summarizes an address.
///
/// A result for an older configuration says nothing about the current one, so
/// it counts as still being checked.
pub(super) fn health(route: &pb::Route) -> Health {
    let said = |tone, label, error: &str| Health {
        tone,
        label,
        error: error.to_string(),
    };
    if !is_enabled(route) {
        return said(Tone::Quiet, "Turned off", "");
    }
    let Some(observation) = route.observation.as_ref().filter(|observation| {
        observation.configuration_generation == route.configuration_generation
            && observation.configuration_digest == route.configuration_digest
    }) else {
        return said(Tone::Busy, "Being checked", "");
    };
    match observation.state.as_str() {
        "healthy" => said(Tone::Good, "Working", ""),
        "" | "unknown" | "pending" | "probing" => {
            said(Tone::Busy, "Being checked", &observation.error)
        }
        "degraded" => said(Tone::Warn, "Having problems", &observation.error),
        _ => said(Tone::Bad, "Not working", &observation.error),
    }
}

/// Says who sends the bytes for an address and from where.
pub(super) fn source(route: &pb::Route) -> String {
    let hub = |delivery: i32, from: String| {
        if delivery == HubDeliveryKind::Redirect as i32 {
            format!("The Hub sends people on to {from}")
        } else {
            format!("The Hub serves {from}")
        }
    };
    match target(route) {
        Some(Target::HubPlacement(target)) => hub(
            target.delivery_kind,
            format!("the copy {}", target.placement_name),
        ),
        Some(Target::HubPolicyRevision(target)) => hub(
            target.delivery_kind,
            format!(
                "copies chosen by {} (version {})",
                target.policy_name, target.revision
            ),
        ),
        Some(Target::DirectGatewayPlacement(target)) => format!(
            "The provider serves the copy {} directly",
            target.placement_name
        ),
        None => "Nothing yet".to_string(),
    }
}

/// Draws how a request to an address reaches stored content.
pub(super) fn route_path(
    topology: &Topology,
    infrastructure: &Infrastructure,
    route: &pb::Route,
) -> Html {
    let health = health(route);
    let mut stops = vec![Stop::new(
        "Request to",
        host_of(&route.canonical_rendered_url),
        {
            route
                .spec
                .as_ref()
                .and_then(|spec| infrastructure.endpoint(&spec.endpoint_id))
                .map_or(Tone::Quiet, endpoint_tone)
        },
    )];
    match target(route) {
        Some(Target::HubPlacement(target)) => {
            stops.push(hub_stop(target.delivery_kind, health.tone));
            stops.extend(copy_stops(topology, &target.placement_name));
        }
        Some(Target::HubPolicyRevision(target)) => {
            stops.push(hub_stop(target.delivery_kind, health.tone));
            stops.push(Stop::new(
                "Download rules",
                target.policy_name.clone(),
                Tone::Good,
            ));
        }
        Some(Target::DirectGatewayPlacement(target)) => {
            let working = infrastructure
                .gateway(&target.gateway_id)
                .is_none_or(|gateway| gateway.reconciliation_state == "ready");
            stops.push(Stop::new(
                "Served by",
                "CDN or provider",
                if working { health.tone } else { Tone::Warn },
            ));
            stops.extend(copy_stops(topology, &target.placement_name));
        }
        None => stops.push(Stop::missing("Copy")),
    }
    viz::path("How a download travels", &stops)
}

/// Draws the last two stops: a copy and the storage it's in.
pub(super) fn copy_stops(topology: &Topology, name: &str) -> Vec<Stop> {
    let Some(copy) = topology.placement(name) else {
        return vec![Stop::missing("Copy")];
    };
    let state = copy
        .observation
        .as_ref()
        .map_or("", |observation| observation.state.as_str());
    vec![
        Stop::new("Copy", copy.name.clone(), Tone::of(state)),
        Stop::new("Storage", copy.binding_name.clone(), Tone::Quiet),
    ]
}

/// Draws the Hub's part in answering a request.
pub(super) fn hub_stop(delivery: i32, tone: Tone) -> Stop {
    if delivery == HubDeliveryKind::Redirect as i32 {
        Stop::new("Redirected by", "the Hub", tone)
    } else {
        Stop::new("Served by", "the Hub", tone)
    }
}

/// Returns an endpoint's health as a color.
pub(super) fn endpoint_tone(endpoint: &pb::Endpoint) -> Tone {
    if is_endpoint_ready(endpoint) {
        Tone::Good
    } else {
        Tone::Quiet
    }
}

/// Returns the host of an address, for places too small for all of it.
pub(super) fn host_of(address: &str) -> String {
    url::Url::parse(address)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| address.to_string())
}

#[cfg(test)]
pub(super) mod fixtures {
    //! Addresses for tests of the delivery pages.

    use super::*;

    /// Builds an enabled, healthy address that the Hub serves from one copy.
    pub(crate) fn route(id: &str, address: &str, copy: &str) -> pb::Route {
        pb::Route {
            stable_id: id.into(),
            canonical_rendered_url: address.into(),
            configuration_generation: 1,
            spec: Some(pb::RouteSpec {
                enabled: true,
                capabilities: Some(capabilities(&["nix_cache".into()])),
                target: Some(pb::RouteTarget {
                    target: Some(Target::HubPlacement(pb::HubPlacementTarget {
                        placement_name: copy.into(),
                        delivery_kind: HubDeliveryKind::Proxy as i32,
                    })),
                }),
                ..Default::default()
            }),
            observation: Some(pb::RouteObservation {
                configuration_generation: 1,
                state: "healthy".into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_for_an_older_configuration_do_not_count() {
        let mut route = fixtures::route("r", "https://a.example", "main");
        assert_eq!(health(&route).label, "Working");
        route.configuration_generation = 2;
        assert_eq!(health(&route).label, "Being checked");
        if let Some(spec) = &mut route.spec {
            spec.enabled = false;
        }
        assert_eq!(health(&route).label, "Turned off");
    }

    #[test]
    fn caches_never_offer_registry_only_downloads() {
        let keys: Vec<_> = audiences(true, true).map(|audience| audience.key).collect();
        assert_eq!(keys, ["nix_cache", "web"]);
        assert!(!audiences(false, false).any(|audience| audience.key == "oci"));
    }

    #[test]
    fn capabilities_round_trip() {
        let wanted = vec!["git".to_string(), "oci".to_string()];
        assert_eq!(served(Some(&capabilities(&wanted))), ["git", "oci"]);
    }
}
