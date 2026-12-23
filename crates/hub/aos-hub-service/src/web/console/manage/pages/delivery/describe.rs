//! Concise labels, health states, and path diagrams for delivery routes.

use aos_hub_api as pb;
use maud::Html;

use super::super::placements::surface::{Topology, is_enabled, target};
use super::infra::{Infrastructure, is_endpoint_ready};
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::ui::Tone;
use crate::web::console::manage::viz::{self, Stop};

use pb::HubDeliveryKind;
use pb::route_target::Target;

/// One downloadable audience: wire key, label, and short tradeoff clause.
pub(super) struct Audience {
    /// Wire key used by the service.
    pub(super) key: &'static str,
    /// Short label.
    pub(super) label: &'static str,
    /// Concise scope note.
    pub(super) about: &'static str,
}

/// All audiences a route can serve.
pub(super) const AUDIENCES: [Audience; 4] = [
    Audience {
        key: "nix_cache",
        label: "Packages",
        about: "Nix and AOS binary cache.",
    },
    Audience {
        key: "git",
        label: "Git index",
        about: "Registry catalog over Git.",
    },
    Audience {
        key: "web",
        label: "Web",
        about: "Browser package catalog and docs.",
    },
    Audience {
        key: "oci",
        label: "Containers",
        about: "OCI image pulls.",
    },
];

/// Returns the label for a wire audience.
pub(super) fn audience_label(key: &str) -> &'static str {
    AUDIENCES
        .iter()
        .find(|audience| audience.key == key)
        .map_or("Other", |audience| audience.label)
}

/// Returns audiences a cache or registry can serve, in display order.
///
/// Container images are served only by registries directly from the Hub.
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

/// Builds checkbox choices for audiences a route can serve.
pub(super) fn audience_choices(is_cache: bool, through_hub: bool) -> Vec<Choice> {
    audiences(is_cache, through_hub)
        .map(|audience| Choice::new(audience.key, audience.label).about(audience.about))
        .collect()
}

/// Returns wire keys enabled on a route.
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

/// Builds route capabilities from wire keys.
pub(super) fn capabilities(served: &[String]) -> pb::RouteCapabilities {
    let has = |key: &str| served.iter().any(|value| value == key);
    pb::RouteCapabilities {
        serves_git: has("git"),
        serves_cache: has("nix_cache"),
        serves_web: has("web"),
        serves_oci: has("oci"),
    }
}

/// Joins audience labels in display order.
pub(super) fn labels<S: AsRef<str>>(served: &[S]) -> String {
    AUDIENCES
        .iter()
        .filter(|audience| served.iter().any(|key| key.as_ref() == audience.key))
        .map(|audience| audience.label)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Observed health of a route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Health {
    /// Badge tone.
    pub(super) tone: Tone,
    /// Canonical status label.
    pub(super) label: &'static str,
    /// Reported error detail, if any.
    pub(super) error: String,
}

/// Summarizes a route's health.
///
/// An observation from an older configuration generation or digest does not
/// certify the current settings and counts as checking.
pub(super) fn health(route: &pb::Route) -> Health {
    let said = |tone, label, error: &str| Health {
        tone,
        label,
        error: error.to_string(),
    };
    if !is_enabled(route) {
        return said(Tone::Quiet, "Disabled", "");
    }
    let Some(observation) = route.observation.as_ref().filter(|observation| {
        observation.configuration_generation == route.configuration_generation
            && observation.configuration_digest == route.configuration_digest
    }) else {
        return said(Tone::Busy, "Checking", "");
    };
    match observation.state.as_str() {
        "healthy" => said(Tone::Good, "Ready", ""),
        "" | "unknown" | "pending" | "probing" => said(Tone::Busy, "Checking", &observation.error),
        "degraded" => said(Tone::Warn, "Degraded", &observation.error),
        _ => said(Tone::Bad, "Failed", &observation.error),
    }
}

/// Summarizes how a route serves content.
pub(super) fn source(route: &pb::Route) -> String {
    let hub = |delivery: i32, from: String| {
        if delivery == HubDeliveryKind::Redirect as i32 {
            format!("Hub redirect → {from}")
        } else {
            format!("Hub proxy → {from}")
        }
    };
    match target(route) {
        Some(Target::HubPlacement(target)) => hub(
            target.delivery_kind,
            format!("replica {}", target.placement_name),
        ),
        Some(Target::HubPolicyRevision(target)) => hub(
            target.delivery_kind,
            format!("policy {} (v{})", target.policy_name, target.revision),
        ),
        Some(Target::DirectGatewayPlacement(target)) => {
            format!("Gateway → replica {}", target.placement_name)
        }
        None => "Unconfigured".to_string(),
    }
}

/// Draws the request path from endpoint to storage.
pub(super) fn route_path(
    topology: &Topology,
    infrastructure: &Infrastructure,
    route: &pb::Route,
) -> Html {
    let health = health(route);
    let mut stops = vec![Stop::new(
        "Endpoint",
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
                "Routing policy",
                target.policy_name.clone(),
                Tone::Good,
            ));
        }
        Some(Target::DirectGatewayPlacement(target)) => {
            let ready = infrastructure
                .gateway(&target.gateway_id)
                .is_none_or(|gateway| gateway.reconciliation_state == "ready");
            stops.push(Stop::new(
                "Gateway",
                "CDN / provider",
                if ready { health.tone } else { Tone::Warn },
            ));
            stops.extend(copy_stops(topology, &target.placement_name));
        }
        None => stops.push(Stop::missing("Replica")),
    }
    viz::path("Route path", &stops)
}

/// Draws the final two stops: replica and storage binding.
pub(super) fn copy_stops(topology: &Topology, name: &str) -> Vec<Stop> {
    let Some(replica) = topology.placement(name) else {
        return vec![Stop::missing("Replica")];
    };
    let state = replica
        .observation
        .as_ref()
        .map_or("", |observation| observation.state.as_str());
    vec![
        Stop::new("Replica", replica.name.clone(), Tone::of(state)),
        Stop::new("Storage", replica.binding_name.clone(), Tone::Quiet),
    ]
}

/// Draws the Hub stop in a route path.
pub(super) fn hub_stop(delivery: i32, tone: Tone) -> Stop {
    if delivery == HubDeliveryKind::Redirect as i32 {
        Stop::new("Redirect", "Hub", tone)
    } else {
        Stop::new("Proxy", "Hub", tone)
    }
}

/// Returns an endpoint's health tone.
pub(super) fn endpoint_tone(endpoint: &pb::Endpoint) -> Tone {
    if is_endpoint_ready(endpoint) {
        Tone::Good
    } else {
        Tone::Quiet
    }
}

/// Extracts the hostname from a URL for compact display.
pub(super) fn host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| url.to_string())
}

#[cfg(test)]
pub(super) mod fixtures {
    //! Routes for tests of delivery pages.

    use super::*;

    /// Builds an enabled, ready route proxied by the Hub to one replica.
    pub(crate) fn route(id: &str, url: &str, replica: &str) -> pb::Route {
        pb::Route {
            stable_id: id.into(),
            canonical_rendered_url: url.into(),
            configuration_generation: 1,
            spec: Some(pb::RouteSpec {
                enabled: true,
                capabilities: Some(capabilities(&["nix_cache".into()])),
                target: Some(pb::RouteTarget {
                    target: Some(Target::HubPlacement(pb::HubPlacementTarget {
                        placement_name: replica.into(),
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
        assert_eq!(health(&route).label, "Ready");
        route.configuration_generation = 2;
        assert_eq!(health(&route).label, "Checking");
        if let Some(spec) = &mut route.spec {
            spec.enabled = false;
        }
        assert_eq!(health(&route).label, "Disabled");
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
