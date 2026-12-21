//! What each webhook event means, in the words of someone receiving it.

use crate::web::console::manage::form::Choice;

/// Event type, group, name, and explanation.
const EVENTS: &[(&str, &str, &str, &str)] = &[
    (
        "release.published",
        "Releases",
        "Release published",
        "A new version is available to install.",
    ),
    (
        "channel.advanced",
        "Releases",
        "Rollout moved forward",
        "A channel started offering a release to more machines.",
    ),
    (
        "index.completed",
        "Releases",
        "Catalog updated",
        "The Hub finished reading a publication and shows it.",
    ),
    (
        "assessment.scan.completed",
        "Security",
        "Security check finished",
        "A registry's packages were checked for updates and vulnerabilities.",
    ),
    (
        "assessment.scan.failed",
        "Security",
        "Security check failed",
        "A check stopped before it finished.",
    ),
    (
        "assessment.alert.opened",
        "Security",
        "Security alert opened",
        "A package has a new vulnerability or needs an update.",
    ),
    (
        "assessment.alert.resolved",
        "Security",
        "Security alert resolved",
        "An earlier alert no longer applies.",
    ),
    (
        "registry.configuration.updated",
        "Organization",
        "Registry settings changed",
        "Someone changed a registry's visibility, keys, or other settings.",
    ),
    (
        "registry.deleted",
        "Organization",
        "Registry deleted",
        "A registry is gone.",
    ),
    (
        "project.created",
        "Organization",
        "Project created",
        "Someone added a project.",
    ),
    (
        "project.deleted",
        "Organization",
        "Project deleted",
        "Someone removed a project.",
    ),
    (
        "webhook.created",
        "Organization",
        "Webhook added",
        "Someone started sending events to another address.",
    ),
    (
        "webhook.deleted",
        "Organization",
        "Webhook deleted",
        "Someone stopped sending events to an address.",
    ),
    (
        "topology.storage_credential.validated",
        "Storage",
        "Storage credentials work",
        "The Hub signed in to a storage bucket successfully.",
    ),
    (
        "topology.storage_credential.rejected",
        "Storage",
        "Storage credentials refused",
        "A bucket refused the Hub. Publishing may fail until this is fixed.",
    ),
    (
        "topology.route.created",
        "Delivery: routes",
        "Route added",
        "A registry or cache got a new download address.",
    ),
    (
        "topology.route.revised",
        "Delivery: routes",
        "Route changed",
        "Someone changed how a download address works.",
    ),
    (
        "topology.route.reconciled",
        "Delivery: routes",
        "Route in effect",
        "The latest change to a download address is live.",
    ),
    (
        "topology.route.deleted",
        "Delivery: routes",
        "Route deleted",
        "A download address no longer works.",
    ),
    (
        "topology.endpoint.created",
        "Delivery: endpoints",
        "Endpoint added",
        "Someone added a host name that can serve downloads.",
    ),
    (
        "topology.endpoint.generation_staged",
        "Delivery: endpoints",
        "Endpoint change prepared",
        "A new version of an endpoint waits to be activated.",
    ),
    (
        "topology.endpoint.generation_activated",
        "Delivery: endpoints",
        "Endpoint change activated",
        "A new version of an endpoint is taking over.",
    ),
    (
        "topology.endpoint.reconciled",
        "Delivery: endpoints",
        "Endpoint in effect",
        "The latest change to an endpoint is live.",
    ),
    (
        "topology.endpoint.deleted",
        "Delivery: endpoints",
        "Endpoint deleted",
        "A host name no longer serves downloads.",
    ),
    (
        "topology.gateway.created",
        "Delivery: gateways",
        "Gateway added",
        "Someone added a gateway, which passes downloads on to storage.",
    ),
    (
        "topology.gateway.revised",
        "Delivery: gateways",
        "Gateway changed",
        "Someone changed a gateway's settings.",
    ),
    (
        "topology.gateway.enabled",
        "Delivery: gateways",
        "Gateway turned on",
        "A gateway may serve downloads again.",
    ),
    (
        "topology.gateway.disabled",
        "Delivery: gateways",
        "Gateway turned off",
        "A gateway stopped serving downloads.",
    ),
    (
        "topology.gateway.reconciled",
        "Delivery: gateways",
        "Gateway in effect",
        "The latest change to a gateway is live.",
    ),
    (
        "topology.gateway.deleted",
        "Delivery: gateways",
        "Gateway deleted",
        "A gateway is gone.",
    ),
    (
        "topology.network_policy.activation_started",
        "Delivery: network boundaries",
        "Boundary switching on",
        "The Hub started applying a network boundary.",
    ),
    (
        "topology.network_policy.activated",
        "Delivery: network boundaries",
        "Boundary in effect",
        "A network boundary now decides who can connect.",
    ),
    (
        "topology.network_policy.retirement_started",
        "Delivery: network boundaries",
        "Boundary switching off",
        "The Hub started removing a network boundary.",
    ),
    (
        "topology.network_policy.retired",
        "Delivery: network boundaries",
        "Boundary removed",
        "A network boundary no longer applies.",
    ),
];

/// Events most people want, which a new webhook starts with.
pub(super) const RECOMMENDED: &[&str] = &[
    "release.published",
    "channel.advanced",
    "assessment.alert.opened",
];

/// Names an event, falling back to its type for one added since.
pub(super) fn label(event: &str) -> &str {
    EVENTS
        .iter()
        .find(|(kind, ..)| *kind == event)
        .map_or(event, |(_, _, label, _)| label)
}

/// Offers the events the service supports, grouped by subject.
///
/// An event this module does not know yet is still offered, by its type.
pub(super) fn choices(supported: &[String]) -> Vec<Choice> {
    let known = EVENTS
        .iter()
        .filter(|(kind, ..)| supported.iter().any(|event| event == kind))
        .map(|(kind, group, label, about)| {
            Choice::new(*kind, *label)
                .about(format!("{about} ({kind})"))
                .group(*group)
        });
    let unknown = supported
        .iter()
        .filter(|event| !EVENTS.iter().any(|(kind, ..)| kind == event))
        .map(|event| Choice::new(event, event).group("Other"));
    known.chain(unknown).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_model::webhook::SUPPORTED_EVENT_TYPES;

    #[test]
    fn every_supported_event_is_explained_exactly_once() {
        let mut explained: Vec<_> = EVENTS.iter().map(|(kind, ..)| *kind).collect();
        let mut supported = SUPPORTED_EVENT_TYPES.to_vec();
        explained.sort_unstable();
        supported.sort_unstable();
        assert_eq!(explained, supported);
        assert!(RECOMMENDED.iter().all(|event| supported.contains(event)));
    }

    #[test]
    fn an_event_from_a_newer_service_is_still_offered() {
        let offered = choices(&["release.published".into(), "future.event".into()]);
        assert_eq!(offered.len(), 2);
        assert_eq!(offered[1].label, "future.event");
    }
}
