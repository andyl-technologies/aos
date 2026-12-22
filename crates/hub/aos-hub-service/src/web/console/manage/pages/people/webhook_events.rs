//! Concise webhook event labels and grouping.

use crate::web::console::manage::form::Choice;

/// Event type, group, and concise label.
const EVENTS: &[(&str, &str, &str)] = &[
    ("release.published", "Releases", "Release published"),
    ("channel.advanced", "Releases", "Channel advanced"),
    ("index.completed", "Releases", "Catalog updated"),
    (
        "assessment.scan.completed",
        "Security",
        "Security scan completed",
    ),
    ("assessment.scan.failed", "Security", "Security scan failed"),
    (
        "assessment.alert.opened",
        "Security",
        "Security alert opened",
    ),
    (
        "assessment.alert.resolved",
        "Security",
        "Security alert resolved",
    ),
    (
        "registry.configuration.updated",
        "Organization",
        "Registry config updated",
    ),
    ("registry.deleted", "Organization", "Registry deleted"),
    ("project.created", "Organization", "Project created"),
    ("project.deleted", "Organization", "Project deleted"),
    ("webhook.created", "Organization", "Webhook added"),
    ("webhook.deleted", "Organization", "Webhook deleted"),
    (
        "topology.storage_credential.validated",
        "Storage",
        "Storage credentials valid",
    ),
    (
        "topology.storage_credential.rejected",
        "Storage",
        "Storage credentials rejected",
    ),
    ("topology.route.created", "Delivery: routes", "Route added"),
    (
        "topology.route.revised",
        "Delivery: routes",
        "Route updated",
    ),
    (
        "topology.route.reconciled",
        "Delivery: routes",
        "Route active",
    ),
    (
        "topology.route.deleted",
        "Delivery: routes",
        "Route deleted",
    ),
    (
        "topology.endpoint.created",
        "Delivery: endpoints",
        "Endpoint added",
    ),
    (
        "topology.endpoint.generation_staged",
        "Delivery: endpoints",
        "Endpoint staged",
    ),
    (
        "topology.endpoint.generation_activated",
        "Delivery: endpoints",
        "Endpoint activated",
    ),
    (
        "topology.endpoint.reconciled",
        "Delivery: endpoints",
        "Endpoint active",
    ),
    (
        "topology.endpoint.deleted",
        "Delivery: endpoints",
        "Endpoint deleted",
    ),
    (
        "topology.gateway.created",
        "Delivery: gateways",
        "Gateway added",
    ),
    (
        "topology.gateway.revised",
        "Delivery: gateways",
        "Gateway updated",
    ),
    (
        "topology.gateway.enabled",
        "Delivery: gateways",
        "Gateway enabled",
    ),
    (
        "topology.gateway.disabled",
        "Delivery: gateways",
        "Gateway disabled",
    ),
    (
        "topology.gateway.reconciled",
        "Delivery: gateways",
        "Gateway active",
    ),
    (
        "topology.gateway.deleted",
        "Delivery: gateways",
        "Gateway deleted",
    ),
    (
        "topology.network_policy.activation_started",
        "Delivery: network policies",
        "Network policy activating",
    ),
    (
        "topology.network_policy.activated",
        "Delivery: network policies",
        "Network policy active",
    ),
    (
        "topology.network_policy.retirement_started",
        "Delivery: network policies",
        "Network policy retiring",
    ),
    (
        "topology.network_policy.retired",
        "Delivery: network policies",
        "Network policy retired",
    ),
];

/// Events selected by default for a new webhook.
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
        .map_or(event, |(_, _, label)| label)
}

/// Offers the events the service supports, grouped by subject.
///
/// An event this module does not know yet is still offered, by its type.
pub(super) fn choices(supported: &[String]) -> Vec<Choice> {
    let known = EVENTS
        .iter()
        .filter(|(kind, ..)| supported.iter().any(|event| event == kind))
        .map(|(kind, group, label)| Choice::new(*kind, format!("{kind} — {label}")).group(*group));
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
