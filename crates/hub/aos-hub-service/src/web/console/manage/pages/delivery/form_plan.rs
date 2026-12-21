//! Reviews of changes made with the full address form.

use aos_hub_api as pb;

use super::super::placements::describe::planned_or_blocked;
use super::super::placements::surface::is_enabled;
use super::access;
use super::describe::{labels, route_path, served, source};
use super::form::Draft;
use crate::web::console::manage::action::{Change, Review};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::values::Values;

impl Draft {
    /// Plans changes to an existing address.
    ///
    /// # Errors
    ///
    /// Returns the service failure.
    pub(super) async fn plan_edit(
        &self,
        cx: &Cx,
        route: &pb::Route,
        spec: pb::RouteSpec,
        key: &str,
    ) -> Result<Review, ActionError> {
        let address = &route.canonical_rendered_url;
        let summary = format!("change the settings of {address}.");
        let before = route.spec.clone().unwrap_or_default();
        let mask = changed_fields(&before, &spec);
        if mask.is_empty() {
            return Ok(Review::direct(summary)
                .blocker("Nothing is different yet. Go back and change something first"));
        }

        let after = pb::Route {
            spec: Some(spec.clone()),
            canonical_rendered_url: address.clone(),
            ..Default::default()
        };
        let who = |spec: &pb::RouteSpec| {
            access::describe(spec.access_policy.as_ref(), Some(&self.infrastructure))
        };
        let changes = [
            Change::update("How it's served", source(route), source(&after)),
            Change::update(
                "Serves",
                labels(&served(before.capabilities.as_ref())),
                labels(&served(spec.capabilities.as_ref())),
            ),
            Change::update("Who can download", who(&before), who(&spec)),
            Change::update(
                "Hostname settings",
                format!("Version {}", before.endpoint_generation),
                format!("Version {}", spec.endpoint_generation),
            ),
        ];
        let narrower = before.access_policy != spec.access_policy;
        let illustration = route_path(&self.topology, &self.infrastructure, &after);
        let response = cx
            .svc
            .plan_update_route(
                cx.auth(),
                pb::PlanRouteMutationRequest {
                    stable_id: route.stable_id.clone(),
                    spec: Some(spec),
                    expected_resource_version: route.resource_version.clone(),
                    idempotency_key: key.to_string(),
                    update_mask: mask,
                },
            )
            .await;
        let mut review = planned_or_blocked(response, summary)?
            .changes(changes)
            .illustration(illustration)
            .confirm("Save changes");

        if !is_enabled(route) {
            return Ok(review.consequence("The address is turned off, so nobody notices yet."));
        }
        if narrower {
            review = review.warning(format!(
                "The new access rule applies at once to {}. Anyone it doesn't let in can no longer download from {address}",
                self.topology.surface.people()
            ));
        }
        let published = self.topology.advertised_for(&route.stable_id);
        Ok(if published.is_empty() {
            review.consequence("The Hub checks the address again with the new settings.")
        } else {
            review.warning(format!(
                "Clients are told to use this address for {}. After saving, the Hub checks it again and doesn't hand it out until that succeeds. If the new settings don't work, downloads fail",
                labels(&published).to_lowercase()
            ))
        })
    }

    /// Plans a new address, or the successor of an existing one.
    ///
    /// # Errors
    ///
    /// Returns the service failure.
    pub(super) async fn plan_new(
        &self,
        cx: &Cx,
        values: &Values,
        spec: pb::RouteSpec,
        key: &str,
    ) -> Result<Review, ActionError> {
        let address = self
            .address(&spec)
            .unwrap_or_else(|| "the new address".to_string());
        let route = pb::Route {
            stable_id: super::new_address_id(),
            canonical_rendered_url: address.clone(),
            spec: Some(spec.clone()),
            ..Default::default()
        };
        let changes = [
            Change::add("Address", &address),
            Change::add("How it's served", source(&route)),
            Change::add("Serves", labels(&values.list("serves"))),
            Change::add(
                "Who can download",
                access::describe(spec.access_policy.as_ref(), Some(&self.infrastructure)),
            ),
            Change::add("Starts", if spec.enabled { "On" } else { "Turned off" }),
        ];
        let (response, summary) = if let Some(current) = &self.existing {
            let request = pb::PlanReplaceRouteRequest {
                predecessor_route_id: current.stable_id.clone(),
                stable_id: route.stable_id.clone(),
                spec: Some(spec),
                expected_resource_version: current.resource_version.clone(),
                idempotency_key: key.to_string(),
            };
            (
                cx.svc.plan_replace_route(cx.auth(), request).await,
                format!(
                    "prepare {address} to take over from {}.",
                    current.canonical_rendered_url
                ),
            )
        } else {
            let request = pb::PlanRouteMutationRequest {
                stable_id: route.stable_id.clone(),
                spec: Some(spec),
                idempotency_key: key.to_string(),
                ..Default::default()
            };
            (
                cx.svc.plan_create_route(cx.auth(), request).await,
                format!("add {address} for {}.", self.topology.surface.slug),
            )
        };

        let mut review = planned_or_blocked(response, summary)?
            .illustration(route_path(&self.topology, &self.infrastructure, &route))
            .consequence("The address stays reserved for you. Nobody else can take it, even if you remove it.");
        for change in changes {
            review = review.change(change);
        }
        Ok(if self.existing.is_some() {
            review
                .consequence("Downloads from the current address aren't affected.")
                .consequence("To finish the move, turn the new address on, publish it once it works, and then turn off the old one.")
                .confirm("Prepare new address")
        } else {
            review
                .consequence("Clients aren't told about it until you publish it.")
                .confirm("Add address")
        })
    }
}

/// Names the service's fields that differ between two settings.
fn changed_fields(before: &pb::RouteSpec, after: &pb::RouteSpec) -> Vec<String> {
    [
        (
            "spec.endpoint_generation",
            before.endpoint_generation != after.endpoint_generation,
        ),
        ("spec.target", before.target != after.target),
        (
            "spec.access_policy",
            before.access_policy != after.access_policy,
        ),
        (
            "spec.capabilities",
            before.capabilities != after.capabilities,
        ),
    ]
    .into_iter()
    .filter(|(_, changed)| *changed)
    .map(|(field, _)| field.to_string())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_differences_are_sent() {
        let before = pb::RouteSpec {
            endpoint_generation: 1,
            ..Default::default()
        };
        let mut after = before.clone();
        assert!(changed_fields(&before, &after).is_empty());
        after.endpoint_generation = 2;
        assert_eq!(
            changed_fields(&before, &after),
            ["spec.endpoint_generation"]
        );
    }
}
