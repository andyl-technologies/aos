//! Review builders for manual route creation, editing, and replacement.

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
    /// Plans edits to an existing route.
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
        let url = &route.canonical_rendered_url;
        let summary = format!("update route {url}.");
        let before = route.spec.clone().unwrap_or_default();
        let mask = changed_fields(&before, &spec);
        if mask.is_empty() {
            return Ok(Review::direct(summary).blocker("No changes made."));
        }

        let after = pb::Route {
            spec: Some(spec.clone()),
            canonical_rendered_url: url.clone(),
            ..Default::default()
        };
        let public = self.topology.surface.public;
        let who = |spec: &pb::RouteSpec| {
            access::describe(
                spec.access_policy.as_ref(),
                Some(&self.infrastructure),
                public,
            )
        };
        let changes = [
            Change::update("Origin", source(route), source(&after)),
            Change::update(
                "Serves",
                labels(&served(before.capabilities.as_ref())),
                labels(&served(spec.capabilities.as_ref())),
            ),
            Change::update("Access", who(&before), who(&spec)),
            Change::update(
                "Endpoint generation",
                format!("v{}", before.endpoint_generation),
                format!("v{}", spec.endpoint_generation),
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
            .confirm("Save route");

        if !is_enabled(route) {
            return Ok(review.consequence("Route is disabled; clients are unaffected."));
        }
        if narrower {
            review = review.warning(format!("New access policy applies immediately on {url}."));
        }
        let published = self.topology.advertised_for(&route.stable_id);
        Ok(if published.is_empty() {
            review.consequence("Route is re-probed after saving.")
        } else {
            review.warning(format!(
                "Published route for {}. Re-probed after save; failed probes break client downloads.",
                labels(&published)
            ))
        })
    }

    /// Plans a new route or a replacement route.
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
        let url = self
            .address(&spec)
            .unwrap_or_else(|| "new route".to_string());
        let route = pb::Route {
            stable_id: super::new_address_id(),
            canonical_rendered_url: url.clone(),
            spec: Some(spec.clone()),
            ..Default::default()
        };
        let changes = [
            Change::add("Route", &url),
            Change::add("Origin", source(&route)),
            Change::add("Serves", labels(&values.list("serves"))),
            Change::add(
                "Access",
                access::describe(
                    spec.access_policy.as_ref(),
                    Some(&self.infrastructure),
                    self.topology.surface.public,
                ),
            ),
            Change::add("Status", if spec.enabled { "Active" } else { "Disabled" }),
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
                    "create replacement route {url} for {}.",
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
                format!("add route {url} for {}.", self.topology.surface.slug),
            )
        };

        let mut review = planned_or_blocked(response, summary)?
            .illustration(route_path(&self.topology, &self.infrastructure, &route))
            .consequence("Route URL remains permanently reserved, even after deletion.");
        for change in changes {
            review = review.change(change);
        }
        Ok(if self.existing.is_some() {
            review
                .consequence("Starts disabled; current route stays active.")
                .consequence("Enable, publish, then disable the old route to complete cutover.")
                .confirm("Create replacement")
        } else {
            review
                .consequence("Not advertised to clients until published.")
                .confirm("Add route")
        })
    }
}

/// Lists route spec fields that changed.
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
