//! Enabling, disabling, deleting, and publishing delivery routes.

use aos_hub_api as pb;
use aos_hub_ui::route_selection_for_audience;
use maud::html;

use super::super::placements::describe::planned_or_blocked;
use super::super::placements::surface::{Topology, is_enabled};
use super::describe::{audience_label, audiences, health, labels, route_path, served};
use super::infra::Infrastructure;
use super::overview::address_href;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Enables a route.
pub(super) const TURN_ON: Switch = Switch { to: To::On };

/// Disables a route.
pub(super) const TURN_OFF: Switch = Switch { to: To::Off };

/// Deletes a disabled route.
pub(super) const REMOVE: Switch = Switch { to: To::Removed };

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum To {
    On,
    Off,
    Removed,
}

/// Enables, disables, or deletes a route.
pub(super) struct Switch {
    to: To,
}

/// Finds the route named by the draft.
fn selected<'a>(topology: &'a Topology, values: &Values) -> Result<&'a pb::Route, PageError> {
    topology
        .route(values.get("address"))
        .ok_or(PageError::NotFound)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Switch {
    fn meta(&self) -> Meta {
        let (key, risk) = match self.to {
            To::On => ("address-on", Risk::Review),
            To::Off => ("address-off", Risk::Destructive),
            To::Removed => ("address-remove", Risk::Destructive),
        };
        Meta {
            key,
            permission: "route.manage",
            risk,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let route = selected(&topology, values)?;
        let title = match self.to {
            To::On => "Enable route",
            To::Off => "Disable route",
            To::Removed => "Delete route",
        };
        Ok(Form::new(title, address_href(cx, route)).step(
            Step::default()
                .aside(ui::facts(&[
                    ("Resource", html! { code { (topology.surface.slug) } }),
                    ("Route", html! { code { (route.canonical_rendered_url) } }),
                ]))
                .field(Field::hidden("address", &route.stable_id)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
        let route = selected(&topology, values)?;
        let request = pb::PlanDeleteTopologyResourceRequest {
            stable_id: route.stable_id.clone(),
            expected_resource_version: Some(route.resource_version.clone()),
            idempotency_key: key.to_string(),
        };
        let url = &route.canonical_rendered_url;
        match self.to {
            To::On => {
                let response = cx.svc.plan_enable_route(cx.auth(), request).await;
                Ok(turn_on(
                    planned_or_blocked(response, format!("enable route {url}."))?,
                    route,
                    &topology,
                )
                .illustration(route_path(&topology, &infrastructure, route)))
            }
            To::Off => {
                let blockers = turn_off_blockers(&topology, route);
                let summary = format!("disable route {url} on {}.", topology.surface.slug);
                let review = if blockers.is_empty() {
                    let response = cx.svc.plan_disable_route(cx.auth(), request).await;
                    planned_or_blocked(response, summary)?
                } else {
                    blockers
                        .into_iter()
                        .fold(Review::direct(summary), Review::blocker)
                };
                Ok(turn_off(review, route, &topology))
            }
            To::Removed => {
                let summary = format!("delete route {url} from {}.", topology.surface.slug);
                let review = if is_enabled(route) {
                    Review::direct(summary).blocker("Route is active. Disable it first.")
                } else {
                    let response = cx.svc.plan_delete_route(cx.auth(), request).await;
                    planned_or_blocked(response, summary)?
                };
                Ok(review
                    .change(Change::remove("Route", url))
                    .consequence("Irreversible. Route config and probe history are deleted.")
                    .consequence("Stored content is unaffected.")
                    .consequence("URL remains reserved and cannot be claimed by another resource.")
                    .confirm("Delete route"))
            }
        }
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyDeleteTopologyResourceRequest);
        let id = values.get("address");
        let page = crate::web::console::manage::cx::with_query(
            &cx.page_href("delivery"),
            &[("address", id)],
        );
        Ok(match self.to {
            To::On => {
                cx.svc.enable_route(cx.auth(), request).await?;
                Receipt::done("Route enabled. Probing started.", page)
            }
            To::Off => {
                cx.svc.disable_route(cx.auth(), request).await?;
                Receipt::done("Route disabled.", page)
            }
            To::Removed => {
                cx.svc.delete_route(cx.auth(), request).await?;
                Receipt::done("Route deleted.", cx.page_href("delivery"))
            }
        })
    }
}

fn turn_on(review: Review, route: &pb::Route, topology: &Topology) -> Review {
    let spec = route.spec.clone().unwrap_or_default();
    review
        .changes([Change::update("Status", "Disabled", "Active")])
        .consequence(format!(
            "Serves {} ({}).",
            labels(&served(spec.capabilities.as_ref())),
            super::access::describe(spec.access_policy.as_ref(), None, topology.surface.public),
        ))
        .consequence(format!(
            "Not advertised to {} clients until published.",
            topology.surface.slug
        ))
        .confirm("Enable route")
}

/// Lists audiences whose published route blocks disabling `route`.
fn turn_off_blockers(topology: &Topology, route: &pb::Route) -> Vec<String> {
    topology
        .advertised_for(&route.stable_id)
        .into_iter()
        .map(|audience| {
            format!(
                "Published route for {}. Publish another route first.",
                audience_label(audience)
            )
        })
        .collect()
}

fn turn_off(review: Review, route: &pb::Route, topology: &Topology) -> Review {
    let spec = route.spec.clone().unwrap_or_default();
    let served = served(spec.capabilities.as_ref());
    let lost: Vec<_> = served
        .iter()
        .filter(|audience| {
            !topology.routes.iter().any(|other| {
                other.stable_id != route.stable_id
                    && is_enabled(other)
                    && super::describe::served(
                        other
                            .spec
                            .as_ref()
                            .and_then(|spec| spec.capabilities.as_ref()),
                    )
                    .contains(audience)
            })
        })
        .copied()
        .collect();
    let mut review = review
        .changes([Change::update("Status", "Active", "Disabled")])
        .warning(format!(
            "All requests to {} fail immediately for {}.",
            route.canonical_rendered_url, topology.surface.slug
        ));
    if !lost.is_empty() {
        review = review.warning(format!(
            "Last active route for {}. {} has no remaining routes for it.",
            labels(&lost),
            topology.surface.slug
        ));
    }
    review
        .consequence("Stored content is unaffected.")
        .confirm("Disable route")
}

/// Sets the published route advertised for one audience.
pub(super) struct Publish;

impl Publish {
    /// Returns enabled routes serving `audience`.
    fn choices(topology: &Topology, audience: &str) -> Vec<Choice> {
        topology
            .routes
            .iter()
            .filter(|route| is_enabled(route) && serves(route, audience))
            .map(|route| {
                Choice::new(&route.stable_id, &route.canonical_rendered_url)
                    .about(health(route).label)
            })
            .collect()
    }
}

fn serves(route: &pb::Route, audience: &str) -> bool {
    served(
        route
            .spec
            .as_ref()
            .and_then(|spec| spec.capabilities.as_ref()),
    )
    .contains(&audience)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Publish {
    fn meta(&self) -> Meta {
        Meta {
            key: "address-publish",
            permission: "route.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let offered: Vec<_> = audiences(topology.surface.is_cache, false).collect();
        let kinds = offered
            .iter()
            .map(|audience| Choice::new(audience.key, audience.label).about(audience.about))
            .collect();
        let first = offered.first().map_or("nix_cache", |audience| audience.key);

        let mut form = Form::new("Publish route", cx.page_href("delivery")).field(
            Field::cards("audience", "Audience", kinds)
                .value(first)
                .required(),
        );
        // Each audience has its own route list, labeled with the audience name.
        for (field, audience) in FIELDS {
            if !offered.iter().any(|known| known.key == audience) {
                continue;
            }
            let choices = Self::choices(&topology, audience);
            let enabled: Vec<_> = choices.iter().map(|choice| choice.value.clone()).collect();
            let published: Vec<_> = topology
                .advertisements
                .iter()
                .map(|record| (record.audience.clone(), record.route_id.clone()))
                .collect();
            let hint = if choices.is_empty() {
                "No enabled route serves this audience."
            } else {
                "Active routes serving this audience."
            };
            let asked = values.get("address");
            let suggested = if enabled.iter().any(|id| id == asked) {
                asked.to_string()
            } else {
                route_selection_for_audience(audience, &published, &enabled)
            };
            let label = format!("{} route", audience_label(audience));
            form = form.field(
                Field::select(field, label, choices)
                    .hint(hint)
                    .value(suggested)
                    .required()
                    .when("audience", &[audience]),
            );
        }
        Ok(form)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
        let audience = values.get("audience");
        let field = field_for(audience);
        let route = topology
            .route(values.get(field))
            .ok_or_else(|| ActionError::field(field, "Select a route."))?;
        let kind = audience_label(audience);
        let url = &route.canonical_rendered_url;
        let summary = format!("publish {url} for {kind}.");

        let current = topology
            .advertisements
            .iter()
            .find(|record| record.audience == audience);
        if current.is_some_and(|record| record.route_id == route.stable_id) {
            return Ok(Review::direct(summary)
                .blocker("Already published for this audience. Choose another route."));
        }
        let response = cx
            .svc
            .plan_set_route_advertisement(
                cx.auth(),
                pb::PlanRouteAdvertisementRequest {
                    surface: Some(topology.surface.reference()),
                    audience: audience.to_string(),
                    route_id: route.stable_id.clone(),
                    expected_resource_version: current
                        .map(|record| record.resource_version.clone())
                        .unwrap_or_default(),
                    idempotency_key: key.to_string(),
                },
            )
            .await;

        let previous = super::published_address(&topology, audience);
        let mut review = planned_or_blocked(response, summary)?
            .changes([Change::update(
                format!("{kind} route"),
                previous.unwrap_or("Unpublished"),
                url,
            )])
            .illustration(route_path(&topology, &infrastructure, route))
            .consequence(format!(
                "New {} client setups advertise {url}.",
                topology.surface.slug
            ))
            .confirm("Publish route");
        if let Some(previous) = previous {
            review = review.consequence(format!(
                "Existing clients on {previous} keep working while it remains active."
            ));
        }
        let state = health(route);
        if state.tone != Tone::Good {
            review = review.warning(format!(
                "Route status is {}. Publishing before Ready may fail client downloads.",
                state.label
            ));
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .set_route_advertisement(
                cx.auth(),
                confirm!(confirmed, ApplyRouteAdvertisementRequest),
            )
            .await?;
        Ok(Receipt::done(
            format!(
                "Published {} route.",
                audience_label(values.get("audience"))
            ),
            cx.page_href("delivery"),
        ))
    }
}

/// Route field name for each publishable audience.
const FIELDS: [(&str, &str); 3] = [
    ("cache_address", "nix_cache"),
    ("git_address", "git"),
    ("web_address", "web"),
];

fn field_for(audience: &str) -> &'static str {
    FIELDS
        .iter()
        .find(|(_, known)| *known == audience)
        .map_or(FIELDS[0].0, |(field, _)| field)
}

#[cfg(test)]
mod tests {
    use super::super::super::placements::surface::fixtures::topology;
    use super::super::describe::{AUDIENCES, fixtures::route};
    use super::*;

    #[test]
    fn a_published_address_cannot_be_turned_off_first() {
        let mut state = topology(Vec::new(), "");
        state.routes = vec![route("r", "https://a.example", "main")];
        assert!(turn_off_blockers(&state, &state.routes[0]).is_empty());
        state.advertisements = vec![pb::RouteAdvertisement {
            audience: "nix_cache".into(),
            route_id: "r".into(),
            ..Default::default()
        }];
        assert_eq!(turn_off_blockers(&state, &state.routes[0]).len(), 1);
    }

    #[test]
    fn losing_the_last_address_is_said_plainly() {
        let mut state = topology(Vec::new(), "");
        state.routes = vec![route("r", "https://a.example", "main")];
        let review = turn_off(Review::direct("x"), &state.routes[0], &state);
        assert_eq!(review.warnings.len(), 2);

        state.routes.push(route("s", "https://b.example", "main"));
        let review = turn_off(Review::direct("x"), &state.routes[0], &state);
        assert_eq!(review.warnings.len(), 1);
    }

    #[test]
    fn every_publishable_audience_has_a_field() {
        for audience in AUDIENCES.iter().filter(|audience| audience.key != "oci") {
            assert!(FIELDS.iter().any(|(_, known)| *known == audience.key));
        }
    }
}
