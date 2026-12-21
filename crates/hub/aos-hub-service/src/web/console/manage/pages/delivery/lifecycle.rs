//! Turning addresses on or off, removing them, and publishing them.

use aos_hub_api as pb;
use aos_hub_ui::route_selection_for_audience;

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
use crate::web::console::manage::form::{Choice, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::Tone;
use crate::web::console::manage::values::Values;

/// Makes an address answer.
pub(super) const TURN_ON: Switch = Switch { to: To::On };

/// Makes an address stop answering.
pub(super) const TURN_OFF: Switch = Switch { to: To::Off };

/// Deletes an address that is turned off.
pub(super) const REMOVE: Switch = Switch { to: To::Removed };

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum To {
    On,
    Off,
    Removed,
}

/// Turns an address on or off, or removes it.
pub(super) struct Switch {
    to: To,
}

/// Finds the address named by the draft.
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
            To::On => "Turn on this address",
            To::Off => "Turn off this address",
            To::Removed => "Remove this address",
        };
        Ok(Form::new(title, address_href(cx, route))
            .field(Field::hidden("address", &route.stable_id)))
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
        let address = &route.canonical_rendered_url;
        match self.to {
            To::On => {
                let response = cx.svc.plan_enable_route(cx.auth(), request).await;
                Ok(turn_on(
                    planned_or_blocked(response, format!("turn on {address}."))?,
                    route,
                    &topology,
                )
                .illustration(route_path(&topology, &infrastructure, route)))
            }
            To::Off => {
                let blockers = turn_off_blockers(&topology, route);
                let summary = format!("stop all downloads from {address}.");
                let review = if blockers.is_empty() {
                    let response = cx.svc.plan_disable_route(cx.auth(), request).await;
                    planned_or_blocked(response, summary)?
                } else {
                    // The service accepts the plan and fails only when it's
                    // applied, so say what's in the way right here.
                    blockers
                        .into_iter()
                        .fold(Review::direct(summary), Review::blocker)
                };
                Ok(turn_off(review, route, &topology))
            }
            To::Removed => {
                let summary = format!("remove {address} for good.");
                let review = if is_enabled(route) {
                    Review::direct(summary)
                        .blocker("The address is still turned on. Turn it off first")
                } else {
                    let response = cx.svc.plan_delete_route(cx.auth(), request).await;
                    planned_or_blocked(response, summary)?
                };
                Ok(review
                    .change(Change::remove("Address", address))
                    .consequence("Its settings and history of checks are deleted. This can't be undone.")
                    .consequence("Stored content isn't touched.")
                    .consequence("The address stays reserved, so nobody else can take it over and serve something different to people who still use it.")
                    .confirm("Remove address"))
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
                Receipt::done(
                    "The address is on. The Hub is checking that it works.",
                    page,
                )
            }
            To::Off => {
                cx.svc.disable_route(cx.auth(), request).await?;
                Receipt::done("The address is off.", page)
            }
            To::Removed => {
                cx.svc.delete_route(cx.auth(), request).await?;
                Receipt::done("The address is removed.", cx.page_href("delivery"))
            }
        })
    }
}

fn turn_on(review: Review, route: &pb::Route, topology: &Topology) -> Review {
    let spec = route.spec.clone().unwrap_or_default();
    review
        .changes([Change::update("Status", "Turned off", "On")])
        .consequence(format!(
            "{} can download {} from it again.",
            super::access::describe(spec.access_policy.as_ref(), None),
            labels(&served(spec.capabilities.as_ref())).to_lowercase()
        ))
        .consequence(format!(
            "Clients of {} aren't told about it until you publish it.",
            topology.surface.slug
        ))
        .confirm("Turn on")
}

/// Lists what would make the service refuse to turn an address off.
fn turn_off_blockers(topology: &Topology, route: &pb::Route) -> Vec<String> {
    topology
        .advertised_for(&route.stable_id)
        .into_iter()
        .map(|audience| {
            format!(
                "Clients are told to use this address for {}. Publish a different address for that first, under Delivery",
                audience_label(audience).to_lowercase()
            )
        })
        .collect()
}

fn turn_off(review: Review, route: &pb::Route, topology: &Topology) -> Review {
    let spec = route.spec.clone().unwrap_or_default();
    let served = served(spec.capabilities.as_ref());
    // Whatever only this address serves goes completely offline.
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
        .changes([Change::update("Status", "On", "Turned off")])
        .warning(format!(
            "Every download from {} fails from then on. This affects {}, wherever this address is used in settings, scripts, or build machines",
            route.canonical_rendered_url,
            topology.surface.people()
        ));
    if !lost.is_empty() {
        review = review.warning(format!(
            "This is the only working address for {}. {} can't be downloaded at all from an address of its own afterwards",
            labels(&lost).to_lowercase(),
            topology.surface.slug
        ));
    }
    review
        .consequence("Stored content isn't touched, and you can turn the address on again.")
        .confirm("Turn off")
}

/// Chooses which address clients are told to use for one kind of download.
pub(super) struct Publish;

impl Publish {
    /// Offers addresses that are turned on and serve the audience.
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

        let mut form = Form::new("Choose a published address", cx.page_href("delivery"))
            .intro("New setups use the published address automatically. Every kind of download has one.")
            .field(
                Field::cards("audience", "For which kind of download?", kinds)
                    .value(first)
                    .required(),
            );
        // One list per kind, because each address serves only some of them.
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
                "No address serves this yet. Set one up, or change an address to include it."
            } else {
                "Only addresses that are turned on and serve this are listed."
            };
            // A link from an address's own page asks for that address.
            let asked = values.get("address");
            let suggested = if enabled.iter().any(|id| id == asked) {
                asked.to_string()
            } else {
                route_selection_for_audience(audience, &published, &enabled)
            };
            form = form.field(
                Field::select(field, "Address", choices)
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
            .ok_or_else(|| ActionError::field(field, "Choose an address from the list."))?;
        let kind = audience_label(audience).to_lowercase();
        let address = &route.canonical_rendered_url;
        let summary = format!("tell clients to use {address} for {kind}.");

        let current = topology
            .advertisements
            .iter()
            .find(|record| record.audience == audience);
        if current.is_some_and(|record| record.route_id == route.stable_id) {
            return Ok(Review::direct(summary)
                .blocker("Clients already use this address. Go back and choose a different one"));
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
                format!("Address for {kind}"),
                previous.unwrap_or("Not published"),
                address,
            )])
            .illustration(route_path(&topology, &infrastructure, route))
            .consequence(format!(
                "New setups of {} use this address from now on.",
                topology.surface.slug
            ))
            .confirm("Publish address");
        if let Some(previous) = previous {
            review = review.consequence(format!(
                "People already set up with {previous} can keep using it for as long as it's turned on."
            ));
        }
        let state = health(route);
        if state.tone != Tone::Good {
            review = review.warning(format!(
                "This address isn't confirmed to work (it's {}). If you publish it now, new setups of {} may fail to download",
                state.label.to_lowercase(),
                topology.surface.slug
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
                "Clients now use the new address for {}.",
                audience_label(values.get("audience")).to_lowercase()
            ),
            cx.page_href("delivery"),
        ))
    }
}

/// Address field for each audience that can be published.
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
