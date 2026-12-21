//! Defaults: what new registries and caches use when nobody chooses.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::estate::{Estate, Kind, detail_href, provider_label};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Kinds that can have a default: field name, label, and purpose.
const DEFAULTS: &[(Kind, &str, &str, &str)] = &[
    (
        Kind::Storage,
        "storage",
        "Storage",
        "Where new registries and caches keep their files.",
    ),
    (
        Kind::Domain,
        "domain",
        "Domain",
        "The hostname suggested for new endpoints.",
    ),
    (
        Kind::Endpoint,
        "endpoint",
        "Endpoint",
        "The address new registries and caches are served from.",
    ),
    (
        Kind::Gateway,
        "gateway",
        "Gateway",
        "The direct path to storage for new download URLs.",
    ),
];

/// Reads this scope's defaults.
///
/// # Errors
///
/// Returns the service failure.
async fn current(cx: &Cx) -> Result<pb::TopologyDefaults, RpcError> {
    let response = match cx.org_slug() {
        Ok(slug) => {
            cx.svc
                .get_organization_topology_defaults(
                    cx.auth(),
                    pb::GetOrganizationTopologyDefaultsRequest {
                        org_slug: slug.to_string(),
                    },
                )
                .await?
        }
        // Only the Hub's own pages have no organization.
        Err(_) => {
            cx.svc
                .get_instance_topology_defaults(
                    cx.auth(),
                    pb::GetInstanceTopologyDefaultsRequest {},
                )
                .await?
        }
    };
    Ok(response.defaults.unwrap_or_default())
}

fn chosen(defaults: &pb::TopologyDefaults, kind: Kind) -> (&str, i64) {
    match kind {
        Kind::Storage => (&defaults.binding_id, 0),
        Kind::Domain => (&defaults.domain_id, 0),
        Kind::Endpoint => (&defaults.endpoint_id, defaults.endpoint_generation),
        Kind::Gateway => (&defaults.gateway_id, defaults.gateway_generation),
        Kind::Policy => ("", 0),
    }
}

/// Names a chosen default, including the version where one is pinned.
fn label(estate: &Estate, defaults: &pb::TopologyDefaults, kind: Kind) -> String {
    let (id, version) = chosen(defaults, kind);
    if id.is_empty() {
        return "No default".to_string();
    }
    let name = estate
        .name(kind, id)
        .unwrap_or_else(|| format!("Something you can't see ({id})"));
    if version > 0 {
        format!("{name}, version {version}")
    } else {
        name
    }
}

/// Shows this scope's defaults.
///
/// # Errors
///
/// Returns a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let defaults = current(cx).await?;
    let rows: Vec<(&str, Html)> = DEFAULTS
        .iter()
        .map(|(kind, _, title, about)| {
            let (id, version) = chosen(&defaults, *kind);
            let latest = latest_version(&estate, *kind, id);
            let value = html! {
                @if estate.name(*kind, id).is_some() {
                    a href=(detail_href(cx, *kind, id)) { (label(&estate, &defaults, *kind)) }
                } @else if id.is_empty() {
                    span.dim { "No default" }
                } @else {
                    (label(&estate, &defaults, *kind))
                }
                @if version > 0 && latest > version {
                    " " (ui::badge(ui::Tone::Warn, "Newer version available"))
                }
                small { (about) }
            };
            (*title, value)
        })
        .collect();
    let edit = cx
        .allows("binding.manage")
        .then(|| ui::button("Change defaults", &cx.action_href("defaults-edit")));
    Ok(Page::new(
        "Defaults",
        html! {
            (ui::section("Used for new registries and caches", "Changing a default never moves anything that already exists.", ui::facts(&rows)))
            @if !defaults.resource_version.is_empty() {
                details.panel {
                    summary { "Technical details" }
                    (ui::facts(&[("Record version", html! { code { (defaults.resource_version) } })]))
                }
            }
        },
    )
    .lead("What new registries and caches start with, so people don't have to choose each time.")
    .action_if(edit.is_some(), html! { @if let Some(edit) = edit { (edit) } }))
}

fn latest_version(estate: &Estate, kind: Kind, id: &str) -> i64 {
    match kind {
        Kind::Endpoint => estate
            .endpoint(id)
            .map_or(0, |endpoint| endpoint.desired_generation),
        Kind::Gateway => estate
            .gateway(id)
            .map_or(0, |gateway| gateway.desired_generation),
        _ => 0,
    }
}

/// Changes this scope's defaults.
pub(super) struct EditDefaults;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditDefaults {
    fn meta(&self) -> Meta {
        Meta {
            key: "defaults-edit",
            permission: "binding.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let estate = Estate::load(cx, Kind::ALL).await?;
        let defaults = current(cx).await?;
        let form = Form::new("Change defaults", cx.page_href("defaults"))
            .intro("These apply only to what is created from now on.");
        Ok(DEFAULTS
            .iter()
            .fold(form, |form, (kind, field, title, about)| {
                form.field(
                    Field::select(field, *title, choices(&estate, &defaults, *kind))
                        .hint(*about)
                        .value(chosen(&defaults, *kind).0),
                )
            }))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let estate = Estate::load(cx, Kind::ALL).await?;
        let before = current(cx).await?;
        let after = selected(&estate, &before, cx.scope_key().await?, values)?;
        let request = pb::PlanSetTopologyDefaultsRequest {
            defaults: Some(after.clone()),
            expected_resource_version: before.resource_version.clone(),
            idempotency_key: key.to_string(),
        };
        let summary = "change what new registries and caches use.";
        let changes: Vec<Option<Change>> = DEFAULTS
            .iter()
            .map(|(kind, _, title, _)| {
                Change::update(
                    *title,
                    label(&estate, &before, *kind),
                    label(&estate, &after, *kind),
                )
            })
            .collect();
        if changes.iter().all(Option::is_none) {
            return Ok(Review::direct(summary)
                .blocker("These are the same defaults as now. Change something first."));
        }

        let response = if cx.org_slug().is_ok() {
            cx.svc
                .plan_set_organization_topology_defaults(cx.auth(), request)
                .await?
        } else {
            cx.svc
                .plan_set_instance_topology_defaults(cx.auth(), request)
                .await?
        };
        Ok(Review::planned(response, summary)?
            .changes(changes)
            .consequence("Registries and caches that already exist stay where they are.")
            .confirm("Save defaults"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplySetTopologyDefaultsRequest);
        if cx.org_slug().is_ok() {
            cx.svc
                .apply_set_organization_topology_defaults(cx.auth(), request)
                .await?;
        } else {
            cx.svc
                .apply_set_instance_topology_defaults(cx.auth(), request)
                .await?;
        }
        Ok(Receipt::done("Defaults saved", cx.page_href("defaults")))
    }
}

fn choices(estate: &Estate, defaults: &pb::TopologyDefaults, kind: Kind) -> Vec<Choice> {
    let mut choices = vec![Choice::new("", "No default")];
    match kind {
        Kind::Storage => choices.extend(estate.bindings.iter().map(|binding| {
            Choice::new(
                &binding.stable_id,
                format!(
                    "{} ({})",
                    super::estate::binding_name(binding),
                    provider_label(binding)
                ),
            )
        })),
        Kind::Domain => choices.extend(
            estate
                .domains
                .iter()
                .map(|domain| Choice::new(&domain.stable_id, &domain.hostname)),
        ),
        Kind::Endpoint => {
            choices.extend(estate.endpoints.iter().map(|endpoint| {
                Choice::new(&endpoint.stable_id, estate.endpoint_address(endpoint))
            }))
        }
        Kind::Gateway => choices.extend(
            estate
                .gateways
                .iter()
                .map(|gateway| Choice::new(&gateway.stable_id, estate.gateway_address(gateway))),
        ),
        Kind::Policy => {}
    }

    // Saving another field must not clear a default this person can't see.
    let (id, _) = chosen(defaults, kind);
    if !id.is_empty() && !choices.iter().any(|choice| choice.value == id) {
        choices.push(Choice::new(id, label(estate, defaults, kind)));
    }
    choices
}

/// Builds the new defaults from the submitted IDs.
///
/// Endpoints and gateways are pinned to a version. Choosing one pins the
/// version in use now.
fn selected(
    estate: &Estate,
    before: &pb::TopologyDefaults,
    scope_key: String,
    values: &Values,
) -> Result<pb::TopologyDefaults, ActionError> {
    let versioned = |kind: Kind, field: &'static str| {
        let id = values.get(field);
        if id.is_empty() {
            return Ok((String::new(), 0));
        }
        let (previous, pinned) = chosen(before, kind);
        let version = match latest_version(estate, kind, id) {
            0 if previous == id => pinned,
            0 => return Err(ActionError::field(field, "Choose something from the list.")),
            latest => latest,
        };
        Ok((id.to_string(), version))
    };
    let (endpoint_id, endpoint_generation) = versioned(Kind::Endpoint, "endpoint")?;
    let (gateway_id, gateway_generation) = versioned(Kind::Gateway, "gateway")?;
    Ok(pb::TopologyDefaults {
        scope_key,
        binding_id: values.get("storage").to_string(),
        domain_id: values.get("domain").to_string(),
        endpoint_id,
        endpoint_generation,
        gateway_id,
        gateway_generation,
        resource_version: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choosing_an_endpoint_pins_its_current_version() {
        let estate = Estate {
            endpoints: vec![pb::Endpoint {
                stable_id: "e".into(),
                desired_generation: 4,
                ..Default::default()
            }],
            ..Estate::default()
        };
        let before = pb::TopologyDefaults {
            gateway_id: "hidden".into(),
            gateway_generation: 2,
            ..Default::default()
        };
        let choose = |body: &str| {
            selected(
                &estate,
                &before,
                "org:1".into(),
                &Values::from_body(body.as_bytes()),
            )
        };

        let after = choose("endpoint=e&gateway=hidden").unwrap();
        assert_eq!(
            (after.endpoint_generation, after.gateway_generation),
            (4, 2)
        );
        let cleared = choose("endpoint=&gateway=").unwrap();
        assert_eq!(
            (cleared.endpoint_id.as_str(), cleared.endpoint_generation),
            ("", 0)
        );
        assert!(matches!(
            choose("endpoint=unknown"),
            Err(ActionError::Field("endpoint", _))
        ));
        assert!(
            choices(&estate, &before, Kind::Gateway)
                .iter()
                .any(|choice| choice.value == "hidden")
        );
    }
}
