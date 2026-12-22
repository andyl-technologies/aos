//! Scope defaults for new registries and binary caches.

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

const DEFAULTS: &[(Kind, &str, &str)] = &[
    (Kind::Storage, "storage", "Storage"),
    (Kind::Domain, "domain", "Domain"),
    (Kind::Endpoint, "endpoint", "Endpoint"),
    (Kind::Gateway, "gateway", "Gateway"),
];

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

fn label(estate: &Estate, defaults: &pb::TopologyDefaults, kind: Kind) -> String {
    let (id, version) = chosen(defaults, kind);
    if id.is_empty() {
        return "Unset".to_string();
    }
    let name = estate
        .name(kind, id)
        .unwrap_or_else(|| format!("Hidden ({id})"));
    if version > 0 {
        format!("{name} (v{version})")
    } else {
        name
    }
}

/// Renders scope defaults.
///
/// # Errors
///
/// Returns service failures.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let defaults = current(cx).await?;
    let rows: Vec<(&str, Html)> = DEFAULTS
        .iter()
        .map(|(kind, _, title)| {
            let (id, version) = chosen(&defaults, *kind);
            let latest = latest_version(&estate, *kind, id);
            let value = html! {
                @if estate.name(*kind, id).is_some() {
                    a href=(detail_href(cx, *kind, id)) { (label(&estate, &defaults, *kind)) }
                } @else if id.is_empty() {
                    span.dim { "Unset" }
                } @else {
                    (label(&estate, &defaults, *kind))
                }
                @if version > 0 && latest > version {
                    " " (ui::badge(ui::Tone::Warn, "Stale"))
                }
            };
            (*title, value)
        })
        .collect();
    let edit = cx
        .allows("binding.manage")
        .then(|| ui::button("Edit defaults", &cx.action_href("defaults-edit")));
    Ok(Page::new(
        "Defaults",
        html! {
            (ui::section("Storage & delivery", ui::facts(&rows)))
            @if !defaults.resource_version.is_empty() {
                details.panel {
                    summary { "Technical details" }
                    (ui::facts(&[("Version", html! { code { (defaults.resource_version) } })]))
                }
            }
        },
    )
    .action_if(
        edit.is_some(),
        html! { @if let Some(edit) = edit { (edit) } },
    ))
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

/// Edits scope defaults.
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
        let form = Form::new("Edit defaults", cx.page_href("defaults"));
        Ok(DEFAULTS.iter().fold(form, |form, (kind, field, title)| {
            form.field(
                Field::select(field, *title, choices(&estate, &defaults, *kind))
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
        let summary = "update storage and delivery defaults.";
        let changes: Vec<Option<Change>> = DEFAULTS
            .iter()
            .map(|(kind, _, title)| {
                Change::update(
                    *title,
                    label(&estate, &before, *kind),
                    label(&estate, &after, *kind),
                )
            })
            .collect();
        if changes.iter().all(Option::is_none) {
            return Ok(Review::direct(summary).blocker("No changes made."));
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
            .consequence("Applies to newly created registries and caches only.")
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
        Ok(Receipt::done("Defaults saved.", cx.page_href("defaults")))
    }
}

fn choices(estate: &Estate, defaults: &pb::TopologyDefaults, kind: Kind) -> Vec<Choice> {
    let mut choices = vec![Choice::new("", "Unset")];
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

    let (id, _) = chosen(defaults, kind);
    if !id.is_empty() && !choices.iter().any(|choice| choice.value == id) {
        choices.push(Choice::new(id, label(estate, defaults, kind)));
    }
    choices
}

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
            0 => return Err(ActionError::field(field, "Select a valid option.")),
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
