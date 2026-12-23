//! Creates and edits gateways.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::common::{carry_field, check_id, id_field, plain_warnings, request_path};
use super::super::endpoints::can_serve_storage;
use super::super::estate::{Directory, Estate, Kind, detail_href, new_id};
use super::super::pins::endpoint_generations;
use super::access::{self, split_version};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Builds the prerequisite blocker when no non-Hub endpoint or storage binding exists.
fn gateway_blocker(cx: &Cx, has_endpoints: bool, has_storage: bool) -> (String, Html) {
    match (has_endpoints, has_storage) {
        (false, false) => {
            let msg = "Requires a non-Hub endpoint and a storage binding.";
            let note = ui::note(
                Tone::Warn,
                "Prerequisites missing",
                html! {
                    p { (msg) }
                    p {
                        (ui::button("Add endpoint", &cx.action_href_with("endpoint-create", &[("ingress", "external")]))) " "
                        (ui::button_secondary("Add storage", &cx.action_href("binding-create")))
                    }
                },
            );
            (msg.to_string(), note)
        }
        (false, true) => {
            let msg = "Requires a CDN, storage, or Layer-7 proxy endpoint.";
            let note = ui::note(
                Tone::Warn,
                "No eligible endpoint",
                html! {
                    p { (msg) }
                    p { (ui::button("Add endpoint", &cx.action_href_with("endpoint-create", &[("ingress", "external")]))) }
                },
            );
            (msg.to_string(), note)
        }
        (true, false) => {
            let msg = "Requires a storage binding.";
            let note = ui::note(
                Tone::Warn,
                "No storage bindings",
                html! {
                    p { (msg) }
                    p { (ui::button("Add storage", &cx.action_href("binding-create"))) }
                },
            );
            (msg.to_string(), note)
        }
        (true, true) => (String::new(), html! {}),
    }
}

/// Creates a gateway (starts disabled).
pub(in super::super) struct AddGateway;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddGateway {
    fn meta(&self) -> Meta {
        Meta {
            key: "gateway-create",
            permission: "gateway.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let estate = Estate::load(cx, Kind::ALL).await?;
        let endpoints: Vec<Choice> = usable_endpoints(&estate)
            .map(|endpoint| {
                Choice::new(
                    format!("{}#{}", endpoint.stable_id, endpoint.desired_generation),
                    estate.endpoint_address(endpoint),
                )
            })
            .collect();
        if endpoints.is_empty() || estate.bindings.is_empty() {
            let (_, blocker) =
                gateway_blocker(cx, !endpoints.is_empty(), !estate.bindings.is_empty());
            return Ok(Form::new("Add gateway", cx.page_href("gateways"))
                .step(Step::new("Prerequisites").aside(blocker)));
        }

        let preselected = endpoints
            .iter()
            .find(|choice| {
                split_version(&choice.value).is_some_and(|(id, _)| id == values.get("endpoint"))
            })
            .or_else(|| endpoints.first().filter(|_| endpoints.len() == 1))
            .map(|choice| choice.value.clone())
            .unwrap_or_default();

        let start = Step::new("Target")
            .field(
                Field::select("endpoint", "Endpoint", endpoints)
                    .hint("Non-Hub endpoints only.")
                    .value(preselected)
                    .required(),
            )
            .field(path_field("/"))
            .field(Field::select("binding", "Storage", estate.binding_choices()).required());
        Ok(Form::new("Add gateway", cx.page_href("gateways"))
            .step(start)
            .step(access::step(&estate, None))
            .step(
                Step::new("Advanced")
                    .field(folder_field("/"))
                    .field(id_field(Kind::Gateway)),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let estate = Estate::load(cx, Kind::ALL).await?;
        let mut errors = answer_errors(&estate, values, None);
        check_id(values, &mut errors);
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let estate = Estate::load(cx, Kind::ALL).await?;
        let has_endpoints = usable_endpoints(&estate).next().is_some();
        if !has_endpoints || estate.bindings.is_empty() {
            let (reason, blocker) = gateway_blocker(cx, has_endpoints, !estate.bindings.is_empty());
            return Ok(Review::direct("add a gateway.")
                .blocker(reason)
                .illustration(blocker));
        }

        let spec = spec(values)?;
        let address = address(&estate, &spec);
        let response = cx
            .svc
            .plan_create_gateway(
                cx.auth(),
                pb::PlanGatewayMutationRequest {
                    stable_id: new_id(
                        Kind::Gateway,
                        &format!("{} {}", host_of(&address), spec.client_base_path),
                        values.optional("permanent_id"),
                        key,
                    ),
                    owner_scope_key: estate.scope.clone(),
                    revision: Some(spec.clone()),
                    idempotency_key: key.to_string(),
                    ..Default::default()
                },
            )
            .await?;
        let storage = estate.binding_name(&spec.binding_id);
        let endpoint = estate.address_of(&spec.endpoint_id);
        let mut review = Review::planned(response, format!("add gateway {address}."))?
            .change(Change::add("Gateway", &address))
            .change(Change::add("Storage", &storage))
            .change(Change::add("Origin prefix", folder(&spec.origin_prefix)))
            .change(Change::add(
                "Access",
                access::describe(&estate, spec.access_policy.as_ref()),
            ))
            .consequence("Starts disabled; enable once reconciliation succeeds.")
            .consequence("Bypasses Hub authentication and permissions.")
            .consequence("Hub does not configure your CDN or proxy.")
            .illustration(request_path(
                None,
                Some((&endpoint, Tone::Quiet)),
                Some((&spec.client_base_path, Tone::Quiet)),
                Some((&storage, Tone::Quiet)),
            ))
            .confirm("Add gateway");
        if is_public(&spec) {
            review = review.warning(OPEN_WARNING);
        }
        plain_warnings(&mut review.warnings);
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let gateway = cx
            .svc
            .create_gateway(cx.auth(), confirm!(confirmed, ApplyGatewayMutationRequest))
            .await?
            .gateway
            .unwrap_or_default();
        Ok(Receipt::done(
            "Gateway added (disabled).",
            detail_href(cx, Kind::Gateway, &gateway.stable_id),
        ))
    }
}

const OPEN_WARNING: &str =
    "Public access exposes all objects under this prefix, including private registries and caches.";

/// Edits a gateway by publishing a new generation.
pub(in super::super) struct EditGateway;

async fn owned(cx: &Cx, id: &str) -> Result<(Estate, pb::Gateway), PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let gateway = estate
        .gateway(id)
        .filter(|gateway| estate.owns(&gateway.owner_scope_key))
        .cloned()
        .ok_or(PageError::NotFound)?;
    Ok((estate, gateway))
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditGateway {
    fn meta(&self) -> Meta {
        Meta {
            key: "gateway-edit",
            permission: "gateway.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let (estate, gateway) = owned(cx, id).await?;
        let spec = gateway.desired.clone().unwrap_or_default();
        let current = format!("{}#{}", spec.endpoint_id, spec.endpoint_generation);
        let endpoints = version_choices(cx, &estate, &spec).await?;

        let mut start = Step::new("Target")
            .field(Field::hidden("id", id))
            .field(
                Field::select("endpoint", "Endpoint", endpoints)
                    .hint("Select a staged generation to migrate.")
                    .value(current)
                    .required(),
            )
            .field(path_field(or_root(&spec.client_base_path)))
            .field(
                Field::select("binding", "Storage", estate.binding_choices())
                    .hint("Objects must already exist in target storage.")
                    .value(&spec.binding_id)
                    .required(),
            )
            .field(folder_field(or_root(&spec.origin_prefix)));
        if let Some(carry) = carry_field(cx, &estate, &gateway.grants).await? {
            start = start.field(carry);
        }
        Ok(
            Form::new("Edit gateway", detail_href(cx, Kind::Gateway, id))
                .step(start)
                .step(access::step(&estate, spec.access_policy.as_ref())),
        )
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let (estate, gateway) = owned(cx, values.get("id")).await?;
        Ok(answer_errors(&estate, values, Some(&gateway)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (estate, gateway) = owned(cx, id).await?;
        let before = gateway.desired.clone().unwrap_or_default();
        let after = spec(values)?;
        let summary = format!("update gateway {}.", estate.gateway_address(&gateway));
        let update_mask = changed_fields(&before, &after);
        if update_mask.is_empty() {
            return Ok(Review::direct(summary).blocker("No changes made."));
        }

        let carried = values.list("carry");
        let response = cx
            .svc
            .plan_update_gateway(
                cx.auth(),
                pb::PlanGatewayMutationRequest {
                    stable_id: id.to_string(),
                    owner_scope_key: String::new(),
                    revision: Some(after.clone()),
                    carry_forward_consumer_scopes: carried.clone(),
                    expected_resource_version: gateway.resource_version.clone(),
                    idempotency_key: key.to_string(),
                    update_mask,
                },
            )
            .await?;
        let urls = super::routes(cx, id).await?.len();
        let mut review = Review::planned(response, summary)?
            .changes([
                Change::update(
                    "Gateway",
                    address(&estate, &before),
                    address(&estate, &after),
                ),
                Change::update(
                    "Endpoint generation",
                    format!("v{}", before.endpoint_generation),
                    format!("v{}", after.endpoint_generation),
                ),
                Change::update(
                    "Storage",
                    estate.binding_name(&before.binding_id),
                    estate.binding_name(&after.binding_id),
                ),
                Change::update(
                    "Origin prefix",
                    folder(&before.origin_prefix),
                    folder(&after.origin_prefix),
                ),
                Change::update(
                    "Access",
                    access::describe(&estate, before.access_policy.as_ref()),
                    access::describe(&estate, after.access_policy.as_ref()),
                ),
            ])
            .consequence("Reconciles before going live.")
            .confirm("Save gateway");
        if urls > 0 {
            review = review.warning(format!(
                "Affects {urls} {}. Update CDN/proxy config to match or downloads fail.",
                if urls == 1 { "route" } else { "routes" }
            ));
        }
        if is_public(&after) && !is_public(&before) {
            review = review.warning(OPEN_WARNING);
        }
        if !carried.is_empty() {
            let directory = Directory::load(cx, &estate.scope, &carried).await?;
            let names: Vec<String> = carried.iter().map(|key| directory.name(key)).collect();
            review = review.consequence(format!("Shared with {}.", names.join(", ")));
        }
        plain_warnings(&mut review.warnings);
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .update_gateway(cx.auth(), confirm!(confirmed, ApplyGatewayMutationRequest))
            .await?;
        Ok(Receipt::done(
            "Gateway updated.",
            detail_href(cx, Kind::Gateway, values.get("id")),
        ))
    }
}

fn usable_endpoints(estate: &Estate) -> impl Iterator<Item = &pb::Endpoint> {
    estate.endpoints.iter().filter(|endpoint| {
        endpoint
            .desired
            .as_ref()
            .is_some_and(|desired| can_serve_storage(desired.ingress_kind))
    })
}

async fn version_choices(
    cx: &Cx,
    estate: &Estate,
    current: &pb::GatewayRevisionSpec,
) -> Result<Vec<Choice>, PageError> {
    let mut choices = Vec::new();
    for endpoint in &estate.endpoints {
        let address = estate.endpoint_address(endpoint);
        let generations = if estate.owns(&endpoint.owner_scope_key) {
            endpoint_generations(cx, &endpoint.stable_id).await?
        } else {
            Vec::new()
        };
        if generations.is_empty() {
            let usable = endpoint
                .desired
                .as_ref()
                .is_some_and(|desired| can_serve_storage(desired.ingress_kind));
            if usable {
                choices.push(Choice::new(
                    format!("{}#{}", endpoint.stable_id, endpoint.desired_generation),
                    format!("{address} (v{})", endpoint.desired_generation),
                ));
            }
            continue;
        }
        choices.extend(
            generations
                .iter()
                .filter(|generation| {
                    generation
                        .desired
                        .as_ref()
                        .is_some_and(|desired| can_serve_storage(desired.ingress_kind))
                })
                .map(|generation| {
                    let state = if generation.selected {
                        "active"
                    } else {
                        "staged"
                    };
                    Choice::new(
                        format!("{}#{}", endpoint.stable_id, generation.generation),
                        format!("{address} (v{}, {state})", generation.generation),
                    )
                }),
        );
    }

    let value = format!("{}#{}", current.endpoint_id, current.endpoint_generation);
    if !choices.iter().any(|choice| choice.value == value) {
        choices.push(Choice::new(
            value,
            format!(
                "{} (v{}, current)",
                estate.address_of(&current.endpoint_id),
                current.endpoint_generation
            ),
        ));
    }
    Ok(choices)
}

fn path_field(value: &str) -> Field {
    Field::text("path", "Client path")
        .hint("Use / for root or a prefix like /downloads.")
        .value(value)
        .required()
}

fn folder_field(value: &str) -> Field {
    Field::text("folder", "Origin prefix")
        .hint("Storage subfolder; / uses binding root.")
        .value(value)
        .required()
}

fn or_root(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

fn folder(prefix: &str) -> String {
    if super::is_root(prefix) {
        "/".to_string()
    } else {
        prefix.to_string()
    }
}

fn path(field: &'static str, typed: &str) -> Result<String, ActionError> {
    let trimmed = typed.trim_matches('/');
    if trimmed.is_empty() {
        return Ok("/".to_string());
    }
    let valid = !trimmed.contains("://")
        && trimmed.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.chars().any(|character| {
                    character.is_whitespace()
                        || character.is_control()
                        || matches!(character, '?' | '#' | '\\' | '%')
                })
        });
    if valid {
        Ok(format!("/{trimmed}"))
    } else {
        Err(ActionError::field(
            field,
            "Invalid path (e.g. /downloads; no scheme, whitespace, ?, #, or %).",
        ))
    }
}

fn spec(values: &Values) -> Result<pb::GatewayRevisionSpec, ActionError> {
    let (endpoint_id, endpoint_generation) = split_version(values.get("endpoint"))
        .ok_or_else(|| ActionError::field("endpoint", "Select an endpoint."))?;
    Ok(pb::GatewayRevisionSpec {
        binding_id: values.get("binding").to_string(),
        endpoint_id: endpoint_id.to_string(),
        endpoint_generation,
        client_base_path: path("path", values.get("path"))?,
        origin_prefix: path("folder", values.get("folder"))?,
        access_policy: Some(access::policy(values)?),
    })
}

fn address(estate: &Estate, spec: &pb::GatewayRevisionSpec) -> String {
    estate.gateway_address(&pb::Gateway {
        desired: Some(spec.clone()),
        ..Default::default()
    })
}

fn host_of(address: &str) -> &str {
    let host = address.split_once("://").map_or(address, |(_, host)| host);
    host.split('/').next().unwrap_or(host)
}

fn is_public(spec: &pb::GatewayRevisionSpec) -> bool {
    matches!(
        spec.access_policy
            .as_ref()
            .and_then(|policy| policy.policy.as_ref()),
        Some(pb::delivery_access_policy::Policy::Public(_))
    )
}

fn answer_errors(estate: &Estate, values: &Values, editing: Option<&pb::Gateway>) -> Errors {
    let spec = match spec(values) {
        Ok(spec) => spec,
        Err(ActionError::Field(field, problem)) => {
            return Errors::from([(field.to_string(), problem)]);
        }
        Err(ActionError::Page(_)) => return Errors::new(),
    };
    let taken = estate.gateways.iter().any(|gateway| {
        editing.is_none_or(|editing| editing.stable_id != gateway.stable_id)
            && gateway.desired.as_ref().is_some_and(|other| {
                other.endpoint_id == spec.endpoint_id
                    && other.client_base_path.trim_matches('/')
                        == spec.client_base_path.trim_matches('/')
            })
    });
    if taken {
        Errors::from([(
            "path".to_string(),
            "Client path already in use on this endpoint.".to_string(),
        )])
    } else {
        Errors::new()
    }
}

fn changed_fields(
    before: &pb::GatewayRevisionSpec,
    after: &pb::GatewayRevisionSpec,
) -> Vec<String> {
    [
        ("binding_id", before.binding_id != after.binding_id),
        ("endpoint_id", before.endpoint_id != after.endpoint_id),
        (
            "endpoint_generation",
            before.endpoint_generation != after.endpoint_generation,
        ),
        (
            "client_base_path",
            before.client_base_path.trim_matches('/') != after.client_base_path.trim_matches('/'),
        ),
        (
            "origin_prefix",
            before.origin_prefix.trim_matches('/') != after.origin_prefix.trim_matches('/'),
        ),
        ("access_policy", before.access_policy != after.access_policy),
    ]
    .into_iter()
    .filter(|(_, changed)| *changed)
    .map(|(field, _)| format!("revision.{field}"))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_brought_into_the_accepted_form() {
        assert_eq!(path("path", "/").unwrap(), "/");
        assert_eq!(
            path("path", "downloads/stable/").unwrap(),
            "/downloads/stable"
        );
        for bad in ["https://x/y", "/a//b", "/a/../b", "/a?b", "/a b", "/a%2fb"] {
            assert!(path("path", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_changed_settings_are_sent() {
        let values = |path: &str| {
            Values::from_body(
                format!("endpoint=e%233&binding=b&path={path}&folder=/&access=public").as_bytes(),
            )
        };
        let before = spec(&values("/a")).unwrap();
        assert!(changed_fields(&before, &before).is_empty());
        let mut stored = before.clone();
        stored.origin_prefix = String::new();
        assert!(changed_fields(&stored, &before).is_empty());
        let after = spec(&values("/b")).unwrap();
        assert_eq!(
            changed_fields(&before, &after),
            ["revision.client_base_path"]
        );
        assert_eq!(before.endpoint_generation, 3);
    }

    #[test]
    fn a_path_can_be_used_once_per_endpoint() {
        let values = Values::from_body(b"endpoint=e%231&binding=b&path=a&folder=/&access=public");
        let gateway = pb::Gateway {
            stable_id: "g".into(),
            desired: Some(spec(&values).unwrap()),
            ..Default::default()
        };
        let estate = Estate {
            gateways: vec![gateway.clone()],
            ..Estate::default()
        };
        assert!(answer_errors(&estate, &values, None).contains_key("path"));
        assert!(answer_errors(&estate, &values, Some(&gateway)).is_empty());
    }
}
