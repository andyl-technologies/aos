//! Stages and activates endpoint generations.

use aos_hub_api as pb;
use maud::html;

use super::super::boundaries::{Stage, revisions};
use super::super::common::{carry_field, plain_warnings};
use super::super::estate::{Directory, Estate, Kind, detail_href};
use super::super::pins::endpoint_generations;
use super::create::{advanced_fields, describe_tls, ingress_field, revision, tls_problem};
use super::{ingress_label, probe};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

async fn owned(cx: &Cx, id: &str) -> Result<(Estate, pb::Endpoint), PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let endpoint = estate
        .endpoint(id)
        .filter(|endpoint| estate.owns(&endpoint.owner_scope_key))
        .cloned()
        .ok_or(PageError::NotFound)?;
    Ok((estate, endpoint))
}

fn domain_of<'a>(estate: &'a Estate, endpoint: &pb::Endpoint) -> Option<&'a pb::Domain> {
    match endpoint.host.as_ref()?.host.as_ref()? {
        pb::endpoint_host::Host::DomainId(id) => estate.domain(id),
        _ => None,
    }
}

/// Stages a new endpoint generation without activating it.
pub(in super::super) struct StageEndpoint;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for StageEndpoint {
    fn meta(&self) -> Meta {
        Meta {
            key: "endpoint-stage",
            permission: "endpoint.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let (estate, endpoint) = owned(cx, id).await?;
        let desired = endpoint.desired.clone().unwrap_or_default();
        let rules = match revisions(cx, &endpoint.network_policy_id).await {
            Ok(revisions) => revisions
                .iter()
                .filter(|revision| {
                    matches!(
                        Stage::of(revision),
                        Stage::Ready | Stage::Starting | Stage::Active
                    )
                })
                .map(|revision| {
                    let state = if Stage::of(revision) == Stage::Active {
                        "active"
                    } else {
                        "ready"
                    };
                    Choice::new(
                        revision.revision.to_string(),
                        format!("v{} ({state})", revision.revision),
                    )
                })
                .collect(),
            Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => {
                let in_effect = estate
                    .policy(&endpoint.network_policy_id)
                    .map_or(0, |policy| policy.default_revision);
                shared_rule_choices(desired.boundary_revision, in_effect)
            }
            Err(error) => return Err(error.into()),
        };

        let mut serving = Step::new("Serving")
            .field(Field::hidden("id", id))
            .field(ingress_field(desired.ingress_kind))
            .field(
                Field::select("rules", "Network policy revision", rules)
                    .hint(estate.policy_name(&endpoint.network_policy_id))
                    .value(desired.boundary_revision.to_string())
                    .required(),
            );
        if let Some(carry) = carry_field(cx, &estate, &endpoint.grants).await? {
            serving = serving.field(carry);
        }
        Ok(
            Form::new("Edit serving", detail_href(cx, Kind::Endpoint, id))
                .step(serving)
                .step(probe::step(
                    probe::parse(&desired.probe_configuration_ref).as_ref(),
                ))
                .step(
                    advanced_fields(Some(&desired))
                        .into_iter()
                        .fold(Step::new("Advanced"), Step::field),
                ),
        )
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let (_, endpoint) = owned(cx, values.get("id")).await?;
        let mut errors = Errors::new();
        if let Err(ActionError::Field(field, problem)) = probe::configuration(values) {
            errors.insert(field.to_string(), problem);
        }
        if let Some(problem) = tls_problem(values, &endpoint.scheme) {
            errors.insert("tls_provider".to_string(), problem.to_string());
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (estate, endpoint) = owned(cx, id).await?;
        let address = estate.endpoint_address(&endpoint);
        let before = endpoint.desired.clone().unwrap_or_default();
        let rules = values
            .integer("rules")
            .ok_or_else(|| ActionError::field("rules", "Select a revision."))?;
        let after = revision(
            values,
            &endpoint.scheme,
            rules,
            domain_of(&estate, &endpoint),
            &endpoint.stable_id,
        )?;
        let summary = format!("stage a new generation for {address}.");
        let carried = values.list("carry");
        if before == after {
            return Ok(Review::direct(summary).blocker("No changes made."));
        }

        let mut update_mask = vec![
            "revision.boundary_revision",
            "revision.ingress_kind",
            "revision.listener_configuration_ref",
            "revision.probe_configuration_ref",
        ];
        if endpoint.scheme == "https" {
            update_mask.push("revision.tls");
        }
        let response = cx
            .svc
            .plan_stage_endpoint_generation(
                cx.auth(),
                pb::PlanStageEndpointGenerationRequest {
                    endpoint_id: id.to_string(),
                    revision: Some(after.clone()),
                    carry_forward_consumer_scopes: carried.clone(),
                    expected_resource_version: endpoint.resource_version.clone(),
                    idempotency_key: key.to_string(),
                    update_mask: update_mask.into_iter().map(str::to_string).collect(),
                },
            )
            .await?;

        let tls = |spec: &pb::EndpointRevisionSpec| {
            spec.tls
                .as_ref()
                .map_or_else(|| "None".to_string(), describe_tls)
        };
        let proof = |spec: &pb::EndpointRevisionSpec| {
            probe::parse(&spec.probe_configuration_ref).map_or_else(
                || spec.probe_configuration_ref.clone(),
                |identity| format!("{} ({})", identity.signer_secret_ref, identity.public_key),
            )
        };
        let directory = Directory::load(cx, &estate.scope, &carried).await?;
        let mut review = Review::planned(response, summary)?
            .changes([
                Change::update(
                    "Ingress",
                    ingress_label(before.ingress_kind),
                    ingress_label(after.ingress_kind),
                ),
                Change::update(
                    "Network policy",
                    format!("v{}", before.boundary_revision),
                    format!("v{}", after.boundary_revision),
                ),
                Change::update("Certificate", tls(&before), tls(&after)),
                Change::update(
                    "Listener",
                    &before.listener_configuration_ref,
                    &after.listener_configuration_ref,
                ),
                Change::update("Probe key", proof(&before), proof(&after)),
            ])
            .consequence("Live generation stays active until migrated and activated.")
            .consequence("Move dependent gateways and routes before activating this generation.")
            .confirm("Stage generation");
        if !carried.is_empty() {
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
            .stage_endpoint_generation(
                cx.auth(),
                confirm!(confirmed, ApplyEndpointGenerationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Generation staged.",
            detail_href(cx, Kind::Endpoint, values.get("id")),
        ))
    }
}

/// Activates a staged endpoint generation.
pub(in super::super) struct ActivateEndpoint;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ActivateEndpoint {
    fn meta(&self) -> Meta {
        Meta {
            key: "endpoint-activate",
            permission: "endpoint.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let (estate, endpoint) = owned(cx, id).await?;
        let version = values.integer("version").ok_or(PageError::NotFound)?;
        Ok(
            Form::new("Activate generation", detail_href(cx, Kind::Endpoint, id)).step(
                Step::default()
                    .aside(ui::facts(&[
                        (
                            "Endpoint",
                            html! { code { (estate.endpoint_address(&endpoint)) } },
                        ),
                        ("Generation", html! { "v" (version) }),
                    ]))
                    .field(Field::hidden("id", id))
                    .field(Field::hidden("version", values.get("version"))),
            ),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (estate, endpoint) = owned(cx, id).await?;
        let version = values.integer("version").ok_or(PageError::NotFound)?;
        let target = endpoint_generations(cx, id)
            .await?
            .into_iter()
            .find(|generation| generation.generation == version)
            .ok_or(PageError::NotFound)?;
        let summary = format!(
            "activate v{version} on endpoint {}.",
            estate.endpoint_address(&endpoint)
        );
        let holding: Vec<String> = estate
            .gateways
            .iter()
            .filter(|gateway| {
                gateway.desired.as_ref().is_some_and(|spec| {
                    spec.endpoint_id == id
                        && spec.endpoint_generation == endpoint.desired_generation
                })
            })
            .map(|gateway| {
                format!(
                    "Gateway {} pins v{}. Update it to v{version} first.",
                    estate.gateway_address(gateway),
                    endpoint.desired_generation
                )
            })
            .collect();
        if !holding.is_empty() {
            return Ok(holding
                .into_iter()
                .fold(Review::direct(summary), Review::blocker));
        }

        let planned = cx
            .svc
            .plan_activate_endpoint_generation(
                cx.auth(),
                pb::PlanActivateEndpointGenerationRequest {
                    endpoint_id: id.to_string(),
                    generation: version,
                    expected_resource_version: endpoint.resource_version.clone(),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        let response = match planned {
            Ok(response) => response,
            Err(RpcError::FailedPrecondition(message)) => {
                return Ok(Review::direct(summary).blocker(activation_advice(&message)));
            }
            Err(error) => return Err(error.into()),
        };
        let before = endpoint.desired.clone().unwrap_or_default();
        let after = target.desired.unwrap_or_default();
        Ok(Review::planned(response, summary)?
            .changes([
                Change::update(
                    "Active generation",
                    format!("v{}", endpoint.desired_generation),
                    format!("v{version}"),
                ),
                Change::update(
                    "Ingress",
                    ingress_label(before.ingress_kind),
                    ingress_label(after.ingress_kind),
                ),
                Change::update(
                    "Network policy",
                    format!("v{}", before.boundary_revision),
                    format!("v{}", after.boundary_revision),
                ),
            ])
            .consequence("New gateways and routes default to this generation.")
            .confirm("Activate generation"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .activate_endpoint_generation(
                cx.auth(),
                confirm!(confirmed, ApplyEndpointGenerationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Generation activated.",
            detail_href(cx, Kind::Endpoint, values.get("id")),
        ))
    }
}

fn shared_rule_choices(used: i64, in_effect: i64) -> Vec<Choice> {
    let mut choices = vec![Choice::new(used.to_string(), format!("v{used} (current)"))];
    if in_effect > 0 && in_effect != used {
        choices.push(Choice::new(
            in_effect.to_string(),
            format!("v{in_effect} (active)"),
        ));
    }
    choices
}

fn activation_advice(message: &str) -> String {
    if message.contains("move dependent") {
        "Dependent routes, gateways, or defaults still pin the old generation. Migrate them first."
            .to_string()
    } else if message.contains("active verified boundary") {
        "Referenced network policy revision is not active. Activate that revision first."
            .to_string()
    } else {
        message.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_policy_offers_its_newer_version() {
        let values = |used, in_effect| {
            shared_rule_choices(used, in_effect)
                .into_iter()
                .map(|choice| choice.value)
                .collect::<Vec<_>>()
        };
        assert_eq!(values(1, 2), ["1", "2"]);
        assert_eq!(values(2, 2), ["2"]);
        assert_eq!(values(1, 0), ["1"]);
    }

    #[test]
    fn service_preconditions_become_next_steps() {
        assert!(
            activation_advice("move dependent routes, gateways, and defaults before selecting")
                .contains("Migrate them")
        );
        assert!(
            activation_advice(
                "public endpoint activation requires an active verified boundary revision"
            )
            .contains("Activate that revision")
        );
        assert_eq!(activation_advice("stale"), "stale");
    }
}
