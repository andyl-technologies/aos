//! Prepares and selects new versions of an endpoint.

use aos_hub_api as pb;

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

/// Prepares a new version without putting it into use.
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
                        "in effect"
                    } else {
                        "not in effect yet"
                    };
                    Choice::new(
                        revision.revision.to_string(),
                        format!("Version {}, {state}", revision.revision),
                    )
                })
                .collect(),
            // The policy belongs to someone else, so its history is hidden. The
            // version in use here and the one in effect are always known.
            Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => {
                let in_effect = estate
                    .policy(&endpoint.network_policy_id)
                    .map_or(0, |policy| policy.default_revision);
                shared_rule_choices(desired.boundary_revision, in_effect)
            }
            Err(error) => return Err(error.into()),
        };

        let mut serving = Step::new("How it's served")
            .field(Field::hidden("id", id))
            .field(ingress_field(desired.ingress_kind))
            .field(
                Field::select("rules", "Network policy rules", rules)
                    .hint(format!(
                        "Which version of {} applies here.",
                        estate.policy_name(&endpoint.network_policy_id)
                    ))
                    .value(desired.boundary_revision.to_string())
                    .required(),
            );
        if let Some(carry) = carry_field(cx, &estate, &endpoint.grants).await? {
            serving = serving.field(carry);
        }
        Ok(Form::new(
            format!(
                "Change how {} is served",
                estate.endpoint_address(&endpoint)
            ),
            detail_href(cx, Kind::Endpoint, id),
        )
        .intro("This prepares a new version. The current one stays live until you switch.")
        .step(serving)
        .step(probe::step(
            probe::parse(&desired.probe_configuration_ref).as_ref(),
        ))
        .step(
            advanced_fields(Some(&desired))
                .into_iter()
                .fold(Step::new("Advanced"), Step::field),
        ))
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
            .ok_or_else(|| ActionError::field("rules", "Choose an option."))?;
        let after = revision(
            values,
            &endpoint.scheme,
            rules,
            domain_of(&estate, &endpoint),
            &endpoint.stable_id,
        )?;
        let summary = format!("prepare a new version of {address}.");
        let carried = values.list("carry");
        if before == after {
            return Ok(Review::direct(summary)
                .blocker("These are the same settings as now. Change something first."));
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
                    "Answered by",
                    ingress_label(before.ingress_kind),
                    ingress_label(after.ingress_kind),
                ),
                Change::update(
                    "Network policy rules",
                    format!("Version {}", before.boundary_revision),
                    format!("Version {}", after.boundary_revision),
                ),
                Change::update("Certificate", tls(&before), tls(&after)),
                Change::update(
                    "Listener",
                    &before.listener_configuration_ref,
                    &after.listener_configuration_ref,
                ),
                Change::update("Key", proof(&before), proof(&after)),
            ])
            .consequence("Nothing changes for clients yet. The version in use now stays live.")
            .consequence("After this, move gateways and registry or cache URLs to the new version, then switch the endpoint to it.")
            .confirm("Prepare version");
        if !carried.is_empty() {
            let names: Vec<String> = carried.iter().map(|key| directory.name(key)).collect();
            review = review.consequence(format!("It's shared with {}.", names.join(", ")));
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
            "New version prepared",
            detail_href(cx, Kind::Endpoint, values.get("id")),
        ))
    }
}

/// Switches an endpoint to a version that was prepared earlier.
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
        Ok(Form::new(
            format!(
                "Switch {} to version {version}",
                estate.endpoint_address(&endpoint)
            ),
            detail_href(cx, Kind::Endpoint, id),
        )
        .field(Field::hidden("id", id))
        .field(Field::hidden("version", values.get("version"))))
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
            "switch {} to version {version}.",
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
                    "The gateway {} still uses version {}. Change the gateway to version {version} first.",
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
                    "Version in use",
                    endpoint.desired_generation.to_string(),
                    version.to_string(),
                ),
                Change::update(
                    "Answered by",
                    ingress_label(before.ingress_kind),
                    ingress_label(after.ingress_kind),
                ),
                Change::update(
                    "Network policy rules",
                    format!("Version {}", before.boundary_revision),
                    format!("Version {}", after.boundary_revision),
                ),
            ])
            .consequence("New gateways and URLs use this version from now on.")
            .consequence("The other versions are kept, so you can switch back.")
            .confirm("Switch version"))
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
            "Endpoint switched",
            detail_href(cx, Kind::Endpoint, values.get("id")),
        ))
    }
}

/// Offers the versions of a shared network policy that its user can know about.
fn shared_rule_choices(used: i64, in_effect: i64) -> Vec<Choice> {
    let mut choices = vec![Choice::new(
        used.to_string(),
        format!("Version {used}, used now"),
    )];
    if in_effect > 0 && in_effect != used {
        choices.push(Choice::new(
            in_effect.to_string(),
            format!("Version {in_effect}, in effect"),
        ));
    }
    choices
}

/// Explains why a version can't be selected yet.
fn activation_advice(message: &str) -> String {
    if message.contains("move dependent") {
        "Registries, caches, gateways, or default settings still use the current version. Move them to the new version first.".to_string()
    } else if message.contains("active verified boundary") {
        "Its network policy rules aren't in effect yet. Put that version of the network policy into effect first.".to_string()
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
                .contains("Move them")
        );
        assert!(
            activation_advice(
                "public endpoint activation requires an active verified boundary revision"
            )
            .contains("into effect")
        );
        assert_eq!(activation_advice("stale"), "stale");
    }
}
