//! Activates and retires network policy revisions.

use aos_hub_api as pb;
use maud::html;

use super::super::estate::{Estate, Kind, detail_href, policy_name};
use super::super::grants::moving_traffic;
use super::super::pins;
use super::{Stage, revisions};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

struct Version {
    estate: Estate,
    policy: pb::NetworkPolicy,
    revision: pb::NetworkPolicyRevision,
}

async fn load(cx: &Cx, values: &Values) -> Result<Version, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let policy = estate
        .policy(values.get("id"))
        .filter(|policy| estate.owns(&policy.owner_scope_key))
        .cloned()
        .ok_or(PageError::NotFound)?;
    let wanted = values.integer("version").ok_or(PageError::NotFound)?;
    let revision = revisions(cx, &policy.stable_id)
        .await?
        .into_iter()
        .find(|revision| revision.revision == wanted)
        .ok_or(PageError::NotFound)?;
    Ok(Version {
        estate,
        policy,
        revision,
    })
}

async fn dependents(cx: &Cx, version: &Version) -> Result<Vec<pb::TopologyPinImpact>, PageError> {
    let mut dependents = Vec::new();
    for impact in pins::live(&version.policy.grants) {
        let already_moved = matches!(impact.target_kind.as_str(), "endpoint" | "listener")
            && match pins::endpoint_generations(cx, &impact.target_stable_id).await {
                Ok(generations) => generations.iter().any(|generation| {
                    generation.generation == impact.target_generation
                        && generation
                            .desired
                            .as_ref()
                            .is_some_and(|spec| spec.boundary_revision == version.revision.revision)
                }),
                Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => false,
                Err(error) => return Err(error.into()),
            };
        if !already_moved {
            dependents.push(impact);
        }
    }
    Ok(dependents)
}

fn lifecycle_request(version: &Version, key: &str) -> pb::PlanNetworkPolicyLifecycleRequest {
    pb::PlanNetworkPolicyLifecycleRequest {
        boundary_id: version.policy.stable_id.clone(),
        revision: version.revision.revision,
        expected_resource_version: version
            .revision
            .lifecycle
            .as_ref()
            .map(|lifecycle| lifecycle.resource_version.clone())
            .unwrap_or_default(),
        idempotency_key: key.to_string(),
        ..Default::default()
    }
}

/// Activates a verified network policy revision.
pub(in super::super) struct ActivatePolicy;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ActivatePolicy {
    fn meta(&self) -> Meta {
        Meta {
            key: "policy-activate",
            permission: "network_policy.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let version = load(cx, values).await?;
        let dependents = dependents(cx, &version).await?;
        let form = Form::new(
            "Activate policy revision",
            detail_href(cx, Kind::Policy, &version.policy.stable_id),
        );
        let start = Step::new("Rollout")
            .aside(ui::facts(&[
                ("Network policy", html! { (policy_name(&version.policy)) }),
                ("Revision", html! { "v" (version.revision.revision) }),
            ]))
            .field(Field::hidden("id", values.get("id")))
            .field(Field::hidden("version", values.get("version")));
        if dependents.is_empty() {
            return Ok(form.step(start.field(mode_field(false))));
        }

        let form = form.step(
            start.field(mode_field(true)).field(
                Field::switch("default", "Default for endpoints")
                    .hint("Disable to test on individual endpoints first.")
                    .on(true)
                    .when("mode", &["overlap"]),
            ),
        );
        if values.get("mode") != "coordinated" || dependents.len() > pins::LIMIT {
            return Ok(form);
        }
        let dependencies = pins::load(
            cx,
            &version.estate,
            &dependents,
            Some(version.revision.revision),
        )
        .await?;
        Ok(form.step(pins::step(&dependencies)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let version = load(cx, values).await?;
        let name = policy_name(&version.policy);
        let number = version.revision.revision;
        let summary = format!("activate v{number} of network policy {name}.");
        let stage = Stage::of(&version.revision);
        if stage != Stage::Ready {
            return Ok(Review::direct(summary).blocker(match stage {
                Stage::Active => "Revision is already active.",
                Stage::Mismatched => {
                    "Network verification failed. Fix network or publish a new revision."
                }
                Stage::Unconfirmed => "Waiting for network controller verification.",
                _ => "Revision cannot be activated. Publish a new revision.",
            }));
        }

        let coordinated = values.get("mode") == "coordinated";
        let dependents = if coordinated {
            dependents(cx, &version).await?
        } else {
            Vec::new()
        };
        if let Some(notice) = pins::too_many(dependents.len()) {
            return Ok(Review::direct(summary)
                .blocker("Too many dependencies to migrate in one operation.")
                .illustration(notice));
        }
        let dependencies = pins::load(cx, &version.estate, &dependents, Some(number)).await?;
        let default = coordinated || values.get("mode") != "overlap" || values.flag("default");
        let request = pb::PlanNetworkPolicyLifecycleRequest {
            activation_mode: if coordinated {
                "coordinated"
            } else {
                "overlap"
            }
            .to_string(),
            default_for_new_plans: default,
            pin_resolutions: pins::resolve(cx, &dependencies, values).await?,
            ..lifecycle_request(&version, key)
        };
        let response = cx
            .svc
            .plan_activate_network_policy_revision(cx.auth(), request)
            .await
            .map_err(pins::explain)?;

        let previous = version.policy.default_revision;
        let mut review = Review::planned(response, summary)?.confirm("Activate revision");
        if default {
            review = review.changes([if previous > 0 {
                Change::update(
                    "Default revision",
                    format!("v{previous}"),
                    format!("v{number}"),
                )
            } else {
                Some(Change::add("Default revision", format!("v{number}")))
            }]);
        }
        for (label, outcome) in pins::describe(&dependencies, values) {
            review = review.changes([Change::update(label, "Previous revision", outcome)]);
        }
        Ok(if coordinated && !dependencies.is_empty() {
            review
                .warning("Live traffic switches immediately; excluded networks lose access.")
                .consequence("Migrates all listed dependencies and retires the old revision.")
        } else {
            review.consequence("Existing endpoints keep pinned revisions until updated.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .activate_network_policy_revision(
                cx.auth(),
                confirm!(confirmed, ApplyNetworkPolicyLifecycleRequest),
            )
            .await?;
        let next = detail_href(cx, Kind::Policy, values.get("id"));
        Ok(if values.get("mode") == "coordinated" {
            moving_traffic(cx, "Activating revision", next)
        } else {
            Receipt::done("Revision activated.", next)
        })
    }
}

fn mode_field(in_use: bool) -> Field {
    let choices = vec![
        Choice::new("overlap", "Overlap")
            .about("Both revisions remain active; migrate endpoints individually."),
        Choice::new("coordinated", "Coordinated cutover")
            .about("Migrates all live traffic atomically and closes the previous revision."),
    ];
    if in_use {
        Field::cards("mode", "Rollout mode", choices)
            .value("overlap")
            .required()
    } else {
        Field::hidden("mode", "first")
    }
}

/// Retires a network policy revision in two stages (draining, then retired).
pub(in super::super) struct RetirePolicy;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RetirePolicy {
    fn meta(&self) -> Meta {
        Meta {
            key: "policy-retire",
            permission: "network_policy.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let version = load(cx, values).await?;
        Ok(Form::new(
            "Retire policy revision",
            detail_href(cx, Kind::Policy, &version.policy.stable_id),
        )
        .step(
            Step::default()
                .aside(ui::facts(&[
                    ("Network policy", html! { (policy_name(&version.policy)) }),
                    ("Revision", html! { "v" (version.revision.revision) }),
                ]))
                .field(Field::hidden("id", values.get("id")))
                .field(Field::hidden("version", values.get("version"))),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let version = load(cx, values).await?;
        let name = policy_name(&version.policy);
        let number = version.revision.revision;
        let finishing = Stage::of(&version.revision) == Stage::Stopping;
        let summary = if finishing {
            format!("finalize retirement of v{number} on {name}.")
        } else {
            format!("start retiring v{number} on {name}.")
        };
        if number == version.policy.default_revision {
            return Ok(Review::direct(summary)
                .blocker("Current default revision. Activate another revision first."));
        }

        let in_use: Vec<String> = version
            .estate
            .endpoints
            .iter()
            .filter(|endpoint| {
                endpoint.network_policy_id == version.policy.stable_id
                    && endpoint
                        .desired
                        .as_ref()
                        .is_some_and(|desired| desired.boundary_revision == number)
            })
            .map(|endpoint| version.estate.endpoint_address(endpoint))
            .collect();
        if finishing && !in_use.is_empty() {
            return Ok(in_use
                .iter()
                .fold(Review::direct(summary), |review, address| {
                    review.blocker(format!(
                        "Endpoint {address} still pins v{number}. Migrate it first."
                    ))
                }));
        }

        let response = cx
            .svc
            .plan_retire_network_policy_revision(cx.auth(), lifecycle_request(&version, key))
            .await?;
        let review = Review::planned(response, summary)?;
        Ok(if finishing {
            review
                .changes([Change::update("Status", "Retiring", "Retired")])
                .consequence("Irreversible. Revision cannot be re-activated.")
                .confirm("Finish retiring")
        } else {
            review
                .changes([Change::update("Status", "Active", "Retiring")])
                .consequence("Blocks new attachments; existing endpoints keep running.")
                .consequence("Retire again once all endpoints migrate.")
                .confirm("Retire revision")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .retire_network_policy_revision(
                cx.auth(),
                confirm!(confirmed, ApplyNetworkPolicyLifecycleRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Revision retiring.",
            detail_href(cx, Kind::Policy, values.get("id")),
        ))
    }
}
