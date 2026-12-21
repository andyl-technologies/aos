//! Puts versions of a network policy into effect and withdraws them.

use aos_hub_api as pb;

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

/// Finds live traffic that still relies on another version.
async fn dependents(cx: &Cx, version: &Version) -> Result<Vec<pb::TopologyPinImpact>, PageError> {
    let mut dependents = Vec::new();
    for impact in pins::live(&version.policy.grants) {
        // An endpoint may already be prepared for the new version. The
        // service rejects a plan that tries to move it again.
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

/// Puts a confirmed version into effect.
pub(in super::super) struct ActivatePolicy;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ActivatePolicy {
    fn meta(&self) -> Meta {
        Meta {
            key: "policy-activate",
            permission: "network_policy.manage",
            // Switching live traffic can cut off everyone the new rules miss.
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let version = load(cx, values).await?;
        let dependents = dependents(cx, &version).await?;
        let form = Form::new(
            format!(
                "Put version {} of {} into effect",
                version.revision.revision,
                policy_name(&version.policy)
            ),
            detail_href(cx, Kind::Policy, &version.policy.stable_id),
        );
        let start = Step::new("How to switch")
            .field(Field::hidden("id", values.get("id")))
            .field(Field::hidden("version", values.get("version")));
        if dependents.is_empty() {
            return Ok(form.step(start.field(mode_field(false))));
        }

        let form = form.step(
            start.field(mode_field(true)).field(
                Field::switch("default", "Use this version for new endpoints")
                    .hint("Turn this off to try the version on a single endpoint first.")
                    .on(true)
                    .when("mode", &["overlap"]),
            ),
        );
        // These questions matter only when switching everything at once, so
        // they appear only after that is chosen and submitted.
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
        let summary = format!("put version {number} of {name} into effect.");
        let stage = Stage::of(&version.revision);
        if stage != Stage::Ready {
            return Ok(Review::direct(summary).blocker(match stage {
                Stage::Active => "This version is already in effect.",
                Stage::Mismatched => {
                    "The network was checked and doesn't match these rules. Fix the network or write a new version."
                }
                Stage::Unconfirmed => {
                    "The network hasn't been confirmed yet. The system that runs it has to report that it matches."
                }
                _ => "This version can no longer be put into effect. Write a new one.",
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
                .blocker("Too much depends on the old version to change at once.")
                .illustration(notice));
        }
        let dependencies = pins::load(cx, &version.estate, &dependents, Some(number)).await?;
        // The service requires a switch that moves live traffic to become the
        // default too.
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
        let mut review = Review::planned(response, summary)?.confirm("Put into effect");
        if default {
            review = review.changes([if previous > 0 {
                Change::update(
                    "Used for new endpoints",
                    format!("Version {previous}"),
                    format!("Version {number}"),
                )
            } else {
                Some(Change::add(
                    "Used for new endpoints",
                    format!("Version {number}"),
                ))
            }]);
        }
        for (label, outcome) in pins::describe(&dependencies, values) {
            review = review.changes([Change::update(label, "On an older version", outcome)]);
        }
        Ok(if coordinated && !dependencies.is_empty() {
            review
                .warning("Live traffic switches to the new rules. Anyone the new rules leave out loses access.")
                .consequence("Everything listed moves together. The old version stops accepting anything new.")
        } else {
            review
                .consequence("Existing endpoints keep the version they use now. Move each one when you're ready.")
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
            moving_traffic(cx, "Switching to the new version", next)
        } else {
            Receipt::done("The new version is in effect", next)
        })
    }
}

fn mode_field(in_use: bool) -> Field {
    let choices = vec![
        Choice::new("overlap", "Gradually").about(
            "Recommended. Both versions work side by side, and you move endpoints one at a time.",
        ),
        Choice::new("coordinated", "Everything at once").about(
            "Moves all live traffic together and shuts the old version. Use this when the old rules must stop working.",
        ),
    ];
    if in_use {
        Field::cards("mode", "How should live traffic move?", choices)
            .value("overlap")
            .required()
    } else {
        // Nothing is live, so both ways do the same thing.
        Field::hidden("mode", "first")
    }
}

/// Withdraws a version in two steps: no new use, then gone.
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
            format!(
                "Withdraw version {} of {}",
                version.revision.revision,
                policy_name(&version.policy)
            ),
            detail_href(cx, Kind::Policy, &version.policy.stable_id),
        )
        .field(Field::hidden("id", values.get("id")))
        .field(Field::hidden("version", values.get("version"))))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let version = load(cx, values).await?;
        let name = policy_name(&version.policy);
        let number = version.revision.revision;
        let finishing = Stage::of(&version.revision) == Stage::Stopping;
        let summary = if finishing {
            format!("finish withdrawing version {number} of {name}.")
        } else {
            format!("start withdrawing version {number} of {name}.")
        };
        if number == version.policy.default_revision {
            return Ok(Review::direct(summary).blocker(
                "New endpoints use this version. Put another version into effect first.",
            ));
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
                        "{address} still uses this version. Move it to another version first."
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
                .changes([Change::update("Status", "Being withdrawn", "Withdrawn")])
                .consequence("This version can never be used again.")
                .confirm("Finish withdrawing")
        } else {
            review
                .changes([Change::update("Status", "In effect", "Being withdrawn")])
                .consequence("Nothing new can start using this version.")
                .consequence("What uses it today keeps working. Once everything has moved off it, withdraw it again to finish.")
                .confirm("Withdraw version")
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
            "Version withdrawn from new use",
            detail_href(cx, Kind::Policy, values.get("id")),
        ))
    }
}
