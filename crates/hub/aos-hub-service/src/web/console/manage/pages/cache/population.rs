//! Cache replication settings and manual copy/coverage requests.

use aos_hub_api as pb;
use maud::html;

use super::shared::{FULL_PAGE, count, started};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

const CONFIGURE: &str = "registry.configure";

/// States clearly that replication requests are not executed automatically.
pub(super) const NOT_AUTOMATIC: &str = "Copy requests are recorded only; no worker executes them yet. Upload with aos cache push or browser upload.";

/// Names a replication trigger.
pub(super) fn trigger_label(trigger: &str) -> &str {
    match trigger {
        "release" => "On release",
        "continuous" => "Continuous",
        "manual" => "Manual",
        other => other,
    }
}

fn check_label(gate: &str) -> &str {
    match gate {
        "integrity" => "Integrity",
        "presence" => "Presence",
        "none" => "None",
        other => other,
    }
}

fn trigger_choices() -> Vec<Choice> {
    vec![
        Choice::new("release", trigger_label("release")).about("Record on each publication."),
        Choice::new("continuous", trigger_label("continuous"))
            .about("Reconcile continuously against retention rules."),
        Choice::new("manual", trigger_label("manual")).about("Triggered manually only."),
    ]
}

fn slug(cx: &Cx) -> Result<String, RpcError> {
    cx.cache_slug()
        .map(str::to_string)
        .map_err(|_| RpcError::NotFound("cache".into()))
}

async fn find(cx: &Cx, registry: &str) -> Result<Option<pb::PopulationTarget>, RpcError> {
    let request = pb::GetPopulationTargetRequest {
        cache_id: slug(cx)?,
        registry_id: registry.to_string(),
    };
    match cx.svc.get_population_target(cx.auth(), request).await {
        Ok(response) => Ok(response.target),
        Err(error) if error.code() == "not_found" => Ok(None),
        Err(error) => Err(error),
    }
}

async fn existing(cx: &Cx, values: &Values) -> Result<pb::PopulationTarget, PageError> {
    find(cx, values.get("registry"))
        .await?
        .ok_or(PageError::NotFound)
}

async fn plan_target(
    cx: &Cx,
    registry: &str,
    desired: pb::PopulationTargetSpec,
    current: Option<&pb::PopulationTarget>,
    key: &str,
) -> Result<pb::TopologyPlanResponse, RpcError> {
    let request = pb::PlanPopulationTargetRequest {
        cache_id: slug(cx)?,
        registry_id: registry.to_string(),
        desired: Some(desired),
        expected_resource_version: current
            .map(|current| current.resource_version.clone())
            .unwrap_or_default(),
        idempotency_key: key.to_string(),
    };
    cx.svc.plan_set_population_target(cx.auth(), request).await
}

/// Starts a review whose cautions this page words itself.
fn review_of(response: pb::TopologyPlanResponse, summary: String) -> Result<Review, ActionError> {
    let mut review = Review::planned(response, summary)?;
    review.warnings.clear();
    Ok(review)
}

fn requested(cx: &Cx, operation: &pb::OperationRef, message: &str) -> Receipt {
    Receipt::done(message, cx.page_href("integrations"))
        .page(html! {
            p { "Recorded as operation " code { (operation.operation_id) } "." }
            p { (NOT_AUTOMATIC) }
        })
        .link("View operations", cx.page_href("operations"))
}

/// Adds or changes a registry's replication setting.
pub(super) struct EditCopying;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditCopying {
    fn meta(&self) -> Meta {
        Meta {
            key: "population-edit",
            permission: CONFIGURE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let registry = values.get("registry");
        if registry.is_empty() {
            return Err(PageError::NotFound);
        }
        let current = find(cx, registry)
            .await?
            .and_then(|target| target.desired)
            .unwrap_or_else(recommended);
        let checks = vec![
            Choice::new("integrity", check_label("integrity")).about("Verify hashes and presence."),
            Choice::new("presence", check_label("presence"))
                .about("Verify presence only; skips corruption checks."),
            Choice::new("none", check_label("none")).about("Skip verification."),
        ];
        Ok(
            Form::new("Replication settings", cx.page_href("integrations"))
                .field(Field::hidden("registry", registry))
                .field(
                    Field::cards("trigger", "Trigger", trigger_choices())
                        .value(current.trigger)
                        .required(),
                )
                .field(
                    Field::cards("gate", "Verification", checks)
                        .value(current.validation_gate)
                        .required(),
                )
                .field(
                    Field::switch("required", "Require coverage")
                        .hint("Report missing objects as errors; does not block releases.")
                        .on(current.required),
                ),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = values.get("registry");
        let current = find(cx, registry).await?;
        let before = current.as_ref().and_then(|target| target.desired.clone());
        let desired = pb::PopulationTargetSpec {
            trigger: values.get("trigger").to_string(),
            required: values.flag("required"),
            validation_gate: values.get("gate").to_string(),
            // Set through the API only; editing here must not lose it.
            placement_policy_revision_id: before
                .as_ref()
                .map(|before| before.placement_policy_revision_id.clone())
                .unwrap_or_default(),
        };
        if before.as_ref() == Some(&desired) {
            return Err(ActionError::field("trigger", "No changes to save."));
        }

        let response = plan_target(cx, registry, desired.clone(), current.as_ref(), key).await?;
        let review = review_of(
            response,
            format!("update replication settings for {registry}."),
        )?
        .changes(match before {
            Some(before) => vec![
                Change::update(
                    "Trigger",
                    trigger_label(&before.trigger),
                    trigger_label(&desired.trigger),
                ),
                Change::update(
                    "Verification",
                    check_label(&before.validation_gate),
                    check_label(&desired.validation_gate),
                ),
                Change::update(
                    "Missing objects",
                    problem_label(before.required),
                    problem_label(desired.required),
                ),
            ],
            None => vec![
                Some(Change::add("Trigger", trigger_label(&desired.trigger))),
                Some(Change::add(
                    "Verification",
                    check_label(&desired.validation_gate),
                )),
                Some(Change::add(
                    "Missing objects",
                    problem_label(desired.required),
                )),
            ],
        })
        .warning(NOT_AUTOMATIC)
        .confirm("Save settings");
        Ok(if desired.validation_gate == "none" {
            review.warning("Corrupted objects will not be detected until a client rejects them.")
        } else {
            review
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .set_population_target(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done(
            "Replication settings saved",
            cx.page_href("integrations"),
        ))
    }
}

fn problem_label(required: bool) -> &'static str {
    if required { "Error" } else { "Warning" }
}

fn recommended() -> pb::PopulationTargetSpec {
    pb::PopulationTargetSpec {
        trigger: "release".into(),
        required: false,
        placement_policy_revision_id: String::new(),
        validation_gate: "integrity".into(),
    }
}

/// Removes a registry's replication setting.
pub(super) struct StopCopying;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for StopCopying {
    fn meta(&self) -> Meta {
        Meta {
            key: "population-stop",
            permission: CONFIGURE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let target = existing(cx, values).await?;
        Ok(Form::new("Stop replication", cx.page_href("integrations"))
            .field(Field::hidden("registry", target.registry_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let target = existing(cx, values).await?;
        let desired = target.desired.unwrap_or_default();
        let request = pb::PlanDeletePopulationTargetRequest {
            cache_id: slug(cx)?,
            registry_id: target.registry_id.clone(),
            expected_resource_version: target.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_delete_population_target(cx.auth(), request)
            .await?;
        Ok(review_of(
            response,
            format!("stop replication for {}.", target.registry_id),
        )?
        .change(Change::remove("Trigger", trigger_label(&desired.trigger)))
        .consequence("Stored objects remain while covered by a retention rule or pin.")
        .confirm("Stop replication"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_population_target(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done(
            "Replication stopped",
            cx.page_href("integrations"),
        ))
    }
}

/// Requests a copy of one release, or of all retained objects.
pub(super) struct CopyNow;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CopyNow {
    fn meta(&self) -> Meta {
        Meta {
            key: "population-run",
            permission: CONFIGURE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let target = existing(cx, values).await?;
        let choices = vec![
            Choice::new("covered", "All retained objects"),
            Choice::new("release", "Single release"),
        ];
        Ok(Form::new("Request copy", cx.page_href("integrations"))
            .field(Field::hidden("registry", target.registry_id))
            .field(
                Field::cards("what", "Scope", choices)
                    .value("covered")
                    .required(),
            )
            .field(
                Field::combobox("release", "Release")
                    .required()
                    .when("what", &["release"]),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let release = values.get("release");
        if values.get("what") != "release" || release.is_empty() {
            return Ok(Errors::new());
        }
        let known = releases(cx, values.get("registry")).await?;
        Ok(if known.iter().any(|known| known.semver == release) {
            Errors::new()
        } else {
            Errors::from([(
                "release".to_string(),
                "Release not found in registry.".into(),
            )])
        })
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "release" {
            return Ok(Vec::new());
        }
        Ok(releases(cx, values.get("registry"))
            .await?
            .into_iter()
            .filter(|release| release.semver.contains(query.trim()))
            .take(10)
            .map(|release| Suggestion {
                label: release.semver.clone(),
                value: release.semver,
                about: String::new(),
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let target = existing(cx, values).await?;
        let release = (values.get("what") == "release")
            .then(|| values.optional("release"))
            .flatten();
        let what = release.as_ref().map_or_else(
            || "All retained objects".to_string(),
            |release| format!("Release {release}"),
        );
        let request = pb::PlanRunPopulationRequest {
            cache_id: slug(cx)?,
            registry_id: target.registry_id.clone(),
            release_tag: release,
            idempotency_key: key.to_string(),
            expected_resource_version: target.resource_version,
        };
        let response = cx.svc.plan_run_population(cx.auth(), request).await?;
        Ok(review_of(
            response,
            format!("request copy from {}.", target.registry_id),
        )?
        .change(Change::add("Scope", what))
        .warning(NOT_AUTOMATIC)
        .confirm("Request copy"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .run_population(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let operation = started(response, "Copy request failed.")?;
        Ok(requested(cx, &operation, "Copy requested"))
    }
}

async fn releases(cx: &Cx, registry: &str) -> Result<Vec<pb::Release>, PageError> {
    Ok(collect(|page_token| async move {
        let request = pb::ListReleasesRequest {
            slug: registry.to_string(),
            page_size: FULL_PAGE,
            page_token,
        };
        let page = cx.svc.list_releases(cx.auth(), request).await?;
        Ok::<_, RpcError>((page.releases, page.next_page_token))
    })
    .await?)
}

/// Builds the request shared by checking and repairing coverage.
fn coverage_request(
    cx: &Cx,
    target: &pb::PopulationTarget,
    key: &str,
) -> Result<pb::PlanCoverageOperationRequest, RpcError> {
    Ok(pb::PlanCoverageOperationRequest {
        cache_id: slug(cx)?,
        registry_id: target.registry_id.clone(),
        expected_resource_version: target.resource_version.clone(),
        idempotency_key: key.to_string(),
    })
}

/// Requests a coverage validation check.
pub(super) struct CheckCopies;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CheckCopies {
    fn meta(&self) -> Meta {
        Meta {
            key: "population-check",
            permission: "read",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let target = existing(cx, values).await?;
        Ok(Form::new("Check coverage", cx.page_href("integrations"))
            .field(Field::hidden("registry", target.registry_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let target = existing(cx, values).await?;
        let request = coverage_request(cx, &target, key)?;
        let response = cx
            .svc
            .plan_run_coverage_validation(cx.auth(), request)
            .await?;
        Ok(review_of(
            response,
            format!("request coverage check for {}.", target.registry_id),
        )?
        .warning(NOT_AUTOMATIC)
        .consequence("Read-only; copies and deletes nothing.")
        .confirm("Request check"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .run_coverage_validation(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let operation = started(response, "Coverage check request failed.")?;
        Ok(requested(cx, &operation, "Check requested"))
    }
}

/// Requests a copy of missing objects.
pub(super) struct RepairCopies;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RepairCopies {
    fn meta(&self) -> Meta {
        Meta {
            key: "population-repair",
            permission: CONFIGURE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let target = existing(cx, values).await?;
        Ok(
            Form::new("Copy missing objects", cx.page_href("integrations"))
                .field(Field::hidden("registry", target.registry_id)),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let target = existing(cx, values).await?;
        let request = pb::GetPopulationTargetRequest {
            cache_id: slug(cx)?,
            registry_id: target.registry_id.clone(),
        };
        let coverage = cx.svc.get_coverage(cx.auth(), request).await?;
        let summary = format!("request missing objects from {}.", target.registry_id);
        let missing = coverage.missing_store_hashes.len() as u64;
        if missing == 0 {
            return Ok(Review::direct(summary).blocker("No missing objects."));
        }

        let request = coverage_request(cx, &target, key)?;
        let response = cx.svc.plan_run_coverage_repair(cx.auth(), request).await?;
        Ok(review_of(response, summary)?
            .change(Change::add("Missing", count(missing, "object")))
            .warning(NOT_AUTOMATIC)
            .confirm("Request copy"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .run_coverage_repair(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let operation = started(response, "Copy request failed.")?;
        Ok(requested(cx, &operation, "Copy requested"))
    }
}
