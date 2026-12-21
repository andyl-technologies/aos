//! Work on what a copy holds: checking, copying, and repairing.
//!
//! These start background operations, so the outcome links to Operations
//! rather than claiming the work is done.

use aos_hub_api as pb;

use super::describe::{copy_choices, health, planned_or_blocked};
use super::lifecycle::{copy_href, selected};
use super::surface::{Topology, desired_state};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

/// Submitted value that lets the service pick a healthy source.
const ANY_SOURCE: &str = "-";

/// Reviews work that runs in the background.
///
/// The service attaches a note to every such plan that work starts only after
/// confirming, which is true of any review and would read as a warning.
fn background_work(
    response: Result<pb::TopologyPlanResponse, RpcError>,
    summary: String,
) -> Result<Review, ActionError> {
    let mut review = planned_or_blocked(response, summary)?;
    review
        .warnings
        .retain(|warning| !warning.contains("work begins only after apply"));
    Ok(review)
}

/// Compares a copy's stored files with what should be there.
pub(super) struct Scan;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Scan {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-scan",
            permission: "placement.manage",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (_, copy) = selected(cx, values).await?;
        Ok(
            Form::new(
                format!("Check the contents of {}", copy.name),
                copy_href(cx, &copy.name),
            )
            .intro("The Hub lists every file in this copy and compares the list with what should be there. Nothing is changed, and downloads keep working. Large copies can take a while.")
            .submit("Start checking")
            .field(Field::hidden("copy", &copy.name)),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let response = cx
            .svc
            .plan_scan_placement(
                cx.auth(),
                pb::PlanScanPlacementRequest {
                    surface: Some(topology.surface.reference()),
                    placement_name: copy.name.clone(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: copy.resource_version.clone(),
                },
            )
            .await;
        Ok(
            background_work(response, format!("check the contents of {}.", copy.name))?
                .consequence("Nothing is changed, and downloads keep working.")
                .confirm("Start checking"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .scan_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(started(cx, values, "Checking"))
    }
}

/// Brings one copy up to date from another.
pub(super) struct Replicate;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Replicate {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-copy",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let destinations = topology.placements.iter().filter(|copy| {
            desired_state(copy) == "active" && topology.writer() != Some(copy.name.as_str())
        });
        let destinations = copy_choices(&topology, destinations);
        let sources = source_choices(&topology, "");
        let source = preferred(&topology, &sources);
        let intro = if sources.is_empty() {
            "No copy is known to be complete yet, so there's nothing to copy from. Check the contents of your main copy first."
        } else {
            "Fills a copy with everything it's missing. Files that are already there are skipped."
        };
        Ok(Form::new("Copy content", back(cx, values))
            .intro(intro)
            .field(
                Field::select("source", "Copy from", sources)
                    .hint("Only complete, working copies are listed.")
                    .value(source)
                    .required(),
            )
            .field(
                Field::select("copy", "Copy to", destinations)
                    .value(values.get("copy"))
                    .required(),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(same_copy_error(values))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let source = values.get("source");
        let response = cx
            .svc
            .plan_replicate_placement(
                cx.auth(),
                pb::PlanReplicatePlacementRequest {
                    surface: Some(topology.surface.reference()),
                    source_placement_name: source.to_string(),
                    destination_placement_name: copy.name.clone(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: copy.resource_version.clone(),
                },
            )
            .await;
        Ok(background_work(
            response,
            format!("copy everything from {source} to {}.", copy.name),
        )?
        .changes([Change::update(
            copy.name.clone(),
            health(&copy).label,
            format!("Same content as {source}"),
        )])
        .consequence("Copying runs in the background. Uploads and downloads keep working.")
        .consequence(
            "Your storage providers may charge for the data that's transferred and stored.",
        )
        .confirm("Start copying"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .replicate_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(started(cx, values, "Copying content to"))
    }
}

/// Replaces missing or damaged files in a copy.
pub(super) struct Repair;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Repair {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-repair",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (topology, copy) = selected(cx, values).await?;
        let mut sources = vec![
            Choice::new(ANY_SOURCE, "Any healthy copy")
                .about("Recommended. The Hub picks a complete, working copy."),
        ];
        sources.extend(source_choices(&topology, &copy.name));
        Ok(Form::new(
            format!("Repair {}", copy.name),
            copy_href(cx, &copy.name),
        )
        .intro("Finds files that are missing or damaged in this copy and replaces them from a healthy one.")
        .field(Field::hidden("copy", &copy.name))
        .field(
            Field::cards("source", "Take good files from", sources)
                .value(ANY_SOURCE)
                .required(),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let source = values.get("source");
        let any = source == ANY_SOURCE;
        let response = cx
            .svc
            .plan_repair_placement(
                cx.auth(),
                pb::PlanRepairPlacementRequest {
                    surface: Some(topology.surface.reference()),
                    placement_name: copy.name.clone(),
                    source_placement_name: if any {
                        String::new()
                    } else {
                        source.to_string()
                    },
                    idempotency_key: key.to_string(),
                    expected_resource_version: copy.resource_version.clone(),
                },
            )
            .await;
        Ok(
            background_work(response, format!("repair the copy {}.", copy.name))?
                .changes([
                    Change::update(copy.name.clone(), health(&copy).label, "Up to date"),
                    Some(Change::add(
                        "Good files come from",
                        if any { "Any healthy copy" } else { source },
                    )),
                ])
                .consequence("Repairs run in the background. Uploads and downloads keep working.")
                .consequence("Files that are already fine aren't touched.")
                .confirm("Start repair"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .repair_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(started(cx, values, "Repairing"))
    }
}

/// Returns to the copy a change started from, or to the overview.
fn back(cx: &Cx, values: &Values) -> String {
    values
        .optional("copy")
        .map_or_else(|| cx.page_href("placements"), |name| copy_href(cx, &name))
}

fn started(cx: &Cx, values: &Values, doing: &str) -> Receipt {
    let name = values.get("copy");
    Receipt::done(
        format!("{doing} {name}. Follow the progress under Operations."),
        copy_href(cx, name),
    )
}

fn source_choices(topology: &Topology, except: &str) -> Vec<Choice> {
    copy_choices(
        topology,
        topology.sources().filter(|copy| copy.name != except),
    )
}

/// Prefers the main copy, which is never behind.
fn preferred(topology: &Topology, sources: &[Choice]) -> String {
    sources
        .iter()
        .find(|choice| topology.writer() == Some(choice.value.as_str()))
        .or_else(|| sources.first())
        .map(|choice| choice.value.clone())
        .unwrap_or_default()
}

fn same_copy_error(values: &Values) -> Errors {
    let mut errors = Errors::new();
    if !values.get("copy").is_empty() && values.get("copy") == values.get("source") {
        errors.insert(
            "copy".into(),
            "Choose a different copy than the one you're copying from.".into(),
        );
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::super::surface::fixtures::{copy, topology};
    use super::*;

    #[test]
    fn the_main_copy_is_the_suggested_source() {
        let state = topology(
            vec![
                copy("eu", 0, "ready", "complete"),
                copy("main", 1, "ready", "complete"),
            ],
            "main",
        );
        assert_eq!(preferred(&state, &source_choices(&state, "")), "main");
        assert_eq!(preferred(&state, &source_choices(&state, "main")), "eu");
    }

    #[test]
    fn a_copy_cannot_be_filled_from_itself() {
        let errors = same_copy_error(&Values::from_body(b"copy=a&source=a"));
        assert!(errors.contains_key("copy"));
        assert!(same_copy_error(&Values::from_body(b"copy=a&source=b")).is_empty());
    }
}
