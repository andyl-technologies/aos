//! Replica background operations: scan, replicate, and repair.

use aos_hub_api as pb;
use maud::html;

use super::describe::{copy_choices, health, location, planned_or_blocked};
use super::lifecycle::{copy_href, selected};
use super::surface::{Topology, desired_state};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const ANY_SOURCE: &str = "-";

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

/// Scans a replica's stored objects against expected inventory.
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
        let (topology, copy) = selected(cx, values).await?;
        Ok(Form::new("Scan replica", copy_href(cx, &copy.name))
            .submit("Start scan")
            .step(
                Step::default()
                    .aside(ui::facts(&[
                        ("Resource", html! { code { (topology.surface.slug) } }),
                        ("Replica", html! { code { (copy.name) } }),
                        ("Storage", html! { code { (location(&copy)) } }),
                    ]))
                    .field(Field::hidden("copy", &copy.name)),
            ))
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
        Ok(background_work(
            response,
            format!("scan replica {} on {}.", copy.name, topology.surface.slug),
        )?
        .consequence("Read-only scan; runs in Operations.")
        .confirm("Start scan"))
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
        Ok(started(cx, values, "Scanning"))
    }
}

/// Replicates missing objects from a complete replica to a destination replica.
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
        if sources.is_empty() || destinations.is_empty() {
            let reason = if sources.is_empty() {
                "No complete, ready source replica. Scan a replica first."
            } else {
                "No active secondary destination replica available."
            };
            return Ok(Form::new("Replicate", back(cx, values)).step(
                Step::new("Prerequisites").aside(ui::note(
                    Tone::Warn,
                    "Cannot replicate",
                    html! {
                        p { (reason) }
                        p { (ui::button("View replicas", &cx.page_href("placements"))) }
                    },
                )),
            ));
        }

        let source = preferred(&topology, &sources);
        Ok(Form::new("Replicate", back(cx, values))
            .field(
                Field::select("source", "Source replica", sources)
                    .hint("Complete, ready replicas only.")
                    .value(source)
                    .required(),
            )
            .field(
                Field::select("copy", "Target replica", destinations)
                    .value(values.get("copy"))
                    .required(),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(same_copy_error(values))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let sources = source_choices(&topology, "");
        if sources.is_empty() {
            return Ok(Review::direct("replicate contents.")
                .blocker("No complete, ready source replica. Scan a replica first."));
        }
        let copy = topology
            .placement(values.get("copy"))
            .cloned()
            .ok_or(PageError::NotFound)?;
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
            format!(
                "replicate {source} to {} on {}.",
                copy.name, topology.surface.slug
            ),
        )?
        .changes([Change::update(
            copy.name.clone(),
            health(&copy).label,
            format!("Synced from {source}"),
        )])
        .consequence("Runs asynchronously in Operations; traffic stays active.")
        .consequence("Storage egress and write charges may apply.")
        .confirm("Start replication"))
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
        Ok(started(cx, values, "Replicating to"))
    }
}

/// Repairs missing or corrupt objects in a replica from a healthy source.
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
            Choice::new(ANY_SOURCE, "Any complete replica")
                .about("Hub selects a complete, ready source automatically."),
        ];
        sources.extend(source_choices(&topology, &copy.name));
        Ok(Form::new("Repair replica", copy_href(cx, &copy.name))
            .field(Field::hidden("copy", &copy.name))
            .field(
                Field::cards("source", "Source replica", sources)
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
        Ok(background_work(
            response,
            format!("repair replica {} on {}.", copy.name, topology.surface.slug),
        )?
        .changes([
            Change::update(copy.name.clone(), health(&copy).label, "Ready"),
            Some(Change::add(
                "Source replica",
                if any { "Any complete replica" } else { source },
            )),
        ])
        .consequence("Runs asynchronously in Operations; valid objects are skipped.")
        .confirm("Start repair"))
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

fn back(cx: &Cx, values: &Values) -> String {
    values
        .optional("copy")
        .map_or_else(|| cx.page_href("placements"), |name| copy_href(cx, &name))
}

fn started(cx: &Cx, values: &Values, doing: &str) -> Receipt {
    let name = values.get("copy");
    Receipt::done(
        format!("{doing} {name}. Track progress in Operations."),
        copy_href(cx, name),
    )
}

fn source_choices(topology: &Topology, except: &str) -> Vec<Choice> {
    copy_choices(
        topology,
        topology.sources().filter(|copy| copy.name != except),
    )
}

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
            "Target replica must differ from source replica.".into(),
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
