//! Copies confirmed to be the same files in the same place.
//!
//! The service calls this placement equivalence. It only confirms two copies
//! that resolve to the same physical storage and list the same files.

use aos_hub_api as pb;
use maud::{Html, html};

use super::describe::{copy_choices, location, planned_or_blocked};
use super::surface::Topology;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Lists confirmed pairs on the storage overview.
///
/// With fewer than two copies there is nothing to compare, so nothing shows.
pub(super) fn section(cx: &Cx, topology: &Topology) -> Html {
    let manages = cx.allows("placement.manage");
    if topology.placements.len() < 2 && topology.equivalences.is_empty() {
        return html! {};
    }
    let rows: Vec<_> = topology
        .equivalences
        .iter()
        .map(|pair| {
            vec![
                html! { (pair.placement_a) " and " (pair.placement_b) },
                ui::status(&pair.state),
                ui::time(pair.confirmed_at),
                ui::hash(&pair.evidence_digest),
                html! {
                    @if manages {
                        a href=(cx.action_href_with("matching-forget", &[("pair", &pair.stable_id)])) { "Remove" }
                    }
                },
            ]
        })
        .collect();
    let confirm = cx.action_href("matching-confirm");
    ui::section_with(
        "Shared storage",
        "Two copies can point at the same files through different connections. Confirming that tells the Hub they are interchangeable.",
        html! { @if manages && !rows.is_empty() { (ui::button_secondary("Confirm a pair", &confirm)) } },
        ui::table(
            "Copies that share storage",
            &["Copies", "Status", "Confirmed", "Evidence", ""],
            &rows,
            ui::empty(
                "No confirmed pairs",
                "Most setups don't need this. Use it when two copies are the same bucket and folder.",
                manages.then(|| ui::button_secondary("Confirm a pair", &confirm)),
            ),
        ),
    )
}

/// Confirms that two copies are the same files.
pub(super) struct Confirm;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Confirm {
    fn meta(&self) -> Meta {
        Meta {
            key: "matching-confirm",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let choices = copy_choices(&topology, topology.sources());
        let nothing = choices.len() < 2;
        let form = Form::new("Confirm shared storage", cx.page_href("placements"))
            .intro(if nothing {
                "This needs two complete, working copies. Check the contents of your copies first."
            } else {
                "The Hub compares where both copies are stored and which files they hold. It only confirms an exact match."
            })
            .field(
                Field::select("first", "First copy", choices.clone())
                    .hint("Only complete, working copies are listed.")
                    .required(),
            )
            .field(Field::select("second", "Second copy", choices).required());
        Ok(form)
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if !values.get("second").is_empty() && values.get("first") == values.get("second") {
            errors.insert("second".into(), "Choose a different copy.".into());
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let find = |field: &'static str| {
            topology
                .placement(values.get(field))
                .ok_or_else(|| ActionError::field(field, "Choose a copy from the list."))
        };
        let (first, second) = (find("first")?, find("second")?);
        let response = cx
            .svc
            .plan_confirm_placement_equivalence(
                cx.auth(),
                pb::PlanPlacementEquivalenceRequest {
                    surface: Some(topology.surface.reference()),
                    placement_a: first.name.clone(),
                    placement_b: second.name.clone(),
                    expected_a_resource_version: Some(first.resource_version.clone()),
                    expected_b_resource_version: Some(second.resource_version.clone()),
                    idempotency_key: key.to_string(),
                    expected_resource_version: format!(
                        "{}|{}",
                        first.resource_version, second.resource_version
                    ),
                },
            )
            .await;
        Ok(planned_or_blocked(
            response,
            format!("confirm that {} and {} are the same files.", first.name, second.name),
        )?
        .change(Change::add(first.name.clone(), location(first)))
        .change(Change::add(second.name.clone(), location(second)))
        .consequence("The Hub treats either copy as a stand-in for the other.")
        .consequence("They share one storage location, so they don't protect each other from an outage or from losing files.")
        .confirm("Confirm pair"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .confirm_placement_equivalence(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            format!(
                "Confirmed that {} and {} share storage.",
                values.get("first"),
                values.get("second")
            ),
            cx.page_href("placements"),
        ))
    }
}

/// Withdraws a confirmed pair.
pub(super) struct Forget;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Forget {
    fn meta(&self) -> Meta {
        Meta {
            key: "matching-forget",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let pair = pair(&topology, values)?;
        Ok(Form::new(
            format!(
                "Remove the pair {} and {}",
                pair.placement_a, pair.placement_b
            ),
            cx.page_href("placements"),
        )
        .field(Field::hidden("pair", &pair.stable_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let pair = pair(&topology, values)?;
        let names = format!("{} and {}", pair.placement_a, pair.placement_b);
        let response = cx
            .svc
            .plan_delete_placement_equivalence(
                cx.auth(),
                pb::PlanDeleteTopologyResourceRequest {
                    stable_id: pair.stable_id.clone(),
                    expected_resource_version: Some(pair.resource_version.clone()),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        Ok(planned_or_blocked(
            response,
            format!("stop treating {names} as the same files."),
        )?
        .change(Change::remove("Shared storage", names))
        .consequence("Both copies and all their files stay. You can confirm the pair again later.")
        .confirm("Remove pair"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_placement_equivalence(
                cx.auth(),
                confirm!(confirmed, ApplyDeleteTopologyResourceRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Removed the pair.",
            cx.page_href("placements"),
        ))
    }
}

fn pair<'a>(
    topology: &'a Topology,
    values: &Values,
) -> Result<&'a pb::PlacementEquivalence, PageError> {
    topology
        .equivalences
        .iter()
        .find(|pair| pair.stable_id == values.get("pair"))
        .ok_or(PageError::NotFound)
}
