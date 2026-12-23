//! Placement equivalence: pairs of replicas confirmed to share physical storage.

use aos_hub_api as pb;
use maud::{Html, html};

use super::describe::{copy_choices, location, planned_or_blocked};
use super::surface::Topology;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Renders confirmed replica equivalence pairs on the replicas overview.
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
                html! { (pair.placement_a) " ↔ " (pair.placement_b) },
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
        "Equivalent replicas",
        html! { @if manages && !rows.is_empty() { (ui::button_secondary("Confirm pair", &confirm)) } },
        ui::table(
            "Equivalent replicas",
            &["Replicas", "Status", "Confirmed", "Digest", ""],
            &rows,
            ui::empty(
                "No confirmed pairs",
                manages.then(|| ui::button_secondary("Confirm pair", &confirm)),
            ),
        ),
    )
}

/// Confirms that two replicas share physical storage and inventory.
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
        if choices.len() < 2 {
            return Ok(Form::new("Confirm pair", cx.page_href("placements")).step(
                Step::new("Prerequisites").aside(ui::note(
                    Tone::Warn,
                    "Insufficient replicas",
                    html! {
                        p { "Requires at least two complete, ready replicas." }
                        p { (ui::button("View replicas", &cx.page_href("placements"))) }
                    },
                )),
            ));
        }
        Ok(Form::new("Confirm pair", cx.page_href("placements"))
            .field(
                Field::select("first", "First replica", choices.clone())
                    .hint("Complete, ready replicas only.")
                    .required(),
            )
            .field(Field::select("second", "Second replica", choices).required()))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if !values.get("second").is_empty() && values.get("first") == values.get("second") {
            errors.insert("second".into(), "Select a different replica.".into());
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        if topology.sources().count() < 2 {
            return Ok(Review::direct("confirm equivalent replicas.")
                .blocker("Requires at least two complete, ready replicas."));
        }
        let find = |field: &'static str| {
            topology
                .placement(values.get(field))
                .ok_or_else(|| ActionError::field(field, "Select a replica."))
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
            format!(
                "confirm equivalence between {} and {}.",
                first.name, second.name
            ),
        )?
        .change(Change::add(first.name.clone(), location(first)))
        .change(Change::add(second.name.clone(), location(second)))
        .consequence("Hub treats both replicas as identical physical storage.")
        .consequence("Shared physical storage provides no outage or data-loss isolation.")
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
                "Confirmed equivalence: {} ↔ {}.",
                values.get("first"),
                values.get("second")
            ),
            cx.page_href("placements"),
        ))
    }
}

/// Removes a confirmed replica equivalence pair.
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
        Ok(Form::new("Remove pair", cx.page_href("placements")).step(
            Step::default()
                .aside(ui::facts(&[
                    ("Resource", html! { code { (topology.surface.slug) } }),
                    (
                        "Pair",
                        html! { code { (pair.placement_a) " ↔ " (pair.placement_b) } },
                    ),
                ]))
                .field(Field::hidden("pair", &pair.stable_id)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let pair = pair(&topology, values)?;
        let names = format!("{} ↔ {}", pair.placement_a, pair.placement_b);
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
        Ok(
            planned_or_blocked(response, format!("remove equivalence for {names}."))?
                .change(Change::remove("Equivalent pair", names))
                .consequence("Replicas and stored files remain untouched.")
                .confirm("Remove pair"),
        )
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
        Ok(Receipt::done("Pair removed.", cx.page_href("placements")))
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
