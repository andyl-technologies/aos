//! Replica lifecycle actions: promote, stop uploads, retire, restore, remove,
//! and delete files.

use aos_hub_api as pb;
use maud::{Html, html};

use super::describe::{
    copy_choices, has_other_complete_copy, is_last_reader, location, plain, planned_or_blocked,
};
use super::surface::{Topology, desired_state, is_complete_and_ready, kind, serves_downloads};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::{Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Loads the topology and the replica named in `copy`.
///
/// # Errors
///
/// Returns not-found for an unknown replica, or the service failure.
pub(super) async fn selected(
    cx: &Cx,
    values: &Values,
) -> Result<(Topology, pb::Placement), PageError> {
    let topology = Topology::load(cx).await?;
    let copy = topology
        .placement(values.get("copy"))
        .cloned()
        .ok_or(PageError::NotFound)?;
    Ok((topology, copy))
}

/// Links to a replica detail page.
pub(super) fn copy_href(cx: &Cx, name: &str) -> String {
    with_query(&cx.page_href("placements"), &[("copy", name)])
}

fn request(topology: &Topology, copy: &pb::Placement, key: &str) -> pb::PlacementMutationRequest {
    pb::PlacementMutationRequest {
        surface: Some(topology.surface.reference()),
        placement_name: copy.name.clone(),
        expected_resource_version: Some(copy.resource_version.clone()),
        idempotency_key: key.to_string(),
    }
}

/// Renders target identity facts for parameterless replica confirmations.
fn confirm_copy(cx: &Cx, topology: &Topology, copy: &pb::Placement, title: &str) -> Form {
    Form::new(title, copy_href(cx, &copy.name)).step(
        Step::default()
            .aside(ui::facts(&[
                ("Resource", html! { code { (topology.surface.slug) } }),
                ("Replica", html! { code { (copy.name) } }),
                ("Storage", html! { code { (location(copy)) } }),
            ]))
            .field(Field::hidden("copy", &copy.name)),
    )
}

fn addresses_in_the_way(review: Review, addresses: &[String]) -> Review {
    addresses.iter().fold(review, |review, address| {
        review.blocker(format!(
            "Route {address} reads from this replica. Reassign or disable it under Delivery first"
        ))
    })
}

/// Builds the blocker panel when no eligible secondary replica can be promoted.
fn promote_blocker(cx: &Cx, topology: &Topology) -> (String, Html) {
    let has_other_replica = topology
        .placements
        .iter()
        .any(|copy| topology.writer() != Some(copy.name.as_str()));
    if !has_other_replica {
        let message = "No secondary replica exists. Add and sync a complete replica first.";
        let note = ui::note(
            Tone::Warn,
            "No secondary replica",
            html! {
                p { (message) }
                p { (ui::button("Add replica", &cx.action_href("placement-add"))) }
            },
        );
        (message.to_string(), note)
    } else {
        let message = "No other complete, active replica is Ready. Scan or replicate a secondary replica first.";
        let note = ui::note(
            Tone::Warn,
            "No eligible replica",
            html! {
                p { (message) }
                p {
                    (ui::button("View replicas", &cx.page_href("placements"))) " "
                    (ui::button_secondary("Add replica", &cx.action_href("placement-add")))
                }
            },
        );
        (message.to_string(), note)
    }
}

/// Promotes a complete, ready replica to primary write authority.
pub(super) struct Promote;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Promote {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-promote",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let eligible = topology.sources().filter(|copy| {
            kind(copy) == "complete"
                && desired_state(copy) == "active"
                && topology.writer() != Some(copy.name.as_str())
        });
        let choices = copy_choices(&topology, eligible);
        if choices.is_empty() {
            let (_, blocker) = promote_blocker(cx, &topology);
            return Ok(Form::new("Set primary", cx.page_href("placements"))
                .step(Step::new("Prerequisites").aside(blocker)));
        }

        let suggested = choices
            .iter()
            .find(|choice| choice.value == values.get("copy"))
            .or_else(|| choices.first())
            .map(|choice| choice.value.clone())
            .unwrap_or_default();
        Ok(Form::new("Set primary", cx.page_href("placements")).field(
            Field::cards("copy", "Primary replica", choices)
                .value(suggested)
                .required(),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let has_eligible = topology.sources().any(|copy| {
            kind(copy) == "complete"
                && desired_state(copy) == "active"
                && topology.writer() != Some(copy.name.as_str())
        });
        if !has_eligible {
            let (reason, blocker) = promote_blocker(cx, &topology);
            return Ok(Review::direct(format!(
                "change primary replica for {}.",
                topology.surface.slug
            ))
            .blocker(reason)
            .illustration(blocker));
        }

        let copy = topology
            .placement(values.get("copy"))
            .cloned()
            .ok_or(PageError::NotFound)?;
        let previous = topology.writer().map(str::to_string);
        let response = cx
            .svc
            .plan_promote_placement(cx.auth(), request(&topology, &copy, key))
            .await;
        let review = planned_or_blocked(
            response,
            format!(
                "promote {} ({}) to primary for {}.",
                copy.name,
                location(&copy),
                topology.surface.slug
            ),
        )?
        .confirm("Set primary");

        Ok(match previous {
            Some(previous) => review
                .changes([Change::update("Primary", &previous, &copy.name)])
                .warning(format!(
                    "Uploads to {} pause during cutover; in-flight uploads fail and must be retried.",
                    topology.surface.slug
                ))
                .consequence("Downloads stay active.")
                .consequence(format!("{previous} becomes a read replica."))
                .consequence("Cancel the switch if reconciliation stalls."),
            None => review
                .change(Change::add("Primary", &copy.name))
                .consequence(format!("Enables uploads for {}.", topology.surface.slug)),
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .promote_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            format!("Promoting {} to primary.", values.get("copy")),
            cx.page_href("placements"),
        ))
    }
}

/// Cancels an in-progress primary switch.
pub(super) struct CancelPromotion;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CancelPromotion {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-keep-main",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let current = topology
            .authority
            .as_ref()
            .map(|authority| authority.observed_placement_name.as_str())
            .unwrap_or("None");
        let storage = topology
            .placement(current)
            .map(location)
            .unwrap_or_else(|| "None".to_string());
        Ok(
            Form::new("Cancel primary switch", cx.page_href("placements")).step(
                Step::default().aside(ui::facts(&[
                    ("Resource", html! { code { (topology.surface.slug) } }),
                    ("Current primary", html! { code { (current) } }),
                    ("Storage", html! { code { (storage) } }),
                ])),
            ),
        )
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let summary = format!("cancel primary switch for {}.", topology.surface.slug);
        let Some(authority) = &topology.authority else {
            return Ok(Review::direct(summary).blocker("No active primary switch."));
        };
        let response = cx
            .svc
            .plan_cancel_placement_promotion(
                cx.auth(),
                pb::SurfaceMutationRequest {
                    surface: Some(topology.surface.reference()),
                    expected_resource_version: Some(authority.resource_version.clone()),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        Ok(planned_or_blocked(response, summary)?
            .changes([Change::update(
                "Primary",
                &authority.desired_placement_name,
                &authority.observed_placement_name,
            )])
            .consequence("Uploads resume on the previous primary once reconciled.")
            .consequence("Downloads are unaffected.")
            .confirm("Cancel switch"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .cancel_placement_promotion(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Primary switch cancelled.",
            cx.page_href("placements"),
        ))
    }
}

/// Removes write authority so the resource becomes read-only.
pub(super) struct StopUploads;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for StopUploads {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-stop-uploads",
            permission: "placement.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let primary_name = topology
            .authority
            .as_ref()
            .map(|authority| authority.observed_placement_name.as_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("None");
        let primary_storage = topology
            .placement(primary_name)
            .map(location)
            .unwrap_or_else(|| "None".to_string());
        Ok(
            Form::new("Stop uploads", cx.page_href("placements")).step(Step::default().aside(
                ui::facts(&[
                    ("Resource", html! { code { (topology.surface.slug) } }),
                    ("Primary replica", html! { code { (primary_name) } }),
                    ("Storage", html! { code { (primary_storage) } }),
                ]),
            )),
        )
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let slug = &topology.surface.slug;
        let summary = format!("stop uploads to {slug}.");
        let Some(authority) = &topology.authority else {
            return Ok(Review::direct(summary).blocker("Uploads are already disabled."));
        };
        let primary_name = &authority.observed_placement_name;
        let primary_storage = topology
            .placement(primary_name)
            .map(location)
            .unwrap_or_default();
        let response = cx
            .svc
            .plan_remove_write_authority(
                cx.auth(),
                pb::SurfaceMutationRequest {
                    surface: Some(topology.surface.reference()),
                    expected_resource_version: Some(authority.resource_version.clone()),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        let mut review = planned_or_blocked(response, summary)?
            .change(Change::remove("Resource", slug))
            .change(Change::remove("Primary replica", primary_name));
        if !primary_storage.is_empty() {
            review = review.change(Change::remove("Storage", primary_storage));
        }
        Ok(review
            .warning(format!(
                "All uploads and CI publishes to {slug} fail until a primary is set."
            ))
            .consequence("Downloads stay active; stored objects are untouched.")
            .confirm("Stop uploads"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .remove_write_authority(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Uploads stopped.",
            cx.page_href("placements"),
        ))
    }
}

/// Drains a replica prior to removal.
pub(super) struct Retire;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Retire {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-retire",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (topology, copy) = selected(cx, values).await?;
        Ok(confirm_copy(cx, &topology, &copy, "Retire replica"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let summary = format!(
            "retire replica {} ({}) on {}.",
            copy.name,
            location(&copy),
            topology.surface.slug
        );
        let addresses = topology.addresses_using(cx, &copy.name).await?;
        let mut review = Review::direct(&summary);
        if topology.owns_writes(&copy.name) {
            review = review.blocker(plain("an authority-owned placement"));
        }
        review = addresses_in_the_way(review, &addresses);

        if review.blockers.is_empty() {
            let response = cx
                .svc
                .plan_drain_placement(cx.auth(), request(&topology, &copy, key))
                .await;
            review = planned_or_blocked(response, summary)?;
        }
        if is_last_reader(&topology, &copy.name) {
            review = review.warning(format!(
                "Last serving replica. Downloads fail for {}.",
                topology.surface.slug
            ));
        }
        Ok(review
            .changes([Change::update("State", "Active", "Draining")])
            .consequence(if serves_downloads(&copy) {
                "Downloads shift to remaining replicas."
            } else {
                "Not serving downloads; client traffic unaffected."
            })
            .consequence("Bucket files remain intact.")
            .confirm("Retire replica"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .drain_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await
            .map_err(|error| match error {
                RpcError::FailedPrecondition(message) => {
                    RpcError::FailedPrecondition(plain(&message))
                }
                error => error,
            })?;
        Ok(Receipt::done(
            format!("Replica {} draining.", values.get("copy")),
            copy_href(cx, values.get("copy")),
        ))
    }
}

/// Restores a draining replica to active service.
pub(super) struct KeepUsing;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for KeepUsing {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-unretire",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (topology, copy) = selected(cx, values).await?;
        Ok(confirm_copy(cx, &topology, &copy, "Restore replica"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let response = cx
            .svc
            .plan_cancel_placement_drain(cx.auth(), request(&topology, &copy, key))
            .await;
        Ok(planned_or_blocked(
            response,
            format!(
                "restore replica {} ({}) on {}.",
                copy.name,
                location(&copy),
                topology.surface.slug
            ),
        )?
        .changes([Change::update("State", "Draining", "Active")])
        .consequence("Serves downloads once Ready.")
        .consequence("Scan or replicate to catch up on objects added while draining.")
        .confirm("Restore replica"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .cancel_placement_drain(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            format!("Replica {} restored.", values.get("copy")),
            copy_href(cx, values.get("copy")),
        ))
    }
}

/// Unregisters a replica from the Hub without deleting bucket files.
pub(super) struct Remove;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Remove {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-remove",
            permission: "placement.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (topology, copy) = selected(cx, values).await?;
        Ok(confirm_copy(cx, &topology, &copy, "Remove replica"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let summary = format!(
            "remove replica {} ({}) from {}.",
            copy.name,
            location(&copy),
            topology.surface.slug
        );
        let addresses = topology.addresses_using(cx, &copy.name).await?;
        let mut review = Review::direct(&summary);
        if topology.owns_writes(&copy.name) {
            review = review.blocker(plain("an authority-owned placement"));
        }
        if desired_state(&copy) == "active" {
            review = review.blocker("Replica is active. Retire or disable it first.");
        }
        review = addresses_in_the_way(review, &addresses);

        if review.blockers.is_empty() {
            let response = cx
                .svc
                .plan_delete_placement(cx.auth(), request(&topology, &copy, key))
                .await;
            review = planned_or_blocked(response, summary)?;
        }
        if !has_other_complete_copy(&topology, &copy.name) && is_complete_and_ready(&copy) {
            review = review.warning("No other complete replica exists.");
        }
        Ok(review
            .change(Change::remove("Resource", &topology.surface.slug))
            .change(Change::remove("Replica", &copy.name))
            .change(Change::remove("Storage", location(&copy)))
            .consequence("Files stay in your storage provider; clean them up there if unneeded.")
            .confirm("Remove replica"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_delete_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            format!("Replica {} removed.", values.get("copy")),
            cx.page_href("placements"),
        ))
    }
}

/// Permanently deletes all stored objects in a cache replica.
pub(super) struct DeleteFiles;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteFiles {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-delete-files",
            permission: "cache.gc.execute",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (topology, copy) = selected(cx, values).await?;
        if !topology.surface.is_cache {
            return Err(PageError::NotFound);
        }
        Ok(confirm_copy(cx, &topology, &copy, "Delete replica files"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let summary = format!(
            "permanently delete all files in replica {} ({}) on {}.",
            copy.name,
            location(&copy),
            topology.surface.slug
        );
        let addresses = topology.addresses_using(cx, &copy.name).await?;
        let mut review = Review::direct(&summary);
        if topology.owns_writes(&copy.name) {
            review = review.blocker(plain("an authority-owned placement"));
        }
        review = addresses_in_the_way(review, &addresses);

        if review.blockers.is_empty() {
            let response = cx
                .svc
                .plan_run_placement_eviction(
                    cx.auth(),
                    pb::PlanRunPlacementEvictionRequest {
                        surface: Some(topology.surface.reference()),
                        placement_name: copy.name.clone(),
                        expected_resource_version: Some(copy.resource_version.clone()),
                        idempotency_key: key.to_string(),
                    },
                )
                .await;
            review = planned_or_blocked(response, summary)?;
            review.warnings.clear();
        }
        if !has_other_complete_copy(&topology, &copy.name) {
            review = review.warning(format!(
                "No other complete replica exists. Unreplicated data in {} will be permanently lost.",
                topology.surface.slug
            ));
        }
        Ok(review
            .change(Change::remove("Resource", &topology.surface.slug))
            .change(Change::remove("Replica", &copy.name))
            .change(Change::remove("Storage", location(&copy)))
            .consequence(
                "Irreversible. Stops downloads immediately and deletes objects in Operations.",
            )
            .consequence("Replica stays listed until deletion completes; remove it afterwards.")
            .type_to_confirm(&copy.name)
            .confirm("Delete files"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .run_placement_eviction(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            format!(
                "Deleting files in {}. Track progress in Operations.",
                values.get("copy")
            ),
            copy_href(cx, values.get("copy")),
        ))
    }
}
