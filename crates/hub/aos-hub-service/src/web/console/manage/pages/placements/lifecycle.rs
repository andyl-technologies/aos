//! Changes to a copy's job: becoming the main copy, retiring, and removal.
//!
//! Anything that can interrupt uploads or downloads says who notices. What is
//! already known to stand in the way is shown as a blocker without asking the
//! service for a plan, because the service names only the first obstacle.

use aos_hub_api as pb;

use super::describe::{
    copy_choices, has_other_complete_copy, is_last_reader, location, plain, planned_or_blocked,
};
use super::surface::{Topology, desired_state, is_complete_and_ready, kind, serves_downloads};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

/// Loads the state together with the copy named in the `copy` field.
///
/// # Errors
///
/// Returns not-found for an unknown copy, or the service failure.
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

/// Links back to the page of one copy.
pub(super) fn copy_href(cx: &Cx, name: &str) -> String {
    with_query(&cx.page_href("placements"), &[("copy", name)])
}

/// Builds the service request shared by changes to one copy.
fn request(topology: &Topology, copy: &pb::Placement, key: &str) -> pb::PlacementMutationRequest {
    pb::PlacementMutationRequest {
        surface: Some(topology.surface.reference()),
        placement_name: copy.name.clone(),
        expected_resource_version: Some(copy.resource_version.clone()),
        idempotency_key: key.to_string(),
    }
}

/// Builds a form that only confirms a change to one copy.
fn confirm_copy(cx: &Cx, copy: &pb::Placement, title: &str) -> Form {
    Form::new(title, copy_href(cx, &copy.name)).field(Field::hidden("copy", &copy.name))
}

/// Lists addresses that would break without a copy, as blockers.
fn addresses_in_the_way(review: Review, addresses: &[String]) -> Review {
    addresses.iter().fold(review, |review, address| {
        review.blocker(format!(
            "The address {address} still serves from this copy. Point it at another copy, or turn it off, under Delivery"
        ))
    })
}

/// Makes a copy the one that accepts uploads.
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
        let suggested = choices
            .iter()
            .find(|choice| choice.value == values.get("copy"))
            .or_else(|| choices.first())
            .map(|choice| choice.value.clone())
            .unwrap_or_default();
        let none = choices.is_empty();

        let mut form = Form::new("Choose the main copy", cx.page_href("placements"))
            .intro("New uploads always go to one copy, the main one. Only copies that are full and up to date can take over.")
            .field(
                Field::cards("copy", "Which copy should accept uploads?", choices)
                    .value(suggested)
                    .required(),
            );
        if none {
            form = form.intro("No other copy can take over yet. Add a full copy and bring it up to date, or check the contents of the one you have in mind, then come back.");
        }
        Ok(form)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let previous = topology.writer().map(str::to_string);
        let response = cx
            .svc
            .plan_promote_placement(cx.auth(), request(&topology, &copy, key))
            .await;
        let review = planned_or_blocked(
            response,
            format!(
                "make {} the main copy of {}.",
                copy.name, topology.surface.slug
            ),
        )?
        .confirm("Make it the main copy");

        Ok(match previous {
            Some(previous) => review
                .changes([Change::update("Uploads go to", &previous, &copy.name)])
                .warning(format!(
                    "Publishing to {} pauses until the switch is finished, usually within a minute. Uploads during that time fail and need to be repeated",
                    topology.surface.slug
                ))
                .consequence("Downloads keep working throughout.")
                .consequence(format!("{previous} keeps its content and becomes a replica."))
                .consequence("If the switch gets stuck, you can go back to the current main copy."),
            None => review
                .change(Change::add("Uploads go to", &copy.name))
                .consequence(format!(
                    "People who may publish to {} can upload again.",
                    topology.surface.slug
                )),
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
            format!("{} is taking over as the main copy.", values.get("copy")),
            cx.page_href("placements"),
        ))
    }
}

/// Goes back to the previous main copy while a switch is unfinished.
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
        Ok(Form::new(
            "Stay with the current main copy",
            cx.page_href("placements"),
        ))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let summary = "cancel the switch to another main copy.";
        let Some(authority) = &topology.authority else {
            return Ok(Review::direct(summary).blocker("There's no main copy to go back to"));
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
                "Uploads go to",
                &authority.desired_placement_name,
                &authority.observed_placement_name,
            )])
            .consequence("Uploads resume once the Hub has confirmed the current main copy.")
            .consequence("Downloads aren't affected.")
            .confirm("Stay with the current copy"))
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
            "The switch was cancelled. Uploads resume shortly.",
            cx.page_href("placements"),
        ))
    }
}

/// Makes the surface read-only.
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
        Ok(Form::new(
            "Stop accepting uploads",
            cx.page_href("placements"),
        ))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let slug = &topology.surface.slug;
        let summary = format!("stop accepting uploads to {slug}.");
        let Some(authority) = &topology.authority else {
            return Ok(Review::direct(summary).blocker("Uploads are already turned off"));
        };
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
        Ok(planned_or_blocked(response, summary)?
            .change(Change::remove(
                "Uploads go to",
                &authority.observed_placement_name,
            ))
            .warning(format!(
                "Everyone who publishes to {slug}, including automated builds, gets an error until you choose a main copy again"
            ))
            .consequence("Downloads keep working, and no stored content is deleted.")
            .consequence("To accept uploads again, choose a main copy. You can do that at any time.")
            .confirm("Stop accepting uploads"))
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
            "Uploads are turned off.",
            cx.page_href("placements"),
        ))
    }
}

/// Takes a copy out of service, ready for removal.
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
        let (_, copy) = selected(cx, values).await?;
        Ok(confirm_copy(cx, &copy, &format!("Retire {}", copy.name)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let summary = format!("stop using {} for downloads.", copy.name);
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
                "This is the only copy serving downloads. Downloads stop working for {}",
                topology.surface.people()
            ));
        }
        Ok(review
            .changes([Change::update("State", "In use", "Being retired")])
            .consequence(if serves_downloads(&copy) {
                "Downloads move to the remaining copies."
            } else {
                "It doesn't serve downloads, so nobody notices."
            })
            .consequence("Its files stay where they are. Once it's retired you can remove the copy, or change your mind.")
            .confirm("Retire copy"))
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
            format!("{} is being retired.", values.get("copy")),
            copy_href(cx, values.get("copy")),
        ))
    }
}

/// Returns a retiring copy to service.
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
        let (_, copy) = selected(cx, values).await?;
        Ok(confirm_copy(
            cx,
            &copy,
            &format!("Keep using {}", copy.name),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let response = cx
            .svc
            .plan_cancel_placement_drain(cx.auth(), request(&topology, &copy, key))
            .await;
        Ok(
            planned_or_blocked(response, format!("return {} to service.", copy.name))?
                .changes([Change::update("State", "Being retired", "In use")])
                .consequence("It serves downloads again as soon as it's up to date.")
                .consequence("Content added while it was retiring may be missing. Check its contents afterwards, and repair it if needed.")
                .confirm("Keep using it"),
        )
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
            format!("{} is back in use.", values.get("copy")),
            copy_href(cx, values.get("copy")),
        ))
    }
}

/// Forgets a copy, leaving its files alone.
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
        let (_, copy) = selected(cx, values).await?;
        Ok(confirm_copy(cx, &copy, &format!("Remove {}", copy.name)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let summary = format!(
            "remove the copy {} from {}.",
            copy.name, topology.surface.slug
        );
        let addresses = topology.addresses_using(cx, &copy.name).await?;
        let mut review = Review::direct(&summary);
        if topology.owns_writes(&copy.name) {
            review = review.blocker(plain("an authority-owned placement"));
        }
        if desired_state(&copy) == "active" {
            review = review.blocker("This copy is still in use. Retire it or turn it off first");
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
            review = review.warning(
                "No other copy is known to be complete. Make sure you don't need the content stored here",
            );
        }
        Ok(review
            .change(Change::remove("Copy", &copy.name))
            .change(Change::remove("Stored in", location(&copy)))
            .consequence("The files stay in your storage, and you keep paying for them until you delete them there.")
            .consequence("To bring it back, add a copy with the same storage and folder, then check its contents.")
            .confirm("Remove copy"))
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
            format!("Removed the copy {}.", values.get("copy")),
            cx.page_href("placements"),
        ))
    }
}

/// Permanently deletes a cache copy's files.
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
        // The service only evacuates binary caches.
        if !topology.surface.is_cache {
            return Err(PageError::NotFound);
        }
        Ok(confirm_copy(
            cx,
            &copy,
            &format!("Delete the files in {}", copy.name),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let summary = format!("permanently delete every file in the copy {}.", copy.name);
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
            // The service's caution is about bookkeeping; the outcome is below.
            review.warnings.clear();
        }
        if !has_other_complete_copy(&topology, &copy.name) {
            review = review.warning(format!(
                "No other copy is known to be complete. Content stored only here is lost, and downloads of it fail for {}",
                topology.surface.people()
            ));
        }
        Ok(review
            .change(Change::remove("Files in", location(&copy)))
            .consequence("This can't be undone.")
            .consequence("The copy stops serving downloads right away. Deleting the files continues in the background.")
            .consequence("The empty copy stays listed until the Hub has confirmed that the files are gone. Then you can remove it.")
            .type_to_confirm(&copy.name)
            .confirm("Delete all files"))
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
                "Deleting the files in {}. Follow the progress under Operations.",
                values.get("copy")
            ),
            copy_href(cx, values.get("copy")),
        ))
    }
}
