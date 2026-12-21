//! Deleting images that nothing uses anymore.
//!
//! A cleanup starts as a preview: the service works out exactly which files
//! would go, and deletes them only after someone confirms that preview.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::{count, freeze, registry_slug, settings, short, size, strays, unavailable, view_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, with_query};
use crate::web::console::manage::form::{Choice, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Share};

/// Images shown in a review before linking to the complete list.
const PREVIEWED: u32 = 10;

/// Filter values and their labels.
const RUN_STATES: &[(&str, &str)] = &[
    ("", "All"),
    ("planned", "Previews"),
    ("applying", "Running"),
    ("complete", "Finished"),
    ("failed", "Failed"),
];

/// Shows cleanups, stray files, and the freeze used before deletion.
pub(super) async fn overview(cx: &Cx) -> Result<Html, PageError> {
    let configure = cx.allows("registry.configure");
    if !cx.svc.container_rollout.garbage_collection {
        return Ok(unavailable("Cleaning up container images"));
    }
    let runs = runs(cx).await?;
    Ok(html! {
        (ui::section_with("Cleanup", "Deletes images that no tag, release, or upload uses, once their waiting period is over.", html! {
            @if configure { (ui::button("Preview a cleanup", &cx.action_href("container-cleanup"))) }
        }, runs))
        @if configure {
            (strays::section(cx).await?)
            (freeze::section(cx).await?)
        }
    })
}

async fn runs(cx: &Cx) -> Result<Html, PageError> {
    let state = cx.query.get("state");
    let response = cx
        .svc
        .list_container_gc_runs(
            cx.auth(),
            pb::ListContainerGcRunsRequest {
                registry: cx.registry_slug()?.to_string(),
                state: state.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let newest = !cx.query.contains("page");
    let filter = [("view", "cleanup"), ("state", state)];
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[filter[0], filter[1], ("page", &response.next_page_token)]));
    let first = (!newest).then(|| cx.here_with(&filter));
    let rows: Vec<_> = response
        .runs
        .iter()
        .map(|run| {
            let (tone, label) = state_label(run);
            vec![
                html! {
                    a href=(run_href(cx, &run.run_id)) { "Cleanup from " (ui::time(run.created_at)) }
                    @if run.retire_registry { small { "Removes every image" } }
                },
                ui::badge(tone, label),
                html! { (count(run.candidate_object_count, "file", "files")) small { (size(run.reclaimable_byte_size)) } },
                html! { (count(run.deleted_object_count, "file", "files")) small { (size(run.deleted_byte_size)) } },
                html! { (ui::time(run.finished_at)) },
            ]
        })
        .collect();
    let table = ui::table(
        "Cleanups",
        &["Cleanup", "Status", "To delete", "Deleted", "Finished"],
        &rows,
        ui::empty(
            "No cleanups yet",
            "A preview shows what would be deleted and how much space you'd get back. Nothing is deleted until you confirm.",
            None,
        ),
    );
    let active = newest && response.runs.iter().any(|run| run.state == "applying");
    Ok(html! {
        nav.local-nav aria-label="Filter by status" {
            @for (value, label) in RUN_STATES {
                a href=(cx.here_with(&[("view", "cleanup"), ("state", value)])) aria-current=[(*value == state).then_some("page")] { (label) }
            }
        }
        (ui::live("cleanups", active, table))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

fn state_label(run: &pb::ContainerGcRun) -> (Tone, &str) {
    match run.state.as_str() {
        "planned" if run.blockers.is_empty() => (Tone::Quiet, "Preview, not started"),
        "planned" => (Tone::Warn, "Preview, can't start"),
        "applying" => (Tone::Busy, "Deleting files"),
        "complete" => (Tone::Good, "Finished"),
        // The service uses one state for discarded and expired previews.
        "aborted" => (Tone::Quiet, "Not started, discarded or expired"),
        "failed" => (Tone::Bad, "Failed"),
        other => (Tone::Quiet, other),
    }
}

/// Draws what a cleanup keeps, holds back, and deletes.
fn balance(run: &pb::ContainerGcRun) -> Html {
    let kept = run
        .inventory_byte_size
        .saturating_sub(run.reclaimable_byte_size);
    viz::proportion(
        "How the stored image data divides",
        &[
            (Share::Keep, "Kept", kept, size(kept)),
            (
                Share::Delete,
                "Deleted",
                run.reclaimable_byte_size,
                size(run.reclaimable_byte_size),
            ),
        ],
    )
}

/// Explains why a cleanup can't run, and what to do about it.
fn explain(blocker: &pb::ContainerGcBlocker) -> String {
    match blocker.kind.as_str() {
        "pending_projection_reconciliation" | "missing_runnable_projection" => {
            "The Hub is still processing a signed release. Wait a few minutes, then preview again."
                .into()
        }
        "oci_route_enabled" => {
            "Images can still be pulled from this registry. Turn off container access and any container address that serves it, then preview again.".into()
        }
        "missing_placement_inventory" | "incomplete_placement_inventory"
        | "stale_provider_inventory" | "provider_inventory_incarnation_missing" => {
            "The Hub doesn't have a recent, complete list of the files in a storage location. Run an inventory on the storage page, then preview again.".into()
        }
        "conditional_delete_unsupported" => {
            "A storage location can't guarantee that the Hub deletes only the exact file it checked. Check its credentials and capabilities on the storage page.".into()
        }
        "pending_unreferenced_reconciliation" => {
            "The Hub is still finding out which files aren't used. Preview again to continue.".into()
        }
        "stale_root_identity" | "missing_descriptor_target" | "incomplete_descriptor_graph" => {
            "An image is missing some of its parts, so the Hub can't tell what's safe to delete. Push that image again, or delete its tag.".into()
        }
        "provider_inventory_conflict" | "catalog_identity_conflict" => {
            "A stored file isn't what the Hub expects. Someone may have changed the storage directly. Check the storage location before cleaning up.".into()
        }
        _ => sentence(&blocker.detail),
    }
}

/// Renders each distinct obstacle once, with the exact reports folded away.
fn obstacles(blockers: &[pb::ContainerGcBlocker]) -> Html {
    let mut reasons: Vec<String> = blockers.iter().map(explain).collect();
    reasons.sort();
    reasons.dedup();
    html! {
        @if !reasons.is_empty() {
            (ui::note(Tone::Warn, "This cleanup can't start", html! {
                ul { @for reason in &reasons { li { (reason) } } }
                details.technical {
                    summary { "Exact reports" }
                    ul { @for blocker in blockers { li { (sentence(&blocker.detail)) @if !blocker.digest.is_empty() { " " (ui::hash(&blocker.digest)) } } } }
                }
            }))
        }
    }
}

async fn load(cx: &Cx, id: &str) -> Result<pb::ContainerGcRunResponse, PageError> {
    if id.is_empty() {
        return Err(PageError::NotFound);
    }
    Ok(cx
        .svc
        .get_container_gc_run(
            cx.auth(),
            pb::GetContainerGcRunRequest {
                registry: cx.registry_slug()?.to_string(),
                run_id: id.to_string(),
            },
        )
        .await?)
}

fn run_href(cx: &Cx, id: &str) -> String {
    with_query(&cx.page_href("containers"), &[("run", id)])
}

/// Shows one cleanup with everything it deletes.
pub(super) async fn detail(cx: &Cx) -> Result<Page, PageError> {
    let id = cx.query.get("run");
    let run = load(cx, id).await?.run.ok_or(PageError::NotFound)?;
    let blockers = blockers(cx, id).await?;
    let (tone, label) = state_label(&run);
    let status = html! {
        (balance(&run))
        (ui::facts(&[
            ("Status", ui::badge(tone, label)),
            ("Stored now", html! { (count(run.inventory_object_count, "file", "files")) ", " (size(run.inventory_byte_size)) }),
            ("Still used", html! { (count(run.reachable_object_count, "file", "files")) }),
            ("To delete", html! { (count(run.candidate_object_count, "file", "files")) ", " (size(run.reclaimable_byte_size)) }),
            ("Deleted so far", html! { (count(run.deleted_object_count, "file", "files")) ", " (size(run.deleted_byte_size)) }),
            ("Previewed", ui::time(run.created_at)),
            ("Started", ui::time(run.started_at)),
            ("Finished", ui::time(run.finished_at)),
        ]))
        @if !run.failure.is_empty() { (ui::note(Tone::Bad, "What went wrong", html! { p { (sentence(&run.failure)) } })) }
    };
    let body = html! {
        p { a href=(view_href(cx, "cleanup")) { "All cleanups" } }
        (ui::section("Progress", "", ui::live("cleanup-status", run.state == "applying", status)))
        (obstacles(&blockers))
        (ui::section("Files to delete", "Each file is part of an image that nothing uses anymore.", candidates(cx, id).await?))
        (ui::section("Deletions by storage location", "The Hub deletes each file from every location that holds a copy.", deletions(cx, id).await?))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Cleanup ID", html! { code { (run.run_id) } }),
                ("What was in use", ui::hash(&run.root_set_digest)),
                ("Storage inventory", ui::hash(&run.placement_inventory_digest)),
                ("Storage layout", ui::hash(&run.topology_digest)),
            ]))
        }
    };
    Ok(Page::new("Cleanup", body)
        .lead(if run.retire_registry {
            "This cleanup removes every image, so the registry can be deleted."
        } else {
            "Tagged images and signed releases aren't touched."
        })
        .action_if(
            run.state == "planned" && cx.allows("registry.configure"),
            ui::button_secondary(
                "Discard preview",
                &cx.action_href_with("container-cleanup-discard", &[("run", id)]),
            ),
        ))
}

async fn blockers(cx: &Cx, run: &str) -> Result<Vec<pb::ContainerGcBlocker>, PageError> {
    let registry = cx.registry_slug()?;
    Ok(
        crate::web::console::manage::cx::collect(|page_token| async move {
            cx.svc
                .list_container_gc_blockers(
                    cx.auth(),
                    pb::ListContainerGcBlockersRequest {
                        registry: registry.to_string(),
                        run_id: run.to_string(),
                        page_size: PAGE_SIZE,
                        page_token,
                    },
                )
                .await
                .map(|page| (page.blockers, page.next_page_token))
        })
        .await?,
    )
}

async fn candidates(cx: &Cx, run: &str) -> Result<Html, PageError> {
    let page = cx.query.get("files");
    let response = list_candidates(cx, run, PAGE_SIZE, page).await?;
    let first = (!page.is_empty()).then(|| cx.here_with(&[("run", run)]));
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("run", run), ("files", &response.next_page_token)]));
    Ok(html! {
        (candidate_table(&response.candidates))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

async fn list_candidates(
    cx: &Cx,
    run: &str,
    page_size: u32,
    page_token: &str,
) -> Result<pb::ListContainerGcCandidatesResponse, PageError> {
    Ok(cx
        .svc
        .list_container_gc_candidates(
            cx.auth(),
            pb::ListContainerGcCandidatesRequest {
                registry: cx.registry_slug()?.to_string(),
                run_id: run.to_string(),
                page_size,
                page_token: page_token.to_string(),
            },
        )
        .await?)
}

fn candidate_table(candidates: &[pb::ContainerGcCandidate]) -> Html {
    let rows: Vec<_> = candidates
        .iter()
        .map(|candidate| {
            vec![
                html! { code title=(candidate.digest) { (short(&candidate.digest)) } small { (part_name(&candidate.media_type)) } },
                html! { @if candidate.repositories.is_empty() { span.dim { "No repository" } } @else { (candidate.repositories.join(", ")) } },
                html! { (size(candidate.byte_size)) },
                html! { (ui::status(&candidate.state)) @if !candidate.last_error.is_empty() { small { (sentence(&candidate.last_error)) } } },
                html! { (ui::time(candidate.eligible_at)) },
            ]
        })
        .collect();
    ui::table(
        "Files to delete",
        &["File", "Repository", "Size", "Status", "Unused since"],
        &rows,
        html! { p.dim { "There's nothing to delete." } },
    )
}

/// Names the role of a stored file from its media type.
fn part_name(media_type: &str) -> &'static str {
    if media_type.contains("index") || media_type.contains("manifest.list") {
        "Image for several machines"
    } else if media_type.contains("manifest") {
        "Image description"
    } else if media_type.contains("config") {
        "Image settings"
    } else if media_type.contains("layer") || media_type.contains("tar") {
        "Image layer"
    } else {
        "Image data"
    }
}

async fn deletions(cx: &Cx, run: &str) -> Result<Html, PageError> {
    let state = cx.query.get("deletions");
    let page = cx.query.get("page");
    let response = cx
        .svc
        .list_container_gc_placement_actions(
            cx.auth(),
            pb::ListContainerGcPlacementActionsRequest {
                registry: cx.registry_slug()?.to_string(),
                run_id: run.to_string(),
                state: state.to_string(),
                page_size: PAGE_SIZE,
                page_token: page.to_string(),
            },
        )
        .await?;
    let filter = [("run", run), ("deletions", state)];
    let first = (!page.is_empty()).then(|| cx.here_with(&filter));
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[filter[0], filter[1], ("page", &response.next_page_token)]));
    let can_retry = cx.allows("registry.configure");
    let rows: Vec<_> = response
        .actions
        .iter()
        .map(|action| {
            let (tone, label) = deletion_label(&action.state);
            vec![
                html! { code title=(action.digest) { (short(&action.digest)) } (deletion_details(action)) },
                html! { (action.placement_name) },
                html! {
                    (ui::badge(tone, label))
                    @if !action.last_error.is_empty() { small { (sentence(&action.last_error)) } }
                    @if action.state == "pending" && action.next_attempt_at > 0 && action.attempt_count > 0 { small { "Next try " (ui::time(action.next_attempt_at)) } }
                },
                html! { (action.attempt_count) " of " (action.max_attempts) },
                html! {
                    @if can_retry && action.state == "failed" {
                        a href=(cx.action_href_with("container-cleanup-retry", &[
                            ("run", run), ("deletion", &action.action_id), ("version", &action.resource_version),
                            ("location", &action.placement_name),
                        ])) { "Try again" }
                    }
                },
            ]
        })
        .collect();
    Ok(html! {
        nav.local-nav aria-label="Filter deletions" {
            @for (value, label) in [("", "All"), ("pending", "Waiting"), ("confirmed_absent", "Deleted"), ("failed", "Failed")] {
                a href=(cx.here_with(&[("run", run), ("deletions", value)])) aria-current=[(value == state).then_some("page")] { (label) }
            }
        }
        (ui::table("Deletions", &["File", "Storage location", "Status", "Tries", "Actions"], &rows, html! { p.dim { "No deletions to show." } }))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

fn deletion_label(state: &str) -> (Tone, &str) {
    match state {
        "pending" => (Tone::Quiet, "Waiting"),
        "claimed" => (Tone::Busy, "Being deleted"),
        "confirmed_absent" => (Tone::Good, "Deleted"),
        "failed" => (Tone::Bad, "Failed"),
        other => (Tone::Quiet, other),
    }
}

fn deletion_details(action: &pb::ContainerGcPlacementAction) -> Html {
    let version = action
        .expected_provider_version
        .as_deref()
        .filter(|version| !version.is_empty())
        .unwrap_or("Not recorded");
    html! {
        details.technical {
            summary { "Exact file" }
            (ui::facts(&[
                ("Path", html! { code { (action.object_key) } }),
                ("ETag", html! { code { (action.expected_strong_etag) } }),
                ("Object version", html! { code { (version) } }),
                ("Storage settings revision", html! { (action.binding_write_revision) }),
                ("Credential generation", html! { (action.delete_credential_generation) }),
                ("Confirmed deleted", ui::time(action.confirmed_at)),
            ]))
        }
    }
}

/// Previews a cleanup, and runs it once confirmed.
pub(super) struct StartCleanup;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for StartCleanup {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-cleanup",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let choices = vec![
            Choice::new("unused", "Unused images")
                .about("Deletes images that nothing uses and whose waiting period is over. This is the usual choice."),
            Choice::new("everything", "Every image, to delete the registry")
                .about("Deletes all images, including tagged and released ones. Choose this only as a step toward deleting the whole registry."),
        ];
        Ok(Form::new("Preview a cleanup", view_href(cx, "cleanup"))
            .intro("Next, you see exactly what would be deleted. Nothing happens until you confirm it.")
            .submit("Show preview")
            .field(
                Field::cards("scope", "What should it delete?", choices)
                    .value("unused")
                    .required(),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let everything = values.get("scope") == "everything";
        let registry = cx.registry_slug()?.to_string();
        let policy = settings::load_retention(cx).await?;
        let version = if policy.resource_version.is_empty() {
            "0".to_string()
        } else {
            policy.resource_version.clone()
        };
        let response = cx
            .svc
            .plan_run_container_gc(
                cx.auth(),
                pb::PlanRunContainerGcRequest {
                    registry: registry.clone(),
                    expected_resource_version: version,
                    idempotency_key: key.to_string(),
                    retire_registry: everything,
                },
            )
            .await?;
        let run = response.run.clone().unwrap_or_default();
        let preview = list_candidates(cx, &run.run_id, PREVIEWED, "").await?;

        let summary = if everything {
            "delete every container image in this registry."
        } else {
            "delete container images that nothing uses."
        };
        let mut review = Review::planned(
            pb::TopologyPlanResponse {
                plan: response.plan,
            },
            summary,
        )?
        .change(Change::remove(
            "Files",
            count(run.candidate_object_count, "file", "files"),
        ))
        .change(Change::remove(
            "Space you get back",
            size(run.reclaimable_byte_size),
        ))
        .illustration(html! {
            (balance(&run))
            @if !preview.candidates.is_empty() {
                (candidate_table(&preview.candidates))
                p { a href=(run_href(cx, &run.run_id)) { "See every file in this preview" } }
            }
            (obstacles(&response.blockers))
        })
        .consequence("Deleted images can't be restored. You'd have to push or publish them again.");
        // Obstacles are explained above, in words, with what to do.
        review.warnings.clear();

        review = if everything {
            review
                .consequence("Every tag stops working, including those of signed releases.")
                .confirm("Delete every image")
                .type_to_confirm(registry)
        } else {
            review
                .consequence(format!(
                    "Tagged images, signed releases, and running uploads are kept. So are images that lost their last tag less than {} ago.",
                    ui::duration(super::seconds(policy.untagged_grace_period_secs))
                ))
                .confirm("Delete unused images")
        };
        if !response.blockers.is_empty() {
            review = review.blocker("The Hub can't yet prove which files are safe to delete. See the list below for what to do.");
        } else if run.state != "planned" {
            review =
                review.blocker("This preview was already used or has expired. Start a new one.");
        } else if run.candidate_object_count == 0 && !everything {
            review = review.blocker("There's nothing to delete. Every stored image is still in use or in its waiting period.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .run_container_gc(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Cleanup started",
            run_href(cx, &confirmed.plan_id),
        ))
    }
}

/// Discards a preview that hasn't started.
pub(super) struct CancelCleanup;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CancelCleanup {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-cleanup-discard",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let run = load(cx, values.get("run"))
            .await?
            .run
            .ok_or(PageError::NotFound)?;
        Ok(Form::new("Discard this preview?", run_href(cx, &run.run_id))
            .intro("No images are deleted. A preview that's left open can hold up deleting the registry until it expires.")
            .submit("Discard preview")
            .field(Field::hidden("run", run.run_id))
            .field(Field::hidden("version", run.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let run = load(cx, values.get("run")).await?.run.unwrap_or_default();
        let review = Review::direct("discard this cleanup preview.").confirm("Discard preview");
        Ok(if run.state == "planned" {
            review
        } else {
            review
                .blocker("This cleanup has already started or finished, so it can't be discarded.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .cancel_container_gc_run(
                cx.auth(),
                pb::CancelContainerGcRunRequest {
                    registry: registry_slug(cx)?,
                    run_id: values.get("run").to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: confirmed.idempotency_key.clone(),
                },
            )
            .await?;
        Ok(Receipt::done("Preview discarded", view_href(cx, "cleanup")))
    }
}

/// Tries a failed deletion again.
pub(super) struct RetryDeletion;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RetryDeletion {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-cleanup-retry",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        if values.get("deletion").is_empty() {
            return Err(PageError::NotFound);
        }
        Ok(
            Form::new("Try this deletion again?", run_href(cx, values.get("run")))
                .intro(format!(
                    "The Hub deletes the file from {} as soon as it can. Fix what the error message says first, or it fails again.",
                    values.get("location")
                ))
                .submit("Try again")
                .field(Field::hidden("run", values.get("run")))
                .field(Field::hidden("deletion", values.get("deletion")))
                .field(Field::hidden("version", values.get("version")))
                .field(Field::hidden("location", values.get("location"))),
        )
    }

    async fn plan(&self, _cx: &Cx, _values: &Values, _key: &str) -> Result<Review, ActionError> {
        Ok(Review::direct("try this deletion again.").confirm("Try again"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .requeue_container_gc_placement_action(
                cx.auth(),
                pb::RequeueContainerGcPlacementActionRequest {
                    registry: registry_slug(cx)?,
                    run_id: values.get("run").to_string(),
                    action_id: values.get("deletion").to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: confirmed.idempotency_key.clone(),
                },
            )
            .await?;
        Ok(Receipt::done(
            "The Hub will try again",
            run_href(cx, values.get("run")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_obstacles_keep_the_reported_reason() {
        let blocker = pb::ContainerGcBlocker {
            kind: "something_new".into(),
            detail: "a new reason".into(),
            ..Default::default()
        };
        assert!(explain(&blocker).to_lowercase().contains("a new reason"));
    }

    #[test]
    fn repeated_obstacles_are_explained_once() {
        let blocker = |kind: &str| pb::ContainerGcBlocker {
            kind: kind.into(),
            detail: format!("report {kind}"),
            ..Default::default()
        };
        let page = obstacles(&[
            blocker("stale_provider_inventory"),
            blocker("missing_placement_inventory"),
        ])
        .into_string();
        assert_eq!(page.matches("Run an inventory").count(), 1);
        assert!(obstacles(&[]).into_string().is_empty());
    }

    #[test]
    fn stored_parts_are_named_by_role() {
        assert_eq!(
            part_name("application/vnd.oci.image.index.v1+json"),
            "Image for several machines"
        );
        assert_eq!(
            part_name("application/vnd.oci.image.layer.v1.tar+gzip"),
            "Image layer"
        );
        assert_eq!(part_name(""), "Image data");
    }
}
