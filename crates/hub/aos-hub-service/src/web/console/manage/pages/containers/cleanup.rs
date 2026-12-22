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
    ("planned", "Preview"),
    ("applying", "Running"),
    ("complete", "Completed"),
    ("failed", "Failed"),
];

/// Shows cleanups, stray files, and the freeze used before deletion.
pub(super) async fn overview(cx: &Cx) -> Result<Html, PageError> {
    let configure = cx.allows("registry.configure");
    if !cx.svc.container_rollout.garbage_collection {
        return Ok(unavailable("Container cleanup"));
    }
    let runs = runs(cx).await?;
    Ok(html! {
        (ui::section_with("Cleanup", html! {
            @if configure { (ui::button("Preview cleanup", &cx.action_href("container-cleanup"))) }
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
                    a href=(run_href(cx, &run.run_id)) { (ui::time(run.created_at)) }
                    @if run.retire_registry { small { "Retire all" } }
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
        &["Run", "Status", "Candidates", "Deleted", "Finished"],
        &rows,
        ui::empty("No cleanups", None),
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
        "planned" if run.blockers.is_empty() => (Tone::Quiet, "Preview"),
        "planned" => (Tone::Warn, "Blocked"),
        "applying" => (Tone::Busy, "Running"),
        "complete" => (Tone::Good, "Completed"),
        // The service uses one state for discarded and expired previews.
        "aborted" => (Tone::Quiet, "Discarded"),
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
        "Storage split",
        &[
            (Share::Keep, "Retained", kept, size(kept)),
            (
                Share::Delete,
                "Reclaimable",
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
            "Signed release projection pending. Wait and preview again.".into()
        }
        "oci_route_enabled" => {
            "Container access or OCI route active. Disable both, then preview again.".into()
        }
        "missing_placement_inventory"
        | "incomplete_placement_inventory"
        | "stale_provider_inventory"
        | "provider_inventory_incarnation_missing" => {
            "Storage inventory missing or stale. Run an inventory on Storage, then preview again."
                .into()
        }
        "conditional_delete_unsupported" => {
            "Storage replica lacks conditional delete support. Verify binding capabilities.".into()
        }
        "pending_unreferenced_reconciliation" => {
            "Unreferenced file reconciliation pending. Preview again shortly.".into()
        }
        "stale_root_identity" | "missing_descriptor_target" | "incomplete_descriptor_graph" => {
            "Incomplete image descriptor graph. Re-push image or delete its tag.".into()
        }
        "provider_inventory_conflict" | "catalog_identity_conflict" => {
            "Storage object mismatch; external modification detected. Inspect Storage first.".into()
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
            (ui::note(Tone::Warn, "Cleanup blocked", html! {
                ul { @for reason in &reasons { li { (reason) } } }
                details.technical {
                    summary { "Raw blockers" }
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
            ("Scope", html! { @if run.retire_registry { "Retire all" } @else { "Unused only" } }),
            ("Stored", html! { (count(run.inventory_object_count, "file", "files")) ", " (size(run.inventory_byte_size)) }),
            ("Reachable", html! { (count(run.reachable_object_count, "file", "files")) }),
            ("Candidates", html! { (count(run.candidate_object_count, "file", "files")) ", " (size(run.reclaimable_byte_size)) }),
            ("Deleted", html! { (count(run.deleted_object_count, "file", "files")) ", " (size(run.deleted_byte_size)) }),
            ("Previewed", ui::time(run.created_at)),
            ("Started", ui::time(run.started_at)),
            ("Finished", ui::time(run.finished_at)),
        ]))
        @if !run.failure.is_empty() { (ui::note(Tone::Bad, "Cleanup failed", html! { p { (sentence(&run.failure)) } })) }
    };
    let body = html! {
        p { a href=(view_href(cx, "cleanup")) { "All cleanups" } }
        (ui::section("Progress", ui::live("cleanup-status", run.state == "applying", status)))
        (obstacles(&blockers))
        (ui::section("Candidates", candidates(cx, id).await?))
        (ui::section("Storage deletions", deletions(cx, id).await?))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Run ID", html! { code { (run.run_id) } }),
                ("Root set", ui::hash(&run.root_set_digest)),
                ("Inventory", ui::hash(&run.placement_inventory_digest)),
                ("Topology", ui::hash(&run.topology_digest)),
            ]))
        }
    };
    Ok(Page::new("Cleanup", body).action_if(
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
        "Candidates",
        &["Digest", "Repositories", "Size", "Status", "Eligible"],
        &rows,
        html! { p.dim { "No candidates." } },
    )
}

/// Names the role of a stored file from its media type.
fn part_name(media_type: &str) -> &'static str {
    if media_type.contains("index") || media_type.contains("manifest.list") {
        "Image index"
    } else if media_type.contains("manifest") {
        "Manifest"
    } else if media_type.contains("config") {
        "Config"
    } else if media_type.contains("layer") || media_type.contains("tar") {
        "Layer"
    } else {
        "Blob"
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
                        ])) { "Retry" }
                    }
                },
            ]
        })
        .collect();
    Ok(html! {
        nav.local-nav aria-label="Filter deletions" {
            @for (value, label) in [("", "All"), ("pending", "Pending"), ("confirmed_absent", "Deleted"), ("failed", "Failed")] {
                a href=(cx.here_with(&[("run", run), ("deletions", value)])) aria-current=[(value == state).then_some("page")] { (label) }
            }
        }
        (ui::table("Storage deletions", &["Digest", "Replica", "Status", "Attempts", "Actions"], &rows, html! { p.dim { "No deletions." } }))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

fn deletion_label(state: &str) -> (Tone, &str) {
    match state {
        "pending" => (Tone::Quiet, "Pending"),
        "claimed" => (Tone::Busy, "Running"),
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
        .unwrap_or("Unset");
    html! {
        details.technical {
            summary { "Details" }
            (ui::facts(&[
                ("Key", html! { code { (action.object_key) } }),
                ("ETag", html! { code { (action.expected_strong_etag) } }),
                ("Version", html! { code { (version) } }),
                ("Binding revision", html! { (action.binding_write_revision) }),
                ("Credential generation", html! { (action.delete_credential_generation) }),
                ("Confirmed", ui::time(action.confirmed_at)),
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
                .about("Deletes unreferenced images past grace period."),
            Choice::new("everything", "Retire all images")
                .about("Deletes all images, including tagged and released. Required before registry deletion."),
        ];
        Ok(Form::new("Preview cleanup", view_href(cx, "cleanup"))
            .submit("Preview")
            .field(
                Field::cards("scope", "Scope", choices)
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
            "delete all container images in this registry."
        } else {
            "delete unreferenced container images."
        };
        let mut review = Review::planned(
            pb::TopologyPlanResponse {
                plan: response.plan,
            },
            summary,
        )?
        .change(Change::remove(
            "Candidates",
            count(run.candidate_object_count, "file", "files"),
        ))
        .change(Change::remove(
            "Reclaimable",
            size(run.reclaimable_byte_size),
        ))
        .illustration(html! {
            (balance(&run))
            @if !preview.candidates.is_empty() {
                (candidate_table(&preview.candidates))
                p { a href=(run_href(cx, &run.run_id)) { "View all candidates" } }
            }
            (obstacles(&response.blockers))
        })
        .consequence("Irreversible. Deleted images must be re-pushed or republished.");
        // Obstacles are explained above, in words, with what to do.
        review.warnings.clear();

        review = if everything {
            review
                .consequence("Breaks all tags, including signed release tags.")
                .confirm("Delete all images")
                .type_to_confirm(registry)
        } else {
            review
                .consequence(format!(
                    "Retains tagged images, signed releases, active uploads, and untagged images under {}.",
                    ui::duration(super::seconds(policy.untagged_grace_period_secs))
                ))
                .confirm("Delete unused")
        };
        if !response.blockers.is_empty() {
            review = review.blocker("Cleanup blocked. Resolve items listed below first.");
        } else if run.state != "planned" {
            review = review.blocker("Preview already applied or expired. Start a new preview.");
        } else if run.candidate_object_count == 0 && !everything {
            review = review.blocker("No eligible candidates to delete.");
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
        Ok(Form::new("Discard preview", run_href(cx, &run.run_id))
            .submit("Discard preview")
            .field(Field::hidden("run", run.run_id))
            .field(Field::hidden("version", run.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let run = load(cx, values.get("run")).await?.run.unwrap_or_default();
        let review = Review::direct("discard cleanup preview.").confirm("Discard preview");
        Ok(if run.state == "planned" {
            review
        } else {
            review.blocker("Cleanup already started or finished.")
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
        Ok(Form::new("Retry deletion", run_href(cx, values.get("run")))
            .submit("Retry")
            .field(Field::hidden("run", values.get("run")))
            .field(Field::hidden("deletion", values.get("deletion")))
            .field(Field::hidden("version", values.get("version")))
            .field(Field::hidden("location", values.get("location"))))
    }

    async fn plan(&self, _cx: &Cx, _values: &Values, _key: &str) -> Result<Review, ActionError> {
        Ok(Review::direct("retry storage deletion.").confirm("Retry"))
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
            "Deletion queued",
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
            "Image index"
        );
        assert_eq!(
            part_name("application/vnd.oci.image.layer.v1.tar+gzip"),
            "Layer"
        );
        assert_eq!(part_name(""), "Blob");
    }
}
