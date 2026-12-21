//! Cleanup state, the mandatory preview, and the first-cleanup safeguard.
//!
//! ```text
//! preview ──► first cleanup ever? ── yes ──► allow deletion ──► preview again
//!                     │ no
//!                     └──► confirm exactly that list ──► deletions run in the background
//! ```
//!
//! The service issues each preview as an immutable plan. Confirming applies
//! that list and nothing else, so an object uploaded or pinned in between
//! invalidates the preview instead of being deleted by surprise.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::super::cache::shared::{bytes, count, find_object, object_link};
use super::{gc_jobs, gc_policy, rules};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Share};

/// Permission to preview a cleanup.
const PREVIEW: &str = "cache.gc.plan";
/// Permission to delete.
pub(super) const EXECUTE: &str = "cache.gc.execute";

/// Most deletions listed by name in a preview; totals are always complete.
const LISTED: usize = 100;

/// Renders cleanup state and history, or one cleanup's progress.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let run = cx.query.get("run");
    if !run.is_empty() {
        return gc_jobs::run_page(cx, run).await;
    }

    let cache = cx.cache().await?;
    let (policy, generation) = state(cx).await?;
    let protection = Protection::load(cx).await?;
    let history = history(cx).await?;
    let first = first_cleanup(&generation);

    let body = html! {
        (protection.warning(cx))
        (ui::section("Cleanup", "Deletes stored objects that nothing needs any more. You always see the exact list first.", html! {
            (ui::facts(&[
                ("Stored now", html! { (bytes(cache.used_bytes)) " in " (count(cache.object_count, "object")) }),
                ("Deletion", if first { ui::badge(Tone::Quiet, "Off until you approve the first preview") } else { ui::badge(Tone::Good, "Allowed after a preview") }),
                ("Unused objects wait", html! { (rules::describe_grace(policy.unreferenced_grace_seconds)) }),
            ]))
            @if first {
                p { "This cache has never been cleaned up. The first preview only shows what would go. After you approve it, a second preview lets you delete." }
            }
        }))
        (gc_policy::section(cx, &policy, &cache))
        (history)
        (ui::section("How an object is chosen", "", html! {
            ol {
                li { "Every object that a " a href=(cx.page_href("retention")) { "keep rule or pin" } " covers stays, with everything it needs." }
                li { "Everything else is marked unused when a preview first notices it, and starts waiting." }
                li { "Once an object has waited long enough, and no stored object still needs it, a preview lists it for deletion." }
                li { "Only the list you confirm is deleted. If anything relevant changes first, you're asked to preview again." }
            }
        }))
    };
    Ok(Page::new("Clean up", body)
        .lead("Free storage by removing builds that no release, pin, or other build needs.")
        .action_if(
            cx.allows(PREVIEW),
            ui::button("Preview a cleanup", &cx.action_href("gc-run")),
        ))
}

/// Loads the cleanup policy and the state every cleanup plan is tied to.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn state(
    cx: &Cx,
) -> Result<(pb::CacheGcPolicy, pb::CacheGcGeneration), PageError> {
    let request = pb::GetCacheGcPolicyRequest {
        cache_id: cx.cache_slug()?.to_string(),
    };
    let response = cx.svc.get_cache_gc_policy(cx.auth(), request).await?;
    response
        .policy
        .zip(response.generation)
        .ok_or(PageError::NotFound)
}

fn first_cleanup(generation: &pb::CacheGcGeneration) -> bool {
    generation.state == "first_sweep_required"
}

/// What currently shields objects from cleanup.
struct Protection {
    rules: Vec<String>,
    outdated: Vec<String>,
    pins: bool,
}

impl Protection {
    async fn load(cx: &Cx) -> Result<Self, PageError> {
        let subscriptions = super::retention::subscriptions(cx).await?;
        let names = |outdated: bool| {
            subscriptions
                .iter()
                .filter(|subscription| !outdated || subscription.refresh_state != "fresh")
                .map(|subscription| subscription.registry_id.clone())
                .collect::<Vec<_>>()
        };
        Ok(Self {
            rules: names(false),
            outdated: names(true),
            pins: super::pins::any(cx).await?,
        })
    }

    fn warning(&self, cx: &Cx) -> Html {
        html! {
            @if self.rules.is_empty() && !self.pins {
                (ui::note(Tone::Warn, "Nothing in this cache is protected", html! {
                    p { "There are no keep rules or pins, so a cleanup can remove everything. "
                        a href=(cx.page_href("retention")) { "Choose what to keep first" } "." }
                }))
            } @else if !self.outdated.is_empty() {
                (ui::note(Tone::Warn, "Some keep rules aren't up to date", html! {
                    p { "New releases of " (self.outdated.join(", ")) " may not be protected yet. "
                        a href=(cx.page_href("retention")) { "Refresh them first" } "." }
                }))
            }
        }
    }

    /// Lists why the objects that stay do so.
    fn explain(&self, cx: &Cx, policy: &pb::CacheGcPolicy) -> Html {
        html! {
            section.review-section {
                h2 { "What protects the rest" }
                ul {
                    @if self.rules.is_empty() {
                        li { "No keep rule. " a href=(cx.page_href("retention")) { "Add one" } " if a registry relies on this cache." }
                    } @else {
                        li { "Keep rules for " (self.rules.join(", ")) "." }
                    }
                    @if self.pins { li { "Objects someone pinned." } }
                    li { "Everything those objects need." }
                    @if policy.unreferenced_grace_seconds > 0 {
                        li { "Objects that became unused less than " (ui::duration(policy.unreferenced_grace_seconds)) " ago, and whatever they need." }
                    }
                }
            }
        }
    }
}

/// Explains an empty preview, which often only means that a wait isn't over.
fn nothing_to_delete(wait: i64) -> String {
    if wait <= 0 {
        return "There's nothing to delete. Something still needs every object stored here.".into();
    }
    format!(
        "There's nothing to delete. An object must be unused for {} before a cleanup may remove it, counted from the first preview that noticed it.",
        ui::duration(wait)
    )
}

async fn history(cx: &Cx) -> Result<Html, PageError> {
    let page = cx.query.get("page");
    let request = pb::ListCacheGcRunsRequest {
        cache_id: cx.cache_slug()?.to_string(),
        page_size: PAGE_SIZE,
        page_token: page.to_string(),
    };
    let found = cx.svc.list_cache_gc_runs(cx.auth(), request).await?;
    let rows: Vec<Vec<Html>> = found
        .runs
        .iter()
        .map(|run| {
            vec![
                html! { a href=(cx.here_with(&[("run", &run.operation_id)])) { (ui::time(run.created_at)) } },
                ui::status(&run.state),
                html! { (count(run.tombstoned_objects, "object")) },
                html! { (bytes(run.logical_bytes_reclaimed)) },
                html! { @if run.error.is_empty() { span.dim { "None" } } @else { "Open to see" } },
            ]
        })
        .collect();
    let active = found.runs.iter().any(gc_jobs::is_active);
    let empty = ui::empty(
        "No cleanups yet",
        "Finished and running cleanups appear here.",
        None,
    );
    let first = (!page.is_empty()).then(|| cx.here_with(&[]));
    let next = (!found.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &found.next_page_token)]));

    Ok(ui::live(
        "gc-history",
        active,
        ui::section(
            "Cleanups",
            "",
            html! {
                (ui::table("Cleanups", &["Started", "Status", "Removed", "Size", "Problems"], &rows, empty))
                (ui::pager(first.as_deref(), next.as_deref()))
            },
        ),
    ))
}

/// Previews a cleanup and, once allowed, runs it.
pub(super) struct CleanUp;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CleanUp {
    fn meta(&self) -> Meta {
        Meta {
            key: "gc-run",
            permission: PREVIEW,
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new("Clean up", cx.page_href("gc"))
            .intro("Works out what nothing needs any more. Previewing never deletes anything.")
            .submit("Preview")
            .field(Field::hidden("cache", cx.cache_slug()?)))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let (policy, generation) = state(cx).await?;
        let protection = Protection::load(cx).await?;
        let first = first_cleanup(&generation);
        let request = pb::PlanRunCacheGcRequest {
            cache_id: cx.cache_slug()?.to_string(),
            expected_resource_version: generation.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = match cx.svc.plan_run_cache_gc(cx.auth(), request).await {
            Ok(response) => response,
            Err(error) if error.code() == "failed_precondition" => {
                return Ok(cannot_preview(cx, error.message()));
            }
            Err(error) => return Err(error.into()),
        };

        let mut review = Review::planned(response, String::new())?;
        // Failures in the plan mean the list may be wrong, so they block it.
        review.blockers = std::mem::take(&mut review.warnings);
        let plan_id = review.plan.plan_id.clone();
        let preview = Preview::load(cx, &plan_id).await?;
        review.blockers.extend(preview.blocking_reasons());
        review.summary = preview.summary();

        let details = preview.render(cx).await?;
        let review = review.illustration(html! {
            (protection.warning(cx))
            (details)
            (protection.explain(cx, &policy))
            @if first { (approval(cx, &plan_id)) }
        });
        if first {
            return Ok(review.blocker(
                "This cache has never been cleaned up, so deletion is still off. Check the list below, then allow deletion.",
            ));
        }
        if preview.is_empty() {
            return Ok(review.blocker(nothing_to_delete(policy.unreferenced_grace_seconds)));
        }
        if !cx.allows(EXECUTE) {
            return Ok(review.blocker(
                "You can preview cleanups but not run them. Ask an administrator of this cache to run this one.",
            ));
        }
        Ok(review
            .consequence("Machines that still want these builds will compile them from source, or download them elsewhere.")
            .consequence("Deleted objects can't be restored. You can upload the same build again.")
            .consequence("Deletion runs in the background, and you can follow it. Storage providers may take a while to show the freed space.")
            .consequence("If someone uploads, pins, or releases something before you confirm, nothing is deleted and you'll be asked to preview again.")
            .confirm("Delete these objects"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .run_cache_gc(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        let page = cx.page_href("gc");
        let next = response.operation.map_or_else(
            || page.clone(),
            |operation| {
                crate::web::console::manage::cx::with_query(
                    &page,
                    &[("run", &operation.operation_id)],
                )
            },
        );
        Ok(Receipt::done("Cleanup started", next))
    }
}

/// Links a first preview to the change that turns deletion on.
fn approval(cx: &Cx, plan_id: &str) -> Html {
    html! {
        section.review-section {
            h2 { "Does this list look right?" }
            @if cx.allows(EXECUTE) {
                p { "If it does, allow deletion. You'll then preview once more before anything is removed. If something here should stay, add a keep rule or pin instead." }
                p { (ui::button("Allow deletion", &cx.action_href_with("gc-allow", &[("plan", plan_id)]))) " "
                    (ui::button_secondary("Change what to keep", &cx.page_href("retention"))) }
            } @else {
                p { "Ask someone who may run cleanups to check it and allow deletion." }
            }
        }
    }
}

/// Explains why no list could be made.
fn cannot_preview(cx: &Cx, message: &str) -> Review {
    let obstacle = Obstacle::from_message(message);
    Review::direct("preview a cleanup.")
        .blocker(obstacle.advice)
        .illustration(html! {
            p { "Nothing was deleted." }
            p { (ui::button_secondary(obstacle.link, &cx.page_href(obstacle.page))) }
            // Database failures quote whole statements after the first line.
            details.technical { summary { "Technical details" } p { (message.lines().next().unwrap_or_default()) } }
        })
}

/// A condition that must hold before a cleanup can be worked out safely.
#[derive(Debug, Eq, PartialEq)]
struct Obstacle {
    advice: &'static str,
    link: &'static str,
    page: &'static str,
}

impl Obstacle {
    /// Recognizes the service's planning failures.
    ///
    /// They arrive only as text, so anything unknown keeps a general answer.
    /// The page always shows the original message as well.
    fn from_message(message: &str) -> Self {
        let has = |text: &str| message.contains(text);
        if has("absent from the active cache inventory") {
            Self {
                advice: "Something you asked to keep isn't stored here. Cleanup stops, because it can't tell what that object needs. Upload it, or remove the pin or rule that names it.",
                link: "Review what to keep",
                page: "retention",
            }
        } else if has("deletion capability") {
            Self {
                advice: "A storage location hasn't proven that it can delete safely. Its credentials must be able to delete a file only when it's still the version the Hub checked.",
                link: "Check storage",
                page: "placements",
            }
        } else if has("strong ETag") || has("provider upload version") || has("inventory") {
            Self {
                advice: "The Hub's record of what's in storage is incomplete. Scan the storage location again, then preview.",
                link: "Open storage",
                page: "placements",
            }
        } else if has("cache_gc_plan_build_assertions") {
            Self {
                advice: "This cache is over its size target, and deleting every object that may go wouldn't be enough. Raise the target, shorten the waiting time, or keep less.",
                link: "Review cleanup settings",
                page: "gc",
            }
        } else if has("stale") || has("epoch") {
            Self {
                advice: "Something in this cache changed while the preview was being made. Preview again.",
                link: "Back to cleanup",
                page: "gc",
            }
        } else {
            Self {
                advice: "The Hub couldn't work out a safe list, so it made none. The technical details below say why.",
                link: "Back to cleanup",
                page: "gc",
            }
        }
    }
}

/// The exact list one cleanup would delete.
struct Preview {
    plan: pb::CacheGcPlan,
    stored_bytes: u64,
    stored_objects: u64,
}

impl Preview {
    async fn load(cx: &Cx, plan_id: &str) -> Result<Self, PageError> {
        let cache = cx.cache().await?;
        let request = pb::GetCacheGcPlanRequest {
            cache_id: cache.slug,
            plan_id: plan_id.to_string(),
        };
        let plan = cx
            .svc
            .get_cache_gc_plan(cx.auth(), request)
            .await?
            .plan
            .ok_or(PageError::NotFound)?;
        Ok(Self {
            plan,
            stored_bytes: cache.used_bytes,
            stored_objects: cache.object_count,
        })
    }

    fn is_empty(&self) -> bool {
        self.plan.candidates.is_empty()
    }

    fn deleted_bytes(&self) -> u64 {
        self.plan.candidates.iter().fold(0, |total, candidate| {
            total.saturating_add(candidate.logical_bytes)
        })
    }

    fn summary(&self) -> String {
        if self.is_empty() {
            return "clean up this cache, but nothing can go yet.".to_string();
        }
        format!(
            "delete {} and free about {}.",
            count(self.plan.candidates.len() as u64, "object"),
            bytes(self.deleted_bytes())
        )
    }

    fn blocking_reasons(&self) -> Vec<String> {
        let candidates = self
            .plan
            .candidates
            .iter()
            .flat_map(|candidate| &candidate.blocking_reasons);
        let mut reasons: Vec<_> = self
            .plan
            .coverage_failures
            .iter()
            .chain(candidates)
            .cloned()
            .collect();
        reasons.sort();
        reasons.dedup();
        reasons
    }

    async fn render(&self, cx: &Cx) -> Result<Html, PageError> {
        let deleted = self.deleted_bytes();
        let kept = self.stored_bytes.saturating_sub(deleted);
        let mut rows = Vec::new();
        for candidate in self.plan.candidates.iter().take(LISTED) {
            let object = find_object(cx, &candidate.store_hash).await?;
            let name = object.map(|object| object.store_name).unwrap_or_default();
            rows.push(vec![
                object_link(cx, &candidate.store_hash, &name),
                html! { (bytes(candidate.logical_bytes)) },
            ]);
        }
        let hidden = self.plan.candidates.len().saturating_sub(LISTED);
        let deleted_objects = self.plan.candidates.len() as u64;

        Ok(html! {
            section.review-section {
                h2 { "Before and after" }
                (viz::proportion("Storage", &[
                    (Share::Keep, "Stays", kept, format!("{} in {}", bytes(kept), count(self.stored_objects.saturating_sub(deleted_objects), "object"))),
                    (Share::Delete, "Goes", deleted, format!("{} in {}", bytes(deleted), count(deleted_objects, "object"))),
                ]))
                @if !self.plan.placement_actions.is_empty() {
                    p.dim { (count(self.plan.placement_actions.len() as u64, "file")) " across every storage location." }
                }
            }
            @if !self.is_empty() {
                section.review-section {
                    h2 { "What goes" }
                    (ui::filterable("objects", rows.len(), ui::table("Objects to delete", &["Object", "Size"], &rows, html! {})))
                    @if hidden > 0 { p.dim { "And " (count(hidden as u64, "more object")) ". The totals above include them." } }
                }
            }
        })
    }
}

/// Turns deletion on after the first preview was checked.
pub(super) struct AllowDeletion;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AllowDeletion {
    fn meta(&self) -> Meta {
        Meta {
            key: "gc-allow",
            permission: EXECUTE,
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let plan = values.get("plan");
        if plan.is_empty() {
            return Err(PageError::NotFound);
        }
        Ok(Form::new("Allow deletion", cx.page_href("gc")).field(Field::hidden("plan", plan)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (_, generation) = state(cx).await?;
        let preview = Preview::load(cx, values.get("plan")).await?;
        let summary = "allow cleanups to delete objects from this cache.";
        if !first_cleanup(&generation) {
            return Ok(Review::direct(summary)
                .blocker("Deletion is already allowed. Preview a cleanup to continue."));
        }

        let request = pb::PlanAcknowledgeCacheGcFirstSweepRequest {
            cache_id: cx.cache_slug()?.to_string(),
            gc_plan_id: values.get("plan").to_string(),
            expected_resource_version: generation.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_acknowledge_cache_gc_first_sweep(cx.auth(), request)
            .await?;
        let mut review = Review::planned(response, summary)?;
        review.warnings.clear();
        Ok(review
            .illustration(preview.render(cx).await?)
            .consequence("Nothing is deleted now. You'll preview once more, and confirm that list.")
            .consequence("From then on, each cleanup still needs its own preview and confirmation.")
            .consequence(
                "This can't be turned off again. To protect objects, use keep rules and pins.",
            )
            .confirm("Allow deletion"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .acknowledge_cache_gc_first_sweep(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(
            Receipt::done("Deletion is allowed", cx.page_href("gc"))
                .page(html! { p { "Nothing has been deleted. Preview again to get a list you can confirm." } })
                .link("Preview a cleanup", cx.action_href("gc-run")),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preview(sizes: &[u64]) -> Preview {
        Preview {
            plan: pb::CacheGcPlan {
                candidates: sizes
                    .iter()
                    .map(|size| pb::CacheGcCandidate {
                        logical_bytes: *size,
                        blocking_reasons: vec!["busy".into()],
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            },
            stored_bytes: 4_096,
            stored_objects: 4,
        }
    }

    #[test]
    fn a_preview_states_what_goes() {
        assert_eq!(
            preview(&[1_024, 1_024]).summary(),
            "delete 2 objects and free about 2 KiB."
        );
        assert!(preview(&[]).summary().contains("nothing can go"));
    }

    #[test]
    fn repeated_blocking_reasons_are_said_once() {
        assert_eq!(preview(&[1, 2]).blocking_reasons(), ["busy"]);
    }

    #[test]
    fn planning_failures_lead_to_where_they_are_fixed() {
        let page = |message: &str| Obstacle::from_message(message).page;
        assert_eq!(
            page(
                "cache GC closure is incomplete: retained root 'x' is absent from the active cache inventory"
            ),
            "retention"
        );
        assert_eq!(
            page("placement 4 lacks a validated identity-checked deletion capability"),
            "placements"
        );
        assert_eq!(page("something new"), "gc");
    }
}
