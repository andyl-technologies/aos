//! Keep rules per registry: overview, editing, removal, and refresh.
//!
//! Saving a rule only records it. A refresh then works out which objects it
//! covers, and cleanup honours that result. Pages here therefore refresh right
//! after saving, and say so plainly when a rule isn't protecting anything yet.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::super::cache::shared::{FULL_PAGE, registries, removed_rules, started};
use super::rules::{
    self, DEFAULT_GRACE, Inventory, describe, describe_grace, from_values, recommended,
};
use super::{gc, pins};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, collect};
use crate::web::console::manage::form::{Errors, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Permission for every change on this page.
pub(super) const MANAGE: &str = "cache.retention.manage";

/// Most registries offered on the page for a new rule.
const OFFERED: usize = 200;

/// Renders keep rules and pins.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let subscriptions = subscriptions(cx).await?;
    let can_manage = cx.allows(MANAGE);

    let mut rows = Vec::with_capacity(subscriptions.len());
    for subscription in &subscriptions {
        rows.push(rule_row(cx, subscription, can_manage).await);
    }
    let stale = subscriptions
        .iter()
        .filter(|subscription| subscription.refresh_state != "fresh")
        .count();
    let refresh = html! {
        @if can_manage && !subscriptions.is_empty() {
            (ui::button_secondary("Refresh all", &cx.action_href("retention-refresh-all")))
        }
    };
    let none = ui::empty(
        "No keep rules yet",
        "Until a rule or pin covers it, any object here may be removed by a cleanup.",
        None,
    );

    let body = html! {
        @if stale > 0 {
            (ui::note(Tone::Warn, "Some rules aren't up to date", html! {
                p { "Cleanup still uses the last result of these rules, so newer releases may not be protected yet. Refresh them before cleaning up." }
            }))
        }
        (ui::section_with("Keep rules", "Each connected registry decides which releases stay in this cache.", refresh,
            ui::table("Keep rules", &["Registry", "Keeps", "Extra time", "Status", ""], &rows, none)))
        @if can_manage { (new_rule(cx, &subscriptions).await?) }
        (pins::section(cx).await?)
        (ui::note(Tone::Quiet, "Keeping isn't copying", html! {
            p { "A rule protects objects that are already stored here. It doesn't download missing ones. See "
                a href=(cx.page_href("integrations")) { "integrations" } " for what each registry still lacks." }
        }))
    };
    Ok(Page::new("What to keep", body)
        .lead("Cleanup removes whatever nothing here asks to keep. Choose what must stay."))
}

async fn rule_row(
    cx: &Cx,
    subscription: &pb::RetentionSubscription,
    can_manage: bool,
) -> Vec<Html> {
    let registry = subscription.registry_id.as_str();
    let desired = subscription.desired.clone().unwrap_or_default();
    let selector = desired.selector.unwrap_or_default();
    // The rule itself is what matters here; a summary is a bonus.
    let summary = Inventory::load(cx, registry)
        .await
        .map(|inventory| inventory.summary(&selector))
        .ok();
    let link = |key: &str| cx.action_href_with(key, &[("registry", registry)]);

    vec![
        html! { a href=(format!("/{registry}")) { (registry) } },
        html! {
            ul { @for part in describe(&selector) { li { (part) } } }
            @if let Some(summary) = summary { span.dim { "Now: " (summary) } }
        },
        html! { (describe_grace(desired.removal_grace_seconds)) },
        refresh_status(subscription),
        html! { @if can_manage {
            a href=(link("retention-rule")) { "Edit" } " · "
            a href=(link("retention-refresh")) { "Refresh" } " · "
            a href=(link("retention-remove")) { "Remove" }
        } },
    ]
}

/// Tells whether cleanup already honours a rule.
fn refresh_status(subscription: &pb::RetentionSubscription) -> Html {
    let never_worked_out = subscription.current_refresh_id.is_empty();
    match subscription.refresh_state.as_str() {
        "fresh" => ui::badge(Tone::Good, "Up to date"),
        "refreshing" => ui::badge(Tone::Busy, "Refreshing"),
        "failed" => ui::badge(Tone::Bad, "Refresh failed"),
        _ if never_worked_out => ui::badge(Tone::Warn, "Not protecting yet"),
        _ => ui::badge(Tone::Warn, "Needs a refresh"),
    }
}

/// Offers a rule for each registry that doesn't have one.
async fn new_rule(cx: &Cx, subscriptions: &[pb::RetentionSubscription]) -> Result<Html, PageError> {
    let has_rule = |slug: &str| {
        subscriptions
            .iter()
            .any(|subscription| subscription.registry_id == slug)
    };
    let rows: Vec<Vec<Html>> = registries(cx)
        .await?
        .iter()
        .filter(|registry| !has_rule(&registry.slug))
        .take(OFFERED)
        .map(|registry| {
            let href = cx.action_href_with("retention-rule", &[("registry", &registry.slug)]);
            vec![
                html! { (registry.slug) },
                html! { (registry.name) },
                html! { a href=(href) { "Add a rule" } },
            ]
        })
        .collect();
    if rows.is_empty() {
        return Ok(html! {});
    }
    Ok(ui::section(
        "Add a keep rule",
        "Registries without a rule in this cache.",
        ui::filterable(
            "registries",
            rows.len(),
            ui::table(
                "Registries without a keep rule",
                &["Registry", "Name", ""],
                &rows,
                html! {},
            ),
        ),
    ))
}

/// Lists every keep rule of this cache.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn subscriptions(cx: &Cx) -> Result<Vec<pb::RetentionSubscription>, PageError> {
    let slug = cx.cache_slug()?;
    let mut rules = collect(|page_token| async move {
        let request = pb::ListRetentionSubscriptionsRequest {
            cache_id: slug.to_string(),
            page_size: FULL_PAGE,
            page_token,
        };
        let page = cx
            .svc
            .list_retention_subscriptions(cx.auth(), request)
            .await?;
        Ok::<_, RpcError>((page.subscriptions, page.next_page_token))
    })
    .await?;

    let removed = removed_rules(cx).await?;
    rules.retain(|rule| !removed.contains(&rule.subscription_id));
    Ok(rules)
}

/// Loads one registry's live rule, or `None` when it has none.
async fn find(cx: &Cx, registry: &str) -> Result<Option<pb::RetentionSubscription>, RpcError> {
    let Some(rule) = record(cx, registry).await? else {
        return Ok(None);
    };
    let removed = removed_rules(cx).await?;
    Ok((!removed.contains(&rule.subscription_id)).then_some(rule))
}

/// Loads one registry's rule even if it was removed.
///
/// Adding a rule again must name the version of the record it revives.
async fn record(cx: &Cx, registry: &str) -> Result<Option<pb::RetentionSubscription>, RpcError> {
    let request = pb::GetRetentionSubscriptionRequest {
        cache_id: slug(cx)?,
        registry_id: registry.to_string(),
    };
    match cx.svc.get_retention_subscription(cx.auth(), request).await {
        Ok(response) => Ok(response.subscription),
        // A missing registry is reported by the calls that follow.
        Err(error) if error.code() == "not_found" => Ok(None),
        Err(error) => Err(error),
    }
}

/// Loads the rule that a removal or refresh acts on.
async fn existing(cx: &Cx, values: &Values) -> Result<pb::RetentionSubscription, PageError> {
    find(cx, values.get("registry"))
        .await?
        .ok_or(PageError::NotFound)
}

fn slug(cx: &Cx) -> Result<String, RpcError> {
    cx.cache_slug()
        .map(str::to_string)
        .map_err(|_| RpcError::NotFound("cache".into()))
}

/// Plans a new or changed rule.
///
/// # Errors
///
/// Returns authorization, validation, or stale-version failures.
pub(in super::super) async fn plan_rule(
    cx: &Cx,
    registry: &str,
    desired: pb::RetentionSubscriptionSpec,
    current: Option<&pb::RetentionSubscription>,
    key: &str,
) -> Result<pb::TopologyPlanResponse, RpcError> {
    let expected_resource_version = match current {
        Some(current) => current.resource_version.clone(),
        None => record(cx, registry)
            .await?
            .map(|removed| removed.resource_version)
            .unwrap_or_default(),
    };
    let request = pb::PlanRetentionSubscriptionRequest {
        cache_id: slug(cx)?,
        registry_id: registry.to_string(),
        desired: Some(desired),
        expected_resource_version,
        idempotency_key: key.to_string(),
    };
    cx.svc
        .plan_set_retention_subscription(cx.auth(), request)
        .await
}

/// Works out which objects a rule covers now, so that cleanup honours it.
///
/// # Errors
///
/// Returns a failure that explains what the registry lacks.
pub(in super::super) async fn refresh(cx: &Cx, registry: &str, key: &str) -> Result<(), RpcError> {
    let subscription = find(cx, registry)
        .await?
        .ok_or_else(|| RpcError::NotFound("keep rule".into()))?;
    if subscription.refresh_state == "fresh" {
        return Ok(());
    }
    let plan = plan_refresh(cx, &subscription, key)
        .await?
        .plan
        .ok_or_else(|| RpcError::Unavailable("the Hub returned an incomplete plan".into()))?;
    let request = pb::ApplyTopologyPlanRequest {
        plan_id: plan.plan_id,
        confirmation_hash: plan.confirmation_hash,
        idempotency_key: key.to_string(),
    };
    let response = cx
        .svc
        .refresh_retention_subscription(cx.auth(), request)
        .await?;
    started(response, REFRESH_ADVICE).map(|_| ())
}

const REFRESH_ADVICE: &str = "The rule couldn't be worked out from the registry's releases. Check that the registry's catalog is up to date and that every release the rule names was published completely, then refresh again.";

async fn plan_refresh(
    cx: &Cx,
    subscription: &pb::RetentionSubscription,
    key: &str,
) -> Result<pb::TopologyPlanResponse, RpcError> {
    let request = pb::PlanRefreshRetentionSubscriptionRequest {
        cache_id: slug(cx)?,
        registry_id: subscription.registry_id.clone(),
        expected_resource_version: subscription.resource_version.clone(),
        idempotency_key: key.to_string(),
    };
    cx.svc
        .plan_refresh_retention_subscription(cx.auth(), request)
        .await
}

/// Starts a review whose cautions this page words itself.
fn review_of(response: pb::TopologyPlanResponse, summary: String) -> Result<Review, ActionError> {
    let mut review = Review::planned(response, summary)?;
    review.warnings.clear();
    Ok(review)
}

/// Adds or changes a registry's keep rule.
pub(super) struct EditRule;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditRule {
    fn meta(&self) -> Meta {
        Meta {
            key: "retention-rule",
            permission: MANAGE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let registry = values.get("registry");
        if registry.is_empty() {
            return Err(PageError::NotFound);
        }
        let current = find(cx, registry).await?;
        let inventory = Inventory::load(cx, registry).await?;
        let desired = current
            .as_ref()
            .and_then(|current| current.desired.clone())
            .unwrap_or_else(recommended);

        let title = if current.is_some() {
            "Edit keep rule"
        } else {
            "Add keep rule"
        };
        let mut form = Form::new(title, cx.page_href("retention"))
            .intro(format!(
                "Choose which releases of {registry} this cache must keep. An object stays if any part of the rule covers it. You'll see the effect before saving."
            ))
            .submit("Preview the effect");
        for (index, step) in rules::steps(&desired, &inventory).into_iter().enumerate() {
            form = form.step(if index == 0 {
                step.field(Field::hidden("registry", registry))
            } else {
                step
            });
        }
        Ok(form)
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(match from_values(values) {
            Ok(_) => Errors::new(),
            Err((field, message)) => Errors::from([(field.to_string(), message)]),
        })
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = values.get("registry");
        let desired =
            from_values(values).map_err(|(field, message)| ActionError::field(field, message))?;
        let current = find(cx, registry).await?;
        let before = current.as_ref().and_then(|current| current.desired.clone());
        if before.as_ref() == Some(&desired) {
            return Err(ActionError::field(
                "catalog",
                "The rule is the same as before. Change something to continue.",
            ));
        }

        let inventory = Inventory::load(cx, registry).await?;
        let response = plan_rule(cx, registry, desired.clone(), current.as_ref(), key).await?;
        let selector = desired.selector.clone().unwrap_or_default();
        let summary = format!("change what this cache keeps for {registry}.");
        let text = |spec: &pb::RetentionSubscriptionSpec| {
            describe(&spec.selector.clone().unwrap_or_default()).join("; ")
        };
        let review = review_of(response, summary)?
            .illustration(inventory.preview(&selector))
            .confirm("Save rule");

        let review = if let Some(before) = before {
            review
                .changes([
                    Change::update("Keeps", text(&before), text(&desired)),
                    Change::update(
                        "Extra time",
                        describe_grace(before.removal_grace_seconds),
                        describe_grace(desired.removal_grace_seconds),
                    ),
                ])
                .consequence(format!(
                    "Objects the old rule covered and the new one doesn't stay protected for: {}. After that, a cleanup may remove them.",
                    describe_grace(desired.removal_grace_seconds)
                ))
        } else {
            review
                .change(Change::add("Keeps", text(&desired)))
                .change(Change::add(
                    "Extra time",
                    describe_grace(desired.removal_grace_seconds),
                ))
        };
        let review = if desired.removal_grace_seconds < 3_600 {
            review.warning(format!(
                "With so little extra time, an object can be deleted while a machine is still downloading it. {} is a safer choice.",
                ui::duration(DEFAULT_GRACE)
            ))
        } else {
            review
        };
        Ok(review
            .consequence(
                "Saving also refreshes the rule, so it starts protecting objects right away.",
            )
            .consequence("Nothing is deleted now. Cleanup is a separate step with its own review."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .set_retention_subscription(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        let registry = values.get("registry");
        let key = format!("{}-refresh", confirmed.idempotency_key);
        let next = cx.page_href("retention");
        Ok(match refresh(cx, registry, &key).await {
            Ok(()) => Receipt::done("Keep rule saved and up to date", next),
            Err(error) => Receipt::done("Keep rule saved, but not active yet", next)
                .page(refresh_problem(&error))
                .link(
                    "Try refreshing again",
                    cx.action_href_with("retention-refresh", &[("registry", registry)]),
                ),
        })
    }
}

/// Explains a rule that was saved but couldn't be worked out.
pub(in super::super) fn refresh_problem(error: &RpcError) -> Html {
    let problem = Problem::from_rpc(error);
    ui::note(
        Tone::Warn,
        "The rule is saved, but it doesn't protect anything new yet",
        html! {
            p { (sentence(problem.detail.as_deref().unwrap_or(&problem.title))) }
            p { "Don't clean up this cache until a refresh succeeds." }
        },
    )
}

/// Removes a registry's keep rule.
pub(super) struct RemoveRule;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemoveRule {
    fn meta(&self) -> Meta {
        Meta {
            key: "retention-remove",
            permission: MANAGE,
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let subscription = existing(cx, values).await?;
        Ok(Form::new("Remove keep rule", cx.page_href("retention"))
            .field(Field::hidden("registry", subscription.registry_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let subscription = existing(cx, values).await?;
        let registry = subscription.registry_id.clone();
        let desired = subscription.desired.unwrap_or_default();
        let request = pb::PlanDeleteRetentionSubscriptionRequest {
            cache_id: slug(cx)?,
            registry_id: registry.clone(),
            expected_resource_version: subscription.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_delete_retention_subscription(cx.auth(), request)
            .await?;

        let grace = desired.removal_grace_seconds;
        let afterwards = if grace > 0 {
            format!(
                "Its objects stay protected for {} more. After that, a cleanup may remove them.",
                ui::duration(grace)
            )
        } else {
            "The next cleanup may remove its objects.".to_string()
        };
        Ok(
            review_of(response, format!("stop keeping releases of {registry}."))?
                .change(Change::remove(
                    "Keeps",
                    describe(&desired.selector.unwrap_or_default()).join("; "),
                ))
                .warning(format!(
                    "Clients of {registry} may have to build from source once these objects are gone."
                ))
                .consequence(afterwards)
                .consequence("Objects that a pin or another registry's rule covers aren't affected.")
                .confirm("Remove rule"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_retention_subscription(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done(
            "Keep rule removed",
            cx.page_href("retention"),
        ))
    }
}

/// Works out again which objects one rule covers.
pub(super) struct RefreshRule;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RefreshRule {
    fn meta(&self) -> Meta {
        Meta {
            key: "retention-refresh",
            permission: MANAGE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let subscription = existing(cx, values).await?;
        Ok(Form::new("Refresh keep rule", cx.page_href("retention"))
            .field(Field::hidden("registry", subscription.registry_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let subscription = existing(cx, values).await?;
        let selector = subscription
            .desired
            .clone()
            .and_then(|desired| desired.selector)
            .unwrap_or_default();
        let inventory = Inventory::load(cx, &subscription.registry_id).await?;
        let response = plan_refresh(cx, &subscription, key).await?;
        Ok(review_of(
            response,
            format!(
                "work out again which objects the rule for {} covers.",
                subscription.registry_id
            ),
        )?
        .illustration(inventory.preview(&selector))
        .consequence("New releases become protected. Objects the rule no longer covers keep their extra time first.")
        .consequence("Nothing is deleted.")
        .confirm("Refresh rule"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .refresh_retention_subscription(
                cx.auth(),
                confirm!(confirmed, ApplyTopologyPlanRequest),
            )
            .await?;
        started(response, REFRESH_ADVICE)?;
        Ok(Receipt::done(
            "Keep rule refreshed",
            cx.page_href("retention"),
        ))
    }
}

/// Refreshes every rule of the cache.
pub(super) struct RefreshAll;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RefreshAll {
    fn meta(&self) -> Meta {
        Meta {
            key: "retention-refresh-all",
            permission: MANAGE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(
            Form::new("Refresh all keep rules", cx.page_href("retention"))
                .field(Field::hidden("cache", cx.cache_slug()?)),
        )
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let (_, generation) = gc::state(cx).await?;
        let request = pb::PlanRefreshAllRetentionRequest {
            cache_id: slug(cx)?,
            expected_resource_version: generation.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_refresh_all_retention(cx.auth(), request)
            .await?;
        let names: Vec<_> = subscriptions(cx)
            .await?
            .into_iter()
            .map(|subscription| subscription.registry_id)
            .collect();
        Ok(review_of(
            response,
            "work out again what every keep rule covers.".to_string(),
        )?
        .illustration(html! {
            section.review-section { h2 { "Rules to refresh" } ul { @for name in &names { li { (name) } } } }
        })
        .consequence("Nothing is deleted. New releases become protected.")
        .confirm("Refresh all"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .refresh_all_retention(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        started(
            response,
            "At least one rule couldn't be worked out. The list shows which ones aren't up to date; refresh those one at a time to see why.",
        )?;
        Ok(Receipt::done(
            "All keep rules refreshed",
            cx.page_href("retention"),
        ))
    }
}
