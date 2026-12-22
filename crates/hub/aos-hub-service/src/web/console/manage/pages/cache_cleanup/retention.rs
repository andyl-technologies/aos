//! Retention rules per registry: overview, editing, removal, and refresh.
//!
//! Saving a rule records it, then refreshes it immediately so cleanup honours
//! the updated set of protected objects.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::super::cache::shared::{
    FULL_PAGE, registries, registry_choices, removed_rules, started,
};
use super::rules::{
    self, DEFAULT_GRACE, Inventory, describe, describe_grace, from_values, recommended,
};
use super::{gc, pins};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, collect};
use crate::web::console::manage::form::{Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Permission for every change on this page.
pub(super) const MANAGE: &str = "cache.retention.manage";

/// Renders retention rules and pins.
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
    let actions = html! {
        @if can_manage && !subscriptions.is_empty() {
            (ui::button_secondary("Refresh all", &cx.action_href("retention-refresh-all")))
            (ui::button("Add rule", &cx.action_href("retention-rule")))
        }
    };
    let none = ui::empty(
        "No retention rules",
        can_manage.then(|| ui::button("Add rule", &cx.action_href("retention-rule"))),
    );

    let body = html! {
        @if stale > 0 {
            (ui::note(Tone::Warn, "Stale retention rules", html! {
                p { "Cleanup uses the last refresh. Refresh rules before running cleanup." }
            }))
        }
        (ui::section_with("Retention rules", actions,
            ui::table("Retention rules", &["Registry", "Retains", "Grace period", "Status", ""], &rows, none)))
        (pins::section(cx).await?)
    };
    Ok(Page::new("Retention", body))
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
            @if let Some(summary) = summary { span.dim { (summary) } }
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

/// Reports whether cleanup currently honours a rule.
fn refresh_status(subscription: &pb::RetentionSubscription) -> Html {
    let never_worked_out = subscription.current_refresh_id.is_empty();
    match subscription.refresh_state.as_str() {
        "fresh" => ui::badge(Tone::Good, "Active"),
        "refreshing" => ui::badge(Tone::Busy, "Refreshing"),
        "failed" => ui::badge(Tone::Bad, "Failed"),
        _ if never_worked_out => ui::badge(Tone::Warn, "Pending refresh"),
        _ => ui::badge(Tone::Warn, "Stale"),
    }
}

/// Lists every retention rule of this cache.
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

/// Refreshes which objects a rule protects so cleanup honours it.
///
/// # Errors
///
/// Returns a failure that explains what the registry lacks.
pub(in super::super) async fn refresh(cx: &Cx, registry: &str, key: &str) -> Result<(), RpcError> {
    let subscription = find(cx, registry)
        .await?
        .ok_or_else(|| RpcError::NotFound("retention rule".into()))?;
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

const REFRESH_ADVICE: &str =
    "Refresh failed. Verify the registry catalog and release publications, then retry.";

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

/// Adds or changes a registry's retention rule.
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
            let existing_rules = subscriptions(cx).await?;
            let available: Vec<_> = registries(cx)
                .await?
                .into_iter()
                .filter(|candidate| {
                    !existing_rules
                        .iter()
                        .any(|rule| rule.registry_id == candidate.slug)
                })
                .collect();
            if available.is_empty() {
                return Ok(Form::new("Add retention rule", cx.page_href("retention"))
                    .submit("Check again")
                    .step(
                        Step::new("")
                            .aside(ui::note(
                                Tone::Quiet,
                                "No eligible registries",
                                html! { p { "Every accessible registry already has a retention rule." } },
                            ))
                            .field(Field::hidden("blocked", "none")),
                    ));
            }
            let choices = registry_choices(&available, cx.org_slug().unwrap_or_default());
            let desired = recommended();
            let inventory = Inventory::default();
            let mut form = Form::new("Add retention rule", cx.page_href("retention"))
                .submit("Review rule")
                .field(Field::select("registry", "Registry", choices).required());
            for field in rules::fields(&desired, &inventory) {
                form = form.field(field);
            }
            return Ok(form);
        }

        let current = find(cx, registry).await?;
        let inventory = Inventory::load(cx, registry).await?;
        let desired = current
            .as_ref()
            .and_then(|current| current.desired.clone())
            .unwrap_or_else(recommended);

        let title = if current.is_some() {
            "Edit retention rule"
        } else {
            "Add retention rule"
        };
        let mut form = Form::new(title, cx.page_href("retention"))
            .submit("Review rule")
            .field(Field::hidden("registry", registry));
        for field in rules::fields(&desired, &inventory) {
            form = form.field(field);
        }
        Ok(form)
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        if values.get("blocked") == "none" {
            return Ok(Errors::new());
        }
        Ok(match from_values(values) {
            Ok(_) => Errors::new(),
            Err((field, message)) => Errors::from([(field.to_string(), message)]),
        })
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = values.get("registry");
        if registry.is_empty() {
            return Ok(Review::direct("add a retention rule.")
                .blocker("No eligible registries without a retention rule."));
        }
        let desired =
            from_values(values).map_err(|(field, message)| ActionError::field(field, message))?;
        let current = find(cx, registry).await?;
        let before = current.as_ref().and_then(|current| current.desired.clone());
        if before.as_ref() == Some(&desired) {
            return Err(ActionError::field("catalog", "No changes to save."));
        }

        let inventory = Inventory::load(cx, registry).await?;
        let response = plan_rule(cx, registry, desired.clone(), current.as_ref(), key).await?;
        let selector = desired.selector.clone().unwrap_or_default();
        let summary = if before.is_some() {
            format!("update retention rule for {registry}.")
        } else {
            format!("add retention rule for {registry}.")
        };
        let text = |spec: &pb::RetentionSubscriptionSpec| {
            describe(&spec.selector.clone().unwrap_or_default()).join("; ")
        };
        let review = review_of(response, summary)?
            .illustration(inventory.preview(&selector))
            .confirm("Save rule");

        let review = if let Some(before) = before {
            review
                .changes([
                    Change::update("Retains", text(&before), text(&desired)),
                    Change::update(
                        "Grace period",
                        describe_grace(before.removal_grace_seconds),
                        describe_grace(desired.removal_grace_seconds),
                    ),
                ])
                .consequence(format!(
                    "Unmatched objects remain protected for {}.",
                    describe_grace(desired.removal_grace_seconds)
                ))
        } else {
            review
                .change(Change::add("Retains", text(&desired)))
                .change(Change::add(
                    "Grace period",
                    describe_grace(desired.removal_grace_seconds),
                ))
        };
        let review = if desired.removal_grace_seconds < 3_600 {
            review.warning(format!(
                "Grace period under 1 hour risks deleting in-flight downloads. {} recommended.",
                ui::duration(DEFAULT_GRACE)
            ))
        } else {
            review
        };
        Ok(review.consequence("Refreshes rule immediately on save."))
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
            Ok(()) => Receipt::done("Retention rule saved", next),
            Err(error) => Receipt::done("Rule saved; refresh failed", next)
                .page(refresh_problem(&error))
                .link(
                    "Retry refresh",
                    cx.action_href_with("retention-refresh", &[("registry", registry)]),
                ),
        })
    }
}

/// Reports a rule that was saved but failed to refresh.
pub(in super::super) fn refresh_problem(error: &RpcError) -> Html {
    let problem = Problem::from_rpc(error);
    ui::note(
        Tone::Warn,
        "Rule saved; refresh failed",
        html! {
            p { (sentence(problem.detail.as_deref().unwrap_or(&problem.title))) }
            p { "Do not run cleanup until refresh succeeds." }
        },
    )
}

/// Removes a registry's retention rule.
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
        Ok(
            Form::new("Remove retention rule", cx.page_href("retention"))
                .field(Field::hidden("registry", subscription.registry_id)),
        )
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
                "Objects remain protected for {}, then become eligible for cleanup.",
                ui::duration(grace)
            )
        } else {
            "Objects become eligible on next cleanup.".to_string()
        };
        Ok(
            review_of(response, format!("remove retention rule for {registry}."))?
                .change(Change::remove(
                    "Retains",
                    describe(&desired.selector.unwrap_or_default()).join("; "),
                ))
                .warning(format!(
                    "Clients of {registry} may fall back to source builds after objects are deleted."
                ))
                .consequence(afterwards)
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
            "Retention rule removed",
            cx.page_href("retention"),
        ))
    }
}

/// Refreshes which objects one rule protects.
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
        Ok(
            Form::new("Refresh retention rule", cx.page_href("retention"))
                .field(Field::hidden("registry", subscription.registry_id)),
        )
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
            format!("refresh retention rule for {}.", subscription.registry_id),
        )?
        .illustration(inventory.preview(&selector))
        .consequence("Protects new releases; unmatched objects enter grace period.")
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
            "Retention rule refreshed",
            cx.page_href("retention"),
        ))
    }
}

/// Refreshes every retention rule of the cache.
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
            Form::new("Refresh retention rules", cx.page_href("retention"))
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
        Ok(review_of(response, "refresh all retention rules.".to_string())?
            .illustration(html! {
                section.review-section { h2 { "Rules" } ul { @for name in &names { li { (name) } } } }
            })
            .consequence("Protects new releases; unmatched objects enter grace period.")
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
            "One or more rules failed to refresh. Refresh stale rules individually for details.",
        )?;
        Ok(Receipt::done(
            "Retention rules refreshed",
            cx.page_href("retention"),
        ))
    }
}
