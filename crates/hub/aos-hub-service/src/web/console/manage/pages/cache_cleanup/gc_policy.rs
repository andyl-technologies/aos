//! Cleanup grace period, targets, and deletion execution settings.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::cache::shared::{bytes, count, usage};
use super::gc::state;
use super::retention::MANAGE;
use super::rules::describe_grace;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Shortest grace period that raises no caution.
const SAFE_WAIT: i64 = 86_400;

/// Static limitation notice for manual-only cleanup execution.
const MANUAL_ONLY_NOTE: &str = "Scheduled runs are not active yet; run cleanup manually here.";

/// Renders the merged cleanup status and policy summary.
pub(super) fn summary(
    cx: &Cx,
    policy: &pb::CacheGcPolicy,
    cache: &pb::BinaryCache,
    first: bool,
) -> Html {
    let edit = html! {
        @if cx.allows(MANAGE) { (ui::button_secondary("Edit settings", &cx.action_href("gc-policy"))) }
    };
    let size = policy.soft_max_bytes.map_or_else(
        || "None".to_string(),
        |limit| {
            usage(
                &bytes(cache.used_bytes),
                &bytes(limit),
                cache.used_bytes,
                limit,
            )
        },
    );
    let objects = policy.soft_max_objects.map_or_else(
        || "None".to_string(),
        |limit| {
            usage(
                &cache.object_count.to_string(),
                &count(limit, "object"),
                cache.object_count,
                limit,
            )
        },
    );
    let deletion = if first {
        ui::badge(Tone::Warn, "Dry-run only")
    } else {
        ui::badge(Tone::Good, "Enabled")
    };
    ui::section_with(
        "Cleanup",
        edit,
        html! {
            (ui::facts(&[
                ("Stored", html! { (bytes(cache.used_bytes)) " (" (count(cache.object_count, "object")) ")" }),
                ("Deletion", deletion),
                ("Grace period", html! { (describe_grace(policy.unreferenced_grace_seconds)) }),
                ("Size target", html! { (size) }),
                ("Object target", html! { (objects) }),
                ("Schedule", ui::badge(Tone::Quiet, "Manual only")),
            ]))
            @if first {
                (ui::note(Tone::Quiet, "First run safeguard", html! {
                    p { "First run is dry-run only; approve it to enable deletion on the next preview." }
                }))
            }
            p.dim { (MANUAL_ONLY_NOTE) }
            details.technical {
                summary { "Deletion execution" }
                (ui::facts(&[
                    ("Concurrency", html! { (policy.deletion_concurrency) }),
                    ("Max retries", html! { (policy.retry_max_attempts) }),
                    ("Retry backoff", html! { (ui::duration(policy.retry_initial_seconds)) " to " (ui::duration(policy.retry_max_seconds)) }),
                    ("Deletion records", html! { (describe_grace(policy.tombstone_retention_seconds)) }),
                ]))
            }
        },
    )
}

/// Changes cleanup settings.
pub(super) struct EditPolicy;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditPolicy {
    fn meta(&self) -> Meta {
        Meta {
            key: "gc-policy",
            permission: MANAGE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let (policy, _) = state(cx).await?;
        let limit = |limit: Option<u64>| {
            limit
                .and_then(|limit| i64::try_from(limit).ok())
                .unwrap_or_default()
        };

        Ok(Form::new("Cleanup settings", cx.page_href("gc")).step(
            Step::new("")
                .aside(ui::note(
                    Tone::Quiet,
                    "Schedule: Manual only",
                    html! { p { (MANUAL_ONLY_NOTE) } },
                ))
                .field(or_zero(
                    Field::duration("wait", "Grace period")
                        .hint("Wait time after an object becomes unreferenced. 0 = immediate.")
                        .help("Protects recently uploaded builds before a release references them.")
                        .required(),
                    policy.unreferenced_grace_seconds,
                ))
                .field(
                    Field::size("max_bytes", "Size target")
                        .base_units(limit(policy.soft_max_bytes))
                        .hint("Soft limit; warns on overview when exceeded.")
                        .help("When exceeded, cleanup only runs if deletion brings usage below target."),
                )
                .field(
                    Field::text("max_objects", "Object target")
                        .value(
                            policy
                                .soft_max_objects
                                .map(|limit| limit.to_string())
                                .unwrap_or_default(),
                        )
                        .rule(Rule::Range(0, i64::MAX)),
                )
                .field(
                    Field::text("concurrency", "Concurrency")
                        .hint("Parallel deletions. Lower if storage rate-limits.")
                        .value(policy.deletion_concurrency.to_string())
                        .rule(Rule::Range(1, 1_000))
                        .required(),
                )
                .field(
                    Field::text("attempts", "Max retries")
                        .hint("Failed deletions pause for manual action after this limit.")
                        .value(policy.retry_max_attempts.to_string())
                        .rule(Rule::Range(1, 1_000))
                        .required(),
                )
                .field(
                    Field::duration("retry_first", "Initial backoff")
                        .base_units(policy.retry_initial_seconds)
                        .required(),
                )
                .field(
                    Field::duration("retry_longest", "Max backoff")
                        .hint("Upper bound for exponential retry delay.")
                        .base_units(policy.retry_max_seconds)
                        .required(),
                )
                .field(or_zero(
                    Field::duration("records", "Deletion records")
                        .hint("Tombstone retention duration. 0 = none.")
                        .required(),
                    policy.tombstone_retention_seconds,
                )),
        ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let first = values.quantity("retry_first");
        let longest = values.quantity("retry_longest");
        if first == Some(0) {
            errors.insert("retry_first".into(), "Enter at least 1 second.".into());
        }
        if first
            .zip(longest)
            .is_some_and(|(first, longest)| longest < first)
        {
            errors.insert(
                "retry_longest".into(),
                "Must be at least the initial backoff.".into(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (current, _) = state(cx).await?;
        let desired = from_values(values, &current)?;
        let changes = differences(&current, &desired);
        if changes.iter().all(Option::is_none) {
            return Err(ActionError::field("wait", "No changes to save."));
        }

        let request = pb::PlanSetCacheGcPolicyRequest {
            cache_id: cx.cache_slug()?.to_string(),
            expected_resource_version: current.resource_version.clone(),
            idempotency_key: key.to_string(),
            update_mask: [
                "unreferenced_grace_seconds",
                "soft_max_bytes",
                "soft_max_objects",
                "deletion_concurrency",
                "retry_initial_seconds",
                "retry_max_seconds",
                "retry_max_attempts",
                "tombstone_retention_seconds",
            ]
            .map(str::to_string)
            .to_vec(),
            desired: Some(desired.clone()),
        };
        let response = cx.svc.plan_set_cache_gc_policy(cx.auth(), request).await?;

        let mut review = Review::planned(response, "update cleanup settings.")?;
        review.warnings.clear();
        let mut review = review
            .changes(changes)
            .consequence("Applies to next preview; pending previews must be re-run.")
            .confirm("Save settings");
        if desired.unreferenced_grace_seconds < SAFE_WAIT
            && desired.unreferenced_grace_seconds < current.unreferenced_grace_seconds
        {
            review = review.warning(
                "Short grace period risks deleting builds uploaded before release publication.",
            );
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
            .set_cache_gc_policy(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done("Cleanup settings saved", cx.page_href("gc")))
    }
}

/// Shows an allowed zero, which quantities otherwise render as blank.
fn or_zero(field: Field, amount: i64) -> Field {
    if amount > 0 {
        field.base_units(amount)
    } else {
        field.value("0")
    }
}

fn from_values(
    values: &Values,
    current: &pb::CacheGcPolicy,
) -> Result<pb::CacheGcPolicy, ActionError> {
    let length = |name: &'static str| {
        values
            .quantity(name)
            .ok_or_else(|| ActionError::field(name, "Enter an integer."))
    };
    let amount = |name: &'static str| {
        values
            .integer(name)
            .and_then(|amount| u32::try_from(amount).ok())
            .ok_or_else(|| ActionError::field(name, "Enter an integer of 1 or more."))
    };
    let limit = |amount: Option<i64>| amount.and_then(|amount| u64::try_from(amount).ok());

    Ok(pb::CacheGcPolicy {
        unreferenced_grace_seconds: length("wait")?,
        soft_max_bytes: limit(values.quantity("max_bytes")),
        soft_max_objects: limit(values.integer("max_objects")),
        schedule: current.schedule.clone(),
        deletion_concurrency: amount("concurrency")?,
        retry_initial_seconds: length("retry_first")?,
        retry_max_seconds: length("retry_longest")?,
        retry_max_attempts: amount("attempts")?,
        tombstone_retention_seconds: length("records")?,
        policy_version: current.policy_version,
        resource_version: current.resource_version.clone(),
    })
}

fn differences(before: &pb::CacheGcPolicy, after: &pb::CacheGcPolicy) -> Vec<Option<Change>> {
    let size = |limit: Option<u64>| limit.map_or_else(|| "None".to_string(), bytes);
    let objects = |limit: Option<u64>| {
        limit.map_or_else(|| "None".to_string(), |limit| count(limit, "object"))
    };
    let change = |label: &str, value: &dyn Fn(&pb::CacheGcPolicy) -> String| {
        Change::update(label, value(before), value(after))
    };
    vec![
        change("Grace period", &|policy| {
            describe_grace(policy.unreferenced_grace_seconds)
        }),
        change("Size target", &|policy| size(policy.soft_max_bytes)),
        change("Object target", &|policy| objects(policy.soft_max_objects)),
        change("Concurrency", &|policy| {
            policy.deletion_concurrency.to_string()
        }),
        change("Max retries", &|policy| {
            policy.retry_max_attempts.to_string()
        }),
        change("Initial backoff", &|policy| {
            ui::duration(policy.retry_initial_seconds)
        }),
        change("Max backoff", &|policy| {
            ui::duration(policy.retry_max_seconds)
        }),
        change("Deletion records", &|policy| {
            describe_grace(policy.tombstone_retention_seconds)
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRAFT: &[u8] = b"wait=7&wait__unit=86400&max_bytes=&max_objects=&concurrency=4&attempts=5&retry_first=30&retry_first__unit=1&retry_longest=1&retry_longest__unit=3600&records=0&records__unit=86400";

    #[test]
    fn a_draft_becomes_a_complete_policy() {
        let current = pb::CacheGcPolicy::default();
        let policy = from_values(&Values::from_body(DRAFT), &current).unwrap();
        assert_eq!(policy.unreferenced_grace_seconds, 604_800);
        assert_eq!(policy.schedule, "");
        assert_eq!(policy.soft_max_bytes, None);
        assert_eq!(policy.retry_max_seconds, 3_600);
        assert_eq!(policy.tombstone_retention_seconds, 0);
    }

    #[test]
    fn only_real_differences_are_listed() {
        let before = pb::CacheGcPolicy {
            deletion_concurrency: 1,
            ..Default::default()
        };
        let after = pb::CacheGcPolicy {
            deletion_concurrency: 2,
            soft_max_bytes: Some(1_024),
            ..Default::default()
        };
        let listed = differences(&before, &after).into_iter().flatten().count();
        assert_eq!(listed, 2);
    }
}
