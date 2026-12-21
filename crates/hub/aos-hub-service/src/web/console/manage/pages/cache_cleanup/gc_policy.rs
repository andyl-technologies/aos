//! When unused objects may go, and how deletions are carried out.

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
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Shortest waiting time that raises no caution.
const SAFE_WAIT: i64 = 86_400;

/// Says plainly what a saved schedule does today.
const SCHEDULE_NOTE: &str = "The Hub records this schedule but doesn't start cleanups by itself yet. Run them from this page.";

/// Renders the current cleanup settings.
pub(super) fn section(cx: &Cx, policy: &pb::CacheGcPolicy, cache: &pb::BinaryCache) -> Html {
    let edit = html! {
        @if cx.allows(MANAGE) { (ui::button_secondary("Edit", &cx.action_href("gc-policy"))) }
    };
    let size = policy.soft_max_bytes.map_or_else(
        || "No target".to_string(),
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
        || "No target".to_string(),
        |limit| {
            usage(
                &cache.object_count.to_string(),
                &count(limit, "object"),
                cache.object_count,
                limit,
            )
        },
    );
    ui::section_with(
        "Cleanup settings",
        "",
        edit,
        html! {
            (ui::facts(&[
                ("Unused objects wait", html! { (describe_grace(policy.unreferenced_grace_seconds)) }),
                ("Size target", html! { (size) }),
                ("Object target", html! { (objects) }),
                ("Schedule", html! { (schedule(policy)) }),
            ]))
            @if !policy.schedule.is_empty() { p.dim { (SCHEDULE_NOTE) } }
            details.technical {
                summary { "How deletions are carried out" }
                (ui::facts(&[
                    ("At the same time", html! { (count(policy.deletion_concurrency.into(), "deletion")) }),
                    ("Tries per file", html! { (policy.retry_max_attempts) }),
                    ("Wait between tries", html! { (ui::duration(policy.retry_initial_seconds)) ", growing to " (ui::duration(policy.retry_max_seconds)) }),
                    ("Deletion records kept", html! { (describe_grace(policy.tombstone_retention_seconds)) }),
                ]))
            }
        },
    )
}

fn schedule(policy: &pb::CacheGcPolicy) -> String {
    policy.schedule.parse().map_or_else(
        |_| "Only when someone runs it".to_string(),
        |seconds| format!("Every {}", ui::duration(seconds).trim_start_matches("1 ")),
    )
}

/// Changes the cleanup settings.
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
        let interval = policy.schedule.parse::<i64>().unwrap_or_default();
        let limit = |limit: Option<u64>| {
            limit
                .and_then(|limit| i64::try_from(limit).ok())
                .unwrap_or_default()
        };
        let starts = vec![
            Choice::new("manual", "Only when someone runs it")
                .about("Recommended. Someone always checks the list first."),
            Choice::new("regular", "On a schedule").about(SCHEDULE_NOTE),
        ];

        Ok(Form::new("Cleanup settings", cx.page_href("gc"))
            .intro("These settings never override a keep rule or pin.")
            .step(
                Step::new("When objects may go")
                    .field(or_zero(
                        Field::duration("wait", "How long must an object be unused?")
                            .hint("A week or more is a safe choice.")
                            .help("Builds are often unused only briefly, for example between an upload and the release that includes it. Waiting protects them.")
                            .required(),
                        policy.unreferenced_grace_seconds,
                    ))
                    .field(
                        Field::cards("start", "When should cleanups start?", starts)
                            .value(if interval > 0 { "regular" } else { "manual" })
                            .required(),
                    )
                    .field(
                        Field::duration("interval", "How often?")
                            .base_units(if interval > 0 { interval } else { 7 * 86_400 })
                            .required()
                            .when("start", &["regular"]),
                    ),
            )
            .step(
                Step::new("Targets")
                    .about("Targets don't stop uploads and never delete anything that's kept. Leave them blank for none.")
                    .field(
                        Field::size("max_bytes", "Size target")
                            .base_units(limit(policy.soft_max_bytes))
                            .hint("The overview warns you when the cache grows past this.")
                            .help("While the cache is over a target, a cleanup is only offered when it would bring the cache back under it. If too much is kept for that, the preview says so."),
                    )
                    .field(
                        Field::text("max_objects", "Object target")
                            .value(policy.soft_max_objects.map(|limit| limit.to_string()).unwrap_or_default())
                            .rule(Rule::Range(0, i64::MAX)),
                    ),
            )
            .step(
                Step::new("How deletions run")
                    .about("The defaults suit most storage providers.")
                    .field(
                        Field::text("concurrency", "Deletions at the same time")
                            .hint("Lower this if your storage provider limits requests.")
                            .value(policy.deletion_concurrency.to_string())
                            .rule(Rule::Range(1, 1_000))
                            .required(),
                    )
                    .field(
                        Field::text("attempts", "Tries per file")
                            .hint("After this many failures, a deletion waits for someone to look at it.")
                            .value(policy.retry_max_attempts.to_string())
                            .rule(Rule::Range(1, 1_000))
                            .required(),
                    )
                    .field(
                        Field::duration("retry_first", "Wait before the first retry")
                            .base_units(policy.retry_initial_seconds)
                            .required(),
                    )
                    .field(
                        Field::duration("retry_longest", "Longest wait between retries")
                            .hint("Each wait is longer than the last, up to this.")
                            .base_units(policy.retry_max_seconds)
                            .required(),
                    )
                    .field(or_zero(
                        Field::duration("records", "Keep deletion records for")
                            .hint("Records explain later why an object is gone.")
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
                "This must be at least as long as the first wait.".into(),
            );
        }
        if values.get("start") == "regular" && values.quantity("interval") == Some(0) {
            errors.insert("interval".into(), "Enter at least 1.".into());
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (current, _) = state(cx).await?;
        let desired = from_values(values, &current)?;
        let changes = differences(&current, &desired);
        if changes.iter().all(Option::is_none) {
            return Err(ActionError::field(
                "wait",
                "Nothing is different yet. Change a setting to continue.",
            ));
        }

        let request = pb::PlanSetCacheGcPolicyRequest {
            cache_id: cx.cache_slug()?.to_string(),
            expected_resource_version: current.resource_version.clone(),
            idempotency_key: key.to_string(),
            update_mask: [
                "unreferenced_grace_seconds",
                "soft_max_bytes",
                "soft_max_objects",
                "schedule",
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

        let mut review = Review::planned(response, "change when unused objects may be deleted.")?;
        review.warnings.clear();
        let mut review = review
            .changes(changes)
            .consequence("Nothing is deleted now. The new settings apply to the next preview.")
            .consequence("Any preview that's still waiting for confirmation must be made again.")
            .confirm("Save settings");
        if desired.unreferenced_grace_seconds < SAFE_WAIT
            && desired.unreferenced_grace_seconds < current.unreferenced_grace_seconds
        {
            review = review.warning(
                "With such a short wait, a cleanup can delete a build that was uploaded for a release that isn't published yet.",
            );
        }
        if !desired.schedule.is_empty() && current.schedule != desired.schedule {
            review = review.warning(SCHEDULE_NOTE);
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
            .ok_or_else(|| ActionError::field(name, "Enter a whole number."))
    };
    let amount = |name: &'static str| {
        values
            .integer(name)
            .and_then(|amount| u32::try_from(amount).ok())
            .ok_or_else(|| ActionError::field(name, "Enter a whole number of 1 or more."))
    };
    let limit = |amount: Option<i64>| amount.and_then(|amount| u64::try_from(amount).ok());

    Ok(pb::CacheGcPolicy {
        unreferenced_grace_seconds: length("wait")?,
        soft_max_bytes: limit(values.quantity("max_bytes")),
        soft_max_objects: limit(values.integer("max_objects")),
        schedule: if values.get("start") == "regular" {
            length("interval")?.to_string()
        } else {
            String::new()
        },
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
    let size = |limit: Option<u64>| limit.map_or_else(|| "No target".to_string(), bytes);
    let objects = |limit: Option<u64>| {
        limit.map_or_else(|| "No target".to_string(), |limit| count(limit, "object"))
    };
    let change = |label: &str, value: &dyn Fn(&pb::CacheGcPolicy) -> String| {
        Change::update(label, value(before), value(after))
    };
    vec![
        change("Unused objects wait", &|policy| {
            describe_grace(policy.unreferenced_grace_seconds)
        }),
        change("Schedule", &schedule),
        change("Size target", &|policy| size(policy.soft_max_bytes)),
        change("Object target", &|policy| objects(policy.soft_max_objects)),
        change("Deletions at the same time", &|policy| {
            policy.deletion_concurrency.to_string()
        }),
        change("Tries per file", &|policy| {
            policy.retry_max_attempts.to_string()
        }),
        change("Wait before the first retry", &|policy| {
            ui::duration(policy.retry_initial_seconds)
        }),
        change("Longest wait between retries", &|policy| {
            ui::duration(policy.retry_max_seconds)
        }),
        change("Deletion records kept", &|policy| {
            describe_grace(policy.tombstone_retention_seconds)
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRAFT: &[u8] = b"wait=7&wait__unit=86400&start=manual&interval=7&interval__unit=86400&max_bytes=&max_objects=&concurrency=4&attempts=5&retry_first=30&retry_first__unit=1&retry_longest=1&retry_longest__unit=3600&records=0&records__unit=86400";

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
