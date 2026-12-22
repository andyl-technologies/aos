//! Whether images can be pulled, and how long unused ones are kept.

use aos_hub_api as pb;
use maud::{Html, html};

use super::{count, seconds, unavailable, view_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Longest period the service stores: ten years.
const MAX_PERIOD: i64 = 10 * 366 * 86_400;
const MAX_VERSIONS: i64 = 1_000_000;

/// Shows access and retention.
pub(super) async fn view(cx: &Cx) -> Result<Html, PageError> {
    let namespace = load_access(cx).await?;
    let policy = load_retention(cx).await?;
    let configure = cx.allows("registry.configure");
    let administration = cx.svc.container_rollout.administration;
    Ok(html! {
        (ui::section_with("Access", html! {
            @if configure { (ui::button_secondary(if namespace.enabled { "Disable" } else { "Enable" }, &cx.action_href("container-access"))) }
        }, html! {
            (ui::facts(&[
                ("Status", if namespace.enabled { ui::badge(Tone::Good, "Active") } else { ui::badge(Tone::Quiet, "Disabled") }),
                ("Updated", ui::time(namespace.updated_at)),
            ]))
            @if !cx.svc.container_rollout.pull { (unavailable("OCI pull")) }
            @if !cx.svc.container_rollout.push { (unavailable("OCI push")) }
        }))
        (ui::section_with("Retention", html! {
            @if configure && administration { (ui::button_secondary("Edit", &cx.action_href("container-retention"))) }
        }, html! {
            (ui::facts(&[
                ("Untagged grace", html! { (ui::duration(seconds(policy.untagged_grace_period_secs))) }),
                ("Deleted tag history", html! { (ui::duration(seconds(policy.deleted_tag_history_period_secs))) }),
                ("Recent tag revisions", html! { (versions(policy.recent_manual_tag_revisions)) }),
                ("Referrers", html! { (attachments(policy.retain_referrers)) }),
                ("Updated", ui::time(policy.updated_at)),
            ]))
            p.dim { "Tagged images and signed releases are always retained." }
            @if !administration { (unavailable("Container retention")) }
        }))
    })
}

fn versions(amount: u32) -> String {
    if amount == 0 {
        "None".to_string()
    } else {
        format!("Last {amount}")
    }
}

fn attachments(kept: bool) -> &'static str {
    if kept {
        "Retained with subject"
    } else {
        "Not retained"
    }
}

async fn load_access(cx: &Cx) -> Result<pb::ContainerNamespace, PageError> {
    Ok(cx
        .svc
        .get_container_namespace(
            cx.auth(),
            pb::GetContainerNamespaceRequest {
                registry: cx.registry_slug()?.to_string(),
            },
        )
        .await?
        .namespace
        .unwrap_or_default())
}

/// Reads the retention policy, or the defaults when none was saved.
pub(super) async fn load_retention(cx: &Cx) -> Result<pb::ContainerRetentionPolicy, PageError> {
    Ok(cx
        .svc
        .get_container_retention_policy(
            cx.auth(),
            pb::GetContainerRetentionPolicyRequest {
                registry: cx.registry_slug()?.to_string(),
            },
        )
        .await?
        .policy
        .unwrap_or_default())
}

/// Turns container access on or off.
pub(super) struct SetAccess;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SetAccess {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-access",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let current = load_access(cx).await?;
        // The change is the opposite of what the reader saw, so the review
        // never flips a setting someone else changed meanwhile.
        Ok(Form::new("Container access", view_href(cx, "settings"))
            .field(Field::hidden(
                "access",
                if current.enabled { "off" } else { "on" },
            ))
            .field(Field::hidden("version", current.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let enable = values.get("access") == "on";
        let response = cx
            .svc
            .plan_set_container_namespace(
                cx.auth(),
                pb::PlanSetContainerNamespaceRequest {
                    registry: cx.registry_slug()?.to_string(),
                    enabled: enable,
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let word = |on: bool| if on { "Active" } else { "Disabled" };
        let mut review = Review::planned(
            response,
            format!(
                "{} container access.",
                if enable { "enable" } else { "disable" }
            ),
        )?
        .changes([Change::update("Status", word(!enable), word(enable))]);
        review.warnings.clear();
        Ok(if enable {
            review
                .consequence("Enables OCI pull (subject to Visibility) and push (requires publish permission).")
                .confirm("Enable")
        } else {
            review
                .consequence(
                    "Immediately blocks OCI pull and push. Existing images are not deleted.",
                )
                .confirm("Disable")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .set_container_namespace(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let message = if values.get("access") == "on" {
            "Container access enabled"
        } else {
            "Container access disabled"
        };
        Ok(Receipt::done(message, view_href(cx, "settings")))
    }
}

/// Changes how long unused images are kept.
pub(super) struct SetRetention;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SetRetention {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-retention",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let policy = load_retention(cx).await?;
        Ok(Form::new("Container retention", view_href(cx, "settings"))
            .field(Field::hidden("version", policy.resource_version))
            .field(
                Field::duration("untagged", "Untagged grace")
                    .hint("Grace period before untagged manifests become eligible for cleanup.")
                    .base_units(seconds(policy.untagged_grace_period_secs))
                    .required(),
            )
            .field(
                Field::duration("deleted", "Deleted tag history")
                    .hint("Grace period for moved or deleted tag targets.")
                    .base_units(seconds(policy.deleted_tag_history_period_secs))
                    .required(),
            )
            .field(
                Field::text("versions", "Recent tag revisions")
                    .hint("Count retained per tag regardless of age; 0 disables.")
                    .value(policy.recent_manual_tag_revisions.to_string())
                    .rule(Rule::Range(0, MAX_VERSIONS))
                    .required(),
            )
            .field(
                Field::switch("attachments", "Retain referrers")
                    .hint("Keep signatures and attachments with their subject.")
                    .on(policy.retain_referrers),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(["untagged", "deleted"]
            .into_iter()
            .filter(|field| {
                values
                    .quantity(field)
                    .is_some_and(|period| !(0..=MAX_PERIOD).contains(&period))
            })
            .map(|field| (field.to_string(), "Maximum 10 years.".to_string()))
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry_slug()?.to_string();
        let before = load_retention(cx).await?;
        let period = |field: &'static str| {
            values
                .quantity(field)
                .and_then(|period| u64::try_from(period).ok())
                .ok_or_else(|| ActionError::field(field, "Enter a duration."))
        };
        let version = values.get("version").to_string();
        let after = pb::ContainerRetentionPolicy {
            registry: registry.clone(),
            untagged_grace_period_secs: period("untagged")?,
            deleted_tag_history_period_secs: period("deleted")?,
            recent_manual_tag_revisions: values
                .integer("versions")
                .and_then(|amount| u32::try_from(amount).ok())
                .ok_or_else(|| ActionError::field("versions", "Enter a whole number."))?,
            retain_referrers: values.flag("attachments"),
            resource_version: version.clone(),
            updated_at: 0,
        };
        let response = cx
            .svc
            .plan_set_container_retention_policy(
                cx.auth(),
                pb::PlanSetContainerRetentionPolicyRequest {
                    registry,
                    policy: Some(after.clone()),
                    expected_resource_version: version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;

        let shorter = is_shorter(&before, &after);
        let kept = |period: u64| ui::duration(seconds(period));
        let mut review = Review::planned(response, "update container retention policy.")?
            .changes([
                Change::update(
                    "Untagged grace",
                    kept(before.untagged_grace_period_secs),
                    kept(after.untagged_grace_period_secs),
                ),
                Change::update(
                    "Deleted tag history",
                    kept(before.deleted_tag_history_period_secs),
                    kept(after.deleted_tag_history_period_secs),
                ),
                Change::update(
                    "Recent tag revisions",
                    count(
                        before.recent_manual_tag_revisions.into(),
                        "revision",
                        "revisions",
                    ),
                    count(
                        after.recent_manual_tag_revisions.into(),
                        "revision",
                        "revisions",
                    ),
                ),
                Change::update(
                    "Referrers",
                    attachments(before.retain_referrers),
                    attachments(after.retain_referrers),
                ),
            ])
            .confirm("Save");
        review.warnings.clear();
        Ok(if shorter {
            review.consequence("Next cleanup may delete more images than before.")
        } else {
            review
                .consequence("Applies to future cleanups; already-deleted images are not restored.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .set_container_retention_policy(
                cx.auth(),
                confirm!(confirmed, ApplyContainerMutationRequest),
            )
            .await?;
        Ok(Receipt::done("Settings saved", view_href(cx, "settings")))
    }
}

/// Whether the new policy protects anything less than the old one.
fn is_shorter(before: &pb::ContainerRetentionPolicy, after: &pb::ContainerRetentionPolicy) -> bool {
    after.untagged_grace_period_secs < before.untagged_grace_period_secs
        || after.deleted_tag_history_period_secs < before.deleted_tag_history_period_secs
        || after.recent_manual_tag_revisions < before.recent_manual_tag_revisions
        || before.retain_referrers && !after.retain_referrers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_weaker_protection_counts_as_shorter() {
        let before = pb::ContainerRetentionPolicy {
            untagged_grace_period_secs: 10,
            recent_manual_tag_revisions: 2,
            retain_referrers: true,
            ..Default::default()
        };
        let longer = pb::ContainerRetentionPolicy {
            untagged_grace_period_secs: 20,
            ..before.clone()
        };
        let unsigned = pb::ContainerRetentionPolicy {
            untagged_grace_period_secs: 20,
            retain_referrers: false,
            ..before.clone()
        };

        assert!(!is_shorter(&before, &before));
        assert!(!is_shorter(&before, &longer));
        assert!(is_shorter(&longer, &before));
        assert!(is_shorter(&before, &unsigned));
    }

    #[test]
    fn kept_versions_format_concisely() {
        assert_eq!(versions(0), "None");
        assert_eq!(versions(1), "Last 1");
        assert_eq!(versions(5), "Last 5");
    }
}
