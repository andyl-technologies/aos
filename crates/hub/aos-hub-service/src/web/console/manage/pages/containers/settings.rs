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
        (ui::section_with("Access", "Whether container tools can pull from and push to this registry.", html! {
            @if configure { (ui::button_secondary(if namespace.enabled { "Turn off" } else { "Turn on" }, &cx.action_href("container-access"))) }
        }, html! {
            (ui::facts(&[
                ("Container access", if namespace.enabled { ui::badge(Tone::Good, "On") } else { ui::badge(Tone::Quiet, "Off") }),
                ("Changed", ui::time(namespace.updated_at)),
            ]))
            @if !cx.svc.container_rollout.pull { (unavailable("Pulling images")) }
            @if !cx.svc.container_rollout.push { (unavailable("Pushing images")) }
        }))
        (ui::section_with("How long images are kept", "Images that nothing uses anymore stay for a while, in case someone still needs them. Cleanup deletes them afterwards.", html! {
            @if configure && administration { (ui::button_secondary("Change", &cx.action_href("container-retention"))) }
        }, html! {
            (ui::facts(&[
                ("Images without a tag", html! { "Kept for " (ui::duration(seconds(policy.untagged_grace_period_secs))) }),
                ("Images of deleted or moved tags", html! { "Kept for " (ui::duration(seconds(policy.deleted_tag_history_period_secs))) }),
                ("Earlier versions of each tag", html! { (versions(policy.recent_manual_tag_revisions)) }),
                ("Signatures and attachments", html! { (attachments(policy.retain_referrers)) }),
                ("Changed", ui::time(policy.updated_at)),
            ]))
            p { "Tagged images and signed releases are always kept, whatever you choose here." }
            @if !administration { (unavailable("Changing how long images are kept")) }
        }))
    })
}

fn versions(amount: u32) -> String {
    if amount == 0 {
        "Not kept".to_string()
    } else {
        format!(
            "The last {} always kept",
            if amount == 1 {
                "one is".to_string()
            } else {
                format!("{amount} are")
            }
        )
    }
}

fn attachments(kept: bool) -> &'static str {
    if kept {
        "Kept as long as their image"
    } else {
        "Deleted like other unused images"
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
        let word = |on: bool| if on { "On" } else { "Off" };
        let mut review = Review::planned(
            response,
            format!(
                "turn container access {}.",
                if enable { "on" } else { "off" }
            ),
        )?
        .changes([Change::update(
            "Container access",
            word(!enable),
            word(enable),
        )]);
        review.warnings.clear();
        Ok(if enable {
            review
                .consequence("People can pull images with Docker and Podman. The registry's visibility still decides who.")
                .consequence("People who can publish can push images.")
                .confirm("Turn on")
        } else {
            review
                .consequence("Pulling and pushing images fails right away, including for machines that restart a container and download its image again.")
                .consequence("No images are deleted. Turn access on again to restore everything.")
                .confirm("Turn off")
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
            "Container access is on"
        } else {
            "Container access is off"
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
        Ok(Form::new("How long images are kept", view_href(cx, "settings"))
            .intro("These settings only affect images that no tag and no release uses. Nothing is deleted until someone runs a cleanup.")
            .field(Field::hidden("version", policy.resource_version))
            .field(
                Field::duration("untagged", "Keep images without a tag for")
                    .hint("A week gives unfinished uploads and slow deployments time to complete.")
                    .base_units(seconds(policy.untagged_grace_period_secs))
                    .required(),
            )
            .field(
                Field::duration("deleted", "Keep images of deleted or moved tags for")
                    .hint("How long you can still bring back what a tag used to point to.")
                    .base_units(seconds(policy.deleted_tag_history_period_secs))
                    .required(),
            )
            .field(
                Field::text("versions", "Earlier versions to keep for each tag")
                    .hint("These stay however old they are. Enter 0 to rely on the periods above.")
                    .value(policy.recent_manual_tag_revisions.to_string())
                    .rule(Rule::Range(0, MAX_VERSIONS))
                    .required(),
            )
            .field(
                Field::switch("attachments", "Keep signatures and attachments with their image")
                    .hint("Recommended. Without them, people can't check where an image came from.")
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
            .map(|field| (field.to_string(), "Choose ten years or less.".to_string()))
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry_slug()?.to_string();
        let before = load_retention(cx).await?;
        let period = |field: &'static str| {
            values
                .quantity(field)
                .and_then(|period| u64::try_from(period).ok())
                .ok_or_else(|| ActionError::field(field, "Enter a period."))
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
        let mut review = Review::planned(response, "change how long unused images are kept.")?
            .changes([
                Change::update(
                    "Images without a tag",
                    kept(before.untagged_grace_period_secs),
                    kept(after.untagged_grace_period_secs),
                ),
                Change::update(
                    "Images of deleted or moved tags",
                    kept(before.deleted_tag_history_period_secs),
                    kept(after.deleted_tag_history_period_secs),
                ),
                Change::update(
                    "Earlier versions of each tag",
                    count(
                        before.recent_manual_tag_revisions.into(),
                        "version",
                        "versions",
                    ),
                    count(
                        after.recent_manual_tag_revisions.into(),
                        "version",
                        "versions",
                    ),
                ),
                Change::update(
                    "Signatures and attachments",
                    attachments(before.retain_referrers),
                    attachments(after.retain_referrers),
                ),
            ])
            .confirm("Save");
        review.warnings.clear();
        Ok(if shorter {
            review.consequence("The next cleanup can delete more images than before. It shows you which ones first.")
        } else {
            review.consequence(
                "Nothing is deleted now. Images that a cleanup already deleted don't come back.",
            )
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
    fn kept_versions_read_as_a_sentence() {
        assert_eq!(versions(0), "Not kept");
        assert_eq!(versions(1), "The last one is always kept");
        assert_eq!(versions(5), "The last 5 are always kept");
    }
}
