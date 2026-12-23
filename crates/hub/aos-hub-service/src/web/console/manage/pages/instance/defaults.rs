//! Limits and starting choices for registries and caches.

use maud::html;

use super::settings::{self, largest_upload, upload_label};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form};
use crate::web::console::manage::pages::Page;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

const POLICIES: &[(&str, &str, &str)] = &[
    (
        "allow_all",
        "Allow all",
        "Allow search engines and AI crawlers.",
    ),
    (
        "allow_no_ai",
        "Search only",
        "Allow search engines; disallow AI crawlers.",
    ),
    (
        "deny_all",
        "Disallow all",
        "Disallow all crawlers via robots.txt.",
    ),
];

/// Renders the current limits and defaults.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let settings = settings::load(cx).await?.values;
    let body = html! {
        (ui::section("Registries", ui::facts(&[
            ("Default crawl policy", html! { (policy_label(&settings.default_crawl_policy)) }),
        ])))
        (ui::section("Limits", ui::facts(&[
            ("Max single upload", html! { (upload_label(settings.max_upload_bytes.min(largest_upload()))) }),
        ])))
        (ui::section("Storage and delivery",
            html! { p { a href=(cx.page_href("defaults")) { "Storage and delivery defaults" } } }))
    };
    Ok(Page::new("Resource defaults", body).action(ui::button(
        "Edit defaults",
        &cx.action_href("resource-defaults-edit"),
    )))
}

pub(super) fn policy_label(policy: &str) -> &str {
    POLICIES
        .iter()
        .find(|(key, ..)| *key == policy)
        .map_or(policy, |(_, label, _)| *label)
}

/// Changes limits and defaults.
pub(super) struct ChangeDefaults;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeDefaults {
    fn meta(&self) -> Meta {
        Meta {
            key: "resource-defaults-edit",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let settings = settings::load(cx).await?.values;
        let policies = POLICIES
            .iter()
            .map(|(key, label, about)| Choice::new(*key, *label).about(*about))
            .collect();
        Ok(
            Form::new("Resource defaults", cx.page_href("resource-defaults"))
                .field(
                    Field::cards("policy", "Default crawl policy", policies)
                        .hint("Applies to new registries only.")
                        .value(settings.default_crawl_policy)
                        .required(),
                )
                .field(
                    Field::size("upload", "Max single upload")
                        .hint(format!(
                            "Default and max: {}. Larger cache uploads use multipart.",
                            settings::size(largest_upload())
                        ))
                        .base_units(settings.max_upload_bytes),
                ),
        )
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if values
            .quantity("upload")
            .is_some_and(|bytes| bytes > largest_upload())
        {
            errors.insert(
                "upload".to_string(),
                format!(
                    "Maximum single upload is {}.",
                    settings::size(largest_upload())
                ),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = settings::load(cx).await?;
        let policy = values.get("policy");
        let upload = values.quantity("upload").unwrap_or(0);
        if policy == current.values.default_crawl_policy
            && upload == current.values.max_upload_bytes
        {
            return Err(ActionError::field("policy", "No changes to save."));
        }
        let response = settings::plan(
            cx,
            &current,
            key,
            &[
                ("default_crawl_policy", policy.to_string()),
                ("max_upload_bytes", upload.to_string()),
            ],
        )
        .await?;

        let mut review = Review::planned(response, "update resource defaults.")?.changes([
            Change::update(
                "Default crawl policy",
                policy_label(&current.values.default_crawl_policy),
                policy_label(policy),
            ),
            Change::update(
                "Max single upload",
                upload_label(current.values.max_upload_bytes),
                upload_label(upload),
            ),
        ]);
        if policy != current.values.default_crawl_policy {
            review = review.consequence("Existing registries keep their current crawl policy.");
        }
        let effective = |bytes: i64| if bytes == 0 { largest_upload() } else { bytes };
        if effective(upload) < effective(current.values.max_upload_bytes) {
            review = review.consequence(format!(
                "Single uploads over {} will be rejected. Existing objects remain.",
                settings::size(upload)
            ));
        }
        // Below this, ordinary package metadata stops fitting.
        if upload > 0 && upload < 1024 * 1024 {
            review = review.warning("limits under 1 MiB may block release publication");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        settings::apply(cx, confirmed).await?;
        Ok(Receipt::done(
            "Resource defaults saved",
            cx.page_href("resource-defaults"),
        ))
    }
}
