//! Limits and starting choices for registries and caches.

use maud::html;

use super::settings::{self, largest_upload, upload_label};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::pages::Page;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

const POLICIES: &[(&str, &str, &str)] = &[
    (
        "allow_all",
        "Allow everything",
        "Packages can appear in search results and AI answers.",
    ),
    (
        "allow_no_ai",
        "Allow search engines, block AI crawlers",
        "Packages can be found by searching, but AI companies are asked not to collect them.",
    ),
    (
        "deny_all",
        "Block all crawlers",
        "Every automated visitor is asked to stay away.",
    ),
];

/// Renders the current limits and defaults.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let settings = settings::load(cx).await?.values;
    let body = html! {
        (ui::section("For new registries", "Existing registries keep their own setting.", ui::facts(&[
            ("Search engines and AI", html! { (policy_label(&settings.default_crawl_policy)) }),
        ])))
        (ui::section("For everyone", "These apply to the whole Hub at once.", ui::facts(&[
            ("Largest single upload", html! {
                (upload_label(settings.max_upload_bytes.min(largest_upload())))
                " " span.dim { "Larger cache objects are sent in parts and aren't affected." }
            }),
            ("Cache list for signed-out visitors", html! { @if settings.caches_public { "Shown" } @else { "Hidden" } }),
        ])))
        (ui::section("Storage and delivery", "Which storage and address new registries and caches use is set separately.",
            html! { p { a href=(cx.page_href("defaults")) { "Storage and delivery defaults" } } }))
    };
    Ok(Page::new("Resource defaults", body)
        .lead("What new registries start with, and the limits everyone shares.")
        .action(ui::button(
            "Change",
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
        Ok(Form::new("Change resource defaults", cx.page_href("resource-defaults"))
            .step(
                Step::new("New registries").field(
                    Field::cards("policy", "Which crawlers are welcome?", policies)
                        .hint("Each registry can change this later.")
                        .value(settings.default_crawl_policy)
                        .required(),
                ),
            )
            .step(
                Step::new("Limits")
                    .field(
                        Field::size("upload", "Largest single upload")
                            .hint(format!("Leave blank for the Hub default, {}, which is also the most allowed.", settings::size(largest_upload())))
                            .help("Limits one request, not a whole release. Tools split larger cache objects into parts on their own, so most people never notice this limit.")
                            .base_units(settings.max_upload_bytes),
                    )
                    .field(
                        Field::switch("caches", "Show the cache list to signed-out visitors")
                            .hint("Saved for when the public cache list returns. In this version, the list always requires signing in.")
                            .help("This is only about the list of caches. Whether someone can download from a cache depends on that cache's own visibility.")
                            .on(settings.caches_public),
                    ),
            ))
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
                    "The most this Hub accepts in one upload is {}.",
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
        let caches = values.flag("caches");
        if policy == current.values.default_crawl_policy
            && upload == current.values.max_upload_bytes
            && caches == current.values.caches_public
        {
            return Err(ActionError::field(
                "policy",
                "Nothing has changed yet. Change a setting to continue.",
            ));
        }
        let response = settings::plan(
            cx,
            &current,
            key,
            &[
                ("default_crawl_policy", policy.to_string()),
                ("max_upload_bytes", upload.to_string()),
                ("caches_public", settings::switch(caches)),
            ],
        )
        .await?;

        let shown = |on: bool| if on { "Shown" } else { "Hidden" };
        let mut review = Review::planned(response, "change the defaults and limits for this Hub.")?
            .changes([
                Change::update(
                    "Crawling, for new registries",
                    policy_label(&current.values.default_crawl_policy),
                    policy_label(policy),
                ),
                Change::update(
                    "Largest single upload",
                    upload_label(current.values.max_upload_bytes),
                    upload_label(upload),
                ),
                Change::update(
                    "Cache list for signed-out visitors",
                    shown(current.values.caches_public),
                    shown(caches),
                ),
            ]);
        if policy != current.values.default_crawl_policy {
            review =
                review.consequence("Registries that already exist keep their current setting.");
        }
        let effective = |bytes: i64| if bytes == 0 { largest_upload() } else { bytes };
        if effective(upload) < effective(current.values.max_upload_bytes) {
            review = review.consequence(format!(
                "Single uploads over {} will be refused from now on. Content already stored stays.",
                settings::size(upload)
            ));
        }
        // Below this, ordinary package metadata stops fitting.
        if upload > 0 && upload < 1024 * 1024 {
            review = review
                .warning("a limit under 1 MiB can stop ordinary releases from being published");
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
