//! What the Hub calls itself, the announcement it shows, and its footer links.

use aos_hub_api as pb;
use maud::{Html, html};

use super::settings::{self, Current};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form, Rule};
use crate::web::console::manage::pages::Page;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Name shown when none is set.
const DEFAULT_TITLE: &str = "AOS Hub";
/// Longer names and taglines wrap in the header on a phone.
const TITLE_LIMIT: usize = 60;
const TAGLINE_LIMIT: usize = 120;
/// An announcement sits above every page, so it has to stay short.
const ANNOUNCEMENT_LIMIT: usize = 500;

/// Footer links: field, setting, label.
const LINKS: &[(&str, &str, &str)] = &[
    ("terms", "tos_url", "Terms"),
    ("privacy", "privacy_url", "Privacy"),
    ("support", "support_url", "Support"),
];

/// Renders the current branding with a preview of every page's frame.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let settings = settings::load(cx).await?.values;
    let change = |key: &str, label: &str| ui::button_secondary(label, &cx.action_href(key));
    let body = html! {
        (preview("How every page is framed", &settings))
        (ui::section_with("Name", "Shown at the top of every page and in browser tabs.", change("branding-name", "Change name"), ui::facts(&[
            ("Site name", html! { (title(&settings)) }),
            ("Tagline", html! { (or_none(&settings.tagline)) }),
        ])))
        (ui::section_with("Announcement", "A short message above every page, including for visitors who aren't signed in.",
            change("announcement", if settings.announcement.is_empty() { "Post an announcement" } else { "Change announcement" }),
            html! { p { (or_none(&settings.announcement)) } }))
        (ui::section_with("Footer links", "Links without an address are left out.", change("footer-links", "Change links"), ui::facts(
            &LINKS.iter().map(|(field, _, label)| (*label, html! { (or_none(link(&settings, field))) })).collect::<Vec<_>>(),
        )))
    };
    Ok(Page::new("Branding", body).lead("Make this Hub recognizable to the people who use it."))
}

fn title(settings: &pb::InstanceSettings) -> &str {
    if settings.site_title.is_empty() {
        DEFAULT_TITLE
    } else {
        &settings.site_title
    }
}

fn or_none(value: &str) -> Html {
    html! { @if value.is_empty() { span.dim { "None" } } @else { (value) } }
}

fn link<'a>(settings: &'a pb::InstanceSettings, field: &str) -> &'a str {
    match field {
        "terms" => &settings.tos_url,
        "privacy" => &settings.privacy_url,
        _ => &settings.support_url,
    }
}

/// Draws the header, announcement, and footer with the given settings.
fn preview(heading: &str, settings: &pb::InstanceSettings) -> Html {
    let links: Vec<_> = LINKS
        .iter()
        .filter(|(field, ..)| !link(settings, field).is_empty())
        .map(|(_, _, label)| *label)
        .collect();
    ui::section(
        heading,
        "",
        html! {
            div.hub-identity {
                strong { (title(settings)) }
                @if !settings.tagline.is_empty() { small.dim { (settings.tagline) } }
            }
            @if !settings.announcement.is_empty() { div.announce { (settings.announcement) } }
            p.dim { "Page content" }
            p.dim {
                @if links.is_empty() { "No footer links" } @else { "Footer: " (links.join(" · ")) }
            }
        },
    )
}

fn meta(key: &'static str) -> Meta {
    Meta {
        key,
        permission: "iam.admin",
        risk: Risk::Review,
    }
}

/// Plans changes to text settings and shows the resulting page frame.
async fn plan_text(
    cx: &Cx,
    current: &Current,
    after: pb::InstanceSettings,
    key: &str,
    writes: &[(&str, String)],
    changes: Vec<Option<Change>>,
    (summary, first_field): (&str, &'static str),
) -> Result<Review, ActionError> {
    if changes.iter().all(Option::is_none) {
        return Err(ActionError::field(
            first_field,
            "Nothing has changed yet. Edit the text to continue.",
        ));
    }
    let response = settings::plan(cx, current, key, writes).await?;
    Ok(Review::planned(response, summary)?
        .changes(changes)
        .illustration(preview("Preview", &after))
        .consequence(
            "Everyone sees this within a minute, including visitors who aren't signed in.",
        ))
}

async fn apply(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    settings::apply(cx, confirmed).await?;
    Ok(Receipt::done(message, cx.page_href("branding")))
}

/// Changes the site name and tagline.
pub(super) struct ChangeIdentity;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeIdentity {
    fn meta(&self) -> Meta {
        meta("branding-name")
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let settings = settings::load(cx).await?.values;
        Ok(Form::new("Change the site name", cx.page_href("branding"))
            .field(
                Field::text("title", "Site name")
                    .hint(format!("Leave blank to use “{DEFAULT_TITLE}”."))
                    .value(settings.site_title)
                    .rule(Rule::MaxLength(TITLE_LIMIT)),
            )
            .field(
                Field::text("tagline", "Tagline")
                    .hint("A few words under the name, such as who this Hub is for.")
                    .placeholder("Packages for the Acme platform team")
                    .value(settings.tagline)
                    .rule(Rule::MaxLength(TAGLINE_LIMIT)),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = settings::load(cx).await?;
        let after = pb::InstanceSettings {
            site_title: values.get("title").to_string(),
            tagline: values.get("tagline").to_string(),
            ..current.values.clone()
        };
        let changes = vec![
            Change::update("Site name", title(&current.values), title(&after)),
            Change::update("Tagline", &current.values.tagline, &after.tagline),
        ];
        let writes = [
            ("site_title", after.site_title.clone()),
            ("tagline", after.tagline.clone()),
        ];
        let words = ("change how this Hub introduces itself.", "title");
        plan_text(cx, &current, after, key, &writes, changes, words).await
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply(cx, confirmed, "Site name saved").await
    }
}

/// Posts, edits, or takes down the announcement.
pub(super) struct ChangeAnnouncement;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeAnnouncement {
    fn meta(&self) -> Meta {
        meta("announcement")
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let settings = settings::load(cx).await?.values;
        Ok(Form::new("Announcement", cx.page_href("branding"))
            .intro("Use it for things everyone should know now, such as planned maintenance. Take it down when it's over.")
            .field(
                Field::area("text", "Message", 3)
                    .hint("Plain text. Leave empty to show no announcement.")
                    .placeholder("Downloads may be slow on Saturday from 08:00 to 10:00 UTC.")
                    .value(settings.announcement)
                    .rule(Rule::MaxLength(ANNOUNCEMENT_LIMIT)),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = settings::load(cx).await?;
        let after = pb::InstanceSettings {
            announcement: values.get("text").to_string(),
            ..current.values.clone()
        };
        let changes = vec![Change::update(
            "Announcement",
            &current.values.announcement,
            &after.announcement,
        )];
        let writes = [("announcement", after.announcement.clone())];
        let words = if after.announcement.is_empty() {
            ("take down the announcement.", "text")
        } else {
            ("show an announcement above every page.", "text")
        };
        plan_text(cx, &current, after, key, &writes, changes, words).await
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let message = if values.get("text").is_empty() {
            "Announcement taken down"
        } else {
            "Announcement posted"
        };
        apply(cx, confirmed, message).await
    }
}

/// Changes the terms, privacy, and support links.
pub(super) struct ChangeFooter;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeFooter {
    fn meta(&self) -> Meta {
        meta("footer-links")
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let settings = settings::load(cx).await?.values;
        let form = Form::new("Footer links", cx.page_href("branding"))
            .intro("These appear at the bottom of every page. Leave one blank to hide it.");
        Ok(LINKS.iter().fold(form, |form, (field, _, label)| {
            form.field(
                Field::text(field, format!("{label} page address"))
                    .placeholder("https://example.com/…")
                    .value(link(&settings, field)),
            )
        }))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(LINKS
            .iter()
            .filter(|(field, ..)| {
                let value = values.get(field);
                !value.is_empty() && !is_web_address(value)
            })
            .map(|(field, ..)| {
                (
                    (*field).to_string(),
                    "Enter a full address that starts with https://.".to_string(),
                )
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = settings::load(cx).await?;
        let after = pb::InstanceSettings {
            tos_url: values.get("terms").to_string(),
            privacy_url: values.get("privacy").to_string(),
            support_url: values.get("support").to_string(),
            ..current.values.clone()
        };
        let changes = LINKS
            .iter()
            .map(|(field, _, label)| {
                Change::update(*label, link(&current.values, field), link(&after, field))
            })
            .collect();
        let writes: Vec<_> = LINKS
            .iter()
            .map(|(field, setting, _)| (*setting, link(&after, field).to_string()))
            .collect();
        let words = ("change the links at the bottom of every page.", "terms");
        plan_text(cx, &current, after, key, &writes, changes, words).await
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply(cx, confirmed, "Footer links saved").await
    }
}

/// Accepts what the service accepts: internal Hubs may link to plain HTTP.
fn is_web_address(value: &str) -> bool {
    url::Url::parse(value)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn footer_links_can_never_be_scripts() {
        assert!(is_web_address("http://intranet/terms"));
        assert!(!is_web_address("javascript:alert(1)"));
        assert!(!is_web_address("example.com/terms"));
    }

    #[test]
    fn the_preview_escapes_what_people_type() {
        let settings = pb::InstanceSettings {
            announcement: "<script>alert(1)</script>".into(),
            ..Default::default()
        };
        let markup = preview("Preview", &settings).into_string();
        assert!(!markup.contains("<script>"));
        assert!(markup.contains(DEFAULT_TITLE));
    }
}
