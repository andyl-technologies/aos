//! Webhooks: telling other systems when something happens.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::webhook_events as events;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Most webhooks one organization may have.
const LIMIT: usize = aos_hub_db::db::MAX_WEBHOOKS_PER_ORG;

async fn list(cx: &Cx) -> Result<Vec<pb::Webhook>, PageError> {
    let organization = cx.org_slug()?;
    Ok(collect(|page_token| async move {
        cx.svc
            .list_webhooks(
                cx.auth(),
                pb::ListWebhooksRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.webhooks, page.next_page_token))
    })
    .await?)
}

/// Lists webhooks and explains how to receive them.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let webhooks = list(cx).await?;
    let create = ui::button("Add webhook", &cx.action_href("webhook-create"));
    let rows: Vec<_> = webhooks
        .iter()
        .map(|webhook| {
            let id = webhook.id.to_string();
            let mut copy = vec![
                ("url", webhook.url.as_str()),
                ("secret_version_ref", webhook.secret_version_ref.as_str()),
                ("fingerprint", webhook.credential_fingerprint.as_str()),
                ("which", if webhook.events.is_empty() { "all" } else { "some" }),
            ];
            copy.extend(webhook.events.iter().map(|event| ("events", event.as_str())));
            vec![
                html! { (webhook.url) small { code { (webhook.secret_version_ref) } } },
                html! { (summarize(&webhook.events)) },
                html! {
                    @if webhook.active { (ui::badge(Tone::Good, "Active")) } @else { (ui::badge(Tone::Quiet, "Disabled")) }
                },
                html! { (ui::time(webhook.created_at)) },
                html! {
                    a href=(cx.action_href_with("webhook-create", &copy))
                        aria-label=(format!("Copy {}", webhook.url)) { "Copy" }
                    " "
                    a href=(cx.action_href_with("webhook-delete", &[("id", &id)]))
                        aria-label=(format!("Delete {}", webhook.url)) { "Delete" }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Webhooks",
        &["URL", "Events", "Status", "Added", "Actions"],
        &rows,
        ui::empty("No webhooks", Some(create.clone())),
    );
    let body = html! {
        (ui::filterable("webhooks", rows.len(), table))
        @if !rows.is_empty() {
            p.dim { "To edit a webhook, copy it with updated settings and delete the old one." }
        }
        (receiving())
    };
    Ok(Page::new("Webhooks", body).action_if(!rows.is_empty() && rows.len() < LIMIT, create))
}

/// Collapsed reference for webhook headers and HMAC verification.
fn receiving() -> maud::Html {
    html! {
        details.technical {
            summary { "Receiving webhooks" }
            ul {
                li { "POST JSON with event type in " code { "X-AOS-Event" } "." }
                li { "Return 2xx promptly; retries stop after ~10 minutes." }
                li { "At-least-once delivery; deduplicate using " code { "X-AOS-Delivery-ID" } "." }
                li {
                    "Verify " code { "X-AOS-Signature" } ": " code { "sha256=" }
                    " + lowercase hex HMAC-SHA256 of raw request body."
                }
            }
        }
    }
}

fn summarize(chosen: &[String]) -> String {
    match chosen {
        [] => "Everything".to_string(),
        [one] => events::label(one).to_string(),
        [first, second] => format!("{}, {}", events::label(first), events::label(second)),
        [first, rest @ ..] => format!("{}, and {} more", events::label(first), rest.len()),
    }
}

/// Explains what is wrong with a secret reference.
fn reference_problem(reference: &str) -> Option<&'static str> {
    aos_hub_model::secret_version::validate_secret_version_ref(reference)
        .is_err()
        .then_some(
            "Format: <vault|worker|native|secret>://<namespace>/<name>/v<N>. Reference only—never paste the secret.",
        )
}

fn is_fingerprint(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Returns the events the draft selects; none means all of them.
fn selected_events(values: &Values) -> Vec<String> {
    if values.get("which") == "all" {
        Vec::new()
    } else {
        values.list("events")
    }
}

/// Adds a webhook.
pub(super) struct CreateWebhook;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateWebhook {
    fn meta(&self) -> Meta {
        Meta {
            key: "webhook-create",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let supported = cx
            .svc
            .list_webhooks(
                cx.auth(),
                pb::ListWebhooksRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    page_size: 1,
                    page_token: String::new(),
                },
            )
            .await?
            .supported_event_types;
        Ok(Form::new("Add webhook", cx.page_href("webhooks"))
            .step(
                Step::new("URL").field(
                    Field::text("url", "URL")
                        .hint("Publicly reachable HTTPS endpoint.")
                        .placeholder("https://ci.example.com/hooks/hub")
                        .required()
                        .rule(Rule::HttpsUrl)
                        .rule(Rule::MaxLength(2048)),
                ),
            )
            .step(
                Step::new("Events")
                    .field(
                        Field::cards(
                            "which",
                            "Events",
                            vec![
                                Choice::new("some", "Selected events")
                                    .about("Defaults to releases and security alerts."),
                                Choice::new("all", "All events")
                                    .about("Includes future event types."),
                            ],
                        )
                        .value("some")
                        .required(),
                    )
                    .field(
                        Field::checks("events", "Event types", events::choices(&supported))
                            .selected(events::RECOMMENDED.iter().map(ToString::to_string).collect())
                            .required()
                            .when("which", &["some"]),
                    ),
            )
            .step(
                Step::new("Secret")
                    .aside(html! {
                        details.technical {
                            summary { "Generate secret & fingerprint" }
                            (ui::copyable("SECRET=$(openssl rand -hex 32); printf '%s' \"$SECRET\""))
                            (ui::copyable("printf '%s' \"$SECRET\" | openssl dgst -sha256 -r"))
                        }
                    })
                    .field(
                        Field::text("secret_version_ref", "Secret reference")
                            .hint("Format: <vault|worker|native|secret>://<namespace>/<name>/v<N>. Reference only—never paste the secret.")
                            .placeholder("vault://hub/webhook/v1")
                            .required(),
                    )
                    .field(
                        Field::text("fingerprint", "SHA-256 fingerprint")
                            .hint("64 lowercase hex characters.")
                            .required(),
                    ),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let url = values.get("url");
        if url.starts_with("https://") {
            let parsed = url::Url::parse(url).ok();
            let decorated = parsed.as_ref().is_some_and(|url| {
                !url.username().is_empty() || url.password().is_some() || url.fragment().is_some()
            });
            if decorated {
                errors.insert(
                    "url".into(),
                    "Remove userinfo and #fragment from the URL.".into(),
                );
            } else if aos_hub_model::url_guard::is_safe_remote_url(url).is_err() {
                errors.insert(
                    "url".into(),
                    "Public HTTPS URL required (no private or local addresses).".into(),
                );
            }
        }
        let reference = values.get("secret_version_ref");
        if !reference.is_empty()
            && let Some(problem) = reference_problem(reference)
        {
            errors.insert("secret_version_ref".into(), problem.into());
        }
        let fingerprint = values.get("fingerprint");
        if !fingerprint.is_empty() && !is_fingerprint(fingerprint) {
            errors.insert(
                "fingerprint".into(),
                "Invalid SHA-256 fingerprint. Enter 64 hex characters.".into(),
            );
        }
        if list(cx).await?.len() >= LIMIT {
            errors.insert(
                "limit".into(),
                format!("Limit of {LIMIT} webhooks reached. Delete one first."),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let url = values.get("url");
        let chosen = selected_events(values);
        let duplicate = list(cx).await?.iter().any(|webhook| webhook.url == url);
        let response = cx
            .svc
            .plan_create_webhook(
                cx.auth(),
                pb::PlanCreateWebhookRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    url: url.to_string(),
                    events: chosen.clone(),
                    idempotency_key: key.to_string(),
                    secret_version_ref: values.get("secret_version_ref").to_string(),
                    credential_fingerprint: values.get("fingerprint").to_lowercase(),
                    expected_resource_version: String::new(),
                },
            )
            .await?;
        let shown = if chosen.is_empty() {
            "All events (including future types)".to_string()
        } else {
            chosen
                .iter()
                .map(|event| events::label(event))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let mut review = Review::planned(response, format!("add webhook for {url}."))?
            .change(Change::add("URL", url))
            .change(Change::add("Events", shown))
            .change(Change::add(
                "Secret reference",
                values.get("secret_version_ref"),
            ))
            .consequence("Delivers future matching events only.")
            .consequence("Payloads include registry, release, and configuration metadata.")
            .confirm("Add webhook");
        if duplicate {
            review = review.warning(
                "Another webhook targets this URL; duplicate deliveries will occur unless removed.",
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
            .apply_create_webhook(cx.auth(), confirm!(confirmed, ApplyWebhookMutationRequest))
            .await?;
        Ok(Receipt::done("Webhook added", cx.page_href("webhooks")))
    }
}

async fn load(cx: &Cx, values: &Values) -> Result<pb::Webhook, PageError> {
    let id = values.integer("id").ok_or(PageError::NotFound)?;
    list(cx)
        .await?
        .into_iter()
        .find(|webhook| webhook.id == id)
        .ok_or(PageError::NotFound)
}

/// Deletes a webhook.
pub(super) struct DeleteWebhook;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteWebhook {
    fn meta(&self) -> Meta {
        Meta {
            key: "webhook-delete",
            permission: "members.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let webhook = load(cx, values).await?;
        Ok(Form::new("Delete webhook", cx.page_href("webhooks")).step(
            Step::new("")
                .aside(ui::facts(&[
                    ("URL", html! { (webhook.url) }),
                    ("Events", html! { (summarize(&webhook.events)) }),
                ]))
                .field(Field::hidden("id", webhook.id.to_string()))
                .field(Field::hidden("version", webhook.resource_version)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let webhook = load(cx, values).await?;
        let response = cx
            .svc
            .plan_delete_webhook(
                cx.auth(),
                pb::PlanDeleteWebhookRequest {
                    id: webhook.id,
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, format!("delete webhook for {}.", webhook.url))?
            .change(Change::remove("URL", &webhook.url))
            .change(Change::remove("Events", summarize(&webhook.events)))
            .consequence("Stops event delivery and drops queued retries.")
            .confirm("Delete webhook");
        // The service's warning is the last consequence in its own terms.
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_delete_webhook(cx.auth(), confirm!(confirmed, ApplyWebhookMutationRequest))
            .await?;
        Ok(Receipt::done("Webhook deleted", cx.page_href("webhooks")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_is_sent_as_an_empty_selection() {
        let all = Values::from_body(b"which=all&events=release.published");
        assert!(selected_events(&all).is_empty());
        let some = Values::from_body(b"which=some&events=release.published");
        assert_eq!(selected_events(&some), ["release.published"]);
    }

    #[test]
    fn a_pasted_secret_is_refused_as_a_reference() {
        assert!(reference_problem("hunter2").is_some());
        assert!(reference_problem("vault://hub/webhook/v1").is_none());
        assert!(!is_fingerprint("hunter2"));
        assert!(is_fingerprint(&"a1".repeat(32)));
    }

    #[test]
    fn long_selections_are_summarized() {
        assert_eq!(summarize(&[]), "Everything");
        let many =
            ["release.published", "channel.advanced", "index.completed"].map(ToString::to_string);
        assert_eq!(summarize(&many), "Release published, and 2 more");
    }
}
