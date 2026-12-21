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
                html! { (webhook.url) small { "Signed with " code { (webhook.secret_version_ref) } } },
                html! { (summarize(&webhook.events)) },
                html! {
                    @if webhook.active { (ui::badge(Tone::Good, "On")) } @else { (ui::badge(Tone::Quiet, "Off")) }
                },
                html! { (ui::time(webhook.created_at)) },
                html! {
                    a href=(cx.action_href_with("webhook-create", &copy)) { "Copy" span.sr-only { " " (webhook.url) } }
                    " "
                    a href=(cx.action_href_with("webhook-delete", &[("id", &id)])) { "Delete" span.sr-only { " " (webhook.url) } }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Webhooks",
        &["Address", "Events", "Status", "Added", "Actions"],
        &rows,
        ui::empty(
            "No webhooks yet",
            "A webhook sends a message to an address of yours when something happens. Use it to start a deployment after a release, or to post in your team's chat.",
            Some(create.clone()),
        ),
    );
    let body = html! {
        (ui::filterable("webhooks", rows.len(), table))
        @if !rows.is_empty() {
            p.dim { "To change a webhook, copy it with the new settings, then delete the old one." }
        }
        (receiving())
    };
    Ok(Page::new("Webhooks", body)
        .lead("Tell other systems when something happens here.")
        .action_if(!rows.is_empty() && rows.len() < LIMIT, create))
}

/// Explains what a receiver gets, since the Hub cannot send a test message.
fn receiving() -> maud::Html {
    ui::section(
        "Receiving webhooks",
        "What your system gets, and how to be sure it came from this Hub.",
        html! {
            ul {
                li { "Each event is a POST request with a JSON body. Its type is in " code { "X-AOS-Event" } "." }
                li { "Answer with a 2xx status quickly, and do slow work afterwards. The Hub tries again a few times over about ten minutes, then gives up." }
                li { "The same event can arrive twice. " code { "X-AOS-Delivery-ID" } " is the same both times." }
                li {
                    "Check " code { "X-AOS-Signature" } " before trusting a message. It's " code { "sha256=" }
                    " followed by the HMAC-SHA256 of the exact body, keyed with your secret, in hexadecimal."
                }
            }
        },
    )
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
            "Use the form provider://namespace/name/version, like vault://hub/webhook/v1. Enter where the secret is stored, not the secret itself.",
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
        Ok(Form::new("Add a webhook", cx.page_href("webhooks"))
            .intro("The Hub sends a signed message to your address whenever something you choose happens.")
            .step(
                Step::new("Address").about("The system that should hear about events.").field(
                    Field::text("url", "Receiving address")
                        .hint("Messages are sent here. It has to be a public https:// address.")
                        .placeholder("https://ci.example.com/hooks/hub")
                        .required()
                        .rule(Rule::HttpsUrl)
                        .rule(Rule::MaxLength(2048)),
                ),
            )
            .step(
                Step::new("Events")
                    .about("Choose only what your system acts on. You'll get fewer messages to sort through.")
                    .field(
                        Field::cards(
                            "which",
                            "What should it hear about?",
                            vec![
                                Choice::new("some", "Chosen events").about("Releases and security alerts are selected to start with."),
                                Choice::new("all", "Everything").about("Including kinds of events added in the future."),
                            ],
                        )
                        .value("some")
                        .required(),
                    )
                    .field(
                        Field::checks("events", "Events", events::choices(&supported))
                            .selected(events::RECOMMENDED.iter().map(ToString::to_string).collect())
                            .required()
                            .when("which", &["some"]),
                    ),
            )
            .step(
                Step::new("Signing secret")
                    .about("Messages are signed with a secret only you and the Hub know, so your system can tell them from forgeries. Store it where this Hub reads its secrets. If you don't know where that is, ask the Hub's operator.")
                    .aside(html! {
                        details.technical {
                            summary { "Create a secret and its fingerprint" }
                            p { "Create the secret, and store exactly this value:" }
                            (ui::copyable("SECRET=$(openssl rand -hex 32); printf '%s' \"$SECRET\""))
                            p { "Then calculate its fingerprint:" }
                            (ui::copyable("printf '%s' \"$SECRET\" | openssl dgst -sha256 -r"))
                        }
                    })
                    .field(
                        Field::text("secret_version_ref", "Secret location")
                            .hint("Where the secret is stored, like vault://hub/webhook/v1. Never paste the secret itself.")
                            .help("The form is provider://namespace/name/version. The provider is vault, worker, native, or secret, depending on how this Hub is set up. The version is “v” and a number, and makes sure a changed secret is never used by surprise.")
                            .placeholder("vault://hub/webhook/v1")
                            .required(),
                    )
                    .field(
                        Field::text("fingerprint", "Secret fingerprint")
                            .hint("The SHA-256 of the secret: 64 characters, 0 to 9 and a to f. The Hub compares it, to catch a mix-up before anything is sent.")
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
                    "Remove the user name, password, or “#” part. The signature proves who sent a message.".into(),
                );
            } else if aos_hub_model::url_guard::is_safe_remote_url(url).is_err() {
                errors.insert(
                    "url".into(),
                    "The Hub can't send to a private or local address. Use a public one.".into(),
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
                "This isn't a SHA-256 fingerprint. It has exactly 64 characters, 0 to 9 and a to f."
                    .into(),
            );
        }
        if list(cx).await?.len() >= LIMIT {
            errors.insert(
                "limit".into(),
                format!("You already have {LIMIT} webhooks, the most allowed. Delete one first."),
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
            "Everything, including kinds added later".to_string()
        } else {
            chosen
                .iter()
                .map(|event| events::label(event))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let mut review = Review::planned(response, format!("send events to {url}."))?
            .change(Change::add("Address", url))
            .change(Change::add("Events", shown))
            .change(Change::add(
                "Signed with",
                values.get("secret_version_ref"),
            ))
            .consequence("Messages start with the next matching event. Earlier ones aren't sent.")
            .consequence("Messages name your registries, releases, and settings. Send them only to systems you trust.")
            .confirm("Add webhook");
        if duplicate {
            review = review.warning(
                "Another webhook already sends to this address. It gets events twice unless you delete the other one.",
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
        Ok(Form::new("Delete a webhook", cx.page_href("webhooks"))
            .field(Field::hidden("id", webhook.id.to_string()))
            .field(Field::hidden("version", webhook.resource_version)))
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
        let mut review =
            Review::planned(response, format!("stop sending events to {}.", webhook.url))?
                .change(Change::remove("Webhook", &webhook.url))
                .change(Change::remove("Events", summarize(&webhook.events)))
                .consequence("Whatever acts on these messages stops being told.")
                .consequence("Messages that are still waiting to be sent are dropped.")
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
