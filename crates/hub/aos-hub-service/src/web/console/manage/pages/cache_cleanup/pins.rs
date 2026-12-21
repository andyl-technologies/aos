//! Pins: keeping single objects by hand, forever or until a date.

use aos_hub_api as pb;
use aos_hub_model::clock::now_unix_secs;
use maud::{Html, html};

use super::super::cache::shared::{
    FULL_PAGE, bytes, find_object, object_link, search_text, store_hash,
};
use super::retention::MANAGE;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// How long a temporary pin lasts unless someone chooses otherwise.
const DEFAULT_LENGTH: i64 = 90 * 86_400;

/// Longest accepted pin, which also keeps date arithmetic in range.
const MAX_LENGTH: i64 = 100 * 365 * 86_400;

/// Renders the list of pins.
pub(super) async fn section(cx: &Cx) -> Result<Html, PageError> {
    let page = cx.query.get("pins");
    let request = pb::ListRetentionRootsRequest {
        cache_id: cx.cache_slug()?.to_string(),
        page_size: PAGE_SIZE,
        page_token: page.to_string(),
    };
    let found = cx.svc.list_retention_roots(cx.auth(), request).await?;
    let can_manage = cx.allows(MANAGE);

    let mut rows = Vec::with_capacity(found.roots.len());
    for pin in found.roots.iter().filter(|pin| pin.deleted_at.is_none()) {
        rows.push(row(cx, pin, can_manage).await?);
    }
    let add = html! {
        @if can_manage { (ui::button_secondary("Pin an object", &cx.action_href("pin-add"))) }
    };
    let empty = ui::empty(
        "Nothing is pinned",
        "Pin an object to keep it no matter what the rules say, such as a build you're still investigating.",
        None,
    );
    let first = (!page.is_empty()).then(|| cx.here_with(&[]));
    let next = (!found.next_page_token.is_empty())
        .then(|| cx.here_with(&[("pins", &found.next_page_token)]));

    Ok(ui::section_with(
        "Pins",
        "Single objects kept by hand, along with everything they need.",
        add,
        html! {
            (ui::table("Pins", &["Object", "Why", "Until", "Pinned by", ""], &rows, empty))
            (ui::pager(first.as_deref(), next.as_deref()))
        },
    ))
}

/// Reports whether any pin still protects an object.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn any(cx: &Cx) -> Result<bool, PageError> {
    let slug = cx.cache_slug()?;
    let pins = collect(|page_token| async move {
        let request = pb::ListRetentionRootsRequest {
            cache_id: slug.to_string(),
            page_size: FULL_PAGE,
            page_token,
        };
        let page = cx.svc.list_retention_roots(cx.auth(), request).await?;
        Ok::<_, RpcError>((page.roots, page.next_page_token))
    })
    .await?;
    let now = now_unix_secs();
    Ok(pins.iter().any(|pin| {
        pin.deleted_at.is_none()
            && (pin.current_lease.is_none()
                || active_lease(pin).is_some_and(|lease| lease.expires_at > now))
    }))
}

async fn row(
    cx: &Cx,
    pin: &pb::ManualRetentionRoot,
    can_manage: bool,
) -> Result<Vec<Html>, PageError> {
    let object = find_object(cx, &pin.store_hash).await?;
    let name = object.as_ref().map_or("", |object| &object.store_name);
    let link = |key: &str| cx.action_href_with(key, &[("pin", &pin.root_id)]);
    let temporary = active_lease(pin).is_some();

    Ok(vec![
        html! {
            (object_link(cx, &pin.store_hash, name))
            // A pin on something absent stops every cleanup, so it stands out.
            @if object.is_none() { (ui::badge(Tone::Bad, "Not in this cache, blocks cleanup")) }
        },
        html! { (pin.reason) },
        until(pin),
        html! { (creator(cx, &pin.created_by).await) " " span.dim { (ui::time(pin.created_at)) } },
        html! { @if can_manage {
            @if temporary {
                a href=(link("pin-extend")) { "Extend" } " · "
                a href=(link("pin-expire")) { "Expire now" } " · "
            }
            a href=(link("pin-remove")) { "Remove" }
        } },
    ])
}

/// Names who made a pin.
///
/// Pins made in the browser record a session identity that means nothing to a
/// reader. The service doesn't publish other people's addresses, so only the
/// viewer's own pins are resolved further.
async fn creator(cx: &Cx, created_by: &str) -> String {
    if created_by.is_empty() {
        return "Hidden".into();
    }
    let Some(user) = created_by.strip_prefix("browser-session-") else {
        return created_by.to_string();
    };
    let email = match user.parse() {
        Ok(user) => cx.deps.db.user_email(user).await.ok().flatten(),
        Err(_) => None,
    };
    if email.is_some_and(|email| email == cx.email) {
        "You".into()
    } else {
        "Another person".into()
    }
}

/// Returns the lease that still protects a temporary pin.
fn active_lease(pin: &pb::ManualRetentionRoot) -> Option<&pb::RetentionLease> {
    pin.current_lease
        .as_ref()
        .filter(|lease| lease.state == "active")
}

fn until(pin: &pb::ManualRetentionRoot) -> Html {
    match &pin.current_lease {
        None => html! { "Someone removes it" },
        Some(lease) if lease.state == "active" && lease.expires_at > now_unix_secs() => {
            ui::time(lease.expires_at)
        }
        Some(_) => ui::badge(Tone::Quiet, "Expired, no longer kept"),
    }
}

/// Describes when a pin ends, for reviews.
fn until_text(expires_at: Option<i64>) -> String {
    expires_at.map_or_else(
        || "Until someone removes it".to_string(),
        |time| {
            format!(
                "{} UTC ({})",
                ui::utc(time).replace('T', " ").trim_end_matches('Z'),
                ui::relative(time, now_unix_secs())
            )
        },
    )
}

/// Loads the live pin that a change acts on.
async fn existing(cx: &Cx, values: &Values) -> Result<pb::ManualRetentionRoot, PageError> {
    let request = pb::GetRetentionRootRequest {
        cache_id: cx.cache_slug()?.to_string(),
        root_id: values.get("pin").to_string(),
    };
    cx.svc
        .get_retention_root(cx.auth(), request)
        .await?
        .root
        .filter(|pin| pin.deleted_at.is_none())
        .ok_or(PageError::NotFound)
}

/// Names a pinned object as well as its record allows.
async fn pinned_name(cx: &Cx, pin: &pb::ManualRetentionRoot) -> Result<String, PageError> {
    Ok(find_object(cx, &pin.store_hash)
        .await?
        .map(|object| object.store_name)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| pin.store_hash.clone()))
}

fn length_field() -> Field {
    Field::duration("length", "Keep it for")
        .base_units(DEFAULT_LENGTH)
        .required()
}

/// Checks a pin's length and turns it into an expiry time.
fn expiry(values: &Values) -> Result<i64, String> {
    match values.quantity("length") {
        Some(length @ 1..=MAX_LENGTH) => Ok(now_unix_secs().saturating_add(length)),
        Some(0) => Err("Enter at least 1.".to_string()),
        Some(_) => {
            Err("Enter less than 100 years, or keep it until someone removes it.".to_string())
        }
        None => Err("Enter a whole number.".to_string()),
    }
}

/// Starts a review whose cautions this page words itself.
fn review_of(response: pb::TopologyPlanResponse, summary: String) -> Result<Review, ActionError> {
    let mut review = Review::planned(response, summary)?;
    review.warnings.clear();
    Ok(review)
}

/// Pins one object.
pub(super) struct AddPin;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddPin {
    fn meta(&self) -> Meta {
        Meta {
            key: "pin-add",
            permission: MANAGE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let lengths = vec![
            Choice::new("limited", "For a limited time").about(
                "Recommended. The pin ends by itself, so forgotten pins don't fill the cache.",
            ),
            Choice::new("forever", "Until someone removes it")
                .about("For builds you must be able to reproduce or audit."),
        ];
        Ok(Form::new("Pin an object", cx.page_href("retention"))
            .intro("A pinned object and everything it needs survive every cleanup.")
            .field(
                Field::combobox("object", "Object")
                    .hint("Start typing a name, or paste a /nix/store path.")
                    .required(),
            )
            .field(
                Field::text("reason", "Why keep it?")
                    .hint("Helps whoever cleans up later decide whether it's still needed.")
                    .placeholder("Investigating the March crash")
                    .rule(Rule::MaxLength(500))
                    .required(),
            )
            .field(
                Field::cards("until", "How long?", lengths)
                    .value("limited")
                    .required(),
            )
            .field(length_field().when("until", &["limited"])))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let object = values.get("object");
        if !object.is_empty()
            && let Some(problem) = object_problem(cx, object).await?
        {
            errors.insert("object".into(), problem);
        }
        if values.get("until") == "limited"
            && values.contains("length")
            && let Err(problem) = expiry(values)
        {
            errors.insert("length".into(), problem);
        }
        Ok(errors)
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "object" {
            return Ok(Vec::new());
        }
        let request = pb::SearchCacheRequest {
            cache_id: cx.cache_slug()?.to_string(),
            query: search_text(query),
            page_size: 10,
            page_token: String::new(),
        };
        let found = cx.svc.search_cache(cx.auth(), request).await?;
        Ok(found
            .objects
            .into_iter()
            .map(|object| Suggestion {
                about: format!("{} · {}", bytes(object.file_size), object.store_hash),
                label: object.store_name,
                value: object.store_hash,
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let hash = store_hash(values.get("object"))
            .ok_or_else(|| ActionError::field("object", PASTE_ADVICE))?;
        let object = find_object(cx, &hash)
            .await?
            .ok_or_else(|| ActionError::field("object", ABSENT_ADVICE))?;
        let expires_at = if values.get("until") == "forever" {
            None
        } else {
            Some(expiry(values).map_err(|message| ActionError::field("length", message))?)
        };

        let reason = values.get("reason");
        let request = pb::PlanManualRetentionRootRequest {
            cache_id: cx.cache_slug()?.to_string(),
            store_hash: hash.clone(),
            reason: reason.to_string(),
            lease_until: expires_at,
            idempotency_key: key.to_string(),
            expected_resource_version: String::new(),
        };
        let response = cx
            .svc
            .plan_create_manual_retention_root(cx.auth(), request)
            .await?;
        let request = pb::CacheClosureRequest {
            cache_id: cx.cache_slug()?.to_string(),
            store_hash: hash,
        };
        let closure = cx.svc.cache_closure(cx.auth(), request).await?;

        let name = if object.store_name.is_empty() {
            object.store_hash
        } else {
            object.store_name
        };
        Ok(review_of(response, format!("pin {name}."))?
            .change(Change::add("Pinned object", name))
            .change(Change::add("Reason", reason))
            .change(Change::add("Kept", until_text(expires_at)))
            .consequence(format!(
                "The pin holds {}, including everything the object needs.",
                bytes(closure.total_size)
            ))
            .consequence("You can remove the pin at any time.")
            .confirm("Pin object"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .create_manual_retention_root(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done("Object pinned", cx.page_href("retention")))
    }
}

const PASTE_ADVICE: &str =
    "Choose an object from the list, or paste its full /nix/store path or 32-character hash.";
const ABSENT_ADVICE: &str =
    "This cache doesn't hold that object, so there's nothing to pin. Upload it first.";

async fn object_problem(cx: &Cx, input: &str) -> Result<Option<String>, PageError> {
    let Some(hash) = store_hash(input) else {
        return Ok(Some(PASTE_ADVICE.to_string()));
    };
    // The service accepts absent objects, but such a pin stops every cleanup.
    let stored = find_object(cx, &hash).await?.is_some();
    Ok((!stored).then(|| ABSENT_ADVICE.to_string()))
}

/// Changes when a temporary pin ends.
pub(super) struct ExtendPin;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ExtendPin {
    fn meta(&self) -> Meta {
        Meta {
            key: "pin-extend",
            permission: MANAGE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let pin = existing(cx, values).await?;
        let name = pinned_name(cx, &pin).await?;
        Ok(Form::new("Keep a pin longer", cx.page_href("retention"))
            .intro(format!("{name} is pinned because: {}", pin.reason))
            .field(Field::hidden("pin", pin.root_id))
            .field(length_field().hint(
                "Counted from now. A pin can only be made longer; to end it sooner, expire it.",
            )))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(match expiry(values) {
            Ok(_) => Errors::new(),
            Err(problem) => Errors::from([("length".to_string(), problem)]),
        })
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let pin = existing(cx, values).await?;
        let lease = active_lease(&pin).ok_or(PageError::NotFound)?;
        let expires_at = expiry(values).map_err(|message| ActionError::field("length", message))?;
        // The service plans a shorter pin but then refuses to apply it.
        if expires_at <= lease.expires_at {
            return Err(ActionError::field(
                "length",
                format!(
                    "This pin already lasts until {}. Enter a longer time, or expire the pin to end it sooner.",
                    until_text(Some(lease.expires_at)),
                ),
            ));
        }
        let request = pb::PlanRetentionLeaseRequest {
            cache_id: cx.cache_slug()?.to_string(),
            root_id: pin.root_id.clone(),
            lease_id: String::new(),
            expires_at: Some(expires_at),
            expected_resource_version: pin.resource_version.clone(),
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_renew_retention_lease(cx.auth(), request)
            .await?;

        let name = pinned_name(cx, &pin).await?;
        Ok(
            review_of(response, format!("keep {name} pinned for longer."))?
                .changes([Change::update(
                    "Kept until",
                    until_text(Some(lease.expires_at)),
                    until_text(Some(expires_at)),
                )])
                .confirm("Extend pin"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .renew_retention_lease(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done("Pin updated", cx.page_href("retention")))
    }
}

/// Ends a temporary pin early while keeping its record.
pub(super) struct ExpirePin;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ExpirePin {
    fn meta(&self) -> Meta {
        Meta {
            key: "pin-expire",
            permission: MANAGE,
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let pin = existing(cx, values).await?;
        Ok(Form::new("Expire pin now", cx.page_href("retention"))
            .field(Field::hidden("pin", pin.root_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let pin = existing(cx, values).await?;
        let lease = active_lease(&pin).ok_or(PageError::NotFound)?;
        let request = pb::PlanRevokeRetentionLeaseRequest {
            cache_id: cx.cache_slug()?.to_string(),
            lease_id: lease.lease_id.clone(),
            expected_resource_version: pin.resource_version.clone(),
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_revoke_retention_lease(cx.auth(), request)
            .await?;
        let name = pinned_name(cx, &pin).await?;
        Ok(review_of(response, format!("end the pin on {name} now."))?
            .changes([Change::update(
                "Kept until",
                until_text(Some(lease.expires_at)),
                "Now",
            )])
            .consequence("The pin stays in the list as expired, so its reason isn't lost. Its date can't be extended again.")
            .consequence(UNPINNED)
            .confirm("Expire pin"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .revoke_retention_lease(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done("Pin expired", cx.page_href("retention")))
    }
}

const UNPINNED: &str = "Unless a keep rule or another kept object still needs it, a later cleanup may delete the object.";

/// Removes a pin.
pub(super) struct RemovePin;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemovePin {
    fn meta(&self) -> Meta {
        Meta {
            key: "pin-remove",
            permission: MANAGE,
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let pin = existing(cx, values).await?;
        Ok(Form::new("Remove pin", cx.page_href("retention"))
            .field(Field::hidden("pin", pin.root_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let pin = existing(cx, values).await?;
        let request = pb::PlanDeleteManualRetentionRootRequest {
            cache_id: cx.cache_slug()?.to_string(),
            root_id: pin.root_id.clone(),
            expected_resource_version: pin.resource_version.clone(),
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_delete_manual_retention_root(cx.auth(), request)
            .await?;
        let name = pinned_name(cx, &pin).await?;
        Ok(review_of(response, format!("remove the pin on {name}."))?
            .change(Change::remove("Pinned object", name))
            .change(Change::remove("Reason", &pin.reason))
            .consequence(UNPINNED)
            .consequence(
                "Nothing is deleted now. You can pin the object again while it's still stored.",
            )
            .confirm("Remove pin"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_manual_retention_root(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        Ok(Receipt::done("Pin removed", cx.page_href("retention")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_lengths_must_be_positive_and_plausible() {
        let expiry = |body: &str| expiry(&Values::from_body(body.as_bytes()));
        assert!(expiry("length=30&length__unit=86400").is_ok());
        assert!(expiry("length=0&length__unit=86400").is_err());
        assert!(expiry("length=40000&length__unit=86400").is_err());
        assert!(expiry("length=soon").is_err());
    }
}
