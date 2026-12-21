//! Pieces that every infrastructure page and form shares.

use aos_hub_api as pb;
use maud::{Html, html};

use super::estate::{Directory, Estate, Kind, id_problem};
use super::grants;
use super::pins;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Choice, Errors, Field};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop};

/// Cuts one page out of a complete list and links to its neighbours.
pub(super) fn page_of<'a, T>(cx: &Cx, items: &'a [T]) -> (&'a [T], Html) {
    let size = PAGE_SIZE as usize;
    let last = items.len().div_ceil(size).max(1);
    let current = cx
        .query
        .integer("page")
        .and_then(|page| usize::try_from(page).ok())
        .map_or(1, |page| page.clamp(1, last));
    let start = (current - 1) * size;
    let shown = &items[start..items.len().min(start + size)];

    let first = (current > 1).then(|| cx.here_with(&[]));
    let next = (current < last).then(|| cx.here_with(&[("page", &(current + 1).to_string())]));
    (shown, ui::pager(first.as_deref(), next.as_deref()))
}

/// Marks something another organization or the Hub shares with this scope.
pub(super) fn shared_badge(estate: &Estate, owner: &str) -> Html {
    html! {
        @if !estate.owns(owner) { " " (ui::badge(Tone::Quiet, "Shared with you")) }
    }
}

/// Explains why a shared resource offers no changes.
pub(super) fn shared_note(estate: &Estate, owner: &str, kind: Kind) -> Html {
    html! {
        @if !estate.owns(owner) {
            (ui::note(Tone::Quiet, "Shared with you", html! {
                p { "You can use this " (kind.noun()) ", but only its owner can change it." }
            }))
        }
    }
}

/// Renders the technical details that support and automation need.
///
/// # Errors
///
/// Returns a failure to name the owner.
pub(super) async fn technical(
    cx: &Cx,
    estate: &Estate,
    id: &str,
    owner: &str,
    version: &str,
    (created, updated): (i64, i64),
    extra: Vec<(&'static str, Html)>,
) -> Result<Html, PageError> {
    let directory = Directory::load(cx, &estate.scope, &[owner.to_string()]).await?;
    let mut rows = vec![
        ("Permanent ID", ui::copyable(id)),
        ("Owner", html! { (directory.name(owner)) }),
        ("Record version", html! { code { (version) } }),
    ];
    // Built-in resources were never created by anyone.
    if created > 0 {
        rows.push(("Created", ui::time(created)));
        rows.push(("Last changed", ui::time(updated)));
    }
    rows.extend(extra);
    Ok(html! {
        details.panel { summary { "Technical details" } (ui::facts(&rows)) }
    })
}

/// Lets someone who automates against the API choose a permanent ID.
pub(super) fn id_field(kind: Kind) -> Field {
    Field::text("permanent_id", "Permanent ID")
        .hint("Leave blank unless your automation needs to know it in advance.")
        .help(format!(
            "The API and command line refer to this {} by its permanent ID. It can never be changed or used again, even after deletion. The Hub makes one from the name when you leave this blank.",
            kind.noun()
        ))
}

/// Adds a correction for an unusable permanent ID.
pub(super) fn check_id(values: &Values, errors: &mut Errors) {
    if let Some(problem) = id_problem(values.get("permanent_id")) {
        errors.insert("permanent_id".to_string(), problem.to_string());
    }
}

/// Draws how a download reaches storage.
///
/// Stops left as `None` still have to be set up.
pub(super) fn request_path(
    domain: Option<(&str, Tone)>,
    endpoint: Option<(&str, Tone)>,
    gateway: Option<(&str, Tone)>,
    storage: Option<(&str, Tone)>,
) -> Html {
    let stop = |role: &str, value: Option<(&str, Tone)>| {
        value.map_or_else(
            || Stop::missing(role),
            |(name, tone)| Stop::new(role, name, tone),
        )
    };
    viz::path(
        "How a download reaches your files",
        &[
            stop("Domain", domain),
            stop("Endpoint", endpoint),
            stop("Gateway", gateway),
            stop("Storage", storage),
        ],
    )
}

/// Asks which consumers keep access when a new version is made.
///
/// Access to endpoints and gateways is granted per version, so silently
/// dropping someone here would break them later.
///
/// # Errors
///
/// Returns a failure to name the consumers.
pub(super) async fn carry_field(
    cx: &Cx,
    estate: &Estate,
    shared: &[pb::ConsumerScopeGrant],
) -> Result<Option<Field>, PageError> {
    let keys: Vec<String> = grants::explicit(shared)
        .map(|grant| grant.consumer_scope_key.clone())
        .collect();
    if keys.is_empty() {
        return Ok(None);
    }
    let directory = Directory::load(cx, &estate.scope, &keys).await?;
    let choices = keys
        .iter()
        .map(|key| Choice::new(key, directory.name(key)))
        .collect();
    Ok(Some(
        Field::checks("carry", "Keep sharing the new version with", choices)
            .hint("Anyone you leave out keeps the old version but can't use the new one.")
            .selected(keys),
    ))
}

/// Renders what currently relies on a resource, when anything does.
pub(super) fn usage(shared: &[pb::ConsumerScopeGrant]) -> Html {
    html! { (pins::summary(&pins::live(shared))) }
}

/// Loads the latest background checks of a resource, newest first.
///
/// A check that never reached its target leaves no trace on the resource
/// itself, so pages look here to tell "failed" from "never tried".
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn recent_checks(
    cx: &Cx,
    target: pb::operation_resource_ref::Target,
) -> Result<Vec<pb::OperationDetail>, RpcError> {
    let mut operations = cx
        .svc
        .list_operations(
            cx.auth(),
            pb::ListOperationsRequest {
                target: Some(pb::OperationResourceRef {
                    target: Some(target),
                }),
                page_size: PAGE_SIZE,
                ..Default::default()
            },
        )
        .await?
        .operations;
    operations.sort_by_key(|operation| {
        let created = operation
            .operation
            .as_ref()
            .map_or(0, |found| found.created_at);
        std::cmp::Reverse(created)
    });
    Ok(operations)
}

/// Returns the state of an operation, such as `running` or `failed`.
pub(super) fn operation_state(operation: &pb::OperationDetail) -> &str {
    operation
        .operation
        .as_ref()
        .map_or("", |found| found.state.as_str())
}

/// Turns an empty string into "Not set" so that a fact is never blank.
pub(super) fn or_unset(value: &str) -> Html {
    html! {
        @if value.is_empty() { span.dim { "Not set" } } @else { (value) }
    }
}

/// Replaces wording from the service that assumes knowledge of its internals.
pub(super) fn plain_warnings(warnings: &mut Vec<String>) {
    // True of every reviewed change, so it warns about nothing.
    warnings.retain(|warning| !warning.contains("begins only after apply"));
    for warning in warnings {
        if warning.contains("cleartext") || warning.contains("plain HTTP") {
            *warning = "Anyone on the network path can read or change what is sent over HTTP. Use HTTPS unless this address is only reachable through a protected network.".to_string();
        } else if warning.contains("verification is queued separately") {
            *warning = "The domain counts as unverified until you check it again.".to_string();
        }
    }
}
