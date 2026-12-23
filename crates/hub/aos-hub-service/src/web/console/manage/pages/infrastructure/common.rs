//! Shared helpers for infrastructure pages and forms.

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

/// Slices one page out of a complete list and renders pagination links.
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

/// Renders a badge when a resource is owned by another scope.
pub(super) fn shared_badge(estate: &Estate, owner: &str) -> Html {
    html! {
        @if !estate.owns(owner) { " " (ui::badge(Tone::Quiet, "Shared")) }
    }
}

/// Notes that a shared resource is read-only in this scope.
pub(super) fn shared_note(estate: &Estate, owner: &str, kind: Kind) -> Html {
    html! {
        @if !estate.owns(owner) {
            (ui::note(Tone::Quiet, "Shared resource", html! {
                p { "Only the owning scope can modify this " (kind.noun()) "." }
            }))
        }
    }
}

/// Renders collapsed technical metadata for a resource.
///
/// # Errors
///
/// Returns a failure to resolve the owner scope name.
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
        ("Version", html! { code { (version) } }),
    ];
    if created > 0 {
        rows.push(("Created", ui::time(created)));
        rows.push(("Updated", ui::time(updated)));
    }
    rows.extend(extra);
    Ok(html! {
        details.panel { summary { "Technical details" } (ui::facts(&rows)) }
    })
}

/// Optional permanent ID field for infrastructure resources.
pub(super) fn id_field(_kind: Kind) -> Field {
    Field::text("permanent_id", "Permanent ID")
        .hint("Immutable API/CLI ID; never reusable, even after deletion. Auto-generated if blank.")
}

/// Validates a submitted permanent ID.
pub(super) fn check_id(values: &Values, errors: &mut Errors) {
    if let Some(problem) = id_problem(values.get("permanent_id")) {
        errors.insert("permanent_id".to_string(), problem.to_string());
    }
}

/// Draws the request path across domain, endpoint, gateway, and storage.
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
        "Delivery path",
        &[
            stop("Domain", domain),
            stop("Endpoint", endpoint),
            stop("Gateway", gateway),
            stop("Storage", storage),
        ],
    )
}

/// Checkbox group selecting which consumers keep access on a new generation.
///
/// # Errors
///
/// Returns a failure to resolve consumer scope names.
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
        Field::checks("carry", "Carry forward grants", choices)
            .hint("Unchecked consumers stay pinned to the previous version.")
            .selected(keys),
    ))
}

/// Summarizes live dependencies across grants.
pub(super) fn usage(shared: &[pb::ConsumerScopeGrant]) -> Html {
    html! { (pins::summary(&pins::live(shared))) }
}

/// Loads recent verification operations for a resource, newest first.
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

/// Returns an operation's state string.
pub(super) fn operation_state(operation: &pb::OperationDetail) -> &str {
    operation
        .operation
        .as_ref()
        .map_or("", |found| found.state.as_str())
}

/// Renders `"Unset"` when `value` is empty.
pub(super) fn or_unset(value: &str) -> Html {
    html! {
        @if value.is_empty() { span.dim { "Unset" } } @else { (value) }
    }
}

/// Normalizes internal service warnings for operator review screens.
pub(super) fn plain_warnings(warnings: &mut Vec<String>) {
    warnings.retain(|warning| !warning.contains("begins only after apply"));
    for warning in warnings {
        if warning.contains("cleartext") || warning.contains("plain HTTP") {
            *warning = "Unencrypted HTTP traffic can be intercepted. Use HTTPS unless inside a private network policy.".to_string();
        } else if warning.contains("verification is queued separately") {
            *warning = "Domain remains unverified until you run Verify.".to_string();
        }
    }
}
