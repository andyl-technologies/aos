//! Drafts that wait for a signature, and every settings change on record.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::{count, diff, tabs};
use crate::web::console::manage::actors::Actors;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, with_query};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Views of the page, in the order shown.
const VIEWS: &[(&str, &str)] = &[("", "Change requests"), ("all", "All settings changes")];

/// Returns the link to one recorded change.
pub(super) fn change_href(cx: &Cx, id: &str) -> String {
    with_query(&cx.page_href("changes"), &[("change", id)])
}

/// Shows change requests, all recorded changes, or one of them.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let change = cx.query.get("change");
    if !change.is_empty() {
        return detail(cx, change).await;
    }
    let content = if cx.query.get("view") == "all" {
        recorded(cx).await?
    } else {
        requests(cx).await?
    };
    Ok(Page::new(
        "Change requests",
        html! { (tabs(cx, "view", VIEWS)) (content) },
    )
    .lead("Changes to signed configuration start as a draft. Someone with a trusted signing key reviews the draft and merges it."))
}

async fn load_requests(
    cx: &Cx,
    page_token: &str,
) -> Result<pb::ListChangeRequestsResponse, PageError> {
    Ok(cx
        .svc
        .list_change_requests(
            cx.auth(),
            pb::ListChangeRequestsRequest {
                slug: cx.registry_slug()?.to_string(),
                page_size: PAGE_SIZE,
                page_token: page_token.to_string(),
            },
        )
        .await?)
}

async fn requests(cx: &Cx) -> Result<Html, PageError> {
    let response = load_requests(cx, cx.query.get("page")).await?;
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = cx.query.contains("page").then(|| cx.here_with(&[]));
    let actors = Actors::load(
        cx,
        response
            .change_requests
            .iter()
            .map(|request| request.actor_label.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = response
        .change_requests
        .iter()
        .map(|request| {
            let files = u64::try_from(request.file_diffs.len()).unwrap_or(u64::MAX);
            vec![
                html! { a href=(change_href(cx, &request.change_id)) { (title(&request.summary)) } },
                state(&request.status),
                html! { (count(files, "file", "files")) },
                html! { (actors.name(&request.actor_label)) },
                html! { (ui::time(request.created_at)) },
            ]
        })
        .collect();
    Ok(html! {
        (ui::table("Change requests", &["Change", "Status", "Affects", "Proposed by", "When"], &rows, ui::empty(
            "No change requests",
            "Editing the registry's details or its binary caches creates one.",
            None,
        )))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

async fn recorded(cx: &Cx) -> Result<Html, PageError> {
    let response = cx
        .svc
        .list_changesets(
            cx.auth(),
            pb::ListChangesetsRequest {
                scope: cx.registry().await?.authorization_scope_key,
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("view", "all"), ("page", &response.next_page_token)]));
    let first = cx
        .query
        .contains("page")
        .then(|| cx.here_with(&[("view", "all")]));
    let actors = Actors::load(
        cx,
        response
            .changesets
            .iter()
            .map(|change| change.actor_label.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = response
        .changesets
        .iter()
        .map(|change| {
            vec![
                html! { a href=(change_href(cx, &change.change_id)) { (title(&change.summary)) } },
                state(&change.status),
                html! { (actors.name(&change.actor_label)) },
                html! { (ui::time(change.created_at)) },
                html! { (ui::time(change.applied_at)) },
            ]
        })
        .collect();
    Ok(html! {
        (ui::table("Settings changes", &["Change", "Status", "Made by", "When", "Took effect"], &rows, ui::empty(
            "No settings changes yet",
            "Reviewed changes to this registry's settings are listed here.",
            None,
        )))
        (ui::pager(first.as_deref(), next.as_deref()))
        p { a href=(cx.page_href("audit")) { "Open the audit log" } " for a record of everything that happened." }
    })
}

/// Names a change. The service summarizes edits of signed files the way a
/// commit message would, which says little to anyone else.
fn title(summary: &str) -> &str {
    if summary.trim().is_empty() {
        "Untitled change"
    } else if summary.starts_with("config: edit registry.toml") {
        "Change registry settings"
    } else if summary.starts_with("config: edit keys.toml") {
        "Change trusted signing keys"
    } else {
        summary
    }
}

fn state(status: &str) -> Html {
    match status {
        "draft" => ui::badge(Tone::Busy, "Waiting to be merged"),
        "applied" => ui::badge(Tone::Good, "In effect"),
        "reverted" => ui::badge(Tone::Quiet, "Undone"),
        other => ui::status(other),
    }
}

/// Finds a draft by walking the request list, which has no single-item read.
async fn find_request(cx: &Cx, id: &str) -> Result<Option<pb::ChangeRequest>, PageError> {
    let mut page_token = String::new();
    loop {
        let response = load_requests(cx, &page_token).await?;
        if let Some(request) = response
            .change_requests
            .into_iter()
            .find(|request| request.change_id == id)
        {
            return Ok(Some(request));
        }
        if response.next_page_token.is_empty() || response.next_page_token == page_token {
            return Ok(None);
        }
        page_token = response.next_page_token;
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let response = cx
        .svc
        .get_changeset(
            cx.auth(),
            pb::GetChangesetRequest {
                change_id: id.to_string(),
            },
        )
        .await?;
    let change = response.changeset.ok_or(PageError::NotFound)?;
    // Change IDs are global, so a link must not cross registries.
    if change.scope != cx.registry().await?.authorization_scope_key {
        return Err(PageError::NotFound);
    }
    let request = find_request(cx, id).await?;
    let actors = Actors::load(cx, vec![change.actor_label.as_str()]).await?;
    let waiting = change.status == "draft";
    let body = html! {
        p { a href=(cx.here_with(&[])) { "All change requests" } }
        (ui::facts(&[
            ("Status", state(&change.status)),
            ("Proposed by", html! { (actors.name(&change.actor_label)) }),
            ("When", ui::time(change.created_at)),
            ("Took effect", ui::time(change.applied_at)),
            ("Undone by", html! {
                @if change.reverted_by_change_id.is_empty() { span.dim { "Nothing" } }
                @else { a href=(change_href(cx, &change.reverted_by_change_id)) { "A later change" } }
            }),
        ]))
        @if let Some(request) = &request {
            (ui::section("What it changes", "Lines that start with + are added, and lines that start with - are removed.", html! {
                @for file in &request.file_diffs {
                    h3.diff-file { (file.path) }
                    (diff(&file.diff))
                }
                @if request.file_diffs.is_empty() { p.dim { "No file differences were recorded." } }
            }))
            @if waiting { (merge_steps(request)) }
        } @else {
            (field_changes(&response.revisions))
        }
    };
    Ok(Page::new(title(&change.summary).to_string(), body))
}

fn merge_steps(request: &pb::ChangeRequest) -> Html {
    let review = request
        .merge_command
        .replacen("apr change merge", "apr change show", 1);
    ui::section(
        "Accept it",
        "Accepting means signing the change with a trusted key, which only happens on the key holder's machine.",
        html! {
            ol {
                li { "Check it against the live version." (ui::copyable(&review)) }
                li { "Sign and merge it." (ui::copyable(&request.merge_command)) }
            }
            p.dim {
                "Replace " code { "<configured-registry>" } " with the name you gave this registry in your local "
                code { "apr" } " configuration."
            }
            (ui::note(Tone::Quiet, "Don't want this change?", html! {
                p { "Leave it unmerged. A draft never affects visitors, and proposing a newer change doesn't require closing this one." }
            }))
            details.technical {
                summary { "Technical details" }
                (ui::facts(&[
                    ("Change ID", html! { code { (request.change_id) } }),
                    ("Draft branch", html! { code { (request.git_ref) } }),
                    ("Draft version", ui::hash(&request.git_commit)),
                ]))
            }
        },
    )
}

fn field_changes(revisions: &[pb::Revision]) -> Html {
    ui::section(
        "What it changed",
        "",
        html! {
            @if revisions.is_empty() { p.dim { "No field-level details were recorded." } }
            @for revision in revisions {
                h3 { (ui::humanize(&revision.op)) " " (ui::humanize(&revision.object_type).to_lowercase()) }
                @let rows: Vec<_> = revision.diffs.iter().map(|field| vec![
                    html! { (ui::humanize(&field.field)) },
                    html! { @if field.old.is_empty() { span.dim { "Not set" } } @else { (field.old) } },
                    html! { @if field.new.is_empty() { span.dim { "Not set" } } @else { (field.new) } },
                ]).collect();
                (ui::table("Changed fields", &["Setting", "Before", "After"], &rows, html! { p.dim { "No fields changed." } }))
            }
        },
    )
}
