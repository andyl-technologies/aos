//! History of the registry's signed configuration files.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::diff;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Characters that identify a commit well enough in a link.
const SHORT_COMMIT: usize = 10;

/// Shows the history, or the difference between two versions.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if cx.query.contains("to") || cx.query.contains("from") {
        return comparison(cx).await;
    }
    let response = cx
        .svc
        .git_log(
            cx.auth(),
            pb::GitLogRequest {
                slug: cx.registry_slug()?.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = cx.query.contains("page").then(|| cx.here_with(&[]));
    let current = cx.registry().await?.last_indexed_commit;
    let rows: Vec<_> = response
        .commits
        .iter()
        .map(|commit| commit_row(cx, commit, &current))
        .collect();
    let configure = cx.allows("registry.configure");
    Ok(Page::new("Configuration history", html! {
        (comparison_form(cx, &response.commits, &current))
        (ui::table("Versions", &["Version", "Author", "When", "Compare"], &rows, ui::empty(
            "No configuration yet",
            "The first published release creates it.",
            None,
        )))
        (ui::pager(first.as_deref(), next.as_deref()))
        @if !rows.is_empty() {
            (ui::note(Tone::Quiet, "Going back to an earlier version", html! {
                p { "Signed history is never rewritten. To undo a change, compare the versions, then make the opposite change. It becomes a new version on top."
                    @if configure {
                        " Start with " a href=(cx.action_href("details")) { "registry details" } " or " a href=(cx.page_href("caches")) { "binary caches" } "."
                    }
                }
            }))
        }
    })
    .lead("Every published version of the registry's configuration, newest first. Each one was signed by a trusted key."))
}

fn commit_row(cx: &Cx, commit: &pb::GitCommit, current: &str) -> Vec<Html> {
    let mut lines = commit.message.trim().lines();
    let title = lines.next().unwrap_or("No description").to_string();
    let details = lines.collect::<Vec<_>>().join("\n");
    let parent = commit.parents.first().map_or("", String::as_str);
    vec![
        html! {
            (title)
            @if commit.oid == current { " " (ui::badge(Tone::Good, "Live")) }
            small { code title=(commit.oid) { (short(&commit.oid)) } }
            @if !details.trim().is_empty() {
                details.technical { summary { "Full message" } pre { (details.trim()) } }
            }
        },
        html! { (commit.author) },
        html! { (ui::time(commit.when)) },
        html! {
            a href=(cx.here_with(&[("from", parent), ("to", &commit.oid)])) { "What changed" span.sr-only { " in " (short(&commit.oid)) } }
            @if !commit.change_id.is_empty() && cx.allows("audit.read") {
                small { a href=(super::changes::change_href(cx, &commit.change_id)) { "Change request" } }
            }
        },
    ]
}

fn comparison_form(cx: &Cx, commits: &[pb::GitCommit], current: &str) -> Html {
    if commits.len() < 2 {
        return html! {};
    }
    let selector = |name: &str, label: &str, selected: &str| {
        html! {
            div.field {
                label.field-label for=(format!("compare-{name}")) { (label) }
                select.input id=(format!("compare-{name}")) name=(name) {
                    @for commit in commits {
                        option value=(commit.oid) selected[commit.oid == selected] {
                            (short(&commit.oid)) " " (commit.message.lines().next().unwrap_or_default())
                        }
                    }
                }
            }
        }
    };
    let previous = commits.get(1).map_or("", |commit| commit.oid.as_str());
    html! {
        details.technical {
            summary { "Compare any two versions" }
            form.action-form method="get" action=(cx.here_with(&[])) {
                (selector("from", "Earlier version", previous))
                (selector("to", "Later version", current))
                div.form-actions { button.button.secondary type="submit" { "Compare" } }
            }
        }
    }
}

async fn comparison(cx: &Cx) -> Result<Page, PageError> {
    let from = cx.query.get("from");
    let to = cx.query.get("to");
    let response = cx
        .svc
        .git_diff(
            cx.auth(),
            pb::GitDiffRequest {
                slug: cx.registry_slug()?.to_string(),
                from_oid: from.to_string(),
                to_oid: to.to_string(),
            },
        )
        .await?;
    let version = |oid: &str, missing: &'static str| {
        html! { @if oid.is_empty() { (missing) } @else { (ui::hash(oid)) } }
    };
    Ok(Page::new("What changed", html! {
        p { a href=(cx.here_with(&[])) { "All versions" } }
        (ui::facts(&[
            ("Before", version(from, "Nothing, this was the first version")),
            ("After", version(to, "The live version")),
        ]))
        @if response.diff.trim().is_empty() {
            (ui::empty(
                "The settings are the same",
                "Versions often differ only in their packages. This page compares registry settings and signing keys.",
                None,
            ))
        } @else {
            p.dim { "Lines that start with + were added, and lines that start with - were removed." }
            (diff(&response.diff))
        }
    })
    .action_if(
        !from.is_empty() && !to.is_empty(),
        ui::button_secondary("Swap versions", &cx.here_with(&[("from", to), ("to", from)])),
    ))
}

fn short(oid: &str) -> &str {
    oid.get(..SHORT_COMMIT).unwrap_or(oid)
}
