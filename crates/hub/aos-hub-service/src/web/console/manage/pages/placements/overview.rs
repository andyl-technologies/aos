//! Overview of every stored copy, who takes uploads, and how reads are routed.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::describe::{flow, health, health_badge, location, role};
use super::matching;
use super::rules;
use super::surface::{Topology, read_order, serves_downloads};
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::problem::{PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};

/// Renders the storage overview.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let noun = topology.surface.noun();
    let manages = cx.allows("placement.manage");
    let settling = is_settling(&topology);

    let copies = html! {
        (attention(cx, &topology))
        (flow(&topology))
        (copy_table(cx, &topology))
    };
    let body = html! {
        (ui::live("storage-copies", settling, copies))
        (uploads(cx, &topology))
        @if !topology.placements.is_empty() {
            (rules::section(cx, &topology))
            (matching::section(cx, &topology))
            (find_file(cx, &topology).await)
        }
    };
    Ok(Page::new(cx.route.page.label, body)
        .lead(format!(
            "Where this {noun}'s content is stored. Extra copies keep downloads working when one storage service has a bad day."
        ))
        .action_if(
            manages && !topology.placements.is_empty(),
            ui::button("Add a copy", &cx.action_href("placement-add")),
        ))
}

/// Returns whether the page should refresh itself while work finishes.
fn is_settling(topology: &Topology) -> bool {
    let switching = topology
        .authority
        .as_ref()
        .is_some_and(|authority| authority.reconciliation_state == "pending");
    switching
        || !topology.operations.is_empty()
        || topology
            .placements
            .iter()
            .any(|copy| health(copy).tone == Tone::Busy)
}

/// Lists problems first, each with the change that fixes it.
fn attention(cx: &Cx, topology: &Topology) -> Html {
    let troubled: Vec<_> = topology
        .placements
        .iter()
        .filter(|copy| matches!(health(copy).tone, Tone::Bad | Tone::Warn))
        .collect();
    let unserved =
        !topology.placements.is_empty() && !topology.placements.iter().any(serves_downloads);

    html! {
        @if unserved {
            (ui::note(Tone::Bad, "Nothing serves downloads", html! {
                p { "No copy is both working and turned on for downloads, so requests that need stored content fail for "
                    (topology.surface.people()) ". Check a copy's contents, or turn its downloads on." }
            }))
        }
        @if !troubled.is_empty() {
            (ui::note(Tone::Warn, "Some copies need attention", html! {
                ul { @for copy in &troubled {
                    li { a href=(cx.here_with(&[("copy", &copy.name)])) { (copy.name) } ": " (health(copy).meaning) }
                } }
            }))
        }
        @if !topology.operations.is_empty() {
            (ui::note(Tone::Busy, "Work is in progress", html! {
                ul { @for operation in topology.operations.iter().take(5) {
                    li { (ui::humanize(&operation.kind)) ", started " (ui::time(operation.created_at)) }
                } }
                p { a href=(cx.page_href("operations")) { "Follow it under Operations" } }
            }))
        }
    }
}

fn copy_table(cx: &Cx, topology: &Topology) -> Html {
    let rows: Vec<_> = topology
        .placements
        .iter()
        .map(|copy| {
            let writer = topology.writer() == Some(copy.name.as_str());
            vec![
                html! {
                    a href=(cx.here_with(&[("copy", &copy.name)])) { (copy.name) }
                    small { (location(copy)) }
                },
                html! { (role(topology, copy)) },
                html! { (health_badge(copy)) small { "Checked " (ui::time(observed_at(copy))) } },
                html! { @if writer { "Yes" } @else { span.dim { "No" } } },
                html! {
                    @if serves_downloads(copy) { "Yes" small { "Priority " (read_order(copy)) } }
                    @else { span.dim { "No" } }
                },
                html! { a href=(cx.here_with(&[("copy", &copy.name)])) aria-label=(format!("Manage {}", copy.name)) { "Manage" } },
            ]
        })
        .collect();

    let first = if cx.allows("placement.manage") {
        Some(ui::button(
            "Choose where to store it",
            &cx.action_href("placement-add"),
        ))
    } else {
        None
    };
    let empty = ui::empty(
        "No storage yet",
        &format!(
            "This {} has nowhere to keep content. Choose a bucket or folder to start accepting uploads.",
            topology.surface.noun()
        ),
        first,
    );
    ui::filterable(
        "copies",
        rows.len(),
        ui::table(
            "Stored copies",
            &["Copy", "Job", "Health", "Uploads", "Downloads", ""],
            &rows,
            empty,
        ),
    )
}

fn observed_at(copy: &pb::Placement) -> i64 {
    copy.observation
        .as_ref()
        .map_or(0, |observation| observation.observed_at)
}

/// Explains who takes uploads, and offers to change it.
fn uploads(cx: &Cx, topology: &Topology) -> Html {
    let manages = cx.allows("placement.manage");
    let Some(authority) = &topology.authority else {
        return html! {
            @if !topology.placements.is_empty() {
                (ui::section("Uploads", "", ui::empty(
                    "Uploads are turned off",
                    "No copy accepts new content, so publishing fails. Existing downloads aren't affected. To accept uploads, choose a main copy.",
                    manages.then(|| ui::button_secondary("Choose the main copy", &cx.action_href("placement-promote"))),
                )))
            }
        };
    };

    let switching = authority.reconciliation_state != "ready";
    let previous = !authority.observed_placement_name.is_empty();
    let failed = authority.reconciliation_state == "failed";
    let actions = html! {
        @if manages && switching && previous {
            (ui::button_secondary("Stay with the current main copy", &cx.action_href("placement-keep-main")))
        }
        // A failed switch may be retried or replaced by another choice.
        @if manages && (!switching || failed) {
            (ui::button_secondary("Change the main copy", &cx.action_href("placement-promote")))
        }
        @if manages && !switching {
            (ui::button_secondary("Stop accepting uploads", &cx.action_href("placement-stop-uploads")))
        }
    };
    let body = html! {
        @if failed {
            (ui::note(Tone::Bad, "Switching the main copy didn't work", html! {
                p { (sentence(&authority.reconciliation_error)) " Uploads stay paused until you stay with the current copy or the switch succeeds." }
            }))
        } @else if switching {
            (ui::note(Tone::Busy, "Switching the main copy", html! {
                p { "Uploads are paused for a moment while every part of the Hub agrees on the new main copy." }
            }))
        }
        (ui::facts(&[
            ("Main copy", html! {
                @if previous { (authority.observed_placement_name) } @else { span.dim { "None yet" } }
                @if authority.desired_placement_name != authority.observed_placement_name { " → " (authority.desired_placement_name) }
            }),
            ("Status", if switching { ui::status(&authority.reconciliation_state) } else { ui::badge(Tone::Good, "Accepting uploads") }),
        ]))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Mode", html! { (ui::humanize(&authority.mode)) }),
                ("Requested settings version", html! {
                    (authority.desired_generation) ", copy settings " (authority.desired_write_spec_version)
                    ", storage settings " (authority.desired_binding_write_revision)
                }),
                ("Confirmed settings version", html! {
                    (authority.observed_generation) ", copy settings " (authority.observed_write_spec_version)
                    ", storage settings " (authority.observed_binding_write_revision)
                }),
                ("Incarnation", ui::hash(&authority.incarnation_id)),
            ]))
        }
    };
    ui::section_with(
        "Uploads",
        "One copy accepts new content at a time, so two people can't publish conflicting versions.",
        actions,
        body,
    )
}

/// Offers to look up which copies hold one file.
async fn find_file(cx: &Cx, topology: &Topology) -> Html {
    let wanted = cx.query.get("file");
    let example = if topology.surface.is_cache {
        "For example nar/0abc….nar.zst or 0abc….narinfo"
    } else {
        "For example the path of an image or package file"
    };
    ui::section(
        "Find a file",
        "See which copies hold one exact file, for example when a download fails in one place only.",
        html! {
            form.action-form method="get" {
                div.field {
                    label.field-label for="file" { "Path in storage" }
                    div.field-hint id="file-hint" { (example) }
                    input.input id="file" name="file" value=(wanted) aria-describedby="file-hint" autocomplete="off" spellcheck="false" autocapitalize="none" required;
                }
                button.button.secondary type="submit" { "Find" }
            }
            @if !wanted.is_empty() { (file_results(cx, topology, wanted).await) }
        },
    )
}

async fn file_results(cx: &Cx, topology: &Topology, wanted: &str) -> Html {
    let token = cx.query.get("page");
    let result = cx
        .svc
        .list_object_presence(
            cx.auth(),
            pb::ListObjectPresenceRequest {
                surface: Some(topology.surface.reference()),
                object_ref: wanted.to_string(),
                page_size: PAGE_SIZE,
                page_token: token.to_string(),
            },
        )
        .await;
    match result {
        Ok(response) => presence_table(cx, wanted, &response),
        Err(error) => lookup_problem(&error),
    }
}

fn presence_table(cx: &Cx, wanted: &str, response: &pb::ListObjectPresenceResponse) -> Html {
    let rows: Vec<_> = response
        .presences
        .iter()
        .map(|presence| {
            vec![
                html! { a href=(cx.here_with(&[("copy", &presence.placement_name)])) { (presence.placement_name) } },
                html! {
                    @if presence.state == "present" { (ui::badge(Tone::Good, "Here")) }
                    @else { (ui::status(&presence.state)) }
                },
                html! { (crate::web::render::human_size(presence.size)) },
                ui::hash(&presence.content_digest),
                ui::time(presence.observed_at),
            ]
        })
        .collect();
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("file", wanted), ("page", &response.next_page_token)]));
    let first = cx
        .query
        .contains("page")
        .then(|| cx.here_with(&[("file", wanted)]));
    html! {
        h3 { "Copies that hold " code { (wanted) } }
        (ui::table(
            "Copies that hold the file",
            &["Copy", "Found", "Size", "Fingerprint", "Last seen"],
            &rows,
            ui::empty(
                "No copy is known to hold this file",
                "Check the path for typing mistakes. If it's right, check the contents of a copy so the Hub looks again.",
                None,
            ),
        ))
        (ui::pager(first.as_deref(), next.as_deref()))
    }
}

/// Explains a failed lookup in place, keeping the rest of the page.
pub(super) fn lookup_problem(error: &RpcError) -> Html {
    let problem = Problem::from_rpc(error);
    ui::note(
        Tone::Bad,
        &problem.title,
        html! { p { @if let Some(detail) = &problem.detail { (detail) } @else { (problem.advice) } } },
    )
}
