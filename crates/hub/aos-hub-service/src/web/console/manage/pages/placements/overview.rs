//! Replicas, write authority, routing policies, and object lookup.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::describe::{flow, health, health_badge, location};
use super::matching;
use super::rules;
use super::surface::{Topology, kind, read_order, serves_downloads};
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::problem::{PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};

/// Renders the replicas overview.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let manages = cx.allows("placement.manage");
    let settling = is_settling(&topology);

    let replicas = html! {
        (attention(cx, &topology))
        (flow(&topology))
        (copy_table(cx, &topology))
    };
    let body = html! {
        (ui::live("storage-copies", settling, replicas))
        (uploads(cx, &topology))
        @if !topology.placements.is_empty() {
            (rules::section(cx, &topology))
            (matching::section(cx, &topology))
            (find_file(cx, &topology).await)
        }
    };
    Ok(Page::new(cx.route.page.label, body).action_if(
        manages && !topology.placements.is_empty(),
        ui::button("Add replica", &cx.action_href("placement-add")),
    ))
}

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
            (ui::note(Tone::Bad, "No replica serving downloads", html! {
                p { "Downloads fail until a ready replica has downloads enabled." }
            }))
        }
        @if !troubled.is_empty() {
            (ui::note(Tone::Warn, "Replicas need attention", html! {
                ul { @for copy in &troubled {
                    li { a href=(cx.here_with(&[("copy", &copy.name)])) { (copy.name) } ": " (health(copy).meaning) }
                } }
            }))
        }
        @if !topology.operations.is_empty() {
            (ui::note(Tone::Busy, "Operations running", html! {
                ul { @for operation in topology.operations.iter().take(5) {
                    li { (ui::humanize(&operation.kind)) " · " (ui::time(operation.created_at)) }
                } }
                p { a href=(cx.page_href("operations")) { "View Operations" } }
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
            let promoting = !writer && topology.owns_writes(&copy.name);
            let role_badge = if writer {
                Some(ui::badge(Tone::Good, "Primary"))
            } else if promoting {
                Some(ui::badge(Tone::Busy, "Promoting"))
            } else if kind(copy) == "shard" {
                Some(ui::badge(Tone::Quiet, "Shard"))
            } else if kind(copy) == "archive" {
                Some(ui::badge(Tone::Quiet, "Archive"))
            } else {
                None
            };
            vec![
                html! {
                    a href=(cx.here_with(&[("copy", &copy.name)])) { (copy.name) }
                    @if let Some(badge) = role_badge { " " (badge) }
                    small { (location(copy)) }
                },
                html! { (health_badge(copy)) small { (ui::time(observed_at(copy))) } },
                html! { @if writer { "Yes" } @else { span.dim { "No" } } },
                html! {
                    @if serves_downloads(copy) { "Yes" small { "Priority " (read_order(copy)) } }
                    @else { span.dim { "No" } }
                },
                html! { a href=(cx.here_with(&[("copy", &copy.name)])) { "Manage" } },
            ]
        })
        .collect();

    let first = cx
        .allows("placement.manage")
        .then(|| ui::button("Add replica", &cx.action_href("placement-add")));
    let empty = ui::empty("No replicas", first);
    ui::filterable(
        "replicas",
        rows.len(),
        ui::table(
            "Replicas",
            &["Replica", "Health", "Uploads", "Downloads", ""],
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

fn uploads(cx: &Cx, topology: &Topology) -> Html {
    let manages = cx.allows("placement.manage");
    let Some(authority) = &topology.authority else {
        return html! {
            @if !topology.placements.is_empty() {
                (ui::section("Uploads", ui::empty(
                    "Uploads disabled",
                    manages.then(|| ui::button_secondary("Set primary", &cx.action_href("placement-promote"))),
                )))
            }
        };
    };

    let switching = authority.reconciliation_state != "ready";
    let previous = !authority.observed_placement_name.is_empty();
    let failed = authority.reconciliation_state == "failed";
    let actions = html! {
        @if manages && switching && previous {
            (ui::button_secondary("Cancel switch", &cx.action_href("placement-keep-main")))
        }
        @if manages && (!switching || failed) {
            (ui::button_secondary("Change primary", &cx.action_href("placement-promote")))
        }
        @if manages && !switching {
            (ui::button_secondary("Stop uploads", &cx.action_href("placement-stop-uploads")))
        }
    };
    let body = html! {
        @if failed {
            (ui::note(Tone::Bad, "Primary switch failed", html! {
                p { (sentence(&authority.reconciliation_error)) " Uploads stay paused until cancelled or retried." }
            }))
        } @else if switching {
            (ui::note(Tone::Busy, "Switching primary", html! {
                p { "Uploads paused while primary authority reconciles." }
            }))
        }
        (ui::facts(&[
            ("Primary", html! {
                @if previous { (authority.observed_placement_name) } @else { span.dim { "None" } }
                @if authority.desired_placement_name != authority.observed_placement_name { " → " (authority.desired_placement_name) }
            }),
            ("Status", if switching { ui::status(&authority.reconciliation_state) } else { ui::badge(Tone::Good, "Active") }),
        ]))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Mode", html! { (ui::humanize(&authority.mode)) }),
                ("Desired generation", html! {
                    (authority.desired_generation) " · replica v" (authority.desired_write_spec_version)
                    " · storage rev " (authority.desired_binding_write_revision)
                }),
                ("Observed generation", html! {
                    (authority.observed_generation) " · replica v" (authority.observed_write_spec_version)
                    " · storage rev " (authority.observed_binding_write_revision)
                }),
                ("Incarnation", ui::hash(&authority.incarnation_id)),
            ]))
        }
    };
    ui::section_with("Uploads", actions, body)
}

/// Collapsed diagnostic lookup for object presence across replicas.
async fn find_file(cx: &Cx, topology: &Topology) -> Html {
    let wanted = cx.query.get("file");
    let placeholder = if topology.surface.is_cache {
        "nar/0abc….nar.zst or 0abc….narinfo"
    } else {
        "packages/foo.tar.zst"
    };
    html! {
        details.panel open[!wanted.is_empty()] {
            summary { "Locate object" }
            form.action-form method="get" {
                div.field {
                    label.field-label for="file" { "Object path" }
                    input.input id="file" name="file" value=(wanted) placeholder=(placeholder) autocomplete="off" spellcheck="false" autocapitalize="none" required;
                }
                button.button.secondary type="submit" { "Locate" }
            }
            @if !wanted.is_empty() { (file_results(cx, topology, wanted).await) }
        }
    }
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
                    @if presence.state == "present" { (ui::badge(Tone::Good, "Present")) }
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
        h3 { code { (wanted) } }
        (ui::table(
            "Object presence",
            &["Replica", "Status", "Size", "Digest", "Observed"],
            &rows,
            ui::empty("Object not found", None),
        ))
        (ui::pager(first.as_deref(), next.as_deref()))
    }
}

/// Renders a failed lookup inline.
pub(super) fn lookup_problem(error: &RpcError) -> Html {
    let problem = Problem::from_rpc(error);
    ui::note(
        Tone::Bad,
        &problem.title,
        html! { p { @if let Some(detail) = &problem.detail { (detail) } @else { (problem.advice) } } },
    )
}
