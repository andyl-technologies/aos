//! Delivery routes for a registry or binary cache.

use aos_hub_api as pb;
use aos_hub_ui::delivery_setup_access;
use maud::{Html, html};

use super::super::Page;
use super::super::placements::surface::{Topology, is_enabled};
use super::describe::{
    AUDIENCES, Health, audience_label, audiences, health, labels, served, source,
};
use super::infra::Infrastructure;
use super::{access, setups};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::{PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};

/// Renders the delivery overview.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    if !topology.sees_routes {
        return Err(PageError::Denied("route.read"));
    }
    let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
    let manages = cx.allows("route.manage");
    let checking = topology
        .routes
        .iter()
        .any(|route| health(route).tone == Tone::Busy);

    let body = html! {
        (setups::section(cx, &topology).await)
        (ui::live("delivery-state", checking, html! {
            (unhealthy_published(cx, &topology))
            (routes_section(cx, &topology, &infrastructure))
        }))
        @if !topology.routes.is_empty() { (request_check(cx, &topology).await) }
        (missing_access(cx))
    };
    Ok(Page::new(cx.route.page.label, body)
        .action_if(
            manages,
            ui::button("Add route", &cx.action_href("address-setup")),
        )
        .action_if(
            manages,
            ui::button_secondary("Manual route", &cx.action_href("address-add")),
        ))
}

/// Surfaces alerts when any published route is not ready.
fn unhealthy_published(cx: &Cx, topology: &Topology) -> Html {
    if topology.routes.is_empty() {
        return html! {};
    }
    let kinds: Vec<_> = audiences(topology.surface.is_cache, false).collect();
    let unhealthy: Vec<_> = kinds
        .iter()
        .filter_map(|audience| Some((audience, published_route(topology, audience.key)?)))
        .map(|(audience, route)| (audience, route, health(route)))
        .filter(|(_, _, health)| matches!(health.tone, Tone::Bad | Tone::Warn | Tone::Quiet))
        .collect();
    html! {
        @for (audience, route, health) in &unhealthy {
            (ui::note(Tone::Bad, &format!("{} route {}", audience.label, health.label.to_lowercase()), html! {
                p {
                    code { (route.canonical_rendered_url) } " is " (health.label.to_lowercase()) ". "
                    @if !health.error.is_empty() { (sentence(&health.error)) " " }
                    a href=(address_href(cx, route)) { "Inspect route" }
                }
            }))
        }
    }
}

fn published_route<'a>(topology: &'a Topology, audience: &str) -> Option<&'a pb::Route> {
    topology
        .advertisements
        .iter()
        .find(|advertisement| advertisement.audience == audience)
        .and_then(|advertisement| topology.route(&advertisement.route_id))
}

/// Links to one route's detail page.
pub(super) fn address_href(cx: &Cx, route: &pb::Route) -> String {
    crate::web::console::manage::cx::with_query(
        &cx.page_href("delivery"),
        &[("address", &route.stable_id)],
    )
}

/// Renders a route's status badge and any error detail.
pub(super) fn health_cell(health: &Health) -> Html {
    html! {
        (ui::badge(health.tone, health.label))
        @if !health.error.is_empty() { small { (sentence(&health.error)) } }
    }
}

/// Renders the unified Routes table with Published-for badges.
fn routes_section(cx: &Cx, topology: &Topology, infrastructure: &Infrastructure) -> Html {
    let manages = cx.allows("route.manage");
    let has_publishable = topology.routes.iter().any(|route| {
        is_enabled(route)
            && !served(
                route
                    .spec
                    .as_ref()
                    .and_then(|spec| spec.capabilities.as_ref()),
            )
            .iter()
            .all(|key| *key == "oci")
    });
    let rows: Vec<_> = topology
        .routes
        .iter()
        .map(|route| {
            let spec = route.spec.as_ref();
            let published = topology.advertised_for(&route.stable_id);
            vec![
                html! {
                    a href=(address_href(cx, route)) { (route.canonical_rendered_url) }
                    small { (source(route)) }
                },
                health_cell(&health(route)),
                html! { (labels(&served(spec.and_then(|spec| spec.capabilities.as_ref())))) },
                html! {
                    @if published.is_empty() {
                        span.dim { "None" }
                    } @else {
                        @for audience in &published {
                            (ui::badge(Tone::Good, audience_label(audience))) " "
                        }
                    }
                },
                html! {
                    (access::describe(
                        spec.and_then(|spec| spec.access_policy.as_ref()),
                        Some(infrastructure),
                        topology.surface.public,
                    ))
                },
            ]
        })
        .collect();
    let empty = ui::empty(
        "No routes",
        manages.then(|| ui::button("Add route", &cx.action_href("address-setup"))),
    );
    ui::section_with(
        "Routes",
        html! {
            @if manages && has_publishable {
                (ui::button_secondary("Publish route", &cx.action_href("address-publish")))
            }
        },
        ui::filterable(
            "routes",
            rows.len(),
            ui::table(
                "Routes",
                &["Route", "Status", "Serves", "Published for", "Access"],
                &rows,
                empty,
            ),
        ),
    )
}

/// Collapsed diagnostic lookup for matching a URL to a route.
async fn request_check(cx: &Cx, topology: &Topology) -> Html {
    let wanted = cx.query.get("check");
    let kind = cx.query.get("for");
    let kinds = AUDIENCES
        .iter()
        .filter(|audience| !topology.surface.is_cache || !matches!(audience.key, "git" | "oci"));
    html! {
        details.panel open[!wanted.is_empty()] {
            summary { "Check route" }
            form.action-form method="get" {
                div.field {
                    label.field-label for="check" { "URL" }
                    input.input id="check" name="check" type="url" value=(wanted) placeholder="https://…" required autocomplete="off" spellcheck="false";
                }
                div.field {
                    label.field-label for="check-for" { "Audience" }
                    select.input id="check-for" name="for" {
                        @for audience in kinds { option value=(audience.key) selected[audience.key == kind] { (audience.label) } }
                    }
                }
                button.button.secondary type="submit" { "Check route" }
            }
            @if !wanted.is_empty() { (check_result(cx, topology, wanted, kind).await) }
        }
    }
}

async fn check_result(cx: &Cx, topology: &Topology, url: &str, kind: &str) -> Html {
    let kind = if kind.is_empty() { "nix_cache" } else { kind };
    let result = cx
        .svc
        .explain_surface_request(
            cx.auth(),
            pb::ExplainSurfaceRequestRequest {
                surface: Some(topology.surface.reference()),
                url: url.to_string(),
                machine_path: String::new(),
                access_class: kind.to_string(),
            },
        )
        .await;
    match result {
        Err(error) => explain_problem(&Problem::from_rpc(&error)),
        Ok(answer) => {
            let selected = topology.route(&answer.selected_route_id);
            html! {
                @match selected {
                    Some(route) => (ui::note(Tone::Good, "Matched route", html! {
                        p { a href=(address_href(cx, route)) { (route.canonical_rendered_url) } " · " (source(route)) }
                    })),
                    None => (ui::note(Tone::Bad, "No matching route", html! {
                        (rejections(topology, url))
                    })),
                }
                (decisions(&answer.decisions, &answer.rejection_reasons))
            }
        }
    }
}

/// Explains why routes on the same hostname did not match.
fn rejections(topology: &Topology, url: &str) -> Html {
    let host = super::describe::host_of(url);
    let candidates: Vec<_> = topology
        .routes
        .iter()
        .filter(|route| super::describe::host_of(&route.canonical_rendered_url) == host)
        .collect();
    html! {
        @if candidates.is_empty() {
            p { "No route uses hostname " code { (host) } "." }
        } @else {
            ul { @for route in candidates {
                li {
                    code { (route.canonical_rendered_url) } " — " (health(route).label)
                    ", serves " (labels(&served(route.spec.as_ref().and_then(|spec| spec.capabilities.as_ref())))) "."
                }
            } }
        }
    }
}

/// Lists service routing decisions inside a technical disclosure.
pub(super) fn decisions(decisions: &[String], rejections: &[String]) -> Html {
    html! {
        @if !decisions.is_empty() || !rejections.is_empty() {
            details.technical {
                summary { "Technical details" }
                ul { @for line in decisions.iter().chain(rejections) { li { (sentence(line)) } } }
            }
        }
    }
}

/// Renders a failed lookup inline without replacing the page.
pub(super) fn explain_problem(problem: &Problem) -> Html {
    ui::note(
        Tone::Bad,
        &problem.title,
        html! { p { (problem.detail.as_deref().unwrap_or(&problem.advice)) } },
    )
}

/// Notes missing permissions that restrict route creation options.
fn missing_access(cx: &Cx) -> Html {
    let access = delivery_setup_access(cx.permissions());
    html! {
        @if cx.allows("route.manage") && !access.can_start() {
            p.dim {
                "Provider routes require gateway.manage, binding.read, and endpoint.read. New hostnames also require endpoint.manage, domain.manage, and network_policy.read."
            }
        } @else if !cx.allows("route.manage") {
            p.dim { "Read-only. Requires route.manage to change routes." }
        }
    }
}
