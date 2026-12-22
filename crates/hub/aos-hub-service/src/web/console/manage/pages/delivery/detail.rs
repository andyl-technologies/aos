//! Detail page for one delivery route.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::super::placements::surface::{Topology, is_enabled, target};
use super::access;
use super::describe::{health, labels, route_path, served, source};
use super::infra::Infrastructure;
use super::overview::{decisions, explain_problem};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::{PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};

use pb::route_target::Target;

/// Renders one route.
///
/// # Errors
///
/// Returns not-found for an unknown route, or the service failure.
pub(super) async fn page(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
    let route = topology.route(id).ok_or(PageError::NotFound)?;
    let state = health(route);
    let manages = cx.allows("route.manage");

    let body = html! {
        p { a href=(cx.here_with(&[])) { "Routes" } }
        (ui::live("address-state", state.tone == Tone::Busy, html! {
            @if matches!(state.tone, Tone::Bad | Tone::Warn) {
                (ui::note(state.tone, state.label, html! {
                    p {
                        @if state.error.is_empty() { "Route probe failed." } @else { (sentence(&state.error)) }
                    }
                }))
            }
            (ui::copyable(&route.canonical_rendered_url))
            (route_path(&topology, &infrastructure, route))
            (facts(&topology, &infrastructure, route))
        }))
        (updates(cx, &topology, &infrastructure, route))
        @if manages { (offers(cx, &topology, route)) }
        (path_check(cx, route).await)
        (technical(&infrastructure, route))
    };
    Ok(
        Page::new(short_address(&route.canonical_rendered_url), body)
            .lead(format!("{} · {}", topology.surface.slug, source(route)))
            .action_if(
                manages,
                ui::button_secondary(
                    "Edit route",
                    &cx.action_href_with("address-edit", &[("address", id)]),
                ),
            ),
    )
}

/// Strips the URL scheme for concise page headings.
fn short_address(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, rest)| rest)
}

fn facts(topology: &Topology, infrastructure: &Infrastructure, route: &pb::Route) -> Html {
    let spec = route.spec.clone().unwrap_or_default();
    let published = topology.advertised_for(&route.stable_id);
    let state = health(route);
    let checked = route
        .observation
        .as_ref()
        .map_or(0, |observation| observation.observed_at);
    ui::facts(&[
        ("Status", ui::badge(state.tone, state.label)),
        ("Last checked", ui::time(checked)),
        (
            "Serves",
            html! { (labels(&served(spec.capabilities.as_ref()))) },
        ),
        (
            "Published for",
            html! {
                @if published.is_empty() { span.dim { "None" } }
                @else { (labels(&published)) }
            },
        ),
        (
            "Access",
            html! {
                (access::describe(
                    spec.access_policy.as_ref(),
                    Some(infrastructure),
                    topology.surface.public,
                ))
            },
        ),
        ("Origin", html! { (source(route)) }),
        ("Created", ui::time(route.created_at)),
    ])
}

/// Warns when pinned endpoint, policy, or gateway generations are behind.
fn updates(
    cx: &Cx,
    topology: &Topology,
    infrastructure: &Infrastructure,
    route: &pb::Route,
) -> Html {
    let spec = route.spec.clone().unwrap_or_default();
    let mut behind = Vec::new();
    if infrastructure
        .endpoint(&spec.endpoint_id)
        .is_some_and(|endpoint| endpoint.desired_generation > spec.endpoint_generation)
    {
        behind.push("Endpoint has a newer generation.");
    }
    match target(route) {
        Some(Target::HubPolicyRevision(target))
            if topology.policies.iter().any(|policy| {
                policy.name == target.policy_name && policy.current_revision > target.revision
            }) =>
        {
            behind.push("Routing policy has a newer revision.");
        }
        Some(Target::DirectGatewayPlacement(target))
            if infrastructure
                .gateway(&target.gateway_id)
                .is_some_and(|gateway| gateway.desired_generation > target.gateway_generation) =>
        {
            behind.push("Gateway has a newer generation.");
        }
        _ => {}
    }
    html! {
        @if !behind.is_empty() {
            (ui::note(Tone::Warn, "Newer versions available", html! {
                ul { @for line in &behind { li { (line) } } }
                @if cx.allows("route.manage") {
                    p { a href=(cx.action_href_with("address-edit", &[("address", &route.stable_id)])) { "Edit route" } }
                }
            }))
        }
    }
}

fn offers(cx: &Cx, topology: &Topology, route: &pb::Route) -> Html {
    let id = route.stable_id.as_str();
    let on = is_enabled(route);
    let published = !topology.advertised_for(id).is_empty();
    let row = |label: &str, key: &str, about: &str, unavailable: Option<&str>| {
        vec![
            html! {
                @if unavailable.is_some() { span.dim { (label) } }
                @else { a href=(cx.action_href_with(key, &[("address", id)])) { (label) } }
            },
            html! {
                (about)
                @if let Some(reason) = unavailable { small { (reason) } }
            },
        ]
    };
    let mut rows = Vec::new();
    if on {
        rows.push(row(
            "Publish route",
            "address-publish",
            "Set as the published route for an audience.",
            None,
        ));
        rows.push(row(
            "Replace route",
            "address-replace",
            "Create a disabled successor on another hostname or prefix.",
            None,
        ));
        rows.push(row(
            "Disable route",
            "address-off",
            "Stop serving downloads on this route.",
            published.then_some("Blocked: published route. Publish another route first."),
        ));
    } else {
        rows.push(row(
            "Enable route",
            "address-on",
            "Probe and begin serving downloads.",
            None,
        ));
    }
    rows.push(row(
        "Delete route",
        "address-remove",
        "Permanently delete route configuration.",
        on.then_some("Blocked: route is active. Disable it first."),
    ));
    ui::section(
        "Actions",
        ui::table("Route actions", &["Action", "Effect"], &rows, html! {}),
    )
}

/// Collapsed diagnostic test for one path against this route.
async fn path_check(cx: &Cx, route: &pb::Route) -> Html {
    let path = cx.query.get("path");
    let kind = cx.query.get("for");
    let kinds = served(
        route
            .spec
            .as_ref()
            .and_then(|spec| spec.capabilities.as_ref()),
    );
    let chosen = if kind.is_empty() {
        kinds.first().copied().unwrap_or("nix_cache")
    } else {
        kind
    };
    html! {
        details.panel open[!path.is_empty()] {
            summary { "Test path" }
            form.action-form method="get" {
                input type="hidden" name="address" value=(route.stable_id);
                div.field {
                    label.field-label for="try-path" { "Path" }
                    input.input id="try-path" name="path" value=(path) placeholder="/nix-cache-info" required autocomplete="off" spellcheck="false" autocapitalize="none";
                }
                div.field {
                    label.field-label for="try-for" { "Audience" }
                    select.input id="try-for" name="for" {
                        @for key in &kinds { option value=(key) selected[*key == chosen] { (super::describe::audience_label(key)) } }
                    }
                }
                button.button.secondary type="submit" { "Test path" }
            }
            @if !path.is_empty() { (path_result(cx, route, path, chosen).await) }
        }
    }
}

async fn path_result(cx: &Cx, route: &pb::Route, path: &str, kind: &str) -> Html {
    let rooted = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let result = cx
        .svc
        .explain_route(
            cx.auth(),
            pb::ExplainRouteRequest {
                route_id: route.stable_id.clone(),
                machine_path: rooted,
                access_class: kind.to_string(),
            },
        )
        .await;
    match result {
        Err(error) => explain_problem(&Problem::from_rpc(&error)),
        Ok(answer) if answer.rejection_reasons.is_empty() => html! {
            (ui::note(Tone::Good, "Matched", html! { p { code { (answer.normalized_url) } } }))
            (decisions(&answer.decisions, &[]))
        },
        Ok(answer) => html! {
            (ui::note(Tone::Bad, "Rejected", html! {
                ul { @for reason in &answer.rejection_reasons { li { (sentence(reason)) } } }
            }))
            (decisions(&answer.decisions, &[]))
        },
    }
}

fn technical(infrastructure: &Infrastructure, route: &pb::Route) -> Html {
    let spec = route.spec.clone().unwrap_or_default();
    let observation = route.observation.clone().unwrap_or_default();
    let latest = infrastructure
        .endpoint(&spec.endpoint_id)
        .map(|endpoint| endpoint.desired_generation);
    html! {
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Route ID", html! { code { (route.stable_id) } }),
                ("Endpoint", html! {
                    code { (spec.endpoint_id) } " (v" (spec.endpoint_generation)
                    @if let Some(latest) = latest { "/" (latest) }
                    ")"
                }),
                ("Path prefix", html! { @if spec.base_path.is_empty() { "Root" } @else { code { (spec.base_path) } } }),
                ("Generation", html! { (route.configuration_generation) }),
                ("Config digest", ui::hash(&route.configuration_digest)),
                ("Observed", html! { "v" (observation.configuration_generation) " · " (ui::humanize(&observation.state)) }),
                ("Version", html! { (route.resource_version) }),
                ("Updated", ui::time(route.updated_at)),
            ]))
        }
    }
}
