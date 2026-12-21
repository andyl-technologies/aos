//! One address: its state, how it answers, and what can be done with it.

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

/// Renders one address.
///
/// # Errors
///
/// Returns not-found for an unknown address, or the service failure.
pub(super) async fn page(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
    let route = topology.route(id).ok_or(PageError::NotFound)?;
    let state = health(route);
    let manages = cx.allows("route.manage");

    let body = html! {
        p { a href=(cx.here_with(&[])) { "All addresses" } }
        (ui::live("address-state", state.tone == Tone::Busy, html! {
            @if matches!(state.tone, Tone::Bad | Tone::Warn) {
                (ui::note(state.tone, state.label, html! {
                    p {
                        @if state.error.is_empty() { "The Hub's last check failed. " } @else { (sentence(&state.error)) " " }
                        "This affects " (topology.surface.people()) " through this address."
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
            .lead(format!(
                "A download address for {}. {}.",
                topology.surface.slug,
                source(route)
            ))
            .action_if(
                manages,
                ui::button_secondary(
                    "Change settings",
                    &cx.action_href_with("address-edit", &[("address", id)]),
                ),
            ),
    )
}

/// Leaves out the scheme, which says nothing that tells addresses apart.
fn short_address(address: &str) -> &str {
    address.split_once("://").map_or(address, |(_, rest)| rest)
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
                @if published.is_empty() { span.dim { "Nothing. Clients aren't told about this address." } }
                @else { (labels(&published)) }
            },
        ),
        (
            "Who can download",
            html! { (access::describe(spec.access_policy.as_ref(), Some(infrastructure))) },
        ),
        ("How it's served", html! { (source(route)) }),
        ("Added", ui::time(route.created_at)),
    ])
}

/// Points out newer settings that the address doesn't use yet.
///
/// Addresses pin exact versions so that nothing changes under them, which also
/// means that nobody notices when they fall behind.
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
        behind.push("The hostname's settings have changed since this address was set up.");
    }
    match target(route) {
        Some(Target::HubPolicyRevision(target))
            if topology.policies.iter().any(|policy| {
                policy.name == target.policy_name && policy.current_revision > target.revision
            }) =>
        {
            behind.push("There's a newer version of its download rules.");
        }
        Some(Target::DirectGatewayPlacement(target))
            if infrastructure
                .gateway(&target.gateway_id)
                .is_some_and(|gateway| gateway.desired_generation > target.gateway_generation) =>
        {
            behind.push("The provider connection has changed since this address was set up.");
        }
        _ => {}
    }
    html! {
        @if !behind.is_empty() {
            (ui::note(Tone::Warn, "Newer settings are available", html! {
                ul { @for line in &behind { li { (line) } } }
                @if cx.allows("route.manage") {
                    p { a href=(cx.action_href_with("address-edit", &[("address", &route.stable_id)])) { "Review and use them" } }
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
                @if let Some(reason) = unavailable { small { "Not available yet. " (reason) } }
            },
        ]
    };
    let mut rows = Vec::new();
    if on {
        rows.push(row(
            "Tell clients to use it",
            "address-publish",
            "Makes it the published address for one kind of download.",
            None,
        ));
        rows.push(row(
            "Move to a new address",
            "address-replace",
            "Prepares a replacement with a different hostname or folder. This one keeps working until you turn it off.",
            None,
        ));
        rows.push(row(
            "Turn it off",
            "address-off",
            "Downloads from this address stop.",
            published.then_some("Clients are told to use it. Publish a different address first."),
        ));
    } else {
        rows.push(row(
            "Turn it on",
            "address-on",
            "The Hub checks the address and starts answering.",
            None,
        ));
    }
    rows.push(row(
        "Remove it",
        "address-remove",
        "Deletes the address for good.",
        on.then_some("Turn it off first."),
    ));
    ui::section(
        "What you can do",
        "",
        ui::table(
            "Changes for this address",
            &["Change", "What it does"],
            &rows,
            html! {},
        ),
    )
}

/// Explains how this one address would answer a path, without a request.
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
    ui::section(
        "Try a path",
        "See how this address would answer. Nothing is downloaded.",
        html! {
            form.action-form method="get" {
                input type="hidden" name="address" value=(route.stable_id);
                div.field {
                    label.field-label for="try-path" { "Path after the hostname" }
                    input.input id="try-path" name="path" value=(path) placeholder="/nix-cache-info" required autocomplete="off" spellcheck="false" autocapitalize="none";
                }
                div.field {
                    label.field-label for="try-for" { "What is it for?" }
                    select.input id="try-for" name="for" {
                        @for key in &kinds { option value=(key) selected[*key == chosen] { (super::describe::audience_label(key)) } }
                    }
                }
                button.button.secondary type="submit" { "Try it" }
            }
            @if !path.is_empty() { (path_result(cx, route, path, chosen).await) }
        },
    )
}

async fn path_result(cx: &Cx, route: &pb::Route, path: &str, kind: &str) -> Html {
    // Browsers don't add the slash that the service insists on.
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
            (ui::note(Tone::Good, "This address answers", html! { p { code { (answer.normalized_url) } } }))
            (decisions(&answer.decisions, &[]))
        },
        Ok(answer) => html! {
            (ui::note(Tone::Bad, "This address doesn't answer that", html! {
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
                ("Address ID", html! { code { (route.stable_id) } }),
                ("Endpoint", html! {
                    code { (spec.endpoint_id) } ", version " (spec.endpoint_generation)
                    @if let Some(latest) = latest { " of " (latest) }
                }),
                ("Folder", html! { @if spec.base_path.is_empty() { "None" } @else { code { (spec.base_path) } } }),
                ("Settings version", html! { (route.configuration_generation) }),
                ("Settings fingerprint", ui::hash(&route.configuration_digest)),
                ("Last checked version", html! { (observation.configuration_generation) ", " (ui::humanize(&observation.state)) }),
                ("Version", html! { (route.resource_version) }),
                ("Last changed", ui::time(route.updated_at)),
            ]))
        }
    }
}
