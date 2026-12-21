//! Every address of a registry or cache, and which ones clients are told to
//! use.

use aos_hub_api as pb;
use aos_hub_ui::delivery_setup_access;
use maud::{Html, html};

use super::super::Page;
use super::super::placements::surface::{Topology, is_enabled};
use super::describe::{
    AUDIENCES, Audience, Health, audiences, health, labels, route_path, served, source,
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
            (published(cx, &topology, &infrastructure))
            (all_addresses(cx, &topology, &infrastructure))
        }))
        @if !topology.routes.is_empty() { (request_check(cx, &topology).await) }
        (missing_access(cx))
    };
    Ok(Page::new(cx.route.page.label, body)
        .lead(format!(
            "The addresses people and programs download {} from.",
            topology.surface.slug
        ))
        .action_if(
            manages,
            ui::button("Set up an address", &cx.action_href("address-setup")),
        ))
}

/// Shows the published address for each kind of download.
fn published(cx: &Cx, topology: &Topology, infrastructure: &Infrastructure) -> Html {
    if topology.routes.is_empty() {
        return html! {};
    }
    // Containers have no published address: clients find them through the
    // registry itself.
    let kinds: Vec<_> = audiences(topology.surface.is_cache, false).collect();
    let main = kinds
        .iter()
        .find_map(|audience| published_route(topology, audience.key));
    let unhealthy: Vec<_> = kinds
        .iter()
        .filter_map(|audience| Some((audience, published_route(topology, audience.key)?)))
        .map(|(audience, route)| (audience, route, health(route)))
        .filter(|(_, _, health)| matches!(health.tone, Tone::Bad | Tone::Warn | Tone::Quiet))
        .collect();
    let rows: Vec<_> = kinds
        .iter()
        .map(|audience| published_row(cx, topology, audience))
        .collect();

    html! {
        @for (audience, route, health) in &unhealthy {
            (ui::note(Tone::Bad, &format!("{} may fail to download", audience.label), html! {
                p {
                    "Clients are told to use " code { (route.canonical_rendered_url) } ", which is " (health.label.to_lowercase()) ". This affects "
                    (topology.surface.people()) ". "
                    @if !health.error.is_empty() { (sentence(&health.error)) " " }
                    a href=(address_href(cx, route)) { "Look into it" }
                }
            }))
        }
        (ui::section(
            "Published addresses",
            "What clients are told to use. New setups pick these up automatically.",
            html! {
                (ui::table("Published addresses", &["For", "Address", "Status", ""], &rows, html! {}))
                @if let Some(route) = main { (route_path(topology, infrastructure, route)) }
            },
        ))
    }
}

fn published_route<'a>(topology: &'a Topology, audience: &str) -> Option<&'a pb::Route> {
    topology
        .advertisements
        .iter()
        .find(|advertisement| advertisement.audience == audience)
        .and_then(|advertisement| topology.route(&advertisement.route_id))
}

fn published_row(cx: &Cx, topology: &Topology, audience: &Audience) -> Vec<Html> {
    let route = published_route(topology, audience.key);
    let able = topology.routes.iter().any(|route| {
        is_enabled(route)
            && served(
                route
                    .spec
                    .as_ref()
                    .and_then(|spec| spec.capabilities.as_ref()),
            )
            .contains(&audience.key)
    });
    let change = cx.action_href_with("address-publish", &[("audience", audience.key)]);
    vec![
        html! { (audience.label) small { (audience.about) } },
        html! {
            @match route {
                Some(route) => (ui::copyable(&route.canonical_rendered_url)),
                None => span.dim { "Not published" },
            }
        },
        html! { @if let Some(route) = route { (health_cell(&health(route))) } },
        html! {
            @if cx.allows("route.manage") && able {
                a href=(change) aria-label=(format!("Change the address for {}", audience.label.to_lowercase())) {
                    @if route.is_some() { "Change" } @else { "Choose" }
                }
            }
        },
    ]
}

/// Links to the page of one address.
pub(super) fn address_href(cx: &Cx, route: &pb::Route) -> String {
    crate::web::console::manage::cx::with_query(
        &cx.page_href("delivery"),
        &[("address", &route.stable_id)],
    )
}

/// Renders an address's health with the reported problem.
pub(super) fn health_cell(health: &Health) -> Html {
    html! {
        (ui::badge(health.tone, health.label))
        @if !health.error.is_empty() { small { (sentence(&health.error)) } }
    }
}

fn all_addresses(cx: &Cx, topology: &Topology, infrastructure: &Infrastructure) -> Html {
    let manages = cx.allows("route.manage");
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
                html! {
                    (labels(&served(spec.and_then(|spec| spec.capabilities.as_ref()))))
                    @if !published.is_empty() { small { "Published for " (labels(&published).to_lowercase()) } }
                },
                html! { (access::describe(spec.and_then(|spec| spec.access_policy.as_ref()), Some(infrastructure))) },
            ]
        })
        .collect();
    let working = topology
        .routes
        .iter()
        .filter(|route| health(route).tone == Tone::Good)
        .count();
    let about = if rows.is_empty() {
        String::new()
    } else {
        format!("{working} of {} working.", rows.len())
    };
    let empty = ui::empty(
        "People can't download from an address of your own yet",
        "Set one up on this Hub, or on a CDN or storage provider you use.",
        manages.then(|| ui::button("Set up an address", &cx.action_href("address-setup"))),
    );
    ui::section_with(
        "All addresses",
        &about,
        html! {
            @if manages {
                (ui::button_secondary("Add one by hand", &cx.action_href("address-add")))
            }
        },
        ui::filterable(
            "addresses",
            rows.len(),
            ui::table(
                "Addresses",
                &["Address", "Status", "Serves", "Who can download"],
                &rows,
                empty,
            ),
        ),
    )
}

/// Explains which address would answer a request, without sending it.
async fn request_check(cx: &Cx, topology: &Topology) -> Html {
    let wanted = cx.query.get("check");
    let kind = cx.query.get("for");
    let kinds = AUDIENCES
        .iter()
        .filter(|audience| !topology.surface.is_cache || !matches!(audience.key, "git" | "oci"));
    ui::section(
        "Check a download link",
        "Paste a link that doesn't work to see which address handles it, or why none does. Nothing is downloaded.",
        html! {
            form.action-form method="get" {
                div.field {
                    label.field-label for="check" { "Link" }
                    input.input id="check" name="check" type="url" value=(wanted) placeholder="https://…" required autocomplete="off" spellcheck="false";
                }
                div.field {
                    label.field-label for="check-for" { "What is it for?" }
                    select.input id="check-for" name="for" {
                        @for audience in kinds { option value=(audience.key) selected[audience.key == kind] { (audience.label) } }
                    }
                }
                button.button.secondary type="submit" { "Check link" }
            }
            @if !wanted.is_empty() { (check_result(cx, topology, wanted, kind).await) }
        },
    )
}

async fn check_result(cx: &Cx, topology: &Topology, link: &str, kind: &str) -> Html {
    let kind = if kind.is_empty() { "nix_cache" } else { kind };
    let result = cx
        .svc
        .explain_surface_request(
            cx.auth(),
            pb::ExplainSurfaceRequestRequest {
                surface: Some(topology.surface.reference()),
                url: link.to_string(),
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
                    Some(route) => (ui::note(Tone::Good, "An address handles this link", html! {
                        p { a href=(address_href(cx, route)) { (route.canonical_rendered_url) } ". " (source(route)) "." }
                    })),
                    None => (ui::note(Tone::Bad, "No address handles this link", html! {
                        (rejections(topology, link))
                    })),
                }
                (decisions(&answer.decisions, &answer.rejection_reasons))
            }
        }
    }
}

/// Says why each address on the same hostname doesn't match a link.
fn rejections(topology: &Topology, link: &str) -> Html {
    let host = super::describe::host_of(link);
    let candidates: Vec<_> = topology
        .routes
        .iter()
        .filter(|route| super::describe::host_of(&route.canonical_rendered_url) == host)
        .collect();
    html! {
        @if candidates.is_empty() {
            p { "None of the addresses above use the hostname " code { (host) } ". Check the link for typing mistakes." }
        } @else {
            ul { @for route in candidates {
                li {
                    code { (route.canonical_rendered_url) } " is " (health(route).label.to_lowercase())
                    ", and serves " (labels(&served(route.spec.as_ref().and_then(|spec| spec.capabilities.as_ref()))).to_lowercase()) "."
                }
            } }
            p { "The link has to start with one of these addresses, and the address has to work and serve what you're after." }
        }
    }
}

/// Lists the service's own reasoning for people who need every detail.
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

/// Shows a failed lookup in place, keeping the rest of the page.
pub(super) fn explain_problem(problem: &Problem) -> Html {
    ui::note(
        Tone::Bad,
        &problem.title,
        html! { p { (problem.detail.as_deref().unwrap_or(&problem.advice)) } },
    )
}

/// Says which access is missing before someone looks for a hidden option.
fn missing_access(cx: &Cx) -> Html {
    let access = delivery_setup_access(cx.permissions());
    html! {
        @if cx.allows("route.manage") && !access.can_start() {
            p.dim {
                "You can set up addresses on this Hub. To use a CDN or storage provider, you also need permission to manage gateways and to view storage bindings and endpoints. A new hostname also needs permission to manage endpoints and domains, and to view networks."
            }
        } @else if !cx.allows("route.manage") {
            p.dim { "You can look but not change anything here. Setting up addresses needs permission to manage routes." }
        }
    }
}
