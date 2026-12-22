//! Endpoints: list and detail views.

pub(super) mod create;
mod probe;
pub(super) mod versions;

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::common::{or_unset, page_of, request_path, shared_badge, shared_note, technical};
use super::delete::Delete;
use super::estate::{Estate, Kind, detail_href};
use super::grants;
use super::pins::{self, endpoint_generations};
use crate::service::RpcError;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Lists endpoints, or renders one endpoint when `id` is set.
///
/// # Errors
///
/// Returns not-found for an unknown endpoint, or a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("id") {
        return detail(cx, &id).await;
    }

    let estate = Estate::load(cx, &[Kind::Domain, Kind::Policy, Kind::Endpoint]).await?;
    let (shown, pager) = page_of(cx, &estate.endpoints);
    let rows: Vec<Vec<Html>> = shown
        .iter()
        .map(|endpoint| {
            let desired = endpoint.desired.clone().unwrap_or_default();
            vec![
                html! {
                    a href=(detail_href(cx, Kind::Endpoint, &endpoint.stable_id)) { (estate.endpoint_address(endpoint)) }
                    (shared_badge(&estate, &endpoint.owner_scope_key))
                },
                health(endpoint),
                html! { (ingress_label(desired.ingress_kind)) },
                html! { (estate.policy_name(&endpoint.network_policy_id)) },
                html! { (used_by(endpoint)) },
            ]
        })
        .collect();
    let add = cx
        .allows("endpoint.manage")
        .then(|| ui::button("Add endpoint", &cx.action_href("endpoint-create")));
    let table = ui::table(
        "Endpoints",
        &["Endpoint", "Status", "Ingress", "Network policy", "Used by"],
        &rows,
        ui::empty("No endpoints", add.clone()),
    );
    Ok(Page::new(
        "Endpoints",
        html! { (ui::filterable("endpoints", rows.len(), table)) (pager) },
    )
    .action_if(
        !rows.is_empty(),
        html! { @if let Some(add) = add { (add) } },
    ))
}

/// Renders the latest observed health of an endpoint.
pub(super) fn health(endpoint: &pb::Endpoint) -> Html {
    let observed = endpoint.observed.clone().unwrap_or_default();
    let outdated = observed.observed_generation > 0
        && observed.observed_generation < endpoint.desired_generation;
    html! {
        (observed_badge(&observed))
        @if !observed.error.is_empty() { small { (observed.error) } }
        @else if outdated { small { "Current generation unchecked" } }
    }
}

fn observed_badge(observed: &pb::EndpointObservedState) -> Html {
    match observed.state.as_str() {
        "healthy" | "observed" => ui::badge(Tone::Good, "Ready"),
        "degraded" => ui::badge(Tone::Warn, "Degraded"),
        "failed" => ui::badge(Tone::Bad, "Failed"),
        "probing" => ui::badge(Tone::Busy, "Checking"),
        _ => ui::badge(Tone::Quiet, "Unchecked"),
    }
}

/// Returns a concise label for an endpoint's ingress mode.
fn ingress_label(kind: i32) -> &'static str {
    match pb::EndpointIngressKind::try_from(kind) {
        Ok(pb::EndpointIngressKind::Hub) => "Hub",
        Ok(pb::EndpointIngressKind::External) => "CDN / storage",
        Ok(pb::EndpointIngressKind::Layer7) => "Layer-7 proxy",
        _ => "Unknown",
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let endpoint = estate.endpoint(id).ok_or(PageError::NotFound)?;
    let owned = estate.owns(&endpoint.owner_scope_key);
    let manageable = owned && cx.allows("endpoint.manage");
    let address = estate.endpoint_address(endpoint);
    let desired = endpoint.desired.clone().unwrap_or_default();
    let observed = endpoint.observed.clone().unwrap_or_default();

    let mut generations = match endpoint_generations(cx, id).await {
        Ok(generations) => generations,
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    generations.sort_by_key(|generation| std::cmp::Reverse(generation.generation));
    let version_rows: Vec<Vec<Html>> = generations
        .iter()
        .map(|generation| version_row(cx, generation, manageable))
        .collect();
    let gateway_rows: Vec<Vec<Html>> = estate
        .gateways
        .iter()
        .filter(|gateway| {
            gateway
                .desired
                .as_ref()
                .is_some_and(|spec| spec.endpoint_id == id)
        })
        .map(|gateway| {
            let spec = gateway.desired.clone().unwrap_or_default();
            vec![
                html! { a href=(detail_href(cx, Kind::Gateway, &gateway.stable_id)) { (estate.gateway_address(gateway)) } },
                html! { (estate.binding_name(&spec.binding_id)) },
                super::gateways::health(gateway),
            ]
        })
        .collect();
    let grants = grants::section(cx, &estate, Kind::Endpoint, id).await?;
    let technical = technical(
        cx,
        &estate,
        id,
        &endpoint.owner_scope_key,
        &endpoint.resource_version,
        (endpoint.created_at, endpoint.updated_at),
        vec![(
            "Identity digest",
            ui::hash(&endpoint.endpoint_identity_digest),
        )],
    )
    .await?;

    let prepare = (manageable && cx.allows("endpoint.grant")).then(|| {
        ui::button_secondary(
            "Edit serving",
            &cx.action_href_with("endpoint-stage", &[("id", id)]),
        )
    });
    let supports_gateways = can_serve_storage(desired.ingress_kind);
    let add_gateway = (cx.allows("gateway.manage") && supports_gateways).then(|| {
        ui::button_secondary(
            "Add gateway",
            &cx.action_href_with("gateway-create", &[("endpoint", id)]),
        )
    });
    let policy = &endpoint.network_policy_id;
    let body = html! {
        (shared_note(&estate, &endpoint.owner_scope_key, Kind::Endpoint))
        @if endpoint.scheme == "http" {
            (ui::note(Tone::Warn, "Unencrypted HTTP", html! { p { "Traffic is not encrypted in transit." } }))
        }
        (diagram(&estate, endpoint))
        (ui::section_with(
            "Serving",
            html! { @if let Some(prepare) = prepare { (prepare) } },
            html! {
                (serving_facts(&desired))
                (ui::facts(&[
                    ("Network policy", html! {
                        @if estate.policy(policy).is_some() { a href=(detail_href(cx, Kind::Policy, policy)) { (estate.policy_name(policy)) } }
                        @else { (estate.policy_name(policy)) }
                        small { "v" (desired.boundary_revision) }
                    }),
                ]))
            },
        ))
        (ui::section("Last check", ui::facts(&[
            ("Status", health(endpoint)),
            ("Listener", yes_no(observed.listener_observed)),
            ("TLS", if endpoint.scheme == "https" { yes_no(observed.tls_observed) } else { html! { span.dim { "None" } } }),
            ("Generation", html! { @if observed.observed_generation > 0 { "v" (observed.observed_generation) " / v" (endpoint.desired_generation) } @else { span.dim { "Unchecked" } } }),
            ("Observed", if observed.observed_generation > 0 { ui::time(observed.observed_at) } else { html! { span.dim { "Never" } } }),
        ])))
        @if !version_rows.is_empty() {
            (ui::section(
                "Generations",
                ui::table("Generations", &["Generation", "Status", "Settings", "Shared", ""], &version_rows, html! {}),
            ))
        }
        @if supports_gateways || !gateway_rows.is_empty() {
            (ui::section_with(
                "Gateways",
                html! { @if let Some(add) = add_gateway { (add) } },
                ui::table("Gateways", &["Gateway", "Storage", "Status"], &gateway_rows, html! {
                    p.dim { "No gateways." }
                }),
            ))
        }
        (grants)
        (technical)
    };
    Ok(Page::new(address, body)
        .lead(format!(
            "{} · {}",
            ingress_label(desired.ingress_kind),
            used_by(endpoint),
        ))
        .action_if(
            manageable,
            ui::button_danger(
                "Delete",
                &cx.action_href_with(Delete::key(Kind::Endpoint), &[("id", id)]),
            ),
        ))
}

fn used_by(endpoint: &pb::Endpoint) -> String {
    let mut impacts = pins::live(&endpoint.grants);
    impacts.retain(|impact| impact.target_stable_id != endpoint.stable_id);
    pins::summary(&impacts)
}

/// Returns whether a gateway can attach to an endpoint with `ingress`.
pub(super) fn can_serve_storage(ingress: i32) -> bool {
    matches!(
        pb::EndpointIngressKind::try_from(ingress),
        Ok(pb::EndpointIngressKind::External | pb::EndpointIngressKind::Layer7)
    )
}

fn yes_no(value: bool) -> Html {
    if value {
        ui::badge(Tone::Good, "Verified")
    } else {
        ui::badge(Tone::Quiet, "Unobserved")
    }
}

fn diagram(estate: &Estate, endpoint: &pb::Endpoint) -> Html {
    let address = estate.endpoint_address(endpoint);
    let domain = match endpoint.host.as_ref().and_then(|host| host.host.as_ref()) {
        Some(pb::endpoint_host::Host::DomainId(id)) => estate.domain(id),
        _ => None,
    };
    let state = endpoint
        .observed
        .as_ref()
        .map_or("", |observed| observed.state.as_str());
    let Some(gateway) = estate.gateways.iter().find(|gateway| {
        gateway
            .desired
            .as_ref()
            .is_some_and(|spec| spec.endpoint_id == endpoint.stable_id)
    }) else {
        return html! {};
    };

    let storage = gateway
        .desired
        .as_ref()
        .map(|spec| estate.binding_name(&spec.binding_id));
    let path = estate.gateway_address(gateway);
    request_path(
        domain.map(|domain| {
            let dns = domain
                .observed
                .as_ref()
                .map_or("", |observed| observed.dns_state.as_str());
            (domain.hostname.as_str(), Tone::of(dns))
        }),
        Some((&address, Tone::of(state))),
        Some((
            &path,
            if gateway.enabled {
                Tone::Good
            } else {
                Tone::Quiet
            },
        )),
        storage.as_deref().map(|name| (name, Tone::Good)),
    )
}

fn serving_facts(spec: &pb::EndpointRevisionSpec) -> Html {
    let tls = spec.tls.clone().unwrap_or_default();
    let identity = probe::parse(&spec.probe_configuration_ref);
    ui::facts(&[
        ("Ingress", html! { (ingress_label(spec.ingress_kind)) }),
        (
            "Certificate",
            html! {
                @if spec.tls.is_none() { span.dim { "None" } }
                @else {
                    (or_unset(&tls.provider)) small { code { (tls.certificate_ref) } }
                    @if tls.require_client_certificate { small { "mTLS required" } }
                }
            },
        ),
        (
            "Listener",
            html! { code { (spec.listener_configuration_ref) } },
        ),
        (
            "Probe signing",
            match identity {
                Some(identity) => html! {
                    (probe::signer_label(&identity.provider)) small { code { (identity.signer_secret_ref) } }
                    small { (ui::hash(&identity.public_key)) }
                },
                None => or_unset(&spec.probe_configuration_ref),
            },
        ),
    ])
}

fn version_row(cx: &Cx, generation: &pb::EndpointGeneration, manageable: bool) -> Vec<Html> {
    let spec = generation.desired.clone().unwrap_or_default();
    let observed = generation.observed.clone().unwrap_or_default();
    let number = generation.generation.to_string();
    let consumers = grants::explicit(&generation.grants).count();
    vec![
        html! { "v" (number) small { (ui::time(generation.created_at)) } },
        html! {
            @if generation.selected { (ui::badge(Tone::Good, "Active")) } @else { (ui::badge(Tone::Quiet, "Inactive")) }
            @if observed.observed_generation > 0 { small { (ui::humanize(&observed.state)) } }
        },
        html! {
            details { summary { "Settings" }
                (serving_facts(&spec))
                p.dim { "Network policy v" (spec.boundary_revision) " · " (ui::hash(&generation.content_digest)) }
            }
        },
        html! { @if consumers == 0 { span.dim { "None" } } @else { (consumers) } },
        html! {
            @if manageable && !generation.selected {
                a href=(cx.action_href_with("endpoint-activate", &[("id", &generation.endpoint_id), ("version", &number)])) {
                    "Activate"
                }
            }
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateways_are_offered_only_where_the_service_accepts_them() {
        assert!(can_serve_storage(pb::EndpointIngressKind::External as i32));
        assert!(can_serve_storage(pb::EndpointIngressKind::Layer7 as i32));
        assert!(!can_serve_storage(pb::EndpointIngressKind::Hub as i32));
        assert!(!can_serve_storage(0));
    }

    #[test]
    fn an_old_check_does_not_vouch_for_a_new_version() {
        let html = health(&pb::Endpoint {
            desired_generation: 2,
            observed: Some(pb::EndpointObservedState {
                observed_generation: 1,
                state: "healthy".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .into_string();
        assert!(html.contains("Ready"));
        assert!(html.contains("unchecked"));
    }
}
