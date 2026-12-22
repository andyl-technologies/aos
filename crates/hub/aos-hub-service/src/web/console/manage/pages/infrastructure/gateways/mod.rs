//! Gateways: list and detail views.

mod access;
pub(super) mod edit;
pub(super) mod lifecycle;

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::common::{page_of, request_path, shared_badge, shared_note, technical, usage};
use super::delete::Delete;
use super::estate::{Estate, Kind, detail_href, provider_label};
use super::grants;
use crate::service::RpcError;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Lists gateways, or renders one gateway when `id` is set.
///
/// # Errors
///
/// Returns not-found for an unknown gateway, or a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("id") {
        return detail(cx, &id).await;
    }

    let mut estate = Estate::load(cx, Kind::ALL).await?;
    let mut gateways = std::mem::take(&mut estate.gateways);
    gateways.sort_by_cached_key(|gateway| {
        (
            estate.binding_name(binding_of(gateway)),
            estate.gateway_address(gateway),
        )
    });
    let (shown, pager) = page_of(cx, &gateways);
    let rows: Vec<Vec<Html>> = shown
        .iter()
        .map(|gateway| {
            let spec = gateway.desired.clone().unwrap_or_default();
            vec![
                html! {
                    a href=(detail_href(cx, Kind::Gateway, &gateway.stable_id)) { (estate.gateway_address(gateway)) }
                    (shared_badge(&estate, &gateway.owner_scope_key))
                },
                html! { (estate.binding_name(&spec.binding_id)) },
                health(gateway),
                html! { (access::describe(&estate, spec.access_policy.as_ref())) },
                usage(&gateway.grants),
            ]
        })
        .collect();
    let add = cx
        .allows("gateway.manage")
        .then(|| ui::button("Add gateway", &cx.action_href("gateway-create")));
    Ok(Page::new(
        "Gateways",
        html! {
            (ui::filterable("gateways", rows.len(), ui::table(
                "Gateways",
                &["Gateway", "Storage", "Status", "Access", "Used by"],
                &rows,
                ui::empty("No gateways", add.clone()),
            )))
            (pager)
        },
    )
    .action_if(
        !rows.is_empty(),
        html! { @if let Some(add) = add { (add) } },
    ))
}

fn binding_of(gateway: &pb::Gateway) -> &str {
    gateway
        .desired
        .as_ref()
        .map_or("", |spec| spec.binding_id.as_str())
}

/// Returns whether the latest gateway generation has been reconciled.
pub(super) fn is_ready(gateway: &pb::Gateway) -> bool {
    gateway.reconciliation_state == "ready"
        && gateway.observed_generation == gateway.desired_generation
}

/// Renders gateway status badge and any reconciliation error.
pub(super) fn health(gateway: &pb::Gateway) -> Html {
    let badge = if gateway.reconciliation_state == "failed" {
        ui::badge(Tone::Bad, "Failed")
    } else if !is_ready(gateway) {
        ui::badge(Tone::Busy, "Updating")
    } else if gateway.enabled {
        ui::badge(Tone::Good, "Active")
    } else {
        ui::badge(Tone::Quiet, "Disabled")
    };
    html! {
        (badge)
        @if !gateway.reconciliation_error.is_empty() { small { (gateway.reconciliation_error) } }
        @else if gateway.enabled && !is_ready(gateway) { small { "Pending reconciliation" } }
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let gateway = estate.gateway(id).ok_or(PageError::NotFound)?;
    let owned = estate.owns(&gateway.owner_scope_key);
    let manageable = owned && cx.allows("gateway.manage");
    let spec = gateway.desired.clone().unwrap_or_default();
    let address = estate.gateway_address(gateway);
    let routes = routes(cx, id).await?;
    let grants = grants::section(cx, &estate, Kind::Gateway, id).await?;
    let technical = technical(
        cx,
        &estate,
        id,
        &gateway.owner_scope_key,
        &gateway.resource_version,
        (gateway.created_at, gateway.updated_at),
        vec![
            ("Desired generation", html! { "v" (gateway.desired_generation) }),
            (
                "Observed generation",
                html! { @if gateway.observed_generation > 0 { "v" (gateway.observed_generation) } @else { span.dim { "None" } } },
            ),
        ],
    )
    .await?;

    let route_rows: Vec<Vec<Html>> = routes
        .iter()
        .map(|route| {
            vec![
                ui::copyable(&route.canonical_url),
                html! { (route.placement_name) },
                html! { code { (route.base_path) } },
            ]
        })
        .collect();
    let edit = (manageable && cx.allows("gateway.grant")).then(|| {
        ui::button_secondary(
            "Edit gateway",
            &cx.action_href_with("gateway-edit", &[("id", id)]),
        )
    });
    let linked = |kind: Kind, id: &str, name: String| {
        html! {
            @if estate.name(kind, id).is_some() { a href=(detail_href(cx, kind, id)) { (name) } } @else { (name) }
        }
    };
    let binding = estate.binding(&spec.binding_id);
    let body = html! {
        (shared_note(&estate, &gateway.owner_scope_key, Kind::Gateway))
        @if !gateway.reconciliation_error.is_empty() {
            (ui::note(Tone::Bad, "Reconciliation failed", html! { p { (gateway.reconciliation_error) } }))
        } @else if is_ready(gateway) && !gateway.enabled && manageable {
            (ui::note(Tone::Quiet, "Disabled", html! { p { "Reconciled. Enable gateway to serve traffic." } }))
        } @else if !is_ready(gateway) {
            (ui::note(Tone::Busy, "Updating", html! { p { "Reconciling endpoint and storage attachment." } }))
        }
        (diagram(&estate, gateway))
        (ui::section_with(
            "Settings",
            html! { @if let Some(edit) = edit { (edit) } },
            ui::facts(&[
                ("Status", health(gateway)),
                ("Endpoint", html! {
                    (linked(Kind::Endpoint, &spec.endpoint_id, estate.address_of(&spec.endpoint_id)))
                    small { "v" (spec.endpoint_generation) }
                }),
                ("Client path", html! { @if is_root(&spec.client_base_path) { "/" } @else { code { (spec.client_base_path) } } }),
                ("Storage", html! {
                    (linked(Kind::Storage, &spec.binding_id, estate.binding_name(&spec.binding_id)))
                    @if let Some(binding) = binding { small { (provider_label(binding)) } }
                }),
                ("Origin prefix", html! { @if is_root(&spec.origin_prefix) { "/" } @else { code { (spec.origin_prefix) } } }),
                ("Access", html! { (access::describe(&estate, spec.access_policy.as_ref())) }),
            ]),
        ))
        (ui::section(
            "Routes",
            ui::table("Gateway routes", &["Route", "Replica", "Path"], &route_rows, html! {
                p.dim { "No routes." }
            }),
        ))
        (grants)
        (technical)
    };
    let waiting = !is_ready(gateway) && gateway.reconciliation_state != "failed";
    let query = [("id", id)];
    Ok(Page::new(address, ui::live("gateway", waiting, body))
        .action_if(
            manageable,
            html! {
                @if gateway.enabled {
                    (ui::button_danger("Disable", &cx.action_href_with("gateway-disable", &query)))
                } @else {
                    @if is_ready(gateway) { (ui::button("Enable", &cx.action_href_with("gateway-enable", &query))) " " }
                    (ui::button_danger("Delete", &cx.action_href_with(Delete::key(Kind::Gateway), &query)))
                }
            },
        ))
}

/// Loads route previews served through `id`.
///
/// # Errors
///
/// Returns service failures other than missing access.
pub(super) async fn routes(cx: &Cx, id: &str) -> Result<Vec<pb::GatewayRoutePreview>, PageError> {
    let previewed = cx
        .svc
        .preview_gateway_routes(
            cx.auth(),
            pb::GetTopologyResourceRequest {
                stable_id: id.to_string(),
            },
        )
        .await;
    match previewed {
        Ok(response) => Ok(response.routes),
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn is_root(path: &str) -> bool {
    path.trim_matches('/').is_empty()
}

fn diagram(estate: &Estate, gateway: &pb::Gateway) -> Html {
    let spec = gateway.desired.clone().unwrap_or_default();
    let endpoint = estate.endpoint(&spec.endpoint_id);
    let domain = endpoint
        .and_then(|endpoint| endpoint.host.as_ref())
        .and_then(|host| match host.host.as_ref() {
            Some(pb::endpoint_host::Host::DomainId(id)) => estate.domain(id),
            _ => None,
        });
    let endpoint_address = estate.address_of(&spec.endpoint_id);
    let storage = estate.binding_name(&spec.binding_id);
    let path = if is_root(&spec.client_base_path) {
        "/"
    } else {
        &spec.client_base_path
    };
    let endpoint_state = endpoint
        .and_then(|endpoint| endpoint.observed.as_ref())
        .map_or("", |observed| observed.state.as_str());
    request_path(
        domain.map(|domain| {
            let dns = domain
                .observed
                .as_ref()
                .map_or("", |observed| observed.dns_state.as_str());
            (domain.hostname.as_str(), Tone::of(dns))
        }),
        Some((&endpoint_address, Tone::of(endpoint_state))),
        Some((path, gateway_tone(gateway))),
        Some((&storage, Tone::Good)),
    )
}

fn gateway_tone(gateway: &pb::Gateway) -> Tone {
    if gateway.reconciliation_state == "failed" {
        Tone::Bad
    } else if !is_ready(gateway) {
        Tone::Busy
    } else if gateway.enabled {
        Tone::Good
    } else {
        Tone::Quiet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gateway_is_on_only_when_its_latest_settings_are_confirmed() {
        let mut gateway = pb::Gateway {
            enabled: true,
            desired_generation: 2,
            observed_generation: 1,
            reconciliation_state: "ready".into(),
            ..Default::default()
        };
        assert!(health(&gateway).into_string().contains("Updating"));
        gateway.observed_generation = 2;
        assert!(health(&gateway).into_string().contains("Active"));
        gateway.enabled = false;
        assert!(health(&gateway).into_string().contains("Disabled"));
        gateway.reconciliation_state = "failed".into();
        assert!(health(&gateway).into_string().contains("Failed"));
    }
}
