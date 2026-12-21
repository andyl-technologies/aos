//! Gateways: paths that lead from an endpoint straight to storage.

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

/// Lists gateways, or shows one when the query names it.
///
/// # Errors
///
/// Returns not-found for an unknown gateway, or a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("id") {
        return detail(cx, &id).await;
    }

    let mut estate = Estate::load(cx, Kind::ALL).await?;
    // Keep gateways to the same storage together.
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
    let explanation = html! {
        (ui::empty(
            "No gateways yet",
            "A gateway lets clients download straight from storage through your CDN or proxy. You only need one when the Hub itself shouldn't serve the files.",
            add.clone(),
        ))
        (request_path(None, None, None, None))
    };
    Ok(Page::new(
        "Gateways",
        html! {
            (ui::filterable("gateways", rows.len(), ui::table(
                "Gateways",
                &["Address", "Storage", "Status", "Who can download", "Used by"],
                &rows,
                explanation,
            )))
            (pager)
        },
    )
    .lead("Fast paths from an endpoint straight to storage, without going through the Hub.")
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

/// Returns whether the Hub has confirmed the latest settings.
pub(super) fn is_ready(gateway: &pb::Gateway) -> bool {
    gateway.reconciliation_state == "ready"
        && gateway.observed_generation == gateway.desired_generation
}

/// Renders whether a gateway is on and whether it works.
pub(super) fn health(gateway: &pb::Gateway) -> Html {
    let badge = if gateway.reconciliation_state == "failed" {
        ui::badge(Tone::Bad, "Not working")
    } else if !is_ready(gateway) {
        ui::badge(Tone::Busy, "Being prepared")
    } else if gateway.enabled {
        ui::badge(Tone::Good, "On")
    } else {
        ui::badge(Tone::Quiet, "Ready, but off")
    };
    html! {
        (badge)
        @if !gateway.reconciliation_error.is_empty() { small { (gateway.reconciliation_error) } }
        @else if gateway.enabled && !is_ready(gateway) { small { "Turned on. The latest change isn't live yet" } }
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
            (
                "Settings version",
                html! { (gateway.desired_generation) },
            ),
            (
                "Confirmed version",
                html! { @if gateway.observed_generation > 0 { (gateway.observed_generation) } @else { "None yet" } },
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
            "Change",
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
            (ui::note(Tone::Bad, "This gateway has a problem", html! { p { (gateway.reconciliation_error) } }))
        } @else if is_ready(gateway) && !gateway.enabled && manageable {
            (ui::note(Tone::Quiet, "Ready to turn on", html! { p { "The Hub has confirmed the settings. Nobody can download through this gateway until you turn it on." } }))
        } @else if !is_ready(gateway) {
            (ui::note(Tone::Busy, "Waiting for confirmation", html! { p { "The Hub checks that the endpoint and storage work together. This continues on its own." } }))
        }
        (diagram(&estate, gateway))
        (ui::section_with(
            "Settings",
            "",
            html! { @if let Some(edit) = edit { (edit) } },
            ui::facts(&[
                ("Status", health(gateway)),
                ("Endpoint", html! {
                    (linked(Kind::Endpoint, &spec.endpoint_id, estate.address_of(&spec.endpoint_id)))
                    small { "Version " (spec.endpoint_generation) }
                }),
                ("Path on the endpoint", html! { @if is_root(&spec.client_base_path) { "The whole address" } @else { code { (spec.client_base_path) } } }),
                ("Storage", html! {
                    (linked(Kind::Storage, &spec.binding_id, estate.binding_name(&spec.binding_id)))
                    @if let Some(binding) = binding { small { (provider_label(binding)) } }
                }),
                ("Folder in storage", html! { @if is_root(&spec.origin_prefix) { "Everything" } @else { code { (spec.origin_prefix) } } }),
                ("Who can download", html! { (access::describe(&estate, spec.access_policy.as_ref())) }),
            ]),
        ))
        (ui::section(
            "URLs it serves",
            "Registries and caches that send downloads through this gateway.",
            ui::table("URLs it serves", &["URL", "Copy it comes from", "Path"], &route_rows, html! {
                p.dim { "Nothing uses this gateway yet. Choose it in the delivery settings of a registry or cache." }
            }),
        ))
        (grants)
        (technical)
    };
    let waiting = !is_ready(gateway) && gateway.reconciliation_state != "failed";
    let query = [("id", id)];
    Ok(Page::new(address, ui::live("gateway", waiting, body))
        .lead("Sends downloads straight to storage.")
        .action_if(
            manageable,
            html! {
                @if gateway.enabled {
                    (ui::button_danger("Turn off", &cx.action_href_with("gateway-disable", &query)))
                } @else {
                    @if is_ready(gateway) { (ui::button("Turn on", &cx.action_href_with("gateway-enable", &query))) " " }
                    (ui::button_danger("Delete", &cx.action_href_with(Delete::key(Kind::Gateway), &query)))
                }
            },
        ))
}

/// Loads the URLs that go through a gateway.
///
/// # Errors
///
/// Returns the service failure.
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
        // Someone the gateway is shared with may use it but not see who else
        // does.
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn is_root(path: &str) -> bool {
    path.trim_matches('/').is_empty()
}

/// Draws the whole way from hostname to storage.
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
        "Whole address"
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
        assert!(health(&gateway).into_string().contains("Being prepared"));
        gateway.observed_generation = 2;
        assert!(health(&gateway).into_string().contains(" On<"));
        gateway.enabled = false;
        assert!(health(&gateway).into_string().contains("off"));
        gateway.reconciliation_state = "failed".into();
        assert!(health(&gateway).into_string().contains("Not working"));
    }
}
