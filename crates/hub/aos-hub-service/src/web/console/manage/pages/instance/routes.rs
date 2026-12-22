//! Container routes: one address that serves images from every registry.
//!
//! ```text
//! docker pull images.example.com/acme/tools/app:1.0
//!             └── route ───────┘ └ registry ┘└ image ┘
//! ```
//!
//! The longest enabled registry name that prefixes the image name wins. A
//! route may also name one registry for images without such a prefix.

use std::collections::BTreeMap;

use aos_hub_api as pb;
use maud::{Html, html};

use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::pages::Page;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Lists every instance container route.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let routes = all(cx).await?;
    let create = ui::button("Add route", &cx.action_href("container-route-create"));
    let convert = ui::button_secondary("Convert route", &cx.action_href("container-route-convert"));

    let body = html! {
        @if routes.is_empty() {
            (ui::empty(
                "No container routes",
                Some(html! { (create) " " (convert) }),
            ))
        }
        @for route in &routes { (route_card(cx, route)) }
        (ui::section("Pull format", ui::copyable(&format!(
            "docker pull {}/<org>/<registry>/<image>:<tag>",
            routes.first().map_or("images.example.com", host)
        ))))
    };
    let page = Page::new("Container routes", body);
    Ok(if routes.is_empty() {
        page
    } else {
        page.action(convert).action(create)
    })
}

fn route_card(cx: &Cx, route: &pb::InstanceOciRoute) -> Html {
    let spec = route.spec.clone().unwrap_or_default();
    let subject = [("id", route.stable_id.as_str())];
    let (tone, state, about) = readiness(route);
    let default = if spec.default_registry.is_empty() {
        "Rejected"
    } else {
        &spec.default_registry
    };
    ui::section_with(
        host(route),
        html! {
            (ui::button_secondary("Edit", &cx.action_href_with("container-route-edit", &subject)))
            " "
            (ui::button_secondary(if spec.enabled { "Disable" } else { "Enable" }, &cx.action_href_with("container-route-switch", &subject)))
            @if !spec.enabled {
                " " (ui::button_danger("Delete", &cx.action_href_with("container-route-delete", &subject)))
            }
        },
        html! {
            (ui::facts(&[
                ("Status", html! { (ui::badge(tone, state)) @if !about.is_empty() { " " span.dim { (about) } } }),
                ("Access", html! { (access_label(spec.access_policy.as_ref())) }),
                ("Default registry", html! { (default) }),
            ]))
            details.technical {
                summary { "Technical details" }
                (ui::facts(&[
                    ("Route", html! { code { (route.stable_id) } }),
                    ("URL", html! { code { (route.canonical_rendered_url) } }),
                    ("Endpoint", html! { code { (spec.endpoint_id) } ", generation " (spec.endpoint_generation) }),
                    ("Version", html! { (route.resource_version) }),
                    ("Updated", ui::time(route.updated_at)),
                ]))
            }
        },
    )
}

fn readiness(route: &pb::InstanceOciRoute) -> (Tone, &'static str, &'static str) {
    if !is_enabled(route) {
        (Tone::Quiet, "Disabled", "")
    } else if route.ready {
        (Tone::Good, "Ready", "")
    } else {
        (Tone::Warn, "Unready", "Endpoint health check pending.")
    }
}

/// Returns whether the route is turned on.
pub(super) fn is_enabled(route: &pb::InstanceOciRoute) -> bool {
    route.spec.as_ref().is_some_and(|spec| spec.enabled)
}

/// Returns the route's hostname, with the port when it isn't the usual one.
pub(super) fn host(route: &pb::InstanceOciRoute) -> &str {
    route
        .canonical_rendered_url
        .split_once("://")
        .map_or(route.canonical_rendered_url.as_str(), |(_, rest)| rest)
        .trim_end_matches('/')
}

/// Returns sign-in restrictions, when the policy has any.
pub(super) fn hub_auth(policy: Option<&pb::DeliveryAccessPolicy>) -> Option<&pb::HubAuthPolicy> {
    match policy?.policy.as_ref()? {
        pb::delivery_access_policy::Policy::HubAuth(policy) => Some(policy),
        _ => None,
    }
}

/// Describes who may connect.
pub(super) fn access_label(policy: Option<&pb::DeliveryAccessPolicy>) -> &'static str {
    if hub_auth(policy).is_some() {
        "Authenticated only"
    } else {
        "Per-registry visibility"
    }
}

/// Reads every instance container route.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn all(cx: &Cx) -> Result<Vec<pb::InstanceOciRoute>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_instance_oci_routes(
                cx.auth(),
                pb::ListInstanceOciRoutesRequest {
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.routes, page.next_page_token))
    })
    .await
}

/// Reads every registry the viewer can see.
///
/// # Errors
///
/// Returns service failures.
pub(super) async fn all_registries(cx: &Cx) -> Result<Vec<pb::Registry>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_registries(
                cx.auth(),
                pb::ListRegistriesRequest {
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.registries, page.next_page_token))
    })
    .await
}

/// Reads the endpoints the instance owns.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn instance_endpoints(cx: &Cx) -> Result<Vec<pb::Endpoint>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_endpoints(
                cx.auth(),
                pb::ListTopologyResourcesRequest {
                    owner_scope_key: "instance".into(),
                    page_size: PAGE_SIZE,
                    page_token,
                    include_granted: false,
                },
            )
            .await
            .map(|page| (page.endpoints, page.next_page_token))
    })
    .await
}

/// Reads the domains the instance owns.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn instance_domains(cx: &Cx) -> Result<Vec<pb::Domain>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_domains(
                cx.auth(),
                pb::ListDomainsRequest {
                    owner_scope_key: "instance".into(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.domains, page.next_page_token))
    })
    .await
}

/// Indexes hostnames by domain identity.
pub(super) fn hostnames(domains: &[pb::Domain]) -> BTreeMap<String, String> {
    domains
        .iter()
        .map(|domain| (domain.stable_id.clone(), domain.hostname.clone()))
        .collect()
}

/// Names an endpoint by the address people would use to reach it.
pub(super) fn endpoint_address(
    endpoint: &pb::Endpoint,
    hosts: &BTreeMap<String, String>,
) -> String {
    use pb::endpoint_host::Host;

    let host = match endpoint.host.as_ref().and_then(|host| host.host.as_ref()) {
        Some(Host::DomainId(id)) => hosts.get(id).cloned().unwrap_or_else(|| id.clone()),
        Some(Host::Ipv4(bytes)) => <[u8; 4]>::try_from(bytes.as_slice())
            .map(|octets| std::net::Ipv4Addr::from(octets).to_string())
            .unwrap_or_default(),
        Some(Host::Ipv6(bytes)) => <[u8; 16]>::try_from(bytes.as_slice())
            .map(|octets| format!("[{}]", std::net::Ipv6Addr::from(octets)))
            .unwrap_or_default(),
        None => String::new(),
    };
    let usual = matches!(
        (endpoint.scheme.as_str(), endpoint.effective_port),
        ("https", 443) | ("http", 80)
    );
    if usual {
        host
    } else {
        format!("{host}:{}", endpoint.effective_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_is_named_by_host_not_url() {
        let route = pb::InstanceOciRoute {
            canonical_rendered_url: "https://images.example.com/".into(),
            ..Default::default()
        };
        assert_eq!(host(&route), "images.example.com");
    }

    #[test]
    fn endpoints_are_named_by_address() {
        let endpoint = |scheme: &str, port, host| pb::Endpoint {
            scheme: scheme.into(),
            effective_port: port,
            host: Some(pb::EndpointHost { host: Some(host) }),
            ..Default::default()
        };
        use pb::endpoint_host::Host;
        let hosts = BTreeMap::from([("domain:1".to_string(), "images.example.com".to_string())]);

        let named = endpoint("https", 443, Host::DomainId("domain:1".into()));
        assert_eq!(endpoint_address(&named, &hosts), "images.example.com");
        let numeric = endpoint("http", 8080, Host::Ipv4(vec![10, 0, 0, 1]));
        assert_eq!(endpoint_address(&numeric, &hosts), "10.0.0.1:8080");
    }

    #[test]
    fn a_disabled_route_is_off_even_when_its_endpoint_is_healthy() {
        let route = pb::InstanceOciRoute {
            ready: true,
            ..Default::default()
        };
        assert_eq!(readiness(&route).1, "Disabled");
    }
}
