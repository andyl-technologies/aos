//! Registry health: whether the Hub can read it and clients can download it.

use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::chrome::{crumb, document, hash, registry_crumbs, registry_nav_at_release, state_line};
use crate::stack::StackNode;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console_render::{SessionIndicator, ago};

/// One delivery route's identity and configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteHealthRow {
    /// Stable route identity.
    pub id: String,
    /// Exact endpoint identity.
    pub endpoint_id: String,
    /// Canonical base path.
    pub base_path: String,
    /// Serving mode.
    pub mode: String,
    /// Enabled desired state.
    pub enabled: bool,
    /// Capabilities selected by the immutable current route snapshot.
    pub capabilities: Vec<String>,
}

/// Renders index status, the client cache policy, and delivery routes.
pub fn health_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    stack: Option<&StackNode>,
    routes: &[RouteHealthRow],
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let enabled_routes = routes.iter().filter(|route| route.enabled).count();

    let body = html! {
        (registry_nav_at_release(slug, "health", None))
        h1 { "Health" }
        p.lede { "Whether the Hub can read this registry and whether clients can download from it." }

        h2 { "Summary" }
        dl.health-summary {
            div {
                dt { "Registry index" }
                dd { (index_state(status)) p { (index_detail(status)) } }
            }
            div {
                dt { "Cache stack" }
                dd {
                    @if stack.is_some() {
                        (ui::badge(Tone::Good, "Configured"))
                        p { "The registry tells clients which binary caches to try, listed below." }
                    } @else {
                        (ui::badge(Tone::Quiet, "Not configured"))
                        p { "The registry does not name any binary caches, so clients download from the registry itself." }
                    }
                }
            }
            div {
                dt { "Delivery routes" }
                dd {
                    @if enabled_routes > 0 { (ui::badge(Tone::Good, "Configured")) }
                    @else { (ui::badge(Tone::Warn, "Not configured")) }
                    p {
                        (enabled_routes) " of " (routes.len()) " delivery "
                        (if routes.len() == 1 { "route is" } else { "routes are" }) " enabled."
                        @if enabled_routes == 0 { " Clients cannot download from this registry until one is." }
                    }
                }
            }
        }

        @if let Some(stack) = stack {
            h2 { "Cache stack" }
            p.dim { "Clients look for a package in this order." }
            pre.cache-stack { (cache_stack(stack)) }
        }
        @if !routes.is_empty() { (route_table(routes)) }
    };

    document(
        &format!("{slug} health"),
        &registry_crumbs(slug, &[crumb("Health")]),
        body,
        &state_line(status, started),
        session,
    )
}

fn index_state(status: Option<&IndexStatus>) -> Html {
    let Some(status) = status else {
        return ui::badge(Tone::Bad, "Unavailable");
    };
    match status.state.as_str() {
        "fresh" => ui::badge(Tone::Good, "Up to date"),
        "empty" => ui::badge(Tone::Quiet, "Empty"),
        "indexing" | "pending" => ui::badge(Tone::Busy, "Refreshing"),
        "stale" => ui::badge(Tone::Warn, "Unreachable"),
        "failed" => ui::badge(Tone::Bad, "Refresh failed"),
        other => ui::badge(Tone::Bad, &ui::humanize(other)),
    }
}

fn index_detail(status: Option<&IndexStatus>) -> Html {
    let Some(status) = status else {
        return html! { "The Hub has no record of reading this registry." };
    };
    html! {
        @if let Some(error) = &status.error { "Refresh failed: " (error) " " }
        @if let Some(commit) = &status.last_indexed_commit {
            "Last successful refresh indexed commit " (hash(commit))
            @if let Some(indexed_at) = status.indexed_at { " " (ago(indexed_at)) }
            "."
        } @else {
            "Nothing has been published yet."
        }
    }
}

fn route_table(routes: &[RouteHealthRow]) -> Html {
    html! {
        h2 { "Routes" }
        p.dim { "A route is an address clients download from." }
        div.table-scroll role="region" aria-label="Delivery routes" tabindex="0" {
            table {
                thead { tr {
                    th scope="col" { "Path" }
                    th scope="col" { "State" }
                    th scope="col" { "Served by" }
                    th scope="col" { "Serves" }
                    th scope="col" { "Identity" }
                } }
                tbody { @for route in routes {
                    tr {
                        td { code { (if route.base_path.is_empty() { "/" } else { route.base_path.as_str() }) } }
                        td {
                            @if route.enabled { (ui::badge(Tone::Good, "Enabled")) }
                            @else { (ui::badge(Tone::Quiet, "Disabled")) }
                        }
                        td { (mode_label(&route.mode)) }
                        td { (route.capabilities.iter().map(|name| capability_label(name)).collect::<Vec<_>>().join(", ")) }
                        td { code { (route.id) } div.subline { "endpoint " code { (route.endpoint_id) } } }
                    }
                } }
            }
        }
    }
}

fn mode_label(mode: &str) -> String {
    match mode {
        "hub_proxy" => "This Hub".to_string(),
        "hub_redirect" => "This Hub, redirecting to storage".to_string(),
        other => ui::humanize(other),
    }
}

fn capability_label(capability: &str) -> &str {
    match capability {
        "git" => "registry metadata",
        "cache" => "packages",
        "web" => "web pages",
        "oci" => "containers",
        other => other,
    }
}

/// Draws a committed cache stack as an indented tree.
fn cache_stack(stack: &StackNode) -> String {
    fn walk(node: &StackNode, depth: usize, lines: &mut Vec<String>) {
        let indent = "  ".repeat(depth);
        let (rule, members) = match node {
            StackNode::Endpoint(url) => {
                lines.push(format!("{indent}{url}"));
                return;
            }
            StackNode::Try(members) => ("try (fall-through; first hit wins)", members),
            StackNode::Mirror(members) => ("mirror (every member must be complete)", members),
        };
        lines.push(format!("{indent}{rule}"));
        for member in members {
            walk(member, depth + 1, lines);
        }
    }

    let mut lines = Vec::new();
    walk(stack, 0, &mut lines);
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry};
    use super::*;

    #[test]
    fn health_page_summarizes_live_health() {
        let status = IndexStatus {
            state: "fresh".into(),
            error: None,
            last_indexed_commit: Some("a".repeat(64)),
            name: None,
            description: None,
            readme: None,
            support: None,
            indexed_at: Some(aos_hub_model::clock::now_unix_secs() - 2 * 86_400),
            generation: 1,
            content_digest: None,
        };
        let stack = StackNode::Endpoint("https://cache.example".into());
        let routes = [RouteHealthRow {
            id: "route:primary".into(),
            endpoint_id: "endpoint:cdn".into(),
            base_path: "/demo".into(),
            mode: "hub_proxy".into(),
            enabled: true,
            capabilities: vec!["git".into(), "cache".into(), "web".into()],
        }];

        let html = health_page(
            &registry(),
            Some(&status),
            Some(&stack),
            &routes,
            Instant::now(),
            &anon(),
        );

        assert!(html.contains("<h2>Summary</h2>"));
        assert!(html.contains("Registry index"));
        assert!(html.contains("Up to date"));
        assert!(html.contains("Last successful refresh indexed commit"));
        assert!(html.contains("<span class=\"hash-control\">"));
        assert!(html.contains("2d ago"));
        assert!(!html.contains("&lt;span class=&quot;hash-control&quot;"));
        assert!(html.contains("1 of 1 delivery route is enabled."));
    }

    #[test]
    fn health_page_renders_stack_tree() {
        let stack = StackNode::Try(vec![
            StackNode::Mirror(vec![
                StackNode::Endpoint("https://a".into()),
                StackNode::Endpoint("https://b".into()),
            ]),
            StackNode::Endpoint("https://c".into()),
        ]);
        let html = health_page(
            &registry(),
            None,
            Some(&stack),
            &[],
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("Cache stack"));
        assert!(html.contains("try (fall-through"));
        assert!(html.contains("mirror (every member must be complete)"));
        assert!(html.contains("https://a"));
        assert!(html.contains("https://b"));
        assert!(html.contains("https://c"));
    }
}
