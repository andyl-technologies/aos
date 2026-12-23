//! The Hub's front page: every registry the caller may open.

use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::LIST_PER_PAGE;
use super::chrome::{document, pager_nav, query_string};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, StateLine};
use crate::web::host_delivery::{HostDelivery, HostRoutes};

/// Renders the registry list, optionally narrowed by `query`.
///
/// `query` matches slugs, names, and descriptions. `host_routes`, when the
/// route dispatcher supplied it, marks registries that clients cannot fetch
/// from the requested host; their pages explain why.
pub fn instance_home(
    rows: &[(RegistryRecord, Option<IndexStatus>)],
    query: Option<&str>,
    page_number: usize,
    started: Instant,
    session: &SessionIndicator,
    host_routes: Option<&HostRoutes>,
) -> String {
    let needle = query.map(str::to_lowercase);
    let matches: Vec<_> = rows
        .iter()
        .filter(|(registry, status)| {
            needle
                .as_deref()
                .is_none_or(|needle| mentions(registry, status.as_ref(), needle))
        })
        .collect();
    let pager = Pager::new(page_number, LIST_PER_PAGE, matches.len());

    let body = html! {
        header.page-head {
            h1 { "Registries" }
            @if session.email.is_some() {
                div.page-actions { (ui::button("Create registry", "/-/orgs")) }
            }
        }
        @if rows.is_empty() {
            (no_registries(session))
        } @else {
            form.public-search method="get" role="search" data-live {
                label {
                    span.visually-hidden { "Search registries" }
                    input type="search" name="q" value=(query.unwrap_or(""))
                        placeholder="Name or description" aria-label="Search registries";
                }
                " " button { "Search" }
            }
            // The live filter rewrites this line as the visitor types.
            p.dim data-live-count aria-live="polite" {
                @match query {
                    Some(query) => {
                        (matches.len()) " of " (rows.len()) " registries matching \"" (query) "\""
                    },
                    None => { (rows.len()) @if rows.len() == 1 { " registry" } @else { " registries" } },
                }
            }
            @if matches.is_empty() {
                (ui::empty(
                    "No registries match.",
                    Some(html! {
                        a href="/" { "Show all registries" } " · "
                        a href=(format!("/-/search?{}", query_string(&[("q", query)]))) { "Search the whole Hub" }
                    }),
                ))
            } @else {
                (registry_table(pager.slice(&matches), host_routes))
                (pager_nav(pager, "/", &query_string(&[("q", query)])))
            }
        }
    };

    document("Registries", &[], body, &StateLine::timed(started), session)
}

/// Whether a registry's slug, name, or description contains `needle`.
fn mentions(registry: &RegistryRecord, status: Option<&IndexStatus>, needle: &str) -> bool {
    let name = status.and_then(|status| status.name.as_deref());
    let description = status.and_then(|status| status.description.as_deref());
    [Some(registry.slug.as_str()), name, description]
        .into_iter()
        .flatten()
        .any(|text| text.to_lowercase().contains(needle))
}

fn no_registries(session: &SessionIndicator) -> Html {
    if session.email.is_some() {
        return ui::empty(
            "No registries",
            Some(ui::button("Create registry", "/-/orgs")),
        );
    }
    ui::empty(
        "No public registries",
        Some(ui::button("Sign in", "/login")),
    )
}

fn registry_table(
    rows: &[&(RegistryRecord, Option<IndexStatus>)],
    host_routes: Option<&HostRoutes>,
) -> Html {
    html! {
        div.table-scroll role="region" aria-label="Registries" tabindex="0" {
            table.registry-list data-live-list data-live-noun="registries" {
                thead { tr {
                    th scope="col" { "Registry" }
                    th scope="col" { "Description" }
                    th scope="col" { "Updated" }
                } }
                tbody {
                    @for (registry, status) in rows {
                        (registry_row(registry, status.as_ref(), host_routes))
                    }
                }
            }
        }
    }
}

fn registry_row(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    host_routes: Option<&HostRoutes>,
) -> Html {
    let name = status.and_then(|status| status.name.as_deref());
    let description = status.and_then(|status| status.description.as_deref());
    let updated = status.and_then(|status| status.indexed_at);
    let delivery_badge = host_routes
        .map(|routes| routes.delivery(&registry.slug))
        .and_then(HostDelivery::badge_html);

    let org_slug = registry.slug.split_once('/').map(|(org, _)| org);
    let secondary_name = name
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .filter(|value| {
            !value.eq_ignore_ascii_case(&registry.slug)
                && org_slug.is_none_or(|org| !value.eq_ignore_ascii_case(org))
        });

    html! {
        tr {
            td {
                a.registry-name href=(format!("/{}/", registry.slug)) { (registry.slug) }
                @if registry.visibility != "public" { " " span.badge { (ui::humanize(&registry.visibility)) } }
                // The badge is fixed markup chosen by delivery state.
                @if let Some(badge) = delivery_badge { " " (Html::from_already_escaped(badge.to_string())) }
                @if let Some(display_name) = secondary_name { div.subline { (display_name) } }
            }
            td { @match description {
                Some(description) => (description),
                None => span.dim { "—" },
            } }
            td.nowrap { @match updated {
                Some(updated) => (ui::time(updated)),
                None => span.dim { "Unpublished" },
            } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry};
    use super::*;

    #[tokio::test]
    async fn instance_home_lists_registry_identity_and_filters() {
        let mut nested = registry();
        nested.slug = "demo/cdn".into();
        let mut titled = registry();
        titled.slug = "demo/prod".into();
        let rows = vec![
            (
                registry(),
                Some(IndexStatus {
                    state: "<bad&state>".into(),
                    error: None,
                    last_indexed_commit: None,
                    name: Some("Demo".into()),
                    description: Some("Fixture registry".into()),
                    readme: None,
                    support: None,
                    indexed_at: None,
                    generation: 0,
                    content_digest: None,
                }),
            ),
            (
                nested,
                Some(IndexStatus {
                    state: "fresh".into(),
                    error: None,
                    last_indexed_commit: None,
                    name: Some("demo".into()),
                    description: None,
                    readme: None,
                    support: None,
                    indexed_at: None,
                    generation: 0,
                    content_digest: None,
                }),
            ),
            (
                titled,
                Some(IndexStatus {
                    state: "fresh".into(),
                    error: None,
                    last_indexed_commit: None,
                    name: Some("Production CDN".into()),
                    description: None,
                    readme: None,
                    support: None,
                    indexed_at: None,
                    generation: 0,
                    content_digest: None,
                }),
            ),
        ];
        let html = instance_home(&rows, None, 1, Instant::now(), &anon(), None);
        assert!(html.contains("href=\"/demo/\">demo</a>"));
        assert!(html.contains("href=\"/demo/cdn/\">demo/cdn</a>"));
        assert!(html.contains("href=\"/demo/prod/\">demo/prod</a>"));
        assert!(!html.contains("<div class=\"subline\">Demo</div>"));
        assert!(!html.contains("<div class=\"subline\">demo</div>"));
        assert!(html.contains("<div class=\"subline\">Production CDN</div>"));
        assert!(html.contains("<td>Fixture registry</td>"));
        assert!(html.contains("Unpublished"));
        assert!(!html.contains("<bad&state>"));
        assert!(!html.contains("aria-label=\"Breadcrumb\""));
        assert!(!html.contains("A registry publishes"));

        let html = instance_home(&rows, Some("fixture"), 1, Instant::now(), &anon(), None);
        assert!(html.contains("1 of 3 registries match"));
        let html = instance_home(&rows, Some("zzz"), 1, Instant::now(), &anon(), None);
        assert!(html.contains("0 of 3 registries match"));
        assert!(html.contains("No registries match."));
    }

    #[test]
    fn an_empty_hub_offers_the_next_step_for_the_visitor() {
        let anonymous = instance_home(&[], None, 1, Instant::now(), &anon(), None);
        assert!(anonymous.contains("No public registries"));
        assert!(anonymous.contains("href=\"/login\""));
        assert!(!anonymous.contains("Create registry"));

        let member = SessionIndicator::signed_in("a@example.com");
        let signed_in = instance_home(&[], None, 1, Instant::now(), &member, None);
        assert!(signed_in.contains("No registries"));
        assert!(signed_in.contains("Create registry"));
        assert!(signed_in.contains("href=\"/-/orgs\""));
    }
}
