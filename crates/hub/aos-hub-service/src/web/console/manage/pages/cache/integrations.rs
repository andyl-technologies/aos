//! Connected registries, their retention rules, and coverage.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::super::cache_cleanup::rules::describe;
use super::population::{NOT_AUTOMATIC, trigger_label};
use super::shared::{count, live_integrations};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz::{self, Share};

/// Registries per page. Each one also needs its own coverage lookup.
const REGISTRIES: u32 = 20;

/// Most missing objects listed for one registry.
const MISSING: usize = 50;

/// Renders every connected registry.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let page = cx.query.get("page");
    let request = pb::ListCacheRegistryIntegrationsRequest {
        cache_id: cx.cache_slug()?.to_string(),
        page_size: REGISTRIES,
        page_token: page.to_string(),
    };
    let found = cx
        .svc
        .list_cache_registry_integrations(cx.auth(), request)
        .await?;

    let integrations = live_integrations(cx, found.integrations).await?;
    let mut panels = Vec::with_capacity(integrations.len());
    for integration in &integrations {
        let coverage = coverage(cx, &integration.registry_id).await;
        panels.push(panel(cx, integration, coverage.as_ref()));
    }
    let can_connect = cx.allows("registry.configure") || cx.allows("cache.retention.manage");
    let first = (!page.is_empty()).then(|| cx.here_with(&[]));
    let next = (!found.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &found.next_page_token)]));

    let body = html! {
        @if panels.is_empty() {
            (ui::empty(
                "No connected registries",
                can_connect.then(|| ui::button("Connect registry", &cx.action_href("cache-connect"))),
            ))
        }
        @for panel in &panels { (panel) }
        (ui::pager(first.as_deref(), next.as_deref()))
    };
    Ok(Page::new("Connected registries", body).action_if(
        can_connect && !panels.is_empty(),
        ui::button("Connect registry", &cx.action_href("cache-connect")),
    ))
}

/// Loads what a registry needs and what's stored, if the viewer may see it.
///
/// Coverage is supporting detail, so a failure hides it instead of the page.
async fn coverage(cx: &Cx, registry: &str) -> Option<pb::CoverageResponse> {
    let request = pb::GetPopulationTargetRequest {
        cache_id: cx.cache_slug().ok()?.to_string(),
        registry_id: registry.to_string(),
    };
    cx.svc.get_coverage(cx.auth(), request).await.ok()
}

fn panel(
    cx: &Cx,
    integration: &pb::CacheIntegration,
    coverage: Option<&pb::CoverageResponse>,
) -> Html {
    let registry = integration.registry_id.as_str();
    let link = |key: &str| cx.action_href_with(key, &[("registry", registry)]);
    let can_configure = cx.allows("registry.configure");
    let can_keep = cx.allows("cache.retention.manage");

    let offered = html! {
        @if integration.publications.is_empty() {
            (ui::badge(Tone::Quiet, "Disabled"))
            @if can_configure { " " a href=(link("cache-connect")) { "Offer" } }
        } @else {
            (ui::badge(Tone::Good, "Active")) " "
            a href=(format!("/{registry}/-/settings/caches")) { "Manage" }
        }
    };
    let kept = html! {
        @if let Some(selector) = selector(integration) {
            ul { @for part in describe(&selector) { li { (part) } } }
            @if can_keep { a href=(link("retention-rule")) { "Edit rule" } }
        } @else {
            (ui::badge(Tone::Warn, "None"))
            @if can_keep { " " a href=(link("retention-rule")) { "Add rule" } }
        }
    };

    let mut rows = vec![("Client access", offered), ("Retention rule", kept)];
    if let Some(target) = &integration.population {
        rows.push(("Replication", copying(target, can_configure, &link)));
    }

    ui::section_with(
        registry,
        ui::button_secondary("View registry", &format!("/{registry}")),
        html! {
            (ui::facts(&rows))
            @if let Some(coverage) = coverage { (coverage_view(integration, coverage)) }
        },
    )
}

fn selector(integration: &pb::CacheIntegration) -> Option<pb::RetentionSelector> {
    integration
        .retention
        .as_ref()
        .and_then(|retention| retention.desired.as_ref())
        .and_then(|desired| desired.selector.clone())
}

fn copying(
    target: &pb::PopulationTarget,
    can_configure: bool,
    link: &dyn Fn(&str) -> String,
) -> Html {
    let desired = target.desired.clone().unwrap_or_default();
    html! {
        (trigger_label(&desired.trigger))
        @if desired.required { " (missing treated as error)" }
        div {
            @if can_configure {
                a href=(link("population-run")) { "Copy now" } " · "
                a href=(link("population-repair")) { "Copy missing" } " · "
            }
            a href=(link("population-check")) { "Check" }
            @if can_configure {
                " · " a href=(link("population-edit")) { "Edit" }
                " · " a href=(link("population-stop")) { "Stop" }
            }
        }
        p.dim { (NOT_AUTOMATIC) }
    }
}

fn coverage_view(integration: &pb::CacheIntegration, coverage: &pb::CoverageResponse) -> Html {
    if coverage.required_objects == 0 {
        return html! {
            p.dim {
                @if integration.retention.is_some() {
                    "Rule matches 0 objects. Refresh after publishing."
                } @else {
                    "Add a retention rule to track coverage."
                }
            }
        };
    }

    let missing = coverage
        .required_objects
        .saturating_sub(coverage.present_objects);
    let required = integration
        .population
        .as_ref()
        .and_then(|target| target.desired.as_ref())
        .is_some_and(|desired| desired.required);
    html! {
        h3 { "Coverage" }
        (viz::proportion("Coverage", &[
            (Share::Keep, "Present", coverage.present_objects, count(coverage.present_objects, "object")),
            (Share::Delete, "Missing", missing, count(missing, "object")),
        ]))
        @if missing > 0 {
            (ui::note(if required { Tone::Bad } else { Tone::Warn }, "Missing objects", html! {
                p { "Clients fall back to source builds or other caches. Cleanup is blocked until uploaded or removed from retention." }
            }))
            details {
                summary { "Missing objects" }
                ul { @for hash in coverage.missing_store_hashes.iter().take(MISSING) { li { code { (hash) } } } }
                @if coverage.missing_store_hashes.len() > MISSING {
                    p.dim { "And " (coverage.missing_store_hashes.len() - MISSING) " more." }
                }
            }
        }
        p.dim { "Checked " (ui::time(coverage.observed_at)) }
    }
}
