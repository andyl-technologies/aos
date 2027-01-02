//! Capability-first OS ability explorer (`/-/abilities`).
//!
//! Renders a release platform's verified [`NativeReleaseGraph`] as a two-pane
//! reference workbench using the shared [`super::reference_ui`] components:
//!
//! - Top chrome: `ReleaseContext::bar`, [`CoordinateHeader`] with platform
//!   switcher pills and verified release-graph digest, and a clickable Release
//!   Health Strip (`abilities · operations · selected · unselected ·
//!   multi-provider`).
//! - Left sticky rail: OS subsystem navigation with operation counts plus
//!   quick handler-health filters.
//! - Right main pane: segmented `Operations` / `Packages` view toggle,
//!   [`ReferenceFacetBar`] (`?q=`, `Ability`, `Role`, `Handler`, removable
//!   active chips, live summary, and `Expand all / Collapse all`), and
//!   25-item paginated [`AbilityOperationRow`] +
//!   [`super::reference_ui::OperationDrawer`] cards.
//!
//! Every retained reference in `graph` is coordinate- and SHA-256-verified
//! fail-closed on every request, while filtering and health counts read from
//! the pre-projected [`AbilityIndexSummary`] cached alongside the graph.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, ensure};
use aos_core::Sha256Digest;
use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use aos_module_docs::runtime::RuntimeDocument;
use aos_module_docs::runtime::deployment::NativeReleaseGraph;
use maud::{Html, html};

use super::assets::asset_version;
use super::browse::BrowseQuery;
use super::browse_pages::{
    crumb, document, hash, pager_nav, query_string, registry_crumbs, state_line,
};
use super::console::manage::ui;
use super::console_render::{Pager, SessionIndicator};
use super::reference_ui::{
    AbilityOperationRow, ActiveFilterChip, CoordinateHeader, FacetOption, FacetSelect,
    PageDataKind, PaginationBar, PlatformLink, QuickAction, ReferenceContext, ReferenceFacetBar,
    ReferencePageData, SectionTab, SectionTabs, ability_anchor,
};
use super::release_browse::ReleaseContext;
use crate::service::native_doc_cache::{
    AbilityIndexSummary, AbilityOperationRecord, AbilitySubsystem,
};

/// Operations (in `view=operations`) or packages (in `view=packages`) rendered
/// per page on `/-/abilities`.
pub const ABILITIES_PER_PAGE: usize = 25;

/// Maximum ability operations rendered inline inside a single package card on
/// `/-/abilities?view=packages` before linking out to the package's full
/// abilities reference so large releases stay well within the 1 MiB HTML budget.
pub const MAX_OPERATIONS_PER_PACKAGE_CARD: usize = 10;

/// Upper bound on `<option>` choices rendered inside the Ability `<select>`
/// facet so pathological releases with hundreds of distinct ability names stay
/// comfortably within the `< 120 KiB` HTML budget.
const MAX_ABILITY_FACET_CHOICES: usize = 80;

/// Active view mode on `/-/abilities`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AbilityView {
    /// Capability-first cross-package operation listing (default).
    Operations,
    /// Package-grouped view (`?view=packages`).
    Packages,
}

impl AbilityView {
    fn from_query(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("packages") => Self::Packages,
            _ => Self::Operations,
        }
    }

    const fn query_token(self) -> Option<&'static str> {
        match self {
            Self::Operations => None,
            Self::Packages => Some("packages"),
        }
    }

    const fn noun_singular(self) -> &'static str {
        match self {
            Self::Operations => "operation",
            Self::Packages => "package",
        }
    }

    const fn noun_plural(self) -> &'static str {
        match self {
            Self::Operations => "operations",
            Self::Packages => "packages",
        }
    }
}

/// Active query state for building canonical `/-/abilities` filter URLs.
#[derive(Clone, Copy, Debug)]
struct AbilityFilterState<'a> {
    release: &'a str,
    platform: Option<&'a str>,
    view: AbilityView,
    subsystem: Option<AbilitySubsystem>,
    ability: Option<&'a str>,
    role: Option<&'a str>,
    handler: Option<&'a str>,
    q: Option<&'a str>,
}

impl<'a> AbilityFilterState<'a> {
    fn query_string(self) -> String {
        query_string(&[
            ("release", Some(self.release)),
            ("platform", self.platform),
            ("view", self.view.query_token()),
            ("subsystem", self.subsystem.map(AbilitySubsystem::slug)),
            ("ability", self.ability),
            ("role", self.role),
            ("handler", self.handler),
            ("q", self.q),
        ])
    }

    fn href(self, path: &str) -> String {
        format!("{path}?{}", self.query_string())
    }

    fn has_active_filters(self) -> bool {
        self.subsystem.is_some()
            || self.ability.is_some()
            || self.role.is_some()
            || self.handler.is_some()
            || self.q.is_some()
    }

    fn cleared(self) -> Self {
        Self {
            subsystem: None,
            ability: None,
            role: None,
            handler: None,
            q: None,
            ..self
        }
    }

    fn kept_pairs(self) -> Vec<(&'static str, &'a str)> {
        let mut pairs = Vec::new();
        if let Some(platform) = self.platform {
            pairs.push(("platform", platform));
        }
        if let Some(view) = self.view.query_token() {
            pairs.push(("view", view));
        }
        if let Some(subsystem) = self.subsystem {
            pairs.push(("subsystem", subsystem.slug()));
        }
        if let Some(ability) = self.ability {
            pairs.push(("ability", ability));
        }
        if let Some(role) = self.role {
            pairs.push(("role", role));
        }
        if let Some(handler) = self.handler {
            pairs.push(("handler", handler));
        }
        if let Some(q) = self.q {
            pairs.push(("q", q));
        }
        pairs
    }
}

/// Renders the capability-first `/-/abilities` workbench for one release
/// platform.
///
/// Every retained reference in `graph` is coordinate- and SHA-256-checked
/// fail-closed before rendering, while filtering, subsystem counts, and health
/// statistics are read from the pre-projected [`AbilityIndexSummary`]. Only
/// packages appearing on the active 25-item page are parsed into full
/// [`RuntimeDocument`] contracts for [`AbilityOperationRow`] rendering.
///
/// # Errors
///
/// Returns an error if any retained reference fails its checked identity or
/// SHA-256 digest, or if the pre-projected summary references an out-of-range
/// package or missing operation.
#[allow(clippy::too_many_arguments)]
pub fn page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    graph: &NativeReleaseGraph,
    summary: &AbilityIndexSummary,
    platforms: &[String],
    requested_platform: Option<&str>,
    query: &BrowseQuery,
    digest: &str,
    started: Instant,
    session: &SessionIndicator,
) -> Result<String> {
    let slug = &registry.slug;
    let path = format!("/{slug}/-/abilities");

    verify_graph_fail_closed(graph, summary)?;

    let view = AbilityView::from_query(query.view.as_deref());
    let selected_subsystem = query.subsystem.as_deref().and_then(AbilitySubsystem::parse);
    let selected_ability = query
        .ability
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let selected_role = query
        .role
        .as_deref()
        .map(str::trim)
        .filter(|value| matches!(*value, "declares" | "handles" | "consumes"));
    let selected_handler = query
        .handler
        .as_deref()
        .map(str::trim)
        .filter(|value| matches!(*value, "selected" | "unselected" | "multi"));
    let search_term = query.query();

    let state = AbilityFilterState {
        release: &graph.release,
        platform: requested_platform,
        view,
        subsystem: selected_subsystem,
        ability: selected_ability,
        role: selected_role,
        handler: selected_handler,
        q: search_term,
    };

    let platform_links: Vec<PlatformLink<'_>> = if platforms.len() > 1 {
        platforms
            .iter()
            .map(|platform| PlatformLink {
                platform: platform.as_str(),
                href: AbilityFilterState {
                    platform: Some(platform.as_str()),
                    ..state
                }
                .href(&path),
                active: graph.platform == *platform,
            })
            .collect()
    } else {
        Vec::new()
    };

    let docs_index_href = format!(
        "/{slug}/-/docs?{}",
        query_string(&[
            ("release", Some(&graph.release)),
            ("kind", Some("operation")),
            ("platform", Some(&graph.platform)),
        ])
    );
    let actions = [QuickAction {
        label: "Docs index →",
        href: &docs_index_href,
        primary: false,
    }];
    let subtitle = format!(
        "Capability-first OS ability graph · {} {} across {} {}",
        summary.health.total_operations,
        plural(summary.health.total_operations, "operation", "operations"),
        summary.health.total_packages,
        plural(summary.health.total_packages, "package", "packages"),
    );
    let header = CoordinateHeader {
        title: "Native ability declarations",
        subtitle: Some(&subtitle),
        release: Some(&graph.release),
        version: None,
        platform: Some(&graph.platform),
        platforms: &platform_links,
        digest: Some(digest),
        actions: &actions,
    };

    let bar_kept = state.kept_pairs();

    if graph.references.is_empty() {
        let content = html! {
            (header.render())
            (ui::empty("No native ability declarations have been published in this release.", None))
            (render_source_footer(graph, digest))
        };
        return Ok(frame(
            registry, status, context, &bar_kept, content, started, session,
        ));
    }

    let search_tokens: Vec<String> = search_term
        .map(|term| {
            term.split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let matched_operations: Vec<&AbilityOperationRecord> = summary
        .operations
        .iter()
        .filter(|record| {
            matches_record_filters(
                record,
                selected_subsystem,
                selected_ability,
                selected_role,
                selected_handler,
                &search_tokens,
            )
        })
        .collect();

    let mut matched_by_package: BTreeMap<usize, Vec<&AbilityOperationRecord>> = BTreeMap::new();
    for record in &matched_operations {
        matched_by_package
            .entry(record.reference_index)
            .or_default()
            .push(*record);
    }
    let matched_package_groups: Vec<(usize, Vec<&AbilityOperationRecord>)> =
        matched_by_package.into_iter().collect();

    let filtered_op_count = matched_operations.len();
    let filtered_pkg_count = matched_package_groups.len();
    let (active_total, unfiltered_total) = match view {
        AbilityView::Operations => (filtered_op_count, summary.health.total_operations),
        AbilityView::Packages => (filtered_pkg_count, summary.health.total_packages),
    };

    let pager = Pager::new(query.page_number(), ABILITIES_PER_PAGE, active_total);
    let pager_query = state.query_string();
    let pagination = PaginationBar {
        pager,
        path: &path,
        query: &pager_query,
        total: active_total,
        unfiltered_total: state.has_active_filters().then_some(unfiltered_total),
        noun_singular: view.noun_singular(),
        noun_plural: view.noun_plural(),
    };

    let health_strip = render_health_strip(&path, summary, state);
    let left_rail = render_left_rail(&path, summary, state);

    let ops_view_href = AbilityFilterState {
        view: AbilityView::Operations,
        ..state
    }
    .href(&path);
    let pkgs_view_href = AbilityFilterState {
        view: AbilityView::Packages,
        ..state
    }
    .href(&path);
    let view_tabs = [
        SectionTab {
            id: "operations",
            label: "Operations",
            href: &ops_view_href,
            count: Some(filtered_op_count),
            active: view == AbilityView::Operations,
        },
        SectionTab {
            id: "packages",
            label: "Packages",
            href: &pkgs_view_href,
            count: Some(filtered_pkg_count),
            active: view == AbilityView::Packages,
        },
    ];

    let facet_bar_html = render_facet_bar(&path, summary, state, pagination.summary_text());
    let clear_href = state.cleared().href(&path);
    let mut page_data = ReferencePageData::new(PageDataKind::Abilities, slug);
    page_data.release = Some(graph.release.clone());
    page_data.platform = Some(graph.platform.clone());
    page_data.digest = Some(digest.to_owned());
    let main_list_html = match view {
        AbilityView::Operations => render_operations_page(
            slug,
            graph,
            pager.slice(&matched_operations),
            &mut page_data,
        )?,
        AbilityView::Packages => render_packages_page(
            slug,
            graph,
            pager.slice(&matched_package_groups),
            &mut page_data,
        )?,
    };
    let composer_src = format!("/_assets/ref-composer.js?v={}", asset_version());

    let top_pager = pager_nav(pager, &path, &pager_query);
    let bottom_pager = if pager.pages() > 1 {
        pager_nav(pager, &path, &pager_query)
    } else {
        html! {}
    };

    let content = html! {
        (header.render())
        (health_strip)
        div.ref-layout data-ref-scope data-ref-noun=(view.noun_plural()) {
            (left_rail)
            div.ref-main {
                (SectionTabs {
                    aria_label: "Ability explorer view mode",
                    tabs: &view_tabs,
                    scroll_spy: false,
                }.render())
                (facet_bar_html)
                @if active_total == 0 {
                    (ui::empty(
                        "No matching ability declarations.",
                        Some(html! { a href=(clear_href) { "Show all" } }),
                    ))
                } @else {
                    (top_pager)
                    (main_list_html)
                    (bottom_pager)
                }
            }
        }
        (render_source_footer(graph, digest))
        (page_data.render_island())
        script src=(composer_src) defer {}
    };

    Ok(frame(
        registry, status, context, &bar_kept, content, started, session,
    ))
}

/// Renders the page when there are no declarations to show.
///
/// `release` is the selected release, or `None` when the registry has none.
#[must_use]
pub fn empty_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    release: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let title = match release {
        Some(_) => "No native ability declarations have been published in this release.",
        None => "No native ability declarations have been published in this registry yet.",
    };
    let content = html! {
        header.ref-coord-header {
            div.ref-coord-top {
                div.ref-coord-title {
                    h1 { "Native ability declarations" }
                }
            }
        }
        (ui::empty(title, None))
    };
    frame(registry, status, context, &[], content, started, session)
}

/// Verifies every retained reference's coordinate binding and SHA-256 digest
/// fail-closed across the entire graph, regardless of which page is viewed.
fn verify_graph_fail_closed(
    graph: &NativeReleaseGraph,
    summary: &AbilityIndexSummary,
) -> Result<()> {
    for reference in &graph.references {
        ensure!(
            reference.identity.registry_commit == graph.registry_commit
                && reference.identity.platform == graph.platform,
            "native release reference coordinate differs from graph identity"
        );
        ensure!(
            Sha256Digest::of_bytes(reference.reference_json.as_bytes())
                == reference.identity.document_sha256,
            "native reference digest differs"
        );
    }
    ensure!(
        summary.health.total_packages <= graph.references.len(),
        "ability index summary package count exceeds release graph references"
    );
    Ok(())
}

/// Renders the top Release Health Strip with clickable quick-filter links.
fn render_health_strip(
    path: &str,
    summary: &AbilityIndexSummary,
    state: AbilityFilterState<'_>,
) -> Html {
    let health = summary.health;
    let all_href = state.cleared().href(path);
    let selected_href = AbilityFilterState {
        handler: Some("selected"),
        ..state
    }
    .href(path);
    let unselected_href = AbilityFilterState {
        handler: Some("unselected"),
        ..state
    }
    .href(path);
    let multi_href = AbilityFilterState {
        handler: Some("multi"),
        ..state
    }
    .href(path);

    let unselected_class = if health.unselected_count > 0 {
        "ref-metric ref-metric-warn"
    } else {
        "ref-metric"
    };
    let multi_class = if health.multi_provider_count > 0 {
        "ref-metric ref-metric-busy"
    } else {
        "ref-metric"
    };

    html! {
        nav.ref-metrics.ref-health-strip aria-label="Release ability health" {
            a.ref-metric href=(all_href) {
                strong { (health.total_abilities) }
                " " (plural(health.total_abilities, "ability", "abilities"))
            }
            span.ref-metric-sep aria-hidden="true" { "·" }
            a.ref-metric href=(all_href) {
                strong { (health.total_operations) }
                " " (plural(health.total_operations, "operation", "operations"))
            }
            span.ref-metric-sep aria-hidden="true" { "·" }
            a.ref-metric.ref-metric-good
                href=(selected_href)
                aria-current=[(state.handler == Some("selected")).then_some("true")] {
                strong { (health.selected_count) }
                " selected"
            }
            span.ref-metric-sep aria-hidden="true" { "·" }
            a class=(unselected_class)
                href=(unselected_href)
                aria-current=[(state.handler == Some("unselected")).then_some("true")] {
                strong { (health.unselected_count) }
                " unselected"
            }
            span.ref-metric-sep aria-hidden="true" { "·" }
            a class=(multi_class)
                href=(multi_href)
                aria-current=[(state.handler == Some("multi")).then_some("true")] {
                strong { (health.multi_provider_count) }
                " multi-provider"
            }
        }
    }
}

/// Renders the sticky left OS subsystem and handler-health navigation rail.
fn render_left_rail(
    path: &str,
    summary: &AbilityIndexSummary,
    state: AbilityFilterState<'_>,
) -> Html {
    let all_subsystems_href = AbilityFilterState {
        subsystem: None,
        ..state
    }
    .href(path);
    let all_handlers_href = AbilityFilterState {
        handler: None,
        ..state
    }
    .href(path);
    let selected_href = AbilityFilterState {
        handler: Some("selected"),
        ..state
    }
    .href(path);
    let unselected_href = AbilityFilterState {
        handler: Some("unselected"),
        ..state
    }
    .href(path);
    let multi_href = AbilityFilterState {
        handler: Some("multi"),
        ..state
    }
    .href(path);

    html! {
        aside.ref-rail aria-label="Subsystem and health filters" {
            div {
                h2.ref-rail-heading { "Subsystems" }
                nav.ref-rail-toc aria-label="OS subsystems" {
                    a href=(all_subsystems_href)
                        aria-current=[state.subsystem.is_none().then_some("location")] {
                        span { "All subsystems" }
                        span.ref-count { (summary.health.total_operations) }
                    }
                    @for subsystem in AbilitySubsystem::ALL {
                        @let count = summary.subsystem_counts.get(&subsystem).copied().unwrap_or(0);
                        @if count > 0 || state.subsystem == Some(subsystem) {
                            @let keep_ability = state
                                .ability
                                .filter(|name| AbilitySubsystem::classify(name) == subsystem);
                            @let href = AbilityFilterState {
                                subsystem: Some(subsystem),
                                ability: keep_ability,
                                ..state
                            }.href(path);
                            a href=(href)
                                aria-current=[(state.subsystem == Some(subsystem)).then_some("location")] {
                                span { (subsystem.label()) }
                                span.ref-count { (count) }
                            }
                        }
                    }
                }
            }

            div {
                h2.ref-rail-heading { "Handler health" }
                nav.ref-rail-toc aria-label="Handler health filters" {
                    a href=(all_handlers_href)
                        aria-current=[state.handler.is_none().then_some("location")] {
                        span { "All handlers" }
                        span.ref-count { (summary.health.total_operations) }
                    }
                    a href=(selected_href)
                        aria-current=[(state.handler == Some("selected")).then_some("location")] {
                        span { "Selected" }
                        span.ref-count { (summary.health.selected_count) }
                    }
                    a.ref-rail-warn[summary.health.unselected_count > 0]
                        href=(unselected_href)
                        aria-current=[(state.handler == Some("unselected")).then_some("location")] {
                        span { "Unselected" }
                        span.ref-count { (summary.health.unselected_count) }
                    }
                    a href=(multi_href)
                        aria-current=[(state.handler == Some("multi")).then_some("location")] {
                        span { "Multi-provider" }
                        span.ref-count { (summary.health.multi_provider_count) }
                    }
                }
            }
        }
    }
}

/// Renders the shared [`ReferenceFacetBar`] with `?q=`, Ability, Role, and
/// Handler facets, removable active filter chips, result counter, and
/// `Expand all / Collapse all`.
fn render_facet_bar(
    path: &str,
    summary: &AbilityIndexSummary,
    state: AbilityFilterState<'_>,
    result_summary: String,
) -> Html {
    let ability_choices = bounded_ability_choices(summary, state.subsystem, state.ability);
    let ability_options: Vec<FacetOption<'_>> = ability_choices
        .iter()
        .map(|(value, label)| FacetOption {
            value: value.as_str(),
            label: label.as_str(),
        })
        .collect();

    const ROLE_OPTIONS: [FacetOption<'static>; 3] = [
        FacetOption {
            value: "declares",
            label: "Declares",
        },
        FacetOption {
            value: "handles",
            label: "Handles",
        },
        FacetOption {
            value: "consumes",
            label: "Consumes",
        },
    ];
    const HANDLER_OPTIONS: [FacetOption<'static>; 3] = [
        FacetOption {
            value: "selected",
            label: "Selected",
        },
        FacetOption {
            value: "unselected",
            label: "Unselected",
        },
        FacetOption {
            value: "multi",
            label: "Multi-provider",
        },
    ];

    let mut facets = Vec::with_capacity(3);
    if !ability_options.is_empty() {
        facets.push(FacetSelect {
            name: "ability",
            label: "Ability",
            all_label: "All abilities",
            options: &ability_options,
            selected: state.ability,
        });
    }
    facets.push(FacetSelect {
        name: "role",
        label: "Role",
        all_label: "All roles",
        options: &ROLE_OPTIONS,
        selected: state.role,
    });
    facets.push(FacetSelect {
        name: "handler",
        label: "Handler",
        all_label: "All handlers",
        options: &HANDLER_OPTIONS,
        selected: state.handler,
    });

    let mut hidden: Vec<(&str, &str)> = vec![("release", state.release)];
    if let Some(platform) = state.platform {
        hidden.push(("platform", platform));
    }
    if let Some(view) = state.view.query_token() {
        hidden.push(("view", view));
    }
    if let Some(subsystem) = state.subsystem {
        hidden.push(("subsystem", subsystem.slug()));
    }

    let mut active_chips = Vec::new();
    if let Some(q) = state.q {
        active_chips.push(ActiveFilterChip {
            label: "Search",
            value: q,
            remove_href: AbilityFilterState { q: None, ..state }.href(path),
        });
    }
    if let Some(subsystem) = state.subsystem {
        active_chips.push(ActiveFilterChip {
            label: "Subsystem",
            value: subsystem.label(),
            remove_href: AbilityFilterState {
                subsystem: None,
                ..state
            }
            .href(path),
        });
    }
    if let Some(ability) = state.ability {
        active_chips.push(ActiveFilterChip {
            label: "Ability",
            value: ability,
            remove_href: AbilityFilterState {
                ability: None,
                ..state
            }
            .href(path),
        });
    }
    if let Some(role) = state.role {
        active_chips.push(ActiveFilterChip {
            label: "Role",
            value: role,
            remove_href: AbilityFilterState {
                role: None,
                ..state
            }
            .href(path),
        });
    }
    if let Some(handler) = state.handler {
        active_chips.push(ActiveFilterChip {
            label: "Handler",
            value: handler,
            remove_href: AbilityFilterState {
                handler: None,
                ..state
            }
            .href(path),
        });
    }

    let clear_href = state.cleared().href(path);
    ReferenceFacetBar {
        action: path,
        aria_label: "Filter ability declarations",
        query_name: "q",
        query_value: state.q.unwrap_or(""),
        query_placeholder: "Search package, ability, operation, owner, field, or instance…",
        submit_label: "Filter",
        hidden: &hidden,
        facets: &facets,
        active_chips: &active_chips,
        result_summary: Some(result_summary),
        clear_href: state.has_active_filters().then_some(clear_href.as_str()),
        local_filter: false,
        show_toggle_all: true,
    }
    .render()
}

/// Builds up to [`MAX_ABILITY_FACET_CHOICES`] `(value, "ability (count)")`
/// choices for the Ability `<select>` facet.
fn bounded_ability_choices(
    summary: &AbilityIndexSummary,
    subsystem: Option<AbilitySubsystem>,
    selected_ability: Option<&str>,
) -> Vec<(String, String)> {
    let mut candidates: Vec<(&str, usize)> = summary
        .ability_counts
        .iter()
        .filter(|(ability, _)| {
            subsystem.is_none_or(|sub| AbilitySubsystem::classify(ability) == sub)
                || selected_ability == Some(ability.as_str())
        })
        .map(|(ability, count)| (ability.as_str(), *count))
        .collect();

    if candidates.len() > MAX_ABILITY_FACET_CHOICES {
        candidates.sort_by(|left, right| {
            let left_selected = selected_ability == Some(left.0);
            let right_selected = selected_ability == Some(right.0);
            right_selected
                .cmp(&left_selected)
                .then_with(|| right.1.cmp(&left.1))
                .then_with(|| left.0.cmp(right.0))
        });
        candidates.truncate(MAX_ABILITY_FACET_CHOICES);
    }

    candidates.sort_by(|left, right| left.0.cmp(right.0));
    candidates
        .into_iter()
        .map(|(ability, count)| (ability.to_owned(), format!("{ability} ({count})")))
        .collect()
}

/// Renders one page of cross-package ability operations (`?view=operations`),
/// grouped by consecutive ability family while parsing only the packages
/// needed for the active page.
fn render_operations_page(
    slug: &str,
    graph: &NativeReleaseGraph,
    page_records: &[&AbilityOperationRecord],
    page_data: &mut ReferencePageData,
) -> Result<Html> {
    let mut decoded_docs: HashMap<usize, RuntimeDocument> = HashMap::new();
    for record in page_records {
        if decoded_docs.contains_key(&record.reference_index) {
            continue;
        }
        let reference = graph
            .references
            .get(record.reference_index)
            .ok_or_else(|| anyhow::anyhow!("ability summary reference index out of range"))?;
        decoded_docs.insert(record.reference_index, reference.check()?);
    }

    // Group consecutive records by ability family (records are already sorted
    // by `(ability, operation, package, version)`).
    let mut groups: Vec<(&str, Vec<&AbilityOperationRecord>)> = Vec::new();
    for record in page_records {
        match groups.last_mut() {
            Some((ability, items)) if *ability == record.ability.as_str() => {
                items.push(*record);
            }
            _ => groups.push((record.ability.as_str(), vec![*record])),
        }
    }

    let mut rendered_groups: Vec<Html> = Vec::with_capacity(groups.len());
    let mut row_seq = 0usize;
    for (ability, records) in groups {
        let subsystem = AbilitySubsystem::classify(ability);
        let mut rows: Vec<Html> = Vec::with_capacity(records.len());
        for record in &records {
            let document = decoded_docs
                .get(&record.reference_index)
                .ok_or_else(|| anyhow::anyhow!("missing checked document for operation record"))?;
            let operation = document
                .reference()
                .and_then(|module_ref| module_ref.abilities.get(&record.ability))
                .and_then(|ops| ops.get(&record.operation))
                .ok_or_else(|| {
                    anyhow::anyhow!("ability summary operation missing from document")
                })?;
            let row_ctx = ReferenceContext::new(slug)
                .with_release(Some(&graph.release))
                .with_coordinate(&record.package, &record.version, &record.platform)
                .with_digest(Some(&record.document_sha256));
            let dom_id = format!("op-r{}-{row_seq}", record.reference_index);
            row_seq += 1;
            page_data.push_operation(
                Some(dom_id.clone()),
                &record.ability,
                &record.operation,
                operation,
                Some(&record.package),
                Some(&record.version),
                record.multi_provider,
            );
            rows.push(
                AbilityOperationRow::new(&record.ability, &record.operation, operation, &row_ctx)
                    .focus_owner(Some(&record.package))
                    .dom_id(Some(&dom_id))
                    .show_package(true)
                    .multi_provider(record.multi_provider)
                    .render(),
            );
        }
        rendered_groups.push(html! {
            section.ref-ability-group id=(ability_anchor(ability)) data-ref-group {
                h3 {
                    code { (ability) }
                    " "
                    span.ref-badge { (subsystem.label()) }
                    " "
                    span.ref-count { "(" (records.len()) ")" }
                }
                @for row in rows {
                    (row)
                }
            }
        });
    }

    Ok(html! {
        @for group in rendered_groups {
            (group)
        }
    })
}

/// Renders one page of package-grouped ability declarations (`?view=packages`).
fn render_packages_page(
    slug: &str,
    graph: &NativeReleaseGraph,
    page_groups: &[(usize, Vec<&AbilityOperationRecord>)],
    page_data: &mut ReferencePageData,
) -> Result<Html> {
    let mut rendered_cards: Vec<Html> = Vec::with_capacity(page_groups.len());

    for (reference_index, records) in page_groups {
        let reference = graph
            .references
            .get(*reference_index)
            .ok_or_else(|| anyhow::anyhow!("ability summary reference index out of range"))?;
        let checked = reference.check()?;
        let identity = &reference.identity;
        let digest_str = identity.document_sha256.to_string();
        let pkg_ctx = ReferenceContext::new(slug)
            .with_release(Some(&graph.release))
            .with_coordinate(&identity.package, &identity.version, &identity.platform)
            .with_digest(Some(&digest_str));
        let doc_href = pkg_ctx.docs_href(
            &identity.package,
            &identity.version,
            &identity.platform,
            Some(&digest_str),
            None,
        );

        let abilities_ref_href = format!(
            "{}&section=abilities#abilities",
            pkg_ctx.docs_href(
                &identity.package,
                &identity.version,
                &identity.platform,
                Some(&digest_str),
                None,
            )
        );

        let visible_records = &records[..records.len().min(MAX_OPERATIONS_PER_PACKAGE_CARD)];
        let mut rows: Vec<Html> = Vec::with_capacity(visible_records.len());
        for (op_idx, record) in visible_records.iter().enumerate() {
            let operation = checked
                .reference()
                .and_then(|module_ref| module_ref.abilities.get(&record.ability))
                .and_then(|ops| ops.get(&record.operation))
                .ok_or_else(|| {
                    anyhow::anyhow!("ability summary operation missing from document")
                })?;
            let dom_id = format!("op-r{}-{op_idx}", record.reference_index);
            page_data.push_operation(
                Some(dom_id.clone()),
                &record.ability,
                &record.operation,
                operation,
                Some(&identity.package),
                Some(&identity.version),
                record.multi_provider,
            );
            rows.push(
                AbilityOperationRow::new(&record.ability, &record.operation, operation, &pkg_ctx)
                    .focus_owner(Some(&identity.package))
                    .dom_id(Some(&dom_id))
                    .multi_provider(record.multi_provider)
                    .render(),
            );
        }

        rendered_cards.push(html! {
            section.ref-pkg-group id=(format!("pkg-r{reference_index}")) data-ref-group {
                header.ref-pkg-group-head {
                    h2 { (pkg_ctx.owner_chip(&identity.package)) }
                    code { (identity.version) }
                    span.ref-count {
                        (records.len()) " " (plural(records.len(), "operation", "operations"))
                    }
                    a.ref-direct-link href=(doc_href) { "Package reference →" }
                }
                @for row in rows {
                    (row)
                }
                @if records.len() > visible_records.len() {
                    div.ref-inline-footer {
                        a.ref-inline-cta href=(abilities_ref_href) {
                            "Showing " (visible_records.len()) " of " (records.len())
                            " operations — View all in Package Reference →"
                        }
                    }
                }
            }
        });
    }

    Ok(html! {
        @for card in rendered_cards {
            (card)
        }
    })
}

/// Renders the collapsed cryptographic provenance footer.
fn render_source_footer(graph: &NativeReleaseGraph, digest: &str) -> Html {
    html! {
        details.ref-source-facts {
            summary { "Source" }
            (ui::facts(&[
                ("Commit", hash(&graph.registry_commit)),
                ("Reference graph digest", hash(digest)),
            ]))
        }
    }
}

/// Evaluates all active facet and search filters against one pre-projected
/// [`AbilityOperationRecord`].
fn matches_record_filters(
    record: &AbilityOperationRecord,
    subsystem: Option<AbilitySubsystem>,
    ability: Option<&str>,
    role: Option<&str>,
    handler: Option<&str>,
    search_tokens: &[String],
) -> bool {
    if let Some(sub) = subsystem
        && record.subsystem != sub
    {
        return false;
    }
    if let Some(target_ability) = ability
        && record.ability != target_ability
    {
        return false;
    }
    if let Some(target_role) = role
        && !record.roles.matches(target_role)
    {
        return false;
    }
    if let Some(target_handler) = handler {
        let handler_ok = match target_handler {
            "selected" => record.handler_available,
            "unselected" => !record.handler_available,
            "multi" => record.multi_provider,
            _ => false,
        };
        if !handler_ok {
            return false;
        }
    }

    search_tokens.iter().all(|token| {
        contains_ignore_case(&record.package, token)
            || contains_ignore_case(&record.version, token)
            || contains_ignore_case(&record.ability, token)
            || contains_ignore_case(&record.operation, token)
            || contains_ignore_case(&format!("{}.{}", record.ability, record.operation), token)
            || contains_ignore_case(record.subsystem.slug(), token)
            || contains_ignore_case(record.subsystem.label(), token)
            || record
                .declaring_owners
                .iter()
                .chain(&record.handler_owners)
                .chain(&record.consumer_owners)
                .any(|owner| contains_ignore_case(owner, token))
            || record
                .field_names
                .iter()
                .any(|field| contains_ignore_case(field, token))
            || record
                .configured_effects
                .iter()
                .any(|instance| contains_ignore_case(instance, token))
    })
}

/// Allocation-free ASCII case-insensitive substring check with Unicode fallback.
fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower.is_ascii() {
        let needle = needle_lower.as_bytes();
        haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

const fn plural<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

/// Wraps `content` in the registry release bar and page chrome.
fn frame(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    kept: &[(&str, &str)],
    content: Html,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let body = html! {
        (context.bar(slug, "abilities", &format!("/{slug}/-/abilities"), kept))
        (content)
    };
    document(
        "Native ability declarations",
        &registry_crumbs(slug, &[crumb("Abilities")]),
        body,
        &state_line(status, started),
        session,
    )
}

#[cfg(test)]
mod tests {
    use super::super::console_render::urlencode;
    use super::super::reference_ui::operation_anchor;
    use super::*;
    use aos_hub_db::db::ReleaseRow;
    use aos_module_docs::runtime::deployment::{NativePackageIdentity, ReleasedReference};

    fn test_registry() -> RegistryRecord {
        RegistryRecord {
            id: 1,
            stable_id: "registry:00000000000000000000000000000001".into(),
            scope_key: "registry:00000000000000000000000000000001".into(),
            owner_scope_key: "instance".into(),
            slug: "acme/main".into(),
            trust_keys: Vec::new(),
            require_signatures: true,
            org_id: None,
            project_path: String::new(),
            visibility: "public".into(),
            crawl_policy: "allow_all".into(),
            llms_txt_body: None,
            resource_version: 1,
            updated_at: 0,
        }
    }

    fn test_context() -> ReleaseContext {
        let release_row = ReleaseRow {
            semver: "2026.9.0".into(),
            commit_oid: "a".repeat(40),
            tag_oid: "b".repeat(40),
            signer: Some("signer".into()),
            tagged_at: Some(1_700_000_000),
            pack_present: true,
        };
        ReleaseContext::select(vec![release_row], None, Some("2026.9.0"), false).unwrap()
    }

    fn make_custom_reference(
        name: &str,
        ability: &str,
        op: &str,
        handler_available: bool,
        handlers: &[&str],
        effects: &[&str],
        instances: &[&str],
        input_field: &str,
    ) -> ReleasedReference {
        let handler_sources: Vec<_> = handlers
            .iter()
            .map(|owner| {
                serde_json::json!({
                    "file": "/module.nix",
                    "owner": owner,
                    "priority": 100,
                    "provenance": "package"
                })
            })
            .collect();
        let effect_sources: Vec<_> = effects
            .iter()
            .map(|owner| {
                serde_json::json!({
                    "file": "/module.nix",
                    "owner": owner,
                    "priority": 100,
                    "provenance": "package"
                })
            })
            .collect();
        let reference_json = serde_json::to_string(&serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", name],
            "system": "x86_64-linux",
            "packages": [{"name": name, "version": "1.0.0"}],
            "options": [
                {
                    "path": ["aos", "activation", "scope"],
                    "owner": "@base",
                    "description": "Repeated base option that must not bloat the abilities index.",
                    "type": {"kind": "string"},
                    "visibility": "public",
                    "readOnly": true,
                    "extensible": false
                }
            ],
            "abilities": {
                ability: {
                    op: {
                        "input": {
                            input_field: {"description": "Target field", "type": {"kind": "string"}}
                        },
                        "result": {
                            "ok": {"description": "Succeeded", "type": {"kind": "bool"}}
                        },
                        "inputType": {"kind": "record", "fields": {input_field: {"kind": "string"}}, "optional_fields": []},
                        "resultType": {"kind": "record", "fields": {"ok": {"kind": "bool"}}, "optional_fields": []},
                        "handlerAvailable": handler_available,
                        "configuredEffects": instances,
                        "sources": {
                            "input": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "result": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "handler": handler_sources,
                            "effects": effect_sources
                        }
                    }
                }
            }
        }))
        .unwrap();
        let document_sha256 = Sha256Digest::of_bytes(reference_json.as_bytes());
        ReleasedReference {
            identity: NativePackageIdentity {
                registry_commit: "a".repeat(40),
                package: name.into(),
                version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256,
            },
            reference_json,
        }
    }

    fn make_reference(index: usize, ability: &str, op: &str, owner: &str) -> ReleasedReference {
        let name = format!("pkg-{index:04}");
        make_custom_reference(
            &name,
            ability,
            op,
            true,
            &[owner],
            &[&name],
            &["default"],
            "path",
        )
    }

    #[test]
    fn large_700_package_release_stays_under_120kib_and_csp_clean_in_both_views() {
        let references: Vec<_> = (0..700)
            .map(|index| {
                let ability = if index % 10 == 0 {
                    "configuration"
                } else {
                    "service"
                };
                let op = if index == 542 { "reload" } else { "ensure" };
                let owner = if index == 542 {
                    "systemd-backend"
                } else {
                    "runtime-backend"
                };
                make_reference(index, ability, op, owner)
            })
            .collect();
        let graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: "2026.9.0".into(),
            registry_commit: "a".repeat(40),
            platform: "x86_64-linux".into(),
            references,
        };
        let summary = AbilityIndexSummary::from_graph(&graph).unwrap();
        let registry = test_registry();
        let context = test_context();
        let platforms = vec!["aarch64-linux".into(), "x86_64-linux".into()];

        // Default `view=operations` paginates at 25 operations and stays strictly < 120 KiB.
        let query_ops = BrowseQuery {
            release: Some("2026.9.0".into()),
            platform: Some("x86_64-linux".into()),
            ..BrowseQuery::default()
        };
        let html_ops = page(
            &registry,
            None,
            &context,
            &graph,
            &summary,
            &platforms,
            Some("x86_64-linux"),
            &query_ops,
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert!(
            html_ops.len() < 120 * 1024,
            "operations page 1 HTML size ({} bytes) must stay strictly under 120 KiB",
            html_ops.len()
        );
        // Zero inline `<script>` or `style=` attributes (only external `<script src=...>` from page shell).
        assert!(!html_ops.contains("<script>"));
        assert!(!html_ops.contains(" style="));
        assert!(html_ops.contains("Showing 1–25 of 700 operations."));
        assert!(html_ops.contains("page 1 of 28"));
        assert!(html_ops.contains("data-ref-scope"));
        assert!(html_ops.contains("data-ref-toggle-all=\"expand\""));
        assert!(html_ops.contains("data-ref-ability=\"configuration\""));
        assert!(html_ops.contains("data-ref-operation=\"ensure\""));
        assert!(html_ops.contains("data-ref-package=\"pkg-0000\""));
        assert!(html_ops.contains("data-ref-handler-state=\"selected\""));
        assert!(html_ops.contains("release=2026.9.0&amp;platform=x86_64-linux&amp;page=2"));
        assert!(
            html_ops.contains("href=\"/acme/main/-/packages/runtime-backend?release=2026.9.0\"")
        );
        assert!(html_ops.contains("class=\"ref-owner ref-owner-env\""));
        assert!(!html_ops.contains("/packages/@base"));

        // `view=packages` paginates at 25 packages and stays strictly < 120 KiB.
        let query_pkgs = BrowseQuery {
            release: Some("2026.9.0".into()),
            platform: Some("x86_64-linux".into()),
            view: Some("packages".into()),
            page: Some(2),
            ..BrowseQuery::default()
        };
        let html_pkgs = page(
            &registry,
            None,
            &context,
            &graph,
            &summary,
            &platforms,
            Some("x86_64-linux"),
            &query_pkgs,
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert!(
            html_pkgs.len() < 120 * 1024,
            "packages page 2 HTML size ({} bytes) must stay strictly under 120 KiB",
            html_pkgs.len()
        );
        assert!(html_pkgs.contains("Showing 26–50 of 700 packages."));
        assert!(html_pkgs.contains("pkg-0025"));
        assert!(html_pkgs.contains("pkg-0049"));
        assert!(!html_pkgs.contains("pkg-0024"));
        assert!(
            html_pkgs.contains(
                "release=2026.9.0&amp;platform=x86_64-linux&amp;view=packages&amp;page=3"
            )
        );
    }

    #[test]
    fn facets_compose_health_strip_links_work_and_deep_links_include_op_anchors() {
        let references = vec![
            make_custom_reference(
                "caddy",
                "serviceManagement",
                "ensure",
                true,
                &["openrc"],
                &["caddy"],
                &["web-primary"],
                "unitName",
            ),
            make_custom_reference(
                "firewall",
                "ebpfNetworkPolicy",
                "apply",
                false,
                &[],
                &["firewall"],
                &["egress-strict"],
                "cidrRule",
            ),
            make_custom_reference(
                "nginx",
                "serviceManagement",
                "ensure",
                true,
                &["systemd"],
                &["nginx"],
                &["edge-http"],
                "unitName",
            ),
            make_custom_reference(
                "zfs-backend",
                "storageProvisioning",
                "prepare",
                true,
                &["zfs-backend"],
                &[],
                &[],
                "poolName",
            ),
            // Library inheriting an unrelated `@base` operation must be excluded.
            make_custom_reference(
                "zlib",
                "serviceManagement",
                "ensure",
                true,
                &["systemd"],
                &[],
                &[],
                "unitName",
            ),
        ];
        let nginx_digest = references[2].identity.document_sha256.to_string();
        let graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: "2026.9.0".into(),
            registry_commit: "a".repeat(40),
            platform: "x86_64-linux".into(),
            references,
        };
        let summary = AbilityIndexSummary::from_graph(&graph).unwrap();
        let registry = test_registry();
        let context = test_context();
        let platforms = vec!["aarch64-linux".into(), "x86_64-linux".into()];

        // Unfiltered view renders health strip counts and clickable filter links.
        let base_html = page(
            &registry,
            None,
            &context,
            &graph,
            &summary,
            &platforms,
            Some("x86_64-linux"),
            &BrowseQuery {
                release: Some("2026.9.0".into()),
                platform: Some("x86_64-linux".into()),
                ..BrowseQuery::default()
            },
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert!(base_html.contains("<strong>3</strong> abilities"));
        assert!(base_html.contains("<strong>4</strong> operations"));
        assert!(base_html.contains("<strong>3</strong> selected"));
        assert!(base_html.contains("<strong>1</strong> unselected"));
        assert!(base_html.contains("<strong>2</strong> multi-provider"));
        assert!(base_html.contains("handler=unselected"));
        assert!(base_html.contains("handler=multi"));
        assert!(base_html.contains("Services &amp; Runtime"));
        assert!(base_html.contains("Networking &amp; Policy"));
        assert!(base_html.contains("Storage &amp; Filesystems"));

        // Verify deep-link to exact package reference includes `#op-...` anchor and digest.
        let op_anchor = operation_anchor("serviceManagement", "ensure");
        let expected_deep_link = format!(
            "/acme/main/-/docs/nginx/1.0.0/x86_64-linux?release=2026.9.0&amp;digest={}#{op_anchor}",
            urlencode(&nginx_digest)
        );
        assert!(base_html.contains(&expected_deep_link));

        // Verify every non-@ owner links to its release-pinned package page.
        for owner in [
            "systemd",
            "openrc",
            "zfs-backend",
            "nginx",
            "caddy",
            "firewall",
        ] {
            assert!(
                base_html.contains(&format!(
                    "href=\"/acme/main/-/packages/{owner}?release=2026.9.0\""
                )),
                "missing package link for owner {owner}"
            );
        }
        assert!(!base_html.contains("/packages/@base"));

        // Composed filters: subsystem + ability + role + handler + q (matching field & instance).
        // `nginx` consumes (does not handle) `serviceManagement.ensure`.
        let composed_query = BrowseQuery::parse(Some(
            "release=2026.9.0&platform=x86_64-linux&subsystem=services&ability=serviceManagement&role=consumes&handler=multi&q=edge-http+unitName",
        ));
        let composed_html = page(
            &registry,
            None,
            &context,
            &graph,
            &summary,
            &platforms,
            Some("x86_64-linux"),
            &composed_query,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert!(composed_html.contains("Showing 1–1 of 1 matching operation (4 total)."));
        assert!(composed_html.contains("data-ref-package=\"nginx\""));
        assert!(composed_html.contains("data-ref-handler-state=\"multi\""));
        assert!(!composed_html.contains("data-ref-package=\"caddy\""));
        assert!(!composed_html.contains("data-ref-package=\"firewall\""));
        assert!(!composed_html.contains("data-ref-package=\"zlib\""));
        assert!(composed_html.contains("Remove Subsystem filter Services &amp; Runtime"));
        assert!(composed_html.contains("Remove Ability filter serviceManagement"));
        assert!(composed_html.contains("Remove Role filter consumes"));
        assert!(composed_html.contains("Remove Handler filter multi"));

        // `role=handles` matches ONLY actual handler packages (`zfs-backend`), never consumers.
        let handles_query =
            BrowseQuery::parse(Some("release=2026.9.0&platform=x86_64-linux&role=handles"));
        let handles_html = page(
            &registry,
            None,
            &context,
            &graph,
            &summary,
            &platforms,
            Some("x86_64-linux"),
            &handles_query,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();
        assert!(handles_html.contains("Showing 1–1 of 1 matching operation (4 total)."));
        assert!(handles_html.contains("data-ref-package=\"zfs-backend\""));
        assert!(!handles_html.contains("data-ref-package=\"nginx\""));
        assert!(!handles_html.contains("data-ref-package=\"zlib\""));

        // Unselected health filter isolates the unselected networking operation.
        let unselected_query = BrowseQuery::parse(Some(
            "release=2026.9.0&platform=x86_64-linux&handler=unselected&q=cidrRule",
        ));
        let unselected_html = page(
            &registry,
            None,
            &context,
            &graph,
            &summary,
            &platforms,
            Some("x86_64-linux"),
            &unselected_query,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert!(unselected_html.contains("Showing 1–1 of 1 matching operation (4 total)."));
        assert!(unselected_html.contains("data-ref-package=\"firewall\""));
        assert!(unselected_html.contains("data-ref-handler-state=\"unselected\""));
        assert!(!unselected_html.contains("data-ref-package=\"nginx\""));

        // Verify #ref-page-data JSON island is emitted, valid, and bounded to the current page slice.
        let island_prefix = "<script id=\"ref-page-data\" type=\"application/json\">";
        let start = base_html
            .find(island_prefix)
            .expect("abilities page must emit #ref-page-data island")
            + island_prefix.len();
        let end = base_html[start..]
            .find("</script>")
            .expect("closing island tag");
        let parsed: serde_json::Value =
            serde_json::from_str(&base_html[start..start + end]).expect("valid island JSON");
        assert_eq!(parsed["pageKind"], "abilities");
        assert_eq!(parsed["operations"].as_array().map(Vec::len), Some(4));
        assert!(base_html.contains("data-ref-composer-slot"));
        assert!(base_html.contains("/_assets/ref-composer.js?v="));
    }

    #[test]
    fn tampered_off_page_reference_still_fails_closed() {
        let mut references: Vec<_> = (0..30)
            .map(|index| make_reference(index, "service", "ensure", "backend"))
            .collect();
        let valid_graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: "2026.9.0".into(),
            registry_commit: "a".repeat(40),
            platform: "x86_64-linux".into(),
            references: references.clone(),
        };
        let summary = AbilityIndexSummary::from_graph(&valid_graph).unwrap();

        // Tamper with package on page 2 while requesting page 1.
        references[29].reference_json.push(' ');
        let tampered_graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: "2026.9.0".into(),
            registry_commit: "a".repeat(40),
            platform: "x86_64-linux".into(),
            references,
        };
        let result = page(
            &test_registry(),
            None,
            &test_context(),
            &tampered_graph,
            &summary,
            &["x86_64-linux".into()],
            None,
            &BrowseQuery {
                release: Some("2026.9.0".into()),
                page: Some(1),
                ..BrowseQuery::default()
            },
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert!(result.is_err(), "tampered reference must fail closed");
    }

    #[test]
    fn packages_view_caps_operations_per_card_and_stays_well_under_1mib() {
        let mut op_map = serde_json::Map::new();
        for op_idx in 0..35 {
            op_map.insert(
                format!("op_{op_idx:02}"),
                serde_json::json!({
                    "input": {
                        "target": {"description": "Target", "type": {"kind": "string"}}
                    },
                    "result": {
                        "ok": {"description": "Done", "type": {"kind": "bool"}}
                    },
                    "inputType": {"kind": "record", "fields": {"target": {"kind": "string"}}, "optional_fields": []},
                    "resultType": {"kind": "record", "fields": {"ok": {"kind": "bool"}}, "optional_fields": []},
                    "handlerAvailable": true,
                    "configuredEffects": ["main"],
                    "sources": {
                        "input": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                        "result": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                        "handler": [{"file": "/module.nix", "owner": "systemd", "priority": 100, "provenance": "package"}],
                        "effects": [{"file": "/module.nix", "owner": "big-pkg", "priority": 100, "provenance": "package"}]
                    }
                }),
            );
        }
        let references: Vec<_> = (0..ABILITIES_PER_PAGE)
            .map(|pkg_idx| {
                let name = format!("pkg-{pkg_idx:02}");
                let mut cloned_ops = op_map.clone();
                for value in cloned_ops.values_mut() {
                    value["sources"]["effects"][0]["owner"] = serde_json::json!(name);
                }
                let reference_json = serde_json::to_string(&serde_json::json!({
                    "schema": "aos.module.documentation",
                    "scope": ["package", name],
                    "system": "x86_64-linux",
                    "packages": [{"name": name, "version": "1.0.0"}],
                    "options": [],
                    "abilities": {"service": cloned_ops}
                }))
                .unwrap();
                let document_sha256 = Sha256Digest::of_bytes(reference_json.as_bytes());
                ReleasedReference {
                    identity: NativePackageIdentity {
                        registry_commit: "a".repeat(40),
                        package: name,
                        version: "1.0.0".into(),
                        platform: "x86_64-linux".into(),
                        document_sha256,
                    },
                    reference_json,
                }
            })
            .collect();
        let graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: "2026.9.0".into(),
            registry_commit: "a".repeat(40),
            platform: "x86_64-linux".into(),
            references,
        };
        let summary = AbilityIndexSummary::from_graph(&graph).unwrap();
        let html = page(
            &test_registry(),
            None,
            &test_context(),
            &graph,
            &summary,
            &["x86_64-linux".into()],
            Some("x86_64-linux"),
            &BrowseQuery {
                release: Some("2026.9.0".into()),
                platform: Some("x86_64-linux".into()),
                view: Some("packages".into()),
                ..BrowseQuery::default()
            },
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert_eq!(
            html.matches("data-ref-kind=\"operation\"").count(),
            ABILITIES_PER_PAGE * MAX_OPERATIONS_PER_PACKAGE_CARD
        );
        assert!(html.contains("Showing 10 of 35 operations — View all in Package Reference →"));
        assert!(html.contains("section=abilities#abilities"));
        assert!(
            html.len() < 1024 * 1024,
            "capped packages view ({} bytes) must stay strictly under 1 MiB",
            html.len()
        );
    }
}
