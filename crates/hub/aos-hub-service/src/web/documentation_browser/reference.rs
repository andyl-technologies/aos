//! Two-pane package reference workspace (`/-/docs/<pkg>/<ver>/<platform>`).
//!
//! Renders signed [`ModuleReference`] declarations with `ReleaseContext::bar`,
//! [`CoordinateHeader`] with sibling platform switcher pills, sticky quick-filter
//! and namespace rail, section tabs, ownership-scoped configuration option
//! drawers (defaulting to package-owned options with a zero-JS `own` / `deps` /
//! `all` switcher), package-participating ability operation drawers with
//! focused role badges and provenance chips, and participating package links.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use aos_hub_db::db::IndexStatus;
use aos_hub_model::clock::Instant;
use aos_module_docs::Visibility;
use aos_module_docs::runtime::{ModuleReference, NativeOption, OperationReference};
use maud::{Html, html};

use super::{
    DocSection, MAX_OWNER_FILTER_CHOICES, NIX_SKELETON_MAX_OPTIONS, OPTIONS_PER_PAGE,
    ReferenceScope, SECTION_ALL_ABILITIES_PREVIEW_CAP, SECTION_ALL_PACKAGES_PREVIEW_CAP,
    VisibilityFilter, compare_route_path, reference_path,
};
use crate::web::assets::asset_version;
use crate::web::browse::{BrowseQuery, Rendered};
use crate::web::browse_pages::{
    command, crumb, document, hidden_inputs, query_string, registry_crumbs, state_line,
};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::reference_ui::options::nix_option_snippet;
use crate::web::reference_ui::{
    AbilityOperationRow, ActiveFilterChip, CoordinateHeader, FacetOption, FacetSelect,
    IslandPackageMeta, OptionPrefixTree, OptionRow, PageDataKind, PaginationBar, PlatformLink,
    QuickAction, ReferenceContext, ReferenceFacetBar, ReferencePageData, SectionTab, SectionTabs,
    ability_anchor, format_inline_type,
};
use crate::web::release_browse::ReleaseContext;

/// Renders the two-pane interactive package reference workspace.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_package_reference_page(
    slug: &str,
    context: &ReleaseContext,
    release: &str,
    package: &str,
    version: &str,
    platform: &str,
    digest: &str,
    sibling_platforms: &[(String, String)],
    reference: &ModuleReference,
    query: &BrowseQuery,
    status: Option<&IndexStatus>,
    started: Instant,
    session: &SessionIndicator,
) -> Rendered {
    let doc_path = reference_path(slug, package, version, platform);
    let active_section = DocSection::from_query(query.section.as_deref());
    let requested_scope = ReferenceScope::from_query(query.scope.as_deref());
    let visibility_filter = VisibilityFilter::from_query(query.visibility.as_deref());
    let search_term = query.query().unwrap_or_default();
    let non_empty_term = (!search_term.is_empty()).then_some(search_term);
    let selected_owner = query
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let selected_prefix = query
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let extensible_only = query.extensible == Some(true);
    let writable_only = query.writable == Some(true);

    // Automatically widen the effective scope when an explicit `?owner=` targets
    // a dependency or `@base` / `@inherited`, so explicit owner links never
    // silently hide the requested options.
    let active_scope = match selected_owner {
        Some("@inherited") => ReferenceScope::All,
        Some(owner) if owner.starts_with('@') => ReferenceScope::All,
        Some(owner) if owner != package && requested_scope == ReferenceScope::Own => {
            ReferenceScope::Deps
        }
        _ => requested_scope,
    };

    // Owner-linked context without coordinate self-links on inline operation drawers.
    let ref_ctx = ReferenceContext::new(slug).with_release(Some(release));

    // All visible options sorted package-owned first, then other packages, then @-prefixed env.
    let mut all_visible_options: Vec<&NativeOption> = reference
        .options
        .iter()
        .filter(|option| option.visibility != Visibility::Hidden)
        .collect();
    all_visible_options.sort_by(|left, right| {
        option_sort_key(left, package).cmp(&option_sort_key(right, package))
    });

    let own_option_count = all_visible_options
        .iter()
        .filter(|opt| opt.owner == package)
        .count();
    let deps_option_count = all_visible_options
        .iter()
        .filter(|opt| !opt.owner.starts_with('@'))
        .count();
    let all_option_count = all_visible_options.len();

    let scoped_options: Vec<&NativeOption> = all_visible_options
        .iter()
        .copied()
        .filter(|opt| active_scope.includes_option(opt, package))
        .collect();
    let scoped_option_count = scoped_options.len();

    // Partition ability operations into package-participating vs transitive
    // dependency operations.
    let mut own_operation_count = 0usize;
    let mut own_ability_families = 0usize;
    let mut total_operation_count = 0usize;
    for operations in reference.abilities.values() {
        let mut family_has_own = false;
        for op_ref in operations.values() {
            total_operation_count += 1;
            if op_ref.participation_for(package).participates() {
                own_operation_count += 1;
                family_has_own = true;
            }
        }
        if family_has_own {
            own_ability_families += 1;
        }
    }
    let transitive_operation_count = total_operation_count.saturating_sub(own_operation_count);
    let include_transitive_abilities = active_scope.includes_transitive_abilities();
    let active_operation_count = if include_transitive_abilities {
        total_operation_count
    } else {
        own_operation_count
    };
    let active_ability_family_count = if include_transitive_abilities {
        reference.abilities.len()
    } else {
        own_ability_families
    };

    let module_req_count = reference.module_requirements.len();
    let package_count = reference.packages.len();

    let query_tokens: Vec<String> = search_term
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();

    let prefix_tree_options: Vec<&NativeOption> = scoped_options
        .iter()
        .copied()
        .filter(|option| {
            visibility_filter.matches(option.visibility)
                && matches_owner_filter(option, package, selected_owner)
                && (!extensible_only || option.extensible)
                && (!writable_only || !option.read_only)
                && matches_option_query(option, &query_tokens)
        })
        .collect();

    let filtered_options: Vec<&NativeOption> = prefix_tree_options
        .iter()
        .copied()
        .filter(|option| matches_prefix_filter(option, selected_prefix))
        .collect();

    let options_pager = Pager::new(
        query.page_number(),
        OPTIONS_PER_PAGE,
        filtered_options.len(),
    );
    let is_options_paginated = options_pager.pages() > 1;

    let make_doc_href = |section: DocSection, scope: ReferenceScope| {
        format!(
            "{doc_path}?{}",
            query_string(&[
                ("release", Some(release)),
                ("digest", Some(digest)),
                ("section", section.query_token()),
                ("scope", scope.query_token()),
            ])
        )
    };

    let make_option_filter_href = |scope: ReferenceScope,
                                   q: Option<&str>,
                                   vis: VisibilityFilter,
                                   owner: Option<&str>,
                                   prefix: Option<&str>,
                                   ext: bool,
                                   wrt: bool| {
        let target_section = if active_section.includes_options() {
            active_section.query_token()
        } else {
            Some("options")
        };
        format!(
            "{doc_path}?{}",
            query_string(&[
                ("release", Some(release)),
                ("digest", Some(digest)),
                ("section", target_section),
                ("scope", scope.query_token()),
                ("q", q),
                ("visibility", vis.query_token()),
                ("owner", owner),
                ("prefix", prefix),
                ("extensible", ext.then_some("true")),
                ("writable", wrt.then_some("true")),
            ])
        )
    };

    // Coordinate header with sibling platform switcher pills, digest chip, and quick actions.
    let platform_links: Vec<PlatformLink<'_>> = sibling_platforms
        .iter()
        .map(|(sibling_platform, sibling_digest)| {
            let href = format!(
                "{}?{}",
                reference_path(slug, package, version, sibling_platform),
                query_string(&[
                    ("release", Some(release)),
                    ("digest", Some(sibling_digest.as_str())),
                    ("section", active_section.query_token()),
                    ("scope", active_scope.query_token()),
                ])
            );
            PlatformLink {
                platform: sibling_platform.as_str(),
                href,
                active: sibling_platform == platform,
            }
        })
        .collect();

    let package_href = ref_ctx.package_href(package);
    let abilities_href = format!(
        "/{slug}/-/abilities?{}",
        query_string(&[
            ("release", Some(release)),
            ("platform", Some(platform)),
            ("q", Some(package)),
        ])
    );
    let previous_release = context
        .releases()
        .iter()
        .position(|row| row.semver == release)
        .and_then(|idx| context.releases().get(idx + 1))
        .map(|row| row.semver.as_str());
    let compare_href = format!(
        "{}?{}",
        compare_route_path(slug, package),
        query_string(&[
            ("from", previous_release),
            ("to", Some(release)),
            ("platform", Some(platform)),
        ])
    );
    let actions = [
        QuickAction {
            label: "Package page →",
            href: &package_href,
            primary: true,
        },
        QuickAction {
            label: "Compare release",
            href: &compare_href,
            primary: false,
        },
        QuickAction {
            label: "View in Abilities →",
            href: &abilities_href,
            primary: false,
        },
    ];
    let subtitle = reference.os_release.as_ref().map(|os| {
        format!(
            "Signed native module declarations · {} {}",
            os.name, os.version
        )
    });
    let title = format!("{package} reference");
    let coord_header = CoordinateHeader {
        title: &title,
        subtitle: subtitle.as_deref(),
        release: Some(release),
        version: Some(version),
        platform: Some(platform),
        platforms: &platform_links,
        digest: Some(digest),
        actions: &actions,
    };

    let install_cmd = format!("apm install {package}");

    // Section tabs for the right reader pane.
    let href_all = make_doc_href(DocSection::All, active_scope);
    let href_overview = make_doc_href(DocSection::Overview, active_scope);
    let href_abilities = make_doc_href(DocSection::Abilities, active_scope);
    let href_options = make_doc_href(DocSection::Options, active_scope);
    let href_packages = make_doc_href(DocSection::Packages, active_scope);
    let section_tabs = [
        SectionTab {
            id: "all",
            label: "All",
            href: &href_all,
            count: None,
            active: active_section == DocSection::All,
        },
        SectionTab {
            id: "overview",
            label: "Overview",
            href: &href_overview,
            count: None,
            active: active_section == DocSection::Overview,
        },
        SectionTab {
            id: "abilities",
            label: "Abilities",
            href: &href_abilities,
            count: Some(active_operation_count),
            active: active_section == DocSection::Abilities,
        },
        SectionTab {
            id: "options",
            label: "Options",
            href: &href_options,
            count: Some(scoped_option_count),
            active: active_section == DocSection::Options,
        },
        SectionTab {
            id: "packages",
            label: "Packages",
            href: &href_packages,
            count: Some(package_count),
            active: active_section == DocSection::Packages,
        },
    ];

    // Namespace prefix tree tracks the active scope and non-prefix filters so
    // displayed namespace counts always agree with the filtered option list
    // while keeping sibling namespaces navigable when `?prefix=` is selected.
    let tree =
        OptionPrefixTree::from_option_refs(prefix_tree_options.iter().copied(), selected_prefix);
    let use_tree_links =
        is_options_paginated || selected_prefix.is_some() || !active_section.includes_options();
    let tree_html = if tree.total == 0 {
        html! {}
    } else if use_tree_links {
        tree.render_with_links(|prefix| {
            make_option_filter_href(
                active_scope,
                non_empty_term,
                visibility_filter,
                selected_owner,
                prefix,
                extensible_only,
                writable_only,
            )
        })
    } else {
        tree.render()
    };

    let rail_html = render_left_rail(
        &doc_path,
        release,
        digest,
        active_section,
        active_scope,
        search_term,
        visibility_filter,
        selected_owner,
        selected_prefix,
        extensible_only,
        writable_only,
        &href_overview,
        &href_abilities,
        &href_options,
        &href_packages,
        active_operation_count,
        scoped_option_count,
        package_count,
        tree_html,
    );

    let metrics_html = render_header_extras(
        &install_cmd,
        active_section,
        &href_options,
        &href_abilities,
        &href_overview,
        &href_packages,
        scoped_option_count,
        active_ability_family_count,
        active_operation_count,
        module_req_count,
        package_count,
    );

    let overview_html = if active_section.includes_overview() {
        render_overview_section(package, reference, &scoped_options, active_scope, &ref_ctx)
    } else {
        html! {}
    };

    let abilities_preview_cap =
        (active_section == DocSection::All).then_some(SECTION_ALL_ABILITIES_PREVIEW_CAP);
    let abilities_html = if active_section.includes_abilities() {
        let toggle_deps_href = format!(
            "{}#abilities",
            make_doc_href(active_section, ReferenceScope::Deps)
        );
        let toggle_own_href = format!(
            "{}#abilities",
            make_doc_href(active_section, ReferenceScope::Own)
        );
        let view_all_abilities_href = format!("{href_abilities}#abilities");
        render_abilities_section(
            package,
            reference,
            active_scope,
            own_operation_count,
            transitive_operation_count,
            &toggle_deps_href,
            &toggle_own_href,
            abilities_preview_cap,
            &view_all_abilities_href,
            &query_tokens,
            &ref_ctx,
        )
    } else {
        html! {}
    };

    let options_html = if active_section.includes_options() {
        render_options_section(
            &doc_path,
            release,
            digest,
            package,
            active_section,
            active_scope,
            own_option_count,
            deps_option_count,
            all_option_count,
            &scoped_options,
            &filtered_options,
            options_pager,
            search_term,
            non_empty_term,
            visibility_filter,
            selected_owner,
            selected_prefix,
            extensible_only,
            writable_only,
            &make_option_filter_href,
            &ref_ctx,
        )
    } else {
        html! {}
    };

    let packages_preview_cap =
        (active_section == DocSection::All).then_some(SECTION_ALL_PACKAGES_PREVIEW_CAP);
    let packages_html = if active_section.includes_packages() {
        let view_all_packages_href = format!("{href_packages}#packages");
        render_packages_section(
            package,
            reference,
            packages_preview_cap,
            &view_all_packages_href,
            &ref_ctx,
        )
    } else {
        html! {}
    };

    let mut page_data = ReferencePageData::new(PageDataKind::Docs, slug);
    page_data.release = Some(release.to_owned());
    page_data.package = Some(package.to_owned());
    page_data.version = Some(version.to_owned());
    page_data.platform = Some(platform.to_owned());
    page_data.digest = Some(digest.to_owned());
    page_data.package_meta = Some(IslandPackageMeta::from_reference(
        package,
        Some(version),
        Some(platform),
        reference,
    ));
    if active_section.includes_options() {
        for option in options_pager.slice(&filtered_options) {
            page_data.push_option(option);
        }
    }
    if active_section.includes_abilities() {
        let mut pushed_ops = 0usize;
        'ops: for (ability, operations) in &reference.abilities {
            for (op_name, op_ref) in operations {
                if !include_transitive_abilities
                    && !op_ref.participation_for(package).participates()
                {
                    continue;
                }
                if matches_operation_query(ability, op_name, op_ref, &query_tokens) {
                    if abilities_preview_cap.is_some_and(|cap| pushed_ops >= cap) {
                        break 'ops;
                    }
                    page_data.push_operation(
                        None,
                        ability,
                        op_name,
                        op_ref,
                        Some(package),
                        Some(version),
                        false,
                    );
                    pushed_ops += 1;
                }
            }
        }
    }
    let composer_src = format!("/_assets/ref-composer.js?v={}", asset_version());

    // Route the Release Picker through the release-resolving `/-/docs/{pkg}`
    // endpoint so switching to a release where `{package}` changed version
    // redirects to the new version instead of 404ing on the old `<version>`.
    let picker_action = format!("/{slug}/-/docs/{}", urlencode(package));
    let mut picker_kept: Vec<(&str, &str)> = vec![("platform", platform)];
    if let Some(sec) = active_section.query_token() {
        picker_kept.push(("section", sec));
    }
    if let Some(scope) = active_scope.query_token() {
        picker_kept.push(("scope", scope));
    }

    let body = html! {
        (context.bar(slug, "docs", &picker_action, &picker_kept))
        (coord_header.render())
        (metrics_html)
        div.ref-layout data-ref-scope data-ref-noun="items" {
            (rail_html)
            div.ref-main {
                (SectionTabs {
                    aria_label: "Reference sections",
                    tabs: &section_tabs,
                    scroll_spy: false,
                }.render())
                (overview_html)
                (abilities_html)
                (options_html)
                (packages_html)
            }
        }
        (page_data.render_island())
        script src=(composer_src) defer {}
    };

    let docs_href = format!("/{slug}/-/docs?release={}", urlencode(release));
    Rendered::Html(document(
        &title,
        &registry_crumbs(slug, &[(docs_href, "Docs".into()), crumb(package)]),
        body,
        &state_line(status, started),
        session,
    ))
}

#[allow(clippy::too_many_arguments)]
fn render_header_extras(
    install_cmd: &str,
    active_section: DocSection,
    href_options: &str,
    href_abilities: &str,
    href_overview: &str,
    href_packages: &str,
    option_count: usize,
    ability_count: usize,
    operation_count: usize,
    module_req_count: usize,
    package_count: usize,
) -> Html {
    let options_target = if active_section.includes_options() {
        "#options"
    } else {
        href_options
    };
    let abilities_target = if active_section.includes_abilities() {
        "#abilities"
    } else {
        href_abilities
    };
    let deps_target = if active_section.includes_overview() {
        "#overview"
    } else {
        href_overview
    };
    let packages_target = if active_section.includes_packages() {
        "#packages"
    } else {
        href_packages
    };

    html! {
        div.ref-header-extras {
            (command("install command", install_cmd))
            nav.ref-metrics aria-label="Reference summary" {
                a.ref-metric href=(options_target) {
                    strong { (option_count) }
                    @if option_count == 1 { " option" } @else { " options" }
                }
                a.ref-metric href=(abilities_target) {
                    strong { (ability_count) }
                    @if ability_count == 1 { " ability" } @else { " abilities" }
                    " (" (operation_count)
                    @if operation_count == 1 { " op)" } @else { " ops)" }
                }
                a.ref-metric href=(deps_target) {
                    strong { (module_req_count) }
                    @if module_req_count == 1 { " module dep" } @else { " module deps" }
                }
                a.ref-metric href=(packages_target) {
                    strong { (package_count) }
                    @if package_count == 1 { " package" } @else { " packages" }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_left_rail(
    doc_path: &str,
    release: &str,
    digest: &str,
    active_section: DocSection,
    active_scope: ReferenceScope,
    search_term: &str,
    visibility_filter: VisibilityFilter,
    selected_owner: Option<&str>,
    selected_prefix: Option<&str>,
    extensible_only: bool,
    writable_only: bool,
    href_overview: &str,
    href_abilities: &str,
    href_options: &str,
    href_packages: &str,
    operation_count: usize,
    option_count: usize,
    package_count: usize,
    tree_html: Html,
) -> Html {
    let has_filterable_section =
        active_section.includes_options() || active_section.includes_abilities();
    let local_filter_enabled = (active_section.includes_options() && option_count > 0)
        || (active_section.includes_abilities() && operation_count > 0);

    let mut rail_hidden: Vec<(&str, &str)> = vec![("release", release), ("digest", digest)];
    // Only keep `section` on filterable views; submitting from Overview or
    // Packages jumps to `All` so the query filters options and operations.
    if has_filterable_section && let Some(sec) = active_section.query_token() {
        rail_hidden.push(("section", sec));
    }
    if let Some(scope) = active_scope.query_token() {
        rail_hidden.push(("scope", scope));
    }
    if let Some(vis) = visibility_filter.query_token() {
        rail_hidden.push(("visibility", vis));
    }
    if let Some(owner) = selected_owner {
        rail_hidden.push(("owner", owner));
    }
    if let Some(prefix) = selected_prefix {
        rail_hidden.push(("prefix", prefix));
    }
    if extensible_only {
        rail_hidden.push(("extensible", "true"));
    }
    if writable_only {
        rail_hidden.push(("writable", "true"));
    }

    let in_all = active_section == DocSection::All;
    let toc_overview = if in_all { "#overview" } else { href_overview };
    let toc_abilities = if in_all { "#abilities" } else { href_abilities };
    let toc_options = if in_all { "#options" } else { href_options };
    let toc_packages = if in_all { "#packages" } else { href_packages };

    html! {
        div.ref-rail {
            form.ref-rail-filter
                method="get"
                action=(doc_path)
                role="search"
                aria-label="Quick filter reference"
                data-ref-local-form[local_filter_enabled] {
                (hidden_inputs(&rail_hidden))
                label.sr-only for="ref-rail-quick-filter" { "Quick filter" }
                span.ref-search-wrap {
                    input #ref-rail-quick-filter .ref-search-input
                        type="search"
                        name="q"
                        value=(search_term)
                        placeholder="Quick filter…"
                        autocomplete="off"
                        spellcheck="false"
                        data-ref-local-filter[local_filter_enabled];
                    @if local_filter_enabled {
                        kbd.ref-kbd-hint aria-hidden="true" { "/" }
                    }
                }
                button type="submit" { "Go" }
            }

            div {
                h2.ref-rail-heading { "On this page" }
                nav.ref-rail-toc aria-label="On this page" data-ref-toc[in_all] {
                    a href=(toc_overview) aria-current=[(active_section == DocSection::All || active_section == DocSection::Overview).then_some("location")] {
                        span { "Overview" }
                    }
                    a href=(toc_abilities) aria-current=[(active_section == DocSection::Abilities).then_some("location")] {
                        span { "Abilities" }
                        span.ref-count { (operation_count) }
                    }
                    a href=(toc_options) aria-current=[(active_section == DocSection::Options).then_some("location")] {
                        span { "Options" }
                        span.ref-count { (option_count) }
                    }
                    a href=(toc_packages) aria-current=[(active_section == DocSection::Packages).then_some("location")] {
                        span { "Packages" }
                        span.ref-count { (package_count) }
                    }
                }
            }

            (tree_html)
        }
    }
}

fn render_overview_section(
    package: &str,
    reference: &ModuleReference,
    scoped_options: &[&NativeOption],
    active_scope: ReferenceScope,
    ctx: &ReferenceContext<'_>,
) -> Html {
    let skeleton = nix_config_skeleton(package, scoped_options, active_scope);
    let has_compat = reference.os_release.is_some()
        || !reference.os_requirements.is_empty()
        || !reference.module_requirements.is_empty();

    html! {
        section #overview .ref-doc-section {
            h2 { "Overview & requirements" }

            h3.ref-doc-subhead { "Nix configuration skeleton" }
            @if let Some(skeleton) = skeleton {
                (command("Nix configuration skeleton", &skeleton))
            } @else {
                p.dim {
                    code { (package) }
                    " declares no package-owned configurable options."
                }
            }

            h3.ref-doc-subhead { "OS release & compatibility" }
            @if !has_compat {
                p.dim { "No explicit OS or module compatibility requirements declared." }
            } @else {
                @if let Some(os) = &reference.os_release {
                    div.ref-compat-facts {
                        span.ref-coord-meta {
                            span.ref-meta-label { "OS release" }
                            " "
                            code { (os.name) " " (os.version) }
                        }
                        span.ref-coord-meta {
                            span.ref-meta-label { "Target" }
                            " "
                            code { (reference.system) }
                        }
                    }
                }

                @if !reference.os_requirements.is_empty() {
                    div.table-scroll role="region" aria-label="OS compatibility requirements" tabindex="0" {
                        table.ref-io-table {
                            caption.sr-only { "OS compatibility requirements" }
                            thead {
                                tr {
                                    th scope="col" { "Owner" }
                                    th scope="col" { "Required OS version" }
                                }
                            }
                            tbody {
                                @for req in &reference.os_requirements {
                                    tr {
                                        td { (ctx.owner_chip(&req.owner)) }
                                        td { code { (req.os_version) } }
                                    }
                                }
                            }
                        }
                    }
                }

                @if !reference.module_requirements.is_empty() {
                    div.table-scroll role="region" aria-label="Module dependency requirements" tabindex="0" {
                        table.ref-io-table {
                            caption.sr-only { "Module dependency requirements" }
                            thead {
                                tr {
                                    th scope="col" { "Requesting owner" }
                                    th scope="col" { "Dependency package" }
                                    th scope="col" { "Version range" }
                                }
                            }
                            tbody {
                                @for req in &reference.module_requirements {
                                    tr {
                                        td { (ctx.owner_chip(&req.owner)) }
                                        td { (ctx.owner_chip(&req.package)) }
                                        td { code { (req.package_version) } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_abilities_section(
    package: &str,
    reference: &ModuleReference,
    active_scope: ReferenceScope,
    own_operation_count: usize,
    transitive_operation_count: usize,
    toggle_deps_href: &str,
    toggle_own_href: &str,
    preview_cap: Option<usize>,
    view_all_href: &str,
    query_tokens: &[String],
    ctx: &ReferenceContext<'_>,
) -> Html {
    let include_transitive = active_scope.includes_transitive_abilities();
    let mut total_matching_ops = 0usize;
    let mut shown_ops = 0usize;
    let mut matching_families: Vec<(&str, Vec<(&str, &OperationReference)>)> = Vec::new();
    for (ability, operations) in &reference.abilities {
        let matched: Vec<(&str, &OperationReference)> = operations
            .iter()
            .filter(|(_, op_ref)| {
                include_transitive || op_ref.participation_for(package).participates()
            })
            .filter(|(op_name, op_ref)| {
                matches_operation_query(ability, op_name, op_ref, query_tokens)
            })
            .map(|(op_name, op_ref)| (op_name.as_str(), op_ref))
            .collect();
        if matched.is_empty() {
            continue;
        }
        total_matching_ops += matched.len();
        if let Some(cap) = preview_cap {
            let remaining = cap.saturating_sub(shown_ops);
            if remaining == 0 {
                continue;
            }
            let take = matched.len().min(remaining);
            shown_ops += take;
            matching_families.push((ability.as_str(), matched[..take].to_vec()));
        } else {
            shown_ops += matched.len();
            matching_families.push((ability.as_str(), matched));
        }
    }

    let toggle_banner = if transitive_operation_count > 0 {
        if include_transitive {
            html! {
                div.ref-abilities-toggle {
                    span.dim {
                        "Showing " (own_operation_count) " participating and "
                        (transitive_operation_count)
                        @if transitive_operation_count == 1 {
                            " transitive dependency ability."
                        } @else {
                            " transitive dependency abilities."
                        }
                    }
                    a.ref-scope-pill href=(toggle_own_href) {
                        "Show only " (package) " abilities"
                    }
                }
            }
        } else {
            html! {
                div.ref-abilities-toggle {
                    span.dim {
                        "Showing abilities declared, handled, or consumed by "
                        code { (package) } "."
                    }
                    a.ref-scope-pill href=(toggle_deps_href) {
                        "Include transitive dependency abilities (+" (transitive_operation_count) ")"
                    }
                }
            }
        }
    } else {
        html! {}
    };

    html! {
        section #abilities .ref-doc-section {
            h2 { "Abilities & operations" }
            @if reference.abilities.is_empty() {
                (ui::empty("No ability operations declared in this reference.", None))
            } @else if !include_transitive && own_operation_count == 0 {
                (ui::empty(
                    &format!("{package} does not directly declare, handle, or consume any ability operations."),
                    Some(html! {
                        div.ref-empty-action {
                            (ui::button_secondary(
                                &format!("Include transitive dependency abilities (+{transitive_operation_count})"),
                                toggle_deps_href,
                            ))
                        }
                    }),
                ))
            } @else {
                (toggle_banner)
                @if matching_families.is_empty() {
                    (ui::empty("No ability operations match the active filter.", None))
                } @else {
                    @for (ability, operations) in &matching_families {
                        div.ref-ability-group id=(ability_anchor(ability)) data-ref-group {
                            h3 {
                                code { (ability) }
                                span.ref-count { "(" (operations.len()) ")" }
                            }
                            @for (op_name, op_ref) in operations {
                                (AbilityOperationRow::new(ability, op_name, op_ref, ctx)
                                    .focus_owner(Some(package))
                                    .render())
                            }
                        }
                    }
                    @if total_matching_ops > shown_ops {
                        div.ref-inline-footer {
                            a.ref-inline-cta href=(view_all_href) {
                                "Showing " (shown_ops) " of " (total_matching_ops)
                                " operations — View all in Abilities section →"
                            }
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_options_section<F>(
    doc_path: &str,
    release: &str,
    digest: &str,
    package: &str,
    active_section: DocSection,
    active_scope: ReferenceScope,
    own_option_count: usize,
    deps_option_count: usize,
    all_option_count: usize,
    scoped_options: &[&NativeOption],
    filtered_options: &[&NativeOption],
    pager: Pager,
    search_term: &str,
    non_empty_term: Option<&str>,
    visibility_filter: VisibilityFilter,
    selected_owner: Option<&str>,
    selected_prefix: Option<&str>,
    extensible_only: bool,
    writable_only: bool,
    make_filter_href: &F,
    ctx: &ReferenceContext<'_>,
) -> Html
where
    F: Fn(
        ReferenceScope,
        Option<&str>,
        VisibilityFilter,
        Option<&str>,
        Option<&str>,
        bool,
        bool,
    ) -> String,
{
    let scope_own_href = make_filter_href(
        ReferenceScope::Own,
        non_empty_term,
        visibility_filter,
        None,
        None,
        extensible_only,
        writable_only,
    );
    let scope_deps_href = make_filter_href(
        ReferenceScope::Deps,
        non_empty_term,
        visibility_filter,
        None,
        None,
        extensible_only,
        writable_only,
    );
    let scope_all_href = make_filter_href(
        ReferenceScope::All,
        non_empty_term,
        visibility_filter,
        None,
        None,
        extensible_only,
        writable_only,
    );

    let scope_switcher = html! {
        nav.ref-scope-bar aria-label="Option ownership scope" {
            a.ref-scope-pill
                href=(scope_own_href)
                aria-current=[(active_scope == ReferenceScope::Own).then_some("true")] {
                "This package"
                span.ref-count { "(" (own_option_count) ")" }
            }
            a.ref-scope-pill
                href=(scope_deps_href)
                aria-current=[(active_scope == ReferenceScope::Deps).then_some("true")] {
                "With dependencies"
                span.ref-count { "(" (deps_option_count) ")" }
            }
            a.ref-scope-pill
                href=(scope_all_href)
                aria-current=[(active_scope == ReferenceScope::All).then_some("true")] {
                "All incl. @base"
                span.ref-count { "(" (all_option_count) ")" }
            }
        }
    };

    let vis_choices = [
        FacetOption {
            value: "public",
            label: "Public",
        },
        FacetOption {
            value: "internal",
            label: "Internal",
        },
    ];

    let has_package_owned = scoped_options.iter().any(|opt| opt.owner == package);
    let inherited_owners: Vec<&str> = scoped_options
        .iter()
        .map(|opt| opt.owner.as_str())
        .filter(|owner| *owner != package)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_OWNER_FILTER_CHOICES)
        .collect();

    let mut owner_labels: Vec<(String, String)> = Vec::new();
    if has_package_owned {
        owner_labels.push((package.to_owned(), format!("{package} (package-owned)")));
    }
    if inherited_owners.len() > 1 {
        owner_labels.push(("@inherited".to_owned(), "All inherited".to_owned()));
    }
    for owner in &inherited_owners {
        let label = if owner.starts_with('@') {
            format!("{owner} (inherited)")
        } else {
            (*owner).to_owned()
        };
        owner_labels.push(((*owner).to_owned(), label));
    }
    let owner_choices: Vec<FacetOption<'_>> = owner_labels
        .iter()
        .map(|(value, label)| FacetOption {
            value: value.as_str(),
            label: label.as_str(),
        })
        .collect();

    let extensible_choices = [FacetOption {
        value: "true",
        label: "Extensible only",
    }];
    let writable_choices = [FacetOption {
        value: "true",
        label: "Writable only",
    }];

    let mut facets = vec![FacetSelect {
        name: "visibility",
        label: "Visibility",
        all_label: "All",
        options: &vis_choices,
        selected: visibility_filter.query_token(),
    }];
    if owner_choices.len() > 1 || selected_owner.is_some() {
        facets.push(FacetSelect {
            name: "owner",
            label: "Owner",
            all_label: "All in scope",
            options: &owner_choices,
            selected: selected_owner,
        });
    }
    facets.push(FacetSelect {
        name: "extensible",
        label: "Extensible",
        all_label: "Any",
        options: &extensible_choices,
        selected: extensible_only.then_some("true"),
    });
    facets.push(FacetSelect {
        name: "writable",
        label: "Writable",
        all_label: "Any",
        options: &writable_choices,
        selected: writable_only.then_some("true"),
    });

    let mut active_chips = Vec::new();
    if let Some(q) = non_empty_term {
        active_chips.push(ActiveFilterChip {
            label: "Search",
            value: q,
            remove_href: make_filter_href(
                active_scope,
                None,
                visibility_filter,
                selected_owner,
                selected_prefix,
                extensible_only,
                writable_only,
            ),
        });
    }
    if let Some(vis) = visibility_filter.query_token() {
        active_chips.push(ActiveFilterChip {
            label: "Visibility",
            value: vis,
            remove_href: make_filter_href(
                active_scope,
                non_empty_term,
                VisibilityFilter::All,
                selected_owner,
                selected_prefix,
                extensible_only,
                writable_only,
            ),
        });
    }
    if let Some(owner) = selected_owner {
        active_chips.push(ActiveFilterChip {
            label: "Owner",
            value: owner,
            remove_href: make_filter_href(
                active_scope,
                non_empty_term,
                visibility_filter,
                None,
                selected_prefix,
                extensible_only,
                writable_only,
            ),
        });
    }
    if let Some(prefix) = selected_prefix {
        active_chips.push(ActiveFilterChip {
            label: "Namespace",
            value: prefix,
            remove_href: make_filter_href(
                active_scope,
                non_empty_term,
                visibility_filter,
                selected_owner,
                None,
                extensible_only,
                writable_only,
            ),
        });
    }
    if extensible_only {
        active_chips.push(ActiveFilterChip {
            label: "Extensible",
            value: "true",
            remove_href: make_filter_href(
                active_scope,
                non_empty_term,
                visibility_filter,
                selected_owner,
                selected_prefix,
                false,
                writable_only,
            ),
        });
    }
    if writable_only {
        active_chips.push(ActiveFilterChip {
            label: "Writable",
            value: "true",
            remove_href: make_filter_href(
                active_scope,
                non_empty_term,
                visibility_filter,
                selected_owner,
                selected_prefix,
                extensible_only,
                false,
            ),
        });
    }

    let has_active_filters = !active_chips.is_empty();
    let clear_href = make_filter_href(
        active_scope,
        None,
        VisibilityFilter::All,
        None,
        None,
        false,
        false,
    );

    let mut form_hidden: Vec<(&str, &str)> = vec![("release", release), ("digest", digest)];
    if let Some(sec) = active_section.query_token() {
        form_hidden.push(("section", sec));
    }
    if let Some(scope) = active_scope.query_token() {
        form_hidden.push(("scope", scope));
    }
    if let Some(prefix) = selected_prefix {
        form_hidden.push(("prefix", prefix));
    }

    let page_slice = pager.slice(filtered_options);
    let summary = if filtered_options.len() == scoped_options.len() {
        if scoped_options.len() == 1 {
            "Showing 1 option.".to_owned()
        } else {
            format!("Showing {} options.", scoped_options.len())
        }
    } else {
        format!(
            "Showing {} of {} matching options ({} in scope).",
            page_slice.len(),
            filtered_options.len(),
            scoped_options.len()
        )
    };

    let facet_bar = ReferenceFacetBar {
        action: doc_path,
        aria_label: "Filter configuration options",
        query_name: "q",
        query_value: search_term,
        query_placeholder: "Filter option path, type, owner, or description…",
        submit_label: "Filter",
        hidden: &form_hidden,
        facets: &facets,
        active_chips: &active_chips,
        result_summary: Some(summary),
        clear_href: has_active_filters.then_some(clear_href.as_str()),
        local_filter: true,
        show_toggle_all: !page_slice.is_empty(),
    };

    let pager_query = query_string(&[
        ("release", Some(release)),
        ("digest", Some(digest)),
        ("section", active_section.query_token()),
        ("scope", active_scope.query_token()),
        ("q", non_empty_term),
        ("visibility", visibility_filter.query_token()),
        ("owner", selected_owner),
        ("prefix", selected_prefix),
        ("extensible", extensible_only.then_some("true")),
        ("writable", writable_only.then_some("true")),
    ]);
    let pagination = PaginationBar {
        pager,
        path: doc_path,
        query: &pager_query,
        total: filtered_options.len(),
        unfiltered_total: has_active_filters.then_some(scoped_options.len()),
        noun_singular: "option",
        noun_plural: "options",
    };

    let view_all_options_href = format!("{scope_all_href}#options");

    html! {
        section #options .ref-doc-section {
            h2 { "Configuration options" }
            @if all_option_count == 0 {
                (ui::empty("No configuration options declared in this reference.", None))
            } @else {
                (scope_switcher)
                @if scoped_options.is_empty() {
                    (ui::empty(
                        &format!("{package} declares no package-owned configuration options."),
                        Some(html! {
                            div.ref-empty-action {
                                (ui::button_secondary(
                                    &format!("View inherited & @base options ({all_option_count})"),
                                    &view_all_options_href,
                                ))
                            }
                        }),
                    ))
                } @else {
                    (facet_bar.render())
                    @if page_slice.is_empty() {
                        (ui::empty(
                            "No configuration options match the active filters.",
                            Some(html! { a href=(clear_href) { "Reset filters" } }),
                        ))
                    } @else {
                        @if pager.pages() > 1 {
                            (pagination.render())
                        }
                        @for option in page_slice {
                            (OptionRow::new(option, ctx).render())
                        }
                        @if pager.pages() > 1 {
                            (pagination.render())
                        }
                    }
                }
            }
        }
    }
}

fn render_packages_section(
    current_package: &str,
    reference: &ModuleReference,
    preview_cap: Option<usize>,
    view_all_href: &str,
    ctx: &ReferenceContext<'_>,
) -> Html {
    let total_packages = reference.packages.len();
    let visible_packages = match preview_cap {
        Some(cap) if total_packages > cap => &reference.packages[..cap],
        _ => reference.packages.as_slice(),
    };
    html! {
        section #packages .ref-doc-section {
            h2 { "Participating packages" }
            @if reference.packages.is_empty() {
                (ui::empty("No participating packages recorded.", None))
            } @else {
                div.table-scroll role="region" aria-label="Participating packages" tabindex="0" {
                    table.ref-io-table {
                        caption.sr-only { "Participating packages" }
                        thead {
                            tr {
                                th scope="col" { "Package" }
                                th scope="col" { "Version" }
                                th scope="col" { "Compatibility" }
                            }
                        }
                        tbody {
                            @for pkg in visible_packages {
                                tr {
                                    td {
                                        (ctx.owner_chip(&pkg.name))
                                        @if pkg.name == current_package {
                                            " "
                                            span.ref-badge.ref-badge-default { "this package" }
                                        }
                                    }
                                    td { code { (pkg.version) } }
                                    td {
                                        @if let Some(req) = &pkg.version_requirement {
                                            code { (req) }
                                        } @else {
                                            span.dim { "—" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                @if total_packages > visible_packages.len() {
                    div.ref-inline-footer {
                        a.ref-inline-cta href=(view_all_href) {
                            "Showing " (visible_packages.len()) " of " (total_packages)
                            " participating packages — View all →"
                        }
                    }
                }
            }
        }
    }
}

/// Builds a copyable Nix module skeleton from the active scope's primary options.
fn nix_config_skeleton(
    package: &str,
    scoped_options: &[&NativeOption],
    active_scope: ReferenceScope,
) -> Option<String> {
    let mut selected: Vec<&NativeOption> = scoped_options
        .iter()
        .copied()
        .filter(|opt| {
            opt.owner == package && opt.visibility == Visibility::Public && !opt.read_only
        })
        .take(NIX_SKELETON_MAX_OPTIONS)
        .collect();
    if selected.is_empty() && active_scope != ReferenceScope::Own {
        selected = scoped_options
            .iter()
            .copied()
            .filter(|opt| opt.visibility == Visibility::Public && !opt.read_only)
            .take(NIX_SKELETON_MAX_OPTIONS.min(4))
            .collect();
    }
    if selected.is_empty() {
        return None;
    }
    let mut out = String::from("{ ... }:\n{\n");
    for option in selected {
        let line = nix_option_snippet(&option.path, &option.option_type);
        let _ = writeln!(out, "  {line}");
    }
    out.push('}');
    Some(out)
}

pub(super) fn option_sort_key<'a>(
    option: &'a NativeOption,
    package: &str,
) -> (u8, &'a str, &'a [String]) {
    let tier = if option.owner == package {
        0
    } else if !option.owner.starts_with('@') {
        1
    } else {
        2
    };
    (tier, option.owner.as_str(), option.path.as_slice())
}

fn matches_owner_filter(option: &NativeOption, package: &str, selected: Option<&str>) -> bool {
    match selected {
        None => true,
        Some("@inherited") => option.owner != package,
        Some(owner) => option.owner == owner,
    }
}

fn matches_prefix_filter(option: &NativeOption, prefix: Option<&str>) -> bool {
    let Some(prefix) = prefix else {
        return true;
    };
    let dotted = option.path.join(".");
    dotted == prefix
        || dotted
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn matches_option_query(option: &NativeOption, tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return true;
    }
    let path = option.path.join(".").to_lowercase();
    let owner = option.owner.to_lowercase();
    let description = option.description.to_lowercase();
    let type_text = format_inline_type(&option.option_type).to_lowercase();
    tokens.iter().all(|token| {
        path.contains(token)
            || owner.contains(token)
            || description.contains(token)
            || type_text.contains(token)
    })
}

fn matches_operation_query(
    ability: &str,
    op_name: &str,
    operation: &OperationReference,
    tokens: &[String],
) -> bool {
    if tokens.is_empty() {
        return true;
    }
    let qualified = format!("{ability}.{op_name}").to_lowercase();
    let owners: String = operation
        .sources
        .input
        .iter()
        .chain(&operation.sources.result)
        .chain(&operation.sources.handler)
        .chain(&operation.sources.effects)
        .map(|src| src.owner.as_str())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let fields: String = operation
        .input
        .iter()
        .chain(&operation.result)
        .map(|(name, field)| format!("{name} {}", field.description))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    tokens
        .iter()
        .all(|token| qualified.contains(token) || owners.contains(token) || fields.contains(token))
}
