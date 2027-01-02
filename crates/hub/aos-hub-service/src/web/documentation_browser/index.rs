//! Release documentation search and directory (`/-/docs`).
//!
//! Presents deduplicated, platform-collapsed packages, package-owned
//! configuration options, package-participating ability operations, and shared
//! `@base` environment options with segmented kind counts, a configurable vs
//! all-packages toggle, platform filtering, pagination, and exact `#opt-…` /
//! `#op-…` deep-link anchors.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::db::{IndexStatus, NativeDocumentationIndex};
use aos_hub_model::clock::Instant;
use aos_module_docs::SearchDocument;
use maud::{Html, html};

use super::{ENTRIES_PER_PAGE, ENTRY_KINDS, INDEX_SUMMARY_MAX_CHARS};
use crate::web::browse::{BrowseQuery, Rendered};
use crate::web::browse_pages::{crumb, document, query_string, registry_crumbs, state_line};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::reference_ui::{
    ActiveFilterChip, FacetOption, FacetSelect, PaginationBar, ReferenceContext, ReferenceFacetBar,
    SectionTab, SectionTabs, operation_anchor, option_anchor, summary_line,
};
use crate::web::release_browse::ReleaseContext;

/// Package directory display mode on `/-/docs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShowMode {
    /// Prioritizes configurable packages (≥ 1 package-owned option or ≥ 1
    /// participating ability operation) when browsing unfiltered.
    Configurable,
    /// Includes every documented package, including zero-option libraries.
    All,
}

impl ShowMode {
    fn from_query(value: Option<&str>) -> Option<Self> {
        match value.map(str::trim) {
            Some("configurable") => Some(Self::Configurable),
            Some("all") => Some(Self::All),
            _ => None,
        }
    }

    fn query_token(self) -> Option<&'static str> {
        match self {
            Self::Configurable => None,
            Self::All => Some("all"),
        }
    }
}

/// One exact signed document target for a specific platform.
#[derive(Clone, Copy, Debug)]
struct PlatformDocTarget<'a> {
    package: &'a str,
    version: &'a str,
    platform: &'a str,
    document_sha256: &'a str,
}

/// Grouping key collapsing platform duplicates into one logical result row.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct GroupKey<'a> {
    kind: &'a str,
    key: &'a str,
    owner: &'a str,
    version: &'a str,
}

/// One collapsed documentation entry spanning one or more platforms.
struct GroupedEntry<'a> {
    kind: &'a str,
    key: &'a str,
    title: &'a str,
    summary: &'a str,
    owner: &'a str,
    version: Option<&'a str>,
    is_env_owner: bool,
    platforms: BTreeMap<&'a str, PlatformDocTarget<'a>>,
    docs: Vec<&'a SearchDocument>,
    own_option_count: usize,
    own_operation_count: usize,
}

impl<'a> GroupedEntry<'a> {
    fn is_configurable_package(&self) -> bool {
        self.kind == "package" && (self.own_option_count > 0 || self.own_operation_count > 0)
    }

    fn matches_terms(&self, terms: &[String]) -> bool {
        if terms.is_empty() {
            return true;
        }
        self.docs
            .iter()
            .any(|entry| terms.iter().all(|t| entry.terms.contains_key(t)))
    }

    /// Selects the primary platform link (`x86_64-linux` when available, else
    /// the first platform lexically) for the row headline link.
    fn primary_target(&self) -> Option<&PlatformDocTarget<'a>> {
        self.platforms
            .get("x86_64-linux")
            .or_else(|| self.platforms.values().next())
    }
}

/// Renders the structured Release Documentation Search & Directory page.
#[allow(clippy::too_many_arguments)]
pub(super) fn native_index_page(
    slug: &str,
    context: &ReleaseContext,
    release: &str,
    query: &BrowseQuery,
    documents: &[NativeDocumentationIndex],
    status: Option<&IndexStatus>,
    started: Instant,
    session: &SessionIndicator,
) -> Rendered {
    let term = query.query().unwrap_or_default();
    let non_empty_term = (!term.is_empty()).then_some(term);
    let selected_kind = query
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|kind| !kind.is_empty());
    if selected_kind.is_some_and(|kind| !ENTRY_KINDS.contains(&kind)) {
        return Rendered::BadRequest(
            "native documentation kind must be package, option, or operation",
        );
    }
    let selected_platform = query
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|platform| !platform.is_empty());
    let explicit_show = ShowMode::from_query(query.show.as_deref());

    let platforms: Vec<&str> = documents
        .iter()
        .map(|doc| doc.platform.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let all_entries = build_deduplicated_entries(documents, selected_platform);
    let total_package_count = all_entries.iter().filter(|e| e.kind == "package").count();
    let configurable_package_count = all_entries
        .iter()
        .filter(|e| e.is_configurable_package())
        .count();
    let has_library_packages = total_package_count > configurable_package_count;

    let terms = aos_module_docs::tokenize(term);

    // Normalize `show=configurable` identically to omitted `show` whenever no
    // search query `q` is present so origin HTML stays byte-for-byte identical
    // to the edge-cache canonical key in `aos-hub-worker/src/hybrid_front/policy.rs`.
    let normalized_show = match explicit_show {
        Some(ShowMode::Configurable) if non_empty_term.is_none() => None,
        other => other,
    };

    // Default to configurable packages when browsing unfiltered and at least
    // one configurable package exists. Free-text searches include all packages
    // unless the user explicitly pinned `?show=configurable`.
    let active_show = match normalized_show {
        Some(mode) => mode,
        None if terms.is_empty() && configurable_package_count > 0 => ShowMode::Configurable,
        None => ShowMode::All,
    };

    let visible_in_mode = |entry: &GroupedEntry<'_>| {
        if entry.kind == "package" && active_show == ShowMode::Configurable {
            entry.is_configurable_package()
        } else {
            true
        }
    };

    let unfiltered_total = all_entries
        .iter()
        .filter(|entry| visible_in_mode(entry))
        .count();

    let mut count_package = 0usize;
    let mut count_option = 0usize;
    let mut count_operation = 0usize;
    let mut matched: Vec<&GroupedEntry<'_>> = Vec::new();

    for entry in &all_entries {
        if !visible_in_mode(entry) || !entry.matches_terms(&terms) {
            continue;
        }
        match entry.kind {
            "package" => count_package += 1,
            "option" => count_option += 1,
            "operation" => count_operation += 1,
            _ => {}
        }
        if selected_kind.is_none_or(|kind| kind == entry.kind) {
            matched.push(entry);
        }
    }

    let query_lower = term.to_ascii_lowercase();
    matched.sort_by(|left, right| {
        entry_sort_key(left, &query_lower).cmp(&entry_sort_key(right, &query_lower))
    });

    let count_all = count_package + count_option + count_operation;
    let total_matches = matched.len();
    let pager = Pager::new(query.page_number(), ENTRIES_PER_PAGE, total_matches);
    let page_entries = pager.slice(&matched);

    let show_query_param = match normalized_show {
        Some(ShowMode::All) => Some("all"),
        Some(ShowMode::Configurable) => Some("configurable"),
        None => None,
    };

    let is_unfiltered = selected_kind.is_none()
        && selected_platform.is_none()
        && terms.is_empty()
        && normalized_show.is_none();

    let path = format!("/{slug}/-/docs");
    let make_index_href =
        |q: Option<&str>, kind: Option<&str>, platform: Option<&str>, show: Option<&str>| {
            format!(
                "{path}?{}",
                query_string(&[
                    ("release", Some(release)),
                    ("q", q),
                    ("kind", kind),
                    ("platform", platform),
                    ("show", show),
                ])
            )
        };

    let kept: Vec<(&str, &str)> = [
        ("q", non_empty_term),
        ("kind", selected_kind),
        ("platform", selected_platform),
        ("show", show_query_param),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();

    let kind_href_all = make_index_href(non_empty_term, None, selected_platform, show_query_param);
    let kind_href_pkg = make_index_href(
        non_empty_term,
        Some("package"),
        selected_platform,
        show_query_param,
    );
    let kind_href_opt = make_index_href(
        non_empty_term,
        Some("option"),
        selected_platform,
        show_query_param,
    );
    let kind_href_op = make_index_href(
        non_empty_term,
        Some("operation"),
        selected_platform,
        show_query_param,
    );
    let kind_tabs = [
        SectionTab {
            id: "all",
            label: "All",
            href: &kind_href_all,
            count: Some(count_all),
            active: selected_kind.is_none(),
        },
        SectionTab {
            id: "package",
            label: "Packages",
            href: &kind_href_pkg,
            count: Some(count_package),
            active: selected_kind == Some("package"),
        },
        SectionTab {
            id: "option",
            label: "Options",
            href: &kind_href_opt,
            count: Some(count_option),
            active: selected_kind == Some("option"),
        },
        SectionTab {
            id: "operation",
            label: "Operations",
            href: &kind_href_op,
            count: Some(count_operation),
            active: selected_kind == Some("operation"),
        },
    ];

    let show_configurable_href = make_index_href(
        non_empty_term,
        selected_kind,
        selected_platform,
        if non_empty_term.is_some() {
            Some("configurable")
        } else {
            ShowMode::Configurable.query_token()
        },
    );
    let show_all_href = make_index_href(
        non_empty_term,
        selected_kind,
        selected_platform,
        ShowMode::All.query_token(),
    );

    let platform_options: Vec<FacetOption<'_>> = platforms
        .iter()
        .map(|plat| FacetOption {
            value: plat,
            label: plat,
        })
        .collect();
    let mut facets = Vec::new();
    if !platform_options.is_empty() {
        facets.push(FacetSelect {
            name: "platform",
            label: "Platform",
            all_label: "All platforms",
            options: &platform_options,
            selected: selected_platform,
        });
    }

    let mut form_hidden: Vec<(&str, &str)> = vec![("release", release)];
    if let Some(kind) = selected_kind {
        form_hidden.push(("kind", kind));
    }
    if let Some(show) = show_query_param {
        form_hidden.push(("show", show));
    }

    let mut active_chips = Vec::new();
    if let Some(q) = non_empty_term {
        active_chips.push(ActiveFilterChip {
            label: "Search",
            value: q,
            remove_href: make_index_href(None, selected_kind, selected_platform, show_query_param),
        });
    }
    if let Some(kind) = selected_kind {
        active_chips.push(ActiveFilterChip {
            label: "Kind",
            value: kind,
            remove_href: make_index_href(non_empty_term, None, selected_platform, show_query_param),
        });
    }
    if let Some(platform) = selected_platform {
        active_chips.push(ActiveFilterChip {
            label: "Platform",
            value: platform,
            remove_href: make_index_href(non_empty_term, selected_kind, None, show_query_param),
        });
    }
    if let Some(show) = show_query_param {
        active_chips.push(ActiveFilterChip {
            label: "Packages",
            value: show,
            remove_href: make_index_href(non_empty_term, selected_kind, selected_platform, None),
        });
    }

    let clear_href = format!("{path}?release={}", urlencode(release));
    let facet_bar = ReferenceFacetBar {
        action: &path,
        aria_label: "Search release documentation",
        query_name: "q",
        query_value: term,
        query_placeholder: "Search packages, options, or operations…",
        submit_label: "Search",
        hidden: &form_hidden,
        facets: &facets,
        active_chips: &active_chips,
        result_summary: None,
        clear_href: (!kept.is_empty()).then_some(clear_href.as_str()),
        local_filter: false,
        show_toggle_all: false,
    };

    let pager_query = query_string(&[
        ("release", Some(release)),
        ("q", non_empty_term),
        ("kind", selected_kind),
        ("platform", selected_platform),
        ("show", show_query_param),
    ]);
    let pagination = PaginationBar {
        pager,
        path: &path,
        query: &pager_query,
        total: total_matches,
        unfiltered_total: (!is_unfiltered).then_some(unfiltered_total),
        noun_singular: "entry",
        noun_plural: "entries",
    };

    let ref_ctx = ReferenceContext::new(slug).with_release(Some(release));
    let show_package_mode_bar = has_library_packages
        && configurable_package_count > 0
        && matches!(selected_kind, None | Some("package"));

    let body = html! {
        (context.bar(slug, "docs", &path, &kept))
        header.ref-coord-header {
            div.ref-coord-top {
                div.ref-coord-title {
                    h1 { "Release documentation" }
                    p.ref-coord-subtitle.dim {
                        "Indexed packages, configuration options, and ability operations for release "
                        code { (release) }
                    }
                }
            }
        }
        (SectionTabs {
            aria_label: "Documentation entry kind",
            tabs: &kind_tabs,
            scroll_spy: false,
        }.render())
        @if show_package_mode_bar {
            nav.ref-scope-bar aria-label="Package visibility" {
                span.ref-meta-label { "Packages" }
                a.ref-scope-pill
                    href=(show_configurable_href)
                    aria-current=[(active_show == ShowMode::Configurable).then_some("true")] {
                    "Configurable"
                    span.ref-count { "(" (configurable_package_count) ")" }
                }
                a.ref-scope-pill
                    href=(show_all_href)
                    aria-current=[(active_show == ShowMode::All).then_some("true")] {
                    "All packages"
                    span.ref-count { "(" (total_package_count) ")" }
                }
            }
        }
        (facet_bar.render())
        @if page_entries.is_empty() {
            (no_entries(&path, release, kept.is_empty()))
        } @else {
            (pagination.render())
            ol.ref-doc-entries {
                @for entry in page_entries {
                    (render_index_entry(&ref_ctx, release, entry))
                }
            }
            @if pager.pages() > 1 {
                (pagination.render())
            }
        }
    };

    Rendered::Html(document(
        &format!("{slug} docs"),
        &registry_crumbs(slug, &[crumb("Docs")]),
        body,
        &state_line(status, started),
        session,
    ))
}

/// Deduplicates indexed rows by ownership and collapses platform duplicates into
/// single logical entries.
///
/// Works seamlessly on both newly indexed projections carrying explicit
/// `SearchDocument.owner` metadata and already-indexed legacy DB rows where
/// `owner` is `None`:
///
/// - `"package"` rows are accepted only when `entry.key == doc.package`.
/// - Package-owned `"option"` rows stay on their owning package; transitive
///   dependency options are dropped from downstream dependents; `@base` /
///   shared environment options are collapsed into one `@base` entry per key.
/// - `"operation"` rows stay on packages that declare, handle, or consume them
///   (and drop inherited transitive dependency operations on legacy rows).
/// - Matching entries across platforms collapse by `(kind, key, owner, version)`
///   with clickable per-platform deep links.
fn build_deduplicated_entries<'a>(
    documents: &'a [NativeDocumentationIndex],
    selected_platform: Option<&str>,
) -> Vec<GroupedEntry<'a>> {
    let all_packages: BTreeSet<&str> = documents.iter().map(|doc| doc.package.as_str()).collect();

    // Pass 1: Build release-wide dependency closures, known package-owned
    // option/operation maps, explicit `@`-owner option keys, and legacy maps
    // across all platforms so filtering by `?platform=` never changes inferred
    // ownership and mixed legacy + newly indexed rows deduplicate cleanly.
    let mut pkg_closure_deps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut pkg_known_options: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut pkg_legacy_options: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut pkg_known_operations: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut explicit_env_options: BTreeMap<&str, &str> = BTreeMap::new();

    for doc in documents {
        let pkg = doc.package.as_str();
        for entry in &doc.search {
            let owner = explicit_owner(entry);
            match entry.kind.as_str() {
                "package" if entry.key != pkg && !entry.key.starts_with('@') => {
                    pkg_closure_deps
                        .entry(pkg)
                        .or_default()
                        .insert(entry.key.as_str());
                }
                "option" => match owner {
                    Some(env) if env.starts_with('@') => {
                        explicit_env_options
                            .entry(entry.key.as_str())
                            .or_insert(env);
                    }
                    Some(o) if o == pkg => {
                        pkg_known_options
                            .entry(pkg)
                            .or_default()
                            .insert(entry.key.as_str());
                    }
                    Some(_) => {}
                    None => {
                        pkg_known_options
                            .entry(pkg)
                            .or_default()
                            .insert(entry.key.as_str());
                        pkg_legacy_options
                            .entry(pkg)
                            .or_default()
                            .insert(entry.key.as_str());
                    }
                },
                "operation" if owner.is_none_or(|o| o == pkg) => {
                    pkg_known_operations
                        .entry(pkg)
                        .or_default()
                        .insert(entry.key.as_str());
                }
                _ => {}
            }
        }
    }

    // Identify legacy `@base` / environment options that remain across multiple
    // independent packages even after stripping closure-inherited dependency
    // options.
    let mut remaining_legacy_option_owners: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (&pkg, option_keys) in &pkg_legacy_options {
        for &key in option_keys {
            if is_known_base_option(key)
                || explicit_env_options.contains_key(key)
                || inherited_from_dependency(pkg, key, &pkg_closure_deps, &pkg_known_options)
            {
                continue;
            }
            remaining_legacy_option_owners
                .entry(key)
                .or_default()
                .insert(pkg);
        }
    }

    // Pass 2: Group owned entries across platforms and compute per-package
    // option / ability counts.
    let mut groups: BTreeMap<GroupKey<'a>, GroupedEntry<'a>> = BTreeMap::new();
    let mut pkg_own_options: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>> = BTreeMap::new();
    let mut pkg_own_operations: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>> = BTreeMap::new();

    for doc in documents {
        if selected_platform.is_some_and(|plat| doc.platform != plat) {
            continue;
        }
        let pkg = doc.package.as_str();
        let ver = doc.version.as_str();
        let plat = doc.platform.as_str();
        let target = PlatformDocTarget {
            package: pkg,
            version: ver,
            platform: plat,
            document_sha256: doc.document_sha256.as_str(),
        };

        for entry in &doc.search {
            match entry.kind.as_str() {
                "package" => {
                    if entry.key != pkg {
                        continue;
                    }
                    let gkey = GroupKey {
                        kind: "package",
                        key: entry.key.as_str(),
                        owner: pkg,
                        version: ver,
                    };
                    let group = groups.entry(gkey).or_insert_with(|| GroupedEntry {
                        kind: "package",
                        key: entry.key.as_str(),
                        title: entry.title.as_str(),
                        summary: entry.summary.as_str(),
                        owner: pkg,
                        version: Some(ver),
                        is_env_owner: false,
                        platforms: BTreeMap::new(),
                        docs: Vec::new(),
                        own_option_count: 0,
                        own_operation_count: 0,
                    });
                    group.platforms.entry(plat).or_insert(target);
                    group.docs.push(entry);
                }
                "option" => {
                    let resolved_owner: Option<&'a str> = match explicit_owner(entry) {
                        Some(owner) if owner.starts_with('@') => Some(owner),
                        Some(owner) if owner == pkg => Some(pkg),
                        Some(_) => None,
                        None => {
                            if let Some(&env_owner) = explicit_env_options.get(entry.key.as_str()) {
                                Some(env_owner)
                            } else if is_legacy_base_option(
                                &entry.key,
                                all_packages.len(),
                                &remaining_legacy_option_owners,
                            ) {
                                Some("@base")
                            } else if inherited_from_dependency(
                                pkg,
                                &entry.key,
                                &pkg_closure_deps,
                                &pkg_known_options,
                            ) {
                                None
                            } else {
                                Some(pkg)
                            }
                        }
                    };
                    let Some(owner) = resolved_owner else {
                        continue;
                    };
                    let is_env = owner.starts_with('@');
                    if !is_env {
                        pkg_own_options
                            .entry((pkg, ver))
                            .or_default()
                            .insert(entry.key.as_str());
                    }
                    let gkey = GroupKey {
                        kind: "option",
                        key: entry.key.as_str(),
                        owner,
                        version: if is_env { "" } else { ver },
                    };
                    let group = groups.entry(gkey).or_insert_with(|| GroupedEntry {
                        kind: "option",
                        key: entry.key.as_str(),
                        title: entry.title.as_str(),
                        summary: entry.summary.as_str(),
                        owner,
                        version: (!is_env).then_some(ver),
                        is_env_owner: is_env,
                        platforms: BTreeMap::new(),
                        docs: Vec::new(),
                        own_option_count: 0,
                        own_operation_count: 0,
                    });
                    if is_env {
                        // Select the best representative document per platform
                        // strictly from documents that actually emit this option.
                        let mut inserted_platform = false;
                        group
                            .platforms
                            .entry(plat)
                            .and_modify(|current| {
                                if is_better_base_target(&target, current) {
                                    *current = target;
                                }
                            })
                            .or_insert_with(|| {
                                inserted_platform = true;
                                target
                            });
                        if inserted_platform {
                            group.docs.push(entry);
                        }
                    } else {
                        group.platforms.entry(plat).or_insert(target);
                        group.docs.push(entry);
                    }
                }
                "operation" => {
                    let include = match explicit_owner(entry) {
                        Some(owner) => owner == pkg,
                        None => !inherited_from_dependency(
                            pkg,
                            &entry.key,
                            &pkg_closure_deps,
                            &pkg_known_operations,
                        ),
                    };
                    if !include {
                        continue;
                    }
                    pkg_own_operations
                        .entry((pkg, ver))
                        .or_default()
                        .insert(entry.key.as_str());
                    let gkey = GroupKey {
                        kind: "operation",
                        key: entry.key.as_str(),
                        owner: pkg,
                        version: ver,
                    };
                    let group = groups.entry(gkey).or_insert_with(|| GroupedEntry {
                        kind: "operation",
                        key: entry.key.as_str(),
                        title: entry.title.as_str(),
                        summary: entry.summary.as_str(),
                        owner: pkg,
                        version: Some(ver),
                        is_env_owner: false,
                        platforms: BTreeMap::new(),
                        docs: Vec::new(),
                        own_option_count: 0,
                        own_operation_count: 0,
                    });
                    group.platforms.entry(plat).or_insert(target);
                    group.docs.push(entry);
                }
                _ => {}
            }
        }
    }

    let mut out: Vec<GroupedEntry<'a>> = groups.into_values().collect();
    for entry in &mut out {
        if entry.kind == "package"
            && let Some(ver) = entry.version
        {
            entry.own_option_count = pkg_own_options
                .get(&(entry.owner, ver))
                .map_or(0, BTreeSet::len);
            entry.own_operation_count = pkg_own_operations
                .get(&(entry.owner, ver))
                .map_or(0, BTreeSet::len);
        }
    }
    out
}

/// Canonical `@base` option keys present on every standalone package fixture.
fn is_known_base_option(key: &str) -> bool {
    matches!(
        key,
        "aos.abilities"
            | "aos.activation.graph"
            | "aos.activation.retire"
            | "aos.activation.scope"
            | "assertions"
            | "warnings"
    ) || key.starts_with("aos.activation.")
        || key.starts_with("aos.base.")
}

fn is_legacy_base_option(
    key: &str,
    total_packages: usize,
    remaining_owners: &BTreeMap<&str, BTreeSet<&str>>,
) -> bool {
    if is_known_base_option(key) {
        return true;
    }
    let owner_count = remaining_owners.get(key).map_or(0, BTreeSet::len);
    (total_packages >= 2 && owner_count == total_packages)
        || (total_packages >= 4
            && owner_count >= 3
            && owner_count.saturating_mul(2) >= total_packages)
}

fn explicit_owner(entry: &SearchDocument) -> Option<&str> {
    entry
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|owner| !owner.is_empty())
}

fn can_reach(start: &str, target: &str, closure_deps: &BTreeMap<&str, BTreeSet<&str>>) -> bool {
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = vec![start];
    while let Some(node) = stack.pop() {
        if !visited.insert(node) {
            continue;
        }
        let Some(nexts) = closure_deps.get(node) else {
            continue;
        };
        if nexts.contains(target) {
            return true;
        }
        for &next in nexts {
            if !visited.contains(next) {
                stack.push(next);
            }
        }
    }
    false
}

fn inherited_from_dependency(
    pkg: &str,
    key: &str,
    closure_deps: &BTreeMap<&str, BTreeSet<&str>>,
    pkg_keys: &BTreeMap<&str, BTreeSet<&str>>,
) -> bool {
    let Some(deps) = closure_deps.get(pkg) else {
        return false;
    };
    deps.iter().any(|&dep| {
        pkg_keys.get(dep).is_some_and(|keys| keys.contains(key))
            && !can_reach(dep, pkg, closure_deps)
    })
}

fn base_rep_priority(package: &str) -> u8 {
    match package {
        "aos-system" | "aos-base" => 0,
        _ => 1,
    }
}

fn is_better_base_target(
    candidate: &PlatformDocTarget<'_>,
    current: &PlatformDocTarget<'_>,
) -> bool {
    (
        base_rep_priority(candidate.package),
        candidate.package,
        candidate.version,
    ) < (
        base_rep_priority(current.package),
        current.package,
        current.version,
    )
}

fn entry_sort_key<'a>(
    entry: &GroupedEntry<'a>,
    query_lower: &str,
) -> (u8, u8, &'a str, &'a str, &'a str) {
    let exact_match_rank =
        u8::from(query_lower.is_empty() || !entry.title.eq_ignore_ascii_case(query_lower));
    let tier = match entry.kind {
        "package" if entry.is_configurable_package() => 0,
        "option" if !entry.is_env_owner => 1,
        "operation" => 2,
        "option" => 3,
        "package" => 4,
        _ => 5,
    };
    let primary = match entry.kind {
        "option" | "operation" => entry.title,
        _ => entry.owner,
    };
    (
        exact_match_rank,
        tier,
        primary,
        entry.owner,
        entry.version.unwrap_or(""),
    )
}

fn target_href(
    ctx: &ReferenceContext<'_>,
    release: &str,
    target: &PlatformDocTarget<'_>,
    entry: &GroupedEntry<'_>,
    anchor: Option<&str>,
) -> String {
    if entry.is_env_owner {
        let base = format!(
            "/{}/-/docs/{}/{}/{}",
            ctx.slug,
            urlencode(target.package),
            urlencode(target.version),
            urlencode(target.platform),
        );
        let query = query_string(&[
            ("release", Some(release)),
            ("digest", Some(target.document_sha256)),
            ("scope", Some("all")),
            ("owner", Some(entry.owner)),
        ]);
        let mut out = format!("{base}?{query}");
        if let Some(fragment) = anchor.filter(|v| !v.is_empty()) {
            out.push('#');
            out.push_str(fragment);
        }
        out
    } else {
        ctx.docs_href(
            target.package,
            target.version,
            target.platform,
            Some(target.document_sha256),
            anchor,
        )
    }
}

fn render_index_entry(ctx: &ReferenceContext<'_>, release: &str, entry: &GroupedEntry<'_>) -> Html {
    let anchor = search_entry_anchor(entry.kind, entry.key, entry.title);
    let primary_href = entry.primary_target().map_or_else(String::new, |target| {
        target_href(ctx, release, target, entry, anchor.as_deref())
    });
    let (prefix_display, leaf) = split_dotted_title(entry.title);
    let excerpt = if entry.kind == "package" {
        String::new()
    } else {
        summary_line(entry.summary, INDEX_SUMMARY_MAX_CHARS)
    };

    let kind_badge = match entry.kind {
        "package" => ui::badge(ui::Tone::Quiet, "package"),
        "option" => html! { span.ref-badge.ref-badge-default { "option" } },
        "operation" => ui::badge(ui::Tone::Busy, "operation"),
        other => html! { span.ref-badge { (other) } },
    };

    html! {
        li.ref-doc-entry data-ref-kind=(entry.kind) {
            div.ref-doc-entry-head {
                a.ref-doc-entry-title href=(primary_href) {
                    @if !prefix_display.is_empty() {
                        span.ref-path-prefix { (prefix_display) }
                    }
                    strong.ref-path-leaf { (leaf) }
                }
                (kind_badge)
                @if entry.kind == "package" {
                    span.ref-doc-entry-stats {
                        @if entry.own_option_count > 0 || entry.own_operation_count > 0 {
                            (entry.own_option_count)
                            @if entry.own_option_count == 1 { " option" } @else { " options" }
                            " · "
                            (entry.own_operation_count)
                            @if entry.own_operation_count == 1 { " ability" } @else { " abilities" }
                        } @else {
                            "library · 0 options"
                        }
                    }
                }
                span.ref-doc-entry-coord {
                    (ctx.owner_chip(entry.owner))
                    @if let Some(ver) = entry.version {
                        code { (ver) }
                    }
                }
            }
            @if !excerpt.is_empty() {
                p.ref-doc-entry-summary { (excerpt) }
            }
            div.ref-doc-entry-meta {
                span.ref-doc-entry-platforms {
                    @for target in entry.platforms.values() {
                        @let plat_href = target_href(ctx, release, target, entry, anchor.as_deref());
                        a.ref-platform-pill href=(plat_href) { (target.platform) }
                    }
                }
            }
        }
    }
}

/// Computes the exact `#opt-…` or `#op-…` anchor for a search entry so index
/// rows deep-link straight to the matching disclosure row on the package page.
fn search_entry_anchor(kind: &str, key: &str, title: &str) -> Option<String> {
    match kind {
        "option" => {
            let segments: Vec<String> = key.split('.').map(str::to_owned).collect();
            Some(option_anchor(&segments))
        }
        "operation" => {
            let (ability, op_name) = parse_operation_key_and_title(key, title);
            Some(operation_anchor(ability, op_name))
        }
        _ => None,
    }
}

/// Recovers `(ability, operation)` from the length-framed `SearchDocument.key`
/// produced by `RuntimeDocument::search_documents` (`"{len}:{ability}{op}"`),
/// falling back cleanly to `title.rsplit_once('.')` for synthetic entries.
fn parse_operation_key_and_title<'a>(key: &'a str, title: &'a str) -> (&'a str, &'a str) {
    if let Some((len_str, rest)) = key.split_once(':')
        && let Ok(len) = len_str.parse::<usize>()
        && len <= rest.len()
        && rest.is_char_boundary(len)
    {
        let ability = &rest[..len];
        let op_name = &rest[len..];
        if !ability.is_empty()
            && !op_name.is_empty()
            && title.len() == ability.len() + 1 + op_name.len()
            && title.starts_with(ability)
            && title.as_bytes().get(ability.len()) == Some(&b'.')
            && title.ends_with(op_name)
        {
            return (ability, op_name);
        }
    }
    if let Some((ability, op_name)) = title.rsplit_once('.')
        && !ability.is_empty()
        && !op_name.is_empty()
    {
        return (ability, op_name);
    }
    (key, "")
}

fn split_dotted_title(title: &str) -> (&str, &str) {
    match title.rfind('.') {
        Some(dot) if dot + 1 < title.len() => (&title[..=dot], &title[dot + 1..]),
        _ => ("", title),
    }
}

fn no_entries(path: &str, release: &str, is_unfiltered: bool) -> Html {
    if is_unfiltered {
        return ui::empty("No documentation in this release", None);
    }
    let href = format!("{path}?release={}", urlencode(release));
    ui::empty(
        "No matching entries",
        Some(html! { a href=(href) { "Show all" } }),
    )
}
