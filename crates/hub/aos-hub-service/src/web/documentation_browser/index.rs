//! Release documentation search and directory (`/-/docs`).
//!
//! Presents indexed packages, configuration options, and ability operations
//! with segmented kind counts, platform filtering, pagination, and exact
//! `#opt-…` / `#op-…` deep-link anchors.

use std::collections::BTreeSet;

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

    let platforms: Vec<&str> = documents
        .iter()
        .map(|doc| doc.platform.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let terms = aos_module_docs::tokenize(term);
    let mut unfiltered_total = 0usize;
    let mut count_package = 0usize;
    let mut count_option = 0usize;
    let mut count_operation = 0usize;

    for doc in documents {
        unfiltered_total = unfiltered_total.saturating_add(doc.search.len());
        if selected_platform.is_some_and(|plat| doc.platform != plat) {
            continue;
        }
        for entry in &doc.search {
            if !terms.is_empty() && !terms.iter().all(|t| entry.terms.contains_key(t)) {
                continue;
            }
            match entry.kind.as_str() {
                "package" => count_package += 1,
                "option" => count_option += 1,
                "operation" => count_operation += 1,
                _ => {}
            }
        }
    }

    let count_all = count_package + count_option + count_operation;
    let total_matches = match selected_kind {
        Some("package") => count_package,
        Some("option") => count_option,
        Some("operation") => count_operation,
        _ => count_all,
    };

    let pager = Pager::new(query.page_number(), ENTRIES_PER_PAGE, total_matches);
    let (start, end) = pager.range();
    let is_unfiltered = selected_kind.is_none() && selected_platform.is_none() && terms.is_empty();

    // Extract only the active page window (`start..end`), skipping whole
    // documents in O(1) when unfiltered.
    let mut page_entries: Vec<(&NativeDocumentationIndex, &SearchDocument)> =
        Vec::with_capacity(end.saturating_sub(start));
    let mut matched_index = 0usize;
    'outer: for doc in documents {
        if selected_platform.is_some_and(|plat| doc.platform != plat) {
            continue;
        }
        if is_unfiltered {
            let doc_len = doc.search.len();
            if matched_index.saturating_add(doc_len) <= start {
                matched_index = matched_index.saturating_add(doc_len);
                continue;
            }
        }
        for entry in &doc.search {
            if !is_unfiltered {
                let kind_ok = selected_kind.is_none_or(|kind| kind == entry.kind);
                let term_ok = terms.is_empty() || terms.iter().all(|t| entry.terms.contains_key(t));
                if !kind_ok || !term_ok {
                    continue;
                }
            }
            if matched_index >= end {
                break 'outer;
            }
            if matched_index >= start {
                page_entries.push((doc, entry));
            }
            matched_index += 1;
        }
    }

    let path = format!("/{slug}/-/docs");
    let make_index_href = |q: Option<&str>, kind: Option<&str>, platform: Option<&str>| {
        format!(
            "{path}?{}",
            query_string(&[
                ("release", Some(release)),
                ("q", q),
                ("kind", kind),
                ("platform", platform),
            ])
        )
    };

    let kept: Vec<(&str, &str)> = [
        ("q", non_empty_term),
        ("kind", selected_kind),
        ("platform", selected_platform),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();

    let kind_href_all = make_index_href(non_empty_term, None, selected_platform);
    let kind_href_pkg = make_index_href(non_empty_term, Some("package"), selected_platform);
    let kind_href_opt = make_index_href(non_empty_term, Some("option"), selected_platform);
    let kind_href_op = make_index_href(non_empty_term, Some("operation"), selected_platform);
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

    let mut active_chips = Vec::new();
    if let Some(q) = non_empty_term {
        active_chips.push(ActiveFilterChip {
            label: "Search",
            value: q,
            remove_href: make_index_href(None, selected_kind, selected_platform),
        });
    }
    if let Some(kind) = selected_kind {
        active_chips.push(ActiveFilterChip {
            label: "Kind",
            value: kind,
            remove_href: make_index_href(non_empty_term, None, selected_platform),
        });
    }
    if let Some(platform) = selected_platform {
        active_chips.push(ActiveFilterChip {
            label: "Platform",
            value: platform,
            remove_href: make_index_href(non_empty_term, selected_kind, None),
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
        (facet_bar.render())
        @if page_entries.is_empty() {
            (no_entries(&path, release, kept.is_empty()))
        } @else {
            (pagination.render())
            ol.ref-doc-entries {
                @for (doc, entry) in &page_entries {
                    (render_index_entry(&ref_ctx, doc, entry))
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

fn render_index_entry(
    ctx: &ReferenceContext<'_>,
    doc: &NativeDocumentationIndex,
    entry: &SearchDocument,
) -> Html {
    let anchor = search_entry_anchor(entry);
    let href = ctx.docs_href(
        &doc.package,
        &doc.version,
        &doc.platform,
        Some(&doc.document_sha256),
        anchor.as_deref(),
    );
    let (prefix_display, leaf) = split_dotted_title(&entry.title);
    let excerpt = summary_line(&entry.summary, INDEX_SUMMARY_MAX_CHARS);

    let kind_badge = match entry.kind.as_str() {
        "package" => ui::badge(ui::Tone::Quiet, "package"),
        "option" => html! { span.ref-badge.ref-badge-default { "option" } },
        "operation" => ui::badge(ui::Tone::Busy, "operation"),
        other => html! { span.ref-badge { (other) } },
    };

    html! {
        li.ref-doc-entry data-ref-kind=(entry.kind) {
            div.ref-doc-entry-head {
                a.ref-doc-entry-title href=(href) {
                    @if !prefix_display.is_empty() {
                        span.ref-path-prefix { (prefix_display) }
                    }
                    strong.ref-path-leaf { (leaf) }
                }
                (kind_badge)
                span.ref-doc-entry-coord {
                    (ctx.owner_chip(&doc.package))
                    code { (doc.version) }
                    span.ref-badge { (doc.platform) }
                }
            }
            @if !excerpt.is_empty() {
                p.ref-doc-entry-summary { (excerpt) }
            }
        }
    }
}

/// Computes the exact `#opt-…` or `#op-…` anchor for a search entry so index
/// rows deep-link straight to the matching disclosure row on the package page.
fn search_entry_anchor(entry: &SearchDocument) -> Option<String> {
    match entry.kind.as_str() {
        "option" => {
            let segments: Vec<String> = entry.key.split('.').map(str::to_owned).collect();
            Some(option_anchor(&segments))
        }
        "operation" => {
            let (ability, op_name) = parse_operation_key_and_title(&entry.key, &entry.title);
            Some(operation_anchor(ability, op_name))
        }
        _ => None,
    }
}

/// Recovers `(ability, operation)` from the length-framed `SearchDocument.key`
/// produced by `RuntimeDocument::search_documents` (`"{len}:{ability}{op}"`),
/// falling back cleanly to `title.split_once('.')` for synthetic entries.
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
