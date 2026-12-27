//! Authenticated native release reference browsing and indexed search.
//!
//! A completed signed release catalog supplies every document coordinate.
//! Detail reads reverify the immutable directory and use the shared runtime
//! reader; generated search projections never replace signed artifact bytes.

use aos_hub_db::db::{IndexStatus, NativeDocumentationIndex, NativeDocumentationLocator};
use aos_hub_model::clock::Instant;
use axum::http::HeaderMap;
use maud::{Html, html};

use super::browse::{BrowseQuery, Rendered, browse_rate_limited, load_visible, session_indicator};
use super::browse_pages::{
    crumb, document, pager_nav, query_string, registry_crumbs, registry_nav_at_release, state_line,
};
use super::console::manage::ui;
use super::console_render::{Pager, SessionIndicator, urlencode};
use super::release_browse::{ReleaseContext, unavailable_page};
use crate::service::RpcService;

/// Entries listed per page of `/-/docs`.
const ENTRIES_PER_PAGE: usize = 100;

/// The kinds of entry a search can be limited to, as `(token, label)`.
const ENTRY_KINDS: [(&str, &str); 3] = [
    ("package", "Package"),
    ("option", "Option"),
    ("operation", "Operation"),
];

/// Renders native indexed reference entries for the authorized release.
pub(crate) async fn browse(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
    children_only: bool,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    if children_only {
        return Rendered::NotFound;
    }
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let (context, session) = futures_util::future::join(
        ReleaseContext::load(&svc.db, registry.id, query.release.as_deref(), false),
        session_indicator(svc, headers),
    )
    .await;
    let context = match context {
        Ok(context) => context,
        Err(error) => return error,
    };
    let Some(release) = context.selected() else {
        return Rendered::Html(unavailable_page(
            &registry,
            status.as_ref(),
            &context,
            "docs",
            "No completed release documentation is available.",
            started,
            &session,
        ));
    };
    if let Some(redirect) = query.pin_release(&format!("/{slug}/-/docs"), &context) {
        return redirect;
    }
    match svc
        .native_documentation_at_release_cached(registry.id, release)
        .await
    {
        Ok(documents) => native_index_page(
            slug,
            &context,
            release,
            query,
            &documents,
            status.as_ref(),
            started,
            &session,
        ),
        Err(_) => Rendered::ServiceUnavailable,
    }
}

/// Resolves a coordinate URL to its exact native signed release reference.
pub(crate) async fn package_reference(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    version: &str,
    platform: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let Some((registry, _)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let locator = match svc
        .db
        .native_documentation_locator(
            registry.id,
            package,
            version,
            platform,
            query.release.as_deref(),
        )
        .await
    {
        Ok(Some(locator)) => locator,
        Ok(None) => return Rendered::NotFound,
        Err(_) => return Rendered::ServiceUnavailable,
    };
    match native_package_reference(
        svc,
        registry.id,
        slug,
        &locator,
        package,
        version,
        platform,
        query,
        headers,
    )
    .await
    {
        Ok(rendered) => rendered,
        Err(error) => error,
    }
}

/// Reads native package documentation from the same completed signed release catalog.
#[allow(clippy::too_many_arguments)]
async fn native_package_reference(
    svc: &RpcService,
    registry_id: i64,
    slug: &str,
    locator: &NativeDocumentationLocator,
    package: &str,
    version: &str,
    platform: &str,
    query: &BrowseQuery,
    headers: &HeaderMap,
) -> Result<Rendered, Rendered> {
    let release = &locator.release;
    let artifact = &locator.artifact;
    if query
        .digest
        .as_deref()
        .is_some_and(|digest| digest != artifact.document_sha256)
    {
        return Err(Rendered::NotFound);
    }
    if query.release.as_deref() != Some(release.as_str())
        || query.digest.as_deref() != Some(artifact.document_sha256.as_str())
    {
        return Ok(Rendered::TemporaryRedirect(format!(
            "{}?{}",
            reference_path(slug, package, version, platform),
            query_string(&[
                ("release", Some(release.as_str())),
                ("digest", Some(artifact.document_sha256.as_str())),
            ]),
        )));
    }
    let (cached, session) = futures_util::future::join(
        svc.fetch_native_documentation_content_cached(
            registry_id,
            package,
            version,
            platform,
            artifact,
        ),
        session_indicator(svc, headers),
    )
    .await;
    let cached = cached.map_err(|_| Rendered::ServiceUnavailable)?;
    let package_href = format!(
        "/{slug}/-/packages/{}?release={}",
        urlencode(package),
        urlencode(release)
    );
    let body = html! {
        (registry_nav_at_release(slug, "docs", Some(release)))
        h1 { (package) " reference" }
        p.dim {
            "Release " code { (release) } " · version " code { (version) } " · platform " code { (platform) }
        }
        p { a href=(package_href) { "Install " (package) " →" } }
        // The document renderer escapes published text itself.
        (Html::from_already_escaped(cached.document.render_html()))
    };
    let docs_href = format!("/{slug}/-/docs?release={}", urlencode(release));
    Ok(Rendered::Html(super::browse_pages::document(
        &format!("{package} reference"),
        &registry_crumbs(slug, &[(docs_href, "Docs".into()), crumb(package)]),
        body,
        &state_line(None, Instant::now()),
        &session,
    )))
}

/// Builds the path of one package version's reference.
fn reference_path(slug: &str, package: &str, version: &str, platform: &str) -> String {
    format!(
        "/{slug}/-/docs/{}/{}/{}",
        urlencode(package),
        urlencode(version),
        urlencode(platform)
    )
}

/// Renders the searchable list of documented packages, options, and operations.
#[allow(clippy::too_many_arguments)]
fn native_index_page(
    slug: &str,
    context: &ReleaseContext,
    release: &str,
    query: &BrowseQuery,
    documents: &[NativeDocumentationIndex],
    status: Option<&IndexStatus>,
    started: Instant,
    session: &SessionIndicator,
) -> Rendered {
    let term = query.q.as_deref().unwrap_or_default();
    let selected_kind = query
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|kind| !kind.is_empty());
    if selected_kind.is_some_and(|kind| !ENTRY_KINDS.iter().any(|(token, _)| *token == kind)) {
        return Rendered::BadRequest(
            "native documentation kind must be package, option, or operation",
        );
    }

    let terms = aos_module_docs::tokenize(term);
    let is_unfiltered = selected_kind.is_none() && terms.is_empty();
    let total_matches: usize = if is_unfiltered {
        documents.iter().map(|doc| doc.search.len()).sum()
    } else {
        documents
            .iter()
            .flat_map(|doc| doc.search.iter())
            .filter(|entry| {
                selected_kind.is_none_or(|kind| kind == entry.kind)
                    && terms.iter().all(|term| entry.terms.contains_key(term))
            })
            .count()
    };

    let pager = Pager::new(query.page_number(), ENTRIES_PER_PAGE, total_matches);
    let (start, end) = pager.range();

    // Extract only the current page's window (`start..end`) and compute each
    // matching document's reference href once instead of re-encoding it per
    // option entry. Unfiltered reads skip whole documents before `start` in
    // O(1) per document.
    let mut entries = Vec::with_capacity(end.saturating_sub(start));
    let mut doc_hrefs: Vec<String> = Vec::new();
    let mut matched_index = 0usize;
    'outer: for document in documents {
        if is_unfiltered {
            let doc_len = document.search.len();
            if matched_index.saturating_add(doc_len) <= start {
                matched_index = matched_index.saturating_add(doc_len);
                continue;
            }
        }
        let mut doc_href_index: Option<usize> = None;
        for entry in &document.search {
            if !is_unfiltered
                && (!selected_kind.is_none_or(|kind| kind == entry.kind)
                    || !terms.iter().all(|term| entry.terms.contains_key(term)))
            {
                continue;
            }
            if matched_index >= end {
                break 'outer;
            }
            if matched_index >= start {
                let href_index = match doc_href_index {
                    Some(index) => index,
                    None => {
                        let href = format!(
                            "{}?{}",
                            reference_path(
                                slug,
                                &document.package,
                                &document.version,
                                &document.platform
                            ),
                            query_string(&[
                                ("release", Some(release)),
                                ("digest", Some(&document.document_sha256)),
                            ]),
                        );
                        let index = doc_hrefs.len();
                        doc_hrefs.push(href);
                        doc_href_index = Some(index);
                        index
                    }
                };
                entries.push((document, entry, href_index));
            }
            matched_index += 1;
        }
    }

    let path = format!("/{slug}/-/docs");
    let non_empty_term = Some(term).filter(|term| !term.is_empty());
    let kept: Vec<(&str, &str)> = [("q", non_empty_term), ("kind", selected_kind)]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect();
    let pager_query = query_string(&[
        ("release", Some(release)),
        ("q", non_empty_term),
        ("kind", selected_kind),
    ]);
    let navigation = pager_nav(pager, &path, &pager_query);

    let body = html! {
        (context.bar(slug, "docs", &path, &kept))
        h1 { "Docs" }
        form.catalog-filters method="get" role="search" aria-label="Search documentation" {
            input type="hidden" name="release" value=(release);
            div.catalog-search {
                label { "Search" input type="search" name="q" value=(term) placeholder="Option, operation, or package"; }
                label {
                    "Kind"
                    select name="kind" {
                        option value="" { "All" }
                        @for (token, label) in ENTRY_KINDS {
                            option value=(token) selected[selected_kind == Some(token)] { (label) }
                        }
                    }
                }
                button type="submit" { "Search" }
            }
        }
        @if entries.is_empty() {
            (no_entries(&path, release, kept.is_empty()))
        } @else {
            p.dim {
                @if pager.pages() > 1 {
                    "Showing " (start + 1) "–" (end) " of " (total_matches) " entries."
                } @else if total_matches == 1 {
                    "1 entry."
                } @else {
                    (total_matches) " entries."
                }
            }
            (navigation)
            ul.doc-entries { @for (document, entry, href_index) in entries { li {
                a href=(&doc_hrefs[href_index]) { (entry.title) }
                " " code { (entry.kind) }
                @if !entry.summary.is_empty() { p { (entry.summary) } }
                p.dim { (document.package) " " (document.version) " (" (document.platform) ")" }
            } } }
            (navigation)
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

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_db::db::ReleaseRow;
    use aos_module_docs::SearchDocument;
    use std::collections::BTreeMap;

    fn sample_context() -> ReleaseContext {
        let release_row = ReleaseRow {
            semver: "2026.9.0".to_string(),
            commit_oid: "1".repeat(64),
            tag_oid: "2".repeat(64),
            signer: None,
            tagged_at: Some(1_700_000_000),
            pack_present: true,
        };
        ReleaseContext::select(vec![release_row], None, Some("2026.9.0"), false).unwrap()
    }

    fn sample_documents() -> Vec<NativeDocumentationIndex> {
        let entry = |title: &str, token: &str| {
            let mut terms = BTreeMap::new();
            terms.insert(token.to_string(), 100);
            SearchDocument {
                key: title.to_string(),
                title: title.to_string(),
                kind: "option".to_string(),
                summary: "summary".to_string(),
                terms,
            }
        };
        let doc = |pkg: &str, count: usize| NativeDocumentationIndex {
            package: pkg.to_string(),
            version: "1.0.0".to_string(),
            platform: "x86_64-linux".to_string(),
            document_sha256:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            store_path: format!("/var/lib/store/{pkg}-1.0.0"),
            search: (0..count)
                .map(|i| entry(&format!("{pkg}-{i:04}"), "network"))
                .collect(),
        };
        vec![doc("alpha", 600), doc("beta", 650)]
    }

    #[test]
    fn native_index_page_paginates_past_1000_entries_and_preserves_filters() {
        let documents = sample_documents();
        let context = sample_context();

        // Page 1 shows entries 1..=100 of 1,250 and keeps release + kind + q on pager links.
        let query_p1 = BrowseQuery {
            q: Some("network".to_string()),
            kind: Some("option".to_string()),
            page: Some(1),
            ..BrowseQuery::default()
        };
        let Rendered::Html(html_p1) = native_index_page(
            "acme/main",
            &context,
            "2026.9.0",
            &query_p1,
            &documents,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(
            html_p1.matches("<code>option</code>").count(),
            ENTRIES_PER_PAGE
        );
        assert!(html_p1.contains("Showing 1–100 of 1250 entries."));
        assert!(html_p1.contains("page 1 of 13"));
        assert!(html_p1.contains("alpha-0000"));
        assert!(html_p1.contains("alpha-0099"));
        assert!(!html_p1.contains("alpha-0100"));
        assert!(html_p1.contains(
            "href=\"/acme/main/-/docs?release=2026.9.0&amp;q=network&amp;kind=option&amp;page=2\""
        ));
        assert!(html_p1.contains("<option value=\"option\" selected>Option</option>"));
        assert!(html_p1.contains("class=\"local-nav\""));
        assert!(
            html_p1.len() < 150 * 1024,
            "docs page 1 HTML ({} bytes) must stay bounded under 150 KiB",
            html_p1.len()
        );

        // Page 11 reaches entries 1001..=1100 (beta-0400..=beta-0499), past the old 1000 cap.
        let query_p11 = BrowseQuery {
            q: Some("network".to_string()),
            kind: Some("option".to_string()),
            page: Some(11),
            ..BrowseQuery::default()
        };
        let Rendered::Html(html_p11) = native_index_page(
            "acme/main",
            &context,
            "2026.9.0",
            &query_p11,
            &documents,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(
            html_p11.matches("<code>option</code>").count(),
            ENTRIES_PER_PAGE
        );
        assert!(html_p11.contains("Showing 1001–1100 of 1250 entries."));
        assert!(html_p11.contains("page 11 of 13"));
        assert!(html_p11.contains("beta-0400"));
        assert!(html_p11.contains("beta-0499"));
        assert!(!html_p11.contains("beta-0399"));
        assert!(html_p11.contains(
            "href=\"/acme/main/-/docs?release=2026.9.0&amp;q=network&amp;kind=option&amp;page=10\""
        ));
        assert!(html_p11.contains(
            "href=\"/acme/main/-/docs?release=2026.9.0&amp;q=network&amp;kind=option&amp;page=12\""
        ));

        // Out-of-range page clamps cleanly to the final partial page (50 entries).
        let query_last = BrowseQuery {
            page: Some(999),
            ..BrowseQuery::default()
        };
        let Rendered::Html(html_last) = native_index_page(
            "acme/main",
            &context,
            "2026.9.0",
            &query_last,
            &documents,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(html_last.matches("<code>option</code>").count(), 50);
        assert!(html_last.contains("Showing 1201–1250 of 1250 entries."));
        assert!(html_last.contains("page 13 of 13"));
        assert!(html_last.contains("beta-0649"));
        assert!(html_last.contains("href=\"/acme/main/-/docs?release=2026.9.0&amp;page=12\""));
    }
}
