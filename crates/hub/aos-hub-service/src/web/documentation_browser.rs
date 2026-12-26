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
    crumb, document, query_string, registry_crumbs, registry_nav_at_release, state_line,
};
use super::console::manage::ui;
use super::console_render::{SessionIndicator, urlencode};
use super::release_browse::{ReleaseContext, unavailable_page};
use crate::service::RpcService;

/// Entries listed for one search, across every package.
const ENTRY_LIMIT: usize = 1000;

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

    // One entry past the limit tells a full page from a truncated one.
    // Precompute each matching document's reference href once instead of
    // re-encoding release/digest/path parameters for every option entry.
    let terms = aos_module_docs::tokenize(term);
    let mut entries = Vec::with_capacity(ENTRY_LIMIT.min(documents.len().saturating_mul(4)));
    let mut doc_hrefs: Vec<String> = Vec::new();
    let mut truncated = false;
    'outer: for document in documents {
        let mut doc_href_index: Option<usize> = None;
        for entry in &document.search {
            if !selected_kind.is_none_or(|kind| kind == entry.kind)
                || !terms.iter().all(|term| entry.terms.contains_key(term))
            {
                continue;
            }
            if entries.len() == ENTRY_LIMIT {
                truncated = true;
                break 'outer;
            }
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
    }

    let path = format!("/{slug}/-/docs");
    let kept: Vec<(&str, &str)> = [
        ("q", Some(term).filter(|term| !term.is_empty())),
        ("kind", selected_kind),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();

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
            ul.doc-entries { @for (document, entry, href_index) in entries { li {
                a href=(&doc_hrefs[href_index]) { (entry.title) }
                " " code { (entry.kind) }
                @if !entry.summary.is_empty() { p { (entry.summary) } }
                p.dim { (document.package) " " (document.version) " (" (document.platform) ")" }
            } } }
        }
        @if truncated {
            p.dim { "Showing the first " (ENTRY_LIMIT) " entries. Narrow your search." }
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

    #[test]
    fn native_index_page_caps_total_entries_across_documents_and_renders_nav() {
        let entry = |title: &str| SearchDocument {
            key: title.to_string(),
            title: title.to_string(),
            kind: "option".to_string(),
            summary: "summary".to_string(),
            terms: BTreeMap::new(),
        };
        let doc = |pkg: &str, count: usize| NativeDocumentationIndex {
            package: pkg.to_string(),
            version: "1.0.0".to_string(),
            platform: "x86_64-linux".to_string(),
            document_sha256:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            store_path: format!("/var/lib/store/{pkg}-1.0.0"),
            search: (0..count).map(|i| entry(&format!("{pkg}-{i}"))).collect(),
        };
        let documents = vec![doc("alpha", 600), doc("beta", 600)];
        let release_row = ReleaseRow {
            semver: "2026.9.0".to_string(),
            commit_oid: "1".repeat(64),
            tag_oid: "2".repeat(64),
            signer: None,
            tagged_at: Some(1_700_000_000),
            pack_present: true,
        };
        let context =
            ReleaseContext::select(vec![release_row], None, Some("2026.9.0"), false).unwrap();
        let query = BrowseQuery {
            kind: Some("option".to_string()),
            ..BrowseQuery::default()
        };
        let Rendered::Html(html) = native_index_page(
            "acme/main",
            &context,
            "2026.9.0",
            &query,
            &documents,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(html.matches("<code>option</code>").count(), 1000);
        assert!(html.contains("Showing the first 1000 entries."));
        assert!(html.contains("<option value=\"option\" selected>Option</option>"));
        assert!(html.contains("class=\"local-nav\""));
    }
}
