//! The package index, package details, and package documentation.

use axum::http::HeaderMap;

use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;

use super::access::{browse_rate_limited, load_visible, session_indicator};
use super::{BrowseQuery, Rendered, resolved_cache_urls};
use crate::service::RpcService;
use crate::web::browse_pages as pages;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::release_browse::{self, ReleaseContext};

/// Maximum packages loaded for one browse page view.
///
/// The browse UI filters, sorts, and paginates in Rust over the whole package
/// `Vec` (the filter is a rich expression that does not push cleanly into SQL),
/// so a registry indexed with an arbitrarily large package set would otherwise
/// let an attacker dictate the per-request memory and CPU cost. The set is
/// capped here with a DB-side `LIMIT`; the page renders a "first N of many"
/// notice when the cap bites. Combined with the per-IP browse rate limit
/// ([`RateClass::BrowseSearch`]) this bounds the work one browse request can
/// force. Sized far above any realistic registry so normal browsing is never
/// truncated.
const MAX_BROWSE_PACKAGES: usize = 10_000;

/// Display cap for the package detail's "required by" reverse-dependency list.
const REVERSE_DEP_CAP: usize = 100;

/// Maximum distinct values embedded per field for the filter autocomplete.
const VALUE_CAP: usize = 500;

/// Collect strings into a sorted, de-duplicated, length-capped vector, dropping
/// empties — the shape every filter-autocomplete value list takes.
fn distinct_capped(values: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = values.filter(|v| !v.is_empty()).collect();
    out.sort_unstable();
    out.dedup();
    out.truncate(VALUE_CAP);
    out
}

/// The package index page (HTML): apply `?filter`, `?sort`/`?dir`, `?page`.
///
/// Anonymous and expensive (full reload + filter + sort), so it is rate-limited
/// per IP. A malformed filter expression is surfaced inline and the unfiltered
/// list is shown.
pub async fn packages(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let session = session_indicator(svc, headers).await;
    package_index_html(
        &svc.db,
        &registry,
        status.as_ref(),
        query,
        started,
        &session,
    )
    .await
}

/// Render the package index for one registry from the parsed query.
async fn package_index_html(
    db: &aos_hub_db::db::Database,
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    query: &BrowseQuery,
    started: Instant,
    session: &SessionIndicator,
) -> Rendered {
    use crate::filter::Filter;
    use crate::filter::version_key;
    use aos_hub_db::db::PackageRow;

    let context = match ReleaseContext::load(db, registry.id, query.release.as_deref(), false).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Some(redirect) = query.pin_release(&format!("/{}/-/packages", registry.slug), &context) {
        return redirect;
    }
    let mut all = if let Some(release) = context.selected() {
        match db.release_browse_packages(registry.id, release).await {
            Ok(Some(packages)) => release_browse::package_rows(&packages),
            Ok(None) => {
                return Rendered::PrivateHtml(release_browse::unavailable_page(
                    registry,
                    status,
                    &context,
                    "packages",
                    "The package catalog for this release is still indexing.",
                    started,
                    session,
                ));
            }
            Err(_) => return Rendered::ServiceUnavailable,
        }
    } else {
        Vec::new()
    };
    let truncated = all.len() > MAX_BROWSE_PACKAGES;
    all.truncate(MAX_BROWSE_PACKAGES);
    let total_all = all.len();
    let filter_text = query.filter();

    let names = distinct_capped(all.iter().map(|p| p.name.clone()));
    let versions = distinct_capped(all.iter().filter_map(|p| p.latest_version.clone()));
    let licenses = distinct_capped(all.iter().map(|p| p.license.clone()));
    let platforms = distinct_capped(all.iter().flat_map(|p| p.platforms.iter().cloned()));

    let (filter, filter_error) = match Filter::parse(filter_text.unwrap_or("")) {
        Ok(filter) => (filter, None),
        Err(err) => (None, Some(err.to_string())),
    };

    let mut filtered: Vec<PackageRow> = all
        .into_iter()
        .filter(|p| filter.as_ref().is_none_or(|f| f.matches(p)))
        .collect();

    let sort = query
        .sort
        .as_deref()
        .and_then(pages::SortColumn::parse)
        .map(|col| (col, pages::SortDir::parse(query.dir.as_deref())));
    if let Some((col, dir)) = sort {
        filtered.sort_by(|a, b| {
            let ordering = match col {
                pages::SortColumn::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                pages::SortColumn::Version => version_key(a.latest_version.as_deref())
                    .cmp(&version_key(b.latest_version.as_deref())),
                pages::SortColumn::License => {
                    a.license.to_lowercase().cmp(&b.license.to_lowercase())
                }
                pages::SortColumn::Closure => a
                    .closure_size
                    .unwrap_or(0)
                    .cmp(&b.closure_size.unwrap_or(0)),
                pages::SortColumn::Platforms => a.platforms.join(",").cmp(&b.platforms.join(",")),
            }
            .then_with(|| a.name.cmp(&b.name));
            match dir {
                pages::SortDir::Asc => ordering,
                pages::SortDir::Desc => ordering.reverse(),
            }
        });
    }

    let total_matches = filtered.len();
    let pager = Pager::new(query.page_number(), pages::PACKAGES_PER_PAGE, total_matches);
    let page_rows = pager.slice(&filtered);
    let browse = pages::PackageBrowse {
        context: &context,
        filter: filter_text,
        filter_error: filter_error.as_deref(),
        sort,
        page_number: pager.page(),
        total_matches,
        total_all,
        truncated,
        names: &names,
        versions: &versions,
        licenses: &licenses,
        platforms: &platforms,
    };
    Rendered::Html(pages::package_index(
        registry, status, page_rows, &browse, started, session,
    ))
}

/// One package's detail page (HTML), with its resolved forward/reverse closure.
pub async fn package(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    name: &str,
    query: &BrowseQuery,
) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let context =
        match ReleaseContext::load(&svc.db, registry.id, query.release.as_deref(), false).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if let Some(redirect) =
        query.pin_release(&format!("/{slug}/-/packages/{}", urlencode(name)), &context)
    {
        return redirect;
    }
    let Some(release) = context.selected() else {
        return Rendered::NotFound;
    };
    let catalog = match svc.db.release_browse_packages(registry.id, release).await {
        Ok(Some(catalog)) => catalog,
        Ok(None) => {
            return Rendered::PrivateHtml(release_browse::unavailable_page(
                &registry,
                status.as_ref(),
                &context,
                "packages",
                "The package catalog for this release is still indexing.",
                started,
                &session_indicator(svc, headers).await,
            ));
        }
        Err(_) => return Rendered::ServiceUnavailable,
    };
    let Some(package) = catalog.iter().find(|package| package.package.name == name) else {
        return Rendered::PrivateHtml(release_browse::unavailable_page(
            &registry,
            status.as_ref(),
            &context,
            "packages",
            "This package was not published in the selected release.",
            started,
            &session_indicator(svc, headers).await,
        ));
    };
    let detail = release_browse::package_detail(package);
    let closures = release_browse::package_closures(&catalog, &detail, REVERSE_DEP_CAP);
    let (session, caches, external, native_reference) = futures_util::future::join4(
        session_indicator(svc, headers),
        svc.db.registry_cache_stack_entries(registry.id),
        svc.registry_setup_url(&registry),
        native_package_reference_projection(svc, registry.id, &detail, release),
    )
    .await;
    let caches = resolved_cache_urls(caches.unwrap_or_default());
    let setup = pages::RegistrySetup::new(
        &registry,
        status.as_ref(),
        external.ok().as_deref(),
        &caches,
    )
    .with_hub_url(svc.external_url.clone())
    .with_nix_cache_public_keys(
        svc.registry_cache_public_keys
            .get(slug)
            .cloned()
            .unwrap_or_default(),
    );
    let unavailable = native_reference.is_err();
    let native_reference = native_reference.ok().flatten();
    let body = pages::package_page(
        &registry,
        status.as_ref(),
        &detail,
        &closures,
        &setup,
        &context,
        native_reference.as_ref().map(|(locator, _)| locator),
        unavailable,
        native_reference.as_ref().map(|(_, document)| document),
        unavailable,
        started,
        &session,
    );
    Rendered::Html(body)
}

/// Loads the exact native package reference selected by the completed release,
/// along with every documented sibling platform for that package version.
async fn native_package_reference_projection(
    svc: &RpcService,
    registry_id: i64,
    detail: &aos_hub_db::db::PackageDetail,
    release: &str,
) -> anyhow::Result<
    Option<(
        pages::PackageDocumentationReference,
        aos_module_docs::runtime::RuntimeDocument,
    )>,
> {
    let Some(version) = detail.versions.first() else {
        return Ok(None);
    };
    if version.platforms.is_empty() {
        return Ok(None);
    }
    let Some(locator) = svc
        .db
        .native_documentation_locator(
            registry_id,
            &detail.name,
            &version.version,
            "",
            Some(release),
        )
        .await?
    else {
        return Ok(None);
    };
    let (cached, mut platforms) = futures_util::future::try_join(
        async {
            svc.fetch_native_documentation_content_cached(
                registry_id,
                &locator.package,
                &locator.version,
                &locator.platform,
                &locator.artifact,
            )
            .await
            .map_err(|error| anyhow::anyhow!("fetch native package reference: {error:?}"))
        },
        svc.db.native_documentation_platforms_for_package(
            registry_id,
            &locator.package,
            &locator.version,
            release,
        ),
    )
    .await?;
    if !platforms
        .iter()
        .any(|(platform, _)| platform == &locator.platform)
    {
        platforms.push((
            locator.platform.clone(),
            locator.artifact.document_sha256.clone(),
        ));
        platforms.sort_by(|left, right| left.0.cmp(&right.0));
    }
    Ok(Some((
        pages::PackageDocumentationReference {
            package: locator.package,
            version: locator.version,
            platform: locator.platform,
            store_path: locator.artifact.store_path,
            document_sha256: locator.artifact.document_sha256,
            nar_hash: locator.artifact.nar_hash,
            platforms,
        },
        cached.document.clone(),
    )))
}

/// The searchable structured package-documentation index (HTML).
pub async fn documentation_search(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    crate::web::documentation_browser::browse(svc, headers, slug, query, false).await
}

/// One exact package/version/platform structured documentation page (HTML).
pub async fn documentation(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    version: &str,
    platform: &str,
    query: &BrowseQuery,
) -> Rendered {
    crate::web::documentation_browser::package_reference(
        svc, headers, slug, package, version, platform, query,
    )
    .await
}

/// Resolves `/{slug}/-/docs/{pkg}` to its matching version/platform doc page
/// in the selected release.
pub async fn documentation_package(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    crate::web::documentation_browser::package_redirect(svc, headers, slug, package, query).await
}

/// Package-level contract surface comparison (`/{slug}/-/docs/{pkg}/compare`).
pub async fn documentation_compare(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    crate::web::documentation_browser::package_compare(svc, headers, slug, package, query).await
}

#[cfg(test)]
mod package_index_tests {
    use super::*;

    #[tokio::test]
    async fn unknown_snapshot_and_database_failure_are_not_empty_catalogs() {
        let db = aos_hub_db::db::Database::open_in_memory().await.unwrap();
        db.register_registry("catalog", &[], false).await.unwrap();
        let registry = db.registry_by_slug("catalog").await.unwrap().unwrap();
        let session = SessionIndicator::default();
        let query = BrowseQuery::default();
        let Rendered::Html(empty) =
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await
        else {
            panic!("empty catalog must render");
        };
        assert!(empty.contains("No packages have been published"));
        let query = BrowseQuery {
            release: Some("unknown".into()),
            ..query
        };
        assert!(matches!(
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await,
            Rendered::NotFound
        ));
        db.fixture_backend()
            .execute("DROP TABLE releases", &[])
            .await
            .unwrap();
        assert!(matches!(
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await,
            Rendered::ServiceUnavailable
        ));
    }

    #[tokio::test]
    async fn still_indexing_package_catalog_renders_private_no_store_html() {
        let db = aos_hub_db::db::Database::open_in_memory().await.unwrap();
        let registry_id = db.register_registry("indexing", &[], false).await.unwrap();
        db.apply_snapshot(
            registry_id,
            &aos_hub_db::db::IndexSnapshot {
                commit: "2".repeat(40),
                releases: vec![aos_hub_db::db::ReleaseRow {
                    semver: "2026.12.0-dev.1".into(),
                    tag_oid: "1".repeat(40),
                    commit_oid: "2".repeat(40),
                    signer: Some("signer".into()),
                    tagged_at: Some(1_700_000_000),
                    pack_present: true,
                }],
                ..aos_hub_db::db::IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let registry = db.registry_by_slug("indexing").await.unwrap().unwrap();
        let session = SessionIndicator::default();
        let query = BrowseQuery {
            release: Some("2026.12.0-dev.1".into()),
            ..BrowseQuery::default()
        };
        let Rendered::PrivateHtml(html) =
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await
        else {
            panic!("still-indexing unavailable page must return Rendered::PrivateHtml");
        };
        assert!(html.contains("still indexing"));
    }

    #[tokio::test]
    async fn out_of_range_page_clamps_slice_and_pager_consistently() {
        use sha2::{Digest as _, Sha256};

        let db = aos_hub_db::db::Database::open_in_memory().await.unwrap();
        let registry_id = db.register_registry("paged", &[], false).await.unwrap();
        let commit = "3".repeat(40);
        let tag_oid = "4".repeat(40);
        let packages: Vec<aos_registry_format::manifest::PackageToml> = (0..3)
            .map(|i| {
                toml::from_str(&format!(
                    "[package]\nname = \"pkg-{i}\"\ndescription = \"d\"\nlicense = \"MIT\"\nmaintainer = \"m\"\n"
                ))
                .unwrap()
            })
            .collect();
        db.retain_release_browse_catalog(registry_id, &commit, &packages, Some("1.0.0"))
            .await
            .unwrap();
        let manifest_digest = hex::encode(Sha256::digest(b"[]"));
        db.apply_snapshot(
            registry_id,
            &aos_hub_db::db::IndexSnapshot {
                commit: commit.clone(),
                releases: vec![aos_hub_db::db::ReleaseRow {
                    semver: "1.0.0".into(),
                    tag_oid: tag_oid.clone(),
                    commit_oid: commit.clone(),
                    signer: Some("signer".into()),
                    tagged_at: Some(1_700_000_000),
                    pack_present: true,
                }],
                release_artifact_snapshots: vec![aos_hub_db::db::ReleaseArtifactSnapshot {
                    release_tag: "1.0.0".into(),
                    source_commit: commit,
                    verified_tag_oid: tag_oid,
                    manifest_digest,
                    artifacts: Vec::new(),
                    container_release: None,
                }],
                ..aos_hub_db::db::IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let registry = db.registry_by_slug("paged").await.unwrap().unwrap();
        let session = SessionIndicator::default();
        let query = BrowseQuery {
            release: Some("1.0.0".into()),
            page: Some(99),
            ..BrowseQuery::default()
        };
        let Rendered::Html(html) =
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await
        else {
            panic!("expected HTML");
        };
        assert!(html.contains("pkg-0"), "{html}");
        assert!(html.contains("pkg-2"), "{html}");
        assert!(!html.contains("No packages on this page."));
    }
}
