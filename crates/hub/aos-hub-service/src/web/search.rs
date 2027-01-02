//! Search across everything the caller may see.
//!
//! `/-/search?q=` answers people with a page and the command palette with JSON.
//! Both forms list registries, packages, caches, and organizations:
//!
//! ```json
//! [{"label": "curl", "about": "Package in acme/cdn", "href": "/acme/cdn/-/packages/curl"}]
//! ```
//!
//! Visibility is settled before any text is matched against packages: the
//! package query names only registries the caller may open. A private resource
//! therefore cannot be inferred from results, counts, or ordering.

use anyhow::Result;
use aos_hub_db::db::{IndexStatus, OrgRecord, RegistryRecord};
use aos_hub_model::clock::Instant;
use axum::http::HeaderMap;
use futures_util::stream::StreamExt as _;
use maud::{Html, html};
use serde::Serialize;

use super::browse::{Rendered, VISIBILITY_FANOUT, Viewer, browse_rate_limited, session_indicator};
use super::browse_pages::{crumb, document};
use super::console::manage::ui;
use super::console_render::{SessionIndicator, StateLine, caches_public, urlencode};
use super::release_browse::ReleaseContext;
use crate::service::RpcService;

/// Shortest text worth searching; one letter would match nearly everything.
const MIN_QUERY_CHARS: usize = 2;

/// Longest text searched. Longer input is cut, not refused.
const MAX_QUERY_CHARS: usize = 100;

/// Results returned to the command palette.
const PALETTE_LIMIT: usize = 20;

/// Results of each kind listed on the page.
const PAGE_LIMIT_PER_KIND: usize = 50;

/// Resources of each kind whose access is looked up for one search.
///
/// Public ones need no lookup and do not count.
const MAX_ACCESS_CHECKS: usize = 200;

/// What a result is, in the order kinds are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Registry,
    Package,
    Organization,
    Cache,
}

impl Kind {
    const ALL: [Self; 4] = [
        Self::Registry,
        Self::Package,
        Self::Organization,
        Self::Cache,
    ];

    fn heading(self) -> &'static str {
        match self {
            Self::Registry => "Registries",
            Self::Package => "Packages",
            Self::Organization => "Organizations",
            Self::Cache => "Caches",
        }
    }
}

/// How well a name matches, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Closeness {
    Exact,
    Prefix,
    Contains,
    Description,
}

/// One place a search can lead to.
#[derive(Debug, Serialize)]
struct Hit {
    /// Name shown for the result.
    label: String,
    /// What the result is, in a few words.
    about: String,
    /// Address of the result on this Hub.
    href: String,
    #[serde(skip)]
    kind: Kind,
    #[serde(skip)]
    closeness: Closeness,
}

/// Searches for `query` and renders the palette's JSON or a complete page.
///
/// When `release` is provided (for example from a registry release context),
/// package matches are read from the matching release's immutable browse
/// catalog rather than the mutable `packages` table, and emitted package links
/// preserve `?release=<resolved>`. An optional `registry` slug scopes that
/// release lookup to the active registry.
///
/// A read failure is [`Rendered::ServiceUnavailable`] rather than an empty
/// result, which would wrongly say that nothing matches.
pub(crate) async fn search(
    svc: &RpcService,
    headers: &HeaderMap,
    query: Option<&str>,
    release: Option<&str>,
    registry_scope: Option<&str>,
    as_json: bool,
) -> Rendered {
    let started = Instant::now();
    let query: String = query
        .unwrap_or_default()
        .trim()
        .chars()
        .take(MAX_QUERY_CHARS)
        .collect();
    let release = release
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != "all");
    let registry_scope = registry_scope
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let is_searchable = query.chars().count() >= MIN_QUERY_CHARS;

    let hits = if is_searchable {
        // Only a real search reads the catalogs, so only it spends the budget.
        if let Some(limited) = browse_rate_limited(svc, headers).await {
            return limited;
        }
        match find(svc, headers, &query, release, registry_scope).await {
            Ok(hits) => hits,
            Err(_) => return Rendered::ServiceUnavailable,
        }
    } else {
        Vec::new()
    };

    if as_json {
        let shown = &hits[..hits.len().min(PALETTE_LIMIT)];
        return match serde_json::to_string(shown) {
            Ok(body) => Rendered::PrivateJson(body),
            Err(_) => Rendered::ServiceUnavailable,
        };
    }
    let session = session_indicator(svc, headers).await;
    Rendered::PrivateHtml(page(
        &query,
        release,
        registry_scope,
        is_searchable,
        &hits,
        started,
        &session,
    ))
}

/// Finds matches the caller may see, closest first.
async fn find(
    svc: &RpcService,
    headers: &HeaderMap,
    query: &str,
    release: Option<&str>,
    registry_scope: Option<&str>,
) -> Result<Vec<Hit>> {
    let needle = query.to_lowercase();
    let (viewer, registries, statuses) = futures_util::future::join3(
        Viewer::load(svc, headers),
        svc.db.list_registries(),
        svc.db.registry_listing_statuses(),
    )
    .await;
    let (registries, statuses) = (registries?, statuses?);

    let registries = readable(
        &viewer,
        &registries,
        |registry| {
            // Without an organization, internal means internal to this Hub.
            registry.visibility == "public"
                || (registry.visibility == "internal" && registry.org_id.is_none())
        },
        |registry| viewer.reads_active_registry(svc, registry),
    )
    .await;

    let (package_hits, organizations, caches) = futures_util::future::join3(
        search_package_hits(svc, &registries, &needle, release, registry_scope),
        organizations(svc, &viewer, &needle),
        caches(svc, &viewer, &needle),
    )
    .await;

    let mut hits: Vec<Hit> = registries
        .iter()
        .filter_map(|registry| registry_hit(registry, statuses.get(&registry.id), &needle))
        .collect();
    hits.extend(package_hits?);
    hits.extend(organizations?);
    hits.extend(caches?);

    hits.sort_by(|left, right| {
        (left.closeness, left.kind, &left.label, &left.href).cmp(&(
            right.closeness,
            right.kind,
            &right.label,
            &right.href,
        ))
    });
    Ok(hits)
}

/// Searches packages either from the active release's immutable browse catalog
/// (when `release` is set) or from the Hub-wide package index.
async fn search_package_hits(
    svc: &RpcService,
    registries: &[&RegistryRecord],
    needle: &str,
    release: Option<&str>,
    registry_scope: Option<&str>,
) -> Result<Vec<Hit>> {
    let Some(requested_release) = release else {
        let registry_ids: Vec<i64> = registries.iter().map(|registry| registry.id).collect();
        let package_limit = u32::try_from(PAGE_LIMIT_PER_KIND).unwrap_or(u32::MAX);
        let packages = svc
            .db
            .search_packages(&registry_ids, needle, package_limit)
            .await?;
        return Ok(packages
            .into_iter()
            .filter_map(|package| {
                let registry = registries
                    .iter()
                    .find(|registry| registry.id == package.registry_id)?;
                Some(Hit {
                    closeness: closeness(needle, &[&package.name])
                        .unwrap_or(Closeness::Description),
                    about: format!("Package in {}", registry.slug),
                    href: format!("/{}/-/packages/{}", registry.slug, urlencode(&package.name)),
                    label: package.name,
                    kind: Kind::Package,
                })
            })
            .collect());
    };

    let targets: Vec<&RegistryRecord> = registries
        .iter()
        .copied()
        .filter(|registry| registry_scope.is_none_or(|slug| registry.slug == slug))
        .collect();

    let mut hits = Vec::new();
    for registry in targets {
        let context = match ReleaseContext::load(
            &svc.db,
            registry.id,
            Some(requested_release),
            false,
        )
        .await
        {
            Ok(context) => context,
            Err(Rendered::NotFound) => continue,
            Err(_) => anyhow::bail!("failed to load release context for search"),
        };
        let Some(resolved) = context.selected() else {
            continue;
        };
        let Some(catalog) = svc
            .db
            .release_browse_packages(registry.id, resolved)
            .await?
        else {
            continue;
        };
        for package in &catalog {
            let name = &package.package.name;
            let matched = closeness(needle, &[name.as_str()])
                .or_else(|| mentions(Some(package.package.description.as_str()), needle));
            let Some(closeness) = matched else {
                continue;
            };
            hits.push(Hit {
                closeness,
                about: format!("Package in {} ({resolved})", registry.slug),
                href: format!(
                    "/{}/-/packages/{}?release={}",
                    registry.slug,
                    urlencode(name),
                    urlencode(resolved),
                ),
                label: name.clone(),
                kind: Kind::Package,
            });
        }
    }

    hits.sort_by(|left, right| {
        (left.closeness, &left.label, &left.href).cmp(&(right.closeness, &right.label, &right.href))
    });
    hits.truncate(PAGE_LIMIT_PER_KIND);
    Ok(hits)
}

/// Keeps the items the caller may see, in their original order.
///
/// `is_public` decides without a read. The rest are checked with `reads`, but
/// only for a caller with credentials, and at most [`MAX_ACCESS_CHECKS`] times.
async fn readable<'a, T, Reads>(
    viewer: &Viewer,
    items: &'a [T],
    is_public: impl Fn(&T) -> bool,
    reads: impl Fn(&'a T) -> Reads,
) -> Vec<&'a T>
where
    Reads: Future<Output = bool>,
{
    let mut checks_left = if viewer.is_known() {
        MAX_ACCESS_CHECKS
    } else {
        0
    };
    let mut checks = Vec::new();
    for item in items {
        let public = is_public(item);
        if !public && checks_left == 0 {
            continue;
        }
        if !public {
            checks_left -= 1;
        }
        // The lookup is lazy: a public item's future is never polled.
        let lookup = reads(item);
        checks.push(async move { (public || lookup.await).then_some(item) });
    }

    futures_util::stream::iter(checks)
        .buffered(VISIBILITY_FANOUT)
        .filter_map(|allowed| async move { allowed })
        .collect()
        .await
}

fn registry_hit(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    needle: &str,
) -> Option<Hit> {
    let name = status.and_then(|status| status.name.as_deref());
    let description = status.and_then(|status| status.description.as_deref());
    let closeness = closeness(needle, &[&registry.slug, name.unwrap_or_default()])
        .or_else(|| mentions(description, needle))?;
    Some(Hit {
        label: name.unwrap_or(&registry.slug).to_string(),
        about: format!("Registry {}", registry.slug),
        href: format!("/{}/", registry.slug),
        kind: Kind::Registry,
        closeness,
    })
}

/// Finds organizations the caller belongs to or may read.
///
/// Organizations have no public directory, so an anonymous search reads none.
async fn organizations(svc: &RpcService, viewer: &Viewer, needle: &str) -> Result<Vec<Hit>> {
    if !viewer.is_known() {
        return Ok(Vec::new());
    }
    let matching: Vec<(OrgRecord, Closeness)> = svc
        .db
        .list_orgs()
        .await?
        .into_iter()
        .filter_map(|org| {
            let closeness = closeness(needle, &[&org.slug, &org.name])?;
            Some((org, closeness))
        })
        .collect();
    let visible = readable(
        viewer,
        &matching,
        |_| false,
        |(org, _)| viewer.reads_org(svc, org),
    )
    .await;
    Ok(visible
        .into_iter()
        .map(|(org, closeness)| Hit {
            label: org.name.clone(),
            about: format!("Organization {}", org.slug),
            href: format!("/-/org/{}", org.slug),
            kind: Kind::Organization,
            closeness: *closeness,
        })
        .collect())
}

/// Finds caches the caller may see.
///
/// Visitors who are not signed in learn of public caches only where the
/// instance lists caches publicly.
async fn caches(svc: &RpcService, viewer: &Viewer, needle: &str) -> Result<Vec<Hit>> {
    if !viewer.is_known() && !caches_public() {
        return Ok(Vec::new());
    }
    let matching: Vec<_> = svc
        .db
        .list_binary_caches()
        .await?
        .into_iter()
        .filter(|cache| cache.deleted_at.is_none())
        .filter_map(|cache| {
            let closeness = closeness(needle, &[&cache.slug, &cache.name])?;
            Some((cache, closeness))
        })
        .collect();
    let visible = readable(
        viewer,
        &matching,
        |(cache, _)| cache.visibility == "public",
        |(cache, _)| viewer.reads_active_cache(svc, cache),
    )
    .await;
    Ok(visible
        .into_iter()
        .map(|(cache, closeness)| Hit {
            label: cache.name.clone(),
            about: format!("Binary cache {}", cache.slug),
            href: format!("/{}/", cache.slug),
            kind: Kind::Cache,
            closeness: *closeness,
        })
        .collect())
}

/// Rates the best match of `needle`, already lowercase, among `names`.
///
/// Slugs also count from their last segment, so `cdn` is an exact match for
/// `acme/cdn`.
fn closeness(needle: &str, names: &[&str]) -> Option<Closeness> {
    names
        .iter()
        .filter_map(|name| {
            let name = name.to_lowercase();
            let last_segment = name.rsplit('/').next().unwrap_or_default();
            if name == needle || last_segment == needle {
                Some(Closeness::Exact)
            } else if name.starts_with(needle) || last_segment.starts_with(needle) {
                Some(Closeness::Prefix)
            } else if name.contains(needle) {
                Some(Closeness::Contains)
            } else {
                None
            }
        })
        .min()
}

fn mentions(description: Option<&str>, needle: &str) -> Option<Closeness> {
    description?
        .to_lowercase()
        .contains(needle)
        .then_some(Closeness::Description)
}

fn page(
    query: &str,
    release: Option<&str>,
    registry_scope: Option<&str>,
    is_searchable: bool,
    hits: &[Hit],
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let body = html! {
        h1 { "Search" }
        form.public-search method="get" action="/-/search" role="search" {
            @if let Some(release) = release {
                input type="hidden" name="release" value=(release);
            }
            @if let Some(registry_scope) = registry_scope {
                input type="hidden" name="registry" value=(registry_scope);
            }
            label {
                span.visually-hidden { "Search this Hub" }
                input type="search" name="q" value=(query) placeholder="Package, registry, cache, or organization"
                    maxlength=(MAX_QUERY_CHARS) autofocus;
            }
            " " button type="submit" { "Search" }
        }
        @if !is_searchable {
            @if !query.is_empty() {
                p.dim { "Enter at least " (MIN_QUERY_CHARS) " characters." }
            }
        } @else if hits.is_empty() {
            (nothing_found(query, session))
        } @else {
            @for kind in Kind::ALL { (result_group(kind, hits)) }
        }
    };
    let title = if query.is_empty() {
        "Search".to_string()
    } else {
        format!("Search: {query}")
    };
    document(
        &title,
        &[crumb("Search")],
        body,
        &StateLine::timed(started),
        session,
    )
}

fn nothing_found(query: &str, session: &SessionIndicator) -> Html {
    let title = format!("Nothing matches \"{query}\"");
    if session.email.is_some() {
        return ui::empty(&title, None);
    }
    ui::empty(&title, Some(ui::button("Sign in", "/login")))
}

fn result_group(kind: Kind, hits: &[Hit]) -> Html {
    let group: Vec<_> = hits.iter().filter(|hit| hit.kind == kind).collect();
    html! {
        @if !group.is_empty() {
            section.search-results {
                h2 { (kind.heading()) }
                ul {
                    @for hit in group.iter().take(PAGE_LIMIT_PER_KIND) {
                        li { a href=(hit.href) { (hit.label) } span.dim { (hit.about) } }
                    }
                }
                @if group.len() >= PAGE_LIMIT_PER_KIND {
                    p.dim { "Showing top " (PAGE_LIMIT_PER_KIND) " results. Add more characters to narrow." }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aos_hub_db::db::{Database, IndexSnapshot};
    use aos_hub_model::domain::Role;
    use axum::http::{HeaderValue, header};

    use super::*;
    use crate::service::cache_upload_tests::delivery_test_service;

    /// Creates one organization whose name, registries, caches, and packages all
    /// contain "zebra", so any leak shows up in a search for it.
    async fn seed_organization(db: &Database, slug: &str) -> i64 {
        let org = db.create_org(slug, &format!("Zebra {slug}")).await.unwrap();
        for visibility in ["public", "internal", "private"] {
            let registry = db
                .create_managed_registry(
                    org,
                    "",
                    &format!("zebra-{visibility}"),
                    visibility,
                    &[],
                    false,
                )
                .await
                .unwrap();
            let package = toml::from_str(&format!(
                "[package]\nname = \"zebra-{slug}-{visibility}-tool\"\ndescription = \"\"\n\
                 license = \"MIT\"\nmaintainer = \"\"\n"
            ))
            .unwrap();
            db.apply_snapshot(
                registry,
                &IndexSnapshot {
                    commit: "f".repeat(64),
                    name: format!("Zebra {slug} {visibility}"),
                    packages: vec![package],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            db.create_binary_cache(
                Some(org),
                &format!("{slug}/zebra-{visibility}-cache"),
                &format!("Zebra {visibility} cache"),
                visibility,
                40,
                "zstd",
                true,
            )
            .await
            .unwrap();
        }
        org
    }

    async fn sign_in(db: &Database, email: &str, member_of: Option<i64>) -> HeaderMap {
        let user = db.create_user(email, None).await.unwrap();
        if let Some(org) = member_of {
            let org = db.org_by_id(org).await.unwrap().unwrap();
            db.grant_membership("user", user, &org.stable_id, Role::Viewer.as_str())
                .await
                .unwrap();
        }
        let secret = db.create_session(user, 3600, 1).await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("__Host-aos_session={secret}")).unwrap(),
        );
        headers
    }

    async fn search_json(svc: &RpcService, headers: &HeaderMap, query: &str) -> String {
        match search(svc, headers, Some(query), None, None, true).await {
            Rendered::PrivateJson(body) => body,
            _ => panic!("search must answer with private JSON"),
        }
    }

    async fn seeded() -> (RpcService, Arc<Database>, i64) {
        let (service, db) = delivery_test_service().await;
        let acme = seed_organization(&db, "acme").await;
        seed_organization(&db, "rival").await;
        (service, db, acme)
    }

    #[tokio::test]
    async fn anonymous_search_finds_only_public_registries_and_packages() {
        let (service, _db, _) = seeded().await;

        let found = search_json(&service, &HeaderMap::new(), "zebra").await;

        assert!(found.contains("/acme/zebra-public/\""), "{found}");
        assert!(
            found.contains("/packages/zebra-rival-public-tool"),
            "{found}"
        );
        assert!(!found.contains("internal"), "{found}");
        assert!(!found.contains("private"), "{found}");
        assert!(!found.contains("/-/org/"), "{found}");
        assert!(!found.contains("cache"), "{found}");
    }

    #[tokio::test]
    async fn an_unrelated_account_learns_nothing_more_about_private_resources() {
        let (service, db, _) = seeded().await;
        let outsider = sign_in(&db, "outsider@example.test", None).await;

        let found = search_json(&service, &outsider, "zebra").await;

        assert!(found.contains("zebra-public-cache"), "{found}");
        assert!(!found.contains("internal"), "{found}");
        assert!(!found.contains("private"), "{found}");
        assert!(!found.contains("/-/org/"), "{found}");
    }

    #[tokio::test]
    async fn a_member_finds_their_organization_but_not_another() {
        let (service, db, acme) = seeded().await;
        let member = sign_in(&db, "member@example.test", Some(acme)).await;

        for query in ["zebra", "private", "internal", "rival"] {
            let found = search_json(&service, &member, query).await;
            assert!(!found.contains("rival/zebra-private"), "{found}");
            assert!(!found.contains("rival/zebra-internal"), "{found}");
            assert!(!found.contains("/-/org/rival"), "{found}");
        }

        let private = search_json(&service, &member, "private").await;
        for expected in [
            "/acme/zebra-private/\"",
            "/acme/zebra-private/-/packages/zebra-acme-private-tool",
            "/acme/zebra-private-cache/",
        ] {
            assert!(private.contains(expected), "{expected} in {private}");
        }
        let org = search_json(&service, &member, "acme").await;
        assert!(org.contains("/-/org/acme\""), "{org}");
    }

    #[tokio::test]
    async fn short_queries_match_nothing_and_wildcards_are_ordinary_text() {
        let (service, _db, _) = seeded().await;
        let anonymous = HeaderMap::new();

        for query in ["", " ", "z", "%%", "z_bra"] {
            assert_eq!(
                search_json(&service, &anonymous, query).await,
                "[]",
                "{query}"
            );
        }
    }

    #[tokio::test]
    async fn the_palette_receives_a_bounded_list() {
        let (service, db) = delivery_test_service().await;
        for index in 0..PALETTE_LIMIT + 5 {
            db.register_registry(&format!("bulk{index}"), &[], false)
                .await
                .unwrap();
        }

        let found = search_json(&service, &HeaderMap::new(), "bulk").await;
        let hits: Vec<serde_json::Value> = serde_json::from_str(&found).unwrap();

        assert_eq!(hits.len(), PALETTE_LIMIT);
        assert_eq!(hits[0].as_object().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn an_unreadable_catalog_is_an_error_and_not_an_empty_result() {
        let (service, db) = delivery_test_service().await;
        db.fixture_backend()
            .execute("DROP TABLE packages", &[])
            .await
            .unwrap();
        db.register_registry("open", &[], false).await.unwrap();

        for as_json in [true, false] {
            assert!(matches!(
                search(
                    &service,
                    &HeaderMap::new(),
                    Some("curl"),
                    None,
                    None,
                    as_json
                )
                .await,
                Rendered::ServiceUnavailable
            ));
        }
    }

    #[test]
    fn closeness_prefers_whole_names_and_sees_past_the_organization() {
        assert_eq!(closeness("cdn", &["acme/cdn"]), Some(Closeness::Exact));
        assert_eq!(closeness("acme", &["acme/cdn"]), Some(Closeness::Prefix));
        assert_eq!(closeness("dn", &["acme/cdn"]), Some(Closeness::Contains));
        assert_eq!(closeness("zzz", &["acme/cdn", ""]), None);
    }

    #[test]
    fn the_page_escapes_the_query_and_groups_results() {
        let hits = [Hit {
            label: "curl".into(),
            about: "Package in demo".into(),
            href: "/demo/-/packages/curl".into(),
            kind: Kind::Package,
            closeness: Closeness::Exact,
        }];
        let session = SessionIndicator::default();
        let html = page("<b>", None, None, true, &hits, Instant::now(), &session);
        assert!(!html.contains("<b>"));
        assert!(html.contains("<h2>Packages</h2>"));
        assert!(!html.contains("<h2>Registries</h2>"));

        let empty = page("zz", None, None, true, &[], Instant::now(), &session);
        assert!(empty.contains("Nothing matches"));
        assert!(empty.contains("href=\"/login\""));
    }

    #[tokio::test]
    async fn release_scoped_search_reads_immutable_release_catalog_and_pins_links() {
        use aos_hub_db::db::{ReleaseArtifactSnapshot, ReleaseRow};
        use sha2::{Digest as _, Sha256};

        let (service, db) = delivery_test_service().await;
        let reg = db.register_registry("demo-main", &[], false).await.unwrap();
        let commit = "1".repeat(40);
        let tag_oid = "2".repeat(40);
        let release_pkg: aos_registry_format::manifest::PackageToml = toml::from_str(
            "[package]\nname = \"pinned-tool\"\ndescription = \"From release 2026.9.0\"\n\
             license = \"MIT\"\nmaintainer = \"aos\"\n",
        )
        .unwrap();
        let live_only_pkg: aos_registry_format::manifest::PackageToml = toml::from_str(
            "[package]\nname = \"live-only-tool\"\ndescription = \"Only in mutable packages table\"\n\
             license = \"MIT\"\nmaintainer = \"aos\"\n",
        )
        .unwrap();
        db.retain_release_browse_catalog(reg, &commit, &[release_pkg], Some("2026.9.0"))
            .await
            .unwrap();
        let manifest_digest = hex::encode(Sha256::digest(b"[]"));
        db.apply_snapshot(
            reg,
            &IndexSnapshot {
                commit: commit.clone(),
                name: "Demo".into(),
                packages: vec![live_only_pkg],
                releases: vec![ReleaseRow {
                    semver: "2026.9.0".into(),
                    tag_oid: tag_oid.clone(),
                    commit_oid: commit.clone(),
                    signer: Some("signer".into()),
                    tagged_at: Some(1_700_000_000),
                    pack_present: true,
                }],
                release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                    release_tag: "2026.9.0".into(),
                    source_commit: commit,
                    verified_tag_oid: tag_oid,
                    manifest_digest,
                    artifacts: Vec::new(),
                    container_release: None,
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let Rendered::PrivateJson(body) = search(
            &service,
            &HeaderMap::new(),
            Some("tool"),
            Some("2026.9.0"),
            Some("demo-main"),
            true,
        )
        .await
        else {
            panic!("expected private JSON");
        };
        assert!(
            body.contains("/demo-main/-/packages/pinned-tool?release=2026.9.0"),
            "release-scoped search must return pinned release catalog hit: {body}"
        );
        assert!(
            !body.contains("live-only-tool"),
            "release-scoped search must not read mutable packages table: {body}"
        );
    }
}
