//! Authenticated native release reference browsing and indexed search.
//!
//! A completed signed release catalog supplies every document coordinate.
//! Detail reads reverify the immutable directory and render the shared
//! [`reference_ui`](super::reference_ui) components directly from the checked
//! [`aos_module_docs::runtime::ModuleReference`] declarations; generated search
//! projections never replace signed artifact bytes.
//!
//! - [`index`] — release-wide documentation search & directory (`/-/docs`).
//! - [`reference`] — two-pane package reference workspace (`/-/docs/<pkg>/<ver>/<platform>`).

use aos_hub_db::db::{IndexStatus, NativeDocumentationLocator};
use aos_hub_model::clock::Instant;
use aos_module_docs::Visibility;
use axum::http::HeaderMap;

use super::browse::{BrowseQuery, Rendered, browse_rate_limited, load_visible, session_indicator};
use super::browse_pages::query_string;
use super::console_render::urlencode;
use super::release_browse::{ReleaseContext, unavailable_page};
use crate::service::RpcService;

mod compare;
mod index;
mod reference;

pub(crate) use compare::{compare_route_path, package_compare};
use index::native_index_page;
use reference::render_package_reference_page;

/// Entries listed per page of `/-/docs`.
const ENTRIES_PER_PAGE: usize = 100;

/// Options rendered per page on `/-/docs/<pkg>/<ver>/<platform>` so large
/// package references stay comfortably under the Worker 1 MiB HTML budget.
const OPTIONS_PER_PAGE: usize = 50;

/// Maximum ability operations rendered inline inside `section=all` on
/// `/-/docs/<pkg>/<ver>/<platform>` before linking to `?section=abilities`.
const SECTION_ALL_ABILITIES_PREVIEW_CAP: usize = 25;

/// Maximum participating packages rendered inline inside `section=all` on
/// `/-/docs/<pkg>/<ver>/<platform>` before linking to `?section=packages`.
const SECTION_ALL_PACKAGES_PREVIEW_CAP: usize = 50;

/// Maximum summary excerpt length shown on `/-/docs` index rows.
const INDEX_SUMMARY_MAX_CHARS: usize = 180;

/// Maximum number of example options shown in the Overview Nix skeleton.
const NIX_SKELETON_MAX_OPTIONS: usize = 6;

/// Maximum distinct inherited owners listed individually in the Owner filter.
const MAX_OWNER_FILTER_CHOICES: usize = 16;

/// Supported entry kinds on `/-/docs`.
const ENTRY_KINDS: [&str; 3] = ["package", "option", "operation"];

/// Active section view on `/-/docs/<pkg>/<ver>/<platform>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DocSection {
    All,
    Overview,
    Abilities,
    Options,
    Packages,
}

impl DocSection {
    fn from_query(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("overview") => Self::Overview,
            Some("abilities") => Self::Abilities,
            Some("options") => Self::Options,
            Some("packages") => Self::Packages,
            _ => Self::All,
        }
    }

    fn query_token(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Overview => Some("overview"),
            Self::Abilities => Some("abilities"),
            Self::Options => Some("options"),
            Self::Packages => Some("packages"),
        }
    }

    fn includes_overview(self) -> bool {
        matches!(self, Self::All | Self::Overview)
    }

    fn includes_abilities(self) -> bool {
        matches!(self, Self::All | Self::Abilities)
    }

    fn includes_options(self) -> bool {
        matches!(self, Self::All | Self::Options)
    }

    fn includes_packages(self) -> bool {
        matches!(self, Self::All | Self::Packages)
    }
}

/// Active ownership scope on `/-/docs/<pkg>/<ver>/<platform>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReferenceScope {
    /// Package-owned options and package-participating abilities only (default).
    Own,
    /// Package plus non-`@` dependency options and transitive dependency abilities.
    Deps,
    /// All visible options and abilities, including `@base` environment declarations.
    All,
}

impl ReferenceScope {
    fn from_query(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("deps") => Self::Deps,
            Some("all") => Self::All,
            _ => Self::Own,
        }
    }

    fn query_token(self) -> Option<&'static str> {
        match self {
            Self::Own => None,
            Self::Deps => Some("deps"),
            Self::All => Some("all"),
        }
    }

    fn includes_option(
        self,
        option: &aos_module_docs::runtime::NativeOption,
        package: &str,
    ) -> bool {
        match self {
            Self::Own => option.owner == package,
            Self::Deps => !option.owner.starts_with('@'),
            Self::All => true,
        }
    }

    fn includes_transitive_abilities(self) -> bool {
        !matches!(self, Self::Own)
    }
}

/// Active option visibility filter on `/-/docs/<pkg>/<ver>/<platform>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VisibilityFilter {
    All,
    Public,
    Internal,
}

impl VisibilityFilter {
    fn from_query(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("public") => Self::Public,
            Some("internal") => Self::Internal,
            _ => Self::All,
        }
    }

    fn query_token(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Public => Some("public"),
            Self::Internal => Some("internal"),
        }
    }

    fn matches(self, visibility: Visibility) -> bool {
        match self {
            Self::All => visibility != Visibility::Hidden,
            Self::Public => visibility == Visibility::Public,
            Self::Internal => visibility == Visibility::Internal,
        }
    }
}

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

/// Resolves `GET /{slug}/-/docs/{pkg}` to the package's matching version and
/// platform documentation coordinate in the selected release.
///
/// Used by the Release Picker on `/-/docs/<pkg>/<ver>/<plat>` so switching to a
/// release where `{pkg}` changed version redirects cleanly instead of 404ing on
/// the previous version path. Falls back to an available platform (preferring
/// `x86_64-linux`) when the requested `?platform=` is absent in the target
/// release, and returns `404` only when `{pkg}` has no native documentation in
/// that release.
pub(crate) async fn package_redirect(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let Some((registry, _status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let requested_release = query
        .release
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let context = match ReleaseContext::load(&svc.db, registry.id, requested_release, false).await {
        Ok(context) => context,
        Err(error) => return error,
    };
    let Some(release) = context.selected() else {
        return Rendered::NotFound;
    };
    let catalog = match svc.db.release_browse_packages(registry.id, release).await {
        Ok(Some(catalog)) => catalog,
        Ok(None) => return Rendered::NotFound,
        Err(_) => return Rendered::ServiceUnavailable,
    };
    let Some(pkg_entry) = catalog.iter().find(|entry| entry.package.name == package) else {
        return Rendered::NotFound;
    };

    let requested_platform = query
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    // Select the newest version in this release that publishes native
    // documentation on at least one platform.
    let mut documented_versions: Vec<_> = pkg_entry
        .versions
        .iter()
        .filter(|version| {
            version
                .platforms
                .values()
                .any(|entry| entry.module_documentation.is_some())
        })
        .collect();
    documented_versions.sort_by(|left, right| {
        crate::filter::version_key(Some(&right.version))
            .cmp(&crate::filter::version_key(Some(&left.version)))
            .then_with(|| right.version.cmp(&left.version))
    });

    let mut chosen = None;
    for version in documented_versions {
        let mut platforms: Vec<&str> = version
            .platforms
            .iter()
            .filter(|(_, entry)| entry.module_documentation.is_some())
            .map(|(plat, _)| plat.as_str())
            .collect();
        platforms.sort_unstable();
        let target_platform = requested_platform
            .filter(|plat| platforms.contains(plat))
            .or_else(|| {
                platforms
                    .iter()
                    .copied()
                    .find(|plat| *plat == "x86_64-linux")
            })
            .or_else(|| platforms.first().copied());
        let Some(target_platform) = target_platform else {
            continue;
        };
        match svc
            .db
            .native_documentation_locator(
                registry.id,
                package,
                &version.version,
                target_platform,
                Some(release),
            )
            .await
        {
            Ok(Some(locator)) => {
                chosen = Some(locator);
                break;
            }
            Ok(None) => continue,
            Err(_) => return Rendered::ServiceUnavailable,
        }
    }

    let Some(locator) = chosen else {
        return Rendered::NotFound;
    };

    let section = DocSection::from_query(query.section.as_deref()).query_token();
    let scope = ReferenceScope::from_query(query.scope.as_deref()).query_token();
    let visibility = VisibilityFilter::from_query(query.visibility.as_deref()).query_token();
    let extensible = query.extensible.filter(|v| *v).map(|_| "true");
    let writable = query.writable.filter(|v| *v).map(|_| "true");
    let owner = query
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let prefix = query
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());

    Rendered::TemporaryRedirect(format!(
        "{}?{}",
        reference_path(slug, &locator.package, &locator.version, &locator.platform),
        query_string(&[
            ("release", Some(locator.release.as_str())),
            ("digest", Some(locator.artifact.document_sha256.as_str())),
            ("section", section),
            ("scope", scope),
            ("q", query.query()),
            ("visibility", visibility),
            ("owner", owner),
            ("prefix", prefix),
            ("extensible", extensible),
            ("writable", writable),
        ]),
    ))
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
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let requested_release = query
        .release
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let preloaded_context = match requested_release {
        Some(raw) => match ReleaseContext::load(&svc.db, registry.id, Some(raw), false).await {
            Ok(context) => Some(context),
            Err(error) => return error,
        },
        None => None,
    };
    let resolved_release = preloaded_context
        .as_ref()
        .and_then(ReleaseContext::selected);
    if requested_release.is_some() && resolved_release.is_none() {
        return Rendered::NotFound;
    }
    let locator = match svc
        .db
        .native_documentation_locator(registry.id, package, version, platform, resolved_release)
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
        preloaded_context,
        package,
        version,
        platform,
        query,
        headers,
        status.as_ref(),
        started,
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
    preloaded_context: Option<ReleaseContext>,
    package: &str,
    version: &str,
    platform: &str,
    query: &BrowseQuery,
    headers: &HeaderMap,
    status: Option<&IndexStatus>,
    started: Instant,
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
        let section = DocSection::from_query(query.section.as_deref()).query_token();
        let scope = ReferenceScope::from_query(query.scope.as_deref()).query_token();
        let visibility = VisibilityFilter::from_query(query.visibility.as_deref()).query_token();
        let page_str = query.page.filter(|p| *p > 1).map(|p| p.to_string());
        let extensible = query.extensible.filter(|v| *v).map(|_| "true");
        let writable = query.writable.filter(|v| *v).map(|_| "true");
        let owner = query
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let prefix = query
            .prefix
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        return Ok(Rendered::TemporaryRedirect(format!(
            "{}?{}",
            reference_path(slug, package, version, platform),
            query_string(&[
                ("release", Some(release.as_str())),
                ("digest", Some(artifact.document_sha256.as_str())),
                ("section", section),
                ("scope", scope),
                ("q", query.query()),
                ("visibility", visibility),
                ("owner", owner),
                ("prefix", prefix),
                ("extensible", extensible),
                ("writable", writable),
                ("page", page_str.as_deref()),
            ]),
        )));
    }

    let cached_fut = svc.fetch_native_documentation_content_cached(
        registry_id,
        package,
        version,
        platform,
        artifact,
    );
    let siblings_fut =
        svc.db
            .native_documentation_platforms_for_package(registry_id, package, version, release);
    let session_fut = session_indicator(svc, headers);
    let (cached, siblings, context, session) = match preloaded_context {
        Some(context) if context.selected() == Some(release.as_str()) => {
            let (cached, siblings, session) =
                futures_util::future::join3(cached_fut, siblings_fut, session_fut).await;
            (cached, siblings, Ok(context), session)
        }
        _ => {
            futures_util::future::join4(
                cached_fut,
                siblings_fut,
                ReleaseContext::load(&svc.db, registry_id, Some(release), false),
                session_fut,
            )
            .await
        }
    };

    let cached = cached.map_err(|_| Rendered::ServiceUnavailable)?;
    let reference = cached.document.reference().ok_or(Rendered::NotFound)?;
    let mut sibling_platforms = siblings.map_err(|_| Rendered::ServiceUnavailable)?;
    if sibling_platforms.is_empty() {
        sibling_platforms.push((platform.to_owned(), artifact.document_sha256.clone()));
    }
    let context = context?;

    Ok(render_package_reference_page(
        slug,
        &context,
        release,
        package,
        version,
        platform,
        &artifact.document_sha256,
        &sibling_platforms,
        reference,
        query,
        status,
        started,
        &session,
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::console_render::SessionIndicator;
    use crate::web::reference_ui::{operation_anchor, option_anchor};
    use aos_hub_db::db::NativeDocumentationIndex;
    use aos_hub_db::db::ReleaseRow;
    use aos_module_docs::SearchDocument;
    use aos_module_docs::runtime::{
        DefinitionSource, ModuleRequirement, OperationField, OperationSources, OsRelease,
        OsRequirement, PackageIdentity,
    };
    use aos_module_docs::runtime::{ModuleReference, NativeOption, OperationReference};
    use aos_module_format::OptionType;
    use std::collections::BTreeMap;

    fn sample_context() -> ReleaseContext {
        let release_row = ReleaseRow {
            semver: "2026.9.0".to_string(),
            commit_oid: "1".repeat(64),
            tag_oid: "2".repeat(64),
            signer: Some("release-key".to_string()),
            tagged_at: Some(1_700_000_000),
            pack_present: true,
        };
        ReleaseContext::select(vec![release_row], None, Some("2026.9.0"), false).unwrap()
    }

    fn assert_strict_csp(html: &str) {
        assert!(!html.contains(" style="), "must emit zero inline style=");
        for chunk in html.split("<script").skip(1) {
            let tag = chunk.split('>').next().unwrap_or("");
            assert!(
                tag.contains("src=\"/_assets/") || tag.contains("type=\"application/json\""),
                "unexpected inline script tag: <script{tag}>"
            );
        }
    }

    fn sample_documents() -> Vec<NativeDocumentationIndex> {
        let entry = |kind: &str, key: &str, title: &str, token: &str| {
            let mut terms = BTreeMap::new();
            terms.insert(token.to_string(), 100);
            SearchDocument {
                key: key.to_string(),
                title: title.to_string(),
                kind: kind.to_string(),
                summary: "Network configuration entry".to_string(),
                terms,
                owner: None,
                path: None,
            }
        };
        let doc = |pkg: &str, platform: &str, count: usize| {
            let mut search = vec![
                entry("package", pkg, pkg, "network"),
                entry("operation", "7:serviceensure", "service.ensure", "network"),
            ];
            search.extend((0..count).map(|i| {
                let path = format!("aos.{pkg}.opt_{i:04}");
                entry("option", &path, &path, "network")
            }));
            NativeDocumentationIndex {
                package: pkg.to_string(),
                version: "1.0.0".to_string(),
                platform: platform.to_string(),
                document_sha256:
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_string(),
                store_path: format!("/var/lib/store/{pkg}-1.0.0"),
                search,
            }
        };
        vec![
            doc("alpha", "x86_64-linux", 600),
            doc("beta", "aarch64-linux", 650),
        ]
    }

    fn sample_module_reference(option_count: usize) -> ModuleReference {
        let mut options = Vec::with_capacity(option_count + 3);
        // Deliberately insert @base options BEFORE package-owned options to verify sorting.
        options.push(NativeOption {
            path: vec!["aos".into(), "base".into(), "hostname".into()],
            owner: "@base".into(),
            description: "System hostname provided by `@base`.".into(),
            option_type: OptionType::String {
                pattern: None,
                max_length: Some(64),
            },
            visibility: Visibility::Public,
            read_only: false,
            extensible: false,
            has_default: true,
        });
        options.push(NativeOption {
            path: vec!["aos".into(), "nginx".into(), "internal_socket".into()],
            owner: "nginx".into(),
            description: "Internal socket path.".into(),
            option_type: OptionType::Path,
            visibility: Visibility::Internal,
            read_only: true,
            extensible: false,
            has_default: false,
        });
        options.push(NativeOption {
            path: vec!["aos".into(), "nginx".into(), "hidden_secret".into()],
            owner: "nginx".into(),
            description: "Must never appear.".into(),
            option_type: OptionType::Bool,
            visibility: Visibility::Hidden,
            read_only: true,
            extensible: false,
            has_default: false,
        });
        for i in 0..option_count {
            options.push(NativeOption {
                path: vec![
                    "aos".into(),
                    "nginx".into(),
                    if i % 2 == 0 { "http" } else { "tls" }.into(),
                    format!("setting_{i:03}"),
                ],
                owner: "nginx".into(),
                description: format!("Configures nginx setting {i:03}."),
                option_type: OptionType::Integer {
                    min: Some(0),
                    max: Some(65535),
                },
                visibility: Visibility::Public,
                read_only: false,
                extensible: i % 3 == 0,
                has_default: true,
            });
        }

        let src = |owner: &str| DefinitionSource {
            file: "/module.nix".into(),
            owner: owner.into(),
            priority: 100,
            provenance: "package".into(),
        };
        let mut abilities = BTreeMap::new();
        abilities.insert(
            "service".into(),
            BTreeMap::from([(
                "ensure".into(),
                OperationReference {
                    input: BTreeMap::from([(
                        "unit".into(),
                        OperationField {
                            description: "Systemd unit name.".into(),
                            option_type: OptionType::String {
                                pattern: None,
                                max_length: None,
                            },
                        },
                    )]),
                    result: BTreeMap::from([(
                        "active".into(),
                        OperationField {
                            description: "Active flag.".into(),
                            option_type: OptionType::Bool,
                        },
                    )]),
                    input_type: OptionType::Submodule {
                        fields: BTreeMap::from([(
                            "unit".into(),
                            OptionType::String {
                                pattern: None,
                                max_length: None,
                            },
                        )]),
                        open: false,
                    },
                    input_defaults: vec![vec!["unit".into()]],
                    result_type: OptionType::Submodule {
                        fields: BTreeMap::from([("active".into(), OptionType::Bool)]),
                        open: false,
                    },
                    handler_available: true,
                    configured_effects: vec!["nginx.service".into()],
                    sources: OperationSources {
                        input: vec![src("@base")],
                        result: vec![src("@base")],
                        handler: vec![src("systemd-backend")],
                        effects: vec![src("nginx")],
                    },
                },
            )]),
        );

        ModuleReference {
            schema: aos_module_docs::runtime::MODULE_DOCUMENTATION_SCHEMA.into(),
            scope: vec!["package".into(), "nginx".into()],
            system: "x86_64-linux".into(),
            packages: vec![
                PackageIdentity {
                    name: "nginx".into(),
                    version: "1.27.0".into(),
                    version_requirement: Some("^1.27.0".into()),
                },
                PackageIdentity {
                    name: "systemd-backend".into(),
                    version: "256.0.0".into(),
                    version_requirement: None,
                },
                PackageIdentity {
                    name: "@base".into(),
                    version: "2026.9.0".into(),
                    version_requirement: None,
                },
            ],
            options,
            abilities,
            module_requirements: vec![ModuleRequirement {
                owner: "nginx".into(),
                package: "systemd-backend".into(),
                package_version: "^256".into(),
            }],
            os_requirements: vec![OsRequirement {
                owner: "nginx".into(),
                os_version: "^2026.9".into(),
            }],
            os_release: Some(OsRelease {
                name: "aos".into(),
                version: "2026.9.0".into(),
            }),
        }
    }

    #[test]
    fn native_index_page_paginates_past_1000_entries_filters_platform_and_deep_links_anchors() {
        let documents = sample_documents();
        let context = sample_context();

        // Page 1 shows options 1..=100 of 1,250 with live kind counts and deep-link #opt- anchors.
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
            html_p1.matches("data-ref-kind=\"option\"").count(),
            ENTRIES_PER_PAGE
        );
        assert!(html_p1.contains("Showing 1–100 of 1250 matching entries (1254 total)."));
        assert!(html_p1.contains("page 1 of 13"));
        assert!(html_p1.contains("opt_0000"));
        assert!(html_p1.contains("opt_0099"));
        assert!(!html_p1.contains("opt_0100"));
        // Segmented Kind tabs display live counts across All / Packages / Options / Operations.
        assert!(html_p1.contains("data-ref-tab-id=\"all\""));
        assert!(html_p1.contains("data-ref-tab-id=\"package\""));
        assert!(html_p1.contains("data-ref-tab-id=\"option\" aria-current=\"location\""));
        assert!(html_p1.contains("data-ref-tab-id=\"operation\""));
        // Exact #opt-... deep link on option entry.
        let opt0_anchor = option_anchor(&["aos".into(), "alpha".into(), "opt_0000".into()]);
        assert!(html_p1.contains(&format!(
            "/acme/main/-/docs/alpha/1.0.0/x86_64-linux?release=2026.9.0&amp;digest=sha256%3Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#{opt0_anchor}"
        )));
        assert!(html_p1.contains(
            "href=\"/acme/main/-/docs?release=2026.9.0&amp;q=network&amp;kind=option&amp;page=2\""
        ));
        assert!(
            html_p1.len() < 150 * 1024,
            "docs page 1 HTML ({} bytes) must stay bounded under 150 KiB",
            html_p1.len()
        );
        assert_strict_csp(&html_p1);

        // Operation filter deep-links to exact #op-... anchor and filters by ?platform=.
        let query_ops = BrowseQuery {
            kind: Some("operation".to_string()),
            platform: Some("aarch64-linux".to_string()),
            ..BrowseQuery::default()
        };
        let Rendered::Html(html_ops) = native_index_page(
            "acme/main",
            &context,
            "2026.9.0",
            &query_ops,
            &documents,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(html_ops.matches("data-ref-kind=\"operation\"").count(), 1);
        let op_anchor = operation_anchor("service", "ensure");
        assert!(html_ops.contains(&format!(
            "/acme/main/-/docs/beta/1.0.0/aarch64-linux?release=2026.9.0&amp;digest=sha256%3Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#{op_anchor}"
        )));
        assert!(!html_ops.contains("/acme/main/-/docs/alpha/"));
        assert!(
            html_ops.contains("<option value=\"aarch64-linux\" selected>aarch64-linux</option>")
        );

        // Page 11 reaches entries 1001..=1100 past the old 1000 cap.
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
            html_p11.matches("data-ref-kind=\"option\"").count(),
            ENTRIES_PER_PAGE
        );
        assert!(html_p11.contains("Showing 1001–1100 of 1250 matching entries (1254 total)."));
        assert!(html_p11.contains("opt_0400"));
        assert!(html_p11.contains("opt_0499"));
        assert!(!html_p11.contains("opt_0399"));
    }

    #[test]
    fn package_reference_renders_two_pane_workspace_platform_switcher_and_zero_raw_json() {
        let context = sample_context();
        let reference = sample_module_reference(6);
        let digest_x86 = format!("sha256:{}", "a".repeat(64));
        let digest_arm = format!("sha256:{}", "b".repeat(64));
        let siblings = vec![
            ("aarch64-linux".to_string(), digest_arm.clone()),
            ("x86_64-linux".to_string(), digest_x86.clone()),
        ];

        let Rendered::Html(html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest_x86,
            &siblings,
            &reference,
            &BrowseQuery::default(),
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };

        // ReleaseContext::bar with release picker.
        assert!(html.contains("class=\"registry-bar\""));
        assert!(html.contains("data-release-picker"));

        // CoordinateHeader with sibling platform switcher, verified digest chip, and quick actions.
        assert!(html.contains("nginx reference"));
        assert!(html.contains("class=\"ref-platform-pills\""));
        assert!(html.contains("aria-current=\"true\">x86_64-linux</a>"));
        assert!(html.contains("aarch64-linux?release=2026.9.0&amp;digest=sha256%3Abbbb"));
        assert!(html.contains("Package page →"));
        assert!(html.contains("Compare release"));
        assert!(
            html.contains("/andyl/aos/-/docs/nginx/compare?to=2026.9.0&amp;platform=x86_64-linux")
        );
        assert!(html.contains("View in Abilities →"));
        assert!(html.contains(
            "/andyl/aos/-/abilities?release=2026.9.0&amp;platform=x86_64-linux&amp;q=nginx"
        ));

        // Copyable install command (rendered once, not duplicated), Nix skeleton, and summary metrics strip.
        assert_eq!(html.matches("aria-label=\"install command\"").count(), 1);
        assert!(html.contains("apm install nginx"));
        assert!(html.contains("aos.nginx.http.setting_000 = /* int [0..65535] */;"));
        assert!(html.contains("class=\"ref-metrics\""));
        assert!(html.contains("<strong>1</strong> ability (1 op)"));
        assert!(html.contains("<strong>1</strong> module dep"));

        // Two-pane workspace: .ref-layout with [data-ref-scope], .ref-rail, .ref-main, OptionPrefixTree.
        assert!(html.contains("class=\"ref-layout\" data-ref-scope"));
        assert!(html.contains("class=\"ref-rail\""));
        assert!(html.contains("data-ref-local-filter"));
        assert!(html.contains("data-ref-toc"));
        assert!(html.contains("data-ref-tree-filter"));
        assert!(html.contains("class=\"ref-main\""));
        assert!(html.contains("data-ref-toggle-all=\"expand\""));

        // Overview OS compatibility & clickable module requirements.
        assert!(html.contains("aos 2026.9.0"));
        assert!(html.contains("^2026.9"));
        assert!(html.contains("^256"));
        assert!(html.contains("/andyl/aos/-/packages/systemd-backend?release=2026.9.0"));

        // Abilities grouped by family using AbilityOperationRow with canonical #op- anchor.
        let op_anchor = operation_anchor("service", "ensure");
        assert!(html.contains(&format!("id=\"{op_anchor}\"")));
        assert!(html.contains(&format!("data-copy-anchor=\"{op_anchor}\"")));

        // Default scope (`scope=own`) shows package-owned options only,
        // hiding @base & hidden options, with exact counts in the scope bar.
        assert!(html.contains("setting_000"));
        assert!(html.contains("internal_socket"));
        assert!(!html.contains("hostname"));
        assert!(!html.contains("hidden_secret"));
        assert!(html.contains("This package<span class=\"ref-count\">(7)</span>"));
        assert!(html.contains("With dependencies<span class=\"ref-count\">(7)</span>"));
        assert!(html.contains("All incl. @base<span class=\"ref-count\">(8)</span>"));

        // Focused ability role badges show nginx's own role (`consumes`) with
        // declarer/handler provenance chips rather than claiming `declares`/`handles`.
        assert!(html.contains(">consumes<"));
        assert!(!html.contains(">declares<"));
        assert!(!html.contains(">handles<"));
        assert!(html.contains("declared by "));
        assert!(html.contains("handled by "));

        // Participating packages table links non-@ packages and keeps @base unlinked.
        assert!(html.contains("this package"));
        assert!(!html.contains("/packages/@base"));

        // Zero raw RuntimeDocument::render_html() leftovers outside the bounded JSON data island.
        assert!(!html.contains("Imported configuration document; not live runtime state."));
        assert!(!html.contains("Full text reference"));
        let island_prefix = "<script id=\"ref-page-data\" type=\"application/json\">";
        let island_start = html
            .find(island_prefix)
            .expect("package reference must emit #ref-page-data island");
        let before_island = &html[..island_start];
        assert!(!before_island.contains("{\"kind\":\"integer\""));

        let json_start = island_start + island_prefix.len();
        let json_end = json_start
            + html[json_start..]
                .find("</script>")
                .expect("closing island tag");
        let island: serde_json::Value =
            serde_json::from_str(&html[json_start..json_end]).expect("valid island JSON");
        assert_eq!(island["pageKind"], "docs");
        assert_eq!(island["package"], "nginx");
        // Default scope=own includes the 7 nginx-owned options (6 public + 1 internal), excluding @base.
        assert_eq!(island["options"].as_array().map(Vec::len), Some(7));
        assert_eq!(island["operations"].as_array().map(Vec::len), Some(1));
        assert!(html.contains("data-ref-composer-slot"));
        assert!(html.contains("/_assets/ref-composer.js?v="));

        assert_strict_csp(&html);

        // Explicit `scope=all` renders package-owned options first, followed by @base.
        let Rendered::Html(all_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest_x86,
            &siblings,
            &reference,
            &BrowseQuery {
                scope: Some("all".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        let nginx_pos = all_html.find("setting_000").unwrap();
        let base_pos = all_html.find("hostname").unwrap();
        assert!(
            nginx_pos < base_pos,
            "package-owned options must render before @base inherited options in scope=all"
        );
        assert_strict_csp(&all_html);
    }

    #[test]
    fn package_reference_filters_options_and_paginates_at_50_under_250_kib() {
        let context = sample_context();
        let reference = sample_module_reference(220);
        let digest = format!("sha256:{}", "c".repeat(64));
        let siblings = vec![("x86_64-linux".to_string(), digest.clone())];

        // Page 1 of 221 package-owned options renders exactly 50 options and stays < 250 KiB.
        let Rendered::Html(p1) = render_package_reference_page(
            "acme/main",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                section: Some("options".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(p1.matches("class=\"ref-option\"").count(), OPTIONS_PER_PAGE);
        assert!(p1.contains("Showing 1–50 of 221 options."));
        assert!(p1.contains("page 1 of 5"));
        assert!(!p1.contains("<section id=\"overview\""));
        assert!(!p1.contains("<section id=\"abilities\""));
        assert!(
            p1.len() < 250 * 1024,
            "paginated package reference page 1 ({} bytes) must stay under 250 KiB",
            p1.len()
        );
        assert_strict_csp(&p1);

        // Page 5 renders the remaining 21 package-owned options.
        let Rendered::Html(p5) = render_package_reference_page(
            "acme/main",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                section: Some("options".into()),
                page: Some(5),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(p5.matches("class=\"ref-option\"").count(), 21);
        assert!(p5.contains("Showing 201–221 of 221 options."));
        assert!(p5.len() < 250 * 1024);

        // Visibility=internal narrows strictly to internal options.
        let Rendered::Html(internal_only) = render_package_reference_page(
            "acme/main",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                section: Some("options".into()),
                visibility: Some("internal".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(internal_only.matches("class=\"ref-option\"").count(), 1);
        assert!(internal_only.contains("internal_socket"));

        // Owner=@base narrows strictly to inherited @base options.
        let Rendered::Html(base_only) = render_package_reference_page(
            "acme/main",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                section: Some("options".into()),
                owner: Some("@base".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(base_only.matches("class=\"ref-option\"").count(), 1);
        assert!(base_only.contains("hostname"));

        // Prefix + extensible + writable filters compose accurately.
        let Rendered::Html(filtered) = render_package_reference_page(
            "acme/main",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                section: Some("options".into()),
                prefix: Some("aos.nginx.http".into()),
                extensible: Some(true),
                writable: Some(true),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        // Even indices in 0..220 divisible by 3 => 0, 6, 12, ..., 216 => 37 options.
        assert_eq!(filtered.matches("class=\"ref-option\"").count(), 37);
        assert!(!filtered.contains("internal_socket"));
    }

    #[test]
    fn left_rail_quick_filter_jumps_out_of_non_filterable_sections_and_stays_local_otherwise() {
        let context = sample_context();
        let reference = sample_module_reference(4);
        let digest = format!("sha256:{}", "d".repeat(64));
        let siblings = vec![("x86_64-linux".to_string(), digest.clone())];

        // On ?section=overview and ?section=packages, the left-rail Quick filter must
        // omit the hidden `section` input and avoid local-filter JS interception so
        // submitting navigates cleanly to `All` with `?q=...`.
        for non_filterable in ["overview", "packages"] {
            let Rendered::Html(html) = render_package_reference_page(
                "acme/main",
                &context,
                "2026.9.0",
                "nginx",
                "1.27.0",
                "x86_64-linux",
                &digest,
                &siblings,
                &reference,
                &BrowseQuery {
                    section: Some(non_filterable.into()),
                    ..BrowseQuery::default()
                },
                None,
                Instant::now(),
                &SessionIndicator::default(),
            ) else {
                panic!("expected HTML for section={non_filterable}");
            };
            let rail_start = html.find("<form class=\"ref-rail-filter\"").unwrap();
            let rail_end = html[rail_start..].find("</form>").unwrap() + rail_start;
            let rail_form = &html[rail_start..rail_end];
            assert!(
                !rail_form.contains("name=\"section\""),
                "rail form on section={non_filterable} must omit hidden section input"
            );
            assert!(
                !rail_form.contains("data-ref-local-form"),
                "rail form on section={non_filterable} must not attach data-ref-local-form"
            );
            assert!(
                !rail_form.contains("data-ref-local-filter"),
                "rail form on section={non_filterable} must not attach data-ref-local-filter"
            );
            assert_strict_csp(&html);
        }

        // On ?section=options and ?section=abilities, the rail preserves `section`
        // and enables local filtering.
        for filterable in ["options", "abilities"] {
            let Rendered::Html(html) = render_package_reference_page(
                "acme/main",
                &context,
                "2026.9.0",
                "nginx",
                "1.27.0",
                "x86_64-linux",
                &digest,
                &siblings,
                &reference,
                &BrowseQuery {
                    section: Some(filterable.into()),
                    ..BrowseQuery::default()
                },
                None,
                Instant::now(),
                &SessionIndicator::default(),
            ) else {
                panic!("expected HTML for section={filterable}");
            };
            let rail_start = html.find("<form class=\"ref-rail-filter\"").unwrap();
            let rail_end = html[rail_start..].find("</form>").unwrap() + rail_start;
            let rail_form = &html[rail_start..rail_end];
            assert!(
                rail_form.contains(&format!(
                    "<input type=\"hidden\" name=\"section\" value=\"{filterable}\">"
                )),
                "rail form on section={filterable} must preserve section"
            );
            assert!(rail_form.contains("data-ref-local-form"));
            assert!(rail_form.contains("data-ref-local-filter"));
            assert_strict_csp(&html);
        }
    }

    #[tokio::test]
    async fn package_reference_resolves_channel_and_commit_release_aliases() {
        use aos_hub_db::db::{
            ChannelSummary, IndexSnapshot, ReleaseArtifactSnapshot, ReleaseSnapshotArtifact,
        };
        use sha2::{Digest as _, Sha256};

        let (svc, db) = crate::service::cache_upload_tests::delivery_test_service().await;
        let registry_id = db
            .register_registry("alias-docs", &[], false)
            .await
            .unwrap();
        let slug = db.registry_by_id(registry_id).await.unwrap().unwrap().slug;

        let commit = "f".repeat(40);
        let tag_oid = "e".repeat(40);
        let store_hash = "1".repeat(32);
        let store_path = format!("/nix/store/{store_hash}-nginx-doc");
        let doc_digest = format!("sha256:{}", "a".repeat(64));

        let mut pkg: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "nginx"
description = "HTTP server"
license = "BSD-2-Clause"
maintainer = "maintainer"
[[versions]]
version = "1.27.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/11111111111111111111111111111111-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        pkg.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
            store_path: store_path.clone(),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 256,
            references: Vec::new(),
            document_sha256: doc_digest.clone(),
            document_size: 64,
        });

        let artifacts = vec![ReleaseSnapshotArtifact {
            package_name: "nginx".into(),
            package_version: "1.27.0".into(),
            platform: "x86_64-linux".into(),
            artifact_kind: "output".into(),
            store_path: store_path.clone(),
            store_hash,
        }];
        let manifest_digest = hex::encode(Sha256::digest(serde_json::to_vec(&artifacts).unwrap()));

        db.retain_release_browse_catalog(registry_id, &commit, &[pkg], Some("2026.9.0"))
            .await
            .unwrap();
        db.retain_native_documentation(
            registry_id,
            &commit,
            &[NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.27.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: doc_digest.clone(),
                store_path,
                search: Vec::new(),
            }],
        )
        .await
        .unwrap();
        db.apply_snapshot(
            registry_id,
            &IndexSnapshot {
                commit: commit.clone(),
                name: "Alias docs".into(),
                releases: vec![ReleaseRow {
                    semver: "2026.9.0".into(),
                    tag_oid: tag_oid.clone(),
                    commit_oid: commit.clone(),
                    signer: Some("release-key".into()),
                    tagged_at: Some(1_700_000_000),
                    pack_present: true,
                }],
                channels: vec![ChannelSummary {
                    name: "stable".into(),
                    frontier: Some("release-2026.9.0".into()),
                    partitions: vec![Some("release-2026.9.0".into()); 256],
                }],
                release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
                    release_tag: "2026.9.0".into(),
                    source_commit: commit.clone(),
                    verified_tag_oid: tag_oid,
                    manifest_digest,
                    artifacts,
                    container_release: None,
                }],
                ..IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let headers = HeaderMap::new();
        let expected_redirect = format!(
            "/{slug}/-/docs/nginx/1.27.0/x86_64-linux?release=2026.9.0&digest={}",
            urlencode(&doc_digest)
        );

        // Channel alias resolves and redirects to canonical semver + digest.
        let Rendered::TemporaryRedirect(by_channel) = package_reference(
            &svc,
            &headers,
            &slug,
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &BrowseQuery {
                release: Some("stable".into()),
                ..BrowseQuery::default()
            },
        )
        .await
        else {
            panic!("expected redirect for channel release alias");
        };
        assert_eq!(by_channel, expected_redirect);

        // Commit OID alias resolves and redirects to canonical semver + digest.
        let Rendered::TemporaryRedirect(by_commit) = package_reference(
            &svc,
            &headers,
            &slug,
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &BrowseQuery {
                release: Some(commit),
                ..BrowseQuery::default()
            },
        )
        .await
        else {
            panic!("expected redirect for commit release alias");
        };
        assert_eq!(by_commit, expected_redirect);

        // Omitted ?release= still resolves across completed releases.
        let Rendered::TemporaryRedirect(unpinned) = package_reference(
            &svc,
            &headers,
            &slug,
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &BrowseQuery::default(),
        )
        .await
        else {
            panic!("expected redirect for unpinned coordinate");
        };
        assert_eq!(unpinned, expected_redirect);

        // Unknown release alias fails closed with 404.
        let missing = package_reference(
            &svc,
            &headers,
            &slug,
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &BrowseQuery {
                release: Some("unknown-channel".into()),
                ..BrowseQuery::default()
            },
        )
        .await;
        assert!(matches!(missing, Rendered::NotFound));
    }

    #[test]
    fn native_index_deduplicates_legacy_base_and_deps_collapses_platforms_and_prioritizes_configurable()
     {
        let context = sample_context();
        let make_row = |kind: &str, key: &str, title: &str, summary: &str| {
            let mut terms = BTreeMap::new();
            for token in aos_module_docs::tokenize(title) {
                terms.insert(token, 100);
            }
            for token in aos_module_docs::tokenize(summary) {
                terms.entry(token).or_insert(20);
            }
            SearchDocument {
                kind: kind.to_string(),
                key: key.to_string(),
                title: title.to_string(),
                summary: summary.to_string(),
                terms,
                owner: None, // Simulate legacy already-indexed DB rows without `owner`.
                path: None,
            }
        };

        let base_rows = || {
            vec![
                make_row(
                    "option",
                    "aos.abilities",
                    "aos.abilities",
                    "Base abilities.",
                ),
                make_row(
                    "option",
                    "aos.activation.graph",
                    "aos.activation.graph",
                    "Activation graph.",
                ),
                make_row("option", "assertions", "assertions", "Assertions list."),
                make_row("option", "warnings", "warnings", "Warnings list."),
            ]
        };

        let platforms = [
            ("aarch64-darwin", "1"),
            ("aarch64-linux", "2"),
            ("x86_64-darwin", "3"),
            ("x86_64-linux", "4"),
        ];

        let mut docs = Vec::new();
        for (plat, hex_char) in platforms {
            let sha = format!("sha256:{}", hex_char.repeat(64));

            // 1. Pure C++ library (`abseil-cpp`): only @base boilerplate in legacy DB row.
            let mut abseil_search = vec![make_row(
                "package",
                "abseil-cpp",
                "abseil-cpp",
                "20240722.0",
            )];
            abseil_search.extend(base_rows());
            docs.push(NativeDocumentationIndex {
                package: "abseil-cpp".into(),
                version: "20240722.0".into(),
                platform: plat.into(),
                document_sha256: sha.clone(),
                store_path: format!("/nix/store/{plat}-abseil"),
                search: abseil_search,
            });

            // 2. Dependency provider (`aos-filesystem-provider`): owns `aos.directories` + `filesystem.directory`.
            let mut fs_search = vec![
                make_row(
                    "package",
                    "aos-filesystem-provider",
                    "aos-filesystem-provider",
                    "1.0.0",
                ),
                make_row(
                    "option",
                    "aos.directories",
                    "aos.directories",
                    "Managed directories.",
                ),
                make_row(
                    "operation",
                    "10:filesystemdirectory",
                    "filesystem.directory",
                    "Ensure directory.",
                ),
            ];
            fs_search.extend(base_rows());
            docs.push(NativeDocumentationIndex {
                package: "aos-filesystem-provider".into(),
                version: "1.0.0".into(),
                platform: plat.into(),
                document_sha256: sha.clone(),
                store_path: format!("/nix/store/{plat}-fs"),
                search: fs_search,
            });

            // 3. Downstream package (`nginx`): depends on `aos-filesystem-provider`, owns `aos.nginx.configuration.enable`.
            let mut nginx_search = vec![
                make_row("package", "nginx", "nginx", "1.27.0"),
                make_row(
                    "package",
                    "aos-filesystem-provider",
                    "aos-filesystem-provider",
                    "1.0.0",
                ),
                make_row(
                    "option",
                    "aos.nginx.configuration.enable",
                    "aos.nginx.configuration.enable",
                    "Enable nginx.",
                ),
                make_row(
                    "option",
                    "aos.directories",
                    "aos.directories",
                    "Managed directories.",
                ),
                make_row(
                    "operation",
                    "10:filesystemdirectory",
                    "filesystem.directory",
                    "Ensure directory.",
                ),
            ];
            nginx_search.extend(base_rows());
            docs.push(NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.27.0".into(),
                platform: plat.into(),
                document_sha256: sha,
                store_path: format!("/nix/store/{plat}-nginx"),
                search: nginx_search,
            });
        }

        // Default unfiltered view: configurable packages lead, `abseil-cpp` hidden behind `show=all`,
        // `@base` options appear once under `@base` (not 12x), and platforms collapse to 1 row per entry.
        let Rendered::Html(default_html) = native_index_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            &BrowseQuery::default(),
            &docs,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(default_html.matches("data-ref-kind=\"package\"").count(), 2);
        assert!(!default_html.contains("data-ref-kind=\"package\"><div class=\"ref-doc-entry-head\"><a class=\"ref-doc-entry-title\" href=\"/andyl/aos/-/docs/abseil-cpp"));
        assert!(default_html.contains("Configurable<span class=\"ref-count\">(2)</span>"));
        assert!(default_html.contains("All packages<span class=\"ref-count\">(3)</span>"));
        assert!(default_html.contains("1 option · 0 abilities"));
        assert!(default_html.contains("1 option · 1 ability"));
        // 2 package-owned options (`aos.directories`, `aos.nginx.configuration.enable`) + 4 deduplicated `@base` options = 6 total (not 56!).
        assert_eq!(default_html.matches("data-ref-kind=\"option\"").count(), 6);
        assert_eq!(
            default_html
                .matches("<span class=\"ref-path-prefix\">aos.</span><strong class=\"ref-path-leaf\">directories</strong>")
                .count(),
            1
        );
        assert_eq!(
            default_html
                .matches("<span class=\"ref-path-prefix\">aos.</span><strong class=\"ref-path-leaf\">abilities</strong>")
                .count(),
            1
        );
        assert_strict_csp(&default_html);

        // Searching `nginx`: collapses 4 platforms into 1 package row + 1 option row with all 4 platform pills.
        let Rendered::Html(nginx_html) = native_index_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            &BrowseQuery {
                q: Some("nginx".into()),
                ..BrowseQuery::default()
            },
            &docs,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(nginx_html.matches("data-ref-kind=\"package\"").count(), 1);
        assert_eq!(nginx_html.matches("data-ref-kind=\"option\"").count(), 1);
        assert!(nginx_html.contains("aarch64-darwin"));
        assert!(nginx_html.contains("aarch64-linux"));
        assert!(nginx_html.contains("x86_64-darwin"));
        assert!(nginx_html.contains("x86_64-linux"));
        assert!(!nginx_html.contains(">directories<"));
        assert!(!nginx_html.contains(">abilities<"));

        // Searching `abilities`: returns ONE deduplicated `@base` row linking with `scope=all&owner=%40base`.
        let Rendered::Html(base_html) = native_index_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            &BrowseQuery {
                q: Some("abilities".into()),
                ..BrowseQuery::default()
            },
            &docs,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(base_html.matches("data-ref-kind=\"option\"").count(), 1);
        assert!(base_html.contains("@base"));
        assert!(base_html.contains("scope=all&amp;owner=%40base#"));

        // Searching `abseil` still finds the pure library package immediately (1 collapsed row).
        let Rendered::Html(abseil_html) = native_index_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            &BrowseQuery {
                q: Some("abseil".into()),
                ..BrowseQuery::default()
            },
            &docs,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(abseil_html.matches("data-ref-kind=\"package\"").count(), 1);
        assert_eq!(abseil_html.matches("data-ref-kind=\"option\"").count(), 0);
        assert!(abseil_html.contains("library · 0 options"));

        // `?show=all` lists all 3 packages including `abseil-cpp`.
        let Rendered::Html(all_pkgs_html) = native_index_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            &BrowseQuery {
                kind: Some("package".into()),
                show: Some("all".into()),
                ..BrowseQuery::default()
            },
            &docs,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(
            all_pkgs_html.matches("data-ref-kind=\"package\"").count(),
            3
        );
    }

    #[test]
    fn package_reference_scopes_options_and_transitive_abilities_and_honors_explicit_owner() {
        let context = sample_context();
        let src = |owner: &str| DefinitionSource {
            file: "/module.nix".into(),
            owner: owner.into(),
            priority: 100,
            provenance: "package".into(),
        };
        let mut reference = sample_module_reference(2);
        // Add a dependency-owned option and a non-participating transitive ability.
        reference.options.push(NativeOption {
            path: vec!["aos".into(), "directories".into()],
            owner: "aos-filesystem-provider".into(),
            description: "Directories option owned by dependency.".into(),
            option_type: OptionType::Bool,
            visibility: Visibility::Public,
            read_only: false,
            extensible: false,
            has_default: true,
        });
        reference.abilities.insert(
            "device".into(),
            BTreeMap::from([(
                "present".into(),
                OperationReference {
                    input: BTreeMap::new(),
                    result: BTreeMap::new(),
                    input_type: OptionType::Submodule {
                        fields: BTreeMap::new(),
                        open: false,
                    },
                    input_defaults: Vec::new(),
                    result_type: OptionType::Submodule {
                        fields: BTreeMap::new(),
                        open: false,
                    },
                    handler_available: true,
                    configured_effects: Vec::new(),
                    sources: OperationSources {
                        input: vec![src("device-provider")],
                        result: vec![src("device-provider")],
                        handler: vec![src("device-provider")],
                        effects: Vec::new(),
                    },
                },
            )]),
        );

        let digest = format!("sha256:{}", "e".repeat(64));
        let siblings = vec![("x86_64-linux".to_string(), digest.clone())];

        // 1. Default (`scope=own`): shows 3 nginx options, hides `aos.directories` & `@base`,
        // hides transitive `device.present`, and shows opt-in toggle (+1).
        let Rendered::Html(own_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery::default(),
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(own_html.matches("class=\"ref-option\"").count(), 3);
        assert!(!own_html.contains("aos.directories"));
        assert!(!own_html.contains("hostname"));
        assert_eq!(own_html.matches("data-ref-kind=\"operation\"").count(), 1);
        assert!(!own_html.contains("device.present"));
        assert!(own_html.contains("Include transitive dependency abilities (+1)"));
        assert!(own_html.contains("This package<span class=\"ref-count\">(3)</span>"));
        assert!(own_html.contains("With dependencies<span class=\"ref-count\">(4)</span>"));
        assert!(own_html.contains("All incl. @base<span class=\"ref-count\">(5)</span>"));

        // 2. `scope=deps`: includes `aos.directories` and transitive `device.present` (`transitive` badge),
        // still excludes `@base` hostname.
        let Rendered::Html(deps_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                scope: Some("deps".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(deps_html.matches("class=\"ref-option\"").count(), 4);
        assert!(deps_html.contains("directories"));
        assert!(!deps_html.contains("hostname"));
        assert_eq!(deps_html.matches("data-ref-kind=\"operation\"").count(), 2);
        assert!(deps_html.contains("data-ref-path=\"device.present\""));
        assert!(deps_html.contains(">transitive<"));

        // 3. Explicit `?owner=aos-filesystem-provider` auto-widens scope without hiding dependency options.
        let Rendered::Html(dep_owner_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                owner: Some("aos-filesystem-provider".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(dep_owner_html.matches("class=\"ref-option\"").count(), 1);
        assert!(dep_owner_html.contains("directories"));

        // 4. Pure library with 0 package-owned options and 0 participating abilities shows clear
        // empty states with 1-click buttons to view inherited options & transitive abilities.
        let lib_ref = ModuleReference {
            schema: aos_module_docs::runtime::MODULE_DOCUMENTATION_SCHEMA.into(),
            scope: vec!["package".into(), "abseil-cpp".into()],
            system: "x86_64-linux".into(),
            packages: vec![PackageIdentity {
                name: "abseil-cpp".into(),
                version: "20240722.0".into(),
                version_requirement: None,
            }],
            options: vec![NativeOption {
                path: vec!["aos".into(), "abilities".into()],
                owner: "@base".into(),
                description: "Base abilities.".into(),
                option_type: OptionType::Bool,
                visibility: Visibility::Public,
                read_only: false,
                extensible: false,
                has_default: false,
            }],
            abilities: reference.abilities.clone(),
            module_requirements: Vec::new(),
            os_requirements: Vec::new(),
            os_release: None,
        };
        let Rendered::Html(lib_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "abseil-cpp",
            "20240722.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &lib_ref,
            &BrowseQuery::default(),
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert_eq!(lib_html.matches("class=\"ref-option\"").count(), 0);
        assert!(lib_html.contains("abseil-cpp declares no package-owned configuration options."));
        assert!(lib_html.contains("View inherited &amp; @base options (1)"));
        assert!(lib_html.contains("scope=all#options"));
        assert!(lib_html.contains(
            "abseil-cpp does not directly declare, handle, or consume any ability operations."
        ));
        assert!(lib_html.contains("Include transitive dependency abilities (+2)"));
        assert_strict_csp(&lib_html);
    }

    #[tokio::test]
    async fn package_redirect_resolves_version_change_and_platform_fallback_across_releases() {
        use aos_hub_db::db::{IndexSnapshot, ReleaseArtifactSnapshot, ReleaseSnapshotArtifact};
        use sha2::{Digest as _, Sha256};

        let (svc, db) = crate::service::cache_upload_tests::delivery_test_service().await;
        let registry_id = db
            .register_registry("redirect-docs", &[], false)
            .await
            .unwrap();
        let slug = db.registry_by_id(registry_id).await.unwrap().unwrap().slug;

        let commit_v1 = "1".repeat(40);
        let tag_v1 = "2".repeat(40);
        let commit_v2 = "3".repeat(40);
        let tag_v2 = "4".repeat(40);
        let commit_v3 = "5".repeat(40);
        let tag_v3 = "6".repeat(40);

        let h1 = "a".repeat(32);
        let p1 = format!("/nix/store/{h1}-nginx-126");
        let d1 = format!("sha256:{}", "a".repeat(64));

        let h2 = "b".repeat(32);
        let p2 = format!("/nix/store/{h2}-nginx-127");
        let d2 = format!("sha256:{}", "b".repeat(64));

        let mut pkg_v1: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "nginx"
description = "HTTP server"
license = "MIT"
maintainer = "aos"
[[versions]]
version = "1.26.0"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nginx"
nar_hash = "sha256:aa"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        pkg_v1.versions[0]
            .platforms
            .get_mut("x86_64-linux")
            .unwrap()
            .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
            store_path: p1.clone(),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 256,
            references: Vec::new(),
            document_sha256: d1.clone(),
            document_size: 64,
        });

        // Release 2 updates nginx to 1.27.0 and only ships aarch64-linux (tests platform fallback).
        let mut pkg_v2: aos_registry_format::manifest::PackageToml = toml::from_str(
            r#"
[package]
name = "nginx"
description = "HTTP server"
license = "MIT"
maintainer = "aos"
[[versions]]
version = "1.27.0"
[versions.platforms.aarch64-linux]
store_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-nginx"
nar_hash = "sha256:bb"
nar_size = 10
closure_size = 10
source_drv = ""
source_nar_hash = ""
"#,
        )
        .unwrap();
        pkg_v2.versions[0]
            .platforms
            .get_mut("aarch64-linux")
            .unwrap()
            .module_documentation = Some(aos_registry_format::manifest::NativeArtifactMeta {
            store_path: p2.clone(),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 256,
            references: Vec::new(),
            document_sha256: d2.clone(),
            document_size: 64,
        });

        let a1 = vec![ReleaseSnapshotArtifact {
            package_name: "nginx".into(),
            package_version: "1.26.0".into(),
            platform: "x86_64-linux".into(),
            artifact_kind: "output".into(),
            store_path: p1.clone(),
            store_hash: h1,
        }];
        let m1 = hex::encode(Sha256::digest(serde_json::to_vec(&a1).unwrap()));
        let a2 = vec![ReleaseSnapshotArtifact {
            package_name: "nginx".into(),
            package_version: "1.27.0".into(),
            platform: "aarch64-linux".into(),
            artifact_kind: "output".into(),
            store_path: p2.clone(),
            store_hash: h2,
        }];
        let m2 = hex::encode(Sha256::digest(serde_json::to_vec(&a2).unwrap()));
        let a3: Vec<ReleaseSnapshotArtifact> = Vec::new();
        let m3 = hex::encode(Sha256::digest(serde_json::to_vec(&a3).unwrap()));

        db.retain_release_browse_catalog(registry_id, &commit_v1, &[pkg_v1], Some("2026.8.0"))
            .await
            .unwrap();
        db.retain_native_documentation(
            registry_id,
            &commit_v1,
            &[NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.26.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256: d1.clone(),
                store_path: p1,
                search: Vec::new(),
            }],
        )
        .await
        .unwrap();
        db.retain_release_browse_catalog(registry_id, &commit_v2, &[pkg_v2], Some("2026.9.0"))
            .await
            .unwrap();
        db.retain_native_documentation(
            registry_id,
            &commit_v2,
            &[NativeDocumentationIndex {
                package: "nginx".into(),
                version: "1.27.0".into(),
                platform: "aarch64-linux".into(),
                document_sha256: d2.clone(),
                store_path: p2,
                search: Vec::new(),
            }],
        )
        .await
        .unwrap();
        db.retain_release_browse_catalog(registry_id, &commit_v3, &[], Some("2026.10.0"))
            .await
            .unwrap();
        db.retain_native_documentation(registry_id, &commit_v3, &[])
            .await
            .unwrap();

        db.apply_snapshot(
            registry_id,
            &IndexSnapshot {
                commit: commit_v3.clone(),
                name: "Redirect docs".into(),
                releases: vec![
                    ReleaseRow {
                        semver: "2026.8.0".into(),
                        tag_oid: tag_v1.clone(),
                        commit_oid: commit_v1.clone(),
                        signer: Some("key".into()),
                        tagged_at: Some(1),
                        pack_present: true,
                    },
                    ReleaseRow {
                        semver: "2026.9.0".into(),
                        tag_oid: tag_v2.clone(),
                        commit_oid: commit_v2.clone(),
                        signer: Some("key".into()),
                        tagged_at: Some(2),
                        pack_present: true,
                    },
                    ReleaseRow {
                        semver: "2026.10.0".into(),
                        tag_oid: tag_v3.clone(),
                        commit_oid: commit_v3.clone(),
                        signer: Some("key".into()),
                        tagged_at: Some(3),
                        pack_present: true,
                    },
                ],
                release_artifact_snapshots: vec![
                    ReleaseArtifactSnapshot {
                        release_tag: "2026.8.0".into(),
                        source_commit: commit_v1,
                        verified_tag_oid: tag_v1,
                        manifest_digest: m1,
                        artifacts: a1,
                        container_release: None,
                    },
                    ReleaseArtifactSnapshot {
                        release_tag: "2026.9.0".into(),
                        source_commit: commit_v2,
                        verified_tag_oid: tag_v2,
                        manifest_digest: m2,
                        artifacts: a2,
                        container_release: None,
                    },
                    ReleaseArtifactSnapshot {
                        release_tag: "2026.10.0".into(),
                        source_commit: commit_v3,
                        verified_tag_oid: tag_v3,
                        manifest_digest: m3,
                        artifacts: a3,
                        container_release: None,
                    },
                ],
                ..IndexSnapshot::default()
            },
        )
        .await
        .unwrap();

        let headers = HeaderMap::new();
        // Switching to 2026.9.0 while carrying platform=x86_64-linux resolves to
        // version 1.27.0 and falls back to aarch64-linux while keeping section/scope.
        let Rendered::TemporaryRedirect(target) = package_redirect(
            &svc,
            &headers,
            &slug,
            "nginx",
            &BrowseQuery {
                release: Some("2026.9.0".into()),
                platform: Some("x86_64-linux".into()),
                section: Some("options".into()),
                scope: Some("deps".into()),
                ..BrowseQuery::default()
            },
        )
        .await
        else {
            panic!("expected redirect");
        };
        assert_eq!(
            target,
            format!(
                "/{slug}/-/docs/nginx/1.27.0/aarch64-linux?release=2026.9.0&digest={}&section=options&scope=deps",
                urlencode(&d2)
            )
        );

        // Switching to a release where nginx was removed returns 404.
        let absent = package_redirect(
            &svc,
            &headers,
            &slug,
            "nginx",
            &BrowseQuery {
                release: Some("2026.10.0".into()),
                platform: Some("x86_64-linux".into()),
                ..BrowseQuery::default()
            },
        )
        .await;
        assert!(matches!(absent, Rendered::NotFound));
    }

    #[test]
    fn section_all_preview_caps_abilities_and_packages_and_prefix_tree_tracks_active_filters() {
        let context = sample_context();
        let src = |owner: &str| DefinitionSource {
            file: "/module.nix".into(),
            owner: owner.into(),
            priority: 100,
            provenance: "package".into(),
        };
        let mut reference = sample_module_reference(10);
        // Add 35 participating operations and 70 participating packages.
        let mut ops = BTreeMap::new();
        for idx in 0..35 {
            ops.insert(
                format!("op_{idx:02}"),
                OperationReference {
                    input: BTreeMap::new(),
                    result: BTreeMap::new(),
                    input_type: OptionType::Submodule {
                        fields: BTreeMap::new(),
                        open: false,
                    },
                    input_defaults: Vec::new(),
                    result_type: OptionType::Submodule {
                        fields: BTreeMap::new(),
                        open: false,
                    },
                    handler_available: true,
                    configured_effects: vec!["main".into()],
                    sources: OperationSources {
                        input: vec![src("@base")],
                        result: vec![src("@base")],
                        handler: vec![src("systemd-backend")],
                        effects: vec![src("nginx")],
                    },
                },
            );
        }
        reference.abilities.insert("service".into(), ops);
        for idx in 0..70 {
            reference.packages.push(PackageIdentity {
                name: format!("dep-{idx:02}"),
                version: "1.0.0".into(),
                version_requirement: None,
            });
        }
        let digest = format!("sha256:{}", "9".repeat(64));
        let siblings = vec![("x86_64-linux".to_string(), digest.clone())];

        let Rendered::Html(all_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery::default(),
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        // Release Picker submits to release-resolving `/-/docs/nginx` carrying platform.
        assert!(all_html.contains("action=\"/andyl/aos/-/docs/nginx\""));
        assert!(
            all_html.contains("<input type=\"hidden\" name=\"platform\" value=\"x86_64-linux\">")
        );
        // Abilities and packages are preview-capped in section=all with View all CTAs.
        assert_eq!(
            all_html.matches("data-ref-kind=\"operation\"").count(),
            SECTION_ALL_ABILITIES_PREVIEW_CAP
        );
        assert!(all_html.contains("Showing 25 of 35 operations — View all in Abilities section →"));
        assert!(all_html.contains("Showing 50 of 73 participating packages — View all →"));
        assert!(all_html.len() < 1024 * 1024);

        // OptionPrefixTree counts match active filters (`visibility=internal` -> total 1).
        let Rendered::Html(filtered_html) = render_package_reference_page(
            "andyl/aos",
            &context,
            "2026.9.0",
            "nginx",
            "1.27.0",
            "x86_64-linux",
            &digest,
            &siblings,
            &reference,
            &BrowseQuery {
                visibility: Some("internal".into()),
                ..BrowseQuery::default()
            },
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };
        assert!(filtered_html.contains(
            "<span class=\"ref-tree-shell-title\">Namespaces</span><span class=\"ref-count\">(1)</span>"
        ));
    }

    #[test]
    fn native_index_deep_links_include_target_page_and_exact_dotted_segment_anchors() {
        let context = sample_context();
        let sha = format!("sha256:{}", "7".repeat(64));
        let mut search = vec![SearchDocument {
            kind: "package".into(),
            key: "nginx".into(),
            title: "nginx".into(),
            summary: "1.27.0".into(),
            terms: BTreeMap::from([("nginx".into(), 100)]),
            owner: Some("nginx".into()),
            path: None,
        }];
        for idx in 0..65 {
            let key = format!("aos.nginx.opt_{idx:03}");
            search.push(SearchDocument {
                kind: "option".into(),
                key: key.clone(),
                title: key,
                summary: "Option".into(),
                terms: BTreeMap::from([("nginx".into(), 100)]),
                owner: Some("nginx".into()),
                path: None,
            });
        }
        // Add a dotted-segment option that sorts last (page 2).
        let dotted_segments = vec![
            "aos".to_string(),
            "nginx".to_string(),
            "z_vhosts".to_string(),
            "example.com".to_string(),
            "port".to_string(),
        ];
        search.push(SearchDocument {
            kind: "option".into(),
            key: dotted_segments.join("."),
            title: dotted_segments.join("."),
            summary: "Vhost port".into(),
            terms: BTreeMap::from([("vhost".into(), 100), ("nginx".into(), 100)]),
            owner: Some("nginx".into()),
            path: Some(dotted_segments.clone()),
        });
        let docs = vec![NativeDocumentationIndex {
            package: "nginx".into(),
            version: "1.27.0".into(),
            platform: "x86_64-linux".into(),
            document_sha256: sha.clone(),
            store_path: "/nix/store/x-nginx".into(),
            search,
        }];

        let Rendered::Html(html) = native_index_page(
            "acme/main",
            &context,
            "2026.9.0",
            &BrowseQuery {
                kind: Some("option".into()),
                ..BrowseQuery::default()
            },
            &docs,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        ) else {
            panic!("expected HTML");
        };

        // Option #0 is on page 1 (no &page=), option #60 is on page 2 (&page=2).
        let p1_anchor = option_anchor(&["aos".into(), "nginx".into(), "opt_000".into()]);
        let p2_anchor = option_anchor(&["aos".into(), "nginx".into(), "opt_060".into()]);
        let dotted_anchor = option_anchor(&dotted_segments);
        assert!(html.contains(&format!("digest={}#{p1_anchor}", urlencode(&sha))));
        assert!(html.contains(&format!(
            "digest={}&amp;page=2#{p2_anchor}",
            urlencode(&sha)
        )));
        assert!(html.contains(&format!(
            "digest={}&amp;page=2#{dotted_anchor}",
            urlencode(&sha)
        )));
    }
}
