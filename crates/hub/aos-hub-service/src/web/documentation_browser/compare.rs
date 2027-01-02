//! Package-level contract surface comparison (`/{slug}/-/docs/{pkg}/compare`).
//!
//! Compares two verified [`RuntimeDocument`] package references using
//! [`RuntimeDocument::compare`] (`NativeComparison`) and
//! [`aos_module_docs::runtime::compatibility::check_compatibility`]
//! (`CompatibilityReport`), presenting structured option `TypeSignature` diffs,
//! ability & handler diffs, OS/module requirement diffs, deep links to
//! `#opt-doc:…` / `#op-doc:…` in both releases, and the exact
//! `aos ability check-compat` CLI parity command.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::db::{IndexStatus, NativeDocumentationLocator};
use aos_hub_model::clock::Instant;
use aos_module_docs::Visibility;
use aos_module_docs::runtime::compatibility::{
    CompatibilityReport, ReleaseOwner, check_compatibility,
};
use aos_module_docs::runtime::{
    ModuleReference, NativeComparison, NativeOption, OperationReference, RuntimeDocument,
};
use axum::http::HeaderMap;
use maud::{Html, html};

use super::reference::option_sort_key;
use super::{OPTIONS_PER_PAGE, ReferenceScope};

use crate::service::RpcService;
use crate::web::browse::{
    BrowseQuery, Rendered, browse_rate_limited, load_visible, session_indicator,
};
use crate::web::browse_pages::{
    command, crumb, document, query_string, registry_crumbs, state_line,
};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::reference_ui::{
    CoordinateHeader, QuickAction, ReferenceContext, TypeSignature, operation_anchor, option_anchor,
};
use crate::web::release_browse::ReleaseContext;

/// Loaded and verified pair of package references ready for diff rendering.
pub(crate) struct ComparedPair {
    pub(crate) from_release: String,
    pub(crate) to_release: String,
    pub(crate) from_version: String,
    pub(crate) to_version: String,
    pub(crate) from_digest: String,
    pub(crate) to_digest: String,
    pub(crate) platform: String,
    pub(crate) from_doc: RuntimeDocument,
    pub(crate) to_doc: RuntimeDocument,
    pub(crate) comparison: NativeComparison,
    pub(crate) compatibility: Option<CompatibilityReport>,
}

/// Handles `GET /{slug}/-/docs/{pkg}/compare?from=<A>&to=<B>&platform=<P>`.
pub(crate) async fn package_compare(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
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

    let from_raw = query
        .from
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let to_raw = query
        .to
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_platform = query
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let (Some(from_raw), Some(to_raw)) = (from_raw, to_raw) else {
        return Rendered::Html(render_selector_page(
            slug,
            package,
            &context,
            from_raw,
            to_raw,
            requested_platform,
            None,
            status.as_ref(),
            started,
            &session,
        ));
    };

    let resolved_platform: Option<String> = match requested_platform {
        Some(plat) => Some(plat.to_owned()),
        None => {
            let (from_plats, to_plats) = futures_util::future::join(
                available_platforms_for_side(svc, registry.id, &context, package, from_raw),
                available_platforms_for_side(svc, registry.id, &context, package, to_raw),
            )
            .await;
            let (Ok(from_plats), Ok(to_plats)) = (from_plats, to_plats) else {
                return Rendered::ServiceUnavailable;
            };
            if from_plats.is_empty() || to_plats.is_empty() {
                return Rendered::Html(render_selector_page(
                    slug,
                    package,
                    &context,
                    Some(from_raw),
                    Some(to_raw),
                    None,
                    Some("Signed native documentation was not found for both selected endpoints."),
                    status.as_ref(),
                    started,
                    &session,
                ));
            }
            let Some(shared) = select_shared_platform(&from_plats, &to_plats) else {
                return Rendered::Html(render_selector_page(
                    slug,
                    package,
                    &context,
                    Some(from_raw),
                    Some(to_raw),
                    None,
                    Some("Both compared references must share the same target platform."),
                    status.as_ref(),
                    started,
                    &session,
                ));
            };
            Some(shared)
        }
    };

    let (from_locator, to_locator) = futures_util::future::join(
        resolve_side(
            svc,
            registry.id,
            &context,
            package,
            from_raw,
            resolved_platform.as_deref(),
        ),
        resolve_side(
            svc,
            registry.id,
            &context,
            package,
            to_raw,
            resolved_platform.as_deref(),
        ),
    )
    .await;

    let (from_locator, to_locator) = match (from_locator, to_locator) {
        (Ok(Some(from_loc)), Ok(Some(to_loc))) => (from_loc, to_loc),
        (Err(_), _) | (_, Err(_)) => return Rendered::ServiceUnavailable,
        _ => {
            return Rendered::Html(render_selector_page(
                slug,
                package,
                &context,
                Some(from_raw),
                Some(to_raw),
                requested_platform,
                Some("Signed native documentation was not found for both selected endpoints."),
                status.as_ref(),
                started,
                &session,
            ));
        }
    };

    if from_locator.platform != to_locator.platform {
        return Rendered::Html(render_selector_page(
            slug,
            package,
            &context,
            Some(from_raw),
            Some(to_raw),
            requested_platform,
            Some("Both compared references must share the same target platform."),
            status.as_ref(),
            started,
            &session,
        ));
    }

    let (from_cached, to_cached) = futures_util::future::join(
        svc.fetch_native_documentation_content_cached(
            registry.id,
            &from_locator.package,
            &from_locator.version,
            &from_locator.platform,
            &from_locator.artifact,
        ),
        svc.fetch_native_documentation_content_cached(
            registry.id,
            &to_locator.package,
            &to_locator.version,
            &to_locator.platform,
            &to_locator.artifact,
        ),
    )
    .await;

    let (Ok(from_cached), Ok(to_cached)) = (from_cached, to_cached) else {
        return Rendered::ServiceUnavailable;
    };

    let Ok(comparison) = from_cached.document.compare(&to_cached.document) else {
        return Rendered::Html(render_selector_page(
            slug,
            package,
            &context,
            Some(from_raw),
            Some(to_raw),
            Some(&from_locator.platform),
            Some("The selected references could not be compared structurally."),
            status.as_ref(),
            started,
            &session,
        ));
    };

    let compatibility = check_compatibility(
        &from_cached.document,
        &to_cached.document,
        &ReleaseOwner::Package(package.to_owned()),
        &[],
    )
    .ok();

    let pair = ComparedPair {
        from_release: from_locator.release,
        to_release: to_locator.release,
        from_version: from_locator.version,
        to_version: to_locator.version,
        from_digest: from_locator.artifact.document_sha256,
        to_digest: to_locator.artifact.document_sha256,
        platform: from_locator.platform,
        from_doc: from_cached.document.clone(),
        to_doc: to_cached.document.clone(),
        comparison,
        compatibility,
    };

    Rendered::Html(render_compare_page(
        slug,
        package,
        &context,
        &pair,
        status.as_ref(),
        started,
        &session,
    ))
}

/// Picks a shared target platform present on both endpoints, preferring
/// `x86_64-linux` when available on both sides and falling back to the first
/// shared platform lexically.
fn select_shared_platform(
    from_platforms: &BTreeSet<String>,
    to_platforms: &BTreeSet<String>,
) -> Option<String> {
    if from_platforms.contains("x86_64-linux") && to_platforms.contains("x86_64-linux") {
        return Some("x86_64-linux".to_owned());
    }
    from_platforms.intersection(to_platforms).next().cloned()
}

/// Collects verified documented target platforms available for one compare
/// endpoint (`from` or `to`) without falling back across releases when
/// `selector` resolves to a specific release or channel.
async fn available_platforms_for_side(
    svc: &RpcService,
    registry_id: i64,
    context: &ReleaseContext,
    package: &str,
    selector: &str,
) -> anyhow::Result<BTreeSet<String>> {
    if let Some(release) = context.resolve(selector) {
        let docs = svc
            .native_documentation_at_release_cached(registry_id, release)
            .await?;
        let Some(newest_version) = docs
            .iter()
            .filter(|doc| doc.package == package)
            .map(|doc| doc.version.as_str())
            .max_by(|left, right| {
                crate::filter::version_key(Some(left)).cmp(&crate::filter::version_key(Some(right)))
            })
        else {
            return Ok(BTreeSet::new());
        };
        return Ok(docs
            .iter()
            .filter(|doc| doc.package == package && doc.version == newest_version)
            .map(|doc| doc.platform.clone())
            .collect());
    }

    let mut platforms = BTreeSet::new();
    for row in context.releases() {
        let docs = svc
            .native_documentation_at_release_cached(registry_id, &row.semver)
            .await?;
        for doc in docs.iter() {
            if doc.package == package && doc.version == selector {
                platforms.insert(doc.platform.clone());
            }
        }
    }
    Ok(platforms)
}

/// Resolves one compare endpoint (`from` or `to`) as either a release/channel
/// alias or a direct package version.
///
/// When `selector` resolves to an existing release or channel alias, lookup
/// stays strictly pinned to that release and returns `Ok(None)` if the package
/// or platform lacks verified documentation there.
async fn resolve_side(
    svc: &RpcService,
    registry_id: i64,
    context: &ReleaseContext,
    package: &str,
    selector: &str,
    platform: Option<&str>,
) -> anyhow::Result<Option<NativeDocumentationLocator>> {
    let plat = platform.unwrap_or("");
    if let Some(release) = context.resolve(selector) {
        let Some(catalog) = svc.db.release_browse_packages(registry_id, release).await? else {
            return Ok(None);
        };
        let Some(pkg) = catalog.iter().find(|entry| entry.package.name == package) else {
            return Ok(None);
        };
        let Some(version) = pkg.versions.iter().max_by(|left, right| {
            crate::filter::version_key(Some(&left.version))
                .cmp(&crate::filter::version_key(Some(&right.version)))
        }) else {
            return Ok(None);
        };
        return svc
            .db
            .native_documentation_locator(
                registry_id,
                package,
                &version.version,
                plat,
                Some(release),
            )
            .await;
    }
    svc.db
        .native_documentation_locator(registry_id, package, selector, plat, None)
        .await
}

/// Renders the zero-JS release/version selector when an endpoint is omitted or missing.
#[allow(clippy::too_many_arguments)]
fn render_selector_page(
    slug: &str,
    package: &str,
    context: &ReleaseContext,
    from: Option<&str>,
    to: Option<&str>,
    platform: Option<&str>,
    notice: Option<&str>,
    status: Option<&IndexStatus>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let path = compare_route_path(slug, package);
    let title = format!("Compare {package} contract");
    let mut kept: Vec<(&str, &str)> = Vec::new();
    if let Some(f) = from {
        kept.push(("from", f));
    }
    if let Some(t) = to {
        kept.push(("to", t));
    }
    if let Some(p) = platform {
        kept.push(("platform", p));
    }
    let body = html! {
        (context.bar(slug, "docs", &path, &kept))
        header.ref-coord-header {
            div.ref-coord-top {
                div.ref-coord-title {
                    h1 { (title) }
                    p.ref-coord-subtitle.dim {
                        "Select two releases or package versions to diff declared options, abilities, and requirements."
                    }
                }
            }
        }
        @if let Some(message) = notice {
            (ui::note(Tone::Warn, "Comparison unavailable", html! { p { (message) } }))
        }
        (render_compare_form(&path, context, from, to, platform))
    };
    let docs_href = match context.selected() {
        Some(release) => format!("/{slug}/-/docs?release={}", urlencode(release)),
        None => format!("/{slug}/-/docs"),
    };
    document(
        &title,
        &registry_crumbs(
            slug,
            &[(docs_href, "Docs".into()), crumb(package), crumb("Compare")],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

/// Renders the full package-level contract surface comparison page.
pub(crate) fn render_compare_page(
    slug: &str,
    package: &str,
    context: &ReleaseContext,
    pair: &ComparedPair,
    status: Option<&IndexStatus>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let path = compare_route_path(slug, package);
    let title = format!(
        "{package} contract diff ({} → {})",
        pair.from_release, pair.to_release
    );

    let from_ctx = ReferenceContext::new(slug)
        .with_release(Some(&pair.from_release))
        .with_coordinate(package, &pair.from_version, &pair.platform)
        .with_digest(Some(&pair.from_digest));
    let to_ctx = ReferenceContext::new(slug)
        .with_release(Some(&pair.to_release))
        .with_coordinate(package, &pair.to_version, &pair.platform)
        .with_digest(Some(&pair.to_digest));

    let swap_href = format!(
        "{path}?{}",
        query_string(&[
            ("from", Some(pair.to_release.as_str())),
            ("to", Some(pair.from_release.as_str())),
            ("platform", Some(pair.platform.as_str())),
        ])
    );
    let to_ref_href = to_ctx.docs_href(
        package,
        &pair.to_version,
        &pair.platform,
        Some(&pair.to_digest),
        None,
    );
    let actions = [
        QuickAction {
            label: "Open target reference →",
            href: &to_ref_href,
            primary: true,
        },
        QuickAction {
            label: "Swap direction",
            href: &swap_href,
            primary: false,
        },
    ];
    let subtitle = format!(
        "Declared surface diff · {} ({}) → {} ({}) · {}",
        pair.from_release, pair.from_version, pair.to_release, pair.to_version, pair.platform
    );
    let header = CoordinateHeader {
        title: &format!("{package} contract diff"),
        subtitle: Some(&subtitle),
        release: Some(&pair.to_release),
        version: Some(&pair.to_version),
        platform: Some(&pair.platform),
        platforms: &[],
        digest: Some(&pair.to_digest),
        actions: &actions,
    };

    let from_ref = pair.from_doc.reference();
    let to_ref = pair.to_doc.reference();
    let cmp = &pair.comparison;

    let opt_total = cmp.options.added.len() + cmp.options.removed.len() + cmp.options.changed.len();
    let op_total =
        cmp.operations.added.len() + cmp.operations.removed.len() + cmp.operations.changed.len();
    let req_total = cmp.os_requirements.added.len()
        + cmp.os_requirements.removed.len()
        + cmp.os_requirements.changed.len()
        + cmp.module_requirements.added.len()
        + cmp.module_requirements.removed.len()
        + cmp.module_requirements.changed.len();

    let compat_cmd = format!(
        "aos ability check-compat options-{}.json options-{}.json --owner {package}",
        pair.from_version, pair.to_version
    );

    let picker_kept = [
        ("from", pair.from_release.as_str()),
        ("to", pair.to_release.as_str()),
        ("platform", pair.platform.as_str()),
    ];

    let body = html! {
        (context.bar(slug, "docs", &path, &picker_kept))
        (header.render())
        (render_compare_form(
            &path,
            context,
            Some(&pair.from_release),
            Some(&pair.to_release),
            Some(&pair.platform),
        ))

        nav.ref-metrics aria-label="Contract diff summary" {
            a.ref-metric href="#diff-options" {
                strong { (opt_total) }
                " option " @if opt_total == 1 { "change" } @else { "changes" }
            }
            a.ref-metric href="#diff-abilities" {
                strong { (op_total) }
                " ability " @if op_total == 1 { "change" } @else { "changes" }
            }
            a.ref-metric href="#diff-requirements" {
                strong { (req_total) }
                " requirement " @if req_total == 1 { "change" } @else { "changes" }
            }
            @if !cmp.semantic_changed {
                span.ref-badge.ref-badge-good { "No semantic contract changes" }
            }
        }

        (render_compatibility_section(pair.compatibility.as_ref(), &compat_cmd))

        @if let (Some(before), Some(after)) = (from_ref, to_ref) {
            (render_option_diffs(package, cmp, before, after, &from_ctx, &to_ctx))
            (render_operation_diffs(cmp, before, after, &from_ctx, &to_ctx))
            (render_requirement_diffs(cmp, before, after, &to_ctx))
        }
    };

    let docs_href = format!("/{slug}/-/docs?release={}", urlencode(&pair.to_release));
    document(
        &title,
        &registry_crumbs(
            slug,
            &[
                (docs_href, "Docs".into()),
                (to_ref_href, package.to_owned()),
                crumb("Compare"),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

fn render_compare_form(
    path: &str,
    context: &ReleaseContext,
    from: Option<&str>,
    to: Option<&str>,
    platform: Option<&str>,
) -> Html {
    let releases = context.releases();
    let default_to = to.or_else(|| releases.first().map(|r| r.semver.as_str()));
    let default_from = from.or_else(|| releases.get(1).map(|r| r.semver.as_str()));
    html! {
        div.ref-facet-bar {
            form.ref-facet-form method="get" action=(path) {
                div.ref-facet-controls {
                    label.ref-facet-select {
                        span.ref-facet-label { "From" }
                        @if releases.is_empty() {
                            input.ref-search-input type="text" name="from" value=(default_from.unwrap_or("")) placeholder="release or version" required;
                        } @else {
                            select name="from" required {
                                @for row in releases {
                                    option value=(row.semver) selected[default_from == Some(row.semver.as_str())] {
                                        (row.semver)
                                    }
                                }
                            }
                        }
                    }
                    label.ref-facet-select {
                        span.ref-facet-label { "To" }
                        @if releases.is_empty() {
                            input.ref-search-input type="text" name="to" value=(default_to.unwrap_or("")) placeholder="release or version" required;
                        } @else {
                            select name="to" required {
                                @for row in releases {
                                    option value=(row.semver) selected[default_to == Some(row.semver.as_str())] {
                                        (row.semver)
                                    }
                                }
                            }
                        }
                    }
                    label.ref-facet-select {
                        span.ref-facet-label { "Platform" }
                        input.ref-search-input type="text" name="platform" value=(platform.unwrap_or("")) placeholder="x86_64-linux";
                    }
                    button.button type="submit" { "Compare" }
                }
            }
        }
    }
}

fn render_compatibility_section(report: Option<&CompatibilityReport>, cli_cmd: &str) -> Html {
    html! {
        section #diff-compat .ref-doc-section {
            h2 { "Structural compatibility check" }
            @if let Some(report) = report {
                div.ref-compat-facts {
                    @if report.compatible && report.changes.is_empty() {
                        (ui::badge(Tone::Good, "Structurally compatible"))
                    } @else if report.compatibility_boundary {
                        (ui::badge(Tone::Warn, "Compatibility boundary"))
                        span.dim { "Target version falls outside the previous compatibility range." }
                    } @else {
                        (ui::badge(Tone::Bad, "Breaking / review required"))
                    }
                    span.dim {
                        "Declared surface check only — passing does not establish behavioral compatibility or inspect live host state."
                    }
                }
                @if !report.changes.is_empty() {
                    div.table-scroll role="region" aria-label="Compatibility diagnostics" tabindex="0" {
                        table.ref-io-table {
                            caption.sr-only { "Compatibility diagnostics" }
                            thead {
                                tr {
                                    th scope="col" { "Path" }
                                    th scope="col" { "Diagnostic" }
                                }
                            }
                            tbody {
                                @for item in &report.changes {
                                    tr {
                                        td { code { (item.path.join(".")) } }
                                        td { (item.reason) }
                                    }
                                }
                            }
                        }
                    }
                }
            } @else {
                p.dim {
                    "Automated SemVer compatibility verdict is available for non-decreasing SemVer package upgrades; raw structural diff is shown below."
                }
            }
            h3.ref-doc-subhead { "CLI parity" }
            (command("aos ability check-compat command", cli_cmd))
        }
    }
}

/// Builds an option deep link into `ctx`'s package reference with the exact
/// ownership `scope` and 1-based `page` required so `#opt-doc:…` always targets
/// a rendered row even when the option is past page 1 or inherited.
fn option_deep_link(
    ctx: &ReferenceContext<'_>,
    reference: &ModuleReference,
    package: &str,
    target_path: &[String],
) -> Option<String> {
    let base_pkg = ctx.package?;
    let base_ver = ctx.version?;
    let base_plat = ctx.platform?;
    let option = reference
        .options
        .iter()
        .find(|opt| opt.visibility != Visibility::Hidden && opt.path == target_path);

    let scope = match option {
        Some(opt) if opt.owner == package => ReferenceScope::Own,
        Some(opt) if !opt.owner.starts_with('@') => ReferenceScope::Deps,
        Some(_) => ReferenceScope::All,
        None => ReferenceScope::Own,
    };

    let page = if option.is_some() {
        let mut scoped: Vec<&NativeOption> = reference
            .options
            .iter()
            .filter(|opt| {
                opt.visibility != Visibility::Hidden && scope.includes_option(opt, package)
            })
            .collect();
        scoped.sort_by(|left, right| {
            option_sort_key(left, package).cmp(&option_sort_key(right, package))
        });
        scoped
            .iter()
            .position(|opt| opt.path == target_path)
            .map(|idx| idx / OPTIONS_PER_PAGE + 1)
            .filter(|p| *p > 1)
    } else {
        None
    };

    let page_str = page.map(|p| p.to_string());
    let base = format!(
        "/{}/-/docs/{}/{}/{}",
        ctx.slug,
        urlencode(base_pkg),
        urlencode(base_ver),
        urlencode(base_plat),
    );
    let query = query_string(&[
        ("release", ctx.release.filter(|v| !v.is_empty())),
        ("digest", ctx.digest.filter(|v| !v.is_empty())),
        ("scope", scope.query_token()),
        ("page", page_str.as_deref()),
    ]);
    let anchor = option_anchor(target_path);
    if query.is_empty() {
        Some(format!("{base}#{anchor}"))
    } else {
        Some(format!("{base}?{query}#{anchor}"))
    }
}

fn render_option_diffs(
    package: &str,
    cmp: &NativeComparison,
    before: &ModuleReference,
    after: &ModuleReference,
    from_ctx: &ReferenceContext<'_>,
    to_ctx: &ReferenceContext<'_>,
) -> Html {
    let before_map: BTreeMap<&[String], &NativeOption> = before
        .options
        .iter()
        .map(|opt| (opt.path.as_slice(), opt))
        .collect();
    let after_map: BTreeMap<&[String], &NativeOption> = after
        .options
        .iter()
        .map(|opt| (opt.path.as_slice(), opt))
        .collect();

    let is_empty = cmp.options.added.is_empty()
        && cmp.options.removed.is_empty()
        && cmp.options.changed.is_empty();

    html! {
        section #diff-options .ref-doc-section {
            h2 {
                "Option contract diffs "
                span.ref-count {
                    "(+" (cmp.options.added.len())
                    " / -" (cmp.options.removed.len())
                    " / ~" (cmp.options.changed.len()) ")"
                }
            }
            @if is_empty {
                p.dim { "No option type or authorship policy changes." }
            } @else {
                div.table-scroll role="region" aria-label="Option contract changes" tabindex="0" {
                    table.ref-io-table.ref-diff-table {
                        caption.sr-only { "Option contract changes" }
                        thead {
                            tr {
                                th scope="col" { "Kind" }
                                th scope="col" { "Option path" }
                                th scope="col" { "Before (" (cmp.from_version) ")" }
                                th scope="col" { "After (" (cmp.to_version) ")" }
                                th scope="col" { "Deep links" }
                            }
                        }
                        tbody {
                            @for path in &cmp.options.removed {
                                @let from_href = option_deep_link(from_ctx, before, package, path);
                                tr.ref-diff-removed {
                                    td { span.ref-badge.ref-diff-badge-removed { "removed" } }
                                    td { code { (path.join(".")) } }
                                    td {
                                        @if let Some(opt) = before_map.get(path.as_slice()) {
                                            (TypeSignature(&opt.option_type).render())
                                            (option_policy_notes(opt))
                                        }
                                    }
                                    td { span.dim { "—" } }
                                    td {
                                        @if let Some(href) = from_href {
                                            a href=(href) { "Before #" }
                                        }
                                    }
                                }
                            }
                            @for path in &cmp.options.changed {
                                @let from_href = option_deep_link(from_ctx, before, package, path);
                                @let to_href = option_deep_link(to_ctx, after, package, path);
                                tr.ref-diff-changed {
                                    td { span.ref-badge.ref-diff-badge-changed { "changed" } }
                                    td { code { (path.join(".")) } }
                                    td {
                                        @if let Some(opt) = before_map.get(path.as_slice()) {
                                            (TypeSignature(&opt.option_type).render())
                                            (option_policy_notes(opt))
                                        }
                                    }
                                    td {
                                        @if let Some(opt) = after_map.get(path.as_slice()) {
                                            (TypeSignature(&opt.option_type).render())
                                            (option_policy_notes(opt))
                                        }
                                    }
                                    td {
                                        @if let Some(href) = from_href {
                                            a href=(href) { "Before" }
                                        }
                                        " · "
                                        @if let Some(href) = to_href {
                                            a href=(href) { "After" }
                                        }
                                    }
                                }
                            }
                            @for path in &cmp.options.added {
                                @let to_href = option_deep_link(to_ctx, after, package, path);
                                tr.ref-diff-added {
                                    td { span.ref-badge.ref-diff-badge-added { "added" } }
                                    td { code { (path.join(".")) } }
                                    td { span.dim { "—" } }
                                    td {
                                        @if let Some(opt) = after_map.get(path.as_slice()) {
                                            (TypeSignature(&opt.option_type).render())
                                            (option_policy_notes(opt))
                                        }
                                    }
                                    td {
                                        @if let Some(href) = to_href {
                                            a href=(href) { "After #" }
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
}

fn option_policy_notes(opt: &NativeOption) -> Html {
    html! {
        @if opt.read_only || opt.extensible || opt.has_default {
            " "
            span.ref-badges {
                @if opt.read_only { span.ref-badge.ref-badge-readonly { "read-only" } }
                @if opt.extensible { span.ref-badge.ref-badge-extensible { "extensible" } }
                @if opt.has_default { span.ref-badge.ref-badge-default { "default" } }
            }
        }
    }
}

fn render_operation_diffs(
    cmp: &NativeComparison,
    before: &ModuleReference,
    after: &ModuleReference,
    from_ctx: &ReferenceContext<'_>,
    to_ctx: &ReferenceContext<'_>,
) -> Html {
    let is_empty = cmp.operations.added.is_empty()
        && cmp.operations.removed.is_empty()
        && cmp.operations.changed.is_empty();

    fn lookup<'a>(doc: &'a ModuleReference, key: &[String]) -> Option<&'a OperationReference> {
        let ab = key.first()?;
        let op = key.get(1)?;
        doc.abilities.get(ab)?.get(op)
    }

    let render_op_cell = |op: Option<&OperationReference>| -> Html {
        let Some(op) = op else {
            return html! { span.dim { "—" } };
        };
        let handlers: BTreeSet<&str> = op
            .sources
            .handler
            .iter()
            .map(|s| s.owner.as_str())
            .collect();
        html! {
            div.ref-diff-op-cell {
                div {
                    span.ref-meta-label { "In: " }
                    (TypeSignature(&op.input_type).render())
                }
                div {
                    span.ref-meta-label { "Out: " }
                    (TypeSignature(&op.result_type).render())
                }
                div.ref-badges {
                    @if op.handler_available {
                        span.ref-badge.ref-badge-good { "selected" }
                    } @else {
                        span.ref-badge.ref-badge-readonly { "unselected" }
                    }
                    @for h in handlers {
                        span.ref-badge { (h) }
                    }
                    span.ref-badge { (op.configured_effects.len()) " inst" }
                }
            }
        }
    };

    html! {
        section #diff-abilities .ref-doc-section {
            h2 {
                "Ability & handler diffs "
                span.ref-count {
                    "(+" (cmp.operations.added.len())
                    " / -" (cmp.operations.removed.len())
                    " / ~" (cmp.operations.changed.len()) ")"
                }
            }
            @if is_empty {
                p.dim { "No ability operation contract or handler selection changes." }
            } @else {
                div.table-scroll role="region" aria-label="Ability operation changes" tabindex="0" {
                    table.ref-io-table.ref-diff-table {
                        caption.sr-only { "Ability operation changes" }
                        thead {
                            tr {
                                th scope="col" { "Kind" }
                                th scope="col" { "Operation" }
                                th scope="col" { "Before (" (cmp.from_version) ")" }
                                th scope="col" { "After (" (cmp.to_version) ")" }
                                th scope="col" { "Deep links" }
                            }
                        }
                        tbody {
                            @for (kind, cls, badge_cls, list) in [
                                ("removed", "ref-diff-removed", "ref-badge ref-diff-badge-removed", &cmp.operations.removed),
                                ("changed", "ref-diff-changed", "ref-badge ref-diff-badge-changed", &cmp.operations.changed),
                                ("added", "ref-diff-added", "ref-badge ref-diff-badge-added", &cmp.operations.added),
                            ] {
                                @for key in list {
                                    @let ab = key.first().map(String::as_str).unwrap_or("");
                                    @let name = key.get(1).map(String::as_str).unwrap_or("");
                                    @let anchor = operation_anchor(ab, name);
                                    @let from_href = (kind != "added")
                                        .then(|| from_ctx.current_docs_href(Some(&anchor)))
                                        .flatten();
                                    @let to_href = (kind != "removed")
                                        .then(|| to_ctx.current_docs_href(Some(&anchor)))
                                        .flatten();
                                    tr class=(cls) {
                                        td { span class=(badge_cls) { (kind) } }
                                        td { code { (ab) "." (name) } }
                                        td { (render_op_cell(lookup(before, key))) }
                                        td { (render_op_cell(lookup(after, key))) }
                                        td {
                                            @if let Some(href) = from_href {
                                                a href=(href) { "Before" }
                                                @if to_href.is_some() { " · " }
                                            }
                                            @if let Some(href) = to_href {
                                                a href=(href) { "After" }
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
    }
}

fn render_requirement_diffs(
    cmp: &NativeComparison,
    before: &ModuleReference,
    after: &ModuleReference,
    ctx: &ReferenceContext<'_>,
) -> Html {
    let os_before: BTreeMap<&str, &str> = before
        .os_requirements
        .iter()
        .map(|r| (r.owner.as_str(), r.os_version.as_str()))
        .collect();
    let os_after: BTreeMap<&str, &str> = after
        .os_requirements
        .iter()
        .map(|r| (r.owner.as_str(), r.os_version.as_str()))
        .collect();
    let mod_before: BTreeMap<(&str, &str), &str> = before
        .module_requirements
        .iter()
        .map(|r| {
            (
                (r.owner.as_str(), r.package.as_str()),
                r.package_version.as_str(),
            )
        })
        .collect();
    let mod_after: BTreeMap<(&str, &str), &str> = after
        .module_requirements
        .iter()
        .map(|r| {
            (
                (r.owner.as_str(), r.package.as_str()),
                r.package_version.as_str(),
            )
        })
        .collect();

    let os_empty = cmp.os_requirements.added.is_empty()
        && cmp.os_requirements.removed.is_empty()
        && cmp.os_requirements.changed.is_empty();
    let mod_empty = cmp.module_requirements.added.is_empty()
        && cmp.module_requirements.removed.is_empty()
        && cmp.module_requirements.changed.is_empty();

    html! {
        section #diff-requirements .ref-doc-section {
            h2 { "OS & module requirement diffs" }
            @if os_empty && mod_empty {
                p.dim { "No OS or module dependency requirement changes." }
            } @else {
                @if !os_empty {
                    h3.ref-doc-subhead { "osRequirements" }
                    div.table-scroll role="region" aria-label="OS requirement changes" tabindex="0" {
                        table.ref-io-table {
                            caption.sr-only { "OS requirement changes" }
                            thead {
                                tr {
                                    th scope="col" { "Kind" }
                                    th scope="col" { "Owner" }
                                    th scope="col" { "Before" }
                                    th scope="col" { "After" }
                                }
                            }
                            tbody {
                                @for (kind, badge_cls, list) in [
                                    ("removed", "ref-badge ref-diff-badge-removed", &cmp.os_requirements.removed),
                                    ("changed", "ref-badge ref-diff-badge-changed", &cmp.os_requirements.changed),
                                    ("added", "ref-badge ref-diff-badge-added", &cmp.os_requirements.added),
                                ] {
                                    @for key in list {
                                        @let owner = key.first().map(String::as_str).unwrap_or("");
                                        tr {
                                            td { span class=(badge_cls) { (kind) } }
                                            td { (ctx.owner_chip(owner)) }
                                            td {
                                                @if let Some(ver) = os_before.get(owner) {
                                                    code { (ver) }
                                                } @else {
                                                    span.dim { "—" }
                                                }
                                            }
                                            td {
                                                @if let Some(ver) = os_after.get(owner) {
                                                    code { (ver) }
                                                } @else {
                                                    span.dim { "—" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                @if !mod_empty {
                    h3.ref-doc-subhead { "moduleRequirements" }
                    div.table-scroll role="region" aria-label="Module requirement changes" tabindex="0" {
                        table.ref-io-table {
                            caption.sr-only { "Module requirement changes" }
                            thead {
                                tr {
                                    th scope="col" { "Kind" }
                                    th scope="col" { "Owner" }
                                    th scope="col" { "Dependency" }
                                    th scope="col" { "Before" }
                                    th scope="col" { "After" }
                                }
                            }
                            tbody {
                                @for (kind, badge_cls, list) in [
                                    ("removed", "ref-badge ref-diff-badge-removed", &cmp.module_requirements.removed),
                                    ("changed", "ref-badge ref-diff-badge-changed", &cmp.module_requirements.changed),
                                    ("added", "ref-badge ref-diff-badge-added", &cmp.module_requirements.added),
                                ] {
                                    @for key in list {
                                        @let owner = key.first().map(String::as_str).unwrap_or("");
                                        @let dep = key.get(1).map(String::as_str).unwrap_or("");
                                        tr {
                                            td { span class=(badge_cls) { (kind) } }
                                            td { (ctx.owner_chip(owner)) }
                                            td { (ctx.owner_chip(dep)) }
                                            td {
                                                @if let Some(ver) = mod_before.get(&(owner, dep)) {
                                                    code { (ver) }
                                                } @else {
                                                    span.dim { "—" }
                                                }
                                            }
                                            td {
                                                @if let Some(ver) = mod_after.get(&(owner, dep)) {
                                                    code { (ver) }
                                                } @else {
                                                    span.dim { "—" }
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
        }
    }
}

/// Builds the canonical package-level compare route path.
pub(crate) fn compare_route_path(slug: &str, package: &str) -> String {
    format!("/{slug}/-/docs/{}/compare", urlencode(package))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_db::db::ReleaseRow;

    fn sample_doc(version: &str, port_type: serde_json::Value, os_req: &str) -> RuntimeDocument {
        let json = serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", "nginx"],
            "system": "x86_64-linux",
            "packages": [{"name": "nginx", "version": version}],
            "options": [
                {
                    "path": ["aos", "nginx", "port"],
                    "owner": "nginx",
                    "description": "HTTP port",
                    "type": port_type,
                    "visibility": "public",
                    "readOnly": false,
                    "extensible": false,
                    "hasDefault": true
                }
            ],
            "abilities": {
                "service": {
                    "ensure": {
                        "input": {"unit": {"description": "Unit", "type": {"kind": "string"}}},
                        "result": {"active": {"description": "Active", "type": {"kind": "bool"}}},
                        "inputType": {"kind": "submodule", "fields": {"unit": {"kind": "string"}}, "open": false},
                        "resultType": {"kind": "submodule", "fields": {"active": {"kind": "bool"}}, "open": false},
                        "handlerAvailable": version != "1.0.0",
                        "configuredEffects": ["nginx"],
                        "sources": {
                            "input": [{"file": "/base.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "result": [{"file": "/base.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "handler": [{"file": "/sd.nix", "owner": "systemd", "priority": 100, "provenance": "package"}],
                            "effects": [{"file": "/ng.nix", "owner": "nginx", "priority": 100, "provenance": "package"}]
                        }
                    }
                }
            },
            "osRequirements": [{"owner": "nginx", "osVersion": os_req}],
            "moduleRequirements": [{"owner": "nginx", "package": "systemd", "packageVersion": "^256"}]
        });
        RuntimeDocument::from_json(&serde_json::to_vec(&json).unwrap()).unwrap()
    }

    #[test]
    fn compare_page_renders_typed_option_ability_and_requirement_diffs_with_deep_links() {
        let from_doc = sample_doc(
            "1.0.0",
            serde_json::json!({"kind": "integer", "min": 1, "max": 65535}),
            "^2026.8",
        );
        let to_doc = sample_doc("1.1.0", serde_json::json!({"kind": "port"}), "^2026.9");
        let comparison = from_doc.compare(&to_doc).unwrap();
        let compatibility = check_compatibility(
            &from_doc,
            &to_doc,
            &ReleaseOwner::Package("nginx".into()),
            &[],
        )
        .ok();

        let releases = vec![
            ReleaseRow {
                semver: "2026.9.0".into(),
                commit_oid: "b".repeat(64),
                tag_oid: "d".repeat(64),
                signer: Some("key".into()),
                tagged_at: Some(2),
                pack_present: true,
            },
            ReleaseRow {
                semver: "2026.8.0".into(),
                commit_oid: "a".repeat(64),
                tag_oid: "c".repeat(64),
                signer: Some("key".into()),
                tagged_at: Some(1),
                pack_present: true,
            },
        ];
        let context = ReleaseContext::select(releases, None, Some("2026.9.0"), false).unwrap();

        let pair = ComparedPair {
            from_release: "2026.8.0".into(),
            to_release: "2026.9.0".into(),
            from_version: "1.0.0".into(),
            to_version: "1.1.0".into(),
            from_digest: format!("sha256:{}", "1".repeat(64)),
            to_digest: format!("sha256:{}", "2".repeat(64)),
            platform: "x86_64-linux".into(),
            from_doc,
            to_doc,
            comparison,
            compatibility,
        };

        let html = render_compare_page(
            "andyl/aos",
            "nginx",
            &context,
            &pair,
            None,
            Instant::now(),
            &SessionIndicator::default(),
        );

        assert!(html.contains("nginx contract diff"));
        assert!(html.contains("int [1..65535]"));
        assert!(html.contains(">port<"));
        assert!(html.contains("service.ensure"));
        assert!(html.contains("^2026.8"));
        assert!(html.contains("^2026.9"));
        assert!(html.contains(
            "aos ability check-compat options-1.0.0.json options-1.1.0.json --owner nginx"
        ));
        assert!(!html.contains("--from "));
        assert!(!html.contains("package:nginx"));
        // Release Picker preserves from/to/platform so switching release context is non-destructive.
        assert!(html.contains("<input type=\"hidden\" name=\"from\" value=\"2026.8.0\">"));
        assert!(html.contains("<input type=\"hidden\" name=\"to\" value=\"2026.9.0\">"));
        assert!(html.contains("<input type=\"hidden\" name=\"platform\" value=\"x86_64-linux\">"));
        let opt_anchor = option_anchor(&["aos".into(), "nginx".into(), "port".into()]);
        let op_anchor = operation_anchor("service", "ensure");
        assert!(html.contains(&format!("#{opt_anchor}")));
        assert!(html.contains(&format!("#{op_anchor}")));
        assert!(!html.contains(" style="));
    }

    #[test]
    fn shared_platform_selection_prefers_x86_64_then_first_common_platform() {
        let from = BTreeSet::from(["aarch64-linux".to_owned(), "x86_64-linux".to_owned()]);
        let to = BTreeSet::from(["riscv64-linux".to_owned(), "x86_64-linux".to_owned()]);
        assert_eq!(
            select_shared_platform(&from, &to).as_deref(),
            Some("x86_64-linux")
        );

        let from_arm = BTreeSet::from(["aarch64-linux".to_owned(), "riscv64-linux".to_owned()]);
        let to_arm = BTreeSet::from(["aarch64-linux".to_owned()]);
        assert_eq!(
            select_shared_platform(&from_arm, &to_arm).as_deref(),
            Some("aarch64-linux")
        );

        let disjoint_a = BTreeSet::from(["aarch64-linux".to_owned()]);
        let disjoint_b = BTreeSet::from(["x86_64-linux".to_owned()]);
        assert_eq!(select_shared_platform(&disjoint_a, &disjoint_b), None);
    }

    #[test]
    fn option_deep_link_includes_page_for_options_past_first_page_and_scope_for_inherited_options()
    {
        let mut options = Vec::new();
        for idx in 0..55 {
            options.push(serde_json::json!({
                "path": ["aos", "nginx", format!("opt-{idx:03}")],
                "owner": "nginx",
                "description": "Owned option",
                "type": {"kind": "string"},
                "visibility": "public",
                "readOnly": false,
                "extensible": false,
                "hasDefault": false
            }));
        }
        options.push(serde_json::json!({
            "path": ["aos", "nginx", "vhosts", "example.com"],
            "owner": "nginx",
            "description": "Dotted segment option past page 1",
            "type": {"kind": "string"},
            "visibility": "public",
            "readOnly": false,
            "extensible": false,
            "hasDefault": false
        }));
        options.push(serde_json::json!({
            "path": ["aos", "base", "hostname"],
            "owner": "@base",
            "description": "Inherited base option",
            "type": {"kind": "string"},
            "visibility": "public",
            "readOnly": false,
            "extensible": false,
            "hasDefault": false
        }));

        let json = serde_json::json!({
            "schema": "aos.module.documentation",
            "scope": ["package", "nginx"],
            "system": "x86_64-linux",
            "packages": [{"name": "nginx", "version": "1.0.0"}],
            "options": options,
            "abilities": {},
            "osRequirements": [],
            "moduleRequirements": []
        });
        let doc = RuntimeDocument::from_json(&serde_json::to_vec(&json).unwrap()).unwrap();
        let reference = doc.reference().expect("module reference");

        let ctx = ReferenceContext::new("andyl/aos")
            .with_release(Some("2026.9.0"))
            .with_coordinate("nginx", "1.0.0", "x86_64-linux");

        let dotted_path = vec![
            "aos".to_owned(),
            "nginx".to_owned(),
            "vhosts".to_owned(),
            "example.com".to_owned(),
        ];
        let dotted_href = option_deep_link(&ctx, reference, "nginx", &dotted_path).unwrap();
        assert!(
            dotted_href.contains("page=2"),
            "option past OPTIONS_PER_PAGE should link to page=2: {dotted_href}"
        );
        assert!(dotted_href.contains(&format!("#{}", option_anchor(&dotted_path))));

        let inherited_path = vec!["aos".to_owned(), "base".to_owned(), "hostname".to_owned()];
        let inherited_href = option_deep_link(&ctx, reference, "nginx", &inherited_path).unwrap();
        assert!(
            inherited_href.contains("scope=all"),
            "inherited @base option diff should link with scope=all: {inherited_href}"
        );
    }
}
