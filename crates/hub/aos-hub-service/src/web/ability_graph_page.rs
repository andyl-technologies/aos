//! The abilities page: what a release's packages offer to and need from a system.

use anyhow::{Result, ensure};
use aos_core::Sha256Digest;
use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use aos_module_docs::runtime::RuntimeDocument;
use aos_module_docs::runtime::deployment::{NativeReleaseGraph, ReleasedReference};
use maud::{Html, html};

use super::browse::BrowseQuery;
use super::browse_pages::{
    crumb, document, hash, hidden_inputs, pager_nav, query_string, registry_crumbs, state_line,
};
use super::console::manage::ui;
use super::console_render::{Pager, SessionIndicator, urlencode};
use super::release_browse::ReleaseContext;

/// Packages rendered per page on `/-/abilities`.
pub const ABILITIES_PER_PAGE: usize = 25;

/// Renders a paginated, compact ability-focused view of a release's reference
/// graph for one platform.
///
/// Every retained reference in `graph` is digest- and coordinate-checked
/// fail-closed before rendering, while only the current page's packages (and
/// filter candidates when `?q=` is active) are parsed into compact operation
/// summaries so multi-hundred-package releases stay fast and bounded in HTML
/// size.
///
/// # Errors
///
/// Returns an error if a retained reference fails its checked identity or
/// SHA-256 digest.
#[allow(clippy::too_many_arguments)]
pub fn page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    graph: &NativeReleaseGraph,
    platforms: &[String],
    requested_platform: Option<&str>,
    query: &BrowseQuery,
    digest: &str,
    started: Instant,
    session: &SessionIndicator,
) -> Result<String> {
    let slug = &registry.slug;
    let path = format!("/{slug}/-/abilities");

    // Verify every retained reference's SHA-256 digest and coordinate binding
    // fail-closed across the entire graph, regardless of which page is viewed.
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

    let search_term = query.query();
    let terms: Vec<String> = search_term
        .map(|term| {
            term.split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let total_all = graph.references.len();
    let (total_matches, pager, page_entries) = if terms.is_empty() {
        let pager = Pager::new(query.page_number(), ABILITIES_PER_PAGE, total_all);
        let entries = pager
            .slice(&graph.references)
            .iter()
            .map(|reference| Ok((reference, reference.check()?)))
            .collect::<Result<Vec<_>>>()?;
        (total_all, pager, entries)
    } else {
        // Drop each checked RuntimeDocument immediately after filtering so peak
        // memory stays bounded to O(ABILITIES_PER_PAGE) even when many packages
        // match `?q=`.
        let mut matched: Vec<&ReleasedReference> = Vec::new();
        for reference in &graph.references {
            if !may_match_query(reference, &terms) {
                continue;
            }
            let checked = reference.check()?;
            if matches_ability_query(reference, &checked, &terms) {
                matched.push(reference);
            }
        }
        let total = matched.len();
        let pager = Pager::new(query.page_number(), ABILITIES_PER_PAGE, total);
        let entries = pager
            .slice(&matched)
            .iter()
            .map(|reference| Ok((*reference, reference.check()?)))
            .collect::<Result<Vec<_>>>()?;
        (total, pager, entries)
    };

    let references: Vec<_> = page_entries
        .into_iter()
        .map(|(reference, checked)| {
            let identity = &reference.identity;
            let href = format!(
                "/{slug}/-/docs/{}/{}/{}?{}",
                urlencode(&identity.package),
                urlencode(&identity.version),
                urlencode(&identity.platform),
                query_string(&[
                    ("release", Some(&graph.release)),
                    ("digest", Some(&identity.document_sha256.to_string())),
                ])
            );
            (identity, href, checked)
        })
        .collect();

    // The graph covers one platform; use its explicit identity even when no
    // package on that platform declares ability operations.
    let shown_platform = Some(graph.platform.as_str());
    let mut bar_kept: Vec<(&str, &str)> = Vec::new();
    if let Some(platform) = requested_platform {
        bar_kept.push(("platform", platform));
    }
    if let Some(term) = search_term {
        bar_kept.push(("q", term));
    }
    let mut form_hidden: Vec<(&str, &str)> = vec![("release", &graph.release)];
    if let Some(platform) = requested_platform {
        form_hidden.push(("platform", platform));
    }
    let clear_href = format!(
        "{path}?{}",
        query_string(&[
            ("release", Some(&graph.release)),
            ("platform", requested_platform),
        ])
    );
    let pager_query = query_string(&[
        ("release", Some(&graph.release)),
        ("platform", requested_platform),
        ("q", search_term),
    ]);
    let navigation = pager_nav(pager, &path, &pager_query);
    let (start, end) = pager.range();

    let content = html! {
        @if platforms.len() > 1 {
            nav.target-picker aria-label="Platform" {
                span { "Platform" }
                @for platform in platforms {
                    a href=(format!("{path}?{}", query_string(&[
                        ("release", Some(&graph.release)),
                        ("platform", Some(platform)),
                        ("q", search_term),
                    ]))) aria-current=[(shown_platform == Some(platform)).then_some("true")] { (platform) }
                }
            }
        }
        @if total_all == 0 {
            (ui::empty("No native ability declarations have been published in this release.", None))
        } @else {
            form.catalog-filters method="get" action=(path) role="search" aria-label="Filter ability declarations" {
                (hidden_inputs(&form_hidden))
                div.catalog-search {
                    label {
                        "Filter"
                        input type="search" name="q" value=(search_term.unwrap_or(""))
                            placeholder="Package, ability, operation, or owner";
                    }
                    button type="submit" { "Filter" }
                    @if search_term.is_some() {
                        a href=(clear_href) { "Clear" }
                    }
                }
            }
            @if references.is_empty() {
                (ui::empty(
                    "No matching ability declarations.",
                    Some(html! { a href=(clear_href) { "Show all" } }),
                ))
            } @else {
                p.dim {
                    @if search_term.is_some() {
                        "Showing " (start + 1) "–" (end) " of " (total_matches)
                        " matching packages (" (total_all) " total)."
                    } @else if pager.pages() > 1 {
                        "Showing " (start + 1) "–" (end) " of " (total_matches) " packages."
                    } @else if total_matches == 1 {
                        "1 package with ability declarations."
                    } @else {
                        (total_matches) " packages with ability declarations."
                    }
                }
                (navigation)
                @if references.len() > 1 {
                    nav.ability-index aria-label="Packages on this page" {
                        h2 { "Packages" }
                        ul.deps { @for (index, (identity, _, _)) in references.iter().enumerate() {
                            li { a href=(format!("#reference-{index}")) { (identity.package) } " " span.dim { (identity.version) } }
                        } }
                    }
                }
                @for (index, (identity, href, reference)) in references.iter().enumerate() {
                    section id=(format!("reference-{index}")) {
                        h2 { (identity.package) " " span.dim { (identity.version) } }
                        p { a href=(href) { "Exact package reference" } }
                        (rendered_summary(reference))
                    }
                }
                (navigation)
            }
        }
        details {
            summary { "Source" }
            (ui::facts(&[
                ("Commit", hash(&graph.registry_commit)),
                ("Reference graph digest", hash(digest)),
            ]))
        }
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
    let content = ui::empty(title, None);
    frame(registry, status, context, &[], content, started, session)
}

/// Embeds the compact ability operation summary, whose renderer escapes
/// published text itself.
fn rendered_summary(reference: &RuntimeDocument) -> Html {
    Html::from_already_escaped(reference.render_abilities_summary_html())
}

/// Cheap prefilter that skips JSON decoding for references that cannot match
/// all query terms. References containing JSON backslash escapes always pass to
/// full structural matching so escaped characters are never missed, and dotted
/// `ability.operation` queries pass whenever every non-empty segment appears in
/// the raw JSON.
fn may_match_query(reference: &ReleasedReference, terms: &[String]) -> bool {
    if reference.reference_json.contains('\\') {
        return true;
    }
    terms.iter().all(|term| {
        contains_ignore_case(&reference.identity.package, term)
            || contains_ignore_case(&reference.identity.version, term)
            || contains_ignore_case(&reference.reference_json, term)
            || (term.contains('.')
                && term
                    .split('.')
                    .filter(|segment| !segment.is_empty())
                    .all(|segment| contains_ignore_case(&reference.reference_json, segment)))
    })
}

/// Structurally checks whether a package reference matches every query token
/// across its package identity, ability/operation names, owners, and configured
/// effect instances.
fn matches_ability_query(
    reference: &ReleasedReference,
    document: &RuntimeDocument,
    terms: &[String],
) -> bool {
    let Some(module_ref) = document.reference() else {
        return false;
    };
    terms.iter().all(|term| {
        if contains_ignore_case(&reference.identity.package, term)
            || contains_ignore_case(&reference.identity.version, term)
        {
            return true;
        }
        for (ability, operations) in &module_ref.abilities {
            if operations.is_empty() {
                continue;
            }
            if contains_ignore_case(ability, term) {
                return true;
            }
            for (op_name, operation) in operations {
                if contains_ignore_case(op_name, term)
                    || contains_ignore_case(&format!("{ability}.{op_name}"), term)
                {
                    return true;
                }
                let owners = operation
                    .sources
                    .input
                    .iter()
                    .chain(&operation.sources.result)
                    .chain(&operation.sources.handler)
                    .chain(&operation.sources.effects);
                if owners
                    .into_iter()
                    .any(|src| contains_ignore_case(&src.owner, term))
                {
                    return true;
                }
                if operation
                    .configured_effects
                    .iter()
                    .any(|instance| contains_ignore_case(instance, term))
                {
                    return true;
                }
            }
        }
        false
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

/// Wraps `content` in the heading and release selector.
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
        h1 { "Native ability declarations" }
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
    use super::*;
    use aos_hub_db::db::ReleaseRow;
    use aos_module_docs::runtime::deployment::NativePackageIdentity;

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

    fn make_reference(index: usize, ability: &str, op: &str, owner: &str) -> ReleasedReference {
        let name = format!("pkg-{index:04}");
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
                },
                {
                    "path": ["aos", "activation", "retire"],
                    "owner": "@base",
                    "description": "Another repeated base option.",
                    "type": {"kind": "string"},
                    "visibility": "public",
                    "readOnly": false,
                    "extensible": true
                }
            ],
            "abilities": {
                ability: {
                    op: {
                        "input": {
                            "path": {"description": "Target path", "type": {"kind": "string"}}
                        },
                        "result": {
                            "ok": {"description": "Succeeded", "type": {"kind": "bool"}}
                        },
                        "inputType": {"kind": "record", "fields": {"path": {"kind": "string"}}, "optional_fields": []},
                        "resultType": {"kind": "record", "fields": {"ok": {"kind": "bool"}}, "optional_fields": []},
                        "handlerAvailable": true,
                        "configuredEffects": ["default"],
                        "sources": {
                            "input": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "result": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                            "handler": [{"file": "/module.nix", "owner": owner, "priority": 100, "provenance": "package"}],
                            "effects": [{"file": "/module.nix", "owner": name, "priority": 100, "provenance": "package"}]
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
                package: name,
                version: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                document_sha256,
            },
            reference_json,
        }
    }

    #[test]
    fn large_700_package_release_paginates_compactly_under_budget() {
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
        let registry = test_registry();
        let context = test_context();
        let platforms = vec!["aarch64-linux".into(), "x86_64-linux".into()];

        // Page 1 renders only ABILITIES_PER_PAGE compact entries well below 256 KiB.
        let query_p1 = BrowseQuery {
            release: Some("2026.9.0".into()),
            platform: Some("x86_64-linux".into()),
            ..BrowseQuery::default()
        };
        let html_p1 = page(
            &registry,
            None,
            &context,
            &graph,
            &platforms,
            Some("x86_64-linux"),
            &query_p1,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();

        assert!(
            html_p1.len() < 256 * 1024,
            "page 1 HTML size ({} bytes) must stay well under 256 KiB",
            html_p1.len()
        );
        assert!(html_p1.contains("Showing 1–25 of 700 packages."));
        assert!(html_p1.contains("page 1 of 28"));
        assert!(html_p1.contains("pkg-0000"));
        assert!(html_p1.contains("pkg-0024"));
        assert!(!html_p1.contains("pkg-0025"));
        assert!(html_p1.contains("Exact package reference"));
        assert!(html_p1.contains("release=2026.9.0&amp;platform=x86_64-linux&amp;page=2"));
        assert!(!html_p1.contains("Generated options"));
        assert!(!html_p1.contains("Full text reference"));
        assert!(!html_p1.contains("Complete input contract"));

        // Page 2 renders the next window.
        let query_p2 = BrowseQuery {
            release: Some("2026.9.0".into()),
            platform: Some("x86_64-linux".into()),
            page: Some(2),
            ..BrowseQuery::default()
        };
        let html_p2 = page(
            &registry,
            None,
            &context,
            &graph,
            &platforms,
            Some("x86_64-linux"),
            &query_p2,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();
        assert!(html_p2.contains("Showing 26–50 of 700 packages."));
        assert!(html_p2.contains("page 2 of 28"));
        assert!(html_p2.contains("pkg-0025"));
        assert!(html_p2.contains("pkg-0049"));
        assert!(!html_p2.contains("pkg-0024"));

        // `?q=` filters by operation name and handler owner, preserving query params.
        let query_filter = BrowseQuery {
            release: Some("2026.9.0".into()),
            platform: Some("x86_64-linux".into()),
            q: Some("systemd-backend reload".into()),
            ..BrowseQuery::default()
        };
        let html_filter = page(
            &registry,
            None,
            &context,
            &graph,
            &platforms,
            Some("x86_64-linux"),
            &query_filter,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();
        assert!(html_filter.contains("Showing 1–1 of 1 matching packages (700 total)."));
        assert!(html_filter.contains("pkg-0542"));
        assert!(html_filter.contains("<code>service.reload</code>"));
        assert!(!html_filter.contains("pkg-0000"));
        assert!(html_filter.contains("platform=aarch64-linux&amp;q=systemd-backend+reload"));

        // Dotted `ability.operation` query passes prefilter and matches structurally.
        let query_dotted = BrowseQuery {
            release: Some("2026.9.0".into()),
            platform: Some("x86_64-linux".into()),
            q: Some("service.reload".into()),
            ..BrowseQuery::default()
        };
        let html_dotted = page(
            &registry,
            None,
            &context,
            &graph,
            &platforms,
            Some("x86_64-linux"),
            &query_dotted,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();
        assert!(html_dotted.contains("Showing 1–1 of 1 matching packages (700 total)."));
        assert!(html_dotted.contains("pkg-0542"));
        assert!(!html_dotted.contains("pkg-0000"));

        // `?q=` matching >25 entries paginates and preserves `q` across pager links.
        let query_config = BrowseQuery {
            release: Some("2026.9.0".into()),
            q: Some("configuration".into()),
            page: Some(2),
            ..BrowseQuery::default()
        };
        let html_config = page(
            &registry,
            None,
            &context,
            &graph,
            &platforms,
            None,
            &query_config,
            "sha256:0000",
            Instant::now(),
            &SessionIndicator::default(),
        )
        .unwrap();
        assert!(html_config.contains("Showing 26–50 of 70 matching packages (700 total)."));
        assert!(html_config.contains("page 2 of 3"));
        assert!(html_config.contains("release=2026.9.0&amp;q=configuration&amp;page=3"));
    }

    #[test]
    fn tampered_off_page_reference_still_fails_closed() {
        let mut references: Vec<_> = (0..30)
            .map(|index| make_reference(index, "service", "ensure", "backend"))
            .collect();
        // Tamper with package on page 2 while requesting page 1.
        references[29].reference_json.push(' ');
        let graph = NativeReleaseGraph {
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
            &graph,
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
}
