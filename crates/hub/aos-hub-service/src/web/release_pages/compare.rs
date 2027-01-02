//! What changed between two releases of a registry.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::db::{IndexStatus, NativeDocumentationIndex, RegistryRecord};
use aos_hub_model::clock::Instant;
use aos_registry_format::manifest::PackageToml;
use maud::{Html, html};

use super::compare_href;
use crate::web::browse_pages::{crumb, document, query_string, registry_crumbs, state_line};
use crate::web::console::manage::ui;
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::documentation_browser::compare_route_path;
use crate::web::release_browse::{ReleaseContext, release_href, release_order};

/// Upper bound on contract-surface badges rendered on a single release compare
/// page so large rebuild diffs stay well within the public HTML cache budget.
const MAX_RENDERED_SURFACE_CHIPS: usize = 80;

/// Compact contract-surface diff badge projected from indexed release docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContractSurfaceChip {
    /// Target platform shared by both indexed references.
    pub(crate) platform: String,
    /// True when both releases point at the identical verified document digest.
    pub(crate) digest_identical: bool,
    /// Number of newly declared options in `to`.
    pub(crate) options_added: usize,
    /// Number of removed options from `from`.
    pub(crate) options_removed: usize,
    /// Number of newly declared operations in `to`.
    pub(crate) ops_added: usize,
    /// Number of removed operations from `from`.
    pub(crate) ops_removed: usize,
}

impl ContractSurfaceChip {
    /// Projects bounded contract-surface diff counts from two releases'
    /// indexed native documentation projections without extra storage fan-out.
    ///
    /// When `only_packages` is provided, restricts comparison strictly to those
    /// changed packages so unchanged packages never consume projection work or
    /// HTML budget.
    #[must_use]
    pub(crate) fn map_between(
        before_docs: &[NativeDocumentationIndex],
        after_docs: &[NativeDocumentationIndex],
        only_packages: Option<&BTreeSet<&str>>,
    ) -> BTreeMap<String, Self> {
        fn index_by_pkg<'a>(
            docs: &'a [NativeDocumentationIndex],
            only_packages: Option<&BTreeSet<&str>>,
        ) -> BTreeMap<&'a str, BTreeMap<&'a str, &'a NativeDocumentationIndex>> {
            let mut map: BTreeMap<&'a str, BTreeMap<&'a str, &'a NativeDocumentationIndex>> =
                BTreeMap::new();
            for doc in docs {
                if only_packages.is_some_and(|allowed| !allowed.contains(doc.package.as_str())) {
                    continue;
                }
                let plats = map.entry(doc.package.as_str()).or_default();
                match plats.get(doc.platform.as_str()) {
                    Some(existing)
                        if crate::filter::version_key(Some(&doc.version))
                            <= crate::filter::version_key(Some(&existing.version)) => {}
                    _ => {
                        plats.insert(doc.platform.as_str(), doc);
                    }
                }
            }
            map
        }

        fn doc_keys<'a>(doc: &'a NativeDocumentationIndex, kind: &str) -> BTreeSet<&'a str> {
            doc.search
                .iter()
                .filter(|entry| entry.kind == kind)
                .map(|entry| entry.key.as_str())
                .collect()
        }

        let before = index_by_pkg(before_docs, only_packages);
        let after = index_by_pkg(after_docs, only_packages);
        let mut chips = BTreeMap::new();

        for (pkg, after_plats) in after {
            let Some(before_plats) = before.get(pkg) else {
                continue;
            };
            // Prefer x86_64-linux when shared, else the first shared platform lexically.
            let shared = before_plats
                .get("x86_64-linux")
                .and_then(|b| {
                    after_plats
                        .get("x86_64-linux")
                        .map(|a| ("x86_64-linux", *b, *a))
                })
                .or_else(|| {
                    before_plats
                        .iter()
                        .find_map(|(plat, b)| after_plats.get(plat).map(|a| (*plat, *b, *a)))
                });
            let Some((platform, b_doc, a_doc)) = shared else {
                continue;
            };
            let digest_identical = b_doc.document_sha256 == a_doc.document_sha256;
            let (options_added, options_removed, ops_added, ops_removed) = if digest_identical {
                (0, 0, 0, 0)
            } else {
                let b_opts = doc_keys(b_doc, "option");
                let a_opts = doc_keys(a_doc, "option");
                let b_ops = doc_keys(b_doc, "operation");
                let a_ops = doc_keys(a_doc, "operation");
                (
                    a_opts.difference(&b_opts).count(),
                    b_opts.difference(&a_opts).count(),
                    a_ops.difference(&b_ops).count(),
                    b_ops.difference(&a_ops).count(),
                )
            };
            chips.insert(
                pkg.to_owned(),
                Self {
                    platform: platform.to_owned(),
                    digest_identical,
                    options_added,
                    options_removed,
                    ops_added,
                    ops_removed,
                },
            );
        }
        chips
    }

    fn summary_label(&self) -> String {
        if self.digest_identical {
            return "Surface unchanged".to_owned();
        }
        let mut parts = Vec::new();
        if self.options_added > 0 {
            parts.push(format!("+{} opts", self.options_added));
        }
        if self.options_removed > 0 {
            parts.push(format!("-{} opts", self.options_removed));
        }
        if self.ops_added > 0 {
            parts.push(format!("+{} ops", self.ops_added));
        }
        if self.ops_removed > 0 {
            parts.push(format!("-{} ops", self.ops_removed));
        }
        if parts.is_empty() {
            "Contract updated".to_owned()
        } else {
            parts.join(" · ")
        }
    }
}

/// One package's newest version in a release.
#[derive(Debug, PartialEq, Eq)]
struct Edition {
    version: String,
    /// Store paths by platform, which change whenever the build does.
    store_paths: BTreeMap<String, String>,
}

/// Package differences between two release catalogs, each sorted by name.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PackageChanges {
    /// Packages only the later release has, with their versions.
    added: Vec<(String, String)>,
    /// Packages only the earlier release has, with their versions.
    removed: Vec<(String, String)>,
    /// Packages whose version differs, as `(name, before, after)`.
    updated: Vec<(String, String, String)>,
    /// Packages built differently under the same version.
    rebuilt: Vec<(String, String)>,
    /// Packages that are identical in both.
    unchanged: usize,
}

impl PackageChanges {
    /// Compares two complete catalogs by each package's newest version.
    pub(crate) fn between(from: &[PackageToml], to: &[PackageToml]) -> Self {
        let mut before = editions(from);
        let mut changes = Self::default();
        for (name, after) in editions(to) {
            match before.remove(&name) {
                None => changes.added.push((name, after.version)),
                Some(before) if before.version != after.version => {
                    changes.updated.push((name, before.version, after.version));
                }
                Some(before) if before != after => changes.rebuilt.push((name, after.version)),
                Some(_) => changes.unchanged += 1,
            }
        }
        changes.removed = before
            .into_iter()
            .map(|(name, edition)| (name, edition.version))
            .collect();
        changes
    }

    /// Package names present in both releases that changed (updated or rebuilt).
    #[must_use]
    pub(crate) fn comparable_packages(&self) -> BTreeSet<&str> {
        self.updated
            .iter()
            .map(|(name, _, _)| name.as_str())
            .chain(self.rebuilt.iter().map(|(name, _)| name.as_str()))
            .collect()
    }

    fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.updated.is_empty()
            && self.rebuilt.is_empty()
    }
}

fn editions(catalog: &[PackageToml]) -> BTreeMap<String, Edition> {
    catalog
        .iter()
        .filter_map(|package| {
            let newest = package.versions.iter().max_by(|left, right| {
                crate::filter::version_key(Some(&left.version))
                    .cmp(&crate::filter::version_key(Some(&right.version)))
            })?;
            let store_paths = newest
                .platforms
                .iter()
                .map(|(platform, entry)| (platform.clone(), entry.store_path.clone()))
                .collect();
            let edition = Edition {
                version: newest.version.clone(),
                store_paths,
            };
            Some((package.package.name.clone(), edition))
        })
        .collect()
}

/// Renders the difference between releases `from` and `to`.
///
/// `changes` is `None` while either release's package list is still indexing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compare_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    from: &str,
    to: &str,
    changes: Option<&PackageChanges>,
    surface_chips: &BTreeMap<String, ContractSurfaceChip>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    // `release_order` puts the newest first.
    let is_backwards = release_order(from, to).is_lt();

    let body = html! {
        (context.nav(slug, "releases"))
        div.ref-compare-head {
            h1 { "Changes from " (from) " to " (to) }
            div.ref-compare-tools {
                button.button.secondary
                    type="button"
                    data-ref-tray-filter
                    aria-pressed="false"
                    hidden {
                    "Filter to My System"
                }
            }
        }
        p {
            a href=(release_href(slug, from)) { "Release " (from) } " · "
            a href=(release_href(slug, to)) { "Release " (to) } " · "
            a href=(compare_href(slug, to, from)) { "Swap" }
        }
        @if is_backwards {
            p.warn { (to) " is older than " (from) "; showing downgrade diff." }
        }
        @match changes {
            None => (ui::empty(
                "Comparison not ready",
                None,
            )),
            Some(changes) if changes.is_empty() => p.dim { "No package differences." },
            Some(changes) => (changes_body(slug, from, to, changes, surface_chips)),
        }
    };

    document(
        &format!("{from} to {to}"),
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/releases"), "Releases".into()),
                crumb("Compare"),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

fn changes_body(
    slug: &str,
    from: &str,
    to: &str,
    changes: &PackageChanges,
    surface_chips: &BTreeMap<String, ContractSurfaceChip>,
) -> Html {
    let package = |name: &str, release: &str| {
        let href = format!(
            "/{slug}/-/packages/{}?release={}",
            urlencode(name),
            urlencode(release)
        );
        html! { a href=(href) { (name) } }
    };
    let contract_cell = |name: &str| -> Html {
        let Some(chip) = surface_chips.get(name) else {
            return html! { span.dim { "—" } };
        };
        let href = format!(
            "{}?{}",
            compare_route_path(slug, name),
            query_string(&[
                ("from", Some(from)),
                ("to", Some(to)),
                ("platform", Some(chip.platform.as_str())),
            ])
        );
        let badge_cls = if chip.digest_identical {
            "ref-badge"
        } else if chip.options_removed > 0 || chip.ops_removed > 0 {
            "ref-badge ref-diff-badge-removed"
        } else {
            "ref-badge ref-diff-badge-changed"
        };
        html! {
            span.ref-badges {
                span class=(badge_cls) { (chip.summary_label()) }
                a.ref-direct-link href=(href) { "Diff contract →" }
            }
        }
    };
    // Select which packages get an inline contract-surface chip while bounding
    // total rendered chips so huge rebuild diffs stay well below 250 KiB.
    // On `rebuilt` rows, omit unchanged (`digest_identical`) chips altogether.
    let mut render_chip_for = BTreeSet::<&str>::new();
    let mut omitted_chips = 0usize;
    let mut has_updated_surface = false;

    for (name, _, _) in &changes.updated {
        if surface_chips.contains_key(name.as_str()) {
            has_updated_surface = true;
            if render_chip_for.len() < MAX_RENDERED_SURFACE_CHIPS {
                render_chip_for.insert(name.as_str());
            } else {
                omitted_chips += 1;
            }
        }
    }
    for (name, _) in &changes.rebuilt {
        if let Some(chip) = surface_chips.get(name.as_str())
            && !chip.digest_identical
        {
            if render_chip_for.len() < MAX_RENDERED_SURFACE_CHIPS {
                render_chip_for.insert(name.as_str());
            } else {
                omitted_chips += 1;
            }
        }
    }

    html! {
        div data-ref-compare-scope data-ref-slug=(slug) {
            p.dim data-ref-tray-filter-status aria-live="polite" {
                (changes.updated.len()) " updated · " (changes.added.len()) " added · "
                (changes.removed.len()) " removed · " (changes.rebuilt.len()) " rebuilt · "
                (changes.unchanged) " unchanged"
            }
            @if omitted_chips > 0 {
                p.dim {
                    "Showing contract-surface badges for the first "
                    (MAX_RENDERED_SURFACE_CHIPS)
                    " packages (" (omitted_chips)
                    " additional badges omitted to stay within page size bounds; open any package to diff its contract)."
                }
            }
            @if !changes.updated.is_empty() {
                h2 { "Updated (" (changes.updated.len()) ")" }
                div.table-scroll role="region" aria-label="Updated packages" tabindex="0" {
                    table {
                        thead { tr {
                            th scope="col" { "Package" }
                            th scope="col" { (from) }
                            th scope="col" { (to) }
                            @if has_updated_surface {
                                th scope="col" { "Contract surface" }
                            }
                        } }
                        tbody { @for (name, before, after) in &changes.updated {
                            tr data-ref-compare-pkg=(name) {
                                td { (package(name, to)) }
                                td { (before) }
                                td { (after) }
                                @if has_updated_surface {
                                    td {
                                        @if render_chip_for.contains(name.as_str()) {
                                            (contract_cell(name))
                                        } @else {
                                            span.dim { "—" }
                                        }
                                    }
                                }
                            }
                        } }
                    }
                }
            }
            @if !changes.added.is_empty() {
                h2 { "Added (" (changes.added.len()) ")" }
                ul.deps { @for (name, version) in &changes.added {
                    li data-ref-compare-pkg=(name) { (package(name, to)) " " span.dim { (version) } }
                } }
            }
            @if !changes.removed.is_empty() {
                h2 { "Removed (" (changes.removed.len()) ")" }
                ul.deps { @for (name, version) in &changes.removed {
                    li data-ref-compare-pkg=(name) { (package(name, from)) " " span.dim { (version) } }
                } }
            }
            @if !changes.rebuilt.is_empty() {
                details {
                    summary { "Rebuilt without a version change (" (changes.rebuilt.len()) ")" }
                    ul.deps { @for (name, version) in &changes.rebuilt {
                        li data-ref-compare-pkg=(name) {
                            (package(name, to)) " " span.dim { (version) }
                            @if render_chip_for.contains(name.as_str()) {
                                " " (contract_cell(name))
                            }
                        }
                    } }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, version: &str, hash: &str) -> PackageToml {
        serde_json::from_value(serde_json::json!({
            "package": {"name": name, "description": "", "license": "MIT", "maintainer": ""},
            "versions": [{"version": version, "platforms": {"x86_64-linux": {
                "store_path": format!("/aos/store/{hash}-{name}"),
                "closure_size": 1,
                "source_drv": "",
                "source_nar_hash": "",
                "references": []
            }}}]
        }))
        .unwrap()
    }

    #[test]
    fn changes_separate_updates_from_rebuilds() {
        let from = [
            package("curl", "8.0", "a"),
            package("git", "2.0", "b"),
            package("old", "1.0", "c"),
            package("same", "1.0", "d"),
        ];
        let to = [
            package("curl", "8.1", "e"),
            package("git", "2.0", "f"),
            package("new", "1.0", "g"),
            package("same", "1.0", "d"),
        ];

        let changes = PackageChanges::between(&from, &to);

        assert_eq!(
            changes,
            PackageChanges {
                added: vec![("new".into(), "1.0".into())],
                removed: vec![("old".into(), "1.0".into())],
                updated: vec![("curl".into(), "8.0".into(), "8.1".into())],
                rebuilt: vec![("git".into(), "2.0".into())],
                unchanged: 1,
            }
        );
        assert!(PackageChanges::between(&to, &to).is_empty());
    }

    #[test]
    fn contract_surface_chips_detect_option_and_operation_deltas() {
        use aos_module_docs::SearchDocument;
        let entry = |kind: &str, key: &str| SearchDocument {
            key: key.into(),
            title: key.into(),
            kind: kind.into(),
            summary: String::new(),
            terms: BTreeMap::new(),
            owner: None,
            path: None,
        };
        let before = vec![NativeDocumentationIndex {
            package: "nginx".into(),
            version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            document_sha256: "sha256:1111".into(),
            store_path: "/aos/store/a-nginx".into(),
            search: vec![
                entry("option", "aos.nginx.port"),
                entry("option", "aos.nginx.legacy"),
                entry("operation", "service.ensure"),
            ],
        }];
        let after = vec![NativeDocumentationIndex {
            package: "nginx".into(),
            version: "1.1.0".into(),
            platform: "x86_64-linux".into(),
            document_sha256: "sha256:2222".into(),
            store_path: "/aos/store/b-nginx".into(),
            search: vec![
                entry("option", "aos.nginx.port"),
                entry("option", "aos.nginx.tls"),
                entry("operation", "service.ensure"),
                entry("operation", "service.reload"),
            ],
        }];

        let chips = ContractSurfaceChip::map_between(&before, &after, None);
        let chip = chips.get("nginx").expect("nginx chip");
        assert!(!chip.digest_identical);
        assert_eq!(chip.options_added, 1);
        assert_eq!(chip.options_removed, 1);
        assert_eq!(chip.ops_added, 1);
        assert_eq!(chip.ops_removed, 0);
        assert_eq!(chip.summary_label(), "+1 opts · -1 opts · +1 ops");
    }

    #[test]
    fn contract_surface_chips_pick_newest_version_regardless_of_slice_order() {
        use aos_module_docs::SearchDocument;
        let doc = |version: &str, sha: &str, opt: &str| NativeDocumentationIndex {
            package: "nginx".into(),
            version: version.into(),
            platform: "x86_64-linux".into(),
            document_sha256: sha.into(),
            store_path: format!("/aos/store/{sha}-nginx"),
            search: vec![SearchDocument {
                key: opt.into(),
                title: opt.into(),
                kind: "option".into(),
                summary: String::new(),
                terms: BTreeMap::new(),
                owner: None,
                path: None,
            }],
        };

        // Newer version comes BEFORE older version in slice: must still choose 2.0.0.
        let before = vec![
            doc("2.0.0", "sha256:b2", "aos.nginx.v2"),
            doc("1.0.0", "sha256:b1", "aos.nginx.v1"),
        ];
        let after = vec![
            doc("1.0.0", "sha256:a1", "aos.nginx.v1"),
            doc("2.0.0", "sha256:b2", "aos.nginx.v2"),
        ];
        let chips = ContractSurfaceChip::map_between(&before, &after, None);
        let chip = chips.get("nginx").expect("nginx chip");
        assert!(
            chip.digest_identical,
            "both sides should pick newest version 2.0.0 with identical digest"
        );
    }

    #[test]
    fn release_compare_bounds_rendered_surface_chips_and_omits_unchanged_rebuilds() {
        let mut rebuilt = Vec::new();
        let mut surface_chips = BTreeMap::new();
        for idx in 0..300 {
            let name = format!("pkg-{idx:03}");
            rebuilt.push((name.clone(), "1.0.0".to_owned()));
            surface_chips.insert(
                name,
                ContractSurfaceChip {
                    platform: "x86_64-linux".into(),
                    // Half have unchanged digests, half have changed digests.
                    digest_identical: idx % 2 == 0,
                    options_added: usize::from(idx % 2 != 0),
                    options_removed: 0,
                    ops_added: 0,
                    ops_removed: 0,
                },
            );
        }
        let changes = PackageChanges {
            added: Vec::new(),
            removed: Vec::new(),
            updated: Vec::new(),
            rebuilt,
            unchanged: 0,
        };
        let html = changes_body(
            "andyl/aos",
            "2026.8.0",
            "2026.9.0",
            &changes,
            &surface_chips,
        )
        .into_string();
        assert_eq!(
            html.matches("Diff contract →").count(),
            MAX_RENDERED_SURFACE_CHIPS
        );
        assert!(!html.contains("Surface unchanged"));
        assert!(html.contains("70 additional badges omitted"));
        assert!(
            html.len() < 120_000,
            "bounded rebuild compare body was {} bytes",
            html.len()
        );
    }
}
