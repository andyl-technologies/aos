//! What changed between two releases of a registry.

use std::collections::BTreeMap;

use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use aos_registry_format::manifest::PackageToml;
use maud::{Html, html};

use super::compare_href;
use crate::web::browse_pages::{crumb, document, registry_crumbs, state_line};
use crate::web::console::manage::ui;
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::release_browse::{ReleaseContext, release_href, release_order};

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
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    // `release_order` puts the newest first.
    let is_backwards = release_order(from, to).is_lt();

    let body = html! {
        (context.nav(slug, "releases"))
        h1 { "Changes from " (from) " to " (to) }
        p {
            a href=(release_href(slug, from)) { "Release " (from) } " · "
            a href=(release_href(slug, to)) { "Release " (to) } " · "
            a href=(compare_href(slug, to, from)) { "Swap" }
        }
        @if is_backwards {
            p.warn { (to) " is older than " (from) ", so this shows what going back would change." }
        }
        @match changes {
            None => (ui::empty(
                "This comparison is not ready",
                "The package list of at least one of these releases is still being read. Try again in a few minutes.",
                None,
            )),
            Some(changes) if changes.is_empty() => p { "Both releases contain exactly the same packages." },
            Some(changes) => (changes_body(slug, from, to, changes)),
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

fn changes_body(slug: &str, from: &str, to: &str, changes: &PackageChanges) -> Html {
    let package = |name: &str, release: &str| {
        let href = format!(
            "/{slug}/-/packages/{}?release={}",
            urlencode(name),
            urlencode(release)
        );
        html! { a href=(href) { (name) } }
    };
    html! {
        p.dim {
            (changes.updated.len()) " updated · " (changes.added.len()) " added · "
            (changes.removed.len()) " removed · " (changes.rebuilt.len()) " rebuilt · "
            (changes.unchanged) " unchanged"
        }
        @if !changes.updated.is_empty() {
            h2 { "Updated (" (changes.updated.len()) ")" }
            div.table-scroll role="region" aria-label="Updated packages" tabindex="0" {
                table {
                    thead { tr {
                        th scope="col" { "Package" }
                        th scope="col" { (from) }
                        th scope="col" { (to) }
                    } }
                    tbody { @for (name, before, after) in &changes.updated {
                        tr { td { (package(name, to)) } td { (before) } td { (after) } }
                    } }
                }
            }
        }
        @if !changes.added.is_empty() {
            h2 { "Added (" (changes.added.len()) ")" }
            ul.deps { @for (name, version) in &changes.added {
                li { (package(name, to)) " " span.dim { (version) } }
            } }
        }
        @if !changes.removed.is_empty() {
            h2 { "Removed (" (changes.removed.len()) ")" }
            ul.deps { @for (name, version) in &changes.removed {
                li { (package(name, from)) " " span.dim { (version) } }
            } }
        }
        @if !changes.rebuilt.is_empty() {
            details {
                summary { "Rebuilt without a version change (" (changes.rebuilt.len()) ")" }
                p.dim { "Usually because something they depend on changed." }
                ul.deps { @for (name, version) in &changes.rebuilt {
                    li { (package(name, to)) " " span.dim { (version) } }
                } }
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
}
