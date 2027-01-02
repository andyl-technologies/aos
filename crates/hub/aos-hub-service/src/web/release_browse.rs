//! Release selection and exact package metadata for the public browser.
//!
//! Content links carry `?release=1.2.3`; Images and Containers also accept an
//! explicit `?release=all`. Overview, the release directory, and Channels are
//! registry-wide. An unavailable selection never falls back to live content.
//!
//! A request may name a channel (`?release=stable`) or a commit; both resolve
//! to the exact published version and redirect to it, so shared links always
//! carry an immutable identity. The selector shows channels, the newest
//! releases, and the current selection rather than every historical tag; the
//! Releases directory lists the rest.

use aos_hub_model::clock::Instant;
use std::cmp::Ordering;

use super::browse::Rendered;
use super::browse_pages::{
    document, hidden_inputs, registry_crumbs, registry_nav_at_release, state_line,
};
use super::console_render::{SessionIndicator, urlencode};
use aos_hub_db::db::ChannelSummary;
use aos_hub_db::db::Database;
use aos_hub_db::db::IndexStatus;
use aos_hub_db::db::PackageDetail;
use aos_hub_db::db::PackageRow;
use aos_hub_db::db::PlatformDetail;
use aos_hub_db::db::RegistryRecord;
use aos_hub_db::db::ReleaseRow;
use aos_hub_db::db::VersionDetail;
use aos_registry_format::manifest::PackageToml;
use maud::{Html, html};

/// Strips the canonical `release-` or legacy `aos-` bundle prefix to match the
/// bare SemVer stored in `releases.semver` and `registry_system_images.release`.
#[must_use]
pub(crate) fn normalize_release_semver(value: &str) -> &str {
    value
        .strip_prefix("release-")
        .or_else(|| value.strip_prefix("aos-"))
        .filter(|rest| !rest.is_empty())
        .unwrap_or(value)
}

/// Number of newest releases offered directly in the selector.
const RECENT_RELEASES: usize = 10;

/// Exact content selection and available registry release versions.
#[derive(Debug, Clone, Default)]
pub struct ReleaseContext {
    releases: Vec<ReleaseRow>,
    channels: Vec<ChannelSummary>,
    selected: Option<String>,
    all_releases: bool,
    allow_all: bool,
}

impl ReleaseContext {
    /// Loads a selection from published releases and the indexed preference.
    ///
    /// # Errors
    /// Returns service-unavailable for database failures and not-found for an
    /// unknown explicit or configured release.
    pub async fn load(
        db: &Database,
        registry_id: i64,
        requested: Option<&str>,
        allow_all: bool,
    ) -> Result<Self, Rendered> {
        let (releases, channels, default) = futures_util::future::join3(
            db.list_releases(registry_id),
            db.list_channels(registry_id),
            db.default_browse_release(registry_id),
        )
        .await;
        Self::select_among(
            releases.map_err(|_| Rendered::ServiceUnavailable)?,
            channels.map_err(|_| Rendered::ServiceUnavailable)?,
            default
                .map_err(|_| Rendered::ServiceUnavailable)?
                .as_deref(),
            requested,
            allow_all,
        )
        .ok_or(Rendered::NotFound)
    }

    /// Selects a release without I/O, resolving commit aliases to version names.
    ///
    /// Returns `None` for unknown selections or unsupported all-release views.
    #[must_use]
    pub fn select(
        releases: Vec<ReleaseRow>,
        default: Option<&str>,
        requested: Option<&str>,
        allow_all: bool,
    ) -> Option<Self> {
        Self::select_among(releases, Vec::new(), default, requested, allow_all)
    }

    /// Selects a release, also resolving channel names to their current target.
    ///
    /// A channel alias resolves to the release its frontier names; a channel
    /// without a frontier is unknown. Returns `None` for unknown selections or
    /// unsupported all-release views.
    #[must_use]
    pub fn select_among(
        mut releases: Vec<ReleaseRow>,
        channels: Vec<ChannelSummary>,
        default: Option<&str>,
        requested: Option<&str>,
        allow_all: bool,
    ) -> Option<Self> {
        releases.sort_by(|a, b| {
            release_order(&a.semver, &b.semver).then_with(|| b.tagged_at.cmp(&a.tagged_at))
        });
        let requested = requested.map(str::trim).filter(|value| !value.is_empty());
        let all_releases = requested == Some("all");
        if all_releases && !allow_all {
            return None;
        }
        let selected = if all_releases {
            None
        } else if let Some(value) = requested.or(default) {
            Some(find_release(&releases, &channels, value)?.semver.clone())
        } else {
            releases
                .iter()
                .filter(|release| release.signer.is_some())
                .find(|release| {
                    semver::Version::parse(&release.semver)
                        .is_ok_and(|version| version.pre.is_empty())
                })
                .or_else(|| releases.iter().find(|release| release.signer.is_some()))
                .map(|release| release.semver.clone())
        };
        Some(Self {
            releases,
            channels,
            selected,
            all_releases,
            allow_all,
        })
    }

    /// Returns the selected exact version, absent for empty or all-release views.
    #[must_use]
    pub fn selected(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    /// Returns the authenticated source commit for the selected exact release.
    #[must_use]
    pub fn selected_commit(&self) -> Option<&str> {
        let selected = self.selected.as_deref()?;
        self.releases
            .iter()
            .find(|release| release.semver == selected)
            .map(|release| release.commit_oid.as_str())
    }

    /// Returns whether the user explicitly selected all releases.
    #[must_use]
    pub fn is_all(&self) -> bool {
        self.all_releases
    }

    /// Returns the selection's URL query value.
    #[must_use]
    pub fn query_value(&self) -> Option<&str> {
        if self.all_releases {
            Some("all")
        } else {
            self.selected()
        }
    }

    /// Returns releases in semantic-version order, newest first.
    #[must_use]
    pub fn releases(&self) -> &[ReleaseRow] {
        &self.releases
    }

    /// Returns channel assignments used by release catalog filters.
    pub(crate) fn channels(&self) -> &[ChannelSummary] {
        &self.channels
    }

    /// Returns the selected publication metadata.
    #[must_use]
    pub fn release(&self) -> Option<&ReleaseRow> {
        self.releases
            .iter()
            .find(|release| Some(release.semver.as_str()) == self.selected())
    }

    /// Resolves a version, commit, or channel name to a published version.
    pub(crate) fn resolve(&self, name: &str) -> Option<&str> {
        find_release(&self.releases, &self.channels, name.trim())
            .map(|release| release.semver.as_str())
    }

    /// Builds navigation preserving the selected content version.
    pub(crate) fn nav(&self, slug: &str, active: &str) -> Html {
        registry_nav_at_release(slug, active, self.query_value())
    }

    /// Returns each channel paired with the release its frontier currently names.
    ///
    /// Channels whose frontier is not a published release are omitted: the
    /// selector only offers destinations that resolve.
    #[must_use]
    pub fn channel_targets(&self) -> Vec<(&str, &str)> {
        self.channels
            .iter()
            .filter_map(|channel| {
                let raw = channel.frontier.as_deref()?;
                let normalized = normalize_release_semver(raw);
                self.releases
                    .iter()
                    .find(|release| release.semver == raw || release.semver == normalized)
                    .map(|release| (channel.name.as_str(), release.semver.as_str()))
            })
            .collect()
    }

    /// Builds the registry tabs with the release picker beside them.
    ///
    /// The release scopes every tab, so its picker sits with the tabs and stays
    /// closed. Next to a page's own filters it read as one more search box.
    /// Switching submits to `action`, which resolves the page in the new
    /// release, and preserves `filters`. Pagination and digests belong to the
    /// old selection and must not be included there.
    pub(crate) fn bar(
        &self,
        slug: &str,
        active: &str,
        action: &str,
        filters: &[(&str, &str)],
    ) -> Html {
        html! {
            div.registry-bar {
                (self.nav(slug, active))
                @if !self.releases.is_empty() { (self.picker(slug, action, filters)) }
            }
            @if self.releases.is_empty() {
                p.dim { "No releases yet." }
            } @else if self.selected.is_none() && !self.all_releases {
                p.dim { "No verified release. Choose one to inspect it." }
            }
        }
    }

    /// Renders the release picker.
    ///
    /// Any version, commit, or channel name resolves. Native suggestions keep
    /// the form usable without JavaScript; the enhanced picker lists matches
    /// from the full index.
    fn picker(&self, slug: &str, action: &str, filters: &[(&str, &str)]) -> Html {
        let channel_targets = self.channel_targets();
        let viewed_channel = channel_targets
            .iter()
            .find(|(_, target)| Some(*target) == self.selected())
            .map(|(name, _)| *name);
        let mut offered = std::collections::BTreeSet::new();
        let recent: Vec<&str> = self
            .releases
            .iter()
            .take(RECENT_RELEASES)
            .chain(self.release())
            .map(|release| release.semver.as_str())
            .filter(|version| offered.insert(*version))
            .collect();

        html! {
            details.release-picker data-release-picker {
                summary {
                    span.dim { "Release" } " "
                    strong { (self.selected().unwrap_or(if self.all_releases { "All" } else { "None" })) }
                    @if let Some(channel) = viewed_channel { " " span.release-channel { (channel) } }
                }
                div.release-menu {
                    form.release-jump method="get" action=(action) role="search" aria-label="Switch release" {
                        (hidden_inputs(filters))
                        label {
                            span.visually-hidden { "Version, channel, or commit" }
                            input type="search" name="release" data-release-jump list="release-options"
                                placeholder="Version, channel, or commit" required
                                autocomplete="off" autocapitalize="off" spellcheck="false";
                        }
                        button type="submit" { "Switch" }
                        datalist #release-options {
                            @if self.allow_all { option value="all" { "All releases" } }
                            @for (name, version) in &channel_targets { option value=(name) { (name) " → " (version) } }
                            @for version in recent { option value=(version) { (version) } }
                        }
                    }
                    div.release-suggest #release-suggestions hidden {}
                    div.release-menu-links {
                        @if let Some(version) = self.selected() {
                            a href=(release_href(slug, version)) { "About " (version) }
                        }
                        a href=(format!("/{slug}/-/releases")) { "Browse releases" }
                    }
                }
                (self.index_json())
            }
        }
    }

    /// Embeds the compact release index that powers the typed jump's typeahead.
    ///
    /// Versions only, plus channel names: a few bytes per release rather than
    /// a rendered option each, and inert data under the strict script policy.
    fn index_json(&self) -> Html {
        let channels = self
            .channel_targets()
            .into_iter()
            .map(|(name, version)| serde_json::json!({"name": name, "release": version}))
            .collect::<Vec<_>>();
        let releases = self
            .releases
            .iter()
            .map(|release| {
                serde_json::json!({
                    "version": release.semver,
                    "verified": release.signer.is_some(),
                    "prerelease": is_prerelease(&release.semver),
                })
            })
            .collect::<Vec<_>>();
        let json = serde_json::json!({"channels": channels, "releases": releases, "allow_all": self.allow_all})
            .to_string()
            .replace('<', "\\u003c");
        // `<` is encoded above, so a published value cannot end the element.
        html! { script type="application/json" data-release-index { (Html::from_already_escaped(json)) } }
    }
}

/// Finds the release a version, commit, or channel name refers to.
///
/// A channel refers to its newest target, so one without a target finds nothing.
fn find_release<'a>(
    releases: &'a [ReleaseRow],
    channels: &[ChannelSummary],
    name: &str,
) -> Option<&'a ReleaseRow> {
    let channel = channels.iter().find(|channel| channel.name == name);
    let target = match channel {
        Some(channel) => channel.frontier.as_deref()?,
        None => name,
    };
    let normalized = normalize_release_semver(target);
    releases.iter().find(|release| {
        release.semver == target || release.semver == normalized || release.commit_oid == target
    })
}

/// Orders releases by semantic precedence, newest first.
pub(crate) fn release_order(left: &str, right: &str) -> Ordering {
    match (semver::Version::parse(left), semver::Version::parse(right)) {
        (Ok(a), Ok(b)) => b.cmp(&a).then_with(|| right.cmp(left)),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => right.cmp(left),
    }
}

pub(crate) fn is_prerelease(version: &str) -> bool {
    semver::Version::parse(version).is_ok_and(|version| !version.pre.is_empty())
}

/// Builds an individual release's stable public URL.
pub(crate) fn release_href(slug: &str, version: &str) -> String {
    format!("/{slug}/-/releases/{}", urlencode(version))
}

/// Renders missing content without substituting a different release.
pub(crate) fn unavailable_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    section: &str,
    message: &str,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let body = html! {
        (context.bar(slug, section, &format!("/{slug}/-/{section}"), &[]))
        h1 { "Content unavailable" }
        p { (message) }
    };
    document(
        "Content unavailable",
        &registry_crumbs(slug, &[]),
        body,
        &state_line(status, started),
        session,
    )
}

/// Converts a retained package catalog into searchable list rows.
pub(crate) fn package_rows(packages: &[PackageToml]) -> Vec<PackageRow> {
    let mut rows = packages
        .iter()
        .map(|package| {
            let version = package.versions.iter().max_by(|a, b| {
                crate::filter::version_key(Some(&a.version))
                    .cmp(&crate::filter::version_key(Some(&b.version)))
            });
            let mut platforms = version
                .map(|version| version.platforms.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            platforms.sort();
            PackageRow {
                name: package.package.name.clone(),
                description: package.package.description.clone(),
                license: package.package.license.clone(),
                latest_version: version.map(|version| version.version.clone()),
                closure_size: version
                    .and_then(|version| {
                        platforms
                            .first()
                            .and_then(|platform| version.platforms.get(platform))
                    })
                    .map(|platform| platform.closure_size),
                platforms,
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    rows
}

/// Builds details entirely from the selected release's package manifest.
pub(crate) fn package_detail(package: &PackageToml) -> PackageDetail {
    let header = &package.package;
    let mut versions = package
        .versions
        .iter()
        .map(|version| {
            let mut platforms = version
                .platforms
                .iter()
                .map(|(name, entry)| PlatformDetail {
                    platform: name.clone(),
                    store_path: entry.store_path.clone(),
                    nar_hash: entry.nar_hash.clone(),
                    nar_size: entry.nar_size,
                    closure_size: entry.closure_size,
                    source_drv: entry.source_drv.clone(),
                    refs: entry.references.hashes().to_vec(),
                    images: entry
                        .images
                        .iter()
                        .map(|image| aos_hub_db::db::ImageDetail {
                            format: image.format.clone(),
                            store_path: image.store_path.clone(),
                            nar_hash: image.nar_hash.clone(),
                            nar_size: image.nar_size,
                            delivery: image.delivery.clone(),
                        })
                        .collect(),
                })
                .collect::<Vec<_>>();
            platforms.sort_by(|a, b| a.platform.cmp(&b.platform));
            VersionDetail {
                version: version.version.clone(),
                previous: version.previous.clone(),
                platforms,
            }
        })
        .collect::<Vec<_>>();
    versions.sort_by(|a, b| {
        crate::filter::version_key(Some(&b.version))
            .cmp(&crate::filter::version_key(Some(&a.version)))
    });
    PackageDetail {
        name: header.name.clone(),
        description: header.description.clone(),
        homepage: header.homepage.clone(),
        license: header.license.clone(),
        maintainer: header.maintainer.clone(),
        sysroot: header.sysroot,
        versions,
    }
}

/// Resolves the latest available version of each architecture in this release.
pub(crate) fn package_closures(
    catalog: &[PackageToml],
    detail: &PackageDetail,
    reverse_limit: usize,
) -> Vec<super::browse_pages::PackageClosure> {
    let mut platforms = std::collections::BTreeMap::new();

    // Versions are newest first. An architecture may only exist in an older
    // version, so choose its newest artifact independently of other platforms.
    for version in &detail.versions {
        for platform in &version.platforms {
            platforms
                .entry(&platform.platform)
                .or_insert((version, platform));
        }
    }

    platforms
        .into_values()
        .map(|(version, platform)| {
            platform_closure(catalog, &version.version, platform, reverse_limit)
        })
        .collect()
}

/// Keeps both dependency directions within one exact architecture artifact.
fn platform_closure(
    catalog: &[PackageToml],
    version: &str,
    platform: &PlatformDetail,
    reverse_limit: usize,
) -> super::browse_pages::PackageClosure {
    use super::browse_pages::{PackageClosure, ResolvedDependency};
    use std::collections::{BTreeMap, BTreeSet};

    let hash = |path: &str| {
        path.rsplit('/')
            .next()
            .and_then(|name| name.split_once('-'))
            .map(|(hash, _)| hash.to_string())
    };
    let mut owners = BTreeMap::new();
    let mut reverse = BTreeSet::new();
    let artifact_hash = hash(&platform.store_path);
    for package in catalog {
        for version in &package.versions {
            if let Some(candidate) = version.platforms.get(&platform.platform) {
                if let Some(hash) = hash(&candidate.store_path) {
                    owners.insert(hash, (&package.package.name, &version.version));
                }
                if artifact_hash
                    .as_ref()
                    .is_some_and(|hash| candidate.references.hashes().contains(hash))
                {
                    reverse.insert((package.package.name.clone(), version.version.clone()));
                }
            }
        }
    }
    let dependencies_total = platform.refs.len();
    let dependencies = platform
        .refs
        .iter()
        .take(reverse_limit)
        .map(|hash| {
            let owner = owners.get(hash);
            ResolvedDependency {
                hash: hash.clone(),
                name: owner.map(|(name, _)| (*name).clone()),
                version: owner.map(|(_, version)| (*version).clone()),
            }
        })
        .collect();
    PackageClosure {
        platform: platform.platform.clone(),
        version: version.to_string(),
        dependencies,
        dependencies_total,
        reverse_total: reverse.len(),
        reverse: reverse.into_iter().take(reverse_limit).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Builds a release-catalog artifact without involving the live package index.
    fn closure_package(
        name: &str,
        version: &str,
        platform: &str,
        hash: &str,
        refs: &[&str],
    ) -> PackageToml {
        serde_json::from_value(serde_json::json!({
            "package": {"name": name, "description": "", "license": "MIT", "maintainer": ""},
            "versions": [{"version": version, "platforms": {(platform): {
                "store_path": format!("/aos/store/{hash}-{name}"),
                "closure_size": 1,
                "source_drv": "",
                "source_nar_hash": "",
                "references": refs
            }}}]
        }))
        .unwrap()
    }

    #[test]
    fn dependency_neighborhoods_use_each_architectures_latest_artifact() {
        let mut package = closure_package("app", "2.0.0", "x86_64-linux", "rootx", &["shared"]);
        package.versions.extend(
            closure_package(
                "app",
                "1.0.0",
                "aarch64-linux",
                "rootarm",
                &["shared", "outside"],
            )
            .versions,
        );
        package.versions.extend(
            closure_package("app", "1.0.0", "x86_64-linux", "oldroot", &["stale"]).versions,
        );
        package
            .versions
            .extend(closure_package("app", "1.0.0", "riscv64-linux", "rootriscv", &[]).versions);
        let catalog = vec![
            package.clone(),
            closure_package("lib-x86", "3.0.0", "x86_64-linux", "shared", &[]),
            closure_package("lib-arm", "4.0.0", "aarch64-linux", "shared", &[]),
            closure_package("tool-x86", "1.0.0", "x86_64-linux", "toolx", &["rootx"]),
            closure_package("other-x86", "1.0.0", "x86_64-linux", "otherx", &["rootx"]),
            closure_package(
                "tool-arm",
                "1.0.0",
                "aarch64-linux",
                "toolarm",
                &["rootarm"],
            ),
            closure_package(
                "wrong-architecture",
                "1.0.0",
                "aarch64-linux",
                "wrong",
                &["rootx"],
            ),
        ];

        let closures = package_closures(&catalog, &package_detail(&package), 1);

        assert_eq!(closures.len(), 3);
        let arm = &closures[0];
        assert_eq!((&*arm.platform, &*arm.version), ("aarch64-linux", "1.0.0"));
        assert_eq!(arm.dependencies_total, 2);
        assert_eq!(arm.dependencies.len(), 1);
        assert_eq!(arm.dependencies[0].name.as_deref(), Some("lib-arm"));
        assert_eq!(arm.reverse, vec![("tool-arm".into(), "1.0.0".into())]);

        let riscv = &closures[1];
        assert_eq!(riscv.platform, "riscv64-linux");
        assert!(riscv.dependencies.is_empty());
        assert!(riscv.reverse.is_empty());

        let x86 = &closures[2];
        assert_eq!((&*x86.platform, &*x86.version), ("x86_64-linux", "2.0.0"));
        assert_eq!(x86.dependencies.len(), 1);
        assert_eq!(x86.dependencies[0].name.as_deref(), Some("lib-x86"));
        assert_eq!(x86.reverse_total, 2);
        assert_eq!(x86.reverse.len(), 1);
    }

    fn release(version: &str, commit: &str, verified: bool) -> ReleaseRow {
        ReleaseRow {
            semver: version.into(),
            tag_oid: format!("tag-{version}"),
            commit_oid: commit.into(),
            signer: verified.then(|| "signer".into()),
            tagged_at: Some(1),
            pack_present: true,
        }
    }

    #[test]
    fn initial_selection_uses_all_published_versions_and_respects_explicit_context() {
        let releases = vec![
            release("1.9.0", "main", true),
            release("1.10.0", "maintenance-branch", true),
            release("2.0.0-rc.1", "preview", true),
            release("9.0.0", "unverified", false),
        ];
        let selected = ReleaseContext::select(releases.clone(), None, None, false).unwrap();
        assert_eq!(selected.selected(), Some("1.10.0"));
        assert_eq!(selected.selected_commit(), Some("maintenance-branch"));
        assert_eq!(
            selected
                .releases()
                .iter()
                .map(|release| release.semver.as_str())
                .collect::<Vec<_>>(),
            vec!["9.0.0", "2.0.0-rc.1", "1.10.0", "1.9.0"]
        );
        assert_eq!(
            ReleaseContext::select(releases.clone(), Some("1.9.0"), None, false)
                .unwrap()
                .selected(),
            Some("1.9.0")
        );
        assert_eq!(
            ReleaseContext::select(releases.clone(), Some("1.9.0"), Some("preview"), false)
                .unwrap()
                .selected(),
            Some("2.0.0-rc.1")
        );
        assert!(ReleaseContext::select(releases.clone(), Some("missing"), None, false).is_none());
        assert!(ReleaseContext::select(releases.clone(), None, Some("HEAD"), false).is_none());
        assert!(ReleaseContext::select(releases.clone(), None, Some("all"), false).is_none());
        assert!(
            ReleaseContext::select(releases, None, Some("all"), true)
                .unwrap()
                .is_all()
        );
        let preview = ReleaseContext::select(
            vec![release("2.0.0-rc.1", "preview", true)],
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(preview.selected(), Some("2.0.0-rc.1"));
    }

    fn channel(name: &str, frontier: Option<&str>) -> ChannelSummary {
        ChannelSummary {
            name: name.into(),
            frontier: frontier.map(str::to_string),
            partitions: vec![None; 256],
        }
    }

    #[test]
    fn channel_names_resolve_to_their_current_target_or_nothing() {
        let releases = vec![
            release("1.9.0", "main", true),
            release("1.10.0", "maintenance-branch", true),
            release("2.0.0-rc.1", "preview", true),
        ];
        let channels = vec![
            channel("stable", Some("1.9.0")),
            channel("beta", Some("2.0.0-rc.1")),
            channel("staged", None),
            channel("dangling", Some("3.0.0")),
        ];
        let stable = ReleaseContext::select_among(
            releases.clone(),
            channels.clone(),
            None,
            Some("stable"),
            false,
        )
        .unwrap();
        assert_eq!(stable.selected(), Some("1.9.0"));
        assert_eq!(
            stable.channel_targets(),
            vec![("stable", "1.9.0"), ("beta", "2.0.0-rc.1")]
        );
        assert!(
            ReleaseContext::select_among(
                releases.clone(),
                channels.clone(),
                None,
                Some("staged"),
                false
            )
            .is_none()
        );
        assert!(
            ReleaseContext::select_among(
                releases.clone(),
                channels.clone(),
                None,
                Some("dangling"),
                false
            )
            .is_none()
        );
        assert_eq!(
            ReleaseContext::select_among(releases, channels, Some("beta"), None, false)
                .unwrap()
                .selected(),
            Some("2.0.0-rc.1")
        );
    }

    #[test]
    fn selector_offers_channels_and_recent_releases_instead_of_every_tag() {
        let mut releases = (0..120)
            .map(|index| release(&format!("1.{index}.0"), &format!("commit-{index}"), true))
            .collect::<Vec<_>>();
        releases.push(release("0.1.0", "ancient", true));
        let channels = vec![channel("stable", Some("1.100.0"))];
        let context = ReleaseContext::select_among(
            releases.clone(),
            channels.clone(),
            None,
            Some("0.1.0"),
            false,
        )
        .unwrap();
        let html = context
            .bar("org/main", "docs", "/org/main/-/docs", &[("root", "abc")])
            .into_string();
        assert_eq!(html.matches("<option ").count(), 12, "{html}");
        assert!(html.contains("<option value=\"stable\">stable → 1.100.0</option>"));
        assert!(html.contains("<option value=\"1.119.0\">1.119.0</option>"));
        assert!(html.contains("<option value=\"0.1.0\">0.1.0</option>"));
        assert_eq!(html.matches("<details class=\"release-picker\"").count(), 1);
        assert_eq!(html.matches("<form ").count(), 1);
        assert_eq!(html.matches("type=\"submit\"").count(), 1);
        assert!(!html.contains("<select"));
        assert!(html.contains("name=\"release\" data-release-jump"));
        assert!(html.contains("Browse releases"));
        assert!(html.contains("<strong>0.1.0</strong>"));
        assert!(html.contains("href=\"/org/main/-/releases/0.1.0\">About 0.1.0</a>"));
        assert!(html.contains("\"channels\":[{\"name\":\"stable\",\"release\":\"1.100.0\"}]"));
        assert!(html.contains("<input type=\"hidden\" name=\"root\" value=\"abc\">"));
        assert_eq!(html.matches("name=\"root\" value=\"abc\"").count(), 1);

        let current = ReleaseContext::select_among(releases, channels, None, Some("stable"), false)
            .unwrap()
            .bar("org/main", "docs", "/org/main/-/docs", &[])
            .into_string();
        assert!(
            current
                .contains("<strong>1.100.0</strong> <span class=\"release-channel\">stable</span>")
        );
    }

    #[test]
    fn navigation_and_initial_redirect_preserve_exact_release_and_filters() {
        let context =
            ReleaseContext::select(vec![release("1.2.3", "branch", true)], None, None, false)
                .unwrap();
        let query = super::super::browse::BrowseQuery::parse(Some(
            "filter=license%20%3D%3D%20MIT&sort=name&dir=asc&page=2",
        ));
        let Some(Rendered::TemporaryRedirect(location)) =
            query.pin_release("/org/main/-/packages", &context)
        else {
            panic!("pin initial release");
        };
        assert!(location.contains("release=1.2.3"));
        assert!(location.contains("page=2"));
        assert!(location.contains("filter=license+%3D%3D+MIT"));
        let nav = context.nav("org/main", "docs").into_string();
        for tab in ["packages", "docs", "images", "containers"] {
            assert!(nav.contains(&format!("/{tab}?release=1.2.3")));
        }
        assert!(nav.contains("/-/releases\""));
        assert!(!nav.contains("HEAD"));
    }

    #[test]
    fn prefixed_channel_frontiers_and_release_queries_resolve_to_bare_semver() {
        let releases = vec![release("2026.12.0-dev.1", "commit-dev-1", true)];
        let channels = vec![channel("edge", Some("release-2026.12.0-dev.1"))];

        let by_channel = ReleaseContext::select_among(
            releases.clone(),
            channels.clone(),
            None,
            Some("edge"),
            false,
        )
        .unwrap();
        assert_eq!(by_channel.selected(), Some("2026.12.0-dev.1"));
        assert_eq!(
            by_channel.channel_targets(),
            vec![("edge", "2026.12.0-dev.1")]
        );

        let by_prefixed_release = ReleaseContext::select_among(
            releases,
            channels,
            None,
            Some("release-2026.12.0-dev.1"),
            false,
        )
        .unwrap();
        assert_eq!(by_prefixed_release.selected(), Some("2026.12.0-dev.1"));
        assert_eq!(normalize_release_semver("release-"), "release-");
        assert_eq!(normalize_release_semver("aos-"), "aos-");
    }
}
