//! Container pages: pull a published image and inspect what it contains.
//!
//! These pages expose only what clients can already download. Upload sessions,
//! retention, garbage collection, and changes stay in the management pages.

use std::collections::BTreeSet;

use aos_hub_db::db::{
    IndexStatus, OciAdminManifestRecord, OciAdminPlatformRecord, OciAdminRepositoryRecord,
    OciAdminTagRecord, RegistryRecord, ReleaseContainerRow,
};
use aos_hub_model::clock::Instant;
use aos_oci_types::RepositoryName;
use maud::{Html, html};

use crate::web::browse::BrowseQuery;
use crate::web::browse_pages::{
    catalog_select, clear_link, crumb, document, hash, hidden_inputs, pager_nav, query_string,
    registry_crumbs, registry_nav_at_release, state_line,
};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::release_browse::{
    ReleaseContext, normalize_release_semver, release_href, release_order,
};
use crate::web::render::human_size;

/// Containers per page of the release catalog.
const CONTAINERS_PER_PAGE: usize = 25;

fn repository_href(slug: &str, repository: &RepositoryName) -> String {
    format!(
        "/{slug}/-/containers/repository?repository={}",
        urlencode(repository.as_str())
    )
}

fn manifest_href(slug: &str, repository: &RepositoryName, digest: &str) -> String {
    format!(
        "/{slug}/-/containers/manifest?repository={}&digest={}",
        urlencode(repository.as_str()),
        urlencode(digest)
    )
}

fn tag_href(slug: &str, repository: &RepositoryName, tag: &str) -> String {
    format!(
        "/{slug}/-/containers/tag?repository={}&tag={}",
        urlencode(repository.as_str()),
        urlencode(tag)
    )
}

/// Renders the switcher between release-pinned containers and OCI repositories.
fn container_view_bar(slug: &str, active: &str) -> Html {
    html! {
        nav.target-picker aria-label="Container view" {
            a href=(format!("/{slug}/-/containers")) aria-current=[(active == "release").then_some("true")] { "Release images" }
            a href=(format!("/{slug}/-/containers/repositories")) aria-current=[(active == "repositories").then_some("true")] { "Repositories" }
        }
    }
}

/// Trims a filter and drops it when blank, as an unfiltered menu submits.
fn filter_value(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Renders containers from signed release roots, independently of mutable tags.
#[allow(clippy::too_many_arguments)]
pub(crate) fn release_index(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    containers: &[ReleaseContainerRow],
    authority: Option<&str>,
    browse: &BrowseQuery,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let path = format!("/{slug}/-/containers");
    let query = filter_value(&browse.q);
    let channel = filter_value(&browse.channel);
    let architecture = filter_value(&browse.architecture);
    let release = context.query_value().unwrap_or_default();

    let needle = query.unwrap_or_default().to_lowercase();
    let mut matches: Vec<_> = containers
        .iter()
        .filter(|container| {
            let in_release =
                context.is_all() || context.selected() == Some(container.release.as_str());
            let in_channel = channel.is_none_or(|channel| {
                release_channels(context, &container.release).contains(&channel)
            });
            let runs_on = architecture.is_none_or(|architecture| {
                container
                    .architectures
                    .iter()
                    .any(|value| value == architecture)
            });
            let mentions = [container.repository.as_str(), &container.package]
                .into_iter()
                .any(|text| text.to_lowercase().contains(&needle));
            in_release && in_channel && runs_on && mentions
        })
        .collect();
    matches.sort_by(|left, right| {
        release_order(&left.release, &right.release)
            .then_with(|| left.repository.as_str().cmp(right.repository.as_str()))
            .then_with(|| left.package.cmp(&right.package))
    });

    let pager = Pager::new(browse.page_number(), CONTAINERS_PER_PAGE, matches.len());
    let page = pager.slice(&matches);
    let kept: Vec<(&str, &str)> = [
        ("q", query),
        ("channel", channel),
        ("architecture", architecture),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();
    let page_query = query_string(&[
        ("release", Some(release)),
        ("q", query),
        ("channel", channel),
        ("architecture", architecture),
    ]);

    let body = html! {
        (context.bar(slug, "containers", &path, &kept))
        h1 { "Containers" }
        (container_view_bar(slug, "release"))
        (release_filters(&path, context, containers, browse))

        @if page.is_empty() {
            (ui::empty(
                "No containers match these filters.",
                Some(html! { a href=(format!("{path}/repositories")) { "Browse repositories" } }),
            ))
        } @else {
            // Rows are sorted by release, so each group is one contiguous run.
            @for group in page.chunk_by(|left, right| left.release == right.release) {
                section.release-group {
                    @if context.is_all() {
                        h2 { a href=(release_href(slug, &group[0].release)) { "Release " (group[0].release) } }
                    }
                    @for container in group { (release_container(slug, context, container, authority)) }
                }
            }
            (pager_nav(pager, &path, &page_query))
        }
    };

    document(
        "Containers",
        &registry_crumbs(slug, &[crumb("Containers")]),
        body,
        &state_line(status, started),
        session,
    )
}

/// Lists the channels that currently give `release` to any machine.
fn release_channels<'a>(context: &'a ReleaseContext, release: &str) -> Vec<&'a str> {
    let normalized = normalize_release_semver(release);
    context
        .channels()
        .iter()
        .filter(|channel| {
            channel
                .frontier
                .iter()
                .chain(channel.partitions.iter().flatten())
                .any(|target| normalize_release_semver(target) == normalized)
        })
        .map(|channel| channel.name.as_str())
        .collect()
}

fn release_filters(
    path: &str,
    context: &ReleaseContext,
    containers: &[ReleaseContainerRow],
    browse: &BrowseQuery,
) -> Html {
    let release = context.query_value().unwrap_or_default();
    let architectures: Vec<_> = containers
        .iter()
        .flat_map(|container| &container.architectures)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|value| (value.clone(), value.clone()))
        .collect();
    let channels: Vec<_> = context
        .channels()
        .iter()
        .map(|channel| (channel.name.clone(), channel.name.clone()))
        .collect();
    html! {
        form.catalog-filters method="get" action=(path) role="search" aria-label="Search containers" {
            (hidden_inputs(&[("release", release)]))
            div.catalog-search {
                label {
                    "Search"
                    input type="search" name="q" value=(filter_value(&browse.q).unwrap_or_default())
                        placeholder="Package or repository";
                }
                button type="submit" { "Search" }
                (clear_link(path, Some(release)))
            }
            div.catalog-filter-fields {
                (catalog_select("channel", "Channel", "All channels", &channels, filter_value(&browse.channel)))
                (catalog_select("architecture", "Architecture", "All architectures", &architectures, filter_value(&browse.architecture)))
            }
        }
    }
}

fn release_container(
    slug: &str,
    context: &ReleaseContext,
    container: &ReleaseContainerRow,
    authority: Option<&str>,
) -> Html {
    let digest = container.digest.to_string();
    let href = format!(
        "{}&release={}",
        manifest_href(slug, &container.repository, &digest),
        urlencode(&container.release)
    );
    let channels = release_channels(context, &container.release);
    let reference = distribution_reference(authority, &container.repository)
        .map(|base| format!("{base}@{digest}"));
    html! {
        article.container-card {
            h3 { a href=(href) { (container.package) } }
            p.dim {
                (container.repository) " · release "
                a href=(release_href(slug, &container.release)) { (container.release) }
                @if !channels.is_empty() { " · channel " (channels.join(", ")) }
                @if !container.architectures.is_empty() { " · " (container.architectures.join(", ")) }
            }
            (pull_commands(reference.as_deref()))
            p { a href=(href) { "Platforms and details →" } }
        }
    }
}

fn distribution_reference(authority: Option<&str>, repository: &RepositoryName) -> Option<String> {
    authority.map(|authority| format!("{authority}/{repository}"))
}

/// Renders the link to the next page of a cursor-paginated list.
fn next_page(href: &str, cursor: Option<&str>) -> Html {
    let separator = if href.contains('?') { '&' } else { '?' };
    let next = cursor.map(|cursor| format!("{href}{separator}cursor={}", urlencode(cursor)));
    ui::pager(None, next.as_deref())
}

/// Renders the pull command for each client, or says why there is none.
fn pull_commands(reference: Option<&str>) -> Html {
    let Some(reference) = reference else {
        return html! {
            p.dim { "No ready OCI delivery route configured." }
        };
    };
    let clients = [
        ("Docker", format!("docker pull {reference}")),
        ("nerdctl", format!("nerdctl pull {reference}")),
        ("AOS", format!("aos container pull {reference}")),
    ];
    html! {
        div.command-list {
            @for (client, command) in clients {
                div.container-pull-command { span.command-client { (client) } (ui::copyable(&command)) }
            }
        }
    }
}

fn platform_table(platforms: &[OciAdminPlatformRecord]) -> Html {
    html! {
        h2 { "Runnable platforms" }
        div.table-scroll role="region" aria-label="Runnable platforms" tabindex="0" {
            table {
                thead { tr {
                    th scope="col" { "Platform" }
                    th scope="col" { "AOS system" }
                    th scope="col" { "Manifest" }
                    th scope="col" { "Layers" }
                    th scope="col" { "Download" }
                    th scope="col" { "Unpacked" }
                } }
                tbody { @for entry in platforms {
                    tr {
                        td {
                            (entry.platform.os) "/" (entry.platform.architecture)
                            @if let Some(variant) = &entry.platform.variant { "/" (variant) }
                        }
                        td { (entry.aos_system) }
                        td { (hash(&entry.manifest_digest.to_string())) }
                        td { (entry.layer_count) }
                        td { (human_size(entry.compressed_byte_size)) }
                        td { (human_size(entry.unpacked_byte_size)) }
                    }
                } }
            }
        }
        @if platforms.is_empty() { p.dim { "No runnable platforms." } }
    }
}

fn manifest_summary(manifest: &OciAdminManifestRecord) -> Html {
    ui::facts(&[
        ("Digest", html! { code { (manifest.digest.to_string()) } }),
        ("Media type", html! { (manifest.media_type.as_str()) }),
        ("Size", html! { (human_size(manifest.byte_size)) }),
        ("Layers", html! { (manifest.layer_count) }),
        ("Child manifests", html! { (manifest.child_count) }),
        (
            "Config",
            html! {
                @match manifest.config_digest {
                    Some(digest) => code { (digest.to_string()) },
                    None => span.dim { "None" },
                }
            },
        ),
    ])
}

/// Renders the container repositories of one registry.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn repository_index(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    repositories: &[OciAdminRepositoryRecord],
    authority: Option<&str>,
    query: Option<&str>,
    next_cursor: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let path = format!("/{slug}/-/containers/repositories");
    let is_filtered = query.is_some_and(|value| !value.trim().is_empty());

    let body = html! {
        (registry_nav_at_release(slug, "containers", None))
        h1 { "Container repositories" }
        (container_view_bar(slug, "repositories"))
        form.filter-form method="get" action=(path) role="search" {
            label { "Prefix " input name="q" value=(query.unwrap_or_default()) autocomplete="off"; }
            " " button type="submit" { "Filter" }
        }
        @if repositories.is_empty() && is_filtered {
            (ui::empty(
                "No matching repositories",
                Some(html! { a href=(path) { "Show all repositories" } }),
            ))
        } @else if repositories.is_empty() {
            (ui::empty(
                "No container repositories",
                None,
            ))
        } @else {
            div.table-scroll role="region" aria-label="Container repositories" tabindex="0" {
                table {
                    thead { tr {
                        th scope="col" { "Repository" }
                        th scope="col" { "Description" }
                        th scope="col" { "Tags" }
                        th scope="col" { "Size" }
                        th scope="col" { "Reference" }
                    } }
                    tbody { @for repository in repositories {
                        tr {
                            td { a href=(repository_href(slug, &repository.name)) { (repository.name) } }
                            td { (repository.description) }
                            td { (repository.tag_count) }
                            td { (human_size(repository.compressed_byte_size)) }
                            td { @match distribution_reference(authority, &repository.name) {
                                Some(reference) => code { (reference) },
                                None => span.dim { "No route" },
                            } }
                        }
                    } }
                }
            }
        }
        (next_page(&match query {
            Some(query) => format!("{path}?q={}", urlencode(query)),
            None => path.clone(),
        }, next_cursor))
    };
    document(
        &format!("{slug} containers"),
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/containers"), "Containers".into()),
                crumb("Repositories"),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

/// Renders one repository: how to pull it, then its current tags.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn repository(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    repository: &OciAdminRepositoryRecord,
    tags: &[OciAdminTagRecord],
    authority: Option<&str>,
    next_cursor: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let name = &repository.name;
    let base = distribution_reference(authority, name);

    let body = html! {
        (registry_nav_at_release(slug, "containers", None))
        h1 { "Container repository " (name) }
        @if !repository.description.is_empty() { p.lede { (repository.description) } }
        p.dim {
            (repository.tag_count) " tags · " (repository.manifest_count) " manifests · "
            (human_size(repository.compressed_byte_size))
        }
        @if let Some(tag) = tags.first() {
            h2 { "Pull a published image" }
            p.dim {
                "Tag " a href=(tag_href(slug, name, tag.name.as_str())) { (tag.name) } " (pinned by digest):"
            }
            (pull_commands(base.map(|base| format!("{base}@{}", tag.digest)).as_deref()))
        }
        h2 { "Tags" }
        @if tags.is_empty() {
            p.dim { "No tags are published." }
        } @else {
            (tag_table(slug, name, tags))
        }
        (next_page(&repository_href(slug, name), next_cursor))
    };
    document(
        name.as_str(),
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/containers"), "Containers".into()),
                crumb(name.as_str()),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

fn tag_table(slug: &str, repository: &RepositoryName, tags: &[OciAdminTagRecord]) -> Html {
    html! {
        div.table-scroll role="region" aria-label="Tags" tabindex="0" {
            table {
                thead { tr {
                    th scope="col" { "Tag" }
                    th scope="col" { "Digest" }
                    th scope="col" { "Updated" }
                    th scope="col" { "Follows" }
                } }
                tbody { @for tag in tags {
                    @let digest = tag.digest.to_string();
                    tr {
                        td { a href=(tag_href(slug, repository, tag.name.as_str())) { (tag.name) } }
                        td { a href=(manifest_href(slug, repository, &digest)) { code { (digest) } } }
                        td { (ui::time(tag.updated_at)) }
                        td { (tag_source(tag)) }
                    }
                } }
            }
        }
    }
}

/// Says what decides where a tag points.
fn tag_source(tag: &OciAdminTagRecord) -> String {
    match (&tag.release, &tag.channel) {
        (_, Some(channel)) => format!("Channel {channel}"),
        (Some(release), None) => format!("Release {release}"),
        (None, None) => ui::humanize(&tag.ownership_kind),
    }
}

/// Renders one tag: pull commands, contents, and platforms.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn tag(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    repository: &RepositoryName,
    tag: &OciAdminTagRecord,
    manifest: &OciAdminManifestRecord,
    platforms: &[OciAdminPlatformRecord],
    authority: Option<&str>,
    next_cursor: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let base = distribution_reference(authority, repository);
    let tag_reference = base.as_ref().map(|base| format!("{base}:{}", tag.name));
    let digest_reference = base.as_ref().map(|base| format!("{base}@{}", tag.digest));

    let body = html! {
        (registry_nav_at_release(slug, "containers", None))
        h1 { (repository) ":" (tag.name) }
        p.dim { "Follows: " (tag_source(tag)) " · updated " (ui::time(tag.updated_at)) }

        h2 { "Pull by tag" }
        (pull_commands(tag_reference.as_deref()))
        h2 { "Pull by digest" }
        (pull_commands(digest_reference.as_deref()))

        (platform_table(platforms))
        (next_page(&tag_href(slug, repository, tag.name.as_str()), next_cursor))
        h2 { "Manifest" }
        (manifest_summary(manifest))
    };
    document(
        &format!("{repository}:{}", tag.name),
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/containers"), "Containers".into()),
                (repository_href(slug, repository), repository.to_string()),
                crumb(tag.name.as_str()),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

/// Renders one immutable manifest and the platforms it runs on.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn manifest(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    repository: &RepositoryName,
    manifest: &OciAdminManifestRecord,
    platforms: &[OciAdminPlatformRecord],
    authority: Option<&str>,
    next_cursor: Option<&str>,
    context: Option<&ReleaseContext>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let digest = manifest.digest.to_string();
    let reference =
        distribution_reference(authority, repository).map(|base| format!("{base}@{digest}"));
    let mut this_page = manifest_href(slug, repository, &digest);
    if let Some(release) = context.and_then(ReleaseContext::selected) {
        this_page.push_str(&format!("&release={}", urlencode(release)));
    }

    let body = html! {
        @match context {
            Some(context) => (context.bar(
                slug,
                "containers",
                &format!("/{slug}/-/containers/repository"),
                &[("repository", repository.as_str())],
            )),
            None => (registry_nav_at_release(slug, "containers", None)),
        }
        h1 { (repository) }
        h2 { "Pull" }
        (pull_commands(reference.as_deref()))
        (platform_table(platforms))
        (next_page(&this_page, next_cursor))
        details { summary { "Details" } (manifest_summary(manifest)) }
    };
    let containers_crumb_href = match context.and_then(ReleaseContext::selected) {
        Some(release) => format!("/{slug}/-/containers?release={}", urlencode(release)),
        None => format!("/{slug}/-/containers"),
    };
    document(
        "container manifest",
        &registry_crumbs(
            slug,
            &[
                (containers_crumb_href, "Containers".into()),
                (repository_href(slug, repository), repository.to_string()),
                crumb(&digest.chars().take(19).collect::<String>()),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_db::db::{ChannelSummary, ReleaseRow};
    use aos_oci_types::{MediaType, Sha256Digest, Tag};

    fn test_registry() -> RegistryRecord {
        RegistryRecord {
            id: 1,
            stable_id: "registry:test".into(),
            scope_key: "registry:test".into(),
            owner_scope_key: "instance".into(),
            slug: "demo".into(),
            trust_keys: vec![],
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

    #[test]
    fn release_filters_match_channel_partitions_and_platforms_before_paging() {
        let registry = test_registry();
        let releases = ["1.0.0", "2.0.0", "3.0.0"]
            .into_iter()
            .map(|version| ReleaseRow {
                semver: version.into(),
                tag_oid: format!("tag-{version}"),
                commit_oid: format!("commit-{version}"),
                signer: Some("signer".into()),
                tagged_at: Some(1),
                pack_present: true,
            })
            .collect();
        let context = ReleaseContext::select_among(
            releases,
            vec![ChannelSummary {
                name: "stable".into(),
                frontier: Some("2.0.0".into()),
                partitions: vec![Some("1.0.0".into())],
            }],
            None,
            Some("all"),
            true,
        )
        .unwrap();
        let mut containers = (0..30)
            .map(|index| ReleaseContainerRow {
                release: "1.0.0".into(),
                repository: RepositoryName::parse(&format!("web{index:02}")).unwrap(),
                package: format!("web{index:02}"),
                digest: Sha256Digest::digest(format!("root-{index}").as_bytes()),
                architectures: vec!["amd64".into(), "arm64".into()],
            })
            .collect::<Vec<_>>();
        let mut unrelated = containers[0].clone();
        unrelated.release = "3.0.0".into();
        unrelated.package = "web-excluded-channel".into();
        containers.push(unrelated);
        let mut other_architecture = containers[0].clone();
        other_architecture.release = "2.0.0".into();
        other_architecture.package = "web-excluded-architecture".into();
        other_architecture.architectures = vec!["arm64".into()];
        containers.push(other_architecture);

        let render = |query: &BrowseQuery| {
            release_index(
                &registry,
                None,
                &context,
                &containers,
                Some("oci.example"),
                query,
                Instant::now(),
                &SessionIndicator::default(),
            )
        };
        let mut query = BrowseQuery {
            release: Some("all".into()),
            q: Some("web".into()),
            channel: Some("stable".into()),
            architecture: Some("amd64".into()),
            ..BrowseQuery::default()
        };
        let first = render(&query);
        assert_eq!(first.matches("Platforms and details →").count(), 25);
        assert!(!first.contains("web-excluded"));
        assert!(first.contains("channel=stable&amp;architecture=amd64"));
        assert!(first.contains("<option value=\"amd64\" selected>amd64</option>"));
        assert!(first.contains("<option value=\"stable\" selected>stable</option>"));
        assert!(first.contains("/demo/-/containers?release=all\">Clear filters</a>"));

        query.page = Some(2);
        assert_eq!(render(&query).matches("Platforms and details →").count(), 5);
        query.architecture = Some("unknown".into());
        assert!(render(&query).contains("No containers match these filters."));
        query.architecture = None;
        query.channel = Some("unknown".into());
        assert!(render(&query).contains("No containers match these filters."));
    }

    #[test]
    fn repository_pull_uses_a_published_digest_and_never_assumes_latest() {
        let registry = test_registry();
        let record = OciAdminRepositoryRecord {
            id: 1,
            registry_id: 1,
            name: RepositoryName::parse("systems/minimal").unwrap(),
            description: String::new(),
            inherited_visibility: "public".into(),
            lifecycle_state: "active".into(),
            resource_version: 1,
            metadata_resource_version: 1,
            manifest_count: 1,
            compressed_byte_size: 1,
            unique_byte_size: 1,
            tag_count: 1,
            created_at: 0,
            updated_at: 0,
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        let tags = [OciAdminTagRecord {
            name: Tag::parse("2026.09").unwrap(),
            digest: Sha256Digest::parse(&digest).unwrap(),
            media_type: MediaType::OciImageManifest,
            ownership_kind: "release".into(),
            release: Some("2026.09".into()),
            channel: None,
            resource_version: 1,
            created_at: 0,
            updated_at: 0,
        }];
        let render = |tags: &[OciAdminTagRecord], authority| {
            repository(
                &registry,
                None,
                &record,
                tags,
                authority,
                None,
                Instant::now(),
                &SessionIndicator::default(),
            )
        };
        let html = render(&tags, Some("oci.example"));
        for client in ["docker", "nerdctl", "aos container"] {
            assert!(html.contains(&format!(
                "{client} pull oci.example/systems/minimal@{digest}"
            )));
        }
        assert!(!html.contains("pull oci.example/systems/minimal</code>"));
        assert!(!html.contains(":latest"));
        assert!(
            html.find("<h2>Pull a published image</h2>").unwrap()
                < html.find("<h2>Tags</h2>").unwrap()
        );
        let empty = render(&[], Some("oci.example"));
        assert!(empty.contains("No tags are published"));
        assert!(!empty.contains("docker pull"));
        let unavailable = render(&tags, None);
        assert!(unavailable.contains("No ready OCI delivery route"));
        assert!(!unavailable.contains("docker pull"));
    }

    #[test]
    fn prefixed_channel_assignments_match_bare_semver_containers_and_badges() {
        let registry = test_registry();
        let context = ReleaseContext::select_among(
            vec![aos_hub_db::db::ReleaseRow {
                semver: "2026.12.0-dev.1".into(),
                tag_oid: "tag".into(),
                commit_oid: "commit".into(),
                signer: Some("signer".into()),
                tagged_at: Some(1),
                pack_present: true,
            }],
            vec![aos_hub_db::db::ChannelSummary {
                name: "edge".into(),
                frontier: Some("release-2026.12.0-dev.1".into()),
                partitions: vec![Some("release-2026.12.0-dev.1".into()); 256],
            }],
            None,
            Some("all"),
            true,
        )
        .unwrap();
        let containers = vec![ReleaseContainerRow {
            release: "2026.12.0-dev.1".into(),
            package: "demo-app".into(),
            repository: RepositoryName::parse("apps/demo").unwrap(),
            digest: Sha256Digest::digest(b"apps-demo-root"),
            architectures: vec!["amd64".into()],
        }];

        let html = release_index(
            &registry,
            None,
            &context,
            &containers,
            Some("oci.example"),
            &BrowseQuery {
                release: Some("all".into()),
                channel: Some("edge".into()),
                ..BrowseQuery::default()
            },
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert!(html.contains("apps/demo"), "{html}");
        assert!(html.contains("· channel edge"), "{html}");
        assert!(!html.contains("No containers match these filters."));
        // Filter form carries explicit action so rendering from /-/containers/repository
        // never submits back to /-/containers/repository without ?repository=.
        assert!(html.contains("action=\"/demo/-/containers\""));
    }
}
