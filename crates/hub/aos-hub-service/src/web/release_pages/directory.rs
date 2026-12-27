//! The registry-wide list of releases.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::db::{ChannelSummary, IndexStatus, RegistryRecord, ReleaseRow};
use aos_hub_model::clock::Instant;
use aos_registry_format::support::{Date, SupportKind, SupportPolicy};
use maud::{Html, html};

use super::trains::{ReleaseStatus, support_board, train_of};
use super::{ReleaseContents, channel_participation, content_sections};
use crate::web::browse::BrowseQuery;
use crate::web::browse_pages::{
    LIST_PER_PAGE, crumb, document, pager_nav, registry_crumbs, state_line,
};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::release_browse::{ReleaseContext, release_href};

/// Newest releases offered as suggestions in the comparison form.
const COMPARE_SUGGESTIONS: usize = 50;

/// Renders the release directory: supported trains, filters, and every release.
#[allow(clippy::too_many_arguments)]
pub(crate) fn releases_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    contents: &BTreeMap<String, ReleaseContents>,
    channels: &[ChannelSummary],
    query: &BrowseQuery,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let policy = status.and_then(|status| status.support.as_ref());
    let today = Date::from_unix(aos_hub_model::clock::now_unix_secs());
    let releases = context.releases();
    let matching = filter_releases(releases, query, policy);
    let pager = Pager::new(query.page_number(), LIST_PER_PAGE, matching.len());

    let body = html! {
        (context.nav(slug, "releases"))
        h1 { "Releases" }
        @if releases.is_empty() {
            (ui::empty(
                "No releases published",
                None,
            ))
        } @else {
            h2 { "Supported" }
            (support_board(slug, releases, channels, policy, today))

            h2 { "All releases" }
            (filter_form(slug, releases, query, policy))
            @if matching.len() != releases.len() {
                p.dim { (matching.len()) " of " (releases.len()) " releases match." }
            }
            @if matching.is_empty() {
                p.dim { "No matching releases." }
            } @else {
                (release_table(slug, pager.slice(&matching), contents, channels))
                (pager_nav(pager, &format!("/{slug}/-/releases"), &filter_query(query)))
            }
            @if releases.len() > 1 { (compare_form(slug, releases)) }
        }
    };

    document(
        "Releases",
        &registry_crumbs(slug, &[crumb("Releases")]),
        body,
        &state_line(status, started),
        session,
    )
}

fn release_table(
    slug: &str,
    releases: &[&ReleaseRow],
    contents: &BTreeMap<String, ReleaseContents>,
    channels: &[ChannelSummary],
) -> Html {
    let not_indexed = ReleaseContents::default();
    html! {
        // The directory must fit the page: wrapped cells beat a hidden
        // horizontal scroll that clips the channel column.
        div.release-directory {
            div.table-scroll role="region" aria-label="Releases" tabindex="0" {
                table {
                    thead { tr {
                        th scope="col" { "Release" }
                        th scope="col" { "Published" }
                        th scope="col" { "Contents" }
                        th scope="col" { "Current channels" }
                    } }
                    tbody { @for release in releases {
                        @let version = &release.semver;
                        @let maturity = ReleaseStatus::of(version);
                        tr {
                            td {
                                a.release-version id=(format!("release-{}", urlencode(version)))
                                    href=(release_href(slug, version)) { (version) }
                                @if maturity != ReleaseStatus::Stable { div.subline { (maturity.label()) } }
                                @if release.signer.is_none() { div.subline.warn { "Unsigned" } }
                            }
                            td { @match release.tagged_at { Some(at) => (ui::time(at)), None => "—" } }
                            td { (contents_line(slug, version, contents.get(version).unwrap_or(&not_indexed))) }
                            td { (channel_participation(slug, version, channels)) }
                        }
                    } }
                }
            }
        }
    }
}

/// Renders content counts as a compact grid, where tiles would be too wide.
fn contents_line(slug: &str, version: &str, contents: &ReleaseContents) -> Html {
    html! {
        span.release-contents-line {
            @for (section, label, count) in content_sections(contents) {
                a href=(format!("/{slug}/-/{section}?release={}", urlencode(version))) {
                    @match count { Some(count) => (count), None => "indexing" }
                    " " (label.to_lowercase())
                }
            }
        }
    }
}

/// Renders the form that compares two releases.
fn compare_form(slug: &str, releases: &[ReleaseRow]) -> Html {
    html! {
        section {
            h2 { "Compare releases" }
            form.release-filter method="get" action=(format!("/{slug}/-/releases")) {
                label { "From " input name="from" list="compare-releases" required placeholder=(releases[1].semver) autocomplete="off"; }
                label { "To " input name="to" list="compare-releases" required placeholder=(releases[0].semver) autocomplete="off"; }
                button type="submit" { "Compare" }
                datalist id="compare-releases" {
                    @for release in releases.iter().take(COMPARE_SUGGESTIONS) { option value=(release.semver) {} }
                }
            }
        }
    }
}

/// Reads a numeric version filter, ignoring blank or malformed text.
fn version_field(value: &Option<String>) -> Option<u64> {
    value.as_deref()?.parse().ok()
}

/// Renders the major, minor, and status filter form for the directory.
pub(super) fn filter_form(
    slug: &str,
    releases: &[ReleaseRow],
    query: &BrowseQuery,
    policy: Option<&SupportPolicy>,
) -> Html {
    let selected_major = version_field(&query.major);
    let selected_minor = version_field(&query.minor);
    let selected_status = query.status.as_deref().and_then(ReleaseStatus::parse);
    let lts_selected = query.status.as_deref() == Some(ReleaseStatus::LTS_TOKEN);
    let offers_lts = lts_selected || policy.is_some_and(SupportPolicy::has_lts);
    let is_filtered = selected_major.is_some()
        || selected_minor.is_some()
        || selected_status.is_some()
        || lts_selected;

    let trains: Vec<_> = releases
        .iter()
        .filter_map(|release| train_of(&release.semver))
        .collect();
    let majors: BTreeSet<_> = trains.iter().map(|(major, _)| *major).collect();
    let minors: BTreeSet<_> = trains
        .iter()
        .filter(|(major, _)| selected_major.is_none_or(|selected| selected == *major))
        .map(|(_, minor)| *minor)
        .collect();

    html! {
        form.release-filter method="get" action=(format!("/{slug}/-/releases")) {
            label { "Major " (version_menu("major", &majors, selected_major)) }
            label { "Minor " (version_menu("minor", &minors, selected_minor)) }
            label {
                "Status "
                select name="status" {
                    option value="" { "All" }
                    @for (status, token, label) in ReleaseStatus::ALL {
                        option value=(token) selected[Some(status) == selected_status] { (label) }
                    }
                    @if offers_lts {
                        option value=(ReleaseStatus::LTS_TOKEN) selected[lts_selected] { "Long-term support" }
                    }
                }
            }
            button type="submit" { "Filter" }
            @if is_filtered { a href=(format!("/{slug}/-/releases")) { "Clear" } }
        }
    }
}

/// Renders a menu of version numbers, newest first.
fn version_menu(name: &str, values: &BTreeSet<u64>, selected: Option<u64>) -> Html {
    html! {
        select name=(name) {
            option value="" { "All" }
            @for value in values.iter().rev() {
                option value=(value) selected[Some(*value) == selected] { (value) }
            }
        }
    }
}

/// Applies the directory filters to the release list.
///
/// The `lts` status selects stable releases whose train the policy marks as
/// long-term support; it matches nothing when the registry has no policy.
pub(super) fn filter_releases<'a>(
    releases: &'a [ReleaseRow],
    query: &BrowseQuery,
    policy: Option<&SupportPolicy>,
) -> Vec<&'a ReleaseRow> {
    let major = version_field(&query.major);
    let minor = version_field(&query.minor);
    let lts = query.status.as_deref() == Some(ReleaseStatus::LTS_TOKEN);
    let status = query.status.as_deref().and_then(ReleaseStatus::parse);
    releases
        .iter()
        .filter(|release| {
            let train = train_of(&release.semver);
            let is_lts = train.is_some_and(|train| {
                policy.is_some_and(|policy| policy.kind(train) == SupportKind::Lts)
            });
            major.is_none_or(|major| train.is_some_and(|(actual, _)| actual == major))
                && minor.is_none_or(|minor| train.is_some_and(|(_, actual)| actual == minor))
                && status.is_none_or(|status| ReleaseStatus::of(&release.semver) == status)
                && (!lts || (ReleaseStatus::of(&release.semver) == ReleaseStatus::Stable && is_lts))
        })
        .collect()
}

/// Encodes the active filters for pager links.
pub(super) fn filter_query(query: &BrowseQuery) -> String {
    let mut pairs = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in [
        ("major", &query.major),
        ("minor", &query.minor),
        ("status", &query.status),
    ] {
        if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
            pairs.append_pair(key, value);
        }
    }
    pairs.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::browse_pages::LIST_PER_PAGE;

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

    fn make_releases(count: usize) -> Vec<ReleaseRow> {
        (0..count)
            .map(|index| {
                let minor = 1 + (index / 20);
                let patch = index % 20;
                ReleaseRow {
                    semver: format!("2026.{minor}.{patch}"),
                    tag_oid: format!("tag-{index:04}"),
                    commit_oid: format!("{index:040x}"),
                    signer: Some("signer".into()),
                    tagged_at: Some(1_700_000_000 + i64::try_from(index).unwrap_or(0)),
                    pack_present: true,
                }
            })
            .collect()
    }

    #[test]
    fn releases_page_paginates_with_list_per_page_and_preserves_filters() {
        let total = LIST_PER_PAGE * 2 + 12;
        let releases = make_releases(total);
        let context = ReleaseContext::select(releases, None, None, false).unwrap();
        let registry = test_registry();
        let contents = BTreeMap::new();

        // Page 1 renders the first LIST_PER_PAGE releases and pager links.
        let p1 = releases_page(
            &registry,
            None,
            &context,
            &contents,
            &[],
            &BrowseQuery::default(),
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert_eq!(
            p1.matches("class=\"release-version\"").count(),
            LIST_PER_PAGE
        );
        assert!(p1.contains("page 1 of 3"));
        assert!(p1.contains("href=\"/acme/main/-/releases?page=2\""));
        assert!(p1.contains("href=\"/acme/main/-/releases?page=3\""));

        // Page 2 renders the second window with prev and next links.
        let p2 = releases_page(
            &registry,
            None,
            &context,
            &contents,
            &[],
            &BrowseQuery {
                page: Some(2),
                ..BrowseQuery::default()
            },
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert_eq!(
            p2.matches("class=\"release-version\"").count(),
            LIST_PER_PAGE
        );
        assert!(p2.contains("page 2 of 3"));
        assert!(p2.contains("href=\"/acme/main/-/releases?page=1\""));
        assert!(p2.contains("href=\"/acme/main/-/releases?page=3\""));

        // Out-of-range page clamps to the final partial page.
        let p_last = releases_page(
            &registry,
            None,
            &context,
            &contents,
            &[],
            &BrowseQuery {
                page: Some(99),
                ..BrowseQuery::default()
            },
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert_eq!(p_last.matches("class=\"release-version\"").count(), 12);
        assert!(p_last.contains("page 3 of 3"));

        // Active filters are preserved across pager links.
        let filtered = releases_page(
            &registry,
            None,
            &context,
            &contents,
            &[],
            &BrowseQuery {
                major: Some("2026".into()),
                status: Some("stable".into()),
                page: Some(2),
                ..BrowseQuery::default()
            },
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert!(
            filtered
                .contains("href=\"/acme/main/-/releases?major=2026&amp;status=stable&amp;page=1\"")
        );
        assert!(
            filtered
                .contains("href=\"/acme/main/-/releases?major=2026&amp;status=stable&amp;page=3\"")
        );
    }
}
