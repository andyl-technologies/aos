//! The package index: one filtered, sorted page of a release's packages.

use aos_hub_db::db::{IndexStatus, PackageRow, RegistryRecord};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::PACKAGES_PER_PAGE;
use super::chrome::{
    crumb, document, hidden_inputs, pager_nav, query_string, registry_crumbs,
    registry_nav_at_release, state_line,
};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::release_browse::ReleaseContext;
use crate::web::render::human_size;

/// A sortable package-index column.
///
/// Selected by `?sort=<token>` and paired with a [`SortDir`]; the column
/// headers cycle through unsorted → descending → ascending as the no-JS sort
/// control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    /// Package name.
    Name,
    /// Latest version (semver-aware).
    Version,
    /// Published license metadata.
    License,
    /// Latest version's closure size.
    Closure,
    /// Published platform list.
    Platforms,
}

impl SortColumn {
    /// The `?sort=` token for this column.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Version => "version",
            Self::License => "license",
            Self::Closure => "closure",
            Self::Platforms => "platforms",
        }
    }

    /// Parse a `?sort=` token into a column.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "name" => Some(Self::Name),
            "version" => Some(Self::Version),
            "license" => Some(Self::License),
            "closure" | "size" => Some(Self::Closure),
            "platforms" | "platform" => Some(Self::Platforms),
            _ => None,
        }
    }
}

/// A sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    /// Ascending (A→Z, smallest first, oldest first).
    Asc,
    /// Descending (Z→A, largest first, newest first).
    Desc,
}

impl SortDir {
    /// The `?dir=` token for this direction.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    /// Parse a `?dir=` token; anything but `asc` is descending (the first
    /// click on a column sorts descending).
    #[must_use]
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            Some("asc") => Self::Asc,
            _ => Self::Desc,
        }
    }
}

/// The package-index browse state: the active filter expression, the active
/// sort, the counts, and the page number.
///
/// The handler computes this from the request's `?filter=`/`?sort=`/`?dir=`/
/// `?page=` parameters and renders the controls, the result line, and the
/// pager from it. The filter is a Wireshark-style display-filter expression
/// (see [`crate::filter`]); `filter_error` carries a parse error to surface.
#[derive(Debug, Clone, Copy)]
pub struct PackageBrowse<'a> {
    /// Exact release shared by navigation, filtering, and package links.
    pub context: &'a ReleaseContext,
    /// The raw `?filter=` expression text (repopulates the box), if any.
    pub filter: Option<&'a str>,
    /// A filter parse-error message to display, if the expression was invalid.
    pub filter_error: Option<&'a str>,
    /// The active sort column and direction, or `None` for the default
    /// (name, ascending) order.
    pub sort: Option<(SortColumn, SortDir)>,
    /// The clamped 1-based page number.
    pub page_number: usize,
    /// Count of packages matching the filter (across all pages).
    pub total_matches: usize,
    /// Count of packages in the registry, before filtering.
    ///
    /// When [`PackageBrowse::truncated`] is set this is the number actually
    /// loaded (the browse cap), not the registry's true package count.
    pub total_all: usize,
    /// Whether the package set was capped at the browse limit.
    ///
    /// `true` when the registry holds more packages than the hub loads for the
    /// browse UI (see `MAX_BROWSE_PACKAGES`); the page then shows a "first N of
    /// many" notice and the filter/sort operate over the capped set only.
    pub truncated: bool,
    /// Distinct package names, for the filter autocomplete (capped, sorted).
    pub names: &'a [String],
    /// Distinct latest versions, for the filter autocomplete.
    pub versions: &'a [String],
    /// Distinct licenses, for the filter autocomplete.
    pub licenses: &'a [String],
    /// Distinct platforms, for the filter autocomplete.
    pub platforms: &'a [String],
}

/// Returns the compact identifier displayed inside a package license pill.
///
/// Package metadata retains the complete SPDX-style expression for filtering
/// and the hover title. This presentation map keeps the inventory scannable;
/// an unknown or already-short value passes through unchanged.
fn license_pill_label(license: &str) -> &str {
    match license {
        "AFL-2.1" => "AFL",
        "AGPL-3.0" => "AGPLv3",
        "Apache-2.0" => "Apache",
        "Artistic-1.0-Perl" => "Artistic",
        "BSD-2-Clause" => "BSD-2",
        "BSD-2-Clause-Patent" => "BSD-2-Patent",
        "BSD-3-Clause" => "BSD-3",
        "BSD-3-Clause OR GPL-2.0-only" => "BSD-3/GPLv2",
        "BSL-1.0" => "BSL",
        "CC0-1.0" => "CC0",
        "CDDL-1.0" => "CDDL",
        "EPL-1.0" => "EPL",
        "FTL OR GPL-2.0-or-later" => "FTL/GPLv2+",
        "GPL-2.0" | "GPL-2.0-only" => "GPLv2",
        "GPL-2.0-only AND GPL-2.0-or-later AND MIT" => "GPLv2/MIT",
        "GPL-2.0-only WITH GCC-exception-3.1" => "GPLv2+GCC",
        "GPL-2.0-or-later" => "GPLv2+",
        "GPL-2.0-or-later OR Apache-2.0" => "GPLv2+/Apache",
        "GPL-2.0-with-classpath-exception" => "GPLv2+Classpath",
        "GPL-3.0-only" => "GPLv3",
        "GPL-3.0-or-later" => "GPLv3+",
        "GPL-3.0-or-later WITH GCC-exception-3.1" => "GPLv3+GCC",
        "IPL-1.0" => "IPL",
        "Intel-ACPI OR GPL-2.0-only OR BSD-3-Clause" => "ACPI/GPL2/BSD3",
        "LGPL-2.1-only" => "LGPLv2.1",
        "LGPL-2.1-only OR BSD-2-Clause" => "LGPLv2.1/BSD-2",
        "LGPL-2.1-or-later" => "LGPLv2.1+",
        "LGPL-3.0-or-later" => "LGPLv3+",
        "Linux-firmware" => "Linux FW",
        "MIT OR Apache-2.0" => "MIT/Apache",
        "MIT OR GPL-2.0-only" => "MIT/GPLv2",
        "MPL-2.0" => "MPLv2",
        "NVIDIA-Software-License" => "NVIDIA",
        "PSF-2.0" => "PSF",
        "Public Domain" | "public-domain" => "Public domain",
        "Python-2.0" => "Python",
        "bzip2-1.0.6" => "bzip2",
        _ => license,
    }
}

/// The parameters a package-index link must carry to keep the current view.
struct IndexLinks<'a> {
    path: String,
    release: Option<&'a str>,
    filter: Option<&'a str>,
    sort: Option<(SortColumn, SortDir)>,
}

impl IndexLinks<'_> {
    /// Encodes the view without its page number.
    fn query(&self) -> String {
        query_string(&[
            ("release", self.release),
            ("filter", self.filter),
            ("sort", self.sort.map(|(column, _)| column.token())),
            ("dir", self.sort.map(|(_, direction)| direction.token())),
        ])
    }

    fn href(&self) -> String {
        let query = self.query();
        if query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{query}", self.path)
        }
    }

    /// Links to the same release narrowed to one attribute value.
    fn filtered(&self, field: &str, value: &str) -> String {
        let expression = format!("{field} == \"{value}\"");
        IndexLinks {
            path: self.path.clone(),
            release: self.release,
            filter: Some(&expression),
            sort: None,
        }
        .href()
    }

    /// Renders a column heading that cycles unsorted, descending, ascending.
    ///
    /// The glyph shows the current state and the link leads to the next one.
    /// Changing the order returns to the first page.
    fn heading(&self, label: &str, column: SortColumn) -> Html {
        let (next, glyph, order) = match self.sort {
            Some((current, SortDir::Desc)) if current == column => {
                (Some((column, SortDir::Asc)), "▼", Some("descending"))
            }
            Some((current, SortDir::Asc)) if current == column => (None, "▲", Some("ascending")),
            _ => (Some((column, SortDir::Desc)), "⇅", None),
        };
        let href = Self {
            path: self.path.clone(),
            release: self.release,
            filter: self.filter,
            sort: next,
        }
        .href();
        html! {
            th scope="col" aria-sort=[order] {
                a.sorted[order.is_some()] href=(href) {
                    (label) span.sort-glyph aria-hidden="true" { " " (glyph) }
                }
            }
        }
    }
}

/// Renders the data that drives the filter box's suggestions.
///
/// The element is inert JSON, which the script policy allows. Escaping `<`
/// keeps a published value from ending the element early.
fn filter_suggestions(browse: &PackageBrowse<'_>) -> Html {
    let meta = serde_json::json!({
        "fields": crate::filter::FIELD_NAMES,
        "operators": ["==", "!=", "~", ">", "<", ">=", "<="],
        "connectives": ["and", "or", "not"],
        "values": {
            "name": browse.names,
            "version": browse.versions,
            "license": browse.licenses,
            "platform": browse.platforms,
        },
    });
    let json = meta.to_string().replace('<', "\\u003c");
    html! { script type="application/json" id="filter-meta" { (Html::from_already_escaped(json)) } }
}

/// Renders one page of the package index.
///
/// `rows` is the page the handler selected with the filter, order, and page
/// number in `browse`. Filter, headings, and page links are plain GET controls
/// that keep the rest of the view.
pub fn package_index(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    rows: &[PackageRow],
    browse: &PackageBrowse<'_>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let links = IndexLinks {
        path: format!("/{slug}/-/packages"),
        release: browse.context.selected(),
        filter: browse.filter,
        sort: browse.sort,
    };
    let mut kept_by_release_form: Vec<(&str, &str)> = Vec::new();
    if let Some(filter) = browse.filter {
        kept_by_release_form.push(("filter", filter));
    }
    for parameter in sort_parameters(browse.sort) {
        kept_by_release_form.push(parameter);
    }

    let pager = Pager::new(browse.page_number, PACKAGES_PER_PAGE, browse.total_matches);
    let navigation = pager_nav(pager, &links.path, &links.query());

    let body = html! {
        (browse.context.nav(slug, "packages"))
        h1 { "Packages (" (browse.total_all) ")" }
        p.lede { "Software this registry builds and signs. Open a package for its install command." }
        (browse.context.selector(slug, &links.path, &kept_by_release_form))
        (filter_form(browse))
        (result_line(browse, &links))
        (navigation)
        @if rows.is_empty() { (no_rows(browse, &links)) }
        @else {
            (package_table(slug, rows, &links))
            (navigation)
        }
    };

    document(
        &format!("{slug} packages"),
        &registry_crumbs(slug, &[crumb("Packages")]),
        body,
        &state_line(status, started),
        session,
    )
}

fn sort_parameters(
    sort: Option<(SortColumn, SortDir)>,
) -> impl Iterator<Item = (&'static str, &'static str)> {
    sort.into_iter()
        .flat_map(|(column, direction)| [("sort", column.token()), ("dir", direction.token())])
}

/// Renders the filter box, which accepts plain words or an expression.
fn filter_form(browse: &PackageBrowse<'_>) -> Html {
    let mut kept: Vec<_> = sort_parameters(browse.sort).collect();
    if let Some(release) = browse.context.selected() {
        kept.push(("release", release));
    }
    html! {
        // The script adds highlighting and suggestions around the plain input.
        form.pkg-search method="get" role="search" aria-label="Filter packages" {
            (hidden_inputs(&kept))
            span.filter-field data-filter-widget {
                pre.filter-highlight aria-hidden="true" { code {} }
                input.filter-box type="text" name="filter" value=(browse.filter.unwrap_or(""))
                    aria-label="Filter packages" autocomplete="off" autocapitalize="off" spellcheck="false"
                    placeholder="Type a name, or license == MIT and platform ~ linux";
                div.filter-suggest hidden {}
            }
            " " button { "Filter" }
        }
        (filter_suggestions(browse))
        details.filter-help {
            summary { "Filter by license, platform, or size" }
            p {
                "A plain word matches any field. To be exact, compare a field with a value: "
                code { "size > 100MB" } " or " code { "license == MIT and not name ~ dev" } "."
            }
            p {
                "Fields: "
                @for field in ["name", "version", "license", "platform", "size", "description"] { code { (field) } " " }
            }
            p {
                "Comparisons: " code { "==" } " is, " code { "!=" } " is not, " code { "~" } " contains, "
                code { ">" } " " code { "<" } " " code { ">=" } " " code { "<=" } " compare sizes and versions. "
                "Combine them with " code { "and" } ", " code { "or" } ", and " code { "not" } "."
            }
        }
    }
}

fn result_line(browse: &PackageBrowse<'_>, links: &IndexLinks<'_>) -> Html {
    let clear = IndexLinks {
        path: links.path.clone(),
        release: links.release,
        filter: None,
        sort: links.sort,
    }
    .href();
    html! {
        @match (browse.filter_error, browse.filter) {
            (Some(error), _) => {
                // The full list stays visible so the expression can be corrected against it.
                p.bad role="alert" { "filter error: " (error) " — showing all packages" }
                p.dim { (browse.total_all) " packages" }
            },
            (None, Some(filter)) => p.dim {
                (browse.total_matches) " of " (browse.total_all) " packages matching "
                code { (filter) } " · " a href=(clear) { "clear filter" }
            },
            (None, None) => p.dim { (browse.total_all) " packages" },
        }
        @if browse.truncated {
            p.dim {
                "Showing the first " (browse.total_all) " packages of a larger registry. "
                "Filtering and sorting apply only to these."
            }
        }
    }
}

fn no_rows(browse: &PackageBrowse<'_>, links: &IndexLinks<'_>) -> Html {
    if browse.total_all == 0 {
        return ui::empty(
            "No packages have been published",
            "This release of the registry contains no packages. Another release may.",
            None,
        );
    }
    if browse.total_matches == 0 {
        return ui::empty(
            "No packages match this filter",
            "Change the filter, or clear it to see every package in this release.",
            None,
        );
    }
    html! { p.dim { "No packages on this page. " a href=(links.href()) { "Go to the first page" } "." } }
}

fn package_table(slug: &str, rows: &[PackageRow], links: &IndexLinks<'_>) -> Html {
    let release_query = links
        .release
        .map(|release| format!("?release={}", urlencode(release)))
        .unwrap_or_default();
    html! {
        div.table-scroll role="region" aria-label="Packages" tabindex="0" {
            table.package-list {
                thead { tr {
                    (links.heading("Name", SortColumn::Name))
                    (links.heading("Version", SortColumn::Version))
                    (links.heading("License", SortColumn::License))
                    (links.heading("Installed size", SortColumn::Closure))
                    (links.heading("Platforms", SortColumn::Platforms))
                    th scope="col" { "Description" }
                } }
                tbody { @for package in rows {
                    tr {
                        td { a href=(format!("/{slug}/-/packages/{}{release_query}", urlencode(&package.name))) { (package.name) } }
                        td { (package.latest_version.as_deref().unwrap_or("—")) }
                        td {
                            @if package.license.is_empty() { "—" } @else {
                                a.license-pill title=(format!("Filter by license: {}", package.license))
                                    href=(links.filtered("license", &package.license)) { (license_pill_label(&package.license)) }
                            }
                        }
                        td.nowrap { (package.closure_size.map_or_else(|| "—".to_string(), human_size)) }
                        td {
                            @if package.platforms.is_empty() { "—" }
                            @for platform in &package.platforms {
                                a.platform-pill title=(format!("Filter by platform: {platform}"))
                                    href=(links.filtered("platform", platform)) { (platform) } " "
                            }
                        }
                        td { (package.description) }
                    }
                } }
            }
        }
    }
}

/// Explains an unknown or incomplete release instead of showing no packages.
pub fn package_snapshot_unavailable(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    selection: &str,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let body = html! {
        (registry_nav_at_release(slug, "packages", None))
        h1 { "Package snapshot unavailable" }
        p {
            "No complete, verified package snapshot is available for " code { (selection) }
            ". The release may not exist, or the Hub may still be reading it."
        }
        p { a href=(format!("/{slug}/-/releases")) { "Browse published releases" } }
    };
    document(
        "Package snapshot unavailable",
        &registry_crumbs(slug, &[crumb("Packages")]),
        body,
        &state_line(status, started),
        session,
    )
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry, release_context};
    use super::*;

    #[test]
    fn package_browse_preserves_selection_and_explains_empty_results() {
        let mut browse = PackageBrowse {
            context: &release_context("1.0.0"),
            filter: Some("license == MIT"),
            filter_error: None,
            sort: Some((SortColumn::Name, SortDir::Asc)),
            page_number: 1,
            total_matches: 0,
            total_all: 2,
            truncated: false,
            names: &[],
            versions: &[],
            licenses: &[],
            platforms: &[],
        };
        let html = package_index(&registry(), None, &[], &browse, Instant::now(), &anon());
        assert!(html.contains("No packages match this filter"));
        let snapshot_form = html
            .split("class=\"release-selector\"")
            .nth(1)
            .unwrap()
            .split("</form>")
            .next()
            .unwrap();
        assert!(snapshot_form.contains("name=\"filter\" value=\"license == MIT\""));
        assert!(snapshot_form.contains("name=\"sort\" value=\"name\""));
        let filter_form = html
            .split("class=\"pkg-search\"")
            .nth(1)
            .unwrap()
            .split("</form>")
            .next()
            .unwrap();
        assert!(filter_form.contains("name=\"release\" value=\"1.0.0\""));
        assert!(filter_form.contains("name=\"dir\" value=\"asc\""));
        browse.total_all = 0;
        let html = package_index(&registry(), None, &[], &browse, Instant::now(), &anon());
        assert!(html.contains("No packages have been published"));
        let html =
            package_snapshot_unavailable(&registry(), None, "<unknown>", Instant::now(), &anon());
        assert!(html.contains("No complete, verified package snapshot"));
        assert!(html.contains("&lt;unknown&gt;"));
        assert!(!html.contains("No packages have been published"));
    }

    #[tokio::test]
    async fn package_index_paginates_and_counts() {
        let rows: Vec<PackageRow> = (0..3)
            .map(|i| PackageRow {
                name: format!("pkg{i}"),
                description: "desc".into(),
                license: "MIT".into(),
                latest_version: Some("1.0.0".into()),
                closure_size: Some(2 * 1024 * 1024),
                platforms: vec!["x86_64-linux".into()],
            })
            .collect();
        let names = vec!["curl".to_string()];
        let versions = vec!["1.0.0".to_string()];
        let licenses = vec!["MIT".to_string()];
        let platforms = vec!["x86_64-linux".to_string()];
        // 250 matches across 3 pages; this is page 2, sorted by closure desc.
        let html = package_index(
            &registry(),
            None,
            &rows,
            &PackageBrowse {
                context: &release_context("1.0.0"),
                filter: Some("license == MIT"),
                filter_error: None,
                sort: Some((SortColumn::Closure, SortDir::Desc)),
                page_number: 2,
                total_matches: 250,
                total_all: 300,
                truncated: false,
                names: &names,
                versions: &versions,
                licenses: &licenses,
                platforms: &platforms,
            },
            Instant::now(),
            &anon(),
        );
        // The total count leads the page; the result line names the filter.
        assert!(html.contains("<h1>Packages (300)</h1>"));
        assert!(html.contains("250 of 300 packages matching"));
        // Closure size + platform list per row.
        assert!(html.contains("2.0 MiB"));
        assert!(html.contains("x86_64-linux"));
        // The filter widget and its autocomplete data island are present.
        assert!(html.contains("class=\"filter-box\""));
        assert!(html.contains("data-filter-widget"));
        assert!(html.contains("id=\"filter-meta\""));
        // The sorted column header is marked and shows the descending glyph;
        // clicking it advances to ascending.
        assert!(html.contains("class=\"sorted\""));
        assert!(html.contains("▼"));
        assert!(html.contains("sort=closure&amp;dir=asc"));
        assert!(html.contains("page 2 of 3"));
        // Pagination preserves the filter + sort across the prev/next links
        // (HTML-escaped in the href, with `page` appended last).
        assert!(
            html.contains("filter=license+%3D%3D+MIT&amp;sort=closure&amp;dir=desc&amp;page=1")
        );
        assert!(html.contains("&amp;page=3"));

        // A single page in default order renders no pager and a clean count.
        let html = package_index(
            &registry(),
            None,
            &rows,
            &PackageBrowse {
                context: &release_context("1.0.0"),
                filter: None,
                filter_error: None,
                sort: None,
                page_number: 1,
                total_matches: 3,
                total_all: 3,
                truncated: false,
                names: &names,
                versions: &versions,
                licenses: &licenses,
                platforms: &platforms,
            },
            Instant::now(),
            &anon(),
        );
        assert!(!html.contains("class=\"pager\""));
        assert!(html.contains("<p class=\"dim\">3 packages</p>"));
        // The license cell links to a license-filter expression.
        assert!(html.contains("filter=license+%3D%3D+%22MIT%22"));
        assert!(html.contains("class=\"license-pill\""));
        assert!(html.contains("title=\"Filter by license: MIT\""));
        assert!(html.contains("class=\"platform-pill\""));
        assert!(html.contains("filter=platform+%3D%3D+%22x86_64-linux%22"));

        // An active filter is named in the result line and is clearable; a
        // parse error is surfaced and does not name a count.
        let html = package_index(
            &registry(),
            None,
            &rows,
            &PackageBrowse {
                context: &release_context("1.0.0"),
                filter: Some("license == MIT"),
                filter_error: None,
                sort: None,
                page_number: 1,
                total_matches: 3,
                total_all: 3,
                truncated: false,
                names: &names,
                versions: &versions,
                licenses: &licenses,
                platforms: &platforms,
            },
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("matching <code>license == MIT</code>"));
        assert!(html.contains("clear filter"));

        let html = package_index(
            &registry(),
            None,
            &rows,
            &PackageBrowse {
                context: &release_context("1.0.0"),
                filter: Some("license =="),
                filter_error: Some("expected a value after `license ==`"),
                sort: None,
                page_number: 1,
                total_matches: 3,
                total_all: 3,
                truncated: false,
                names: &names,
                versions: &versions,
                licenses: &licenses,
                platforms: &platforms,
            },
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("filter error:"));
    }

    #[test]
    fn package_license_pills_use_short_mapped_labels() {
        assert_eq!(license_pill_label("Apache-2.0"), "Apache");
        assert_eq!(license_pill_label("LGPL-2.1-or-later"), "LGPLv2.1+");
        assert_eq!(
            license_pill_label("Intel-ACPI OR GPL-2.0-only OR BSD-3-Clause"),
            "ACPI/GPL2/BSD3"
        );
        assert_eq!(license_pill_label("custom-license"), "custom-license");
    }
}
