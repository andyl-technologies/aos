//! Navigation, filtering, coordinate header, and pagination components.
//!
//! - [`ReferenceFacetBar`] combines a search box, enumerated facet selects,
//!   active filter chips, a live result counter, Clear link, and optional
//!   Expand/Collapse All control.
//! - [`CoordinateHeader`] displays the document title, platform switcher pills,
//!   verified digest chip, and quick actions.
//! - [`SectionTabs`] renders in-page or cross-section navigation tabs with
//!   optional `data-ref-toc` scroll-spy hooks.
//! - [`PaginationBar`] wraps [`Pager`] and `pager_nav` with an explicit
//!   `Showing X–Y of Z` summary.

use maud::{Html, html};

use crate::web::browse_pages::{hidden_inputs, pager_nav};
use crate::web::console::manage::ui;
use crate::web::console_render::Pager;

/// One selectable choice inside a [`FacetSelect`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FacetOption<'a> {
    /// Query parameter value submitted when chosen.
    pub value: &'a str,
    /// Human-readable option label.
    pub label: &'a str,
}

/// Enumerated `<select>` facet control rendered inside [`ReferenceFacetBar`].
#[derive(Clone, Copy, Debug)]
pub struct FacetSelect<'a> {
    /// Query parameter name.
    pub name: &'a str,
    /// Visible control label.
    pub label: &'a str,
    /// Label for the empty "unfiltered" choice.
    pub all_label: &'a str,
    /// Enumerated choices.
    pub options: &'a [FacetOption<'a>],
    /// Currently selected option value, if any.
    pub selected: Option<&'a str>,
}

/// Removable chip representing one currently active filter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveFilterChip<'a> {
    /// Filter category label (for example `"Kind"` or `"Platform"`).
    pub label: &'a str,
    /// Active filter value (for example `"option"`).
    pub value: &'a str,
    /// URL that clears this individual filter while preserving other state.
    pub remove_href: String,
}

/// Unified search, facet, active-chip, and result-count bar for reference views.
#[derive(Clone, Debug)]
pub struct ReferenceFacetBar<'a> {
    /// Form submission path (GET).
    pub action: &'a str,
    /// Accessible label for the `<form role="search">`.
    pub aria_label: &'a str,
    /// Query parameter name for the search input (usually `"q"`).
    pub query_name: &'a str,
    /// Current query value.
    pub query_value: &'a str,
    /// Placeholder text inside the search input.
    pub query_placeholder: &'a str,
    /// Submit button label.
    pub submit_label: &'a str,
    /// Hidden inputs preserving pinned state such as `release` or `platform`.
    pub hidden: &'a [(&'a str, &'a str)],
    /// Optional enumerated `<select>` facet controls.
    pub facets: &'a [FacetSelect<'a>],
    /// Removable chips showing currently active filters.
    pub active_chips: &'a [ActiveFilterChip<'a>],
    /// Initial summary text shown in the live result counter.
    pub result_summary: Option<String>,
    /// Link that resets all active filters while keeping release/coordinate state.
    pub clear_href: Option<&'a str>,
    /// Attaches `data-ref-local-filter` for instant client-side narrowing of
    /// `[data-ref-item]` rows within `[data-ref-scope]`.
    pub local_filter: bool,
    /// Includes a progressive-enhancement Expand All / Collapse All toggle.
    pub show_toggle_all: bool,
}

impl ReferenceFacetBar<'_> {
    /// Renders the facet bar.
    #[must_use]
    pub fn render(&self) -> Html {
        html! {
            div.ref-facet-bar {
                form.ref-facet-form
                    method="get"
                    action=(self.action)
                    role="search"
                    aria-label=(self.aria_label)
                    data-ref-local-form[self.local_filter] {
                    (hidden_inputs(self.hidden))
                    div.ref-facet-controls {
                        label.ref-search-field {
                            span.sr-only { (self.aria_label) }
                            span.ref-search-wrap {
                                input.ref-search-input
                                    type="search"
                                    name=(self.query_name)
                                    value=(self.query_value)
                                    placeholder=(self.query_placeholder)
                                    autocomplete="off"
                                    spellcheck="false"
                                    data-ref-local-filter[self.local_filter];
                                @if self.local_filter {
                                    kbd.ref-kbd-hint aria-hidden="true" { "/" }
                                }
                            }
                        }
                        @for facet in self.facets {
                            label.ref-facet-select {
                                span.ref-facet-label { (facet.label) }
                                select name=(facet.name) {
                                    option value="" { (facet.all_label) }
                                    @for choice in facet.options {
                                        option
                                            value=(choice.value)
                                            selected[facet.selected == Some(choice.value)] {
                                            (choice.label)
                                        }
                                    }
                                }
                            }
                        }
                        button.button type="submit" { (self.submit_label) }
                        @if let Some(clear_href) = self.clear_href {
                            a.button.secondary.ref-clear-link href=(clear_href) { "Clear" }
                        }
                        @if self.show_toggle_all {
                            button.button.secondary.ref-toggle-all
                                type="button"
                                data-ref-toggle-all="expand"
                                aria-expanded="false"
                                hidden {
                                "Expand all"
                            }
                        }
                    }
                }
                @if !self.active_chips.is_empty() {
                    ul.ref-active-chips aria-label="Active filters" {
                        @for chip in self.active_chips {
                            li.ref-active-chip {
                                span.ref-chip-key { (chip.label) ":" }
                                " "
                                code { (chip.value) }
                                " "
                                a.ref-chip-remove
                                    href=(chip.remove_href)
                                    aria-label=(format!("Remove {} filter {}", chip.label, chip.value)) {
                                    "×"
                                }
                            }
                        }
                    }
                }
                @if self.result_summary.is_some() || self.local_filter {
                    p.ref-result-count.dim data-ref-count aria-live="polite" {
                        @if let Some(summary) = &self.result_summary {
                            (summary)
                        }
                    }
                }
            }
        }
    }
}

/// One platform option inside [`CoordinateHeader`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformLink<'a> {
    /// Target platform triple (for example `"x86_64-linux"`).
    pub platform: &'a str,
    /// URL switching to this platform.
    pub href: String,
    /// Whether this platform is currently displayed.
    pub active: bool,
}

/// Quick action button rendered in the top-right corner of [`CoordinateHeader`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuickAction<'a> {
    /// Visible action label.
    pub label: &'a str,
    /// Destination URL.
    pub href: &'a str,
    /// Renders with primary accent fill when true, secondary outline when false.
    pub primary: bool,
}

/// Header block for a release or package coordinate reference page.
#[derive(Clone, Debug)]
pub struct CoordinateHeader<'a> {
    /// Primary `<h1>` heading.
    pub title: &'a str,
    /// Optional concise subtitle line.
    pub subtitle: Option<&'a str>,
    /// Selected release semver.
    pub release: Option<&'a str>,
    /// Selected package version.
    pub version: Option<&'a str>,
    /// Active target platform when no switcher list is shown.
    pub platform: Option<&'a str>,
    /// Available platforms for the switcher pill strip.
    pub platforms: &'a [PlatformLink<'a>],
    /// Verified SHA-256 digest of the displayed immutable document.
    pub digest: Option<&'a str>,
    /// Quick action buttons (such as "Install package →").
    pub actions: &'a [QuickAction<'a>],
}

impl CoordinateHeader<'_> {
    /// Renders the coordinate header, platform pills, verified digest chip,
    /// and quick action buttons.
    #[must_use]
    pub fn render(&self) -> Html {
        html! {
            header.ref-coord-header {
                div.ref-coord-top {
                    div.ref-coord-title {
                        h1 { (self.title) }
                        @if let Some(subtitle) = self.subtitle.filter(|text| !text.is_empty()) {
                            p.ref-coord-subtitle.dim { (subtitle) }
                        }
                    }
                    @if !self.actions.is_empty() {
                        div.ref-coord-actions {
                            @for action in self.actions {
                                @if action.primary {
                                    (ui::button(action.label, action.href))
                                } @else {
                                    (ui::button_secondary(action.label, action.href))
                                }
                            }
                        }
                    }
                }
                div.ref-coord-strip {
                    @if let Some(release) = self.release.filter(|value| !value.is_empty()) {
                        span.ref-coord-meta {
                            span.ref-meta-label { "Release" }
                            " "
                            code { (release) }
                        }
                    }
                    @if let Some(version) = self.version.filter(|value| !value.is_empty()) {
                        span.ref-coord-meta {
                            span.ref-meta-label { "Version" }
                            " "
                            code { (version) }
                        }
                    }
                    @if !self.platforms.is_empty() {
                        nav.ref-platform-pills aria-label="Platform" {
                            span.ref-meta-label { "Platform" }
                            @for item in self.platforms {
                                a.ref-platform-pill
                                    href=(item.href)
                                    aria-current=[item.active.then_some("true")] {
                                    (item.platform)
                                }
                            }
                        }
                    } @else if let Some(platform) = self.platform.filter(|value| !value.is_empty()) {
                        span.ref-coord-meta {
                            span.ref-meta-label { "Platform" }
                            " "
                            code { (platform) }
                        }
                    }
                    @if let Some(digest) = self.digest.filter(|value| !value.is_empty()) {
                        @let compact = aos_hub_ui::HashPresentation::new(digest).compact;
                        span.ref-digest-chip {
                            (ui::badge(ui::Tone::Good, "verified"))
                            code title=(digest) { (compact) }
                            button.copy
                                type="button"
                                data-copy=(digest)
                                aria-label="Copy full verified digest" {
                                "Copy"
                            }
                        }
                    }
                }
            }
        }
    }
}

/// One tab inside [`SectionTabs`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionTab<'a> {
    /// Target section identifier or key.
    pub id: &'a str,
    /// Visible tab label.
    pub label: &'a str,
    /// Link destination (in-page `#anchor` or route path).
    pub href: &'a str,
    /// Optional item count badge displayed beside the label.
    pub count: Option<usize>,
    /// Marks the initially active tab.
    pub active: bool,
}

/// Horizontal section tab strip with optional `IntersectionObserver` scroll-spy.
#[derive(Clone, Copy, Debug)]
pub struct SectionTabs<'a> {
    /// Accessible navigation landmark label.
    pub aria_label: &'a str,
    /// Ordered tab entries.
    pub tabs: &'a [SectionTab<'a>],
    /// Attaches `data-ref-toc` so `app.js` updates `aria-current="location"` on
    /// scroll for `#section` anchor links.
    pub scroll_spy: bool,
}

impl SectionTabs<'_> {
    /// Renders the tab strip.
    #[must_use]
    pub fn render(&self) -> Html {
        if self.tabs.is_empty() {
            return html! {};
        }
        html! {
            nav.ref-tabs aria-label=(self.aria_label) data-ref-toc[self.scroll_spy] {
                @for tab in self.tabs {
                    a.ref-tab
                        href=(tab.href)
                        data-ref-tab-id=(tab.id)
                        aria-current=[tab.active.then_some("location")] {
                        (tab.label)
                        @if let Some(count) = tab.count {
                            " "
                            span.ref-tab-count { (count) }
                        }
                    }
                }
            }
        }
    }
}

/// Pagination bar wrapping [`Pager`] and `pager_nav` with a `Showing X–Y of Z` summary.
#[derive(Clone, Copy, Debug)]
pub struct PaginationBar<'a> {
    /// Active pagination window.
    pub pager: Pager,
    /// Current route path for generated page links.
    pub path: &'a str,
    /// Already-encoded query string (without leading `?` or `page=`).
    pub query: &'a str,
    /// Total matching items across all pages.
    pub total: usize,
    /// Unfiltered total when a search/facet filter narrowed `total`.
    pub unfiltered_total: Option<usize>,
    /// Singular noun (for example `"package"` or `"entry"`).
    pub noun_singular: &'a str,
    /// Plural noun (for example `"packages"` or `"entries"`).
    pub noun_plural: &'a str,
}

impl PaginationBar<'_> {
    /// Formats the explicit `Showing X–Y of Z` summary line.
    #[must_use]
    pub fn summary_text(&self) -> String {
        if self.total == 0 {
            return match self.unfiltered_total.filter(|all| *all > 0) {
                Some(all) => format!(
                    "Showing 0 of 0 matching {} ({all} total).",
                    self.noun_plural
                ),
                None => format!("0 {}.", self.noun_plural),
            };
        }
        let (start, end) = self.pager.range();
        let noun = if self.total == 1 {
            self.noun_singular
        } else {
            self.noun_plural
        };
        match self.unfiltered_total {
            Some(all) if all != self.total => format!(
                "Showing {}–{} of {} matching {} ({all} total).",
                start + 1,
                end,
                self.total,
                noun
            ),
            _ => format!("Showing {}–{} of {} {noun}.", start + 1, end, self.total),
        }
    }

    /// Renders the summary line and numbered pager links.
    #[must_use]
    pub fn render(&self) -> Html {
        let nav = pager_nav(self.pager, self.path, self.query);
        html! {
            div.ref-pagination {
                p.ref-pagination-summary.dim { (self.summary_text()) }
                (nav)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facet_bar_renders_facets_active_chips_and_local_filter_hooks() {
        let options = [
            FacetOption {
                value: "option",
                label: "Option",
            },
            FacetOption {
                value: "operation",
                label: "Operation",
            },
        ];
        let facets = [FacetSelect {
            name: "kind",
            label: "Kind",
            all_label: "All",
            options: &options,
            selected: Some("option"),
        }];
        let chips = [ActiveFilterChip {
            label: "Kind",
            value: "option",
            remove_href: "/acme/main/-/docs?release=2026.9.0".into(),
        }];
        let bar = ReferenceFacetBar {
            action: "/acme/main/-/docs",
            aria_label: "Filter reference entries",
            query_name: "q",
            query_value: "network",
            query_placeholder: "Filter options or operations",
            submit_label: "Filter",
            hidden: &[("release", "2026.9.0")],
            facets: &facets,
            active_chips: &chips,
            result_summary: Some("Showing 1–25 of 70 options.".into()),
            clear_href: Some("/acme/main/-/docs?release=2026.9.0"),
            local_filter: true,
            show_toggle_all: true,
        };

        let html = bar.render().into_string();
        assert!(html.contains("data-ref-local-filter"));
        assert!(html.contains("data-ref-toggle-all=\"expand\""));
        assert!(html.contains("data-ref-count"));
        assert!(html.contains("aria-live=\"polite\""));
        assert!(html.contains("<option value=\"option\" selected>Option</option>"));
        assert!(html.contains("Remove Kind filter option"));
        assert!(html.contains(">Clear</a>"));
        assert!(!html.contains("<script"));
        assert!(!html.contains(" style="));
    }

    #[test]
    fn coordinate_header_tabs_and_pagination_bar_render_cleanly() {
        let platforms = [
            PlatformLink {
                platform: "aarch64-linux",
                href: "/acme/main/-/docs/nginx/1.27.0/aarch64-linux".into(),
                active: false,
            },
            PlatformLink {
                platform: "x86_64-linux",
                href: "/acme/main/-/docs/nginx/1.27.0/x86_64-linux".into(),
                active: true,
            },
        ];
        let actions = [QuickAction {
            label: "Install nginx →",
            href: "/acme/main/-/packages/nginx?release=2026.9.0",
            primary: true,
        }];
        let header = CoordinateHeader {
            title: "nginx reference",
            subtitle: Some("Signed native module declarations"),
            release: Some("2026.9.0"),
            version: Some("1.27.0"),
            platform: Some("x86_64-linux"),
            platforms: &platforms,
            digest: Some("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            actions: &actions,
        };
        let header_html = header.render().into_string();
        assert!(header_html.contains("aria-current=\"true\">x86_64-linux</a>"));
        assert!(header_html.contains("verified"));
        assert!(header_html.contains("data-copy=\"sha256:0123456789abcdef"));
        assert!(header_html.contains("Install nginx →"));
        assert!(!header_html.contains(" style="));

        let tabs = SectionTabs {
            aria_label: "Reference sections",
            tabs: &[
                SectionTab {
                    id: "options",
                    label: "Options",
                    href: "#options",
                    count: Some(12),
                    active: true,
                },
                SectionTab {
                    id: "abilities",
                    label: "Abilities",
                    href: "#abilities",
                    count: Some(4),
                    active: false,
                },
            ],
            scroll_spy: true,
        };
        let tabs_html = tabs.render().into_string();
        assert!(tabs_html.contains("data-ref-toc"));
        assert!(tabs_html.contains("aria-current=\"location\""));

        let pager = Pager::new(2, 25, 70);
        let pagination = PaginationBar {
            pager,
            path: "/acme/main/-/abilities",
            query: "release=2026.9.0&q=service",
            total: 70,
            unfiltered_total: Some(700),
            noun_singular: "package",
            noun_plural: "packages",
        };
        let pagination_html = pagination.render().into_string();
        assert!(pagination_html.contains("Showing 26–50 of 70 matching packages (700 total)."));
        assert!(pagination_html.contains("page 2 of 3"));
        assert!(pagination_html.contains("release=2026.9.0&amp;q=service&amp;page=3"));
    }
}
