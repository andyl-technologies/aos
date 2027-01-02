//! Option namespace prefix tree and scannable option disclosure components.
//!
//! - [`OptionPrefixTree`] builds a hierarchical dotted-prefix tree from
//!   `&[NativeOption]` with counts per namespace and a `data-ref-tree-filter`
//!   hook for instant client-side narrowing.
//! - [`OptionRow`] and [`OptionDrawer`] render `<details class="ref-option"
//!   id="opt-...">` disclosure rows with inline [`TypeSignature`], semantic
//!   badges, owner links, full structured prose, [`TypeInspector`], copyable
//!   Nix snippets, path segments, and permalink actions.

use std::collections::BTreeMap;

use aos_module_docs::Visibility;
use aos_module_docs::runtime::NativeOption;
use aos_module_format::OptionType;
use maud::{Html, html};

use super::prose::{render_prose, summary_line};
use super::types::{TypeInspector, TypeSignature, format_inline_type, is_compound};
use super::{ReferenceContext, option_anchor};

/// Character limit for the collapsed one-line option description excerpt.
const OPTION_EXCERPT_MAX_CHARS: usize = 140;

/// One node in an [`OptionPrefixTree`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrefixNode {
    /// This level's single path segment (for example `"networking"`).
    pub segment: String,
    /// Full dotted prefix from the root (for example `"aos.networking"`).
    pub full_prefix: String,
    /// Number of visible options under this prefix (inclusive).
    pub count: usize,
    /// Child prefix nodes sorted deterministically by segment name.
    pub children: Vec<PrefixNode>,
}

/// Collapsible namespace prefix tree derived from native option declarations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptionPrefixTree {
    /// Total count of visible options represented in the tree.
    pub total: usize,
    /// Top-level namespace roots.
    pub roots: Vec<PrefixNode>,
    /// Currently selected dotted prefix, if any.
    pub active_prefix: Option<String>,
}

#[derive(Default)]
struct TrieBuilder {
    count: usize,
    children: BTreeMap<String, TrieBuilder>,
}

impl TrieBuilder {
    fn insert(&mut self, segments: &[String]) {
        self.count = self.count.saturating_add(1);
        if let Some((head, tail)) = segments.split_first() {
            let child = self.children.entry(head.clone()).or_default();
            child.insert(tail);
        }
    }

    fn into_nodes(self, parent_prefix: &str) -> Vec<PrefixNode> {
        self.children
            .into_iter()
            .map(|(segment, child)| {
                let full_prefix = if parent_prefix.is_empty() {
                    segment.clone()
                } else {
                    format!("{parent_prefix}.{segment}")
                };
                let count = child.count;
                let children = child.into_nodes(&full_prefix);
                PrefixNode {
                    segment,
                    full_prefix,
                    count,
                    children,
                }
            })
            .collect()
    }
}

impl OptionPrefixTree {
    /// Builds a prefix tree from `options`, skipping [`Visibility::Hidden`] rows.
    ///
    /// Multi-segment paths contribute their parent namespace prefixes so the
    /// sidebar stays focused on scannable groups rather than duplicating every
    /// leaf option. Single-segment paths contribute their sole segment.
    #[must_use]
    pub fn from_options(options: &[NativeOption], active_prefix: Option<&str>) -> Self {
        Self::from_option_refs(options.iter(), active_prefix)
    }

    /// Builds a prefix tree from an iterator of [`NativeOption`] references,
    /// skipping [`Visibility::Hidden`] rows.
    #[must_use]
    pub fn from_option_refs<'a, I>(options: I, active_prefix: Option<&str>) -> Self
    where
        I: IntoIterator<Item = &'a NativeOption>,
    {
        let mut root = TrieBuilder::default();
        let mut total = 0usize;

        for option in options {
            if option.visibility == Visibility::Hidden || option.path.is_empty() {
                continue;
            }
            total = total.saturating_add(1);
            let prefix_len = option.path.len().saturating_sub(1).max(1);
            root.insert(&option.path[..prefix_len]);
        }

        let roots = root.into_nodes("");
        Self {
            total,
            roots,
            active_prefix: active_prefix
                .map(str::trim)
                .filter(|prefix| !prefix.is_empty())
                .map(str::to_string),
        }
    }

    /// Renders the prefix tree for instant client-side namespace filtering.
    #[must_use]
    pub fn render(&self) -> Html {
        self.render_inner(None::<fn(Option<&str>) -> String>)
    }

    /// Renders the prefix tree with server-navigable links for each namespace.
    ///
    /// `make_href(None)` yields the "All options" link; `make_href(Some(prefix))`
    /// yields the link for `prefix`.
    #[must_use]
    pub fn render_with_links<F>(&self, make_href: F) -> Html
    where
        F: Fn(Option<&str>) -> String,
    {
        self.render_inner(Some(make_href))
    }

    fn render_inner<F>(&self, make_href: Option<F>) -> Html
    where
        F: Fn(Option<&str>) -> String,
    {
        let active = self.active_prefix.as_deref();
        let all_active = active.is_none();

        html! {
            aside.ref-sidebar aria-label="Option namespaces" {
                details.ref-tree-shell open data-ref-tree-shell {
                    summary.ref-tree-shell-summary {
                        span.ref-tree-shell-title { "Namespaces" }
                        span.ref-count { "(" (self.total) ")" }
                    }
                    div.ref-tree-inner {
                        div.ref-tree-search hidden {
                            label.ref-tree-search-label {
                                span.sr-only { "Filter namespaces" }
                                input.ref-tree-filter
                                    type="search"
                                    placeholder="Filter namespaces…"
                                    autocomplete="off"
                                    spellcheck="false"
                                    data-ref-tree-filter;
                            }
                        }
                        ul.ref-tree-list {
                            li.ref-tree-all {
                                @if let Some(ref href_fn) = make_href {
                                    a.ref-tree-btn
                                        href=(href_fn(None))
                                        data-ref-select-prefix=""
                                        aria-current=[all_active.then_some("location")] {
                                        span.ref-tree-label { "All options" }
                                        span.ref-tree-count { (self.total) }
                                    }
                                } @else {
                                    button.ref-tree-btn
                                        type="button"
                                        data-ref-select-prefix=""
                                        aria-current=[all_active.then_some("location")] {
                                        span.ref-tree-label { "All options" }
                                        span.ref-tree-count { (self.total) }
                                    }
                                }
                            }
                            @for node in &self.roots {
                                (render_prefix_node(node, active, 0, make_href.as_ref()))
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_prefix_node<F>(
    node: &PrefixNode,
    active: Option<&str>,
    depth: usize,
    make_href: Option<&F>,
) -> Html
where
    F: Fn(Option<&str>) -> String,
{
    let is_active = active == Some(node.full_prefix.as_str());
    let is_ancestor = active.is_some_and(|selected| {
        selected
            .strip_prefix(node.full_prefix.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
    });
    let open = depth == 0 || is_active || is_ancestor;

    let control = match make_href {
        Some(href_fn) => html! {
            a.ref-tree-btn
                href=(href_fn(Some(&node.full_prefix)))
                data-ref-select-prefix=(node.full_prefix)
                aria-current=[is_active.then_some("location")] {
                span.ref-tree-label { (node.segment) }
                span.ref-tree-count { (node.count) }
            }
        },
        None => html! {
            button.ref-tree-btn
                type="button"
                data-ref-select-prefix=(node.full_prefix)
                aria-current=[is_active.then_some("location")] {
                span.ref-tree-label { (node.segment) }
                span.ref-tree-count { (node.count) }
            }
        },
    };

    if node.children.is_empty() {
        html! {
            li.ref-tree-item data-ref-tree-node=(node.full_prefix) {
                div.ref-tree-leaf { (control) }
            }
        }
    } else {
        // Keep the branch `<summary>` disclosure toggle and the prefix filter
        // button/link as siblings so `<summary>` never wraps an interactive
        // control and each hit target stays independent.
        html! {
            li.ref-tree-item.ref-tree-has-children data-ref-tree-node=(node.full_prefix) {
                (control)
                details.ref-tree-branch open[open] {
                    summary.ref-tree-toggle
                        aria-label=(format!("Toggle {} children", node.full_prefix)) {}
                    ul.ref-tree-list.ref-tree-sublist {
                        @for child in &node.children {
                            (render_prefix_node(child, active, depth.saturating_add(1), make_href))
                        }
                    }
                }
            }
        }
    }
}

/// Scannable collapsed/expandable row for a single [`NativeOption`].
#[derive(Clone, Copy, Debug)]
pub struct OptionRow<'a> {
    /// Native option declaration to render.
    pub option: &'a NativeOption,
    /// Registry and coordinate context for owner links and deep links.
    pub context: &'a ReferenceContext<'a>,
    /// Whether the disclosure row starts expanded.
    pub open: bool,
}

impl<'a> OptionRow<'a> {
    /// Creates a collapsed [`OptionRow`] for `option`.
    #[must_use]
    pub fn new(option: &'a NativeOption, context: &'a ReferenceContext<'a>) -> Self {
        Self {
            option,
            context,
            open: false,
        }
    }

    /// Controls whether the disclosure starts expanded.
    #[must_use]
    pub fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    /// Renders the `<details class="ref-option" id="opt-...">` disclosure row.
    #[must_use]
    pub fn render(&self) -> Html {
        let anchor = option_anchor(&self.option.path);
        let dotted = self.option.path.join(".");
        let (prefix_display, leaf) = split_display_path(&self.option.path);
        let excerpt = summary_line(&self.option.description, OPTION_EXCERPT_MAX_CHARS);
        let has_badges = self.option.has_default
            || self.option.extensible
            || self.option.read_only
            || self.option.visibility == Visibility::Internal;
        let summary_shows_full_prose = !excerpt.is_empty()
            && !self.option.description.contains('\n')
            && !self.option.description.contains('`')
            && excerpt == self.option.description.trim();

        html! {
            details.ref-option
                id=(anchor)
                open[self.open]
                data-ref-item
                data-ref-kind="option"
                data-ref-path=(dotted)
                data-ref-owner=(self.option.owner) {
                summary.ref-option-summary {
                    div.ref-option-head {
                        span.ref-option-path {
                            @if !prefix_display.is_empty() {
                                span.ref-path-prefix { (prefix_display) }
                            }
                            strong.ref-path-leaf { (leaf) }
                        }
                        (TypeSignature(&self.option.option_type).render())
                        @if has_badges {
                            span.ref-badges {
                                @if self.option.has_default {
                                    span.ref-badge.ref-badge-default { "default" }
                                }
                                @if self.option.extensible {
                                    span.ref-badge.ref-badge-extensible { "extensible" }
                                }
                                @if self.option.read_only {
                                    span.ref-badge.ref-badge-readonly { "read-only" }
                                }
                                @if self.option.visibility == Visibility::Internal {
                                    span.ref-badge.ref-badge-internal { "internal" }
                                }
                            }
                        }
                        (self.context.owner_chip(&self.option.owner))
                    }
                    @if !excerpt.is_empty() {
                        p.ref-option-excerpt { (excerpt) }
                    }
                }
                (OptionDrawer {
                    option: self.option,
                    context: self.context,
                }.render_inner(summary_shows_full_prose))
            }
        }
    }
}

/// Expanded detail body rendered inside an [`OptionRow`].
#[derive(Clone, Copy, Debug)]
pub struct OptionDrawer<'a> {
    /// Native option declaration to display in full.
    pub option: &'a NativeOption,
    /// Registry and coordinate context for owner links and permalink actions.
    pub context: &'a ReferenceContext<'a>,
}

impl OptionDrawer<'_> {
    /// Renders the full prose, structured type inspector, Nix snippet, path
    /// segments (when ambiguous in dotted form), and permalink controls for
    /// this option.
    #[must_use]
    pub fn render(&self) -> Html {
        self.render_inner(false)
    }

    fn render_inner(&self, summary_shows_full_prose: bool) -> Html {
        let anchor = option_anchor(&self.option.path);
        let snippet = nix_option_snippet(&self.option.path, &self.option.option_type);
        let has_description = !self.option.description.trim().is_empty();
        // Inline `TypeSignature` already conveys primitive types and simple
        // integer `[min..max]` ranges; render the collapsible inspector only
        // for richer compound schemas so 150-option pages stay compact.
        let show_type_inspector = is_compound(&self.option.option_type)
            && !matches!(
                self.option.option_type,
                OptionType::Integer { .. } | OptionType::Unsigned { .. }
            );
        let show_segments = self
            .option
            .path
            .iter()
            .any(|segment| segment.contains('.') || segment.chars().any(char::is_whitespace));

        html! {
            div.ref-drawer.ref-option-body {
                @if has_description && !summary_shows_full_prose {
                    (render_prose(&self.option.description))
                } @else if !has_description {
                    p.dim { "No description provided." }
                }

                @if show_type_inspector {
                    div.ref-drawer-section {
                        h4 { "Type" }
                        (TypeInspector::new(&self.option.option_type).render())
                    }
                }

                div data-ref-composer-slot hidden {}

                div.ref-drawer-section {
                    h4 { "Nix snippet" }
                    div.ref-snippet {
                        pre.ref-snippet-code tabindex="0" { code { (snippet) } }
                        button.copy
                            type="button"
                            data-copy-snippet
                            aria-label="Copy Nix snippet" {
                            "Copy"
                        }
                    }
                }

                @if show_segments {
                    div.ref-drawer-section.ref-segments {
                        span.ref-meta-label { "Path segments" }
                        ol.ref-segment-list {
                            @for segment in &self.option.path {
                                li { code { (segment) } }
                            }
                        }
                    }
                }

                div.ref-drawer-footer.ref-drawer-actions {
                    a.ref-anchor-link href=(format!("#{anchor}")) { "#" }
                    button.copy.ref-permalink-btn
                        type="button"
                        data-copy-anchor=(anchor)
                        aria-label="Copy permalink" {
                        "Copy link"
                    }
                }
            }
        }
    }
}

/// Formats a copyable Nix configuration snippet (`aos.foo.bar = /* <type> */;`).
///
/// Segments that are not bare Nix identifiers are quoted safely so dynamic
/// attribute keys produce valid Nix syntax.
#[must_use]
pub fn nix_option_snippet(path: &[String], option_type: &OptionType) -> String {
    let attr_path = path
        .iter()
        .map(|segment| format_nix_segment(segment))
        .collect::<Vec<_>>()
        .join(".");
    let type_comment = format_inline_type(option_type).replace("*/", "* /");
    format!("{attr_path} = /* {type_comment} */;")
}

fn format_nix_segment(segment: &str) -> String {
    let mut chars = segment.chars();
    let valid_bare = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '\''));
    if valid_bare {
        segment.to_string()
    } else {
        let escaped = segment
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace("${", "\\${");
        format!("\"{escaped}\"")
    }
}

fn split_display_path(path: &[String]) -> (String, &str) {
    match path.split_last() {
        Some((leaf, [])) => (String::new(), leaf.as_str()),
        Some((leaf, prefix)) => (format!("{}.", prefix.join(".")), leaf.as_str()),
        None => (String::new(), ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_option(path: &[&str], owner: &str, visibility: Visibility) -> NativeOption {
        NativeOption {
            path: path.iter().map(|segment| (*segment).to_string()).collect(),
            owner: owner.to_string(),
            description: "Enables `inbound` firewall rules.\n\n- Supports TCP\n- Supports <script>safe</script>".to_string(),
            option_type: OptionType::Integer {
                min: Some(0),
                max: Some(65535),
            },
            visibility,
            read_only: true,
            extensible: true,
            has_default: true,
        }
    }

    #[test]
    fn prefix_tree_counts_namespaces_and_skips_hidden_options() {
        let options = vec![
            sample_option(
                &["aos", "network", "firewall", "enable"],
                "firewall",
                Visibility::Public,
            ),
            sample_option(
                &["aos", "network", "firewall", "port"],
                "firewall",
                Visibility::Public,
            ),
            sample_option(
                &["aos", "network", "dns", "servers"],
                "@base",
                Visibility::Internal,
            ),
            sample_option(&["aos", "internal", "secret"], "@base", Visibility::Hidden),
        ];

        let tree = OptionPrefixTree::from_options(&options, Some("aos.network.firewall"));
        assert_eq!(tree.total, 3);
        assert_eq!(tree.roots.len(), 1);
        assert_eq!(tree.roots[0].full_prefix, "aos");
        assert_eq!(tree.roots[0].count, 3);
        assert_eq!(tree.roots[0].children[0].full_prefix, "aos.network");
        assert_eq!(tree.roots[0].children[0].count, 3);
        assert_eq!(tree.roots[0].children[0].children.len(), 2);

        let html = tree.render().into_string();
        assert!(html.contains("<div class=\"ref-tree-search\" hidden>"));
        assert!(html.contains("data-ref-tree-filter"));
        assert!(!html.contains("id=\"ref-tree-filter-input\""));
        assert!(
            html.contains(
                "data-ref-select-prefix=\"aos.network.firewall\" aria-current=\"location\""
            )
        );
        assert!(html.contains("class=\"ref-tree-toggle\""));
        assert!(!html.contains("<summary class=\"ref-tree-toggle\"><button"));
        assert!(!html.contains("aos.internal"));
        assert!(!html.contains("<script"));
        assert!(!html.contains(" style="));
    }

    #[test]
    fn option_row_and_drawer_link_package_owners_and_keep_base_unlinked() {
        let ctx = ReferenceContext::new("acme/main").with_release(Some("2026.9.0"));

        let pkg_opt = sample_option(&["aos", "foo", "bar"], "nginx", Visibility::Internal);
        let html = OptionRow::new(&pkg_opt, &ctx).render().into_string();

        let expected_id = option_anchor(&pkg_opt.path);
        assert!(html.contains(&format!("id=\"{expected_id}\"")));
        assert!(html.contains("class=\"ref-option\""));
        assert!(html.contains("class=\"ref-path-prefix\">aos.foo.<"));
        assert!(html.contains("class=\"ref-path-leaf\">bar<"));
        assert!(html.contains("int [0..65535]"));
        assert!(html.contains(">default<"));
        assert!(html.contains(">extensible<"));
        assert!(html.contains(">read-only<"));
        assert!(html.contains(">internal<"));
        assert!(html.contains("href=\"/acme/main/-/packages/nginx?release=2026.9.0\""));
        assert!(html.contains("aos.foo.bar = /* int [0..65535] */;"));
        assert!(html.contains(&format!("data-copy-anchor=\"{expected_id}\"")));
        assert!(!html.contains("<script>"));
        assert!(!html.contains(" style="));

        let base_opt = sample_option(&["aos", "base", "flag"], "@base", Visibility::Public);
        let base_html = OptionRow::new(&base_opt, &ctx).render().into_string();
        assert!(base_html.contains("class=\"ref-owner ref-owner-env\""));
        assert!(!base_html.contains("/packages/@base"));
    }

    #[test]
    fn nix_snippet_quotes_non_identifier_segments() {
        let snippet = nix_option_snippet(
            &[
                "aos".into(),
                "services".into(),
                "my.app".into(),
                "port".into(),
            ],
            &OptionType::Port,
        );
        assert_eq!(snippet, "aos.services.\"my.app\".port = /* port */;");
    }
}
