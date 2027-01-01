//! Ability operation disclosure rows and structured contract drawers.
//!
//! [`AbilityOperationRow`] and [`OperationDrawer`] present each merged
//! [`OperationReference`] as a compact, scannable `<details class="ref-op"
//! id="op-...">` disclosure with semantic role badges, handler status,
//! clickable owner links, bounded configured instance chips, structured
//! two-column Inputs & Results tables, and a collapsed raw-JSON fallback.

use std::collections::{BTreeMap, BTreeSet};

use aos_module_docs::runtime::{DefinitionSource, OperationField, OperationReference};
use maud::{Html, html};

use super::prose::render_prose;
use super::types::{TypeInspector, TypeSignature, format_inline_type, is_compound};
use super::{ReferenceContext, operation_anchor};
use crate::web::console::manage::ui;

/// Maximum configured effect instance chips displayed inline before `+N more`.
pub const MAX_INSTANCE_CHIPS: usize = 16;

/// Scannable collapsed/expandable row for one merged ability operation.
#[derive(Clone, Copy, Debug)]
pub struct AbilityOperationRow<'a> {
    /// Ability namespace (for example `"service"`).
    pub ability: &'a str,
    /// Operation name within the ability (for example `"ensure"`).
    pub name: &'a str,
    /// Merged operation reference declaration.
    pub operation: &'a OperationReference,
    /// Registry and coordinate context for owner links and direct doc links.
    pub context: &'a ReferenceContext<'a>,
    /// Optional package owner whose roles (`declares`, `handles`, `consumes`)
    /// should be highlighted. When `None`, roles reflect all sources on the
    /// operation.
    pub focus_owner: Option<&'a str>,
    /// Optional custom DOM `id` when multiple packages on one index page share
    /// the same `ability.operation`. Direct links into the package's reference
    /// page always use the canonical `op-…` anchor.
    pub dom_id: Option<&'a str>,
    /// Whether the disclosure starts expanded.
    pub open: bool,
}

impl<'a> AbilityOperationRow<'a> {
    /// Creates a collapsed [`AbilityOperationRow`] with its canonical `op-…` id.
    #[must_use]
    pub fn new(
        ability: &'a str,
        name: &'a str,
        operation: &'a OperationReference,
        context: &'a ReferenceContext<'a>,
    ) -> Self {
        Self {
            ability,
            name,
            operation,
            context,
            focus_owner: None,
            dom_id: None,
            open: false,
        }
    }

    /// Limits role badges (`declares`, `handles`, `consumes`) to `owner`.
    #[must_use]
    pub fn focus_owner(mut self, owner: Option<&'a str>) -> Self {
        self.focus_owner = owner;
        self
    }

    /// Overrides the rendered `<details id="...">` attribute for multi-package
    /// pages while keeping canonical `#op-…` deep links intact.
    #[must_use]
    pub fn dom_id(mut self, dom_id: Option<&'a str>) -> Self {
        self.dom_id = dom_id;
        self
    }

    /// Controls whether the disclosure starts expanded.
    #[must_use]
    pub fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    /// Renders the `<details class="ref-op" id="op-...">` disclosure row.
    #[must_use]
    pub fn render(&self) -> Html {
        let canonical_anchor = operation_anchor(self.ability, self.name);
        let id = self.dom_id.unwrap_or(&canonical_anchor);
        let qualified = format!("{}.{}", self.ability, self.name);

        let declares = role_present(
            self.focus_owner,
            self.operation
                .sources
                .input
                .iter()
                .chain(&self.operation.sources.result),
        );
        let handles = role_present(self.focus_owner, self.operation.sources.handler.iter());
        let consumes = role_present(self.focus_owner, self.operation.sources.effects.iter());

        let instance_count = self.operation.configured_effects.len();
        let input_count = self.operation.input.len();
        let result_count = self.operation.result.len();

        let handler_pill = if self.operation.handler_available {
            ui::badge(ui::Tone::Good, "selected")
        } else {
            ui::badge(ui::Tone::Warn, "unselected")
        };

        html! {
            details.ref-op
                id=(id)
                open[self.open]
                data-ref-item
                data-ref-kind="operation"
                data-ref-path=(qualified)
                data-ref-ability=(self.ability) {
                summary.ref-op-summary {
                    div.ref-op-head {
                        code.ref-op-name {
                            span.ref-path-prefix { (self.ability) "." }
                            strong.ref-path-leaf { (self.name) }
                        }
                        span.ref-badges {
                            @if declares { (ui::badge(ui::Tone::Busy, "declares")) }
                            @if handles { (ui::badge(ui::Tone::Good, "handles")) }
                            @if consumes { (ui::badge(ui::Tone::Quiet, "consumes")) }
                            (handler_pill)
                        }
                        span.ref-op-stats {
                            span.ref-op-stat {
                                (instance_count)
                                @if instance_count == 1 { " instance" } @else { " instances" }
                            }
                            span.ref-op-stat {
                                (input_count) " in · " (result_count) " out"
                            }
                        }
                    }
                }
                (OperationDrawer {
                    ability: self.ability,
                    name: self.name,
                    operation: self.operation,
                    context: self.context,
                    permalink_anchor: id,
                    canonical_anchor: &canonical_anchor,
                }.render())
            }
        }
    }
}

/// Expanded detail body rendered inside an [`AbilityOperationRow`].
#[derive(Clone, Copy, Debug)]
pub struct OperationDrawer<'a> {
    /// Ability namespace.
    pub ability: &'a str,
    /// Operation name within the ability.
    pub name: &'a str,
    /// Merged operation reference declaration.
    pub operation: &'a OperationReference,
    /// Registry and coordinate context for owner links and direct doc links.
    pub context: &'a ReferenceContext<'a>,
    /// In-page fragment copied by the permalink button.
    pub permalink_anchor: &'a str,
    /// Canonical `op-…` anchor used for direct links into `/-/docs/<pkg>/<ver>/<plat>`.
    pub canonical_anchor: &'a str,
}

impl OperationDrawer<'_> {
    /// Renders the owner matrix, bounded instance chips, structured Inputs &
    /// Results tables, collapsed raw-JSON contract fallback, and direct links.
    #[must_use]
    pub fn render(&self) -> Html {
        let qualified = format!("{}.{}", self.ability, self.name);
        let direct_href = self.context.current_docs_href(Some(self.canonical_anchor));

        let default_inputs: BTreeSet<&str> = self
            .operation
            .input_defaults
            .iter()
            .filter_map(|path| path.first().map(String::as_str))
            .collect();

        let input_json = serde_json::to_string_pretty(&self.operation.input_type)
            .unwrap_or_else(|_| format_inline_type(&self.operation.input_type));
        let result_json = serde_json::to_string_pretty(&self.operation.result_type)
            .unwrap_or_else(|_| format_inline_type(&self.operation.result_type));

        html! {
            div.ref-drawer.ref-op-body {
                dl.ref-owner-matrix {
                    div {
                        dt { "Input declared by" }
                        dd { (render_owners(self.context, &self.operation.sources.input)) }
                    }
                    div {
                        dt { "Result declared by" }
                        dd { (render_owners(self.context, &self.operation.sources.result)) }
                    }
                    div {
                        dt { "Handled by" }
                        dd { (render_owners(self.context, &self.operation.sources.handler)) }
                    }
                    div {
                        dt { "Effects configured by" }
                        dd { (render_owners(self.context, &self.operation.sources.effects)) }
                    }
                }

                div.ref-drawer-section {
                    h4 {
                        "Configured instances "
                        span.ref-count { "(" (self.operation.configured_effects.len()) ")" }
                    }
                    (render_instance_chips(&self.operation.configured_effects))
                }

                div.ref-op-io {
                    div.ref-op-io-col {
                        h4 {
                            "Inputs "
                            span.ref-count { "(" (self.operation.input.len()) ")" }
                        }
                        (render_field_table(
                            &format!("{qualified} inputs"),
                            &self.operation.input,
                            Some(&default_inputs),
                        ))
                    }
                    div.ref-op-io-col {
                        h4 {
                            "Results "
                            span.ref-count { "(" (self.operation.result.len()) ")" }
                        }
                        (render_field_table(
                            &format!("{qualified} results"),
                            &self.operation.result,
                            None,
                        ))
                    }
                }

                details.ref-raw-contract {
                    summary { "Raw JSON contracts" }
                    div.ref-raw-contract-body {
                        div.ref-drawer-section {
                            div.ref-raw-head {
                                span.ref-meta-label { "Complete input contract" }
                                button.copy
                                    type="button"
                                    data-copy=(input_json)
                                    aria-label=(format!("Copy input contract JSON for {qualified}")) {
                                    "Copy"
                                }
                            }
                            pre.ref-code-block tabindex="0" { code { (input_json) } }
                        }
                        div.ref-drawer-section {
                            div.ref-raw-head {
                                span.ref-meta-label { "Complete result contract" }
                                button.copy
                                    type="button"
                                    data-copy=(result_json)
                                    aria-label=(format!("Copy result contract JSON for {qualified}")) {
                                    "Copy"
                                }
                            }
                            pre.ref-code-block tabindex="0" { code { (result_json) } }
                        }
                    }
                }

                div.ref-drawer-footer {
                    span.ref-drawer-direct {
                        @if let Some(href) = direct_href {
                            a.ref-direct-link href=(href) { "Exact package reference →" }
                        }
                    }
                    span.ref-drawer-actions {
                        a.ref-anchor-link
                            href=(format!("#{}", self.permalink_anchor))
                            title="Direct link to operation" { "#" }
                        button.copy.ref-permalink-btn
                            type="button"
                            data-copy-anchor=(self.permalink_anchor)
                            aria-label=(format!("Copy permalink to {qualified}")) {
                            "Copy link"
                        }
                    }
                }
            }
        }
    }
}

fn role_present<'a>(
    focus_owner: Option<&str>,
    mut sources: impl Iterator<Item = &'a DefinitionSource>,
) -> bool {
    match focus_owner {
        Some(owner) => sources.any(|source| source.owner == owner),
        None => sources.next().is_some(),
    }
}

fn render_owners(context: &ReferenceContext<'_>, sources: &[DefinitionSource]) -> Html {
    let unique: BTreeSet<&str> = sources.iter().map(|source| source.owner.as_str()).collect();
    if unique.is_empty() {
        return html! { span.dim { "—" } };
    }
    html! {
        span.ref-chips {
            @for owner in unique {
                (context.owner_chip(owner))
            }
        }
    }
}

fn render_instance_chips(instances: &[String]) -> Html {
    if instances.is_empty() {
        return html! { p.dim { "No configured instances." } };
    }
    let extra = instances.len().saturating_sub(MAX_INSTANCE_CHIPS);
    html! {
        ul.ref-chips {
            @for instance in instances.iter().take(MAX_INSTANCE_CHIPS) {
                li { code.ref-chip { (instance) } }
            }
            @if extra > 0 {
                li { span.ref-chip.ref-chip-more { "+" (extra) " more" } }
            }
        }
    }
}

fn render_field_table(
    caption: &str,
    fields: &BTreeMap<String, OperationField>,
    defaults: Option<&BTreeSet<&str>>,
) -> Html {
    if fields.is_empty() {
        return html! { p.dim { "None declared." } };
    }
    html! {
        div.table-scroll role="region" aria-label=(caption) tabindex="0" {
            table.ref-io-table {
                caption.sr-only { (caption) }
                thead {
                    tr {
                        th scope="col" { "Field" }
                        th scope="col" { "Type" }
                        th scope="col" { "Description" }
                    }
                }
                tbody {
                    @for (name, field) in fields {
                        @let has_default = defaults.is_some_and(|set| set.contains(name.as_str()));
                        tr {
                            th scope="row" {
                                code { (name) }
                                @if has_default {
                                    " "
                                    span.ref-badge.ref-badge-default { "default" }
                                }
                            }
                            td {
                                @if is_compound(&field.option_type) {
                                    (TypeInspector::new(&field.option_type).render())
                                } @else {
                                    (TypeSignature(&field.option_type).render())
                                }
                            }
                            td {
                                @if field.description.trim().is_empty() {
                                    span.dim { "—" }
                                } @else {
                                    (render_prose(&field.description))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_module_docs::runtime::OperationSources;
    use aos_module_format::OptionType;

    fn source(owner: &str) -> DefinitionSource {
        DefinitionSource {
            file: "/module.nix".into(),
            owner: owner.into(),
            priority: 100,
            provenance: "package".into(),
        }
    }

    fn sample_operation(handler_available: bool, instances: usize) -> OperationReference {
        let mut input = BTreeMap::new();
        input.insert(
            "unit".into(),
            OperationField {
                description: "Target systemd unit name.".into(),
                option_type: OptionType::String {
                    pattern: None,
                    max_length: Some(128),
                },
            },
        );
        let mut result = BTreeMap::new();
        result.insert(
            "active".into(),
            OperationField {
                description: "Whether the unit is active.".into(),
                option_type: OptionType::Bool,
            },
        );

        OperationReference {
            input,
            result,
            input_type: OptionType::Submodule {
                fields: BTreeMap::from([(
                    "unit".into(),
                    OptionType::String {
                        pattern: None,
                        max_length: Some(128),
                    },
                )]),
                open: false,
            },
            input_defaults: vec![vec!["unit".into()]],
            result_type: OptionType::Submodule {
                fields: BTreeMap::from([("active".into(), OptionType::Bool)]),
                open: false,
            },
            handler_available,
            configured_effects: (0..instances).map(|i| format!("inst-{i:02}")).collect(),
            sources: OperationSources {
                input: vec![source("@base")],
                result: vec![source("@base")],
                handler: vec![source("systemd-backend")],
                effects: vec![source("nginx")],
            },
        }
    }

    #[test]
    fn operation_row_renders_badges_owner_links_bounded_chips_and_deep_link() {
        let ctx = ReferenceContext::new("andyl/aos")
            .with_release(Some("2026.9.0"))
            .with_coordinate("nginx", "1.27.0", "x86_64-linux")
            .with_digest(Some("sha256:deadbeef"));

        let op = sample_operation(true, 20);
        let html = AbilityOperationRow::new("service", "ensure", &op, &ctx)
            .render()
            .into_string();

        let anchor = operation_anchor("service", "ensure");
        assert!(html.contains(&format!("id=\"{anchor}\"")));
        assert!(html.contains("class=\"ref-op\""));
        assert!(html.contains("declares"));
        assert!(html.contains("handles"));
        assert!(html.contains("consumes"));
        assert!(html.contains("selected"));
        assert!(html.contains("20 instances"));
        assert!(html.contains("1 in · 1 out"));

        // Non-@ owners link to their package pages; @base stays an unlinked chip.
        assert!(html.contains("href=\"/andyl/aos/-/packages/systemd-backend?release=2026.9.0\""));
        assert!(html.contains("href=\"/andyl/aos/-/packages/nginx?release=2026.9.0\""));
        assert!(html.contains("class=\"ref-owner ref-owner-env\""));
        assert!(!html.contains("/packages/@base"));

        // Configured instance chips are bounded to MAX_INSTANCE_CHIPS with +N more.
        assert!(html.contains("inst-15"));
        assert!(!html.contains("inst-16"));
        assert!(html.contains("+4 more"));

        // Direct reference link includes exact coordinate, release, digest, and #op- anchor.
        assert!(html.contains(&format!(
            "href=\"/andyl/aos/-/docs/nginx/1.27.0/x86_64-linux?release=2026.9.0&amp;digest=sha256%3Adeadbeef#{anchor}\""
        )));

        // Raw JSON contract details are present and closed by default.
        assert!(
            html.contains(
                "<details class=\"ref-raw-contract\"><summary>Raw JSON contracts</summary>"
            )
        );
        assert!(!html.contains("<details class=\"ref-raw-contract\" open"));
        assert!(!html.contains("<script"));
        assert!(!html.contains(" style="));
    }

    #[test]
    fn unselected_handler_and_focus_owner_filter_role_badges() {
        let ctx = ReferenceContext::new("acme/main").with_release(Some("1.0.0"));
        let op = sample_operation(false, 1);
        let html = AbilityOperationRow::new("service", "reload", &op, &ctx)
            .focus_owner(Some("nginx"))
            .render()
            .into_string();

        assert!(html.contains("unselected"));
        assert!(html.contains("1 instance<"));
        assert!(html.contains("consumes"));
        assert!(!html.contains("declares"));
        assert!(!html.contains("handles"));
    }
}
