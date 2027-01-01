//! Human-readable formatters and collapsible inspectors for [`OptionType`].
//!
//! Every variant in [`aos_module_format::OptionType`], [`StringConstraint`],
//! [`StringSyntax`], [`ValueConstraint`], and [`ExcludedCharacterClass`] is
//! matched exhaustively so reference pages never fall back to raw minified
//! JSON signatures.

use std::collections::BTreeMap;

use aos_module_format::OptionType;
use aos_module_format::schema::{
    ExcludedCharacterClass, StringConstraint, StringSyntax, ValueConstraint,
};
use maud::{Html, html};

/// Caps recursive type rendering so deeply nested schemas cannot overflow the stack.
const MAX_RENDER_DEPTH: usize = 16;

/// Maximum enum or union alternatives listed inline before truncating with `+N`.
const MAX_INLINE_ENUM_VALUES: usize = 4;

/// Maximum union variants listed inline before truncating with `+N`.
const MAX_INLINE_UNION_VARIANTS: usize = 3;

/// Maximum inline pattern length shown verbatim before summarizing as `(pattern)`.
const MAX_INLINE_PATTERN_CHARS: usize = 24;

/// Maximum allowed integer-set values rendered verbatim in one constraint line.
const MAX_INTEGER_SET_DISPLAY: usize = 12;

/// Concise, monospace inline type signature rendered from an [`OptionType`].
#[derive(Clone, Copy, Debug)]
pub struct TypeSignature<'a>(pub &'a OptionType);

impl TypeSignature<'_> {
    /// Renders the inline type chip.
    #[must_use]
    pub fn render(&self) -> Html {
        let label = format_inline_type(self.0);
        let tooltip = (label.len() > 24).then_some(label.as_str());
        html! {
            code.ref-type title=[tooltip] { (label) }
        }
    }
}

/// Structured, collapsible breakdown of an [`OptionType`].
///
/// Simple primitive types render a compact single-line summary; compound types
/// (enums, records, submodules, unions, maps, refined schemas, and bounded
/// collections) render a collapsible `<details>` disclosure with nested tables
/// and constraint lists.
#[derive(Clone, Copy, Debug)]
pub struct TypeInspector<'a> {
    /// The portable option type to inspect.
    pub option_type: &'a OptionType,
    /// Whether the top-level compound disclosure starts open.
    pub expanded: bool,
}

impl<'a> TypeInspector<'a> {
    /// Creates a collapsed type inspector for `option_type`.
    #[must_use]
    pub fn new(option_type: &'a OptionType) -> Self {
        Self {
            option_type,
            expanded: false,
        }
    }

    /// Controls whether the top-level compound `<details>` starts open.
    #[must_use]
    pub fn expanded(mut self, expanded: bool) -> Self {
        self.expanded = expanded;
        self
    }

    /// Renders the structured type inspector.
    #[must_use]
    pub fn render(&self) -> Html {
        render_inspector_node(self.option_type, self.expanded, 0)
    }
}

/// Formats an [`OptionType`] as a concise human-readable inline signature.
///
/// Never emits raw minified JSON. Deeply nested types truncate cleanly at
/// `MAX_RENDER_DEPTH`.
#[must_use]
pub fn format_inline_type(option_type: &OptionType) -> String {
    format_inline_at(option_type, 0)
}

/// Reports whether `option_type` has structured breakdown details beyond its
/// inline signature (fields, enum values, union variants, or constraints).
#[must_use]
pub fn is_compound(option_type: &OptionType) -> bool {
    match option_type {
        OptionType::Json
        | OptionType::Bool
        | OptionType::Port
        | OptionType::Path
        | OptionType::Duration
        | OptionType::Cidr
        | OptionType::OpaqueReference
        | OptionType::ArtifactReference
        | OptionType::Opaque { .. } => false,
        OptionType::Integer { min, max } => min.is_some() || max.is_some(),
        OptionType::Unsigned { min, max } => min.is_some() || max.is_some(),
        OptionType::String {
            pattern,
            max_length,
        } => pattern.is_some() || max_length.is_some(),
        OptionType::Enum { .. }
        | OptionType::List { .. }
        | OptionType::Set { .. }
        | OptionType::AttrsOf { .. }
        | OptionType::Map { .. }
        | OptionType::Submodule { .. }
        | OptionType::Record { .. }
        | OptionType::DocumentRecord { .. }
        | OptionType::TaggedUnion { .. }
        | OptionType::DisjointUnion { .. }
        | OptionType::Nullable { .. }
        | OptionType::Optional { .. }
        | OptionType::Refined { .. }
        | OptionType::OneOf { .. } => true,
    }
}

/// Formats a [`StringSyntax`] profile as a short readable label.
#[must_use]
pub const fn format_string_syntax(syntax: StringSyntax) -> &'static str {
    match syntax {
        StringSyntax::LocalKeyV1 => "local-key",
        StringSyntax::QualifiedNameV1 => "qualified-name",
        StringSyntax::ExecutionPathV1 => "execution-path",
        StringSyntax::RelativePathV1 => "relative-path",
    }
}

/// Formats an [`ExcludedCharacterClass`] as a readable kebab-case label.
#[must_use]
pub const fn format_excluded_class(class: ExcludedCharacterClass) -> &'static str {
    match class {
        ExcludedCharacterClass::AsciiControl => "ascii-control",
        ExcludedCharacterClass::AsciiSpace => "ascii-space",
        ExcludedCharacterClass::AsciiWhitespace => "ascii-whitespace",
        ExcludedCharacterClass::LineBreak => "line-break",
        ExcludedCharacterClass::LineFeed => "line-feed",
    }
}

/// Formats a [`StringConstraint`] into a concise human-readable label.
#[must_use]
pub fn format_string_constraint(constraint: &StringConstraint) -> String {
    match constraint.syntax {
        Some(syntax) => format!(
            "{} (max {} B)",
            format_string_syntax(syntax),
            constraint.max_length
        ),
        None => format!("str (max {} B)", constraint.max_length),
    }
}

/// Formats a portable [`ValueConstraint`] into a readable English predicate.
#[must_use]
pub fn format_value_constraint(constraint: &ValueConstraint) -> String {
    match constraint {
        ValueConstraint::BooleanValue { value } => format!("must equal {value}"),
        ValueConstraint::StringPattern { pattern } => format!("matches /{pattern}/"),
        ValueConstraint::MinimumSize { minimum } => format!("minimum size: {minimum}"),
        ValueConstraint::IntegerSet { values } => {
            if values.is_empty() {
                "allowed integers: (none)".to_string()
            } else if values.len() <= MAX_INTEGER_SET_DISPLAY {
                let list = values
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("allowed integers: {list}")
            } else {
                let head = values
                    .iter()
                    .take(MAX_INTEGER_SET_DISPLAY)
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let extra = values.len().saturating_sub(MAX_INTEGER_SET_DISPLAY);
                format!("allowed integers: {head}, … +{extra}")
            }
        }
        ValueConstraint::MapKeysPattern { pattern } => format!("map keys match /{pattern}/"),
        ValueConstraint::StringExcludes { classes } => {
            let names = classes
                .iter()
                .map(|class| format_excluded_class(*class))
                .collect::<Vec<_>>()
                .join(", ");
            format!("excludes {names}")
        }
        ValueConstraint::AtMostOneNonNull { fields } => {
            let names = fields
                .iter()
                .map(|field| field.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!("at most one non-null among: {names}")
        }
        ValueConstraint::UniqueAt { path } => format!("unique items at {}", format_key_path(path)),
        ValueConstraint::DisjointAt { left, right } => format!(
            "disjoint lists: {} and {}",
            format_key_path(left),
            format_key_path(right)
        ),
        ValueConstraint::SubsetUnless {
            subset,
            superset,
            unless_path,
            unless_equals,
        } => format!(
            "{} subset of {} unless {} == {}",
            format_key_path(subset),
            format_key_path(superset),
            format_key_path(unless_path),
            unless_equals
        ),
        ValueConstraint::StructuredDocument {
            format_field,
            document_field,
        } => format!(
            "structured document (format: {}, nodes: {})",
            format_field.as_str(),
            document_field.as_str()
        ),
    }
}

fn format_key_path(path: &[aos_module_format::identity::LocalKey]) -> String {
    path.iter()
        .map(|segment| segment.as_str())
        .collect::<Vec<_>>()
        .join(".")
}

fn format_inline_at(option_type: &OptionType, depth: usize) -> String {
    if depth >= MAX_RENDER_DEPTH {
        return "…".to_string();
    }
    let next = depth.saturating_add(1);
    match option_type {
        OptionType::Json => "json".to_string(),
        OptionType::Bool => "bool".to_string(),
        OptionType::Integer { min, max } => format_signed_bounds("int", *min, *max),
        OptionType::Unsigned { min, max } => format_unsigned_bounds("uint", *min, *max),
        OptionType::String {
            pattern,
            max_length,
        } => format_string_inline(pattern.as_deref(), *max_length),
        OptionType::Port => "port".to_string(),
        OptionType::Path => "path".to_string(),
        OptionType::Duration => "duration".to_string(),
        OptionType::Cidr => "cidr".to_string(),
        OptionType::OpaqueReference => "secret-ref".to_string(),
        OptionType::Enum { values } => {
            if values.is_empty() {
                return "enum()".to_string();
            }
            let shown: Vec<String> = values
                .iter()
                .take(MAX_INLINE_ENUM_VALUES)
                .map(|item| format!("\"{}\"", item.value))
                .collect();
            let extra = values.len().saturating_sub(MAX_INLINE_ENUM_VALUES);
            if extra > 0 {
                format!("enum({} | … +{extra})", shown.join(" | "))
            } else {
                format!("enum({})", shown.join(" | "))
            }
        }
        OptionType::List {
            element,
            max_items,
            unique,
            canonical_order,
        } => {
            let inner = format_inline_at(element, next);
            let mut qualifiers = Vec::new();
            if let Some(limit) = max_items {
                qualifiers.push(format!("max {limit}"));
            }
            if *unique {
                qualifiers.push("unique".to_string());
            }
            if *canonical_order {
                qualifiers.push("sorted".to_string());
            }
            if qualifiers.is_empty() {
                format!("list<{inner}>")
            } else {
                format!("list<{inner}> ({})", qualifiers.join(", "))
            }
        }
        OptionType::Set { element } => format!("set<{}>", format_inline_at(element, next)),
        OptionType::AttrsOf { value, .. } => {
            format!("attrsOf<{}>", format_inline_at(value, next))
        }
        OptionType::Map { key, value, .. } => {
            let key_label = key.syntax.map_or("str", format_string_syntax);
            format!("map<{key_label} -> {}>", format_inline_at(value, next))
        }
        OptionType::Submodule { open, .. } => {
            if *open {
                "submodule (open)".to_string()
            } else {
                "submodule".to_string()
            }
        }
        OptionType::Record { .. } => "record".to_string(),
        OptionType::DocumentRecord { .. } => "document-record".to_string(),
        OptionType::TaggedUnion { tag, variants } => {
            let shown: Vec<&str> = variants
                .keys()
                .take(MAX_INLINE_UNION_VARIANTS)
                .map(|key| key.as_str())
                .collect();
            let extra = variants.len().saturating_sub(MAX_INLINE_UNION_VARIANTS);
            if shown.is_empty() {
                format!("taggedUnion(by \"{}\")", tag.as_str())
            } else if extra > 0 {
                format!(
                    "taggedUnion(by \"{}\": {} | … +{extra})",
                    tag.as_str(),
                    shown.join(" | ")
                )
            } else {
                format!(
                    "taggedUnion(by \"{}\": {})",
                    tag.as_str(),
                    shown.join(" | ")
                )
            }
        }
        OptionType::DisjointUnion { variants } => format_union_inline("", variants, next),
        OptionType::Nullable { value } => {
            format!("nullable<{}>", format_inline_at(value, next))
        }
        OptionType::Optional { value } => {
            format!("optional<{}>", format_inline_at(value, next))
        }
        OptionType::Refined { value, .. } => {
            format!("{} (refined)", format_inline_at(value, next))
        }
        OptionType::OneOf { alternatives } => format_union_inline("oneOf", alternatives, next),
        OptionType::Opaque { signature } => {
            let trimmed = signature.trim();
            if trimmed.is_empty() {
                "opaque".to_string()
            } else {
                trimmed.to_string()
            }
        }
        OptionType::ArtifactReference => "artifact-ref".to_string(),
    }
}

fn format_signed_bounds(base: &str, min: Option<i64>, max: Option<i64>) -> String {
    match (min, max) {
        (None, None) => base.to_string(),
        (Some(lo), Some(hi)) => format!("{base} [{lo}..{hi}]"),
        (Some(lo), None) => format!("{base} [{lo}..]"),
        (None, Some(hi)) => format!("{base} [..{hi}]"),
    }
}

fn format_unsigned_bounds(base: &str, min: Option<u64>, max: Option<u64>) -> String {
    match (min, max) {
        (None, None) => base.to_string(),
        (Some(lo), Some(hi)) => format!("{base} [{lo}..{hi}]"),
        (Some(lo), None) => format!("{base} [{lo}..]"),
        (None, Some(hi)) => format!("{base} [..{hi}]"),
    }
}

fn format_string_inline(pattern: Option<&str>, max_length: Option<u64>) -> String {
    match (pattern, max_length) {
        (None, None) => "str".to_string(),
        (None, Some(max)) => format!("str (max {max})"),
        (Some(pat), None) => {
            if pat.chars().count() <= MAX_INLINE_PATTERN_CHARS {
                format!("str /{pat}/")
            } else {
                "str (pattern)".to_string()
            }
        }
        (Some(_), Some(max)) => format!("str (max {max}, pattern)"),
    }
}

fn format_union_inline(wrapper: &str, items: &[OptionType], depth: usize) -> String {
    let shown: Vec<String> = items
        .iter()
        .take(MAX_INLINE_UNION_VARIANTS)
        .map(|item| format_inline_at(item, depth))
        .collect();
    let extra = items.len().saturating_sub(MAX_INLINE_UNION_VARIANTS);
    let joined = if extra > 0 {
        format!("{} | … +{extra}", shown.join(" | "))
    } else {
        shown.join(" | ")
    };
    if wrapper.is_empty() {
        if joined.is_empty() {
            "union()".to_string()
        } else {
            joined
        }
    } else {
        format!("{wrapper}({joined})")
    }
}

fn render_inspector_node(option_type: &OptionType, expanded: bool, depth: usize) -> Html {
    if depth >= MAX_RENDER_DEPTH {
        return html! {
            div.ref-type-inspector.ref-type-primitive {
                (TypeSignature(option_type).render())
                " "
                span.dim { "(nested schema depth limit reached)" }
            }
        };
    }

    let next = depth.saturating_add(1);

    match option_type {
        OptionType::Json => primitive_note(
            option_type,
            Some("Canonical structured JSON without application-specific schema"),
        ),
        OptionType::Bool => primitive_note(option_type, None),
        OptionType::Port => primitive_note(option_type, Some("TCP or UDP port number")),
        OptionType::Path => primitive_note(option_type, Some("Filesystem path")),
        OptionType::Duration => primitive_note(option_type, Some("Duration literal")),
        OptionType::Cidr => primitive_note(option_type, Some("CIDR network prefix")),
        OptionType::OpaqueReference => {
            primitive_note(option_type, Some("Opaque secret or credential reference"))
        }
        OptionType::ArtifactReference => {
            primitive_note(option_type, Some("Immutable artifact reference"))
        }
        OptionType::Opaque { .. } => {
            primitive_note(option_type, Some("Opaque module type signature"))
        }
        OptionType::Integer { min, max } => {
            let note = match (min, max) {
                (None, None) => None,
                (Some(lo), Some(hi)) => Some(format!("Inclusive range {lo} to {hi}")),
                (Some(lo), None) => Some(format!("Minimum {lo} (inclusive)")),
                (None, Some(hi)) => Some(format!("Maximum {hi} (inclusive)")),
            };
            primitive_note(option_type, note.as_deref())
        }
        OptionType::Unsigned { min, max } => {
            let note = match (min, max) {
                (None, None) => None,
                (Some(lo), Some(hi)) => Some(format!("Inclusive unsigned range {lo} to {hi}")),
                (Some(lo), None) => Some(format!("Minimum {lo} (inclusive)")),
                (None, Some(hi)) => Some(format!("Maximum {hi} (inclusive)")),
            };
            primitive_note(option_type, note.as_deref())
        }
        OptionType::String {
            pattern,
            max_length,
        } => {
            if pattern.is_none() && max_length.is_none() {
                return primitive_note(option_type, None);
            }
            html! {
                div.ref-type-inspector {
                    (TypeSignature(option_type).render())
                    ul.ref-constraints {
                        @if let Some(limit) = max_length {
                            li { "Maximum length: " code { (limit) } " bytes" }
                        }
                        @if let Some(pat) = pattern {
                            li { "Pattern: " code { (pat) } }
                        }
                    }
                }
            }
        }
        OptionType::Enum { values } => {
            let summary_meta = plural_count(values.len(), "value", "values");
            compound_details(
                option_type,
                &summary_meta,
                expanded,
                html! {
                    @if values.is_empty() {
                        p.dim { "No allowed values declared." }
                    } @else {
                        ul.ref-enum-list {
                            @for item in values {
                                li { code { (item.value) } }
                            }
                        }
                    }
                },
            )
        }
        OptionType::List {
            element,
            max_items,
            unique,
            canonical_order,
        } => {
            let mut flags = Vec::new();
            if let Some(limit) = max_items {
                flags.push(format!("at most {limit} items"));
            }
            if *unique {
                flags.push("unique items".to_string());
            }
            if *canonical_order {
                flags.push("canonical order".to_string());
            }
            let meta = if flags.is_empty() {
                "ordered list".to_string()
            } else {
                flags.join(" · ")
            };
            compound_details(
                option_type,
                &meta,
                expanded,
                html! {
                    @if !flags.is_empty() {
                        ul.ref-constraints {
                            @for flag in &flags { li { (flag) } }
                        }
                    }
                    div.ref-type-nested {
                        span.ref-meta-label { "Element type" }
                        (render_inspector_node(element, false, next))
                    }
                },
            )
        }
        OptionType::Set { element } => compound_details(
            option_type,
            "unordered set",
            expanded,
            html! {
                div.ref-type-nested {
                    span.ref-meta-label { "Element type" }
                    (render_inspector_node(element, false, next))
                }
            },
        ),
        OptionType::AttrsOf { value, placeholder } => {
            let meta = format!("key placeholder <{placeholder}>");
            compound_details(
                option_type,
                &meta,
                expanded,
                html! {
                    p.ref-type-note {
                        "Dynamic attribute map keyed by " code { "<" (placeholder) ">" } "."
                    }
                    div.ref-type-nested {
                        span.ref-meta-label { "Value type" }
                        (render_inspector_node(value, false, next))
                    }
                },
            )
        }
        OptionType::Map {
            key,
            value,
            max_entries,
        } => {
            let meta = format!("max {max_entries} entries");
            compound_details(
                option_type,
                &meta,
                expanded,
                html! {
                    ul.ref-constraints {
                        li { "Key constraint: " code { (format_string_constraint(key)) } }
                        li { "Maximum entries: " code { (max_entries) } }
                    }
                    div.ref-type-nested {
                        span.ref-meta-label { "Value type" }
                        (render_inspector_node(value, false, next))
                    }
                },
            )
        }
        OptionType::Submodule { fields, open } => {
            let meta = if *open {
                format!("{}, open", plural_count(fields.len(), "field", "fields"))
            } else {
                plural_count(fields.len(), "field", "fields")
            };
            let rows: Vec<(&str, bool, &OptionType)> = fields
                .iter()
                .map(|(name, ty)| (name.as_str(), false, ty))
                .collect();
            compound_details(
                option_type,
                &meta,
                expanded,
                html! {
                    @if *open {
                        p.ref-type-note { "Additional undeclared fields are admitted." }
                    }
                    (render_fields_table("Submodule fields", &rows, next))
                },
            )
        }
        OptionType::Record {
            fields,
            optional_fields,
        } => {
            let meta = plural_count(fields.len(), "field", "fields");
            let rows: Vec<(&str, bool, &OptionType)> = fields
                .iter()
                .map(|(name, ty)| (name.as_str(), optional_fields.contains(name), ty))
                .collect();
            compound_details(
                option_type,
                &meta,
                expanded,
                render_fields_table("Record fields", &rows, next),
            )
        }
        OptionType::DocumentRecord {
            key_max_length,
            fields,
            optional_fields,
        } => {
            let meta = format!(
                "{} · key max {key_max_length} B",
                plural_count(fields.len(), "field", "fields")
            );
            let rows: Vec<(&str, bool, &OptionType)> = fields
                .iter()
                .map(|(name, ty)| (name.as_str(), optional_fields.contains(name), ty))
                .collect();
            compound_details(
                option_type,
                &meta,
                expanded,
                html! {
                    p.ref-type-note {
                        "Preserves application-owned field spelling (max key length "
                        code { (key_max_length) } " bytes)."
                    }
                    (render_fields_table("Document record fields", &rows, next))
                },
            )
        }
        OptionType::TaggedUnion { tag, variants } => {
            let meta = format!(
                "tagged by \"{}\" · {}",
                tag.as_str(),
                plural_count(variants.len(), "variant", "variants")
            );
            compound_details(
                option_type,
                &meta,
                expanded,
                render_tagged_variants(tag.as_str(), variants, next),
            )
        }
        OptionType::DisjointUnion { variants } => {
            let meta = plural_count(variants.len(), "variant", "variants");
            compound_details(
                option_type,
                &meta,
                expanded,
                render_alternatives("Variant", variants, next),
            )
        }
        OptionType::OneOf { alternatives } => {
            let meta = plural_count(alternatives.len(), "alternative", "alternatives");
            compound_details(
                option_type,
                &meta,
                expanded,
                render_alternatives("Alternative", alternatives, next),
            )
        }
        OptionType::Nullable { value } => compound_details(
            option_type,
            "nullable",
            expanded,
            html! {
                p.ref-type-note { "Accepts " code { "null" } " or a value matching the inner schema." }
                div.ref-type-nested {
                    span.ref-meta-label { "Non-null type" }
                    (render_inspector_node(value, false, next))
                }
            },
        ),
        OptionType::Optional { value } => compound_details(
            option_type,
            "optional",
            expanded,
            html! {
                p.ref-type-note { "Accepts " code { "null" } " or a value matching the inner schema." }
                div.ref-type-nested {
                    span.ref-meta-label { "Present type" }
                    (render_inspector_node(value, false, next))
                }
            },
        ),
        OptionType::Refined { value, constraints } => {
            let meta = plural_count(constraints.len(), "constraint", "constraints");
            compound_details(
                option_type,
                &meta,
                expanded,
                html! {
                    div.ref-type-nested {
                        span.ref-meta-label { "Base type" }
                        (render_inspector_node(value, false, next))
                    }
                    div.ref-type-nested {
                        span.ref-meta-label { "Constraints" }
                        ul.ref-constraints {
                            @for constraint in constraints {
                                li { (format_value_constraint(constraint)) }
                            }
                        }
                    }
                },
            )
        }
    }
}

fn primitive_note(option_type: &OptionType, note: Option<&str>) -> Html {
    html! {
        div.ref-type-inspector.ref-type-primitive {
            (TypeSignature(option_type).render())
            @if let Some(note) = note {
                " "
                span.dim { "— " (note) }
            }
        }
    }
}

fn compound_details(option_type: &OptionType, meta: &str, expanded: bool, body: Html) -> Html {
    html! {
        details.ref-type-details open[expanded] {
            summary {
                (TypeSignature(option_type).render())
                " "
                span.ref-type-meta { (meta) }
            }
            div.ref-type-body { (body) }
        }
    }
}

fn render_fields_table(
    caption: &str,
    rows: &[(&str, bool, &OptionType)],
    next_depth: usize,
) -> Html {
    if rows.is_empty() {
        return html! { p.dim { "No fields declared." } };
    }
    html! {
        div.table-scroll role="region" aria-label=(caption) tabindex="0" {
            table.ref-type-table {
                caption.sr-only { (caption) }
                thead {
                    tr {
                        th scope="col" { "Field" }
                        th scope="col" { "Presence" }
                        th scope="col" { "Type" }
                    }
                }
                tbody {
                    @for (name, optional, field_type) in rows {
                        tr {
                            th scope="row" { code { (name) } }
                            td {
                                @if *optional {
                                    span.ref-badge.ref-badge-optional { "optional" }
                                } @else {
                                    span.ref-badge.ref-badge-required { "required" }
                                }
                            }
                            td {
                                @if is_compound(field_type) {
                                    (render_inspector_node(field_type, false, next_depth))
                                } @else {
                                    (TypeSignature(field_type).render())
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_tagged_variants(
    tag: &str,
    variants: &BTreeMap<aos_module_format::identity::LocalKey, OptionType>,
    next_depth: usize,
) -> Html {
    if variants.is_empty() {
        return html! { p.dim { "No variants declared." } };
    }
    html! {
        div.ref-type-variants {
            @for (tag_value, schema) in variants {
                details.ref-type-variant {
                    summary {
                        code { (tag) " = \"" (tag_value.as_str()) "\"" }
                        " "
                        (TypeSignature(schema).render())
                    }
                    div.ref-type-body {
                        (render_inspector_node(schema, true, next_depth))
                    }
                }
            }
        }
    }
}

fn render_alternatives(label: &str, items: &[OptionType], next_depth: usize) -> Html {
    if items.is_empty() {
        return html! { p.dim { "No alternatives declared." } };
    }
    html! {
        ol.ref-type-alternatives {
            @for (index, item) in items.iter().enumerate() {
                li {
                    span.ref-meta-label { (label) " " (index + 1) }
                    " "
                    (render_inspector_node(item, false, next_depth))
                }
            }
        }
    }
}

fn plural_count(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_module_format::OptionEnumValue;
    use aos_module_format::identity::LocalKey;

    fn key(name: &str) -> LocalKey {
        LocalKey::new(name).unwrap()
    }

    #[test]
    fn every_option_type_variant_formats_without_raw_json() {
        let mut submodule_fields = BTreeMap::new();
        submodule_fields.insert("enable".into(), OptionType::Bool);
        submodule_fields.insert(
            "port".into(),
            OptionType::Integer {
                min: Some(0),
                max: Some(65535),
            },
        );

        let mut record_fields = BTreeMap::new();
        record_fields.insert(
            key("name"),
            OptionType::String {
                pattern: None,
                max_length: Some(64),
            },
        );
        record_fields.insert(
            key("note"),
            OptionType::Optional {
                value: Box::new(OptionType::String {
                    pattern: None,
                    max_length: None,
                }),
            },
        );

        let mut doc_fields = BTreeMap::new();
        doc_fields.insert(
            "Content-Type".into(),
            OptionType::String {
                pattern: Some("^[a-z]+/[a-z0-9.+-]+$".into()),
                max_length: Some(128),
            },
        );

        let mut tagged_variants = BTreeMap::new();
        tagged_variants.insert(
            key("tcp"),
            OptionType::Record {
                fields: record_fields.clone(),
                optional_fields: vec![key("note")],
            },
        );
        tagged_variants.insert(key("unix"), OptionType::Path);

        let variants: Vec<OptionType> = vec![
            OptionType::Json,
            OptionType::Bool,
            OptionType::Integer {
                min: Some(0),
                max: Some(65535),
            },
            OptionType::Unsigned {
                min: Some(1),
                max: None,
            },
            OptionType::String {
                pattern: Some("^[a-z]+$".into()),
                max_length: Some(32),
            },
            OptionType::Port,
            OptionType::Path,
            OptionType::Duration,
            OptionType::Cidr,
            OptionType::OpaqueReference,
            OptionType::Enum {
                values: vec![
                    OptionEnumValue { value: "a".into() },
                    OptionEnumValue { value: "b".into() },
                ],
            },
            OptionType::List {
                element: Box::new(OptionType::String {
                    pattern: None,
                    max_length: None,
                }),
                max_items: Some(16),
                unique: true,
                canonical_order: false,
            },
            OptionType::Set {
                element: Box::new(OptionType::Port),
            },
            OptionType::AttrsOf {
                value: Box::new(OptionType::Submodule {
                    fields: submodule_fields.clone(),
                    open: false,
                }),
                placeholder: "name".into(),
            },
            OptionType::Map {
                key: StringConstraint {
                    max_length: 64,
                    syntax: Some(StringSyntax::LocalKeyV1),
                },
                value: Box::new(OptionType::Bool),
                max_entries: 32,
            },
            OptionType::Submodule {
                fields: submodule_fields,
                open: true,
            },
            OptionType::Record {
                fields: record_fields,
                optional_fields: vec![key("note")],
            },
            OptionType::DocumentRecord {
                key_max_length: 128,
                fields: doc_fields,
                optional_fields: vec!["Content-Type".into()],
            },
            OptionType::TaggedUnion {
                tag: key("transport"),
                variants: tagged_variants,
            },
            OptionType::DisjointUnion {
                variants: vec![OptionType::Bool, OptionType::Port],
            },
            OptionType::Nullable {
                value: Box::new(OptionType::Path),
            },
            OptionType::Optional {
                value: Box::new(OptionType::Duration),
            },
            OptionType::Refined {
                value: Box::new(OptionType::String {
                    pattern: None,
                    max_length: None,
                }),
                constraints: vec![
                    ValueConstraint::MinimumSize { minimum: 1 },
                    ValueConstraint::StringExcludes {
                        classes: vec![ExcludedCharacterClass::AsciiControl],
                    },
                ],
            },
            OptionType::OneOf {
                alternatives: vec![OptionType::Cidr, OptionType::Path],
            },
            OptionType::Opaque {
                signature: "package".into(),
            },
            OptionType::ArtifactReference,
        ];

        for ty in &variants {
            let sig = format_inline_type(ty);
            assert!(!sig.is_empty(), "empty signature for {ty:?}");
            assert!(
                !sig.contains("\"kind\":"),
                "raw JSON leaked into inline signature: {sig}"
            );

            let html = TypeInspector::new(ty).expanded(true).render().into_string();
            assert!(
                !html.contains("&quot;kind&quot;:"),
                "raw JSON leaked into inspector HTML: {html}"
            );
            assert!(!html.contains("<script"), "unexpected script tag");
            assert!(!html.contains(" style="), "inline style violates CSP");
        }

        assert_eq!(format_inline_type(&variants[1]), "bool");
        assert_eq!(format_inline_type(&variants[2]), "int [0..65535]");
        assert_eq!(format_inline_type(&variants[10]), "enum(\"a\" | \"b\")");
        assert_eq!(
            format_inline_type(&variants[11]),
            "list<str> (max 16, unique)"
        );
        assert_eq!(format_inline_type(&variants[13]), "attrsOf<submodule>");
    }

    #[test]
    fn inspector_renders_constraints_and_optional_record_fields() {
        let mut fields = BTreeMap::new();
        fields.insert(
            key("host"),
            OptionType::String {
                pattern: None,
                max_length: None,
            },
        );
        fields.insert(key("port"), OptionType::Port);

        let schema = OptionType::Refined {
            value: Box::new(OptionType::Record {
                fields,
                optional_fields: vec![key("port")],
            }),
            constraints: vec![
                ValueConstraint::BooleanValue { value: true },
                ValueConstraint::StringPattern {
                    pattern: "^[a-z]+$".into(),
                },
                ValueConstraint::IntegerSet {
                    values: vec![80, 443],
                },
                ValueConstraint::MapKeysPattern {
                    pattern: "^X-".into(),
                },
                ValueConstraint::AtMostOneNonNull {
                    fields: vec![key("host"), key("port")],
                },
                ValueConstraint::UniqueAt {
                    path: vec![key("items")],
                },
                ValueConstraint::DisjointAt {
                    left: vec![key("allow")],
                    right: vec![key("deny")],
                },
                ValueConstraint::SubsetUnless {
                    subset: vec![key("selected")],
                    superset: vec![key("available")],
                    unless_path: vec![key("mode")],
                    unless_equals: serde_json::json!("all"),
                },
                ValueConstraint::StructuredDocument {
                    format_field: key("format"),
                    document_field: key("nodes"),
                },
            ],
        };

        let html = TypeInspector::new(&schema)
            .expanded(true)
            .render()
            .into_string();
        assert!(html.contains("required"));
        assert!(html.contains("optional"));
        assert!(html.contains("allowed integers: 80, 443"));
        assert!(html.contains("disjoint lists: allow and deny"));
        assert!(html.contains("structured document (format: format, nodes: nodes)"));
    }

    #[test]
    fn deeply_nested_option_type_truncates_cleanly_at_depth_limit() {
        let mut deep = OptionType::Bool;
        for _ in 0..20 {
            deep = OptionType::List {
                element: Box::new(deep),
                max_items: None,
                unique: false,
                canonical_order: false,
            };
        }

        let sig = format_inline_type(&deep);
        assert!(sig.starts_with("list<list<"));
        assert!(sig.contains('…'), "expected depth truncation in {sig}");
        assert!(
            !sig.contains("bool"),
            "depth > MAX_RENDER_DEPTH should truncate before inner bool"
        );

        let html = TypeInspector::new(&deep)
            .expanded(true)
            .render()
            .into_string();
        assert!(
            html.contains("(nested schema depth limit reached)"),
            "expected depth limit notice in inspector HTML"
        );
        assert!(!html.contains("<script"));
        assert!(!html.contains(" style="));
    }
}
