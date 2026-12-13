//! Closed portable schemas for values crossing ability boundaries.
//!
//! The vocabulary deliberately excludes executable predicates and remote
//! schema references. String constraints use named syntax profiles so Nix,
//! native Rust, and web consumers can implement identical semantics.
//!
//! Variants carry an explicit `kind` tag:
//!
//! ```json
//! {"kind":"optional","value":{"kind":"boolean"}}
//! ```

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::identity::LocalKey;

/// Names one field path within a refined value.
pub type ValuePath = Vec<LocalKey>;

/// Names a portable character class that a refined string may exclude.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ExcludedCharacterClass {
    /// Excludes ASCII control characters.
    AsciiControl,
    /// Excludes the ASCII space character.
    AsciiSpace,
    /// Excludes ASCII whitespace characters.
    AsciiWhitespace,
    /// Excludes carriage returns and line feeds.
    LineBreak,
    /// Excludes line feeds while preserving carriage returns and other whitespace.
    LineFeed,
}

/// Defines a closed, portable predicate applied after a value's base schema.
///
/// Each variant is data rather than executable code, so every schema consumer
/// can enforce and describe the same constraint.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ValueConstraint {
    /// Restricts the root Boolean to one exact value.
    BooleanValue {
        /// The accepted Boolean value.
        value: bool,
    },
    /// Requires the root string to match the complete regular expression.
    StringPattern {
        /// Portable regular expression matched against the entire string.
        pattern: String,
    },
    /// Requires the root string, list, or map to contain at least this many items.
    MinimumSize {
        /// Inclusive minimum byte length or collection cardinality.
        minimum: u64,
    },
    /// Restricts the root integer to a sorted set of accepted values.
    IntegerSet {
        /// Accepted integers in canonical ascending order.
        values: Vec<i64>,
    },
    /// Requires every root map key to match the complete regular expression.
    MapKeysPattern {
        /// Portable regular expression matched against every map key.
        pattern: String,
    },
    /// Requires the root string to omit the named portable character classes.
    StringExcludes {
        /// Character classes that may not occur, in canonical order.
        classes: Vec<ExcludedCharacterClass>,
    },
    /// Allows at most one named root-record field to contain a non-null value.
    AtMostOneNonNull {
        /// Root-record fields participating in the constraint.
        #[schemars(with = "Vec<String>")]
        fields: Vec<LocalKey>,
    },
    /// Requires the list at a record path to contain distinct canonical values.
    UniqueAt {
        /// Path to the nested list.
        #[schemars(with = "Vec<String>")]
        path: ValuePath,
    },
    /// Requires the two lists at record paths to contain no common value.
    DisjointAt {
        /// Path to the first nested list.
        #[schemars(with = "Vec<String>")]
        left: ValuePath,
        /// Path to the second nested list.
        #[schemars(with = "Vec<String>")]
        right: ValuePath,
    },
    /// Requires one list to be a subset of another unless a field equals a value.
    SubsetUnless {
        /// Path to the list whose members must be allowed.
        #[schemars(with = "Vec<String>")]
        subset: ValuePath,
        /// Path to the list containing the allowed members.
        #[schemars(with = "Vec<String>")]
        superset: ValuePath,
        /// Path to the discriminator that can bypass the subset requirement.
        #[schemars(with = "Vec<String>")]
        unless_path: ValuePath,
        /// Exact JSON value that bypasses the subset requirement.
        unless_equals: serde_json::Value,
    },
    /// Requires a canonical rooted structured-document node list.
    StructuredDocument {
        /// Root-record field containing the document format name.
        #[schemars(with = "String")]
        format_field: LocalKey,
        /// Root-record field containing the flattened document nodes.
        #[schemars(with = "String")]
        document_field: LocalKey,
    },
}

impl ValueConstraint {
    /// Reports whether a canonical JSON value satisfies this constraint.
    #[must_use]
    pub fn admits(&self, value: &serde_json::Value) -> bool {
        use serde_json::Value;

        match self {
            Self::BooleanValue { value: expected } => value.as_bool() == Some(*expected),
            Self::StringPattern { pattern } => value
                .as_str()
                .is_some_and(|text| complete_pattern_matches(pattern, text)),
            Self::MinimumSize { minimum } => match value {
                Value::String(text) => text.len() as u64 >= *minimum,
                Value::Array(items) => items.len() as u64 >= *minimum,
                Value::Object(fields) => fields.len() as u64 >= *minimum,
                _ => false,
            },
            Self::IntegerSet { values } => value
                .as_i64()
                .is_some_and(|integer| values.binary_search(&integer).is_ok()),
            Self::MapKeysPattern { pattern } => value.as_object().is_some_and(|fields| {
                fields
                    .keys()
                    .all(|name| complete_pattern_matches(pattern, name))
            }),
            Self::StringExcludes { classes } => value.as_str().is_some_and(|text| {
                text.chars().all(|character| {
                    classes.iter().all(|class| match class {
                        ExcludedCharacterClass::AsciiControl => !character.is_ascii_control(),
                        ExcludedCharacterClass::AsciiSpace => character != ' ',
                        ExcludedCharacterClass::AsciiWhitespace => !character.is_ascii_whitespace(),
                        ExcludedCharacterClass::LineBreak => character != '\n' && character != '\r',
                        ExcludedCharacterClass::LineFeed => character != '\n',
                    })
                })
            }),
            Self::AtMostOneNonNull { fields } => value.as_object().is_some_and(|record| {
                fields
                    .iter()
                    .filter(|field| {
                        record
                            .get(field.as_str())
                            .is_some_and(|value| !value.is_null())
                    })
                    .count()
                    <= 1
            }),
            Self::UniqueAt { path } => value_at_path(value, path).is_some_and(unique_array),
            Self::DisjointAt { left, right } => {
                match (value_at_path(value, left), value_at_path(value, right)) {
                    (Some(Value::Array(left)), Some(Value::Array(right))) => {
                        left.iter().all(|item| !right.contains(item))
                    }
                    _ => false,
                }
            }
            Self::SubsetUnless {
                subset,
                superset,
                unless_path,
                unless_equals,
            } => {
                value_at_path(value, unless_path) == Some(unless_equals)
                    || match (value_at_path(value, subset), value_at_path(value, superset)) {
                        (Some(Value::Array(subset)), Some(Value::Array(superset))) => {
                            subset.iter().all(|item| superset.contains(item))
                        }
                        _ => false,
                    }
            }
            Self::StructuredDocument {
                format_field,
                document_field,
            } => {
                validate_structured_document(value, format_field.as_str(), document_field.as_str())
            }
        }
    }

    /// Returns the stable schema discriminator for diagnostics and documentation.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::BooleanValue { .. } => "boolean-value",
            Self::StringPattern { .. } => "string-pattern",
            Self::MinimumSize { .. } => "minimum-size",
            Self::IntegerSet { .. } => "integer-set",
            Self::MapKeysPattern { .. } => "map-keys-pattern",
            Self::StringExcludes { .. } => "string-excludes",
            Self::AtMostOneNonNull { .. } => "at-most-one-non-null",
            Self::UniqueAt { .. } => "unique-at",
            Self::DisjointAt { .. } => "disjoint-at",
            Self::SubsetUnless { .. } => "subset-unless",
            Self::StructuredDocument { .. } => "structured-document",
        }
    }

    /// Reports whether this constraint can refine the supplied base schema.
    ///
    /// Compatibility includes referenced-field existence and type checks, so
    /// an invalid declaration is rejected before any value is evaluated.
    #[must_use]
    pub fn is_compatible_with(&self, base_schema: &ValueSchema) -> bool {
        let base_schema = refined_base(base_schema);
        match self {
            Self::BooleanValue { .. } => matches!(base_schema, ValueSchema::Boolean),
            Self::StringPattern { .. } | Self::StringExcludes { .. } => {
                is_string_schema(base_schema)
            }
            Self::MinimumSize { minimum } => {
                maximum_cardinality(base_schema).is_some_and(|maximum| *minimum <= maximum)
            }
            Self::IntegerSet { values } => match base_schema {
                ValueSchema::Integer { minimum, maximum } => values
                    .iter()
                    .all(|value| value >= minimum && value <= maximum),
                _ => false,
            },
            Self::MapKeysPattern { .. } => matches!(base_schema, ValueSchema::Map { .. }),
            Self::AtMostOneNonNull { fields } => match base_schema {
                ValueSchema::Record {
                    fields: declared, ..
                } => fields.iter().all(|field| declared.contains_key(field)),
                ValueSchema::DocumentRecord {
                    fields: declared, ..
                } => fields
                    .iter()
                    .all(|field| declared.contains_key(field.as_str())),
                _ => false,
            },
            Self::UniqueAt { path } => schemas_at_path(base_schema, path).is_some_and(|schemas| {
                schemas
                    .iter()
                    .all(|schema| matches!(refined_base(schema), ValueSchema::List { .. }))
            }),
            Self::DisjointAt { left, right } => compatible_list_paths(base_schema, left, right),
            Self::SubsetUnless {
                subset,
                superset,
                unless_path,
                unless_equals,
            } => {
                compatible_list_paths(base_schema, subset, superset)
                    && path_admits_literal(base_schema, unless_path, unless_equals)
            }
            Self::StructuredDocument {
                format_field,
                document_field,
            } => {
                matches!(
                    base_schema,
                    ValueSchema::Record { .. } | ValueSchema::DocumentRecord { .. }
                ) && schemas_at_path(base_schema, std::slice::from_ref(format_field)).is_some_and(
                    |schemas| {
                        schemas
                            .iter()
                            .all(|schema| is_string_schema(refined_base(schema)))
                    },
                ) && schemas_at_path(base_schema, std::slice::from_ref(document_field)).is_some_and(
                    |schemas| {
                        schemas
                            .iter()
                            .all(|schema| matches!(refined_base(schema), ValueSchema::List { .. }))
                    },
                )
            }
        }
    }

    /// Reports whether constraint data fits the shared schema limits.
    #[must_use]
    pub fn is_within_limits(&self, max_string_bytes: u64, max_items: u64) -> bool {
        let strings_and_items = match self {
            Self::BooleanValue { .. } => return max_items > 0,
            Self::StringPattern { pattern } | Self::MapKeysPattern { pattern } => {
                return pattern.len() as u64 <= max_string_bytes;
            }
            Self::StringExcludes { classes } => {
                return classes.len() as u64 <= max_items;
            }
            Self::MinimumSize { minimum } => return *minimum <= max_items,
            Self::IntegerSet { values } => {
                return values.len() as u64 <= max_items;
            }
            Self::AtMostOneNonNull { fields } => fields.len(),
            Self::UniqueAt { path } => path.len(),
            Self::DisjointAt { left, right } => left.len().saturating_add(right.len()),
            Self::SubsetUnless {
                subset,
                superset,
                unless_path,
                unless_equals,
            } => {
                let Ok(encoded) = aos_core::json::to_vec(unless_equals) else {
                    return false;
                };
                if encoded.len() as u64 > max_string_bytes {
                    return false;
                }
                subset
                    .len()
                    .saturating_add(superset.len())
                    .saturating_add(unless_path.len())
            }
            Self::StructuredDocument { .. } => 2,
        };
        strings_and_items > 0 && strings_and_items as u64 <= max_items
    }
}


mod pattern;
mod validate;
#[cfg(test)]
mod tests;

pub use validate::portable_pattern_is_valid;
pub(crate) use validate::string_matches;
use validate::*;

/// Identifies one top-level JSON representation admitted by a schema.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum JsonValueKind {
    /// JSON array.
    Array,
    /// JSON Boolean.
    Boolean,
    /// JSON number.
    Number,
    /// JSON object.
    Object,
    /// JSON string.
    String,
}

impl JsonValueKind {
    /// Returns the top-level kind of a non-null JSON value.
    #[must_use]
    pub const fn of_json(value: &serde_json::Value) -> Option<Self> {
        match value {
            serde_json::Value::Null => None,
            serde_json::Value::Bool(_) => Some(Self::Boolean),
            serde_json::Value::Number(_) => Some(Self::Number),
            serde_json::Value::String(_) => Some(Self::String),
            serde_json::Value::Array(_) => Some(Self::Array),
            serde_json::Value::Object(_) => Some(Self::Object),
        }
    }
}

/// Names a closed, cross-consumer string grammar.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StringSyntax {
    /// Uses the version-1 local-key grammar `[A-Za-z0-9._-]+`.
    LocalKeyV1,
    /// Uses at least two dot-separated `[A-Za-z0-9_-]+` segments.
    QualifiedNameV1,
    /// Uses a normalized absolute path with no empty, `.` or `..` components.
    ExecutionPathV1,
    /// Uses a normalized relative path with no empty, `.` or `..` components.
    RelativePathV1,
}

/// Constrains strings used as values or map keys.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StringConstraint {
    /// Sets the maximum UTF-8 byte length.
    pub max_length: u64,
    /// Selects an optional closed syntax profile.
    pub syntax: Option<StringSyntax>,
}

impl StringConstraint {
    /// Checks UTF-8 length and the selected portable syntax profile.
    #[must_use]
    pub fn admits(&self, value: &str) -> bool {
        string_matches(self.max_length, self.syntax, value)
    }
}

/// Defines one closed portable value schema.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ValueSchema {
    /// Accepts a JSON Boolean.
    Boolean,
    /// Accepts a bounded signed integer.
    Integer {
        /// Inclusive minimum accepted value.
        minimum: i64,
        /// Inclusive maximum accepted value.
        maximum: i64,
    },
    /// Accepts a bounded string under an optional syntax profile.
    String {
        /// Maximum UTF-8 byte length.
        max_length: u64,
        /// Optional closed syntax profile.
        syntax: Option<StringSyntax>,
    },
    /// Accepts exactly one member of a sorted closed string set.
    StringEnum {
        /// Allowed values in canonical byte order.
        values: Vec<String>,
    },
    /// Accepts an ordered bounded list.
    List {
        /// Schema applied to each list element.
        element: Box<ValueSchema>,
        /// Maximum number of elements.
        max_items: u64,
        /// Requires every element's canonical JSON encoding to be distinct.
        #[serde(default, skip_serializing_if = "aos_core::serde_helpers::is_false")]
        unique: bool,
        /// Requires strict ascending order by canonical JSON encoding.
        #[serde(default, skip_serializing_if = "aos_core::serde_helpers::is_false")]
        canonical_order: bool,
    },
    /// Accepts a bounded map with constrained string keys.
    Map {
        /// Constraint applied to every member name.
        key: StringConstraint,
        /// Schema applied to every member value.
        value: Box<ValueSchema>,
        /// Maximum number of entries.
        max_entries: u64,
    },
    /// Accepts a closed record with named optional fields.
    Record {
        /// Defines every permitted field in canonical key order.
        fields: BTreeMap<LocalKey, ValueSchema>,
        /// Names fields that may be absent, in canonical key order.
        optional_fields: Vec<LocalKey>,
    },
    /// Accepts a closed object whose application-owned keys retain their spelling.
    DocumentRecord {
        /// Maximum UTF-8 byte length of every declared field name.
        key_max_length: u64,
        /// Defines every permitted document field in canonical key order.
        fields: BTreeMap<String, ValueSchema>,
        /// Names fields that may be absent, in canonical key order.
        optional_fields: Vec<String>,
    },
    /// Accepts one closed record variant selected by a string tag field.
    TaggedUnion {
        /// Names the discriminating record field.
        tag: LocalKey,
        /// Maps each allowed tag value to its complete record schema.
        variants: BTreeMap<LocalKey, ValueSchema>,
    },
    /// Accepts one raw JSON value from variants with distinct top-level kinds.
    DisjointUnion {
        /// Schemas ordered by their top-level JSON kind.
        variants: Vec<ValueSchema>,
    },
    /// Accepts explicit null or a value satisfying the nested schema.
    Optional {
        /// Schema for the present value.
        value: Box<ValueSchema>,
    },
    /// Applies portable predicates to a nested schema.
    Refined {
        /// Base schema validated before the refinements.
        value: Box<ValueSchema>,
        /// Non-empty ordered constraints applied to the validated value.
        constraints: Vec<ValueConstraint>,
    },
    /// Accepts an immutable [`aos_artifact_evidence::ArtifactReference`].
    ArtifactReference,
    /// Accepts a runtime-generated [`crate::TransactionBlobReference`].
    TransactionBlobReference,
}

impl ValueSchema {
    /// Returns one exact string discriminator declared for a closed record field.
    ///
    /// This derives a wire discriminator from the canonical schema instead of
    /// requiring consumers to repeat the package-owned literal.
    #[must_use]
    pub fn singleton_string_field(&self, field: &str) -> Option<&str> {
        self.singleton_string_path(&[field])
    }

    /// Returns one exact string discriminator at a required closed-record path.
    ///
    /// Each segment must name a required field. This permits provider protocols
    /// to derive nested evidence discriminators without copying schema literals.
    #[must_use]
    pub fn singleton_string_path(&self, path: &[&str]) -> Option<&str> {
        if let Self::Refined { value, .. } = self {
            return value.singleton_string_path(path);
        }
        let (field, rest) = path.split_first()?;
        let schema = self.required_field(field)?;
        if !rest.is_empty() {
            return schema.singleton_string_path(rest);
        }
        let Self::StringEnum { values } = schema else {
            return None;
        };
        let [value] = values.as_slice() else {
            return None;
        };
        Some(value)
    }

    fn required_field(&self, field: &str) -> Option<&Self> {
        match self {
            Self::Record {
                fields,
                optional_fields,
            } => {
                let (key, schema) = fields.iter().find(|(name, _)| name.as_str() == field)?;
                (!optional_fields.contains(key)).then_some(schema)
            }
            Self::DocumentRecord {
                fields,
                optional_fields,
                ..
            } => (!optional_fields.iter().any(|name| name == field))
                .then(|| fields.get(field))
                .flatten(),
            Self::Refined { value, .. } => value.required_field(field),
            _ => None,
        }
    }

    /// Reports whether recursive schema nesting and collection growth stay bounded.
    #[must_use]
    pub fn is_within_limits(&self, max_depth: u32, max_items: u64) -> bool {
        let mut item_count = 0_u64;
        let mut stack = vec![(self, 1_u32)];

        while let Some((schema, depth)) = stack.pop() {
            if depth > max_depth {
                return false;
            }

            let child_depth = depth.saturating_add(1);
            match schema {
                Self::List { element, .. }
                | Self::Map { value: element, .. }
                | Self::Optional { value: element } => stack.push((element, child_depth)),
                Self::Refined { value, constraints } => {
                    item_count = item_count.saturating_add(constraints.len() as u64);
                    if constraints.is_empty()
                        || item_count > max_items
                        || constraints
                            .iter()
                            .any(|constraint| !constraint.is_within_limits(1_048_576, max_items))
                    {
                        return false;
                    }
                    stack.push((value, child_depth));
                }
                Self::Record {
                    fields,
                    optional_fields,
                } => {
                    item_count = item_count
                        .saturating_add(fields.len() as u64)
                        .saturating_add(optional_fields.len() as u64);
                    if item_count > max_items {
                        return false;
                    }
                    stack.extend(fields.values().map(|field| (field, child_depth)));
                }
                Self::DocumentRecord {
                    fields,
                    optional_fields,
                    ..
                } => {
                    item_count = item_count
                        .saturating_add(fields.len() as u64)
                        .saturating_add(optional_fields.len() as u64);
                    if item_count > max_items {
                        return false;
                    }
                    stack.extend(fields.values().map(|field| (field, child_depth)));
                }
                Self::TaggedUnion { variants, .. } => {
                    item_count = item_count.saturating_add(variants.len() as u64);
                    if item_count > max_items {
                        return false;
                    }
                    stack.extend(variants.values().map(|variant| (variant, child_depth)));
                }
                Self::DisjointUnion { variants } => {
                    item_count = item_count.saturating_add(variants.len() as u64);
                    if item_count > max_items {
                        return false;
                    }
                    stack.extend(variants.iter().map(|variant| (variant, child_depth)));
                }
                Self::Boolean
                | Self::Integer { .. }
                | Self::String { .. }
                | Self::ArtifactReference
                | Self::TransactionBlobReference => {}
                Self::StringEnum { values } => {
                    item_count = item_count.saturating_add(values.len() as u64);
                    if item_count > max_items {
                        return false;
                    }
                }
            }
        }

        true
    }

    /// Returns the single top-level JSON kind admitted by this schema.
    ///
    /// Optional and disjoint-union schemas return `None` because they can admit
    /// more than one top-level representation.
    #[must_use]
    pub const fn top_level_json_kind(&self) -> Option<JsonValueKind> {
        match self {
            Self::Boolean => Some(JsonValueKind::Boolean),
            Self::Integer { .. } => Some(JsonValueKind::Number),
            Self::String { .. } | Self::StringEnum { .. } => Some(JsonValueKind::String),
            Self::List { .. } => Some(JsonValueKind::Array),
            Self::Map { .. }
            | Self::Record { .. }
            | Self::DocumentRecord { .. }
            | Self::TaggedUnion { .. }
            | Self::ArtifactReference
            | Self::TransactionBlobReference => Some(JsonValueKind::Object),
            Self::Refined { value, .. } => value.top_level_json_kind(),
            Self::DisjointUnion { .. } | Self::Optional { .. } => None,
        }
    }
}

