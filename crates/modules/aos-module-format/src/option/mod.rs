//! Portable module option types, visibility, and closed value admission.

mod compat;
mod schema;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::identity::LocalKey;
use crate::schema::{StringConstraint, ValueConstraint};

/// Selects the visibility of one authenticated package option declaration.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OptionVisibility {
    /// Exposes the option to package users.
    Public,
    /// Retains the option for authenticated tooling.
    Internal,
    /// Hides implementation plumbing from ordinary documentation.
    Hidden,
}

/// Describes one option using the closed portable module type algebra.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum OptionType {
    /// Recursively structured canonical JSON without application-specific fields.
    Json,
    /// Boolean value.
    Bool,
    /// Signed integer value.
    Integer {
        /// Inclusive lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<i64>,
        /// Inclusive upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<i64>,
    },
    /// Unsigned integer value.
    Unsigned {
        /// Inclusive lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<u64>,
        /// Inclusive upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<u64>,
    },
    /// String with optional validation constraints.
    String {
        /// Stable pattern description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<String>,
        /// Maximum string length when bounded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_length: Option<u64>,
    },
    /// TCP or UDP port number.
    Port,
    /// Filesystem path.
    Path,
    /// Duration value.
    Duration,
    /// CIDR network prefix.
    Cidr,
    /// Opaque secret or credential reference.
    OpaqueReference,
    /// Enumerated string values.
    Enum {
        /// Exact values and their optional structured prose.
        values: Vec<OptionEnumValue>,
    },
    /// Ordered list.
    List {
        /// Element type.
        element: Box<OptionType>,
        /// Maximum element count for a portable bounded list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_items: Option<u64>,
        /// Whether duplicates are forbidden.
        #[serde(default)]
        unique: bool,
        /// Whether values use canonical order.
        #[serde(default)]
        canonical_order: bool,
    },
    /// Unordered semantic set.
    Set {
        /// Element type.
        element: Box<OptionType>,
    },
    /// Attribute map with dynamic keys.
    AttrsOf {
        /// Value type.
        value: Box<OptionType>,
        /// Dynamic segment placeholder.
        placeholder: String,
    },
    /// Bounded portable map with checked dynamic keys.
    Map {
        /// Constraint applied to every member name.
        key: StringConstraint,
        /// Value type.
        value: Box<OptionType>,
        /// Maximum number of entries.
        max_entries: u64,
    },
    /// Fixed-field record.
    Submodule {
        /// Canonically keyed fields.
        fields: BTreeMap<String, OptionType>,
        /// Whether additional fields are admitted.
        #[serde(default)]
        open: bool,
    },
    /// Closed portable record with local-key field names.
    Record {
        /// Defines every permitted field.
        #[schemars(with = "BTreeMap<String, OptionType>")]
        fields: BTreeMap<LocalKey, OptionType>,
        /// Names fields that may be absent.
        #[schemars(with = "Vec<String>")]
        optional_fields: Vec<LocalKey>,
    },
    /// Closed portable object retaining application-owned field spelling.
    DocumentRecord {
        /// Maximum UTF-8 byte length of declared field names.
        key_max_length: u64,
        /// Defines every permitted field.
        fields: BTreeMap<String, OptionType>,
        /// Names fields that may be absent.
        optional_fields: Vec<String>,
    },
    /// Closed record union selected by one local-key tag field.
    TaggedUnion {
        /// Names the discriminating record field.
        #[schemars(with = "String")]
        tag: LocalKey,
        /// Maps tag values to their complete record variants.
        #[schemars(with = "BTreeMap<String, OptionType>")]
        variants: BTreeMap<LocalKey, OptionType>,
    },
    /// Portable union whose variants have distinct top-level JSON kinds.
    DisjointUnion {
        /// Variants in top-level JSON-kind order.
        variants: Vec<OptionType>,
    },
    /// Nullable value.
    Nullable {
        /// Non-null value type.
        value: Box<OptionType>,
    },
    /// Portable nullable value projected directly from an ability schema.
    Optional {
        /// Non-null value type.
        value: Box<OptionType>,
    },
    /// Portable option value with closed data constraints.
    Refined {
        /// Base option type checked before the refinements.
        value: Box<OptionType>,
        /// Predicates shared with the canonical ability schema.
        constraints: Vec<ValueConstraint>,
    },
    /// Bounded union.
    OneOf {
        /// Alternative types.
        alternatives: Vec<OptionType>,
    },
    /// Stable fallback for a module type without a rich variant.
    Opaque {
        /// Stable type signature.
        signature: String,
    },
    /// Immutable artifact reference.
    ArtifactReference,
}

/// Describes one value in a package option enumeration.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OptionEnumValue {
    /// Carries the exact enumerated value.
    pub value: String,
}
