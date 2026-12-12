//! Structural limit checks and ability-schema refinement compatibility for [`OptionType`].

use std::collections::{BTreeMap, BTreeSet};

use crate::identity::LocalKey;
use crate::limits::LimitProfile;
use crate::schema::{ValueConstraint, ValueSchema};

use super::{OptionEnumValue, OptionType};

impl OptionType {
    /// Reports whether the recursive type and its strings fit the versioned limits.
    #[must_use]
    pub fn is_within_limits(&self, limits: &LimitProfile) -> bool {
        let mut walk = LimitWalk {
            limits,
            items: 0,
            stack: vec![(self, 1_u32)],
        };
        if !walk.run() {
            return false;
        }
        refinements_are_compatible(self)
    }
}

struct LimitWalk<'a> {
    limits: &'a LimitProfile,
    items: u64,
    stack: Vec<(&'a OptionType, u32)>,
}

impl<'a> LimitWalk<'a> {
    fn run(&mut self) -> bool {
        while let Some((option_type, depth)) = self.stack.pop() {
            if depth > self.limits.max_structural_depth || !self.account_items(1) {
                return false;
            }
            let child_depth = depth.saturating_add(1);
            if !self.check_node(option_type, child_depth) {
                return false;
            }
        }
        true
    }

    fn account_items(&mut self, count: usize) -> bool {
        self.items = self.items.saturating_add(count as u64);
        self.items <= self.limits.max_collection_items
    }

    fn is_valid_string(&self, value: &str) -> bool {
        !value.is_empty()
            && value.len() as u64 <= self.limits.max_string_bytes
            && !value.chars().any(char::is_control)
    }

    fn check_node(&mut self, option_type: &'a OptionType, child_depth: u32) -> bool {
        match option_type {
            OptionType::Integer { min, max } => !min
                .zip(*max)
                .is_some_and(|(minimum, maximum)| minimum > maximum),
            OptionType::Unsigned { min, max } => !min
                .zip(*max)
                .is_some_and(|(minimum, maximum)| minimum > maximum),
            OptionType::String {
                pattern,
                max_length,
            } => {
                !pattern
                    .as_deref()
                    .is_some_and(|value| !self.is_valid_string(value))
                    && !max_length.is_some_and(|length| length > self.limits.max_string_bytes)
            }
            OptionType::Enum { values } => self.check_enum(values),
            OptionType::List {
                element, max_items, ..
            } => {
                if max_items.is_some_and(|maximum| maximum > self.limits.max_collection_items) {
                    return false;
                }
                self.stack.push((element, child_depth));
                true
            }
            OptionType::Set { element }
            | OptionType::Nullable { value: element }
            | OptionType::Optional { value: element } => {
                self.stack.push((element, child_depth));
                true
            }
            OptionType::Refined { value, constraints } => {
                self.check_refined(value, constraints, child_depth)
            }
            OptionType::AttrsOf { value, placeholder } => {
                if !self.is_valid_string(placeholder) {
                    return false;
                }
                self.stack.push((value, child_depth));
                true
            }
            OptionType::Map {
                key,
                value,
                max_entries,
            } => {
                if key.max_length == 0
                    || key.max_length > self.limits.max_string_bytes
                    || *max_entries == 0
                    || *max_entries > self.limits.max_collection_items
                {
                    return false;
                }
                self.stack.push((value, child_depth));
                true
            }
            OptionType::Submodule { fields, .. } => self.check_submodule(fields, child_depth),
            OptionType::Record {
                fields,
                optional_fields,
            } => self.check_record(fields, optional_fields, child_depth),
            OptionType::DocumentRecord {
                key_max_length,
                fields,
                optional_fields,
            } => self.check_document_record(*key_max_length, fields, optional_fields, child_depth),
            OptionType::TaggedUnion { variants, .. } => {
                if variants.is_empty() || !self.account_items(variants.len()) {
                    return false;
                }
                self.stack
                    .extend(variants.values().map(|variant| (variant, child_depth)));
                true
            }
            OptionType::DisjointUnion { variants } => {
                self.check_disjoint_union(variants, child_depth)
            }
            OptionType::OneOf { alternatives } => self.check_one_of(alternatives, child_depth),
            OptionType::Opaque { signature } => self.is_valid_string(signature),
            OptionType::Json
            | OptionType::Bool
            | OptionType::Port
            | OptionType::Path
            | OptionType::Duration
            | OptionType::Cidr
            | OptionType::OpaqueReference
            | OptionType::ArtifactReference => true,
        }
    }

    fn check_enum(&mut self, values: &[OptionEnumValue]) -> bool {
        self.account_items(values.len())
            && !values.is_empty()
            && !values
                .iter()
                .any(|entry| !self.is_valid_string(&entry.value))
            && !values.windows(2).any(|pair| pair[0].value >= pair[1].value)
    }

    fn check_refined(
        &mut self,
        value: &'a OptionType,
        constraints: &[ValueConstraint],
        child_depth: u32,
    ) -> bool {
        if constraints.is_empty()
            || !self.account_items(constraints.len())
            || constraints.iter().any(|constraint| {
                !constraint.is_within_limits(
                    self.limits.max_string_bytes,
                    self.limits.max_collection_items,
                )
            })
        {
            return false;
        }
        self.stack.push((value, child_depth));
        true
    }

    fn check_submodule(
        &mut self,
        fields: &'a BTreeMap<String, OptionType>,
        child_depth: u32,
    ) -> bool {
        if !self.account_items(fields.len())
            || fields.keys().any(|name| !self.is_valid_string(name))
        {
            return false;
        }
        self.stack
            .extend(fields.values().map(|field| (field, child_depth)));
        true
    }

    fn check_record(
        &mut self,
        fields: &'a BTreeMap<LocalKey, OptionType>,
        optional_fields: &[LocalKey],
        child_depth: u32,
    ) -> bool {
        if !self.account_items(fields.len())
            || !self.account_items(optional_fields.len())
            || !optional_fields_are_valid(fields, optional_fields)
        {
            return false;
        }
        self.stack
            .extend(fields.values().map(|field| (field, child_depth)));
        true
    }

    fn check_document_record(
        &mut self,
        key_max_length: u64,
        fields: &'a BTreeMap<String, OptionType>,
        optional_fields: &[String],
        child_depth: u32,
    ) -> bool {
        if key_max_length == 0
            || key_max_length > self.limits.max_string_bytes
            || !self.account_items(fields.len())
            || !self.account_items(optional_fields.len())
            || fields.keys().any(|name| {
                name.is_empty()
                    || name.len() as u64 > key_max_length
                    || name.chars().any(char::is_control)
            })
            || !optional_fields_are_valid(fields, optional_fields)
        {
            return false;
        }
        self.stack
            .extend(fields.values().map(|field| (field, child_depth)));
        true
    }

    fn check_disjoint_union(&mut self, variants: &'a [OptionType], child_depth: u32) -> bool {
        if variants.is_empty()
            || variants.len() as u64 > self.limits.max_collection_items
            || !self.account_items(variants.len())
        {
            return false;
        }
        let kinds = variants
            .iter()
            .filter_map(OptionType::top_level_json_kind)
            .collect::<Vec<_>>();
        if kinds.len() != variants.len() || kinds.windows(2).any(|pair| pair[0] >= pair[1]) {
            return false;
        }
        self.stack
            .extend(variants.iter().map(|variant| (variant, child_depth)));
        true
    }

    fn check_one_of(&mut self, alternatives: &'a [OptionType], child_depth: u32) -> bool {
        if alternatives.is_empty()
            || alternatives.len() as u64 > self.limits.max_collection_items
            || !self.account_items(alternatives.len())
        {
            return false;
        }
        let unique = alternatives
            .iter()
            .filter_map(|alternative| aos_core::json::to_vec(alternative).ok())
            .collect::<BTreeSet<_>>();
        if unique.len() != alternatives.len() {
            return false;
        }
        self.stack.extend(
            alternatives
                .iter()
                .map(|alternative| (alternative, child_depth)),
        );
        true
    }
}

fn optional_fields_are_valid<K: Ord>(
    fields: &BTreeMap<K, OptionType>,
    optional_fields: &[K],
) -> bool {
    !optional_fields.windows(2).any(|pair| pair[0] >= pair[1])
        && !optional_fields
            .iter()
            .any(|name| !fields.contains_key(name))
}

fn refinements_are_compatible(option_type: &OptionType) -> bool {
    match option_type {
        OptionType::Refined { value, constraints } => {
            option_type_as_value_schema(value).is_some_and(|schema| {
                constraints
                    .iter()
                    .all(|constraint| constraint.is_compatible_with(&schema))
            }) && refinements_are_compatible(value)
        }
        OptionType::List { element, .. }
        | OptionType::Set { element }
        | OptionType::Nullable { value: element }
        | OptionType::Optional { value: element } => refinements_are_compatible(element),
        OptionType::AttrsOf { value, .. } | OptionType::Map { value, .. } => {
            refinements_are_compatible(value)
        }
        OptionType::Submodule { fields, .. } | OptionType::DocumentRecord { fields, .. } => {
            fields.values().all(refinements_are_compatible)
        }
        OptionType::Record { fields, .. }
        | OptionType::TaggedUnion {
            variants: fields, ..
        } => fields.values().all(refinements_are_compatible),
        OptionType::OneOf { alternatives }
        | OptionType::DisjointUnion {
            variants: alternatives,
        } => alternatives.iter().all(refinements_are_compatible),
        OptionType::Json
        | OptionType::Bool
        | OptionType::Integer { .. }
        | OptionType::Unsigned { .. }
        | OptionType::String { .. }
        | OptionType::Port
        | OptionType::Path
        | OptionType::Duration
        | OptionType::Cidr
        | OptionType::OpaqueReference
        | OptionType::Enum { .. }
        | OptionType::Opaque { .. }
        | OptionType::ArtifactReference => true,
    }
}

pub(super) fn option_type_as_value_schema(option_type: &OptionType) -> Option<ValueSchema> {
    const MAX_EXACT_INTEGER: i64 = aos_core::json::MAX_EXACT_INTEGER as i64;
    const MAX_STRING_LENGTH: u64 = 1_048_576;
    const MAX_COLLECTION_ITEMS: u64 = 2_000_000;

    Some(match option_type {
        OptionType::Bool => ValueSchema::Boolean,
        OptionType::Integer { min, max } => ValueSchema::Integer {
            minimum: min.unwrap_or(-MAX_EXACT_INTEGER),
            maximum: max.unwrap_or(MAX_EXACT_INTEGER),
        },
        OptionType::Unsigned { min, max } => ValueSchema::Integer {
            minimum: i64::try_from(min.unwrap_or(0)).ok()?,
            maximum: i64::try_from(max.unwrap_or(MAX_EXACT_INTEGER as u64)).ok()?,
        },
        OptionType::String { max_length, .. } => ValueSchema::String {
            max_length: max_length.unwrap_or(MAX_STRING_LENGTH),
            syntax: None,
        },
        OptionType::Path
        | OptionType::Duration
        | OptionType::Cidr
        | OptionType::OpaqueReference => ValueSchema::String {
            max_length: MAX_STRING_LENGTH,
            syntax: None,
        },
        OptionType::Port => ValueSchema::Integer {
            minimum: 0,
            maximum: 65_535,
        },
        OptionType::Enum { values } => ValueSchema::StringEnum {
            values: values.iter().map(|entry| entry.value.clone()).collect(),
        },
        OptionType::List {
            element,
            max_items,
            unique,
            canonical_order,
        } => ValueSchema::List {
            element: Box::new(option_type_as_value_schema(element)?),
            max_items: max_items.unwrap_or(MAX_COLLECTION_ITEMS),
            unique: *unique,
            canonical_order: *canonical_order,
        },
        OptionType::Set { element } => ValueSchema::List {
            element: Box::new(option_type_as_value_schema(element)?),
            max_items: MAX_COLLECTION_ITEMS,
            unique: true,
            canonical_order: false,
        },
        OptionType::Map {
            key,
            value,
            max_entries,
        } => ValueSchema::Map {
            key: key.clone(),
            value: Box::new(option_type_as_value_schema(value)?),
            max_entries: *max_entries,
        },
        OptionType::Submodule {
            fields,
            open: false,
        } => ValueSchema::DocumentRecord {
            key_max_length: MAX_STRING_LENGTH,
            fields: fields
                .iter()
                .map(|(name, field)| Some((name.clone(), option_type_as_value_schema(field)?)))
                .collect::<Option<_>>()?,
            optional_fields: Vec::new(),
        },
        OptionType::Record {
            fields,
            optional_fields,
        } => ValueSchema::Record {
            fields: fields
                .iter()
                .map(|(name, field)| Some((name.clone(), option_type_as_value_schema(field)?)))
                .collect::<Option<_>>()?,
            optional_fields: optional_fields.clone(),
        },
        OptionType::DocumentRecord {
            key_max_length,
            fields,
            optional_fields,
        } => ValueSchema::DocumentRecord {
            key_max_length: *key_max_length,
            fields: fields
                .iter()
                .map(|(name, field)| Some((name.clone(), option_type_as_value_schema(field)?)))
                .collect::<Option<_>>()?,
            optional_fields: optional_fields.clone(),
        },
        OptionType::TaggedUnion { tag, variants } => ValueSchema::TaggedUnion {
            tag: tag.clone(),
            variants: variants
                .iter()
                .map(|(name, variant)| Some((name.clone(), option_type_as_value_schema(variant)?)))
                .collect::<Option<_>>()?,
        },
        OptionType::DisjointUnion { variants } => ValueSchema::DisjointUnion {
            variants: variants
                .iter()
                .map(option_type_as_value_schema)
                .collect::<Option<_>>()?,
        },
        OptionType::Optional { value } | OptionType::Nullable { value } => ValueSchema::Optional {
            value: Box::new(option_type_as_value_schema(value)?),
        },
        OptionType::Refined { value, constraints } => ValueSchema::Refined {
            value: Box::new(option_type_as_value_schema(value)?),
            constraints: constraints.clone(),
        },
        OptionType::ArtifactReference => ValueSchema::ArtifactReference,
        OptionType::Json
        | OptionType::AttrsOf { .. }
        | OptionType::Submodule { open: true, .. }
        | OptionType::OneOf { .. }
        | OptionType::Opaque { .. } => return None,
    })
}
