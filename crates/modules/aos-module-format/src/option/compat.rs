//! Structural limit checks and ability-schema refinement compatibility for [`OptionType`].

use std::collections::BTreeSet;

use crate::limits::LimitProfile;
use crate::schema::ValueSchema;

use super::OptionType;

impl OptionType {
    /// Reports whether the recursive type and its strings fit the versioned limits.
    #[must_use]
    pub fn is_within_limits(&self, limits: &LimitProfile) -> bool {
        let mut items = 0_u64;
        let mut stack = vec![(self, 1_u32)];

        while let Some((option_type, depth)) = stack.pop() {
            if depth > limits.max_structural_depth {
                return false;
            }
            items = items.saturating_add(1);
            if items > limits.max_collection_items {
                return false;
            }

            let valid_string = |value: &str| {
                !value.is_empty()
                    && value.len() as u64 <= limits.max_string_bytes
                    && !value.chars().any(char::is_control)
            };
            let child_depth = depth.saturating_add(1);
            match option_type {
                Self::Integer { min, max } => {
                    if min
                        .zip(*max)
                        .is_some_and(|(minimum, maximum)| minimum > maximum)
                    {
                        return false;
                    }
                }
                Self::Unsigned { min, max } => {
                    if min
                        .zip(*max)
                        .is_some_and(|(minimum, maximum)| minimum > maximum)
                    {
                        return false;
                    }
                }
                Self::String {
                    pattern,
                    max_length,
                } => {
                    if pattern.as_deref().is_some_and(|value| !valid_string(value))
                        || max_length.is_some_and(|length| length > limits.max_string_bytes)
                    {
                        return false;
                    }
                }
                Self::Enum { values } => {
                    items = items.saturating_add(values.len() as u64);
                    if items > limits.max_collection_items
                        || values.is_empty()
                        || values.iter().any(|entry| !valid_string(&entry.value))
                        || values.windows(2).any(|pair| pair[0].value >= pair[1].value)
                    {
                        return false;
                    }
                }
                Self::List {
                    element, max_items, ..
                } => {
                    if max_items.is_some_and(|maximum| maximum > limits.max_collection_items) {
                        return false;
                    }
                    stack.push((element, child_depth));
                }
                Self::Set { element }
                | Self::Nullable { value: element }
                | Self::Optional { value: element } => stack.push((element, child_depth)),
                Self::Refined { value, constraints } => {
                    items = items.saturating_add(constraints.len() as u64);
                    if constraints.is_empty()
                        || items > limits.max_collection_items
                        || constraints.iter().any(|constraint| {
                            !constraint.is_within_limits(
                                limits.max_string_bytes,
                                limits.max_collection_items,
                            )
                        })
                    {
                        return false;
                    }
                    stack.push((value, child_depth));
                }
                Self::AttrsOf { value, placeholder } => {
                    if !valid_string(placeholder) {
                        return false;
                    }
                    stack.push((value, child_depth));
                }
                Self::Map {
                    key,
                    value,
                    max_entries,
                } => {
                    if key.max_length == 0
                        || key.max_length > limits.max_string_bytes
                        || *max_entries == 0
                        || *max_entries > limits.max_collection_items
                    {
                        return false;
                    }
                    stack.push((value, child_depth));
                }
                Self::Submodule { fields, .. } => {
                    items = items.saturating_add(fields.len() as u64);
                    if items > limits.max_collection_items
                        || fields.keys().any(|name| !valid_string(name))
                    {
                        return false;
                    }
                    stack.extend(fields.values().map(|field| (field, child_depth)));
                }
                Self::Record {
                    fields,
                    optional_fields,
                } => {
                    items = items
                        .saturating_add(fields.len() as u64)
                        .saturating_add(optional_fields.len() as u64);
                    if items > limits.max_collection_items
                        || optional_fields.windows(2).any(|pair| pair[0] >= pair[1])
                        || optional_fields
                            .iter()
                            .any(|name| !fields.contains_key(name))
                    {
                        return false;
                    }
                    stack.extend(fields.values().map(|field| (field, child_depth)));
                }
                Self::DocumentRecord {
                    key_max_length,
                    fields,
                    optional_fields,
                } => {
                    items = items
                        .saturating_add(fields.len() as u64)
                        .saturating_add(optional_fields.len() as u64);
                    if *key_max_length == 0
                        || *key_max_length > limits.max_string_bytes
                        || items > limits.max_collection_items
                        || fields.keys().any(|name| {
                            name.is_empty()
                                || name.len() as u64 > *key_max_length
                                || name.chars().any(char::is_control)
                        })
                        || optional_fields.windows(2).any(|pair| pair[0] >= pair[1])
                        || optional_fields
                            .iter()
                            .any(|name| !fields.contains_key(name))
                    {
                        return false;
                    }
                    stack.extend(fields.values().map(|field| (field, child_depth)));
                }
                Self::TaggedUnion { variants, .. } => {
                    items = items.saturating_add(variants.len() as u64);
                    if variants.is_empty() || items > limits.max_collection_items {
                        return false;
                    }
                    stack.extend(variants.values().map(|variant| (variant, child_depth)));
                }
                Self::DisjointUnion { variants } => {
                    items = items.saturating_add(variants.len() as u64);
                    let kinds = variants
                        .iter()
                        .filter_map(OptionType::top_level_json_kind)
                        .collect::<Vec<_>>();
                    if variants.is_empty()
                        || variants.len() as u64 > limits.max_collection_items
                        || kinds.len() != variants.len()
                        || kinds.windows(2).any(|pair| pair[0] >= pair[1])
                        || items > limits.max_collection_items
                    {
                        return false;
                    }
                    stack.extend(variants.iter().map(|variant| (variant, child_depth)));
                }
                Self::OneOf { alternatives } => {
                    items = items.saturating_add(alternatives.len() as u64);
                    let unique = alternatives
                        .iter()
                        .filter_map(|alternative| aos_core::json::to_vec(alternative).ok())
                        .collect::<BTreeSet<_>>();
                    if alternatives.is_empty()
                        || alternatives.len() as u64 > limits.max_collection_items
                        || unique.len() != alternatives.len()
                        || items > limits.max_collection_items
                    {
                        return false;
                    }
                    stack.extend(
                        alternatives
                            .iter()
                            .map(|alternative| (alternative, child_depth)),
                    );
                }
                Self::Opaque { signature } => {
                    if !valid_string(signature) {
                        return false;
                    }
                }
                Self::Json
                | Self::Bool
                | Self::Port
                | Self::Path
                | Self::Duration
                | Self::Cidr
                | Self::OpaqueReference
                | Self::ArtifactReference => {}
            }
        }

        refinements_are_compatible(self)
    }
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
