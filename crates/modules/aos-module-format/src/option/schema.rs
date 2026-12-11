//! Runtime value admission and structural introspection for [`OptionType`].

use aos_artifact_evidence::ArtifactReference;

use crate::identity::LocalKey;
use crate::schema::{JsonValueKind, StringConstraint};
use crate::value::AbilityValue;

use super::OptionType;

impl OptionType {
    /// Reports whether a canonical literal matches this portable option type.
    #[must_use]
    pub fn admits(&self, value: &AbilityValue) -> bool {
        self.admits_json(value.as_json())
    }

    pub(super) fn admits_json(&self, value: &serde_json::Value) -> bool {
        match self {
            Self::Bool => value.is_boolean(),
            Self::Integer { min, max } => value.as_i64().is_some_and(|candidate| {
                min.is_none_or(|minimum| candidate >= minimum)
                    && max.is_none_or(|maximum| candidate <= maximum)
            }),
            Self::Unsigned { min, max } => value.as_u64().is_some_and(|candidate| {
                min.is_none_or(|minimum| candidate >= minimum)
                    && max.is_none_or(|maximum| candidate <= maximum)
            }),
            Self::String { max_length, .. } => value.as_str().is_some_and(|candidate| {
                max_length.is_none_or(|maximum| candidate.len() as u64 <= maximum)
            }),
            Self::Port => value
                .as_u64()
                .is_some_and(|candidate| (1..=65_535).contains(&candidate)),
            Self::Path | Self::Duration | Self::Cidr | Self::OpaqueReference => value.is_string(),
            Self::Enum { values } => value
                .as_str()
                .is_some_and(|candidate| values.iter().any(|entry| entry.value == candidate)),
            Self::List {
                element,
                max_items,
                unique,
                canonical_order,
            } => value.as_array().is_some_and(|values| {
                max_items.is_none_or(|maximum| values.len() as u64 <= maximum)
                    && values.iter().all(|value| element.admits_json(value))
                    && (!*unique
                        || values.iter().enumerate().all(|(index, value)| {
                            !values[index.saturating_add(1)..].contains(value)
                        }))
                    && (!*canonical_order
                        || values.windows(2).all(|pair| {
                            match (
                                aos_core::json::to_vec(&pair[0]),
                                aos_core::json::to_vec(&pair[1]),
                            ) {
                                (Ok(left), Ok(right)) => left < right,
                                _ => false,
                            }
                        }))
            }),
            Self::Set { element } => value.as_array().is_some_and(|values| {
                values.iter().all(|value| element.admits_json(value))
                    && values
                        .iter()
                        .enumerate()
                        .all(|(index, value)| !values[index.saturating_add(1)..].contains(value))
                    && values.windows(2).all(|pair| {
                        match (
                            aos_core::json::to_vec(&pair[0]),
                            aos_core::json::to_vec(&pair[1]),
                        ) {
                            (Ok(left), Ok(right)) => left < right,
                            _ => false,
                        }
                    })
            }),
            Self::AttrsOf { value: nested, .. } => value
                .as_object()
                .is_some_and(|values| values.values().all(|value| nested.admits_json(value))),
            Self::Map {
                key,
                value: nested,
                max_entries,
            } => value.as_object().is_some_and(|values| {
                values.len() as u64 <= *max_entries
                    && values.keys().all(|name| key_accepts(key, name))
                    && values.values().all(|value| nested.admits_json(value))
            }),
            Self::Submodule { fields, open } => value.as_object().is_some_and(|values| {
                (*open || values.keys().all(|name| fields.contains_key(name)))
                    && values.iter().all(|(name, value)| {
                        fields
                            .get(name)
                            .is_none_or(|field| field.admits_json(value))
                    })
            }),
            Self::Record {
                fields,
                optional_fields,
            } => value.as_object().is_some_and(|values| {
                values.keys().all(|name| {
                    LocalKey::new(name)
                        .ok()
                        .is_some_and(|name| fields.contains_key(&name))
                }) && fields.iter().all(|(name, field)| {
                    values.get(name.as_str()).map_or_else(
                        || optional_fields.contains(name),
                        |value| field.admits_json(value),
                    )
                })
            }),
            Self::DocumentRecord {
                key_max_length,
                fields,
                optional_fields,
            } => value.as_object().is_some_and(|values| {
                values
                    .keys()
                    .all(|name| name.len() as u64 <= *key_max_length && fields.contains_key(name))
                    && fields.iter().all(|(name, field)| {
                        values.get(name).map_or_else(
                            || optional_fields.contains(name),
                            |value| field.admits_json(value),
                        )
                    })
            }),
            Self::TaggedUnion { tag, variants } => value.as_object().is_some_and(|values| {
                values
                    .get(tag.as_str())
                    .and_then(serde_json::Value::as_str)
                    .and_then(|variant| LocalKey::new(variant).ok())
                    .and_then(|variant| variants.get(&variant))
                    .is_some_and(|variant| variant.admits_json(value))
            }),
            Self::DisjointUnion { variants } => {
                variants
                    .iter()
                    .filter(|variant| variant.admits_json(value))
                    .count()
                    == 1
            }
            Self::Nullable { value: nested } | Self::Optional { value: nested } => {
                value.is_null() || nested.admits_json(value)
            }
            Self::Refined {
                value: nested,
                constraints,
            } => {
                nested.admits_json(value)
                    && constraints
                        .iter()
                        .all(|constraint| constraint.admits(value))
            }
            Self::OneOf { alternatives } => alternatives
                .iter()
                .any(|alternative| alternative.admits_json(value)),
            Self::Json => aos_core::json::to_vec(value).is_ok(),
            Self::Opaque { .. } => true,
            Self::ArtifactReference => {
                serde_json::from_value::<ArtifactReference>(value.clone()).is_ok()
            }
        }
    }

    pub(super) fn top_level_json_kind(&self) -> Option<JsonValueKind> {
        match self {
            Self::Bool => Some(JsonValueKind::Boolean),
            Self::Integer { .. } | Self::Unsigned { .. } | Self::Port => {
                Some(JsonValueKind::Number)
            }
            Self::String { .. }
            | Self::Path
            | Self::Duration
            | Self::Cidr
            | Self::OpaqueReference
            | Self::Enum { .. } => Some(JsonValueKind::String),
            Self::List { .. } | Self::Set { .. } => Some(JsonValueKind::Array),
            Self::AttrsOf { .. }
            | Self::Map { .. }
            | Self::Submodule { .. }
            | Self::Record { .. }
            | Self::DocumentRecord { .. }
            | Self::TaggedUnion { .. }
            | Self::ArtifactReference => Some(JsonValueKind::Object),
            Self::Json
            | Self::Nullable { .. }
            | Self::Optional { .. }
            | Self::OneOf { .. }
            | Self::DisjointUnion { .. }
            | Self::Opaque { .. } => None,
            Self::Refined { value, .. } => value.top_level_json_kind(),
        }
    }

    /// Returns whether this type contains a field without a portable rich type.
    #[must_use]
    pub fn contains_opaque(&self) -> bool {
        let mut stack = vec![self];

        while let Some(option_type) = stack.pop() {
            match option_type {
                Self::Opaque { .. } | Self::Submodule { open: true, .. } => return true,
                Self::List { element, .. }
                | Self::Set { element }
                | Self::Nullable { value: element }
                | Self::Optional { value: element }
                | Self::Refined { value: element, .. } => stack.push(element),
                Self::AttrsOf { value, .. } | Self::Map { value, .. } => stack.push(value),
                Self::Submodule {
                    fields,
                    open: false,
                }
                | Self::DocumentRecord { fields, .. } => stack.extend(fields.values()),
                Self::Record { fields, .. }
                | Self::TaggedUnion {
                    variants: fields, ..
                } => stack.extend(fields.values()),
                Self::OneOf { alternatives }
                | Self::DisjointUnion {
                    variants: alternatives,
                } => stack.extend(alternatives),
                Self::Json
                | Self::Bool
                | Self::Integer { .. }
                | Self::Unsigned { .. }
                | Self::String { .. }
                | Self::Port
                | Self::Path
                | Self::Duration
                | Self::Cidr
                | Self::OpaqueReference
                | Self::Enum { .. }
                | Self::ArtifactReference => {}
            }
        }

        false
    }
}

fn key_accepts(constraint: &StringConstraint, value: &str) -> bool {
    constraint.admits(value)
}
