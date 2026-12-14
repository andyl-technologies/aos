//! Value-schema constraint evaluation, pattern checks, and structured-document validation.

use super::*;

pub(super) fn refined_base(mut schema: &ValueSchema) -> &ValueSchema {
    while let ValueSchema::Refined { value, .. } = schema {
        schema = value;
    }
    schema
}

pub(super) fn is_string_schema(schema: &ValueSchema) -> bool {
    matches!(
        schema,
        ValueSchema::String { .. } | ValueSchema::StringEnum { .. }
    )
}

pub(super) fn maximum_cardinality(schema: &ValueSchema) -> Option<u64> {
    match refined_base(schema) {
        ValueSchema::String { max_length, .. } => Some(*max_length),
        ValueSchema::StringEnum { values } => values
            .iter()
            .map(|value| value.len() as u64)
            .max()
            .or(Some(0)),
        ValueSchema::List { max_items, .. } => Some(*max_items),
        ValueSchema::Map { max_entries, .. } => Some(*max_entries),
        ValueSchema::Record { fields, .. } => Some(fields.len() as u64),
        ValueSchema::DocumentRecord { fields, .. } => Some(fields.len() as u64),
        _ => None,
    }
}

pub(super) fn schemas_at_path<'a>(schema: &'a ValueSchema, path: &[LocalKey]) -> Option<Vec<&'a ValueSchema>> {
    if path.is_empty() {
        return Some(vec![refined_base(schema)]);
    }
    let schema = refined_base(schema);
    let field = &path[0];
    let remaining = &path[1..];
    match schema {
        ValueSchema::Record { fields, .. } => schemas_at_path(fields.get(field)?, remaining),
        ValueSchema::DocumentRecord { fields, .. } => {
            schemas_at_path(fields.get(field.as_str())?, remaining)
        }
        ValueSchema::TaggedUnion { variants, .. } => variants
            .values()
            .map(|variant| schemas_at_path(variant, path))
            .collect::<Option<Vec<_>>>()
            .map(|paths| paths.into_iter().flatten().collect()),
        ValueSchema::DisjointUnion { variants } => variants
            .iter()
            .map(|variant| schemas_at_path(variant, path))
            .collect::<Option<Vec<_>>>()
            .map(|paths| paths.into_iter().flatten().collect()),
        _ => None,
    }
}

pub(super) fn path_admits_literal(schema: &ValueSchema, path: &[LocalKey], value: &serde_json::Value) -> bool {
    let schema = refined_base(schema);
    if path.is_empty() {
        return schema_admits_json(schema, value);
    }

    let field = &path[0];
    let remaining = &path[1..];
    match schema {
        ValueSchema::Record { fields, .. } => fields
            .get(field)
            .is_some_and(|field| path_admits_literal(field, remaining, value)),
        ValueSchema::DocumentRecord { fields, .. } => fields
            .get(field.as_str())
            .is_some_and(|field| path_admits_literal(field, remaining, value)),
        ValueSchema::TaggedUnion { tag, variants } if path == std::slice::from_ref(tag) => {
            // The tag is one logical closed enumeration even though each variant
            // serializes its singleton discriminator schema independently.
            variants
                .values()
                .any(|variant| path_admits_literal(variant, path, value))
        }
        ValueSchema::TaggedUnion { variants, .. } => variants
            .values()
            .all(|variant| path_admits_literal(variant, path, value)),
        ValueSchema::DisjointUnion { variants } => variants
            .iter()
            .all(|variant| path_admits_literal(variant, path, value)),
        _ => false,
    }
}

pub(super) fn compatible_list_paths(base_schema: &ValueSchema, left: &[LocalKey], right: &[LocalKey]) -> bool {
    let elements = |path| {
        schemas_at_path(base_schema, path).and_then(|schemas| {
            schemas
                .into_iter()
                .map(|schema| match refined_base(schema) {
                    ValueSchema::List { element, .. } => Some(element.as_ref()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
        })
    };
    match (elements(left), elements(right)) {
        (Some(left), Some(right)) => {
            left.iter().all(|schema| right.contains(schema))
                && right.iter().all(|schema| left.contains(schema))
        }
        _ => false,
    }
}

pub(super) fn schema_admits_json(schema: &ValueSchema, value: &serde_json::Value) -> bool {
    match refined_base(schema) {
        ValueSchema::Boolean => value.is_boolean(),
        ValueSchema::Integer { minimum, maximum } => value
            .as_i64()
            .is_some_and(|integer| integer >= *minimum && integer <= *maximum),
        ValueSchema::String { max_length, syntax } => value
            .as_str()
            .is_some_and(|text| string_matches(*max_length, *syntax, text)),
        ValueSchema::StringEnum { values } => value.as_str().is_some_and(|text| {
            values
                .binary_search_by(|candidate| candidate.as_str().cmp(text))
                .is_ok()
        }),
        ValueSchema::Optional { value: nested } => {
            value.is_null() || schema_admits_json(nested, value)
        }
        ValueSchema::DisjointUnion { variants } => {
            variants
                .iter()
                .filter(|variant| schema_admits_json(variant, value))
                .count()
                == 1
        }
        _ => false,
    }
}

pub(super) fn complete_pattern_matches(pattern: &str, value: &str) -> bool {
    super::pattern::PortablePattern::compile(pattern)
        .is_some_and(|expression| expression.is_full_match(value))
}

pub(crate) fn string_matches(max_length: u64, syntax: Option<StringSyntax>, value: &str) -> bool {
    if value.len() as u64 > max_length {
        return false;
    }
    match syntax {
        None => !value.chars().any(char::is_control),
        Some(StringSyntax::LocalKeyV1) => LocalKey::new(value).is_ok(),
        Some(StringSyntax::QualifiedNameV1) => {
            let segments = value.split('.').collect::<Vec<_>>();
            segments.len() >= 2
                && segments.iter().all(|segment| {
                    !segment.is_empty()
                        && segment.chars().all(|character| {
                            character.is_ascii_alphanumeric()
                                || character == '_'
                                || character == '-'
                        })
                })
        }
        Some(StringSyntax::ExecutionPathV1) => {
            value.starts_with('/')
                && (value == "/"
                    || value
                        .split('/')
                        .skip(1)
                        .all(|segment| !segment.is_empty() && segment != "." && segment != ".."))
        }
        Some(StringSyntax::RelativePathV1) => {
            !value.is_empty()
                && !value.starts_with('/')
                && value
                    .split('/')
                    .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        }
    }
}

/// Reports whether a regular expression belongs to the closed cross-engine subset.
///
/// The subset is printable ASCII, excludes engine-specific groups, character-set
/// operators and anchors, and permits escapes only for a literal dot or backslash.
#[must_use]
pub fn portable_pattern_is_valid(pattern: &str, max_length: u64) -> bool {
    if pattern.is_empty()
        || pattern.len() as u64 > max_length
        || !pattern
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        || pattern.contains("(?")
        || pattern.contains("&&")
        || pattern.contains("~~")
        || pattern.contains("[.")
        || pattern.contains("[=")
    {
        return false;
    }

    let mut escaped = false;
    let mut in_character_class = false;
    for byte in pattern.bytes() {
        if escaped {
            if !matches!(byte, b'.' | b'\\') {
                return false;
            }
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'[' && !in_character_class {
            in_character_class = true;
        } else if byte == b']' && in_character_class {
            in_character_class = false;
        } else if !in_character_class && matches!(byte, b'^' | b'$') {
            return false;
        }
    }
    if escaped || in_character_class {
        return false;
    }

    super::pattern::PortablePattern::compile(pattern).is_some()
}

pub(super) fn value_at_path<'a>(
    value: &'a serde_json::Value,
    path: &[LocalKey],
) -> Option<&'a serde_json::Value> {
    path.iter().try_fold(value, |current, component| {
        current.as_object()?.get(component.as_str())
    })
}

pub(super) fn unique_array(value: &serde_json::Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    let encoded = items
        .iter()
        .map(aos_core::json::to_vec)
        .collect::<Result<Vec<_>, _>>();
    encoded.is_ok_and(|items| {
        items
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == items.len()
    })
}

pub(super) fn validate_structured_document(
    value: &serde_json::Value,
    format_field: &str,
    document_field: &str,
) -> bool {
    use serde_json::Value;

    let Some(source) = value.as_object() else {
        return false;
    };
    let Some(format) = source.get(format_field).and_then(Value::as_str) else {
        return false;
    };
    let Some(nodes) = source.get(document_field).and_then(Value::as_array) else {
        return false;
    };
    if nodes.is_empty() {
        return false;
    }

    let mut nodes_by_path = BTreeMap::new();
    for node in nodes {
        let Some(path) = node.get("path").and_then(Value::as_array) else {
            return false;
        };
        let Ok(encoded) = aos_core::json::to_vec(&Value::Array(path.clone())) else {
            return false;
        };
        if nodes_by_path.insert(encoded, node).is_some() {
            return false;
        }
    }

    let Ok(root_key) = aos_core::json::to_vec(&serde_json::json!([])) else {
        return false;
    };
    let Some(root) = nodes_by_path.get(&root_key) else {
        return false;
    };

    for node in nodes {
        let Some(path) = node.get("path").and_then(Value::as_array) else {
            return false;
        };
        if path.is_empty() {
            continue;
        }
        let Ok(parent_key) = aos_core::json::to_vec(&Value::Array(path[..path.len() - 1].to_vec()))
        else {
            return false;
        };
        let Some(parent) = nodes_by_path.get(&parent_key) else {
            return false;
        };
        let Some(segment_kind) = path
            .last()
            .and_then(|segment| segment.get("kind"))
            .and_then(Value::as_str)
        else {
            return false;
        };
        let Some(parent_kind) = parent.get("kind").and_then(Value::as_str) else {
            return false;
        };
        if !matches!(
            (segment_kind, parent_kind),
            ("key", "object") | ("index", "array")
        ) {
            return false;
        }
    }

    for node in nodes
        .iter()
        .filter(|node| node.get("kind").and_then(Value::as_str) == Some("array"))
    {
        let Some(parent_path) = node.get("path").and_then(Value::as_array) else {
            return false;
        };
        let mut indices = Vec::new();
        for child in nodes {
            let Some(child_path) = child.get("path").and_then(Value::as_array) else {
                return false;
            };
            if child_path.len() == parent_path.len() + 1
                && child_path[..parent_path.len()] == *parent_path
            {
                let Some(index) = child_path
                    .last()
                    .and_then(|segment| segment.get("value"))
                    .and_then(Value::as_u64)
                else {
                    return false;
                };
                indices.push(index);
            }
        }
        indices.sort_unstable();
        if indices.iter().copied().ne(0..indices.len() as u64) {
            return false;
        }
    }

    format != "toml"
        || (root.get("kind").and_then(Value::as_str) == Some("object")
            && nodes
                .iter()
                .all(|node| node.get("kind").and_then(Value::as_str) != Some("null")))
}

