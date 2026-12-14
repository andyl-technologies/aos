//! Human-readable rendering of snake_case Hub topology responses.
//!
//! Renders reviewed plans, inventory tables, and nested key-value summaries
//! without exposing raw JSON payloads in terminal mode.

use aos_cli_ui::output::format_table;

/// Maximum scalar columns selected automatically for a human-readable list table.
const MAX_TABLE_COLUMNS: usize = 6;

/// Preferred table column order for human-readable inventory lists.
const PREFERRED_TABLE_COLUMNS: &[&str] = &[
    "slug",
    "stable_id",
    "id",
    "operation_id",
    "workflow_id",
    "plan_id",
    "job_id",
    "root_id",
    "token_id",
    "invitation_id",
    "name",
    "hostname",
    "origin",
    "email",
    "repository",
    "tag",
    "digest",
    "kind",
    "role",
    "state",
    "status",
    "visibility",
    "verdict",
    "scope",
    "owner_scope_key",
    "authorization_scope_key",
    "resource_version",
];

/// Renders one snake_case response payload into concise human-readable lines.
pub(super) fn format_human_response(kind: &str, value: &serde_json::Value) -> Vec<String> {
    let Some(object) = value.as_object() else {
        return vec![format_scalar(value)];
    };

    if object.is_empty() {
        return vec![format!("{}: ok", human_title(kind))];
    }

    if let Some(plan) = object.get("plan").and_then(serde_json::Value::as_object) {
        return format_plan_response(plan, object);
    }

    if let Some((collection_key, items)) = find_primary_collection(object) {
        return format_list_response(collection_key, items, object);
    }

    if let Some((wrapper_key, inner)) = find_single_object_wrapper(object) {
        let mut lines = vec![format!("{}:", human_title(wrapper_key))];
        format_object_kv(inner, 2, &mut lines);
        append_auxiliary_fields(object, &[wrapper_key], 0, &mut lines);
        return lines;
    }

    let mut lines = vec![format!("{}:", human_title(kind))];
    format_object_kv(object, 2, &mut lines);
    lines
}

fn format_plan_response(
    plan: &serde_json::Map<String, serde_json::Value>,
    outer: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let plan_id = plan
        .get("plan_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if plan_id.is_empty() {
        lines.push("Plan:".to_string());
    } else {
        lines.push(format!("Plan {plan_id}"));
    }

    let priority_keys = [
        "action",
        "summary",
        "confirmation_hash",
        "resource_version",
        "expires_at",
    ];
    for key in priority_keys {
        if let Some(value) = plan.get(key)
            && !is_empty_value(value)
        {
            lines.push(format!("  {}: {}", human_label(key), format_scalar(value)));
        }
    }

    for (key, value) in plan {
        if matches!(
            key.as_str(),
            "plan_id"
                | "action"
                | "summary"
                | "confirmation_hash"
                | "resource_version"
                | "expires_at"
                | "effects"
                | "warnings"
        ) || is_empty_value(value)
        {
            continue;
        }
        format_field_kv(key, value, 2, &mut lines);
    }

    if let Some(effects) = plan.get("effects").and_then(serde_json::Value::as_array)
        && !effects.is_empty()
    {
        lines.push(format!("  effects ({}):", effects.len()));
        for effect in effects {
            lines.push(format!("    - {}", summarize_item(effect)));
        }
    }

    if let Some(warnings) = plan.get("warnings").and_then(serde_json::Value::as_array)
        && !warnings.is_empty()
    {
        lines.push(format!("  warnings ({}):", warnings.len()));
        for warning in warnings {
            lines.push(format!("    ! {}", summarize_item(warning)));
        }
    }

    append_auxiliary_fields(outer, &["plan"], 0, &mut lines);
    lines
}

fn find_primary_collection(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<(&str, &[serde_json::Value])> {
    let mut candidate = None;
    for (key, value) in object {
        if let Some(items) = value.as_array() {
            if candidate.is_some() {
                return None;
            }
            candidate = Some((key.as_str(), items.as_slice()));
        } else if !matches!(
            key.as_str(),
            "next_page_token" | "total_count" | "page_size" | "surface"
        ) && !is_empty_value(value)
        {
            return None;
        }
    }
    candidate
}

fn find_single_object_wrapper(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<(&str, &serde_json::Map<String, serde_json::Value>)> {
    let mut candidate = None;
    for (key, value) in object {
        if let Some(inner) = value.as_object() {
            if candidate.is_some() {
                return None;
            }
            candidate = Some((key.as_str(), inner));
        } else if !is_empty_value(value) && !value.is_boolean() && !value.is_string() {
            return None;
        }
    }
    candidate
}

fn format_list_response(
    collection_key: &str,
    items: &[serde_json::Value],
    outer: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if items.is_empty() {
        lines.push(format!("No {} found.", human_label(collection_key)));
        append_pagination_footer(outer, &mut lines);
        return lines;
    }

    let objects = items
        .iter()
        .filter_map(serde_json::Value::as_object)
        .collect::<Vec<_>>();
    if objects.len() == items.len() {
        let columns = select_table_columns(&objects);
        if !columns.is_empty() {
            let headers = columns
                .iter()
                .map(|column| column.to_ascii_uppercase())
                .collect::<Vec<_>>();
            let header_refs = headers.iter().map(String::as_str).collect::<Vec<_>>();
            let rows = objects
                .iter()
                .map(|object| {
                    columns
                        .iter()
                        .map(|column| {
                            object
                                .get(column)
                                .map(format_compact_cell)
                                .filter(|cell| !cell.is_empty())
                                .unwrap_or_else(|| "-".to_string())
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            lines.extend(format_table(&header_refs, &rows));
            append_pagination_footer(outer, &mut lines);
            return lines;
        }
    }

    lines.push(format!(
        "{} ({}):",
        human_title(collection_key),
        items.len()
    ));
    for item in items {
        lines.push(format!("  - {}", summarize_item(item)));
    }
    append_pagination_footer(outer, &mut lines);
    lines
}

fn append_pagination_footer(
    outer: &serde_json::Map<String, serde_json::Value>,
    lines: &mut Vec<String>,
) {
    if let Some(token) = outer
        .get("next_page_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
    {
        lines.push(format!("next_page_token: {token}"));
    }
}

fn append_auxiliary_fields(
    outer: &serde_json::Map<String, serde_json::Value>,
    skip: &[&str],
    indent: usize,
    lines: &mut Vec<String>,
) {
    for (key, value) in outer {
        if skip.contains(&key.as_str()) || is_empty_value(value) {
            continue;
        }
        format_field_kv(key, value, indent, lines);
    }
}

fn select_table_columns(objects: &[&serde_json::Map<String, serde_json::Value>]) -> Vec<String> {
    let mut columns = Vec::new();
    for preferred in PREFERRED_TABLE_COLUMNS {
        if columns.len() >= MAX_TABLE_COLUMNS {
            break;
        }
        if objects
            .iter()
            .any(|object| object.get(*preferred).is_some_and(is_table_scalar))
        {
            columns.push((*preferred).to_string());
        }
    }

    if let Some(first) = objects.first() {
        for key in first.keys() {
            if columns.len() >= MAX_TABLE_COLUMNS {
                break;
            }
            if columns.contains(key) {
                continue;
            }
            if objects
                .iter()
                .any(|object| object.get(key).is_some_and(is_table_scalar))
            {
                columns.push(key.clone());
            }
        }
    }
    columns
}

fn is_table_scalar(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => !text.is_empty(),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => true,
        serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            false
        }
    }
}

fn format_object_kv(
    object: &serde_json::Map<String, serde_json::Value>,
    indent: usize,
    lines: &mut Vec<String>,
) {
    let mut wrote_any = false;
    for (key, value) in object {
        if is_empty_value(value) {
            continue;
        }
        format_field_kv(key, value, indent, lines);
        wrote_any = true;
    }
    if !wrote_any {
        lines.push(format!("{}(empty)", " ".repeat(indent)));
    }
}

fn format_field_kv(key: &str, value: &serde_json::Value, indent: usize, lines: &mut Vec<String>) {
    let pad = " ".repeat(indent);
    let label = human_label(key);
    match value {
        serde_json::Value::Object(map) => {
            lines.push(format!("{pad}{label}:"));
            format_object_kv(map, indent + 2, lines);
        }
        serde_json::Value::Array(items) => {
            if items.iter().all(is_table_scalar) {
                let joined = items
                    .iter()
                    .map(format_scalar)
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!("{pad}{label}: {joined}"));
            } else {
                lines.push(format!("{pad}{label} ({}):", items.len()));
                for item in items {
                    lines.push(format!("{pad}  - {}", summarize_item(item)));
                }
            }
        }
        scalar => {
            lines.push(format!("{pad}{label}: {}", format_scalar(scalar)));
        }
    }
}

fn summarize_item(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut parts = Vec::new();
            for (key, field) in map {
                if is_empty_value(field) {
                    continue;
                }
                let formatted = match field {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        summarize_item(field)
                    }
                    scalar => format_scalar(scalar),
                };
                if !formatted.is_empty() {
                    parts.push(format!("{key}={formatted}"));
                }
                if parts.len() >= 5 {
                    break;
                }
            }
            if parts.is_empty() {
                "(empty)".to_string()
            } else {
                parts.join(" ")
            }
        }
        serde_json::Value::Array(items) => items
            .iter()
            .map(summarize_item)
            .collect::<Vec<_>>()
            .join(", "),
        scalar => format_scalar(scalar),
    }
}

pub(super) fn format_compact_cell(value: &serde_json::Value) -> String {
    let text = format_scalar(value);
    aos_core::text::truncate_with_ellipsis(&text, 64)
}

fn format_scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn is_empty_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::String(text) => text.is_empty(),
        serde_json::Value::Array(items) => items.is_empty(),
        serde_json::Value::Object(map) => map.is_empty(),
        serde_json::Value::Bool(_) | serde_json::Value::Number(_) => false,
    }
}

fn human_title(kind: &str) -> String {
    let trimmed = kind
        .strip_suffix("_response")
        .unwrap_or(kind)
        .strip_prefix("get_")
        .unwrap_or_else(|| kind.strip_suffix("_response").unwrap_or(kind));
    let label = human_label(trimmed);
    let mut chars = label.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => "Response".to_string(),
    }
}

fn human_label(key: &str) -> String {
    key.replace('_', " ")
}
