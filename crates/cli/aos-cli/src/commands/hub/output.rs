//! Formats stable versioned JSON envelopes and readable topology responses.
//!
//! Machine output uses the following envelope shape:
//!
//! ```json
//! {"schema_version":"aos.hub.cli/v1","kind":"example","data":{}}
//! ```

use anyhow::Result;
use aos_cli_ui::output::Printer;
use serde::Serialize;

/// Version of the stable JSON envelope emitted by every `aos hub` command.
const HUB_CLI_JSON_SCHEMA: &str = "aos.hub.cli/v1";

/// Converts canonical Connect-JSON lowerCamelCase keys to the CLI's stable
/// snake_case machine-output convention.
pub(super) fn snake_case_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => serde_json::Value::Object(
            object
                .into_iter()
                .map(|(key, value)| {
                    let mut converted = String::with_capacity(key.len());
                    for character in key.chars() {
                        if character.is_ascii_uppercase() {
                            converted.push('_');
                            converted.push(character.to_ascii_lowercase());
                        } else {
                            converted.push(character);
                        }
                    }
                    (converted, snake_case_json(value))
                })
                .collect(),
        ),
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(snake_case_json).collect())
        }
        scalar => scalar,
    }
}

/// Wraps Hub machine output in the stable, explicitly versioned CLI schema.
fn hub_json_envelope(kind: &str, data: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "schema_version": HUB_CLI_JSON_SCHEMA,
        "kind": kind,
        "data": snake_case_json(data),
    })
}

/// Prints one Hub JSON envelope when machine output is active.
pub(super) fn print_hub_json(printer: &Printer, kind: &str, data: serde_json::Value) -> bool {
    printer.json_if_active(&hub_json_envelope(kind, data))
}

/// Derives the stable CLI message kind from a response type name.
pub(super) fn topology_message_kind<T>() -> String {
    let name = std::any::type_name::<T>()
        .rsplit("::")
        .next()
        .unwrap_or("hub_response");
    let mut result = String::with_capacity(name.len());
    for (index, character) in name.chars().enumerate() {
        if character.is_ascii_uppercase() && index != 0 {
            result.push('_');
        }
        result.push(character.to_ascii_lowercase());
    }
    result
}

/// Prints one generated Connect response in stable CLI form.
///
/// In `--json` mode, always emits the full versioned `aos.hub.cli/v1` envelope.
/// In human mode, formats common `list`, `show`, `whoami`, `operation`, and
/// `plan` responses as readable tables or key-value summaries and falls back to
/// pretty JSON for deeply nested payloads.
///
/// # Errors
///
/// Returns an error if the response cannot be serialized as JSON.
pub(in crate::commands) fn print_topology_message<T: Serialize>(
    printer: &Printer,
    message: &T,
) -> Result<()> {
    let value = snake_case_json(serde_json::to_value(message)?);
    let kind = topology_message_kind::<T>();
    if print_hub_json(printer, &kind, value.clone()) {
        return Ok(());
    }
    if let Some(rendered) = format_human_topology_message(&kind, &value) {
        printer.plain(&rendered);
        return Ok(());
    }
    printer.plain(&serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// Formats common Hub RPC responses into readable tables or key-value blocks.
fn format_human_topology_message(kind: &str, value: &serde_json::Value) -> Option<String> {
    let obj = value.as_object()?;
    if kind == "who_am_i_response" {
        return Some(format_whoami(obj));
    }
    if kind == "topology_plan_response" || obj.get("plan").and_then(|v| v.as_object()).is_some() {
        if let Some(plan) = obj.get("plan").and_then(|v| v.as_object()) {
            return Some(format_plan(plan));
        }
    }
    if kind == "operation_response"
        || (obj.len() <= 2 && obj.get("operation").and_then(|v| v.as_object()).is_some())
    {
        if let Some(op) = obj.get("operation").and_then(|v| v.as_object()) {
            return Some(format_operation(op));
        }
    }

    // Single-collection list responses (`{ "<items>": [...], "next_page_token": ... }`).
    let array_fields: Vec<(&String, &Vec<serde_json::Value>)> = obj
        .iter()
        .filter_map(|(k, v)| v.as_array().map(|arr| (k, arr)))
        .collect();
    if array_fields.len() == 1 && kind.starts_with("list_") {
        let (collection_name, rows) = array_fields[0];
        let next_token = obj
            .get("next_page_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        return Some(format_list_table(collection_name, rows, next_token));
    }

    // Single-resource show/get responses (`{ "<resource>": { ... } }`) or flat objects.
    let object_fields: Vec<(&String, &serde_json::Map<String, serde_json::Value>)> = obj
        .iter()
        .filter_map(|(k, v)| v.as_object().map(|m| (k, m)))
        .collect();
    if object_fields.len() == 1 && obj.len() <= 2 {
        let (label, inner) = object_fields[0];
        if inner.values().all(|v| !v.is_object() || v.as_object().is_some_and(|m| m.len() <= 4)) {
            return Some(format_kv_block(Some(label), inner, obj, label));
        }
    }
    if !obj.is_empty() && obj.values().all(|v| !v.is_object() && !v.is_array()) {
        return Some(format_flat_kv(obj));
    }
    None
}

fn format_whoami(obj: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut lines = Vec::new();
    for (label, key) in [
        ("principal", "principal_ref"),
        ("kind", "principal_kind"),
        ("token_id", "token_id"),
        ("token_scope", "token_scope"),
    ] {
        if let Some(val) = obj.get(key).and_then(scalar_display) {
            lines.push(format!("{label}: {val}"));
        }
    }
    if let Some(perms) = obj.get("token_permissions").and_then(|v| v.as_array()) {
        let joined: Vec<String> = perms.iter().filter_map(scalar_display).collect();
        if !joined.is_empty() {
            lines.push(format!("permissions: {}", joined.join(", ")));
        }
    }
    if let Some(grants) = obj.get("grants").and_then(|v| v.as_array()) {
        if !grants.is_empty() {
            lines.push(String::new());
            lines.push(format_list_table("grants", grants, None));
        }
    }
    if lines.is_empty() {
        return "authenticated principal (no fields returned)".to_string();
    }
    lines.join("\n")
}

fn format_plan(plan: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut lines = Vec::new();
    for (label, key) in [
        ("plan_id", "plan_id"),
        ("kind", "plan_kind"),
        ("target", "target_ref"),
        ("confirmation_hash", "confirmation_hash"),
        ("expires_at", "expires_at"),
    ] {
        if let Some(val) = plan.get(key).and_then(scalar_display) {
            lines.push(format!("{label}: {val}"));
        }
    }
    if let Some(actions) = plan.get("actions").and_then(|v| v.as_array()) {
        if !actions.is_empty() {
            lines.push("actions:".to_string());
            for action in actions {
                if let Some(text) = scalar_display(action) {
                    lines.push(format!("  - {text}"));
                }
            }
        }
    }
    if let Some(warnings) = plan.get("warnings").and_then(|v| v.as_array()) {
        if !warnings.is_empty() {
            lines.push("warnings:".to_string());
            for warning in warnings {
                if let Some(text) = scalar_display(warning) {
                    lines.push(format!("  ! {text}"));
                }
            }
        }
    }
    if let Some(blockers) = plan.get("blockers").and_then(|v| v.as_array()) {
        if !blockers.is_empty() {
            lines.push("blockers:".to_string());
            for blocker in blockers {
                if let Some(text) = scalar_display(blocker) {
                    lines.push(format!("  x {text}"));
                }
            }
        }
    }
    lines.join("\n")
}

fn format_operation(op: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut lines = Vec::new();
    for (label, key) in [
        ("operation_id", "operation_id"),
        ("kind", "kind"),
        ("state", "state"),
        ("phase", "phase"),
        ("target", "target"),
        ("error", "error"),
        ("resource_version", "resource_version"),
    ] {
        if let Some(val) = op.get(key).and_then(scalar_display) {
            lines.push(format!("{label}: {val}"));
        }
    }
    if lines.is_empty() {
        return format_flat_kv(op);
    }
    lines.join("\n")
}

fn format_list_table(
    name: &str,
    rows: &[serde_json::Value],
    next_page_token: Option<&str>,
) -> String {
    if rows.is_empty() {
        return format!("(no {name})");
    }
    let priority_cols = [
        "slug",
        "stable_id",
        "operation_id",
        "plan_id",
        "run_id",
        "token_id",
        "invitation_id",
        "id",
        "name",
        "principal_kind",
        "principal_ref",
        "email",
        "scope",
        "role",
        "kind",
        "state",
        "status",
        "visibility",
        "hostname",
        "url",
        "origin",
        "repository",
        "tag",
        "resource_version",
    ];
    let mut columns: Vec<String> = Vec::new();
    for col in priority_cols {
        if rows.iter().any(|row| {
            row.as_object()
                .and_then(|m| m.get(col))
                .and_then(scalar_display)
                .is_some()
        }) {
            columns.push(col.to_string());
        }
        if columns.len() >= 6 {
            break;
        }
    }
    if columns.is_empty() {
        if let Some(first) = rows.first().and_then(|r| r.as_object()) {
            for (k, v) in first {
                if scalar_display(v).is_some() {
                    columns.push(k.clone());
                    if columns.len() >= 6 {
                        break;
                    }
                }
            }
        }
    }
    if columns.is_empty() {
        return serde_json::to_string_pretty(rows).unwrap_or_else(|_| format!("({} {name})", rows.len()));
    }

    let mut widths: Vec<usize> = columns.iter().map(|c| c.len()).collect();
    let mut table_rows: Vec<Vec<String>> = Vec::with_capacity(rows.len());
    for row in rows {
        let mut cells = Vec::with_capacity(columns.len());
        for (idx, col) in columns.iter().enumerate() {
            let cell = row
                .as_object()
                .and_then(|m| m.get(col))
                .and_then(scalar_display)
                .unwrap_or_else(|| "-".to_string());
            if cell.len() > widths[idx] {
                widths[idx] = cell.len();
            }
            cells.push(cell);
        }
        table_rows.push(cells);
    }

    let mut lines = Vec::with_capacity(rows.len() + 3);
    let header = columns
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{:<width$}", c.to_ascii_uppercase(), width = widths[i]))
        .collect::<Vec<_>>()
        .join("  ");
    lines.push(header.trim_end().to_string());
    for cells in table_rows {
        let line = cells
            .iter()
            .enumerate()
            .map(|(i, cell)| format!("{cell:<width$}", width = widths[i]))
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(line.trim_end().to_string());
    }
    if let Some(token) = next_page_token {
        lines.push(format!("next_page_token: {token}"));
    }
    lines.join("\n")
}

fn format_kv_block(
    title: Option<&str>,
    inner: &serde_json::Map<String, serde_json::Value>,
    outer: &serde_json::Map<String, serde_json::Value>,
    inner_key: &str,
) -> String {
    let mut lines = Vec::new();
    if let Some(title) = title {
        lines.push(format!("{title}:"));
    }
    for (k, v) in inner {
        if let Some(val) = scalar_display(v) {
            lines.push(format!("  {k}: {val}"));
        } else if let Some(arr) = v.as_array() {
            let items: Vec<String> = arr.iter().filter_map(scalar_display).collect();
            if !items.is_empty() {
                lines.push(format!("  {k}: {}", items.join(", ")));
            }
        } else if let Some(nested) = v.as_object() {
            for (nk, nv) in nested {
                if let Some(val) = scalar_display(nv) {
                    lines.push(format!("  {k}.{nk}: {val}"));
                }
            }
        }
    }
    for (k, v) in outer {
        if k != inner_key {
            if let Some(val) = scalar_display(v) {
                lines.push(format!("{k}: {val}"));
            }
        }
    }
    lines.join("\n")
}

fn format_flat_kv(obj: &serde_json::Map<String, serde_json::Value>) -> String {
    obj.iter()
        .filter_map(|(k, v)| scalar_display(v).map(|val| format!("{k}: {val}")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn scalar_display(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) if s.is_empty() => None,
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_client::hub_types;

    #[test]
    fn hub_json_envelope_has_a_stable_versioned_shape() {
        assert_eq!(
            hub_json_envelope(
                "placement_list",
                serde_json::json!({
                    "nextPageToken": "next",
                    "items": [{ "resourceVersion": "7" }],
                })
            ),
            serde_json::json!({
                "schema_version": "aos.hub.cli/v1",
                "kind": "placement_list",
                "data": {
                    "next_page_token": "next",
                    "items": [{ "resource_version": "7" }],
                },
            })
        );
    }

    #[test]
    fn hub_json_envelope_discriminates_retained_and_topology_families() {
        assert_eq!(
            hub_json_envelope(
                "login",
                serde_json::json!({
                    "accessToken": "secret",
                    "tokenType": "Bearer",
                    "expiresIn": 300,
                }),
            ),
            serde_json::json!({
                "schema_version": "aos.hub.cli/v1",
                "kind": "login",
                "data": {
                    "access_token": "secret",
                    "token_type": "Bearer",
                    "expires_in": 300,
                },
            }),
        );
        assert_eq!(
            topology_message_kind::<hub_types::ListOrganizationsResponse>(),
            "list_organizations_response",
        );
        assert_eq!(
            topology_message_kind::<hub_types::TopologyPlanResponse>(),
            "topology_plan_response",
        );
    }

    #[test]
    fn connect_json_is_recursively_normalized_for_cli_output() {
        assert_eq!(
            snake_case_json(serde_json::json!({
                "nextPageToken": "next",
                "bindings": [{ "resourceVersion": "7" }],
            })),
            serde_json::json!({
                "next_page_token": "next",
                "bindings": [{ "resource_version": "7" }],
            })
        );
    }

    #[test]
    fn human_formatter_renders_whoami_plan_operation_and_list_tables() {
        let whoami = format_human_topology_message(
            "who_am_i_response",
            &serde_json::json!({
                "principal_ref": "ops@example.com",
                "principal_kind": "user",
                "grants": [{"scope": "org:acme", "role": "owner"}],
            }),
        )
        .expect("whoami human output");
        assert!(whoami.contains("principal: ops@example.com"));
        assert!(whoami.contains("org:acme"));

        let plan = format_human_topology_message(
            "topology_plan_response",
            &serde_json::json!({
                "plan": {
                    "plan_id": "plan-1",
                    "plan_kind": "create_registry",
                    "confirmation_hash": "sha256:abc",
                    "actions": ["create registry acme/main"],
                }
            }),
        )
        .expect("plan human output");
        assert!(plan.contains("plan_id: plan-1"));
        assert!(plan.contains("create registry acme/main"));

        let list = format_human_topology_message(
            "list_organizations_response",
            &serde_json::json!({
                "organizations": [
                    {"slug": "acme", "name": "Acme", "resource_version": "3"},
                ],
                "next_page_token": "tok-2",
            }),
        )
        .expect("list human output");
        assert!(list.contains("SLUG"));
        assert!(list.contains("acme"));
        assert!(list.contains("next_page_token: tok-2"));
    }
}
