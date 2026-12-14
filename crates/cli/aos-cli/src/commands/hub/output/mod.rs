//! Formats stable versioned JSON envelopes and readable topology responses.
//!
//! Machine output uses the following envelope shape:
//!
//! ```json
//! {"schema_version":"aos.hub.cli/v1","kind":"example","data":{}}
//! ```
//!
//! Human output renders concise key-value summaries and aligned tables rather
//! than raw JSON dumps.

mod registry;
mod topology;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use serde::Serialize;

pub(in crate::commands) use registry::HubCliResponse;
pub(super) use registry::topology_message_kind;
use topology::format_human_response;

/// Version of the stable JSON envelope emitted by every `aos hub` command.
const HUB_CLI_JSON_SCHEMA: &str = "aos.hub.cli/v1";

/// Converts canonical Connect-JSON lowerCamelCase keys to the CLI's stable
/// snake_case machine-output convention.
///
/// Leading uppercase characters are lowercased without inserting a leading `_`,
/// so PascalCase keys (if any appear in nested maps) normalize cleanly instead
/// of acquiring a leading underscore.
pub(super) fn snake_case_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => serde_json::Value::Object(
            object
                .into_iter()
                .map(|(key, value)| {
                    let mut converted = String::with_capacity(key.len());
                    for (index, character) in key.chars().enumerate() {
                        if character.is_ascii_uppercase() {
                            if index != 0 {
                                converted.push('_');
                            }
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

/// Prints one generated Connect response in stable CLI form.
///
/// Under `--json`, emits the stable `aos.hub.cli/v1` envelope unchanged. In
/// human mode, renders concise key-value summaries and aligned tables.
///
/// # Errors
///
/// Returns an error if the response cannot be serialized as JSON.
pub(in crate::commands) fn print_topology_message<T: Serialize + HubCliResponse>(
    printer: &Printer,
    message: &T,
) -> Result<()> {
    let kind = topology_message_kind::<T>();
    let value = snake_case_json(serde_json::to_value(message)?);
    if print_hub_json(printer, kind, value.clone()) {
        return Ok(());
    }
    for line in format_human_response(kind, &value) {
        printer.plain(&line);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::topology::format_compact_cell;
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
                "LeadingUpper": true,
            })),
            serde_json::json!({
                "next_page_token": "next",
                "bindings": [{ "resource_version": "7" }],
                "leading_upper": true,
            })
        );
    }

    #[test]
    fn human_output_renders_aligned_tables_for_lists() {
        let lines = format_human_response(
            "list_organizations_response",
            &serde_json::json!({
                "organizations": [
                    { "slug": "acme", "display_name": "Acme Corp", "resource_version": "4" },
                    { "slug": "andyl", "display_name": "Andyl", "resource_version": "9" }
                ],
                "next_page_token": "cursor-2"
            }),
        );
        assert!(lines[0].contains("SLUG"));
        assert!(lines[0].contains("RESOURCE_VERSION"));
        assert!(lines[1].contains("acme"));
        assert!(lines[2].contains("andyl"));
        assert_eq!(
            lines.last().map(String::as_str),
            Some("next_page_token: cursor-2")
        );
        assert!(!lines.join("\n").contains('{'));
    }

    #[test]
    fn human_output_renders_plan_and_record_summaries_without_raw_json() {
        let plan_lines = format_human_response(
            "topology_plan_response",
            &serde_json::json!({
                "plan": {
                    "plan_id": "plan-123",
                    "confirmation_hash": "sha256:deadbeef",
                    "effects": [{ "action": "create", "target": "registry:acme/main" }],
                    "warnings": ["route starts disabled"]
                }
            }),
        );
        let rendered = plan_lines.join("\n");
        assert!(rendered.contains("Plan plan-123"));
        assert!(rendered.contains("confirmation hash: sha256:deadbeef"));
        assert!(rendered.contains("effects (1):"));
        assert!(rendered.contains("warnings (1):"));
        assert!(!rendered.contains('{'));

        let record_lines = format_human_response(
            "organization_response",
            &serde_json::json!({
                "organization": {
                    "slug": "acme",
                    "display_name": "Acme Corp",
                    "resource_version": "4"
                }
            }),
        );
        let record_text = record_lines.join("\n");
        assert!(record_text.contains("Organization:"));
        assert!(record_text.contains("slug: acme"));
        assert!(!record_text.contains('{'));
    }

    #[test]
    fn format_compact_cell_truncates_multibyte_utf8_without_panicking() {
        // Place multi-byte UTF-8 sequences across byte 61 and char 64 so any
        // byte-indexed slice would panic on a non-char boundary.
        let em_dash = format!("{}—{}", "a".repeat(60), "b".repeat(20));
        let truncated_em_dash = format_compact_cell(&serde_json::Value::String(em_dash));
        assert_eq!(truncated_em_dash.chars().count(), 64);
        assert!(truncated_em_dash.ends_with('…'));

        let cjk = "日本語のパッケージ説明".repeat(10);
        let truncated_cjk = format_compact_cell(&serde_json::Value::String(cjk));
        assert_eq!(truncated_cjk.chars().count(), 64);
        assert!(truncated_cjk.ends_with('…'));

        let emoji = format!("{}🦀🚀✨", "x".repeat(62));
        let truncated_emoji = format_compact_cell(&serde_json::Value::String(emoji));
        assert_eq!(truncated_emoji.chars().count(), 64);
        assert!(truncated_emoji.ends_with('…'));

        let short = "短い説明—ok🦀";
        assert_eq!(
            format_compact_cell(&serde_json::Value::String(short.to_string())),
            short
        );
    }
}
