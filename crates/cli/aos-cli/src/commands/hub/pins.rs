//! Validates versioned pin-resolution documents supplied with reviewed mutations
//! and prints starter templates.
//!
//! Documents may use either `camelCase` or `snake_case` keys:
//!
//! ```json
//! {"schemaVersion":"aos.hub.pin-resolutions.v1","resolutions":[]}
//! ```

use std::path::Path;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::hub_types;
use serde::Deserialize;

use crate::cli::HubPinResolutionCmd;
use crate::commands::hub::input::camel_case_json;
use crate::commands::hub::output::print_hub_json;

const PIN_RESOLUTION_DOCUMENT_SCHEMA: &str = "aos.hub.pin-resolutions.v1";

/// Maximum accepted size for a pin-resolution JSON document (16 MiB).
const MAX_PIN_RESOLUTION_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinResolutionDocument {
    schema_version: String,
    resolutions: Vec<hub_types::PinResolution>,
}

/// Dispatches `aos hub pin-resolution …` helper subcommands.
///
/// # Errors
///
/// Returns an error if the template cannot be serialized.
pub(super) fn run(printer: &Printer, command: &HubPinResolutionCmd) -> Result<()> {
    match command {
        HubPinResolutionCmd::Template => {
            let template = pin_resolution_template_json();
            if print_hub_json(printer, "pin_resolution_template", template.clone()) {
                return Ok(());
            }
            printer.plain(&serde_json::to_string_pretty(&template)?);
            Ok(())
        }
    }
}

/// Returns a ready-to-edit starter pin-resolution document.
fn pin_resolution_template_json() -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": PIN_RESOLUTION_DOCUMENT_SCHEMA,
        "resolutions": [
            {
                "pinId": "pin:<pin-id-from-plan>",
                "release": {
                    "expectedSourceResourceVersion": "1"
                }
            }
        ]
    })
}

/// Reads and validates an optional versioned pin-resolution document.
///
/// # Errors
///
/// Returns an error if the file cannot be read or fails schema and reference validation.
pub(super) fn read_pin_resolutions_file(
    path: Option<&Path>,
) -> Result<Vec<hub_types::PinResolution>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let bytes = crate::commands::input::read_bounded_file(
        path,
        MAX_PIN_RESOLUTION_FILE_BYTES,
        "pin resolutions",
    )?;
    parse_pin_resolution_document(&bytes)
        .with_context(|| format!("decoding pin resolutions from {}", path.display()))
}

fn parse_pin_resolution_document(bytes: &[u8]) -> Result<Vec<hub_types::PinResolution>> {
    let raw: serde_json::Value = serde_json::from_slice(bytes)?;
    let normalized = camel_case_json(raw)?;
    let document: PinResolutionDocument = serde_json::from_value(normalized)?;
    anyhow::ensure!(
        document.schema_version == PIN_RESOLUTION_DOCUMENT_SCHEMA,
        "unsupported pin-resolution schemaVersion '{}'",
        document.schema_version
    );
    let mut pin_ids = std::collections::BTreeSet::new();
    for resolution in &document.resolutions {
        anyhow::ensure!(!resolution.pin_id.is_empty(), "pinId must not be empty");
        anyhow::ensure!(
            pin_ids.insert(resolution.pin_id.as_str()),
            "duplicate pin resolution for '{}'",
            resolution.pin_id
        );
        let source_version = match resolution.resolution.as_ref() {
            Some(hub_types::pin_resolution::Resolution::MoveEndpoint(action)) => {
                let target = action
                    .replacement_endpoint
                    .as_ref()
                    .context("moveEndpoint.replacementEndpoint is required")?;
                validate_cli_pin_target(target)?;
                action.expected_source_resource_version.as_str()
            }
            Some(hub_types::pin_resolution::Resolution::ReplaceRoute(action)) => {
                let target = action
                    .replacement_route
                    .as_ref()
                    .context("replaceRoute.replacementRoute is required")?;
                validate_cli_pin_target(target)?;
                action.expected_source_resource_version.as_str()
            }
            Some(hub_types::pin_resolution::Resolution::Release(action)) => {
                action.expected_source_resource_version.as_str()
            }
            None => anyhow::bail!("pin '{}' has no resolution action", resolution.pin_id),
        };
        anyhow::ensure!(
            source_version
                .parse::<u64>()
                .is_ok_and(|version| version > 0),
            "pin '{}' requires a positive expectedSourceResourceVersion",
            resolution.pin_id
        );
    }
    Ok(document.resolutions)
}

fn validate_cli_pin_target(target: &hub_types::PinResolutionTarget) -> Result<()> {
    anyhow::ensure!(
        !target.resource_kind.is_empty()
            && !target.resource_stable_id.is_empty()
            && target.resource_generation > 0
            && !target.configuration_digest.is_empty()
            && target
                .expected_resource_version
                .parse::<u64>()
                .is_ok_and(|version| version > 0),
        "replacement target requires kind, stable id, generation, digest, and positive resource version"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_resolution_document_is_versioned_and_strict() {
        let valid = br#"{
          "schemaVersion":"aos.hub.pin-resolutions.v1",
          "resolutions":[{
            "pinId":"pin:one",
            "release":{"expectedSourceResourceVersion":"7"}
          }]
        }"#;
        assert_eq!(parse_pin_resolution_document(valid).unwrap().len(), 1);
        assert!(
            parse_pin_resolution_document(
                br#"{"schemaVersion":"aos.hub.pin-resolutions.v2","resolutions":[]}"#
            )
            .is_err()
        );
        assert!(
            parse_pin_resolution_document(
                br#"{"schemaVersion":"aos.hub.pin-resolutions.v1","resolutions":[],"extra":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn pin_resolution_document_accepts_snake_case_keys_and_template_is_valid() {
        let snake = br#"{
          "schema_version":"aos.hub.pin-resolutions.v1",
          "resolutions":[{
            "pin_id":"pin:one",
            "move_endpoint":{
              "expected_source_resource_version":"7",
              "replacement_endpoint":{
                "resource_kind":"endpoint",
                "resource_stable_id":"delivery-endpoint:two",
                "resource_generation":2,
                "configuration_digest":"sha256:abc",
                "expected_resource_version":"3"
              }
            }
          }]
        }"#;
        let parsed = parse_pin_resolution_document(snake).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].pin_id, "pin:one");

        let template_bytes = serde_json::to_vec(&pin_resolution_template_json()).unwrap();
        assert_eq!(
            parse_pin_resolution_document(&template_bytes)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn pin_resolution_document_rejects_malformed_duplicate_and_unsealed_actions() {
        assert!(parse_pin_resolution_document(b"not-json").is_err());
        assert!(
            parse_pin_resolution_document(
                br#"{
              "schemaVersion":"aos.hub.pin-resolutions.v1",
              "resolutions":[
                {"pinId":"pin:one","release":{"expectedSourceResourceVersion":"7"}},
                {"pinId":"pin:one","release":{"expectedSourceResourceVersion":"8"}}
              ]
            }"#
            )
            .is_err()
        );
        assert!(
            parse_pin_resolution_document(
                br#"{
              "schemaVersion":"aos.hub.pin-resolutions.v1",
              "resolutions":[{
                "pinId":"pin:one",
                "release":{"expectedSourceResourceVersion":"0"}
              }]
            }"#
            )
            .is_err()
        );
    }
}
