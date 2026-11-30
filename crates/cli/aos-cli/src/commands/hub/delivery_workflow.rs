//! Executes coordinated delivery workflows through the typed public Hub API.

use std::io::Read as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc, hub_types as pb};

use crate::cli::{HubDeliveryActivationCmd, HubDeliveryCmd, HubReviewedApplyArgs};

use super::client::hub_client;
use super::input::camel_case_json;
use super::mutation::{confirm_destructive, topology_read};
use super::output::print_hub_json;
use super::route::surface_message;

enum ReviewedStage {
    Setup,
    Activation,
}

/// Executes one delivery workflow command.
///
/// # Errors
/// Returns an error for invalid input, unavailable credentials, or a rejected Hub request.
pub(super) async fn run(printer: &Printer, command: &HubDeliveryCmd) -> Result<()> {
    match command {
        HubDeliveryCmd::Template => {
            let template = delivery_intent_template_json();
            if print_hub_json(printer, "delivery_intent_template", template.clone()) {
                return Ok(());
            }
            printer.plain(&serde_json::to_string_pretty(&template)?);
            Ok(())
        }
        HubDeliveryCmd::Plan {
            request,
            intent_file,
        } => {
            let intent = read_intent(intent_file)?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_read(
                printer,
                &client,
                hub_rpc::PlanDeliveryDestination,
                &pb::PlanDeliveryDestinationRequest {
                    intent: Some(intent),
                    idempotency_key: request.idempotency_key.clone(),
                    expected_resource_version: String::new(),
                },
            )
            .await
        }
        HubDeliveryCmd::Apply(apply) => apply_reviewed(printer, apply, ReviewedStage::Setup).await,
        HubDeliveryCmd::Show { access, workflow } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read(
                printer,
                &client,
                hub_rpc::GetDeliveryWorkflow,
                &pb::GetDeliveryWorkflowRequest {
                    workflow_id: workflow.clone(),
                },
            )
            .await
        }
        HubDeliveryCmd::List {
            access,
            surface,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read(
                printer,
                &client,
                hub_rpc::ListDeliveryWorkflows,
                &pb::ListDeliveryWorkflowsRequest {
                    surface: Some(surface_message(surface)?),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubDeliveryCmd::Resume {
            request,
            workflow,
            if_version,
        } => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_read(
                printer,
                &client,
                hub_rpc::ResumeDeliveryDestination,
                &pb::ResumeDeliveryDestinationRequest {
                    workflow_id: workflow.clone(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.idempotency_key.clone(),
                },
            )
            .await
        }
        HubDeliveryCmd::Activate { command } => match command {
            HubDeliveryActivationCmd::Plan {
                request,
                workflow,
                if_version,
            } => {
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_read(
                    printer,
                    &client,
                    hub_rpc::PlanActivateDeliveryDestination,
                    &pb::PlanActivateDeliveryDestinationRequest {
                        workflow_id: workflow.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubDeliveryActivationCmd::Apply(apply) => {
                apply_reviewed(printer, apply, ReviewedStage::Activation).await
            }
        },
    }
}

async fn apply_reviewed(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    stage: ReviewedStage,
) -> Result<()> {
    if !confirm_destructive(apply.yes, "reviewed delivery plan application")? {
        printer.info("Cancelled.");
        return Ok(());
    }
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    let request = pb::ApplyDeliveryDestinationRequest {
        plan_id: apply.plan_id.clone(),
        confirmation_hash: apply.confirm_hash.clone(),
        idempotency_key: apply.idempotency_key.clone(),
    };
    match stage {
        ReviewedStage::Activation => {
            topology_read(
                printer,
                &client,
                hub_rpc::ActivateDeliveryDestination,
                &request,
            )
            .await
        }
        ReviewedStage::Setup => {
            topology_read(
                printer,
                &client,
                hub_rpc::ApplyDeliveryDestination,
                &request,
            )
            .await
        }
    }
}

fn delivery_intent_template_json() -> serde_json::Value {
    serde_json::json!({
        "surface": { "cacheSlug": "acme/builds" },
        "ownerScopeKey": "org:0123456789abcdef0123456789abcdef",
        "existingEndpoint": {
            "endpointId": "delivery-endpoint:builds-cdn",
            "generation": "1"
        },
        "placementName": "primary",
        "clientBasePath": "/",
        "accessPolicy": { "public": true },
        "capabilities": { "servesCache": true },
        "audiences": ["nix_cache"]
    })
}

fn read_intent(path: &Path) -> Result<pb::DeliveryDestinationIntent> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening delivery intent {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "delivery intent exceeds 1 MiB"
    );
    parse_intent_bytes(&bytes)
        .with_context(|| format!("decoding delivery intent {}", path.display()))
}

fn parse_intent_bytes(bytes: &[u8]) -> Result<pb::DeliveryDestinationIntent> {
    let raw: serde_json::Value = serde_json::from_slice(bytes)?;
    let normalized = camel_case_json(raw)?;
    Ok(serde_json::from_value(normalized)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_intent_accepts_snake_case_and_camel_case_keys() {
        let snake = br#"{
          "surface": { "cache_slug": "acme/builds" },
          "owner_scope_key": "org:0123456789abcdef0123456789abcdef",
          "existing_endpoint": {
            "endpoint_id": "delivery-endpoint:builds-cdn",
            "generation": "1"
          },
          "placement_name": "primary",
          "client_base_path": "/",
          "access_policy": { "public": true },
          "capabilities": { "serves_cache": true },
          "audiences": ["nix_cache"]
        }"#;
        let parsed = parse_intent_bytes(snake).unwrap();
        assert_eq!(
            parsed.owner_scope_key,
            "org:0123456789abcdef0123456789abcdef"
        );
        assert_eq!(parsed.placement_name, "primary");
        assert_eq!(parsed.audiences, vec!["nix_cache"]);

        let template_bytes = serde_json::to_vec(&delivery_intent_template_json()).unwrap();
        let template_parsed = parse_intent_bytes(&template_bytes).unwrap();
        assert_eq!(template_parsed.placement_name, "primary");
    }
}
