//! Handles hub webhook commands and their domain-specific request validation.

use crate::cli::{HubWebhookCmd, HubWebhookCreateCmd, HubWebhookDeleteCmd};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_webhook_plan, topology_apply, topology_plan, topology_read,
};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub webhook command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn webhook(printer: &Printer, command: &HubWebhookCmd) -> Result<()> {
    match command {
        HubWebhookCmd::List {
            access,
            org,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListWebhooksResponse>(
                printer,
                &client,
                HubTopologyMethod::ListWebhooks,
                &hub_types::ListWebhooksRequest {
                    org_slug: org.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubWebhookCmd::Create { command } => match command {
            HubWebhookCreateCmd::Plan(crate::cli::HubWebhookCreatePlanArgs {
                request,
                org,
                url,
                events,
                secret_version_ref,
                credential_fingerprint,
                if_version,
            }) => {
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreateWebhook,
                    &hub_types::PlanCreateWebhookRequest {
                        org_slug: org.clone(),
                        url: url.clone(),
                        events: events.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        secret_version_ref: secret_version_ref.clone(),
                        credential_fingerprint: credential_fingerprint.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubWebhookCreateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::CreateWebhookResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::CreateWebhook,
                    apply,
                    apply_webhook_plan,
                )
                .await
            }
        },
        HubWebhookCmd::Delete { command } => match command {
            HubWebhookDeleteCmd::Plan(crate::cli::HubWebhookDeletePlanArgs {
                request,
                id,
                if_version,
            }) => {
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanDeleteWebhook,
                    &hub_types::PlanDeleteWebhookRequest {
                        id: *id,
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubWebhookDeleteCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::DeleteTopologyResourceResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::DeleteWebhook,
                    apply,
                    apply_webhook_plan,
                )
                .await
            }
        },
    }
}
