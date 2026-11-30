//! Handles hub webhook commands and their domain-specific request validation.

use crate::cli::HubWebhookCmd;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::apply_webhook_plan;
use crate::commands::hub::mutation::{new_idempotency_key, topology_mutation, topology_read};
use anyhow::{Context as _, Result};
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
        HubWebhookCmd::Create {
            access,
            org,
            url,
            events,
            secret_version_ref,
            credential_fingerprint,
            mutation,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            if mutation.plan_id.is_some() {
                return topology_mutation::<
                    _,
                    hub_types::ApplyWebhookMutationRequest,
                    hub_types::CreateWebhookResponse,
                    _,
                >(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreateWebhook,
                    HubTopologyMethod::CreateWebhook,
                    &hub_types::PlanCreateWebhookRequest::default(),
                    mutation,
                    apply_webhook_plan,
                )
                .await;
            }
            let org = org
                .as_deref()
                .context("webhook create requires <org> when creating a plan")?;
            let url = url
                .as_deref()
                .context("webhook create requires --url when creating a plan")?;
            let secret_version_ref = secret_version_ref
                .as_deref()
                .context("webhook create requires --secret-version-ref when creating a plan")?;
            let credential_fingerprint = credential_fingerprint
                .as_deref()
                .context("webhook create requires --credential-fingerprint when creating a plan")?;
            topology_mutation::<
                _,
                hub_types::ApplyWebhookMutationRequest,
                hub_types::CreateWebhookResponse,
                _,
            >(
                printer,
                &client,
                HubTopologyMethod::PlanCreateWebhook,
                HubTopologyMethod::CreateWebhook,
                &hub_types::PlanCreateWebhookRequest {
                    org_slug: org.to_string(),
                    url: url.to_string(),
                    events: events.clone(),
                    idempotency_key: new_idempotency_key(),
                    secret_version_ref: secret_version_ref.to_string(),
                    credential_fingerprint: credential_fingerprint.to_string(),
                    expected_resource_version: mutation.if_version.clone().unwrap_or_default(),
                },
                mutation,
                apply_webhook_plan,
            )
            .await
        }
        HubWebhookCmd::Delete {
            access,
            id,
            mutation,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_mutation::<
                _,
                hub_types::ApplyWebhookMutationRequest,
                hub_types::DeleteTopologyResourceResponse,
                _,
            >(
                printer,
                &client,
                HubTopologyMethod::PlanDeleteWebhook,
                HubTopologyMethod::DeleteWebhook,
                &hub_types::PlanDeleteWebhookRequest {
                    id: *id,
                    expected_resource_version: mutation.if_version.clone().unwrap_or_default(),
                    idempotency_key: new_idempotency_key(),
                },
                mutation,
                apply_webhook_plan,
            )
            .await
        }
    }
}
