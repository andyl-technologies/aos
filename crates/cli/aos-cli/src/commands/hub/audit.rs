//! Handles hub audit commands and their domain-specific request validation.

use crate::cli::HubAuditCmd;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::topology_read;
use crate::commands::hub::organization::organization_scope_key;
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub audit command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn audit(printer: &Printer, command: &HubAuditCmd) -> Result<()> {
    let HubAuditCmd::List {
        access,
        org,
        scope,
        pagination,
    } = command;
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    let resolved_scope = match (org.as_deref(), scope.as_deref()) {
        (Some(org), None) => organization_scope_key(&client, Some(org)).await?,
        (None, Some(scope)) => scope.to_string(),
        _ => anyhow::bail!("audit list requires either <org> or --scope"),
    };
    topology_read::<_, hub_types::ListAuditResponse>(
        printer,
        &client,
        HubTopologyMethod::ListAudit,
        &hub_types::ListAuditRequest {
            scope: resolved_scope,
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
            ..Default::default()
        },
    )
    .await
}
