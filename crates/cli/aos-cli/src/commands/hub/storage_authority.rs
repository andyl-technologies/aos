//! Handles `aos hub storage-authority {show, plan, apply}` commands.

use anyhow::{Context as _, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

use crate::cli::HubStorageAuthorityCmd;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{confirm_destructive, new_idempotency_key, topology_read};
use crate::commands::hub::output::print_hub_json;
use crate::commands::input::read_bounded_file;

const MAX_STORAGE_AUTHORITY_DECISION_BYTES: u64 = 1024 * 1024;

/// Dispatches `aos hub storage-authority` through `StorageAuthorityService`.
///
/// # Errors
///
/// Returns an error if the decision file cannot be read or decoded, confirmation
/// is declined or unavailable, credentials fail, or the Hub rejects the RPC.
pub(super) async fn storage_authority(
    printer: &Printer,
    command: &HubStorageAuthorityCmd,
) -> Result<()> {
    match command {
        HubStorageAuthorityCmd::Show {
            access,
            authority_id,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::StorageAuthorityProjection>(
                printer,
                &client,
                HubTopologyMethod::GetStorageAuthority,
                &hub_types::GetStorageAuthorityRequest {
                    authority_id: authority_id.clone(),
                },
            )
            .await
        }
        HubStorageAuthorityCmd::Plan {
            access,
            decision_file,
            if_version,
            idempotency_key,
        } => {
            let bytes = read_bounded_file(
                decision_file,
                MAX_STORAGE_AUTHORITY_DECISION_BYTES,
                "storage-authority decision",
            )?;
            let decision: hub_types::StorageAuthorityDecision = serde_json::from_slice(&bytes)
                .with_context(|| {
                    format!(
                        "decoding StorageAuthorityDecision JSON from {}",
                        decision_file.display()
                    )
                })?;
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::TopologyPlanResponse>(
                printer,
                &client,
                HubTopologyMethod::PlanStorageAuthorityDecision,
                &hub_types::PlanStorageAuthorityDecisionRequest {
                    decision: Some(decision),
                    idempotency_key: idempotency_key
                        .clone()
                        .unwrap_or_else(new_idempotency_key),
                    expected_resource_version: if_version.clone(),
                },
            )
            .await
        }
        HubStorageAuthorityCmd::Apply(apply) => {
            if !confirm_destructive(apply.yes, "reviewed storage-authority decision plan")? {
                if printer.mode() == OutputMode::Json {
                    print_hub_json(
                        printer,
                        "storage_authority_decision_cancelled",
                        serde_json::json!({
                            "plan_id": apply.plan_id,
                            "applied": false,
                            "cancelled": true,
                        }),
                    );
                } else {
                    printer.info("storage-authority plan application cancelled");
                }
                return Ok(());
            }
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_read::<_, hub_types::StorageAuthorityDecisionResponse>(
                printer,
                &client,
                HubTopologyMethod::StorageAuthorityDecision,
                &hub_types::ApplyStorageAuthorityDecisionRequest {
                    plan_id: apply.plan_id.clone(),
                    confirmation_hash: apply.confirm_hash.clone(),
                    idempotency_key: apply.idempotency_key.clone(),
                },
            )
            .await
        }
    }
}
