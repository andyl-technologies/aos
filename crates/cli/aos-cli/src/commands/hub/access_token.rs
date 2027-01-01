//! Handles hub access token commands and their domain-specific request validation.

use crate::cli::{HubAccessTokenCmd, HubAccessTokenIssueCmd, HubAccessTokenRetireCmd};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub access token command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn access_token(printer: &Printer, command: &HubAccessTokenCmd) -> Result<()> {
    match command {
        HubAccessTokenCmd::List {
            access,
            scope,
            pagination,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::ListAccessTokens,
                &hub_types::ListAccessTokensRequest {
                    scope: scope.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubAccessTokenCmd::Issue { command } => match command {
            HubAccessTokenIssueCmd::Plan {
                request,
                scope,
                owner,
                permissions,
                ttl_secs,
                comment,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanIssueAccessToken,
                    &hub_types::PlanIssueAccessTokenRequest {
                        owner: owner.clone(),
                        scope: scope.clone(),
                        permissions: permissions.clone(),
                        ttl_secs: ttl_secs.unwrap_or_default(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.resolved_idempotency_key(),
                        comment: comment.clone().unwrap_or_default(),
                    },
                )
                .await
            }
            HubAccessTokenIssueCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::IssueAccessToken).await
            }
        },
        HubAccessTokenCmd::Retire { command } => match command {
            HubAccessTokenRetireCmd::Plan {
                request,
                token_id,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanRetireAccessToken,
                    &hub_types::PlanRetireAccessTokenRequest {
                        token_id: token_id.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubAccessTokenRetireCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::RetireAccessToken).await
            }
        },
    }
}
