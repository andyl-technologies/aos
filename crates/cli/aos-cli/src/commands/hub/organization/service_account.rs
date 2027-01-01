//! Handles hub service account commands and their domain-specific request validation.

use crate::cli::{
    HubServiceAccountCmd, HubServiceAccountCreateCmd, HubServiceAccountDeleteCmd,
    HubServiceAccountUpdateCmd,
};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub service account command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn service_account(
    printer: &Printer,
    command: &HubServiceAccountCmd,
) -> Result<()> {
    match command {
        HubServiceAccountCmd::List {
            access,
            org,
            pagination,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::ListServiceAccounts,
                &hub_types::ListServiceAccountsRequest {
                    org_slug: org.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubServiceAccountCmd::Show { access, org, name } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::GetServiceAccount,
                &hub_types::GetServiceAccountRequest {
                    org_slug: org.clone(),
                    name: name.clone(),
                },
            )
            .await
        }
        HubServiceAccountCmd::Create { command } => match command {
            HubServiceAccountCreateCmd::Plan {
                request,
                org,
                name,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanCreateServiceAccount,
                    &hub_types::PlanCreateServiceAccountRequest {
                        org_slug: org.clone(),
                        name: name.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubServiceAccountCreateCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::CreateServiceAccount).await
            }
        },
        HubServiceAccountCmd::Update { command } => match command {
            HubServiceAccountUpdateCmd::Plan {
                request,
                org,
                name,
                new_name,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanUpdateServiceAccount,
                    &hub_types::PlanUpdateServiceAccountRequest {
                        org_slug: org.clone(),
                        name: name.clone(),
                        new_name: new_name.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubServiceAccountUpdateCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::UpdateServiceAccount).await
            }
        },
        HubServiceAccountCmd::Delete { command } => match command {
            HubServiceAccountDeleteCmd::Plan {
                request,
                org,
                name,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanDeleteServiceAccount,
                    &hub_types::PlanDeleteServiceAccountRequest {
                        org_slug: org.clone(),
                        name: name.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubServiceAccountDeleteCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::DeleteServiceAccount).await
            }
        },
    }
}
