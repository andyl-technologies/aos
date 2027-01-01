//! Handles hub membership commands and their domain-specific request validation.

use crate::cli::{HubMembershipRemoveCmd, HubMembershipSetRoleCmd, HubOrgMemberCmd};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub org member command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn org_member(printer: &Printer, command: &HubOrgMemberCmd) -> Result<()> {
    match command {
        HubOrgMemberCmd::List {
            access,
            scope,
            principal_kind,
            pagination,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::ListMemberships,
                &hub_types::ListMembershipsRequest {
                    scope: scope.clone(),
                    principal_kind: principal_kind.clone().unwrap_or_default(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubOrgMemberCmd::Show {
            access,
            principal_kind,
            principal,
            scope,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::GetMembership,
                &hub_types::GetMembershipRequest {
                    principal_kind: principal_kind.clone(),
                    principal_ref: principal.clone(),
                    scope: scope.clone(),
                },
            )
            .await
        }
        HubOrgMemberCmd::SetRole { command } => match command {
            HubMembershipSetRoleCmd::Plan {
                request,
                principal_kind,
                principal,
                scope,
                role,
                if_version,
            } => {
                plan_membership(
                    printer,
                    request,
                    principal_kind,
                    principal,
                    scope,
                    role,
                    if_version,
                )
                .await
            }
            HubMembershipSetRoleCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::SetMembership).await
            }
        },
        HubOrgMemberCmd::Remove { command } => match command {
            HubMembershipRemoveCmd::Plan {
                request,
                principal_kind,
                principal,
                scope,
                if_version,
            } => {
                plan_membership(
                    printer,
                    request,
                    principal_kind,
                    principal,
                    scope,
                    "",
                    if_version,
                )
                .await
            }
            HubMembershipRemoveCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::SetMembership).await
            }
        },
    }
}

async fn plan_membership(
    printer: &Printer,
    request: &crate::cli::HubReviewedPlanArgs,
    principal_kind: &str,
    principal: &str,
    scope: &str,
    role: &str,
    if_version: &str,
) -> Result<()> {
    run_plan(
        printer,
        request,
        HubTopologyMethod::PlanSetMembership,
        &hub_types::PlanSetMembershipRequest {
            principal_kind: principal_kind.to_string(),
            principal_ref: principal.to_string(),
            scope: scope.to_string(),
            role: role.to_string(),
            expected_resource_version: if_version.to_string(),
            idempotency_key: request.resolved_idempotency_key(),
        },
    )
    .await
}
