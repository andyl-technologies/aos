//! Handles hub project commands and their domain-specific request validation.

use crate::cli::{HubProjectCmd, HubProjectCreateCmd, HubProjectDeleteCmd};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub project command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn project(
    printer: &Printer,
    command: &HubProjectCmd,
) -> Result<()> {
    match command {
        HubProjectCmd::List {
            access,
            org,
            pagination,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::ListProjects,
                &hub_types::ListProjectsRequest {
                    org_slug: org.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubProjectCmd::Create { command } => match command {
            HubProjectCreateCmd::Plan(crate::cli::HubProjectCreatePlanArgs {
                request,
                org,
                path,
                name,
                if_version,
            }) => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanCreateProject,
                    &hub_types::PlanCreateProjectRequest {
                        org_slug: org.clone(),
                        path: path.clone(),
                        name: name.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                )
                .await
            }
            HubProjectCreateCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::CreateProject).await
            }
        },
        HubProjectCmd::Show { access, org, path } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::GetProject,
                &hub_types::GetProjectRequest {
                    org_slug: org.clone(),
                    path: path.clone(),
                },
            )
            .await
        }
        HubProjectCmd::Delete { command } => match command {
            HubProjectDeleteCmd::Plan(crate::cli::HubProjectDeletePlanArgs {
                request,
                org,
                path,
                if_version,
            }) => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanDeleteProject,
                    &hub_types::PlanDeleteProjectRequest {
                        org_slug: org.clone(),
                        path: path.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubProjectDeleteCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::DeleteProject).await
            }
        },
    }
}
