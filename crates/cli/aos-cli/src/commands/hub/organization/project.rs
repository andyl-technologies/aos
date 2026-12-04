//! Handles hub project commands and their domain-specific request validation.

use crate::cli::{HubProjectCmd, HubProjectCreateCmd, HubProjectDeleteCmd};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_project_plan, topology_apply, topology_plan, topology_read,
};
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
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListProjectsResponse>(
                printer,
                &client,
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreateProject,
                    &hub_types::PlanCreateProjectRequest {
                        org_slug: org.clone(),
                        path: path.clone(),
                        name: name.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubProjectCreateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::ProjectResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::CreateProject,
                    apply,
                    apply_project_plan,
                )
                .await
            }
        },
        HubProjectCmd::Show { access, org, path } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ProjectResponse>(
                printer,
                &client,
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanDeleteProject,
                    &hub_types::PlanDeleteProjectRequest {
                        org_slug: org.clone(),
                        path: path.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubProjectDeleteCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::DeleteTopologyResourceResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::DeleteProject,
                    apply,
                    apply_project_plan,
                )
                .await
            }
        },
    }
}
