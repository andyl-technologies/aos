//! Hub OCI container repository CRUD commands.

use anyhow::Result;

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::hub_types;

use crate::cli::{
    HubContainerRepositoryCmd, HubContainerRepositoryCreateCmd, HubContainerRepositoryDeleteCmd,
    HubContainerRepositoryUpdateCmd,
};

use super::super::{topology_apply, topology_plan, topology_read};
use super::{apply_request, client};

pub(super) async fn run(printer: &Printer, command: &HubContainerRepositoryCmd) -> Result<()> {
    match command {
        HubContainerRepositoryCmd::List {
            access,
            registry,
            repository_prefix,
            pagination,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ListContainerRepositoriesResponse>(
                printer,
                &client,
                Method::ListContainerRepositories,
                &hub_types::ListContainerRepositoriesRequest {
                    registry: registry.clone(),
                    repository_prefix: repository_prefix.clone().unwrap_or_default(),
                    lifecycle_state: String::new(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubContainerRepositoryCmd::Show {
            access,
            registry,
            repository,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerRepositoryResponse>(
                printer,
                &client,
                Method::GetContainerRepository,
                &hub_types::GetContainerRepositoryRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                },
            )
            .await
        }
        HubContainerRepositoryCmd::Create { command } => match command {
            HubContainerRepositoryCreateCmd::Plan {
                request,
                registry,
                repository,
                description,
                if_version,
            } => {
                let client = client(&request.access).await?;
                let idempotency_key = request.resolved_idempotency_key();
                topology_plan(
                    printer,
                    &client,
                    Method::PlanCreateContainerRepository,
                    &hub_types::PlanCreateContainerRepositoryRequest {
                        registry: registry.clone(),
                        repository: repository.clone(),
                        description: description.clone().unwrap_or_default(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: idempotency_key.clone(),
                    },
                    &idempotency_key,
                )
                .await
            }
            HubContainerRepositoryCreateCmd::Apply(apply) => {
                let client = client(&apply.access).await?;
                topology_apply::<_, hub_types::ContainerRepositoryResponse, _>(
                    printer,
                    &client,
                    Method::CreateContainerRepository,
                    apply,
                    apply_request,
                )
                .await
            }
        },
        HubContainerRepositoryCmd::Update { command } => match command {
            HubContainerRepositoryUpdateCmd::Plan {
                request,
                registry,
                repository,
                description,
                clear_description,
                if_version,
            } => {
                anyhow::ensure!(
                    description.is_some() || *clear_description,
                    "repository update requires --description or --clear-description"
                );
                let client = client(&request.access).await?;
                let idempotency_key = request.resolved_idempotency_key();
                topology_plan(
                    printer,
                    &client,
                    Method::PlanUpdateContainerRepository,
                    &hub_types::PlanUpdateContainerRepositoryRequest {
                        registry: registry.clone(),
                        repository: repository.clone(),
                        description: description.clone().unwrap_or_default(),
                        update_mask: vec!["description".into()],
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: idempotency_key.clone(),
                    },
                    &idempotency_key,
                )
                .await
            }
            HubContainerRepositoryUpdateCmd::Apply(apply) => {
                let client = client(&apply.access).await?;
                topology_apply::<_, hub_types::ContainerRepositoryResponse, _>(
                    printer,
                    &client,
                    Method::UpdateContainerRepository,
                    apply,
                    apply_request,
                )
                .await
            }
        },
        HubContainerRepositoryCmd::Delete { command } => match command {
            HubContainerRepositoryDeleteCmd::Plan {
                request,
                registry,
                repository,
                if_version,
            } => {
                let client = client(&request.access).await?;
                let idempotency_key = request.resolved_idempotency_key();
                topology_plan(
                    printer,
                    &client,
                    Method::PlanDeleteContainerRepository,
                    &hub_types::PlanDeleteContainerRepositoryRequest {
                        registry: registry.clone(),
                        repository: repository.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: idempotency_key.clone(),
                    },
                    &idempotency_key,
                )
                .await
            }
            HubContainerRepositoryDeleteCmd::Apply(apply) => {
                let client = client(&apply.access).await?;
                topology_apply::<_, hub_types::ContainerDeletionResponse, _>(
                    printer,
                    &client,
                    Method::DeleteContainerRepository,
                    apply,
                    apply_request,
                )
                .await
            }
        },
    }
}
