//! Hub OCI container tag inspection and mutation commands.

use anyhow::Result;

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::hub_types;

use crate::cli::{
    HubAccessArgs, HubContainerTagCmd, HubContainerTagSetCmd, HubContainerTagUnsetCmd,
};

use super::super::{topology_apply, topology_plan, topology_read};
use super::{apply_request, client};

pub(super) async fn run(printer: &Printer, command: &HubContainerTagCmd) -> Result<()> {
    match command {
        HubContainerTagCmd::List {
            access,
            registry,
            repository,
            tag_prefix,
            pagination,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ListContainerTagsResponse>(
                printer,
                &client,
                Method::ListContainerTags,
                &hub_types::ListContainerTagsRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    tag_prefix: tag_prefix.clone().unwrap_or_default(),
                    ownership_kind: String::new(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubContainerTagCmd::Show {
            access,
            registry,
            repository,
            tag,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerTagResponse>(
                printer,
                &client,
                Method::GetContainerTag,
                &hub_types::GetContainerTagRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    tag: tag.clone(),
                },
            )
            .await
        }
        HubContainerTagCmd::Resolve {
            access,
            registry,
            repository,
            reference,
        } => resolve_tag(printer, access, registry, repository, reference).await,
        HubContainerTagCmd::History {
            access,
            registry,
            repository,
            tag,
            pagination,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ListContainerTagHistoryResponse>(
                printer,
                &client,
                Method::ListContainerTagHistory,
                &hub_types::ListContainerTagHistoryRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    tag: tag.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubContainerTagCmd::Set { command } => set_tag(printer, command).await,
        HubContainerTagCmd::Unset { command } => unset_tag(printer, command).await,
    }
}

async fn resolve_tag(
    printer: &Printer,
    access: &HubAccessArgs,
    registry: &str,
    repository: &str,
    reference: &str,
) -> Result<()> {
    let client = client(access).await?;
    if reference.starts_with("sha256:") {
        topology_read::<_, hub_types::ContainerManifestResponse>(
            printer,
            &client,
            Method::GetContainerManifest,
            &hub_types::GetContainerManifestRequest {
                registry: registry.to_owned(),
                repository: repository.to_owned(),
                digest: reference.to_owned(),
            },
        )
        .await
    } else {
        topology_read::<_, hub_types::ContainerTagResolutionResponse>(
            printer,
            &client,
            Method::ResolveContainerTag,
            &hub_types::ResolveContainerTagRequest {
                registry: registry.to_owned(),
                repository: repository.to_owned(),
                tag: reference.to_owned(),
                operating_system: String::new(),
                architecture: String::new(),
                variant: String::new(),
                os_version: String::new(),
                os_features: Vec::new(),
            },
        )
        .await
    }
}

async fn set_tag(printer: &Printer, command: &HubContainerTagSetCmd) -> Result<()> {
    match command {
        HubContainerTagSetCmd::Plan {
            request,
            registry,
            repository,
            tag,
            digest,
            if_digest,
            if_version,
        } => {
            let client = client(&request.access).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                Method::PlanSetContainerTag,
                &hub_types::PlanSetContainerTagRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    tag: tag.clone(),
                    target_digest: digest.clone(),
                    expected_resource_version: if_version.clone(),
                    expected_digest: if_digest.clone(),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubContainerTagSetCmd::Apply(apply) => {
            let client = client(&apply.access).await?;
            topology_apply::<_, hub_types::ContainerTagResponse, _>(
                printer,
                &client,
                Method::SetContainerTag,
                apply,
                apply_request,
            )
            .await
        }
    }
}

async fn unset_tag(printer: &Printer, command: &HubContainerTagUnsetCmd) -> Result<()> {
    match command {
        HubContainerTagUnsetCmd::Plan {
            request,
            registry,
            repository,
            tag,
            if_digest,
            if_version,
        } => {
            let client = client(&request.access).await?;
            let idempotency_key = request.resolved_idempotency_key();
            let plan_request = plan_unset_container_tag_request(
                registry.clone(),
                repository.clone(),
                tag.clone(),
                if_version.clone().unwrap_or_default(),
                if_digest.clone(),
                idempotency_key.clone(),
            );
            topology_plan(
                printer,
                &client,
                Method::PlanUnsetContainerTag,
                &plan_request,
                &idempotency_key,
            )
            .await
        }
        HubContainerTagUnsetCmd::Apply(apply) => {
            let client = client(&apply.access).await?;
            topology_apply::<_, hub_types::ContainerDeletionResponse, _>(
                printer,
                &client,
                Method::UnsetContainerTag,
                apply,
                apply_request,
            )
            .await
        }
    }
}

pub(super) fn plan_unset_container_tag_request(
    registry: String,
    repository: String,
    tag: String,
    expected_resource_version: String,
    expected_digest: String,
    idempotency_key: String,
) -> hub_types::PlanUnsetContainerTagRequest {
    hub_types::PlanUnsetContainerTagRequest {
        registry,
        repository,
        tag,
        expected_resource_version,
        expected_digest,
        idempotency_key,
    }
}
