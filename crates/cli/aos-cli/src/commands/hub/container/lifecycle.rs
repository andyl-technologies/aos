//! Hub OCI container namespace, publication, provenance, and retention commands.

use anyhow::{Context as _, Result};

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::hub_types;

use crate::cli::{
    HubContainerNamespaceCmd, HubContainerNamespaceToggleCmd, HubContainerProvenanceCmd,
    HubContainerPublicationCmd, HubContainerRetentionCmd, HubContainerRetentionSetCmd,
};

use super::super::{parse_duration_seconds, topology_apply, topology_plan, topology_read};
use super::{apply_request, client};

/// Handles `aos hub registry container namespace …`.
pub(super) async fn namespace(printer: &Printer, command: &HubContainerNamespaceCmd) -> Result<()> {
    match command {
        HubContainerNamespaceCmd::Show { access, registry } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerNamespaceResponse>(
                printer,
                &client,
                Method::GetContainerNamespace,
                &hub_types::GetContainerNamespaceRequest {
                    registry: registry.clone(),
                },
            )
            .await
        }
        HubContainerNamespaceCmd::Enable { command } => {
            namespace_mutation(printer, command, true).await
        }
        HubContainerNamespaceCmd::Disable { command } => {
            namespace_mutation(printer, command, false).await
        }
    }
}

/// Plans or applies one namespace exposure change.
///
/// The current resource version is read from the Hub unless `--if-version`
/// pins it, so an operator can enable or disable without a prior show.
async fn namespace_mutation(
    printer: &Printer,
    command: &HubContainerNamespaceToggleCmd,
    enabled: bool,
) -> Result<()> {
    match command {
        HubContainerNamespaceToggleCmd::Plan {
            request,
            registry,
            if_version,
        } => {
            let client = client(&request.access).await?;
            let expected_resource_version = match if_version.clone() {
                Some(version) => version,
                None => {
                    let current: hub_types::ContainerNamespaceResponse = client
                        .call_topology(
                            Method::GetContainerNamespace,
                            &hub_types::GetContainerNamespaceRequest {
                                registry: registry.clone(),
                            },
                        )
                        .await?;
                    current
                        .namespace
                        .context("the Hub returned no container namespace")?
                        .resource_version
                }
            };
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                Method::PlanSetContainerNamespace,
                &hub_types::PlanSetContainerNamespaceRequest {
                    registry: registry.clone(),
                    enabled,
                    expected_resource_version,
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubContainerNamespaceToggleCmd::Apply(apply) => {
            let client = client(&apply.access).await?;
            topology_apply::<_, hub_types::ContainerNamespaceResponse, _>(
                printer,
                &client,
                Method::SetContainerNamespace,
                apply,
                |plan_id, idempotency_key, confirmation_hash| hub_types::ApplyTopologyPlanRequest {
                    plan_id: plan_id.into(),
                    idempotency_key: idempotency_key.into(),
                    confirmation_hash: confirmation_hash.into(),
                },
            )
            .await
        }
    }
}

pub(super) async fn publication(
    printer: &Printer,
    command: &HubContainerPublicationCmd,
) -> Result<()> {
    match command {
        HubContainerPublicationCmd::List {
            access,
            registry,
            repository,
            state,
            pagination,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ListContainerPublicationsResponse>(
                printer,
                &client,
                Method::ListContainerPublications,
                &hub_types::ListContainerPublicationsRequest {
                    registry: registry.clone(),
                    repository: repository.clone().unwrap_or_default(),
                    state: state.clone().unwrap_or_default(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubContainerPublicationCmd::Show {
            access,
            registry,
            publication_id,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerPublication>(
                printer,
                &client,
                Method::GetContainerPublication,
                &hub_types::GetContainerPublicationRequest {
                    publication_id: publication_id.clone(),
                    registry: registry.clone(),
                },
            )
            .await
        }
    }
}

pub(super) async fn provenance(
    printer: &Printer,
    command: &HubContainerProvenanceCmd,
) -> Result<()> {
    let HubContainerProvenanceCmd::Show {
        access,
        registry,
        repository,
        reference,
        release,
    } = command;
    let client = client(access).await?;
    topology_read::<_, hub_types::ContainerProvenanceResponse>(
        printer,
        &client,
        Method::GetContainerProvenance,
        &hub_types::GetContainerProvenanceRequest {
            registry: registry.clone(),
            repository: repository.clone(),
            root_digest: reference.clone(),
            release: release.clone(),
        },
    )
    .await
}

pub(super) async fn retention(printer: &Printer, command: &HubContainerRetentionCmd) -> Result<()> {
    match command {
        HubContainerRetentionCmd::Show { access, registry } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerRetentionPolicyResponse>(
                printer,
                &client,
                Method::GetContainerRetentionPolicy,
                &hub_types::GetContainerRetentionPolicyRequest {
                    registry: registry.clone(),
                },
            )
            .await
        }
        HubContainerRetentionCmd::Set { command } => match command {
            HubContainerRetentionSetCmd::Plan {
                request,
                registry,
                untagged_grace,
                deleted_tag_history,
                recent_manual_tag_revisions,
                retain_referrers,
                if_version,
            } => {
                let client = client(&request.access).await?;
                let current: hub_types::ContainerRetentionPolicyResponse = client
                    .call_topology(
                        Method::GetContainerRetentionPolicy,
                        &hub_types::GetContainerRetentionPolicyRequest {
                            registry: registry.clone(),
                        },
                    )
                    .await?;
                let mut desired = current
                    .policy
                    .context("the Hub returned no container retention policy")?;
                if let Some(value) = untagged_grace {
                    desired.untagged_grace_period_secs = duration(value, "--untagged-grace")?;
                }
                if let Some(value) = deleted_tag_history {
                    desired.deleted_tag_history_period_secs =
                        duration(value, "--deleted-tag-history")?;
                }
                if let Some(value) = recent_manual_tag_revisions {
                    desired.recent_manual_tag_revisions = *value;
                }
                if let Some(value) = retain_referrers {
                    desired.retain_referrers = value == "enabled";
                }
                let idempotency_key = request.resolved_idempotency_key();
                topology_plan(
                    printer,
                    &client,
                    Method::PlanSetContainerRetentionPolicy,
                    &hub_types::PlanSetContainerRetentionPolicyRequest {
                        registry: registry.clone(),
                        expected_resource_version: if_version
                            .clone()
                            .unwrap_or_else(|| desired.resource_version.clone()),
                        policy: Some(desired),
                        idempotency_key: idempotency_key.clone(),
                    },
                    &idempotency_key,
                )
                .await
            }
            HubContainerRetentionSetCmd::Apply(apply) => {
                let client = client(&apply.access).await?;
                topology_apply::<_, hub_types::ContainerRetentionPolicyResponse, _>(
                    printer,
                    &client,
                    Method::SetContainerRetentionPolicy,
                    apply,
                    apply_request,
                )
                .await
            }
        },
    }
}

fn duration(value: &str, flag: &str) -> Result<u64> {
    u64::try_from(parse_duration_seconds(value, flag)?)
        .with_context(|| format!("{flag} must not be negative"))
}
