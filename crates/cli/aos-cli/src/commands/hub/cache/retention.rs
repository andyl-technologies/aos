//! Handles hub cache retention commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubCacheRetentionCmd, HubCacheRetentionRefreshAllCmd,
    HubCacheRetentionRefreshCmd, HubCacheRetentionRemoveCmd, HubCacheRetentionSetCmd,
    HubPaginationArgs,
};
use crate::commands::hub::cache::mutation::{apply_cache_mutation, plan_cache_mutation};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::{parse_duration_seconds, sorted_unique};
use crate::commands::hub::mutation::{topology_operation_apply, topology_plan, topology_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Inputs used to construct a cache retention subscription policy.
pub(super) struct RetentionSpecInput<'a> {
    pub(super) current_catalog: bool,
    pub(super) channels: &'a [String],
    pub(super) all_channel_targets: bool,
    pub(super) recent_releases: Option<u32>,
    pub(super) recent_include_prereleases: bool,
    pub(super) releases: &'a [String],
    pub(super) semver: Option<&'a str>,
    pub(super) semver_include_prereleases: bool,
    pub(super) all_releases: bool,
    pub(super) removal_grace: Option<&'a str>,
}

/// Builds a retention policy from the selected CLI roots and history limits.
///
/// # Errors
///
/// Returns an error if no selector is supplied or the removal-grace duration is invalid.
pub(super) fn retention_spec(
    input: RetentionSpecInput<'_>,
) -> Result<hub_types::RetentionSubscriptionSpec> {
    if !input.current_catalog
        && input.channels.is_empty()
        && !input.all_channel_targets
        && input.recent_releases.is_none()
        && input.releases.is_empty()
        && input.semver.is_none()
        && !input.all_releases
    {
        anyhow::bail!("retention set requires at least one retention selector");
    }
    let channel_targets = if input.all_channel_targets || !input.channels.is_empty() {
        Some(hub_types::ChannelTargetSelector {
            all: input.all_channel_targets,
            names: sorted_unique(input.channels.to_vec()),
        })
    } else {
        None
    };
    Ok(hub_types::RetentionSubscriptionSpec {
        selector: Some(hub_types::RetentionSelector {
            current_catalog: input.current_catalog,
            channel_targets,
            recent_releases: input
                .recent_releases
                .map(|count| hub_types::RecentReleaseSelector {
                    count,
                    include_prereleases: input.recent_include_prereleases,
                }),
            release_tags: sorted_unique(input.releases.to_vec()),
            semver: input
                .semver
                .map(|requirement| hub_types::SemverRetentionSelector {
                    requirement: requirement.into(),
                    include_prereleases: input.semver_include_prereleases,
                }),
            all_releases: input.all_releases,
        }),
        removal_grace_seconds: input
            .removal_grace
            .map(|value| parse_duration_seconds(value, "--removal-grace"))
            .transpose()?
            .unwrap_or_default(),
    })
}

/// Handles the hub cache retention command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn cache_retention(
    printer: &Printer,
    command: &HubCacheRetentionCmd,
) -> Result<()> {
    match command {
        HubCacheRetentionCmd::List {
            access,
            cache,
            pagination,
        } => retention_list(printer, access, cache, pagination).await,
        HubCacheRetentionCmd::Set { command } => retention_set(printer, command).await,
        HubCacheRetentionCmd::Remove { command } => retention_remove(printer, command).await,
        HubCacheRetentionCmd::Refresh { command } => retention_refresh(printer, command).await,
        HubCacheRetentionCmd::RefreshAll { command } => {
            retention_refresh_all(printer, command).await
        }
        HubCacheRetentionCmd::Explain {
            access,
            cache,
            store_hash,
        } => retention_explain(printer, access, cache, store_hash).await,
        HubCacheRetentionCmd::Roots {
            access,
            cache,
            registry,
            pagination,
        } => retention_roots(printer, access, cache, registry.as_deref(), pagination).await,
    }
}

async fn retention_list(
    printer: &Printer,
    access: &HubAccessArgs,
    cache: &str,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListRetentionSubscriptionsResponse>(
        printer,
        &client,
        HubTopologyMethod::ListRetentionSubscriptions,
        &hub_types::ListRetentionSubscriptionsRequest {
            cache_id: cache.to_owned(),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn retention_set(printer: &Printer, command: &HubCacheRetentionSetCmd) -> Result<()> {
    match command {
        HubCacheRetentionSetCmd::Plan(crate::cli::HubCacheRetentionSetPlanArgs {
            request,
            cache,
            registry,
            current_catalog,
            channels,
            all_channel_targets,
            recent_releases,
            recent_include_prereleases,
            releases,
            semver,
            semver_include_prereleases,
            all_releases,
            removal_grace,
            if_version,
        }) => {
            let desired = retention_spec(RetentionSpecInput {
                current_catalog: *current_catalog,
                channels,
                all_channel_targets: *all_channel_targets,
                recent_releases: *recent_releases,
                recent_include_prereleases: *recent_include_prereleases,
                releases,
                semver: semver.as_deref(),
                semver_include_prereleases: *semver_include_prereleases,
                all_releases: *all_releases,
                removal_grace: removal_grace.as_deref(),
            })?;
            plan_cache_mutation(
                printer,
                request,
                HubTopologyMethod::PlanSetRetentionSubscription,
                &hub_types::PlanRetentionSubscriptionRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone(),
                    desired: Some(desired),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubCacheRetentionSetCmd::Apply(apply) => {
            apply_cache_mutation::<hub_types::RetentionSubscriptionResponse>(
                printer,
                apply,
                HubTopologyMethod::SetRetentionSubscription,
            )
            .await
        }
    }
}

async fn retention_remove(printer: &Printer, command: &HubCacheRetentionRemoveCmd) -> Result<()> {
    match command {
        HubCacheRetentionRemoveCmd::Plan(crate::cli::HubCacheRetentionRemovePlanArgs {
            request,
            cache,
            registry,
            if_version,
        }) => {
            plan_cache_mutation(
                printer,
                request,
                HubTopologyMethod::PlanDeleteRetentionSubscription,
                &hub_types::PlanDeleteRetentionSubscriptionRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone(),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubCacheRetentionRemoveCmd::Apply(apply) => {
            apply_cache_mutation::<hub_types::DeleteTopologyResourceResponse>(
                printer,
                apply,
                HubTopologyMethod::DeleteRetentionSubscription,
            )
            .await
        }
    }
}

async fn retention_refresh(printer: &Printer, command: &HubCacheRetentionRefreshCmd) -> Result<()> {
    match command {
        HubCacheRetentionRefreshCmd::Plan(crate::cli::HubCacheRetentionRefreshPlanArgs {
            request,
            cache,
            registry,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "retention refresh requires a non-empty --if-version"
            );
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanRefreshRetentionSubscription,
                &hub_types::PlanRefreshRetentionSubscriptionRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubCacheRetentionRefreshCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(
                printer,
                &client,
                HubTopologyMethod::RefreshRetentionSubscription,
                apply,
            )
            .await
        }
    }
}

async fn retention_refresh_all(
    printer: &Printer,
    command: &HubCacheRetentionRefreshAllCmd,
) -> Result<()> {
    match command {
        HubCacheRetentionRefreshAllCmd::Plan(crate::cli::HubCacheRetentionRefreshAllPlanArgs {
            request,
            cache,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "retention refresh-all requires a non-empty --if-version"
            );
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanRefreshAllRetention,
                &hub_types::PlanRefreshAllRetentionRequest {
                    cache_id: cache.clone(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubCacheRetentionRefreshAllCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(
                printer,
                &client,
                HubTopologyMethod::RefreshAllRetention,
                apply,
            )
            .await
        }
    }
}

async fn retention_explain(
    printer: &Printer,
    access: &HubAccessArgs,
    cache: &str,
    store_hash: &str,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ExplainRetentionResponse>(
        printer,
        &client,
        HubTopologyMethod::ExplainRetention,
        &hub_types::ExplainRetentionRequest {
            cache_id: cache.to_owned(),
            store_hash: store_hash.to_owned(),
        },
    )
    .await
}

async fn retention_roots(
    printer: &Printer,
    access: &HubAccessArgs,
    cache: &str,
    registry: Option<&str>,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListRootReasonsResponse>(
        printer,
        &client,
        HubTopologyMethod::ListRootReasons,
        &hub_types::ListRootReasonsRequest {
            cache_id: cache.to_owned(),
            registry_id: registry.unwrap_or_default().to_owned(),
            store_hash: String::new(),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}
