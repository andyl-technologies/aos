//! Handles hub cache retention commands and their domain-specific request validation.

use crate::cli::{
    HubCacheRetentionCmd, HubCacheRetentionRefreshAllCmd, HubCacheRetentionRefreshCmd,
    HubCacheRetentionRemoveCmd, HubCacheRetentionSetCmd,
};
use crate::commands::hub::cache::mutation::{apply_cache_mutation, plan_cache_mutation};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::{parse_duration_seconds, sorted_unique};
use crate::commands::hub::mutation::{topology_operation_apply, topology_plan, topology_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Builds a retention policy from the selected CLI roots and history limits.
///
/// # Errors
///
/// Returns an error if no selector is supplied or the removal-grace duration is invalid.
#[allow(clippy::too_many_arguments)]
pub(super) fn retention_spec(
    current_catalog: bool,
    channels: &[String],
    all_channel_targets: bool,
    recent_releases: Option<u32>,
    recent_include_prereleases: bool,
    releases: &[String],
    semver: Option<&str>,
    semver_include_prereleases: bool,
    all_releases: bool,
    removal_grace: Option<&str>,
) -> Result<hub_types::RetentionSubscriptionSpec> {
    if !current_catalog
        && channels.is_empty()
        && !all_channel_targets
        && recent_releases.is_none()
        && releases.is_empty()
        && semver.is_none()
        && !all_releases
    {
        anyhow::bail!("retention set requires at least one retention selector");
    }
    let channel_targets = if all_channel_targets || !channels.is_empty() {
        Some(hub_types::ChannelTargetSelector {
            all: all_channel_targets,
            names: sorted_unique(channels.to_vec()),
        })
    } else {
        None
    };
    Ok(hub_types::RetentionSubscriptionSpec {
        selector: Some(hub_types::RetentionSelector {
            current_catalog,
            channel_targets,
            recent_releases: recent_releases.map(|count| hub_types::RecentReleaseSelector {
                count,
                include_prereleases: recent_include_prereleases,
            }),
            release_tags: sorted_unique(releases.to_vec()),
            semver: semver.map(|requirement| hub_types::SemverRetentionSelector {
                requirement: requirement.into(),
                include_prereleases: semver_include_prereleases,
            }),
            all_releases,
        }),
        removal_grace_seconds: removal_grace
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
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListRetentionSubscriptionsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListRetentionSubscriptions,
                &hub_types::ListRetentionSubscriptionsRequest {
                    cache_id: cache.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCacheRetentionCmd::Set { command } => match command {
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
                let desired = retention_spec(
                    *current_catalog,
                    channels,
                    *all_channel_targets,
                    *recent_releases,
                    *recent_include_prereleases,
                    releases,
                    semver.as_deref(),
                    *semver_include_prereleases,
                    *all_releases,
                    removal_grace.as_deref(),
                )?;
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanSetRetentionSubscription,
                    &hub_types::PlanRetentionSubscriptionRequest {
                        cache_id: cache.clone(),
                        registry_id: registry.clone(),
                        desired: Some(desired),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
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
        },
        HubCacheRetentionCmd::Remove { command } => match command {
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
                        idempotency_key: request.idempotency_key.clone(),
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
        },
        HubCacheRetentionCmd::Refresh { command } => match command {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRefreshRetentionSubscription,
                    &hub_types::PlanRefreshRetentionSubscriptionRequest {
                        cache_id: cache.clone(),
                        registry_id: registry.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubCacheRetentionRefreshCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(
                    printer,
                    &client,
                    HubTopologyMethod::RefreshRetentionSubscription,
                    apply,
                )
                .await
            }
        },
        HubCacheRetentionCmd::RefreshAll { command } => match command {
            HubCacheRetentionRefreshAllCmd::Plan(crate::cli::HubCacheRetentionRefreshAllPlanArgs {
                request,
                cache,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "retention refresh-all requires a non-empty --if-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRefreshAllRetention,
                    &hub_types::PlanRefreshAllRetentionRequest {
                        cache_id: cache.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubCacheRetentionRefreshAllCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(
                    printer,
                    &client,
                    HubTopologyMethod::RefreshAllRetention,
                    apply,
                )
                .await
            }
        },
        HubCacheRetentionCmd::Explain {
            access,
            cache,
            store_hash,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ExplainRetentionResponse>(
                printer,
                &client,
                HubTopologyMethod::ExplainRetention,
                &hub_types::ExplainRetentionRequest {
                    cache_id: cache.clone(),
                    store_hash: store_hash.clone(),
                },
            )
            .await
        }
        HubCacheRetentionCmd::Roots {
            access,
            cache,
            registry,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListRootReasonsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListRootReasons,
                &hub_types::ListRootReasonsRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone().unwrap_or_default(),
                    store_hash: String::new(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
    }
}
