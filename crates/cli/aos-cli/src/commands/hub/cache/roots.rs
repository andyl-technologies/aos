//! Handles hub cache roots commands and their domain-specific request validation.

use crate::cli::{
    HubCacheLeaseCmd, HubCacheLeaseRenewCmd, HubCacheLeaseRevokeCmd, HubCacheRootCmd,
    HubCacheRootCreateCmd, HubCacheRootDeleteCmd,
};
use crate::commands::hub::cache::mutation::{apply_cache_mutation, plan_cache_mutation};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_timestamp;
use crate::commands::hub::mutation::topology_read;
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub cache root command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn cache_root(printer: &Printer, command: &HubCacheRootCmd) -> Result<()> {
    match command {
        HubCacheRootCmd::List {
            access,
            cache,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListRetentionRootsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListRetentionRoots,
                &hub_types::ListRetentionRootsRequest {
                    cache_id: cache.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCacheRootCmd::Show {
            access,
            cache,
            root_id,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::RetentionRootResponse>(
                printer,
                &client,
                HubTopologyMethod::GetRetentionRoot,
                &hub_types::GetRetentionRootRequest {
                    cache_id: cache.clone(),
                    root_id: root_id.clone(),
                },
            )
            .await
        }
        HubCacheRootCmd::Create { command } => match command {
            HubCacheRootCreateCmd::Plan(crate::cli::HubCacheRootCreatePlanArgs {
                request,
                cache,
                store_hash,
                reason,
                lease_until,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanCreateManualRetentionRoot,
                    &hub_types::PlanManualRetentionRootRequest {
                        cache_id: cache.clone(),
                        store_hash: store_hash.clone(),
                        reason: reason.clone(),
                        lease_until: lease_until
                            .as_deref()
                            .map(|value| parse_timestamp(value, "--lease-until"))
                            .transpose()?,
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                )
                .await
            }
            HubCacheRootCreateCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::RetentionRootResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::CreateManualRetentionRoot,
                )
                .await
            }
        },
        HubCacheRootCmd::Delete { command } => match command {
            HubCacheRootDeleteCmd::Plan(crate::cli::HubCacheRootDeletePlanArgs {
                request,
                cache,
                root_id,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanDeleteManualRetentionRoot,
                    &hub_types::PlanDeleteManualRetentionRootRequest {
                        cache_id: cache.clone(),
                        root_id: root_id.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubCacheRootDeleteCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::DeleteTopologyResourceResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::DeleteManualRetentionRoot,
                )
                .await
            }
        },
    }
}

/// Handles the hub cache lease command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn cache_lease(printer: &Printer, command: &HubCacheLeaseCmd) -> Result<()> {
    match command {
        HubCacheLeaseCmd::Renew { command } => match command {
            HubCacheLeaseRenewCmd::Plan(crate::cli::HubCacheLeaseRenewPlanArgs {
                request,
                cache,
                root_id,
                expires,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanRenewRetentionLease,
                    &hub_types::PlanRetentionLeaseRequest {
                        cache_id: cache.clone(),
                        root_id: root_id.clone(),
                        lease_id: String::new(),
                        expires_at: Some(parse_timestamp(expires, "--expires")?),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubCacheLeaseRenewCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::RetentionLeaseResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::RenewRetentionLease,
                )
                .await
            }
        },
        HubCacheLeaseCmd::Revoke { command } => match command {
            HubCacheLeaseRevokeCmd::Plan(crate::cli::HubCacheLeaseRevokePlanArgs {
                request,
                cache,
                lease_id,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanRevokeRetentionLease,
                    &hub_types::PlanRevokeRetentionLeaseRequest {
                        cache_id: cache.clone(),
                        lease_id: lease_id.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubCacheLeaseRevokeCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::RetentionLeaseResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::RevokeRetentionLease,
                )
                .await
            }
        },
    }
}
