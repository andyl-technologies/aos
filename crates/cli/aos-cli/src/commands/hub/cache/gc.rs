//! Handles hub cache gc commands and their domain-specific request validation.

use crate::cli::{
    HubCacheGcCmd, HubCacheGcFirstSweepCmd, HubCacheGcJobAbandonCmd, HubCacheGcJobRetryCmd,
    HubCacheGcJobsCmd, HubCacheGcPlanCmd, HubCacheGcPolicyCmd, HubCacheGcPolicySetCmd,
    HubCacheGcRunsCmd,
};
use crate::commands::hub::cache::mutation::{apply_cache_mutation, plan_cache_mutation};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_duration_seconds;
use crate::commands::hub::mutation::{
    confirm_destructive, topology_operation_apply, topology_plan, topology_read,
};
use crate::commands::hub::operation::{print_or_wait_operation, watch_hub_operation};
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

async fn cache_gc_policy(printer: &Printer, command: &HubCacheGcPolicyCmd) -> Result<()> {
    match command {
        HubCacheGcPolicyCmd::Show { access, cache } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::GetCacheGcPolicyResponse>(
                printer,
                &client,
                HubTopologyMethod::GetCacheGcPolicy,
                &hub_types::GetCacheGcPolicyRequest {
                    cache_id: cache.clone(),
                },
            )
            .await
        }
        HubCacheGcPolicyCmd::Set { command } => match command.as_ref() {
            HubCacheGcPolicySetCmd::Plan(crate::cli::HubCacheGcPolicySetPlanArgs {
                request,
                cache,
                unreferenced_grace,
                soft_max_bytes,
                clear_soft_max_bytes,
                soft_max_objects,
                clear_soft_max_objects,
                schedule,
                deletion_concurrency,
                retry_initial,
                retry_max,
                retry_max_attempts,
                tombstone_retention,
                if_version,
            }) => {
                let mut update_mask = vec![
                    "unreferenced_grace_seconds".into(),
                    "schedule".into(),
                    "deletion_concurrency".into(),
                    "retry_initial_seconds".into(),
                    "retry_max_seconds".into(),
                    "retry_max_attempts".into(),
                    "tombstone_retention_seconds".into(),
                ];
                if soft_max_bytes.is_some() || *clear_soft_max_bytes {
                    update_mask.push("soft_max_bytes".into());
                }
                if soft_max_objects.is_some() || *clear_soft_max_objects {
                    update_mask.push("soft_max_objects".into());
                }
                let desired = hub_types::CacheGcPolicy {
                    unreferenced_grace_seconds: parse_duration_seconds(
                        unreferenced_grace,
                        "--unreferenced-grace",
                    )?,
                    soft_max_bytes: if *clear_soft_max_bytes {
                        None
                    } else {
                        *soft_max_bytes
                    },
                    soft_max_objects: if *clear_soft_max_objects {
                        None
                    } else {
                        *soft_max_objects
                    },
                    schedule: schedule.clone(),
                    deletion_concurrency: *deletion_concurrency,
                    retry_initial_seconds: parse_duration_seconds(
                        retry_initial,
                        "--retry-initial",
                    )?,
                    retry_max_seconds: parse_duration_seconds(retry_max, "--retry-max")?,
                    retry_max_attempts: *retry_max_attempts,
                    tombstone_retention_seconds: parse_duration_seconds(
                        tombstone_retention,
                        "--tombstone-retention",
                    )?,
                    policy_version: 0,
                    resource_version: String::new(),
                };
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanSetCacheGcPolicy,
                    &hub_types::PlanSetCacheGcPolicyRequest {
                        cache_id: cache.clone(),
                        desired: Some(desired),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                        update_mask,
                    },
                )
                .await
            }
            HubCacheGcPolicySetCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::GetCacheGcPolicyResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::SetCacheGcPolicy,
                )
                .await
            }
        },
    }
}

async fn cache_gc_first_sweep(printer: &Printer, command: &HubCacheGcFirstSweepCmd) -> Result<()> {
    match command {
        HubCacheGcFirstSweepCmd::Plan(crate::cli::HubCacheGcFirstSweepPlanArgs {
            request,
            cache,
            gc_plan_id,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let current: hub_types::GetCacheGcPolicyResponse = client
                .call_topology(
                    HubTopologyMethod::GetCacheGcPolicy,
                    &hub_types::GetCacheGcPolicyRequest {
                        cache_id: cache.clone(),
                    },
                )
                .await?;
            let expected_resource_version = current
                .generation
                .context("the Hub returned cache GC policy without a generation")?
                .resource_version;
            topology_read::<_, hub_types::TopologyPlanResponse>(
                printer,
                &client,
                HubTopologyMethod::PlanAcknowledgeCacheGcFirstSweep,
                &hub_types::PlanAcknowledgeCacheGcFirstSweepRequest {
                    cache_id: cache.clone(),
                    gc_plan_id: gc_plan_id.clone(),
                    expected_resource_version,
                    idempotency_key: request.idempotency_key.clone(),
                },
            )
            .await
        }
        HubCacheGcFirstSweepCmd::Apply(apply) => {
            apply_cache_mutation::<hub_types::CacheGcGenerationResponse>(
                printer,
                apply,
                HubTopologyMethod::AcknowledgeCacheGcFirstSweep,
            )
            .await
        }
    }
}

async fn cache_gc_runs(printer: &Printer, command: &HubCacheGcRunsCmd) -> Result<()> {
    match command {
        HubCacheGcRunsCmd::List {
            access,
            cache,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListCacheGcRunsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListCacheGcRuns,
                &hub_types::ListCacheGcRunsRequest {
                    cache_id: cache.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCacheGcRunsCmd::Show {
            access,
            cache,
            operation_id,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::CacheGcRunResponse>(
                printer,
                &client,
                HubTopologyMethod::GetCacheGcRun,
                &hub_types::GetCacheOperationRequest {
                    cache_id: cache.clone(),
                    operation_id: operation_id.clone(),
                },
            )
            .await
        }
        HubCacheGcRunsCmd::Watch {
            access,
            cache: _,
            operation_id,
            timeout,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            watch_hub_operation(printer, &client, operation_id, timeout.as_deref()).await
        }
    }
}

async fn cache_gc_jobs(printer: &Printer, command: &HubCacheGcJobsCmd) -> Result<()> {
    match command {
        HubCacheGcJobsCmd::List {
            access,
            cache,
            operation_id,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListCacheGcDeletionJobsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListCacheGcDeletionJobs,
                &hub_types::ListCacheGcDeletionJobsRequest {
                    cache_id: cache.clone(),
                    operation_id: operation_id.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCacheGcJobsCmd::Show {
            access,
            cache,
            job_id,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::CacheGcDeletionJobResponse>(
                printer,
                &client,
                HubTopologyMethod::GetCacheGcDeletionJob,
                &hub_types::GetCacheGcDeletionJobRequest {
                    cache_id: cache.clone(),
                    job_id: job_id.clone(),
                },
            )
            .await
        }
        HubCacheGcJobsCmd::Retry { command } => match command {
            HubCacheGcJobRetryCmd::Plan(crate::cli::HubCacheGcJobRetryPlanArgs {
                request,
                cache,
                job_id,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "cache GC deletion retry requires a non-empty --if-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRetryCacheGcDeletionJob,
                    &hub_types::PlanRetryCacheGcDeletionJobRequest {
                        cache_id: cache.clone(),
                        job_id: job_id.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubCacheGcJobRetryCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(
                    printer,
                    &client,
                    HubTopologyMethod::RetryCacheGcDeletionJob,
                    apply,
                )
                .await
            }
        },
        HubCacheGcJobsCmd::Abandon { command } => match command {
            HubCacheGcJobAbandonCmd::Plan(crate::cli::HubCacheGcJobAbandonPlanArgs {
                request,
                cache,
                job_id,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanAbandonCacheGcDeletionJob,
                    &hub_types::PlanAbandonCacheGcDeletionJobRequest {
                        cache_id: cache.clone(),
                        job_id: job_id.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubCacheGcJobAbandonCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::CacheGcDeletionJobResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::AbandonCacheGcDeletionJob,
                )
                .await
            }
        },
    }
}

/// Handles the hub cache gc command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn cache_gc(printer: &Printer, command: &HubCacheGcCmd) -> Result<()> {
    match command {
        HubCacheGcCmd::Policy { command } => cache_gc_policy(printer, command).await,
        HubCacheGcCmd::Plan {
            access,
            cache,
            idempotency_key,
            command,
        } => match command {
            Some(HubCacheGcPlanCmd::Show {
                access,
                cache,
                plan_id,
            }) => {
                let client = hub_client(&access.hub, access.token.as_deref()).await?;
                topology_read::<_, hub_types::CacheGcPlanResponse>(
                    printer,
                    &client,
                    HubTopologyMethod::GetCacheGcPlan,
                    &hub_types::GetCacheGcPlanRequest {
                        cache_id: cache.clone(),
                        plan_id: plan_id.clone(),
                    },
                )
                .await
            }
            None => {
                let cache = cache.as_deref().context("cache gc plan requires <cache>")?;
                let idempotency_key = idempotency_key
                    .as_deref()
                    .context("cache gc plan requires --idempotency-key")?;
                let client = hub_client(&access.hub, access.token.as_deref()).await?;
                let current: hub_types::GetCacheGcPolicyResponse = client
                    .call_topology(
                        HubTopologyMethod::GetCacheGcPolicy,
                        &hub_types::GetCacheGcPolicyRequest {
                            cache_id: cache.to_string(),
                        },
                    )
                    .await?;
                let expected_resource_version = current
                    .generation
                    .context("the Hub returned cache GC policy without a generation")?
                    .resource_version;
                topology_read::<_, hub_types::TopologyPlanResponse>(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRunCacheGc,
                    &hub_types::PlanRunCacheGcRequest {
                        cache_id: cache.to_string(),
                        expected_resource_version,
                        idempotency_key: idempotency_key.to_string(),
                    },
                )
                .await
            }
        },
        HubCacheGcCmd::FirstSweep { command } => cache_gc_first_sweep(printer, command).await,
        HubCacheGcCmd::Apply(apply) => {
            if !confirm_destructive(apply.apply.yes, "logical cache GC")? {
                printer.info("logical cache GC cancelled");
                return Ok(());
            }
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            let response: hub_types::OperationResponse = client
                .call_topology(
                    HubTopologyMethod::RunCacheGc,
                    &hub_types::ApplyCachePlanRequest {
                        plan_id: apply.apply.plan_id.clone(),
                        confirmation_hash: apply.apply.confirm_hash.clone(),
                        idempotency_key: apply.apply.idempotency_key.clone(),
                    },
                )
                .await?;
            print_or_wait_operation(printer, &client, &response, &apply.operation).await
        }
        HubCacheGcCmd::Runs { command } => cache_gc_runs(printer, command).await,
        HubCacheGcCmd::Jobs { command } => cache_gc_jobs(printer, command).await,
    }
}
