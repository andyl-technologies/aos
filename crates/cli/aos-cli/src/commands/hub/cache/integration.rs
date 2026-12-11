//! Handles hub cache integration commands and their domain-specific request validation.

use crate::cli::{
    HubCacheIntegrationCmd, HubRegistryCacheStackAddCmd, HubRegistryCacheStackCmd,
    HubRegistryCacheStackMoveCmd, HubRegistryCacheStackRemoveCmd, HubReviewedApplyArgs,
    HubReviewedPlanArgs,
};
use crate::commands::hub::cache::retention::{RetentionSpecInput, retention_spec};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_topology_plan, topology_apply, topology_plan, topology_read, topology_stable_id,
};
use crate::commands::hub::output::print_topology_message;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

fn external_consumer_cache(url: &str) -> Result<hub_types::ExternalConsumerCache> {
    let parsed = reqwest::Url::parse(url).context("parsing external cache URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("external cache URLs use http or https");
    }
    if parsed.username() != ""
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        anyhow::bail!("external cache URLs cannot contain credentials, query, or fragment");
    }
    Ok(hub_types::ExternalConsumerCache {
        url: parsed.to_string(),
    })
}

/// Handles the hub registry cache stack command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn registry_cache_stack(
    printer: &Printer,
    command: &HubRegistryCacheStackCmd,
) -> Result<()> {
    match command {
        HubRegistryCacheStackCmd::Show { access, registry } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ConsumerCacheStackResponse>(
                printer,
                &client,
                HubTopologyMethod::GetConsumerCacheStack,
                &hub_types::GetConsumerCacheStackRequest {
                    registry_id: registry.clone(),
                },
            )
            .await
        }
        HubRegistryCacheStackCmd::Validate { access, registry } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ConsumerCacheStackValidationResponse>(
                printer,
                &client,
                HubTopologyMethod::ValidateConsumerCacheStack,
                &hub_types::GetConsumerCacheStackRequest {
                    registry_id: registry.clone(),
                },
            )
            .await
        }
        HubRegistryCacheStackCmd::Add { command } => match command {
            HubRegistryCacheStackAddCmd::Plan(crate::cli::HubRegistryCacheStackAddPlanArgs {
                request,
                registry,
                cache,
                url,
                before,
                mirror_with,
                if_version,
            }) => {
                let source = match (cache, url) {
                    (Some(cache), None) => {
                        hub_types::consumer_cache_stack_entry::Source::BinaryCacheId(cache.clone())
                    }
                    (None, Some(url)) => hub_types::consumer_cache_stack_entry::Source::External(
                        external_consumer_cache(url)?,
                    ),
                    _ => anyhow::bail!("exactly one of --cache or --url is required"),
                };
                let entry_id = topology_stable_id(None, "cache-stack-entry");
                plan_registry_cache_stack_mutation(
                    printer,
                    request,
                    registry,
                    hub_types::ConsumerCacheChange {
                        operation: "add".into(),
                        entry_id: String::new(),
                        desired: Some(hub_types::ConsumerCacheStackEntry {
                            entry_id,
                            source: Some(source),
                            priority: 0,
                            mirror_group_id: String::new(),
                        }),
                        before_entry_id: before.clone().unwrap_or_default(),
                        mirror_with_entry_id: mirror_with.clone().unwrap_or_default(),
                    },
                    if_version.as_deref(),
                )
                .await
            }
            HubRegistryCacheStackAddCmd::Apply(apply) => {
                apply_registry_cache_stack_mutation(printer, apply).await
            }
        },
        HubRegistryCacheStackCmd::Move { command } => match command {
            HubRegistryCacheStackMoveCmd::Plan(crate::cli::HubRegistryCacheStackMovePlanArgs {
                request,
                registry,
                entry,
                before,
                if_version,
            }) => {
                plan_registry_cache_stack_mutation(
                    printer,
                    request,
                    registry,
                    hub_types::ConsumerCacheChange {
                        operation: "move".into(),
                        entry_id: entry.clone(),
                        desired: None,
                        before_entry_id: before.clone(),
                        mirror_with_entry_id: String::new(),
                    },
                    if_version.as_deref(),
                )
                .await
            }
            HubRegistryCacheStackMoveCmd::Apply(apply) => {
                apply_registry_cache_stack_mutation(printer, apply).await
            }
        },
        HubRegistryCacheStackCmd::Remove { command } => match command {
            HubRegistryCacheStackRemoveCmd::Plan(
                crate::cli::HubRegistryCacheStackRemovePlanArgs {
                    request,
                    registry,
                    entry,
                    if_version,
                },
            ) => {
                plan_registry_cache_stack_mutation(
                    printer,
                    request,
                    registry,
                    hub_types::ConsumerCacheChange {
                        operation: "remove".into(),
                        entry_id: entry.clone(),
                        desired: None,
                        before_entry_id: String::new(),
                        mirror_with_entry_id: String::new(),
                    },
                    if_version.as_deref(),
                )
                .await
            }
            HubRegistryCacheStackRemoveCmd::Apply(apply) => {
                apply_registry_cache_stack_mutation(printer, apply).await
            }
        },
    }
}

async fn plan_registry_cache_stack_mutation(
    printer: &Printer,
    request: &HubReviewedPlanArgs,
    registry: &str,
    change: hub_types::ConsumerCacheChange,
    if_version: Option<&str>,
) -> Result<()> {
    let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
    topology_plan(
        printer,
        &client,
        HubTopologyMethod::PlanCreateConsumerCacheChangeset,
        &hub_types::PlanCreateConsumerCacheChangesetRequest {
            registry_id: registry.into(),
            change: Some(change),
            expected_resource_version: if_version.unwrap_or_default().into(),
            idempotency_key: request.idempotency_key.clone(),
        },
        &request.idempotency_key,
    )
    .await
}

async fn apply_registry_cache_stack_mutation(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply::<_, hub_types::ConsumerCacheChangesetResponse, _>(
        printer,
        &client,
        HubTopologyMethod::CreateConsumerCacheChangeset,
        apply,
        apply_topology_plan,
    )
    .await
}

/// Handles the hub cache integration command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn cache_integration(
    printer: &Printer,
    command: &HubCacheIntegrationCmd,
) -> Result<()> {
    match command {
        HubCacheIntegrationCmd::List {
            access,
            cache,
            registry,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            match registry {
                Some(registry) => {
                    let response: hub_types::CacheIntegrationResponse = client
                        .call_topology(
                            HubTopologyMethod::GetCacheRegistryIntegration,
                            &hub_types::GetCacheRegistryIntegrationRequest {
                                cache_id: cache.clone(),
                                registry_id: registry.clone(),
                            },
                        )
                        .await?;
                    print_topology_message(
                        printer,
                        &hub_types::ListCacheIntegrationsResponse {
                            integrations: response.integration.into_iter().collect(),
                            next_page_token: String::new(),
                        },
                    )
                }
                None => {
                    topology_read::<_, hub_types::ListCacheIntegrationsResponse>(
                        printer,
                        &client,
                        HubTopologyMethod::ListCacheRegistryIntegrations,
                        &hub_types::ListCacheRegistryIntegrationsRequest {
                            cache_id: cache.clone(),
                            page_size: pagination.page_size.unwrap_or_default(),
                            page_token: pagination.page_token.clone().unwrap_or_default(),
                        },
                    )
                    .await
                }
            }
        }
        HubCacheIntegrationCmd::Show {
            access,
            cache,
            registry,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::CacheIntegrationResponse>(
                printer,
                &client,
                HubTopologyMethod::GetCacheRegistryIntegration,
                &hub_types::GetCacheRegistryIntegrationRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone(),
                },
            )
            .await
        }
    }
}

/// Options for previewing a cache-registry integration without applying a plan.
pub(in crate::commands::hub) struct CacheIntegrationPreview<'a> {
    pub(in crate::commands::hub) access: &'a crate::cli::HubAccessArgs,
    pub(in crate::commands::hub) cache: &'a str,
    pub(in crate::commands::hub) registry: &'a str,
    pub(in crate::commands::hub) use_for_clients: bool,
    pub(in crate::commands::hub) retain_current_catalog: bool,
    pub(in crate::commands::hub) retain_channels: &'a [String],
    pub(in crate::commands::hub) retain_recent_releases: Option<u32>,
    pub(in crate::commands::hub) recent_include_prereleases: bool,
    pub(in crate::commands::hub) retain_releases: &'a [String],
    pub(in crate::commands::hub) retain_semver: Option<&'a str>,
    pub(in crate::commands::hub) semver_include_prereleases: bool,
    pub(in crate::commands::hub) retain_all_releases: bool,
    pub(in crate::commands::hub) populate: Option<&'a str>,
    pub(in crate::commands::hub) population_trigger: Option<&'a str>,
}

/// Previews cache integration settings without applying the resulting plan.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn preview_cache_integration(
    printer: &Printer,
    preview: CacheIntegrationPreview<'_>,
) -> Result<()> {
    let has_retention = preview.retain_current_catalog
        || !preview.retain_channels.is_empty()
        || preview.retain_recent_releases.is_some()
        || !preview.retain_releases.is_empty()
        || preview.retain_semver.is_some()
        || preview.retain_all_releases;
    if !preview.use_for_clients && !has_retention && preview.populate.is_none() {
        anyhow::bail!("integrate requires publication, retention, or population preview options");
    }
    if preview.population_trigger.is_some() && preview.populate.is_none() {
        anyhow::bail!("--population-trigger requires --populate");
    }
    let publication = preview.use_for_clients.then(|| {
        let entry_id = topology_stable_id(None, "cache-stack-entry");
        hub_types::ConsumerCacheChange {
            operation: "add".into(),
            entry_id: String::new(),
            desired: Some(hub_types::ConsumerCacheStackEntry {
                entry_id,
                source: Some(
                    hub_types::consumer_cache_stack_entry::Source::BinaryCacheId(
                        preview.cache.into(),
                    ),
                ),
                priority: 0,
                mirror_group_id: String::new(),
            }),
            before_entry_id: String::new(),
            mirror_with_entry_id: String::new(),
        }
    });
    let retention = has_retention
        .then(|| {
            retention_spec(RetentionSpecInput {
                current_catalog: preview.retain_current_catalog,
                channels: preview.retain_channels,
                all_channel_targets: false,
                recent_releases: preview.retain_recent_releases,
                recent_include_prereleases: preview.recent_include_prereleases,
                releases: preview.retain_releases,
                semver: preview.retain_semver,
                semver_include_prereleases: preview.semver_include_prereleases,
                all_releases: preview.retain_all_releases,
                removal_grace: None,
            })
        })
        .transpose()?;
    let population = preview
        .populate
        .map(|mode| hub_types::PopulationTargetSpec {
            trigger: preview.population_trigger.unwrap_or("release").into(),
            required: mode == "required",
            placement_policy_revision_id: String::new(),
            validation_gate: "integrity".into(),
        });
    let client = hub_client(&preview.access.hub, preview.access.token.as_deref()).await?;
    topology_read::<_, hub_types::PreviewCacheIntegrationResponse>(
        printer,
        &client,
        HubTopologyMethod::PreviewCacheIntegration,
        &hub_types::PreviewCacheIntegrationRequest {
            cache_id: preview.cache.into(),
            registry_id: preview.registry.into(),
            publication,
            retention,
            population,
        },
    )
    .await
}
