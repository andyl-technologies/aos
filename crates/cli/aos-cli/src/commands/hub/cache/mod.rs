//! Handles hub cache commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubCacheCmd, HubCacheCreateCmd, HubCacheCreatePlanArgs, HubCacheDeleteCmd,
    HubCacheDeletePlanArgs, HubCacheObjectsCmd, HubCacheUpdateCmd, HubCacheUpdatePlanArgs,
    HubPaginationArgs,
};
use crate::commands::hub::cache::gc::cache_gc;
use crate::commands::hub::cache::integration::{
    CacheIntegrationPreview, cache_integration, preview_cache_integration,
};
use crate::commands::hub::cache::population::{cache_coverage, cache_population};
use crate::commands::hub::cache::retention::cache_retention;
use crate::commands::hub::cache::roots::{cache_lease, cache_root};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_delete_topology_resource, plan_delete_topology_resource, topology_apply, topology_plan,
    topology_read,
};
use crate::commands::hub::organization::organization_scope_key;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub cache command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn cache(
    printer: &Printer,
    command: &HubCacheCmd,
) -> Result<()> {
    match command {
        HubCacheCmd::List {
            access,
            org,
            pagination,
        } => cache_list(printer, access, org.as_deref(), pagination).await,
        HubCacheCmd::Show { access, cache } => cache_show(printer, access, cache).await,
        HubCacheCmd::Create { command } => cache_create(printer, command).await,
        HubCacheCmd::Update { command } => cache_update(printer, command).await,
        HubCacheCmd::Delete { command } => cache_delete(printer, command).await,
        HubCacheCmd::Retention { command } => cache_retention(printer, command).await,
        HubCacheCmd::Root { command } => cache_root(printer, command).await,
        HubCacheCmd::Objects { command } => cache_objects(printer, command).await,
        HubCacheCmd::Lease { command } => cache_lease(printer, command).await,
        HubCacheCmd::Population { command } => cache_population(printer, command).await,
        HubCacheCmd::Coverage { command } => cache_coverage(printer, command).await,
        HubCacheCmd::Gc { command } => cache_gc(printer, command).await,
        HubCacheCmd::Integration { command } => cache_integration(printer, command).await,
        HubCacheCmd::Integrate {
            access,
            cache,
            registry,
            use_for_clients,
            retain_current_catalog,
            retain_channels,
            retain_recent_releases,
            recent_include_prereleases,
            retain_releases,
            retain_semver,
            semver_include_prereleases,
            retain_all_releases,
            populate,
            population_trigger,
        } => {
            preview_cache_integration(
                printer,
                CacheIntegrationPreview {
                    access,
                    cache,
                    registry,
                    use_for_clients: *use_for_clients,
                    retain_current_catalog: *retain_current_catalog,
                    retain_channels,
                    retain_recent_releases: *retain_recent_releases,
                    recent_include_prereleases: *recent_include_prereleases,
                    retain_releases,
                    retain_semver: retain_semver.as_deref(),
                    semver_include_prereleases: *semver_include_prereleases,
                    retain_all_releases: *retain_all_releases,
                    populate: populate.as_deref(),
                    population_trigger: population_trigger.as_deref(),
                },
            )
            .await
        }
    }
}

async fn cache_list(
    printer: &Printer,
    access: &HubAccessArgs,
    org: Option<&str>,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListBinaryCachesResponse>(
        printer,
        &client,
        HubTopologyMethod::ListBinaryCaches,
        &hub_types::ListBinaryCachesRequest {
            owner_scope_key: organization_scope_key(&client, org).await?,
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn cache_show(printer: &Printer, access: &HubAccessArgs, cache: &str) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::BinaryCacheResponse>(
        printer,
        &client,
        HubTopologyMethod::GetBinaryCache,
        &hub_types::GetBinaryCacheRequest {
            cache_id: cache.to_owned(),
        },
    )
    .await
}

async fn cache_create(printer: &Printer, command: &HubCacheCreateCmd) -> Result<()> {
    match command {
        HubCacheCreateCmd::Plan(HubCacheCreatePlanArgs {
            request,
            cache,
            name,
            visibility,
            nix_priority,
            compression,
            mass_query,
            if_version,
        }) => {
            let owner = qualified_cache_owner(cache)?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let owner_scope_key = organization_scope_key(&client, Some(owner)).await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateBinaryCache,
                &hub_types::PlanBinaryCacheMutationRequest {
                    stable_id: cache.clone(),
                    desired: Some(hub_types::BinaryCacheSpec {
                        slug: cache.clone(),
                        name: name.clone(),
                        owner_scope_key,
                        visibility: visibility.clone(),
                        nix_priority: *nix_priority,
                        compression: compression.clone(),
                        want_mass_query: mass_query == "enabled",
                    }),
                    update_mask: vec![
                        "slug".into(),
                        "name".into(),
                        "owner_scope_key".into(),
                        "visibility".into(),
                        "nix_priority".into(),
                        "compression".into(),
                        "want_mass_query".into(),
                    ],
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubCacheCreateCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::BinaryCacheResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CreateBinaryCache,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyBinaryCacheMutationRequest {
                        plan_id: plan_id.into(),
                        idempotency_key: idempotency_key.into(),
                        confirmation_hash: confirmation_hash.into(),
                    }
                },
            )
            .await
        }
    }
}

async fn cache_update(printer: &Printer, command: &HubCacheUpdateCmd) -> Result<()> {
    match command {
        HubCacheUpdateCmd::Plan(HubCacheUpdatePlanArgs {
            request,
            cache,
            name,
            visibility,
            nix_priority,
            compression,
            mass_query,
            if_version,
        }) => {
            if name.is_none()
                && visibility.is_none()
                && nix_priority.is_none()
                && compression.is_none()
                && mass_query.is_none()
            {
                anyhow::bail!(
                    "cache update requires --name, --visibility, --nix-priority, --compression, or --mass-query"
                );
            }
            let mut update_mask = Vec::new();
            if name.is_some() {
                update_mask.push("name".into());
            }
            if visibility.is_some() {
                update_mask.push("visibility".into());
            }
            if nix_priority.is_some() {
                update_mask.push("nix_priority".into());
            }
            if compression.is_some() {
                update_mask.push("compression".into());
            }
            if mass_query.is_some() {
                update_mask.push("want_mass_query".into());
            }
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanUpdateBinaryCache,
                &hub_types::PlanBinaryCacheMutationRequest {
                    stable_id: cache.clone(),
                    desired: Some(hub_types::BinaryCacheSpec {
                        slug: String::new(),
                        name: name.clone().unwrap_or_default(),
                        owner_scope_key: String::new(),
                        visibility: visibility.clone().unwrap_or_default(),
                        nix_priority: nix_priority.unwrap_or_default(),
                        compression: compression.clone().unwrap_or_default(),
                        want_mass_query: mass_query.as_deref() == Some("enabled"),
                    }),
                    update_mask,
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubCacheUpdateCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::BinaryCacheResponse, _>(
                printer,
                &client,
                HubTopologyMethod::UpdateBinaryCache,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyBinaryCacheMutationRequest {
                        plan_id: plan_id.into(),
                        idempotency_key: idempotency_key.into(),
                        confirmation_hash: confirmation_hash.into(),
                    }
                },
            )
            .await
        }
    }
}

async fn cache_delete(printer: &Printer, command: &HubCacheDeleteCmd) -> Result<()> {
    match command {
        HubCacheDeleteCmd::Plan(HubCacheDeletePlanArgs {
            request,
            cache,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                cache,
                if_version,
                HubTopologyMethod::PlanDeleteBinaryCache,
            )
            .await
        }
        HubCacheDeleteCmd::Apply(apply) => {
            apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteBinaryCache)
                .await
        }
    }
}

async fn cache_objects(printer: &Printer, command: &HubCacheObjectsCmd) -> Result<()> {
    match command {
        HubCacheObjectsCmd::Search {
            access,
            cache,
            query,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::SearchCacheResponse>(
                printer,
                &client,
                HubTopologyMethod::SearchCache,
                &hub_types::SearchCacheRequest {
                    cache_id: cache.clone(),
                    query: query.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCacheObjectsCmd::Show {
            access,
            cache,
            store_hash,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::GetCacheObjectResponse>(
                printer,
                &client,
                HubTopologyMethod::GetCacheObject,
                &hub_types::GetCacheObjectRequest {
                    cache_id: cache.clone(),
                    store_hash: store_hash.clone(),
                },
            )
            .await
        }
        HubCacheObjectsCmd::Closure {
            access,
            cache,
            store_hash,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::CacheClosureResponse>(
                printer,
                &client,
                HubTopologyMethod::CacheClosure,
                &hub_types::CacheClosureRequest {
                    cache_id: cache.clone(),
                    store_hash: store_hash.clone(),
                },
            )
            .await
        }
    }
}

fn qualified_cache_owner(cache: &str) -> Result<&str> {
    let (org, name) = cache
        .split_once('/')
        .context("cache refs are qualified as <org>/<cache>")?;
    if org.is_empty() || name.is_empty() || name.contains('/') {
        anyhow::bail!("cache refs are qualified as <org>/<cache>");
    }
    Ok(org)
}

mod gc;
pub(super) mod integration;
mod mutation;
mod population;
mod retention;
mod roots;
