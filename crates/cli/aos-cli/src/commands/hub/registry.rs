//! Handles hub registry commands and their domain-specific request validation.

use crate::cli::{
    HubRegistryCmd, HubRegistryCreateCmd, HubRegistryMetadataCmd, HubRegistryMetadataUpdateCmd,
    HubRegistryMirrorCmd, HubRegistryMirrorRemoveCmd, HubRegistryMirrorSetCmd,
    HubRegistryMirrorSyncCmd, HubRegistryUpdateCmd,
};
use crate::commands::hub::cache::integration::registry_cache_stack;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::config::config;
use crate::commands::hub::input::parse_duration_seconds;
use crate::commands::hub::mutation::{
    apply_delete_topology_resource, apply_registry_plan, apply_topology_plan,
    plan_delete_topology_resource, topology_apply, topology_operation_apply, topology_plan,
    topology_read,
};
use crate::commands::hub::package::{channel, package};
use crate::commands::hub::publication::publish;
use crate::commands::hub::registry_delete::delete_registry;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles `aos hub registry mirror …`.
async fn registry_mirror(printer: &Printer, command: &HubRegistryMirrorCmd) -> Result<()> {
    match command {
        HubRegistryMirrorCmd::Show { access, registry } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::RegistryMirrorResponse>(
                printer,
                &client,
                HubTopologyMethod::GetRegistryMirror,
                &hub_types::GetRegistryMirrorRequest {
                    registry_id: registry.clone(),
                },
            )
            .await
        }
        HubRegistryMirrorCmd::Set { command } => match command {
            HubRegistryMirrorSetCmd::Plan(crate::cli::HubRegistryMirrorSetPlanArgs {
                request,
                registry,
                source,
                refspec,
                auth_secret_ref,
                interval,
                signature_policy,
                mode,
                if_version,
            }) => {
                let source_url =
                    url::Url::parse(source).context("--source must be an absolute HTTPS URL")?;
                if source_url.scheme() != "https" {
                    anyhow::bail!("--source must use HTTPS");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanSetRegistryMirror,
                    &hub_types::PlanRegistryMirrorMutationRequest {
                        registry_id: registry.clone(),
                        desired: Some(hub_types::RegistryMirrorSpec {
                            source_url: source.clone(),
                            refspec: refspec.clone().unwrap_or_default(),
                            auth_secret_ref: auth_secret_ref.clone().unwrap_or_default(),
                            interval_seconds: interval
                                .as_deref()
                                .map(|value| parse_duration_seconds(value, "--interval"))
                                .transpose()?
                                .unwrap_or_default(),
                            signature_policy: signature_policy.clone().unwrap_or_default(),
                            mode: match mode.as_str() {
                                "full" => hub_types::RegistryMirrorMode::Full as i32,
                                "pull-through" => hub_types::RegistryMirrorMode::PullThrough as i32,
                                other => {
                                    anyhow::bail!("unsupported registry mirror mode '{other}'")
                                }
                            },
                        }),
                        expected_resource_version: if_version.clone(),
                        update_mask: vec!["desired".into()],
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubRegistryMirrorSetCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::RegistryMirrorResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::SetRegistryMirror,
                    apply,
                    apply_topology_plan,
                )
                .await
            }
        },
        HubRegistryMirrorCmd::Remove { command } => match command {
            HubRegistryMirrorRemoveCmd::Plan(crate::cli::HubRegistryMirrorRemovePlanArgs {
                request,
                registry,
                if_version,
            }) => {
                plan_delete_topology_resource(
                    printer,
                    request,
                    registry,
                    if_version,
                    HubTopologyMethod::PlanDeleteRegistryMirror,
                )
                .await
            }
            HubRegistryMirrorRemoveCmd::Apply(apply) => {
                apply_delete_topology_resource(
                    printer,
                    apply,
                    HubTopologyMethod::DeleteRegistryMirror,
                )
                .await
            }
        },
        HubRegistryMirrorCmd::Sync { command } => match command {
            HubRegistryMirrorSyncCmd::Plan(crate::cli::HubRegistryMirrorSyncPlanArgs {
                request,
                registry,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "registry mirror synchronization requires a non-empty --if-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanSyncRegistryMirror,
                    &hub_types::PlanSyncRegistryMirrorRequest {
                        registry_id: registry.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubRegistryMirrorSyncCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(
                    printer,
                    &client,
                    HubTopologyMethod::SyncRegistryMirror,
                    apply,
                )
                .await
            }
        },
    }
}

/// Handles the hub registry command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn registry(printer: &Printer, command: &HubRegistryCmd) -> Result<()> {
    match command {
        HubRegistryCmd::List { access, pagination } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListRegistriesResponse>(
                printer,
                &client,
                HubTopologyMethod::ListRegistries,
                &hub_types::ListRegistriesRequest {
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubRegistryCmd::Show { access, registry } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::GetRegistryResponse>(
                printer,
                &client,
                HubTopologyMethod::GetRegistry,
                &hub_types::GetRegistryRequest {
                    slug: registry.clone(),
                },
            )
            .await
        }
        HubRegistryCmd::Releases {
            access,
            registry,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListReleasesResponse>(
                printer,
                &client,
                HubTopologyMethod::ListReleases,
                &hub_types::ListReleasesRequest {
                    slug: registry.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubRegistryCmd::Create { command } => match command {
            HubRegistryCreateCmd::Plan(crate::cli::HubRegistryCreatePlanArgs {
                request,
                org,
                project,
                name,
                visibility,
                trust_keys,
                if_version,
            }) => {
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreateRegistry,
                    &hub_types::PlanCreateRegistryRequest {
                        org_slug: org.clone(),
                        project_path: project.clone(),
                        name: name.clone(),
                        visibility: visibility.clone().unwrap_or_else(|| "private".into()),
                        trust_keys: trust_keys.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubRegistryCreateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::RegistryResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::CreateRegistry,
                    apply,
                    apply_registry_plan,
                )
                .await
            }
        },
        HubRegistryCmd::Update { command } => match command {
            HubRegistryUpdateCmd::Plan(crate::cli::HubRegistryUpdatePlanArgs {
                request,
                registry,
                visibility,
                crawl_policy,
                llms_txt_body,
                clear_llms_txt,
                trust_keys,
                clear_trust_keys,
                if_version,
            }) => {
                let update_mask = [
                    visibility.as_ref().map(|_| "visibility"),
                    crawl_policy.as_ref().map(|_| "crawl_policy"),
                    (llms_txt_body.is_some() || *clear_llms_txt).then_some("llms_txt_body"),
                    (!trust_keys.is_empty() || *clear_trust_keys).then_some("trust_keys"),
                ]
                .into_iter()
                .flatten()
                .map(str::to_string)
                .collect::<Vec<_>>();
                if update_mask.is_empty() {
                    anyhow::bail!("registry update requires at least one changed field");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanUpdateRegistry,
                    &hub_types::PlanUpdateRegistryRequest {
                        slug: registry.clone(),
                        visibility: visibility.clone().unwrap_or_default(),
                        crawl_policy: crawl_policy.clone().unwrap_or_default(),
                        llms_txt_body: llms_txt_body.clone().unwrap_or_default(),
                        trust_keys: if *clear_trust_keys {
                            Vec::new()
                        } else {
                            trust_keys.clone()
                        },
                        update_mask,
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubRegistryUpdateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::RegistryResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::UpdateRegistry,
                    apply,
                    apply_registry_plan,
                )
                .await
            }
        },
        HubRegistryCmd::Delete { command } => delete_registry(printer, command).await,
        HubRegistryCmd::CacheStack { command } => registry_cache_stack(printer, command).await,
        HubRegistryCmd::Mirror { command } => registry_mirror(printer, command).await,
        HubRegistryCmd::Package { command } => package(printer, command).await,
        HubRegistryCmd::Channel { command } => channel(printer, command).await,
        HubRegistryCmd::Publish { command } => publish(printer, command).await,
        HubRegistryCmd::Configuration { command } => config(printer, command).await,
        HubRegistryCmd::Metadata { command } => match command {
            HubRegistryMetadataCmd::Show { access, registry } => {
                let client = hub_client(&access.hub, access.token.as_deref()).await?;
                topology_read::<_, hub_types::RegistryMetadataResponse>(
                    printer,
                    &client,
                    HubTopologyMethod::GetRegistryMetadata,
                    &hub_types::GetRegistryRequest {
                        slug: registry.clone(),
                    },
                )
                .await
            }
            HubRegistryMetadataCmd::Update { command } => match command {
                HubRegistryMetadataUpdateCmd::Plan {
                    request,
                    registry,
                    name,
                    description,
                    readme,
                    default_release,
                    support_toml,
                    if_version,
                } => {
                    anyhow::ensure!(
                        !if_version.is_empty(),
                        "registry metadata update requires a non-empty --if-version"
                    );
                    let mut update_mask = Vec::new();
                    if name.is_some() {
                        update_mask.push("name".to_string());
                    }
                    if description.is_some() {
                        update_mask.push("description".to_string());
                    }
                    if readme.is_some() {
                        update_mask.push("readme".to_string());
                    }
                    if default_release.is_some() {
                        update_mask.push("default_release".to_string());
                    }
                    if support_toml.is_some() {
                        update_mask.push("support_toml".to_string());
                    }
                    if update_mask.is_empty() {
                        anyhow::bail!(
                            "registry metadata update requires at least one of --name, --description, --readme, --default-release, or --support-toml"
                        );
                    }
                    let client =
                        hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                    topology_plan(
                        printer,
                        &client,
                        HubTopologyMethod::PlanUpdateRegistryMetadata,
                        &hub_types::PlanUpdateRegistryMetadataRequest {
                            slug: registry.clone(),
                            desired: Some(hub_types::RegistryMetadata {
                                name: name.clone().unwrap_or_default(),
                                description: description.clone().unwrap_or_default(),
                                readme: readme.clone().unwrap_or_default(),
                                default_release: default_release.clone().unwrap_or_default(),
                                support_toml: support_toml.clone().unwrap_or_default(),
                            }),
                            update_mask,
                            expected_resource_version: if_version.clone(),
                            idempotency_key: request.idempotency_key.clone(),
                        },
                        &request.idempotency_key,
                    )
                    .await
                }
                HubRegistryMetadataUpdateCmd::Apply(apply) => {
                    let client =
                        hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                    topology_apply::<_, hub_types::RegistryMetadataChangeResponse, _>(
                        printer,
                        &client,
                        HubTopologyMethod::UpdateRegistryMetadata,
                        apply,
                        apply_registry_plan,
                    )
                    .await
                }
            },
        },
        HubRegistryCmd::Container { command } => {
            crate::commands::hub_container::run(printer, command).await
        }
    }
}
