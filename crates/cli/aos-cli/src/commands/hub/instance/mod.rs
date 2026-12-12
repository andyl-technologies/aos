//! Handles hub instance commands and their domain-specific request validation.

mod defaults;
mod oci_route;

use crate::cli::{
    HubInstanceCmd, HubInstanceMaintenanceCmd, HubInstanceSettingsMutationCmd,
    HubInstanceSettingsSectionCmd,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_topology_plan, retained_apply_mutation, retained_plan_mutation, topology_mutation,
    topology_read,
};
use crate::commands::hub::output::print_topology_message;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

pub(super) use defaults::organization_topology_defaults;

/// Handles `aos hub instance …` (get/set deployment-wide instance settings).
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn instance(printer: &Printer, command: &HubInstanceCmd) -> Result<()> {
    match command {
        HubInstanceCmd::Identity { command } => {
            instance_settings_section(printer, "identity", command).await
        }
        HubInstanceCmd::ResourceDefaults { command } => {
            instance_settings_section(printer, "resource-defaults", command).await
        }
        HubInstanceCmd::Branding { command } => {
            instance_settings_section(printer, "branding", command).await
        }
        HubInstanceCmd::Maintenance {
            command: HubInstanceMaintenanceCmd::Trigger { access, job },
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let response: hub_types::InstanceMaintenanceTriggerResponse = client
                .call_topology(
                    HubTopologyMethod::TriggerInstanceMaintenance,
                    &hub_types::TriggerInstanceMaintenanceRequest { job: job.clone() },
                )
                .await?;
            print_topology_message(printer, &response)
        }
        HubInstanceCmd::TopologyDefaults { command } => {
            defaults::instance_topology_defaults(printer, command).await
        }
        HubInstanceCmd::OciRoute { command } => {
            oci_route::instance_oci_route(printer, command).await
        }
    }
}

/// Handles one topologically owned instance-settings section.
async fn instance_settings_section(
    printer: &Printer,
    section: &str,
    command: &HubInstanceSettingsSectionCmd,
) -> Result<()> {
    match command {
        HubInstanceSettingsSectionCmd::Show { access } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::GetInstanceSettingsResponse>(
                printer,
                &client,
                HubTopologyMethod::GetInstanceSettings,
                &hub_types::GetInstanceSettingsRequest {},
            )
            .await
        }
        HubInstanceSettingsSectionCmd::Update { command } => match command {
            HubInstanceSettingsMutationCmd::Plan {
                request,
                assignments,
                clear,
                if_version,
            } => {
                let mut values = std::collections::HashMap::new();
                for assignment in assignments {
                    let (key, value) = assignment
                        .split_once('=')
                        .context("instance assignments use KEY=VALUE")?;
                    require_instance_section_key(section, key)?;
                    values.insert(key.to_string(), value.to_string());
                }
                for key in clear {
                    require_instance_section_key(section, key)?;
                }
                if values.is_empty() && clear.is_empty() {
                    anyhow::bail!(
                        "instance {section} update plan requires KEY=VALUE or --clear KEY"
                    );
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                let mutation =
                    retained_plan_mutation(&request.idempotency_key, Some(if_version.as_str()));
                topology_mutation::<
                    _,
                    hub_types::ApplyTopologyPlanRequest,
                    hub_types::GetInstanceSettingsResponse,
                    _,
                >(
                    printer,
                    &client,
                    HubTopologyMethod::PlanSetInstanceSettings,
                    HubTopologyMethod::SetInstanceSettings,
                    &hub_types::PlanSetInstanceSettingsRequest {
                        values,
                        clear: clear.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &mutation,
                    apply_topology_plan,
                )
                .await
            }
            HubInstanceSettingsMutationCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                let mutation = retained_apply_mutation(apply);
                topology_mutation::<
                    _,
                    hub_types::ApplyTopologyPlanRequest,
                    hub_types::GetInstanceSettingsResponse,
                    _,
                >(
                    printer,
                    &client,
                    HubTopologyMethod::PlanSetInstanceSettings,
                    HubTopologyMethod::SetInstanceSettings,
                    &hub_types::PlanSetInstanceSettingsRequest::default(),
                    &mutation,
                    apply_topology_plan,
                )
                .await
            }
        },
    }
}

/// Rejects settings owned by a different instance section before planning.
fn require_instance_section_key(section: &str, key: &str) -> Result<()> {
    let valid = match section {
        "identity" => matches!(
            key,
            "signup_policy" | "signup_domains" | "password_login" | "session_lifetime_secs"
        ),
        "resource-defaults" => matches!(
            key,
            "caches_public" | "default_crawl_policy" | "max_upload_bytes"
        ),
        "branding" => matches!(
            key,
            "site_title" | "tagline" | "announcement" | "tos_url" | "privacy_url" | "support_url"
        ),
        _ => false,
    };
    anyhow::ensure!(valid, "setting '{key}' is not owned by instance {section}");
    Ok(())
}
