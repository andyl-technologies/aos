//! Handles hub organization commands and their domain-specific request validation.

use crate::cli::{HubOrgCmd, HubOrgCreateCmd, HubOrgDeleteCmd, HubOrgUpdateCmd};
use crate::commands::hub::audit::audit;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::instance::organization_topology_defaults;
use crate::commands::hub::mutation::{
    apply_organization_plan, topology_apply, topology_plan, topology_read,
};
use crate::commands::hub::organization::domain::organization_domain;
use crate::commands::hub::organization::identity_provider::identity_provider;
use crate::commands::hub::organization::invitation::invitation;
use crate::commands::hub::organization::membership::org_member;
use crate::commands::hub::organization::project::project;
use crate::commands::hub::organization::service_account::service_account;
use crate::commands::hub::webhook::webhook;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, hub_rpc as HubTopologyMethod, hub_types};

/// Resolves the explicit organization or the active profile organization scope.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn organization_scope_key(
    client: &HubClient,
    org: Option<&str>,
) -> Result<String> {
    let Some(slug) = org else {
        return Ok("instance".into());
    };
    let response: hub_types::OrganizationResponse = client
        .call_topology(
            HubTopologyMethod::GetOrganization,
            &hub_types::GetOrganizationRequest { slug: slug.into() },
        )
        .await
        .with_context(|| format!("resolving organization '{slug}'"))?;
    let organization = response
        .organization
        .with_context(|| format!("Hub returned no organization for '{slug}'"))?;
    anyhow::ensure!(
        !organization.stable_id.is_empty(),
        "Hub returned organization '{slug}' without a stable identity"
    );
    Ok(organization.stable_id)
}

/// Handles `aos hub org …`.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn org(printer: &Printer, command: &HubOrgCmd) -> Result<()> {
    match command {
        HubOrgCmd::List { access, pagination } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListOrganizationsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListOrganizations,
                &hub_types::ListOrganizationsRequest {
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubOrgCmd::Show { access, org } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::OrganizationResponse>(
                printer,
                &client,
                HubTopologyMethod::GetOrganization,
                &hub_types::GetOrganizationRequest { slug: org.clone() },
            )
            .await
        }
        HubOrgCmd::Create { command } => match command {
            HubOrgCreateCmd::Plan(crate::cli::HubOrgCreatePlanArgs {
                request,
                slug,
                display_name,
                if_version,
            }) => {
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreateOrganization,
                    &hub_types::PlanCreateOrganizationRequest {
                        slug: slug.clone(),
                        display_name: display_name.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubOrgCreateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::OrganizationResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::CreateOrganization,
                    apply,
                    apply_organization_plan,
                )
                .await
            }
        },
        HubOrgCmd::Update { command } => match command {
            HubOrgUpdateCmd::Plan(crate::cli::HubOrgUpdatePlanArgs {
                request,
                org,
                display_name,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "organization update requires a non-empty --if-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanUpdateOrganization,
                    &hub_types::PlanUpdateOrganizationRequest {
                        slug: org.clone(),
                        display_name: display_name.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubOrgUpdateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::OrganizationResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::UpdateOrganization,
                    apply,
                    apply_organization_plan,
                )
                .await
            }
        },
        HubOrgCmd::Delete { command } => match command {
            HubOrgDeleteCmd::Plan(crate::cli::HubOrgDeletePlanArgs {
                request,
                org,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "organization deletion requires a non-empty --if-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanDeleteOrganization,
                    &hub_types::PlanDeleteOrganizationRequest {
                        slug: org.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubOrgDeleteCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::DeleteTopologyResourceResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::DeleteOrganization,
                    apply,
                    apply_organization_plan,
                )
                .await
            }
        },
        HubOrgCmd::TopologyDefaults { command } => {
            organization_topology_defaults(printer, command).await
        }
        HubOrgCmd::Project { command } => project(printer, command).await,
        HubOrgCmd::Audit { command } => audit(printer, command).await,
        HubOrgCmd::Webhook { command } => webhook(printer, command).await,
        HubOrgCmd::Member { command } => org_member(printer, command).await,
        HubOrgCmd::ServiceAccount { command } => service_account(printer, command).await,
        HubOrgCmd::Invitation { command } => invitation(printer, command).await,
        HubOrgCmd::IdentityProvider { command } => identity_provider(printer, command).await,
        HubOrgCmd::Domain { command } => organization_domain(printer, command).await,
    }
}

mod domain;
mod identity_provider;
mod invitation;
mod membership;
pub(super) mod project;
mod service_account;
