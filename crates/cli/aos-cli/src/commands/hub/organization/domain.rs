//! Handles hub organization domain commands and their domain-specific request validation.

use crate::cli::{
    HubOrganizationDomainClaimCmd, HubOrganizationDomainCmd, HubOrganizationDomainReleaseCmd,
    HubOrganizationDomainVerifyCmd,
};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub organization domain command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn organization_domain(
    printer: &Printer,
    command: &HubOrganizationDomainCmd,
) -> Result<()> {
    match command {
        HubOrganizationDomainCmd::List {
            access,
            org,
            pagination,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::ListOrganizationDomains,
                &hub_types::ListOrganizationDomainsRequest {
                    org_slug: org.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubOrganizationDomainCmd::Show {
            access,
            org,
            domain,
        } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::GetOrganizationDomain,
                &hub_types::GetOrganizationDomainRequest {
                    org_slug: org.clone(),
                    domain: domain.clone(),
                },
            )
            .await
        }
        HubOrganizationDomainCmd::Claim { command } => match command {
            HubOrganizationDomainClaimCmd::Plan {
                request,
                org,
                domain,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanClaimOrganizationDomain,
                    &hub_types::PlanClaimOrganizationDomainRequest {
                        org_slug: org.clone(),
                        domain: domain.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubOrganizationDomainClaimCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::ClaimOrganizationDomain).await
            }
        },
        HubOrganizationDomainCmd::Verify { command } => match command {
            HubOrganizationDomainVerifyCmd::Plan {
                request,
                org,
                domain,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanVerifyOrganizationDomain,
                    &hub_types::PlanVerifyOrganizationDomainRequest {
                        org_slug: org.clone(),
                        domain: domain.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubOrganizationDomainVerifyCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::VerifyOrganizationDomain).await
            }
        },
        HubOrganizationDomainCmd::Release { command } => match command {
            HubOrganizationDomainReleaseCmd::Plan {
                request,
                org,
                domain,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanReleaseOrganizationDomain,
                    &hub_types::PlanReleaseOrganizationDomainRequest {
                        org_slug: org.clone(),
                        domain: domain.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubOrganizationDomainReleaseCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::ReleaseOrganizationDomain).await
            }
        },
    }
}
