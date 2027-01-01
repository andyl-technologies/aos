//! Handles hub identity provider commands and their domain-specific request validation.

use crate::cli::{HubIdentityProviderCmd, HubIdentityProviderRemoveCmd, HubIdentityProviderSetCmd};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub identity provider command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn identity_provider(
    printer: &Printer,
    command: &HubIdentityProviderCmd,
) -> Result<()> {
    match command {
        HubIdentityProviderCmd::Show { access, org } => {
            run_read(
                printer,
                access,
                HubTopologyMethod::GetIdentityProvider,
                &hub_types::GetIdentityProviderRequest {
                    org_slug: org.clone(),
                },
            )
            .await
        }
        HubIdentityProviderCmd::Set { command } => match command.as_ref() {
            HubIdentityProviderSetCmd::Plan(args) => {
                let crate::cli::HubIdentityProviderSetPlanArgs {
                    request,
                    org,
                    issuer,
                    authorization_endpoint,
                    token_endpoint,
                    jwks_uri,
                    client_id,
                    client_secret,
                    clear_client_secret,
                    scopes,
                    groups_claim,
                    role_map_json,
                    allow_jit,
                    enforce_sso,
                    default_role,
                    if_version,
                } = args.as_ref();
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanSetIdentityProvider,
                    &hub_types::PlanSetIdentityProviderRequest {
                        org_slug: org.clone(),
                        issuer: issuer.clone(),
                        authorization_endpoint: authorization_endpoint.clone(),
                        token_endpoint: token_endpoint.clone(),
                        jwks_uri: jwks_uri.clone(),
                        client_id: client_id.clone(),
                        client_secret: client_secret.clone().unwrap_or_default(),
                        replace_client_secret: client_secret.is_some() || *clear_client_secret,
                        scopes: scopes.clone(),
                        groups_claim: groups_claim.clone().unwrap_or_default(),
                        role_map_json: role_map_json.clone(),
                        allow_jit: *allow_jit,
                        enforce_sso: *enforce_sso,
                        default_role: default_role.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubIdentityProviderSetCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::SetIdentityProvider).await
            }
        },
        HubIdentityProviderCmd::Remove { command } => match command {
            HubIdentityProviderRemoveCmd::Plan {
                request,
                org,
                if_version,
            } => {
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanRemoveIdentityProvider,
                    &hub_types::PlanRemoveIdentityProviderRequest {
                        org_slug: org.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                    },
                )
                .await
            }
            HubIdentityProviderRemoveCmd::Apply(apply) => {
                run_apply(printer, apply, HubTopologyMethod::RemoveIdentityProvider).await
            }
        },
    }
}
