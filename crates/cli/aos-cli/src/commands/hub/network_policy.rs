//! Handles hub network policy commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubNetworkPolicyAddCmd, HubNetworkPolicyAddPlanArgs, HubNetworkPolicyCmd,
    HubNetworkPolicyGrantCmd, HubNetworkPolicyGrantPlanArgs, HubNetworkPolicyRemoveCmd,
    HubNetworkPolicyRemovePlanArgs, HubNetworkPolicyReviseCmd, HubNetworkPolicyRevisePlanArgs,
    HubNetworkPolicyRevisionActivateCmd, HubNetworkPolicyRevisionActivatePlanArgs,
    HubNetworkPolicyRevisionCmd, HubNetworkPolicyRevisionRetireCmd,
    HubNetworkPolicyRevisionRetirePlanArgs, HubNetworkPolicyRevokeCmd,
    HubNetworkPolicyRevokePlanArgs, HubPaginationArgs,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::{canonical_cidr, parse_generation_ref, sorted_unique};
use crate::commands::hub::mutation::{
    BoundaryLifecycleMutationPlan, ConsumerScopeMutationPlan, apply_boundary_lifecycle_mutation,
    apply_consumer_scope_mutation, apply_delete_topology_resource,
    plan_boundary_lifecycle_mutation, plan_consumer_scope_mutation, plan_delete_topology_resource,
    topology_apply, topology_plan, topology_read, topology_stable_id,
};
use crate::commands::hub::organization::organization_scope_key;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

fn network_policy_revision_update_mask(
    protected_transport: bool,
    trusted_ingress: bool,
    source_allowlist_cidrs: bool,
    probe_location: bool,
) -> Vec<String> {
    [
        protected_transport.then_some("protected_transport_required"),
        trusted_ingress.then_some("trusted_ingress"),
        source_allowlist_cidrs.then_some("source_allowlist_cidrs"),
        probe_location.then_some("probe_location_configuration_ref"),
    ]
    .into_iter()
    .flatten()
    .map(str::to_string)
    .collect()
}

fn canonical_network_policy_kind(kind: &str) -> &str {
    match kind {
        "source-allowlist" => "source_allowlist",
        "trusted-ingress" => "trusted_ingress",
        other => other,
    }
}

fn initial_network_policy_revision(
    protected_transport: &str,
    probe_location: &str,
) -> hub_types::NetworkPolicyRevisionSpec {
    hub_types::NetworkPolicyRevisionSpec {
        protected_transport_required: protected_transport == "required",
        trusted_ingress: Some(hub_types::TrustedIngressConfiguration {
            configuration: Some(
                hub_types::trusted_ingress_configuration::Configuration::None(true),
            ),
        }),
        probe_location_configuration_ref: probe_location.into(),
        ..Default::default()
    }
}

/// Handles the hub network policy command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn network_policy(printer: &Printer, command: &HubNetworkPolicyCmd) -> Result<()> {
    match command {
        HubNetworkPolicyCmd::List {
            access,
            org,
            include_granted,
            pagination,
        } => {
            network_policy_list(
                printer,
                access,
                org.as_deref(),
                *include_granted,
                pagination,
            )
            .await
        }
        HubNetworkPolicyCmd::Show { access, boundary } => {
            network_policy_show(printer, access, boundary).await
        }
        HubNetworkPolicyCmd::Add { command } => network_policy_add(printer, command).await,
        HubNetworkPolicyCmd::Revise { command } => network_policy_revise(printer, command).await,
        HubNetworkPolicyCmd::Grant { command } => network_policy_grant(printer, command).await,
        HubNetworkPolicyCmd::Revoke { command } => network_policy_revoke(printer, command).await,
        HubNetworkPolicyCmd::Revision { command } => {
            network_policy_revision(printer, command).await
        }
        HubNetworkPolicyCmd::Remove { command } => network_policy_remove(printer, command).await,
    }
}

async fn network_policy_list(
    printer: &Printer,
    access: &HubAccessArgs,
    org: Option<&str>,
    include_granted: bool,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListNetworkPoliciesResponse>(
        printer,
        &client,
        HubTopologyMethod::ListNetworkPolicies,
        &hub_types::ListTopologyResourcesRequest {
            owner_scope_key: organization_scope_key(&client, org).await?,
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
            include_granted,
        },
    )
    .await
}

async fn network_policy_show(
    printer: &Printer,
    access: &HubAccessArgs,
    boundary: &str,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::NetworkPolicyResponse>(
        printer,
        &client,
        HubTopologyMethod::GetNetworkPolicy,
        &hub_types::GetTopologyResourceRequest {
            stable_id: boundary.to_owned(),
        },
    )
    .await
}

fn build_network_policy_identity(
    args: &HubNetworkPolicyAddPlanArgs,
) -> Result<hub_types::network_policy_identity::Identity> {
    match args.kind.as_str() {
        "vpn" | "vpc" | "tunnel" if args.allowlist_id.is_some() || args.listener_id.is_some() => {
            anyhow::bail!("provider network policies reject allowlist/listener options");
        }
        "source-allowlist"
            if args.provider.is_some()
                || args.provider_account.is_some()
                || args.resource_id.is_some()
                || args.listener_id.is_some() =>
        {
            anyhow::bail!("source allowlists accept only --allowlist-id");
        }
        "trusted-ingress" if args.resource_id.is_some() || args.allowlist_id.is_some() => {
            anyhow::bail!("trusted ingress rejects resource/allowlist options");
        }
        _ => {}
    }

    match args.kind.as_str() {
        "vpn" => Ok(hub_types::network_policy_identity::Identity::Vpn(
            hub_types::ProviderResourceIdentity {
                provider: args
                    .provider
                    .clone()
                    .context("--provider is required for vpn")?,
                account_or_tenant: args
                    .provider_account
                    .clone()
                    .context("--provider-account is required for vpn")?,
                resource_id: args
                    .resource_id
                    .clone()
                    .context("--resource-id is required for vpn")?,
            },
        )),
        "vpc" => Ok(
            hub_types::network_policy_identity::Identity::ProviderNetwork(
                hub_types::ProviderNetworkIdentity {
                    provider: args
                        .provider
                        .clone()
                        .context("--provider is required for vpc")?,
                    account_or_tenant: args
                        .provider_account
                        .clone()
                        .context("--provider-account is required for vpc")?,
                    resource_id: args
                        .resource_id
                        .clone()
                        .context("--resource-id is required for vpc")?,
                    ..Default::default()
                },
            ),
        ),
        "tunnel" => Ok(hub_types::network_policy_identity::Identity::Tunnel(
            hub_types::ProviderResourceIdentity {
                provider: args
                    .provider
                    .clone()
                    .context("--provider is required for tunnel")?,
                account_or_tenant: args
                    .provider_account
                    .clone()
                    .context("--provider-account is required for tunnel")?,
                resource_id: args
                    .resource_id
                    .clone()
                    .context("--resource-id is required for tunnel")?,
            },
        )),
        "source-allowlist" => Ok(
            hub_types::network_policy_identity::Identity::SourceAllowlistId(
                args.allowlist_id
                    .clone()
                    .context("--allowlist-id is required for source-allowlist")?,
            ),
        ),
        "trusted-ingress" => Ok(
            hub_types::network_policy_identity::Identity::TrustedIngress(
                hub_types::ProviderNetworkIdentity {
                    provider: args
                        .provider
                        .clone()
                        .context("--provider is required for trusted-ingress")?,
                    account_or_tenant: args
                        .provider_account
                        .clone()
                        .context("--provider-account is required for trusted-ingress")?,
                    listener_id: args
                        .listener_id
                        .clone()
                        .context("--listener-id is required for trusted-ingress")?,
                    ..Default::default()
                },
            ),
        ),
        kind => anyhow::bail!("unsupported network policy kind '{kind}'"),
    }
}

async fn network_policy_add(printer: &Printer, command: &HubNetworkPolicyAddCmd) -> Result<()> {
    match command {
        HubNetworkPolicyAddCmd::Plan(args) => {
            let identity = build_network_policy_identity(args)?;
            let canonical_kind = canonical_network_policy_kind(&args.kind);
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateNetworkPolicy,
                &hub_types::PlanNetworkPolicyMutationRequest {
                    stable_id: topology_stable_id(args.stable_id.as_deref(), "network-boundary"),
                    owner_scope_key: organization_scope_key(&client, args.org.as_deref()).await?,
                    name: args.name.clone(),
                    kind: canonical_kind.into(),
                    identity: Some(hub_types::NetworkPolicyIdentity {
                        identity: Some(identity),
                    }),
                    initial_revision: Some(initial_network_policy_revision(
                        &args.protected_transport,
                        &args.probe_location,
                    )),
                    idempotency_key: args.request.idempotency_key.clone(),
                    expected_resource_version: args.if_version.clone().unwrap_or_default(),
                },
                &args.request.idempotency_key,
            )
            .await
        }
        HubNetworkPolicyAddCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::NetworkPolicyResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CreateNetworkPolicy,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyNetworkPolicyMutationRequest {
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

fn build_trusted_ingress(
    args: &HubNetworkPolicyRevisePlanArgs,
) -> Result<Option<hub_types::TrustedIngressConfiguration>> {
    args.trusted_ingress
        .as_ref()
        .map(|kind| {
            let configuration = match kind.as_str() {
                "none" => {
                    if args.ca_secret_ref.is_some()
                        || !args.client_sans.is_empty()
                        || args.clear_client_sans
                        || args.issuer.is_some()
                        || args.audience.is_some()
                        || args.verification_key_secret_ref.is_some()
                    {
                        anyhow::bail!("trusted ingress none rejects kind-specific fields");
                    }
                    hub_types::trusted_ingress_configuration::Configuration::None(true)
                }
                "mtls" => {
                    if args.issuer.is_some()
                        || args.audience.is_some()
                        || args.verification_key_secret_ref.is_some()
                    {
                        anyhow::bail!("mtls ingress rejects signed-assertion fields");
                    }
                    hub_types::trusted_ingress_configuration::Configuration::Mtls(
                        hub_types::MtlsTrustedIngress {
                            ca_secret_ref: args
                                .ca_secret_ref
                                .clone()
                                .context("mtls ingress requires --ca-secret-ref")?,
                            client_sans: if args.clear_client_sans {
                                Vec::new()
                            } else {
                                sorted_unique(args.client_sans.clone())
                            },
                        },
                    )
                }
                "signed-assertion" => {
                    if args.ca_secret_ref.is_some()
                        || !args.client_sans.is_empty()
                        || args.clear_client_sans
                    {
                        anyhow::bail!("signed-assertion ingress rejects mTLS fields");
                    }
                    hub_types::trusted_ingress_configuration::Configuration::SignedAssertion(
                        hub_types::SignedAssertionTrustedIngress {
                            issuer: args
                                .issuer
                                .clone()
                                .context("signed-assertion ingress requires --issuer")?,
                            audience: args
                                .audience
                                .clone()
                                .context("signed-assertion ingress requires --audience")?,
                            verification_key_secret_ref: args
                                .verification_key_secret_ref
                                .clone()
                                .context(
                                "signed-assertion ingress requires --verification-key-secret-ref",
                            )?,
                        },
                    )
                }
                _ => anyhow::bail!("unsupported trusted ingress kind '{kind}'"),
            };
            Ok(hub_types::TrustedIngressConfiguration {
                configuration: Some(configuration),
            })
        })
        .transpose()
}

async fn network_policy_revise(
    printer: &Printer,
    command: &HubNetworkPolicyReviseCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyReviseCmd::Plan(args) => {
            if args.protected_transport.is_none()
                && args.trusted_ingress.is_none()
                && !args.clear_client_sans
                && args.cidrs.is_empty()
                && !args.clear_cidrs
                && args.probe_location.is_none()
                && !args.clear_probe_location
            {
                anyhow::bail!("network-policy revise requires at least one changed field");
            }
            if (!args.client_sans.is_empty() || args.clear_client_sans)
                && args.trusted_ingress.as_deref() != Some("mtls")
            {
                anyhow::bail!(
                    "--client-san and --clear-client-sans require --trusted-ingress mtls"
                );
            }
            let trusted_ingress = build_trusted_ingress(args)?;
            let updates_trusted_ingress = trusted_ingress.is_some();
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanReviseNetworkPolicy,
                &hub_types::PlanNetworkPolicyRevisionRequest {
                    boundary_id: args.boundary.clone(),
                    spec: Some(hub_types::NetworkPolicyRevisionSpec {
                        protected_transport_required: args.protected_transport.as_deref()
                            == Some("required"),
                        trusted_ingress,
                        source_allowlist_cidrs: if args.clear_cidrs {
                            Vec::new()
                        } else {
                            sorted_unique(
                                args.cidrs
                                    .iter()
                                    .map(|value| canonical_cidr(value))
                                    .collect::<Result<Vec<_>>>()?,
                            )
                        },
                        probe_location_configuration_ref: if args.clear_probe_location {
                            String::new()
                        } else {
                            args.probe_location.clone().unwrap_or_default()
                        },
                    }),
                    expected_resource_version: args.if_version.clone().unwrap_or_default(),
                    idempotency_key: args.request.idempotency_key.clone(),
                    update_mask: network_policy_revision_update_mask(
                        args.protected_transport.is_some(),
                        updates_trusted_ingress,
                        !args.cidrs.is_empty() || args.clear_cidrs,
                        args.probe_location.is_some() || args.clear_probe_location,
                    ),
                },
                &args.request.idempotency_key,
            )
            .await
        }
        HubNetworkPolicyReviseCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::NetworkPolicyRevisionResponse, _>(
                printer,
                &client,
                HubTopologyMethod::ReviseNetworkPolicy,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyNetworkPolicyRevisionRequest {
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

async fn network_policy_grant(printer: &Printer, command: &HubNetworkPolicyGrantCmd) -> Result<()> {
    match command {
        HubNetworkPolicyGrantCmd::Plan(HubNetworkPolicyGrantPlanArgs {
            request,
            boundary,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "network_policy",
                    resource_id: boundary,
                    resource_generation: 0,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanGrantNetworkPolicyScope,
            )
            .await
        }
        HubNetworkPolicyGrantCmd::Apply(apply) => {
            apply_consumer_scope_mutation(
                printer,
                apply,
                HubTopologyMethod::GrantNetworkPolicyScope,
            )
            .await
        }
    }
}

async fn network_policy_revoke(
    printer: &Printer,
    command: &HubNetworkPolicyRevokeCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyRevokeCmd::Plan(HubNetworkPolicyRevokePlanArgs {
            request,
            boundary,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "network_policy",
                    resource_id: boundary,
                    resource_generation: 0,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanRevokeNetworkPolicyScope,
            )
            .await
        }
        HubNetworkPolicyRevokeCmd::Apply(apply) => {
            apply_consumer_scope_mutation(
                printer,
                apply,
                HubTopologyMethod::RevokeNetworkPolicyScope,
            )
            .await
        }
    }
}

async fn network_policy_remove(
    printer: &Printer,
    command: &HubNetworkPolicyRemoveCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyRemoveCmd::Plan(HubNetworkPolicyRemovePlanArgs {
            request,
            boundary,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                boundary,
                if_version,
                HubTopologyMethod::PlanDeleteNetworkPolicy,
            )
            .await
        }
        HubNetworkPolicyRemoveCmd::Apply(apply) => {
            apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteNetworkPolicy)
                .await
        }
    }
}

async fn network_policy_revision(
    printer: &Printer,
    command: &HubNetworkPolicyRevisionCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyRevisionCmd::List {
            access,
            boundary,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListNetworkPolicyRevisionsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListNetworkPolicyRevisions,
                &hub_types::ListNetworkPolicyRevisionsRequest {
                    boundary_id: boundary.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubNetworkPolicyRevisionCmd::Show {
            access,
            boundary_revision,
        } => {
            let (boundary_id, revision) =
                parse_generation_ref(boundary_revision, "network policy revision")?;
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::NetworkPolicyRevisionResponse>(
                printer,
                &client,
                HubTopologyMethod::GetNetworkPolicyRevision,
                &hub_types::GetNetworkPolicyRevisionRequest {
                    boundary_id,
                    revision,
                },
            )
            .await
        }
        HubNetworkPolicyRevisionCmd::Activate { command } => match command {
            HubNetworkPolicyRevisionActivateCmd::Plan(
                HubNetworkPolicyRevisionActivatePlanArgs {
                    request,
                    boundary_revision,
                    mode,
                    default_for_new_plans,
                    if_version,
                    pin_resolution_file,
                },
            ) => {
                plan_boundary_lifecycle_mutation(
                    printer,
                    BoundaryLifecycleMutationPlan {
                        request,
                        boundary_revision,
                        activation_mode: mode,
                        default_for_new_plans: default_for_new_plans == "yes",
                        if_version: if_version.as_deref(),
                        pin_resolution_file: pin_resolution_file.as_deref(),
                    },
                    HubTopologyMethod::PlanActivateNetworkPolicyRevision,
                )
                .await
            }
            HubNetworkPolicyRevisionActivateCmd::Apply(apply) => {
                apply_boundary_lifecycle_mutation(
                    printer,
                    apply,
                    HubTopologyMethod::ActivateNetworkPolicyRevision,
                )
                .await
            }
        },
        HubNetworkPolicyRevisionCmd::Retire { command } => match command {
            HubNetworkPolicyRevisionRetireCmd::Plan(HubNetworkPolicyRevisionRetirePlanArgs {
                request,
                boundary_revision,
                if_version,
                pin_resolution_file,
            }) => {
                plan_boundary_lifecycle_mutation(
                    printer,
                    BoundaryLifecycleMutationPlan {
                        request,
                        boundary_revision,
                        activation_mode: "",
                        default_for_new_plans: false,
                        if_version: if_version.as_deref(),
                        pin_resolution_file: pin_resolution_file.as_deref(),
                    },
                    HubTopologyMethod::PlanRetireNetworkPolicyRevision,
                )
                .await
            }
            HubNetworkPolicyRevisionRetireCmd::Apply(apply) => {
                apply_boundary_lifecycle_mutation(
                    printer,
                    apply,
                    HubTopologyMethod::RetireNetworkPolicyRevision,
                )
                .await
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_policy_kinds_use_wire_spelling() {
        assert_eq!(
            canonical_network_policy_kind("source-allowlist"),
            "source_allowlist"
        );
        assert_eq!(
            canonical_network_policy_kind("trusted-ingress"),
            "trusted_ingress"
        );
        assert_eq!(canonical_network_policy_kind("vpc"), "vpc");
    }

    #[test]
    fn network_policies_start_with_an_explicit_untrusted_revision() {
        use hub_types::trusted_ingress_configuration::Configuration;

        let revision = initial_network_policy_revision("required", "edge-probe");
        assert!(revision.protected_transport_required);
        assert_eq!(revision.probe_location_configuration_ref, "edge-probe");
        assert!(matches!(
            revision
                .trusted_ingress
                .and_then(|trusted| trusted.configuration),
            Some(Configuration::None(true))
        ));
    }

    #[test]
    fn network_policy_revision_masks_use_service_field_names() {
        assert_eq!(
            network_policy_revision_update_mask(true, true, true, true),
            [
                "protected_transport_required",
                "trusted_ingress",
                "source_allowlist_cidrs",
                "probe_location_configuration_ref",
            ]
        );
        assert_eq!(
            network_policy_revision_update_mask(false, false, true, false),
            ["source_allowlist_cidrs"]
        );
    }
}
