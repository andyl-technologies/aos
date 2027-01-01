//! Domain-specific request validation and wire-spec builders for Hub network policies.

use anyhow::{Context as _, Result};
use aos_hub_client::hub_types;

use crate::cli::{HubNetworkPolicyAddPlanArgs, HubNetworkPolicyRevisePlanArgs};
use crate::commands::hub::input::{canonical_cidr, sorted_unique};

pub(super) fn network_policy_revision_update_mask(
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

pub(super) fn canonical_network_policy_kind(kind: &str) -> &str {
    match kind {
        "source-allowlist" => "source_allowlist",
        "trusted-ingress" => "trusted_ingress",
        other => other,
    }
}

pub(super) fn initial_network_policy_revision(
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

pub(super) fn build_network_policy_identity(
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

pub(super) fn build_trusted_ingress(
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

pub(super) fn build_revision_plan_request(
    args: &HubNetworkPolicyRevisePlanArgs,
) -> Result<hub_types::PlanNetworkPolicyRevisionRequest> {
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
        anyhow::bail!("--client-san and --clear-client-sans require --trusted-ingress mtls");
    }
    let trusted_ingress = build_trusted_ingress(args)?;
    let updates_trusted_ingress = trusted_ingress.is_some();
    Ok(hub_types::PlanNetworkPolicyRevisionRequest {
        boundary_id: args.boundary.clone(),
        spec: Some(hub_types::NetworkPolicyRevisionSpec {
            protected_transport_required: args.protected_transport.as_deref() == Some("required"),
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
        idempotency_key: args.request.resolved_idempotency_key(),
        update_mask: network_policy_revision_update_mask(
            args.protected_transport.is_some(),
            updates_trusted_ingress,
            !args.cidrs.is_empty() || args.clear_cidrs,
            args.probe_location.is_some() || args.clear_probe_location,
        ),
    })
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
