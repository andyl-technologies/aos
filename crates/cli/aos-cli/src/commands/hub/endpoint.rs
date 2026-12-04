//! Handles hub endpoint commands and their domain-specific request validation.

use crate::cli::{
    HubEndpointActivateCmd, HubEndpointAddCmd, HubEndpointCmd, HubEndpointGrantCmd,
    HubEndpointRemoveCmd, HubEndpointRevokeCmd, HubEndpointStageCmd,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_consumer_scope_mutation, apply_delete_topology_resource, plan_consumer_scope_mutation,
    plan_delete_topology_resource, topology_apply, topology_plan, topology_read,
    topology_stable_id,
};
use crate::commands::hub::organization::organization_scope_key;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};
use serde::Serialize;

fn endpoint_ingress_kind(value: &str) -> Result<i32> {
    let kind = match value {
        "hub" => hub_types::EndpointIngressKind::Hub,
        "external" => hub_types::EndpointIngressKind::External,
        "layer7" => hub_types::EndpointIngressKind::Layer7,
        _ => anyhow::bail!("endpoint ingress must be hub, external, or layer7"),
    };
    Ok(kind as i32)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndpointProbeIdentity<'a> {
    provider: &'a str,
    signer_secret_ref: &'a str,
    public_key: &'a str,
}

fn endpoint_probe_configuration(
    provider: Option<&str>,
    signer_secret_ref: Option<&str>,
    public_key: Option<&str>,
) -> Result<Option<String>> {
    match (provider, signer_secret_ref, public_key) {
        (Some(provider), Some(signer_secret_ref), Some(public_key)) => {
            let provider = provider.replace('-', "_");
            Ok(Some(serde_json::to_string(&EndpointProbeIdentity {
                provider: &provider,
                signer_secret_ref,
                public_key,
            })?))
        }
        (None, None, None) => Ok(None),
        _ => anyhow::bail!(
            "--probe-provider, --probe-signer-secret-ref, and --probe-public-key must be supplied together"
        ),
    }
}

fn parse_delivery_origin(value: &str) -> Result<(String, hub_types::EndpointHost, u32)> {
    let url = reqwest::Url::parse(value).context("parsing endpoint URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!("endpoint URLs require http or https");
    }
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        anyhow::bail!("endpoint URLs reject userinfo, query, and fragment components");
    }
    if url.path() != "/" && !url.path().is_empty() {
        anyhow::bail!("endpoint URLs contain only an origin; configure paths on routes");
    }
    let host_text = url.host_str().context("endpoint URL has no host")?;
    let ip_text = host_text
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host_text);
    let host = match ip_text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => {
            hub_types::endpoint_host::Host::Ipv4(address.octets().to_vec())
        }
        Ok(std::net::IpAddr::V6(address)) => {
            hub_types::endpoint_host::Host::Ipv6(address.octets().to_vec())
        }
        Err(_) => hub_types::endpoint_host::Host::DomainId(host_text.to_ascii_lowercase()),
    };
    let port = url
        .port_or_known_default()
        .context("endpoint URL scheme has no effective port")?;
    Ok((
        url.scheme().into(),
        hub_types::EndpointHost { host: Some(host) },
        u32::from(port),
    ))
}

/// Handles the hub endpoint command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn endpoint(printer: &Printer, command: &HubEndpointCmd) -> Result<()> {
    match command {
        HubEndpointCmd::List {
            access,
            org,
            include_granted,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListEndpointsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListEndpoints,
                &hub_types::ListTopologyResourcesRequest {
                    owner_scope_key: organization_scope_key(&client, org.as_deref()).await?,
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                    include_granted: *include_granted,
                },
            )
            .await
        }
        HubEndpointCmd::Show { access, endpoint } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::EndpointResponse>(
                printer,
                &client,
                HubTopologyMethod::GetEndpoint,
                &hub_types::GetTopologyResourceRequest {
                    stable_id: endpoint.clone(),
                },
            )
            .await
        }
        HubEndpointCmd::Generations {
            access,
            endpoint,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListEndpointGenerationsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListEndpointGenerations,
                &hub_types::ListEndpointGenerationsRequest {
                    endpoint_id: endpoint.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubEndpointCmd::Generation {
            access,
            endpoint,
            generation,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::EndpointGenerationResponse>(
                printer,
                &client,
                HubTopologyMethod::GetEndpointGeneration,
                &hub_types::GetEndpointGenerationRequest {
                    endpoint_id: endpoint.clone(),
                    generation: *generation,
                },
            )
            .await
        }
        HubEndpointCmd::Add { command } => match command {
            HubEndpointAddCmd::Plan(crate::cli::HubEndpointAddPlanArgs {
                request,
                origin,
                stable_id,
                org,
                acknowledge_cleartext,
                network_policy,
                ingress,
                listener_provider,
                listener_resource_id,
                tls_provider,
                certificate_ref,
                probe_provider,
                probe_signer_secret_ref,
                probe_public_key,
            }) => {
                let (scheme, mut host, effective_port) = parse_delivery_origin(origin)?;
                if scheme == "http" && !acknowledge_cleartext {
                    anyhow::bail!("http endpoints require --acknowledge-cleartext");
                }
                if scheme == "http" && (tls_provider.is_some() || certificate_ref.is_some()) {
                    anyhow::bail!("http endpoints reject TLS options");
                }
                if scheme == "https" && tls_provider.is_none() {
                    anyhow::bail!("https endpoints require --tls-provider");
                }
                if certificate_ref.is_some() && tls_provider.is_none() {
                    anyhow::bail!("--certificate-ref requires --tls-provider");
                }
                if tls_provider.as_deref() == Some("external") && certificate_ref.is_none() {
                    anyhow::bail!("external TLS requires --certificate-ref");
                }
                let tls = tls_provider
                    .as_ref()
                    .map(|provider| hub_types::TlsConfiguration {
                        provider: provider.clone(),
                        certificate_ref: certificate_ref.clone().unwrap_or_default(),
                        ..Default::default()
                    });
                let probe_configuration_ref = endpoint_probe_configuration(
                    Some(probe_provider),
                    Some(probe_signer_secret_ref),
                    Some(probe_public_key),
                )?
                .context("endpoint creation requires probe signing identity")?;
                let (boundary_id, boundary_revision) = network_policy
                    .rsplit_once('@')
                    .map(|(id, revision)| {
                        Ok::<_, anyhow::Error>((id.to_string(), revision.parse::<i64>()?))
                    })
                    .transpose()?
                    .unwrap_or_else(|| (network_policy.clone(), 0));
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                if let Some(hub_types::endpoint_host::Host::DomainId(hostname)) = host.host.as_mut()
                {
                    let response: hub_types::DomainResponse = client
                        .call_topology(
                            HubTopologyMethod::GetDomain,
                            &hub_types::GetTopologyResourceRequest {
                                stable_id: hostname.clone(),
                            },
                        )
                        .await
                        .with_context(|| format!("resolving endpoint domain '{hostname}'"))?;
                    *hostname = response
                        .domain
                        .context("the Hub returned no domain while resolving endpoint origin")?
                        .stable_id;
                }
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreateEndpoint,
                    &hub_types::PlanEndpointMutationRequest {
                        stable_id: topology_stable_id(stable_id.as_deref(), "delivery-endpoint"),
                        owner_scope_key: organization_scope_key(&client, org.as_deref()).await?,
                        scheme,
                        host: Some(host),
                        effective_port,
                        network_policy_id: boundary_id,
                        revision: Some(hub_types::EndpointRevisionSpec {
                            boundary_revision,
                            ingress_kind: endpoint_ingress_kind(ingress)?,
                            listener_configuration_ref: format!(
                                "{listener_provider}:{listener_resource_id}"
                            ),
                            tls,
                            probe_configuration_ref,
                        }),
                        idempotency_key: request.idempotency_key.clone(),
                        ..Default::default()
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubEndpointAddCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::EndpointResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::CreateEndpoint,
                    apply,
                    |plan_id, idempotency_key, confirmation_hash| {
                        hub_types::ApplyEndpointMutationRequest {
                            plan_id: plan_id.into(),
                            idempotency_key: idempotency_key.into(),
                            confirmation_hash: confirmation_hash.into(),
                        }
                    },
                )
                .await
            }
        },
        HubEndpointCmd::Stage { command } => match command {
            HubEndpointStageCmd::Plan(crate::cli::HubEndpointStagePlanArgs {
                request,
                endpoint,
                ingress,
                boundary_revision,
                listener_provider,
                listener_resource_id,
                tls_provider,
                certificate_ref,
                probe_provider,
                probe_signer_secret_ref,
                probe_public_key,
                if_version,
            }) => {
                if ingress.is_none()
                    && boundary_revision.is_none()
                    && listener_provider.is_none()
                    && listener_resource_id.is_none()
                    && tls_provider.is_none()
                    && certificate_ref.is_none()
                    && probe_provider.is_none()
                    && probe_signer_secret_ref.is_none()
                    && probe_public_key.is_none()
                {
                    anyhow::bail!("endpoint stage requires at least one changed field");
                }
                let listener_configuration_ref = match (listener_provider, listener_resource_id) {
                    (Some(provider), Some(resource)) => format!("{provider}:{resource}"),
                    (Some(_), None) | (None, Some(_)) => anyhow::bail!(
                        "--listener-provider and --listener-resource-id must be supplied together"
                    ),
                    (None, None) => String::new(),
                };
                if certificate_ref.is_some() && tls_provider.is_none() {
                    anyhow::bail!("--certificate-ref requires --tls-provider");
                }
                if tls_provider.as_deref() == Some("external") && certificate_ref.is_none() {
                    anyhow::bail!("external TLS requires --certificate-ref");
                }
                let tls = tls_provider
                    .as_ref()
                    .map(|provider| hub_types::TlsConfiguration {
                        provider: provider.clone(),
                        certificate_ref: certificate_ref.clone().unwrap_or_default(),
                        ..Default::default()
                    });
                let probe_configuration_ref = endpoint_probe_configuration(
                    probe_provider.as_deref(),
                    probe_signer_secret_ref.as_deref(),
                    probe_public_key.as_deref(),
                )?;
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanStageEndpointGeneration,
                    &hub_types::PlanStageEndpointGenerationRequest {
                        endpoint_id: endpoint.clone(),
                        revision: Some(hub_types::EndpointRevisionSpec {
                            boundary_revision: boundary_revision
                                .map(i64::try_from)
                                .transpose()?
                                .unwrap_or_default(),
                            ingress_kind: ingress
                                .as_deref()
                                .map(endpoint_ingress_kind)
                                .transpose()?
                                .unwrap_or_default(),
                            listener_configuration_ref,
                            tls,
                            probe_configuration_ref: probe_configuration_ref
                                .clone()
                                .unwrap_or_default(),
                        }),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                        update_mask: [
                            boundary_revision
                                .as_ref()
                                .map(|_| "revision.boundary_revision"),
                            ingress.as_ref().map(|_| "revision.ingress_kind"),
                            listener_provider
                                .as_ref()
                                .map(|_| "revision.listener_configuration_ref"),
                            tls_provider.as_ref().map(|_| "revision.tls"),
                            probe_configuration_ref
                                .as_ref()
                                .map(|_| "revision.probe_configuration_ref"),
                        ]
                        .into_iter()
                        .flatten()
                        .map(str::to_string)
                        .collect(),
                        carry_forward_consumer_scopes: Vec::new(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubEndpointStageCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::EndpointGenerationResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::StageEndpointGeneration,
                    apply,
                    |plan_id, idempotency_key, confirmation_hash| {
                        hub_types::ApplyEndpointGenerationRequest {
                            plan_id: plan_id.into(),
                            idempotency_key: idempotency_key.into(),
                            confirmation_hash: confirmation_hash.into(),
                        }
                    },
                )
                .await
            }
        },
        HubEndpointCmd::Activate { command } => match command {
            HubEndpointActivateCmd::Plan(crate::cli::HubEndpointActivatePlanArgs {
                request,
                endpoint,
                generation,
                if_version,
            }) => {
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanActivateEndpointGeneration,
                    &hub_types::PlanActivateEndpointGenerationRequest {
                        endpoint_id: endpoint.clone(),
                        generation: *generation,
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubEndpointActivateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::EndpointResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::ActivateEndpointGeneration,
                    apply,
                    |plan_id, idempotency_key, confirmation_hash| {
                        hub_types::ApplyEndpointGenerationRequest {
                            plan_id: plan_id.into(),
                            idempotency_key: idempotency_key.into(),
                            confirmation_hash: confirmation_hash.into(),
                        }
                    },
                )
                .await
            }
        },
        HubEndpointCmd::Grant { command } => match command {
            HubEndpointGrantCmd::Plan(crate::cli::HubEndpointGrantPlanArgs {
                request,
                endpoint,
                consumer_scope,
                if_version,
                pin_resolution_file,
            }) => {
                plan_consumer_scope_mutation(
                    printer,
                    request,
                    "endpoint",
                    endpoint,
                    0,
                    consumer_scope,
                    if_version.as_deref(),
                    pin_resolution_file.as_deref(),
                    HubTopologyMethod::PlanGrantEndpointScope,
                )
                .await
            }
            HubEndpointGrantCmd::Apply(apply) => {
                apply_consumer_scope_mutation(printer, apply, HubTopologyMethod::GrantEndpointScope)
                    .await
            }
        },
        HubEndpointCmd::Revoke { command } => match command {
            HubEndpointRevokeCmd::Plan(crate::cli::HubEndpointRevokePlanArgs {
                request,
                endpoint,
                consumer_scope,
                if_version,
                pin_resolution_file,
            }) => {
                plan_consumer_scope_mutation(
                    printer,
                    request,
                    "endpoint",
                    endpoint,
                    0,
                    consumer_scope,
                    if_version.as_deref(),
                    pin_resolution_file.as_deref(),
                    HubTopologyMethod::PlanRevokeEndpointScope,
                )
                .await
            }
            HubEndpointRevokeCmd::Apply(apply) => {
                apply_consumer_scope_mutation(
                    printer,
                    apply,
                    HubTopologyMethod::RevokeEndpointScope,
                )
                .await
            }
        },
        HubEndpointCmd::Remove { command } => match command {
            HubEndpointRemoveCmd::Plan(crate::cli::HubEndpointRemovePlanArgs {
                request,
                endpoint,
                if_version,
            }) => {
                plan_delete_topology_resource(
                    printer,
                    request,
                    endpoint,
                    if_version,
                    HubTopologyMethod::PlanDeleteEndpoint,
                )
                .await
            }
            HubEndpointRemoveCmd::Apply(apply) => {
                apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteEndpoint)
                    .await
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_probe_configuration_is_complete_and_canonical() {
        assert_eq!(
            endpoint_probe_configuration(
                Some("worker-secret"),
                Some("endpoint-v1"),
                Some("public-key"),
            )
            .unwrap()
            .as_deref(),
            Some(
                r#"{"provider":"worker_secret","signerSecretRef":"endpoint-v1","publicKey":"public-key"}"#
            )
        );
        assert!(endpoint_probe_configuration(Some("external"), None, None).is_err());
        assert_eq!(
            endpoint_probe_configuration(None, None, None).unwrap(),
            None
        );
    }

    #[test]
    fn endpoint_ingress_is_a_closed_wire_enum() {
        assert_eq!(
            endpoint_ingress_kind("hub").unwrap(),
            hub_types::EndpointIngressKind::Hub as i32
        );
        assert!(endpoint_ingress_kind("unknown").is_err());
    }

    #[test]
    fn endpoint_parser_rejects_non_origin_and_non_http_urls() {
        assert!(parse_delivery_origin("ftp://cache.example").is_err());
        assert!(parse_delivery_origin("https://cache.example/path").is_err());
        assert!(parse_delivery_origin("https://user@cache.example").is_err());
        assert!(parse_delivery_origin("https://cache.example").is_ok());
    }
}
