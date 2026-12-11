//! Handles hub binding commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubBindingCmd, HubBindingCreateCmd, HubBindingCreatePlanArgs,
    HubBindingCredentialCmd, HubBindingCredentialRotateCmd, HubBindingCredentialRotatePlanArgs,
    HubBindingCredentialSetCmd, HubBindingCredentialSetPlanArgs, HubBindingCredentialValidateCmd,
    HubBindingCredentialValidatePlanArgs, HubBindingDeleteCmd, HubBindingDeletePlanArgs,
    HubBindingGrantCmd, HubBindingGrantPlanArgs, HubBindingRevokeCmd, HubBindingRevokePlanArgs,
    HubBindingWriteRevisionCmd, HubPaginationArgs,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    ConsumerScopeMutationPlan, apply_consumer_scope_mutation, apply_delete_topology_resource,
    plan_consumer_scope_mutation, plan_delete_topology_resource, topology_apply,
    topology_operation_apply, topology_plan, topology_read, topology_stable_id,
};
use crate::commands::hub::organization::organization_scope_key;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, hub_rpc as HubTopologyMethod, hub_types};

/// Parses a binding reference into organization and binding components.
///
/// # Errors
///
/// Returns an error if the binding reference is malformed.
pub(super) fn parse_binding_ref(value: &str) -> Result<hub_types::BindingRef> {
    let target = if value == "instance:default" {
        hub_types::binding_ref::Target::InstanceDefault(true)
    } else {
        let (org_slug, name) = value
            .split_once(':')
            .or_else(|| value.split_once('/'))
            .context("organization binding refs use <org>:<name>")?;
        hub_types::binding_ref::Target::Organization(hub_types::OrganizationBindingRef {
            org_slug: org_slug.into(),
            name: name.into(),
        })
    };
    Ok(hub_types::BindingRef {
        target: Some(target),
    })
}

fn binding_reference_requires_resolution(reference: &str) -> bool {
    !reference.starts_with("storage-binding:") && reference.contains([':', '/'])
}

async fn binding_grant_stable_id(client: &HubClient, reference: &str) -> Result<String> {
    if !binding_reference_requires_resolution(reference) {
        return Ok(reference.to_string());
    }
    let response: hub_types::GetBindingResponse = client
        .call_topology(
            HubTopologyMethod::GetBinding,
            &hub_types::GetBindingRequest {
                binding: Some(parse_binding_ref(reference)?),
            },
        )
        .await?;
    Ok(response
        .binding
        .context("Hub returned no binding for the canonical reference")?
        .stable_id)
}

fn parse_storage_endpoint(value: &str) -> Result<hub_types::StorageEndpoint> {
    let url = reqwest::Url::parse(value).context("parsing storage endpoint URL")?;
    if url.scheme() != "https" {
        anyhow::bail!("object-storage endpoints require https");
    }
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        anyhow::bail!("object-storage endpoint URLs contain only an https origin");
    }
    let host_text = url.host_str().context("storage endpoint URL has no host")?;
    let ip_text = host_text
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host_text);
    let host = match ip_text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => {
            hub_types::storage_endpoint::Host::Ipv4(address.octets().to_vec())
        }
        Ok(std::net::IpAddr::V6(address)) => {
            hub_types::storage_endpoint::Host::Ipv6(address.octets().to_vec())
        }
        Err(_) => hub_types::storage_endpoint::Host::DnsName(host_text.to_ascii_lowercase()),
    };
    let port = url
        .port_or_known_default()
        .context("storage endpoint URL scheme has no effective port")?;
    Ok(hub_types::StorageEndpoint {
        scheme: url.scheme().into(),
        host: Some(host),
        port: u32::from(port),
    })
}

/// Handles `aos hub binding …`.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn binding(printer: &Printer, command: &HubBindingCmd) -> Result<()> {
    match command {
        HubBindingCmd::List {
            access,
            org,
            include_granted,
            pagination,
        } => {
            binding_list(
                printer,
                access,
                org.as_deref(),
                *include_granted,
                pagination,
            )
            .await
        }
        HubBindingCmd::Show {
            access,
            binding_ref,
        } => binding_show(printer, access, binding_ref).await,
        HubBindingCmd::Create { command } => binding_create(printer, command).await,
        HubBindingCmd::Credential { command } => binding_credential(printer, command).await,
        HubBindingCmd::WriteRevision { command } => binding_write_revision(printer, command).await,
        HubBindingCmd::Grant { command } => binding_grant(printer, command).await,
        HubBindingCmd::Revoke { command } => binding_revoke(printer, command).await,
        HubBindingCmd::Delete { command } => binding_delete(printer, command).await,
    }
}

async fn binding_list(
    printer: &Printer,
    access: &HubAccessArgs,
    org: Option<&str>,
    include_granted: bool,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListBindingsResponse>(
        printer,
        &client,
        HubTopologyMethod::ListBindings,
        &hub_types::ListBindingsRequest {
            owner_scope_key: organization_scope_key(&client, org).await?,
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
            include_granted,
        },
    )
    .await
}

async fn binding_show(printer: &Printer, access: &HubAccessArgs, binding_ref: &str) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::GetBindingResponse>(
        printer,
        &client,
        HubTopologyMethod::GetBinding,
        &hub_types::GetBindingRequest {
            binding: Some(parse_binding_ref(binding_ref)?),
        },
    )
    .await
}

fn build_binding_provider(
    args: &HubBindingCreatePlanArgs,
) -> Result<hub_types::binding_spec::Provider> {
    match args.kind.as_str() {
        "local-fs" => {
            if args.root.is_none() {
                anyhow::bail!("local-fs bindings require --root");
            }
            if args.bucket.is_some()
                || args.prefix.is_some()
                || args.endpoint.is_some()
                || args.region.is_some()
                || args.access_mode.is_some()
                || args.bucket_binding.is_some()
            {
                anyhow::bail!("local-fs bindings reject object-storage options");
            }
        }
        "s3" | "r2" => {
            if args.root.is_some() || args.bucket_binding.is_some() {
                anyhow::bail!("s3/r2 bindings reject --root and --bucket-binding");
            }
            if args.bucket.is_none()
                || args.endpoint.is_none()
                || args.region.is_none()
                || args.access_mode.is_none()
            {
                anyhow::bail!(
                    "s3/r2 bindings require --bucket, --endpoint, --region, and --access"
                );
            }
        }
        "deployment-r2" => {
            if args.bucket_binding.is_none() {
                anyhow::bail!("deployment-r2 bindings require --bucket-binding");
            }
            if args.root.is_some()
                || args.bucket.is_some()
                || args.prefix.is_some()
                || args.endpoint.is_some()
                || args.region.is_some()
                || args.access_mode.is_some()
            {
                anyhow::bail!("deployment-r2 bindings reject filesystem and HTTP provider options");
            }
        }
        kind => anyhow::bail!("unsupported binding kind '{kind}'"),
    }

    let parsed_endpoint = args
        .endpoint
        .as_deref()
        .map(parse_storage_endpoint)
        .transpose()?;
    match args.kind.as_str() {
        "local-fs" => Ok(hub_types::binding_spec::Provider::LocalFilesystem(
            hub_types::LocalFilesystemStorageProvider {
                root_path: args.root.clone().unwrap_or_default(),
            },
        )),
        "s3" => Ok(hub_types::binding_spec::Provider::S3(
            hub_types::S3StorageProvider {
                bucket: args.bucket.clone().unwrap_or_default(),
                prefix: args.prefix.clone().unwrap_or_default(),
                endpoint: parsed_endpoint,
                signing_region: args.region.clone().unwrap_or_default(),
                access_mode: args.access_mode.clone().unwrap_or_default(),
            },
        )),
        "r2" => Ok(hub_types::binding_spec::Provider::R2(
            hub_types::R2StorageProvider {
                bucket: args.bucket.clone().unwrap_or_default(),
                prefix: args.prefix.clone().unwrap_or_default(),
                endpoint: parsed_endpoint,
                signing_region: args.region.clone().unwrap_or_default(),
                access_mode: args.access_mode.clone().unwrap_or_default(),
            },
        )),
        "deployment-r2" => Ok(hub_types::binding_spec::Provider::DeploymentR2(
            hub_types::DeploymentR2StorageProvider {
                bucket_binding: args.bucket_binding.clone().unwrap_or_default(),
            },
        )),
        other => anyhow::bail!("unsupported binding kind '{other}'"),
    }
}

async fn binding_create(printer: &Printer, command: &HubBindingCreateCmd) -> Result<()> {
    match command {
        HubBindingCreateCmd::Plan(args) => {
            let provider = build_binding_provider(args)?;
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateBinding,
                &hub_types::PlanBindingMutationRequest {
                    stable_id: topology_stable_id(args.stable_id.as_deref(), "storage-binding"),
                    owner_scope_key: organization_scope_key(&client, args.org.as_deref()).await?,
                    spec: Some(hub_types::BindingSpec {
                        name: args.name.clone(),
                        provider: Some(provider),
                    }),
                    idempotency_key: args.request.idempotency_key.clone(),
                    expected_resource_version: args.if_version.clone().unwrap_or_default(),
                    ..Default::default()
                },
                &args.request.idempotency_key,
            )
            .await
        }
        HubBindingCreateCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::BindingResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CreateBinding,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyBindingMutationRequest {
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

async fn binding_grant(printer: &Printer, command: &HubBindingGrantCmd) -> Result<()> {
    match command {
        HubBindingGrantCmd::Plan(HubBindingGrantPlanArgs {
            request,
            binding_ref,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let binding_stable_id = binding_grant_stable_id(&client, binding_ref).await?;
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "binding",
                    resource_id: &binding_stable_id,
                    resource_generation: 0,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanGrantBindingScope,
            )
            .await
        }
        HubBindingGrantCmd::Apply(apply) => {
            apply_consumer_scope_mutation(printer, apply, HubTopologyMethod::GrantBindingScope)
                .await
        }
    }
}

async fn binding_revoke(printer: &Printer, command: &HubBindingRevokeCmd) -> Result<()> {
    match command {
        HubBindingRevokeCmd::Plan(HubBindingRevokePlanArgs {
            request,
            binding_ref,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let binding_stable_id = binding_grant_stable_id(&client, binding_ref).await?;
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "binding",
                    resource_id: &binding_stable_id,
                    resource_generation: 0,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanRevokeBindingScope,
            )
            .await
        }
        HubBindingRevokeCmd::Apply(apply) => {
            apply_consumer_scope_mutation(printer, apply, HubTopologyMethod::RevokeBindingScope)
                .await
        }
    }
}

async fn binding_delete(printer: &Printer, command: &HubBindingDeleteCmd) -> Result<()> {
    match command {
        HubBindingDeleteCmd::Plan(HubBindingDeletePlanArgs {
            request,
            binding_ref,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                binding_ref,
                if_version,
                HubTopologyMethod::PlanDeleteBinding,
            )
            .await
        }
        HubBindingDeleteCmd::Apply(apply) => {
            apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteBinding).await
        }
    }
}

async fn binding_credential(printer: &Printer, command: &HubBindingCredentialCmd) -> Result<()> {
    match command {
        HubBindingCredentialCmd::Set { command } => binding_credential_set(printer, command).await,
        HubBindingCredentialCmd::Rotate { command } => {
            binding_credential_rotate(printer, command).await
        }
        HubBindingCredentialCmd::Validate { command } => {
            binding_credential_validate(printer, command).await
        }
    }
}

async fn binding_credential_set(
    printer: &Printer,
    command: &HubBindingCredentialSetCmd,
) -> Result<()> {
    match command {
        HubBindingCredentialSetCmd::Plan(HubBindingCredentialSetPlanArgs {
            request,
            binding_ref,
            purpose,
            secret_version_ref,
            credential_fingerprint,
            if_version,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanSetBindingCredential,
                &hub_types::PlanBindingCredentialRequest {
                    binding_id: binding_ref.clone(),
                    purpose: purpose.clone(),
                    secret_version_ref: secret_version_ref.clone(),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                    expected_current_generation: 0,
                    credential_fingerprint: credential_fingerprint.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubBindingCredentialSetCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::BindingCredentialResponse, _>(
                printer,
                &client,
                HubTopologyMethod::SetBindingCredential,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyBindingCredentialRequest {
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

async fn binding_credential_rotate(
    printer: &Printer,
    command: &HubBindingCredentialRotateCmd,
) -> Result<()> {
    match command {
        HubBindingCredentialRotateCmd::Plan(HubBindingCredentialRotatePlanArgs {
            request,
            binding_ref,
            purpose,
            from_generation,
            secret_version_ref,
            credential_fingerprint,
            if_version,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanRotateBindingCredential,
                &hub_types::PlanBindingCredentialRequest {
                    binding_id: binding_ref.clone(),
                    purpose: purpose.clone(),
                    secret_version_ref: secret_version_ref.clone(),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                    expected_current_generation: i64::try_from(*from_generation)?,
                    credential_fingerprint: credential_fingerprint.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubBindingCredentialRotateCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::BindingCredentialResponse, _>(
                printer,
                &client,
                HubTopologyMethod::RotateBindingCredential,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyBindingCredentialRequest {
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

async fn binding_credential_validate(
    printer: &Printer,
    command: &HubBindingCredentialValidateCmd,
) -> Result<()> {
    match command {
        HubBindingCredentialValidateCmd::Plan(HubBindingCredentialValidatePlanArgs {
            request,
            binding_ref,
            purpose,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "binding credential validation requires a non-empty --if-version"
            );
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanValidateBindingCredential,
                &hub_types::PlanValidateBindingCredentialRequest {
                    binding_id: binding_ref.clone(),
                    purpose: purpose.clone().unwrap_or_default(),
                    generation: 0,
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.idempotency_key.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubBindingCredentialValidateCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(
                printer,
                &client,
                HubTopologyMethod::ValidateBindingCredential,
                apply,
            )
            .await
        }
    }
}

async fn binding_write_revision(
    printer: &Printer,
    command: &HubBindingWriteRevisionCmd,
) -> Result<()> {
    match command {
        HubBindingWriteRevisionCmd::List {
            access,
            binding_ref,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListBindingWriteRevisionsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListBindingWriteRevisions,
                &hub_types::ListBindingWriteRevisionsRequest {
                    binding: Some(parse_binding_ref(binding_ref)?),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubBindingWriteRevisionCmd::Show {
            access,
            binding_ref,
            revision,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::BindingWriteRevisionResponse>(
                printer,
                &client,
                HubTopologyMethod::GetBindingWriteRevision,
                &hub_types::GetBindingWriteRevisionRequest {
                    binding: Some(parse_binding_ref(binding_ref)?),
                    revision: i64::try_from(*revision)?,
                },
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_binding_ids_do_not_require_human_reference_resolution() {
        assert!(!binding_reference_requires_resolution(
            "storage-binding:0123456789abcdef0123456789abcdef"
        ));
        assert!(binding_reference_requires_resolution("operations:archive"));
        assert!(binding_reference_requires_resolution("operations/archive"));
        assert!(!binding_reference_requires_resolution("operator-chosen"));
    }
}
