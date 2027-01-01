//! Handles hub signing key commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubPaginationArgs, HubSigningKeyCmd, HubSigningKeyEnrollCmd,
    HubSigningKeyRetireCmd, HubSigningKeyRotateCmd, HubSigningKeyUsageCmd,
};
use crate::commands::hub::mutation::{run_apply, run_plan, run_read};
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub signing key command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn signing_key(printer: &Printer, command: &HubSigningKeyCmd) -> Result<()> {
    match command {
        HubSigningKeyCmd::List {
            access,
            scope,
            pagination,
        } => signing_key_list(printer, access, scope, pagination).await,
        HubSigningKeyCmd::Show {
            access,
            scope,
            name,
        } => signing_key_show(printer, access, scope, name).await,
        HubSigningKeyCmd::Enroll { command } => signing_key_enroll(printer, command).await,
        HubSigningKeyCmd::Rotate { command } => signing_key_rotate(printer, command).await,
        HubSigningKeyCmd::Retire { command } => signing_key_retire(printer, command).await,
        HubSigningKeyCmd::Usage { command } => signing_key_usage(printer, command).await,
    }
}

async fn signing_key_list(
    printer: &Printer,
    access: &HubAccessArgs,
    scope: &str,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    run_read::<_, hub_types::ListSigningKeysResponse>(
        printer,
        access,
        HubTopologyMethod::ListSigningKeys,
        &hub_types::ListSigningKeysRequest {
            scope_key: scope.to_owned(),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn signing_key_show(
    printer: &Printer,
    access: &HubAccessArgs,
    scope: &str,
    name: &str,
) -> Result<()> {
    run_read::<_, hub_types::SigningKeyResponse>(
        printer,
        access,
        HubTopologyMethod::GetSigningKey,
        &hub_types::GetSigningKeyRequest {
            scope_key: scope.to_owned(),
            name: name.to_owned(),
        },
    )
    .await
}

async fn signing_key_enroll(printer: &Printer, command: &HubSigningKeyEnrollCmd) -> Result<()> {
    match command {
        HubSigningKeyEnrollCmd::Plan {
            request,
            scope,
            name,
            public_key_file,
            public_key_fingerprint,
            custody,
        } => {
            let public_key = read_signing_public_key(public_key_file)?;
            run_plan(
                printer,
                request,
                HubTopologyMethod::PlanEnrollSigningKey,
                &hub_types::PlanSigningKeyMutationRequest {
                    scope_key: scope.clone(),
                    name: name.clone(),
                    public_key,
                    public_key_fingerprint: public_key_fingerprint.clone(),
                    custody: custody.clone(),
                    expected_resource_version: String::new(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubSigningKeyEnrollCmd::Apply(apply) => {
            run_apply::<hub_types::ApplyTopologyPlanRequest, hub_types::SigningKeyResponse>(
                printer,
                apply,
                HubTopologyMethod::EnrollSigningKey,
            )
            .await
        }
    }
}

async fn signing_key_rotate(printer: &Printer, command: &HubSigningKeyRotateCmd) -> Result<()> {
    match command {
        HubSigningKeyRotateCmd::Plan {
            request,
            scope,
            name,
            public_key_file,
            public_key_fingerprint,
            custody,
            if_version,
        } => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "signing key rotate requires a non-empty --if-version"
            );
            let public_key = read_signing_public_key(public_key_file)?;
            run_plan(
                printer,
                request,
                HubTopologyMethod::PlanRotateSigningKey,
                &hub_types::PlanSigningKeyMutationRequest {
                    scope_key: scope.clone(),
                    name: name.clone(),
                    public_key,
                    public_key_fingerprint: public_key_fingerprint.clone(),
                    custody: custody.clone(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubSigningKeyRotateCmd::Apply(apply) => {
            run_apply::<hub_types::ApplyTopologyPlanRequest, hub_types::SigningKeyResponse>(
                printer,
                apply,
                HubTopologyMethod::RotateSigningKey,
            )
            .await
        }
    }
}

async fn signing_key_retire(printer: &Printer, command: &HubSigningKeyRetireCmd) -> Result<()> {
    match command {
        HubSigningKeyRetireCmd::Plan {
            request,
            scope,
            name,
            if_version,
        } => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "signing key retire requires a non-empty --if-version"
            );
            run_plan(
                printer,
                request,
                HubTopologyMethod::PlanRetireSigningKey,
                &hub_types::PlanRetireSigningKeyRequest {
                    scope_key: scope.clone(),
                    name: name.clone(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubSigningKeyRetireCmd::Apply(apply) => {
            run_apply::<hub_types::ApplyTopologyPlanRequest, hub_types::SigningKeyResponse>(
                printer,
                apply,
                HubTopologyMethod::RetireSigningKey,
            )
            .await
        }
    }
}

async fn signing_key_usage(printer: &Printer, command: &HubSigningKeyUsageCmd) -> Result<()> {
    match command {
        HubSigningKeyUsageCmd::Show {
            access,
            consumer,
            purpose,
        } => {
            run_read::<_, hub_types::SigningKeyUsageResponse>(
                printer,
                access,
                HubTopologyMethod::GetSigningKeyUsage,
                &hub_types::GetSigningKeyUsageRequest {
                    consumer_stable_id: consumer.clone(),
                    purpose: signing_purpose(purpose)?.to_string(),
                },
            )
            .await
        }
        HubSigningKeyUsageCmd::Plan {
            request,
            consumer,
            purpose,
            signing_key,
            generation,
            state,
            if_version,
        } => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "signing key usage update requires a non-empty --if-version"
            );
            run_plan(
                printer,
                request,
                HubTopologyMethod::PlanSetSigningKeyUsage,
                &hub_types::PlanSigningKeyUsageRequest {
                    consumer_stable_id: consumer.clone(),
                    purpose: signing_purpose(purpose)?.to_string(),
                    signing_key_stable_id: signing_key.clone(),
                    signing_key_generation: generation.get(),
                    state: state.clone(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubSigningKeyUsageCmd::Apply(apply) => {
            run_apply::<hub_types::ApplyTopologyPlanRequest, hub_types::SigningKeyUsageResponse>(
                printer,
                apply,
                HubTopologyMethod::SetSigningKeyUsage,
            )
            .await
        }
    }
}

fn signing_purpose(value: &str) -> Result<&'static str> {
    match value {
        "registry-publication" => Ok("registry_publication"),
        "nar-info" => Ok("narinfo"),
        "channel-frontier" => Ok("channel_frontier"),
        other => anyhow::bail!("unsupported signing purpose '{other}'"),
    }
}

/// Maximum accepted size for a signing public key file (64 KiB).
const MAX_SIGNING_PUBLIC_KEY_BYTES: u64 = 64 * 1024;

fn read_signing_public_key(path: &std::path::Path) -> Result<String> {
    let bytes = crate::commands::input::read_bounded_file(
        path,
        MAX_SIGNING_PUBLIC_KEY_BYTES,
        "signing public key",
    )?;
    let public_key = String::from_utf8(bytes)
        .with_context(|| format!("signing public key {} is not valid UTF-8", path.display()))?;
    anyhow::ensure!(!public_key.is_empty(), "signing public-key file is empty");
    Ok(public_key)
}
