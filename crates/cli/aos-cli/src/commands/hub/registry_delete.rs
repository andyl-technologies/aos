//! Plans and applies reviewed registry deletion and follows its operation.
//!
//! Planning prints the Hub's exact deletion readiness: the operator blockers
//! that refuse the apply, or the steps the deletion operation performs itself.
//! Applying starts one self-driving operation; `--wait` follows it through
//! long-polling watches until it is terminal. Machine output for a waited
//! deletion is one envelope whose `deletion` field is the parsed operation
//! detail, including the structured blocker breakdown:
//!
//! ```text
//! {"schema_version":"aos.hub.cli/v1","kind":"registry_deletion",
//!  "data":{"operation":{},"deletion":{"phase":"deleted","readiness":{
//!    "verdict":"automatic","blockers":{"repositories":"0"}}}}}
//! ```

use crate::cli::{HubRegistryDeleteCmd, HubReviewedOperationApplyArgs, HubReviewedPlanArgs};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_duration_seconds;
use crate::commands::hub::mutation::confirm_destructive;
use crate::commands::hub::output::{print_hub_json, print_topology_message, snake_case_json};
use anyhow::{Context as _, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_hub_client::{HubClient, hub_rpc as HubTopologyMethod, hub_types};

/// Longest single watch request; the Hub answers earlier on any change.
const WATCH_SECONDS: i64 = 30;

/// Handles `aos hub registry delete {plan, apply}`.
///
/// # Errors
///
/// Returns an error if credential resolution or a Hub call fails, the apply
/// is refused, or a waited operation does not succeed.
pub(super) async fn delete_registry(
    printer: &Printer,
    command: &HubRegistryDeleteCmd,
) -> Result<()> {
    match command {
        HubRegistryDeleteCmd::Plan(crate::cli::HubRegistryDeletePlanArgs {
            request,
            registry,
            if_version,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            plan_registry_deletion(printer, &client, request, registry, if_version.as_deref()).await
        }
        HubRegistryDeleteCmd::Apply(apply) => apply_registry_deletion(printer, apply).await,
    }
}

async fn apply_registry_deletion(
    printer: &Printer,
    apply: &HubReviewedOperationApplyArgs,
) -> Result<()> {
    let client = hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
    if !confirm_destructive(apply.apply.yes, "reviewed registry deletion")? {
        printer.info("registry deletion cancelled");
        return Ok(());
    }
    let response: hub_types::OperationResponse = client
        .call_topology(
            HubTopologyMethod::DeleteRegistry,
            &hub_types::ApplyDeleteTopologyResourceRequest {
                plan_id: apply.apply.plan_id.clone(),
                idempotency_key: apply.apply.resolved_idempotency_key(),
                confirmation_hash: apply.apply.confirm_hash.clone(),
            },
        )
        .await?;
    if !apply.operation.wait {
        print_topology_message(printer, &response)?;
        if let Some(started) = response.operation.as_ref() {
            printer.info(&format!(
                "follow it with: aos hub operation watch {}",
                started.operation_id
            ));
        }
        return Ok(());
    }
    let operation_id = response
        .operation
        .as_ref()
        .context("the Hub returned a deletion response without an operation")?
        .operation_id
        .clone();
    wait_for_registry_deletion(
        printer,
        &client,
        &operation_id,
        apply.operation.timeout.as_deref(),
    )
    .await
}

async fn plan_registry_deletion(
    printer: &Printer,
    client: &HubClient,
    request: &HubReviewedPlanArgs,
    registry: &str,
    if_version: Option<&str>,
) -> Result<()> {
    let planned: hub_types::RegistryDeletePlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanDeleteRegistry,
            &hub_types::PlanDeleteTopologyResourceRequest {
                stable_id: registry.into(),
                expected_resource_version: if_version.map(str::to_string),
                idempotency_key: request.resolved_idempotency_key(),
            },
        )
        .await?;
    let _plan = planned
        .plan
        .as_ref()
        .context("the Hub returned a deletion plan response without a plan")?;
    print_topology_message(printer, &planned)?;
    if printer.mode() == OutputMode::Json {
        return Ok(());
    }

    if let Some(readiness) = planned.readiness.as_ref() {
        print_readiness(printer, readiness);
    }
    Ok(())
}

/// Prints the readiness verdict and its reasons or automatic steps.
fn print_readiness(printer: &Printer, readiness: &hub_types::RegistryDeletionReadiness) {
    printer.info(&format!("deletion readiness: {}", readiness.verdict));
    for reason in &readiness.blocking_reasons {
        printer.warning(&format!("blocked: {reason}"));
    }
    for step in &readiness.automatic_steps {
        printer.info(&format!("the operation will {step}"));
    }
}

/// Follows a deletion operation until it is terminal.
async fn wait_for_registry_deletion(
    printer: &Printer,
    client: &HubClient,
    operation_id: &str,
    timeout: Option<&str>,
) -> Result<()> {
    let total_timeout = timeout
        .map(|value| parse_duration_seconds(value, "--timeout"))
        .transpose()?;
    let started = std::time::Instant::now();
    let mut after_resource_version = String::new();
    let mut last_progress = String::new();
    loop {
        let elapsed = i64::try_from(started.elapsed().as_secs()).unwrap_or(i64::MAX);
        let remaining = total_timeout.map(|seconds| seconds.saturating_sub(elapsed));
        if remaining == Some(0) {
            anyhow::bail!("timed out waiting for registry deletion operation '{operation_id}'");
        }

        // The watch long-polls on the Hub and returns as soon as the
        // operation's resource version changes, so no client sleep is needed.
        let response: hub_types::WatchOperationResponse = client
            .call_topology(
                HubTopologyMethod::WatchOperation,
                &hub_types::WatchOperationRequest {
                    operation_id: operation_id.into(),
                    after_resource_version: after_resource_version.clone(),
                    timeout_seconds: remaining.unwrap_or(WATCH_SECONDS).min(WATCH_SECONDS),
                },
            )
            .await?;
        let detail = response
            .operation
            .as_ref()
            .context("the Hub returned a watch response without operation detail")?;
        after_resource_version.clone_from(&detail.resource_version);
        let deletion = parse_deletion_detail(&detail.detail_json);

        let progress = format!(
            "{}: {}",
            deletion["phase"].as_str().unwrap_or("pending"),
            deletion["message"].as_str().unwrap_or_default()
        );
        if printer.mode() != OutputMode::Json && progress != last_progress {
            printer.info(&format!("registry deletion {progress}"));
            last_progress = progress;
        }
        if response.terminal {
            return finish_deletion(printer, detail, deletion);
        }
    }
}

/// Reports a terminal deletion operation and maps failure to an error.
fn finish_deletion(
    printer: &Printer,
    detail: &hub_types::OperationDetail,
    deletion: serde_json::Value,
) -> Result<()> {
    let state = detail
        .operation
        .as_ref()
        .map(|operation| operation.state.clone())
        .unwrap_or_default();
    let blocking_reasons = deletion["readiness"]["blockingReasons"]
        .as_array()
        .map(|reasons| {
            reasons
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let summary = snake_case_json(serde_json::json!({
        "operation": serde_json::to_value(detail)?,
        "deletion": deletion,
    }));
    if !print_hub_json(printer, "registry_deletion", summary) {
        for reason in &blocking_reasons {
            printer.warning(&format!("blocked: {reason}"));
        }
    }

    match state.as_str() {
        "succeeded" => {
            printer.success("registry deleted");
            Ok(())
        }
        "failed" | "cancelled" => {
            let reason = if detail.error.is_empty() {
                "no error detail was provided"
            } else {
                detail.error.as_str()
            };
            anyhow::bail!("registry deletion {state}: {reason}")
        }
        other => anyhow::bail!("registry deletion ended in unexpected state '{other}'"),
    }
}

/// Parses operation detail, keeping malformed detail visible as a string.
fn parse_deletion_detail(detail_json: &str) -> serde_json::Value {
    serde_json::from_str(detail_json)
        .unwrap_or_else(|_| serde_json::Value::String(detail_json.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_detail_parses_structured_readiness_and_keeps_malformed_text() {
        let parsed = parse_deletion_detail(
            r#"{"phase":"blocked","readiness":{"blockingReasons":["27 repositories"]}}"#,
        );
        assert_eq!(parsed["phase"], "blocked");
        assert_eq!(parsed["readiness"]["blockingReasons"][0], "27 repositories");

        assert_eq!(
            parse_deletion_detail("not json"),
            serde_json::Value::String("not json".to_string())
        );
    }
}
