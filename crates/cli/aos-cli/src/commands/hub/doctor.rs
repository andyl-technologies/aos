//! Diagnostics command (`aos hub doctor`) for local profiles, auth, server
//! capabilities, and active Hub operations.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};
use serde::Serialize;

use crate::cli::HubAccessArgs;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::output::print_hub_json;

/// Severity of one diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CheckStatus {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize)]
struct DoctorCheck {
    name: &'static str,
    status: CheckStatus,
    summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<String>,
}

/// Runs `aos hub doctor` and reports actionable diagnostics.
///
/// # Errors
///
/// Returns an error only if output formatting fails; individual connectivity,
/// authentication, or capability failures are captured as structured checks
/// with remediation hints.
pub(super) async fn doctor(printer: &Printer, access: &HubAccessArgs) -> Result<()> {
    let mut checks = Vec::new();
    let now = now_unix_secs();

    // 1. Local stored profiles and expiry status.
    let profiles = match crate::commands::hub_auth::list_profiles() {
        Ok(inventory) => {
            let profiles = inventory.profiles;
            if profiles.is_empty() && access.token.is_none() {
                checks.push(DoctorCheck {
                    name: "local_profile",
                    status: CheckStatus::Warn,
                    summary: "no stored Hub profiles found".to_string(),
                    remediation: Some("run `aos hub login --hub <URL>` or set AOS_HUB and AOS_TOKEN".to_string()),
                });
            } else {
                let active_origin = inventory
                    .active_origin
                    .as_deref()
                    .unwrap_or("none");
                let expiring = profiles
                    .iter()
                    .filter(|p| p.refresh_expires_at <= now)
                    .count();
                if expiring > 0 {
                    checks.push(DoctorCheck {
                        name: "local_profile",
                        status: CheckStatus::Warn,
                        summary: format!(
                            "{} stored profile(s), active={active_origin}, {expiring} expired refresh token(s)",
                            profiles.len()
                        ),
                        remediation: Some(
                            "re-authenticate expired profiles with `aos hub login --hub <URL>` or remove stale ones with `aos hub logout --local`"
                                .to_string(),
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "local_profile",
                        status: CheckStatus::Ok,
                        summary: format!(
                            "{} stored profile(s), active={active_origin}",
                            profiles.len()
                        ),
                        remediation: None,
                    });
                }
            }
            profiles
        }
        Err(error) => {
            checks.push(DoctorCheck {
                name: "local_profile",
                status: CheckStatus::Error,
                summary: format!("failed to read local Hub profiles: {error:#}"),
                remediation: Some(
                    "inspect $AOS_CONFIG_HOME/hub-profiles.json (or ~/.config/aos/hub-profiles.json) and remove or re-login if corrupted"
                        .to_string(),
                ),
            });
            Vec::new()
        }
    };

    // 2. Client connection and credential resolution.
    let client = match hub_client(&access.hub, access.token.as_deref()).await {
        Ok(client) => {
            checks.push(DoctorCheck {
                name: "client_access",
                status: CheckStatus::Ok,
                summary: "resolved Hub origin and credentials".to_string(),
                remediation: None,
            });
            Some(client)
        }
        Err(error) => {
            checks.push(DoctorCheck {
                name: "client_access",
                status: CheckStatus::Error,
                summary: format!("cannot connect to Hub: {error:#}"),
                remediation: Some(
                    "pass --hub <URL>, select a stored profile with `aos hub profile use <URL>`, or run `aos hub login --hub <URL>`"
                        .to_string(),
                ),
            });
            None
        }
    };

    // 3. WhoAmI authentication & identity probe.
    if let Some(client) = &client {
        match client
            .call_topology(HubTopologyMethod::WhoAmI, &hub_types::WhoAmIRequest {})
            .await
        {
            Ok(who) => {
                checks.push(DoctorCheck {
                    name: "whoami",
                    status: CheckStatus::Ok,
                    summary: format!(
                        "authenticated as {} ({}), deployment={}, transfer_mode={}, {} grant(s)",
                        if who.principal_ref.is_empty() {
                            &who.principal_id
                        } else {
                            &who.principal_ref
                        },
                        who.principal_kind,
                        if who.deployment_id.is_empty() {
                            "legacy"
                        } else {
                            &who.deployment_id
                        },
                        if who.transfer_mode.is_empty() {
                            "default"
                        } else {
                            &who.transfer_mode
                        },
                        who.grants.len()
                    ),
                    remediation: None,
                });
            }
            Err(error) => {
                checks.push(DoctorCheck {
                    name: "whoami",
                    status: CheckStatus::Error,
                    summary: format!("WhoAmI failed: {error:#}"),
                    remediation: Some(
                        "verify the Hub URL is reachable and refresh your login with `aos hub login --hub <URL>`"
                            .to_string(),
                    ),
                });
            }
        }

        // 4. Control-plane read readiness probe.
        match client
            .call_topology(
                HubTopologyMethod::ListRegistries,
                &hub_types::ListRegistriesRequest {
                    page_size: 1,
                    page_token: String::new(),
                },
            )
            .await
        {
            Ok(registries) => {
                checks.push(DoctorCheck {
                    name: "server_control_plane",
                    status: CheckStatus::Ok,
                    summary: format!(
                        "control-plane RPC healthy ({} visible registry sampled, more={})",
                        registries.registries.len(),
                        !registries.next_page_token.is_empty()
                    ),
                    remediation: None,
                });
            }
            Err(error) => {
                checks.push(DoctorCheck {
                    name: "server_control_plane",
                    status: CheckStatus::Warn,
                    summary: format!("RegistryService/ListRegistries failed: {error:#}"),
                    remediation: Some(
                        "check Hub deployment health and Connect-Protocol-Version proxy forwarding"
                            .to_string(),
                    ),
                });
            }
        }

        // 5. Active / failed operations check.
        match client
            .call_topology(
                HubTopologyMethod::ListOperations,
                &hub_types::ListOperationsRequest {
                    page_size: 25,
                    ..Default::default()
                },
            )
            .await
        {
            Ok(ops) => {
                let failed: Vec<&str> = ops
                    .operations
                    .iter()
                    .filter_map(|detail| detail.operation.as_ref())
                    .filter(|op| op.state == "failed")
                    .map(|op| op.operation_id.as_str())
                    .collect();
                let active: Vec<&str> = ops
                    .operations
                    .iter()
                    .filter_map(|detail| detail.operation.as_ref())
                    .filter(|op| matches!(op.state.as_str(), "queued" | "running" | "pending"))
                    .map(|op| op.operation_id.as_str())
                    .collect();
                if !failed.is_empty() {
                    checks.push(DoctorCheck {
                        name: "operations",
                        status: CheckStatus::Warn,
                        summary: format!(
                            "{} failed operation(s) ({}), {} active",
                            failed.len(),
                            failed.join(", "),
                            active.len()
                        ),
                        remediation: Some(
                            "inspect with `aos hub operation show <id>` and retry or cancel as appropriate"
                                .to_string(),
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "operations",
                        status: CheckStatus::Ok,
                        summary: format!(
                            "{} active operation(s), 0 failed (sampled {})",
                            active.len(),
                            ops.operations.len()
                        ),
                        remediation: None,
                    });
                }
            }
            Err(error) => {
                checks.push(DoctorCheck {
                    name: "operations",
                    status: CheckStatus::Warn,
                    summary: format!("could not list Hub operations: {error:#}"),
                    remediation: Some(
                        "confirm your token has read permission on instance or org scopes"
                            .to_string(),
                    ),
                });
            }
        }
    }

    let healthy = checks.iter().all(|c| c.status != CheckStatus::Error);
    if print_hub_json(
        printer,
        "hub_doctor",
        serde_json::json!({
            "healthy": healthy,
            "profile_count": profiles.len(),
            "checks": checks,
        }),
    ) {
        return Ok(());
    }

    printer.header("AOS Hub doctor");
    for check in &checks {
        let badge = match check.status {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Error => "FAIL",
        };
        printer.plain(&format!("  [{badge}] {}: {}", check.name, check.summary));
        if let Some(hint) = &check.remediation {
            printer.plain(&format!("         hint: {hint}"));
        }
    }
    if healthy {
        printer.success("Hub checks completed without fatal errors");
    } else {
        printer.warning("Hub doctor found one or more failing checks");
    }
    Ok(())
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
