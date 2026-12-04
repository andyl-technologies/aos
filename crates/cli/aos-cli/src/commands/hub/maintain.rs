//! `aos hub maintain` command implementation using typed `AssessmentService` and `ScanService` RPCs.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_hub_api as pb;
use serde::Serialize;

use crate::cli::{
    HubMaintainAlertCmd, HubMaintainCmd, HubMaintainDispositionCmd, HubMaintainScanCmd,
    HubMaintainScheduleCmd,
};

use super::client::hub_client;
use super::output::print_hub_json;

pub(super) async fn maintain(printer: &Printer, command: &HubMaintainCmd) -> Result<()> {
    match command {
        HubMaintainCmd::Status {
            registry,
            profile,
            pagination,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .get_assessment_status(&pb::GetAssessmentStatusRequest {
                    registry_slug: registry.clone(),
                    profile: profile.clone().unwrap_or_default(),
                    page_size: pagination.page_size.unwrap_or(100),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                })
                .await?;
            if !print_proto_json(printer, "maintain.status", &resp)? {
                printer.info(&format!(
                    "Registry {} (inventory rev {}, {} head(s))",
                    resp.registry_slug,
                    resp.inventory_revision,
                    resp.heads.len()
                ));
                for head in &resp.heads {
                    printer.info(&format!(
                        "  {} ({} {}) profile={} coverage={} updates={} vulns={} max_sev={}",
                        head.subject_ref,
                        head.package_name,
                        head.current_version,
                        head.profile,
                        head.coverage_state,
                        head.update_count,
                        head.vulnerability_count,
                        head.highest_severity
                    ));
                }
                if !resp.next_page_token.is_empty() {
                    printer.info(&format!("next page token: {}", resp.next_page_token));
                }
            }
            Ok(())
        }
        HubMaintainCmd::Get {
            registry,
            scan_id,
            digest,
            access,
        } => {
            if scan_id.is_none() && digest.is_none() {
                bail!("pass either --scan-id or --digest");
            }
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .get_assessment(&pb::GetAssessmentRequest {
                    registry_slug: registry.clone(),
                    scan_id: scan_id.clone().unwrap_or_default(),
                    assessment_digest: digest.clone().unwrap_or_default(),
                })
                .await?;
            if !print_proto_json(printer, "maintain.get", &resp)? {
                printer.info(&format!(
                    "Assessment {} (scan {}, {} subjects, {} updates, {} unresolved vulns, {} gaps)",
                    resp.assessment_digest,
                    resp.scan_id,
                    resp.subjects_total,
                    resp.subjects_with_updates,
                    resp.unresolved_vulnerabilities,
                    resp.coverage_gaps
                ));
            }
            Ok(())
        }
        HubMaintainCmd::Scan { command } => run_scan_cmd(printer, command).await,
        HubMaintainCmd::Alerts { command } => run_alert_cmd(printer, command).await,
        HubMaintainCmd::Schedules { command } => run_schedule_cmd(printer, command).await,
        HubMaintainCmd::Dispositions { command } => run_disposition_cmd(printer, command).await,
    }
}

async fn run_scan_cmd(printer: &Printer, command: &HubMaintainScanCmd) -> Result<()> {
    match command {
        HubMaintainScanCmd::Request {
            registry,
            profile,
            wait,
            timeout,
            plan_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let profiles = split_profiles(profile);
            let plan_resp = client
                .plan_request_scan(&pb::PlanRequestScanRequest {
                    registry_slug: registry.clone(),
                    profiles,
                    expected_resource_version: String::new(),
                    idempotency_key: fresh_idempotency_key("scan-req"),
                })
                .await?;
            let (plan_id, confirmation_hash) = extract_plan(&plan_resp)?;
            if *plan_only {
                if !print_proto_json(printer, "maintain.scan.plan", &plan_resp)? {
                    printer.info(&format!(
                        "Planned scan {plan_id} (confirmation {confirmation_hash})"
                    ));
                }
                return Ok(());
            }
            let applied = client
                .request_scan(&pb::ApplyTopologyPlanRequest {
                    plan_id,
                    confirmation_hash,
                    idempotency_key: fresh_idempotency_key("scan-apply"),
                })
                .await?;
            let mut scan = applied
                .scan
                .ok_or_else(|| anyhow::anyhow!("Hub returned an empty scan response"))?;
            if *wait {
                scan = wait_for_scan(&client, registry, &scan.scan_id, *timeout).await?;
            }
            if !print_proto_json(printer, "maintain.scan.request", &scan)? {
                printer.info(&format!(
                    "Scan {} state={} updates={} vulns={} gaps={}",
                    scan.scan_id,
                    scan.state,
                    scan.summary_updates,
                    scan.summary_vulnerabilities,
                    scan.summary_coverage_gaps
                ));
            }
            Ok(())
        }
        HubMaintainScanCmd::Get {
            registry,
            scan_id,
            wait,
            timeout,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let scan = if *wait {
                wait_for_scan(&client, registry, scan_id, *timeout).await?
            } else {
                client
                    .get_scan(&pb::GetScanRequest {
                        registry_slug: registry.clone(),
                        scan_id: scan_id.clone(),
                    })
                    .await?
                    .scan
                    .ok_or_else(|| anyhow::anyhow!("Hub returned an empty scan response"))?
            };
            if !print_proto_json(printer, "maintain.scan.get", &scan)? {
                printer.info(&format!(
                    "Scan {} state={} digest={} updates={} vulns={} gaps={}",
                    scan.scan_id,
                    scan.state,
                    scan.assessment_digest,
                    scan.summary_updates,
                    scan.summary_vulnerabilities,
                    scan.summary_coverage_gaps
                ));
            }
            Ok(())
        }
        HubMaintainScanCmd::List {
            registry,
            pagination,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .list_scans(&pb::ListScansRequest {
                    registry_slug: registry.clone(),
                    page_size: pagination.page_size.unwrap_or(50),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                })
                .await?;
            if !print_proto_json(printer, "maintain.scan.list", &resp)? {
                for scan in &resp.scans {
                    printer.info(&format!(
                        "{} state={} updates={} vulns={} gaps={} created_at={}",
                        scan.scan_id,
                        scan.state,
                        scan.summary_updates,
                        scan.summary_vulnerabilities,
                        scan.summary_coverage_gaps,
                        scan.created_at
                    ));
                }
            }
            Ok(())
        }
        HubMaintainScanCmd::Cancel {
            registry,
            scan_id,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .cancel_scan(&pb::CancelScanRequest {
                    registry_slug: registry.clone(),
                    scan_id: scan_id.clone(),
                })
                .await?;
            if !print_proto_json(printer, "maintain.scan.cancel", &resp)? {
                printer.success(&format!("cancelled scan {scan_id}"));
            }
            Ok(())
        }
        HubMaintainScanCmd::Retry {
            registry,
            scan_id,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .retry_scan(&pb::RetryScanRequest {
                    registry_slug: registry.clone(),
                    scan_id: scan_id.clone(),
                    idempotency_key: fresh_idempotency_key("scan-retry"),
                })
                .await?;
            if !print_proto_json(printer, "maintain.scan.retry", &resp)? {
                if let Some(scan) = &resp.scan {
                    printer.success(&format!(
                        "retried as scan {} ({})",
                        scan.scan_id, scan.state
                    ));
                }
            }
            Ok(())
        }
    }
}

async fn run_alert_cmd(printer: &Printer, command: &HubMaintainAlertCmd) -> Result<()> {
    match command {
        HubMaintainAlertCmd::List {
            registry,
            state,
            pagination,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .list_assessment_alerts(&pb::ListAssessmentAlertsRequest {
                    registry_slug: registry.clone(),
                    state: state.clone().unwrap_or_default(),
                    page_size: pagination.page_size.unwrap_or(100),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                })
                .await?;
            if !print_proto_json(printer, "maintain.alerts.list", &resp)? {
                for alert in &resp.alerts {
                    printer.info(&format!(
                        "{} [{}] sev={} rev={} {} {}",
                        alert.alert_id,
                        alert.state,
                        alert.severity,
                        alert.revision,
                        alert.subject_ref,
                        alert.finding_key
                    ));
                }
            }
            Ok(())
        }
        HubMaintainAlertCmd::Ack {
            registry,
            alert_id,
            revision,
            note,
            plan_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let plan_resp = client
                .plan_acknowledge_assessment_alert(&pb::PlanAcknowledgeAssessmentAlertRequest {
                    registry_slug: registry.clone(),
                    alert_id: alert_id.clone(),
                    note: note.clone().unwrap_or_default(),
                    expected_resource_version: revision.to_string(),
                    idempotency_key: fresh_idempotency_key("alert-ack"),
                })
                .await?;
            let (plan_id, confirmation_hash) = extract_plan(&plan_resp)?;
            if *plan_only {
                if !print_proto_json(printer, "maintain.alerts.ack.plan", &plan_resp)? {
                    printer.info(&format!("Planned alert acknowledgement {plan_id}"));
                }
                return Ok(());
            }
            let resp = client
                .acknowledge_assessment_alert(&pb::ApplyTopologyPlanRequest {
                    plan_id,
                    confirmation_hash,
                    idempotency_key: fresh_idempotency_key("alert-ack-apply"),
                })
                .await?;
            if !print_proto_json(printer, "maintain.alerts.ack", &resp)? {
                printer.success(&format!("acknowledged alert {alert_id}"));
            }
            Ok(())
        }
    }
}

async fn run_schedule_cmd(printer: &Printer, command: &HubMaintainScheduleCmd) -> Result<()> {
    match command {
        HubMaintainScheduleCmd::List { registry, access } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .list_assessment_schedules(&pb::ListAssessmentSchedulesRequest {
                    registry_slug: registry.clone(),
                })
                .await?;
            if !print_proto_json(printer, "maintain.schedules.list", &resp)? {
                for sched in &resp.schedules {
                    printer.info(&format!(
                        "{} ({}) every={}s enabled={} next_due={}",
                        sched.schedule_id,
                        sched.name,
                        sched.interval_seconds,
                        sched.enabled,
                        sched.next_due_at
                    ));
                }
            }
            Ok(())
        }
        HubMaintainScheduleCmd::Set {
            registry,
            name,
            interval,
            profile,
            disabled,
            service_account_id,
            plan_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let plan_resp = client
                .plan_upsert_assessment_schedule(&pb::PlanUpsertAssessmentScheduleRequest {
                    registry_slug: registry.clone(),
                    name: name.clone(),
                    profiles: split_profiles(profile),
                    interval_seconds: *interval,
                    enabled: !*disabled,
                    service_account_id: service_account_id.unwrap_or(0),
                    expected_resource_version: String::new(),
                    idempotency_key: fresh_idempotency_key("sched-set"),
                })
                .await?;
            let (plan_id, confirmation_hash) = extract_plan(&plan_resp)?;
            if *plan_only {
                if !print_proto_json(printer, "maintain.schedules.set.plan", &plan_resp)? {
                    printer.info(&format!("Planned schedule update {plan_id}"));
                }
                return Ok(());
            }
            let resp = client
                .upsert_assessment_schedule(&pb::ApplyTopologyPlanRequest {
                    plan_id,
                    confirmation_hash,
                    idempotency_key: fresh_idempotency_key("sched-set-apply"),
                })
                .await?;
            if !print_proto_json(printer, "maintain.schedules.set", &resp)? {
                printer.success(&format!("saved schedule {name}"));
            }
            Ok(())
        }
        HubMaintainScheduleCmd::Delete {
            registry,
            schedule_id,
            plan_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let plan_resp = client
                .plan_delete_assessment_schedule(&pb::PlanDeleteAssessmentScheduleRequest {
                    registry_slug: registry.clone(),
                    schedule_id: schedule_id.clone(),
                    expected_resource_version: String::new(),
                    idempotency_key: fresh_idempotency_key("sched-del"),
                })
                .await?;
            let (plan_id, confirmation_hash) = extract_plan(&plan_resp)?;
            if *plan_only {
                if !print_proto_json(printer, "maintain.schedules.delete.plan", &plan_resp)? {
                    printer.info(&format!("Planned schedule deletion {plan_id}"));
                }
                return Ok(());
            }
            let resp = client
                .delete_assessment_schedule(&pb::ApplyTopologyPlanRequest {
                    plan_id,
                    confirmation_hash,
                    idempotency_key: fresh_idempotency_key("sched-del-apply"),
                })
                .await?;
            if !print_proto_json(printer, "maintain.schedules.delete", &resp)? {
                printer.success(&format!("deleted schedule {schedule_id}"));
            }
            Ok(())
        }
    }
}

async fn run_disposition_cmd(printer: &Printer, command: &HubMaintainDispositionCmd) -> Result<()> {
    match command {
        HubMaintainDispositionCmd::List {
            registry,
            active_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let resp = client
                .list_assessment_dispositions(&pb::ListAssessmentDispositionsRequest {
                    registry_slug: registry.clone(),
                    active_only: *active_only,
                })
                .await?;
            if !print_proto_json(printer, "maintain.dispositions.list", &resp)? {
                for disp in &resp.dispositions {
                    printer.info(&format!(
                        "{} {} {} decision={} expires_at={}",
                        disp.disposition_id,
                        disp.subject_ref,
                        disp.advisory_id,
                        disp.decision,
                        disp.expires_at
                    ));
                }
            }
            Ok(())
        }
        HubMaintainDispositionCmd::Create {
            registry,
            subject,
            advisory,
            decision,
            justification,
            expires_at,
            plan_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let plan_resp = client
                .plan_create_assessment_disposition(&pb::PlanCreateAssessmentDispositionRequest {
                    registry_slug: registry.clone(),
                    subject_ref: subject.clone(),
                    advisory_id: advisory.clone(),
                    decision: decision.clone(),
                    justification: justification.clone(),
                    expires_at: *expires_at,
                    expected_resource_version: String::new(),
                    idempotency_key: fresh_idempotency_key("disp-create"),
                })
                .await?;
            let (plan_id, confirmation_hash) = extract_plan(&plan_resp)?;
            if *plan_only {
                if !print_proto_json(printer, "maintain.dispositions.create.plan", &plan_resp)? {
                    printer.info(&format!("Planned disposition creation {plan_id}"));
                }
                return Ok(());
            }
            let resp = client
                .create_assessment_disposition(&pb::ApplyTopologyPlanRequest {
                    plan_id,
                    confirmation_hash,
                    idempotency_key: fresh_idempotency_key("disp-create-apply"),
                })
                .await?;
            if !print_proto_json(printer, "maintain.dispositions.create", &resp)? {
                printer.success(&format!("recorded disposition for {advisory} on {subject}"));
            }
            Ok(())
        }
        HubMaintainDispositionCmd::Revoke {
            registry,
            disposition_id,
            plan_only,
            access,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let plan_resp = client
                .plan_revoke_assessment_disposition(&pb::PlanRevokeAssessmentDispositionRequest {
                    registry_slug: registry.clone(),
                    disposition_id: disposition_id.clone(),
                    expected_resource_version: String::new(),
                    idempotency_key: fresh_idempotency_key("disp-revoke"),
                })
                .await?;
            let (plan_id, confirmation_hash) = extract_plan(&plan_resp)?;
            if *plan_only {
                if !print_proto_json(printer, "maintain.dispositions.revoke.plan", &plan_resp)? {
                    printer.info(&format!("Planned disposition revocation {plan_id}"));
                }
                return Ok(());
            }
            let resp = client
                .revoke_assessment_disposition(&pb::ApplyTopologyPlanRequest {
                    plan_id,
                    confirmation_hash,
                    idempotency_key: fresh_idempotency_key("disp-revoke-apply"),
                })
                .await?;
            if !print_proto_json(printer, "maintain.dispositions.revoke", &resp)? {
                printer.success(&format!("revoked disposition {disposition_id}"));
            }
            Ok(())
        }
    }
}

fn print_proto_json<T: Serialize>(printer: &Printer, kind: &str, value: &T) -> Result<bool> {
    let json = serde_json::to_value(value).context("failed to serialize Hub response as JSON")?;
    Ok(print_hub_json(printer, kind, json))
}

fn extract_plan(resp: &pb::TopologyPlanResponse) -> Result<(String, String)> {
    let plan = resp
        .plan
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Hub returned an empty plan response"))?;
    Ok((plan.plan_id.clone(), plan.confirmation_hash.clone()))
}

async fn wait_for_scan(
    client: &aos_hub_client::HubClient,
    registry: &str,
    scan_id: &str,
    timeout_secs: u64,
) -> Result<pb::AssessmentScan> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        let scan = client
            .get_scan(&pb::GetScanRequest {
                registry_slug: registry.to_owned(),
                scan_id: scan_id.to_owned(),
            })
            .await?
            .scan
            .ok_or_else(|| anyhow::anyhow!("Hub returned an empty scan response"))?;
        if matches!(scan.state.as_str(), "completed" | "failed" | "cancelled") {
            return Ok(scan);
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out after {timeout_secs}s waiting for scan {scan_id} (last state: {})",
                scan.state
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn split_profiles(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn fresh_idempotency_key(prefix: &str) -> String {
    let random: u128 = rand::random();
    format!("{prefix}-{random:032x}")
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use crate::cli::Cli;

    #[test]
    fn hub_maintain_commands_parse_cleanly() {
        for args in [
            vec!["aos", "hub", "maintain", "status", "acme/os"],
            vec![
                "aos",
                "hub",
                "maintain",
                "scan",
                "request",
                "acme/os",
                "--profile",
                "updates,vulnerabilities",
                "--wait",
            ],
            vec![
                "aos", "hub", "maintain", "alerts", "list", "acme/os", "--state", "open",
            ],
            vec![
                "aos",
                "hub",
                "maintain",
                "alerts",
                "ack",
                "acme/os",
                "alert-1",
                "--revision",
                "1",
                "--note",
                "Investigating",
            ],
            vec![
                "aos",
                "hub",
                "maintain",
                "schedules",
                "set",
                "acme/os",
                "nightly",
                "--interval",
                "3600",
            ],
            vec![
                "aos",
                "hub",
                "maintain",
                "dispositions",
                "create",
                "acme/os",
                "--subject",
                "unit:zlib-1",
                "--advisory",
                "CVE-2026-1000",
                "--decision",
                "mitigated",
                "--justification",
                "Patched",
                "--expires-at",
                "1900000000",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_ok(),
                "failed to parse {args:?}"
            );
        }
    }
}
