//! Registry package-assessment, scan, alert, schedule, and disposition workflows.
//!
//! Reads project the persisted inventory heads, immutable assessment records,
//! scan runs, alerts, recurring schedules, and vulnerability dispositions
//! without triggering outbound upstream I/O. Every state change follows the
//! Hub's immutable plan/apply review boundary using typed Connect-JSON RPCs.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{idempotency_key, spawn_workflow_task as spawn_local, PendingPlan};
use crate::transport::ApiClient;

/// Which reviewed assessment mutation awaits confirmation.
#[derive(Clone, Debug, PartialEq)]
enum AssessmentPlanKind {
    RequestScan,
    AckAlert,
    UpsertSchedule,
    DeleteSchedule,
    CreateDisposition,
    RevokeDisposition,
}

/// Renders package-assessment status, scans, alerts, schedules, and dispositions for one registry.
#[component]
pub(super) fn RegistryAssessments(client: ApiClient, slug: String) -> impl IntoView {
    let refresh = RwSignal::new(0_u64);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let notice = RwSignal::new(None::<String>);
    let pending = RwSignal::new(None::<(AssessmentPlanKind, PendingPlan)>);

    let selected_assessment = RwSignal::new(None::<aos_hub_api::GetAssessmentResponse>);
    let selected_scan = RwSignal::new(None::<aos_hub_api::AssessmentScan>);

    // Form fields for scan requests, alert acknowledgement, schedules, and dispositions.
    let scan_profiles = RwSignal::new("updates,vulnerabilities".to_string());
    let ack_alert_id = RwSignal::new(String::new());
    let ack_revision = RwSignal::new("1".to_string());
    let ack_note = RwSignal::new(String::new());

    let sched_name = RwSignal::new("nightly".to_string());
    let sched_profiles = RwSignal::new("updates,vulnerabilities".to_string());
    let sched_interval = RwSignal::new("86400".to_string());
    let sched_enabled = RwSignal::new(true);

    let disp_subject = RwSignal::new(String::new());
    let disp_advisory = RwSignal::new(String::new());
    let disp_decision = RwSignal::new("mitigated".to_string());
    let disp_justification = RwSignal::new(String::new());
    let disp_expires_at = RwSignal::new("1900000000".to_string());

    let can_scan = client.allows("assessment.scan");
    let can_ack = client.allows("assessment.alert.acknowledge");
    let can_schedule = client.allows("assessment.schedule.manage");
    let can_disposition = client.allows("assessment.disposition.review");

    let load_client = client.clone();
    let load_slug = slug.clone();
    let overview = LocalResource::new(move || {
        let _tick = refresh.get();
        let client = load_client.clone();
        let slug = load_slug.clone();
        async move {
            let status = client
                .call::<_, aos_hub_api::GetAssessmentStatusResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_GET_ASSESSMENT_STATUS_PATH,
                    &aos_hub_api::GetAssessmentStatusRequest {
                        registry_slug: slug.clone(),
                        profile: String::new(),
                        page_size: 100,
                        page_token: String::new(),
                    },
                )
                .await?;
            let scans = client
                .call::<_, aos_hub_api::ListScansResponse>(
                    aos_hub_api::SCAN_SERVICE_LIST_SCANS_PATH,
                    &aos_hub_api::ListScansRequest {
                        registry_slug: slug.clone(),
                        page_size: 25,
                        page_token: String::new(),
                    },
                )
                .await?;
            let alerts = client
                .call::<_, aos_hub_api::ListAssessmentAlertsResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_LIST_ASSESSMENT_ALERTS_PATH,
                    &aos_hub_api::ListAssessmentAlertsRequest {
                        registry_slug: slug.clone(),
                        state: String::new(),
                        page_size: 100,
                        page_token: String::new(),
                    },
                )
                .await?;
            let schedules = client
                .call::<_, aos_hub_api::ListAssessmentSchedulesResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_LIST_ASSESSMENT_SCHEDULES_PATH,
                    &aos_hub_api::ListAssessmentSchedulesRequest {
                        registry_slug: slug.clone(),
                    },
                )
                .await?;
            let dispositions = client
                .call::<_, aos_hub_api::ListAssessmentDispositionsResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_LIST_ASSESSMENT_DISPOSITIONS_PATH,
                    &aos_hub_api::ListAssessmentDispositionsRequest {
                        registry_slug: slug,
                        active_only: false,
                    },
                )
                .await?;
            Ok::<_, crate::transport::TransportError>((
                status,
                scans.scans,
                alerts.alerts,
                schedules.schedules,
                dispositions.dispositions,
            ))
        }
    });

    // Apply handler for whichever reviewed plan is currently active.
    let apply_client = client.clone();
    let on_apply = Callback::new(move |()| {
        let Some((kind, reviewed)) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        error.set(None);
        notice.set(None);
        spawn_local(async move {
            let apply_req = reviewed.topology_apply();
            let outcome: Result<String, String> = match kind {
                AssessmentPlanKind::RequestScan => client
                    .call::<_, aos_hub_api::AssessmentScanResponse>(
                        aos_hub_api::SCAN_SERVICE_REQUEST_SCAN_PATH,
                        &apply_req,
                    )
                    .await
                    .map(|resp| {
                        if let Some(scan) = resp.scan {
                            selected_scan.set(Some(scan.clone()));
                            format!("Queued scan {} ({})", scan.scan_id, scan.state)
                        } else {
                            "Queued assessment scan".to_string()
                        }
                    })
                    .map_err(|failure| failure.to_string()),
                AssessmentPlanKind::AckAlert => client
                    .call::<_, aos_hub_api::AssessmentAlertResponse>(
                        aos_hub_api::ASSESSMENT_SERVICE_ACKNOWLEDGE_ASSESSMENT_ALERT_PATH,
                        &apply_req,
                    )
                    .await
                    .map(|_| "Acknowledged alert".to_string())
                    .map_err(|failure| failure.to_string()),
                AssessmentPlanKind::UpsertSchedule => client
                    .call::<_, aos_hub_api::AssessmentScheduleResponse>(
                        aos_hub_api::ASSESSMENT_SERVICE_UPSERT_ASSESSMENT_SCHEDULE_PATH,
                        &apply_req,
                    )
                    .await
                    .map(|_| "Saved assessment schedule".to_string())
                    .map_err(|failure| failure.to_string()),
                AssessmentPlanKind::DeleteSchedule => client
                    .call::<_, aos_hub_api::DeleteAssessmentScheduleResponse>(
                        aos_hub_api::ASSESSMENT_SERVICE_DELETE_ASSESSMENT_SCHEDULE_PATH,
                        &apply_req,
                    )
                    .await
                    .map(|_| "Deleted assessment schedule".to_string())
                    .map_err(|failure| failure.to_string()),
                AssessmentPlanKind::CreateDisposition => client
                    .call::<_, aos_hub_api::AssessmentDispositionResponse>(
                        aos_hub_api::ASSESSMENT_SERVICE_CREATE_ASSESSMENT_DISPOSITION_PATH,
                        &apply_req,
                    )
                    .await
                    .map(|_| "Recorded vulnerability disposition".to_string())
                    .map_err(|failure| failure.to_string()),
                AssessmentPlanKind::RevokeDisposition => client
                    .call::<_, aos_hub_api::AssessmentDispositionResponse>(
                        aos_hub_api::ASSESSMENT_SERVICE_REVOKE_ASSESSMENT_DISPOSITION_PATH,
                        &apply_req,
                    )
                    .await
                    .map(|_| "Revoked vulnerability disposition".to_string())
                    .map_err(|failure| failure.to_string()),
            };
            match outcome {
                Ok(message) => {
                    pending.set(None);
                    notice.set(Some(message));
                    refresh.update(|tick| *tick = tick.wrapping_add(1));
                }
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    });

    // Plan requesting a new assessment scan.
    let plan_scan_client = client.clone();
    let plan_scan_slug = slug.clone();
    let on_plan_scan = Callback::new(move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_scan_client.clone();
        let slug = plan_scan_slug.clone();
        let key = idempotency_key("assessment-scan");
        let profiles = split_csv(&scan_profiles.get_untracked());
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::SCAN_SERVICE_PLAN_REQUEST_SCAN_PATH,
                    &aos_hub_api::PlanRequestScanRequest {
                        registry_slug: slug,
                        profiles,
                        expected_resource_version: String::new(),
                        idempotency_key: key.clone(),
                    },
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|resp| PendingPlan::from_response(resp, key));
            match result {
                Ok(plan) => pending.set(Some((AssessmentPlanKind::RequestScan, plan))),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    });

    // Plan acknowledging an alert with optimistic concurrency revision.
    let plan_ack_client = client.clone();
    let plan_ack_slug = slug.clone();
    let on_plan_ack = Callback::new(move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_ack_client.clone();
        let slug = plan_ack_slug.clone();
        let key = idempotency_key("assessment-alert-ack");
        let alert_id = ack_alert_id.get_untracked();
        let expected_resource_version = ack_revision.get_untracked();
        let note = ack_note.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_PLAN_ACKNOWLEDGE_ASSESSMENT_ALERT_PATH,
                    &aos_hub_api::PlanAcknowledgeAssessmentAlertRequest {
                        registry_slug: slug,
                        alert_id,
                        note,
                        expected_resource_version,
                        idempotency_key: key.clone(),
                    },
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|resp| PendingPlan::from_response(resp, key));
            match result {
                Ok(plan) => pending.set(Some((AssessmentPlanKind::AckAlert, plan))),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    });

    // Plan creating or updating a recurring schedule.
    let plan_sched_client = client.clone();
    let plan_sched_slug = slug.clone();
    let on_plan_schedule = Callback::new(move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(interval_seconds) = sched_interval.get_untracked().trim().parse::<i64>() else {
            error.set(Some(
                "Schedule interval must be an integer number of seconds".to_string(),
            ));
            return;
        };
        let client = plan_sched_client.clone();
        let slug = plan_sched_slug.clone();
        let key = idempotency_key("assessment-schedule-upsert");
        let name = sched_name.get_untracked();
        let profiles = split_csv(&sched_profiles.get_untracked());
        let enabled = sched_enabled.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
                    &aos_hub_api::PlanUpsertAssessmentScheduleRequest {
                        registry_slug: slug,
                        name,
                        profiles,
                        interval_seconds,
                        enabled,
                        service_account_id: 0,
                        expected_resource_version: String::new(),
                        idempotency_key: key.clone(),
                    },
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|resp| PendingPlan::from_response(resp, key));
            match result {
                Ok(plan) => pending.set(Some((AssessmentPlanKind::UpsertSchedule, plan))),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    });

    // Plan creating an expiring vulnerability disposition.
    let plan_disp_client = client.clone();
    let plan_disp_slug = slug.clone();
    let on_plan_disposition = Callback::new(move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(expires_at) = disp_expires_at.get_untracked().trim().parse::<i64>() else {
            error.set(Some(
                "Disposition expiry must be a Unix timestamp in seconds".to_string(),
            ));
            return;
        };
        let client = plan_disp_client.clone();
        let slug = plan_disp_slug.clone();
        let key = idempotency_key("assessment-disposition-create");
        let subject_ref = disp_subject.get_untracked();
        let advisory_id = disp_advisory.get_untracked();
        let decision = disp_decision.get_untracked();
        let justification = disp_justification.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
                    &aos_hub_api::PlanCreateAssessmentDispositionRequest {
                        registry_slug: slug,
                        subject_ref,
                        advisory_id,
                        decision,
                        justification,
                        expires_at,
                        expected_resource_version: String::new(),
                        idempotency_key: key.clone(),
                    },
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|resp| PendingPlan::from_response(resp, key));
            match result {
                Ok(plan) => pending.set(Some((AssessmentPlanKind::CreateDisposition, plan))),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    });

    let action_client = client.clone();
    let action_slug = slug.clone();

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Package maintenance"</p>
                    <h2>"Package assessments"</h2>
                    <p>"Inspect persisted upstream update and vulnerability heads, review scans, acknowledge alerts, and manage recurring schedules and dispositions."</p>
                </div>
                <button
                    class="secondary-button"
                    type="button"
                    disabled=move || busy.get()
                    on:click=move |_| refresh.update(|tick| *tick = tick.wrapping_add(1))
                >"Refresh"</button>
            </div>

            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || notice.get().map(|message| view! { <p class="status-banner" role="status">{message}</p> })}

            {move || pending.get().map(|(kind, reviewed)| {
                let label = match kind {
                    AssessmentPlanKind::RequestScan => "Start scan",
                    AssessmentPlanKind::AckAlert => "Acknowledge alert",
                    AssessmentPlanKind::UpsertSchedule => "Save schedule",
                    AssessmentPlanKind::DeleteSchedule => "Delete schedule",
                    AssessmentPlanKind::CreateDisposition => "Create disposition",
                    AssessmentPlanKind::RevokeDisposition => "Revoke disposition",
                };
                view! {
                    <ReviewedPlanCard
                        plan=reviewed.plan
                        applying=busy.get()
                        on_apply=on_apply
                        on_cancel=Callback::new(move |()| pending.set(None))
                        action_label=label
                    />
                }
            })}

            {move || selected_assessment.get().map(|assessment| view! {
                <section class="panel detail-panel">
                    <h3>"Assessment "<code>{assessment.assessment_digest.clone()}</code></h3>
                    <p>
                        {format!(
                            "Scan {} — {} subject(s), {} with updates, {} unresolved vulnerability findings, {} coverage gaps",
                            assessment.scan_id,
                            assessment.subjects_total,
                            assessment.subjects_with_updates,
                            assessment.unresolved_vulnerabilities,
                            assessment.coverage_gaps
                        )}
                    </p>
                    <button class="secondary-button" type="button" on:click=move |_| selected_assessment.set(None)>"Close detail"</button>
                </section>
            })}

            {move || selected_scan.get().map(|scan| view! {
                <section class="panel detail-panel">
                    <h3>"Scan "<code>{scan.scan_id.clone()}</code></h3>
                    <p>
                        {format!(
                            "State: {} | Updates: {} | Vulnerabilities: {} | Coverage gaps: {}",
                            scan.state,
                            scan.summary_updates,
                            scan.summary_vulnerabilities,
                            scan.summary_coverage_gaps
                        )}
                    </p>
                    <button class="secondary-button" type="button" on:click=move |_| selected_scan.set(None)>"Close scan"</button>
                </section>
            })}

            <Suspense fallback=move || view! { <p class="loading-row">"Loading package assessments…"</p> }>
                {move || {
                    let client = action_client.clone();
                    let slug = action_slug.clone();
                    Suspend::new(async move {
                        match overview.await.as_ref() {
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                            Ok((status, scans, alerts, schedules, dispositions)) => {
                                let heads = status.heads.clone();
                                let scans = scans.clone();
                                let alerts = alerts.clone();
                                let schedules = schedules.clone();
                                let dispositions = dispositions.clone();
                                view! {
                                    <div class="workflow-stack">
                                        <div>
                                            <h3>{format!("Current assessment heads (inventory revision {})", status.inventory_revision)}</h3>
                                            {if heads.is_empty() {
                                                view! { <p class="muted">"No assessments yet. Run a scan after admitting a package inventory."</p> }.into_any()
                                            } else {
                                                view! {
                                                    <table class="resource-table">
                                                        <thead>
                                                            <tr>
                                                                <th>"Subject"</th>
                                                                <th>"Package"</th>
                                                                <th>"Profile"</th>
                                                                <th>"Coverage"</th>
                                                                <th>"Updates"</th>
                                                                <th>"Vulns"</th>
                                                                <th>"Max severity"</th>
                                                                <th>"Inspect"</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody>
                                                            {heads.into_iter().map(|head| {
                                                                let inspect_client = client.clone();
                                                                let inspect_slug = slug.clone();
                                                                let digest = head.assessment_digest.clone();
                                                                let clean = head.vulnerability_count == 0 && head.coverage_state == "complete";
                                                                view! {
                                                                    <tr>
                                                                        <td><code>{head.subject_ref}</code></td>
                                                                        <td>{format!("{} {}", head.package_name, head.current_version)}</td>
                                                                        <td>{head.profile}</td>
                                                                        <td><StatusBadge state=head.coverage_state positive=clean/></td>
                                                                        <td>{head.update_count}</td>
                                                                        <td>{head.vulnerability_count}</td>
                                                                        <td>{head.highest_severity}</td>
                                                                        <td>
                                                                            <button
                                                                                class="secondary-button"
                                                                                type="button"
                                                                                on:click=move |_| {
                                                                                    let client = inspect_client.clone();
                                                                                    let slug = inspect_slug.clone();
                                                                                    let digest = digest.clone();
                                                                                    spawn_local(async move {
                                                                                        match client
                                                                                            .call::<_, aos_hub_api::GetAssessmentResponse>(
                                                                                                aos_hub_api::ASSESSMENT_SERVICE_GET_ASSESSMENT_PATH,
                                                                                                &aos_hub_api::GetAssessmentRequest {
                                                                                                    registry_slug: slug,
                                                                                                    scan_id: String::new(),
                                                                                                    assessment_digest: digest,
                                                                                                },
                                                                                            )
                                                                                            .await
                                                                                        {
                                                                                            Ok(resp) => selected_assessment.set(Some(resp)),
                                                                                            Err(failure) => error.set(Some(failure.to_string())),
                                                                                        }
                                                                                    });
                                                                                }
                                                                            >"Detail"</button>
                                                                        </td>
                                                                    </tr>
                                                                }
                                                            }).collect_view()}
                                                        </tbody>
                                                    </table>
                                                }.into_any()
                                            }}
                                        </div>

                                        <div>
                                            <h3>"Scans"</h3>
                                            {can_scan.then(|| view! {
                                                <form class="editor-form" on:submit=move |ev| on_plan_scan.run(ev)>
                                                    <label>
                                                        <span>"Profiles (comma-separated)"</span>
                                                        <input
                                                            prop:value=move || scan_profiles.get()
                                                            on:input=move |event| scan_profiles.set(event_target_value(&event))
                                                        />
                                                    </label>
                                                    <div class="form-actions">
                                                        <button class="primary-button" type="submit" disabled=move || busy.get()>"Review scan request"</button>
                                                    </div>
                                                </form>
                                            })}
                                            <table class="resource-table">
                                                <thead>
                                                    <tr>
                                                        <th>"Scan ID"</th>
                                                        <th>"State"</th>
                                                        <th>"Updates"</th>
                                                        <th>"Vulns"</th>
                                                        <th>"Gaps"</th>
                                                        <th>"Actions"</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {scans.into_iter().map(|scan| {
                                                        let get_client = client.clone();
                                                        let get_slug = slug.clone();
                                                        let get_id = scan.scan_id.clone();
                                                        let cancel_client = client.clone();
                                                        let cancel_slug = slug.clone();
                                                        let cancel_id = scan.scan_id.clone();
                                                        let retry_client = client.clone();
                                                        let retry_slug = slug.clone();
                                                        let retry_id = scan.scan_id.clone();
                                                        let positive = scan.state == "completed";
                                                        let cancellable = can_scan && matches!(scan.state.as_str(), "queued" | "running");
                                                        let retriable = can_scan && matches!(scan.state.as_str(), "failed" | "cancelled");
                                                        view! {
                                                            <tr>
                                                                <td><code>{scan.scan_id}</code></td>
                                                                <td><StatusBadge state=scan.state positive=positive/></td>
                                                                <td>{scan.summary_updates}</td>
                                                                <td>{scan.summary_vulnerabilities}</td>
                                                                <td>{scan.summary_coverage_gaps}</td>
                                                                <td class="form-actions">
                                                                    <button
                                                                        class="secondary-button"
                                                                        type="button"
                                                                        on:click=move |_| {
                                                                            let client = get_client.clone();
                                                                            let slug = get_slug.clone();
                                                                            let scan_id = get_id.clone();
                                                                            spawn_local(async move {
                                                                                match client
                                                                                    .call::<_, aos_hub_api::AssessmentScanResponse>(
                                                                                        aos_hub_api::SCAN_SERVICE_GET_SCAN_PATH,
                                                                                        &aos_hub_api::GetScanRequest {
                                                                                            registry_slug: slug,
                                                                                            scan_id,
                                                                                        },
                                                                                    )
                                                                                    .await
                                                                                {
                                                                                    Ok(resp) => selected_scan.set(resp.scan),
                                                                                    Err(failure) => error.set(Some(failure.to_string())),
                                                                                }
                                                                            });
                                                                        }
                                                                    >"Inspect"</button>
                                                                    {cancellable.then(|| view! {
                                                                        <button
                                                                            class="secondary-button"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                let client = cancel_client.clone();
                                                                                let slug = cancel_slug.clone();
                                                                                let scan_id = cancel_id.clone();
                                                                                spawn_local(async move {
                                                                                    match client
                                                                                        .call::<_, aos_hub_api::AssessmentScanResponse>(
                                                                                            aos_hub_api::SCAN_SERVICE_CANCEL_SCAN_PATH,
                                                                                            &aos_hub_api::CancelScanRequest {
                                                                                                registry_slug: slug,
                                                                                                scan_id,
                                                                                            },
                                                                                        )
                                                                                        .await
                                                                                    {
                                                                                        Ok(_) => {
                                                                                            notice.set(Some("Cancelled scan".to_string()));
                                                                                            refresh.update(|tick| *tick = tick.wrapping_add(1));
                                                                                        }
                                                                                        Err(failure) => error.set(Some(failure.to_string())),
                                                                                    }
                                                                                });
                                                                            }
                                                                        >"Cancel"</button>
                                                                    })}
                                                                    {retriable.then(|| view! {
                                                                        <button
                                                                            class="secondary-button"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                let client = retry_client.clone();
                                                                                let slug = retry_slug.clone();
                                                                                let scan_id = retry_id.clone();
                                                                                spawn_local(async move {
                                                                                    match client
                                                                                        .call::<_, aos_hub_api::AssessmentScanResponse>(
                                                                                            aos_hub_api::SCAN_SERVICE_RETRY_SCAN_PATH,
                                                                                            &aos_hub_api::RetryScanRequest {
                                                                                                registry_slug: slug,
                                                                                                scan_id,
                                                                                                idempotency_key: idempotency_key("scan-retry"),
                                                                                            },
                                                                                        )
                                                                                        .await
                                                                                    {
                                                                                        Ok(_) => {
                                                                                            notice.set(Some("Queued retry scan".to_string()));
                                                                                            refresh.update(|tick| *tick = tick.wrapping_add(1));
                                                                                        }
                                                                                        Err(failure) => error.set(Some(failure.to_string())),
                                                                                    }
                                                                                });
                                                                            }
                                                                        >"Retry"</button>
                                                                    })}
                                                                </td>
                                                            </tr>
                                                        }
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                        </div>

                                        <div>
                                            <h3>"Alerts"</h3>
                                            <table class="resource-table">
                                                <thead>
                                                    <tr>
                                                        <th>"Alert ID"</th>
                                                        <th>"State"</th>
                                                        <th>"Severity"</th>
                                                        <th>"Subject"</th>
                                                        <th>"Finding"</th>
                                                        <th>"Rev"</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {alerts.into_iter().map(|alert| {
                                                        let positive = alert.state == "resolved";
                                                        view! {
                                                            <tr>
                                                                <td><code>{alert.alert_id}</code></td>
                                                                <td><StatusBadge state=alert.state positive=positive/></td>
                                                                <td>{alert.severity}</td>
                                                                <td><code>{alert.subject_ref}</code></td>
                                                                <td><code>{alert.finding_key}</code></td>
                                                                <td>{alert.revision}</td>
                                                            </tr>
                                                        }
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                            {can_ack.then(|| view! {
                                                <form class="editor-form" on:submit=move |ev| on_plan_ack.run(ev)>
                                                    <label>
                                                        <span>"Alert ID"</span>
                                                        <input prop:value=move || ack_alert_id.get() on:input=move |event| ack_alert_id.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Expected revision"</span>
                                                        <input prop:value=move || ack_revision.get() on:input=move |event| ack_revision.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Acknowledgement note"</span>
                                                        <input prop:value=move || ack_note.get() on:input=move |event| ack_note.set(event_target_value(&event))/>
                                                    </label>
                                                    <div class="form-actions">
                                                        <button class="primary-button" type="submit" disabled=move || busy.get()>"Review alert acknowledgement"</button>
                                                    </div>
                                                </form>
                                            })}
                                        </div>

                                        <div>
                                            <h3>"Recurring schedules"</h3>
                                            <table class="resource-table">
                                                <thead>
                                                    <tr>
                                                        <th>"Name"</th>
                                                        <th>"Interval (s)"</th>
                                                        <th>"Enabled"</th>
                                                        <th>"Next due"</th>
                                                        <th>"Actions"</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {schedules.into_iter().map(|sched| {
                                                        let del_client = client.clone();
                                                        let del_slug = slug.clone();
                                                        let del_id = sched.schedule_id.clone();
                                                        view! {
                                                            <tr>
                                                                <td>{sched.name}</td>
                                                                <td>{sched.interval_seconds}</td>
                                                                <td>{if sched.enabled { "enabled" } else { "disabled" }}</td>
                                                                <td>{sched.next_due_at}</td>
                                                                <td>
                                                                    {can_schedule.then(|| view! {
                                                                        <button
                                                                            class="secondary-button"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                let client = del_client.clone();
                                                                                let slug = del_slug.clone();
                                                                                let schedule_id = del_id.clone();
                                                                                let key = idempotency_key("assessment-schedule-delete");
                                                                                busy.set(true);
                                                                                error.set(None);
                                                                                spawn_local(async move {
                                                                                    let result = client
                                                                                        .call::<_, aos_hub_api::TopologyPlanResponse>(
                                                                                            aos_hub_api::ASSESSMENT_SERVICE_PLAN_DELETE_ASSESSMENT_SCHEDULE_PATH,
                                                                                            &aos_hub_api::PlanDeleteAssessmentScheduleRequest {
                                                                                                registry_slug: slug,
                                                                                                schedule_id,
                                                                                                expected_resource_version: String::new(),
                                                                                                idempotency_key: key.clone(),
                                                                                            },
                                                                                        )
                                                                                        .await
                                                                                        .map_err(|failure| failure.to_string())
                                                                                        .and_then(|resp| PendingPlan::from_response(resp, key));
                                                                                    match result {
                                                                                        Ok(plan) => pending.set(Some((AssessmentPlanKind::DeleteSchedule, plan))),
                                                                                        Err(detail) => error.set(Some(detail)),
                                                                                    }
                                                                                    busy.set(false);
                                                                                });
                                                                            }
                                                                        >"Review delete"</button>
                                                                    })}
                                                                </td>
                                                            </tr>
                                                        }
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                            {can_schedule.then(|| view! {
                                                <form class="editor-form" on:submit=move |ev| on_plan_schedule.run(ev)>
                                                    <label>
                                                        <span>"Schedule name"</span>
                                                        <input prop:value=move || sched_name.get() on:input=move |event| sched_name.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Profiles"</span>
                                                        <input prop:value=move || sched_profiles.get() on:input=move |event| sched_profiles.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Interval seconds"</span>
                                                        <input prop:value=move || sched_interval.get() on:input=move |event| sched_interval.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <input
                                                            type="checkbox"
                                                            prop:checked=move || sched_enabled.get()
                                                            on:change=move |event| sched_enabled.set(event_target_checked(&event))
                                                        />
                                                        <span>"Enabled"</span>
                                                    </label>
                                                    <div class="form-actions">
                                                        <button class="primary-button" type="submit" disabled=move || busy.get()>"Review schedule update"</button>
                                                    </div>
                                                </form>
                                            })}
                                        </div>

                                        <div>
                                            <h3>"Vulnerability dispositions"</h3>
                                            <table class="resource-table">
                                                <thead>
                                                    <tr>
                                                        <th>"Subject"</th>
                                                        <th>"Advisory"</th>
                                                        <th>"Decision"</th>
                                                        <th>"Expires at"</th>
                                                        <th>"Actions"</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {dispositions.into_iter().map(|disp| {
                                                        let rev_client = client.clone();
                                                        let rev_slug = slug.clone();
                                                        let rev_id = disp.disposition_id.clone();
                                                        let active = disp.revoked_at == 0;
                                                        view! {
                                                            <tr>
                                                                <td><code>{disp.subject_ref}</code></td>
                                                                <td><code>{disp.advisory_id}</code></td>
                                                                <td>{disp.decision}</td>
                                                                <td>{disp.expires_at}</td>
                                                                <td>
                                                                    {(can_disposition && active).then(|| view! {
                                                                        <button
                                                                            class="secondary-button"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                let client = rev_client.clone();
                                                                                let slug = rev_slug.clone();
                                                                                let disposition_id = rev_id.clone();
                                                                                let key = idempotency_key("assessment-disposition-revoke");
                                                                                busy.set(true);
                                                                                error.set(None);
                                                                                spawn_local(async move {
                                                                                    let result = client
                                                                                        .call::<_, aos_hub_api::TopologyPlanResponse>(
                                                                                            aos_hub_api::ASSESSMENT_SERVICE_PLAN_REVOKE_ASSESSMENT_DISPOSITION_PATH,
                                                                                            &aos_hub_api::PlanRevokeAssessmentDispositionRequest {
                                                                                                registry_slug: slug,
                                                                                                disposition_id,
                                                                                                expected_resource_version: String::new(),
                                                                                                idempotency_key: key.clone(),
                                                                                            },
                                                                                        )
                                                                                        .await
                                                                                        .map_err(|failure| failure.to_string())
                                                                                        .and_then(|resp| PendingPlan::from_response(resp, key));
                                                                                    match result {
                                                                                        Ok(plan) => pending.set(Some((AssessmentPlanKind::RevokeDisposition, plan))),
                                                                                        Err(detail) => error.set(Some(detail)),
                                                                                    }
                                                                                    busy.set(false);
                                                                                });
                                                                            }
                                                                        >"Review revoke"</button>
                                                                    })}
                                                                </td>
                                                            </tr>
                                                        }
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                            {can_disposition.then(|| view! {
                                                <form class="editor-form" on:submit=move |ev| on_plan_disposition.run(ev)>
                                                    <label>
                                                        <span>"Subject reference"</span>
                                                        <input prop:value=move || disp_subject.get() on:input=move |event| disp_subject.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Advisory ID"</span>
                                                        <input prop:value=move || disp_advisory.get() on:input=move |event| disp_advisory.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Decision (not_affected|mitigated|accepted_risk|false_positive)"</span>
                                                        <input prop:value=move || disp_decision.get() on:input=move |event| disp_decision.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Justification"</span>
                                                        <input prop:value=move || disp_justification.get() on:input=move |event| disp_justification.set(event_target_value(&event))/>
                                                    </label>
                                                    <label>
                                                        <span>"Expires at (Unix seconds)"</span>
                                                        <input prop:value=move || disp_expires_at.get() on:input=move |event| disp_expires_at.set(event_target_value(&event))/>
                                                    </label>
                                                    <div class="form-actions">
                                                        <button class="primary-button" type="submit" disabled=move || busy.get()>"Review disposition"</button>
                                                    </div>
                                                </form>
                                            })}
                                        </div>
                                    </div>
                                }.into_any()
                            }
                        }
                    })
                }}
            </Suspense>
        </section>
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}
