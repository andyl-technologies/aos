//! Registry package-assessment, scan, alert, schedule, and disposition workflows.
//!
//! Reads project the persisted inventory heads, immutable assessment records,
//! scan runs, alerts, recurring schedules, and vulnerability dispositions
//! without triggering outbound upstream I/O. Every state change follows the
//! Hub's immutable plan/apply review boundary using typed Connect-JSON RPCs.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{PendingPlan, idempotency_key, spawn_workflow_task as spawn_local};
use crate::transport::ApiClient;

/// Which reviewed assessment mutation awaits confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssessmentPlanKind {
    RequestScan,
    AckAlert,
    UpsertSchedule,
    DeleteSchedule,
    CreateDisposition,
    RevokeDisposition,
}

impl AssessmentPlanKind {
    fn action_label(self) -> &'static str {
        match self {
            Self::RequestScan => "Start scan",
            Self::AckAlert => "Acknowledge alert",
            Self::UpsertSchedule => "Save schedule",
            Self::DeleteSchedule => "Delete schedule",
            Self::CreateDisposition => "Create disposition",
            Self::RevokeDisposition => "Revoke disposition",
        }
    }
}

#[derive(Clone)]
struct AssessmentContext {
    client: ApiClient,
    slug: String,
    refresh: RwSignal<u64>,
    busy: RwSignal<bool>,
    error: RwSignal<Option<String>>,
    notice: RwSignal<Option<String>>,
    pending: RwSignal<Option<(AssessmentPlanKind, PendingPlan)>>,
}

impl AssessmentContext {
    fn refresh_overview(&self) {
        self.refresh.update(|tick| *tick = tick.wrapping_add(1));
    }

    fn plan<RequestMessage>(
        &self,
        kind: AssessmentPlanKind,
        path: &'static str,
        request: RequestMessage,
        key: String,
    ) where
        RequestMessage: serde::Serialize + 'static,
    {
        let client = self.client.clone();
        let busy = self.busy;
        let error = self.error;
        let pending = self.pending;
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(path, &request)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|resp| PendingPlan::from_response(resp, key));
            match result {
                Ok(plan) => pending.set(Some((kind, plan))),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    }

    fn apply_callback(
        &self,
        selected_scan: RwSignal<Option<aos_hub_api::AssessmentScan>>,
    ) -> Callback<()> {
        let ctx = self.clone();
        Callback::new(move |()| {
            let Some((kind, reviewed)) = ctx.pending.get_untracked() else {
                return;
            };
            let ctx = ctx.clone();
            ctx.busy.set(true);
            ctx.error.set(None);
            ctx.notice.set(None);
            spawn_local(async move {
                let apply_req = reviewed.topology_apply();
                let outcome =
                    apply_assessment_plan(&ctx.client, kind, &apply_req, selected_scan).await;
                match outcome {
                    Ok(message) => {
                        ctx.pending.set(None);
                        ctx.notice.set(Some(message));
                        ctx.refresh_overview();
                    }
                    Err(detail) => ctx.error.set(Some(detail)),
                }
                ctx.busy.set(false);
            });
        })
    }
}

async fn apply_assessment_plan(
    client: &ApiClient,
    kind: AssessmentPlanKind,
    apply_req: &aos_hub_api::ApplyTopologyPlanRequest,
    selected_scan: RwSignal<Option<aos_hub_api::AssessmentScan>>,
) -> Result<String, String> {
    match kind {
        AssessmentPlanKind::RequestScan => client
            .call::<_, aos_hub_api::AssessmentScanResponse>(
                aos_hub_api::SCAN_SERVICE_REQUEST_SCAN_PATH,
                apply_req,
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
                apply_req,
            )
            .await
            .map(|_| "Acknowledged alert".to_string())
            .map_err(|failure| failure.to_string()),
        AssessmentPlanKind::UpsertSchedule => client
            .call::<_, aos_hub_api::AssessmentScheduleResponse>(
                aos_hub_api::ASSESSMENT_SERVICE_UPSERT_ASSESSMENT_SCHEDULE_PATH,
                apply_req,
            )
            .await
            .map(|_| "Saved assessment schedule".to_string())
            .map_err(|failure| failure.to_string()),
        AssessmentPlanKind::DeleteSchedule => client
            .call::<_, aos_hub_api::DeleteAssessmentScheduleResponse>(
                aos_hub_api::ASSESSMENT_SERVICE_DELETE_ASSESSMENT_SCHEDULE_PATH,
                apply_req,
            )
            .await
            .map(|_| "Deleted assessment schedule".to_string())
            .map_err(|failure| failure.to_string()),
        AssessmentPlanKind::CreateDisposition => client
            .call::<_, aos_hub_api::AssessmentDispositionResponse>(
                aos_hub_api::ASSESSMENT_SERVICE_CREATE_ASSESSMENT_DISPOSITION_PATH,
                apply_req,
            )
            .await
            .map(|_| "Recorded vulnerability disposition".to_string())
            .map_err(|failure| failure.to_string()),
        AssessmentPlanKind::RevokeDisposition => client
            .call::<_, aos_hub_api::AssessmentDispositionResponse>(
                aos_hub_api::ASSESSMENT_SERVICE_REVOKE_ASSESSMENT_DISPOSITION_PATH,
                apply_req,
            )
            .await
            .map(|_| "Revoked vulnerability disposition".to_string())
            .map_err(|failure| failure.to_string()),
    }
}

async fn load_assessment_overview(
    client: ApiClient,
    slug: String,
) -> Result<
    (
        aos_hub_api::GetAssessmentStatusResponse,
        Vec<aos_hub_api::AssessmentScan>,
        Vec<aos_hub_api::AssessmentAlert>,
        Vec<aos_hub_api::AssessmentSchedule>,
        Vec<aos_hub_api::AssessmentDisposition>,
    ),
    crate::transport::TransportError,
> {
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
    Ok((
        status,
        scans.scans,
        alerts.alerts,
        schedules.schedules,
        dispositions.dispositions,
    ))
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

    let can_scan = client.allows("assessment.scan");
    let can_ack = client.allows("assessment.alert.acknowledge");
    let can_schedule = client.allows("assessment.schedule.manage");
    let can_disposition = client.allows("assessment.disposition.review");

    let ctx = AssessmentContext {
        client: client.clone(),
        slug: slug.clone(),
        refresh,
        busy,
        error,
        notice,
        pending,
    };
    let on_apply = ctx.apply_callback(selected_scan);

    let overview = LocalResource::new(move || {
        let _tick = refresh.get();
        load_assessment_overview(client.clone(), slug.clone())
    });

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
                view! {
                    <ReviewedPlanCard
                        plan=reviewed.plan
                        applying=busy.get()
                        on_apply=on_apply
                        on_cancel=Callback::new(move |()| pending.set(None))
                        action_label=kind.action_label()
                    />
                }
            })}

            <AssessmentSelectionPanels
                selected_assessment=selected_assessment
                selected_scan=selected_scan
            />

            <Suspense fallback=move || view! { <p class="loading-row">"Loading package assessments…"</p> }>
                {move || {
                    let ctx = ctx.clone();
                    Suspend::new(async move {
                        match overview.await.as_ref() {
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                            Ok((status, scans, alerts, schedules, dispositions)) => view! {
                                <div class="workflow-stack">
                                    <AssessmentHeadsSection
                                        ctx=ctx.clone()
                                        inventory_revision=status.inventory_revision
                                        heads=status.heads.clone()
                                        selected_assessment=selected_assessment
                                    />
                                    <AssessmentScansSection
                                        ctx=ctx.clone()
                                        can_scan=can_scan
                                        scans=scans.clone()
                                        selected_scan=selected_scan
                                    />
                                    <AssessmentAlertsSection
                                        ctx=ctx.clone()
                                        can_ack=can_ack
                                        alerts=alerts.clone()
                                    />
                                    <AssessmentSchedulesSection
                                        ctx=ctx.clone()
                                        can_schedule=can_schedule
                                        schedules=schedules.clone()
                                    />
                                    <AssessmentDispositionsSection
                                        ctx=ctx
                                        can_disposition=can_disposition
                                        dispositions=dispositions.clone()
                                    />
                                </div>
                            }.into_any(),
                        }
                    })
                }}
            </Suspense>
        </section>
    }
}

#[component]
fn AssessmentSelectionPanels(
    selected_assessment: RwSignal<Option<aos_hub_api::GetAssessmentResponse>>,
    selected_scan: RwSignal<Option<aos_hub_api::AssessmentScan>>,
) -> impl IntoView {
    view! {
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
    }
}

#[component]
fn AssessmentHeadsSection(
    ctx: AssessmentContext,
    inventory_revision: i64,
    heads: Vec<aos_hub_api::AssessmentHead>,
    selected_assessment: RwSignal<Option<aos_hub_api::GetAssessmentResponse>>,
) -> impl IntoView {
    view! {
        <div>
            <h3>{format!("Current assessment heads (inventory revision {inventory_revision})")}</h3>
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
                                let inspect_ctx = ctx.clone();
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
                                                    let client = inspect_ctx.client.clone();
                                                    let slug = inspect_ctx.slug.clone();
                                                    let error = inspect_ctx.error;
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
    }
}

#[component]
fn AssessmentScansSection(
    ctx: AssessmentContext,
    can_scan: bool,
    scans: Vec<aos_hub_api::AssessmentScan>,
    selected_scan: RwSignal<Option<aos_hub_api::AssessmentScan>>,
) -> impl IntoView {
    let scan_profiles = RwSignal::new("updates,vulnerabilities".to_string());
    let plan_ctx = ctx.clone();
    let on_plan_scan = move |event: SubmitEvent| {
        event.prevent_default();
        let key = idempotency_key("assessment-scan");
        plan_ctx.plan(
            AssessmentPlanKind::RequestScan,
            aos_hub_api::SCAN_SERVICE_PLAN_REQUEST_SCAN_PATH,
            aos_hub_api::PlanRequestScanRequest {
                registry_slug: plan_ctx.slug.clone(),
                profiles: split_csv(&scan_profiles.get_untracked()),
                expected_resource_version: String::new(),
                idempotency_key: key.clone(),
            },
            key,
        );
    };

    view! {
        <div>
            <h3>"Scans"</h3>
            {can_scan.then(|| view! {
                <form class="editor-form" on:submit=on_plan_scan>
                    <label>
                        <span>"Profiles (comma-separated)"</span>
                        <input
                            prop:value=move || scan_profiles.get()
                            on:input=move |event| scan_profiles.set(event_target_value(&event))
                        />
                    </label>
                    <div class="form-actions">
                        <button class="primary-button" type="submit" disabled=move || ctx.busy.get()>"Review scan request"</button>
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
                        let get_ctx = ctx.clone();
                        let get_id = scan.scan_id.clone();
                        let cancel_ctx = ctx.clone();
                        let cancel_id = scan.scan_id.clone();
                        let retry_ctx = ctx.clone();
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
                                            let client = get_ctx.client.clone();
                                            let slug = get_ctx.slug.clone();
                                            let error = get_ctx.error;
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
                                                let cancel_ctx = cancel_ctx.clone();
                                                let scan_id = cancel_id.clone();
                                                spawn_local(async move {
                                                    match cancel_ctx.client
                                                        .call::<_, aos_hub_api::AssessmentScanResponse>(
                                                            aos_hub_api::SCAN_SERVICE_CANCEL_SCAN_PATH,
                                                            &aos_hub_api::CancelScanRequest {
                                                                registry_slug: cancel_ctx.slug.clone(),
                                                                scan_id,
                                                            },
                                                        )
                                                        .await
                                                    {
                                                        Ok(_) => {
                                                            cancel_ctx.notice.set(Some("Cancelled scan".to_string()));
                                                            cancel_ctx.refresh_overview();
                                                        }
                                                        Err(failure) => cancel_ctx.error.set(Some(failure.to_string())),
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
                                                let retry_ctx = retry_ctx.clone();
                                                let scan_id = retry_id.clone();
                                                spawn_local(async move {
                                                    match retry_ctx.client
                                                        .call::<_, aos_hub_api::AssessmentScanResponse>(
                                                            aos_hub_api::SCAN_SERVICE_RETRY_SCAN_PATH,
                                                            &aos_hub_api::RetryScanRequest {
                                                                registry_slug: retry_ctx.slug.clone(),
                                                                scan_id,
                                                                idempotency_key: idempotency_key("scan-retry"),
                                                            },
                                                        )
                                                        .await
                                                    {
                                                        Ok(_) => {
                                                            retry_ctx.notice.set(Some("Queued retry scan".to_string()));
                                                            retry_ctx.refresh_overview();
                                                        }
                                                        Err(failure) => retry_ctx.error.set(Some(failure.to_string())),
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
    }
}

#[component]
fn AssessmentAlertsSection(
    ctx: AssessmentContext,
    can_ack: bool,
    alerts: Vec<aos_hub_api::AssessmentAlert>,
) -> impl IntoView {
    let ack_alert_id = RwSignal::new(String::new());
    let ack_revision = RwSignal::new("1".to_string());
    let ack_note = RwSignal::new(String::new());
    let busy = ctx.busy;
    let on_plan_ack = move |event: SubmitEvent| {
        event.prevent_default();
        let key = idempotency_key("assessment-alert-ack");
        ctx.plan(
            AssessmentPlanKind::AckAlert,
            aos_hub_api::ASSESSMENT_SERVICE_PLAN_ACKNOWLEDGE_ASSESSMENT_ALERT_PATH,
            aos_hub_api::PlanAcknowledgeAssessmentAlertRequest {
                registry_slug: ctx.slug.clone(),
                alert_id: ack_alert_id.get_untracked(),
                note: ack_note.get_untracked(),
                expected_resource_version: ack_revision.get_untracked(),
                idempotency_key: key.clone(),
            },
            key,
        );
    };

    view! {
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
                <form class="editor-form" on:submit=on_plan_ack>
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
    }
}

#[component]
fn AssessmentSchedulesSection(
    ctx: AssessmentContext,
    can_schedule: bool,
    schedules: Vec<aos_hub_api::AssessmentSchedule>,
) -> impl IntoView {
    let sched_name = RwSignal::new("nightly".to_string());
    let sched_profiles = RwSignal::new("updates,vulnerabilities".to_string());
    let sched_interval = RwSignal::new("86400".to_string());
    let sched_enabled = RwSignal::new(true);
    let busy = ctx.busy;
    let plan_ctx = ctx.clone();
    let on_plan_schedule = move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(interval_seconds) = sched_interval.get_untracked().trim().parse::<i64>() else {
            plan_ctx.error.set(Some(
                "Schedule interval must be an integer number of seconds".to_string(),
            ));
            return;
        };
        let key = idempotency_key("assessment-schedule-upsert");
        plan_ctx.plan(
            AssessmentPlanKind::UpsertSchedule,
            aos_hub_api::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
            aos_hub_api::PlanUpsertAssessmentScheduleRequest {
                registry_slug: plan_ctx.slug.clone(),
                name: sched_name.get_untracked(),
                profiles: split_csv(&sched_profiles.get_untracked()),
                interval_seconds,
                enabled: sched_enabled.get_untracked(),
                service_account_id: 0,
                expected_resource_version: String::new(),
                idempotency_key: key.clone(),
            },
            key,
        );
    };

    view! {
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
                        let del_ctx = ctx.clone();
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
                                                let key = idempotency_key("assessment-schedule-delete");
                                                del_ctx.plan(
                                                    AssessmentPlanKind::DeleteSchedule,
                                                    aos_hub_api::ASSESSMENT_SERVICE_PLAN_DELETE_ASSESSMENT_SCHEDULE_PATH,
                                                    aos_hub_api::PlanDeleteAssessmentScheduleRequest {
                                                        registry_slug: del_ctx.slug.clone(),
                                                        schedule_id: del_id.clone(),
                                                        expected_resource_version: String::new(),
                                                        idempotency_key: key.clone(),
                                                    },
                                                    key,
                                                );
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
                <form class="editor-form" on:submit=on_plan_schedule>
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
    }
}

#[component]
fn AssessmentDispositionsSection(
    ctx: AssessmentContext,
    can_disposition: bool,
    dispositions: Vec<aos_hub_api::AssessmentDisposition>,
) -> impl IntoView {
    let disp_subject = RwSignal::new(String::new());
    let disp_advisory = RwSignal::new(String::new());
    let disp_decision = RwSignal::new("mitigated".to_string());
    let disp_justification = RwSignal::new(String::new());
    let disp_expires_at = RwSignal::new("1900000000".to_string());
    let busy = ctx.busy;
    let plan_ctx = ctx.clone();
    let on_plan_disposition = move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(expires_at) = disp_expires_at.get_untracked().trim().parse::<i64>() else {
            plan_ctx.error.set(Some(
                "Disposition expiry must be a Unix timestamp in seconds".to_string(),
            ));
            return;
        };
        let key = idempotency_key("assessment-disposition-create");
        plan_ctx.plan(
            AssessmentPlanKind::CreateDisposition,
            aos_hub_api::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
            aos_hub_api::PlanCreateAssessmentDispositionRequest {
                registry_slug: plan_ctx.slug.clone(),
                subject_ref: disp_subject.get_untracked(),
                advisory_id: disp_advisory.get_untracked(),
                decision: disp_decision.get_untracked(),
                justification: disp_justification.get_untracked(),
                expires_at,
                expected_resource_version: String::new(),
                idempotency_key: key.clone(),
            },
            key,
        );
    };

    view! {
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
                        let rev_ctx = ctx.clone();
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
                                                let key = idempotency_key("assessment-disposition-revoke");
                                                rev_ctx.plan(
                                                    AssessmentPlanKind::RevokeDisposition,
                                                    aos_hub_api::ASSESSMENT_SERVICE_PLAN_REVOKE_ASSESSMENT_DISPOSITION_PATH,
                                                    aos_hub_api::PlanRevokeAssessmentDispositionRequest {
                                                        registry_slug: rev_ctx.slug.clone(),
                                                        disposition_id: rev_id.clone(),
                                                        expected_resource_version: String::new(),
                                                        idempotency_key: key.clone(),
                                                    },
                                                    key,
                                                );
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
                <form class="editor-form" on:submit=on_plan_disposition>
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
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}
