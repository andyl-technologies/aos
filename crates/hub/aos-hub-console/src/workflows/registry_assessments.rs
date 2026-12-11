//! Registry package-assessment, scan, alert, schedule, and disposition workflows.
//!
//! Reads project the persisted inventory heads, immutable assessment records,
//! scan runs, alerts, recurring schedules, and vulnerability dispositions
//! without triggering outbound upstream I/O. Every state change follows the
//! Hub's immutable plan/apply review boundary using typed Connect-JSON RPCs.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HashValue, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::{
    display_or, format_utc_timestamp, parse_datetime_local_to_unix_secs,
    unix_secs_to_datetime_local,
};
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::registry_models::{
    ASSESSMENT_DISPOSITION_DECISIONS, MAX_ASSESSMENT_SCHEDULE_INTERVAL_SECS,
    MIN_ASSESSMENT_SCHEDULE_INTERVAL_SECS, disposition_status, format_cvss_tenths,
    selected_assessment_profiles, validate_assessment_decision,
    validate_assessment_schedule_interval,
};
use crate::transport::{ApiClient, direct_browser_now};

/// Default disposition validity window (90 days) when pre-populating the form.
const DEFAULT_DISPOSITION_WINDOW_SECS: i64 = 90 * 86_400;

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
struct AssessmentOverview {
    status: aos_hub_api::GetAssessmentStatusResponse,
    scans: aos_hub_api::ListScansResponse,
    alerts: aos_hub_api::ListAssessmentAlertsResponse,
    schedules: Vec<aos_hub_api::AssessmentSchedule>,
    dispositions: Vec<aos_hub_api::AssessmentDisposition>,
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
        draft_epoch: Option<RwSignal<u64>>,
    ) where
        RequestMessage: serde::Serialize + 'static,
    {
        let planned_epoch = draft_epoch.map(|epoch| epoch.get_untracked());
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
            let is_current = draft_epoch
                .zip(planned_epoch)
                .is_none_or(|(epoch, planned)| epoch.get_untracked() == planned);
            if is_current {
                match result {
                    Ok(plan) => pending.set(Some((kind, plan))),
                    Err(detail) => error.set(Some(detail)),
                }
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

    fn load_assessment_by_scan(
        &self,
        scan_id: String,
        selected_assessment: RwSignal<Option<aos_hub_api::GetAssessmentResponse>>,
    ) {
        let client = self.client.clone();
        let slug = self.slug.clone();
        let error = self.error;
        let busy = self.busy;
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::GetAssessmentResponse>(
                    aos_hub_api::ASSESSMENT_SERVICE_GET_ASSESSMENT_PATH,
                    &aos_hub_api::GetAssessmentRequest {
                        registry_slug: slug,
                        scan_id,
                        assessment_digest: String::new(),
                    },
                )
                .await
            {
                Ok(resp) => selected_assessment.set(Some(resp)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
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
    profile_filter: String,
    alert_state_filter: String,
    active_dispositions_only: bool,
) -> Result<AssessmentOverview, crate::transport::TransportError> {
    let status = client
        .call::<_, aos_hub_api::GetAssessmentStatusResponse>(
            aos_hub_api::ASSESSMENT_SERVICE_GET_ASSESSMENT_STATUS_PATH,
            &aos_hub_api::GetAssessmentStatusRequest {
                registry_slug: slug.clone(),
                profile: profile_filter,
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
                state: alert_state_filter,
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
                active_only: active_dispositions_only,
            },
        )
        .await?;
    Ok(AssessmentOverview {
        status,
        scans,
        alerts,
        schedules: schedules.schedules,
        dispositions: dispositions.dispositions,
    })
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

    let profile_filter = RwSignal::new(String::new());
    let alert_state_filter = RwSignal::new(String::new());
    let active_dispositions_only = RwSignal::new(false);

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
        let profile = profile_filter.get();
        let alert_state = alert_state_filter.get();
        let active_only = active_dispositions_only.get();
        load_assessment_overview(
            client.clone(),
            slug.clone(),
            profile,
            alert_state,
            active_only,
        )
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
                ctx=ctx.clone()
                selected_assessment=selected_assessment
                selected_scan=selected_scan
            />

            <Suspense fallback=move || view! { <p class="loading-row">"Loading package assessments…"</p> }>
                {move || {
                    let ctx = ctx.clone();
                    Suspend::new(async move {
                        match overview.await.as_ref() {
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                            Ok(data) => view! {
                                <div class="workflow-stack">
                                    <AssessmentHeadsSection
                                        ctx=ctx.clone()
                                        status=data.status.clone()
                                        profile_filter=profile_filter
                                        selected_assessment=selected_assessment
                                    />
                                    <AssessmentScansSection
                                        ctx=ctx.clone()
                                        can_scan=can_scan
                                        scans=data.scans.clone()
                                        selected_scan=selected_scan
                                        selected_assessment=selected_assessment
                                    />
                                    <AssessmentAlertsSection
                                        ctx=ctx.clone()
                                        can_ack=can_ack
                                        alerts=data.alerts.clone()
                                        state_filter=alert_state_filter
                                    />
                                    <AssessmentSchedulesSection
                                        ctx=ctx.clone()
                                        can_schedule=can_schedule
                                        schedules=data.schedules.clone()
                                    />
                                    <AssessmentDispositionsSection
                                        ctx=ctx
                                        can_disposition=can_disposition
                                        dispositions=data.dispositions.clone()
                                        active_only=active_dispositions_only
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
    ctx: AssessmentContext,
    selected_assessment: RwSignal<Option<aos_hub_api::GetAssessmentResponse>>,
    selected_scan: RwSignal<Option<aos_hub_api::AssessmentScan>>,
) -> impl IntoView {
    view! {
        {move || selected_assessment.get().map(|assessment| view! {
            <AssessmentDetailPanel assessment=assessment on_close=Callback::new(move |()| selected_assessment.set(None))/>
        })}

        {move || selected_scan.get().map(|scan| {
            let open_ctx = ctx.clone();
            let scan_id = scan.scan_id.clone();
            let can_open_assessment = scan.state == "completed" || !scan.assessment_digest.is_empty();
            let profiles = if scan.profiles.is_empty() {
                "none".to_string()
            } else {
                scan.profiles.join(", ")
            };
            view! {
                <section class="panel detail-panel">
                    <div class="compact-list-row">
                        <div>
                            <p class="section-kicker">"Scan detail"</p>
                            <h3>"Scan "<code>{scan.scan_id.clone()}</code></h3>
                        </div>
                        <StatusBadge state=scan.state.clone() positive=scan.state == "completed"/>
                    </div>
                    <div class="resource-identity">
                        <div><span>"Profiles"</span><strong>{profiles}</strong></div>
                        <div><span>"Requested by"</span><strong>{display_or(&scan.requested_by, "system")}</strong></div>
                        <div><span>"Updates"</span><strong>{scan.summary_updates}</strong></div>
                        <div><span>"Vulnerabilities"</span><strong>{scan.summary_vulnerabilities}</strong></div>
                        <div><span>"Coverage gaps"</span><strong>{scan.summary_coverage_gaps}</strong></div>
                        <div><span>"Created"</span><strong>{format_utc_timestamp(scan.created_at, "Unknown")}</strong></div>
                        <div><span>"Started"</span><strong>{format_utc_timestamp(scan.started_at, "Not started")}</strong></div>
                        <div><span>"Completed"</span><strong>{format_utc_timestamp(scan.completed_at, "In progress")}</strong></div>
                    </div>
                    {(!scan.assessment_digest.is_empty()).then(|| view! {
                        <div class="compact-list-row">
                            <span>"Assessment digest"</span>
                            <HashValue value=scan.assessment_digest.clone()/>
                        </div>
                    })}
                    {(!scan.error_summary.is_empty()).then(|| view! {
                        <InlineError detail=scan.error_summary.clone()/>
                    })}
                    <div class="form-actions">
                        {can_open_assessment.then(|| view! {
                            <button
                                class="button"
                                type="button"
                                disabled=move || open_ctx.busy.get()
                                on:click=move |_| {
                                    open_ctx.load_assessment_by_scan(scan_id.clone(), selected_assessment);
                                }
                            >"Open assessment"</button>
                        })}
                        <button class="secondary-button" type="button" on:click=move |_| selected_scan.set(None)>"Close scan"</button>
                    </div>
                </section>
            }
        })}
    }
}

#[component]
fn AssessmentDetailPanel(
    assessment: aos_hub_api::GetAssessmentResponse,
    on_close: Callback<()>,
) -> impl IntoView {
    view! {
        <section class="panel detail-panel">
            <div class="compact-list-row">
                <div>
                    <p class="section-kicker">"Immutable assessment record"</p>
                    <h3>"Assessment "<code>{assessment.assessment_digest.clone()}</code></h3>
                </div>
                <button class="secondary-button" type="button" on:click=move |_| on_close.run(())>"Close detail"</button>
            </div>
            <div class="resource-identity">
                <div><span>"Scan ID"</span><code>{assessment.scan_id}</code></div>
                <div><span>"Evaluated"</span><strong>{format_utc_timestamp(assessment.evaluated_at, "Unknown")}</strong></div>
                <div><span>"Subjects"</span><strong>{assessment.subjects_total}</strong></div>
                <div><span>"With updates"</span><strong>{assessment.subjects_with_updates}</strong></div>
                <div><span>"Unresolved vulns"</span><strong>{assessment.unresolved_vulnerabilities}</strong></div>
                <div><span>"Dispositioned vulns"</span><strong>{assessment.dispositioned_vulnerabilities}</strong></div>
                <div><span>"Coverage gaps"</span><strong>{assessment.coverage_gaps}</strong></div>
            </div>
            {if assessment.subjects.is_empty() {
                view! { <p class="muted">"No subject findings were recorded in this assessment."</p> }.into_any()
            } else {
                view! {
                    <div class="binding-list">
                        {assessment.subjects.into_iter().map(|subject| view! {
                            <AssessmentSubjectCard subject=subject/>
                        }).collect_view()}
                    </div>
                }.into_any()
            }}
        </section>
    }
}

#[component]
fn AssessmentSubjectCard(subject: aos_hub_api::AssessmentSubjectResult) -> impl IntoView {
    let has_findings = !subject.updates.is_empty() || !subject.vulnerabilities.is_empty();
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{format!("{} {}", display_or(&subject.package_name, "package"), subject.current_version)}</strong>
                    <code>{subject.subject_ref}</code>
                </div>
                <StatusBadge
                    state=format!("{} updates · {} vulns", subject.updates.len(), subject.vulnerabilities.len())
                    positive=subject.vulnerabilities.is_empty()
                />
            </div>

            {(!subject.coverage.is_empty()).then(|| view! {
                <div class="subworkflow">
                    <h4>"Profile coverage"</h4>
                    <div class="compact-list">
                        {subject.coverage.into_iter().map(|cov| {
                            let reasons = cov.reasons.join("; ");
                            view! {
                                <div class="compact-list-row">
                                    <div>
                                        <strong>{cov.profile}</strong>
                                        <span>{format!("{} / {} components evaluated", cov.components_evaluated, cov.components_total)}</span>
                                        {(!reasons.is_empty()).then(|| view! { <small class="muted">{reasons}</small> })}
                                    </div>
                                    <StatusBadge state=cov.state.clone() positive=cov.state == "complete"/>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                </div>
            })}

            {(!subject.updates.is_empty()).then(|| view! {
                <div class="subworkflow">
                    <h4>"Available updates"</h4>
                    <table class="resource-table">
                        <thead>
                            <tr>
                                <th>"Component"</th>
                                <th>"Current"</th>
                                <th>"Candidate"</th>
                                <th>"Provider"</th>
                                <th>"Upstream ID"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {subject.updates.into_iter().map(|update| view! {
                                <tr>
                                    <td><strong>{update.component_name}</strong></td>
                                    <td><code>{update.current_version}</code></td>
                                    <td><code>{update.candidate_version}</code></td>
                                    <td>{display_or(&update.provider, "unknown")}</td>
                                    <td><code>{display_or(&update.candidate_upstream_id, "—")}</code></td>
                                </tr>
                            }).collect_view()}
                        </tbody>
                    </table>
                </div>
            })}

            {(!subject.vulnerabilities.is_empty()).then(|| view! {
                <div class="subworkflow">
                    <h4>"Vulnerability findings"</h4>
                    <table class="resource-table">
                        <thead>
                            <tr>
                                <th>"Advisory"</th>
                                <th>"Component"</th>
                                <th>"Severity"</th>
                                <th>"CVSS"</th>
                                <th>"Fixed version"</th>
                                <th>"Disposition"</th>
                                <th>"Summary"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {subject.vulnerabilities.into_iter().map(|vuln| {
                                let aliases = vuln.aliases.join(", ");
                                let disposition = if vuln.disposition_decision.is_empty() {
                                    "unresolved".to_string()
                                } else {
                                    vuln.disposition_decision.clone()
                                };
                                let has_disposition = !vuln.disposition_decision.is_empty();
                                view! {
                                    <tr>
                                        <td>
                                            <code>{vuln.advisory_id}</code>
                                            {(!aliases.is_empty()).then(|| view! { <div><small class="muted">{aliases}</small></div> })}
                                            {vuln.known_exploited.then(|| view! { <StatusBadge state="KEV".to_string() positive=false/> })}
                                        </td>
                                        <td>{display_or(&vuln.component_name, "—")}</td>
                                        <td><StatusBadge state=display_or(&vuln.severity, "unknown") positive=false/></td>
                                        <td>{format_cvss_tenths(vuln.cvss_tenths)}</td>
                                        <td><code>{display_or(&vuln.fixed_version, "none")}</code></td>
                                        <td><StatusBadge state=disposition positive=has_disposition/></td>
                                        <td>{display_or(&vuln.summary, "No summary provided")}</td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                </div>
            })}

            {(!has_findings).then(|| view! {
                <p class="muted">"No updates or vulnerabilities reported for this subject."</p>
            })}
        </article>
    }
}

#[component]
fn AssessmentHeadsSection(
    ctx: AssessmentContext,
    status: aos_hub_api::GetAssessmentStatusResponse,
    profile_filter: RwSignal<String>,
    selected_assessment: RwSignal<Option<aos_hub_api::GetAssessmentResponse>>,
) -> impl IntoView {
    let truncated = !status.next_page_token.is_empty();
    let heads = status.heads;
    view! {
        <div>
            <div class="compact-list-row">
                <h3>{format!("Current assessment heads (inventory revision {})", status.inventory_revision)}</h3>
                <label>
                    <span>"Profile filter"</span>
                    <select
                        prop:value=move || profile_filter.get()
                        on:change=move |event| profile_filter.set(event_target_value(&event))
                    >
                        <option value="">"All profiles"</option>
                        <option value="updates">"Updates"</option>
                        <option value="vulnerabilities">"Vulnerabilities"</option>
                    </select>
                </label>
            </div>
            {truncated.then(|| view! {
                <p class="muted">"Showing the first 100 assessment heads. Narrow the profile filter or use the CLI for cursor continuation."</p>
            })}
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
                                        <td>{display_or(&head.highest_severity, "none")}</td>
                                        <td>
                                            <button
                                                class="secondary-button"
                                                type="button"
                                                disabled=move || inspect_ctx.busy.get()
                                                on:click=move |_| {
                                                    let client = inspect_ctx.client.clone();
                                                    let slug = inspect_ctx.slug.clone();
                                                    let error = inspect_ctx.error;
                                                    let busy = inspect_ctx.busy;
                                                    let digest = digest.clone();
                                                    error.set(None);
                                                    busy.set(true);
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
                                                        busy.set(false);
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
    scans: aos_hub_api::ListScansResponse,
    selected_scan: RwSignal<Option<aos_hub_api::AssessmentScan>>,
    selected_assessment: RwSignal<Option<aos_hub_api::GetAssessmentResponse>>,
) -> impl IntoView {
    let include_updates = RwSignal::new(true);
    let include_vulnerabilities = RwSignal::new(true);
    let confirming_cancel = RwSignal::new(None::<String>);
    let scan_epoch = watch_draft(
        move || {
            let _ = include_updates.get();
            let _ = include_vulnerabilities.get();
        },
        ctx.pending,
        ctx.error,
    );
    let plan_ctx = ctx.clone();
    let on_plan_scan = move |event: SubmitEvent| {
        event.prevent_default();
        let profiles = match selected_assessment_profiles(
            include_updates.get_untracked(),
            include_vulnerabilities.get_untracked(),
        ) {
            Ok(profiles) => profiles,
            Err(detail) => {
                plan_ctx.error.set(Some(detail));
                return;
            }
        };
        let key = idempotency_key("assessment-scan");
        plan_ctx.plan(
            AssessmentPlanKind::RequestScan,
            aos_hub_api::SCAN_SERVICE_PLAN_REQUEST_SCAN_PATH,
            aos_hub_api::PlanRequestScanRequest {
                registry_slug: plan_ctx.slug.clone(),
                profiles,
                expected_resource_version: String::new(),
                idempotency_key: key.clone(),
            },
            key,
            Some(scan_epoch),
        );
    };

    let truncated = !scans.next_page_token.is_empty();
    let scan_rows = scans.scans;

    view! {
        <div>
            <h3>"Scans"</h3>
            {can_scan.then(|| view! {
                <form class="editor-form" on:submit=on_plan_scan>
                    <fieldset class="choice-field">
                        <legend>"Assessment profiles"</legend>
                        <label class="checkbox-field">
                            <input
                                type="checkbox"
                                prop:checked=move || include_updates.get()
                                on:change=move |event| include_updates.set(event_target_checked(&event))
                            />
                            <span>"Updates"</span>
                        </label>
                        <label class="checkbox-field">
                            <input
                                type="checkbox"
                                prop:checked=move || include_vulnerabilities.get()
                                on:change=move |event| include_vulnerabilities.set(event_target_checked(&event))
                            />
                            <span>"Vulnerabilities"</span>
                        </label>
                    </fieldset>
                    <div class="form-actions">
                        <button class="primary-button" type="submit" disabled=move || ctx.busy.get()>"Review scan request"</button>
                    </div>
                </form>
            })}
            {truncated.then(|| view! {
                <p class="muted">"Showing the latest 25 scans. Use the CLI to page through older scans."</p>
            })}
            {if scan_rows.is_empty() {
                view! { <p class="muted">"No assessment scans have been recorded yet."</p> }.into_any()
            } else {
                view! {
                    <table class="resource-table">
                        <thead>
                            <tr>
                                <th>"Scan ID"</th>
                                <th>"State"</th>
                                <th>"Profiles"</th>
                                <th>"Requested by"</th>
                                <th>"Created"</th>
                                <th>"Updates"</th>
                                <th>"Vulns"</th>
                                <th>"Gaps"</th>
                                <th>"Actions"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {scan_rows.into_iter().map(|scan| {
                                let get_ctx = ctx.clone();
                                let get_id = scan.scan_id.clone();
                                let assess_ctx = ctx.clone();
                                let assess_id = scan.scan_id.clone();
                                let cancel_ctx = ctx.clone();
                                let cancel_id = scan.scan_id.clone();
                                let cancel_confirm_id = scan.scan_id.clone();
                                let cancel_check_id = scan.scan_id.clone();
                                let retry_ctx = ctx.clone();
                                let retry_id = scan.scan_id.clone();
                                let positive = scan.state == "completed";
                                let has_assessment = positive || !scan.assessment_digest.is_empty();
                                let cancellable = can_scan && matches!(scan.state.as_str(), "queued" | "running");
                                let retriable = can_scan && matches!(scan.state.as_str(), "failed" | "cancelled");
                                let profiles_label = if scan.profiles.is_empty() {
                                    "none".to_string()
                                } else {
                                    scan.profiles.join(", ")
                                };
                                let error_summary = scan.error_summary.clone();
                                view! {
                                    <tr>
                                        <td>
                                            <code>{scan.scan_id}</code>
                                            {(!error_summary.is_empty()).then(|| view! {
                                                <div><small class="muted">{error_summary}</small></div>
                                            })}
                                        </td>
                                        <td><StatusBadge state=scan.state positive=positive/></td>
                                        <td>{profiles_label}</td>
                                        <td>{display_or(&scan.requested_by, "system")}</td>
                                        <td>{format_utc_timestamp(scan.created_at, "Unknown")}</td>
                                        <td>{scan.summary_updates}</td>
                                        <td>{scan.summary_vulnerabilities}</td>
                                        <td>{scan.summary_coverage_gaps}</td>
                                        <td class="form-actions">
                                            <button
                                                class="secondary-button"
                                                type="button"
                                                disabled=move || get_ctx.busy.get()
                                                on:click=move |_| {
                                                    let client = get_ctx.client.clone();
                                                    let slug = get_ctx.slug.clone();
                                                    let error = get_ctx.error;
                                                    let busy = get_ctx.busy;
                                                    let scan_id = get_id.clone();
                                                    error.set(None);
                                                    busy.set(true);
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
                                                        busy.set(false);
                                                    });
                                                }
                                            >"Inspect"</button>
                                            {has_assessment.then(|| view! {
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || assess_ctx.busy.get()
                                                    on:click=move |_| {
                                                        assess_ctx.load_assessment_by_scan(assess_id.clone(), selected_assessment);
                                                    }
                                                >"Assessment"</button>
                                            })}
                                            {cancellable.then(|| view! {
                                                {move || if confirming_cancel.get().as_deref() == Some(cancel_check_id.as_str()) {
                                                    let cancel_ctx = cancel_ctx.clone();
                                                    let cancel_id = cancel_id.clone();
                                                    view! {
                                                        <button
                                                            class="danger-button"
                                                            type="button"
                                                            disabled=move || cancel_ctx.busy.get()
                                                            on:click=move |_| {
                                                                let cancel_ctx = cancel_ctx.clone();
                                                                let scan_id = cancel_id.clone();
                                                                confirming_cancel.set(None);
                                                                cancel_ctx.busy.set(true);
                                                                cancel_ctx.error.set(None);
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
                                                                    cancel_ctx.busy.set(false);
                                                                });
                                                            }
                                                        >"Confirm cancel"</button>
                                                        <button
                                                            class="secondary-button"
                                                            type="button"
                                                            disabled=move || ctx.busy.get()
                                                            on:click=move |_| confirming_cancel.set(None)
                                                        >"Keep"</button>
                                                    }.into_any()
                                                } else {
                                                    let confirm_id = cancel_confirm_id.clone();
                                                    view! {
                                                        <button
                                                            class="secondary-button"
                                                            type="button"
                                                            disabled=move || ctx.busy.get()
                                                            on:click=move |_| confirming_cancel.set(Some(confirm_id.clone()))
                                                        >"Cancel"</button>
                                                    }.into_any()
                                                }}
                                            })}
                                            {retriable.then(|| view! {
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || retry_ctx.busy.get()
                                                    on:click=move |_| {
                                                        let retry_ctx = retry_ctx.clone();
                                                        let scan_id = retry_id.clone();
                                                        retry_ctx.busy.set(true);
                                                        retry_ctx.error.set(None);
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
                                                            retry_ctx.busy.set(false);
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
                }.into_any()
            }}
        </div>
    }
}

#[component]
fn AssessmentAlertsSection(
    ctx: AssessmentContext,
    can_ack: bool,
    alerts: aos_hub_api::ListAssessmentAlertsResponse,
    state_filter: RwSignal<String>,
) -> impl IntoView {
    let ack_alert_id = RwSignal::new(String::new());
    let ack_revision = RwSignal::new("1".to_string());
    let ack_note = RwSignal::new(String::new());
    let ack_epoch = watch_draft(
        move || {
            let _ = ack_alert_id.get();
            let _ = ack_revision.get();
            let _ = ack_note.get();
        },
        ctx.pending,
        ctx.error,
    );
    let busy = ctx.busy;
    let plan_ctx = ctx.clone();
    let on_plan_ack = move |event: SubmitEvent| {
        event.prevent_default();
        let alert_id = ack_alert_id.get_untracked().trim().to_string();
        if alert_id.is_empty() {
            plan_ctx
                .error
                .set(Some("Alert ID is required.".to_string()));
            return;
        }
        let key = idempotency_key("assessment-alert-ack");
        plan_ctx.plan(
            AssessmentPlanKind::AckAlert,
            aos_hub_api::ASSESSMENT_SERVICE_PLAN_ACKNOWLEDGE_ASSESSMENT_ALERT_PATH,
            aos_hub_api::PlanAcknowledgeAssessmentAlertRequest {
                registry_slug: plan_ctx.slug.clone(),
                alert_id,
                note: ack_note.get_untracked().trim().to_string(),
                expected_resource_version: ack_revision.get_untracked().trim().to_string(),
                idempotency_key: key.clone(),
            },
            key,
            Some(ack_epoch),
        );
    };

    let truncated = !alerts.next_page_token.is_empty();
    let alert_rows = alerts.alerts;

    view! {
        <div>
            <div class="compact-list-row">
                <h3>"Alerts"</h3>
                <label>
                    <span>"State filter"</span>
                    <select
                        prop:value=move || state_filter.get()
                        on:change=move |event| state_filter.set(event_target_value(&event))
                    >
                        <option value="">"All states"</option>
                        <option value="open">"Open"</option>
                        <option value="acknowledged">"Acknowledged"</option>
                        <option value="resolved">"Resolved"</option>
                    </select>
                </label>
            </div>
            {truncated.then(|| view! {
                <p class="muted">"Showing the first 100 alerts. Filter by state or use the CLI for cursor continuation."</p>
            })}
            {if alert_rows.is_empty() {
                view! { <p class="muted">"No assessment alerts match the current filter."</p> }.into_any()
            } else {
                view! {
                    <table class="resource-table">
                        <thead>
                            <tr>
                                <th>"Alert"</th>
                                <th>"State"</th>
                                <th>"Profile"</th>
                                <th>"Severity"</th>
                                <th>"Subject & finding"</th>
                                <th>"Acknowledgement"</th>
                                <th>"Rev"</th>
                                <th>"Actions"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {alert_rows.into_iter().map(|alert| {
                                let positive = alert.state == "resolved";
                                let can_ack_row = can_ack && alert.state == "open";
                                let fill_id = alert.alert_id.clone();
                                let fill_rev = alert.revision.to_string();
                                let ack_summary = if alert.acknowledged_at > 0 || !alert.acknowledged_by.is_empty() {
                                    let by = display_or(&alert.acknowledged_by, "unknown");
                                    let at = format_utc_timestamp(alert.acknowledged_at, "unknown time");
                                    if alert.acknowledgement_note.is_empty() {
                                        format!("{by} at {at}")
                                    } else {
                                        format!("{by} at {at} — {}", alert.acknowledgement_note)
                                    }
                                } else {
                                    "—".to_string()
                                };
                                view! {
                                    <tr>
                                        <td>
                                            <div><strong>{display_or(&alert.title, "Alert")}</strong></div>
                                            <code>{alert.alert_id}</code>
                                        </td>
                                        <td><StatusBadge state=alert.state positive=positive/></td>
                                        <td>{display_or(&alert.profile, "—")}</td>
                                        <td>{display_or(&alert.severity, "—")}</td>
                                        <td>
                                            <div><code>{alert.subject_ref}</code></div>
                                            <div><small><code>{alert.finding_key}</code></small></div>
                                        </td>
                                        <td>{ack_summary}</td>
                                        <td>{alert.revision}</td>
                                        <td>
                                            {can_ack_row.then(|| view! {
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        ack_alert_id.set(fill_id.clone());
                                                        ack_revision.set(fill_rev.clone());
                                                    }
                                                >"Acknowledge"</button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                }.into_any()
            }}
            {can_ack.then(|| view! {
                <form class="editor-form" on:submit=on_plan_ack>
                    <label>
                        <span>"Alert ID"</span>
                        <input required prop:value=move || ack_alert_id.get() on:input=move |event| ack_alert_id.set(event_target_value(&event))/>
                    </label>
                    <label>
                        <span>"Expected revision"</span>
                        <input required prop:value=move || ack_revision.get() on:input=move |event| ack_revision.set(event_target_value(&event))/>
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
    let sched_updates = RwSignal::new(true);
    let sched_vulnerabilities = RwSignal::new(true);
    let sched_interval = RwSignal::new("86400".to_string());
    let sched_enabled = RwSignal::new(true);
    let sched_version = RwSignal::new(String::new());
    let sched_epoch = watch_draft(
        move || {
            let _ = sched_name.get();
            let _ = sched_updates.get();
            let _ = sched_vulnerabilities.get();
            let _ = sched_interval.get();
            let _ = sched_enabled.get();
            let _ = sched_version.get();
        },
        ctx.pending,
        ctx.error,
    );
    let busy = ctx.busy;
    let plan_ctx = ctx.clone();
    let on_plan_schedule = move |event: SubmitEvent| {
        event.prevent_default();
        let name = sched_name.get_untracked().trim().to_string();
        if name.is_empty() {
            plan_ctx
                .error
                .set(Some("Schedule name is required.".to_string()));
            return;
        }
        let profiles = match selected_assessment_profiles(
            sched_updates.get_untracked(),
            sched_vulnerabilities.get_untracked(),
        ) {
            Ok(profiles) => profiles,
            Err(detail) => {
                plan_ctx.error.set(Some(detail));
                return;
            }
        };
        let interval_seconds =
            match validate_assessment_schedule_interval(&sched_interval.get_untracked()) {
                Ok(seconds) => seconds,
                Err(detail) => {
                    plan_ctx.error.set(Some(detail));
                    return;
                }
            };
        let key = idempotency_key("assessment-schedule-upsert");
        plan_ctx.plan(
            AssessmentPlanKind::UpsertSchedule,
            aos_hub_api::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
            aos_hub_api::PlanUpsertAssessmentScheduleRequest {
                registry_slug: plan_ctx.slug.clone(),
                name,
                profiles,
                interval_seconds,
                enabled: sched_enabled.get_untracked(),
                service_account_id: 0,
                expected_resource_version: sched_version.get_untracked().trim().to_string(),
                idempotency_key: key.clone(),
            },
            key,
            Some(sched_epoch),
        );
    };

    view! {
        <div>
            <h3>"Recurring schedules"</h3>
            {if schedules.is_empty() {
                view! { <p class="muted">"No recurring assessment schedules are configured."</p> }.into_any()
            } else {
                view! {
                    <table class="resource-table">
                        <thead>
                            <tr>
                                <th>"Name"</th>
                                <th>"Profiles"</th>
                                <th>"Interval (s)"</th>
                                <th>"Enabled"</th>
                                <th>"Last run"</th>
                                <th>"Next due"</th>
                                <th>"Actions"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {schedules.into_iter().map(|sched| {
                                let del_ctx = ctx.clone();
                                let del_id = sched.schedule_id.clone();
                                let del_rev = sched.revision.to_string();
                                let edit_name = sched.name.clone();
                                let edit_has_updates = sched.profiles.iter().any(|p| p == "updates");
                                let edit_has_vulns = sched.profiles.iter().any(|p| p == "vulnerabilities");
                                let edit_interval = sched.interval_seconds.to_string();
                                let edit_enabled = sched.enabled;
                                let edit_version = sched.revision.to_string();
                                let profiles_label = if sched.profiles.is_empty() {
                                    "none".to_string()
                                } else {
                                    sched.profiles.join(", ")
                                };
                                view! {
                                    <tr>
                                        <td><strong>{sched.name}</strong></td>
                                        <td>{profiles_label}</td>
                                        <td>{sched.interval_seconds}</td>
                                        <td><StatusBadge state=if sched.enabled { "enabled".to_string() } else { "disabled".to_string() } positive=sched.enabled/></td>
                                        <td>{format_utc_timestamp(sched.last_run_at, "Never")}</td>
                                        <td>{format_utc_timestamp(sched.next_due_at, "Unscheduled")}</td>
                                        <td class="form-actions">
                                            {can_schedule.then(|| view! {
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        sched_name.set(edit_name.clone());
                                                        sched_updates.set(edit_has_updates);
                                                        sched_vulnerabilities.set(edit_has_vulns);
                                                        sched_interval.set(edit_interval.clone());
                                                        sched_enabled.set(edit_enabled);
                                                        sched_version.set(edit_version.clone());
                                                    }
                                                >"Edit"</button>
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        let key = idempotency_key("assessment-schedule-delete");
                                                        del_ctx.plan(
                                                            AssessmentPlanKind::DeleteSchedule,
                                                            aos_hub_api::ASSESSMENT_SERVICE_PLAN_DELETE_ASSESSMENT_SCHEDULE_PATH,
                                                            aos_hub_api::PlanDeleteAssessmentScheduleRequest {
                                                                registry_slug: del_ctx.slug.clone(),
                                                                schedule_id: del_id.clone(),
                                                                expected_resource_version: del_rev.clone(),
                                                                idempotency_key: key.clone(),
                                                            },
                                                            key,
                                                            None,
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
                }.into_any()
            }}
            {can_schedule.then(|| view! {
                <form class="editor-form" on:submit=on_plan_schedule>
                    <label>
                        <span>"Schedule name"</span>
                        <input required prop:value=move || sched_name.get() on:input=move |event| sched_name.set(event_target_value(&event))/>
                    </label>
                    <fieldset class="choice-field">
                        <legend>"Profiles"</legend>
                        <label class="checkbox-field">
                            <input
                                type="checkbox"
                                prop:checked=move || sched_updates.get()
                                on:change=move |event| sched_updates.set(event_target_checked(&event))
                            />
                            <span>"Updates"</span>
                        </label>
                        <label class="checkbox-field">
                            <input
                                type="checkbox"
                                prop:checked=move || sched_vulnerabilities.get()
                                on:change=move |event| sched_vulnerabilities.set(event_target_checked(&event))
                            />
                            <span>"Vulnerabilities"</span>
                        </label>
                    </fieldset>
                    <label>
                        <span>"Interval seconds (300–2592000)"</span>
                        <input
                            required
                            type="number"
                            min=MIN_ASSESSMENT_SCHEDULE_INTERVAL_SECS
                            max=MAX_ASSESSMENT_SCHEDULE_INTERVAL_SECS
                            prop:value=move || sched_interval.get()
                            on:input=move |event| sched_interval.set(event_target_value(&event))
                        />
                    </label>
                    <label class="checkbox-field">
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
    active_only: RwSignal<bool>,
) -> impl IntoView {
    let now_secs = direct_browser_now()
        .ok()
        .and_then(|now| i64::try_from(now).ok())
        .unwrap_or_default();
    let default_expiry = if now_secs > 0 {
        unix_secs_to_datetime_local(now_secs.saturating_add(DEFAULT_DISPOSITION_WINDOW_SECS))
    } else {
        String::new()
    };

    let disp_subject = RwSignal::new(String::new());
    let disp_advisory = RwSignal::new(String::new());
    let disp_decision = RwSignal::new("mitigated".to_string());
    let disp_justification = RwSignal::new(String::new());
    let disp_expires_at = RwSignal::new(default_expiry);
    let disp_epoch = watch_draft(
        move || {
            let _ = disp_subject.get();
            let _ = disp_advisory.get();
            let _ = disp_decision.get();
            let _ = disp_justification.get();
            let _ = disp_expires_at.get();
        },
        ctx.pending,
        ctx.error,
    );
    let busy = ctx.busy;
    let plan_ctx = ctx.clone();
    let on_plan_disposition = move |event: SubmitEvent| {
        event.prevent_default();
        let subject_ref = disp_subject.get_untracked().trim().to_string();
        if subject_ref.is_empty() {
            plan_ctx
                .error
                .set(Some("Subject reference is required.".to_string()));
            return;
        }
        let advisory_id = disp_advisory.get_untracked().trim().to_string();
        if advisory_id.is_empty() {
            plan_ctx
                .error
                .set(Some("Advisory ID is required.".to_string()));
            return;
        }
        let decision = match validate_assessment_decision(&disp_decision.get_untracked()) {
            Ok(decision) => decision.to_string(),
            Err(detail) => {
                plan_ctx.error.set(Some(detail));
                return;
            }
        };
        let expires_at = match parse_datetime_local_to_unix_secs(&disp_expires_at.get_untracked()) {
            Ok(ts) => ts,
            Err(detail) => {
                plan_ctx.error.set(Some(detail));
                return;
            }
        };
        let key = idempotency_key("assessment-disposition-create");
        plan_ctx.plan(
            AssessmentPlanKind::CreateDisposition,
            aos_hub_api::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
            aos_hub_api::PlanCreateAssessmentDispositionRequest {
                registry_slug: plan_ctx.slug.clone(),
                subject_ref,
                advisory_id,
                decision,
                justification: disp_justification.get_untracked().trim().to_string(),
                expires_at,
                expected_resource_version: String::new(),
                idempotency_key: key.clone(),
            },
            key,
            Some(disp_epoch),
        );
    };

    view! {
        <div>
            <div class="compact-list-row">
                <h3>"Vulnerability dispositions"</h3>
                <label class="checkbox-field">
                    <input
                        type="checkbox"
                        prop:checked=move || active_only.get()
                        on:change=move |event| active_only.set(event_target_checked(&event))
                    />
                    <span>"Active only"</span>
                </label>
            </div>
            {if dispositions.is_empty() {
                view! { <p class="muted">"No vulnerability dispositions recorded."</p> }.into_any()
            } else {
                view! {
                    <table class="resource-table">
                        <thead>
                            <tr>
                                <th>"Subject"</th>
                                <th>"Advisory"</th>
                                <th>"Decision"</th>
                                <th>"Status"</th>
                                <th>"Justification"</th>
                                <th>"Reviewed by"</th>
                                <th>"Expires"</th>
                                <th>"Revoked"</th>
                                <th>"Actions"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {dispositions.into_iter().map(|disp| {
                                let rev_ctx = ctx.clone();
                                let rev_id = disp.disposition_id.clone();
                                let (status_label, is_active) =
                                    disposition_status(disp.revoked_at, disp.expires_at, now_secs);
                                let can_revoke = can_disposition && disp.revoked_at == 0;
                                view! {
                                    <tr>
                                        <td><code>{disp.subject_ref}</code></td>
                                        <td><code>{disp.advisory_id}</code></td>
                                        <td>{disp.decision}</td>
                                        <td><StatusBadge state=status_label.to_string() positive=is_active/></td>
                                        <td>{display_or(&disp.justification, "—")}</td>
                                        <td>{display_or(&disp.reviewed_by, "—")}</td>
                                        <td>{format_utc_timestamp(disp.expires_at, "No expiry")}</td>
                                        <td>{format_utc_timestamp(disp.revoked_at, "—")}</td>
                                        <td>
                                            {can_revoke.then(|| view! {
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || busy.get()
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
                                                            None,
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
                }.into_any()
            }}
            {can_disposition.then(|| view! {
                <form class="editor-form" on:submit=on_plan_disposition>
                    <label>
                        <span>"Subject reference"</span>
                        <input required prop:value=move || disp_subject.get() on:input=move |event| disp_subject.set(event_target_value(&event))/>
                    </label>
                    <label>
                        <span>"Advisory ID"</span>
                        <input required prop:value=move || disp_advisory.get() on:input=move |event| disp_advisory.set(event_target_value(&event))/>
                    </label>
                    <label>
                        <span>"Decision"</span>
                        <select
                            prop:value=move || disp_decision.get()
                            on:change=move |event| disp_decision.set(event_target_value(&event))
                        >
                            {ASSESSMENT_DISPOSITION_DECISIONS.iter().map(|(value, label)| view! {
                                <option value=*value>{*label}</option>
                            }).collect_view()}
                        </select>
                    </label>
                    <label>
                        <span>"Justification"</span>
                        <input required prop:value=move || disp_justification.get() on:input=move |event| disp_justification.set(event_target_value(&event))/>
                    </label>
                    <label>
                        <span>"Expires at (UTC)"</span>
                        <input
                            required
                            type="datetime-local"
                            prop:value=move || disp_expires_at.get()
                            on:input=move |event| disp_expires_at.set(event_target_value(&event))
                        />
                    </label>
                    <div class="form-actions">
                        <button class="primary-button" type="submit" disabled=move || busy.get()>"Review disposition"</button>
                    </div>
                </form>
            })}
        </div>
    }
}
