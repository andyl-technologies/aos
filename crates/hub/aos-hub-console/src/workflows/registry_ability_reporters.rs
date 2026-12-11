//! Ability deployment reporter enrollment and live package overlay inspection.
//!
//! Reporter enrollment (`PlanConfigureReporter` -> `ConfigureReporter`) is a
//! reviewed `registry.configure` mutation that authorizes one live principal to
//! submit freshness-bounded deployment assertions for a deployment slot.
//! Overlay reads (`GetPackageOverlay`) require `audit.read` at the registry
//! scope and verify enrollment, principal liveness, and expiry on read.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::format_utc_timestamp;
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::registry_models::{
    ABILITY_REPORTER_PRINCIPAL_KINDS, build_get_package_ability_overlay_request,
    build_plan_configure_ability_reporter_request, format_ability_deployment_overlay_json,
};
use crate::transport::{ApiClient, TransportError};

/// Renders reporter configuration (for `registry.configure`) and live package
/// deployment overlay inspection (for `audit.read`) for one registry.
#[component]
pub(super) fn AbilityDeploymentSection(client: ApiClient, registry_id: String) -> impl IntoView {
    let can_configure = client.allows("registry.configure");
    let can_audit = client.allows("audit.read");

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Live ability deployment state"</p>
                    <h2>
                        "Ability deployment reporters"
                        <HelpTooltip
                            term="Ability deployment reporters"
                            summary="Enroll principals to report freshness-bounded runtime ability overlays for a deployment slot, and inspect authenticated package overlays."
                        />
                    </h2>
                </div>
            </div>
            {can_configure.then(|| view! {
                <AbilityReporterConfigForm
                    client=client.clone()
                    registry_id=registry_id.clone()
                />
            })}
            {can_audit.then(|| view! {
                <PackageOverlayInspector
                    client=client
                    registry_id=registry_id
                />
            })}
        </section>
    }
}

#[component]
fn AbilityReporterConfigForm(client: ApiClient, registry_id: String) -> impl IntoView {
    let deployment = RwSignal::new(String::new());
    let principal_kind = RwSignal::new("user".to_string());
    let principal_ref = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    let expected_version = RwSignal::new("0".to_string());

    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let applied = RwSignal::new(None::<aos_hub_api::AbilityDeploymentReporter>);
    let busy = RwSignal::new(false);

    let draft_epoch = watch_draft(
        move || {
            let _ = deployment.get();
            let _ = principal_kind.get();
            let _ = principal_ref.get();
            let _ = enabled.get();
            let _ = expected_version.get();
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let plan_registry = registry_id;
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        applied.set(None);

        let key = idempotency_key("ability-reporter-configure");
        let request = match build_plan_configure_ability_reporter_request(
            &plan_registry,
            &deployment.get_untracked(),
            &principal_kind.get_untracked(),
            &principal_ref.get_untracked(),
            enabled.get_untracked(),
            &expected_version.get_untracked(),
            &key,
        ) {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };

        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ABILITY_DEPLOYMENT_SERVICE_PLAN_CONFIGURE_REPORTER_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
            }
            busy.set(false);
        });
    };

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::AbilityDeploymentReporter>(
                    aos_hub_api::ABILITY_DEPLOYMENT_SERVICE_CONFIGURE_REPORTER_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(reporter) => {
                    expected_version.set(reporter.resource_version.to_string());
                    pending.set(None);
                    applied.set(Some(reporter));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <div class="subworkflow">
            <h3>"Configure deployment reporter"</h3>
            <p class="muted">
                "Enroll, replace, or revoke the principal authorized to submit live deployment reports for a slot. Any change increments the slot version and discards its prior overlay."
            </p>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Deployment slot"</span>
                    <input
                        required
                        placeholder="production"
                        prop:value=move || deployment.get()
                        on:input=move |event| deployment.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Principal kind"</span>
                    <select
                        prop:value=move || principal_kind.get()
                        on:change=move |event| principal_kind.set(event_target_value(&event))
                    >
                        {ABILITY_REPORTER_PRINCIPAL_KINDS
                            .iter()
                            .map(|(value, label)| view! { <option value=*value>{*label}</option> })
                            .collect_view()}
                    </select>
                </label>
                <label>
                    <span>
                        {move || if principal_kind.get() == "service_account" {
                            "Service account (<org>/<name>)"
                        } else {
                            "User email"
                        }}
                    </span>
                    <input
                        required
                        placeholder=move || if principal_kind.get() == "service_account" {
                            "acme/deployer"
                        } else {
                            "ops@example.com"
                        }
                        prop:value=move || principal_ref.get()
                        on:input=move |event| principal_ref.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Expected resource version (0 for new slot)"</span>
                    <input
                        type="number"
                        min="0"
                        prop:value=move || expected_version.get()
                        on:input=move |event| expected_version.set(event_target_value(&event))
                    />
                </label>
                <label class="checkbox-field full-field">
                    <input
                        type="checkbox"
                        prop:checked=move || enabled.get()
                        on:change=move |event| enabled.set(event_target_checked(&event))
                    />
                    <span>"Enable reporter enrollment (uncheck to revoke enrolled principal)"</span>
                </label>
                <div class="form-actions">
                    <button class="button" type="submit" disabled=move || busy.get()>
                        {move || if busy.get() {
                            "Planning…"
                        } else if enabled.get() {
                            "Review reporter enrollment"
                        } else {
                            "Review reporter revocation"
                        }}
                    </button>
                </div>
            </form>

            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard
                    plan=reviewed.plan
                    applying=busy.get()
                    on_apply=on_apply
                    on_cancel=Callback::new(move |()| pending.set(None))
                    action_label=if enabled.get_untracked() {
                        "Apply reporter enrollment"
                    } else {
                        "Apply reporter revocation"
                    }
                />
            })}
            {move || applied.get().map(|reporter| {
                let state_label = if reporter.enabled {
                    "enrolled".to_string()
                } else {
                    "revoked".to_string()
                };
                view! {
                    <article class="revision-card">
                        <div class="compact-list-row">
                            <div>
                                <strong>"Reporter updated"</strong>
                                <code>{format!("{} · {}", reporter.registry, reporter.deployment)}</code>
                            </div>
                            <StatusBadge state=state_label positive=reporter.enabled/>
                        </div>
                        <div class="resource-identity">
                            <div><span>"Principal kind"</span><code>{reporter.principal_kind}</code></div>
                            <div><span>"Principal"</span><strong>{reporter.principal_ref}</strong></div>
                            <div><span>"Resource version"</span><code>{reporter.resource_version}</code></div>
                        </div>
                    </article>
                }
            })}
        </div>
    }
}

#[derive(Clone, Debug, PartialEq)]
enum OverlayLookupOutcome {
    Found(aos_hub_api::PackageAbilityDeploymentResponse),
    NotFound(String),
}

#[component]
fn PackageOverlayInspector(client: ApiClient, registry_id: String) -> impl IntoView {
    let deployment = RwSignal::new(String::new());
    let registry_commit = RwSignal::new(String::new());
    let package = RwSignal::new(String::new());
    let version = RwSignal::new(String::new());
    let platform = RwSignal::new("x86_64-linux".to_string());

    let outcome = RwSignal::new(None::<OverlayLookupOutcome>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let request = match build_get_package_ability_overlay_request(
            &registry_id,
            &deployment.get_untracked(),
            &registry_commit.get_untracked(),
            &package.get_untracked(),
            &version.get_untracked(),
            &platform.get_untracked(),
        ) {
            Ok(request) => request,
            Err(detail) => {
                outcome.set(None);
                error.set(Some(detail));
                return;
            }
        };

        let client = client.clone();
        error.set(None);
        outcome.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::PackageAbilityDeploymentResponse>(
                    aos_hub_api::ABILITY_DEPLOYMENT_SERVICE_GET_PACKAGE_OVERLAY_PATH,
                    &request,
                )
                .await
            {
                Ok(response) => outcome.set(Some(OverlayLookupOutcome::Found(response))),
                Err(TransportError::Http {
                    status: 404,
                    detail,
                }) => {
                    outcome.set(Some(OverlayLookupOutcome::NotFound(detail)));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <div class="subworkflow">
            <h3>"Inspect package deployment overlay"</h3>
            <p class="muted">
                "Load the current fresh deployment assertion reported for one exact indexed package reference."
            </p>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"Deployment slot"</span>
                    <input
                        required
                        placeholder="production"
                        prop:value=move || deployment.get()
                        on:input=move |event| deployment.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Registry commit"</span>
                    <input
                        required
                        placeholder="64-hex commit SHA-256"
                        prop:value=move || registry_commit.get()
                        on:input=move |event| registry_commit.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Package"</span>
                    <input
                        required
                        placeholder="nginx"
                        prop:value=move || package.get()
                        on:input=move |event| package.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Version"</span>
                    <input
                        required
                        placeholder="1.27.0"
                        prop:value=move || version.get()
                        on:input=move |event| version.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Platform"</span>
                    <input
                        required
                        placeholder="x86_64-linux"
                        prop:value=move || platform.get()
                        on:input=move |event| platform.set(event_target_value(&event))
                    />
                </label>
                <div class="form-actions">
                    <button class="secondary-button" type="submit" disabled=move || busy.get()>
                        {move || if busy.get() { "Loading overlay…" } else { "Load overlay" }}
                    </button>
                </div>
            </form>

            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || outcome.get().map(|state| match state {
                OverlayLookupOutcome::NotFound(detail) => view! {
                    <p class="muted">
                        {format!("No fresh deployment overlay found for this package reference ({detail}).")}
                    </p>
                }
                .into_any(),
                OverlayLookupOutcome::Found(response) => {
                    let formatted = format_ability_deployment_overlay_json(&response.canonical_json);
                    view! {
                        <article class="revision-card">
                            <div class="compact-list-row">
                                <div>
                                    <strong>"Fresh deployment overlay"</strong>
                                    <code>{response.authority}</code>
                                </div>
                                <StatusBadge state="fresh".to_string() positive=true/>
                            </div>
                            <div class="resource-identity">
                                <div>
                                    <span>"Reporter version"</span>
                                    <code>{response.reporter_resource_version}</code>
                                </div>
                                <div>
                                    <span>"Received"</span>
                                    <strong>{format_utc_timestamp(response.received_at, "unknown")}</strong>
                                </div>
                                <div>
                                    <span>"Expires"</span>
                                    <strong>{format_utc_timestamp(response.expires_at, "unknown")}</strong>
                                </div>
                            </div>
                            {match formatted {
                                Ok(json) if !json.is_empty() => view! {
                                    <pre class="diff-view">{json}</pre>
                                }.into_any(),
                                Ok(_) => view! {
                                    <p class="muted">"Overlay payload is empty."</p>
                                }.into_any(),
                                Err(detail) => view! {
                                    <InlineError detail=detail/>
                                }.into_any(),
                            }}
                        </article>
                    }
                    .into_any()
                }
            })}
        </div>
    }
}
