//! Guided 4-step "New Registry & Frontend" setup wizard.
//!
//! Guides operators through creating (or selecting) a registry with optional
//! signing key enrollment, connecting storage bindings and write authority,
//! configuring Hub-served / Direct CDN / OCI `/v2` delivery, and optionally
//! applying binary-cache integration — keeping every durable change behind an
//! explicit reviewed Plan -> Apply boundary.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{CopyButton, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::parse_ed25519_public_key;
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;

use super::cache_integration_preview::CacheIntegrationPreview;
use super::gateways::binding_option_label;
use super::organization_scope::organization_authorization_scope;
use super::routes::{Routes, registry_surface};

/// One step in the guided registry setup flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WizardStep {
    RegistryAndTrust,
    StorageAndPlacement,
    FrontendAndDelivery,
    BinaryCacheIntegration,
}

impl WizardStep {
    const ALL: [Self; 4] = [
        Self::RegistryAndTrust,
        Self::StorageAndPlacement,
        Self::FrontendAndDelivery,
        Self::BinaryCacheIntegration,
    ];

    fn number(self) -> usize {
        match self {
            Self::RegistryAndTrust => 1,
            Self::StorageAndPlacement => 2,
            Self::FrontendAndDelivery => 3,
            Self::BinaryCacheIntegration => 4,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::RegistryAndTrust => "Registry & trust",
            Self::StorageAndPlacement => "Storage & placement",
            Self::FrontendAndDelivery => "Frontend & delivery",
            Self::BinaryCacheIntegration => "Binary cache (optional)",
        }
    }

    fn next(self) -> Option<Self> {
        match self {
            Self::RegistryAndTrust => Some(Self::StorageAndPlacement),
            Self::StorageAndPlacement => Some(Self::FrontendAndDelivery),
            Self::FrontendAndDelivery => Some(Self::BinaryCacheIntegration),
            Self::BinaryCacheIntegration => None,
        }
    }

    fn prev(self) -> Option<Self> {
        match self {
            Self::RegistryAndTrust => None,
            Self::StorageAndPlacement => Some(Self::RegistryAndTrust),
            Self::FrontendAndDelivery => Some(Self::StorageAndPlacement),
            Self::BinaryCacheIntegration => Some(Self::FrontendAndDelivery),
        }
    }
}

/// Active registry identity carried across all four wizard steps.
#[derive(Clone, Debug)]
struct WizardRegistry {
    slug: String,
    stable_id: String,
    authorization_scope_key: String,
    visibility: String,
}

impl WizardRegistry {
    fn from_api(registry: &aos_hub_api::Registry) -> Self {
        Self {
            slug: registry.slug.clone(),
            stable_id: registry.stable_id.clone(),
            authorization_scope_key: registry.authorization_scope_key.clone(),
            visibility: registry.visibility.clone(),
        }
    }
}

/// Renders the 4-step guided "New Registry & Frontend" wizard for one organization.
#[component]
pub(super) fn SetupWizard(client: ApiClient, organization: String) -> impl IntoView {
    let step = RwSignal::new(WizardStep::RegistryAndTrust);
    let active_registry = RwSignal::new(None::<WizardRegistry>);

    let scope_client = client.clone();
    let scope_org = organization.clone();
    let org_scope = LocalResource::new(move || {
        let client = scope_client.clone();
        let org = scope_org.clone();
        async move { organization_authorization_scope(&client, org).await }
    });

    view! {
        <div class="workflow-stack">
            <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Guided setup"</p>
                        <div class="section-title">
                            <h2>"New Registry & Frontend Wizard"</h2>
                            <HelpTooltip
                                term="New Registry & Frontend Wizard"
                                summary="Create or select a registry, attach storage and write authority, configure Hub-served / Direct CDN / OCI delivery, and optionally connect a binary cache."
                            />
                        </div>
                        <p>"Every durable change still passes through explicit server-reviewed Plan and Apply confirmation."</p>
                    </div>
                    <a class="secondary-button" href=format!("/-/org/{organization}/registries")>
                        "Back to registries"
                    </a>
                </div>
                <ol class="wizard-stepper" aria-label="Setup wizard steps">
                    {WizardStep::ALL.into_iter().map(|item| {
                        let clickable = move || {
                            item == WizardStep::RegistryAndTrust || active_registry.get().is_some()
                        };
                        let is_active = move || step.get() == item;
                        let is_done = move || step.get().number() > item.number();
                        view! {
                            <li class=move || {
                                if is_active() {
                                    "wizard-step wizard-step-active"
                                } else if is_done() {
                                    "wizard-step wizard-step-done"
                                } else {
                                    "wizard-step"
                                }
                            }>
                                <button
                                    type="button"
                                    class="wizard-step-button"
                                    disabled=move || !clickable()
                                    on:click=move |_| {
                                        if clickable() {
                                            step.set(item);
                                        }
                                    }
                                >
                                    <span class="wizard-step-index">{item.number()}</span>
                                    <span>{item.title()}</span>
                                </button>
                            </li>
                        }
                    }).collect_view()}
                </ol>
                {move || active_registry.get().map(|reg| view! {
                    <div class="resource-identity">
                        <div><span>"Active registry"</span><code>{reg.slug.clone()}</code></div>
                        <div><span>"Stable ID"</span><code>{reg.stable_id}</code></div>
                        <div><span>"Visibility"</span><strong>{reg.visibility}</strong></div>
                        <div>
                            <span>"Scope"</span>
                            <div class="copy-row">
                                <code>{reg.authorization_scope_key.clone()}</code>
                                <CopyButton value=reg.authorization_scope_key label="Copy"/>
                            </div>
                        </div>
                    </div>
                })}
            </section>

            <Suspense fallback=move || view! { <section class="panel"><p class="loading-row">"Loading organization scope…"</p></section> }>
                {move || {
                    let client = client.clone();
                    let organization = organization.clone();
                    Suspend::new(async move {
                        match org_scope.await.as_ref() {
                            Ok(owner_scope_key) => {
                                let owner_scope = owner_scope_key.clone();
                                view! {
                                    {move || {
                                        let client = client.clone();
                                        let organization = organization.clone();
                                        let owner_scope = owner_scope.clone();
                                        match step.get() {
                                            WizardStep::RegistryAndTrust => view! {
                                                <StepRegistryAndTrust
                                                    client=client
                                                    organization=organization
                                                    active_registry=active_registry
                                                    step=step
                                                />
                                            }.into_any(),
                                            WizardStep::StorageAndPlacement => match active_registry.get() {
                                                Some(registry) => view! {
                                                    <StepStorageAndPlacement
                                                        client=client
                                                        organization=organization
                                                        owner_scope_key=owner_scope
                                                        registry=registry
                                                        step=step
                                                    />
                                                }.into_any(),
                                                None => view! {
                                                    <section class="panel"><p class="muted">"Complete Step 1 first to select or create a registry."</p></section>
                                                }.into_any(),
                                            },
                                            WizardStep::FrontendAndDelivery => match active_registry.get() {
                                                Some(registry) => view! {
                                                    <StepFrontendAndDelivery
                                                        client=client
                                                        registry=registry
                                                        step=step
                                                    />
                                                }.into_any(),
                                                None => view! {
                                                    <section class="panel"><p class="muted">"Complete Step 1 first to select or create a registry."</p></section>
                                                }.into_any(),
                                            },
                                            WizardStep::BinaryCacheIntegration => match active_registry.get() {
                                                Some(registry) => view! {
                                                    <StepBinaryCacheIntegration
                                                        client=client
                                                        organization=organization
                                                        owner_scope_key=owner_scope
                                                        registry=registry
                                                        step=step
                                                    />
                                                }.into_any(),
                                                None => view! {
                                                    <section class="panel"><p class="muted">"Complete Step 1 first to select or create a registry."</p></section>
                                                }.into_any(),
                                            },
                                        }
                                    }}
                                }.into_any()
                            }
                            Err(detail) => view! {
                                <section class="panel"><InlineError detail=detail.clone()/></section>
                            }.into_any(),
                        }
                    })
                }}
            </Suspense>
        </div>
    }
}

#[component]
fn WizardNavFooter(step: RwSignal<WizardStep>, can_advance: Signal<bool>) -> impl IntoView {
    view! {
        <div class="form-actions wizard-footer">
            {move || step.get().prev().map(|prev| view! {
                <button class="secondary-button" type="button" on:click=move |_| step.set(prev)>
                    {format!("← Back: {}", prev.title())}
                </button>
            })}
            {move || step.get().next().map(|next| view! {
                <button
                    class="button"
                    type="button"
                    disabled=move || !can_advance.get()
                    on:click=move |_| step.set(next)
                >
                    {format!("Next: {} →", next.title())}
                </button>
            })}
        </div>
    }
}

#[component]
fn StepRegistryAndTrust(
    client: ApiClient,
    organization: String,
    active_registry: RwSignal<Option<WizardRegistry>>,
    step: RwSignal<WizardStep>,
) -> impl IntoView {
    let can_create = client.allows("registry.configure");
    let can_manage_keys = client.allows("keys.manage");
    let projects_client = client.clone();
    let projects_org = organization.clone();
    let projects = LocalResource::new(move || {
        let client = projects_client.clone();
        let org_slug = projects_org.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListProjectsResponse, _, _, _>(
                    aos_hub_api::PROJECT_SERVICE_LIST_PROJECTS_PATH,
                    move |page_token| aos_hub_api::ListProjectsRequest {
                        org_slug: org_slug.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.projects, response.next_page_token),
                )
                .await
        }
    });
    let regs_client = client.clone();
    let regs_prefix = format!("{organization}/");
    let existing_registries = LocalResource::new(move || {
        let client = regs_client.clone();
        let prefix = regs_prefix.clone();
        async move {
            let all = client
                .collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
                    aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
                    |page_token| aos_hub_api::ListRegistriesRequest {
                        page_size: 250,
                        page_token,
                    },
                    |response| (response.registries, response.next_page_token),
                )
                .await?;
            Ok::<_, crate::transport::TransportError>(
                all.into_iter()
                    .filter(|reg| reg.slug.starts_with(&prefix))
                    .collect::<Vec<_>>(),
            )
        }
    });

    let project_path = RwSignal::new(String::new());
    let name = RwSignal::new(String::new());
    let visibility = RwSignal::new("private".to_string());
    let enroll_key = RwSignal::new(false);
    let key_name = RwSignal::new(String::new());
    let public_key = RwSignal::new(String::new());
    let fingerprint = RwSignal::new(String::new());
    let key_hint = RwSignal::new(None::<String>);

    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = (project_path.get(), name.get(), visibility.get());
        },
        pending,
        error,
    );

    let key_pending = RwSignal::new(None::<PendingPlan>);
    let key_error = RwSignal::new(None::<String>);
    let key_busy = RwSignal::new(false);
    let key_enrolled = RwSignal::new(false);
    let enrolled_key = RwSignal::new(None::<(String, u64)>);
    let usage_pending = RwSignal::new(None::<PendingPlan>);
    let usage_error = RwSignal::new(None::<String>);
    let usage_busy = RwSignal::new(false);
    let usage_attached = RwSignal::new(false);
    let last_registry_id = RwSignal::new(active_registry.get_untracked().map(|reg| reg.stable_id));
    Effect::new(move |_| {
        let current_id = active_registry.get().map(|reg| reg.stable_id);
        if current_id != last_registry_id.get_untracked() {
            last_registry_id.set(current_id);
            key_pending.set(None);
            key_error.set(None);
            key_enrolled.set(false);
            enrolled_key.set(None);
            usage_pending.set(None);
            usage_error.set(None);
            usage_attached.set(false);
            key_name.set(String::new());
            public_key.set(String::new());
            fingerprint.set(String::new());
            key_hint.set(None);
        }
    });
    let key_draft_epoch = watch_draft(
        move || {
            let _ = (key_name.get(), public_key.get(), fingerprint.get());
        },
        key_pending,
        key_error,
    );

    let on_key_input = move |value: String| {
        public_key.set(value.clone());
        if value.trim().is_empty() {
            fingerprint.set(String::new());
            key_hint.set(None);
            return;
        }
        match parse_ed25519_public_key(&value) {
            Ok((parsed_name, _, computed)) => {
                if let Some(parsed_name) = parsed_name {
                    if key_name.get_untracked().trim().is_empty() {
                        key_name.set(parsed_name);
                    }
                }
                fingerprint.set(computed);
                key_hint.set(None);
            }
            Err(detail) => {
                fingerprint.set(String::new());
                key_hint.set(Some(detail));
            }
        }
    };

    let plan_client = client.clone();
    let plan_org = organization.clone();
    let on_plan_registry = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let key = idempotency_key("wizard-registry-create");
        let request = aos_hub_api::PlanCreateRegistryRequest {
            org_slug: plan_org.clone(),
            project_path: project_path.get_untracked().trim().to_string(),
            name: name.get_untracked().trim().to_string(),
            visibility: visibility.get_untracked(),
            trust_keys: Vec::new(),
            idempotency_key: key.clone(),
            expected_resource_version: String::new(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::REGISTRY_SERVICE_PLAN_CREATE_REGISTRY_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) if draft_epoch.get_untracked() == planned_epoch => {
                    pending.set(Some(reviewed));
                }
                Ok(_) => {}
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };

    let apply_client = client.clone();
    let on_apply_registry = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_CREATE_REGISTRY_PATH,
                    &reviewed.registry_apply(),
                )
                .await
            {
                Ok(response) => match response.registry {
                    Some(registry) => {
                        pending.set(None);
                        active_registry.set(Some(WizardRegistry::from_api(&registry)));
                        if !enroll_key.get_untracked() {
                            step.set(WizardStep::StorageAndPlacement);
                        }
                    }
                    None => error.set(Some("The Hub omitted the created registry.".to_string())),
                },
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let key_plan_client = client.clone();
    let on_plan_key = Callback::new(move |event: SubmitEvent| {
        event.prevent_default();
        key_pending.set(None);
        let Some(reg) = active_registry.get_untracked() else {
            key_error.set(Some("Create or select a registry first.".to_string()));
            return;
        };
        let (_, canonical_key, computed_fp) =
            match parse_ed25519_public_key(&public_key.get_untracked()) {
                Ok(parsed) => parsed,
                Err(detail) => {
                    key_error.set(Some(detail));
                    return;
                }
            };
        let submitted_fp = {
            let current = fingerprint.get_untracked().trim().to_ascii_lowercase();
            if current.is_empty() {
                computed_fp
            } else {
                current
            }
        };
        let planned_epoch = key_draft_epoch.get_untracked();
        let client = key_plan_client.clone();
        let key = idempotency_key("wizard-signing-key-enroll");
        let request = aos_hub_api::PlanSigningKeyMutationRequest {
            scope_key: reg.authorization_scope_key,
            name: key_name.get_untracked().trim().to_string(),
            public_key: canonical_key,
            public_key_fingerprint: submitted_fp,
            custody: "external".to_string(),
            expected_resource_version: String::new(),
            idempotency_key: key.clone(),
        };
        key_busy.set(true);
        key_error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::SIGNING_KEY_SERVICE_PLAN_ENROLL_SIGNING_KEY_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) if key_draft_epoch.get_untracked() == planned_epoch => {
                    key_pending.set(Some(reviewed));
                }
                Ok(_) => {}
                Err(detail) => key_error.set(Some(detail)),
            }
            key_busy.set(false);
        });
    });

    let key_apply_client = client.clone();
    let on_apply_key = Callback::new(move |()| {
        let Some(reviewed) = key_pending.get_untracked() else {
            return;
        };
        let client = key_apply_client.clone();
        key_busy.set(true);
        key_error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::SigningKeyResponse>(
                    aos_hub_api::SIGNING_KEY_SERVICE_ENROLL_SIGNING_KEY_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(response) => {
                    key_pending.set(None);
                    key_enrolled.set(true);
                    if let Some(signing_key) = response.signing_key {
                        let generation = signing_key
                            .latest_generation
                            .map(|item| item.generation)
                            .unwrap_or(1);
                        enrolled_key.set(Some((signing_key.stable_id, generation)));
                    }
                }
                Err(failure) => key_error.set(Some(failure.to_string())),
            }
            key_busy.set(false);
        });
    });

    let usage_plan_client = client.clone();
    let on_plan_usage = Callback::new(move |()| {
        let Some(reg) = active_registry.get_untracked() else {
            return;
        };
        let Some((signing_key_stable_id, signing_key_generation)) = enrolled_key.get_untracked()
        else {
            return;
        };
        let client = usage_plan_client.clone();
        let key = idempotency_key("wizard-signing-key-usage");
        let request = aos_hub_api::PlanSigningKeyUsageRequest {
            consumer_stable_id: reg.stable_id,
            purpose: "registry_publication".to_string(),
            signing_key_stable_id,
            signing_key_generation,
            state: "active".to_string(),
            expected_resource_version: "absent".to_string(),
            idempotency_key: key.clone(),
        };
        usage_busy.set(true);
        usage_error.set(None);
        usage_pending.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::SIGNING_KEY_SERVICE_PLAN_SET_SIGNING_KEY_USAGE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) => usage_pending.set(Some(reviewed)),
                Err(detail) => usage_error.set(Some(detail)),
            }
            usage_busy.set(false);
        });
    });

    let usage_apply_client = client;
    let on_apply_usage = Callback::new(move |()| {
        let Some(reviewed) = usage_pending.get_untracked() else {
            return;
        };
        let client = usage_apply_client.clone();
        usage_busy.set(true);
        usage_error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::SigningKeyUsageResponse>(
                    aos_hub_api::SIGNING_KEY_SERVICE_SET_SIGNING_KEY_USAGE_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => {
                    usage_pending.set(None);
                    usage_attached.set(true);
                }
                Err(failure) => usage_error.set(Some(failure.to_string())),
            }
            usage_busy.set(false);
        });
    });

    let selected_existing = RwSignal::new(String::new());
    let can_advance = Signal::derive(move || active_registry.get().is_some());

    view! {
        <section class="panel editor-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Step 1 of 4"</p>
                    <h3>"Registry & trust"</h3>
                    <p>"Create a new registry in this organization (and optionally enroll an Ed25519 signing key), or select an existing registry to configure its storage, delivery, and caches."</p>
                </div>
            </div>

            {can_create.then(|| view! {
                <form class="editor-form compact-form" on:submit=on_plan_registry>
                    <label>
                        <span>"Project"</span>
                        <Suspense fallback=move || view! { <select disabled><option>"Loading projects…"</option></select> }>
                            {move || Suspend::new(async move {
                                match projects.await.as_ref() {
                                    Ok(list) => view! {
                                        <select prop:value=move || project_path.get() on:change=move |event| project_path.set(event_target_value(&event))>
                                            <option value="">"Organization root (no project)"</option>
                                            {list.iter().cloned().map(|project| {
                                                let label = if project.name.is_empty() {
                                                    project.path.clone()
                                                } else {
                                                    format!("{} ({})", project.path, project.name)
                                                };
                                                view! { <option value=project.path>{label}</option> }
                                            }).collect_view()}
                                        </select>
                                    }.into_any(),
                                    Err(_) => view! {
                                        <input placeholder="Optional project path" prop:value=move || project_path.get() on:input=move |event| project_path.set(event_target_value(&event))/>
                                    }.into_any(),
                                }
                            })}
                        </Suspense>
                    </label>
                    <label>
                        <span>"Registry slug"</span>
                        <input required placeholder="packages" prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/>
                    </label>
                    <label>
                        <span>"Visibility"</span>
                        <select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))>
                            <option value="private">"Private"</option>
                            <option value="internal">"Internal"</option>
                            <option value="public">"Public"</option>
                        </select>
                    </label>
                    {can_manage_keys.then(|| view! {
                        <label class="checkbox-field full-field">
                            <input type="checkbox" prop:checked=move || enroll_key.get() on:change=move |event| enroll_key.set(event_target_checked(&event))/>
                            <span>"Enroll an Ed25519 signing key after registry creation"</span>
                        </label>
                    })}
                    <div class="form-actions">
                        <button class="button" type="submit" disabled=move || busy.get()>
                            "Review registry creation"
                        </button>
                    </div>
                </form>
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard
                    plan=reviewed.plan
                    applying=busy.get()
                    on_apply=on_apply_registry
                    on_cancel=Callback::new(move |()| pending.set(None))
                />
            })}

            {move || (can_manage_keys && active_registry.get().is_some() && enroll_key.get()).then(|| view! {
                <div class="subworkflow">
                    <h4>"Enroll signing key"</h4>
                    <p class="field-note">"Paste an Ed25519 public key (raw base64 or name:Ed25519:base64); the SHA-256 fingerprint is computed automatically in your browser."</p>
                    <form class="editor-form compact-form" on:submit=move |event| on_plan_key.run(event)>
                        <label>
                            <span>"Key name"</span>
                            <input required placeholder="release-key-1" prop:value=move || key_name.get() on:input=move |event| key_name.set(event_target_value(&event))/>
                        </label>
                        <label class="full-field">
                            <span>"Ed25519 public key"</span>
                            <input required spellcheck="false" placeholder="Base64 public key or name:Ed25519:base64" prop:value=move || public_key.get() on:input=move |event| on_key_input(event_target_value(&event))/>
                            {move || key_hint.get().map(|hint| view! { <small class="field-note">{hint}</small> })}
                        </label>
                        <label class="full-field">
                            <span>"SHA-256 fingerprint (auto-computed)"</span>
                            <input readonly aria-readonly="true" prop:value=move || fingerprint.get()/>
                        </label>
                        <div class="form-actions">
                            <button class="secondary-button" type="submit" disabled=move || key_busy.get() || key_enrolled.get()>
                                {move || if key_enrolled.get() { "Signing key enrolled" } else { "Review key enrollment" }}
                            </button>
                        </div>
                    </form>
                    {move || key_error.get().map(|detail| view! { <InlineError detail=detail/> })}
                    {move || key_enrolled.get().then(|| {
                        let signing_href = active_registry
                            .get()
                            .map(|reg| format!("/{}/-/settings/signing-keys", reg.slug))
                            .unwrap_or_default();
                        let has_key = enrolled_key.get().is_some();
                        view! {
                            <div class="notice" role="status">
                                <StatusBadge state=if usage_attached.get() { "signing key active on registry".to_string() } else { "signing key enrolled".to_string() } positive=true/>
                                <p>
                                    {if usage_attached.get() {
                                        "This signing key generation is attached to the registry for publication verification."
                                    } else {
                                        "Enrolling a key registers its public material, but the registry only trusts it after you attach it as the active signing-key usage."
                                    }}
                                </p>
                                <div class="form-actions">
                                    {(has_key && !usage_attached.get()).then(|| view! {
                                        <button
                                            class="secondary-button"
                                            type="button"
                                            disabled=move || usage_busy.get()
                                            on:click=move |_| on_plan_usage.run(())
                                        >
                                            "Review attaching key to registry"
                                        </button>
                                    })}
                                    {(!signing_href.is_empty()).then(|| view! {
                                        <a class="secondary-button" href=signing_href target="_blank">
                                            "Open signing keys settings ↗"
                                        </a>
                                    })}
                                </div>
                            </div>
                        }
                    })}
                    {move || usage_error.get().map(|detail| view! { <InlineError detail=detail/> })}
                    {move || usage_pending.get().map(|reviewed| view! {
                        <ReviewedPlanCard
                            plan=reviewed.plan
                            applying=usage_busy.get()
                            on_apply=on_apply_usage
                            on_cancel=Callback::new(move |()| usage_pending.set(None))
                        />
                    })}
                    {move || key_pending.get().map(|reviewed| view! {
                        <ReviewedPlanCard
                            plan=reviewed.plan
                            applying=key_busy.get()
                            on_apply=on_apply_key
                            on_cancel=Callback::new(move |()| key_pending.set(None))
                        />
                    })}
                </div>
            })}

            <details class="advanced-controls">
                <summary>"Or continue setup for an existing organization registry"</summary>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading existing registries…"</p> }>
                    {move || Suspend::new(async move {
                        match existing_registries.await.as_ref() {
                            Ok(list) if list.is_empty() => view! {
                                <p class="muted">"No registries exist in this organization yet."</p>
                            }.into_any(),
                            Ok(list) => {
                                let lookup = list.clone();
                                view! {
                                    <div class="compact-form">
                                        <label>
                                            <span>"Existing registry"</span>
                                            <select
                                                prop:value=move || selected_existing.get()
                                                on:change=move |event| {
                                                    let slug = event_target_value(&event);
                                                    selected_existing.set(slug.clone());
                                                    if let Some(found) = lookup.iter().find(|reg| reg.slug == slug) {
                                                        active_registry.set(Some(WizardRegistry::from_api(found)));
                                                    }
                                                }
                                            >
                                                <option value="">"Choose an existing registry…"</option>
                                                {list.iter().cloned().map(|reg| view! {
                                                    <option value=reg.slug.clone()>{format!("{} ({})", reg.slug, reg.visibility)}</option>
                                                }).collect_view()}
                                            </select>
                                        </label>
                                    </div>
                                }.into_any()
                            }
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })}
                </Suspense>
            </details>

            <WizardNavFooter step=step can_advance=can_advance/>
        </section>
    }
}

#[component]
fn StepStorageAndPlacement(
    client: ApiClient,
    organization: String,
    owner_scope_key: String,
    registry: WizardRegistry,
    step: RwSignal<WizardStep>,
) -> impl IntoView {
    let can_manage_placements = client.allows("placement.manage");
    let can_grant_binding = client.allows("binding.grant");
    let refresh_tick = RwSignal::new(0_u64);
    let surface = registry_surface(&registry.slug);

    let bindings_client = client.clone();
    let bindings_scope = owner_scope_key.clone();
    let bindings = LocalResource::new(move || {
        let _ = refresh_tick.get();
        let client = bindings_client.clone();
        let owner_scope = bindings_scope.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListBindingsResponse, _, _, _>(
                    aos_hub_api::BINDING_SERVICE_LIST_BINDINGS_PATH,
                    move |page_token| aos_hub_api::ListBindingsRequest {
                        owner_scope_key: owner_scope.clone(),
                        page_size: 100,
                        page_token,
                        include_granted: true,
                    },
                    |response| (response.bindings, response.next_page_token),
                )
                .await
        }
    });

    let placements_client = client.clone();
    let placements_surface = surface.clone();
    let placements = LocalResource::new(move || {
        let _ = refresh_tick.get();
        let client = placements_client.clone();
        let surface = placements_surface.clone();
        let list_surface = surface.clone();
        async move {
            let placements = client
                .collect_pages::<_, aos_hub_api::ListPlacementsResponse, _, _, _>(
                    aos_hub_api::TOPOLOGY_SERVICE_LIST_PLACEMENTS_PATH,
                    move |page_token| aos_hub_api::ListPlacementsRequest {
                        surface: Some(list_surface.clone()),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.placements, response.next_page_token),
                )
                .await?;
            let authority = client
                .call::<_, aos_hub_api::GetWriteAuthorityResponse>(
                    aos_hub_api::TOPOLOGY_SERVICE_GET_WRITE_AUTHORITY_PATH,
                    &aos_hub_api::GetWriteAuthorityRequest {
                        surface: Some(surface),
                    },
                )
                .await?;
            Ok::<_, crate::transport::TransportError>((placements, authority.authority))
        }
    });

    let selected_binding = RwSignal::new(String::new());
    let placement_name = RwSignal::new("primary".to_string());
    let prefix = RwSignal::new(registry.slug.clone());

    let grant_pending = RwSignal::new(None::<PendingPlan>);
    let grant_error = RwSignal::new(None::<String>);
    let grant_busy = RwSignal::new(false);

    let add_pending = RwSignal::new(None::<PendingPlan>);
    let add_error = RwSignal::new(None::<String>);
    let add_busy = RwSignal::new(false);
    let add_draft_epoch = watch_draft(
        move || {
            let _ = (selected_binding.get(), placement_name.get(), prefix.get());
        },
        add_pending,
        add_error,
    );

    let promote_pending = RwSignal::new(None::<PendingPlan>);
    let promote_error = RwSignal::new(None::<String>);
    let promote_busy = RwSignal::new(false);

    let add_plan_client = client.clone();
    let add_plan_surface = surface.clone();
    let on_plan_placement = Callback::new(move |event: SubmitEvent| {
        event.prevent_default();
        add_pending.set(None);
        let binding_id = selected_binding.get_untracked().trim().to_string();
        if binding_id.is_empty() {
            add_error.set(Some("Select a storage binding first.".to_string()));
            return;
        }
        let planned_epoch = add_draft_epoch.get_untracked();
        let client = add_plan_client.clone();
        let key = idempotency_key("wizard-placement-create");
        let request = aos_hub_api::PlanCreatePlacementRequest {
            surface: Some(add_plan_surface.clone()),
            name: placement_name.get_untracked().trim().to_string(),
            binding_id,
            prefix: prefix.get_untracked().trim().to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            desired_read_enabled: Some(true),
            read_order: Some(0),
            hash_range: None,
            requires_conditional_writes: false,
            idempotency_key: key.clone(),
            expected_resource_version: String::new(),
        };
        add_busy.set(true);
        add_error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::TOPOLOGY_SERVICE_PLAN_CREATE_PLACEMENT_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) if add_draft_epoch.get_untracked() == planned_epoch => {
                    add_pending.set(Some(reviewed));
                }
                Ok(_) => {}
                Err(detail) => add_error.set(Some(detail)),
            }
            add_busy.set(false);
        });
    });

    let add_apply_client = client.clone();
    let on_apply_placement = Callback::new(move |()| {
        let Some(reviewed) = add_pending.get_untracked() else {
            return;
        };
        let client = add_apply_client.clone();
        add_busy.set(true);
        add_error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::PlacementResponse>(
                    aos_hub_api::TOPOLOGY_SERVICE_CREATE_PLACEMENT_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => {
                    add_pending.set(None);
                    refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
                }
                Err(failure) => add_error.set(Some(failure.to_string())),
            }
            add_busy.set(false);
        });
    });

    let grant_apply_client = client.clone();
    let on_apply_grant = Callback::new(move |()| {
        let Some(reviewed) = grant_pending.get_untracked() else {
            return;
        };
        let client = grant_apply_client.clone();
        grant_busy.set(true);
        grant_error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ConsumerScopeGrantResponse>(
                    aos_hub_api::BINDING_SERVICE_GRANT_BINDING_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
                )
                .await
            {
                Ok(_) => {
                    grant_pending.set(None);
                    refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
                }
                Err(failure) => grant_error.set(Some(failure.to_string())),
            }
            grant_busy.set(false);
        });
    });

    let promote_apply_client = client.clone();
    let on_apply_promote = Callback::new(move |()| {
        let Some(reviewed) = promote_pending.get_untracked() else {
            return;
        };
        let client = promote_apply_client.clone();
        promote_busy.set(true);
        promote_error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::GetWriteAuthorityResponse>(
                    aos_hub_api::TOPOLOGY_SERVICE_PROMOTE_PLACEMENT_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => {
                    promote_pending.set(None);
                    refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
                }
                Err(failure) => promote_error.set(Some(failure.to_string())),
            }
            promote_busy.set(false);
        });
    });

    let org_scope_for_grant = owner_scope_key.clone();
    let grant_plan_client = client.clone();
    let promote_plan_client = client.clone();
    let promote_surface = surface;
    let create_binding_href = format!("/-/org/{organization}/bindings/new");
    let can_advance = Signal::derive(|| true);

    view! {
        <section class="panel editor-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Step 2 of 4"</p>
                    <h3>"Storage & placement"</h3>
                    <p>"Connect a complete storage placement to this registry and promote it to write authority."</p>
                </div>
                <div class="form-actions">
                    <button
                        class="secondary-button"
                        type="button"
                        on:click=move |_| refresh_tick.update(|tick| *tick = tick.wrapping_add(1))
                    >
                        "Refresh status"
                    </button>
                    <a class="secondary-button" href=create_binding_href target="_blank">
                        "Create a new binding ↗"
                    </a>
                </div>
            </div>

            <Suspense fallback=move || view! { <p class="loading-row">"Loading placements and write authority…"</p> }>
                {move || {
                    let promote_client = promote_plan_client.clone();
                    let promote_surface = promote_surface.clone();
                    Suspend::new(async move {
                        match placements.await.as_ref() {
                            Ok((items, authority)) => {
                                let current_writer = authority
                                    .as_ref()
                                    .map(|auth| auth.desired_placement_name.clone())
                                    .unwrap_or_default();
                                let observed_writer = authority
                                    .as_ref()
                                    .map(|auth| auth.observed_placement_name.clone())
                                    .unwrap_or_default();
                                let reconciliation_state = authority
                                    .as_ref()
                                    .map(|auth| auth.reconciliation_state.clone())
                                    .unwrap_or_default();
                                view! {
                                    <div class="subworkflow">
                                        <h4>"Current placements"</h4>
                                        {(!reconciliation_state.is_empty() || !current_writer.is_empty()).then(|| view! {
                                            <div class="resource-identity">
                                                <div><span>"Desired writer"</span><code>{if current_writer.is_empty() { "none".to_string() } else { current_writer.clone() }}</code></div>
                                                <div><span>"Observed writer"</span><code>{if observed_writer.is_empty() { "none".to_string() } else { observed_writer }}</code></div>
                                                <div><span>"Write authority reconciliation"</span><StatusBadge state=if reconciliation_state.is_empty() { "unknown".to_string() } else { reconciliation_state.clone() } positive=reconciliation_state == "ready"/></div>
                                            </div>
                                        })}
                                        {if items.is_empty() {
                                            view! { <p class="muted">"No placements attached yet. Attach a binding below."</p> }.into_any()
                                        } else {
                                            view! {
                                                <div class="compact-list">
                                                    {items.iter().cloned().map(|placement| {
                                                        let is_writer = placement.name == current_writer;
                                                        let obs = placement.observation.clone().unwrap_or_default();
                                                        let obs_state = if obs.state.is_empty() {
                                                            "unknown".to_string()
                                                        } else {
                                                            obs.state.clone()
                                                        };
                                                        let obs_completeness = if obs.completeness.is_empty() {
                                                            "unknown".to_string()
                                                        } else {
                                                            obs.completeness.clone()
                                                        };
                                                        let ready_to_promote = obs.state == "ready"
                                                            && obs.completeness == "complete";
                                                        let plan_client = promote_client.clone();
                                                        let plan_surface = promote_surface.clone();
                                                        let p_name = placement.name.clone();
                                                        let p_ver = placement.resource_version.clone();
                                                        view! {
                                                            <div class="compact-list-row">
                                                                <div>
                                                                    <strong>{placement.name}</strong>
                                                                    <code>{placement.prefix}</code>
                                                                    <small>{format!("State: {obs_state} · Completeness: {obs_completeness}")}</small>
                                                                </div>
                                                                <div class="form-actions">
                                                                    <StatusBadge state=obs_state.clone() positive=obs_state == "ready"/>
                                                                    <StatusBadge state=obs_completeness.clone() positive=obs_completeness == "complete"/>
                                                                    <StatusBadge
                                                                        state=if is_writer { "write authority".to_string() } else { "replica / standby".to_string() }
                                                                        positive=is_writer
                                                                    />
                                                                    {(can_manage_placements && !is_writer).then(|| view! {
                                                                        <button
                                                                            class="secondary-button"
                                                                            type="button"
                                                                            disabled=move || promote_busy.get() || !ready_to_promote
                                                                            title=if ready_to_promote { "Promote this placement to write authority" } else { "Wait until placement state is ready and completeness is complete, then refresh status" }
                                                                            on:click=move |_| {
                                                                                if !ready_to_promote {
                                                                                    return;
                                                                                }
                                                                                let client = plan_client.clone();
                                                                                let key = idempotency_key("wizard-placement-promote");
                                                                                let request = aos_hub_api::PlacementMutationRequest {
                                                                                    surface: Some(plan_surface.clone()),
                                                                                    placement_name: p_name.clone(),
                                                                                    expected_resource_version: Some(p_ver.clone()),
                                                                                    idempotency_key: key.clone(),
                                                                                };
                                                                                promote_busy.set(true);
                                                                                promote_error.set(None);
                                                                                promote_pending.set(None);
                                                                                spawn_local(async move {
                                                                                    let result = client
                                                                                        .call::<_, aos_hub_api::TopologyPlanResponse>(
                                                                                            aos_hub_api::TOPOLOGY_SERVICE_PLAN_PROMOTE_PLACEMENT_PATH,
                                                                                            &request,
                                                                                        )
                                                                                        .await
                                                                                        .map_err(|failure| failure.to_string())
                                                                                        .and_then(|response| PendingPlan::from_response(response, key));
                                                                                    match result {
                                                                                        Ok(reviewed) => promote_pending.set(Some(reviewed)),
                                                                                        Err(detail) => promote_error.set(Some(detail)),
                                                                                    }
                                                                                    promote_busy.set(false);
                                                                                });
                                                                            }
                                                                        >
                                                                            "Promote to writer"
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            </div>
                                                        }
                                                    }).collect_view()}
                                                </div>
                                                <p class="field-note">"Promotion is enabled once a placement is observed as ready and complete. Use Refresh status above after attaching a placement."</p>
                                            }.into_any()
                                        }}
                                        {move || promote_error.get().map(|detail| view! { <InlineError detail=detail/> })}
                                        {move || promote_pending.get().map(|reviewed| view! {
                                            <ReviewedPlanCard
                                                plan=reviewed.plan
                                                applying=promote_busy.get()
                                                on_apply=on_apply_promote
                                                on_cancel=Callback::new(move |()| promote_pending.set(None))
                                            />
                                        })}
                                    </div>
                                }.into_any()
                            }
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>

            {can_manage_placements.then(|| view! {
                <div class="subworkflow">
                    <h4>"Attach a complete storage placement"</h4>
                    <Suspense fallback=move || view! { <p class="loading-row">"Loading storage bindings…"</p> }>
                        {move || {
                            let org_scope = org_scope_for_grant.clone();
                            let grant_client = grant_plan_client.clone();
                            Suspend::new(async move {
                                match bindings.await.as_ref() {
                                    Ok(list) => {
                                        if selected_binding.get_untracked().is_empty() {
                                            if let Some(first) = list.first() {
                                                selected_binding.set(first.stable_id.clone());
                                            }
                                        }
                                        let list_for_grant = list.clone();
                                        view! {
                                            <form class="editor-form compact-form" on:submit=move |event| on_plan_placement.run(event)>
                                                <label>
                                                    <span>"Storage binding"</span>
                                                    <select
                                                        required
                                                        prop:value=move || selected_binding.get()
                                                        on:change=move |event| selected_binding.set(event_target_value(&event))
                                                    >
                                                        <option value="">"Choose a binding…"</option>
                                                        {list.iter().map(|binding| view! {
                                                            <option value=binding.stable_id.clone()>{binding_option_label(binding)}</option>
                                                        }).collect_view()}
                                                    </select>
                                                </label>
                                                <label>
                                                    <span>"Placement name"</span>
                                                    <input required prop:value=move || placement_name.get() on:input=move |event| placement_name.set(event_target_value(&event))/>
                                                </label>
                                                <label>
                                                    <span>"Object prefix"</span>
                                                    <input required prop:value=move || prefix.get() on:input=move |event| prefix.set(event_target_value(&event))/>
                                                </label>
                                                <div class="form-actions">
                                                    <button class="button" type="submit" disabled=move || add_busy.get() || selected_binding.get().is_empty()>
                                                        "Review complete placement"
                                                    </button>
                                                </div>
                                            </form>
                                            {move || {
                                                let chosen_id = selected_binding.get();
                                                let org_scope = org_scope.clone();
                                                let grant_client = grant_client.clone();
                                                list_for_grant
                                                    .iter()
                                                    .find(|b| b.stable_id == chosen_id)
                                                    .filter(|b| {
                                                        b.owner_scope_key != org_scope
                                                            && !b.grants.iter().any(|g| {
                                                                g.state == "active"
                                                                    && g.consumer_scope_key == org_scope
                                                            })
                                                    })
                                                    .cloned()
                                                    .map(move |binding| {
                                                        let grant_scope = org_scope.clone();
                                                        let binding_id = binding.stable_id.clone();
                                                        let on_grant = move |_| {
                                                            let client = grant_client.clone();
                                                            let key = idempotency_key("wizard-binding-grant");
                                                            let request = aos_hub_api::PlanConsumerScopeGrantRequest {
                                                                resource_kind: "binding".to_string(),
                                                                resource_stable_id: binding_id.clone(),
                                                                resource_generation: 0,
                                                                consumer_scope_key: grant_scope.clone(),
                                                                expected_resource_version: String::new(),
                                                                idempotency_key: key.clone(),
                                                                pin_resolutions: Vec::new(),
                                                            };
                                                            grant_busy.set(true);
                                                            grant_error.set(None);
                                                            grant_pending.set(None);
                                                            spawn_local(async move {
                                                                let result = client
                                                                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                                                                        aos_hub_api::BINDING_SERVICE_PLAN_GRANT_BINDING_SCOPE_PATH,
                                                                        &request,
                                                                    )
                                                                    .await
                                                                    .map_err(|failure| failure.to_string())
                                                                    .and_then(|response| PendingPlan::from_response(response, key));
                                                                match result {
                                                                    Ok(reviewed) => grant_pending.set(Some(reviewed)),
                                                                    Err(detail) => grant_error.set(Some(detail)),
                                                                }
                                                                grant_busy.set(false);
                                                            });
                                                        };
                                                        view! {
                                                            <div class="subworkflow">
                                                                <p class="field-note">
                                                                    "This binding is owned by "<code>{binding.owner_scope_key}</code>". Grant consumer scope "<code>{org_scope}</code>" (this organization's authorization scope) before attaching it."
                                                                </p>
                                                                {can_grant_binding.then(|| view! {
                                                                    <button class="secondary-button" type="button" disabled=move || grant_busy.get() on:click=on_grant>
                                                                        "Review consumer-scope grant"
                                                                    </button>
                                                                })}
                                                                {move || grant_error.get().map(|detail| view! { <InlineError detail=detail/> })}
                                                                {move || grant_pending.get().map(|reviewed| view! {
                                                                    <ReviewedPlanCard
                                                                        plan=reviewed.plan
                                                                        applying=grant_busy.get()
                                                                        on_apply=on_apply_grant
                                                                        on_cancel=Callback::new(move |()| grant_pending.set(None))
                                                                    />
                                                                })}
                                                            </div>
                                                        }
                                                    })
                                            }}
                                        }.into_any()
                                    }
                                    Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                                }
                            })
                        }}
                    </Suspense>
                    {move || add_error.get().map(|detail| view! { <InlineError detail=detail/> })}
                    {move || add_pending.get().map(|reviewed| view! {
                        <ReviewedPlanCard
                            plan=reviewed.plan
                            applying=add_busy.get()
                            on_apply=on_apply_placement
                            on_cancel=Callback::new(move |()| add_pending.set(None))
                        />
                    })}
                </div>
            })}

            <WizardNavFooter step=step can_advance=can_advance/>
        </section>
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FrontendMode {
    HubServed,
    DirectCdn,
    OciV2,
}

#[component]
fn StepFrontendAndDelivery(
    client: ApiClient,
    registry: WizardRegistry,
    step: RwSignal<WizardStep>,
) -> impl IntoView {
    let mode = RwSignal::new(FrontendMode::HubServed);
    let surface = registry_surface(&registry.slug);
    let origin = leptos::web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .unwrap_or_default();
    let hub_registry_url = if origin.is_empty() {
        format!("/{}", registry.slug)
    } else {
        format!("{origin}/{}", registry.slug)
    };
    let oci_hint = format!("{}/v2/{}/", origin.trim_end_matches('/'), registry.slug);
    let can_advance = Signal::derive(|| true);

    view! {
        <div class="workflow-stack">
            <section class="panel editor-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Step 3 of 4"</p>
                        <h3>"Frontend & delivery"</h3>
                        <p>"Choose how clients reach this registry: serve directly through the Hub, attach a Direct CDN / custom domain, or expose OCI /v2 container distribution."</p>
                    </div>
                </div>
                <div class="resource-grid">
                    <button
                        type="button"
                        class=move || if mode.get() == FrontendMode::HubServed { "resource-card resource-card-selected" } else { "resource-card" }
                        on:click=move |_| mode.set(FrontendMode::HubServed)
                    >
                        <div>
                            <span class="resource-kind">"Fastest start"</span>
                            <h4>"Hub-served"</h4>
                            <p>"Clients fetch packages, docs, and channels directly from the Hub host with zero DNS setup."</p>
                        </div>
                    </button>
                    <button
                        type="button"
                        class=move || if mode.get() == FrontendMode::DirectCdn { "resource-card resource-card-selected" } else { "resource-card" }
                        on:click=move |_| mode.set(FrontendMode::DirectCdn)
                    >
                        <div>
                            <span class="resource-kind">"Custom domain / edge"</span>
                            <h4>"Direct CDN"</h4>
                            <p>"Provision a custom hostname, TLS, structured probe, live verification checklist, and canonical activation."</p>
                        </div>
                    </button>
                    <button
                        type="button"
                        class=move || if mode.get() == FrontendMode::OciV2 { "resource-card resource-card-selected" } else { "resource-card" }
                        on:click=move |_| mode.set(FrontendMode::OciV2)
                    >
                        <div>
                            <span class="resource-kind">"Containers"</span>
                            <h4>"OCI /v2 Distribution"</h4>
                            <p>"Review how container clients access OCI /v2 repositories alongside canonical Git, Nix cache, and Web routes."</p>
                        </div>
                    </button>
                </div>

                {move || match mode.get() {
                    FrontendMode::HubServed => view! {
                        <div class="subworkflow">
                            <h4>"Hub-served registry endpoints"</h4>
                            <div class="copy-row">
                                <code>{hub_registry_url.clone()}</code>
                                <CopyButton value=hub_registry_url.clone() label="Copy URL"/>
                            </div>
                            <p class="field-note">"You can advance immediately to Step 4, or switch to Direct CDN / OCI /v2 above to review custom delivery destinations."</p>
                        </div>
                    }.into_any(),
                    FrontendMode::DirectCdn => view! {
                        <p class="field-note">
                            "Configure your Direct CDN destination below with structured provider fields. Registry routes advertise canonical delivery for Git, Nix cache, and Web clients; verification status refreshes automatically while pending."
                        </p>
                    }.into_any(),
                    FrontendMode::OciV2 => {
                        let containers_href = format!("/{}/-/settings/containers", registry.slug);
                        view! {
                            <div class="subworkflow">
                                <h4>"OCI /v2 container distribution"</h4>
                                <p class="field-note">
                                    "Registry routes below advertise canonical delivery for "<strong>"git"</strong>", "<strong>"nix_cache"</strong>", and "<strong>"web"</strong>" clients. OCI /v2 container access is served through the deployment's OCI Distribution endpoint (for example "<code>{oci_hint.clone()}</code>") and managed under the registry's Containers settings."
                                </p>
                                <div class="form-actions">
                                    <a class="secondary-button" href=containers_href target="_blank">
                                        "Open registry containers ↗"
                                    </a>
                                </div>
                            </div>
                        }
                        .into_any()
                    }
                }}

                <WizardNavFooter step=step can_advance=can_advance/>
            </section>

            {move || (mode.get() != FrontendMode::HubServed).then(|| view! {
                <Routes client=client.clone() surface=surface.clone()/>
            })}
        </div>
    }
}

#[component]
fn StepBinaryCacheIntegration(
    client: ApiClient,
    organization: String,
    owner_scope_key: String,
    registry: WizardRegistry,
    step: RwSignal<WizardStep>,
) -> impl IntoView {
    let caches_client = client.clone();
    let caches_scope = owner_scope_key;
    let caches = LocalResource::new(move || {
        let client = caches_client.clone();
        let owner_scope = caches_scope.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListBinaryCachesResponse, _, _, _>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_BINARY_CACHES_PATH,
                    move |page_token| aos_hub_api::ListBinaryCachesRequest {
                        owner_scope_key: owner_scope.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.caches, response.next_page_token),
                )
                .await
        }
    });
    let selected_cache = RwSignal::new(String::new());
    let finish_href = format!("/{}/-/settings", registry.slug);
    let new_cache_href = format!("/-/org/{organization}/caches/new");
    let registry_slug = registry.slug;

    view! {
        <div class="workflow-stack">
            <section class="panel editor-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Step 4 of 4 (optional)"</p>
                        <h3>"Binary cache integration"</h3>
                        <p>"Connect an organization binary cache to publish it in the registry's client stack, inherit retention roots, or configure proactive population — or skip and finish setup now."</p>
                    </div>
                    <div class="form-actions">
                        <a class="secondary-button" href=new_cache_href target="_blank">"Create binary cache ↗"</a>
                        <a class="button" href=finish_href.clone()>"Finish & open registry"</a>
                    </div>
                </div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading binary caches…"</p> }>
                    {move || Suspend::new(async move {
                        match caches.await.as_ref() {
                            Ok(list) if list.is_empty() => view! {
                                <p class="muted">"No binary caches exist in this organization yet. You can create one above or finish setup now."</p>
                            }.into_any(),
                            Ok(list) => view! {
                                <div class="compact-form">
                                    <label>
                                        <span>"Binary cache to connect"</span>
                                        <select
                                            prop:value=move || selected_cache.get()
                                            on:change=move |event| selected_cache.set(event_target_value(&event))
                                        >
                                            <option value="">"Skip binary cache integration"</option>
                                            {list.iter().cloned().map(|cache| view! {
                                                <option value=cache.slug.clone()>{format!("{} ({})", cache.name, cache.slug)}</option>
                                            }).collect_view()}
                                        </select>
                                    </label>
                                </div>
                            }.into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })}
                </Suspense>
                <div class="form-actions wizard-footer">
                    {move || step.get().prev().map(|prev| view! {
                        <button class="secondary-button" type="button" on:click=move |_| step.set(prev)>
                            {format!("← Back: {}", prev.title())}
                        </button>
                    })}
                    <a class="button" href=finish_href>"Open registry settings →"</a>
                </div>
            </section>

            {move || {
                let cache_id = selected_cache.get();
                (!cache_id.is_empty()).then(|| view! {
                    <CacheIntegrationPreview
                        client=client.clone()
                        cache_id=cache_id
                        initial_registry=Some(registry_slug.clone())
                    />
                })
            }}
        </div>
    }
}
