//! Storage-binding and topology-default workflows.
//!
//! Bindings model storage identity and credentials. Defaults select starting
//! values for future placement and delivery plans; they never move existing
//! objects or rewrite live routes.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use super::gateways::{binding_option_label, endpoint_option_label, gateway_option_label};
use super::network_policies::PinImpactsList;
use super::networking::NetworkingWorkflow;
use super::organization_scope::organization_authorization_scope;

/// Renders infrastructure pages handled by this implementation boundary.
#[component]
pub(super) fn InfrastructureWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Instance, "storage") => view! {
            <Bindings
                client=client
                owner_scope_key="instance".to_string()
                organization_slug=None
                include_granted=false
                creation_only=false
            />
        }
        .into_any(),
        (ConsoleScope::Instance, "storage-new") => view! {
            <Bindings
                client=client
                owner_scope_key="instance".to_string()
                organization_slug=None
                include_granted=false
                creation_only=true
            />
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "storage") => view! {
            <OrganizationBindings client=client organization=slug.clone() creation_only=false/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "storage-new") => view! {
            <OrganizationBindings client=client organization=slug.clone() creation_only=true/>
        }
        .into_any(),
        (ConsoleScope::Instance, "defaults") => {
            view! { <TopologyDefaultsEditor client=client organization=None/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "defaults") => view! {
            <TopologyDefaultsEditor client=client organization=Some(slug.clone())/>
        }
        .into_any(),
        _ => view! { <NetworkingWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
fn OrganizationBindings(
    client: ApiClient,
    organization: String,
    creation_only: bool,
) -> impl IntoView {
    let resolve_client = client.clone();
    let resolve_slug = organization.clone();
    let scope = LocalResource::new(move || {
        let client = resolve_client.clone();
        let slug = resolve_slug.clone();
        async move { organization_authorization_scope(&client, slug).await }
    });

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving organization scope…"</p> }>
            {move || {
                let client = client.clone();
                let organization = organization.clone();
                Suspend::new(async move {
                    match scope.await.as_ref() {
                        Ok(owner_scope_key) => view! {
                            <Bindings
                                client=client
                                owner_scope_key=owner_scope_key.clone()
                                organization_slug=Some(organization)
                                include_granted=true
                                creation_only=creation_only
                            />
                        }
                        .into_any(),
                        Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

#[component]
fn Bindings(
    client: ApiClient,
    owner_scope_key: String,
    organization_slug: Option<String>,
    include_granted: bool,
    creation_only: bool,
) -> impl IntoView {
    let can_create = client.allows("binding.manage");
    let refresh_tick = RwSignal::new(0_u64);
    let list_client = client.clone();
    let list_scope = owner_scope_key.clone();
    let inventory = LocalResource::new(move || {
        let client = list_client.clone();
        let owner_scope_key = list_scope.clone();
        let _tick = refresh_tick.get();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListBindingsResponse, _, _, _>(
                    aos_hub_api::BINDING_SERVICE_LIST_BINDINGS_PATH,
                    move |page_token| aos_hub_api::ListBindingsRequest {
                        owner_scope_key: owner_scope_key.clone(),
                        page_size: 100,
                        page_token,
                        include_granted,
                    },
                    |response| (response.bindings, response.next_page_token),
                )
                .await
        }
    });
    let inventory_view_client = client.clone();
    let binding_card_scope = owner_scope_key.clone();
    let inventory_path = organization_slug.as_ref().map_or_else(
        || "/-/instance/bindings".to_string(),
        |slug| format!("/-/org/{slug}/bindings"),
    );

    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! { <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Storage identity"</p>
                        <div class="section-title">
                            <h2>"Bindings"</h2>
                            <HelpTooltip term="Bindings" summary="Bindings name provider storage and its capability or credential lifecycle. Placements decide which surfaces use each binding."/>
                        </div>
                    </div>
                    <div class="form-actions">
                        <button
                            class="secondary-button"
                            type="button"
                            on:click=move |_| refresh_tick.update(|tick| *tick = tick.wrapping_add(1))
                        >
                            "Refresh"
                        </button>
                        {can_create.then(|| organization_slug.as_ref().map_or_else(
                            || "/-/instance/bindings/new".to_string(),
                            |slug| format!("/-/org/{slug}/bindings/new"),
                        )).map(|href| view! { <a class="button" href=href>"Create binding"</a> })}
                    </div>
                </div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading bindings…"</p> }>
                    {move || {
                        let client = inventory_view_client.clone();
                        let organization_slug = organization_slug.clone();
                        let consumer_scope_key = binding_card_scope.clone();
                        Suspend::new(async move {
                            match inventory.await.as_ref() {
                                Ok(bindings) if bindings.is_empty() => view! { <p class="muted">"No bindings in this scope."</p> }.into_any(),
                                Ok(bindings) => view! {
                                    <div class="binding-list">
                                        {bindings.iter().cloned().map(|binding| view! {
                                            <BindingCard client=client.clone() binding=binding organization_slug=organization_slug.clone() consumer_scope_key=consumer_scope_key.clone()/>
                                        }).collect_view()}
                                    </div>
                                }.into_any(),
                                Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                            }
                        })
                    }}
                </Suspense>
            </section> })}
            {creation_only.then(|| view! { <BindingCreate client=client owner_scope_key=owner_scope_key return_path=inventory_path/> })}
        </div>
    }
}

#[component]
fn BindingCreate(client: ApiClient, owner_scope_key: String, return_path: String) -> impl IntoView {
    let stable_id = RwSignal::new(String::new());
    let name = RwSignal::new(String::new());
    let kind = RwSignal::new("s3".to_string());
    let root = RwSignal::new(String::new());
    let bucket = RwSignal::new(String::new());
    let prefix = RwSignal::new(String::new());
    let endpoint_scheme = RwSignal::new("https".to_string());
    let endpoint_host = RwSignal::new(String::new());
    let endpoint_port = RwSignal::new("443".to_string());
    let region = RwSignal::new("auto".to_string());
    let access = RwSignal::new("private".to_string());
    let deployment_binding = RwSignal::new("REGISTRY_BUCKET".to_string());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = stable_id.get();
            let _ = name.get();
            let _ = kind.get();
            let _ = root.get();
            let _ = bucket.get();
            let _ = prefix.get();
            let _ = endpoint_scheme.get();
            let _ = endpoint_host.get();
            let _ = endpoint_port.get();
            let _ = region.get();
            let _ = access.get();
            let _ = deployment_binding.get();
        },
        pending,
        error,
    );

    let provider_options = crate::topology_models::binding_provider_options(&owner_scope_key);
    let plan_client = client.clone();
    let plan_scope = owner_scope_key;
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let provider = match storage_provider(
            &kind.get_untracked(),
            &root.get_untracked(),
            &bucket.get_untracked(),
            &prefix.get_untracked(),
            &endpoint_scheme.get_untracked(),
            &endpoint_host.get_untracked(),
            &endpoint_port.get_untracked(),
            &region.get_untracked(),
            &access.get_untracked(),
            &deployment_binding.get_untracked(),
        ) {
            Ok(provider) => provider,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("storage-binding-create");
        let request = crate::topology_models::plan_create_binding_request(
            &stable_id.get_untracked(),
            &plan_scope,
            &name.get_untracked(),
            provider,
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINDING_SERVICE_PLAN_CREATE_BINDING_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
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
    let apply_return_path = return_path.clone();
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = apply_return_path.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::BindingResponse>(
                    aos_hub_api::BINDING_SERVICE_CREATE_BINDING_PATH,
                    &reviewed.binding_apply(),
                )
                .await
            {
                Ok(_) => crate::app::navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel editor-panel">
            <div class="section-heading"><div><p class="section-kicker">"Storage connection"</p><h2>"Create binding"<HelpTooltip term="Create binding" summary="Name one storage provider connection. Credentials are attached and validated after creation."/></h2></div></div>
            <form class="editor-form" on:submit=on_plan>
                <label><span>"Stable ID"</span><input required placeholder="binding:primary" prop:value=move || stable_id.get() on:input=move |event| stable_id.set(event_target_value(&event))/></label>
                <label><span>"Name"</span><input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/></label>
                <label><span>"Provider"</span><select prop:value=move || kind.get() on:change=move |event| kind.set(event_target_value(&event))>
                    {provider_options.iter().map(|(value, label)| view! {
                        <option value=*value>{*label}</option>
                    }).collect_view()}
                </select></label>
                {move || match kind.get().as_str() {
                    "local-fs" => view! { <label class="full-field"><span>"Root path"</span><input required placeholder="/var/lib/aos-hub/storage" prop:value=move || root.get() on:input=move |event| root.set(event_target_value(&event))/></label> }.into_any(),
                    "deployment-r2" => view! { <label class="full-field"><span>"Worker R2 runtime attachment"</span><input required readonly aria-readonly="true" prop:value=move || deployment_binding.get()/></label> }.into_any(),
                    _ => view! {
                        <label><span>"Bucket"</span><input required prop:value=move || bucket.get() on:input=move |event| bucket.set(event_target_value(&event))/></label>
                        <label><span>"Object prefix"</span><input prop:value=move || prefix.get() on:input=move |event| prefix.set(event_target_value(&event))/></label>
                        <label><span>"Endpoint scheme"</span><select prop:value=move || endpoint_scheme.get() on:change=move |event| endpoint_scheme.set(event_target_value(&event))><option value="https">"HTTPS"</option><option value="http">"HTTP"</option></select></label>
                        <label><span>"Endpoint DNS name"</span><input required placeholder="s3.example.com" prop:value=move || endpoint_host.get() on:input=move |event| endpoint_host.set(event_target_value(&event))/></label>
                        <label><span>"Endpoint port"</span><input required type="number" min="1" max="65535" prop:value=move || endpoint_port.get() on:input=move |event| endpoint_port.set(event_target_value(&event))/></label>
                        <label><span>"Signing region"</span><input required prop:value=move || region.get() on:input=move |event| region.set(event_target_value(&event))/></label>
                        <label><span>"Object access"</span><select prop:value=move || access.get() on:change=move |event| access.set(event_target_value(&event))><option value="private">"Private objects"</option><option value="public">"Public objects"</option></select></label>
                    }.into_any(),
                }}
                <div class="form-actions"><a class="secondary-button" href=return_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

#[component]
fn BindingCard(
    client: ApiClient,
    binding: aos_hub_api::Binding,
    organization_slug: Option<String>,
    consumer_scope_key: String,
) -> impl IntoView {
    let health = binding.health.clone().unwrap_or_default();
    let (health_state, health_positive) =
        crate::topology_models::binding_health_badge(binding.health.as_ref());
    let capabilities = binding.capabilities.clone().unwrap_or_default();
    let provider = binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
        .map(provider_label)
        .unwrap_or("unknown");
    let provider_details = binding
        .spec
        .as_ref()
        .and_then(storage_provider_details)
        .unwrap_or_default();
    let supports_credentials = crate::topology_models::binding_supports_credentials(&binding);
    let owned = binding.owner_scope_key == consumer_scope_key;
    let can_manage = owned && client.allows("binding.manage");
    let can_grant = owned && client.allows("binding.grant");
    let controls_requested = RwSignal::new(false);
    let last_credential = RwSignal::new(None::<aos_hub_api::BindingCredential>);

    view! {
        <details class="binding-card" on:toggle=move |_| controls_requested.set(true)>
            <summary>
                <div><span class="resource-kind">{if owned { provider } else { "granted" }}</span><h3>{binding.spec.as_ref().map(|spec| spec.name.clone()).unwrap_or_default()}</h3><code>{binding.stable_id.clone()}</code></div>
                <div class="binding-summary-state"><StatusBadge state=health_state positive=health_positive/><span>{if capabilities.writes_supported { "read/write" } else { "read only" }}</span></div>
            </summary>
            <div class="binding-details">
                <div class="resource-identity">
                    <div><span>"Owner"</span><code>{binding.owner_scope_key.clone()}</code></div>
                    <div><span>"Version"</span><code>{binding.resource_version.clone()}</code></div>
                    {provider_details.into_iter().map(|(label, value)| view! {
                        <div><span>{label}</span><code>{value}</code></div>
                    }).collect_view()}
                    <div><span>"Presigned access"</span><strong>{yes_no(capabilities.presigns_supported)}</strong></div>
                    <div><span>"Conditional writes"</span><strong>{yes_no(capabilities.conditional_writes_supported)}</strong></div>
                </div>
                {(!health.error.is_empty()).then(|| view! { <InlineError detail=health.error/> })}
                {move || controls_requested.get().then(|| view! {
                    {owned.then(|| view! {
                    <div class="subworkflow-grid">
                        <div class="subworkflow-stack">
                            <StorageWriteRevisions client=client.clone() binding=binding.clone() organization_slug=organization_slug.clone()/>
                            {(can_manage && supports_credentials).then(|| view! {
                                <StorageCredentialEditor client=client.clone() binding=binding.clone() last_credential=last_credential/>
                                <StorageCredentialValidation client=client.clone() binding=binding.clone() last_credential=last_credential/>
                            })}
                        </div>
                        <StorageGrantEditor client=client.clone() binding=binding.clone() can_grant=can_grant/>
                    </div>
                    {can_manage.then(|| view! { <BindingDelete client=client.clone() binding=binding.clone()/> })}
                    {(!can_manage && !can_grant).then(|| view! { <p class="muted">"You have read-only access to this binding."</p> })}
                    })}
                })}
            </div>
        </details>
    }
}

fn storage_provider_details(
    spec: &aos_hub_api::BindingSpec,
) -> Option<Vec<(&'static str, String)>> {
    use aos_hub_api::binding_spec::Provider;

    let details = match spec.provider.as_ref()? {
        Provider::LocalFilesystem(provider) => {
            vec![("Root path", provider.root_path.clone())]
        }
        Provider::S3(provider) => object_storage_details(
            provider.bucket.clone(),
            provider.prefix.clone(),
            provider.access_mode.clone(),
        ),
        Provider::R2(provider) => object_storage_details(
            provider.bucket.clone(),
            provider.prefix.clone(),
            provider.access_mode.clone(),
        ),
        // The Worker runtime stores the physical R2 bucket name in this field.
        // Calling it a deployment bucket prevents operators from mistaking it
        // for the Worker's JavaScript binding identifier.
        Provider::DeploymentR2(provider) => {
            vec![("Runtime attachment", provider.bucket_binding.clone())]
        }
    };
    Some(details)
}

fn object_storage_details(
    bucket: String,
    prefix: String,
    access_mode: String,
) -> Vec<(&'static str, String)> {
    let mut details = vec![("Bucket", bucket)];
    if !prefix.is_empty() {
        details.push(("Object prefix", prefix));
    }
    if !access_mode.is_empty() {
        details.push(("Access", access_mode));
    }
    details
}

#[component]
fn StorageWriteRevisions(
    client: ApiClient,
    binding: aos_hub_api::Binding,
    organization_slug: Option<String>,
) -> impl IntoView {
    let Some(binding) = crate::topology_models::binding_ref(&binding, organization_slug.as_deref())
    else {
        return view! {
            <section class="subworkflow">
                <h4>"Write revisions"</h4>
                <p class="muted">"Write revisions are only queryable for the instance-default binding or organization-owned bindings."</p>
            </section>
        }
        .into_any();
    };
    let revisions = LocalResource::new(move || {
        let client = client.clone();
        let binding = binding.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListBindingWriteRevisionsResponse, _, _, _>(
                    aos_hub_api::BINDING_SERVICE_LIST_BINDING_WRITE_REVISIONS_PATH,
                    move |page_token| aos_hub_api::ListBindingWriteRevisionsRequest {
                        binding: Some(binding.clone()),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.revisions, response.next_page_token),
                )
                .await
        }
    });
    view! {
        <section class="subworkflow">
            <h4>"Write revisions"</h4>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading revisions…"</p> }>
                {move || Suspend::new(async move {
                    match revisions.await.as_ref() {
                        Ok(revisions) if revisions.is_empty() => view! { <p class="muted">"No validated write revision yet."</p> }.into_any(),
                        Ok(revisions) => view! { <div class="compact-list">{revisions.iter().cloned().map(|revision| view! {
                            <div class="compact-list-row"><div><strong>{format!("Revision {}", revision.revision)}</strong><span>{format!("credential generation {} · {}", revision.write_credential_generation, revision.validation_state)}</span>{(!revision.validation_error.is_empty()).then(|| view! { <small>{revision.validation_error}</small> })}</div><code>{revision.resource_version}</code></div>
                        }).collect_view()}</div> }.into_any(),
                        Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                    }
                })}
            </Suspense>
        </section>
    }.into_any()
}

#[component]
fn StorageCredentialEditor(
    client: ApiClient,
    binding: aos_hub_api::Binding,
    last_credential: RwSignal<Option<aos_hub_api::BindingCredential>>,
) -> impl IntoView {
    let purpose = RwSignal::new("write".to_string());
    let secret_ref = RwSignal::new(String::new());
    let fingerprint = RwSignal::new(String::new());
    let generation = RwSignal::new("0".to_string());
    let pending = RwSignal::new(None::<(PendingPlan, bool)>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = purpose.get();
            let _ = secret_ref.get();
            let _ = fingerprint.get();
            let _ = generation.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let binding_id = binding.stable_id;
    let version = binding.resource_version;

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let current_generation = match generation.get_untracked().parse::<i64>() {
            Ok(value) if value >= 0 => value,
            _ => {
                error.set(Some(
                    "Current generation must be zero or greater".to_string(),
                ));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("storage-credential");
        let request = aos_hub_api::PlanBindingCredentialRequest {
            binding_id: binding_id.clone(),
            purpose: purpose.get_untracked().trim().to_string(),
            secret_version_ref: secret_ref.get_untracked().trim().to_string(),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
            expected_current_generation: current_generation,
            credential_fingerprint: fingerprint.get_untracked().trim().to_string(),
        };
        let path = if current_generation == 0 {
            aos_hub_api::BINDING_SERVICE_PLAN_SET_BINDING_CREDENTIAL_PATH
        } else {
            aos_hub_api::BINDING_SERVICE_PLAN_ROTATE_BINDING_CREDENTIAL_PATH
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(path, &request)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some((reviewed, current_generation > 0))),
                    Err(detail) => error.set(Some(detail)),
                }
            }
            busy.set(false);
        });
    };

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some((reviewed, rotate)) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let path = if rotate {
            aos_hub_api::BINDING_SERVICE_ROTATE_BINDING_CREDENTIAL_PATH
        } else {
            aos_hub_api::BINDING_SERVICE_SET_BINDING_CREDENTIAL_PATH
        };
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::BindingCredentialResponse>(
                    path,
                    &reviewed.storage_credential_apply(),
                )
                .await
            {
                Ok(response) => {
                    pending.set(None);
                    error.set(None);
                    if let Some(credential) = response.credential {
                        generation.set(credential.generation.to_string());
                        last_credential.set(Some(credential));
                    } else {
                        crate::app::refresh();
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="subworkflow"><h4>"Credential generation"</h4><p>"Reference a deployment secret version; secret material never enters the Hub API."</p>
            <form class="stacked-form" on:submit=on_plan>
                <label>
                    <span>"Purpose"</span>
                    <select prop:value=move || purpose.get() on:change=move |event| purpose.set(event_target_value(&event))>
                        {crate::topology_models::CREDENTIAL_PURPOSE_OPTIONS.iter().map(|(value, label)| view! {
                            <option value=*value>{*label}</option>
                        }).collect_view()}
                    </select>
                </label>
                <label><span>"Secret version reference"</span><input required autocomplete="off" prop:value=move || secret_ref.get() on:input=move |event| secret_ref.set(event_target_value(&event))/></label>
                <label><span>"Resolved-value SHA-256"</span><input required minlength="64" maxlength="64" autocomplete="off" prop:value=move || fingerprint.get() on:input=move |event| fingerprint.set(event_target_value(&event))/></label>
                <label><span>"Current generation (0 to set first)"</span><input type="number" min="0" prop:value=move || generation.get() on:input=move |event| generation.set(event_target_value(&event))/></label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Change credentials"</button>
            </form>
            {move || last_credential.get().map(|credential| view! {
                <div class="revision-card" role="status">
                    <strong>"Saved credential generation"</strong>
                    <div class="resource-identity">
                        <div><span>"Purpose"</span><code>{credential.purpose}</code></div>
                        <div><span>"Generation"</span><strong>{credential.generation}</strong></div>
                        <div><span>"Resource version"</span><code>{credential.resource_version}</code></div>
                        <div><span>"Validation state"</span><code>{crate::topology_models::display_state(&credential.validation_state)}</code></div>
                    </div>
                    <p class="muted">"Use these values in Validate credential below (prefilled automatically)."</p>
                </div>
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|(reviewed, _)| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

#[component]
fn StorageCredentialValidation(
    client: ApiClient,
    binding: aos_hub_api::Binding,
    last_credential: RwSignal<Option<aos_hub_api::BindingCredential>>,
) -> impl IntoView {
    let purpose = RwSignal::new("write".to_string());
    let generation = RwSignal::new(String::new());
    let credential_version = RwSignal::new(String::new());
    Effect::new(move |_| {
        if let Some(credential) = last_credential.get() {
            purpose.set(credential.purpose);
            generation.set(credential.generation.to_string());
            credential_version.set(credential.resource_version);
        }
    });
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = purpose.get();
            let _ = generation.get();
            let _ = credential_version.get();
        },
        pending,
        error,
    );
    let binding_id = binding.stable_id;
    let plan_client = client.clone();

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let generation_value = match generation.get_untracked().parse::<i64>() {
            Ok(value) if value > 0 => value,
            _ => {
                error.set(Some(
                    "Credential generation must be greater than zero".to_string(),
                ));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("storage-credential-validate");
        let request = aos_hub_api::PlanValidateBindingCredentialRequest {
            binding_id: binding_id.clone(),
            purpose: purpose.get_untracked().trim().to_string(),
            generation: generation_value,
            expected_resource_version: credential_version.get_untracked().trim().to_string(),
            idempotency_key: idempotency_key.clone(),
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINDING_SERVICE_PLAN_VALIDATE_BINDING_CREDENTIAL_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
            }
            busy.set(false);
        });
    };
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::OperationResponse>(
                    aos_hub_api::BINDING_SERVICE_VALIDATE_BINDING_CREDENTIAL_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });
    view! {
        <section class="subworkflow"><h4>"Validate credential"</h4><p>"Validation runs through the storage controller and records capability evidence."</p>
            <form class="stacked-form" on:submit=on_plan>
                <label>
                    <span>"Purpose"</span>
                    <select prop:value=move || purpose.get() on:change=move |event| purpose.set(event_target_value(&event))>
                        {crate::topology_models::CREDENTIAL_PURPOSE_OPTIONS.iter().map(|(value, label)| view! {
                            <option value=*value>{*label}</option>
                        }).collect_view()}
                    </select>
                </label>
                <label><span>"Credential generation"</span><input required type="number" min="1" prop:value=move || generation.get() on:input=move |event| generation.set(event_target_value(&event))/></label>
                <label><span>"Credential resource version"</span><input required prop:value=move || credential_version.get() on:input=move |event| credential_version.set(event_target_value(&event))/></label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Validate"</button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

#[component]
fn StorageGrantEditor(
    client: ApiClient,
    binding: aos_hub_api::Binding,
    can_grant: bool,
) -> impl IntoView {
    let consumer_scope = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = consumer_scope.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let binding_id = binding.stable_id.clone();

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("storage-binding-grant");
        let request = crate::topology_models::plan_new_consumer_grant_request(
            "binding",
            &binding_id,
            0,
            &consumer_scope.get_untracked(),
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINDING_SERVICE_PLAN_GRANT_BINDING_SCOPE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
            }
            busy.set(false);
        });
    };
    let grant_client = client.clone();
    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ConsumerScopeGrantResponse>(
                    aos_hub_api::BINDING_SERVICE_GRANT_BINDING_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! {
        <section class="subworkflow">
            <h4>"Consumer scopes"</h4>
            <p>"Grant explicit use without changing ownership."</p>
            <div class="compact-list">
                {binding.grants.into_iter().filter(|grant| grant.state == "active").map(|grant| view! {
                    <StorageGrantRow client=grant_client.clone() grant=grant can_grant=can_grant/>
                }).collect_view()}
            </div>
            {can_grant.then(|| view! {
                <form class="stacked-form" on:submit=on_plan>
                    <label><span>"Consumer scope key"</span><input required placeholder="org:acme or registry:acme/main" prop:value=move || consumer_scope.get() on:input=move |event| consumer_scope.set(event_target_value(&event))/></label>
                    <button class="secondary-button" type="submit" disabled=move || busy.get()>"Review grant"</button>
                </form>
            })}
            {can_grant.then(|| view! {
                {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
                {move || pending.get().map(|reviewed| {
                    let pin_impacts = reviewed.plan.pin_impacts.clone();
                    view! {
                        {(!pin_impacts.is_empty()).then(|| view! { <PinImpactsList impacts=pin_impacts/> })}
                        <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
                    }
                })}
            })}
        </section>
    }
}

#[component]
fn StorageGrantRow(
    client: ApiClient,
    grant: aos_hub_api::ConsumerScopeGrant,
    can_grant: bool,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let request_grant = grant.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("storage-binding-revoke");
        let request = crate::topology_models::plan_revoke_consumer_grant_request(
            &request_grant,
            idempotency_key.clone(),
        );
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINDING_SERVICE_PLAN_REVOKE_BINDING_SCOPE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ConsumerScopeGrantResponse>(
                    aos_hub_api::BINDING_SERVICE_REVOKE_BINDING_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    let live_pin_impacts = grant.live_pin_impacts;
    view! {
        <div class="compact-list-row">
            <div>
                <code>{grant.consumer_scope_key}</code>
                <span>{format!("{} · {} live pins", grant.grant_kind, grant.live_pin_count)}</span>
                {(!live_pin_impacts.is_empty()).then(|| view! { <PinImpactsList impacts=live_pin_impacts/> })}
            </div>
            {can_grant.then(|| view! {
                <button class="table-action" type="button" disabled=move || busy.get() on:click=on_plan>"Review revoke"</button>
            })}
        </div>
        {can_grant.then(|| view! {
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| {
                let pin_impacts = reviewed.plan.pin_impacts.clone();
                view! {
                    {(!pin_impacts.is_empty()).then(|| view! { <PinImpactsList impacts=pin_impacts/> })}
                    <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
                }
            })}
        })}
    }
}

#[component]
fn BindingDelete(client: ApiClient, binding: aos_hub_api::Binding) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let stable_id = binding.stable_id;
    let version = binding.resource_version;
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("storage-binding-delete");
        let request = aos_hub_api::PlanDeleteTopologyResourceRequest {
            stable_id: stable_id.clone(),
            expected_resource_version: Some(version.clone()),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINDING_SERVICE_PLAN_DELETE_BINDING_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            };
            busy.set(false);
        });
    };
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                    aos_hub_api::BINDING_SERVICE_DELETE_BINDING_PATH,
                    &reviewed.delete_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <section class="subworkflow danger-subworkflow"><h4>"Delete binding"</h4><p>"Deletion is blocked by placements, gateways, defaults, grants, or write-authority evidence."</p><button class="danger-button" type="button" disabled=move || busy.get() on:click=on_plan>"Delete"</button>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

#[component]
fn TopologyDefaultsEditor(client: ApiClient, organization: Option<String>) -> impl IntoView {
    let read_client = client.clone();
    let read_org = organization.clone();
    let defaults = LocalResource::new(move || {
        let client = read_client.clone();
        let organization = read_org.clone();
        async move { load_topology_defaults(&client, organization).await }
    });
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading topology defaults and available resources…"</p> }>{move || { let client = client.clone(); let organization = organization.clone(); Suspend::new(async move { match defaults.await.as_ref() { Ok((response, choices)) => match response.defaults.clone() { Some(defaults) => view! { <TopologyDefaultsForm client=client defaults=defaults organization=organization choices=choices.clone()/> }.into_any(), None => view! { <InlineError detail="The Hub omitted topology defaults.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.clone()/> }.into_any() } }) }}</Suspense> }
}

#[derive(Clone, Debug)]
struct TopologyDefaultChoices {
    bindings: Vec<aos_hub_api::Binding>,
    domains: Vec<aos_hub_api::Domain>,
    endpoints: Vec<aos_hub_api::Endpoint>,
    gateways: Vec<aos_hub_api::Gateway>,
}

async fn load_topology_defaults(
    client: &ApiClient,
    organization: Option<String>,
) -> Result<
    (
        aos_hub_api::TopologyDefaultsResponse,
        TopologyDefaultChoices,
    ),
    String,
> {
    let (defaults, owner_scope_key) = match organization.as_ref() {
        Some(org_slug) => (
            client
                .call::<_, aos_hub_api::TopologyDefaultsResponse>(
                    aos_hub_api::BINDING_SERVICE_GET_ORGANIZATION_TOPOLOGY_DEFAULTS_PATH,
                    &aos_hub_api::GetOrganizationTopologyDefaultsRequest {
                        org_slug: org_slug.clone(),
                    },
                )
                .await
                .map_err(|failure| failure.to_string())?,
            organization_authorization_scope(client, org_slug.clone()).await?,
        ),
        None => (
            client
                .call::<_, aos_hub_api::TopologyDefaultsResponse>(
                    aos_hub_api::BINDING_SERVICE_GET_INSTANCE_TOPOLOGY_DEFAULTS_PATH,
                    &aos_hub_api::GetInstanceTopologyDefaultsRequest {},
                )
                .await
                .map_err(|failure| failure.to_string())?,
            "instance".to_string(),
        ),
    };
    let can_read_bindings = client.allows("binding.read");
    let can_read_domains = client.allows("domain.read");
    let can_read_endpoints = client.allows("endpoint.read");
    let can_read_gateways = client.allows("gateway.read");
    let binding_scope = owner_scope_key.clone();
    let bindings = async {
        if !can_read_bindings {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListBindingsResponse, _, _, _>(
                aos_hub_api::BINDING_SERVICE_LIST_BINDINGS_PATH,
                move |page_token| aos_hub_api::ListBindingsRequest {
                    owner_scope_key: binding_scope.clone(),
                    page_size: 100,
                    page_token,
                    include_granted: true,
                },
                |response| (response.bindings, response.next_page_token),
            )
            .await
    };
    let domain_scope = owner_scope_key.clone();
    let domains = async {
        if !can_read_domains {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListDomainsResponse, _, _, _>(
                aos_hub_api::DOMAIN_SERVICE_LIST_DOMAINS_PATH,
                move |page_token| aos_hub_api::ListDomainsRequest {
                    owner_scope_key: domain_scope.clone(),
                    page_size: 100,
                    page_token,
                },
                |response| (response.domains, response.next_page_token),
            )
            .await
    };
    let endpoint_scope = owner_scope_key.clone();
    let endpoints = async {
        if !can_read_endpoints {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListEndpointsResponse, _, _, _>(
                aos_hub_api::DELIVERY_SERVICE_LIST_ENDPOINTS_PATH,
                move |page_token| aos_hub_api::ListTopologyResourcesRequest {
                    owner_scope_key: endpoint_scope.clone(),
                    page_size: 100,
                    page_token,
                    include_granted: true,
                },
                |response| (response.endpoints, response.next_page_token),
            )
            .await
    };
    let gateway_scope = owner_scope_key;
    let gateways = async {
        if !can_read_gateways {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListGatewaysResponse, _, _, _>(
                aos_hub_api::DELIVERY_SERVICE_LIST_GATEWAYS_PATH,
                move |page_token| aos_hub_api::ListGatewaysRequest {
                    binding: None,
                    page_size: 100,
                    page_token,
                    owner_scope_key: gateway_scope.clone(),
                    include_granted: true,
                },
                |response| (response.gateways, response.next_page_token),
            )
            .await
    };
    let (bindings, domains, endpoints, gateways) =
        futures::join!(bindings, domains, endpoints, gateways);
    let bindings = bindings.map_err(|failure| failure.to_string())?;
    let domains = domains.map_err(|failure| failure.to_string())?;
    let endpoints = endpoints.map_err(|failure| failure.to_string())?;
    let gateways = gateways.map_err(|failure| failure.to_string())?;

    Ok((
        defaults,
        TopologyDefaultChoices {
            bindings,
            domains,
            endpoints,
            gateways,
        },
    ))
}

#[component]
fn TopologyDefaultsForm(
    client: ApiClient,
    defaults: aos_hub_api::TopologyDefaults,
    organization: Option<String>,
    choices: TopologyDefaultChoices,
) -> impl IntoView {
    let current_binding = display_default(&defaults.binding_id);
    let current_domain = display_default(&defaults.domain_id);
    let current_endpoint = generation_default(&defaults.endpoint_id, defaults.endpoint_generation);
    let current_gateway = generation_default(&defaults.gateway_id, defaults.gateway_generation);
    let current_version = if defaults.resource_version.is_empty() {
        "Not yet saved".to_string()
    } else {
        defaults.resource_version.clone()
    };
    let can_manage = client.allows("binding.manage");
    let binding = RwSignal::new(defaults.binding_id.clone());
    let domain = RwSignal::new(defaults.domain_id.clone());
    let endpoint = RwSignal::new(defaults.endpoint_id.clone());
    let endpoint_generation = RwSignal::new(defaults.endpoint_generation.to_string());
    let gateway = RwSignal::new(defaults.gateway_id.clone());
    let gateway_generation = RwSignal::new(defaults.gateway_generation.to_string());
    let endpoint_choices = choices.endpoints.clone();
    let selected_endpoints = choices.endpoints;
    let gateway_choices = choices.gateways.clone();
    let selected_gateways = choices.gateways;
    let on_endpoint_change = move |event| {
        let value = event_target_value(&event);
        endpoint.set(value.clone());
        endpoint_generation.set(
            selected_endpoints
                .iter()
                .find(|choice| choice.stable_id == value)
                .map(|choice| choice.desired_generation.to_string())
                .unwrap_or_else(|| "0".to_string()),
        );
    };
    let on_gateway_change = move |event| {
        let value = event_target_value(&event);
        gateway.set(value.clone());
        gateway_generation.set(
            selected_gateways
                .iter()
                .find(|choice| choice.stable_id == value)
                .map(|choice| choice.desired_generation.to_string())
                .unwrap_or_else(|| "0".to_string()),
        );
    };
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = binding.get();
            let _ = domain.get();
            let _ = endpoint.get();
            let _ = endpoint_generation.get();
            let _ = gateway.get();
            let _ = gateway_generation.get();
        },
        pending,
        error,
    );
    let version = defaults.resource_version;
    let scope_key = defaults.scope_key;
    let plan_client = client.clone();
    let plan_org = organization.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let parse_generation = |value: String, label: &str| {
            value
                .parse::<i64>()
                .map_err(|_| format!("{label} generation must be an integer"))
        };
        let endpoint_gen = match parse_generation(endpoint_generation.get_untracked(), "Endpoint") {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let gateway_gen = match parse_generation(gateway_generation.get_untracked(), "Gateway") {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("topology-defaults");
        let request = aos_hub_api::PlanSetTopologyDefaultsRequest {
            defaults: Some(aos_hub_api::TopologyDefaults {
                scope_key: scope_key.clone(),
                binding_id: binding.get_untracked().trim().to_string(),
                domain_id: domain.get_untracked().trim().to_string(),
                endpoint_id: endpoint.get_untracked().trim().to_string(),
                endpoint_generation: endpoint_gen,
                gateway_id: gateway.get_untracked().trim().to_string(),
                gateway_generation: gateway_gen,
                resource_version: version.clone(),
            }),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        let path = if plan_org.is_some() {
            aos_hub_api::BINDING_SERVICE_PLAN_SET_ORGANIZATION_TOPOLOGY_DEFAULTS_PATH
        } else {
            aos_hub_api::BINDING_SERVICE_PLAN_SET_INSTANCE_TOPOLOGY_DEFAULTS_PATH
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(path, &request)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                };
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
        let path = if organization.is_some() {
            aos_hub_api::BINDING_SERVICE_SET_ORGANIZATION_TOPOLOGY_DEFAULTS_PATH
        } else {
            aos_hub_api::BINDING_SERVICE_SET_INSTANCE_TOPOLOGY_DEFAULTS_PATH
        };
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::TopologyDefaultsResponse>(
                    path,
                    &reviewed.topology_defaults_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="workflow-stack"><section class="panel effective-overview"><div class="section-heading"><div><p class="section-kicker">"Defaults for future workflows"</p><h2>"Topology defaults"<HelpTooltip term="Topology defaults" summary="New storage and delivery plans start from these choices. Existing placements and routes do not change."/></h2></div></div><div class="resource-identity"><div><span>"Binding"</span><code>{current_binding}</code></div><div><span>"Domain"</span><code>{current_domain}</code></div><div><span>"Endpoint"</span><code>{current_endpoint}</code></div><div><span>"Gateway"</span><code>{current_gateway}</code></div></div><details><summary>"Configuration metadata"</summary><div class="resource-identity"><div><span>"Version"</span><code>{current_version}</code></div></div></details></section>{if can_manage { view! { <details class="panel advanced-controls"><summary>"Change topology defaults"</summary><form class="editor-form" on:submit=on_plan><label><span>"Binding"</span><select prop:value=move || binding.get() on:change=move |event| binding.set(event_target_value(&event))><option value="">"No default"</option>{choices.bindings.iter().map(|choice| view! { <option value=choice.stable_id.clone()>{binding_option_label(choice)}</option> }).collect_view()}</select></label><label><span>"Domain"</span><select prop:value=move || domain.get() on:change=move |event| domain.set(event_target_value(&event))><option value="">"No default"</option>{choices.domains.iter().map(|choice| view! { <option value=choice.stable_id.clone()>{choice.hostname.clone()}</option> }).collect_view()}</select></label><label><span>"Endpoint"</span><select prop:value=move || endpoint.get() on:change=on_endpoint_change><option value="">"No default"</option>{endpoint_choices.iter().map(|choice| view! { <option value=choice.stable_id.clone()>{endpoint_option_label(choice)}</option> }).collect_view()}</select></label><label><span>"Endpoint generation"</span><input readonly aria-readonly="true" prop:value=move || endpoint_generation.get()/></label><label><span>"Gateway"</span><select prop:value=move || gateway.get() on:change=on_gateway_change><option value="">"No default"</option>{gateway_choices.iter().map(|choice| view! { <option value=choice.stable_id.clone()>{gateway_option_label(choice)}</option> }).collect_view()}</select></label><label><span>"Gateway generation"</span><input readonly aria-readonly="true" prop:value=move || gateway_generation.get()/></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review defaults"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</details> }.into_any() } else { view! { <section class="panel"><p class="muted">"You have read-only access to these defaults."</p></section> }.into_any() }}</div> }
}

fn display_default(value: &str) -> String {
    if value.is_empty() {
        "Not set".to_string()
    } else {
        value.to_string()
    }
}

fn generation_default(stable_id: &str, generation: i64) -> String {
    if stable_id.is_empty() {
        "Not set".to_string()
    } else {
        format!("{stable_id} · generation {generation}")
    }
}

#[allow(clippy::too_many_arguments)]
fn storage_provider(
    kind: &str,
    root: &str,
    bucket: &str,
    prefix: &str,
    endpoint_scheme: &str,
    endpoint_host: &str,
    endpoint_port: &str,
    region: &str,
    access: &str,
    deployment_binding: &str,
) -> Result<aos_hub_api::binding_spec::Provider, String> {
    use aos_hub_api::binding_spec::Provider;
    match kind {
        "local-fs" if !root.trim().is_empty() => Ok(Provider::LocalFilesystem(
            aos_hub_api::LocalFilesystemStorageProvider {
                root_path: root.trim().to_string(),
            },
        )),
        "deployment-r2" if !deployment_binding.trim().is_empty() => Ok(Provider::DeploymentR2(
            aos_hub_api::DeploymentR2StorageProvider {
                bucket_binding: deployment_binding.trim().to_string(),
            },
        )),
        "s3" | "r2" => {
            let port = endpoint_port
                .parse::<u32>()
                .map_err(|_| "Endpoint port must be an integer".to_string())?;
            if bucket.trim().is_empty()
                || endpoint_host.trim().is_empty()
                || region.trim().is_empty()
                || access.trim().is_empty()
            {
                return Err(
                    "Object storage requires bucket, endpoint, region, and access mode".to_string(),
                );
            }
            let endpoint = Some(aos_hub_api::StorageEndpoint {
                scheme: endpoint_scheme.to_string(),
                host: Some(aos_hub_api::storage_endpoint::Host::DnsName(
                    endpoint_host.trim().to_string(),
                )),
                port,
            });
            if kind == "s3" {
                Ok(Provider::S3(aos_hub_api::S3StorageProvider {
                    bucket: bucket.trim().to_string(),
                    prefix: prefix.trim().to_string(),
                    endpoint,
                    signing_region: region.trim().to_string(),
                    access_mode: access.trim().to_string(),
                }))
            } else {
                Ok(Provider::R2(aos_hub_api::R2StorageProvider {
                    bucket: bucket.trim().to_string(),
                    prefix: prefix.trim().to_string(),
                    endpoint,
                    signing_region: region.trim().to_string(),
                    access_mode: access.trim().to_string(),
                }))
            }
        }
        "local-fs" => Err("Local filesystem storage requires a root path".to_string()),
        "deployment-r2" => Err("Worker R2 storage requires a binding name".to_string()),
        _ => Err("Unsupported storage provider".to_string()),
    }
}

fn provider_label(provider: &aos_hub_api::binding_spec::Provider) -> &'static str {
    match provider {
        aos_hub_api::binding_spec::Provider::LocalFilesystem(_) => "Local filesystem",
        aos_hub_api::binding_spec::Provider::S3(_) => "S3-compatible",
        aos_hub_api::binding_spec::Provider::R2(_) => "Cloudflare R2 API",
        aos_hub_api::binding_spec::Provider::DeploymentR2(_) => "Worker R2 binding",
    }
}
fn yes_no(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_binding_displays_runtime_attachment() {
        let spec = aos_hub_api::BindingSpec {
            name: "default".to_string(),
            provider: Some(aos_hub_api::binding_spec::Provider::DeploymentR2(
                aos_hub_api::DeploymentR2StorageProvider {
                    bucket_binding: "REGISTRY_BUCKET".to_string(),
                },
            )),
        };
        assert_eq!(
            storage_provider_details(&spec),
            Some(vec![("Runtime attachment", "REGISTRY_BUCKET".to_string())])
        );
    }
}
