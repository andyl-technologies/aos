//! Organization service-account, membership, and invitation workflows.
//!
//! Memberships are point-addressed by principal and scope in the API. The UI
//! therefore performs an exact lookup before exposing reviewed replacement or
//! removal, while service accounts and invitations use normal inventories.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{
    CopyButton, HelpTooltip, InlineError, PlanReview, StatusBadge, format_timestamp,
};
use crate::mutation::{PendingPlan, PlanState, idempotency_key, watch_draft};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use super::organization_scope::organization_authorization_scope;
use super::organization_sso::OrganizationSsoWorkflow;

/// Renders organization IAM workflows and delegates unrelated pages onward.
#[component]
pub(super) fn OrganizationIdentityWorkflow(
    route: ConsoleRoute,
    client: ApiClient,
) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Organization { slug }, "identity") => view! {
            <ServiceAccounts client=client organization=slug.clone()/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "members") => view! {
            <OrganizationMembers client=client organization=slug.clone()/>
        }
        .into_any(),
        _ => view! { <OrganizationSsoWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
fn ServiceAccounts(client: ApiClient, organization: String) -> impl IntoView {
    let can_manage = client.allows("iam.admin");
    let list_client = client.clone();
    let list_org = organization.clone();
    let accounts = LocalResource::new(move || {
        let client = list_client.clone();
        let org_slug = list_org.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListServiceAccountsResponse, _, _, _>(
                    aos_hub_api::IDENTITY_SERVICE_LIST_SERVICE_ACCOUNTS_PATH,
                    move |page_token| aos_hub_api::ListServiceAccountsRequest {
                        org_slug: org_slug.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.service_accounts, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let create_org = organization.clone();

    view! {
        <div class="workflow-stack">
            <section class="panel resource-panel">
                <div class="section-heading"><div><p class="section-kicker">"Machine identity"</p><h2>"Service accounts"<HelpTooltip term="Service accounts" summary="Non-human principals receive scoped memberships and issue separately revocable access tokens."/></h2></div></div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading service accounts…"</p> }>
                    {move || {
                        let client = view_client.clone();
                        Suspend::new(async move {
                            match accounts.await.as_ref() {
                                Ok(accounts) if accounts.is_empty() => view! { <p class="muted">"No service accounts in this organization."</p> }.into_any(),
                                Ok(accounts) => view! { <div class="binding-list">{accounts.iter().cloned().map(|account| view! { <ServiceAccountCard client=client.clone() account=account can_manage=can_manage/> }).collect_view()}</div> }.into_any(),
                                Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                            }
                        })
                    }}
                </Suspense>
            </section>
            {if can_manage { view! { <details class="panel advanced-controls"><summary>"Create service account"</summary><ServiceAccountCreate client=client organization=create_org/></details> }.into_any() } else { view! { <section class="panel"><p class="muted">"You have read-only access to organization identity."</p></section> }.into_any() }}
        </div>
    }
}

#[component]
fn ServiceAccountCreate(client: ApiClient, organization: String) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = name.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("service-account-create");
        let request = aos_hub_api::PlanCreateServiceAccountRequest {
            org_slug: organization.clone(),
            name: name.get_untracked().trim().to_string(),
            expected_resource_version: String::new(),
            idempotency_key: idempotency_key.clone(),
        };
        PlanState::from_signals(pending, error, busy).begin(
            client,
            aos_hub_api::IDENTITY_SERVICE_PLAN_CREATE_SERVICE_ACCOUNT_PATH,
            request,
            idempotency_key,
            Some(draft_epoch),
        );
    };
    let on_apply = PlanState::from_signals(pending, error, busy)
        .apply_topology::<aos_hub_api::ServiceAccountResponse>(
            client,
            aos_hub_api::IDENTITY_SERVICE_CREATE_SERVICE_ACCOUNT_PATH,
        );

    view! {
        <section class="subworkflow"><h4>"New machine identity"</h4><p>"Create a non-human principal here, then grant its membership from the Members page and issue credentials from Access tokens."</p><form class="editor-form" on:submit=on_plan><label><span>"Name"</span><input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div></form><PlanReview pending=pending error=error busy=busy on_apply=on_apply/></section>
    }
}

#[component]
fn ServiceAccountCard(
    client: ApiClient,
    account: aos_hub_api::ServiceAccount,
    can_manage: bool,
) -> impl IntoView {
    let new_name = RwSignal::new(account.name.clone());
    let update_pending = RwSignal::new(None::<PendingPlan>);
    let delete_pending = RwSignal::new(None::<PendingPlan>);
    let update_error = RwSignal::new(None::<String>);
    let delete_error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let update_epoch = watch_draft(
        move || {
            let _ = new_name.get();
        },
        update_pending,
        update_error,
    );
    let update_client = client.clone();
    let update_account = account.clone();
    let on_update = move |event: SubmitEvent| {
        event.prevent_default();
        let idempotency_key = idempotency_key("service-account-update");
        let request = aos_hub_api::PlanUpdateServiceAccountRequest {
            org_slug: update_account.org_slug.clone(),
            name: update_account.name.clone(),
            new_name: new_name.get_untracked().trim().to_string(),
            expected_resource_version: update_account.resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        PlanState::from_signals(update_pending, update_error, busy).begin(
            update_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_UPDATE_SERVICE_ACCOUNT_PATH,
            request,
            idempotency_key,
            Some(update_epoch),
        );
    };
    let delete_client = client.clone();
    let delete_account = account.clone();
    let on_delete = move |_| {
        let idempotency_key = idempotency_key("service-account-delete");
        let request = aos_hub_api::PlanDeleteServiceAccountRequest {
            org_slug: delete_account.org_slug.clone(),
            name: delete_account.name.clone(),
            expected_resource_version: delete_account.resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        PlanState::from_signals(delete_pending, delete_error, busy).begin(
            delete_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_DELETE_SERVICE_ACCOUNT_PATH,
            request,
            idempotency_key,
            None,
        );
    };
    let update_apply = PlanState::from_signals(update_pending, update_error, busy)
        .apply_topology::<aos_hub_api::ServiceAccountResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_UPDATE_SERVICE_ACCOUNT_PATH,
    );
    let delete_apply = PlanState::from_signals(delete_pending, delete_error, busy)
        .apply_topology::<aos_hub_api::DeleteTopologyResourceResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_DELETE_SERVICE_ACCOUNT_PATH,
    );

    view! {
        <details class="binding-card"><summary><div><span class="resource-kind">"service account"</span><h3>{account.name}</h3><code>{format!("principal id {}", account.id)}</code></div><StatusBadge state="active".to_string() positive=true/></summary><div class="binding-details"><div class="resource-identity"><div><span>"Version"</span><code>{account.resource_version}</code></div></div>{if can_manage { view! { <div class="subworkflow-grid"><section class="subworkflow"><h4>"Rename"</h4><form class="stacked-form" on:submit=on_update><label><span>"New name"</span><input required prop:value=move || new_name.get() on:input=move |event| new_name.set(event_target_value(&event))/></label><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review rename"</button></form><PlanReview pending=update_pending error=update_error busy=busy on_apply=update_apply/></section><section class="subworkflow danger-subworkflow"><h4>"Delete service account"</h4><p>"Deletion also removes this principal's direct memberships."</p><button class="danger-button" type="button" disabled=move || busy.get() on:click=on_delete>"Review deletion"</button><PlanReview pending=delete_pending error=delete_error busy=busy on_apply=delete_apply/></section></div> }.into_any() } else { view! { <p class="muted">"You can inspect this service account but cannot change it."</p> }.into_any() }}</div></details>
    }
}

#[component]
fn OrganizationMembers(client: ApiClient, organization: String) -> impl IntoView {
    let resolve_client = client.clone();
    let resolve_org = organization.clone();
    let org_scope = LocalResource::new(move || {
        let client = resolve_client.clone();
        let org = resolve_org.clone();
        async move { organization_authorization_scope(&client, org).await }
    });
    let view_client = client;
    let view_org = organization;

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving organization authorization scope…"</p> }>
            {move || {
                let client = view_client.clone();
                let organization = view_org.clone();
                Suspend::new(async move {
                    match org_scope.await.as_ref() {
                        Ok(authorization_scope_key) => view! {
                            <OrganizationMembersScoped
                                client=client
                                organization=organization
                                authorization_scope_key=authorization_scope_key.clone()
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
fn OrganizationMembersScoped(
    client: ApiClient,
    organization: String,
    authorization_scope_key: String,
) -> impl IntoView {
    let can_manage = client.allows("members.manage");
    let principal_kind = RwSignal::new("user".to_string());
    let principal_ref = RwSignal::new(String::new());
    let scope = RwSignal::new(authorization_scope_key.clone());
    let selected = RwSignal::new(None::<aos_hub_api::MembershipResponse>);
    view! {
        <div class="workflow-stack">
            <OrganizationMemberInventory
                client=client.clone()
                authorization_scope_key=authorization_scope_key.clone()
                principal_kind=principal_kind
                principal_ref=principal_ref
                scope=scope
                selected=selected
            />
            <MembershipLookup
                client=client.clone()
                principal_kind=principal_kind
                principal_ref=principal_ref
                scope=scope
                loaded=selected
                can_manage=can_manage
            />
            <Invitations
                client=client
                organization=organization
                authorization_scope_key=authorization_scope_key
                can_manage=can_manage
            />
        </div>
    }
}

#[component]
fn OrganizationMemberInventory(
    client: ApiClient,
    authorization_scope_key: String,
    principal_kind: RwSignal<String>,
    principal_ref: RwSignal<String>,
    scope: RwSignal<String>,
    selected: RwSignal<Option<aos_hub_api::MembershipResponse>>,
) -> impl IntoView {
    let items = RwSignal::new(Vec::<aos_hub_api::MembershipResponse>::new());
    let next_page_token = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let loading = RwSignal::new(true);

    let load_page = {
        let client = client.clone();
        let authorization_scope_key = authorization_scope_key.clone();
        move |token: String, append: bool| {
            let client = client.clone();
            let authorization_scope_key = authorization_scope_key.clone();
            loading.set(true);
            error.set(None);
            spawn_local(async move {
                let request = aos_hub_api::ListMembershipsRequest {
                    scope: authorization_scope_key,
                    principal_kind: String::new(),
                    page_size: 100,
                    page_token: token,
                };
                match client
                    .call::<_, aos_hub_api::ListMembershipsResponse>(
                        aos_hub_api::IDENTITY_SERVICE_LIST_MEMBERSHIPS_PATH,
                        &request,
                    )
                    .await
                {
                    Ok(response) => {
                        if append {
                            items.update(|rows| rows.extend(response.memberships));
                        } else {
                            items.set(response.memberships);
                        }
                        next_page_token.set(response.next_page_token);
                    }
                    Err(failure) => error.set(Some(failure.to_string())),
                }
                loading.set(false);
            });
        }
    };

    let initial_load = load_page.clone();
    Effect::new(move |_| {
        initial_load(String::new(), false);
    });

    let refresh = load_page.clone();
    let load_more = load_page;

    view! {
        <section class="panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Directory"</p>
                    <h2>"Organization members"</h2>
                </div>
                <button
                    class="secondary-button"
                    type="button"
                    disabled=move || loading.get()
                    on:click=move |_| refresh(String::new(), false)
                >
                    "Refresh"
                </button>
            </div>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || {
                let rows = items.get();
                if loading.get() && rows.is_empty() {
                    view! { <p class="muted">"Loading organization members..."</p> }.into_any()
                } else if rows.is_empty() {
                    view! { <p class="muted">"No direct organization memberships found."</p> }.into_any()
                } else {
                    view! {
                        <ul class="record-list">
                            {rows.into_iter().map(|membership| {
                                let edit_row = membership.clone();
                                view! {
                                    <li class="record-row">
                                        <div>
                                            <strong>{membership.principal_ref.clone()}</strong>
                                            <span class="muted">{format!(" ({})", membership.principal_kind)}</span>
                                            <StatusBadge state=membership.role.clone() positive=true/>
                                        </div>
                                        <button
                                            class="secondary-button"
                                            type="button"
                                            on:click=move |_| {
                                                principal_kind.set(edit_row.principal_kind.clone());
                                                principal_ref.set(edit_row.principal_ref.clone());
                                                scope.set(edit_row.scope.clone());
                                                selected.set(Some(edit_row.clone()));
                                            }
                                        >
                                            "Manage"
                                        </button>
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any()
                }
            }}
            {move || {
                let token = next_page_token.get();
                (!token.is_empty()).then(|| {
                    let load_more = load_more.clone();
                    view! {
                        <div class="form-actions">
                            <button
                                class="secondary-button"
                                type="button"
                                disabled=move || loading.get()
                                on:click=move |_| load_more(token.clone(), true)
                            >
                                "Load more members"
                            </button>
                        </div>
                    }
                })
            }}
        </section>
    }
}

#[component]
fn MembershipLookup(
    client: ApiClient,
    principal_kind: RwSignal<String>,
    principal_ref: RwSignal<String>,
    scope: RwSignal<String>,
    loaded: RwSignal<Option<aos_hub_api::MembershipResponse>>,
    can_manage: bool,
) -> impl IntoView {
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let lookup_client = client.clone();
    let on_lookup = move |event: SubmitEvent| {
        event.prevent_default();
        let client = lookup_client.clone();
        let request = aos_hub_api::GetMembershipRequest {
            principal_kind: principal_kind.get_untracked(),
            principal_ref: principal_ref.get_untracked().trim().to_string(),
            scope: scope.get_untracked().trim().to_string(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::MembershipResponse>(
                    aos_hub_api::IDENTITY_SERVICE_GET_MEMBERSHIP_PATH,
                    &request,
                )
                .await
            {
                Ok(response) => loaded.set(Some(response)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <section class="panel editor-panel"><div class="section-heading"><div><p class="section-kicker">"Direct access"</p><h2>"Members"<HelpTooltip term="Members" summary="Look up a user or service account at this organization or one of its child scopes. Role changes replace the exact direct grant."/></h2></div></div><form class="editor-form" on:submit=on_lookup><label><span>"Principal kind"</span><select prop:value=move || principal_kind.get() on:change=move |event| principal_kind.set(event_target_value(&event))><option value="user">"User"</option><option value="service_account">"Service account"</option></select></label><label><span>"Email or service-account path"</span><input required placeholder="person@example.com or org/name" prop:value=move || principal_ref.get() on:input=move |event| principal_ref.set(event_target_value(&event))/></label><label><span>"Authorization scope key"</span><input prop:value=move || scope.get() on:input=move |event| scope.set(event_target_value(&event))/><small>"Defaults to this organization's canonical scope key (org:…), or enter a child registry or cache authorization scope key."</small></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Load membership"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || loaded.get().map(|membership| view! { <MembershipEditor client=client.clone() membership=membership can_manage=can_manage/> })}</section>
    }
}

#[component]
fn MembershipEditor(
    client: ApiClient,
    membership: aos_hub_api::MembershipResponse,
    can_manage: bool,
) -> impl IntoView {
    let is_absent = membership.role.is_empty();
    let role = RwSignal::new(if is_absent {
        "viewer".to_string()
    } else {
        membership.role.clone()
    });
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = role.get();
        },
        pending,
        error,
    );
    let set_client = client.clone();
    let set_membership = membership.clone();
    let plan_state = PlanState::from_signals(pending, error, busy);
    let on_set = move |event: SubmitEvent| {
        event.prevent_default();
        plan_membership(
            set_client.clone(),
            &set_membership,
            role.get_untracked(),
            "membership-set",
            plan_state,
            Some(draft_epoch),
        );
    };
    let remove_client = client.clone();
    let remove_membership = membership.clone();
    let on_remove = move |_| {
        if is_absent {
            return;
        }
        plan_membership(
            remove_client.clone(),
            &remove_membership,
            String::new(),
            "membership-remove",
            plan_state,
            None,
        );
    };
    let on_apply = plan_state.apply_topology::<aos_hub_api::MembershipResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_SET_MEMBERSHIP_PATH,
    );

    view! {
        <section class="subworkflow"><div class="resource-identity"><div><span>"Principal"</span><code>{format!("{}:{}", membership.principal_kind, membership.principal_ref)}</code></div><div><span>"Scope"</span><code>{membership.scope}</code></div><div><span>"Current role"</span><strong>{if is_absent { "absent".to_string() } else { membership.role }}</strong></div><div><span>"Version"</span><code>{membership.resource_version}</code></div></div>{if can_manage { view! { <form class="stacked-form" on:submit=on_set><label><span>"Replacement role"</span><select prop:value=move || role.get() on:change=move |event| role.set(event_target_value(&event))><option value="owner">"Owner"</option><option value="admin">"Admin"</option><option value="maintainer">"Maintainer"</option><option value="developer">"Developer"</option><option value="viewer">"Viewer"</option></select></label><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review role"</button><button class="danger-button" type="button" disabled=move || busy.get() || is_absent on:click=on_remove>"Review removal"</button></form><PlanReview pending=pending error=error busy=busy on_apply=on_apply/> }.into_any() } else { view! { <p class="muted">"You can inspect this direct membership but cannot change it."</p> }.into_any() }}</section>
    }
}

#[component]
fn Invitations(
    client: ApiClient,
    organization: String,
    authorization_scope_key: String,
    can_manage: bool,
) -> impl IntoView {
    let refresh_tick = RwSignal::new(0_u64);
    let list_client = client.clone();
    let list_org = organization.clone();
    let invitations = LocalResource::new(move || {
        let client = list_client.clone();
        let org_slug = list_org.clone();
        let _tick = refresh_tick.get();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListInvitationsResponse, _, _, _>(
                    aos_hub_api::IDENTITY_SERVICE_LIST_INVITATIONS_PATH,
                    move |page_token| aos_hub_api::ListInvitationsRequest {
                        org_slug: org_slug.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.invitations, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let create_org = organization.clone();

    view! {
        <section class="panel resource-panel">
            <div class="section-heading"><div><p class="section-kicker">"Human onboarding"</p><h2>"Invitations"<HelpTooltip term="Invitations" summary="Invitation secrets are displayed once after reviewed creation and delivered out of band."/></h2></div></div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading invitations…"</p> }>
                {move || {
                    let client = view_client.clone();
                    Suspend::new(async move {
                        match invitations.await.as_ref() {
                            Ok(invitations) if invitations.is_empty() => view! { <p class="muted">"No invitation history."</p> }.into_any(),
                            Ok(invitations) => view! { <div class="compact-list">{invitations.iter().cloned().map(|invitation| view! { <InvitationRow client=client.clone() invitation=invitation can_manage=can_manage/> }).collect_view()}</div> }.into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
            {if can_manage { view! { <details class="advanced-controls"><summary>"Invite a member"</summary><InvitationCreate client=client organization=create_org authorization_scope_key=authorization_scope_key refresh_tick=refresh_tick/></details> }.into_any() } else { view! { <p class="muted">"You can inspect invitations but cannot create or cancel them."</p> }.into_any() }}
        </section>
    }
}

#[component]
fn InvitationCreate(
    client: ApiClient,
    organization: String,
    authorization_scope_key: String,
    refresh_tick: RwSignal<u64>,
) -> impl IntoView {
    let email = RwSignal::new(String::new());
    let scope = RwSignal::new(authorization_scope_key);
    let role = RwSignal::new("viewer".to_string());
    let ttl = RwSignal::new("0".to_string());
    let pending = RwSignal::new(None::<PendingPlan>);
    let secret = RwSignal::new(None::<String>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = email.get();
            let _ = scope.get();
            let _ = role.get();
            let _ = ttl.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let plan_org = organization.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let ttl_secs = match ttl.get_untracked().parse::<i64>() {
            Ok(value) if value >= 0 => value,
            _ => {
                error.set(Some(
                    "Invitation lifetime must be a non-negative integer".to_string(),
                ));
                return;
            }
        };
        let idempotency_key = idempotency_key("invitation-create");
        let request = aos_hub_api::PlanCreateInvitationRequest {
            org_slug: plan_org.clone(),
            email: email.get_untracked().trim().to_lowercase(),
            scope: scope.get_untracked().trim().to_string(),
            role: role.get_untracked(),
            ttl_secs,
            expected_resource_version: String::new(),
            idempotency_key: idempotency_key.clone(),
        };
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_CREATE_INVITATION_PATH,
            request,
            idempotency_key,
            Some(draft_epoch),
        );
    };
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::InvitationResponse>(
                    aos_hub_api::IDENTITY_SERVICE_CREATE_INVITATION_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(response) => {
                    secret.set(Some(response.secret));
                    pending.set(None);
                    refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });
    let link_org = organization;

    view! {
        <section class="subworkflow">
            <h4>"Create invitation"</h4>
            <form class="editor-form" on:submit=on_plan>
                <label><span>"Email"</span><input required type="email" prop:value=move || email.get() on:input=move |event| email.set(event_target_value(&event))/></label>
                <label><span>"Granted authorization scope"</span><input prop:value=move || scope.get() on:input=move |event| scope.set(event_target_value(&event))/><small>"Defaults to this organization's canonical scope key (org:…), or enter a child resource scope key."</small></label>
                <label><span>"Role"</span><select prop:value=move || role.get() on:change=move |event| role.set(event_target_value(&event))><option value="owner">"Owner"</option><option value="admin">"Admin"</option><option value="maintainer">"Maintainer"</option><option value="developer">"Developer"</option><option value="viewer">"Viewer"</option></select></label>
                <label><span>"Lifetime seconds (0 uses default)"</span><input type="number" min="0" prop:value=move || ttl.get() on:input=move |event| ttl.set(event_target_value(&event))/></label>
                <div class="form-actions"><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review invitation"</button></div>
            </form>
            <PlanReview pending=pending error=error busy=busy on_apply=on_apply/>
            {move || secret.get().map(|value| {
                let origin = leptos::web_sys::window()
                    .and_then(|window| window.location().origin().ok())
                    .unwrap_or_default();
                let encoded_token = js_sys::encode_uri_component(&value);
                let accept_url = format!("{origin}/-/org/{link_org}/invitations/accept?token={encoded_token}");
                view! {
                    <div class="credential-reveal">
                        <strong>"Invitation created — share this one-time link now"</strong>
                        <div class="copy-row">
                            <code>{accept_url.clone()}</code>
                            <CopyButton value=accept_url label="Copy invite link" aria_label="Copy invitation acceptance URL"/>
                        </div>
                        <div class="copy-row">
                            <span>"Secret"</span>
                            <code>{value.clone()}</code>
                            <CopyButton value=value label="Copy secret" aria_label="Copy invitation secret"/>
                        </div>
                        <p>"This secret cannot be retrieved again after leaving or dismissing this card."</p>
                        <button
                            class="secondary-button"
                            type="button"
                            on:click=move |_| secret.set(None)
                        >
                            "Dismiss secret"
                        </button>
                    </div>
                }
            })}
        </section>
    }
}

#[component]
fn InvitationRow(
    client: ApiClient,
    invitation: aos_hub_api::Invitation,
    can_manage: bool,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let cancellable = can_manage && invitation.state == "pending";
    let request_invitation = invitation.clone();
    let plan_client = client.clone();
    let on_plan = move |_| {
        let idempotency_key = idempotency_key("invitation-cancel");
        let request = aos_hub_api::PlanCancelInvitationRequest {
            org_slug: request_invitation.org_slug.clone(),
            invitation_id: request_invitation.invitation_id,
            expected_resource_version: request_invitation.resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_CANCEL_INVITATION_PATH,
            request,
            idempotency_key,
            None,
        );
    };
    let on_apply = PlanState::from_signals(pending, error, busy)
        .apply_topology::<aos_hub_api::InvitationResponse>(
            client,
            aos_hub_api::IDENTITY_SERVICE_CANCEL_INVITATION_PATH,
        );

    view! {
        <div class="revision-card"><div class="compact-list-row"><div><strong>{invitation.email}</strong><span>{format!("{} on {} · expires {}", invitation.role, invitation.scope, format_timestamp(invitation.expires_at, "never"))}</span><code>{format!("invitation {}", invitation.invitation_id)}</code></div><StatusBadge state=invitation.state.clone() positive=invitation.state == "accepted"/>{cancellable.then(|| view! { <button class="table-action" type="button" disabled=move || busy.get() on:click=on_plan>"Review cancel"</button> })}</div><PlanReview pending=pending error=error busy=busy on_apply=on_apply/></div>
    }
}

fn plan_membership(
    client: ApiClient,
    membership: &aos_hub_api::MembershipResponse,
    role: String,
    action: &'static str,
    plan_state: PlanState,
    draft_epoch: Option<RwSignal<u64>>,
) {
    let idempotency_key = idempotency_key(action);
    let request = aos_hub_api::PlanSetMembershipRequest {
        principal_kind: membership.principal_kind.clone(),
        principal_ref: membership.principal_ref.clone(),
        scope: membership.scope.clone(),
        role,
        expected_resource_version: membership.resource_version.clone(),
        idempotency_key: idempotency_key.clone(),
    };
    plan_state.begin(
        client,
        aos_hub_api::IDENTITY_SERVICE_PLAN_SET_MEMBERSHIP_PATH,
        request,
        idempotency_key,
        draft_epoch,
    );
}
