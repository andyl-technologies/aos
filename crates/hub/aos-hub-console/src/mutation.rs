//! Shared immutable plan/apply state for browser resource editors.
//!
//! Editors retain the exact server plan, confirmation hash, and idempotency
//! key as one value. Apply callbacks therefore cannot accidentally recompute a
//! plan or combine confirmation material from two requests.

#[cfg(target_arch = "wasm32")]
use std::{
    cell::RefCell,
    future::Future,
    sync::atomic::{AtomicU32, Ordering},
};

#[cfg(target_arch = "wasm32")]
use futures::future::{AbortHandle, Abortable};
#[cfg(target_arch = "wasm32")]
use leptos::prelude::*;

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct WorkflowTaskScope {
    handles: StoredValue<Option<Vec<(u32, AbortHandle)>>>,
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static ACTIVE_WORKFLOW_TASK_SCOPE: RefCell<Option<WorkflowTaskScope>> = const {
        RefCell::new(None)
    };
}

#[cfg(target_arch = "wasm32")]
static WORKFLOW_TASK_SEQUENCE: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "wasm32")]
impl WorkflowTaskScope {
    fn new() -> Self {
        Self {
            handles: StoredValue::new(Some(Vec::new())),
        }
    }

    /// Spawns one task within this component-owned cancellation scope.
    pub(crate) fn spawn(self, task: impl Future<Output = ()> + 'static) {
        let task_id = WORKFLOW_TASK_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let (handle, registration) = AbortHandle::new_pair();
        let registered = self.handles.try_update_value(|handles| {
            handles.as_mut().is_some_and(|handles| {
                handles.push((task_id, handle));
                true
            })
        });
        if registered != Some(true) {
            return;
        }

        leptos::task::spawn_local(async move {
            let _ = Abortable::new(task, registration).await;
            let _ = self.handles.try_update_value(|handles| {
                if let Some(handles) = handles {
                    handles.retain(|(id, _)| *id != task_id);
                }
            });
        });
    }

    fn close(self) {
        let handles = self
            .handles
            .try_update_value(Option::take)
            .flatten()
            .unwrap_or_default();
        for (_, handle) in handles {
            handle.abort();
        }
    }
}

/// Creates an async task scope owned by the component currently mounting.
#[cfg(target_arch = "wasm32")]
pub(crate) fn scoped_workflow_tasks() -> WorkflowTaskScope {
    let scope = WorkflowTaskScope::new();
    on_cleanup(move || scope.close());
    scope
}

/// Installs the async task scope owned by one mounted resource workflow.
#[cfg(target_arch = "wasm32")]
pub(crate) fn install_workflow_task_scope() {
    let scope = WorkflowTaskScope::new();
    // App mounts exactly one keyed ResourceWorkflow. Keeping its Copy scope
    // handle here lets event callbacks find the owner-created cancellation
    // registry without relying on the unrelated owner active during an event.
    ACTIVE_WORKFLOW_TASK_SCOPE.with(|active| {
        *active.borrow_mut() = Some(scope);
    });
    on_cleanup(move || {
        ACTIVE_WORKFLOW_TASK_SCOPE.with(|active| {
            let mut active = active.borrow_mut();
            if *active == Some(scope) {
                *active = None;
            }
        });
        scope.close();
    });
}

/// Spawns a task that is canceled when its resource workflow is unmounted.
#[cfg(target_arch = "wasm32")]
pub(crate) fn spawn_workflow_task(task: impl Future<Output = ()> + 'static) {
    ACTIVE_WORKFLOW_TASK_SCOPE.with(|active| {
        if let Some(scope) = *active.borrow() {
            scope.spawn(task);
        }
    });
}

/// One exact reviewed mutation awaiting confirmation.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingPlan {
    /// Immutable server-issued plan.
    pub plan: aos_hub_api::TopologyPlan,
    /// Idempotency key shared by the plan and apply request.
    pub idempotency_key: String,
}

/// Invalidates a reviewed plan whenever any signal observed by `observe` changes.
///
/// The returned epoch lets an asynchronous planning request discard a response
/// when the draft changed while the request was in flight.
#[cfg(target_arch = "wasm32")]
pub(crate) fn watch_draft<T: Send + Sync + 'static>(
    observe: impl Fn() + 'static,
    pending: RwSignal<Option<T>>,
    error: RwSignal<Option<String>>,
) -> RwSignal<u64> {
    let epoch = RwSignal::new(0_u64);
    Effect::new(move |_| {
        observe();
        epoch.update(|value| *value = value.wrapping_add(1));
        pending.set(None);
        error.set(None);
    });
    epoch
}

/// Returns whether a tag ownership class accepts manual CAS mutation.
pub(crate) fn container_tag_is_manually_mutable(ownership_kind: &str) -> bool {
    ownership_kind == "manual"
}

/// Returns whether the live route capability allows manual tag mutation.
pub(crate) fn container_tag_controls_visible(allows: impl FnOnce(&str) -> bool) -> bool {
    allows("publish")
}

/// Returns the exact retention-policy resource version used by a GC plan.
pub(crate) fn effective_container_retention_version(value: &str) -> String {
    if value.is_empty() {
        "0".to_string()
    } else {
        value.to_string()
    }
}

/// Returns whether a reviewed GC plan can expose its destructive apply control.
pub(crate) fn container_gc_plan_is_applicable(
    response: &aos_hub_api::ContainerGcPlanResponse,
) -> bool {
    response.blockers.is_empty()
        && response
            .run
            .as_ref()
            .is_some_and(|run| run.state == "planned")
}

/// Extracts the positive optimistic-concurrency version frozen by a repair plan.
pub(crate) fn reviewed_plan_resource_version(
    response: &aos_hub_api::TopologyPlanResponse,
) -> Result<String, String> {
    response
        .plan
        .as_ref()
        .and_then(|plan| {
            plan.input_versions
                .iter()
                .find_map(|value| value.strip_prefix("resource_version="))
        })
        .filter(|value| value.parse::<u64>().is_ok_and(|version| version > 0))
        .map(str::to_string)
        .ok_or_else(|| "The repair plan omitted its positive resource-version CAS.".to_string())
}

macro_rules! apply_envelopes {
    ($($doc:literal $method:ident => $request:ident;)*) => {
        $(
            #[doc = $doc]
            pub(crate) fn $method(&self) -> aos_hub_api::$request {
                aos_hub_api::$request {
                    plan_id: self.plan.plan_id.clone(),
                    idempotency_key: self.idempotency_key.clone(),
                    confirmation_hash: self.plan.confirmation_hash.clone(),
                }
            }
        )*
    };
}

impl PendingPlan {
    /// Extracts a complete pending plan from an API response.
    pub(crate) fn from_response(
        response: aos_hub_api::TopologyPlanResponse,
        idempotency_key: String,
    ) -> Result<Self, String> {
        let plan = response
            .plan
            .ok_or_else(|| "the Hub omitted the reviewed plan".to_string())?;
        if plan.plan_id.is_empty() || plan.confirmation_hash.is_empty() {
            return Err("the Hub returned an incomplete reviewed plan".to_string());
        }
        Ok(Self {
            plan,
            idempotency_key,
        })
    }

    apply_envelopes! {
        "Builds the common topology apply envelope for this exact plan."
        topology_apply => ApplyTopologyPlanRequest;
        "Builds an organization apply envelope for this exact plan."
        organization_apply => ApplyOrganizationMutationRequest;
        "Builds a project apply envelope for this exact plan."
        project_apply => ApplyProjectMutationRequest;
        "Builds a registry apply envelope for this exact plan."
        registry_apply => ApplyRegistryMutationRequest;
        "Builds a binary-cache apply envelope for this exact plan."
        cache_apply => ApplyBinaryCacheMutationRequest;
        "Builds a cache policy/operation apply envelope for this exact plan."
        cache_plan_apply => ApplyCachePlanRequest;
        "Builds a container-administration apply envelope for this exact plan."
        container_apply => ApplyContainerMutationRequest;
        "Builds a topology-resource deletion envelope for this exact plan."
        delete_apply => ApplyDeleteTopologyResourceRequest;
        "Builds a storage-binding apply envelope for this exact plan."
        binding_apply => ApplyBindingMutationRequest;
        "Builds a storage-credential apply envelope for this exact plan."
        storage_credential_apply => ApplyBindingCredentialRequest;
        "Builds a consumer-scope grant apply envelope for this exact plan."
        consumer_grant_apply => ApplyConsumerScopeGrantRequest;
        "Builds a topology-defaults apply envelope for this exact plan."
        topology_defaults_apply => ApplySetTopologyDefaultsRequest;
        "Builds a domain-identity apply envelope for this exact plan."
        domain_apply => ApplyDomainMutationRequest;
        "Builds a domain-configuration apply envelope for this exact plan."
        domain_configuration_apply => ApplyDomainConfigurationRequest;
        "Builds a network-boundary identity apply envelope for this exact plan."
        network_policy_apply => ApplyNetworkPolicyMutationRequest;
        "Builds a network-boundary revision apply envelope for this exact plan."
        network_policy_revision_apply => ApplyNetworkPolicyRevisionRequest;
        "Builds a boundary lifecycle apply envelope for this exact plan."
        network_policy_lifecycle_apply => ApplyNetworkPolicyLifecycleRequest;
        "Builds a delivery-endpoint identity apply envelope for this exact plan."
        endpoint_apply => ApplyEndpointMutationRequest;
        "Builds an endpoint-generation apply envelope for this exact plan."
        endpoint_generation_apply => ApplyEndpointGenerationRequest;
        "Builds a storage-gateway mutation apply envelope for this exact plan."
        gateway_apply => ApplyGatewayMutationRequest;
        "Builds a delivery-route mutation apply envelope for this exact plan."
        route_apply => ApplyRouteMutationRequest;
        "Builds a canonical-route apply envelope for this exact plan."
        route_advertisement_apply => ApplyRouteAdvertisementRequest;
        "Builds a coordinated delivery-workflow apply envelope for this plan."
        delivery_workflow_apply => ApplyDeliveryDestinationRequest;
        "Builds a webhook mutation apply envelope for this exact plan."
        webhook_apply => ApplyWebhookMutationRequest;
    }
}

/// Signal bundle coordinating one plan/apply review flow in browser workflows.
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub(crate) struct PlanState {
    /// Server-issued plan awaiting confirmation.
    pub(crate) pending: RwSignal<Option<PendingPlan>>,
    /// Inline failure message from planning or applying.
    pub(crate) error: RwSignal<Option<String>>,
    /// Whether a plan or apply RPC is currently in flight.
    pub(crate) busy: RwSignal<bool>,
}

#[cfg(target_arch = "wasm32")]
impl PlanState {
    /// Wraps an existing `(pending, error, busy)` signal triple.
    pub(crate) fn from_signals(
        pending: RwSignal<Option<PendingPlan>>,
        error: RwSignal<Option<String>>,
        busy: RwSignal<bool>,
    ) -> Self {
        Self {
            pending,
            error,
            busy,
        }
    }

    /// Non-generic core planner: keeps a single async state machine in WASM.
    fn begin_raw(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
        request_body: String,
        idempotency_key: String,
        draft_epoch: Option<RwSignal<u64>>,
    ) {
        let planned_epoch = draft_epoch.map(|epoch| epoch.get_untracked());
        self.error.set(None);
        self.pending.set(None);
        self.busy.set(true);

        spawn_workflow_task(async move {
            let result = client
                .call_raw(path, request_body)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|body| {
                    serde_json::from_str::<aos_hub_api::TopologyPlanResponse>(&body)
                        .map_err(|err| format!("invalid Hub response: {err}"))
                })
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            let is_current = draft_epoch
                .zip(planned_epoch)
                .is_none_or(|(epoch, planned)| epoch.get_untracked() == planned);
            if is_current {
                match result {
                    Ok(reviewed) => self.pending.set(Some(reviewed)),
                    Err(detail) => self.error.set(Some(detail)),
                }
            }
            self.busy.set(false);
        });
    }

    /// Submits one typed planning RPC and stores the reviewed plan if the draft
    /// epoch has not advanced while the request was in flight.
    pub(crate) fn begin<RequestMessage>(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
        request: RequestMessage,
        idempotency_key: String,
        draft_epoch: Option<RwSignal<u64>>,
    ) where
        RequestMessage: serde::Serialize,
    {
        match serde_json::to_string(&request) {
            Ok(body) => self.begin_raw(client, path, body, idempotency_key, draft_epoch),
            Err(err) => self.error.set(Some(format!("invalid request: {err}"))),
        }
    }

    /// Non-generic core applier: keeps a single async state machine in WASM.
    fn apply_raw(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
        request_body: String,
        on_success: Box<dyn FnOnce(String)>,
    ) {
        self.busy.set(true);
        spawn_workflow_task(async move {
            match client.call_raw(path, request_body).await {
                Ok(body) => on_success(body),
                Err(failure) => self.error.set(Some(failure.to_string())),
            }
            self.busy.set(false);
        });
    }

    /// Returns an apply callback that builds a typed request from the active
    /// reviewed plan and invokes `on_success` on completion.
    pub(crate) fn apply_with_outcome<ApplyRequest, ResponseMessage>(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
        build_request: impl Fn(&PendingPlan) -> ApplyRequest + Send + Sync + 'static,
        on_success: impl Fn(ResponseMessage) + Send + Sync + 'static,
    ) -> Callback<()>
    where
        ApplyRequest: serde::Serialize + 'static,
        ResponseMessage: serde::de::DeserializeOwned + 'static,
    {
        let on_success = std::sync::Arc::new(on_success);
        Callback::new(move |()| {
            let Some(reviewed) = self.pending.get_untracked() else {
                return;
            };
            let body = match serde_json::to_string(&build_request(&reviewed)) {
                Ok(body) => body,
                Err(err) => {
                    self.error.set(Some(format!("invalid request: {err}")));
                    return;
                }
            };
            let on_success = std::sync::Arc::clone(&on_success);
            self.apply_raw(
                client.clone(),
                path,
                body,
                Box::new(
                    move |raw| match serde_json::from_str::<ResponseMessage>(&raw) {
                        Ok(response) => on_success(response),
                        Err(err) => self.error.set(Some(format!("invalid Hub response: {err}"))),
                    },
                ),
            );
        })
    }

    /// Returns an apply callback that builds a typed request from the active
    /// reviewed plan and refreshes the workflow on success.
    pub(crate) fn apply_with<ApplyRequest, ResponseMessage>(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
        build_request: impl Fn(&PendingPlan) -> ApplyRequest + Send + Sync + 'static,
    ) -> Callback<()>
    where
        ApplyRequest: serde::Serialize + 'static,
        ResponseMessage: serde::de::DeserializeOwned + 'static,
    {
        self.apply_with_outcome::<ApplyRequest, ResponseMessage>(
            client,
            path,
            build_request,
            |_| crate::app::refresh(),
        )
    }

    /// Returns an apply callback that builds a typed request from the active
    /// reviewed plan and navigates to `destination` on success.
    pub(crate) fn apply_navigate<ApplyRequest, ResponseMessage>(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
        build_request: impl Fn(&PendingPlan) -> ApplyRequest + Send + Sync + 'static,
        destination: String,
    ) -> Callback<()>
    where
        ApplyRequest: serde::Serialize + 'static,
        ResponseMessage: serde::de::DeserializeOwned + 'static,
    {
        self.apply_with_outcome::<ApplyRequest, ResponseMessage>(
            client,
            path,
            build_request,
            move |_| crate::app::navigate(&destination),
        )
    }

    /// Returns an apply callback using the common [`ApplyTopologyPlanRequest`].
    pub(crate) fn apply_topology<ResponseMessage>(
        self,
        client: crate::transport::ApiClient,
        path: &'static str,
    ) -> Callback<()>
    where
        ResponseMessage: serde::de::DeserializeOwned + 'static,
    {
        self.apply_with::<_, ResponseMessage>(client, path, PendingPlan::topology_apply)
    }
}

#[cfg(target_arch = "wasm32")]
static IDEMPOTENCY_SEQUENCE: AtomicU32 = AtomicU32::new(0);

/// Generates a collision-resistant, non-secret browser idempotency key.
#[cfg(target_arch = "wasm32")]
pub(crate) fn idempotency_key(action: &str) -> String {
    let time = js_sys::Date::now().to_bits();
    let random = (js_sys::Math::random() * u64::MAX as f64) as u64;
    let sequence = IDEMPOTENCY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("web-{action}-{time:016x}-{random:016x}-{sequence:08x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_plan_rejects_missing_confirmation_material() {
        let response = aos_hub_api::TopologyPlanResponse {
            plan: Some(aos_hub_api::TopologyPlan {
                plan_id: "plan:one".to_string(),
                ..Default::default()
            }),
        };
        assert!(PendingPlan::from_response(response, "key".to_string()).is_err());
    }

    #[test]
    fn container_apply_preserves_the_reviewed_plan_and_idempotency_key() {
        let reviewed = PendingPlan::from_response(
            aos_hub_api::TopologyPlanResponse {
                plan: Some(aos_hub_api::TopologyPlan {
                    plan_id: "plan:container".to_string(),
                    confirmation_hash: "sha256:confirmation".to_string(),
                    ..Default::default()
                }),
            },
            "web-container-same-key".to_string(),
        )
        .expect("complete plan must be retained");

        let apply = reviewed.container_apply();
        assert_eq!(apply.plan_id, "plan:container");
        assert_eq!(apply.confirmation_hash, "sha256:confirmation");
        assert_eq!(apply.idempotency_key, "web-container-same-key");
    }

    #[test]
    fn signed_container_tags_never_enable_manual_controls() {
        assert!(container_tag_is_manually_mutable("manual"));
        assert!(!container_tag_is_manually_mutable("release"));
        assert!(!container_tag_is_manually_mutable("channel"));
    }

    #[test]
    fn admin_configure_only_does_not_expose_tag_mutation_controls() {
        let permissions = ["read", "registry.configure"];
        assert!(!container_tag_controls_visible(|required| {
            permissions.contains(&required)
        }));
    }

    #[test]
    fn maintainer_publish_exposes_tag_mutation_controls() {
        let permissions = ["read", "publish", "channel.advance", "keys.manage"];
        assert!(container_tag_controls_visible(|required| {
            permissions.contains(&required)
        }));
    }

    #[test]
    fn default_retention_policy_binds_gc_to_version_zero() {
        assert_eq!(effective_container_retention_version(""), "0");
        assert_eq!(effective_container_retention_version("7"), "7");
    }

    #[test]
    fn blockers_and_non_planned_states_hide_apply_controls() {
        let planned = aos_hub_api::ContainerGcPlanResponse {
            run: Some(aos_hub_api::ContainerGcRun {
                state: "planned".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(container_gc_plan_is_applicable(&planned));

        let mut blocked = planned.clone();
        blocked.blockers.push(aos_hub_api::ContainerGcBlocker {
            kind: "stale_inventory".to_string(),
            detail: "placement inventory is stale".to_string(),
            ..Default::default()
        });
        assert!(!container_gc_plan_is_applicable(&blocked));

        let mut failed = planned;
        failed.run.as_mut().unwrap().state = "failed".to_string();
        assert!(!container_gc_plan_is_applicable(&failed));
    }

    #[test]
    fn untracked_repair_apply_requires_the_exact_positive_plan_version() {
        let response = aos_hub_api::TopologyPlanResponse {
            plan: Some(aos_hub_api::TopologyPlan {
                input_versions: vec!["resource_version=2".to_string()],
                ..Default::default()
            }),
        };
        assert_eq!(reviewed_plan_resource_version(&response).unwrap(), "2");

        for value in [
            "resource_version=0",
            "resource_version=-1",
            "mutation_epoch=2",
        ] {
            let response = aos_hub_api::TopologyPlanResponse {
                plan: Some(aos_hub_api::TopologyPlan {
                    input_versions: vec![value.to_string()],
                    ..Default::default()
                }),
            };
            assert!(reviewed_plan_resource_version(&response).is_err());
        }
    }
}
