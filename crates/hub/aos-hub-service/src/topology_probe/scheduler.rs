//! Durable topology-probe scheduling over SQL operations and optional queue wakeups.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};

use crate::jobs::{Job, Queue};
use aos_hub_db::backend::BackendBounds;
use aos_hub_db::db::{
    Database, NewTopologyOperation, NewTopologyOperationTarget, NewTopologyOperationTargetRef,
    TopologyOperationRecord,
};
use aos_hub_model::domain::Permission;

/// One closed, immutable probe request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologyProbe {
    /// Verifies DNS ownership and certificate posture for a domain.
    Domain {
        /// Stable domain identity.
        stable_id: String,
        /// Resource version whose desired configuration is being verified.
        resource_version: i64,
    },
    /// Measures enforcement of one immutable network-boundary revision.
    NetworkPolicy {
        /// Stable boundary identity.
        stable_id: String,
        /// Exact immutable revision.
        revision: i64,
        /// Exact revision content digest.
        configuration_digest: String,
    },
    /// Measures one immutable delivery-endpoint generation.
    Endpoint {
        /// Stable endpoint identity.
        stable_id: String,
        /// Exact immutable generation.
        generation: i64,
        /// Exact generation content digest.
        configuration_digest: String,
    },
    /// Measures one immutable delivery-route configuration.
    Route {
        /// Stable route identity.
        stable_id: String,
        /// Exact immutable configuration generation.
        generation: i64,
        /// Exact configuration digest.
        configuration_digest: String,
    },
    /// Validates one immutable purpose-scoped storage credential generation.
    StorageCredential {
        /// Stable storage-binding identity.
        stable_id: String,
        /// Database identity resolved by the authorized service.
        binding_id: i64,
        /// Exact binding resource version at scheduling time.
        binding_resource_version: i64,
        /// Closed capability purpose being exercised.
        purpose: String,
        /// Exact immutable credential generation.
        generation: i64,
        /// Credential-head resource version guarding the observation write.
        credential_head_resource_version: i64,
    },
}

/// Schedules typed probes as durable pending operations.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait TopologyProbeScheduler: BackendBounds {
    /// Creates and queues one probe operation.
    ///
    /// # Errors
    ///
    /// Returns an error when the target snapshot is stale or persistence fails.
    async fn schedule(
        &self,
        operation_id: &str,
        probe: TopologyProbe,
    ) -> Result<TopologyOperationRecord>;

    /// Wakes the controller for durable operations created outside this scheduler.
    ///
    /// # Errors
    ///
    /// Returns an error when the runtime queue cannot accept the wakeup.
    async fn wake_controller(&self) -> Result<()>;
}

/// Database-backed durable probe queue used by both Hub runtimes.
pub struct DatabaseTopologyProbeScheduler {
    db: Arc<Database>,
    wakeup: Option<Arc<dyn Queue>>,
}

impl DatabaseTopologyProbeScheduler {
    /// Creates a scheduler over the shared Hub database.
    #[must_use]
    pub fn new(db: Arc<Database>) -> Self {
        Self { db, wakeup: None }
    }

    /// Attaches the runtime queue used to wake an asynchronous controller.
    #[must_use]
    pub fn with_wakeup(mut self, wakeup: Arc<dyn Queue>) -> Self {
        self.wakeup = Some(wakeup);
        self
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl TopologyProbeScheduler for DatabaseTopologyProbeScheduler {
    async fn schedule(
        &self,
        operation_id: &str,
        probe: TopologyProbe,
    ) -> Result<TopologyOperationRecord> {
        let (
            kind,
            target_kind,
            target_stable_id,
            target,
            generation_key,
            configuration_digest,
            control_permission,
            detail,
        ) = match probe {
            TopologyProbe::Domain {
                stable_id,
                resource_version,
            } => (
                "domain_probe",
                "domain",
                stable_id.clone(),
                NewTopologyOperationTargetRef::Domain(stable_id.clone()),
                resource_version,
                String::new(),
                Permission::DomainManage,
                serde_json::json!({
                    "domainId": stable_id,
                    "resourceVersion": resource_version,
                }),
            ),
            TopologyProbe::NetworkPolicy {
                stable_id,
                revision,
                configuration_digest,
            } => (
                "network_policy_probe",
                "network_policy",
                stable_id.clone(),
                NewTopologyOperationTargetRef::NetworkPolicy(stable_id.clone()),
                revision,
                configuration_digest.clone(),
                Permission::NetworkPolicyManage,
                serde_json::json!({ "networkBoundaryId": stable_id, "revision": revision }),
            ),
            TopologyProbe::Endpoint {
                stable_id,
                generation,
                configuration_digest,
            } => (
                "endpoint_probe",
                "endpoint",
                stable_id.clone(),
                NewTopologyOperationTargetRef::Endpoint(stable_id.clone()),
                generation,
                configuration_digest.clone(),
                Permission::EndpointManage,
                serde_json::json!({ "deliveryEndpointId": stable_id, "generation": generation }),
            ),
            TopologyProbe::Route {
                stable_id,
                generation,
                configuration_digest,
            } => (
                "route_probe",
                "route",
                stable_id.clone(),
                NewTopologyOperationTargetRef::Route(stable_id.clone()),
                generation,
                configuration_digest.clone(),
                Permission::RouteManage,
                serde_json::json!({ "deliveryRouteId": stable_id, "generation": generation }),
            ),
            TopologyProbe::StorageCredential {
                stable_id,
                binding_id,
                binding_resource_version,
                purpose,
                generation,
                credential_head_resource_version,
            } => {
                self.db.ensure_binding_write_state(binding_id).await?;
                let write_state = self
                    .db
                    .binding_write_state(binding_id)
                    .await?
                    .context("storage credential probe write state absent")?;
                let probe_token = hex::encode(Sha256::digest(
                    format!("storage-probe-token-v1\0{operation_id}\0{stable_id}").as_bytes(),
                ));
                (
                    "storage_credential_probe",
                    "binding",
                    stable_id.clone(),
                    NewTopologyOperationTargetRef::Binding(binding_id),
                    binding_resource_version,
                    String::new(),
                    Permission::BindingManage,
                    serde_json::json!({
                        "bindingId": stable_id,
                        "purpose": purpose,
                        "credentialGeneration": generation,
                        "credentialHeadResourceVersion": credential_head_resource_version,
                        "bindingWriteStateResourceVersion": write_state.resource_version,
                        "bindingWriteRevision": write_state.current_write_revision.unwrap_or(0),
                        "probeToken": probe_token,
                    }),
                )
            }
        };
        if let Some(existing) = self.db.topology_operation(operation_id).await? {
            let targets = self.db.topology_operation_targets(operation_id).await?;
            if existing.operation_kind == kind
                && targets.len() == 1
                && targets[0].role == "primary"
                && targets[0].target_kind == target_kind
                && targets[0].stable_id == target_stable_id
                && targets[0].generation_key == generation_key
                && targets[0].configuration_digest == configuration_digest
            {
                if matches!(existing.state.as_str(), "pending" | "running")
                    && let Some(wakeup) = &self.wakeup
                {
                    wakeup.enqueue(&Job::RunTopologyProbes).await?;
                }
                return Ok(existing);
            }
            anyhow::bail!("probe idempotency key is already used by another operation");
        }
        let created = self
            .db
            .create_topology_operation(&NewTopologyOperation {
                operation_id: operation_id.to_string(),
                operation_kind: kind.to_string(),
                control_permission,
                targets: vec![NewTopologyOperationTarget {
                    role: "primary".to_string(),
                    target,
                    generation_key,
                    configuration_digest: configuration_digest.clone(),
                }],
                detail_json: detail.to_string(),
                progress_total: None,
            })
            .await;
        let operation = match created {
            Ok(operation) => Ok(operation),
            Err(error) => {
                let Some(existing) = self.db.topology_operation(operation_id).await? else {
                    return Err(error);
                };
                let targets = self.db.topology_operation_targets(operation_id).await?;
                if existing.operation_kind == kind
                    && targets.len() == 1
                    && targets[0].role == "primary"
                    && targets[0].target_kind == target_kind
                    && targets[0].stable_id == target_stable_id
                    && targets[0].generation_key == generation_key
                    && targets[0].configuration_digest == configuration_digest
                {
                    Ok(existing)
                } else {
                    Err(error)
                }
            }
        }?;
        if matches!(operation.state.as_str(), "pending" | "running")
            && let Some(wakeup) = &self.wakeup
        {
            wakeup.enqueue(&Job::RunTopologyProbes).await?;
        }
        Ok(operation)
    }

    async fn wake_controller(&self) -> Result<()> {
        if let Some(wakeup) = &self.wakeup {
            wakeup.enqueue(&Job::RunTopologyProbes).await?;
        }
        Ok(())
    }
}
