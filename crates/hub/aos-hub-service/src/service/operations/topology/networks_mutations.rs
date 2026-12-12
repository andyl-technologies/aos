//! Networks mutations in the topology capability.

use super::*;

impl RpcService {
    /// Queues a controller-owned probe for an exact immutable boundary revision.
    pub async fn complete_network_policy_revision_probe(
        &self,
        auth: Option<&str>,
        req: pb::CompleteNetworkPolicyRevisionProbeRequest,
    ) -> Result<pb::NetworkPolicyRevisionResponse, RpcError> {
        let claims = self.require_controller_fence(
            auth,
            &req.controller_lease_id,
            req.controller_generation,
            &req.expected_observation_version,
        )?;
        let boundary = self
            .db
            .network_policy(&req.boundary_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("network policy"))?;
        self.require_cloaked_delivery_scope(
            auth,
            &boundary.owner_scope_key,
            Permission::NetworkPolicyManage,
            "network policy",
        )
        .await?;
        let lease_target = format!("{}:{}", req.boundary_id, req.revision);
        self.claim_controller_fence(
            &claims,
            "network_policy_revision",
            &lease_target,
            &req.controller_lease_id,
            req.controller_generation,
        )
        .await?;
        let revision = self
            .db
            .network_policy_revision(&req.boundary_id, req.revision)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("network policy revision"))?;
        let operation_id = hex::encode(Sha256::digest(
            format!(
                "network-boundary-probe-v1\0{}\0{}\0{}\0{}\0{}",
                revision.boundary_id,
                revision.revision,
                revision.content_digest,
                req.controller_lease_id,
                req.controller_generation
            )
            .as_bytes(),
        ));
        self.topology_probes
            .schedule(
                &operation_id,
                crate::topology_probe::TopologyProbe::NetworkPolicy {
                    stable_id: revision.boundary_id.clone(),
                    revision: revision.revision,
                    configuration_digest: revision.content_digest.clone(),
                },
            )
            .await
            .map_err(|error| {
                RpcError::FailedPrecondition(format!("schedule boundary probe: {error:#}"))
            })?;
        Ok(pb::NetworkPolicyRevisionResponse {
            revision: Some(Self::network_policy_revision_message(revision)?),
            coordination_operation: None,
        })
    }

    /// Records a controller-owned observation under lifecycle CAS.
    pub async fn report_network_policy_revision(
        &self,
        auth: Option<&str>,
        req: pb::ReportNetworkPolicyRevisionRequest,
    ) -> Result<pb::NetworkPolicyRevisionResponse, RpcError> {
        let claims = self.require_controller_fence(
            auth,
            &req.controller_lease_id,
            req.controller_generation,
            &req.expected_observation_version,
        )?;
        let boundary = self
            .db
            .network_policy(&req.boundary_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("network policy"))?;
        self.require_cloaked_delivery_scope(
            auth,
            &boundary.owner_scope_key,
            Permission::NetworkPolicyManage,
            "network policy",
        )
        .await?;
        let lease_target = format!("{}:{}", req.boundary_id, req.revision);
        self.claim_controller_fence(
            &claims,
            "network_policy_revision",
            &lease_target,
            &req.controller_lease_id,
            req.controller_generation,
        )
        .await?;
        let observation = req
            .observation
            .ok_or_else(|| RpcError::invalid("observation is required"))?;
        let expected = parse_resource_version(&req.expected_observation_version, 0)?;
        if expected <= 0 {
            return Err(RpcError::invalid("expectedResourceVersion is required"));
        }
        let record = self
            .db
            .reconcile_network_policy_revision_fenced(
                &req.boundary_id,
                req.revision,
                &observation.state,
                observation.protected_transport_observed,
                &observation.trusted_ingress_observed,
                (!observation.error.is_empty()).then_some(observation.error.as_str()),
                expected,
                &aos_hub_db::db::ControllerLeaseFence {
                    target_kind: "network_policy_revision",
                    target_id: &lease_target,
                    lease_id: &req.controller_lease_id,
                    generation: req.controller_generation,
                    owner_service_account_id: claims.owner_id,
                },
            )
            .await
            .map_err(RpcError::internal)?;
        Ok(pb::NetworkPolicyRevisionResponse {
            revision: Some(Self::network_policy_revision_message(record)?),
            coordination_operation: None,
        })
    }

    /// Applies a reviewed network-boundary creation plan exactly once.
    pub async fn create_network_policy(
        &self,
        auth: Option<&str>,
        req: pb::ApplyNetworkPolicyMutationRequest,
    ) -> Result<pb::NetworkPolicyResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "create_network_policy",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, NetworkPolicyCreatePlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "create_network_policy",
                Some(&req.confirmation_hash),
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        self.require_delivery_scope(
            auth,
            &input.request.owner_scope_key,
            Permission::NetworkPolicyManage,
        )
        .await?;
        let identity =
            Self::network_policy_identity_spec(&input.request.kind, input.request.identity)?;
        let revision = Self::network_policy_revision_spec(input.request.initial_revision)?;
        let claims = self.require_claims(auth)?;
        let now = clock::now_unix_secs();
        let pending_commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            aos_hub_db::db::ATOMIC_PLAN_PENDING_RESULT_JSON,
            now,
            &input.request.owner_scope_key,
            Permission::NetworkPolicyManage,
        )?;
        let record = self
            .db
            .create_network_policy_with_plan(
                &input.request.stable_id,
                &input.request.owner_scope_key,
                input.org_id,
                &input.request.name,
                &identity,
                &revision,
                &claims.sub,
                &req.idempotency_key,
                &pending_commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        let response = pb::NetworkPolicyResponse {
            network_policy: Some(self.network_policy_message(record).await?),
        };
        self.store_atomic_plan_replay_result(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Applies an append-only boundary revision plan exactly once.
    pub async fn revise_network_policy(
        &self,
        auth: Option<&str>,
        req: pb::ApplyNetworkPolicyRevisionRequest,
    ) -> Result<pb::NetworkPolicyRevisionResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "revise_network_policy",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, NetworkPolicyRevisionPlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "revise_network_policy",
                Some(&req.confirmation_hash),
            )
            .await?;
        let boundary = self
            .managed_network_policy(auth, &input.request.boundary_id)
            .await?;
        let spec = Self::network_policy_revision_spec(input.request.spec)?;
        let claims = self.require_claims(auth)?;
        let now = clock::now_unix_secs();
        let pending_commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            aos_hub_db::db::ATOMIC_PLAN_PENDING_RESULT_JSON,
            now,
            &boundary.owner_scope_key,
            Permission::NetworkPolicyManage,
        )?;
        let record = self
            .db
            .revise_network_policy_with_plan(
                &input.request.boundary_id,
                &spec,
                &claims.sub,
                input.expected_boundary_version,
                &pending_commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        let response = pb::NetworkPolicyRevisionResponse {
            revision: Some(Self::network_policy_revision_message(record)?),
            coordination_operation: None,
        };
        self.store_atomic_plan_replay_result(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Applies an activation plan exactly once.
    pub async fn activate_network_policy_revision(
        &self,
        auth: Option<&str>,
        req: pb::ApplyNetworkPolicyLifecycleRequest,
    ) -> Result<pb::NetworkPolicyRevisionResponse, RpcError> {
        self.apply_network_policy_lifecycle(auth, req, true).await
    }

    /// Applies one retirement transition exactly once.
    pub async fn retire_network_policy_revision(
        &self,
        auth: Option<&str>,
        req: pb::ApplyNetworkPolicyLifecycleRequest,
    ) -> Result<pb::NetworkPolicyRevisionResponse, RpcError> {
        self.apply_network_policy_lifecycle(auth, req, false).await
    }

    /// Applies a boundary grant plan exactly once.
    pub async fn apply_grant_network_policy_scope(
        &self,
        auth: Option<&str>,
        req: pb::ApplyConsumerScopeGrantRequest,
    ) -> Result<pb::ConsumerScopeGrantResponse, RpcError> {
        self.apply_network_policy_grant(auth, req, false).await
    }

    /// Applies a boundary grant-revocation plan exactly once.
    pub async fn apply_revoke_network_policy_scope(
        &self,
        auth: Option<&str>,
        req: pb::ApplyConsumerScopeGrantRequest,
    ) -> Result<pb::ConsumerScopeGrantResponse, RpcError> {
        self.apply_network_policy_grant(auth, req, true).await
    }

    /// Applies deletion of an unreferenced network policy exactly once.
    pub async fn delete_network_policy(
        &self,
        auth: Option<&str>,
        req: pb::ApplyDeleteTopologyResourceRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "delete_network_policy",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, NetworkPolicyDeletePlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "delete_network_policy",
                Some(&req.confirmation_hash),
            )
            .await?;
        let boundary = self
            .managed_network_policy(auth, &input.request.stable_id)
            .await?;
        if boundary.owner_scope_key != input.owner_scope_key {
            return Err(RpcError::FailedPrecondition(
                "network policy owner changed after planning".to_string(),
            ));
        }
        let claims = self.require_claims(auth)?;
        let response = pb::DeleteTopologyResourceResponse { deleted: true };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            clock::now_unix_secs(),
            &boundary.owner_scope_key,
            Permission::NetworkPolicyManage,
        )?;
        self.db
            .delete_network_policy_with_plan(&boundary.id, input.expected_resource_version, &commit)
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }
}
