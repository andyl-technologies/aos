//! Gateways mutations in the topology capability.

use super::*;

impl RpcService {
    /// Applies a gateway creation plan exactly once.
    pub async fn create_gateway(
        &self,
        auth: Option<&str>,
        req: pb::ApplyGatewayMutationRequest,
    ) -> Result<pb::GatewayResponse, RpcError> {
        self.apply_gateway_mutation(auth, req, false).await
    }

    /// Applies a gateway generation-update plan exactly once.
    pub async fn update_gateway(
        &self,
        auth: Option<&str>,
        req: pb::ApplyGatewayMutationRequest,
    ) -> Result<pb::GatewayResponse, RpcError> {
        self.apply_gateway_mutation(auth, req, true).await
    }

    /// Applies a gateway consumer-grant plan exactly once.
    pub async fn grant_gateway_scope(
        &self,
        auth: Option<&str>,
        req: pb::ApplyConsumerScopeGrantRequest,
    ) -> Result<pb::ConsumerScopeGrantResponse, RpcError> {
        self.apply_gateway_scope_grant(auth, req, false).await
    }

    /// Applies a gateway consumer-grant revocation exactly once.
    pub async fn revoke_gateway_scope(
        &self,
        auth: Option<&str>,
        req: pb::ApplyConsumerScopeGrantRequest,
    ) -> Result<pb::ConsumerScopeGrantResponse, RpcError> {
        self.apply_gateway_scope_grant(auth, req, true).await
    }

    /// Reconciles one exact desired gateway generation under CAS.
    pub async fn report_gateway(
        &self,
        auth: Option<&str>,
        req: pb::ReportGatewayRequest,
    ) -> Result<pb::GatewayResponse, RpcError> {
        let claims = self.require_controller_fence(
            auth,
            &req.controller_lease_id,
            req.controller_generation,
            &req.expected_observation_version,
        )?;
        let current = self
            .authorized_gateway(auth, &req.stable_id, Permission::GatewayManage)
            .await?;
        let fence = self
            .claim_controller_fence_for(
                &claims,
                "gateway",
                &current.id,
                &req.controller_lease_id,
                req.controller_generation,
            )
            .await?;
        let expected = Self::require_current_resource_version(
            &req.expected_observation_version,
            current.resource_version,
            "gateway resource version is required and must be current",
        )?;
        let record = self
            .db
            .observe_gateway_fenced(
                &current.id,
                req.observed_generation,
                &req.state,
                (!req.error.is_empty()).then_some(req.error.as_str()),
                expected,
                &fence,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(pb::GatewayResponse {
            gateway: Some(self.gateway_message(record).await?),
        })
    }

    /// Applies a gateway enable plan exactly once.
    pub async fn enable_gateway(
        &self,
        auth: Option<&str>,
        req: pb::ApplyDeleteTopologyResourceRequest,
    ) -> Result<pb::GatewayResponse, RpcError> {
        let req = &req;
        self.execute_or_replay(
            auth,
            &req.plan_id,
            "enable_gateway",
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            || async {
                self.apply_gateway_lifecycle(auth, req.clone(), "enable")
                    .await?
                    .map_err(|_| {
                        RpcError::internal(anyhow::anyhow!("enable returned delete response"))
                    })
            },
        )
        .await
    }

    /// Applies a gateway disable plan exactly once.
    pub async fn disable_gateway(
        &self,
        auth: Option<&str>,
        req: pb::ApplyDeleteTopologyResourceRequest,
    ) -> Result<pb::GatewayResponse, RpcError> {
        let req = &req;
        self.execute_or_replay(
            auth,
            &req.plan_id,
            "disable_gateway",
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            || async {
                self.apply_gateway_lifecycle(auth, req.clone(), "disable")
                    .await?
                    .map_err(|_| {
                        RpcError::internal(anyhow::anyhow!("disable returned delete response"))
                    })
            },
        )
        .await
    }

    /// Applies gateway deletion exactly once.
    pub async fn delete_gateway(
        &self,
        auth: Option<&str>,
        req: pb::ApplyDeleteTopologyResourceRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        let req = &req;
        self.execute_or_replay(
            auth,
            &req.plan_id,
            "delete_gateway",
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            || async {
                self.apply_gateway_lifecycle(auth, req.clone(), "delete")
                    .await?
                    .err()
                    .ok_or_else(|| {
                        RpcError::internal(anyhow::anyhow!("delete returned gateway response"))
                    })
            },
        )
        .await
    }
}
