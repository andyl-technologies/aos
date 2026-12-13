//! Configuration helpers in the administration capability.

use super::*;

impl RpcService {
    pub(in crate::service) fn delivery_boundary_revision_plan_seal(
        record: aos_hub_db::db::NetworkPolicyRevisionRecord,
    ) -> DeliveryBoundaryRevisionPlanSeal {
        DeliveryBoundaryRevisionPlanSeal {
            boundary_id: record.boundary_id,
            revision: record.revision,
            content_digest: record.content_digest,
            observation_state: record.observation_state,
            observed_at: record.observed_at,
            lifecycle_state: record.lifecycle_state,
            consumer_version: record.consumer_version,
            resource_version: record.resource_version,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::service) async fn create_control_plan<T: serde::Serialize>(
        &self,
        claims: &Claims,
        plan_kind: &str,
        scope: &str,
        input: &T,
        idempotency_key: &str,
        effects: Vec<String>,
        warnings: Vec<String>,
        confirmation_hash: Option<String>,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        self.current_principal(claims).await?;
        if idempotency_key.is_empty() {
            return Err(RpcError::invalid("idempotency_key is required"));
        }
        let candidate_plan_id = uuid::Uuid::new_v4().to_string();
        let expires_at = clock::now_unix_secs() + TOPOLOGY_PLAN_TTL_SECS;
        let plan = self
            .db
            .create_topology_plan(&aos_hub_db::db::NewTopologyPlan {
                plan_id: candidate_plan_id,
                plan_kind: plan_kind.to_string(),
                actor_kind: claims.owner_kind.clone(),
                actor_id: Some(claims.owner_id),
                actor_incarnation: claims.owner_incarnation.clone(),
                actor_label: claims.sub.clone(),
                scope: scope.to_string(),
                input_versions_json: serde_json::to_string(input).map_err(RpcError::internal)?,
                effects_json: serde_json::to_string(&effects).map_err(RpcError::internal)?,
                warnings_json: serde_json::to_string(&warnings).map_err(RpcError::internal)?,
                confirmation_hash: confirmation_hash.clone(),
                request_idempotency_key: Some(idempotency_key.to_string()),
                expires_at,
            })
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Self::control_plan_response(plan)
    }

    pub(in crate::service) async fn replayed_control_plan_input<T: serde::de::DeserializeOwned>(
        &self,
        claims: &Claims,
        plan_kind: &str,
        idempotency_key: &str,
    ) -> Result<Option<(aos_hub_db::db::TopologyPlanRecord, T)>, RpcError> {
        self.current_principal(claims).await?;
        if idempotency_key.is_empty() {
            return Err(RpcError::invalid("idempotency_key is required"));
        }
        let Some(plan) = self
            .db
            .topology_plan_for_request(
                &claims.owner_kind,
                Some(claims.owner_id),
                plan_kind,
                idempotency_key,
            )
            .await
            .map_err(RpcError::internal)?
        else {
            return Ok(None);
        };
        if !Self::plan_actor_matches(&plan, claims) {
            return Err(RpcError::FailedPrecondition(
                "plan belongs to another account incarnation or requires replanning".into(),
            ));
        }
        let input = serde_json::from_str(&plan.input_versions_json).map_err(RpcError::internal)?;
        Ok(Some((plan, input)))
    }

    /// Looks up a previously created plan for `(claims, plan_kind, idempotency_key)`
    /// before reading mutable domain state or checking permissions (`CTL-3`).
    ///
    /// Returns `Ok(None)` immediately when `idempotency_key` is empty or
    /// syntactically invalid (so it could never match a stored plan), letting
    /// downstream validation/authorization error paths remain unchanged.
    pub(in crate::service) async fn try_replayed_control_plan_input<
        T: serde::de::DeserializeOwned,
    >(
        &self,
        claims: &Claims,
        plan_kind: &str,
        idempotency_key: &str,
    ) -> Result<Option<(aos_hub_db::db::TopologyPlanRecord, T)>, RpcError> {
        if idempotency_key.trim().is_empty()
            || idempotency_key != idempotency_key.trim()
            || idempotency_key.len() > 128
            || idempotency_key.chars().any(char::is_control)
        {
            return Ok(None);
        }
        self.replayed_control_plan_input(claims, plan_kind, idempotency_key)
            .await
    }

    /// Builds an [`aos_hub_db::db::AtomicPlanCommit`] from the reviewed plan,
    /// authenticated caller claims, apply idempotency key, confirmation hash,
    /// and serialized response JSON (`CTL-2`, `CTL-5`).
    pub(in crate::service) fn atomic_plan_commit<'a>(
        plan: &'a aos_hub_db::db::TopologyPlanRecord,
        claims: &'a Claims,
        apply_idempotency_key: &'a str,
        confirmation_hash: Option<&'a str>,
        result_json: &'a str,
        applied_at: i64,
    ) -> Result<aos_hub_db::db::AtomicPlanCommit<'a>, RpcError> {
        if apply_idempotency_key.is_empty() {
            return Err(RpcError::invalid("idempotency_key is required"));
        }
        Ok(aos_hub_db::db::AtomicPlanCommit {
            plan_id: &plan.plan_id,
            plan_kind: &plan.plan_kind,
            apply_idempotency_key,
            result_json,
            applied_at,
            actor_kind: &claims.owner_kind,
            actor_id: Some(claims.owner_id),
            actor_incarnation: claims.owner_incarnation.as_deref(),
            confirmation_hash: plan.confirmation_hash.as_deref().or(confirmation_hash),
            required_permission: None,
        })
    }

    /// Builds an [`aos_hub_db::db::AtomicPlanCommit`] that additionally enforces
    /// a live SQL-side RBAC `(scope, permission)` predicate inside the
    /// committing SQL batch (`CTL-2`, `CTL-5`).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::service) fn atomic_plan_commit_with_permission<'a>(
        plan: &'a aos_hub_db::db::TopologyPlanRecord,
        claims: &'a Claims,
        apply_idempotency_key: &'a str,
        confirmation_hash: Option<&'a str>,
        result_json: &'a str,
        applied_at: i64,
        scope: &'a str,
        permission: Permission,
    ) -> Result<aos_hub_db::db::AtomicPlanCommit<'a>, RpcError> {
        Ok(Self::atomic_plan_commit(
            plan,
            claims,
            apply_idempotency_key,
            confirmation_hash,
            result_json,
            applied_at,
        )?
        .with_required_permission(scope, permission))
    }

    pub(in crate::service) fn control_plan_response(
        plan: aos_hub_db::db::TopologyPlanRecord,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let effects = serde_json::from_str(&plan.effects_json).map_err(RpcError::internal)?;
        let warnings = serde_json::from_str(&plan.warnings_json).map_err(RpcError::internal)?;
        let input_value: serde_json::Value =
            serde_json::from_str(&plan.input_versions_json).map_err(RpcError::internal)?;
        let mut input_versions = Vec::new();
        collect_plan_input_versions(&input_value, "", &mut input_versions);
        input_versions.sort();
        input_versions.dedup();
        let mut pin_impacts = BTreeMap::new();
        collect_plan_pin_impacts(&input_value, &mut pin_impacts);
        Ok(pb::TopologyPlanResponse {
            plan: Some(pb::TopologyPlan {
                plan_id: plan.plan_id,
                expires_at: plan.expires_at,
                input_versions,
                effects,
                warnings,
                confirmation_hash: plan.confirmation_hash.unwrap_or_default(),
                pin_impacts: pin_impacts.into_values().collect(),
            }),
        })
    }

    pub(in crate::service) async fn load_control_plan<T: serde::de::DeserializeOwned>(
        &self,
        auth: Option<&str>,
        plan_id: &str,
        plan_kind: &str,
        confirmation_hash: Option<&str>,
    ) -> Result<(aos_hub_db::db::TopologyPlanRecord, T), RpcError> {
        let claims = self.require_claims(auth)?;
        self.current_principal(&claims).await?;
        let plan = self
            .db
            .topology_plan(plan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("topology plan"))?;
        if plan.plan_kind != plan_kind
            || !Self::plan_actor_matches(&plan, &claims)
            || plan.applied_at.is_some()
            || plan.expired_at.is_some()
            || (plan.expires_at <= clock::now_unix_secs() && plan.apply_idempotency_key.is_none())
        {
            return Err(RpcError::FailedPrecondition(
                "plan is expired, consumed, or belongs to another actor/operation".to_string(),
            ));
        }
        if let Some(expected) = plan.confirmation_hash.as_deref()
            && confirmation_hash != Some(expected)
        {
            return Err(RpcError::FailedPrecondition(
                "confirmation hash does not match the reviewed plan".to_string(),
            ));
        }
        let input = serde_json::from_str(&plan.input_versions_json).map_err(RpcError::internal)?;
        Ok((plan, input))
    }

    #[cfg(test)]
    pub(in crate::service) async fn begin_control_plan_apply(
        &self,
        auth: Option<&str>,
        plan_id: &str,
        plan_kind: &str,
        idempotency_key: &str,
        confirmation_hash: Option<&str>,
    ) -> Result<(), RpcError> {
        if idempotency_key.is_empty() {
            return Err(RpcError::invalid("idempotency_key is required"));
        }
        let claims = self.require_claims(auth)?;
        self.current_principal(&claims).await?;
        let plan = self
            .db
            .topology_plan(plan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("topology plan"))?;
        if plan.plan_kind != plan_kind
            || !Self::plan_actor_matches(&plan, &claims)
            || plan.applied_at.is_some()
            || plan.expired_at.is_some()
        {
            return Err(RpcError::FailedPrecondition(
                "plan is expired, consumed, or belongs to another actor/operation".to_string(),
            ));
        }
        if plan.expires_at <= clock::now_unix_secs()
            && plan.apply_idempotency_key.as_deref() != Some(idempotency_key)
        {
            return Err(RpcError::FailedPrecondition(
                "plan expired before apply began".to_string(),
            ));
        }
        if let Some(expected) = plan.confirmation_hash.as_deref()
            && confirmation_hash != Some(expected)
        {
            return Err(RpcError::FailedPrecondition(
                "confirmation hash does not match the reviewed plan".to_string(),
            ));
        }
        self.db
            .begin_topology_plan_apply(plan_id, idempotency_key)
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))
    }

    #[cfg(test)]
    pub(in crate::service) async fn complete_control_plan<T: serde::Serialize>(
        &self,
        plan_id: &str,
        idempotency_key: &str,
        response: &T,
    ) -> Result<(), RpcError> {
        let result_json = serde_json::to_string(response).map_err(RpcError::internal)?;
        self.db
            .complete_topology_plan_apply(
                plan_id,
                idempotency_key,
                &result_json,
                clock::now_unix_secs(),
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))
    }

    /// Stores the projected response JSON on an atomically committed control
    /// plan that committed with [`aos_hub_db::db::ATOMIC_PLAN_PENDING_RESULT_JSON`].
    pub(in crate::service) async fn store_atomic_plan_replay_result<T: serde::Serialize>(
        &self,
        plan_id: &str,
        idempotency_key: &str,
        response: &T,
    ) -> Result<(), RpcError> {
        let result_json = serde_json::to_string(response).map_err(RpcError::internal)?;
        self.db
            .store_topology_plan_replay_result(plan_id, idempotency_key, &result_json)
            .await
            .map_err(RpcError::internal)
    }

    /// Replays a previously applied control plan or runs `execute` once.
    pub(in crate::service) async fn execute_or_replay<T, F, Fut>(
        &self,
        auth: Option<&str>,
        plan_id: &str,
        plan_kind: &str,
        confirmation_hash: Option<&str>,
        idempotency_key: &str,
        execute: F,
    ) -> Result<T, RpcError>
    where
        T: serde::de::DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, RpcError>>,
    {
        if let Some(response) = self
            .replayed_control_result(auth, plan_id, plan_kind, confirmation_hash, idempotency_key)
            .await?
        {
            return Ok(response);
        }
        execute().await
    }

    /// Replays a completed control plan, or loads it for an atomic DB batch commit.
    pub(in crate::service) async fn apply_atomic_control_plan<I, T, F, Fut>(
        &self,
        auth: Option<&str>,
        plan_id: &str,
        plan_kind: &str,
        confirmation_hash: Option<&str>,
        idempotency_key: &str,
        execute: F,
    ) -> Result<T, RpcError>
    where
        I: serde::de::DeserializeOwned,
        T: serde::de::DeserializeOwned,
        F: FnOnce(aos_hub_db::db::TopologyPlanRecord, I) -> Fut,
        Fut: std::future::Future<Output = Result<T, RpcError>>,
    {
        if let Some(response) = self
            .replayed_control_result(auth, plan_id, plan_kind, confirmation_hash, idempotency_key)
            .await?
        {
            return Ok(response);
        }
        let (plan, input) = self
            .load_control_plan(auth, plan_id, plan_kind, confirmation_hash)
            .await?;
        execute(plan, input).await
    }

    /// Persists a control plan whose confirmation hash is the SHA-256 of `input`.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::service) async fn create_confirmed_control_plan<T: serde::Serialize>(
        &self,
        claims: &Claims,
        plan_kind: &str,
        scope: &str,
        input: &T,
        idempotency_key: &str,
        effects: Vec<String>,
        warnings: Vec<String>,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let confirmation_hash = hex::encode(Sha256::digest(
            serde_json::to_vec(input).map_err(RpcError::internal)?,
        ));
        self.create_control_plan(
            claims,
            plan_kind,
            scope,
            input,
            idempotency_key,
            effects,
            warnings,
            Some(confirmation_hash),
        )
        .await
    }

    /// Verifies an explicit positive CAS version matches `current_version`.
    pub(in crate::service) fn require_current_resource_version(
        expected_version: &str,
        current_version: i64,
        stale_message: &str,
    ) -> Result<i64, RpcError> {
        let expected = parse_resource_version(expected_version, 0)?;
        if expected <= 0 || expected != current_version {
            return Err(RpcError::FailedPrecondition(stale_message.to_string()));
        }
        Ok(expected)
    }
}
