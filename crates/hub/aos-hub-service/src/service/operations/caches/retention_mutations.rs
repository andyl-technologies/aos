//! Retention mutations in the caches capability.

use super::*;

impl RpcService {
    /// Applies a reviewed retention-subscription replacement.
    ///
    /// # Errors
    ///
    /// Returns an authorization, stale-plan, stale-version, validation, or database error.
    pub async fn set_retention_subscription(
        &self,
        auth: Option<&str>,
        req: pb::ApplyCachePlanRequest,
    ) -> Result<pb::RetentionSubscriptionResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "set_retention_subscription",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, pb::PlanRetentionSubscriptionRequest) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "set_retention_subscription",
                Some(&req.confirmation_hash),
            )
            .await?;
        let (cache, registry) = self
            .authorized_cache_registry_retention_pair(
                auth,
                &input.cache_id,
                &input.registry_id,
                true,
            )
            .await?;
        let claims = self.require_claims(auth)?;
        let mut desired = input
            .desired
            .ok_or_else(|| RpcError::invalid("plan desired state is missing"))?;
        Self::canonicalize_retention_spec(&mut desired)?;
        let selector = desired
            .selector
            .as_ref()
            .ok_or_else(|| RpcError::invalid("selector is required"))?;
        // The database binds the digest to the canonical JSON object form.
        // Protobuf structs serialize in declaration order, which is not
        // necessarily the map-key order produced when that document is read
        // back as JSON. Normalize through `Value` before hashing and storing.
        let selector_value = serde_json::to_value(selector).map_err(RpcError::internal)?;
        let selector_json = serde_json::to_string(&selector_value).map_err(RpcError::internal)?;
        let state = self
            .db
            .cache_gc_topology_state(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache GC state"))?;
        let expected_version = input.expected_resource_version.parse::<i64>().ok();
        let existing_sub = self
            .db
            .cache_retention_subscription_topology(cache.id, registry.id)
            .await
            .map_err(RpcError::internal)?;
        let (subscription_id, new_subscription_id, next_version, current_refresh_id) =
            match (expected_version, existing_sub) {
                (Some(expected), Some(current)) => (
                    current.id,
                    None,
                    expected + 1,
                    current.current_refresh_id.unwrap_or_default(),
                ),
                (None, None) => {
                    let id = aos_hub_db::db::portable_relational_id(uuid::Uuid::new_v4());
                    (id, Some(id), 1, String::new())
                }
                _ => {
                    return Err(RpcError::FailedPrecondition(
                        "retention subscription resource version is stale".to_string(),
                    ));
                }
            };
        let now = clock::now_unix_secs();
        let response = pb::RetentionSubscriptionResponse {
            subscription: Some(pb::RetentionSubscription {
                subscription_id: subscription_id.to_string(),
                cache_id: cache.slug.clone(),
                registry_id: registry.slug.clone(),
                desired: Some(pb::RetentionSubscriptionSpec {
                    selector: Some(selector.clone()),
                    removal_grace_seconds: desired.removal_grace_seconds,
                }),
                policy_version: next_version,
                current_refresh_id,
                refresh_state: "stale".to_string(),
                resource_version: next_version.to_string(),
            }),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &cache.scope_key,
            Permission::CacheRetentionManage,
        )?;
        self.db
            .set_cache_retention_subscription_topology_with_plan(
                &aos_hub_db::db::SetCacheRetentionSubscriptionTopology {
                    cache_id: cache.id,
                    registry_id: registry.id,
                    selector_digest: hex::encode(Sha256::digest(selector_json.as_bytes())),
                    selector_json,
                    removal_grace_secs: desired.removal_grace_seconds,
                    exposure_acknowledged_at: None,
                    enabled: true,
                    expected_resource_version: expected_version,
                    expected_cache_epoch: state.epoch,
                    mutation_id: plan.plan_id.clone(),
                    now,
                },
                new_subscription_id,
                &commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }

    /// Applies retirement of one retention subscription.
    ///
    /// # Errors
    ///
    /// Returns an authorization, stale-plan, stale-version, or database error.
    pub async fn delete_retention_subscription(
        &self,
        auth: Option<&str>,
        req: pb::ApplyCachePlanRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "delete_retention_subscription",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, pb::PlanDeleteRetentionSubscriptionRequest) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "delete_retention_subscription",
                Some(&req.confirmation_hash),
            )
            .await?;
        let (cache, registry) = self
            .authorized_cache_registry_retention_pair(
                auth,
                &input.cache_id,
                &input.registry_id,
                true,
            )
            .await?;
        let claims = self.require_claims(auth)?;
        let current = self
            .db
            .cache_retention_subscription_topology(cache.id, registry.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("retention subscription"))?;
        let state = self
            .db
            .cache_gc_topology_state(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache GC state"))?;
        let now = clock::now_unix_secs();
        let response = pb::DeleteTopologyResourceResponse { deleted: true };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &cache.scope_key,
            Permission::CacheRetentionManage,
        )?;
        self.db
            .retire_cache_retention_subscription_topology_with_plan(
                current.id,
                cache.id,
                parse_resource_version(&input.expected_resource_version, current.resource_version)?,
                state.epoch,
                &plan.plan_id,
                now,
                &commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }

    /// Applies a reviewed manual-retention-root creation.
    pub async fn create_manual_retention_root(
        &self,
        auth: Option<&str>,
        req: pb::ApplyCachePlanRequest,
    ) -> Result<pb::RetentionRootResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "create_manual_retention_root",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, planned): (_, pb::PlanManualRetentionRootRequest) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "create_manual_retention_root",
                Some(&req.confirmation_hash),
            )
            .await?;
        let cache = self.binary_cache_or_not_found(&planned.cache_id).await?;
        let claims = self
            .require_retention_root_creation_authority(auth, &cache, planned.lease_until.is_some())
            .await?;
        let state = self
            .db
            .cache_gc_topology_state(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache GC state"))?;
        let root_id = uuid::Uuid::new_v4().to_string();
        let lease_id = planned
            .lease_until
            .map(|_| uuid::Uuid::new_v4().to_string());
        let now = clock::now_unix_secs();
        let include_actor = self
            .require_cache_permission(auth, &cache, Permission::AuditRead)
            .await
            .is_ok();
        let current_lease = lease_id
            .as_ref()
            .zip(planned.lease_until)
            .map(|(id, expires_at)| pb::RetentionLease {
                lease_id: id.clone(),
                root_id: root_id.clone(),
                expires_at,
                state: "active".to_string(),
                renewed_from_lease_id: String::new(),
                actor: if include_actor {
                    claims.sub.clone()
                } else {
                    String::new()
                },
                created_at: now,
                revoked_at: None,
            });
        let response = pb::RetentionRootResponse {
            root: Some(pb::ManualRetentionRoot {
                root_id: root_id.clone(),
                cache_id: cache.slug.clone(),
                store_hash: planned.store_hash.clone(),
                reason: planned.reason.clone(),
                created_by: if include_actor {
                    claims.sub.clone()
                } else {
                    String::new()
                },
                created_at: now,
                deleted_at: None,
                current_lease,
                resource_version: "1".to_string(),
            }),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
        )?;
        self.db
            .create_manual_retention_root_topology_with_plan(
                &aos_hub_db::db::CreateManualRetentionRoot {
                    root_id,
                    reason_id: uuid::Uuid::new_v4().to_string(),
                    cache_id: cache.id,
                    store_hash: planned.store_hash,
                    reason: planned.reason,
                    actor: claims.sub.clone(),
                    actor_kind: claims.owner_kind.clone(),
                    actor_id: claims.owner_id,
                    lease_id,
                    lease_expires_at: planned.lease_until,
                    expected_epoch: state.epoch,
                    mutation_id: uuid::Uuid::new_v4().to_string(),
                    now,
                },
                &commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }

    /// Applies a reviewed retention-lease renewal.
    pub async fn renew_retention_lease(
        &self,
        auth: Option<&str>,
        req: pb::ApplyCachePlanRequest,
    ) -> Result<pb::RetentionLeaseResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "renew_retention_lease",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, planned): (_, pb::PlanRetentionLeaseRequest) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "renew_retention_lease",
                Some(&req.confirmation_hash),
            )
            .await?;
        let cache = self.binary_cache_or_not_found(&planned.cache_id).await?;
        let root = self
            .db
            .manual_retention_root(cache.id, &planned.root_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("manual retention root"))?;
        let claims = self
            .require_retention_lease_authority(auth, &cache, &root)
            .await?;
        let state = self
            .db
            .cache_gc_topology_state(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache GC state"))?;
        let lease_id = if planned.lease_id.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            planned.lease_id
        };
        let expires_at = planned
            .expires_at
            .ok_or_else(|| RpcError::invalid("expires_at is required"))?;
        let now = clock::now_unix_secs();
        let include_actor = self
            .require_cache_permission(auth, &cache, Permission::AuditRead)
            .await
            .is_ok();
        let response = pb::RetentionLeaseResponse {
            lease: Some(pb::RetentionLease {
                lease_id: lease_id.clone(),
                root_id: planned.root_id.clone(),
                expires_at,
                state: "active".to_string(),
                renewed_from_lease_id: root.current_lease_id.unwrap_or_default(),
                actor: if include_actor {
                    claims.sub.clone()
                } else {
                    String::new()
                },
                created_at: now,
                revoked_at: None,
            }),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
        )?;
        self.db
            .renew_retention_lease_topology_with_plan(
                &aos_hub_db::db::RenewRetentionLease {
                    root_id: planned.root_id,
                    lease_id,
                    reason_id: uuid::Uuid::new_v4().to_string(),
                    cache_id: cache.id,
                    expected_root_version: parse_resource_version(
                        &planned.expected_resource_version,
                        0,
                    )?,
                    expires_at,
                    actor: claims.sub.clone(),
                    expected_epoch: state.epoch,
                    mutation_id: uuid::Uuid::new_v4().to_string(),
                    now,
                },
                &commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }

    /// Applies reviewed retention-lease revocation.
    pub async fn revoke_retention_lease(
        &self,
        auth: Option<&str>,
        req: pb::ApplyCachePlanRequest,
    ) -> Result<pb::RetentionLeaseResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "revoke_retention_lease",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, planned): (_, pb::PlanRevokeRetentionLeaseRequest) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "revoke_retention_lease",
                Some(&req.confirmation_hash),
            )
            .await?;
        let cache = self.binary_cache_or_not_found(&planned.cache_id).await?;
        let lease = self
            .db
            .retention_lease(&planned.lease_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("retention lease"))?;
        let root = self
            .db
            .manual_retention_root(cache.id, &lease.manual_retention_root_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("manual retention root"))?;
        let claims = self
            .require_retention_lease_authority(auth, &cache, &root)
            .await?;
        let state = self
            .db
            .cache_gc_topology_state(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache GC state"))?;
        let now = clock::now_unix_secs();
        let include_actor = self
            .require_cache_permission(auth, &cache, Permission::AuditRead)
            .await
            .is_ok();
        let mut expected_lease = lease.clone();
        expected_lease.state = "revoked".to_string();
        expected_lease.revoked_by = Some(claims.sub.clone());
        expected_lease.revoked_at = Some(now);
        let response = pb::RetentionLeaseResponse {
            lease: Some(Self::retention_lease_message(expected_lease, include_actor)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
        )?;
        self.db
            .revoke_retention_lease_topology_with_plan(
                cache.id,
                &lease.id,
                parse_resource_version(&planned.expected_resource_version, 0)?,
                state.epoch,
                &uuid::Uuid::new_v4().to_string(),
                &claims.sub,
                now,
                &commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }

    /// Applies reviewed manual-root deletion.
    pub async fn delete_manual_retention_root(
        &self,
        auth: Option<&str>,
        req: pb::ApplyCachePlanRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "delete_manual_retention_root",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, planned): (_, pb::PlanDeleteManualRetentionRootRequest) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "delete_manual_retention_root",
                Some(&req.confirmation_hash),
            )
            .await?;
        let cache = self.binary_cache_or_not_found(&planned.cache_id).await?;
        self.require_cache_permission(auth, &cache, Permission::CacheRetentionManage)
            .await?;
        let state = self
            .db
            .cache_gc_topology_state(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache GC state"))?;
        let claims = self.require_claims(auth)?;
        let now = clock::now_unix_secs();
        let response = pb::DeleteTopologyResourceResponse { deleted: true };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &cache.scope_key,
            Permission::CacheRetentionManage,
        )?;
        self.db
            .delete_manual_retention_root_topology_with_plan(
                cache.id,
                &planned.root_id,
                parse_resource_version(&planned.expected_resource_version, 0)?,
                state.epoch,
                &uuid::Uuid::new_v4().to_string(),
                &claims.sub,
                now,
                &commit,
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }
}
