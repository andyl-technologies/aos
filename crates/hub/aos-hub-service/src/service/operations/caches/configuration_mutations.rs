//! Configuration mutations in the caches capability.

use super::*;

impl RpcService {
    /// Atomically narrows a binary cache's visibility and disables every broad
    /// enabled route in one transaction (`Hub.Delivery.Access.lockDown`,
    /// `KER-4`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Unauthenticated`], [`RpcError::PermissionDenied`],
    /// [`RpcError::NotFound`], [`RpcError::InvalidArgument`] for an invalid
    /// visibility, [`RpcError::FailedPrecondition`] for a stale resource
    /// version, or [`RpcError::Internal`] on database failure.
    pub async fn lock_down_cache_visibility(
        &self,
        auth: Option<&str>,
        cache_ref: &str,
        visibility: &str,
        expected_resource_version: i64,
    ) -> Result<aos_hub_db::db::BinaryCache, RpcError> {
        if !matches!(visibility, "public" | "internal" | "private") {
            return Err(RpcError::invalid(
                "visibility must be public, internal, or private",
            ));
        }
        let cache = self.binary_cache_or_not_found(cache_ref).await?;
        self.require_cache_admin(auth, &cache).await?;
        let applied = self
            .db
            .lock_down_cache_visibility(cache.id, expected_resource_version, visibility)
            .await
            .map_err(RpcError::internal)?;
        if !applied {
            return Err(RpcError::FailedPrecondition(
                "binary cache resource version is stale".to_string(),
            ));
        }
        self.db
            .binary_cache_by_id(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("binary cache"))
    }

    /// Invalidates the cached instance settings (call after a settings save).
    pub async fn invalidate_instance_settings_cache(&self) {
        if let Some(kv) = &self.kv {
            crate::cache::invalidate(kv.as_ref(), "cfg:instance").await;
        }
    }

    /// Invalidates a registry's cached roster (call after a key rotation/change).
    pub async fn invalidate_roster_cache(&self, registry_id: i64) {
        if let Some(kv) = &self.kv {
            crate::cache::invalidate(kv.as_ref(), &format!("roster:{registry_id}")).await;
        }
    }

    /// `BinaryCacheService.RegisterCacheNarinfos` — observes completed direct
    /// NAR uploads and publishes their narinfos in one bounded control request.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid cache selector, an oversized batch,
    /// insufficient cache-write authority, failed upload evidence, malformed
    /// narinfo, quota exhaustion, or persistence failure.
    pub async fn register_cache_narinfos(
        &self,
        auth: Option<&str>,
        req: pb::RegisterCacheNarinfosRequest,
    ) -> Result<pb::CacheNarinfoRegistrationResponse, RpcError> {
        if req.narinfos.len() > MAX_CACHE_NARINFO_REGISTRATION_BATCH {
            return Err(RpcError::ResourceExhausted(format!(
                "at most {MAX_CACHE_NARINFO_REGISTRATION_BATCH} narinfos may be registered at once"
            )));
        }
        let cache = self
            .cache_upload_target(&req.cache_id, &req.delivery_url)
            .await?;
        self.require_cache_admin(auth, &cache).await?;
        self.register_cache_narinfos_authorized(&cache, &req.narinfos)
            .await
    }

    /// Reports and indexes a fenced batch of cache narinfos.
    ///
    /// Used after the NAR bytes were uploaded directly to the origin via
    /// presigned URLs: the client sends the (small) narinfos and the hub writes
    /// each to the surface and updates the index in one round-trip, so a bulk
    /// push is bounded by direct-to-origin NAR throughput rather than per-object
    /// Worker round-trips. Each narinfo goes through the same admitted write
    /// path as `Self::write_cache_object`: auth, server-side signing for a
    /// key-bearing cache, surface write, quota, and index write-through.
    ///
    /// # Errors
    ///
    /// [`RpcError::NotFound`] for an unknown cache, auth errors,
    /// [`RpcError::invalid`] for a malformed narinfo path or oversize body, and
    /// [`RpcError::Internal`] on a surface/database failure.
    pub async fn report_cache_narinfos(
        &self,
        auth: Option<&str>,
        req: pb::ReportCacheNarinfosRequest,
    ) -> Result<pb::CacheNarinfoRegistrationResponse, RpcError> {
        let claims = self.require_controller_fence(
            auth,
            &req.controller_lease_id,
            req.controller_generation,
            &req.expected_observation_version,
        )?;
        let cache = self.binary_cache_or_not_found(&req.cache_id).await?;
        self.require_cache_admin(auth, &cache).await?;
        self.claim_controller_fence(
            &claims,
            "cache_narinfos",
            &req.cache_id,
            &req.controller_lease_id,
            req.controller_generation,
        )
        .await?;
        self.register_cache_narinfos_authorized(&cache, &req.narinfos)
            .await
    }

    /// `BinaryCacheService.CacheClosure` — the transitive closure of a store path.
    ///
    /// Breadth-first over `cache_objects.refs` from `store_hash` (root first); a
    /// reference absent from the cache appears with `present = false`. Bounded at
    /// `MAX_CLOSURE_NODES` to keep the response finite.
    ///
    /// # Errors
    ///
    /// [`RpcError::NotFound`] for an unknown cache, auth errors, and
    /// [`RpcError::Internal`] on database failure.
    pub async fn cache_closure(
        &self,
        auth: Option<&str>,
        req: pb::CacheClosureRequest,
    ) -> Result<pb::CacheClosureResponse, RpcError> {
        let cache = self.binary_cache_or_not_found(&req.cache_id).await?;
        self.require_cache_read(auth, &cache).await?;
        self.cache_closure_for_cache(cache.id, &req.store_hash)
            .await
    }

    /// Walks a cache's transitive store-path closure for an already-authorized
    /// caller (used by both the RPC endpoint and session-authenticated browse).
    pub(crate) async fn cache_closure_for_cache(
        &self,
        cache_id: i64,
        store_hash: &str,
    ) -> Result<pb::CacheClosureResponse, RpcError> {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        queue.push_back(store_hash.to_owned());
        let mut nodes = Vec::new();
        let mut total_size = 0u64;
        while let Some(hash) = queue.pop_front() {
            if nodes.len() >= MAX_CLOSURE_NODES {
                break;
            }
            if !seen.insert(hash.clone()) {
                continue;
            }
            match self
                .db
                .normalized_cache_object(cache_id, &hash)
                .await
                .map_err(RpcError::internal)?
            {
                Some(object) => {
                    total_size = total_size
                        .saturating_add(u64::try_from(object.file_size).unwrap_or_default());
                    for r in &object.references {
                        if !seen.contains(r) {
                            queue.push_back(r.clone());
                        }
                    }
                    nodes.push(pb::CacheClosureNode {
                        store_hash: object.store_hash,
                        store_name: object.store_name,
                        file_size: u64::try_from(object.file_size).unwrap_or_default(),
                        refs: object.references,
                        present: true,
                    });
                }
                None => nodes.push(pb::CacheClosureNode {
                    store_hash: hash,
                    store_name: String::new(),
                    file_size: 0,
                    refs: Vec::new(),
                    present: false,
                }),
            }
        }
        Ok(pb::CacheClosureResponse { nodes, total_size })
    }

    /// Mint a presigned `GET` URL for a cache object on a private external
    /// origin, or `Ok(None)` when the cache is not presign-configured.
    ///
    /// A cache is presign-configured when its binding has private
    /// access, a typed S3/R2 origin, and a validated current `presign`
    /// credential generation. The resolved plaintext is
    /// `access_key:secret_key:region` (the secret may itself contain `:`; only
    /// the first and last separators are split on). The signed object key is
    /// `{prefix}/{path}` under the binding's origin host. Returns `Ok(None)` when
    /// not presign-mode or when no sealer is wired (the read then falls through
    /// to local byte serving).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure, credential resolution failure, a
    /// malformed credential capability, or when the SigV4 signer rejects the inputs.
    pub async fn presign_cache_read(
        &self,
        placement: &aos_hub_db::db::SurfacePlacementRecord,
        path: &str,
        now: i64,
    ) -> anyhow::Result<Option<String>> {
        if placement.cache_id.is_none() || !placement.effective_read_enabled {
            anyhow::bail!("cache read presign requires an effective cache placement");
        }
        self.presign_surface_read_for_method(
            placement,
            path,
            aos_hub_model::delivery_http::DeliveryMethod::Get,
            now,
        )
        .await
    }

    /// Mints a method-scoped HTTPS presigned URL (`GET` or `HEAD`) for one
    /// readable surface placement.
    ///
    /// # Errors
    ///
    /// Returns an error when the placement is not read-enabled, the origin
    /// binding is not HTTPS, credential resolution fails, or SigV4 signing fails.
    pub async fn presign_surface_read_for_method(
        &self,
        placement: &aos_hub_db::db::SurfacePlacementRecord,
        path: &str,
        method: aos_hub_model::delivery_http::DeliveryMethod,
        now: i64,
    ) -> anyhow::Result<Option<String>> {
        if !placement.effective_read_enabled {
            anyhow::bail!("read presign requires a read-enabled placement");
        }
        self.presign_placement_for_read_method(placement, path, method, now)
            .await
    }

    /// Serve a managed cache's machine surface as a **streaming** response — the
    /// single shared cache-read path both shells route through.
    ///
    /// This replaces the former native-only `cache_serve_file` so the native hub
    /// and the Worker stream NAR/narinfo through the *same* code: visibility gate
    /// → generated `nix-cache-info` → placement selection/failover → a
    /// streaming body from
    /// [`SurfaceFetch::fetch_stream`]
    /// honoring `Range:` (`206` + `Content-Range`). Each shell's fetcher supplies
    /// the stream (native: a `tokio` file `ReaderStream`; Worker: an R2 ranged
    /// GET), so a large NAR never buffers into memory on either.
    ///
    /// Returns `Ok(None)` for an absent object (the caller renders `404`).
    ///
    /// # Errors
    ///
    /// Auth/visibility errors for a non-public cache read without authority, and
    /// [`RpcError::Internal`] on store/database failure.
    pub async fn cache_serve(
        &self,
        auth: ReadAuthorization<'_>,
        cache: &aos_hub_db::db::BinaryCache,
        path: &str,
        range_header: Option<&str>,
    ) -> Result<Option<axum::response::Response>, RpcError> {
        self.cache_serve_with_cache_policy(auth, cache, path, range_header, true, None)
            .await
    }

    /// Serves one binary-cache object with an explicit route-level shared
    /// cacheability decision and optional route placement selection.
    ///
    /// A response is shared-cacheable only when the route posture is anonymous
    /// with no ingress assertion (`route_allows_shared_cache == true`), the
    /// surface is public, and the request carried no Hub credential.
    ///
    /// # Errors
    ///
    /// Same as [`Self::cache_serve`].
    pub(crate) async fn cache_serve_with_cache_policy(
        &self,
        auth: ReadAuthorization<'_>,
        cache: &aos_hub_db::db::BinaryCache,
        path: &str,
        range_header: Option<&str>,
        route_allows_shared_cache: bool,
        placement_selection: Option<&aos_hub_db::db::RoutePlacementSelection>,
    ) -> Result<Option<axum::response::Response>, RpcError> {
        use axum::http::header;
        // As for registries, discard the route's potentially stale snapshot.
        // Soft/hard deletion must win before generated responses or topology
        // planning can serve bytes.
        let cache = self
            .db
            .binary_cache_by_id(cache.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("cache"))?;
        self.require_cache_stream_read(auth, &cache).await?;
        let cacheable = route_allows_shared_cache
            && cache.visibility == "public"
            && matches!(auth, ReadAuthorization::AuthorizationHeader(None));

        // `nix-cache-info` is hub-generated — small, never streamed or presigned.
        if path == "nix-cache-info" {
            let body = render_nix_cache_info(cache.want_mass_query, cache.priority);
            let resp = axum::response::IntoResponse::into_response((
                [
                    (header::CONTENT_TYPE, keymap::content_type(path)),
                    (header::CACHE_CONTROL, keymap::cache_control(path)),
                ],
                body,
            ));
            return Ok(Some(if cacheable {
                resp
            } else {
                Self::private_delivery_response(resp)
            }));
        }

        if self.hybrid_delivery {
            let surface = SurfaceTarget::BinaryCache(cache.id);
            let requirement = placement_read::requirement_for_path(surface, path);
            return self
                .hybrid_surface_delivery(surface, path, requirement, cacheable, placement_selection)
                .await;
        }

        let requested = parse_byte_range(range_header);
        match placement_read::stream_from_placements_for_route(
            self.db.as_ref(),
            self.surface.as_ref(),
            SurfaceTarget::BinaryCache(cache.id),
            path,
            requested,
            placement_selection,
        )
        .await
        .map_err(RpcError::surface_read)?
        {
            PlacementReadOutcome::Found(read) => {
                let response = Self::streamed_surface_response(path, read.value, cacheable)?;
                Ok(Some(if cacheable {
                    response
                } else {
                    Self::private_delivery_response(response)
                }))
            }
            PlacementReadOutcome::NotFound => Ok(None),
        }
    }

    /// Applies a reviewed binary-cache creation plan.
    ///
    /// # Errors
    ///
    /// Returns an authentication, authorization, stale-plan, conflict, or database error.
    pub async fn create_binary_cache(
        &self,
        auth: Option<&str>,
        req: pb::ApplyBinaryCacheMutationRequest,
    ) -> Result<pb::BinaryCacheResponse, RpcError> {
        const KIND: &str = "create_binary_cache";

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: BinaryCacheMutationPlanInput| async move {
                let claims = self.require_claims(auth)?;
                let org = self
                    .db
                    .org_by_id(input.org_id)
                    .await
                    .map_err(RpcError::internal)?
                    .ok_or_else(|| RpcError::not_found("binary-cache owner scope"))?;
                self.require_permission(
                    &claims,
                    Permission::RegistryConfigure,
                    &Scope::parse(&org.stable_id),
                )
                .await?;
                let desired = input
                    .request
                    .desired
                    .ok_or_else(|| RpcError::invalid("plan desired state is missing"))?;
                let incarnation = uuid::Uuid::new_v4();
                let cache_id = aos_hub_db::db::portable_relational_id(incarnation);
                let stable_id = format!("cache:{}", incarnation.simple());
                let now = clock::now_unix_secs();
                let cache = aos_hub_db::db::BinaryCache {
                    id: cache_id,
                    stable_id: stable_id.clone(),
                    scope_key: stable_id,
                    owner_scope_key: org.stable_id.clone(),
                    org_id: Some(org.id),
                    slug: desired.slug,
                    name: desired.name,
                    visibility: desired.visibility,
                    priority: i64::from(desired.nix_priority),
                    compression: desired.compression,
                    want_mass_query: desired.want_mass_query,
                    created_at: now,
                    deleted_at: None,
                    purge_after: None,
                    resource_version: 1,
                    updated_at: 0,
                };
                let response = pb::BinaryCacheResponse {
                    cache: Some(self.binary_cache_message(&cache, true).await?),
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
                if let Err(error) = self
                    .db
                    .apply_create_binary_cache_plan(&cache, &commit)
                    .await
                {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    if self
                        .db
                        .binary_cache_by_slug(&cache.slug)
                        .await
                        .map_err(RpcError::internal)?
                        .is_some()
                        || self
                            .db
                            .registry_by_slug(&cache.slug)
                            .await
                            .map_err(RpcError::internal)?
                            .is_some()
                    {
                        return Err(RpcError::AlreadyExists(format!("{error:#}")));
                    }
                    return Err(RpcError::FailedPrecondition(format!("{error:#}")));
                }
                Ok(response)
            },
        )
        .await
    }

    /// Applies a reviewed binary-cache identity update with CAS.
    ///
    /// # Errors
    ///
    /// Returns an authentication, authorization, stale-plan, stale-version, or database error.
    pub async fn update_binary_cache(
        &self,
        auth: Option<&str>,
        req: pb::ApplyBinaryCacheMutationRequest,
    ) -> Result<pb::BinaryCacheResponse, RpcError> {
        const KIND: &str = "update_binary_cache";

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: BinaryCacheMutationPlanInput| async move {
                let mut cache = self
                    .binary_cache_or_not_found(&input.request.stable_id)
                    .await?;
                let claims = self.require_claims(auth)?;
                self.require_cache_admin(auth, &cache).await?;
                let desired = input
                    .request
                    .desired
                    .ok_or_else(|| RpcError::invalid("plan desired state is missing"))?;
                let expected = parse_resource_version(
                    &input.request.expected_resource_version,
                    cache.resource_version,
                )?;
                if cache.resource_version != expected {
                    return Err(RpcError::FailedPrecondition(
                        "binary cache changed after planning".to_string(),
                    ));
                }
                let now = clock::now_unix_secs();
                cache.name = desired.name.clone();
                cache.visibility = desired.visibility.clone();
                cache.priority = i64::from(desired.nix_priority);
                cache.compression = desired.compression.clone();
                cache.want_mass_query = desired.want_mass_query;
                cache.resource_version += 1;
                cache.updated_at = now;
                let response = pb::BinaryCacheResponse {
                    cache: Some(self.binary_cache_message(&cache, true).await?),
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
                if let Err(error) = self
                    .db
                    .apply_update_binary_cache_plan(
                        cache.id,
                        expected,
                        &desired.name,
                        &desired.visibility,
                        i64::from(desired.nix_priority),
                        &desired.compression,
                        desired.want_mass_query,
                        &commit,
                    )
                    .await
                {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    return Err(RpcError::FailedPrecondition(format!(
                        "binary cache changed after planning: {error:#}"
                    )));
                }
                Ok(response)
            },
        )
        .await
    }

    /// Applies dependency-guarded binary-cache deletion.
    ///
    /// # Errors
    ///
    /// Returns an authentication, authorization, confirmation, dependency, stale-plan, or database error.
    pub async fn delete_binary_cache(
        &self,
        auth: Option<&str>,
        req: pb::ApplyDeleteTopologyResourceRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        const KIND: &str = "delete_binary_cache";

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: BinaryCacheDeletePlanInput| async move {
                let cache = self.binary_cache_or_not_found(&input.stable_id).await?;
                let claims = self.require_claims(auth)?;
                self.require_cache_admin(auth, &cache).await?;
                let response = pb::DeleteTopologyResourceResponse { deleted: true };
                let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
                let commit = Self::atomic_plan_commit(
                    &plan,
                    &claims,
                    &req.idempotency_key,
                    Some(&req.confirmation_hash),
                    &result_json,
                    clock::now_unix_secs(),
                )?;
                if let Err(error) = self
                    .db
                    .apply_delete_binary_cache_plan(
                        input.cache_id,
                        input.expected_resource_version,
                        &commit,
                    )
                    .await
                {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    return Err(RpcError::FailedPrecondition(format!(
                        "binary cache changed or still has live dependencies: {error:#}"
                    )));
                }
                Ok(response)
            },
        )
        .await
    }

    /// Invalidates the KV-cached session resolution for `secret` (delete-on-write).
    ///
    /// Call on logout / session revocation so the change is observed at the next
    /// read rather than after the TTL. A no-op when no [`KvStore`](crate::kv::KvStore)
    /// is attached.
    pub async fn invalidate_session_cache(&self, secret: &str) {
        if let Some(kv) = &self.kv {
            crate::cache::invalidate(kv.as_ref(), &session_cache_key(secret)).await;
        }
    }

    /// Tombstones a token id so any KV-cached resolution for it is rejected
    /// (call on revoke/rotate). A no-op when no [`KvStore`](crate::kv::KvStore)
    /// is attached.
    ///
    /// The tombstone outlives the resolution cache TTL (so no stale resolution
    /// can outlast it), after which the resolution re-validates from the database.
    pub async fn invalidate_token_cache(&self, token_id: &str) {
        if let Some(kv) = &self.kv {
            // 10× the resolution TTL is a generous margin over any cached entry's
            // lifetime (and clock skew); the value is irrelevant (presence is).
            let ttl = crate::cache::HOT_TTL_SECS * 10;
            if let Err(error) = kv.put(&format!("tokrev:{token_id}"), b"1", Some(ttl)).await {
                tracing::warn!(
                    token_id,
                    %error,
                    "failed to write token revocation marker to KV"
                );
            }
        }
    }
}

impl RpcService {
    pub(in crate::service) async fn hybrid_surface_delivery(
        &self,
        surface: SurfaceTarget,
        path: &str,
        requirement: PlacementReadRequirement<'_>,
        cacheable: bool,
        placement_selection: Option<&aos_hub_db::db::RoutePlacementSelection>,
    ) -> Result<Option<axum::response::Response>, RpcError> {
        use crate::placement_read::ReadFailureClass;
        use crate::placement_read::classify_read_error;
        use aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER;
        use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;

        let plan = self
            .db
            .readable_surface_placements_for_route(
                surface,
                requirement,
                Some(path),
                placement_selection,
            )
            .await
            .map_err(RpcError::surface_read)?;
        if !plan.has_configured_placements
            || (plan.candidates.is_empty() && plan.has_policy_only_shards)
        {
            return Err(RpcError::FailedPrecondition(
                "surface has no eligible complete storage placement".into(),
            ));
        }

        let mut last_retryable = None;
        for placement in plan.candidates {
            let fetch = match self.surface.placement_fetcher(&placement).await {
                Ok(fetch) => fetch,
                Err(error) if classify_read_error(&error) == ReadFailureClass::Retryable => {
                    last_retryable = Some(error);
                    continue;
                }
                Err(error) => return Err(RpcError::surface_read(error)),
            };
            let head = match fetch.delivery_head(path).await {
                Ok(head) => head,
                Err(error) if classify_read_error(&error) == ReadFailureClass::Retryable => {
                    last_retryable = Some(error);
                    continue;
                }
                Err(error) => return Err(RpcError::surface_read(error)),
            };
            let Some(head) = head else {
                if let Some(target) = fetch
                    .live_delivery(path)
                    .await
                    .map_err(RpcError::surface_read)?
                {
                    target.validate().map_err(RpcError::surface_read)?;
                    if surface != SurfaceTarget::Registry(target.registry_id)
                        || target.path != path
                        || target.placement_id != placement.id
                        || target.placement_resource_version != placement.resource_version
                        || target.binding_id != placement.binding_id
                        || target.placement_prefix != placement.prefix
                        || target.write_spec_version != placement.write_spec_version
                    {
                        return Err(RpcError::FailedPrecondition(
                            "live source selection changed".into(),
                        ));
                    }
                    let target = serde_json::to_vec(&target).map_err(RpcError::internal)?;
                    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target);
                    let response = axum::response::Response::builder()
                        .header(
                            aos_hub_db::hybrid_ingress::live::HYBRID_LIVE_DELIVERY_HEADER,
                            encoded,
                        )
                        .header(axum::http::header::CACHE_CONTROL, "private, no-store")
                        .body(axum::body::Body::empty())
                        .map_err(RpcError::internal)?;
                    return Ok(Some(response));
                }
                continue;
            };
            let external_binding =
                aos_hub_db::hybrid_ingress::delivery_binding(&self.db, placement.binding_id)
                    .await
                    .map_err(RpcError::surface_read)?;
            let target = HybridDeliveryTarget {
                object_key: keymap::r2_key(&placement.prefix, path),
                external_binding,
                object_size: head.size,
                object_etag: head.strong_etag,
                content_type: keymap::content_type(path).into(),
                cache_control: if cacheable {
                    keymap::cache_control(path)
                } else {
                    "private, no-store"
                }
                .into(),
                producer_document: keymap::is_producer_document(path),
                planned_response: None,
            };
            let target = serde_json::to_vec(&target).map_err(RpcError::internal)?;
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target);
            let response = axum::response::Response::builder()
                .header(HYBRID_DELIVERY_HEADER, encoded)
                .header(axum::http::header::CACHE_CONTROL, "private, no-store")
                .body(axum::body::Body::empty())
                .map_err(RpcError::internal)?;
            return Ok(Some(response));
        }

        if let Some(error) = last_retryable {
            return Err(RpcError::surface_read(error));
        }
        if plan.miss_is_inconsistent {
            return Err(RpcError::surface_read(placement_read::terminal_read_error(
                "surface object is missing from an inventoried placement",
            )));
        }
        Ok(None)
    }
}
