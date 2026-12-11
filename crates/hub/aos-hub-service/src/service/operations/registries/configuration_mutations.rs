//! Configuration mutations in the registries capability.

use super::*;

impl RpcService {
    /// Atomically narrows a registry's visibility and disables every broad
    /// enabled route (including public `instance_oci_routes`) in one
    /// transaction (`Hub.Delivery.Access.lockDown`, `KER-4`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Unauthenticated`], [`RpcError::PermissionDenied`],
    /// [`RpcError::NotFound`], [`RpcError::InvalidArgument`] for an invalid
    /// visibility, [`RpcError::FailedPrecondition`] for a stale resource
    /// version, or [`RpcError::Internal`] on database failure.
    pub async fn lock_down_registry_visibility(
        &self,
        auth: Option<&str>,
        registry_slug: &str,
        visibility: &str,
        expected_resource_version: i64,
    ) -> Result<aos_hub_db::db::RegistryRecord, RpcError> {
        let claims = self.require_claims(auth)?;
        if !matches!(visibility, "public" | "internal" | "private") {
            return Err(RpcError::invalid(
                "visibility must be public, internal, or private",
            ));
        }
        let registry = self
            .db
            .registry_by_slug(registry_slug)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry"))?;
        self.require_permission(
            &claims,
            Permission::RegistryConfigure,
            &Scope::parse(&registry.scope_key),
        )
        .await?;
        let applied = self
            .db
            .lock_down_registry_visibility(registry.id, expected_resource_version, visibility)
            .await
            .map_err(RpcError::internal)?;
        if !applied {
            return Err(RpcError::FailedPrecondition(
                "registry resource version is stale".to_string(),
            ));
        }
        self.db
            .registry_by_id(registry.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry"))
    }

    /// Applies a managed-registry creation plan exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication, confirmation, authorization, stale-plan,
    /// conflict, quota, or persistence error.
    pub async fn apply_create_registry(
        &self,
        auth: Option<&str>,
        req: pb::ApplyRegistryMutationRequest,
    ) -> Result<pb::RegistryResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "create_registry",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, RegistryCreatePlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "create_registry",
                Some(&req.confirmation_hash),
            )
            .await?;
        let claims = self.require_claims(auth)?;
        let org = self.org_or_not_found(&input.request.org_slug).await?;
        self.require_permission(
            &claims,
            Permission::RegistryConfigure,
            &Scope::parse(&org.stable_id),
        )
        .await?;
        if org.id != input.org_id {
            return Err(RpcError::FailedPrecondition(
                "registry owner identity changed after planning".to_string(),
            ));
        }
        if input.request.name.is_empty() {
            return Err(RpcError::invalid("registry name is required"));
        }
        let visibility = match input.request.visibility.as_str() {
            "" => "private",
            v @ ("public" | "internal" | "private") => v,
            other => return Err(RpcError::invalid(format!("invalid visibility '{other}'"))),
        };
        let crawl_policy = self
            .db
            .instance_config_get("default_crawl_policy")
            .await
            .map_err(RpcError::internal)?
            .as_deref()
            .and_then(|value| aos_hub_model::crawl::CrawlPolicy::parse(value).ok())
            .unwrap_or_default();
        let owner_scope_key = if input.request.project_path.is_empty() {
            org.stable_id.clone()
        } else {
            self.db
                .project_scope_by_path(org.id, &input.request.project_path)
                .await
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("project"))?
        };
        let slug = aos_hub_db::db::canonical_slug(
            &org.slug,
            &input.request.project_path,
            &input.request.name,
        );
        let incarnation = uuid::Uuid::new_v4();
        let id = aos_hub_db::db::portable_relational_id(incarnation);
        let stable_id = format!("registry:{}", incarnation.simple());
        let now = clock::now_unix_secs();
        let record = RegistryRecord {
            id,
            stable_id: stable_id.clone(),
            scope_key: stable_id,
            owner_scope_key,
            slug,
            trust_keys: input.request.trust_keys.clone(),
            require_signatures: true,
            org_id: Some(org.id),
            project_path: input.request.project_path.clone(),
            visibility: visibility.to_string(),
            crawl_policy: crawl_policy.as_str().to_string(),
            llms_txt_body: None,
            resource_version: 1,
            updated_at: 0,
        };
        let response = pb::RegistryResponse {
            registry: Some(self.registry_message(&record, None).await?),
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
            .apply_create_registry_plan(&record, org.id, &commit)
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    "create_registry",
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            if self
                .db
                .registry_by_slug(&record.slug)
                .await
                .map_err(RpcError::internal)?
                .is_some()
                || self
                    .db
                    .binary_cache_by_slug(&record.slug)
                    .await
                    .map_err(RpcError::internal)?
                    .is_some()
            {
                return Err(RpcError::AlreadyExists(format!("{error:#}")));
            }
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
    }

    /// Applies one registry configuration plan exactly once.
    pub async fn apply_update_registry(
        &self,
        auth: Option<&str>,
        req: pb::ApplyRegistryMutationRequest,
    ) -> Result<pb::RegistryResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "update_registry",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, RegistryUpdatePlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "update_registry",
                Some(&req.confirmation_hash),
            )
            .await?;
        let claims = self.require_claims(auth)?;
        let mut record = self.registry_or_not_found(&input.request.slug).await?;
        self.require_permission(
            &claims,
            Permission::RegistryConfigure,
            &self.registry_scope(&record).await?,
        )
        .await?;
        if record.id != input.registry_id || record.owner_scope_key != input.owner_scope_key {
            return Err(RpcError::FailedPrecondition(
                "registry identity changed after planning".to_string(),
            ));
        }
        if record.resource_version != input.expected_resource_version {
            return Err(RpcError::FailedPrecondition(
                "registry changed after planning".to_string(),
            ));
        }
        let now = clock::now_unix_secs();
        let llms_txt_body = (!input.request.llms_txt_body.is_empty())
            .then_some(input.request.llms_txt_body.clone());
        record.visibility = input.request.visibility.clone();
        record.crawl_policy = input.request.crawl_policy.clone();
        record.llms_txt_body = llms_txt_body.clone();
        record.trust_keys = input.request.trust_keys.clone();
        record.resource_version += 1;
        record.updated_at = now;
        let status = self
            .db
            .index_status(record.id)
            .await
            .map_err(RpcError::internal)?;
        let response = pb::RegistryResponse {
            registry: Some(self.registry_message(&record, status).await?),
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
            .apply_update_registry_plan(
                record.id,
                input.expected_resource_version,
                &input.request.visibility,
                &input.request.crawl_policy,
                llms_txt_body.as_deref(),
                &input.request.trust_keys,
                &commit,
                &claims.sub,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    "update_registry",
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::FailedPrecondition(format!(
                "registry changed after planning: {error:#}"
            )));
        }
        let trust_keys_updated = input
            .request
            .update_mask
            .iter()
            .any(|field| field == "trust_keys");
        if trust_keys_updated && let Err(error) = self.reindexer.reindex(&record).await {
            // The configuration mutation is already durable. Indexing records
            // its own failed status, and the periodic reconciler can safely
            // retry without making this applied control plan look replayable.
            tracing::warn!(
                registry = %record.slug,
                error = %format!("{error:#}"),
                "registry trust update could not refresh the signed index"
            );
        }
        Ok(response)
    }

    /// The consumer-facing base URL for a registry's git surface.
    ///
    /// The selected canonical Git route is the only source of a consumer URL.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn registry_consumer_url(
        &self,
        registry: &RegistryRecord,
    ) -> Result<String, RpcError> {
        self.db
            .ready_registry_canonical_url(registry.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| {
                RpcError::FailedPrecondition("registry canonical Git route is not ready".to_owned())
            })
    }

    /// Serve a registry's `robots.txt`, or `None` when the registry is not
    /// public.
    ///
    /// Anonymous serving path: only a **public** registry is exposed (a private
    /// or internal registry, or an absent slug, returns `None` → `404`),
    /// consistent with the anonymous browse gate. A registry with a custom
    /// `robots.txt`... is not modeled per-registry; the per-registry document is
    /// always generated from the registry's [`aos_hub_model::crawl::CrawlPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Internal`] on database failure.
    pub async fn serve_registry_robots(&self, slug: &str) -> Result<Option<String>, RpcError> {
        let Some(registry) = self.public_registry(slug).await? else {
            return Ok(None);
        };
        let policy = aos_hub_model::crawl::CrawlPolicy::parse_or_default(&registry.crawl_policy);
        let base = self.external_url.trim_end_matches('/');
        let llms_url = format!("{base}/{}/llms.txt", registry.slug);
        Ok(Some(crate::robots::render_robots(policy, Some(&llms_url))))
    }

    /// Serve a registry's `llms.txt`, or `None` when the registry is not public.
    ///
    /// Anonymous serving path: only a **public** registry is exposed. A registry
    /// with a custom `llms_txt_body` override is served verbatim; otherwise the
    /// document is generated from the registry's indexed packages and channels
    /// (see [`crate::robots::render_registry_llms`]).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Internal`] on database failure.
    pub async fn serve_registry_llms(&self, slug: &str) -> Result<Option<String>, RpcError> {
        let Some(registry) = self.public_registry(slug).await? else {
            return Ok(None);
        };
        if let Some(body) = registry.llms_txt_body.clone() {
            return Ok(Some(body));
        }
        let status = self
            .db
            .index_status(registry.id)
            .await
            .map_err(RpcError::internal)?;
        let packages = self
            .db
            .list_packages(registry.id)
            .await
            .map_err(RpcError::internal)?;
        let channels = self
            .db
            .list_channels(registry.id)
            .await
            .map_err(RpcError::internal)?;
        let base = self.external_url.trim_end_matches('/');
        let view = crate::robots::RegistryView {
            base_url: base.to_string(),
            name: status.as_ref().and_then(|s| s.name.clone()),
            description: status.as_ref().and_then(|s| s.description.clone()),
            packages: packages
                .into_iter()
                .map(|p| crate::robots::PackageView {
                    browse_url: format!("{base}/{}/-/packages/{}", registry.slug, p.name),
                    name: p.name,
                    description: p.description,
                })
                .collect(),
            channels: channels
                .into_iter()
                .map(|c| crate::robots::ChannelView {
                    name: c.name,
                    frontier: c.frontier,
                })
                .collect(),
            slug: registry.slug.clone(),
        };
        Ok(Some(crate::robots::render_registry_llms(&view)))
    }

    /// Serves one registry machine object as a streaming, range-aware response.
    ///
    /// Placement selection and every retry complete before the response body is
    /// returned. A body-stream failure is therefore reported on the selected
    /// placement's response and is never spliced with bytes from a replica. A
    /// surface without an active placement fails closed.
    ///
    /// # Errors
    ///
    /// Returns an authentication/authorization error when the registry is not
    /// readable by the caller, or [`RpcError::Internal`] on planning or backend
    /// failure.
    pub async fn registry_serve(
        &self,
        auth: ReadAuthorization<'_>,
        registry: &RegistryRecord,
        path: &str,
        image_request: crate::image_http::ImageHttpRequest<'_>,
    ) -> Result<RegistryServeOutcome, RpcError> {
        self.registry_serve_with_cache_policy(auth, registry, path, image_request, true, None)
            .await
    }

    /// Serves one registry machine object with an explicit route-level shared
    /// cacheability decision and optional route placement selection.
    ///
    /// A response is shared-cacheable only when the route posture is anonymous
    /// with no ingress assertion (`route_allows_shared_cache == true`), the
    /// surface is public, and the request carried no Hub credential.
    ///
    /// # Errors
    ///
    /// Same as [`Self::registry_serve`].
    pub(crate) async fn registry_serve_with_cache_policy(
        &self,
        auth: ReadAuthorization<'_>,
        registry: &RegistryRecord,
        path: &str,
        image_request: crate::image_http::ImageHttpRequest<'_>,
        route_allows_shared_cache: bool,
        placement_selection: Option<&aos_hub_db::db::RoutePlacementSelection>,
    ) -> Result<RegistryServeOutcome, RpcError> {
        let signed_image_path = path.starts_with("images/");
        if !signed_image_path && !keymap::is_machine_path(path) {
            return Ok(RegistryServeOutcome::NotFound);
        }
        // Reload by id to establish the authorization/serve linearization
        // point. Route resolution may have happened before a concurrent delete;
        // only this fresh row may drive authorization and placement planning.
        let registry = self
            .db
            .registry_by_id(registry.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry"))?;
        self.require_registry_stream_read(auth, &registry).await?;
        let cacheable = route_allows_shared_cache
            && registry.visibility == "public"
            && matches!(auth, ReadAuthorization::AuthorizationHeader(None));
        if signed_image_path {
            return self
                .serve_signed_image_object(
                    &registry,
                    path,
                    image_request,
                    cacheable,
                    placement_selection,
                )
                .await;
        }
        let range_header = image_request
            .range
            .and_then(|value| std::str::from_utf8(value).ok());
        let mirror = self
            .db
            .registry_mirror(registry.id)
            .await
            .map_err(RpcError::internal)?;
        // PUB-P3: Enforce watermark-to-head comparison for pull-through mirror
        // registries once an authoritative publication head exists; fall back
        // to `Untracked` only before any publication has been committed.
        let pull_through_untracked = if mirror
            .as_ref()
            .is_some_and(|mirror| mirror.mode == "pull_through")
        {
            self.db
                .registry_publication_state(registry.id)
                .await
                .map_err(RpcError::internal)?
                .and_then(|state| state.current_publication_id)
                .is_none()
        } else {
            false
        };
        let requirement = if pull_through_untracked {
            PlacementReadRequirement::Untracked
        } else {
            placement_read::requirement_for_path(SurfaceTarget::Registry(registry.id), path)
        };
        if self.hybrid_delivery {
            return self
                .hybrid_surface_delivery(
                    SurfaceTarget::Registry(registry.id),
                    path,
                    requirement,
                    cacheable,
                    placement_selection,
                )
                .await
                .map(|response| {
                    response.map_or(
                        RegistryServeOutcome::NotFound,
                        RegistryServeOutcome::Response,
                    )
                });
        }

        let requested = parse_byte_range(range_header);
        let read = match placement_read::stream_from_placements_with_requirement_for_route(
            self.db.as_ref(),
            self.surface.as_ref(),
            SurfaceTarget::Registry(registry.id),
            path,
            requested,
            requirement,
            placement_selection,
        )
        .await
        .map_err(RpcError::surface_read)?
        {
            PlacementReadOutcome::Found(read) => read.value,
            PlacementReadOutcome::NotFound => return Ok(RegistryServeOutcome::NotFound),
        };
        let response = Self::streamed_surface_response(path, read, cacheable)?;
        let response = if cacheable {
            response
        } else {
            Self::private_delivery_response(response)
        };
        Ok(RegistryServeOutcome::Response(response))
    }

    /// Applies a reviewed registry-mirror replacement exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication, confirmation, stale-plan, authorization,
    /// validation, or database error.
    pub async fn set_registry_mirror(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::RegistryMirrorResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "set_registry_mirror",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, mut input): (_, RegistryMirrorMutationPlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "set_registry_mirror",
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self
            .registry_or_not_found(&input.request.registry_id)
            .await?;
        if registry.id != input.registry_db_id {
            return Err(RpcError::FailedPrecondition(
                "registry identity changed after planning".to_string(),
            ));
        }
        let claims = self.authorize_registry_mirror(auth, &registry).await?;
        let desired = input
            .request
            .desired
            .as_mut()
            .ok_or_else(|| RpcError::invalid("planned desired state is missing"))?;
        let mode = Self::canonicalize_registry_mirror_spec(desired)?;
        let current = self
            .db
            .registry_mirror(registry.id)
            .await
            .map_err(RpcError::internal)?;
        if current.as_ref().map(|record| record.resource_version) != input.baseline_resource_version
        {
            return Err(RpcError::FailedPrecondition(
                "registry mirror changed after planning".to_string(),
            ));
        }
        let next_record = aos_hub_db::db::RegistryMirrorRecord {
            registry_id: registry.id,
            source_url: desired.source_url.clone(),
            refspec: desired.refspec.clone(),
            auth_secret_ref: desired.auth_secret_ref.clone(),
            mode: mode.to_string(),
            signature_policy: desired.signature_policy.clone(),
            interval_seconds: desired.interval_seconds,
            state: "pending".to_string(),
            observed_commit: current
                .as_ref()
                .and_then(|record| record.observed_commit.clone()),
            error: None,
            last_sync_at: current.as_ref().and_then(|record| record.last_sync_at),
            resource_version: input.baseline_resource_version.unwrap_or(0) + 1,
        };
        let mut message = Self::registry_mirror_message(next_record);
        message.registry_id = registry.slug;
        let response = pb::RegistryMirrorResponse {
            mirror: Some(message),
        };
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
            .apply_set_registry_mirror_plan(
                registry.id,
                &desired.source_url,
                &desired.refspec,
                &desired.auth_secret_ref,
                mode,
                &desired.signature_policy,
                desired.interval_seconds,
                input.baseline_resource_version,
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    "set_registry_mirror",
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
    }

    /// Applies reviewed deletion of registry-owned mirror configuration.
    ///
    /// # Errors
    ///
    /// Returns an authentication, confirmation, stale-plan, authorization, or
    /// database error.
    pub async fn delete_registry_mirror(
        &self,
        auth: Option<&str>,
        req: pb::ApplyDeleteTopologyResourceRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                "delete_registry_mirror",
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, RegistryMirrorDeletePlanInput) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                "delete_registry_mirror",
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.request.stable_id).await?;
        if registry.id != input.registry_db_id {
            return Err(RpcError::FailedPrecondition(
                "registry identity changed after planning".to_string(),
            ));
        }
        let claims = self.authorize_registry_mirror(auth, &registry).await?;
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
            .apply_delete_registry_mirror_plan(
                registry.id,
                input.baseline_resource_version,
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    "delete_registry_mirror",
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::FailedPrecondition(format!(
                "registry mirror changed after planning: {error:#}"
            )));
        }
        Ok(response)
    }

    /// Begins one exact, placement-aware registry publication.
    ///
    /// # Errors
    ///
    /// Returns an authorization error when the caller lacks `publish`, an
    /// invalid-argument error for a malformed manifest, a failed-precondition
    /// error when no placement can accept the complete publication, or an
    /// internal error when durable admission fails.
    pub async fn begin_registry_publication(
        &self,
        auth: Option<&str>,
        req: pb::BeginRegistryPublicationRequest,
    ) -> Result<pb::RegistryPublication, RpcError> {
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(&req.registry).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;

        if req.objects.is_empty() {
            return Err(RpcError::invalid("publication manifest must not be empty"));
        }
        if req.objects.len() > MAX_REGISTRY_PUBLICATION_OBJECTS {
            return Err(RpcError::invalid(format!(
                "publication manifest exceeds the {MAX_REGISTRY_PUBLICATION_OBJECTS} object limit"
            )));
        }
        if req.generation.is_empty() || req.refs_digest.is_empty() {
            return Err(RpcError::invalid(
                "publication generation and refs digest are required",
            ));
        }
        let mut paths = BTreeSet::new();
        let mut canonical = Vec::with_capacity(req.objects.len());
        let complete_upload_limit = self.effective_complete_upload_bytes().await as u64;
        for object in &req.objects {
            if !paths.insert(object.path.as_str()) {
                return Err(RpcError::invalid("publication paths must be unique"));
            }
            if !keymap::is_machine_path(&object.path)
                || aos_hub_model::url_guard::validate_http_surface_path(&object.path).is_err()
                || object.path.len() > MAX_REGISTRY_PUBLICATION_PATH_BYTES
                || object.path.split('/').count() > MAX_REGISTRY_PUBLICATION_PATH_COMPONENTS
            {
                return Err(RpcError::invalid("publication object path is invalid"));
            }
            if !matches!(object.kind.as_str(), "immutable" | "mutable_pointer") {
                return Err(RpcError::invalid(
                    "publication object kind must be immutable or mutable_pointer",
                ));
            }
            if (object.kind == "mutable_pointer") != is_mutable_pointer(&object.path) {
                return Err(RpcError::invalid(
                    "publication object kind does not match path mutability",
                ));
            }
            if object.media_type != publication_media_type(&object.path) {
                return Err(RpcError::invalid(format!(
                    "publication object '{}' must declare media type '{}'",
                    object.path,
                    publication_media_type(&object.path)
                )));
            }
            if object.byte_size < 0
                || object.sha256.len() != 64
                || !object
                    .sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(RpcError::invalid(
                    "publication objects require a lowercase SHA-256 and non-negative size",
                ));
            }
            if keymap::is_loose_git_object_path(&object.path)
                && object.byte_size as u64
                    > complete_upload_limit
                        .min(aos_registry_format::object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES)
            {
                return Err(RpcError::invalid(format!(
                    "loose Git object exceeds the {}-byte whole-upload limit",
                    complete_upload_limit
                        .min(aos_registry_format::object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES,)
                )));
            }
            if keymap::is_git_pack_index_path(&object.path)
                && object.byte_size as u64
                    > complete_upload_limit
                        .min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES)
            {
                return Err(RpcError::invalid(format!(
                    "Git pack index exceeds the {}-byte whole-upload limit",
                    complete_upload_limit
                        .min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES,)
                )));
            }
            if keymap::is_git_pack_path(&object.path)
                && object.byte_size as u64
                    > complete_upload_limit
                        .min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES)
            {
                return Err(RpcError::invalid(format!(
                    "Git pack exceeds the {}-byte whole-upload limit",
                    complete_upload_limit
                        .min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES)
                )));
            }
            if !publication_nar_path_matches_sha256(&object.path, &object.sha256) {
                return Err(RpcError::invalid(
                    "publication NAR object path must identify its declared SHA-256",
                ));
            }
            canonical.push((
                object.path.clone(),
                object.sha256.clone(),
                object.byte_size,
                object.kind.clone(),
                object.media_type.clone(),
            ));
        }
        for path in paths
            .iter()
            .filter(|path| keymap::is_git_pack_index_path(path))
        {
            let companion = aos_registry_format::pack_index::companion_pack_path(path)
                .ok_or_else(|| RpcError::invalid("Git pack index path is invalid"))?;
            if !paths.contains(companion.as_str()) {
                return Err(RpcError::invalid(format!(
                    "Git pack index has no companion pack: {path}"
                )));
            }
        }
        for path in paths.iter().filter(|path| keymap::is_git_pack_path(path)) {
            let companion = format!("{}.idx", path.trim_end_matches(".pack"));
            if !paths.contains(companion.as_str()) {
                return Err(RpcError::invalid(format!(
                    "Git pack has no companion index: {path}"
                )));
            }
        }
        canonical.sort();
        // A freshly-created APR registry can consist entirely of replaceable
        // loose Git encodings plus HEAD/info/refs. Requiring a pack, NAR, or
        // other immutable payload here would make that valid initial signed
        // surface impossible to publish. The immutable upload class may be
        // empty; the pointer class is still mandatory because committing it is
        // what makes a publication observable to readers.
        if !canonical.iter().any(|object| object.3 == "mutable_pointer") {
            return Err(RpcError::invalid("publication requires mutable pointers"));
        }
        let placements = self
            .db
            .registry_publication_write_placements(registry.id)
            .await
            .map_err(RpcError::internal)?;
        if placements.is_empty() {
            return Err(RpcError::FailedPrecondition(
                "registry has no validated writable publication placement".into(),
            ));
        }
        let manifest_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&canonical).map_err(RpcError::internal)?,
        ));
        let parent = if req.parent_publication_id.is_empty() {
            None
        } else {
            Some(req.parent_publication_id.clone())
        };
        let default_commit = (!req.default_commit.is_empty()).then(|| req.default_commit.clone());
        let publication_id = if let Some(existing) = self
            .db
            .registry_publication_by_generation(registry.id, &req.generation)
            .await
            .map_err(RpcError::internal)?
        {
            if existing.manifest_digest != manifest_digest
                || existing.refs_digest != req.refs_digest
                || existing.default_commit != default_commit
                || existing.parent_publication_id != parent
            {
                return Err(RpcError::FailedPrecondition(
                    "publication generation already exists with different content".into(),
                ));
            }
            if existing.state == "retired" {
                return Err(RpcError::FailedPrecondition(format!(
                    "publication generation is {} and cannot be resumed",
                    existing.state
                )));
            }
            if existing.state != "failed" {
                return self
                    .registry_publication_response(&existing.publication_id, true)
                    .await;
            }
            self.db
                .retry_failed_registry_publication(&existing.publication_id, clock::now_unix_secs())
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            existing.publication_id
        } else {
            let publication_id = uuid::Uuid::new_v4().simple().to_string();
            self.db
                .create_registry_publication(&aos_hub_db::db::NewRegistryPublication {
                    publication_id: publication_id.clone(),
                    registry_id: registry.id,
                    generation: req.generation,
                    manifest_digest,
                    refs_digest: req.refs_digest,
                    default_commit,
                    parent_publication_id: parent,
                })
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            publication_id
        };

        let admission: Result<(), RpcError> = async {
            let manifest_objects = req
                .objects
                .into_iter()
                .map(|object| aos_hub_db::db::RegistryPublicationManifestObject {
                    object_key: object.path,
                    expected_hash: object.sha256,
                    expected_size: object.byte_size,
                    object_kind: object.kind,
                })
                .collect::<Vec<_>>();
            for objects in
                manifest_objects.chunks(aos_hub_db::db::MAX_REGISTRY_MANIFEST_ADMISSION_BATCH)
            {
                self.db
                    .admit_registry_publication_manifest_objects(
                        registry.id,
                        &publication_id,
                        objects,
                    )
                    .await
                    .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            }
            for placement in placements {
                self.db
                    .set_registry_publication_placement(
                        &aos_hub_db::db::SetRegistryPublicationPlacement {
                            publication_id: publication_id.clone(),
                            placement_id: placement.id,
                            required: true,
                            state: "preparing".into(),
                            observed_at: clock::now_unix_secs(),
                        },
                    )
                    .await
                    .map_err(RpcError::internal)?;
            }
            self.db
                .inherit_registry_publication_object_evidence(
                    &publication_id,
                    clock::now_unix_secs(),
                )
                .await
                .map_err(RpcError::internal)?;
            Ok(())
        }
        .await;
        if let Err(error) = admission {
            self.db
                .fail_registry_publication(&publication_id, clock::now_unix_secs())
                .await
                .map_err(RpcError::internal)?;
            return Err(error);
        }
        self.registry_publication_response(&publication_id, true)
            .await
    }

    /// Commits an exactly complete publication and makes it discoverable.
    ///
    /// # Errors
    ///
    /// Returns an authorization error, a failed precondition while any object
    /// or placement is incomplete, or an internal error on durable promotion.
    pub async fn commit_registry_publication(
        &self,
        auth: Option<&str>,
        req: pb::CommitRegistryPublicationRequest,
    ) -> Result<pb::RegistryPublication, RpcError> {
        use aos_hub_db::application_body_observation::publication as publication_observation;
        use aos_hub_db::application_body_observation::publication::Phase;
        publication_observation::begin(&req);
        let result = async {
            let claims = self.require_claims(auth)?;
            let publication = self
                .db
                .registry_publication(&req.publication_id)
                .await
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("registry publication"))?;
            let registry = self
                .db
                .registry_by_id(publication.registry_id)
                .await
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("registry"))?;
            let scope = self.registry_scope(&registry).await?;
            self.require_permission(&claims, Permission::Publish, &scope)
                .await?;
            publication_observation::completed(
                &req.publication_id,
                Phase::Authorized,
                0,
                &(
                    &claims.sub,
                    &claims.owner_kind,
                    claims.owner_id,
                    &claims.owner_incarnation,
                    &claims.scope,
                    &claims.perms,
                    registry.id,
                    &scope,
                ),
            );
            if let Some(state) = self
                .db
                .staged_publication_state(&req.publication_id)
                .await
                .map_err(RpcError::internal)?
                && !matches!(state.as_str(), "releasing" | "released")
            {
                return Err(RpcError::FailedPrecondition(
                    "staged release publication requires explicit finalization".into(),
                ));
            }
            let lease_token = self.publication_lease_token(&req.publication_id).await?;
            if publication.state == "ready" {
                // A retry is also the explicit recovery path when publication
                // became ready before head promotion, lease release, or index
                // refresh finished. Promote the head idempotently when no newer
                // publication has superseded it, and release any stranded lease.
                let head_state = self
                    .db
                    .registry_publication_state(registry.id)
                    .await
                    .map_err(RpcError::internal)?;
                match head_state {
                    None if publication.parent_publication_id.is_none() => {
                        self.db
                            .set_current_registry_publication(
                                registry.id,
                                &req.publication_id,
                                None,
                            )
                            .await
                            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
                        publication_observation::completed(
                            &req.publication_id,
                            Phase::CurrentHeadSet,
                            0,
                            &(registry.id, 0_i64, &req.publication_id),
                        );
                    }
                    Some(state)
                        if state.current_publication_id.as_deref()
                            != Some(req.publication_id.as_str())
                            && state.current_publication_id
                                == publication.parent_publication_id =>
                    {
                        self.db
                            .set_current_registry_publication(
                                registry.id,
                                &req.publication_id,
                                Some(state.resource_version),
                            )
                            .await
                            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
                        publication_observation::completed(
                            &req.publication_id,
                            Phase::CurrentHeadSet,
                            0,
                            &(registry.id, state.resource_version, &req.publication_id),
                        );
                    }
                    _ => {}
                }
                self.lease.release(registry.id, &lease_token).await;
                self.lease.release(registry.id, &req.publication_id).await;
                self.db
                    .restore_ready_registry_publication_object_evidence(
                        &req.publication_id,
                        clock::now_unix_secs(),
                    )
                    .await
                    .map_err(RpcError::internal)?;
                publication_observation::completed(
                    &req.publication_id,
                    Phase::ReadyEvidenceRestored,
                    0,
                    &publication.state,
                );
                self.db
                    .refresh_registry_publication_delivery_manifests(&req.publication_id)
                    .await
                    .map_err(RpcError::internal)?;
                publication_observation::completed(
                    &req.publication_id,
                    Phase::DeliveryRefreshed,
                    0,
                    &req.publication_id,
                );
                self.refresh_registry_index_after_publication(&registry, &req.publication_id)
                    .await;
                publication_observation::completed(
                    &req.publication_id,
                    Phase::IndexRefreshReturned,
                    0,
                    &req.publication_id,
                );
                let response = self
                    .registry_publication_response(&req.publication_id, true)
                    .await?;
                publication_observation::completed(
                    &req.publication_id,
                    Phase::ResponseMaterialized,
                    0,
                    &(
                        &response.publication_id,
                        &response.state,
                        &response.manifest_digest,
                        &response.refs_digest,
                        response.objects.len(),
                        response.placements.len(),
                    ),
                );
                return Ok(response);
            }
            let immutable_complete = self
                .db
                .registry_publication_class_is_complete(&req.publication_id, "immutable")
                .await
                .map_err(RpcError::internal)?;
            let pointers_complete = self
                .db
                .registry_publication_class_is_complete(&req.publication_id, "mutable_pointer")
                .await
                .map_err(RpcError::internal)?;
            if !immutable_complete || !pointers_complete {
                return Err(RpcError::FailedPrecondition(
                    "publication is not complete on every required placement".into(),
                ));
            }

            publication_observation::completed(
                &req.publication_id,
                Phase::CompletenessChecked,
                0,
                &(
                    immutable_complete,
                    pointers_complete,
                    &publication.manifest_digest,
                    &publication.refs_digest,
                ),
            );
            let db_lease_token = self
                .lease
                .is_database_backed()
                .then_some(lease_token.as_str());
            if publication.state == "preparing" {
                // A publication whose exact objects already exist needs no upload
                // request. Open its pointer phase here so reuse-only generations
                // follow the same watermark protocol as generations that wrote a
                // pointer body.
                let now = clock::now_unix_secs();
                self.lease
                    .acquire(registry.id, &lease_token, now)
                    .await
                    .map_err(RpcError::publish_lease)?;
                if !self
                    .db
                    .advance_registry_publication_fenced(
                        &req.publication_id,
                        "preparing",
                        "writing_pointers",
                        now,
                        db_lease_token,
                    )
                    .await
                    .map_err(RpcError::internal)?
                {
                    let current = self
                        .db
                        .registry_publication(&req.publication_id)
                        .await
                        .map_err(RpcError::internal)?
                        .ok_or_else(|| RpcError::not_found("registry publication"))?;
                    if current.state != "writing_pointers" {
                        return Err(RpcError::FailedPrecondition(
                            "publication pointer phase changed concurrently".into(),
                        ));
                    }
                }
            } else if publication.state != "writing_pointers" {
                return Err(RpcError::FailedPrecondition(
                    "publication is not ready to commit".into(),
                ));
            }

            publication_observation::completed(
                &req.publication_id,
                Phase::PointerPhaseOpened,
                0,
                &publication.state,
            );
            for progress in self
                .db
                .registry_publication_placement_records(&req.publication_id)
                .await
                .map_err(RpcError::internal)?
            {
                if !progress.required || progress.state == "ready" {
                    continue;
                }
                let mut placement = self
                    .db
                    .surface_placement(progress.placement_id)
                    .await
                    .map_err(RpcError::internal)?
                    .ok_or_else(|| RpcError::FailedPrecondition("placement disappeared".into()))?;
                if progress.state == "preparing" {
                    let watermark_version =
                        placement.watermark_resource_version.ok_or_else(|| {
                            RpcError::FailedPrecondition(
                                "placement has no publication watermark".into(),
                            )
                        })?;
                    placement = self
                        .db
                        .begin_registry_pointer_advance(
                            &req.publication_id,
                            placement.id,
                            placement.resource_version,
                            watermark_version,
                            clock::now_unix_secs(),
                        )
                        .await
                        .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
                    publication_observation::completed(
                        &req.publication_id,
                        Phase::PointerAdvanceBegun,
                        1,
                        &(
                            placement.id,
                            placement.resource_version,
                            placement.watermark_resource_version,
                        ),
                    );
                }
                let watermark_version = placement.watermark_resource_version.ok_or_else(|| {
                    RpcError::FailedPrecondition("placement has no publication watermark".into())
                })?;
                self.db
                    .finalize_registry_pointer_advance(
                        &req.publication_id,
                        placement.id,
                        placement.resource_version,
                        watermark_version,
                        clock::now_unix_secs(),
                    )
                    .await
                    .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
                publication_observation::completed(
                    &req.publication_id,
                    Phase::PointerAdvanceFinalized,
                    1,
                    &(placement.id, placement.resource_version, watermark_version),
                );
            }
            self.db
                .promote_registry_publication_mutable_objects(&req.publication_id)
                .await
                .map_err(RpcError::internal)?;
            let state = self
                .db
                .registry_publication_state(registry.id)
                .await
                .map_err(RpcError::internal)?
                .ok_or(RpcError::Internal)?;
            self.db
                .commit_ready_registry_publication_fenced(
                    registry.id,
                    &req.publication_id,
                    state.resource_version,
                    clock::now_unix_secs(),
                    db_lease_token,
                )
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            publication_observation::completed(
                &req.publication_id,
                Phase::PublicationReady,
                0,
                &req.publication_id,
            );
            publication_observation::completed(
                &req.publication_id,
                Phase::CurrentHeadSet,
                0,
                &(registry.id, state.resource_version, &req.publication_id),
            );
            self.db
                .refresh_registry_publication_delivery_manifests(&req.publication_id)
                .await
                .map_err(RpcError::internal)?;
            publication_observation::completed(
                &req.publication_id,
                Phase::DeliveryRefreshed,
                0,
                &req.publication_id,
            );
            if let Some(parent_id) = publication.parent_publication_id.as_deref() {
                self.cleanup_pointer_restore_backups(&req.publication_id, parent_id)
                    .await;
            }
            self.lease.release(registry.id, &lease_token).await;
            self.lease.release(registry.id, &req.publication_id).await;
            publication_observation::completed(
                &req.publication_id,
                Phase::LeaseReleaseReturned,
                0,
                &(registry.id, &req.publication_id),
            );
            self.refresh_registry_index_after_publication(&registry, &req.publication_id)
                .await;
            publication_observation::completed(
                &req.publication_id,
                Phase::IndexRefreshReturned,
                0,
                &req.publication_id,
            );
            let response = self
                .registry_publication_response(&req.publication_id, true)
                .await?;
            publication_observation::completed(
                &req.publication_id,
                Phase::ResponseMaterialized,
                0,
                &(
                    &response.publication_id,
                    &response.state,
                    &response.manifest_digest,
                    &response.refs_digest,
                    response.objects.len(),
                    response.placements.len(),
                ),
            );
            Ok(response)
        }
        .await;
        publication_observation::returned(result.is_ok());
        result
    }

    /// Aborts an incomplete publication without exposing any of its objects.
    ///
    /// Placements that entered the mutable-pointer phase remain failed until
    /// reconciliation restores a complete ready publication; aborting never
    /// guesses that partially written mutable state is safe to serve.
    ///
    /// # Errors
    ///
    /// Returns an authorization or not-found error, a failed precondition for
    /// a ready or retired publication, or an internal database error.
    pub async fn abort_registry_publication(
        &self,
        auth: Option<&str>,
        req: pb::AbortRegistryPublicationRequest,
    ) -> Result<pb::RegistryPublication, RpcError> {
        let claims = self.require_claims(auth)?;
        let publication = self
            .db
            .registry_publication(&req.publication_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry publication"))?;
        let registry = self
            .db
            .registry_by_id(publication.registry_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry"))?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;
        let lease_token = self.publication_lease_token(&req.publication_id).await?;
        if let Some(state) = self
            .db
            .staged_publication_state(&req.publication_id)
            .await
            .map_err(RpcError::internal)?
            && state == "releasing"
        {
            return Err(RpcError::FailedPrecondition(
                "frozen staged release finalization must be resumed".into(),
            ));
        }
        if publication.state == "failed" {
            if let Err(error) = self
                .restore_previous_publication_pointers(registry.id, &req.publication_id)
                .await
            {
                tracing::warn!(
                    registry_id = registry.id,
                    publication_id = %req.publication_id,
                    error = %error.message(),
                    "restoring previous head pointers during idempotent abort failed"
                );
            }
            self.lease.release(registry.id, &lease_token).await;
            self.lease.release(registry.id, &req.publication_id).await;
            return self
                .registry_publication_response(&req.publication_id, true)
                .await;
        }
        if !matches!(publication.state.as_str(), "preparing" | "writing_pointers") {
            return Err(RpcError::FailedPrecondition(
                "only an incomplete publication can be aborted".into(),
            ));
        }
        let entered_pointer_phase = publication.state == "writing_pointers";
        for upload in self
            .db
            .active_registry_publication_multipart_uploads(&req.publication_id)
            .await
            .map_err(RpcError::internal)?
        {
            self.abort_registry_publication_multipart_record(auth, upload)
                .await?;
        }
        self.db
            .fail_registry_publication(&req.publication_id, clock::now_unix_secs())
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        // PUB-P2: Before releasing the publish lease, restore the previous
        // committed publication's pointer objects on any placement that entered
        // pointer mutation so failed publications do not leave half-written
        // pointers installed.
        if entered_pointer_phase {
            if let Err(error) = self
                .restore_previous_publication_pointers(registry.id, &req.publication_id)
                .await
            {
                tracing::warn!(
                    registry_id = registry.id,
                    publication_id = %req.publication_id,
                    error = %error.message(),
                    "restoring previous head pointers after failed publication failed; placements remain fail-closed"
                );
            }
        }
        self.lease.release(registry.id, &lease_token).await;
        self.lease.release(registry.id, &req.publication_id).await;
        self.registry_publication_response(&req.publication_id, true)
            .await
    }

    /// Formats the incarnation-bound publish-lease token for `publication_id`
    /// (`PUB-D1`).
    ///
    /// Uses the publication's recorded creation incarnation while in flight so
    /// every RPC step for that publication shares one deterministic token and
    /// fails closed immediately if a database restore advances
    /// `deployment_incarnation`.
    pub(in crate::service) async fn publication_lease_token(
        &self,
        publication_id: &str,
    ) -> Result<String, RpcError> {
        let incarnation = self
            .db
            .publication_creation_incarnation(publication_id)
            .await
            .map_err(RpcError::internal)?
            .unwrap_or(0);
        aos_hub_db::db::format_incarnation_publish_lease_token(incarnation, publication_id)
            .map_err(RpcError::internal)
    }

    /// Restores the previous committed publication's mutable pointers on every
    /// placement affected by `failed_publication_id` and reinstates their
    /// watermarks once read-after-write verification succeeds (`PUB-P2`).
    ///
    /// When `registry_publication_state.current_publication_id` is `None` (the
    /// failed publication was the registry's first publication), removes any
    /// half-written pointer keys declared by `failed_publication_id`.
    ///
    /// # Errors
    ///
    /// Returns an internal or unavailable error if loading publication metadata
    /// or restoring/verifying pointer bytes on a placement fails.
    pub async fn restore_previous_publication_pointers(
        &self,
        registry_id: i64,
        failed_publication_id: &str,
    ) -> Result<usize, RpcError> {
        let state = self
            .db
            .registry_publication_state(registry_id)
            .await
            .map_err(RpcError::internal)?;
        let prev_pub_id = state.and_then(|record| record.current_publication_id);
        let failed_pointers: Vec<_> = self
            .db
            .registry_publication_upload_objects(failed_publication_id)
            .await
            .map_err(RpcError::internal)?
            .into_iter()
            .filter(|object| object.object_kind == "mutable_pointer")
            .collect();
        let placement_progress = self
            .db
            .registry_publication_placement_records(failed_publication_id)
            .await
            .map_err(RpcError::internal)?;
        let max_bytes = self.effective_complete_upload_bytes().await;

        let Some(prev_id) = prev_pub_id else {
            // No prior committed head: delete any partially written pointer
            // keys from the failed initial publication.
            for progress in placement_progress {
                let Some(placement) = self
                    .db
                    .surface_placement(progress.placement_id)
                    .await
                    .map_err(RpcError::internal)?
                else {
                    continue;
                };
                let writer = self
                    .surface_write
                    .placement_writer(&placement)
                    .await
                    .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                for pointer in &failed_pointers {
                    writer
                        .delete(&pointer.object_key)
                        .await
                        .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                }
            }
            return Ok(0);
        };

        let prev_pointers: Vec<_> = self
            .db
            .registry_publication_upload_objects(&prev_id)
            .await
            .map_err(RpcError::internal)?
            .into_iter()
            .filter(|object| object.object_kind == "mutable_pointer")
            .collect();
        let prev_keys: std::collections::BTreeSet<&str> = prev_pointers
            .iter()
            .map(|object| object.object_key.as_str())
            .collect();

        // Collect sibling placements currently serving `prev_id` as fallback
        // byte sources in case a backup object was not yet stashed on the
        // target placement.
        let sibling_placements: Vec<_> = self
            .db
            .list_surface_placements(aos_hub_db::db::SurfaceTarget::Registry(registry_id))
            .await
            .map_err(RpcError::internal)?
            .into_iter()
            .filter(|placement| {
                placement.mutable_publication_id.as_deref() == Some(prev_id.as_str())
            })
            .collect();

        let mut restored_placements = 0usize;
        for progress in placement_progress {
            let Some(placement) = self
                .db
                .surface_placement(progress.placement_id)
                .await
                .map_err(RpcError::internal)?
            else {
                continue;
            };
            if placement.mutable_publication_id.as_deref() == Some(prev_id.as_str())
                && placement.watermark_pending_publication_id.is_none()
            {
                continue;
            }
            let writer = self
                .surface_write
                .placement_writer(&placement)
                .await
                .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
            let fetch = self
                .surface
                .placement_fetcher(&placement)
                .await
                .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;

            // Remove any brand-new pointer keys written by the failed
            // publication that did not exist in the previous committed head.
            for pointer in &failed_pointers {
                if !prev_keys.contains(pointer.object_key.as_str()) {
                    writer
                        .delete(&pointer.object_key)
                        .await
                        .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                }
            }

            let mut all_restored = true;
            for ptr in &prev_pointers {
                let current = fetch
                    .inventory_evidence(&ptr.object_key)
                    .await
                    .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                let already_exact = current.as_ref().is_some_and(|evidence| {
                    evidence.size == ptr.expected_size
                        && hex::encode(evidence.sha256) == ptr.expected_hash
                });
                if !already_exact {
                    let backup_path = pointer_restore_backup_path(&prev_id, &ptr.object_key);
                    let mut source_bytes = match fetch
                        .fetch_bounded(&backup_path, max_bytes)
                        .await
                        .ok()
                        .flatten()
                    {
                        Some(bytes)
                            if i64::try_from(bytes.len()).ok() == Some(ptr.expected_size)
                                && hex::encode(Sha256::digest(&bytes)) == ptr.expected_hash =>
                        {
                            Some(bytes)
                        }
                        _ => None,
                    };
                    if source_bytes.is_none() {
                        for sibling in &sibling_placements {
                            if sibling.id == placement.id {
                                continue;
                            }
                            if let Ok(sibling_fetch) = self.surface.placement_fetcher(sibling).await
                                && let Ok(Some(bytes)) = sibling_fetch
                                    .fetch_bounded(&ptr.object_key, max_bytes)
                                    .await
                                && i64::try_from(bytes.len()).ok() == Some(ptr.expected_size)
                                && hex::encode(Sha256::digest(&bytes)) == ptr.expected_hash
                            {
                                source_bytes = Some(bytes);
                                break;
                            }
                        }
                    }
                    let Some(restored_bytes) = source_bytes else {
                        all_restored = false;
                        break;
                    };
                    if writer.supports_conditional_write() {
                        let precondition = match current
                            .as_ref()
                            .and_then(|e| e.strong_etag.clone())
                        {
                            Some(etag) => {
                                crate::surface_write::ConditionalWritePrecondition::IfMatch(etag)
                            }
                            None => crate::surface_write::ConditionalWritePrecondition::IfAbsent,
                        };
                        let outcome = writer
                            .write_conditional(&ptr.object_key, &restored_bytes, &precondition)
                            .await
                            .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                        if outcome
                            == crate::surface_write::ConditionalWriteOutcome::PreconditionFailed
                        {
                            all_restored = false;
                            break;
                        }
                    } else {
                        writer
                            .write(&ptr.object_key, &restored_bytes)
                            .await
                            .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                    }
                }

                let verified = fetch
                    .inventory_evidence(&ptr.object_key)
                    .await
                    .map_err(|error| RpcError::Unavailable(format!("{error:#}")))?;
                let Some(evidence) = verified.filter(|evidence| {
                    evidence.size == ptr.expected_size
                        && hex::encode(evidence.sha256) == ptr.expected_hash
                }) else {
                    all_restored = false;
                    break;
                };
                self.db
                    .record_restored_publication_pointer_presence(
                        &prev_id,
                        ptr.surface_object_id,
                        placement.id,
                        &ptr.expected_hash,
                        evidence.size,
                        evidence.strong_etag.as_deref(),
                        clock::now_unix_secs(),
                    )
                    .await
                    .map_err(RpcError::internal)?;
            }

            if all_restored
                && self
                    .db
                    .restore_registry_placement_watermark(
                        registry_id,
                        placement.id,
                        failed_publication_id,
                        &prev_id,
                        clock::now_unix_secs(),
                    )
                    .await
                    .map_err(RpcError::internal)?
            {
                restored_placements += 1;
                for ptr in &prev_pointers {
                    let backup_path = pointer_restore_backup_path(&prev_id, &ptr.object_key);
                    let _ = writer.delete(&backup_path).await;
                }
            }
        }
        Ok(restored_placements)
    }

    async fn cleanup_pointer_restore_backups(&self, publication_id: &str, parent_id: &str) {
        let Ok(parent_pointers) = self.db.registry_publication_upload_objects(parent_id).await
        else {
            return;
        };
        let Ok(placements) = self
            .db
            .registry_publication_placement_records(publication_id)
            .await
        else {
            return;
        };
        for progress in placements {
            let Ok(Some(placement)) = self.db.surface_placement(progress.placement_id).await else {
                continue;
            };
            let Ok(writer) = self.surface_write.placement_writer(&placement).await else {
                continue;
            };
            for ptr in parent_pointers
                .iter()
                .filter(|object| object.object_kind == "mutable_pointer")
            {
                let backup_path = pointer_restore_backup_path(parent_id, &ptr.object_key);
                let _ = writer.delete(&backup_path).await;
            }
        }
    }
}
