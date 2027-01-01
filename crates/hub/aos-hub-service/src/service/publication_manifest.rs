//! Resumable, bounded registry-publication manifest admission.
//!
//! A publication manifest is fixed by a declared object count and canonical
//! digest, then admitted as ordered pages under a durable lease. Sealing reads
//! the durable declarations back, re-derives the digest, and freezes the
//! required placement set atomically. The protocol therefore bounds request
//! memory and SQL work without weakening publication identity or placement
//! consistency.

use super::*;

fn validate_registry_publication_manifest_object(
    object: &pb::RegistryPublicationObjectInput,
    complete_upload_limit: u64,
) -> Result<(), RpcError> {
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
                .min(aos_registry_format::object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES)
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
                .min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES)
        )));
    }
    if keymap::is_git_pack_path(&object.path)
        && object.byte_size as u64
            > complete_upload_limit.min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES)
    {
        return Err(RpcError::invalid(format!(
            "Git pack exceeds the {}-byte whole-upload limit",
            complete_upload_limit.min(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES)
        )));
    }
    if !publication_nar_path_matches_sha256(&object.path, &object.sha256) {
        return Err(RpcError::invalid(
            "publication NAR object path must identify its declared SHA-256",
        ));
    }
    Ok(())
}

pub(crate) fn canonical_registry_publication_manifest_digest(
    objects: &[pb::RegistryPublicationObjectInput],
) -> Result<String, RpcError> {
    let mut paths = BTreeSet::new();
    let mut canonical = Vec::with_capacity(objects.len());
    for object in objects {
        if !paths.insert(object.path.as_str()) {
            return Err(RpcError::invalid("publication paths must be unique"));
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
    // Initial APR registries contain replaceable loose Git encodings but may
    // not have a pack, NAR, or another immutable transport object yet.
    if !canonical.iter().any(|object| object.3 == "mutable_pointer") {
        return Err(RpcError::invalid("publication requires mutable pointers"));
    }
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(&canonical).map_err(RpcError::internal)?,
    )))
}

pub(crate) fn registry_publication_manifest_chunk_digest(
    objects: &[pb::RegistryPublicationObjectInput],
) -> Result<String, RpcError> {
    let canonical = objects
        .iter()
        .map(|object| {
            (
                &object.path,
                &object.sha256,
                object.byte_size,
                &object.kind,
                &object.media_type,
            )
        })
        .collect::<Vec<_>>();
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(&canonical).map_err(RpcError::internal)?,
    )))
}

fn manifest_session_response(
    session: aos_hub_db::db::RegistryPublicationManifestSessionRecord,
) -> Result<pb::RegistryPublicationManifestSession, RpcError> {
    Ok(pb::RegistryPublicationManifestSession {
        publication_id: session.publication_id,
        lease_token: session.lease_token,
        manifest_digest: session.manifest_digest,
        object_count: u32::try_from(session.expected_object_count).map_err(RpcError::internal)?,
        admitted_object_count: u32::try_from(session.admitted_object_count)
            .map_err(RpcError::internal)?,
        next_chunk_index: u32::try_from(session.next_chunk_index).map_err(RpcError::internal)?,
        state: session.state,
        lease_expires_at: session.lease_expires_at.unwrap_or_default(),
    })
}

impl RpcService {
    /// Begins or resumes bounded admission of one publication manifest.
    ///
    /// This metadata-only operation fixes the manifest digest and object count
    /// without placing a multi-megabyte object inventory in one Worker request.
    /// An expired session is reclaimed with a new lease; an exact active
    /// session in `preparing`, or an exact sealed session in `preparing`,
    /// `writing_pointers`, or `ready`, returns its durable continuation cursor.
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error, invalid argument for
    /// malformed metadata, failed precondition for a conflicting generation or
    /// unavailable placement, or internal error on persistence failure.
    pub async fn begin_registry_publication_manifest(
        &self,
        auth: Option<&str>,
        req: pb::BeginRegistryPublicationManifestRequest,
    ) -> Result<pb::RegistryPublicationManifestSession, RpcError> {
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(&req.registry).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;

        if req.generation.is_empty() || req.refs_digest.is_empty() {
            return Err(RpcError::invalid(
                "publication generation and refs digest are required",
            ));
        }
        if req.object_count == 0
            || req.object_count as usize > MAX_REGISTRY_PUBLICATION_OBJECTS
            || req.manifest_digest.len() != 64
            || !req
                .manifest_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RpcError::invalid(format!(
                "publication manifest requires a lowercase SHA-256 and 1..={MAX_REGISTRY_PUBLICATION_OBJECTS} objects"
            )));
        }
        let parent =
            (!req.parent_publication_id.is_empty()).then(|| req.parent_publication_id.clone());
        let default_commit = (!req.default_commit.is_empty()).then(|| req.default_commit.clone());
        let publication_id = if let Some(existing) = self
            .db
            .registry_publication_by_generation(registry.id, &req.generation)
            .await
            .map_err(RpcError::internal)?
        {
            if existing.manifest_digest != req.manifest_digest
                || existing.refs_digest != req.refs_digest
                || existing.default_commit != default_commit
                || existing.parent_publication_id != parent
            {
                return Err(RpcError::FailedPrecondition(
                    "publication generation already exists with different content".into(),
                ));
            }
            if existing.state == "retired" {
                return Err(RpcError::FailedPrecondition(
                    "retired publication generation cannot be resumed".into(),
                ));
            }
            if existing.state == "failed" {
                self.db
                    .retry_failed_registry_publication(
                        &existing.publication_id,
                        clock::now_unix_secs(),
                    )
                    .await
                    .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            }
            existing.publication_id
        } else {
            let publication_id = uuid::Uuid::new_v4().simple().to_string();
            self.db
                .create_registry_publication(&aos_hub_db::db::NewRegistryPublication {
                    publication_id: publication_id.clone(),
                    registry_id: registry.id,
                    generation: req.generation,
                    manifest_digest: req.manifest_digest.clone(),
                    refs_digest: req.refs_digest,
                    default_commit,
                    parent_publication_id: parent,
                })
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            publication_id
        };
        let lease_material = serde_json::to_vec(&(
            &publication_id,
            registry.id,
            &req.manifest_digest,
            req.object_count,
            &claims.sub,
            &claims.owner_kind,
            claims.owner_id,
            claims.owner_incarnation.as_deref(),
        ))
        .map_err(RpcError::internal)?;
        let lease_token = self
            .jwt_keys
            .derive_scoped_lease_token("registry-publication-manifest-lease-v1", &lease_material);
        let session = self
            .db
            .begin_registry_publication_manifest_session(
                &publication_id,
                registry.id,
                &req.manifest_digest,
                i64::from(req.object_count),
                &lease_token,
                clock::now_unix_secs(),
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        manifest_session_response(session)
    }

    /// Appends one ordered, bounded page to a publication manifest session.
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error, invalid argument for
    /// malformed objects or digest, failed precondition for stale ownership or
    /// ordering, or internal error on persistence failure.
    pub async fn append_registry_publication_manifest(
        &self,
        auth: Option<&str>,
        req: pb::AppendRegistryPublicationManifestRequest,
    ) -> Result<pb::RegistryPublicationManifestSession, RpcError> {
        let claims = self.require_claims(auth)?;
        let session = self
            .db
            .registry_publication_manifest_session(&req.publication_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry publication manifest session"))?;
        let registry = self
            .db
            .registry_by_id(session.registry_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry"))?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;
        if req.objects.is_empty()
            || req.objects.len() > aos_hub_db::db::MAX_REGISTRY_MANIFEST_ADMISSION_BATCH
        {
            return Err(RpcError::invalid(format!(
                "publication manifest chunks require 1..={} objects",
                aos_hub_db::db::MAX_REGISTRY_MANIFEST_ADMISSION_BATCH
            )));
        }
        let complete_upload_limit = self.effective_complete_upload_bytes().await as u64;
        let worker_proxy = self.hybrid_delivery
            && self.hybrid_upload_mode == aos_hub_db::hybrid_upload::HybridUploadMode::WorkerProxy;
        for object in &req.objects {
            validate_registry_publication_manifest_object(object, complete_upload_limit)?;
            if worker_proxy {
                aos_hub_api::limits::validate_worker_proxy_object_bytes(
                    &object.path,
                    object.byte_size as u64,
                )
                .map_err(RpcError::FailedPrecondition)?;
            }
        }
        let chunk_digest = registry_publication_manifest_chunk_digest(&req.objects)?;
        if req.chunk_digest != chunk_digest {
            return Err(RpcError::invalid(
                "publication manifest chunk digest does not match its objects",
            ));
        }
        let objects = req
            .objects
            .into_iter()
            .map(|object| aos_hub_db::db::RegistryPublicationManifestObject {
                object_key: object.path,
                expected_hash: object.sha256,
                expected_size: object.byte_size,
                object_kind: object.kind,
            })
            .collect::<Vec<_>>();
        let session = self
            .db
            .append_registry_publication_manifest_chunk(
                &req.publication_id,
                &req.lease_token,
                i64::from(req.chunk_index),
                &chunk_digest,
                &objects,
                clock::now_unix_secs(),
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        manifest_session_response(session)
    }

    /// Seals a complete admitted manifest and exposes its upload inventory.
    ///
    /// Sealing re-derives the canonical digest from durable object declarations
    /// and atomically freezes the required placement set with the session.
    /// Exact retries on a sealed session in `preparing`, `writing_pointers`, or
    /// `ready` return the exact publication view (completing evidence
    /// inheritance while non-ready).
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error, failed precondition
    /// for stale, incomplete, or divergent state, or internal error on
    /// persistence failure.
    pub async fn seal_registry_publication_manifest(
        &self,
        auth: Option<&str>,
        req: pb::SealRegistryPublicationManifestRequest,
    ) -> Result<pb::RegistryPublication, RpcError> {
        let claims = self.require_claims(auth)?;
        let Some(session) = self
            .db
            .registry_publication_manifest_session(&req.publication_id)
            .await
            .map_err(RpcError::internal)?
        else {
            // A committed `ready` publication admitted without a manifest
            // session row still supports idempotent read-back replay when the
            // caller presents the masked (`""`) sealed lease token.
            let publication = self
                .db
                .registry_publication(&req.publication_id)
                .await
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("registry publication manifest session"))?;
            let registry = self
                .db
                .registry_by_id(publication.registry_id)
                .await
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("registry"))?;
            let scope = self.registry_scope(&registry).await?;
            self.require_permission(&claims, Permission::Publish, &scope)
                .await?;
            if publication.state != "ready" {
                return Err(RpcError::not_found("registry publication manifest session"));
            }
            if !req.lease_token.is_empty() {
                return Err(RpcError::FailedPrecondition(
                    "publication manifest lease token is stale".into(),
                ));
            }
            return self
                .registry_publication_response(&req.publication_id, true)
                .await;
        };
        let registry = self
            .db
            .registry_by_id(session.registry_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("registry"))?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;

        if session.state == "sealed" {
            if !req.lease_token.is_empty() && session.lease_token != req.lease_token {
                return Err(RpcError::FailedPrecondition(
                    "publication manifest lease token is stale".into(),
                ));
            }
            let publication = self
                .db
                .registry_publication(&req.publication_id)
                .await
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("registry publication"))?;
            if publication.state == "ready" {
                return self
                    .registry_publication_response(&req.publication_id, true)
                    .await;
            }
            if !matches!(publication.state.as_str(), "preparing" | "writing_pointers") {
                return Err(RpcError::FailedPrecondition(format!(
                    "sealed publication manifest cannot be resumed in state '{}'",
                    publication.state
                )));
            }
            self.db
                .inherit_registry_publication_object_evidence(
                    &req.publication_id,
                    clock::now_unix_secs(),
                )
                .await
                .map_err(RpcError::internal)?;
            return self
                .registry_publication_response(&req.publication_id, true)
                .await;
        }

        let objects = self
            .db
            .registry_publication_upload_objects(&req.publication_id)
            .await
            .map_err(RpcError::internal)?
            .into_iter()
            .map(|object| pb::RegistryPublicationObjectInput {
                media_type: publication_media_type(&object.object_key).into(),
                path: object.object_key,
                sha256: object.expected_hash,
                byte_size: object.expected_size,
                kind: object.object_kind,
            })
            .collect::<Vec<_>>();
        if i64::try_from(objects.len()).map_err(RpcError::internal)?
            != session.expected_object_count
            || canonical_registry_publication_manifest_digest(&objects)? != session.manifest_digest
        {
            return Err(RpcError::FailedPrecondition(
                "admitted publication manifest does not match its declaration".into(),
            ));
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
        self.db
            .seal_registry_publication_manifest_session(
                &req.publication_id,
                &req.lease_token,
                &placements
                    .iter()
                    .map(|placement| placement.id)
                    .collect::<Vec<_>>(),
                clock::now_unix_secs(),
            )
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        self.db
            .inherit_registry_publication_object_evidence(
                &req.publication_id,
                clock::now_unix_secs(),
            )
            .await
            .map_err(RpcError::internal)?;
        self.registry_publication_response(&req.publication_id, true)
            .await
    }

    /// Admits and seals a delta registry publication relative to a committed
    /// `parent_publication_id` in one atomic server-side transaction.
    ///
    /// Unchanged verified rows from `parent_publication_id` are cloned in bulk
    /// SQL; only `added_or_updated_objects` and `removed_paths` cross the wire.
    /// The server computes and verifies the resulting full-inventory canonical
    /// digest against `expected_inventory_digest` before sealing and returns
    /// only the O(changed-objects) upload inventory.
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error, invalid argument for
    /// malformed, duplicate, overlapping, or oversized delta declarations,
    /// failed precondition for a missing/uncommitted/stale parent, digest
    /// mismatch, or conflicting generation, or internal error on persistence
    /// failure.
    pub async fn begin_delta_registry_publication(
        &self,
        auth: Option<&str>,
        req: pb::BeginDeltaRegistryPublicationRequest,
    ) -> Result<pb::BeginDeltaRegistryPublicationResponse, RpcError> {
        let claims = self.require_claims(auth)?;
        let registry = self.registry_or_not_found(&req.registry).await?;
        let scope = self.registry_scope(&registry).await?;
        self.require_permission(&claims, Permission::Publish, &scope)
            .await?;

        if req.parent_publication_id.is_empty() {
            return Err(RpcError::invalid(
                "delta publication requires a committed parent_publication_id",
            ));
        }
        if !req.generation.is_empty()
            && !req.idempotency_key.is_empty()
            && req.generation != req.idempotency_key
        {
            return Err(RpcError::invalid(
                "generation and idempotency_key must match when both are provided",
            ));
        }
        let generation = if !req.generation.is_empty() {
            req.generation
        } else {
            req.idempotency_key
        };
        if generation.is_empty() || req.refs_digest.is_empty() {
            return Err(RpcError::invalid(
                "publication generation (or idempotency_key) and refs_digest are required",
            ));
        }
        if req.expected_inventory_digest.len() != 64
            || !req
                .expected_inventory_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RpcError::invalid(
                "expected_inventory_digest must be a 64-character lowercase SHA-256",
            ));
        }
        let total_delta_ops = req
            .added_or_updated_objects
            .len()
            .saturating_add(req.removed_paths.len());
        if total_delta_ops > MAX_REGISTRY_PUBLICATION_OBJECTS {
            return Err(RpcError::invalid(format!(
                "delta publication exceeds the {MAX_REGISTRY_PUBLICATION_OBJECTS} object limit"
            )));
        }

        let complete_upload_limit = self.effective_complete_upload_bytes().await as u64;
        let worker_proxy = self.hybrid_delivery
            && self.hybrid_upload_mode == aos_hub_db::hybrid_upload::HybridUploadMode::WorkerProxy;
        let mut added_paths = BTreeSet::new();
        let mut added_keys = Vec::with_capacity(req.added_or_updated_objects.len());
        let mut added_objects = Vec::with_capacity(req.added_or_updated_objects.len());
        for object in req.added_or_updated_objects {
            validate_registry_publication_manifest_object(&object, complete_upload_limit)?;
            if worker_proxy {
                aos_hub_api::limits::validate_worker_proxy_object_bytes(
                    &object.path,
                    object.byte_size as u64,
                )
                .map_err(RpcError::FailedPrecondition)?;
            }
            if !added_paths.insert(object.path.clone()) {
                return Err(RpcError::invalid(format!(
                    "duplicate path in added_or_updated_objects: {}",
                    object.path
                )));
            }
            added_keys.push(object.path.clone());
            added_objects.push(aos_hub_db::db::RegistryPublicationManifestObject {
                object_key: object.path,
                expected_hash: object.sha256,
                expected_size: object.byte_size,
                object_kind: object.kind,
            });
        }

        let mut removed_seen = BTreeSet::new();
        for path in &req.removed_paths {
            if !keymap::is_machine_path(path)
                || aos_hub_model::url_guard::validate_http_surface_path(path).is_err()
                || path.len() > MAX_REGISTRY_PUBLICATION_PATH_BYTES
                || path.split('/').count() > MAX_REGISTRY_PUBLICATION_PATH_COMPONENTS
            {
                return Err(RpcError::invalid("delta removed_path is invalid"));
            }
            if !removed_seen.insert(path.as_str()) {
                return Err(RpcError::invalid(format!(
                    "duplicate path in removed_paths: {path}"
                )));
            }
            if added_paths.contains(path.as_str()) {
                return Err(RpcError::invalid(format!(
                    "path appears in both added_or_updated_objects and removed_paths: {path}"
                )));
            }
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

        let publication_id = uuid::Uuid::new_v4().simple().to_string();
        let default_commit = (!req.default_commit.is_empty()).then(|| req.default_commit.clone());
        let lease_material = serde_json::to_vec(&(
            &publication_id,
            registry.id,
            &req.expected_inventory_digest,
            &claims.sub,
            &claims.owner_kind,
            claims.owner_id,
            claims.owner_incarnation.as_deref(),
        ))
        .map_err(RpcError::internal)?;
        let caller_scope_token = self
            .jwt_keys
            .derive_scoped_lease_token("registry-publication-manifest-lease-v1", &lease_material);

        let result = self
            .db
            .begin_delta_registry_publication(&aos_hub_db::db::NewDeltaRegistryPublication {
                publication_id,
                registry_id: registry.id,
                generation,
                refs_digest: req.refs_digest,
                default_commit,
                parent_publication_id: req.parent_publication_id,
                expected_inventory_digest: req.expected_inventory_digest,
                caller_scope_token,
                added_or_updated_objects: added_objects,
                removed_paths: req.removed_paths,
                placement_ids: placements.iter().map(|placement| placement.id).collect(),
                now: clock::now_unix_secs(),
            })
            .await
            .map_err(|error| match error {
                aos_hub_db::db::DeltaPublicationDbError::InvalidInput(msg) => {
                    RpcError::invalid(msg)
                }
                aos_hub_db::db::DeltaPublicationDbError::ParentMismatch(msg)
                | aos_hub_db::db::DeltaPublicationDbError::Conflict(msg) => {
                    RpcError::FailedPrecondition(msg)
                }
                aos_hub_db::db::DeltaPublicationDbError::DigestMismatch { expected, computed } => {
                    RpcError::FailedPrecondition(format!(
                        "delta publication inventory digest mismatch: expected {expected}, computed {computed}"
                    ))
                }
                aos_hub_db::db::DeltaPublicationDbError::Database(err) => RpcError::internal(err),
            })?;

        let publication = self
            .registry_publication_response(&result.publication_id, false)
            .await?;
        let max_complete_upload = self.effective_complete_upload_bytes().await as i64;
        let upload_objects = self
            .db
            .registry_publication_delta_upload_objects(&result.publication_id, &added_keys)
            .await
            .map_err(RpcError::internal)?
            .into_iter()
            .map(|object| pb::RegistryPublicationObject {
                object_id: object.surface_object_id,
                path: object.object_key.clone(),
                sha256: object.expected_hash,
                byte_size: object.expected_size,
                kind: object.object_kind,
                media_type: publication_media_type(&object.object_key).into(),
                upload_url: if object.expected_size <= max_complete_upload {
                    format!(
                        "{}/aos.hub.v1.PublishService/UploadObject/{}/{}",
                        self.external_url.trim_end_matches('/'),
                        result.publication_id,
                        object.surface_object_id
                    )
                } else {
                    Default::default()
                },
                verified: object.verified,
            })
            .collect();

        Ok(pb::BeginDeltaRegistryPublicationResponse {
            publication: Some(publication),
            reused_object_count: u32::try_from(result.reused_object_count)
                .map_err(RpcError::internal)?,
            total_object_count: u32::try_from(result.total_object_count)
                .map_err(RpcError::internal)?,
            upload_objects,
        })
    }
}
