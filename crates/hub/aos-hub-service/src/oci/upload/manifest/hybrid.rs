//! Worker-local manifest staging with Native-owned quota and graph admission.
//!
//! Preflight reserves the entire bounded byte identity and cleanup address in
//! SQL before the Worker writes R2. Completion carries an empty closed control;
//! independently authenticated stored-read metadata supplies the graph. Original
//! manifest and config bytes remain storage-local.

use aos_hub_db::oci_projection::manifest_original_digest;
use aos_oci_types::{ManifestReference, Sha256Digest};
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use uuid::Uuid;

use super::{manifest_invalid, now, unavailable_response, RpcService, MAX_MANIFEST_BYTES};
use crate::oci::upload::exact_upload_placement;
use crate::oci::upload::UPLOAD_SESSION_SECONDS;
use aos_hub_db::db::AppendOciUploadChunk;
use aos_hub_db::db::BeginOciUpload;
use aos_hub_db::db::OciRepositoryRecord;
use aos_hub_db::db::OciUploadChunkRecord;
use aos_hub_db::db::OciUploadRecord;
use aos_hub_db::db::RegistryRecord;
use aos_hub_db::db::SurfacePlacementRecord;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_db::hybrid_ingress::HybridOciManifestAdmission;
use aos_hub_db::hybrid_ingress::HybridOciManifestCompletion;
use aos_hub_db::hybrid_ingress::HybridOciManifestPreflight;
use aos_hub_db::hybrid_ingress::HYBRID_OCI_MANIFEST_UPLOAD_QUERY;

#[cfg(test)]
mod tests;

impl RpcService {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::oci::upload) async fn serve_hybrid_manifest(
        &self,
        registry: &RegistryRecord,
        repository: &OciRepositoryRecord,
        owner: String,
        authority: &str,
        reference: ManifestReference,
        headers: HeaderMap,
        query: Option<&str>,
        body: Body,
        phase: &str,
    ) -> Response {
        let authenticated = match super::authority::HybridManifestAuthority::resolve(
            self, registry, repository, authority, &headers,
        )
        .await
        {
            Ok(authenticated) => authenticated,
            Err(response) => return response,
        };
        match phase {
            "authorize" => {
                if !matches!(private_manifest_upload(query), Ok(None)) {
                    return manifest_invalid("manifest authorization has a private upload query");
                }
                // No body or SQL reservation is needed to check the original
                // current actor before the Worker consumes its raw document.
                if let Err(response) = authenticated.recheck(self, registry, repository).await {
                    return response;
                }
                let external = match self.hybrid_external_oci_writer(registry).await {
                    Ok(external) => external,
                    Err(response) => return response,
                };
                if let Err(response) = authenticated.recheck(self, registry, repository).await {
                    return response;
                }
                let mut response = StatusCode::NO_CONTENT.into_response();
                response.headers_mut().insert(
                    "x-aos-oci-writer-kind",
                    axum::http::HeaderValue::from_static(if external {
                        "external"
                    } else {
                        "managed"
                    }),
                );
                response
            }
            "preflight" => {
                if !matches!(private_manifest_upload(query), Ok(None)) {
                    return manifest_invalid("manifest preflight has a private upload query");
                }
                let request = to_bytes(body, 2048).await.ok().and_then(|bytes| {
                    serde_json::from_slice::<HybridOciManifestPreflight>(&bytes).ok()
                });
                let Some(request) = request else {
                    return manifest_invalid("manifest preflight identity is invalid");
                };
                match self
                    .reserve_hybrid_manifest_authorized(
                        registry,
                        repository,
                        &owner,
                        &reference,
                        request,
                        authenticated.expires_at(),
                        Some(&authenticated),
                    )
                    .await
                {
                    Ok(admission) => {
                        if let Err(response) =
                            authenticated.recheck(self, registry, repository).await
                        {
                            // An admitted SQL reservation remains retained for
                            // exact cleanup; no Worker PUT is granted here.
                            return response;
                        }
                        axum::Json(admission).into_response()
                    }
                    Err(response) => response,
                }
            }
            "complete" => {
                let upload_id = match private_manifest_upload(query) {
                    Ok(Some(upload_id)) => upload_id,
                    _ => return manifest_invalid("manifest completion reservation is invalid"),
                };
                let completion = to_bytes(body, 128).await.ok().and_then(|bytes| {
                    serde_json::from_slice::<HybridOciManifestCompletion>(&bytes).ok()
                });
                if completion.is_none() {
                    return manifest_invalid(
                        "manifest completion requires closed metadata, not original bytes",
                    );
                }
                self.complete_hybrid_manifest(
                    registry,
                    repository,
                    owner,
                    reference,
                    headers,
                    &upload_id,
                    authenticated,
                )
                .await
            }
            _ => manifest_invalid("manifest upload phase is invalid"),
        }
    }

    #[cfg(test)]
    async fn reserve_hybrid_manifest(
        &self,
        registry: &RegistryRecord,
        repository: &OciRepositoryRecord,
        owner: &str,
        reference: &ManifestReference,
        request: HybridOciManifestPreflight,
    ) -> Result<HybridOciManifestAdmission, Response> {
        self.reserve_hybrid_manifest_authorized(
            registry,
            repository,
            owner,
            reference,
            request,
            now() + UPLOAD_SESSION_SECONDS,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::result_large_err)]
    async fn reserve_hybrid_manifest_authorized(
        &self,
        registry: &RegistryRecord,
        repository: &OciRepositoryRecord,
        owner: &str,
        reference: &ManifestReference,
        request: HybridOciManifestPreflight,
        actor_expires_at: i64,
        authenticated: Option<&super::authority::HybridManifestAuthority>,
    ) -> Result<HybridOciManifestAdmission, Response> {
        if !request.media_type.is_image_manifest() && !request.media_type.is_image_index() {
            return Err(manifest_invalid(
                "manifest preflight media type is unsupported",
            ));
        }
        let size = request.sha256_state.total_bytes;
        if size == 0 || size > MAX_MANIFEST_BYTES as u64 {
            return Err(manifest_invalid("manifest size is outside the 4 MiB limit"));
        }
        let digest = request
            .sha256_state
            .final_digest()
            .map_err(|_| manifest_invalid("manifest digest state is invalid"))?;
        if matches!(reference, ManifestReference::Digest(expected) if *expected != digest) {
            return Err(crate::oci::distribution_error_response(
                StatusCode::BAD_REQUEST,
                crate::oci::DistributionErrorCode::DigestInvalid,
                "manifest digest reference does not match the request body",
                None,
                false,
            ));
        }
        let placement = self
            .effective_surface_writer(SurfaceTarget::Registry(registry.id))
            .await
            .map_err(|_| unavailable_response("registry writer is unavailable", false))?;
        let revision = self
            .db
            .placement_publication_write_revision(placement.id)
            .await
            .map_err(|_| unavailable_response("registry write revision is unavailable", false))?
            .ok_or_else(|| unavailable_response("registry writer is not authorized", false))?;
        let binding = self
            .db
            .binding(placement.binding_id)
            .await
            .map_err(|_| unavailable_response("registry binding is unavailable", false))?
            .ok_or_else(|| unavailable_response("registry binding is unavailable", false))?;
        let external = !binding.is_instance_default && matches!(binding.kind.as_str(), "s3" | "r2");
        if (!binding.is_instance_default || binding.kind != "deployment_r2") && !external {
            return Err(unavailable_response(
                "hybrid manifest writer is unsupported",
                false,
            ));
        }
        if external && authenticated.is_none() {
            return Err(unavailable_response(
                "external manifest requires its actual current OCI actor",
                false,
            ));
        }

        let current = now();
        let mut managed_effect = if external {
            None
        } else {
            self.surface_write
                .oci_document_effect(&placement, None)
                .await
                .map_err(|_| {
                    unavailable_response("manifest effect acceptance is unavailable", false)
                })?
        };
        if (external && request.managed_effect.is_some())
            || (!external && (managed_effect.is_none() || managed_effect != request.managed_effect))
        {
            return Err(unavailable_response(
                "manifest effect original is unavailable or changed",
                false,
            ));
        }
        if let Some(effect) = &mut managed_effect {
            effect.expires_at =
                effect
                    .expires_at
                    .min(u64::try_from(actor_expires_at).map_err(|_| {
                        unavailable_response("manifest actor cutoff is invalid", false)
                    })?)
                    .min(
                        u64::try_from(current + UPLOAD_SESSION_SECONDS).map_err(|_| {
                            unavailable_response("manifest upload cutoff is invalid", false)
                        })?,
                    );
            effect
                .check(
                    u64::try_from(current).map_err(|_| {
                        unavailable_response("manifest current time is invalid", false)
                    })?,
                )
                .map_err(|_| unavailable_response("manifest effect permission expired", false))?;
        }

        let authority = self
            .db
            .surface_write_authority(SurfaceTarget::Registry(registry.id))
            .await
            .map_err(|_| unavailable_response("manifest write authority is unavailable", false))?
            .ok_or_else(|| unavailable_response("manifest write authority is absent", false))?;
        let original_digest = manifest_original_digest(
            registry.id,
            repository.id,
            owner,
            reference,
            request.media_type,
            &placement,
            &binding,
            revision.revision,
            &authority,
            managed_effect.as_ref(),
        )
        .map_err(|_| unavailable_response("manifest original could not be retained", false))?;
        let allocation = BeginOciUpload {
            registry_id: registry.id,
            repository_id: repository.id,
            publication_id: None,
            writer_id: owner.to_string(),
            token_id: owner.to_string(),
            idempotency_key: format!(
                "manifest-hybrid-{original_digest}-{}",
                Uuid::new_v4().simple()
            ),
            expected_digest: Some(digest),
            expected_size: Some(size),
            maximum_size: MAX_MANIFEST_BYTES as u64,
            now: current,
            expires_at: managed_effect
                .as_ref()
                .map_or(current + UPLOAD_SESSION_SECONDS, |effect| {
                    effect.expires_at as i64
                }),
        };
        let upload = if external {
            let authenticated = authenticated.ok_or_else(|| unavailable_response("external manifest actor absent", false))?;
            let writer = aos_hub_db::storage_authority::external_object::oci::OciWriterOriginal::from_registry_records(
                registry.id, &placement, &binding, &revision, &authority)
                .map_err(|_| unavailable_response("external manifest writer unavailable", false))?;
            let mut current = authenticated.statements(self, registry, repository).await?;
            current.extend(self.db.external_oci_writer_statements(registry.id, &placement, &writer)
                .map_err(|_| unavailable_response("external manifest writer unavailable", false))?);
            self.db.begin_oci_upload_checked(&allocation, current).await
        } else {
            self.db.begin_oci_upload(&allocation).await
        }.map_err(|_| unavailable_response("manifest quota could not be reserved", false))?;
        let staging_object_key = format!(
            "oci/uploads/{}/chunks/0-{}-{}",
            upload.id,
            Uuid::new_v4().simple(),
            digest.encoded()
        );
        // Reserve bytes and the exact cleanup address before any provider IO.
        // This is not canonical object evidence: completion must independently
        // verify R2 and the closed graph before publishing anything.
        let reserved = self
            .db
            .append_oci_upload_chunk(&AppendOciUploadChunk {
                upload_id: upload.id.clone(),
                writer_id: owner.to_string(),
                token_id: owner.to_string(),
                expected_resource_version: upload.resource_version,
                staging_placement_id: placement.id,
                staging_placement_resource_version: placement.resource_version,
                staging_binding_id: revision.binding_id,
                staging_binding_write_revision: revision.revision,
                chunk: OciUploadChunkRecord {
                    ordinal: 0,
                    byte_offset: 0,
                    byte_size: size,
                    digest,
                    staging_object_key: staging_object_key.clone(),
                    created_at: current,
                },
                next_sha256: request.sha256_state,
                now: current,
            })
            .await;
        let reserved = match reserved {
            Ok(reserved) => reserved,
            Err(_) => {
                // A lost commit acknowledgement may leave the reservation live.
                // No Worker PUT has been admitted yet; expiry recovers that state.
                let _ = self
                    .db
                    .cancel_oci_upload(&upload.id, owner, owner, upload.resource_version, now())
                    .await;
                return Err(unavailable_response(
                    "manifest staging reservation failed",
                    false,
                ));
            }
        };
        let external = if external {
            use aos_hub_db::storage_authority::external_object::oci::admission::ExternalOciStagePreparation;
            use aos_hub_db::storage_authority::external_object::oci::OciBytes;
            use aos_hub_db::storage_authority::external_object::oci::OciUploadOriginal;
            use aos_hub_db::storage_authority::external_object::oci::OciWriterOriginal;
            let authenticated = authenticated
                .ok_or_else(|| unavailable_response("external OCI actor missing", false))?;
            let writer = OciWriterOriginal::from_records(
                &OciUploadOriginal::from_record(&reserved).map_err(|_| {
                    unavailable_response("external OCI upload original invalid", false)
                })?,
                &placement,
                &binding,
                &revision,
                &authority,
            )
            .map_err(|_| unavailable_response("external OCI writer is not current", false))?;
            let iam = authenticated.statements(self, registry, repository).await?;
            let reserved = self
                .db
                .reserve_external_oci_staging(
                    &reserved,
                    &placement,
                    &writer,
                    iam,
                    authenticated.expires_at(),
                    now(),
                )
                .await
                .map_err(|_| {
                    unavailable_response("external OCI current writer reservation refused", false)
                })?;
            let actor = authenticated
                .external_original()
                .map_err(|_| unavailable_response("external OCI current actor invalid", false))?;
            let preparation = ExternalOciStagePreparation {
                upload: reserved,
                actor,
                writer,
                staging_key: staging_object_key.clone(),
                ordinal: 0,
                offset: 0,
                prior_sha256: aos_hub_db::db::OciSha256State::initial(),
                maximum_bytes: size,
                expected: Some(OciBytes {
                    sha256: digest.encoded(),
                    size,
                }),
            };
            let permit = self
                .surface_write
                .prepare_external_oci_stage(&preparation)
                .await
                .map_err(|_| {
                    unavailable_response(
                        "external OCI workflow qualification is unavailable",
                        false,
                    )
                })?;
            authenticated.recheck(self, registry, repository).await?;
            if let Ok(actor) = authenticated.external_original() {
                super::super::observations::external_admission("manifest", &permit, &actor);
            }
            Some(permit)
        } else {
            None
        };
        Ok(HybridOciManifestAdmission {
            managed_effect,
            external,
            original_digest,
            upload_id: upload.id,
            placement_prefix: placement.prefix,
            staging_object_key,
            byte_size: size,
            sha256: digest.encoded().to_string(),
        })
    }

    #[allow(clippy::result_large_err)]
    async fn load_hybrid_manifest_staging(
        &self,
        repository: &OciRepositoryRecord,
        owner: &str,
        upload_id: &str,
        digest: Sha256Digest,
        size: usize,
    ) -> Result<
        (
            SurfacePlacementRecord,
            OciUploadRecord,
            Vec<OciUploadChunkRecord>,
        ),
        Response,
    > {
        let upload = self
            .db
            .hybrid_oci_manifest_upload(upload_id, owner, now())
            .await
            .map_err(|_| unavailable_response("manifest reservation is unavailable", false))?
            .ok_or_else(|| manifest_invalid("manifest reservation is absent or expired"))?;
        if upload.registry_id != repository.registry_id
            || upload.repository_id != repository.id
            || upload.expected_digest != Some(digest)
            || upload.expected_size != Some(size as u64)
            || upload.uploaded_size != size as u64
            || upload.sha256.final_digest().ok() != Some(digest)
        {
            return Err(manifest_invalid(
                "manifest body differs from its reservation",
            ));
        }
        let chunks =
            self.db.oci_upload_chunks(upload_id).await.map_err(|_| {
                unavailable_response("manifest staging identity is unavailable", false)
            })?;
        if chunks.len() != 1 || chunks[0].digest != digest || chunks[0].byte_size != size as u64 {
            return Err(manifest_invalid("manifest staging identity is invalid"));
        }
        let (placement, _) = exact_upload_placement(
            &self.db,
            upload.registry_id,
            upload.staging_placement_id,
            upload.staging_binding_id,
            upload.staging_binding_write_revision,
        )
        .await
        .map_err(|_| unavailable_response("frozen manifest writer is unavailable", false))?;
        if upload.staging_placement_resource_version != Some(placement.resource_version) {
            return Err(unavailable_response(
                "manifest staging placement changed",
                false,
            ));
        }
        Ok((placement, upload, chunks))
    }

    #[cfg(test)]
    async fn verified_hybrid_manifest_staging(
        &self,
        repository: &OciRepositoryRecord,
        owner: &str,
        upload_id: &str,
        digest: Sha256Digest,
        size: usize,
    ) -> Result<
        (
            SurfacePlacementRecord,
            OciUploadRecord,
            Vec<OciUploadChunkRecord>,
        ),
        Response,
    > {
        let (placement, upload, chunks) = self
            .load_hybrid_manifest_staging(repository, owner, upload_id, digest, size)
            .await?;
        let fetcher = self
            .surface
            .placement_fetcher(&placement)
            .await
            .map_err(|_| unavailable_response("manifest storage unavailable", false))?;
        let evidence = fetcher
            .inventory_evidence_bounded(&chunks[0].staging_object_key, size as u64)
            .await
            .map_err(|_| unavailable_response("manifest storage evidence unavailable", false))?
            .ok_or_else(|| unavailable_response("manifest storage absent", false))?;
        if evidence.size != size as i64 || evidence.sha256 != *digest.as_bytes() {
            return Err(manifest_invalid(
                "manifest staging differs from its original",
            ));
        }
        Ok((placement, upload, chunks))
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_hybrid_manifest(
        &self,
        registry: &RegistryRecord,
        repository: &OciRepositoryRecord,
        owner: String,
        reference: ManifestReference,
        headers: HeaderMap,
        upload_id: &str,
        authority: super::authority::HybridManifestAuthority,
    ) -> Response {
        let media_type = match super::manifest_content_type(&headers) {
            Ok(media_type) => media_type,
            Err(message) => return manifest_invalid(message),
        };
        let upload = match self
            .db
            .hybrid_oci_manifest_upload(upload_id, &owner, now())
            .await
        {
            Ok(Some(upload)) => upload,
            _ => return manifest_invalid("manifest reservation is absent or expired"),
        };
        let (Some(digest), Some(size)) = (upload.expected_digest, upload.expected_size) else {
            return manifest_invalid("manifest reservation has no exact byte identity");
        };
        let (placement, upload, chunks) = match self
            .load_hybrid_manifest_staging(repository, &owner, upload_id, digest, size as usize)
            .await
        {
            Ok(staged) => staged,
            Err(response) => return response,
        };
        let binding = match self.db.binding(placement.binding_id).await {
            Ok(Some(binding)) => binding,
            _ => return unavailable_response("manifest binding is unavailable", false),
        };
        let current_authority = match self
            .db
            .surface_write_authority(SurfaceTarget::Registry(registry.id))
            .await
        {
            Ok(Some(authority)) => authority,
            _ => return unavailable_response("manifest write authority is unavailable", false),
        };
        let external_writer =
            !binding.is_instance_default && matches!(binding.kind.as_str(), "s3" | "r2");
        let managed_effect = if external_writer {
            None
        } else {
            match self
                .surface_write
                .oci_document_effect(&placement, u64::try_from(upload.expires_at).ok())
                .await
            {
                Ok(Some(effect)) => Some(effect),
                _ => {
                    return unavailable_response(
                        "manifest original effect acceptance is unavailable",
                        false,
                    );
                }
            }
        };
        let original_digest = match manifest_original_digest(
            registry.id,
            repository.id,
            &owner,
            &reference,
            media_type,
            &placement,
            &binding,
            upload.staging_binding_write_revision.unwrap_or(0),
            &current_authority,
            managed_effect.as_ref(),
        ) {
            Ok(digest) => digest,
            Err(_) => return unavailable_response("manifest original is invalid", false),
        };
        if self
            .db
            .hybrid_oci_manifest_original_digest(upload_id, &owner)
            .await
            .ok()
            .flatten()
            .as_deref()
            != Some(original_digest.as_str())
        {
            return manifest_invalid(
                "manifest target, actor, reference or writer differs from its original",
            );
        }
        let admission = HybridOciManifestAdmission {
            managed_effect,
            external: None,
            original_digest,
            upload_id: upload.id.clone(),
            placement_prefix: placement.prefix.clone(),
            staging_object_key: chunks[0].staging_object_key.clone(),
            byte_size: size,
            sha256: digest.encoded().to_string(),
        };
        let descriptor = aos_oci_types::Descriptor {
            media_type,
            digest,
            size,
            urls: Vec::new(),
            annotations: aos_oci_types::Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        };
        let fetcher = match self.surface.placement_fetcher(&placement).await {
            Ok(fetcher) => fetcher,
            Err(_) => {
                return unavailable_response("manifest projection reader is unavailable", false);
            }
        };
        let projection_path = if upload.state == "complete" {
            if upload.final_digest != Some(digest)
                || upload.materialization_placement_id != Some(placement.id)
                || upload.materialization_placement_resource_version
                    != Some(placement.resource_version)
                || upload.materialization_binding_id != Some(placement.binding_id)
                || upload.materialization_binding_write_revision
                    != upload.staging_binding_write_revision
            {
                return manifest_invalid(
                    "completed manifest differs from its original materialization",
                );
            }
            aos_hub_db::db::oci_blob_object_key(digest)
        } else {
            admission.staging_object_key.clone()
        };
        let proof = match fetcher
            .oci_document_projection(&projection_path, &descriptor, Some(&admission))
            .await
        {
            Ok(Some(document)) => document,
            _ => {
                return unavailable_response(
                    "exact stored manifest projection could not be verified",
                    false,
                );
            }
        };
        let document = match proof.check(&descriptor, now()) {
            Ok(document) => document.clone(),
            Err(_) => return unavailable_response("stored manifest proof expired", false),
        };
        if document.validate(media_type).is_err() {
            return manifest_invalid("stored manifest projection is invalid");
        }
        let root = super::document_descriptor(media_type, digest, size, &document);
        self.finish_manifest_graph(
            registry,
            repository,
            owner,
            reference,
            root,
            document,
            placement,
            upload,
            chunks,
            vec![proof],
            Some(authority),
        )
        .await
    }
}

#[allow(clippy::result_large_err)]
fn private_manifest_upload(query: Option<&str>) -> Result<Option<String>, Response> {
    let values: Vec<(String, String)> = serde_urlencoded::from_str(query.unwrap_or_default())
        .map_err(|_| manifest_invalid("manifest query is invalid"))?;
    let mut ids = values
        .into_iter()
        .filter(|(key, _)| key == HYBRID_OCI_MANIFEST_UPLOAD_QUERY)
        .map(|(_, value)| value);
    let Some(id) = ids.next() else {
        return Ok(None);
    };
    if ids.next().is_some()
        || id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(manifest_invalid("manifest upload identity is invalid"));
    }
    Ok(Some(id))
}
