//! Existing publication phase and placement barriers shared by direct admission.

use super::*;

impl RpcService {
    /// Prepares an authorized publication object and returns its exact required placements.
    ///
    /// The caller first verifies current publish permission for the registry.
    /// Pointer writes retain the ordinary lease and immutable-object barrier.
    ///
    /// # Errors
    /// Returns an error for a closed phase, incomplete dependencies, lease conflict,
    /// stale publication watermark or missing required placement.
    pub async fn prepare_direct_publication_upload(
        &self,
        publication: &aos_hub_db::db::RegistryPublicationRecord,
        registry: &aos_hub_db::db::RegistryRecord,
        object: &aos_hub_db::db::RegistryPublicationUploadObjectRecord,
    ) -> Result<Vec<aos_hub_db::db::SurfacePlacementRecord>, RpcError> {
        self.prepare_registry_publication_object_upload(publication, registry, object)
            .await?;
        self.prepare_registry_publication_upload_placements(
            &publication.publication_id,
            &object.object_kind,
        )
        .await
    }

    /// Prepares the publication-wide phase, lease, and required placements for
    /// one `(publication_id, object_kind)` pair without per-object accounting.
    ///
    /// Callers sharing this result across items of one request invocation must
    /// still independently verify current actor, org, IAM permission, manifest
    /// identity, and per-object accounting eligibility for every item.
    ///
    /// # Errors
    /// Returns an error for a closed phase, incomplete dependencies, lease conflict,
    /// stale publication watermark or missing required placement.
    pub async fn prepare_direct_publication_phase_placements(
        &self,
        publication: &aos_hub_db::db::RegistryPublicationRecord,
        registry: &aos_hub_db::db::RegistryRecord,
        object_kind: &str,
    ) -> Result<Vec<aos_hub_db::db::SurfacePlacementRecord>, RpcError> {
        self.prepare_registry_publication_phase(publication, registry, object_kind)
            .await?;
        self.prepare_registry_publication_upload_placements(
            &publication.publication_id,
            object_kind,
        )
        .await
    }
}
