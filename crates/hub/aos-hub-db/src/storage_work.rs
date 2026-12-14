//! Bounded, authenticated storage work issued by a hybrid Native Hub.
//!
//! Plans name one frozen placement and one object-store operation. The Worker
//! verifies the exact request bytes before parsing the plan, then executes
//! beside storage and returns a bounded semantic result. SQL decisions remain
//! with Native.

use aos_core::digest::encode_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Internal Worker route for Native-issued storage work.
pub const STORAGE_WORK_PATH: &str = "/_internal/storage/v1/execute";
/// Internal capability route used before a Native hybrid origin becomes ready.
pub const STORAGE_CAPABILITIES_PATH: &str = "/_internal/storage/v1/capabilities";
/// Fixed authenticated challenge for the storage executor capability route.
pub const STORAGE_CAPABILITIES_CHALLENGE: &[u8] = b"aos-storage-capabilities-v1";
/// Header authenticating the exact JSON request body.
pub const STORAGE_WORK_SIGNATURE_HEADER: &str = "x-aos-storage-work-signature";
/// Maximum accepted JSON plan size.
pub const MAX_PLAN_BYTES: usize = 1024 * 1024;
// Provider multipart tags are opaque and can exceed an MD5-sized ETag.
const MAX_MULTIPART_PART_ETAG_BYTES: usize = 1024;
/// Maximum semantic response size sent back to Native.
pub const MAX_RESULT_BYTES: usize = 256 * 1024;
/// Maximum canonical documentation query output plus its fixed result envelope.
/// All other operations retain [`MAX_RESULT_BYTES`]; NAR bytes stay at storage.
pub const MAX_DOCUMENTATION_CONTENT_RESULT_BYTES: usize =
    aos_module_docs::MAX_DOCUMENT_BYTES.div_ceil(3) * 4 + 1024;
/// Maximum full-object verification size in the streaming R2 executor.
pub const MAX_VERIFY_SOURCE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum decoded Git object content returned by one storage-local inspection.
pub const MAX_GIT_INSPECTION_CONTENT_BYTES: usize = 128 * 1024;
/// Maximum Git objects admitted in one storage-local inspection plan.
pub const MAX_GIT_INSPECTION_BATCH: usize = 8;
/// Maximum signed registry metadata returned across the cloud boundary.
pub const MAX_METADATA_BYTES: usize = 128 * 1024;
/// Maximum metadata paths admitted in one storage-local inspection batch.
pub const MAX_METADATA_INSPECTION_BATCH: usize = 32;
/// Maximum OCI blob range returned for legacy layer metadata inspection.
pub const MAX_OCI_RANGE_BYTES: usize = 128 * 1024;
/// Maximum OCI bytes hashed beside storage in one resumable inventory step.
pub const MAX_OCI_HASH_RANGE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum staged chunks admitted in one storage-local OCI composition.
pub const MAX_OCI_COMPOSE_CHUNKS: usize = 4096;
/// Maximum canonical OCI blob accepted by the Hub upload contract.
pub const MAX_OCI_COMPOSE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum documentation index fields returned in one storage work page.
pub const MAX_DOCUMENTATION_PAGE_BYTES: usize = 128 * 1024;
/// Maximum rows admitted from one canonical package document.
pub const MAX_DOCUMENTATION_ROWS: usize = 100_000;

/// Exact storage executor features required by the first hybrid protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCapabilities {
    /// Supported storage-work protocol version.
    pub version: u8,
    /// Deployment identity shared with the Native Hub.
    pub deployment_id: String,
    /// Physical binding resolved by this executor.
    pub binding_kind: String,
    /// Immutable console bundle identity served by this Worker.
    ///
    /// Storage-only clients may accept older executors without this field.
    /// Hybrid website serving requires the Native bundle's exact identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_asset_version: Option<String>,
    /// Requires provider upload versions before new guarded R2 GC dispatch.
    #[serde(default)]
    pub r2_gc_incarnation_v1: bool,
    /// Closed operation names accepted by this executor.
    pub operations: Vec<String>,
    /// Maximum bytes returned in one semantic result.
    pub max_result_bytes: usize,
    /// Maximum source bytes read for one streaming verification.
    pub max_verify_source_bytes: u64,
}

pub mod binding_custody;
mod binding_snapshot;
mod frozen_cleanup;
pub mod live_metadata_batch;
mod metadata_batch;
pub mod prepared_control;
pub mod protected_inspection;

pub use frozen_cleanup::{
    MAX_FROZEN_CLEANUP_BYTES, STORAGE_FROZEN_CLEANUP_PATH, StorageFrozenCleanupAccess,
    StorageFrozenCleanupHeadResult, StorageFrozenCleanupOperation, StorageFrozenCleanupRequest,
};

pub use metadata_batch::{
    StorageMetadataDocument, StorageMetadataObject, StorageMetadataPage, paged_metadata_result,
};

pub use binding_snapshot::{
    MAX_BINDING_CONTROL_BYTES, MAX_CREDENTIAL_PROBE_BYTES, STORAGE_BINDING_CONTROL_PATH,
    STORAGE_CREDENTIAL_PROBE_FAILURE_STAGES, STORAGE_CREDENTIAL_PROBE_PATH,
    StorageBindingAcknowledgement, StorageBindingControl, StorageBindingPublication,
    StorageBindingSnapshot, StorageCredentialMaterial, StorageCredentialProbeRequest,
    StorageCredentialReference, StorageCredentialSelector,
};

/// One frozen staged object consumed by an OCI blob composition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageOciChunkSource {
    /// Surface-relative key written during the upload session.
    pub path: String,
    /// Exact SQL-committed length of this staging object.
    pub size: u64,
    /// Lowercase SHA-256 of the complete staged object.
    pub sha256: String,
}

const MAX_PLAN_LIFETIME_SECONDS: i64 = 30;

fn deserialize_explicit_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// The exact storage operation admitted by one plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum StorageWorkOperation {
    /// Reads up to 32 fresh metadata paths under one exact source selection.
    InspectMirrorLiveMetadataBatch {
        /// Ordered immutable per-path selectors with identical authority pins.
        targets: Vec<crate::hybrid_ingress::live::HybridLiveDeliveryTarget>,
    },
    /// Reads fresh bounded pointer metadata without a Native upstream body fetch.
    InspectMirrorLiveMetadata {
        /// Exact current SQL upstream selection; only the metadata class is admitted.
        target: crate::hybrid_ingress::live::HybridLiveDeliveryTarget,
    },
    /// Answers exact OID membership from one complete verified semantic catalogue.
    InspectMirrorMembership {
        /// Approved immutable source and bounded metadata-only predicate.
        query: crate::mirror_membership::MirrorMembershipQuery,
    },
    /// Enumerates a verified upstream tree through source-bound semantic pages.
    InspectMirrorTreeInventory {
        /// Exact upstream, tree and contiguous continuation.
        query: crate::mirror_tree_inventory::MirrorTreeInventoryQuery,
    },
    /// Returns bounded named tree rows from a fully verified stored Git pair.
    FilterStoredGitPackTree {
        /// Exact source and closed name/cursor predicate.
        query: crate::mirror_inspection::MirrorPackTreeQuery,
    },
    /// Advances independent objects through one actual bounded control exchange.
    MirrorTransferBatch {
        /// Exact originals and their independently ordered next phases.
        items: Vec<crate::mirror_batch::MirrorBatchItem>,
    },
    /// Verifies an approved immutable upstream pair beside storage.
    InspectMirrorPack {
        /// Exact Native source selection and bounded decoded query.
        inspection: crate::mirror_inspection::MirrorPackInspection,
    },
    /// Selects decoded Git content from one canonical stored pack/index pair.
    InspectStoredGitPack {
        /// Exact canonical index path under the selected placement.
        index_path: String,
        /// Strictly ordered bounded OIDs and content ranges.
        selections: Vec<crate::mirror_inspection::MirrorPackSelection>,
        /// Current qualified managed provider and workflow commitment.
        protected_profile_digest: String,
    },
    /// Advances one retained mirror original on its independently admitted writer.
    MirrorTransfer {
        /// Immutable Native-selected source and destination pins.
        original: crate::mirror_work::MirrorOriginal,
        /// Bounded phase admitted by this fresh control.
        step: crate::mirror_work::MirrorStep,
    },
    /// Reads provider metadata without transferring the body.
    Head {
        /// Surface-relative object path.
        path: String,
    },
    /// Lists one bounded provider page under the placement prefix.
    ListPage {
        /// Surface-relative listing prefix, possibly empty.
        prefix: String,
        /// Opaque provider continuation from a prior result.
        cursor: Option<String>,
        /// Maximum objects returned on this page.
        limit: usize,
    },
    /// Hashes one complete object beside storage and returns its digest.
    InspectSha256 {
        /// Surface-relative object path.
        path: String,
        /// Expected digest, or `None` when taking inventory evidence.
        expected_sha256: Option<String>,
        /// Maximum source bytes the executor may read.
        max_source_bytes: u64,
    },
    /// Extracts one Git object from its fixed shard or canonical loose path.
    InspectGitObject {
        /// Lowercase SHA-256 Git object identifier.
        oid: String,
    },
    /// Extracts a bounded ordered batch of Git objects beside storage.
    InspectGitObjects {
        /// Strictly increasing canonical SHA-256 Git object identifiers.
        oids: Vec<String>,
    },
    /// Selects exact named entries from one verified tree without returning its bytes.
    FilterGitTreeEntries {
        /// Canonical SHA-256 identity of the source tree.
        oid: String,
        /// Strictly ordered exact component names, including explicit absent selections.
        names: Vec<String>,
        /// Continuation bound to the original predicate and observed source.
        cursor: Option<crate::tree_projection::GitTreeCursor>,
    },
    /// Reads one bounded signed registry metadata document beside storage.
    InspectMetadata {
        /// Surface-relative metadata path from the closed admitted set.
        path: String,
    },
    /// Reads a bounded page from an ordered batch of signed metadata paths.
    InspectMetadataObjects {
        /// Strictly increasing surface-relative paths from the admitted set.
        paths: Vec<String>,
        /// Zero-based first path requested in this response page.
        cursor: usize,
    },
    /// Verifies a signed documentation NAR and returns only index fields.
    InspectDocumentation {
        /// Exact package name from the signed release manifest.
        package_name: String,
        /// Exact package version from the signed release manifest.
        package_version: String,
        /// Exact platform from the signed release manifest.
        platform: String,
        /// Signed immutable NAR and document identity.
        artifact: aos_registry_format::manifest::NativeArtifactMeta,
        /// Zero-based position in the deterministic search-then-option rows.
        cursor: usize,
    },
    /// Parses one signed documentation NAR and returns its canonical document.
    InspectDocumentationContent {
        /// Exact package name selected from the signed release.
        package_name: String,
        /// Exact package version selected from the signed release.
        package_version: String,
        /// Exact selected platform.
        platform: String,
        /// Immutable signed source and canonical document identities.
        artifact: aos_registry_format::manifest::NativeArtifactMeta,
    },
    /// Reads one bounded range from a canonical OCI content-addressed blob.
    InspectOciRange {
        /// Canonical OCI blob key.
        path: String,
        /// Inclusive first byte.
        start: u64,
        /// Inclusive last byte.
        end: u64,
    },
    /// Advances a portable OCI inventory hash without returning object bytes.
    HashOciRange {
        /// Canonical OCI blob key.
        path: String,
        /// Inclusive first byte, equal to the prior hash state's byte count.
        start: u64,
        /// Inclusive last byte in this bounded step.
        end: u64,
        /// Frozen full object length from the inventory continuation.
        total: u64,
        /// Frozen strong provider tag from the inventory continuation.
        strong_etag: String,
        /// Frozen provider upload version, absent for a protected source closure.
        #[serde(default)]
        expected_provider_version: Option<String>,
        /// Portable SHA-256 state after exactly `start` bytes.
        sha256_state: crate::db::OciSha256State,
        /// Existing closed source for a protected versionless range; never read permission.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guarded_source: Option<protected_inspection::ProtectedInspectionSource>,
    },
    /// Copies one frozen object between prefixes in the deployment R2 bucket.
    CopyObject {
        /// Independently pinned source binding for paired External controls.
        /// Ordinary same-binding execution omits this projection.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_binding_id: Option<i64>,
        /// Source placement frozen by the reviewed copy operation.
        source_placement_id: i64,
        /// Source placement resource version frozen by the copy operation.
        source_placement_resource_version: i64,
        /// Source placement prefix in the same R2 binding.
        source_prefix: String,
        /// Surface-relative object path in both placements.
        path: String,
        /// Listed source size that the Worker must observe on the body snapshot.
        expected_size: u64,
        /// Listed source strong ETag that the Worker must observe.
        expected_etag: String,
    },
    /// Assembles SQL-frozen OCI chunks into one content-addressed R2 blob.
    ComposeOciBlob {
        /// Immutable Managed document scope; ordinary blob composition omits it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        managed_effect: Option<crate::hybrid_ingress::OciDocumentEffect>,
        /// Canonical destination OCI blob path within the selected placement.
        path: String,
        /// Prefix of the frozen staging placement in the same R2 binding.
        staging_prefix: String,
        /// Ordered chunks from the claimed upload session.
        chunks: Vec<StorageOciChunkSource>,
        /// Expected length of the canonical blob.
        expected_size: u64,
        /// Lowercase expected SHA-256 of the assembled blob.
        expected_sha256: String,
    },
    /// Removes one terminal OCI upload chunk from its frozen R2 placement.
    DeleteOciStaging {
        /// Exact surface-relative staging key recorded in the upload session.
        path: String,
    },
    /// Removes one expired or terminal direct-upload staging object from R2.
    DeleteDirectStaging {
        /// Exact bucket-relative direct-upload staging key under `.aos-direct-upload/`.
        path: String,
    },
    /// Reaps an expired direct-upload session on the Worker side (aborting open
    /// R2 multipart uploads, deleting materialized R2 staging objects, releasing
    /// `direct_guard` reservations, and settling the `HybridDirectUpload` DO).
    ReapDirectUpload {
        /// Exact frozen admission record from Native SQL.
        admission: crate::direct_upload::DirectUploadAdmission,
        /// Deterministic abort operation identifier for the reap pass.
        abort_operation_id: String,
    },
    /// Inspects the `HybridDirectUpload` DO journal for an unknown `create-stage`
    /// outcome before SQL reaping claims the session (`UP-18`).
    CheckDirectUploadReapFence {
        /// Exact frozen admission record from Native SQL.
        admission: crate::direct_upload::DirectUploadAdmission,
    },
    /// Removes one SQL-reviewed object only while its provider identity matches.
    DeleteIfMatches {
        /// Exact surface-relative object path frozen by the deletion claim.
        path: String,
        /// Durable SQL claim or request identity, stable across retries.
        claim_id: String,
        /// Strong provider ETag observed by the reviewed inventory.
        expected_etag: String,
        /// Reviewed provider object length.
        expected_size: u64,
        /// Exact immutable authority revision for an external delete cohort.
        /// Managed R2 uses its existing deployment-owned authority instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delete_binding_write_revision: Option<i64>,
        /// Frozen upload version; must be explicitly present on the wire
        /// (`null` permits only legacy terminal replay).
        #[serde(deserialize_with = "deserialize_explicit_option")]
        expected_provider_version: Option<String>,
        /// Reviewed content hash, when the inventory records one.
        expected_hash: Option<String>,
        /// Optional reviewed guard incarnation (`EFF-6`); when supplied,
        /// `HybridObjectGuard` refuses deletion if its monotonic incarnation
        /// counter has moved past this value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_incarnation: Option<u64>,
    },
    /// Writes one bounded cache narinfo beside storage.
    PutMetadata {
        /// Surface-relative Nix base32 narinfo path.
        path: String,
        /// Standard-base64 document bytes, bounded by the metadata limit.
        content_base64: String,
        /// Lowercase SHA-256 of the decoded document bytes.
        sha256: String,
    },
    /// Verifies a prepared Git index against its stored companion without returning the pack.
    VerifyPreparedGitIndex {
        /// Canonical pack-index path under the selected placement.
        path: String,
        /// Exact SHA-256 of the separately framed prepared index bytes.
        sha256: String,
        /// Exact prepared index length.
        size: u64,
        /// Frozen companion SHA-256, when selected from a staged inventory.
        companion_sha256: Option<String>,
    },
    /// Writes a prepared registry control object after storage-side semantic verification.
    PutPreparedControl {
        /// Canonical mutable control path; packs, NARs and images are excluded.
        path: String,
        /// Exact SHA-256 of the separately framed control bytes.
        sha256: String,
        /// Exact prepared control length.
        size: u64,
    },
    /// Writes a bounded service-owned conditional-delete probe object.
    PutProbe {
        /// Reserved surface-relative probe key.
        path: String,
        /// Standard-base64 body, bounded to four KiB.
        content_base64: String,
    },
    /// Removes a service-owned probe key after semantic observation.
    DeleteProbe {
        /// Reserved surface-relative probe key.
        path: String,
    },
    /// Creates one provider multipart upload for a SQL-frozen object path.
    CreateMultipart {
        /// Surface-relative object path selected by Native.
        path: String,
    },
    /// Completes one provider multipart upload using exact durable part tags.
    CompleteMultipart {
        /// Surface-relative object path selected by Native.
        path: String,
        /// Opaque provider upload identity recorded by Native SQL.
        upload_id: String,
        /// Contiguous provider part tags admitted by Native SQL.
        parts: Vec<aos_hub_model::storage::PartTag>,
    },
    /// Aborts one provider multipart upload without deleting a completed object.
    AbortMultipart {
        /// Surface-relative object path selected by Native.
        path: String,
        /// Opaque provider upload identity recorded by Native SQL.
        upload_id: String,
    },
}

impl StorageWorkOperation {
    /// Derives a deterministic, cross-retry business `operation_id` for
    /// mutating storage-work operations so reissued plans with fresh `plan_id`s
    /// still hit the Worker per-key guard's receipt cache (`RUN-7`).
    ///
    /// Returns `None` for read-only operations and `CreateMultipart` (which
    /// intentionally allocates a fresh multipart upload per invocation).
    #[must_use]
    pub fn deterministic_operation_id(&self, placement_id: i64, binding_id: i64) -> Option<String> {
        let digest = |domain: &str, parts: &[&[u8]]| -> String {
            let mut hasher = sha2::Sha256::new();
            hasher.update(domain.as_bytes());
            hasher.update(b"\0");
            hasher.update(placement_id.to_be_bytes());
            hasher.update(binding_id.to_be_bytes());
            for part in parts {
                hasher.update(b"\0");
                hasher.update(part);
            }
            hex::encode(hasher.finalize())
        };
        match self {
            Self::DeleteIfMatches { claim_id, .. } => Some(claim_id.clone()),
            Self::ReapDirectUpload {
                abort_operation_id, ..
            } => Some(format!("reap-direct:{abort_operation_id}")),
            Self::CopyObject {
                source_placement_id,
                source_placement_resource_version,
                path,
                expected_size,
                expected_etag,
                ..
            } => Some(format!(
                "copy:{}",
                digest(
                    "aos-storage-work-copy-v1",
                    &[
                        &source_placement_id.to_be_bytes(),
                        &source_placement_resource_version.to_be_bytes(),
                        path.as_bytes(),
                        &expected_size.to_be_bytes(),
                        expected_etag.as_bytes(),
                    ],
                )
            )),
            Self::ComposeOciBlob {
                path,
                expected_size,
                expected_sha256,
                ..
            } => Some(format!(
                "compose-oci:{}",
                digest(
                    "aos-storage-work-compose-oci-v1",
                    &[
                        path.as_bytes(),
                        &expected_size.to_be_bytes(),
                        expected_sha256.as_bytes(),
                    ],
                )
            )),
            Self::DeleteOciStaging { path } => Some(format!(
                "del-oci-stage:{}",
                digest("aos-storage-work-del-oci-stage-v1", &[path.as_bytes()])
            )),
            Self::DeleteDirectStaging { path } => Some(format!(
                "direct-stage-del:{}",
                digest("aos-storage-work-direct-stage-del-v1", &[path.as_bytes()])
            )),
            Self::PutMetadata { path, sha256, .. } => Some(format!(
                "put-meta:{}",
                digest(
                    "aos-storage-work-put-meta-v1",
                    &[path.as_bytes(), sha256.as_bytes()],
                )
            )),
            Self::PutPreparedControl { path, sha256, size } => Some(format!(
                "put-ctrl:{}",
                digest(
                    "aos-storage-work-put-ctrl-v1",
                    &[path.as_bytes(), sha256.as_bytes(), &size.to_be_bytes()],
                )
            )),
            Self::PutProbe {
                path,
                content_base64,
            } => Some(format!(
                "probe-put:{}",
                digest(
                    "aos-storage-work-probe-put-v1",
                    &[path.as_bytes(), content_base64.as_bytes()],
                )
            )),
            Self::DeleteProbe { path } => Some(format!(
                "probe-del:{}",
                digest("aos-storage-work-probe-del-v1", &[path.as_bytes()])
            )),
            Self::CompleteMultipart {
                path, upload_id, ..
            } => Some(format!(
                "complete-mp:{}",
                digest(
                    "aos-storage-work-complete-mp-v1",
                    &[path.as_bytes(), upload_id.as_bytes()],
                )
            )),
            Self::AbortMultipart { path, upload_id } => Some(format!(
                "abort-mp:{}",
                digest(
                    "aos-storage-work-abort-mp-v1",
                    &[path.as_bytes(), upload_id.as_bytes()],
                )
            )),
            Self::Head { .. }
            | Self::ListPage { .. }
            | Self::InspectSha256 { .. }
            | Self::InspectMetadata { .. }
            | Self::InspectMetadataObjects { .. }
            | Self::InspectGitObject { .. }
            | Self::InspectGitObjects { .. }
            | Self::InspectStoredGitPack { .. }
            | Self::FilterGitTreeEntries { .. }
            | Self::InspectMirrorPack { .. }
            | Self::InspectMirrorLiveMetadata { .. }
            | Self::InspectMirrorLiveMetadataBatch { .. }
            | Self::InspectMirrorMembership { .. }
            | Self::InspectMirrorTreeInventory { .. }
            | Self::FilterStoredGitPackTree { .. }
            | Self::MirrorTransfer { .. }
            | Self::MirrorTransferBatch { .. }
            | Self::InspectDocumentation { .. }
            | Self::InspectDocumentationContent { .. }
            | Self::InspectOciRange { .. }
            | Self::HashOciRange { .. }
            | Self::VerifyPreparedGitIndex { .. }
            | Self::CreateMultipart { .. }
            | Self::CheckDirectUploadReapFence { .. } => None,
        }
    }

    /// Returns the response limit for this exact admitted query.
    #[must_use]
    pub const fn maximum_result_bytes(&self) -> usize {
        match self {
            Self::InspectDocumentationContent { .. } => MAX_DOCUMENTATION_CONTENT_RESULT_BYTES,
            _ => MAX_RESULT_BYTES,
        }
    }

    /// Returns the sorted provider credential purposes needed by an external binding.
    #[must_use]
    pub const fn credential_purposes(&self) -> &'static [&'static str] {
        match self {
            Self::MirrorTransfer { .. } | Self::MirrorTransferBatch { .. } => &["read", "write"],
            Self::InspectMirrorPack { .. }
            | Self::InspectMirrorLiveMetadata { .. }
            | Self::InspectMirrorLiveMetadataBatch { .. }
            | Self::InspectMirrorMembership { .. }
            | Self::InspectMirrorTreeInventory { .. }
            | Self::FilterStoredGitPackTree { .. }
            | Self::InspectStoredGitPack { .. }
            | Self::VerifyPreparedGitIndex { .. }
            | Self::Head { .. }
            | Self::InspectSha256 { .. }
            | Self::InspectGitObject { .. }
            | Self::InspectGitObjects { .. }
            | Self::FilterGitTreeEntries { .. }
            | Self::InspectMetadata { .. }
            | Self::InspectMetadataObjects { .. }
            | Self::InspectDocumentation { .. }
            | Self::InspectDocumentationContent { .. }
            | Self::InspectOciRange { .. }
            | Self::HashOciRange { .. } => &["read"],
            Self::ListPage { .. } => &["list"],
            Self::CopyObject { .. }
            | Self::PutPreparedControl { .. }
            | Self::ComposeOciBlob { .. }
            | Self::CompleteMultipart { .. } => &["read", "write"],
            Self::PutMetadata { .. }
            | Self::PutProbe { .. }
            | Self::CreateMultipart { .. }
            | Self::AbortMultipart { .. } => &["write"],
            Self::DeleteIfMatches {
                delete_binding_write_revision: Some(_),
                ..
            } => &["delete"],
            Self::DeleteIfMatches { .. } => &["delete", "read"],
            Self::DeleteOciStaging { .. }
            | Self::DeleteDirectStaging { .. }
            | Self::DeleteProbe { .. }
            | Self::ReapDirectUpload { .. } => &["delete"],
            Self::CheckDirectUploadReapFence { .. } => &["read"],
        }
    }

    /// Names the operation for capability checks and boundary measurements.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::InspectMirrorLiveMetadata { .. } => "inspect_mirror_live_metadata_v1",
            Self::InspectMirrorLiveMetadataBatch { .. } => live_metadata_batch::OPERATION,
            Self::InspectMirrorMembership { .. } => "inspect_mirror_membership_v1",
            Self::InspectMirrorPack { .. } => "inspect_mirror_pack_v1",
            Self::InspectMirrorTreeInventory { .. } => "inspect_mirror_tree_inventory_v1",
            Self::FilterStoredGitPackTree { .. } => "filter_stored_git_pack_tree_v1",
            Self::InspectStoredGitPack { .. } => "inspect_stored_git_pack_v1",
            Self::MirrorTransfer { .. } => "mirror_transfer",
            Self::MirrorTransferBatch { .. } => "mirror_transfer_batch_v1",
            Self::Head { .. } => "head",
            Self::ListPage { .. } => "list_page",
            Self::InspectSha256 { .. } => "inspect_sha256",
            Self::InspectGitObject { .. } => "inspect_git_object",
            Self::InspectGitObjects { .. } => "inspect_git_objects",
            Self::FilterGitTreeEntries { .. } => "filter_git_tree_entries_v1",
            Self::InspectMetadata { .. } => "inspect_metadata",
            Self::InspectMetadataObjects { .. } => "inspect_metadata_objects",
            Self::InspectDocumentation { .. } => "inspect_documentation",
            Self::InspectDocumentationContent { .. } => "inspect_documentation_content",
            Self::InspectOciRange { .. } => "inspect_oci_range",
            Self::HashOciRange { .. } => "hash_oci_range",
            Self::CopyObject { .. } => "copy_object",
            Self::ComposeOciBlob { .. } => "compose_oci_blob",
            Self::DeleteOciStaging { .. } => "delete_oci_staging",
            Self::DeleteDirectStaging { .. } => "delete_direct_staging",
            Self::ReapDirectUpload { .. } => "reap_direct_upload",
            Self::CheckDirectUploadReapFence { .. } => "check_direct_upload_reap_fence",
            Self::DeleteIfMatches { .. } => "delete_if_matches",
            Self::PutMetadata { .. } => "put_metadata",
            Self::VerifyPreparedGitIndex { .. } => "verify_prepared_git_index_v1",
            Self::PutPreparedControl { .. } => "put_prepared_control_v1",
            Self::PutProbe { .. } => "put_probe",
            Self::DeleteProbe { .. } => "delete_probe",
            Self::CreateMultipart { .. } => "create_multipart",
            Self::CompleteMultipart { .. } => "complete_multipart",
            Self::AbortMultipart { .. } => "abort_multipart",
        }
    }
}

/// One short-lived Native authorization to inspect a frozen R2 placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageWorkPlan {
    /// Protocol version. Only version 1 is accepted.
    pub version: u8,
    /// Stable request and retry identity.
    pub plan_id: String,
    /// Optional durable operation identity preserved across reissued plans.
    ///
    /// Mutating operations use this identifier as their per-key guard
    /// deduplication key instead of the per-attempt `plan_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Shared edge and Native deployment identity.
    pub deployment_id: String,
    /// Unix time when the Native Hub issued the plan.
    pub issued_at: i64,
    /// Unix time after which the Worker rejects the plan.
    pub expires_at: i64,
    /// Frozen placement identity authorized by Native SQL.
    pub placement_id: i64,
    /// Placement resource version authorized by Native SQL.
    pub placement_resource_version: i64,
    /// Frozen storage binding identity.
    pub binding_id: i64,
    /// Binding resource version authorized by Native SQL.
    pub binding_resource_version: i64,
    /// Frozen storage kind (`deployment_r2`, `s3`, or external `r2`).
    pub binding_kind: String,
    /// Digest of the external binding snapshot admitted by the executor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_snapshot_revision: Option<String>,
    /// Sorted exact credential generations, empty for public bindings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_references: Vec<StorageCredentialSelector>,
    /// Exact object-key prefix from the frozen placement.
    pub placement_prefix: String,
    /// Closed operation and its bounded selector.
    pub operation: StorageWorkOperation,
}

/// Provider identity for one observed object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageObjectIdentity {
    /// Full bucket key within the placement.
    pub key: String,
    /// Provider-observed object size.
    pub size: u64,
    /// Provider-issued strong entity tag.
    pub etag: String,
    /// Provider-issued upload incarnation, when the backend exposes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
}

/// One hash-checked Git object decoded beside a storage placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageGitObjectProjection {
    /// Source bundle shard or loose object snapshot.
    pub source: StorageObjectIdentity,
    /// Requested SHA-256 Git object identifier.
    pub oid: String,
    /// Git object kind (`commit`, `tree`, `tag`, or `blob`).
    pub object_kind: String,
    /// Standard-base64 decoded Git object content.
    pub content_base64: String,
}

/// One bounded page of fields derived from a verified documentation NAR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageDocumentationPage {
    /// Digest of the exact document bytes retained by the signed artifact.
    pub document_sha256: String,
    /// Search rows in deterministic document order.
    pub search: Vec<aos_module_docs::SearchDocument>,
    /// Total rows in the complete verified projection.
    pub total_rows: usize,
    /// Next row position, absent when this is the final page.
    pub next_cursor: Option<usize>,
}

impl StorageDocumentationPage {
    /// Selects one bounded page from a complete verified projection.
    ///
    /// # Errors
    /// Returns an error for an invalid cursor, excessive rows, or an oversized row.
    pub fn from_inspection(
        inspection: &aos_hub_model::storage::DocumentationInspection,
        cursor: usize,
    ) -> anyhow::Result<Self> {
        let total_rows = inspection.search.len();
        anyhow::ensure!(
            total_rows <= MAX_DOCUMENTATION_ROWS
                && cursor <= total_rows
                && (cursor == 0 || cursor < total_rows),
            "documentation page cursor or row count is invalid"
        );

        let mut page = Self {
            document_sha256: inspection.document_sha256.clone(),
            search: Vec::new(),
            total_rows,
            next_cursor: None,
        };
        let mut used_bytes = serde_json::to_vec(&page)?.len() + 32;
        for row in &inspection.search[cursor..] {
            let row_bytes = serde_json::to_vec(row)?.len();
            let next_bytes = used_bytes
                .checked_add(row_bytes + 4)
                .ok_or_else(|| anyhow::anyhow!("documentation page size overflowed"))?;
            if next_bytes > MAX_DOCUMENTATION_PAGE_BYTES {
                break;
            }
            page.search.push(row.clone());
            used_bytes = next_bytes;
        }
        anyhow::ensure!(
            !page.search.is_empty() || total_rows == 0,
            "documentation row exceeds the page budget"
        );
        let end = cursor + page.search.len();
        page.next_cursor = (end < total_rows).then_some(end);
        Ok(page)
    }
}

/// Bounded result of one storage work plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageWorkOutcome {
    /// Ordered bounded live observations; refusals never imply absence.
    MirrorLiveMetadataBatch {
        /// Exact original selector commitments and complete response partition.
        items: Vec<live_metadata_batch::LiveMetadataObservation>,
    },
    /// Fresh bounded upstream metadata, without a fabricated stored incarnation.
    MirrorLiveMetadata {
        /// Actual full bounded body SHA-256.
        sha256: String,
        /// Actual consumed bytes, at most 128 KiB.
        size: u64,
        /// Standard-base64 exact query output; never a bulk pack or index.
        content_base64: String,
    },
    /// Complete ordered membership answers for one fully verified companion pair.
    MirrorMembership {
        /// Exact pair source and presence partition; no object content bytes.
        projection: crate::mirror_membership::MirrorMembershipProjection,
    },
    /// Contiguous tree inventory rows, with complete source commitments.
    MirrorTreeInventory {
        /// No raw tree, pack or index body is a result field.
        projection: crate::mirror_tree_inventory::MirrorTreeInventoryProjection,
    },
    /// Selected verified tree rows bound to whole-pair source commitments.
    GitPackTreeProjection {
        /// Closed page or verified absence; encoded/decoded tree bodies omitted.
        projection: crate::mirror_inspection::MirrorPackTreeProjection,
    },
    /// Ordered independent settlement from one signed phase batch.
    MirrorBatch {
        /// One result per exact original, including explicit refusals.
        items: Vec<crate::mirror_batch::MirrorBatchResult>,
    },
    /// Full encoded pair commitments and bounded decoded query output.
    GitPackProjection {
        /// No encoded pack or index body is a result field.
        projection: crate::mirror_inspection::MirrorPackProjection,
    },
    /// Positive progress under one exact Native-owned mirror original.
    MirrorProgress {
        /// Closed provider receipts and verification evidence without bodies.
        progress: crate::mirror_work::MirrorProgress,
    },
    /// The selected object does not exist.
    NotFound,
    /// Provider metadata for one object.
    Head {
        /// Object identity actually observed without consuming its body.
        object: StorageObjectIdentity,
        /// Existing immutable closure, when selected by the protected executor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guarded_source: Option<protected_inspection::ProtectedInspectionSource>,
        /// Monotonic guard incarnation observed alongside this HEAD (`EFF-6`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guard_incarnation: Option<u64>,
    },
    /// One ordered provider listing page.
    ListPage {
        /// Object identities observed in this page.
        objects: Vec<StorageObjectIdentity>,
        /// Opaque provider continuation, if another page exists.
        cursor: Option<String>,
    },
    /// Digest observed from one bounded provider object snapshot.
    Sha256Evidence {
        /// Provider identity observed with the body snapshot.
        object: StorageObjectIdentity,
        /// SHA-256 of the bytes read by the executor.
        sha256: String,
    },
    /// Confirms that the prepared index describes the exact stored companion.
    PreparedGitIndexVerified {
        /// SHA-256 independently computed from the companion bytes that were parsed.
        companion_sha256: String,
        /// Actual companion bytes consumed by storage-side verification.
        companion_size: u64,
    },
    /// One decoded and hash-checked Git object extracted beside storage.
    GitObject {
        /// Source bundle shard or loose object snapshot.
        source: StorageObjectIdentity,
        /// Requested Git object identifier.
        oid: String,
        /// Git object kind (`commit`, `tree`, `tag`, or `blob`).
        object_kind: String,
        /// Standard-base64 decoded Git object content.
        content_base64: String,
    },
    /// Ordered Git projections for one bounded batch plan.
    GitObjects {
        /// One result for every requested OID, in request order.
        objects: Vec<StorageGitObjectProjection>,
    },
    /// Matching tree entry fields observed after source hash verification.
    GitTreeEntries {
        /// Existing closure evidence for guarded External reads; absent for old forms.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guarded_source: Option<protected_inspection::ProtectedInspectionSource>,
        /// Exact provider snapshot of the selected loose object or bundle shard.
        source: StorageObjectIdentity,
        /// Bounded matching rows with predicate and source-bound continuation.
        page: crate::tree_projection::GitTreeEntriesPage,
    },
    /// One bounded registry metadata document observed on an exact R2 snapshot.
    Metadata {
        /// Source object identity.
        source: StorageObjectIdentity,
        /// Standard-base64 exact document bytes.
        content_base64: String,
    },
    /// Ordered metadata observations for one bounded response page.
    MetadataObjects {
        /// One observation per requested path in the returned prefix.
        page: StorageMetadataPage,
    },
    /// Verified documentation identity and bounded index fields.
    Documentation {
        /// Fields parsed beside the selected storage placement.
        page: StorageDocumentationPage,
    },
    /// Canonical documentation query output, excluding its source NAR wrapper.
    DocumentationContent {
        /// Closed canonical model parsed and verified beside storage.
        document_base64: String,
    },
    /// One exact bounded OCI range from a versioned object snapshot.
    OciRange {
        /// Existing permanent closure for a guarded partial read, never a recomputed whole hash.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guarded_source: Option<protected_inspection::ProtectedInspectionSource>,
        /// Source OCI blob identity and its total size.
        source: StorageObjectIdentity,
        /// Inclusive first and last bytes returned.
        start: u64,
        end: u64,
        /// Standard-base64 exact range bytes.
        content_base64: String,
    },
    /// Portable hash state after one exact R2 range, with its provider identity.
    OciRangeHashed {
        /// Source object identity observed during the ranged read.
        source: StorageObjectIdentity,
        /// Inclusive first byte hashed.
        start: u64,
        /// Inclusive last byte hashed.
        end: u64,
        /// SHA-256 state after the exact range.
        sha256_state: crate::db::OciSha256State,
        /// The same closed source retained throughout this protected read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guarded_source: Option<protected_inspection::ProtectedInspectionSource>,
    },
    /// Provider identities after a storage-local object copy.
    ObjectCopied {
        /// Source snapshot that supplied the bytes.
        source: StorageObjectIdentity,
        /// Destination object observed after the copy.
        destination: StorageObjectIdentity,
    },
    /// Canonical blob acknowledged by R2 after storage-local assembly.
    OciBlobComposed {
        /// Physical object identity observed after multipart completion.
        object: StorageObjectIdentity,
        /// Lowercase SHA-256 of the staged bytes fed into multipart.
        sha256: String,
    },
    /// R2 acknowledged idempotent removal of one unreachable staging object.
    OciStagingDeleted,
    /// R2 acknowledged idempotent removal of one direct-upload staging object.
    DirectStagingDeleted,
    /// Worker reaped an expired direct-upload session's R2 stages, guards, and DO journal.
    DirectUploadReaped {
        /// Any open external S3 `(placement_id, upload_id)` multipart uploads to abort on Native.
        #[serde(default)]
        external_open_uploads: Vec<(u64, String)>,
    },
    /// Worker inspected a direct-upload DO journal's `create-stage` reap fence (`UP-18`).
    DirectUploadReapFence {
        /// Whether SQL reaping is allowed to claim and abort this session now.
        status: DirectUploadReapFenceStatus,
    },
    /// The object guard removed the exact reviewed provider identity.
    ObjectDeleted {
        /// Strong ETag matched before the serialized deletion.
        etag: String,
    },
    /// The object guard observed an object different from the reviewed one.
    DeletePreconditionFailed,
    /// The object guard acknowledged one bounded narinfo write.
    MetadataWritten,
    /// Reserved capability probe write or cleanup completed.
    ProbeAcknowledged,
    /// The provider accepted a new multipart upload and returned its opaque identity.
    MultipartCreated {
        /// Opaque provider upload identity to persist in Native SQL.
        upload_id: String,
    },
    /// The provider completed a multipart upload and exposed the resulting object.
    MultipartCompleted {
        /// Physical object identity observed after completion.
        object: StorageObjectIdentity,
    },
    /// R2 reported the significance of aborting an upload identity.
    MultipartAborted {
        /// Whether staging was removed, absent, or possibly already completed.
        outcome: aos_hub_model::storage::MultipartAbortOutcome,
    },
}

/// Result of inspecting a hybrid `HybridDirectUpload` DO journal for an
/// unknown `create-stage` outcome before SQL reaping claims the session (`UP-18`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectUploadReapFenceStatus {
    /// No unknown `create-stage` effect blocks SQL reaping (either settled,
    /// confirmed absent past its arrival window, or never admitted).
    Allowed,
    /// At least one placement's `create-stage` outcome remains unknown; SQL
    /// reaping must NOT claim or abort the session until settled.
    FencedUnknownCreate {
        /// Earliest Unix timestamp when positive absence may settle the create,
        /// if a dispatch timestamp was recorded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_unix: Option<u64>,
    },
}

/// Work result tied back to the exact plan and placement fence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageWorkResult {
    /// Plan whose operation produced this result.
    pub plan_id: String,
    /// Frozen placement identity from the plan.
    pub placement_id: i64,
    /// Frozen placement resource version from the plan.
    pub placement_resource_version: i64,
    /// Frozen binding identity from the plan.
    pub binding_id: i64,
    /// Frozen binding resource version from the plan.
    pub binding_resource_version: i64,
    /// Actual source bytes read by the executor.
    ///
    /// Live metadata batches sum only completed reads with known counts. An item
    /// with an unknown count prevents this field from establishing total cost.
    pub source_bytes: u64,
    /// Completed installed versioned reads, never closure or dispatch authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versioned_sources: Vec<protected_inspection::VersionedInspectionSource>,
    /// Typed semantic result.
    pub outcome: StorageWorkOutcome,
}

/// Validation or authentication failure for storage work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StorageWorkError {
    /// The service key is too short.
    #[error("storage work key must contain at least 32 bytes")]
    WeakKey,
    /// The HMAC header is malformed or does not authenticate the body.
    #[error("storage work signature is invalid")]
    InvalidSignature,
    /// The plan or its object selector is malformed or unsupported.
    #[error("storage work plan is invalid")]
    InvalidPlan,
    /// A frozen external binding or credential does not match the plan.
    #[error("storage binding snapshot is invalid")]
    InvalidSnapshot,
    /// The plan is expired, premature, or excessively long-lived.
    #[error("storage work plan is outside its validity window")]
    InvalidTime,
    /// The plan names another deployment.
    #[error("storage work deployment does not match")]
    DeploymentMismatch,
}

/// HMAC key for the Native-to-Worker storage work trust domain.
///
/// Supports zero-downtime key rotation: outbound plans are signed with the
/// active key, while verification tries the active key first and falls back to
/// any configured previous verification keys.
#[derive(Clone)]
pub struct StorageWorkKey {
    bytes: Vec<u8>,
    previous: Vec<Vec<u8>>,
}

impl std::fmt::Debug for StorageWorkKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StorageWorkKey")
            .field("bytes", &"[REDACTED]")
            .field("previous_count", &self.previous.len())
            .finish()
    }
}

impl StorageWorkKey {
    /// Creates a signer and verifier from one deployment secret.
    ///
    /// # Errors
    ///
    /// Returns an error when the secret contains fewer than 32 bytes.
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self, StorageWorkError> {
        let bytes = bytes.as_ref();
        if bytes.len() < 32 {
            return Err(StorageWorkError::WeakKey);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            previous: Vec::new(),
        })
    }

    /// Creates a signer and verifier from a UTF-8 secret, trimming accidental
    /// trailing CR/LF line endings consistently across Native and Worker.
    ///
    /// # Errors
    ///
    /// Returns an error when the trimmed secret contains fewer than 32 bytes.
    pub fn from_utf8_secret(raw: &str) -> Result<Self, StorageWorkError> {
        Self::new(raw.trim_end_matches(['\r', '\n']).as_bytes())
    }

    /// Adds a previous verification-only key for zero-downtime secret rotation.
    ///
    /// # Errors
    ///
    /// Returns an error when the previous key contains fewer than 32 bytes.
    pub fn with_previous(mut self, previous: impl AsRef<[u8]>) -> Result<Self, StorageWorkError> {
        let previous = previous.as_ref();
        if previous.len() < 32 {
            return Err(StorageWorkError::WeakKey);
        }
        self.previous.push(previous.to_vec());
        Ok(self)
    }

    /// Adds a previous UTF-8 verification-only key, trimming trailing CR/LF.
    ///
    /// # Errors
    ///
    /// Returns an error when the trimmed key contains fewer than 32 bytes.
    pub fn with_previous_utf8(self, raw: &str) -> Result<Self, StorageWorkError> {
        self.with_previous(raw.trim_end_matches(['\r', '\n']).as_bytes())
    }

    /// Signs the exact JSON body sent to the Worker.
    ///
    /// # Errors
    ///
    /// Returns an error if the body exceeds the wire cap.
    pub fn sign_body(&self, body: &[u8]) -> Result<String, StorageWorkError> {
        if body.len() > MAX_PLAN_BYTES {
            return Err(StorageWorkError::InvalidPlan);
        }
        let tag =
            aos_crypto::envelope::hmac_sha256_parts(&self.bytes, &[b"aos-storage-work-v1\0", body])
                .map_err(|_| StorageWorkError::WeakKey)?;
        Ok(encode_hex(&tag))
    }

    /// Verifies the exact body and parses one bounded storage plan.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid signature, plan, time, or deployment.
    pub fn verify_plan(
        &self,
        signature: &str,
        body: &[u8],
        deployment_id: &str,
        now: i64,
    ) -> Result<StorageWorkPlan, StorageWorkError> {
        self.verify_body(signature, body)?;

        let plan: StorageWorkPlan =
            serde_json::from_slice(body).map_err(|_| StorageWorkError::InvalidPlan)?;
        plan.validate(deployment_id, now)?;
        Ok(plan)
    }

    /// Verifies an exact bounded body without interpreting its payload.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized body or invalid HMAC signature.
    pub fn verify_body(&self, signature: &str, body: &[u8]) -> Result<(), StorageWorkError> {
        if body.len() > MAX_PLAN_BYTES {
            return Err(StorageWorkError::InvalidPlan);
        }
        let signature = hex::decode(signature).map_err(|_| StorageWorkError::InvalidSignature)?;
        let mut last_error = StorageWorkError::InvalidSignature;
        for candidate in std::iter::once(self.bytes.as_slice())
            .chain(self.previous.iter().map(Vec::as_slice))
        {
            match aos_crypto::envelope::verify_hmac_sha256_parts(
                candidate,
                &[b"aos-storage-work-v1\0", body],
                &signature,
            ) {
                Ok(()) => return Ok(()),
                Err(aos_crypto::EnvelopeError::InvalidKey) => {
                    return Err(StorageWorkError::WeakKey);
                }
                Err(_) => {
                    last_error = StorageWorkError::InvalidSignature;
                }
            }
        }
        Err(last_error)
    }
}

impl StorageWorkPlan {
    /// Returns the durable operation identity for per-key guard deduplication.
    ///
    /// Falls back to `plan_id` when an older caller did not supply a separate
    /// cross-attempt operation identity.
    #[must_use]
    pub fn effective_operation_id(&self) -> &str {
        self.operation_id.as_deref().unwrap_or(&self.plan_id)
    }

    /// Validates one plan before issuing or executing it.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale, malformed, or unsupported plan.
    pub fn validate(&self, deployment_id: &str, now: i64) -> Result<(), StorageWorkError> {
        self.validate_checked(deployment_id, Some(now))
    }

    /// Checks a retained plan's original shape, audience and intrinsic bounds.
    ///
    /// This observational check does not authenticate a plan, assert present
    /// freshness or authorize execution. Observers must independently retain
    /// the original authenticated handler acceptance and exact body correlation.
    /// No current or synthesized authorization timestamp is supplied.
    ///
    /// # Errors
    /// Returns an error for changed deployment, invalid intrinsic issue/expiry
    /// geometry, unsupported operations, malformed paths or changed fence shapes.
    pub fn validate_observation_shape(&self, deployment_id: &str) -> Result<(), StorageWorkError> {
        self.validate_checked(deployment_id, None)
    }

    fn validate_checked(
        &self,
        deployment_id: &str,
        now: Option<i64>,
    ) -> Result<(), StorageWorkError> {
        if self.version != 1
            || self.plan_id.len() != 32
            || !self.plan_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || self.operation_id.as_ref().is_some_and(|id| {
                id.is_empty()
                    || id.len() > 128
                    || !id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    })
            })
            || !matches!(self.binding_kind.as_str(), "deployment_r2" | "s3" | "r2")
            || self.placement_id <= 0
            || self.placement_resource_version <= 0
            || self.binding_id <= 0
            || self.binding_resource_version <= 0
            || !valid_relative_path(&self.placement_prefix, true)
        {
            return Err(StorageWorkError::InvalidPlan);
        }
        let valid_snapshot_reference = match self.binding_kind.as_str() {
            "deployment_r2" => {
                self.binding_snapshot_revision.is_none() && self.credential_references.is_empty()
            }
            "s3" | "r2" => {
                self.binding_snapshot_revision
                    .as_ref()
                    .is_some_and(|revision| valid_sha256_hex(revision))
                    && (self.credential_references.is_empty()
                        || (self.credential_references.len()
                            == self.operation.credential_purposes().len()
                            && self
                                .credential_references
                                .iter()
                                .zip(self.operation.credential_purposes())
                                .all(|(reference, purpose)| {
                                    reference.purpose == *purpose && reference.generation > 0
                                })))
            }
            _ => false,
        };
        if !valid_snapshot_reference {
            return Err(StorageWorkError::InvalidPlan);
        }
        if self.deployment_id != deployment_id {
            return Err(StorageWorkError::DeploymentMismatch);
        }
        if now.is_some_and(|now| self.issued_at > now.saturating_add(5) || self.expires_at < now)
            || self.expires_at < self.issued_at
            || self.expires_at.saturating_sub(self.issued_at) > MAX_PLAN_LIFETIME_SECONDS
        {
            return Err(StorageWorkError::InvalidTime);
        }
        match &self.operation {
            StorageWorkOperation::InspectMirrorLiveMetadataBatch { targets } => {
                live_metadata_batch::validate_targets(targets, self)
                    .map_err(|_| StorageWorkError::InvalidPlan)?;
            }
            StorageWorkOperation::InspectMirrorLiveMetadata { target } => {
                if target.validate().is_err()
                    || target.class
                        != crate::hybrid_ingress::live::HybridLiveDeliveryClass::Metadata
                    || target.placement_id != self.placement_id
                    || target.placement_resource_version != self.placement_resource_version
                    || target.binding_id != self.binding_id
                    || target.binding_resource_version != self.binding_resource_version
                    || target.placement_prefix != self.placement_prefix
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectMirrorMembership { query } => {
                if query.validate().is_err() {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectMirrorTreeInventory { query } => {
                if query.validate().is_err() {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::FilterStoredGitPackTree { query } => {
                // External execution additionally requires a current protected
                // profile and physical closure at both adapters. Shape alone
                // does not admit a provider or extend upstream mirror access.
                if query.validate().is_err() {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::MirrorTransferBatch { items } => {
                crate::mirror_batch::validate_items(items, self)
                    .map_err(|_| StorageWorkError::InvalidPlan)?;
            }
            StorageWorkOperation::InspectMirrorPack { inspection } => {
                if inspection.validate().is_err() {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectStoredGitPack {
                index_path,
                selections,
                protected_profile_digest,
            } => {
                if index_path.len() > 512
                    || aos_registry_format::pack_index::companion_pack_path(index_path).is_none()
                    || !crate::direct_upload::valid_direct_digest(protected_profile_digest)
                    || crate::mirror_inspection::validate_selections(selections).is_err()
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::MirrorTransfer { original, step } => {
                original
                    .validate_plan(self)
                    .map_err(|_| StorageWorkError::InvalidPlan)?;
                step.validate().map_err(|_| StorageWorkError::InvalidPlan)?;
            }
            StorageWorkOperation::Head { path } => {
                if !valid_relative_path(path, false) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::ListPage {
                prefix,
                cursor,
                limit,
            } => {
                if !valid_relative_path(prefix, true)
                    || !(1..=1000).contains(limit)
                    || cursor.as_ref().is_some_and(|value| {
                        value.len() > aos_hub_model::storage::WORKER_MAX_SURFACE_LIST_CURSOR_BYTES
                    })
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectSha256 {
                path,
                expected_sha256,
                max_source_bytes,
            } => {
                if !valid_relative_path(path, false)
                    || expected_sha256.as_ref().is_some_and(|digest| {
                        digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                    || !(1..=MAX_VERIFY_SOURCE_BYTES).contains(max_source_bytes)
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectGitObject { oid } => {
                if !valid_git_oid(oid) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectGitObjects { oids } => {
                if oids.is_empty()
                    || oids.len() > MAX_GIT_INSPECTION_BATCH
                    || oids.iter().any(|oid| !valid_git_oid(oid))
                    || oids.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectMetadata { path } => {
                if !valid_relative_path(path, false) || !admitted_metadata_path(path) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::FilterGitTreeEntries { oid, names, cursor } => {
                crate::tree_projection::validate_request(oid, names, cursor.as_ref())
                    .map_err(|_| StorageWorkError::InvalidPlan)?;
            }
            StorageWorkOperation::InspectMetadataObjects { paths, cursor } => {
                if paths.is_empty()
                    || paths.len() > MAX_METADATA_INSPECTION_BATCH
                    || *cursor >= paths.len()
                    || paths.iter().any(|path| {
                        !valid_relative_path(path, false) || !admitted_metadata_path(path)
                    })
                    || paths.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectDocumentation {
                package_name,
                package_version,
                platform,
                artifact,
                ..
            }
            | StorageWorkOperation::InspectDocumentationContent {
                package_name,
                package_version,
                platform,
                artifact,
            } => {
                let valid_selection =
                    [package_name, package_version, platform]
                        .iter()
                        .all(|value| {
                            !value.is_empty()
                                && value.len() <= 255
                                && !value.chars().any(char::is_control)
                        });
                let valid_artifact = artifact.validate().is_ok()
                    && artifact.nar_size <= 32 * 1024 * 1024
                    && artifact.document_size <= aos_module_docs::MAX_DOCUMENT_BYTES as u64;
                let valid_cursor = match &self.operation {
                    StorageWorkOperation::InspectDocumentation { cursor, .. } => {
                        *cursor <= MAX_DOCUMENTATION_ROWS
                    }
                    _ => true,
                };
                if !valid_selection || !valid_artifact || !valid_cursor {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::InspectOciRange { path, start, end } => {
                if !admitted_oci_blob_path(path)
                    || start > end
                    || end.saturating_sub(*start).saturating_add(1) > MAX_OCI_RANGE_BYTES as u64
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::HashOciRange {
                path,
                start,
                end,
                total,
                strong_etag,
                expected_provider_version,
                sha256_state,
                guarded_source,
            } => {
                if !admitted_oci_blob_path(path)
                    || start > end
                    || *end >= *total
                    || end.saturating_sub(*start).saturating_add(1)
                        > MAX_OCI_HASH_RANGE_BYTES as u64
                    || expected_provider_version
                        .as_deref()
                        .is_some_and(|version| !valid_provider_version(version))
                    || sha256_state.validate().is_err()
                    || sha256_state.total_bytes != *start
                    || aos_hub_model::delivery_http::strong_if_match_etag(strong_etag).is_err()
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
                if let Some(source) = guarded_source {
                    let key = self.object_key(path)?;
                    if expected_provider_version.is_some()
                        || source
                            .validate_for(&source.scope.full_key, *total, strong_etag)
                            .is_err()
                        || !(source.scope.full_key == key
                            || source.scope.full_key.ends_with(&format!("/{key}")))
                    {
                        return Err(StorageWorkError::InvalidPlan);
                    }
                }
            }
            StorageWorkOperation::CopyObject {
                source_binding_id,
                source_placement_id,
                source_placement_resource_version,
                source_prefix,
                path,
                expected_size,
                expected_etag,
            } => {
                if *source_placement_id <= 0
                    || *source_placement_id == self.placement_id
                    || *source_placement_resource_version <= 0
                    || !valid_relative_path(source_prefix, true)
                    || match source_binding_id {
                        Some(binding) => *binding <= 0 || *binding == self.binding_id,
                        None => {
                            source_prefix.trim_end_matches('/')
                                == self.placement_prefix.trim_end_matches('/')
                        }
                    }
                    || !valid_relative_path(path, false)
                    || *expected_size > MAX_VERIFY_SOURCE_BYTES
                    || aos_hub_model::delivery_http::strong_if_match_etag(expected_etag).is_err()
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::ComposeOciBlob {
                path,
                staging_prefix,
                chunks,
                expected_size,
                expected_sha256,
                managed_effect,
            } => {
                if let Some(effect) = managed_effect {
                    effect
                        .check(
                            u64::try_from(self.issued_at)
                                .map_err(|_| StorageWorkError::InvalidPlan)?,
                        )
                        .map_err(|_| StorageWorkError::InvalidPlan)?;
                    if chunks.len() != 1
                        || *expected_size == 0
                        || *expected_size
                            > crate::hybrid_ingress::MAX_HYBRID_OCI_MANIFEST_BYTES as u64
                    {
                        return Err(StorageWorkError::InvalidPlan);
                    }
                }
                let staged_size = chunks
                    .iter()
                    .try_fold(0_u64, |sum, chunk| sum.checked_add(chunk.size));
                if !admitted_oci_blob_path(path)
                    || !valid_relative_path(staging_prefix, true)
                    || chunks.len() > MAX_OCI_COMPOSE_CHUNKS
                    || *expected_size > MAX_OCI_COMPOSE_BYTES
                    || staged_size != Some(*expected_size)
                    || path.strip_prefix("oci/blobs/sha256/") != Some(expected_sha256.as_str())
                    || chunks.iter().any(|chunk| {
                        !valid_relative_path(&chunk.path, false)
                            || !chunk.path.starts_with("oci/uploads/")
                            || !chunk.path.contains("/chunks/")
                            || chunk.size == 0
                            || chunk.size > crate::hybrid_ingress::MAX_HYBRID_OCI_CHUNK_BYTES as u64
                            || !valid_sha256_hex(&chunk.sha256)
                    })
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::DeleteOciStaging { path } => {
                if !valid_relative_path(path, false)
                    || !path.starts_with("oci/uploads/")
                    || !path.contains("/chunks/")
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::DeleteDirectStaging { path } => {
                if !admitted_direct_staging_path(path) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::ReapDirectUpload {
                admission,
                abort_operation_id,
            } => {
                if admission.validate(&self.deployment_id).is_err()
                    || !crate::direct_upload::valid_direct_digest(abort_operation_id)
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::CheckDirectUploadReapFence { admission } => {
                if admission.validate(&self.deployment_id).is_err() {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::DeleteIfMatches {
                path,
                claim_id,
                expected_etag,
                expected_size,
                expected_hash,
                expected_provider_version,
                expected_incarnation,
                delete_binding_write_revision,
            } => {
                if !valid_relative_path(path, false)
                    || claim_id.is_empty()
                    || claim_id.len() > 128
                    || !claim_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                    })
                    || aos_hub_model::delivery_http::strong_if_match_etag(expected_etag).is_err()
                    || *expected_size > MAX_VERIFY_SOURCE_BYTES
                    || expected_incarnation.is_some_and(|incarnation| incarnation == 0)
                    || delete_binding_write_revision.is_some_and(|revision| revision <= 0)
                    || (delete_binding_write_revision.is_some()
                        && (!matches!(self.binding_kind.as_str(), "s3" | "r2")
                            || expected_provider_version
                                .as_deref()
                                .is_none_or(|version| version == "null")))
                    || expected_provider_version
                        .as_deref()
                        .is_some_and(|version| !valid_provider_version(version))
                    || expected_hash
                        .as_ref()
                        .is_some_and(|hash| hash.is_empty() || hash.len() > 128)
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::PutMetadata {
                path,
                content_base64,
                sha256,
            } => {
                use base64::Engine as _;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(content_base64)
                    .map_err(|_| StorageWorkError::InvalidPlan)?;
                if !admitted_narinfo_path(path)
                    || bytes.len() > MAX_METADATA_BYTES
                    || !valid_sha256_hex(sha256)
                    || hex::encode(Sha256::digest(&bytes)) != *sha256
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::VerifyPreparedGitIndex {
                path,
                sha256,
                size,
                companion_sha256,
            } => {
                if !valid_relative_path(path, false)
                    || aos_registry_format::pack_index::companion_pack_path(path).is_none()
                    || *size > aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES
                    || !valid_sha256_hex(sha256)
                    || companion_sha256
                        .as_deref()
                        .is_some_and(|hash| !valid_sha256_hex(hash))
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::PutPreparedControl { path, sha256, size } => {
                if !valid_relative_path(path, false)
                    || !prepared_control::admitted_path(path)
                    || *size > prepared_control::maximum_body_bytes(path) as u64
                    || !valid_sha256_hex(sha256)
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::PutProbe {
                path,
                content_base64,
            } => {
                use base64::Engine as _;
                if !admitted_probe_path(path)
                    || content_base64.len() > 5_464
                    || !base64::engine::general_purpose::STANDARD
                        .decode(content_base64)
                        .is_ok_and(|bytes| bytes.len() <= 4 * 1024)
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::DeleteProbe { path } => {
                if !admitted_probe_path(path) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::CreateMultipart { path } => {
                if !valid_relative_path(path, false) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::CompleteMultipart {
                path,
                upload_id,
                parts,
            } => {
                if !valid_relative_path(path, false)
                    || !valid_multipart_upload_id(upload_id)
                    || parts.is_empty()
                    || parts.len() > 10_000
                    || parts.iter().enumerate().any(|(index, part)| {
                        part.part_number as usize != index + 1
                            || part.etag.len() > MAX_MULTIPART_PART_ETAG_BYTES
                            || aos_hub_model::delivery_http::strong_if_match_etag(&part.etag)
                                .is_err()
                    })
                {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
            StorageWorkOperation::AbortMultipart { path, upload_id } => {
                if !valid_relative_path(path, false) || !valid_multipart_upload_id(upload_id) {
                    return Err(StorageWorkError::InvalidPlan);
                }
            }
        }
        Ok(())
    }

    /// Maps a validated surface-relative selector to the exact bucket key.
    ///
    /// # Errors
    ///
    /// Returns an error if the selector is not a canonical relative path.
    pub fn object_key(&self, relative: &str) -> Result<String, StorageWorkError> {
        if !valid_relative_path(relative, true) {
            return Err(StorageWorkError::InvalidPlan);
        }
        Ok(aos_hub_model::keymap::r2_key(
            &self.placement_prefix,
            relative,
        ))
    }
}

/// Reports whether a path can cross the hybrid boundary as bounded metadata.
#[must_use]
pub fn admitted_metadata_path(path: &str) -> bool {
    matches!(
        path,
        "HEAD" | "info/refs" | "nix-cache-info" | "objects/info/packs" | "objects/info/alternates"
    ) || path.starts_with("channels/")
        || path.starts_with("releases/")
        || admitted_narinfo_path(path)
        || admitted_oci_blob_path(path)
        || admitted_tuf_metadata_path(path)
}

fn admitted_tuf_metadata_path(path: &str) -> bool {
    if path == "tuf/timestamp.json" {
        return true;
    }
    let Some(name) = path
        .strip_prefix("tuf/")
        .and_then(|name| name.strip_suffix(".json"))
    else {
        return false;
    };
    let Some((version, role)) = name.split_once('.') else {
        return false;
    };
    !version.starts_with('0')
        && version.bytes().all(|byte| byte.is_ascii_digit())
        && version.parse::<u64>().is_ok()
        && !role.is_empty()
        && role.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// Reports whether a cache narinfo key has a Nix base32 store hash.
#[must_use]
pub fn admitted_narinfo_path(path: &str) -> bool {
    path.strip_suffix(".narinfo").is_some_and(|hash| {
        hash.len() >= 2 && hash.bytes().all(aos_core::nix_base32::is_nix_base32_byte)
    })
}

/// Reports whether a path is one canonical SHA-256 OCI blob key.
#[must_use]
pub fn admitted_oci_blob_path(path: &str) -> bool {
    path.strip_prefix("oci/blobs/sha256/")
        .is_some_and(|digest| aos_core::digest::is_lower_hex_len(digest, 64))
}

/// Returns whether a path is an exact direct-upload staging key.
#[must_use]
pub fn admitted_direct_staging_path(path: &str) -> bool {
    valid_relative_path(path, false)
        && path.len() <= 1024
        && path.ends_with("/payload")
        && path
            .split('/')
            .any(|segment| segment == ".aos-direct-upload")
}

/// Returns whether a path is an exact service-owned conditional-delete probe key.
#[must_use]
pub fn admitted_probe_path(path: &str) -> bool {
    valid_relative_path(path, false)
        && path.starts_with(".aos-internal/conditional-delete-probes/")
        && path
            .strip_prefix(".aos-internal/conditional-delete-probes/")
            .is_some_and(|name| {
                !name.is_empty()
                    && name.len() <= 128
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'-')
            })
}

pub(crate) fn valid_relative_path(path: &str, allow_empty: bool) -> bool {
    if path.len() > 2048 || (!allow_empty && path.is_empty()) {
        return false;
    }
    if !allow_empty && path.ends_with('/') {
        return false;
    }
    if path.is_empty() {
        return true;
    }
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.ends_with("//")
        || path.contains('%')
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return false;
    }
    let trimmed = path.trim_end_matches('/');
    !trimmed.is_empty()
        && trimmed
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// Provider upload IDs are opaque, but must remain bounded and printable on the wire.
fn valid_multipart_upload_id(upload_id: &str) -> bool {
    !upload_id.is_empty()
        && upload_id.len() <= 1024
        && upload_id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

fn valid_git_oid(oid: &str) -> bool {
    valid_sha256_hex(oid)
}

fn valid_sha256_hex(digest: &str) -> bool {
    aos_core::digest::is_lower_hex_len(digest, 64)
}

/// Returns whether an opaque provider upload version fits the wire contract.
///
/// Versions are nonempty strings of at most 512 bytes without control characters.
/// Callers retain actual provider metadata instead of deriving versions from
/// content hashes or keys; this validator does not establish provider provenance.
pub fn valid_provider_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 512 && !version.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding_snapshot(now: i64) -> StorageBindingSnapshot {
        StorageBindingSnapshot {
            version: 1,
            deployment_id: "deployment-1".into(),
            binding_id: 3,
            binding_resource_version: 2,
            binding_stable_id: "binding-external-1".into(),
            binding_kind: "s3".into(),
            object_bucket: "aos-fixtures".into(),
            object_prefix: "tenant".into(),
            endpoint_scheme: "https".into(),
            endpoint_host_kind: "dns".into(),
            endpoint_host_bytes: b"s3.example.test".to_vec(),
            endpoint_port: Some(443),
            signing_region: "us-west-1".into(),
            access_mode: "private".into(),
            credentials: vec![StorageCredentialReference {
                purpose: "read".into(),
                generation: 4,
                secret_version_ref: "secret://aos/s3/read/v4".into(),
                fingerprint: "b".repeat(64),
            }],
            issued_at: now,
            expires_at: now + 300,
        }
    }

    #[test]
    fn provider_upload_versions_are_opaque_bounded_and_legacy_decode_is_nullable() {
        assert!(valid_provider_version("opaque/v1 + case-sensitive"));
        assert!(valid_provider_version(&"a".repeat(512)));
        assert!(!valid_provider_version(""));
        assert!(!valid_provider_version(&"a".repeat(513)));
        assert!(!valid_provider_version("version\n"));
        // Omitting `expected_provider_version` must be rejected at deserialization;
        // explicit `null` remains accepted for legacy terminal replay.
        assert!(serde_json::from_value::<StorageWorkOperation>(serde_json::json!({
            "kind": "delete_if_matches",
            "path": "oci/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "claim_id": "old-action", "expected_etag": "\"etag\"",
            "expected_size": 4, "expected_hash": null
        }))
        .is_err());
        let operation: StorageWorkOperation = serde_json::from_value(serde_json::json!({
            "kind": "delete_if_matches",
            "path": "oci/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "claim_id": "old-action", "expected_etag": "\"etag\"",
            "expected_size": 4, "expected_provider_version": null, "expected_hash": null
        }))
        .unwrap();
        assert!(matches!(
            operation,
            StorageWorkOperation::DeleteIfMatches {
                expected_provider_version: None,
                ..
            }
        ));
        let serialized = serde_json::to_value(&operation).unwrap();
        assert!(
            serialized
                .as_object()
                .unwrap()
                .contains_key("expected_provider_version")
        );
        assert!(serialized["expected_provider_version"].is_null());

        // Old executors reject unknown fields per RPC even if a prior pairing
        // probe reached a new isolate during a rolling deployment.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyDelete {
            kind: String,
            path: String,
            claim_id: String,
            expected_etag: String,
            expected_size: u64,
            expected_hash: Option<String>,
        }
        assert!(serde_json::from_value::<LegacyDelete>(serialized.clone()).is_err());
        let mut legacy = serialized;
        legacy
            .as_object_mut()
            .unwrap()
            .remove("expected_provider_version");
        let decoded: LegacyDelete = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.kind, "delete_if_matches");
        assert_eq!(decoded.claim_id, "old-action");
        assert_eq!(decoded.expected_size, 4);
        assert_eq!(decoded.expected_etag, "\"etag\"");
        assert!(decoded.path.starts_with("oci/blobs/sha256/"));
        assert!(decoded.expected_hash.is_none());
    }

    #[test]
    fn credential_probe_admits_only_one_short_lived_exact_secret() {
        use base64::Engine as _;
        use sha2::Digest as _;

        let now = 100;
        let secret = b"probe-secret";
        let mut snapshot = binding_snapshot(now);
        snapshot.expires_at = now + 30;
        snapshot.credentials[0].fingerprint = hex::encode(Sha256::digest(secret));
        let mut request = StorageCredentialProbeRequest {
            version: 1,
            publication: StorageBindingPublication {
                snapshot,
                materials: vec![StorageCredentialMaterial {
                    selector: StorageCredentialSelector {
                        purpose: "read".into(),
                        generation: 4,
                    },
                    value_base64: base64::engine::general_purpose::STANDARD.encode(secret),
                }],
            },
            probe_token: "a".repeat(64),
        };

        assert!(request.validate("deployment-1", now).is_ok());
        request.probe_token = "../unsafe".into();
        assert_eq!(
            request.validate("deployment-1", now),
            Err(StorageWorkError::InvalidSnapshot)
        );
        request.probe_token = "a".repeat(64);
        request.publication.snapshot.expires_at = now + 31;
        assert_eq!(
            request.validate("deployment-1", now),
            Err(StorageWorkError::InvalidSnapshot)
        );
        request.publication.snapshot.expires_at = now + 30;
        request.publication.materials[0].value_base64 =
            base64::engine::general_purpose::STANDARD.encode(b"wrong-secret");
        assert_eq!(
            request.validate("deployment-1", now),
            Err(StorageWorkError::InvalidSnapshot)
        );
    }

    fn plan(now: i64) -> StorageWorkPlan {
        StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "deployment-1".into(),
            issued_at: now,
            expires_at: now + 30,
            placement_id: 12,
            placement_resource_version: 4,
            binding_id: 3,
            binding_resource_version: 2,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "tenant/registry/".into(),
            operation: StorageWorkOperation::Head {
                path: "objects/ab/1234".into(),
            },
        }
    }

    #[test]
    fn retained_plan_shape_never_supplies_a_live_authorization_time() {
        let mut retained = plan(100);
        assert!(retained.validate_observation_shape("deployment-1").is_ok());
        assert_eq!(
            retained.validate("deployment-1", 200),
            Err(StorageWorkError::InvalidTime)
        );
        assert!(
            retained
                .validate_observation_shape("another-deployment")
                .is_err()
        );

        retained.expires_at = retained.issued_at + 31;
        assert!(retained.validate_observation_shape("deployment-1").is_err());
        retained.expires_at = retained.issued_at + 30;
        retained.operation = StorageWorkOperation::Head {
            path: "../outside".into(),
        };
        assert!(retained.validate_observation_shape("deployment-1").is_err());
    }

    #[test]
    fn versioned_delete_authority_is_external_and_preserves_legacy_r2_shape() {
        let mut scoped = plan(100);
        scoped.operation = StorageWorkOperation::DeleteIfMatches {
            path: "objects/ab/1234".into(),
            claim_id: "delete-original".into(),
            expected_etag: "\"original\"".into(),
            expected_size: 4,
            expected_hash: None,
            expected_provider_version: Some("provider-version".into()),
            delete_binding_write_revision: Some(1),
            expected_incarnation: None,
        };
        assert!(scoped.validate("deployment-1", 101).is_err());

        scoped.binding_kind = "s3".into();
        scoped.binding_snapshot_revision = Some(binding_snapshot(100).revision().unwrap());
        scoped.credential_references = vec![StorageCredentialSelector {
            purpose: "delete".into(),
            generation: 4,
        }];
        assert!(scoped.validate("deployment-1", 101).is_ok());
        assert_eq!(scoped.operation.credential_purposes(), &["delete"]);

        if let StorageWorkOperation::DeleteIfMatches {
            expected_provider_version,
            ..
        } = &mut scoped.operation
        {
            *expected_provider_version = Some("null".into());
        }
        assert!(scoped.validate("deployment-1", 101).is_err());

        if let StorageWorkOperation::DeleteIfMatches {
            delete_binding_write_revision,
            ..
        } = &mut scoped.operation
        {
            *delete_binding_write_revision = None;
        }
        assert_eq!(scoped.operation.credential_purposes(), &["delete", "read"]);
        assert!(
            serde_json::to_value(&scoped.operation)
                .unwrap()
                .get("delete_binding_write_revision")
                .is_none()
        );
    }

    #[test]
    fn external_binding_plan_requires_exact_snapshot_and_credential() {
        let now = 100;
        let snapshot = binding_snapshot(now);
        let mut plan = plan(now);
        plan.binding_kind = "s3".into();
        plan.binding_snapshot_revision = Some(snapshot.revision().unwrap());
        plan.credential_references = vec![StorageCredentialSelector {
            purpose: "read".into(),
            generation: 4,
        }];

        assert!(snapshot.authorizes(&plan, "deployment-1", now + 1).is_ok());

        let mut missing_snapshot = plan.clone();
        missing_snapshot.binding_snapshot_revision = None;
        assert_eq!(
            missing_snapshot.validate("deployment-1", now + 1),
            Err(StorageWorkError::InvalidPlan)
        );

        plan.credential_references[0].generation = 3;
        assert_eq!(
            snapshot.authorizes(&plan, "deployment-1", now + 1),
            Err(StorageWorkError::InvalidSnapshot)
        );
        plan.credential_references[0].generation = 4;
        plan.binding_snapshot_revision = Some("c".repeat(64));
        assert_eq!(
            snapshot.authorizes(&plan, "deployment-1", now + 1),
            Err(StorageWorkError::InvalidSnapshot)
        );
        plan.binding_snapshot_revision = Some(snapshot.revision().unwrap());
        assert_eq!(
            snapshot.authorizes(&plan, "deployment-1", now + 301),
            Err(StorageWorkError::InvalidTime)
        );
    }

    #[test]
    fn public_binding_snapshot_cannot_authorize_a_mutation() {
        let now = 100;
        let mut snapshot = binding_snapshot(now);
        snapshot.access_mode = "public".into();
        snapshot.credentials.clear();

        let mut plan = plan(now);
        plan.binding_kind = "s3".into();
        plan.binding_snapshot_revision = Some(snapshot.revision().unwrap());
        assert!(snapshot.authorizes(&plan, "deployment-1", now + 1).is_ok());

        plan.operation = StorageWorkOperation::CreateMultipart {
            path: "nar/object.nar".into(),
        };
        assert_eq!(
            snapshot.authorizes(&plan, "deployment-1", now + 1),
            Err(StorageWorkError::InvalidSnapshot)
        );
    }

    #[test]
    fn external_copy_requires_read_and_write_credential_revisions() {
        let now = 100;
        let mut snapshot = binding_snapshot(now);
        snapshot.credentials.push(StorageCredentialReference {
            purpose: "write".into(),
            generation: 2,
            secret_version_ref: "secret://aos/s3/write/v2".into(),
            fingerprint: "c".repeat(64),
        });

        let mut plan = plan(now);
        plan.binding_kind = "s3".into();
        plan.binding_snapshot_revision = Some(snapshot.revision().unwrap());
        plan.operation = StorageWorkOperation::CopyObject {
            source_binding_id: None,
            source_placement_id: 11,
            source_placement_resource_version: 3,
            source_prefix: "tenant/source/".into(),
            path: "web/object.bin".into(),
            expected_size: 10,
            expected_etag: "\"source-version\"".into(),
        };
        plan.credential_references = vec![StorageCredentialSelector {
            purpose: "read".into(),
            generation: 4,
        }];
        assert_eq!(
            plan.validate("deployment-1", now + 1),
            Err(StorageWorkError::InvalidPlan)
        );

        plan.credential_references.push(StorageCredentialSelector {
            purpose: "write".into(),
            generation: 2,
        });
        assert!(snapshot.authorizes(&plan, "deployment-1", now + 1).is_ok());
    }

    #[test]
    fn external_multipart_completion_requires_read_and_write_credentials() {
        let now = 100;
        let mut snapshot = binding_snapshot(now);
        snapshot.credentials.push(StorageCredentialReference {
            purpose: "write".into(),
            generation: 2,
            secret_version_ref: "secret://aos/s3/write/v2".into(),
            fingerprint: "c".repeat(64),
        });

        let mut plan = plan(now);
        plan.binding_kind = "s3".into();
        plan.binding_snapshot_revision = Some(snapshot.revision().unwrap());
        plan.operation = StorageWorkOperation::CompleteMultipart {
            path: "nar/object.nar".into(),
            upload_id: "provider-upload-1".into(),
            parts: vec![aos_hub_model::storage::PartTag {
                part_number: 1,
                etag: "\"part-version\"".into(),
            }],
        };
        plan.credential_references = vec![StorageCredentialSelector {
            purpose: "write".into(),
            generation: 2,
        }];
        assert_eq!(
            plan.validate("deployment-1", now + 1),
            Err(StorageWorkError::InvalidPlan)
        );

        plan.credential_references.insert(
            0,
            StorageCredentialSelector {
                purpose: "read".into(),
                generation: 4,
            },
        );
        assert!(snapshot.authorizes(&plan, "deployment-1", now + 1).is_ok());
    }

    #[test]
    fn binding_publication_checks_each_secret_fingerprint() {
        use base64::Engine as _;

        let value = b"access-key:secret-key:us-west-1";
        let mut snapshot = binding_snapshot(100);
        snapshot.credentials[0].fingerprint = hex::encode(Sha256::digest(value));
        let publication = StorageBindingPublication {
            snapshot,
            materials: vec![StorageCredentialMaterial {
                selector: StorageCredentialSelector {
                    purpose: "read".into(),
                    generation: 4,
                },
                value_base64: base64::engine::general_purpose::STANDARD.encode(value),
            }],
        };
        assert!(publication.validate("deployment-1", 101).is_ok());
        assert_eq!(
            publication
                .credential_text(&publication.materials[0].selector, "deployment-1", 101)
                .unwrap()
                .as_str(),
            std::str::from_utf8(value).unwrap()
        );

        let mut tampered = binding_snapshot(100);
        tampered.credentials[0].fingerprint = hex::encode(Sha256::digest(value));
        let publication = StorageBindingPublication {
            snapshot: tampered,
            materials: vec![StorageCredentialMaterial {
                selector: StorageCredentialSelector {
                    purpose: "read".into(),
                    generation: 4,
                },
                value_base64: base64::engine::general_purpose::STANDARD.encode(b"wrong-secret"),
            }],
        };
        assert_eq!(
            publication.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidSnapshot)
        );
    }

    #[test]
    fn binding_revocation_has_an_exact_revision_and_short_lifetime() {
        let mut control = StorageBindingControl::Revoke {
            deployment_id: "deployment-1".into(),
            binding_id: 3,
            revision: "a".repeat(64),
            issued_at: 100,
            expires_at: 130,
        };
        assert!(control.validate("deployment-1", 101).is_ok());

        if let StorageBindingControl::Revoke { expires_at, .. } = &mut control {
            *expires_at = 200;
        }
        assert_eq!(
            control.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidTime)
        );
    }

    #[test]
    fn storage_work_is_signed_and_scoped_to_one_placement() {
        let key = StorageWorkKey::new([7; 32]).unwrap();
        let plan = plan(100);
        let body = serde_json::to_vec(&plan).unwrap();
        let signature = key.sign_body(&body).unwrap();
        let verified = key
            .verify_plan(&signature, &body, "deployment-1", 101)
            .unwrap();
        assert_eq!(verified, plan);
        assert_eq!(
            verified.object_key("objects/ab/1234").unwrap(),
            "tenant/registry/objects/ab/1234"
        );
        assert_eq!(
            key.verify_plan(&signature, &body, "deployment-2", 101),
            Err(StorageWorkError::DeploymentMismatch)
        );
        assert_eq!(
            key.verify_plan(&signature, &body, "deployment-1", 131),
            Err(StorageWorkError::InvalidTime)
        );
    }

    #[test]
    fn selector_cannot_escape_its_placement() {
        for invalid in ["/absolute", "../sibling", "a/../b", "a//b", "a%2fb", "a\\b"] {
            assert!(!valid_relative_path(invalid, false), "{invalid}");
        }
    }

    #[test]
    fn metadata_write_requires_an_admitted_path_and_exact_bounded_digest() {
        use base64::Engine as _;

        let mut work = plan(100);
        let bytes = b"StorePath: /nix/store/abc123-payload\n";
        let content_base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        let sha256 = hex::encode(Sha256::digest(bytes));
        work.operation = StorageWorkOperation::PutMetadata {
            path: "abc123.narinfo".into(),
            content_base64: content_base64.clone(),
            sha256: sha256.clone(),
        };
        assert!(work.validate("deployment-1", 101).is_ok());

        work.operation = StorageWorkOperation::PutMetadata {
            path: "nar/bulk.nar".into(),
            content_base64: content_base64.clone(),
            sha256: sha256.clone(),
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );

        work.operation = StorageWorkOperation::PutMetadata {
            path: "releases/1/pack/metadata.json".into(),
            content_base64: content_base64.clone(),
            sha256: sha256.clone(),
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );

        work.operation = StorageWorkOperation::PutMetadata {
            path: "abc123.narinfo".into(),
            content_base64,
            sha256: "0".repeat(64),
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );

        let large = vec![0; MAX_METADATA_BYTES + 1];
        work.operation = StorageWorkOperation::PutMetadata {
            path: "abc123.narinfo".into(),
            content_base64: base64::engine::general_purpose::STANDARD.encode(&large),
            sha256: hex::encode(Sha256::digest(&large)),
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn git_inspection_requires_a_canonical_sha256_oid() {
        let mut work = plan(100);
        work.operation = StorageWorkOperation::InspectGitObject {
            oid: "a".repeat(64),
        };
        assert!(work.validate("deployment-1", 101).is_ok());
        work.operation = StorageWorkOperation::InspectGitObject {
            oid: "A".repeat(64),
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn git_batch_requires_sorted_unique_bounded_oids() {
        let mut work = plan(100);
        work.operation = StorageWorkOperation::InspectGitObjects {
            oids: vec!["a".repeat(64), "b".repeat(64)],
        };
        assert!(work.validate("deployment-1", 101).is_ok());
        work.operation = StorageWorkOperation::InspectGitObjects {
            oids: vec!["b".repeat(64), "a".repeat(64)],
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
        work.operation = StorageWorkOperation::InspectGitObjects {
            oids: vec!["a".repeat(64); MAX_GIT_INSPECTION_BATCH + 1],
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn oci_composition_binds_canonical_destination_and_staged_chunks() {
        let mut work = plan(100);
        let digest = "a".repeat(64);
        let chunk = StorageOciChunkSource {
            path: "oci/uploads/session/chunks/0-attempt".into(),
            size: 4,
            sha256: "b".repeat(64),
        };
        work.operation = StorageWorkOperation::ComposeOciBlob {
            managed_effect: None,
            path: format!("oci/blobs/sha256/{digest}"),
            staging_prefix: "staging/registry".into(),
            chunks: vec![chunk.clone()],
            expected_size: 4,
            expected_sha256: digest.clone(),
        };
        assert!(work.validate("deployment-1", 101).is_ok());
        let encoded = serde_json::to_vec(&work).unwrap();
        let decoded: StorageWorkPlan = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, work);

        if let StorageWorkOperation::ComposeOciBlob { expected_size, .. } = &mut work.operation {
            *expected_size = 5;
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
        if let StorageWorkOperation::ComposeOciBlob {
            expected_size,
            chunks,
            ..
        } = &mut work.operation
        {
            *expected_size = 4;
            chunks[0].path = "../outside".into();
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
        if let StorageWorkOperation::ComposeOciBlob {
            chunks,
            expected_sha256,
            ..
        } = &mut work.operation
        {
            chunks[0] = chunk;
            *expected_sha256 = "c".repeat(64);
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn oci_staging_delete_cannot_select_a_canonical_blob() {
        let mut work = plan(100);
        work.operation = StorageWorkOperation::DeleteOciStaging {
            path: "oci/uploads/session/chunks/0-attempt".into(),
        };
        assert!(work.validate("deployment-1", 101).is_ok());

        for path in [
            "oci/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "oci/uploads/session/metadata",
            "oci/uploads/../other/chunks/0-attempt",
        ] {
            work.operation = StorageWorkOperation::DeleteOciStaging { path: path.into() };
            assert_eq!(
                work.validate("deployment-1", 101),
                Err(StorageWorkError::InvalidPlan),
                "{path}"
            );
        }
    }

    #[test]
    fn multipart_completion_requires_one_bounded_contiguous_manifest() {
        let mut work = plan(100);
        work.operation = StorageWorkOperation::CompleteMultipart {
            path: "objects/archive.nar".into(),
            upload_id: "r2-upload-1".into(),
            parts: vec![
                aos_hub_model::storage::PartTag {
                    part_number: 1,
                    etag: "a".repeat(32),
                },
                aos_hub_model::storage::PartTag {
                    part_number: 2,
                    etag: "b".repeat(32),
                },
            ],
        };
        assert!(work.validate("deployment-1", 101).is_ok());
        let encoded = serde_json::to_vec(&work).unwrap();
        let decoded: StorageWorkPlan = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, work);

        if let StorageWorkOperation::CompleteMultipart { parts, .. } = &mut work.operation {
            parts[0].etag = "a".repeat(192);
        }
        assert!(work.validate("deployment-1", 101).is_ok());
        if let StorageWorkOperation::CompleteMultipart { parts, .. } = &mut work.operation {
            parts[0].etag = "a".repeat(MAX_MULTIPART_PART_ETAG_BYTES + 1);
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );

        if let StorageWorkOperation::CompleteMultipart { parts, .. } = &mut work.operation {
            parts[0].etag = "a".repeat(32);
            parts[1].part_number = 3;
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
        if let StorageWorkOperation::CompleteMultipart {
            upload_id, parts, ..
        } = &mut work.operation
        {
            parts[1].part_number = 2;
            *upload_id = "bad\nidentity".into();
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn metadata_inspection_excludes_bulk_object_paths() {
        let mut work = plan(100);
        for path in [
            "HEAD",
            "info/refs",
            "nix-cache-info",
            "objects/info/packs",
            "objects/info/alternates",
            "tuf/timestamp.json",
            "tuf/1.root.json",
            "tuf/43.stable.json",
            "channels/stable/00",
            "abcdf.narinfo",
            "oci/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            work.operation = StorageWorkOperation::InspectMetadata { path: path.into() };
            assert!(work.validate("deployment-1", 101).is_ok(), "{path}");
        }
        for path in [
            "nar/large.nar",
            "images/disk.qcow2",
            "objects/ab/1234",
            "objects/info/alternates/extra",
            "objects/pack/pack-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pack",
            "objects/aos-index-v1/all",
            "nix-cache-info/extra",
            "tuf/timestamp.json.bak",
            "tuf/01.root.json",
            "tuf/1.root.json/extra",
            "tuf/../root.json",
            "bad-store-hash.narinfo",
            "oci/blobs/sha256/not-a-digest",
        ] {
            work.operation = StorageWorkOperation::InspectMetadata { path: path.into() };
            assert_eq!(
                work.validate("deployment-1", 101),
                Err(StorageWorkError::InvalidPlan),
                "{path}"
            );
        }
    }

    #[test]
    fn documentation_inspection_requires_one_bounded_signed_artifact() {
        let mut work = plan(100);
        let mut artifact = aos_registry_format::manifest::NativeArtifactMeta {
            store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package-docs".into(),
            nar_hash: format!("sha256:{}", "a".repeat(64)),
            nar_size: 1024,
            document_sha256: format!("sha256:{}", "b".repeat(64)),
            document_size: 512,
            references: Vec::new(),
        };
        work.operation = StorageWorkOperation::InspectDocumentation {
            package_name: "example".into(),
            package_version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            artifact: artifact.clone(),
            cursor: 0,
        };
        assert!(work.validate("deployment-1", 101).is_ok());

        artifact.nar_size = 32 * 1024 * 1024 + 1;
        work.operation = StorageWorkOperation::InspectDocumentation {
            package_name: "example".into(),
            package_version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            artifact,
            cursor: 0,
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn documentation_pages_cover_large_projections_without_bulk_results() {
        let inspection = aos_hub_model::storage::DocumentationInspection {
            document_sha256: format!("sha256:{}", "a".repeat(64)),
            search: (0..200)
                .map(|index| aos_module_docs::SearchDocument {
                    kind: "option".into(),
                    key: format!("option-{index}"),
                    title: format!("Option {index}"),
                    summary: "x".repeat(1024),
                    terms: std::collections::BTreeMap::new(),
                })
                .collect(),
        };

        let mut cursor = 0;
        let mut rows = 0;
        let mut pages = 0;
        let mut search_keys = Vec::new();
        loop {
            let page = StorageDocumentationPage::from_inspection(&inspection, cursor).unwrap();
            assert!(serde_json::to_vec(&page).unwrap().len() < MAX_RESULT_BYTES);
            rows += page.search.len();
            search_keys.extend(page.search.iter().map(|row| row.key.clone()));
            pages += 1;
            match page.next_cursor {
                Some(next) => cursor = next,
                None => break,
            }
        }
        assert!(pages > 1);
        assert_eq!(rows, inspection.search.len());
        assert_eq!(
            search_keys,
            inspection
                .search
                .iter()
                .map(|row| row.key.clone())
                .collect::<Vec<_>>()
        );
        assert!(StorageDocumentationPage::from_inspection(&inspection, rows).is_err());
    }

    #[test]
    fn oci_range_inspection_is_canonical_and_bounded() {
        let mut work = plan(100);
        let path = format!("oci/blobs/sha256/{}", "a".repeat(64));
        work.operation = StorageWorkOperation::InspectOciRange {
            path: path.clone(),
            start: 3,
            end: 6,
        };
        assert!(work.validate("deployment-1", 101).is_ok());

        work.operation = StorageWorkOperation::InspectOciRange {
            path: path.replace('a', "A"),
            start: 3,
            end: 6,
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
        work.operation = StorageWorkOperation::InspectOciRange {
            path,
            start: 3,
            end: 3 + MAX_OCI_RANGE_BYTES as u64,
        };
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn oci_inventory_hash_plan_binds_state_range_and_object_identity() {
        let mut work = plan(100);
        let path = format!("oci/blobs/sha256/{}", "a".repeat(64));
        work.operation = StorageWorkOperation::HashOciRange {
            expected_provider_version: Some("upload-v1".into()),
            path,
            start: 0,
            end: 3,
            total: 4,
            strong_etag: "\"object-version\"".into(),
            sha256_state: crate::db::OciSha256State::initial(),
            guarded_source: None,
        };
        assert!(work.validate("deployment-1", 101).is_ok());

        if let StorageWorkOperation::HashOciRange { start, .. } = &mut work.operation {
            *start = 1;
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
        if let StorageWorkOperation::HashOciRange {
            start,
            sha256_state,
            ..
        } = &mut work.operation
        {
            *start = 0;
            sha256_state.update(b"x").unwrap();
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn placement_copy_plan_rejects_the_destination_as_its_source() {
        let mut work = plan(100);
        work.operation = StorageWorkOperation::CopyObject {
            source_binding_id: None,
            source_placement_id: 11,
            source_placement_resource_version: 3,
            source_prefix: "tenant/source/".into(),
            path: "web/object.bin".into(),
            expected_size: 10,
            expected_etag: "\"source-version\"".into(),
        };
        assert!(work.validate("deployment-1", 101).is_ok());

        let destination_prefix = work.placement_prefix.clone();
        if let StorageWorkOperation::CopyObject { source_prefix, .. } = &mut work.operation {
            *source_prefix = destination_prefix;
        }
        assert_eq!(
            work.validate("deployment-1", 101),
            Err(StorageWorkError::InvalidPlan)
        );
    }

    #[test]
    fn storage_work_plan_operation_id_is_validated_and_preferred_for_dedup() {
        let mut work = plan(100);
        // Legacy plans without operation_id fall back to plan_id and omit the
        // optional field from JSON so older canonical fixtures stay identical.
        assert_eq!(work.effective_operation_id(), work.plan_id.as_str());
        let encoded_without = serde_json::to_string(&work).unwrap();
        assert!(!encoded_without.contains("operation_id"));
        let decoded_legacy: StorageWorkPlan = serde_json::from_str(&encoded_without).unwrap();
        assert_eq!(decoded_legacy.operation_id, None);
        assert_eq!(
            decoded_legacy.effective_operation_id(),
            decoded_legacy.plan_id.as_str()
        );

        // Reissuing a plan with a new plan_id keeps the same effective_operation_id.
        work.operation_id = Some("probe-put:stable-op-1".into());
        assert!(work.validate("deployment-1", 101).is_ok());
        assert_eq!(work.effective_operation_id(), "probe-put:stable-op-1");

        let mut reissued = work.clone();
        reissued.plan_id = "b".repeat(32);
        assert_ne!(work.plan_id, reissued.plan_id);
        assert_eq!(
            work.effective_operation_id(),
            reissued.effective_operation_id()
        );

        // Invalid operation_id values are rejected.
        for bad in ["", "bad space", "bad/slash", &"x".repeat(129)] {
            let mut invalid = work.clone();
            invalid.operation_id = Some(bad.into());
            assert_eq!(
                invalid.validate("deployment-1", 101),
                Err(StorageWorkError::InvalidPlan),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn delete_if_matches_rejects_omitted_expected_provider_version() {
        let omitted = r#"{
            "kind": "delete_if_matches",
            "path": "nar/example.nar",
            "claim_id": "0123456789abcdef0123456789abcdef",
            "expected_etag": "\"etag-1\"",
            "expected_size": 128,
            "expected_hash": null
        }"#;
        assert!(
            serde_json::from_str::<StorageWorkOperation>(omitted).is_err(),
            "omitting expected_provider_version must be rejected"
        );

        let explicit_null = r#"{
            "kind": "delete_if_matches",
            "path": "nar/example.nar",
            "claim_id": "0123456789abcdef0123456789abcdef",
            "expected_etag": "\"etag-1\"",
            "expected_size": 128,
            "expected_provider_version": null,
            "expected_hash": null
        }"#;
        let decoded_null: StorageWorkOperation = serde_json::from_str(explicit_null).unwrap();
        assert!(matches!(
            decoded_null,
            StorageWorkOperation::DeleteIfMatches {
                expected_provider_version: None,
                ..
            }
        ));

        let explicit_version = r#"{
            "kind": "delete_if_matches",
            "path": "nar/example.nar",
            "claim_id": "0123456789abcdef0123456789abcdef",
            "expected_etag": "\"etag-1\"",
            "expected_size": 128,
            "expected_provider_version": "upload-v1",
            "expected_hash": null
        }"#;
        let decoded_version: StorageWorkOperation = serde_json::from_str(explicit_version).unwrap();
        assert!(matches!(
            decoded_version,
            StorageWorkOperation::DeleteIfMatches {
                expected_provider_version: Some(ref v),
                expected_incarnation: None,
                ..
            } if v == "upload-v1"
        ));

        let with_incarnation = r#"{
            "kind": "delete_if_matches",
            "path": "nar/example.nar",
            "claim_id": "0123456789abcdef0123456789abcdef",
            "expected_etag": "\"etag-1\"",
            "expected_size": 128,
            "expected_provider_version": "upload-v1",
            "expected_hash": null,
            "expected_incarnation": 42
        }"#;
        let decoded_inc: StorageWorkOperation = serde_json::from_str(with_incarnation).unwrap();
        assert!(matches!(
            decoded_inc,
            StorageWorkOperation::DeleteIfMatches {
                expected_incarnation: Some(42),
                ..
            }
        ));
    }

    #[test]
    fn deterministic_operation_id_covers_mutations_and_stays_stable_across_reissues() {
        let mutating = vec![
            StorageWorkOperation::PutPreparedControl {
                path: "nix-cache-info".into(),
                sha256: "a".repeat(64),
                size: 20,
            },
            StorageWorkOperation::PutMetadata {
                path: "abc.narinfo".into(),
                content_base64: "YQ==".into(),
                sha256: "b".repeat(64),
            },
            StorageWorkOperation::DeleteOciStaging {
                path: "oci/staging/1".into(),
            },
            StorageWorkOperation::DeleteProbe {
                path: ".aos-internal/conditional-delete-probes/p1".into(),
            },
            StorageWorkOperation::CompleteMultipart {
                path: "nar/a.nar".into(),
                upload_id: "upload-42".into(),
                parts: Vec::new(),
            },
        ];
        for op in mutating {
            let first = op
                .deterministic_operation_id(7, 9)
                .expect("mutating op must produce deterministic operation_id");
            let second = op
                .deterministic_operation_id(7, 9)
                .expect("reissued op must produce same operation_id");
            assert_eq!(first, second);
            assert!(first.len() <= 128);
            assert_ne!(
                first,
                op.deterministic_operation_id(8, 9).unwrap(),
                "different placement must produce distinct operation_id"
            );
        }
        assert!(
            StorageWorkOperation::Head {
                path: "nar/a.nar".into(),
            }
            .deterministic_operation_id(7, 9)
            .is_none()
        );
    }

    #[test]
    fn dual_key_rotation_and_utf8_newline_trimming() {
        let old_secret = "old-storage-work-secret-material-0001";
        let new_secret = "new-storage-work-secret-material-0002";
        let old_key = StorageWorkKey::from_utf8_secret(&format!("{old_secret}\r\n")).unwrap();
        let rotated = StorageWorkKey::from_utf8_secret(&format!("{new_secret}\n"))
            .unwrap()
            .with_previous_utf8(&format!("{old_secret}\n"))
            .unwrap();
        let stranger = StorageWorkKey::new([9; 32]).unwrap();

        let body = b"{\"plan\":\"ok\"}";
        let old_sig = old_key.sign_body(body).unwrap();
        let new_sig = rotated.sign_body(body).unwrap();
        let stranger_sig = stranger.sign_body(body).unwrap();

        assert!(rotated.verify_body(&old_sig, body).is_ok());
        assert!(rotated.verify_body(&new_sig, body).is_ok());
        assert_eq!(
            rotated.verify_body(&stranger_sig, body),
            Err(StorageWorkError::InvalidSignature)
        );
    }
}
