//! The surface-read port: how the shared service reaches a registry's bytes.
//!
//! The registry's wire surface (loose git objects, `info/refs`, channel
//! partitions, NARs, …) lives in different stores per deployment — a local
//! filesystem or HTTP origin on the native hub, an R2 bucket on the Cloudflare
//! Worker. The shared service (the facade and the `GitService` methods) reads it
//! through two ports so the read logic is written once:
//!
//! - [`SurfaceFetch`] — read one surface path (the blob port's read side: the
//!   facade streams objects through it and the git log/diff walk commits
//!   through it), and [`list_page`](SurfaceFetch::list_page) the surface in
//!   bounded pages for storage migration and cache re-scan.
//! - [`SurfaceProvider`] — open a [`SurfaceFetch`] for an explicitly selected
//!   physical placement. The native hub resolves its binding and prefix to a
//!   filesystem or object-store reader; the Worker resolves the same record to
//!   bound R2 or an external S3-compatible origin. Every resolution requires an
//!   explicit placement; there is no resource-global binding fallback.
//!
//! Both carry the same target-conditional bound as the rest of the core ports
//! ([`BackendBounds`]): `Send + Sync` natively, unbounded on the single-threaded
//! wasm32 Worker (whose R2 futures are `?Send`).

use aos_hub_model::storage::DocumentationInspection;
use aos_hub_model::storage::WORKER_MAX_SURFACE_LIST_CURSOR_BYTES;
use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use futures_util::TryStreamExt as _;
use sha2::{Digest as _, Sha256};

#[cfg(feature = "full-service")]
pub use aos_hub_db::backend::BackendBounds;
#[cfg(feature = "full-service")]
use aos_hub_db::db::SurfacePlacementRecord;

#[cfg(all(not(feature = "full-service"), not(target_arch = "wasm32")))]
pub trait BackendBounds: Send + Sync {}
#[cfg(all(not(feature = "full-service"), not(target_arch = "wasm32")))]
impl<T: Send + Sync + ?Sized> BackendBounds for T {}

#[cfg(all(not(feature = "full-service"), target_arch = "wasm32"))]
pub trait BackendBounds {}
#[cfg(all(not(feature = "full-service"), target_arch = "wasm32"))]
impl<T: ?Sized> BackendBounds for T {}

/// Identifies semantic failures when checking an index against its stored pack.
#[derive(Debug, thiserror::Error)]
pub enum GitPackIndexVerificationError {
    /// The required companion is absent from the selected placement.
    #[error("prepared index companion pack is absent")]
    MissingCompanion,
    /// The prepared index does not describe the canonical stored pack.
    #[error("pack index does not describe its companion pack")]
    InvalidIndex,
    /// The companion differs from the exact frozen staged inventory.
    #[error("prepared index companion differs from its frozen inventory")]
    CompanionChanged,
}

/// Maximum object keys accepted from one physical placement or one cache-wide scan.
pub const MAX_SURFACE_LIST_OBJECTS: usize = 1_000_000;

/// Maximum aggregate UTF-8 key bytes accepted by one physical or cache-wide scan.
pub const MAX_SURFACE_LIST_PATH_BYTES: usize = 256 * 1024 * 1024;

/// Maximum backend pages accepted from one paginated surface listing.
pub const MAX_SURFACE_LIST_PAGES: usize = 1_024;

/// Maximum keys one listing page may return to shared code.
pub const MAX_SURFACE_LIST_PAGE_OBJECTS: usize = 1_000;

/// Maximum bytes accepted for an opaque backend listing cursor.
pub const MAX_SURFACE_LIST_CURSOR_BYTES: usize = 4 * 1024;

/// Maximum object keys retained by a Worker inventory operation.
///
/// Inventory currently crosses the storage port as an owned path vector and is
/// then indexed into bounded maps. This ceiling accommodates full four-platform
/// canonical publications while keeping simultaneous structures bounded. Native
/// deployments retain the larger general-purpose ceiling above.
pub const WORKER_MAX_SURFACE_LIST_OBJECTS: usize = 250_000;

/// Maximum aggregate key bytes retained by a Worker inventory operation.
pub const WORKER_MAX_SURFACE_LIST_PATH_BYTES: usize = 8 * 1024 * 1024;

/// Maximum keys retained in one Worker listing page.
pub const WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS: usize = 256;

/// Maximum backend pages traversed by one Worker enumeration.
pub const WORKER_MAX_SURFACE_LIST_PAGES: usize = 256;

/// One bounded, ordered page returned by [`SurfaceFetch::list_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceListPage {
    /// Strictly increasing surface-relative object keys.
    pub paths: Vec<String>,
    /// Provider-observed metadata keyed by a listed path.
    ///
    /// Backends may omit this map. Entries are reusable only when their strong
    /// version identifiers match earlier byte-verified placement evidence.
    pub evidence: BTreeMap<String, SurfaceListedEvidence>,
    /// Opaque continuation cursor, or `None` when enumeration is complete.
    pub next_cursor: Option<String>,
}

/// Provider metadata returned atomically with one listing entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceListedEvidence {
    /// Length of the listed representation in bytes.
    pub size: i64,
    /// Provider-issued strong entity tag for the listed representation.
    pub strong_etag: String,
    /// Provider upload incarnation returned with the same listing entry.
    pub provider_version: Option<String>,
}

impl SurfaceListPage {
    /// Validates the page before shared code retains or processes it.
    ///
    /// `prefix` is the surface-relative prefix the page was requested under
    /// (see [`SurfaceFetch::list_page`]); every listed key must lie under it.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized page or cursor, empty/unsorted keys,
    /// a key outside `prefix`, or a cursor repeated by the backend.
    pub fn validate(
        &self,
        requested_limit: usize,
        prefix: &str,
        prior_cursor: Option<&str>,
    ) -> Result<()> {
        let cursor_limit = surface_list_cursor_limit();
        validate_surface_list_prefix(prefix)?;
        if requested_limit == 0 || self.paths.len() > requested_limit {
            bail!("surface listing returned more keys than requested");
        }
        if self.evidence.iter().any(|(path, evidence)| {
            self.paths.binary_search(path).is_err()
                || evidence.size < 0
                || evidence.provider_version.as_deref().is_some_and(|version| {
                    !aos_hub_db::storage_work::valid_provider_version(version)
                })
                || aos_hub_model::delivery_http::strong_if_match_etag(&evidence.strong_etag)
                    .is_err()
        }) {
            bail!("surface listing returned invalid provider evidence");
        }
        if self
            .next_cursor
            .as_ref()
            .is_some_and(|cursor| cursor.is_empty() || cursor.len() > cursor_limit)
        {
            bail!("surface listing returned an invalid continuation cursor");
        }
        if self.next_cursor.is_some() && self.next_cursor.as_deref() == prior_cursor {
            bail!("surface listing returned a repeated continuation cursor");
        }
        let mut prior: Option<&str> = None;
        for path in &self.paths {
            if path.is_empty()
                || path.len() > cursor_limit
                || prior.is_some_and(|value| value >= path.as_str())
            {
                bail!("surface listing page keys are not strictly increasing");
            }
            if !path.starts_with(prefix) {
                bail!("surface listing page key escaped the requested prefix");
            }
            prior = Some(path);
        }
        if self.paths.is_empty() && self.next_cursor.is_some() {
            bail!("surface listing returned an empty non-terminal page");
        }
        Ok(())
    }
}

/// Maximum bytes accepted for a listing cursor or key on this platform.
fn surface_list_cursor_limit() -> usize {
    if cfg!(target_arch = "wasm32") {
        WORKER_MAX_SURFACE_LIST_CURSOR_BYTES
    } else {
        MAX_SURFACE_LIST_CURSOR_BYTES
    }
}

/// Validates a surface-relative listing prefix for [`SurfaceFetch::list_page`].
///
/// The empty prefix walks the whole surface. Any other prefix is a relative
/// key fragment: it may end mid-component, but it must not be absolute, must
/// not contain `.` or `..` components, and must fit the platform key bound, so
/// a backend can compose it directly onto its own placement prefix.
///
/// # Errors
///
/// Returns an error for an absolute, dot-traversing, or oversized prefix.
pub fn validate_surface_list_prefix(prefix: &str) -> Result<()> {
    if prefix.len() > surface_list_cursor_limit() {
        bail!("surface listing prefix is too large");
    }
    if prefix.starts_with('/') {
        bail!("surface listing prefix must be surface-relative");
    }
    if prefix
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        bail!("surface listing prefix must not traverse directories");
    }
    Ok(())
}

/// Tracks fail-closed object-count and key-byte bounds while enumerating a surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceListingBudget {
    object_count: usize,
    path_bytes: usize,
    max_objects: usize,
    max_path_bytes: usize,
}

impl Default for SurfaceListingBudget {
    fn default() -> Self {
        #[cfg(target_arch = "wasm32")]
        let (max_objects, max_path_bytes) = (
            WORKER_MAX_SURFACE_LIST_OBJECTS,
            WORKER_MAX_SURFACE_LIST_PATH_BYTES,
        );
        #[cfg(not(target_arch = "wasm32"))]
        let (max_objects, max_path_bytes) = (MAX_SURFACE_LIST_OBJECTS, MAX_SURFACE_LIST_PATH_BYTES);
        Self {
            object_count: 0,
            path_bytes: 0,
            max_objects,
            max_path_bytes,
        }
    }
}

impl SurfaceListingBudget {
    /// Creates a budget with explicit platform limits.
    #[must_use]
    pub const fn with_limits(max_objects: usize, max_path_bytes: usize) -> Self {
        Self {
            object_count: 0,
            path_bytes: 0,
            max_objects,
            max_path_bytes,
        }
    }

    /// Accounts for one listed key.
    ///
    /// # Errors
    ///
    /// Returns an error when the object-count or aggregate key-byte bound would
    /// be exceeded, including integer overflow.
    pub fn record(&mut self, path: &str) -> Result<()> {
        self.object_count = self
            .object_count
            .checked_add(1)
            .context("surface listing object count overflowed")?;
        self.path_bytes = self
            .path_bytes
            .checked_add(path.len())
            .context("surface listing path bytes overflowed")?;
        if self.object_count > self.max_objects {
            bail!(
                "surface listing exceeded the {} object limit",
                self.max_objects
            );
        }
        if self.path_bytes > self.max_path_bytes {
            bail!(
                "surface listing exceeded the {} byte key limit",
                self.max_path_bytes
            );
        }
        Ok(())
    }
}

/// Streaming HTTP body type used by [`StreamedRead`].
pub use axum::body::Body as StreamBody;
/// Body-inspection trait for checking whether a [`StreamBody`] is empty.
pub use axum::body::HttpBody as StreamHttpBody;

/// A streaming read of a surface object: the body, the object's total size, and
/// the served byte range (`None` = the whole object was served).
///
/// The body is an [`axum::body::Body`] — a stream — so the *same* shared serve
/// path streams on both shells: the native hub wraps a `tokio` file
/// `ReaderStream`, the Worker wraps an R2 ranged-GET stream. Neither buffers a
/// NAR into memory.
pub struct StreamedRead {
    /// The (streaming) response body for the object or the requested range.
    pub body: axum::body::Body,
    /// The object's full byte length (the `Content-Range` denominator).
    pub total: u64,
    /// The inclusive `(start, end)` byte range actually served, or `None` for a
    /// whole-object read (a `200` rather than a `206`).
    pub range: Option<(u64, u64)>,
    /// Strong identity for the exact object handle or immutable snapshot that produced `body`.
    ///
    /// Signed-image delivery requires this value and compares it with the
    /// version observed while hashing the object. A content-derived token is
    /// valid only when derived from the actual response snapshot, never from
    /// expected catalog metadata.
    pub strong_etag: Option<String>,
    /// Exact native snapshot lease acquired for pre-commit verification.
    pub snapshot_lease_id: Option<String>,
}

/// Size and strong version observed together for one delivery object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceDeliveryHead {
    /// Full object size in bytes.
    pub size: u64,
    /// Provider-issued strong entity tag for the same metadata snapshot.
    pub strong_etag: String,
}

/// Placement-scoped identity evidence collected from one physical object.
///
/// The SHA-256 digest and size are derived from the bytes returned by that
/// placement. `strong_etag` is populated only when the backend returned a
/// strong entity tag; callers must not synthesize one from a hash or key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceObjectEvidence {
    /// SHA-256 of the physical bytes observed at this placement.
    pub sha256: [u8; 32],
    /// Length of the physical object in bytes.
    pub size: i64,
    /// Backend-issued strong entity tag, if the backend exposes one.
    pub strong_etag: Option<String>,
    /// Provider-issued upload incarnation of the bytes that were hashed.
    pub provider_version: Option<String>,
}

/// Metadata from one provider observation before or after inventory hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceInventoryHead {
    /// Full physical object size in bytes.
    pub size: i64,
    /// Backend-issued strong tag for this snapshot.
    pub strong_etag: Option<String>,
    /// Provider-issued upload incarnation, when exposed by the backend.
    pub provider_version: Option<String>,
    /// Existing protected source receipt, never renewed by metadata observation.
    pub guarded_source:
        Option<aos_hub_db::storage_work::protected_inspection::ProtectedInspectionSource>,
}

/// One exact ranged object chunk used by resumable provider inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceInventoryChunk {
    /// Exact bytes in the requested inclusive range.
    pub bytes: Vec<u8>,
    /// Full object size observed by the same ranged response.
    pub total: u64,
    /// Inclusive byte range served by the provider.
    pub range: (u64, u64),
    /// Provider-issued strong entity tag for this object snapshot.
    pub strong_etag: String,
    /// Provider upload version from the same ranged response.
    pub provider_version: Option<String>,
}

/// One exact inventory range hashed into a portable SHA-256 continuation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceInventoryHashChunk {
    /// Full object size observed by the ranged response.
    pub total: u64,
    /// Inclusive byte range hashed by the provider adapter.
    pub range: (u64, u64),
    /// Provider-issued strong tag for the ranged object snapshot.
    pub strong_etag: String,
    /// Provider upload version from the same ranged response.
    pub provider_version: Option<String>,
    /// SHA-256 state after the exact range.
    pub sha256_state: aos_hub_db::db::OciSha256State,
    /// Exact original protected source held while this range was consumed.
    pub guarded_source:
        Option<aos_hub_db::storage_work::protected_inspection::ProtectedInspectionSource>,
}

/// One signed package documentation artifact requested for storage-local
/// index-field inspection.
#[derive(Debug, Clone, Copy)]
pub struct DocumentationInspectionRequest<'a> {
    /// Exact package name from the signed release manifest.
    pub package_name: &'a str,
    /// Exact package version from the signed release manifest.
    pub package_version: &'a str,
    /// Exact platform from the signed release manifest.
    pub platform: &'a str,
    /// Signed immutable NAR and document identity.
    pub artifact: &'a aos_registry_format::manifest::NativeArtifactMeta,
}

/// Verified compact projection of one canonical release-surface OS image
/// metadata document observed from a surface object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalImageMetadataInspection {
    /// Full raw byte length of the `metadata` JSON object on the surface.
    pub size: u64,
    /// Lowercase 64-hex SHA-256 of the complete raw `metadata` JSON bytes.
    pub sha256: String,
    /// Compact projected metadata fields needed by the image indexer.
    pub metadata: aos_hub_db::storage_work::ProjectedCanonicalImageMetadata,
}

/// Read access to a registry surface by relative path (the "Blobs" read port).
///
/// Mirrors the native hub's surface reader so the relocated read logic (facade,
/// git walk) is single-source across both deployments.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait SurfaceFetch: BackendBounds {
    /// Fetch one surface path.
    ///
    /// Returns `Ok(None)` when the path definitively does not exist (missing
    /// object, HTTP 404, absent R2 key) — a meaningful state for channel
    /// partition probing — and an error for transport failures.
    ///
    /// # Errors
    ///
    /// Returns an error for IO/transport failures other than absence.
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>>;

    /// Fetches metadata paths in input order, including explicit absent entries.
    ///
    /// Local adapters retain bounded concurrent reads. Remote adapters may combine
    /// and paginate storage work while returning exactly one observation per path.
    /// Callers bound the number of paths to limit local concurrency and memory.
    ///
    /// # Errors
    ///
    /// Returns an error if any metadata read fails for a reason other than absence.
    async fn fetch_metadata_batch(&self, paths: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        let mut results = Vec::with_capacity(paths.len());
        for chunk in paths.chunks(32) {
            results.extend(
                futures_util::future::try_join_all(chunk.iter().map(|path| self.fetch(path)))
                    .await?,
            );
        }
        Ok(results)
    }

    /// Observes one exact object version for a hybrid delivery grant.
    ///
    /// The provider must obtain size and strong ETag from the same HEAD. Only
    /// storage adapters that can do so implement this method.
    ///
    /// # Errors
    ///
    /// Returns an error when this adapter cannot issue grants or HEAD fails.
    async fn delivery_head(&self, _path: &str) -> Result<Option<SurfaceDeliveryHead>> {
        bail!("this surface does not support hybrid delivery grants")
    }

    /// Selects a fresh uncached upstream after an observed storage miss.
    ///
    /// Returns control metadata only. Native never opens the upstream body;
    /// the authenticated public Worker executes the separately qualified read.
    ///
    /// # Errors
    /// Returns an error for unsupported mirror semantics or changed current pins.
    async fn live_delivery(
        &self,
        _path: &str,
    ) -> Result<Option<aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryTarget>> {
        Ok(None)
    }

    /// Whether Git objects are decoded beside storage through a typed query.
    ///
    /// Indexers use this to skip eager bundle hydration in hybrid mode. Local
    /// adapters retain their existing bundle preload and loose-object path.
    fn storage_local_git_inspection(&self) -> bool {
        false
    }

    /// Whether exact tree predicates return verified rows rather than source bodies.
    fn storage_local_tree_projection(&self) -> bool {
        false
    }

    /// Selects exact named entries from a verified tree in bounded ordered pages.
    ///
    /// Local adapters verify canonical loose bytes through the same projector.
    /// Hybrid adapters execute the predicate beside storage and never fetch a
    /// raw tree as a fallback. Absence is distinct from an empty matching page.
    ///
    /// # Errors
    /// Returns an error for invalid predicates, changed source identity,
    /// malformed trees, source/result limits or transport failures.
    async fn inspect_git_tree_entries(
        &self,
        oid: aos_registry_format::object::Oid,
        names: &[String],
        cursor: Option<&aos_hub_db::tree_projection::GitTreeCursor>,
    ) -> Result<Option<aos_hub_db::tree_projection::GitTreeEntriesPage>> {
        use aos_registry_format::object::{self, ObjectKind};

        aos_hub_db::tree_projection::validate_request(&oid.to_hex(), names, cursor)?;
        let Some(loose) = self
            .fetch_bounded(
                &oid.loose_path(),
                object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES as usize,
            )
            .await?
        else {
            return Ok(None);
        };
        let (kind, content) = object::decode_loose_with_limit(
            &loose,
            Some(oid),
            aos_hub_db::tree_projection::MAX_TREE_INFLATED_BYTES,
        )?;
        anyhow::ensure!(
            kind == ObjectKind::Tree,
            "selected Git object is not a tree"
        );
        let source = hex::encode(Sha256::digest(&loose));
        aos_hub_db::tree_projection::project_tree(&oid.to_hex(), &content, names, cursor, &source)
            .map(Some)
    }

    /// Whether bounded SHA-256 verification runs beside object storage.
    ///
    /// The image indexer uses this to avoid transferring signed image bodies
    /// to the control-plane runtime.
    fn storage_local_sha256(&self) -> bool {
        false
    }

    /// Whether documentation NARs are parsed beside object storage.
    fn storage_local_documentation_inspection(&self) -> bool {
        false
    }

    /// Returns only verified index fields for one signed documentation artifact.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported inspection, invalid bytes, or transport
    /// failure. The selected artifact and package identity must match the
    /// signed release metadata supplied by the caller.
    async fn inspect_package_documentation(
        &self,
        _package_name: &str,
        _package_version: &str,
        _platform: &str,
        _artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    ) -> Result<DocumentationInspection> {
        bail!("this surface does not support storage-local documentation inspection")
    }

    /// Returns verified index fields for a slice of signed documentation
    /// artifacts in request order.
    ///
    /// Adapters without a batch storage-work protocol fall back to bounded
    /// concurrent calls to [`inspect_package_documentation`](Self::inspect_package_documentation).
    ///
    /// # Errors
    ///
    /// Returns an error if any artifact fails verification or transport.
    async fn inspect_package_documentation_batch(
        &self,
        requests: &[DocumentationInspectionRequest<'_>],
    ) -> Result<Vec<DocumentationInspection>> {
        let mut results = Vec::with_capacity(requests.len());
        for chunk in requests.chunks(8) {
            let chunk_results = futures_util::future::try_join_all(chunk.iter().map(|request| {
                self.inspect_package_documentation(
                    request.package_name,
                    request.package_version,
                    request.platform,
                    request.artifact,
                )
            }))
            .await?;
            results.extend(chunk_results);
        }
        Ok(results)
    }

    /// Returns the canonical document parsed and verified beside storage.
    ///
    /// # Errors
    /// Returns an error for unsupported projection, invalid source identity,
    /// oversized content, or a document inconsistent with the signed artifact.
    async fn package_documentation_content(
        &self,
        _package_name: &str,
        _package_version: &str,
        _platform: &str,
        _artifact: &aos_registry_format::manifest::NativeArtifactMeta,
    ) -> Result<Vec<u8>> {
        bail!("this surface does not support storage-local documentation content")
    }

    /// Reads one verified Git object through a storage-local inspection port.
    ///
    /// Only providers returning `true` from
    /// [`storage_local_git_inspection`](Self::storage_local_git_inspection)
    /// may implement this path. The caller rehashes the decoded content.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported inspection, transport failure, or an
    /// invalid Git object projection.
    async fn inspect_git_object(
        &self,
        _oid: aos_registry_format::object::Oid,
    ) -> Result<Option<(aos_registry_format::object::ObjectKind, Vec<u8>)>> {
        bail!("this surface does not support storage-local Git inspection")
    }

    /// Reads several verified Git objects in request order beside storage.
    ///
    /// Adapters without a batch protocol use their single-object inspection
    /// path. Callers verify every returned OID before retaining it.
    ///
    /// # Errors
    ///
    /// Returns an error for transport failure or an invalid projection.
    async fn inspect_git_objects(
        &self,
        oids: &[aos_registry_format::object::Oid],
    ) -> Result<Vec<Option<(aos_registry_format::object::ObjectKind, Vec<u8>)>>> {
        let mut objects = Vec::with_capacity(oids.len());
        for oid in oids {
            objects.push(self.inspect_git_object(*oid).await?);
        }
        Ok(objects)
    }

    /// Verifies a prepared Git index against its exact stored companion pack.
    ///
    /// Hybrid implementations read and parse the companion in Workers.
    /// The optional SHA-256 pins the complete encoded companion body.
    ///
    /// # Errors
    /// Returns an error for a missing, oversized, changed or malformed companion,
    /// an invalid index, or failed storage-side verification.
    async fn verify_git_pack_index(
        &self,
        path: &str,
        index: &[u8],
        companion_sha256: Option<&str>,
    ) -> Result<()> {
        let companion = aos_registry_format::pack_index::companion_pack_path(path)
            .ok_or(GitPackIndexVerificationError::InvalidIndex)?;
        let pack = self
            .fetch_bounded(
                &companion,
                aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES as usize,
            )
            .await?
            .ok_or(GitPackIndexVerificationError::MissingCompanion)?;
        if companion_sha256.is_some_and(|expected| hex::encode(Sha256::digest(&pack)) != expected) {
            return Err(GitPackIndexVerificationError::CompanionChanged.into());
        }
        aos_registry_format::pack_index::validate_against_pack(path, index, &pack)
            .map_err(|_| GitPackIndexVerificationError::InvalidIndex.into())
    }

    /// Reads a bounded OCI range needed to inspect legacy layer metadata.
    ///
    /// This separate port keeps public blob delivery on the storage Worker in
    /// hybrid deployments. Local readers use their ordinary ranged stream.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported or invalid range or backend failure.
    async fn inspect_oci_range(
        &self,
        path: &str,
        range: (u64, u64),
    ) -> Result<Option<StreamedRead>> {
        self.fetch_stream(path, Some(range)).await
    }

    /// Reads, hashes, and projects one canonical release-surface OS image
    /// metadata document
    /// (`releases/<class>/<release>/images/<variant>/<platform>/metadata`).
    ///
    /// The default implementation reads bounded raw bytes through
    /// [`fetch_bounded`](Self::fetch_bounded), computes SHA-256 over the raw
    /// bytes, and extracts only the compact indexer fields. Hybrid adapters
    /// execute the bounded read, hash, and projection beside storage so large
    /// `aos.image.metadata/v2` documents never cross the Native-Worker boundary
    /// raw.
    ///
    /// Returns `Ok(None)` when the object does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-canonical metadata path, oversized or
    /// malformed JSON, invalid metadata fields, or transport failures.
    async fn inspect_canonical_image_metadata(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<Option<CanonicalImageMetadataInspection>> {
        anyhow::ensure!(
            aos_hub_db::storage_work::admitted_canonical_image_metadata_path(path),
            "canonical image metadata inspection requires a canonical release metadata path"
        );
        let effective_max =
            max_bytes.min(aos_hub_db::storage_work::MAX_CANONICAL_IMAGE_METADATA_BYTES);
        let Some(bytes) = self.fetch_bounded(path, effective_max).await? else {
            return Ok(None);
        };
        let size =
            u64::try_from(bytes.len()).context("canonical image metadata length exceeds u64")?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let metadata = aos_hub_db::storage_work::project_canonical_image_metadata(&bytes)
            .with_context(|| format!("parsing canonical image metadata '{path}'"))?;
        Ok(Some(CanonicalImageMetadataInspection {
            size,
            sha256,
            metadata,
        }))
    }

    /// Stream one surface path, optionally just the inclusive byte `range`.
    ///
    /// The streaming counterpart of [`fetch`](Self::fetch) and the single read
    /// path the shared cache facade serves NAR/narinfo through, so the native hub
    /// and the Worker stream identically. Returns `Ok(None)` when the path does
    /// not exist.
    ///
    /// The provided default buffers via [`fetch`](Self::fetch) and wraps the
    /// (optionally sliced) bytes in a one-chunk body — correct on any store. An
    /// implementation whose store streams natively (a filesystem `ReaderStream`,
    /// an R2 ranged GET) **should override this** so a large NAR never lands in
    /// memory.
    ///
    /// # Errors
    ///
    /// Returns an error for IO/transport failures other than absence.
    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        let Some(bytes) = self.fetch(path).await? else {
            return Ok(None);
        };
        let total = bytes.len() as u64;
        match range {
            Some((start, end)) if start <= end && start < total => {
                let end = end.min(total.saturating_sub(1));
                let slice = bytes[start as usize..=end as usize].to_vec();
                Ok(Some(StreamedRead {
                    body: axum::body::Body::from(slice),
                    total,
                    range: Some((start, end)),
                    strong_etag: None,
                    snapshot_lease_id: None,
                }))
            }
            _ => Ok(Some(StreamedRead {
                body: axum::body::Body::from(bytes),
                total,
                range: None,
                strong_etag: None,
                snapshot_lease_id: None,
            })),
        }
    }

    /// Returns a provider version retained from an already completed inspection read.
    ///
    /// The default reports no version. An installed reader must match the exact
    /// path, size and tag; this hook must not perform discovery or mint evidence.
    ///
    /// # Errors
    /// Refuses missing, ambiguous or substituted completed-read observations.
    async fn inspection_provider_version(
        &self,
        _path: &str,
        _size: u64,
        _etag: &str,
    ) -> Result<Option<String>> {
        Ok(None)
    }

    /// The byte length of the object at `path`, or `None` when it does not exist.
    ///
    /// Used by the write facade to compute the *overwrite delta* charged against
    /// an org's storage quota: a `Some(old)` means the path already holds `old`
    /// bytes, so a `PUT` of `new` bytes charges `new - old`; a `None` charges the
    /// full new size as a brand-new object.
    ///
    /// The provided default reads the whole object and measures it, so an
    /// implementation that already pays for the full fetch loses nothing; an
    /// implementation whose store exposes object metadata cheaply (a filesystem
    /// `stat`, an R2 `head`) should override this to avoid streaming the body
    /// just to learn its length.
    ///
    /// # Errors
    ///
    /// Returns an error for IO/transport failures other than absence.
    async fn size(&self, path: &str) -> Result<Option<u64>> {
        Ok(self.fetch(path).await?.map(|bytes| bytes.len() as u64))
    }

    /// Reads one small semantic object without trusting its body size.
    ///
    /// The declared size is checked before body allocation, then the streamed
    /// body is independently capped and required to match that declaration.
    ///
    /// # Errors
    ///
    /// Returns an error when metadata or body transport fails, the declared or
    /// streamed size exceeds `max_bytes`, or the object changes while read.
    async fn fetch_bounded(&self, path: &str, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let Some(declared) = self.size(path).await? else {
            return Ok(None);
        };
        let declared = usize::try_from(declared).context("surface object size is too large")?;
        if declared > max_bytes {
            bail!("surface object '{path}' exceeds the {max_bytes} byte semantic limit");
        }
        let Some(read) = self.fetch_stream(path, None).await? else {
            bail!("surface object '{path}' disappeared after its metadata read");
        };
        if read.total != declared as u64 {
            bail!("surface object '{path}' changed after its metadata read");
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(declared)
            .context("allocating bounded surface object")?;
        let mut stream = read.body.into_data_stream();
        while let Some(chunk) = stream.try_next().await? {
            let next = bytes
                .len()
                .checked_add(chunk.len())
                .context("surface object body size overflowed")?;
            if next > max_bytes || next > declared {
                bail!("surface object '{path}' exceeded its declared or semantic size");
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() != declared {
            bail!("surface object '{path}' did not match its declared size");
        }
        Ok(Some(bytes))
    }

    /// Parses bounded OCI metadata beside the exact stored document bytes.
    ///
    /// Hybrid implementations must authenticate an independent storage-side
    /// readback. Standalone stores retain their ordinary exact-byte path.
    ///
    /// # Errors
    /// Returns an error for changed original bytes, invalid OCI metadata or an
    /// unavailable authenticated projection. Missing storage returns `None`.
    async fn oci_document_projection(
        &self,
        path: &str,
        descriptor: &aos_oci_types::Descriptor,
        admission: Option<&aos_hub_db::hybrid_ingress::HybridOciManifestAdmission>,
    ) -> Result<Option<aos_hub_db::oci_projection::guard::VerifiedOciProjection>> {
        let _ = (path, descriptor, admission);
        bail!("this surface does not provide independent OCI metadata readback")
    }

    /// Enumerates one ordered page of surface-relative object paths under
    /// `prefix`.
    ///
    /// Returns the logical paths [`fetch`](Self::fetch) accepts (e.g.
    /// `objects/ab/cd…`, `nar/…`, `<hash>.narinfo`, `nix-cache-info`). The
    /// store (the bucket, the source of truth) is authoritative; this is how
    /// the hub re-derives what it holds when it cannot enumerate from the
    /// derived relational index alone:
    ///
    /// - **Storage migration** copies every listed object to the new backend.
    /// - **Cache re-scan** rebuilds the `cache_objects` index from the
    ///   narinfos it lists, reconciling drift after a direct (`apr`-presigned)
    ///   upload that bypassed the facade write-through.
    /// - **OCI provider inventory** hashes every blob under
    ///   `oci/blobs/sha256/` on a registry placement that also holds the
    ///   binary cache and git objects.
    ///
    /// `prefix` is a surface-relative key prefix (see
    /// [`validate_surface_list_prefix`]); the empty string walks the whole
    /// surface. A backend applies it natively, as an object-store list prefix
    /// or a filesystem walk rooted at the prefix, never by enumerating the
    /// surface and filtering, so a caller pays only for the namespace it asks
    /// for. Every returned key starts with `prefix`.
    ///
    /// `cursor` is the opaque value returned by the preceding page of the same
    /// prefix and is meaningful only for that prefix. Keys within a page must
    /// be strictly increasing and a backend must never return an empty
    /// non-terminal page. The default errors, so an HTTP-only origin with no
    /// index need not implement enumeration.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot enumerate, for an invalid
    /// prefix, or on IO/transport failure.
    async fn list_page(
        &self,
        _prefix: &str,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<SurfaceListPage> {
        anyhow::bail!(
            "this surface ({}) does not support listing",
            self.describe()
        )
    }

    /// Lists one page through the same mandatory provider-side prefix contract.
    ///
    /// The cursor belongs to this exact prefix walk for the lifetime of the
    /// inventory generation. Returned paths still require page validation.
    ///
    /// # Errors
    ///
    /// Returns an error when listing fails or the backend rejects the cursor.
    async fn list_page_with_prefix(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<SurfaceListPage> {
        self.list_page(prefix, cursor, limit).await
    }

    /// Returns a backend-issued strong entity tag for one object, when available.
    ///
    /// Implementations must return `None` for weak tags. A backend may return
    /// a digest of bytes it actually snapshotted, but must not synthesize a tag
    /// from the object key, expected database hash, or size.
    ///
    /// # Errors
    ///
    /// Returns an error for metadata transport failures.
    async fn inventory_strong_etag(&self, _path: &str) -> Result<Option<String>> {
        Ok(None)
    }

    /// Returns the backend-observed object size without consuming its body.
    ///
    /// # Errors
    ///
    /// Returns an error for metadata transport failure or a size too large to
    /// represent in the shared database contract.
    async fn inventory_size(&self, path: &str) -> Result<Option<i64>> {
        self.fetch_stream(path, None)
            .await?
            .map(|read| i64::try_from(read.total).context("surface object size exceeds i64"))
            .transpose()
    }

    /// Observes inventory metadata without consuming the object body.
    ///
    /// Incarnation-aware backends override this fallback with a single HEAD.
    ///
    /// # Errors
    ///
    /// Returns an error for metadata transport failure or invalid size.
    async fn inventory_head(&self, path: &str) -> Result<Option<SurfaceInventoryHead>> {
        let Some(size) = self.inventory_size(path).await? else {
            return Ok(None);
        };
        Ok(Some(SurfaceInventoryHead {
            size,
            strong_etag: self.inventory_strong_etag(path).await?,
            provider_version: None,
            guarded_source: None,
        }))
    }

    /// Streams one object and derives placement-scoped inventory evidence.
    ///
    /// The default deliberately hashes the streamed bytes and separately asks
    /// the backend for a real strong tag. Returning an expected database hash
    /// as if it were observed is forbidden.
    ///
    /// # Errors
    ///
    /// Returns an error for transport failure or an object too large to model.
    async fn inventory_evidence(&self, path: &str) -> Result<Option<SurfaceObjectEvidence>> {
        self.inventory_evidence_bounded(path, u64::MAX).await
    }

    /// Streams one object without reading beyond an accepted byte ceiling.
    ///
    /// Implementations reject an oversized declaration before consuming the
    /// body and abort as soon as a broken transport exceeds either its declared
    /// length or `maximum_bytes`.
    ///
    /// # Errors
    ///
    /// Returns an error for transport failure, an oversized declaration or
    /// stream, a length mismatch, or an object too large to model.
    async fn inventory_evidence_bounded(
        &self,
        path: &str,
        maximum_bytes: u64,
    ) -> Result<Option<SurfaceObjectEvidence>> {
        let before_etag = self.inventory_strong_etag(path).await?;
        let Some(read) = self.fetch_stream(path, None).await? else {
            return Ok(None);
        };
        let expected_size = read.total;
        if expected_size > maximum_bytes {
            anyhow::bail!(
                "surface object '{path}' declares {expected_size} bytes, exceeding the {maximum_bytes}-byte inventory limit"
            );
        }
        let mut stream = read.body.into_data_stream();
        let mut hasher = Sha256::new();
        let mut observed_size = 0_u64;
        while let Some(chunk) = stream.try_next().await? {
            observed_size = observed_size
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("surface object '{path}' size overflowed"))?;
            if observed_size > expected_size || observed_size > maximum_bytes {
                anyhow::bail!(
                    "surface object '{path}' exceeded its bounded inventory length while streaming"
                );
            }
            hasher.update(&chunk);
        }
        if observed_size != expected_size {
            anyhow::bail!(
                "surface object '{path}' changed while inventory streamed it: expected {expected_size} bytes, observed {observed_size}"
            );
        }
        let after_etag = self.inventory_strong_etag(path).await?;
        if before_etag != after_etag {
            anyhow::bail!("surface object '{path}' changed while inventory observed it");
        }
        let size = i64::try_from(observed_size)
            .map_err(|_| anyhow::anyhow!("surface object '{path}' is too large"))?;
        Ok(Some(SurfaceObjectEvidence {
            provider_version: None,
            sha256: hasher.finalize().into(),
            size,
            strong_etag: after_etag,
        }))
    }

    /// Reads one exact bounded range for resumable provider inventory hashing.
    ///
    /// The default uses the provider's streaming range implementation and
    /// rejects a response whose total, served range, strong identity, or byte
    /// count differs from the request. Production placement adapters override
    /// [`fetch_stream`](Self::fetch_stream), so this never requires retaining a
    /// complete large object in the Worker or native Hub.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid range, transport failure, missing strong
    /// entity tag, response identity mismatch, or a body exceeding the exact
    /// requested range.
    async fn inventory_chunk_bounded(
        &self,
        path: &str,
        offset: u64,
        expected_total: u64,
        maximum_bytes: u64,
    ) -> Result<Option<SurfaceInventoryChunk>> {
        if maximum_bytes == 0 || offset >= expected_total {
            bail!("surface inventory chunk range is invalid");
        }
        let end = offset
            .checked_add(maximum_bytes.saturating_sub(1))
            .context("surface inventory chunk range overflowed")?
            .min(expected_total.saturating_sub(1));
        let expected_len = end
            .checked_sub(offset)
            .and_then(|length| length.checked_add(1))
            .context("surface inventory chunk length overflowed")?;
        let Some(read) = self.fetch_stream(path, Some((offset, end))).await? else {
            return Ok(None);
        };
        if read.total != expected_total || read.range != Some((offset, end)) {
            bail!("surface inventory chunk response range or total changed");
        }
        let strong_etag = aos_hub_model::delivery_http::strong_if_match_etag(
            &read
                .strong_etag
                .context("surface inventory chunk has no strong entity tag")?,
        )?;

        let mut stream = read.body.into_data_stream();
        let mut bytes = Vec::with_capacity(
            usize::try_from(expected_len).context("surface inventory chunk exceeds usize")?,
        );
        while let Some(chunk) = stream.try_next().await? {
            let next_len = bytes
                .len()
                .checked_add(chunk.len())
                .context("surface inventory chunk size overflowed")?;
            if u64::try_from(next_len)? > expected_len {
                bail!("surface inventory chunk exceeded its requested range");
            }
            bytes.extend_from_slice(&chunk);
        }
        if u64::try_from(bytes.len())? != expected_len {
            bail!("surface inventory chunk did not fill its requested range");
        }
        Ok(Some(SurfaceInventoryChunk {
            provider_version: None,
            bytes,
            total: read.total,
            range: (offset, end),
            strong_etag,
        }))
    }

    /// Hashes one bounded inventory range, returning only resumable state.
    ///
    /// Local adapters use their bounded range read. A remote storage adapter
    /// overrides this method so object bytes remain beside the provider.
    ///
    /// # Errors
    /// Returns an error for a malformed prior state or a failed range read.
    async fn inventory_hash_chunk_bounded(
        &self,
        path: &str,
        offset: u64,
        expected_total: u64,
        maximum_bytes: u64,
        strong_etag: &str,
        expected_provider_version: Option<&str>,
        mut sha256_state: aos_hub_db::db::OciSha256State,
    ) -> Result<Option<SurfaceInventoryHashChunk>> {
        sha256_state.validate()?;
        anyhow::ensure!(
            sha256_state.total_bytes == offset,
            "inventory hash state differs from the requested offset"
        );
        let Some(chunk) = self
            .inventory_chunk_bounded(path, offset, expected_total, maximum_bytes)
            .await?
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            chunk.strong_etag == strong_etag,
            "inventory hash range changed its strong entity tag"
        );
        anyhow::ensure!(
            chunk.provider_version.as_deref() == expected_provider_version,
            "inventory hash range changed its provider upload version"
        );
        sha256_state.update(&chunk.bytes)?;
        Ok(Some(SurfaceInventoryHashChunk {
            total: chunk.total,
            range: chunk.range,
            strong_etag: chunk.strong_etag,
            provider_version: chunk.provider_version,
            sha256_state,
            guarded_source: None,
        }))
    }

    /// Hashes a bounded range under the exact previously selected source closure.
    ///
    /// The default admits only the historical unguarded form. A protected
    /// adapter must hold its genuine source gate throughout the range read.
    ///
    /// # Errors
    /// Refuses unsupported protected evidence before any provider read, or
    /// propagates the historical bounded range error for an unguarded source.
    async fn inventory_hash_chunk_guarded_bounded(
        &self,
        path: &str,
        offset: u64,
        expected_total: u64,
        maximum_bytes: u64,
        strong_etag: &str,
        expected_provider_version: Option<&str>,
        guarded_source: Option<
            &aos_hub_db::storage_work::protected_inspection::ProtectedInspectionSource,
        >,
        sha256_state: aos_hub_db::db::OciSha256State,
    ) -> Result<Option<SurfaceInventoryHashChunk>> {
        anyhow::ensure!(
            guarded_source.is_none(),
            "surface reader lacks protected inventory support"
        );
        self.inventory_hash_chunk_bounded(
            path,
            offset,
            expected_total,
            maximum_bytes,
            strong_etag,
            expected_provider_version,
            sha256_state,
        )
        .await
    }

    /// A human-readable description of the source (for health/audit text).
    fn describe(&self) -> String;
}

/// Fetches an absolute origin URL's body as a stream (the authenticated-origin
/// proxy-read port).
///
/// When a cache is backed by a *private external* origin and its serving
/// route is configured to proxy reads rather than redirect them,
/// the hub fetches the (presigned) origin URL itself and streams the body
/// through the shared cache serve path, so the origin endpoint is never exposed
/// to the client. This is the read sibling of the presign path: same signed URL,
/// but the hub is the fetcher.
///
/// Like the other core ports it carries [`BackendBounds`]: the native hub uses a
/// streaming `reqwest` GET (`Send + Sync`); the Worker uses its authenticated,
/// fixed-origin gateway client (`?Send`). The `range`, when given, is forwarded to the origin as a
/// `Range: bytes=start-end` request header so the origin serves only those bytes.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait OriginFetch: BackendBounds {
    /// `GET` `url`, optionally just the inclusive byte `range`, and stream the body.
    ///
    /// Returns `Ok(None)` when the origin responds `404`. The returned
    /// [`StreamedRead::range`] reflects what the origin actually served (`Some`
    /// when it answered `206 Partial Content`, `None` for a whole-object `200`),
    /// and [`StreamedRead::total`] is the object's full length (parsed from
    /// `Content-Range` on a `206`, else `Content-Length`).
    ///
    /// # Errors
    ///
    /// Returns an error for transport failures or a non-404 error status.
    async fn get_stream(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>>;
}

/// Resolves a [`SurfaceFetch`] for one explicit physical placement.
#[cfg(feature = "full-service")]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait SurfaceProvider: BackendBounds {
    /// Whether readers parse documentation NARs beside object storage.
    fn storage_local_documentation_inspection(&self) -> bool {
        false
    }

    /// Whether readers from this provider support storage-local Git inspection.
    fn storage_local_git_inspection(&self) -> bool {
        false
    }

    /// Whether readers from this provider verify SHA-256 beside object storage.
    fn storage_local_sha256(&self) -> bool {
        false
    }

    /// Opens a reader rooted at one explicit physical placement.
    ///
    /// Selection remains in shared topology logic; adapters only translate the
    /// selected binding and prefix into a concrete backend reader.
    ///
    /// # Errors
    ///
    /// Returns an error when the placement's binding cannot be resolved or the
    /// runtime does not support its backend kind.
    async fn placement_fetcher(
        &self,
        placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>>;

    /// Opens a reader at one immutable durable-work physical address.
    ///
    /// Implementations may reopen the exact frozen binding revision, but must
    /// not consult current write authority or substitute a current placement.
    /// The frozen prefix is the only permitted backend address.
    ///
    /// # Errors
    ///
    /// Returns an error when the frozen fence is malformed, its exact binding
    /// version/revision is unavailable, or the runtime cannot address it.
    async fn frozen_placement_fetcher(
        &self,
        access: &aos_hub_model::storage::FrozenSurfaceAccess,
    ) -> Result<Box<dyn SurfaceFetch>> {
        let _ = access;
        anyhow::bail!("this provider does not support frozen placement reads")
    }

    /// Opens a frozen reader for one exact live OCI cleanup claim.
    ///
    /// The default preserves in-process frozen access. Hybrid external readers
    /// use the claim's key, token, and lease to issue a narrowly scoped metadata
    /// grant; they must not fall back to ordinary current binding reads.
    ///
    /// # Errors
    ///
    /// Returns an error when frozen access is unavailable, the claim is stale,
    /// or the runtime cannot perform claim-scoped metadata observations.
    async fn claimed_placement_fetcher(
        &self,
        access: &aos_hub_model::storage::FrozenSurfaceAccess,
        _claim: &aos_hub_db::db::OciGcPlacementActionClaim,
    ) -> Result<Box<dyn SurfaceFetch>> {
        self.frozen_placement_fetcher(access).await
    }
}

/// Parses an HTTP `Content-Range` header of the form `bytes start-end/total`.
///
/// Returns `(start, end, total)` when all three components are valid unsigned
/// 64-bit integers and satisfy `start <= end < total`.
#[must_use]
pub fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let range = aos_core::net::parse_content_range(value)?;
    Some((range.start, range.end, range.total?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DeclaredFetch {
        declared: u64,
        body: Vec<u8>,
        body_reads: AtomicUsize,
    }

    struct InconsistentStream {
        declared: u64,
        body: Vec<u8>,
    }

    struct ExactRangeFetch {
        body: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for DeclaredFetch {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            self.body_reads.fetch_add(1, Ordering::SeqCst);
            Ok(Some(self.body.clone()))
        }

        async fn size(&self, _path: &str) -> Result<Option<u64>> {
            Ok(Some(self.declared))
        }

        fn describe(&self) -> String {
            "declared-test".into()
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for InconsistentStream {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            Ok(Some(self.body.clone()))
        }

        async fn fetch_stream(
            &self,
            _path: &str,
            _range: Option<(u64, u64)>,
        ) -> Result<Option<StreamedRead>> {
            Ok(Some(StreamedRead {
                body: axum::body::Body::from(self.body.clone()),
                total: self.declared,
                range: None,
                strong_etag: Some("stream-version".into()),
                snapshot_lease_id: None,
            }))
        }

        fn describe(&self) -> String {
            "inconsistent-stream-test".into()
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for ExactRangeFetch {
        async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
            Ok(Some(self.body.clone()))
        }

        async fn fetch_stream(
            &self,
            _path: &str,
            range: Option<(u64, u64)>,
        ) -> Result<Option<StreamedRead>> {
            let (start, end) = range.context("range test requires a range")?;
            Ok(Some(StreamedRead {
                body: axum::body::Body::from(self.body[start as usize..=end as usize].to_vec()),
                total: self.body.len() as u64,
                range: Some((start, end)),
                strong_etag: Some("range-version".into()),
                snapshot_lease_id: None,
            }))
        }

        fn describe(&self) -> String {
            "exact-range-test".into()
        }
    }

    #[tokio::test]
    async fn prepared_index_verification_pins_the_stored_companion() {
        let mut pack = b"PACK".to_vec();
        pack.extend_from_slice(&2_u32.to_be_bytes());
        pack.extend_from_slice(&0_u32.to_be_bytes());
        let trailer = Sha256::digest(&pack);
        pack.extend_from_slice(&trailer);
        let path = format!("objects/pack/pack-{}.idx", hex::encode(trailer));
        let mut index = vec![255, b't', b'O', b'c'];
        index.extend_from_slice(&2_u32.to_be_bytes());
        index.extend_from_slice(&[0; 256 * 4]);
        index.extend_from_slice(&trailer);
        index.extend_from_slice(&Sha256::digest(&index));
        let fetch = DeclaredFetch {
            declared: pack.len() as u64,
            body: pack.clone(),
            body_reads: AtomicUsize::new(0),
        };
        let digest = hex::encode(Sha256::digest(&pack));

        fetch
            .verify_git_pack_index(&path, &index, Some(&digest))
            .await
            .unwrap();
        let error = fetch
            .verify_git_pack_index(&path, &index, Some(&"0".repeat(64)))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<GitPackIndexVerificationError>(),
            Some(GitPackIndexVerificationError::CompanionChanged)
        ));

        index[0] = 0;
        let error = fetch
            .verify_git_pack_index(&path, &index, None)
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<GitPackIndexVerificationError>(),
            Some(GitPackIndexVerificationError::InvalidIndex)
        ));
    }

    #[test]
    fn listing_budget_rejects_count_and_key_byte_overflow() {
        let mut count = SurfaceListingBudget::with_limits(1, 32);
        count.record("first").unwrap();
        assert!(count.record("next").is_err());

        let mut bytes = SurfaceListingBudget::with_limits(10, 1);
        bytes.record("x").unwrap();
        assert!(bytes.record("y").is_err());

        let worker = SurfaceListingBudget::with_limits(
            WORKER_MAX_SURFACE_LIST_OBJECTS,
            WORKER_MAX_SURFACE_LIST_PATH_BYTES,
        );
        assert_eq!(worker.max_objects, WORKER_MAX_SURFACE_LIST_OBJECTS);
        assert_eq!(worker.max_path_bytes, WORKER_MAX_SURFACE_LIST_PATH_BYTES);
    }

    #[test]
    fn listing_page_rejects_oversized_repeated_and_unordered_state() {
        let valid = SurfaceListPage {
            paths: vec!["a".into(), "b".into()],
            evidence: Default::default(),
            next_cursor: Some("cursor-2".into()),
        };
        assert!(valid.validate(2, "", Some("cursor-1")).is_ok());
        assert!(valid.validate(1, "", Some("cursor-1")).is_err());
        assert!(valid.validate(2, "", Some("cursor-2")).is_err());

        let mut invalid_evidence = valid.clone();
        invalid_evidence.evidence.insert(
            "outside-page".into(),
            SurfaceListedEvidence {
                provider_version: None,
                size: 1,
                strong_etag: "version-1".into(),
            },
        );
        assert!(invalid_evidence.validate(2, "", Some("cursor-1")).is_err());

        let unordered = SurfaceListPage {
            paths: vec!["b".into(), "a".into()],
            evidence: Default::default(),
            next_cursor: None,
        };
        assert!(unordered.validate(2, "", None).is_err());

        let empty_non_terminal = SurfaceListPage {
            paths: Vec::new(),
            evidence: Default::default(),
            next_cursor: Some("cursor".into()),
        };
        assert!(empty_non_terminal.validate(2, "", None).is_err());
    }

    #[test]
    fn listing_page_keys_must_lie_under_the_requested_prefix() {
        let scoped = SurfaceListPage {
            paths: vec!["oci/blobs/sha256/aa".into(), "oci/blobs/sha256/ab".into()],
            evidence: Default::default(),
            next_cursor: None,
        };
        assert!(scoped.validate(2, "oci/blobs/sha256/", None).is_ok());
        assert!(scoped.validate(2, "oci/blobs/sha256/a", None).is_ok());
        assert!(scoped.validate(2, "", None).is_ok());
        assert!(scoped.validate(2, "nar/", None).is_err());

        let escaped = SurfaceListPage {
            paths: vec!["nar/x.nar.zst".into(), "oci/blobs/sha256/aa".into()],
            evidence: Default::default(),
            next_cursor: None,
        };
        assert!(escaped.validate(2, "oci/blobs/sha256/", None).is_err());

        assert!(validate_surface_list_prefix("").is_ok());
        assert!(validate_surface_list_prefix("oci/blobs/sha256/").is_ok());
        assert!(validate_surface_list_prefix("/oci").is_err());
        assert!(validate_surface_list_prefix("oci/../nar/").is_err());
        assert!(validate_surface_list_prefix("./oci").is_err());
        let oversized = "k".repeat(MAX_SURFACE_LIST_CURSOR_BYTES + 1);
        assert!(validate_surface_list_prefix(&oversized).is_err());
    }

    #[tokio::test]
    async fn bounded_fetch_rejects_metadata_before_body_and_stream_mismatch() {
        let oversized = DeclaredFetch {
            declared: 5,
            body: vec![0; 5],
            body_reads: AtomicUsize::new(0),
        };
        assert!(oversized.fetch_bounded("x", 4).await.is_err());
        assert_eq!(oversized.body_reads.load(Ordering::SeqCst), 0);

        let changed = DeclaredFetch {
            declared: 4,
            body: vec![0; 5],
            body_reads: AtomicUsize::new(0),
        };
        assert!(changed.fetch_bounded("x", 4).await.is_err());
        assert_eq!(changed.body_reads.load(Ordering::SeqCst), 1);

        let exact = DeclaredFetch {
            declared: 4,
            body: vec![7; 4],
            body_reads: AtomicUsize::new(0),
        };
        assert_eq!(exact.fetch_bounded("x", 4).await.unwrap(), Some(vec![7; 4]));
    }

    #[tokio::test]
    async fn inventory_chunk_requires_and_returns_one_exact_strong_range() {
        let fetch = ExactRangeFetch {
            body: b"abcdefgh".to_vec(),
        };
        let chunk = fetch
            .inventory_chunk_bounded("object", 2, 8, 3)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.bytes, b"cde");
        assert_eq!(chunk.range, (2, 4));
        assert_eq!(chunk.total, 8);
        assert_eq!(chunk.strong_etag, "\"range-version\"");

        let mismatched = InconsistentStream {
            declared: 8,
            body: b"abc".to_vec(),
        };
        assert!(
            mismatched
                .inventory_chunk_bounded("object", 2, 8, 3)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn bounded_inventory_rejects_declared_and_streamed_oversize() {
        let declared = InconsistentStream {
            declared: 5,
            body: vec![0; 5],
        };
        assert!(declared.inventory_evidence_bounded("x", 4).await.is_err());

        let streamed = InconsistentStream {
            declared: 4,
            body: vec![0; 5],
        };
        assert!(streamed.inventory_evidence_bounded("x", 4).await.is_err());

        let exact = InconsistentStream {
            declared: 4,
            body: vec![7; 4],
        };
        let evidence = exact
            .inventory_evidence_bounded("x", 4)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(evidence.size, 4);
        let expected: [u8; 32] = Sha256::digest([7; 4]).into();
        assert_eq!(evidence.sha256, expected);
    }

    #[test]
    fn parse_content_range_parses_valid_headers_and_rejects_malformed() {
        assert_eq!(parse_content_range("bytes 0-9/100"), Some((0, 9, 100)));
        assert_eq!(parse_content_range(" bytes 10-19/20 "), Some((10, 19, 20)));
        assert_eq!(parse_content_range("bytes */100"), None);
        assert_eq!(parse_content_range("items 0-9/100"), None);
        assert_eq!(parse_content_range("bytes 0-9/*"), None);
    }
}
