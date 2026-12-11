//! Core cache backend traits and upload admission types.
//!
//! [`CacheBackend`] abstracts raw object operations, conditional writes, Nix
//! binary-cache operations, and optional AOS server pack uploads across all
//! transports. Hub-specific direct upload negotiation, batch narinfo
//! registration, and resumable multipart uploads live behind the optional
//! [`HubUploadCache`] capability returned by [`CacheBackend::as_hub_upload`].

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;

use aos_transfer::TransferEngine;

use super::auth::TransferOptions;
use super::conditional::{
    self, ConditionalOutcome, ConditionalWriteUnsupported, Expectation, ObjectVersion,
};
use super::streaming::IMMUTABLE_CACHE_CONTROL;

/// One admitted cache-object upload returned by a batch control request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectUploadAdmission {
    /// Direct-origin or authenticated Hub-proxy upload URL.
    pub upload_url: String,
    /// Durable write-ticket identity associated with the upload.
    pub upload_ticket_id: String,
    /// Whether completion must byte-verify the direct-origin object.
    pub requires_observation: bool,
}

/// One narinfo registration and its optional direct-NAR upload evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedNarinfo {
    /// Store-path hash naming the `.narinfo` object.
    pub store_hash: String,
    /// Complete narinfo text.
    pub narinfo: String,
    /// Direct-origin NAR write ticket to observe before publishing metadata.
    pub nar_upload_ticket_id: String,
}

/// Trustworthy identity metadata for one backend-relative static object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticFileIdentity {
    /// Exact byte length reported by the backend.
    pub byte_size: u64,
    /// Exact lowercase SHA-256 metadata, when the backend preserves it.
    pub sha256: String,
}

/// Unified binary cache storage backend covering raw object operations,
/// compare-and-swap static writes, Nix binary-cache operations, optional AOS
/// server pack uploads, and optional Hub control-plane uploads via
/// [`HubUploadCache`].
///
/// Store paths are identified by their *store hash* — the 32-character
/// base-32 hash prefix of the store path basename — which doubles as the
/// narinfo key (`<hash>.narinfo`). NAR payloads live under
/// backend-relative `nar/...` URLs recorded in the narinfo `URL` field.
#[async_trait]
pub trait CacheBackend: Send + Sync {
    /// Checks whether a backend-relative cache object exists.
    ///
    /// `relative_path` is rooted at the binary cache/origin root, for example
    /// `"<hash>.narinfo"`, `"nar/<name>.nar.zst"`, or
    /// `"objects/<fanout>/<object>"`.
    ///
    /// # Errors
    ///
    /// Returns an error if the existence check itself fails. A clean "not
    /// found" is `Ok(false)`.
    async fn exists(&self, relative_path: &str) -> Result<bool>;

    /// Returns exact identity evidence for an immutable static object.
    ///
    /// The default returns `None`: existence alone is not identity evidence.
    /// Backends should override this only when both size and SHA-256 are
    /// trustworthy for the exact bytes served at `relative_path`.
    ///
    /// # Errors
    ///
    /// Returns an error when the backend cannot determine whether trustworthy
    /// identity evidence is available.
    async fn static_file_identity(
        &self,
        _relative_path: &str,
    ) -> Result<Option<StaticFileIdentity>> {
        Ok(None)
    }

    /// Uploads a static file at a backend-relative path, with optional
    /// `Content-Type` and `Cache-Control` metadata where the transport
    /// supports them.
    ///
    /// Used by the package registry to publish its static git-origin
    /// surface alongside the binary cache.
    ///
    /// # Errors
    ///
    /// Returns an error if the upload fails or the backend does not
    /// support arbitrary static files (the AOS server API).
    async fn put_static_file(
        &self,
        relative_path: &str,
        source: &std::path::Path,
        content_type: Option<&str>,
        cache_control: Option<&str>,
        content_disposition: Option<&str>,
        sha256: Option<&str>,
    ) -> Result<()>;

    /// Reads a small static object and its current [`ObjectVersion`].
    ///
    /// Returns `Ok(None)` when no object exists at `relative_path`. The
    /// version is the token to pass back in [`Expectation::Version`] to
    /// [`put_static_file_conditional`](CacheBackend::put_static_file_conditional).
    /// Objects larger than `max_bytes` are refused rather than buffered:
    /// this is for small records such as channel generation files.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionalWriteUnsupported`] from backends without
    /// conditional-write support (the default, including the HTTP backend).
    /// Supporting backends return an error when `relative_path` is not a
    /// normalized relative path, the object exceeds `max_bytes`, the
    /// transport cannot supply a version, or the read fails.
    async fn get_static_object(
        &self,
        _relative_path: &str,
        _max_bytes: usize,
    ) -> Result<Option<(Vec<u8>, ObjectVersion)>> {
        Err(ConditionalWriteUnsupported::new("get_static_object").into())
    }

    /// Uploads a static file only if the object at `relative_path` meets
    /// `expect`, replacing it atomically.
    ///
    /// Readers observe either the previous object or the complete new one.
    /// A failed expectation is not an error: it yields
    /// [`ConditionalOutcome::PreconditionFailed`] with the version that
    /// refused the write, and nothing is written. `content_type` and
    /// `cache_control` apply where the transport stores metadata (S3).
    /// See [`conditional`] for the per-backend mechanism.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionalWriteUnsupported`] from backends without
    /// conditional-write support (the default, including the HTTP backend).
    /// Supporting backends return an error when `relative_path` is not a
    /// normalized relative path, `source` cannot be read, another writer's
    /// lock stays held past the lock timeout (filesystem and SFTP), the
    /// transport does not report the new version, or the upload fails.
    async fn put_static_file_conditional(
        &self,
        _relative_path: &str,
        _source: &std::path::Path,
        _content_type: Option<&str>,
        _cache_control: Option<&str>,
        _expect: Expectation,
    ) -> Result<ConditionalOutcome> {
        Err(ConditionalWriteUnsupported::new("put_static_file_conditional").into())
    }

    /// Creates an immutable object only when absent, or verifies exact existing bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for changed source bytes, conflicting existing objects,
    /// unavailable conditional writes, or failed transfer verification.
    async fn put_immutable_file(
        &self,
        relative_path: &str,
        source: &std::path::Path,
        sha256: &str,
    ) -> Result<()> {
        conditional::validate_relative_path(relative_path)?;
        let (size, actual) = crate::upload_resume::source_identity(
            &aos_transfer::MultipartSource::File(source.to_path_buf()),
        )?;
        anyhow::ensure!(
            actual == sha256,
            "immutable source differs from its admitted SHA-256"
        );
        if let Some(identity) = self.static_file_identity(relative_path).await? {
            anyhow::ensure!(
                identity.byte_size == size && identity.sha256 == sha256,
                "immutable object already exists with conflicting bytes: {relative_path}"
            );
            return Ok(());
        }
        anyhow::ensure!(
            !self.exists(relative_path).await?,
            "immutable object already exists without verifiable identity: {relative_path}"
        );
        self.put_static_file_conditional(
            relative_path,
            source,
            None,
            Some(IMMUTABLE_CACHE_CONTROL),
            Expectation::Absent,
        )
        .await?;
        let identity = self
            .static_file_identity(relative_path)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("immutable object has no verifiable identity after transfer")
            })?;
        anyhow::ensure!(
            identity.byte_size == size && identity.sha256 == sha256,
            "immutable object failed exact transfer verification: {relative_path}"
        );
        Ok(())
    }

    /// Checks whether a narinfo exists for a store hash.
    ///
    /// # Errors
    ///
    /// Returns an error if the existence check itself fails (transport
    /// error); a clean "not found" is `Ok(false)`.
    async fn has_narinfo(&self, store_hash: &str) -> Result<bool> {
        self.exists(&format!("{store_hash}.narinfo")).await
    }

    /// Fetches narinfo text for a store hash.
    ///
    /// # Errors
    ///
    /// Returns an error if the narinfo does not exist, the transfer
    /// fails, or the body is empty or not valid UTF-8.
    async fn get_narinfo(&self, store_hash: &str) -> Result<String>;

    /// Uploads narinfo text for a store hash.
    ///
    /// On the AOS server this is a no-op: narinfo is synthesised
    /// server-side from the paths registered by NAR/pack uploads.
    ///
    /// HTTP-served backends (`http`, `s3`) tag the upload with
    /// [`super::MUTABLE_CACHE_CONTROL`], since a narinfo can be rewritten in
    /// place (e.g. re-signed) and must not be cached as immutable.
    ///
    /// # Errors
    ///
    /// Returns an error if the upload fails.
    async fn put_narinfo(&self, store_hash: &str, content: &str) -> Result<()>;

    /// Downloads a NAR file by its backend-relative URL (as recorded in
    /// the narinfo `URL` field, e.g. `nar/<hash>.nar.zst`). Returns the
    /// raw (still compressed) bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the transfer fails or the response body is
    /// empty.
    async fn get_nar(&self, url: &str) -> Result<Vec<u8>>;

    /// Uploads a NAR file under `nar/<filename>`.
    ///
    /// HTTP-served backends (`http`, `s3`) tag the upload with
    /// [`IMMUTABLE_CACHE_CONTROL`]: the filename embeds the NAR hash, so the
    /// bytes behind a URL never change.
    ///
    /// # Errors
    ///
    /// Returns an error if the upload fails.
    async fn put_nar(&self, filename: &str, data: &[u8]) -> Result<()>;

    /// Batch check: returns the subset of `store_hashes` that are
    /// missing from the cache.
    ///
    /// # Errors
    ///
    /// Returns an error if the query or underlying existence checks fail.
    async fn query_missing(&self, store_hashes: &[&str]) -> Result<Vec<String>>;

    /// Writes a default `nix-cache-info` if one is not already present
    /// (one-time cache initialization).
    ///
    /// # Errors
    ///
    /// Returns an error if the existence check or the write fails.
    async fn ensure_cache_info(&self, store_dir: &str) -> Result<()>;

    /// Uploads an exact `nix-cache-info` body, overwriting any existing
    /// one.
    ///
    /// HTTP-served backends (`http`, `s3`) tag the upload with
    /// [`super::MUTABLE_CACHE_CONTROL`], since the marker is rewritten in place
    /// (e.g. on a `Priority` change).
    ///
    /// # Errors
    ///
    /// Returns an error if the upload fails.
    async fn put_cache_info(&self, content: &str) -> Result<()>;

    /// Uploads a pack of small NARs in one request and returns the store
    /// paths the server imported (supported only when [`Self::supports_pack`]
    /// returns `true`).
    ///
    /// # Errors
    ///
    /// Returns an error if pack uploads are unsupported or the server import
    /// fails.
    async fn upload_pack(&self, _data: &[u8]) -> Result<Vec<String>> {
        anyhow::bail!("pack upload is not supported by this cache backend")
    }

    /// Returns the shared transfer manager owned by this backend, when exposed.
    ///
    /// Higher-level batch and multipart orchestration uses the same manager so
    /// connection limits and retry policy remain consistent with ordinary
    /// object operations.
    fn transfer_manager(&self) -> Option<&TransferEngine> {
        None
    }

    /// Returns the transport and streaming tuning options configured for this backend.
    fn transfer_options(&self) -> TransferOptions {
        TransferOptions::default()
    }

    /// Reports whether batched pack uploads via [`Self::upload_pack`] are
    /// supported.
    fn supports_pack(&self) -> bool {
        false
    }

    /// Returns the optional AOS Hub upload/multipart capability, when supported.
    fn as_hub_upload(&self) -> Option<&dyn HubUploadCache> {
        None
    }

    /// Convenience helper reporting whether Hub multipart uploads are supported.
    fn supports_multipart(&self) -> bool {
        self.as_hub_upload()
            .is_some_and(HubUploadCache::supports_multipart)
    }
}

/// Optional capability for AOS Hub backends supporting direct upload
/// coordination, admitted object uploads, batch narinfo registration, and
/// resumable multipart uploads.
#[async_trait]
pub trait HubUploadCache: Send + Sync {
    /// Negotiates an authenticated direct owner before any upload body is sent.
    ///
    /// Generic and explicitly negotiated old standalone backends return `None`.
    /// Unknown/failed Hub discovery is an error, never a body-proxy fallback.
    ///
    /// # Errors
    ///
    /// Refuses discovery, local custody, or operator network-policy failures.
    #[cfg(unix)]
    async fn direct_coordinator(
        &self,
        _jobs: usize,
        _bytes_per_second: u64,
    ) -> Result<Option<Arc<aos_hub_client::DirectUploadCoordinator>>> {
        Ok(None)
    }

    /// Waits for staged direct objects to cross the server visibility barrier.
    ///
    /// # Errors
    ///
    /// Returns an error for retained unknown effects, invalid replies, or timeout.
    #[cfg(unix)]
    async fn finish_direct_uploads(&self) -> Result<()> {
        Ok(())
    }

    /// Admits one cache-relative object upload and returns its write URL.
    ///
    /// `Ok(Some(url))` means the caller should upload the bytes **directly** to
    /// `url` via [`upload_to_admitted_url`](HubUploadCache::upload_to_admitted_url).
    /// `Ok(None)` means the object requires typed multipart or admission was
    /// declined.
    ///
    /// # Errors
    ///
    /// Returns an error on a hard transport or control-plane failure.
    async fn create_object_upload(&self, path: &str, size: u64) -> Result<Option<String>>;

    /// Uploads bytes to a URL returned by
    /// [`create_object_upload`](HubUploadCache::create_object_upload) or
    /// [`create_object_uploads`](HubUploadCache::create_object_uploads).
    ///
    /// # Errors
    ///
    /// Returns an error if the direct or proxy upload fails.
    async fn upload_to_admitted_url(&self, url: &str, data: &[u8]) -> Result<()>;

    /// Admits many object uploads in one round-trip.
    ///
    /// Returns a map from each input path to its direct or proxy PUT URL. Paths
    /// requiring multipart are absent.
    ///
    /// # Errors
    ///
    /// Returns an error on a hard transport or control-plane failure.
    async fn create_object_uploads(
        &self,
        uploads: &[(String, u64)],
    ) -> Result<std::collections::HashMap<String, ObjectUploadAdmission>>;

    /// Registers (writes + indexes) a batch of narinfos in one round-trip.
    ///
    /// # Errors
    ///
    /// Returns an error if narinfo registration fails.
    async fn register_narinfos(&self, narinfos: &[UploadedNarinfo]) -> Result<()>;

    /// Whether this Hub backend supports the multipart upload protocol
    /// (initiate -> upload-part -> complete) for large objects.
    fn supports_multipart(&self) -> bool;

    /// Returns the stable destination identity used for durable multipart journals.
    ///
    /// Backends returning a namespace promise that upload ids and accepted part
    /// receipts survive a client restart. Credentials must never be included.
    fn multipart_resume_namespace(&self) -> Option<String> {
        None
    }

    /// Overrides the private checkpoint root for a configured multipart destination.
    fn multipart_resume_directory(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Begins a multipart upload of the object at `nar_path` (e.g.
    /// `nar/<file>.nar.zst`), returning the backend's opaque `upload_id` and
    /// suggested part size in bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if multipart initiation fails.
    async fn initiate_multipart(
        &self,
        nar_path: &str,
        size: u64,
        sha256: Option<&str>,
    ) -> Result<(String, u64)>;

    /// Uploads one part (`part_number`, 1-based) of the in-progress upload
    /// `upload_id`, returning the part's `(part_number, etag)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the part upload fails or the session has expired.
    async fn upload_part(
        &self,
        nar_path: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<(u32, String)>;

    /// Completes the multipart upload `upload_id`, assembling the ordered
    /// `(part_number, etag)` parts into the final object.
    ///
    /// # Errors
    ///
    /// Returns an error if completion fails or the session has expired.
    async fn complete_multipart(
        &self,
        nar_path: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<()>;

    /// Aborts an in-progress multipart upload after a failure.
    ///
    /// # Errors
    ///
    /// Returns an error if the abort request cannot be confirmed.
    async fn abort_multipart(&self, nar_path: &str, upload_id: &str) -> Result<()>;
}
