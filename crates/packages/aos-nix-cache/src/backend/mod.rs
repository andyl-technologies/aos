//! Cache storage backends and backend selection.
//!
//! A binary cache is a key-value layout of `<hash>.narinfo` metadata
//! files, `nar/<filename>` archives, and a `nix-cache-info` marker. The
//! [`CacheBackend`] trait abstracts that layout over four transports,
//! all built on `aos_transfer::TransferEngine`:
//!
//! - [`fs::FsBackend`] for `file://` URLs
//! - [`http::HttpBackend`] for `http://` / `https://` (generic caches
//!   and the AOS server API, which additionally supports pack uploads)
//! - [`s3::S3Backend`] for `s3://` buckets
//! - [`sftp::SftpBackend`] for `sftp://` / `ssh://` remotes
//!
//! [`from_url`] dispatches on the URL scheme and wires CLI-supplied
//! [`AuthOptions`] into the engine's per-host credential store.
//!
//! Beyond the cache layout, the `file`, `s3`, and `sftp` backends support
//! compare-and-swap writes of small mutable static objects;
//! [`conditional`] describes the per-backend semantics.

pub mod conditional;
pub mod fs;
mod fs_resume;
pub mod http;
pub mod s3;
pub mod sftp;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

pub use conditional::{
    ConditionalOutcome, ConditionalWriteUnsupported, Expectation, ObjectVersion,
};

/// Re-exports the provider-confirmed absent-session transfer error.
pub use aos_transfer::MultipartSessionMissing as MultipartSessionExpired;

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
use async_trait::async_trait;

use aos_transfer::{TransferEngine, TransferEngineConfig, TransferRequest};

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
    /// Negotiates an authenticated direct owner before any upload body is sent.
    ///
    /// Generic and explicitly negotiated old standalone backends return None.
    /// Unknown/failed Hub discovery is an error, never a body-proxy fallback.
    ///
    /// # Errors
    /// Refuses discovery, local custody or operator network-policy failures.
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
    /// Returns an error for retained unknown effects, invalid replies or timeout.
    #[cfg(unix)]
    async fn finish_direct_uploads(&self) -> Result<()> {
        Ok(())
    }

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
    /// [`MUTABLE_CACHE_CONTROL`], since a narinfo can be rewritten in place
    /// (e.g. re-signed) and must not be cached as immutable.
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
    /// [`MUTABLE_CACHE_CONTROL`], since the marker is rewritten in place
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

/// Optional capability for AOS Hub backends supporting admitted direct uploads,
/// batch narinfo registration, and resumable multipart uploads.
#[async_trait]
pub trait HubUploadCache: Send + Sync {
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

/// `Cache-Control` for content-addressed payloads that never change in
/// place: NAR archives, git loose objects, and release packs. The one-year
/// `max-age` plus `immutable` lets CDNs and browsers serve them without
/// revalidating, which is safe because the serving URL changes whenever the
/// bytes do.
///
/// This is the single source of truth for the registry's "immutable" caching
/// policy: the binary-cache backends apply it to NAR uploads, and the
/// git-origin uploader applies it to content-addressed objects and packs.
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, s-maxage=31536000, immutable";

/// `Cache-Control` for small files that are rewritten in place across
/// publishes: git ref pointers (`HEAD`, `info/refs`, `objects/info/*`,
/// channel partitions), narinfos (which can be re-signed), and
/// `nix-cache-info`. The short `max-age` with `must-revalidate` bounds how
/// long a stale copy may be served — the freshness contract a CDN origin must
/// honor for a release to become visible promptly.
pub const MUTABLE_CACHE_CONTROL: &str = "public, max-age=60, s-maxage=60, must-revalidate";

/// Streaming SHA-256 [`aos_transfer::TransferSink`] that hashes chunks
/// incrementally in memory without spilling downloaded objects to `/tmp`.
pub(crate) struct StreamingSha256Sink {
    state: std::sync::Mutex<(sha2::Sha256, u64)>,
}

impl StreamingSha256Sink {
    /// Creates an empty streaming SHA-256 sink.
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new((<sha2::Sha256 as sha2::Digest>::new(), 0)),
        }
    }

    /// Consumes the accumulated state and returns the verified byte count and
    /// lowercase hexadecimal SHA-256 digest.
    pub(crate) fn finish(&self) -> Result<StaticFileIdentity> {
        use sha2::Digest as _;
        let guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("streaming SHA-256 sink lock poisoned"))?;
        Ok(StaticFileIdentity {
            byte_size: guard.1,
            sha256: hex::encode(guard.0.clone().finalize()),
        })
    }
}

impl aos_transfer::TransferSink for StreamingSha256Sink {
    fn position(&self) -> Result<u64> {
        let guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("streaming SHA-256 sink lock poisoned"))?;
        Ok(guard.1)
    }

    fn write(&self, bytes: &[u8]) -> Result<()> {
        use sha2::Digest as _;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("streaming SHA-256 sink lock poisoned"))?;
        guard.1 = guard
            .1
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("streaming SHA-256 byte count overflow"))?;
        guard.0.update(bytes);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Appends optional `Content-Type` / `Cache-Control` headers to a static
/// file upload request. Shared by all backends' `put_static_file`.
pub(crate) fn add_static_metadata_headers(
    request: &mut TransferRequest,
    content_type: Option<&str>,
    cache_control: Option<&str>,
    content_disposition: Option<&str>,
    sha256: Option<&str>,
) {
    if let Some(content_type) = content_type {
        request
            .headers
            .push(("Content-Type".to_string(), content_type.to_string()));
    }
    if let Some(cache_control) = cache_control {
        request
            .headers
            .push(("Cache-Control".to_string(), cache_control.to_string()));
    }
    if let Some(content_disposition) = content_disposition {
        request.headers.push((
            "Content-Disposition".to_string(),
            content_disposition.to_string(),
        ));
    }
    if let Some(sha256) = sha256 {
        request
            .headers
            .push(("X-AOS-SHA256".to_string(), sha256.to_string()));
    }
}

/// Authentication options collected from CLI flags.
///
/// All fields are optional; which subset is consulted depends on the URL
/// scheme of the cache (see [`from_url`]).
#[derive(Debug, Clone, Default)]
pub struct AuthOptions {
    /// Explicit provider network policy and durable retry custody for Hub uploads.
    #[cfg(unix)]
    pub direct_upload: aos_hub_client::DirectUploadOptions,
    /// Explicit Hub metadata origin for registry publication destinations.
    pub hub_origin: Option<String>,
    /// Explicit registry selector resolved by authenticated Hub publication APIs.
    pub hub_registry: Option<String>,
    // HTTP
    /// AOS provisioning token. Presence marks the target as an AOS
    /// server: the backend exchanges it for a JWT and enables the AOS
    /// API (query-missing, pack upload).
    pub token: Option<String>,
    /// AOS server view name (the path component of the cache URL, e.g.
    /// `default`).
    pub view: String,
    /// Username for HTTP basic auth (paired with `http_password`).
    pub http_user: Option<String>,
    /// Password for HTTP basic auth (paired with `http_user`).
    pub http_password: Option<String>,
    /// Extra `Name: value` headers added to every HTTP request. When no
    /// other HTTP credential is set, the first entry also serves as a
    /// header credential.
    pub headers: Vec<String>,

    // S3
    /// AWS region for SigV4 signing (default `us-east-1`).
    pub s3_region: Option<String>,
    /// AWS shared-config profile to take credentials from.
    pub s3_profile: Option<String>,
    /// Custom S3 endpoint URL (for S3-compatible object stores).
    pub s3_endpoint: Option<String>,

    // SFTP
    /// Path to an SSH private key file. When unset, the SSH agent is
    /// used.
    pub ssh_key: Option<String>,
    /// SSH password. Takes precedence over key/agent authentication.
    pub ssh_password: Option<String>,
    /// Whether to prompt interactively for the SSH password.
    pub ssh_ask_pass: bool,
}

/// Maps [`AuthOptions`] to `aos_transfer` credentials and registers them on
/// the engine's per-host auth store.
///
/// The credential kind follows the URL scheme: bearer/basic/header for
/// HTTP(S), AWS SigV4 for `s3`, and SSH password or key/agent for
/// `sftp`/`ssh`. Unparseable URLs and unknown schemes register nothing.
fn apply_auth_to_engine(engine: &TransferEngine, url: &str, auth: &AuthOptions) {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()));

    let Some(host) = host else { return };

    let scheme = url::Url::parse(url)
        .ok()
        .map(|u| u.scheme().to_string())
        .unwrap_or_default();

    match scheme.as_str() {
        "http" | "https" => {
            if let Some(ref token) = auth.token {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::Bearer {
                        token: token.clone(),
                        refresh: None,
                    },
                );
            } else if let (Some(user), Some(pass)) = (&auth.http_user, &auth.http_password) {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::Basic {
                        username: user.clone(),
                        password: pass.clone(),
                    },
                );
            }
            // Custom headers: use the first one as a Header credential if present.
            if auth.token.is_none()
                && auth.http_user.is_none()
                && !auth.headers.is_empty()
                && let Some((k, v)) = auth.headers[0].split_once(':')
            {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::Header {
                        name: k.trim().to_string(),
                        value: v.trim().to_string(),
                    },
                );
            }
        }
        "s3" => {
            engine.auth().set(
                &host,
                aos_transfer::Credential::AwsSigV4 {
                    region: auth
                        .s3_region
                        .clone()
                        .unwrap_or_else(|| "us-east-1".to_string()),
                    profile: auth.s3_profile.clone(),
                    endpoint: auth.s3_endpoint.clone(),
                },
            );
        }
        "sftp" | "ssh" => {
            if let Some(ref password) = auth.ssh_password {
                let username = url::Url::parse(url)
                    .ok()
                    .and_then(|u| {
                        if u.username().is_empty() {
                            None
                        } else {
                            Some(u.username().to_string())
                        }
                    })
                    .or_else(|| std::env::var("USER").ok())
                    .unwrap_or_else(|| "root".to_string());
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::SshPassword {
                        username,
                        password: password.clone(),
                    },
                );
            } else {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::SshKey {
                        key_path: auth.ssh_key.as_ref().map(std::path::PathBuf::from),
                        password: None,
                        use_agent: true,
                    },
                );
            }
        }
        _ => {}
    }
}

/// Transport and streaming tuning options for cache operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferOptions {
    /// Preferred resumable / multipart upload chunk size in bytes.
    pub chunk_size: Option<u64>,
    /// Per-stream I/O buffer size in bytes.
    pub buffer_size: Option<usize>,
    /// Per-connection timeout.
    pub connect_timeout: Option<Duration>,
    /// Minimum transfer speed in bytes/sec (`Some(0)` or `None` disables enforcement).
    pub min_speed: Option<u64>,
}

/// Builds a [`TransferEngineConfig`] from cache [`TransferOptions`].
pub fn transfer_engine_config(options: &TransferOptions) -> TransferEngineConfig {
    let mut config = TransferEngineConfig::default();
    if let Some(timeout) = options.connect_timeout {
        config.pool.connect_timeout = timeout;
    }
    if let Some(min_speed) = options.min_speed {
        config.min_speed = (min_speed > 0).then_some(min_speed);
    }
    config
}

/// Creates a shared `TransferEngine` for a backend URL with credentials
/// pre-registered and transfer tuning applied.
fn create_engine(url: &str, auth: &AuthOptions, transfer: &TransferOptions) -> Arc<TransferEngine> {
    let engine = TransferEngine::new(transfer_engine_config(transfer));
    apply_auth_to_engine(&engine, url, auth);
    Arc::new(engine)
}

/// Creates a backend from a URL string and auth options using default transfer
/// options.
///
/// Dispatches on the URL scheme: `file` -> [`fs::FsBackend`],
/// `http`/`https` -> [`http::HttpBackend`], `s3` ->
/// [`s3::S3Backend`] (host is the bucket, path is the key prefix), and
/// `sftp`/`ssh` -> [`sftp::SftpBackend`].
///
/// # Errors
///
/// Returns an error if the URL does not parse, uses an unsupported
/// scheme, is a malformed `file` or `s3` URL, or — for AOS HTTP backends
/// — if exchanging the provisioning token for a JWT fails.
pub async fn from_url(url_str: &str, auth: &AuthOptions) -> Result<Box<dyn CacheBackend>> {
    from_url_with_options(url_str, auth, &TransferOptions::default()).await
}

/// Creates a backend from a URL string, auth options, and transport/streaming
/// tuning options.
///
/// # Errors
///
/// Returns an error under the same conditions as [`from_url`], or when
/// `transfer` contains an invalid zero chunk or buffer size.
pub async fn from_url_with_options(
    url_str: &str,
    auth: &AuthOptions,
    transfer: &TransferOptions,
) -> Result<Box<dyn CacheBackend>> {
    if transfer.chunk_size == Some(0) {
        anyhow::bail!("chunk size must be greater than zero");
    }
    if transfer.buffer_size == Some(0) {
        anyhow::bail!("buffer size must be greater than zero");
    }

    let parsed = url::Url::parse(url_str)
        .map_err(|e| anyhow::anyhow!("invalid cache URL '{url_str}': {e}"))?;

    let engine = create_engine(url_str, auth, transfer);

    match parsed.scheme() {
        "file" => {
            let path = parsed
                .to_file_path()
                .map_err(|_| anyhow::anyhow!("invalid file URL: {url_str}"))?;
            Ok(Box::new(
                fs::FsBackend::new(path, engine).with_transfer_options(transfer.clone()),
            ))
        }
        "http" | "https" => Ok(Box::new(
            http::HttpBackend::new(url_str, auth, engine)
                .await?
                .with_transfer_options(transfer.clone()),
        )),
        "s3" => {
            let bucket = parsed
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("S3 URL must have bucket name as host"))?;
            let prefix = parsed.path().trim_start_matches('/').to_string();
            Ok(Box::new(
                s3::S3Backend::new(bucket, &prefix, &engine)
                    .with_transfer_options(transfer.clone()),
            ))
        }
        "sftp" | "ssh" => {
            let path = parsed.path().to_string();
            Ok(Box::new(
                sftp::SftpBackend::new(url_str, &path, engine)
                    .with_transfer_options(transfer.clone()),
            ))
        }
        other => anyhow::bail!("unsupported cache URL scheme: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_options_apply_connect_timeout_and_min_speed() {
        let opts = TransferOptions {
            chunk_size: Some(8 * 1024 * 1024),
            buffer_size: Some(512 * 1024),
            connect_timeout: Some(Duration::from_secs(25)),
            min_speed: Some(4096),
        };
        let cfg = transfer_engine_config(&opts);
        assert_eq!(cfg.pool.connect_timeout, Duration::from_secs(25));
        assert_eq!(cfg.min_speed, Some(4096));

        let disabled_min_speed = TransferOptions {
            min_speed: Some(0),
            ..TransferOptions::default()
        };
        assert_eq!(transfer_engine_config(&disabled_min_speed).min_speed, None);
    }

    #[tokio::test]
    async fn from_url_with_options_rejects_zero_chunk_or_buffer_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let url = format!("file://{}", dir.path().display());

        let zero_chunk = TransferOptions {
            chunk_size: Some(0),
            ..TransferOptions::default()
        };
        assert!(
            from_url_with_options(&url, &AuthOptions::default(), &zero_chunk)
                .await
                .is_err()
        );

        let zero_buf = TransferOptions {
            buffer_size: Some(0),
            ..TransferOptions::default()
        };
        assert!(
            from_url_with_options(&url, &AuthOptions::default(), &zero_buf)
                .await
                .is_err()
        );

        let valid = TransferOptions {
            chunk_size: Some(4 * 1024 * 1024),
            buffer_size: Some(128 * 1024),
            connect_timeout: Some(Duration::from_secs(15)),
            min_speed: Some(2048),
        };
        let backend = from_url_with_options(&url, &AuthOptions::default(), &valid)
            .await
            .expect("valid file backend");
        assert_eq!(backend.transfer_options(), valid);
    }
}
