//! Thin AOS sandbox policy adapter over [`terrane_sdk`].
//!
//! Bridges `aos-sandboxd`, `aos-sbx-bind`, `aos-sbx-rootfs`, `aos-sbx-tree`,
//! and `snapshot_terrane` onto `terrane-sdk`'s verified direct object store,
//! lazy Prolly-tree resolution, streaming checkout/commit, pooled host-cache
//! lease IPC, and `TRNSEED1` seed-pack APIs without touching any internal
//! `terrane-*` crate directly.
//!
//! # Guarantees
//!
//! - **Fail-closed issuer trust**: every verification path requires non-empty
//!   `trusted_issuers` and only adds the local daemon signing key via
//!   [`TrustPolicyBuilder::with_optional_key_file`] when
//!   `allow_local_daemon_signer` is explicitly `true`.
//! - **Zero file-chunk downloads on resolve**: [`resolve_terrane_tree_verified`]
//!   fetches only the ref, signed commit, and reachable Prolly directory nodes.
//!   Structural `.trnindex` compilation is strictly lazy via
//!   [`ResolvedTree::compile_index`], skipping duplicate chunk reads for XFS
//!   checkouts and snapshot restores.
//! - **Atomic `0o600` key storage**: delegates entirely to
//!   [`SigningKeyFile::load`] and [`SigningKeyFile::load_or_create`] with zero
//!   `unsafe` code.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aos_sandbox_core::host_policy::TerranePolicy;
use aos_sandbox_core::layout::STATE_ROOT;
use serde_json::{Value, json};
use terrane_sdk::archive::SeedPack;
use terrane_sdk::host_cache::{HostCacheClient, HostCacheError, HostCacheOps, LeaseGuard};
use terrane_sdk::index::LoadedIndex;
use terrane_sdk::{
    CheckoutOptions, ClientBuilder, Credentials, DirectStoreSpec, Domain, EntryPath,
    FreshnessPolicy, ObjectDigest, PublicKey, ReadOnly, RefName, Rev, SigningKey, SigningKeyFile,
    SnapshotTrust, SyncTerraneClient, TreeId, TreeNode, TreeView, TrustPolicy, WriteCapability,
    WriterId,
};

/// Writer identifier used by `aos-sandbox` when appending L0 WAL segments.
const SANDBOX_WAL_WRITER: &str = "aos-sandbox";

/// Environment variable overriding the host daemon's Terrane signer key path.
pub const SIGNER_KEY_PATH_ENV: &str = "AOS_SANDBOX_SIGNER_KEY_PATH";

/// Default TTL in seconds requested when acquiring a `terrane-cached` lease
/// for a mounted sandbox attachment (24 hours).
pub const SANDBOX_CACHE_LEASE_TTL_SECS: u64 = 86_400;

/// Result metadata returned after publishing a sandbox tree to Terrane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedCommit {
    /// Canonical `blake3:<64-hex>` commit digest.
    pub commit: String,
    /// Canonical `blake3:<64-hex>` Prolly tree root digest.
    pub tree: String,
    /// Target Terrane ref name (`heads/...`, `tags/...`, `jobs/...`).
    pub ref_name: String,
    /// Target disclosure domain (`public` or `private/<name>`).
    pub domain: String,
    /// Resulting monotonic WAL sequence number.
    pub seq: u64,
    /// Number of regular files ingested.
    pub files: u64,
    /// Total regular-file payload bytes ingested.
    pub bytes: u64,
}

/// Verified, demand-backed Terrane tree resolved with zero file-chunk reads.
///
/// Call [`Self::compile_index`] only when mounting through `terrane-fuse` or
/// persisting an explicit `.trnindex` file; XFS checkouts and snapshot restores
/// materialize directly via [`materialize_terrane_tree`] without computing an
/// unused structural index.
#[derive(Debug, Clone)]
pub struct ResolvedTree {
    sync: SyncTerraneClient<ReadOnly>,
    domain: Domain,
    inner: terrane_sdk::ResolvedTree,
    /// Canonical `blake3:<64-hex>` commit identifier that produced this tree.
    pub commit_hex: String,
}

impl ResolvedTree {
    /// Borrows the canonical resolved [`TreeNode`].
    #[must_use]
    pub const fn tree(&self) -> &TreeNode {
        self.inner.tree()
    }

    /// Returns the canonical root [`TreeId`] of this resolved tree or subtree.
    #[must_use]
    pub const fn tree_id(&self) -> TreeId {
        self.inner.tree_id()
    }

    /// Lazily compiles (or retrieves the cached) validated `TRNINDEX`
    /// [`LoadedIndex`] for this resolved tree.
    ///
    /// # Errors
    ///
    /// Returns an error string if streaming file blobs or compiling the
    /// structural index fails.
    pub fn compile_index(&self) -> Result<LoadedIndex, String> {
        self.sync
            .compile_resolved_index(&self.inner)
            .map_err(|err| format!("compile Terrane structural index: {err}"))
    }
}

/// Parses a sandbox disclosure domain (`"public"`, `"private/<name>"`, or
/// legacy `"private:<name>"`).
///
/// # Errors
///
/// Returns an error string if `domain` is malformed.
pub fn parse_sandbox_domain(domain: &str) -> Result<Domain, String> {
    Domain::parse_sandbox(domain).map_err(|err| err.to_string())
}

/// Parses a canonical Terrane ref name (`heads/...`, `tags/...`, `jobs/...`).
///
/// # Errors
///
/// Returns an error string if `raw` is not a valid Terrane ref name.
pub fn parse_terrane_ref_name(raw: &str) -> Result<RefName, String> {
    RefName::parse(raw).map_err(|err| err.to_string())
}

/// Parses a configured local Terrane store URL (`file:///path` or `/path`).
///
/// # Errors
///
/// Returns an error string if `store_url` is empty, uses an unsupported scheme,
/// or does not resolve to an absolute local filesystem path.
pub fn parse_store_dir(store_url: &str) -> Result<PathBuf, String> {
    let trimmed = store_url.trim();
    if trimmed.is_empty() {
        return Err("Terrane store URL is empty".to_string());
    }
    let raw_path = if let Some(rest) = trimmed.strip_prefix("file://") {
        rest
    } else if trimmed.contains("://") {
        return Err(format!(
            "unsupported Terrane store URL scheme `{trimmed}` (expected `file://...` or absolute path)"
        ));
    } else {
        trimmed
    };
    let path = PathBuf::from(raw_path);
    if !path.is_absolute() {
        return Err(format!(
            "Terrane store path `{raw_path}` must be an absolute path"
        ));
    }
    Ok(path)
}

fn default_signer_key_path() -> PathBuf {
    if let Ok(raw) = std::env::var(SIGNER_KEY_PATH_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    Path::new(STATE_ROOT).join("terrane-signer.key")
}

/// Returns the 64-character lowercase hex Ed25519 public key of the host
/// daemon's persisted Terrane signing key, if present and valid.
#[must_use]
pub fn local_daemon_signer_pubkey_hex() -> Option<String> {
    SigningKeyFile::load(default_signer_key_path())
        .ok()
        .map(|key| key.public_key().to_string())
}

/// Atomically loads or creates a strict `0o600` (`O_NOFOLLOW`) 32-byte Ed25519
/// Terrane signing key at `key_path`.
///
/// # Errors
///
/// Returns an error string if creating, locking, validating permissions, or
/// reading `key_path` fails.
pub fn load_or_create_signing_key_at(key_path: &Path) -> Result<SigningKey, String> {
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("create signing key directory {}: {err}", parent.display()))?;
    }
    SigningKeyFile::load_or_create(key_path).map_err(|err| err.to_string())
}

fn build_trust_policy(
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<TrustPolicy, String> {
    if trusted_issuers.is_empty() {
        return Err(
            "Terrane verification requires non-empty trusted_issuers (fail-closed)".to_string(),
        );
    }

    let mut issuers = Vec::with_capacity(trusted_issuers.len());
    for raw in trusted_issuers {
        let pk = PublicKey::parse(raw.trim())
            .map_err(|err| format!("invalid trusted issuer key `{raw}`: {err}"))?;
        if !issuers.contains(&pk) {
            issuers.push(pk);
        }
    }

    let mut builder = TrustPolicy::builder(
        issuers.clone(),
        SnapshotTrust::DaemonlessMonotonic {
            snapshot_keys: issuers,
        },
        FreshnessPolicy::monotonic(0),
    );
    if allow_local_daemon_signer {
        builder = builder
            .with_optional_key_file(default_signer_key_path())
            .map_err(|err| format!("load optional local daemon signer key: {err}"))?;
    }

    builder
        .build()
        .map_err(|err| format!("invalid Terrane trust policy: {err}"))
}

fn build_sync_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build Terrane connect runtime: {err}"))
}

fn connect_read_only_sync(
    store_dir: PathBuf,
    trust: TrustPolicy,
) -> Result<SyncTerraneClient<ReadOnly>, String> {
    let connect_fut = async move {
        ClientBuilder::direct(DirectStoreSpec::fs(store_dir), trust)
            .connect_read_only()
            .await
    };
    let client = if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    let rt = build_sync_runtime()?;
                    rt.block_on(connect_fut)
                        .map_err(|err| format!("connect Terrane store read-only: {err}"))
                })
                .join()
                .unwrap_or_else(|_| Err("Terrane read-only connect thread panicked".to_string()))
        })?
    } else {
        let rt = build_sync_runtime()?;
        rt.block_on(connect_fut)
            .map_err(|err| format!("connect Terrane store read-only: {err}"))?
    };

    SyncTerraneClient::from_client(client)
        .map_err(|err| format!("initialize synchronous Terrane client: {err}"))
}

/// Streams `source_dir` into the local Terrane store using the daemon's
/// persisted signing key, signs a commit, and publishes `dest_ref` atomically.
///
/// # Errors
///
/// Returns an error string on key-loading, ingestion, signing, or WAL
/// publication failure.
pub fn publish_dir_to_terrane(
    store_url: &str,
    domain: &str,
    dest_ref: &str,
    source_dir: &Path,
    author: &str,
    message: &str,
) -> Result<PublishedCommit, String> {
    let signing_key = load_or_create_signing_key_at(&default_signer_key_path())?;
    publish_dir_to_terrane_with_key(
        store_url,
        domain,
        dest_ref,
        source_dir,
        author,
        message,
        &signing_key,
    )
}

/// Streams `source_dir` into the local Terrane store using an explicit
/// [`SigningKey`], signs a commit, and publishes `dest_ref` atomically.
///
/// # Errors
///
/// Returns an error string on invalid inputs, store initialization, streaming
/// ingestion, signing, or WAL publication failure.
pub fn publish_dir_to_terrane_with_key(
    store_url: &str,
    domain: &str,
    dest_ref: &str,
    source_dir: &Path,
    author: &str,
    message: &str,
    signing_key: &SigningKey,
) -> Result<PublishedCommit, String> {
    let store_dir = parse_store_dir(store_url)?;
    let dom = parse_sandbox_domain(domain)?;
    let ref_name = parse_terrane_ref_name(dest_ref)?;
    let writer_id = WriterId::parse(SANDBOX_WAL_WRITER)
        .map_err(|err| format!("parse sandbox writer ID: {err}"))?;
    let creds = Credentials::self_signed_for_direct(signing_key.clone(), &dom, &writer_id)
        .map_err(|err| format!("issue self-signed Terrane direct token: {err}"))?;
    let write_cap = WriteCapability::token_bound(creds, writer_id)
        .map_err(|err| format!("construct Terrane write capability: {err}"))?;
    let pk = signing_key.public_key();
    let trust = TrustPolicy::builder(
        vec![pk],
        SnapshotTrust::DaemonlessMonotonic {
            snapshot_keys: vec![pk],
        },
        FreshnessPolicy::monotonic(0),
    )
    .build()
    .map_err(|err| format!("construct Terrane write trust policy: {err}"))?;

    let src = source_dir.to_path_buf();
    let author_owned = author.to_owned();
    let message_owned = message.to_owned();
    let dom_for_run = dom.clone();
    let ref_for_run = ref_name.clone();

    let publish_fut = async move {
        let spec = DirectStoreSpec::fs(store_dir);
        let _ = spec
            .init_store()
            .await
            .map_err(|err| format!("initialize Terrane store: {err}"))?;
        let client = ClientBuilder::direct(spec, trust)
            .write_capability(write_cap)
            .connect()
            .await
            .map_err(|err| format!("connect Terrane store for write: {err}"))?;
        client
            .domain(dom_for_run)
            .commit_directory(&ref_for_run, &src, &author_owned, &message_owned)
            .await
            .map_err(|err| format!("commit directory to Terrane: {err}"))
    };

    let receipt = if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    let rt = build_sync_runtime()?;
                    rt.block_on(publish_fut)
                })
                .join()
                .unwrap_or_else(|_| Err("Terrane publish thread panicked".to_string()))
        })?
    } else {
        let rt = build_sync_runtime()?;
        rt.block_on(publish_fut)?
    };

    Ok(PublishedCommit {
        commit: receipt.commit_id.to_string(),
        tree: receipt.tree_id.to_string(),
        ref_name: receipt.ref_name.to_string(),
        domain: dom.to_string(),
        seq: receipt.wal_seq,
        files: receipt.file_count,
        bytes: receipt.total_bytes,
    })
}

/// Resolves and cryptographically verifies a Terrane reference or commit ID and
/// optional subpath, downloading zero file chunks.
///
/// Enforces non-empty `trusted_issuers`, strict Ed25519 commit signature
/// verification, and signer-key membership in the resolved [`TrustPolicy`].
/// Only includes the host daemon's local signing key when
/// `allow_local_daemon_signer` is `true`.
///
/// # Errors
///
/// Returns an error string if trust policy validation, ref/commit resolution,
/// signature verification, or subpath lookup fails.
pub fn resolve_terrane_tree_verified(
    store_url: &str,
    domain: &str,
    reference: &str,
    subpath: &str,
    trusted_issuers: &[String],
    allow_local_daemon_signer: bool,
) -> Result<ResolvedTree, String> {
    let store_dir = parse_store_dir(store_url)?;
    let dom = parse_sandbox_domain(domain)?;
    let trust = build_trust_policy(trusted_issuers, allow_local_daemon_signer)?;
    let allowed_signers: Vec<PublicKey> = trust.issuer_keys().to_vec();

    let rev = Rev::parse(reference.trim())
        .map_err(|err| format!("invalid Terrane reference `{reference}`: {err}"))?;
    let sub = EntryPath::parse(subpath.trim().trim_matches('/'))
        .map_err(|err| format!("invalid Terrane subpath `{subpath}`: {err}"))?;
    let view = TreeView::new(rev, sub);

    let sync = connect_read_only_sync(store_dir, trust)?;
    let inner = sync
        .resolve_tree(&dom, &view, None)
        .map_err(|err| format!("resolve Terrane view `{view}` in `{dom}`: {err}"))?;

    let commit_id = inner.commit_id().ok_or_else(|| {
        format!("resolved Terrane view `{view}` in `{dom}` is missing a commit identifier")
    })?;
    let commit = sync
        .load_commit(&dom, commit_id)
        .map_err(|err| format!("verify Terrane commit {commit_id}: {err}"))?;
    if !allowed_signers.contains(&commit.signer) {
        return Err(format!(
            "Terrane commit {commit_id} was signed by untrusted key `{}`",
            commit.signer
        ));
    }

    Ok(ResolvedTree {
        sync,
        domain: dom,
        inner,
        commit_hex: commit_id.to_string(),
    })
}

/// Convenience wrapper around [`resolve_terrane_tree_verified`] with
/// `allow_local_daemon_signer = true`.
///
/// # Errors
///
/// Returns an error string on any trust, resolution, or verification failure.
pub fn resolve_terrane_tree(
    store_url: &str,
    domain: &str,
    reference: &str,
    subpath: &str,
    trusted_issuers: &[String],
) -> Result<ResolvedTree, String> {
    resolve_terrane_tree_verified(store_url, domain, reference, subpath, trusted_issuers, true)
}

/// Streams verified chunks from `resolved` into `dest_dir` via
/// `terrane-sdk`'s streaming checkout, optionally writing a lazily compiled
/// `.trnindex` file to `index_out`.
///
/// # Errors
///
/// Returns an error string if checkout or optional index compilation fails.
pub fn materialize_terrane_tree(
    resolved: &ResolvedTree,
    dest_dir: &Path,
    index_out: Option<&Path>,
) -> Result<(), String> {
    let _ = resolved
        .sync
        .checkout_tree(
            &resolved.domain,
            resolved.tree(),
            dest_dir,
            CheckoutOptions::default(),
        )
        .map_err(|err| format!("checkout Terrane tree into {}: {err}", dest_dir.display()))?;
    if let Some(idx_path) = index_out {
        let index = resolved.compile_index()?;
        index
            .write_atomic(idx_path)
            .map_err(|err| format!("write Terrane index {}: {err}", idx_path.display()))?;
    }
    Ok(())
}

/// Streams verified chunks from `resolved` into `dest_dir` with canonical
/// read-only normalized modes (`0o444` files, `0o555` executables and
/// directories) matching read-only Terrane mounts.
///
/// # Errors
///
/// Returns an error string if streaming checkout or permission normalization
/// fails.
pub fn materialize_terrane_tree_readonly(
    resolved: &ResolvedTree,
    dest_dir: &Path,
) -> Result<(), String> {
    let _ = resolved
        .sync
        .checkout_tree(
            &resolved.domain,
            resolved.tree(),
            dest_dir,
            CheckoutOptions::readonly_normalized(),
        )
        .map_err(|err| {
            format!(
                "checkout read-only Terrane tree into {}: {err}",
                dest_dir.display()
            )
        })?;
    Ok(())
}

fn is_cache_socket_unavailable(err: &HostCacheError) -> bool {
    use std::error::Error as _;
    err.code().is_none()
        && err
            .source()
            .and_then(|s| s.downcast_ref::<io::Error>())
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                )
            })
}

/// Acquires a [`LeaseGuard`] pinning `keys` on `ipc_dir/cache.sock`, returning
/// `Ok(None)` when `keys` is empty or `cache.sock` is absent/unreachable.
///
/// # Errors
///
/// Returns an error string if `terrane-cached` is reachable but rejects the
/// lease request.
pub fn try_acquire_cache_lease_guard(
    ipc_dir: &Path,
    keys: &[ObjectDigest],
    ttl_secs: u64,
    delegate_uid: Option<u32>,
) -> Result<Option<LeaseGuard<HostCacheClient>>, String> {
    if keys.is_empty() || ipc_dir.as_os_str().is_empty() {
        return Ok(None);
    }
    let sock = ipc_dir.join("cache.sock");
    if !sock.exists() {
        return Ok(None);
    }
    let client = HostCacheClient::new(sock);
    match client.acquire_lease_delegated(keys, ttl_secs, delegate_uid) {
        Ok(guard) => Ok(Some(guard)),
        Err(err) if is_cache_socket_unavailable(&err) => Ok(None),
        Err(err) => Err(err.to_string()),
    }
}

/// Acquires a host-cache lease pinning `keys` on `ipc_dir/cache.sock` and
/// returns its primary lease ID for cross-process handoff (`--lease`), or
/// `Ok(None)` when `cache.sock` is unavailable.
///
/// # Errors
///
/// Returns an error string if `terrane-cached` rejects the lease request.
pub fn try_acquire_cache_lease(
    ipc_dir: &Path,
    keys: &[ObjectDigest],
    ttl_secs: u64,
) -> Result<Option<u64>, String> {
    try_acquire_cache_lease_delegated(ipc_dir, keys, ttl_secs, None)
}

/// Acquires a host-cache lease (with optional root-only `delegate_uid`) and
/// disarms RAII release for cross-process handoff, returning the primary lease
/// ID or `Ok(None)` if `cache.sock` is unavailable.
///
/// # Errors
///
/// Returns an error string if `terrane-cached` rejects the lease request.
pub fn try_acquire_cache_lease_delegated(
    ipc_dir: &Path,
    keys: &[ObjectDigest],
    ttl_secs: u64,
    delegate_uid: Option<u32>,
) -> Result<Option<u64>, String> {
    let Some(guard) = try_acquire_cache_lease_guard(ipc_dir, keys, ttl_secs, delegate_uid)? else {
        return Ok(None);
    };
    let ids = guard.disarm();
    Ok(ids.into_iter().next())
}

/// Appends `keys` to an existing `terrane-cached` lease on `ipc_dir/cache.sock`.
///
/// # Errors
///
/// Returns an error string if extending the lease fails.
pub fn extend_cache_lease(
    ipc_dir: &Path,
    lease_id: u64,
    keys: &[ObjectDigest],
) -> Result<u64, String> {
    let client = HostCacheClient::new(ipc_dir.join("cache.sock"));
    client
        .extend_lease(lease_id, keys)
        .map_err(|err| err.to_string())
}

/// Best-effort release of `lease_id` on `ipc_dir/cache.sock`.
pub fn release_cache_lease(ipc_dir: &Path, lease_id: u64) {
    let sock = ipc_dir.join("cache.sock");
    if !sock.exists() {
        return;
    }
    let client = HostCacheClient::new(sock);
    let _ = client.release_lease(lease_id);
}

/// Encodes `source_dir` into a framed, BLAKE3-verified `TRNSEED1` stream.
///
/// # Errors
///
/// Returns an [`io::Error`] if scanning `source_dir` or writing the seed pack
/// fails.
pub fn write_seed_pack(source_dir: &Path, writer: &mut impl Write) -> io::Result<()> {
    SeedPack::write_dir(source_dir, writer)
        .map(|_| ())
        .map_err(|err| io::Error::other(err.to_string()))
}

/// Reads and verifies a framed `TRNSEED1` stream into a [`SeedPack`].
///
/// # Errors
///
/// Returns an [`io::Error`] if the stream header, pack digest, or Prolly tree
/// fails verification.
pub fn read_seed_pack(reader: &mut impl Read) -> io::Result<SeedPack> {
    SeedPack::read_verified(reader)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Probes Terrane store and host daemon IPC readiness for `aos sandbox limits`.
#[must_use]
pub fn probe_terrane_health(policy: &TerranePolicy) -> Value {
    let store_initialized = parse_store_dir(&policy.store)
        .ok()
        .is_some_and(|dir| dir.join("objects").join("f_STORE.obj").is_file());

    let ipc_dir = Path::new(&policy.ipc_dir);
    let cache_sock = ipc_dir.join("cache.sock");
    let seal_sock = ipc_dir.join("seal.sock");
    let cache_socket_ready = UnixStream::connect(&cache_sock).is_ok() || cache_sock.exists();
    let seal_socket_ready = UnixStream::connect(&seal_sock).is_ok() || seal_sock.exists();

    json!({
        "enabled": policy.enabled,
        "store": policy.store,
        "store_initialized": store_initialized,
        "ipc_dir": policy.ipc_dir,
        "cache_socket_ready": cache_socket_ready,
        "seal_socket_ready": seal_socket_ready,
        "domains": policy.domains,
        "issuers": policy.issuers,
        "daemon_signer_pubkey": local_daemon_signer_pubkey_hex(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn signing_key_atomic_0600_creation_and_fail_closed_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("keys/terrane-signer.key");

        // Atomic creation sets strict 0o600 permissions and persists across reloads.
        let k1 = load_or_create_signing_key_at(&key_path).unwrap();
        let meta = fs::symlink_metadata(&key_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let k2 = load_or_create_signing_key_at(&key_path).unwrap();
        assert_eq!(k1.public_key(), k2.public_key());

        // Overly permissive mode must fail closed.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_signing_key_at(&key_path).is_err());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Symlinked key path must fail closed (`O_NOFOLLOW`).
        let link_path = tmp.path().join("keys/symlink.key");
        std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
        assert!(load_or_create_signing_key_at(&link_path).is_err());

        // Unwritable parent path (a regular file) must fail closed, never ephemeral.
        let blocker = tmp.path().join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();
        assert!(load_or_create_signing_key_at(&blocker.join("key")).is_err());
    }

    #[test]
    fn resolve_enforces_trusted_issuers_and_lazy_index_compilation() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("store");
        let store_url = format!("file://{}", store_dir.display());
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/target.txt"), b"v1-small-target\n").unwrap();

        let key_path = tmp.path().join("signer.key");
        let signing_key = load_or_create_signing_key_at(&key_path).unwrap();
        let trusted = vec![signing_key.public_key().to_string()];

        let pub1 = publish_dir_to_terrane_with_key(
            &store_url,
            "public",
            "heads/demo",
            &src,
            "tester",
            "v1",
            &signing_key,
        )
        .unwrap();

        fs::write(src.join("sub/target.txt"), b"v2-small-target\n").unwrap();
        let pub2 = publish_dir_to_terrane_with_key(
            &store_url,
            "public",
            "heads/demo",
            &src,
            "tester",
            "v2",
            &signing_key,
        )
        .unwrap();
        assert_ne!(pub1.commit, pub2.commit);

        // Empty `trusted_issuers` MUST fail closed.
        let empty_err =
            resolve_terrane_tree_verified(&store_url, "public", "heads/demo", "sub", &[], true);
        assert!(empty_err.is_err(), "empty trusted_issuers must fail closed");

        // Untrusted issuer MUST fail closed even for raw commit IDs.
        let other_key = load_or_create_signing_key_at(&tmp.path().join("other.key")).unwrap();
        let untrusted = vec![other_key.public_key().to_string()];
        assert!(
            resolve_terrane_tree_verified(
                &store_url,
                "public",
                &pub2.commit,
                "sub",
                &untrusted,
                false,
            )
            .is_err(),
            "direct commit ID from untrusted signer must fail closed"
        );

        // Valid resolution downloads zero file chunks; index compiles lazily on demand.
        let resolved = resolve_terrane_tree_verified(
            &store_url,
            "public",
            "heads/demo",
            "sub",
            &trusted,
            false,
        )
        .unwrap();
        assert_eq!(resolved.commit_hex, pub2.commit);
        let index = resolved.compile_index().unwrap();
        assert!(index.as_bytes().starts_with(b"TRNINDEX"));
        assert!(!index.collect_lease_keys().is_empty());

        // Read-only normalized checkout seals files 0444 and dirs 0555.
        let out_ro = tmp.path().join("out-ro");
        materialize_terrane_tree_readonly(&resolved, &out_ro).unwrap();
        assert_eq!(
            fs::read(out_ro.join("target.txt")).unwrap(),
            b"v2-small-target\n"
        );
        assert_eq!(
            fs::symlink_metadata(out_ro.join("target.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        assert_eq!(
            fs::symlink_metadata(&out_ro).unwrap().permissions().mode() & 0o777,
            0o555
        );
        // Restore write bit so tempdir cleanup succeeds cleanly.
        let _ = fs::set_permissions(&out_ro, fs::Permissions::from_mode(0o755));
    }
}
