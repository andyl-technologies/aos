//! Deterministic in-process mock Unix-socket host-cache daemon
//! ([`TestHostCache`]) gated behind `test-support` + `host-cache`.
//!
//! Speaks the real `terrane-host-ipc` CBOR + `SCM_RIGHTS` wire protocol over a
//! temporary `AF_UNIX` `SOCK_STREAM` socket, implementing all 8 cache verbs
//! (`AcquireLease`, `ExtendLease`, `RenewLease`, `ReleaseLease`, `OpenSealed`,
//! `CloseHandle`, `ReadRange`, `MeasureVerity`), per-connection handle tracking,
//! lease expiry simulation, and deterministic per-verb error-code injection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use terrane_core::base::{ContentRef, Digest};
use terrane_host_ipc::{
    CacheRequest, CacheResponse, IpcError, IpcErrorCode, recv_cache_request, send_cache_response,
};

use crate::error::{Error, ErrorKind, Result};
use crate::host_cache::{HostCacheClient, HostCacheErrorCode};
use crate::types::ids::{BlobId, FileId, ObjectDigest};

/// IPC verb targeted by [`TestHostCache`] error injection and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum HostCacheVerb {
    /// Matches any host-cache verb.
    Any,
    /// `AcquireLease`.
    AcquireLease,
    /// `ExtendLease`.
    ExtendLease,
    /// `RenewLease`.
    RenewLease,
    /// `ReleaseLease`.
    ReleaseLease,
    /// `OpenSealed`.
    OpenSealed,
    /// `CloseHandle`.
    CloseHandle,
    /// `ReadRange`.
    ReadRange,
    /// `MeasureVerity`.
    MeasureVerity,
}

impl HostCacheVerb {
    const fn matches(self, other: Self) -> bool {
        matches!(self, Self::Any) || matches!((self, other), (a, b) if a as u8 == b as u8)
    }

    const fn of_request(req: &CacheRequest) -> Self {
        match req {
            CacheRequest::AcquireLease { .. } => Self::AcquireLease,
            CacheRequest::ExtendLease { .. } => Self::ExtendLease,
            CacheRequest::RenewLease { .. } => Self::RenewLease,
            CacheRequest::ReleaseLease { .. } => Self::ReleaseLease,
            CacheRequest::OpenSealed { .. } => Self::OpenSealed,
            CacheRequest::CloseHandle { .. } => Self::CloseHandle,
            CacheRequest::ReadRange { .. } => Self::ReadRange,
            CacheRequest::MeasureVerity { .. } => Self::MeasureVerity,
        }
    }
}

#[derive(Debug, Clone)]
struct InjectedCacheError {
    verb: HostCacheVerb,
    code: HostCacheErrorCode,
    message: String,
    remaining: usize,
}

#[derive(Debug, Clone)]
struct MockLease {
    keys: BTreeSet<Digest>,
    expiry: u64,
    expired: bool,
}

#[derive(Debug)]
struct MockCacheState {
    root_dir: PathBuf,
    now_secs: u64,
    next_lease_id: u64,
    next_handle_id: u64,
    leases: BTreeMap<u64, MockLease>,
    /// `handle_id -> (conn_id, file_id)` enforcing connection-scoped handle ownership.
    handles: BTreeMap<u64, (u64, Digest)>,
    /// Pre-seeded sealed files on disk: `file_id -> path`.
    sealed_files: BTreeMap<Digest, PathBuf>,
    /// Pre-seeded blobs for `ReadRange` and on-miss `OpenSealed` assembly.
    blobs: BTreeMap<Digest, Vec<u8>>,
    /// Optional explicit verity digest overrides.
    verity_digests: BTreeMap<Digest, [u8; 32]>,
    injected_errors: VecDeque<InjectedCacheError>,
    counts: BTreeMap<HostCacheVerb, usize>,
}

impl MockCacheState {
    fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            now_secs: 1_700_000_000,
            next_lease_id: 1,
            next_handle_id: 1,
            leases: BTreeMap::new(),
            handles: BTreeMap::new(),
            sealed_files: BTreeMap::new(),
            blobs: BTreeMap::new(),
            verity_digests: BTreeMap::new(),
            injected_errors: VecDeque::new(),
            counts: BTreeMap::new(),
        }
    }

    fn take_injected_error(&mut self, verb: HostCacheVerb) -> Option<(IpcErrorCode, String)> {
        let pos = self
            .injected_errors
            .iter()
            .position(|rule| rule.verb.matches(verb))?;
        let (code, message) = {
            let rule = &mut self.injected_errors[pos];
            rule.remaining = rule.remaining.saturating_sub(1);
            (rule.code.to_ipc(), rule.message.clone())
        };
        if self.injected_errors[pos].remaining == 0 {
            self.injected_errors.remove(pos);
        }
        Some((code, message))
    }

    fn write_sealed_file(&mut self, file_id: Digest, contents: &[u8]) -> std::io::Result<PathBuf> {
        let sealed_dir = self.root_dir.join("sealed");
        fs::create_dir_all(&sealed_dir)?;
        let hex: String = file_id
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let path = sealed_dir.join(hex);
        let mut f = File::create(&path)?;
        f.write_all(contents)?;
        f.sync_all()?;
        self.sealed_files.insert(file_id, path.clone());
        Ok(path)
    }

    fn handle_request(&mut self, conn_id: u64, req: CacheRequest) -> (CacheResponse, Option<File>) {
        let verb = HostCacheVerb::of_request(&req);
        *self.counts.entry(verb).or_insert(0) += 1;

        if let Some((code, message)) = self.take_injected_error(verb) {
            return (CacheResponse::Error { code, message }, None);
        }

        match req {
            CacheRequest::AcquireLease { keys, ttl_secs, .. } => {
                let lease_id = self.next_lease_id;
                self.next_lease_id = self.next_lease_id.saturating_add(1);
                let expiry = self.now_secs.saturating_add(ttl_secs);
                let key_set: BTreeSet<Digest> = keys.into_iter().collect();
                self.leases.insert(
                    lease_id,
                    MockLease {
                        keys: key_set,
                        expiry,
                        expired: false,
                    },
                );
                (CacheResponse::LeaseAcquired { lease_id, expiry }, None)
            }
            CacheRequest::ExtendLease { lease_id, keys } => {
                let Some(lease) = self.leases.get_mut(&lease_id) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::NotFound,
                            message: format!("unknown lease {lease_id}"),
                        },
                        None,
                    );
                };
                if lease.expired {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} expired"),
                        },
                        None,
                    );
                }
                for key in keys {
                    lease.keys.insert(key);
                }
                (
                    CacheResponse::LeaseExtended {
                        lease_id,
                        key_count: lease.keys.len() as u64,
                    },
                    None,
                )
            }
            CacheRequest::RenewLease {
                lease_id,
                keys,
                ttl_secs,
                replace_keys,
            } => {
                let Some(lease) = self.leases.get_mut(&lease_id) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::NotFound,
                            message: format!("unknown lease {lease_id}"),
                        },
                        None,
                    );
                };
                if lease.expired {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} expired"),
                        },
                        None,
                    );
                }
                if replace_keys {
                    lease.keys = keys.into_iter().collect();
                } else {
                    for key in keys {
                        lease.keys.insert(key);
                    }
                }
                if let Some(ttl) = ttl_secs {
                    lease.expiry = self.now_secs.saturating_add(ttl);
                }
                (
                    CacheResponse::LeaseRenewed {
                        lease_id,
                        key_count: lease.keys.len() as u64,
                        expiry: lease.expiry,
                    },
                    None,
                )
            }
            CacheRequest::ReleaseLease { lease_id } => {
                if self.leases.remove(&lease_id).is_none() {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::NotFound,
                            message: format!("unknown lease {lease_id}"),
                        },
                        None,
                    );
                }
                (CacheResponse::LeaseReleased, None)
            }
            CacheRequest::OpenSealed {
                lease_id,
                file_id,
                content_ref,
            } => {
                let Some(lease) = self.leases.get(&lease_id) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} not found"),
                        },
                        None,
                    );
                };
                if lease.expired {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} expired"),
                        },
                        None,
                    );
                }
                if !lease.keys.contains(&file_id) {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} does not pin requested file"),
                        },
                        None,
                    );
                }

                let path = if let Some(existing) = self.sealed_files.get(&file_id) {
                    existing.clone()
                } else if let Some((cref, expected_size)) = content_ref {
                    let ref_digest = match cref {
                        ContentRef::Inline(d) | ContentRef::Chunked(d) => d,
                    };
                    let Some(bytes) = self.blobs.get(&ref_digest).cloned() else {
                        return (
                            CacheResponse::Error {
                                code: IpcErrorCode::NotFound,
                                message: "on-miss blob not seeded in TestHostCache".to_owned(),
                            },
                            None,
                        );
                    };
                    if bytes.len() as u64 != expected_size {
                        return (
                            CacheResponse::Error {
                                code: IpcErrorCode::IntegrityFailed,
                                message: format!(
                                    "on-miss size mismatch: expected {expected_size}, got {}",
                                    bytes.len()
                                ),
                            },
                            None,
                        );
                    }
                    match self.write_sealed_file(file_id, &bytes) {
                        Ok(p) => p,
                        Err(err) => {
                            return (
                                CacheResponse::Error {
                                    code: IpcErrorCode::Internal,
                                    message: format!("seal on miss: {err}"),
                                },
                                None,
                            );
                        }
                    }
                } else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::NotFound,
                            message: "sealed file not found".to_owned(),
                        },
                        None,
                    );
                };

                let file = match File::open(&path) {
                    Ok(f) => f,
                    Err(err) => {
                        return (
                            CacheResponse::Error {
                                code: IpcErrorCode::Internal,
                                message: format!("open sealed file: {err}"),
                            },
                            None,
                        );
                    }
                };
                let handle_id = self.next_handle_id;
                self.next_handle_id = self.next_handle_id.saturating_add(1);
                self.handles.insert(handle_id, (conn_id, file_id));
                (CacheResponse::SealedOpened { handle_id }, Some(file))
            }
            CacheRequest::CloseHandle { handle_id } => match self.handles.get(&handle_id) {
                Some(&(owner_conn, _)) if owner_conn == conn_id => {
                    self.handles.remove(&handle_id);
                    (CacheResponse::HandleClosed, None)
                }
                Some(_) => (
                    CacheResponse::Error {
                        code: IpcErrorCode::PermissionDenied,
                        message: format!("handle {handle_id} belongs to a different connection"),
                    },
                    None,
                ),
                None => (
                    CacheResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: format!("unknown handle {handle_id}"),
                    },
                    None,
                ),
            },
            CacheRequest::ReadRange {
                lease_id,
                content_ref,
                offset,
                len,
            } => {
                let ref_digest = match content_ref {
                    ContentRef::Inline(d) | ContentRef::Chunked(d) => d,
                };
                let Some(lease) = self.leases.get(&lease_id) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} not found"),
                        },
                        None,
                    );
                };
                if lease.expired || !lease.keys.contains(&ref_digest) {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lease_id} does not cover requested blob"),
                        },
                        None,
                    );
                }
                let Some(bytes) = self.blobs.get(&ref_digest) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::NotFound,
                            message: "blob not seeded in TestHostCache".to_owned(),
                        },
                        None,
                    );
                };
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let count = usize::try_from(len).unwrap_or(usize::MAX);
                if start >= bytes.len() {
                    return (CacheResponse::RangeData { bytes: Vec::new() }, None);
                }
                let end = start.saturating_add(count).min(bytes.len());
                (
                    CacheResponse::RangeData {
                        bytes: bytes[start..end].to_vec(),
                    },
                    None,
                )
            }
            CacheRequest::MeasureVerity { lease_id, file_id } => {
                let Some(lid) = lease_id else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: "unleased MeasureVerity rejected fail-closed".to_owned(),
                        },
                        None,
                    );
                };
                let Some(lease) = self.leases.get(&lid) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lid} not found"),
                        },
                        None,
                    );
                };
                if lease.expired || !lease.keys.contains(&file_id) {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::PermissionDenied,
                            message: format!("lease {lid} does not cover sealed file"),
                        },
                        None,
                    );
                }
                if let Some(&digest) = self.verity_digests.get(&file_id) {
                    return (
                        CacheResponse::VerityMeasured {
                            verity_sha256: digest,
                        },
                        None,
                    );
                }
                let Some(path) = self.sealed_files.get(&file_id) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::NotFound,
                            message: "sealed file not found for MeasureVerity".to_owned(),
                        },
                        None,
                    );
                };
                let Ok(data) = fs::read(path) else {
                    return (
                        CacheResponse::Error {
                            code: IpcErrorCode::Internal,
                            message: "failed to read sealed file for MeasureVerity".to_owned(),
                        },
                        None,
                    );
                };
                let digest = *blake3::hash(&data).as_bytes();
                (
                    CacheResponse::VerityMeasured {
                        verity_sha256: digest,
                    },
                    None,
                )
            }
        }
    }

    fn cleanup_connection_handles(&mut self, conn_id: u64) {
        self.handles.retain(|_, (owner, _)| *owner != conn_id);
    }
}

/// Deterministic in-process mock `terrane-cached` Unix-socket server for unit
/// and integration testing of [`HostCacheClient`], [`crate::host_cache::LeaseGuard`],
/// and [`crate::host_cache::SealedHandle`].
pub struct TestHostCache {
    _tempdir: tempfile::TempDir,
    socket_path: PathBuf,
    state: Arc<Mutex<MockCacheState>>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl TestHostCache {
    /// Starts a fresh [`TestHostCache`] listening on a temporary Unix-domain
    /// socket.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if creating the temporary directory, binding
    /// the Unix listener, or spawning the accept loop fails.
    pub fn start() -> Result<Self> {
        let tempdir = tempfile::tempdir()
            .map_err(|err| Error::from_io("test_host_cache_start", None, err))?;
        let socket_path = tempdir.path().join("cache.sock");
        let listener = UnixListener::bind(&socket_path).map_err(|err| {
            Error::from_io(
                "test_host_cache_start",
                Some(socket_path.display().to_string()),
                err,
            )
        })?;

        let state = Arc::new(Mutex::new(MockCacheState::new(
            tempdir.path().to_path_buf(),
        )));
        let shutdown = Arc::new(AtomicBool::new(false));

        let state_bg = Arc::clone(&state);
        let shutdown_bg = Arc::clone(&shutdown);
        let accept_thread = thread::Builder::new()
            .name("terrane-test-host-cache".to_owned())
            .spawn(move || {
                let mut next_conn_id = 1u64;
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        if shutdown_bg.load(Ordering::SeqCst) {
                            break;
                        }
                        continue;
                    };
                    let conn_id = next_conn_id;
                    next_conn_id = next_conn_id.saturating_add(1);
                    let conn_state = Arc::clone(&state_bg);
                    let _ = thread::Builder::new()
                        .name(format!("terrane-test-hc-conn-{conn_id}"))
                        .spawn(move || serve_connection(conn_id, stream, &conn_state));
                }
            })
            .map_err(|err| Error::from_io("test_host_cache_start", None, err))?;

        Ok(Self {
            _tempdir: tempdir,
            socket_path,
            state,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the Unix-domain socket path of this mock cache server.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns a [`HostCacheClient`] connected to this mock server.
    #[must_use]
    pub fn client(&self) -> HostCacheClient {
        HostCacheClient::new(self.socket_path.clone())
    }

    /// Seeds a pre-sealed regular file on disk backed by `file_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if writing the temporary sealed file fails.
    pub fn seed_sealed_file(&self, file_id: FileId, contents: &[u8]) -> Result<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Internal, "TestHostCache state mutex poisoned"))?;
        let _ = guard
            .write_sealed_file(file_id.to_core(), contents)
            .map_err(|err| Error::from_io("seed_sealed_file", None, err))?;
        Ok(())
    }

    /// Seeds a blob payload used by `ReadRange` and on-miss `OpenSealed`.
    pub fn seed_blob(&self, blob_id: BlobId, contents: &[u8]) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .blobs
                .insert(blob_id.digest().to_core(), contents.to_vec());
        }
    }

    /// Sets an explicit verity digest returned by `MeasureVerity` for `file_id`.
    pub fn set_verity_digest(&self, file_id: FileId, digest: [u8; 32]) {
        if let Ok(mut guard) = self.state.lock() {
            guard.verity_digests.insert(file_id.to_core(), digest);
        }
    }

    /// Marks `lease_id` as expired so subsequent `RenewLease`, `ExtendLease`,
    /// `OpenSealed`, `ReadRange`, and `MeasureVerity` return `PermissionDenied`.
    pub fn expire_lease(&self, lease_id: u64) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(lease) = guard.leases.get_mut(&lease_id)
        {
            lease.expired = true;
        }
    }

    /// Enqueues `count` deterministic remote IPC errors for `verb`.
    pub fn inject_error(
        &self,
        verb: HostCacheVerb,
        code: HostCacheErrorCode,
        message: impl Into<String>,
        count: usize,
    ) {
        if count == 0 {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.injected_errors.push_back(InjectedCacheError {
                verb,
                code,
                message: message.into(),
                remaining: count,
            });
        }
    }

    /// Enqueues a one-shot remote IPC error for the next matching `verb`.
    pub fn inject_error_once(
        &self,
        verb: HostCacheVerb,
        code: HostCacheErrorCode,
        message: impl Into<String>,
    ) {
        self.inject_error(verb, code, message, 1);
    }

    /// Clears all queued error-injection rules.
    pub fn clear_injected_errors(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.injected_errors.clear();
        }
    }

    /// Returns all currently active (non-released) lease IDs in ascending order.
    #[must_use]
    pub fn active_lease_ids(&self) -> Vec<u64> {
        self.state
            .lock()
            .map(|g| g.leases.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Returns the pinned keys for `lease_id`, if currently active.
    #[must_use]
    pub fn lease_keys(&self, lease_id: u64) -> Option<Vec<ObjectDigest>> {
        self.state.lock().ok().and_then(|g| {
            g.leases.get(&lease_id).map(|l| {
                l.keys
                    .iter()
                    .copied()
                    .map(ObjectDigest::from_core)
                    .collect()
            })
        })
    }

    /// Returns the current number of open sealed-file handles tracked across
    /// all connections.
    #[must_use]
    pub fn open_handle_count(&self) -> usize {
        self.state.lock().map(|g| g.handles.len()).unwrap_or(0)
    }

    /// Returns how many requests of `verb` have been received by the mock server.
    #[must_use]
    pub fn request_count(&self, verb: HostCacheVerb) -> usize {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.counts.get(&verb).copied())
            .unwrap_or(0)
    }
}

impl std::fmt::Debug for TestHostCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestHostCache")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

impl Drop for TestHostCache {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn serve_connection(conn_id: u64, stream: UnixStream, state: &Arc<Mutex<MockCacheState>>) {
    loop {
        let req = match recv_cache_request(stream.as_fd()) {
            Ok(req) => req,
            Err(IpcError::Eof | IpcError::UnexpectedEof | IpcError::Io(_)) => break,
            Err(_) => break,
        };
        let (resp, opt_file) = match state.lock() {
            Ok(mut guard) => guard.handle_request(conn_id, req),
            Err(_) => (
                CacheResponse::Error {
                    code: IpcErrorCode::Internal,
                    message: "TestHostCache mutex poisoned".to_owned(),
                },
                None,
            ),
        };
        let send_res =
            send_cache_response(stream.as_fd(), &resp, opt_file.as_ref().map(File::as_fd));
        if send_res.is_err() {
            break;
        }
    }
    if let Ok(mut guard) = state.lock() {
        guard.cleanup_connection_handles(conn_id);
    }
}
