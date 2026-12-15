//! Typed Unix-socket client used by `terrane-cached` to talk to `terrane-seal`.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};
use terrane_core::base::Digest;
use terrane_host_ipc::{
    IpcError, RecoveredEntry, SealerRequest, SealerResponse, recv_sealer_response,
    send_sealer_request, verify_peer_uid,
};

use crate::error::CacheDaemonError;

/// Default per-RPC read timeout waiting for `terrane-seal` (5 minutes for large
/// multi-GB verity tree construction).
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// Default per-RPC write timeout sending a frame to `terrane-seal`.
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Number of entries fetched per `SyncRecoverPage` RPC (keeps every frame far
/// below the 1 MiB IPC limit).
const RECOVER_PAGE_LIMIT: u32 = 2048;

/// Maximum number of idle `AF_UNIX` streams retained in [`SealerClient`]'s
/// connection pool for parallel `terrane-seal` RPCs.
const MAX_IDLE_SEALER_STREAMS: usize = 8;

/// Result returned by [`SealerClient::seal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedResult {
    /// Kernel SHA-256 fs-verity digest reported by `terrane-seal`.
    pub verity_sha256: [u8; 32],
    /// On-disk allocated byte count reported by `terrane-seal`.
    pub allocated_bytes: u64,
}

#[derive(Debug, Clone)]
enum SealerTransport {
    Pooled {
        socket_path: PathBuf,
        expected_sealer_uid: Option<u32>,
        idle: Arc<Mutex<Vec<UnixStream>>>,
    },
    FixedStream(Arc<Mutex<Option<UnixStream>>>),
}

/// Asynchronous client for the `terrane-seal` Unix-domain socket.
///
/// Pools up to 8 persistent `AF_UNIX` `SOCK_STREAM` connections when configured
/// with a socket path (automatically reconnecting on transport error) so
/// concurrent file seals run in parallel across `terrane-seal`'s worker pool
/// without head-of-line blocking, while executing blocking socket I/O on
/// Tokio's blocking pool so async worker threads are never stalled.
#[derive(Debug, Clone)]
pub struct SealerClient {
    transport: SealerTransport,
}

fn connect_once(
    socket_path: &Path,
    expected_sealer_uid: Option<u32>,
) -> Result<UnixStream, CacheDaemonError> {
    let stream = UnixStream::connect(socket_path).map_err(|source| CacheDaemonError::Io {
        operation: "connect to terrane-seal Unix socket",
        source,
    })?;
    stream
        .set_read_timeout(Some(DEFAULT_READ_TIMEOUT))
        .map_err(|source| CacheDaemonError::Io {
            operation: "set sealer socket read timeout",
            source,
        })?;
    stream
        .set_write_timeout(Some(DEFAULT_WRITE_TIMEOUT))
        .map_err(|source| CacheDaemonError::Io {
            operation: "set sealer socket write timeout",
            source,
        })?;
    if let Some(uid) = expected_sealer_uid {
        verify_peer_uid(&stream, uid)?;
    }
    Ok(stream)
}

fn is_retryable_connect_err(err: &CacheDaemonError) -> bool {
    matches!(
        err,
        CacheDaemonError::Io { source, .. }
            if matches!(
                source.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::Interrupted
            )
    )
}

fn is_transport_error(err: &IpcError) -> bool {
    matches!(
        err,
        IpcError::Io(_) | IpcError::Eof | IpcError::UnexpectedEof
    )
}

fn boottime_now() -> Duration {
    let ts = clock_gettime(ClockId::Boottime);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

impl SealerClient {
    /// Connects to `terrane-seal` at `socket_path` and optionally verifies its
    /// peer UID via `SO_PEERCRED`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if connecting fails, or
    /// [`CacheDaemonError::Ipc`] if peer UID verification fails.
    pub fn connect(
        socket_path: &Path,
        expected_sealer_uid: Option<u32>,
    ) -> Result<Self, CacheDaemonError> {
        let stream = connect_once(socket_path, expected_sealer_uid)?;
        Ok(Self {
            transport: SealerTransport::Pooled {
                socket_path: socket_path.to_path_buf(),
                expected_sealer_uid,
                idle: Arc::new(Mutex::new(vec![stream])),
            },
        })
    }

    /// Connects to `terrane-seal` at `socket_path`, retrying transient startup
    /// races (`ENOENT`, `ECONNREFUSED`) with bounded backoff up to `max_wait`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if `terrane-seal` does not become reachable
    /// within `max_wait` or peer UID verification fails.
    pub async fn connect_with_retry(
        socket_path: &Path,
        expected_sealer_uid: Option<u32>,
        max_wait: Duration,
    ) -> Result<Self, CacheDaemonError> {
        let deadline = boottime_now().saturating_add(max_wait);
        let mut backoff = Duration::from_millis(25);
        let max_backoff = Duration::from_millis(500);

        loop {
            let path = socket_path.to_path_buf();
            let attempt =
                tokio::task::spawn_blocking(move || connect_once(&path, expected_sealer_uid))
                    .await
                    .map_err(|err| CacheDaemonError::Io {
                        operation: "join sealer connect task",
                        source: io::Error::other(err.to_string()),
                    })?;

            match attempt {
                Ok(stream) => {
                    return Ok(Self {
                        transport: SealerTransport::Pooled {
                            socket_path: socket_path.to_path_buf(),
                            expected_sealer_uid,
                            idle: Arc::new(Mutex::new(vec![stream])),
                        },
                    });
                }
                Err(err) if is_retryable_connect_err(&err) && boottime_now() < deadline => {
                    let remaining = deadline.saturating_sub(boottime_now());
                    tokio::time::sleep(backoff.min(remaining)).await;
                    backoff = (backoff * 2).min(max_backoff);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Wraps an already-connected `UnixStream` (for socketpair tests or
    /// systemd socket-activated setups).
    #[must_use]
    pub fn from_stream(stream: UnixStream) -> Self {
        let _ = stream.set_read_timeout(Some(DEFAULT_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(DEFAULT_WRITE_TIMEOUT));
        Self {
            transport: SealerTransport::FixedStream(Arc::new(Mutex::new(Some(stream)))),
        }
    }

    async fn round_trip(
        &self,
        req: SealerRequest,
        attached_fd: Option<OwnedFd>,
    ) -> Result<SealerResponse, CacheDaemonError> {
        let transport = self.transport.clone();
        tokio::task::spawn_blocking(move || match transport {
            SealerTransport::Pooled {
                socket_path,
                expected_sealer_uid,
                idle,
            } => {
                let mut last_err: Option<CacheDaemonError> = None;
                for attempt in 0..2 {
                    let stream = {
                        let mut pool = idle.lock().map_err(|_| CacheDaemonError::Io {
                            operation: "lock sealer client pool",
                            source: io::Error::other("sealer client pool mutex poisoned"),
                        })?;
                        pool.pop()
                    };
                    let stream = match stream {
                        Some(s) => s,
                        None => connect_once(&socket_path, expected_sealer_uid)?,
                    };
                    let fd_ref = attached_fd.as_ref().map(AsFd::as_fd);
                    match send_sealer_request(stream.as_fd(), &req, fd_ref)
                        .and_then(|()| recv_sealer_response(stream.as_fd()))
                    {
                        Ok(resp) => {
                            if let Ok(mut pool) = idle.lock()
                                && pool.len() < MAX_IDLE_SEALER_STREAMS
                            {
                                pool.push(stream);
                            }
                            return Ok(resp);
                        }
                        Err(err) if is_transport_error(&err) => {
                            last_err = Some(CacheDaemonError::Ipc(err));
                            if attempt == 0 {
                                tracing::warn!(
                                    "terrane-seal connection broken; reconnecting and retrying RPC"
                                );
                                continue;
                            }
                        }
                        Err(err) => return Err(CacheDaemonError::Ipc(err)),
                    }
                }
                Err(last_err.unwrap_or_else(|| CacheDaemonError::Io {
                    operation: "terrane-seal RPC",
                    source: io::Error::other("terrane-seal RPC failed"),
                }))
            }
            SealerTransport::FixedStream(stream_lock) => {
                let mut guard = stream_lock.lock().map_err(|_| CacheDaemonError::Io {
                    operation: "lock sealer client stream",
                    source: io::Error::other("sealer client mutex poisoned"),
                })?;
                let Some(stream) = guard.as_ref() else {
                    return Err(CacheDaemonError::Io {
                        operation: "sealer fixed stream disconnected",
                        source: io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "fixed sealer stream closed",
                        ),
                    });
                };
                let fd_ref = attached_fd.as_ref().map(AsFd::as_fd);
                match send_sealer_request(stream.as_fd(), &req, fd_ref)
                    .and_then(|()| recv_sealer_response(stream.as_fd()))
                {
                    Ok(resp) => Ok(resp),
                    Err(err) => {
                        *guard = None;
                        Err(CacheDaemonError::Ipc(err))
                    }
                }
            }
        })
        .await
        .map_err(|err| CacheDaemonError::Io {
            operation: "join sealer client task",
            source: io::Error::other(err.to_string()),
        })?
    }

    /// Sends a `Seal` request with `source_fd` passed via `SCM_RIGHTS`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if transport fails or `terrane-seal`
    /// rejects the seal request.
    pub async fn seal(
        &self,
        source_fd: OwnedFd,
        claim_id: Digest,
        claim_len: u64,
    ) -> Result<SealedResult, CacheDaemonError> {
        let resp = self
            .round_trip(
                SealerRequest::Seal {
                    claim_id,
                    claim_len,
                },
                Some(source_fd),
            )
            .await?;
        match resp {
            SealerResponse::Sealed {
                verity_sha256,
                allocated_bytes,
            } => Ok(SealedResult {
                verity_sha256,
                allocated_bytes,
            }),
            SealerResponse::Error { code, message } => {
                Err(CacheDaemonError::SealerRejected { code, message })
            }
            other => Err(CacheDaemonError::InvalidArgument {
                detail: format!("unexpected response to Seal: {other:?}"),
            }),
        }
    }

    /// Atomically renames `sealed/<aa>/<hex>` to `pending/<hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if transport fails or `terrane-seal`
    /// rejects the rename.
    pub async fn rename_to_pending(&self, id: Digest) -> Result<(), CacheDaemonError> {
        let resp = self
            .round_trip(SealerRequest::RenameToPending { id }, None)
            .await?;
        match resp {
            SealerResponse::Ok => Ok(()),
            SealerResponse::Error { code, message } => {
                Err(CacheDaemonError::SealerRejected { code, message })
            }
            other => Err(CacheDaemonError::InvalidArgument {
                detail: format!("unexpected response to RenameToPending: {other:?}"),
            }),
        }
    }

    /// Unlinks `pending/<hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if transport fails or `terrane-seal`
    /// rejects the unlink.
    pub async fn unlink_pending(&self, id: Digest) -> Result<(), CacheDaemonError> {
        let resp = self
            .round_trip(SealerRequest::UnlinkPending { id }, None)
            .await?;
        match resp {
            SealerResponse::Ok => Ok(()),
            SealerResponse::Error { code, message } => {
                Err(CacheDaemonError::SealerRejected { code, message })
            }
            other => Err(CacheDaemonError::InvalidArgument {
                detail: format!("unexpected response to UnlinkPending: {other:?}"),
            }),
        }
    }

    /// Requests paginated startup recovery from `terrane-seal` via
    /// `SyncRecoverPage`, collecting all surviving sealed files across pages so
    /// arbitrarily large caches never exceed the 1 MiB IPC frame limit.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if transport fails or `terrane-seal`
    /// reports a recovery error.
    pub async fn sync_recover(
        &self,
        verify_full: bool,
    ) -> Result<Vec<RecoveredEntry>, CacheDaemonError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
            let resp = self
                .round_trip(
                    SealerRequest::SyncRecoverPage {
                        verify_full,
                        cursor: cursor.clone(),
                        limit: RECOVER_PAGE_LIMIT,
                    },
                    None,
                )
                .await?;
            match resp {
                SealerResponse::RecoveredPage {
                    entries,
                    next_cursor,
                } => {
                    all.extend(entries);
                    match next_cursor {
                        Some(next) => cursor = Some(next),
                        None => return Ok(all),
                    }
                }
                SealerResponse::Recovered { entries } => {
                    all.extend(entries);
                    return Ok(all);
                }
                SealerResponse::Error { code, message } => {
                    return Err(CacheDaemonError::SealerRejected { code, message });
                }
                other => {
                    return Err(CacheDaemonError::InvalidArgument {
                        detail: format!("unexpected response to SyncRecoverPage: {other:?}"),
                    });
                }
            }
        }
    }
}
