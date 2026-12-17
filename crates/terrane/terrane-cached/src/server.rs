//! Asynchronous `tokio::net::UnixStream` IPC server for `terrane-cached`.
//!
//! Uses non-blocking `try_send_with_fd` / `try_recv_with_fds` driven by
//! Tokio's reactor so worker threads never block while still passing
//! `SCM_RIGHTS` descriptors for `OpenSealed`, and unconditionally cleans up
//! all handles owned by a connection when it disconnects or hits EOF.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use terrane_host_ipc::{
    CacheRequest, CacheResponse, IpcError, MAX_IPC_FRAME, decode_cache_request,
    encode_cache_response, peer_credentials, try_recv_with_fds, try_send_with_fd,
};
use tokio::io::Interest;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};

use crate::daemon::HostCacheDaemon;
use crate::error::CacheDaemonError;

/// Maximum number of simultaneous reader IPC connections accepted by
/// [`serve_listener`].
pub const MAX_CONCURRENT_CONNECTIONS: usize = 1024;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

struct ConnectionHandleGuard {
    daemon: Arc<HostCacheDaemon>,
    conn_id: u64,
}

impl Drop for ConnectionHandleGuard {
    fn drop(&mut self) {
        self.daemon.close_connection(self.conn_id);
    }
}

async fn async_send_all(
    stream: &UnixStream,
    mut data: &[u8],
    mut attached_fd: Option<BorrowedFd<'_>>,
) -> Result<(), IpcError> {
    while !data.is_empty() {
        let written = match stream
            .async_io(Interest::WRITABLE, || {
                try_send_with_fd(stream.as_fd(), data, attached_fd)
            })
            .await
        {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(IpcError::Io(err)),
        };
        if written == 0 {
            return Err(IpcError::UnexpectedEof);
        }
        data = &data[written..];
        attached_fd = None;
    }
    Ok(())
}

async fn async_recv_exact(
    stream: &UnixStream,
    buf: &mut [u8],
    eof_clean_at_start: bool,
    max_fds: usize,
    existing_fds: usize,
) -> Result<Vec<OwnedFd>, IpcError> {
    let mut offset = 0usize;
    let mut collected_fds = Vec::new();
    while offset < buf.len() {
        let (read, fds, truncated) = match stream
            .async_io(Interest::READABLE, || {
                try_recv_with_fds(stream.as_fd(), &mut buf[offset..])
            })
            .await
        {
            Ok(tuple) => tuple,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(IpcError::Io(err)),
        };
        if read == 0 {
            drop(fds);
            drop(collected_fds);
            if offset == 0 && eof_clean_at_start {
                return Err(IpcError::Eof);
            }
            return Err(IpcError::UnexpectedEof);
        }
        if truncated {
            drop(fds);
            drop(collected_fds);
            return Err(IpcError::AncillaryTruncated);
        }
        let total_fds = existing_fds
            .saturating_add(collected_fds.len())
            .saturating_add(fds.len());
        if total_fds > max_fds {
            // Immediately close excess fds to prevent EMFILE FD-exhaustion DoS.
            drop(fds);
            drop(collected_fds);
            return Err(IpcError::UnexpectedDescriptorCount {
                expected: max_fds,
                actual: total_fds,
            });
        }
        collected_fds.extend(fds);
        offset += read;
    }
    Ok(collected_fds)
}

async fn async_recv_cache_request(stream: &UnixStream) -> Result<CacheRequest, IpcError> {
    let mut header = [0u8; 4];
    let fds = async_recv_exact(stream, &mut header, true, 0, 0).await?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_IPC_FRAME {
        return Err(IpcError::InvalidFrameLength {
            len,
            limit: MAX_IPC_FRAME,
        });
    }
    let mut payload = vec![0u8; len];
    let _body_fds = async_recv_exact(stream, &mut payload, false, 0, fds.len()).await?;
    decode_cache_request(&payload)
}

async fn async_send_cache_response(
    stream: &UnixStream,
    resp: &CacheResponse,
    attached_fd: Option<BorrowedFd<'_>>,
) -> Result<(), IpcError> {
    let payload = encode_cache_response(resp)?;
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME {
        return Err(IpcError::InvalidFrameLength {
            len: payload.len(),
            limit: MAX_IPC_FRAME,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::InvalidFrameLength {
        len: payload.len(),
        limit: MAX_IPC_FRAME,
    })?;
    let header = len_u32.to_be_bytes();
    async_send_all(stream, &header, attached_fd).await?;
    async_send_all(stream, &payload, None).await?;
    Ok(())
}

/// Serves one connected reader on `stream` until EOF or transport error.
///
/// Automatically releases every open handle owned by this connection when the
/// stream closes, ensuring `draining` quota charges are reclaimed even if a
/// reader crashes without sending `CloseHandle`.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Ipc`] if `SO_PEERCRED` verification fails or
/// framing fails. Clean EOF returns `Ok(())`.
pub async fn serve_connection(
    stream: UnixStream,
    expected_peer_uid: Option<u32>,
    daemon: Arc<HostCacheDaemon>,
) -> Result<(), CacheDaemonError> {
    let allowed: Vec<u32> = expected_peer_uid.into_iter().collect();
    serve_connection_for_uids(stream, &allowed, daemon).await
}

/// Serves one connected reader on `stream` until EOF or transport error,
/// verifying via `SO_PEERCRED` that the peer UID belongs to `allowed_uids`
/// whenever `allowed_uids` is non-empty.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Ipc`] if `SO_PEERCRED` verification fails or
/// framing fails. Clean EOF returns `Ok(())`.
pub async fn serve_connection_for_uids(
    stream: UnixStream,
    allowed_uids: &[u32],
    daemon: Arc<HostCacheDaemon>,
) -> Result<(), CacheDaemonError> {
    if !allowed_uids.is_empty() {
        let creds = peer_credentials(stream.as_fd())?;
        if !allowed_uids.contains(&creds.uid) {
            return Err(CacheDaemonError::Ipc(IpcError::UnauthorizedPeerUid {
                expected: allowed_uids[0],
                actual: creds.uid,
            }));
        }
    }
    let peer_uid = Some(peer_credentials(stream.as_fd())?.uid);

    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let _guard = ConnectionHandleGuard {
        daemon: Arc::clone(&daemon),
        conn_id,
    };

    loop {
        let req = match async_recv_cache_request(&stream).await {
            Ok(req) => req,
            Err(IpcError::Eof) => return Ok(()),
            Err(err) => return Err(CacheDaemonError::Ipc(err)),
        };

        let (resp, fd_to_send): (CacheResponse, Option<OwnedFd>) = match req {
            CacheRequest::AcquireLease {
                keys,
                ttl_secs,
                delegate_uid,
            } => {
                match daemon
                    .acquire_lease_for_uid_delegated(keys, ttl_secs, peer_uid, delegate_uid)
                    .await
                {
                    Ok((lease_id, expiry)) => {
                        (CacheResponse::LeaseAcquired { lease_id, expiry }, None)
                    }
                    Err(err) => (
                        CacheResponse::Error {
                            code: err.wire_code(),
                            message: err.to_string(),
                        },
                        None,
                    ),
                }
            }
            CacheRequest::ExtendLease { lease_id, keys } => {
                match daemon.extend_lease_for_uid(lease_id, keys, peer_uid).await {
                    Ok(key_count) => (
                        CacheResponse::LeaseExtended {
                            lease_id,
                            key_count,
                        },
                        None,
                    ),
                    Err(err) => (
                        CacheResponse::Error {
                            code: err.wire_code(),
                            message: err.to_string(),
                        },
                        None,
                    ),
                }
            }
            CacheRequest::RenewLease {
                lease_id,
                keys,
                ttl_secs,
                replace_keys,
            } => {
                match daemon
                    .renew_lease_for_uid(lease_id, keys, ttl_secs, replace_keys, peer_uid)
                    .await
                {
                    Ok((key_count, expiry)) => (
                        CacheResponse::LeaseRenewed {
                            lease_id,
                            key_count,
                            expiry,
                        },
                        None,
                    ),
                    Err(err) => (
                        CacheResponse::Error {
                            code: err.wire_code(),
                            message: err.to_string(),
                        },
                        None,
                    ),
                }
            }
            CacheRequest::ReleaseLease { lease_id } => {
                match daemon.release_lease_for_uid(lease_id, peer_uid).await {
                    Ok(()) => (CacheResponse::LeaseReleased, None),
                    Err(err) => (
                        CacheResponse::Error {
                            code: err.wire_code(),
                            message: err.to_string(),
                        },
                        None,
                    ),
                }
            }
            CacheRequest::OpenSealed {
                lease_id,
                file_id,
                content_ref,
            } => {
                match daemon
                    .open_sealed_or_assemble_for_uid(
                        conn_id,
                        lease_id,
                        file_id,
                        content_ref,
                        peer_uid,
                    )
                    .await
                {
                    Ok((handle_id, fd)) => (CacheResponse::SealedOpened { handle_id }, Some(fd)),
                    Err(err) => {
                        tracing::warn!(%file_id, lease_id, error = %err, "OpenSealed failed");
                        (
                            CacheResponse::Error {
                                code: err.wire_code(),
                                message: err.to_string(),
                            },
                            None,
                        )
                    }
                }
            }
            CacheRequest::CloseHandle { handle_id } => {
                match daemon.close_handle(conn_id, handle_id) {
                    Ok(()) => (CacheResponse::HandleClosed, None),
                    Err(err) => (
                        CacheResponse::Error {
                            code: err.wire_code(),
                            message: err.to_string(),
                        },
                        None,
                    ),
                }
            }
            CacheRequest::ReadRange {
                lease_id,
                content_ref,
                offset,
                len,
            } => match daemon
                .read_range_for_uid(lease_id, content_ref, offset, len, peer_uid)
                .await
            {
                Ok(bytes) => (CacheResponse::RangeData { bytes }, None),
                Err(err) => (
                    CacheResponse::Error {
                        code: err.wire_code(),
                        message: err.to_string(),
                    },
                    None,
                ),
            },
            CacheRequest::MeasureVerity { lease_id, file_id } => {
                match daemon
                    .measure_verity_for_uid_async(lease_id, file_id, peer_uid)
                    .await
                {
                    Ok(verity_sha256) => (CacheResponse::VerityMeasured { verity_sha256 }, None),
                    Err(err) => (
                        CacheResponse::Error {
                            code: err.wire_code(),
                            message: err.to_string(),
                        },
                        None,
                    ),
                }
            }
        };

        let fd_ref = fd_to_send.as_ref().map(AsFd::as_fd);
        async_send_cache_response(&stream, &resp, fd_ref).await?;
    }
}

/// Accepts reader connections on `listener` and spawns one bounded task per
/// connection (capped at [`MAX_CONCURRENT_CONNECTIONS`]), retrying `EINTR`.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] only if `listener.accept()` fails
/// irrecoverably.
pub async fn serve_listener(
    listener: UnixListener,
    expected_peer_uid: Option<u32>,
    daemon: Arc<HostCacheDaemon>,
) -> Result<(), CacheDaemonError> {
    let allowed: Vec<u32> = expected_peer_uid.into_iter().collect();
    serve_listener_for_uids(listener, allowed, daemon).await
}

/// Maximum time spent draining active reader IPC connections on shutdown.
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Accepts reader connections on `listener` and spawns one bounded task per
/// connection, enforcing `allowed_uids` via `SO_PEERCRED` when non-empty.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] only if `listener.accept()` fails
/// irrecoverably.
pub async fn serve_listener_for_uids(
    listener: UnixListener,
    allowed_uids: Vec<u32>,
    daemon: Arc<HostCacheDaemon>,
) -> Result<(), CacheDaemonError> {
    let (_tx, rx) = watch::channel(false);
    serve_listener_for_uids_until(listener, allowed_uids, daemon, rx).await
}

/// Accepts reader connections on `listener` until `shutdown_rx` signals `true`
/// (or its sender drops), then stops accepting new connections and waits up to
/// [`SHUTDOWN_DRAIN_TIMEOUT`] for in-flight connection tasks to finish cleanly.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] only if `listener.accept()` fails
/// irrecoverably.
pub async fn serve_listener_for_uids_until(
    listener: UnixListener,
    allowed_uids: Vec<u32>,
    daemon: Arc<HostCacheDaemon>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), CacheDaemonError> {
    let allowed_uids = Arc::new(allowed_uids);
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut active_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

    loop {
        while active_tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            acquired = Arc::clone(&conn_limit).acquire_owned() => {
                acquired.map_err(|_| CacheDaemonError::Io {
                    operation: "acquire connection semaphore permit",
                    source: io::Error::other("connection semaphore closed"),
                })?
            }
        };

        let stream = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                drop(permit);
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    drop(permit);
                    continue;
                }
                Err(source) => {
                    drop(permit);
                    return Err(CacheDaemonError::Io {
                        operation: "accept reader Unix socket connection",
                        source,
                    });
                }
            },
        };

        let daemon = Arc::clone(&daemon);
        let allowed_uids = Arc::clone(&allowed_uids);
        let mut conn_shutdown = shutdown_rx.clone();
        active_tasks.spawn(async move {
            let _permit = permit;
            tokio::select! {
                res = serve_connection_for_uids(stream, &allowed_uids, daemon) => {
                    if let Err(err) = res {
                        tracing::warn!(error = %err, "reader connection terminated with error");
                    }
                }
                _ = async {
                    let _ = conn_shutdown.wait_for(|&stop| stop).await;
                } => {}
            }
        });
    }

    // Drain active connection tasks cleanly on shutdown with a bounded timeout.
    let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while active_tasks.join_next().await.is_some() {}
    })
    .await;
    active_tasks.abort_all();
    while active_tasks.join_next().await.is_some() {}

    Ok(())
}

#[allow(dead_code)]
fn _io_err_type(_: io::Error) {}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read as _;
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::thread;

    use async_trait::async_trait;
    use bytes::Bytes;
    use terrane_core::base::{ContentRef, Digest, Kind};
    use terrane_core::ident::{file_id, object_id};
    use terrane_host_ipc::{recv_cache_response, send_cache_request};
    use terrane_seal::{Sealer, serve_connection as serve_sealer_connection};

    use super::*;
    use crate::daemon::{HostCacheConfig, HostClock, ManualHostClock, UpstreamFetcher};
    use crate::sealer_client::SealerClient;
    use crate::setup::prepare_cache_directory_layout;

    struct SingleBlobUpstream {
        id: Digest,
        bytes: Bytes,
    }

    #[async_trait]
    impl UpstreamFetcher for SingleBlobUpstream {
        async fn fetch_blob(
            &self,
            _kind: Kind,
            id: &Digest,
        ) -> Result<Option<Bytes>, CacheDaemonError> {
            if *id == self.id {
                Ok(Some(self.bytes.clone()))
            } else {
                Ok(None)
            }
        }
    }

    #[tokio::test]
    async fn server_passes_sealed_fd_over_scm_rights_and_cleans_up_on_eof() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));

        let (sealer_cli, sealer_srv) =
            StdUnixStream::pair().unwrap_or_else(|e| panic!("sealer pair: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("sealer: {e}"));
        let _sealer_bg = thread::spawn(move || {
            let _ = serve_sealer_connection(&sealer_srv, None, &sealer);
        });

        let payload = b"end-to-end-ipc-sealed-file";
        let chunk_id = object_id(Kind::Chunk, payload);
        let fid = file_id(payload);
        let upstream = Arc::new(SingleBlobUpstream {
            id: chunk_id,
            bytes: Bytes::from_static(payload),
        });
        let clock = Arc::new(ManualHostClock::new(10));

        let daemon = Arc::new(
            HostCacheDaemon::open(
                HostCacheConfig::new(dir.path().to_path_buf(), 1024 * 1024, 15),
                SealerClient::from_stream(sealer_cli),
                upstream as Arc<dyn UpstreamFetcher>,
                clock as Arc<dyn HostClock>,
            )
            .unwrap_or_else(|e| panic!("open daemon: {e}")),
        );
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));
        daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_id), fid)
            .await
            .unwrap_or_else(|e| panic!("seal: {e}"));

        let (client_std, server_std) =
            StdUnixStream::pair().unwrap_or_else(|e| panic!("reader pair: {e}"));
        server_std
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("nonblocking: {e}"));
        let server_tokio =
            UnixStream::from_std(server_std).unwrap_or_else(|e| panic!("tokio stream: {e}"));

        let srv_daemon = Arc::clone(&daemon);
        let srv_task =
            tokio::spawn(async move { serve_connection(server_tokio, None, srv_daemon).await });

        let read_back = tokio::task::spawn_blocking(move || {
            send_cache_request(
                client_std.as_fd(),
                &CacheRequest::AcquireLease {
                    keys: vec![fid],
                    ttl_secs: 60,
                    delegate_uid: None,
                },
            )
            .unwrap_or_else(|e| panic!("send lease: {e}"));
            let (resp, _) = recv_cache_response(client_std.as_fd())
                .unwrap_or_else(|e| panic!("recv lease: {e}"));
            let CacheResponse::LeaseAcquired { lease_id, .. } = resp else {
                panic!("expected LeaseAcquired, got {resp:?}");
            };

            send_cache_request(
                client_std.as_fd(),
                &CacheRequest::OpenSealed {
                    lease_id,
                    file_id: fid,
                    content_ref: None,
                },
            )
            .unwrap_or_else(|e| panic!("send open: {e}"));
            let (resp2, fd) = recv_cache_response(client_std.as_fd())
                .unwrap_or_else(|e| panic!("recv open: {e}"));
            assert!(matches!(resp2, CacheResponse::SealedOpened { .. }));

            let mut file = File::from(fd.unwrap_or_else(|| panic!("expected SCM_RIGHTS fd")));
            let mut out = Vec::new();
            file.read_to_end(&mut out)
                .unwrap_or_else(|e| panic!("read sealed fd: {e}"));
            // Deliberately drop client_std WITHOUT sending CloseHandle to test EOF cleanup!
            drop(client_std);
            out
        })
        .await
        .unwrap_or_else(|e| panic!("join client: {e}"));

        assert_eq!(read_back, payload);
        let srv_res = srv_task
            .await
            .unwrap_or_else(|e| panic!("join server: {e}"));
        assert!(srv_res.is_ok());
        let stats = daemon
            .snapshot_stats()
            .unwrap_or_else(|e| panic!("stats: {e}"));
        assert_eq!(stats.open_handles, 0);
    }

    #[tokio::test]
    async fn server_handles_renew_lease_over_ipc() {
        use terrane_host_ipc::{LeaseRenewal, renew_cache_lease};

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("layout: {e}"));

        let (sealer_cli, sealer_srv) =
            StdUnixStream::pair().unwrap_or_else(|e| panic!("sealer pair: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("sealer: {e}"));
        let _sealer_bg = thread::spawn(move || {
            let _ = serve_sealer_connection(&sealer_srv, None, &sealer);
        });

        let payload_a = b"ipc-renew-file-a";
        let chunk_a = object_id(Kind::Chunk, payload_a);
        let fid_a = file_id(payload_a);
        let payload_b = b"ipc-renew-file-b";
        let chunk_b = object_id(Kind::Chunk, payload_b);
        let fid_b = file_id(payload_b);

        struct TwoBlobUpstream {
            a: (Digest, Bytes),
            b: (Digest, Bytes),
        }
        #[async_trait]
        impl UpstreamFetcher for TwoBlobUpstream {
            async fn fetch_blob(
                &self,
                _kind: Kind,
                id: &Digest,
            ) -> Result<Option<Bytes>, CacheDaemonError> {
                if *id == self.a.0 {
                    Ok(Some(self.a.1.clone()))
                } else if *id == self.b.0 {
                    Ok(Some(self.b.1.clone()))
                } else {
                    Ok(None)
                }
            }
        }

        let upstream = Arc::new(TwoBlobUpstream {
            a: (chunk_a, Bytes::from_static(payload_a)),
            b: (chunk_b, Bytes::from_static(payload_b)),
        });
        let clock = Arc::new(ManualHostClock::new(100));

        let daemon = Arc::new(
            HostCacheDaemon::open(
                HostCacheConfig::new(dir.path().to_path_buf(), 1024 * 1024, 15),
                SealerClient::from_stream(sealer_cli),
                upstream as Arc<dyn UpstreamFetcher>,
                Arc::clone(&clock) as Arc<dyn HostClock>,
            )
            .unwrap_or_else(|e| panic!("open daemon: {e}")),
        );
        daemon
            .startup_recover(false)
            .await
            .unwrap_or_else(|e| panic!("recover: {e}"));
        daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_a), fid_a)
            .await
            .unwrap_or_else(|e| panic!("seal a: {e}"));
        daemon
            .seal_from_content_ref(ContentRef::Inline(chunk_b), fid_b)
            .await
            .unwrap_or_else(|e| panic!("seal b: {e}"));

        let (client_std, server_std) =
            StdUnixStream::pair().unwrap_or_else(|e| panic!("reader pair: {e}"));
        server_std
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("nonblocking: {e}"));
        let server_tokio =
            UnixStream::from_std(server_std).unwrap_or_else(|e| panic!("tokio stream: {e}"));

        let srv_daemon = Arc::clone(&daemon);
        let srv_task =
            tokio::spawn(async move { serve_connection(server_tokio, None, srv_daemon).await });

        let clock_for_client = Arc::clone(&clock);
        tokio::task::spawn_blocking(move || {
            send_cache_request(
                client_std.as_fd(),
                &CacheRequest::AcquireLease {
                    keys: vec![fid_a],
                    ttl_secs: 30,
                    delegate_uid: None,
                },
            )
            .unwrap_or_else(|e| panic!("send acquire: {e}"));
            let (resp, _) = recv_cache_response(client_std.as_fd())
                .unwrap_or_else(|e| panic!("recv acquire: {e}"));
            let CacheResponse::LeaseAcquired { lease_id, expiry } = resp else {
                panic!("expected LeaseAcquired, got {resp:?}");
            };
            assert_eq!(expiry, 130);

            clock_for_client.advance(20);
            let renewed = renew_cache_lease(client_std.as_fd(), lease_id, &[fid_b], Some(90), true)
                .unwrap_or_else(|e| panic!("renew_cache_lease: {e}"));
            assert_eq!(
                renewed,
                LeaseRenewal {
                    key_count: 1,
                    expiry: 210,
                }
            );

            // fid_a was pruned and must be rejected; fid_b must open cleanly.
            send_cache_request(
                client_std.as_fd(),
                &CacheRequest::OpenSealed {
                    lease_id,
                    file_id: fid_a,
                    content_ref: None,
                },
            )
            .unwrap_or_else(|e| panic!("send open a: {e}"));
            let (resp_a, _) = recv_cache_response(client_std.as_fd())
                .unwrap_or_else(|e| panic!("recv open a: {e}"));
            assert!(matches!(resp_a, CacheResponse::Error { .. }));

            send_cache_request(
                client_std.as_fd(),
                &CacheRequest::OpenSealed {
                    lease_id,
                    file_id: fid_b,
                    content_ref: None,
                },
            )
            .unwrap_or_else(|e| panic!("send open b: {e}"));
            let (resp_b, fd_b) = recv_cache_response(client_std.as_fd())
                .unwrap_or_else(|e| panic!("recv open b: {e}"));
            assert!(matches!(resp_b, CacheResponse::SealedOpened { .. }));
            assert!(fd_b.is_some());
            drop(client_std);
        })
        .await
        .unwrap_or_else(|e| panic!("join client: {e}"));

        let srv_res = srv_task
            .await
            .unwrap_or_else(|e| panic!("join server: {e}"));
        assert!(srv_res.is_ok());
    }
}
