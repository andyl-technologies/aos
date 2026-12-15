//! Synchronous `AF_UNIX` IPC server for `terrane-seal`.

use std::collections::VecDeque;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{SocketFlags, accept_with};
use terrane_host_ipc::{
    IpcError, IpcErrorCode, SealerRequest, SealerResponse, recv_sealer_request_until,
    send_sealer_response, verify_peer_uid,
};

use crate::error::SealError;
use crate::sealer::Sealer;

/// Poll interval (100 ms) used when waiting for incoming connections so
/// [`serve_listener_until`] wakes promptly on `shutdown` even without `EINTR`.
const ACCEPT_POLL_TIMEOUT_NS: i64 = 100_000_000;

/// Maximum number of concurrent IPC worker threads serving accepted client
/// connections in [`serve_listener_until`].
const MAX_CONCURRENT_WORKERS: usize = 8;

struct ConnectionQueue {
    state: Mutex<QueueState>,
    available: Condvar,
}

struct QueueState {
    streams: VecDeque<UnixStream>,
    closed: bool,
}

impl ConnectionQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                streams: VecDeque::new(),
                closed: false,
            }),
            available: Condvar::new(),
        }
    }

    fn push(&self, stream: UnixStream) {
        if let Ok(mut guard) = self.state.lock() {
            guard.streams.push_back(stream);
            self.available.notify_one();
        }
    }

    fn pop(&self) -> Option<UnixStream> {
        let mut guard = self.state.lock().ok()?;
        loop {
            if let Some(stream) = guard.streams.pop_front() {
                return Some(stream);
            }
            if guard.closed {
                return None;
            }
            guard = self.available.wait(guard).ok()?;
        }
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.closed = true;
            self.available.notify_all();
        }
    }
}

struct QueueCloseGuard<'a>(&'a ConnectionQueue);

impl Drop for QueueCloseGuard<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Serves one connected `terrane-cached` Unix-socket client synchronously until
/// EOF, `shutdown` becoming `true` at a frame boundary, or a transport error.
///
/// When `expected_peer_uid` is `Some(uid)`, verifies `SO_PEERCRED` before
/// reading any frame and refuses unauthorized peers immediately. Polls `stream`
/// with a short timeout and wakes on `EINTR` so `SIGTERM`/`SIGINT` cleanly
/// terminates an open idle connection.
///
/// # Errors
///
/// Returns [`SealError::Ipc`] if peer authentication fails or a transport/framing
/// error occurs. Clean peer EOF or clean shutdown at a frame boundary returns
/// `Ok(())`.
pub fn serve_connection_until(
    stream: &UnixStream,
    expected_peer_uid: Option<u32>,
    sealer: &Sealer,
    shutdown: &AtomicBool,
) -> Result<(), SealError> {
    if shutdown.load(Ordering::Acquire) {
        return Ok(());
    }
    if let Some(uid) = expected_peer_uid {
        verify_peer_uid(stream, uid)?;
    }

    loop {
        let (req, attached_fd) = match recv_sealer_request_until(stream.as_fd(), shutdown) {
            Ok(Some(pair)) => pair,
            Ok(None) | Err(IpcError::Eof) => return Ok(()),
            Err(err) => return Err(SealError::Ipc(err)),
        };

        let response = match req {
            SealerRequest::Seal {
                claim_id,
                claim_len,
            } => match attached_fd {
                Some(fd) => match sealer.seal(fd.as_fd(), claim_id, claim_len) {
                    Ok(outcome) => SealerResponse::Sealed {
                        verity_sha256: outcome.verity_sha256,
                        allocated_bytes: outcome.allocated_bytes,
                    },
                    Err(err) => SealerResponse::Error {
                        code: err.wire_code(),
                        message: err.to_string(),
                    },
                },
                None => SealerResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: "Seal request missing SCM_RIGHTS descriptor".to_owned(),
                },
            },
            SealerRequest::RenameToPending { id } => match sealer.rename_to_pending(id) {
                Ok(()) => SealerResponse::Ok,
                Err(err) => SealerResponse::Error {
                    code: err.wire_code(),
                    message: err.to_string(),
                },
            },
            SealerRequest::UnlinkPending { id } => match sealer.unlink_pending(id) {
                Ok(()) => SealerResponse::Ok,
                Err(err) => SealerResponse::Error {
                    code: err.wire_code(),
                    message: err.to_string(),
                },
            },
            SealerRequest::SyncRecover { verify_full } => {
                match sealer.recover_on_startup(verify_full) {
                    Ok(report) => SealerResponse::Recovered {
                        entries: report.entries,
                    },
                    Err(err) => SealerResponse::Error {
                        code: err.wire_code(),
                        message: err.to_string(),
                    },
                }
            }
            SealerRequest::SyncRecoverPage {
                verify_full,
                cursor,
                limit,
            } => match sealer.recover_page(verify_full, cursor.as_deref(), limit) {
                Ok((entries, next_cursor)) => SealerResponse::RecoveredPage {
                    entries,
                    next_cursor,
                },
                Err(err) => SealerResponse::Error {
                    code: err.wire_code(),
                    message: err.to_string(),
                },
            },
        };

        send_sealer_response(stream.as_fd(), &response)?;
    }
}

/// Serves one connected `terrane-cached` Unix-socket client synchronously until
/// EOF or transport error.
///
/// When `expected_peer_uid` is `Some(uid)`, verifies `SO_PEERCRED` before
/// reading any frame and refuses unauthorized peers immediately.
///
/// # Errors
///
/// Returns [`SealError::Ipc`] if peer authentication fails or a transport/framing
/// error occurs. Clean peer EOF returns `Ok(())`.
pub fn serve_connection(
    stream: &UnixStream,
    expected_peer_uid: Option<u32>,
    sealer: &Sealer,
) -> Result<(), SealError> {
    let never_shutdown = AtomicBool::new(false);
    serve_connection_until(stream, expected_peer_uid, sealer, &never_shutdown)
}

/// Accepts and serves connections on `listener` concurrently across a bounded
/// worker pool until `shutdown` becomes `true`.
///
/// Connection-level errors (such as unauthorized `SO_PEERCRED` UID or peer
/// disconnect) are logged and never terminate the daemon loop. Distinct
/// `file_id` seals execute in parallel while duplicate seals of the same
/// `file_id` serialize cleanly inside [`Sealer`]. Both the accept loop and
/// active idle connections poll with a short timeout and re-check `shutdown`
/// on `EINTR` so signal handlers (`SIGTERM`/`SIGINT`) terminate the daemon
/// cleanly and join all workers before returning.
///
/// # Errors
///
/// Returns [`SealError::Io`] only if `poll()` or `listener.accept()` fails
/// irrecoverably.
pub fn serve_listener_until(
    listener: &UnixListener,
    expected_peer_uid: Option<u32>,
    sealer: &Sealer,
    shutdown: &AtomicBool,
) -> Result<(), SealError> {
    let queue = ConnectionQueue::new();
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: ACCEPT_POLL_TIMEOUT_NS,
    };

    std::thread::scope(|scope| {
        for _ in 0..MAX_CONCURRENT_WORKERS {
            let queue_ref = &queue;
            scope.spawn(move || {
                while let Some(stream) = queue_ref.pop() {
                    if let Err(err) =
                        serve_connection_until(&stream, expected_peer_uid, sealer, shutdown)
                    {
                        tracing::warn!(error = %err, "sealer client connection closed with error");
                    }
                }
            });
        }

        let _close_guard = QueueCloseGuard(&queue);
        while !shutdown.load(Ordering::Acquire) {
            let listener_fd = listener.as_fd();
            let mut fds = [PollFd::new(&listener_fd, PollFlags::IN)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(errno) => {
                    return Err(SealError::Io {
                        operation: "poll Unix socket listener",
                        source: io::Error::from(errno),
                    });
                }
            }

            // Call `accept4(SOCK_CLOEXEC)` directly via rustix rather than
            // `UnixListener::accept()`: Rust's stdlib wraps `accept4` in an
            // internal `EINTR` retry loop (`cvt_r`), which would swallow `SIGTERM`
            // and block forever instead of returning to re-check `shutdown`.
            let stream = match accept_with(listener.as_fd(), SocketFlags::CLOEXEC) {
                Ok(fd) => UnixStream::from(fd),
                Err(Errno::INTR) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                Err(errno) => {
                    return Err(SealError::Io {
                        operation: "accept Unix socket connection",
                        source: io::Error::from(errno),
                    });
                }
            };
            queue.push(stream);
        }
        Ok(())
    })
}

/// Accepts and serves connections on `listener` concurrently across a bounded
/// worker pool.
///
/// Connection-level errors (such as unauthorized `SO_PEERCRED` UID or peer
/// disconnect) are logged and never terminate the daemon loop.
///
/// # Errors
///
/// Returns [`SealError::Io`] only if `listener.accept()` fails irrecoverably.
pub fn serve_listener(
    listener: &UnixListener,
    expected_peer_uid: Option<u32>,
    sealer: &Sealer,
) -> Result<(), SealError> {
    let never_shutdown = AtomicBool::new(false);
    serve_listener_until(listener, expected_peer_uid, sealer, &never_shutdown)
}

#[cfg(test)]
mod tests {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::thread;

    use terrane_core::ident::file_id;
    use terrane_host_ipc::{peer_credentials, recv_sealer_response, send_sealer_request};

    use super::*;

    #[test]
    fn serve_connection_handles_full_seal_recover_delete_lifecycle() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));

        let (client, server) = UnixStream::pair().unwrap_or_else(|e| panic!("socketpair: {e}"));
        let my_uid = peer_credentials(server.as_fd())
            .unwrap_or_else(|e| panic!("peercred: {e}"))
            .uid;

        let handle = thread::spawn(move || serve_connection(&server, Some(my_uid), &sealer));

        let payload = b"socket-sealed-content";
        let id = file_id(payload);
        let mut src = tempfile::tempfile().unwrap_or_else(|e| panic!("tempfile: {e}"));
        src.write_all(payload)
            .unwrap_or_else(|e| panic!("write: {e}"));
        src.seek(SeekFrom::Start(0))
            .unwrap_or_else(|e| panic!("seek: {e}"));

        send_sealer_request(
            client.as_fd(),
            &SealerRequest::Seal {
                claim_id: id,
                claim_len: payload.len() as u64,
            },
            Some(src.as_fd()),
        )
        .unwrap_or_else(|e| panic!("send seal: {e}"));
        let resp =
            recv_sealer_response(client.as_fd()).unwrap_or_else(|e| panic!("recv seal: {e}"));
        assert!(matches!(resp, SealerResponse::Sealed { .. }));

        send_sealer_request(
            client.as_fd(),
            &SealerRequest::SyncRecover { verify_full: true },
            None,
        )
        .unwrap_or_else(|e| panic!("send recover: {e}"));
        let rec =
            recv_sealer_response(client.as_fd()).unwrap_or_else(|e| panic!("recv recover: {e}"));
        assert!(matches!(
            rec,
            SealerResponse::Recovered { ref entries } if entries.len() == 1 && entries[0].id == id
        ));

        send_sealer_request(client.as_fd(), &SealerRequest::RenameToPending { id }, None)
            .unwrap_or_else(|e| panic!("send rename: {e}"));
        assert_eq!(
            recv_sealer_response(client.as_fd()).unwrap_or_else(|e| panic!("recv rename: {e}")),
            SealerResponse::Ok
        );

        send_sealer_request(client.as_fd(), &SealerRequest::UnlinkPending { id }, None)
            .unwrap_or_else(|e| panic!("send unlink: {e}"));
        assert_eq!(
            recv_sealer_response(client.as_fd()).unwrap_or_else(|e| panic!("recv unlink: {e}")),
            SealerResponse::Ok
        );

        drop(client);
        let server_res = handle
            .join()
            .unwrap_or_else(|_| panic!("server thread panicked"));
        assert!(server_res.is_ok());
    }

    #[test]
    fn serve_connection_until_exits_promptly_on_shutdown_while_idle() {
        use std::sync::Arc;
        use std::time::Duration;

        use rustix::time::{ClockId, clock_gettime};

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sealer = Sealer::open_for_tests_without_kernel_verity(dir.path())
            .unwrap_or_else(|e| panic!("open sealer: {e}"));

        let (client, server) = UnixStream::pair().unwrap_or_else(|e| panic!("socketpair: {e}"));
        let my_uid = peer_credentials(server.as_fd())
            .unwrap_or_else(|e| panic!("peercred: {e}"))
            .uid;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_thread = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            serve_connection_until(&server, Some(my_uid), &sealer, &shutdown_thread)
        });

        // Give the server thread time to park inside poll() on the idle open socket.
        thread::sleep(Duration::from_millis(30));

        let started_ns = {
            let ts = clock_gettime(ClockId::Monotonic);
            (ts.tv_sec as i128) * 1_000_000_000 + (ts.tv_nsec as i128)
        };
        shutdown.store(true, Ordering::Release);

        // Keep `client` alive across `handle.join()` so clean exit MUST come
        // from `shutdown`, not peer EOF.
        let server_res = handle
            .join()
            .unwrap_or_else(|_| panic!("server thread panicked"));
        let finished_ns = {
            let ts = clock_gettime(ClockId::Monotonic);
            (ts.tv_sec as i128) * 1_000_000_000 + (ts.tv_nsec as i128)
        };
        drop(client);

        assert!(
            server_res.is_ok(),
            "expected clean Ok(()) on idle shutdown, got {server_res:?}"
        );
        let elapsed_ms = (finished_ns - started_ns) / 1_000_000;
        assert!(
            elapsed_ms < 2_000,
            "serve_connection_until took too long to exit on shutdown: {elapsed_ms} ms"
        );
    }

    #[test]
    fn serve_listener_until_seals_distinct_and_duplicate_files_concurrently() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock_path = dir.path().join("seal.sock");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
        let sealer = Arc::new(
            Sealer::open_for_tests_without_kernel_verity(dir.path())
                .unwrap_or_else(|e| panic!("open sealer: {e}")),
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let sealer_srv = Arc::clone(&sealer);

        let srv_handle = thread::spawn(move || {
            serve_listener_until(&listener, None, &sealer_srv, &shutdown_srv)
        });

        let dup_payload = vec![0xABu8; 64 * 1024];
        let dup_id = file_id(&dup_payload);

        let mut clients = Vec::new();
        for idx in 0..8usize {
            let path = sock_path.clone();
            let dup = dup_payload.clone();
            clients.push(thread::spawn(move || {
                let client = UnixStream::connect(&path).unwrap_or_else(|e| panic!("connect: {e}"));

                // Seal a distinct file per worker.
                let payload = vec![idx as u8; 64 * 1024];
                let id = file_id(&payload);
                let mut src = tempfile::tempfile().unwrap_or_else(|e| panic!("tempfile: {e}"));
                src.write_all(&payload)
                    .unwrap_or_else(|e| panic!("write: {e}"));
                src.seek(SeekFrom::Start(0))
                    .unwrap_or_else(|e| panic!("seek: {e}"));
                send_sealer_request(
                    client.as_fd(),
                    &SealerRequest::Seal {
                        claim_id: id,
                        claim_len: payload.len() as u64,
                    },
                    Some(src.as_fd()),
                )
                .unwrap_or_else(|e| panic!("send distinct seal: {e}"));
                let resp = recv_sealer_response(client.as_fd())
                    .unwrap_or_else(|e| panic!("recv distinct seal: {e}"));
                assert!(matches!(resp, SealerResponse::Sealed { .. }));

                // Also race duplicate seals of the same `file_id` across all 8 workers.
                let mut dup_src = tempfile::tempfile().unwrap_or_else(|e| panic!("tempfile: {e}"));
                dup_src
                    .write_all(&dup)
                    .unwrap_or_else(|e| panic!("write dup: {e}"));
                dup_src
                    .seek(SeekFrom::Start(0))
                    .unwrap_or_else(|e| panic!("seek dup: {e}"));
                send_sealer_request(
                    client.as_fd(),
                    &SealerRequest::Seal {
                        claim_id: dup_id,
                        claim_len: dup.len() as u64,
                    },
                    Some(dup_src.as_fd()),
                )
                .unwrap_or_else(|e| panic!("send dup seal: {e}"));
                let dup_resp = recv_sealer_response(client.as_fd())
                    .unwrap_or_else(|e| panic!("recv dup seal: {e}"));
                assert!(matches!(dup_resp, SealerResponse::Sealed { .. }));
            }));
        }

        for h in clients {
            h.join().unwrap_or_else(|_| panic!("client panicked"));
        }
        shutdown.store(true, Ordering::Release);
        let srv_res = srv_handle
            .join()
            .unwrap_or_else(|_| panic!("server panicked"));
        assert!(srv_res.is_ok(), "server exited with error: {srv_res:?}");

        let report = sealer
            .recover_on_startup(true)
            .unwrap_or_else(|e| panic!("recover: {e}"));
        assert_eq!(report.entries.len(), 9);
        assert!(report.removed.is_empty());
    }
}
