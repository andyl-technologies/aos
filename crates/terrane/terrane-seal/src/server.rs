//! Synchronous `AF_UNIX` IPC server for `terrane-seal`.
//!
//! Uses a `poll(2)` reactor loop to multiplex idle authenticated connections
//! separately from the bounded sealing worker pool (`MAX_CONCURRENT_WORKERS = 8`):
//!
//! - `SO_PEERCRED` is verified immediately upon `accept4(2)` before admitting a
//!   connection to the reactor or work queue, so unauthorized UIDs cannot
//!   consume slots or starve legitimate callers.
//! - Idle persistent connections remain in the reactor (`MAX_ACTIVE_CONNECTIONS`)
//!   without pinning any worker thread; when a connection becomes readable, it
//!   is dispatched to a bounded per-request `WorkQueue` (`MAX_QUEUED_REQUESTS`)
//!   for a single request/response cycle and then returned to the reactor via a
//!   non-blocking wakeup pipe.
//! - Per-request read/write socket timeouts (`REQUEST_IO_TIMEOUT`) prevent a
//!   stalled peer from holding a worker indefinitely.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, read as rustix_read, write as rustix_write};
use rustix::net::{SocketFlags, accept_with};
use rustix::pipe::{PipeFlags, pipe_with};
use terrane_host_ipc::{
    IpcError, IpcErrorCode, SealerRequest, SealerResponse, recv_sealer_request_until,
    send_sealer_response, verify_peer_uid,
};

use crate::error::SealError;
use crate::sealer::Sealer;

/// Poll interval (50 ms) used when waiting for incoming connections or idle
/// client frames so [`serve_listener_until`] wakes promptly on `shutdown`.
const REACTOR_POLL_TIMEOUT_NS: i64 = 50_000_000;

/// Maximum number of concurrent IPC worker threads serving individual requests
/// in [`serve_listener_until`].
const MAX_CONCURRENT_WORKERS: usize = 8;

/// Maximum number of simultaneous authenticated connections (idle + in-flight)
/// tracked by [`serve_listener_until`].
const MAX_ACTIVE_CONNECTIONS: usize = 128;

/// Maximum number of ready client connections queued for the worker pool.
const MAX_QUEUED_REQUESTS: usize = 64;

/// Per-request socket read/write timeout enforced on accepted connections.
const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(30);

struct WorkQueue {
    state: Mutex<WorkQueueState>,
    available: Condvar,
    capacity: usize,
}

struct WorkQueueState {
    streams: VecDeque<UnixStream>,
    closed: bool,
}

impl WorkQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(WorkQueueState {
                streams: VecDeque::with_capacity(capacity),
                closed: false,
            }),
            available: Condvar::new(),
            capacity,
        }
    }

    /// Attempts to enqueue `stream` without blocking if the queue is below
    /// `self.capacity`. Returns `Err(stream)` if the queue is full or closed.
    fn try_push(&self, stream: UnixStream) -> Result<(), UnixStream> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(stream);
        };
        if guard.closed || guard.streams.len() >= self.capacity {
            return Err(stream);
        }
        guard.streams.push_back(stream);
        self.available.notify_one();
        Ok(())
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

struct QueueCloseGuard<'a>(&'a WorkQueue);

impl Drop for QueueCloseGuard<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn dispatch_sealer_request(
    sealer: &Sealer,
    req: SealerRequest,
    attached_fd: Option<OwnedFd>,
) -> SealerResponse {
    match req {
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
    }
}

/// Reads and executes one request/response round-trip on an already-authenticated
/// `stream`. Returns `Ok(true)` if the connection stays open for further
/// requests, `Ok(false)` on clean peer EOF or shutdown, or `Err` on failure.
fn handle_one_request(
    stream: &UnixStream,
    sealer: &Sealer,
    shutdown: &AtomicBool,
) -> Result<bool, SealError> {
    if shutdown.load(Ordering::Acquire) {
        return Ok(false);
    }
    let (req, attached_fd) = match recv_sealer_request_until(stream.as_fd(), shutdown) {
        Ok(Some(pair)) => pair,
        Ok(None) | Err(IpcError::Eof) => return Ok(false),
        Err(err) => return Err(SealError::Ipc(err)),
    };
    let response = dispatch_sealer_request(sealer, req, attached_fd);
    send_sealer_response(stream.as_fd(), &response)?;
    Ok(!shutdown.load(Ordering::Acquire))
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
    while handle_one_request(stream, sealer, shutdown)? {}
    Ok(())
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

fn wake_reactor(wake_tx: &OwnedFd) {
    let _ = rustix_write(wake_tx, &[1u8]);
}

fn drain_wakeup(wake_rx: &OwnedFd) {
    let mut buf = [0u8; 64];
    loop {
        match rustix_read(wake_rx, &mut buf) {
            Ok(0) | Err(Errno::AGAIN | Errno::INTR) => break,
            Ok(_) => continue,
            Err(_) => break,
        }
    }
}

/// Accepts and serves connections on `listener` concurrently across a `poll(2)`
/// reactor and bounded worker pool until `shutdown` becomes `true`.
///
/// - Verifies `SO_PEERCRED` immediately on `accept4(2)` before admitting a
///   connection, rejecting unauthorized UIDs without consuming worker slots.
/// - Decouples persistent idle connections (`MAX_ACTIVE_CONNECTIONS`) from
///   the `MAX_CONCURRENT_WORKERS` sealing pool so more than 8 concurrent or
///   idle clients can never starve active sealers.
/// - Connection-level errors (such as unauthorized UID or peer disconnect) are
///   logged and never terminate the daemon loop.
///
/// # Errors
///
/// Returns [`SealError::Io`] only if creating the internal wakeup pipe,
/// `poll(2)`, or `accept4(2)` fails irrecoverably.
pub fn serve_listener_until(
    listener: &UnixListener,
    expected_peer_uid: Option<u32>,
    sealer: &Sealer,
    shutdown: &AtomicBool,
) -> Result<(), SealError> {
    let (wake_rx, wake_tx) =
        pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).map_err(|errno| SealError::Io {
            operation: "create sealer reactor wakeup pipe",
            source: io::Error::from(errno),
        })?;

    let queue = WorkQueue::new(MAX_QUEUED_REQUESTS);
    let returned: Mutex<Vec<UnixStream>> = Mutex::new(Vec::new());
    let in_flight = AtomicUsize::new(0);
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: REACTOR_POLL_TIMEOUT_NS,
    };

    std::thread::scope(|scope| {
        for _ in 0..MAX_CONCURRENT_WORKERS {
            let queue_ref = &queue;
            let returned_ref = &returned;
            let in_flight_ref = &in_flight;
            let wake_tx_ref = &wake_tx;
            scope.spawn(move || {
                while let Some(stream) = queue_ref.pop() {
                    let keep_open = match handle_one_request(&stream, sealer, shutdown) {
                        Ok(more) => more,
                        Err(err) => {
                            tracing::warn!(error = %err, "sealer client connection closed with error");
                            false
                        }
                    };
                    if keep_open {
                        if let Ok(mut guard) = returned_ref.lock() {
                            guard.push(stream);
                        }
                        in_flight_ref.fetch_sub(1, Ordering::AcqRel);
                        wake_reactor(wake_tx_ref);
                    } else {
                        drop(stream);
                        in_flight_ref.fetch_sub(1, Ordering::AcqRel);
                        wake_reactor(wake_tx_ref);
                    }
                }
            });
        }

        let _close_guard = QueueCloseGuard(&queue);
        let mut idle_streams: Vec<UnixStream> = Vec::new();

        while !shutdown.load(Ordering::Acquire) {
            // Re-admit streams that finished serving a request back into the idle poll set.
            if let Ok(mut guard) = returned.lock()
                && !guard.is_empty()
            {
                idle_streams.append(&mut *guard);
            }

            let mut ready_indices: Vec<usize> = Vec::new();
            let (listener_ready, wake_ready) = {
                let mut poll_fds = Vec::with_capacity(2 + idle_streams.len());
                poll_fds.push(PollFd::new(listener, PollFlags::IN));
                poll_fds.push(PollFd::new(&wake_rx, PollFlags::IN));
                for stream in &idle_streams {
                    poll_fds.push(PollFd::new(stream, PollFlags::IN));
                }

                match poll(&mut poll_fds, Some(&timeout)) {
                    Ok(0) | Err(Errno::INTR) => continue,
                    Ok(_) => {}
                    Err(errno) => {
                        return Err(SealError::Io {
                            operation: "poll Unix socket listener and idle connections",
                            source: io::Error::from(errno),
                        });
                    }
                }

                let lr = !poll_fds[0].revents().is_empty();
                let wr = !poll_fds[1].revents().is_empty();
                for (idx, pfd) in poll_fds[2..].iter().enumerate() {
                    if !pfd.revents().is_empty() {
                        ready_indices.push(idx);
                    }
                }
                (lr, wr)
            };

            if wake_ready {
                drain_wakeup(&wake_rx);
            }

            // Dispatch readable idle streams to the bounded worker queue (in
            // reverse index order so `swap_remove` does not invalidate earlier indices).
            for idx in ready_indices.into_iter().rev() {
                let stream = idle_streams.swap_remove(idx);
                in_flight.fetch_add(1, Ordering::AcqRel);
                if let Err(returned_stream) = queue.try_push(stream) {
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    idle_streams.push(returned_stream);
                }
            }

            if listener_ready {
                // Call `accept4(SOCK_CLOEXEC)` directly via rustix rather than
                // `UnixListener::accept()` so `SIGTERM` wakes promptly via `EINTR`.
                let stream = match accept_with(listener.as_fd(), SocketFlags::CLOEXEC) {
                    Ok(fd) => UnixStream::from(fd),
                    Err(Errno::INTR) => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                    Err(Errno::AGAIN) => continue,
                    Err(errno) => {
                        return Err(SealError::Io {
                            operation: "accept Unix socket connection",
                            source: io::Error::from(errno),
                        });
                    }
                };

                // Immediately authenticate `SO_PEERCRED` at accept time BEFORE
                // admitting the stream to the reactor or worker queue.
                if let Some(uid) = expected_peer_uid
                    && let Err(err) = verify_peer_uid(&stream, uid)
                {
                    tracing::warn!(error = %err, "rejected unauthorized sealer peer at accept");
                    drop(stream);
                    continue;
                }

                let active_total = idle_streams
                    .len()
                    .saturating_add(in_flight.load(Ordering::Acquire));
                if active_total >= MAX_ACTIVE_CONNECTIONS {
                    tracing::warn!(
                        active_total,
                        limit = MAX_ACTIVE_CONNECTIONS,
                        "sealer connection limit reached; rejecting new connection"
                    );
                    drop(stream);
                    continue;
                }

                let _ = stream.set_read_timeout(Some(REQUEST_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(REQUEST_IO_TIMEOUT));
                idle_streams.push(stream);
            }
        }

        drop(idle_streams);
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

    #[test]
    fn more_than_eight_idle_clients_do_not_starve_active_sealers_and_unauthorized_uid_rejected() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock_path = dir.path().join("seal-nostarve.sock");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
        let sealer = Arc::new(
            Sealer::open_for_tests_without_kernel_verity(dir.path())
                .unwrap_or_else(|e| panic!("open sealer: {e}")),
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let sealer_srv = Arc::clone(&sealer);

        let my_uid = rustix::process::getuid().as_raw();
        let srv_handle = thread::spawn(move || {
            serve_listener_until(&listener, Some(my_uid), &sealer_srv, &shutdown_srv)
        });

        // Open 16 persistent idle clients (2x MAX_CONCURRENT_WORKERS) and hold them open.
        let mut idle_clients = Vec::new();
        for _ in 0..16 {
            let c = UnixStream::connect(&sock_path).unwrap_or_else(|e| panic!("idle connect: {e}"));
            idle_clients.push(c);
        }
        thread::sleep(Duration::from_millis(50));

        // 17th client must seal immediately without being starved by the 16 idle clients.
        let active =
            UnixStream::connect(&sock_path).unwrap_or_else(|e| panic!("active connect: {e}"));
        let payload = b"non-starved-active-seal-payload";
        let id = file_id(payload);
        let mut src = tempfile::tempfile().unwrap_or_else(|e| panic!("tempfile: {e}"));
        src.write_all(payload)
            .unwrap_or_else(|e| panic!("write: {e}"));
        src.seek(SeekFrom::Start(0))
            .unwrap_or_else(|e| panic!("seek: {e}"));
        send_sealer_request(
            active.as_fd(),
            &SealerRequest::Seal {
                claim_id: id,
                claim_len: payload.len() as u64,
            },
            Some(src.as_fd()),
        )
        .unwrap_or_else(|e| panic!("send seal: {e}"));
        let resp =
            recv_sealer_response(active.as_fd()).unwrap_or_else(|e| panic!("recv seal: {e}"));
        assert!(matches!(resp, SealerResponse::Sealed { .. }));

        drop(active);
        drop(idle_clients);
        shutdown.store(true, Ordering::Release);
        let srv_res = srv_handle
            .join()
            .unwrap_or_else(|_| panic!("server panicked"));
        assert!(srv_res.is_ok());

        // Verify unauthorized UID is rejected immediately at accept without serving frames.
        let sock_path2 = dir.path().join("seal-authz.sock");
        let listener2 = UnixListener::bind(&sock_path2).unwrap_or_else(|e| panic!("bind2: {e}"));
        let shutdown2 = Arc::new(AtomicBool::new(false));
        let shutdown2_srv = Arc::clone(&shutdown2);
        let sealer2_srv = Arc::clone(&sealer);
        let wrong_uid = my_uid.wrapping_add(1);
        let srv2 = thread::spawn(move || {
            serve_listener_until(&listener2, Some(wrong_uid), &sealer2_srv, &shutdown2_srv)
        });

        let rogue =
            UnixStream::connect(&sock_path2).unwrap_or_else(|e| panic!("rogue connect: {e}"));
        let _ = rogue.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = send_sealer_request(
            rogue.as_fd(),
            &SealerRequest::SyncRecover { verify_full: false },
            None,
        );
        let res = recv_sealer_response(rogue.as_fd());
        assert!(
            res.is_err(),
            "unauthorized peer must be rejected immediately at accept, got {res:?}"
        );

        drop(rogue);
        shutdown2.store(true, Ordering::Release);
        let srv2_res = srv2.join().unwrap_or_else(|_| panic!("srv2 panicked"));
        assert!(srv2_res.is_ok());
    }
}
