//! Synchronous `AF_UNIX` IPC server for `terrane-seal`.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::io::Errno;
use rustix::net::{SocketFlags, accept_with};
use terrane_host_ipc::{
    IpcError, IpcErrorCode, SealerRequest, SealerResponse, recv_sealer_request,
    send_sealer_response, verify_peer_uid,
};

use crate::error::SealError;
use crate::sealer::Sealer;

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
    if let Some(uid) = expected_peer_uid {
        verify_peer_uid(stream, uid)?;
    }

    loop {
        let (req, attached_fd) = match recv_sealer_request(stream.as_fd()) {
            Ok(pair) => pair,
            Err(IpcError::Eof) => return Ok(()),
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

/// Accepts and serves connections on `listener` sequentially until `shutdown`
/// becomes `true`.
///
/// Connection-level errors (such as unauthorized `SO_PEERCRED` UID or peer
/// disconnect) are logged and never terminate the daemon loop. `EINTR` on
/// `accept()` re-checks `shutdown` so signal handlers (`SIGTERM`/`SIGINT`)
/// terminate the daemon cleanly.
///
/// # Errors
///
/// Returns [`SealError::Io`] only if `listener.accept()` fails irrecoverably.
pub fn serve_listener_until(
    listener: &UnixListener,
    expected_peer_uid: Option<u32>,
    sealer: &Sealer,
    shutdown: &AtomicBool,
) -> Result<(), SealError> {
    while !shutdown.load(Ordering::Acquire) {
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
        if let Err(err) = serve_connection(&stream, expected_peer_uid, sealer) {
            tracing::warn!(error = %err, "sealer client connection closed with error");
        }
    }
    Ok(())
}

/// Accepts and serves connections on `listener` sequentially.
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
}
