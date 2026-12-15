//! Unix-domain-socket REAPI v2 / HTTP/2 sidecar listener for `terraned`.
//!
//! Binds a local Unix domain socket (for example `/run/aos-reapi.sock`), wraps
//! each accepted connection in [`UnixH2Stream`] so Bazel's `grpc-java-netty`
//! `:authority` headers (`///path/to/reapi.sock`) normalize to `localhost`,
//! and serves the shared Axum [`Router`] over HTTP/2 (`hyper_util`).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};

use super::h2_unix::UnixH2Stream;

/// Maximum concurrent connections served on the Unix-domain REAPI sidecar.
const MAX_UNIX_CONCURRENT_CONNECTIONS: usize = 512;

/// Maximum time spent draining active Unix-socket connections on shutdown.
const UNIX_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Default filesystem permission mode for `--reapi-unix-socket` (`0660`).
pub const DEFAULT_REAPI_UNIX_MODE: u32 = 0o660;

/// Minimum UID reserved for unprivileged sandbox user namespaces.
///
/// Peers with effective UIDs at or above this threshold are unconditionally
/// rejected on the Unix-domain REAPI sidecar even if their GID appears in the
/// peer allowlist.
pub const SANDBOX_UID_BASE_MIN: u32 = 1_048_576;

/// Kernel `SO_PEERCRED` allowlist enforced on every connection accepted by
/// [`serve_reapi_unix`].
///
/// Authorization fails closed:
/// - If both [`Self::allowed_uids`] and [`Self::allowed_gids`] are empty, all
///   connections are rejected.
/// - Any peer with `uid >= SANDBOX_UID_BASE_MIN` is always rejected, even if
///   its UID or GID appears in an allowlist.
/// - Otherwise a peer is accepted iff its UID is in [`Self::allowed_uids`] or
///   its GID is in [`Self::allowed_gids`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapiUnixPeerPolicy {
    /// Allowed local peer effective UIDs (`--reapi-unix-allowed-uid`).
    pub allowed_uids: Vec<u32>,
    /// Allowed local peer effective GIDs (`--reapi-unix-allowed-gid`).
    pub allowed_gids: Vec<u32>,
}

impl ReapiUnixPeerPolicy {
    /// Returns whether a local Unix-domain peer with kernel credentials
    /// `(uid, gid)` is authorized to use the REAPI sidecar socket.
    #[must_use]
    pub fn allows(&self, uid: u32, gid: u32) -> bool {
        if uid >= SANDBOX_UID_BASE_MIN {
            return false;
        }
        if self.allowed_uids.is_empty() && self.allowed_gids.is_empty() {
            return false;
        }
        self.allowed_uids.contains(&uid) || self.allowed_gids.contains(&gid)
    }
}

/// Validates that a Unix-domain REAPI socket permission mode grants no
/// world-access bits (`mode & 0o007 == 0`).
///
/// # Errors
///
/// Returns an error string if any world permission bit (`r`, `w`, or `x`) is
/// set in `mode`.
pub fn validate_reapi_unix_mode(mode: u32) -> Result<(), String> {
    if mode & 0o007 != 0 {
        return Err(format!(
            "refusing world-accessible Unix REAPI socket mode {mode:04o} (world bits must be 0)"
        ));
    }
    Ok(())
}

/// Binds a Unix domain socket at `socket_path` with permissions `mode`
/// (removing a stale socket at that path only if it is already a socket).
///
/// Fails closed if `mode` sets any world-access bits (`mode & 0o007 != 0`).
///
/// # Errors
///
/// Returns an error string if `mode` is world-accessible, the path exists as a
/// non-socket, the socket cannot be bound, or permissions cannot be applied.
pub fn bind_reapi_unix_listener(socket_path: &Path, mode: u32) -> Result<UnixListener, String> {
    validate_reapi_unix_mode(mode)?;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create parent dir for {}: {err}", socket_path.display()))?;
    }

    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        use std::os::unix::fs::FileTypeExt as _;
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to overwrite non-socket path {}",
                socket_path.display()
            ));
        }
        fs::remove_file(socket_path)
            .map_err(|err| format!("remove stale socket {}: {err}", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|err| format!("bind Unix REAPI socket {}: {err}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(mode)).map_err(|err| {
        format!(
            "chmod Unix REAPI socket {} to {mode:04o}: {err}",
            socket_path.display()
        )
    })?;
    Ok(listener)
}

/// Kernel-authenticated local Unix-domain peer identity attached exclusively
/// to requests accepted on `--reapi-unix-socket` (`SO_PEERCRED`).
///
/// Remote TCP HTTP requests never carry this extension and always undergo full
/// Ed25519 `Authorization` + `terrane-proof` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LocalUnixReapiPeer {
    /// Effective host UID of the local peer process.
    pub(super) uid: u32,
}

/// Serves `app` over `listener` using [`UnixH2Stream`] until `shutdown` signals
/// `true` or is closed, enforcing `peer_policy` via `SO_PEERCRED` before
/// serving each accepted connection.
///
/// Unauthorized peers (including any peer when both allowlists are empty, or
/// any peer with `uid >= SANDBOX_UID_BASE_MIN`) are disconnected immediately
/// without attaching [`LocalUnixReapiPeer`].
///
/// # Errors
///
/// Returns an error string if accepting from `listener` fails irrecoverably.
pub async fn serve_reapi_unix(
    listener: UnixListener,
    app: Router,
    peer_policy: ReapiUnixPeerPolicy,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let semaphore = Arc::new(Semaphore::new(MAX_UNIX_CONCURRENT_CONNECTIONS));
    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);

    loop {
        if *shutdown.borrow() {
            break;
        }
        let permit = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            res = Arc::clone(&semaphore).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        let stream = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                drop(permit);
                break;
            }
            accepted = listener.accept() => {
                let (stream, _addr) = accepted
                    .map_err(|err| format!("accept Unix REAPI connection failed: {err}"))?;
                stream
            }
        };

        let Ok(cred) = stream.peer_cred() else {
            tracing::warn!("rejecting Unix REAPI peer: failed to query SO_PEERCRED");
            drop(stream);
            drop(permit);
            continue;
        };
        let uid = cred.uid();
        let gid = cred.gid();
        if !peer_policy.allows(uid, gid) {
            tracing::warn!(
                peer_uid = uid,
                peer_gid = gid,
                "rejecting unauthorized Unix REAPI peer"
            );
            drop(stream);
            drop(permit);
            continue;
        }

        let app_clone = app
            .clone()
            .layer(axum::Extension(LocalUnixReapiPeer { uid }));
        let mut rx = conn_shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = TowerToHyperService::new(app_clone);
            let builder = AutoHttpBuilder::new(TokioExecutor::new());
            let io = TokioIo::new(UnixH2Stream::new(stream));
            let conn = builder.serve_connection(io, svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => {}
                _ = rx.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(UNIX_SHUTDOWN_DRAIN_TIMEOUT, &mut conn).await;
                }
            }
        });
    }

    let _ = conn_shutdown_tx.send(true);
    let total_permits = u32::try_from(MAX_UNIX_CONCURRENT_CONNECTIONS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(
        UNIX_SHUTDOWN_DRAIN_TIMEOUT,
        semaphore.acquire_many(total_permits),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixStream;

    fn current_process_uid_gid() -> (u32, u32) {
        let (a, _b) = UnixStream::pair().unwrap_or_else(|e| panic!("pair: {e}"));
        let cred = a.peer_cred().unwrap_or_else(|e| panic!("peer_cred: {e}"));
        (cred.uid(), cred.gid())
    }

    async fn send_h2_healthz_request(client: &mut UnixStream) -> Vec<u8> {
        // Send HTTP/2 client preface + empty SETTINGS + HEADERS with Bazel's
        // unix-socket `:authority` (`///tmp/aos-reapi.sock`).
        let _ = client.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        let _ = client.write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]).await;

        let mut hdr = Vec::new();
        hdr.push(0x82); // :method GET
        hdr.push(0x86); // :scheme http
        hdr.push(0x01); // :authority literal without indexing
        let authority = b"///tmp/aos-reapi.sock";
        hdr.push(authority.len() as u8);
        hdr.extend_from_slice(authority);
        hdr.push(0x04); // :path literal without indexing
        let path = b"/healthz";
        hdr.push(path.len() as u8);
        hdr.extend_from_slice(path);

        let len = hdr.len() as u32;
        let frame_hdr = [
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            0x01, // HEADERS
            0x05, // END_STREAM | END_HEADERS
            0,
            0,
            0,
            1, // stream 1
        ];
        let _ = client.write_all(&frame_hdr).await;
        let _ = client.write_all(&hdr).await;
        let _ = client.flush().await;

        let mut collected = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..8 {
            match tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    collected.extend_from_slice(&buf[..n]);
                    if collected.windows(2).any(|w| w == b"ok") {
                        break;
                    }
                }
            }
        }
        collected
    }

    #[tokio::test]
    async fn bind_reapi_unix_listener_rejects_world_accessible_modes() {
        assert_eq!(DEFAULT_REAPI_UNIX_MODE, 0o660);

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        for bad_mode in [0o666, 0o664, 0o662, 0o661, 0o607, 0o777] {
            let sock_path = dir.path().join(format!("bad-{bad_mode:o}.sock"));
            let err = bind_reapi_unix_listener(&sock_path, bad_mode);
            assert!(
                err.is_err(),
                "mode {bad_mode:04o} with world bits must be rejected fail-closed"
            );
            assert!(
                !sock_path.exists(),
                "rejected mode {bad_mode:04o} must not bind or leave a socket file"
            );
        }

        let good_path = dir.path().join("good-0660.sock");
        let _listener = bind_reapi_unix_listener(&good_path, DEFAULT_REAPI_UNIX_MODE)
            .unwrap_or_else(|e| panic!("bind 0660: {e}"));
        let meta = fs::metadata(&good_path).unwrap_or_else(|e| panic!("stat: {e}"));
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    }

    #[test]
    fn peer_policy_enforces_fail_closed_allowlist_and_sandbox_uid_floor() {
        let empty = ReapiUnixPeerPolicy::default();
        assert!(!empty.allows(0, 0), "empty allowlist must reject root");
        assert!(
            !empty.allows(1000, 1000),
            "empty allowlist must reject user"
        );

        let policy = ReapiUnixPeerPolicy {
            allowed_uids: vec![0, 500, SANDBOX_UID_BASE_MIN],
            allowed_gids: vec![42],
        };
        assert!(policy.allows(0, 999), "allowlisted UID must be accepted");
        assert!(policy.allows(500, 999), "allowlisted UID must be accepted");
        assert!(policy.allows(123, 42), "allowlisted GID must be accepted");
        assert!(
            policy.allows(SANDBOX_UID_BASE_MIN - 1, 42),
            "UID just below SANDBOX_UID_BASE_MIN with allowlisted GID must be accepted"
        );
        assert!(
            !policy.allows(123, 999),
            "non-allowlisted UID and GID must be rejected"
        );
        assert!(
            !policy.allows(SANDBOX_UID_BASE_MIN, 42),
            "sandbox UID at SANDBOX_UID_BASE_MIN must be rejected even if GID is allowlisted"
        );
        assert!(
            !policy.allows(SANDBOX_UID_BASE_MIN, 999),
            "sandbox UID at SANDBOX_UID_BASE_MIN must be rejected even if UID is in allowlist"
        );
        assert!(
            !policy.allows(SANDBOX_UID_BASE_MIN + 100, 42),
            "sandbox UID above SANDBOX_UID_BASE_MIN must be rejected even if GID is allowlisted"
        );
    }

    #[tokio::test]
    async fn unix_listener_serves_http2_with_bazel_socket_authority() {
        let (my_uid, my_gid) = current_process_uid_gid();
        assert!(
            my_uid < SANDBOX_UID_BASE_MIN,
            "test process UID {my_uid} must be below SANDBOX_UID_BASE_MIN"
        );

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock_path = dir.path().join("aos-reapi.sock");
        let listener = bind_reapi_unix_listener(&sock_path, DEFAULT_REAPI_UNIX_MODE)
            .unwrap_or_else(|e| panic!("bind: {e}"));

        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        let policy = ReapiUnixPeerPolicy {
            allowed_uids: vec![my_uid],
            allowed_gids: Vec::new(),
        };
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(async move { serve_reapi_unix(listener, app, policy, rx).await });

        let mut client = UnixStream::connect(&sock_path)
            .await
            .unwrap_or_else(|e| panic!("connect: {e}"));
        let collected = send_h2_healthz_request(&mut client).await;
        assert!(
            collected.windows(2).any(|w| w == b"ok"),
            "expected HTTP/2 response containing 'ok', got {} bytes",
            collected.len()
        );

        drop(client);
        let _ = tx.send(true);
        let res = server.await.unwrap_or_else(|e| panic!("join: {e}"));
        assert!(res.is_ok());

        // Also verify GID-only allowlist accepts the peer.
        let gid_sock = dir.path().join("aos-reapi-gid.sock");
        let gid_listener =
            bind_reapi_unix_listener(&gid_sock, 0o660).unwrap_or_else(|e| panic!("bind gid: {e}"));
        let gid_app = Router::new().route("/healthz", get(|| async { "ok" }));
        let gid_policy = ReapiUnixPeerPolicy {
            allowed_uids: Vec::new(),
            allowed_gids: vec![my_gid],
        };
        let (gid_tx, gid_rx) = watch::channel(false);
        let gid_server = tokio::spawn(async move {
            serve_reapi_unix(gid_listener, gid_app, gid_policy, gid_rx).await
        });

        let mut gid_client = UnixStream::connect(&gid_sock)
            .await
            .unwrap_or_else(|e| panic!("connect gid: {e}"));
        let gid_collected = send_h2_healthz_request(&mut gid_client).await;
        assert!(
            gid_collected.windows(2).any(|w| w == b"ok"),
            "expected GID-allowlisted peer to receive 'ok', got {} bytes",
            gid_collected.len()
        );

        drop(gid_client);
        let _ = gid_tx.send(true);
        let gid_res = gid_server.await.unwrap_or_else(|e| panic!("join gid: {e}"));
        assert!(gid_res.is_ok());
    }

    #[tokio::test]
    async fn unix_listener_rejects_empty_and_mismatched_peer_allowlists() {
        let (my_uid, my_gid) = current_process_uid_gid();
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));

        for (label, policy) in [
            ("empty-allowlist", ReapiUnixPeerPolicy::default()),
            (
                "mismatched-allowlist",
                ReapiUnixPeerPolicy {
                    allowed_uids: vec![my_uid.wrapping_add(1)],
                    allowed_gids: vec![my_gid.wrapping_add(1)],
                },
            ),
        ] {
            let sock_path = dir.path().join(format!("{label}.sock"));
            let listener = bind_reapi_unix_listener(&sock_path, 0o600)
                .unwrap_or_else(|e| panic!("bind {label}: {e}"));
            let app = Router::new().route("/healthz", get(|| async { "ok" }));
            let (tx, rx) = watch::channel(false);
            let server =
                tokio::spawn(async move { serve_reapi_unix(listener, app, policy, rx).await });

            let mut client = UnixStream::connect(&sock_path)
                .await
                .unwrap_or_else(|e| panic!("connect {label}: {e}"));
            let collected = send_h2_healthz_request(&mut client).await;
            assert!(
                collected.is_empty(),
                "unauthorized peer ({label}) must be closed immediately with no HTTP/2 response, got {} bytes",
                collected.len()
            );

            let _ = tx.send(true);
            let res = server.await.unwrap_or_else(|e| panic!("join {label}: {e}"));
            assert!(res.is_ok());
        }
    }
}
