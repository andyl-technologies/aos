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

/// Binds a Unix domain socket at `socket_path` with permissions `mode`
/// (removing a stale socket at that path only if it is already a socket).
///
/// # Errors
///
/// Returns an error string if the path exists as a non-socket, cannot be bound,
/// or permissions cannot be applied.
pub fn bind_reapi_unix_listener(socket_path: &Path, mode: u32) -> Result<UnixListener, String> {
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
/// `true` or is closed.
///
/// # Errors
///
/// Returns an error string if accepting from `listener` fails irrecoverably.
pub async fn serve_reapi_unix(
    listener: UnixListener,
    app: Router,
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

        let peer_uid = stream.peer_cred().ok().map(|c| c.uid());
        let app_clone = match peer_uid {
            Some(uid) => app
                .clone()
                .layer(axum::Extension(LocalUnixReapiPeer { uid })),
            None => app.clone(),
        };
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

    #[tokio::test]
    async fn unix_listener_serves_http2_with_bazel_socket_authority() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock_path = dir.path().join("aos-reapi.sock");
        let listener =
            bind_reapi_unix_listener(&sock_path, 0o600).unwrap_or_else(|e| panic!("bind: {e}"));

        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(async move { serve_reapi_unix(listener, app, rx).await });

        let mut client = UnixStream::connect(&sock_path)
            .await
            .unwrap_or_else(|e| panic!("connect: {e}"));
        // Send HTTP/2 client preface + empty SETTINGS + HEADERS with Bazel's
        // unix-socket `:authority` (`///tmp/aos-reapi.sock`).
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap_or_else(|e| panic!("preface: {e}"));
        client
            .write_all(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0])
            .await
            .unwrap_or_else(|e| panic!("settings: {e}"));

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
        client
            .write_all(&frame_hdr)
            .await
            .unwrap_or_else(|e| panic!("headers frame: {e}"));
        client
            .write_all(&hdr)
            .await
            .unwrap_or_else(|e| panic!("headers body: {e}"));
        client
            .flush()
            .await
            .unwrap_or_else(|e| panic!("flush: {e}"));

        // Read response frames until we see the "ok" DATA payload.
        let mut collected = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..8 {
            match tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    collected.extend_from_slice(&buf[..n]);
                    if collected.windows(2).any(|w| w == b"ok") {
                        break;
                    }
                }
                Ok(Err(e)) => panic!("read: {e}"),
            }
        }
        assert!(
            collected.windows(2).any(|w| w == b"ok"),
            "expected HTTP/2 response containing 'ok', got {} bytes",
            collected.len()
        );

        let _ = tx.send(true);
        let res = server.await.unwrap_or_else(|e| panic!("join: {e}"));
        assert!(res.is_ok());
    }
}
