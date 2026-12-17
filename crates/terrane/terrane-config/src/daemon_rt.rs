//! Shared native Linux daemon runtime utilities for Terrane daemons.
//!
//! Provides four reusable building blocks shared across `terraned`,
//! `terrane-compact`, `terrane-gc`, `terrane-cached`, `terrane-seal`,
//! `terrane-fuse`, and `terrane-job`:
//!
//! - [`init_tracing`]: filtered `tracing-subscriber` initialization honoring
//!   `RUST_LOG` while defaulting third-party crates to `WARN` and `terrane*`
//!   targets to the caller's `default_level`.
//! - [`sd_notify`]: native `NOTIFY_SOCKET` datagram notifier (`READY=1`,
//!   `STOPPING=1`, `WATCHDOG=1`) supporting both filesystem and Linux abstract
//!   Unix sockets without external C or systemd crates.
//! - [`shutdown_signal`]: async graceful-shutdown future awaiting `SIGTERM` or
//!   `SIGINT`.
//! - [`spawn_admin_server`]: lightweight loopback/admin HTTP/1.1 server
//!   exposing `/healthz`, `/readyz`, and `/metrics` with atomic readiness state
//!   and a pluggable Prometheus text renderer.

use std::fs::File;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::Level;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::{Context, Filter, SubscriberExt as _};
use tracing_subscriber::util::SubscriberInitExt as _;

/// Maximum HTTP request header bytes accepted by the admin server (8 KiB).
const MAX_ADMIN_REQUEST_BYTES: usize = 8 * 1024;

/// Per-connection read/write timeout enforced by the admin HTTP server.
const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Parsed `RUST_LOG`-compatible target filter enforcing bounded third-party
/// verbosity while surfacing Terrane diagnostic events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetLogFilter {
    default_level: LevelFilter,
    directives: Vec<(String, LevelFilter)>,
}

impl TargetLogFilter {
    /// Builds the default Terrane filter: third-party crates are clamped to
    /// `WARN` while all `terrane*` targets log at `terrane_level`.
    #[must_use]
    pub fn terrane_default(terrane_level: Level) -> Self {
        let level_filter = LevelFilter::from_level(terrane_level);
        Self {
            default_level: LevelFilter::WARN,
            directives: vec![("terrane".to_owned(), level_filter)],
        }
    }

    /// Parses a comma-separated `RUST_LOG` directive string (e.g.,
    /// `"warn,terrane_store=debug,h2=error"`).
    ///
    /// Invalid directives are ignored rather than panicking; if no valid
    /// directives are parsed, falls back to [`Self::terrane_default`].
    #[must_use]
    pub fn from_env_spec(spec: &str, fallback_terrane_level: Level) -> Self {
        let mut default_level: Option<LevelFilter> = None;
        let mut directives: Vec<(String, LevelFilter)> = Vec::new();

        for raw in spec.split(',') {
            let item = raw.trim();
            if item.is_empty() {
                continue;
            }
            if let Some((target, lvl_str)) = item.split_once('=') {
                let target = target.trim();
                if !target.is_empty()
                    && let Some(level) = parse_level_filter(lvl_str.trim())
                {
                    directives.push((target.to_owned(), level));
                }
            } else if let Some(level) = parse_level_filter(item) {
                default_level = Some(level);
            } else {
                // Bare target name enables TRACE for that target (standard `RUST_LOG` rule).
                directives.push((item.to_owned(), LevelFilter::TRACE));
            }
        }

        if default_level.is_none() && directives.is_empty() {
            return Self::terrane_default(fallback_terrane_level);
        }

        // Longest prefix match wins on lookup.
        directives.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Self {
            default_level: default_level.unwrap_or(LevelFilter::WARN),
            directives,
        }
    }

    /// Evaluates whether an event with `target` and `level` is permitted.
    #[must_use]
    pub fn allows(&self, target: &str, level: Level) -> bool {
        let effective = self.effective_level(target);
        effective >= level
    }

    /// Returns the effective [`LevelFilter`] for `target`.
    #[must_use]
    pub fn effective_level(&self, target: &str) -> LevelFilter {
        for (prefix, level) in &self.directives {
            if target_matches_prefix(target, prefix) {
                return *level;
            }
        }
        self.default_level
    }
}

fn target_matches_prefix(target: &str, prefix: &str) -> bool {
    if prefix == "terrane" {
        return target == "terrane"
            || target.starts_with("terrane_")
            || target.starts_with("terrane-")
            || target.starts_with("terrane::")
            || target == "terraned"
            || target.starts_with("terraned::");
    }
    if target == prefix {
        return true;
    }
    target
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with("::"))
}

fn parse_level_filter(raw: &str) -> Option<LevelFilter> {
    if raw.eq_ignore_ascii_case("off") {
        Some(LevelFilter::OFF)
    } else if raw.eq_ignore_ascii_case("error") {
        Some(LevelFilter::ERROR)
    } else if raw.eq_ignore_ascii_case("warn") {
        Some(LevelFilter::WARN)
    } else if raw.eq_ignore_ascii_case("info") {
        Some(LevelFilter::INFO)
    } else if raw.eq_ignore_ascii_case("debug") {
        Some(LevelFilter::DEBUG)
    } else if raw.eq_ignore_ascii_case("trace") {
        Some(LevelFilter::TRACE)
    } else {
        None
    }
}

impl<S> Filter<S> for TargetLogFilter {
    fn enabled(&self, meta: &tracing::Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        self.allows(meta.target(), *meta.level())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        let mut max = self.default_level;
        for (_, lvl) in &self.directives {
            if *lvl > max {
                max = *lvl;
            }
        }
        Some(max)
    }
}

/// Initializes global `tracing` formatting subscriber with [`TargetLogFilter`],
/// honoring `RUST_LOG` when present and otherwise clamping third-party crates
/// to `WARN` while logging `terrane*` targets at `default_level`.
///
/// Safe to call more than once (subsequent calls are no-ops).
pub fn init_tracing(default_level: Level) {
    let filter = match std::env::var("RUST_LOG") {
        Ok(spec) if !spec.trim().is_empty() => TargetLogFilter::from_env_spec(&spec, default_level),
        _ => TargetLogFilter::terrane_default(default_level),
    };

    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_filter(filter))
        .try_init();
}

/// Sends a systemd service-manager notification datagram (`state`, such as
/// `"READY=1"`, `"STOPPING=1"`, or `"WATCHDOG=1"`) to the socket path in
/// `NOTIFY_SOCKET`.
///
/// Returns `Ok(false)` if `NOTIFY_SOCKET` is unset or empty, and `Ok(true)`
/// after the datagram is transmitted. Supports both filesystem Unix sockets and
/// Linux abstract sockets prefixed with `@`.
///
/// # Errors
///
/// Returns [`io::Error`] if creating the unbound Unix datagram socket or
/// sending the datagram fails.
pub fn sd_notify(state: &str) -> io::Result<bool> {
    let Some(socket_os) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    if socket_os.is_empty() {
        return Ok(false);
    }
    sd_notify_socket(&socket_os, state)?;
    Ok(true)
}

/// Sends a systemd notification datagram directly to `socket_path` (supporting
/// `@abstract` names on Linux and filesystem paths on Unix).
///
/// # Errors
///
/// Returns [`io::Error`] if the socket address is invalid or `send_to` fails.
pub fn sd_notify_socket(socket_path: &std::ffi::OsStr, state: &str) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let raw = socket_path.as_bytes();
    let sock = UnixDatagram::unbound()?;

    #[cfg(target_os = "linux")]
    if let Some(abstract_name) = raw.strip_prefix(b"@") {
        let addr = UnixSocketAddr::from_abstract_name(abstract_name)?;
        sock.send_to_addr(state.as_bytes(), &addr)?;
        return Ok(());
    }

    let addr = UnixSocketAddr::from_pathname(Path::new(socket_path))?;
    sock.send_to_addr(state.as_bytes(), &addr)?;
    Ok(())
}

/// Pre-connected systemd `NOTIFY_SOCKET` handle that emits notifications using
/// `write(2)` rather than creating sockets at send time.
///
/// Daemons with strict seccomp allowlists that forbid `socket(2)`, `connect(2)`,
/// and `sendto(2)` after startup (such as `terrane-seal`) construct an
/// [`SdNotifier`] via [`SdNotifier::from_env`] before installing seccomp, and
/// then call [`SdNotifier::notify`] for `"READY=1"` and `"STOPPING=1"` safely
/// inside the seccomp sandbox.
pub struct SdNotifier {
    file: Option<Mutex<File>>,
}

impl std::fmt::Debug for SdNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdNotifier")
            .field("connected", &self.file.is_some())
            .finish()
    }
}

impl SdNotifier {
    /// Connects to the `NOTIFY_SOCKET` environment variable if present and
    /// non-empty, returning a no-op notifier when unset.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if `NOTIFY_SOCKET` is set but creating or
    /// connecting the Unix datagram socket fails.
    pub fn from_env() -> io::Result<Self> {
        let Some(socket_os) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(Self { file: None });
        };
        if socket_os.is_empty() {
            return Ok(Self { file: None });
        }
        Self::from_socket_path(&socket_os)
    }

    /// Connects directly to `socket_path` (supporting `@abstract` names on
    /// Linux and filesystem paths on Unix).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if creating or connecting the Unix datagram socket
    /// fails.
    pub fn from_socket_path(socket_path: &std::ffi::OsStr) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt as _;

        let raw = socket_path.as_bytes();
        let sock = UnixDatagram::unbound()?;

        #[cfg(target_os = "linux")]
        if let Some(abstract_name) = raw.strip_prefix(b"@") {
            let addr = UnixSocketAddr::from_abstract_name(abstract_name)?;
            sock.connect_addr(&addr)?;
            let fd: OwnedFd = sock.into();
            return Ok(Self {
                file: Some(Mutex::new(File::from(fd))),
            });
        }

        let addr = UnixSocketAddr::from_pathname(Path::new(socket_path))?;
        sock.connect_addr(&addr)?;
        let fd: OwnedFd = sock.into();
        Ok(Self {
            file: Some(Mutex::new(File::from(fd))),
        })
    }

    /// Sends a notification datagram (`"READY=1"`, `"STOPPING=1"`, etc.) using
    /// `write(2)` on the pre-connected socket.
    ///
    /// Returns `Ok(false)` if `NOTIFY_SOCKET` was not configured, and `Ok(true)`
    /// once the datagram has been written.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if writing the datagram fails.
    pub fn notify(&self, state: &str) -> io::Result<bool> {
        let Some(ref mutex) = self.file else {
            return Ok(false);
        };
        let mut guard = mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let written = guard.write(state.as_bytes())?;
        if written != state.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to NOTIFY_SOCKET",
            ));
        }
        Ok(true)
    }
}

/// Waits asynchronously until the process receives `SIGINT` or `SIGTERM`.
///
/// Suitable for wiring graceful shutdown across every Terrane Tokio daemon.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Running handle for the lightweight Terrane admin HTTP server
/// (`/healthz`, `/readyz`, `/metrics`).
pub struct AdminServerHandle {
    local_addr: SocketAddr,
    ready: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl std::fmt::Debug for AdminServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminServerHandle")
            .field("local_addr", &self.local_addr)
            .field("ready", &self.ready.load(Ordering::Acquire))
            .finish()
    }
}

impl AdminServerHandle {
    /// Returns the actual bound socket address (useful when binding port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Updates `/readyz` readiness state (`true` -> `200 OK`, `false` -> `503`).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// Returns a clone of the shared atomic readiness flag.
    #[must_use]
    pub fn readiness_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.ready)
    }

    /// Signals graceful shutdown and awaits termination of the accept loop.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Binds and spawns a lightweight HTTP/1.1 admin server on `bind_addr` serving:
///
/// - `GET /healthz`: always `200 OK` (`"ok\n"`).
/// - `GET /readyz`: `200 OK` (`"ready\n"`) when `ready` is `true`, otherwise
///   `503 Service Unavailable` (`"not ready\n"`).
/// - `GET /metrics`: `200 OK` with Prometheus text exposition rendered by
///   `render_metrics`.
///
/// # Errors
///
/// Returns [`io::Error`] if binding `bind_addr` fails.
pub async fn spawn_admin_server<F>(
    bind_addr: SocketAddr,
    ready: Arc<AtomicBool>,
    render_metrics: F,
) -> io::Result<AdminServerHandle>
where
    F: Fn() -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let metrics_fn: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(render_metrics);
    let ready_flag = Arc::clone(&ready);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let ready = Arc::clone(&ready_flag);
                    let metrics = Arc::clone(&metrics_fn);
                    tokio::spawn(async move {
                        let _ = handle_admin_connection(stream, ready, metrics).await;
                    });
                }
            }
        }
    });

    Ok(AdminServerHandle {
        local_addr,
        ready,
        shutdown_tx,
        task,
    })
}

async fn handle_admin_connection(
    mut stream: TcpStream,
    ready: Arc<AtomicBool>,
    render_metrics: Arc<dyn Fn() -> String + Send + Sync>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];

    let read_res = tokio::time::timeout(ADMIN_IO_TIMEOUT, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_ADMIN_REQUEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "admin HTTP request exceeds 8 KiB limit",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        Ok::<(), io::Error>(())
    })
    .await;

    let (status, content_type, body, is_head) = match read_res {
        Ok(Ok(())) => route_admin_request(&buf, &ready, render_metrics.as_ref()),
        Ok(Err(_)) => (
            "431 Request Header Fields Too Large",
            "text/plain; charset=utf-8",
            "request headers too large\n".to_owned(),
            false,
        ),
        Err(_) => (
            "408 Request Timeout",
            "text/plain; charset=utf-8",
            "request timeout\n".to_owned(),
            false,
        ),
    };

    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(ADMIN_IO_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        if !is_head {
            stream.write_all(body.as_bytes()).await?;
        }
        stream.flush().await
    })
    .await;

    Ok(())
}

fn route_admin_request(
    raw: &[u8],
    ready: &AtomicBool,
    render_metrics: &(dyn Fn() -> String + Send + Sync),
) -> (&'static str, &'static str, String, bool) {
    let first_line = raw
        .split(|&b| b == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .map(str::trim)
        .unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);

    let is_head = method == "HEAD";
    if method != "GET" && !is_head {
        return (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n".to_owned(),
            false,
        );
    }

    match path {
        "/healthz" => (
            "200 OK",
            "text/plain; charset=utf-8",
            "ok\n".to_owned(),
            is_head,
        ),
        "/readyz" => {
            if ready.load(Ordering::Acquire) {
                (
                    "200 OK",
                    "text/plain; charset=utf-8",
                    "ready\n".to_owned(),
                    is_head,
                )
            } else {
                (
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "not ready\n".to_owned(),
                    is_head,
                )
            }
        }
        "/metrics" => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            render_metrics(),
            is_head,
        ),
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
            is_head,
        ),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn target_log_filter_suppresses_third_party_info_and_honors_rust_log() {
        let default = TargetLogFilter::terrane_default(Level::INFO);
        assert!(default.allows("terrane_store::fs", Level::INFO));
        assert!(default.allows("terraned::service", Level::INFO));
        assert!(!default.allows("terrane_store::fs", Level::DEBUG));
        assert!(!default.allows("h2::codec", Level::INFO));
        assert!(!default.allows("h2::codec", Level::TRACE));
        assert!(default.allows("h2::codec", Level::WARN));

        let env = TargetLogFilter::from_env_spec("error,terrane_store=debug,h2=off", Level::INFO);
        assert!(env.allows("terrane_store::gcs", Level::DEBUG));
        assert!(!env.allows("terrane_store::gcs", Level::TRACE));
        assert!(!env.allows("h2::proto", Level::ERROR));
        assert!(!env.allows("reqwest::connect", Level::WARN));
        assert!(env.allows("reqwest::connect", Level::ERROR));
    }

    #[test]
    fn sd_notify_socket_transmits_datagram() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let sock_path = tmp.path().join("notify.sock");
        let Ok(receiver) = UnixDatagram::bind(&sock_path) else {
            panic!("bind unix datagram");
        };
        assert!(sd_notify_socket(sock_path.as_os_str(), "READY=1\nSTATUS=running").is_ok());
        let mut buf = [0u8; 64];
        let Ok(n) = receiver.recv(&mut buf) else {
            panic!("recv");
        };
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=running");
    }

    #[test]
    fn sd_notifier_preconnected_sends_ready_and_stopping_via_write() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let sock_path = tmp.path().join("notify-preconnected.sock");
        let Ok(receiver) = UnixDatagram::bind(&sock_path) else {
            panic!("bind unix datagram");
        };
        let Ok(notifier) = SdNotifier::from_socket_path(sock_path.as_os_str()) else {
            panic!("pre-connect SdNotifier");
        };
        assert_eq!(notifier.notify("READY=1").ok(), Some(true));
        let mut buf = [0u8; 64];
        let Ok(n1) = receiver.recv(&mut buf) else {
            panic!("recv READY=1");
        };
        assert_eq!(&buf[..n1], b"READY=1");

        assert_eq!(notifier.notify("STOPPING=1").ok(), Some(true));
        let Ok(n2) = receiver.recv(&mut buf) else {
            panic!("recv STOPPING=1");
        };
        assert_eq!(&buf[..n2], b"STOPPING=1");
    }

    #[tokio::test]
    async fn admin_server_serves_healthz_readyz_and_metrics() {
        let ready = Arc::new(AtomicBool::new(false));
        let Ok(addr) = "127.0.0.1:0".parse::<SocketAddr>() else {
            panic!("addr");
        };
        let Ok(handle) = spawn_admin_server(addr, Arc::clone(&ready), || {
            "terrane_test_counter 42\n".to_owned()
        })
        .await
        else {
            panic!("spawn admin server");
        };

        let fetch = |path: &str| {
            let target = handle.local_addr();
            let path = path.to_owned();
            async move {
                let Ok(mut stream) = TcpStream::connect(target).await else {
                    panic!("connect");
                };
                let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
                assert!(stream.write_all(req.as_bytes()).await.is_ok());
                let mut resp = String::new();
                assert!(stream.read_to_string(&mut resp).await.is_ok());
                resp
            }
        };

        let health = fetch("/healthz").await;
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.ends_with("\r\n\r\nok\n"));

        let not_ready = fetch("/readyz").await;
        assert!(not_ready.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));

        handle.set_ready(true);
        let ready_resp = fetch("/readyz").await;
        assert!(ready_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ready_resp.ends_with("\r\n\r\nready\n"));

        let metrics = fetch("/metrics").await;
        assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(metrics.ends_with("terrane_test_counter 42\n"));

        let missing = fetch("/nope").await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n"));

        handle.shutdown().await;
    }
}
