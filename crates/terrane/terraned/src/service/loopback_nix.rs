//! Loopback-only Nix binary-cache sidecar listener for `terraned`.
//!
//! Binds strictly to loopback addresses (`127.0.0.1` / `[::1]`), rejecting any
//! non-loopback address fail-closed so stock local `nix copy --to` and
//! `nix build --substituters` clients can talk to a local `terraned` sidecar
//! without emitting `Terrane-Proof` headers while never widening network or
//! `/v1/` gateway exposure.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tower::ServiceExt as _;

use crate::surfaces::{SurfaceId, route_to_surface};

use super::{TerranedService, build_router, configure_http_builder};

/// Maximum concurrent connections served on the loopback Nix sidecar.
const MAX_LOOPBACK_NIX_CONNECTIONS: usize = 256;

/// Maximum time spent draining active loopback Nix connections on shutdown.
const LOOPBACK_NIX_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Request extension attached exclusively to requests accepted on the
/// loopback-only Nix sidecar listener ([`serve_loopback_nix`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackNixPeer;

/// Validates that `addr` parses as a [`SocketAddr`] bound strictly to a
/// loopback IP (`127.0.0.0/8` or `::1`), failing closed on any non-loopback
/// bind address (such as `0.0.0.0`, `::`, or LAN IPs).
///
/// # Errors
///
/// Returns a descriptive error string if `addr` does not parse as a socket
/// address or targets a non-loopback IP.
pub fn validate_loopback_socket_addr(addr: &str) -> Result<SocketAddr, String> {
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|err| format!("invalid loopback Nix listener address `{addr}`: {err}"))?;
    if !parsed.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback Nix sidecar bind address `{addr}` (must be 127.0.0.1 or [::1])"
        ));
    }
    Ok(parsed)
}

/// Binds a TCP listener strictly to a loopback address for the stock Nix
/// binary-cache sidecar.
///
/// # Errors
///
/// Returns an error string if `addr` fails [`validate_loopback_socket_addr`]
/// or cannot be bound.
pub async fn bind_loopback_nix_listener(addr: &str) -> Result<TcpListener, String> {
    let sock_addr = validate_loopback_socket_addr(addr)?;
    TcpListener::bind(sock_addr)
        .await
        .map_err(|err| format!("bind loopback Nix listener {addr}: {err}"))
}

/// Builds an Axum [`Router`] restricted exclusively to Nix binary-cache routes
/// (`/nix-cache-info`, `/*.narinfo`, `/nar/*`, `/realisations/*`, `/log/*`),
/// attaching [`LoopbackNixPeer`] to every request so local stock `nix` clients
/// can read and (when writable or backed by `--write-gateway`) write without
/// `Terrane-Proof` headers while blocking `/v1/*` and all other surfaces.
pub fn build_loopback_nix_router(service: TerranedService) -> Router {
    let inner = build_router(service);
    Router::new()
        .fallback(move |mut req: Request| {
            let inner = inner.clone();
            async move {
                let raw_path = req.uri().path();
                if route_to_surface(raw_path) != Some(SurfaceId::Nix) {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header(header::CONTENT_TYPE, "text/plain")
                        .body(Body::from("not found"))
                        .unwrap_or_else(|_| Response::new(Body::empty()));
                }
                req.extensions_mut().insert(LoopbackNixPeer);
                inner
                    .oneshot(req)
                    .await
                    .unwrap_or_else(|_| Response::new(Body::empty()))
            }
        })
        .layer(axum::extract::DefaultBodyLimit::disable())
}

/// Serves the loopback-only Nix binary-cache sidecar over HTTP/1.1 + HTTP/2
/// until `shutdown` fires, then drains active connections cleanly.
///
/// # Errors
///
/// Returns an error string if accepting a connection fails unexpectedly.
pub async fn serve_loopback_nix(
    listener: TcpListener,
    service: TerranedService,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let app = build_loopback_nix_router(service.clone());
    let semaphore = Arc::new(Semaphore::new(MAX_LOOPBACK_NIX_CONNECTIONS));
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
                let (stream, _peer) = accepted
                    .map_err(|err| format!("loopback Nix listener accept failed: {err}"))?;
                stream
            }
        };

        let app_clone = app.clone();
        let conn_guard = service.track_connection();
        let mut rx = conn_shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _conn_guard = conn_guard;
            let svc = TowerToHyperService::new(app_clone);
            let builder = configure_http_builder();
            let io = TokioIo::new(stream);
            let conn = builder.serve_connection(io, svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => {}
                _ = rx.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(LOOPBACK_NIX_DRAIN_TIMEOUT, &mut conn).await;
                }
            }
        });
    }

    let _ = conn_shutdown_tx.send(true);
    let total_permits = u32::try_from(MAX_LOOPBACK_NIX_CONNECTIONS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(
        LOOPBACK_NIX_DRAIN_TIMEOUT,
        semaphore.acquire_many(total_permits),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_loopback_socket_addr_accepts_loopback_and_rejects_non_loopback() {
        assert!(validate_loopback_socket_addr("127.0.0.1:8081").is_ok());
        assert!(validate_loopback_socket_addr("127.0.0.1:0").is_ok());
        assert!(validate_loopback_socket_addr("[::1]:8081").is_ok());
        assert!(validate_loopback_socket_addr("0.0.0.0:8081").is_err());
        assert!(validate_loopback_socket_addr("[::]:8081").is_err());
        assert!(validate_loopback_socket_addr("10.0.0.1:8081").is_err());
        assert!(validate_loopback_socket_addr("192.168.1.5:8081").is_err());
        assert!(validate_loopback_socket_addr("not-an-addr").is_err());
    }
}
