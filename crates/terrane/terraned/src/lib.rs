//! Terrane HTTP gateway daemon (`terraned`).
//!
//! Wraps the pure [`terrane_wire::gateway::handle_mut`] state machine and the
//! [`terrane_surfaces`] protocol surfaces (Nix binary cache, REAPI v2 gRPC, OCI
//! Distribution Spec v1.1, and GitHub Actions Cache v2) in a persistent
//! [`terrane_store::backend::TypedStore`]-backed Axum HTTP/HTTPS server that
//! strictly preserves raw request URIs without framework decoding.
//!
//! # Module map
//!
//! - [`service`]: [`DynStore`], [`TerranedConfig`], [`TerranedError`],
//!   [`TerranedService`], [`TerranedState`], [`load_tls_acceptor`],
//!   raw-URI Axum router [`build_router`], and replay/pack/commit indexing.
//! - [`surfaces`]: [`SurfaceRegistry`], [`SurfaceExposurePolicy`], and
//!   [`SurfaceAuthContext`] adapting Nix, REAPI v2 gRPC, OCI v1.1, and Actions
//!   Cache v2 routes over canonical Terrane trees.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod service;
pub mod surfaces;

pub use service::{
    ActiveConnectionGuard, DEFAULT_REAPI_UNIX_MODE, DynStore, ReapiUnixPeerPolicy,
    ReloadableTlsAcceptor, SANDBOX_UID_BASE_MIN, TerranedConfig, TerranedError, TerranedService,
    TerranedState, UnixH2Stream, bind_reapi_unix_listener, build_router, configure_http_builder,
    load_tls_acceptor, serve_reapi_unix, validate_reapi_unix_mode,
};
pub use surfaces::{SurfaceAuthContext, SurfaceExposurePolicy, SurfaceRegistry};
