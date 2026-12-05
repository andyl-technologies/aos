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
    DynStore, TerranedConfig, TerranedError, TerranedService, TerranedState, build_router,
    load_tls_acceptor,
};
pub use surfaces::{SurfaceAuthContext, SurfaceExposurePolicy, SurfaceRegistry};
