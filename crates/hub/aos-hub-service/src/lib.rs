//! Runtime-neutral application services for the AOS Hub.
//!
//! Authorization, indexing, storage coordination, OAuth flows, Connect handlers,
//! and server-rendered pages run identically on native and Worker deployments.
//! Portable identities and policies live in `aos-hub-model`; typed persistence
//! and backend implementations live in `aos-hub-db`. This crate orchestrates
//! those libraries through runtime ports without owning their implementations.
//!
//! When the `full-service` feature is disabled (lean hybrid Cloudflare Worker
//! builds), only the pure S3/SigV4 surface adapter, `SurfaceFetch` trait,
//! native-documentation content reader, compile-time asset version, and
//! stateless publication/range/SHA-256 helpers are compiled.

pub mod egress_protocol;
pub mod fetch;
pub mod hybrid_helpers;
pub mod s3surface;
pub mod sigv4;
pub mod surface_write;
/// Registry cache-stack values shared by Hub services and package clients.
pub use aos_registry_format::stack;

#[cfg(feature = "full-service")]
pub mod assessment;
#[cfg(feature = "full-service")]
pub mod auth;
#[cfg(feature = "full-service")]
pub mod binding_provision;
#[cfg(feature = "full-service")]
pub mod cache;
#[cfg(feature = "full-service")]
pub mod cache_scan;
#[cfg(feature = "full-service")]
pub mod conditional_delete_probe;
#[cfg(feature = "full-service")]
pub mod config;
#[cfg(feature = "full-service")]
pub mod connect;
#[cfg(not(feature = "full-service"))]
pub mod connect {
    //! Minimal Connect transport constants shared with lean hybrid Worker
    //! builds.

    /// Maximum bounded Connect control request body accepted at ingress.
    pub const CONNECT_REQUEST_BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;
}
#[cfg(feature = "full-service")]
mod container_catalog;
#[cfg(feature = "full-service")]
pub mod container_rollout;
#[cfg(feature = "full-service")]
pub mod coordinator;
#[cfg(feature = "full-service")]
pub mod delivery_attestation;
#[cfg(feature = "full-service")]
pub mod directory;
#[cfg(feature = "full-service")]
pub mod email;
#[cfg(feature = "full-service")]
pub mod ephemeral;
#[cfg(feature = "full-service")]
pub mod filter;
#[cfg(feature = "full-service")]
pub mod gc_controller;
#[cfg(feature = "full-service")]
pub mod git;
#[cfg(feature = "full-service")]
pub mod gitwrite;
#[cfg(feature = "full-service")]
pub mod image_catalog;
#[cfg(feature = "full-service")]
pub mod image_http;
#[cfg(feature = "full-service")]
pub mod indexer;
#[cfg(not(feature = "full-service"))]
pub mod indexer {
    //! Minimal native-documentation fetcher shared with lean hybrid Worker
    //! builds.

    /// Pure reader for native-package documentation NARs on a surface.
    pub mod native_documentation;
}
#[cfg(feature = "full-service")]
pub mod jobs;
#[cfg(feature = "full-service")]
pub mod kv;
#[cfg(feature = "full-service")]
pub mod lease;
#[cfg(feature = "full-service")]
pub mod maintenance;
#[cfg(feature = "full-service")]
pub mod migrate;
#[cfg(feature = "full-service")]
pub mod oci;
#[cfg(feature = "full-service")]
pub mod oci_gc_controller;
#[cfg(feature = "full-service")]
pub mod oci_http;
#[cfg(feature = "full-service")]
pub mod oci_inventory_controller;
#[cfg(feature = "full-service")]
pub mod placement_read;
#[cfg(not(feature = "full-service"))]
pub mod placement_read {
    //! Failover read-error classification shared with lean hybrid Worker
    //! builds.

    pub use crate::hybrid_helpers::{
        ClassifiedReadError, ReadFailureClass, classify_read_error, http_status_read_error,
        retryable_read_error, terminal_read_error,
    };
}
#[cfg(feature = "full-service")]
pub mod placement_scan;
#[cfg(feature = "full-service")]
pub mod ratelimit;
#[cfg(feature = "full-service")]
pub mod registry_delete_controller;
#[cfg(feature = "full-service")]
pub mod reindex;
#[cfg(feature = "full-service")]
pub mod release_receipt_signer;
#[cfg(feature = "full-service")]
pub mod retention_prune;
#[cfg(feature = "full-service")]
pub mod robots;
#[cfg(feature = "full-service")]
pub mod service;
#[cfg(not(feature = "full-service"))]
pub mod service {
    //! Stateless publication/range/SHA-256 helpers shared with lean hybrid
    //! Worker builds.

    pub use crate::hybrid_helpers::{
        advance_multipart_sha256, parse_byte_range,
        verify_registry_publication_object_bytes_checked as verify_registry_publication_object_bytes,
    };
}
#[cfg(feature = "full-service")]
pub mod signing;
#[cfg(feature = "full-service")]
pub mod storage_credential;
#[cfg(feature = "full-service")]
pub mod topology_probe;
#[cfg(feature = "full-service")]
pub mod web;
#[cfg(not(feature = "full-service"))]
pub mod web {
    //! Compile-time console asset version shared with lean hybrid Worker
    //! builds.

    /// Static-asset identity helpers for edge `[assets]` delivery.
    pub mod assets {
        /// Returns the compile-time 8-character content identity used in every
        /// console asset filename.
        #[must_use]
        pub fn asset_version() -> &'static str {
            env!("AOS_HUB_ASSET_VERSION")
        }
    }
}
#[cfg(feature = "full-service")]
pub mod webhook;

#[cfg(all(test, not(target_arch = "wasm32"), feature = "full-service"))]
mod oci_recovery_tests;

#[cfg(feature = "full-service")]
pub mod direct_upload;
#[cfg(feature = "full-service")]
pub mod direct_upload_reaper;
