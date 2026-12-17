//! Asynchronous host content cache daemon (`terrane-cached`) for Terrane.
//!
//! Manages verified chunk storage under `chunks/`, durable leases under
//! `state/leases`, single-flight coalescing per chunk and sealed file, S3-FIFO
//! eviction with covered-chunk preference and open-handle draining protection,
//! two-phase deletion coordinated with `terrane-seal`, and `SCM_RIGHTS`
//! descriptor handover for local readers.
//!
//! # Module map
//!
//! - [`error`]: [`CacheDaemonError`] typed host-cache daemon failures.
//! - [`setup`]: root pre-start project-quota binding (`setup_domain_cache_root`)
//!   and directory layout initialization (`prepare_cache_directory_layout`).
//! - [`lease_store`]: durable canonical-CBOR persistence for `state/leases`.
//! - [`chunk_store`]: verified on-disk chunk storage, quarantine, and two-phase
//!   chunk deletion.
//! - [`singleflight`]: generic async single-flight request coalescer.
//! - [`sealer_client`]: typed client for `terrane-seal` over Unix sockets.
//! - [`daemon`]: [`HostCacheDaemon`], [`HostCacheConfig`], [`HostClock`], and
//!   [`UpstreamFetcher`].
//! - [`server`]: async `tokio::net::UnixStream` IPC server with `SCM_RIGHTS`
//!   and automatic per-connection handle cleanup on EOF.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod chunk_store;
pub mod daemon;
pub mod error;
pub mod evict;
pub mod lease_store;
pub mod sealer_client;
pub mod server;
pub mod setup;
pub mod singleflight;

pub use daemon::{
    BoottimeClock, CacheStats, HostCacheConfig, HostCacheDaemon, HostClock, MAX_READ_RANGE_LEN,
    ManualHostClock, SealedInfo, TieredUpstreamFetcher, UpstreamFetcher,
};
pub use error::CacheDaemonError;
pub use evict::{EvictionPlan, IndexedQueues};
pub use sealer_client::SealerClient;
pub use server::{
    MAX_CONCURRENT_CONNECTIONS, serve_connection, serve_connection_for_uids, serve_listener,
    serve_listener_for_uids, serve_listener_for_uids_until,
};
pub use setup::{
    CacheDirOwnership, DomainCacheSetupConfig, prepare_cache_directory_layout,
    prepare_cache_directory_layout_with_ownership, setup_domain_cache_root,
};
