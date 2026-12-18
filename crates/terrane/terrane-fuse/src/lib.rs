//! Read-only Linux FUSE 7.40 server over validated Terrane structural indexes
//! (`Terrane.Fuse`, `Terrane.Fuse.Theorems`).
//!
//! `terrane-fuse` is privilege-isolated by construction: it depends on neither
//! networking, authorization tokens, object stores, nor sealers. Every metadata
//! reply is answered directly from a validated structural index, and non-empty
//! file descriptors are obtained from `terrane-cached` over Unix-domain-socket
//! IPC via `terrane-sdk`'s network-less `host-cache` and `index` modules under
//! the mount's lease.
//!
//! # Module map
//!
//! - [`error`]: [`FuseError`] for index loading, protocol framing, passthrough
//!   ioctls, and host-cache IPC errors.
//! - [`state`]: pure FUSE request state machine matching `Terrane.Fuse.step`
//!   (per-inode `nlookup`, per-inode refcounted passthrough [`Backing`],
//!   [`Handle::EmptyFile`], `FUSE_DESTROY`, and `READDIRPLUS` sentinel rules).
//! - [`protocol`]: pure-Rust Linux FUSE 7.40 `/dev/fuse` wire framing (zero
//!   `libfuse` C dependency).
//! - [`passthrough`]: narrow `FUSE_DEV_IOC_BACKING_OPEN` /
//!   `FUSE_DEV_IOC_BACKING_CLOSE` ioctl wrappers.
//! - [`server`]: multi-threaded `/dev/fuse` worker server backed by
//!   `terrane_sdk::index::LoadedIndex` and `terrane_sdk::host_cache::HostCacheOps`,
//!   releasing the connection lock around every blocking IPC RPC.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod error;
pub mod passthrough;
pub mod protocol;
pub mod server;
pub mod state;

pub use error::FuseError;
pub use state::{
    Backing, Dirent, DrainedState, FuseConfig, FuseEnv, FuseState, Handle, MAX_STACK_DEPTH, Reply,
    Request, Statfs, TIMEOUT_UNLIMITED_SECS, Timeout, WriteOp, apply_config_attr, dirent_cost,
    dirent_plus_cost, step, timeout,
};
