//! Unprivileged, synchronous, network-less file sealer for Terrane host caches.
//!
//! `terrane-seal` is the sole writer of `staging/`, `sealed/`, and `pending/`
//! under a per-domain host cache root. It carries zero network, HTTP, TLS, or
//! async-runtime dependencies and enforces the exact 9-step sealing procedure
//! from `Terrane.Host.Seal` using pinned `*at` directory descriptors and Linux
//! fs-verity (`aos-linux-fsverity`).
//!
//! # Module map
//!
//! - [`error`]: [`SealError`] typed sealer failures.
//! - [`sealer`]: [`SealerDir`], [`Sealer`], [`SealOutcome`],
//!   [`RecoveryReport`], and [`RemovedItem`].
//! - [`server`]: synchronous `AF_UNIX` IPC server with `SO_PEERCRED` UID
//!   enforcement.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod error;
pub mod sealer;
pub mod server;

pub use error::SealError;
pub use sealer::{
    MAX_RECOVER_PAGE_LIMIT, RecoveryReport, RemovedItem, SealOutcome, Sealer, SealerDir,
};
pub use server::{serve_connection, serve_connection_until, serve_listener, serve_listener_until};
