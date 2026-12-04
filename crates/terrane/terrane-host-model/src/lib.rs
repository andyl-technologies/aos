//! Pure specification models for the Terrane host cache and sealer.
//!
//! This crate performs no filesystem or network I/O and contains no `unsafe`
//! code. Every module mirrors its corresponding Lean 4 specification under
//! `formal/terrane/Terrane/Host/`:
//!
//! - [`error`]: [`HostModelError`] for validated path and quota errors.
//! - [`seal`]: directory layout constants, validated 64-hex path helpers, and
//!   the 9-step sealing state machine (`Terrane.Host.Seal`).
//! - [`cache`]: quota ledger, leases, quarantine, and two-phase delete
//!   semantics (`Terrane.Host.Cache`).
//! - [`evict`]: S3-FIFO eviction with pinned-queue fallback, covered-chunk
//!   preference, and bounded reserve-evicting (`Terrane.Host.Evict`).
//! - [`recover`]: fast O(N) metadata startup recovery, full content-measuring
//!   audit, and cache recovery (`Terrane.Host.Recover`).
//! - [`system`]: joined sealer/cache system state, open-handle draining,
//!   immediate reclamation, project-quota calculations, and IPC verb catalogs
//!   (`Terrane.Host.System`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod cache;
pub mod error;
pub mod evict;
pub mod recover;
pub mod seal;
pub mod system;

pub use error::HostModelError;
