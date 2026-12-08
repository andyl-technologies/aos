//! Protocol surfaces over Terrane trees: Nix binary cache, REAPI v2,
//! OCI Distribution Spec v1.1, and GitHub Actions Cache v2.
//!
//! Every surface projects one canonical Terrane [`terrane_core::tree::Node`]
//! into foreign protocol semantics without duplicating blob storage, enforces
//! its surface invariants on every commit, and integrates with
//! [`terrane_cache_core`] retention.
//!
//! # Module map
//!
//! - [`nix`]: Nix binary-cache surface and HTTP staging state machine with
//!   secondary `nar_hash -> store_path` indexing, signature unioning, and
//!   compressed NAR ingestion (`Terrane.Nix.Cache`, `Terrane.Nix.Serve`).
//! - [`reapi`]: REAPI v2 CAS + Action Cache surface with SHA-256 and BLAKE3
//!   algorithm namespacing, `GetCapabilities`, `instance_name` routing,
//!   transitive `Tree`/`Directory` output checking, and retention
//!   (`Terrane.Cache.Reapi`, `Terrane.Cache.Retention.Reapi`).
//! - [`oci`]: OCI Distribution Spec v1.1 registry surface with 6-directory
//!   canonical repository layout, image indexes, persisted `Content-Type`,
//!   `subject` referrers, mount upload fallback, and 3-rank retention
//!   (`Terrane.Cache.Oci`, `Terrane.Cache.Retention.Oci`).
//! - [`actions`]: GitHub Actions Cache v2 surface with case-insensitive key
//!   normalization, prefix-free 200-byte chunked path escaping, out-of-order
//!   block-addressed upload staging, and retention
//!   (`Terrane.Cache.Actions`, `Terrane.Cache.Retention.Actions`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod actions;
pub mod nix;
pub mod oci;
pub mod reapi;
pub mod reapi_proto;
