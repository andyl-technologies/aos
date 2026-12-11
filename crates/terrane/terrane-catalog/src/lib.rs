//! Writer-scoped WAL, L1 labeled multimap, provenance label router, Nix and
//! REAPI v2 catalog surfaces, and cross-domain promotion for Terrane.
//!
//! This crate is WebAssembly-clean and performs no filesystem, network, or
//! wall-clock I/O; callers pass timestamps and storage lookups explicitly.
//! Every module mirrors its Lean 4 formal specification under
//! `formal/terrane/Terrane/`.
//!
//! # Architecture
//!
//! ```text
//! L0 Writer WAL (<domain>/wal/<writer>/<seq>.wal)
//!        |  pull validation, RFC 6962 Merkle root, hash-chain scan
//!        v
//! L1 Labeled Multimap (entries\0<ns>\0<key>\0<variant_id> + Hotcache + chained Manifests)
//!        |  deny-overrides recalls, quorum endorsements, split miss/recall tier barriers
//!        v
//! Provenance Router  --->  Nix Multi-Realization Catalog (content-pinned closures -> virtual /nix/store)
//!                    --->  REAPI v2 Catalog (CAS + ActionCache + dependency-ranked retention)
//!                    --->  Cross-Domain Promotion (private/<name> -> public, zero recall laundering)
//! ```
//!
//! # Module map
//!
//! - [`wal`]: writer-scoped WAL keys, RFC 6962 segment Merkle roots, Ed25519
//!   signed segments, pull budgets, watermark attribution, and gap/equivocation
//!   chain scanning (`Terrane.Wal.*`).
//! - [`multimap`]: order-isomorphic `0x00`-delimited primary and selective
//!   secondary keys, semilattice entry merging, chained L1 manifests, external
//!   content-addressed hotcaches with Bloom filters, lock-free LRU access
//!   touches, and compaction retention planning (`Terrane.Multimap.*`).
//! - [`provenance`]: disjoint Biscuit-style trust scopes (`origin.*`,
//!   `endorsed.*`, `local.*`), digest-bound quorum endorsements, recall sets
//!   with anti-resurrection pruning, authenticated snapshot/timestamp freshness,
//!   and split-barrier tier routing (`Terrane.Provenance.*`).
//! - [`nix_catalog`]: content-pinned Nix store path realizations, mix-and-match
//!   and cycle-detecting closure canonicalization, and canonical virtual
//!   `/nix/store` tree projection (`Terrane.Nix.Catalog`).
//! - [`reapi_catalog`]: unified REAPI v2 CAS and ActionCache catalog state,
//!   fail-closed transitive directory tree expansion, authorized selection, and
//!   dependency-ranked compaction retention (`Terrane.Cache.Reapi`).
//! - [`promote`]: cross-domain catalog promotion validation and application
//!   enforcing domain isolation, complete closure copying, authentic promoter
//!   provenance, and zero recall laundering (`Terrane.Domains.CatalogPromote`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use thiserror::Error;

pub mod multimap;
pub mod nix_catalog;
pub mod promote;
pub mod provenance;
pub mod reapi_catalog;
pub mod wal;

pub(crate) mod serde_digest {
    use serde::{Deserialize, Deserializer, Serializer};
    use terrane_core::base::Digest;

    pub fn serialize<S: Serializer>(digest: &Digest, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&digest.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Digest, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<Digest>().map_err(serde::de::Error::custom)
    }
}

pub use multimap::{
    AccessTouch, EntryValue, Hotcache, Manifest, MultimapRecord, MultimapState, NS_ACCESS,
    NsRetention, RecordKey, RetentionPlan, RetentionPolicy, ZoneShardMeta, merge_entry,
    plan_compaction_retention, valid_catalog_namespace,
};
pub use nix_catalog::{
    ClosureError, NS_NIX, NixBinding, authorized_canonicalize_closure, build_virtual_store_tree,
    canonicalize_closure, nix_binding_metadata_digest, select_binding,
};
pub use promote::{
    PromotionContext, PromotionError, PromotionOutput, PromotionRequest, compute_closure_digest,
    promote_apply, validate_promotion,
};
pub use provenance::{
    DigestTarget, DrainState, Endorsement, FreshnessMode, Label, QuorumPolicy, RecallEntry,
    RecallSet, RecallTarget, RouterEnv, SelectionOutcome, SelectionTier, Selector, Snapshot,
    Timestamp, TrustScope, Variant, authorized_select, select,
};
pub use reapi_catalog::{
    ActionOutputs, BlobDigest, DigestAlg, NS_REAPI_AC, NS_REAPI_CAS, ReapiActionRecord,
    ReapiCatalogState, ReapiError, action_key, authorized_select_action_result_transitive,
    expand_trees_checked, reapi_retention_policy,
};
pub use wal::{
    AttributedEntry, CATALOG_ID_BYTES, ChainCorruption, EntryKind, GENESIS_HASH,
    MAX_ATTEST_SKEW_SECS, MAX_DELTA_PACKS, MAX_DEPTH, MAX_ENTRIES, MAX_SEGMENT_BYTES, MicroBatch,
    OverlayResult, PullBudget, PulledSegment, PulledSlot, SegmentHeader, SignedSegment, WalEntry,
    WalKey, Watermark, effective_attested_at, scan_writer_chain, scan_writer_slots,
    segment_merkle_root, validate_pulled_segment,
};

/// Errors produced by Terrane catalog encoding, validation, routing, and
/// promotion operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CatalogError {
    /// Underlying canonical CBOR encoding or decoding failure.
    #[error("canonical CBOR error: {0}")]
    Cbor(#[from] terrane_cbor::CborError),

    /// Underlying Terrane wire format or domain error.
    #[error("format error: {0}")]
    Format(#[from] terrane_format::FormatError),

    /// Underlying capability token or authorization codec error.
    #[error("authorization codec error: {0}")]
    Authz(#[from] terrane_authz::AuthzError),

    /// A WAL object-store key failed grammar or canonicality validation.
    #[error("invalid WAL key: {reason}")]
    InvalidWalKey {
        /// Human-readable reason the WAL key was refused.
        reason: &'static str,
    },

    /// A catalog namespace violated `valid_catalog_namespace`.
    #[error("invalid catalog namespace: {reason}")]
    InvalidNamespace {
        /// Human-readable reason the namespace was refused.
        reason: &'static str,
    },

    /// A writer identifier violated `valid_writer_name`.
    #[error("invalid writer identifier: {reason}")]
    InvalidWriterId {
        /// Human-readable reason the writer identifier was refused.
        reason: &'static str,
    },

    /// A provenance label violated scope prefix or byte constraints.
    #[error("invalid provenance label: {reason}")]
    InvalidLabel {
        /// Human-readable reason the label was refused.
        reason: &'static str,
    },

    /// A WAL segment exceeded pull-validation resource or DoS limits.
    #[error("pull budget exceeded: {reason}")]
    BudgetExceeded {
        /// Human-readable description of the exceeded limit.
        reason: &'static str,
    },

    /// An Ed25519 signature or signing key failed cryptographic checks.
    #[error("invalid signature: {reason}")]
    InvalidSignature {
        /// Human-readable reason verification or signing failed.
        reason: &'static str,
    },

    /// A WAL segment failed structural or semantic validation.
    #[error("invalid WAL segment: {reason}")]
    InvalidSegment {
        /// Human-readable reason the segment was refused.
        reason: &'static str,
    },

    /// A multimap record or merge violated key or payload compatibility rules.
    #[error("invalid multimap record: {reason}")]
    InvalidRecord {
        /// Human-readable reason the record was refused.
        reason: &'static str,
    },

    /// An L1 manifest failed structural, chain-link, or encoding validation.
    #[error("invalid L1 manifest: {reason}")]
    InvalidManifest {
        /// Human-readable reason the manifest was refused.
        reason: &'static str,
    },

    /// A hotcache or external shard failed integrity verification.
    #[error("invalid hotcache or shard: {reason}")]
    InvalidHotcache {
        /// Human-readable reason the hotcache check failed.
        reason: &'static str,
    },

    /// A positive endorsement failed well-formedness or decoding checks.
    #[error("invalid endorsement: {reason}")]
    InvalidEndorsement {
        /// Human-readable reason the endorsement was refused.
        reason: &'static str,
    },

    /// An authenticated snapshot or timestamp failed well-formedness checks.
    #[error("invalid snapshot or timestamp: {reason}")]
    InvalidFreshnessRecord {
        /// Human-readable reason the record was refused.
        reason: &'static str,
    },

    /// A digest string or byte slice failed format validation.
    #[error("invalid digest: {reason}")]
    InvalidDigest {
        /// Human-readable reason the digest was refused.
        reason: &'static str,
    },

    /// An operation failed authorization checks.
    #[error("unauthorized: {reason}")]
    Unauthorized {
        /// Human-readable reason authorization was refused.
        reason: &'static str,
    },

    /// Nix closure canonicalization failed.
    #[error("Nix closure error: {0}")]
    Closure(#[from] nix_catalog::ClosureError),

    /// REAPI catalog operation failed.
    #[error("REAPI catalog error: {0}")]
    Reapi(#[from] reapi_catalog::ReapiError),

    /// Cross-domain catalog promotion failed.
    #[error("promotion error: {0}")]
    Promotion(#[from] promote::PromotionError),
}

#[cfg(test)]
mod tests {
    use terrane_core::base::Digest;

    use super::*;

    #[test]
    fn serde_json_roundtrip_core_catalog_types() {
        let wm = Watermark {
            seq: 42,
            wal_hash: Digest::new([0xAB; 32]),
        };
        let Ok(wm_json) = serde_json::to_string(&wm) else {
            panic!("serialize watermark");
        };
        assert_eq!(serde_json::from_str::<Watermark>(&wm_json).ok(), Some(wm));

        let rk = RecordKey {
            ns: b"nix".to_vec(),
            key: b"hello".to_vec(),
            variant_id: Digest::new([0xCD; 32]),
        };
        let Ok(rk_json) = serde_json::to_string(&rk) else {
            panic!("serialize record key");
        };
        assert_eq!(serde_json::from_str::<RecordKey>(&rk_json).ok(), Some(rk));

        let mode = FreshnessMode::Strict { max_age_secs: 60 };
        let Ok(mode_json) = serde_json::to_string(&mode) else {
            panic!("serialize freshness mode");
        };
        assert_eq!(
            serde_json::from_str::<FreshnessMode>(&mode_json).ok(),
            Some(mode)
        );

        let dig = BlobDigest::of(DigestAlg::Sha256, b"payload");
        let Ok(dig_json) = serde_json::to_string(&dig) else {
            panic!("serialize blob digest");
        };
        assert_eq!(
            serde_json::from_str::<BlobDigest>(&dig_json).ok(),
            Some(dig)
        );
    }
}
