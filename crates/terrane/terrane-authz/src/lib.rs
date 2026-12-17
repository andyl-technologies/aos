//! Ref-name patterns, attenuated capability tokens, proof-of-possession wire
//! codecs, and replay protection for Terrane.
//!
//! This crate is WebAssembly-clean and performs no filesystem, network, or
//! wall-clock I/O; callers supply `now: u64` explicitly.
//!
//! # Module map
//!
//! - [`error`]: [`AuthzError`] for CBOR, schema, UTF-8, base64url, and limit refusals.
//! - [`pattern`]: ref-name [`Pattern`] / [`Segment`] matching, parsing, and rendering
//!   (`Terrane.Authz.Pattern`).
//! - [`authz`]: [`Verb`], [`Grant`], [`Caveat`], [`Token`], [`Scope`],
//!   [`AuthzRequest`], [`WriterBinding`], [`authorize`], and [`authorize_catalog`]
//!   (`Terrane.Authz`).
//! - [`token`]: canonical CBOR token/proof/bundle codecs, double-prefixed
//!   [`Token::id`], wire DoS bounds ([`within_limits`]), strict RFC 8032 Ed25519
//!   verification ([`Ed25519TokenScheme`]), unpadded base64url, HTTP headers
//!   (`Authorization`, `Terrane-Proof`, `Terrane-Selector`), and hardened
//!   [`ReplayCache`] (`Terrane.Format.Token`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod authz;
pub mod error;
pub mod pattern;
pub mod token;

pub use authz::{
    AuthzRequest, Block, CATALOG_SPACE, Caveat, Grant, HEADS_SPACE, JOBS_SPACE, Link, Preimage,
    REFS_SPACE, RootBlock, Scope, TAGS_SPACE, Token, TokenSignatureScheme, Verb, WAL_REF_SPACE,
    WRITER_ID_CLAIM_KEY, WriterBinding, authorize, authorize_catalog, catalog_read_path,
    is_wal_path, is_wal_ref, job_block, permits, ref_covered, valid_writer_id, verb_closure,
    wal_job_block, wal_ref_path,
};
pub use error::AuthzError;
pub use pattern::{Pattern, Segment, join_components, split_components};
pub use token::{
    AUTHORIZATION_HEADER, AUTHORIZATION_SCHEME, BLOCK_DOMAIN, DEFAULT_MAX_REPLAY_ENTRIES,
    DEFAULT_SHARDED_REPLAY_ENTRIES, ENDORSED_KEY_PREFIX, Ed25519TokenScheme, Envelope, KEY_SIZE,
    MAX_CAVEATS_PER_BLOCK, MAX_CLAIMS, MAX_FUTURE_SKEW_SECS, MAX_GRANTS_PER_BLOCK, MAX_LINKS,
    MAX_PATTERN_SEGMENTS, MAX_PROOF_HEADER_BYTES, MAX_SELECTOR_BYTES, MAX_SELECTOR_HEADER_CHARS,
    MAX_TOKEN_BYTES, Message, NONCE_SIZE, ORIGIN_KEY_PREFIX, PROOF_HEADER, Proof,
    REPLAY_SHARD_COUNT, REQUEST_DOMAIN, ROOT_DOMAIN, ReplayCache, ReplayTracker, SELECTOR_HEADER,
    SIGNATURE_SIZE, SKEW_SECONDS, ShardedReplayCache, TokenBundle, WireScheme,
    attenuate_token_ed25519, base64url_decode, base64url_encode, claims_sorted, claims_valid,
    decode_token, decode_token_within_limits, encode_authorization_header,
    encode_selector_header_bytes, encode_token, fresh, fresh_with_future_skew, issue_token_ed25519,
    parse_authorization_header, parse_authorization_header_within_limits,
    parse_selector_header_bytes, provenance_key_valid, provenance_labels_valid, provenance_sorted,
    root_from_cbor_strict, sign_proof_ed25519, sized, token_valid, verify_ed25519_strict,
    well_formed, within_limits,
};
