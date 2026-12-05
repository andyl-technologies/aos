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
//!   [`AuthzRequest`], and [`authorize`] (`Terrane.Authz`).
//! - [`token`]: canonical CBOR token/proof codecs, double-prefixed [`Token::id`],
//!   wire DoS bounds ([`within_limits`]), strict RFC 8032 Ed25519 verification
//!   ([`Ed25519TokenScheme`]), unpadded base64url, HTTP headers, and hardened
//!   [`ReplayCache`] (`Terrane.Format.Token`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod authz;
pub mod error;
pub mod pattern;
pub mod token;

pub use authz::{
    AuthzRequest, Block, Caveat, Grant, Link, Preimage, RootBlock, Scope, Token,
    TokenSignatureScheme, Verb, authorize, job_block, permits, ref_covered, verb_closure,
};
pub use error::AuthzError;
pub use pattern::{Pattern, Segment, join_components, split_components};
pub use token::{
    AUTHORIZATION_HEADER, AUTHORIZATION_SCHEME, BLOCK_DOMAIN, DEFAULT_MAX_REPLAY_ENTRIES,
    Ed25519TokenScheme, Envelope, KEY_SIZE, MAX_CAVEATS_PER_BLOCK, MAX_GRANTS_PER_BLOCK, MAX_LINKS,
    MAX_PATTERN_SEGMENTS, MAX_PROOF_HEADER_BYTES, MAX_TOKEN_BYTES, Message, NONCE_SIZE,
    PROOF_HEADER, Proof, REQUEST_DOMAIN, ROOT_DOMAIN, ReplayCache, SIGNATURE_SIZE, SKEW_SECONDS,
    WireScheme, attenuate_token_ed25519, base64url_decode, base64url_encode, decode_token,
    decode_token_within_limits, encode_authorization_header, encode_token, fresh,
    issue_token_ed25519, parse_authorization_header, parse_authorization_header_within_limits,
    sign_proof_ed25519, sized, token_valid, verify_ed25519_strict, well_formed, within_limits,
};
