//! HTTP wire protocol, status/error codecs, canonical bodies, pure gateway
//! state machine, and stateless edge reader semantics for Terrane.
//!
//! This crate is WebAssembly-clean (depending on `terrane-pack` without its
//! native `zstd` feature) and performs no network, filesystem, or wall-clock I/O.
//!
//! # Module map
//!
//! - [`error`]: [`WireError`] for CBOR, schema, bitmap, and status errors.
//! - [`errors`]: closed 15-variant [`Outcome`], bijective [`OutcomeKind`],
//!   Linux [`Errno`], [`Finding`], and client [`Advice`] (`Terrane.Wire.Errors`).
//! - [`route`]: [`Method`], 10-variant [`Route`], strict percent-encoding,
//!   raw-target parsing, [`Condition`], and [`ByteRange`] (`Terrane.Wire`).
//! - [`body`]: canonical CBOR codecs for `has` (plus LSB-first packed bitmaps),
//!   `presign`, `ref_list`, `ref_get`/`ref_put`, and `log` (`Terrane.Wire.Body`).
//! - [`gateway`]: pure [`GatewayConfig`], [`GatewayStore`], [`GatewayState`],
//!   [`Effect`], [`StoreOperation`], and [`gateway::handle`]
//!   (`Terrane.Wire.Gateway`).
//! - [`edge`]: pure stateless [`edge::is_served`] (excluding `has`),
//!   [`edge::cache_control_header`], and [`edge::handle`] (`Terrane.Edge`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod body;
pub mod edge;
pub mod error;
pub mod errors;
pub mod gateway;
pub mod route;

pub use body::{
    PresignLink, PresignRange, RefListingRow, decode_has_request, decode_has_response,
    decode_log_response, decode_presign_request, decode_presign_response, decode_ref_body,
    decode_ref_listing, encode_has_request, encode_has_response, encode_log_response,
    encode_presign_request, encode_presign_response, encode_ref_body, encode_ref_listing,
    pack_bitmap, unpack_bitmap,
};
pub use error::WireError;
pub use errors::{Advice, Errno, Finding, Outcome, OutcomeKind, advice};
pub use gateway::{
    CollectTiming, DEFAULT_PACK_NONCE, Effect, GatewayBody, GatewayConfig, GatewayReader,
    GatewayRequest, GatewayResponse, GatewayResult, GatewayShelf, GatewayState, GatewayStore,
    PRESIGN_LIFETIME_SECS, StoreOperation,
};
pub use route::{
    ByteRange, Collection, Condition, ID_TEXT_LENGTH, Method, Route, cut_target, decode_component,
    format_etag, parse_decimal, parse_etag, parse_path, pct_decode, pct_encode, ref_path,
    render_path, write_verb,
};
