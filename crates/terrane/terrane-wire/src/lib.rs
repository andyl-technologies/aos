//! Unified 15-route HTTP wire protocol, status/error codecs, canonical bodies,
//! pure gateway state machine, and stateless edge reader semantics for Terrane.
//!
//! This crate is WebAssembly-clean (depending on `terrane-pack` without its
//! native `zstd` feature and on pure `terrane-catalog`) and performs no network,
//! filesystem, or wall-clock I/O.
//!
//! # Module map
//!
//! - [`error`]: [`WireError`] for CBOR, authz, catalog, schema, bitmap, and status errors.
//! - [`errors`]: closed 14-variant [`Outcome`], bijective [`OutcomeKind`],
//!   Linux [`Errno`], [`Finding`], and client [`Advice`] (`Terrane.Wire.Errors`).
//! - [`route`]: [`Method`], unified 15-variant [`Route`], strict percent-encoding,
//!   raw-target parsing, [`Condition`], [`valid_catalog_key`], and [`ByteRange`]
//!   (`Terrane.Wire`).
//! - [`body`]: canonical CBOR codecs for `has` (plus LSB-first packed bitmaps),
//!   `presign`, `CatalogRow`, `CatalogVariantRow`, `catalogScan`, `ManifestSummary`,
//!   `recallRequest`, `Selector` / `Terrane-Selector`, `walPackPutResponse`, and
//!   `walHead` (`Terrane.Wire.Body`).
//! - [`gateway`]: pure [`DomainCatalog`], [`FoundPack`], [`GatewayShelf`],
//!   [`GatewayStore`], [`GatewayState`], [`GatewayReader`], [`GatewayConfig`],
//!   6 immutable [`Effect`]s, 3 [`StoreOperation`]s, and [`gateway::handle`]
//!   (`Terrane.Wire.Gateway`).
//! - [`edge`]: pure stateless 6-route [`edge::is_served`],
//!   [`edge::cache_control_header`], and zero-trust Hotcache [`edge::handle`]
//!   (`Terrane.Edge`).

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
    CatalogRow, CatalogVariantRow, MAX_SELECTOR_HEADER_CHARS, ManifestSummary, PresignLink,
    PresignRange, SELECTOR_HEADER, decode_catalog_row, decode_catalog_scan,
    decode_catalog_variants, decode_has_request, decode_has_response, decode_manifest_summary,
    decode_presign_request, decode_presign_response, decode_recall_request, decode_selector,
    decode_wal_head, decode_wal_pack_put_response, encode_catalog_row, encode_catalog_scan,
    encode_catalog_variants, encode_has_request, encode_has_response, encode_manifest_summary,
    encode_presign_request, encode_presign_response, encode_recall_request, encode_selector,
    encode_selector_header, encode_wal_head, encode_wal_pack_put_response, pack_bitmap,
    parse_selector_header_value, unpack_bitmap,
};
pub use error::WireError;
pub use errors::{Advice, Errno, Finding, Outcome, OutcomeKind, advice};
pub use gateway::{
    DEFAULT_PACK_NONCE, DomainCatalog, Effect, FoundPack, GatewayBody, GatewayConfig,
    GatewayReader, GatewayRequest, GatewayResponse, GatewayResult, GatewayShelf, GatewayState,
    GatewayStore, PRESIGN_LIFETIME_SECS, StoreOperation, handle_with_replay_tracker, pack_size_of,
    read_through_on_miss, serve_catalog_manifest, serve_read, valid_byte_range,
    valid_presign_range, verify_credentials,
};
pub use route::{
    ALL_VARIANTS_QUERY, ByteRange, Collection, Condition, ID_TEXT_LENGTH, Method, Route,
    cut_target, decode_component, parse_decimal, parse_path, pct_decode, pct_encode, render_path,
    valid_catalog_key,
};
