//! Pack framing, sibling pack indexes, and hardened pack verification for Terrane.
//!
//! Implements `Terrane.Format.Pack` and `Terrane.Format.PackIndex`. When built
//! with `--no-default-features` (disabling the optional native `zstd` feature),
//! the crate compiles cleanly to `wasm32-unknown-unknown` for read-only edge
//! gateways (`terrane-edge`).
//!
//! # Module map
//!
//! - [`pack`]: pack header/frame layout, [`PackFlag`], [`PackCodec`], [`PackBody`],
//!   [`PackBuilder`], [`PackScanner`], [`PackRefusal`], and per-kind decoded size caps.
//! - [`index`]: sibling [`PackIndex`] / [`IndexRow`] encoding and strict decoding,
//!   binary-search lookup, and ranged frame extraction.
//! - [`verify`]: [`ZstdCodec`] trait, [`IdentityCodec`] (for formal vector replay),
//!   hardened RFC 8878 `HardenedZstdCodec` (under feature `zstd`), and [`PackVerifier`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod index;
pub mod pack;
pub mod verify;

pub use index::{
    INDEX_HEADER_SIZE, INDEX_MAGIC, INDEX_ROW_SIZE, IndexRow, PackIndex, decode_index,
    encode_index, extract, extract_frame, index_for, index_for_pack_id, index_for_pack_id_borrowed,
    index_of, range, span,
};
pub use pack::{
    BorrowedFrame, FRAME_HEADER_SIZE, MAX_ZSTD_WINDOW_LOG, PACK_HEADER_SIZE, PACK_MAGIC,
    PACK_SIZE_LIMIT, PackBody, PackBuilder, PackCodec, PackFlag, PackRefusal, PackScanner, SEAL_AT,
    build_pack, close_pack, flag_of_bodies, is_full, kind_byte, kind_from_byte, max_decompressed,
    storable, stored_size, well_formed_bodies,
};
#[cfg(feature = "zstd")]
pub use verify::HardenedZstdCodec;
pub use verify::{IdentityCodec, PackVerifier, ZstdCodec, ZstdError};
