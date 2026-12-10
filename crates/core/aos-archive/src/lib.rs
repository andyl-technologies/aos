//! Bounded streaming decompression codecs, deterministic tar builders, and
//! safe tar archive extraction.
//!
//! This crate centralizes archive and compression handling across the AOS
//! workspace so untrusted inputs always pass through explicit output caps,
//! optional trailing-data checks, liblzma decoder memory limits, and safe path
//! validation:
//!
//! - [`codec`] provides [`Codec`], [`DecodeLimits`], [`ArchiveError`],
//!   [`BoundedDecoder`], [`open_decoder`], [`decompress_to_vec`],
//!   [`decompress_to_writer`], [`hash_decompressed`], and (with the `zstd`
//!   feature) [`decompress_zstd_with_dictionary`].
//! - [`tar`] (behind the `tar` feature) provides [`DeterministicTarBuilder`],
//!   [`SafeTarOptions`], [`ExtractStats`], [`extract_tar_safe`], and
//!   [`validate_relative_path`].
//!
//! # Features
//!
//! Codecs and tar support are opt-in so portable WebAssembly crates can use the
//! base crate and `flate2` without pulling native C libraries:
//!
//! - `flate2`: pure-Rust gzip, multi-member gzip, and zlib decoding (WASM-safe).
//! - `zstd`: Zstandard streaming decoding, including dictionary support (native).
//! - `xz`: XZ / LZMA2 streaming decoding with concatenated-stream support and
//!   liblzma memory bounds (native).
//! - `all-codecs`: enables `flate2`, `zstd`, and `xz`.
//! - `tar`: deterministic tar building (including atomic publication via
//!   [`aos_fs::StagedFile`]) and hardened tar extraction (native).

#![forbid(unsafe_code)]

pub mod codec;
#[cfg(feature = "tar")]
pub mod tar;

#[cfg(feature = "zstd")]
pub use codec::decompress_zstd_with_dictionary;
pub use codec::{
    ArchiveError, BoundedDecoder, Codec, DEFAULT_XZ_DECODER_MEMORY_BYTES, DecodeLimits,
    decompress_to_vec, decompress_to_writer, hash_decompressed, open_decoder,
};
#[cfg(feature = "tar")]
pub use tar::{
    DEFAULT_TAR_MTIME, DeterministicTarBuilder, ExtractStats, SafeTarOptions, extract_tar_safe,
    validate_relative_path,
};
