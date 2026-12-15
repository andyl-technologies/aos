//! Strict deterministic 5-type CBOR codec for Terrane objects.
//!
//! Every structured object Terrane stores or signs (manifests, tree nodes,
//! commits, pack indexes, tokens, and ref records) is encoded as one
//! [`CborValue`] written in the canonical CBOR subset specified by
//! `Terrane.Cbor`.
//!
//! # Wire format
//!
//! Only five CBOR major types exist in this encoding:
//!
//! ```text
//! head:   one byte `(major << 5) | info`, followed by big-endian argument bytes
//!         argument < 24           info = argument     0 extra bytes
//!         argument < 2^8          info = 24           1 byte
//!         argument < 2^16         info = 25           2 bytes
//!         argument < 2^32         info = 26           4 bytes
//!         argument < 2^64         info = 27           8 bytes
//!
//! Uint(n)         major 0, argument n
//! Bytes(b)        major 2, argument = b.len(), then b
//! Text(b)         major 3, argument = b.len(), then valid UTF-8 bytes (RFC 8949)
//! Array(items)    major 4, argument = items.len(), then each item
//! Map(entries)    major 5, argument = entries.len(), then uint key + value pairs
//!                 with keys strictly ascending
//! ```
//!
//! Major types 1 (negative integers), 6 (tags), and 7 (simple values/floats),
//! indefinite lengths (`info >= 28`), non-minimal integer encodings, non-uint
//! or non-ascending map keys, and trailing bytes are all rejected.
//!
//! # Module map
//!
//! - [`error`]: [`CborError`] describing every encoding and decoding refusal.
//! - [`value`]: [`CborValue`] and helpers including [`CborValue::read_utf8_text`].
//! - [`mod@encode`]: streaming [`Encoder`] and [`encode()`] for canonical output.
//! - [`mod@decode`]: hardened iterative [`decode()`] and [`decode_with_max_depth`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod decode;
pub mod encode;
pub mod error;
pub mod value;

pub use decode::{DEFAULT_MAX_DEPTH, Decoder, MAX_CBOR_DEPTH, decode, decode_with_max_depth};
pub use encode::{Encoder, encode};
pub use error::CborError;
pub use value::CborValue;
