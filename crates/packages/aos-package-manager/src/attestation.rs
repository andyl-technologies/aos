//! TPM quote primitives and durable publication for native package generations.
//!
//! [`native`] binds checked profile generations to immutable evaluation inputs,
//! their original release or image admission, and independently measured image
//! expectations. Shared quote primitives and PCR replay helpers live in
//! [`aos_package_attestation::primitives`] and are re-exported here for callers.

pub mod native;
pub(crate) mod native_cli;

pub use aos_package_attestation::primitives::{
    QUOTE_STATUS_QUOTED, QUOTE_STATUS_UNQUOTED, QuoteChecker, QuotedPcrs,
};
pub(crate) use aos_package_attestation::primitives::{
    EmbeddedQuote, ct_eq, expected_app_pcr_after, generation_quote_status, is_verity_roothash,
    read_hex, remove_file_durable_if_exists, remove_private_quote_dir_if_exists, strip_sha256,
    write_canonical_json_atomic,
};
