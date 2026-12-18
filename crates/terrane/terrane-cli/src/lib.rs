//! Terrane client command-line parser, mode-`0600` token bundle codec, and
//! command runner (`Terrane.Cli`).
//!
//! # Module map
//!
//! - [`parser`]: exact hand-written command-line parser matching `Terrane.Cli`
//!   verbatim (full-word 1/2-word command dispatch, long flags only, `--`
//!   terminator, kind validation, cross-flag token bounds, required flags, and
//!   exit statuses `2..=7`).
//! - [`token_bundle`]: canonical CBOR `[token_cbor_bytes, holder_privkey_32B]`
//!   bundle codec with strict `0600` file permission enforcement.
//! - [`exec`]: full production execution engine for all 29 `terrane` commands
//!   against `file://`, `s3://`, `gs://`, and `https://` stores, backed by
//!   `terrane-sdk` for normal user commands and isolated admin/mount/offline
//!   subsystems for privileged operations.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod exec;
pub mod parser;
pub mod token_bundle;

pub use exec::{CliError, ExecOptions, execute, execute_with_options};

pub use parser::{
    ArgSpec, Arity, COMMANDS, CommandSpec, Failure, FlagSpec, GLOBAL_FLAGS, Invocation, Kind,
    MAX_SELECTOR_SPEC_BYTES, ParseError, Rev, StoreUrl, View, accepts, choose, parse, parse_claim,
    parse_commit, parse_digest, parse_domain, parse_freshness, parse_grant, parse_number,
    parse_pattern, parse_policy, parse_provenance, parse_ref, parse_rev, parse_selector,
    parse_selector_spec, parse_store_url, parse_tree_path, parse_verb, parse_view,
};
pub use token_bundle::{
    BundleError, HOLDER_PRIVKEY_LEN, TokenBundle, decode_token_bundle, encode_token_bundle,
    read_token_bundle, write_token_bundle,
};
