//! Daemon configuration schema, validator, and strict JSON/TOML parsers for
//! Terrane (`Terrane.Config`).
//!
//! Every Terrane daemon (`terraned`, `terrane-gc`, `terrane-cached`,
//! `terrane-seal`, `terrane-fuse`) reads one configuration file and runs
//! [`problems`] before opening stores or sockets. Any problem refuses startup.
//!
//! # Module map
//!
//! - [`values`]: shared CLI/config value types and parsers ([`Rev`], [`View`],
//!   [`StoreUrl`], [`Failure`], [`parse_view`], [`parse_store_url`],
//!   [`parse_domain`], [`is_absolute_path`]).
//! - [`schema`]: [`Config`], [`Tier`], [`StoreKind`], [`CacheConfig`],
//!   [`DomainCache`], [`GatewayListen`], [`SurfaceKind`], [`ReaderMode`],
//!   [`WriterMode`], [`Exposure`], [`Timing`], [`Problem`], and [`problems`].
//! - [`parse`]: strict unknown-key-rejecting [`parse_config_json`] and
//!   [`parse_config_toml`], plus [`ConfigParseError`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod parse;
pub mod schema;
pub mod values;

pub use parse::{ConfigParseError, parse_config_json, parse_config_toml, unknown_config_key};
pub use schema::{
    CacheConfig, Config, DEFAULT_MAX_PACK, DEFAULT_STAGING_AGE, DomainCache, Exposure,
    GatewayListen, Problem, ReaderMode, StoreKind, SurfaceKind, Tier, Timing, WriterMode,
    cache_problems, domain_caches_problems, exposure_problems, gateway_problems, ipc_dir_problems,
    issuer_problems, problems, retention_problems, tier_problems, timing_problems,
};
pub use values::{
    Failure, Rev, StoreUrl, View, clean_parts, is_absolute_path, is_host_char, parse_commit,
    parse_domain, parse_number, parse_ref, parse_rev, parse_store_url, parse_tree_path, parse_view,
};
