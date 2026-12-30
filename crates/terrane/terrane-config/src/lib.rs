//! Daemon configuration schema, validator, and strict JSON/TOML parsers for
//! Terrane (`Terrane.Config`).
//!
//! Every Terrane daemon (`terraned`, `terrane-gc`, `terrane-compact`,
//! `terrane-cached`, `terrane-seal`, `terrane-fuse`) reads one configuration
//! file and runs [`problems`] before opening stores or sockets. Any problem
//! refuses startup.
//!
//! # Module map
//!
//! - [`values`]: shared CLI/config value types and parsers ([`Rev`], [`View`],
//!   [`StoreUrl`], [`Failure`], [`parse_view`], [`parse_store_url`],
//!   [`parse_domain`], [`parse_freshness`], [`parse_selector_spec`],
//!   [`is_absolute_path`], [`is_non_root_absolute`], [`dir_nested`]).
//! - [`schema`]: [`Config`], [`Tier`], [`StoreKind`], [`CacheConfig`],
//!   [`DomainCache`], [`GatewayListen`], [`CatalogConfig`], [`QuorumRuleConfig`],
//!   [`StoreRouteConfig`], [`StoreRouteMode`], [`CompactorConfig`], [`GcConfig`],
//!   [`SurfaceKind`], [`ReaderMode`], [`WriterMode`], [`Exposure`], [`Problem`],
//!   and [`problems`].
//! - [`parse`]: strict unknown-key-rejecting [`parse_config_json`] and
//!   [`parse_config_toml`], plus [`ConfigParseError`].
//! - [`secret`]: redacted, zeroize-on-drop [`SecretBytes`] / [`SecretSeed`]
//!   wrappers, strict `0600` + `O_NOFOLLOW` [`load_secret_file`], and atomic
//!   `0600` [`write_secret_file_atomic`].
//! - [`daemon_rt`]: filtered `tracing` initialization ([`init_tracing`]),
//!   native systemd [`sd_notify`], [`shutdown_signal`], and lightweight admin
//!   HTTP server ([`spawn_admin_server`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

#[cfg(not(target_arch = "wasm32"))]
pub mod daemon_rt;
pub mod parse;
pub mod schema;
#[cfg(not(target_arch = "wasm32"))]
pub mod secret;
pub mod values;

#[cfg(not(target_arch = "wasm32"))]
pub use daemon_rt::{
    AdminServerHandle, SdNotifier, TargetLogFilter, init_tracing, sd_notify, sd_notify_socket,
    shutdown_signal, spawn_admin_server,
};
pub use parse::{ConfigParseError, parse_config_json, parse_config_toml, unknown_config_key};
pub use schema::{
    CacheConfig, CatalogConfig, CompactorConfig, Config, DEFAULT_COMPACTOR_BLOOM_BITS,
    DEFAULT_COMPACTOR_POLL_SECONDS, DEFAULT_COMPACTOR_TIMESTAMP_TTL, DEFAULT_GC_LEASE_MARGIN,
    DEFAULT_GC_LEASE_TERM, DEFAULT_GC_SWEEP_SECONDS, DEFAULT_MAX_INODES, DEFAULT_MAX_PACK,
    DEFAULT_MAX_SCAN_LIMIT, DEFAULT_STAGING_AGE, DomainCache, Exposure, GatewayListen, GcConfig,
    Problem, QuorumRuleConfig, ReaderMode, StoreKind, StoreRouteConfig, StoreRouteMode,
    SurfaceKind, Tier, WriterMode, cache_problems, catalog_problems, compactor_problems,
    domain_caches_problems, exposure_catalog_problems, exposure_problems,
    freshness_allowed_by_catalog, gateway_problems, gc_problems, ipc_dir_problems, issuer_problems,
    legacy_cache_problems, problems, retention_problems, selector_allowed_by_catalog,
    tier_problems, timing_problems,
};
#[cfg(not(target_arch = "wasm32"))]
pub use secret::{
    MAX_SECRET_FILE_BYTES, NixSigningKey, SECRET_FILE_MODE, SECRET_SEED_LEN, SecretBytes,
    SecretError, SecretSeed, load_secret_file, write_secret_file_atomic,
};
pub use terrane_catalog::CatalogTiming;
pub use values::{
    Failure, MAX_SELECTOR_SPEC_BYTES, Rev, StoreUrl, View, clean_parts, dir_nested,
    is_absolute_path, is_host_char, is_non_root_absolute, parse_commit, parse_domain,
    parse_freshness, parse_number, parse_ref, parse_rev, parse_selector_spec, parse_store_url,
    parse_tree_path, parse_view, valid_gateway_host, valid_host,
};
