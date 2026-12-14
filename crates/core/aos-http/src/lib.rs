//! Unified native HTTP/TLS client construction, SSRF DNS pinning, bounded
//! response body readers, and HTTP retry classification for AOS workspace
//! crates.
//!
//! This crate intentionally carries only native HTTP, TLS, and async runtime
//! dependencies (no S3 SDK, SSH, SQLite, or Hub API crates) so every host-side
//! CLI, release tool, registry client, and Hub component can share one trust
//! store and one transport hardening layer.
//!
//! # Module map
//!
//! - [`client`] (and [`tls`]): Single AOS TLS root policy (authoritative
//!   platform native certificates with Mozilla WebPKI bootstrap fallback),
//!   [`HttpClientConfig`], [`RedirectPolicy`], and fail-closed
//!   [`reqwest::Client`] builders.
//! - [`ssrf`]: Connect-time [`ValidatingResolver`] and single-request DNS
//!   resolution pinning ([`resolve_and_pin_client`]) built on
//!   [`aos_core::net::is_global_ip`].
//! - [`body`]: Memory-bounded async HTTP response readers
//!   ([`read_body_capped`], [`read_body_capped_observed`],
//!   [`read_body_capped_cancellable`], [`read_utf8_capped`],
//!   [`read_error_body_capped`], [`read_json_capped`]) with checked arithmetic
//!   and fallible buffer reservation.
//! - [`retry`]: HTTP status retry classification ([`ErrorClass`],
//!   [`classify_http_status`]) and bounded RFC 9110 `Retry-After` parsing
//!   ([`parse_retry_after_header`]).
//! - [`url`]: [`::url::Url`] origin normalization, base-URL validation, loopback
//!   predicates, same-origin checks, bearer transport guards, and credential
//!   redaction.
//! - `test_server` (gated on `test` or the `test-support` feature): Reusable
//!   loopback HTTP/1.1 test server fixtures (`TestHttpServer`,
//!   `CapturedRequest`, `TestResponse`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod body;
pub mod client;
pub mod retry;
pub mod ssrf;
#[cfg(any(test, feature = "test-support"))]
pub mod test_server;
pub mod url;

/// Direct access to AOS TLS root store and `rustls` client configuration.
pub mod tls {
    pub use crate::client::{default_root_cert_store, default_tls_client_config};
}

pub use body::{
    BodyReadError, drain_body_capped_observed, read_body_capped, read_body_capped_cancellable,
    read_body_capped_observed, read_error_body_capped, read_json_capped, read_utf8_capped,
};
pub use client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_REDIRECT_HOPS, DEFAULT_POOL_IDLE_TIMEOUT,
    DEFAULT_POOL_MAX_IDLE_PER_HOST, DEFAULT_READ_TIMEOUT, HttpClientConfig, RedirectPolicy,
    build_client, client_builder, default_client, default_root_cert_store,
    default_tls_client_config,
};
pub use retry::{
    DEFAULT_MAX_RETRY_AFTER, ErrorClass, classify_http_status, parse_retry_after_header,
    parse_retry_after_header_clamped,
};
pub use ssrf::{
    SsrfError, ValidatingResolver, resolve_and_pin_addrs, resolve_and_pin_client,
    validate_ip_global, validate_remote_url_host,
};
pub use url::{
    UrlError, ensure_trailing_slash, is_loopback_ip_url, is_loopback_url, normalize_origin,
    redact_url, reject_insecure_bearer, same_origin, validate_base_url,
};
