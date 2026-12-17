//! Authenticated HTTP gateway client for `terraned` (`Terrane.Wire`).
//!
//! Speaks all 15 unified canonical Terrane HTTP routes (`/v1/store`,
//! `/v1/<d>/has`, `/v1/<d>/packs/<id>`, `/v1/<d>/packs/<id>.idx`,
//! `/v1/<d>/presign`, `/v1/<d>/wal/<writer>`, `/v1/<d>/wal/<writer>/packs/<id>`,
//! `/v1/<d>/catalog/<ns>/<key>[?all=1]`, `/v1/<d>/catalog/<ns>?prefix=&n=`,
//! `/v1/<d>/catalog/_manifest`, `/v1/<d>/provenance/endorse`,
//! `/v1/<d>/provenance/recall`, `/v1/provenance/recall`) and re-signs **every**
//! request and **every** retry with a fresh `(timestamp, nonce)` via
//! [`terrane_authz::sign_proof_ed25519`] so replay caches never reject retried
//! calls.
//!
//! # Protocol safety invariants
//!
//! - Automatic HTTP redirects are disabled (`reqwest::redirect::Policy::none()`).
//!   `307 Temporary Redirect` responses on `GET` routes are followed explicitly
//!   **without** `Authorization` or `Terrane-Proof` headers.
//! - Conditional WAL appends (`POST /v1/<d>/wal/<writer>`) are **never** blindly
//!   retried on `5xx`, `429`, or transport failures (`wal_write_never_blind`);
//!   they return [`StoreError::WalWriteReread`] so the caller re-reads the WAL
//!   head first.
//! - `421 Misdirected Request` (`Outcome::NotServed(home)`) re-signs the
//!   logical request against `home` for at most `MAX_MISDIRECTED_HOPS` (`2`) hops.
//! - Every non-2xx CBOR error body is decoded via [`Outcome::decode_error_body`].

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ed25519_dalek::SigningKey;
use http::StatusCode;
use reqwest::header::{
    AUTHORIZATION, DATE, HeaderMap, HeaderName, IF_NONE_MATCH, LOCATION, RANGE, RETRY_AFTER,
};
use reqwest::{Client, ClientBuilder, Method as ReqMethod, redirect::Policy};
use terrane_authz::{
    AuthzRequest, Envelope, PROOF_HEADER, RootBlock, SELECTOR_HEADER, Token, Verb,
    encode_authorization_header, encode_selector_header_bytes, sign_proof_ed25519,
};
use terrane_catalog::{Endorsement, RecallEntry, Selector};
use terrane_cbor::{CborValue, decode as decode_cbor};
use terrane_core::base::Digest;
use terrane_core::ident::sha256_hash;
use terrane_format::domain::Domain;
use terrane_format::keys::NONCE_BYTES;
use terrane_format::records::StoreRecord;
use terrane_pack::{PackIndex, decode_index};
use terrane_wire::{
    ByteRange, CatalogRow, CatalogVariantRow, ManifestSummary, Method, Outcome, PresignLink,
    PresignRange, Route, decode_catalog_row, decode_catalog_scan, decode_catalog_variants,
    decode_has_response, decode_manifest_summary, decode_presign_response, decode_wal_head,
    decode_wal_pack_put_response, encode_has_request, encode_presign_request,
    encode_recall_request, encode_selector,
};
use url::Url;

use crate::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use crate::error::StoreError;
use crate::http_date::parse_http_date;
pub use crate::url_policy::validate_https_unless_loopback;

/// Maximum number of `421 Misdirected Request` (`NotServed(home)`) hops followed.
const MAX_MISDIRECTED_HOPS: usize = 2;

/// Maximum number of `307 Temporary Redirect` hops followed on unauthenticated
/// redirect targets.
const MAX_REDIRECT_HOPS: usize = 2;

/// Hard upper bound on a single retry sleep interval (60 seconds).
const MAX_RETRY_DELAY_SECS: u64 = 60;

/// Minimum non-zero backoff sleep on idempotent retries to prevent zero-delay spin.
const MIN_RETRY_DELAY_MS: u64 = 25;

/// Default TCP/TLS connect timeout applied to gateway HTTP clients.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default total request timeout applied to gateway HTTP clients.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum body size accepted for metadata/CBOR/index gateway responses (16 MiB).
const MAX_METADATA_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum body size accepted for non-2xx error or redirect responses (1 MiB).
const MAX_ERROR_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum body size accepted for full pack gateway downloads (256 MiB).
const MAX_PACK_RESPONSE_BYTES: usize = 256 * 1024 * 1024;

/// Outcome of `POST /v1/<domain>/wal/<writer>` (`If-None-Match: *`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalAppendOutcome {
    /// The WAL segment was durably created (`201 Created`).
    Created {
        /// Store clock parsed from the HTTP `Date` header.
        store_now: u64,
    },
    /// The WAL sequence slot is already occupied or compacted (`412 Precondition Failed`).
    Conflict {
        /// Store clock parsed from the HTTP `Date` header.
        store_now: u64,
    },
}

/// Outcome of `PUT /v1/<domain>/wal/<writer>/packs/<id>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalPackPutOutcome {
    /// The WAL delta pack was stored or deduplicated (`200 OK` or `201 Created`).
    Stored {
        /// Server-assigned 16-byte delta pack upload nonce.
        nonce: [u8; NONCE_BYTES],
        /// Store clock parsed from the HTTP `Date` header.
        store_now: u64,
    },
    /// The upload hit a tombstoned nonce (`202 Accepted`); retry or recheck.
    Pending {
        /// Store clock parsed from the HTTP `Date` header.
        store_now: u64,
    },
}

/// Outcome of `PUT /v1/<domain>/packs/<id>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackPutOutcome {
    /// The pack was stored and is immediately resolvable (`200 OK` or `201 Created`).
    Stored {
        /// Store clock parsed from the HTTP `Date` header.
        store_now: u64,
    },
    /// The pack upload was accepted (`202 Accepted` / `Outcome::Pending`) but is
    /// currently hidden behind an older tombstone; callers must re-query `has`
    /// before relying on it.
    Pending {
        /// Store clock parsed from the HTTP `Date` header.
        store_now: u64,
    },
}

/// Internal request target routed through [`HttpGatewayClient`]'s shared
/// signing, retry, `421` home-redirect, and `Date:` capture pipeline.
enum SignedTarget<'a> {
    Route(&'a Route),
    PackList(&'a Domain),
}

impl SignedTarget<'_> {
    const fn method(&self) -> Method {
        match self {
            Self::Route(route) => route.method(),
            Self::PackList(_) => Method::Get,
        }
    }

    fn render_target(&self) -> Result<String, StoreError> {
        match self {
            Self::Route(route) => String::from_utf8(route.render_target()).map_err(|err| {
                StoreError::InvalidResponse {
                    message: format!("non-UTF8 route target: {err}"),
                }
            }),
            Self::PackList(domain) => {
                let domain_path = domain.render().map_err(|_| StoreError::InvalidResponse {
                    message: "invalid domain for pack discovery".to_owned(),
                })?;
                Ok(format!("/v1/{domain_path}/packs"))
            }
        }
    }

    fn required(&self) -> Option<AuthzRequest> {
        match self {
            Self::Route(route) => route.required(),
            Self::PackList(domain) => Some(AuthzRequest {
                domain: (*domain).clone(),
                ref_name: None,
                verb: Verb::Read,
            }),
        }
    }
}

/// Materialized HTTP response returned by the internal send helpers.
struct RawResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    store_now: u64,
}

/// Authenticated HTTP client for the Terrane gateway (`terraned`).
#[derive(Clone)]
pub struct HttpGatewayClient {
    client: Client,
    base_url: Url,
    allowed_homes: Vec<Url>,
    token: Token,
    holder_key: Arc<SigningKey>,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    max_retries: usize,
}

impl std::fmt::Debug for HttpGatewayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpGatewayClient")
            .field("base_url", &self.base_url)
            .field("allowed_homes", &self.allowed_homes)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl HttpGatewayClient {
    /// Builds a [`reqwest::Client`] with automatic redirects explicitly disabled
    /// (`Policy::none()`) and bounded connect/request timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Http`] if the underlying HTTP client fails to build.
    pub fn build_http_client() -> Result<Client, StoreError> {
        Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|err| StoreError::Http {
                status: None,
                message: format!("failed to build HTTP gateway client: {err}"),
            })
    }

    /// Constructs a new gateway client using [`SystemClock`], [`OsNonceSource`],
    /// and a redirect-disabled [`reqwest::Client`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Http`] if the underlying HTTP client fails to build.
    pub fn new(base_url: Url, token: Token, holder_key: SigningKey) -> Result<Self, StoreError> {
        Self::with_clock_and_nonces(
            base_url,
            token,
            holder_key,
            Arc::new(SystemClock::new()),
            Arc::new(OsNonceSource::new()),
            2,
        )
    }

    /// Constructs a gateway client with explicit [`Clock`], [`NonceSource`],
    /// and retry count for idempotent transient errors, enforcing
    /// `reqwest::redirect::Policy::none()` and default connect/request timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Http`] if the underlying HTTP client fails to build.
    pub fn with_clock_and_nonces(
        base_url: Url,
        token: Token,
        holder_key: SigningKey,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
        max_retries: usize,
    ) -> Result<Self, StoreError> {
        let mut builder = Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT);
        if let Some(ca_path) = std::env::var_os("SSL_CERT_FILE")
            && !ca_path.is_empty()
        {
            let pem = std::fs::read(&ca_path).map_err(|err| StoreError::Http {
                status: None,
                message: format!(
                    "read SSL_CERT_FILE `{}`: {err}",
                    std::path::Path::new(&ca_path).display()
                ),
            })?;
            let certs =
                reqwest::Certificate::from_pem_bundle(&pem).map_err(|err| StoreError::Http {
                    status: None,
                    message: format!("parse SSL_CERT_FILE PEM bundle: {err}"),
                })?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        Self::with_client_builder(
            builder,
            base_url,
            token,
            holder_key,
            clock,
            nonces,
            max_retries,
        )
    }

    /// Constructs a gateway client from a custom [`reqwest::ClientBuilder`]
    /// (for custom TLS roots or timeouts), unconditionally overriding its
    /// redirect policy to `Policy::none()` so `Authorization` and
    /// `Terrane-Proof` headers can never leak across redirects.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Http`] if the underlying HTTP client fails to build.
    pub fn with_client_builder(
        builder: ClientBuilder,
        base_url: Url,
        token: Token,
        holder_key: SigningKey,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
        max_retries: usize,
    ) -> Result<Self, StoreError> {
        let client = builder
            .redirect(Policy::none())
            .build()
            .map_err(|err| StoreError::Http {
                status: None,
                message: format!("failed to build HTTP gateway client: {err}"),
            })?;
        Ok(Self {
            client,
            base_url,
            allowed_homes: Vec::new(),
            token,
            holder_key: Arc::new(holder_key),
            clock,
            nonces,
            max_retries,
        })
    }

    /// Configures an explicit allowlist of trusted home gateway base URLs that
    /// this client may re-sign and forward credentials to upon receiving a
    /// `421 Misdirected Request` (`NotServed(home)`) response.
    ///
    /// Scheme downgrades (`https://` -> `http://`) are always refused even if
    /// an HTTP URL is passed here.
    #[must_use]
    pub fn with_allowed_homes(mut self, homes: Vec<Url>) -> Self {
        self.allowed_homes = homes;
        self
    }

    /// Builds the full request URL and exact wire request-target (`path` plus
    /// optional `?query`) for `target` relative to `base_url`.
    fn build_url_and_target(
        base_url: &Url,
        target: &SignedTarget<'_>,
    ) -> Result<(Url, Vec<u8>), StoreError> {
        let route_target = target.render_target()?;
        let base = base_url.as_str().trim_end_matches('/');
        let url = Url::parse(&format!("{base}{route_target}")).map_err(|err| StoreError::Http {
            status: None,
            message: format!("invalid gateway URL: {err}"),
        })?;
        let mut wire_target = url.path().to_owned();
        if let Some(query) = url.query() {
            wire_target.push('?');
            wire_target.push_str(query);
        }
        Ok((url, wire_target.into_bytes()))
    }

    /// Computes fresh signed authentication headers (`Authorization` and
    /// `Terrane-Proof`) for a single attempt of `target` against `base_url`,
    /// signing the exact wire path+query, body hash, optional `selector_bytes`
    /// hash, and generating a brand-new `(timestamp, nonce)` on every invocation.
    fn sign_for_base(
        &self,
        base_url: &Url,
        target: &SignedTarget<'_>,
        body: &[u8],
        selector_bytes: &[u8],
    ) -> Result<(Url, Option<(String, String)>), StoreError> {
        let (url, wire_target) = Self::build_url_and_target(base_url, target)?;
        let Some(authz_req) = target.required() else {
            return Ok((url, None));
        };

        let timestamp = self.clock.realtime_secs();
        let nonce = self.nonces.next_nonce()?.to_vec();
        let selector_hash = if selector_bytes.is_empty() {
            Vec::new()
        } else {
            blake3::hash(selector_bytes).as_bytes().to_vec()
        };
        let envelope = Envelope {
            method: target.method().as_bytes().to_vec(),
            target: wire_target,
            body_hash: sha256_hash(body).to_vec(),
            timestamp,
            nonce,
            selector_hash,
        };
        let proof = sign_proof_ed25519(&self.token, &self.holder_key, &authz_req, &envelope)?;
        let auth_hdr =
            String::from_utf8(encode_authorization_header(&self.token)?).map_err(|err| {
                StoreError::InvalidResponse {
                    message: format!("non-UTF8 Authorization header: {err}"),
                }
            })?;
        let proof_hdr = String::from_utf8(proof.encode_header()?).map_err(|err| {
            StoreError::InvalidResponse {
                message: format!("non-UTF8 Terrane-Proof header: {err}"),
            }
        })?;
        Ok((url, Some((auth_hdr, proof_hdr))))
    }

    /// Computes fresh signed authentication headers (`Authorization` and
    /// `Terrane-Proof`) for a single attempt of `route` against this client's
    /// configured `base_url`, generating a brand-new `(timestamp, nonce)` on
    /// every invocation.
    ///
    /// Returns `None` for unauthenticated routes such as `GET /v1/store`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Authz`], [`StoreError::Entropy`], or
    /// [`StoreError::Http`] if URL construction, signing, or nonce acquisition fails.
    pub fn sign_route_attempt(
        &self,
        route: &Route,
        body: &[u8],
    ) -> Result<Option<(String, String)>, StoreError> {
        self.sign_route_attempt_with_selector(route, body, &[])
    }

    /// Computes fresh signed authentication headers binding optional canonical
    /// CBOR `selector_bytes` into `Envelope.selector_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Authz`], [`StoreError::Entropy`], or
    /// [`StoreError::Http`] if URL construction, signing, or nonce acquisition fails.
    pub fn sign_route_attempt_with_selector(
        &self,
        route: &Route,
        body: &[u8],
        selector_bytes: &[u8],
    ) -> Result<Option<(String, String)>, StoreError> {
        let (_, headers) = self.sign_for_base(
            &self.base_url,
            &SignedTarget::Route(route),
            body,
            selector_bytes,
        )?;
        Ok(headers)
    }

    fn extract_store_now(&self, headers: &HeaderMap) -> u64 {
        headers
            .get(DATE)
            .and_then(|val| val.to_str().ok())
            .and_then(parse_http_date)
            .unwrap_or_else(|| self.clock.realtime_secs())
    }

    fn retry_delay_from_response(
        status: StatusCode,
        headers: &HeaderMap,
        body: &[u8],
        attempt: usize,
    ) -> (Option<u64>, Duration) {
        if let Ok(Outcome::Unavailable(secs)) = Outcome::decode_error_body(body) {
            let clamped = Duration::from_secs(secs.min(MAX_RETRY_DELAY_SECS))
                .max(Duration::from_millis(MIN_RETRY_DELAY_MS));
            return (Some(secs), clamped);
        }
        if (status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::TOO_MANY_REQUESTS)
            && let Some(secs) = headers
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
        {
            let clamped = Duration::from_secs(secs.min(MAX_RETRY_DELAY_SECS))
                .max(Duration::from_millis(MIN_RETRY_DELAY_MS));
            return (Some(secs), clamped);
        }
        let exp_ms = (50u64 << attempt.min(5)).min(2_000);
        (None, Duration::from_millis(exp_ms))
    }

    fn map_error_response(&self, resp: &RawResponse, context: &str) -> StoreError {
        if let Ok(outcome) = Outcome::decode_error_body(&resp.body) {
            return StoreError::GatewayOutcome {
                status: resp.status.as_u16(),
                outcome,
            };
        }
        StoreError::Http {
            status: Some(resp.status.as_u16()),
            message: format!("{context} failed with {}", resp.status),
        }
    }

    /// Reads a response body incrementally up to `max_bytes`, failing closed
    /// before buffering if `Content-Length` or streamed bytes exceed the bound.
    async fn read_bounded_body(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Result<Bytes, reqwest::Error>, StoreError> {
        if let Some(cl) = resp.content_length()
            && cl > max_bytes as u64
        {
            return Err(StoreError::InvalidResponse {
                message: format!("response Content-Length {cl} exceeds limit {max_bytes} bytes"),
            });
        }

        let initial_cap = resp
            .content_length()
            .and_then(|cl| usize::try_from(cl).ok())
            .map_or(0, |cl| cl.min(max_bytes).min(64 * 1024));
        let mut buf = BytesMut::with_capacity(initial_cap);

        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if buf.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(StoreError::InvalidResponse {
                            message: format!("response body exceeded maximum {max_bytes} bytes"),
                        });
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => return Ok(Ok(buf.freeze())),
                Err(err) => return Ok(Err(err)),
            }
        }
    }

    fn same_origin(a: &Url, b: &Url) -> bool {
        a.scheme() == b.scheme()
            && a.host() == b.host()
            && a.port_or_known_default() == b.port_or_known_default()
    }

    fn matches_allowed_home(home: &Url, allowed: &Url) -> bool {
        if !Self::same_origin(home, allowed) {
            return false;
        }
        let allowed_prefix = allowed.path().trim_end_matches('/');
        if allowed_prefix.is_empty() {
            return true;
        }
        let home_path = home.path().trim_end_matches('/');
        home_path == allowed_prefix
            || home_path
                .strip_prefix(allowed_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn validate_redirect_target(cur_url: &Url, next_url: &Url) -> Result<(), StoreError> {
        if !matches!(next_url.scheme(), "http" | "https") {
            return Err(StoreError::Http {
                status: Some(StatusCode::TEMPORARY_REDIRECT.as_u16()),
                message: format!(
                    "refused non-HTTP(S) scheme `{}` on 307 redirect",
                    next_url.scheme()
                ),
            });
        }
        if cur_url.scheme() == "https" && next_url.scheme() != "https" {
            return Err(StoreError::Http {
                status: Some(StatusCode::TEMPORARY_REDIRECT.as_u16()),
                message: format!(
                    "refused HTTPS -> {} scheme downgrade on 307 redirect",
                    next_url.scheme()
                ),
            });
        }
        Ok(())
    }

    fn validate_misdirected_home(
        &self,
        active_base: &Url,
        home_url: &Url,
    ) -> Result<(), StoreError> {
        if !matches!(home_url.scheme(), "http" | "https") {
            return Err(StoreError::Http {
                status: Some(StatusCode::MISDIRECTED_REQUEST.as_u16()),
                message: format!(
                    "refused non-HTTP(S) scheme `{}` in 421 NotServed home URL",
                    home_url.scheme()
                ),
            });
        }
        if (self.base_url.scheme() == "https" || active_base.scheme() == "https")
            && home_url.scheme() != "https"
        {
            return Err(StoreError::Http {
                status: Some(StatusCode::MISDIRECTED_REQUEST.as_u16()),
                message: format!(
                    "refused HTTPS -> {} scheme downgrade in 421 NotServed home URL",
                    home_url.scheme()
                ),
            });
        }
        if !home_url.username().is_empty() || home_url.password().is_some() {
            return Err(StoreError::Http {
                status: Some(StatusCode::MISDIRECTED_REQUEST.as_u16()),
                message: "refused 421 NotServed home URL containing embedded credentials"
                    .to_owned(),
            });
        }
        if home_url.query().is_some() || home_url.fragment().is_some() {
            return Err(StoreError::Http {
                status: Some(StatusCode::MISDIRECTED_REQUEST.as_u16()),
                message: "refused 421 NotServed home URL containing query or fragment".to_owned(),
            });
        }
        if home_url.host_str().is_none() {
            return Err(StoreError::InvalidResponse {
                message: "421 NotServed home URL missing host".to_owned(),
            });
        }

        let explicit_allow = self
            .allowed_homes
            .iter()
            .any(|allowed| Self::matches_allowed_home(home_url, allowed));
        let same_origin = Self::same_origin(&self.base_url, home_url);

        if !(explicit_allow || same_origin) {
            return Err(StoreError::Http {
                status: Some(StatusCode::MISDIRECTED_REQUEST.as_u16()),
                message: format!(
                    "refused untrusted cross-origin 421 NotServed home URL `{home_url}`"
                ),
            });
        }
        Ok(())
    }

    /// Executes one signed HTTP request against `base_url` and materializes its
    /// response headers and bounded body.
    async fn execute_signed_checked(
        &self,
        base_url: &Url,
        target: &SignedTarget<'_>,
        body: Option<&Bytes>,
        selector_bytes: &[u8],
        extra_headers: &[(HeaderName, String)],
        max_success_bytes: usize,
    ) -> Result<Result<RawResponse, reqwest::Error>, StoreError> {
        let method = match target.method() {
            Method::Get => ReqMethod::GET,
            Method::Put => ReqMethod::PUT,
            Method::Post => ReqMethod::POST,
        };
        let body_slice = body.map_or(&[][..], Bytes::as_ref);
        let (url, auth_headers) =
            self.sign_for_base(base_url, target, body_slice, selector_bytes)?;

        let mut req = self.client.request(method, url);
        if let Some((auth_hdr, proof_hdr)) = auth_headers {
            req = req
                .header(AUTHORIZATION, auth_hdr)
                .header(PROOF_HEADER, proof_hdr);
        }
        if !selector_bytes.is_empty() {
            let sel_hdr =
                String::from_utf8(encode_selector_header_bytes(selector_bytes)).map_err(|err| {
                    StoreError::InvalidResponse {
                        message: format!("non-UTF8 Terrane-Selector header: {err}"),
                    }
                })?;
            req = req.header(SELECTOR_HEADER, sel_hdr);
        }
        for (name, val) in extra_headers {
            req = req.header(name, val);
        }
        if let Some(payload) = body {
            req = req.body(payload.clone());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => return Ok(Err(err)),
        };
        let status = resp.status();
        let headers = resp.headers().clone();
        let store_now = self.extract_store_now(&headers);
        let max_body = if status.is_success() {
            max_success_bytes
        } else {
            MAX_ERROR_RESPONSE_BYTES
        };
        let payload = match Self::read_bounded_body(resp, max_body).await? {
            Ok(b) => b,
            Err(err) => return Ok(Err(err)),
        };
        Ok(Ok(RawResponse {
            status,
            headers,
            body: payload,
            store_now,
        }))
    }

    /// Follows explicit `307 Temporary Redirect` responses on `GET` routes
    /// **without** sending `Authorization` or `Terrane-Proof` headers and
    /// refusing any `https://` -> `http://` scheme downgrade.
    async fn follow_get_redirects(
        &self,
        initial_url: &Url,
        mut current: RawResponse,
        extra_headers: &[(HeaderName, String)],
        max_success_bytes: usize,
    ) -> Result<RawResponse, StoreError> {
        let mut cur_url = initial_url.clone();
        let mut hops = 0usize;

        while current.status == StatusCode::TEMPORARY_REDIRECT {
            if hops >= MAX_REDIRECT_HOPS {
                return Err(StoreError::Http {
                    status: Some(StatusCode::TEMPORARY_REDIRECT.as_u16()),
                    message: format!("exceeded maximum 307 redirect hops ({MAX_REDIRECT_HOPS})"),
                });
            }
            let location_raw = current
                .headers
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| StoreError::InvalidResponse {
                    message: "307 Temporary Redirect response missing valid Location header"
                        .to_owned(),
                })?;
            let next_url =
                cur_url
                    .join(location_raw)
                    .map_err(|err| StoreError::InvalidResponse {
                        message: format!("invalid 307 Location URL `{location_raw}`: {err}"),
                    })?;
            Self::validate_redirect_target(&cur_url, &next_url)?;
            let gateway_store_now = current.store_now;

            // Explicitly strip Authorization and Terrane-Proof; forward only safe
            // non-credential headers such as Range.
            let mut req = self.client.get(next_url.clone());
            for (name, val) in extra_headers {
                if *name != AUTHORIZATION && !name.as_str().eq_ignore_ascii_case(PROOF_HEADER) {
                    req = req.header(name, val);
                }
            }

            let resp = req.send().await.map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("redirect target GET failed: {err}"),
            })?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let store_now = headers
                .get(DATE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_http_date)
                .unwrap_or(gateway_store_now);
            let max_body = if status.is_success() {
                max_success_bytes
            } else {
                MAX_ERROR_RESPONSE_BYTES
            };
            let body = Self::read_bounded_body(resp, max_body)
                .await?
                .map_err(|err| StoreError::Http {
                    status: Some(status.as_u16()),
                    message: format!("redirect target body read failed: {err}"),
                })?;

            cur_url = next_url;
            hops += 1;
            current = RawResponse {
                status,
                headers,
                body,
                store_now,
            };
        }

        Ok(current)
    }

    fn parse_not_served_home(resp: &RawResponse) -> Result<Option<Url>, StoreError> {
        if resp.status != StatusCode::MISDIRECTED_REQUEST {
            return Ok(None);
        }
        let Ok(Outcome::NotServed(home_bytes)) = Outcome::decode_error_body(&resp.body) else {
            return Ok(None);
        };
        let home_str =
            String::from_utf8(home_bytes).map_err(|err| StoreError::InvalidResponse {
                message: format!("421 NotServed home URL is not UTF-8: {err}"),
            })?;
        let home_url = Url::parse(&home_str).map_err(|err| StoreError::InvalidResponse {
            message: format!("421 NotServed home URL `{home_str}` is invalid: {err}"),
        })?;
        Ok(Some(home_url))
    }

    /// Sends an **idempotent** signed request (`GET`, `POST /has`,
    /// `POST /presign`, `PUT /packs`).
    ///
    /// - Re-signs with a fresh `(timestamp, nonce)` on every retry and every
    ///   trusted `421 Misdirected Request` (`NotServed(home)`) hop (bounded `<= 2`).
    /// - Sleeps with bounded backoff on `503 Unavailable(secs)`, `429`, `5xx`,
    ///   and transport errors.
    /// - Explicitly follows `307 Temporary Redirect` on `GET` routes without
    ///   forwarding `Authorization` or `Terrane-Proof` and without TLS downgrade.
    async fn send_signed_idempotent(
        &self,
        route: &Route,
        body: Option<Bytes>,
        selector_bytes: &[u8],
        extra_headers: &[(HeaderName, String)],
        max_success_bytes: usize,
    ) -> Result<RawResponse, StoreError> {
        self.send_signed_idempotent_target(
            &SignedTarget::Route(route),
            body,
            selector_bytes,
            extra_headers,
            max_success_bytes,
        )
        .await
    }

    async fn send_signed_idempotent_target(
        &self,
        target: &SignedTarget<'_>,
        body: Option<Bytes>,
        selector_bytes: &[u8],
        extra_headers: &[(HeaderName, String)],
        max_success_bytes: usize,
    ) -> Result<RawResponse, StoreError> {
        let mut active_base = self.base_url.clone();
        let mut misdirected_hops = 0usize;
        let mut attempt = 0usize;

        loop {
            match self
                .execute_signed_checked(
                    &active_base,
                    target,
                    body.as_ref(),
                    selector_bytes,
                    extra_headers,
                    max_success_bytes,
                )
                .await?
            {
                Ok(resp) => {
                    if let Some(home_url) = Self::parse_not_served_home(&resp)? {
                        if misdirected_hops < MAX_MISDIRECTED_HOPS {
                            self.validate_misdirected_home(&active_base, &home_url)?;
                            misdirected_hops += 1;
                            active_base = home_url;
                            continue;
                        }
                        return Err(self.map_error_response(&resp, "misdirected request"));
                    }

                    if resp.status == StatusCode::TEMPORARY_REDIRECT
                        && target.method() == Method::Get
                    {
                        let (req_url, _) = Self::build_url_and_target(&active_base, target)?;
                        return self
                            .follow_get_redirects(&req_url, resp, extra_headers, max_success_bytes)
                            .await;
                    }

                    let transient = resp.status == StatusCode::TOO_MANY_REQUESTS
                        || resp.status.is_server_error();
                    if transient && attempt < self.max_retries {
                        let (_, delay) = Self::retry_delay_from_response(
                            resp.status,
                            &resp.headers,
                            &resp.body,
                            attempt,
                        );
                        attempt += 1;
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if attempt < self.max_retries {
                        let exp_ms = (50u64 << attempt.min(5)).min(2_000);
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(exp_ms)).await;
                        continue;
                    }
                    return Err(StoreError::Http {
                        status: err.status().map(|s| s.as_u16()),
                        message: err.to_string(),
                    });
                }
            }
        }
    }

    /// Sends a **non-idempotent** signed WAL append request (`POST /wal/<writer>`).
    ///
    /// - NEVER blindly retries on `5xx`, `429`, or transport failure
    ///   (`Terrane.Wire.wal_write_never_blind`), instead returning
    ///   [`StoreError::WalWriteReread`].
    /// - Still handles trusted `421 Misdirected Request` (`Outcome::NotServed(home)`)
    ///   for up to `MAX_MISDIRECTED_HOPS` (`2`) hops because `421` confirms the
    ///   misdirected server refused the request without mutating any WAL.
    async fn send_signed_once(
        &self,
        route: &Route,
        body: Option<Bytes>,
        extra_headers: &[(HeaderName, String)],
        max_success_bytes: usize,
    ) -> Result<RawResponse, StoreError> {
        let mut active_base = self.base_url.clone();
        let mut misdirected_hops = 0usize;

        loop {
            let target = SignedTarget::Route(route);
            match self
                .execute_signed_checked(
                    &active_base,
                    &target,
                    body.as_ref(),
                    &[],
                    extra_headers,
                    max_success_bytes,
                )
                .await?
            {
                Ok(resp) => {
                    if let Some(home_url) = Self::parse_not_served_home(&resp)? {
                        if misdirected_hops < MAX_MISDIRECTED_HOPS {
                            self.validate_misdirected_home(&active_base, &home_url)?;
                            misdirected_hops += 1;
                            active_base = home_url;
                            continue;
                        }
                        return Err(self.map_error_response(&resp, "POST wal misdirected"));
                    }

                    if resp.status == StatusCode::TOO_MANY_REQUESTS || resp.status.is_server_error()
                    {
                        let (retry_after_secs, _) = Self::retry_delay_from_response(
                            resp.status,
                            &resp.headers,
                            &resp.body,
                            0,
                        );
                        return Err(StoreError::WalWriteReread {
                            status: Some(resp.status.as_u16()),
                            retry_after_secs,
                            message: format!("POST wal received transient HTTP {}", resp.status),
                        });
                    }

                    return Ok(resp);
                }
                Err(err) => {
                    return Err(StoreError::WalWriteReread {
                        status: err.status().map(|s| s.as_u16()),
                        retry_after_secs: None,
                        message: format!("POST wal transport error: {err}"),
                    });
                }
            }
        }
    }

    /// Fetches `GET /v1/store` and decodes the [`StoreRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP failure or malformed store record bytes.
    pub async fn get_store(&self) -> Result<(StoreRecord, u64), StoreError> {
        let resp = self
            .send_signed_idempotent(&Route::Store, None, &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET /v1/store"));
        }
        let record = StoreRecord::decode(&resp.body)?;
        Ok((record, resp.store_now))
    }

    /// Queries `POST /v1/<domain>/has` for the resolvability of `ids`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP, encoding, or bitmap decoding failure.
    pub async fn has(
        &self,
        domain: &Domain,
        ids: &[Digest],
    ) -> Result<(Vec<bool>, u64), StoreError> {
        let route = Route::Has(domain.clone());
        let body = Bytes::from(encode_has_request(ids)?);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "POST has"));
        }
        let bits = decode_has_response(ids.len(), &resp.body)?;
        Ok((bits, resp.store_now))
    }

    /// Discovers live pack digests in `domain` via authenticated
    /// `GET /v1/<domain>/packs`.
    ///
    /// Routes through the client's signed idempotent request pipeline so transient
    /// `5xx`/`429` retries, `421 Misdirected Request` home redirects, `307`
    /// redirects, and `Date:` store-clock capture work identically to every
    /// other idempotent gateway endpoint.
    ///
    /// Returns `Ok((Vec::new(), store_now))` when an older gateway returns
    /// `404 Not Found` for the discovery endpoint so callers can degrade
    /// gracefully to static pack IDs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP/transport failure or malformed CBOR body.
    pub async fn list_packs(&self, domain: &Domain) -> Result<(Vec<Digest>, u64), StoreError> {
        let target = SignedTarget::PackList(domain);
        let raw_resp = self
            .send_signed_idempotent_target(&target, None, &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;

        if raw_resp.status == StatusCode::NOT_FOUND {
            return Ok((Vec::new(), raw_resp.store_now));
        }
        if !raw_resp.status.is_success() {
            return Err(self.map_error_response(&raw_resp, "GET packs"));
        }

        let decoded = decode_cbor(&raw_resp.body).map_err(|err| StoreError::InvalidResponse {
            message: format!("invalid CBOR pack list: {err}"),
        })?;
        let CborValue::Array(items) = decoded else {
            return Err(StoreError::InvalidResponse {
                message: "expected CBOR array of pack digests".to_owned(),
            });
        };
        let mut packs = Vec::with_capacity(items.len());
        for item in items {
            let CborValue::Bytes(raw) = item else {
                return Err(StoreError::InvalidResponse {
                    message: "expected 32-byte pack digest in CBOR array".to_owned(),
                });
            };
            let bytes: [u8; 32] = raw.try_into().map_err(|_| StoreError::InvalidResponse {
                message: "pack digest entry was not 32 bytes".to_owned(),
            })?;
            packs.push(Digest::from(bytes));
        }
        Ok((packs, raw_resp.store_now))
    }

    /// Downloads a full pack or byte range via `GET /v1/<domain>/packs/<id>`.
    ///
    /// - A zero-length range (`length == 0`) is rejected with
    ///   [`StoreError::InvalidResponse`] rather than fabricating an empty
    ///   existence response without contacting the gateway.
    /// - Ranged requests strictly require `206 Partial Content` and an exact
    ///   byte length matching `range.length`; full requests strictly require
    ///   `200 OK` and are capped at 256 MiB.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on zero-length or overflowing range, oversized
    /// response, status mismatch (`206` vs `200`), body length mismatch, or
    /// non-404 HTTP/transport failure.
    pub async fn get_pack(
        &self,
        domain: &Domain,
        id: Digest,
        range: Option<ByteRange>,
    ) -> Result<Option<(Bytes, u64)>, StoreError> {
        let mut headers = Vec::new();
        let max_success_bytes = if let Some(r) = range {
            if r.length == 0 {
                return Err(StoreError::InvalidResponse {
                    message: "requested pack byte range length must be non-zero".to_owned(),
                });
            }
            if r.length > MAX_PACK_RESPONSE_BYTES as u64 {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "requested pack range length {} exceeds limit {MAX_PACK_RESPONSE_BYTES}",
                        r.length
                    ),
                });
            }
            let end =
                r.offset
                    .checked_add(r.length - 1)
                    .ok_or_else(|| StoreError::InvalidResponse {
                        message: "pack byte range offset + length overflowed u64".to_owned(),
                    })?;
            headers.push((RANGE, format!("bytes={}-{end}", r.offset)));
            usize::try_from(r.length).map_err(|_| StoreError::InvalidResponse {
                message: "pack range length exceeds platform usize".to_owned(),
            })?
        } else {
            MAX_PACK_RESPONSE_BYTES
        };

        let route = Route::PackGet(domain.clone(), id);
        let resp = self
            .send_signed_idempotent(&route, None, &[], &headers, max_success_bytes)
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if let Some(r) = range {
            if resp.status != StatusCode::PARTIAL_CONTENT {
                if resp.status.is_success() {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "expected 206 Partial Content for ranged GET pack, got {}",
                            resp.status
                        ),
                    });
                }
                return Err(self.map_error_response(&resp, "GET pack (range)"));
            }
            if resp.body.len() as u64 != r.length {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "ranged GET pack returned {} bytes, expected {}",
                        resp.body.len(),
                        r.length
                    ),
                });
            }
        } else if resp.status != StatusCode::OK {
            if resp.status.is_success() {
                return Err(StoreError::InvalidResponse {
                    message: format!("expected 200 OK for full GET pack, got {}", resp.status),
                });
            }
            return Err(self.map_error_response(&resp, "GET pack"));
        }

        Ok(Some((resp.body, resp.store_now)))
    }

    /// Uploads a pack via `PUT /v1/<domain>/packs/<id>`.
    ///
    /// Distinguishes `200`/`201` ([`PackPutOutcome::Stored`]) from
    /// `202 Accepted` ([`PackPutOutcome::Pending`]).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP or transport failure.
    pub async fn put_pack(
        &self,
        domain: &Domain,
        id: Digest,
        body: Bytes,
    ) -> Result<PackPutOutcome, StoreError> {
        let route = Route::PackPut(domain.clone(), id);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        match resp.status {
            StatusCode::OK | StatusCode::CREATED => Ok(PackPutOutcome::Stored {
                store_now: resp.store_now,
            }),
            StatusCode::ACCEPTED => Ok(PackPutOutcome::Pending {
                store_now: resp.store_now,
            }),
            _ => Err(self.map_error_response(&resp, "PUT pack")),
        }
    }

    /// Downloads and decodes a pack index via `GET /v1/<domain>/packs/<id>.idx`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on non-404 HTTP failure or invalid index bytes.
    pub async fn get_index(
        &self,
        domain: &Domain,
        id: Digest,
    ) -> Result<Option<(PackIndex, u64)>, StoreError> {
        let route = Route::Index(domain.clone(), id);
        let resp = self
            .send_signed_idempotent(&route, None, &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET index"));
        }
        let index = decode_index(&resp.body).map_err(|err| StoreError::InvalidResponse {
            message: format!("invalid pack index: {err}"),
        })?;
        Ok(Some((index, resp.store_now)))
    }

    /// Requests presigned pack range URLs via `POST /v1/<domain>/presign`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP, encoding, or decoding failure.
    pub async fn presign(
        &self,
        domain: &Domain,
        ranges: &[PresignRange],
    ) -> Result<(Vec<Option<PresignLink>>, u64), StoreError> {
        let route = Route::Presign(domain.clone());
        let body = Bytes::from(encode_presign_request(ranges)?);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "POST presign"));
        }
        let links = decode_presign_response(&resp.body)?;
        Ok((links, resp.store_now))
    }

    /// Queries the writer's next expected `(next_seq, expected_prev_wal_hash)`
    /// via `GET /v1/<domain>/wal/<writer>`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::GatewayOutcome`] with `412 Conflict` when the
    /// writer's WAL chain is gapped or corrupt, or another [`StoreError`] on
    /// HTTP/CBOR failure.
    pub async fn get_wal_head(
        &self,
        domain: &Domain,
        writer: &[u8],
    ) -> Result<(u64, Digest, u64), StoreError> {
        let route = Route::WalHead(domain.clone(), writer.to_vec());
        let resp = self
            .send_signed_idempotent(&route, None, &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET wal head"));
        }
        let (next_seq, prev_hash) = decode_wal_head(&resp.body)?;
        Ok((next_seq, prev_hash, resp.store_now))
    }

    /// Appends a signed WAL segment via `POST /v1/<domain>/wal/<writer>` with
    /// mandatory `If-None-Match: *`.
    ///
    /// **Never** blindly retries on `5xx`, `429`, or transport errors; returns
    /// [`StoreError::WalWriteReread`] so the caller re-reads the WAL head first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::WalWriteReread`] on transient failures, or another
    /// [`StoreError`] on signing or non-conflict HTTP failure.
    pub async fn append_wal(
        &self,
        domain: &Domain,
        writer: &[u8],
        segment_bytes: Bytes,
    ) -> Result<WalAppendOutcome, StoreError> {
        let route = Route::WalAppend(domain.clone(), writer.to_vec());
        let headers = [(IF_NONE_MATCH, "*".to_owned())];
        let resp = self
            .send_signed_once(
                &route,
                Some(segment_bytes),
                &headers,
                MAX_METADATA_RESPONSE_BYTES,
            )
            .await?;
        if matches!(
            resp.status,
            StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT
        ) {
            return Ok(WalAppendOutcome::Conflict {
                store_now: resp.store_now,
            });
        }
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "POST wal append"));
        }
        Ok(WalAppendOutcome::Created {
            store_now: resp.store_now,
        })
    }

    /// Uploads a writer-scoped WAL delta pack via
    /// `PUT /v1/<domain>/wal/<writer>/packs/<id>`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP, transport, or nonce decoding failure.
    pub async fn put_wal_pack(
        &self,
        domain: &Domain,
        writer: &[u8],
        id: Digest,
        body: Bytes,
    ) -> Result<WalPackPutOutcome, StoreError> {
        let route = Route::WalPackPut(domain.clone(), writer.to_vec(), id);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        match resp.status {
            StatusCode::OK | StatusCode::CREATED => {
                let nonce = decode_wal_pack_put_response(&resp.body)?;
                Ok(WalPackPutOutcome::Stored {
                    nonce,
                    store_now: resp.store_now,
                })
            }
            StatusCode::ACCEPTED => Ok(WalPackPutOutcome::Pending {
                store_now: resp.store_now,
            }),
            _ => Err(self.map_error_response(&resp, "PUT wal pack")),
        }
    }

    /// Looks up the winning catalog variant for `(ns, key)` via
    /// `GET /v1/<domain>/catalog/<ns>/<key>`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on non-404 HTTP, selector encoding, or CBOR failure.
    pub async fn catalog_get(
        &self,
        domain: &Domain,
        ns: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<(CatalogRow, u64)>, StoreError> {
        let sel_bytes = match selector {
            Some(sel) => encode_selector(sel)?,
            None => Vec::new(),
        };
        let route = Route::CatalogGet {
            domain: domain.clone(),
            ns: ns.to_vec(),
            key: key.to_vec(),
            all_variants: false,
        };
        let resp = self
            .send_signed_idempotent(&route, None, &sel_bytes, &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET catalog"));
        }
        let row = decode_catalog_row(&resp.body)?;
        Ok(Some((row, resp.store_now)))
    }

    /// Looks up all tier-admitted non-recalled catalog variants for `(ns, key)`
    /// via `GET /v1/<domain>/catalog/<ns>/<key>?all=1`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on non-404 HTTP, selector encoding, or CBOR failure.
    pub async fn catalog_get_all(
        &self,
        domain: &Domain,
        ns: &[u8],
        key: &[u8],
        selector: Option<&Selector>,
    ) -> Result<Option<(Vec<CatalogVariantRow>, u64)>, StoreError> {
        let sel_bytes = match selector {
            Some(sel) => encode_selector(sel)?,
            None => Vec::new(),
        };
        let route = Route::CatalogGet {
            domain: domain.clone(),
            ns: ns.to_vec(),
            key: key.to_vec(),
            all_variants: true,
        };
        let resp = self
            .send_signed_idempotent(&route, None, &sel_bytes, &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET catalog?all=1"));
        }
        let rows = decode_catalog_variants(&resp.body)?;
        Ok(Some((rows, resp.store_now)))
    }

    /// Performs a sorted catalog prefix scan via
    /// `GET /v1/<domain>/catalog/<ns>?prefix=<pre>&n=<limit>[&after=<after>]`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on HTTP, selector encoding, or CBOR failure.
    pub async fn catalog_scan(
        &self,
        domain: &Domain,
        ns: &[u8],
        prefix: &[u8],
        limit: u64,
        after: Option<&[u8]>,
        selector: Option<&Selector>,
    ) -> Result<(Vec<CatalogRow>, Option<Vec<u8>>, u64), StoreError> {
        let sel_bytes = match selector {
            Some(sel) => encode_selector(sel)?,
            None => Vec::new(),
        };
        let route = Route::CatalogScan {
            domain: domain.clone(),
            ns: ns.to_vec(),
            prefix: prefix.to_vec(),
            limit,
            after: after.map(<[u8]>::to_vec),
        };
        let resp = self
            .send_signed_idempotent(&route, None, &sel_bytes, &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET catalog scan"));
        }
        let (rows, next_after) = decode_catalog_scan(&resp.body)?;
        Ok((rows, next_after, resp.store_now))
    }

    /// Fetches the active L1 manifest summary via `GET /v1/<domain>/catalog/_manifest`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on non-404 HTTP, selector encoding, or CBOR failure.
    pub async fn catalog_manifest(
        &self,
        domain: &Domain,
        selector: Option<&Selector>,
    ) -> Result<Option<(ManifestSummary, u64)>, StoreError> {
        let sel_bytes = match selector {
            Some(sel) => encode_selector(sel)?,
            None => Vec::new(),
        };
        let route = Route::CatalogManifest(domain.clone());
        let resp = self
            .send_signed_idempotent(&route, None, &sel_bytes, &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "GET catalog _manifest"));
        }
        let summary = decode_manifest_summary(&resp.body)?;
        Ok(Some((summary, resp.store_now)))
    }

    /// Submits a signed provenance endorsement via `POST /v1/<domain>/provenance/endorse`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on encoding or HTTP failure.
    pub async fn endorse(
        &self,
        domain: &Domain,
        endorsement: &Endorsement,
    ) -> Result<u64, StoreError> {
        let route = Route::Endorse(domain.clone());
        let body = Bytes::from(endorsement.encode()?);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "POST provenance endorse"));
        }
        Ok(resp.store_now)
    }

    /// Submits a domain-scoped permanent recall via `POST /v1/<domain>/provenance/recall`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on encoding or HTTP failure.
    pub async fn recall(
        &self,
        domain: &Domain,
        entry: &RecallEntry,
        root: Option<&RootBlock>,
    ) -> Result<u64, StoreError> {
        let route = Route::Recall(domain.clone());
        let body = Bytes::from(encode_recall_request(entry, root)?);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "POST provenance recall"));
        }
        Ok(resp.store_now)
    }

    /// Submits a store-wide global permanent recall via `POST /v1/provenance/recall`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on encoding or HTTP failure.
    pub async fn global_recall(
        &self,
        entry: &RecallEntry,
        root: Option<&RootBlock>,
    ) -> Result<u64, StoreError> {
        let route = Route::GlobalRecall;
        let body = Bytes::from(encode_recall_request(entry, root)?);
        let resp = self
            .send_signed_idempotent(&route, Some(body), &[], &[], MAX_METADATA_RESPONSE_BYTES)
            .await?;
        if !resp.status.is_success() {
            return Err(self.map_error_response(&resp, "POST global recall"));
        }
        Ok(resp.store_now)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use terrane_authz::{
        Ed25519TokenScheme, Grant, Pattern, Proof, RootBlock, Verb, authorize, issue_token_ed25519,
    };
    use terrane_wire::encode_has_response;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::clock::{CounterNonceSource, ManualClock};

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        target: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    struct MockReply {
        status: u16,
        reason: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> RecordedRequest {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let Ok(n) = stream.read(&mut buf).await else {
                panic!("read request");
            };
            assert!(n > 0, "unexpected EOF reading request");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut first_parts = first.split_whitespace();
        let method = first_parts.next().unwrap_or("").to_owned();
        let target = first_parts.next().unwrap_or("").to_owned();

        let mut headers = BTreeMap::new();
        let mut content_len = 0usize;
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if lower == "content-length" {
                    content_len = val.parse::<usize>().unwrap_or(0);
                }
                headers.insert(lower, val);
            }
        }

        let mut body = raw[header_end..].to_vec();
        while body.len() < content_len {
            let Ok(n) = stream.read(&mut buf).await else {
                panic!("read body");
            };
            assert!(n > 0, "unexpected EOF reading body");
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(content_len);

        RecordedRequest {
            method,
            target,
            headers,
            body,
        }
    }

    async fn spawn_mock_server<F>(
        expected_requests: usize,
        handler: F,
    ) -> (
        Url,
        Arc<Mutex<Vec<RecordedRequest>>>,
        tokio::task::JoinHandle<()>,
    )
    where
        F: Fn(usize, &RecordedRequest) -> MockReply + Send + Sync + 'static,
    {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind mock server");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let Ok(url) = Url::parse(&format!("http://{addr}")) else {
            panic!("parse url");
        };
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let handle = tokio::spawn(async move {
            for idx in 0..expected_requests {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let req = read_http_request(&mut stream).await;
                if let Ok(mut guard) = recorded_clone.lock() {
                    guard.push(req.clone());
                }
                let reply = handler(idx, &req);
                let mut wire = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status,
                    reply.reason,
                    reply.body.len()
                );
                for (k, v) in &reply.headers {
                    wire.push_str(&format!("{k}: {v}\r\n"));
                }
                wire.push_str("\r\n");
                let _ = stream.write_all(wire.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            }
        });
        (url, recorded, handle)
    }

    fn make_test_client(
        base_url: Url,
        max_retries: usize,
    ) -> (HttpGatewayClient, SigningKey, Arc<ManualClock>) {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let root = RootBlock {
            subject: b"tester".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: Pattern {
                    segments: Vec::new(),
                    rest: true,
                },
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: 1_800_000_000,
            holder: holder.verifying_key().to_bytes().to_vec(),
            claims: Vec::new(),
        };
        let Ok(token) = issue_token_ed25519(&issuer, root) else {
            panic!("issue token");
        };
        let clock = Arc::new(ManualClock::new(10, 1_700_000_000));
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(gw) = HttpGatewayClient::with_client_builder(
            Client::builder().no_proxy(),
            base_url,
            token,
            holder,
            Arc::clone(&clock) as Arc<dyn Clock>,
            nonces,
            max_retries,
        ) else {
            panic!("construct client");
        };
        (gw, issuer, clock)
    }

    #[test]
    fn each_attempt_resigns_with_fresh_nonce_and_signs_path_prefix() {
        let Ok(url) = Url::parse("https://gateway.example.invalid/terrane") else {
            panic!("url");
        };
        let (gw, issuer, clock) = make_test_client(url, 2);

        let route = Route::Has(Domain::Public);
        let body = b"sample-has-body";
        let Ok(Some((auth1, proof1_b64))) = gw.sign_route_attempt(&route, body) else {
            panic!("sign 1");
        };
        clock.advance(1);
        let Ok(Some((auth2, proof2_b64))) = gw.sign_route_attempt(&route, body) else {
            panic!("sign 2");
        };
        assert_eq!(auth1, auth2);
        assert_ne!(proof1_b64, proof2_b64);

        let Ok(p1) = Proof::parse_header(proof1_b64.as_bytes()) else {
            panic!("parse proof 1");
        };
        let Ok(p2) = Proof::parse_header(proof2_b64.as_bytes()) else {
            panic!("parse proof 2");
        };
        assert_ne!(p1.nonce, p2.nonce);
        assert_eq!(p1.timestamp, 1_700_000_000);
        assert_eq!(p2.timestamp, 1_700_000_001);

        let Some(authz_req) = route.required() else {
            panic!("required authz");
        };
        // Envelope target MUST include the base URL path prefix `/terrane`!
        let env2 = Envelope::of(
            route.method().as_bytes(),
            b"/terrane/v1/public/has",
            body,
            &p2,
        );
        let scheme = Ed25519TokenScheme::new(&env2);
        let issuers = vec![issuer.verifying_key().to_bytes().to_vec()];
        assert!(authorize(
            &scheme,
            &issuers,
            p2.timestamp,
            &gw.token,
            &authz_req,
            &p2.signature,
        ));
    }

    #[tokio::test]
    async fn gateway_client_handles_421_misdirected_resign_307_no_credential_leak_202_pending_412_cbor_and_no_ref_retry()
     {
        // 1. 307 Temporary Redirect: target server receives GET WITHOUT Authorization or Terrane-Proof.
        let (cdn_url, cdn_reqs, cdn_handle) = spawn_mock_server(1, |_idx, _req| MockReply {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Date".to_owned(),
                "Thu, 01 Jan 1970 00:05:00 GMT".to_owned(),
            )],
            body: b"pack-bytes-from-cdn".to_vec(),
        })
        .await;
        let redirect_target = format!("{cdn_url}presigned/object");
        let (gw307_url, gw307_reqs, gw307_handle) =
            spawn_mock_server(1, move |_idx, _req| MockReply {
                status: 307,
                reason: "Temporary Redirect",
                headers: vec![
                    ("Location".to_owned(), redirect_target.clone()),
                    (
                        "Date".to_owned(),
                        "Thu, 01 Jan 1970 00:04:00 GMT".to_owned(),
                    ),
                ],
                body: Vec::new(),
            })
            .await;

        let (gw307, _, _) = make_test_client(gw307_url, 2);
        let pack_id = Digest::new([0xAA; 32]);
        let Ok(Some((bytes, _))) = gw307.get_pack(&Domain::Public, pack_id, None).await else {
            panic!("get_pack across 307");
        };
        assert_eq!(bytes, Bytes::from_static(b"pack-bytes-from-cdn"));
        let _ = gw307_handle.await;
        let _ = cdn_handle.await;

        let gw_captured = gw307_reqs.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(gw_captured[0].method, "GET");
        assert!(gw_captured[0].target.starts_with("/v1/public/packs/"));
        assert!(gw_captured[0].body.is_empty());
        assert!(gw_captured[0].headers.contains_key("authorization"));
        assert!(gw_captured[0].headers.contains_key("terrane-proof"));

        let cdn_captured = cdn_reqs.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(cdn_captured.len(), 1);
        assert!(
            !cdn_captured[0].headers.contains_key("authorization"),
            "307 redirect leaked Authorization header!"
        );
        assert!(
            !cdn_captured[0].headers.contains_key("terrane-proof"),
            "307 redirect leaked Terrane-Proof header!"
        );

        // 2. 421 Misdirected Request -> re-signs against `home` URL with fresh nonce!
        let Ok(has_ok_body) = encode_has_response(&[true]) else {
            panic!("encode has");
        };
        let (home_url, home_reqs, home_handle) =
            spawn_mock_server(1, move |_idx, _req| MockReply {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:06:00 GMT".to_owned(),
                )],
                body: has_ok_body.clone(),
            })
            .await;
        let Ok(Some(not_served_body)) =
            Outcome::NotServed(home_url.as_str().as_bytes().to_vec()).encode_body()
        else {
            panic!("encode 421");
        };
        let (edge_url, edge_reqs, edge_handle) =
            spawn_mock_server(1, move |_idx, _req| MockReply {
                status: 421,
                reason: "Misdirected Request",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:06:00 GMT".to_owned(),
                )],
                body: not_served_body.clone(),
            })
            .await;

        let (gw421, _, _) = make_test_client(edge_url, 2);
        let gw421 = gw421.with_allowed_homes(vec![home_url.clone()]);
        let Ok((bits, store_now)) = gw421.has(&Domain::Public, &[pack_id]).await else {
            panic!("has across 421");
        };
        assert_eq!(bits, vec![true]);
        assert_eq!(store_now, 360);
        let _ = edge_handle.await;
        let _ = home_handle.await;
        let edge_proof = edge_reqs
            .lock()
            .ok()
            .and_then(|g| g[0].headers.get("terrane-proof").cloned());
        let home_proof = home_reqs
            .lock()
            .ok()
            .and_then(|g| g[0].headers.get("terrane-proof").cloned());
        assert_ne!(
            edge_proof, home_proof,
            "421 hop must re-sign with fresh proof"
        );

        // 3. 202 Pending on PUT pack + 412 Conflict on POST wal + NO blind retry on 503 POST wal!
        let Ok(Some(conflict_body)) = Outcome::Conflict.encode_body() else {
            panic!("encode 412");
        };
        let Ok(Some(unavail_body)) = Outcome::Unavailable(7).encode_body() else {
            panic!("encode 503");
        };
        let wal_503_hits = Arc::new(AtomicUsize::new(0));
        let wal_503_hits_clone = Arc::clone(&wal_503_hits);
        let (srv_url, _, srv_handle) = spawn_mock_server(3, move |idx, _req| match idx {
            0 => MockReply {
                status: 202,
                reason: "Accepted",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:07:00 GMT".to_owned(),
                )],
                body: Vec::new(),
            },
            1 => MockReply {
                status: 412,
                reason: "Precondition Failed",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:07:01 GMT".to_owned(),
                )],
                body: conflict_body.clone(),
            },
            _ => {
                wal_503_hits_clone.fetch_add(1, Ordering::SeqCst);
                MockReply {
                    status: 503,
                    reason: "Service Unavailable",
                    headers: vec![(
                        "Date".to_owned(),
                        "Thu, 01 Jan 1970 00:07:02 GMT".to_owned(),
                    )],
                    body: unavail_body.clone(),
                }
            }
        })
        .await;

        let (gw_srv, _, _) = make_test_client(srv_url, 3);
        let Ok(pack_out) = gw_srv
            .put_pack(&Domain::Public, pack_id, Bytes::from_static(b"pack"))
            .await
        else {
            panic!("put_pack 202");
        };
        assert_eq!(pack_out, PackPutOutcome::Pending { store_now: 420 });

        let Ok(conflict_out) = gw_srv
            .append_wal(&Domain::Public, b"writer-1", Bytes::from_static(b"seg"))
            .await
        else {
            panic!("append_wal 412");
        };
        assert_eq!(conflict_out, WalAppendOutcome::Conflict { store_now: 421 });

        let err = gw_srv
            .append_wal(&Domain::Public, b"writer-1", Bytes::from_static(b"seg"))
            .await;
        assert!(matches!(
            err,
            Err(StoreError::WalWriteReread {
                status: Some(503),
                retry_after_secs: Some(7),
                ..
            })
        ));
        assert_eq!(
            wal_503_hits.load(Ordering::SeqCst),
            1,
            "POST wal MUST NEVER blindly retry on 503!"
        );
        let _ = srv_handle.await;

        // 4. get_pack zero-length range sends ZERO requests; 206 vs 200 strictly verified.
        let (rng_url, rng_reqs, rng_handle) = spawn_mock_server(3, |idx, _req| match idx {
            0 => MockReply {
                status: 206,
                reason: "Partial Content",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:08:00 GMT".to_owned(),
                )],
                body: b"abcd".to_vec(),
            },
            1 => MockReply {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:08:01 GMT".to_owned(),
                )],
                body: b"full-pack-body".to_vec(),
            },
            _ => MockReply {
                status: 206,
                reason: "Partial Content",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:08:02 GMT".to_owned(),
                )],
                body: b"partial-unexpected".to_vec(),
            },
        })
        .await;

        let (gw_rng, _, _) = make_test_client(rng_url, 0);
        let zero_range = gw_rng
            .get_pack(
                &Domain::Public,
                pack_id,
                Some(ByteRange {
                    offset: 10,
                    length: 0,
                }),
            )
            .await;
        assert!(matches!(
            zero_range,
            Err(StoreError::InvalidResponse { .. })
        ));

        let Ok(Some((slice, _))) = gw_rng
            .get_pack(
                &Domain::Public,
                pack_id,
                Some(ByteRange {
                    offset: 0,
                    length: 4,
                }),
            )
            .await
        else {
            panic!("206 range");
        };
        assert_eq!(slice, Bytes::from_static(b"abcd"));

        let wrong_200 = gw_rng
            .get_pack(
                &Domain::Public,
                pack_id,
                Some(ByteRange {
                    offset: 0,
                    length: 4,
                }),
            )
            .await;
        assert!(matches!(wrong_200, Err(StoreError::InvalidResponse { .. })));

        let wrong_206 = gw_rng.get_pack(&Domain::Public, pack_id, None).await;
        assert!(matches!(wrong_206, Err(StoreError::InvalidResponse { .. })));

        let _ = rng_handle.await;
        let rng_captured = rng_reqs.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(
            rng_captured.len(),
            3,
            "zero-length range must not hit network"
        );
        assert_eq!(
            rng_captured[0].headers.get("range").map(String::as_str),
            Some("bytes=0-3")
        );

        // 5. Idempotent `has` retries on `503 Unavailable(0)` with fresh nonce + bounded delay.
        let Ok(Some(unavail_zero)) = Outcome::Unavailable(0).encode_body() else {
            panic!("encode 503");
        };
        let Ok(has_ok_retry) = encode_has_response(&[false]) else {
            panic!("encode has retry");
        };
        let (retry_url, retry_reqs, retry_handle) = spawn_mock_server(2, move |idx, _req| {
            if idx == 0 {
                MockReply {
                    status: 503,
                    reason: "Service Unavailable",
                    headers: vec![(
                        "Date".to_owned(),
                        "Thu, 01 Jan 1970 00:09:00 GMT".to_owned(),
                    )],
                    body: unavail_zero.clone(),
                }
            } else {
                MockReply {
                    status: 200,
                    reason: "OK",
                    headers: vec![(
                        "Date".to_owned(),
                        "Thu, 01 Jan 1970 00:09:01 GMT".to_owned(),
                    )],
                    body: has_ok_retry.clone(),
                }
            }
        })
        .await;
        let (gw_retry, _, _) = make_test_client(retry_url, 2);
        let Ok((retry_bits, retry_now)) = gw_retry.has(&Domain::Public, &[pack_id]).await else {
            panic!("has retry after 503");
        };
        assert_eq!(retry_bits, vec![false]);
        assert_eq!(retry_now, 541);
        let _ = retry_handle.await;
        let retry_captured = retry_reqs.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(retry_captured.len(), 2);
        assert_ne!(
            retry_captured[0].headers.get("terrane-proof"),
            retry_captured[1].headers.get("terrane-proof"),
            "idempotent retry must re-sign with fresh proof"
        );
    }

    #[test]
    fn redirect_and_misdirected_validation_blocks_downgrades_and_untrusted_origins() {
        let Ok(https_edge) = Url::parse("https://edge.example.com") else {
            panic!("parse https edge");
        };
        let Ok(http_downgrade) = Url::parse("http://edge.example.com/presigned") else {
            panic!("parse http downgrade");
        };
        let Ok(https_cdn) = Url::parse("https://cdn.example.net/obj") else {
            panic!("parse https cdn");
        };
        let Ok(file_target) = Url::parse("file:///etc/passwd") else {
            panic!("parse file url");
        };

        assert!(HttpGatewayClient::validate_redirect_target(&https_edge, &http_downgrade).is_err());
        assert!(HttpGatewayClient::validate_redirect_target(&https_edge, &file_target).is_err());
        assert!(HttpGatewayClient::validate_redirect_target(&https_edge, &https_cdn).is_ok());

        let (gw, _, _) = make_test_client(https_edge.clone(), 0);
        let Ok(untrusted_home) = Url::parse("https://evil.example.org") else {
            panic!("parse evil home");
        };
        let Ok(same_origin_home) = Url::parse("https://edge.example.com/v2") else {
            panic!("parse same origin home");
        };
        let Ok(creds_home) = Url::parse("https://user:pass@edge.example.com") else {
            panic!("parse creds home");
        };
        assert!(
            gw.validate_misdirected_home(&https_edge, &http_downgrade)
                .is_err()
        );
        assert!(
            gw.validate_misdirected_home(&https_edge, &untrusted_home)
                .is_err()
        );
        assert!(
            gw.validate_misdirected_home(&https_edge, &creds_home)
                .is_err()
        );
        assert!(
            gw.validate_misdirected_home(&https_edge, &same_origin_home)
                .is_ok()
        );

        let Ok(trusted_home) = Url::parse("https://home.example.com") else {
            panic!("parse trusted home");
        };
        let gw_allowed = gw.with_allowed_homes(vec![trusted_home.clone(), http_downgrade.clone()]);
        assert!(
            gw_allowed
                .validate_misdirected_home(&https_edge, &trusted_home)
                .is_ok()
        );
        // Even if an HTTP URL is passed in allowed_homes, HTTPS -> HTTP downgrade is still refused.
        assert!(
            gw_allowed
                .validate_misdirected_home(&https_edge, &http_downgrade)
                .is_err()
        );

        // Cross-port loopback redirection without explicit allowlist is refused,
        // and query/fragment on home URLs are always refused.
        let Ok(loopback_a) = Url::parse("http://127.0.0.1:8080") else {
            panic!("loopback a");
        };
        let Ok(loopback_b) = Url::parse("http://127.0.0.1:9090") else {
            panic!("loopback b");
        };
        let Ok(query_home) = Url::parse("https://edge.example.com/v2?x=1") else {
            panic!("query home");
        };
        let Ok(frag_home) = Url::parse("https://edge.example.com/v2#frag") else {
            panic!("frag home");
        };
        let (gw_loop, _, _) = make_test_client(loopback_a.clone(), 0);
        assert!(
            gw_loop
                .validate_misdirected_home(&loopback_a, &loopback_b)
                .is_err()
        );
        assert!(
            gw_allowed
                .validate_misdirected_home(&https_edge, &query_home)
                .is_err()
        );
        assert!(
            gw_allowed
                .validate_misdirected_home(&https_edge, &frag_home)
                .is_err()
        );
    }

    #[tokio::test]
    async fn gateway_client_rejects_untrusted_421_and_mismatched_206_lengths() {
        let pack_id = Digest::new([0xBB; 32]);

        // 1. Cross-origin 421 NotServed to an untrusted host fails closed without leaking credentials.
        let Ok(Some(ssrf_body)) =
            Outcome::NotServed(b"http://169.254.169.254".to_vec()).encode_body()
        else {
            panic!("encode 421 ssrf");
        };
        let (edge_url, _, edge_handle) = spawn_mock_server(1, move |_idx, _req| MockReply {
            status: 421,
            reason: "Misdirected Request",
            headers: vec![(
                "Date".to_owned(),
                "Thu, 01 Jan 1970 00:10:00 GMT".to_owned(),
            )],
            body: ssrf_body.clone(),
        })
        .await;
        let (gw, _, _) = make_test_client(edge_url, 0);
        assert!(matches!(
            gw.has(&Domain::Public, &[pack_id]).await,
            Err(StoreError::Http {
                status: Some(421),
                ..
            })
        ));
        let _ = edge_handle.await;

        // 2. 206 Partial Content with short body OR oversized body fails closed.
        let (range_url, _, range_handle) = spawn_mock_server(2, |idx, _req| match idx {
            0 => MockReply {
                status: 206,
                reason: "Partial Content",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:10:01 GMT".to_owned(),
                )],
                body: b"ab".to_vec(),
            },
            _ => MockReply {
                status: 206,
                reason: "Partial Content",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:10:02 GMT".to_owned(),
                )],
                body: b"abcdef".to_vec(),
            },
        })
        .await;
        let (gw_range, _, _) = make_test_client(range_url, 0);
        let req_range = Some(ByteRange {
            offset: 0,
            length: 4,
        });
        assert!(matches!(
            gw_range.get_pack(&Domain::Public, pack_id, req_range).await,
            Err(StoreError::InvalidResponse { .. })
        ));
        assert!(matches!(
            gw_range.get_pack(&Domain::Public, pack_id, req_range).await,
            Err(StoreError::InvalidResponse { .. })
        ));
        let _ = range_handle.await;
    }

    #[tokio::test]
    async fn list_packs_retries_503_follows_421_home_redirect_and_captures_date() {
        let pack_a = Digest::new([0x41; 32]);
        let pack_b = Digest::new([0x42; 32]);
        let Ok(cbor_packs) = terrane_cbor::encode(&CborValue::Array(vec![
            CborValue::Bytes(pack_a.as_bytes().to_vec()),
            CborValue::Bytes(pack_b.as_bytes().to_vec()),
        ])) else {
            panic!("encode pack list");
        };

        // Home server returns 503 on attempt 1, then 200 OK with Date header on attempt 2.
        let cbor_for_home = cbor_packs.clone();
        let (home_url, home_reqs, home_handle) = spawn_mock_server(2, move |idx, _req| match idx {
            0 => MockReply {
                status: 503,
                reason: "Service Unavailable",
                headers: vec![
                    ("Retry-After".to_owned(), "0".to_owned()),
                    (
                        "Date".to_owned(),
                        "Thu, 01 Jan 1970 00:10:00 GMT".to_owned(),
                    ),
                ],
                body: Vec::new(),
            },
            _ => MockReply {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:16:40 GMT".to_owned(),
                )],
                body: cbor_for_home.clone(),
            },
        })
        .await;

        // Edge server returns 421 Misdirected Request pointing to `home_url`.
        let Ok(Some(not_served_body)) =
            Outcome::NotServed(home_url.as_str().as_bytes().to_vec()).encode_body()
        else {
            panic!("encode 421 body");
        };
        let (edge_url, edge_reqs, edge_handle) =
            spawn_mock_server(1, move |_idx, _req| MockReply {
                status: 421,
                reason: "Misdirected Request",
                headers: vec![(
                    "Date".to_owned(),
                    "Thu, 01 Jan 1970 00:10:00 GMT".to_owned(),
                )],
                body: not_served_body.clone(),
            })
            .await;

        let (gw, _, _) = make_test_client(edge_url, 2);
        let gw = gw.with_allowed_homes(vec![home_url]);

        let Ok((packs, store_now)) = gw.list_packs(&Domain::Public).await else {
            panic!("list_packs across 421 + 503 retry");
        };
        assert_eq!(packs, vec![pack_a, pack_b]);
        // Thu, 01 Jan 1970 00:16:40 GMT == 1000s
        assert_eq!(store_now, 1_000);

        let _ = edge_handle.await;
        let _ = home_handle.await;

        let Ok(e_guard) = edge_reqs.lock() else {
            panic!("edge lock");
        };
        assert_eq!(e_guard.len(), 1);
        assert_eq!(e_guard[0].target, "/v1/public/packs");

        let Ok(h_guard) = home_reqs.lock() else {
            panic!("home lock");
        };
        assert_eq!(h_guard.len(), 2);
        // Each retry MUST carry a distinct fresh proof nonce.
        assert_ne!(
            h_guard[0].headers.get("terrane-proof"),
            h_guard[1].headers.get("terrane-proof")
        );
    }
}
