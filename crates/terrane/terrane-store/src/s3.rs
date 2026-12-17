//! S3 / GCS / R2 / MinIO [`ObjectStore`] backend powered by `aws-sdk-s3`.
//!
//! Supports AWS S3, Cloudflare R2, MinIO, and Google Cloud Storage (`gs://`)
//! via the GCS XML API S3 interoperability endpoint ([`S3Config::for_gcs`]).
//!
//! # Conditional-write semantics
//!
//! - Standard S3 (`gcs_interop = false`):
//!   - `create`: `PutObject` with `If-None-Match: *`. Maps **both** HTTP `412`
//!     (`PreconditionFailed`) **and** HTTP `409` (`ConditionalRequestConflict`,
//!     emitted by AWS S3 and Cloudflare R2 under concurrent conditional writes)
//!     to [`CreateOutcome::Taken`].
//!   - `swap`: `PutObject` with `If-Match: <etag>`. Maps both HTTP `412` and
//!     `409` to [`SwapOutcome::Mismatch`].
//! - GCS XML API interoperability (`gcs_interop = true`, enabled by
//!   [`S3Config::for_gcs`]):
//!   - `create`: `PutObject` with `x-goog-if-generation-match: 0`.
//!   - `swap`: `PutObject` with `x-goog-if-generation-match: <generation>`.
//!   - `get`, `head`, `create`, `swap`: prefer the `x-goog-generation` response
//!     header as the opaque concurrency token, falling back to `ETag` if absent.
//! - Checksums: configures `RequestChecksumCalculation::WhenRequired` and
//!   `ResponseChecksumValidation::WhenRequired` so `aws-sdk-s3` does not send
//!   `aws-chunked` trailing checksums rejected by GCS XML API.
//! - `store_now`: extracts the HTTP `Date:` response header via an SDK
//!   interceptor and parses it with [`crate::http_date::parse_http_date`].

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_credential_types::Credentials;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::interceptors::{
    BeforeDeserializationInterceptorContextRef, BeforeTransmitInterceptorContextRef,
};
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{
    Intercept, Region, RequestChecksumCalculation, ResponseChecksumValidation, RuntimeComponents,
};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream as S3ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt as _, TryStreamExt as _};
use tokio_util::io::ReaderStream;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::backend::{ByteStream, ObjectStore};
use crate::error::StoreError;
use crate::http_date::parse_http_date;
use crate::model::{CreateOutcome, GetResult, HeadResult, ListEntry, ListPage, SwapOutcome};

/// Threshold above which [`S3Store::create_stream`] switches from single-shot
/// conditional `PutObject` to S3 Multipart Upload (8 MiB; minimum S3 part size
/// is 5 MiB).
const S3_MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;

/// Streaming read buffer size (64 KiB) for [`S3Store::get_stream`].
const S3_STREAM_READ_BUF: usize = 64 * 1024;

/// Default Google Cloud Storage XML API (S3 interoperability) endpoint URL.
pub const GCS_XML_ENDPOINT: &str = "https://storage.googleapis.com";

/// Default region string used for Google Cloud Storage XML API requests.
pub const GCS_DEFAULT_REGION: &str = "auto";

/// Default TCP/TLS connection timeout configured on [`S3Store::from_config`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default socket read timeout configured on [`S3Store::from_config`].
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-attempt timeout configured on [`S3Store::from_config`].
pub const DEFAULT_OPERATION_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(90);

/// Default end-to-end operation timeout configured on [`S3Store::from_config`].
pub const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(180);

/// Configuration for constructing an [`S3Store`] against AWS S3, Google Cloud
/// Storage (`gs://`), Cloudflare R2, MinIO, or another S3-compatible endpoint.
#[derive(Debug, Clone)]
pub struct S3Config {
    /// Bucket name.
    pub bucket: String,
    /// Optional key prefix applied transparently to every operation.
    pub prefix: String,
    /// AWS region (e.g., `"us-east-1"` or `"auto"` for GCS/R2).
    pub region: String,
    /// Optional custom endpoint URL (required for GCS / MinIO / R2 / local mocks).
    pub endpoint_url: Option<String>,
    /// Force path-style addressing (`true` for GCS XML API, MinIO, and local S3 mocks).
    pub force_path_style: bool,
    /// Enable Google Cloud Storage XML API interoperability headers
    /// (`x-goog-if-generation-match` on conditional writes and
    /// `x-goog-generation` extraction on responses).
    pub gcs_interop: bool,
    /// Optional static access key / secret key credentials; when `None`, the
    /// default AWS SDK credential chain is used.
    pub credentials: Option<S3Credentials>,
}

/// Static S3 access credentials.
///
/// All secret fields (`access_key_id`, `secret_access_key`, and optional
/// `session_token`) are redacted in [`fmt::Debug`] output and zeroized in place
/// on [`Drop`] via [`Zeroize`] and [`ZeroizeOnDrop`].
#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    /// AWS or GCS HMAC access key ID.
    pub access_key_id: String,
    /// AWS or GCS HMAC secret access key.
    pub secret_access_key: String,
    /// Optional temporary session token.
    pub session_token: Option<String>,
}

impl Zeroize for S3Credentials {
    fn zeroize(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(ref mut token) = self.session_token {
            token.zeroize();
        }
    }
}

impl Drop for S3Credentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for S3Credentials {}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl S3Config {
    /// Builds a standard S3 [`S3Config`] with `gcs_interop = false` and
    /// `force_path_style = false`.
    #[must_use]
    pub fn for_s3(bucket: String, prefix: String, region: String) -> Self {
        Self {
            bucket,
            prefix,
            region,
            endpoint_url: None,
            force_path_style: false,
            gcs_interop: false,
            credentials: None,
        }
    }

    /// Builds an [`S3Config`] targeting Google Cloud Storage (`gs://`) over its
    /// S3-compatible XML API (`gcs_interop = true`).
    ///
    /// Defaults `endpoint_url` to [`GCS_XML_ENDPOINT`]
    /// (`https://storage.googleapis.com`), sets `region` to [`GCS_DEFAULT_REGION`]
    /// (`"auto"`), enables path-style addressing (`force_path_style = true`),
    /// and enables GCS conditional-generation headers (`gcs_interop = true`).
    ///
    /// HMAC credentials are resolved in order:
    /// 1. Explicit `credentials` argument `(access_key_id, secret_access_key)`.
    /// 2. Environment variables `GCS_ACCESS_KEY_ID` and `GCS_SECRET_ACCESS_KEY`.
    /// 3. Fallback environment variables `AWS_ACCESS_KEY_ID` and
    ///    `AWS_SECRET_ACCESS_KEY` (with optional `AWS_SESSION_TOKEN`).
    /// 4. `None` (defers to the default AWS SDK credential chain).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::S3`] if only one half of the `GCS_ACCESS_KEY_ID` /
    /// `GCS_SECRET_ACCESS_KEY` (or `AWS_ACCESS_KEY_ID` /
    /// `AWS_SECRET_ACCESS_KEY`) environment variable pair is set.
    pub fn for_gcs(
        bucket: String,
        prefix: String,
        endpoint_url: Option<String>,
        credentials: Option<(String, String)>,
    ) -> Result<Self, StoreError> {
        Self::for_gcs_with_env(bucket, prefix, endpoint_url, credentials, |key| {
            std::env::var(key).ok()
        })
    }

    fn for_gcs_with_env<F>(
        bucket: String,
        prefix: String,
        endpoint_url: Option<String>,
        credentials: Option<(String, String)>,
        env: F,
    ) -> Result<Self, StoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let resolved_endpoint = endpoint_url
            .filter(|url| !url.trim().is_empty())
            .unwrap_or_else(|| GCS_XML_ENDPOINT.to_owned());
        let resolved_creds = resolve_gcs_credentials(credentials, env)?;

        Ok(Self {
            bucket,
            prefix,
            region: GCS_DEFAULT_REGION.to_owned(),
            endpoint_url: Some(resolved_endpoint),
            force_path_style: true,
            gcs_interop: true,
            credentials: resolved_creds,
        })
    }
}

fn non_empty_env<F>(env: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    env(key).filter(|val| !val.is_empty())
}

fn resolve_gcs_credentials<F>(
    explicit: Option<(String, String)>,
    env: F,
) -> Result<Option<S3Credentials>, StoreError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some((access_key_id, secret_access_key)) = explicit {
        return Ok(Some(S3Credentials {
            access_key_id,
            secret_access_key,
            session_token: None,
        }));
    }

    match (
        non_empty_env(&env, "GCS_ACCESS_KEY_ID"),
        non_empty_env(&env, "GCS_SECRET_ACCESS_KEY"),
    ) {
        (Some(access_key_id), Some(secret_access_key)) => {
            return Ok(Some(S3Credentials {
                access_key_id,
                secret_access_key,
                session_token: None,
            }));
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(StoreError::S3 {
                operation: "for_gcs",
                message: "both GCS_ACCESS_KEY_ID and GCS_SECRET_ACCESS_KEY must be set together"
                    .to_owned(),
            });
        }
        (None, None) => {}
    }

    match (
        non_empty_env(&env, "AWS_ACCESS_KEY_ID"),
        non_empty_env(&env, "AWS_SECRET_ACCESS_KEY"),
    ) {
        (Some(access_key_id), Some(secret_access_key)) => Ok(Some(S3Credentials {
            access_key_id,
            secret_access_key,
            session_token: non_empty_env(&env, "AWS_SESSION_TOKEN"),
        })),
        (Some(_), None) | (None, Some(_)) => Err(StoreError::S3 {
            operation: "for_gcs",
            message: "both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together"
                .to_owned(),
        }),
        (None, None) => Ok(None),
    }
}

fn is_gcs_bucket_char(ch: char) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '.' | '_')
}

/// Parses a canonical Google Cloud Storage URL `gs://bucket[/prefix]` into
/// `(bucket, prefix)`.
///
/// An optional single trailing `/` on the URL is stripped so callers can pass
/// the result directly into [`S3Config::for_gcs`]. Returns `None` if the URL
/// does not start with `gs://`, contains ASCII control characters, whitespace,
/// query (`?`), or fragment (`#`), has an empty, uppercase, or otherwise
/// invalid bucket name, or contains empty (`//`, `///`), `.`, or `..` path
/// segments.
#[must_use]
pub fn parse_gs_url(url: &str) -> Option<(String, String)> {
    if url
        .chars()
        .any(|ch| ch.is_ascii_control() || ch.is_whitespace() || matches!(ch, '?' | '#'))
    {
        return None;
    }

    let rest = url.strip_prefix("gs://")?;
    let (bucket, raw_prefix) = match rest.split_once('/') {
        Some((b, p)) => (b, p),
        None => (rest, ""),
    };

    if bucket.is_empty()
        || bucket == "."
        || bucket == ".."
        || !bucket.chars().all(is_gcs_bucket_char)
    {
        return None;
    }

    if raw_prefix.is_empty() {
        return Some((bucket.to_owned(), String::new()));
    }

    // Reject leading slashes (`gs://bucket//` or `gs://bucket///prefix`) before
    // stripping at most one trailing slash.
    if raw_prefix.starts_with('/') {
        return None;
    }
    let normalized_prefix = raw_prefix.strip_suffix('/').unwrap_or(raw_prefix);
    for segment in normalized_prefix.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
    }

    Some((bucket.to_owned(), normalized_prefix.to_owned()))
}

/// S3 / GCS / R2 / MinIO [`ObjectStore`] implementation.
#[derive(Clone)]
pub struct S3Store {
    client: Client,
    bucket: String,
    prefix: String,
    gcs_interop: bool,
}

impl fmt::Debug for S3Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Store")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("gcs_interop", &self.gcs_interop)
            .finish()
    }
}

impl S3Store {
    /// Wraps an already-configured [`aws_sdk_s3::Client`] targeting `bucket`
    /// with an optional key `prefix`.
    #[must_use]
    pub fn from_client(
        client: Client,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        let mut prefix = prefix.into();
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        Self {
            client,
            bucket: bucket.into(),
            prefix,
            gcs_interop: false,
        }
    }

    /// Enables or disables Google Cloud Storage XML API interoperability mode
    /// (`x-goog-if-generation-match` / `x-goog-generation`).
    #[must_use]
    pub const fn with_gcs_interop(mut self, gcs_interop: bool) -> Self {
        self.gcs_interop = gcs_interop;
        self
    }

    /// Builds an [`S3Store`] from [`S3Config`] using `BehaviorVersion::latest()`,
    /// explicit network/operation timeouts, and `WhenRequired` checksum settings
    /// for GCS XML API compatibility.
    pub async fn from_config(config: S3Config) -> Self {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(config.region.clone()));
        if let Some(creds) = config.credentials {
            loader = loader.credentials_provider(Credentials::new(
                creds.access_key_id.clone(),
                creds.secret_access_key.clone(),
                creds.session_token.clone(),
                None,
                "terrane-store",
            ));
        }
        let shared = loader.load().await;
        let timeout_config = TimeoutConfig::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .read_timeout(DEFAULT_READ_TIMEOUT)
            .operation_attempt_timeout(DEFAULT_OPERATION_ATTEMPT_TIMEOUT)
            .operation_timeout(DEFAULT_OPERATION_TIMEOUT)
            .build();
        let mut builder = aws_sdk_s3::config::Builder::from(&shared)
            .timeout_config(timeout_config)
            .force_path_style(config.force_path_style)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired);
        if let Some(endpoint) = config.endpoint_url {
            builder = builder.endpoint_url(endpoint);
        }
        let client = Client::from_conf(builder.build());
        Self::from_client(client, config.bucket, config.prefix).with_gcs_interop(config.gcs_interop)
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}{key}", self.prefix)
        }
    }

    fn strip_prefix<'a>(&self, full_key: &'a str) -> Option<&'a str> {
        if self.prefix.is_empty() {
            Some(full_key)
        } else {
            full_key.strip_prefix(&self.prefix)
        }
    }

    fn resolve_tag(
        &self,
        capture: &ResponseCapture,
        etag_header: Option<&str>,
        operation: &'static str,
    ) -> Result<String, StoreError> {
        if self.gcs_interop {
            return capture
                .generation()
                .ok_or_else(|| StoreError::InvalidResponse {
                    message: format!(
                        "{operation} response missing required x-goog-generation header in GCS interop mode"
                    ),
                });
        }
        require_etag(etag_header, operation)
    }
}

/// Captures HTTP response headers (`Date:` and `x-goog-generation:`) from an
/// S3 SDK call.
#[derive(Debug, Clone, Default)]
struct ResponseCapture {
    observed_date: Arc<Mutex<Option<Result<u64, String>>>>,
    observed_generation: Arc<Mutex<Option<String>>>,
}

impl ResponseCapture {
    fn new() -> Self {
        Self::default()
    }

    /// Clears captured headers prior to an HTTP attempt so stale headers from a
    /// failed attempt never leak into a retry.
    fn reset(&self) {
        if let Ok(mut guard) = self.observed_date.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.observed_generation.lock() {
            *guard = None;
        }
    }

    fn record_date(&self, raw_header: &str) {
        let parsed = parse_http_date(raw_header).ok_or_else(|| raw_header.to_owned());
        if let Ok(mut guard) = self.observed_date.lock() {
            *guard = Some(parsed);
        }
    }

    fn record_generation(&self, raw_header: Option<&str>) {
        let cleaned = raw_header
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(str::to_owned);
        if let Ok(mut guard) = self.observed_generation.lock() {
            *guard = cleaned;
        }
    }

    fn generation(&self) -> Option<String> {
        self.observed_generation
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    fn require_store_now(&self) -> Result<u64, StoreError> {
        let guard = self
            .observed_date
            .lock()
            .map_err(|_| StoreError::InvalidResponse {
                message: "S3 Date header capture lock poisoned".to_owned(),
            })?;
        match guard.as_ref() {
            Some(Ok(secs)) => Ok(*secs),
            Some(Err(raw)) => Err(StoreError::InvalidTimestamp {
                header: raw.clone(),
            }),
            None => Err(StoreError::InvalidResponse {
                message: "S3 response missing required HTTP Date header".to_owned(),
            }),
        }
    }
}

#[derive(Debug)]
struct ResponseCaptureInterceptor {
    capture: ResponseCapture,
}

impl Intercept for ResponseCaptureInterceptor {
    fn name(&self) -> &'static str {
        "TerraneS3ResponseCapture"
    }

    fn read_before_transmit(
        &self,
        _context: &BeforeTransmitInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut aws_sdk_s3::config::ConfigBag,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        self.capture.reset();
        Ok(())
    }

    fn read_before_deserialization(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut aws_sdk_s3::config::ConfigBag,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        self.capture.reset();
        let headers = context.response().headers();
        if let Some(date_hdr) = headers.get("date") {
            self.capture.record_date(date_hdr);
        }
        self.capture
            .record_generation(headers.get("x-goog-generation"));
        Ok(())
    }
}

/// Returns whether an S3 error status and service error code represent a missing
/// object (`NoSuchKey` / `NotFound`), explicitly NEVER treating `NoSuchBucket`
/// as an absent key.
#[must_use]
pub fn is_not_found_code(status: Option<u16>, code: Option<&str>) -> bool {
    match code {
        Some("NoSuchBucket") => false,
        Some(c) => matches!(c, "NoSuchKey" | "NotFound" | "404"),
        None => status == Some(404),
    }
}

/// Returns whether an S3 SDK error represents a missing object (`NoSuchKey` / `NotFound`).
fn is_not_found<E>(error: &SdkError<E, aws_sdk_s3::config::http::HttpResponse>) -> bool
where
    E: ProvideErrorMetadata,
{
    let status = error.raw_response().map(|resp| resp.status().as_u16());
    let code = error
        .as_service_error()
        .and_then(ProvideErrorMetadata::code);
    is_not_found_code(status, code)
}

fn require_etag(raw: Option<&str>, operation: &'static str) -> Result<String, StoreError> {
    match raw {
        Some(tag) if !tag.trim().is_empty() => Ok(tag.to_owned()),
        _ => Err(StoreError::InvalidResponse {
            message: format!("S3 `{operation}` response missing non-empty ETag"),
        }),
    }
}

/// Returns whether an S3 SDK error represents a conditional-write conflict:
/// HTTP `412 PreconditionFailed` OR HTTP `409 ConditionalRequestConflict`.
#[must_use]
pub fn is_conditional_conflict_code(status: Option<u16>, code: Option<&str>) -> bool {
    let status_matches = matches!(status, Some(412 | 409));
    let code_matches = matches!(
        code,
        Some("PreconditionFailed" | "ConditionalRequestConflict" | "412" | "409")
    );
    status_matches || code_matches
}

fn is_conditional_conflict<E>(error: &SdkError<E, aws_sdk_s3::config::http::HttpResponse>) -> bool
where
    E: ProvideErrorMetadata,
{
    let status = error.raw_response().map(|resp| resp.status().as_u16());
    let code = error
        .as_service_error()
        .and_then(ProvideErrorMetadata::code);
    is_conditional_conflict_code(status, code)
}

fn format_s3_error<E>(
    operation: &'static str,
    error: &SdkError<E, aws_sdk_s3::config::http::HttpResponse>,
) -> StoreError
where
    E: std::fmt::Display + ProvideErrorMetadata,
{
    let detail = error
        .as_service_error()
        .map(|svc| {
            let code = svc.code().unwrap_or("unknown");
            let msg = svc.message().unwrap_or("");
            format!("{code}: {msg}")
        })
        .unwrap_or_else(|| error.to_string());
    StoreError::S3 {
        operation,
        message: detail,
    }
}

#[async_trait]
impl ObjectStore for S3Store {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let capture = ResponseCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(ResponseCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(format_s3_error("GetObject", &err)),
        };

        let store_now = capture.require_store_now()?;
        let modified = output
            .last_modified()
            .and_then(|dt| u64::try_from(dt.secs()).ok())
            .ok_or_else(|| StoreError::InvalidResponse {
                message: format!("S3 `GetObject` response for `{key}` missing valid Last-Modified"),
            })?;
        let etag = self.resolve_tag(&capture, output.e_tag(), "GetObject")?;
        let collected = output.body.collect().await.map_err(|err| StoreError::S3 {
            operation: "GetObject(body)",
            message: err.to_string(),
        })?;

        Ok(Some(GetResult {
            value: collected.into_bytes(),
            etag,
            created: modified,
            modified,
            store_now,
        }))
    }

    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        let capture = ResponseCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(ResponseCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(format_s3_error("GetObject(stream)", &err)),
        };

        let store_now = capture.require_store_now()?;
        let modified = output
            .last_modified()
            .and_then(|dt| u64::try_from(dt.secs()).ok())
            .ok_or_else(|| StoreError::InvalidResponse {
                message: format!(
                    "S3 `GetObject(stream)` response for `{key}` missing valid Last-Modified"
                ),
            })?;
        let size = output
            .content_length()
            .and_then(|len| u64::try_from(len).ok())
            .unwrap_or(0);
        let etag = self.resolve_tag(&capture, output.e_tag(), "GetObject(stream)")?;
        let head = HeadResult {
            size,
            etag,
            created: modified,
            modified,
            store_now,
        };
        let reader = output.body.into_async_read();
        let stream =
            ReaderStream::with_capacity(reader, S3_STREAM_READ_BUF).map_err(StoreError::Io);
        Ok(Some((head, Box::pin(stream))))
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        if len == 0 {
            return Ok(self
                .head(key)
                .await?
                .map(|_| Box::pin(futures_util::stream::empty()) as ByteStream));
        }
        let end = offset.saturating_add(len.saturating_sub(1));
        let range_header = format!("bytes={offset}-{end}");
        let full_key = self.full_key(key);
        let result = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .range(range_header)
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err)
                if err
                    .raw_response()
                    .is_some_and(|raw| raw.status().as_u16() == 416) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(format_s3_error("GetObject(range stream)", &err)),
        };

        let reader = output.body.into_async_read();
        let stream =
            ReaderStream::with_capacity(reader, S3_STREAM_READ_BUF).map_err(StoreError::Io);
        Ok(Some(Box::pin(stream)))
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        mut body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        if content_len <= S3_MULTIPART_PART_BYTES as u64 {
            let cap = usize::try_from(content_len).unwrap_or(0);
            let mut buf = BytesMut::with_capacity(cap);
            let mut received = 0u64;
            while let Some(chunk) = body.next().await {
                let chunk = chunk?;
                received = received.checked_add(chunk.len() as u64).ok_or_else(|| {
                    StoreError::InvalidResponse {
                        message: "S3 create_stream length overflow".to_owned(),
                    }
                })?;
                if received > content_len {
                    return Err(StoreError::InvalidResponse {
                        message: "S3 create_stream exceeded declared content_len".to_owned(),
                    });
                }
                buf.extend_from_slice(&chunk);
            }
            if received != content_len {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "S3 create_stream received {received} bytes, expected {content_len}"
                    ),
                });
            }
            return self.create(key, buf.freeze()).await;
        }

        // Multipart upload for large streams (> 8 MiB) with conditional
        // create-if-absent enforced on CompleteMultipartUpload.
        let full_key = self.full_key(key);
        let initiated = self
            .client
            .create_multipart_upload()
            .bucket(&self.bucket)
            .key(&full_key)
            .send()
            .await
            .map_err(|err| format_s3_error("CreateMultipartUpload", &err))?;
        let upload_id = initiated
            .upload_id()
            .ok_or_else(|| StoreError::InvalidResponse {
                message: "CreateMultipartUpload response missing upload_id".to_owned(),
            })?
            .to_owned();

        let mut completed_parts: Vec<CompletedPart> = Vec::new();
        let mut part_buf = BytesMut::with_capacity(S3_MULTIPART_PART_BYTES);
        let mut part_number: i32 = 1;
        let mut total_received: u64 = 0;

        let upload_res: Result<(), StoreError> = async {
            while let Some(chunk) = body.next().await {
                let chunk = chunk?;
                total_received = total_received
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| StoreError::InvalidResponse {
                        message: "S3 multipart length overflow".to_owned(),
                    })?;
                if total_received > content_len {
                    return Err(StoreError::InvalidResponse {
                        message: "S3 multipart stream exceeded declared content_len".to_owned(),
                    });
                }
                part_buf.extend_from_slice(&chunk);

                while part_buf.len() >= S3_MULTIPART_PART_BYTES {
                    let piece = part_buf.split_to(S3_MULTIPART_PART_BYTES).freeze();
                    let uploaded = self
                        .client
                        .upload_part()
                        .bucket(&self.bucket)
                        .key(&full_key)
                        .upload_id(&upload_id)
                        .part_number(part_number)
                        .body(S3ByteStream::from(piece))
                        .send()
                        .await
                        .map_err(|err| format_s3_error("UploadPart", &err))?;
                    let etag = require_etag(uploaded.e_tag(), "UploadPart")?;
                    completed_parts.push(
                        CompletedPart::builder()
                            .part_number(part_number)
                            .e_tag(etag)
                            .build(),
                    );
                    part_number = part_number.checked_add(1).ok_or_else(|| {
                        StoreError::InvalidResponse {
                            message: "S3 multipart part number overflow".to_owned(),
                        }
                    })?;
                }
            }

            if total_received != content_len {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "S3 multipart stream received {total_received} bytes, expected {content_len}"
                    ),
                });
            }

            if !part_buf.is_empty() {
                let piece = part_buf.freeze();
                let uploaded = self
                    .client
                    .upload_part()
                    .bucket(&self.bucket)
                    .key(&full_key)
                    .upload_id(&upload_id)
                    .part_number(part_number)
                    .body(S3ByteStream::from(piece))
                    .send()
                    .await
                    .map_err(|err| format_s3_error("UploadPart(final)", &err))?;
                let etag = require_etag(uploaded.e_tag(), "UploadPart(final)")?;
                completed_parts.push(
                    CompletedPart::builder()
                        .part_number(part_number)
                        .e_tag(etag)
                        .build(),
                );
            }
            Ok(())
        }
        .await;

        if let Err(err) = upload_res {
            let _ = self
                .client
                .abort_multipart_upload()
                .bucket(&self.bucket)
                .key(&full_key)
                .upload_id(&upload_id)
                .send()
                .await;
            return Err(err);
        }

        let capture = ResponseCapture::new();
        let no_retry = aws_sdk_s3::Config::builder().retry_config(RetryConfig::disabled());
        let completed = CompletedMultipartUpload::builder()
            .set_parts(Some(completed_parts))
            .build();
        let complete_res = if self.gcs_interop {
            self.client
                .complete_multipart_upload()
                .bucket(&self.bucket)
                .key(&full_key)
                .upload_id(&upload_id)
                .multipart_upload(completed)
                .customize()
                .config_override(no_retry)
                .mutate_request(|req| {
                    req.headers_mut().insert("x-goog-if-generation-match", "0");
                })
                .interceptor(ResponseCaptureInterceptor {
                    capture: capture.clone(),
                })
                .send()
                .await
        } else {
            self.client
                .complete_multipart_upload()
                .bucket(&self.bucket)
                .key(&full_key)
                .upload_id(&upload_id)
                .if_none_match("*")
                .multipart_upload(completed)
                .customize()
                .config_override(no_retry)
                .interceptor(ResponseCaptureInterceptor {
                    capture: capture.clone(),
                })
                .send()
                .await
        };

        match complete_res {
            Ok(output) => {
                let etag = self.resolve_tag(&capture, output.e_tag(), "CompleteMultipartUpload")?;
                let store_now = capture.require_store_now()?;
                Ok(CreateOutcome::Created { etag, store_now })
            }
            Err(err) if is_conditional_conflict(&err) => {
                let _ = self
                    .client
                    .abort_multipart_upload()
                    .bucket(&self.bucket)
                    .key(&full_key)
                    .upload_id(&upload_id)
                    .send()
                    .await;
                Ok(CreateOutcome::Taken)
            }
            Err(err) => {
                let _ = self
                    .client
                    .abort_multipart_upload()
                    .bucket(&self.bucket)
                    .key(&full_key)
                    .upload_id(&upload_id)
                    .send()
                    .await;
                Err(format_s3_error("CompleteMultipartUpload", &err))
            }
        }
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, StoreError> {
        let full_prefix = self.full_key(prefix);
        let limit = i32::try_from(max_keys.clamp(1, 1000)).unwrap_or(1000);
        let mut req = self
            .client
            .list_objects_v2()
            .bucket(&self.bucket)
            .prefix(&full_prefix)
            .max_keys(limit);
        if let Some(token) = cursor {
            req = req.continuation_token(token);
        }

        let output = req
            .send()
            .await
            .map_err(|err| format_s3_error("ListObjectsV2(page)", &err))?;

        let mut entries = Vec::new();
        for obj in output.contents() {
            if let Some(raw_key) = obj.key()
                && let Some(logical_key) = self.strip_prefix(raw_key)
            {
                let size = obj.size().and_then(|s| u64::try_from(s).ok()).unwrap_or(0);
                let modified = obj
                    .last_modified()
                    .and_then(|dt| u64::try_from(dt.secs()).ok())
                    .ok_or_else(|| StoreError::InvalidResponse {
                        message: format!(
                            "ListObjectsV2 entry `{logical_key}` missing valid LastModified timestamp"
                        ),
                    })?;
                entries.push(ListEntry {
                    key: logical_key.to_owned(),
                    size,
                    modified,
                });
            }
        }
        entries.sort();

        let next_cursor = if output.is_truncated().unwrap_or(false) {
            let next = output
                .next_continuation_token()
                .filter(|token| !token.is_empty())
                .ok_or_else(|| StoreError::InvalidResponse {
                    message:
                        "ListObjectsV2(page) set IsTruncated=true without NextContinuationToken"
                            .to_owned(),
                })?;
            Some(next.to_owned())
        } else {
            None
        };

        Ok(ListPage {
            entries,
            next_cursor,
        })
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        if len == 0 {
            return Ok(self.head(key).await?.map(|_| Bytes::new()));
        }
        let end = offset.saturating_add(len.saturating_sub(1));
        let range_header = format!("bytes={offset}-{end}");
        let full_key = self.full_key(key);
        let result = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .range(range_header)
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err)
                if err
                    .raw_response()
                    .is_some_and(|raw| raw.status().as_u16() == 416) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(format_s3_error("GetObject(range)", &err)),
        };

        let collected = output.body.collect().await.map_err(|err| StoreError::S3 {
            operation: "GetObject(range body)",
            message: err.to_string(),
        })?;
        Ok(Some(collected.into_bytes()))
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let capture = ResponseCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(ResponseCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(format_s3_error("HeadObject", &err)),
        };

        let store_now = capture.require_store_now()?;
        let modified = output
            .last_modified()
            .and_then(|dt| u64::try_from(dt.secs()).ok())
            .ok_or_else(|| StoreError::InvalidResponse {
                message: format!(
                    "S3 `HeadObject` response for `{key}` missing valid Last-Modified"
                ),
            })?;
        let size = output
            .content_length()
            .and_then(|len| u64::try_from(len).ok())
            .unwrap_or(0);
        let etag = self.resolve_tag(&capture, output.e_tag(), "HeadObject")?;

        Ok(Some(HeadResult {
            size,
            etag,
            created: modified,
            modified,
            store_now,
        }))
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let capture = ResponseCapture::new();
        let full_key = self.full_key(key);
        // Disable automatic SDK retries on conditional PutObject so a
        // post-commit transport/5xx error is never silently retried into a
        // false 412/409 `CreateOutcome::Taken`.
        let no_retry = aws_sdk_s3::Config::builder().retry_config(RetryConfig::disabled());
        let result = if self.gcs_interop {
            self.client
                .put_object()
                .bucket(&self.bucket)
                .key(&full_key)
                .body(S3ByteStream::from(value))
                .customize()
                .config_override(no_retry)
                .mutate_request(|req| {
                    req.headers_mut().insert("x-goog-if-generation-match", "0");
                })
                .interceptor(ResponseCaptureInterceptor {
                    capture: capture.clone(),
                })
                .send()
                .await
        } else {
            self.client
                .put_object()
                .bucket(&self.bucket)
                .key(&full_key)
                .if_none_match("*")
                .body(S3ByteStream::from(value))
                .customize()
                .config_override(no_retry)
                .interceptor(ResponseCaptureInterceptor {
                    capture: capture.clone(),
                })
                .send()
                .await
        };

        match result {
            Ok(output) => {
                let etag = self.resolve_tag(&capture, output.e_tag(), "PutObject(create)")?;
                let store_now = capture.require_store_now()?;
                Ok(CreateOutcome::Created { etag, store_now })
            }
            Err(err) if is_conditional_conflict(&err) => Ok(CreateOutcome::Taken),
            Err(err) => Err(format_s3_error("PutObject(create)", &err)),
        }
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let capture = ResponseCapture::new();
        let full_key = self.full_key(key);
        // Disable automatic SDK retries on conditional PutObject so a
        // post-commit transport/5xx error is never silently retried into a
        // false 412/409 `SwapOutcome::Mismatch`.
        let no_retry = aws_sdk_s3::Config::builder().retry_config(RetryConfig::disabled());
        let result = if self.gcs_interop {
            let expected_gen = expected_etag.trim();
            // In GCS XML API, `x-goog-if-generation-match: 0` (or any variant
            // that GCS parses as 0, e.g. `"00"` or `"+0"`) means "create if
            // absent", which would turn a swap into a create. Require a
            // strictly positive canonical decimal u64 generation.
            let valid_positive_gen = !expected_gen.is_empty()
                && !expected_gen.starts_with('0')
                && expected_gen.bytes().all(|b| b.is_ascii_digit())
                && expected_gen.parse::<u64>().is_ok_and(|g| g > 0);
            if !valid_positive_gen {
                return Ok(SwapOutcome::Mismatch);
            }
            let expected_gen_owned = expected_gen.to_owned();
            self.client
                .put_object()
                .bucket(&self.bucket)
                .key(&full_key)
                .body(S3ByteStream::from(value))
                .customize()
                .config_override(no_retry)
                .mutate_request(move |req| {
                    req.headers_mut()
                        .insert("x-goog-if-generation-match", expected_gen_owned.clone());
                })
                .interceptor(ResponseCaptureInterceptor {
                    capture: capture.clone(),
                })
                .send()
                .await
        } else {
            self.client
                .put_object()
                .bucket(&self.bucket)
                .key(&full_key)
                .if_match(expected_etag)
                .body(S3ByteStream::from(value))
                .customize()
                .config_override(no_retry)
                .interceptor(ResponseCaptureInterceptor {
                    capture: capture.clone(),
                })
                .send()
                .await
        };

        match result {
            Ok(output) => {
                let etag = self.resolve_tag(&capture, output.e_tag(), "PutObject(swap)")?;
                let store_now = capture.require_store_now()?;
                Ok(SwapOutcome::Swapped { etag, store_now })
            }
            Err(err) if is_conditional_conflict(&err) || is_not_found(&err) => {
                Ok(SwapOutcome::Mismatch)
            }
            Err(err) => Err(format_s3_error("PutObject(swap)", &err)),
        }
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let capture = ResponseCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .delete_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(ResponseCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        match result {
            Ok(_) => capture.require_store_now(),
            Err(err) if is_not_found(&err) => capture.require_store_now(),
            Err(err) => Err(format_s3_error("DeleteObject", &err)),
        }
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let full_prefix = self.full_key(prefix);
        let mut entries = Vec::new();
        let mut continuation_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();

        loop {
            let mut req = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(&full_prefix);
            if let Some(token) = &continuation_token {
                req = req.continuation_token(token);
            }

            let output = req
                .send()
                .await
                .map_err(|err| format_s3_error("ListObjectsV2", &err))?;

            for obj in output.contents() {
                if let Some(raw_key) = obj.key()
                    && let Some(logical_key) = self.strip_prefix(raw_key)
                {
                    let size = obj.size().and_then(|s| u64::try_from(s).ok()).unwrap_or(0);
                    let modified = obj
                        .last_modified()
                        .and_then(|dt| u64::try_from(dt.secs()).ok())
                        .ok_or_else(|| StoreError::InvalidResponse {
                            message: format!(
                                "ListObjectsV2 entry `{logical_key}` missing valid LastModified timestamp"
                            ),
                        })?;
                    entries.push(ListEntry {
                        key: logical_key.to_owned(),
                        size,
                        modified,
                    });
                }
            }

            if output.is_truncated().unwrap_or(false) {
                let Some(next) = output
                    .next_continuation_token()
                    .filter(|token| !token.is_empty())
                    .map(str::to_owned)
                else {
                    return Err(StoreError::InvalidResponse {
                        message: "ListObjectsV2 reported is_truncated=true without next_continuation_token".to_owned(),
                    });
                };
                if !seen_tokens.insert(next.clone()) {
                    return Err(StoreError::InvalidResponse {
                        message: format!(
                            "ListObjectsV2 returned repeated next_continuation_token `{next}`"
                        ),
                    });
                }
                continuation_token = Some(next);
            } else {
                break;
            }
        }

        entries.sort();
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_conflict_maps_both_412_and_409() {
        assert!(is_conditional_conflict_code(Some(412), None));
        assert!(is_conditional_conflict_code(Some(409), None));
        assert!(is_conditional_conflict_code(
            None,
            Some("PreconditionFailed")
        ));
        assert!(is_conditional_conflict_code(
            None,
            Some("ConditionalRequestConflict")
        ));
        assert!(!is_conditional_conflict_code(
            Some(500),
            Some("InternalError")
        ));
        assert!(!is_conditional_conflict_code(
            Some(403),
            Some("AccessDenied")
        ));
    }

    #[test]
    fn not_found_excludes_no_such_bucket_even_on_404() {
        assert!(is_not_found_code(Some(404), Some("NoSuchKey")));
        assert!(is_not_found_code(Some(404), Some("NotFound")));
        assert!(is_not_found_code(Some(404), None));
        assert!(!is_not_found_code(Some(404), Some("NoSuchBucket")));
        assert!(!is_not_found_code(Some(403), Some("AccessDenied")));
    }

    #[test]
    fn require_etag_and_response_capture_fail_closed() {
        assert!(require_etag(None, "GetObject").is_err());
        assert!(require_etag(Some(""), "GetObject").is_err());
        assert!(require_etag(Some("   "), "GetObject").is_err());
        assert_eq!(
            require_etag(Some("\"abc\""), "GetObject").ok().as_deref(),
            Some("\"abc\"")
        );

        let missing = ResponseCapture::new();
        assert!(matches!(
            missing.require_store_now(),
            Err(StoreError::InvalidResponse { .. })
        ));
        assert_eq!(missing.generation(), None);

        let bad = ResponseCapture::new();
        bad.record_date("not-a-valid-http-date");
        assert!(matches!(
            bad.require_store_now(),
            Err(StoreError::InvalidTimestamp { .. })
        ));

        let good = ResponseCapture::new();
        good.record_date("Thu, 01 Jan 1970 00:01:40 GMT");
        good.record_generation(Some(" 1750000001000001 "));
        assert_eq!(good.require_store_now().ok(), Some(100));
        assert_eq!(good.generation().as_deref(), Some("1750000001000001"));

        good.reset();
        assert!(matches!(
            good.require_store_now(),
            Err(StoreError::InvalidResponse { .. })
        ));
        assert_eq!(good.generation(), None);
    }

    #[test]
    fn credentials_debug_redacts_all_fields_and_zeroizes() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<S3Credentials>();

        let mut creds = S3Credentials {
            access_key_id: "AKIA_SECRET_ACCESS_ID".to_owned(),
            secret_access_key: "super-secret-key-value".to_owned(),
            session_token: Some("super-secret-session-token".to_owned()),
        };
        let rendered = format!("{creds:?}");
        assert!(!rendered.contains("AKIA_SECRET_ACCESS_ID"));
        assert!(!rendered.contains("super-secret-key-value"));
        assert!(!rendered.contains("super-secret-session-token"));
        assert!(rendered.contains("[REDACTED]"));

        creds.zeroize();
        assert!(creds.access_key_id.is_empty());
        assert!(creds.secret_access_key.is_empty());
        assert_eq!(creds.session_token.as_deref(), Some(""));
    }

    #[test]
    fn parse_gs_url_accepts_canonical_urls_and_rejects_malformed() {
        assert_eq!(
            parse_gs_url("gs://my-bucket"),
            Some(("my-bucket".to_owned(), String::new()))
        );
        assert_eq!(
            parse_gs_url("gs://my-bucket/"),
            Some(("my-bucket".to_owned(), String::new()))
        );
        assert_eq!(
            parse_gs_url("gs://my_bucket.prod/terrane/store"),
            Some(("my_bucket.prod".to_owned(), "terrane/store".to_owned()))
        );
        assert_eq!(
            parse_gs_url("gs://my-bucket/terrane/store/"),
            Some(("my-bucket".to_owned(), "terrane/store".to_owned()))
        );

        assert_eq!(parse_gs_url("s3://my-bucket"), None);
        assert_eq!(parse_gs_url("gs://"), None);
        assert_eq!(parse_gs_url("gs:///prefix"), None);
        assert_eq!(parse_gs_url("gs://my-bucket//"), None);
        assert_eq!(parse_gs_url("gs://my-bucket///"), None);
        assert_eq!(parse_gs_url("gs://my-bucket//prefix"), None);
        assert_eq!(parse_gs_url("gs://my-bucket/prefix//"), None);
        assert_eq!(parse_gs_url("gs://My-Bucket/prefix"), None);
        assert_eq!(parse_gs_url("gs://my-bucket/a\nb"), None);
        assert_eq!(parse_gs_url("gs://my-bucket\x00/a"), None);
        assert_eq!(parse_gs_url("gs://.."), None);
        assert_eq!(parse_gs_url("gs://my-bucket/a/../b"), None);
        assert_eq!(parse_gs_url("gs://my-bucket/a//b"), None);
        assert_eq!(parse_gs_url("gs://my-bucket/a?foo=1"), None);
        assert_eq!(parse_gs_url("gs://my bucket/prefix"), None);
    }

    #[test]
    fn for_gcs_config_defaults_credential_precedence_and_partial_env_fail_closed() {
        let Ok(default_cfg) = S3Config::for_gcs_with_env(
            "artifacts".to_owned(),
            "prod".to_owned(),
            None,
            None,
            |_| None,
        ) else {
            panic!("default for_gcs should succeed");
        };
        assert_eq!(default_cfg.bucket, "artifacts");
        assert_eq!(default_cfg.prefix, "prod");
        assert_eq!(default_cfg.region, GCS_DEFAULT_REGION);
        assert_eq!(default_cfg.endpoint_url.as_deref(), Some(GCS_XML_ENDPOINT));
        assert!(default_cfg.force_path_style);
        assert!(default_cfg.gcs_interop);
        assert!(default_cfg.credentials.is_none());

        let Ok(explicit_cfg) = S3Config::for_gcs_with_env(
            "artifacts".to_owned(),
            String::new(),
            Some("http://127.0.0.1:9000".to_owned()),
            Some(("GOOG_EXPLICIT".to_owned(), "secret-explicit".to_owned())),
            |k| match k {
                "GCS_ACCESS_KEY_ID" => Some("GOOG_ENV".to_owned()),
                "GCS_SECRET_ACCESS_KEY" => Some("secret-env".to_owned()),
                _ => None,
            },
        ) else {
            panic!("explicit for_gcs should succeed");
        };
        assert_eq!(
            explicit_cfg.endpoint_url.as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert!(explicit_cfg.force_path_style);
        assert!(explicit_cfg.gcs_interop);
        assert_eq!(
            explicit_cfg.credentials,
            Some(S3Credentials {
                access_key_id: "GOOG_EXPLICIT".to_owned(),
                secret_access_key: "secret-explicit".to_owned(),
                session_token: None,
            })
        );

        let Ok(gcs_env_cfg) =
            S3Config::for_gcs_with_env("artifacts".to_owned(), String::new(), None, None, |k| {
                match k {
                    "GCS_ACCESS_KEY_ID" => Some("GOOG_ENV".to_owned()),
                    "GCS_SECRET_ACCESS_KEY" => Some("secret-gcs".to_owned()),
                    "AWS_ACCESS_KEY_ID" => Some("AKIA_FALLBACK".to_owned()),
                    "AWS_SECRET_ACCESS_KEY" => Some("secret-aws".to_owned()),
                    _ => None,
                }
            })
        else {
            panic!("gcs env for_gcs should succeed");
        };
        assert_eq!(
            gcs_env_cfg.credentials,
            Some(S3Credentials {
                access_key_id: "GOOG_ENV".to_owned(),
                secret_access_key: "secret-gcs".to_owned(),
                session_token: None,
            })
        );

        let Ok(aws_fallback_cfg) =
            S3Config::for_gcs_with_env("artifacts".to_owned(), String::new(), None, None, |k| {
                match k {
                    "AWS_ACCESS_KEY_ID" => Some("AKIA_FALLBACK".to_owned()),
                    "AWS_SECRET_ACCESS_KEY" => Some("secret-aws".to_owned()),
                    "AWS_SESSION_TOKEN" => Some("tok-123".to_owned()),
                    _ => None,
                }
            })
        else {
            panic!("aws fallback for_gcs should succeed");
        };
        assert_eq!(
            aws_fallback_cfg.credentials,
            Some(S3Credentials {
                access_key_id: "AKIA_FALLBACK".to_owned(),
                secret_access_key: "secret-aws".to_owned(),
                session_token: Some("tok-123".to_owned()),
            })
        );

        // Partial GCS credential env vars MUST fail closed rather than silently
        // falling back to AWS credentials or the default chain.
        let partial_gcs =
            S3Config::for_gcs_with_env("artifacts".to_owned(), String::new(), None, None, |k| {
                match k {
                    "GCS_ACCESS_KEY_ID" => Some("GOOG_ONLY_ID".to_owned()),
                    "AWS_ACCESS_KEY_ID" => Some("AKIA_FALLBACK".to_owned()),
                    "AWS_SECRET_ACCESS_KEY" => Some("secret-aws".to_owned()),
                    _ => None,
                }
            });
        assert!(matches!(partial_gcs, Err(StoreError::S3 { .. })));

        let partial_gcs_secret =
            S3Config::for_gcs_with_env("artifacts".to_owned(), String::new(), None, None, |k| {
                match k {
                    "GCS_SECRET_ACCESS_KEY" => Some("secret-only".to_owned()),
                    _ => None,
                }
            });
        assert!(matches!(partial_gcs_secret, Err(StoreError::S3 { .. })));
    }
}
