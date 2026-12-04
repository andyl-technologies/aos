//! S3 / R2 / MinIO [`ObjectStore`] backend powered by `aws-sdk-s3`.
//!
//! # Conditional-write semantics
//!
//! - `create`: `PutObject` with `If-None-Match: *`. Maps **both** HTTP `412`
//!   (`PreconditionFailed`) **and** HTTP `409` (`ConditionalRequestConflict`,
//!   emitted by AWS S3 and Cloudflare R2 under concurrent conditional writes)
//!   to [`CreateOutcome::Taken`].
//! - `swap`: `PutObject` with `If-Match: <etag>`. Maps both HTTP `412` and
//!   `409` to [`SwapOutcome::Mismatch`].
//! - `store_now`: extracts the HTTP `Date:` response header via an SDK
//!   interceptor and parses it with [`crate::http_date::parse_http_date`].

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_credential_types::Credentials;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::interceptors::BeforeDeserializationInterceptorContextRef;
use aws_sdk_s3::config::{Intercept, Region, RuntimeComponents};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use bytes::Bytes;

use crate::backend::ObjectStore;
use crate::clock::{Clock, SystemClock};
use crate::error::StoreError;
use crate::http_date::parse_http_date;
use crate::model::{CreateOutcome, GetResult, HeadResult, ListEntry, SwapOutcome};

/// Configuration for constructing an [`S3Store`] against AWS S3, Cloudflare R2,
/// MinIO, or another S3-compatible endpoint.
#[derive(Debug, Clone)]
pub struct S3Config {
    /// Bucket name.
    pub bucket: String,
    /// Optional key prefix applied transparently to every operation.
    pub prefix: String,
    /// AWS region (e.g., `"us-east-1"` or `"auto"` for R2).
    pub region: String,
    /// Optional custom endpoint URL (required for MinIO / R2 / local mocks).
    pub endpoint_url: Option<String>,
    /// Force path-style addressing (`true` for MinIO and local S3 mocks).
    pub force_path_style: bool,
    /// Optional static access key / secret key credentials; when `None`, the
    /// default AWS SDK credential chain is used.
    pub credentials: Option<S3Credentials>,
}

/// Static S3 access credentials.
#[derive(Debug, Clone)]
pub struct S3Credentials {
    /// AWS access key ID.
    pub access_key_id: String,
    /// AWS secret access key.
    pub secret_access_key: String,
    /// Optional temporary session token.
    pub session_token: Option<String>,
}

/// S3 / R2 / MinIO [`ObjectStore`] implementation.
#[derive(Clone)]
pub struct S3Store {
    client: Client,
    bucket: String,
    prefix: String,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for S3Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Store")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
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
        Self::from_client_with_clock(client, bucket, prefix, Arc::new(SystemClock::new()))
    }

    /// Wraps an [`aws_sdk_s3::Client`] with an explicit fallback [`Clock`].
    #[must_use]
    pub fn from_client_with_clock(
        client: Client,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let mut prefix = prefix.into();
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        Self {
            client,
            bucket: bucket.into(),
            prefix,
            clock,
        }
    }

    /// Builds an [`S3Store`] from [`S3Config`] using `BehaviorVersion::latest()`.
    pub async fn from_config(config: S3Config) -> Self {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(config.region.clone()));
        if let Some(creds) = config.credentials {
            loader = loader.credentials_provider(Credentials::new(
                creds.access_key_id,
                creds.secret_access_key,
                creds.session_token,
                None,
                "terrane-store",
            ));
        }
        let shared = loader.load().await;
        let mut builder =
            aws_sdk_s3::config::Builder::from(&shared).force_path_style(config.force_path_style);
        if let Some(endpoint) = config.endpoint_url {
            builder = builder.endpoint_url(endpoint);
        }
        let client = Client::from_conf(builder.build());
        Self::from_client(client, config.bucket, config.prefix)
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

    fn resolve_store_now(&self, captured: &DateCapture) -> Result<u64, StoreError> {
        let _ = &self.clock;
        captured.require()
    }
}

/// Captures the HTTP `Date:` response header from an S3 SDK call.
#[derive(Debug, Clone, Default)]
struct DateCapture {
    observed: Arc<Mutex<Option<Result<u64, String>>>>,
}

impl DateCapture {
    fn new() -> Self {
        Self::default()
    }

    fn record_header(&self, raw_header: &str) {
        let parsed = parse_http_date(raw_header).ok_or_else(|| raw_header.to_owned());
        if let Ok(mut guard) = self.observed.lock() {
            *guard = Some(parsed);
        }
    }

    fn require(&self) -> Result<u64, StoreError> {
        let guard = self
            .observed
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
struct DateCaptureInterceptor {
    capture: DateCapture,
}

impl Intercept for DateCaptureInterceptor {
    fn name(&self) -> &'static str {
        "TerraneS3DateCapture"
    }

    fn read_before_deserialization(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut aws_sdk_s3::config::ConfigBag,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        if let Some(date_hdr) = context.response().headers().get("date") {
            self.capture.record_header(date_hdr);
        }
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
        let capture = DateCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(DateCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(format_s3_error("GetObject", &err)),
        };

        let store_now = self.resolve_store_now(&capture)?;
        let modified = output
            .last_modified()
            .and_then(|dt| u64::try_from(dt.secs()).ok())
            .unwrap_or(store_now);
        let etag = require_etag(output.e_tag(), "GetObject")?;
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

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let capture = DateCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(DateCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        let output = match result {
            Ok(out) => out,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(format_s3_error("HeadObject", &err)),
        };

        let store_now = self.resolve_store_now(&capture)?;
        let modified = output
            .last_modified()
            .and_then(|dt| u64::try_from(dt.secs()).ok())
            .unwrap_or(store_now);
        let size = output
            .content_length()
            .and_then(|len| u64::try_from(len).ok())
            .unwrap_or(0);
        let etag = require_etag(output.e_tag(), "HeadObject")?;

        Ok(Some(HeadResult {
            size,
            etag,
            created: modified,
            modified,
            store_now,
        }))
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let capture = DateCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .if_none_match("*")
            .body(ByteStream::from(value))
            .customize()
            .interceptor(DateCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        match result {
            Ok(output) => {
                let etag = require_etag(output.e_tag(), "PutObject(create)")?;
                let store_now = self.resolve_store_now(&capture)?;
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
        let capture = DateCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .if_match(expected_etag)
            .body(ByteStream::from(value))
            .customize()
            .interceptor(DateCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        match result {
            Ok(output) => {
                let etag = require_etag(output.e_tag(), "PutObject(swap)")?;
                let store_now = self.resolve_store_now(&capture)?;
                Ok(SwapOutcome::Swapped { etag, store_now })
            }
            Err(err) if is_conditional_conflict(&err) || is_not_found(&err) => {
                Ok(SwapOutcome::Mismatch)
            }
            Err(err) => Err(format_s3_error("PutObject(swap)", &err)),
        }
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let capture = DateCapture::new();
        let full_key = self.full_key(key);
        let result = self
            .client
            .delete_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .customize()
            .interceptor(DateCaptureInterceptor {
                capture: capture.clone(),
            })
            .send()
            .await;

        match result {
            Ok(_) => self.resolve_store_now(&capture),
            Err(err) if is_not_found(&err) => self.resolve_store_now(&capture),
            Err(err) => Err(format_s3_error("DeleteObject", &err)),
        }
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let full_prefix = self.full_key(prefix);
        let mut entries = Vec::new();
        let mut continuation_token: Option<String> = None;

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
                        .unwrap_or(0);
                    entries.push(ListEntry {
                        key: logical_key.to_owned(),
                        size,
                        modified,
                    });
                }
            }

            if output.is_truncated().unwrap_or(false) {
                let next = output
                    .next_continuation_token()
                    .filter(|token| !token.is_empty())
                    .map(str::to_owned);
                if next.is_none() {
                    return Err(StoreError::InvalidResponse {
                        message: "ListObjectsV2 reported is_truncated=true without next_continuation_token".to_owned(),
                    });
                }
                continuation_token = next;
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
    fn require_etag_and_date_capture_fail_closed() {
        assert!(require_etag(None, "GetObject").is_err());
        assert!(require_etag(Some(""), "GetObject").is_err());
        assert!(require_etag(Some("   "), "GetObject").is_err());
        assert_eq!(
            require_etag(Some("\"abc\""), "GetObject").ok().as_deref(),
            Some("\"abc\"")
        );

        let missing = DateCapture::new();
        assert!(matches!(
            missing.require(),
            Err(StoreError::InvalidResponse { .. })
        ));

        let bad = DateCapture::new();
        bad.record_header("not-a-valid-http-date");
        assert!(matches!(
            bad.require(),
            Err(StoreError::InvalidTimestamp { .. })
        ));

        let good = DateCapture::new();
        good.record_header("Thu, 01 Jan 1970 00:01:40 GMT");
        assert_eq!(good.require().ok(), Some(100));
    }
}
