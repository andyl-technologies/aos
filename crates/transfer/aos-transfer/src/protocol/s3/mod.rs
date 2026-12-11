//! S3 / S3-compatible protocol implementation.
//!
//! Uses `aws-sdk-s3` for S3 operations. Supports:
//! - GetObject with streaming body (no full-buffer)
//! - PutObject with streaming / multi-part from file (chunked reads, no full-buffer)
//! - HeadObject, DeleteObject
//! - Conditional PutObject (`If-Match` / `If-None-Match: *`) with `ETag`
//!   results; see [`super::conditional`]
//! - Custom endpoints (MinIO, B2, Wasabi)
//!
//! Successful GetObject, HeadObject, and single-request PutObject results
//! carry the object's `ETag` response header verbatim.

use std::collections::BTreeMap;
use std::sync::Mutex;

mod client;
mod get;
mod multipart;
mod put;
mod resume;

#[cfg(test)]
mod conditional_tests;
#[cfg(test)]
mod tests;

use anyhow::Result;
use async_trait::async_trait;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::operation::head_object::HeadObjectError;
use bytes::Bytes;

use super::conditional::ETAG;
use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::multipart::{MultipartAdmission, MultipartBackend, MultipartSessionState};
use crate::types::{Method, TransferRequest, TransferResult};

use client::{CachedS3Client, S3ClientConfig};
use multipart::*;
use put::apply_create_multipart_headers;
#[cfg(test)]
use put::{SinglePut, apply_put_object_headers};

/// Default threshold for multi-part uploads (5 MB).
const MULTIPART_THRESHOLD: u64 = 5 * 1024 * 1024;

/// Default part size for multi-part uploads (5 MB).
const MULTIPART_PART_SIZE: u64 = 5 * 1024 * 1024;

/// Maximum S3 parts uploaded concurrently for one object.
const MULTIPART_CONCURRENCY: usize = 4;

/// S3 protocol handler.
///
/// URLs use the `s3://bucket/key` form. SigV4 signing is delegated to
/// the AWS SDK; supply a [`Credential::AwsSigV4`] to control region,
/// profile, and endpoint, otherwise the SDK's default credential chain
/// (environment, profile, IMDS) is used. File uploads larger than
/// 5 MB automatically use multi-part upload.
///
/// Built clients are cached by configuration so the credential chain is
/// resolved once per distinct `(region, profile, endpoint)` rather than
/// on every request.
pub struct S3Protocol {
    /// Part size for multi-part uploads, in bytes.
    part_size: u64,
    /// Clients cached by their resolved configuration.
    clients: Mutex<BTreeMap<Option<S3ClientConfig>, CachedS3Client>>,
}

impl S3Protocol {
    /// Create a new S3 protocol handler.
    pub fn new() -> Self {
        Self {
            part_size: MULTIPART_PART_SIZE,
            clients: Mutex::new(BTreeMap::new()),
        }
    }

    /// Create a new S3 protocol handler with a custom part size
    /// (in bytes) for multi-part uploads.
    pub fn with_part_size(part_size: u64) -> Self {
        Self {
            part_size,
            clients: Mutex::new(BTreeMap::new()),
        }
    }

    /// HeadObject: returns a 200 result with the object size, or a
    /// 404 result (not an error) when the object does not exist.
    async fn do_head(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let (client, _, _) = self.build_client(auth).await?;
        let (bucket, key) = Self::parse_url(&request.url)?;
        let target = s3_target(auth);

        let resp = client
            .head_object()
            .bucket(&bucket)
            .key(&key)
            .checksum_mode(aws_sdk_s3::types::ChecksumMode::Enabled)
            .send()
            .await;

        match resp {
            Ok(output) => {
                let content_length = output.content_length().map(|l| l as u64);
                let mut headers = etag_header(output.e_tag());
                if let Some(sha256) = output
                    .metadata()
                    .and_then(|metadata| metadata.get("aos-sha256"))
                {
                    headers.push(("x-amz-meta-aos-sha256".to_string(), sha256.clone()));
                }
                if let Some(checksum) = output.checksum_sha256() {
                    headers.push(("x-amz-checksum-sha256".to_string(), checksum.to_string()));
                }
                Ok(TransferResult {
                    status: 200,
                    headers,
                    bytes_transferred: 0,
                    content_length,
                    body: None,
                    hash: None,
                    resumed: false,
                })
            }
            Err(e) => {
                // A missing object is reported as absent, not an error. S3
                // returns a modeled `NotFound`; an S3-compatible store that
                // answers a HEAD with an empty body leaves the SDK only the
                // raw `404` status to go on, so accept either signal.
                let is_404 = e
                    .as_service_error()
                    .is_some_and(HeadObjectError::is_not_found)
                    || e.raw_response().map(|r| r.status().as_u16()) == Some(404);
                if is_404 {
                    Ok(TransferResult {
                        status: 404,
                        headers: Vec::new(),
                        bytes_transferred: 0,
                        content_length: None,
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                } else {
                    Err(s3_operation_error(
                        "HeadObject",
                        &format!("{bucket}/{key}"),
                        &target,
                        e,
                    ))
                }
            }
        }
    }

    /// DeleteObject: returns a 204 result on success.
    async fn do_delete(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let (client, _, _) = self.build_client(auth).await?;
        let (bucket, key) = Self::parse_url(&request.url)?;
        let target = s3_target(auth);

        client
            .delete_object()
            .bucket(&bucket)
            .key(&key)
            .send()
            .await
            .map_err(|e| {
                s3_operation_error("DeleteObject", &format!("{bucket}/{key}"), &target, e)
            })?;

        Ok(TransferResult {
            status: 204,
            headers: Vec::new(),
            bytes_transferred: 0,
            content_length: None,
            body: None,
            hash: None,
            resumed: false,
        })
    }
}

/// Builds the `ETag` response header list for an S3 result, empty when the
/// service reported no `ETag`.
pub(super) fn etag_header(etag: Option<&str>) -> Vec<(String, String)> {
    etag.map(|etag| vec![(ETAG.to_string(), etag.to_string())])
        .unwrap_or_default()
}

impl Default for S3Protocol {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Protocol for S3Protocol {
    async fn execute(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        match request.method {
            Method::Get => self.do_get(request, auth).await,
            Method::Put => self.do_put(request, auth).await,
            Method::Head => self.do_head(request, auth).await,
            Method::Delete => self.do_delete(request, auth).await,
            Method::Post => anyhow::bail!("POST is not supported by the s3:// protocol"),
        }
    }

    async fn stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        match request.method {
            Method::Get => self.do_get_stream(request, auth).await,
            _ => {
                // Non-GET methods: execute then return empty stream.
                let result = self.execute(request, auth).await?;
                let body_bytes = result.body.clone().unwrap_or_default();
                let stream: ByteStream = Box::pin(futures_util::stream::once(async move {
                    Ok(Bytes::from(body_bytes))
                }));
                Ok((result, stream))
            }
        }
    }

    fn supports_resume(&self) -> bool {
        true
    }

    fn supports_multipart(&self) -> bool {
        true
    }

    fn multipart_threshold(&self) -> Option<u64> {
        Some(MULTIPART_THRESHOLD)
    }
}
