//! S3 PutObject uploads, conditional writes, and multipart admission.

use std::sync::Mutex;

use anyhow::{Context, Result};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};

use super::super::conditional::{WritePrecondition, precondition_failed_result};
use super::multipart::{S3MultipartBackend, s3_operation_error, s3_target};
use super::{MULTIPART_CONCURRENCY, MULTIPART_THRESHOLD, S3Protocol, etag_header};
use crate::auth::Credential;
use crate::multipart::resume;
use crate::multipart::{MultipartFailurePolicy, MultipartSource, MultipartUploadRequest};
use crate::transfer::{TransferEngine, TransferEngineConfig};
use crate::types::{TransferBody, TransferRequest, TransferResult};

impl S3Protocol {
    /// PutObject upload. File bodies above the 5 MB threshold use
    /// multi-part upload; smaller files and byte bodies upload in one
    /// shot. Stream bodies are rejected on this path.
    ///
    /// Native AWS multipart completion enforces the write precondition.
    /// Custom providers use streamed conditional PutObject up to 5 GiB because
    /// conditional multipart completion is not a portable S3 guarantee.
    pub(super) async fn do_put(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let (client, native_aws, endpoint) = self.build_client(auth).await?;
        let (bucket, key) = Self::parse_url(&request.url)?;
        let target = s3_target(auth);
        let conditional = WritePrecondition::from_headers(&request.headers)?.is_some();
        let single = SinglePut {
            client: &client,
            bucket: &bucket,
            key: &key,
            headers: &request.headers,
            conditional,
            target: &target,
        };

        match &request.body {
            Some(TransferBody::File(path)) => {
                let metadata = tokio::fs::metadata(path)
                    .await
                    .with_context(|| format!("stat {}", path.display()))?;
                let file_len = metadata.len();

                if file_len > MULTIPART_THRESHOLD && (!conditional || native_aws) {
                    let (size, digest) =
                        resume::source_identity(&MultipartSource::File(path.clone()))?;
                    anyhow::ensure!(
                        size == file_len,
                        "S3 source changed before multipart admission"
                    );
                    let namespace = serde_json::to_string(&(
                        &endpoint,
                        client.config().region().map(|region| region.as_ref()),
                        &request.headers,
                    ))?;
                    let journal = resume::ResumeJournal::open_in_cache_subdir(
                        "aos/s3-uploads",
                        &namespace,
                        &request.url,
                        size,
                        &digest,
                    )?;
                    let backend = S3MultipartBackend {
                        client: &client,
                        bucket: &bucket,
                        key: &key,
                        diagnostic: &target,
                        headers: &request.headers,
                        part_size: self.part_size,
                        journal,
                        checkpoint: Mutex::new(None),
                        source_size: size,
                        source_sha256: digest,
                        already_complete: Mutex::new(false),
                    };
                    let maximum_in_flight_bytes = self
                        .part_size
                        .checked_mul(MULTIPART_CONCURRENCY as u64)
                        .context("S3 multipart in-flight byte limit overflow")?;
                    let upload = MultipartUploadRequest::new(
                        request.url.clone(),
                        MultipartSource::File(path.clone()),
                    )
                    .with_concurrency(1)
                    .with_failure_policy(MultipartFailurePolicy::Preserve)
                    .with_maximum_in_flight_bytes(maximum_in_flight_bytes)
                    .with_part_limits(1, 5 * 1024 * 1024 * 1024, 10_000);
                    let uploaded = TransferEngine::new(TransferEngineConfig::default())
                        .upload_multipart(upload, &backend)
                        .await?;
                    let current = self
                        .do_head(&TransferRequest::head(&request.url), auth)
                        .await?;
                    anyhow::ensure!(
                        current.status == 200,
                        "S3 multipart object vanished after completion"
                    );

                    return Ok(TransferResult {
                        status: 200,
                        headers: current.headers,
                        bytes_transferred: file_len,
                        content_length: Some(file_len),
                        body: None,
                        hash: None,
                        resumed: uploaded.resumed_bytes > 0,
                    });
                }

                anyhow::ensure!(
                    file_len <= 5 * 1024 * 1024 * 1024,
                    "custom S3 immutable uploads above 5 GiB require a provider with verified conditional multipart completion"
                );
                let body = aws_sdk_s3::primitives::ByteStream::from_path(path)
                    .await
                    .with_context(|| format!("opening streaming S3 upload {}", path.display()))?;
                single.send_body(body, file_len).await
            }
            Some(TransferBody::Bytes(data)) => single.send(data.clone()).await,
            Some(TransferBody::Stream(_)) => {
                anyhow::bail!(
                    "stream body not directly supported for S3 put via Protocol::execute(); use TransferEngine"
                );
            }
            None => single.send(Vec::new()).await,
        }
    }
}

/// One single-request PutObject target, shared by every non-multipart
/// branch of [`S3Protocol::do_put`].
pub(super) struct SinglePut<'a> {
    pub(super) client: &'a aws_sdk_s3::Client,
    pub(super) bucket: &'a str,
    pub(super) key: &'a str,
    pub(super) headers: &'a [(String, String)],
    /// Whether the request carries a [`WritePrecondition`].
    pub(super) conditional: bool,
    /// Endpoint description for diagnostics (see [`s3_target`]).
    pub(super) target: &'a str,
}

impl SinglePut<'_> {
    /// Uploads `data` with one PutObject and reports the stored `ETag`.
    ///
    /// For a conditional request, a refused precondition becomes a
    /// [`PRECONDITION_FAILED`](super::super::conditional::PRECONDITION_FAILED)
    /// result instead of an error: nothing was written, and the caller
    /// decides whether to re-read and retry.
    pub(super) async fn send(&self, data: Vec<u8>) -> Result<TransferResult> {
        let data_len = data.len() as u64;
        self.send_body(data.into(), data_len).await
    }

    async fn send_body(
        &self,
        body: aws_sdk_s3::primitives::ByteStream,
        data_len: u64,
    ) -> Result<TransferResult> {
        let put = self
            .client
            .put_object()
            .bucket(self.bucket)
            .key(self.key)
            .body(body);
        let put = apply_put_object_headers(put, self.headers);

        match put.send().await {
            Ok(output) => Ok(TransferResult {
                status: 200,
                headers: etag_header(output.e_tag()),
                bytes_transferred: data_len,
                content_length: Some(data_len),
                body: None,
                hash: None,
                resumed: false,
            }),
            Err(error) if self.conditional && is_precondition_refusal(&error) => {
                Ok(precondition_failed_result(None))
            }
            Err(error) => Err(s3_operation_error(
                "PutObject",
                &format!("{}/{}", self.bucket, self.key),
                self.target,
                error,
            )),
        }
    }
}

/// Returns whether a failed conditional PutObject was refused without
/// writing: `412 Precondition Failed`, or AWS's `409
/// ConditionalRequestConflict` when a concurrent conditional write to the
/// same key won the race.
pub(super) fn is_precondition_refusal<E: ProvideErrorMetadata>(error: &SdkError<E>) -> bool {
    match error
        .raw_response()
        .map(|response| response.status().as_u16())
    {
        Some(412) => true,
        Some(409) => error.code() == Some("ConditionalRequestConflict"),
        _ => false,
    }
}

/// Map recognized HTTP-style request headers (`Content-Type`,
/// `Cache-Control`, `If-Match`, `If-None-Match`) onto PutObject builder
/// fields; other headers are ignored because S3 models them as typed
/// parameters, not headers.
pub(super) fn apply_put_object_headers(
    mut builder: aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder,
    headers: &[(String, String)],
) -> aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder {
    for (name, value) in headers {
        match name.to_ascii_lowercase().as_str() {
            "content-type" => {
                builder = builder.content_type(value);
            }
            "cache-control" => {
                builder = builder.cache_control(value);
            }
            "if-match" => {
                builder = builder.if_match(value);
            }
            "if-none-match" => {
                builder = builder.if_none_match(value);
            }
            "x-aos-sha256" => {
                builder = builder.metadata("aos-sha256", value);
            }
            _ => {}
        }
    }
    builder
}

/// Same metadata mapping as [`apply_put_object_headers`], for the
/// CreateMultipartUpload builder.
pub(super) fn apply_create_multipart_headers(
    mut builder: aws_sdk_s3::operation::create_multipart_upload::builders::CreateMultipartUploadFluentBuilder,
    headers: &[(String, String)],
) -> aws_sdk_s3::operation::create_multipart_upload::builders::CreateMultipartUploadFluentBuilder {
    for (name, value) in headers {
        match name.to_ascii_lowercase().as_str() {
            "content-type" => {
                builder = builder.content_type(value);
            }
            "cache-control" => {
                builder = builder.cache_control(value);
            }
            "x-aos-sha256" => {
                builder = builder.metadata("aos-sha256", value);
            }
            _ => {}
        }
    }
    builder
}
