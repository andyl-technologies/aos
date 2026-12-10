//! HTTP GET, streaming GET, and HEAD operations.

use anyhow::{Context, Result};
use futures_util::StreamExt;

use crate::auth::Credential;
use crate::protocol::ByteStream;
use crate::types::{TransferOutput, TransferRequest, TransferResult};

use super::resume::{
    bounded_error_body, bounded_response_body, collect_headers, committed_position, stream_to_file,
    validate_resumed_response,
};
use super::{HttpProtocol, HttpStatusError};

impl HttpProtocol {
    /// GET that returns headers/status + a byte stream (no buffering).
    ///
    /// Adds a `Range` header when resuming to an existing output file;
    /// the returned result's `bytes_transferred` is pre-seeded with the
    /// resume offset and updated by the caller as chunks arrive.
    pub(super) async fn do_get_stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        let mut builder = self.client()?.get(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        // Handle resume.
        let mut resume_offset: u64 = 0;
        let mut resumed = false;

        if request.resume {
            let existing_size = committed_position(&request.output).await?;
            if existing_size > 0 {
                builder = builder.header("Range", format!("bytes={existing_size}-"));
                resume_offset = existing_size;
                resumed = true;
            }
        }

        let response = builder
            .send()
            .await
            .with_context(|| format!("GET {}", request.url))?;

        let status = response.status().as_u16();

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }

        if resumed && status == 200 && matches!(request.output, TransferOutput::Sink(_)) {
            anyhow::bail!("server ignored the resume range for {}", request.url);
        } else if resumed && status == 200 {
            resume_offset = 0;
            resumed = false;
        } else if resumed {
            validate_resumed_response(
                &response,
                resume_offset,
                request.expected_size,
                &request.url,
            )?;
        }

        let content_length = response.content_length();
        let response_headers = collect_headers(&response);

        let result = TransferResult {
            status,
            headers: response_headers,
            bytes_transferred: resume_offset, // Will be updated by the caller as chunks arrive.
            content_length,
            body: None,
            hash: None,
            resumed,
        };

        // Return the raw byte stream from reqwest.
        let stream: ByteStream = Box::pin(
            response
                .bytes_stream()
                .map(|r| r.map_err(|e| anyhow::anyhow!("reading response chunk: {e}"))),
        );

        Ok((result, stream))
    }

    /// Buffering GET: downloads the full body into the request's
    /// output destination (memory, file with optional resume, or
    /// callback) before returning.
    pub(super) async fn do_get(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let mut builder = self.client()?.get(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        // Handle resume: check existing file size and add Range header.
        let mut resume_offset: u64 = 0;
        let mut resumed = false;

        if request.resume {
            let existing_size = committed_position(&request.output).await?;
            if existing_size > 0 {
                builder = builder.header("Range", format!("bytes={existing_size}-"));
                resume_offset = existing_size;
                resumed = true;
            }
        }

        let response = builder
            .send()
            .await
            .with_context(|| format!("GET {}", request.url))?;

        let status = response.status().as_u16();

        // Check for error status.
        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }

        // A full response safely restarts the destination. A partial response
        // must prove that it begins at the existing file boundary; blindly
        // appending a mismatched range would create a corrupt object.
        if resumed && status == 200 && matches!(request.output, TransferOutput::Sink(_)) {
            anyhow::bail!("server ignored the resume range for {}", request.url);
        } else if resumed && status == 200 {
            resume_offset = 0;
            resumed = false;
        } else if resumed {
            validate_resumed_response(
                &response,
                resume_offset,
                request.expected_size,
                &request.url,
            )?;
        }

        let content_length = response.content_length();
        let response_headers = collect_headers(&response);

        // Stream the response body.
        match &request.output {
            TransferOutput::Memory => {
                let bytes = bounded_response_body(response, request.maximum_bytes)
                    .await
                    .with_context(|| format!("reading body from {}", request.url))?;
                let bytes_transferred = bytes.len() as u64;

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred,
                    content_length,
                    body: Some(bytes),
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::File(path) => {
                let bytes = stream_to_file(response, path, resumed, resume_offset).await?;

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred: bytes,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::Callback(cb) => {
                let mut bytes_transferred: u64 = 0;
                let mut stream = response.bytes_stream();

                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.with_context(|| "reading response chunk")?;
                    cb(&chunk)?;
                    bytes_transferred += chunk.len() as u64;
                }

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::Sink(sink) => {
                let mut bytes_transferred = resume_offset;
                let mut stream = response.bytes_stream();

                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.with_context(|| "reading response chunk")?;
                    sink.write(&chunk)?;
                    bytes_transferred = bytes_transferred
                        .checked_add(chunk.len() as u64)
                        .context("HTTP sink byte count overflow")?;
                }
                sink.flush()?;

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
        }
    }

    /// HEAD request. Note that error statuses (4xx/5xx) are returned
    /// in the result rather than as an `Err`, so callers can probe for
    /// existence.
    pub(super) async fn do_head(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let mut builder = self.client()?.head(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        let response = builder
            .send()
            .await
            .with_context(|| format!("HEAD {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let content_length = response.content_length();

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: 0,
            content_length,
            body: None,
            hash: None,
            resumed: false,
        })
    }
}
