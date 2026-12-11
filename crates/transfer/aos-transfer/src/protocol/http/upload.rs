//! HTTP PUT, POST, and DELETE upload and mutation operations.

use anyhow::{Context, Result};

use crate::auth::Credential;
use crate::types::{TransferBody, TransferRequest, TransferResult};

use super::resume::{bounded_error_body, bounded_response_body, collect_headers};
use super::{HttpProtocol, HttpStatusError};

impl HttpProtocol {
    /// Attaches a `TransferBody` (in-memory bytes or streamed file) to a
    /// request builder.
    async fn attach_request_body(
        builder: reqwest::RequestBuilder,
        body: Option<&TransferBody>,
    ) -> Result<reqwest::RequestBuilder> {
        match body {
            Some(TransferBody::Bytes(data)) => {
                // reqwest derives Content-Length from a sized in-memory body.
                // Setting it manually too emits a *duplicate* Content-Length
                // header, which strict edges (Cloudflare) reject with 400. Let
                // reqwest set it. (The File arm below keeps an explicit length
                // because its wrapped stream has no inherent size.)
                Ok(builder.body(data.clone()))
            }
            Some(TransferBody::File(path)) => {
                let file = tokio::fs::File::open(path)
                    .await
                    .with_context(|| format!("opening file {}", path.display()))?;
                let metadata = file.metadata().await?;
                let file_len = metadata.len();
                let stream = tokio_util::io::ReaderStream::new(file);
                let body = reqwest::Body::wrap_stream(stream);
                Ok(builder
                    .header("Content-Length", file_len.to_string())
                    .body(body))
            }
            Some(TransferBody::Stream(_reader)) => {
                // We cannot consume the reader through a shared reference, so for
                // the direct protocol path we reject streamed readers here.
                // The transfer engine's streaming path handles this properly.
                anyhow::bail!(
                    "stream body upload not directly supported via Protocol::execute(); use TransferEngine"
                );
            }
            None => Ok(builder),
        }
    }

    /// PUT with a bytes or streamed-from-file body. Sets an explicit
    /// `Content-Length`; `TransferBody::Stream` is rejected on this
    /// path (the engine handles streamed uploads).
    pub(super) async fn do_put(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let builder = self.client()?.put(&request.url);
        let builder = self.apply_headers_and_auth(builder, request, auth);
        let builder = Self::attach_request_body(builder, request.body.as_ref()).await?;

        let response = builder
            .send()
            .await
            .with_context(|| format!("PUT {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let content_length = response.content_length();

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }
        let body = Some(bounded_response_body(response, request.maximum_bytes).await?);

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: body.as_ref().map_or(0, |b| b.len() as u64),
            content_length,
            body,
            hash: None,
            resumed: false,
        })
    }

    /// POST with a bytes or streamed-from-file body. Mirrors
    /// [`do_put`](Self::do_put) but uses the POST method.
    pub(super) async fn do_post(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let builder = self.client()?.post(&request.url);
        let builder = self.apply_headers_and_auth(builder, request, auth);
        let builder = Self::attach_request_body(builder, request.body.as_ref()).await?;

        let response = builder
            .send()
            .await
            .with_context(|| format!("POST {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let content_length = response.content_length();

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }
        let body = Some(bounded_response_body(response, request.maximum_bytes).await?);

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: body.as_ref().map_or(0, |b| b.len() as u64),
            content_length,
            body,
            hash: None,
            resumed: false,
        })
    }

    /// DELETE request. Fails with an [`HttpStatusError`] on 4xx/5xx statuses.
    pub(super) async fn do_delete(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let mut builder = self.client()?.delete(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        let response = builder
            .send()
            .await
            .with_context(|| format!("DELETE {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: 0,
            content_length: None,
            body: None,
            hash: None,
            resumed: false,
        })
    }
}
