//! Server-side Cloudflare R2 S3 multipart copy transport for managed promotion.
//!
//! Executes signed `CreateMultipartUpload`, `UploadPartCopy`, and
//! `CompleteMultipartUpload` requests directly against R2's S3-compatible API
//! so object payload bytes never stream through the Worker WASM isolate.

use anyhow::{Result, ensure};
use aos_hub_service::s3surface::{
    DirectProviderObjectReceipt, MAX_DIRECT_MULTIPART_RESPONSE_BYTES,
    parse_direct_complete_multipart, parse_direct_create_multipart, parse_direct_upload_part_copy,
};
use aos_hub_service::sigv4::DirectSignedProviderRequest;
use worker::{Fetch, Headers, Method, Request, RequestInit, RequestRedirect};

use crate::direct_guard::managed_copy::{
    CopiedPartReceipt, CopyPartSpec, ManagedS3Endpoint, complete_copy_multipart_xml,
    sign_complete_multipart, sign_create_multipart, sign_upload_part_copy,
};
use crate::direct_upload::provider_capacity::{self, Class};

/// Creates a destination multipart upload on managed R2 via the S3 API.
///
/// # Errors
/// Returns an error if `before_dispatch` refuses, provider capacity is
/// unavailable, the HTTP request fails, or R2's XML acknowledgement is invalid.
pub(crate) async fn create_multipart<F: Fn() -> Result<()>>(
    endpoint: &ManagedS3Endpoint<'_>,
    destination_key: &str,
    before_dispatch: F,
) -> Result<String> {
    let signed = sign_create_multipart(
        endpoint,
        destination_key,
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let xml = send_xml(Method::Post, &signed, None, &[], &before_dispatch).await?;
    parse_direct_create_multipart(&xml, endpoint.bucket_name, destination_key)
}

/// Copies one byte range inside R2 via server-side `UploadPartCopy`.
///
/// Zero payload bytes enter the Worker isolate; only the signed request
/// headers and the small `<CopyPartResult>` XML response traverse WASM.
///
/// # Errors
/// Returns an error if `before_dispatch` refuses, provider capacity is
/// unavailable, the HTTP request fails, or `<CopyPartResult>` is invalid.
pub(crate) async fn upload_part_copy<F: Fn() -> Result<()>>(
    endpoint: &ManagedS3Endpoint<'_>,
    source_key: &str,
    destination_key: &str,
    upload_id: &str,
    spec: &CopyPartSpec,
    before_dispatch: F,
) -> Result<CopiedPartReceipt> {
    let signed = sign_upload_part_copy(
        endpoint,
        source_key,
        destination_key,
        upload_id,
        spec,
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let xml = send_xml(Method::Put, &signed, None, &[], &before_dispatch).await?;
    let receipt = parse_direct_upload_part_copy(&xml)?;
    Ok(CopiedPartReceipt {
        spec: *spec,
        etag: receipt.etag,
    })
}

/// Completes a server-copied multipart upload on managed R2 via the S3 API.
///
/// # Errors
/// Returns an error if the part manifest is invalid, `before_dispatch`
/// refuses, provider capacity is unavailable, the HTTP request fails, or
/// `<CompleteMultipartUploadResult>` is invalid.
pub(crate) async fn complete_multipart<F: Fn() -> Result<()>>(
    endpoint: &ManagedS3Endpoint<'_>,
    destination_key: &str,
    upload_id: &str,
    total_bytes: u64,
    expected_specs: &[CopyPartSpec],
    copied: &[CopiedPartReceipt],
    before_dispatch: F,
) -> Result<DirectProviderObjectReceipt> {
    let body = complete_copy_multipart_xml(total_bytes, expected_specs, copied)?;
    let signed = sign_complete_multipart(
        endpoint,
        destination_key,
        upload_id,
        aos_hub_model::clock::now_unix_secs(),
    )?;
    let xml = send_xml(
        Method::Post,
        &signed,
        Some("application/xml"),
        body.as_bytes(),
        &before_dispatch,
    )
    .await?;
    parse_direct_complete_multipart(&xml, endpoint.bucket_name, destination_key)
}

async fn send_xml<F: Fn() -> Result<()>>(
    method: Method,
    signed: &DirectSignedProviderRequest,
    content_type: Option<&str>,
    body: &[u8],
    before_dispatch: &F,
) -> Result<String> {
    aos_hub_model::url_guard::is_safe_remote_url(&signed.url)?;
    let headers = Headers::new();
    for header in &signed.required_headers {
        headers.set(&header.name, &header.value)?;
    }
    if let Some(content_type) = content_type {
        headers.set("content-type", content_type)?;
    }

    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(Some(js_sys::Uint8Array::from(body).into()));
    let request = Request::new_with_init(&signed.url, &init)?;

    let _capacity =
        provider_capacity::acquire_class_checked(1, Class::Foreground, before_dispatch).await?;
    before_dispatch()?;
    provider_capacity::record_dispatch();

    // Never include the presigned URL or provider error text in returned errors.
    let response = Fetch::Request(request)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("direct managed S3 control transport failed"))?;
    ensure!(
        response.status_code() == 200,
        "direct managed S3 control refused"
    );

    let bytes =
        crate::direct_digest::read_bounded_native(response, MAX_DIRECT_MULTIPART_RESPONSE_BYTES)
            .await?;
    String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("direct managed S3 control response not UTF-8"))
}
