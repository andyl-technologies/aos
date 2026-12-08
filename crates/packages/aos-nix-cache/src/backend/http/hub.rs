//! AOS Hub Connect-JSON control-plane and multipart upload operations.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::sync::Semaphore;

use aos_transfer::TransferRequest;

use super::HttpTransport;
use crate::backend::{
    MultipartSessionExpired, ObjectUploadAdmission, UploadedNarinfo, add_static_metadata_headers,
};

/// Multipart request bodies admitted concurrently to one Hub origin.
///
/// Workers buffer each request before the service can authenticate and hash
/// it, and the R2 binding then owns a second JavaScript-side view while the
/// part is written. Keeping this budget on the shared backend prevents
/// per-NAR and path-level concurrency from multiplying those allocations past
/// the Worker's isolate memory limit.
pub(super) const HUB_MULTIPART_PART_CONCURRENCY: usize = 2;

/// Marks a request as Connect-JSON before it reaches the Hub control plane.
pub(super) fn add_connect_json_headers(req: &mut TransferRequest) {
    req.headers
        .push(("Content-Type".to_string(), "application/json".to_string()));
    req.headers
        .push(("Connect-Protocol-Version".to_string(), "1".to_string()));
}

/// Encodes a 64-bit integer using the protobuf JSON wire representation.
pub(super) fn connect_json_u64(value: u64) -> String {
    value.to_string()
}

pub(super) async fn create_object_upload(
    transport: &HttpTransport,
    path: &str,
    size: u64,
) -> Result<Option<String>> {
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/CreateCacheObjectUploads",
        transport.origin
    );
    let body = serde_json::json!({
        "deliveryUrl": transport.base_url,
        "path": path,
        "size": connect_json_u64(size)
    })
    .to_string();
    let mut req = TransferRequest::post(&url, body.into_bytes());
    add_connect_json_headers(&mut req);
    let req = transport.add_headers(req).await?;
    let result = transport.engine.execute(req).await?;
    anyhow::ensure!(
        result.status < 400,
        "creating cache object upload failed with HTTP {}",
        result.status
    );
    let url = result
        .body
        .as_deref()
        .and_then(|body| {
            #[derive(Deserialize)]
            struct MintResponse {
                #[serde(default, rename = "uploadUrl")]
                upload_url: String,
            }
            serde_json::from_slice::<MintResponse>(body).ok()
        })
        .map(|resp| resp.upload_url)
        .filter(|u| !u.is_empty());
    Ok(url)
}

pub(super) async fn upload_to_admitted_url(
    transport: &HttpTransport,
    url: &str,
    data: &[u8],
) -> Result<()> {
    // Direct-origin URLs embed SigV4 authorization. Typed Hub-proxy URLs
    // stay on the Hub control origin and require the caller's normal auth.
    let req = TransferRequest::put(url, data.to_vec());
    let req = if transport.is_hub_proxy_url(url) {
        transport.add_headers(req).await?
    } else {
        req
    };
    let result = transport
        .engine
        .execute(req)
        .await
        .context("uploading NAR to presigned URL")?;
    if result.status >= 400 {
        anyhow::bail!(
            "presigned upload failed (HTTP {}): {}",
            result.status,
            result.body_string().unwrap_or_default()
        );
    }
    Ok(())
}

pub(super) async fn create_object_uploads(
    transport: &HttpTransport,
    uploads: &[(String, u64)],
) -> Result<HashMap<String, ObjectUploadAdmission>> {
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/CreateCacheObjectUploads",
        transport.origin
    );
    let paths: Vec<&str> = uploads.iter().map(|(path, _)| path.as_str()).collect();
    let sizes: Vec<String> = uploads
        .iter()
        .map(|(_, size)| connect_json_u64(*size))
        .collect();
    let body = serde_json::json!({
        "deliveryUrl": transport.base_url,
        "paths": paths,
        "sizes": sizes
    })
    .to_string();
    let mut req = TransferRequest::post(&url, body.into_bytes());
    add_connect_json_headers(&mut req);
    let req = transport.add_headers(req).await?;
    let result = transport.engine.execute(req).await?;
    anyhow::ensure!(
        result.status < 400,
        "creating cache object uploads failed with HTTP {}",
        result.status
    );
    let Some(body) = result.body else {
        return Ok(HashMap::new());
    };

    #[derive(Deserialize)]
    struct Upload {
        #[serde(default)]
        path: String,
        #[serde(default, rename = "uploadUrl")]
        upload_url: String,
        #[serde(default, rename = "uploadTicketId")]
        upload_ticket_id: String,
    }
    #[derive(Deserialize)]
    struct Resp {
        #[serde(default)]
        uploads: Vec<Upload>,
    }

    let resp: Resp =
        serde_json::from_slice(&body).context("parsing batch mint-credentials response")?;
    let map = resp
        .uploads
        .into_iter()
        .filter(|u| !u.upload_url.is_empty())
        .map(|u| {
            let requires_observation = !transport.is_hub_proxy_url(&u.upload_url);
            (
                u.path,
                ObjectUploadAdmission {
                    upload_url: u.upload_url,
                    upload_ticket_id: u.upload_ticket_id,
                    requires_observation,
                },
            )
        })
        .collect();
    Ok(map)
}

pub(super) async fn register_narinfos(
    transport: &HttpTransport,
    narinfos: &[UploadedNarinfo],
) -> Result<()> {
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/RegisterCacheNarinfos",
        transport.origin
    );
    let entries = narinfos
        .iter()
        .map(|narinfo| {
            serde_json::json!({
                "storeHash": narinfo.store_hash,
                "narinfo": narinfo.narinfo,
                "narUploadTicketId": narinfo.nar_upload_ticket_id,
            })
        })
        .collect::<Vec<_>>();
    let body = serde_json::json!({
        "deliveryUrl": transport.base_url,
        "narinfos": entries,
    })
    .to_string();
    let mut req = TransferRequest::post(&url, body.into_bytes());
    add_connect_json_headers(&mut req);
    let result = transport
        .engine
        .execute(transport.add_headers(req).await?)
        .await?;
    anyhow::ensure!(
        result.status < 400,
        "registering cache narinfos failed with HTTP {}: {}",
        result.status,
        result.body_string().unwrap_or_default()
    );
    Ok(())
}

/// Parameters for uploading a Hub-admitted static file.
pub(super) struct AdmittedStaticFile<'a> {
    pub(super) relative_path: &'a str,
    pub(super) admitted_url: &'a str,
    pub(super) source: &'a Path,
    pub(super) content_type: Option<&'a str>,
    pub(super) cache_control: Option<&'a str>,
    pub(super) content_disposition: Option<&'a str>,
    pub(super) sha256: Option<&'a str>,
}

pub(super) async fn put_admitted_static_file(
    transport: &HttpTransport,
    upload: &AdmittedStaticFile<'_>,
) -> Result<()> {
    let AdmittedStaticFile {
        relative_path,
        admitted_url,
        source,
        content_type,
        cache_control,
        content_disposition,
        sha256,
    } = *upload;

    let mut req = TransferRequest::put_file(admitted_url, source.to_path_buf());
    add_static_metadata_headers(
        &mut req,
        content_type,
        cache_control,
        content_disposition,
        sha256,
    );
    let req = if transport.is_hub_proxy_url(admitted_url) {
        transport.add_headers(req).await?
    } else {
        req
    };
    let result = transport
        .engine
        .execute(req)
        .await
        .with_context(|| format!("uploading admitted static file {relative_path}"))?;
    anyhow::ensure!(
        result.status < 400,
        "uploading admitted static file {relative_path} failed with HTTP {}",
        result.status
    );
    Ok(())
}

pub(super) async fn initiate_multipart(
    transport: &HttpTransport,
    nar_path: &str,
    size: u64,
    sha256: Option<&str>,
) -> Result<(String, u64)> {
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/BeginCacheMultipartUpload",
        transport.origin
    );
    let body = aos_hub_api::BeginCacheMultipartUploadRequest {
        cache_id: String::new(),
        delivery_url: transport.base_url.clone(),
        path: nar_path.to_string(),
        byte_size: size,
        sha256: sha256.unwrap_or_default().to_string(),
    };
    let mut req = TransferRequest::post(&url, serde_json::to_vec(&body)?);
    add_connect_json_headers(&mut req);
    let req = transport.add_headers(req).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("initiating multipart upload")?;
    if result.status >= 400 {
        anyhow::bail!(
            "initiate multipart upload: HTTP {} for {nar_path}",
            result.status
        );
    }
    let body = result
        .body
        .ok_or_else(|| anyhow::anyhow!("empty initiate-multipart response"))?;
    let resp: aos_hub_api::BeginCacheMultipartUploadResponse =
        serde_json::from_slice(&body).context("parsing initiate-multipart response")?;
    Ok((resp.upload_id, resp.part_size))
}

pub(super) async fn upload_part(
    transport: &HttpTransport,
    permits: &Semaphore,
    nar_path: &str,
    upload_id: &str,
    part_number: u32,
    data: &[u8],
) -> Result<(u32, String)> {
    let _permit = permits
        .acquire()
        .await
        .context("acquiring Hub multipart request budget")?;
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/UploadPart/{upload_id}/{part_number}",
        transport.origin
    );
    let mut req = TransferRequest::put(&url, data.to_vec());
    add_static_metadata_headers(&mut req, Some("application/x-nix-nar"), None, None, None);
    let req = transport.add_headers(req).await?;
    let result = match transport.engine.execute(req).await {
        Ok(result) => result,
        Err(error)
            if error
                .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
                .is_some_and(|status| status.status == 404) =>
        {
            return Err(MultipartSessionExpired.into());
        }
        Err(error) => return Err(error).context("uploading multipart part"),
    };
    if result.status == 404 {
        return Err(MultipartSessionExpired.into());
    }
    if result.status >= 400 {
        anyhow::bail!(
            "upload multipart part {part_number}: HTTP {} for {nar_path}",
            result.status
        );
    }
    let body = result
        .body
        .ok_or_else(|| anyhow::anyhow!("empty upload-part response"))?;

    #[derive(Deserialize)]
    struct PartResp {
        #[serde(rename = "partNumber")]
        part_number: u32,
        etag: String,
    }
    let resp: PartResp =
        serde_json::from_slice(&body).context("parsing upload-part response")?;
    Ok((resp.part_number, resp.etag))
}

pub(super) async fn complete_multipart(
    transport: &HttpTransport,
    nar_path: &str,
    upload_id: &str,
    parts: &[(u32, String)],
) -> Result<()> {
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/CompleteCacheMultipartUpload",
        transport.origin
    );
    let payload = serde_json::to_vec(&serde_json::json!({
        "uploadId": upload_id,
        "parts": parts.iter().map(|(number, etag)| serde_json::json!({
            "partNumber": number,
            "etag": etag,
        })).collect::<Vec<_>>(),
    }))?;
    let mut req = TransferRequest::post(&url, payload);
    add_connect_json_headers(&mut req);
    let req = transport.add_headers(req).await?;
    let result = match transport.engine.execute(req).await {
        Ok(result) => result,
        Err(error)
            if error
                .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
                .is_some_and(|status| status.status == 404) =>
        {
            return Err(MultipartSessionExpired.into());
        }
        Err(error) => return Err(error).context("completing multipart upload"),
    };
    if result.status == 404 {
        return Err(MultipartSessionExpired.into());
    }
    if result.status >= 400 {
        anyhow::bail!(
            "complete multipart upload: HTTP {} for {nar_path}",
            result.status
        );
    }
    Ok(())
}

pub(super) async fn abort_multipart(
    transport: &HttpTransport,
    nar_path: &str,
    upload_id: &str,
) -> Result<()> {
    let url = format!(
        "{}/aos.hub.v1.BinaryCacheService/AbortCacheMultipartUpload",
        transport.origin
    );
    let mut req = TransferRequest::post(
        &url,
        serde_json::to_vec(&serde_json::json!({ "uploadId": upload_id }))?,
    );
    add_connect_json_headers(&mut req);
    let req = transport.add_headers(req).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("aborting multipart upload")?;
    if result.status >= 400 && result.status != 404 {
        anyhow::bail!(
            "abort multipart upload: HTTP {} for {nar_path}",
            result.status
        );
    }
    Ok(())
}
