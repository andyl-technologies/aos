//! Generic Nix binary cache HTTP(S) operations (plain GET/HEAD/PUT).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};

use aos_transfer::{TransferOutput, TransferRequest};

use super::HttpTransport;
use crate::backend::{
    IMMUTABLE_CACHE_CONTROL, MUTABLE_CACHE_CONTROL, StaticFileIdentity, StreamingSha256Sink,
    add_static_metadata_headers,
};

pub(super) async fn exists(transport: &HttpTransport, relative_path: &str) -> Result<bool> {
    let url = transport.static_file_url(relative_path);
    let req = transport.add_headers(TransferRequest::head(&url)).await?;
    let result = transport.engine.execute(req).await?;
    Ok(result.status < 400)
}

pub(super) async fn static_file_identity(
    transport: &HttpTransport,
    relative_path: &str,
) -> Result<Option<StaticFileIdentity>> {
    let url = transport.static_file_url(relative_path);
    // Integrity headers on HEAD may merely echo uploader-controlled object
    // metadata. Stream the representation itself through a resumable hashing
    // sink without spilling a temporary copy to disk.
    let sink = Arc::new(StreamingSha256Sink::new());
    let mut req = transport.add_headers(TransferRequest::get(&url)).await?;
    req.output = TransferOutput::Sink(Arc::clone(&sink) as Arc<dyn aos_transfer::TransferSink>);
    req.resume = true;
    let result = match transport.engine.execute(req).await {
        Ok(result) => result,
        Err(error)
            if error
                .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
                .is_some_and(|status| status.status == 404) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    if result.status == 404 {
        return Ok(None);
    }
    if result.status >= 400 {
        anyhow::bail!(
            "probing static file {url} failed with HTTP {}",
            result.status
        );
    }
    Ok(Some(sink.finish()?))
}

pub(super) async fn has_narinfo(transport: &HttpTransport, store_hash: &str) -> Result<bool> {
    let url = transport.narinfo_url(store_hash);
    let req = transport.add_headers(TransferRequest::head(&url)).await?;
    let result = transport.engine.execute(req).await?;
    Ok(result.status < 400)
}

pub(super) async fn get_narinfo(transport: &HttpTransport, store_hash: &str) -> Result<String> {
    let url = transport.narinfo_url(store_hash);
    let req = transport.add_headers(TransferRequest::get(&url)).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("fetching narinfo")?;

    result
        .body_string()
        .ok_or_else(|| anyhow::anyhow!("empty narinfo response for {store_hash}"))
}

pub(super) async fn put_narinfo(
    transport: &HttpTransport,
    store_hash: &str,
    content: &str,
) -> Result<()> {
    let url = transport.narinfo_url(store_hash);
    let mut req = TransferRequest::put(&url, content.as_bytes().to_vec());
    // narinfos are rewritten in place (e.g. re-signed on key rotation), so
    // they must stay revalidatable rather than be cached as immutable.
    add_static_metadata_headers(
        &mut req,
        Some("text/x-nix-narinfo"),
        Some(MUTABLE_CACHE_CONTROL),
        None,
        None,
    );
    let req = transport.add_headers(req).await?;
    transport
        .engine
        .execute(req)
        .await
        .context("uploading narinfo")?;
    Ok(())
}

pub(super) async fn get_nar(transport: &HttpTransport, url: &str) -> Result<Vec<u8>> {
    let full_url = transport.nar_url(url);
    let req = transport
        .add_headers(TransferRequest::get(&full_url))
        .await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("fetching NAR")?;

    result
        .body
        .ok_or_else(|| anyhow::anyhow!("empty NAR response for {url}"))
}

pub(super) async fn put_nar(transport: &HttpTransport, filename: &str, data: &[u8]) -> Result<()> {
    let url = transport.nar_url(&format!("nar/{filename}"));
    let mut req = TransferRequest::put(&url, data.to_vec());
    // NAR archives are content-addressed by the hash embedded in their
    // filename, so the bytes behind a URL never change: cache immutably.
    add_static_metadata_headers(
        &mut req,
        Some("application/x-nix-nar"),
        Some(IMMUTABLE_CACHE_CONTROL),
        None,
        None,
    );
    let req = transport.add_headers(req).await?;
    transport
        .engine
        .execute(req)
        .await
        .context("uploading NAR")?;
    Ok(())
}

pub(super) async fn query_missing(
    transport: &HttpTransport,
    store_hashes: &[&str],
) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    for hash in store_hashes {
        if !has_narinfo(transport, hash).await? {
            missing.push((*hash).to_string());
        }
    }
    Ok(missing)
}

pub(super) async fn put_cache_info(transport: &HttpTransport, content: &str) -> Result<()> {
    let url = transport.cache_info_url();
    let mut req = TransferRequest::put(&url, content.as_bytes().to_vec());
    // The cache marker is rewritten in place (e.g. Priority changes), so
    // keep it revalidatable rather than long-lived.
    add_static_metadata_headers(
        &mut req,
        Some("text/plain"),
        Some(MUTABLE_CACHE_CONTROL),
        None,
        None,
    );
    let req = transport.add_headers(req).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("uploading nix-cache-info")?;
    if result.status >= 400 {
        anyhow::bail!(
            "uploading nix-cache-info failed with HTTP {}",
            result.status
        );
    }
    Ok(())
}

pub(super) async fn put_static_file(
    transport: &HttpTransport,
    relative_path: &str,
    source: &Path,
    content_type: Option<&str>,
    cache_control: Option<&str>,
    content_disposition: Option<&str>,
    sha256: Option<&str>,
) -> Result<()> {
    let url = transport.static_file_url(relative_path);
    let mut req = TransferRequest::put_file(&url, source.to_path_buf());
    add_static_metadata_headers(
        &mut req,
        content_type,
        cache_control,
        content_disposition,
        sha256,
    );
    let req = transport.add_headers(req).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .with_context(|| format!("uploading static file {url}"))?;
    if result.status >= 400 {
        anyhow::bail!(
            "uploading static file {url} failed with HTTP {}",
            result.status
        );
    }
    Ok(())
}
