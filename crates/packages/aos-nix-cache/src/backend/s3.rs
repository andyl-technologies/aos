//! S3 (`s3://`) cache backend.
//!
//! Conditional writes map onto `PutObject` with `If-Match` /
//! `If-None-Match: *`, so the service evaluates the precondition atomically.
//! Object versions are `ETag`s; see [`super::conditional`].
//!
//! Native AWS immutable multipart uploads resume accepted parts and apply the
//! destination condition at completion. Custom S3 endpoints, including R2,
//! use a streamed conditional PutObject up to 5 GiB: repeat runs reuse verified
//! complete objects, while an interrupted single request restarts its bytes.
//! Larger conditional objects fail until that provider has verified atomic
//! multipart completion support. Provider guarantees are documented in
//! [AWS conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)
//! and [R2 S3 compatibility](https://developers.cloudflare.com/r2/api/s3/api/).

use std::io::Write as _;
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine as _;

use aos_transfer::protocol::conditional::ETAG;
use aos_transfer::{TransferEngine, TransferOutput, TransferRequest, TransferResult};

use super::conditional::{
    ConditionalResponse, read_small_object, send_conditional_put, validate_relative_path,
};
use super::{
    CacheBackend, ConditionalObjectStore, ConditionalOutcome, Expectation, IMMUTABLE_CACHE_CONTROL,
    MUTABLE_CACHE_CONTROL, NixBinaryCache, ObjectStore, ObjectVersion, StaticFileIdentity,
    StreamingSha256Sink, TransferOptions, add_static_metadata_headers,
};

/// S3 cache backend.
///
/// Standard binary cache layout in an S3 bucket:
/// `s3://bucket/{prefix}/{hash}.narinfo` and `s3://bucket/{prefix}/nar/{filename}`.
pub struct S3Backend {
    engine: Arc<TransferEngine>,
    bucket: String,
    prefix: String,
    transfer: TransferOptions,
}

impl S3Backend {
    /// Creates a backend for `bucket` with an optional key `prefix`
    /// (leading/trailing slashes are trimmed; empty means the bucket
    /// root).
    pub fn new(bucket: &str, prefix: &str, engine: &Arc<TransferEngine>) -> Self {
        Self {
            engine: Arc::clone(engine),
            bucket: bucket.to_string(),
            prefix: prefix.trim_matches('/').to_string(),
            transfer: TransferOptions::default(),
        }
    }

    /// Attaches transport and streaming tuning options to this backend.
    #[must_use]
    pub fn with_transfer_options(mut self, transfer: TransferOptions) -> Self {
        self.transfer = transfer;
        self
    }

    /// Builds an `s3://bucket[/prefix]/path` URL for a cache-relative
    /// path.
    fn s3_url(&self, path: &str) -> String {
        if self.prefix.is_empty() {
            format!("s3://{}/{}", self.bucket, path)
        } else {
            format!("s3://{}/{}/{}", self.bucket, self.prefix, path)
        }
    }

    /// Returns the current `ETag` of the object at `url`, or `None` when it
    /// does not exist.
    async fn current_version(&self, url: &str) -> Result<Option<ObjectVersion>> {
        let head = self
            .engine
            .head(url)
            .await
            .with_context(|| format!("S3 HeadObject {url}"))?;
        if head.status == 404 {
            return Ok(None);
        }

        let etag = head
            .header(ETAG)
            .with_context(|| format!("S3 HeadObject {url} returned no ETag"))?;
        Ok(Some(ObjectVersion(etag.to_string())))
    }
}

/// Extracts trustworthy SHA-256 identity metadata from an S3 `HeadObject`
/// response without downloading the object body.
///
/// Checks `x-amz-meta-aos-sha256` (lowercase 64-char hex) and native S3
/// `x-amz-checksum-sha256` (base64-encoded 32-byte digest). Both require a
/// known `content_length` so size and digest are paired.
fn identity_from_head(head: &TransferResult) -> Option<StaticFileIdentity> {
    let byte_size = head.content_length?;

    if let Some(meta_hex) = head.header("x-amz-meta-aos-sha256") {
        let trimmed = meta_hex.trim().to_ascii_lowercase();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(StaticFileIdentity {
                byte_size,
                sha256: trimmed,
            });
        }
    }

    if let Some(checksum_b64) = head.header("x-amz-checksum-sha256")
        && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(checksum_b64.trim())
        && decoded.len() == 32
    {
        return Some(StaticFileIdentity {
            byte_size,
            sha256: hex::encode(decoded),
        });
    }

    None
}

/// Evaluates batch S3 `HEAD` results, propagating transport/auth/5xx errors
/// instead of silently misclassifying them as missing store paths.
fn classify_head_batch_missing(
    store_hashes: &[&str],
    urls: &[String],
    results: Vec<Result<TransferResult>>,
) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    for (i, result) in results.into_iter().enumerate() {
        let head = result.with_context(|| format!("S3 HeadObject {}", urls[i]))?;
        if head.status == 404 {
            missing.push(store_hashes[i].to_string());
        } else if head.status >= 400 {
            anyhow::bail!(
                "S3 HeadObject {} returned unexpected HTTP {}",
                urls[i],
                head.status
            );
        }
    }
    Ok(missing)
}

#[async_trait]
impl ObjectStore for S3Backend {
    async fn exists(&self, relative_path: &str) -> Result<bool> {
        let url = self.s3_url(relative_path.trim_start_matches('/'));
        let result = self.engine.head(&url).await?;
        Ok(result.status != 404)
    }

    async fn static_file_identity(
        &self,
        relative_path: &str,
    ) -> Result<Option<StaticFileIdentity>> {
        validate_relative_path(relative_path)?;
        let url = self.s3_url(relative_path);
        let head = self.engine.head(&url).await?;
        if head.status == 404 {
            return Ok(None);
        }
        if let Some(identity) = identity_from_head(&head) {
            return Ok(Some(identity));
        }

        // Fallback when the remote object has neither `x-amz-meta-aos-sha256`
        // nor an S3 SHA-256 checksum: stream chunks directly through an
        // in-memory SHA-256 sink without spilling multi-GiB files to `/tmp`.
        let sink = Arc::new(StreamingSha256Sink::new());
        let mut req = TransferRequest::get(&url);
        req.output = TransferOutput::Sink(Arc::clone(&sink) as Arc<dyn aos_transfer::TransferSink>);
        req.resume = true;
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("streaming S3 object for identity verification: {url}"))?;
        Ok(Some(sink.finish()?))
    }

    async fn put_static_file(
        &self,
        relative_path: &str,
        source: &std::path::Path,
        content_type: Option<&str>,
        cache_control: Option<&str>,
        content_disposition: Option<&str>,
        sha256: Option<&str>,
    ) -> Result<()> {
        let url = self.s3_url(relative_path);
        let mut req = TransferRequest::put_file(&url, source.to_path_buf());
        add_static_metadata_headers(
            &mut req,
            content_type,
            cache_control,
            content_disposition,
            sha256,
        );
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("S3 PutObject {url}"))?;
        Ok(())
    }
}

#[async_trait]
impl ConditionalObjectStore for S3Backend {
    async fn get_static_object(
        &self,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<Option<(Vec<u8>, ObjectVersion)>> {
        validate_relative_path(relative_path)?;
        let url = self.s3_url(relative_path);

        let Some(object) = read_small_object(&self.engine, &url, max_bytes).await? else {
            return Ok(None);
        };
        let etag = object
            .etag
            .with_context(|| format!("S3 GetObject {url} returned no ETag"))?;
        Ok(Some((object.bytes, ObjectVersion(etag))))
    }

    async fn put_static_file_conditional(
        &self,
        relative_path: &str,
        source: &std::path::Path,
        content_type: Option<&str>,
        cache_control: Option<&str>,
        expect: Expectation,
    ) -> Result<ConditionalOutcome> {
        validate_relative_path(relative_path)?;
        let url = self.s3_url(relative_path);

        let response = send_conditional_put(
            &self.engine,
            &url,
            source,
            content_type,
            cache_control,
            &expect,
        )
        .await?;

        match response {
            ConditionalResponse::Written(Some(etag)) => {
                Ok(ConditionalOutcome::Written(ObjectVersion(etag)))
            }
            // The write is durable, but without its version the caller
            // cannot chain the next compare-and-swap; fail closed.
            ConditionalResponse::Written(None) => {
                anyhow::bail!("S3 PutObject {url} committed but returned no ETag")
            }
            // S3 does not report the current ETag with a 412, so re-read it.
            // It may change again before the caller acts; the caller's next
            // conditional write detects that.
            ConditionalResponse::Refused(_) => Ok(ConditionalOutcome::PreconditionFailed {
                current: self.current_version(&url).await?,
            }),
        }
    }
}

#[async_trait]
impl NixBinaryCache for S3Backend {
    async fn has_narinfo(&self, store_hash: &str) -> Result<bool> {
        let url = self.s3_url(&format!("{store_hash}.narinfo"));
        let result = self.engine.head(&url).await?;
        Ok(result.status != 404)
    }

    async fn get_narinfo(&self, store_hash: &str) -> Result<String> {
        let url = self.s3_url(&format!("{store_hash}.narinfo"));
        let result = self
            .engine
            .execute(TransferRequest::get(&url))
            .await
            .with_context(|| format!("S3 GetObject {url}"))?;

        let body = result
            .body
            .ok_or_else(|| anyhow::anyhow!("empty S3 response for {url}"))?;
        String::from_utf8(body).context("narinfo is not valid UTF-8")
    }

    async fn put_narinfo(&self, store_hash: &str, content: &str) -> Result<()> {
        let url = self.s3_url(&format!("{store_hash}.narinfo"));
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
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("S3 PutObject {url}"))?;
        Ok(())
    }

    async fn get_nar(&self, path: &str) -> Result<Vec<u8>> {
        let url = self.s3_url(path);
        let result = self
            .engine
            .execute(TransferRequest::get(&url))
            .await
            .with_context(|| format!("S3 GetObject {url}"))?;

        result
            .body
            .ok_or_else(|| anyhow::anyhow!("empty S3 NAR response for {url}"))
    }

    async fn put_nar(&self, filename: &str, data: &[u8]) -> Result<()> {
        let url = self.s3_url(&format!("nar/{filename}"));
        // A rewindable file source lets the shared S3 transport select its
        // bounded multipart path for large NARs and retry safely without
        // cloning the complete payload for each attempt.
        let mut spool = tempfile::NamedTempFile::new().context("creating S3 upload spool")?;
        spool.write_all(data).context("writing S3 upload spool")?;
        spool.flush().context("flushing S3 upload spool")?;
        let mut req = TransferRequest::put_file(&url, spool.path().to_path_buf());
        // NAR archives are content-addressed by the hash embedded in their
        // filename, so the bytes behind a URL never change: cache immutably.
        add_static_metadata_headers(
            &mut req,
            Some("application/x-nix-nar"),
            Some(IMMUTABLE_CACHE_CONTROL),
            None,
            None,
        );
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("S3 PutObject {url}"))?;
        Ok(())
    }

    async fn query_missing(&self, store_hashes: &[&str]) -> Result<Vec<String>> {
        // Batch HEAD requests via the engine.
        let urls: Vec<String> = store_hashes
            .iter()
            .map(|h| self.s3_url(&format!("{h}.narinfo")))
            .collect();
        let url_refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let results = self.engine.head_batch(&url_refs).await;
        classify_head_batch_missing(store_hashes, &urls, results)
    }

    async fn ensure_cache_info(&self, store_dir: &str) -> Result<()> {
        let url = self.s3_url("nix-cache-info");

        // Check if it already exists.
        let result = self.engine.head(&url).await?;
        if result.status == 200 {
            return Ok(());
        }

        let content = aos_nar::cache::nix_cache_info(store_dir, 40);
        let mut req = TransferRequest::put(&url, content.into_bytes());
        // The cache marker is rewritten in place (e.g. Priority changes), so
        // keep it revalidatable rather than long-lived.
        add_static_metadata_headers(
            &mut req,
            Some("text/plain"),
            Some(MUTABLE_CACHE_CONTROL),
            None,
            None,
        );
        self.engine
            .execute(req)
            .await
            .context("writing nix-cache-info to S3")?;
        Ok(())
    }

    async fn put_cache_info(&self, content: &str) -> Result<()> {
        let url = self.s3_url("nix-cache-info");
        let mut req = TransferRequest::put(&url, content.as_bytes().to_vec());
        add_static_metadata_headers(
            &mut req,
            Some("text/plain"),
            Some(MUTABLE_CACHE_CONTROL),
            None,
            None,
        );
        self.engine
            .execute(req)
            .await
            .context("writing nix-cache-info to S3")?;
        Ok(())
    }
}

#[async_trait]
impl CacheBackend for S3Backend {
    fn transfer_manager(&self) -> Option<&TransferEngine> {
        Some(self.engine.as_ref())
    }

    fn transfer_options(&self) -> TransferOptions {
        self.transfer.clone()
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;

    fn head_result(status: u16, content_length: Option<u64>, headers: Vec<(&str, &str)>) -> TransferResult {
        TransferResult {
            status,
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            bytes_transferred: 0,
            content_length,
            body: None,
            hash: None,
            resumed: false,
        }
    }

    #[test]
    fn identity_from_head_accepts_aos_metadata_and_checksum() {
        let digest = hex::encode(Sha256::digest(b"payload"));
        let meta = head_result(200, Some(7), vec![("x-amz-meta-aos-sha256", &digest)]);
        assert_eq!(
            identity_from_head(&meta),
            Some(StaticFileIdentity {
                byte_size: 7,
                sha256: digest.clone(),
            })
        );

        let b64 = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"payload"));
        let checksum = head_result(200, Some(7), vec![("x-amz-checksum-sha256", &b64)]);
        assert_eq!(
            identity_from_head(&checksum),
            Some(StaticFileIdentity {
                byte_size: 7,
                sha256: digest,
            })
        );

        let missing_length = head_result(200, None, vec![("x-amz-checksum-sha256", &b64)]);
        assert_eq!(identity_from_head(&missing_length), None);

        let invalid_hex = head_result(200, Some(7), vec![("x-amz-meta-aos-sha256", "not-hex")]);
        assert_eq!(identity_from_head(&invalid_hex), None);
    }

    #[test]
    fn query_missing_propagates_errors_and_reports_only_404_as_missing() {
        let hashes = ["aaa", "bbb"];
        let urls = vec![
            "s3://bucket/aaa.narinfo".to_string(),
            "s3://bucket/bbb.narinfo".to_string(),
        ];

        let ok = classify_head_batch_missing(
            &hashes,
            &urls,
            vec![
                Ok(head_result(200, Some(10), vec![])),
                Ok(head_result(404, None, vec![])),
            ],
        )
        .unwrap();
        assert_eq!(ok, vec!["bbb".to_string()]);

        let err = classify_head_batch_missing(
            &hashes,
            &urls,
            vec![
                Ok(head_result(200, Some(10), vec![])),
                Err(anyhow::anyhow!("S3 HeadObject failed: HTTP status 403")),
            ],
        );
        assert!(err.is_err(), "auth/transport errors must propagate");
    }
}
