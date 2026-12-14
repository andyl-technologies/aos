//! SFTP (`sftp://` / `ssh://`) cache backend.
//!
//! Every write replaces its target atomically (temp file + rename).
//! Conditional writes compare the SHA-256 of the current file under an
//! exclusive-create `.<name>.lock` sibling; see [`super::conditional`].
//! Existence checks treat any failed remote `stat` as absence, so
//! [`get_static_object`](CacheBackend::get_static_object) can report an
//! unreadable object as missing; the conditional write itself re-reads the
//! object under the lock and fails closed.

use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;

use aos_transfer::protocol::conditional::content_version;
use aos_transfer::{TransferEngine, TransferRequest};

use super::conditional::{
    classify_head_batch_missing, outcome_with_reported_versions, read_small_object,
    send_conditional_put, validate_relative_path,
};
use super::{
    CacheBackend, ConditionalOutcome, Expectation, ObjectVersion, TransferOptions,
    add_static_metadata_headers, create_named_spool_blocking, named_spool_identity_blocking,
};

/// SFTP cache backend.
///
/// Same layout as the filesystem backend, over SSH/SFTP.
/// Uses `aos_transfer::TransferEngine` with sftp:// URLs internally.
pub struct SftpBackend {
    engine: Arc<TransferEngine>,
    /// The base sftp:// URL (e.g. `sftp://user@host:port`).
    base_url: String,
    /// Remote root directory path.
    root: String,
    /// Configured transport and streaming tuning options.
    transfer: TransferOptions,
}

impl SftpBackend {
    /// Creates a backend from the full cache URL and its already-parsed
    /// path component (the remote root directory). The path is stripped
    /// from `url` to recover the `sftp://user@host:port` base.
    pub fn new(url: &str, path: &str, engine: Arc<TransferEngine>) -> Self {
        // Strip the path from the original URL to get the base.
        let base_url = url
            .strip_suffix(path)
            .unwrap_or(url)
            .trim_end_matches('/')
            .to_string();

        Self {
            engine,
            base_url,
            root: path.trim_end_matches('/').to_string(),
            transfer: TransferOptions::default(),
        }
    }

    /// Attaches transport and streaming tuning options to this backend.
    #[must_use]
    pub fn with_transfer_options(mut self, transfer: TransferOptions) -> Self {
        self.transfer = transfer;
        self
    }

    /// Builds a full sftp:// URL for a path relative to the remote root.
    fn remote_url(&self, relative_path: &str) -> String {
        format!("{}{}/{}", self.base_url, self.root, relative_path)
    }

    fn narinfo_url(&self, store_hash: &str) -> String {
        self.remote_url(&format!("{store_hash}.narinfo"))
    }

    fn nar_url(&self, filename: &str) -> String {
        self.remote_url(&format!("nar/{filename}"))
    }
}

#[async_trait]
impl CacheBackend for SftpBackend {
    async fn exists(&self, relative_path: &str) -> Result<bool> {
        let url = self.remote_url(relative_path.trim_start_matches('/'));
        let result = self.engine.head(&url).await?;
        Ok(result.status != 404)
    }

    async fn static_file_identity(
        &self,
        relative_path: &str,
    ) -> Result<Option<super::StaticFileIdentity>> {
        validate_relative_path(relative_path)?;
        let url = self.remote_url(relative_path);
        if self.engine.head(&url).await?.status == 404 {
            return Ok(None);
        }
        let snapshot = create_named_spool_blocking("SFTP identity snapshot").await?;
        self.engine
            .execute(TransferRequest::get_to_file(
                &url,
                snapshot.path().to_path_buf(),
            ))
            .await?;
        let identity = named_spool_identity_blocking(snapshot).await?;
        Ok(Some(identity))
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
        validate_relative_path(relative_path)?;
        let url = self.remote_url(relative_path);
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
            .with_context(|| format!("uploading static file via SFTP: {url}"))?;
        Ok(())
    }
    async fn get_static_object(
        &self,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<Option<(Vec<u8>, ObjectVersion)>> {
        validate_relative_path(relative_path)?;
        let url = self.remote_url(relative_path);

        let object = read_small_object(&self.engine, &url, max_bytes).await?;
        Ok(object.map(|object| {
            let version = ObjectVersion(content_version(&object.bytes));
            (object.bytes, version)
        }))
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
        let url = self.remote_url(relative_path);

        let response = send_conditional_put(
            &self.engine,
            &url,
            source,
            content_type,
            cache_control,
            &expect,
        )
        .await?;
        outcome_with_reported_versions(&url, response)
    }
    async fn has_narinfo(&self, store_hash: &str) -> Result<bool> {
        let url = self.narinfo_url(store_hash);
        let result = self.engine.head(&url).await?;
        Ok(result.status != 404)
    }

    async fn get_narinfo(&self, store_hash: &str) -> Result<String> {
        let url = self.narinfo_url(store_hash);
        let result = self
            .engine
            .execute(TransferRequest::get(&url))
            .await
            .with_context(|| format!("fetching narinfo via SFTP: {url}"))?;

        let body = result
            .body
            .ok_or_else(|| anyhow::anyhow!("empty SFTP response for {url}"))?;
        String::from_utf8(body).context("narinfo is not valid UTF-8")
    }

    async fn put_narinfo(&self, store_hash: &str, content: &str) -> Result<()> {
        let url = self.narinfo_url(store_hash);
        let req = TransferRequest::put(&url, content.as_bytes().to_vec());
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("uploading narinfo via SFTP: {url}"))?;
        Ok(())
    }

    async fn get_nar(&self, path: &str) -> Result<Vec<u8>> {
        validate_relative_path(path)?;
        let url = self.remote_url(path);
        let result = self
            .engine
            .execute(TransferRequest::get(&url))
            .await
            .with_context(|| format!("downloading NAR via SFTP: {url}"))?;

        result
            .body
            .ok_or_else(|| anyhow::anyhow!("empty SFTP NAR response for {url}"))
    }

    async fn put_nar(&self, filename: &str, data: &[u8]) -> Result<()> {
        let url = self.nar_url(filename);
        let req = TransferRequest::put(&url, data.to_vec());
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("uploading NAR via SFTP: {url}"))?;
        Ok(())
    }

    async fn query_missing(&self, store_hashes: &[&str]) -> Result<Vec<String>> {
        let urls: Vec<String> = store_hashes.iter().map(|h| self.narinfo_url(h)).collect();
        let url_refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let results = self.engine.head_batch(&url_refs).await;
        classify_head_batch_missing("SFTP stat", store_hashes, &urls, results)
    }

    async fn ensure_cache_info(&self, store_dir: &str) -> Result<()> {
        let info_url = self.remote_url("nix-cache-info");

        // Check if it already exists.
        let result = self.engine.head(&info_url).await?;
        if result.status == 200 {
            return Ok(());
        }

        // Create root and nar directories by writing empty marker files,
        // since SFTP protocol in aos-transfer creates parent dirs automatically.
        let content = aos_nar::cache::nix_cache_info(store_dir, 40);
        let req = TransferRequest::put(&info_url, content.into_bytes());
        self.engine
            .execute(req)
            .await
            .context("writing nix-cache-info via SFTP")?;
        Ok(())
    }

    async fn put_cache_info(&self, content: &str) -> Result<()> {
        let info_url = self.remote_url("nix-cache-info");
        let req = TransferRequest::put(&info_url, content.as_bytes().to_vec());
        self.engine
            .execute(req)
            .await
            .context("writing nix-cache-info via SFTP")?;
        Ok(())
    }
    fn transfer_manager(&self) -> Option<&TransferEngine> {
        Some(self.engine.as_ref())
    }

    fn transfer_options(&self) -> TransferOptions {
        self.transfer.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_transfer::TransferEngineConfig;

    fn test_backend() -> SftpBackend {
        let engine = Arc::new(TransferEngine::new(TransferEngineConfig::default()));
        SftpBackend::new(
            "sftp://user@example.invalid/srv/cache",
            "/srv/cache",
            engine,
        )
    }

    #[tokio::test]
    async fn put_static_file_and_get_nar_reject_path_traversal() {
        let backend = test_backend();
        let dummy_source = std::path::Path::new("unused-local-source");

        for invalid in [
            "",
            "/etc/passwd",
            "../escape",
            "nar/../../escape",
            "nar/./file",
            "nar//file",
            "nul\0byte",
        ] {
            let put_err = backend
                .put_static_file(invalid, dummy_source, None, None, None, None)
                .await;
            assert!(
                put_err.is_err(),
                "put_static_file must reject invalid path {invalid:?}"
            );

            let get_err = backend.get_nar(invalid).await;
            assert!(
                get_err.is_err(),
                "get_nar must reject invalid path {invalid:?}"
            );
        }
    }
}
