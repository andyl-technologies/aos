//! Filesystem (`file://`) cache backend.
//!
//! Conditional writes compare the SHA-256 of the current file under an
//! exclusive `.<name>.lock` sibling and replace it with a temp file +
//! `rename`; see [`super::conditional`].

use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;

use aos_transfer::protocol::conditional::content_version;
use aos_transfer::{TransferEngine, TransferRequest};
use sha2::{Digest as _, Sha256};

use super::conditional::{
    outcome_with_reported_versions, read_small_object, send_conditional_put, validate_relative_path,
};
use super::{
    CacheBackend, ConditionalOutcome, Expectation, ObjectVersion, StaticFileIdentity,
    TransferOptions, add_static_metadata_headers,
};

/// Filesystem cache backend.
///
/// Stores narinfos and NARs in a local directory, producing a layout directly
/// usable as `--substituters file:///path`.
/// Uses `aos_transfer::TransferEngine` with file:// URLs internally.
pub struct FsBackend {
    engine: Arc<TransferEngine>,
    root: PathBuf,
    transfer: TransferOptions,
}

impl FsBackend {
    /// Creates a backend rooted at `root`. The directory is created
    /// lazily on first write.
    pub fn new(root: PathBuf, engine: Arc<TransferEngine>) -> Self {
        Self {
            engine,
            root,
            transfer: TransferOptions::default(),
        }
    }

    /// Attaches transport and streaming tuning options to this backend.
    #[must_use]
    pub fn with_transfer_options(mut self, transfer: TransferOptions) -> Self {
        self.transfer = transfer;
        self
    }

    /// Builds a `file://` URL for a path relative to the cache root.
    fn file_url(&self, relative: &str) -> String {
        let path = self.root.join(relative);
        format!("file://{}", path.display())
    }

    fn narinfo_url(&self, store_hash: &str) -> String {
        self.file_url(&format!("{store_hash}.narinfo"))
    }

    fn nar_dir(&self) -> PathBuf {
        self.root.join("nar")
    }
}

#[async_trait]
impl CacheBackend for FsBackend {
    async fn exists(&self, relative_path: &str) -> Result<bool> {
        validate_relative_path(relative_path)?;
        let path = self.root.join(relative_path);
        tokio::fs::try_exists(&path)
            .await
            .with_context(|| format!("checking existence of {}", path.display()))
    }

    async fn static_file_identity(
        &self,
        relative_path: &str,
    ) -> Result<Option<StaticFileIdentity>> {
        validate_relative_path(relative_path)?;
        let path = self.root.join(relative_path);
        tokio::task::spawn_blocking(move || hash_static_file(&path))
            .await
            .context("static file hashing task failed")?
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
        if let Some(expected) =
            sha256.filter(|_| cache_control == Some(super::IMMUTABLE_CACHE_CONTROL))
        {
            let root = self.root.clone();
            let relative = relative_path.to_owned();
            let source = source.to_path_buf();
            let expected = expected.to_owned();
            return tokio::task::spawn_blocking(move || {
                super::fs_resume::put(&root, &relative, &source, &expected)
            })
            .await
            .context("filesystem upload task failed")?;
        }
        let url = self.file_url(relative_path);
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
            .with_context(|| format!("writing static file {url}"))?;
        Ok(())
    }
    async fn put_immutable_file(
        &self,
        relative_path: &str,
        source: &std::path::Path,
        sha256: &str,
    ) -> Result<()> {
        let root = self.root.clone();
        let relative = relative_path.to_owned();
        let source = source.to_path_buf();
        let sha256 = sha256.to_owned();
        tokio::task::spawn_blocking(move || {
            super::fs_resume::put(&root, &relative, &source, &sha256)
        })
        .await
        .context("filesystem immutable upload task failed")?
    }

    async fn get_static_object(
        &self,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<Option<(Vec<u8>, ObjectVersion)>> {
        validate_relative_path(relative_path)?;
        let url = self.file_url(relative_path);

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
        let url = self.file_url(relative_path);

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
        Ok(result.status == 200)
    }

    async fn get_narinfo(&self, store_hash: &str) -> Result<String> {
        let url = self.narinfo_url(store_hash);
        let result = self
            .engine
            .execute(TransferRequest::get(&url))
            .await
            .with_context(|| format!("reading narinfo {url}"))?;

        let body = result
            .body
            .ok_or_else(|| anyhow::anyhow!("empty response for {url}"))?;
        String::from_utf8(body).context("narinfo is not valid UTF-8")
    }

    async fn put_narinfo(&self, store_hash: &str, content: &str) -> Result<()> {
        // Ensure cache directory exists (TransferEngine's file:// protocol
        // creates parent dirs, but we need the root).
        tokio::fs::create_dir_all(&self.root)
            .await
            .context("creating cache directory")?;

        let url = self.narinfo_url(store_hash);
        let req = TransferRequest::put(&url, content.as_bytes().to_vec());
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("writing narinfo {url}"))?;
        Ok(())
    }

    async fn get_nar(&self, relative_path: &str) -> Result<Vec<u8>> {
        let url = self.file_url(relative_path);
        let result = self
            .engine
            .execute(TransferRequest::get(&url))
            .await
            .with_context(|| format!("reading NAR {url}"))?;

        result
            .body
            .ok_or_else(|| anyhow::anyhow!("empty response for {url}"))
    }

    async fn put_nar(&self, filename: &str, data: &[u8]) -> Result<()> {
        let nar_dir = self.nar_dir();
        tokio::fs::create_dir_all(&nar_dir)
            .await
            .context("creating nar directory")?;

        let url = self.file_url(&format!("nar/{filename}"));
        let req = TransferRequest::put(&url, data.to_vec());
        self.engine
            .execute(req)
            .await
            .with_context(|| format!("writing NAR {url}"))?;
        Ok(())
    }

    async fn query_missing(&self, store_hashes: &[&str]) -> Result<Vec<String>> {
        // For filesystem, simple stat check is faster than going through engine.
        let mut missing = Vec::new();
        for hash in store_hashes {
            let path = self.root.join(format!("{hash}.narinfo"));
            if !path.exists() {
                missing.push(hash.to_string());
            }
        }
        Ok(missing)
    }

    async fn ensure_cache_info(&self, store_dir: &str) -> Result<()> {
        tokio::fs::create_dir_all(&self.root)
            .await
            .context("creating cache directory")?;

        let info_path = self.root.join("nix-cache-info");
        if !info_path.exists() {
            let content = aos_nar::cache::nix_cache_info(store_dir, 40);
            let url = self.file_url("nix-cache-info");
            let req = TransferRequest::put(&url, content.into_bytes());
            self.engine
                .execute(req)
                .await
                .context("writing nix-cache-info")?;
        }
        Ok(())
    }

    async fn put_cache_info(&self, content: &str) -> Result<()> {
        tokio::fs::create_dir_all(&self.root)
            .await
            .context("creating cache directory")?;

        let url = self.file_url("nix-cache-info");
        let req = TransferRequest::put(&url, content.as_bytes().to_vec());
        self.engine
            .execute(req)
            .await
            .context("writing nix-cache-info")?;
        Ok(())
    }
    fn transfer_manager(&self) -> Option<&TransferEngine> {
        Some(self.engine.as_ref())
    }

    fn transfer_options(&self) -> TransferOptions {
        self.transfer.clone()
    }
}

fn hash_static_file(path: &std::path::Path) -> Result<Option<StaticFileIdentity>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {}", path.display())),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !metadata.is_file() {
        return Ok(None);
    }

    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 128 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }

    Ok(Some(StaticFileIdentity {
        byte_size: metadata.len(),
        sha256: hex::encode(hasher.finalize()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exists_and_static_file_identity_reject_path_traversal() -> Result<()> {
        let root = tempfile::tempdir()?;
        let backend = FsBackend::new(
            root.path().to_path_buf(),
            Arc::new(TransferEngine::new(
                aos_transfer::TransferEngineConfig::default(),
            )),
        );

        for invalid in [
            "",
            "../escape",
            "sub/../escape",
            "/etc/passwd",
            "a/./b",
            "a\0b",
        ] {
            assert!(
                backend.exists(invalid).await.is_err(),
                "exists should reject invalid path {invalid:?}"
            );
            assert!(
                backend.static_file_identity(invalid).await.is_err(),
                "static_file_identity should reject invalid path {invalid:?}"
            );
        }

        let rel = "objects/sample.bin";
        let file_path = root.path().join(rel);
        std::fs::create_dir_all(
            file_path
                .parent()
                .ok_or_else(|| anyhow::anyhow!("missing parent"))?,
        )?;
        std::fs::write(&file_path, b"hello world")?;

        assert!(backend.exists(rel).await?);
        assert!(!backend.exists("objects/missing.bin").await?);

        let identity = backend
            .static_file_identity(rel)
            .await?
            .ok_or_else(|| anyhow::anyhow!("expected file identity"))?;
        assert_eq!(identity.byte_size, 11);
        assert_eq!(
            identity.sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert!(
            backend
                .static_file_identity("objects/missing.bin")
                .await?
                .is_none()
        );

        Ok(())
    }
}
