//! Shared registry byte transport and publication storage adapters.
//!
//! [`RegistryTransport`] reads objects in a static origin's normalized relative
//! namespace using the existing `aos-transfer` transfer engine, including local
//! paths and `file://` origins. Git object verification and channel trust remain
//! in their respective registry modules; publication storage adapters live in
//! `aos-registry-authoring`.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use aos_registry_format::url_scheme::{
    has_url_scheme_prefix, is_http_or_https_url, strip_url_scheme_prefix,
};
use aos_transfer::progress::TransferProgress;
use aos_transfer::{TransferEngine, TransferEngineConfig, TransferRequest};
use aos_transfer::{TransferEvent, TransferObserver};

/// Selects the static object reader for HTTP and exported local Git surfaces.
///
/// An exported surface advertises Git references but omits Git's repository
/// configuration. Passing that surface to the native local transport would
/// interpret its SHA-256 object IDs using Git's SHA-1 default.
pub fn uses_static_git_reader(origin: &str) -> bool {
    let origin = strip_url_scheme_prefix(origin, "git+").unwrap_or(origin);
    if is_http_or_https_url(origin) {
        return true;
    }
    let path = if has_url_scheme_prefix(origin, "file://") {
        let Ok(url) = url::Url::parse(origin) else {
            return false;
        };
        let Ok(path) = url.to_file_path() else {
            return false;
        };
        path
    } else if origin.contains("://") {
        return false;
    } else {
        std::path::PathBuf::from(origin)
    };

    !path.join("config").exists() && path.join("info/refs").is_file()
}

/// Shares the existing transfer engine across registry object reads.
#[derive(Clone)]
pub struct RegistryTransport {
    origin: url::Url,
    head_url: Option<url::Url>,
    engine: Arc<TransferEngine>,
}

impl RegistryTransport {
    /// Creates a reader for an HTTP, file, S3, or SFTP origin or local path.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed origins or unsupported URL schemes.
    pub fn new(origin: &str) -> Result<Self> {
        let origin = strip_url_scheme_prefix(origin, "git+").unwrap_or(origin);
        let mut parsed = if origin.contains("://") {
            url::Url::parse(origin).context("parsing registry origin")?
        } else {
            let path = std::path::absolute(origin).context("resolving registry origin path")?;
            url::Url::from_directory_path(path)
                .map_err(|_| anyhow::anyhow!("registry origin path is not a file URL"))?
        };
        if !matches!(
            parsed.scheme(),
            "http" | "https" | "file" | "s3" | "sftp" | "ssh"
        ) {
            bail!("unsupported static registry transport: {}", parsed.scheme());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            bail!("registry origin must not contain a query or fragment");
        }
        let mut head_url = None;
        if parsed.scheme() == "file" {
            let path = parsed
                .to_file_path()
                .map_err(|_| anyhow::anyhow!("invalid local registry URL"))?;
            if let Ok(repository) = git2::Repository::open(&path) {
                // Linked worktrees have their own HEAD but share the registry's
                // object and partition namespace in the common Git directory.
                head_url = Some(
                    url::Url::from_file_path(repository.path().join("HEAD"))
                        .map_err(|_| anyhow::anyhow!("invalid registry Git HEAD path"))?,
                );
                parsed = url::Url::from_directory_path(repository.commondir())
                    .map_err(|_| anyhow::anyhow!("invalid registry Git directory"))?;
            }
        }
        let path = format!("{}/", parsed.path().trim_end_matches('/'));
        parsed.set_path(&path);

        Ok(Self {
            origin: parsed,
            head_url,
            engine: Arc::new(TransferEngine::new(TransferEngineConfig::default())),
        })
    }

    /// Uses a caller-owned engine with its existing credentials and policy.
    pub fn with_engine(mut self, engine: Arc<TransferEngine>) -> Self {
        self.engine = engine;
        self
    }

    /// Discovers the default channel from the origin's symbolic `HEAD`.
    ///
    /// Detached or malformed HEAD files cannot select draft commits.
    ///
    /// # Errors
    ///
    /// Returns an error when HEAD is absent, malformed, detached, or names an
    /// invalid channel, or when the origin cannot be read.
    pub async fn default_channel(&self) -> Result<String> {
        let bytes = self
            .read_optional("HEAD", 4096)
            .await?
            .context("registry origin does not advertise HEAD")?;
        let content = std::str::from_utf8(&bytes).context("registry HEAD is not UTF-8")?;
        let channel = aos_registry_format::refs::parse_head(content)
            .context("registry HEAD must be a symbolic reference to a release channel")?;
        crate::types::validate_channel_name(&channel)
            .context("registry HEAD names an invalid default channel")?;
        Ok(channel)
    }

    fn object_url(&self, relative: &str) -> Result<String> {
        validate_relative_path(relative)?;
        if relative == "HEAD"
            && let Some(head_url) = &self.head_url
        {
            return Ok(head_url.to_string());
        }
        // Append individual segments so '?' and '#' remain literal filename
        // bytes rather than changing the origin's query or fragment.
        let mut url = self.origin.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("registry origin cannot contain relative objects"))?
            .pop_if_empty()
            .extend(relative.split('/'));
        Ok(url.to_string())
    }

    /// Reads an optional object in the origin's normalized relative namespace,
    /// refusing bodies above `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths, failed transfers, or oversized data.
    pub async fn read_optional(&self, relative: &str, max_bytes: u64) -> Result<Option<Vec<u8>>> {
        let url = self.object_url(relative)?;
        let mut request = TransferRequest::get(&url);
        request.maximum_bytes = Some(max_bytes);
        let response = match self.engine.execute(request).await {
            Ok(response) => response,
            Err(error) if is_not_found(&error) => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("reading registry object {relative}"));
            }
        };
        let bytes = response.body.context("registry read returned no body")?;
        Ok(Some(bytes))
    }

    /// Streams an optional object into an atomically replaced destination,
    /// returning `false` when the object is absent.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths, failed transfers, oversized data, or
    /// local I/O errors.
    pub async fn download_optional(
        &self,
        relative: &str,
        destination: &Path,
        max_bytes: u64,
        progress: Option<&TransferProgress>,
    ) -> Result<bool> {
        let url = self.object_url(relative)?;
        let parent = destination
            .parent()
            .context("registry download destination has no parent")?;
        tokio::fs::create_dir_all(parent).await?;
        let parent_buf = parent.to_path_buf();
        let temporary = tokio::task::spawn_blocking(move || {
            tempfile::Builder::new()
                .prefix(".registry-download-")
                .tempfile_in(&parent_buf)
                .map(tempfile::NamedTempFile::into_temp_path)
        })
        .await
        .context("registry download temp file worker panicked")??;
        let mut request = TransferRequest::get_to_file(&url, temporary.to_path_buf());
        request.maximum_bytes = Some(max_bytes);
        let observer = RegistryDownloadProgress {
            progress,
            previous: std::sync::atomic::AtomicU64::new(0),
        };
        match self.engine.execute_observed(request, &observer).await {
            Ok(_) => {}
            Err(error) if is_not_found(&error) => return Ok(false),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("downloading registry object {relative}"));
            }
        };
        let destination = destination.to_path_buf();
        tokio::task::spawn_blocking(move || persist_downloaded_file(temporary, &destination))
            .await
            .context("registry download persist worker panicked")??;
        Ok(true)
    }
}

fn persist_downloaded_file(temporary: tempfile::TempPath, destination: &Path) -> Result<()> {
    std::fs::File::open(&temporary)
        .with_context(|| format!("opening downloaded temporary {}", temporary.display()))?
        .sync_all()
        .with_context(|| format!("syncing downloaded temporary {}", temporary.display()))?;
    temporary
        .persist(destination)
        .map_err(|error| anyhow::anyhow!("installing registry download: {error}"))?;
    aos_fs::sync_parent(destination)
        .with_context(|| format!("syncing parent of {}", destination.display()))?;
    Ok(())
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
        .is_some_and(|response| response.status == 404)
        || error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_error| io_error.kind() == std::io::ErrorKind::NotFound)
}

struct RegistryDownloadProgress<'a> {
    progress: Option<&'a TransferProgress>,
    previous: std::sync::atomic::AtomicU64,
}

impl TransferObserver for RegistryDownloadProgress<'_> {
    fn observe(&self, event: TransferEvent<'_>) {
        if let TransferEvent::Progress {
            transferred_bytes, ..
        } = event
        {
            let previous = self
                .previous
                .swap(transferred_bytes, std::sync::atomic::Ordering::Relaxed);
            if let Some(progress) = self.progress {
                progress.inc(transferred_bytes.saturating_sub(previous));
            }
        }
    }
}

/// Rejects unsafe paths before joining a registry-relative transport key.
///
/// # Errors
///
/// Returns an error for empty, absolute, traversing, backslash-bearing, or
/// non-normal path components.
pub fn validate_relative_path(relative: &str) -> Result<()> {
    if relative.contains('\\') || aos_core::identity::RelativePath::new(relative).is_err() {
        bail!("registry object path must be a normalized relative path: {relative:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_relative_path_preserves_normalized_and_backslash_checks() {
        for valid in [
            "HEAD",
            "channels/stable/00",
            "objects/pack/pack-abc.idx",
            "a/b?c#d",
        ] {
            assert!(validate_relative_path(valid).is_ok(), "{valid:?}");
        }

        for invalid in [
            "", "/HEAD", "HEAD/", "a//b", ".", "..", "a/./b", "a/../b", "../HEAD", "a\\b", "a\0b",
        ] {
            let err = validate_relative_path(invalid).unwrap_err();
            assert!(
                err.to_string()
                    .contains("registry object path must be a normalized relative path"),
                "{invalid:?}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn local_paths_and_file_urls_read_the_same_namespace() {
        let root = tempfile::TempDir::new().unwrap();
        std::fs::write(root.path().join("HEAD"), b"ref: refs/heads/stable\n").unwrap();
        std::fs::write(root.path().join("object"), b"registry bytes").unwrap();
        let file_url = url::Url::from_directory_path(root.path()).unwrap();

        for origin in [root.path().to_str().unwrap(), file_url.as_str()] {
            let reader = RegistryTransport::new(origin).unwrap();
            assert_eq!(reader.default_channel().await.unwrap(), "stable");
            assert_eq!(
                reader.read_optional("object", 64).await.unwrap().unwrap(),
                b"registry bytes"
            );
            assert!(reader.read_optional("missing", 64).await.unwrap().is_none());
            assert!(reader.read_optional("object", 3).await.is_err());
            assert!(reader.read_optional("../HEAD", 64).await.is_err());

            let destination = root.path().join("downloaded");
            assert!(
                reader
                    .download_optional("object", &destination, 64, None)
                    .await
                    .unwrap()
            );
            assert_eq!(std::fs::read(destination).unwrap(), b"registry bytes");

            let oversized_destination = root.path().join("oversized-download");
            assert!(
                reader
                    .download_optional("object", &oversized_destination, 3, None)
                    .await
                    .is_err()
            );
            assert!(!oversized_destination.exists());
        }
    }

    #[tokio::test]
    async fn default_channel_rejects_detached_and_malformed_head() {
        let root = tempfile::TempDir::new().unwrap();
        let reader = RegistryTransport::new(root.path().to_str().unwrap()).unwrap();
        for head in [
            "a".repeat(64),
            "ref: refs/heads/../draft".into(),
            "ref: refs/heads/stable\nref: refs/heads/draft".into(),
        ] {
            std::fs::write(root.path().join("HEAD"), head).unwrap();
            assert!(reader.default_channel().await.is_err());
        }
    }

    #[tokio::test]
    async fn unsuccessful_http_reads_keep_diagnostics_within_the_byte_limit() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        for maximum in [32, 1024 * 1024] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                stream.read(&mut request).await.unwrap();
                let body = vec![b'x'; 64 * 1024];
                let headers = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len(),
                );
                stream.write_all(headers.as_bytes()).await.unwrap();
                // The bounded reader may close before this complete response
                // is written; that is the behavior this fixture exercises.
                let _ = stream.write_all(&body).await;
            });
            let reader = RegistryTransport::new(&format!("http://{address}")).unwrap();

            let error = reader.read_optional("object", maximum).await.unwrap_err();
            let response = error
                .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
                .unwrap();

            assert_eq!(response.status, 403);
            assert_eq!(response.body.len(), maximum.min(8192) as usize);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn chunked_http_reads_respect_the_byte_limit() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        for (maximum, succeeds) in [(8, true), (7, false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                stream.read(&mut request).await.unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n4\r\nefgh\r\n0\r\n\r\n",
                    )
                    .await
                    .unwrap();
            });
            let reader = RegistryTransport::new(&format!("http://{address}")).unwrap();

            let result = reader.read_optional("object", maximum).await;
            if succeeds {
                assert_eq!(result.unwrap().unwrap(), b"abcdefgh");
            } else {
                assert!(result.is_err());
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn linked_worktree_reads_its_head_and_shared_registry_namespace() {
        let root = tempfile::TempDir::new().unwrap();
        let source = root.path().join("source");
        let mut options = git2::RepositoryInitOptions::new();
        options
            .object_format(git2::ObjectFormat::Sha256)
            .initial_head("stable");
        let repository = git2::Repository::init_opts(&source, &options).unwrap();
        let tree = repository.treebuilder(None).unwrap().write().unwrap();
        let signature = git2::Signature::now("Fixture", "fixture@example.com").unwrap();
        repository
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "initial",
                &repository.find_tree(tree).unwrap(),
                &[],
            )
            .unwrap();
        let linked = root.path().join("linked");
        repository.worktree("linked", &linked, None).unwrap();
        let partition = repository.path().join("channels/linked/00");
        std::fs::create_dir_all(partition.parent().unwrap()).unwrap();
        std::fs::write(partition, b"shared partition bytes").unwrap();

        let reader = RegistryTransport::new(linked.to_str().unwrap()).unwrap();

        assert_eq!(reader.default_channel().await.unwrap(), "linked");
        assert_eq!(
            reader
                .read_optional("channels/linked/00", 64)
                .await
                .unwrap()
                .unwrap(),
            b"shared partition bytes"
        );
    }
}

/// Joins an origin URL and one relative transport path.
pub fn join_cache_url(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}
