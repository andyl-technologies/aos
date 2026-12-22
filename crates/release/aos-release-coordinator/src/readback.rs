//! Anonymous public read-back of surface objects.
//!
//! Every mutation of a publication surface is followed by reading its exact
//! objects back through the route consumers use: HTTPS for Hub deployments and
//! HTTP static origins, or the filesystem for `file://` origins. Each object's
//! SHA-256 and size must match; over HTTP the exact prefix and suffix byte
//! ranges must match too, proving the origin serves partial content correctly.
//!
//! Hub objects live below `<hub>/<registry>/`; a static origin's read-back
//! root is the registry root itself.

use std::io::Read as _;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use reqwest::header::{CONTENT_RANGE, RANGE};
use sha2::{Digest as _, Sha256};
use url::Url;

/// One object of a published surface, as read back and receipted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfaceObject {
    /// Surface-relative path.
    pub path: String,
    /// Lowercase hexadecimal SHA-256 of the exact bytes.
    pub sha256: String,
    /// Exact byte length.
    pub byte_size: u64,
    /// Whether the object is a replaceable pointer.
    pub mutable: bool,
    /// Served media type.
    pub media_type: String,
}

const DEPLOYMENT_ID_PATH: &str = "/.well-known/aos-deployment";
const MAX_DEPLOYMENT_ID_BYTES: usize = 1024;
const RANGE_PROBE_BYTES: usize = 64 * 1024;
/// Whole-request deadline for small objects and probes.
const BASE_REQUEST_SECS: u64 = 120;
/// Attempts per read-back request before a transient transport or HTTP failure
/// aborts read-back.
const READ_BACK_ATTEMPTS: u32 = 4;
/// Initial backoff before retrying a transient read-back failure.
const READ_BACK_RETRY_BASE: Duration = Duration::from_millis(250);
/// Upper bound on backoff between read-back retry attempts.
const READ_BACK_RETRY_MAX: Duration = Duration::from_secs(2);
/// Slowest per-stream rate a full read-back may sustain before it fails.
const MIN_READ_BACK_BYTES_PER_SEC: u64 = 256 * 1024;
const PUBLIC_READ_BACK_CONCURRENCY: usize = 16;

/// Static surface identity file at the read-back root.
pub const SURFACE_IDENTITY_PATH: &str = ".aos-surface";

/// Builds the redirect-free anonymous client used for every read-back.
///
/// # Errors
///
/// Returns an error when the anonymous HTTP client cannot be constructed.
pub fn public_client() -> Result<reqwest::Client> {
    aos_http::client::build_client(
        &aos_http::client::HttpClientConfig::default()
            .with_redirect_policy(aos_http::client::RedirectPolicy::None)
            .with_connect_timeout(Duration::from_secs(15))
            // A stalled response fails after this long without a byte; the
            // whole-request deadline is per request so large objects can finish.
            .with_read_timeout(Some(Duration::from_secs(BASE_REQUEST_SECS)))
            .with_timeout(Some(Duration::from_secs(BASE_REQUEST_SECS))),
    )
    .context("building public read-back client")
}

/// Requires a Hub to identify as `expected` in both header and body.
///
/// # Errors
///
/// Returns an error for failed HTTP requests, missing deployment headers,
/// or an identity mismatch between the response, header, and expected value.
pub async fn verify_deployment(client: &reqwest::Client, hub: &str, expected: &str) -> Result<()> {
    let url = format!("{hub}{DEPLOYMENT_ID_PATH}");
    let response = client.get(&url).send().await?.error_for_status()?;
    let header = response
        .headers()
        .get("x-aos-deployment-id")
        .context("Hub deployment response lacks its identity header")?
        .to_str()
        .context("Hub deployment identity header is not ASCII")?
        .to_owned();
    let bytes = aos_http::body::read_body_capped(response, MAX_DEPLOYMENT_ID_BYTES as u64)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("Hub deployment identity response is oversized")
            }
            other => anyhow::Error::new(other),
        })?;
    let body = std::str::from_utf8(&bytes)
        .context("Hub deployment identity is not UTF-8")?
        .trim();
    if header != expected || body != expected {
        bail!("Hub deployment identity does not match the release plan");
    }
    Ok(())
}

/// Requires a static surface to serve `identity` at `<base>/.aos-surface`.
///
/// # Errors
///
/// Returns an error for a failed read or an absent, malformed, or
/// mismatched static surface identity.
pub async fn verify_static_identity(
    client: &reqwest::Client,
    base: &Url,
    identity: &str,
) -> Result<()> {
    let bytes = fetch_small(client, base, SURFACE_IDENTITY_PATH, MAX_DEPLOYMENT_ID_BYTES)
        .await?
        .context("static surface serves no .aos-surface identity")?;
    let found = std::str::from_utf8(&bytes)
        .context("static surface identity is not UTF-8")?
        .trim();
    if found != identity {
        bail!("static surface identity {found:?} does not match the release plan");
    }
    Ok(())
}

/// Parses a read-back origin into a directory base URL ending in `/`.
///
/// # Errors
///
/// Returns an error for an invalid URL or unsupported origin scheme.
pub fn base_url(origin: &str) -> Result<Url> {
    let base = Url::parse(&format!("{}/", origin.trim_end_matches('/')))
        .with_context(|| format!("parsing read-back origin {origin}"))?;
    if !matches!(base.scheme(), "https" | "http" | "file") {
        bail!("read-back origin must use https or file: {origin}");
    }
    Ok(base)
}

/// Reads every object back from `base` and verifies its identity.
///
/// `ranges` additionally checks exact prefix and suffix byte ranges over
/// HTTP; it is ignored for `file://` bases.
///
/// # Errors
///
/// Returns an error for unsafe paths, failed reads, content or size
/// mismatches, or incorrect HTTP range responses.
pub async fn read_back_objects(
    client: &reqwest::Client,
    base: &Url,
    objects: &[SurfaceObject],
    ranges: bool,
) -> Result<()> {
    stream::iter(objects)
        .map(|object| async move {
            let url = object_url(base, &object.path)?;
            if url.scheme() == "file" {
                read_file_object(base, &object.path, object)
                    .with_context(|| format!("reading back surface object {}", object.path))
            } else {
                read_http_object(client, &url, object, ranges)
                    .await
                    .with_context(|| format!("reading back surface object {}", object.path))
            }
        })
        .buffer_unordered(PUBLIC_READ_BACK_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;
    Ok(())
}

/// Fetches one small public object, or `None` when it does not exist.
///
/// # Errors
///
/// Returns an error for unsafe paths, failed reads, or an object exceeding
/// the requested byte limit.
pub async fn fetch_small(
    client: &reqwest::Client,
    base: &Url,
    path: &str,
    maximum: usize,
) -> Result<Option<Vec<u8>>> {
    let url = object_url(base, path)?;
    if url.scheme() == "file" {
        let Some(mut file) = open_file_object(base, path)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take(u64::try_from(maximum)?.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > maximum {
            bail!("public object {path} exceeds {maximum} bytes");
        }
        return Ok(Some(bytes));
    }
    let response = client.get(url.clone()).send().await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response.error_for_status()?;
    let bytes = aos_http::body::read_body_capped(response, u64::try_from(maximum)?)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("public object {path} exceeds {maximum} bytes")
            }
            other => anyhow::Error::new(other),
        })?;
    Ok(Some(bytes))
}

/// Joins a validated relative surface path onto a base without escaping it.
fn object_url(base: &Url, path: &str) -> Result<Url> {
    if path != SURFACE_IDENTITY_PATH {
        aos_release_format::artifact::BundlePath::parse(path)
            .with_context(|| format!("invalid surface object path {path}"))?;
    }
    let url = base.join(path)?;
    if !url.as_str().starts_with(base.as_str()) {
        bail!("surface object path escapes the read-back root: {path}");
    }
    Ok(url)
}

async fn read_http_object(
    client: &reqwest::Client,
    url: &Url,
    object: &SurfaceObject,
    ranges: bool,
) -> Result<()> {
    let mut attempt = 0;
    let (prefix, suffix) = loop {
        attempt += 1;
        match read_full(client, url, object.byte_size, &object.sha256).await {
            Ok(ends) => break ends,
            // Retry interrupted transfers and transient origin/CDN errors
            // (429 and 5xx). A complete body with the wrong size or digest
            // is never retried.
            Err(error) if attempt < READ_BACK_ATTEMPTS && is_retryable_read_full_error(&error) => {
                tokio::time::sleep(read_back_backoff(attempt)).await;
            }
            Err(error) => return Err(error),
        }
    };
    if ranges && object.byte_size > 0 {
        verify_range(client, url, 0, &prefix, object.byte_size).await?;
        let suffix_start = object
            .byte_size
            .checked_sub(u64::try_from(suffix.len())?)
            .context("range suffix exceeded object size")?;
        verify_range(client, url, suffix_start, &suffix, object.byte_size).await?;
    }
    Ok(())
}

async fn read_full(
    client: &reqwest::Client,
    url: &Url,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // Full read-backs run concurrently and include NARs of hundreds of MiB,
    // so their deadline scales with the declared size.
    let deadline = BASE_REQUEST_SECS.saturating_add(expected_size / MIN_READ_BACK_BYTES_PER_SEC);
    let response = client
        .get(url.clone())
        .timeout(Duration::from_secs(deadline))
        .send()
        .await?
        .error_for_status()?;
    let mut stream = response.bytes_stream();
    let mut digest = Sha256::new();
    let mut size = 0_u64;
    let mut prefix = Vec::with_capacity(RANGE_PROBE_BYTES);
    let mut suffix = Vec::with_capacity(RANGE_PROBE_BYTES);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        size = size
            .checked_add(u64::try_from(chunk.len())?)
            .context("public read-back size overflowed")?;
        if size > expected_size {
            bail!("public read-back object is larger than its declaration");
        }
        let prefix_needed = RANGE_PROBE_BYTES.saturating_sub(prefix.len());
        prefix.extend_from_slice(&chunk[..chunk.len().min(prefix_needed)]);
        suffix.extend_from_slice(&chunk);
        if suffix.len() > RANGE_PROBE_BYTES {
            suffix.drain(..suffix.len() - RANGE_PROBE_BYTES);
        }
        digest.update(&chunk);
    }
    if size < expected_size {
        return Err(anyhow::Error::new(ShortRead {
            received: size,
            expected: expected_size,
        }));
    }
    let found = format!("{:x}", digest.finalize());
    if size != expected_size || found != expected_sha256 {
        bail!("public read-back digest or size differs");
    }
    Ok((prefix, suffix))
}

/// A full read-back whose body ended before its declared size.
#[derive(Debug)]
struct ShortRead {
    received: u64,
    expected: u64,
}

impl std::fmt::Display for ShortRead {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "public read-back ended after {} of {} bytes",
            self.received, self.expected
        )
    }
}

impl std::error::Error for ShortRead {}

/// A byte-range read-back whose HTTP status was not `206 Partial Content`.
#[derive(Debug)]
struct UnexpectedRangeStatus(reqwest::StatusCode);

impl std::fmt::Display for UnexpectedRangeStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "origin did not honor the exact byte-range read-back request (HTTP {})",
            self.0
        )
    }
}

impl std::error::Error for UnexpectedRangeStatus {}

fn read_back_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(16);
    READ_BACK_RETRY_BASE
        .saturating_mul(1_u32 << shift)
        .min(READ_BACK_RETRY_MAX)
}

fn is_transient_http_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// Reports whether a read-back failed in transport rather than content.
fn is_transient_transport_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<ShortRead>().is_some()
            || cause.downcast_ref::<reqwest::Error>().is_some_and(|error| {
                error.is_timeout() || error.is_body() || error.is_connect() || error.is_request()
            })
    })
}

/// Reports whether a full read-back failure is transient and safe to retry.
fn is_retryable_read_full_error(error: &anyhow::Error) -> bool {
    is_transient_transport_error(error)
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                .is_some_and(is_transient_http_status)
        })
}

/// Reports whether a byte-range read-back failure is transient and safe to retry.
fn is_retryable_range_error(error: &anyhow::Error) -> bool {
    is_transient_transport_error(error)
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<UnexpectedRangeStatus>()
                .is_some_and(|unexpected| {
                    unexpected.0 == reqwest::StatusCode::OK
                        || is_transient_http_status(unexpected.0)
                })
        })
}

async fn verify_range(
    client: &reqwest::Client,
    url: &Url,
    start: u64,
    expected: &[u8],
    complete_size: u64,
) -> Result<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match verify_range_once(client, url, start, expected, complete_size).await {
            Ok(()) => return Ok(()),
            // Retry transport blips, transient 429/5xx statuses, and momentary
            // 200 OK responses while a CDN edge populates its cache from the
            // full GET. Content, size, and Content-Range mismatches fail closed
            // immediately.
            Err(error) if attempt < READ_BACK_ATTEMPTS && is_retryable_range_error(&error) => {
                tokio::time::sleep(read_back_backoff(attempt)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn verify_range_once(
    client: &reqwest::Client,
    url: &Url,
    start: u64,
    expected: &[u8],
    complete_size: u64,
) -> Result<()> {
    let end = start
        .checked_add(u64::try_from(expected.len())?)
        .and_then(|value| value.checked_sub(1))
        .context("range endpoint overflowed")?;
    let response = client
        .get(url.clone())
        .header(RANGE, format!("bytes={start}-{end}"))
        .send()
        .await?;
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        return Err(anyhow::Error::new(UnexpectedRangeStatus(response.status())));
    }
    let expected_header = format!("bytes {start}-{end}/{complete_size}");
    if response
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        != Some(expected_header.as_str())
    {
        bail!("origin returned a mismatched content-range header");
    }
    let bytes = aos_http::body::read_body_capped(response, u64::try_from(expected.len())?)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("byte-range read-back differs from the full object")
            }
            other => anyhow::Error::new(other),
        })?;
    if bytes.as_slice() != expected {
        bail!("byte-range read-back differs from the full object");
    }
    Ok(())
}

fn read_file_object(base: &Url, relative: &str, object: &SurfaceObject) -> Result<()> {
    let mut file = open_file_object(base, relative)?.context("surface object is absent")?;
    let mut digest = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; RANGE_PROBE_BYTES];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(u64::try_from(count)?)
            .context("file read-back size overflowed")?;
        if size > object.byte_size {
            bail!("file read-back object is larger than its declaration");
        }
        digest.update(&buffer[..count]);
    }
    if size != object.byte_size || format!("{:x}", digest.finalize()) != object.sha256 {
        bail!("file read-back digest or size differs");
    }
    Ok(())
}

/// Opens a `file://` object without following any link below the surface root.
///
/// The configured root itself may be reached through links (for example
/// `/var` on macOS); every component of the object's relative path is opened
/// with `O_NOFOLLOW`. Returns `None` when a component does not exist.
fn open_file_object(base: &Url, relative: &str) -> Result<Option<std::fs::File>> {
    use rustix::fs::{Mode, OFlags};

    let root = base
        .to_file_path()
        .map_err(|()| anyhow::anyhow!("invalid file read-back URL {base}"))?;
    let mut directory = match rustix::fs::open(
        &root,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY,
        Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("opening read-back root {}", root.display()));
        }
    };
    let mut components = relative.split('/').peekable();
    while let Some(component) = components.next() {
        if component.is_empty() || component == "." || component == ".." {
            bail!("surface object path is not a normalized relative path: {relative}");
        }
        let last = components.peek().is_none();
        let flags = OFlags::RDONLY
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | if last {
                OFlags::empty()
            } else {
                OFlags::DIRECTORY
            };
        directory = match rustix::fs::openat(&directory, component, flags, Mode::empty()) {
            Ok(descriptor) => descriptor,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("opening surface object {relative} without following links")
                });
            }
        };
    }
    let file = std::fs::File::from(directory);
    if !file.metadata()?.is_file() {
        bail!("file read-back object is not a regular file");
    }
    Ok(Some(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(path: &str, bytes: &[u8]) -> SurfaceObject {
        SurfaceObject {
            path: path.to_owned(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
            byte_size: bytes.len() as u64,
            mutable: false,
            media_type: "application/octet-stream".to_owned(),
        }
    }

    #[tokio::test]
    async fn file_read_back_verifies_exact_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir_all(root.path().join("objects/aa"))?;
        std::fs::write(root.path().join("objects/aa/one"), b"one")?;
        let base = base_url(&format!("file://{}", root.path().display()))?;
        let client = public_client()?;

        read_back_objects(&client, &base, &[object("objects/aa/one", b"one")], true).await?;
        assert!(
            read_back_objects(&client, &base, &[object("objects/aa/one", b"two")], true)
                .await
                .is_err()
        );
        assert!(
            read_back_objects(&client, &base, &[object("objects/aa/missing", b"")], true)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn file_read_back_refuses_symbolic_links() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("target"), b"one")?;
        std::os::unix::fs::symlink(root.path().join("target"), root.path().join("link"))?;
        let base = base_url(&format!("file://{}", root.path().display()))?;
        let client = public_client()?;
        assert!(
            read_back_objects(&client, &base, &[object("link", b"one")], false)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn static_identity_must_match() -> Result<()> {
        let root = tempfile::tempdir()?;
        let base = base_url(&format!("file://{}", root.path().display()))?;
        let client = public_client()?;
        assert!(
            verify_static_identity(&client, &base, "cdn-1")
                .await
                .is_err()
        );
        std::fs::write(root.path().join(SURFACE_IDENTITY_PATH), b"cdn-1\n")?;
        verify_static_identity(&client, &base, "cdn-1").await?;
        assert!(
            verify_static_identity(&client, &base, "cdn-2")
                .await
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn object_paths_cannot_escape_the_base() -> Result<()> {
        let base = base_url("https://cdn.example/registry")?;
        assert_eq!(
            object_url(&base, "objects/aa/one")?.as_str(),
            "https://cdn.example/registry/objects/aa/one"
        );
        assert!(object_url(&base, "../escape").is_err());
        assert!(object_url(&base, "/absolute").is_err());
        Ok(())
    }

    fn http_response(status: &str, extra_headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in extra_headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str("\r\n");
        let mut bytes = response.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    async fn spawn_scripted_server(
        responses: Vec<Vec<u8>>,
    ) -> Result<(
        Url,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    )> {
        use std::collections::VecDeque;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let base = base_url(&format!("http://{address}/registry"))?;
        let count = Arc::new(AtomicUsize::new(0));
        let server_count = Arc::clone(&count);
        let mut queue = VecDeque::from(responses);

        let handle = tokio::spawn(async move {
            while let Some(reply) = queue.pop_front() {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                server_count.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(&reply).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
        });

        Ok((base, count, handle))
    }

    #[tokio::test]
    async fn read_full_retries_transient_503_and_429() -> Result<()> {
        use std::sync::atomic::Ordering;

        let body = b"hello transient read-back";
        let (base, count, server) = spawn_scripted_server(vec![
            http_response("503 Service Unavailable", &[], b"edge unavailable"),
            http_response("429 Too Many Requests", &[], b"slow down"),
            http_response("200 OK", &[], body),
        ])
        .await?;
        let client = public_client()?;

        let result =
            read_back_objects(&client, &base, &[object("objects/aa/one", body)], false).await;
        server.abort();
        result?;
        assert_eq!(count.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn verify_range_retries_transient_503_and_200_before_206() -> Result<()> {
        use std::sync::atomic::Ordering;

        let body = b"hello range world";
        let content_range = format!("bytes 0-{}/{}", body.len() - 1, body.len());
        let (base, count, server) = spawn_scripted_server(vec![
            http_response("200 OK", &[], body),
            http_response("503 Service Unavailable", &[], b"edge error"),
            http_response("200 OK", &[], body),
            http_response(
                "206 Partial Content",
                &[("Content-Range", &content_range)],
                body,
            ),
            http_response("200 OK", &[], body),
            http_response(
                "206 Partial Content",
                &[("Content-Range", &content_range)],
                body,
            ),
        ])
        .await?;
        let client = public_client()?;

        let result =
            read_back_objects(&client, &base, &[object("objects/aa/range", body)], true).await;
        server.abort();
        result?;
        assert_eq!(count.load(Ordering::SeqCst), 6);
        Ok(())
    }

    #[tokio::test]
    async fn read_full_digest_mismatch_fails_closed_without_retry() -> Result<()> {
        use std::sync::atomic::Ordering;

        let (base, count, server) = spawn_scripted_server(vec![
            http_response("200 OK", &[], b"wrong"),
            http_response("200 OK", &[], b"right"),
        ])
        .await?;
        let client = public_client()?;

        let error = read_back_objects(&client, &base, &[object("objects/aa/bad", b"right")], false)
            .await
            .unwrap_err();
        server.abort();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(format!("{error:#}").contains("digest or size differs"));
        Ok(())
    }

    #[tokio::test]
    async fn verify_range_persistent_non_206_fails_closed_with_status() -> Result<()> {
        use std::sync::atomic::Ordering;

        let body = b"range-body";
        let (base, count, server) = spawn_scripted_server(vec![
            http_response("200 OK", &[], body),
            http_response("200 OK", &[], body),
            http_response("200 OK", &[], body),
            http_response("200 OK", &[], body),
            http_response("200 OK", &[], body),
        ])
        .await?;
        let client = public_client()?;

        let error = read_back_objects(&client, &base, &[object("objects/aa/no206", body)], true)
            .await
            .unwrap_err();
        server.abort();
        assert_eq!(
            count.load(Ordering::SeqCst),
            1 + usize::try_from(READ_BACK_ATTEMPTS)?
        );
        assert!(format!("{error:#}").contains("HTTP 200"));

        let (base, count, server) = spawn_scripted_server(vec![
            http_response("200 OK", &[], body),
            http_response("403 Forbidden", &[], b"denied"),
            http_response("200 OK", &[], body),
        ])
        .await?;
        let error = read_back_objects(&client, &base, &[object("objects/aa/forbid", body)], true)
            .await
            .unwrap_err();
        server.abort();
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert!(format!("{error:#}").contains("HTTP 403"));
        Ok(())
    }
}
