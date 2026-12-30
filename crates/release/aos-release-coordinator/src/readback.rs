//! Anonymous public read-back of surface objects.
//!
//! Every mutation of a publication surface is followed by reading objects back
//! through the route consumers use: HTTPS for Hub deployments and HTTP static
//! origins, or the filesystem for `file://` origins.
//!
//! By default ([`ReadBackPolicy::Sampled`]), read-back verifies 100% of
//! small control/root pointers (`HEAD`, `info/refs`, `nix-cache-info`,
//! `objects/info/packs`, `channels/*`, `tuf/*`, release
//! manifests/records/catalogs, and receipts) plus a deterministic, bounded
//! cross-class sample of cache `*.narinfo` pointers and immutable payloads
//! (verifying all objects when a surface has at most 64 sampled objects), and
//! probes HTTP `Range:` support on at most 4 representative large objects
//! (`>= 64 KiB`). Operators can opt into [`ReadBackPolicy::Exhaustive`]
//! (`--verify-all-objects`) for complete byte-for-byte read-back of every
//! object.
//!
//! Hub objects live below `<hub>/<registry>/`; a static origin's read-back
//! root is the registry root itself.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use reqwest::header::{CONTENT_RANGE, RANGE, RETRY_AFTER};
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

/// Controls which published objects are read back anonymously after mutation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReadBackPolicy {
    /// Verifies 100% of mutable pointers, `tuf/*`, release manifests/records,
    /// and publication receipts, plus a deterministic cross-class sample of
    /// immutable payloads (or 100% when the surface holds at most 64 immutable
    /// payloads). Probes HTTP `Range:` support on up to 4 large objects
    /// (`>= 64 KiB`).
    #[default]
    Sampled,
    /// Verifies 100% of published objects byte-for-byte (SHA-256 and size),
    /// probing HTTP `Range:` support on up to 4 representative large objects
    /// (`>= 64 KiB`).
    Exhaustive,
}

/// Counts of objects and byte-range probes verified by a read-back pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadBackReport {
    /// Total objects declared by the publication surface.
    pub total_objects: usize,
    /// Objects whose exact bytes and SHA-256 were read back and verified.
    pub verified_objects: usize,
    /// Representative large objects (`>= 64 KiB`) whose HTTP byte ranges were verified.
    pub range_probed_objects: usize,
}

const DEPLOYMENT_ID_PATH: &str = "/.well-known/aos-deployment";
const MAX_DEPLOYMENT_ID_BYTES: usize = 1024;
const RANGE_PROBE_BYTES: usize = 64 * 1024;
/// Surfaces with at most this many immutable payloads are always verified in full.
const SMALL_SURFACE_EXHAUSTIVE_LIMIT: usize = 64;
/// Maximum representative large objects (`>= 64 KiB`) probed for HTTP `206 Partial Content`.
const MAX_RANGE_PROBE_OBJECTS: usize = 4;
/// Whole-request deadline for small objects and probes.
const BASE_REQUEST_SECS: u64 = 120;
/// Attempts per read-back request before a transient transport or HTTP failure
/// aborts read-back.
const READ_BACK_ATTEMPTS: u32 = 4;
/// Initial backoff before retrying a transient read-back failure.
const READ_BACK_RETRY_BASE: Duration = Duration::from_millis(250);
/// Upper bound on backoff between read-back retry attempts.
const READ_BACK_RETRY_MAX: Duration = Duration::from_secs(2);
/// Upper bound on an origin-supplied HTTP `429` `Retry-After` delay.
const READ_BACK_RETRY_AFTER_MAX: Duration = Duration::from_secs(30);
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
/// HTTP for every nonempty object; it is ignored for `file://` bases.
/// Prefer [`read_back_objects_with_policy`] for large publication surfaces.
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

/// Reads back published objects according to `policy` and returns verification counts.
///
/// - [`ReadBackPolicy::Sampled`] always verifies 100% of mutable pointers,
///   `tuf/*` metadata, release manifests/records, and publication receipts,
///   plus a deterministic cross-class sample of immutable payloads (or 100%
///   when at most 64 immutable payloads exist).
/// - [`ReadBackPolicy::Exhaustive`] verifies 100% of objects byte-for-byte.
///
/// Over HTTP/HTTPS with `ranges == true`, exact prefix and suffix byte-range
/// requests are sent only for up to 4 representative large verified objects
/// (`>= 64 KiB`), proving origin/CDN `206 Partial Content` support without
/// issuing range probes for tiny metadata objects.
///
/// # Errors
///
/// Returns an error for unsafe paths, failed reads, content or size
/// mismatches, or incorrect HTTP range responses.
pub async fn read_back_objects_with_policy(
    client: &reqwest::Client,
    base: &Url,
    objects: &[SurfaceObject],
    ranges: bool,
    policy: ReadBackPolicy,
) -> Result<ReadBackReport> {
    let selected = select_objects_for_read_back(objects, policy);
    let range_paths = if ranges && base.scheme() != "file" {
        select_range_probe_paths(&selected)
    } else {
        BTreeSet::new()
    };
    let report = ReadBackReport {
        total_objects: objects.len(),
        verified_objects: selected.len(),
        range_probed_objects: range_paths.len(),
    };

    let range_paths_ref = &range_paths;
    stream::iter(selected)
        .map(|object| async move {
            let url = object_url(base, &object.path)?;
            if url.scheme() == "file" {
                read_file_object(base, &object.path, object)
                    .with_context(|| format!("reading back surface object {}", object.path))
            } else {
                let probe_ranges = range_paths_ref.contains(object.path.as_str());
                read_http_object(client, &url, object, probe_ranges)
                    .await
                    .with_context(|| format!("reading back surface object {}", object.path))
            }
        })
        .buffer_unordered(PUBLIC_READ_BACK_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;

    Ok(report)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ArtifactClass {
    GitPack,
    RegistryObject,
    NarInfo,
    Nar,
    Image,
    Oci,
    Other,
}

impl ArtifactClass {
    fn of(path: &str) -> Self {
        if path.ends_with(".narinfo") {
            Self::NarInfo
        } else if path.starts_with("nar/") {
            Self::Nar
        } else if path.starts_with("images/") {
            Self::Image
        } else if path.starts_with("oci/") {
            Self::Oci
        } else if path.ends_with(".pack") || path.ends_with(".idx") || path.ends_with(".pack.zst") {
            Self::GitPack
        } else if path.starts_with("objects/") || path.starts_with("releases/") {
            Self::RegistryObject
        } else {
            Self::Other
        }
    }

    const fn sample_quota(self) -> usize {
        match self {
            Self::NarInfo | Self::Nar => 8,
            Self::GitPack | Self::RegistryObject | Self::Image | Self::Oci | Self::Other => 4,
        }
    }
}

/// Returns whether an object is a small control/root pointer or critical
/// metadata always verified in full, even under [`ReadBackPolicy::Sampled`].
///
/// Cache `*.narinfo` pointers carry `mutable == true` on the wire, but large
/// releases publish tens of thousands of them; they are sampled via
/// [`ArtifactClass::NarInfo`] under [`ReadBackPolicy::Sampled`].
fn always_verified(object: &SurfaceObject) -> bool {
    if object.path.ends_with(".narinfo") {
        return false;
    }
    object.mutable
        || matches!(
            object.path.as_str(),
            "HEAD" | "info/refs" | "nix-cache-info" | "objects/info/packs"
        )
        || object.path.starts_with("channels/")
        || object.path.starts_with("tuf/")
        || object.path.starts_with("publication-receipts/")
        || (object.path.starts_with("releases/")
            && (object.path.ends_with("/release-manifest.json")
                || object.path.ends_with("/release-record.json")
                || object.path.ends_with("/release-catalog.json")))
}

/// Selects the deterministic subset of surface objects to read back under `policy`.
fn select_objects_for_read_back(
    objects: &[SurfaceObject],
    policy: ReadBackPolicy,
) -> Vec<&SurfaceObject> {
    if policy == ReadBackPolicy::Exhaustive {
        return objects.iter().collect();
    }

    let mut mandatory = Vec::new();
    let mut immutable = Vec::new();
    for object in objects {
        if always_verified(object) {
            mandatory.push(object);
        } else {
            immutable.push(object);
        }
    }
    if immutable.len() <= SMALL_SURFACE_EXHAUSTIVE_LIMIT {
        mandatory.extend(immutable);
        return mandatory;
    }

    // Derive a deterministic seed from the inventory so sampling is
    // reproducible for a given release while varying across releases.
    let mut seed_hasher = Sha256::new();
    seed_hasher.update(b"aos.release.readback-sample/v1\0");
    let mut sorted_keys: Vec<(&str, &str)> = objects
        .iter()
        .map(|object| (object.path.as_str(), object.sha256.as_str()))
        .collect();
    sorted_keys.sort_unstable();
    for (path, sha256) in sorted_keys {
        seed_hasher.update(path.as_bytes());
        seed_hasher.update(b":");
        seed_hasher.update(sha256.as_bytes());
        seed_hasher.update(b"\n");
    }
    let seed = seed_hasher.finalize();

    let mut by_class: BTreeMap<ArtifactClass, Vec<&SurfaceObject>> = BTreeMap::new();
    for object in immutable {
        by_class
            .entry(ArtifactClass::of(&object.path))
            .or_default()
            .push(object);
    }

    let mut selected = mandatory;
    for (class, mut members) in by_class {
        let quota = class.sample_quota();
        if members.len() <= quota {
            selected.extend(members);
            continue;
        }

        // Always include the largest object in the class when it qualifies for
        // byte-range probing so large-payload delivery is verified.
        let largest_large_idx = members
            .iter()
            .enumerate()
            .filter(|(_, object)| object.byte_size >= RANGE_PROBE_BYTES as u64)
            .max_by(|(_, left), (_, right)| {
                left.byte_size
                    .cmp(&right.byte_size)
                    .then_with(|| left.path.cmp(&right.path))
            })
            .map(|(index, _)| index);

        let mut remaining_quota = quota;
        if let Some(index) = largest_large_idx {
            selected.push(members.swap_remove(index));
            remaining_quota = remaining_quota.saturating_sub(1);
        }

        if remaining_quota > 0 {
            let mut scored: Vec<([u8; 32], &SurfaceObject)> = members
                .into_iter()
                .map(|object| {
                    let mut h = Sha256::new();
                    h.update(seed);
                    h.update(object.path.as_bytes());
                    let key: [u8; 32] = h.finalize().into();
                    (key, object)
                })
                .collect();
            scored.sort_by(|(left_key, left_obj), (right_key, right_obj)| {
                left_key
                    .cmp(right_key)
                    .then_with(|| left_obj.path.cmp(&right_obj.path))
            });
            selected.extend(
                scored
                    .into_iter()
                    .take(remaining_quota)
                    .map(|(_, object)| object),
            );
        }
    }

    selected
}

/// Selects up to [`MAX_RANGE_PROBE_OBJECTS`] large (`>= 64 KiB`) objects across
/// distinct artifact classes for HTTP byte-range verification.
fn select_range_probe_paths<'a>(selected: &[&'a SurfaceObject]) -> BTreeSet<&'a str> {
    let mut candidates: Vec<&SurfaceObject> = selected
        .iter()
        .copied()
        .filter(|object| object.byte_size >= RANGE_PROBE_BYTES as u64)
        .collect();
    candidates.sort_by(|left, right| {
        right
            .byte_size
            .cmp(&left.byte_size)
            .then_with(|| left.path.cmp(&right.path))
    });

    let mut chosen = BTreeSet::new();
    let mut seen_classes = BTreeSet::new();
    for object in &candidates {
        if chosen.len() >= MAX_RANGE_PROBE_OBJECTS {
            break;
        }
        if seen_classes.insert(ArtifactClass::of(&object.path)) {
            chosen.insert(object.path.as_str());
        }
    }
    for object in &candidates {
        if chosen.len() >= MAX_RANGE_PROBE_OBJECTS {
            break;
        }
        chosen.insert(object.path.as_str());
    }
    chosen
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
            // (429 and 5xx), honoring bounded HTTP 429 Retry-After headers. A
            // complete body with the wrong size or digest is never retried.
            Err(error) if attempt < READ_BACK_ATTEMPTS && is_retryable_read_full_error(&error) => {
                tokio::time::sleep(read_back_retry_delay(&error, attempt)).await;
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
        .await?;
    let status = response.status();
    if is_transient_http_status(status) {
        let retry_after = (status == reqwest::StatusCode::TOO_MANY_REQUESTS)
            .then(|| parse_retry_after(response.headers()))
            .flatten();
        return Err(anyhow::Error::new(TransientHttpStatus {
            status,
            retry_after,
        }));
    }
    let response = response.error_for_status()?;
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

/// A transient HTTP status (`429` or `5xx`) returned during full read-back.
#[derive(Debug)]
struct TransientHttpStatus {
    status: reqwest::StatusCode,
    retry_after: Option<Duration>,
}

impl std::fmt::Display for TransientHttpStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "public read-back returned HTTP {}", self.status)
    }
}

impl std::error::Error for TransientHttpStatus {}

/// A byte-range read-back whose HTTP status was not `206 Partial Content`.
#[derive(Debug)]
struct UnexpectedRangeStatus {
    status: reqwest::StatusCode,
    retry_after: Option<Duration>,
}

impl std::fmt::Display for UnexpectedRangeStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "origin did not honor the exact byte-range read-back request (HTTP {})",
            self.status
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

/// Parses an integer-seconds HTTP `Retry-After` header, bounded by
/// [`READ_BACK_RETRY_AFTER_MAX`].
fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let seconds = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(seconds).min(READ_BACK_RETRY_AFTER_MAX))
}

fn read_back_retry_delay(error: &anyhow::Error, attempt: u32) -> Duration {
    let retry_after = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<TransientHttpStatus>()
            .and_then(|transient| transient.retry_after)
            .or_else(|| {
                cause
                    .downcast_ref::<UnexpectedRangeStatus>()
                    .and_then(|unexpected| unexpected.retry_after)
            })
    });
    match retry_after {
        Some(delay) => delay.min(READ_BACK_RETRY_AFTER_MAX),
        None => read_back_backoff(attempt),
    }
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
                .downcast_ref::<TransientHttpStatus>()
                .is_some_and(|transient| is_transient_http_status(transient.status))
                || cause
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
                    unexpected.status == reqwest::StatusCode::OK
                        || is_transient_http_status(unexpected.status)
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
                tokio::time::sleep(read_back_retry_delay(&error, attempt)).await;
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
    let status = response.status();
    if status != reqwest::StatusCode::PARTIAL_CONTENT {
        let retry_after = (status == reqwest::StatusCode::TOO_MANY_REQUESTS)
            .then(|| parse_retry_after(response.headers()))
            .flatten();
        return Err(anyhow::Error::new(UnexpectedRangeStatus {
            status,
            retry_after,
        }));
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

    #[test]
    fn sampled_policy_always_verifies_pointers_and_bounds_immutable_classes() {
        let mut objects = vec![
            SurfaceObject {
                path: "HEAD".to_owned(),
                sha256: "a".repeat(64),
                byte_size: 24,
                mutable: true,
                media_type: "text/plain".to_owned(),
            },
            SurfaceObject {
                path: "info/refs".to_owned(),
                sha256: "b".repeat(64),
                byte_size: 128,
                mutable: true,
                media_type: "text/plain".to_owned(),
            },
            SurfaceObject {
                path: "tuf/1.snapshot.json".to_owned(),
                sha256: "c".repeat(64),
                byte_size: 512,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "tuf/timestamp.json".to_owned(),
                sha256: "d".repeat(64),
                byte_size: 512,
                mutable: true,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "releases/edge/2026.9.0/release-manifest.json".to_owned(),
                sha256: "e".repeat(64),
                byte_size: 1024,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
        ];
        for i in 0..500_u64 {
            objects.push(SurfaceObject {
                path: format!("{i:032x}.narinfo"),
                sha256: format!("{i:064x}"),
                byte_size: 400,
                mutable: false,
                media_type: "text/x-nix-narinfo".to_owned(),
            });
            objects.push(SurfaceObject {
                path: format!("nar/{i:064x}.nar.zst"),
                sha256: format!("{:064x}", i + 10_000),
                byte_size: if i == 42 { 512 * 1024 } else { 16 * 1024 },
                mutable: false,
                media_type: "application/zstd".to_owned(),
            });
        }
        for i in 0..20_u64 {
            objects.push(SurfaceObject {
                path: format!("objects/pack/pack-{i:064x}.pack"),
                sha256: format!("{:064x}", i + 20_000),
                byte_size: 256 * 1024,
                mutable: false,
                media_type: "application/octet-stream".to_owned(),
            });
            objects.push(SurfaceObject {
                path: format!("images/server/x86_64-linux/disk-{i}.raw.zst"),
                sha256: format!("{:064x}", i + 30_000),
                byte_size: 1024 * 1024,
                mutable: false,
                media_type: "application/zstd".to_owned(),
            });
        }

        let sampled = select_objects_for_read_back(&objects, ReadBackPolicy::Sampled);
        let sampled_again = select_objects_for_read_back(&objects, ReadBackPolicy::Sampled);
        assert_eq!(sampled, sampled_again, "sampling must be deterministic");

        let paths: BTreeSet<&str> = sampled.iter().map(|o| o.path.as_str()).collect();
        for required in [
            "HEAD",
            "info/refs",
            "tuf/1.snapshot.json",
            "tuf/timestamp.json",
            "releases/edge/2026.9.0/release-manifest.json",
            // Largest large NAR must be selected.
            &format!("nar/{:064x}.nar.zst", 42_u64),
        ] {
            assert!(paths.contains(required), "missing required {required}");
        }
        // 5 mandatory + 8 narinfo + 8 nar + 4 git-pack + 4 image = 29
        assert_eq!(sampled.len(), 29);

        let range_paths = select_range_probe_paths(&sampled);
        assert_eq!(range_paths.len(), MAX_RANGE_PROBE_OBJECTS);
        assert!(
            range_paths.iter().all(|path| {
                objects
                    .iter()
                    .find(|o| o.path == *path)
                    .is_some_and(|o| o.byte_size >= RANGE_PROBE_BYTES as u64)
            }),
            "range probes must only target objects >= 64 KiB"
        );

        let exhaustive = select_objects_for_read_back(&objects, ReadBackPolicy::Exhaustive);
        assert_eq!(exhaustive.len(), objects.len());
    }

    #[test]
    fn small_surfaces_verify_all_objects_under_sampled_policy() {
        let objects: Vec<SurfaceObject> = (0..10_u64)
            .map(|i| SurfaceObject {
                path: format!("nar/{i:064x}.nar.zst"),
                sha256: format!("{i:064x}"),
                byte_size: 1024,
                mutable: false,
                media_type: "application/zstd".to_owned(),
            })
            .collect();
        let selected = select_objects_for_read_back(&objects, ReadBackPolicy::Sampled);
        assert_eq!(selected.len(), objects.len());
        // No objects >= 64 KiB -> zero range probes.
        assert!(select_range_probe_paths(&selected).is_empty());
    }

    #[test]
    fn sampled_policy_samples_mutable_narinfos_while_verifying_all_control_pointers() {
        let control_objects = vec![
            SurfaceObject {
                path: "HEAD".to_owned(),
                sha256: "1".repeat(64),
                byte_size: 24,
                mutable: true,
                media_type: "text/plain".to_owned(),
            },
            SurfaceObject {
                path: "info/refs".to_owned(),
                sha256: "2".repeat(64),
                byte_size: 128,
                mutable: true,
                media_type: "text/plain".to_owned(),
            },
            SurfaceObject {
                path: "nix-cache-info".to_owned(),
                sha256: "3".repeat(64),
                byte_size: 64,
                mutable: true,
                media_type: "text/x-nix-cache-info".to_owned(),
            },
            SurfaceObject {
                path: "objects/info/packs".to_owned(),
                sha256: "4".repeat(64),
                byte_size: 96,
                mutable: true,
                media_type: "text/plain".to_owned(),
            },
            SurfaceObject {
                path: "channels/edge/manifest.json".to_owned(),
                sha256: "5".repeat(64),
                byte_size: 256,
                mutable: true,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "tuf/1.snapshot.json".to_owned(),
                sha256: "6".repeat(64),
                byte_size: 512,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "tuf/timestamp.json".to_owned(),
                sha256: "7".repeat(64),
                byte_size: 512,
                mutable: true,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "publication-receipts/r1.json".to_owned(),
                sha256: "8".repeat(64),
                byte_size: 512,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "releases/edge/2026.12.0/release-manifest.json".to_owned(),
                sha256: "9".repeat(64),
                byte_size: 1024,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "releases/edge/2026.12.0/release-record.json".to_owned(),
                sha256: "a".repeat(64),
                byte_size: 1024,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "releases/edge/2026.12.0/release-catalog.json".to_owned(),
                sha256: "b".repeat(64),
                byte_size: 2048,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
        ];
        let control_count = control_objects.len();
        let mut objects = control_objects.clone();
        for i in 0..1_000_u64 {
            objects.push(SurfaceObject {
                path: format!("{i:032x}.narinfo"),
                sha256: format!("{i:064x}"),
                byte_size: 400,
                mutable: true,
                media_type: "text/x-nix-narinfo".to_owned(),
            });
        }

        let sampled = select_objects_for_read_back(&objects, ReadBackPolicy::Sampled);
        let sampled_narinfos = sampled
            .iter()
            .filter(|object| object.path.ends_with(".narinfo"))
            .count();
        assert_eq!(sampled_narinfos, 8);
        assert_eq!(sampled.len(), control_count + 8);
        let sampled_paths: BTreeSet<&str> = sampled.iter().map(|o| o.path.as_str()).collect();
        for control in &control_objects {
            assert!(
                sampled_paths.contains(control.path.as_str()),
                "missing control object {}",
                control.path
            );
        }

        let exhaustive = select_objects_for_read_back(&objects, ReadBackPolicy::Exhaustive);
        assert_eq!(exhaustive.len(), control_count + 1_000);
    }

    #[tokio::test]
    async fn read_full_honors_bounded_retry_after_on_429() -> Result<()> {
        use std::sync::atomic::Ordering;

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(RETRY_AFTER, "999".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), Some(READ_BACK_RETRY_AFTER_MAX));

        headers.insert(RETRY_AFTER, "0".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), Some(Duration::ZERO));

        let body = b"rate-limited-then-ok";
        let (base, count, server) = spawn_scripted_server(vec![
            http_response(
                "429 Too Many Requests",
                &[("Retry-After", "0")],
                b"slow down",
            ),
            http_response("200 OK", &[], body),
        ])
        .await?;
        let client = public_client()?;

        let result =
            read_back_objects(&client, &base, &[object("objects/aa/limited", body)], false).await;
        server.abort();
        result?;
        assert_eq!(count.load(Ordering::SeqCst), 2);
        Ok(())
    }
}
