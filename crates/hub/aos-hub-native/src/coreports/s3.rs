//! Presigned S3-compatible object-store fetch and write adapters over `reqwest`.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;

use aos_hub_service::fetch as core_fetch;
use aos_hub_service::s3surface::{Method as S3Method, S3Surface};
use aos_hub_service::surface_write as core_sw;

use super::{parse_content_range, send_without_request_url};

/// A `reqwest`-backed [`SurfaceFetch`](core_fetch::SurfaceFetch) that reads a
/// registry's (or cache's) surface from an external S3-compatible object store.
///
/// Every read is a plain HTTP request to a short-lived presigned URL minted by
/// the shared [`S3Surface`] signer, so the same binding is served identically on
/// the native hub and the Worker. The hub proxies the bytes (it never hands the
/// origin URL to a client), so registry visibility is enforced exactly as for a
/// filesystem surface.
pub struct S3Fetch {
    surface: S3Surface,
    http: reqwest::Client,
}

const MAX_S3_REDIRECTS: usize = 5;

pub(super) fn url_origin(url: &url::Url) -> (String, Option<String>, Option<u16>) {
    (
        url.scheme().to_string(),
        url.host_str().map(str::to_string),
        url.port_or_known_default(),
    )
}

/// Sends one presigned S3 request over the injected hardened client.
///
/// Automatic redirects are disabled in that client. This loop validates every
/// hop immediately before connecting and never lets presigned authorization
/// cross an origin boundary. Mutating requests do not redirect at all because
/// replaying their body could duplicate a side effect.
async fn send_s3_request(
    http: &reqwest::Client,
    method: reqwest::Method,
    raw_url: &str,
    body: Option<Vec<u8>>,
    range: Option<&str>,
    if_match: Option<&str>,
) -> Result<reqwest::Response> {
    send_s3_request_conditional(http, method, raw_url, body, range, if_match, None).await
}

async fn send_s3_request_conditional(
    http: &reqwest::Client,
    method: reqwest::Method,
    raw_url: &str,
    body: Option<Vec<u8>>,
    range: Option<&str>,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Result<reqwest::Response> {
    let mut current = url::Url::parse(raw_url).context("invalid presigned S3 URL")?;
    let authenticated_origin = url_origin(&current);
    let mut redirects = 0_usize;
    loop {
        crate::fetch::is_safe_remote_url(current.as_str())?;
        let mut request = http.request(method.clone(), current.clone());
        if let Some(value) = range {
            request = request.header(reqwest::header::RANGE, value);
        }
        if let Some(value) = if_match {
            request = request.header(reqwest::header::IF_MATCH, value);
        }
        if let Some(value) = if_none_match {
            request = request.header(reqwest::header::IF_NONE_MATCH, value);
        }
        if let Some(bytes) = body.as_ref() {
            request = request.body(bytes.clone());
        }
        let response = send_without_request_url(request)
            .await
            .context("S3 transport failed")?;
        if !response.status().is_redirection() {
            return Ok(response);
        }
        anyhow::ensure!(
            matches!(method, reqwest::Method::GET | reqwest::Method::HEAD) && body.is_none(),
            "S3 redirect refused for a mutating request"
        );
        anyhow::ensure!(redirects < MAX_S3_REDIRECTS, "S3 redirect limit exceeded");
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .context("S3 redirect omitted Location")?
            .to_str()
            .context("S3 redirect Location is not text")?;
        let next = current
            .join(location)
            .context("invalid S3 redirect Location")?;
        crate::fetch::is_safe_remote_url(next.as_str())?;
        let next_origin = url_origin(&next);
        anyhow::ensure!(
            next_origin == authenticated_origin,
            "presigned S3 redirect changed origin"
        );
        current = next;
        redirects += 1;
    }
}

impl S3Fetch {
    /// Wrap a resolved [`S3Surface`] and the hub's HTTP client as a fetcher.
    #[must_use]
    pub fn new(surface: S3Surface, http: reqwest::Client) -> S3Fetch {
        S3Fetch { surface, http }
    }
}

#[async_trait]
impl core_fetch::SurfaceFetch for S3Fetch {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let url =
            self.surface
                .object_url(S3Method::Get, path, aos_hub_model::clock::now_unix_secs())?;
        let resp = send_s3_request(&self.http, reqwest::Method::GET, &url, None, None, None)
            .await
            .map_err(|error| {
                aos_hub_service::placement_read::retryable_read_error(format!(
                    "s3 GET {}: {error}",
                    self.surface.describe()
                ))
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        // A 403 is NOT treated as "absent": the hub presigns with the org's own
        // credentials (full access to its bucket), so a 403 means a misconfigured
        // binding (bad/rotated secret, wrong region/bucket, clock skew) — surface
        // it loudly rather than silently serving the registry as empty. (This
        // matches the Worker provider; only a true 404 is a miss.)
        if !status.is_success() {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 GET {path}"),
                status.as_u16(),
            ));
        }
        let bytes = crate::fetch::read_body_capped(
            resp,
            aos_hub_service::s3surface::MAX_S3_BUFFERED_OBJECT_BYTES,
            "reading S3 object body",
        )
        .await
        .map_err(|error| {
            aos_hub_service::placement_read::retryable_read_error(format!(
                "reading s3 object body: {error}"
            ))
        })?;
        Ok(Some(bytes))
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<core_fetch::StreamedRead>> {
        use reqwest::header;

        // A presigned URL signs only the `Host` header, so a `Range` request
        // header may be added freely without invalidating the signature.
        let url =
            self.surface
                .object_url(S3Method::Get, path, aos_hub_model::clock::now_unix_secs())?;
        let range = range.map(|(start, end)| {
            if end == u64::MAX {
                format!("bytes={start}-")
            } else {
                format!("bytes={start}-{end}")
            }
        });
        let resp = send_s3_request(
            &self.http,
            reqwest::Method::GET,
            &url,
            None,
            range.as_deref(),
            None,
        )
        .await
        .map_err(|error| {
            aos_hub_service::placement_read::retryable_read_error(format!("s3 GET {path}: {error}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 GET {path}"),
                status.as_u16(),
            ));
        }

        let (served, total) = if status == reqwest::StatusCode::PARTIAL_CONTENT {
            let cr = resp
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range)
                .context("s3 206 without a parseable Content-Range")?;
            if cr.0 > cr.1 || cr.1 >= cr.2 {
                bail!(
                    "s3 {path}: malformed Content-Range bytes {}-{}/{}",
                    cr.0,
                    cr.1,
                    cr.2
                );
            }
            (Some((cr.0, cr.1)), cr.2)
        } else {
            (
                None,
                resp.content_length()
                    .context("s3 200 without a Content-Length")?,
            )
        };
        let strong_etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .map(str::to_string)
            .filter(|value| aos_hub_model::delivery_http::strong_if_match_etag(value).is_ok());
        Ok(Some(core_fetch::StreamedRead {
            body: axum::body::Body::from_stream(resp.bytes_stream()),
            total,
            range: served,
            strong_etag,
            snapshot_lease_id: None,
        }))
    }

    async fn size(&self, path: &str) -> Result<Option<u64>> {
        let url =
            self.surface
                .object_url(S3Method::Head, path, aos_hub_model::clock::now_unix_secs())?;
        let resp = send_s3_request(&self.http, reqwest::Method::HEAD, &url, None, None, None)
            .await
            .with_context(|| format!("s3 HEAD {path}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 HEAD {path}"),
                status.as_u16(),
            ));
        }
        Ok(resp.content_length())
    }

    async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<core_fetch::SurfaceListPage> {
        anyhow::ensure!(
            limit > 0 && limit <= core_fetch::MAX_SURFACE_LIST_PAGE_OBJECTS,
            "invalid S3 listing page limit"
        );
        anyhow::ensure!(
            cursor.is_none_or(|value| value.len() <= core_fetch::MAX_SURFACE_LIST_CURSOR_BYTES),
            "S3 listing cursor is too large"
        );
        let url =
            self.surface
                .list_url(prefix, cursor, limit, aos_hub_model::clock::now_unix_secs())?;
        let response = send_s3_request(&self.http, reqwest::Method::GET, &url, None, None, None)
            .await
            .with_context(|| format!("s3 list {}", self.surface.describe()))?;
        if !response.status().is_success() {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 list {}", self.surface.describe()),
                response.status().as_u16(),
            ));
        }
        let body = crate::fetch::read_text_capped(
            response,
            aos_hub_service::s3surface::MAX_S3_LIST_PAGE_BYTES,
            "reading S3 ListObjectsV2 page",
        )
        .await
        .with_context(|| format!("reading s3 list {}", self.surface.describe()))?;
        let (keys, next, truncated) = aos_hub_service::s3surface::parse_list_objects_v2(&body)?;
        let mut paths = Vec::new();
        for key in keys {
            if let Some(relative) = self.surface.relative_from_key(&key)
                && !relative.is_empty()
            {
                anyhow::ensure!(
                    relative.starts_with(prefix),
                    "S3 listing returned an object outside the requested prefix"
                );
                paths.push(relative);
                anyhow::ensure!(
                    paths.len() <= limit,
                    "S3 listing page exceeds the requested key limit"
                );
            }
        }
        paths.sort();
        paths.dedup();
        let next_cursor = if truncated {
            Some(next.context("truncated S3 inventory page has no continuation token")?)
        } else {
            None
        };
        Ok(core_fetch::SurfaceListPage {
            paths,
            evidence: Default::default(),
            next_cursor,
        })
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        let url =
            self.surface
                .object_url(S3Method::Head, path, aos_hub_model::clock::now_unix_secs())?;
        let response = send_s3_request(&self.http, reqwest::Method::HEAD, &url, None, None, None)
            .await
            .with_context(|| format!("s3 inventory HEAD {path}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 inventory HEAD {path}"),
                response.status().as_u16(),
            ));
        }
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .map(str::to_string);
        Ok(etag.filter(|value| aos_hub_model::delivery_http::strong_if_match_etag(value).is_ok()))
    }

    fn describe(&self) -> String {
        self.surface.describe()
    }
}

/// A `reqwest`-backed [`SurfaceWrite`](core_sw::SurfaceWrite) that writes a
/// registry's (or cache's) surface to an external S3-compatible object store.
///
/// The write sibling of [`S3Fetch`]: each `write`/`delete` is a plain HTTP
/// `PUT`/`DELETE` to a presigned URL. A `public` (credential-less) binding is
/// read-only, so [`S3Surface::object_url`] refuses to mint a write URL and these
/// methods surface that error.
pub struct S3Write {
    surface: S3Surface,
    http: reqwest::Client,
}

impl S3Write {
    /// Wrap a resolved [`S3Surface`] and the hub's HTTP client as a writer.
    #[must_use]
    pub fn new(surface: S3Surface, http: reqwest::Client) -> S3Write {
        S3Write { surface, http }
    }
}

#[async_trait]
impl core_sw::SurfaceWrite for S3Write {
    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let url =
            self.surface
                .object_url(S3Method::Put, path, aos_hub_model::clock::now_unix_secs())?;
        let resp = send_s3_request(
            &self.http,
            reqwest::Method::PUT,
            &url,
            Some(bytes.to_vec()),
            None,
            None,
        )
        .await
        .with_context(|| format!("s3 PUT {path}"))?;
        if !resp.status().is_success() {
            bail!("s3 PUT {path}: status {}", resp.status());
        }
        Ok(())
    }

    fn supports_conditional_write(&self) -> bool {
        true
    }

    async fn write_conditional(
        &self,
        path: &str,
        bytes: &[u8],
        precondition: &core_sw::ConditionalWritePrecondition,
    ) -> Result<core_sw::ConditionalWriteOutcome> {
        let url =
            self.surface
                .object_url(S3Method::Put, path, aos_hub_model::clock::now_unix_secs())?;
        let (if_match, if_none_match) = match precondition {
            core_sw::ConditionalWritePrecondition::IfAbsent => (None, Some("*")),
            core_sw::ConditionalWritePrecondition::IfMatch(etag) => {
                (Some(core_sw::strong_if_match_etag(etag)?), None)
            }
        };
        let resp = send_s3_request_conditional(
            &self.http,
            reqwest::Method::PUT,
            &url,
            Some(bytes.to_vec()),
            None,
            if_match.as_deref(),
            if_none_match,
        )
        .await
        .with_context(|| format!("s3 conditional PUT {path}"))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(core_sw::ConditionalWriteOutcome::Written);
        }
        if status == reqwest::StatusCode::PRECONDITION_FAILED
            || status == reqwest::StatusCode::CONFLICT
        {
            return Ok(core_sw::ConditionalWriteOutcome::PreconditionFailed);
        }
        bail!("s3 conditional PUT {path}: status {status}");
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let url = self.surface.object_url(
            S3Method::Delete,
            path,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let resp = send_s3_request(&self.http, reqwest::Method::DELETE, &url, None, None, None)
            .await
            .with_context(|| format!("s3 DELETE {path}"))?;
        let status = resp.status();
        // S3 returns 204 for a delete; a missing object is also a success (the
        // delete is idempotent).
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        bail!("s3 DELETE {path}: status {status}");
    }

    async fn delete_if_matches(
        &self,
        path: &str,
        expected: &core_sw::SurfaceDeletePrecondition,
    ) -> Result<core_sw::SurfaceDeleteOutcome> {
        let etag = expected
            .etag
            .as_deref()
            .filter(|etag| !etag.is_empty())
            .context("s3 identity-checked deletion requires a strong ETag")?;
        let etag = core_sw::strong_if_match_etag(etag)?;
        let now = aos_hub_model::clock::now_unix_secs();
        let url = match expected.expected_provider_version.as_deref() {
            Some(version) => self
                .surface
                .versioned_conditional_delete_url(path, version, &etag, now, 300)?,
            None => self.surface.object_url(S3Method::Delete, path, now)?,
        };
        let response = send_s3_request(
            &self.http,
            reqwest::Method::DELETE,
            &url,
            None,
            None,
            Some(&etag),
        )
        .await
        .with_context(|| format!("s3 conditional DELETE {path}"))?;
        s3_conditional_delete_outcome(response.status(), etag, path)
    }

    async fn create_multipart(&self, path: &str) -> Result<String> {
        let url = self.surface.multipart_url(
            "create",
            path,
            None,
            None,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let response = send_s3_request(
            &self.http,
            reqwest::Method::POST,
            &url,
            Some(Vec::new()),
            None,
            None,
        )
        .await
        .with_context(|| format!("s3 create multipart {path}"))?;
        anyhow::ensure!(
            response.status().is_success(),
            "s3 create multipart failed: {}",
            response.status()
        );
        let body =
            crate::fetch::read_text_capped(response, 1024 * 1024, "S3 create multipart response")
                .await?;
        aos_hub_service::s3surface::parse_multipart_upload_id(&body)
    }

    async fn upload_part(
        &self,
        path: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<aos_hub_model::storage::PartTag> {
        let url = self.surface.multipart_url(
            "part",
            path,
            Some(upload_id),
            Some(part_number),
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let response = send_s3_request(
            &self.http,
            reqwest::Method::PUT,
            &url,
            Some(bytes.to_vec()),
            None,
            None,
        )
        .await
        .with_context(|| format!("s3 upload part {part_number} for {path}"))?;
        anyhow::ensure!(
            response.status().is_success(),
            "s3 upload part failed: {}",
            response.status()
        );
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .context("S3 upload-part response omitted ETag")?
            .to_str()
            .context("S3 upload-part ETag is not text")?
            .to_string();
        Ok(aos_hub_model::storage::PartTag { part_number, etag })
    }

    async fn complete_multipart(
        &self,
        path: &str,
        upload_id: &str,
        parts: &[aos_hub_model::storage::PartTag],
    ) -> Result<String> {
        let url = self.surface.multipart_url(
            "complete",
            path,
            Some(upload_id),
            None,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let body = aos_hub_service::s3surface::complete_multipart_xml(parts)?.into_bytes();
        let response = send_s3_request(
            &self.http,
            reqwest::Method::POST,
            &url,
            Some(body),
            None,
            None,
        )
        .await
        .with_context(|| format!("s3 complete multipart {path}"))?;
        anyhow::ensure!(
            response.status().is_success(),
            "s3 complete multipart failed: {}",
            response.status()
        );
        let body =
            crate::fetch::read_text_capped(response, 1024 * 1024, "S3 complete multipart response")
                .await?;
        aos_hub_service::s3surface::complete_multipart_etag(&body)
    }

    async fn abort_multipart(
        &self,
        path: &str,
        upload_id: &str,
    ) -> Result<aos_hub_model::storage::MultipartAbortOutcome> {
        let url = self.surface.multipart_url(
            "abort",
            path,
            Some(upload_id),
            None,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let response = send_s3_request(&self.http, reqwest::Method::DELETE, &url, None, None, None)
            .await
            .with_context(|| format!("s3 abort multipart {path}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(aos_hub_model::storage::MultipartAbortOutcome::Absent);
        }
        anyhow::ensure!(
            response.status().is_success(),
            "s3 abort multipart failed: {}",
            response.status()
        );
        Ok(aos_hub_model::storage::MultipartAbortOutcome::Aborted)
    }
}

pub(super) fn s3_conditional_delete_outcome(
    status: reqwest::StatusCode,
    etag: String,
    path: &str,
) -> Result<core_sw::SurfaceDeleteOutcome> {
    match status {
        status if status.is_success() => {
            Ok(core_sw::SurfaceDeleteOutcome::ConditionalDeleteAcknowledged { etag })
        }
        reqwest::StatusCode::NOT_FOUND => Ok(core_sw::SurfaceDeleteOutcome::NotFound),
        reqwest::StatusCode::PRECONDITION_FAILED => {
            Ok(core_sw::SurfaceDeleteOutcome::PreconditionFailed {
                detail: "backend object identity changed after inventory".to_string(),
            })
        }
        status => bail!("s3 conditional DELETE {path}: status {status}"),
    }
}
