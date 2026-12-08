//! Shared chunked HTTP client for the Open Source Vulnerabilities (OSV) v1 API.
//!
//! OSV's `/v1/querybatch` endpoint enforces a hard ceiling of 1,000 queries per
//! HTTP request. [`OsvClient::query_batch`] splits arbitrary-length query lists
//! into bounded chunks of at most [`OSV_BATCH_CHUNK_SIZE`] entries, validates
//! exact slot-count correspondence on every response, and reassembles results
//! in original query order.
//!
//! Individual advisory records are fetched through [`OsvClient::fetch_vuln_bytes`]
//! (for callers with their own parser, such as `aos-assessment`) or
//! [`OsvClient::fetch_vuln_detail`] (for structured OSV detail inspection), both
//! enforcing path-segment validation and bounded HTTP body reads.
//!
//! # Wire format
//!
//! Batch requests POST JSON to `<base_url>/v1/querybatch`:
//!
//! ```text
//! {"queries":[{"version":"1.2.3","package":{"name":"openssl","ecosystem":"OSS-Fuzz"}},{"package":{"purl":"pkg:cargo/serde@1.0.0"}}]}
//! ```
//!
//! Batch responses return one result slot per input query:
//!
//! ```text
//! {"results":[{"vulns":[{"id":"OSV-2026-1"}]},{"vulns":[]}]}
//! ```

use anyhow::{Context as _, Result, bail};
use futures_util::StreamExt as _;
use reqwest::header::{ACCEPT, USER_AGENT};
use serde::{Deserialize, Serialize};
use url::Url;

/// Default OSV REST API base URL.
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";

/// Maximum number of queries permitted by OSV's `/v1/querybatch` endpoint per request.
pub const OSV_BATCH_CHUNK_SIZE: usize = 1000;

/// Default maximum response size for one `/v1/querybatch` HTTP response (8 MiB).
pub const MAX_BATCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum response size for one `/v1/vulns/<id>` HTTP response (2 MiB).
pub const MAX_VULN_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Default `User-Agent` header sent by [`OsvClient`].
pub const DEFAULT_USER_AGENT: &str =
    "aos-maintain/0.1 (+https://github.com/andyl-technologies/aos/issues)";

/// One query item in an OSV `/v1/querybatch` request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OsvQueryItem {
    /// Package version when querying by ecosystem/name rather than versioned PURL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Package coordinates queried against OSV.
    pub package: OsvQueryPackage,
}

impl OsvQueryItem {
    /// Constructs a query targeting a Package URL (PURL).
    #[must_use]
    pub fn by_purl(purl: impl Into<String>) -> Self {
        Self {
            version: None,
            package: OsvQueryPackage {
                name: None,
                ecosystem: None,
                purl: Some(purl.into()),
            },
        }
    }

    /// Constructs a query targeting a package name, optional ecosystem, and version.
    #[must_use]
    pub fn by_ecosystem(
        name: impl Into<String>,
        ecosystem: Option<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            version: Some(version.into()),
            package: OsvQueryPackage {
                name: Some(name.into()),
                ecosystem,
                purl: None,
            },
        }
    }
}

/// Package coordinates inside an [`OsvQueryItem`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OsvQueryPackage {
    /// Package name within the target ecosystem.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// OSV ecosystem identifier (for example `"crates.io"`, `"Go"`, `"PyPI"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Package URL (for example `"pkg:cargo/serde@1.0.210"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
}

/// Parsed OSV `/v1/vulns/<id>` vulnerability detail record.
#[derive(Clone, Debug, Deserialize)]
pub struct OsvVulnDetail {
    /// Canonical OSV advisory identifier (for example `"GHSA-..."` or `"RUSTSEC-..."`).
    pub id: String,
    /// Cross-referenced advisory identifiers (for example CVE IDs).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Short human-readable summary of the vulnerability.
    #[serde(default)]
    pub summary: Option<String>,
    /// Quantitative severity vectors reported by the advisory.
    #[serde(default)]
    pub severity: Vec<OsvSeverityEntry>,
    /// Ecosystem-specific metadata object (often containing qualitative `"severity"`).
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
    /// Affected package and version range entries.
    #[serde(default)]
    pub affected: Vec<OsvAffectedEntry>,
}

/// One quantitative severity vector on an [`OsvVulnDetail`].
#[derive(Clone, Debug, Deserialize)]
pub struct OsvSeverityEntry {
    /// Vector scheme (for example `"CVSS_V3"`).
    #[serde(rename = "type", default)]
    pub kind: String,
    /// Vector string or numeric score.
    #[serde(default)]
    pub score: String,
}

/// One affected package and range block on an [`OsvVulnDetail`].
#[derive(Clone, Debug, Deserialize)]
pub struct OsvAffectedEntry {
    /// Affected package metadata.
    #[serde(default)]
    pub package: Option<OsvAffectedPackage>,
    /// Version ranges describing introduced and fixed events.
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
}

/// Affected package identity on an [`OsvAffectedEntry`].
#[derive(Clone, Debug, Deserialize)]
pub struct OsvAffectedPackage {
    /// Affected package name.
    #[serde(default)]
    pub name: String,
    /// Affected package ecosystem.
    #[serde(default)]
    pub ecosystem: String,
}

/// One affected version range containing timeline events.
#[derive(Clone, Debug, Deserialize)]
pub struct OsvRange {
    /// Ordered events (`introduced`, `fixed`, etc.) in the range.
    #[serde(default)]
    pub events: Vec<OsvRangeEvent>,
}

/// One timeline event inside an [`OsvRange`].
#[derive(Clone, Debug, Deserialize)]
pub struct OsvRangeEvent {
    /// First non-vulnerable version recorded for this range, if any.
    #[serde(default)]
    pub fixed: Option<String>,
}

#[derive(Serialize)]
struct OsvQueryBatchRequest<'a> {
    queries: &'a [OsvQueryItem],
}

#[derive(Deserialize)]
struct OsvQueryBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResultSlot>,
}

#[derive(Deserialize)]
struct OsvBatchResultSlot {
    #[serde(default)]
    vulns: Vec<OsvBatchVulnStub>,
}

#[derive(Deserialize)]
struct OsvBatchVulnStub {
    id: String,
}

/// Chunked, bounded HTTP client for the OSV v1 REST API.
#[derive(Clone, Debug)]
pub struct OsvClient {
    client: reqwest::Client,
    base_url: Url,
    user_agent: String,
    chunk_size: usize,
    max_batch_response_bytes: usize,
    max_vuln_response_bytes: usize,
}

impl OsvClient {
    /// Creates an OSV client targeting `base_url` with default chunk and body bounds.
    #[must_use]
    pub fn new(client: reqwest::Client, base_url: Url) -> Self {
        Self {
            client,
            base_url,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            chunk_size: OSV_BATCH_CHUNK_SIZE,
            max_batch_response_bytes: MAX_BATCH_RESPONSE_BYTES,
            max_vuln_response_bytes: MAX_VULN_RESPONSE_BYTES,
        }
    }

    /// Overrides the `User-Agent` header sent on OSV requests.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Overrides the per-request querybatch chunk size, clamped to `1..=OSV_BATCH_CHUNK_SIZE`.
    #[must_use]
    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.clamp(1, OSV_BATCH_CHUNK_SIZE);
        self
    }

    /// Overrides the maximum accepted response body size for `/v1/querybatch`.
    #[must_use]
    pub fn with_max_batch_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_batch_response_bytes = max_bytes;
        self
    }

    /// Overrides the maximum accepted response body size for `/v1/vulns/<id>`.
    #[must_use]
    pub fn with_max_vuln_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_vuln_response_bytes = max_bytes;
        self
    }

    /// Executes OSV `/v1/querybatch` requests across arbitrarily many `queries`.
    ///
    /// Queries are automatically split into sequential chunks of at most
    /// [`OSV_BATCH_CHUNK_SIZE`] entries so callers never exceed OSV's per-request
    /// query ceiling. The returned `Vec<Vec<String>>` always has the same length
    /// and index ordering as `queries`, with each slot containing trimmed,
    /// non-empty vulnerability IDs.
    ///
    /// # Errors
    ///
    /// Returns an error if the batch URL cannot be constructed, any HTTP request
    /// fails or returns a non-success status, a response exceeds the configured
    /// byte bound, JSON decoding fails, or a batch response returns a different
    /// number of result slots than the queried chunk size.
    pub async fn query_batch(&self, queries: &[OsvQueryItem]) -> Result<Vec<Vec<String>>> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }

        let batch_url = self.endpoint_url(&["v1", "querybatch"])?;
        let mut results = Vec::with_capacity(queries.len());

        for chunk in queries.chunks(self.chunk_size) {
            let request_body = OsvQueryBatchRequest { queries: chunk };
            let response = self
                .client
                .post(batch_url.clone())
                .header(USER_AGENT, &self.user_agent)
                .header(ACCEPT, "application/json")
                .json(&request_body)
                .send()
                .await
                .context("sending OSV querybatch request")?;

            let status = response.status();
            if !status.is_success() {
                bail!("OSV querybatch returned HTTP {status}");
            }

            let bytes = read_bounded_http_body(
                response,
                self.max_batch_response_bytes,
                "OSV querybatch",
            )
            .await?;
            let batch: OsvQueryBatchResponse =
                serde_json::from_slice(&bytes).context("parsing OSV querybatch response")?;

            if batch.results.len() != chunk.len() {
                bail!(
                    "OSV querybatch returned {} results for {} queried packages",
                    batch.results.len(),
                    chunk.len()
                );
            }

            for slot in batch.results {
                let ids = slot
                    .vulns
                    .into_iter()
                    .map(|vuln| vuln.id.trim().to_string())
                    .filter(|id| !id.is_empty())
                    .collect();
                results.push(ids);
            }
        }

        Ok(results)
    }

    /// Fetches the raw JSON payload for one OSV vulnerability from `/v1/vulns/<vuln_id>`.
    ///
    /// # Errors
    ///
    /// Returns an error if `vuln_id` is empty, oversized, or contains path
    /// separators/traversal/control bytes, if the HTTP request fails or returns
    /// a non-success status, or if the body exceeds the configured byte limit.
    pub async fn fetch_vuln_bytes(&self, vuln_id: &str) -> Result<Vec<u8>> {
        validate_vuln_id(vuln_id)?;
        let url = self.endpoint_url(&["v1", "vulns", vuln_id])?;

        let response = self
            .client
            .get(url)
            .header(USER_AGENT, &self.user_agent)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("fetching OSV vulnerability {vuln_id}"))?;

        let status = response.status();
        if !status.is_success() {
            bail!("OSV vulnerability lookup for {vuln_id} returned HTTP {status}");
        }

        read_bounded_http_body(
            response,
            self.max_vuln_response_bytes,
            "OSV vulnerability detail",
        )
        .await
    }

    /// Fetches and parses one structured [`OsvVulnDetail`] from `/v1/vulns/<vuln_id>`.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`Self::fetch_vuln_bytes`] or JSON deserialization.
    pub async fn fetch_vuln_detail(&self, vuln_id: &str) -> Result<OsvVulnDetail> {
        let bytes = self.fetch_vuln_bytes(vuln_id).await?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing OSV vulnerability detail for {vuln_id}"))
    }

    fn endpoint_url(&self, path_segments: &[&str]) -> Result<Url> {
        let mut url = self.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| anyhow::anyhow!("OSV API base URL cannot accept path segments"))?;
            segments.pop_if_empty();
            for segment in path_segments {
                segments.push(segment);
            }
        }
        Ok(url)
    }
}

/// Validates an OSV vulnerability identifier before inserting it as a URL path segment.
fn validate_vuln_id(vuln_id: &str) -> Result<()> {
    if vuln_id.is_empty()
        || vuln_id.len() > 256
        || vuln_id.contains('/')
        || vuln_id.contains('\\')
        || vuln_id.contains("..")
        || vuln_id.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("refusing to fetch malformed OSV vulnerability ID {vuln_id:?}");
    }
    Ok(())
}

/// Extracts the first non-empty fixed version from `detail`, preferring the
/// affected entry whose package name matches `package_name`.
#[must_use]
pub fn extract_fixed_version(detail: &OsvVulnDetail, package_name: &str) -> Option<String> {
    let mut preferred = None;
    let mut fallback = None;
    for affected in &detail.affected {
        let name_matches = affected
            .package
            .as_ref()
            .is_some_and(|pkg| pkg.name.eq_ignore_ascii_case(package_name));
        for range in &affected.ranges {
            for event in &range.events {
                if let Some(fixed) = &event.fixed
                    && !fixed.trim().is_empty()
                {
                    if name_matches && preferred.is_none() {
                        preferred = Some(fixed.clone());
                    } else if fallback.is_none() {
                        fallback = Some(fixed.clone());
                    }
                }
            }
        }
    }
    preferred.or(fallback)
}

/// Extracts a qualitative or quantitative severity label from `detail`.
#[must_use]
pub fn extract_severity(detail: &OsvVulnDetail) -> Option<String> {
    if let Some(db_sev) = detail
        .database_specific
        .as_ref()
        .and_then(|obj| obj.get("severity"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(db_sev.to_ascii_uppercase());
    }
    detail.severity.first().map(|entry| {
        if entry.kind.is_empty() {
            entry.score.clone()
        } else {
            format!("{}:{}", entry.kind, entry.score)
        }
    })
}

/// Streams an HTTP response body while enforcing a hard `max_bytes` ceiling.
pub(crate) async fn read_bounded_http_body(
    response: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > u64::try_from(max_bytes).unwrap_or(u64::MAX))
    {
        bail!("{label} response exceeds {max_bytes} bytes");
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {label} response body"))?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{label} response exceeds {max_bytes} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    async fn read_http_request_body(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut buffer = Vec::new();
        let mut temp = [0_u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut temp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP headers");
            buffer.extend_from_slice(&temp[..n]);
            if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let headers = std::str::from_utf8(&buffer[..header_end]).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);

        while buffer.len() < header_end + content_length {
            let n = stream.read(&mut temp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP body");
            buffer.extend_from_slice(&temp[..n]);
        }

        buffer[header_end..header_end + content_length].to_vec()
    }

    #[tokio::test]
    async fn query_batch_splits_above_1000_queries_and_reassembles_in_order() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let observed_chunk_sizes = Arc::new(Mutex::new(Vec::<usize>::new()));
        let recorded = Arc::clone(&observed_chunk_sizes);

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let body = read_http_request_body(&mut stream).await;
                let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let queries = parsed["queries"].as_array().unwrap();
                assert!(
                    queries.len() <= OSV_BATCH_CHUNK_SIZE,
                    "chunk exceeded OSV 1,000-query limit: {}",
                    queries.len()
                );
                recorded.lock().unwrap().push(queries.len());

                let results: Vec<serde_json::Value> = queries
                    .iter()
                    .map(|q| {
                        let name = q["package"]["name"].as_str().unwrap();
                        if matches!(name, "pkg-0" | "pkg-999" | "pkg-1000" | "pkg-2049") {
                            serde_json::json!({ "vulns": [{ "id": format!("OSV-{name}") }] })
                        } else {
                            serde_json::json!({ "vulns": [] })
                        }
                    })
                    .collect();

                let response_body =
                    serde_json::to_vec(&serde_json::json!({ "results": results })).unwrap();
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response_body.len()
                );
                stream.write_all(headers.as_bytes()).await.unwrap();
                stream.write_all(&response_body).await.unwrap();
            }
        });

        let queries: Vec<OsvQueryItem> = (0..2050)
            .map(|i| {
                OsvQueryItem::by_ecosystem(
                    format!("pkg-{i}"),
                    Some("crates.io".to_string()),
                    "1.0.0",
                )
            })
            .collect();

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let base_url = Url::parse(&format!("http://{address}")).unwrap();
        let osv = OsvClient::new(http, base_url);

        let slots = osv.query_batch(&queries).await.unwrap();
        server.await.unwrap();

        assert_eq!(*observed_chunk_sizes.lock().unwrap(), vec![1000, 1000, 50]);
        assert_eq!(slots.len(), 2050);
        assert_eq!(slots[0], vec!["OSV-pkg-0"]);
        assert!(slots[1].is_empty());
        assert_eq!(slots[999], vec!["OSV-pkg-999"]);
        assert_eq!(slots[1000], vec!["OSV-pkg-1000"]);
        assert!(slots[1500].is_empty());
        assert_eq!(slots[2049], vec!["OSV-pkg-2049"]);
    }

    #[tokio::test]
    async fn query_batch_empty_returns_empty_without_http() {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let base_url = Url::parse("http://127.0.0.1:1").unwrap();
        let osv = OsvClient::new(http, base_url);
        let slots = osv.query_batch(&[]).await.unwrap();
        assert!(slots.is_empty());
    }

    #[tokio::test]
    async fn query_batch_rejects_mismatched_result_count() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request_body(&mut stream).await;
            let body = br#"{"results":[{"vulns":[]}]}"#;
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let base_url = Url::parse(&format!("http://{address}")).unwrap();
        let osv = OsvClient::new(http, base_url);

        let queries = vec![
            OsvQueryItem::by_purl("pkg:cargo/a@1.0.0"),
            OsvQueryItem::by_purl("pkg:cargo/b@1.0.0"),
        ];
        let error = osv.query_batch(&queries).await.unwrap_err();
        server.await.unwrap();
        assert!(
            error.to_string().contains("returned 1 results for 2"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn fetch_vuln_bytes_rejects_malformed_ids() {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let base_url = Url::parse("http://127.0.0.1:1").unwrap();
        let osv = OsvClient::new(http, base_url);

        for bad in ["", "../etc/passwd", "a/b", "a\\b", "id\nnewline"] {
            assert!(osv.fetch_vuln_bytes(bad).await.is_err(), "{bad:?}");
        }
    }
}
