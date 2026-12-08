//! Native outbound HTTP adapter for [`aos_hub_service::assessment::AssessmentProviderPort`].
//!
//! Uses `reqwest` with strict timeouts, payload byte caps, and SSRF validation
//! via [`aos_hub_model::url_guard`] (or explicit local override URLs in
//! isolated test fixtures).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use aos_assessment::model::{AdvisoryRecord, UpstreamCandidate};
use aos_assessment::providers::{
    parse_github_releases, parse_github_tags, parse_go_releases, parse_kev_catalog,
    parse_nvd_response, parse_osv_batch_response, parse_osv_vuln, MAX_PROVIDER_PAYLOAD_BYTES,
};
use aos_hub_service::assessment::AssessmentProviderPort;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT_VALUE: &str =
    "aos-hub-assessment/0.1 (+https://github.com/andyl-technologies/aos)";

/// Configurable endpoints for [`NativeAssessmentProvider`].
#[derive(Clone, Debug)]
pub struct AssessmentEndpoints {
    /// GitHub REST API base URL (defaults to `https://api.github.com`).
    pub github_api_url: String,
    /// Go downloads JSON endpoint (defaults to `https://go.dev/dl/?mode=json&include=all`).
    pub go_releases_url: String,
    /// OSV API base URL (defaults to `https://api.osv.dev`).
    pub osv_api_url: String,
    /// NVD CVE API v2 base URL.
    pub nvd_api_url: String,
    /// CISA KEV catalog JSON URL.
    pub kev_catalog_url: String,
    /// Optional read-only GitHub bearer token.
    pub github_token: Option<String>,
    /// Allow loopback/private hosts (used only in local integration tests).
    pub allow_private_hosts: bool,
}

impl Default for AssessmentEndpoints {
    fn default() -> Self {
        Self {
            github_api_url: "https://api.github.com".to_owned(),
            go_releases_url: "https://go.dev/dl/?mode=json&include=all".to_owned(),
            osv_api_url: "https://api.osv.dev".to_owned(),
            nvd_api_url: "https://services.nvd.nist.gov/rest/json/cves/2.0".to_owned(),
            kev_catalog_url:
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
                    .to_owned(),
            github_token: None,
            allow_private_hosts: false,
        }
    }
}

/// Native `reqwest`-backed implementation of [`AssessmentProviderPort`].
#[derive(Clone)]
pub struct NativeAssessmentProvider {
    client: reqwest::Client,
    endpoints: AssessmentEndpoints,
}

impl NativeAssessmentProvider {
    /// Builds a provider with default public endpoints and SSRF protection enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if the TLS/HTTP client fails to initialize.
    pub fn new(endpoints: AssessmentEndpoints) -> Result<Self> {
        let allow_private = endpoints.allow_private_hosts;
        let resolver = Arc::new(aos_http::ssrf::ValidatingResolver::with_allow_private(
            move || allow_private || aos_hub_model::url_guard::allow_local_remotes(),
        ));
        let config = aos_http::client::HttpClientConfig::default()
            .with_connect_timeout(CONNECT_TIMEOUT)
            .with_timeout(Some(REQUEST_TIMEOUT))
            .with_no_proxy(true)
            .with_redirect_policy(aos_http::client::RedirectPolicy::None)
            .with_user_agent(USER_AGENT_VALUE)
            .with_dns_resolver(resolver);
        let client = aos_http::client::build_client(&config)
            .context("building native assessment HTTP client")?;
        Ok(Self { client, endpoints })
    }

    fn check_url(&self, raw_url: &str) -> Result<()> {
        if self.endpoints.allow_private_hosts {
            return Ok(());
        }
        aos_hub_model::url_guard::is_safe_remote_url(raw_url)
            .map_err(|err| anyhow::anyhow!("blocked outbound assessment URL: {err}"))?;
        Ok(())
    }

    async fn get_bounded(&self, url: &str, bearer: Option<&str>) -> Result<Vec<u8>> {
        self.check_url(url)?;
        let mut req = self.client.get(url).header(ACCEPT, "application/json");
        if let Some(token) = bearer {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error from {url}"))?;
        read_bounded(resp).await
    }
}

async fn read_bounded(resp: reqwest::Response) -> Result<Vec<u8>> {
    aos_http::body::read_body_capped(resp, MAX_PROVIDER_PAYLOAD_BYTES as u64)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!(
                    "assessment provider response exceeded {MAX_PROVIDER_PAYLOAD_BYTES} bytes"
                )
            }
            other => anyhow::Error::new(other).context("reading assessment provider response"),
        })
}

#[async_trait::async_trait]
impl AssessmentProviderPort for NativeAssessmentProvider {
    async fn fetch_upstream(&self, source_descriptor: &str) -> Result<Vec<UpstreamCandidate>> {
        if let Some(repo) = source_descriptor.strip_prefix("github-releases:") {
            let url = format!(
                "{}/repos/{repo}/releases?per_page=50",
                self.endpoints.github_api_url.trim_end_matches('/')
            );
            let bytes = self
                .get_bounded(&url, self.endpoints.github_token.as_deref())
                .await?;
            return parse_github_releases(&bytes, "v");
        }
        if let Some(repo) = source_descriptor.strip_prefix("github-tags:") {
            let url = format!(
                "{}/repos/{repo}/tags?per_page=50",
                self.endpoints.github_api_url.trim_end_matches('/')
            );
            let bytes = self
                .get_bounded(&url, self.endpoints.github_token.as_deref())
                .await?;
            return parse_github_tags(&bytes, "v");
        }
        if source_descriptor == "go-releases" {
            let bytes = self
                .get_bounded(&self.endpoints.go_releases_url, None)
                .await?;
            return parse_go_releases(&bytes);
        }
        bail!("unsupported upstream source descriptor: {source_descriptor}")
    }

    async fn query_osv_batch(&self, queries: &[serde_json::Value]) -> Result<Vec<Vec<String>>> {
        let url = format!(
            "{}/v1/querybatch",
            self.endpoints.osv_api_url.trim_end_matches('/')
        );
        self.check_url(&url)?;
        let resp = self
            .client
            .post(&url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .json(&serde_json::json!({ "queries": queries }))
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error from {url}"))?;
        let bytes = read_bounded(resp).await?;
        parse_osv_batch_response(&bytes)
    }

    async fn fetch_osv_vuln(&self, advisory_id: &str) -> Result<AdvisoryRecord> {
        let url = format!(
            "{}/v1/vulns/{advisory_id}",
            self.endpoints.osv_api_url.trim_end_matches('/')
        );
        let bytes = self.get_bounded(&url, None).await?;
        parse_osv_vuln(&bytes)
    }

    async fn fetch_nvd_by_cpe(&self, cpe_prefix: &str) -> Result<Vec<AdvisoryRecord>> {
        let cpe = format!("{cpe_prefix}:*:*:*:*:*:*:*:*");
        let url = format!("{}?cpeName={cpe}", self.endpoints.nvd_api_url);
        let bytes = self.get_bounded(&url, None).await?;
        parse_nvd_response(&bytes)
    }

    async fn fetch_kev_catalog(&self) -> Result<BTreeSet<String>> {
        let bytes = self
            .get_bounded(&self.endpoints.kev_catalog_url, None)
            .await?;
        parse_kev_catalog(&bytes)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn assessment_provider_blocks_loopback_dns_when_private_hosts_disallowed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await;
            let body = br#"{"vulnerabilities":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
        });

        let provider = NativeAssessmentProvider::new(AssessmentEndpoints {
            kev_catalog_url: format!("http://localhost:{port}/kev.json"),
            allow_private_hosts: false,
            ..AssessmentEndpoints::default()
        })
        .unwrap();

        // Even though `url_guard::is_safe_remote_url` accepts DNS names,
        // `ValidatingResolver` blocks `localhost` at connect time unless
        // `allow_private_hosts` (or `AOS_HUB_ALLOW_LOCAL_REMOTES`) is enabled.
        if !aos_hub_model::url_guard::allow_local_remotes() {
            assert!(provider.fetch_kev_catalog().await.is_err());
        }
    }

    #[tokio::test]
    async fn assessment_provider_allows_loopback_when_allow_private_hosts_is_true() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await;
            let body = br#"{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
        });

        let provider = NativeAssessmentProvider::new(AssessmentEndpoints {
            kev_catalog_url: format!("http://{addr}/kev.json"),
            allow_private_hosts: true,
            ..AssessmentEndpoints::default()
        })
        .unwrap();

        let catalog = provider.fetch_kev_catalog().await.unwrap();
        assert!(catalog.contains("CVE-2026-0001"));
    }
}
