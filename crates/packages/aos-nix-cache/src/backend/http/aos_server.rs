//! Standalone AOS build/cache server HTTP protocol (`/oauth2/token`,
//! `/query-missing`, `/upload-pack`).

use anyhow::{Context, Result};
use serde::Deserialize;

use aos_transfer::TransferRequest;

use super::HttpTransport;

/// Negotiated capabilities returned by `/oauth2/token`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AuthCapabilities {
    pub(super) is_hub: bool,
    pub(super) multipart_v1: bool,
}

/// OAuth2 token-endpoint response, including explicitly negotiated features.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    capabilities: Vec<String>,
}

/// Body of the AOS server's `/query-missing` response.
#[derive(Deserialize)]
struct QueryMissingResponse {
    missing: Vec<String>,
}

/// Exchanges an AOS provisioning token for a JWT and stores it as the host's
/// bearer credential on the shared transfer engine.
pub(super) async fn authenticate(
    transport: &HttpTransport,
    provisioning_token: &str,
) -> Result<AuthCapabilities> {
    // `oauth2/token` is a top-level route, NOT view-scoped — use `origin`,
    // not `base_url` (which already encodes the view).
    let url = format!("{}/oauth2/token", transport.origin);
    let mut req = TransferRequest::post(
        &url,
        b"grant_type=urn%3Aaos%3Aparams%3Aoauth%3Agrant-type%3Aprovisioning-token".to_vec(),
    );
    req.headers.push((
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    ));
    req.headers.push((
        "Authorization".to_string(),
        format!("Bearer {provisioning_token}"),
    ));

    let result = transport
        .engine
        .execute(req)
        .await
        .context("authentication request failed")?;

    if result.status >= 400 {
        let body = result.body_string().unwrap_or_default();
        anyhow::bail!("authentication failed (HTTP {}): {body}", result.status);
    }

    let body = result
        .body
        .ok_or_else(|| anyhow::anyhow!("empty authentication response"))?;
    let token_resp: TokenResponse =
        serde_json::from_slice(&body).context("parsing token response")?;

    let capabilities = AuthCapabilities {
        is_hub: token_resp
            .capabilities
            .iter()
            .any(|capability| capability == "aos.hub.topology.v1"),
        multipart_v1: token_resp
            .capabilities
            .iter()
            .any(|capability| capability == "aos.multipart.v1"),
    };

    let host = url::Url::parse(&transport.base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()));
    if let Some(host) = host {
        transport.engine.auth().set(
            &host,
            aos_transfer::Credential::Bearer {
                token: token_resp.access_token,
                refresh: None,
            },
        );
    }

    Ok(capabilities)
}

pub(super) async fn query_missing(
    transport: &HttpTransport,
    store_hashes: &[&str],
) -> Result<Vec<String>> {
    let url = format!("{}/query-missing", transport.base_url);
    let paths: Vec<String> = store_hashes.iter().map(|h| (*h).to_string()).collect();
    let body = serde_json::to_vec(&serde_json::json!({ "paths": paths }))?;
    let mut req = TransferRequest::post(&url, body);
    req.headers
        .push(("Content-Type".to_string(), "application/json".to_string()));
    let req = transport.add_headers(req).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("query-missing request")?;

    let resp_body = result
        .body
        .ok_or_else(|| anyhow::anyhow!("empty query-missing response"))?;
    let parsed: QueryMissingResponse =
        serde_json::from_slice(&resp_body).context("parsing query-missing response")?;
    Ok(parsed.missing)
}

pub(super) async fn upload_pack(transport: &HttpTransport, data: &[u8]) -> Result<Vec<String>> {
    let url = format!("{}/upload-pack", transport.base_url);
    let mut req = TransferRequest::post(&url, data.to_vec());
    req.headers.push((
        "Content-Type".to_string(),
        "application/octet-stream".to_string(),
    ));
    let req = transport.add_headers(req).await?;
    let result = transport
        .engine
        .execute(req)
        .await
        .context("upload-pack request")?;

    let resp_body = result
        .body
        .ok_or_else(|| anyhow::anyhow!("empty upload-pack response"))?;

    #[derive(Deserialize)]
    struct UploadPackResponse {
        paths: Vec<String>,
    }
    let parsed: UploadPackResponse =
        serde_json::from_slice(&resp_body).context("parsing upload-pack response")?;
    Ok(parsed.paths)
}
