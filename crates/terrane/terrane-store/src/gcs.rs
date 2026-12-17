//! Native Google Cloud Storage JSON API [`ObjectStore`] backend (`GcsJsonStore`)
//! with keyless OAuth2 / ADC / GCE Metadata / Workload Identity Federation
//! (`GcsTokenSource`).
//!
//! Speaks the Google Cloud Storage JSON API directly over HTTPS:
//!
//! - `get` / `get_stream`: `GET /storage/v1/b/{bucket}/o/{obj}?alt=media`
//! - `get_range` / `get_range_stream`: `GET ...?alt=media` with `Range: bytes=start-end`
//! - `head`: `GET /storage/v1/b/{bucket}/o/{obj}` (JSON metadata)
//! - `create`: `POST /upload/storage/v1/b/{bucket}/o?uploadType=media&name={obj}&ifGenerationMatch=0`
//! - `create_stream`: GCS resumable upload (`uploadType=resumable&ifGenerationMatch=0`)
//! - `swap`: `POST /upload/storage/v1/b/{bucket}/o?uploadType=media&name={obj}&ifGenerationMatch={gen}`
//! - `delete`: `DELETE /storage/v1/b/{bucket}/o/{obj}`
//! - `list_prefix_page` / `list_prefix`: `GET /storage/v1/b/{bucket}/o?prefix=...&pageToken=...`
//!
//! Conditional writes (`create`, `create_stream`, `swap`) NEVER blindly retry
//! on ambiguous `5xx`/transport failures; HTTP `412 Precondition Failed` and
//! `409 Conflict` map strictly to [`CreateOutcome::Taken`] / [`SwapOutcome::Mismatch`].

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt as _, TryStreamExt as _};
use http::StatusCode;
use reqwest::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, DATE, LAST_MODIFIED, LOCATION, RANGE,
};
use reqwest::{Client, redirect::Policy};
use serde::Deserialize;
use tokio::sync::Mutex;
use zeroize::Zeroize;

use crate::backend::{ByteStream, ObjectStore};
use crate::clock::{Clock, SystemClock};
use crate::error::StoreError;
use crate::http_date::parse_http_date;
use crate::model::{CreateOutcome, GetResult, HeadResult, ListEntry, ListPage, SwapOutcome};

/// Default Google Cloud Storage JSON API endpoint base URL.
pub const GCS_JSON_ENDPOINT: &str = "https://storage.googleapis.com";

/// Default GCE Instance Metadata Server base URL.
pub const GCE_METADATA_ENDPOINT: &str = "http://metadata.google.internal";

/// Default Google OAuth2 token exchange URL for `authorized_user` ADC credentials.
pub const GOOGLE_OAUTH2_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Default OAuth2 scope requested for GCS read/write object operations.
pub const GCS_DEFAULT_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";

/// Minimum chunk granularity mandated by the GCS resumable upload protocol (256 KiB).
pub const GCS_RESUMABLE_QUANTUM_BYTES: usize = 256 * 1024;

/// Default streaming chunk size for GCS resumable uploads (4 MiB = 16 × 256 KiB).
pub const DEFAULT_GCS_RESUMABLE_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Safety margin (seconds) before token expiry at which cached OAuth2 tokens
/// are proactively refreshed.
const TOKEN_REFRESH_MARGIN_SECS: u64 = 60;

/// Default TCP/TLS connect timeout for GCS JSON API calls.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-request timeout for GCS metadata/media calls.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Pluggable keyless OAuth2 access-token source for [`GcsJsonStore`].
#[async_trait]
pub trait GcsTokenSource: Send + Sync {
    /// Returns a valid OAuth2 bearer access token (caching and refreshing as needed).
    async fn access_token(&self) -> Result<String, StoreError>;
}

/// Static OAuth2 bearer token provider (for tests or `GOOGLE_OAUTH_ACCESS_TOKEN`).
#[derive(Clone)]
pub struct StaticGcsTokenSource {
    token: String,
}

impl StaticGcsTokenSource {
    /// Creates a token source returning `token`.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl fmt::Debug for StaticGcsTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticGcsTokenSource")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl Drop for StaticGcsTokenSource {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[async_trait]
impl GcsTokenSource for StaticGcsTokenSource {
    async fn access_token(&self) -> Result<String, StoreError> {
        if self.token.is_empty() {
            return Err(StoreError::Http {
                status: None,
                message: "static GCS OAuth2 access token is empty".to_owned(),
            });
        }
        Ok(self.token.clone())
    }
}

struct CachedToken {
    access_token: String,
    expires_at: u64,
}

impl Drop for CachedToken {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

/// Keyless GCE Instance Metadata Server token provider fetching
/// `/computeMetadata/v1/instance/service-accounts/default/token` with
/// `Metadata-Flavor: Google` and caching until `expires_at - 60s`.
pub struct GceMetadataTokenSource {
    client: Client,
    metadata_base: String,
    service_account: String,
    clock: Arc<dyn Clock>,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for GceMetadataTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GceMetadataTokenSource")
            .field("metadata_base", &self.metadata_base)
            .field("service_account", &self.service_account)
            .finish()
    }
}

impl GceMetadataTokenSource {
    /// Creates a GCE metadata token provider targeting [`GCE_METADATA_ENDPOINT`]
    /// and the `"default"` instance service account.
    #[must_use]
    pub fn new(client: Client, clock: Arc<dyn Clock>) -> Self {
        Self::with_endpoint(client, GCE_METADATA_ENDPOINT, "default", clock)
    }

    /// Creates a GCE metadata token provider with a custom endpoint URL and
    /// service account name (useful for loopback tests and metadata emulators).
    #[must_use]
    pub fn with_endpoint(
        client: Client,
        metadata_base: impl Into<String>,
        service_account: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            client,
            metadata_base: metadata_base.into().trim_end_matches('/').to_owned(),
            service_account: service_account.into(),
            clock,
            cache: Mutex::new(None),
        }
    }
}

#[async_trait]
impl GcsTokenSource for GceMetadataTokenSource {
    async fn access_token(&self) -> Result<String, StoreError> {
        let now = self.clock.realtime_secs();
        let mut guard = self.cache.lock().await;
        if let Some(ref cached) = *guard
            && now.saturating_add(TOKEN_REFRESH_MARGIN_SECS) < cached.expires_at
        {
            return Ok(cached.access_token.clone());
        }

        let url = format!(
            "{}/computeMetadata/v1/instance/service-accounts/{}/token",
            self.metadata_base,
            pct_encode_segment(&self.service_account)
        );
        let resp = self
            .client
            .get(&url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCE metadata token request failed: {err}"),
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(StoreError::Http {
                status: Some(status.as_u16()),
                message: format!("GCE metadata server returned HTTP {status}"),
            });
        }
        let parsed: OAuthTokenResponse =
            resp.json()
                .await
                .map_err(|err| StoreError::InvalidResponse {
                    message: format!("invalid GCE metadata token JSON: {err}"),
                })?;
        if parsed.access_token.is_empty() {
            return Err(StoreError::InvalidResponse {
                message: "GCE metadata server returned empty access_token".to_owned(),
            });
        }
        let fetched_at = self.clock.realtime_secs();
        let expires_at = fetched_at.saturating_add(parsed.expires_in);
        let token = parsed.access_token.clone();
        *guard = Some(CachedToken {
            access_token: parsed.access_token,
            expires_at,
        });
        Ok(token)
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AdcCredentialsFile {
    AuthorizedUser {
        client_id: String,
        client_secret: String,
        refresh_token: String,
        #[serde(default)]
        token_uri: Option<String>,
    },
    ExternalAccount {
        audience: String,
        subject_token_type: String,
        token_url: String,
        #[serde(default)]
        service_account_impersonation_url: Option<String>,
        credential_source: WifCredentialSource,
    },
}

#[derive(Deserialize)]
struct WifCredentialSource {
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    format: Option<WifCredentialFormat>,
}

#[derive(Deserialize)]
struct WifCredentialFormat {
    #[serde(rename = "type")]
    format_type: String,
    #[serde(default)]
    subject_token_field_name: Option<String>,
}

#[derive(Deserialize)]
struct ImpersonationResponse {
    #[serde(rename = "accessToken")]
    access_token: String,
    #[serde(rename = "expireTime", default)]
    expire_time: Option<String>,
}

enum AdcMode {
    AuthorizedUser {
        client_id: String,
        client_secret: String,
        refresh_token: String,
        token_uri: String,
    },
    ExternalAccount {
        audience: String,
        subject_token_type: String,
        token_url: String,
        impersonation_url: Option<String>,
        source: WifCredentialSource,
    },
}

impl Drop for AdcMode {
    fn drop(&mut self) {
        if let Self::AuthorizedUser {
            client_secret,
            refresh_token,
            ..
        } = self
        {
            client_secret.zeroize();
            refresh_token.zeroize();
        }
    }
}

/// Application Default Credentials (ADC) and Workload Identity Federation (WIF)
/// OAuth2 token provider supporting:
///
/// - `external_account` (STS token exchange + optional IAM service-account impersonation)
/// - `authorized_user` (OAuth2 refresh-token exchange)
pub struct AdcTokenSource {
    client: Client,
    mode: AdcMode,
    scope: String,
    clock: Arc<dyn Clock>,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for AdcTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.mode {
            AdcMode::AuthorizedUser { .. } => "authorized_user",
            AdcMode::ExternalAccount { .. } => "external_account",
        };
        f.debug_struct("AdcTokenSource")
            .field("kind", &kind)
            .field("scope", &self.scope)
            .finish()
    }
}

impl AdcTokenSource {
    /// Loads and parses an ADC JSON file from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if reading or parsing the ADC JSON fails.
    pub fn from_file(
        path: impl Into<PathBuf>,
        client: Client,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        let path = path.into();
        let mut raw = std::fs::read_to_string(&path)?;
        let res = Self::from_json(&raw, client, clock);
        raw.zeroize();
        res
    }

    /// Parses an ADC JSON document (`authorized_user` or `external_account`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidResponse`] if the JSON is malformed or uses
    /// an unsupported credential type.
    pub fn from_json(
        json_str: &str,
        client: Client,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        let parsed: AdcCredentialsFile =
            serde_json::from_str(json_str).map_err(|err| StoreError::InvalidResponse {
                message: format!("failed to parse GCP ADC JSON: {err}"),
            })?;
        let mode = match parsed {
            AdcCredentialsFile::AuthorizedUser {
                client_id,
                client_secret,
                refresh_token,
                token_uri,
            } => AdcMode::AuthorizedUser {
                client_id,
                client_secret,
                refresh_token,
                token_uri: token_uri.unwrap_or_else(|| GOOGLE_OAUTH2_TOKEN_URL.to_owned()),
            },
            AdcCredentialsFile::ExternalAccount {
                audience,
                subject_token_type,
                token_url,
                service_account_impersonation_url,
                credential_source,
            } => AdcMode::ExternalAccount {
                audience,
                subject_token_type,
                token_url,
                impersonation_url: service_account_impersonation_url,
                source: credential_source,
            },
        };
        Ok(Self {
            client,
            mode,
            scope: GCS_DEFAULT_SCOPE.to_owned(),
            clock,
            cache: Mutex::new(None),
        })
    }

    async fn read_wif_subject_token(
        &self,
        source: &WifCredentialSource,
    ) -> Result<String, StoreError> {
        let raw_body = if let Some(ref file_path) = source.file {
            tokio::fs::read_to_string(file_path).await?
        } else if let Some(ref url) = source.url {
            let mut req = self.client.get(url);
            if let Some(ref headers) = source.headers {
                for (k, v) in headers {
                    req = req.header(k.as_str(), v.as_str());
                }
            }
            let resp = req.send().await.map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("WIF credential_source URL fetch failed: {err}"),
            })?;
            if !resp.status().is_success() {
                return Err(StoreError::Http {
                    status: Some(resp.status().as_u16()),
                    message: format!("WIF credential_source URL returned HTTP {}", resp.status()),
                });
            }
            resp.text()
                .await
                .map_err(|err| StoreError::InvalidResponse {
                    message: format!("failed reading WIF subject token body: {err}"),
                })?
        } else {
            return Err(StoreError::InvalidResponse {
                message:
                    "WIF external_account credential_source specifies neither `file` nor `url`"
                        .to_owned(),
            });
        };

        if let Some(ref fmt_cfg) = source.format
            && fmt_cfg.format_type.eq_ignore_ascii_case("json")
        {
            let field = fmt_cfg.subject_token_field_name.as_deref().ok_or_else(|| {
                StoreError::InvalidResponse {
                    message: "WIF JSON credential_source missing subject_token_field_name"
                        .to_owned(),
                }
            })?;
            let val: serde_json::Value =
                serde_json::from_str(&raw_body).map_err(|err| StoreError::InvalidResponse {
                    message: format!("invalid WIF subject token JSON: {err}"),
                })?;
            let extracted = val
                .get(field)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| StoreError::InvalidResponse {
                    message: format!("WIF subject token JSON missing string field `{field}`"),
                })?;
            return Ok(extracted.trim().to_owned());
        }

        let trimmed = raw_body.trim().to_owned();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidResponse {
                message: "WIF subject token is empty".to_owned(),
            });
        }
        Ok(trimmed)
    }

    async fn fetch_fresh_token(&self) -> Result<CachedToken, StoreError> {
        match &self.mode {
            AdcMode::AuthorizedUser {
                client_id,
                client_secret,
                refresh_token,
                token_uri,
            } => {
                let form = [
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id.as_str()),
                    ("client_secret", client_secret.as_str()),
                    ("refresh_token", refresh_token.as_str()),
                ];
                let resp = self
                    .client
                    .post(token_uri)
                    .form(&form)
                    .send()
                    .await
                    .map_err(|err| StoreError::Http {
                        status: err.status().map(|s| s.as_u16()),
                        message: format!("ADC authorized_user token refresh failed: {err}"),
                    })?;
                if !resp.status().is_success() {
                    return Err(StoreError::Http {
                        status: Some(resp.status().as_u16()),
                        message: format!(
                            "ADC authorized_user token endpoint returned HTTP {}",
                            resp.status()
                        ),
                    });
                }
                let parsed: OAuthTokenResponse =
                    resp.json()
                        .await
                        .map_err(|err| StoreError::InvalidResponse {
                            message: format!("invalid ADC authorized_user token JSON: {err}"),
                        })?;
                let fetched_at = self.clock.realtime_secs();
                Ok(CachedToken {
                    access_token: parsed.access_token,
                    expires_at: fetched_at.saturating_add(parsed.expires_in),
                })
            }
            AdcMode::ExternalAccount {
                audience,
                subject_token_type,
                token_url,
                impersonation_url,
                source,
            } => {
                let mut subject_token = self.read_wif_subject_token(source).await?;
                let sts_scope = if impersonation_url.is_some() {
                    "https://www.googleapis.com/auth/iam"
                } else {
                    self.scope.as_str()
                };
                let sts_body = serde_json::json!({
                    "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "audience": audience,
                    "scope": sts_scope,
                    "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                    "subjectToken": subject_token,
                    "subjectTokenType": subject_token_type,
                });
                subject_token.zeroize();

                let sts_resp = self
                    .client
                    .post(token_url)
                    .json(&sts_body)
                    .send()
                    .await
                    .map_err(|err| StoreError::Http {
                        status: err.status().map(|s| s.as_u16()),
                        message: format!("WIF STS token exchange failed: {err}"),
                    })?;
                if !sts_resp.status().is_success() {
                    return Err(StoreError::Http {
                        status: Some(sts_resp.status().as_u16()),
                        message: format!("WIF STS endpoint returned HTTP {}", sts_resp.status()),
                    });
                }
                let sts_parsed: OAuthTokenResponse =
                    sts_resp
                        .json()
                        .await
                        .map_err(|err| StoreError::InvalidResponse {
                            message: format!("invalid WIF STS token JSON: {err}"),
                        })?;

                if let Some(imp_url) = impersonation_url {
                    let mut sts_tok = sts_parsed.access_token;
                    let imp_body = serde_json::json!({
                        "scope": [self.scope.as_str()],
                    });
                    let imp_resp = self
                        .client
                        .post(imp_url)
                        .header(AUTHORIZATION, format!("Bearer {sts_tok}"))
                        .json(&imp_body)
                        .send()
                        .await
                        .map_err(|err| StoreError::Http {
                            status: err.status().map(|s| s.as_u16()),
                            message: format!("WIF IAM impersonation request failed: {err}"),
                        })?;
                    sts_tok.zeroize();

                    if !imp_resp.status().is_success() {
                        return Err(StoreError::Http {
                            status: Some(imp_resp.status().as_u16()),
                            message: format!(
                                "WIF IAM impersonation returned HTTP {}",
                                imp_resp.status()
                            ),
                        });
                    }
                    let imp: ImpersonationResponse =
                        imp_resp
                            .json()
                            .await
                            .map_err(|err| StoreError::InvalidResponse {
                                message: format!("invalid WIF impersonation JSON: {err}"),
                            })?;
                    let fetched_at = self.clock.realtime_secs();
                    let expires_at = imp
                        .expire_time
                        .as_deref()
                        .and_then(parse_rfc3339_secs)
                        .unwrap_or_else(|| fetched_at.saturating_add(3600));
                    Ok(CachedToken {
                        access_token: imp.access_token,
                        expires_at,
                    })
                } else {
                    let fetched_at = self.clock.realtime_secs();
                    Ok(CachedToken {
                        access_token: sts_parsed.access_token,
                        expires_at: fetched_at.saturating_add(sts_parsed.expires_in),
                    })
                }
            }
        }
    }
}

#[async_trait]
impl GcsTokenSource for AdcTokenSource {
    async fn access_token(&self) -> Result<String, StoreError> {
        let now = self.clock.realtime_secs();
        let mut guard = self.cache.lock().await;
        if let Some(ref cached) = *guard
            && now.saturating_add(TOKEN_REFRESH_MARGIN_SECS) < cached.expires_at
        {
            return Ok(cached.access_token.clone());
        }

        let fresh = self.fetch_fresh_token().await?;
        let token = fresh.access_token.clone();
        *guard = Some(fresh);
        Ok(token)
    }
}

/// Resolves the default keyless GCS token provider chain:
///
/// 1. `GOOGLE_OAUTH_ACCESS_TOKEN` environment variable (static bearer token).
/// 2. `GOOGLE_APPLICATION_CREDENTIALS` JSON file (`external_account` WIF or `authorized_user`).
/// 3. GCE Instance Metadata Server (`http://metadata.google.internal`).
///
/// # Errors
///
/// Returns [`StoreError`] if `GOOGLE_APPLICATION_CREDENTIALS` is set but cannot
/// be read or parsed.
pub fn default_gcs_token_source(
    client: Client,
    clock: Arc<dyn Clock>,
) -> Result<Arc<dyn GcsTokenSource>, StoreError> {
    if let Ok(tok) = std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN")
        && !tok.trim().is_empty()
    {
        return Ok(Arc::new(StaticGcsTokenSource::new(tok.trim().to_owned())));
    }
    if let Ok(adc_path) = std::env::var("GOOGLE_APPLICATION_CREDENTIALS")
        && !adc_path.trim().is_empty()
    {
        return Ok(Arc::new(AdcTokenSource::from_file(
            adc_path, client, clock,
        )?));
    }
    Ok(Arc::new(GceMetadataTokenSource::new(client, clock)))
}

/// Configuration for constructing a native [`GcsJsonStore`].
#[derive(Debug, Clone)]
pub struct GcsJsonConfig {
    /// Target GCS bucket name.
    pub bucket: String,
    /// Optional logical key prefix prepended to every object key.
    pub prefix: String,
    /// GCS JSON API base endpoint (defaults to [`GCS_JSON_ENDPOINT`]).
    pub endpoint_url: String,
    /// Chunk size for resumable `create_stream` uploads (rounded to a positive
    /// multiple of [`GCS_RESUMABLE_QUANTUM_BYTES`] = 256 KiB).
    pub resumable_chunk_bytes: usize,
}

impl GcsJsonConfig {
    /// Creates a [`GcsJsonConfig`] targeting `bucket` and optional `prefix` at
    /// [`GCS_JSON_ENDPOINT`].
    #[must_use]
    pub fn new(bucket: impl Into<String>, prefix: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            prefix: prefix.into(),
            endpoint_url: GCS_JSON_ENDPOINT.to_owned(),
            resumable_chunk_bytes: DEFAULT_GCS_RESUMABLE_CHUNK_BYTES,
        }
    }

    /// Overrides the GCS JSON API endpoint URL (for emulators or loopback tests).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint_url: impl Into<String>) -> Self {
        self.endpoint_url = endpoint_url.into();
        self
    }

    /// Overrides the resumable upload chunk size (clamped to a positive
    /// multiple of 256 KiB).
    #[must_use]
    pub fn with_resumable_chunk_bytes(mut self, chunk_bytes: usize) -> Self {
        let quantum = GCS_RESUMABLE_QUANTUM_BYTES;
        let aligned = (chunk_bytes.max(quantum) / quantum) * quantum;
        self.resumable_chunk_bytes = aligned;
        self
    }
}

/// Native Google Cloud Storage JSON API [`ObjectStore`] implementation.
#[derive(Clone)]
pub struct GcsJsonStore {
    client: Client,
    bucket: String,
    prefix: String,
    endpoint: String,
    resumable_chunk_bytes: usize,
    tokens: Arc<dyn GcsTokenSource>,
}

impl fmt::Debug for GcsJsonStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsJsonStore")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("endpoint", &self.endpoint)
            .field("resumable_chunk_bytes", &self.resumable_chunk_bytes)
            .finish()
    }
}

#[derive(Deserialize)]
struct GcsObjectMetadata {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    generation: Option<String>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    size: Option<String>,
    #[serde(rename = "timeCreated", default)]
    time_created: Option<String>,
    #[serde(default)]
    updated: Option<String>,
}

#[derive(Deserialize)]
struct GcsListResponse {
    #[serde(default)]
    items: Vec<GcsObjectMetadata>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

impl GcsJsonStore {
    /// Builds a redirect-disabled [`reqwest::Client`] with standard timeouts
    /// for GCS JSON API communication.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Http`] if building the HTTP client fails.
    pub fn build_http_client() -> Result<Client, StoreError> {
        Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|err| StoreError::Http {
                status: None,
                message: format!("failed to build GCS HTTP client: {err}"),
            })
    }

    /// Creates a [`GcsJsonStore`] with an explicit [`GcsTokenSource`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Http`] if building the HTTP client fails.
    pub fn new(config: GcsJsonConfig, tokens: Arc<dyn GcsTokenSource>) -> Result<Self, StoreError> {
        let client = Self::build_http_client()?;
        Ok(Self::with_client(client, config, tokens))
    }

    /// Creates a [`GcsJsonStore`] using the default ADC / WIF / GCE metadata
    /// token provider chain.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if building the HTTP client or loading ADC fails.
    pub fn with_default_auth(config: GcsJsonConfig) -> Result<Self, StoreError> {
        let client = Self::build_http_client()?;
        let tokens = default_gcs_token_source(client.clone(), Arc::new(SystemClock::new()))?;
        Ok(Self::with_client(client, config, tokens))
    }

    /// Creates a [`GcsJsonStore`] wrapping an existing [`reqwest::Client`].
    #[must_use]
    pub fn with_client(
        client: Client,
        config: GcsJsonConfig,
        tokens: Arc<dyn GcsTokenSource>,
    ) -> Self {
        let mut prefix = config.prefix;
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        let quantum = GCS_RESUMABLE_QUANTUM_BYTES;
        let resumable_chunk_bytes = (config.resumable_chunk_bytes.max(quantum) / quantum) * quantum;
        Self {
            client,
            bucket: config.bucket,
            prefix,
            endpoint: config.endpoint_url.trim_end_matches('/').to_owned(),
            resumable_chunk_bytes,
            tokens,
        }
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}{key}", self.prefix)
        }
    }

    fn strip_prefix<'a>(&self, full_key: &'a str) -> Option<&'a str> {
        if self.prefix.is_empty() {
            Some(full_key)
        } else {
            full_key.strip_prefix(&self.prefix)
        }
    }

    fn object_url(&self, full_key: &str) -> String {
        format!(
            "{}/storage/v1/b/{}/o/{}",
            self.endpoint,
            pct_encode_segment(&self.bucket),
            pct_encode_segment(full_key)
        )
    }

    fn upload_url(&self, full_key: &str, upload_type: &str, if_gen_match: &str) -> String {
        format!(
            "{}/upload/storage/v1/b/{}/o?uploadType={upload_type}&name={}&ifGenerationMatch={if_gen_match}",
            self.endpoint,
            pct_encode_segment(&self.bucket),
            pct_encode_segment(full_key),
        )
    }

    async fn bearer_header(&self) -> Result<String, StoreError> {
        let tok = self.tokens.access_token().await?;
        Ok(format!("Bearer {tok}"))
    }

    fn require_store_now(headers: &reqwest::header::HeaderMap) -> Result<u64, StoreError> {
        let raw = headers
            .get(DATE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| StoreError::InvalidTimestamp {
                header: "<missing Date header>".to_owned(),
            })?;
        parse_http_date(raw).ok_or_else(|| StoreError::InvalidTimestamp {
            header: raw.to_owned(),
        })
    }

    fn extract_generation(
        headers: &reqwest::header::HeaderMap,
        meta_gen: Option<&str>,
        meta_etag: Option<&str>,
        op: &'static str,
    ) -> Result<String, StoreError> {
        if let Some(g) = meta_gen.filter(|s| !s.is_empty()) {
            return Ok(g.to_owned());
        }
        if let Some(g) = headers
            .get("x-goog-generation")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            return Ok(g.to_owned());
        }
        if let Some(etag) = meta_etag.filter(|s| !s.is_empty()) {
            return Ok(etag.to_owned());
        }
        if let Some(etag) = headers
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            return Ok(etag.to_owned());
        }
        Err(StoreError::InvalidResponse {
            message: format!("GCS `{op}` response missing x-goog-generation / ETag"),
        })
    }
}

fn valid_positive_generation(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && !trimmed.starts_with('0')
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed.parse::<u64>().is_ok_and(|g| g > 0)
    {
        Some(trimmed)
    } else {
        None
    }
}

fn pct_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Pure-Rust RFC 3339 UTC timestamp parser (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into
/// Unix epoch seconds (used for GCS JSON `timeCreated` / `updated` / `expireTime`).
#[must_use]
pub fn parse_rfc3339_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let (date_part, time_part_raw) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: u32 = d_it.next()?.parse().ok()?;
    let day: u32 = d_it.next()?.parse().ok()?;
    if d_it.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let time_no_z = time_part_raw
        .strip_suffix('Z')
        .or_else(|| time_part_raw.strip_suffix('z'))?;
    let hms = time_no_z.split('.').next()?;
    let mut t_it = hms.split(':');
    let hour: u64 = t_it.next()?.parse().ok()?;
    let minute: u64 = t_it.next()?.parse().ok()?;
    let second: u64 = t_it.next()?.parse().ok()?;
    if t_it.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second.min(59))?;
    Some(secs)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<u64> {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + i64::try_from(doe).ok()? - 719_468;
    u64::try_from(days).ok()
}

#[async_trait]
impl ObjectStore for GcsJsonStore {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let Some((head, mut stream)) = self.get_stream(key).await? else {
            return Ok(None);
        };
        let cap = usize::try_from(head.size).unwrap_or(0).min(4 * 1024 * 1024);
        let mut buf = BytesMut::with_capacity(cap);
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk?);
        }
        Ok(Some(GetResult {
            value: buf.freeze(),
            etag: head.etag,
            created: head.created,
            modified: head.modified,
            store_now: head.store_now,
        }))
    }

    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        let full_key = self.full_key(key);
        let url = format!("{}?alt=media", self.object_url(&full_key));
        let auth = self.bearer_header().await?;

        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS GET media `{key}` failed: {err}"),
            })?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(resp.status().as_u16()),
                message: format!("GCS GET media `{key}` returned HTTP {}", resp.status()),
            });
        }

        let headers = resp.headers();
        let store_now = Self::require_store_now(headers)?;
        let etag = Self::extract_generation(headers, None, None, "GET(media)")?;
        let size = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let modified = headers
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date)
            .unwrap_or(store_now);
        let head = HeadResult {
            size,
            etag,
            created: modified,
            modified,
            store_now,
        };
        let stream = resp.bytes_stream().map_err(|err| StoreError::Http {
            status: err.status().map(|s| s.as_u16()),
            message: format!("GCS GET media stream failed: {err}"),
        });
        Ok(Some((head, Box::pin(stream))))
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let Some(mut stream) = self.get_range_stream(key, offset, len).await? else {
            return Ok(None);
        };
        let cap = usize::try_from(len).unwrap_or(0).min(4 * 1024 * 1024);
        let mut buf = BytesMut::with_capacity(cap);
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk?);
        }
        Ok(Some(buf.freeze()))
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        if len == 0 {
            return Ok(self
                .head(key)
                .await?
                .map(|_| Box::pin(futures_util::stream::empty()) as ByteStream));
        }
        let end = offset.saturating_add(len.saturating_sub(1));
        let full_key = self.full_key(key);
        let url = format!("{}?alt=media", self.object_url(&full_key));
        let auth = self.bearer_header().await?;

        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, auth)
            .header(RANGE, format!("bytes={offset}-{end}"))
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS ranged GET `{key}` failed: {err}"),
            })?;

        if resp.status() == StatusCode::NOT_FOUND
            || resp.status() == StatusCode::RANGE_NOT_SATISFIABLE
        {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(resp.status().as_u16()),
                message: format!("GCS ranged GET `{key}` returned HTTP {}", resp.status()),
            });
        }

        let stream = resp.bytes_stream().map_err(|err| StoreError::Http {
            status: err.status().map(|s| s.as_u16()),
            message: format!("GCS ranged GET stream failed: {err}"),
        });
        Ok(Some(Box::pin(stream)))
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let full_key = self.full_key(key);
        let url = self.object_url(&full_key);
        let auth = self.bearer_header().await?;

        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS GET metadata `{key}` failed: {err}"),
            })?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(resp.status().as_u16()),
                message: format!("GCS GET metadata `{key}` returned HTTP {}", resp.status()),
            });
        }

        let headers = resp.headers().clone();
        let store_now = Self::require_store_now(&headers)?;
        let meta: GcsObjectMetadata =
            resp.json()
                .await
                .map_err(|err| StoreError::InvalidResponse {
                    message: format!("invalid GCS metadata JSON for `{key}`: {err}"),
                })?;
        let etag = Self::extract_generation(
            &headers,
            meta.generation.as_deref(),
            meta.etag.as_deref(),
            "head",
        )?;
        let size = meta
            .size
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let modified = meta
            .updated
            .as_deref()
            .and_then(parse_rfc3339_secs)
            .unwrap_or(store_now);
        let created = meta
            .time_created
            .as_deref()
            .and_then(parse_rfc3339_secs)
            .unwrap_or(modified);

        Ok(Some(HeadResult {
            size,
            etag,
            created,
            modified,
            store_now,
        }))
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let full_key = self.full_key(key);
        let url = self.upload_url(&full_key, "media", "0");
        let auth = self.bearer_header().await?;

        let resp = self
            .client
            .post(&url)
            .header(AUTHORIZATION, auth)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(value)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS create `{key}` failed: {err}"),
            })?;

        if resp.status() == StatusCode::PRECONDITION_FAILED || resp.status() == StatusCode::CONFLICT
        {
            return Ok(CreateOutcome::Taken);
        }
        if !resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(resp.status().as_u16()),
                message: format!("GCS create `{key}` returned HTTP {}", resp.status()),
            });
        }

        let headers = resp.headers().clone();
        let store_now = Self::require_store_now(&headers)?;
        let body = resp.bytes().await.map_err(|err| StoreError::Http {
            status: err.status().map(|s| s.as_u16()),
            message: format!("GCS create `{key}` response read failed: {err}"),
        })?;
        let parsed: Option<GcsObjectMetadata> = serde_json::from_slice(&body).ok();
        let etag = Self::extract_generation(
            &headers,
            parsed.as_ref().and_then(|m| m.generation.as_deref()),
            parsed.as_ref().and_then(|m| m.etag.as_deref()),
            "create",
        )?;
        Ok(CreateOutcome::Created { etag, store_now })
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        mut body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        let full_key = self.full_key(key);
        let init_url = self.upload_url(&full_key, "resumable", "0");
        let auth = self.bearer_header().await?;

        let init_resp = self
            .client
            .post(&init_url)
            .header(AUTHORIZATION, auth)
            .header("X-Upload-Content-Type", "application/octet-stream")
            .header("X-Upload-Content-Length", content_len.to_string())
            .header(CONTENT_LENGTH, "0")
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS resumable upload init `{key}` failed: {err}"),
            })?;

        if init_resp.status() == StatusCode::PRECONDITION_FAILED
            || init_resp.status() == StatusCode::CONFLICT
        {
            return Ok(CreateOutcome::Taken);
        }
        if !init_resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(init_resp.status().as_u16()),
                message: format!(
                    "GCS resumable init `{key}` returned HTTP {}",
                    init_resp.status()
                ),
            });
        }

        let session_uri = init_resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| StoreError::InvalidResponse {
                message: format!("GCS resumable init `{key}` missing Location session URI"),
            })?
            .to_owned();

        // Handle 0-byte objects with a single `Content-Range: bytes */0` PUT.
        if content_len == 0 {
            if let Some(chunk) = body.next().await
                && !chunk?.is_empty()
            {
                return Err(StoreError::InvalidResponse {
                    message: "create_stream body exceeded declared content_len (0)".to_owned(),
                });
            }
            let put_resp = self
                .client
                .put(&session_uri)
                .header(CONTENT_RANGE, "bytes */0")
                .header(CONTENT_LENGTH, "0")
                .send()
                .await
                .map_err(|err| StoreError::Http {
                    status: err.status().map(|s| s.as_u16()),
                    message: format!("GCS resumable 0-byte PUT `{key}` failed: {err}"),
                })?;
            return finalize_resumable_response(put_resp, key).await;
        }

        let chunk_size = self.resumable_chunk_bytes;
        let mut pending = BytesMut::with_capacity(chunk_size);
        let mut offset = 0u64;

        while let Some(part) = body.next().await {
            let part = part?;
            let projected = offset
                .checked_add(pending.len() as u64)
                .and_then(|v| v.checked_add(part.len() as u64))
                .ok_or_else(|| StoreError::InvalidResponse {
                    message: "GCS resumable stream length overflow".to_owned(),
                })?;
            if projected > content_len {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "GCS create_stream body exceeded declared content_len ({content_len})"
                    ),
                });
            }
            pending.extend_from_slice(&part);

            // Flush full quantum-aligned chunks as long as more bytes remain after them
            // (or if this exact chunk reaches `content_len`).
            while pending.len() >= chunk_size {
                let piece = pending.split_to(chunk_size).freeze();
                let piece_len = piece.len() as u64;
                let end = offset + piece_len - 1;
                let is_final = offset + piece_len == content_len;
                let range_hdr = format!("bytes {offset}-{end}/{content_len}");

                let resp = self
                    .client
                    .put(&session_uri)
                    .header(CONTENT_RANGE, range_hdr)
                    .body(piece)
                    .send()
                    .await
                    .map_err(|err| StoreError::Http {
                        status: err.status().map(|s| s.as_u16()),
                        message: format!("GCS resumable chunk PUT `{key}` failed: {err}"),
                    })?;

                offset += piece_len;
                if is_final {
                    return finalize_resumable_response(resp, key).await;
                }
                if resp.status() == StatusCode::PRECONDITION_FAILED
                    || resp.status() == StatusCode::CONFLICT
                {
                    return Ok(CreateOutcome::Taken);
                }
                if resp.status().as_u16() != 308 && !resp.status().is_success() {
                    return Err(StoreError::Http {
                        status: Some(resp.status().as_u16()),
                        message: format!(
                            "GCS resumable intermediate chunk `{key}` returned HTTP {}",
                            resp.status()
                        ),
                    });
                }
            }
        }

        let remaining_total = offset.saturating_add(pending.len() as u64);
        if remaining_total != content_len {
            return Err(StoreError::InvalidResponse {
                message: format!(
                    "GCS create_stream received {remaining_total} bytes, expected {content_len}"
                ),
            });
        }

        let piece = pending.freeze();
        let end = offset + (piece.len() as u64) - 1;
        let range_hdr = format!("bytes {offset}-{end}/{content_len}");
        let resp = self
            .client
            .put(&session_uri)
            .header(CONTENT_RANGE, range_hdr)
            .body(piece)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS resumable final PUT `{key}` failed: {err}"),
            })?;
        finalize_resumable_response(resp, key).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let Some(expected_gen) = valid_positive_generation(expected_etag) else {
            return Ok(SwapOutcome::Mismatch);
        };
        let full_key = self.full_key(key);
        let url = self.upload_url(&full_key, "media", expected_gen);
        let auth = self.bearer_header().await?;

        let resp = self
            .client
            .post(&url)
            .header(AUTHORIZATION, auth)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(value)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS swap `{key}` failed: {err}"),
            })?;

        if resp.status() == StatusCode::PRECONDITION_FAILED
            || resp.status() == StatusCode::CONFLICT
            || resp.status() == StatusCode::NOT_FOUND
        {
            return Ok(SwapOutcome::Mismatch);
        }
        if !resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(resp.status().as_u16()),
                message: format!("GCS swap `{key}` returned HTTP {}", resp.status()),
            });
        }

        let headers = resp.headers().clone();
        let store_now = Self::require_store_now(&headers)?;
        let body = resp.bytes().await.map_err(|err| StoreError::Http {
            status: err.status().map(|s| s.as_u16()),
            message: format!("GCS swap `{key}` response read failed: {err}"),
        })?;
        let parsed: Option<GcsObjectMetadata> = serde_json::from_slice(&body).ok();
        let etag = Self::extract_generation(
            &headers,
            parsed.as_ref().and_then(|m| m.generation.as_deref()),
            parsed.as_ref().and_then(|m| m.etag.as_deref()),
            "swap",
        )?;
        Ok(SwapOutcome::Swapped { etag, store_now })
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let full_key = self.full_key(key);
        let url = self.object_url(&full_key);
        let auth = self.bearer_header().await?;

        let resp = self
            .client
            .delete(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS DELETE `{key}` failed: {err}"),
            })?;

        if resp.status() == StatusCode::NOT_FOUND || resp.status().is_success() {
            return Self::require_store_now(resp.headers());
        }
        Err(StoreError::Http {
            status: Some(resp.status().as_u16()),
            message: format!("GCS DELETE `{key}` returned HTTP {}", resp.status()),
        })
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, StoreError> {
        let full_prefix = self.full_key(prefix);
        let limit = max_keys.clamp(1, 1000);
        let mut url = format!(
            "{}/storage/v1/b/{}/o?prefix={}&maxResults={limit}",
            self.endpoint,
            pct_encode_segment(&self.bucket),
            pct_encode_segment(&full_prefix),
        );
        if let Some(tok) = cursor {
            url.push_str("&pageToken=");
            url.push_str(&pct_encode_segment(tok));
        }

        let auth = self.bearer_header().await?;
        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| StoreError::Http {
                status: err.status().map(|s| s.as_u16()),
                message: format!("GCS list `{prefix}` failed: {err}"),
            })?;

        if !resp.status().is_success() {
            return Err(StoreError::Http {
                status: Some(resp.status().as_u16()),
                message: format!("GCS list `{prefix}` returned HTTP {}", resp.status()),
            });
        }

        let store_now = Self::require_store_now(resp.headers()).unwrap_or(0);
        let parsed: GcsListResponse =
            resp.json()
                .await
                .map_err(|err| StoreError::InvalidResponse {
                    message: format!("invalid GCS list JSON for `{prefix}`: {err}"),
                })?;

        let mut entries = Vec::with_capacity(parsed.items.len());
        for item in parsed.items {
            if let Some(raw_name) = item.name
                && let Some(logical) = self.strip_prefix(&raw_name)
            {
                let size = item
                    .size
                    .as_deref()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let modified = item
                    .updated
                    .as_deref()
                    .and_then(parse_rfc3339_secs)
                    .unwrap_or(store_now);
                entries.push(ListEntry {
                    key: logical.to_owned(),
                    size,
                    modified,
                });
            }
        }
        entries.sort();

        Ok(ListPage {
            entries,
            next_cursor: parsed.next_page_token.filter(|t| !t.is_empty()),
        })
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen: BTreeSet<String> = BTreeSet::new();

        loop {
            let page = self
                .list_prefix_page(prefix, cursor.as_deref(), 1000)
                .await?;
            all.extend(page.entries);
            match page.next_cursor {
                Some(next) => {
                    if !seen.insert(next.clone()) {
                        return Err(StoreError::InvalidResponse {
                            message: "GCS list_prefix repeated pageToken".to_owned(),
                        });
                    }
                    cursor = Some(next);
                }
                None => break,
            }
        }

        all.sort();
        Ok(all)
    }
}

async fn finalize_resumable_response(
    resp: reqwest::Response,
    key: &str,
) -> Result<CreateOutcome, StoreError> {
    if resp.status() == StatusCode::PRECONDITION_FAILED || resp.status() == StatusCode::CONFLICT {
        return Ok(CreateOutcome::Taken);
    }
    if !resp.status().is_success() {
        return Err(StoreError::Http {
            status: Some(resp.status().as_u16()),
            message: format!(
                "GCS resumable upload `{key}` returned HTTP {}",
                resp.status()
            ),
        });
    }
    let headers = resp.headers().clone();
    let store_now = GcsJsonStore::require_store_now(&headers)?;
    let body = resp.bytes().await.map_err(|err| StoreError::Http {
        status: err.status().map(|s| s.as_u16()),
        message: format!("GCS resumable `{key}` response read failed: {err}"),
    })?;
    let parsed: Option<GcsObjectMetadata> = serde_json::from_slice(&body).ok();
    let etag = GcsJsonStore::extract_generation(
        &headers,
        parsed.as_ref().and_then(|m| m.generation.as_deref()),
        parsed.as_ref().and_then(|m| m.etag.as_deref()),
        "create_stream",
    )?;
    Ok(CreateOutcome::Created { etag, store_now })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::clock::ManualClock;
    use crate::http_date::format_http_date;
    use crate::model::OpenMode;
    use crate::probe::{probe_create_only, probe_create_swap, probe_store};

    struct MockObj {
        data: Vec<u8>,
        generation: u64,
        updated: u64,
    }

    struct MockResumable {
        name: String,
        if_gen_match: u64,
        buf: Vec<u8>,
    }

    struct MockGcsState {
        objects: BTreeMap<String, MockObj>,
        sessions: BTreeMap<String, MockResumable>,
        next_gen: u64,
        now: u64,
        token_hits: u64,
        required_bearer: String,
    }

    fn pct_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn parse_query(q: &str) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(pct_decode(k), pct_decode(v));
            }
        }
        map
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, BTreeMap<String, String>, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = std::str::from_utf8(&buf[..header_end]).ok()?;
        let mut lines = head.split("\r\n");
        let first = lines.next()?;
        let mut first_parts = first.split_whitespace();
        let method = first_parts.next()?.to_owned();
        let target = first_parts.next()?.to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some((method, target, headers, body))
    }

    async fn write_http_response(
        stream: &mut tokio::net::TcpStream,
        status: u16,
        reason: &str,
        extra_headers: &[(&str, String)],
        body: &[u8],
    ) {
        let mut resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            resp.push_str(k);
            resp.push_str(": ");
            resp.push_str(v);
            resp.push_str("\r\n");
        }
        resp.push_str("\r\n");
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
    }

    async fn spawn_mock_gcs(
        required_bearer: &str,
    ) -> (
        String,
        Arc<Mutex<MockGcsState>>,
        tokio::task::JoinHandle<()>,
    ) {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind mock gcs");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let base_url = format!("http://{addr}");
        let state = Arc::new(Mutex::new(MockGcsState {
            objects: BTreeMap::new(),
            sessions: BTreeMap::new(),
            next_gen: 100,
            now: 1_700_000_000,
            token_hits: 0,
            required_bearer: required_bearer.to_owned(),
        }));
        let state_cl = Arc::clone(&state);
        let base_cl = base_url.clone();
        let next_session = Arc::new(AtomicU64::new(1));

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&state_cl);
                let base = base_cl.clone();
                let next_sess = Arc::clone(&next_session);
                tokio::spawn(async move {
                    let Some((method, target, headers, body)) =
                        read_http_request(&mut stream).await
                    else {
                        return;
                    };
                    let (path, query_str) = target.split_once('?').unwrap_or((&target, ""));
                    let query = parse_query(query_str);

                    // GCE Metadata / OAuth2 / WIF STS / IAM mock routes.
                    if path.starts_with("/computeMetadata/") {
                        if headers.get("metadata-flavor").map(String::as_str) != Some("Google") {
                            write_http_response(&mut stream, 403, "Forbidden", &[], b"no flavor")
                                .await;
                            return;
                        }
                        let mut st = state.lock().await;
                        st.token_hits += 1;
                        let hit = st.token_hits;
                        let json = format!(
                            r#"{{"access_token":"gce-tok-{hit}","expires_in":120,"token_type":"Bearer"}}"#
                        );
                        write_http_response(&mut stream, 200, "OK", &[], json.as_bytes()).await;
                        return;
                    }
                    if path == "/oauth2/token" {
                        let json = r#"{"access_token":"adc-user-tok","expires_in":3600}"#;
                        write_http_response(&mut stream, 200, "OK", &[], json.as_bytes()).await;
                        return;
                    }
                    if path == "/sts/token" {
                        let json = r#"{"access_token":"sts-federated-tok","expires_in":600}"#;
                        write_http_response(&mut stream, 200, "OK", &[], json.as_bytes()).await;
                        return;
                    }
                    if path == "/iam/impersonate" {
                        if headers.get("authorization").map(String::as_str)
                            != Some("Bearer sts-federated-tok")
                        {
                            write_http_response(
                                &mut stream,
                                401,
                                "Unauthorized",
                                &[],
                                b"bad sts token",
                            )
                            .await;
                            return;
                        }
                        let json = r#"{"accessToken":"impersonated-sa-tok","expireTime":"2030-01-01T00:00:00Z"}"#;
                        write_http_response(&mut stream, 200, "OK", &[], json.as_bytes()).await;
                        return;
                    }

                    // Resumable upload session PUT does not require Authorization in GCS protocol.
                    if method == "PUT"
                        && let Some(sid) = path.strip_prefix("/resumable/")
                    {
                        let mut st = state.lock().await;
                        let date = format_http_date(st.now);
                        let Some(sess) = st.sessions.get_mut(sid) else {
                            write_http_response(
                                &mut stream,
                                404,
                                "Not Found",
                                &[("Date", date)],
                                b"no session",
                            )
                            .await;
                            return;
                        };
                        let cr = headers.get("content-range").cloned().unwrap_or_default();
                        let is_final = if cr == "bytes */0" {
                            true
                        } else if let Some(rest) = cr.strip_prefix("bytes ")
                            && let Some((span, total_s)) = rest.split_once('/')
                            && let Some((_, end_s)) = span.split_once('-')
                            && let (Ok(end), Ok(total)) =
                                (end_s.parse::<u64>(), total_s.parse::<u64>())
                        {
                            sess.buf.extend_from_slice(&body);
                            end + 1 == total
                        } else {
                            sess.buf.extend_from_slice(&body);
                            true
                        };

                        if !is_final {
                            write_http_response(
                                &mut stream,
                                308,
                                "Resume Incomplete",
                                &[("Date", date)],
                                b"",
                            )
                            .await;
                            return;
                        }

                        let Some(done) = st.sessions.remove(sid) else {
                            return;
                        };
                        let exists = st.objects.contains_key(&done.name);
                        if done.if_gen_match == 0 && exists {
                            write_http_response(
                                &mut stream,
                                412,
                                "Precondition Failed",
                                &[("Date", date)],
                                b"exists",
                            )
                            .await;
                            return;
                        }
                        st.next_gen += 1;
                        let gen_num = st.next_gen;
                        let len = done.buf.len();
                        let now = st.now;
                        st.objects.insert(
                            done.name.clone(),
                            MockObj {
                                data: done.buf,
                                generation: gen_num,
                                updated: now,
                            },
                        );
                        let resp_json = format!(
                            r#"{{"name":"{}","generation":"{gen_num}","size":"{len}"}}"#,
                            done.name
                        );
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            &[("Date", date), ("x-goog-generation", gen_num.to_string())],
                            resp_json.as_bytes(),
                        )
                        .await;
                        return;
                    }

                    // All standard GCS JSON API routes require Bearer auth.
                    let expected_auth = {
                        let st = state.lock().await;
                        format!("Bearer {}", st.required_bearer)
                    };
                    if headers.get("authorization").map(String::as_str) != Some(&expected_auth) {
                        write_http_response(&mut stream, 401, "Unauthorized", &[], b"unauthorized")
                            .await;
                        return;
                    }

                    let mut st = state.lock().await;
                    st.now += 1;
                    let now = st.now;
                    let date = format_http_date(now);

                    // Upload endpoint: POST /upload/storage/v1/b/{bucket}/o
                    if method == "POST" && path == "/upload/storage/v1/b/test-bucket/o" {
                        let name = query.get("name").cloned().unwrap_or_default();
                        let upload_type = query
                            .get("uploadType")
                            .map(String::as_str)
                            .unwrap_or("media");
                        let if_gen: Option<u64> = query
                            .get("ifGenerationMatch")
                            .and_then(|s| s.parse::<u64>().ok());

                        if upload_type == "resumable" {
                            if if_gen == Some(0) && st.objects.contains_key(&name) {
                                write_http_response(
                                    &mut stream,
                                    412,
                                    "Precondition Failed",
                                    &[("Date", date)],
                                    b"exists",
                                )
                                .await;
                                return;
                            }
                            let sid = next_sess.fetch_add(1, Ordering::Relaxed).to_string();
                            st.sessions.insert(
                                sid.clone(),
                                MockResumable {
                                    name,
                                    if_gen_match: if_gen.unwrap_or(0),
                                    buf: Vec::new(),
                                },
                            );
                            let loc = format!("{base}/resumable/{sid}");
                            write_http_response(
                                &mut stream,
                                200,
                                "OK",
                                &[("Date", date), ("Location", loc)],
                                b"",
                            )
                            .await;
                            return;
                        }

                        if let Some(expected) = if_gen {
                            let cur_gen = st.objects.get(&name).map(|o| o.generation).unwrap_or(0);
                            if cur_gen != expected {
                                write_http_response(
                                    &mut stream,
                                    412,
                                    "Precondition Failed",
                                    &[("Date", date)],
                                    b"generation mismatch",
                                )
                                .await;
                                return;
                            }
                        }
                        st.next_gen += 1;
                        let gen_num = st.next_gen;
                        let len = body.len();
                        st.objects.insert(
                            name.clone(),
                            MockObj {
                                data: body,
                                generation: gen_num,
                                updated: now,
                            },
                        );
                        let resp_json = format!(
                            r#"{{"name":"{name}","generation":"{gen_num}","size":"{len}"}}"#
                        );
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            &[("Date", date), ("x-goog-generation", gen_num.to_string())],
                            resp_json.as_bytes(),
                        )
                        .await;
                        return;
                    }

                    // List endpoint: GET /storage/v1/b/test-bucket/o
                    if method == "GET" && path == "/storage/v1/b/test-bucket/o" {
                        let prefix = query.get("prefix").cloned().unwrap_or_default();
                        let max_results = query
                            .get("maxResults")
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(1000);
                        let page_token = query.get("pageToken").cloned();

                        let matching: Vec<(&String, &MockObj)> = st
                            .objects
                            .iter()
                            .filter(|(k, _)| {
                                k.starts_with(&prefix)
                                    && page_token.as_deref().is_none_or(|tok| k.as_str() > tok)
                            })
                            .collect();
                        let has_more = matching.len() > max_results;
                        let slice = &matching[..matching.len().min(max_results)];
                        let next_tok = if has_more {
                            slice.last().map(|(k, _)| (*k).clone())
                        } else {
                            None
                        };
                        let items: Vec<serde_json::Value> = slice
                            .iter()
                            .map(|(k, obj)| {
                                serde_json::json!({
                                    "name": k,
                                    "generation": obj.generation.to_string(),
                                    "size": obj.data.len().to_string(),
                                    "updated": "2023-11-14T22:13:20Z",
                                })
                            })
                            .collect();
                        let mut doc = serde_json::json!({ "items": items });
                        if let Some(tok) = next_tok {
                            doc["nextPageToken"] = serde_json::Value::String(tok);
                        }
                        let payload = serde_json::to_vec(&doc).unwrap_or_default();
                        write_http_response(&mut stream, 200, "OK", &[("Date", date)], &payload)
                            .await;
                        return;
                    }

                    // Object GET / DELETE: /storage/v1/b/test-bucket/o/{encoded}
                    if let Some(raw_obj) = path.strip_prefix("/storage/v1/b/test-bucket/o/") {
                        let name = pct_decode(raw_obj);
                        if method == "DELETE" {
                            let existed = st.objects.remove(&name).is_some();
                            let (code, reason) = if existed {
                                (204, "No Content")
                            } else {
                                (404, "Not Found")
                            };
                            write_http_response(&mut stream, code, reason, &[("Date", date)], b"")
                                .await;
                            return;
                        }
                        if method == "GET" {
                            let Some(obj) = st.objects.get(&name) else {
                                write_http_response(
                                    &mut stream,
                                    404,
                                    "Not Found",
                                    &[("Date", date)],
                                    b"missing",
                                )
                                .await;
                                return;
                            };
                            if query.get("alt").map(String::as_str) == Some("media") {
                                if let Some(rng) = headers.get("range")
                                    && let Some(spec) = rng.strip_prefix("bytes=")
                                    && let Some((s_str, e_str)) = spec.split_once('-')
                                    && let (Ok(start), Ok(end)) =
                                        (s_str.parse::<usize>(), e_str.parse::<usize>())
                                {
                                    if start >= obj.data.len() {
                                        write_http_response(
                                            &mut stream,
                                            416,
                                            "Range Not Satisfiable",
                                            &[("Date", date)],
                                            b"",
                                        )
                                        .await;
                                        return;
                                    }
                                    let clamped_end = end.min(obj.data.len() - 1);
                                    let slice = &obj.data[start..=clamped_end];
                                    write_http_response(
                                        &mut stream,
                                        206,
                                        "Partial Content",
                                        &[
                                            ("Date", date),
                                            ("x-goog-generation", obj.generation.to_string()),
                                        ],
                                        slice,
                                    )
                                    .await;
                                    return;
                                }
                                write_http_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    &[
                                        ("Date", date),
                                        ("x-goog-generation", obj.generation.to_string()),
                                        ("Last-Modified", format_http_date(obj.updated)),
                                    ],
                                    &obj.data,
                                )
                                .await;
                                return;
                            }
                            let meta_json = serde_json::json!({
                                "name": name,
                                "generation": obj.generation.to_string(),
                                "size": obj.data.len().to_string(),
                                "timeCreated": "2023-11-14T22:13:20Z",
                                "updated": "2023-11-14T22:13:20Z",
                            });
                            let payload = serde_json::to_vec(&meta_json).unwrap_or_default();
                            write_http_response(
                                &mut stream,
                                200,
                                "OK",
                                &[
                                    ("Date", date),
                                    ("x-goog-generation", obj.generation.to_string()),
                                ],
                                &payload,
                            )
                            .await;
                            return;
                        }
                    }

                    write_http_response(&mut stream, 404, "Not Found", &[("Date", date)], b"")
                        .await;
                });
            }
        });

        (base_url, state, handle)
    }

    #[tokio::test]
    async fn gcs_json_store_passes_all_probes_streaming_resumable_range_pagination_and_tokens() {
        let (endpoint, state, handle) = spawn_mock_gcs("test-access-token").await;
        let cfg = GcsJsonConfig::new("test-bucket", "tenant-a")
            .with_endpoint(&endpoint)
            .with_resumable_chunk_bytes(GCS_RESUMABLE_QUANTUM_BYTES);
        let tokens = Arc::new(StaticGcsTokenSource::new("test-access-token"));
        let Ok(store) = GcsJsonStore::new(cfg, tokens) else {
            panic!("build GcsJsonStore");
        };

        // 1. All three Terrane capability probes pass!
        assert_eq!(
            probe_create_only(&store, "public/wal/w1/", [0x11; 16])
                .await
                .ok(),
            Some(OpenMode::CreateOnly)
        );
        assert_eq!(
            probe_create_swap(&store, "public/", [0x22; 16]).await.ok(),
            Some(OpenMode::CreateSwap)
        );
        assert_eq!(
            probe_store(&store, [0x33; 16]).await.ok(),
            Some(OpenMode::ReadWrite)
        );

        // 2. Conditional swap refuses invalid generation `"0"`.
        assert_eq!(
            store
                .swap("public/refs/main", "0", Bytes::from_static(b"nope"))
                .await
                .ok(),
            Some(SwapOutcome::Mismatch)
        );

        // 3. Multi-chunk GCS resumable upload (`create_stream`) + range stream + duplicate Taken!
        let big = vec![0x5Bu8; GCS_RESUMABLE_QUANTUM_BYTES * 2 + 1234];
        let parts: Vec<Result<Bytes, StoreError>> = big
            .chunks(65_536)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let Ok(CreateOutcome::Created { etag, .. }) = store
            .create_stream(
                "public/packs/00/resumable.pack",
                big.len() as u64,
                Box::pin(futures_util::stream::iter(parts)),
            )
            .await
        else {
            panic!("resumable create_stream");
        };

        // Duplicate resumable create returns Taken.
        let dup: ByteStream = Box::pin(futures_util::stream::once(async {
            Ok(Bytes::from_static(b"dup"))
        }));
        assert_eq!(
            store
                .create_stream("public/packs/00/resumable.pack", 3, dup)
                .await
                .ok(),
            Some(CreateOutcome::Taken)
        );

        // `head` returns exact size and generation.
        let Ok(Some(head)) = store.head("public/packs/00/resumable.pack").await else {
            panic!("head");
        };
        assert_eq!(head.size, big.len() as u64);
        assert_eq!(head.etag, etag);
        assert_eq!(head.modified, 1_700_000_000);

        // `get_range_stream` reads exact slice; past EOF returns None.
        let Ok(Some(mut rs)) = store
            .get_range_stream("public/packs/00/resumable.pack", 1000, 4096)
            .await
        else {
            panic!("get_range_stream");
        };
        let mut got_range = Vec::new();
        while let Some(c) = rs.next().await {
            let Ok(chunk) = c else {
                panic!("range chunk");
            };
            got_range.extend_from_slice(&chunk);
        }
        assert_eq!(got_range, big[1000..5096]);
        assert!(
            store
                .get_range_stream("public/packs/00/resumable.pack", big.len() as u64 + 10, 16)
                .await
                .ok()
                .is_some_and(|v| v.is_none())
        );

        // 4. Paginated `list_prefix_page`.
        for idx in 0..5 {
            let k = format!("public/items/k{idx:02}");
            assert!(matches!(
                store.create(&k, Bytes::from_static(b"v")).await,
                Ok(CreateOutcome::Created { .. })
            ));
        }
        let Ok(p1) = store.list_prefix_page("public/items/", None, 2).await else {
            panic!("page 1");
        };
        assert_eq!(p1.entries.len(), 2);
        assert!(p1.next_cursor.is_some());
        let Ok(p2) = store
            .list_prefix_page("public/items/", p1.next_cursor.as_deref(), 2)
            .await
        else {
            panic!("page 2");
        };
        assert_eq!(p2.entries.len(), 2);
        assert!(p2.next_cursor.is_some());
        let Ok(p3) = store
            .list_prefix_page("public/items/", p2.next_cursor.as_deref(), 2)
            .await
        else {
            panic!("page 3");
        };
        assert_eq!(p3.entries.len(), 1);
        assert!(p3.next_cursor.is_none());

        // 5. Keyless GCE metadata token caching & refresh on clock advance.
        let Ok(http_client) = GcsJsonStore::build_http_client() else {
            panic!("http client");
        };
        let clock = Arc::new(ManualClock::new(1_000, 100));
        let gce = GceMetadataTokenSource::with_endpoint(
            http_client.clone(),
            &endpoint,
            "default",
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        assert_eq!(gce.access_token().await.ok().as_deref(), Some("gce-tok-1"));
        // Cached before margin (`expires_in = 120`, margin `60` -> valid at +30s).
        clock.advance(30);
        assert_eq!(gce.access_token().await.ok().as_deref(), Some("gce-tok-1"));
        // Refreshes once inside 60s margin (`+40s`, total +70s -> remaining 50s <= 60s).
        clock.advance(40);
        assert_eq!(gce.access_token().await.ok().as_deref(), Some("gce-tok-2"));
        assert_eq!(state.lock().await.token_hits, 2);

        // 6. ADC `authorized_user` and `external_account` (WIF + IAM impersonation).
        let adc_user_json = format!(
            r#"{{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","token_uri":"{endpoint}/oauth2/token"}}"#
        );
        let Ok(adc_user) = AdcTokenSource::from_json(
            &adc_user_json,
            http_client.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ) else {
            panic!("adc_user");
        };
        assert_eq!(
            adc_user.access_token().await.ok().as_deref(),
            Some("adc-user-tok")
        );

        let Ok(tmp) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let subj_file = tmp.path().join("oidc.jwt");
        assert!(std::fs::write(&subj_file, r#"{"id_token":"oidc-jwt-value"}"#).is_ok());
        let wif_json = serde_json::json!({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/gh",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": format!("{endpoint}/sts/token"),
            "service_account_impersonation_url": format!("{endpoint}/iam/impersonate"),
            "credential_source": {
                "file": subj_file.display().to_string(),
                "format": {
                    "type": "json",
                    "subject_token_field_name": "id_token"
                }
            }
        });
        let Ok(wif_src) =
            AdcTokenSource::from_json(&wif_json.to_string(), http_client, clock as Arc<dyn Clock>)
        else {
            panic!("wif_src");
        };
        assert_eq!(
            wif_src.access_token().await.ok().as_deref(),
            Some("impersonated-sa-tok")
        );

        handle.abort();
    }
}
