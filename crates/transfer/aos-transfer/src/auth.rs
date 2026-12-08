//! Per-domain credential store and authentication management.
//!
//! Supports multiple credential types (bearer tokens, basic auth, AWS SigV4,
//! SSH keys, FTP login) with domain pattern matching (exact and wildcard).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::RwLock;

use anyhow::{Context, Result};
use zeroize::Zeroize;

/// Maximum response body accepted from an OAuth2 token refresh endpoint.
const MAX_TOKEN_REFRESH_BODY_BYTES: usize = 64 * 1024;

/// A credential for authenticating to a remote service.
///
/// HTTP-style credentials (`Bearer`, `Basic`, `Header`) are applied as
/// request headers by [`AuthStore::apply`]. Protocol-specific
/// credentials (`AwsSigV4`, `SshKey`, `SshPassword`) are consumed by
/// the S3 and SFTP protocol implementations instead.
///
/// Secret fields are redacted in [`std::fmt::Debug`] output and zeroized when
/// dropped.
#[derive(Clone)]
pub enum Credential {
    /// Bearer token (OAuth2, API key, etc.)
    Bearer {
        /// The token sent as `Authorization: Bearer <token>`.
        token: String,
        /// Optional refresh configuration; enables automatic token
        /// refresh on 401 responses via [`AuthStore::refresh_token`].
        refresh: Option<RefreshConfig>,
    },
    /// HTTP Basic authentication.
    Basic { username: String, password: String },
    /// AWS Signature V4 (for S3-compatible services).
    AwsSigV4 {
        /// AWS region (e.g. `"us-east-1"`) used for signing.
        region: String,
        /// Optional named AWS profile to load credentials from.
        profile: Option<String>,
        /// Optional custom endpoint URL for S3-compatible services
        /// (MinIO, B2, Wasabi). Forces path-style addressing.
        endpoint: Option<String>,
    },
    /// SSH key authentication (for SFTP).
    SshKey {
        /// Path to the private key file. If `None`, only the agent
        /// and default key locations (`~/.ssh/id_ed25519`,
        /// `~/.ssh/id_rsa`) are tried.
        key_path: Option<PathBuf>,
        /// Passphrase for the private key, if encrypted.
        password: Option<String>,
        /// Whether to try the SSH agent (`SSH_AUTH_SOCK`) first.
        use_agent: bool,
    },
    /// SSH password authentication.
    SshPassword { username: String, password: String },
    /// Arbitrary HTTP header, sent as `<name>: <value>`
    /// (e.g. an `X-Api-Key` header).
    Header { name: String, value: String },
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer { refresh, .. } => f
                .debug_struct("Bearer")
                .field("token", &"[REDACTED]")
                .field("refresh", refresh)
                .finish(),
            Self::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::AwsSigV4 {
                region,
                profile,
                endpoint,
            } => f
                .debug_struct("AwsSigV4")
                .field("region", region)
                .field("profile", profile)
                .field("endpoint", endpoint)
                .finish(),
            Self::SshKey {
                key_path,
                password,
                use_agent,
            } => f
                .debug_struct("SshKey")
                .field("key_path", key_path)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .field("use_agent", use_agent)
                .finish(),
            Self::SshPassword { username, .. } => f
                .debug_struct("SshPassword")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Header { name, .. } => f
                .debug_struct("Header")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        match self {
            Self::Bearer { token, .. } => token.zeroize(),
            Self::Basic { password, .. } => password.zeroize(),
            Self::AwsSigV4 { .. } => {}
            Self::SshKey { password, .. } => {
                if let Some(secret) = password {
                    secret.zeroize();
                }
            }
            Self::SshPassword { password, .. } => password.zeroize(),
            Self::Header { value, .. } => value.zeroize(),
        }
    }
}

/// Configuration for token refresh (OAuth2 client_credentials flow).
#[derive(Clone)]
pub struct RefreshConfig {
    /// URL to exchange the provisioning token for an access token.
    pub token_url: String,
    /// The provisioning/refresh token.
    pub provisioning_token: String,
}

impl std::fmt::Debug for RefreshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshConfig")
            .field("token_url", &self.token_url)
            .field("provisioning_token", &"[REDACTED]")
            .finish()
    }
}

impl Drop for RefreshConfig {
    fn drop(&mut self) {
        self.provisioning_token.zeroize();
    }
}

/// A per-domain credential store.
///
/// Credentials are matched by domain pattern:
/// - Origin: `"https://cache.aos.dev"` matches that scheme, host, and port only.
/// - Exact match: `"cache.aos.dev"` matches only `cache.aos.dev`
/// - Wildcard: `"*.aos.dev"` matches `cache.aos.dev`, `api.aos.dev`, etc.
/// - Exact matches take priority over wildcard matches.
pub struct AuthStore {
    credentials: RwLock<BTreeMap<String, Credential>>,
}

impl std::fmt::Debug for AuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let creds = self
            .credentials
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f.debug_struct("AuthStore")
            .field("domains", &creds.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl AuthStore {
    /// Create an empty auth store.
    pub fn new() -> Self {
        Self {
            credentials: RwLock::new(BTreeMap::new()),
        }
    }

    /// Sets credentials for a domain pattern or serialized URL origin.
    ///
    /// Replaces any existing credential registered under the same
    /// pattern. Domain patterns are normalized to ASCII lowercase.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// store.set("cache.aos.dev", Credential::Bearer { token: "...", refresh: None });
    /// store.set("*.s3.amazonaws.com", Credential::AwsSigV4 { region: "us-east-1", profile: None, endpoint: None });
    /// ```
    pub fn set(&self, domain_pattern: &str, credential: Credential) {
        let mut creds = self
            .credentials
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        creds.insert(domain_pattern.to_ascii_lowercase(), credential);
    }

    /// Remove credentials for a domain pattern.
    ///
    /// Returns the removed credential, or `None` if the pattern was
    /// not registered.
    pub fn remove(&self, domain_pattern: &str) -> Option<Credential> {
        let mut creds = self
            .credentials
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        creds.remove(&domain_pattern.to_ascii_lowercase())
    }

    /// Get credentials matching a URL's domain.
    ///
    /// Returns `None` if the URL cannot be parsed or no matching
    /// credentials are found. Exact matches take priority over
    /// wildcard matches; among wildcard matches the longest (most
    /// specific) pattern wins.
    pub fn get(&self, url: &str) -> Option<Credential> {
        let host = extract_host(url)?;
        let creds = self
            .credentials
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Origin credentials never widen to another scheme or listening port.
        let origin = reqwest::Url::parse(url)
            .ok()?
            .origin()
            .ascii_serialization();
        if let Some(credential) = creds.get(&origin) {
            return Some(credential.clone());
        }

        // 1. Try exact match first.
        if let Some(cred) = creds.get(&host) {
            return Some(cred.clone());
        }

        // 2. Try wildcard patterns.
        let mut best_match: Option<(&str, &Credential)> = None;

        for (pattern, cred) in creds.iter() {
            if pattern_matches(pattern, &host) {
                // Prefer more specific patterns (longer pattern = more specific).
                match best_match {
                    None => best_match = Some((pattern, cred)),
                    Some((existing, _)) => {
                        if pattern.len() > existing.len() {
                            best_match = Some((pattern, cred));
                        }
                    }
                }
            }
        }

        best_match.map(|(_, cred)| cred.clone())
    }

    /// Apply credentials to a reqwest request builder.
    ///
    /// This modifies the request in-place to add authentication headers
    /// based on the credential type. Credentials that are not
    /// HTTP-header based (`AwsSigV4`, `SshKey`, `SshPassword`) are
    /// ignored here -- they are consumed by their protocol
    /// implementations. If no credential matches the URL, the builder
    /// is returned unchanged.
    ///
    /// # Errors
    ///
    /// Currently infallible; the `Result` return type is reserved for
    /// credential types that may require asynchronous work (e.g.
    /// request signing) in the future.
    pub async fn apply(
        &self,
        url: &str,
        mut builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder> {
        let Some(cred) = self.get(url) else {
            return Ok(builder);
        };

        match cred {
            Credential::Bearer { ref token, .. } => {
                builder = builder.bearer_auth(token);
            }
            Credential::Basic {
                ref username,
                ref password,
            } => {
                builder = builder.basic_auth(username, Some(password));
            }
            Credential::Header {
                ref name,
                ref value,
            } => {
                builder = builder.header(name.as_str(), value.as_str());
            }
            // AWS SigV4 and SSH credentials are handled by their respective
            // protocol implementations, not by modifying HTTP requests.
            Credential::AwsSigV4 { .. }
            | Credential::SshKey { .. }
            | Credential::SshPassword { .. } => {}
        }

        Ok(builder)
    }

    /// Refresh a bearer token using the refresh config, if available.
    ///
    /// Performs an OAuth2 `client_credentials` exchange: the
    /// provisioning token is POSTed to the configured token URL, and
    /// the returned `access_token` replaces the stored bearer token
    /// for `domain_pattern`.
    ///
    /// Returns `true` if the token was refreshed, `false` if no refresh
    /// config was available.
    ///
    /// # Errors
    ///
    /// Returns an error if the refresh request fails to send, the
    /// server responds with a non-success status, or the response body
    /// is not JSON containing an `access_token` string.
    pub async fn refresh_token(
        &self,
        domain_pattern: &str,
        client: &reqwest::Client,
    ) -> Result<bool> {
        let key = domain_pattern.to_ascii_lowercase();
        let refresh_config = {
            let creds = self
                .credentials
                .read()
                .map_err(|e| anyhow::anyhow!("auth store lock poisoned: {e}"))?;
            match creds.get(&key) {
                Some(Credential::Bearer {
                    refresh: Some(rc),
                    ..
                }) => Some(rc.clone()),
                _ => None,
            }
        };

        let Some(refresh) = refresh_config else {
            return Ok(false);
        };

        let mut resp = client
            .post(&refresh.token_url)
            .bearer_auth(&refresh.provisioning_token)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body("grant_type=client_credentials")
            .send()
            .await
            .context("token refresh request failed")?;

        let status = resp.status();
        let mut raw_body = Vec::new();
        while let Some(chunk) = resp.chunk().await.context("reading token refresh response")? {
            if raw_body.len().saturating_add(chunk.len()) > MAX_TOKEN_REFRESH_BODY_BYTES {
                anyhow::bail!(
                    "token refresh response exceeded {MAX_TOKEN_REFRESH_BODY_BYTES} byte limit"
                );
            }
            raw_body.extend_from_slice(&chunk);
        }

        if !status.is_success() {
            let body = String::from_utf8_lossy(&raw_body);
            anyhow::bail!("token refresh failed (HTTP {}): {body}", status.as_u16());
        }

        let body: serde_json::Value =
            serde_json::from_slice(&raw_body).context("parsing token response")?;
        let new_token = body["access_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("no access_token in refresh response"))?
            .to_string();

        let mut creds = self
            .credentials
            .write()
            .map_err(|e| anyhow::anyhow!("auth store lock poisoned: {e}"))?;
        if let Some(Credential::Bearer { token, .. }) = creds.get_mut(&key) {
            token.zeroize();
            *token = new_token;
        }

        Ok(true)
    }
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract the host (domain) from a URL string, lowercased.
///
/// For `s3://` URLs the bucket name is treated as the host, which
/// allows per-bucket credential patterns.
fn extract_host(url: &str) -> Option<String> {
    // Handle s3:// URLs which url::Url treats the bucket as host.
    if let Ok(parsed) = url::Url::parse(url) {
        return parsed.host_str().map(|h| h.to_lowercase());
    }
    None
}

/// Check if a pattern matches a host.
///
/// Supports:
/// - Exact match: `"example.com"` matches `"example.com"`
/// - Wildcard prefix: `"*.example.com"` matches `"sub.example.com"` but not `"example.com"`
fn pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern_lower = pattern.to_ascii_lowercase();
    let host_lower = host.to_ascii_lowercase();
    if let Some(suffix) = pattern_lower.strip_prefix("*.") {
        // Wildcard: host must end with the suffix and have at least one more component.
        if host_lower == suffix {
            return false;
        }
        host_lower.ends_with(suffix)
            && host_lower.len() > suffix.len()
            && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.'
    } else {
        pattern_lower == host_lower
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_credentials_do_not_cross_scheme_host_or_port() {
        let store = AuthStore::new();
        store.set(
            "https://cache.aos.dev",
            Credential::Bearer {
                token: "origin-token".to_string(),
                refresh: None,
            },
        );

        assert!(store.get("https://cache.aos.dev/private.narinfo").is_some());
        assert!(store.get("https://cache.aos.dev:443/nar/file").is_some());
        assert!(store.get("http://cache.aos.dev:443/nar/file").is_none());
        assert!(store.get("https://cache.aos.dev:8443/nar/file").is_none());
        assert!(store.get("https://other.aos.dev/nar/file").is_none());
    }

    #[test]
    fn test_extract_host() {
        assert_eq!(
            extract_host("https://cache.aos.dev/path"),
            Some("cache.aos.dev".to_string())
        );
        assert_eq!(
            extract_host("s3://my-bucket/prefix"),
            Some("my-bucket".to_string())
        );
        assert_eq!(
            extract_host("ftp://ftp.example.com:21/dir"),
            Some("ftp.example.com".to_string())
        );
    }

    #[test]
    fn test_pattern_exact_match() {
        assert!(pattern_matches("example.com", "example.com"));
        assert!(!pattern_matches("example.com", "other.com"));
    }

    #[test]
    fn test_pattern_wildcard() {
        assert!(pattern_matches("*.example.com", "sub.example.com"));
        assert!(pattern_matches("*.example.com", "deep.sub.example.com"));
        assert!(!pattern_matches("*.example.com", "example.com"));
        assert!(!pattern_matches("*.example.com", "notexample.com"));
    }

    #[test]
    fn test_auth_store_exact_priority() {
        let store = AuthStore::new();
        store.set(
            "*.aos.dev",
            Credential::Bearer {
                token: "wildcard".to_string(),
                refresh: None,
            },
        );
        store.set(
            "cache.aos.dev",
            Credential::Bearer {
                token: "exact".to_string(),
                refresh: None,
            },
        );

        let cred = store.get("https://cache.aos.dev/path").unwrap();
        match cred {
            Credential::Bearer { ref token, .. } => assert_eq!(token, "exact"),
            _ => panic!("expected Bearer"),
        }
    }

    #[test]
    fn test_auth_store_wildcard_fallback() {
        let store = AuthStore::new();
        store.set(
            "*.AOS.DEV",
            Credential::Bearer {
                token: "wildcard".to_string(),
                refresh: None,
            },
        );

        let cred = store.get("https://api.aos.dev/v1/test").unwrap();
        match cred {
            Credential::Bearer { ref token, .. } => assert_eq!(token, "wildcard"),
            _ => panic!("expected Bearer"),
        }
    }

    #[test]
    fn test_credential_debug_redacts_secrets() {
        let cred = Credential::Bearer {
            token: "super-secret-token".to_string(),
            refresh: Some(RefreshConfig {
                token_url: "https://auth.example/token".to_string(),
                provisioning_token: "super-secret-provision".to_string(),
            }),
        };
        let rendered = format!("{cred:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert!(!rendered.contains("super-secret-provision"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn test_auth_store_no_match() {
        let store = AuthStore::new();
        store.set(
            "cache.aos.dev",
            Credential::Bearer {
                token: "test".to_string(),
                refresh: None,
            },
        );

        assert!(store.get("https://other.example.com/path").is_none());
    }

    #[test]
    fn test_auth_store_remove() {
        let store = AuthStore::new();
        store.set(
            "cache.aos.dev",
            Credential::Bearer {
                token: "test".to_string(),
                refresh: None,
            },
        );
        assert!(store.get("https://cache.aos.dev/path").is_some());

        store.remove("cache.aos.dev");
        assert!(store.get("https://cache.aos.dev/path").is_none());
    }
}
