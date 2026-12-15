//! ConnectRPC client for communicating with the AOS cache server.
//!
//! Defines [`AosClient`], a typed ConnectRPC client backed by the proto
//! definitions in `aos-build-api`. It provides access to all four server
//! services: cache, build, GC, and auth. A client is scoped to a single
//! *view* (a named slice of the server's store); the view name is sent
//! with every request.
//!
//! Connections use HTTP/2 with TLS for `https://` URLs (trusting the
//! platform certificate store, with the bundled webpki roots as a
//! fallback) and plaintext for `http://`. All user-supplied identifiers
//! (view names, store hashes, filenames) are validated locally before
//! being sent, primarily to reject path-traversal sequences.
//!
//! Client- and server-streaming RPCs (NAR upload/download, pack upload, and
//! build event streams) live in [`stream`].

mod stream;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use connectrpc::client::{ClientConfig, HttpClient};
use http::Uri;

use aos_build_api::aos::auth::v1::*;
use aos_build_api::aos::build::v1::*;
use aos_build_api::aos::cache::v1::*;
use aos_build_api::aos::gc::v1::*;
use aos_nix::StoreHash;

/// Typed ConnectRPC client for the AOS server.
///
/// Provides access to all four services: cache, build, GC, and auth.
/// Replaces the ad-hoc REST client in `build.rs`.
///
/// Construct one with [`AosClient::connect`] (exchanges a provisioning
/// token for a JWT) or [`AosClient::connect_with_token`] (reuses an
/// existing JWT). Every request carries the view name supplied at
/// construction time.
pub struct AosClient {
    pub(super) cache: CacheServiceClient<HttpClient>,
    pub(super) build_svc: BuildServiceClient<HttpClient>,
    gc: GcServiceClient<HttpClient>,
    auth: AuthServiceClient<HttpClient>,
    /// The view name for all requests.
    pub(super) view: String,
}

// Input validation helpers

/// Validates a single identifier segment against path traversal and control characters.
fn validate_path_segment(value: &str, label: &str) -> Result<()> {
    if value.is_empty() {
        bail!("{label} must not be empty");
    }
    if value == "."
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || value.chars().any(|ch| ch == '\0' || ch.is_ascii_control())
    {
        bail!("{label} contains invalid characters (path traversal or control characters)");
    }
    Ok(())
}

/// Validate that a view name is non-empty and contains no path traversal or control characters.
fn validate_view(view: &str) -> Result<()> {
    validate_path_segment(view, "view")
}

/// Validates that a store hash uses the canonical Nix base32 representation.
pub(super) fn validate_store_hash(hash: &str) -> Result<()> {
    hash.parse::<StoreHash>().context("invalid store_hash")?;
    Ok(())
}

/// Validate that a filename has no path traversal components or control characters.
pub(super) fn validate_filename(filename: &str) -> Result<()> {
    validate_path_segment(filename, "filename")
}

/// Validate and parse the base URL. Returns the parsed URI.
pub(crate) fn validate_base_url(base_url: &str) -> Result<Uri> {
    let url = aos_http::url::validate_base_url(base_url, false).context("invalid base URL")?;
    url.as_str().parse().context("invalid base URL")
}

/// Returns `true` when the parsed URI scheme is `https` (case-insensitively).
pub(crate) fn uses_tls(base_uri: &Uri) -> bool {
    base_uri
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
}

/// Build an `HttpClient` appropriate for the given parsed URI scheme.
/// Uses TLS + HTTP/2 for `https://`, plaintext for `http://`.
pub(crate) fn make_http_client(base_uri: &Uri) -> HttpClient {
    if uses_tls(base_uri) {
        HttpClient::with_tls(aos_transfer::http_client::default_tls_client_config())
    } else {
        HttpClient::plaintext()
    }
}

impl AosClient {
    /// Builds all four typed service clients from a validated URI, transport,
    /// view name, and bearer token.
    fn from_authenticated(base_uri: Uri, http: HttpClient, view: &str, bearer_token: &str) -> Self {
        let config = ClientConfig::new(base_uri)
            .with_default_timeout(Duration::from_secs(300))
            .with_default_header("authorization", format!("Bearer {bearer_token}"));

        Self {
            cache: CacheServiceClient::new(http.clone(), config.clone()),
            build_svc: BuildServiceClient::new(http.clone(), config.clone()),
            gc: GcServiceClient::new(http.clone(), config.clone()),
            auth: AuthServiceClient::new(http, config),
            view: view.to_string(),
        }
    }

    /// Connect to an AOS server and authenticate with the given
    /// provisioning token.
    ///
    /// This exchanges the provisioning token for a JWT access token
    /// via `AuthService.GetToken`, then configures all service clients
    /// with the JWT as a default `authorization` header.
    ///
    /// # Errors
    ///
    /// Returns an error if `base_url` is not a valid `http://` or
    /// `https://` URL, if `view` is empty or contains path-traversal or
    /// control characters, or if the token exchange with the server fails
    /// (unreachable server, rejected provisioning token).
    pub async fn connect(base_url: &str, view: &str, provisioning_token: &str) -> Result<Self> {
        let base_uri = validate_base_url(base_url)?;
        validate_view(view)?;

        let http = make_http_client(&base_uri);

        // First, get a JWT token via the auth service (unauthenticated call).
        let initial_config =
            ClientConfig::new(base_uri.clone()).with_default_timeout(Duration::from_secs(30));
        let auth_client = AuthServiceClient::new(http.clone(), initial_config);

        let token_resp = auth_client
            .get_token(TokenRequest {
                provisioning_token: provisioning_token.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("authentication failed: {e}"))?;

        let access_token: String = token_resp.into_owned().access_token;

        Ok(Self::from_authenticated(
            base_uri,
            http,
            view,
            &access_token,
        ))
    }

    /// Connect with an existing JWT token (skip authentication step).
    ///
    /// No network traffic happens here; the token is simply installed as
    /// the default `authorization` header for subsequent requests.
    ///
    /// # Errors
    ///
    /// Returns an error if `base_url` is not a valid `http://` or
    /// `https://` URL, or if `view` is empty or contains path-traversal or
    /// control characters.
    pub fn connect_with_token(base_url: &str, view: &str, jwt_token: &str) -> Result<Self> {
        let base_uri = validate_base_url(base_url)?;
        validate_view(view)?;

        let http = make_http_client(&base_uri);

        Ok(Self::from_authenticated(base_uri, http, view, jwt_token))
    }

    // Cache operations

    /// Fetch the cache info for the configured view.
    ///
    /// # Errors
    ///
    /// Returns an error if the `CacheService.GetCacheInfo` RPC fails.
    pub async fn get_cache_info(&self) -> Result<CacheInfo> {
        let resp = self
            .cache
            .get_cache_info(GetCacheInfoRequest {
                view: self.view.clone(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("get_cache_info failed: {e}"))?;

        Ok(resp.into_owned())
    }

    /// Fetch narinfo for a store path hash.
    ///
    /// # Errors
    ///
    /// Returns an error if `store_hash` is not a canonical Nix store hash,
    /// or if the `CacheService.GetNarInfo` RPC fails.
    pub async fn get_nar_info(&self, store_hash: &str) -> Result<NarInfo> {
        validate_store_hash(store_hash)?;

        let resp = self
            .cache
            .get_nar_info(GetNarInfoRequest {
                view: self.view.clone(),
                store_hash: store_hash.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("get_nar_info failed: {e}"))?;

        Ok(resp.into_owned())
    }

    /// Query which store paths are missing on the server.
    ///
    /// Returns the subset of `store_paths` that the server does not yet
    /// have, so callers can upload only what is needed.
    ///
    /// # Errors
    ///
    /// Returns an error if the `CacheService.QueryMissing` RPC fails.
    pub async fn query_missing(&self, store_paths: &[String]) -> Result<Vec<String>> {
        let resp = self
            .cache
            .query_missing(QueryMissingRequest {
                view: self.view.clone(),
                store_paths: store_paths.to_vec(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("query_missing failed: {e}"))?;

        Ok(resp.into_owned().missing)
    }

    // GC operations

    /// Trigger garbage collection on the server.
    ///
    /// When `dry_run` is set, the server reports what it would remove
    /// without acting. `collect_store` additionally runs
    /// `nix-store --gc` after roots are removed, and `max_size` (bytes)
    /// caps the view's store size by evicting low-score paths.
    ///
    /// # Errors
    ///
    /// Returns an error if the `GcService.Collect` RPC fails.
    pub async fn gc(
        &self,
        dry_run: bool,
        collect_store: bool,
        max_size: Option<u64>,
    ) -> Result<GcResponse> {
        let resp = self
            .gc
            .collect(GcRequest {
                view: self.view.clone(),
                dry_run,
                collect_store,
                max_size,
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("gc failed: {e}"))?;

        Ok(resp.into_owned())
    }

    // Auth operations

    /// Exchange a provisioning token for a JWT access token.
    ///
    /// [`AosClient::connect`] already performs this exchange; this method
    /// exists for callers that want a fresh token (e.g. to hand off to
    /// another process) without reconnecting.
    ///
    /// # Errors
    ///
    /// Returns an error if the `AuthService.GetToken` RPC fails or the
    /// server rejects the provisioning token.
    pub async fn get_token(&self, provisioning_token: &str) -> Result<TokenResponse> {
        let resp = self
            .auth
            .get_token(TokenRequest {
                provisioning_token: provisioning_token.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("get_token failed: {e}"))?;

        Ok(resp.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::stream::BoundedVecWriter;
    use super::*;

    #[test]
    fn uppercase_https_scheme_selects_tls() {
        let validated_upper = validate_base_url("HTTPS://cache.example.test:8443")
            .expect("uppercase HTTPS base URL should validate");
        assert!(uses_tls(&validated_upper));

        let validated_mixed = validate_base_url("HtTpS://cache.example.test")
            .expect("mixed-case HTTPS base URL should validate");
        assert!(uses_tls(&validated_mixed));

        let raw_upper: Uri = "HTTPS://cache.example.test"
            .parse()
            .expect("raw uppercase HTTPS URI should parse");
        assert!(uses_tls(&raw_upper));

        let http_uri =
            validate_base_url("HTTP://cache.example.test").expect("HTTP base URL should validate");
        assert!(!uses_tls(&http_uri));
    }

    #[tokio::test]
    async fn uppercase_https_client_initiates_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local listener address");

        let accept = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept client");
            let mut first = [0_u8; 1];
            let read = socket
                .read(&mut first)
                .await
                .expect("read initial record byte");
            assert_eq!(read, 1, "client should transmit TLS ClientHello");
            first[0]
        });

        let client = AosClient::connect_with_token(&format!("HTTPS://{addr}"), "default", "token")
            .expect("connect_with_token should accept uppercase HTTPS URL");

        // Trigger a request; the peer closes after reading the first byte, so an
        // RPC error is expected — what matters is that TLS (record type 0x16),
        // not plaintext HTTP, was sent on the wire.
        let _ = client.get_cache_info().await;

        let first_byte = accept.await.expect("listener task should complete");
        assert_eq!(
            first_byte, 0x16,
            "uppercase HTTPS:// must negotiate TLS rather than downgrading to plaintext"
        );
    }

    #[test]
    fn validate_view_and_filename_reject_traversal_dot_and_control_chars() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb", "a\rb", "\x1b"] {
            assert!(validate_view(bad).is_err(), "view should reject {bad:?}");
            assert!(
                validate_filename(bad).is_err(),
                "filename should reject {bad:?}"
            );
        }

        assert!(validate_view("default").is_ok());
        assert!(validate_view("release-1.0").is_ok());
        assert!(validate_filename("abc123.nar.zst").is_ok());
    }

    #[tokio::test]
    async fn download_to_writer_rejects_negative_offset() {
        let client = AosClient::connect_with_token("http://127.0.0.1:1", "default", "token")
            .expect("client construction");
        let mut sink = Vec::new();
        let err = client
            .download_to_writer("sample.nar.zst", -1, &mut sink)
            .await
            .expect_err("negative offset must fail");
        assert!(err.to_string().contains("negative"));
    }

    #[tokio::test]
    async fn bounded_vec_writer_enforces_byte_limit() {
        let mut writer = BoundedVecWriter::new(4);
        writer
            .write_all(b"abcd")
            .await
            .expect("exact limit should succeed");
        let err = writer
            .write_all(b"e")
            .await
            .expect_err("exceeding limit must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(writer.into_inner(), b"abcd");
    }
}
