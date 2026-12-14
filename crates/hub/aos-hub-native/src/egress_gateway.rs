//! Repository-owned hardened-egress HTTP gateway.
//!
//! Cloudflare Workers cannot bind a TLS hostname to a separately selected IP
//! address. This gateway runs the native AOS hardened client instead: DNS is
//! resolved at connect time, every answer must be globally routable, reqwest
//! receives only those exact addresses while retaining hostname SNI, proxies
//! are disabled, and redirects are followed only after the next URL passes the
//! same checks. Worker requests and gateway observations use the authenticated
//! [`aos_hub_service::egress_protocol`] contract.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};
use tokio_util::io::ReaderStream;

use aos_hub_db::db::Database;
use aos_hub_service::egress_protocol;
use aos_hub_service::egress_protocol::ChallengeObservation;
use aos_hub_service::egress_protocol::ResponseObservation;
use aos_hub_service::egress_protocol::SignedRequestParts;

const REQUEST_CAP: usize = aos_hub_service::service::MAX_UPLOAD_BYTES;
const RESPONSE_CAP: u64 = 2 * 1024 * 1024 * 1024;
const CLOCK_SKEW_SECS: i64 = 60;
const MAX_REDIRECTS: usize = 5;

/// Shared state for the authenticated egress service.
#[derive(Clone)]
pub struct EgressGateway {
    keys: Arc<BTreeMap<String, Vec<u8>>>,
    client: reqwest::Client,
    nonce_database: Arc<Database>,
    #[cfg(test)]
    url_validator: Arc<dyn Fn(&str) -> Result<()> + Send + Sync>,
    #[cfg(test)]
    peer_validator: Arc<dyn Fn(SocketAddr) -> Result<()> + Send + Sync>,
}

impl EgressGateway {
    /// Constructs a gateway with the repository's connect-time-pinned client.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no key, a key id is malformed/duplicated,
    /// or shared authentication key material is shorter than 32 bytes.
    pub async fn new(keys: Vec<(String, Vec<u8>)>, nonce_database: Arc<Database>) -> Result<Self> {
        anyhow::ensure!(
            !keys.is_empty() && keys.len() <= 2,
            "egress requires one or two overlap keys"
        );
        let mut keyring = BTreeMap::new();
        for (key_id, key) in keys {
            validate_key_id(&key_id)?;
            anyhow::ensure!(
                key.len() >= 32,
                "egress shared key must contain at least 32 bytes"
            );
            anyhow::ensure!(
                keyring.insert(key_id, key).is_none(),
                "duplicate egress key id"
            );
        }
        Ok(Self {
            keys: Arc::new(keyring),
            client: crate::fetch::hardened_client().await,
            nonce_database,
            #[cfg(test)]
            url_validator: Arc::new(validate_egress_url),
            #[cfg(test)]
            peer_validator: Arc::new(validate_peer),
        })
    }

    #[cfg(test)]
    fn with_test_transport(
        keys: Vec<(String, Vec<u8>)>,
        nonce_database: Arc<Database>,
        client: reqwest::Client,
        url_validator: impl Fn(&str) -> Result<()> + Send + Sync + 'static,
        peer_validator: impl Fn(SocketAddr) -> Result<()> + Send + Sync + 'static,
    ) -> Result<Self> {
        let mut keyring = BTreeMap::new();
        for (key_id, key) in keys {
            validate_key_id(&key_id)?;
            keyring.insert(key_id, key);
        }
        Ok(Self {
            keys: Arc::new(keyring),
            client,
            nonce_database,
            url_validator: Arc::new(url_validator),
            peer_validator: Arc::new(peer_validator),
        })
    }

    fn check_url(&self, url: &str) -> Result<()> {
        #[cfg(test)]
        {
            (self.url_validator)(url)
        }
        #[cfg(not(test))]
        {
            validate_egress_url(url)
        }
    }

    fn check_peer(&self, peer: SocketAddr) -> Result<()> {
        #[cfg(test)]
        {
            (self.peer_validator)(peer)
        }
        #[cfg(not(test))]
        {
            validate_peer(peer)
        }
    }

    /// Returns the gateway router with a hard request-body limit.
    pub fn router(self) -> axum::Router {
        axum::Router::new()
            .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
            .route("/v1/challenge", post(challenge))
            .route("/v1/fetch", post(fetch))
            .layer(DefaultBodyLimit::max(REQUEST_CAP))
            .with_state(self)
    }
}

async fn challenge(State(gateway): State<EgressGateway>, request: Request) -> Response {
    match gateway.challenge(request).await {
        Ok(response) => response,
        Err(_) => rejection(StatusCode::UNAUTHORIZED),
    }
}

async fn fetch(State(gateway): State<EgressGateway>, request: Request) -> Response {
    match gateway.fetch(request).await {
        Ok(response) => response,
        Err(_) => rejection(StatusCode::BAD_GATEWAY),
    }
}

fn rejection(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .header("cache-control", "no-store")
        .body(Body::from("hardened egress request rejected"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

impl EgressGateway {
    async fn challenge(&self, request: Request) -> Result<Response> {
        let headers = request.headers();
        anyhow::ensure!(
            require_header(headers, "x-aos-egress-contract")? == egress_protocol::CONTRACT,
            "contract mismatch"
        );
        let key_id = require_header(headers, "x-aos-egress-key-id")?;
        let key = self.keys.get(key_id).context("unknown egress key id")?;
        let timestamp = require_header(headers, "x-aos-egress-timestamp")?
            .parse::<i64>()
            .context("invalid challenge timestamp")?;
        let nonce = require_header(headers, "x-aos-egress-nonce")?;
        let signature = require_header(headers, "x-aos-egress-signature")?;
        let evidence = ChallengeObservation { timestamp, nonce };
        egress_protocol::verify_challenge(key, &evidence, signature)?;
        let now = aos_hub_model::clock::now_unix_secs();
        require_fresh_past_timestamp(timestamp, now).context("stale challenge")?;
        let expires_at = replay_expiry(timestamp, now)?;
        let digest = egress_protocol::body_sha256(signature.as_bytes());
        anyhow::ensure!(
            self.nonce_database
                .admit_egress_request(nonce, &digest, now, expires_at)
                .await?,
            "replayed challenge"
        );
        let response_timestamp = aos_hub_model::clock::now_unix_secs();
        let response_evidence = ChallengeObservation {
            timestamp: response_timestamp,
            nonce,
        };
        let response_signature = egress_protocol::sign_challenge_response(key, &response_evidence)?;
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("cache-control", "no-store")
            .header("x-aos-egress-contract", egress_protocol::CONTRACT)
            .header("x-aos-egress-key-id", key_id)
            .header("x-aos-egress-timestamp", response_timestamp.to_string())
            .header("x-aos-egress-nonce", nonce)
            .header("x-aos-egress-signature", response_signature)
            .body(Body::empty())
            .context("building challenge response")
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        let (parts, request_body) = request.into_parts();
        let headers = parts.headers;
        require_header(&headers, "x-aos-egress-contract").and_then(|contract| {
            anyhow::ensure!(contract == egress_protocol::CONTRACT, "contract mismatch");
            Ok(contract)
        })?;
        let key_id = require_header(&headers, "x-aos-egress-key-id")?;
        let key = self.keys.get(key_id).context("unknown egress key id")?;
        let timestamp = require_header(&headers, "x-aos-egress-timestamp")?
            .parse::<i64>()
            .context("invalid request timestamp")?;
        let nonce = require_header(&headers, "x-aos-egress-nonce")?;
        let target_url = require_header(&headers, "x-aos-egress-target-url")?;
        let method = require_header(&headers, "x-aos-egress-upstream-method")?;
        let body_digest = require_header(&headers, "x-aos-egress-body-sha256")?;
        let signature = require_header(&headers, "x-aos-egress-signature")?;
        let content_type = optional_header(&headers, "x-aos-egress-upstream-content-type")?;
        let range = optional_header(&headers, "x-aos-egress-upstream-range")?;
        let if_match = optional_header(&headers, "x-aos-egress-upstream-if-match")?;
        let authorization = optional_header(&headers, "x-aos-egress-upstream-authorization")?;
        let webhook_event = optional_header(&headers, "x-aos-egress-upstream-webhook-event")?;
        let webhook_signature =
            optional_header(&headers, "x-aos-egress-upstream-webhook-signature")?;
        let webhook_delivery_id =
            optional_header(&headers, "x-aos-egress-upstream-webhook-delivery-id")?;
        let webhook_timestamp =
            optional_header(&headers, "x-aos-egress-upstream-webhook-timestamp")?;
        let webhook_signature_v1 =
            optional_header(&headers, "x-aos-egress-upstream-webhook-signature-v1")?;
        let evidence = SignedRequestParts {
            timestamp,
            nonce,
            target_url,
            method,
            body_sha256: body_digest,
            content_type,
            range,
            if_match,
            authorization,
            webhook_event,
            webhook_signature,
            webhook_delivery_id,
            webhook_timestamp,
            webhook_signature_v1,
        };
        egress_protocol::verify_request(key, &evidence, signature)?;
        let now = aos_hub_model::clock::now_unix_secs();
        require_fresh_past_timestamp(timestamp, now).context("stale request")?;
        let expires_at = replay_expiry(timestamp, now)?;
        let request_digest = egress_protocol::request_digest(&evidence)?;

        // Authenticate the complete request body before replay admission and
        // before opening any upstream connection. Spooling to an anonymous
        // file keeps memory bounded while preserving streaming/backpressure on
        // the later upstream send.
        let mut spool = tokio::fs::File::from_std(
            tempfile::tempfile().context("creating egress request spool")?,
        );
        let mut hasher = Sha256::new();
        let mut received = 0_usize;
        let mut incoming = request_body.into_data_stream();
        while let Some(chunk) = incoming.next().await {
            let chunk = chunk.context("reading gateway request stream")?;
            received = received
                .checked_add(chunk.len())
                .context("gateway request length overflow")?;
            anyhow::ensure!(received <= REQUEST_CAP, "gateway request cap exceeded");
            hasher.update(&chunk);
            spool
                .write_all(&chunk)
                .await
                .context("writing egress request spool")?;
        }
        anyhow::ensure!(
            hex::encode(hasher.finalize()) == body_digest,
            "body digest mismatch"
        );
        spool
            .flush()
            .await
            .context("flushing egress request spool")?;
        spool
            .rewind()
            .await
            .context("rewinding egress request spool")?;
        anyhow::ensure!(
            self.nonce_database
                .admit_egress_request(nonce, &request_digest, now, expires_at,)
                .await?,
            "replayed request"
        );

        let method = reqwest::Method::from_bytes(method.as_bytes()).context("invalid method")?;
        let mut request_body = Some(reqwest::Body::wrap_stream(ReaderStream::new(spool)));
        let initial = url::Url::parse(target_url).context("invalid target URL")?;
        let mut current = initial.clone();
        let mut require_https = initial.scheme() == "https";
        let mut active_authorization = authorization;
        let mut redirects = 0;
        let (response, peer) = loop {
            self.check_url(current.as_str())?;
            anyhow::ensure!(
                current.username().is_empty()
                    && current.password().is_none()
                    && current.fragment().is_none(),
                "upstream URL cannot contain credentials or a fragment"
            );
            let mut request = self.client.request(method.clone(), current.clone());
            if let Some(value) = content_type {
                request = request.header(reqwest::header::CONTENT_TYPE, value);
            }
            if let Some(value) = range {
                request = request.header(reqwest::header::RANGE, value);
            }
            if let Some(value) = if_match {
                request = request.header(reqwest::header::IF_MATCH, value);
            }
            if let Some(value) = active_authorization {
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
            if let Some(value) = webhook_event {
                request = request.header("X-AOS-Event", value);
            }
            if let Some(value) = webhook_signature {
                request = request.header("X-AOS-Signature", value);
            }
            if let Some(value) = webhook_signature_v1 {
                request = request.header("X-AOS-Signature-V1", value);
            }
            if let Some(value) = webhook_timestamp {
                request = request.header("X-AOS-Timestamp", value);
            }
            if let Some(value) = webhook_delivery_id {
                request = request.header("X-AOS-Delivery-ID", value);
            }
            if let Some(body) = request_body.take() {
                request = request.body(body);
            }
            let response = request.send().await.context("upstream transport failed")?;
            // Validate the connected peer on EVERY hop before following any redirect.
            let peer = response
                .remote_addr()
                .context("upstream peer address is unavailable")?;
            self.check_peer(peer)?;
            if !is_followed_redirect_status(response.status()) {
                break (response, peer);
            }
            anyhow::ensure!(
                matches!(method, reqwest::Method::GET | reqwest::Method::HEAD),
                "redirect refused for mutating method"
            );
            anyhow::ensure!(
                body_digest == egress_protocol::body_sha256(&[]),
                "redirect refused for a request with a body"
            );
            anyhow::ensure!(redirects < MAX_REDIRECTS, "redirect limit exceeded");
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .context("redirect omitted Location")?
                .to_str()
                .context("redirect Location is not text")?;
            let hop = resolve_redirect_hop(
                &initial,
                &current,
                location,
                require_https,
                active_authorization,
            )?;
            current = hop.next_url;
            require_https = hop.require_https;
            active_authorization = hop.authorization;
            redirects += 1;
        };

        let final_url = response.url().to_string();
        let status = response.status();
        if response
            .content_length()
            .is_some_and(|length| length > RESPONSE_CAP)
        {
            anyhow::bail!("upstream response exceeds the gateway cap");
        }
        let response_timestamp = aos_hub_model::clock::now_unix_secs();
        let response_signature = egress_protocol::sign_response(
            key,
            &ResponseObservation {
                timestamp: response_timestamp,
                nonce,
                final_url: &final_url,
                peer_ip: &peer.ip().to_string(),
                status: status.as_u16(),
            },
        )?;

        let mut builder = Response::builder().status(status);
        for name in [
            reqwest::header::CONTENT_TYPE,
            reqwest::header::CONTENT_LENGTH,
            reqwest::header::CONTENT_RANGE,
            reqwest::header::ETAG,
            reqwest::header::LAST_MODIFIED,
        ] {
            if let Some(value) = response.headers().get(&name) {
                builder = builder.header(name, value);
            }
        }
        builder = builder
            .header("cache-control", "no-store")
            .header("x-aos-egress-contract", egress_protocol::CONTRACT)
            .header("x-aos-egress-key-id", key_id)
            .header("x-aos-egress-timestamp", response_timestamp.to_string())
            .header("x-aos-egress-nonce", nonce)
            .header("x-aos-egress-final-url", final_url)
            .header("x-aos-egress-peer-ip", peer.ip().to_string())
            .header("x-aos-egress-upstream-status", status.as_u16().to_string())
            .header("x-aos-egress-signature", response_signature);

        let stream = response.bytes_stream().scan((0_u64, false), |state, item| {
            let output = if state.1 {
                None
            } else {
                match item {
                    Ok(bytes) if state.0 + bytes.len() as u64 <= RESPONSE_CAP => {
                        state.0 += bytes.len() as u64;
                        Some(Ok(bytes))
                    }
                    Ok(_) => {
                        state.1 = true;
                        Some(Err(std::io::Error::other("egress response cap exceeded")))
                    }
                    Err(_) => {
                        state.1 = true;
                        Some(Err(std::io::Error::other("egress upstream stream failed")))
                    }
                }
            };
            std::future::ready(output)
        });
        builder
            .body(Body::from_stream(stream))
            .context("building gateway response")
    }
}

fn validate_key_id(key_id: &str) -> Result<()> {
    anyhow::ensure!(
        !key_id.is_empty()
            && key_id.len() <= 64
            && key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "invalid egress key id"
    );
    Ok(())
}

fn replay_expiry(timestamp: i64, now: i64) -> Result<i64> {
    let expires_at = timestamp
        .checked_add(CLOCK_SKEW_SECS)
        .context("egress replay-window timestamp overflow")?;
    anyhow::ensure!(
        expires_at > now,
        "egress evidence has no remaining replay window"
    );
    Ok(expires_at)
}

fn require_fresh_past_timestamp(timestamp: i64, now: i64) -> Result<()> {
    let age = now
        .checked_sub(timestamp)
        .context("egress timestamp is in the future")?;
    anyhow::ensure!(age >= 0, "egress timestamp is in the future");
    anyhow::ensure!(age <= CLOCK_SKEW_SECS, "egress timestamp is stale");
    Ok(())
}

fn is_followed_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn same_origin(left: &url::Url, right: &url::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

struct RedirectHop<'a> {
    next_url: url::Url,
    require_https: bool,
    authorization: Option<&'a str>,
}

/// Validates an outbound egress hop URL: globally routable and HTTPS only.
fn validate_egress_url(url: &str) -> Result<()> {
    aos_hub_model::url_guard::is_safe_remote_url(url)?;
    let parsed = url::Url::parse(url).context("invalid upstream URL")?;
    anyhow::ensure!(
        parsed.scheme() == "https",
        "hardened egress gateway requires HTTPS"
    );
    Ok(())
}

/// Resolves and validates one redirect hop against HTTPS-downgrade and
/// authenticated cross-origin refusal rules (`Outbound.lean`).
fn resolve_redirect_hop<'a>(
    initial: &url::Url,
    current: &url::Url,
    location: &str,
    require_https: bool,
    active_authorization: Option<&'a str>,
) -> Result<RedirectHop<'a>> {
    let next = current
        .join(location)
        .context("invalid redirect Location")?;
    let next_require_https = require_https || current.scheme() == "https";
    anyhow::ensure!(
        !next_require_https || next.scheme() == "https",
        "redirect downgraded HTTPS to cleartext"
    );
    // Refuse authenticated cross-origin redirects rather than stripping and
    // following, matching `Outbound.lean` and Worker direct egress.
    anyhow::ensure!(
        active_authorization.is_none() || same_origin(initial, &next),
        "egress gateway refuses an authenticated cross-origin redirect"
    );
    let next_is_https = next.scheme() == "https";
    Ok(RedirectHop {
        next_url: next,
        require_https: next_require_https || next_is_https,
        authorization: active_authorization,
    })
}

fn validate_peer(peer: SocketAddr) -> Result<()> {
    let ip: IpAddr = peer.ip();
    anyhow::ensure!(
        aos_hub_model::url_guard::is_global_ip(ip),
        "upstream peer is non-global"
    );
    Ok(())
}

fn require_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
    headers
        .get(HeaderName::from_static(name))
        .context("required egress header is absent")?
        .to_str()
        .context("egress header is not text")
}

fn optional_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>> {
    headers
        .get(HeaderName::from_static(name))
        .map(HeaderValue::to_str)
        .transpose()
        .context("egress header is not text")
}

#[cfg(test)]
mod tests {
    use tower::ServiceExt as _;

    use super::*;

    #[test]
    fn rejects_non_global_peers() {
        assert!(validate_peer("127.0.0.1:443".parse().unwrap()).is_err());
        assert!(validate_peer("10.0.0.1:443".parse().unwrap()).is_err());
        assert!(validate_peer("1.1.1.1:443".parse().unwrap()).is_ok());
    }

    #[test]
    fn replay_expiry_is_bounded_by_signed_timestamp() {
        assert_eq!(replay_expiry(1_000, 1_001).unwrap(), 1_060);
        assert!(replay_expiry(1_000, 1_060).is_err());
        assert!(replay_expiry(i64::MAX, 1_000).is_err());
    }

    #[test]
    fn freshness_rejects_future_and_old_evidence() {
        assert!(require_fresh_past_timestamp(1_000, 1_000).is_ok());
        assert!(require_fresh_past_timestamp(1_000, 1_060).is_ok());
        assert!(require_fresh_past_timestamp(1_001, 1_000).is_err());
        assert!(require_fresh_past_timestamp(1_000, 1_061).is_err());
    }

    fn challenge_request(key_id: &str, key: &[u8], timestamp: i64, nonce: &str) -> Request {
        let evidence = ChallengeObservation { timestamp, nonce };
        let signature = egress_protocol::sign_challenge(key, &evidence).unwrap();
        Request::builder()
            .method("POST")
            .uri("/v1/challenge")
            .header("x-aos-egress-contract", egress_protocol::CONTRACT)
            .header("x-aos-egress-key-id", key_id)
            .header("x-aos-egress-timestamp", timestamp.to_string())
            .header("x-aos-egress-nonce", nonce)
            .header("x-aos-egress-signature", signature)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn challenge_rejects_wrong_key_and_stale_evidence_before_fetch() {
        let key = vec![7_u8; 32];
        let database = Arc::new(Database::open_in_memory().await.unwrap());
        let router = EgressGateway::new(
            vec![
                ("current".to_string(), key.clone()),
                ("next".to_string(), vec![9_u8; 32]),
            ],
            database,
        )
        .await
        .unwrap()
        .router();
        let now = aos_hub_model::clock::now_unix_secs();
        let nonce = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";

        let wrong = router
            .clone()
            .oneshot(challenge_request("current", &[8_u8; 32], now, nonce))
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let stale = router
            .clone()
            .oneshot(challenge_request(
                "current",
                &key,
                now - CLOCK_SKEW_SECS - 1,
                nonce,
            ))
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

        let future = router
            .clone()
            .oneshot(challenge_request("current", &key, now + 1, nonce))
            .await
            .unwrap();
        assert_eq!(future.status(), StatusCode::UNAUTHORIZED);

        let unknown = router
            .clone()
            .oneshot(challenge_request("retired", &key, now, nonce))
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);

        let fresh = router
            .oneshot(challenge_request("next", &[9_u8; 32], now, nonce))
            .await
            .unwrap();
        assert_eq!(fresh.status(), StatusCode::NO_CONTENT);
        assert_eq!(fresh.headers().get("x-aos-egress-nonce").unwrap(), nonce);
    }

    #[tokio::test]
    async fn body_digest_is_verified_before_admission_or_upstream_io() {
        let key = vec![7_u8; 32];
        let database = Arc::new(Database::open_in_memory().await.unwrap());
        let router = EgressGateway::new(
            vec![("current".to_string(), key.clone())],
            Arc::clone(&database),
        )
        .await
        .unwrap()
        .router();
        let now = aos_hub_model::clock::now_unix_secs();
        let nonce = "bodydigestabcdefghijklmnopqrstuvwxyz0123456789";
        let expected_digest = egress_protocol::body_sha256(b"expected");
        let evidence = SignedRequestParts {
            timestamp: now,
            nonce,
            target_url: "https://example.com/object",
            method: "PUT",
            body_sha256: &expected_digest,
            content_type: None,
            range: None,
            if_match: None,
            authorization: None,
            webhook_event: None,
            webhook_signature: None,
            webhook_delivery_id: None,
            webhook_timestamp: None,
            webhook_signature_v1: None,
        };
        let request_digest = egress_protocol::request_digest(&evidence).unwrap();
        let signature = egress_protocol::sign_request(&key, &evidence).unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/v1/fetch")
            .header("x-aos-egress-contract", egress_protocol::CONTRACT)
            .header("x-aos-egress-key-id", "current")
            .header("x-aos-egress-timestamp", now.to_string())
            .header("x-aos-egress-nonce", nonce)
            .header("x-aos-egress-target-url", evidence.target_url)
            .header("x-aos-egress-upstream-method", evidence.method)
            .header("x-aos-egress-body-sha256", &expected_digest)
            .header("x-aos-egress-signature", signature)
            .body(Body::from("different"))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            database
                .admit_egress_request(nonce, &request_digest, now, now + CLOCK_SKEW_SECS)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn webhook_header_tampering_is_rejected_before_upstream_io() {
        let key = vec![11_u8; 32];
        let database = Arc::new(Database::open_in_memory().await.unwrap());
        let router = EgressGateway::new(
            vec![("current".to_string(), key.clone())],
            Arc::clone(&database),
        )
        .await
        .unwrap()
        .router();
        let now = aos_hub_model::clock::now_unix_secs();
        let nonce = "webhooktamperabcdefghijklmnopqrstuvwxyz0123456789";
        let body = br#"{"event":"release.published"}"#;
        let digest = egress_protocol::body_sha256(body);
        let webhook_signature =
            "sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let evidence = SignedRequestParts {
            timestamp: now,
            nonce,
            target_url: "https://example.com/hook",
            method: "POST",
            body_sha256: &digest,
            content_type: Some("application/json"),
            range: None,
            if_match: None,
            authorization: None,
            webhook_event: Some("release.published"),
            webhook_signature: Some(webhook_signature),
            webhook_delivery_id: Some("delivery_01HZX"),
            webhook_timestamp: None,
            webhook_signature_v1: None,
        };
        let signature = egress_protocol::sign_request(&key, &evidence).unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/v1/fetch")
            .header("x-aos-egress-contract", egress_protocol::CONTRACT)
            .header("x-aos-egress-key-id", "current")
            .header("x-aos-egress-timestamp", now.to_string())
            .header("x-aos-egress-nonce", nonce)
            .header("x-aos-egress-target-url", evidence.target_url)
            .header("x-aos-egress-upstream-method", evidence.method)
            .header("x-aos-egress-body-sha256", &digest)
            .header("x-aos-egress-upstream-content-type", "application/json")
            .header("x-aos-egress-upstream-webhook-event", "release.deleted")
            .header("x-aos-egress-upstream-webhook-signature", webhook_signature)
            .header(
                "x-aos-egress-upstream-webhook-delivery-id",
                "delivery_01HZX",
            )
            .header("x-aos-egress-signature", signature)
            .body(Body::from(body.as_slice()))
            .unwrap();
        assert_eq!(
            router.oneshot(request).await.unwrap().status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[test]
    fn redirect_policy_follows_only_real_redirects_blocks_downgrades_and_refuses_cross_origin_auth()
    {
        for status in [
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::FOUND,
            StatusCode::SEE_OTHER,
            StatusCode::TEMPORARY_REDIRECT,
            StatusCode::PERMANENT_REDIRECT,
        ] {
            assert!(is_followed_redirect_status(status), "{status}");
        }
        for status in [
            StatusCode::OK,
            StatusCode::MULTIPLE_CHOICES,
            StatusCode::NOT_MODIFIED,
            StatusCode::USE_PROXY,
            StatusCode::NOT_FOUND,
        ] {
            assert!(!is_followed_redirect_status(status), "{status}");
        }

        // Cleartext HTTP egress targets are refused by the production validator (KER-11).
        assert!(validate_egress_url("http://example.com/object").is_err());
        assert!(validate_egress_url("https://example.com/object").is_ok());

        // HTTPS -> HTTP downgrade must be refused.
        let initial_https = url::Url::parse("https://a.example/start").unwrap();
        let downgrade = resolve_redirect_hop(
            &initial_https,
            &initial_https,
            "http://a.example/cleartext",
            true,
            Some("Bearer secret"),
        );
        assert!(downgrade.is_err());

        // HTTP -> HTTPS -> HTTP downgrade must also be refused (unauthenticated).
        let initial_http = url::Url::parse("http://a.example/start").unwrap();
        let upgraded = resolve_redirect_hop(
            &initial_http,
            &initial_http,
            "https://a.example/secure",
            false,
            None,
        )
        .unwrap();
        assert!(upgraded.require_https);
        assert!(upgraded.authorization.is_none());
        assert!(
            resolve_redirect_hop(
                &initial_http,
                &upgraded.next_url,
                "http://a.example/back",
                upgraded.require_https,
                upgraded.authorization,
            )
            .is_err()
        );

        // Same-origin redirect keeps Authorization; cross-origin authenticated
        // redirect is refused rather than followed (KER-11 / Outbound.lean).
        let same = resolve_redirect_hop(
            &initial_https,
            &initial_https,
            "/next",
            true,
            Some("Bearer secret"),
        )
        .unwrap();
        assert_eq!(same.authorization, Some("Bearer secret"));

        assert!(
            resolve_redirect_hop(
                &initial_https,
                &initial_https,
                "https://b.example/hop",
                true,
                Some("Bearer secret"),
            )
            .is_err()
        );

        // Unauthenticated cross-origin redirect is still permitted over HTTPS.
        let unauth_hop = resolve_redirect_hop(
            &initial_https,
            &initial_https,
            "https://b.example/hop",
            true,
            None,
        )
        .unwrap();
        assert_eq!(unauth_hop.authorization, None);
    }

    fn signed_fetch_request(
        key: &[u8],
        nonce: &str,
        target_url: &str,
        authorization: Option<&str>,
    ) -> Request {
        let now = aos_hub_model::clock::now_unix_secs();
        let digest = egress_protocol::body_sha256(&[]);
        let evidence = SignedRequestParts {
            timestamp: now,
            nonce,
            target_url,
            method: "GET",
            body_sha256: &digest,
            content_type: None,
            range: None,
            if_match: None,
            authorization,
            webhook_event: None,
            webhook_signature: None,
            webhook_delivery_id: None,
            webhook_timestamp: None,
            webhook_signature_v1: None,
        };
        let signature = egress_protocol::sign_request(key, &evidence).unwrap();
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/fetch")
            .header("x-aos-egress-contract", egress_protocol::CONTRACT)
            .header("x-aos-egress-key-id", "current")
            .header("x-aos-egress-timestamp", now.to_string())
            .header("x-aos-egress-nonce", nonce)
            .header("x-aos-egress-target-url", target_url)
            .header("x-aos-egress-upstream-method", "GET")
            .header("x-aos-egress-body-sha256", digest)
            .header("x-aos-egress-signature", signature);
        if let Some(auth) = authorization {
            builder = builder.header("x-aos-egress-upstream-authorization", auth);
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn spawn_mock_server(app: axum::Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }

    #[tokio::test]
    async fn gateway_passes_through_304_strips_auth_on_a_b_a_and_validates_every_hop_peer() {
        use std::sync::Mutex;

        let seen_auth = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
        let bounce_final_hit = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Server B: records Authorization, can redirect back to A or stay on B.
        let addr_a_holder = Arc::new(tokio::sync::OnceCell::<SocketAddr>::new());
        let seen_b = Arc::clone(&seen_auth);
        let addr_a_for_b = Arc::clone(&addr_a_holder);
        let app_b = axum::Router::new()
            .route(
                "/to-a",
                get({
                    let seen_b = Arc::clone(&seen_b);
                    let addr_a_for_b = Arc::clone(&addr_a_for_b);
                    move |headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_b.lock().unwrap().push(("B:/to-a".into(), auth));
                        let a = addr_a_for_b.get().unwrap();
                        (
                            StatusCode::FOUND,
                            [(axum::http::header::LOCATION, format!("http://{a}/final-a"))],
                        )
                    }
                }),
            )
            .route(
                "/to-b2",
                get({
                    let seen_b = Arc::clone(&seen_b);
                    move |headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_b.lock().unwrap().push(("B:/to-b2".into(), auth));
                        (
                            StatusCode::FOUND,
                            [(axum::http::header::LOCATION, "/final-b".to_string())],
                        )
                    }
                }),
            )
            .route(
                "/final-b",
                get({
                    let seen_b = Arc::clone(&seen_b);
                    move |headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_b.lock().unwrap().push(("B:/final-b".into(), auth));
                        (StatusCode::OK, "ok-b")
                    }
                }),
            );
        let addr_b = spawn_mock_server(app_b).await;

        let seen_a = Arc::clone(&seen_auth);
        let final_hit_a = Arc::clone(&bounce_final_hit);
        let app_a = axum::Router::new()
            .route("/not-modified", get(|| async { StatusCode::NOT_MODIFIED }))
            .route("/choices", get(|| async { StatusCode::MULTIPLE_CHOICES }))
            .route(
                "/start-a-b-a",
                get({
                    let seen_a = Arc::clone(&seen_a);
                    move |headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_a.lock().unwrap().push(("A:/start-a-b-a".into(), auth));
                        (
                            StatusCode::FOUND,
                            [(
                                axum::http::header::LOCATION,
                                format!("http://{addr_b}/to-a"),
                            )],
                        )
                    }
                }),
            )
            .route(
                "/start-a-b-b",
                get({
                    let seen_a = Arc::clone(&seen_a);
                    move |headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_a.lock().unwrap().push(("A:/start-a-b-b".into(), auth));
                        (
                            StatusCode::FOUND,
                            [(
                                axum::http::header::LOCATION,
                                format!("http://{addr_b}/to-b2"),
                            )],
                        )
                    }
                }),
            )
            .route(
                "/start-same",
                get({
                    let seen_a = Arc::clone(&seen_a);
                    move |headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_a.lock().unwrap().push(("A:/start-same".into(), auth));
                        (
                            StatusCode::FOUND,
                            [(axum::http::header::LOCATION, "/final-a".to_string())],
                        )
                    }
                }),
            )
            .route(
                "/final-a",
                get({
                    let seen_a = Arc::clone(&seen_a);
                    let final_hit_a = Arc::clone(&final_hit_a);
                    move |headers: HeaderMap| async move {
                        final_hit_a.store(true, std::sync::atomic::Ordering::SeqCst);
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        seen_a.lock().unwrap().push(("A:/final-a".into(), auth));
                        (StatusCode::OK, "ok-a")
                    }
                }),
            );
        let addr_a = spawn_mock_server(app_a).await;
        addr_a_holder.set(addr_a).unwrap();

        let key = vec![13_u8; 32];
        let database = Arc::new(Database::open_in_memory().await.unwrap());
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let router = EgressGateway::with_test_transport(
            vec![("current".to_string(), key.clone())],
            Arc::clone(&database),
            client.clone(),
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap()
        .router();

        // 1. Non-redirect 3xx (`304`, `300`) are returned directly without Location.
        let r304 = router
            .clone()
            .oneshot(signed_fetch_request(
                &key,
                "nonce304abcdefghijklmnopqrstuvwxyz0123456789",
                &format!("http://{addr_a}/not-modified"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);

        let r300 = router
            .clone()
            .oneshot(signed_fetch_request(
                &key,
                "nonce300abcdefghijklmnopqrstuvwxyz0123456789",
                &format!("http://{addr_a}/choices"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(r300.status(), StatusCode::MULTIPLE_CHOICES);

        // 2. Authenticated cross-origin redirects (`A -> B`) are refused (KER-11).
        let r_aba = router
            .clone()
            .oneshot(signed_fetch_request(
                &key,
                "nonceabaabcdefghijklmnopqrstuvwxyz0123456789",
                &format!("http://{addr_a}/start-a-b-a"),
                Some("Bearer top-secret"),
            ))
            .await
            .unwrap();
        assert_eq!(r_aba.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            *seen_auth.lock().unwrap(),
            vec![("A:/start-a-b-a".into(), Some("Bearer top-secret".into()))]
        );
        seen_auth.lock().unwrap().clear();

        // 3. Unauthenticated cross-origin redirect (`A -> B -> B`) succeeds.
        let r_abb = router
            .clone()
            .oneshot(signed_fetch_request(
                &key,
                "nonceabbabcdefghijklmnopqrstuvwxyz0123456789",
                &format!("http://{addr_a}/start-a-b-b"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(r_abb.status(), StatusCode::OK);
        assert_eq!(
            *seen_auth.lock().unwrap(),
            vec![
                ("A:/start-a-b-b".into(), None),
                ("B:/to-b2".into(), None),
                ("B:/final-b".into(), None),
            ]
        );
        seen_auth.lock().unwrap().clear();

        // 4. Same-origin A -> A preserves Authorization.
        let r_aa = router
            .clone()
            .oneshot(signed_fetch_request(
                &key,
                "nonceaaabcdefghijklmnopqrstuvwxyz01234567890",
                &format!("http://{addr_a}/start-same"),
                Some("Bearer top-secret"),
            ))
            .await
            .unwrap();
        assert_eq!(r_aa.status(), StatusCode::OK);
        assert_eq!(
            *seen_auth.lock().unwrap(),
            vec![
                ("A:/start-same".into(), Some("Bearer top-secret".into())),
                ("A:/final-a".into(), Some("Bearer top-secret".into())),
            ]
        );

        // 5. Per-hop peer validation: reject intermediate hop B even though A (initial & final) is allowed!
        bounce_final_hit.store(false, std::sync::atomic::Ordering::SeqCst);
        let strict_router = EgressGateway::with_test_transport(
            vec![("current".to_string(), key.clone())],
            Arc::clone(&database),
            client,
            |_| Ok(()),
            move |peer| {
                anyhow::ensure!(peer != addr_b, "intermediate hop peer is non-global");
                Ok(())
            },
        )
        .unwrap()
        .router();
        let rejected = strict_router
            .oneshot(signed_fetch_request(
                &key,
                "noncehopabcdefghijklmnopqrstuvwxyz0123456789",
                &format!("http://{addr_a}/start-a-b-a"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_GATEWAY);
        assert!(
            !bounce_final_hit.load(std::sync::atomic::Ordering::SeqCst),
            "gateway must refuse intermediate bad peer before following its redirect back to A"
        );
    }
}
