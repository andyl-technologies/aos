//! Core [`TransferEngine`] configuration, retry orchestration, and protocol dispatch.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use futures_util::{StreamExt, stream};

use crate::auth::{AuthStore, Credential};
use crate::hash::StreamingHasher;
use crate::pool::{ConnectionPool, PoolConfig};
use crate::progress::{NoopObserver, TransferEvent, TransferObserver};
use crate::protocol::{self, Protocol};
use crate::retry::{self, ErrorClass, RetryConfig, classify_error};
use crate::types::{Method, TransferOutput, TransferRequest, TransferResult};

use super::AttemptOutcome;

/// Configuration for the transfer engine.
#[derive(Debug, Clone)]
pub struct TransferEngineConfig {
    /// Connection pool configuration.
    pub pool: PoolConfig,
    /// Retry configuration.
    pub retry: RetryConfig,
    /// Minimum speed in bytes/sec. Abort transfer if below this for too long.
    /// `None` disables the check.
    pub min_speed: Option<u64>,
    /// Grace period before `min_speed` is enforced. The average speed
    /// since the start of the transfer is checked only after this much
    /// time has elapsed.
    pub min_speed_duration: Duration,
    /// Whether HTTP downloads may follow redirects.
    ///
    /// Disable this for signed URLs whose origin and redirect policy are part
    /// of the caller's security boundary.
    pub follow_http_redirects: bool,
}

impl Default for TransferEngineConfig {
    fn default() -> Self {
        Self {
            pool: PoolConfig::default(),
            retry: RetryConfig::default(),
            min_speed: None,
            min_speed_duration: Duration::from_secs(30),
            follow_http_redirects: true,
        }
    }
}

/// The transfer engine -- primary interface for all network operations.
///
/// Manages connection pooling, retry logic, hash verification, and progress
/// reporting. All transfers use streaming I/O: hash and progress are applied
/// per-chunk.
pub struct TransferEngine {
    pool: ConnectionPool,
    http: Arc<dyn Protocol>,
    auth: AuthStore,
    retry: RetryConfig,
    pub(super) min_speed: Option<u64>,
    pub(super) min_speed_duration: Duration,
}

impl TransferEngine {
    /// Returns retry policy to sibling manager layers.
    pub(crate) fn retry_config(&self) -> &RetryConfig {
        &self.retry
    }

    /// Create a new transfer engine with the given configuration.
    ///
    /// The engine starts with an empty [`AuthStore`] (add credentials
    /// via [`auth`](TransferEngine::auth)).
    pub fn new(config: TransferEngineConfig) -> Self {
        let http = Arc::new(
            protocol::http::HttpProtocol::with_pool_config_and_redirects(
                &config.pool,
                config.follow_http_redirects,
            ),
        );

        Self {
            pool: ConnectionPool::new(config.pool),
            http,
            auth: AuthStore::new(),
            retry: config.retry,
            min_speed: config.min_speed,
            min_speed_duration: config.min_speed_duration,
        }
    }

    /// Uses an existing HTTP client while preserving the engine's policy.
    ///
    /// HTTP connections and client-supplied headers are shared with the caller.
    pub fn with_http_client(config: TransferEngineConfig, client: reqwest::Client) -> Self {
        let mut engine = Self::new(config);
        engine.http = Arc::new(protocol::http::HttpProtocol::with_client(client));
        engine
    }

    /// Get a reference to the auth store for adding credentials.
    pub fn auth(&self) -> &AuthStore {
        &self.auth
    }

    /// Get a reference to the connection pool.
    pub fn pool(&self) -> &ConnectionPool {
        &self.pool
    }

    /// Execute a single transfer with streaming hash and retry.
    ///
    /// GET requests use the streaming path: the response body is
    /// processed chunk-by-chunk, with hash updates and minimum-speed
    /// enforcement applied per chunk as it is written to the request's
    /// output. Other methods go through the protocol's buffered `execute`
    /// path, with hashing applied afterwards.
    ///
    /// Transient failures are retried per the engine's [`RetryConfig`]
    /// with exponential backoff. A 401 response additionally triggers
    /// one token-refresh attempt (see [`AuthStore::refresh_token`])
    /// before retrying.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    ///
    /// - the URL scheme is unsupported,
    /// - the transfer fails with a permanent error (e.g. HTTP 4xx), or
    ///   keeps failing transiently until retries are exhausted,
    /// - the computed hash does not match the request's [`HashSpec`](crate::types::HashSpec),
    /// - the response body exceeds [`TransferRequest::maximum_bytes`],
    /// - the average speed stays below the configured minimum after
    ///   the grace period, or
    /// - writing to the output destination fails.
    pub async fn execute(&self, request: TransferRequest) -> Result<TransferResult> {
        self.execute_observed(request, &NoopObserver).await
    }

    /// Executes one transfer and reports its structured lifecycle events.
    ///
    /// The observer belongs only to this operation, so concurrent callers can
    /// share one engine without sharing UI state.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`execute`](Self::execute).
    pub async fn execute_observed(
        &self,
        request: TransferRequest,
        observer: &dyn TransferObserver,
    ) -> Result<TransferResult> {
        let url = request.url.clone();
        let host = extract_host(&url).unwrap_or_else(|| "unknown".to_string());
        let proto = self.resolve_protocol(&request, observer)?;

        let mut last_err: Option<anyhow::Error> = None;
        let mut token_refreshed = false;

        for attempt in 0..self.retry.max_attempts {
            if attempt > 0 {
                let delay = retry::compute_retry_delay(&self.retry, attempt - 1);
                if let Some(error) = last_err.as_ref() {
                    observer.observe(TransferEvent::Retrying {
                        url: &url,
                        attempt: attempt + 1,
                        delay,
                        error,
                    });
                }
                tracing::debug!(attempt, delay_ms = delay.as_millis(), "retrying");
                tokio::time::sleep(delay).await;
            }

            let _permit = self.pool.acquire(&host).await?;
            let credential = self.auth.get(&url);

            let outcome = if request.method == Method::Get {
                match proto.stream(&request, credential.as_ref()).await {
                    Ok((result, stream)) => {
                        self.stream_attempt(&request, result, stream, observer)
                            .await?
                    }
                    Err(err) => {
                        self.classify_attempt_error(
                            &url,
                            attempt,
                            err,
                            &mut token_refreshed,
                            observer,
                        )
                        .await
                    }
                }
            } else {
                match self
                    .execute_non_get_attempt(
                        &request,
                        proto.as_ref(),
                        credential.as_ref(),
                        observer,
                    )
                    .await
                {
                    Ok(result) => return Ok(result),
                    Err((fatal, err)) if fatal => return Err(err),
                    Err((_, err)) => {
                        self.classify_attempt_error(
                            &url,
                            attempt,
                            err,
                            &mut token_refreshed,
                            observer,
                        )
                        .await
                    }
                }
            };

            match outcome {
                AttemptOutcome::Completed(result) => return Ok(result),
                AttemptOutcome::Retry(err) => last_err = Some(err),
                AttemptOutcome::Abort(err) => return Err(err),
            }
        }

        let err = last_err.unwrap_or_else(|| anyhow::anyhow!("transfer failed after retries"));
        observer.observe(TransferEvent::Failed {
            url: &url,
            error: &err,
        });
        Err(err)
    }

    fn resolve_protocol(
        &self,
        request: &TransferRequest,
        observer: &dyn TransferObserver,
    ) -> Result<Arc<dyn Protocol>> {
        let proto = match self.protocol_for_url(&request.url) {
            Ok(proto) => proto,
            Err(error) => {
                observer.observe(TransferEvent::Failed {
                    url: &request.url,
                    error: &error,
                });
                return Err(error);
            }
        };
        if request.resume
            && matches!(request.output, TransferOutput::Sink(_))
            && !proto.supports_resume()
        {
            let error = anyhow::anyhow!("protocol does not support replayable sink continuation");
            observer.observe(TransferEvent::Failed {
                url: &request.url,
                error: &error,
            });
            return Err(error);
        }
        Ok(proto)
    }

    async fn execute_non_get_attempt(
        &self,
        request: &TransferRequest,
        proto: &dyn Protocol,
        credential: Option<&Credential>,
        observer: &dyn TransferObserver,
    ) -> std::result::Result<TransferResult, (bool, anyhow::Error)> {
        let url = &request.url;
        observer.observe(TransferEvent::Started {
            url,
            total_bytes: request_body_length(request).await,
            resumed_bytes: 0,
        });
        let result = proto
            .execute(request, credential)
            .await
            .map_err(|err| (false, err))?;

        if let Some(maximum) = request.maximum_bytes
            && result.bytes_transferred > maximum
        {
            let error = anyhow::anyhow!("response from {url} exceeds the {maximum} byte limit");
            observer.observe(TransferEvent::Failed { url, error: &error });
            return Err((true, error));
        }

        // Hash verification on body if available.
        if let (Some(spec), Some(body)) = (&request.hash, &result.body) {
            let mut hasher = StreamingHasher::with_expected(spec.algorithm, &spec.expected);
            hasher.update(body);
            let hash_result = hasher.finalize();

            if let Some(false) = hash_result.matched {
                let err = anyhow::anyhow!(
                    "hash mismatch for {}: expected {}, got {}",
                    url,
                    spec.expected,
                    hash_result.hex
                );
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Err((true, err));
            }
        }

        observer.observe(TransferEvent::Progress {
            url,
            transferred_bytes: result.bytes_transferred,
            total_bytes: result.content_length,
        });
        observer.observe(TransferEvent::Completed {
            url,
            transferred_bytes: result.bytes_transferred,
        });
        Ok(result)
    }

    async fn classify_attempt_error(
        &self,
        url: &str,
        attempt: u32,
        err: anyhow::Error,
        token_refreshed: &mut bool,
        observer: &dyn TransferObserver,
    ) -> AttemptOutcome {
        // Check for 401 and attempt token refresh.
        if !*token_refreshed {
            let err_msg = err.to_string();
            let is_401 = err
                .downcast_ref::<reqwest::Error>()
                .and_then(|e| e.status())
                .is_some_and(|s| s == reqwest::StatusCode::UNAUTHORIZED)
                || err_msg.contains("HTTP 401");

            if is_401
                && let Some(ref host_str) = extract_host(url)
                && let Ok(http_client) = crate::http_client::default_client()
                && self
                    .auth
                    .refresh_token(host_str, &http_client)
                    .await
                    .unwrap_or(false)
            {
                tracing::info!("refreshed auth token for {host_str}, retrying");
                *token_refreshed = true;
                return AttemptOutcome::Retry(err);
            }
        }

        let class = classify_error(None, &err);
        if class == ErrorClass::Permanent {
            observer.observe(TransferEvent::Failed { url, error: &err });
            return AttemptOutcome::Abort(err);
        }
        tracing::debug!(attempt, "transient error, will retry: {}", err);
        AttemptOutcome::Retry(err)
    }

    /// Execute a single transfer directly via the protocol layer.
    ///
    /// This is the lower-level path used for HEAD requests and transfers
    /// that don't need retry wrapping. Bandwidth limiting and hash
    /// verification (when the body is buffered) are still applied.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL scheme is unsupported, the protocol
    /// operation fails, or the buffered body fails hash verification.
    async fn execute_direct(&self, request: &TransferRequest) -> Result<TransferResult> {
        let url = &request.url;
        let host = extract_host(url).unwrap_or_else(|| "unknown".to_string());
        let credential = self.auth.get(url);
        let proto = self.protocol_for_url(url)?;

        let _permit = self.pool.acquire(&host).await?;

        let mut result = proto.execute(request, credential.as_ref()).await?;

        // Hash verification on body if available.
        if let (Some(spec), Some(body)) = (&request.hash, &result.body) {
            let mut hasher = StreamingHasher::with_expected(spec.algorithm, &spec.expected);
            hasher.update(body);
            let hash_result = hasher.finalize();
            result.hash = Some(hash_result.hex.clone());

            if let Some(false) = hash_result.matched {
                anyhow::bail!(
                    "hash mismatch for {}: expected {}, got {}",
                    url,
                    spec.expected,
                    hash_result.hex
                );
            }
        }

        Ok(result)
    }

    /// Execute multiple transfers in parallel.
    ///
    /// Every entry runs through [`execute_observed`](Self::execute_observed),
    /// so batch operation preserves request bodies, destinations, integrity
    /// checks, retry, and resume semantics. Concurrency is bounded by the
    /// connection pool's global limit, with the pool applying its per-host
    /// limit to actual protocol requests.
    pub async fn execute_batch(
        &self,
        requests: Vec<TransferRequest>,
    ) -> Vec<Result<TransferResult>> {
        if requests.is_empty() {
            return Vec::new();
        }

        let concurrency = self.pool.config().max_total_connections.max(1);
        let mut unordered = stream::iter(requests.into_iter().enumerate())
            .map(|(index, request)| async move {
                let result = self.execute_observed(request, &NoopObserver).await;
                (index, result)
            })
            .buffer_unordered(concurrency)
            .collect::<Vec<_>>()
            .await;
        unordered.sort_by_key(|(index, _)| *index);
        unordered.into_iter().map(|(_, result)| result).collect()
    }

    /// HEAD request -- check existence and get content-length.
    ///
    /// For most protocols a missing resource is reported as a result
    /// with status 404 rather than an error, so callers can probe for
    /// existence.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL scheme is unsupported or the
    /// underlying protocol operation fails (e.g. connection or
    /// authentication failure). No retries are performed.
    pub async fn head(&self, url: &str) -> Result<TransferResult> {
        let request = TransferRequest::head(url);
        self.execute_direct(&request).await
    }

    /// Batch HEAD requests in parallel.
    ///
    /// Returns one `Result` per URL, in input order; see
    /// [`execute_batch`](TransferEngine::execute_batch) for the
    /// concurrency and retry semantics.
    pub async fn head_batch(&self, urls: &[&str]) -> Vec<Result<TransferResult>> {
        let requests: Vec<TransferRequest> =
            urls.iter().map(|url| TransferRequest::head(url)).collect();
        self.execute_batch(requests).await
    }

    /// Selects the engine-owned HTTP client or a shared non-HTTP protocol.
    fn protocol_for_url(&self, url: &str) -> Result<Arc<dyn Protocol>> {
        let scheme = url
            .split_once("://")
            .map(|(scheme, _)| scheme)
            .unwrap_or_default();
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            return Ok(Arc::clone(&self.http));
        }
        protocol::for_url(url)
    }
}

/// Returns the exact request body length when it is cheaply knowable.
async fn request_body_length(request: &TransferRequest) -> Option<u64> {
    match request.body.as_ref() {
        Some(crate::types::TransferBody::File(path)) => tokio::fs::metadata(path)
            .await
            .ok()
            .map(|metadata| metadata.len()),
        Some(crate::types::TransferBody::Bytes(bytes)) => u64::try_from(bytes.len()).ok(),
        Some(crate::types::TransferBody::Stream(_)) | None => None,
    }
}

impl std::fmt::Debug for TransferEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferEngine")
            .field("pool", &self.pool)
            .field("http", &"HttpProtocol")
            .field("auth", &self.auth)
            .field("retry", &self.retry)
            .finish()
    }
}

/// Extract the host from a URL string.
pub(super) fn extract_host(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
}
