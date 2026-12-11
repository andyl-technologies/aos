//! Transfer engine -- the main public API.
//!
//! Orchestrates downloads/uploads using the connection pool, protocol layer,
//! retry logic, hash verification, and progress tracking.
//! All transfers use a streaming/chunked architecture: hash verification
//! and progress tracking happen per-chunk during the transfer rather than
//! after it completes.

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use futures_util::{StreamExt, stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::auth::{AuthStore, Credential};
use crate::hash::StreamingHasher;
use crate::pool::{ConnectionPool, PoolConfig};
use crate::progress::{NoopObserver, TransferEvent, TransferObserver};
use crate::protocol::{self, ByteStream, Protocol};
use crate::retry::{self, ErrorClass, RetryConfig, classify_error};
use crate::types::{HashSpec, Method, TransferOutput, TransferRequest, TransferResult};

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

/// Control decision returned by one retryable transfer attempt.
enum AttemptOutcome {
    /// Transfer finished cleanly with a verified result.
    Completed(TransferResult),
    /// Transfer failed transiently and may be retried on the next attempt.
    Retry(anyhow::Error),
    /// Transfer failed permanently (observer already notified).
    Abort(anyhow::Error),
}

/// Active output sink opened for one streaming GET attempt.
struct OpenedOutput {
    file_sink: Option<tokio::fs::File>,
    memory_sink: Option<Vec<u8>>,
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
    min_speed: Option<u64>,
    min_speed_duration: Duration,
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

    async fn stream_attempt(
        &self,
        request: &TransferRequest,
        mut result: TransferResult,
        mut stream: ByteStream,
        observer: &dyn TransferObserver,
    ) -> Result<AttemptOutcome> {
        let url = &request.url;
        if let (Some(maximum), Some(content_length)) =
            (request.maximum_bytes, result.content_length)
        {
            let projected = result
                .bytes_transferred
                .checked_add(content_length)
                .ok_or_else(|| anyhow::anyhow!("transfer byte count overflow for {url}"))?;
            if projected > maximum {
                let err = anyhow::anyhow!("response from {url} exceeds the {maximum} byte limit");
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Ok(AttemptOutcome::Abort(err));
            }
        }

        let mut hasher = request
            .hash
            .as_ref()
            .map(|h| StreamingHasher::with_expected(h.algorithm, &h.expected));
        let mut bytes_transferred: u64 = result.bytes_transferred;
        let resumed_bytes = result.bytes_transferred;
        let total_bytes = result
            .content_length
            .and_then(|remaining| resumed_bytes.checked_add(remaining));
        let transfer_start = Instant::now();
        let mut received_this_attempt = 0_u64;

        observer.observe(TransferEvent::Started {
            url,
            total_bytes,
            resumed_bytes,
        });

        let mut opened = open_stream_output(&request.output, result.resumed, &mut hasher).await?;

        let mut stream_failure = None;
        while let Some(chunk_result) = stream.next().await {
            let chunk = match chunk_result {
                Ok(chunk) => chunk,
                Err(error) => {
                    stream_failure = Some(error);
                    break;
                }
            };
            let next_bytes = bytes_transferred
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("transfer byte count overflow for {url}"))?;
            if let Some(maximum) = request.maximum_bytes
                && next_bytes > maximum
            {
                let err = anyhow::anyhow!("response from {url} exceeds the {maximum} byte limit");
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Ok(AttemptOutcome::Abort(err));
            }

            if let Some(ref mut h) = hasher {
                h.update(&chunk);
            }

            write_stream_chunk(&request.output, &mut opened, &chunk).await?;

            bytes_transferred = next_bytes;
            received_this_attempt = received_this_attempt
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("transfer byte count overflow for {url}"))?;
            observer.observe(TransferEvent::Progress {
                url,
                transferred_bytes: bytes_transferred,
                total_bytes,
            });

            if let Err(err) = self.check_min_speed(url, transfer_start, received_this_attempt) {
                observer.observe(TransferEvent::Failed { url, error: &err });
                return Ok(AttemptOutcome::Abort(err));
            }
        }

        if stream_failure.is_none()
            && request
                .expected_size
                .is_some_and(|expected| bytes_transferred != expected)
        {
            let expected = request.expected_size.unwrap_or_default();
            stream_failure = Some(anyhow::anyhow!(
                "response from {url} ended at {bytes_transferred} bytes, expected {expected}"
            ));
        }

        if let Some(error) = stream_failure {
            if matches!(request.output, TransferOutput::Callback(_)) {
                observer.observe(TransferEvent::Failed { url, error: &error });
                return Ok(AttemptOutcome::Abort(error.context(
                    "streaming callback transfers cannot be replayed after a partial response",
                )));
            }
            return Ok(AttemptOutcome::Retry(error));
        }

        if let TransferOutput::Sink(ref sink) = request.output {
            sink.flush()?;
        }
        if let Some(ref mut f) = opened.file_sink {
            f.flush().await?;
        }

        if let Some(hasher) = hasher
            && let Err(err) =
                verify_stream_hash(url, request.hash.as_ref(), hasher, &mut result, observer)
        {
            return Ok(AttemptOutcome::Abort(err));
        }

        result.bytes_transferred = bytes_transferred;
        result.body = opened.memory_sink;

        observer.observe(TransferEvent::Completed {
            url,
            transferred_bytes: bytes_transferred,
        });
        Ok(AttemptOutcome::Completed(result))
    }

    fn check_min_speed(
        &self,
        url: &str,
        transfer_start: Instant,
        received_this_attempt: u64,
    ) -> Result<()> {
        let Some(min_speed) = self.min_speed else {
            return Ok(());
        };
        let elapsed = transfer_start.elapsed();
        if elapsed > self.min_speed_duration {
            let elapsed_nanos = elapsed.as_nanos().max(1);
            let speed =
                u128::from(received_this_attempt).saturating_mul(1_000_000_000) / elapsed_nanos;
            if speed < u128::from(min_speed) {
                anyhow::bail!(
                    "transfer speed {} B/s below minimum {} B/s for {}",
                    speed,
                    min_speed,
                    url
                );
            }
        }
        Ok(())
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

async fn open_stream_output(
    output: &TransferOutput,
    resumed: bool,
    hasher: &mut Option<StreamingHasher>,
) -> Result<OpenedOutput> {
    let mut file_sink = None;
    let mut memory_sink = None;

    match output {
        TransferOutput::File(path) => {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            if resumed && let Some(prefix_hasher) = hasher.as_mut() {
                hash_file_prefix(path, prefix_hasher).await?;
            }
            let file = if resumed {
                tokio::fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .await?
            } else {
                tokio::fs::File::create(path).await?
            };
            file_sink = Some(file);
        }
        TransferOutput::Memory => {
            memory_sink = Some(Vec::new());
        }
        TransferOutput::Callback(_) | TransferOutput::Sink(_) => {}
    }

    Ok(OpenedOutput {
        file_sink,
        memory_sink,
    })
}

async fn write_stream_chunk(
    output: &TransferOutput,
    opened: &mut OpenedOutput,
    chunk: &[u8],
) -> Result<()> {
    if let Some(ref mut f) = opened.file_sink {
        f.write_all(chunk).await?;
    } else if let Some(ref mut buf) = opened.memory_sink {
        buf.extend_from_slice(chunk);
    } else if let TransferOutput::Callback(cb) = output {
        cb(chunk)?;
    } else if let TransferOutput::Sink(sink) = output {
        sink.write(chunk)?;
    }
    Ok(())
}

fn verify_stream_hash(
    url: &str,
    hash_spec: Option<&HashSpec>,
    hasher: StreamingHasher,
    result: &mut TransferResult,
    observer: &dyn TransferObserver,
) -> Result<()> {
    observer.observe(TransferEvent::Verifying { url });
    let hash_result = hasher.finalize();
    result.hash = Some(hash_result.hex.clone());

    if let Some(false) = hash_result.matched {
        let err = anyhow::anyhow!(
            "hash mismatch for {}: expected {}, got {}",
            url,
            hash_spec.map(|h| h.expected.as_str()).unwrap_or("?"),
            hash_result.hex
        );
        observer.observe(TransferEvent::Failed { url, error: &err });
        return Err(err);
    }
    Ok(())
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

/// Adds a validated partial file's existing bytes to whole-object hashing.
async fn hash_file_prefix(path: &std::path::Path, hasher: &mut StreamingHasher) -> Result<()> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        hasher.update(&buffer[..read]);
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
fn extract_host(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
}
