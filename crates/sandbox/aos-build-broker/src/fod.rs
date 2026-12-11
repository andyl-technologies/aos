//! Host-side singleflight fixed-output derivation (FOD) fetcher.
//!
//! Concurrent requests for the same `(url, hash_alg, expected_digest, unpack)`
//! key coalesce via a [`tokio::sync::watch`] channel so `N` simultaneous
//! waiters perform exactly **one** upstream fetch. Every response is verified
//! against its declared cryptographic hash (`sha256` or `blake3`) before being
//! inserted into the verified artifact cache; mismatches fail all waiters and
//! are never cached.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, watch};

use crate::promote::parse_expected_digest;

/// Default maximum FOD download size (`256 MiB`).
pub const DEFAULT_MAX_FOD_BYTES: usize = 256 * 1024 * 1024;

/// Cryptographic hash algorithm supported for FOD verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FodHashAlg {
    /// SHA-256.
    Sha256,
    /// BLAKE3.
    Blake3,
}

impl FodHashAlg {
    /// Canonical lowercase algorithm name (`"sha256"` or `"blake3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Deduplication key for [`SingleflightFodFetcher`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FodKey {
    /// Upstream source URL.
    pub url: String,
    /// Expected cryptographic hash algorithm.
    pub hash_alg: FodHashAlg,
    /// Expected digest (hex, Nix base-32, or SRI `<alg>-<base64>`).
    pub expected_digest: String,
    /// Whether the caller expects an unpacked archive (`r:<alg>` semantics).
    pub unpack: bool,
}

/// Verified immutable artifact returned by [`SingleflightFodFetcher::fetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FodArtifact {
    /// Verified raw payload bytes.
    pub bytes: Bytes,
    /// SHA-256 digest of `bytes`.
    pub sha256: [u8; 32],
    /// BLAKE3 digest of `bytes`.
    pub blake3: [u8; 32],
}

/// Errors returned by FOD fetching and verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FodError {
    /// Expected digest string could not be parsed for the declared algorithm.
    #[error("invalid expected FOD digest `{expected}` for `{alg}`")]
    InvalidExpectedDigest {
        /// Declared hash algorithm.
        alg: String,
        /// Malformed expected digest string.
        expected: String,
    },

    /// Fetched payload did not match the expected cryptographic digest.
    #[error("FOD hash mismatch for `{url}` ({alg}): expected `{expected}`, got `{actual}`")]
    HashMismatch {
        /// Upstream URL.
        url: String,
        /// Hash algorithm name.
        alg: String,
        /// Expected hex digest.
        expected: String,
        /// Actual computed hex digest.
        actual: String,
    },

    /// Upstream response exceeded the configured byte limit.
    #[error("FOD payload for `{url}` exceeded {max_bytes} byte limit")]
    SizeLimitExceeded {
        /// Upstream URL.
        url: String,
        /// Configured byte limit.
        max_bytes: usize,
    },

    /// Transport failure while fetching `url`.
    #[error("FOD transport error for `{url}`: {message}")]
    Transport {
        /// Upstream URL.
        url: String,
        /// Human-readable error message.
        message: String,
    },

    /// Upstream leader task terminated unexpectedly before publishing a result.
    #[error("singleflight leader dropped without publishing result for `{url}`")]
    LeaderDropped {
        /// Upstream URL.
        url: String,
    },
}

/// Boxed future returned by [`FodTransport::fetch`].
pub type FodFetchFuture<'a> = Pin<Box<dyn Future<Output = Result<Bytes, FodError>> + Send + 'a>>;

/// Pluggable upstream transport for [`SingleflightFodFetcher`].
pub trait FodTransport: Send + Sync {
    /// Fetches raw bytes for `url`.
    fn fetch<'a>(&'a self, url: &'a str) -> FodFetchFuture<'a>;
}

/// Deterministic in-memory [`FodTransport`] for unit and integration tests.
#[derive(Debug, Default)]
pub struct MemoryTransport {
    objects: RwLock<BTreeMap<String, Bytes>>,
    counts: Mutex<BTreeMap<String, Arc<AtomicUsize>>>,
    delay: Duration,
}

impl MemoryTransport {
    /// Creates an empty [`MemoryTransport`] with an optional artificial fetch
    /// delay for testing concurrent singleflight coalescing.
    #[must_use]
    pub fn new(delay: Duration) -> Self {
        Self {
            objects: RwLock::new(BTreeMap::new()),
            counts: Mutex::new(BTreeMap::new()),
            delay,
        }
    }

    /// Inserts or replaces the payload served for `url`.
    pub async fn insert(&self, url: impl Into<String>, body: impl Into<Bytes>) {
        self.objects.write().await.insert(url.into(), body.into());
    }

    /// Returns the number of upstream fetches executed for `url`.
    pub async fn fetch_count(&self, url: &str) -> usize {
        self.counts
            .lock()
            .await
            .get(url)
            .map_or(0, |counter| counter.load(Ordering::SeqCst))
    }
}

impl FodTransport for MemoryTransport {
    fn fetch<'a>(&'a self, url: &'a str) -> FodFetchFuture<'a> {
        Box::pin(async move {
            let counter = {
                let mut map = self.counts.lock().await;
                Arc::clone(
                    map.entry(url.to_string())
                        .or_insert_with(|| Arc::new(AtomicUsize::new(0))),
                )
            };
            counter.fetch_add(1, Ordering::SeqCst);

            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }

            self.objects
                .read()
                .await
                .get(url)
                .cloned()
                .ok_or_else(|| FodError::Transport {
                    url: url.to_string(),
                    message: "not found in memory transport".to_string(),
                })
        })
    }
}

/// Production HTTP/HTTPS [`FodTransport`] backed by `reqwest::Client`.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    max_bytes: usize,
}

impl ReqwestTransport {
    /// Constructs a [`ReqwestTransport`] enforcing `max_bytes` per download.
    ///
    /// # Errors
    ///
    /// Returns [`FodError::Transport`] if the underlying HTTP client fails to
    /// initialize.
    pub fn new(max_bytes: usize) -> Result<Self, FodError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .map_err(|err| FodError::Transport {
                url: String::new(),
                message: err.to_string(),
            })?;
        Ok(Self { client, max_bytes })
    }
}

impl FodTransport for ReqwestTransport {
    fn fetch<'a>(&'a self, url: &'a str) -> FodFetchFuture<'a> {
        Box::pin(async move {
            let mut resp =
                self.client
                    .get(url)
                    .send()
                    .await
                    .map_err(|err| FodError::Transport {
                        url: url.to_string(),
                        message: err.to_string(),
                    })?;

            if !resp.status().is_success() {
                return Err(FodError::Transport {
                    url: url.to_string(),
                    message: format!("HTTP status {}", resp.status()),
                });
            }

            if let Some(content_len) = resp.content_length()
                && usize::try_from(content_len).is_ok_and(|len| len > self.max_bytes)
            {
                return Err(FodError::SizeLimitExceeded {
                    url: url.to_string(),
                    max_bytes: self.max_bytes,
                });
            }

            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|err| FodError::Transport {
                url: url.to_string(),
                message: err.to_string(),
            })? {
                if buf.len().saturating_add(chunk.len()) > self.max_bytes {
                    return Err(FodError::SizeLimitExceeded {
                        url: url.to_string(),
                        max_bytes: self.max_bytes,
                    });
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(buf))
        })
    }
}

type InflightReceiver = watch::Receiver<Option<Result<FodArtifact, FodError>>>;

/// Host-side singleflight FOD fetcher deduplicating concurrent requests via
/// [`tokio::sync::watch`] channels and verifying cryptographic digests before
/// caching.
pub struct SingleflightFodFetcher {
    transport: Arc<dyn FodTransport>,
    cache: RwLock<BTreeMap<FodKey, FodArtifact>>,
    inflight: Mutex<BTreeMap<FodKey, InflightReceiver>>,
}

impl SingleflightFodFetcher {
    /// Creates a new [`SingleflightFodFetcher`] backed by `transport`.
    #[must_use]
    pub fn new(transport: Arc<dyn FodTransport>) -> Self {
        Self {
            transport,
            cache: RwLock::new(BTreeMap::new()),
            inflight: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns the number of verified artifacts currently cached.
    pub async fn cached_len(&self) -> usize {
        self.cache.read().await.len()
    }

    /// Fetches and verifies the FOD identified by `key`, coalescing concurrent
    /// callers onto a single upstream fetch.
    ///
    /// # Errors
    ///
    /// Returns [`FodError`] if `key.expected_digest` is malformed, the
    /// upstream transport fails, or the cryptographic digest does not match
    /// (in which case nothing is cached).
    pub async fn fetch(&self, key: &FodKey) -> Result<FodArtifact, FodError> {
        let expected =
            parse_expected_digest(key.hash_alg.as_str(), &key.expected_digest).map_err(|_| {
                FodError::InvalidExpectedDigest {
                    alg: key.hash_alg.as_str().to_string(),
                    expected: key.expected_digest.clone(),
                }
            })?;

        if let Some(hit) = self.cache.read().await.get(key).cloned() {
            return Ok(hit);
        }

        let maybe_waiter = {
            let mut inflight = self.inflight.lock().await;
            if let Some(hit) = self.cache.read().await.get(key).cloned() {
                return Ok(hit);
            }
            if let Some(rx) = inflight.get(key) {
                Some(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                inflight.insert(key.clone(), rx);
                drop(inflight);
                return self.run_leader(key, expected, tx).await;
            }
        };

        if let Some(mut rx) = maybe_waiter {
            loop {
                if let Some(outcome) = rx.borrow().clone() {
                    return outcome;
                }
                if rx.changed().await.is_err() {
                    return Err(FodError::LeaderDropped {
                        url: key.url.clone(),
                    });
                }
            }
        }

        Err(FodError::LeaderDropped {
            url: key.url.clone(),
        })
    }

    async fn run_leader(
        &self,
        key: &FodKey,
        expected: [u8; 32],
        tx: watch::Sender<Option<Result<FodArtifact, FodError>>>,
    ) -> Result<FodArtifact, FodError> {
        let result = match self.transport.fetch(&key.url).await {
            Ok(bytes) => {
                let sha256: [u8; 32] = Sha256::digest(&bytes).into();
                let blake3_hash: [u8; 32] = *blake3::hash(&bytes).as_bytes();
                let actual = match key.hash_alg {
                    FodHashAlg::Sha256 => sha256,
                    FodHashAlg::Blake3 => blake3_hash,
                };
                if actual != expected {
                    Err(FodError::HashMismatch {
                        url: key.url.clone(),
                        alg: key.hash_alg.as_str().to_string(),
                        expected: hex::encode(expected),
                        actual: hex::encode(actual),
                    })
                } else {
                    let artifact = FodArtifact {
                        bytes,
                        sha256,
                        blake3: blake3_hash,
                    };
                    self.cache
                        .write()
                        .await
                        .insert(key.clone(), artifact.clone());
                    Ok(artifact)
                }
            }
            Err(err) => Err(err),
        };

        let _ = tx.send(Some(result.clone()));
        self.inflight.lock().await.remove(key);
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_fetches_to_one_upstream_call() {
        let transport = Arc::new(MemoryTransport::new(Duration::from_millis(25)));
        let body = Bytes::from_static(b"deterministic tarball payload");
        let url = "https://mirror.example.invalid/pkg.tar.gz";
        transport.insert(url, body.clone()).await;

        let expected_sha = hex::encode(Sha256::digest(&body));
        let key = FodKey {
            url: url.to_string(),
            hash_alg: FodHashAlg::Sha256,
            expected_digest: expected_sha,
            unpack: false,
        };

        let fetcher = Arc::new(SingleflightFodFetcher::new(transport.clone()));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let f = Arc::clone(&fetcher);
            let k = key.clone();
            handles.push(tokio::spawn(async move { f.fetch(&k).await }));
        }

        for h in handles {
            let artifact = h.await.unwrap().unwrap();
            assert_eq!(artifact.bytes, body);
        }

        assert_eq!(transport.fetch_count(url).await, 1);
        assert_eq!(fetcher.cached_len().await, 1);

        // Subsequent fetch hits cache without calling transport again.
        let again = fetcher.fetch(&key).await.unwrap();
        assert_eq!(again.bytes, body);
        assert_eq!(transport.fetch_count(url).await, 1);
    }

    #[tokio::test]
    async fn hash_mismatch_fails_all_waiters_and_does_not_cache() {
        let transport = Arc::new(MemoryTransport::new(Duration::from_millis(15)));
        let url = "https://mirror.example.invalid/corrupt.tar.gz";
        transport
            .insert(url, Bytes::from_static(b"corrupted"))
            .await;

        let key = FodKey {
            url: url.to_string(),
            hash_alg: FodHashAlg::Blake3,
            expected_digest: "f".repeat(64),
            unpack: false,
        };

        let fetcher = Arc::new(SingleflightFodFetcher::new(transport.clone()));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let f = Arc::clone(&fetcher);
            let k = key.clone();
            handles.push(tokio::spawn(async move { f.fetch(&k).await }));
        }

        for h in handles {
            let res = h.await.unwrap();
            assert!(matches!(res, Err(FodError::HashMismatch { .. })));
        }

        assert_eq!(transport.fetch_count(url).await, 1);
        assert_eq!(fetcher.cached_len().await, 0);
    }
}
