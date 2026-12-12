//! Remote HTTP `.narinfo` and NAR `HEAD` probing for cache validation.

use anyhow::Result;
use aos_nar::info as narinfo;
use aos_registry_format::consumer::CacheEntry;

use super::{CacheValidationEntry, CacheValidationResult};

/// Maximum `.narinfo` response size accepted from a remote cache probe.
///
/// Matches the repository-wide 1 MiB narinfo cap so a misbehaving or hostile
/// mirror cannot exhaust memory during `apr validate`.
const MAX_NARINFO_BYTES: usize = 1024 * 1024;

/// Reads a UTF-8 HTTP response body up to `max_bytes` without buffering an
/// unbounded stream in memory.
async fn read_bounded_utf8_body(response: reqwest::Response, max_bytes: usize) -> Result<String> {
    aos_http::body::read_utf8_capped(response, max_bytes as u64)
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("response exceeds the {max_bytes}-byte limit")
            }
            aos_http::body::BodyReadError::InvalidUtf8(err) => {
                anyhow::Error::new(err).context("response body is not valid UTF-8")
            }
            other => anyhow::Error::new(other).context("reading response chunk"),
        })
}

/// Probe each mirror for one entry: fetch the `.narinfo`, cross-check its
/// store path and NAR hash against the registry metadata, then `HEAD` the
/// NAR it references. The first cache that fully matches wins; every
/// per-cache failure is accumulated as a detail string for diagnostics.
pub(super) async fn validate_cache_entry(
    client: &reqwest::Client,
    mirrors: &[CacheEntry],
    entry: CacheValidationEntry,
) -> CacheValidationResult {
    let mut details = Vec::new();
    for cache in mirrors {
        let base = cache.url.trim_end_matches('/');
        let narinfo_url = aos_registry_client::registry::transport::join_cache_url(
            base,
            &format!("{}.narinfo", entry.store_hash),
        );

        let narinfo = match client.get(&narinfo_url).send().await {
            Ok(response) if response.status().is_success() => {
                match read_bounded_utf8_body(response, MAX_NARINFO_BYTES).await {
                    Ok(text) => match narinfo::parse(&text) {
                        Ok(narinfo) => narinfo,
                        Err(err) => {
                            details.push(format!("{narinfo_url}: invalid narinfo: {err}"));
                            continue;
                        }
                    },
                    Err(err) => {
                        details.push(format!("{narinfo_url}: failed reading narinfo body: {err}"));
                        continue;
                    }
                }
            }
            Ok(response) => {
                details.push(format!("{narinfo_url}: HTTP {}", response.status()));
                continue;
            }
            Err(err) => {
                details.push(format!("{narinfo_url}: {err}"));
                continue;
            }
        };

        if narinfo.store_path != entry.store_path {
            details.push(format!(
                "{narinfo_url}: narinfo store path {} did not match registry path {}",
                narinfo.store_path, entry.store_path
            ));
            continue;
        }
        // Registry hashes may be SRI (legacy TOML) or nixbase32 (store/ graph
        // map); narinfo hashes vary by emitter. Compare normalized, and
        // accept the cache if it serves ANY blessed realisation.
        let narinfo_norm = aos_nar::cache::normalize_sha256_nix32(&narinfo.nar_hash);
        if !entry
            .nar_hashes
            .iter()
            .any(|expected| aos_nar::cache::normalize_sha256_nix32(expected) == narinfo_norm)
        {
            details.push(format!(
                "{narinfo_url}: narinfo NarHash {} matched none of the registry NarHash(es) [{}]",
                narinfo.nar_hash,
                entry.nar_hashes.join(", ")
            ));
            continue;
        }

        let nar_url = aos_registry_client::registry::transport::join_cache_url(base, &narinfo.url);
        match client.head(&nar_url).send().await {
            Ok(response) if response.status().is_success() => {
                return CacheValidationResult {
                    entry,
                    found: true,
                    details,
                };
            }
            Ok(response) => {
                details.push(format!("{nar_url}: HTTP {}", response.status()));
            }
            Err(err) => {
                details.push(format!("{nar_url}: {err}"));
            }
        }
    }

    CacheValidationResult {
        entry,
        found: false,
        details,
    }
}

#[cfg(test)]
mod bounded_body_tests {
    use super::*;
    use aos_http::test_server::{TestHttpServer, TestResponse};

    async fn serve_once(body: Vec<u8>, chunked: bool) -> TestHttpServer {
        let response = if chunked {
            TestResponse::chunked(200, &[&body])
        } else {
            TestResponse::status(200, "OK", body)
        };
        TestHttpServer::serve_raw_once(response.into_bytes())
            .await
            .expect("bind loopback")
    }

    #[tokio::test]
    async fn read_bounded_utf8_body_enforces_limit_for_sized_and_chunked_responses() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("build client");

        let exact_server = serve_once(b"hello".to_vec(), false).await;
        let resp = client
            .get(exact_server.url("/test.narinfo"))
            .send()
            .await
            .expect("get exact");
        assert_eq!(
            read_bounded_utf8_body(resp, 5).await.expect("within limit"),
            "hello"
        );

        let sized_over = serve_once(b"hello!".to_vec(), false).await;
        let resp = client
            .get(sized_over.url("/test.narinfo"))
            .send()
            .await
            .expect("get sized over");
        assert!(read_bounded_utf8_body(resp, 5).await.is_err());

        let chunked_over = serve_once(b"hello!".to_vec(), true).await;
        let resp = client
            .get(chunked_over.url("/test.narinfo"))
            .send()
            .await
            .expect("get chunked over");
        assert!(read_bounded_utf8_body(resp, 5).await.is_err());
    }
}
