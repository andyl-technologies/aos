//! Real HTTP origin fixtures for cache bypass, overload and cancellation.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::{Router, extract::State, routing::get};
use http::{HeaderMap, Method, Response};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use super::*;

type Reply = Response<Vec<u8>>;
type Cache = Arc<Mutex<BTreeMap<String, (i64, Reply)>>>;

#[derive(Clone)]
struct Origin {
    calls: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

struct Fixture {
    address: std::net::SocketAddr,
    origin: Origin,
    cache: Cache,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn fixture() -> Fixture {
    let origin = Origin {
        calls: Arc::new(AtomicUsize::new(0)),
        started: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    };
    let app = Router::new()
        .route(
            "/immutable",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                (
                    [
                        ("cache-control", "public, max-age=3600, immutable"),
                        ("vary", "Accept-Encoding"),
                    ],
                    "approved-public-metadata",
                )
            }),
        )
        .route(
            "/private",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                (
                    [("cache-control", "private, no-store")],
                    "private-origin-response",
                )
            }),
        )
        .route(
            "/browse-html",
            get(|State(origin): State<Origin>| async move {
                let count = origin.calls.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    [("content-type", "text/html; charset=utf-8")],
                    format!("<html><body>browse-page-{count}</body></html>"),
                )
            }),
        )
        .route(
            "/browse-html-private",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                (
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "private, no-store"),
                    ],
                    "<html><body>private-browse</body></html>",
                )
            }),
        )
        .route(
            "/browse-html-set-cookie",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                (
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("set-cookie", "__Host-aos_session=secret; Path=/"),
                    ],
                    "<html><body>cookie-browse</body></html>",
                )
            }),
        )
        .route(
            "/browse-html-vis-private",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                (
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        (VISIBILITY_REVISION_HEADER, "private"),
                    ],
                    "<html><body>vis-private-browse</body></html>",
                )
            }),
        )
        .route(
            "/browse-html-not-found",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                (
                    axum::http::StatusCode::NOT_FOUND,
                    [("content-type", "text/html; charset=utf-8")],
                    "<html><body>not-found</body></html>",
                )
            }),
        )
        .route(
            "/held",
            get(|State(origin): State<Origin>| async move {
                origin.calls.fetch_add(1, Ordering::SeqCst);
                origin.started.notify_one();
                origin.release.notified().await;
                "completed-origin-response"
            }),
        )
        .with_state(origin.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Fixture {
        address,
        origin,
        cache: Arc::new(Mutex::new(BTreeMap::new())),
        server,
    }
}

struct HttpFront {
    address: std::net::SocketAddr,
    path: &'static str,
    cache: Cache,
    now: i64,
    cache_unavailable: bool,
}

impl Fixture {
    fn transport(&self, path: &'static str, now: i64) -> HttpFront {
        HttpFront {
            address: self.address,
            path,
            cache: Arc::clone(&self.cache),
            now,
            cache_unavailable: false,
        }
    }
}

#[async_trait::async_trait]
impl FrontTransport for HttpFront {
    type Response = Reply;
    type Error = io::Error;

    async fn cached(&mut self, key: &str) -> io::Result<Option<Reply>> {
        if self.cache_unavailable {
            return Err(io::Error::other("cache read unavailable"));
        }
        Ok(self
            .cache
            .lock()
            .unwrap()
            .get(key)
            .and_then(|(expiry, response)| (*expiry > self.now).then(|| response.clone())))
    }

    async fn origin(&mut self) -> io::Result<Reply> {
        let mut stream = TcpStream::connect(self.address).await?;
        stream
            .write_all(
                format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    self.path, self.address,
                )
                .as_bytes(),
            )
            .await?;
        let mut bytes = Vec::new();
        stream.take(1024 * 1024).read_to_end(&mut bytes).await?;
        let split = bytes
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let headers = std::str::from_utf8(&bytes[..split]).unwrap();
        let mut lines = headers.lines();
        let status = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let mut response = Response::builder().status(status);
        for line in lines {
            let (name, value) = line.split_once(':').unwrap();
            response = response.header(name, value.trim());
        }
        Ok(response.body(bytes[split + 4..].to_vec()).unwrap())
    }

    async fn store(&mut self, key: &str, response: &mut Reply) -> io::Result<()> {
        if self.cache_unavailable {
            return Err(io::Error::other("cache write unavailable"));
        }
        if let Some(policy) = front_response_policy(
            response.status().as_u16(),
            response.headers(),
            response.body().len(),
        ) && let Some(store_key) = cache_store_key(key, response.headers())
        {
            self.cache.lock().unwrap().insert(
                store_key.to_owned(),
                (self.now + policy.age_secs(), response.clone()),
            );
        }
        Ok(())
    }

    fn refused(&self, refusal: Refusal) -> io::Result<Reply> {
        Ok(Response::builder()
            .status(if refusal == Refusal::RateLimited {
                429
            } else {
                503
            })
            .body(Vec::new())
            .unwrap())
    }
}

fn key(headers: &HeaderMap) -> Option<String> {
    request_key(
        "deployment",
        "asset-build",
        BrowseCacheRevision::default(),
        &Method::GET,
        &url::Url::parse("https://public.invalid/example/-/packages").unwrap(),
        headers,
    )
}

#[test]
fn byte_cache_binds_fresh_grant_source_and_never_shares_private_or_large_bodies() {
    use aos_hub_db::hybrid_ingress::HybridDeliveryBinding;
    use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;

    let target = HybridDeliveryTarget {
        object_key: "objects/immutable-metadata".into(),
        external_binding: Some(HybridDeliveryBinding {
            binding_id: 7,
            binding_resource_version: 3,
        }),
        object_size: 32,
        object_etag: "\"original-etag\"".into(),
        content_type: "application/json".into(),
        cache_control: "public, max-age=3600, immutable".into(),
        producer_document: false,
        planned_response: None,
    };
    let url = url::Url::parse("https://public.invalid/registry/object").unwrap();
    let headers = HeaderMap::new();
    assert_eq!(
        origin_class(&Method::GET, &url, &headers),
        OriginClass::Control
    );
    assert_eq!(
        origin_class(
            &Method::GET,
            &url::Url::parse("https://public.invalid/example/-/packages").unwrap(),
            &headers
        ),
        OriginClass::Browse
    );
    let mut signed_in = HeaderMap::new();
    signed_in.insert(
        "cookie",
        "theme=dark; __Host-aos_session=value".parse().unwrap(),
    );
    let settings = url::Url::parse("https://public.invalid/-/org/acme").unwrap();
    assert_eq!(
        origin_class(&Method::GET, &settings, &signed_in),
        OriginClass::SignedIn
    );
    let key = delivery_key("deployment", &url, &Method::GET, &headers, &target).unwrap();
    let mut changed = target.clone();
    changed.object_etag = "\"replacement-etag\"".into();
    assert_ne!(
        delivery_key("deployment", &url, &Method::GET, &headers, &changed),
        Some(key.clone())
    );
    changed = target.clone();
    changed
        .external_binding
        .as_mut()
        .unwrap()
        .binding_resource_version += 1;
    assert_ne!(
        delivery_key("deployment", &url, &Method::GET, &headers, &changed),
        Some(key)
    );
    changed = target.clone();
    changed.cache_control = "private, no-store".into();
    assert!(delivery_key("deployment", &url, &Method::GET, &headers, &changed).is_none());
    changed = target.clone();
    changed.object_size = policy::MAX_CACHE_BODY_BYTES as u64 + 1;
    assert!(delivery_key("deployment", &url, &Method::GET, &headers, &changed).is_none());
    let mut headers = headers;
    headers.insert("authorization", "Bearer private".parse().unwrap());
    assert!(delivery_key("deployment", &url, &Method::GET, &headers, &target).is_none());
}

#[tokio::test]
async fn public_immutable_http_hit_skips_origin_and_expiry_rechecks_it() {
    let fixture = fixture().await;
    let shield = OriginShield::new(ShieldLimits::default());
    let key = key(&HeaderMap::new()).unwrap();
    for now in [100, 101] {
        let response = dispatch(
            &mut fixture.transport("/immutable", now),
            &shield,
            OriginClass::Browse,
            "client",
            Some(&key),
            now,
        )
        .await
        .unwrap();
        assert_eq!(response.body(), b"approved-public-metadata");
    }
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 1);

    dispatch(
        &mut fixture.transport("/immutable", 160),
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key),
        160,
    )
    .await
    .unwrap();
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 2);

    let mut transport = fixture.transport("/immutable", 161);
    transport.cache_unavailable = true;
    let response = dispatch(
        &mut transport,
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key),
        161,
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn private_http_responses_and_personalized_requests_never_share_entries() {
    let fixture = fixture().await;
    let shield = OriginShield::new(ShieldLimits::default());
    let key = key(&HeaderMap::new()).unwrap();
    for _ in 0..2 {
        dispatch(
            &mut fixture.transport("/private", 100),
            &shield,
            OriginClass::Browse,
            "client",
            Some(&key),
            100,
        )
        .await
        .unwrap();
    }
    assert!(fixture.cache.lock().unwrap().is_empty());
    dispatch(
        &mut fixture.transport("/immutable", 100),
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key),
        100,
    )
    .await
    .unwrap();
    for (name, value) in [
        ("authorization", "Bearer private"),
        ("cookie", "theme=dark"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        assert!(self::key(&headers).is_none());
        dispatch(
            &mut fixture.transport("/immutable", 101),
            &shield,
            OriginClass::Browse,
            "client",
            None,
            101,
        )
        .await
        .unwrap();
    }
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 5);

    let mut headers = HeaderMap::new();
    headers.insert("accept-encoding", "gzip".parse().unwrap());
    assert_ne!(self::key(&headers), Some(key));
    for value in [
        "private, immutable, max-age=60",
        "public, no-store, immutable, max-age=60",
        "public, max-age=60",
    ] {
        headers.insert("cache-control", value.parse().unwrap());
        assert!(response_age(200, &headers, 32).is_none());
    }
    headers.insert(
        "cache-control",
        "public, immutable, max-age=60".parse().unwrap(),
    );
    headers.insert("set-cookie", "session=secret".parse().unwrap());
    assert!(response_age(200, &headers, 32).is_none());
    headers.remove("set-cookie");
    headers.insert("vary", "Authorization".parse().unwrap());
    assert!(response_age(200, &headers, 32).is_none());
    headers.remove("vary");
    headers.insert(
        "cache-control",
        "public, immutable, max-age=60, s-maxage=10"
            .parse()
            .unwrap(),
    );
    headers.insert("age", "9".parse().unwrap());
    assert_eq!(response_age(200, &headers, 32), Some(1));
    headers.insert("age", "10".parse().unwrap());
    assert!(response_age(200, &headers, 32).is_none());
}

#[tokio::test]
async fn held_http_origin_refuses_overload_and_cancellation_releases_admission() {
    let fixture = fixture().await;
    let shield = OriginShield::new(ShieldLimits {
        active: 1,
        ..Default::default()
    });
    let mut held_transport = fixture.transport("/held", 100);
    let held_shield = shield.clone();
    let task = tokio::spawn(async move {
        dispatch(
            &mut held_transport,
            &held_shield,
            OriginClass::Browse,
            "client",
            None,
            100,
        )
        .await
    });
    fixture.origin.started.notified().await;
    let overloaded = dispatch(
        &mut fixture.transport("/immutable", 100),
        &shield,
        OriginClass::Browse,
        "other",
        None,
        100,
    )
    .await
    .unwrap();
    assert_eq!(overloaded.status(), 503);
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 1);

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let recovered = dispatch(
        &mut fixture.transport("/immutable", 101),
        &shield,
        OriginClass::Browse,
        "client",
        None,
        101,
    )
    .await
    .unwrap();
    assert_eq!(recovered.status(), 200);
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 2);
    fixture.origin.release.notify_one();
}

#[tokio::test]
async fn local_rate_limits_do_not_dispatch_and_recover_only_after_window() {
    let fixture = fixture().await;
    let shield = OriginShield::new(ShieldLimits {
        browse_per_minute: 1,
        clients: 1,
        ..Default::default()
    });
    dispatch(
        &mut fixture.transport("/private", 100),
        &shield,
        OriginClass::Browse,
        "client",
        None,
        100,
    )
    .await
    .unwrap();
    for (client, now) in [("client", 101), ("client", 99), ("new-client", 101)] {
        let refused = dispatch(
            &mut fixture.transport("/private", now),
            &shield,
            OriginClass::Browse,
            client,
            None,
            now,
        )
        .await
        .unwrap();
        assert_eq!(refused.status(), 429);
    }
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 1);
    let recovered = dispatch(
        &mut fixture.transport("/private", 120),
        &shield,
        OriginClass::Browse,
        "client",
        None,
        120,
    )
    .await
    .unwrap();
    assert_eq!(recovered.status(), 200);
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn browse_cache_keys_vary_by_publication_and_visibility_revision_and_refuse_private_html() {
    let url = url::Url::parse("https://public.invalid/example/-/packages").unwrap();
    let headers = HeaderMap::new();

    let unversioned = request_key(
        "deployment",
        "asset-build",
        BrowseCacheRevision::default(),
        &Method::GET,
        &url,
        &headers,
    )
    .unwrap();
    let pub_v1 = request_key(
        "deployment",
        "asset-build",
        BrowseCacheRevision {
            publication: Some("pub-1"),
            visibility: Some("vis-1"),
        },
        &Method::GET,
        &url,
        &headers,
    )
    .unwrap();
    let pub_v2 = request_key(
        "deployment",
        "asset-build",
        BrowseCacheRevision {
            publication: Some("pub-2"),
            visibility: Some("vis-1"),
        },
        &Method::GET,
        &url,
        &headers,
    )
    .unwrap();
    let vis_v2 = request_key(
        "deployment",
        "asset-build",
        BrowseCacheRevision {
            publication: Some("pub-1"),
            visibility: Some("vis-2"),
        },
        &Method::GET,
        &url,
        &headers,
    )
    .unwrap();

    assert_ne!(unversioned, pub_v1);
    assert_ne!(pub_v1, pub_v2);
    assert_ne!(pub_v1, vis_v2);
    assert_ne!(pub_v2, vis_v2);

    // Worker-only browse URL cache key also varies across publication and visibility revisions.
    let browse_v1 = browse_cache_key_url(
        url.clone(),
        "deployment",
        BrowseCacheRevision {
            publication: Some("pub-1"),
            visibility: Some("vis-1"),
        },
    );
    let browse_v2 = browse_cache_key_url(
        url.clone(),
        "deployment",
        BrowseCacheRevision {
            publication: Some("pub-2"),
            visibility: Some("vis-1"),
        },
    );
    let browse_priv = browse_cache_key_url(
        url,
        "deployment",
        BrowseCacheRevision {
            publication: Some("pub-1"),
            visibility: Some("vis-2"),
        },
    );
    assert_ne!(browse_v1, browse_v2);
    assert_ne!(browse_v1, browse_priv);
    assert!(browse_v1.contains("__aos_browse_pub=pub-1"));
    assert!(browse_v1.contains("__aos_browse_vis=vis-1"));

    // Worker-only browse response cacheability rejects private/no-store/set-cookie/non-HTML.
    assert!(browse_response_cacheable(
        200,
        Some("text/html; charset=utf-8"),
        Some("public, max-age=10"),
        false,
    ));
    assert!(browse_response_cacheable(
        200,
        Some("text/html; charset=utf-8"),
        None,
        false,
    ));
    assert!(!browse_response_cacheable(
        200,
        Some("text/html; charset=utf-8"),
        Some("private, no-store"),
        false,
    ));
    assert!(!browse_response_cacheable(
        200,
        Some("text/html; charset=utf-8"),
        Some("no-store"),
        false,
    ));
    assert!(!browse_response_cacheable(
        200,
        Some("text/html; charset=utf-8"),
        Some("public, max-age=10"),
        true,
    ));
    assert!(!browse_response_cacheable(
        200,
        Some("application/json"),
        Some("public, max-age=10"),
        false,
    ));
}

#[tokio::test]
async fn hybrid_front_cache_ignores_client_headers_hits_stored_and_invalidates_on_bump() {
    // 1. Untrusted client-supplied revision headers cannot fragment cache keys
    //    and are classified as internal headers to strip before origin proxy.
    let url = url::Url::parse("https://public.invalid/example/-/packages").unwrap();
    let trusted_v1 = BrowseCacheRevision {
        publication: Some("kv-pub-1"),
        visibility: Some("kv-vis-1"),
    };
    let clean_headers = HeaderMap::new();
    let mut spoofed_headers = HeaderMap::new();
    spoofed_headers.insert(
        PUBLICATION_REVISION_HEADER,
        "attacker-pub-999".parse().unwrap(),
    );
    spoofed_headers.insert(
        VISIBILITY_REVISION_HEADER,
        "attacker-vis-999".parse().unwrap(),
    );

    assert!(is_internal_revision_header(PUBLICATION_REVISION_HEADER));
    assert!(is_internal_revision_header("X-AOS-PUBLICATION-REVISION"));
    assert!(is_internal_revision_header(VISIBILITY_REVISION_HEADER));
    assert!(is_internal_revision_header("X-AOS-VISIBILITY-REVISION"));
    assert!(!is_internal_revision_header("accept"));

    let key_clean = request_key(
        "deployment",
        "asset-build",
        trusted_v1,
        &Method::GET,
        &url,
        &clean_headers,
    )
    .unwrap();
    let key_spoofed = request_key(
        "deployment",
        "asset-build",
        trusted_v1,
        &Method::GET,
        &url,
        &spoofed_headers,
    )
    .unwrap();
    assert_eq!(
        key_clean, key_spoofed,
        "client-supplied revision headers must not fragment or poison cache keys"
    );

    // 2. Origin responses carrying trusted public revision headers store under
    //    the exact lookup key so subsequent read_cache hits without re-hitting origin.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_route = Arc::clone(&calls);
    let app = Router::new()
        .route(
            "/rev-public",
            get(move || {
                let calls = Arc::clone(&calls_route);
                async move {
                    let count = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        [
                            ("cache-control", "public, max-age=3600, immutable"),
                            (PUBLICATION_REVISION_HEADER, "etag-v1"),
                            (VISIBILITY_REVISION_HEADER, "public"),
                        ],
                        format!("public-body-{count}"),
                    )
                }
            }),
        )
        .route(
            "/rev-private",
            get(|| async {
                (
                    [
                        ("cache-control", "public, max-age=3600, immutable"),
                        (VISIBILITY_REVISION_HEADER, "private"),
                    ],
                    "must-not-cache",
                )
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cache: Cache = Arc::new(Mutex::new(BTreeMap::new()));
    let shield = OriginShield::new(ShieldLimits::default());
    let mut first_transport = HttpFront {
        address,
        path: "/rev-public",
        cache: Arc::clone(&cache),
        now: 100,
        cache_unavailable: false,
    };
    let first = dispatch(
        &mut first_transport,
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key_clean),
        100,
    )
    .await
    .unwrap();
    assert_eq!(first.body(), b"public-body-1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Subsequent read under the same trusted revision MUST hit the cache.
    let mut second_transport = HttpFront {
        address,
        path: "/rev-public",
        cache: Arc::clone(&cache),
        now: 105,
        cache_unavailable: false,
    };
    let second = dispatch(
        &mut second_transport,
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key_clean),
        105,
    )
    .await
    .unwrap();
    assert_eq!(second.body(), b"public-body-1");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "written cache entry with origin revision headers must be hit by read_cache"
    );

    // 3. A server-side revision bump produces a new key and misses the old entry.
    let trusted_v2 = BrowseCacheRevision {
        publication: Some("kv-pub-2"),
        visibility: Some("kv-vis-1"),
    };
    let key_v2 = request_key(
        "deployment",
        "asset-build",
        trusted_v2,
        &Method::GET,
        &url,
        &clean_headers,
    )
    .unwrap();
    assert_ne!(key_clean, key_v2);
    let mut third_transport = HttpFront {
        address,
        path: "/rev-public",
        cache: Arc::clone(&cache),
        now: 110,
        cache_unavailable: false,
    };
    let third = dispatch(
        &mut third_transport,
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key_v2),
        110,
    )
    .await
    .unwrap();
    assert_eq!(third.body(), b"public-body-2");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "revision bump must miss the stale cache entry"
    );

    // Origin response marked visibility=private is never stored.
    let mut private_headers = HeaderMap::new();
    private_headers.insert(VISIBILITY_REVISION_HEADER, "private".parse().unwrap());
    assert!(cache_store_key(&key_clean, &private_headers).is_none());

    server.abort();
}

#[test]
fn browse_purge_keys_match_active_kv_revisions_instead_of_default() {
    let origin = url::Url::parse("https://hub.example.test").unwrap();
    let revision = BrowseCacheRevision {
        publication: Some("reg-rev-42"),
        visibility: Some("inst-rev-9"),
    };

    let purge_keys = registry_browse_purge_keys(&origin, "dep-1", "demo", revision);
    let expected_root = browse_cache_key_url(
        url::Url::parse("https://hub.example.test/").unwrap(),
        "dep-1",
        BrowseCacheRevision {
            publication: None,
            visibility: Some("inst-rev-9"),
        },
    );
    let expected_packages = browse_cache_key_url(
        url::Url::parse("https://hub.example.test/demo/-/packages").unwrap(),
        "dep-1",
        revision,
    );
    let wrong_default_packages = browse_cache_key_url(
        url::Url::parse("https://hub.example.test/demo/-/packages").unwrap(),
        "dep-1",
        BrowseCacheRevision::default(),
    );

    assert_eq!(purge_keys[0], expected_root);
    assert_eq!(
        instance_browse_purge_key(&origin, "dep-1", revision.visibility),
        expected_root
    );
    assert!(purge_keys.contains(&expected_packages));
    assert!(!purge_keys.contains(&wrong_default_packages));
}

#[test]
fn origin_shield_default_and_configurable_active_limit() {
    assert_eq!(ShieldLimits::default().active, 64);
    assert_eq!(ShieldLimits::from_max_active(None).active, 64);
    assert_eq!(ShieldLimits::from_max_active(Some(0)).active, 64);
    assert_eq!(ShieldLimits::from_max_active(Some(128)).active, 128);
    assert_eq!(ShieldLimits::from_max_active(Some(10_000)).active, 512);
}

#[tokio::test]
async fn anonymous_public_browse_html_is_cached_for_10s_while_private_and_bytes_stay_strict() {
    let fixture = fixture().await;
    let shield = OriginShield::new(ShieldLimits::default());
    let key = key(&HeaderMap::new()).unwrap();

    // Anonymous 200 text/html without Cache-Control (Rendered::Html shape) hits
    // origin once, caches for 10s, serves from cache within 10s, and re-fetches
    // after 10s expiry.
    let first = dispatch(
        &mut fixture.transport("/browse-html", 200),
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key),
        200,
    )
    .await
    .unwrap();
    assert_eq!(first.body(), b"<html><body>browse-page-1</body></html>");
    assert_eq!(fixture.origin.calls.load(Ordering::SeqCst), 1);

    let hit = dispatch(
        &mut fixture.transport("/browse-html", 209),
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key),
        209,
    )
    .await
    .unwrap();
    assert_eq!(hit.body(), b"<html><body>browse-page-1</body></html>");
    assert_eq!(
        fixture.origin.calls.load(Ordering::SeqCst),
        1,
        "subsequent anonymous browse HTML within 10s must hit cache"
    );

    let refreshed = dispatch(
        &mut fixture.transport("/browse-html", 210),
        &shield,
        OriginClass::Browse,
        "client",
        Some(&key),
        210,
    )
    .await
    .unwrap();
    assert_eq!(refreshed.body(), b"<html><body>browse-page-2</body></html>");
    assert_eq!(
        fixture.origin.calls.load(Ordering::SeqCst),
        2,
        "expired 10s browse HTML entry must re-fetch from origin"
    );

    // Private, Set-Cookie, visibility=private, and non-200 HTML are never stored.
    fixture.cache.lock().unwrap().clear();
    for path in [
        "/browse-html-private",
        "/browse-html-set-cookie",
        "/browse-html-vis-private",
        "/browse-html-not-found",
    ] {
        dispatch(
            &mut fixture.transport(path, 300),
            &shield,
            OriginClass::Browse,
            "client",
            Some(&key),
            300,
        )
        .await
        .unwrap();
        assert!(
            fixture.cache.lock().unwrap().is_empty(),
            "{path} must never be cached"
        );
    }

    // Requests carrying Cookie or Authorization never receive a request_key.
    for (name, value) in [
        ("cookie", "__Host-aos_session=secret"),
        ("authorization", "Bearer secret"),
    ] {
        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        assert!(self::key(&auth_headers).is_none());
    }

    // Policy invariants: front_response_policy admits unmarked 200 text/html for
    // 10s, while response_age and delivery_key stay strictly immutable-only.
    let mut html_headers = HeaderMap::new();
    html_headers.insert("content-type", "text/html; charset=utf-8".parse().unwrap());
    assert_eq!(
        front_response_policy(200, &html_headers, 128),
        Some(FrontCachePolicy::BrowseHtml {
            age_secs: policy::BROWSE_HTML_CACHE_AGE_SECS,
        })
    );
    assert!(response_age(200, &html_headers, 128).is_none());
    assert_eq!(
        front_response_policy(200, &html_headers, 450 * 1024),
        Some(FrontCachePolicy::BrowseHtml {
            age_secs: policy::BROWSE_HTML_CACHE_AGE_SECS,
        })
    );
    assert!(
        front_response_policy(
            200,
            &html_headers,
            policy::MAX_BROWSE_HTML_CACHE_BODY_BYTES + 1
        )
        .is_none()
    );

    let mut vary_cookie = html_headers.clone();
    vary_cookie.insert("vary", "Cookie".parse().unwrap());
    assert!(front_response_policy(200, &vary_cookie, 128).is_none());

    let mut mutable_public_html = html_headers.clone();
    mutable_public_html.insert("cache-control", "public, max-age=10".parse().unwrap());
    assert!(response_age(200, &mutable_public_html, 128).is_none());
    assert_eq!(
        front_response_policy(200, &mutable_public_html, 128),
        Some(FrontCachePolicy::BrowseHtml {
            age_secs: policy::BROWSE_HTML_CACHE_AGE_SECS,
        })
    );

    let target = aos_hub_db::hybrid_ingress::HybridDeliveryTarget {
        object_key: "index.html".into(),
        external_binding: None,
        object_size: 128,
        object_etag: "\"etag\"".into(),
        content_type: "text/html; charset=utf-8".into(),
        cache_control: "public, max-age=10".into(),
        producer_document: false,
        planned_response: None,
    };
    let delivery_url = url::Url::parse("https://public.invalid/example/index.html").unwrap();
    assert!(
        delivery_key(
            "deployment",
            &delivery_url,
            &Method::GET,
            &HeaderMap::new(),
            &target
        )
        .is_none(),
        "delivery_key must stay strictly immutable-only"
    );
}

#[test]
fn empty_write_requests_require_explicit_zero_content_length() {
    for method in ["POST", "PUT", "PATCH", "post", "put", "patch"] {
        assert!(
            needs_explicit_zero_content_length(method, 0),
            "{method} with empty body must emit Content-Length: 0"
        );
        assert!(
            !needs_explicit_zero_content_length(method, 1),
            "{method} with non-empty body already frames its own length"
        );
        assert!(!needs_explicit_zero_content_length(method, 1024));
    }

    for method in ["GET", "HEAD", "DELETE", "OPTIONS"] {
        assert!(
            !needs_explicit_zero_content_length(method, 0),
            "{method} must not attach an explicit zero-length body"
        );
        assert!(!needs_explicit_zero_content_length(method, 64));
    }
}

#[tokio::test]
async fn oci_head_blob_preserves_direct_upload_readiness_headers_and_bypasses_cache() {
    use axum::routing::head;

    let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ok_path = format!("/v2/team/app/blobs/{digest}");
    let missing_path = "/v2/team/app/blobs/sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let registry_id = "registry:00000000000000000000000000000042";

    let app = Router::new()
        .route(
            &ok_path,
            head(move || async move {
                (
                    axum::http::StatusCode::OK,
                    [
                        ("docker-distribution-api-version", "registry/2.0"),
                        ("docker-content-digest", digest),
                        ("content-length", "128"),
                        (DIRECT_UPLOAD_READINESS_HEADER, "1"),
                        (DIRECT_UPLOAD_REGISTRY_ID_HEADER, registry_id),
                        (PUBLICATION_REVISION_HEADER, "rev-1"),
                    ],
                    "",
                )
            }),
        )
        .route(
            missing_path,
            head(move || async move {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    [
                        ("docker-distribution-api-version", "registry/2.0"),
                        (DIRECT_UPLOAD_READINESS_HEADER, "1"),
                        (DIRECT_UPLOAD_REGISTRY_ID_HEADER, registry_id),
                    ],
                    "",
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Neither internal revision filtering nor hybrid transport filtering may
    // strip the OCI direct-upload readiness headers.
    assert!(!is_internal_revision_header(DIRECT_UPLOAD_READINESS_HEADER));
    assert!(!is_internal_revision_header(
        DIRECT_UPLOAD_REGISTRY_ID_HEADER
    ));
    assert!(!aos_hub_db::hybrid_ingress::is_hybrid_transport_header(
        DIRECT_UPLOAD_READINESS_HEADER
    ));
    assert!(!aos_hub_db::hybrid_ingress::is_hybrid_transport_header(
        DIRECT_UPLOAD_REGISTRY_ID_HEADER
    ));

    let shield = OriginShield::new(ShieldLimits::default());
    for (path, expected_status) in [(ok_path.as_str(), 200u16), (missing_path, 404u16)] {
        let url = url::Url::parse(&format!("https://cdn.example.test{path}")).unwrap();
        assert_eq!(
            origin_class(&Method::HEAD, &url, &HeaderMap::new()),
            OriginClass::Control
        );
        assert!(
            request_key(
                "deployment",
                "v1",
                BrowseCacheRevision::default(),
                &Method::HEAD,
                &url,
                &HeaderMap::new(),
            )
            .is_none(),
            "HEAD blob probes must never hit the front-door cache"
        );

        let mut transport = HeadFixtureTransport {
            address,
            path: path.to_owned(),
        };
        let response = dispatch(
            &mut transport,
            &shield,
            OriginClass::Control,
            "client",
            None,
            100,
        )
        .await
        .unwrap();
        assert_eq!(response.status().as_u16(), expected_status);
        assert_eq!(
            response
                .headers()
                .get(DIRECT_UPLOAD_READINESS_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(
            response
                .headers()
                .get(DIRECT_UPLOAD_REGISTRY_ID_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(registry_id)
        );
        assert!(
            response
                .headers()
                .get(PUBLICATION_REVISION_HEADER)
                .is_none(),
            "internal revision headers are still stripped"
        );

        let extracted = direct_upload_readiness_headers(response.headers());
        assert_eq!(
            extracted,
            vec![
                (DIRECT_UPLOAD_READINESS_HEADER, "1".to_owned()),
                (DIRECT_UPLOAD_REGISTRY_ID_HEADER, registry_id.to_owned()),
            ]
        );
    }

    assert!(direct_upload_readiness_headers(&HeaderMap::new()).is_empty());
    server.abort();
}

#[test]
fn pinned_docs_and_abilities_browse_queries_are_edge_cacheable_and_canonicalized() {
    let headers = HeaderMap::new();
    let rev1 = BrowseCacheRevision {
        publication: Some("pub-1"),
        visibility: Some("vis-1"),
    };
    let rev2 = BrowseCacheRevision {
        publication: Some("pub-1"),
        visibility: Some("vis-2"),
    };
    let digest = format!("sha256:{}", "a".repeat(64));

    // Eligible pinned and paginated browse routes receive deterministic cache keys.
    for eligible in [
        "https://public.invalid/?page=2".to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0".to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&page=1".to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&kind=operation&page=12"
            .to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&platform=x86_64-linux"
            .to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&kind=option&platform=aarch64-linux&page=3"
            .to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&show=all".to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&show=configurable".to_string(),
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&kind=package&show=all&page=2"
            .to_string(),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&scope=own"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&scope=deps"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&scope=all&section=options&page=2"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&section=overview"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&section=abilities"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&section=options&page=2"
        ),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&section=packages"
        ),
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&page=2"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=3".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&platform=x86_64-linux"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&platform=x86_64-linux&page=100000"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&view=operations".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&view=packages&page=2"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&subsystem=storage"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&ability=storageProvisioning"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&role=declares".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&role=handles".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&role=consumes".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&handler=selected"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&handler=unselected"
            .to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&handler=multi".to_string(),
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&platform=x86_64-linux&view=packages&subsystem=services&ability=serviceManagement&role=handles&handler=multi&page=2"
            .to_string(),
        "https://public.invalid/acme/main/-/packages?release=2026.9.0".to_string(),
        "https://public.invalid/acme/main/-/packages?release=2026.9.0&page=2".to_string(),
        "https://public.invalid/acme/main/-/packages?release=2026.9.0&sort=closure&dir=desc"
            .to_string(),
        "https://public.invalid/acme/main/-/packages/nginx?release=2026.9.0".to_string(),
        "https://public.invalid/acme/main/-/images?release=2026.9.0".to_string(),
        "https://public.invalid/acme/main/-/images?release=2026.9.0&page=4".to_string(),
        "https://public.invalid/acme/main/-/images?release=all&target=qemu-kvm&channel=stable&architecture=x86_64&format=qcow2"
            .to_string(),
        "https://public.invalid/acme/main/-/containers?release=2026.9.0".to_string(),
        "https://public.invalid/acme/main/-/containers?release=2026.9.0&page=2".to_string(),
        "https://public.invalid/acme/main/-/containers?release=all&channel=stable&architecture=amd64"
            .to_string(),
        "https://public.invalid/acme/main/-/releases?page=2".to_string(),
        "https://public.invalid/acme/main/-/releases?major=2026&minor=9&status=stable&page=2"
            .to_string(),
        "https://public.invalid/acme/main/-/releases?from=1.0.0&to=2.0.0".to_string(),
        "https://public.invalid/acme/main/-/releases/compare?from=1.0.0&to=2.0.0".to_string(),
        "https://public.invalid/acme/main/-/channels?page=2".to_string(),
        format!(
            "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&visibility=internal&owner=@base&prefix=aos.network&extensible=true&writable=true"
        ),
    ] {
        let url = url::Url::parse(&eligible).unwrap();
        assert!(
            browse_query_cacheable(&url),
            "expected cacheable: {eligible}"
        );
        let k1 = request_key("dep", "assets", rev1, &Method::GET, &url, &headers);
        let k2 = request_key("dep", "assets", rev2, &Method::GET, &url, &headers);
        assert!(k1.is_some(), "expected request_key for {eligible}");
        assert_ne!(
            k1, k2,
            "visibility revision bump must invalidate {eligible}"
        );
    }

    // Reordered query parameters produce the exact same canonical cache key.
    let order_a = url::Url::parse(&format!(
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}"
    ))
    .unwrap();
    let order_b = url::Url::parse(&format!(
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest={digest}&release=2026.9.0"
    ))
    .unwrap();
    assert_eq!(
        canonical_browse_url(&order_a),
        canonical_browse_url(&order_b),
        "canonical_browse_url must sort query pairs deterministically"
    );
    assert_eq!(
        request_key("dep", "assets", rev1, &Method::GET, &order_a, &headers),
        request_key("dep", "assets", rev1, &Method::GET, &order_b, &headers),
        "equivalent query parameter orders must share one cache key"
    );
    let page_order_a = url::Url::parse(
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&platform=x86_64-linux&view=packages&subsystem=services&ability=serviceManagement&role=handles&handler=multi&page=2",
    )
    .unwrap();
    let page_order_b = url::Url::parse(
        "https://public.invalid/acme/main/-/abilities?page=2&handler=multi&role=handles&ability=serviceManagement&subsystem=services&view=packages&platform=x86_64-linux&release=2026.9.0",
    )
    .unwrap();
    assert_eq!(
        canonical_browse_url(&page_order_a),
        canonical_browse_url(&page_order_b),
        "paginated and faceted abilities query pairs must canonicalize deterministically"
    );

    let doc_section_a = url::Url::parse(&format!(
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&section=options&page=2"
    ))
    .unwrap();
    let doc_section_b = url::Url::parse(&format!(
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?page=2&section=options&digest={digest}&release=2026.9.0"
    ))
    .unwrap();
    assert_eq!(
        canonical_browse_url(&doc_section_a),
        canonical_browse_url(&doc_section_b),
        "docs detail section/page query pairs must canonicalize deterministically"
    );
    let docs_index_a = url::Url::parse(
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&platform=x86_64-linux&kind=option&page=2",
    )
    .unwrap();
    let docs_index_b = url::Url::parse(
        "https://public.invalid/acme/main/-/docs?page=2&kind=option&platform=x86_64-linux&release=2026.9.0",
    )
    .unwrap();
    assert_eq!(
        canonical_browse_url(&docs_index_a),
        canonical_browse_url(&docs_index_b),
        "docs index platform/kind/page query pairs must canonicalize deterministically"
    );

    // Explicit `page=1` normalizes to the unpaged canonical URL and shares its cache key.
    for (with_page_one, base) in [
        ("https://public.invalid/?page=1", "https://public.invalid/"),
        (
            "https://public.invalid/acme/main/-/releases?page=1",
            "https://public.invalid/acme/main/-/releases",
        ),
        (
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=1",
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0&view=operations",
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0&view=operations&page=1",
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0&subsystem=storage&view=operations&page=2",
            "https://public.invalid/acme/main/-/abilities?page=2&release=2026.9.0&subsystem=storage",
        ),
        (
            &format!(
                "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest={digest}&page=1&release=2026.9.0&section=options"
            ),
            &format!(
                "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest=sha256%3A{}&release=2026.9.0&section=options",
                "a".repeat(64)
            ),
        ),
        (
            &format!(
                "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest={digest}&release=2026.9.0&scope=own"
            ),
            &format!(
                "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest=sha256%3A{}&release=2026.9.0",
                "a".repeat(64)
            ),
        ),
        (
            "https://public.invalid/acme/main/-/docs?release=2026.9.0&show=configurable",
            "https://public.invalid/acme/main/-/docs?release=2026.9.0",
        ),
        // Empty optional query params submitted by HTML GET facet forms strip
        // cleanly so form submissions hit the same edge-cache key as clean URLs.
        (
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0&q=&ability=&role=&handler=",
            "https://public.invalid/acme/main/-/abilities?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/docs?release=2026.9.0&q=&platform=&kind=",
            "https://public.invalid/acme/main/-/docs?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/docs/nginx/compare?from=2026.8.0&to=2026.9.0&platform=",
            "https://public.invalid/acme/main/-/docs/nginx/compare?from=2026.8.0&to=2026.9.0",
        ),
        (
            &format!(
                "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&digest={digest}&q=&visibility=all&owner=&prefix=&extensible=&writable="
            ),
            &format!(
                "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest=sha256%3A{}&release=2026.9.0",
                "a".repeat(64)
            ),
        ),
        (
            "https://public.invalid/acme/main/-/packages?release=2026.9.0&filter=&sort=&dir=",
            "https://public.invalid/acme/main/-/packages?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/images?release=2026.9.0&q=&channel=&architecture=&format=&target=",
            "https://public.invalid/acme/main/-/images?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/containers?release=2026.9.0&q=&channel=&architecture=",
            "https://public.invalid/acme/main/-/containers?release=2026.9.0",
        ),
        (
            "https://public.invalid/acme/main/-/releases?major=&minor=&status=",
            "https://public.invalid/acme/main/-/releases",
        ),
        ("https://public.invalid/?q=", "https://public.invalid/"),
    ] {
        let p1_url = url::Url::parse(with_page_one).unwrap();
        let base_url = url::Url::parse(base).unwrap();
        let canonical = canonical_browse_url(&p1_url).unwrap();
        assert_eq!(
            canonical.as_str(),
            base,
            "{with_page_one} must normalize away page=1 without a trailing '?'"
        );
        assert_eq!(
            canonical_browse_url(&p1_url),
            canonical_browse_url(&base_url),
        );
        assert_eq!(
            request_key("dep", "assets", rev1, &Method::GET, &p1_url, &headers),
            request_key("dep", "assets", rev1, &Method::GET, &base_url, &headers),
            "{with_page_one} and {base} must share one cache key"
        );
    }

    // Package-level contract comparison routes are admitted with bounded
    // `from`, `to`, and optional `platform` tokens and canonicalized across
    // parameter orderings.
    let cmp_a = url::Url::parse(
        "https://public.invalid/acme/main/-/docs/nginx/compare?from=2026.8.0&to=2026.9.0&platform=x86_64-linux",
    )
    .unwrap();
    let cmp_b = url::Url::parse(
        "https://public.invalid/acme/main/-/docs/nginx/compare?platform=x86_64-linux&to=2026.9.0&from=2026.8.0",
    )
    .unwrap();
    assert_eq!(
        request_key("dep", "assets", rev1, &Method::GET, &cmp_a, &headers),
        request_key("dep", "assets", rev1, &Method::GET, &cmp_b, &headers)
    );
    let cmp_no_plat = url::Url::parse(
        "https://public.invalid/acme/main/-/docs/nginx/compare?from=1.0.0&to=1.1.0",
    )
    .unwrap();
    assert!(browse_query_cacheable(&cmp_no_plat));

    // Authenticated requests to pinned docs/abilities remain strictly uncached.
    let mut authed = HeaderMap::new();
    authed.insert("cookie", "__Host-aos_session=secret".parse().unwrap());
    assert!(request_key("dep", "assets", rev1, &Method::GET, &order_a, &authed).is_none());
    let mut bearer = HeaderMap::new();
    bearer.insert("authorization", "Bearer secret".parse().unwrap());
    assert!(request_key("dep", "assets", rev1, &Method::GET, &order_a, &bearer).is_none());

    // Arbitrary search, filter, non-canonical pagination, container-detail,
    // malformed, and duplicate-parameter queries stay uncached.
    for rejected in [
        "https://public.invalid/?q=nginx",
        "https://public.invalid/?page=0",
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&q=nginx",
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&q=nginx&page=2",
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&kind=secret",
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&show=secret",
        "https://public.invalid/acme/main/-/docs?show=all",
        "https://public.invalid/acme/main/-/docs?release=2026.9.0&platform=bad/platform",
        "https://public.invalid/acme/main/-/docs?kind=option",
        "https://public.invalid/acme/main/-/docs?platform=x86_64-linux",
        "https://public.invalid/acme/main/-/docs?page=2",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?digest=sha256:nothex",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?section=options",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?scope=all",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?page=2",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&section=all",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&section=secret",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&scope=secret",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&q=firewall",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&owner=bad/owner",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&prefix=bad/prefix",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&visibility=hidden",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&extensible=false",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4/x86_64-linux?release=2026.9.0&writable=maybe",
        "https://public.invalid/acme/main/-/docs/nginx?release=2026.9.0&platform=x86_64-linux",
        "https://public.invalid/acme/main/-/docs/nginx/1.30.4?release=2026.9.0",
        "https://public.invalid/acme/main/-/docs/nginx/compare?from=2026.8.0",
        "https://public.invalid/acme/main/-/docs/nginx/compare?to=2026.9.0",
        "https://public.invalid/acme/main/-/docs/nginx/compare?from=2026.8.0&to=2026.9.0&q=port",
        "https://public.invalid/acme/main/-/docs/nginx/compare?from=bad/ver&to=2026.9.0",
        "https://public.invalid/acme/main/-/docs/a/b/compare?from=2026.8.0&to=2026.9.0",
        "https://public.invalid/acme/main/-/abilities?platform=x86_64-linux",
        "https://public.invalid/acme/main/-/abilities?release=&q=",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&unknown=",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&q=systemd",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&q=systemd&page=2",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&subsystem=services&q=systemd",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&view=graph",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&role=owner",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&handler=partial",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&ability=bad/slash",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&subsystem=bad/slash",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&subsystem=unknown",
        "https://public.invalid/acme/main/-/abilities?view=packages",
        "https://public.invalid/acme/main/-/abilities?handler=unselected",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&release=2026.8.0",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=0",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=01",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=-1",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=+1",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=100001",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=abc",
        "https://public.invalid/acme/main/-/abilities?release=2026.9.0&page=1&page=2",
        "https://public.invalid/acme/main/-/packages?release=2026.9.0&filter=name:nginx",
        "https://public.invalid/acme/main/-/packages?release=2026.9.0&sort=unknown",
        "https://public.invalid/acme/main/-/packages?release=2026.9.0&dir=sideways",
        "https://public.invalid/acme/main/-/packages/nginx?release=2026.9.0&page=2",
        "https://public.invalid/acme/main/-/images?release=2026.9.0&target=unknown",
        "https://public.invalid/acme/main/-/images?release=2026.9.0&q=qcow2",
        "https://public.invalid/acme/main/-/containers?release=2026.9.0&q=nginx",
        "https://public.invalid/acme/main/-/releases?major=abc",
        "https://public.invalid/acme/main/-/releases?status=unknown",
        "https://public.invalid/acme/main/-/releases?from=1.0.0&to=2.0.0&major=2026",
        "https://public.invalid/acme/main/-/releases/compare?from=1.0.0",
        "https://public.invalid/acme/main/-/releases?page=01",
        "https://public.invalid/acme/main/-/channels?page=0",
        "https://public.invalid/acme/main/-/containers/repository?repository=app",
        "https://public.invalid/acme/main/-/containers/manifest?repository=app&digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "https://public.invalid/acme/main/-/channels/stable?bucket=42",
    ] {
        let url = url::Url::parse(rejected).unwrap();
        assert!(
            !browse_query_cacheable(&url),
            "query must not be edge-cached: {rejected}"
        );
        assert!(
            request_key("dep", "assets", rev1, &Method::GET, &url, &headers).is_none(),
            "request_key must reject {rejected}"
        );
    }
}

struct HeadFixtureTransport {
    address: std::net::SocketAddr,
    path: String,
}

#[async_trait::async_trait]
impl FrontTransport for HeadFixtureTransport {
    type Response = Reply;
    type Error = io::Error;

    async fn cached(&mut self, _key: &str) -> Result<Option<Self::Response>, Self::Error> {
        Ok(None)
    }

    async fn origin(&mut self) -> Result<Self::Response, Self::Error> {
        let mut stream = TcpStream::connect(self.address).await?;
        let request = format!(
            "HEAD {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            self.path
        );
        stream.write_all(request.as_bytes()).await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP header end"))?;
        let text = std::str::from_utf8(&raw[..header_end])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut lines = text.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing status line"))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid status code"))?;
        let mut builder = Response::builder().status(status);
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                if is_internal_revision_header(name) {
                    continue;
                }
                builder = builder.header(name, value.trim());
            }
        }
        builder
            .body(Vec::new())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    async fn store(
        &mut self,
        _key: &str,
        _response: &mut Self::Response,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn refused(&self, _refusal: Refusal) -> Result<Self::Response, Self::Error> {
        Response::builder()
            .status(503)
            .body(Vec::new())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}
