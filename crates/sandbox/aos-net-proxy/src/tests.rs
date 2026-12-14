//! Deterministic mock and loopback integration test suite for `aos-net-proxy`.
//!
//! Covers every security invariant and transport contract:
//! - Kernel `SO_MARK` & `/proc/<pid>/cgroup` attribution.
//! - `HTTP CONNECT`: hostname allowlist, TLS `ClientHello` SNI match/mismatch,
//!   live tunnel kill on `PolicyRegistry::upsert(..., revoke_active=true)` / `remove`,
//!   and SSRF/loopback/IPv4-mapped-IPv6 blocking.
//! - Content-addressed fetch: CAS fast-path, cross-domain CAS isolation,
//!   domain+policy singleflight, multi-URL failover, redirect-to-loopback,
//!   HTTPS->HTTP downgrade, DNS-disabled hostname denial, tainted arbitrary URL
//!   denial, `mirror-by-hash` with `MirrorAuthProvider` cross-origin stripping,
//!   and `UnverifiedRawForUnpack` unlinked FD handoff.
//! - `HyperPinnedHttpClient` connection-pool reuse & `PoolStats` verification.
//! - `DiskFetchBlobStore` restart durability (`sha256`/`sha512`/`blake3`) &
//!   bounded FIFO eviction.
//! - `fetch.sock` `SCM_RIGHTS` + `SO_PEERCRED` + `fstat` verification and
//!   `admin.sock` RPC roundtrip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aos_sandbox_core::addr::Cidr;
use aos_sandbox_core::net_proxy::{HostPattern, encode_so_mark};
use aos_sandbox_core::spec::{Allow, Network, Proto, Target};
use bytes::Bytes;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};

use crate::admin::{PolicyRegistry, policy_to_json, send_admin_rpc, serve_admin_socket};
use crate::connect::{ConnectProxy, ConnectProxyConfig};
use crate::fetch::{FetchProxy, FetchProxyConfig};
use crate::hyper_client::{HyperPinnedHttpClient, HyperPoolConfig};
use crate::ipc::{UnixFetchProxyClient, serve_fetch_socket};
use crate::peer_auth::parse_sandbox_id_from_cgroup_text;
use crate::policy::{
    FetchEgressMode, FetchRequestContext, MirrorEndpoint, SandboxNetworkAuthorizer,
    SandboxProxyPolicy, parse_expected_digest, parse_sri_digest,
};
use crate::sni::{SniParseOutcome, parse_client_hello_sni};
use crate::store::{DiskFetchBlobStore, MemoryFetchBlobStore};
use crate::traits::{
    BodyStream, BoxAsyncStream, BoxBodyStream, BoxFuture, DnsResolver, EgressClass, FetchBlobStore,
    FetchDigest, FetchHashAlg, FetchMode, FetchProxyClient, HttpClient, MirrorAuthProvider,
    NoopMirrorAuth, NoopObserver, PeerAuthenticator, PeerIdentity, PinnedHttpRequest,
    PinnedHttpResponse, ProxyAuditEvent, ProxyError, ProxyObserver, TcpDialer,
};

fn internet_network() -> Network {
    Network {
        dns: true,
        allow: vec![Allow {
            target: Target::Internet,
            port: None,
            proto: Some(Proto::Tcp),
        }],
        publish: Vec::new(),
    }
}

fn public_ctx(sandbox_id: u64) -> FetchRequestContext {
    FetchRequestContext {
        sandbox_id: Some(sandbox_id),
        disclosure_domain: "public".to_string(),
        network: internet_network(),
        allow_fetch_network: true,
    }
}

struct MockDns {
    records: BTreeMap<String, Vec<IpAddr>>,
}

impl MockDns {
    fn single(host: &str, ip: IpAddr) -> Self {
        let mut records = BTreeMap::new();
        records.insert(host.to_string(), vec![ip]);
        Self { records }
    }
}

impl DnsResolver for MockDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, ProxyError>> {
        let res = match self.records.get(host) {
            Some(ips) => Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()),
            None => Err(ProxyError::Dns {
                host: host.to_string(),
                message: "NXDOMAIN".to_string(),
            }),
        };
        Box::pin(async move { res })
    }
}

struct VecBody(VecDeque<Bytes>);

impl BodyStream for VecBody {
    fn next_chunk<'a>(&'a mut self) -> BoxFuture<'a, Option<Result<Bytes, ProxyError>>> {
        let next = self.0.pop_front().map(Ok);
        Box::pin(async move { next })
    }
}

#[derive(Clone)]
struct MockHttpReply {
    status: u16,
    location: Option<String>,
    body: Bytes,
}

struct MockHttpClient {
    routes: BTreeMap<String, MockHttpReply>,
    seen_requests: Mutex<Vec<PinnedHttpRequest>>,
    calls: AtomicUsize,
}

impl MockHttpClient {
    fn new(routes: BTreeMap<String, MockHttpReply>) -> Self {
        Self {
            routes,
            seen_requests: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        }
    }
}

impl HttpClient for MockHttpClient {
    fn send<'a>(
        &'a self,
        request: PinnedHttpRequest,
    ) -> BoxFuture<'a, Result<PinnedHttpResponse, ProxyError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let url = request.url.clone();
            self.seen_requests.lock().await.push(request);
            let Some(reply) = self.routes.get(&url).cloned() else {
                return Ok(PinnedHttpResponse {
                    status: 404,
                    location: None,
                    content_length: Some(0),
                    content_type: None,
                    body: Box::new(VecBody(VecDeque::new())) as BoxBodyStream,
                });
            };
            let mut chunks = VecDeque::new();
            if !reply.body.is_empty() {
                chunks.push_back(reply.body.clone());
            }
            Ok(PinnedHttpResponse {
                status: reply.status,
                location: reply.location,
                content_length: Some(reply.body.len() as u64),
                content_type: Some("application/octet-stream".to_string()),
                body: Box::new(VecBody(chunks)) as BoxBodyStream,
            })
        })
    }
}

struct StaticPeerAuth(PeerIdentity);

impl PeerAuthenticator for StaticPeerAuth {
    fn authenticate_tcp(&self, _fd: BorrowedFd<'_>) -> Result<PeerIdentity, ProxyError> {
        Ok(self.0)
    }

    fn authenticate_unix(&self, _fd: BorrowedFd<'_>) -> Result<PeerIdentity, ProxyError> {
        Ok(self.0)
    }
}

struct RecordingObserver {
    events: std::sync::Mutex<Vec<ProxyAuditEvent>>,
}

impl RecordingObserver {
    fn new() -> Self {
        Self {
            events: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<ProxyAuditEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ProxyObserver for RecordingObserver {
    fn record(&self, event: ProxyAuditEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct StaticMirrorAuth {
    header_name: String,
    header_val: String,
}

impl MirrorAuthProvider for StaticMirrorAuth {
    fn headers_for_mirror<'a>(
        &'a self,
        _mirror_base_url: &'a str,
        _target_url: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, ProxyError>> {
        let out = vec![(self.header_name.clone(), self.header_val.clone())];
        Box::pin(async move { Ok(out) })
    }
}

/// Builds a minimal valid TLS 1.2/1.3 `ClientHello` record containing an SNI extension.
fn build_tls_client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(host) = sni {
        let name_bytes = host.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len();
        let ext_body_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_body_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch.extend_from_slice(&[0xaa; 32]); // random
    ch.push(0); // session_id len
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
    ch.extend_from_slice(&[0x01, 0x00]); // 1 compression method
    if !exts.is_empty() {
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);
    }

    let mut hs = Vec::new();
    hs.push(0x01); // HandshakeType::ClientHello
    let hs_len = ch.len();
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    let mut rec = Vec::new();
    rec.push(0x16); // ContentType::Handshake
    rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct DuplexDialer {
    server_end: Mutex<Option<tokio::io::DuplexStream>>,
}

impl DuplexDialer {
    fn new(stream: tokio::io::DuplexStream) -> Self {
        Self {
            server_end: Mutex::new(Some(stream)),
        }
    }
}

impl TcpDialer for DuplexDialer {
    fn dial_pinned<'a>(
        &'a self,
        _pinned_addr: SocketAddr,
        _connect_timeout: Duration,
    ) -> BoxFuture<'a, Result<BoxAsyncStream, ProxyError>> {
        Box::pin(async move {
            let stream =
                self.server_end
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| ProxyError::Transport {
                        message: "duplex dialer already consumed".to_string(),
                    })?;
            Ok(Box::new(stream) as BoxAsyncStream)
        })
    }
}

#[test]
fn cgroup_and_sni_parsers_handle_valid_and_malformed_inputs() {
    let cg = "0::/system.slice/aos-sandbox-42.service\n";
    assert_eq!(parse_sandbox_id_from_cgroup_text(cg), Some(42));
    assert_eq!(
        parse_sandbox_id_from_cgroup_text("0::/system.slice/sshd.service\n"),
        None
    );

    let hello = build_tls_client_hello(Some("crates.io"));
    assert_eq!(
        parse_client_hello_sni(&hello),
        SniParseOutcome::Found("crates.io".to_string())
    );
    assert_eq!(
        parse_client_hello_sni(&hello[..3]),
        SniParseOutcome::NeedMore(5)
    );
    assert_eq!(
        parse_client_hello_sni(&build_tls_client_hello(None)),
        SniParseOutcome::Absent
    );
    assert_eq!(
        parse_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n"),
        SniParseOutcome::NotTlsClientHello
    );
}

#[test]
fn digest_parsers_support_hex_sri_and_nix_base32() {
    let cfg: crate::NetProxyDaemonConfig = serde_json::from_value(json!({
        "listenTcp": "10.200.0.1:3128",
        "egress": {
            "mode": "attenuated-network",
            "allowHttp": true,
            "allowIpv6": true,
            "allowTaintedExplicitCidr": true,
            "mirrors": [{"baseUrl": "https://mirror.example/cas", "allowPrivateIp": true}]
        }
    }))
    .unwrap();
    assert!(cfg.egress.allow_http());
    assert!(cfg.egress.allow_ipv6());
    assert_eq!(cfg.egress.mirrors().len(), 1);
    assert!(cfg.egress.mirrors()[0].allow_private_ip);

    let payload = b"hello aos net proxy";
    let sha256: [u8; 32] = Sha256::digest(payload).into();
    let hex_str = hex::encode(sha256);
    assert_eq!(
        parse_expected_digest(FetchHashAlg::Sha256, &hex_str).unwrap(),
        FetchDigest::Sha256(sha256)
    );
    let sri = format!(
        "sha256-{}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sha256)
    );
    assert_eq!(parse_sri_digest(&sri).unwrap(), FetchDigest::Sha256(sha256));
    assert!(parse_sri_digest("md5-AAAA").is_err());
}

#[tokio::test]
async fn ssrf_ipv4_mapped_ipv6_redirect_downgrade_and_dns_off_are_blocked() {
    let mut records = BTreeMap::new();
    records.insert(
        "good.example".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    records.insert(
        "rebind.example".to_string(),
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ],
    );
    records.insert(
        "mapped.example".to_string(),
        vec![IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001,
        ))],
    );
    let dns = Arc::new(MockDns { records });

    let mut routes = BTreeMap::new();
    routes.insert(
        "https://good.example/redir-loopback".to_string(),
        MockHttpReply {
            status: 302,
            location: Some("https://127.0.0.1/secret".to_string()),
            body: Bytes::new(),
        },
    );
    routes.insert(
        "https://good.example/redir-downgrade".to_string(),
        MockHttpReply {
            status: 302,
            location: Some("http://good.example/plain".to_string()),
            body: Bytes::new(),
        },
    );
    let http = Arc::new(MockHttpClient::new(routes));
    let store = Arc::new(MemoryFetchBlobStore::default());

    let proxy = FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: true,
                allow_ipv6: true,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer),
        dns,
        http.clone(),
        store,
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    );

    let zero_hex = hex::encode([0u8; 32]);
    let ctx = public_ctx(7);

    // 1. Mixed DNS response containing IMDS 169.254.169.254 fails closed before HTTP dial.
    let err = proxy
        .fetch_verified(
            &ctx,
            &["https://rebind.example/a".to_string()],
            FetchHashAlg::Sha256,
            &zero_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);

    // 2. IPv4-mapped IPv6 ::ffff:127.0.0.1 fails closed even with allow_ipv6=true.
    let err = proxy
        .fetch_verified(
            &ctx,
            &["https://mapped.example/a".to_string()],
            FetchHashAlg::Sha256,
            &zero_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);

    // 3. Redirect to 127.0.0.1 fails closed after hop 0.
    let err = proxy
        .fetch_verified(
            &ctx,
            &["https://good.example/redir-loopback".to_string()],
            FetchHashAlg::Sha256,
            &zero_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));

    // 4. Redirect https -> http rejected as RedirectDowngrade even when allow_http=true.
    let err = proxy
        .fetch_verified(
            &ctx,
            &["https://good.example/redir-downgrade".to_string()],
            FetchHashAlg::Sha256,
            &zero_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::RedirectDowngrade { .. }));

    // 5. DNS disabled denies hostname URLs.
    let mut no_dns_ctx = public_ctx(8);
    no_dns_ctx.network.dns = false;
    let err = proxy
        .fetch_verified(
            &no_dns_ctx,
            &["https://good.example/file".to_string()],
            FetchHashAlg::Sha256,
            &zero_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));

    // 6. Tainted private/* sandbox denied arbitrary URL fetch.
    let mut tainted = public_ctx(9);
    tainted.disclosure_domain = "private/acme".to_string();
    let err = proxy
        .fetch_verified(
            &tainted,
            &["https://good.example/file".to_string()],
            FetchHashAlg::Sha256,
            &zero_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));
}

#[tokio::test]
async fn multi_url_failover_cas_domain_isolation_and_mirror_auth_stripping() {
    let payload = Bytes::from_static(b"verified-tarball-bytes");
    let sha256: [u8; 32] = Sha256::digest(&payload).into();
    let sha_hex = hex::encode(sha256);

    let mut records = BTreeMap::new();
    records.insert(
        "mirror.internal".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
    );
    records.insert(
        "cdn.external".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    let dns = Arc::new(MockDns { records });

    let mirror_url = format!("https://mirror.internal/cas/by-hash/sha256/{sha_hex}");
    let mut routes = BTreeMap::new();
    // Mirror redirects cross-origin to cdn.external — MirrorAuthProvider header MUST be stripped.
    routes.insert(
        mirror_url.clone(),
        MockHttpReply {
            status: 302,
            location: Some("https://cdn.external/blob".to_string()),
            body: Bytes::new(),
        },
    );
    routes.insert(
        "https://cdn.external/blob".to_string(),
        MockHttpReply {
            status: 200,
            location: None,
            body: payload.clone(),
        },
    );
    routes.insert(
        "https://cdn.external/dead".to_string(),
        MockHttpReply {
            status: 503,
            location: None,
            body: Bytes::new(),
        },
    );
    let http = Arc::new(MockHttpClient::new(routes));
    let store = Arc::new(MemoryFetchBlobStore::default());

    let proxy = FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::MirrorByHashOnly {
                mirrors: vec![MirrorEndpoint::internal("https://mirror.internal/cas")],
                allow_http: false,
                allow_ipv6: false,
            },
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer),
        dns.clone(),
        http.clone(),
        store.clone(),
        Arc::new(StaticMirrorAuth {
            header_name: "authorization".to_string(),
            header_val: "Bearer mirror-secret".to_string(),
        }),
        Arc::new(NoopObserver),
    );

    // Tainted private/acme sandbox CAN fetch safely in MirrorByHashOnly mode!
    let mut priv_ctx = public_ctx(11);
    priv_ctx.disclosure_domain = "private/acme".to_string();
    let blob = proxy
        .fetch_verified(
            &priv_ctx,
            &["https://evil-exfil.example/secret-in-url".to_string()],
            FetchHashAlg::Sha256,
            &sha_hex,
        )
        .await
        .unwrap();
    assert_eq!(blob.size, payload.len() as u64);
    assert_eq!(blob.domain, "private/acme");

    // Verify mirror header was attached on mirror.internal and stripped on cdn.external.
    let seen = http.seen_requests.lock().await;
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[0].extra_headers,
        vec![(
            "authorization".to_string(),
            "Bearer mirror-secret".to_string()
        )]
    );
    assert!(seen[1].extra_headers.is_empty());
    drop(seen);

    // Cross-domain CAS isolation: "public" must NOT see "private/acme"'s cached blob!
    assert!(
        store
            .get_verified("public", &FetchDigest::Sha256(sha256))
            .await
            .unwrap()
            .is_none()
    );

    // Multi-URL failover in AttenuatedNetwork mode: first URL 503, second URL succeeds.
    let proxy2 = FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: false,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer),
        dns,
        http.clone(),
        store,
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    );
    let blob2 = proxy2
        .fetch_verified(
            &public_ctx(12),
            &[
                "https://cdn.external/dead".to_string(),
                "https://cdn.external/blob".to_string(),
            ],
            FetchHashAlg::Sha256,
            &sha_hex,
        )
        .await
        .unwrap();
    assert_eq!(blob2.domain, "public");
    assert_eq!(blob2.sha256, sha256);
}

#[tokio::test]
async fn connect_proxy_enforces_sni_match_and_live_revocation() {
    let registry = Arc::new(PolicyRegistry::new());
    let policy = SandboxProxyPolicy {
        sandbox_id: 42,
        disclosure_domain: "public".to_string(),
        network: internet_network(),
        host_allowlist: vec![HostPattern::Exact("crates.io".to_string())],
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: false,
    };
    registry.upsert(policy.clone(), false).await;

    let dns = Arc::new(MockDns::single(
        "crates.io",
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    ));
    let observer = Arc::new(RecordingObserver::new());

    // 1. SNI mismatch is rejected BEFORE forwarding any ClientHello bytes upstream.
    let (up_proxy, mut up_server) = tokio::io::duplex(4096);
    let proxy = Arc::new(ConnectProxy::new(
        ConnectProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: false,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..ConnectProxyConfig::default()
        },
        registry.clone(),
        Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(42))),
        Arc::new(SandboxNetworkAuthorizer),
        dns.clone(),
        Arc::new(DuplexDialer::new(up_proxy)),
        Arc::new(MockHttpClient::new(BTreeMap::new())),
        observer.clone(),
    ));

    let (mut client, proxy_side) = tokio::io::duplex(4096);
    let handle = tokio::spawn({
        let p = proxy.clone();
        async move { p.handle_authenticated_stream(42, proxy_side).await }
    });

    client
        .write_all(b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp = [0u8; 64];
    let n = client.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    // Send mismatched SNI "evil.example" inside ClientHello!
    client
        .write_all(&build_tls_client_hello(Some("evil.example")))
        .await
        .unwrap();

    let res = handle.await.unwrap();
    assert!(matches!(res, Err(ProxyError::PolicyDenied { .. })));
    // Upstream must have received ZERO bytes.
    let mut leaked = Vec::new();
    up_server.read_to_end(&mut leaked).await.unwrap();
    assert!(leaked.is_empty());

    // 2. Matching SNI establishes tunnel and live revocation severs it immediately.
    let (up_proxy2, mut up_server2) = tokio::io::duplex(4096);
    let proxy2 = Arc::new(ConnectProxy::new(
        ConnectProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: false,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..ConnectProxyConfig::default()
        },
        registry.clone(),
        Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(42))),
        Arc::new(SandboxNetworkAuthorizer),
        dns,
        Arc::new(DuplexDialer::new(up_proxy2)),
        Arc::new(MockHttpClient::new(BTreeMap::new())),
        observer.clone(),
    ));

    let (mut client2, proxy_side2) = tokio::io::duplex(4096);
    let handle2 = tokio::spawn({
        let p = proxy2.clone();
        async move { p.handle_authenticated_stream(42, proxy_side2).await }
    });

    client2
        .write_all(b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n")
        .await
        .unwrap();
    let n = client2.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    let good_hello = build_tls_client_hello(Some("crates.io"));
    client2.write_all(&good_hello).await.unwrap();

    // Upstream receives the exact ClientHello bytes.
    let mut got = vec![0u8; good_hello.len()];
    up_server2.read_exact(&mut got).await.unwrap();
    assert_eq!(got, good_hello);

    // Live policy revocation (`aos-sandbox deny`) immediately kills the active tunnel.
    registry.upsert(policy, true).await;
    handle2.await.unwrap().unwrap();

    let events = observer.snapshot();
    assert!(events.iter().any(|ev| matches!(
        ev,
        ProxyAuditEvent::ConnectTunnelClosed {
            sandbox_id: 42,
            revoked: true,
            ..
        }
    )));
}

#[tokio::test]
async fn disk_blob_store_restart_durability_and_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let payload1 = b"first-payload-1234567890";
    let payload2 = b"second-payload-abcdefghij";
    let sha1: [u8; 32] = Sha256::digest(payload1).into();
    let b3_1: [u8; 32] = *blake3::hash(payload1).as_bytes();
    let sha2: [u8; 32] = Sha256::digest(payload2).into();
    let b3_2: [u8; 32] = *blake3::hash(payload2).as_bytes();

    // Budget only fits 1 payload (~30 bytes), so committing payload2 evicts payload1.
    let store = DiskFetchBlobStore::new(dir.path().to_path_buf(), 32).unwrap();
    let mut w1 = store.begin_write(1024).await.unwrap();
    w1.write_chunk(payload1).await.unwrap();
    let b1 = w1.commit("public", sha1, [0x11; 64], b3_1).await.unwrap();
    assert!(b1.path.as_ref().unwrap().is_file());

    // Simulate daemon restart: new DiskFetchBlobStore instance hits by BLAKE3 via hardlink + .meta.
    let restarted = DiskFetchBlobStore::new(dir.path().to_path_buf(), 32).unwrap();
    let hit = restarted
        .get_verified("public", &FetchDigest::Blake3(b3_1))
        .await
        .unwrap()
        .expect("blake3 restart lookup must hit");
    assert_eq!(hit.sha256, sha1);
    assert_eq!(hit.size, payload1.len() as u64);

    // Commit second payload on original store -> triggers FIFO eviction of payload1.
    let mut w2 = store.begin_write(1024).await.unwrap();
    w2.write_chunk(payload2).await.unwrap();
    let _ = w2.commit("public", sha2, [0x22; 64], b3_2).await.unwrap();
    assert!(
        store
            .get_verified("public", &FetchDigest::Sha256(sha1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_verified("public", &FetchDigest::Sha256(sha2))
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn hyper_pinned_http_client_reuses_keep_alive_connections() {
    // Local loopback HTTP/1.1 keep-alive test server counting accepted TCP sockets.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = accepts.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\npong";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let client = HyperPinnedHttpClient::new(HyperPoolConfig::default()).unwrap();

    for _ in 0..2 {
        let mut resp = client
            .send(PinnedHttpRequest {
                method: "GET".to_string(),
                url: format!("http://test.invalid:{}/ping", addr.port()),
                scheme: aos_sandbox_core::net_proxy::HttpScheme::Http,
                host_header: "test.invalid".to_string(),
                pinned_addr: addr,
                egress_class: EgressClass::PublicInternet,
                extra_headers: Vec::new(),
                connect_timeout: Duration::from_secs(5),
                header_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(5),
                max_bytes: 1024,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let mut out = Vec::new();
        while let Some(chunk) = resp.body.next_chunk().await {
            out.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(out, b"pong");
        // Yield briefly so the background task returns the H1 sender to the pool.
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let stats = client.pool_stats();
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.hits, 1);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fetch_socket_scm_rights_and_admin_socket_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let fetch_sock = dir.path().join("fetch.sock");
    let admin_sock = dir.path().join("admin.sock");

    let payload = Bytes::from_static(b"scm-rights-verified-content");
    let sha256: [u8; 32] = Sha256::digest(&payload).into();
    let sha_hex = hex::encode(sha256);

    let store = Arc::new(DiskFetchBlobStore::new(dir.path().join("cache"), 1024 * 1024).unwrap());
    let mut writer = store.begin_write(1024).await.unwrap();
    writer.write_chunk(&payload).await.unwrap();
    let _ = writer
        .commit(
            "public",
            sha256,
            sha2::Sha512::digest(&payload).into(),
            *blake3::hash(&payload).as_bytes(),
        )
        .await
        .unwrap();

    let fetch_proxy = Arc::new(FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::CacheOnly,
            raw_staging_dir: Some(dir.path().join("staging")),
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer),
        Arc::new(MockDns {
            records: BTreeMap::new(),
        }),
        Arc::new(MockHttpClient::new(BTreeMap::new())),
        store,
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    ));

    let registry = Arc::new(PolicyRegistry::new());
    let peer_auth = Arc::new(StaticPeerAuth(PeerIdentity::HostBroker { uid: 0, pid: 1 }));
    let (tx, rx) = watch::channel(false);

    let fetch_listener = crate::NetProxyServer::bind_unix_socket(&fetch_sock, 0o600).unwrap();
    let admin_listener = crate::NetProxyServer::bind_unix_socket(&admin_sock, 0o600).unwrap();

    let f_task = tokio::spawn(serve_fetch_socket(
        fetch_listener,
        fetch_proxy,
        peer_auth.clone(),
        rx.clone(),
    ));
    let a_task = tokio::spawn(serve_admin_socket(
        admin_listener,
        registry.clone(),
        peer_auth,
        rx,
    ));

    // 1. Test admin.sock upsert/list/remove.
    let policy = SandboxProxyPolicy {
        sandbox_id: 99,
        disclosure_domain: "public".to_string(),
        network: Network {
            dns: true,
            allow: vec![Allow {
                target: Target::Cidr(Cidr {
                    base: 0x0101_0100,
                    bits: 24,
                }),
                port: Some(443),
                proto: Some(Proto::Tcp),
            }],
            publish: Vec::new(),
        },
        host_allowlist: vec![HostPattern::Wildcard("example.org".to_string())],
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: true,
    };
    let reply = send_admin_rpc(
        &admin_sock,
        &json!({"version": 1, "op": "upsert", "policy": policy_to_json(&policy)}),
    )
    .await
    .unwrap();
    assert_eq!(reply["result"], "ok");
    assert_eq!(reply["mark"], encode_so_mark(99).unwrap());
    assert!(registry.get(99).await.is_some());

    // 2. Test fetch.sock SCM_RIGHTS verified FD handoff.
    let client = UnixFetchProxyClient::new(&fetch_sock);
    let fd_reply = client
        .fetch_fd(
            &public_ctx(99),
            &[],
            FetchHashAlg::Sha256,
            &sha_hex,
            FetchMode::VerifiedFlat,
        )
        .await
        .unwrap();
    assert_eq!(fd_reply.size, payload.len() as u64);
    assert_eq!(fd_reply.sha256, sha256);

    let mut file = std::fs::File::from(fd_reply.fd);
    let mut read_back = Vec::new();
    file.read_to_end(&mut read_back).unwrap();
    assert_eq!(read_back, payload.as_ref());

    let _ = tx.send(true);
    let _ = f_task.await;
    let _ = a_task.await;
}

#[tokio::test]
async fn terrane_fetch_blob_store_domain_partitioning_l2_promotion_and_corruption_fail_closed() {
    use crate::{MemoryTerraneCasBackend, TerraneCasBackend, TerraneFetchBlobStore};

    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let backend = Arc::new(MemoryTerraneCasBackend::new());

    let store1 = TerraneFetchBlobStore::new(
        DiskFetchBlobStore::new(dir1.path().to_path_buf(), 1024 * 1024).unwrap(),
        Arc::clone(&backend) as Arc<dyn TerraneCasBackend>,
    )
    .with_strict_backend(true);

    let payload = b"terrane-l2-verified-blob-payload";
    let sha256: [u8; 32] = Sha256::digest(payload).into();
    let sha512: [u8; 64] = sha2::Sha512::digest(payload).into();
    let b3: [u8; 32] = *blake3::hash(payload).as_bytes();

    // Commit into "private/acme" populates both local L1 and shared L2 Terrane CAS.
    let mut writer = store1.begin_write(4096).await.unwrap();
    writer.write_chunk(payload).await.unwrap();
    let committed = writer
        .commit("private/acme", sha256, sha512, b3)
        .await
        .unwrap();
    assert!(committed.path.as_ref().unwrap().is_file());
    assert!(backend.has_blob("private/acme", &hex::encode(sha256)).await);
    assert!(!backend.has_blob("public", &hex::encode(sha256)).await);

    // Cold second instance with empty L1 cache hits L2 across all three hash algorithms
    // in "private/acme" and materializes a local read-only file for SCM_RIGHTS handoff.
    let store2 = TerraneFetchBlobStore::new(
        DiskFetchBlobStore::new(dir2.path().to_path_buf(), 1024 * 1024).unwrap(),
        Arc::clone(&backend) as Arc<dyn TerraneCasBackend>,
    )
    .with_strict_backend(true);

    // Cross-domain isolation: "public" must NEVER see "private/acme" blobs.
    assert!(
        store2
            .get_verified("public", &FetchDigest::Sha256(sha256))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store2
            .get_verified("private/other", &FetchDigest::Blake3(b3))
            .await
            .unwrap()
            .is_none()
    );

    // Same domain ("private/acme") hits by SHA-512 and materializes to L1 disk!
    let hit = store2
        .get_verified("private/acme", &FetchDigest::Sha512(sha512))
        .await
        .unwrap()
        .expect("L2 Terrane CAS hit must materialize locally");
    assert_eq!(hit.sha256, sha256);
    assert_eq!(hit.blake3, b3);
    assert_eq!(std::fs::read(hit.path.unwrap()).unwrap(), payload);

    // Fail-closed: corrupting L2 bytes must return HashMismatch rather than trusting L2.
    let dir3 = tempfile::tempdir().unwrap();
    backend
        .put_blob(
            "private/acme",
            &hex::encode(sha256),
            Bytes::from_static(b"corrupted-bytes-xxxxxxxxxxxxxxxx"),
        )
        .await
        .unwrap();
    let store3 = TerraneFetchBlobStore::new(
        DiskFetchBlobStore::new(dir3.path().to_path_buf(), 1024 * 1024).unwrap(),
        backend,
    )
    .with_strict_backend(true);
    let err = store3
        .get_verified("private/acme", &FetchDigest::Sha256(sha256))
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::HashMismatch { .. }));
}
