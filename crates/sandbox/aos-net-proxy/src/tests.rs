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
        host_allowlist: Vec::new(),
        proxy_only: false,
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
    let cg = "0::/aos-sandbox.slice/aos-sandbox-42.service\n";
    assert_eq!(parse_sandbox_id_from_cgroup_text(cg), Some(42));
    assert_eq!(
        parse_sandbox_id_from_cgroup_text(
            "0::/aos-sandbox.slice/aos-sandbox-p10.slice/aos-sandbox-42.service/payload\n"
        ),
        Some(42)
    );
    assert_eq!(
        parse_sandbox_id_from_cgroup_text("0::/system.slice/aos-sandbox-42.service\n"),
        None
    );
    assert_eq!(
        parse_sandbox_id_from_cgroup_text("0::/system.slice/sshd.service\n"),
        None
    );
    assert_eq!(
        parse_sandbox_id_from_cgroup_text(
            "0::/user.slice/user-1000.slice/aos-sandbox-42.service\n"
        ),
        None
    );
    assert_eq!(
        parse_sandbox_id_from_cgroup_text("0::/aos-sandbox.slice/nested/aos-sandbox-42.service\n"),
        None
    );
    assert_eq!(
        parse_sandbox_id_from_cgroup_text("0::/aos-sandbox.slice/aos-sandbox-42.service/evil\n"),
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
        Arc::new(SandboxNetworkAuthorizer::new()),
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
    let same_origin_in_prefix = format!("https://mirror.internal/cas/objects/{sha_hex}");
    let mut routes = BTreeMap::new();
    // Same-origin redirect staying under `/cas` keeps MirrorAuthProvider header in MirrorByHashOnly.
    routes.insert(
        mirror_url.clone(),
        MockHttpReply {
            status: 302,
            location: Some(same_origin_in_prefix.clone()),
            body: Bytes::new(),
        },
    );
    routes.insert(
        same_origin_in_prefix,
        MockHttpReply {
            status: 200,
            location: None,
            body: payload.clone(),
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
        Arc::new(SandboxNetworkAuthorizer::new()),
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

    // Verify mirror header was attached on both hops under `/cas`.
    let seen = http.seen_requests.lock().await;
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[0].extra_headers,
        vec![(
            "authorization".to_string(),
            "Bearer mirror-secret".to_string()
        )]
    );
    assert_eq!(
        seen[1].extra_headers,
        vec![(
            "authorization".to_string(),
            "Bearer mirror-secret".to_string()
        )]
    );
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
        Arc::new(SandboxNetworkAuthorizer::new()),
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
        assigned_ip: None,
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
        Arc::new(SandboxNetworkAuthorizer::new()),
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
        Arc::new(SandboxNetworkAuthorizer::new()),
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
        Arc::new(SandboxNetworkAuthorizer::new()),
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
            host_allowlist: Vec::new(),
            proxy_only: false,
        },
        host_allowlist: vec![HostPattern::Wildcard("example.org".to_string())],
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: true,
        assigned_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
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

    // Corrupting L2 bytes must be treated as an untrusted cache miss (`Ok(None)`)
    // rather than trusting corrupted bytes or aborting upstream fallback.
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
    let miss = store3
        .get_verified("private/acme", &FetchDigest::Sha256(sha256))
        .await
        .unwrap();
    assert!(miss.is_none());
}

// ---------------------------------------------------------------------------
// Phase 14 hardening unit tests (H3, H4, H5, H6, H8, M1, M2, M4, M5, M6, M11, L1-L3, L5)
// ---------------------------------------------------------------------------

struct RecordingEvictionHttp {
    evicted: Mutex<Vec<EgressClass>>,
    inner: MockHttpClient,
}

impl RecordingEvictionHttp {
    fn new(routes: BTreeMap<String, MockHttpReply>) -> Self {
        Self {
            evicted: Mutex::new(Vec::new()),
            inner: MockHttpClient::new(routes),
        }
    }
}

impl HttpClient for RecordingEvictionHttp {
    fn send<'a>(
        &'a self,
        request: PinnedHttpRequest,
    ) -> BoxFuture<'a, Result<PinnedHttpResponse, ProxyError>> {
        self.inner.send(request)
    }

    fn evict_egress_class<'a>(&'a self, class: &'a EgressClass) -> BoxFuture<'a, ()> {
        let class_owned = class.clone();
        Box::pin(async move {
            self.evicted.lock().await.push(class_owned);
        })
    }
}

struct BlockingBody {
    first_chunk: Option<Bytes>,
    gate: Arc<tokio::sync::Notify>,
}

impl BodyStream for BlockingBody {
    fn next_chunk<'a>(&'a mut self) -> BoxFuture<'a, Option<Result<Bytes, ProxyError>>> {
        Box::pin(async move {
            if let Some(chunk) = self.first_chunk.take() {
                return Some(Ok(chunk));
            }
            self.gate.notified().await;
            None
        })
    }
}

struct BlockingHttpClient {
    head_gate: Option<Arc<tokio::sync::Notify>>,
    body_gate: Arc<tokio::sync::Notify>,
    started: Arc<tokio::sync::Notify>,
    calls: AtomicUsize,
}

impl HttpClient for BlockingHttpClient {
    fn send<'a>(
        &'a self,
        _request: PinnedHttpRequest,
    ) -> BoxFuture<'a, Result<PinnedHttpResponse, ProxyError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_waiters();
            if let Some(gate) = &self.head_gate {
                gate.notified().await;
            }
            Ok(PinnedHttpResponse {
                status: 200,
                location: None,
                content_length: None,
                content_type: Some("application/octet-stream".to_string()),
                body: Box::new(BlockingBody {
                    first_chunk: Some(Bytes::from_static(b"part1")),
                    gate: Arc::clone(&self.body_gate),
                }) as BoxBodyStream,
            })
        })
    }
}

#[tokio::test]
async fn h3_plain_http_streaming_severed_on_revocation_and_private_pool_evicted() {
    let evict_http = Arc::new(RecordingEvictionHttp::new(BTreeMap::new()));
    let registry = Arc::new(PolicyRegistry::with_http_client(evict_http.clone()));

    let priv_policy = SandboxProxyPolicy {
        sandbox_id: 501,
        disclosure_domain: "private/acme".to_string(),
        network: internet_network(),
        host_allowlist: Vec::new(),
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: true,
        assigned_ip: Some(Ipv4Addr::new(10, 200, 0, 5)),
    };
    registry.upsert(priv_policy.clone(), false).await;
    assert!(evict_http.evicted.lock().await.is_empty());

    // Revoking via upsert(..., true) evicts the private domain's egress class.
    registry.upsert(priv_policy.clone(), true).await;
    let evicted = evict_http.evicted.lock().await.clone();
    assert_eq!(
        evicted,
        vec![crate::egress_class_for_domain("private/acme")]
    );

    // Removing the sandbox also evicts its private domain's egress class.
    assert!(registry.remove(501).await);
    assert_eq!(evict_http.evicted.lock().await.len(), 2);

    // Now test plain HTTP streaming body revocation on `ConnectProxy`.
    let pub_policy = SandboxProxyPolicy {
        sandbox_id: 502,
        disclosure_domain: "public".to_string(),
        network: internet_network(),
        host_allowlist: Vec::new(),
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: true,
        assigned_ip: None,
    };
    registry.upsert(pub_policy.clone(), false).await;

    let body_gate = Arc::new(tokio::sync::Notify::new());
    let started = Arc::new(tokio::sync::Notify::new());
    let slow_http = Arc::new(BlockingHttpClient {
        head_gate: None,
        body_gate: Arc::clone(&body_gate),
        started: Arc::clone(&started),
        calls: AtomicUsize::new(0),
    });

    let proxy = Arc::new(ConnectProxy::new(
        ConnectProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: true,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..ConnectProxyConfig::default()
        },
        registry.clone(),
        Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(502))),
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns::single(
            "slow.example",
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        )),
        Arc::new(DuplexDialer::new(tokio::io::duplex(64).0)),
        slow_http,
        Arc::new(NoopObserver),
    ));

    let (mut client, proxy_side) = tokio::io::duplex(4096);
    let task = tokio::spawn({
        let p = proxy.clone();
        async move { p.handle_authenticated_stream(502, proxy_side).await }
    });

    client
        .write_all(b"GET http://slow.example/big.bin HTTP/1.1\r\nHost: slow.example\r\n\r\n")
        .await
        .unwrap();

    // Read response head + first chunk while stream is blocked waiting for second chunk.
    let mut head_and_part = [0u8; 256];
    let n = client.read(&mut head_and_part).await.unwrap();
    let text = std::str::from_utf8(&head_and_part[..n]).unwrap();
    assert!(text.contains("HTTP/1.1 200"), "{text}");

    // Live revocation severs the in-flight plain HTTP body stream immediately!
    registry.upsert(pub_policy, true).await;
    let res = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("plain HTTP stream must terminate immediately on revocation")
        .unwrap();
    assert!(matches!(res, Err(ProxyError::PolicyDenied { .. })));
}

#[test]
fn h4_authorizer_blocks_sandbox_subnet_and_local_interface_ips_even_on_cidr() {
    use crate::policy::{EgressAuthorizer, parse_fib_trie_local_ipv4, parse_if_inet6_local_ipv6};
    use std::collections::BTreeSet;

    let wide_cidr_ctx = FetchRequestContext {
        sandbox_id: Some(1),
        disclosure_domain: "public".to_string(),
        network: Network {
            dns: true,
            allow: vec![Allow {
                target: Target::Cidr(Cidr { base: 0, bits: 0 }),
                port: None,
                proto: Some(Proto::Tcp),
            }],
            publish: Vec::new(),
            host_allowlist: Vec::new(),
            proxy_only: false,
        },
        allow_fetch_network: true,
    };
    let mode = FetchEgressMode::AttenuatedNetwork {
        mirrors: Vec::new(),
        allow_http: true,
        allow_ipv6: true,
        allow_tainted_explicit_cidr: true,
        max_url_len: 2048,
    };
    let authz = SandboxNetworkAuthorizer::with_local_ips(
        Some(crate::DEFAULT_SANDBOX_SUBNET),
        [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)),
            IpAddr::V6("2606:2800:220:1::99".parse().unwrap()),
        ],
    );

    // Sandbox subnet (10.200.0.0/16) and IPv4-mapped form are rejected even under 0.0.0.0/0 CIDR.
    for blocked in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)), 80),
        SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(10, 200, 0, 5).to_ipv6_mapped()),
            443,
        ),
        // Local host interface IPs are rejected even under 0.0.0.0/0 CIDR.
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 8080),
        SocketAddr::new(IpAddr::V6("2606:2800:220:1::99".parse().unwrap()), 443),
    ] {
        let err = authz
            .authorize_resolved_addr(&wide_cidr_ctx, &mode, blocked, None)
            .unwrap_err();
        assert!(
            matches!(err, ProxyError::PolicyDenied { .. }),
            "expected {blocked} to be blocked, got {err:?}"
        );
    }

    // Non-local external and non-subnet CIDR targets remain permitted.
    assert!(
        authz
            .authorize_resolved_addr(
                &wide_cidr_ctx,
                &mode,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 10)), 443),
                None,
            )
            .is_ok()
    );
    assert!(
        authz
            .authorize_resolved_addr(
                &wide_cidr_ctx,
                &mode,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 443),
                None,
            )
            .is_ok()
    );

    // Verify /proc/net/fib_trie & /proc/net/if_inet6 parsers.
    let sample_fib = "\
Local:
  +-- 10.200.0.0/16 2 0 2
     |-- 10.200.0.1
        /32 host LOCAL
     |-- 198.51.100.1
        /32 host LOCAL
     |-- 198.51.100.3
        /32 link BROADCAST
";
    let mut parsed = BTreeSet::new();
    parse_fib_trie_local_ipv4(sample_fib, &mut parsed);
    assert!(parsed.contains(&IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1))));
    assert!(parsed.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(!parsed.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))));

    let sample_if6 = "00000000000000000000000000000001 01 80 10 80 lo\n26062800022000010000000000000099 02 40 00 80 eth0\n";
    parse_if_inet6_local_ipv6(sample_if6, &mut parsed);
    assert!(parsed.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(parsed.contains(&IpAddr::V6("2606:2800:220:1::99".parse().unwrap())));
}

#[tokio::test]
async fn h5_mirror_strips_allow_private_ip_cross_origin_and_blocks_loopback_imds_ipv6() {
    use crate::policy::EgressAuthorizer;

    let authz = SandboxNetworkAuthorizer::new();
    let ctx = public_ctx(1);
    let mirror_priv = MirrorEndpoint::internal("https://mirror.internal/cas");
    let mode_no_v6 = FetchEgressMode::MirrorByHashOnly {
        mirrors: vec![mirror_priv.clone()],
        allow_http: false,
        allow_ipv6: false,
    };
    let mode_with_v6 = FetchEgressMode::MirrorByHashOnly {
        mirrors: vec![mirror_priv.clone()],
        allow_http: false,
        allow_ipv6: true,
    };

    // Even with allow_private_ip = true, loopback, unspecified, IMDS, multicast,
    // sandbox subnet, link-local IPv6, and disallowed IPv6 MUST fail closed.
    for bad in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1)), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443),
        SocketAddr::new(IpAddr::V6("fe80::1".parse().unwrap()), 443),
        SocketAddr::new(IpAddr::V6("ff02::1".parse().unwrap()), 443),
    ] {
        assert!(
            authz
                .authorize_resolved_addr(&ctx, &mode_with_v6, bad, Some(&mirror_priv))
                .is_err(),
            "expected mirror to reject {bad}"
        );
    }
    // IPv6 ULA/global rejected when allow_ipv6 == false, allowed when allow_ipv6 == true.
    let ula = SocketAddr::new(IpAddr::V6("fd00::5".parse().unwrap()), 443);
    assert!(
        authz
            .authorize_resolved_addr(&ctx, &mode_no_v6, ula, Some(&mirror_priv))
            .is_err()
    );
    assert!(
        authz
            .authorize_resolved_addr(&ctx, &mode_with_v6, ula, Some(&mirror_priv))
            .is_ok()
    );

    // Cross-origin redirect from allow_private_ip=true mirror to another private IP
    // MUST be denied (allow_private_ip stripped), while redirect to public CDN
    // switches EgressClass away from EgressClass::Mirror.
    let payload = Bytes::from_static(b"cross-origin-mirror-payload");
    let sha_hex = hex::encode(Sha256::digest(&payload));
    let mut records = BTreeMap::new();
    records.insert(
        "mirror.internal".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
    );
    records.insert(
        "secret.internal".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99))],
    );
    records.insert(
        "cdn.public".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );

    let mirror_url = format!("https://mirror.internal/cas/by-hash/sha256/{sha_hex}");
    let mut routes_priv_redir = BTreeMap::new();
    routes_priv_redir.insert(
        mirror_url.clone(),
        MockHttpReply {
            status: 302,
            location: Some("https://secret.internal/stolen".to_string()),
            body: Bytes::new(),
        },
    );
    let http_priv = Arc::new(MockHttpClient::new(routes_priv_redir));
    let proxy_priv = FetchProxy::new(
        FetchProxyConfig {
            mode: mode_no_v6.clone(),
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns {
            records: records.clone(),
        }),
        http_priv.clone(),
        Arc::new(MemoryFetchBlobStore::default()),
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    );
    let err = proxy_priv
        .fetch_verified(&ctx, &[], FetchHashAlg::Sha256, &sha_hex)
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));
    // Only hop 0 (`mirror.internal`) was called; `secret.internal` was blocked before send.
    assert_eq!(http_priv.calls.load(Ordering::SeqCst), 1);

    // Cross-origin redirect in MirrorByHashOnly mode is strictly rejected.
    let mut routes_pub_redir = BTreeMap::new();
    routes_pub_redir.insert(
        mirror_url,
        MockHttpReply {
            status: 302,
            location: Some("https://cdn.public/blob".to_string()),
            body: Bytes::new(),
        },
    );
    routes_pub_redir.insert(
        "https://cdn.public/blob".to_string(),
        MockHttpReply {
            status: 200,
            location: None,
            body: payload,
        },
    );
    let http_mirror_only = Arc::new(MockHttpClient::new(routes_pub_redir.clone()));
    let proxy_mirror_only = FetchProxy::new(
        FetchProxyConfig {
            mode: mode_no_v6,
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns {
            records: records.clone(),
        }),
        http_mirror_only.clone(),
        Arc::new(MemoryFetchBlobStore::default()),
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    );
    let denied = proxy_mirror_only
        .fetch_verified(&ctx, &[], FetchHashAlg::Sha256, &sha_hex)
        .await
        .unwrap_err();
    assert!(matches!(denied, ProxyError::PolicyDenied { .. }));
    assert_eq!(http_mirror_only.calls.load(Ordering::SeqCst), 1);

    // In AttenuatedNetwork mode, cross-origin redirect to a public CDN is re-authorized
    // via caller policy, succeeds for an online public sandbox, and switches EgressClass away from Mirror.
    let http_pub = Arc::new(MockHttpClient::new(routes_pub_redir));
    let proxy_pub = FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: vec![MirrorEndpoint::internal("https://mirror.internal/cas")],
                allow_http: false,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns { records }),
        http_pub.clone(),
        Arc::new(MemoryFetchBlobStore::default()),
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    );
    let _ = proxy_pub
        .fetch_verified(&ctx, &[], FetchHashAlg::Sha256, &sha_hex)
        .await
        .unwrap();
    let seen = http_pub.seen_requests.lock().await;
    assert_eq!(seen.len(), 2);
    assert!(matches!(seen[0].egress_class, EgressClass::Mirror { .. }));
    assert_eq!(seen[1].egress_class, EgressClass::PublicInternet);
}

#[tokio::test]
async fn h6_strict_sni_parser_reassembly_duplicates_framing_and_ip_literal_connect() {
    // 1. Multi-record TLS ClientHello fragment reassembly (split across 3 records).
    let single = build_tls_client_hello(Some("pq.example.org"));
    let hs = &single[5..];
    let mut fragmented = Vec::new();
    for piece in hs.chunks(17) {
        fragmented.push(0x16);
        fragmented.extend_from_slice(&[0x03, 0x03]);
        fragmented.extend_from_slice(&(piece.len() as u16).to_be_bytes());
        fragmented.extend_from_slice(piece);
    }
    assert_eq!(
        parse_client_hello_sni(&fragmented),
        SniParseOutcome::Found("pq.example.org".to_string())
    );
    // Partial prefix requests more bytes cleanly.
    assert!(matches!(
        parse_client_hello_sni(&fragmented[..25]),
        SniParseOutcome::NeedMore(_)
    ));

    // 2. Reject invalid record minor version (> 0x03).
    let mut bad_ver = single.clone();
    bad_ver[2] = 0x04;
    assert_eq!(
        parse_client_hello_sni(&bad_ver),
        SniParseOutcome::NotTlsClientHello
    );

    // 3. Reject trailing bytes inside handshake record (`4 + hs_len != hs.len()`).
    let mut trailing_hs = single.clone();
    trailing_hs.push(0x99);
    let new_rec_len = (trailing_hs.len() - 5) as u16;
    trailing_hs[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
    assert_eq!(
        parse_client_hello_sni(&trailing_hs),
        SniParseOutcome::NotTlsClientHello
    );

    // 4. Reject duplicate 0x0000 (server_name) extensions.
    let make_sni_ext = |host: &str| {
        let nb = host.as_bytes();
        let entry_len = 1 + 2 + nb.len();
        let body_len = 2 + entry_len;
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(body_len as u16).to_be_bytes());
        ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
        ext.extend_from_slice(nb);
        ext
    };
    let wrap_ch = |exts: &[u8], cs: &[u8], comp: &[u8]| {
        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0xbb; 32]);
        ch.push(0);
        ch.extend_from_slice(&(cs.len() as u16).to_be_bytes());
        ch.extend_from_slice(cs);
        ch.push(comp.len() as u8);
        ch.extend_from_slice(comp);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(exts);
        let mut hs = vec![
            0x01,
            ((ch.len() >> 16) & 0xff) as u8,
            ((ch.len() >> 8) & 0xff) as u8,
            (ch.len() & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    };

    let mut dup_exts = make_sni_ext("good.example");
    dup_exts.extend_from_slice(&make_sni_ext("evil.example"));
    assert_eq!(
        parse_client_hello_sni(&wrap_ch(&dup_exts, &[0x13, 0x01], &[0x00])),
        SniParseOutcome::NotTlsClientHello
    );

    // 5. Reject duplicate 0x00 (host_name) entries inside one SNI extension.
    let mut dup_names_list = Vec::new();
    for h in ["good.example", "evil.example"] {
        dup_names_list.push(0x00);
        dup_names_list.extend_from_slice(&(h.len() as u16).to_be_bytes());
        dup_names_list.extend_from_slice(h.as_bytes());
    }
    let mut dup_name_ext = Vec::new();
    dup_name_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    dup_name_ext.extend_from_slice(&((2 + dup_names_list.len()) as u16).to_be_bytes());
    dup_name_ext.extend_from_slice(&(dup_names_list.len() as u16).to_be_bytes());
    dup_name_ext.extend_from_slice(&dup_names_list);
    assert_eq!(
        parse_client_hello_sni(&wrap_ch(&dup_name_ext, &[0x13, 0x01], &[0x00])),
        SniParseOutcome::NotTlsClientHello
    );

    // 6. Reject empty/odd cipher suites and empty compression methods.
    assert_eq!(
        parse_client_hello_sni(&wrap_ch(&make_sni_ext("a.test"), &[], &[0x00])),
        SniParseOutcome::NotTlsClientHello
    );
    assert_eq!(
        parse_client_hello_sni(&wrap_ch(
            &make_sni_ext("a.test"),
            &[0x13, 0x01, 0x02],
            &[0x00]
        )),
        SniParseOutcome::NotTlsClientHello
    );
    assert_eq!(
        parse_client_hello_sni(&wrap_ch(&make_sni_ext("a.test"), &[0x13, 0x01], &[])),
        SniParseOutcome::NotTlsClientHello
    );

    // 7. Reject IP-literal CONNECT when require_sni_match == true.
    let registry = Arc::new(PolicyRegistry::new());
    registry
        .upsert(
            SandboxProxyPolicy {
                sandbox_id: 601,
                disclosure_domain: "public".to_string(),
                network: internet_network(),
                host_allowlist: Vec::new(),
                connect_allowed: true,
                require_sni_match: true,
                allow_fetch_network: false,
                assigned_ip: None,
            },
            false,
        )
        .await;
    let (up_proxy, _up_server) = tokio::io::duplex(256);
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
        registry,
        Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(601))),
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns {
            records: BTreeMap::new(),
        }),
        Arc::new(DuplexDialer::new(up_proxy)),
        Arc::new(MockHttpClient::new(BTreeMap::new())),
        Arc::new(NoopObserver),
    ));
    let (mut client, proxy_side) = tokio::io::duplex(4096);
    let task = tokio::spawn({
        let p = proxy.clone();
        async move { p.handle_authenticated_stream(601, proxy_side).await }
    });
    client
        .write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
        .await
        .unwrap();
    let mut reply = [0u8; 256];
    let n = client.read(&mut reply).await.unwrap();
    assert!(
        std::str::from_utf8(&reply[..n])
            .unwrap()
            .starts_with("HTTP/1.1 403")
    );
    assert!(matches!(
        task.await.unwrap(),
        Err(ProxyError::PolicyDenied { .. })
    ));
}

#[tokio::test]
async fn h8_h2_unix_terrane_cas_streams_multi_chunk_bytestream_without_full_ram_buffering() {
    use crate::{H2UnixTerraneCasBackend, TerraneCasBackend, TerraneFetchBlobStore};
    use prost::Message as _;

    #[derive(Clone, PartialEq, prost::Message)]
    struct TestBsWriteReq {
        #[prost(string, tag = "1")]
        resource_name: String,
        #[prost(int64, tag = "2")]
        write_offset: i64,
        #[prost(bool, tag = "3")]
        finish_write: bool,
        #[prost(bytes = "vec", tag = "10")]
        data: Vec<u8>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestBsWriteResp {
        #[prost(int64, tag = "1")]
        committed_size: i64,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestBsReadReq {
        #[prost(string, tag = "1")]
        resource_name: String,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestBsReadResp {
        #[prost(bytes = "vec", tag = "10")]
        data: Vec<u8>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestDigest {
        #[prost(string, tag = "1")]
        hash: String,
        #[prost(int64, tag = "2")]
        size_bytes: i64,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestActionResult {
        #[prost(bytes = "vec", tag = "5")]
        stdout_raw: Vec<u8>,
        #[prost(int32, tag = "4")]
        exit_code: i32,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestUpdateAr {
        #[prost(string, tag = "1")]
        instance_name: String,
        #[prost(message, optional, tag = "2")]
        action_digest: Option<TestDigest>,
        #[prost(message, optional, tag = "3")]
        action_result: Option<TestActionResult>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct TestGetAr {
        #[prost(string, tag = "1")]
        instance_name: String,
        #[prost(message, optional, tag = "2")]
        action_digest: Option<TestDigest>,
    }

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("reapi.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    type AcStore = Mutex<BTreeMap<(String, String), Vec<u8>>>;
    let cas: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let ac: Arc<AcStore> = Arc::new(Mutex::new(BTreeMap::new()));
    let write_frame_count = Arc::new(AtomicUsize::new(0));

    let server_task = tokio::spawn({
        let cas = Arc::clone(&cas);
        let ac = Arc::clone(&ac);
        let write_frame_count = Arc::clone(&write_frame_count);
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cas = Arc::clone(&cas);
                let ac = Arc::clone(&ac);
                let write_frame_count = Arc::clone(&write_frame_count);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let cas = Arc::clone(&cas);
                        let ac = Arc::clone(&ac);
                        let write_frame_count = Arc::clone(&write_frame_count);
                        tokio::spawn(async move {
                            let path = req.uri().path().to_string();
                            let mut body = req.into_body();
                            let mut dec =
                                crate::terrane_store::GrpcFrameDecoder::new(8 * 1024 * 1024);
                            let mut frames = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                let len = chunk.len();
                                dec.push(&chunk);
                                let _ = body.flow_control().release_capacity(len);
                                while let Ok(Some(f)) = dec.next_frame() {
                                    frames.push(f);
                                }
                            }

                            let ok_resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(ok_resp, false) else {
                                return;
                            };
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));

                            let encode_frame = |m: &[u8]| {
                                let mut out = Vec::with_capacity(5 + m.len());
                                out.push(0u8);
                                out.extend_from_slice(&(m.len() as u32).to_be_bytes());
                                out.extend_from_slice(m);
                                Bytes::from(out)
                            };

                            match path.as_str() {
                                "/google.bytestream.ByteStream/Write" => {
                                    let mut key = String::new();
                                    let mut acc = Vec::new();
                                    for f in frames {
                                        write_frame_count.fetch_add(1, Ordering::SeqCst);
                                        let msg = TestBsWriteReq::decode(f.as_ref()).unwrap();
                                        if !msg.resource_name.is_empty() {
                                            let parts: Vec<&str> =
                                                msg.resource_name.split('/').collect();
                                            let hash = parts[parts.len() - 2];
                                            let dom = parts[0];
                                            key = format!("{dom}/{hash}");
                                        }
                                        acc.extend_from_slice(&msg.data);
                                    }
                                    let committed = acc.len() as i64;
                                    cas.lock().await.insert(key, acc);
                                    let resp_bytes = TestBsWriteResp {
                                        committed_size: committed,
                                    }
                                    .encode_to_vec();
                                    let _ = send.send_data(encode_frame(&resp_bytes), false);
                                }
                                "/google.bytestream.ByteStream/Read" => {
                                    let req_msg =
                                        TestBsReadReq::decode(frames[0].as_ref()).unwrap();
                                    let parts: Vec<&str> =
                                        req_msg.resource_name.split('/').collect();
                                    let hash = parts[parts.len() - 2];
                                    let dom = parts[0];
                                    let key = format!("{dom}/{hash}");
                                    if let Some(blob) = cas.lock().await.get(&key).cloned() {
                                        // Stream back in 100 KiB chunks to exercise incremental decoding.
                                        for piece in blob.chunks(100 * 1024) {
                                            let msg = TestBsReadResp {
                                                data: piece.to_vec(),
                                            }
                                            .encode_to_vec();
                                            let mut frame = encode_frame(&msg);
                                            while !frame.is_empty() {
                                                send.reserve_capacity(frame.len());
                                                let Some(Ok(cap)) = std::future::poll_fn(|cx| {
                                                    send.poll_capacity(cx)
                                                })
                                                .await
                                                else {
                                                    break;
                                                };
                                                if cap == 0 {
                                                    continue;
                                                }
                                                let take = cap.min(frame.len());
                                                let _ = send.send_data(frame.split_to(take), false);
                                            }
                                        }
                                    } else {
                                        trailers.insert(
                                            "grpc-status",
                                            http::HeaderValue::from_static("5"),
                                        );
                                    }
                                }
                                "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult" =>
                                {
                                    let msg = TestUpdateAr::decode(frames[0].as_ref()).unwrap();
                                    let h = msg.action_digest.unwrap().hash;
                                    let raw = msg.action_result.unwrap().stdout_raw;
                                    ac.lock().await.insert((msg.instance_name, h), raw);
                                    let _ = send.send_data(encode_frame(&[]), false);
                                }
                                "/build.bazel.remote.execution.v2.ActionCache/GetActionResult" => {
                                    let msg = TestGetAr::decode(frames[0].as_ref()).unwrap();
                                    let h = msg.action_digest.unwrap().hash;
                                    if let Some(raw) =
                                        ac.lock().await.get(&(msg.instance_name, h)).cloned()
                                    {
                                        let ar = TestActionResult {
                                            stdout_raw: raw,
                                            exit_code: 0,
                                        }
                                        .encode_to_vec();
                                        let _ = send.send_data(encode_frame(&ar), false);
                                    } else {
                                        trailers.insert(
                                            "grpc-status",
                                            http::HeaderValue::from_static("5"),
                                        );
                                    }
                                }
                                _ => {}
                            }
                            let _ = send.send_trailers(trailers);
                        });
                    }
                });
            }
        }
    });

    // Build a 600 KiB payload (> 2x 256 KiB ByteStream chunk size).
    let payload: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
    let sha256: [u8; 32] = Sha256::digest(&payload).into();
    let sha512: [u8; 64] = sha2::Sha512::digest(&payload).into();
    let blake3: [u8; 32] = *blake3::hash(&payload).as_bytes();

    let backend: Arc<dyn TerraneCasBackend> =
        Arc::new(H2UnixTerraneCasBackend::new(&sock_path).with_rpc_timeout(Duration::from_secs(5)));

    let store1 = TerraneFetchBlobStore::new(
        DiskFetchBlobStore::new(dir.path().join("l1-a"), 4 * 1024 * 1024).unwrap(),
        Arc::clone(&backend),
    )
    .with_strict_backend(true);

    let mut w = store1.begin_write(2 * 1024 * 1024).await.unwrap();
    w.write_chunk(&payload).await.unwrap();
    let committed = w.commit("public", sha256, sha512, blake3).await.unwrap();
    assert_eq!(committed.size, payload.len() as u64);
    // 600 KiB / 256 KiB = 3 streamed ByteStream.Write frames!
    assert_eq!(write_frame_count.load(Ordering::SeqCst), 3);

    // Cold second store streams 600 KiB back incrementally over ByteStream.Read and verifies all 3 hashes!
    let store2 = TerraneFetchBlobStore::new(
        DiskFetchBlobStore::new(dir.path().join("l1-b"), 4 * 1024 * 1024).unwrap(),
        backend,
    )
    .with_strict_backend(true);

    let hit = store2
        .get_verified("public", &FetchDigest::Blake3(blake3))
        .await
        .unwrap()
        .expect("streamed L2 ByteStream.Read hit must materialize");
    assert_eq!(hit.sha256, sha256);
    assert_eq!(hit.size, payload.len() as u64);
    assert_eq!(std::fs::read(hit.path.unwrap()).unwrap(), payload);

    server_task.abort();
}

#[tokio::test]
async fn m1_connect_proxy_quotas_idle_timeout_head_validation_and_reject_get_https() {
    let registry = Arc::new(PolicyRegistry::new());
    registry
        .upsert(
            SandboxProxyPolicy {
                sandbox_id: 701,
                disclosure_domain: "public".to_string(),
                network: internet_network(),
                host_allowlist: Vec::new(),
                connect_allowed: true,
                require_sni_match: true,
                allow_fetch_network: false,
                assigned_ip: None,
            },
            false,
        )
        .await;

    let dns = Arc::new(MockDns::single(
        "crates.io",
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    ));

    let make_proxy = |up_proxy: tokio::io::DuplexStream, idle: Duration, per_sbx: usize| {
        Arc::new(ConnectProxy::new(
            ConnectProxyConfig {
                mode: FetchEgressMode::AttenuatedNetwork {
                    mirrors: Vec::new(),
                    allow_http: true,
                    allow_ipv6: false,
                    allow_tainted_explicit_cidr: false,
                    max_url_len: 2048,
                },
                tunnel_idle_timeout: idle,
                tunnel_max_lifetime: Duration::from_secs(30),
                max_tunnels_per_sandbox: per_sbx,
                ..ConnectProxyConfig::default()
            },
            registry.clone(),
            Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(701))),
            Arc::new(SandboxNetworkAuthorizer::new()),
            dns.clone(),
            Arc::new(DuplexDialer::new(up_proxy)),
            Arc::new(MockHttpClient::new(BTreeMap::new())),
            Arc::new(NoopObserver),
        ))
    };

    // 1. Reject `GET https://...` on plain HTTP proxy (no host-side TLS termination).
    let (up, _) = tokio::io::duplex(256);
    let proxy = make_proxy(up, Duration::from_secs(5), 4);
    let (mut client, side) = tokio::io::duplex(4096);
    let task = tokio::spawn({
        let p = proxy.clone();
        async move { p.handle_authenticated_stream(701, side).await }
    });
    client
        .write_all(b"GET https://crates.io/index HTTP/1.1\r\nHost: crates.io\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let n = client.read(&mut buf).await.unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 403")
    );
    assert!(matches!(
        task.await.unwrap(),
        Err(ProxyError::PolicyDenied { .. })
    ));

    // 2. Reject malformed HTTP/1.1 heads: missing Host, mismatched Host, Transfer-Encoding,
    //    non-zero Content-Length, and invalid HTTP version.
    for bad_req in [
        "GET http://crates.io/a HTTP/1.1\r\n\r\n",
        "GET http://crates.io/a HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        "GET http://crates.io/a HTTP/1.1\r\nHost: crates.io\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET http://crates.io/a HTTP/1.1\r\nHost: crates.io\r\nContent-Length: 5\r\n\r\n",
        "GET http://crates.io/a HTTP/2.0\r\nHost: crates.io\r\n\r\n",
    ] {
        let (up, _) = tokio::io::duplex(256);
        let p = make_proxy(up, Duration::from_secs(5), 4);
        let (mut c, s) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move { p.handle_authenticated_stream(701, s).await });
        c.write_all(bad_req.as_bytes()).await.unwrap();
        let mut r = [0u8; 256];
        let n = c.read(&mut r).await.unwrap();
        assert!(
            std::str::from_utf8(&r[..n])
                .unwrap()
                .starts_with("HTTP/1.1 400"),
            "expected 400 for {bad_req:?}"
        );
        assert!(t.await.unwrap().is_err());
    }

    // 3. Pipelined TLS ClientHello in same write as CONNECT head is preserved,
    //    AND real idle timeout closes tunnel cleanly well before max_lifetime,
    //    AND per-sandbox concurrency cap (1) rejects a second concurrent stream.
    let (up_proxy, mut up_server) = tokio::io::duplex(4096);
    let p_idle = make_proxy(up_proxy, Duration::from_millis(120), 1);
    let (mut c1, s1) = tokio::io::duplex(4096);
    let t1 = tokio::spawn({
        let p = p_idle.clone();
        async move { p.handle_authenticated_stream(701, s1).await }
    });

    let hello = build_tls_client_hello(Some("crates.io"));
    let mut pipelined = b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n".to_vec();
    pipelined.extend_from_slice(&hello);
    c1.write_all(&pipelined).await.unwrap();

    let mut resp = [0u8; 128];
    let n = c1.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    // Upstream receives the exact pipelined ClientHello bytes!
    let mut got_hello = vec![0u8; hello.len()];
    up_server.read_exact(&mut got_hello).await.unwrap();
    assert_eq!(got_hello, hello);

    // While tunnel 1 is active, a second request for sandbox 701 hits per-sandbox quota (503).
    let (mut c2, s2) = tokio::io::duplex(1024);
    let t2 = tokio::spawn({
        let p = p_idle.clone();
        async move { p.handle_authenticated_stream(701, s2).await }
    });
    let n2 = c2.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n2])
            .unwrap()
            .starts_with("HTTP/1.1 503")
    );
    assert!(matches!(
        t2.await.unwrap(),
        Err(ProxyError::ConcurrencyLimitExceeded { .. })
    ));

    // Tunnel 1 closes automatically on idle timeout (~120 ms, << 30 s max_lifetime).
    tokio::time::timeout(Duration::from_secs(2), t1)
        .await
        .expect("tunnel must close on idle timeout")
        .unwrap()
        .unwrap();
}

#[test]
fn m2_recv_rejects_multiple_scm_rights_fds_without_leaking() {
    use std::io::IoSlice;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream as StdUnixStream;

    let make_pipe = || -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        assert_eq!(rc, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    };

    let (tx, rx) = StdUnixStream::pair().unwrap();
    let (p1_r, p1_w) = make_pipe();
    let (p2_r, p2_w) = make_pipe();
    let raw_fds = [p1_w.as_raw_fd(), p2_w.as_raw_fd()];

    let body = serde_json::to_vec(&json!({"version": 1, "result": "ok"})).unwrap();
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);

    let iov = [IoSlice::new(&frame)];
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((2 * std::mem::size_of::<libc::c_int>()) as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_ptr().cast_mut().cast::<libc::iovec>();
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_buf.len();
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN((2 * std::mem::size_of::<libc::c_int>()) as u32) as usize;
        std::ptr::copy_nonoverlapping(
            raw_fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            2 * std::mem::size_of::<libc::c_int>(),
        );
        let sent = libc::sendmsg(tx.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
        assert_eq!(sent as usize, frame.len());
    }
    // Drop sender copies of both write ends so ONLY the copies queued in the
    // kernel SCM_RIGHTS message remain open until `recv_frame_with_optional_fd`.
    drop(p1_w);
    drop(p2_w);

    let err = crate::ipc::recv_frame_with_optional_fd(&rx).unwrap_err();
    assert!(matches!(err, ProxyError::Ipc { .. }));

    // If every received FD was closed cleanly, reading either non-blocking pipe
    // read end MUST return 0 (EOF), never EAGAIN!
    for (idx, r_fd) in [p1_r, p2_r].into_iter().enumerate() {
        let mut byte = [0u8; 1];
        let n = unsafe { libc::read(r_fd.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
        assert_eq!(
            n, 0,
            "received SCM_RIGHTS pipe write end #{idx} leaked (read returned {n})"
        );
    }
}

#[tokio::test]
async fn m4_connect_proxy_verifies_peer_ip_against_assigned_ip_and_subnet() {
    let registry = Arc::new(PolicyRegistry::new());
    let policy = SandboxProxyPolicy {
        sandbox_id: 801,
        disclosure_domain: "public".to_string(),
        network: internet_network(),
        host_allowlist: Vec::new(),
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: false,
        assigned_ip: Some(Ipv4Addr::new(10, 200, 0, 10)),
    };
    // Verify JSON roundtrip preserves assignedIp.
    let parsed = crate::policy_from_json(&policy_to_json(&policy)).unwrap();
    assert_eq!(parsed.assigned_ip, Some(Ipv4Addr::new(10, 200, 0, 10)));

    registry.upsert(policy, false).await;

    let proxy = Arc::new(ConnectProxy::new(
        ConnectProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: false,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            sandbox_subnet: Some(crate::DEFAULT_SANDBOX_SUBNET),
            ..ConnectProxyConfig::default()
        },
        registry,
        Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(801))),
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns {
            records: BTreeMap::new(),
        }),
        Arc::new(DuplexDialer::new(tokio::io::duplex(64).0)),
        Arc::new(MockHttpClient::new(BTreeMap::new())),
        Arc::new(NoopObserver),
    ));

    // Wrong sandbox IP inside subnet -> rejected fail-closed!
    let (mut c1, s1) = tokio::io::duplex(1024);
    let err = proxy
        .handle_authenticated_stream_with_peer(
            801,
            Some(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 11))),
            s1,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PeerAuthFailed { .. }));
    let mut r = [0u8; 128];
    let n = c1.read(&mut r).await.unwrap();
    assert!(
        std::str::from_utf8(&r[..n])
            .unwrap()
            .starts_with("HTTP/1.1 403")
    );

    // Peer IP outside sandbox subnet -> rejected fail-closed!
    let (_c2, s2) = tokio::io::duplex(1024);
    let err2 = proxy
        .handle_authenticated_stream_with_peer(
            801,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
            s2,
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, ProxyError::PeerAuthFailed { .. }));
}

#[tokio::test]
async fn m5_singleflight_partitions_by_route_and_cleans_up_on_leader_cancel() {
    let payload = Bytes::from_static(b"singleflight-route-payload");
    let sha_hex = hex::encode(Sha256::digest(&payload));

    let gate = Arc::new(tokio::sync::Notify::new());
    let started = Arc::new(tokio::sync::Notify::new());
    let blocking_http = Arc::new(BlockingHttpClient {
        head_gate: Some(Arc::clone(&gate)),
        body_gate: Arc::new(tokio::sync::Notify::new()),
        started: Arc::clone(&started),
        calls: AtomicUsize::new(0),
    });

    let mut records = BTreeMap::new();
    records.insert(
        "slow-attacker.example".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    records.insert(
        "fast-good.example".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))],
    );

    let proxy = Arc::new(FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: false,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            max_transfer_duration: Duration::from_secs(5),
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns { records }),
        blocking_http.clone(),
        Arc::new(MemoryFetchBlobStore::default()),
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    ));

    // Launch leader on URL A and wait until it is in-flight.
    let leader_task = tokio::spawn({
        let p = Arc::clone(&proxy);
        let sha = sha_hex.clone();
        async move {
            p.fetch_verified(
                &public_ctx(901),
                &["https://slow-attacker.example/tarpit".to_string()],
                FetchHashAlg::Sha256,
                &sha,
            )
            .await
        }
    });
    started.notified().await;
    assert_eq!(blocking_http.calls.load(Ordering::SeqCst), 1);

    // A second request with a DIFFERENT URL must NOT coalesce onto URL A's leader!
    let other_task = tokio::spawn({
        let p = Arc::clone(&proxy);
        let sha = sha_hex.clone();
        async move {
            p.fetch_verified(
                &public_ctx(902),
                &["https://fast-good.example/good".to_string()],
                FetchHashAlg::Sha256,
                &sha,
            )
            .await
        }
    });
    started.notified().await;
    assert_eq!(
        blocking_http.calls.load(Ordering::SeqCst),
        2,
        "distinct URLs in AttenuatedNetwork must not coalesce"
    );

    // Abort BOTH leaders — RAII Drop guard MUST clear `inflight` so a subsequent
    // call for the same key is not stuck with `LeaderDropped`.
    leader_task.abort();
    other_task.abort();
    let _ = leader_task.await;
    let _ = other_task.await;

    // Next call starts cleanly as a new leader (calls increments to 3).
    let retry_task = tokio::spawn({
        let p = Arc::clone(&proxy);
        let sha = sha_hex.clone();
        async move {
            p.fetch_verified(
                &public_ctx(903),
                &["https://slow-attacker.example/tarpit".to_string()],
                FetchHashAlg::Sha256,
                &sha,
            )
            .await
        }
    });
    started.notified().await;
    assert_eq!(blocking_http.calls.load(Ordering::SeqCst), 3);
    retry_task.abort();
}

#[tokio::test]
async fn m6_disk_store_startup_scan_enforces_budget_and_0400_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let p1 = b"persisted-blob-one-123456"; // 25 bytes
    let p2 = b"persisted-blob-two-abcdef"; // 25 bytes
    let sha1: [u8; 32] = Sha256::digest(p1).into();
    let b3_1: [u8; 32] = *blake3::hash(p1).as_bytes();
    let sha2: [u8; 32] = Sha256::digest(p2).into();
    let b3_2: [u8; 32] = *blake3::hash(p2).as_bytes();

    let store1 = DiskFetchBlobStore::new(dir.path().to_path_buf(), 32).unwrap();
    let mut w1 = store1.begin_write(1024).await.unwrap();
    w1.write_chunk(p1).await.unwrap();
    let b1 = w1.commit("public", sha1, [0x11; 64], b3_1).await.unwrap();
    let mode = std::fs::metadata(b1.path.as_ref().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o400, "committed blobs must be 0o400");

    // Restarted store scans existing domain blobs and restores `total_bytes`.
    let restarted = DiskFetchBlobStore::new(dir.path().to_path_buf(), 32).unwrap();
    assert_eq!(restarted.total_bytes().await, p1.len() as u64);

    // Lock-held open_verified_fd returns a pinned readable FD.
    let (_, fd_opt) = restarted
        .open_verified_fd("public", &FetchDigest::Sha256(sha1))
        .await
        .unwrap()
        .expect("restarted store must open verified FD");
    assert!(fd_opt.is_some());

    // Committing p2 on the restarted store evicts p1 because startup scan restored `total_bytes`!
    let mut w2 = restarted.begin_write(1024).await.unwrap();
    w2.write_chunk(p2).await.unwrap();
    let _ = w2.commit("public", sha2, [0x22; 64], b3_2).await.unwrap();
    assert_eq!(restarted.total_bytes().await, p2.len() as u64);
    assert!(
        restarted
            .get_verified("public", &FetchDigest::Sha256(sha1))
            .await
            .unwrap()
            .is_none(),
        "restarted store must FIFO-evict old persisted blob when budget exceeded"
    );
}

#[tokio::test]
async fn m11_l1_l3_l5_cache_only_connect_mandatory_domain_socket_mode_and_ipv6_brackets() {
    use crate::policy::EgressAuthorizer;
    use std::os::unix::fs::PermissionsExt;

    // M11: Reject outbound CONNECT in CacheOnly mode.
    let authz = SandboxNetworkAuthorizer::new();
    let policy = SandboxProxyPolicy {
        sandbox_id: 1001,
        disclosure_domain: "public".to_string(),
        network: internet_network(),
        host_allowlist: Vec::new(),
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: false,
        assigned_ip: None,
    };
    assert!(
        authz
            .authorize_connect(
                &policy,
                &FetchEgressMode::CacheOnly,
                "crates.io",
                443,
                false,
                Some("crates.io"),
            )
            .is_err()
    );

    // L1: Missing or empty disclosureDomain is rejected by policy_from_json.
    assert!(
        crate::policy_from_json(&json!({
            "sandboxId": 1,
            "network": internet_network().to_json(),
        }))
        .is_err()
    );
    assert!(
        crate::policy_from_json(&json!({
            "sandboxId": 1,
            "disclosureDomain": "",
            "network": internet_network().to_json(),
        }))
        .is_err()
    );

    // L3: bind_unix_socket creates private parent dir (0o700) and masks world bits.
    let dir = tempfile::tempdir().unwrap();
    let nested_dir = dir.path().join("private-run");
    let sock_path = nested_dir.join("admin.sock");
    let _listener = crate::NetProxyServer::bind_unix_socket(&sock_path, 0o607).unwrap();
    let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    // L5: IPv6 literal bracket consistency across MirrorEndpoint::origin,
    //     parse_target_url, and build_hyper_request (H1 & H2, default & custom ports).
    let ep = MirrorEndpoint::internal("https://[fd00::1]/cas");
    let parsed =
        crate::parse_target_url("https://[fd00::1]/cas/by-hash/sha256/aa", false, 2048).unwrap();
    assert_eq!(ep.origin().as_deref(), Some("https://[fd00::1]:443"));
    assert_eq!(parsed.origin, "https://[fd00::1]:443");

    let req_default = PinnedHttpRequest {
        method: "GET".to_string(),
        url: "https://[2606:2800:220:1::1]/blob".to_string(),
        scheme: aos_sandbox_core::net_proxy::HttpScheme::Https,
        host_header: "2606:2800:220:1::1".to_string(),
        pinned_addr: SocketAddr::new(IpAddr::V6("2606:2800:220:1::1".parse().unwrap()), 443),
        egress_class: EgressClass::PublicInternet,
        extra_headers: Vec::new(),
        connect_timeout: Duration::from_secs(5),
        header_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(5),
        max_bytes: 1024,
    };
    let h1 = crate::hyper_client::build_hyper_request(&req_default, false).unwrap();
    assert_eq!(h1.headers().get("host").unwrap(), "[2606:2800:220:1::1]");
    let h2 = crate::hyper_client::build_hyper_request(&req_default, true).unwrap();
    assert_eq!(h2.uri().to_string(), "https://[2606:2800:220:1::1]/blob");

    let mut req_custom = req_default;
    req_custom.url = "https://[2606:2800:220:1::1]:8443/blob".to_string();
    let h1_port = crate::hyper_client::build_hyper_request(&req_custom, false).unwrap();
    assert_eq!(
        h1_port.headers().get("host").unwrap(),
        "[2606:2800:220:1::1]:8443"
    );
    let h2_port = crate::hyper_client::build_hyper_request(&req_custom, true).unwrap();
    assert_eq!(
        h2_port.uri().to_string(),
        "https://[2606:2800:220:1::1]:8443/blob"
    );
}

#[tokio::test]
async fn cloud_vpc_ssrf_cgnat_denied_cidrs_and_host_suffixes_enforced() {
    use crate::policy::EgressAuthorizer as _;

    let custom_denied = Cidr::parse("203.0.114.0/24").unwrap();
    let authz = SandboxNetworkAuthorizer::new()
        .with_denied_cidrs([custom_denied])
        .with_denied_host_suffixes([".internal", ".corp.local"]);
    let mode = FetchEgressMode::AttenuatedNetwork {
        mirrors: Vec::new(),
        allow_http: false,
        allow_ipv6: false,
        allow_tainted_explicit_cidr: false,
        max_url_len: 2048,
    };

    // Explicit CIDR covering all IPv4 must STILL fail closed on cloud VIPs, CGNAT, and denied_cidrs.
    let mut ctx = public_ctx(901);
    ctx.network.allow.push(Allow {
        target: Target::Cidr(Cidr { base: 0, bits: 0 }),
        port: None,
        proto: Some(Proto::Tcp),
    });

    for blocked_ip in [
        Ipv4Addr::new(199, 36, 153, 4),
        Ipv4Addr::new(199, 36, 153, 7),
        Ipv4Addr::new(199, 36, 153, 8),
        Ipv4Addr::new(199, 36, 153, 11),
        Ipv4Addr::new(34, 126, 0, 1),
        Ipv4Addr::new(34, 126, 63, 254),
        Ipv4Addr::new(100, 100, 100, 200),
        Ipv4Addr::new(100, 64, 1, 2),
        Ipv4Addr::new(203, 0, 114, 9),
    ] {
        let res = authz.authorize_resolved_addr(
            &ctx,
            &mode,
            SocketAddr::new(IpAddr::V4(blocked_ip), 443),
            None,
        );
        assert!(res.is_err(), "expected {blocked_ip} to be denied");
    }

    // Normal public IP outside cloud VIPs and denied CIDRs succeeds.
    assert!(
        authz
            .authorize_resolved_addr(
                &ctx,
                &mode,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
                None,
            )
            .is_ok()
    );

    // Host-configured `allow_private_ip` mirror permits RFC1918 and non-IMDS CGNAT,
    // while STILL rejecting cloud VIPs (`199.36.153.4/30`, `34.126.0.0/18`, `100.100.100.200/32`)
    // and operator `denied_cidrs`.
    let priv_mirror = MirrorEndpoint::internal("https://mirror.internal/cas");
    for allowed_mirror_ip in [Ipv4Addr::new(10, 0, 1, 5), Ipv4Addr::new(100, 64, 10, 20)] {
        assert!(
            authz
                .authorize_resolved_addr(
                    &ctx,
                    &mode,
                    SocketAddr::new(IpAddr::V4(allowed_mirror_ip), 443),
                    Some(&priv_mirror),
                )
                .is_ok(),
            "expected private mirror IP {allowed_mirror_ip} to be allowed"
        );
    }
    for denied_mirror_ip in [
        Ipv4Addr::new(199, 36, 153, 5),
        Ipv4Addr::new(199, 36, 153, 9),
        Ipv4Addr::new(34, 126, 10, 1),
        Ipv4Addr::new(100, 100, 100, 200),
        Ipv4Addr::new(203, 0, 114, 9),
    ] {
        assert!(
            authz
                .authorize_resolved_addr(
                    &ctx,
                    &mode,
                    SocketAddr::new(IpAddr::V4(denied_mirror_ip), 443),
                    Some(&priv_mirror),
                )
                .is_err(),
            "expected private mirror IP {denied_mirror_ip} to be denied"
        );
    }

    // Denied host suffixes reject guest CONNECT and arbitrary URL targets.
    let policy = SandboxProxyPolicy {
        sandbox_id: 901,
        disclosure_domain: "public".to_string(),
        network: internet_network(),
        host_allowlist: Vec::new(),
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: true,
        assigned_ip: None,
    };
    for bad_host in ["metadata.google.internal", "svc.corp.local", "internal"] {
        assert!(
            authz
                .authorize_connect(&policy, &mode, bad_host, 443, false, Some(bad_host))
                .is_err(),
            "expected CONNECT to {bad_host} to be denied"
        );
        let parsed =
            crate::parse_target_url(&format!("https://{bad_host}/v1"), false, 2048).unwrap();
        assert!(
            authz.authorize_arbitrary_url(&ctx, &mode, &parsed).is_err(),
            "expected URL fetch to {bad_host} to be denied"
        );
    }
}

#[tokio::test]
async fn connect_sni_trailing_bytes_plain_http_ip_dns_and_semaphore_eviction() {
    // 1. Trailing bytes after a valid TLS ClientHello record must be rejected.
    let mut smuggled = build_tls_client_hello(Some("allowed.example"));
    smuggled.extend_from_slice(b"GET /smuggled HTTP/1.1\r\nHost: evil\r\n\r\n");
    assert_eq!(
        parse_client_hello_sni(&smuggled),
        SniParseOutcome::NotTlsClientHello
    );

    // 2. Plain HTTP rejects IP-literal targets when `require_sni_match == true`,
    //    returns 502 on DNS lookup failure, and `PolicyRegistry::remove` evicts
    //    `per_sandbox_sems`.
    let registry = Arc::new(PolicyRegistry::new());
    registry
        .upsert(
            SandboxProxyPolicy {
                sandbox_id: 902,
                disclosure_domain: "public".to_string(),
                network: internet_network(),
                host_allowlist: Vec::new(),
                connect_allowed: true,
                require_sni_match: true,
                allow_fetch_network: false,
                assigned_ip: None,
            },
            false,
        )
        .await;

    let (up_proxy, _up_server) = tokio::io::duplex(256);
    let proxy = Arc::new(ConnectProxy::new(
        ConnectProxyConfig {
            mode: FetchEgressMode::AttenuatedNetwork {
                mirrors: Vec::new(),
                allow_http: true,
                allow_ipv6: false,
                allow_tainted_explicit_cidr: false,
                max_url_len: 2048,
            },
            ..ConnectProxyConfig::default()
        },
        Arc::clone(&registry),
        Arc::new(StaticPeerAuth(PeerIdentity::Sandbox(902))),
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns {
            records: BTreeMap::new(),
        }),
        Arc::new(DuplexDialer::new(up_proxy)),
        Arc::new(MockHttpClient::new(BTreeMap::new())),
        Arc::new(NoopObserver),
    ));

    // Plain HTTP IP-literal rejected with 403.
    let (mut client_a, proxy_a) = tokio::io::duplex(4096);
    let p_a = Arc::clone(&proxy);
    let h_a = tokio::spawn(async move { p_a.handle_authenticated_stream(902, proxy_a).await });
    client_a
        .write_all(b"GET http://93.184.216.34/file HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n")
        .await
        .unwrap();
    let mut resp_a = Vec::new();
    client_a.read_to_end(&mut resp_a).await.unwrap();
    let err_a = h_a.await.unwrap().unwrap_err();
    assert!(matches!(err_a, ProxyError::PolicyDenied { .. }));
    assert!(String::from_utf8_lossy(&resp_a).starts_with("HTTP/1.1 403 Forbidden"));

    // Plain HTTP DNS failure writes 502 Bad Gateway.
    let (mut client_b, proxy_b) = tokio::io::duplex(4096);
    let p_b = Arc::clone(&proxy);
    let h_b = tokio::spawn(async move { p_b.handle_authenticated_stream(902, proxy_b).await });
    client_b
        .write_all(b"GET http://missing.example/file HTTP/1.1\r\nHost: missing.example\r\n\r\n")
        .await
        .unwrap();
    let mut resp_b = Vec::new();
    client_b.read_to_end(&mut resp_b).await.unwrap();
    let err_b = h_b.await.unwrap().unwrap_err();
    assert!(matches!(err_b, ProxyError::Dns { .. }));
    assert!(String::from_utf8_lossy(&resp_b).starts_with("HTTP/1.1 502 Bad Gateway"));

    // Per-sandbox semaphore was created and is evicted immediately on `registry.remove(902)`.
    assert_eq!(proxy.tracked_sandbox_semaphores(), 1);
    assert!(registry.remove(902).await);
    assert_eq!(proxy.tracked_sandbox_semaphores(), 0);
}

#[tokio::test]
async fn mirror_same_origin_prefix_auth_url_cap_staging_cap_and_corrupt_l2_fallback() {
    let payload = Bytes::from_static(b"verified-payload-from-upstream-fallback");
    let sha256: [u8; 32] = Sha256::digest(&payload).into();
    let sha_hex = hex::encode(sha256);

    // 1. Same-origin redirect outside mirror base path strips MirrorAuthProvider headers.
    let mirror = MirrorEndpoint::internal("https://mirror.internal/cas");
    assert!(mirror.url_within_base_path("https://mirror.internal/cas/objects/abc"));
    assert!(!mirror.url_within_base_path("https://mirror.internal/cas-other/abc"));
    assert!(!mirror.url_within_base_path("https://mirror.internal/admin/secret"));
    assert!(!mirror.url_within_base_path("https://other.example/cas/objects/abc"));

    let mirror_url = format!("https://mirror.internal/cas/by-hash/sha256/{sha_hex}");
    let out_of_prefix_url = "https://mirror.internal/admin/blob".to_string();
    let mut records = BTreeMap::new();
    records.insert(
        "mirror.internal".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
    );
    records.insert(
        "upstream.example".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    let mut routes = BTreeMap::new();
    routes.insert(
        mirror_url,
        MockHttpReply {
            status: 302,
            location: Some(out_of_prefix_url.clone()),
            body: Bytes::new(),
        },
    );
    routes.insert(
        out_of_prefix_url,
        MockHttpReply {
            status: 200,
            location: None,
            body: payload.clone(),
        },
    );
    let http = Arc::new(MockHttpClient::new(routes));
    let proxy = FetchProxy::new(
        FetchProxyConfig {
            mode: FetchEgressMode::MirrorByHashOnly {
                mirrors: vec![mirror],
                allow_http: false,
                allow_ipv6: false,
            },
            ..FetchProxyConfig::default()
        },
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns {
            records: records.clone(),
        }),
        http.clone(),
        Arc::new(MemoryFetchBlobStore::default()),
        Arc::new(StaticMirrorAuth {
            header_name: "authorization".to_string(),
            header_val: "Bearer cas-only".to_string(),
        }),
        Arc::new(NoopObserver),
    );
    let _ = proxy
        .fetch_verified(&public_ctx(903), &[], FetchHashAlg::Sha256, &sha_hex)
        .await
        .unwrap();
    let seen = http.seen_requests.lock().await;
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].extra_headers.len(), 1);
    assert!(seen[1].extra_headers.is_empty());
    drop(seen);

    // 2. `urls.len() > max_urls` is rejected up front.
    let too_many_urls: Vec<String> = (0..9)
        .map(|i| format!("https://upstream.example/item-{i}"))
        .collect();
    let err = proxy
        .fetch_verified(
            &public_ctx(903),
            &too_many_urls,
            FetchHashAlg::Sha256,
            &sha_hex,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }));

    // 3. `DiskFetchBlobStore` total `.staging/` byte cap rejects concurrent overflow
    //    and releases accounting cleanly on abort/drop.
    let st_dir = tempfile::tempdir().unwrap();
    let disk_store = DiskFetchBlobStore::new(st_dir.path().to_path_buf(), 1024)
        .unwrap()
        .with_max_staging_bytes(10);
    let mut w1 = disk_store.begin_write(1024).await.unwrap();
    let mut w2 = disk_store.begin_write(1024).await.unwrap();
    w1.write_chunk(b"123456").await.unwrap();
    assert_eq!(disk_store.in_flight_staging_bytes(), 6);
    let cap_err = w2.write_chunk(b"12345").await.unwrap_err();
    assert!(matches!(
        cap_err,
        ProxyError::SizeLimitExceeded { max_bytes: 10 }
    ));
    w1.abort().await.unwrap();
    drop(w2);
    assert_eq!(disk_store.in_flight_staging_bytes(), 0);

    // 4. Corrupt L2 Terrane CAS index/blob falls through cleanly to verified upstream fetch!
    use crate::{
        MemoryTerraneCasBackend, TerraneBlobIndexEntry, TerraneCasBackend as _,
        TerraneFetchBlobStore,
    };
    let l1_dir = tempfile::tempdir().unwrap();
    let backend = Arc::new(MemoryTerraneCasBackend::new());
    let bad_entry = TerraneBlobIndexEntry {
        size: payload.len() as u64,
        sha256: sha_hex.clone(),
        sha512: "00".repeat(64),
        blake3: "11".repeat(32),
    };
    backend
        .put_index_entry("public", &FetchDigest::Sha256(sha256), &bad_entry)
        .await
        .unwrap();
    backend
        .put_blob(
            "public",
            &sha_hex,
            Bytes::from_static(b"corrupted-l2-bytes-do-not-trust-xxxxxxx"),
        )
        .await
        .unwrap();
    let terrane_store = Arc::new(
        TerraneFetchBlobStore::new(
            DiskFetchBlobStore::new(l1_dir.path().to_path_buf(), 1024 * 1024).unwrap(),
            backend,
        )
        .with_strict_backend(true),
    );
    let mut up_routes = BTreeMap::new();
    up_routes.insert(
        "https://upstream.example/good.tar".to_string(),
        MockHttpReply {
            status: 200,
            location: None,
            body: payload.clone(),
        },
    );
    let up_http = Arc::new(MockHttpClient::new(up_routes));
    let fallback_proxy = FetchProxy::new(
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
        Arc::new(SandboxNetworkAuthorizer::new()),
        Arc::new(MockDns { records }),
        up_http.clone(),
        terrane_store,
        Arc::new(NoopMirrorAuth),
        Arc::new(NoopObserver),
    );
    let recovered = fallback_proxy
        .fetch_verified(
            &public_ctx(904),
            &["https://upstream.example/good.tar".to_string()],
            FetchHashAlg::Sha256,
            &sha_hex,
        )
        .await
        .unwrap();
    assert_eq!(recovered.sha256, sha256);
    assert_eq!(up_http.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn daemon_config_wires_denied_cidrs_suffixes_and_fetch_semaphore_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let cfg: crate::NetProxyDaemonConfig = serde_json::from_value(serde_json::json!({
        "cacheDir": dir.path(),
        "deniedCidrs": ["198.51.100.0/24"],
        "deniedHostSuffixes": [".internal", ".run.app", ".googleapis.com"],
        "egress": {
            "mode": "attenuated-network",
            "mirrors": [],
            "allowHttp": false,
            "allowIpv6": false,
            "allowTaintedExplicitCidr": false,
            "maxUrlLen": 2048
        }
    }))
    .unwrap();
    let server = crate::NetProxyServer::from_config(&cfg).unwrap();

    let mut ctx = public_ctx(777);
    ctx.network = Network {
        dns: true,
        allow: vec![Allow {
            target: Target::Internet,
            proto: Some(Proto::Tcp),
            port: Some(443),
        }],
        publish: Vec::new(),
        host_allowlist: Vec::new(),
        proxy_only: false,
    };
    let digest = hex::encode(Sha256::digest(b"hello"));

    // Denied host suffix from daemon config is enforced by FetchProxy.
    let err = server
        .fetch_proxy
        .fetch_verified(
            &ctx,
            &["https://secret.run.app/blob".to_string()],
            FetchHashAlg::Sha256,
            &digest,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::PolicyDenied { .. }), "{err:?}");
    // Running fetch for sandbox 777 created a per-sandbox semaphore entry.
    assert_eq!(server.fetch_proxy.tracked_sandbox_semaphores(), 1);

    // Removing sandbox 777 from PolicyRegistry evicts FetchProxy's semaphore too.
    server.registry.remove(777).await;
    assert_eq!(server.fetch_proxy.tracked_sandbox_semaphores(), 0);

    // Invalid deniedCidrs fails closed on from_config.
    let mut bad_cfg = cfg;
    bad_cfg.denied_cidrs = vec!["not-a-cidr".to_string()];
    assert!(crate::NetProxyServer::from_config(&bad_cfg).is_err());
}

#[test]
fn proxy_only_egress_omits_direct_forward_rules_while_proxy_enforces_host_policy() {
    use crate::policy::EgressAuthorizer as _;
    use aos_sandbox_core::addr::parse_dotted;
    use aos_sandbox_core::firewall::{egress, host_in, install_with_proxy};
    use std::collections::BTreeMap;

    let subnet = Cidr::parse("10.200.0.0/16").unwrap();
    let gw = parse_dotted("10.200.0.1").unwrap();
    let sbx_ip = parse_dotted("10.200.0.5").unwrap();

    let net = Network {
        dns: true,
        allow: vec![Allow {
            target: Target::Internet,
            port: Some(443),
            proto: Some(Proto::Tcp),
        }],
        publish: Vec::new(),
        host_allowlist: vec!["github.com".to_string(), "*.crates.io".to_string()],
        proxy_only: true,
    };

    // 1. Firewall chains omit direct internet forward rules in `e_<ID>` while
    //    allowing gateway DNS (:53) and SO_MARK proxy port (:3128) in `h_<ID>`.
    let forward = egress(sbx_ip, &BTreeMap::new(), &net);
    let host = host_in(sbx_ip, gw, &net);
    let script = install_with_proxy(subnet, 7, &forward, &host, gw, Some(3128));
    assert!(
        !script
            .iter()
            .any(|line| line.contains("e_7 ip daddr != @reserved")),
        "proxy_only sandbox must not receive raw e_7 internet forward rules"
    );
    assert!(script.iter().any(|line| {
        line == "add rule inet aos_sbx h_7 ip daddr 10.200.0.1 meta l4proto { tcp, udp } th dport 53 accept"
    }));
    assert!(script.iter().any(|line| {
        line == "add rule inet aos_sbx h_7 ip daddr 10.200.0.1 meta l4proto tcp th dport 3128 meta mark set 0x80000007 accept"
    }));

    // 2. `aos-net-proxy` still authorizes allowlisted hosts and denies
    //    non-allowlisted hosts as well as `deniedHostSuffixes` hosts.
    let auth = SandboxNetworkAuthorizer::new().with_denied_host_suffixes(vec![
        ".internal".to_string(),
        ".run.app".to_string(),
        ".googleapis.com".to_string(),
    ]);
    let policy = SandboxProxyPolicy {
        sandbox_id: 7,
        disclosure_domain: "public".to_string(),
        network: net,
        host_allowlist: vec![
            HostPattern::Exact("github.com".to_string()),
            HostPattern::Wildcard("crates.io".to_string()),
        ],
        connect_allowed: true,
        require_sni_match: true,
        allow_fetch_network: false,
        assigned_ip: Some(Ipv4Addr::new(10, 200, 0, 5)),
    };
    let mode = FetchEgressMode::AttenuatedNetwork {
        mirrors: Vec::new(),
        allow_http: false,
        allow_ipv6: false,
        allow_tainted_explicit_cidr: false,
        max_url_len: 2048,
    };

    assert!(
        auth.authorize_connect(&policy, &mode, "github.com", 443, false, Some("github.com"))
            .is_ok()
    );
    assert!(
        auth.authorize_connect(
            &policy,
            &mode,
            "static.crates.io",
            443,
            false,
            Some("static.crates.io")
        )
        .is_ok()
    );
    assert!(
        auth.authorize_connect(
            &policy,
            &mode,
            "evil.example",
            443,
            false,
            Some("evil.example")
        )
        .is_err()
    );
    assert!(
        auth.authorize_connect(
            &policy,
            &mode,
            "metadata.google.internal",
            443,
            false,
            Some("metadata.google.internal")
        )
        .is_err()
    );
    assert!(
        auth.authorize_connect(
            &policy,
            &mode,
            "storage.googleapis.com",
            443,
            false,
            Some("storage.googleapis.com")
        )
        .is_err()
    );

    // Even if a denied suffix were somehow present in host_allowlist,
    // `deniedHostSuffixes` takes precedence and fails closed.
    let mut suffix_policy = policy;
    suffix_policy
        .host_allowlist
        .push(HostPattern::Wildcard("run.app".to_string()));
    assert!(
        auth.authorize_connect(
            &suffix_policy,
            &mode,
            "svc.run.app",
            443,
            false,
            Some("svc.run.app")
        )
        .is_err()
    );
}
