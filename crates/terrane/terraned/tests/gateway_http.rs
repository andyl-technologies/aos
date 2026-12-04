//! Live Axum & TCP HTTP integration tests for `terraned`, covering:
//! - Gateway wire protocol, ranged pack GETs (206/416), index content-type,
//!   and private `max_pack` 413 `Cache-Control: private, no-store`
//! - Real `FsStore` persistence across daemon restarts
//! - Live `HttpGatewayClient` against a running `terraned` TCP server
//! - Real TLS certificate loading with ALPN `["h2", "http/1.1"]`
//! - Authenticated Nix binary cache (`.nar.zst` and `.nar.xz`, `HEAD` Content-Length)
//! - REAPI v2 gRPC (`GetCapabilities`, `BatchUpdateBlobs`, `FindMissingBlobs`,
//!   `BatchReadBlobs`, `UpdateActionResult`, `GetActionResult`)
//! - OCI Distribution v1.1 (upload session, cross-repo mount 202 fallback,
//!   manifest + image index + referrers + tag delete)
//! - GitHub Actions Cache v2 (Twirp + out-of-order BlockBlob + XML BlockList + download)

use std::io::Cursor;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method as HttpMethod, Request, StatusCode, header};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use prost::Message as _;
use tempfile::TempDir;
use terrane_authz::{
    AUTHORIZATION_HEADER, AuthzRequest, Envelope, Grant, PROOF_HEADER, Pattern, Proof, RootBlock,
    Token, Verb, encode_authorization_header, issue_token_ed25519, sign_proof_ed25519,
};
use terrane_core::base::Kind;
use terrane_core::ident::{format_digest, object_id, sha256_hash};
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_format::commit::{Ed25519StrictScheme, StoredCommit, encode_commit, sign_commit};
use terrane_format::domain::Domain;
use terrane_format::node::{StoredNode, encode_node};
use terrane_format::records::StoreRecord;
use terrane_format::ref_record::decode_ref_record;
use terrane_nar::base32;
use terrane_nar::nar::{self, Lit};
use terrane_pack::{PackBody, PackCodec, close_pack};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{CounterNonceSource, ManualClock};
use terrane_store::fs::FsStore;
use terrane_store::http::{HttpGatewayClient, PackPutOutcome, RefGetResponse, RefPutOutcome};
use terrane_surfaces::oci::OciNames;
use terrane_surfaces::reapi::{DigestAlg, digest_of as reapi_digest_of};
use terrane_surfaces::reapi_proto::{
    ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse, BatchUpdateBlobsRequest,
    BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponse, COMPRESSOR_IDENTITY,
    DIGEST_FUNCTION_SHA256, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetCapabilitiesRequest, OutputFile, ProtoDigest, ServerCapabilities,
    UpdateActionResultRequest,
};
use terrane_wire::body::encode_ref_body;
use terrane_wire::route::{Condition, Method as WireMethod, Route, cut_target};
use terraned::surfaces::{decode_grpc_frames, encode_grpc_frame};
use terraned::{DynStore, TerranedConfig, TerranedService, build_router, load_tls_acceptor};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

fn make_signed_request(
    method: HttpMethod,
    uri: &str,
    body: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    now: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    let Ok(auth_bytes) = encode_authorization_header(token) else {
        panic!("encode auth header");
    };
    let wire_method = match method {
        HttpMethod::GET => WireMethod::Get,
        HttpMethod::PUT => WireMethod::Put,
        HttpMethod::POST => WireMethod::Post,
        _ => panic!("unsupported test method"),
    };
    let (raw_path, raw_query) = cut_target(uri.as_bytes());
    let Some(route) = Route::parse(wire_method, raw_path, raw_query) else {
        panic!("invalid route {uri}");
    };
    let Some(authz_req) = route.required() else {
        panic!("route requires no auth {uri}");
    };
    let stub_proof = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let envelope = Envelope::of(
        method.as_str().as_bytes(),
        uri.as_bytes(),
        &body,
        &stub_proof,
    );
    let Ok(proof) = sign_proof_ed25519(token, holder_key, &authz_req, &envelope) else {
        panic!("sign proof");
    };
    let Ok(proof_hdr) = proof.encode_header() else {
        panic!("encode proof header");
    };
    let Ok(req) = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr)
        .body(Body::from(body))
    else {
        panic!("build request");
    };
    req
}

#[allow(clippy::too_many_arguments)]
fn make_signed_surface_request(
    method: HttpMethod,
    uri: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
    token: &Token,
    holder_key: &SigningKey,
    verb: Verb,
    now: u64,
    nonce: [u8; 16],
) -> Request<Body> {
    let Ok(auth_bytes) = encode_authorization_header(token) else {
        panic!("encode auth header");
    };
    let authz_req = AuthzRequest {
        domain: Domain::Public,
        ref_name: None,
        verb,
    };
    let stub_proof = Proof {
        timestamp: now,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let envelope = Envelope::of(
        method.as_str().as_bytes(),
        uri.as_bytes(),
        &body,
        &stub_proof,
    );
    let Ok(proof) = sign_proof_ed25519(token, holder_key, &authz_req, &envelope) else {
        panic!("sign surface proof");
    };
    let Ok(proof_hdr) = proof.encode_header() else {
        panic!("encode surface proof");
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr);
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let Ok(req) = builder.body(Body::from(body)) else {
        panic!("build surface request");
    };
    req
}

fn build_test_commit_pack(
    holder_key: &SigningKey,
    token_id: terrane_core::base::Digest,
    now: u64,
    message: &str,
) -> (
    terrane_core::base::Digest,
    terrane_core::base::Digest,
    Vec<u8>,
) {
    let empty_tree = StoredNode::Leaf(Vec::new());
    let Ok(tree_bytes) = encode_node(&empty_tree) else {
        panic!("encode node");
    };
    let tree_id = object_id(Kind::Node, &tree_bytes);

    let unsigned = StoredCommit {
        tree: tree_id,
        parents: Vec::new(),
        author: "tester".to_owned(),
        time: now,
        message: message.to_owned(),
        token: token_id,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    let Ok(commit) = sign_commit(&Ed25519StrictScheme, &holder_key.to_bytes(), &unsigned) else {
        panic!("sign commit");
    };
    let Ok(commit_bytes) = encode_commit(&commit) else {
        panic!("encode commit");
    };
    let commit_id = object_id(Kind::Commit, &commit_bytes);

    let bodies = vec![
        PackBody {
            kind: Kind::Node,
            id: tree_id,
            codec: PackCodec::Raw,
            stored: tree_bytes,
        },
        PackBody {
            kind: Kind::Commit,
            id: commit_id,
            codec: PackCodec::Raw,
            stored: commit_bytes,
        },
    ];
    let Some(pack_bytes) = close_pack(bodies) else {
        panic!("close pack");
    };
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    (commit_id, pack_id, pack_bytes)
}

fn issue_public_rw_token(issuer_key: &SigningKey, holder_key: &SigningKey, now: u64) -> Token {
    let Some(pattern) = Pattern::parse(b"**") else {
        panic!("pattern");
    };
    let root = RootBlock {
        subject: b"tester".to_vec(),
        grants: vec![Grant {
            domain: Domain::Public,
            pattern,
            verbs: vec![Verb::Read, Verb::Commit],
        }],
        expiry: now + 3600,
        holder: holder_key.verifying_key().to_bytes().to_vec(),
    };
    let Ok(token) = issue_token_ed25519(issuer_key, root) else {
        panic!("issue token");
    };
    token
}

#[tokio::test]
async fn gateway_store_authz_pack_ref_cas_ranges_and_private_limit() {
    let issuer_key = SigningKey::from_bytes(&[0x11; 32]);
    let holder_key = SigningKey::from_bytes(&[0x22; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();

    let store_record = StoreRecord { uuid: [0x42; 16] };
    let Ok(store_bytes) = store_record.encode() else {
        panic!("encode store record");
    };

    let now = 1_700_000_000u64;
    let clock = Arc::new(ManualClock::new(now, now));
    let nonces = Arc::new(CounterNonceSource::new([0xAA; 8], 1));
    let mut config = TerranedConfig::new(store_bytes.clone(), vec![issuer_pub]);
    config.max_pack = 64 * 1024;
    let service = TerranedService::new(config, clock, nonces);
    let app = build_router(service);

    // 1. GET /v1/store returns raw STORE bytes without auth.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/store")
        .body(Body::empty())
    else {
        panic!("req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(collected) = resp.into_body().collect().await else {
        panic!("collect");
    };
    assert_eq!(collected.to_bytes().as_ref(), store_bytes.as_slice());

    // 2. Unauthenticated private domain request returns 404 + Cache-Control: private, no-store.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v1/private/team/refs/heads/main")
        .body(Body::empty())
    else {
        panic!("req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );

    // 2b. Oversized private upload returns CBOR 413 WITH Cache-Control: private, no-store.
    let Ok(big_req) = Request::builder()
        .method(HttpMethod::PUT)
        .uri("/v1/private/team/packs/blake3:0000000000000000000000000000000000000000000000000000000000000000")
        .body(Body::from(vec![0u8; 70 * 1024]))
    else {
        panic!("big req");
    };
    let Ok(resp) = app.clone().oneshot(big_req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/cbor")
    );

    // 3. Upload pack, test ranged GET (206 + Content-Range + Accept-Ranges) + OOB 416 + index content-type.
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "initial");
    let pack_uri = format!("/v1/public/packs/{}", format_digest(&pack_id));

    let put_pack_req = make_signed_request(
        HttpMethod::PUT,
        &pack_uri,
        pack_bytes.clone(),
        &token,
        &holder_key,
        now,
        [1u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_pack_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Ranged pack GET -> 206 Partial Content + Content-Range + Accept-Ranges: bytes.
    let mut range_req = make_signed_request(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [10u8; 16],
    );
    range_req.headers_mut().insert(
        header::RANGE,
        header::HeaderValue::from_static("bytes=0-15"),
    );
    let Ok(resp) = app.clone().oneshot(range_req).await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 0-15/{}", pack_bytes.len()).as_str())
    );
    let Ok(partial) = resp.into_body().collect().await else {
        panic!("collect partial");
    };
    assert_eq!(partial.to_bytes().as_ref(), &pack_bytes[..16]);

    // Out-of-bounds range -> 416 Range Not Satisfiable.
    let mut oob_req = make_signed_request(
        HttpMethod::GET,
        &pack_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [11u8; 16],
    );
    oob_req.headers_mut().insert(
        header::RANGE,
        header::HeaderValue::from_static("bytes=999999-1000000"),
    );
    let Ok(resp) = app.clone().oneshot(oob_req).await;
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Pack index GET -> application/octet-stream.
    let idx_uri = format!("{pack_uri}.idx");
    let idx_req = make_signed_request(
        HttpMethod::GET,
        &idx_uri,
        Vec::new(),
        &token,
        &holder_key,
        now,
        [12u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(idx_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );

    // Create ref heads/main via signed PUT.
    let new_rec = RefRecord {
        target: RefTarget::Commit(commit_id),
        seq: 1,
        epoch: 0,
        retired: Vec::new(),
    };
    let Ok(ref_body) = encode_ref_body(&new_rec) else {
        panic!("encode ref body");
    };
    let mut ref_put_req = make_signed_request(
        HttpMethod::PUT,
        "/v1/public/refs/heads/main",
        ref_body.clone(),
        &token,
        &holder_key,
        now,
        [2u8; 16],
    );
    ref_put_req
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app.clone().oneshot(ref_put_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(
        resp.headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some("\"1\"")
    );

    // Stale CAS ref PUT must return 412.
    let mut stale_put = make_signed_request(
        HttpMethod::PUT,
        "/v1/public/refs/heads/main",
        ref_body,
        &token,
        &holder_key,
        now,
        [3u8; 16],
    );
    stale_put
        .headers_mut()
        .insert(header::IF_NONE_MATCH, header::HeaderValue::from_static("*"));
    let Ok(resp) = app.clone().oneshot(stale_put).await;
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

    // Signed GET ref returns 200 with canonical RefRecord pointing to commit_id.
    let ref_get_req = make_signed_request(
        HttpMethod::GET,
        "/v1/public/refs/heads/main",
        Vec::new(),
        &token,
        &holder_key,
        now,
        [4u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(ref_get_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect ref body");
    };
    let Ok(rec) = decode_ref_record(&body.to_bytes()) else {
        panic!("decode ref record");
    };
    assert_eq!(rec.seq, 1);
    assert_eq!(rec.target, RefTarget::Commit(commit_id));
}

#[tokio::test]
async fn fs_store_persistence_across_restart_and_live_http_gateway_client() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let issuer_key = SigningKey::from_bytes(&[0x31; 32]);
    let holder_key = SigningKey::from_bytes(&[0x32; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();

    let now = 1_700_000_500u64;
    let initial_record = StoreRecord { uuid: [0x99; 16] };
    let Ok(initial_store_bytes) = initial_record.encode() else {
        panic!("encode store record");
    };

    let token = issue_public_rw_token(&issuer_key, &holder_key, now);
    let Ok(token_id) = token.id() else {
        panic!("token id");
    };
    let (commit_id, pack_id, pack_bytes) =
        build_test_commit_pack(&holder_key, token_id, now, "persisted");
    let Ok(ref_name) = RefName::parse("heads/main") else {
        panic!("ref name");
    };

    // --- Instance 1: live TCP server backed by FsStore + real HttpGatewayClient ---
    {
        let Ok(fs) = FsStore::open(tmp.path()) else {
            panic!("open fs store");
        };
        let nonces = Arc::new(CounterNonceSource::new([0x10; 8], 1));
        let Ok(typed) = TypedStore::open(
            DynStore(Arc::new(fs) as Arc<dyn ObjectStore>),
            nonces.as_ref(),
        )
        .await
        else {
            panic!("probe fs store");
        };
        let clock = Arc::new(ManualClock::new(now, now));
        let cfg = TerranedConfig::new(initial_store_bytes.clone(), vec![issuer_pub.clone()]);
        let Ok(svc) = TerranedService::open(cfg, typed, clock.clone(), nonces.clone()).await else {
            panic!("open terraned instance 1");
        };
        let app = build_router(svc);
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let Ok(base_url) = Url::parse(&format!("http://{addr}")) else {
            panic!("url");
        };
        let client_nonces = Arc::new(CounterNonceSource::new([0x20; 8], 1));
        let Ok(client) = HttpGatewayClient::with_client_builder(
            reqwest::Client::builder().no_proxy(),
            base_url,
            token.clone(),
            holder_key.clone(),
            clock,
            client_nonces,
            3,
        ) else {
            panic!("build client");
        };

        let (rec, _) = match client.get_store().await {
            Ok(v) => v,
            Err(err) => panic!("get_store failed: {err}"),
        };
        assert_eq!(rec.uuid, [0x99; 16]);

        let Ok(put_pack_res) = client
            .put_pack(&Domain::Public, pack_id, Bytes::from(pack_bytes.clone()))
            .await
        else {
            panic!("put_pack");
        };
        assert!(matches!(put_pack_res, PackPutOutcome::Stored { .. }));

        let new_ref = RefRecord {
            target: RefTarget::Commit(commit_id),
            seq: 1,
            epoch: 0,
            retired: Vec::new(),
        };
        let Ok(put_ref_res) = client
            .put_ref(
                &Domain::Public,
                &ref_name,
                Condition::IfNoneMatchStar,
                &new_ref,
            )
            .await
        else {
            panic!("put_ref");
        };
        assert!(matches!(
            put_ref_res,
            RefPutOutcome::Accepted { etag: 1, .. }
        ));

        server_task.abort();
    }

    // --- Instance 2: fresh TerranedService::open on the SAME FsStore directory ---
    {
        let Ok(fs) = FsStore::open(tmp.path()) else {
            panic!("reopen fs store");
        };
        let nonces = Arc::new(CounterNonceSource::new([0x30; 8], 1));
        let Ok(typed) = TypedStore::open(
            DynStore(Arc::new(fs) as Arc<dyn ObjectStore>),
            nonces.as_ref(),
        )
        .await
        else {
            panic!("probe reopened fs store");
        };
        let clock = Arc::new(ManualClock::new(now + 10, now + 10));
        // Pass a DIFFERENT dummy store UUID; open() must load the persisted [0x99; 16] STORE record!
        let dummy_record = StoreRecord { uuid: [0x11; 16] };
        let Ok(dummy_bytes) = dummy_record.encode() else {
            panic!("encode dummy");
        };
        let cfg = TerranedConfig::new(dummy_bytes, vec![issuer_pub]);
        let Ok(svc) = TerranedService::open(cfg, typed, clock.clone(), nonces).await else {
            panic!("open terraned instance 2");
        };
        assert_eq!(svc.store_info(), initial_store_bytes.as_slice());

        let app = build_router(svc);
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind 2");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr 2");
        };
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let Ok(base_url) = Url::parse(&format!("http://{addr}")) else {
            panic!("url 2");
        };
        let client_nonces = Arc::new(CounterNonceSource::new([0x40; 8], 1));
        let Ok(client) = HttpGatewayClient::with_client_builder(
            reqwest::Client::builder().no_proxy(),
            base_url,
            token,
            holder_key,
            clock,
            client_nonces,
            3,
        ) else {
            panic!("build client 2");
        };

        let Ok((rec, _)) = client.get_store().await else {
            panic!("get_store after restart");
        };
        assert_eq!(rec.uuid, [0x99; 16]);

        let Ok(ref_resp) = client.get_ref(&Domain::Public, &ref_name, None).await else {
            panic!("get_ref after restart");
        };
        let RefGetResponse::Found { record, .. } = ref_resp else {
            panic!("expected persisted ref after restart");
        };
        assert_eq!(record.seq, 1);
        assert_eq!(record.target, RefTarget::Commit(commit_id));

        let Ok(idx) = client.get_index(&Domain::Public, pack_id).await else {
            panic!("get_index after restart");
        };
        assert!(idx.is_some());

        server_task.abort();
    }
}

#[tokio::test]
async fn authenticated_nix_zstd_and_xz_surfaces_and_tls_loader() {
    let issuer_key = SigningKey::from_bytes(&[0x51; 32]);
    let holder_key = SigningKey::from_bytes(&[0x52; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_001_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = (StoreRecord { uuid: [0x55; 16] }).encode() else {
        panic!("store encode");
    };
    let service = TerranedService::new(
        TerranedConfig::new(store_bytes, vec![issuer_pub]),
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x55; 8], 1)),
    );
    let app = build_router(service);

    // 1. GET /nix-cache-info returns text/x-nix-cache-info.
    let Ok(req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/nix-cache-info")
        .body(Body::empty())
    else {
        panic!("req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/x-nix-cache-info")
    );

    // 2. Build a real NAR and compress with both zstd and xz.
    let lit = Lit::Dir(vec![(
        b"bin".to_vec(),
        Lit::Dir(vec![(
            b"tool".to_vec(),
            Lit::File {
                executable: true,
                contents: b"#!/bin/sh\necho ok\n".to_vec(),
            },
        )]),
    )]);
    let raw_nar = nar::encode(&lit);
    let nar_hash = String::from_utf8(base32::encode(&sha256_hash(&raw_nar))).unwrap_or_default();

    let Ok(zst_bytes) = zstd::stream::encode_all(raw_nar.as_slice(), 3) else {
        panic!("zstd encode");
    };
    let zst_hash = String::from_utf8(base32::encode(&sha256_hash(&zst_bytes))).unwrap_or_default();

    let mut xz_bytes = Vec::new();
    let mut cursor = Cursor::new(raw_nar.as_slice());
    assert!(lzma_rs::xz_compress(&mut cursor, &mut xz_bytes).is_ok());
    let xz_hash = String::from_utf8(base32::encode(&sha256_hash(&xz_bytes))).unwrap_or_default();

    // Unauthenticated PUT /nar/... must be rejected 401!
    let Ok(unauth_put) = Request::builder()
        .method(HttpMethod::PUT)
        .uri(format!("/nar/{zst_hash}.nar.zst"))
        .body(Body::from(zst_bytes.clone()))
    else {
        panic!("unauth");
    };
    let Ok(resp) = app.clone().oneshot(unauth_put).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Authenticated PUT .nar.xz + narinfo.
    let put_xz = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/nar/{xz_hash}.nar.xz"),
        None,
        xz_bytes.clone(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [61u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_xz).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let store_hash = "7rjj86a15146cq1d3qy068lml7n7ykzm";
    let narinfo_xz = format!(
        "StorePath: /nix/store/{store_hash}-xztool-1.0\n\
         URL: nar/{xz_hash}.nar.xz\n\
         Compression: xz\n\
         FileHash: sha256:{xz_hash}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash}\n\
         NarSize: {}\n\
         References:\n",
        xz_bytes.len(),
        raw_nar.len(),
    );
    let put_info = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/{store_hash}.narinfo"),
        None,
        narinfo_xz.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [62u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_info).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // HEAD /nar/<nar_hash>.nar emits Content-Length matching raw_nar.len().
    let Ok(head_req) = Request::builder()
        .method(HttpMethod::HEAD)
        .uri(format!("/nar/{nar_hash}.nar"))
        .body(Body::empty())
    else {
        panic!("head");
    };
    let Ok(resp) = app.clone().oneshot(head_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(raw_nar.len().to_string().as_str())
    );

    // Also upload .nar.zst (verifying zstd path works too).
    let put_zst = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/nar/{zst_hash}.nar.zst"),
        None,
        zst_bytes,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [63u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_zst).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify load_tls_acceptor works with a real PEM self-signed certificate.
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir");
    };
    let Ok(cert) = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]) else {
        panic!("rcgen");
    };
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    assert!(std::fs::write(&cert_path, cert.cert.pem()).is_ok());
    assert!(std::fs::write(&key_path, cert.signing_key.serialize_pem()).is_ok());
    assert!(load_tls_acceptor(&cert_path, &key_path).is_ok());
}

#[tokio::test]
async fn reapi_v2_grpc_full_round_trip() {
    let issuer_key = SigningKey::from_bytes(&[0x61; 32]);
    let holder_key = SigningKey::from_bytes(&[0x62; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_002_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = (StoreRecord { uuid: [0x66; 16] }).encode() else {
        panic!("store encode");
    };
    let service = TerranedService::new(
        TerranedConfig::new(store_bytes, vec![issuer_pub]),
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x66; 8], 1)),
    );
    let app = build_router(service);

    // 1. GetCapabilities (public read allowed).
    let caps_body = encode_grpc_frame(&GetCapabilitiesRequest {
        instance_name: String::new(),
    });
    let Ok(req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.Capabilities/GetCapabilities")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(caps_body))
    else {
        panic!("caps req");
    };
    let Ok(resp) = app.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let Ok(body) = resp.into_body().collect().await else {
        panic!("caps collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("decode frames");
    };
    let Ok(caps) = ServerCapabilities::decode(frames[0]) else {
        panic!("decode ServerCapabilities");
    };
    assert!(caps.cache_capabilities.is_some());

    // 2. BatchUpdateBlobs (requires Commit auth).
    let blob_data = b"compiled-object-file".to_vec();
    let blob_d = reapi_digest_of(DigestAlg::Sha256, &blob_data);
    let proto_d = ProtoDigest::from_blob(&blob_d);

    let update_req = BatchUpdateBlobsRequest {
        instance_name: String::new(),
        requests: vec![BatchUpdateBlobsRequestEntry {
            digest: Some(proto_d.clone()),
            data: blob_data.clone(),
            compressor: COMPRESSOR_IDENTITY,
        }],
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    let update_body = encode_grpc_frame(&update_req);

    // Unauthenticated BatchUpdateBlobs returns grpc-status: 16 (UNAUTHENTICATED).
    let Ok(unauth_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(update_body.clone()))
    else {
        panic!("unauth reapi");
    };
    let Ok(resp) = app.clone().oneshot(unauth_req).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("16")
    );

    // Authenticated BatchUpdateBlobs succeeds.
    let signed_update = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        update_body,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [71u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(signed_update).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(update_resp) = BatchUpdateBlobsResponse::decode(frames[0]) else {
        panic!("decode BatchUpdateBlobsResponse");
    };
    assert_eq!(update_resp.responses.len(), 1);
    assert_eq!(
        update_resp.responses[0].status.as_ref().map(|s| s.code),
        Some(0)
    );

    // 3. FindMissingBlobs reports absent blob only.
    let absent_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"missing"));
    let fmb_body = encode_grpc_frame(&FindMissingBlobsRequest {
        instance_name: String::new(),
        blob_digests: vec![proto_d.clone(), absent_d.clone()],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let Ok(fmb_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(fmb_body))
    else {
        panic!("fmb");
    };
    let Ok(resp) = app.clone().oneshot(fmb_req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(fmb_resp) = FindMissingBlobsResponse::decode(frames[0]) else {
        panic!("decode fmb");
    };
    assert_eq!(fmb_resp.missing_blob_digests, vec![absent_d]);

    // 4. BatchReadBlobs returns uploaded bytes.
    let brb_body = encode_grpc_frame(&BatchReadBlobsRequest {
        instance_name: String::new(),
        digests: vec![proto_d.clone()],
        acceptable_compressors: vec![COMPRESSOR_IDENTITY],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let Ok(brb_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(brb_body))
    else {
        panic!("brb");
    };
    let Ok(resp) = app.clone().oneshot(brb_req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(brb_resp) = BatchReadBlobsResponse::decode(frames[0]) else {
        panic!("decode brb");
    };
    assert_eq!(brb_resp.responses[0].data, blob_data);

    // 5. UpdateActionResult + GetActionResult (verified output exists in CAS).
    let action_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, b"action-1"));
    let ar = ActionResult {
        output_files: vec![OutputFile {
            path: "out.o".to_owned(),
            digest: Some(proto_d),
            is_executable: false,
            contents: Vec::new(),
        }],
        output_directories: Vec::new(),
        exit_code: 0,
        stdout_raw: b"ok".to_vec(),
        stdout_digest: None,
        stderr_raw: Vec::new(),
        stderr_digest: None,
    };
    let uar_body = encode_grpc_frame(&UpdateActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(action_d.clone()),
        action_result: Some(ar.clone()),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let signed_uar = make_signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        Some("application/grpc"),
        uar_body,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [72u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(signed_uar).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    let gar_body = encode_grpc_frame(&GetActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(action_d),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let Ok(gar_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(gar_body))
    else {
        panic!("gar");
    };
    let Ok(resp) = app.clone().oneshot(gar_req).await;
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let raw = body.to_bytes();
    let Ok(frames) = decode_grpc_frames(&raw) else {
        panic!("frames");
    };
    let Ok(got_ar) = ActionResult::decode(frames[0]) else {
        panic!("decode ActionResult");
    };
    assert_eq!(got_ar, ar);
}

#[tokio::test]
async fn oci_v1_1_uploads_mount_fallback_manifests_index_referrers_and_tag_delete() {
    let issuer_key = SigningKey::from_bytes(&[0x71; 32]);
    let holder_key = SigningKey::from_bytes(&[0x72; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_003_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = (StoreRecord { uuid: [0x77; 16] }).encode() else {
        panic!("store encode");
    };
    let service = TerranedService::new(
        TerranedConfig::new(store_bytes, vec![issuer_pub]),
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x77; 8], 1)),
    );
    let app = build_router(service);

    // 1. Cross-repo mount miss returns 202 Accepted with Location upload session!
    let blob = b"hello oci layer bytes".to_vec();
    let blob_digest = String::from_utf8(OciNames::digest_of(&blob)).unwrap_or_default();
    let mount_uri = format!("/v2/org/app/blobs/uploads/?mount={blob_digest}&from=org/base");
    let mount_req = make_signed_surface_request(
        HttpMethod::POST,
        &mount_uri,
        None,
        Vec::new(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [81u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(mount_req).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let Some(upload_loc) = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        panic!("expected Location on 202 fallback");
    };

    // 2. Chunked PATCH + finalizing PUT on the fallback upload session.
    let patch_req = make_signed_surface_request(
        HttpMethod::PATCH,
        &upload_loc,
        Some("application/octet-stream"),
        blob[..10].to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [82u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(patch_req).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let put_uri = format!("{upload_loc}?digest={blob_digest}");
    let put_req = make_signed_surface_request(
        HttpMethod::PUT,
        &put_uri,
        Some("application/octet-stream"),
        blob[10..].to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [83u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(
        resp.headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok()),
        Some(blob_digest.as_str())
    );

    // 3. GET /v2/org/app/blobs/<sha256:...> returns the exact blob.
    let Ok(get_blob) = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/org/app/blobs/{blob_digest}"))
        .body(Body::empty())
    else {
        panic!("get blob");
    };
    let Ok(resp) = app.clone().oneshot(get_blob).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(got_blob) = resp.into_body().collect().await else {
        panic!("collect");
    };
    assert_eq!(got_blob.to_bytes().as_ref(), blob.as_slice());

    // 4. PUT child image manifest under tag v1.
    let manifest_json = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{blob_digest}","size":{}}},"layers":[{{"digest":"{blob_digest}","size":{}}}]}}"#,
        blob.len(),
        blob.len()
    );
    let manifest_digest =
        String::from_utf8(OciNames::digest_of(manifest_json.as_bytes())).unwrap_or_default();
    let put_manifest = make_signed_surface_request(
        HttpMethod::PUT,
        "/v2/org/app/manifests/v1",
        Some("application/vnd.oci.image.manifest.v1+json"),
        manifest_json.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [84u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_manifest).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 5. PUT referrer artifact manifest pointing `subject` to child manifest.
    let ref_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{blob_digest}","size":{}}},"layers":[],"subject":{{"digest":"{manifest_digest}","size":100}}}}"#,
        blob.len()
    );
    let ref_digest =
        String::from_utf8(OciNames::digest_of(ref_manifest.as_bytes())).unwrap_or_default();
    let put_ref = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("/v2/org/app/manifests/{ref_digest}"),
        Some("application/vnd.oci.image.manifest.v1+json"),
        ref_manifest.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [85u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_ref).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 6. PUT OCI Image Index referencing child manifest under tag latest.
    let index_json = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"digest":"{manifest_digest}","size":100}}]}}"#
    );
    let put_idx = make_signed_surface_request(
        HttpMethod::PUT,
        "/v2/org/app/manifests/latest",
        Some("application/vnd.oci.image.index.v1+json"),
        index_json.into_bytes(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [86u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_idx).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 7. GET /v2/org/app/referrers/<manifest_digest> returns referrer descriptor.
    let Ok(ref_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/org/app/referrers/{manifest_digest}"))
        .body(Body::empty())
    else {
        panic!("referrers");
    };
    let Ok(resp) = app.clone().oneshot(ref_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(
        parsed["manifests"][0]["digest"].as_str(),
        Some(ref_digest.as_str())
    );

    // 8. DELETE tag v1 leaves manifest intact and removes tag from tags/list.
    let del_tag = make_signed_surface_request(
        HttpMethod::DELETE,
        "/v2/org/app/manifests/v1",
        None,
        Vec::new(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [87u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(del_tag).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let Ok(tags_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri("/v2/org/app/tags/list")
        .body(Body::empty())
    else {
        panic!("tags");
    };
    let Ok(resp) = app.clone().oneshot(tags_req).await;
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(parsed["tags"], serde_json::json!(["latest"]));
}

#[tokio::test]
async fn actions_cache_v2_twirp_out_of_order_blockblob_and_download() {
    let issuer_key = SigningKey::from_bytes(&[0x81; 32]);
    let holder_key = SigningKey::from_bytes(&[0x82; 32]);
    let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
    let now = 1_700_004_000u64;
    let token = issue_public_rw_token(&issuer_key, &holder_key, now);

    let Ok(store_bytes) = (StoreRecord { uuid: [0x88; 16] }).encode() else {
        panic!("store encode");
    };
    let service = TerranedService::new(
        TerranedConfig::new(store_bytes, vec![issuer_pub]),
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0x88; 8], 1)),
    );
    let app = build_router(service);

    let version = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let key = "cargo-linux-x86_64-v1";

    // 1. Twirp CreateCacheEntry.
    let create_payload = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "version": version,
    }))
    .unwrap_or_default();
    let create_req = make_signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
        Some("application/json"),
        create_payload,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [91u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(create_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(create_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(create_json["ok"].as_bool(), Some(true));
    let Some(upload_url) = create_json["signed_upload_url"].as_str() else {
        panic!("signed_upload_url");
    };

    // 2. Stage blocks OUT OF ORDER (block 2 before block 1).
    let put_b2 = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("{upload_url}?comp=block&blockid=YmxvY2sy"),
        None,
        b"-second-part".to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [92u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_b2).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let put_b1 = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("{upload_url}?comp=block&blockid=YmxvY2sx"),
        None,
        b"first-part".to_vec(),
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [93u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_b1).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 3. Commit XML BlockList in [block1, block2] order.
    let xml = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList><Latest>YmxvY2sx</Latest><Latest>YmxvY2sy</Latest></BlockList>".to_vec();
    let put_list = make_signed_surface_request(
        HttpMethod::PUT,
        &format!("{upload_url}?comp=blocklist"),
        Some("application/xml"),
        xml,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [94u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(put_list).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 4. Twirp FinalizeCacheEntryUpload.
    let fin_payload = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "version": version,
        "size_bytes": 22,
    }))
    .unwrap_or_default();
    let fin_req = make_signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
        Some("application/json"),
        fin_payload,
        &token,
        &holder_key,
        Verb::Commit,
        now,
        [95u8; 16],
    );
    let Ok(resp) = app.clone().oneshot(fin_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(fin_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(fin_json["ok"].as_bool(), Some(true));

    // 5. Twirp GetCacheEntryDownloadURL with prefix restore_key (public read allowed).
    let get_payload = serde_json::to_vec(&serde_json::json!({
        "key": "cargo-linux-x86_64-v2",
        "restore_keys": ["cargo-linux-"],
        "version": version,
    }))
    .unwrap_or_default();
    let Ok(get_req) = Request::builder()
        .method(HttpMethod::POST)
        .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(get_payload))
    else {
        panic!("get url req");
    };
    let Ok(resp) = app.clone().oneshot(get_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(body) = resp.into_body().collect().await else {
        panic!("collect");
    };
    let Ok(dl_json) = serde_json::from_slice::<serde_json::Value>(&body.to_bytes()) else {
        panic!("json");
    };
    assert_eq!(dl_json["ok"].as_bool(), Some(true));
    assert_eq!(dl_json["matched_key"].as_str(), Some(key));
    let Some(dl_url) = dl_json["signed_download_url"].as_str() else {
        panic!("signed_download_url");
    };

    // 6. Download assembled archive and verify exact block ordering.
    let Ok(dl_req) = Request::builder()
        .method(HttpMethod::GET)
        .uri(dl_url)
        .body(Body::empty())
    else {
        panic!("dl req");
    };
    let Ok(resp) = app.clone().oneshot(dl_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let Ok(archive) = resp.into_body().collect().await else {
        panic!("collect");
    };
    assert_eq!(archive.to_bytes().as_ref(), b"first-part-second-part");
}
