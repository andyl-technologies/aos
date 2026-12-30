//! End-to-end integration tests for REAPI v2 caller provenance attribution,
//! per-request `Terrane-Selector` enforcement, provenance response headers,
//! `--read-only --write-gateway` sidecar forwarding, Unix-socket `SO_PEERCRED`
//! selector reads, and post-compaction caller-token recall invalidation.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method as HttpMethod, Request, Response, header};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use prost::Message as _;
use tempfile::TempDir;
use terrane_authz::{
    AUTHORIZATION_HEADER, AuthzRequest, Block, Caveat, Envelope, Grant, PROOF_HEADER, Pattern,
    Proof, RootBlock, SELECTOR_HEADER, Token, TokenBundle, Verb, WRITER_ID_CLAIM_KEY,
    attenuate_token_ed25519, encode_authorization_header, issue_token_ed25519, sign_proof_ed25519,
};
use terrane_catalog::{
    FreshnessMode, RecallEntry, RecallTarget, ScopedLabel, Selector, Tier, TrustScope,
};
use terrane_compact::{Compactor, CompactorConfig, CompactorKeys};
use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
use terrane_core::ident::hex_encode;
use terrane_format::domain::Domain;
use terrane_format::records::StoreRecord;
use terrane_store::backend::TypedStore;
use terrane_store::clock::{Clock, CounterNonceSource, ManualClock};
use terrane_store::fs::FsStore;
use terrane_surfaces::reapi::{
    BlobDigest, DigestAlg, action_result_content_id, digest_of as reapi_digest_of,
};
use terrane_surfaces::reapi_proto::{
    ActionResult, BatchUpdateBlobsRequest, BatchUpdateBlobsRequestEntry, COMPRESSOR_IDENTITY,
    DIGEST_FUNCTION_SHA256, GetActionResultRequest, OutputFile, ProtoDigest,
    UpdateActionResultRequest, WriteRequest,
};
use terrane_wire::body::{encode_recall_request, encode_selector, encode_selector_header};
use terrane_wire::route::{Method as WireMethod, Route, cut_target};
use terraned::surfaces::{SurfaceId, decode_grpc_frames, encode_grpc_frame};
use terraned::{
    DEFAULT_REAPI_UNIX_MODE, DynStore, ReapiUnixPeerPolicy, TerranedConfig, TerranedService,
    bind_reapi_unix_listener, build_router, configure_http_builder, serve_reapi_unix,
};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::watch;
use tower::ServiceExt as _;

const TEST_NOW: u64 = 1_700_000_000;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn issue_exposure_bundle(
    issuer_sk: &SigningKey,
    holder_sk: &SigningKey,
    domain: Domain,
) -> TestResult<TokenBundle> {
    let token = issue_token_ed25519(
        issuer_sk,
        RootBlock {
            subject: b"gateway-reapi-exposure".to_vec(),
            grants: vec![Grant {
                domain,
                pattern: Pattern::parse(b"**").ok_or("parse pattern")?,
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: TEST_NOW + 36_000,
            holder: holder_sk.verifying_key().to_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"surface-reapi".to_vec())],
        },
    )?;
    Ok(TokenBundle {
        token,
        secret_key: holder_sk.to_bytes().to_vec(),
    })
}

fn issue_caller_token(
    issuer_sk: &SigningKey,
    holder_sk: &SigningKey,
    subject: &[u8],
    domain: Domain,
    mut claims: Vec<(Vec<u8>, Vec<u8>)>,
) -> TestResult<Token> {
    claims.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(issue_token_ed25519(
        issuer_sk,
        RootBlock {
            subject: subject.to_vec(),
            grants: vec![Grant {
                domain,
                pattern: Pattern::parse(b"heads/surface/reapi").ok_or("parse pattern")?,
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: TEST_NOW + 36_000,
            holder: holder_sk.verifying_key().to_bytes().to_vec(),
            claims,
        },
    )?)
}

fn issue_admin_token(
    issuer_sk: &SigningKey,
    holder_sk: &SigningKey,
    domain: Domain,
) -> TestResult<Token> {
    Ok(issue_token_ed25519(
        issuer_sk,
        RootBlock {
            subject: b"admin".to_vec(),
            grants: vec![Grant {
                domain,
                pattern: Pattern::parse(b"**").ok_or("parse pattern")?,
                verbs: vec![Verb::Admin],
            }],
            expiry: TEST_NOW + 36_000,
            holder: holder_sk.verifying_key().to_bytes().to_vec(),
            claims: Vec::new(),
        },
    )?)
}

#[allow(clippy::too_many_arguments)]
fn make_signed_reapi_request(
    uri: &str,
    body: Vec<u8>,
    token: &Token,
    holder_sk: &SigningKey,
    domain: Domain,
    verb: Verb,
    nonce: [u8; 16],
    selector: Option<&Selector>,
    raw_selector_override: Option<&str>,
) -> TestResult<Request<Body>> {
    let auth_bytes = encode_authorization_header(token)?;
    let authz_req = AuthzRequest {
        domain,
        ref_name: Some(vec![
            b"heads".to_vec(),
            b"surface".to_vec(),
            b"reapi".to_vec(),
        ]),
        verb,
    };
    let stub_proof = Proof {
        timestamp: TEST_NOW,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let selector_cbor = match selector {
        Some(sel) => encode_selector(sel)?,
        None => Vec::new(),
    };
    let envelope =
        Envelope::of_with_selector(b"POST", uri.as_bytes(), &body, &stub_proof, &selector_cbor);
    let proof = sign_proof_ed25519(token, holder_sk, &authz_req, &envelope)?;
    let proof_hdr = proof.encode_header()?;

    let mut builder = Request::builder()
        .method(HttpMethod::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/grpc")
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr);
    if let Some(raw) = raw_selector_override {
        builder = builder.header(SELECTOR_HEADER, raw);
    } else if let Some(sel) = selector {
        let sel_hdr = encode_selector_header(sel)?;
        builder = builder.header(SELECTOR_HEADER, sel_hdr);
    }
    Ok(builder.body(Body::from(body))?)
}

fn make_public_get_action_result(
    action: &BlobDigest,
    selector_headers: &[&[u8]],
) -> TestResult<Request<Body>> {
    let mut builder = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
        .header(header::CONTENT_TYPE, "application/grpc");
    for hdr in selector_headers {
        builder = builder.header(SELECTOR_HEADER, *hdr);
    }
    Ok(
        builder.body(Body::from(encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(action)),
            digest_function: DIGEST_FUNCTION_SHA256,
            ..GetActionResultRequest::default()
        })))?,
    )
}

fn make_signed_v1_recall_request(
    uri: &str,
    entry: &RecallEntry,
    recalled_root: Option<&RootBlock>,
    admin_token: &Token,
    admin_sk: &SigningKey,
    nonce: [u8; 16],
) -> TestResult<Request<Body>> {
    let body = encode_recall_request(entry, recalled_root)?;
    let auth_bytes = encode_authorization_header(admin_token)?;
    let (raw_path, raw_query) = cut_target(uri.as_bytes());
    let route = Route::parse(WireMethod::Post, raw_path, raw_query).ok_or("invalid route")?;
    let authz_req = route.required().ok_or("missing required authz")?;
    let stub_proof = Proof {
        timestamp: TEST_NOW,
        nonce: nonce.to_vec(),
        signature: Vec::new(),
    };
    let envelope = Envelope::of(b"POST", uri.as_bytes(), &body, &stub_proof);
    let proof = sign_proof_ed25519(admin_token, admin_sk, &authz_req, &envelope)?;
    let proof_hdr = proof.encode_header()?;
    Ok(Request::builder()
        .method(HttpMethod::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/cbor")
        .header(AUTHORIZATION_HEADER, auth_bytes)
        .header(PROOF_HEADER, proof_hdr)
        .body(Body::from(body))?)
}

async fn collect_grpc_response(
    resp: Response<Body>,
) -> TestResult<(Option<String>, axum::http::HeaderMap, Bytes)> {
    let initial_headers = resp.headers().clone();
    let initial_status = initial_headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let collected = resp.into_body().collect().await?;
    let trailer_status = collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = collected.to_bytes();
    if !body.is_empty() {
        assert_eq!(
            initial_status, None,
            "non-empty gRPC response must emit grpc-status strictly in HTTP/2 trailers"
        );
        Ok((trailer_status, initial_headers, body))
    } else {
        Ok((initial_status.or(trailer_status), initial_headers, body))
    }
}

fn selector_for_ref(ref_name: &str) -> Selector {
    Selector {
        tiers: vec![Tier {
            name: b"single".to_vec(),
            required_labels: vec![ScopedLabel::new(
                TrustScope::Origin,
                b"ref".to_vec(),
                ref_name.as_bytes().to_vec(),
            )],
            priority: 10,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

fn two_tier_pr_then_main_selector(pr_ref: &str) -> Selector {
    Selector {
        tiers: vec![
            Tier {
                name: b"pr".to_vec(),
                required_labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"ref".to_vec(),
                    pr_ref.as_bytes().to_vec(),
                )],
                priority: 10,
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: false,
            },
            Tier {
                name: b"main".to_vec(),
                required_labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"ref".to_vec(),
                    b"refs/heads/main".to_vec(),
                )],
                priority: 5,
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            },
        ],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

fn header_str<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn decode_action_result_body(raw_grpc_body: &[u8]) -> TestResult<ActionResult> {
    let frames = decode_grpc_frames(raw_grpc_body)?;
    assert_eq!(frames.len(), 1, "expected 1 gRPC frame");
    Ok(ActionResult::decode(frames[0])?)
}

fn make_reapi_exposure(domain: Domain, writable: bool, selector: Option<String>) -> Exposure {
    Exposure {
        view: "heads/surface/reapi".to_owned(),
        surface: SurfaceKind::Reapi,
        endpoint: "127.0.0.1:0".to_owned(),
        reader: ReaderMode::Following,
        writer: writable.then_some(WriterMode::OnFsync),
        token_file: String::new(),
        retention: None,
        domain,
        selector,
        freshness: None,
        quota_bytes: None,
        allow_dangling: false,
    }
}

async fn spawn_tcp_terraned(
    service: TerranedService,
) -> TestResult<(String, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = build_router(service);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let app = router.clone();
            tokio::spawn(async move {
                let svc = hyper_util::service::TowerToHyperService::new(app);
                let io = hyper_util::rt::TokioIo::new(stream);
                let _ = configure_http_builder().serve_connection(io, svc).await;
            });
        }
    });
    Ok((format!("http://{addr}"), handle))
}

#[tokio::test]
async fn reapi_provenance_end_to_end_sidecar_selectors_headers_compaction_and_recall() -> TestResult
{
    let dir = TempDir::new()?;
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(100, TEST_NOW));
    let issuer_sk = SigningKey::from_bytes(&[0x11; 32]);
    let issuer_pub = issuer_sk.verifying_key().to_bytes().to_vec();
    let gw_holder_sk = SigningKey::from_bytes(&[0x12; 32]);
    let main_holder_sk = SigningKey::from_bytes(&[0x13; 32]);
    let pr_holder_sk = SigningKey::from_bytes(&[0x14; 32]);
    let admin_sk = SigningKey::from_bytes(&[0x15; 32]);
    let compactor_keys = CompactorKeys::new([0x16; 32], [0x17; 32])?;

    let exposure_bundle = issue_exposure_bundle(&issuer_sk, &gw_holder_sk, Domain::Public)?;
    let main_token = issue_caller_token(
        &issuer_sk,
        &main_holder_sk,
        b"ci-main",
        Domain::Public,
        vec![
            (b"repo".to_vec(), b"org/repo".to_vec()),
            (b"ref".to_vec(), b"refs/heads/main".to_vec()),
            (b"is_fork".to_vec(), b"false".to_vec()),
            (b"source".to_vec(), b"built".to_vec()),
            (b"tenant_id".to_vec(), b"acme".to_vec()),
        ],
    )?;
    let pr_token = issue_caller_token(
        &issuer_sk,
        &pr_holder_sk,
        b"ci-pr-42",
        Domain::Public,
        vec![
            (b"repo".to_vec(), b"org/repo".to_vec()),
            (b"ref".to_vec(), b"refs/pull/42/merge".to_vec()),
            (b"is_fork".to_vec(), b"true".to_vec()),
            (b"source".to_vec(), b"built".to_vec()),
            (b"tenant_id".to_vec(), b"acme".to_vec()),
        ],
    )?;
    let admin_token = issue_admin_token(&issuer_sk, &admin_sk, Domain::Public)?;

    let main_token_id = main_token.id()?;
    let pr_token_id = pr_token.id()?;
    let main_token_id_hex = hex_encode(main_token_id.as_bytes());
    let pr_token_id_hex = hex_encode(pr_token_id.as_bytes());

    let store_bytes = StoreRecord::new([0x21; 16]).encode()?;

    // 1. Open central writable `terraned` over a shared `FsStore` and spawn it on TCP.
    let fs_write = FsStore::with_clock_and_nonces(
        dir.path(),
        Arc::clone(&clock),
        Arc::new(CounterNonceSource::new([0x30; 8], 1)),
    )?;
    let write_nonces = CounterNonceSource::new([0x31; 8], 1);
    let write_store =
        TypedStore::open_create_only(DynStore(Arc::new(fs_write)), "public/", &write_nonces)
            .await?;
    let mut write_cfg = TerranedConfig::new(store_bytes.clone(), vec![issuer_pub.clone()]);
    write_cfg.snapshot_keys = vec![compactor_keys.snapshot_public_key()];
    write_cfg.ts_keys = vec![compactor_keys.timestamp_public_key()];
    write_cfg.exposures = vec![make_reapi_exposure(Domain::Public, true, None)];
    write_cfg
        .exposure_bundles
        .insert(SurfaceId::Reapi, exposure_bundle);
    let write_svc = TerranedService::open(
        write_cfg,
        write_store,
        Arc::clone(&clock),
        Arc::new(CounterNonceSource::new([0x32; 8], 1)),
    )
    .await?;
    let (write_gw_url, write_gw_handle) = spawn_tcp_terraned(write_svc.clone()).await?;

    // 2. Open a `--read-only --write-gateway` sidecar over the SAME `FsStore`.
    let fs_sidecar = FsStore::with_clock_and_nonces(
        dir.path(),
        Arc::clone(&clock),
        Arc::new(CounterNonceSource::new([0x34; 8], 1)),
    )?;
    let sidecar_store = TypedStore::open_read_only(DynStore(Arc::new(fs_sidecar)));
    let mut sidecar_cfg = TerranedConfig::new(store_bytes, vec![issuer_pub.clone()]);
    sidecar_cfg.read_only = true;
    sidecar_cfg.writable = false;
    sidecar_cfg.write_gateway = Some(write_gw_url);
    sidecar_cfg.snapshot_keys = vec![compactor_keys.snapshot_public_key()];
    sidecar_cfg.ts_keys = vec![compactor_keys.timestamp_public_key()];
    sidecar_cfg.exposures = vec![make_reapi_exposure(Domain::Public, false, None)];
    let sidecar_svc = TerranedService::open(
        sidecar_cfg,
        sidecar_store,
        Arc::clone(&clock),
        Arc::new(CounterNonceSource::new([0x33; 8], 1)),
    )
    .await?;
    let sidecar_app = build_router(sidecar_svc.clone());
    let write_app = build_router(write_svc.clone());

    // 3. Upload distinct CAS output blobs and write different `ActionResult`s for
    //    the SAME action digest (`shared_action`) from `main` and `pr-42` via the
    //    `--read-only --write-gateway` sidecar, plus a `main_only_action` using ByteStream/Write.
    let main_out = b"output-from-main-branch";
    let pr_out = b"output-from-pr-42";
    let main_only_out = b"output-main-only-bytestream";
    let main_out_digest = reapi_digest_of(DigestAlg::Sha256, main_out);
    let pr_out_digest = reapi_digest_of(DigestAlg::Sha256, pr_out);
    let main_only_digest = reapi_digest_of(DigestAlg::Sha256, main_only_out);

    let req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        encode_grpc_frame(&BatchUpdateBlobsRequest {
            instance_name: String::new(),
            requests: vec![BatchUpdateBlobsRequestEntry {
                digest: Some(ProtoDigest::from_blob(&main_out_digest)),
                data: main_out.to_vec(),
                compressor: COMPRESSOR_IDENTITY,
            }],
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &main_token,
        &main_holder_sk,
        Domain::Public,
        Verb::Commit,
        [0x40; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    let bs_resource = format!(
        "uploads/u-main-1/blobs/{}/{}",
        String::from_utf8_lossy(&main_only_digest.hash),
        main_only_digest.size
    );
    let req = make_signed_reapi_request(
        "/google.bytestream.ByteStream/Write",
        encode_grpc_frame(&WriteRequest {
            resource_name: bs_resource,
            write_offset: 0,
            finish_write: true,
            data: main_only_out.to_vec(),
        }),
        &main_token,
        &main_holder_sk,
        Domain::Public,
        Verb::Commit,
        [0x41; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    let req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        encode_grpc_frame(&BatchUpdateBlobsRequest {
            instance_name: String::new(),
            requests: vec![BatchUpdateBlobsRequestEntry {
                digest: Some(ProtoDigest::from_blob(&pr_out_digest)),
                data: pr_out.to_vec(),
                compressor: COMPRESSOR_IDENTITY,
            }],
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &pr_token,
        &pr_holder_sk,
        Domain::Public,
        Verb::Commit,
        [0x42; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    let shared_action = reapi_digest_of(DigestAlg::Sha256, b"shared-compile-action");
    let main_only_action = reapi_digest_of(DigestAlg::Sha256, b"main-only-compile-action");
    let absent_action = reapi_digest_of(DigestAlg::Sha256, b"never-written-action");

    let main_ar = ActionResult {
        output_files: vec![OutputFile {
            path: "bin/app-main".to_owned(),
            digest: Some(ProtoDigest::from_blob(&main_out_digest)),
            is_executable: true,
            contents: Vec::new(),
            ..OutputFile::default()
        }],
        exit_code: 0,
        ..ActionResult::default()
    };
    let main_ar_content_hex =
        hex_encode(action_result_content_id(&main_ar.encode_to_vec()).as_bytes());

    let pr_ar = ActionResult {
        output_files: vec![OutputFile {
            path: "bin/app-pr-42".to_owned(),
            digest: Some(ProtoDigest::from_blob(&pr_out_digest)),
            is_executable: true,
            contents: Vec::new(),
            ..OutputFile::default()
        }],
        exit_code: 0,
        ..ActionResult::default()
    };
    let pr_ar_content_hex = hex_encode(action_result_content_id(&pr_ar.encode_to_vec()).as_bytes());

    let main_only_ar = ActionResult {
        output_files: vec![OutputFile {
            path: "bin/main-only".to_owned(),
            digest: Some(ProtoDigest::from_blob(&main_only_digest)),
            is_executable: false,
            contents: Vec::new(),
            ..OutputFile::default()
        }],
        ..ActionResult::default()
    };

    for (action, ar, nonce) in [
        (&shared_action, &main_ar, [0x43; 16]),
        (&main_only_action, &main_only_ar, [0x44; 16]),
    ] {
        let req = make_signed_reapi_request(
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            encode_grpc_frame(&UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(action)),
                action_result: Some(ar.clone()),
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            &main_token,
            &main_holder_sk,
            Domain::Public,
            Verb::Commit,
            nonce,
            None,
            None,
        )?;
        let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
        assert_eq!(st.as_deref(), Some("0"));
    }

    let req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        encode_grpc_frame(&UpdateActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&shared_action)),
            action_result: Some(pr_ar),
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &pr_token,
        &pr_holder_sk,
        Domain::Public,
        Verb::Commit,
        [0x45; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    // 4. `GetActionResult` with `Terrane-Selector` requiring `ref=refs/heads/main`
    //    returns ONLY the `main` result and emits all provenance headers.
    let main_sel = selector_for_ref("refs/heads/main");
    let req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
        encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&shared_action)),
            digest_function: DIGEST_FUNCTION_SHA256,
            ..GetActionResultRequest::default()
        }),
        &main_token,
        &main_holder_sk,
        Domain::Public,
        Verb::Read,
        [0x46; 16],
        Some(&main_sel),
        None,
    )?;
    let (st, hdrs, body) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));
    assert_eq!(
        decode_action_result_body(&body)?.output_files[0].path,
        "bin/app-main"
    );
    assert_eq!(header_str(&hdrs, "terrane-domain"), Some("public"));
    assert_eq!(
        header_str(&hdrs, "terrane-token-id"),
        Some(main_token_id_hex.as_str())
    );
    assert_eq!(
        header_str(&hdrs, "terrane-content-digest"),
        Some(main_ar_content_hex.as_str())
    );
    assert_eq!(
        header_str(&hdrs, "terrane-origin-ref"),
        Some("refs/heads/main")
    );
    assert_eq!(header_str(&hdrs, "terrane-origin-source"), Some("built"));
    assert_eq!(header_str(&hdrs, "terrane-origin-repo"), Some("org/repo"));
    assert_eq!(header_str(&hdrs, "terrane-origin-is-fork"), Some("false"));
    assert_eq!(header_str(&hdrs, "terrane-origin-tenant-id"), Some("acme"));

    // 5. Two-tier `Terrane-Selector` (`refs/pull/42/merge` -> `refs/heads/main`):
    //    selects PR tier when present, falls back to `main` on miss.
    let two_tier = two_tier_pr_then_main_selector("refs/pull/42/merge");
    let req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
        encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&shared_action)),
            digest_function: DIGEST_FUNCTION_SHA256,
            ..GetActionResultRequest::default()
        }),
        &pr_token,
        &pr_holder_sk,
        Domain::Public,
        Verb::Read,
        [0x47; 16],
        Some(&two_tier),
        None,
    )?;
    let (st, hdrs, body) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));
    assert_eq!(
        decode_action_result_body(&body)?.output_files[0].path,
        "bin/app-pr-42"
    );
    assert_eq!(
        header_str(&hdrs, "terrane-token-id"),
        Some(pr_token_id_hex.as_str())
    );
    assert_eq!(
        header_str(&hdrs, "terrane-content-digest"),
        Some(pr_ar_content_hex.as_str())
    );
    assert_eq!(
        header_str(&hdrs, "terrane-origin-ref"),
        Some("refs/pull/42/merge")
    );
    assert_eq!(header_str(&hdrs, "terrane-origin-is-fork"), Some("true"));

    let req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
        encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&main_only_action)),
            digest_function: DIGEST_FUNCTION_SHA256,
            ..GetActionResultRequest::default()
        }),
        &pr_token,
        &pr_holder_sk,
        Domain::Public,
        Verb::Read,
        [0x48; 16],
        Some(&two_tier),
        None,
    )?;
    let (st, hdrs, body) = collect_grpc_response(sidecar_app.clone().oneshot(req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));
    assert_eq!(
        decode_action_result_body(&body)?.output_files[0].path,
        "bin/main-only"
    );
    assert_eq!(
        header_str(&hdrs, "terrane-token-id"),
        Some(main_token_id_hex.as_str())
    );
    assert_eq!(
        header_str(&hdrs, "terrane-origin-ref"),
        Some("refs/heads/main")
    );

    // 6. Malformed `Terrane-Selector` fails closed with `INVALID_ARGUMENT` ("3")
    //    on BOTH present AND absent action digests.
    for (action, bad_header, nonce) in [
        (&shared_action, "!!!not-base64url!!!", [0x50; 16]),
        (&absent_action, "!!!not-base64url!!!", [0x51; 16]),
        (&shared_action, "YQ", [0x52; 16]),
        (&absent_action, "YQ", [0x53; 16]),
    ] {
        let pub_req = make_public_get_action_result(action, &[bad_header.as_bytes()])?;
        let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(pub_req).await?).await?;
        assert_eq!(
            st.as_deref(),
            Some("3"),
            "malformed Terrane-Selector `{bad_header}` must return INVALID_ARGUMENT (3)"
        );

        if bad_header.starts_with('!') {
            let auth_req = make_signed_reapi_request(
                "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
                encode_grpc_frame(&GetActionResultRequest {
                    instance_name: String::new(),
                    action_digest: Some(ProtoDigest::from_blob(action)),
                    digest_function: DIGEST_FUNCTION_SHA256,
                    ..GetActionResultRequest::default()
                }),
                &main_token,
                &main_holder_sk,
                Domain::Public,
                Verb::Read,
                nonce,
                None,
                Some(bad_header),
            )?;
            let (st, _, _) =
                collect_grpc_response(sidecar_app.clone().oneshot(auth_req).await?).await?;
            assert_eq!(
                st.as_deref(),
                Some("3"),
                "authenticated malformed Terrane-Selector must return INVALID_ARGUMENT (3)"
            );
        }
    }

    let valid_sel_hdr = encode_selector_header(&main_sel)?;
    let dup_req = make_public_get_action_result(
        &shared_action,
        &[valid_sel_hdr.as_slice(), valid_sel_hdr.as_slice()],
    )?;
    let (st, _, _) = collect_grpc_response(sidecar_app.clone().oneshot(dup_req).await?).await?;
    assert_eq!(st.as_deref(), Some("3"));

    // 7. Recall PR caller token -> two-tier selector MUST fail closed (`NOT_FOUND`)
    //    because `allow_fallback_on_recall=false`.
    let pr_recall = RecallEntry {
        target: RecallTarget::TokenId {
            id: pr_token_id,
            token_expiry: pr_token.root.expiry,
        },
        reason: b"compromised-pr-runner".to_vec(),
        recalled_at: TEST_NOW,
    };
    let recall_req = make_signed_v1_recall_request(
        "/v1/public/provenance/recall",
        &pr_recall,
        Some(&pr_token.root),
        &admin_token,
        &admin_sk,
        [0x54; 16],
    )?;
    let recall_resp = write_app.clone().oneshot(recall_req).await?;
    assert!(recall_resp.status().is_success());
    sidecar_svc.refresh_from_store().await?;

    let two_tier_hdr = encode_selector_header(&two_tier)?;
    let recalled_pr_req =
        make_public_get_action_result(&shared_action, &[two_tier_hdr.as_slice()])?;
    let (st, _, _) =
        collect_grpc_response(sidecar_app.clone().oneshot(recalled_pr_req).await?).await?;
    assert_eq!(
        st.as_deref(),
        Some("5"),
        "recalled PR tier with allow_fallback_on_recall=false must fail closed with NOT_FOUND (5)"
    );

    let main_only_req = make_public_get_action_result(&shared_action, &[valid_sel_hdr.as_slice()])?;
    let (st, hdrs, body) =
        collect_grpc_response(sidecar_app.clone().oneshot(main_only_req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));
    assert_eq!(
        decode_action_result_body(&body)?.output_files[0].path,
        "bin/app-main"
    );
    assert_eq!(
        header_str(&hdrs, "terrane-token-id"),
        Some(main_token_id_hex.as_str())
    );

    // 8. Compact via `terrane-compact` (`run_once`), verify consecutive `--once` runs
    //    release their lease cleanly, verify L1 preserves caller provenance headers,
    //    and recall `main` caller token ID to prove immediate post-compaction invalidation!
    let fs_c1 = FsStore::with_clock_and_nonces(
        dir.path(),
        Arc::clone(&clock),
        Arc::new(CounterNonceSource::new([0x60; 8], 1)),
    )?;
    let mut c1_cfg =
        CompactorConfig::with_defaults("compact-once-1", Domain::Public, compactor_keys.clone());
    c1_cfg.issuer_keys.push(issuer_pub.clone());
    c1_cfg.lease_term_secs = 300;
    c1_cfg.lease_margin_secs = 30;
    let c1_nonces = CounterNonceSource::new([0x61; 8], 1);
    let c1 = Compactor::open(fs_c1, "public/", &c1_nonces, Arc::clone(&clock), c1_cfg).await?;
    let rep1 = c1.run_once().await?;
    assert!(rep1.compacted);
    assert_eq!(rep1.lease_epoch, 1);
    assert!(rep1.wal_segments_folded >= 5);

    let fs_c2 = FsStore::with_clock_and_nonces(
        dir.path(),
        Arc::clone(&clock),
        Arc::new(CounterNonceSource::new([0x63; 8], 1)),
    )?;
    let mut c2_cfg =
        CompactorConfig::with_defaults("compact-once-2", Domain::Public, compactor_keys);
    c2_cfg.issuer_keys.push(issuer_pub);
    c2_cfg.lease_term_secs = 300;
    c2_cfg.lease_margin_secs = 30;
    let c2_nonces = CounterNonceSource::new([0x62; 8], 1);
    let c2 = Compactor::open(fs_c2, "public/", &c2_nonces, Arc::clone(&clock), c2_cfg).await?;
    let rep2 = c2.run_once().await?;
    assert_eq!(rep2.lease_epoch, 2);
    assert!(rep2.timestamp_refreshed);

    write_svc.refresh_from_store().await?;
    sidecar_svc.refresh_from_store().await?;

    let post_compact_req =
        make_public_get_action_result(&shared_action, &[valid_sel_hdr.as_slice()])?;
    let (st, hdrs, body) =
        collect_grpc_response(sidecar_app.clone().oneshot(post_compact_req).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));
    assert_eq!(
        decode_action_result_body(&body)?.output_files[0].path,
        "bin/app-main"
    );
    assert_eq!(
        header_str(&hdrs, "terrane-token-id"),
        Some(main_token_id_hex.as_str())
    );
    assert_eq!(
        header_str(&hdrs, "terrane-origin-ref"),
        Some("refs/heads/main")
    );
    assert_eq!(header_str(&hdrs, "terrane-origin-source"), Some("built"));
    assert_eq!(header_str(&hdrs, "terrane-origin-tenant-id"), Some("acme"));

    let main_recall = RecallEntry {
        target: RecallTarget::TokenId {
            id: main_token_id,
            token_expiry: main_token.root.expiry,
        },
        reason: b"revoke-main-caller".to_vec(),
        recalled_at: TEST_NOW,
    };
    let recall_main_req = make_signed_v1_recall_request(
        "/v1/public/provenance/recall",
        &main_recall,
        Some(&main_token.root),
        &admin_token,
        &admin_sk,
        [0x55; 16],
    )?;
    let resp = write_app.clone().oneshot(recall_main_req).await?;
    assert!(resp.status().is_success());
    sidecar_svc.refresh_from_store().await?;

    let after_recall_req =
        make_public_get_action_result(&shared_action, &[valid_sel_hdr.as_slice()])?;
    let (st, _, _) =
        collect_grpc_response(sidecar_app.clone().oneshot(after_recall_req).await?).await?;
    assert_eq!(
        st.as_deref(),
        Some("5"),
        "recalling caller token ID must immediately invalidate compacted L1 reapi-ac entry"
    );

    write_gw_handle.abort();
    Ok(())
}

#[tokio::test]
async fn reapi_unix_peercred_enforces_terrane_selector_and_emits_provenance_headers() -> TestResult
{
    let dir = TempDir::new()?;
    let sock_path = dir.path().join("reapi-selector.sock");
    let issuer_sk = SigningKey::from_bytes(&[0x71; 32]);
    let issuer_pub = issuer_sk.verifying_key().to_bytes().to_vec();
    let gw_holder_sk = SigningKey::from_bytes(&[0x72; 32]);
    let main_holder_sk = SigningKey::from_bytes(&[0x73; 32]);
    let pr_holder_sk = SigningKey::from_bytes(&[0x74; 32]);

    let exposure_bundle = issue_exposure_bundle(&issuer_sk, &gw_holder_sk, Domain::Public)?;
    let main_token = issue_caller_token(
        &issuer_sk,
        &main_holder_sk,
        b"unix-main",
        Domain::Public,
        vec![
            (b"ref".to_vec(), b"refs/heads/main".to_vec()),
            (b"source".to_vec(), b"built".to_vec()),
        ],
    )?;
    let pr_token = issue_caller_token(
        &issuer_sk,
        &pr_holder_sk,
        b"unix-pr",
        Domain::Public,
        vec![
            (b"ref".to_vec(), b"refs/pull/99/merge".to_vec()),
            (b"source".to_vec(), b"built".to_vec()),
        ],
    )?;
    let main_token_id_hex = hex_encode(main_token.id()?.as_bytes());

    let store_bytes = StoreRecord::new([0x75; 16]).encode()?;
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_reapi_exposure(Domain::Public, true, None)];
    cfg.exposure_bundles
        .insert(SurfaceId::Reapi, exposure_bundle);
    let svc = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(100, TEST_NOW)),
        Arc::new(CounterNonceSource::new([0x76; 8], 1)),
    )?;
    let app = build_router(svc);

    let blob_main = b"unix-main-blob";
    let blob_pr = b"unix-pr-blob";
    let d_main = reapi_digest_of(DigestAlg::Sha256, blob_main);
    let d_pr = reapi_digest_of(DigestAlg::Sha256, blob_pr);
    let action = reapi_digest_of(DigestAlg::Sha256, b"unix-shared-action");

    for (tok, sk, bd, data, path, n1, n2) in [
        (
            &main_token,
            &main_holder_sk,
            &d_main,
            blob_main.as_slice(),
            "out-main",
            [0x80; 16],
            [0x81; 16],
        ),
        (
            &pr_token,
            &pr_holder_sk,
            &d_pr,
            blob_pr.as_slice(),
            "out-pr",
            [0x82; 16],
            [0x83; 16],
        ),
    ] {
        let up = make_signed_reapi_request(
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: String::new(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(ProtoDigest::from_blob(bd)),
                    data: data.to_vec(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            tok,
            sk,
            Domain::Public,
            Verb::Commit,
            n1,
            None,
            None,
        )?;
        let (st, _, _) = collect_grpc_response(app.clone().oneshot(up).await?).await?;
        assert_eq!(st.as_deref(), Some("0"));

        let uar = make_signed_reapi_request(
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            encode_grpc_frame(&UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(ProtoDigest::from_blob(&action)),
                action_result: Some(ActionResult {
                    output_files: vec![OutputFile {
                        path: path.to_owned(),
                        digest: Some(ProtoDigest::from_blob(bd)),
                        is_executable: false,
                        contents: Vec::new(),
                        ..OutputFile::default()
                    }],
                    ..ActionResult::default()
                }),
                digest_function: DIGEST_FUNCTION_SHA256,
            }),
            tok,
            sk,
            Domain::Public,
            Verb::Commit,
            n2,
            None,
            None,
        )?;
        let (st, _, _) = collect_grpc_response(app.clone().oneshot(uar).await?).await?;
        assert_eq!(st.as_deref(), Some("0"));
    }

    let (pair_a, _pair_b) = UnixStream::pair()?;
    let cred = pair_a.peer_cred()?;
    let listener = bind_reapi_unix_listener(&sock_path, DEFAULT_REAPI_UNIX_MODE)
        .map_err(std::io::Error::other)?;
    let peer_policy = ReapiUnixPeerPolicy {
        allowed_uids: vec![cred.uid()],
        allowed_gids: Vec::new(),
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server =
        tokio::spawn(
            async move { serve_reapi_unix(listener, app, peer_policy, shutdown_rx).await },
        );

    let stream = UnixStream::connect(&sock_path).await?;
    let (mut send_req, conn) = h2::client::handshake(stream).await?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let main_sel_hdr = encode_selector_header(&selector_for_ref("refs/heads/main"))?;
    let gar_payload = encode_grpc_frame(&GetActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(ProtoDigest::from_blob(&action)),
        digest_function: DIGEST_FUNCTION_SHA256,
        ..GetActionResultRequest::default()
    });
    let h2_req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header(SELECTOR_HEADER, main_sel_hdr)
        .body(())?;
    let (resp_fut, mut send_stream) = send_req.send_request(h2_req, false)?;
    send_stream.send_data(Bytes::from(gar_payload), true)?;
    let h2_resp = resp_fut.await?;
    assert_eq!(h2_resp.status(), http::StatusCode::OK);
    assert!(
        h2_resp.headers().get("grpc-status").is_none(),
        "non-empty gRPC hit over Unix H2 must NOT put grpc-status in initial headers"
    );
    assert_eq!(
        h2_resp
            .headers()
            .get("terrane-domain")
            .and_then(|v| v.to_str().ok()),
        Some("public")
    );
    assert_eq!(
        h2_resp
            .headers()
            .get("terrane-token-id")
            .and_then(|v| v.to_str().ok()),
        Some(main_token_id_hex.as_str())
    );
    assert_eq!(
        h2_resp
            .headers()
            .get("terrane-origin-ref")
            .and_then(|v| v.to_str().ok()),
        Some("refs/heads/main")
    );
    assert_eq!(
        h2_resp
            .headers()
            .get("terrane-origin-source")
            .and_then(|v| v.to_str().ok()),
        Some("built")
    );

    let mut body_stream = h2_resp.into_body();
    let mut raw_body = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let data = chunk?;
        let _ = body_stream.flow_control().release_capacity(data.len());
        raw_body.extend_from_slice(&data);
    }
    let trailers = body_stream
        .trailers()
        .await?
        .ok_or("expected HTTP/2 trailers with grpc-status")?;
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        decode_action_result_body(&raw_body)?.output_files[0].path,
        "out-main"
    );

    let bad_req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header(SELECTOR_HEADER, "not+valid+base64url")
        .body(())?;
    let (bad_fut, mut bad_send) = send_req.send_request(bad_req, false)?;
    bad_send.send_data(
        Bytes::from(encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&action)),
            digest_function: DIGEST_FUNCTION_SHA256,
            ..GetActionResultRequest::default()
        })),
        true,
    )?;
    let bad_resp = bad_fut.await?;
    assert_eq!(
        bad_resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );

    let _ = shutdown_tx.send(true);
    conn_task.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn reapi_selector_intersects_exposure_policy_and_enforces_token_provenance_caveat()
-> TestResult {
    let issuer_sk = SigningKey::from_bytes(&[0x91; 32]);
    let issuer_pub = issuer_sk.verifying_key().to_bytes().to_vec();
    let gw_holder_sk = SigningKey::from_bytes(&[0x92; 32]);
    let acme_sk = SigningKey::from_bytes(&[0x93; 32]);
    let other_sk = SigningKey::from_bytes(&[0x94; 32]);
    let reader_sk = SigningKey::from_bytes(&[0x95; 32]);

    let exposure_bundle = issue_exposure_bundle(&issuer_sk, &gw_holder_sk, Domain::Public)?;
    let acme_token = issue_caller_token(
        &issuer_sk,
        &acme_sk,
        b"acme-main",
        Domain::Public,
        vec![
            (b"ref".to_vec(), b"refs/heads/main".to_vec()),
            (b"tenant_id".to_vec(), b"acme".to_vec()),
        ],
    )?;
    let other_token = issue_caller_token(
        &issuer_sk,
        &other_sk,
        b"other-main",
        Domain::Public,
        vec![
            (b"ref".to_vec(), b"refs/heads/main".to_vec()),
            (b"tenant_id".to_vec(), b"other".to_vec()),
        ],
    )?;

    let store_bytes = StoreRecord::new([0x96; 16]).encode()?;
    let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
    cfg.exposures = vec![make_reapi_exposure(
        Domain::Public,
        true,
        Some("tier:10:origin.tenant_id=acme".to_owned()),
    )];
    cfg.exposure_bundles
        .insert(SurfaceId::Reapi, exposure_bundle);
    let svc = TerranedService::new(
        cfg,
        Arc::new(ManualClock::new(100, TEST_NOW)),
        Arc::new(CounterNonceSource::new([0x97; 8], 1)),
    )?;
    let app = build_router(svc);

    let acme_blob = b"acme-shared-blob";
    let acme_d = reapi_digest_of(DigestAlg::Sha256, acme_blob);
    let action_other = reapi_digest_of(DigestAlg::Sha256, b"other-tenant-action");

    let up_acme = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        encode_grpc_frame(&BatchUpdateBlobsRequest {
            instance_name: String::new(),
            requests: vec![BatchUpdateBlobsRequestEntry {
                digest: Some(ProtoDigest::from_blob(&acme_d)),
                data: acme_blob.to_vec(),
                compressor: COMPRESSOR_IDENTITY,
            }],
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &acme_token,
        &acme_sk,
        Domain::Public,
        Verb::Commit,
        [0xA0; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(app.clone().oneshot(up_acme).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    let uar_other = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        encode_grpc_frame(&UpdateActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&action_other)),
            action_result: Some(ActionResult {
                output_files: vec![OutputFile {
                    path: "from-other".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&acme_d)),
                    ..OutputFile::default()
                }],
                ..ActionResult::default()
            }),
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &other_token,
        &other_sk,
        Domain::Public,
        Verb::Commit,
        [0xA1; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(app.clone().oneshot(uar_other).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    let main_sel = selector_for_ref("refs/heads/main");
    let main_sel_hdr = encode_selector_header(&main_sel)?;
    let get_other = make_public_get_action_result(&action_other, &[main_sel_hdr.as_slice()])?;
    let (st, _, _) = collect_grpc_response(app.clone().oneshot(get_other).await?).await?;
    assert_eq!(
        st.as_deref(),
        Some("5"),
        "per-request selector must intersect with exposure selector floor"
    );

    let action_acme = reapi_digest_of(DigestAlg::Sha256, b"acme-tenant-action");
    let uar_acme = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        encode_grpc_frame(&UpdateActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&action_acme)),
            action_result: Some(ActionResult {
                output_files: vec![OutputFile {
                    path: "from-acme".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&acme_d)),
                    ..OutputFile::default()
                }],
                ..ActionResult::default()
            }),
            digest_function: DIGEST_FUNCTION_SHA256,
        }),
        &acme_token,
        &acme_sk,
        Domain::Public,
        Verb::Commit,
        [0xA2; 16],
        None,
        None,
    )?;
    let (st, _, _) = collect_grpc_response(app.clone().oneshot(uar_acme).await?).await?;
    assert_eq!(st.as_deref(), Some("0"));

    let attenuated_reader = attenuate_token_ed25519(
        &acme_token,
        &acme_sk,
        Block {
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: Pattern::parse(b"heads/surface/reapi").ok_or("parse pattern")?,
                verbs: vec![Verb::Read],
            }],
            caveats: vec![Caveat::Provenance(vec![(
                b"origin.ref".to_vec(),
                b"refs/heads/release".to_vec(),
            )])],
            holder: reader_sk.verifying_key().to_bytes().to_vec(),
        },
    )?;
    let denied_req = make_signed_reapi_request(
        "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
        encode_grpc_frame(&GetActionResultRequest {
            instance_name: String::new(),
            action_digest: Some(ProtoDigest::from_blob(&action_acme)),
            digest_function: DIGEST_FUNCTION_SHA256,
            ..GetActionResultRequest::default()
        }),
        &attenuated_reader,
        &reader_sk,
        Domain::Public,
        Verb::Read,
        [0xA3; 16],
        Some(&main_sel),
        None,
    )?;
    let (st, _, _) = collect_grpc_response(app.clone().oneshot(denied_req).await?).await?;
    assert_eq!(
        st.as_deref(),
        Some("5"),
        "reader token with Caveat::Provenance must not select disallowed ref"
    );
    Ok(())
}
