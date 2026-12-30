//! Macro-benchmarks exercising all four production protocol surfaces on an
//! in-process [`TerranedService`] + Axum router over [`CountingStore`]:
//!
//! 1. **Nix binary cache**: `.nar.zst` + `.narinfo` upload and serving.
//! 2. **REAPI v2 gRPC**: `BatchUpdateBlobs`, `FindMissingBlobs`,
//!    `BatchReadBlobs`, `UpdateActionResult`, and `GetActionResult`.
//! 3. **OCI Distribution v1.1**: monolithic blob upload/GET and manifest
//!    PUT/GET.
//! 4. **GitHub Actions Cache v2**: Twirp `CreateCacheEntry` -> archive PUT ->
//!    `FinalizeCacheEntryUpload` -> `GetCacheEntryDownloadURL` -> archive GET.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Method as HttpMethod, Request, StatusCode, header};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt as _;
use prost::Message as _;
use terrane_authz::{
    AUTHORIZATION_HEADER, AuthzRequest, Envelope, Grant, PROOF_HEADER, Pattern, Proof, RootBlock,
    Token, TokenBundle, Verb, WRITER_ID_CLAIM_KEY, encode_authorization_header,
    issue_token_ed25519, sign_proof_ed25519,
};
use terrane_catalog::hotcache::{build_hotcache_with_shards, hotcache_digest};
use terrane_catalog::multimap::{Manifest as CatalogManifest, Record, multimap_root};
use terrane_catalog::recall::{RecallSet, Snapshot, Timestamp};
use terrane_catalog::wal::GENESIS_HASH;
use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
use terrane_core::ident::sha256_hash;
use terrane_format::commit::Ed25519StrictScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::CatalogKey;
use terrane_format::records::StoreRecord;
use terrane_nar::base32;
use terrane_nar::nar::{self, Lit};
use terrane_store::{
    CounterNonceSource, ManualClock, MemoryBucket, ObjectStore, OpenMode, TypedStore,
};
use terrane_surfaces::oci::OciNames;
use terrane_surfaces::reapi::{DigestAlg, digest_of as reapi_digest_of};
use terrane_surfaces::reapi_proto::{
    ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse, BatchUpdateBlobsRequest,
    BatchUpdateBlobsRequestEntry, COMPRESSOR_IDENTITY, DIGEST_FUNCTION_SHA256,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest, OutputFile,
    ProtoDigest, UpdateActionResultRequest,
};
use terraned::surfaces::{SurfaceId, decode_grpc_frames, encode_grpc_frame};
use terraned::{DynStore, TerranedConfig, TerranedService, build_router};
use tower::ServiceExt as _;

use crate::counting::CountingStore;
use crate::metrics::{AllocTracker, BenchMeasurement};
use crate::suites::{BenchConfig, BenchError, deterministic_bytes, measure_async};

const SUITE: &str = "surfaces";

fn fixture_err(bench: &'static str, err: impl std::fmt::Display) -> BenchError {
    BenchError::Fixture {
        bench,
        detail: err.to_string(),
    }
}

struct SurfaceFixture {
    app: Router,
    counting: CountingStore<MemoryBucket>,
    token: Token,
    holder: SigningKey,
    now: u64,
    nonce_seq: AtomicU64,
}

impl SurfaceFixture {
    fn next_nonce(&self) -> [u8; 16] {
        let n = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&n.to_le_bytes());
        out[8..].copy_from_slice(&0x55AA_1234_5678_9ABCu64.to_le_bytes());
        out
    }

    fn signed_surface_request(
        &self,
        method: HttpMethod,
        uri: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        ref_path: &str,
        verb: Verb,
    ) -> Result<Request<Body>, BenchError> {
        let auth_bytes =
            encode_authorization_header(&self.token).map_err(|e| fixture_err("surface_req", e))?;
        let authz_req = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(ref_path.split('/').map(|s| s.as_bytes().to_vec()).collect()),
            verb,
        };
        let stub = Proof {
            timestamp: self.now,
            nonce: self.next_nonce().to_vec(),
            signature: Vec::new(),
        };
        let env = Envelope::of(method.as_str().as_bytes(), uri.as_bytes(), &body, &stub);
        let proof = sign_proof_ed25519(&self.token, &self.holder, &authz_req, &env)
            .map_err(|e| fixture_err("surface_req", e))?;
        let proof_hdr = proof
            .encode_header()
            .map_err(|e| fixture_err("surface_req", e))?;
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION_HEADER, auth_bytes)
            .header(PROOF_HEADER, proof_hdr);
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        builder
            .body(Body::from(body))
            .map_err(|e| fixture_err("surface_req", e))
    }
}

fn make_exposure(surface: SurfaceKind, view: &str) -> Exposure {
    Exposure {
        view: view.to_owned(),
        surface,
        endpoint: "127.0.0.1:8443".to_owned(),
        reader: ReaderMode::Following,
        writer: Some(WriterMode::OnFsync),
        token_file: "/etc/terrane/bench-surface.cbor".to_owned(),
        retention: None,
        domain: Domain::Public,
        selector: None,
        freshness: None,
        quota_bytes: None,
        allow_dangling: false,
    }
}

async fn build_surface_fixture() -> Result<SurfaceFixture, BenchError> {
    let now = 1_700_050_000u64;
    let bucket = MemoryBucket::with_clock(now, 0);
    let store_rec = StoreRecord::new([0xC1; 16]);
    let store_bytes = store_rec
        .encode()
        .map_err(|e| fixture_err("surface_fixture", e))?;
    let _ = bucket
        .create("STORE", Bytes::from(store_bytes.clone()))
        .await
        .map_err(|e| fixture_err("surface_fixture", e))?;

    let issuer = SigningKey::from_bytes(&[0xC2; 32]);
    let holder = SigningKey::from_bytes(&[0xC3; 32]);
    let snap_sk = SigningKey::from_bytes(&[0xC4; 32]);
    let ts_sk = SigningKey::from_bytes(&[0xC5; 32]);
    let pat = Pattern::parse_utf8("**")
        .ok_or_else(|| fixture_err("surface_fixture", "invalid pattern"))?;
    let token = issue_token_ed25519(
        &issuer,
        RootBlock {
            subject: b"bench-surface".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: pat,
                verbs: vec![Verb::Read, Verb::Commit, Verb::Tag],
            }],
            claims: vec![
                (b"origin.ci".to_vec(), b"bench".to_vec()),
                (WRITER_ID_CLAIM_KEY.to_vec(), b"bench-surface".to_vec()),
            ],
            holder: holder.verifying_key().to_bytes().to_vec(),
            expiry: now + 86_400,
        },
    )
    .map_err(|e| fixture_err("surface_fixture", e))?;

    // Seed genesis L1 manifest + signed snapshot + timestamp so all four
    // surfaces can append WAL entries and resolve views immediately.
    let catalog_id = store_rec.catalog_id().to_vec();
    let empty: Vec<Record> = Vec::new();
    let tree_root = multimap_root(&empty).map_err(|e| fixture_err("surface_fixture", e))?;
    let (hc, _) =
        build_hotcache_with_shards(&empty, 64).map_err(|e| fixture_err("surface_fixture", e))?;
    let hc_digest = hotcache_digest(&hc).map_err(|e| fixture_err("surface_fixture", e))?;
    let hc_key = (CatalogKey::Hotcache {
        domain: Domain::Public,
        digest: hc_digest,
    })
    .render()
    .map_err(|e| fixture_err("surface_fixture", e))?;
    let _ = bucket
        .create(
            &hc_key,
            Bytes::from(hc.encode().map_err(|e| fixture_err("surface_fixture", e))?),
        )
        .await
        .map_err(|e| fixture_err("surface_fixture", e))?;

    let manifest = CatalogManifest {
        catalog_id: catalog_id.clone(),
        domain: Domain::Public,
        seq: 1,
        prev_seq: 0,
        prev_manifest_hash: GENESIS_HASH,
        tree_root,
        pack_dir_root: GENESIS_HASH,
        watermarks: Vec::new(),
        recall_root: RecallSet::empty().root(),
        hotcache_hash: hc_digest,
        compactor_epoch: 1,
        created_at: now - 10,
    };
    let mbytes = manifest
        .encode()
        .map_err(|e| fixture_err("surface_fixture", e))?;
    let mkey = (CatalogKey::Manifest {
        domain: Domain::Public,
        epoch: 1,
        seq: 1,
    })
    .render()
    .map_err(|e| fixture_err("surface_fixture", e))?;
    let _ = bucket
        .create(&mkey, Bytes::from(mbytes))
        .await
        .map_err(|e| fixture_err("surface_fixture", e))?;

    let mut snap = Snapshot::of_manifest(&manifest, RecallSet::empty(), Vec::new(), Vec::new())
        .map_err(|e| fixture_err("surface_fixture", e))?;
    snap.sign(&Ed25519StrictScheme, &snap_sk.to_bytes())
        .map_err(|e| fixture_err("surface_fixture", e))?;
    let snap_digest = snap
        .digest()
        .map_err(|e| fixture_err("surface_fixture", e))?;
    let skey = (CatalogKey::Snapshot {
        domain: Domain::Public,
        epoch: 1,
        seq: 1,
    })
    .render()
    .map_err(|e| fixture_err("surface_fixture", e))?;
    let _ = bucket
        .create(
            &skey,
            Bytes::from(
                snap.encode()
                    .map_err(|e| fixture_err("surface_fixture", e))?,
            ),
        )
        .await
        .map_err(|e| fixture_err("surface_fixture", e))?;

    let mut ts = Timestamp {
        catalog_id,
        domain: Domain::Public,
        snapshot_seq: 1,
        snapshot_hash: snap_digest,
        issued_at: now,
        expires_at: now + 3_600,
        signer: ts_sk.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
    };
    let ts_pre = ts
        .preimage()
        .map_err(|e| fixture_err("surface_fixture", e))?;
    ts.signature = ts_sk.sign(&ts_pre).to_bytes().to_vec();
    let tkey = (CatalogKey::Timestamp {
        domain: Domain::Public,
    })
    .render()
    .map_err(|e| fixture_err("surface_fixture", e))?;
    let _ = bucket
        .create(
            &tkey,
            Bytes::from(ts.encode().map_err(|e| fixture_err("surface_fixture", e))?),
        )
        .await
        .map_err(|e| fixture_err("surface_fixture", e))?;

    let counting = CountingStore::new(bucket);
    let mut cfg = TerranedConfig::new(
        store_bytes,
        vec![issuer.verifying_key().to_bytes().to_vec()],
    );
    cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
    cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];
    cfg.exposures = vec![
        make_exposure(SurfaceKind::Nix, "heads/surface/nix"),
        make_exposure(SurfaceKind::Reapi, "heads/surface/reapi"),
        make_exposure(SurfaceKind::Oci, "heads/surface/oci"),
        make_exposure(SurfaceKind::Actions, "heads/surface/actions"),
    ];
    let bundle = TokenBundle {
        token: token.clone(),
        secret_key: holder.to_bytes().to_vec(),
    };
    let mut bundles = BTreeMap::new();
    for s in SurfaceId::ALL {
        bundles.insert(s, bundle.clone());
    }
    cfg.exposure_bundles = bundles;

    let typed = TypedStore::from_parts(
        DynStore(Arc::new(counting.clone()) as Arc<dyn ObjectStore>),
        OpenMode::CreateOnly,
    );
    let svc = TerranedService::open(
        cfg,
        typed,
        Arc::new(ManualClock::new(now, now)),
        Arc::new(CounterNonceSource::new([0xC6; 8], 1)),
    )
    .await
    .map_err(|e| fixture_err("surface_fixture", e))?;

    Ok(SurfaceFixture {
        app: build_router(svc),
        counting,
        token,
        holder,
        now,
        nonce_seq: AtomicU64::new(1),
    })
}

fn nix_store_hash(idx: u64) -> String {
    let raw = sha256_hash(format!("bench-nix-store-path-{idx}").as_bytes());
    let encoded = base32::encode(&raw[..20]);
    String::from_utf8_lossy(&encoded).into_owned()
}

struct NixPayload {
    store_hash: String,
    raw_nar: Vec<u8>,
    nar_hash: String,
    zst_nar: Vec<u8>,
    zst_hash: String,
    narinfo: String,
}

fn build_nix_payload(seed: u64, size: usize) -> Result<NixPayload, BenchError> {
    let payload = deterministic_bytes(seed, size);
    let lit = Lit::Dir(vec![(
        b"bin".to_vec(),
        Lit::Dir(vec![(
            b"tool".to_vec(),
            Lit::File {
                executable: true,
                contents: payload,
            },
        )]),
    )]);
    let raw_nar = nar::encode(&lit);
    let nar_hash = String::from_utf8(base32::encode(&sha256_hash(&raw_nar)))
        .map_err(|e| fixture_err("nix_payload", e))?;
    let zst_nar = zstd::stream::encode_all(raw_nar.as_slice(), 3)
        .map_err(|e| fixture_err("nix_payload", e))?;
    let zst_hash = String::from_utf8(base32::encode(&sha256_hash(&zst_nar)))
        .map_err(|e| fixture_err("nix_payload", e))?;
    let store_hash = nix_store_hash(seed);
    let narinfo = format!(
        "StorePath: /nix/store/{store_hash}-bench-pkg-{seed}\n\
         URL: nar/{zst_hash}.nar.zst\n\
         Compression: zstd\n\
         FileHash: sha256:{zst_hash}\n\
         FileSize: {}\n\
         NarHash: sha256:{nar_hash}\n\
         NarSize: {}\n\
         References:\n",
        zst_nar.len(),
        raw_nar.len(),
    );
    Ok(NixPayload {
        store_hash,
        raw_nar,
        nar_hash,
        zst_nar,
        zst_hash,
        narinfo,
    })
}

async fn upload_nix_entry(
    fix: &SurfaceFixture,
    store_hash: &str,
    zst_nar: Vec<u8>,
    zst_hash: &str,
    narinfo: &str,
) -> Result<(), BenchError> {
    let put_nar = fix.signed_surface_request(
        HttpMethod::PUT,
        &format!("/nar/{zst_hash}.nar.zst"),
        None,
        zst_nar,
        "heads/surface/nix",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(put_nar)
        .await
        .map_err(|e| fixture_err("nix_upload", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "nix_upload",
            format!("PUT .nar.zst returned {}", resp.status()),
        ));
    }

    let put_info = fix.signed_surface_request(
        HttpMethod::PUT,
        &format!("/{store_hash}.narinfo"),
        None,
        narinfo.as_bytes().to_vec(),
        "heads/surface/nix",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(put_info)
        .await
        .map_err(|e| fixture_err("nix_upload", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "nix_upload",
            format!("PUT .narinfo returned {}", resp.status()),
        ));
    }
    Ok(())
}

async fn serve_nix_entry(
    fix: &SurfaceFixture,
    store_hash: &str,
    nar_hash: &str,
    expected_nar: &[u8],
) -> Result<(), BenchError> {
    let req_info = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/{store_hash}.narinfo"))
        .body(Body::empty())
        .map_err(|e| fixture_err("nix_serve", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req_info)
        .await
        .map_err(|e| fixture_err("nix_serve", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "nix_serve",
            format!("GET .narinfo returned {}", resp.status()),
        ));
    }
    let _ = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("nix_serve", e))?;

    let req_nar = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/nar/{nar_hash}.nar"))
        .body(Body::empty())
        .map_err(|e| fixture_err("nix_serve", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req_nar)
        .await
        .map_err(|e| fixture_err("nix_serve", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "nix_serve",
            format!("GET .nar returned {}", resp.status()),
        ));
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("nix_serve", e))?
        .to_bytes();
    if body.as_ref() != expected_nar {
        return Err(fixture_err("nix_serve", "NAR payload mismatch"));
    }
    Ok(())
}

async fn check_grpc_ok(
    bench: &'static str,
    resp: axum::http::Response<Body>,
) -> Result<Bytes, BenchError> {
    let initial = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err(bench, e))?;
    let trailer = collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let status = trailer.or(initial);
    if status.as_deref() != Some("0") {
        return Err(fixture_err(
            bench,
            format!("unexpected grpc-status {status:?}"),
        ));
    }
    Ok(collected.to_bytes())
}

async fn upload_reapi_entry(
    fix: &SurfaceFixture,
    blob: &[u8],
    action_seed: &[u8],
) -> Result<(ProtoDigest, ProtoDigest), BenchError> {
    let blob_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, blob));
    let action_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, action_seed));
    let ar = ActionResult {
        output_files: vec![OutputFile {
            path: "out/artifact.bin".to_owned(),
            digest: Some(blob_d.clone()),
            is_executable: false,
            contents: Vec::new(),
            ..Default::default()
        }],
        output_directories: Vec::new(),
        exit_code: 0,
        stdout_raw: b"ok".to_vec(),
        stdout_digest: None,
        stderr_raw: Vec::new(),
        stderr_digest: None,
        ..Default::default()
    };

    let update_body = encode_grpc_frame(&BatchUpdateBlobsRequest {
        instance_name: String::new(),
        requests: vec![BatchUpdateBlobsRequestEntry {
            digest: Some(blob_d.clone()),
            data: blob.to_vec(),
            compressor: COMPRESSOR_IDENTITY,
        }],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let req = fix.signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
        Some("application/grpc"),
        update_body,
        "heads/surface/reapi",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("reapi_upload", e))?;
    let _ = check_grpc_ok("reapi_upload", resp).await?;

    let uar_body = encode_grpc_frame(&UpdateActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(action_d.clone()),
        action_result: Some(ar),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let req = fix.signed_surface_request(
        HttpMethod::POST,
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
        Some("application/grpc"),
        uar_body,
        "heads/surface/reapi",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("reapi_upload", e))?;
    let _ = check_grpc_ok("reapi_upload", resp).await?;

    Ok((blob_d, action_d))
}

async fn read_reapi_entry(
    fix: &SurfaceFixture,
    blob_d: &ProtoDigest,
    action_d: &ProtoDigest,
    expected_blob: &[u8],
) -> Result<(), BenchError> {
    let fmb_body = encode_grpc_frame(&FindMissingBlobsRequest {
        instance_name: String::new(),
        blob_digests: vec![blob_d.clone()],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let req = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(fmb_body))
        .map_err(|e| fixture_err("reapi_read", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("reapi_read", e))?;
    let raw = check_grpc_ok("reapi_read", resp).await?;
    let frames = decode_grpc_frames(&raw).map_err(|e| fixture_err("reapi_read", e))?;
    let fmb =
        FindMissingBlobsResponse::decode(frames[0]).map_err(|e| fixture_err("reapi_read", e))?;
    if !fmb.missing_blob_digests.is_empty() {
        return Err(fixture_err("reapi_read", "expected blob present in CAS"));
    }

    let brb_body = encode_grpc_frame(&BatchReadBlobsRequest {
        instance_name: String::new(),
        digests: vec![blob_d.clone()],
        acceptable_compressors: vec![COMPRESSOR_IDENTITY],
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let req = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(brb_body))
        .map_err(|e| fixture_err("reapi_read", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("reapi_read", e))?;
    let raw = check_grpc_ok("reapi_read", resp).await?;
    let frames = decode_grpc_frames(&raw).map_err(|e| fixture_err("reapi_read", e))?;
    let brb =
        BatchReadBlobsResponse::decode(frames[0]).map_err(|e| fixture_err("reapi_read", e))?;
    if brb.responses.first().map(|r| r.data.as_slice()) != Some(expected_blob) {
        return Err(fixture_err("reapi_read", "CAS blob payload mismatch"));
    }

    let gar_body = encode_grpc_frame(&GetActionResultRequest {
        instance_name: String::new(),
        action_digest: Some(action_d.clone()),
        inline_stdout: false,
        inline_stderr: false,
        inline_output_files: Vec::new(),
        digest_function: DIGEST_FUNCTION_SHA256,
    });
    let req = Request::builder()
        .method(HttpMethod::POST)
        .uri("/build.bazel.remote.execution.v2.ActionCache/GetActionResult")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Body::from(gar_body))
        .map_err(|e| fixture_err("reapi_read", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("reapi_read", e))?;
    let raw = check_grpc_ok("reapi_read", resp).await?;
    let frames = decode_grpc_frames(&raw).map_err(|e| fixture_err("reapi_read", e))?;
    let ar = ActionResult::decode(frames[0]).map_err(|e| fixture_err("reapi_read", e))?;
    if ar.output_files.len() != 1 {
        return Err(fixture_err(
            "reapi_read",
            "expected 1 output file in ActionResult",
        ));
    }
    Ok(())
}

async fn upload_oci_entry(
    fix: &SurfaceFixture,
    tag: &str,
    blob: &[u8],
) -> Result<(String, String), BenchError> {
    let digest =
        String::from_utf8(OciNames::digest_of(blob)).map_err(|e| fixture_err("oci_upload", e))?;
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{digest}","size":{}}},"layers":[{{"digest":"{digest}","size":{}}}]}}"#,
        blob.len(),
        blob.len(),
    );

    let req = fix.signed_surface_request(
        HttpMethod::POST,
        &format!("/v2/bench/app/blobs/uploads/?digest={digest}"),
        Some("application/octet-stream"),
        blob.to_vec(),
        "heads/surface/oci",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("oci_upload", e))?;
    if resp.status() != StatusCode::CREATED {
        return Err(fixture_err(
            "oci_upload",
            format!("blob upload returned {}", resp.status()),
        ));
    }

    let req = fix.signed_surface_request(
        HttpMethod::PUT,
        &format!("/v2/bench/app/manifests/{tag}"),
        Some("application/vnd.oci.image.manifest.v1+json"),
        manifest.as_bytes().to_vec(),
        "heads/surface/oci",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("oci_upload", e))?;
    if resp.status() != StatusCode::CREATED {
        return Err(fixture_err(
            "oci_upload",
            format!("manifest PUT returned {}", resp.status()),
        ));
    }
    Ok((digest, manifest))
}

async fn serve_oci_entry(
    fix: &SurfaceFixture,
    tag: &str,
    digest: &str,
    expected_blob: &[u8],
    expected_manifest: &str,
) -> Result<(), BenchError> {
    let req = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/bench/app/blobs/{digest}"))
        .body(Body::empty())
        .map_err(|e| fixture_err("oci_serve", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("oci_serve", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "oci_serve",
            format!("GET blob returned {}", resp.status()),
        ));
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("oci_serve", e))?
        .to_bytes();
    if body.as_ref() != expected_blob {
        return Err(fixture_err("oci_serve", "OCI blob mismatch"));
    }

    let req = Request::builder()
        .method(HttpMethod::GET)
        .uri(format!("/v2/bench/app/manifests/{tag}"))
        .body(Body::empty())
        .map_err(|e| fixture_err("oci_serve", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("oci_serve", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "oci_serve",
            format!("GET manifest returned {}", resp.status()),
        ));
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("oci_serve", e))?
        .to_bytes();
    if body.as_ref() != expected_manifest.as_bytes() {
        return Err(fixture_err("oci_serve", "OCI manifest mismatch"));
    }
    Ok(())
}

async fn upload_actions_entry(
    fix: &SurfaceFixture,
    key: &str,
    version: &str,
    payload: &[u8],
) -> Result<(), BenchError> {
    let create_body = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "version": version,
    }))?;
    let req = fix.signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
        Some("application/json"),
        create_body,
        "heads/surface/actions",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("actions_upload", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "actions_upload",
            format!("CreateCacheEntry returned {}", resp.status()),
        ));
    }
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("actions_upload", e))?
        .to_bytes();
    let val: serde_json::Value = serde_json::from_slice(&bytes)?;
    let upload_url = val["signed_upload_url"]
        .as_str()
        .ok_or_else(|| fixture_err("actions_upload", "missing signed_upload_url"))?;

    let put_req = fix.signed_surface_request(
        HttpMethod::PUT,
        upload_url,
        None,
        payload.to_vec(),
        "heads/surface/actions",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(put_req)
        .await
        .map_err(|e| fixture_err("actions_upload", e))?;
    if resp.status() != StatusCode::CREATED {
        return Err(fixture_err(
            "actions_upload",
            format!("PUT archive returned {}", resp.status()),
        ));
    }

    let fin_body = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "version": version,
        "size_bytes": payload.len(),
    }))?;
    let fin_req = fix.signed_surface_request(
        HttpMethod::POST,
        "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
        Some("application/json"),
        fin_body,
        "heads/surface/actions",
        Verb::Commit,
    )?;
    let resp = fix
        .app
        .clone()
        .oneshot(fin_req)
        .await
        .map_err(|e| fixture_err("actions_upload", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "actions_upload",
            format!("FinalizeCacheEntryUpload returned {}", resp.status()),
        ));
    }
    Ok(())
}

async fn download_actions_entry(
    fix: &SurfaceFixture,
    key: &str,
    version: &str,
    expected: &[u8],
) -> Result<(), BenchError> {
    let lookup_body = serde_json::to_vec(&serde_json::json!({
        "key": key,
        "restore_keys": [],
        "version": version,
    }))?;
    let req = Request::builder()
        .method(HttpMethod::POST)
        .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(lookup_body))
        .map_err(|e| fixture_err("actions_download", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("actions_download", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "actions_download",
            format!("GetCacheEntryDownloadURL returned {}", resp.status()),
        ));
    }
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("actions_download", e))?
        .to_bytes();
    let val: serde_json::Value = serde_json::from_slice(&bytes)?;
    let dl_url = val["signed_download_url"]
        .as_str()
        .ok_or_else(|| fixture_err("actions_download", "missing signed_download_url"))?;

    let req = Request::builder()
        .method(HttpMethod::GET)
        .uri(dl_url)
        .body(Body::empty())
        .map_err(|e| fixture_err("actions_download", e))?;
    let resp = fix
        .app
        .clone()
        .oneshot(req)
        .await
        .map_err(|e| fixture_err("actions_download", e))?;
    if resp.status() != StatusCode::OK {
        return Err(fixture_err(
            "actions_download",
            format!("GET archive returned {}", resp.status()),
        ));
    }
    let got = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| fixture_err("actions_download", e))?
        .to_bytes();
    if got.as_ref() != expected {
        return Err(fixture_err(
            "actions_download",
            "Actions archive payload mismatch",
        ));
    }
    Ok(())
}

/// Runs a deterministic end-to-end round-trip across all four protocol surfaces
/// (Nix, REAPI v2, OCI v1.1, Actions Cache v2) on one [`TerranedService`]
/// instance; used by regression gates to assert functional & memory invariants.
///
/// # Errors
///
/// Returns [`BenchError`] if any surface upload or read fails or mismatches.
pub async fn verify_all_four_surfaces_roundtrip(payload_bytes: usize) -> Result<(), BenchError> {
    let fix = build_surface_fixture().await?;
    let nix = build_nix_payload(9001, payload_bytes)?;
    upload_nix_entry(
        &fix,
        &nix.store_hash,
        nix.zst_nar,
        &nix.zst_hash,
        &nix.narinfo,
    )
    .await?;
    serve_nix_entry(&fix, &nix.store_hash, &nix.nar_hash, &nix.raw_nar).await?;

    let reapi_blob = deterministic_bytes(9002, payload_bytes);
    let (blob_d, action_d) = upload_reapi_entry(&fix, &reapi_blob, b"gate-action").await?;
    read_reapi_entry(&fix, &blob_d, &action_d, &reapi_blob).await?;

    let oci_blob = deterministic_bytes(9003, payload_bytes);
    let (oci_digest, oci_manifest) = upload_oci_entry(&fix, "v1", &oci_blob).await?;
    serve_oci_entry(&fix, "v1", &oci_digest, &oci_blob, &oci_manifest).await?;

    let act_payload = deterministic_bytes(9004, payload_bytes);
    let ver = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    upload_actions_entry(&fix, "gate-key", ver, &act_payload).await?;
    download_actions_entry(&fix, "gate-key", ver, &act_payload).await?;
    Ok(())
}

/// Runs benchmarks for all four protocol surfaces (Nix, REAPI v2, OCI v1.1,
/// Actions Cache v2) matching `filter`.
///
/// # Errors
///
/// Returns [`BenchError`] if any surface request or fixture fails.
pub async fn run_surface_suites(
    quick: bool,
    filter: Option<&str>,
    tracker: &dyn AllocTracker,
    out: &mut Vec<BenchMeasurement>,
) -> Result<(), BenchError> {
    let want_any = [
        "surface_nix_upload",
        "surface_nix_serve",
        "surface_reapi_upload",
        "surface_reapi_read",
        "surface_oci_upload",
        "surface_oci_serve",
        "surface_actions_v2_upload",
        "surface_actions_v2_download",
    ]
    .iter()
    .any(|name| BenchConfig::matches_str(filter, SUITE, name));
    if !want_any {
        return Ok(());
    }

    let fix = build_surface_fixture().await?;
    let payload_len = if quick { 4 * 1024 } else { 32 * 1024 };
    let write_iters = if quick { 2 } else { 10 };
    let read_iters = if quick { 4 } else { 30 };

    // 1. Nix binary cache (.nar.zst + .narinfo upload & serving).
    let seed_nix = build_nix_payload(1, payload_len)?;
    upload_nix_entry(
        &fix,
        &seed_nix.store_hash,
        seed_nix.zst_nar,
        &seed_nix.zst_hash,
        &seed_nix.narinfo,
    )
    .await?;

    if BenchConfig::matches_str(filter, SUITE, "surface_nix_upload") {
        let seq = AtomicU64::new(100);
        out.push(
            measure_async(
                SUITE,
                "surface_nix_upload",
                1,
                write_iters,
                payload_len as u64,
                tracker,
                || async {
                    let id = seq.fetch_add(1, Ordering::Relaxed);
                    let nix = build_nix_payload(id, payload_len)?;
                    fix.counting.reset_counters();
                    upload_nix_entry(
                        &fix,
                        &nix.store_hash,
                        nix.zst_nar,
                        &nix.zst_hash,
                        &nix.narinfo,
                    )
                    .await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "surface_nix_serve") {
        out.push(
            measure_async(
                SUITE,
                "surface_nix_serve",
                1,
                read_iters,
                seed_nix.raw_nar.len() as u64,
                tracker,
                || async {
                    fix.counting.reset_counters();
                    serve_nix_entry(
                        &fix,
                        &seed_nix.store_hash,
                        &seed_nix.nar_hash,
                        &seed_nix.raw_nar,
                    )
                    .await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    // 2. REAPI v2 gRPC (CAS BatchUpdateBlobs/FindMissingBlobs/BatchReadBlobs + AC).
    let reapi_seed_blob = deterministic_bytes(200, payload_len);
    let (seed_blob_d, seed_act_d) =
        upload_reapi_entry(&fix, &reapi_seed_blob, b"seed-reapi-action").await?;

    if BenchConfig::matches_str(filter, SUITE, "surface_reapi_upload") {
        let seq = AtomicU64::new(300);
        out.push(
            measure_async(
                SUITE,
                "surface_reapi_upload",
                1,
                write_iters,
                payload_len as u64,
                tracker,
                || async {
                    let id = seq.fetch_add(1, Ordering::Relaxed);
                    let blob = deterministic_bytes(id, payload_len);
                    let act = format!("bench-reapi-act-{id}");
                    fix.counting.reset_counters();
                    let _ = upload_reapi_entry(&fix, &blob, act.as_bytes()).await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "surface_reapi_read") {
        out.push(
            measure_async(
                SUITE,
                "surface_reapi_read",
                1,
                read_iters,
                payload_len as u64,
                tracker,
                || async {
                    fix.counting.reset_counters();
                    read_reapi_entry(&fix, &seed_blob_d, &seed_act_d, &reapi_seed_blob).await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    // 3. OCI Distribution v1.1 (blob upload/GET + manifest PUT/GET).
    let oci_seed_blob = deterministic_bytes(400, payload_len);
    let (oci_seed_digest, oci_seed_manifest) =
        upload_oci_entry(&fix, "seed-v1", &oci_seed_blob).await?;

    if BenchConfig::matches_str(filter, SUITE, "surface_oci_upload") {
        let seq = AtomicU64::new(500);
        out.push(
            measure_async(
                SUITE,
                "surface_oci_upload",
                1,
                write_iters,
                payload_len as u64,
                tracker,
                || async {
                    let id = seq.fetch_add(1, Ordering::Relaxed);
                    let blob = deterministic_bytes(id, payload_len);
                    let tag = format!("bench-{id}");
                    fix.counting.reset_counters();
                    let _ = upload_oci_entry(&fix, &tag, &blob).await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "surface_oci_serve") {
        out.push(
            measure_async(
                SUITE,
                "surface_oci_serve",
                1,
                read_iters,
                payload_len as u64,
                tracker,
                || async {
                    fix.counting.reset_counters();
                    serve_oci_entry(
                        &fix,
                        "seed-v1",
                        &oci_seed_digest,
                        &oci_seed_blob,
                        &oci_seed_manifest,
                    )
                    .await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    // 4. GitHub Actions Cache v2 (Twirp Create/Finalize/Download + archive PUT/GET).
    let act_ver = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let act_seed_payload = deterministic_bytes(600, payload_len);
    upload_actions_entry(&fix, "bench-seed-key", act_ver, &act_seed_payload).await?;

    if BenchConfig::matches_str(filter, SUITE, "surface_actions_v2_upload") {
        let seq = AtomicU64::new(700);
        out.push(
            measure_async(
                SUITE,
                "surface_actions_v2_upload",
                1,
                write_iters,
                payload_len as u64,
                tracker,
                || async {
                    let id = seq.fetch_add(1, Ordering::Relaxed);
                    let payload = deterministic_bytes(id, payload_len);
                    let key = format!("bench-act-{id}");
                    fix.counting.reset_counters();
                    upload_actions_entry(&fix, &key, act_ver, &payload).await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    if BenchConfig::matches_str(filter, SUITE, "surface_actions_v2_download") {
        out.push(
            measure_async(
                SUITE,
                "surface_actions_v2_download",
                1,
                read_iters,
                payload_len as u64,
                tracker,
                || async {
                    fix.counting.reset_counters();
                    download_actions_entry(&fix, "bench-seed-key", act_ver, &act_seed_payload)
                        .await?;
                    Ok(fix.counting.snapshot())
                },
            )
            .await?,
        );
    }

    Ok(())
}
