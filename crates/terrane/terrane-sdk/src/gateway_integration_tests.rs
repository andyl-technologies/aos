//! End-to-end integration tests covering Direct POSIX FS (`FsStore`),
//! authenticated HTTP Gateway (`202 Pending` polling, `412 Conflict` CAS retry
//! preserving `delta_packs`, `503 -> UncertainCommit` zero-blind-retry,
//! streaming blobs/ranges, catalog queries, endorsements, admin recalls),
//! and `HybridZonal` (`EventualDirect` + `StrongViaGateway`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use terrane_authz::token::issue_token_ed25519;
use terrane_authz::{Grant, Pattern, RootBlock, Verb};
use terrane_catalog::wal::WalSegment;
use terrane_core::base::Digest;
use terrane_format::domain::Domain as FormatDomain;
use terrane_format::keys::NONCE_BYTES;
use terrane_format::records::StoreRecord;
use terrane_pack::{encode_index, index_of};
use terrane_store::{FsStore, ObjectStore};
use terrane_wire::{
    CatalogRow, CatalogVariantRow, ManifestSummary as WireManifestSummary, Outcome,
    encode_catalog_row, encode_catalog_scan, encode_catalog_variants, encode_has_response,
    encode_manifest_summary, encode_wal_head, encode_wal_pack_put_response,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use crate::prelude::*;
use crate::test_support::{TestStore, TestTokenSpec};
use crate::{
    CatalogVariantKind, DirectStoreSpec, EndorsementTarget, FreshnessPolicy, ReadConsistency,
    RecallRequest, RecallTarget, SignedEndorsement, SnapshotTrust, WalEntrySpec,
};

#[derive(Debug, Clone)]
struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct HttpReply {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Date".to_owned(),
                "Tue, 14 Nov 2023 22:13:20 GMT".to_owned(),
            )],
            body,
        }
    }

    fn created(body: Vec<u8>) -> Self {
        Self {
            status: 201,
            reason: "Created",
            headers: vec![(
                "Date".to_owned(),
                "Tue, 14 Nov 2023 22:13:20 GMT".to_owned(),
            )],
            body,
        }
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<HttpRequest> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut first_parts = first.split_whitespace();
    let method = first_parts.next().unwrap_or("").to_owned();
    let target = first_parts.next().unwrap_or("").to_owned();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let lower = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if lower == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(lower, val);
        }
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);

    Some(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn spawn_http_server<F>(handler: F) -> (EndpointUrl, tokio::task::JoinHandle<()>)
where
    F: Fn(&HttpRequest) -> HttpReply + Send + Sync + 'static,
{
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind loopback");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("local_addr");
    };
    let Ok(endpoint) = EndpointUrl::parse(&format!("http://{addr}")) else {
        panic!("EndpointUrl");
    };
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut stream).await {
                    let reply = h(&req);
                    let mut wire = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        reply.status,
                        reply.reason,
                        reply.body.len()
                    );
                    for (k, v) in &reply.headers {
                        wire.push_str(&format!("{k}: {v}\r\n"));
                    }
                    wire.push_str("\r\n");
                    if stream.write_all(wire.as_bytes()).await.is_ok() {
                        let _ = stream.write_all(&reply.body).await;
                    }
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (endpoint, handle)
}

struct GatewayState {
    catalog_id: [u8; 16],
    packs: BTreeMap<String, Vec<u8>>,
    indexes: BTreeMap<String, Vec<u8>>,
    wal_seq: u64,
    wal_prev_hash: Digest,
    wal_segments: Vec<WalSegment>,
    pending_pack_responses: usize,
    conflict_wal_responses: usize,
    fail_next_wal_503: bool,
    wal_post_attempts: usize,
    endorsements: usize,
    recalls: usize,
    global_recalls: usize,
}

impl Default for GatewayState {
    fn default() -> Self {
        Self {
            catalog_id: [0u8; 16],
            packs: BTreeMap::new(),
            indexes: BTreeMap::new(),
            wal_seq: 0,
            wal_prev_hash: Digest::ZERO,
            wal_segments: Vec::new(),
            pending_pack_responses: 0,
            conflict_wal_responses: 0,
            fail_next_wal_503: false,
            wal_post_attempts: 0,
            endorsements: 0,
            recalls: 0,
            global_recalls: 0,
        }
    }
}

fn build_gateway_handler(
    state: Arc<Mutex<GatewayState>>,
) -> impl Fn(&HttpRequest) -> HttpReply + Send + Sync + 'static {
    move |req: &HttpRequest| {
        let Ok(mut st) = state.lock() else {
            return HttpReply {
                status: 500,
                reason: "Internal Server Error",
                headers: Vec::new(),
                body: Vec::new(),
            };
        };

        let (path, query) = req
            .target
            .split_once('?')
            .unwrap_or((req.target.as_str(), ""));

        if req.method == "GET" && path == "/v1/store" {
            let rec = StoreRecord::new(st.catalog_id);
            return HttpReply::ok(rec.encode().unwrap_or_default());
        }

        if req.method == "POST" && path == "/v1/public/has" {
            let ids = terrane_wire::decode_has_request(&req.body).unwrap_or_default();
            let mut bits = Vec::with_capacity(ids.len());
            for raw in ids {
                let found = Digest::try_from(raw.as_slice()).is_ok_and(|d| {
                    st.indexes.values().any(|idx_bytes| {
                        terrane_pack::decode_index(idx_bytes)
                            .is_ok_and(|idx| idx.rows.iter().any(|row| row.id == d))
                    })
                });
                bits.push(found);
            }
            return HttpReply::ok(encode_has_response(&bits).unwrap_or_default());
        }

        if req.method == "GET" && path == "/v1/public/packs" {
            let arr = terrane_cbor::CborValue::Array(
                st.packs
                    .keys()
                    .filter_map(|hex| terrane_core::ident::hex_decode(hex).ok())
                    .map(terrane_cbor::CborValue::Bytes)
                    .collect(),
            );
            return HttpReply::ok(terrane_cbor::encode(&arr).unwrap_or_default());
        }

        if req.method == "GET" && path.starts_with("/v1/public/packs/") {
            let rest = &path["/v1/public/packs/".len()..];
            let normalize = |raw: &str| {
                raw.strip_prefix("blake3%3A")
                    .or_else(|| raw.strip_prefix("blake3:"))
                    .unwrap_or(raw)
                    .to_owned()
            };
            if let Some(id_part) = rest.strip_suffix(".idx") {
                let hex_id = normalize(id_part);
                return match st.indexes.get(&hex_id) {
                    Some(idx_bytes) => HttpReply::ok(idx_bytes.clone()),
                    None => HttpReply {
                        status: 404,
                        reason: "Not Found",
                        headers: Vec::new(),
                        body: Outcome::Absent
                            .encode_body()
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    },
                };
            }
            let hex_id = normalize(rest);
            if let Some(pack_bytes) = st.packs.get(&hex_id) {
                if let Some(range_hdr) = req.headers.get("range")
                    && let Some(spec) = range_hdr.strip_prefix("bytes=")
                    && let Some((s_str, e_str)) = spec.split_once('-')
                    && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                    && e < pack_bytes.len()
                    && s <= e
                {
                    return HttpReply {
                        status: 206,
                        reason: "Partial Content",
                        headers: vec![(
                            "Date".to_owned(),
                            "Tue, 14 Nov 2023 22:13:20 GMT".to_owned(),
                        )],
                        body: pack_bytes[s..=e].to_vec(),
                    };
                }
                return HttpReply::ok(pack_bytes.clone());
            }
            return HttpReply {
                status: 404,
                reason: "Not Found",
                headers: Vec::new(),
                body: Outcome::Absent
                    .encode_body()
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
            };
        }

        if req.method == "PUT" && path.starts_with("/v1/public/wal/") && path.contains("/packs/") {
            if st.pending_pack_responses > 0 {
                st.pending_pack_responses -= 1;
                return HttpReply {
                    status: 202,
                    reason: "Accepted",
                    headers: vec![(
                        "Date".to_owned(),
                        "Tue, 14 Nov 2023 22:13:20 GMT".to_owned(),
                    )],
                    body: Vec::new(),
                };
            }
            let Ok(idx) = index_of(&req.body) else {
                return HttpReply {
                    status: 400,
                    reason: "Bad Request",
                    headers: Vec::new(),
                    body: Outcome::Invalid
                        .encode_body()
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                };
            };
            let hex_id = terrane_core::ident::hex_encode(idx.pack.as_bytes());
            let idx_bytes = encode_index(&idx).unwrap_or_default();
            st.packs.insert(hex_id.clone(), req.body.clone());
            st.indexes.insert(hex_id, idx_bytes);
            let nonce: [u8; NONCE_BYTES] = [0xAB; NONCE_BYTES];
            return HttpReply::created(encode_wal_pack_put_response(nonce).unwrap_or_default());
        }

        if req.method == "GET" && path.starts_with("/v1/public/wal/") {
            let next_seq = st.wal_seq + 1;
            return HttpReply::ok(encode_wal_head(next_seq, st.wal_prev_hash).unwrap_or_default());
        }

        if req.method == "POST" && path.starts_with("/v1/public/wal/") {
            st.wal_post_attempts += 1;
            if st.fail_next_wal_503 {
                st.fail_next_wal_503 = false;
                return HttpReply {
                    status: 503,
                    reason: "Service Unavailable",
                    headers: vec![(
                        "Date".to_owned(),
                        "Tue, 14 Nov 2023 22:13:20 GMT".to_owned(),
                    )],
                    body: Outcome::Unavailable(7)
                        .encode_body()
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                };
            }
            if st.conflict_wal_responses > 0 {
                st.conflict_wal_responses -= 1;
                // Advance simulated head as if another concurrent writer landed.
                st.wal_seq += 1;
                st.wal_prev_hash = Digest::new([0xCC; 32]);
                return HttpReply {
                    status: 412,
                    reason: "Precondition Failed",
                    headers: vec![(
                        "Date".to_owned(),
                        "Tue, 14 Nov 2023 22:13:20 GMT".to_owned(),
                    )],
                    body: Outcome::Conflict
                        .encode_body()
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                };
            }
            if let Ok(seg) = WalSegment::decode(&req.body) {
                st.wal_seq = seg.header.seq;
                st.wal_prev_hash = terrane_catalog::wal::segment_hash(&seg).unwrap_or(Digest::ZERO);
                st.wal_segments.push(seg);
            }
            return HttpReply::created(Vec::new());
        }

        if req.method == "GET" && path == "/v1/public/catalog/_manifest" {
            let summary = WireManifestSummary {
                epoch: 3,
                seq: 12,
                hotcache_digest: Digest::new([0x44; 32]),
                snapshot_seq: 12,
                timestamp_now: Some(1_700_000_000),
            };
            return HttpReply::ok(encode_manifest_summary(&summary).unwrap_or_default());
        }

        if req.method == "GET" && path.starts_with("/v1/public/catalog/") {
            let rest = &path["/v1/public/catalog/".len()..];
            if let Some((ns, key)) = rest.split_once('/') {
                let matching: Vec<_> = st
                    .wal_segments
                    .iter()
                    .flat_map(|s| s.entries.iter())
                    .filter(|e| e.ns == ns.as_bytes() && e.key == key.as_bytes())
                    .collect();
                if matching.is_empty() {
                    return HttpReply {
                        status: 404,
                        reason: "Not Found",
                        headers: Vec::new(),
                        body: Outcome::Absent
                            .encode_body()
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    };
                }
                if query.contains("all=1") {
                    let rows: Vec<CatalogVariantRow> = matching
                        .iter()
                        .map(|e| CatalogVariantRow {
                            variant_id: Digest::new([0x55; 32]),
                            content_id: e.content_id,
                            kind: e.kind,
                            attested_at: e.attested_at,
                            metadata: e.metadata.clone(),
                            labels: Vec::new(),
                        })
                        .collect();
                    return HttpReply::ok(encode_catalog_variants(&rows).unwrap_or_default());
                }
                let last = matching[matching.len() - 1];
                let row = CatalogRow {
                    key: last.key.clone(),
                    content_id: last.content_id,
                    variant_id: Digest::new([0x55; 32]),
                    metadata: last.metadata.clone(),
                };
                return HttpReply::ok(encode_catalog_row(&row).unwrap_or_default());
            }

            // Prefix scan on `/v1/public/catalog/<ns>?prefix=...&n=...`
            let mut prefix = Vec::new();
            let mut limit = 100usize;
            for pair in query.split('&') {
                if let Some(val) = pair.strip_prefix("prefix=") {
                    prefix = val.as_bytes().to_vec();
                } else if let Some(val) = pair.strip_prefix("n=") {
                    limit = val.parse::<usize>().unwrap_or(100);
                }
            }
            let mut rows: Vec<CatalogRow> = st
                .wal_segments
                .iter()
                .flat_map(|s| s.entries.iter())
                .filter(|e| e.ns == rest.as_bytes() && e.key.starts_with(&prefix))
                .map(|e| CatalogRow {
                    key: e.key.clone(),
                    content_id: e.content_id,
                    variant_id: Digest::new([0x55; 32]),
                    metadata: e.metadata.clone(),
                })
                .collect();
            rows.sort_by(|a, b| a.key.cmp(&b.key));
            let next_after = if rows.len() > limit {
                rows.truncate(limit);
                rows.last().map(|r| r.key.clone())
            } else {
                None
            };
            return HttpReply::ok(
                encode_catalog_scan(&rows, next_after.as_deref()).unwrap_or_default(),
            );
        }

        if req.method == "POST" && path == "/v1/public/provenance/endorse" {
            st.endorsements += 1;
            return HttpReply::created(Vec::new());
        }

        if req.method == "POST" && path == "/v1/public/provenance/recall" {
            st.recalls += 1;
            return HttpReply::created(Vec::new());
        }

        if req.method == "POST" && path == "/v1/provenance/recall" {
            st.global_recalls += 1;
            return HttpReply::created(Vec::new());
        }

        HttpReply {
            status: 404,
            reason: "Not Found",
            headers: Vec::new(),
            body: Outcome::Absent
                .encode_body()
                .ok()
                .flatten()
                .unwrap_or_default(),
        }
    }
}

#[tokio::test]
async fn direct_fs_store_zero_write_probes_on_read_only_and_pooled_create_only_writes() {
    let Ok(dir) = tempfile::tempdir() else {
        panic!("tempdir");
    };
    let Ok(fs) = FsStore::open(dir.path()) else {
        panic!("FsStore::open");
    };
    let catalog_id = CatalogId::from_bytes([0x42; 16]);
    let Ok(store_bytes) = StoreRecord::new(*catalog_id.as_bytes()).encode() else {
        panic!("encode STORE");
    };
    assert!(fs.create("STORE", Bytes::from(store_bytes)).await.is_ok());

    let issuer = SigningKey::from_bytes([0x11; 32]);
    let snapshot = SigningKey::from_bytes([0x22; 32]);
    let holder = SigningKey::from_bytes([0x33; 32]);

    let Ok(trust) = TrustPolicy::builder(
        vec![issuer.public_key()],
        SnapshotTrust::DaemonlessMonotonic {
            snapshot_keys: vec![snapshot.public_key()],
        },
        FreshnessPolicy::monotonic(0),
    )
    .catalog_id(catalog_id)
    .build() else {
        panic!("trust policy");
    };

    // 1. ReadOnlyClient issues ZERO write probes!
    let keys_before = fs.list_prefix("").await.unwrap_or_default();
    assert_eq!(keys_before.len(), 1);

    let Ok(ro) = ClientBuilder::direct(DirectStoreSpec::fs(dir.path()), trust.clone())
        .connect_read_only()
        .await
    else {
        panic!("connect_read_only");
    };
    let keys_after_ro = fs.list_prefix("").await.unwrap_or_default();
    assert_eq!(
        keys_after_ro.len(),
        1,
        "ReadOnlyClient must execute ZERO write probes"
    );

    let Ok(info) = ro.store_info().await else {
        panic!("store_info");
    };
    assert_eq!(info.catalog_id, catalog_id);

    // 2. Pinned catalog_id mismatch fails closed!
    let Ok(wrong_pin_trust) = TrustPolicy::builder(
        vec![issuer.public_key()],
        SnapshotTrust::DaemonlessMonotonic {
            snapshot_keys: vec![snapshot.public_key()],
        },
        FreshnessPolicy::monotonic(0),
    )
    .catalog_id(CatalogId::from_bytes([0xFF; 16]))
    .build() else {
        panic!("wrong pin trust");
    };
    let Ok(wrong_ro) = ClientBuilder::direct(DirectStoreSpec::fs(dir.path()), wrong_pin_trust)
        .connect_read_only()
        .await
    else {
        panic!("connect wrong pin");
    };
    let pin_err = wrong_ro.store_info().await;
    assert!(matches!(pin_err, Err(ref e) if e.kind() == ErrorKind::IntegrityViolation));

    // 3. DirectStore connect() without write_capability fails closed with InvalidConfig.
    let no_cap = ClientBuilder::direct(DirectStoreSpec::fs(dir.path()), trust.clone())
        .connect()
        .await;
    assert!(matches!(no_cap, Err(ref e) if e.kind() == ErrorKind::InvalidConfig));

    // 4. DirectStore connect() with WriterPool probes CreateOnly and writes + reads back.
    let Some(pat) = Pattern::parse_utf8("**") else {
        panic!("pattern");
    };
    let Ok(pool) = WriterPool::new("ci", 4) else {
        panic!("WriterPool");
    };
    let mut slot_creds = BTreeMap::new();
    for slot in pool.all_slots() {
        let root = RootBlock {
            subject: b"fs-pooled-writer".to_vec(),
            grants: vec![Grant {
                domain: FormatDomain::Public,
                pattern: pat.clone(),
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: 2_500_000_000,
            holder: holder.public_key().as_bytes().to_vec(),
            claims: vec![(
                terrane_authz::WRITER_ID_CLAIM_KEY.to_vec(),
                slot.as_bytes().to_vec(),
            )],
        };
        let Ok(tok) = issue_token_ed25519(issuer.as_dalek(), root) else {
            panic!("issue token");
        };
        let Ok(creds) = Credentials::from_token_and_key_internal(tok, holder.clone()) else {
            panic!("creds");
        };
        slot_creds.insert(slot, creds);
    }
    let Ok(write_cap) = WriteCapability::pool_with_slot_credentials(Arc::new(pool), slot_creds)
    else {
        panic!("pool_with_slot_credentials");
    };

    let Ok(rw) = ClientBuilder::direct(DirectStoreSpec::fs(dir.path()), trust)
        .write_capability(write_cap)
        .connect()
        .await
    else {
        panic!("connect direct FS rw");
    };

    let Ok(mut sess) = rw.public().begin_write() else {
        panic!("begin_write");
    };
    let Ok(receipt) = sess.put_bytes(b"hello direct fs store").await else {
        panic!("put_bytes");
    };
    let Ok(delta) = sess.finish().await else {
        panic!("finish");
    };
    let Ok(ns) = Namespace::parse("fs-cache") else {
        panic!("ns");
    };
    let Ok(pub_rec) = rw
        .public()
        .publish_wal(
            &delta,
            &[WalEntrySpec::live(
                ns.clone(),
                b"greeting".to_vec(),
                receipt.blob_id.digest(),
                b"v1".to_vec(),
            )],
        )
        .await
    else {
        panic!("publish_wal");
    };
    assert_eq!(pub_rec.seq, 1);

    let Ok(Some(entry)) = ro.public().catalog_get(&ns, b"greeting", None).await else {
        panic!("ro catalog_get");
    };
    assert_eq!(entry.metadata, b"v1");
    let Ok(bytes) = ro.public().read_blob_bytes(receipt.blob_id, 4096).await else {
        panic!("ro read_blob_bytes");
    };
    assert_eq!(bytes, b"hello direct fs store");
}

#[tokio::test]
async fn gateway_end_to_end_pending_poll_cas_retry_uncertain_commit_and_hybrid_zonal() {
    let gw_state = Arc::new(Mutex::new(GatewayState {
        catalog_id: [0x99; 16],
        pending_pack_responses: 2, // Force 2x 202 Pending before 201 Created!
        conflict_wal_responses: 1, // Force 1x 412 Conflict CAS retry preserving delta_packs!
        ..GatewayState::default()
    }));

    let (endpoint, server_handle) =
        spawn_http_server(build_gateway_handler(Arc::clone(&gw_state))).await;

    let Ok(test_store) = TestStore::new() else {
        panic!("TestStore");
    };
    let Ok(writer_id) = WriterId::parse("gw-writer") else {
        panic!("writer_id");
    };
    let Ok(writer_creds) =
        test_store.issue_token(TestTokenSpec::new("gw-client").writer_id(writer_id.clone()))
    else {
        panic!("writer creds");
    };
    let Ok(admin_creds) = test_store.issue_token(TestTokenSpec::new("gw-admin").admin(true)) else {
        panic!("admin creds");
    };
    let Ok(admin_cap) = AdminCapability::new(admin_creds) else {
        panic!("admin cap");
    };

    let Ok(cache_dir) = tempfile::tempdir() else {
        panic!("cache_dir");
    };

    let Ok(client) = ClientBuilder::gateway(endpoint.clone(), writer_creds.clone())
        .gateway_pack_cache_dir(cache_dir.path())
        .pack_seal_bytes(64 * 1024)
        .connect()
        .await
    else {
        panic!("connect gateway");
    };
    let public = client.public();

    // 1. StoreInfo + ManifestSummary.
    let Ok(info) = public.store_info().await else {
        panic!("gateway store_info");
    };
    assert_eq!(info.catalog_id, CatalogId::from_bytes([0x99; 16]));

    let Ok(Some(ms)) = public.manifest_summary(None).await else {
        panic!("gateway manifest_summary");
    };
    assert_eq!(ms.epoch, 3);
    assert_eq!(ms.seq, 12);

    // 2. Streaming write (>256 KiB chunked manifest) triggers 2x 202 Pending -> polls until 201 Created!
    let payload: Vec<u8> = (0..400_000usize)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(11)) & 0xFF) as u8)
        .collect();
    let Ok(mut sess) = public.begin_write() else {
        panic!("begin_write");
    };
    let Ok(receipt) = sess
        .put_stream(std::io::Cursor::new(payload.as_slice()))
        .await
    else {
        panic!("gateway put_stream");
    };
    assert!(receipt.blob_id.is_chunked());
    let Ok(delta) = sess.finish().await else {
        panic!("gateway finish");
    };
    assert!(!delta.packs.is_empty());

    // 3. publish_wal hits 412 Conflict once -> retries with bumped seq while preserving delta_packs!
    let Ok(ns) = Namespace::parse("gw-artifacts") else {
        panic!("ns");
    };
    let entries = vec![WalEntrySpec::live(
        ns.clone(),
        b"item-1".to_vec(),
        receipt.blob_id.digest(),
        b"gw-meta".to_vec(),
    )];
    let Ok(pub_rec) = public.publish_wal(&delta, &entries).await else {
        panic!("gateway publish_wal with CAS retry");
    };
    assert_eq!(pub_rec.retries, 1);
    assert_eq!(pub_rec.seq, 2);

    // Verify stored WAL segment preserved ALL uploaded delta_packs unchanged!
    {
        let Ok(st) = gw_state.lock() else {
            panic!("lock");
        };
        assert_eq!(st.wal_segments.len(), 1);
        assert_eq!(
            st.wal_segments[0].header.delta_packs.len(),
            delta.packs.len()
        );
    }

    // 4. Read back via Gateway: open_blob, open_blob_range, has_objects, catalog_get, catalog_get_all, scan!
    let Ok(read_back) = public.read_blob_bytes(receipt.blob_id, 512 * 1024).await else {
        panic!("gateway read_blob_bytes");
    };
    assert_eq!(read_back, payload);

    let Ok(range_reader) = public
        .open_blob_range(receipt.blob_id, 200_000, 320_000)
        .await
    else {
        panic!("gateway open_blob_range");
    };
    let Ok(range_bytes) = range_reader.read_bytes(160 * 1024).await else {
        panic!("gateway range read_bytes");
    };
    assert_eq!(range_bytes, payload[200_000..=320_000]);

    let Ok(Some(row)) = public.catalog_get(&ns, b"item-1", None).await else {
        panic!("gateway catalog_get");
    };
    assert_eq!(row.metadata, b"gw-meta");

    let Ok(all_vars) = public.catalog_get_all(&ns, b"item-1", None).await else {
        panic!("gateway catalog_get_all");
    };
    assert_eq!(all_vars.len(), 1);
    assert_eq!(all_vars[0].kind, CatalogVariantKind::Live);

    let Ok(scan) = public
        .catalog_scan_page(&ns, b"item-", None, 10, None)
        .await
    else {
        panic!("gateway catalog_scan_page");
    };
    assert_eq!(scan.entries.len(), 1);

    // 5. Endorse + Recall + GlobalRecall via Gateway (using distinct AdminCapability credentials!).
    let endorser_sk = SigningKey::from_bytes([0x55; 32]);
    let target = EndorsementTarget::new(
        CatalogId::from_bytes([0x99; 16]),
        Domain::public(),
        ns.clone(),
        b"item-1".to_vec(),
        receipt.blob_id.digest(),
    );
    let Ok(endorsement) = SignedEndorsement::sign(target, "ci", "ok", None, &endorser_sk) else {
        panic!("sign endorsement");
    };
    assert!(public.endorse(&endorsement).await.is_ok());

    let recall_req = RecallRequest::new(
        RecallTarget::ContentDigest(receipt.blob_id.digest()),
        "gateway-recall-test",
    );
    assert!(public.recall(&admin_cap, &recall_req).await.is_ok());
    assert!(client.recall_global(&admin_cap, &recall_req).await.is_ok());

    // 6. 503 Unavailable(7) on POST /wal MUST return ErrorKind::UncertainCommit with ZERO blind retry!
    let attempts_before = {
        let Ok(mut st) = gw_state.lock() else {
            panic!("lock");
        };
        st.fail_next_wal_503 = true;
        st.wal_post_attempts
    };
    let wal_503_err = public.publish_wal(&delta, &entries).await;
    let Err(err) = wal_503_err else {
        panic!("expected UncertainCommit");
    };
    assert_eq!(err.kind(), ErrorKind::UncertainCommit);
    assert_eq!(err.http_status(), Some(503));
    assert_eq!(
        err.retry_advice(),
        RetryAdvice::RereadBeforeRetry {
            after: Some(std::time::Duration::from_secs(7))
        }
    );
    let attempts_after = gw_state.lock().map(|st| st.wal_post_attempts).unwrap_or(0);
    assert_eq!(
        attempts_after,
        attempts_before + 1,
        "publish_wal MUST NOT blindly retry on 503"
    );

    // 7. HybridZonal: local ReadOnly zonal bucket (zero write probes!) + gateway writes & strong reads!
    let Ok(zonal_store) = TestStore::new() else {
        panic!("zonal store");
    };
    assert_eq!(zonal_store.raw_key_count(), 1);
    let Ok(zonal_trust) = zonal_store.trust_policy() else {
        panic!("zonal trust");
    };

    // EventualDirect reads from local zonal bucket (`STORE` catalog_id == zonal_store.catalog_id()).
    let Ok(hybrid_eventual) = ClientBuilder::hybrid_zonal(
        zonal_store.direct_store_spec(),
        zonal_trust.clone(),
        endpoint.clone(),
        writer_creds.clone(),
    )
    .read_consistency(ReadConsistency::EventualDirect)
    .connect()
    .await
    else {
        panic!("connect hybrid eventual");
    };
    assert_eq!(
        zonal_store.raw_key_count(),
        1,
        "HybridZonal MUST open zonal bucket ReadOnly with zero write probes"
    );
    let Ok(ev_info) = hybrid_eventual.store_info().await else {
        panic!("hybrid eventual store_info");
    };
    assert_eq!(ev_info.catalog_id, zonal_store.catalog_id());

    // StrongViaGateway routes metadata/catalog reads through write_gateway (`catalog_id == [0x99; 16]`)
    // and falls back to gateway on local object misses!
    let Ok(hybrid_strong) = ClientBuilder::hybrid_zonal(
        zonal_store.direct_store_spec(),
        zonal_trust,
        endpoint,
        writer_creds,
    )
    .read_consistency(ReadConsistency::StrongViaGateway)
    .connect()
    .await
    else {
        panic!("connect hybrid strong");
    };
    let Ok(st_info) = hybrid_strong.store_info().await else {
        panic!("hybrid strong store_info");
    };
    assert_eq!(st_info.catalog_id, CatalogId::from_bytes([0x99; 16]));
    let Ok(strong_blob) = hybrid_strong
        .public()
        .read_blob_bytes(receipt.blob_id, 512 * 1024)
        .await
    else {
        panic!("hybrid strong fallback blob read");
    };
    assert_eq!(strong_blob, payload);

    server_handle.abort();
}
