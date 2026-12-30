//! Conformance replay of all 4 PR 6 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `store`, `tiers`, `publish`, and `collect`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use terrane_authz::{AuthzError, Preimage, RootBlock, Token, TokenSignatureScheme};
use terrane_catalog::multimap::{Manifest, manifest_hash};
use terrane_catalog::recall::RecallSet;
use terrane_catalog::wal::{GENESIS_HASH, SegmentHeader, WalSegment, Watermark};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_conformance::tree_json::{parse_bytes_spec, render_content_ref, render_digest};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_format::domain::Domain;
use terrane_format::keys::NONCE_BYTES;
use terrane_format::manifest::store_file;
use terrane_gc::{
    ActiveReader, ActiveWriter, CatalogEvent, CatalogMark, CatalogState, CatalogTiming,
    Input as CollectInput, ObjectGraph as CollectGraph, Pack, StoredManifest, StoredMeta,
    StoredWal, replay_inputs,
};
use terrane_procedure::{ObjectGraph as PublishGraph, pack_plan};
use terrane_tiers::{
    DigestHash, PlainHash, Tier, TierState, append_wal, read as read_tier, read_fill, read_wal,
    resolve_catalog, write as write_tier,
};

const PR6_SUITES: &[&str] = &["store", "tiers", "publish", "collect"];

fn err_msg(context: &str, message: impl Into<String>) -> ConformanceError {
    ConformanceError::Json {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn run_suite<F>(suite: &str, mut evaluator: F) -> usize
where
    F: FnMut(&VectorPair) -> Result<Value, ConformanceError>,
{
    let root = vectors_root();
    let pairs = match discover_vectors(&root, suite) {
        Ok(pairs) => pairs,
        Err(err) => panic!("failed to discover vectors for `{suite}`: {err}"),
    };

    for pair in &pairs {
        let actual = match evaluator(pair) {
            Ok(val) => val,
            Err(err) => panic!("failed to evaluate `{suite}/{}`: {err}", pair.name),
        };
        if let Err(err) = assert_json_eq(suite, &pair.name, &actual, &pair.expected) {
            panic!("{err}");
        }
    }

    pairs.len()
}

fn parse_kind(s: &str) -> Result<Kind, ConformanceError> {
    match s {
        "chunk" => Ok(Kind::Chunk),
        "manifest" => Ok(Kind::Manifest),
        "node" => Ok(Kind::Node),
        "commit" => Ok(Kind::Commit),
        "pack" => Ok(Kind::Pack),
        "token" => Ok(Kind::Token),
        other => Err(err_msg("kind", format!("unknown kind `{other}`"))),
    }
}

fn unhex_field(context: &str, text: &str) -> Result<Vec<u8>, ConformanceError> {
    hex_decode(text).map_err(|_| err_msg(context, format!("not lowercase hex: {text}")))
}

fn string_list(value: &Value, key: &str) -> Result<Vec<String>, ConformanceError> {
    let Some(arr) = value.get(key).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| err_msg(key, "expected string element"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn req_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg(key, format!("missing string `{key}`")))
}

fn req_u64(value: &Value, key: &str) -> Result<u64, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg(key, format!("missing u64 `{key}`")))
}

fn opt_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn opt_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

fn dedup_preserve_order<T: Ord + Clone>(items: Vec<T>) -> Vec<T> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 1. store (`Reference.Formats.store`)
// ---------------------------------------------------------------------------

#[test]
fn vectors_store() {
    let count = run_suite("store", |pair| {
        let bytes = if let Some(text) = pair.input.get("text").and_then(Value::as_str) {
            text.as_bytes().to_vec()
        } else if let Some(spec) = pair.input.get("bytes") {
            parse_bytes_spec(spec)?
        } else {
            return Err(err_msg("store", "expected `text` or `bytes`"));
        };

        let (content_ref, objects) =
            store_file(&bytes).map_err(|err| err_msg("store.store_file", err.to_string()))?;

        let rendered_objects: Vec<Value> = objects
            .iter()
            .map(|o| {
                let kind = match o.kind {
                    Kind::Manifest => "manifest",
                    Kind::Node => "node",
                    _ => "chunk",
                };
                json!({
                    "kind": kind,
                    "id": render_digest(&o.id),
                    "length": o.body.len(),
                })
            })
            .collect();

        let mut map = serde_json::Map::new();
        map.insert("size".to_owned(), json!(bytes.len()));
        map.insert("ref".to_owned(), render_content_ref(&content_ref));
        map.insert("objects".to_owned(), Value::Array(rendered_objects));

        if let Some(manifest) = objects.iter().find(|o| o.kind == Kind::Manifest) {
            map.insert(
                "manifest".to_owned(),
                Value::String(hex_encode(&manifest.body)),
            );
        }

        Ok(Value::Object(map))
    });
    assert_eq!(count, 5);
}

// ---------------------------------------------------------------------------
// 2. tiers (`Reference.Storage.Tiers`)
// ---------------------------------------------------------------------------

type BlobMap = BTreeMap<Vec<u8>, Vec<u8>>;

fn parse_blob_list(value: &Value, key: &str) -> Result<(BlobMap, Vec<Vec<u8>>), ConformanceError> {
    let mut map = BTreeMap::new();
    let mut order = Vec::new();
    let Some(arr) = value.get(key).and_then(Value::as_array) else {
        return Ok((map, order));
    };
    for item in arr {
        let id = unhex_field("tiers.blob.id", req_str(item, "id")?)?;
        let bytes = unhex_field("tiers.blob.bytes", req_str(item, "bytes")?)?;
        order.push(id.clone());
        map.entry(id).or_insert(bytes);
    }
    Ok((map, order))
}

fn render_blobs(ids: &[Vec<u8>], blobs: &BTreeMap<Vec<u8>, Vec<u8>>) -> Value {
    let items: Vec<Value> = ids
        .iter()
        .filter_map(|id| {
            blobs.get(id).map(|bytes| {
                json!({
                    "id": hex_encode(id),
                    "bytes": hex_encode(bytes),
                })
            })
        })
        .collect();
    Value::Array(items)
}

#[test]
fn vectors_tiers() {
    let count = run_suite("tiers", |pair| {
        let mut caches = Vec::new();
        let mut mentioned = Vec::new();

        if let Some(raw_caches) = pair.input.get("caches").and_then(Value::as_array) {
            for raw_tier in raw_caches {
                let writable = raw_tier
                    .get("writable")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let (blobs, ids) = parse_blob_list(raw_tier, "blobs")?;
                mentioned.extend(ids);
                caches.push(Tier {
                    readable: true,
                    writable,
                    blobs,
                });
            }
        }

        let (home, home_ids) = parse_blob_list(&pair.input, "home")?;
        mentioned.extend(home_ids);

        let mut wals = BTreeMap::new();
        if let Some(raw_wals) = pair.input.get("wals").and_then(Value::as_array) {
            for item in raw_wals {
                let writer = req_str(item, "writer")?.to_owned();
                let seq = req_u64(item, "seq")?;
                let segment = req_str(item, "segment")?.to_owned();
                wals.entry((writer, seq)).or_insert(segment);
            }
        }
        let catalog = string_list(&pair.input, "catalog")?;

        let initial: TierState<String, String> = TierState {
            caches,
            home,
            wals,
            catalog,
            acked: Vec::new(),
        };

        let op = pair
            .input
            .get("op")
            .ok_or_else(|| err_msg("tiers.op", "missing `op`"))?;
        let hash = PlainHash;

        if let Some(read_req) = op.get("read") {
            let kind = parse_kind(req_str(read_req, "kind")?)?;
            let id = unhex_field("tiers.read.id", req_str(read_req, "id")?)?;
            let result = read_tier(&hash, &initial, kind, &id);
            let final_state = read_fill(&hash, &initial, kind, &id);
            mentioned.push(id);
            let ids = dedup_preserve_order(mentioned);

            let rendered_caches: Vec<Value> = final_state
                .caches
                .iter()
                .map(|tier| {
                    json!({
                        "writable": tier.writable,
                        "blobs": render_blobs(&ids, &tier.blobs),
                    })
                })
                .collect();

            return Ok(json!({
                "result": result.map(|b| Value::String(hex_encode(&b))).unwrap_or(Value::Null),
                "caches": rendered_caches,
                "home": render_blobs(&ids, &final_state.home),
            }));
        }

        if let Some(write_req) = op.get("write") {
            let kind = parse_kind(req_str(write_req, "kind")?)?;
            let bytes = unhex_field("tiers.write.bytes", req_str(write_req, "bytes")?)?;
            let home_accepts = write_req
                .get("homeAccepts")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let (acknowledged, final_state) =
                write_tier(&hash, &initial, kind, &bytes, home_accepts);
            let written_id = hash.hash(kind, &bytes);
            mentioned.push(written_id.clone());
            let ids = dedup_preserve_order(mentioned);

            let rendered_caches: Vec<Value> = final_state
                .caches
                .iter()
                .map(|tier| {
                    json!({
                        "writable": tier.writable,
                        "blobs": render_blobs(&ids, &tier.blobs),
                    })
                })
                .collect();

            return Ok(json!({
                "acknowledged": acknowledged,
                "id": hex_encode(&written_id),
                "caches": rendered_caches,
                "home": render_blobs(&ids, &final_state.home),
            }));
        }

        if let Some(wal_req) = op.get("appendWal") {
            let writer = req_str(wal_req, "writer")?.to_owned();
            let seq = req_u64(wal_req, "seq")?;
            let segment = req_str(wal_req, "segment")?.to_owned();
            let home_accepts = wal_req
                .get("homeAccepts")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let (acknowledged, final_state) =
                append_wal(&initial, writer.clone(), seq, segment, home_accepts);
            let ids = dedup_preserve_order(mentioned);

            let rendered_caches: Vec<Value> = final_state
                .caches
                .iter()
                .map(|tier| {
                    json!({
                        "writable": tier.writable,
                        "blobs": render_blobs(&ids, &tier.blobs),
                    })
                })
                .collect();

            return Ok(json!({
                "acknowledged": acknowledged,
                "wal": read_wal(&final_state, &writer, seq).cloned(),
                "catalog": resolve_catalog(&final_state),
                "caches": rendered_caches,
                "home": render_blobs(&ids, &final_state.home),
            }));
        }

        Err(err_msg(
            "tiers.op",
            "expected `read`, `write`, or `appendWal`",
        ))
    });
    assert_eq!(count, 10);
}

// ---------------------------------------------------------------------------
// 3. publish (`Reference.Storage.Publish`)
// ---------------------------------------------------------------------------

enum SimEffect {
    PutPack(Vec<String>),
    PutIndex(Vec<String>),
    SwapRef {
        ref_name: String,
        expect: Option<String>,
        commit: String,
    },
}

struct SimState {
    packs: Vec<Vec<String>>,
    indexes: Vec<Vec<String>>,
    refs: BTreeMap<String, String>,
}

fn sim_held(state: &SimState, obj: &String) -> bool {
    state
        .indexes
        .iter()
        .any(|members| state.packs.contains(members) && members.contains(obj))
}

fn graph_closure(graph: &PublishGraph<String>, roots: &[String]) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<String> = roots.to_vec();
    while let Some(node) = stack.pop() {
        if visited.insert(node.clone()) {
            for target in graph.refs_of(&node) {
                if !visited.contains(target) {
                    stack.push(target.clone());
                }
            }
        }
    }
    visited
}

fn sim_apply(graph: &PublishGraph<String>, mut state: SimState, effect: &SimEffect) -> SimState {
    match effect {
        SimEffect::PutPack(members) => {
            if !state.packs.contains(members) {
                state.packs.push(members.clone());
            }
            state
        }
        SimEffect::PutIndex(members) => {
            if !state.indexes.contains(members) {
                state.indexes.push(members.clone());
            }
            state
        }
        SimEffect::SwapRef {
            ref_name,
            expect,
            commit,
        } => {
            let current = state.refs.get(ref_name);
            let closed = graph_closure(graph, std::slice::from_ref(commit));
            if current == expect.as_ref() && closed.iter().all(|o| sim_held(&state, o)) {
                state.refs.insert(ref_name.clone(), commit.clone());
            }
            state
        }
    }
}

fn render_sim_effect(effect: &SimEffect) -> Value {
    match effect {
        SimEffect::PutPack(members) => json!({ "op": "putPack", "members": members }),
        SimEffect::PutIndex(members) => json!({ "op": "putIndex", "members": members }),
        SimEffect::SwapRef {
            ref_name,
            expect,
            commit,
        } => json!({
            "op": "swapRef",
            "ref": ref_name,
            "expect": expect,
            "commit": commit,
        }),
    }
}

#[test]
fn vectors_publish() {
    let count = run_suite("publish", |pair| {
        let entries = pair
            .input
            .get("objects")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("publish.objects", "missing `objects` array"))?;

        let mut graph = PublishGraph::new();
        let mut objects = Vec::with_capacity(entries.len());
        let mut data_ids = BTreeSet::new();

        for entry in entries {
            let id = req_str(entry, "id")?.to_owned();
            let refs = string_list(entry, "refs")?;
            if entry.get("data").and_then(Value::as_bool).unwrap_or(false) {
                data_ids.insert(id.clone());
            }
            graph.insert(id.clone(), refs);
            objects.push(id);
        }

        let present = string_list(&pair.input, "present")?;
        let present_set: BTreeSet<String> = present.iter().cloned().collect();
        let ref_name = req_str(&pair.input, "ref")?.to_owned();
        let expect = opt_str(&pair.input, "expect");
        let commit = req_str(&pair.input, "commit")?.to_owned();

        let planned = pack_plan(
            |o| data_ids.contains(o),
            |o| present_set.contains(o),
            &objects,
        );
        let mut effects = Vec::with_capacity(planned.len() * 2 + 1);
        for members in planned {
            effects.push(SimEffect::PutPack(members.clone()));
            effects.push(SimEffect::PutIndex(members));
        }
        effects.push(SimEffect::SwapRef {
            ref_name: ref_name.clone(),
            expect: expect.clone(),
            commit,
        });

        let crash = opt_u64(&pair.input, "crash")
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(effects.len());
        let performed = crash.min(effects.len());

        let stored = if present.is_empty() {
            Vec::new()
        } else {
            vec![present]
        };
        let mut refs = BTreeMap::new();
        if let Some(exp) = expect {
            refs.insert(ref_name.clone(), exp);
        }
        let initial = SimState {
            packs: stored.clone(),
            indexes: stored,
            refs,
        };

        let final_state = effects[..performed]
            .iter()
            .fold(initial, |st, eff| sim_apply(&graph, st, eff));
        let head = final_state.refs.get(&ref_name).cloned();
        let reached = match &head {
            Some(c) => graph_closure(&graph, std::slice::from_ref(c)),
            None => BTreeSet::new(),
        };
        let residue: Vec<Vec<String>> = final_state
            .packs
            .iter()
            .filter(|members| members.iter().all(|o| !reached.contains(o)))
            .cloned()
            .collect();

        Ok(json!({
            "effects": effects.iter().map(render_sim_effect).collect::<Vec<_>>(),
            "performed": performed,
            "packs": final_state.packs,
            "indexes": final_state.indexes,
            "head": head,
            "residue": residue,
        }))
    });
    assert_eq!(count, 7);
}

// ---------------------------------------------------------------------------
// 4. collect (`Reference.Storage.Collect`)
// ---------------------------------------------------------------------------

struct SymbolicAuthScheme;

impl TokenSignatureScheme for SymbolicAuthScheme {
    fn verify(&self, _key: &[u8], _message: &[u8], _signature: &[u8]) -> bool {
        true
    }

    fn encode(&self, preimage: Preimage<'_>) -> Result<Vec<u8>, AuthzError> {
        let val = match preimage {
            Preimage::Root(r) => CborValue::Array(vec![
                CborValue::Uint(0),
                CborValue::Bytes(r.subject.clone()),
                CborValue::Uint(r.expiry),
                CborValue::Bytes(r.holder.clone()),
            ]),
            Preimage::Block { previous, block } => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Bytes(previous.to_vec()),
                CborValue::Uint(u64::try_from(block.caveats.len()).unwrap_or(u64::MAX)),
            ]),
            Preimage::Request { previous, request } => CborValue::Array(vec![
                CborValue::Uint(2),
                CborValue::Bytes(previous.to_vec()),
                CborValue::Uint(u64::from(request.domain != Domain::Public)),
            ]),
        };
        Ok(cbor_encode(&val)?)
    }
}

fn mk_digest(s: &str) -> Digest {
    Digest::new(*blake3::hash(s.as_bytes()).as_bytes())
}

fn parse_domain_str(s: &str) -> Domain {
    if s == "public" {
        Domain::Public
    } else if let Some(rest) = s.strip_prefix("private:") {
        Domain::Private(rest.as_bytes().to_vec())
    } else {
        Domain::Private(s.as_bytes().to_vec())
    }
}

fn domain_str(d: &Domain) -> String {
    match d {
        Domain::Public => "public".to_owned(),
        Domain::Private(name) => format!("private:{}", String::from_utf8_lossy(name)),
    }
}

fn parse_collect_timing(value: &Value) -> Result<CatalogTiming, ConformanceError> {
    let Some(t) = value.get("timing").filter(|v| !v.is_null()) else {
        return Ok(CatalogTiming::standard());
    };
    Ok(CatalogTiming {
        writer_ttl: req_u64(t, "writerTtl")?,
        reader_ttl: req_u64(t, "readerTtl")?,
        list_lag: req_u64(t, "listLag")?,
        grace: req_u64(t, "grace")?,
        variant_ttl: opt_u64(t, "variantTtl").unwrap_or(CatalogTiming::standard().variant_ttl),
    })
}

fn parse_pack(j: &Value) -> Result<Pack<String, String>, ConformanceError> {
    Ok(Pack {
        id: req_str(j, "id")?.to_owned(),
        members: string_list(j, "members")?,
        born: req_u64(j, "born")?,
        tombstone: opt_u64(j, "tombstone"),
    })
}

fn parse_watermarks(j: &Value, key: &str) -> Result<Vec<(Vec<u8>, Watermark)>, ConformanceError> {
    let Some(arr) = j.get(key).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let w = req_str(entry, "writer")?.as_bytes().to_vec();
        let seq = req_u64(entry, "seq")?;
        let wal_hash = mk_digest(&format!("wm-{seq}"));
        out.push((w, Watermark { seq, wal_hash }));
    }
    Ok(out)
}

fn mk_manifest(
    domain: Domain,
    epoch: u64,
    seq: u64,
    watermarks: Vec<(Vec<u8>, Watermark)>,
    recall_root: Digest,
    prev_seq: u64,
    prev_manifest_hash: Digest,
) -> Manifest {
    Manifest {
        catalog_id: vec![0xAA; 16],
        domain,
        seq,
        prev_seq,
        prev_manifest_hash,
        compactor_epoch: epoch,
        tree_root: mk_digest(&format!("root-{epoch}-{seq}")),
        pack_dir_root: mk_digest(&format!("pd-{epoch}-{seq}")),
        recall_root,
        hotcache_hash: GENESIS_HASH,
        watermarks,
        created_at: seq,
    }
}

fn parse_manifest(j: &Value) -> Result<StoredManifest<String, String>, ConformanceError> {
    let domain = parse_domain_str(opt_str(j, "domain").as_deref().unwrap_or("public"));
    let epoch = opt_u64(j, "compactorEpoch").unwrap_or(1);
    let seq = req_u64(j, "seq")?;
    let (prev_seq, prev_hash) = if let Some(pm) = j.get("prevManifest").filter(|v| v.is_object()) {
        let prev = parse_manifest(pm)?;
        let h = manifest_hash(&prev.manifest)
            .map_err(|e| err_msg("collect.prevManifest", e.to_string()))?;
        (prev.manifest.seq, h)
    } else {
        let ps = opt_u64(j, "prevSeq").unwrap_or(if seq == 1 { 0 } else { seq.saturating_sub(1) });
        let ph = opt_str(j, "prevManifestHash")
            .map(|s| mk_digest(&s))
            .unwrap_or(GENESIS_HASH);
        (ps, ph)
    };
    let watermarks = parse_watermarks(j, "watermarks")?;
    let recall_root = opt_str(j, "recallRoot")
        .map(|s| mk_digest(&s))
        .unwrap_or_else(|| RecallSet::empty().root());
    Ok(StoredManifest {
        manifest: mk_manifest(
            domain,
            epoch,
            seq,
            watermarks,
            recall_root,
            prev_seq,
            prev_hash,
        ),
        packs: string_list(j, "packs")?,
        objects: string_list(j, "objects")?,
        variants: Vec::new(),
        created_at: opt_u64(j, "createdAt").unwrap_or(0),
        meta_artifacts: string_list(j, "metaArtifacts")?
            .into_iter()
            .map(String::into_bytes)
            .collect(),
    })
}

fn mk_wal_segment(
    domain: Domain,
    writer: Vec<u8>,
    seq: u64,
    base_l1: u64,
    expiry: u64,
    delta_packs: &[(String, Vec<u8>)],
    prev_wal_hash: Digest,
) -> WalSegment {
    let root = RootBlock {
        subject: b"writer".to_vec(),
        grants: Vec::new(),
        expiry,
        holder: vec![0x11; 32],
        claims: Vec::new(),
    };
    let token = Token {
        root,
        signature: vec![0x22; 64],
        links: Vec::new(),
    };
    WalSegment {
        header: SegmentHeader {
            catalog_id: vec![0xAA; 16],
            domain,
            writer_id: writer,
            seq,
            prev_wal_hash,
            base_l1_epoch: base_l1,
            token,
            segment_merkle_root: GENESIS_HASH,
            delta_packs: delta_packs
                .iter()
                .map(|(pid, nonce)| (mk_digest(pid), nonce.clone()))
                .collect(),
            filter_summary: Vec::new(),
            signer: Vec::new(),
            caller_token: None,
            signature: Vec::new(),
        },
        entries: Vec::new(),
    }
}

fn parse_wal(j: &Value) -> Result<StoredWal<String, String>, ConformanceError> {
    let domain = parse_domain_str(opt_str(j, "domain").as_deref().unwrap_or("public"));
    let writer = req_str(j, "writer")?.as_bytes().to_vec();
    let seq = req_u64(j, "seq")?;
    let base_l1 = opt_u64(j, "baseL1Epoch").unwrap_or(0);
    let expiry = opt_u64(j, "tokenExpiry").unwrap_or(999_999);
    let prev_hash = opt_str(j, "prevWalHash")
        .map(|s| mk_digest(&s))
        .unwrap_or(GENESIS_HASH);
    let deltas: Vec<(String, Vec<u8>)> = string_list(j, "deltaPacks")?
        .into_iter()
        .map(|pid| (pid, vec![0x42; NONCE_BYTES]))
        .collect();
    let segment = mk_wal_segment(
        domain.clone(),
        writer.clone(),
        seq,
        base_l1,
        expiry,
        &deltas,
        prev_hash,
    );
    Ok(StoredWal {
        domain,
        writer,
        segment,
        base_l1_epoch: base_l1,
        content_ids: string_list(j, "contentIds")?,
        variants: Vec::new(),
        delta_packs: deltas,
        writer_started_at: opt_u64(j, "writerStartedAt").unwrap_or(0),
        created_at: opt_u64(j, "createdAt").unwrap_or(0),
        quarantined_at: opt_u64(j, "quarantinedAt"),
        corrupt: j.get("corrupt").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn parse_mark(j: &Value) -> Result<CatalogMark<String, String>, ConformanceError> {
    let live_delta_packs: Vec<(String, Vec<u8>)> = string_list(j, "liveDeltaPacks")?
        .into_iter()
        .map(|pid| (pid, vec![0x42; NONCE_BYTES]))
        .collect();
    let mut live_epochs = Vec::new();
    if let Some(arr) = j.get("liveEpochs").and_then(Value::as_array) {
        for e in arr {
            let d = parse_domain_str(opt_str(e, "domain").as_deref().unwrap_or("public"));
            live_epochs.push((d, req_u64(e, "compactorEpoch")?, req_u64(e, "seq")?));
        }
    }
    let mut live_wal_base_seqs = Vec::new();
    if let Some(arr) = j.get("liveWalBaseSeqs").and_then(Value::as_array) {
        for e in arr {
            let d = parse_domain_str(opt_str(e, "domain").as_deref().unwrap_or("public"));
            live_wal_base_seqs.push((d, req_u64(e, "seq")?));
        }
    }
    Ok(CatalogMark {
        taken: req_u64(j, "taken")?,
        live: string_list(j, "live")?,
        live_delta_packs,
        live_epochs,
        live_wal_base_seqs,
        live_meta: string_list(j, "liveMeta")?
            .into_iter()
            .map(String::into_bytes)
            .collect(),
    })
}

fn parse_collect_state(j: &Value) -> Result<CatalogState<String, String>, ConformanceError> {
    let mut packs = Vec::new();
    if let Some(arr) = j.get("packs").and_then(Value::as_array) {
        for item in arr {
            packs.push(parse_pack(item)?);
        }
    }
    let mut manifests = Vec::new();
    if let Some(arr) = j.get("manifests").and_then(Value::as_array) {
        for item in arr {
            manifests.push(parse_manifest(item)?);
        }
    }
    let mut wals = Vec::new();
    if let Some(arr) = j.get("wals").and_then(Value::as_array) {
        for item in arr {
            wals.push(parse_wal(item)?);
        }
    }
    let mut writers = Vec::new();
    if let Some(arr) = j.get("writers").and_then(Value::as_array) {
        for w in arr {
            writers.push(ActiveWriter {
                domain: parse_domain_str(opt_str(w, "domain").as_deref().unwrap_or("public")),
                writer_id: req_str(w, "writer")?.as_bytes().to_vec(),
                token_id: mk_digest(opt_str(w, "tokenId").as_deref().unwrap_or("tok")),
                base_l1_epoch: opt_u64(w, "baseL1Epoch").unwrap_or(0),
                started_at: req_u64(w, "startedAt")?,
                deduped: string_list(w, "deduped")?,
            });
        }
    }
    let mut readers = Vec::new();
    if let Some(arr) = j.get("readers").and_then(Value::as_array) {
        for r in arr {
            readers.push(ActiveReader {
                domain: parse_domain_str(opt_str(r, "domain").as_deref().unwrap_or("public")),
                manifest_epoch: opt_u64(r, "manifestEpoch").unwrap_or(1),
                manifest_seq: req_u64(r, "manifestSeq")?,
                loaded_at: req_u64(r, "loadedAt")?,
            });
        }
    }
    let mark = match j.get("mark") {
        Some(m) if m.is_object() => Some(parse_mark(m)?),
        _ => None,
    };
    let mut probes = Vec::new();
    if let Some(arr) = j.get("probes").and_then(Value::as_array) {
        for pr in arr {
            probes.push((
                req_str(pr, "key")?.as_bytes().to_vec(),
                req_u64(pr, "createdAt")?,
            ));
        }
    }
    let mut meta_objects = Vec::new();
    if let Some(arr) = j.get("metaObjects").and_then(Value::as_array) {
        for mo in arr {
            let born = match opt_u64(mo, "born") {
                Some(b) => b,
                None => req_u64(mo, "createdAt")?,
            };
            meta_objects.push(StoredMeta {
                id: req_str(mo, "key")?.as_bytes().to_vec(),
                born,
                tombstone: opt_u64(mo, "tombstone"),
            });
        }
    }

    // Derive `compactor_epoch` and `latest_seq` per domain, allowing JSON overrides.
    let mut all_domains: BTreeSet<Domain> = BTreeSet::new();
    for m in &manifests {
        all_domains.insert(m.manifest.domain.clone());
    }
    let mut epoch_overrides: BTreeMap<Domain, u64> = BTreeMap::new();
    if let Some(arr) = j.get("compactorEpoch").and_then(Value::as_array) {
        for e in arr {
            let d = parse_domain_str(req_str(e, "domain")?);
            all_domains.insert(d.clone());
            epoch_overrides.insert(d, req_u64(e, "epoch")?);
        }
    }
    let mut latest_overrides: BTreeMap<Domain, u64> = BTreeMap::new();
    if let Some(arr) = j.get("latestSeq").and_then(Value::as_array) {
        for e in arr {
            let d = parse_domain_str(req_str(e, "domain")?);
            all_domains.insert(d.clone());
            latest_overrides.insert(d, req_u64(e, "seq")?);
        }
    }

    let mut compactor_epoch: BTreeMap<Domain, u64> = BTreeMap::new();
    let mut latest_seq: BTreeMap<Domain, u64> = BTreeMap::new();
    for d in all_domains {
        let derived_ep = manifests
            .iter()
            .filter(|m| m.manifest.domain == d)
            .map(|m| m.manifest.compactor_epoch)
            .max()
            .unwrap_or(0);
        let eff_ep = epoch_overrides.get(&d).copied().unwrap_or(derived_ep);
        let derived_latest = manifests
            .iter()
            .filter(|m| m.manifest.domain == d && m.manifest.compactor_epoch == eff_ep)
            .map(|m| m.manifest.seq)
            .max()
            .unwrap_or(0);
        let eff_latest = latest_overrides.get(&d).copied().unwrap_or(derived_latest);
        compactor_epoch.insert(d.clone(), eff_ep);
        latest_seq.insert(d, eff_latest);
    }

    Ok(CatalogState {
        packs,
        manifests,
        wals,
        writers,
        readers,
        global_recalls: RecallSet::empty(),
        domain_recalls: BTreeMap::new(),
        probes,
        meta_objects,
        lease: opt_u64(j, "lease").unwrap_or(0),
        compactor_epoch,
        mark,
        mark_started: opt_u64(j, "markStarted"),
        latest_seq,
        store_now: req_u64(j, "now")?,
    })
}

fn parse_collect_step(j: &Value) -> Result<CollectInput<String, String>, ConformanceError> {
    let op = req_str(j, "op")?;
    let domain = parse_domain_str(opt_str(j, "domain").as_deref().unwrap_or("public"));
    match op {
        "writerStart" => Ok(CollectInput::event(CatalogEvent::WriterStart {
            domain,
            writer_id: req_str(j, "writer")?.as_bytes().to_vec(),
            token_id: mk_digest(opt_str(j, "tokenId").as_deref().unwrap_or("tok")),
            base_l1_epoch: req_u64(j, "baseL1Epoch")?,
        })),
        "writerDedup" => Ok(CollectInput::event(CatalogEvent::WriterDedup {
            domain,
            writer_id: req_str(j, "writer")?.as_bytes().to_vec(),
            obj: req_str(j, "object")?.to_owned(),
        })),
        "writerAppendWal" => {
            let writer_id = req_str(j, "writer")?.as_bytes().to_vec();
            let seq = req_u64(j, "seq")?;
            let base_l1 = opt_u64(j, "baseL1Epoch").unwrap_or(0);
            let expiry = opt_u64(j, "tokenExpiry").unwrap_or(999_999);
            let mut new_delta_packs = Vec::new();
            if let Some(arr) = j.get("deltaPacks").and_then(Value::as_array) {
                for pj in arr {
                    new_delta_packs.push((parse_pack(pj)?, vec![0x42; NONCE_BYTES]));
                }
            }
            let dp_pairs: Vec<(String, Vec<u8>)> = new_delta_packs
                .iter()
                .map(|(pk, n)| (pk.id.clone(), n.clone()))
                .collect();
            let segment = mk_wal_segment(
                domain.clone(),
                writer_id.clone(),
                seq,
                base_l1,
                expiry,
                &dp_pairs,
                GENESIS_HASH,
            );
            Ok(CollectInput::event(CatalogEvent::WriterAppendWal {
                domain,
                writer_id,
                segment,
                new_delta_packs,
                content_ids: string_list(j, "contentIds")?,
                variants: Vec::new(),
            }))
        }
        "writerFinish" => Ok(CollectInput::event(CatalogEvent::WriterFinish {
            domain,
            writer_id: req_str(j, "writer")?.as_bytes().to_vec(),
        })),
        "readerLoad" => Ok(CollectInput::event(CatalogEvent::ReaderLoad {
            domain,
            manifest_seq: req_u64(j, "manifestSeq")?,
        })),
        "compact" => {
            let mut new_packs = Vec::new();
            if let Some(arr) = j.get("newPacks").and_then(Value::as_array) {
                for pj in arr {
                    new_packs.push(parse_pack(pj)?);
                }
            }
            let new_manifest = parse_manifest(
                j.get("manifest")
                    .ok_or_else(|| err_msg("collect.compact", "missing `manifest`"))?,
            )?;
            Ok(CollectInput::event(CatalogEvent::Compact {
                new_packs,
                new_manifest,
            }))
        }
        "zombieCompact" => {
            let mut new_packs = Vec::new();
            if let Some(arr) = j.get("newPacks").and_then(Value::as_array) {
                for pj in arr {
                    new_packs.push(parse_pack(pj)?);
                }
            }
            let zombie_manifest = parse_manifest(
                j.get("manifest")
                    .ok_or_else(|| err_msg("collect.zombieCompact", "missing `manifest`"))?,
            )?;
            Ok(CollectInput::event(CatalogEvent::ZombieCompact {
                new_packs,
                zombie_manifest,
            }))
        }
        "mark" => {
            let epoch = req_u64(j, "epoch")?;
            if let Some(m) = j.get("mark").filter(|v| v.is_object()) {
                Ok(CollectInput::event(CatalogEvent::Mark {
                    epoch,
                    mark: parse_mark(m)?,
                }))
            } else {
                Ok(CollectInput::MarkAll { epoch })
            }
        }
        "markStart" => Ok(CollectInput::event(CatalogEvent::MarkStart {
            epoch: req_u64(j, "epoch")?,
        })),
        "markEnd" => Ok(CollectInput::event(CatalogEvent::MarkEnd {
            epoch: req_u64(j, "epoch")?,
            mark: parse_mark(
                j.get("mark")
                    .ok_or_else(|| err_msg("collect.markEnd", "missing `mark`"))?,
            )?,
        })),
        "tombstonePack" => Ok(CollectInput::event(CatalogEvent::TombstonePack {
            epoch: req_u64(j, "epoch")?,
            pack_id: req_str(j, "pack")?.to_owned(),
        })),
        "restorePack" => Ok(CollectInput::event(CatalogEvent::RestorePack {
            epoch: req_u64(j, "epoch")?,
            pack_id: req_str(j, "pack")?.to_owned(),
        })),
        "deleteWal" => Ok(CollectInput::event(CatalogEvent::DeleteWal {
            epoch: req_u64(j, "epoch")?,
            domain,
            writer: req_str(j, "writer")?.as_bytes().to_vec(),
            seq: req_u64(j, "seq")?,
        })),
        "quarantineWal" => Ok(CollectInput::event(CatalogEvent::QuarantineWal {
            epoch: req_u64(j, "epoch")?,
            domain,
            writer: req_str(j, "writer")?.as_bytes().to_vec(),
            seq: req_u64(j, "seq")?,
        })),
        "deleteQuarantinedWal" => Ok(CollectInput::event(CatalogEvent::DeleteQuarantinedWal {
            epoch: req_u64(j, "epoch")?,
            domain,
            writer: req_str(j, "writer")?.as_bytes().to_vec(),
            seq: req_u64(j, "seq")?,
        })),
        "deletePack" => Ok(CollectInput::event(CatalogEvent::DeletePack {
            epoch: req_u64(j, "epoch")?,
            pack_id: req_str(j, "pack")?.to_owned(),
        })),
        "deleteManifest" => Ok(CollectInput::event(CatalogEvent::DeleteManifest {
            epoch: req_u64(j, "epoch")?,
            domain,
            compactor_epoch: req_u64(j, "compactorEpoch")?,
            seq: req_u64(j, "seq")?,
        })),
        "tombstoneMeta" => Ok(CollectInput::event(CatalogEvent::TombstoneMeta {
            epoch: req_u64(j, "epoch")?,
            key: req_str(j, "key")?.as_bytes().to_vec(),
        })),
        "restoreMeta" => Ok(CollectInput::event(CatalogEvent::RestoreMeta {
            epoch: req_u64(j, "epoch")?,
            key: req_str(j, "key")?.as_bytes().to_vec(),
        })),
        "deleteMeta" => Ok(CollectInput::event(CatalogEvent::DeleteMeta {
            epoch: req_u64(j, "epoch")?,
            key: req_str(j, "key")?.as_bytes().to_vec(),
        })),
        "createProbe" => Ok(CollectInput::event(CatalogEvent::CreateProbe {
            key: req_str(j, "key")?.as_bytes().to_vec(),
        })),
        "deleteProbe" => Ok(CollectInput::event(CatalogEvent::DeleteProbe {
            epoch: req_u64(j, "epoch")?,
            key: req_str(j, "key")?.as_bytes().to_vec(),
        })),
        "takeover" => Ok(CollectInput::event(CatalogEvent::Takeover)),
        "tick" => Ok(CollectInput::event(CatalogEvent::Tick {
            elapsed: req_u64(j, "elapsed")?,
        })),
        other => Err(err_msg("collect.step", format!("unknown step `{other}`"))),
    }
}

#[test]
fn vectors_collect() {
    let count = run_suite("collect", |pair| {
        let mut graph = CollectGraph::new();
        let mut fuel = 2usize;
        if let Some(entries) = pair.input.get("graph").and_then(Value::as_array) {
            for entry in entries {
                let id = req_str(entry, "id")?.to_owned();
                let refs = string_list(entry, "refs")?;
                fuel += 1 + refs.len();
                graph.insert(id, refs);
            }
        }

        let timing = parse_collect_timing(&pair.input)?;
        let mut pack_dom_map: BTreeMap<String, Domain> = BTreeMap::new();
        if let Some(arr) = pair.input.get("packDomains").and_then(Value::as_array) {
            for entry in arr {
                pack_dom_map.insert(
                    req_str(entry, "pack")?.to_owned(),
                    parse_domain_str(req_str(entry, "domain")?),
                );
            }
        }

        let initial = parse_collect_state(
            pair.input
                .get("state")
                .ok_or_else(|| err_msg("collect.state", "missing `state`"))?,
        )?;

        let mut steps = Vec::new();
        if let Some(raw_steps) = pair.input.get("steps").and_then(Value::as_array) {
            for s in raw_steps {
                steps.push(parse_collect_step(s)?);
            }
        }

        let (final_state, verdicts) = replay_inputs(
            &SymbolicAuthScheme,
            timing,
            &|pid: &String| pack_dom_map.get(pid).cloned().unwrap_or(Domain::Public),
            &|node: &String| graph.refs_of(node),
            &|_| Vec::new(),
            fuel,
            initial,
            &steps,
        );

        let rendered_verdicts: Vec<Value> = verdicts
            .iter()
            .map(|v| match v {
                None => json!({ "accepted": true }),
                Some(why) => json!({ "accepted": false, "reason": why.as_str() }),
            })
            .collect();

        let rendered_packs: Vec<Value> = final_state
            .packs
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "members": p.members,
                    "born": p.born,
                    "tombstone": p.tombstone,
                })
            })
            .collect();

        let rendered_manifests: Vec<Value> = final_state
            .manifests
            .iter()
            .map(|m| {
                json!({
                    "domain": domain_str(&m.manifest.domain),
                    "compactorEpoch": m.manifest.compactor_epoch,
                    "seq": m.manifest.seq,
                    "objects": m.objects,
                    "createdAt": m.created_at,
                })
            })
            .collect();

        let resolvable = dedup_preserve_order(
            final_state
                .packs
                .iter()
                .filter(|p| p.tombstone.is_none())
                .flat_map(|p| p.members.clone())
                .collect(),
        );
        let readable = dedup_preserve_order(
            final_state
                .packs
                .iter()
                .flat_map(|p| p.members.clone())
                .collect(),
        );

        Ok(json!({
            "steps": rendered_verdicts,
            "now": final_state.store_now,
            "lease": final_state.lease,
            "packs": rendered_packs,
            "manifests": rendered_manifests,
            "walCount": final_state.wals.len(),
            "resolvable": resolvable,
            "readable": readable,
        }))
    });
    assert_eq!(count, 17);
}

#[test]
fn pr6_suite_list_matches_discovered_directories() {
    let root = vectors_root();
    let mut total = 0usize;
    for suite in PR6_SUITES {
        let pairs = match discover_vectors(&root, suite) {
            Ok(p) => p,
            Err(err) => panic!("suite `{suite}` discovery failed: {err}"),
        };
        total += pairs.len();
    }
    assert_eq!(total, 39);
}
