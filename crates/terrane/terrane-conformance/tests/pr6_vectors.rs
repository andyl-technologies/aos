//! Conformance replay of all 4 PR 6 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `store`, `tiers`, `publish`, and `collect`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use terrane_conformance::tree_json::{parse_bytes_spec, render_content_ref, render_digest};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::Kind;
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_format::manifest::store_file;
use terrane_gc::{
    CollectState, Event as CollectEvent, Input as CollectInput, MarkSnapshot,
    ObjectGraph as CollectGraph, PackRecord, RefState, Timing, WriterSession, readable_objects,
    replay, resolvable_objects,
};
use terrane_publish::{
    Effect as PublishEffect, ObjectGraph as PublishGraph, PublishState, procedure, residue,
    run as run_publish,
};
use terrane_tiers::{
    DigestHash, PlainHash, Tier, TierState, read as read_tier, read_fill, write as write_tier,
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
        // Preserve Lean `List.lookup` first-entry semantics if duplicates ever appear.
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

fn dedup_preserve_order(items: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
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

        let initial: TierState<(), ()> = TierState {
            caches,
            home,
            refs: BTreeMap::new(),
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

        Err(err_msg("tiers.op", "expected `read` or `write`"))
    });
    assert_eq!(count, 8);
}

// ---------------------------------------------------------------------------
// 3. publish (`Reference.Storage.Publish`)
// ---------------------------------------------------------------------------

fn render_publish_effect(effect: &PublishEffect<String, String>) -> Value {
    match effect {
        PublishEffect::PutPack(members) => json!({
            "op": "putPack",
            "members": members,
        }),
        PublishEffect::PutIndex(members) => json!({
            "op": "putIndex",
            "members": members,
        }),
        PublishEffect::SwapRef { r, expect, commit } => json!({
            "op": "swapRef",
            "ref": r,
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

        let effects = procedure(
            |o| data_ids.contains(o),
            |o| present_set.contains(o),
            &objects,
            ref_name.clone(),
            expect.clone(),
            commit,
        );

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
        let initial = PublishState {
            packs: stored.clone(),
            indexes: stored,
            refs,
        };

        let final_state = run_publish(&graph, &initial, &effects[..performed]);
        let head = final_state.refs.get(&ref_name).cloned();
        let reached = match &head {
            Some(c) => graph.closure_bfs(std::slice::from_ref(c)),
            None => BTreeSet::new(),
        };
        let leftover = residue(&final_state, &reached);

        Ok(json!({
            "effects": effects.iter().map(render_publish_effect).collect::<Vec<_>>(),
            "performed": performed,
            "packs": final_state.packs,
            "indexes": final_state.indexes,
            "head": head,
            "residue": leftover,
        }))
    });
    assert_eq!(count, 7);
}

// ---------------------------------------------------------------------------
// 4. collect (`Reference.Storage.Collect`)
// ---------------------------------------------------------------------------

fn parse_collect_timing(value: &Value) -> Result<Timing, ConformanceError> {
    let Some(t) = value.get("timing") else {
        return Ok(Timing::standard());
    };
    Ok(Timing {
        window: req_u64(t, "window")?,
        grace: req_u64(t, "grace")?,
        delay: req_u64(t, "delay")?,
        skew: req_u64(t, "skew")?,
        list_lag: req_u64(t, "listLag")?,
    })
}

fn parse_collect_state(
    value: &Value,
) -> Result<CollectState<String, String, String, String>, ConformanceError> {
    let mut packs = Vec::new();
    if let Some(raw_packs) = value.get("packs").and_then(Value::as_array) {
        for p in raw_packs {
            packs.push(PackRecord {
                id: req_str(p, "id")?.to_owned(),
                members: string_list(p, "members")?,
                born: req_u64(p, "born")?,
                tombstone: opt_u64(p, "tombstone"),
            });
        }
    }

    let mut refs = Vec::new();
    if let Some(raw_refs) = value.get("refs").and_then(Value::as_array) {
        for r in raw_refs {
            let mut retired = Vec::new();
            if let Some(raw_ret) = r.get("retired").and_then(Value::as_array) {
                for entry in raw_ret {
                    retired.push((req_str(entry, "commit")?.to_owned(), req_u64(entry, "at")?));
                }
            }
            refs.push(RefState {
                name: req_str(r, "name")?.to_owned(),
                created: req_u64(r, "created")?,
                head: opt_str(r, "head"),
                retired,
            });
        }
    }

    let mut writers = BTreeMap::new();
    if let Some(raw_writers) = value.get("writers").and_then(Value::as_array) {
        for w in raw_writers {
            let id = req_str(w, "id")?.to_owned();
            writers.insert(
                id,
                WriterSession {
                    first: req_u64(w, "first")?,
                    known: string_list(w, "known")?,
                    seen: string_list(w, "seen")?,
                },
            );
        }
    }

    let mark = match value.get("mark") {
        Some(m) if m.is_object() => Some(MarkSnapshot {
            taken: req_u64(m, "taken")?,
            live: string_list(m, "live")?,
        }),
        _ => None,
    };

    Ok(CollectState {
        packs,
        refs,
        writers,
        lease: opt_u64(value, "lease").unwrap_or(0),
        mark,
        now: req_u64(value, "now")?,
    })
}

fn parse_collect_step(
    step: &Value,
) -> Result<CollectInput<String, String, String, String>, ConformanceError> {
    let op = req_str(step, "op")?;
    match op {
        "has" => Ok(CollectInput::Event(CollectEvent::Has {
            writer: req_str(step, "writer")?.to_owned(),
            object: req_str(step, "object")?.to_owned(),
        })),
        "read" => Ok(CollectInput::ReadRef {
            writer: req_str(step, "writer")?.to_owned(),
            ref_name: req_str(step, "ref")?.to_owned(),
        }),
        "upload" => Ok(CollectInput::Event(CollectEvent::Upload {
            writer: req_str(step, "writer")?.to_owned(),
            pack: req_str(step, "pack")?.to_owned(),
            members: string_list(step, "members")?,
        })),
        "commit" => Ok(CollectInput::Event(CollectEvent::Commit {
            writer: req_str(step, "writer")?.to_owned(),
            ref_name: req_str(step, "ref")?.to_owned(),
            expect: opt_str(step, "expect"),
            commit: req_str(step, "commit")?.to_owned(),
            descends: step
                .get("descends")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })),
        "abandon" => Ok(CollectInput::Event(CollectEvent::Abandon {
            writer: req_str(step, "writer")?.to_owned(),
        })),
        "unref" => Ok(CollectInput::Event(CollectEvent::Unref {
            ref_name: req_str(step, "ref")?.to_owned(),
        })),
        "mark" => {
            let epoch = req_u64(step, "epoch")?;
            if step.get("live").and_then(Value::as_array).is_some() {
                Ok(CollectInput::Event(CollectEvent::Mark {
                    epoch,
                    live: string_list(step, "live")?,
                }))
            } else {
                Ok(CollectInput::MarkAll { epoch })
            }
        }
        "tombstone" => Ok(CollectInput::Event(CollectEvent::Tombstone {
            epoch: req_u64(step, "epoch")?,
            pack: req_str(step, "pack")?.to_owned(),
        })),
        "restore" => Ok(CollectInput::Event(CollectEvent::Restore {
            epoch: req_u64(step, "epoch")?,
            pack: req_str(step, "pack")?.to_owned(),
        })),
        "delete" => Ok(CollectInput::Event(CollectEvent::Delete {
            epoch: req_u64(step, "epoch")?,
            pack: req_str(step, "pack")?.to_owned(),
        })),
        "compact" => Ok(CollectInput::Event(CollectEvent::Compact {
            epoch: req_u64(step, "epoch")?,
            pack: req_str(step, "pack")?.to_owned(),
            members: string_list(step, "members")?,
        })),
        "takeover" => Ok(CollectInput::Event(CollectEvent::Takeover)),
        "tick" => Ok(CollectInput::Event(CollectEvent::Tick {
            elapsed: req_u64(step, "elapsed")?,
        })),
        other => Err(err_msg("collect.step", format!("unknown step `{other}`"))),
    }
}

#[test]
fn vectors_collect() {
    let count = run_suite("collect", |pair| {
        let mut graph = CollectGraph::new();
        if let Some(entries) = pair.input.get("graph").and_then(Value::as_array) {
            for entry in entries {
                let id = req_str(entry, "id")?.to_owned();
                let refs = string_list(entry, "refs")?;
                graph.insert(id, refs);
            }
        }

        let timing = parse_collect_timing(&pair.input)?;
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

        let (verdicts, final_state) = replay(&timing, &graph, &initial, &steps);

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

        let rendered_refs: Vec<Value> = final_state
            .refs
            .iter()
            .map(|r| {
                let retired: Vec<Value> = r
                    .retired
                    .iter()
                    .map(|(commit, at)| json!({ "commit": commit, "at": at }))
                    .collect();
                json!({
                    "name": r.name,
                    "created": r.created,
                    "head": r.head,
                    "retired": retired,
                })
            })
            .collect();

        Ok(json!({
            "steps": rendered_verdicts,
            "now": final_state.now,
            "lease": final_state.lease,
            "packs": rendered_packs,
            "refs": rendered_refs,
            "resolvable": resolvable_objects(&final_state.packs),
            "readable": readable_objects(&final_state.packs),
        }))
    });
    assert_eq!(count, 16);
}

#[test]
fn pr6_covers_all_four_suites() {
    let root = vectors_root();
    let mut total = 0usize;
    for suite in PR6_SUITES {
        let pairs = match discover_vectors(&root, suite) {
            Ok(p) => p,
            Err(err) => panic!("discover `{suite}`: {err}"),
        };
        assert!(!pairs.is_empty(), "suite `{suite}` must have vectors");
        total += pairs.len();
    }
    assert_eq!(total, 36);
}
