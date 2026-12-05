//! Conformance replay of all 13 PR 3 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `blake3`, `sha256`, `cbor`, `ident`, `gear`, `chunk`, `content`,
//! `shape`, `diff`, `merge`, `mergebase`, `blame`, and `refs`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_conformance::history_json::{
    outcome_name, parse_commits, parse_ref_record, render_ref_record, split_slash_path,
};
use terrane_conformance::tree_json::{
    parse_bytes_spec, parse_chunker_profile, parse_digest_value, parse_name, parse_node,
    render_digest, render_name, render_node, render_path, render_word_hex,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, load_program_table,
    vectors_root,
};
use terrane_core::algebra::{Change, MergePolicy, apply, diff, merge};
use terrane_core::base::{ContentRef, Kind};
use terrane_core::chunker::{ChunkerProfile, production_gear_table};
use terrane_core::content::{
    ContentError, ContentObject, HashFn, Manifest, ManifestCodec, read as content_read,
    read_range as content_read_range, store as content_store,
};
use terrane_core::history::{History, MergeBaseResult};
use terrane_core::ident::{
    blake3_xof, format_digest, hex_decode, hex_encode, object_id, parse_digest, sha256_hash,
};
use terrane_core::prolly::ProllyProfile;
use terrane_core::refs::{
    DEFAULT_RETIRE_DELAY_SECS, RefName, RefOutcome, RefRecord, RefWrite, check,
};
use terrane_core::tree::Node;

const PR3_SUITES: &[&str] = &[
    "blake3",
    "sha256",
    "cbor",
    "ident",
    "gear",
    "chunk",
    "content",
    "shape",
    "diff",
    "merge",
    "mergebase",
    "blame",
    "refs",
];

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

fn parse_encoding_input(j: &Value) -> Result<Vec<u8>, ConformanceError> {
    if let Some(hex_str) = j.get("hex").and_then(Value::as_str) {
        return hex_decode(hex_str)
            .map_err(|_| err_msg("input.hex", format!("not lowercase hex: {hex_str}")));
    }
    if let Some(text) = j.get("text").and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    Err(err_msg("input", "expected `hex` or `text` field"))
}

// ---------------------------------------------------------------------------
// 1. blake3 & 2. sha256
// ---------------------------------------------------------------------------

#[test]
fn vectors_blake3() {
    let count = run_suite("blake3", |pair| {
        let bytes = parse_encoding_input(&pair.input)?;
        let len_u64 = pair
            .input
            .get("length")
            .and_then(Value::as_u64)
            .unwrap_or(32);
        let len = usize::try_from(len_u64).map_err(|_| err_msg("blake3.length", "too large"))?;
        Ok(json!({ "hex": hex_encode(&blake3_xof(&bytes, len)) }))
    });
    assert!(count >= 9);
}

#[test]
fn vectors_sha256() {
    let count = run_suite("sha256", |pair| {
        let bytes = parse_encoding_input(&pair.input)?;
        Ok(json!({ "hex": hex_encode(&sha256_hash(&bytes)) }))
    });
    assert!(count >= 7);
}

// ---------------------------------------------------------------------------
// 3. cbor (u128-aware JSON input so 2^64 maps cleanly to `{"hex": null}`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawCborInput {
    value: Option<RawCborValue>,
    hex: Option<String>,
}

#[derive(Deserialize)]
struct RawCborValue {
    uint: Option<u128>,
    bytes: Option<String>,
    text: Option<String>,
    #[serde(rename = "textHex")]
    text_hex: Option<String>,
    array: Option<Vec<RawCborValue>>,
    map: Option<Vec<(u128, RawCborValue)>>,
}

fn raw_cbor_to_value(raw: RawCborValue) -> Result<Option<CborValue>, ConformanceError> {
    if let Some(uint) = raw.uint {
        return Ok(u64::try_from(uint).ok().map(CborValue::Uint));
    }
    if let Some(bytes) = raw.bytes {
        let decoded = hex_decode(&bytes)
            .map_err(|_| err_msg("cbor.bytes", format!("invalid hex: {bytes}")))?;
        return Ok(Some(CborValue::Bytes(decoded)));
    }
    if let Some(text) = raw.text {
        return Ok(Some(CborValue::Text(text.into_bytes())));
    }
    if let Some(text_hex) = raw.text_hex {
        let decoded = hex_decode(&text_hex)
            .map_err(|_| err_msg("cbor.textHex", format!("invalid hex: {text_hex}")))?;
        return Ok(Some(CborValue::Text(decoded)));
    }
    if let Some(array) = raw.array {
        let mut items = Vec::with_capacity(array.len());
        for item in array {
            let Some(v) = raw_cbor_to_value(item)? else {
                return Ok(None);
            };
            items.push(v);
        }
        return Ok(Some(CborValue::Array(items)));
    }
    if let Some(map) = raw.map {
        let mut entries = Vec::with_capacity(map.len());
        for (k, v) in map {
            let Ok(key_u64) = u64::try_from(k) else {
                return Ok(None);
            };
            let Some(val) = raw_cbor_to_value(v)? else {
                return Ok(None);
            };
            entries.push((key_u64, val));
        }
        return Ok(Some(CborValue::Map(entries)));
    }
    Err(err_msg("cbor.value", "empty CBOR value object"))
}

fn cbor_value_to_json(value: &CborValue) -> Value {
    match value {
        CborValue::Uint(n) => json!({ "uint": n }),
        CborValue::Bytes(b) => json!({ "bytes": hex_encode(b) }),
        CborValue::Text(b) => match std::str::from_utf8(b) {
            Ok(s) => json!({ "text": s }),
            Err(_) => json!({ "textHex": hex_encode(b) }),
        },
        CborValue::Array(items) => {
            json!({ "array": items.iter().map(cbor_value_to_json).collect::<Vec<_>>() })
        }
        CborValue::Map(entries) => {
            let rendered: Vec<Value> = entries
                .iter()
                .map(|(k, v)| json!([k, cbor_value_to_json(v)]))
                .collect();
            json!({ "map": rendered })
        }
    }
}

#[test]
fn vectors_cbor() {
    let count = run_suite("cbor", |pair| {
        let parsed: RawCborInput = serde_json::from_str(&pair.input_raw)
            .map_err(|err| err_msg("cbor", err.to_string()))?;
        if let Some(value) = parsed.value {
            return match raw_cbor_to_value(value)? {
                Some(v) if v.is_well_formed() => match cbor_encode(&v) {
                    Ok(bytes) => Ok(json!({ "hex": hex_encode(&bytes) })),
                    Err(_) => Ok(json!({ "hex": Value::Null })),
                },
                _ => Ok(json!({ "hex": Value::Null })),
            };
        }
        if let Some(hex) = parsed.hex {
            let bytes =
                hex_decode(&hex).map_err(|_| err_msg("cbor.hex", format!("invalid hex: {hex}")))?;
            return match cbor_decode(&bytes) {
                Ok(v) => Ok(json!({ "value": cbor_value_to_json(&v) })),
                Err(_) => Ok(json!({ "value": Value::Null })),
            };
        }
        Err(err_msg("cbor", "expected `value` or `hex`"))
    });
    assert!(count >= 10);
}

// ---------------------------------------------------------------------------
// 4. ident
// ---------------------------------------------------------------------------

fn parse_kind(s: &str) -> Result<Kind, ConformanceError> {
    match s {
        "chunk" => Ok(Kind::Chunk),
        "manifest" => Ok(Kind::Manifest),
        "node" => Ok(Kind::Node),
        "commit" => Ok(Kind::Commit),
        "pack" => Ok(Kind::Pack),
        "token" => Ok(Kind::Token),
        other => Err(err_msg("ident.kind", format!("unknown kind `{other}`"))),
    }
}

#[test]
fn vectors_ident() {
    let count = run_suite("ident", |pair| {
        if let Some(parse_str) = pair.input.get("parse").and_then(Value::as_str) {
            return match parse_digest(parse_str) {
                Ok(digest) => Ok(json!({ "hex": hex_encode(digest.as_bytes()) })),
                Err(_) => Ok(json!({ "hex": Value::Null })),
            };
        }

        let kind_str = pair
            .input
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("ident.kind", "missing `kind`"))?;
        let kind = parse_kind(kind_str)?;
        let bytes = parse_encoding_input(&pair.input)?;
        let digest = object_id(kind, &bytes);
        Ok(json!({
            "domain": kind.domain_str(),
            "id": format_digest(&digest),
        }))
    });
    assert!(count >= 10);
}

// ---------------------------------------------------------------------------
// 5. gear & 6. chunk
// ---------------------------------------------------------------------------

#[test]
fn vectors_gear() {
    let gear_table = production_gear_table();
    let profile = ChunkerProfile::production();

    let count = run_suite("gear", |pair| {
        let mut obj = serde_json::Map::new();

        if let Some(entries) = pair.input.get("entries").and_then(Value::as_array) {
            let mut words = Vec::with_capacity(entries.len());
            for entry in entries {
                let b = entry
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| err_msg("gear.entries", "entry must be 0..=255"))?;
                words.push(Value::String(render_word_hex(gear_table[usize::from(b)])));
            }
            obj.insert("words".to_owned(), Value::Array(words));
        }

        if let Some(desc) = pair.input.get("bytes") {
            let bytes = parse_bytes_spec(desc)?;
            let lengths = profile.chunk_lengths(&bytes);
            obj.insert("size".to_owned(), json!(bytes.len()));
            obj.insert("lengths".to_owned(), json!(lengths));
        }

        Ok(Value::Object(obj))
    });
    assert!(count >= 6);
}

#[test]
fn vectors_chunk() {
    let count = run_suite("chunk", |pair| {
        let profile = parse_chunker_profile(
            pair.input
                .get("profile")
                .ok_or_else(|| err_msg("chunk.profile", "missing `profile`"))?,
        )?;
        let bytes = parse_bytes_spec(
            pair.input
                .get("bytes")
                .ok_or_else(|| err_msg("chunk.bytes", "missing `bytes`"))?,
        )?;
        let lengths = profile.chunk_lengths(&bytes);
        Ok(json!({
            "size": bytes.len(),
            "lengths": lengths,
        }))
    });
    assert!(count >= 9);
}

// ---------------------------------------------------------------------------
// 7. content (symbolic hash + BE8 stand-in codec matching Reference/Content.lean)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SymbolicDigest(Vec<u8>);

struct SymbolicHash;

impl HashFn for SymbolicHash {
    type Digest = SymbolicDigest;

    fn hash(&self, kind: Kind, bytes: &[u8]) -> SymbolicDigest {
        let tag = match kind {
            Kind::Chunk => 0u8,
            Kind::Manifest => 1u8,
            Kind::Node => 2u8,
            Kind::Commit => 3u8,
            Kind::Pack => 4u8,
            Kind::Token => 5u8,
        };
        let mut out = Vec::with_capacity(1 + bytes.len());
        out.push(tag);
        out.extend_from_slice(bytes);
        SymbolicDigest(out)
    }
}

struct Be8ManifestCodec;

impl ManifestCodec<SymbolicDigest> for Be8ManifestCodec {
    fn encode(&self, manifest: &Manifest<SymbolicDigest>) -> Result<Vec<u8>, ContentError> {
        let mut out = Vec::new();
        out.extend_from_slice(&manifest.size.to_be_bytes());
        for (id, len) in &manifest.chunks {
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&(id.0.len() as u64).to_be_bytes());
            out.extend_from_slice(&id.0);
        }
        Ok(out)
    }

    fn decode(&self, bytes: &[u8]) -> Result<Manifest<SymbolicDigest>, ContentError> {
        if bytes.len() < 8 {
            return Err(ContentError::InvalidManifestEncoding);
        }
        let size = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let mut rest = &bytes[8..];
        let mut chunks = Vec::new();
        while !rest.is_empty() {
            if rest.len() < 16 {
                return Err(ContentError::InvalidManifestEncoding);
            }
            let length = u64::from_be_bytes([
                rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
            ]);
            let id_len_u64 = u64::from_be_bytes([
                rest[8], rest[9], rest[10], rest[11], rest[12], rest[13], rest[14], rest[15],
            ]);
            let id_len =
                usize::try_from(id_len_u64).map_err(|_| ContentError::InvalidManifestEncoding)?;
            rest = &rest[16..];
            if rest.len() < id_len {
                return Err(ContentError::InvalidManifestEncoding);
            }
            chunks.push((SymbolicDigest(rest[..id_len].to_vec()), length));
            rest = &rest[id_len..];
        }
        Ok(Manifest { size, chunks })
    }
}

fn symbolic_id_json(id: &SymbolicDigest) -> Value {
    match id.0.split_first() {
        Some((0, body)) => Value::String(format!("chunk:{}", hex_encode(body))),
        Some((1, body)) => match Be8ManifestCodec.decode(body) {
            Ok(m) => {
                let chunks: Vec<Value> = m
                    .chunks
                    .iter()
                    .map(|(cid, len)| json!([symbolic_id_json(cid), len]))
                    .collect();
                json!({ "manifest": { "size": m.size, "chunks": chunks } })
            }
            Err(_) => Value::String(format!("manifest:{}", hex_encode(body))),
        },
        _ => Value::String(format!("other:{}", hex_encode(&id.0))),
    }
}

fn split_pieces<'a>(mut bytes: &'a [u8], lengths: &[usize]) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(lengths.len() + 1);
    for &n in lengths {
        let cut = n.min(bytes.len());
        out.push(&bytes[..cut]);
        bytes = &bytes[cut..];
    }
    out.push(bytes);
    out
}

#[test]
fn vectors_content() {
    let count = run_suite("content", |pair| {
        let profile = parse_chunker_profile(
            pair.input
                .get("profile")
                .ok_or_else(|| err_msg("content.profile", "missing `profile`"))?,
        )?;
        let bytes = parse_bytes_spec(
            pair.input
                .get("bytes")
                .ok_or_else(|| err_msg("content.bytes", "missing `bytes`"))?,
        )?;

        let (content_ref, mut objects) =
            if let Some(split_arr) = pair.input.get("split").and_then(Value::as_array) {
                let mut lens = Vec::with_capacity(split_arr.len());
                for item in split_arr {
                    let n = item
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or_else(|| err_msg("content.split", "invalid length"))?;
                    lens.push(n);
                }
                let pieces = split_pieces(&bytes, &lens);
                let manifest = Manifest::of(&SymbolicHash, &pieces)
                    .map_err(|e| err_msg("content.split", e.to_string()))?;
                let manifest_bytes = Be8ManifestCodec
                    .encode(&manifest)
                    .map_err(|e| err_msg("content.split", e.to_string()))?;
                let manifest_obj = ContentObject::of(&SymbolicHash, Kind::Manifest, manifest_bytes);
                let content_ref = ContentRef::Chunked(manifest_obj.id.clone());
                let mut objs = Vec::with_capacity(pieces.len() + 1);
                objs.push(manifest_obj);
                for p in pieces {
                    objs.push(ContentObject::of(&SymbolicHash, Kind::Chunk, p.to_vec()));
                }
                (content_ref, objs)
            } else {
                content_store(&profile, &SymbolicHash, &Be8ManifestCodec, &bytes)
                    .map_err(|e| err_msg("content.store", e.to_string()))?
            };

        if let Some(tamper) = pair.input.get("tamper") {
            let idx = tamper
                .get("object")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| err_msg("content.tamper.object", "missing index"))?;
            let new_body = parse_bytes_spec(
                tamper
                    .get("bytes")
                    .ok_or_else(|| err_msg("content.tamper.bytes", "missing `bytes`"))?,
            )?;
            let Some(slot) = objects.get_mut(idx) else {
                return Err(err_msg("content.tamper", "no such object"));
            };
            slot.body = new_body;
        }

        let fetch = |id: &SymbolicDigest| -> Option<Vec<u8>> {
            objects.iter().find(|o| o.id == *id).map(|o| o.body.clone())
        };

        let read_val = match content_read(
            &profile,
            &SymbolicHash,
            &Be8ManifestCodec,
            fetch,
            &content_ref,
        ) {
            Ok(b) => Value::String(hex_encode(&b)),
            Err(_) => Value::Null,
        };

        let ref_json = match &content_ref {
            ContentRef::Inline(id) => json!({ "inline": symbolic_id_json(id) }),
            ContentRef::Chunked(id) => json!({ "chunked": symbolic_id_json(id) }),
        };
        let objects_json: Vec<Value> = objects
            .iter()
            .map(|o| {
                json!({
                    "kind": if o.kind == Kind::Manifest { "manifest" } else { "chunk" },
                    "id": symbolic_id_json(&o.id),
                    "length": o.body.len(),
                })
            })
            .collect();

        let mut out = serde_json::Map::new();
        out.insert("ref".to_owned(), ref_json);
        out.insert("objects".to_owned(), Value::Array(objects_json));
        out.insert("read".to_owned(), read_val);

        if let Some(range) = pair.input.get("range") {
            let offset = range
                .get("offset")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("content.range.offset", "missing `offset`"))?;
            let length = range
                .get("length")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("content.range.length", "missing `length`"))?;
            let range_val = match content_read_range(
                &profile,
                &SymbolicHash,
                &Be8ManifestCodec,
                fetch,
                &content_ref,
                offset,
                length,
            ) {
                Ok(b) => Value::String(hex_encode(&b)),
                Err(_) => Value::Null,
            };
            out.insert("range".to_owned(), range_val);
        }

        Ok(Value::Object(out))
    });
    assert!(count >= 8);
}

// ---------------------------------------------------------------------------
// 8. shape, 9. diff, 10. merge
// ---------------------------------------------------------------------------

#[test]
fn vectors_shape() {
    let count = run_suite("shape", |pair| {
        let limit = usize::try_from(
            pair.input
                .get("limit")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("shape.limit", "missing `limit`"))?,
        )
        .map_err(|_| err_msg("shape.limit", "limit exceeds usize"))?;
        let natural_levels = usize::try_from(
            pair.input
                .get("naturalLevels")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("shape.naturalLevels", "missing `naturalLevels`"))?,
        )
        .map_err(|_| err_msg("shape.naturalLevels", "naturalLevels exceeds usize"))?;
        let raw_items = pair
            .input
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("shape.items", "missing `items`"))?;

        let mut names = Vec::with_capacity(raw_items.len());
        let mut flags_map: BTreeMap<Vec<u8>, Vec<bool>> = BTreeMap::new();
        for item in raw_items {
            let name = parse_name(
                item.get("name")
                    .ok_or_else(|| err_msg("shape.items[].name", "missing `name`"))?,
            )?;
            let flags_arr = item
                .get("boundary")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("shape.items[].boundary", "missing `boundary`"))?;
            let mut flags = Vec::with_capacity(flags_arr.len());
            for f in flags_arr {
                flags.push(
                    f.as_bool()
                        .ok_or_else(|| err_msg("shape.items[].boundary[]", "expected bool"))?,
                );
            }
            flags_map.entry(name.clone()).or_insert(flags);
            names.push(name);
        }

        let dir_check: Node = Node::Dir(
            names
                .iter()
                .map(|n| (n.clone(), Node::empty_dir()))
                .collect(),
        );
        if !dir_check.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "items" }));
        }

        let profile = ProllyProfile::new(limit, natural_levels, |level, name| {
            flags_map
                .get(name)
                .and_then(|v| v.get(level))
                .copied()
                .unwrap_or(false)
        })
        .map_err(|e| err_msg("shape.profile", e.to_string()))?;

        let levels = profile.build(names);
        let levels_json: Vec<Value> = levels
            .iter()
            .map(|level| {
                Value::Array(
                    level
                        .iter()
                        .map(|node| Value::Array(node.iter().map(|n| render_name(n)).collect()))
                        .collect(),
                )
            })
            .collect();
        Ok(json!({ "levels": levels_json }))
    });
    assert!(count >= 10);
}

fn render_change(change: &Change) -> Value {
    match change {
        Change::Added { path, node } => json!({
            "op": "added",
            "path": render_path(path),
            "node": render_node(node),
        }),
        Change::Removed { path } => json!({
            "op": "removed",
            "path": render_path(path),
        }),
        Change::Changed { path, node } => json!({
            "op": "changed",
            "path": render_path(path),
            "node": render_node(node),
        }),
    }
}

#[test]
fn vectors_diff() {
    let count = run_suite("diff", |pair| {
        let old = parse_node(
            pair.input
                .get("old")
                .ok_or_else(|| err_msg("diff.old", "missing `old`"))?,
        )?;
        let new = parse_node(
            pair.input
                .get("new")
                .ok_or_else(|| err_msg("diff.new", "missing `new`"))?,
        )?;

        if !old.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "old" }));
        }
        if !new.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "new" }));
        }

        let changes = diff(&old, &new);
        // Verify the round-trip theorem `apply(old, diff(old, new)) == Some(new)`.
        assert_eq!(apply(&old, &changes), Some(new));

        Ok(json!({
            "changes": changes.iter().map(render_change).collect::<Vec<_>>(),
        }))
    });
    assert!(count >= 10);
}

#[test]
fn vectors_merge() {
    let count = run_suite("merge", |pair| {
        let policy_str = pair
            .input
            .get("policy")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("merge.policy", "missing `policy`"))?;
        let policy = match policy_str {
            "ours" => MergePolicy::Ours,
            "theirs" => MergePolicy::Theirs,
            "fail" => MergePolicy::Fail,
            other => return Err(err_msg("merge.policy", format!("unknown policy `{other}`"))),
        };

        let base = parse_node(
            pair.input
                .get("base")
                .ok_or_else(|| err_msg("merge.base", "missing `base`"))?,
        )?;
        let ours = parse_node(
            pair.input
                .get("ours")
                .ok_or_else(|| err_msg("merge.ours", "missing `ours`"))?,
        )?;
        let theirs = parse_node(
            pair.input
                .get("theirs")
                .ok_or_else(|| err_msg("merge.theirs", "missing `theirs`"))?,
        )?;

        if !base.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "base" }));
        }
        if !ours.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "ours" }));
        }
        if !theirs.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "theirs" }));
        }

        match merge(policy, &base, &ours, &theirs) {
            Ok(tree) => {
                assert!(tree.is_canonical());
                Ok(json!({ "tree": render_node(&tree) }))
            }
            Err(paths) => Ok(json!({
                "conflicts": paths.iter().map(|p| render_path(p)).collect::<Vec<_>>(),
            })),
        }
    });
    assert!(count >= 10);
}

// ---------------------------------------------------------------------------
// 11. mergebase & 12. blame
// ---------------------------------------------------------------------------

#[test]
fn vectors_mergebase() {
    let root = vectors_root();
    let pairs = match discover_vectors(&root, "mergebase") {
        Ok(pairs) => pairs,
        Err(err) => panic!("failed to discover mergebase vectors: {err}"),
    };
    assert!(pairs.len() >= 9);

    for pair in &pairs {
        let commits = match parse_commits(&pair.input, |_| Ok(())) {
            Ok(c) => c,
            Err(err) => panic!("mergebase/{}: {err}", pair.name),
        };
        let ours = match pair
            .input
            .get("ours")
            .ok_or_else(|| err_msg("mergebase.ours", "missing"))
            .and_then(parse_digest_value)
        {
            Ok(d) => d,
            Err(err) => panic!("mergebase/{}: {err}", pair.name),
        };
        let theirs = match pair
            .input
            .get("theirs")
            .ok_or_else(|| err_msg("mergebase.theirs", "missing"))
            .and_then(parse_digest_value)
        {
            Ok(d) => d,
            Err(err) => panic!("mergebase/{}: {err}", pair.name),
        };

        let actual = match History::build(commits) {
            Err(bad_id) => json!({ "error": "commit", "id": render_digest(&bad_id) }),
            Ok(history) => {
                assert!(history.contains(&ours) && history.contains(&theirs));
                let fast_forward = history.descends(&ours, &theirs);
                match history.merge_base(&ours, &theirs) {
                    MergeBaseResult::Unique(base) => json!({
                        "result": "base",
                        "base": render_digest(&base),
                        "fastForward": fast_forward,
                    }),
                    MergeBaseResult::None => json!({
                        "result": "none",
                        "fastForward": fast_forward,
                    }),
                    MergeBaseResult::Ambiguous(bases) => json!({
                        "result": "ambiguous",
                        "bases": bases.iter().map(render_digest).collect::<Vec<_>>(),
                        "fastForward": fast_forward,
                    }),
                }
            }
        };

        // Compare `bases` as a set (checking no duplicates) if ambiguous.
        if actual.get("result").and_then(Value::as_str) == Some("ambiguous")
            && pair.expected.get("result").and_then(Value::as_str) == Some("ambiguous")
        {
            assert_eq!(actual.get("fastForward"), pair.expected.get("fastForward"));
            let actual_bases: Vec<&str> = actual
                .get("bases")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let expected_bases: Vec<&str> = pair
                .expected
                .get("bases")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual_set: BTreeSet<&str> = actual_bases.iter().copied().collect();
            let expected_set: BTreeSet<&str> = expected_bases.iter().copied().collect();
            assert_eq!(actual_bases.len(), actual_set.len());
            assert_eq!(actual_set, expected_set);
        } else if let Err(err) = assert_json_eq("mergebase", &pair.name, &actual, &pair.expected) {
            panic!("{err}");
        }
    }
}

#[test]
fn vectors_blame() {
    let count = run_suite("blame", |pair| {
        let commits = parse_commits(&pair.input, |item| {
            let entries = item
                .get("tree")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("blame.tree", "missing `tree`"))?;
            let mut map = Vec::with_capacity(entries.len());
            for entry in entries {
                let path = entry
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("blame.tree[].path", "missing `path`"))?;
                let val = entry
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("blame.tree[].value", "missing `value`"))?;
                map.push((split_slash_path(path), val.to_owned()));
            }
            Ok(map)
        })?;
        let head = parse_digest_value(
            pair.input
                .get("head")
                .ok_or_else(|| err_msg("blame.head", "missing `head`"))?,
        )?;
        let path_str = pair
            .input
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("blame.path", "missing `path`"))?;
        let path = split_slash_path(path_str);

        match History::build(commits) {
            Err(bad_id) => Ok(json!({ "error": "commit", "id": render_digest(&bad_id) })),
            Ok(history) => {
                let found = history.blame(
                    |tree, p| {
                        tree.iter()
                            .find(|(k, _)| k.as_slice() == p)
                            .map(|(_, v)| v.clone())
                    },
                    &head,
                    &path,
                );
                match found {
                    None => Ok(json!({ "absent": true })),
                    Some(blame) => Ok(json!({
                        "introduced": render_digest(&blame.introduced),
                        "carriedBy": blame.carried_by.iter().map(render_digest).collect::<Vec<_>>(),
                    })),
                }
            }
        }
    });
    assert!(count >= 8);
}

// ---------------------------------------------------------------------------
// 13. refs
// ---------------------------------------------------------------------------

#[test]
fn vectors_refs() {
    let count = run_suite("refs", |pair| {
        let delay = pair
            .input
            .get("delay")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_RETIRE_DELAY_SECS);
        let raw_refs = pair
            .input
            .get("refs")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("refs.refs", "missing `refs`"))?;
        let raw_writes = pair
            .input
            .get("writes")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("refs.writes", "missing `writes`"))?;

        let mut store: BTreeMap<RefName, RefRecord> = BTreeMap::new();
        let mut mention_order: Vec<RefName> = Vec::new();
        let mut seen: BTreeSet<RefName> = BTreeSet::new();

        for item in raw_refs {
            let name_str = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("refs.refs[].name", "missing `name`"))?;
            let name = RefName::parse(name_str).map_err(|_| {
                err_msg("refs.refs[].name", format!("invalid ref name: {name_str}"))
            })?;
            let record = parse_ref_record(
                item.get("record")
                    .ok_or_else(|| err_msg("refs.refs[].record", "missing `record`"))?,
            )?;
            if seen.insert(name.clone()) {
                mention_order.push(name.clone());
            }
            store.entry(name).or_insert(record);
        }

        let mut outcomes = Vec::with_capacity(raw_writes.len());
        for item in raw_writes {
            let name_str = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("refs.writes[].name", "missing `name`"))?;
            let expected = match item.get("expected") {
                None | Some(Value::Null) => None,
                Some(v) => Some(parse_ref_record(v)?),
            };
            let new = parse_ref_record(
                item.get("new")
                    .ok_or_else(|| err_msg("refs.writes[].new", "missing `new`"))?,
            )?;
            let fence = item.get("fence").and_then(Value::as_u64);
            let descends = item
                .get("descends")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let now = item.get("now").and_then(Value::as_u64).unwrap_or(0);

            match RefName::parse(name_str) {
                Err(_) => {
                    outcomes.push(Value::String(outcome_name(RefOutcome::BadName).to_owned()))
                }
                Ok(name) => {
                    if seen.insert(name.clone()) {
                        mention_order.push(name.clone());
                    }
                    let write = RefWrite {
                        name: name.clone(),
                        expected,
                        new: new.clone(),
                        fence,
                        descends,
                        now,
                    };
                    let outcome = check(delay, store.get(&name), &write);
                    if outcome == RefOutcome::Written {
                        store.insert(name, new);
                    }
                    outcomes.push(Value::String(outcome_name(outcome).to_owned()));
                }
            }
        }

        let mut rendered_refs = Vec::new();
        for name in mention_order {
            if let Some(record) = store.get(&name) {
                rendered_refs.push(json!({
                    "name": name.render(),
                    "record": render_ref_record(record),
                }));
            }
        }

        Ok(json!({
            "outcomes": outcomes,
            "refs": rendered_refs,
        }))
    });
    assert!(count >= 14);
}

// ---------------------------------------------------------------------------
// Program table registration check
// ---------------------------------------------------------------------------

#[test]
fn program_table_lists_all_pr3_suites() {
    let root = vectors_root();
    let table = match load_program_table(&root) {
        Ok(table) => table,
        Err(err) => panic!("failed to load program table: {err}"),
    };
    let commands: BTreeSet<&str> = table.commands.iter().map(String::as_str).collect();
    for suite in PR3_SUITES {
        assert!(
            commands.contains(suite),
            "PR 3 suite `{suite}` missing from vectors/programs/table.expected.json"
        );
    }
}
