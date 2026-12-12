//! Conformance replay of all 13 PR 3 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `blake3`, `sha256`, `cbor`, `ident`, `gear`, `chunk`, `content`,
//! `shape`, `diff`, `merge`, `mergebase`, `blame`, and `refs`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};
use terrane_authz::{AuthzError, Preimage, TokenSignatureScheme};
use terrane_catalog::{
    EntryKind, FreshnessMode, GENESIS_HASH, RecallEntry, RecallSet, RecallTarget, RefBinding,
    RouterEnv, ScopedLabel, Selector, Snapshot, Tier, TrustScope, Variant, active_heads,
    canonicalize_recalls, is_recalled, pick_best_variant, pick_earliest_variant,
    resolve_branch_with_variants, resolve_tag_with_variants,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_conformance::history_json::{parse_commits, split_slash_path};
use terrane_conformance::tree_json::{
    parse_bytes_spec, parse_chunker_profile, parse_digest_value, parse_name, parse_node,
    render_digest, render_name, render_node, render_path, render_word_hex,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, load_program_table,
    vectors_root,
};
use terrane_core::algebra::{Change, MergePolicy, apply, diff, merge};
use terrane_core::base::{ContentRef, Digest, Kind};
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
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::FormatError;
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;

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

struct AlwaysAcceptSigScheme(Vec<u8>);

impl SignatureScheme for AlwaysAcceptSigScheme {
    fn sign(&self, _key: &[u8], _msg: &[u8]) -> Result<Vec<u8>, FormatError> {
        Ok(vec![0x01; 64])
    }

    fn verify(&self, _public_key: &[u8], _msg: &[u8], _sig: &[u8]) -> bool {
        true
    }

    fn public_key(&self, _key: &[u8]) -> Result<Vec<u8>, FormatError> {
        Ok(self.0.clone())
    }
}

struct AlwaysAcceptAuthScheme;

impl TokenSignatureScheme for AlwaysAcceptAuthScheme {
    fn verify(&self, _pk: &[u8], _msg: &[u8], _sig: &[u8]) -> bool {
        true
    }

    fn encode(&self, _preimage: Preimage<'_>) -> Result<Vec<u8>, AuthzError> {
        Ok(Vec::new())
    }
}

fn parse_ref_op_json(v: &Value) -> Result<RefOp, ConformanceError> {
    let supersedes: Vec<Digest> = match v.get("supersedes").and_then(Value::as_array) {
        Some(arr) => arr
            .iter()
            .map(parse_digest_value)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let kind = v
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("refs.op.kind", "missing `kind`"))?;
    match kind {
        "advance" => {
            let target = parse_digest_value(
                v.get("target")
                    .ok_or_else(|| err_msg("refs.op.target", "missing `target`"))?,
            )?;
            Ok(RefOp::Advance {
                commit_id: target,
                parents: supersedes,
            })
        }
        "delete" => Ok(RefOp::Delete { supersedes }),
        other => Err(err_msg(
            "refs.op.kind",
            format!("unknown RefOp kind: {other}"),
        )),
    }
}

fn render_ref_op_json(op: &RefOp) -> Value {
    match op {
        RefOp::Advance { commit_id, parents } => json!({
            "kind": "advance",
            "target": render_digest(commit_id),
            "supersedes": parents.iter().map(render_digest).collect::<Vec<_>>(),
        }),
        RefOp::Delete { supersedes } => json!({
            "kind": "delete",
            "supersedes": supersedes.iter().map(render_digest).collect::<Vec<_>>(),
        }),
    }
}

fn ref_space_str(space: RefSpace) -> &'static str {
    match space {
        RefSpace::Heads => "heads",
        RefSpace::Tags => "tags",
        RefSpace::Jobs => "jobs",
    }
}

fn ref_op_target(op: &RefOp) -> Option<Digest> {
    match op {
        RefOp::Advance { commit_id, .. } => Some(*commit_id),
        RefOp::Delete { .. } => None,
    }
}

fn parse_origin_labels(v: &Value, field: &str) -> Result<Vec<ScopedLabel>, ConformanceError> {
    let Some(arr) = v.get(field).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let k = item
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg(field, "missing label `key`"))?;
        let val = item
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg(field, "missing label `value`"))?;
        out.push(ScopedLabel {
            scope: TrustScope::Origin,
            key: k.as_bytes().to_vec(),
            value: val.as_bytes().to_vec(),
        });
    }
    Ok(out)
}

#[test]
fn vectors_refs() {
    let count = run_suite("refs", |pair| {
        if let Some(op_json) = pair.input.get("encodeOp") {
            let op = parse_ref_op_json(op_json)?;
            let encoded = encode_ref_op(&op).unwrap_or_default();
            let hex_out = if decode_ref_op(&encoded).ok().as_ref() == Some(&op) {
                Value::String(hex_encode(&encoded))
            } else {
                Value::Null
            };
            return Ok(json!({ "hex": hex_out }));
        }

        if let Some(hex_str) = pair.input.get("decodeOp").and_then(Value::as_str) {
            let bytes = hex_decode(hex_str)
                .map_err(|_| err_msg("refs.decodeOp", format!("bad hex: {hex_str}")))?;
            let out = match decode_ref_op(&bytes) {
                Ok(op) => render_ref_op_json(&op),
                Err(_) => Value::Null,
            };
            return Ok(json!({ "op": out }));
        }

        let name_str = pair
            .input
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("refs.name", "missing `name`"))?;
        let ops_json = pair
            .input
            .get("ops")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("refs.ops", "missing `ops`"))?;

        let mut anc_table: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
        if let Some(anc_arr) = pair.input.get("ancestors").and_then(Value::as_array) {
            for item in anc_arr {
                let commit = parse_digest_value(
                    item.get("commit")
                        .ok_or_else(|| err_msg("refs.ancestors.commit", "missing `commit`"))?,
                )?;
                let ancs = item
                    .get("ancestors")
                    .and_then(Value::as_array)
                    .ok_or_else(|| err_msg("refs.ancestors.ancestors", "missing `ancestors`"))?
                    .iter()
                    .map(parse_digest_value)
                    .collect::<Result<Vec<_>, _>>()?;
                anc_table.insert(commit, ancs);
            }
        }
        let ancestors_of = |d: &Digest| anc_table.get(d).cloned().unwrap_or_default();

        let recalled_entries: Vec<RecallEntry> =
            match pair.input.get("recalled").and_then(Value::as_array) {
                Some(arr) => arr
                    .iter()
                    .map(|v| {
                        let d = parse_digest_value(v)?;
                        Ok(RecallEntry {
                            target: RecallTarget::ContentDigest(d),
                            reason: Vec::new(),
                            recalled_at: 0,
                        })
                    })
                    .collect::<Result<Vec<_>, ConformanceError>>()?,
                None => Vec::new(),
            };
        let recalls = RecallSet::new(canonicalize_recalls(&recalled_entries));

        let parsed_name = RefName::parse(name_str).ok();
        let dummy_name = match &parsed_name {
            Some(name) => name.clone(),
            None => RefName::parse("heads/invalid")
                .map_err(|_| err_msg("refs.dummy", "invalid dummy ref"))?,
        };

        let mut bindings = Vec::with_capacity(ops_json.len());
        for item in ops_json {
            let op = parse_ref_op_json(item)?;
            let attested_at = item.get("attestedAt").and_then(Value::as_u64).unwrap_or(0);
            let variant_id = match item.get("variantId") {
                Some(v) => parse_digest_value(v)?,
                None => Digest::new([0u8; 32]),
            };
            let content_id = ref_op_target(&op).unwrap_or(Digest::new([0u8; 32]));
            let labels = parse_origin_labels(item, "labels")?;
            let metadata = encode_ref_op(&op).unwrap_or_default();
            let variant = Variant {
                ns: REFS_NAMESPACE.to_vec(),
                key: dummy_name.render().into_bytes(),
                variant_id,
                content_id,
                unsigned_payload_hash: variant_id,
                metadata,
                attested_at,
                writer_token_id: Digest::new([0u8; 32]),
                raw_signature: Vec::new(),
                labels,
                kind: EntryKind::Live,
            };
            bindings.push(RefBinding {
                name: dummy_name.clone(),
                op,
                variant,
            });
        }

        if let Some(tiers_json) = pair.input.get("tiers").and_then(Value::as_array) {
            let mut tiers = Vec::with_capacity(tiers_json.len());
            for tj in tiers_json {
                let tname = tj
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("refs.tiers.name", "missing `name`"))?
                    .as_bytes()
                    .to_vec();
                let priority = tj
                    .get("priority")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("refs.tiers.priority", "missing `priority`"))?;
                let required_labels = parse_origin_labels(tj, "requiredLabels")?;
                let allow_fallback_on_miss = tj
                    .get("allowFallbackOnMiss")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let allow_fallback_on_recall = tj
                    .get("allowFallbackOnRecall")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                tiers.push(Tier {
                    name: tname,
                    required_labels,
                    priority,
                    allow_fallback_on_miss,
                    allow_fallback_on_recall,
                });
            }

            let mut raw_tombs = Vec::new();
            if let Some(tombs_json) = pair.input.get("rawTombstones").and_then(Value::as_array) {
                for item in tombs_json {
                    let attested_at = item.get("attestedAt").and_then(Value::as_u64).unwrap_or(0);
                    let variant_id = match item.get("variantId") {
                        Some(v) => parse_digest_value(v)?,
                        None => Digest::new([0u8; 32]),
                    };
                    let labels = parse_origin_labels(item, "labels")?;
                    raw_tombs.push(Variant {
                        ns: REFS_NAMESPACE.to_vec(),
                        key: dummy_name.render().into_bytes(),
                        variant_id,
                        content_id: GENESIS_HASH,
                        unsigned_payload_hash: variant_id,
                        metadata: Vec::new(),
                        attested_at,
                        writer_token_id: Digest::new([0u8; 32]),
                        raw_signature: Vec::new(),
                        labels,
                        kind: EntryKind::Tombstone,
                    });
                }
            }

            let mut all_vars: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
            all_vars.extend(raw_tombs);

            let cat_id = vec![0x42u8; 16];
            let snap_key = vec![0x71u8; 32];
            let sig_scheme = AlwaysAcceptSigScheme(snap_key.clone());
            let auth_scheme = AlwaysAcceptAuthScheme;
            let snap_keys = vec![snap_key.clone()];
            let env = RouterEnv {
                catalog_id: &cat_id,
                domain: Domain::Public,
                sig_scheme: &sig_scheme,
                auth_scheme: &auth_scheme,
                issuers: &[],
                snapshot_keys: &snap_keys,
                ts_keys: &[],
                now: 1000,
                min_freshness: None,
            };
            let snap = Snapshot {
                catalog_id: cat_id.clone(),
                domain: Domain::Public,
                manifest_seq: 1,
                catalog_root: Digest::new([0u8; 32]),
                recalls: recalls.clone(),
                recall_root: recalls.root(),
                manifest_hash: Digest::new([0u8; 32]),
                signer: snap_key,
                signature: vec![0x01; 64],
            };
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let empty_extra = RecallSet::empty();

            return match parsed_name {
                None => Ok(json!({
                    "valid": false,
                    "space": Value::Null,
                    "key": Value::Null,
                    "resolved": Value::Null,
                })),
                Some(name) => {
                    let picked = match name.space() {
                        RefSpace::Tags => resolve_tag_with_variants(
                            &env,
                            &snap,
                            None,
                            &all_vars,
                            &bindings,
                            &sel,
                            &name,
                            &empty_extra,
                        ),
                        RefSpace::Heads | RefSpace::Jobs => resolve_branch_with_variants(
                            &env,
                            &snap,
                            None,
                            &ancestors_of,
                            &all_vars,
                            &bindings,
                            &sel,
                            &name,
                            &empty_extra,
                        ),
                    };
                    Ok(json!({
                        "valid": true,
                        "space": ref_space_str(name.space()),
                        "key": name.render(),
                        "resolved": match picked {
                            Some(v) => render_digest(&v.content_id),
                            None => Value::Null,
                        },
                    }))
                }
            };
        }

        let tier_bindings: Vec<RefBinding> = match pair.input.get("requiredOrigin") {
            Some(req_j) => {
                let rk = req_j
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("refs.requiredOrigin.key", "missing `key`"))?;
                let rv = req_j
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("refs.requiredOrigin.value", "missing `value`"))?;
                let tier = Tier {
                    name: b"trusted".to_vec(),
                    required_labels: vec![ScopedLabel {
                        scope: TrustScope::Origin,
                        key: rk.as_bytes().to_vec(),
                        value: rv.as_bytes().to_vec(),
                    }],
                    priority: 10,
                    allow_fallback_on_miss: false,
                    allow_fallback_on_recall: false,
                };
                bindings
                    .into_iter()
                    .filter(|b| b.variant.satisfies_tier(&[], &tier))
                    .collect()
            }
            None => bindings,
        };

        let heads = active_heads(&ancestors_of, &recalls, &tier_bindings);
        let head_digests: Vec<Digest> = heads.iter().filter_map(|b| ref_op_target(&b.op)).collect();

        match parsed_name {
            None => Ok(json!({
                "valid": false,
                "space": Value::Null,
                "key": Value::Null,
                "activeHeads": head_digests.iter().map(render_digest).collect::<Vec<_>>(),
                "resolved": Value::Null,
                "ambiguous": head_digests.len() > 1,
            })),
            Some(name) => {
                let head_variants: Vec<Variant> = heads.iter().map(|b| b.variant.clone()).collect();
                let best = pick_best_variant(&head_variants);
                let (resolved, ambiguous) = match name.space() {
                    RefSpace::Tags => {
                        let non_rec: Vec<Variant> = tier_bindings
                            .iter()
                            .filter(|b| {
                                !is_recalled(&recalls, &b.variant) && ref_op_target(&b.op).is_some()
                            })
                            .map(|b| b.variant.clone())
                            .collect();
                        let picked = pick_earliest_variant(&non_rec);
                        (picked.map(|v| v.content_id), false)
                    }
                    RefSpace::Heads | RefSpace::Jobs => {
                        if head_digests.len() == 1 {
                            (head_digests.first().copied(), false)
                        } else {
                            (best.map(|v| v.content_id), head_digests.len() > 1)
                        }
                    }
                };
                Ok(json!({
                    "valid": true,
                    "space": ref_space_str(name.space()),
                    "key": name.render(),
                    "activeHeads": head_digests.iter().map(render_digest).collect::<Vec<_>>(),
                    "resolved": match resolved {
                        Some(d) => render_digest(&d),
                        None => Value::Null,
                    },
                    "ambiguous": ambiguous,
                }))
            }
        }
    });
    assert!(count >= 15);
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
