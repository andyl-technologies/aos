//! Conformance replay of all 9 PR 4 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `manifest`, `node`, `treeid`, `commit`, `refrecord`, `keys`,
//! `records`, `pack`, and `packindex`.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};
use terrane_conformance::tree_json::{
    parse_bytes_spec, parse_content_ref, parse_digest_value, parse_name, parse_node,
    render_content_ref, render_digest, render_name,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, load_program_table,
    vectors_root,
};
use terrane_core::base::{Digest, Kind};
use terrane_core::content::{ContentObject, Manifest};
use terrane_core::history::Commit;
use terrane_core::ident::{hex_decode, hex_encode, object_id};
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_core::tree::Node;
use terrane_format::commit::{commit_id, decode_commit, encode_commit, preimage};
use terrane_format::domain::Domain;
use terrane_format::key_listing::ListPrefix;
use terrane_format::keys::{KeyClass, NONCE_BYTES, StoreKey};
use terrane_format::manifest::{decode_manifest, encode_manifest, manifest_id, store_file};
use terrane_format::node::{
    ChildSummary, StoredEntry, StoredNode, decode_node, encode_node, node_id,
};
use terrane_format::records::{
    Holding, Lease, LogEntry, RestoreRequest, STORE_UUID_LEN, StoreRecord, Tombstone,
    lease_takeover, lease_vacant, restore_plan,
};
use terrane_format::ref_record::{decode_ref_record, encode_ref_record, etag};
use terrane_format::tree_id::{root_id, tree_depth, tree_nodes, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_pack::{
    IdentityCodec, IndexRow, PackBody, PackCodec, PackFlag, PackRefusal, PackScanner, PackVerifier,
    build_pack, close_pack, decode_index, encode_index, extract, flag_of_bodies, index_of, is_full,
    span,
};

const PR4_SUITES: &[&str] = &[
    "manifest",
    "node",
    "treeid",
    "commit",
    "refrecord",
    "keys",
    "records",
    "pack",
    "packindex",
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

fn unhex_field(context: &str, text: &str) -> Result<Vec<u8>, ConformanceError> {
    hex_decode(text).map_err(|_| err_msg(context, format!("not lowercase hex: {text}")))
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

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Chunk => "chunk",
        Kind::Manifest => "manifest",
        Kind::Node => "node",
        Kind::Commit => "commit",
        Kind::Pack => "pack",
        Kind::Token => "token",
    }
}

fn parse_domain(value: &Value) -> Result<Domain, ConformanceError> {
    if value.as_str() == Some("public") {
        return Ok(Domain::Public);
    }
    let priv_val = value
        .get("private")
        .ok_or_else(|| err_msg("domain", "expected \"public\" or {\"private\": ...}"))?;
    Ok(Domain::Private(parse_name(priv_val)?))
}

fn render_domain(domain: &Domain) -> Value {
    match domain {
        Domain::Public => Value::String("public".to_owned()),
        Domain::Private(name) => json!({ "private": render_name(name) }),
    }
}

// ---------------------------------------------------------------------------
// 1. manifest (u128-aware input so size >= 2^64 maps to `notRepresentable`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawManifestInput {
    encode: Option<RawManifest>,
    decode: Option<String>,
}

#[derive(Deserialize)]
struct RawManifest {
    size: u128,
    chunks: Vec<(String, u128)>,
}

fn render_manifest(m: &Manifest) -> Value {
    let chunks: Vec<Value> = m
        .chunks
        .iter()
        .map(|(id, len)| json!([render_digest(id), len]))
        .collect();
    json!({
        "size": m.size,
        "chunks": chunks,
    })
}

#[test]
fn vectors_manifest() {
    let count = run_suite("manifest", |pair| {
        let parsed: RawManifestInput = serde_json::from_str(&pair.input_raw)
            .map_err(|err| err_msg("manifest", err.to_string()))?;

        if let Some(raw) = parsed.encode {
            let Ok(size) = u64::try_from(raw.size) else {
                return Ok(json!({ "error": "notRepresentable" }));
            };
            let mut chunks = Vec::with_capacity(raw.chunks.len());
            for (id_str, len_u128) in raw.chunks {
                let id = parse_digest_value(&Value::String(id_str))?;
                let Ok(len) = u64::try_from(len_u128) else {
                    return Ok(json!({ "error": "notRepresentable" }));
                };
                chunks.push((id, len));
            }
            let manifest = Manifest { size, chunks };
            let bytes = encode_manifest(&manifest)
                .map_err(|err| err_msg("manifest.encode", err.to_string()))?;
            let id =
                manifest_id(&manifest).map_err(|err| err_msg("manifest.id", err.to_string()))?;
            return Ok(json!({
                "hex": hex_encode(&bytes),
                "id": render_digest(&id),
            }));
        }

        if let Some(hex_str) = parsed.decode {
            let bytes = unhex_field("manifest.decode", &hex_str)?;
            return match decode_manifest(&bytes) {
                Ok(m) => Ok(render_manifest(&m)),
                Err(_) => Ok(Value::Null),
            };
        }

        Err(err_msg("manifest", "expected `encode` or `decode`"))
    });
    assert_eq!(count, 9);
}

// ---------------------------------------------------------------------------
// 2. node
// ---------------------------------------------------------------------------

fn render_stored_entry(entry: &StoredEntry) -> Value {
    match entry {
        StoredEntry::File {
            executable,
            size,
            content,
        } => json!({
            "type": "file",
            "executable": executable,
            "size": size,
            "content": render_content_ref(content),
        }),
        StoredEntry::Symlink(target) => json!({
            "type": "symlink",
            "target": render_name(target),
        }),
        StoredEntry::Dir(root) => json!({
            "type": "dir",
            "root": render_digest(root),
        }),
    }
}

fn parse_stored_entry(value: &Value) -> Result<Option<StoredEntry>, ConformanceError> {
    let entry_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("entry.type", "missing string `type`"))?;
    match entry_type {
        "file" => {
            let executable = value
                .get("executable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let Some(size) = value.get("size").and_then(Value::as_u64) else {
                return Ok(None);
            };
            let content = parse_content_ref(
                value
                    .get("content")
                    .ok_or_else(|| err_msg("entry.content", "missing `content`"))?,
            )?;
            Ok(Some(StoredEntry::File {
                executable,
                size,
                content,
            }))
        }
        "symlink" => {
            let target = parse_name(
                value
                    .get("target")
                    .ok_or_else(|| err_msg("entry.target", "missing `target`"))?,
            )?;
            Ok(Some(StoredEntry::Symlink(target)))
        }
        "dir" => {
            let root = parse_digest_value(
                value
                    .get("root")
                    .ok_or_else(|| err_msg("entry.root", "missing `root`"))?,
            )?;
            Ok(Some(StoredEntry::Dir(root)))
        }
        other => Err(err_msg(
            "entry.type",
            format!("unknown entry type `{other}`"),
        )),
    }
}

fn render_stored_node(node: &StoredNode) -> Value {
    match node {
        StoredNode::Leaf(items) => {
            let rendered: Vec<Value> = items
                .iter()
                .map(|(name, entry)| {
                    json!({
                        "name": render_name(name),
                        "entry": render_stored_entry(entry),
                    })
                })
                .collect();
            json!({
                "level": 0,
                "items": rendered,
            })
        }
        StoredNode::Inner { level, children } => {
            let rendered: Vec<Value> = children
                .iter()
                .map(|c| {
                    json!({
                        "lastName": render_name(&c.last_name),
                        "id": render_digest(&c.id),
                        "count": c.count,
                    })
                })
                .collect();
            json!({
                "level": level,
                "children": rendered,
            })
        }
    }
}

fn parse_stored_node(value: &Value) -> Result<Option<StoredNode>, ConformanceError> {
    if let Some(raw_items) = value.get("items").and_then(Value::as_array) {
        let mut items = Vec::with_capacity(raw_items.len());
        for item in raw_items {
            let name = parse_name(
                item.get("name")
                    .ok_or_else(|| err_msg("node.items[].name", "missing `name`"))?,
            )?;
            let Some(entry) = parse_stored_entry(
                item.get("entry")
                    .ok_or_else(|| err_msg("node.items[].entry", "missing `entry`"))?,
            )?
            else {
                return Ok(None);
            };
            items.push((name, entry));
        }
        return Ok(Some(StoredNode::Leaf(items)));
    }

    let raw_children = value
        .get("children")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("node", "expected `items` or `children`"))?;
    let Some(level) = value.get("level").and_then(Value::as_u64) else {
        return Ok(None);
    };

    let mut children = Vec::with_capacity(raw_children.len());
    for raw_child in raw_children {
        let last_name = parse_name(
            raw_child
                .get("lastName")
                .ok_or_else(|| err_msg("node.children[].lastName", "missing `lastName`"))?,
        )?;
        let id = parse_digest_value(
            raw_child
                .get("id")
                .ok_or_else(|| err_msg("node.children[].id", "missing `id`"))?,
        )?;
        let Some(count) = raw_child.get("count").and_then(Value::as_u64) else {
            return Ok(None);
        };
        children.push(ChildSummary {
            last_name,
            id,
            count,
        });
    }

    Ok(Some(StoredNode::Inner { level, children }))
}

#[test]
fn vectors_node() {
    let count = run_suite("node", |pair| {
        if let Some(desc) = pair.input.get("encode") {
            let Some(stored) = parse_stored_node(desc)? else {
                return Ok(json!({ "error": "notRepresentable" }));
            };
            return match encode_node(&stored) {
                Ok(bytes) => {
                    let id = node_id(&stored).map_err(|err| err_msg("node.id", err.to_string()))?;
                    Ok(json!({
                        "hex": hex_encode(&bytes),
                        "id": render_digest(&id),
                    }))
                }
                Err(_) => Ok(json!({ "error": "notRepresentable" })),
            };
        }

        if let Some(hex_str) = pair.input.get("decode").and_then(Value::as_str) {
            let bytes = unhex_field("node.decode", hex_str)?;
            return match decode_node(&bytes) {
                Ok(stored) => Ok(render_stored_node(&stored)),
                Err(_) => Ok(Value::Null),
            };
        }

        Err(err_msg("node", "expected `encode` or `decode`"))
    });
    assert_eq!(count, 10);
}

// ---------------------------------------------------------------------------
// 3. treeid
// ---------------------------------------------------------------------------

fn parse_tree_with_content(value: &Value) -> Result<(Node, Vec<ContentObject>), ConformanceError> {
    let node_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("tree.type", "missing `type`"))?;

    match node_type {
        "dir" => {
            let raw_entries = value
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("tree.entries", "missing `entries`"))?;
            let mut entries = Vec::with_capacity(raw_entries.len());
            let mut objects = Vec::new();
            for entry in raw_entries {
                let name = parse_name(
                    entry
                        .get("name")
                        .ok_or_else(|| err_msg("tree.entries[].name", "missing `name`"))?,
                )?;
                let (child, child_objs) = parse_tree_with_content(
                    entry
                        .get("node")
                        .ok_or_else(|| err_msg("tree.entries[].node", "missing `node`"))?,
                )?;
                entries.push((name, child));
                objects.extend(child_objs);
            }
            Ok((Node::Dir(entries), objects))
        }
        "file" => {
            if let Some(text) = value.get("text").and_then(Value::as_str) {
                let bytes = text.as_bytes();
                let (content_ref, objects) =
                    store_file(bytes).map_err(|err| err_msg("tree.file.store", err.to_string()))?;
                let executable = value
                    .get("executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok((
                    Node::File {
                        executable,
                        size: bytes.len() as u64,
                        content: content_ref,
                    },
                    objects,
                ))
            } else if let Some(bytes_spec) = value.get("bytes") {
                let bytes = parse_bytes_spec(bytes_spec)?;
                let (content_ref, objects) = store_file(&bytes)
                    .map_err(|err| err_msg("tree.file.store", err.to_string()))?;
                let executable = value
                    .get("executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok((
                    Node::File {
                        executable,
                        size: bytes.len() as u64,
                        content: content_ref,
                    },
                    objects,
                ))
            } else {
                Ok((parse_node(value)?, Vec::new()))
            }
        }
        _ => Ok((parse_node(value)?, Vec::new())),
    }
}

fn render_content_object(o: &ContentObject) -> Value {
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
}

#[test]
fn vectors_treeid() {
    let count = run_suite("treeid", |pair| {
        let (tree, content) = parse_tree_with_content(
            pair.input
                .get("tree")
                .ok_or_else(|| err_msg("treeid.tree", "missing `tree`"))?,
        )?;

        if !tree.is_canonical() {
            return Ok(json!({ "error": "notCanonical" }));
        }

        let root = root_id(&tree).map_err(|err| err_msg("treeid.root_id", err.to_string()))?;
        let nodes = tree_nodes(&tree).map_err(|err| err_msg("treeid.nodes", err.to_string()))?;
        let written =
            written_nodes(&tree).map_err(|err| err_msg("treeid.written", err.to_string()))?;

        let mut held = written.clone();
        if let Some(drop_idx) = pair
            .input
            .get("drop")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            && drop_idx < held.len()
        {
            held.remove(drop_idx);
        }

        if let Some(replace) = pair.input.get("replace") {
            let index = replace
                .get("node")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| err_msg("treeid.replace.node", "missing `node`"))?;
            let other = replace
                .get("with")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| err_msg("treeid.replace.with", "missing `with`"))?;
            let replacement = written
                .get(other)
                .ok_or_else(|| err_msg("treeid.replace", "no such replacement node"))?
                .body
                .clone();
            if let Some(slot) = held.get_mut(index) {
                slot.body = replacement;
            }
        }

        let mut fetch = |id: &Digest| -> Option<Vec<u8>> {
            held.iter().find(|o| o.id == *id).map(|o| o.body.clone())
        };
        let loaded = tree_load(&mut fetch, &root, tree_depth(&tree)) == Ok(tree);

        let mut rendered_nodes = Vec::with_capacity(nodes.len());
        for stored in &nodes {
            let id = node_id(stored).map_err(|err| err_msg("treeid.node_id", err.to_string()))?;
            let encoded =
                encode_node(stored).map_err(|err| err_msg("treeid.encode", err.to_string()))?;
            rendered_nodes.push(json!({
                "id": render_digest(&id),
                "level": stored.level(),
                "items": stored.item_count(),
                "hex": hex_encode(&encoded),
            }));
        }

        Ok(json!({
            "root": render_digest(&root),
            "nodes": rendered_nodes,
            "content": content.iter().map(render_content_object).collect::<Vec<_>>(),
            "load": loaded,
        }))
    });
    assert_eq!(count, 9);
}

// ---------------------------------------------------------------------------
// 4. commit (u128-aware input so time >= 2^64 maps to `notRepresentable`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RawCommitInput {
    encode: Option<RawCommit>,
    decode: Option<String>,
}

#[derive(Deserialize)]
struct RawCommit {
    tree: String,
    parents: Vec<String>,
    author: String,
    time: u128,
    message: String,
    token: String,
    signer: String,
    signature: String,
}

fn render_commit(c: &Commit<Digest, Digest>) -> Value {
    json!({
        "tree": render_digest(&c.tree),
        "parents": c.parents.iter().map(render_digest).collect::<Vec<_>>(),
        "author": c.author,
        "time": c.time,
        "message": c.message,
        "token": render_digest(&c.token),
        "signer": hex_encode(&c.signer),
        "signature": hex_encode(&c.signature),
    })
}

#[test]
fn vectors_commit() {
    let count = run_suite("commit", |pair| {
        let parsed: RawCommitInput = serde_json::from_str(&pair.input_raw)
            .map_err(|err| err_msg("commit", err.to_string()))?;

        if let Some(raw) = parsed.encode {
            let Ok(time) = u64::try_from(raw.time) else {
                return Ok(json!({ "error": "notRepresentable" }));
            };
            let tree = parse_digest_value(&Value::String(raw.tree))?;
            let mut parents = Vec::with_capacity(raw.parents.len());
            for p in raw.parents {
                parents.push(parse_digest_value(&Value::String(p))?);
            }
            let token = parse_digest_value(&Value::String(raw.token))?;
            let signer = unhex_field("commit.signer", &raw.signer)?;
            let signature = unhex_field("commit.signature", &raw.signature)?;

            let commit = Commit {
                tree,
                parents,
                author: raw.author,
                time,
                message: raw.message,
                token,
                signer,
                signature,
            };
            let bytes =
                encode_commit(&commit).map_err(|err| err_msg("commit.encode", err.to_string()))?;
            let id = commit_id(&commit).map_err(|err| err_msg("commit.id", err.to_string()))?;
            let signed =
                preimage(&commit).map_err(|err| err_msg("commit.preimage", err.to_string()))?;
            return Ok(json!({
                "hex": hex_encode(&bytes),
                "id": render_digest(&id),
                "signed": hex_encode(&signed),
            }));
        }

        if let Some(hex_str) = parsed.decode {
            let bytes = unhex_field("commit.decode", &hex_str)?;
            return match decode_commit(&bytes) {
                Ok(c) => Ok(render_commit(&c)),
                Err(_) => Ok(Value::Null),
            };
        }

        Err(err_msg("commit", "expected `encode` or `decode`"))
    });
    assert_eq!(count, 7);
}

// ---------------------------------------------------------------------------
// 5. refrecord (Format.RefRecord uses `retired: [[D, N], ...]`)
// ---------------------------------------------------------------------------

fn parse_format_ref_record(value: &Value) -> Result<Option<RefRecord>, ConformanceError> {
    let target = match value.get("target") {
        Some(Value::Null) => RefTarget::Deleted,
        Some(v @ Value::String(_)) => RefTarget::Commit(parse_digest_value(v)?),
        _ => return Err(err_msg("refrecord.target", "expected digest or null")),
    };
    let Some(seq) = value.get("seq").and_then(Value::as_u64) else {
        return Ok(None);
    };
    let Some(epoch) = value.get("epoch").and_then(Value::as_u64) else {
        return Ok(None);
    };
    let raw_retired = value
        .get("retired")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("refrecord.retired", "missing `retired` array"))?;
    let mut retired = Vec::with_capacity(raw_retired.len());
    for pair in raw_retired {
        let arr = pair
            .as_array()
            .ok_or_else(|| err_msg("refrecord.retired[]", "expected [D, N]"))?;
        if arr.len() != 2 {
            return Err(err_msg("refrecord.retired[]", "expected 2 elements"));
        }
        let id = parse_digest_value(&arr[0])?;
        let Some(time) = arr[1].as_u64() else {
            return Ok(None);
        };
        retired.push((id, time));
    }

    Ok(Some(RefRecord {
        target,
        seq,
        epoch,
        retired,
    }))
}

fn render_format_ref_record(record: &RefRecord) -> Value {
    let target = match &record.target {
        RefTarget::Commit(id) => render_digest(id),
        RefTarget::Deleted => Value::Null,
    };
    let retired: Vec<Value> = record
        .retired
        .iter()
        .map(|(id, time)| json!([render_digest(id), time]))
        .collect();
    json!({
        "target": target,
        "seq": record.seq,
        "epoch": record.epoch,
        "retired": retired,
    })
}

#[test]
fn vectors_refrecord() {
    let count = run_suite("refrecord", |pair| {
        if let Some(desc) = pair.input.get("encode") {
            let Some(record) = parse_format_ref_record(desc)? else {
                return Ok(json!({ "error": "notRepresentable" }));
            };
            let bytes = encode_ref_record(&record)
                .map_err(|err| err_msg("refrecord.encode", err.to_string()))?;
            return Ok(json!({
                "hex": hex_encode(&bytes),
                "tag": etag(&record),
            }));
        }

        if let Some(hex_str) = pair.input.get("decode").and_then(Value::as_str) {
            let bytes = unhex_field("refrecord.decode", hex_str)?;
            return match decode_ref_record(&bytes) {
                Ok(record) => Ok(render_format_ref_record(&record)),
                Err(_) => Ok(Value::Null),
            };
        }

        Err(err_msg("refrecord", "expected `encode` or `decode`"))
    });
    assert_eq!(count, 7);
}

// ---------------------------------------------------------------------------
// 6. keys
// ---------------------------------------------------------------------------

fn parse_nonce_opt(value: &Value) -> Result<Option<[u8; NONCE_BYTES]>, ConformanceError> {
    let hex_str = value
        .as_str()
        .ok_or_else(|| err_msg("nonce", "expected hex string"))?;
    let raw = unhex_field("nonce", hex_str)?;
    Ok(raw.try_into().ok())
}

fn parse_store_key_json(value: &Value) -> Result<Option<StoreKey>, ConformanceError> {
    let key_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("key.type", "missing `type`"))?;

    match key_type {
        "store" => Ok(Some(StoreKey::Store)),
        "lease" => Ok(Some(StoreKey::Lease)),
        "probe" => {
            let Some(nonce) = parse_nonce_opt(
                value
                    .get("nonce")
                    .ok_or_else(|| err_msg("key.nonce", "missing `nonce`"))?,
            )?
            else {
                return Ok(None);
            };
            Ok(Some(StoreKey::Probe(nonce)))
        }
        "pack" | "index" | "tombstone" => {
            let domain = parse_domain(
                value
                    .get("domain")
                    .ok_or_else(|| err_msg("key.domain", "missing `domain`"))?,
            )?;
            let id = parse_digest_value(
                value
                    .get("id")
                    .ok_or_else(|| err_msg("key.id", "missing `id`"))?,
            )?;
            let Some(nonce) = parse_nonce_opt(
                value
                    .get("nonce")
                    .ok_or_else(|| err_msg("key.nonce", "missing `nonce`"))?,
            )?
            else {
                return Ok(None);
            };
            let key = match key_type {
                "pack" => StoreKey::Pack { domain, id, nonce },
                "index" => StoreKey::Index { domain, id, nonce },
                _ => StoreKey::Tombstone { domain, id, nonce },
            };
            Ok(Some(key))
        }
        "ref" => {
            let domain = parse_domain(
                value
                    .get("domain")
                    .ok_or_else(|| err_msg("key.domain", "missing `domain`"))?,
            )?;
            let name_str = value
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("key.name", "missing `name`"))?;
            let Ok(name) = RefName::parse(name_str) else {
                return Ok(None);
            };
            Ok(Some(StoreKey::Ref { domain, name }))
        }
        "log" => {
            let domain = parse_domain(
                value
                    .get("domain")
                    .ok_or_else(|| err_msg("key.domain", "missing `domain`"))?,
            )?;
            let name_str = value
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("key.name", "missing `name`"))?;
            let Ok(name) = RefName::parse(name_str) else {
                return Ok(None);
            };
            let Some(seq) = value.get("seq").and_then(Value::as_u64) else {
                return Ok(None);
            };
            Ok(Some(StoreKey::Log { domain, name, seq }))
        }
        other => Err(err_msg("key.type", format!("unknown key type `{other}`"))),
    }
}

fn render_store_key(key: &StoreKey) -> Value {
    match key {
        StoreKey::Store => json!({ "type": "store" }),
        StoreKey::Probe(nonce) => json!({ "type": "probe", "nonce": hex_encode(nonce) }),
        StoreKey::Lease => json!({ "type": "lease" }),
        StoreKey::Pack { domain, id, nonce } => json!({
            "type": "pack",
            "domain": render_domain(domain),
            "id": render_digest(id),
            "nonce": hex_encode(nonce),
        }),
        StoreKey::Index { domain, id, nonce } => json!({
            "type": "index",
            "domain": render_domain(domain),
            "id": render_digest(id),
            "nonce": hex_encode(nonce),
        }),
        StoreKey::Tombstone { domain, id, nonce } => json!({
            "type": "tombstone",
            "domain": render_domain(domain),
            "id": render_digest(id),
            "nonce": hex_encode(nonce),
        }),
        StoreKey::Ref { domain, name } => json!({
            "type": "ref",
            "domain": render_domain(domain),
            "name": name.render(),
        }),
        StoreKey::Log { domain, name, seq } => json!({
            "type": "log",
            "domain": render_domain(domain),
            "name": name.render(),
            "seq": seq,
        }),
    }
}

fn render_key_class(class: Option<KeyClass>) -> Value {
    match class {
        Some(KeyClass::Immutable) => Value::String("immutable".to_owned()),
        Some(KeyClass::Swap) => Value::String("swap".to_owned()),
        Some(KeyClass::Tombstone) => Value::String("tombstone".to_owned()),
        None => Value::Null,
    }
}

fn parse_list_prefix(value: &Value) -> Result<ListPrefix, ConformanceError> {
    if value.as_str() == Some("trash") {
        return Ok(ListPrefix::Trash);
    }
    if let Some(dom) = value.get("domain") {
        return Ok(ListPrefix::Domain(parse_domain(dom)?));
    }
    if let Some(dom) = value.get("refs") {
        return Ok(ListPrefix::Refs(parse_domain(dom)?));
    }
    if let Some(dom) = value.get("packs") {
        return Ok(ListPrefix::Packs(parse_domain(dom)?));
    }
    if let Some(logs) = value.get("logs") {
        let domain = parse_domain(
            logs.get("domain")
                .ok_or_else(|| err_msg("list.logs.domain", "missing `domain`"))?,
        )?;
        let name_str = logs
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("list.logs.name", "missing `name`"))?;
        let name =
            RefName::parse(name_str).map_err(|err| err_msg("list.logs.name", err.to_string()))?;
        return Ok(ListPrefix::Logs { domain, name });
    }
    Err(err_msg("list", "unrecognized list prefix specification"))
}

#[test]
fn vectors_keys() {
    let count = run_suite("keys", |pair| {
        if let Some(desc) = pair.input.get("key").filter(|v| !v.is_null()) {
            let Some(key) = parse_store_key_json(desc)? else {
                return Ok(json!({ "text": Value::Null }));
            };
            if !key.is_valid() {
                return Ok(json!({ "text": Value::Null }));
            }
            let text = key
                .render()
                .map_err(|err| err_msg("keys.render", err.to_string()))?;
            return Ok(json!({
                "text": text,
                "class": render_key_class(key.key_class()),
            }));
        }

        if let Some(desc) = pair.input.get("list").filter(|v| !v.is_null()) {
            let list_prefix = parse_list_prefix(desc)?;
            let raw_among = pair
                .input
                .get("among")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("keys.among", "missing `among` array"))?;
            let mut among = Vec::with_capacity(raw_among.len());
            for item in raw_among {
                among.push(
                    item.as_str()
                        .ok_or_else(|| err_msg("keys.among[]", "expected string"))?
                        .to_owned(),
                );
            }
            let prefix = list_prefix
                .prefix()
                .map_err(|err| err_msg("keys.prefix", err.to_string()))?;
            let listed = list_prefix
                .filter(&among)
                .map_err(|err| err_msg("keys.filter", err.to_string()))?;
            return Ok(json!({
                "prefix": prefix,
                "listed": listed,
            }));
        }

        let text = pair
            .input
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("keys.text", "expected `key`, `list`, or `text`"))?;
        match StoreKey::parse(text) {
            Ok(key) => Ok(json!({ "key": render_store_key(&key) })),
            Err(_) => Ok(json!({ "key": Value::Null })),
        }
    });
    assert_eq!(count, 11);
}

// ---------------------------------------------------------------------------
// 7. records
// ---------------------------------------------------------------------------

fn parse_uuid16_opt(value: &Value) -> Result<Option<[u8; STORE_UUID_LEN]>, ConformanceError> {
    let hex_str = value
        .as_str()
        .ok_or_else(|| err_msg("uuid", "expected hex string"))?;
    let raw = unhex_field("uuid", hex_str)?;
    Ok(raw.try_into().ok())
}

fn parse_lease_opt(value: &Value) -> Result<Option<Lease>, ConformanceError> {
    let Some(store) = parse_uuid16_opt(
        value
            .get("store")
            .ok_or_else(|| err_msg("lease.store", "missing `store`"))?,
    )?
    else {
        return Ok(None);
    };
    let holder = value
        .get("holder")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("lease.holder", "missing `holder`"))?
        .to_owned();
    let Some(epoch) = value.get("epoch").and_then(Value::as_u64) else {
        return Ok(None);
    };
    let Some(expiry) = value.get("expiry").and_then(Value::as_u64) else {
        return Ok(None);
    };
    Ok(Some(Lease {
        store,
        holder,
        epoch,
        expiry,
    }))
}

fn parse_holding(value: &Value) -> Result<Holding, ConformanceError> {
    let store = parse_uuid16_opt(
        value
            .get("store")
            .ok_or_else(|| err_msg("holding.store", "missing `store`"))?,
    )?
    .ok_or_else(|| err_msg("holding.store", "store uuid must be 16 bytes"))?;
    let holder = value
        .get("holder")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("holding.holder", "missing `holder`"))?
        .to_owned();
    let epoch = value
        .get("epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("holding.epoch", "missing `epoch`"))?;
    Ok(Holding {
        store,
        holder,
        epoch,
    })
}

fn render_lease_obj(lease: &Lease) -> Value {
    json!({
        "store": hex_encode(&lease.store),
        "holder": lease.holder,
        "epoch": lease.epoch,
        "expiry": lease.expiry,
    })
}

fn render_log_entry(entry: &LogEntry) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("type".to_owned(), Value::String("log".to_owned()));
    map.insert("record".to_owned(), render_format_ref_record(&entry.record));
    if let Some((token, time)) = &entry.commit {
        map.insert("token".to_owned(), render_digest(token));
        map.insert("time".to_owned(), json!(time));
    }
    Value::Object(map)
}

#[test]
fn vectors_records() {
    let count = run_suite("records", |pair| {
        if let Some(desc) = pair.input.get("restore").filter(|v| !v.is_null()) {
            let fresh_uuid = parse_uuid16_opt(
                desc.get("fresh")
                    .ok_or_else(|| err_msg("restore.fresh", "missing `fresh`"))?,
            )?
            .ok_or_else(|| err_msg("restore.fresh", "fresh uuid must be 16 bytes"))?;
            let fresh = StoreRecord { uuid: fresh_uuid };

            let raw_bucket = desc
                .get("bucket")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("restore.bucket", "missing `bucket`"))?;

            let mut items: Vec<(StoreKey, Vec<u8>)> = Vec::with_capacity(raw_bucket.len());
            let mut bucket: BTreeMap<StoreKey, (u64, Vec<u8>)> = BTreeMap::new();
            let mut next_tag = 0u64;

            for item in raw_bucket {
                let key_str = item
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("restore.bucket[].key", "missing `key`"))?;
                let key = StoreKey::parse(key_str)
                    .map_err(|err| err_msg("restore.bucket[].key", err.to_string()))?;
                let bytes = unhex_field(
                    "restore.bucket[].hex",
                    item.get("hex")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("restore.bucket[].hex", "missing `hex`"))?,
                )?;
                if !bucket.contains_key(&key) {
                    bucket.insert(key.clone(), (next_tag, bytes.clone()));
                    next_tag += 1;
                }
                items.push((key, bytes));
            }

            let &(store_tag, _) = bucket
                .get(&StoreKey::Store)
                .ok_or_else(|| err_msg("restore.bucket", "bucket has no STORE"))?;

            let tombstones: Vec<(Domain, Digest, [u8; NONCE_BYTES])> = items
                .iter()
                .filter_map(|(k, _)| match k {
                    StoreKey::Tombstone { domain, id, nonce } => {
                        Some((domain.clone(), *id, *nonce))
                    }
                    _ => None,
                })
                .collect();

            let requests = restore_plan(&fresh, store_tag, &tombstones)
                .map_err(|err| err_msg("restore.plan", err.to_string()))?;

            // Capture pre-restore lease before applying requests.
            let pre_lease = bucket
                .get(&StoreKey::Lease)
                .and_then(|(_, val)| Lease::decode(val).ok());

            let mut after = bucket;
            for req in &requests {
                match req {
                    RestoreRequest::Swap { key, tag, value } => {
                        if let Some((cur_tag, _)) = after.get(key)
                            && cur_tag == tag
                        {
                            after.insert(key.clone(), (next_tag, value.clone()));
                            next_tag += 1;
                        }
                    }
                    RestoreRequest::Delete { key } => {
                        after.remove(key);
                    }
                }
            }

            let rendered_requests: Vec<Value> = requests
                .iter()
                .map(|req| match req {
                    RestoreRequest::Swap { key, tag, value } => json!({
                        "op": "swap",
                        "key": key.render().unwrap_or_default(),
                        "tag": tag,
                        "hex": hex_encode(value),
                    }),
                    RestoreRequest::Delete { key } => json!({
                        "op": "delete",
                        "key": key.render().unwrap_or_default(),
                    }),
                })
                .collect();

            let left: Vec<Value> = items
                .iter()
                .filter_map(|(key, _)| {
                    after.get(key).map(|(_, val)| {
                        json!({
                            "key": key.render().unwrap_or_default(),
                            "hex": hex_encode(val),
                        })
                    })
                })
                .collect();

            let holding = parse_holding(
                desc.get("holding")
                    .ok_or_else(|| err_msg("restore.holding", "missing `holding`"))?,
            )?;
            let now = desc
                .get("now")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("restore.now", "missing `now`"))?;
            let permits = pre_lease.is_some_and(|lease| lease.permits(&fresh, &holding, now));

            return Ok(json!({
                "requests": rendered_requests,
                "bucket": left,
                "permits": permits,
            }));
        }

        if let Some(desc) = pair.input.get("encode").filter(|v| !v.is_null()) {
            let rec_type = desc
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("records.encode.type", "missing `type`"))?;
            let encoded = match rec_type {
                "store" => match parse_uuid16_opt(
                    desc.get("uuid")
                        .ok_or_else(|| err_msg("records.store.uuid", "missing `uuid`"))?,
                )? {
                    Some(uuid) => StoreRecord { uuid }.encode().ok(),
                    None => None,
                },
                "lease" => match parse_lease_opt(desc)? {
                    Some(lease) => lease.encode().ok(),
                    None => None,
                },
                "tombstone" => {
                    match (
                        desc.get("epoch").and_then(Value::as_u64),
                        desc.get("written").and_then(Value::as_u64),
                    ) {
                        (Some(epoch), Some(written)) => Tombstone { epoch, written }.encode().ok(),
                        _ => None,
                    }
                }
                "log" => {
                    let record = parse_format_ref_record(
                        desc.get("record")
                            .ok_or_else(|| err_msg("records.log.record", "missing `record`"))?,
                    )?;
                    let commit = match desc.get("token").filter(|v| !v.is_null()) {
                        None => Some(None),
                        Some(tok_val) => {
                            let token = parse_digest_value(tok_val)?;
                            desc.get("time")
                                .and_then(Value::as_u64)
                                .map(|time| Some((token, time)))
                        }
                    };
                    match (record, commit) {
                        (Some(record), Some(commit)) => LogEntry { record, commit }.encode().ok(),
                        _ => None,
                    }
                }
                other => {
                    return Err(err_msg(
                        "records.encode.type",
                        format!("unknown type `{other}`"),
                    ));
                }
            };

            return Ok(match encoded {
                Some(bytes) => json!({ "hex": hex_encode(&bytes) }),
                None => json!({ "hex": Value::Null }),
            });
        }

        if let Some(desc) = pair.input.get("collector").filter(|v| !v.is_null()) {
            let store_uuid = parse_uuid16_opt(
                desc.get("store")
                    .ok_or_else(|| err_msg("collector.store", "missing `store`"))?,
            )?
            .ok_or_else(|| err_msg("collector.store", "store uuid must be 16 bytes"))?;
            let store = StoreRecord { uuid: store_uuid };

            let lease = match desc.get("lease").filter(|v| !v.is_null()) {
                None => None,
                Some(l) => Some(
                    parse_lease_opt(l)?
                        .ok_or_else(|| err_msg("collector.lease", "invalid lease"))?,
                ),
            };
            let holding = parse_holding(
                desc.get("holding")
                    .ok_or_else(|| err_msg("collector.holding", "missing `holding`"))?,
            )?;
            let now = desc
                .get("now")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("collector.now", "missing `now`"))?;
            let term = desc
                .get("term")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("collector.term", "missing `term`"))?;

            let permits = lease
                .as_ref()
                .is_some_and(|l| l.permits(&store, &holding, now));
            let vacant = lease_vacant(&store, now, lease.as_ref());
            let takeover = lease_takeover(&store, holding.holder, now, term, lease.as_ref())
                .map_err(|err| err_msg("collector.takeover", err.to_string()))?;

            return Ok(json!({
                "permits": permits,
                "vacant": vacant,
                "takeover": render_lease_obj(&takeover),
            }));
        }

        let bytes = unhex_field(
            "records.decode",
            pair.input
                .get("decode")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("records.decode", "missing `decode`"))?,
        )?;
        let rec_type = pair
            .input
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("records.type", "missing `type`"))?;

        let record_val = match rec_type {
            "store" => match StoreRecord::decode(&bytes) {
                Ok(r) => json!({ "type": "store", "uuid": hex_encode(&r.uuid) }),
                Err(_) => Value::Null,
            },
            "lease" => match Lease::decode(&bytes) {
                Ok(l) => json!({
                    "type": "lease",
                    "store": hex_encode(&l.store),
                    "holder": l.holder,
                    "epoch": l.epoch,
                    "expiry": l.expiry,
                }),
                Err(_) => Value::Null,
            },
            "tombstone" => match Tombstone::decode(&bytes) {
                Ok(t) => json!({
                    "type": "tombstone",
                    "epoch": t.epoch,
                    "written": t.written,
                }),
                Err(_) => Value::Null,
            },
            "log" => match LogEntry::decode(&bytes) {
                Ok(entry) => render_log_entry(&entry),
                Err(_) => Value::Null,
            },
            other => {
                return Err(err_msg(
                    "records.type",
                    format!("unknown record type `{other}`"),
                ));
            }
        };

        Ok(json!({ "record": record_val }))
    });
    assert_eq!(count, 11);
}

// ---------------------------------------------------------------------------
// 8. pack & 9. packindex
// ---------------------------------------------------------------------------

fn parse_codec(n: u64) -> Result<PackCodec, ConformanceError> {
    match n {
        0 => Ok(PackCodec::Raw),
        1 => Ok(PackCodec::Zstd),
        other => Err(err_msg("codec", format!("unknown codec `{other}`"))),
    }
}

fn codec_to_u64(codec: PackCodec) -> u64 {
    match codec {
        PackCodec::Raw => 0,
        PackCodec::Zstd => 1,
    }
}

fn parse_pack_body(value: &Value) -> Result<PackBody, ConformanceError> {
    let kind = parse_kind(
        value
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("body.kind", "missing `kind`"))?,
    )?;

    if let Some(stored_hex) = value.get("stored").and_then(Value::as_str) {
        let id = parse_digest_value(
            value
                .get("id")
                .ok_or_else(|| err_msg("body.id", "missing `id`"))?,
        )?;
        let codec = parse_codec(
            value
                .get("codec")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("body.codec", "missing `codec`"))?,
        )?;
        let stored = unhex_field("body.stored", stored_hex)?;
        return Ok(PackBody {
            kind,
            id,
            codec,
            stored,
        });
    }

    let raw = if let Some(hex_str) = value.get("hex").and_then(Value::as_str) {
        unhex_field("body.hex", hex_str)?
    } else if let Some(text) = value.get("text").and_then(Value::as_str) {
        text.as_bytes().to_vec()
    } else {
        return Err(err_msg("body", "expected `stored`, `hex`, or `text`"));
    };

    Ok(PackBody::store_raw(kind, raw))
}

fn render_pack_body(b: &PackBody) -> Value {
    json!({
        "kind": kind_name(b.kind),
        "id": render_digest(&b.id),
        "codec": codec_to_u64(b.codec),
        "stored": hex_encode(&b.stored),
    })
}

fn refusal_name(refusal: PackRefusal) -> &'static str {
    match refusal {
        PackRefusal::Malformed => "malformed",
        PackRefusal::Mixed => "mixed",
        PackRefusal::Unordered => "unordered",
        PackRefusal::WrongBody => "wrongBody",
        PackRefusal::WrongPackId => "wrongPackId",
        PackRefusal::WrongIndex => "wrongIndex",
    }
}

fn index_hex_value(pack_bytes: &[u8]) -> Value {
    match index_of(pack_bytes).and_then(|idx| encode_index(&idx)) {
        Ok(bytes) => Value::String(hex_encode(&bytes)),
        Err(_) => Value::Null,
    }
}

#[test]
fn vectors_pack() {
    let count = run_suite("pack", |pair| {
        if let Some(raw_bodies) = pair.input.get("close").and_then(Value::as_array) {
            let mut bodies = Vec::with_capacity(raw_bodies.len());
            for item in raw_bodies {
                bodies.push(parse_pack_body(item)?);
            }
            return match close_pack(bodies) {
                None => Ok(json!({ "pack": Value::Null })),
                Some(bytes) => {
                    let id = object_id(Kind::Pack, &bytes);
                    let sorted_val = match PackScanner::scan(&bytes) {
                        Ok(sorted) => Value::Array(sorted.iter().map(render_pack_body).collect()),
                        Err(_) => Value::Null,
                    };
                    Ok(json!({
                        "pack": hex_encode(&bytes),
                        "id": render_digest(&id),
                        "index": index_hex_value(&bytes),
                        "bodies": sorted_val,
                    }))
                }
            };
        }

        if let Some(raw_bodies) = pair.input.get("bodies").and_then(Value::as_array) {
            let mut bodies = Vec::with_capacity(raw_bodies.len());
            for item in raw_bodies {
                bodies.push(parse_pack_body(item)?);
            }
            return match build_pack(&bodies) {
                None => Ok(json!({ "pack": Value::Null })),
                Some(bytes) => {
                    let id = object_id(Kind::Pack, &bytes);
                    let flag = match flag_of_bodies(&bodies) {
                        PackFlag::Data => "data",
                        PackFlag::Metadata => "metadata",
                    };
                    Ok(json!({
                        "pack": hex_encode(&bytes),
                        "id": render_digest(&id),
                        "index": index_hex_value(&bytes),
                        "flag": flag,
                        "full": is_full(&bodies),
                    }))
                }
            };
        }

        let pack_bytes = unhex_field(
            "pack.pack",
            pair.input
                .get("pack")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("pack.pack", "missing `pack`"))?,
        )?;

        if let Some(claimed_val) = pair.input.get("id").filter(|v| !v.is_null()) {
            let claimed = parse_digest_value(claimed_val)?;
            let index_bytes = unhex_field(
                "pack.index",
                pair.input
                    .get("index")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("pack.index", "missing `index`"))?,
            )?;
            return match PackVerifier::verify_with_index(
                claimed,
                &pack_bytes,
                &index_bytes,
                &IdentityCodec,
            ) {
                Ok((bodies, _)) => Ok(json!({
                    "accepted": true,
                    "bodies": bodies.iter().map(render_pack_body).collect::<Vec<_>>(),
                })),
                Err(why) => Ok(json!({
                    "accepted": false,
                    "reason": refusal_name(why),
                })),
            };
        }

        match PackScanner::scan(&pack_bytes) {
            Ok(bodies) => Ok(json!({
                "bodies": bodies.iter().map(render_pack_body).collect::<Vec<_>>(),
            })),
            Err(why) => Ok(json!({
                "bodies": Value::Null,
                "reason": refusal_name(why),
            })),
        }
    });
    assert_eq!(count, 12);
}

fn render_index_row(row: &IndexRow) -> Value {
    json!({
        "kind": kind_name(row.kind),
        "id": render_digest(&row.id),
        "codec": codec_to_u64(row.codec),
        "offset": row.offset,
        "length": row.length,
    })
}

#[test]
fn vectors_packindex() {
    let count = run_suite("packindex", |pair| {
        if let Some(index_hex) = pair.input.get("index").and_then(Value::as_str) {
            let index_bytes = unhex_field("packindex.index", index_hex)?;
            let Ok(index) = decode_index(&index_bytes) else {
                return Ok(json!({ "index": Value::Null }));
            };

            let kind = parse_kind(
                pair.input
                    .get("kind")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("packindex.kind", "missing `kind`"))?,
            )?;
            let id = parse_digest_value(
                pair.input
                    .get("id")
                    .ok_or_else(|| err_msg("packindex.id", "missing `id`"))?,
            )?;

            let Some(row) = index.lookup(kind, &id) else {
                return Ok(json!({ "range": Value::Null }));
            };

            let total_bytes =
                span(row.length).ok_or_else(|| err_msg("packindex.span", "frame span overflow"))?;
            let range_json = json!({
                "offset": row.offset,
                "length": row.length,
                "codec": codec_to_u64(row.codec),
                "bytes": total_bytes,
            });

            if let Some(pack_hex) = pair.input.get("pack").and_then(Value::as_str) {
                let pack_bytes = unhex_field("packindex.pack", pack_hex)?;
                let body_val = match extract(&pack_bytes, row.offset, row.length) {
                    Some(body) => render_pack_body(&body),
                    None => Value::Null,
                };
                return Ok(json!({
                    "range": range_json,
                    "body": body_val,
                }));
            }

            return Ok(json!({ "range": range_json }));
        }

        let pack_bytes = unhex_field(
            "packindex.pack",
            pair.input
                .get("pack")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("packindex.pack", "missing `pack`"))?,
        )?;
        match index_of(&pack_bytes) {
            Err(_) => Ok(json!({ "index": Value::Null })),
            Ok(index) => {
                let encoded = encode_index(&index)
                    .map_err(|err| err_msg("packindex.encode", err.to_string()))?;
                Ok(json!({
                    "index": hex_encode(&encoded),
                    "packId": render_digest(&index.pack),
                    "rows": index.rows.iter().map(render_index_row).collect::<Vec<_>>(),
                }))
            }
        }
    });
    assert_eq!(count, 13);
}

// ---------------------------------------------------------------------------
// Suite registration check against `programs/table.expected.json`
// ---------------------------------------------------------------------------

#[test]
fn pr4_suites_registered_in_program_table() {
    let root = vectors_root();
    let table = match load_program_table(&root) {
        Ok(table) => table,
        Err(err) => panic!("failed to load program table: {err}"),
    };

    for suite in PR4_SUITES {
        assert!(
            table.commands.iter().any(|cmd| cmd == suite),
            "PR 4 suite `{suite}` missing from programs/table.expected.json"
        );
    }
}
