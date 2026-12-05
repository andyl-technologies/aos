//! Conformance replay of all 9 PR 9 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `nar`, `nixbase32`, `storepath`, `narinfo`, `nixcache`, `reapi`,
//! `oci`, `actions`, and `retention` (`Reference/Surface.lean`,
//! `Reference/Protocols.lean`, `Reference/Caches.lean`).

use serde_json::{Map, Value, json};
use terrane_authz::Verb;
use terrane_cache_core::layout::{CacheContents, InMemoryContents};
use terrane_cache_core::side::{EntryPath, Row, record_use, side_of};
use terrane_conformance::tree_json::{parse_name, parse_path, render_name, render_path};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::valid_name;
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_core::tree::Node;
use terrane_nar::base32;
use terrane_nar::nar::{self, Lit};
use terrane_nar::narinfo::{self, KEY_SIG, Problem as NarinfoProblem};
use terrane_nar::store_path::{DEFAULT_STORE_DIR, StorePath};
use terrane_surfaces::actions;
use terrane_surfaces::nix;
use terrane_surfaces::oci;
use terrane_surfaces::reapi;

const PR9_SUITES: &[&str] = &[
    "nar",
    "nixbase32",
    "storepath",
    "narinfo",
    "nixcache",
    "reapi",
    "oci",
    "actions",
    "retention",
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

fn req_array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| err_msg(key, format!("missing array `{key}`")))
}

fn text_of(bytes: &[u8]) -> Result<String, ConformanceError> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| err_msg("utf8", "bytes are not UTF-8"))
}

fn bytes_or(value: &Value, key: &str, default: &[u8]) -> Result<Vec<u8>, ConformanceError> {
    match value.get(key) {
        Some(v) => parse_name(v),
        None => Ok(default.to_vec()),
    }
}

fn verb_name(verb: Verb) -> &'static str {
    match verb {
        Verb::Read => "read",
        Verb::Fork => "fork",
        Verb::Commit => "commit",
        Verb::Tag => "tag",
        Verb::Admin => "admin",
    }
}

// ---------------------------------------------------------------------------
// Surface TREE JSON format (`Reference/Surface.lean`: `nar`, `nixcache`)
// ---------------------------------------------------------------------------

fn surface_bytes_field(value: &Value) -> Result<Vec<u8>, ConformanceError> {
    if let Some(hex_str) = value.get("hex").and_then(Value::as_str) {
        return hex_decode(hex_str)
            .map_err(|_| err_msg("hex", format!("invalid lowercase hex: {hex_str}")));
    }
    Ok(req_str(value, "text")?.as_bytes().to_vec())
}

fn surface_lit_from_json(value: &Value) -> Result<Lit, ConformanceError> {
    if let Some(file) = value.get("file") {
        let executable = file
            .get("executable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let contents = surface_bytes_field(file)?;
        return Ok(Lit::File {
            executable,
            contents,
        });
    }
    if let Some(target) = value.get("symlink").and_then(Value::as_str) {
        return Ok(Lit::Symlink(target.as_bytes().to_vec()));
    }
    let dir_obj = value
        .get("dir")
        .and_then(Value::as_object)
        .ok_or_else(|| err_msg("tree", "expected file, symlink, or dir"))?;
    let mut entries = Vec::with_capacity(dir_obj.len());
    for (name, child) in dir_obj {
        entries.push((name.as_bytes().to_vec(), surface_lit_from_json(child)?));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(Lit::Dir(entries))
}

fn surface_lit_to_json(lit: &Lit) -> Result<Value, ConformanceError> {
    match lit {
        Lit::File {
            executable,
            contents,
        } => {
            let mut file_obj = Map::new();
            file_obj.insert("executable".to_owned(), Value::Bool(*executable));
            match std::str::from_utf8(contents) {
                Ok(s) => {
                    file_obj.insert("text".to_owned(), Value::String(s.to_owned()));
                }
                Err(_) => {
                    file_obj.insert("hex".to_owned(), Value::String(hex_encode(contents)));
                }
            }
            Ok(json!({ "file": Value::Object(file_obj) }))
        }
        Lit::Symlink(target) => Ok(json!({ "symlink": text_of(target)? })),
        Lit::Dir(entries) => {
            let mut dir_obj = Map::new();
            for (name, child) in entries {
                dir_obj.insert(text_of(name)?, surface_lit_to_json(child)?);
            }
            Ok(json!({ "dir": Value::Object(dir_obj) }))
        }
    }
}

fn surface_node_from_json(
    contents: &mut InMemoryContents,
    value: &Value,
) -> Result<Node, ConformanceError> {
    let lit = surface_lit_from_json(value)?;
    Ok(nar::store(&mut |bytes| contents.write(bytes), &lit))
}

fn surface_node_to_json(
    contents: &InMemoryContents,
    node: &Node,
) -> Result<Value, ConformanceError> {
    let lit = nar::literal(&mut |content_ref| contents.read(content_ref), node)
        .ok_or_else(|| err_msg("tree", "a file's bytes are not in the content store"))?;
    surface_lit_to_json(&lit)
}

// ---------------------------------------------------------------------------
// Caches LIT JSON format (`Reference/Caches.lean`: `reapi`, `oci`, `actions`, `retention`)
// ---------------------------------------------------------------------------

fn caches_lit_from_json(
    contents: &mut InMemoryContents,
    value: &Value,
) -> Result<Node, ConformanceError> {
    match req_str(value, "type")? {
        "file" => {
            let raw = parse_name(
                value
                    .get("contents")
                    .ok_or_else(|| err_msg("file.contents", "missing `contents`"))?,
            )?;
            Ok(contents.file(&raw))
        }
        "symlink" => {
            let target = parse_name(
                value
                    .get("target")
                    .ok_or_else(|| err_msg("symlink.target", "missing `target`"))?,
            )?;
            Ok(Node::Symlink(target))
        }
        "dir" => {
            let raw_entries = req_array(value, "entries")?;
            let mut entries = Vec::with_capacity(raw_entries.len());
            for entry in raw_entries {
                let name = parse_name(
                    entry
                        .get("name")
                        .ok_or_else(|| err_msg("dir.entries[].name", "missing `name`"))?,
                )?;
                let child = caches_lit_from_json(
                    contents,
                    entry
                        .get("node")
                        .ok_or_else(|| err_msg("dir.entries[].node", "missing `node`"))?,
                )?;
                entries.push((name, child));
            }
            Ok(Node::Dir(entries))
        }
        other => Err(err_msg("node.type", format!("unknown node type `{other}`"))),
    }
}

fn caches_lit_to_json(contents: &InMemoryContents, node: &Node) -> Value {
    match node {
        Node::File { content, .. } => {
            let bytes = contents.read(content).unwrap_or_default();
            json!({
                "type": "file",
                "contents": render_name(&bytes),
            })
        }
        Node::Symlink(target) => json!({
            "type": "symlink",
            "target": render_name(target),
        }),
        Node::Dir(entries) => {
            let rendered: Vec<Value> = entries
                .iter()
                .map(|(name, child)| {
                    json!({
                        "name": render_name(name),
                        "node": caches_lit_to_json(contents, child),
                    })
                })
                .collect();
            json!({
                "type": "dir",
                "entries": rendered,
            })
        }
    }
}

fn option_bytes_to_json(opt: Option<&[u8]>) -> Value {
    match opt {
        Some(bytes) => render_name(bytes),
        None => Value::Null,
    }
}

// ---------------------------------------------------------------------------
// Suite 1: `nar`
// ---------------------------------------------------------------------------

fn eval_nar(input: &Value) -> Result<Value, ConformanceError> {
    if let Some(tree_val) = input.get("tree") {
        let mut contents = InMemoryContents::new();
        let node = surface_node_from_json(&mut contents, tree_val)?;
        match nar::serialize(|content_ref| contents.read(content_ref), &node) {
            Some(bytes) => Ok(json!({ "hex": hex_encode(&bytes) })),
            None => Ok(json!({ "hex": Value::Null })),
        }
    } else {
        let raw_hex = req_str(input, "hex")?;
        let bytes = hex_decode(raw_hex)
            .map_err(|_| err_msg("hex", format!("invalid lowercase hex: {raw_hex}")))?;
        match nar::parse(&bytes) {
            Some(lit) => Ok(json!({ "tree": surface_lit_to_json(&lit)? })),
            None => Ok(json!({ "tree": Value::Null })),
        }
    }
}

// ---------------------------------------------------------------------------
// Suite 2: `nixbase32`
// ---------------------------------------------------------------------------

fn eval_nixbase32(input: &Value) -> Result<Value, ConformanceError> {
    if let Some(digits) = input.get("encode").and_then(Value::as_str) {
        let digest = hex_decode(digits)
            .map_err(|_| err_msg("encode", format!("invalid lowercase hex: {digits}")))?;
        Ok(json!({ "text": render_name(&base32::encode(&digest)) }))
    } else {
        let text = parse_name(
            input
                .get("decode")
                .ok_or_else(|| err_msg("decode", "missing `decode`"))?,
        )?;
        let size = usize::try_from(req_u64(input, "size")?)
            .map_err(|_| err_msg("size", "size exceeds usize"))?;
        match base32::decode(size, &text) {
            Some(digest) => Ok(json!({ "hex": hex_encode(&digest) })),
            None => Ok(json!({ "hex": Value::Null })),
        }
    }
}

// ---------------------------------------------------------------------------
// Suite 3: `storepath`
// ---------------------------------------------------------------------------

fn eval_storepath(input: &Value) -> Result<Value, ConformanceError> {
    let store_dir = bytes_or(input, "storeDir", DEFAULT_STORE_DIR)?;
    let parsed = if let Some(base_val) = input.get("base") {
        StorePath::parse(&parse_name(base_val)?)
    } else {
        let full_val = input
            .get("path")
            .ok_or_else(|| err_msg("path", "missing `base` or `path`"))?;
        StorePath::parse_full(&store_dir, &parse_name(full_val)?)
    };

    match parsed {
        Some(path) => {
            let base = path.base();
            Ok(json!({
                "hash": render_name(&path.hash),
                "name": render_name(&path.name),
                "base": render_name(&base),
                "path": render_name(&path.full(&store_dir)),
                "entryName": valid_name(&base),
            }))
        }
        None => Ok(json!({ "refused": true })),
    }
}

// ---------------------------------------------------------------------------
// Suite 4: `narinfo`
// ---------------------------------------------------------------------------

fn problem_to_json(problem: &NarinfoProblem) -> Value {
    match problem {
        NarinfoProblem::Malformed => json!("malformed"),
        NarinfoProblem::Repeated(key) => json!({ "repeated": render_name(key) }),
        NarinfoProblem::Missing(key) => json!({ "missing": render_name(key) }),
        NarinfoProblem::StorePath => json!("storePath"),
        NarinfoProblem::NarHash => json!("narHash"),
        NarinfoProblem::NarSize => json!("narSize"),
        NarinfoProblem::Reference(word) => json!({ "reference": render_name(word) }),
    }
}

fn eval_narinfo(input: &Value) -> Result<Value, ConformanceError> {
    let store_dir = bytes_or(input, "storeDir", DEFAULT_STORE_DIR)?;
    let text = parse_name(
        input
            .get("text")
            .ok_or_else(|| err_msg("text", "missing `text`"))?,
    )?;

    let Some(info) = narinfo::parse(&text) else {
        return Ok(json!({ "problem": problem_to_json(&NarinfoProblem::Malformed) }));
    };

    let lines_json: Vec<Value> = info
        .lines
        .iter()
        .map(|(k, v)| Value::Array(vec![render_name(k), render_name(v)]))
        .collect();

    match narinfo::check(&store_dir, &info.lines) {
        Err(problem) => Ok(json!({
            "lines": lines_json,
            "problem": problem_to_json(&problem),
        })),
        Ok(facts) => {
            let fp = narinfo::fingerprint(&store_dir, &info.lines).unwrap_or_default();
            let refs_json: Vec<Value> = facts
                .references
                .iter()
                .map(|r| render_name(&r.base()))
                .collect();
            let sigs_json: Vec<Value> = narinfo::values(KEY_SIG, &info.lines)
                .iter()
                .map(|s| render_name(s))
                .collect();
            Ok(json!({
                "lines": lines_json,
                "facts": {
                    "hash": render_name(&facts.path.hash),
                    "name": render_name(&facts.path.name),
                    "narHash": render_name(&facts.nar_hash),
                    "narSize": facts.nar_size,
                    "references": refs_json,
                },
                "signatures": sigs_json,
                "fingerprint": render_name(&fp),
                "served": render_name(&narinfo::serve(&info)),
            }))
        }
    }
}

// ---------------------------------------------------------------------------
// Suite 5: `nixcache`
// ---------------------------------------------------------------------------

fn nix_error_to_json(err: &nix::NixError) -> Value {
    match err {
        nix::NixError::Narinfo(p) => json!({ "narinfo": problem_to_json(p) }),
        nix::NixError::BadCompression => json!("badCompression"),
        nix::NixError::NotCanonical => json!("notCanonical"),
        nix::NixError::HashMismatch => json!("hashMismatch"),
        nix::NixError::SizeMismatch => json!("sizeMismatch"),
        nix::NixError::WrongName => json!("wrongName"),
        nix::NixError::MissingReference(base) => json!({ "missingReference": render_name(base) }),
        nix::NixError::Absent => json!("absent"),
        nix::NixError::Referenced => json!("referenced"),
        nix::NixError::BadSignature => json!("badSignature"),
        nix::NixError::SignaturePresent => json!("signaturePresent"),
    }
}

fn nix_body_to_json(body: &[u8]) -> Value {
    if body.contains(&0) {
        json!({ "hex": hex_encode(body) })
    } else {
        render_name(body)
    }
}

fn eval_nixcache(input: &Value) -> Result<Value, ConformanceError> {
    let empty_obj = Value::Object(Map::new());
    let config_val = input.get("config").unwrap_or(&empty_obj);
    let cfg = nix::Config {
        store_dir: bytes_or(config_val, "storeDir", DEFAULT_STORE_DIR)?,
        priority: config_val
            .get("priority")
            .and_then(Value::as_u64)
            .unwrap_or(40),
        allow_dangling: config_val
            .get("allowDangling")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };

    let mut decomp = nix::TableDecompressor::new();
    if let Some(entries) = input.get("decompress").and_then(Value::as_array) {
        for entry in entries {
            let comp = match req_str(entry, "compression")? {
                "none" => nix::Compression::None,
                "zstd" => nix::Compression::Zstd,
                "xz" => nix::Compression::Xz,
                other => return Err(err_msg("compression", format!("unknown `{other}`"))),
            };
            let compressed = parse_name(
                entry
                    .get("compressed")
                    .ok_or_else(|| err_msg("compressed", "missing `compressed`"))?,
            )?;
            let nar_bytes = parse_name(
                entry
                    .get("nar")
                    .ok_or_else(|| err_msg("nar", "missing `nar`"))?,
            )?;
            decomp.insert(comp, compressed, nar_bytes);
        }
    }

    let mut contents = InMemoryContents::new();
    let tree = surface_node_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    let mut state = nix::NixState::new(&cfg, &contents, tree, 0);
    let mut responses = Vec::new();

    for req_val in req_array(input, "requests")? {
        let method = match req_str(req_val, "method")? {
            "GET" => nix::Method::Get,
            "HEAD" => nix::Method::Head,
            "PUT" => nix::Method::Put,
            "DELETE" => nix::Method::Delete,
            other => return Err(err_msg("method", format!("unknown method `{other}`"))),
        };
        let path = parse_name(
            req_val
                .get("path")
                .ok_or_else(|| err_msg("path", "missing `path`"))?,
        )?;
        let body = bytes_or(req_val, "body", b"")?;

        if let Some(now) = req_val.get("at").and_then(Value::as_u64) {
            state = nix::tick(now, state);
        }

        let verb_json = match nix::route(method, &path, &body) {
            Some(routed) => json!(verb_name(routed.verb())),
            None => Value::Null,
        };

        let (resp, next) = nix::request(&cfg, &mut contents, &decomp, method, &path, &body, state);
        state = next;

        let mut obj = Map::new();
        obj.insert("status".to_owned(), json!(resp.status()));
        obj.insert("verb".to_owned(), verb_json);
        match resp {
            nix::Response::Ok(b) => {
                obj.insert("result".to_owned(), json!("ok"));
                obj.insert("body".to_owned(), nix_body_to_json(&b));
            }
            nix::Response::Present => {
                obj.insert("result".to_owned(), json!("present"));
            }
            nix::Response::Done => {
                obj.insert("result".to_owned(), json!("done"));
            }
            nix::Response::Absent => {
                obj.insert("result".to_owned(), json!("absent"));
            }
            nix::Response::Refused(err) => {
                obj.insert("result".to_owned(), json!("refused"));
                obj.insert("error".to_owned(), nix_error_to_json(&err));
            }
            nix::Response::Unsupported => {
                obj.insert("result".to_owned(), json!("unsupported"));
            }
        }
        responses.push(Value::Object(obj));
    }

    let staged_nars: Vec<Value> = state.nars.iter().map(|(h, _, _)| render_name(h)).collect();
    let staged_infos: Vec<Value> = state
        .infos
        .iter()
        .map(|(text, _)| render_name(text))
        .collect();

    Ok(json!({
        "responses": responses,
        "tree": surface_node_to_json(&contents, &state.tree)?,
        "staged": {
            "nars": staged_nars,
            "narinfos": staged_infos,
        },
    }))
}

// ---------------------------------------------------------------------------
// Suite 6: `reapi`
// ---------------------------------------------------------------------------

fn reapi_alg_from_json(value: &Value) -> Result<reapi::DigestAlg, ConformanceError> {
    match value.get("alg").and_then(Value::as_str) {
        None | Some("sha256") => Ok(reapi::DigestAlg::Sha256),
        Some("blake3") => Ok(reapi::DigestAlg::Blake3),
        Some(other) => Err(err_msg(
            "alg",
            format!("unknown digest algorithm `{other}`"),
        )),
    }
}

fn reapi_digest_from_json(value: &Value) -> Result<reapi::BlobDigest, ConformanceError> {
    Ok(reapi::BlobDigest {
        alg: reapi_alg_from_json(value)?,
        hash: req_str(value, "hash")?.as_bytes().to_vec(),
        size: req_u64(value, "size")?,
    })
}

fn reapi_digest_to_json(digest: &reapi::BlobDigest) -> Value {
    match digest.alg {
        reapi::DigestAlg::Sha256 => json!({
            "hash": render_name(&digest.hash),
            "size": digest.size,
        }),
        reapi::DigestAlg::Blake3 => json!({
            "alg": "blake3",
            "hash": render_name(&digest.hash),
            "size": digest.size,
        }),
    }
}

fn eval_reapi(input: &Value) -> Result<Value, ConformanceError> {
    let empty_obj = Value::Object(Map::new());
    let config_val = input.get("config").unwrap_or(&empty_obj);
    let cfg = reapi::Config {
        instance_name: bytes_or(config_val, "instanceName", b"")?,
        action_cache_update_enabled: config_val
            .get("actionCacheUpdateEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    };

    let mut contents = InMemoryContents::new();
    let mut tree = caches_lit_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;

    let mut outputs_table: Vec<(Vec<u8>, Vec<reapi::BlobDigest>)> = Vec::new();
    if let Some(entries) = input.get("outputs").and_then(Value::as_array) {
        for entry in entries {
            let res = parse_name(
                entry
                    .get("result")
                    .ok_or_else(|| err_msg("outputs[].result", "missing `result`"))?,
            )?;
            let digests = req_array(entry, "digests")?
                .iter()
                .map(reapi_digest_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            outputs_table.push((res, digests));
        }
    }

    let mut tree_out_table: Vec<(Vec<u8>, reapi::ActionOutputs)> = Vec::new();
    if let Some(entries) = input.get("treeOutputs").and_then(Value::as_array) {
        for entry in entries {
            let res = parse_name(
                entry
                    .get("result")
                    .ok_or_else(|| err_msg("treeOutputs[].result", "missing `result`"))?,
            )?;
            let direct_blobs = entry
                .get("directBlobs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(reapi_digest_from_json)
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            let output_trees = entry
                .get("outputTrees")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(reapi_digest_from_json)
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            tree_out_table.push((
                res,
                reapi::ActionOutputs {
                    direct_blobs,
                    output_trees,
                },
            ));
        }
    }

    let mut child_table: Vec<(Vec<u8>, Vec<reapi::BlobDigest>)> = Vec::new();
    if let Some(entries) = input.get("treeChildren").and_then(Value::as_array) {
        for entry in entries {
            let bytes = parse_name(
                entry
                    .get("bytes")
                    .ok_or_else(|| err_msg("treeChildren[].bytes", "missing `bytes`"))?,
            )?;
            let digests = req_array(entry, "digests")?
                .iter()
                .map(reapi_digest_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            child_table.push((bytes, digests));
        }
    }

    let depth = input
        .get("treeDepth")
        .and_then(Value::as_u64)
        .and_then(|d| usize::try_from(d).ok())
        .unwrap_or(4);

    if !reapi::check(&contents, &tree) {
        return Ok(json!({ "error": "notWellFormed" }));
    }

    let mut responses = Vec::new();
    for req_val in req_array(input, "requests")? {
        let instance_name = bytes_or(req_val, "instanceName", b"")?;
        let call = match req_str(req_val, "call")? {
            "getCapabilities" => reapi::Call::GetCapabilities,
            "findMissing" => {
                let digests = req_array(req_val, "digests")?
                    .iter()
                    .map(reapi_digest_from_json)
                    .collect::<Result<Vec<_>, _>>()?;
                reapi::Call::FindMissing(digests)
            }
            "readBlob" => reapi::Call::ReadBlob(reapi_digest_from_json(
                req_val
                    .get("digest")
                    .ok_or_else(|| err_msg("digest", "missing `digest`"))?,
            )?),
            "writeBlob" => {
                let digest = reapi_digest_from_json(
                    req_val
                        .get("digest")
                        .ok_or_else(|| err_msg("digest", "missing `digest`"))?,
                )?;
                let bytes = parse_name(
                    req_val
                        .get("bytes")
                        .ok_or_else(|| err_msg("bytes", "missing `bytes`"))?,
                )?;
                reapi::Call::Write(reapi::Op::WriteBlob { digest, bytes })
            }
            "getActionResult" => reapi::Call::GetActionResult(reapi_digest_from_json(
                req_val
                    .get("action")
                    .ok_or_else(|| err_msg("action", "missing `action`"))?,
            )?),
            "updateActionResult" => {
                let action = reapi_digest_from_json(
                    req_val
                        .get("action")
                        .ok_or_else(|| err_msg("action", "missing `action`"))?,
                )?;
                let result = parse_name(
                    req_val
                        .get("result")
                        .ok_or_else(|| err_msg("result", "missing `result`"))?,
                )?;
                reapi::Call::Write(reapi::Op::UpdateActionResult { action, result })
            }
            other => return Err(err_msg("call", format!("unknown call `{other}`"))),
        };

        let verb = verb_name(call.verb());
        let req = reapi::Request {
            instance_name,
            call,
        };

        let (resp, next) = if tree_out_table.is_empty() {
            let outputs_fn = |result: &[u8]| -> Vec<reapi::BlobDigest> {
                outputs_table
                    .iter()
                    .find(|(k, _)| k.as_slice() == result)
                    .map(|(_, ds)| ds.clone())
                    .unwrap_or_default()
            };
            reapi::serve(&cfg, &mut contents, &outputs_fn, &req, &tree)
        } else {
            let current_snapshot = tree.clone();
            let direct_fn = |result: &[u8]| -> reapi::ActionOutputs {
                tree_out_table
                    .iter()
                    .find(|(k, _)| k.as_slice() == result)
                    .map(|(_, out)| out.clone())
                    .unwrap_or_default()
            };
            let children_fn = |bytes: &[u8]| -> Vec<reapi::BlobDigest> {
                child_table
                    .iter()
                    .find(|(k, _)| k.as_slice() == bytes)
                    .map(|(_, ds)| ds.clone())
                    .unwrap_or_default()
            };
            let precomputed = match &req.call {
                reapi::Call::GetActionResult(action) => {
                    // `GetActionResult` is read-only, so compute transitive outputs against
                    // the current immutable tree and content store.
                    let outputs_fn = |result: &[u8]| -> Vec<reapi::BlobDigest> {
                        reapi::transitive_outputs(
                            &contents,
                            &current_snapshot,
                            &direct_fn,
                            &children_fn,
                            depth,
                            result,
                        )
                    };
                    Some(reapi::get_action_result(
                        &contents,
                        &current_snapshot,
                        &outputs_fn,
                        action,
                    ))
                }
                _ => None,
            };
            if let Some(ar_opt) = precomputed {
                if req.instance_name != cfg.instance_name {
                    (
                        reapi::Response::Refused(reapi::ReapiError::InvalidInstance),
                        tree.clone(),
                    )
                } else {
                    (reapi::Response::ActionResult(ar_opt), tree.clone())
                }
            } else {
                let noop = |_: &[u8]| Vec::new();
                reapi::serve(&cfg, &mut contents, &noop, &req, &tree)
            }
        };
        tree = next;

        let mut obj = Map::new();
        obj.insert("verb".to_owned(), json!(verb));
        match resp {
            reapi::Response::Capabilities(caps) => {
                obj.insert(
                    "capabilities".to_owned(),
                    json!({
                        "instanceName": render_name(&caps.instance_name),
                        "digestFunctions": caps
                            .digest_functions
                            .iter()
                            .map(|a| a.as_str())
                            .collect::<Vec<_>>(),
                        "supportedCompressors": caps
                            .supported_compressors
                            .iter()
                            .map(|c| c.as_str())
                            .collect::<Vec<_>>(),
                        "actionCacheUpdateEnabled": caps.action_cache_update_enabled,
                    }),
                );
            }
            reapi::Response::Missing(digests) => {
                obj.insert(
                    "missing".to_owned(),
                    Value::Array(digests.iter().map(reapi_digest_to_json).collect()),
                );
            }
            reapi::Response::Blob(bytes) => {
                obj.insert("blob".to_owned(), option_bytes_to_json(bytes.as_deref()));
            }
            reapi::Response::ActionResult(result) => {
                obj.insert("result".to_owned(), option_bytes_to_json(result.as_deref()));
            }
            reapi::Response::Written => {
                obj.insert("written".to_owned(), json!(true));
            }
            reapi::Response::Refused(err) => {
                obj.insert("refused".to_owned(), json!(err.as_str()));
            }
        }
        responses.push(Value::Object(obj));
    }

    Ok(json!({
        "responses": responses,
        "tree": caches_lit_to_json(&contents, &tree),
    }))
}

// ---------------------------------------------------------------------------
// Suite 7: `oci`
// ---------------------------------------------------------------------------

fn oci_ref_from_json(value: &Value) -> Result<oci::Reference, ConformanceError> {
    if let Some(tag) = value.get("tag").and_then(Value::as_str) {
        return Ok(oci::Reference::Tag(tag.as_bytes().to_vec()));
    }
    Ok(oci::Reference::Digest(
        req_str(value, "digest")?.as_bytes().to_vec(),
    ))
}

fn eval_oci(input: &Value) -> Result<Value, ConformanceError> {
    let mut contents = InMemoryContents::new();
    let mut tree = caches_lit_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;

    if !oci::check(&contents, &tree) {
        return Ok(json!({ "error": "notWellFormed" }));
    }

    let mut responses = Vec::new();
    for call_val in req_array(input, "requests")? {
        let repo = req_str(call_val, "repo")?.as_bytes().to_vec();
        let request = match req_str(call_val, "call")? {
            "headBlob" => oci::Request::HeadBlob {
                digest: req_str(call_val, "digest")?.as_bytes().to_vec(),
            },
            "getBlob" => oci::Request::GetBlob {
                digest: req_str(call_val, "digest")?.as_bytes().to_vec(),
            },
            "deleteBlob" => oci::Request::DeleteBlob {
                digest: req_str(call_val, "digest")?.as_bytes().to_vec(),
            },
            "putBlob" => oci::Request::PutBlob {
                digest: req_str(call_val, "digest")?.as_bytes().to_vec(),
                bytes: parse_name(
                    call_val
                        .get("bytes")
                        .ok_or_else(|| err_msg("bytes", "missing `bytes`"))?,
                )?,
            },
            "mountBlob" => oci::Request::MountBlob {
                source: req_str(call_val, "from")?.as_bytes().to_vec(),
                digest: req_str(call_val, "digest")?.as_bytes().to_vec(),
            },
            "headManifest" => oci::Request::HeadManifest {
                reference: oci_ref_from_json(
                    call_val
                        .get("reference")
                        .ok_or_else(|| err_msg("reference", "missing `reference`"))?,
                )?,
            },
            "getManifest" => oci::Request::GetManifest {
                reference: oci_ref_from_json(
                    call_val
                        .get("reference")
                        .ok_or_else(|| err_msg("reference", "missing `reference`"))?,
                )?,
            },
            "putManifest" => {
                let reference = oci_ref_from_json(
                    call_val
                        .get("reference")
                        .ok_or_else(|| err_msg("reference", "missing `reference`"))?,
                )?;
                let bytes = parse_name(
                    call_val
                        .get("bytes")
                        .ok_or_else(|| err_msg("bytes", "missing `bytes`"))?,
                )?;
                let media_type = bytes_or(call_val, "mediaType", oci::DEFAULT_MEDIA_TYPE)?;
                let refs = req_array(call_val, "refs")?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.as_bytes().to_vec())
                            .ok_or_else(|| err_msg("refs[]", "expected string"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let manifest_refs = call_val
                    .get("manifestRefs")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|v| {
                                v.as_str()
                                    .map(|s| s.as_bytes().to_vec())
                                    .ok_or_else(|| err_msg("manifestRefs[]", "expected string"))
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                let subject = match call_val.get("subject") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| err_msg("subject", "expected string or null"))?
                            .as_bytes()
                            .to_vec(),
                    ),
                };
                oci::Request::PutManifest {
                    reference,
                    bytes,
                    media_type,
                    refs,
                    manifest_refs,
                    subject,
                }
            }
            "listTags" => oci::Request::ListTags,
            "referrers" => oci::Request::Referrers {
                subject: req_str(call_val, "subject")?.as_bytes().to_vec(),
            },
            "deleteManifest" => oci::Request::DeleteManifest {
                digest: req_str(call_val, "digest")?.as_bytes().to_vec(),
            },
            "deleteTag" => oci::Request::DeleteTag {
                name: req_str(call_val, "tag")?.as_bytes().to_vec(),
            },
            other => return Err(err_msg("call", format!("unknown call `{other}`"))),
        };

        let verb = verb_name(request.verb());
        let call = oci::Call { repo, request };
        let (resp, next) = oci::serve(&mut contents, &call, &tree);
        tree = next;

        let mut obj = Map::new();
        obj.insert("verb".to_owned(), json!(verb));
        match resp {
            oci::Response::Found(size) => {
                obj.insert("found".to_owned(), json!(size));
            }
            oci::Response::Blob(bytes) => {
                obj.insert("blob".to_owned(), render_name(&bytes));
            }
            oci::Response::ManifestHead {
                digest,
                size,
                media_type,
            } => {
                obj.insert("digest".to_owned(), render_name(&digest));
                obj.insert("size".to_owned(), json!(size));
                obj.insert("mediaType".to_owned(), render_name(&media_type));
            }
            oci::Response::Manifest {
                digest,
                bytes,
                media_type,
            } => {
                obj.insert("manifest".to_owned(), render_name(&bytes));
                obj.insert("digest".to_owned(), render_name(&digest));
                obj.insert("mediaType".to_owned(), render_name(&media_type));
            }
            oci::Response::Tags(names) => {
                obj.insert(
                    "tags".to_owned(),
                    Value::Array(names.iter().map(|n| render_name(n)).collect()),
                );
            }
            oci::Response::Referrers(ds) => {
                let items = ds
                    .iter()
                    .map(|r| {
                        json!({
                            "digest": render_name(&r.digest),
                            "size": r.size,
                            "mediaType": render_name(&r.media_type),
                        })
                    })
                    .collect();
                obj.insert("referrers".to_owned(), Value::Array(items));
            }
            oci::Response::Created(digest) => {
                obj.insert("created".to_owned(), render_name(&digest));
            }
            oci::Response::Mounted => {
                obj.insert("mounted".to_owned(), json!(true));
            }
            oci::Response::UploadFallback => {
                obj.insert("uploadFallback".to_owned(), json!(true));
            }
            oci::Response::Deleted => {
                obj.insert("deleted".to_owned(), json!(true));
            }
            oci::Response::Refused(err) => {
                obj.insert("refused".to_owned(), json!(err.as_str()));
            }
        }
        responses.push(Value::Object(obj));
    }

    Ok(json!({
        "responses": responses,
        "tree": caches_lit_to_json(&contents, &tree),
    }))
}

// ---------------------------------------------------------------------------
// Suite 8: `actions`
// ---------------------------------------------------------------------------

fn eval_actions(input: &Value) -> Result<Value, ConformanceError> {
    let mut contents = InMemoryContents::new();
    let mut tree = caches_lit_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;

    let mut added: Vec<(EntryPath, u64)> = Vec::new();
    if let Some(entries) = input.get("added").and_then(Value::as_array) {
        for entry in entries {
            let version = req_str(entry, "version")?.as_bytes();
            let key = parse_name(
                entry
                    .get("key")
                    .ok_or_else(|| err_msg("added[].key", "missing `key`"))?,
            )?;
            let time = req_u64(entry, "time")?;
            added.push((actions::entry_path(version, &key), time));
        }
    }

    if !tree.is_canonical() {
        return Ok(json!({ "error": "notWellFormed" }));
    }

    let mut responses = Vec::new();
    for req_val in req_array(input, "requests")? {
        let version = req_str(req_val, "version")?.as_bytes().to_vec();
        let key = parse_name(
            req_val
                .get("key")
                .ok_or_else(|| err_msg("key", "missing `key`"))?,
        )?;

        let answer = match req_str(req_val, "call")? {
            "save" => {
                if let Some(blocks_arr) = req_val.get("blocks").and_then(Value::as_array) {
                    let mut blocks = Vec::with_capacity(blocks_arr.len());
                    for b in blocks_arr {
                        let id = parse_name(
                            b.get("id")
                                .ok_or_else(|| err_msg("blocks[].id", "missing `id`"))?,
                        )?;
                        let bytes = parse_name(
                            b.get("bytes")
                                .ok_or_else(|| err_msg("blocks[].bytes", "missing `bytes`"))?,
                        )?;
                        blocks.push((id, bytes));
                    }
                    let block_list = req_array(req_val, "blockList")?
                        .iter()
                        .map(parse_name)
                        .collect::<Result<Vec<_>, _>>()?;
                    let size = req_val
                        .get("size")
                        .and_then(Value::as_u64)
                        .map(usize::try_from)
                        .transpose()
                        .map_err(|_| err_msg("size", "size exceeds usize"))?;
                    let time = req_u64(req_val, "time")?;

                    match actions::reserve(&contents, &tree, &version, &key) {
                        Err(err) => json!({ "refused": err.as_str() }),
                        Ok(mut upload) => {
                            upload.stage_all(blocks);
                            if upload.assemble(&block_list).is_none() {
                                json!({ "refused": "missingBlock" })
                            } else {
                                let commit_op = match size {
                                    Some(declared) => {
                                        upload.commit_blocks_sized(&block_list, declared)
                                    }
                                    None => upload.commit_blocks(&block_list),
                                };
                                match commit_op {
                                    None => json!({ "refused": "sizeMismatch" }),
                                    Some(op) => match actions::apply(&mut contents, &op, &tree) {
                                        Ok(next) => {
                                            added.insert(
                                                0,
                                                (actions::entry_path(&version, &key), time),
                                            );
                                            tree = next;
                                            json!({ "saved": true })
                                        }
                                        Err(err) => json!({ "refused": err.as_str() }),
                                    },
                                }
                            }
                        }
                    }
                } else {
                    let chunks = req_array(req_val, "chunks")?
                        .iter()
                        .map(parse_name)
                        .collect::<Result<Vec<_>, _>>()?;
                    let size = usize::try_from(req_u64(req_val, "size")?)
                        .map_err(|_| err_msg("size", "size exceeds usize"))?;
                    let time = req_u64(req_val, "time")?;

                    match actions::reserve(&contents, &tree, &version, &key) {
                        Err(err) => json!({ "refused": err.as_str() }),
                        Ok(mut upload) => {
                            let mut block_list = Vec::with_capacity(chunks.len());
                            for (idx, chunk) in chunks.into_iter().enumerate() {
                                let bid = format!("b{idx}").into_bytes();
                                block_list.push(bid.clone());
                                upload.stage_block(bid, chunk);
                            }
                            match upload.commit_blocks_sized(&block_list, size) {
                                None => json!({ "refused": "sizeMismatch" }),
                                Some(op) => match actions::apply(&mut contents, &op, &tree) {
                                    Ok(next) => {
                                        added
                                            .insert(0, (actions::entry_path(&version, &key), time));
                                        tree = next;
                                        json!({ "saved": true })
                                    }
                                    Err(err) => json!({ "refused": err.as_str() }),
                                },
                            }
                        }
                    }
                }
            }
            "lookup" => {
                let restore_keys = req_array(req_val, "restoreKeys")?
                    .iter()
                    .map(parse_name)
                    .collect::<Result<Vec<_>, _>>()?;
                let added_fn = |path: &[Vec<u8>]| -> Option<u64> {
                    added
                        .iter()
                        .find(|(p, _)| p.as_slice() == path)
                        .map(|(_, t)| *t)
                };
                let stamp_fn = |k: &[u8]| -> u64 {
                    actions::stamp_of(&contents, &tree, &added_fn, &version, k)
                };
                match actions::lookup(&contents, &tree, &stamp_fn, &version, &key, &restore_keys) {
                    Some((found, archive)) => json!({
                        "hit": {
                            "key": render_name(&found),
                            "archive": render_name(&archive),
                        }
                    }),
                    None => json!({ "miss": true }),
                }
            }
            "evict" => {
                match actions::apply(&mut contents, &actions::Op::Evict { version, key }, &tree) {
                    Ok(next) => {
                        tree = next;
                        json!({ "evicted": true })
                    }
                    Err(err) => json!({ "refused": err.as_str() }),
                }
            }
            "path" => {
                let ep = actions::entry_path(&version, &key);
                let decoded =
                    actions::decode_key(&actions::key_path(&actions::normalize_key(&key)));
                json!({
                    "path": render_path(&ep),
                    "decoded": option_bytes_to_json(decoded.as_deref()),
                })
            }
            other => return Err(err_msg("call", format!("unknown call `{other}`"))),
        };

        responses.push(answer);
    }

    Ok(json!({
        "responses": responses,
        "tree": caches_lit_to_json(&contents, &tree),
    }))
}

// ---------------------------------------------------------------------------
// Suite 9: `retention`
// ---------------------------------------------------------------------------

fn parse_timed_list(value: &Value, key: &str) -> Result<Vec<(EntryPath, u64)>, ConformanceError> {
    let Some(arr) = value.get(key).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let path = parse_path(
            entry
                .get("path")
                .ok_or_else(|| err_msg("timed.path", "missing `path`"))?,
        )?;
        let time = req_u64(entry, "time")?;
        out.push((path, time));
    }
    Ok(out)
}

fn row_to_json(row: &Row) -> Value {
    json!({
        "kind": if row.carried { "carried" } else { "used" },
        "path": render_path(&row.path),
        "time": row.time,
    })
}

fn retention_answer(contents: &InMemoryContents, removed: &[EntryPath], tree: &Node) -> Value {
    let side = side_of(contents, tree).unwrap_or_default();
    json!({
        "removed": removed.iter().map(|p| render_path(p)).collect::<Vec<_>>(),
        "tree": caches_lit_to_json(contents, tree),
        "side": side.iter().map(row_to_json).collect::<Vec<_>>(),
    })
}

fn eval_retention(input: &Value) -> Result<Value, ConformanceError> {
    let mut contents = InMemoryContents::new();
    let given = caches_lit_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    let added = parse_timed_list(input, "added")?;
    let batch = parse_timed_list(input, "record")?;
    let age = req_u64(input, "age")?;
    let now = req_u64(input, "now")?;

    let tree = if batch.is_empty() {
        given
    } else {
        match record_use(&mut contents, &given, &batch) {
            Some(next) => next,
            None => return Ok(json!({ "error": "corruptSide" })),
        }
    };

    let added_fn = |path: &[Vec<u8>]| -> Option<u64> {
        added
            .iter()
            .find(|(p, _)| p.as_slice() == path)
            .map(|(_, t)| *t)
    };

    match req_str(input, "surface")? {
        "reapi" => {
            if !reapi::check(&contents, &tree) {
                return Ok(json!({ "error": "notWellFormed" }));
            }
            match reapi::reapi_commit(&mut contents, age, now, &added_fn, &tree) {
                Some((removed, final_tree)) => {
                    let paths: Vec<EntryPath> =
                        removed.iter().map(reapi::ReapiEntry::path).collect();
                    Ok(retention_answer(&contents, &paths, &final_tree))
                }
                None => Ok(json!({ "error": "corruptSide" })),
            }
        }
        "oci" => {
            if !oci::check(&contents, &tree) {
                return Ok(json!({ "error": "notWellFormed" }));
            }
            match oci::oci_commit(&mut contents, age, now, &added_fn, &tree) {
                Some((removed, final_tree)) => {
                    let paths: Vec<EntryPath> = removed.iter().map(oci::OciEntry::path).collect();
                    Ok(retention_answer(&contents, &paths, &final_tree))
                }
                None => Ok(json!({ "error": "corruptSide" })),
            }
        }
        "actions" => {
            if !tree.is_canonical() {
                return Ok(json!({ "error": "notWellFormed" }));
            }
            match actions::actions_commit(&mut contents, age, now, &added_fn, &tree) {
                Some((removed, final_tree)) => {
                    let paths: Vec<EntryPath> =
                        removed.iter().map(actions::ActionsEntry::path).collect();
                    Ok(retention_answer(&contents, &paths, &final_tree))
                }
                None => Ok(json!({ "error": "corruptSide" })),
            }
        }
        other => Err(err_msg("surface", format!("unknown surface `{other}`"))),
    }
}

// ---------------------------------------------------------------------------
// Test entry points
// ---------------------------------------------------------------------------

#[test]
fn pr9_nar_vectors() {
    let count = run_suite("nar", |pair| eval_nar(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_nixbase32_vectors() {
    let count = run_suite("nixbase32", |pair| eval_nixbase32(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_storepath_vectors() {
    let count = run_suite("storepath", |pair| eval_storepath(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_narinfo_vectors() {
    let count = run_suite("narinfo", |pair| eval_narinfo(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_nixcache_vectors() {
    let count = run_suite("nixcache", |pair| eval_nixcache(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_reapi_vectors() {
    let count = run_suite("reapi", |pair| eval_reapi(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_oci_vectors() {
    let count = run_suite("oci", |pair| eval_oci(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_actions_vectors() {
    let count = run_suite("actions", |pair| eval_actions(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_retention_vectors() {
    let count = run_suite("retention", |pair| eval_retention(&pair.input));
    assert!(count > 0);
}

#[test]
fn pr9_all_suites_covered() {
    let root = vectors_root();
    let mut total = 0usize;
    for suite in PR9_SUITES {
        let pairs = match discover_vectors(&root, suite) {
            Ok(p) => p,
            Err(err) => panic!("missing suite `{suite}`: {err}"),
        };
        assert!(!pairs.is_empty(), "suite `{suite}` must have vectors");
        total += pairs.len();
    }
    assert_eq!(total, 95);
}
