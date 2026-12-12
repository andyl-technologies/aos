//! Conformance replay of all 9 PR 9 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `nar`, `nixbase32`, `storepath`, `narinfo`, `nixcache`, `reapi`,
//! `oci`, `actions`, and `retention` (`Reference/Surface.lean`,
//! `Reference/Protocols.lean`, `Reference/Caches.lean`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use terrane_authz::Verb;
use terrane_cache_core::layout::{CacheContents, InMemoryContents, sha256_hex, valid_hash};
use terrane_catalog::{AccessTouch, EntryKind, GENESIS_HASH, NsRetention, RecallSet, Variant};
use terrane_conformance::tree_json::{parse_name, parse_path, render_name, render_path};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::{Digest, valid_name};
use terrane_core::ident::{blake3_hash, hex_decode, hex_encode};
use terrane_core::tree::Node;
use terrane_format::manifest::store_file;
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
// Test-local `FixtureSide` matching `Reference/Caches.lean::FixtureSide`
// ---------------------------------------------------------------------------

mod fixture_side {
    use terrane_cache_core::layout::{CacheContents, InMemoryContents};
    use terrane_core::tree::Node;

    pub type EntryPath = Vec<Vec<u8>>;

    pub const SIDE_DIR: &[u8] = b".terrane";
    pub const USED_FILE: &[u8] = b"used";

    pub fn dir_at(tree: &Node, path: &[&[u8]]) -> Vec<(Vec<u8>, Node)> {
        match tree.lookup(path) {
            Some(Node::Dir(entries)) => entries.clone(),
            _ => Vec::new(),
        }
    }

    pub fn find_entry<'a>(name: &[u8], entries: &'a [(Vec<u8>, Node)]) -> Option<&'a Node> {
        entries
            .iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v)
    }

    pub fn insert_entry(
        name: Vec<u8>,
        node: Node,
        entries: &[(Vec<u8>, Node)],
    ) -> Vec<(Vec<u8>, Node)> {
        let mut out: Vec<(Vec<u8>, Node)> = entries
            .iter()
            .filter(|(k, _)| k != &name)
            .cloned()
            .collect();
        out.push((name, node));
        out.sort_by(|(a, _), (b, _)| a.cmp(b));
        out
    }

    pub fn erase_entry(name: &[u8], entries: &[(Vec<u8>, Node)]) -> Vec<(Vec<u8>, Node)> {
        entries
            .iter()
            .filter(|(k, _)| k.as_slice() != name)
            .cloned()
            .collect()
    }

    pub fn set_entry(tree: &Node, dir_name: &[u8], entry_name: &[u8], value: Node) -> Node {
        let top = match tree {
            Node::Dir(entries) => entries.as_slice(),
            _ => &[],
        };
        let sub = dir_at(tree, &[dir_name]);
        let next_sub = insert_entry(entry_name.to_vec(), value, &sub);
        Node::Dir(insert_entry(dir_name.to_vec(), Node::Dir(next_sub), top))
    }

    pub fn bytes_of(contents: &InMemoryContents, node: Option<&Node>) -> Option<Vec<u8>> {
        match node {
            Some(Node::File { content, .. }) => contents.read(content),
            _ => None,
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Row {
        pub carried: bool,
        pub path: EntryPath,
        pub time: u64,
    }

    pub fn split_lines_strict(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
        if bytes.is_empty() {
            return Some(Vec::new());
        }
        if bytes.last().copied() != Some(0x0A) {
            return None;
        }
        let mut lines = Vec::new();
        let mut cur = Vec::new();
        for &b in bytes {
            if b == 0x0A {
                lines.push(std::mem::take(&mut cur));
            } else {
                cur.push(b);
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
        Some(lines)
    }

    pub fn split_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut lines = Vec::new();
        let mut cur = Vec::new();
        for &b in bytes {
            if b == 0x0A {
                lines.push(std::mem::take(&mut cur));
            } else {
                cur.push(b);
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
        lines
    }

    pub fn unlines(lines: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            out.extend_from_slice(line);
            out.push(0x0A);
        }
        out
    }

    fn parse_u64(bs: &[u8]) -> Option<u64> {
        if bs.is_empty() {
            return None;
        }
        let mut acc = 0u64;
        for &b in bs {
            if !b.is_ascii_digit() {
                return None;
            }
            acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        }
        Some(acc)
    }

    fn split_slash(bs: &[u8]) -> Option<EntryPath> {
        if bs.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        let mut cur = Vec::new();
        for &b in bs {
            if b == b'/' {
                if cur.is_empty() {
                    return None;
                }
                out.push(std::mem::take(&mut cur));
            } else {
                cur.push(b);
            }
        }
        if cur.is_empty() {
            return None;
        }
        out.push(cur);
        Some(out)
    }

    fn join_slash(path: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, seg) in path.iter().enumerate() {
            if idx > 0 {
                out.push(b'/');
            }
            out.extend_from_slice(seg);
        }
        out
    }

    fn parse_row(line: &[u8]) -> Option<Row> {
        if line.len() < 4 || line[1] != b' ' {
            return None;
        }
        let carried = match line[0] {
            b'c' => true,
            b'u' => false,
            _ => return None,
        };
        let rest = &line[2..];
        let sp = rest.iter().position(|&b| b == b' ')?;
        let time = parse_u64(&rest[..sp])?;
        let path = split_slash(&rest[sp + 1..])?;
        Some(Row {
            carried,
            path,
            time,
        })
    }

    pub fn side_of(contents: &InMemoryContents, tree: &Node) -> Option<Vec<Row>> {
        match tree.lookup(&[SIDE_DIR, USED_FILE]) {
            None => Some(Vec::new()),
            Some(node) => {
                let bs = bytes_of(contents, Some(node))?;
                let ls = split_lines_strict(&bs)?;
                ls.iter().map(|l| parse_row(l)).collect()
            }
        }
    }

    pub fn time_of(carried: bool, side: &[Row], path: &[Vec<u8>]) -> u64 {
        side.iter()
            .filter(|r| r.carried == carried && r.path.as_slice() == path)
            .map(|r| r.time)
            .max()
            .unwrap_or(0)
    }

    fn format_row(r: &Row) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if r.carried { b'c' } else { b'u' });
        out.push(b' ');
        out.extend_from_slice(r.time.to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(&join_slash(&r.path));
        out
    }

    fn row_lt(a: &Row, b: &Row) -> bool {
        if a.path != b.path {
            a.path < b.path
        } else {
            a.carried && !b.carried
        }
    }

    fn insert_row(rows: &mut Vec<Row>, r: Row) {
        if let Some(existing) = rows
            .iter_mut()
            .find(|hd| hd.path == r.path && hd.carried == r.carried)
        {
            existing.time = existing.time.max(r.time);
            return;
        }
        let pos = rows
            .iter()
            .position(|hd| row_lt(&r, hd))
            .unwrap_or(rows.len());
        rows.insert(pos, r);
    }

    pub fn normalize_rows(rows: Vec<Row>) -> Vec<Row> {
        let mut acc = Vec::new();
        for r in rows {
            insert_row(&mut acc, r);
        }
        acc
    }

    pub fn write_side(contents: &mut InMemoryContents, tree: &Node, rows: Vec<Row>) -> Node {
        let norm = normalize_rows(rows);
        let lines: Vec<Vec<u8>> = norm.iter().map(format_row).collect();
        let file = contents.file(&unlines(&lines));
        set_entry(tree, SIDE_DIR, USED_FILE, file)
    }

    pub fn record_use(
        contents: &mut InMemoryContents,
        tree: &Node,
        batch: &[(EntryPath, u64)],
    ) -> Option<Node> {
        let mut rows = side_of(contents, tree)?;
        for (p, t) in batch {
            rows.push(Row {
                carried: false,
                path: p.clone(),
                time: *t,
            });
        }
        Some(write_side(contents, tree, rows))
    }

    pub fn squash_tree<F>(
        contents: &mut InMemoryContents,
        side: &[Row],
        added_fn: &F,
        surv_paths: &[EntryPath],
        tree: &Node,
    ) -> Node
    where
        F: Fn(&[Vec<u8>]) -> Option<u64>,
    {
        let mut rows = Vec::with_capacity(surv_paths.len() * 2);
        for p in surv_paths {
            let carried = added_fn(p).unwrap_or_else(|| time_of(true, side, p));
            let used = time_of(false, side, p);
            rows.push(Row {
                carried: true,
                path: p.clone(),
                time: carried,
            });
            rows.push(Row {
                carried: false,
                path: p.clone(),
                time: used,
            });
        }
        write_side(contents, tree, rows)
    }
}

use fixture_side::{EntryPath, Row, dir_at, erase_entry, find_entry, insert_entry, set_entry};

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
        nix::NixError::StagingFull => json!("stagingFull"),
        nix::NixError::Recalled => json!("recalled"),
    }
}

fn nix_body_to_json(body: &[u8]) -> Value {
    if body.contains(&0) {
        json!({ "hex": hex_encode(body) })
    } else {
        render_name(body)
    }
}

fn opt_usize_strict(value: &Value, key: &str, default: usize) -> Result<usize, ConformanceError> {
    match value.get(key) {
        None => Ok(default),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                err_msg(key, format!("expected non-negative integer for `{key}`"))
            })?;
            usize::try_from(n).map_err(|_| err_msg(key, format!("`{key}` exceeds usize")))
        }
    }
}

fn eval_nixcache(input: &Value) -> Result<Value, ConformanceError> {
    let empty_obj = Value::Object(Map::new());
    let config_val = match input.get("config") {
        None => &empty_obj,
        Some(v) if v.is_object() => v,
        Some(_) => return Err(err_msg("config", "`config` must be a JSON object")),
    };
    let priority = match config_val.get("priority") {
        None => 40,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| err_msg("priority", "expected u64 for `priority`"))?,
    };
    let allow_dangling = match config_val.get("allowDangling") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| err_msg("allowDangling", "expected bool for `allowDangling`"))?,
    };
    let cfg = nix::Config {
        store_dir: bytes_or(config_val, "storeDir", DEFAULT_STORE_DIR)?,
        priority,
        allow_dangling,
        max_staged_per_key: opt_usize_strict(
            config_val,
            "maxStagedPerKey",
            nix::DEFAULT_MAX_STAGED_PER_KEY,
        )?,
        max_staged_infos: opt_usize_strict(
            config_val,
            "maxStagedInfos",
            nix::DEFAULT_MAX_STAGED_INFOS,
        )?,
        max_staged_nars: opt_usize_strict(
            config_val,
            "maxStagedNars",
            nix::DEFAULT_MAX_STAGED_NARS,
        )?,
    };

    let mut decomp = nix::TableDecompressor::new();
    if let Some(entries_val) = input.get("decompress") {
        let entries = entries_val
            .as_array()
            .ok_or_else(|| err_msg("decompress", "`decompress` must be an array"))?;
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
    let init_tree = surface_node_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    if init_tree != Node::Dir(Vec::new()) {
        return Err(err_msg("tree", "nixcache initial tree must be empty"));
    }

    let mut state = nix::ServeState::default();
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

        if let Some(at_val) = req_val.get("at") {
            let now = at_val
                .as_u64()
                .ok_or_else(|| err_msg("at", "expected u64 for `at`"))?;
            state = nix::tick(now, state);
        }

        let verb_json = match nix::route(method, &path, &body, GENESIS_HASH) {
            Some(routed) => json!(verb_name(routed.verb())),
            None => Value::Null,
        };

        let (resp, next) = nix::request(&cfg, &decomp, method, &path, &body, state, GENESIS_HASH);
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

    let projected_tree = nix::project_tree(&cfg, &mut contents, &state);
    let staged_nars: Vec<Value> = state
        .nars
        .iter()
        .map(|(h, _, _, _)| render_name(h))
        .collect();
    let staged_infos: Vec<Value> = state
        .infos
        .iter()
        .map(|(text, _, _, _)| render_name(text))
        .collect();

    Ok(json!({
        "responses": responses,
        "tree": surface_node_to_json(&contents, &projected_tree)?,
        "staged": {
            "nars": staged_nars,
            "narinfos": staged_infos,
        },
    }))
}

// ---------------------------------------------------------------------------
// Suite 6: `reapi` (`Reference/Caches.lean::ReapiCommand`)
// ---------------------------------------------------------------------------

const REAPI_CAS_DIR: &[u8] = b"cas";
const REAPI_AC_DIR: &[u8] = b"ac";

fn reapi_alg_from_json(value: &Value) -> Result<reapi::DigestAlg, ConformanceError> {
    match value.get("alg") {
        None => Ok(reapi::DigestAlg::Sha256),
        Some(v) => match v.as_str() {
            Some("sha256") => Ok(reapi::DigestAlg::Sha256),
            Some("blake3") => Ok(reapi::DigestAlg::Blake3),
            Some(other) => Err(err_msg(
                "alg",
                format!("unknown digest algorithm `{other}`"),
            )),
            None => Err(err_msg("alg", "`alg` must be a string")),
        },
    }
}

fn reapi_digest_from_json_checked(
    value: &Value,
) -> Result<Option<reapi::BlobDigest>, ConformanceError> {
    let alg = reapi_alg_from_json(value)?;
    let hash = req_str(value, "hash")?.as_bytes().to_vec();
    let size_val = value
        .get("size")
        .ok_or_else(|| err_msg("size", "missing `size`"))?;
    let Some(size) = size_val.as_u64() else {
        if size_val.is_number() {
            // Non-negative integer exceeding `u64::MAX` (e.g. `2^64`) represents an
            // out-of-range digest size refused with `InvalidDigest`.
            return Ok(None);
        }
        return Err(err_msg("size", "missing u64 `size`"));
    };
    Ok(Some(reapi::BlobDigest { alg, hash, size }))
}

fn reapi_digest_from_json(value: &Value) -> Result<reapi::BlobDigest, ConformanceError> {
    reapi_digest_from_json_checked(value)?
        .ok_or_else(|| err_msg("size", "digest size exceeds u64::MAX"))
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

fn reapi_alg_of_dir(name: &[u8]) -> Option<reapi::DigestAlg> {
    if name == reapi::DigestAlg::Sha256.dir() {
        Some(reapi::DigestAlg::Sha256)
    } else if name == reapi::DigestAlg::Blake3.dir() {
        Some(reapi::DigestAlg::Blake3)
    } else {
        None
    }
}

fn reapi_parse_tree_to_catalog(
    contents: &InMemoryContents,
    tree: &Node,
) -> Option<reapi::CatalogState> {
    if !tree.is_canonical() {
        return None;
    }
    let Node::Dir(root) = tree else {
        return None;
    };
    let mut st = reapi::CatalogState::default();
    for (top_name, top_node) in root {
        if top_name.as_slice() == REAPI_CAS_DIR {
            let Node::Dir(alg_dirs) = top_node else {
                return None;
            };
            for (alg_bytes, alg_node) in alg_dirs {
                let alg = reapi_alg_of_dir(alg_bytes)?;
                let Node::Dir(files) = alg_node else {
                    return None;
                };
                for (hash_bytes, file_node) in files {
                    if !valid_hash(hash_bytes) {
                        return None;
                    }
                    let Node::File {
                        executable: false,
                        content,
                        ..
                    } = file_node
                    else {
                        return None;
                    };
                    let bs = contents.read(content)?;
                    if bs.is_empty() || reapi::digest_of(alg, &bs).hash != *hash_bytes {
                        return None;
                    }
                    st.cas_blobs.insert((alg, hash_bytes.clone()), bs);
                }
            }
        } else if top_name.as_slice() == REAPI_AC_DIR {
            let Node::Dir(alg_dirs) = top_node else {
                return None;
            };
            for (alg_bytes, alg_node) in alg_dirs {
                let alg = reapi_alg_of_dir(alg_bytes)?;
                let Node::Dir(files) = alg_node else {
                    return None;
                };
                for (hash_bytes, file_node) in files {
                    if !valid_hash(hash_bytes) {
                        return None;
                    }
                    let Node::File {
                        executable: false,
                        content,
                        ..
                    } = file_node
                    else {
                        return None;
                    };
                    let bs = contents.read(content)?;
                    let sz = bs.len() as u64;
                    st.ac_results.insert((alg, hash_bytes.clone(), sz), bs);
                }
            }
        } else if top_name.as_slice() == fixture_side::SIDE_DIR {
            // Fixture side directory is allowed and preserved.
        } else {
            return None;
        }
    }
    Some(st)
}

fn reapi_set_alg_node(
    tree: &Node,
    top: &[u8],
    alg: reapi::DigestAlg,
    hash: &[u8],
    node: Node,
) -> Node {
    let entries = dir_at(tree, &[top, alg.dir()]);
    let updated = insert_entry(hash.to_vec(), node, &entries);
    set_entry(tree, top, alg.dir(), Node::Dir(updated))
}

fn reapi_drop_alg_node(tree: &Node, top: &[u8], alg: reapi::DigestAlg, hash: &[u8]) -> Node {
    let entries = dir_at(tree, &[top, alg.dir()]);
    let updated = erase_entry(hash, &entries);
    set_entry(tree, top, alg.dir(), Node::Dir(updated))
}

fn reapi_project_catalog(
    contents: &mut InMemoryContents,
    base: &Node,
    st: &reapi::CatalogState,
) -> Node {
    let mut tree = base.clone();
    for ((alg, hash), bs) in &st.cas_blobs {
        let f = contents.file(bs);
        tree = reapi_set_alg_node(&tree, REAPI_CAS_DIR, *alg, hash, f);
    }
    for ((alg, hash, _), res) in &st.ac_results {
        let f = contents.file(res);
        tree = reapi_set_alg_node(&tree, REAPI_AC_DIR, *alg, hash, f);
    }
    tree
}

fn eval_reapi(input: &Value) -> Result<Value, ConformanceError> {
    let empty_obj = Value::Object(Map::new());
    let config_val = match input.get("config") {
        None => &empty_obj,
        Some(v) if v.is_object() => v,
        Some(_) => return Err(err_msg("config", "`config` must be an object")),
    };
    let action_cache_update_enabled = match config_val.get("actionCacheUpdateEnabled") {
        None => true,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| err_msg("actionCacheUpdateEnabled", "expected bool"))?,
    };
    let cfg = reapi::Config {
        instance_name: bytes_or(config_val, "instanceName", b"")?,
        action_cache_update_enabled,
    };

    let mut contents = InMemoryContents::new();
    let tree = caches_lit_from_json(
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

    let mut file_table: Vec<(Vec<u8>, Vec<reapi::BlobDigest>)> = Vec::new();
    if let Some(entries) = input.get("treeFiles").and_then(Value::as_array) {
        for entry in entries {
            let bytes = parse_name(
                entry
                    .get("bytes")
                    .ok_or_else(|| err_msg("treeFiles[].bytes", "missing `bytes`"))?,
            )?;
            let digests = req_array(entry, "digests")?
                .iter()
                .map(reapi_digest_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            file_table.push((bytes, digests));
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

    let corrupt_results: Vec<Vec<u8>> = match input.get("corruptResults").and_then(Value::as_array)
    {
        Some(arr) => arr.iter().map(parse_name).collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let corrupt_trees: Vec<Vec<u8>> = match input.get("corruptTrees").and_then(Value::as_array) {
        Some(arr) => arr.iter().map(parse_name).collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    let depth = match input.get("treeDepth") {
        None => 4usize,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| err_msg("treeDepth", "expected u64"))?;
            usize::try_from(n).map_err(|_| err_msg("treeDepth", "exceeds usize"))?
        }
    };

    let Some(mut st) = reapi_parse_tree_to_catalog(&contents, &tree) else {
        return Ok(json!({ "error": "notWellFormed" }));
    };

    let direct_fn = |result: &[u8]| -> Option<reapi::ActionOutputs> {
        if corrupt_results.iter().any(|r| r.as_slice() == result) {
            return None;
        }
        if let Some((_, ao)) = tree_out_table.iter().find(|(k, _)| k.as_slice() == result) {
            return Some(ao.clone());
        }
        let direct_blobs = outputs_table
            .iter()
            .find(|(k, _)| k.as_slice() == result)
            .map(|(_, ds)| ds.clone())
            .unwrap_or_default();
        Some(reapi::ActionOutputs {
            direct_blobs,
            output_trees: Vec::new(),
        })
    };

    let parse_dir_fn = |bytes: &[u8]| -> Option<(Vec<reapi::BlobDigest>, Vec<reapi::BlobDigest>)> {
        if corrupt_trees.iter().any(|t| t.as_slice() == bytes) {
            return None;
        }
        let files = file_table
            .iter()
            .find(|(k, _)| k.as_slice() == bytes)
            .map(|(_, ds)| ds.clone())
            .unwrap_or_default();
        let children = child_table
            .iter()
            .find(|(k, _)| k.as_slice() == bytes)
            .map(|(_, ds)| ds.clone())
            .unwrap_or_default();
        Some((files, children))
    };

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
                reapi::Call::WriteBlob { digest, bytes }
            }
            "getActionResult" => reapi::Call::GetActionResult(reapi_digest_from_json(
                req_val
                    .get("action")
                    .ok_or_else(|| err_msg("action", "missing `action`"))?,
            )?),
            "updateActionResult" | "updateActionResultChecked" => {
                let action_opt = reapi_digest_from_json_checked(
                    req_val
                        .get("action")
                        .ok_or_else(|| err_msg("action", "missing `action`"))?,
                )?;
                let result = parse_name(
                    req_val
                        .get("result")
                        .ok_or_else(|| err_msg("result", "missing `result`"))?,
                )?;
                match action_opt {
                    Some(action) => reapi::Call::UpdateActionResult { action, result },
                    None => {
                        let resp = if instance_name != cfg.instance_name {
                            reapi::Response::Refused(reapi::ReapiError::InvalidInstance)
                        } else if !cfg.action_cache_update_enabled {
                            reapi::Response::Refused(reapi::ReapiError::PermissionDenied)
                        } else {
                            reapi::Response::Refused(reapi::ReapiError::InvalidDigest)
                        };
                        let mut obj = Map::new();
                        obj.insert("verb".to_owned(), json!(verb_name(Verb::Commit)));
                        if let reapi::Response::Refused(err) = resp {
                            obj.insert("refused".to_owned(), json!(err.as_str()));
                        }
                        responses.push(Value::Object(obj));
                        continue;
                    }
                }
            }
            other => return Err(err_msg("call", format!("unknown call `{other}`"))),
        };

        let verb = verb_name(call.verb());
        let req = reapi::Request {
            instance_name,
            call,
        };
        let (resp, next) = reapi::serve(&cfg, &direct_fn, &parse_dir_fn, depth, &req, &st);
        st = next;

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

    let projected = reapi_project_catalog(&mut contents, &tree, &st);
    Ok(json!({
        "responses": responses,
        "tree": caches_lit_to_json(&contents, &projected),
    }))
}

// ---------------------------------------------------------------------------
// Suite 7: `oci` (`Reference/Caches.lean::OciCommand`)
// ---------------------------------------------------------------------------

const OCI_BLOBS_DIR: &[u8] = b"blobs";
const OCI_SHA256_DIR: &[u8] = b"sha256";
const OCI_REPOS_DIR: &[u8] = b"repos";
const OCI_MANIFEST_REFS_DIR: &[u8] = b"manifest-refs";
const OCI_MANIFESTS_DIR: &[u8] = b"manifests";
const OCI_MEDIA_TYPES_DIR: &[u8] = b"media-types";
const OCI_REFS_DIR: &[u8] = b"refs";
const OCI_SUBJECTS_DIR: &[u8] = b"subjects";
const OCI_TAGS_DIR: &[u8] = b"tags";
const OCI_TARGET_PREFIX: &[u8] = b"../manifests/";

fn oci_repo_to_dir_key(repo: &[u8]) -> Vec<u8> {
    repo.iter()
        .map(|&b| if b == b'/' { b':' } else { b })
        .collect()
}

fn oci_dir_key_to_repo(key: &[u8]) -> Vec<u8> {
    key.iter()
        .map(|&b| if b == b':' { b'/' } else { b })
        .collect()
}

fn oci_parse_tag_target(link: &[u8]) -> Option<Vec<u8>> {
    link.strip_prefix(OCI_TARGET_PREFIX).map(<[u8]>::to_vec)
}

fn oci_parse_tree_to_catalog(
    contents: &InMemoryContents,
    tree: &Node,
) -> Option<(oci::CatalogState, Vec<Vec<u8>>)> {
    if !tree.is_canonical() {
        return None;
    }
    let Node::Dir(root) = tree else {
        return None;
    };
    let mut st = oci::CatalogState::empty();
    let mut repo_names: Vec<Vec<u8>> = Vec::new();

    for (top_name, top_node) in root {
        if top_name.as_slice() == OCI_BLOBS_DIR {
            let Node::Dir(sub) = top_node else {
                return None;
            };
            for (alg_name, alg_node) in sub {
                if alg_name.as_slice() != OCI_SHA256_DIR {
                    return None;
                }
                let Node::Dir(files) = alg_node else {
                    return None;
                };
                for (h, fnode) in files {
                    if !valid_hash(h) {
                        return None;
                    }
                    let Node::File {
                        executable: false,
                        content,
                        ..
                    } = fnode
                    else {
                        return None;
                    };
                    let bs = contents.read(content)?;
                    if sha256_hex(&bs) != *h {
                        return None;
                    }
                    st.blobs.insert(h.clone(), bs);
                }
            }
        } else if top_name.as_slice() == OCI_REPOS_DIR
            || top_name.as_slice() == fixture_side::SIDE_DIR
        {
            // Handled below or preserved.
        } else {
            return None;
        }
    }

    for (repo_dir_key, repo_node) in dir_at(tree, &[OCI_REPOS_DIR]) {
        let repo = oci_dir_key_to_repo(&repo_dir_key);
        if !oci::valid_repo(&repo) {
            return None;
        }
        repo_names.push(repo.clone());
        let Node::Dir(subdirs) = &repo_node else {
            return None;
        };
        for (sd_name, sd_node) in subdirs {
            if ![
                OCI_MANIFEST_REFS_DIR,
                OCI_MANIFESTS_DIR,
                OCI_MEDIA_TYPES_DIR,
                OCI_REFS_DIR,
                OCI_SUBJECTS_DIR,
                OCI_TAGS_DIR,
            ]
            .contains(&sd_name.as_slice())
            {
                return None;
            }
            if !matches!(sd_node, Node::Dir(_)) {
                return None;
            }
        }

        let man_entries = dir_at(&repo_node, &[OCI_MANIFESTS_DIR]);
        let mt_entries = dir_at(&repo_node, &[OCI_MEDIA_TYPES_DIR]);
        let ref_entries = dir_at(&repo_node, &[OCI_REFS_DIR]);
        let mref_entries = dir_at(&repo_node, &[OCI_MANIFEST_REFS_DIR]);
        let subj_entries = dir_at(&repo_node, &[OCI_SUBJECTS_DIR]);
        let tag_entries = dir_at(&repo_node, &[OCI_TAGS_DIR]);

        let mut present_digests: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (d, mnode) in &man_entries {
            let Node::File {
                executable: false,
                content,
                ..
            } = mnode
            else {
                return None;
            };
            let bs = contents.read(content)?;
            if oci::digest_of(&bs) != *d {
                return None;
            }
            present_digests.insert(d.clone());

            let media_type = match find_entry(d, &mt_entries) {
                Some(Node::File {
                    executable: false,
                    content: mref,
                    ..
                }) => contents
                    .read(mref)
                    .unwrap_or_else(|| oci::DEFAULT_MEDIA_TYPE.to_vec()),
                _ => oci::DEFAULT_MEDIA_TYPE.to_vec(),
            };
            let blob_refs = match find_entry(d, &ref_entries) {
                Some(Node::File {
                    executable: false,
                    content: rref,
                    ..
                }) => fixture_side::split_lines(&contents.read(rref).unwrap_or_default()),
                _ => Vec::new(),
            };
            for bh in &blob_refs {
                if !valid_hash(bh) || !st.blobs.contains_key(bh) {
                    return None;
                }
            }
            let manifest_refs = match find_entry(d, &mref_entries) {
                Some(Node::File {
                    executable: false,
                    content: mrref,
                    ..
                }) => fixture_side::split_lines(&contents.read(mrref).unwrap_or_default()),
                _ => Vec::new(),
            };
            let subject = match find_entry(d, &subj_entries) {
                Some(Node::File {
                    executable: false,
                    content: sref,
                    ..
                }) => contents.read(sref),
                _ => None,
            };
            if let Some(s) = &subject {
                if oci::parse_digest(s).is_none() || s == d {
                    return None;
                }
                st.referrers.insert(
                    (repo.clone(), s.clone(), d.clone()),
                    oci::ReferrerMeta {
                        size: bs.len() as u64,
                        media_type: media_type.clone(),
                    },
                );
            }
            let (content_ref, _) = store_file(&bs).ok()?;
            st.manifests.insert(
                (repo.clone(), d.clone()),
                (
                    bs,
                    oci::ManifestMeta {
                        media_type,
                        blob_refs,
                        manifest_refs,
                        subject,
                        content_ref,
                    },
                ),
            );
        }

        for (d, _) in &ref_entries {
            if !present_digests.contains(d) {
                return None;
            }
        }
        for (d, _) in &mref_entries {
            if !present_digests.contains(d) {
                return None;
            }
        }
        for (d, _) in &mt_entries {
            if !present_digests.contains(d) {
                return None;
            }
        }
        for (d, _) in &subj_entries {
            if !present_digests.contains(d) {
                return None;
            }
        }

        for ((r, _), (_, mmeta)) in &st.manifests {
            if r == &repo {
                for child in &mmeta.manifest_refs {
                    if oci::parse_digest(child).is_none() {
                        return None;
                    }
                    let Some((_, cmeta)) = st.manifests.get(&(repo.clone(), child.clone())) else {
                        return None;
                    };
                    if !cmeta.manifest_refs.is_empty() {
                        return None;
                    }
                }
            }
        }

        for (tname, tnode) in &tag_entries {
            if !oci::valid_tag(tname) {
                return None;
            }
            let Node::Symlink(link) = tnode else {
                return None;
            };
            let target = oci_parse_tag_target(link)?;
            if !present_digests.contains(&target) {
                return None;
            }
            st.tags.insert((repo.clone(), tname.clone()), target);
        }
    }

    Some((st, repo_names))
}

fn oci_build_repo_node(
    contents: &mut InMemoryContents,
    st: &oci::CatalogState,
    repo: &[u8],
) -> Node {
    let mut man_refs = Vec::new();
    let mut mans = Vec::new();
    let mut mts = Vec::new();
    let mut refs = Vec::new();
    let mut subjs = Vec::new();
    for ((r, d), (bs, mmeta)) in &st.manifests {
        if r.as_slice() != repo {
            continue;
        }
        if !mmeta.manifest_refs.is_empty() {
            let f = contents.file(&fixture_side::unlines(&mmeta.manifest_refs));
            man_refs = insert_entry(d.clone(), f, &man_refs);
        }
        let mf = contents.file(bs);
        mans = insert_entry(d.clone(), mf, &mans);
        let mtf = contents.file(&mmeta.media_type);
        mts = insert_entry(d.clone(), mtf, &mts);
        let rf = contents.file(&fixture_side::unlines(&mmeta.blob_refs));
        refs = insert_entry(d.clone(), rf, &refs);
        if let Some(s) = &mmeta.subject {
            let sf = contents.file(s);
            subjs = insert_entry(d.clone(), sf, &subjs);
        }
    }
    let mut tag_es = Vec::new();
    for ((r, t), d) in &st.tags {
        if r.as_slice() == repo {
            let mut link = OCI_TARGET_PREFIX.to_vec();
            link.extend_from_slice(d);
            tag_es = insert_entry(t.clone(), Node::Symlink(link), &tag_es);
        }
    }
    Node::Dir(vec![
        (OCI_MANIFEST_REFS_DIR.to_vec(), Node::Dir(man_refs)),
        (OCI_MANIFESTS_DIR.to_vec(), Node::Dir(mans)),
        (OCI_MEDIA_TYPES_DIR.to_vec(), Node::Dir(mts)),
        (OCI_REFS_DIR.to_vec(), Node::Dir(refs)),
        (OCI_SUBJECTS_DIR.to_vec(), Node::Dir(subjs)),
        (OCI_TAGS_DIR.to_vec(), Node::Dir(tag_es)),
    ])
}

fn oci_project_catalog(
    contents: &mut InMemoryContents,
    base: &Node,
    touched_repos: &[Vec<u8>],
    blobs_touched: bool,
    st: &oci::CatalogState,
) -> Node {
    let mut tree = if blobs_touched || !st.blobs.is_empty() {
        let mut entries = Vec::new();
        for (h, bs) in &st.blobs {
            let f = contents.file(bs);
            entries = insert_entry(h.clone(), f, &entries);
        }
        set_entry(base, OCI_BLOBS_DIR, OCI_SHA256_DIR, Node::Dir(entries))
    } else {
        base.clone()
    };

    let mut all_repos: Vec<Vec<u8>> = Vec::new();
    for r in touched_repos {
        if !all_repos.contains(r) {
            all_repos.push(r.clone());
        }
    }
    for repo in all_repos {
        let rnode = oci_build_repo_node(contents, st, &repo);
        tree = set_entry(&tree, OCI_REPOS_DIR, &oci_repo_to_dir_key(&repo), rnode);
    }
    tree
}

fn oci_ref_from_json(value: &Value) -> Result<oci::Reference, ConformanceError> {
    if let Some(tag_val) = value.get("tag") {
        let tag = tag_val
            .as_str()
            .ok_or_else(|| err_msg("reference.tag", "`tag` must be a string"))?;
        return Ok(oci::Reference::Tag(tag.as_bytes().to_vec()));
    }
    Ok(oci::Reference::Digest(
        req_str(value, "digest")?.as_bytes().to_vec(),
    ))
}

fn eval_oci(input: &Value) -> Result<Value, ConformanceError> {
    let mut contents = InMemoryContents::new();
    let tree = caches_lit_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;

    let Some((mut st, mut touched_repos)) = oci_parse_tree_to_catalog(&contents, &tree) else {
        return Ok(json!({ "error": "notWellFormed" }));
    };

    let mut blobs_touched = false;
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
        let (resp, next) = oci::serve(&call, &st, GENESIS_HASH, &[]);
        st = next;

        let accepted = !matches!(resp, oci::Response::Refused(_));
        if accepted {
            match &call.request {
                oci::Request::PutManifest { .. }
                | oci::Request::DeleteManifest { .. }
                | oci::Request::DeleteTag { .. } => {
                    if !touched_repos.contains(&call.repo) {
                        touched_repos.push(call.repo.clone());
                    }
                }
                oci::Request::PutBlob { .. } | oci::Request::DeleteBlob { .. } => {
                    blobs_touched = true;
                }
                _ => {}
            }
        }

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

    let projected = oci_project_catalog(&mut contents, &tree, &touched_repos, blobs_touched, &st);
    Ok(json!({
        "responses": responses,
        "tree": caches_lit_to_json(&contents, &projected),
    }))
}

// ---------------------------------------------------------------------------
// Suite 8: `actions` (`Reference/Caches.lean::ActionsCommand`)
// ---------------------------------------------------------------------------

fn unescape_legacy_actions(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let decoded = match (bytes[i + 1], bytes[i + 2]) {
                (b'2', b'f') => b'/',
                (b'2', b'5') => b'%',
                (b'0', b'0') => 0x00,
                (b'2', b'e') => b'.',
                (b'0', b'a') => b'\n',
                (b'0', b'd') => b'\r',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

fn decode_fixture_actions_key(rel: &[Vec<u8>]) -> Option<Vec<u8>> {
    match rel {
        [] => None,
        [single] => {
            if let Some(stem) = single.strip_suffix(b".") {
                unescape_legacy_actions(stem)
            } else {
                actions::unesc_nul(single)
            }
        }
        _ => {
            let last = rel.last()?;
            let stem = last.strip_suffix(b".")?;
            let mut joined = Vec::new();
            for seg in &rel[..rel.len() - 1] {
                joined.extend_from_slice(seg);
            }
            joined.extend_from_slice(stem);
            unescape_legacy_actions(&joined)
        }
    }
}

fn collect_fixture_files(
    contents: &InMemoryContents,
    node: &Node,
    pfx: &mut Vec<Vec<u8>>,
    out: &mut Vec<(EntryPath, Vec<u8>)>,
) {
    match node {
        Node::File { content, .. } => {
            if let Some(bs) = contents.read(content) {
                out.push((pfx.clone(), bs));
            }
        }
        Node::Symlink(_) => {}
        Node::Dir(entries) => {
            for (name, child) in entries {
                pfx.push(name.clone());
                collect_fixture_files(contents, child, pfx, out);
                pfx.pop();
            }
        }
    }
}

type FixtureActionsEntry = (Vec<u8>, Vec<u8>, Vec<u8>, EntryPath, u64);

fn extract_fixture_actions_entries(
    contents: &InMemoryContents,
    tree: &Node,
    side: &[Row],
    added: &[(Vec<u8>, Vec<u8>, u64)],
) -> Vec<FixtureActionsEntry> {
    let Node::Dir(top) = tree else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (ver, vnode) in top {
        if !valid_hash(ver) {
            continue;
        }
        let mut files = Vec::new();
        let mut pfx = Vec::new();
        collect_fixture_files(contents, vnode, &mut pfx, &mut files);
        for (rel, arch) in files {
            let Some(k) = decode_fixture_actions_key(&rel) else {
                continue;
            };
            if actions::valid_key(&k) && actions::normalize_key(&k) == k {
                let mut full_path = Vec::with_capacity(1 + rel.len());
                full_path.push(ver.clone());
                full_path.extend(rel);
                let add_t = added
                    .iter()
                    .find(|(av, ak, _)| av == ver && actions::normalize_key(ak) == k)
                    .map(|(_, _, t)| *t);
                let ts = add_t.unwrap_or_else(|| fixture_side::time_of(true, side, &full_path));
                out.push((ver.clone(), k, arch, full_path, ts));
            }
        }
    }
    out
}

fn actions_project_catalog(
    contents: &mut InMemoryContents,
    base: &Node,
    st: &actions::CatalogState,
) -> Node {
    let mut tree = match base.lookup(&[fixture_side::SIDE_DIR]) {
        Some(side_node) => Node::Dir(vec![(fixture_side::SIDE_DIR.to_vec(), side_node.clone())]),
        None => Node::Dir(Vec::new()),
    };
    for ((ver, norm_k), (arch, _)) in &st.entries {
        let f = contents.file(arch);
        tree = set_entry(&tree, ver, &actions::esc_nul(norm_k), f);
    }
    tree
}

fn eval_actions(input: &Value) -> Result<Value, ConformanceError> {
    let mut contents = InMemoryContents::new();
    let tree = caches_lit_from_json(
        &mut contents,
        input
            .get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;

    let mut added: Vec<(Vec<u8>, Vec<u8>, u64)> = Vec::new();
    if let Some(entries) = input.get("added").and_then(Value::as_array) {
        for entry in entries {
            let version = req_str(entry, "version")?.as_bytes().to_vec();
            let key = parse_name(
                entry
                    .get("key")
                    .ok_or_else(|| err_msg("added[].key", "missing `key`"))?,
            )?;
            let time = req_u64(entry, "time")?;
            added.push((version, key, time));
        }
    }

    if !tree.is_canonical() {
        return Ok(json!({ "error": "notWellFormed" }));
    }

    let (corrupt_fixture_side, side_rows) = match fixture_side::side_of(&contents, &tree) {
        Some(rows) => (false, rows),
        None => (true, Vec::new()),
    };

    let mut st = actions::CatalogState::empty();
    for (ver, k, arch, _, ts) in
        extract_fixture_actions_entries(&contents, &tree, &side_rows, &added)
    {
        st.entries.insert((ver, k), (arch, ts));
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
                    let size = match req_val.get("size") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(
                            v.as_u64()
                                .ok_or_else(|| err_msg("size", "expected u64 for `size`"))?,
                        ),
                    };
                    let time = req_u64(req_val, "time")?;

                    match actions::reserve(&st, &version, &key) {
                        Err(err) => json!({ "refused": err.as_str() }),
                        Ok(upload) => {
                            let staged = upload.stage_all(blocks);
                            if staged.assemble(&block_list).is_none() {
                                json!({ "refused": "missingBlock" })
                            } else {
                                let commit_op = match size {
                                    Some(declared) => {
                                        staged.commit_blocks_sized(&block_list, declared)
                                    }
                                    None => staged.commit_blocks(&block_list),
                                };
                                match commit_op {
                                    None => json!({ "refused": "sizeMismatch" }),
                                    Some(op) => {
                                        match actions::apply(&op, time, &st, GENESIS_HASH, &[]) {
                                            Ok(next) => {
                                                st = next;
                                                json!({ "saved": true })
                                            }
                                            Err(err) => json!({ "refused": err.as_str() }),
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let chunks = req_array(req_val, "chunks")?
                        .iter()
                        .map(parse_name)
                        .collect::<Result<Vec<_>, _>>()?;
                    let size = req_u64(req_val, "size")?;
                    let time = req_u64(req_val, "time")?;

                    match actions::reserve(&st, &version, &key) {
                        Err(err) => json!({ "refused": err.as_str() }),
                        Ok(mut upload) => {
                            let mut block_list = Vec::with_capacity(chunks.len());
                            for (idx, chunk) in chunks.into_iter().enumerate() {
                                let bid = format!("b{idx}").into_bytes();
                                block_list.push(bid.clone());
                                upload = upload.stage_block(bid, chunk);
                            }
                            match upload.commit_blocks_sized(&block_list, size) {
                                None => json!({ "refused": "sizeMismatch" }),
                                Some(op) => match actions::apply(&op, time, &st, GENESIS_HASH, &[])
                                {
                                    Ok(next) => {
                                        st = next;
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
                if corrupt_fixture_side {
                    json!({ "refused": "corruptSide" })
                } else {
                    match actions::lookup(&st, &version, &key, &restore_keys) {
                        Some((found, archive)) => json!({
                            "hit": {
                                "key": render_name(&found),
                                "archive": render_name(&archive),
                            }
                        }),
                        None => json!({ "miss": true }),
                    }
                }
            }
            "evict" => match actions::evict(&version, &key, &st, 0) {
                Ok(next) => {
                    st = next;
                    json!({ "evicted": true })
                }
                Err(err) => json!({ "refused": err.as_str() }),
            },
            "path" => {
                let mk = actions::actions_key(&version, &key);
                let dec = actions::decode_actions_key(&mk).map(|(_, k)| k);
                json!({
                    "key": render_name(&mk),
                    "decoded": option_bytes_to_json(dec.as_deref()),
                })
            }
            other => return Err(err_msg("call", format!("unknown call `{other}`"))),
        };

        responses.push(answer);
    }

    let projected = actions_project_catalog(&mut contents, &tree, &st);
    Ok(json!({
        "responses": responses,
        "tree": caches_lit_to_json(&contents, &projected),
    }))
}

// ---------------------------------------------------------------------------
// Suite 9: `retention` (`Reference/Caches.lean::RetentionCommand`)
// ---------------------------------------------------------------------------

fn mk_var_id(tag: &[u8]) -> Digest {
    Digest::new(blake3_hash(tag))
}

fn remove_path(path: &[Vec<u8>], tree: &Node) -> Node {
    match (path, tree) {
        ([], t) => t.clone(),
        ([name], Node::Dir(es)) => Node::Dir(erase_entry(name, es)),
        ([name, rest @ ..], Node::Dir(es)) => match find_entry(name, es) {
            Some(child) => Node::Dir(insert_entry(name.clone(), remove_path(rest, child), es)),
            None => Node::Dir(es.clone()),
        },
        (_, t) => t.clone(),
    }
}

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
    let side = fixture_side::side_of(contents, tree).unwrap_or_default();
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
        match fixture_side::record_use(&mut contents, &given, &batch) {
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
    let ns_ret = NsRetention {
        idle_ttl: Some(age.saturating_add(1)),
        quota_bytes: None,
    };
    let empty_recalls = RecallSet::empty();

    match req_str(input, "surface")? {
        "reapi" => {
            let Some(st) = reapi_parse_tree_to_catalog(&contents, &tree) else {
                return Ok(json!({ "error": "notWellFormed" }));
            };
            let Some(side) = fixture_side::side_of(&contents, &tree) else {
                return Ok(json!({ "error": "corruptSide" }));
            };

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
            let mut file_table: Vec<(Vec<u8>, Vec<reapi::BlobDigest>)> = Vec::new();
            if let Some(entries) = input.get("treeFiles").and_then(Value::as_array) {
                for entry in entries {
                    let bytes = parse_name(
                        entry
                            .get("bytes")
                            .ok_or_else(|| err_msg("treeFiles[].bytes", "missing `bytes`"))?,
                    )?;
                    let digests = req_array(entry, "digests")?
                        .iter()
                        .map(reapi_digest_from_json)
                        .collect::<Result<Vec<_>, _>>()?;
                    file_table.push((bytes, digests));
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
            let corrupt_results: Vec<Vec<u8>> =
                match input.get("corruptResults").and_then(Value::as_array) {
                    Some(arr) => arr.iter().map(parse_name).collect::<Result<Vec<_>, _>>()?,
                    None => Vec::new(),
                };
            let corrupt_trees: Vec<Vec<u8>> =
                match input.get("corruptTrees").and_then(Value::as_array) {
                    Some(arr) => arr.iter().map(parse_name).collect::<Result<Vec<_>, _>>()?,
                    None => Vec::new(),
                };
            let depth = match input.get("treeDepth") {
                None => 4usize,
                Some(v) => usize::try_from(
                    v.as_u64()
                        .ok_or_else(|| err_msg("treeDepth", "expected u64"))?,
                )
                .map_err(|_| err_msg("treeDepth", "exceeds usize"))?,
            };

            let direct_fn = |result: &[u8]| -> Option<reapi::ActionOutputs> {
                if corrupt_results.iter().any(|r| r.as_slice() == result) {
                    return None;
                }
                if let Some((_, ao)) = tree_out_table.iter().find(|(k, _)| k.as_slice() == result) {
                    return Some(ao.clone());
                }
                let direct_blobs = outputs_table
                    .iter()
                    .find(|(k, _)| k.as_slice() == result)
                    .map(|(_, ds)| ds.clone())
                    .unwrap_or_default();
                Some(reapi::ActionOutputs {
                    direct_blobs,
                    output_trees: Vec::new(),
                })
            };
            let parse_dir_fn =
                |bytes: &[u8]| -> Option<(Vec<reapi::BlobDigest>, Vec<reapi::BlobDigest>)> {
                    if corrupt_trees.iter().any(|t| t.as_slice() == bytes) {
                        return None;
                    }
                    let files = file_table
                        .iter()
                        .find(|(k, _)| k.as_slice() == bytes)
                        .map(|(_, ds)| ds.clone())
                        .unwrap_or_default();
                    let children = child_table
                        .iter()
                        .find(|(k, _)| k.as_slice() == bytes)
                        .map(|(_, ds)| ds.clone())
                        .unwrap_or_default();
                    Some((files, children))
                };

            let mut ac_entries = Vec::new();
            for ((alg, h, sz), res) in &st.ac_results {
                let path = vec![REAPI_AC_DIR.to_vec(), alg.dir().to_vec(), h.clone()];
                let carried =
                    added_fn(&path).unwrap_or_else(|| fixture_side::time_of(true, &side, &path));
                let used = fixture_side::time_of(false, &side, &path);
                let d = reapi::BlobDigest {
                    alg: *alg,
                    hash: h.clone(),
                    size: *sz,
                };
                let key = reapi::action_key(&d);
                let mut tag = reapi::REAPI_AC_NAMESPACE.to_vec();
                tag.push(0x00);
                tag.extend_from_slice(&key);
                let cid = reapi::action_result_content_id(res);
                let v = Variant {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key,
                    variant_id: mk_var_id(&tag),
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_var_id(b"reapi-ac-writer"),
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: carried,
                    metadata: res.clone(),
                    kind: EntryKind::Live,
                };
                let touch = (used != 0).then(|| AccessTouch {
                    target_ns: v.ns.clone(),
                    target_key: v.key.clone(),
                    target_variant_id: v.variant_id,
                    last_used: used,
                });
                ac_entries.push((v, path, *alg, h.clone(), touch));
            }

            let mut cas_entries = Vec::new();
            for ((alg, h), bs) in &st.cas_blobs {
                let path = vec![REAPI_CAS_DIR.to_vec(), alg.dir().to_vec(), h.clone()];
                let carried =
                    added_fn(&path).unwrap_or_else(|| fixture_side::time_of(true, &side, &path));
                let used = fixture_side::time_of(false, &side, &path);
                let d = reapi::BlobDigest {
                    alg: *alg,
                    hash: h.clone(),
                    size: bs.len() as u64,
                };
                let key = reapi::action_key(&d);
                let mut tag = reapi::REAPI_CAS_NAMESPACE.to_vec();
                tag.push(0x00);
                tag.extend_from_slice(&key);
                let cid = reapi::cas_blob_content_id(bs);
                let v = Variant {
                    ns: reapi::REAPI_CAS_NAMESPACE.to_vec(),
                    key,
                    variant_id: mk_var_id(&tag),
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_var_id(b"reapi-cas-writer"),
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: carried,
                    metadata: bs.clone(),
                    kind: EntryKind::Live,
                };
                let touch = (used != 0).then(|| AccessTouch {
                    target_ns: v.ns.clone(),
                    target_key: v.key.clone(),
                    target_variant_id: v.variant_id,
                    last_used: used,
                });
                cas_entries.push((v, path, *alg, h.clone(), d, touch));
            }

            let mut all_variants: Vec<Variant> = ac_entries.iter().map(|e| e.0.clone()).collect();
            all_variants.extend(cas_entries.iter().map(|e| e.0.clone()));
            let mut touches: Vec<AccessTouch> =
                ac_entries.iter().filter_map(|e| e.4.clone()).collect();
            touches.extend(cas_entries.iter().filter_map(|e| e.5.clone()));

            let store = st.to_store();
            let result_bytes_of =
                |v: &Variant| (v.ns == reapi::REAPI_AC_NAMESPACE).then(|| v.metadata.clone());
            let blob_digest_of = |v: &Variant| {
                cas_entries
                    .iter()
                    .find(|e| e.0.variant_id == v.variant_id)
                    .map(|e| e.4.clone())
            };
            let plan = reapi::plan_reapi_retention(
                &store,
                &direct_fn,
                &parse_dir_fn,
                depth,
                &result_bytes_of,
                &blob_digest_of,
                ns_ret,
                ns_ret,
                &|_| 0,
                &|_| true,
                &empty_recalls,
                &touches,
                now,
                &all_variants,
            );
            let survived = |v: &Variant| plan.surviving_variants.contains(v);

            let mut removed_paths = Vec::new();
            let mut surv_paths = Vec::new();
            let mut swept = tree;
            for (v, path, alg, h, _) in &ac_entries {
                if survived(v) {
                    surv_paths.push(path.clone());
                } else {
                    removed_paths.push(path.clone());
                    swept = reapi_drop_alg_node(&swept, REAPI_AC_DIR, *alg, h);
                }
            }
            for (v, path, alg, h, _, _) in &cas_entries {
                if survived(v) {
                    surv_paths.push(path.clone());
                } else {
                    removed_paths.push(path.clone());
                    swept = reapi_drop_alg_node(&swept, REAPI_CAS_DIR, *alg, h);
                }
            }
            let final_tree =
                fixture_side::squash_tree(&mut contents, &side, &added_fn, &surv_paths, &swept);
            Ok(retention_answer(&contents, &removed_paths, &final_tree))
        }
        "oci" => {
            let Some((st, _)) = oci_parse_tree_to_catalog(&contents, &tree) else {
                return Ok(json!({ "error": "notWellFormed" }));
            };
            let Some(side) = fixture_side::side_of(&contents, &tree) else {
                return Ok(json!({ "error": "corruptSide" }));
            };

            let mut man_entries = Vec::new();
            for ((repo, d), (bs, mmeta)) in &st.manifests {
                let path = vec![
                    OCI_REPOS_DIR.to_vec(),
                    oci_repo_to_dir_key(repo),
                    OCI_MANIFESTS_DIR.to_vec(),
                    d.clone(),
                ];
                let carried =
                    added_fn(&path).unwrap_or_else(|| fixture_side::time_of(true, &side, &path));
                let used = fixture_side::time_of(false, &side, &path);
                let k = oci::manifest_key(repo, d);
                let mut tag = oci::OCI_NAMESPACE.to_vec();
                tag.push(0x00);
                tag.extend_from_slice(&k);
                let cid = oci::oci_manifest_content_id(bs);
                let meta_bytes = oci::encode_manifest_meta(mmeta).unwrap_or_default();
                let v = Variant {
                    ns: oci::OCI_NAMESPACE.to_vec(),
                    key: k,
                    variant_id: mk_var_id(&tag),
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_var_id(b"oci-writer"),
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: carried,
                    metadata: meta_bytes,
                    kind: EntryKind::Live,
                };
                let touch = (used != 0).then(|| AccessTouch {
                    target_ns: v.ns.clone(),
                    target_key: v.key.clone(),
                    target_variant_id: v.variant_id,
                    last_used: used,
                });
                man_entries.push((v, path, repo.clone(), d.clone(), touch));
            }

            let mut tag_entries = Vec::new();
            for ((repo, tname), target) in &st.tags {
                let mpath = vec![
                    OCI_REPOS_DIR.to_vec(),
                    oci_repo_to_dir_key(repo),
                    OCI_MANIFESTS_DIR.to_vec(),
                    target.clone(),
                ];
                let carried =
                    added_fn(&mpath).unwrap_or_else(|| fixture_side::time_of(true, &side, &mpath));
                let used = fixture_side::time_of(false, &side, &mpath);
                let k = oci::tag_key(repo, tname);
                let mut tag = oci::OCI_NAMESPACE.to_vec();
                tag.push(0x00);
                tag.extend_from_slice(&k);
                let payload = oci::encode_tag_meta(target);
                let cid = oci::oci_tag_content_id(&payload);
                let v = Variant {
                    ns: oci::OCI_NAMESPACE.to_vec(),
                    key: k,
                    variant_id: mk_var_id(&tag),
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_var_id(b"oci-writer"),
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: carried,
                    metadata: payload,
                    kind: EntryKind::Live,
                };
                let touch = (used != 0).then(|| AccessTouch {
                    target_ns: v.ns.clone(),
                    target_key: v.key.clone(),
                    target_variant_id: v.variant_id,
                    last_used: used,
                });
                tag_entries.push((v, touch));
            }

            let mut blob_entries = Vec::new();
            for (h, bs) in &st.blobs {
                let path = vec![OCI_BLOBS_DIR.to_vec(), OCI_SHA256_DIR.to_vec(), h.clone()];
                let carried =
                    added_fn(&path).unwrap_or_else(|| fixture_side::time_of(true, &side, &path));
                let used = fixture_side::time_of(false, &side, &path);
                let k = oci::blob_key(h);
                let mut tag = oci::OCI_NAMESPACE.to_vec();
                tag.push(0x00);
                tag.extend_from_slice(&k);
                let cid = oci::oci_blob_content_id(bs);
                let meta_bytes = oci::inline_blob_meta(bs)
                    .and_then(|bm| oci::encode_blob_meta(&bm))
                    .unwrap_or_default();
                let v = Variant {
                    ns: oci::OCI_NAMESPACE.to_vec(),
                    key: k,
                    variant_id: mk_var_id(&tag),
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_var_id(b"oci-writer"),
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: carried,
                    metadata: meta_bytes,
                    kind: EntryKind::Live,
                };
                let touch = (used != 0).then(|| AccessTouch {
                    target_ns: v.ns.clone(),
                    target_key: v.key.clone(),
                    target_variant_id: v.variant_id,
                    last_used: used,
                });
                blob_entries.push((v, path, h.clone(), touch));
            }

            let mut all_variants: Vec<Variant> = tag_entries.iter().map(|e| e.0.clone()).collect();
            all_variants.extend(man_entries.iter().map(|e| e.0.clone()));
            all_variants.extend(blob_entries.iter().map(|e| e.0.clone()));
            let mut touches: Vec<AccessTouch> =
                tag_entries.iter().filter_map(|e| e.1.clone()).collect();
            touches.extend(man_entries.iter().filter_map(|e| e.4.clone()));
            touches.extend(blob_entries.iter().filter_map(|e| e.3.clone()));

            let plan = oci::plan_oci_retention_fixpoint(
                ns_ret,
                &|_| 0,
                &|_| true,
                &empty_recalls,
                &touches,
                now,
                &all_variants,
            );
            let survived = |v: &Variant| plan.surviving_variants.contains(v);

            let mut removed_mans = Vec::new();
            let mut surv_paths = Vec::new();
            for (v, path, repo, d, _) in &man_entries {
                if survived(v) {
                    surv_paths.push(path.clone());
                } else {
                    removed_mans.push((path.clone(), repo.clone(), d.clone()));
                }
            }
            let mut removed_blobs = Vec::new();
            for (v, path, h, _) in &blob_entries {
                if survived(v) {
                    surv_paths.push(path.clone());
                } else {
                    removed_blobs.push((path.clone(), h.clone()));
                }
            }

            let mut removed_paths: Vec<EntryPath> =
                removed_mans.iter().map(|(p, _, _)| p.clone()).collect();
            removed_paths.extend(removed_blobs.iter().map(|(p, _)| p.clone()));

            let is_idx = |repo: &[u8], d: &[u8]| -> bool {
                st.manifests
                    .get(&(repo.to_vec(), d.to_vec()))
                    .is_some_and(|(_, mmeta)| !mmeta.manifest_refs.is_empty())
            };
            let mut ordered_rem: Vec<_> = removed_mans
                .iter()
                .filter(|(_, r, d)| is_idx(r, d))
                .cloned()
                .collect();
            ordered_rem.extend(
                removed_mans
                    .iter()
                    .filter(|(_, r, d)| !is_idx(r, d))
                    .cloned(),
            );

            let mut swept = tree;
            for (_, repo, d) in &ordered_rem {
                let rkey = oci_repo_to_dir_key(repo);
                let rnode = swept
                    .lookup(&[OCI_REPOS_DIR, &rkey])
                    .cloned()
                    .unwrap_or_else(|| Node::Dir(Vec::new()));
                let tags_kept: Vec<(Vec<u8>, Node)> = dir_at(&rnode, &[OCI_TAGS_DIR])
                    .into_iter()
                    .filter(|(_, tn)| match tn {
                        Node::Symlink(link) => oci_parse_tag_target(&link).as_deref() != Some(d),
                        _ => true,
                    })
                    .collect();
                let updated_repo = Node::Dir(vec![
                    (
                        OCI_MANIFEST_REFS_DIR.to_vec(),
                        Node::Dir(erase_entry(d, &dir_at(&rnode, &[OCI_MANIFEST_REFS_DIR]))),
                    ),
                    (
                        OCI_MANIFESTS_DIR.to_vec(),
                        Node::Dir(erase_entry(d, &dir_at(&rnode, &[OCI_MANIFESTS_DIR]))),
                    ),
                    (
                        OCI_MEDIA_TYPES_DIR.to_vec(),
                        Node::Dir(erase_entry(d, &dir_at(&rnode, &[OCI_MEDIA_TYPES_DIR]))),
                    ),
                    (
                        OCI_REFS_DIR.to_vec(),
                        Node::Dir(erase_entry(d, &dir_at(&rnode, &[OCI_REFS_DIR]))),
                    ),
                    (
                        OCI_SUBJECTS_DIR.to_vec(),
                        Node::Dir(erase_entry(d, &dir_at(&rnode, &[OCI_SUBJECTS_DIR]))),
                    ),
                    (OCI_TAGS_DIR.to_vec(), Node::Dir(tags_kept)),
                ]);
                swept = set_entry(&swept, OCI_REPOS_DIR, &rkey, updated_repo);
            }
            for (_, h) in &removed_blobs {
                let cur = dir_at(&swept, &[OCI_BLOBS_DIR, OCI_SHA256_DIR]);
                swept = set_entry(
                    &swept,
                    OCI_BLOBS_DIR,
                    OCI_SHA256_DIR,
                    Node::Dir(erase_entry(h, &cur)),
                );
            }
            let final_tree =
                fixture_side::squash_tree(&mut contents, &side, &added_fn, &surv_paths, &swept);
            Ok(retention_answer(&contents, &removed_paths, &final_tree))
        }
        "actions" => {
            if !tree.is_canonical() {
                return Ok(json!({ "error": "notWellFormed" }));
            }
            let Some(side) = fixture_side::side_of(&contents, &tree) else {
                return Ok(json!({ "error": "corruptSide" }));
            };

            let raw_entries = extract_fixture_actions_entries(&contents, &tree, &side, &[]);
            let mut act_entries = Vec::with_capacity(raw_entries.len());
            for (ver, k, arch, path, _) in raw_entries {
                let carried =
                    added_fn(&path).unwrap_or_else(|| fixture_side::time_of(true, &side, &path));
                let used = fixture_side::time_of(false, &side, &path);
                let mk = actions::actions_key(&ver, &k);
                let mut tag = actions::ACTIONS_NAMESPACE.to_vec();
                tag.push(0x00);
                tag.extend_from_slice(&mk);
                let cid = actions::actions_archive_content_id(&arch);
                let v = Variant {
                    ns: actions::ACTIONS_NAMESPACE.to_vec(),
                    key: mk,
                    variant_id: mk_var_id(&tag),
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_var_id(b"actions-writer"),
                    raw_signature: Vec::new(),
                    labels: Vec::new(),
                    attested_at: carried,
                    metadata: Vec::new(),
                    kind: EntryKind::Live,
                };
                let touch = (used != 0).then(|| AccessTouch {
                    target_ns: v.ns.clone(),
                    target_key: v.key.clone(),
                    target_variant_id: v.variant_id,
                    last_used: used,
                });
                act_entries.push((v, path, touch));
            }

            let all_variants: Vec<Variant> = act_entries.iter().map(|e| e.0.clone()).collect();
            let touches: Vec<AccessTouch> =
                act_entries.iter().filter_map(|e| e.2.clone()).collect();
            let plan = actions::plan_actions_retention(
                ns_ret,
                &|_| 0,
                None,
                &empty_recalls,
                &touches,
                now,
                &all_variants,
            );
            let survived = |v: &Variant| plan.surviving_variants.contains(v);

            let mut removed_paths = Vec::new();
            let mut surv_paths = Vec::new();
            let mut swept = tree;
            for (v, path, _) in &act_entries {
                if survived(v) {
                    surv_paths.push(path.clone());
                } else {
                    removed_paths.push(path.clone());
                    swept = remove_path(path, &swept);
                }
            }
            let final_tree =
                fixture_side::squash_tree(&mut contents, &side, &added_fn, &surv_paths, &swept);
            Ok(retention_answer(&contents, &removed_paths, &final_tree))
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
    assert_eq!(total, 121);
}
