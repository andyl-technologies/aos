//! Conformance replay of all 7 PR 8 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `index`, `view`, `composefs`, `overlay`, `mount`, `realize`, and
//! `fuse` (`Reference/Surface.lean`, `Reference/Index.lean`).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use terrane_conformance::tree_json::{
    parse_digest_value, parse_name, parse_node, parse_path, render_content_ref, render_digest,
    render_name, render_node, render_path,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_core::tree::Node;
use terrane_fuse::{
    Dirent, FuseConfig, FuseEnv, FuseState, Reply, Request, WriteOp, step as fuse_step,
};
use terrane_index::{
    IndexBuilder, IndexError, IndexView, MountAttr, Payload, Row, diagnose, file_id, index_id,
};
use terrane_mount::composefs;
use terrane_mount::mount::{
    Config as MountConfig, MountCall, MountConn, MountStat, image_mount, image_setup,
    listing as mount_listing, read_only_config, read_only_mount, writable_mount, writable_setup,
};
use terrane_mount::overlay::{
    Change, Edit, Layer, Special, Upper, commit as overlay_commit, edits as overlay_edits,
};
use terrane_mount::realize::{MountStack, RealizeHost, Seen, fuse_sees, image_sees};
use terrane_mount::surface::{ReaderMode, View, components};

const PR8_SUITES: &[&str] = &[
    "index",
    "view",
    "composefs",
    "overlay",
    "mount",
    "realize",
    "fuse",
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

fn req_bool(value: &Value, key: &str) -> Result<bool, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| err_msg(key, format!("missing bool `{key}`")))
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

fn octal(n: u32) -> String {
    format!("0{n:o}")
}

fn unoctal(s: &str) -> Result<u32, ConformanceError> {
    if s.is_empty() {
        return Err(err_msg("octal", "empty octal string"));
    }
    let mut val = 0u32;
    for ch in s.chars() {
        if !('0'..='7').contains(&ch) {
            return Err(err_msg("octal", format!("not octal: {s}")));
        }
        val = val * 8 + (ch as u32 - '0' as u32);
    }
    Ok(val)
}

fn path_text(path: &[Vec<u8>]) -> Result<String, ConformanceError> {
    let mut parts = Vec::with_capacity(path.len());
    for component in path {
        parts.push(text_of(component)?);
    }
    Ok(parts.join("/"))
}

fn parse_bytes_field(j: &Value) -> Result<Vec<u8>, ConformanceError> {
    if let Some(hex_str) = j.get("hex").and_then(Value::as_str) {
        return hex_decode(hex_str)
            .map_err(|_| err_msg("hex", format!("not lowercase hexadecimal: {hex_str}")));
    }
    Ok(req_str(j, "text")?.as_bytes().to_vec())
}

fn insert_bytes_field(obj: &mut Map<String, Value>, bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(s) => {
            obj.insert("text".to_owned(), Value::String(s.to_owned()));
        }
        Err(_) => {
            obj.insert("hex".to_owned(), Value::String(hex_encode(bytes)));
        }
    }
}

/// Parses a literal-content `TREE` matching `Reference.Surface.nodeFromJson`.
fn parse_surface_tree(j: &Value) -> Result<Node<Vec<u8>>, ConformanceError> {
    if let Some(file) = j.get("file") {
        let executable = file
            .get("executable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bytes = parse_bytes_field(file)?;
        return Ok(Node::File {
            executable,
            size: bytes.len() as u64,
            content: ContentRef::Inline(bytes),
        });
    }
    if let Some(target) = j.get("symlink").and_then(Value::as_str) {
        return Ok(Node::Symlink(target.as_bytes().to_vec()));
    }
    let dir = j
        .get("dir")
        .and_then(Value::as_object)
        .ok_or_else(|| err_msg("tree", "expected file, symlink, or dir"))?;
    let mut entries = Vec::with_capacity(dir.len());
    for (name, child) in dir {
        entries.push((name.as_bytes().to_vec(), parse_surface_tree(child)?));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Node::Dir(entries))
}

/// Renders a literal-content `TREE` matching `Reference.Surface.nodeToJson`.
fn render_surface_tree(node: &Node<Vec<u8>>) -> Result<Value, ConformanceError> {
    match node {
        Node::File {
            executable,
            content: ContentRef::Inline(bytes),
            ..
        } => {
            let mut file_obj = Map::new();
            file_obj.insert("executable".to_owned(), Value::Bool(*executable));
            insert_bytes_field(&mut file_obj, bytes);
            Ok(json!({ "file": Value::Object(file_obj) }))
        }
        Node::File {
            content: ContentRef::Chunked(_),
            ..
        } => Err(err_msg("tree", "chunked content in surface tree")),
        Node::Symlink(target) => Ok(json!({ "symlink": text_of(target)? })),
        Node::Dir(entries) => {
            let mut dir_obj = Map::new();
            for (name, child) in entries {
                dir_obj.insert(text_of(name)?, render_surface_tree(child)?);
            }
            Ok(json!({ "dir": Value::Object(dir_obj) }))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared `Reference.Index` helpers
// ---------------------------------------------------------------------------

struct FileSpec {
    content: Digest,
    sealed: Digest,
    bytes: Option<Vec<u8>>,
    verity: Vec<u8>,
    resident: bool,
}

fn parse_files(j: &Value) -> Result<Vec<FileSpec>, ConformanceError> {
    let Some(items) = j.get("files").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let content = parse_digest_value(
            item.get("content")
                .ok_or_else(|| err_msg("file.content", "missing `content`"))?,
        )?;
        let bytes = match item.get("bytes") {
            Some(v) => Some(parse_name(v)?),
            None => None,
        };
        let sealed = match &bytes {
            Some(b) => file_id(b),
            None => parse_digest_value(
                item.get("sealed")
                    .ok_or_else(|| err_msg("file.sealed", "missing `sealed`"))?,
            )?,
        };
        let verity = match item.get("verity").and_then(Value::as_str) {
            Some(digits) => hex_decode(digits)
                .map_err(|_| err_msg("file.verity", format!("invalid hex: {digits}")))?,
            None => Vec::new(),
        };
        let resident = item
            .get("resident")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        out.push(FileSpec {
            content,
            sealed,
            bytes,
            verity,
            resident,
        });
    }
    Ok(out)
}

fn content_digest(content: &ContentRef) -> Digest {
    match content {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    }
}

fn sealing_of(files: &[FileSpec], content: &ContentRef) -> Digest {
    let target = content_digest(content);
    files
        .iter()
        .find(|f| f.content == target)
        .map_or(Digest::ZERO, |f| f.sealed)
}

fn file_of<'a>(files: &'a [FileSpec], sealed: &Digest) -> Option<&'a FileSpec> {
    files.iter().find(|f| &f.sealed == sealed)
}

fn render_attr(attr: &MountAttr) -> Value {
    json!({
        "kind": attr.kind.as_str(),
        "mode": octal(attr.mode),
        "uid": attr.uid,
        "gid": attr.gid,
        "nlink": attr.nlink,
        "size": attr.size,
        "blocks": attr.blocks,
        "time": attr.time,
    })
}

fn render_row(row: &Row) -> Value {
    match &row.payload {
        Payload::File {
            executable,
            size,
            content,
            sealed,
        } => json!({
            "parent": row.parent,
            "name": render_name(&row.name),
            "kind": "file",
            "executable": executable,
            "size": size,
            "content": render_content_ref(content),
            "sealed": render_digest(sealed),
        }),
        Payload::Symlink { target } => json!({
            "parent": row.parent,
            "name": render_name(&row.name),
            "kind": "symlink",
            "target": render_name(target),
        }),
        Payload::Dir {
            first,
            count,
            links,
        } => json!({
            "parent": row.parent,
            "name": render_name(&row.name),
            "kind": "directory",
            "first": first,
            "count": count,
            "links": links,
        }),
    }
}

// ---------------------------------------------------------------------------
// 1. index (`Reference.Index.index`)
// ---------------------------------------------------------------------------

fn eval_index(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;

    if let Some(file_val) = j.get("file") {
        let bytes = parse_name(file_val)?;
        return Ok(json!({ "id": render_digest(&file_id(&bytes)) }));
    }

    if let Some(hex_str) = j.get("hex").and_then(Value::as_str) {
        let bytes = hex_decode(hex_str).map_err(|_| err_msg("hex", "not lowercase hexadecimal"))?;
        let diag = diagnose(&bytes);
        return match IndexView::validate(&bytes) {
            Ok(view) => {
                assert_eq!(diag, None);
                let entries: Vec<Value> = view.rows().iter().map(render_row).collect();
                Ok(json!({
                    "valid": true,
                    "checks": true,
                    "tree": render_node(&view.rebuild_tree()),
                    "entries": entries,
                }))
            }
            Err(_) => Ok(json!({
                "valid": false,
                "checks": false,
                "problem": diag.map(|p| p.as_str()),
            })),
        };
    }

    let tree_val = j
        .get("tree")
        .ok_or_else(|| err_msg("tree", "missing `tree`"))?;
    let tree = parse_node(tree_val)?;
    if !tree.is_canonical() {
        return Ok(json!({ "error": "notCanonical", "input": "tree" }));
    }

    let files = parse_files(j)?;
    let bytes = match IndexBuilder::compile(&tree, |content| sealing_of(&files, content)) {
        Ok(b) => b,
        Err(IndexError::TooLarge) => return Ok(json!({ "error": "tooLarge" })),
        Err(err) => return Err(err_msg("index.compile", err.to_string())),
    };

    let view =
        IndexView::validate(&bytes).map_err(|err| err_msg("index.validate", err.to_string()))?;
    let entries: Vec<Value> = view.rows().iter().map(render_row).collect();

    let located_paths = match j.get("locate").and_then(Value::as_array) {
        Some(arr) => arr.iter().map(parse_path).collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let located: Vec<Value> = located_paths
        .iter()
        .map(|path| match view.locate(path) {
            Some(idx) => json!(idx),
            None => Value::Null,
        })
        .collect();

    Ok(json!({
        "hex": hex_encode(&bytes),
        "id": render_digest(&index_id(&bytes)),
        "entries": entries,
        "located": located,
    }))
}

// ---------------------------------------------------------------------------
// 2. view (`Reference.Surface.view`)
// ---------------------------------------------------------------------------

fn eval_view(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;
    let tree = parse_surface_tree(
        j.get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    let subdir_str = j.get("subdir").and_then(Value::as_str).unwrap_or("");
    let subdir = components(subdir_str.as_bytes());
    let path = req_str(j, "path")?;

    let view = View::new(tree, subdir);
    match view.resolve(path.as_bytes()) {
        Ok((place, node)) => Ok(json!({
            "place": path_text(&place)?,
            "node": render_surface_tree(&node)?,
        })),
        Err(problem) => Ok(json!({ "refused": problem.as_str() })),
    }
}

// ---------------------------------------------------------------------------
// 3. composefs (`Reference.Index.composefs`)
// ---------------------------------------------------------------------------

fn eval_composefs(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;
    let files = parse_files(j)?;
    let tree = parse_node(
        j.get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    if !tree.is_canonical() {
        return Ok(json!({ "error": "notCanonical", "input": "tree" }));
    }

    let present = |id: &Digest| file_of(&files, id).is_some_and(|f| f.resident);
    let sealing = |c: &ContentRef| sealing_of(&files, c);
    let verity = |id: &Digest| file_of(&files, id).map_or_else(Vec::new, |f| f.verity.clone());

    match composefs::image(present, sealing, verity, &tree) {
        Some(dump_bytes) => {
            let line_list = composefs::lines(sealing, verity, &tree);
            let rendered_lines: Vec<Value> = line_list
                .iter()
                .map(|line| render_name(&line.text()))
                .collect();
            Ok(json!({
                "dump": render_name(&dump_bytes),
                "lines": rendered_lines,
            }))
        }
        None => {
            let reason = if composefs::resident(present, sealing, verity, &tree) {
                "notExpressible"
            } else {
                "notResident"
            };
            Ok(json!({ "error": reason }))
        }
    }
}

// ---------------------------------------------------------------------------
// 4. overlay (`Reference.Surface.overlay`)
// ---------------------------------------------------------------------------

fn parse_device_pair(j: &Value) -> Result<(u64, u64), ConformanceError> {
    let arr = j
        .as_array()
        .ok_or_else(|| err_msg("device", "expected [major, minor]"))?;
    if arr.len() != 2 {
        return Err(err_msg("device", "expected [major, minor]"));
    }
    let major = arr[0]
        .as_u64()
        .ok_or_else(|| err_msg("device.major", "expected u64"))?;
    let minor = arr[1]
        .as_u64()
        .ok_or_else(|| err_msg("device.minor", "expected u64"))?;
    Ok((major, minor))
}

fn parse_upper(j: &Value) -> Result<Upper<Vec<u8>>, ConformanceError> {
    if let Some(file) = j.get("file") {
        let mode = unoctal(req_str(file, "mode")?)?;
        let bytes = parse_bytes_field(file)?;
        return Ok(Upper::File {
            mode,
            size: bytes.len() as u64,
            content: ContentRef::Inline(bytes),
        });
    }
    if let Some(target) = j.get("symlink").and_then(Value::as_str) {
        return Ok(Upper::Symlink(target.as_bytes().to_vec()));
    }
    if let Some(dir) = j.get("dir") {
        let opaque = dir.get("opaque").and_then(Value::as_bool).unwrap_or(false);
        let entries = parse_layer(
            dir.get("entries")
                .ok_or_else(|| err_msg("dir.entries", "missing `entries`"))?,
        )?;
        return Ok(Upper::Dir {
            replaces: opaque,
            entries,
        });
    }
    if let Some(special) = j.get("special") {
        if let Some(kind) = special.as_str() {
            return match kind {
                "fifo" => Ok(Upper::Special(Special::Fifo)),
                "socket" => Ok(Upper::Special(Special::Socket)),
                other => Err(err_msg("special", format!("unknown special `{other}`"))),
            };
        }
        if let Some(ch) = special.get("char") {
            let (major, minor) = parse_device_pair(ch)?;
            return Ok(Upper::Special(Special::CharDevice { major, minor }));
        }
        if let Some(blk) = special.get("block") {
            let (major, minor) = parse_device_pair(blk)?;
            return Ok(Upper::Special(Special::BlockDevice { major, minor }));
        }
        return Err(err_msg("special", "expected fifo, socket, char, or block"));
    }
    if let Some(val) = j.get("whiteout") {
        if val.as_bool() == Some(true) {
            return Ok(Upper::Special(Special::WHITEOUT));
        }
        return Err(err_msg("whiteout", "whiteout must be true"));
    }
    if let Some(val) = j.get("xwhiteout") {
        if val.as_bool() == Some(true) {
            return Ok(Upper::XWhiteout);
        }
        return Err(err_msg("xwhiteout", "xwhiteout must be true"));
    }
    Err(err_msg(
        "upper",
        "expected file, symlink, dir, special, whiteout, or xwhiteout",
    ))
}

fn parse_layer(j: &Value) -> Result<Layer<Vec<u8>>, ConformanceError> {
    let arr = j
        .as_array()
        .ok_or_else(|| err_msg("layer", "expected JSON array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let pair = entry
            .as_array()
            .ok_or_else(|| err_msg("layer.entry", "expected [name, upper]"))?;
        if pair.len() != 2 {
            return Err(err_msg("layer.entry", "expected [name, upper]"));
        }
        let name = pair[0]
            .as_str()
            .ok_or_else(|| err_msg("layer.entry[0]", "expected string name"))?;
        out.push((name.as_bytes().to_vec(), parse_upper(&pair[1])?));
    }
    Ok(out)
}

fn render_edit(edit: &Edit<Vec<u8>>) -> Result<Value, ConformanceError> {
    let path = path_text(&edit.path())?;
    match &edit.change {
        Change::Remove => Ok(json!({ "remove": path })),
        Change::Mkdir => Ok(json!({ "mkdir": path })),
        Change::Put(node) => Ok(json!({
            "put": path,
            "node": render_surface_tree(node)?,
        })),
    }
}

fn eval_overlay(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;
    let lower = parse_surface_tree(
        j.get("lower")
            .ok_or_else(|| err_msg("lower", "missing `lower`"))?,
    )?;
    let upper = parse_layer(
        j.get("upper")
            .ok_or_else(|| err_msg("upper", "missing `upper`"))?,
    )?;

    match overlay_commit(&lower, &upper) {
        Ok(committed) => {
            let rendered_edits: Vec<Value> = overlay_edits(&upper)
                .iter()
                .map(render_edit)
                .collect::<Result<_, _>>()?;
            Ok(json!({
                "edits": rendered_edits,
                "committed": render_surface_tree(&committed)?,
            }))
        }
        Err(refused) => {
            let paths: Vec<Value> = refused
                .iter()
                .map(|p| path_text(p).map(Value::String))
                .collect::<Result<_, _>>()?;
            Ok(json!({ "refused": paths }))
        }
    }
}

// ---------------------------------------------------------------------------
// 5. mount (`Reference.Surface.mount`)
// ---------------------------------------------------------------------------

fn render_stat(stat: &MountStat) -> Value {
    json!({
        "ino": stat.ino,
        "kind": stat.attr.kind.as_str(),
        "mode": octal(stat.attr.mode),
        "uid": stat.attr.uid,
        "gid": stat.attr.gid,
        "nlink": stat.attr.nlink,
        "size": stat.attr.size,
        "blocks": stat.attr.blocks,
        "time": stat.attr.time,
    })
}

fn render_config(cfg: &MountConfig) -> Result<Value, ConformanceError> {
    match cfg {
        MountConfig::Descriptor { key, path } => Ok(json!({
            "descriptor": text_of(key)?,
            "path": text_of(path)?,
        })),
        MountConfig::String { key, value } => Ok(json!({
            "string": text_of(key)?,
            "value": text_of(value)?,
        })),
        MountConfig::Flag { key } => Ok(json!({ "flag": text_of(key)? })),
    }
}

fn render_call(call: &MountCall) -> Result<Value, ConformanceError> {
    let flags: Vec<Value> = call
        .flags
        .iter()
        .map(|f| Value::String(f.as_str().to_owned()))
        .collect();
    let options: Vec<Value> = call
        .options
        .iter()
        .map(|o| text_of(o).map(Value::String))
        .collect::<Result<_, _>>()?;
    Ok(json!({
        "fstype": text_of(&call.fstype)?,
        "source": text_of(&call.source)?,
        "flags": flags,
        "options": options,
        "data": text_of(&call.data())?,
    }))
}

fn render_mount_pair(
    config: Option<Vec<MountConfig>>,
    fallback: Option<MountCall>,
) -> Result<Value, ConformanceError> {
    let cfg_json = match config {
        Some(items) => Value::Array(
            items
                .iter()
                .map(render_config)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        None => Value::Null,
    };
    let fb_json = match fallback {
        Some(call) => render_call(&call)?,
        None => Value::Null,
    };
    Ok(json!({ "config": cfg_json, "fallback": fb_json }))
}

fn eval_mount(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;
    let mut out = Map::new();

    if let Some(tree_val) = j.get("tree") {
        let tree = parse_surface_tree(tree_val)?;
        if let Some(lookups) = j.get("lookups").and_then(Value::as_array) {
            let mut conn = MountConn::open();
            let mut stats = Vec::with_capacity(lookups.len());
            for item in lookups {
                let s = item
                    .as_str()
                    .ok_or_else(|| err_msg("lookups", "expected string path"))?;
                let path = components(s.as_bytes());
                match conn.stat(&tree, &path) {
                    Some(st) => stats.push(render_stat(&st)),
                    None => stats.push(Value::Null),
                }
            }
            out.insert("stats".to_owned(), Value::Array(stats));
        }
        if let Some(list_str) = j.get("list").and_then(Value::as_str) {
            let path = components(list_str.as_bytes());
            let node = tree
                .lookup(&path)
                .ok_or_else(|| err_msg("list", format!("nothing at {list_str}")))?;
            let entries: Vec<Value> = mount_listing(node)
                .into_iter()
                .map(|(name, kind)| Ok(json!([text_of(&name)?, kind.as_str()])))
                .collect::<Result<_, ConformanceError>>()?;
            out.insert("listing".to_owned(), Value::Array(entries));
        }
    }

    if let Some(ro) = j.get("readOnly") {
        let fd = req_u64(ro, "fd")?;
        let uid = req_u64(ro, "uid")?;
        let gid = req_u64(ro, "gid")?;
        out.insert(
            "readOnly".to_owned(),
            render_mount_pair(
                Some(read_only_config(fd, uid, gid)),
                Some(read_only_mount(fd, uid, gid)),
            )?,
        );
    }

    if let Some(img) = j.get("image") {
        let layer = req_str(img, "image")?.as_bytes();
        let sealed = req_str(img, "sealed")?.as_bytes();
        out.insert(
            "image".to_owned(),
            render_mount_pair(image_setup(layer, sealed), image_mount(layer, sealed))?,
        );
    }

    if let Some(wr) = j.get("writable") {
        let lower = req_str(wr, "lower")?.as_bytes();
        let upper = req_str(wr, "upper")?.as_bytes();
        let work = req_str(wr, "work")?.as_bytes();
        out.insert(
            "writable".to_owned(),
            render_mount_pair(
                writable_setup(lower, upper, work),
                writable_mount(lower, upper, work),
            )?,
        );
    }

    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// 6. realize (`Reference.Index.realize`)
// ---------------------------------------------------------------------------

fn render_seen(seen: &Seen) -> Value {
    json!({
        "kind": seen.attr.kind.as_str(),
        "mode": octal(seen.attr.mode),
        "uid": seen.attr.uid,
        "gid": seen.attr.gid,
        "nlink": seen.attr.nlink,
        "time": seen.attr.time,
        "size": seen.attr.size,
        "target": seen.target.as_deref().map(render_name),
        "bytes": seen.bytes.as_deref().map(render_name),
    })
}

fn eval_realize(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;

    if let Some(mounted_arr) = j.get("mounted").and_then(Value::as_array) {
        let mounted: Vec<String> = mounted_arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| err_msg("mounted", "expected string"))
            })
            .collect::<Result<_, _>>()?;
        let new_name = req_str(j, "new")?.to_owned();
        let stack = MountStack::new(mounted);
        let states = stack.replace(new_name);
        let visible: Vec<Value> = states
            .iter()
            .map(|s| match s.visible() {
                Some(name) => Value::String(name.clone()),
                None => Value::Null,
            })
            .collect();
        return Ok(json!({ "visible": visible }));
    }

    let files = parse_files(j)?;
    let tree = parse_node(
        j.get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    if !tree.is_canonical() {
        return Ok(json!({ "error": "notCanonical", "input": "tree" }));
    }

    let sealing = |c: &ContentRef| sealing_of(&files, c);
    let bytes = match IndexBuilder::compile(&tree, sealing) {
        Ok(b) => b,
        Err(IndexError::TooLarge) => return Ok(json!({ "error": "tooLarge" })),
        Err(err) => return Err(err_msg("realize.compile", err.to_string())),
    };
    let view =
        IndexView::validate(&bytes).map_err(|err| err_msg("realize.validate", err.to_string()))?;

    let image_supported = j
        .get("imageSupported")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let host = RealizeHost {
        image_supported,
        present: |id: &Digest| file_of(&files, id).is_some_and(|f| f.resident),
        verity: |id: &Digest| file_of(&files, id).map_or_else(Vec::new, |f| f.verity.clone()),
    };

    let how = host.choose(sealing, &tree);
    let lines = composefs::lines(sealing, host.verity, &tree);
    let store = |id: &Digest| file_of(&files, id).and_then(|f| f.bytes.clone());
    let sealed_dir = |payload: &[u8]| {
        files
            .iter()
            .find(|f| composefs::payload_path(&f.sealed).as_slice() == payload)
            .and_then(|f| f.bytes.clone())
    };

    let paths = match j.get("paths").and_then(Value::as_array) {
        Some(arr) => arr.iter().map(parse_path).collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    let sees: Vec<Value> = paths
        .iter()
        .map(|path| {
            let fuse_seen = fuse_sees(&view, store, path).map(|s| render_seen(&s));
            let image_seen = image_sees(&lines, sealed_dir, path).map(|s| render_seen(&s));
            json!({
                "path": render_path(path),
                "fuse": fuse_seen,
                "image": image_seen,
            })
        })
        .collect();

    Ok(json!({
        "how": how.as_str(),
        "sees": sees,
    }))
}

// ---------------------------------------------------------------------------
// 7. fuse (`Reference.Index.fuse`)
// ---------------------------------------------------------------------------

struct VectorFuseEnv {
    lease: u64,
    by_sealed: BTreeMap<Digest, u64>,
    by_descriptor: BTreeMap<u64, Vec<u8>>,
}

impl VectorFuseEnv {
    fn from_files(files: &[FileSpec], lease: u64) -> Self {
        let mut by_sealed = BTreeMap::new();
        let mut by_descriptor = BTreeMap::new();
        for (idx, file) in files.iter().enumerate() {
            if file.resident
                && let Some(bytes) = &file.bytes
            {
                let descriptor = 100u64 + (idx as u64);
                by_sealed.entry(file.sealed).or_insert(descriptor);
                by_descriptor.insert(descriptor, bytes.clone());
            }
        }
        Self {
            lease,
            by_sealed,
            by_descriptor,
        }
    }
}

impl FuseEnv for VectorFuseEnv {
    fn obtain(&mut self, lease: u64, sealed_id: &Digest) -> Option<u64> {
        if lease == self.lease {
            self.by_sealed.get(sealed_id).copied()
        } else {
            None
        }
    }

    fn read(&mut self, descriptor: u64, offset: u64, size: usize) -> Vec<u8> {
        let Some(bytes) = self.by_descriptor.get(&descriptor) else {
            return Vec::new();
        };
        let start = usize::try_from(offset)
            .unwrap_or(bytes.len())
            .min(bytes.len());
        let end = start.saturating_add(size).min(bytes.len());
        bytes[start..end].to_vec()
    }
}

fn parse_write_op(name: &str) -> Result<WriteOp, ConformanceError> {
    match name {
        "setattr" => Ok(WriteOp::Setattr),
        "mknod" => Ok(WriteOp::Mknod),
        "mkdir" => Ok(WriteOp::Mkdir),
        "unlink" => Ok(WriteOp::Unlink),
        "rmdir" => Ok(WriteOp::Rmdir),
        "symlink" => Ok(WriteOp::Symlink),
        "rename" => Ok(WriteOp::Rename),
        "link" => Ok(WriteOp::Link),
        "write" => Ok(WriteOp::Write),
        "create" => Ok(WriteOp::Create),
        "setxattr" => Ok(WriteOp::Setxattr),
        "removexattr" => Ok(WriteOp::Removexattr),
        "fallocate" => Ok(WriteOp::Fallocate),
        "copyFileRange" => Ok(WriteOp::CopyFileRange),
        other => Err(err_msg("write.kind", format!("unknown write op `{other}`"))),
    }
}

fn parse_fuse_request(j: &Value) -> Result<Request, ConformanceError> {
    match req_str(j, "op")? {
        "lookup" => Ok(Request::Lookup {
            parent: req_u64(j, "parent")?,
            name: parse_name(
                j.get("name")
                    .ok_or_else(|| err_msg("lookup.name", "missing `name`"))?,
            )?,
        }),
        "forget" => Ok(Request::Forget {
            ino: req_u64(j, "ino")?,
            count: req_u64(j, "count")?,
        }),
        "getattr" => Ok(Request::Getattr {
            ino: req_u64(j, "ino")?,
        }),
        "readlink" => Ok(Request::Readlink {
            ino: req_u64(j, "ino")?,
        }),
        "opendir" => Ok(Request::Opendir {
            ino: req_u64(j, "ino")?,
        }),
        "readdir" => Ok(Request::Readdir {
            ino: req_u64(j, "ino")?,
            handle: req_u64(j, "handle")?,
            offset: req_u64(j, "offset")?,
            size: usize::try_from(req_u64(j, "size")?)
                .map_err(|_| err_msg("readdir.size", "size overflow"))?,
        }),
        "readdirplus" => Ok(Request::Readdirplus {
            ino: req_u64(j, "ino")?,
            handle: req_u64(j, "handle")?,
            offset: req_u64(j, "offset")?,
            size: usize::try_from(req_u64(j, "size")?)
                .map_err(|_| err_msg("readdirplus.size", "size overflow"))?,
        }),
        "releasedir" => Ok(Request::Releasedir {
            ino: req_u64(j, "ino")?,
            handle: req_u64(j, "handle")?,
        }),
        "open" => Ok(Request::OpenFile {
            ino: req_u64(j, "ino")?,
            writing: req_bool(j, "writing")?,
        }),
        "read" => Ok(Request::Read {
            ino: req_u64(j, "ino")?,
            handle: req_u64(j, "handle")?,
            offset: req_u64(j, "offset")?,
            size: usize::try_from(req_u64(j, "size")?)
                .map_err(|_| err_msg("read.size", "size overflow"))?,
        }),
        "release" => Ok(Request::Release {
            ino: req_u64(j, "ino")?,
            handle: req_u64(j, "handle")?,
        }),
        "statfs" => Ok(Request::Statfs),
        "destroy" => Ok(Request::Destroy),
        "write" => Ok(Request::Write {
            op: parse_write_op(req_str(j, "kind")?)?,
            ino: req_u64(j, "ino")?,
        }),
        "other" => Ok(Request::Other),
        other => Err(err_msg("op", format!("unknown fuse op `{other}`"))),
    }
}

fn render_dirent(d: &Dirent) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("ino".to_owned(), json!(d.ino));
    obj.insert("next".to_owned(), json!(d.next));
    obj.insert("kind".to_owned(), json!(d.kind.as_str()));
    obj.insert("name".to_owned(), render_name(&d.name));
    obj
}

fn render_fuse_reply(reply: &Reply) -> Value {
    match reply {
        Reply::Silent => json!({ "silent": true }),
        Reply::Ok => json!({ "ok": true }),
        Reply::Error(errno) => json!({
            "error": errno.name(),
            "errno": errno.code(),
        }),
        Reply::Entry { ino, attr, valid } => json!({
            "entry": {
                "ino": ino,
                "attr": render_attr(attr),
                "valid": valid.as_str(),
            }
        }),
        Reply::Attr { ino, attr, valid } => json!({
            "attr": {
                "ino": ino,
                "attr": render_attr(attr),
                "valid": valid.as_str(),
            }
        }),
        Reply::Link(target) => json!({ "link": render_name(target) }),
        Reply::Opened { handle, backing } => json!({
            "opened": {
                "handle": handle,
                "backing": backing,
            }
        }),
        Reply::Data(bytes) => json!({ "data": render_name(bytes) }),
        Reply::Entries(list) => {
            let items: Vec<Value> = list
                .iter()
                .map(|d| Value::Object(render_dirent(d)))
                .collect();
            json!({ "entries": items })
        }
        Reply::EntriesPlus { entries, valid } => {
            let items: Vec<Value> = entries
                .iter()
                .map(|(d, opt_attr)| {
                    let mut obj = render_dirent(d);
                    obj.insert(
                        "attr".to_owned(),
                        match opt_attr {
                            Some(attr) => render_attr(attr),
                            None => Value::Null,
                        },
                    );
                    Value::Object(obj)
                })
                .collect();
            json!({
                "entriesPlus": items,
                "valid": valid.as_str(),
            })
        }
        Reply::Statfs(s) => json!({
            "statfs": {
                "blockSize": s.block_size,
                "blocks": s.blocks,
                "files": s.files,
                "filesFree": s.files_free,
                "nameMax": s.name_max,
            }
        }),
    }
}

fn eval_fuse(pair: &VectorPair) -> Result<Value, ConformanceError> {
    let j = &pair.input;
    let files = parse_files(j)?;
    let mode = match j.get("mode").and_then(Value::as_str).unwrap_or("pinned") {
        "pinned" => ReaderMode::Pinned,
        "following" => ReaderMode::Following,
        other => return Err(err_msg("mode", format!("unknown mode `{other}`"))),
    };
    let config = FuseConfig {
        mode,
        lease: j.get("lease").and_then(Value::as_u64).unwrap_or(1),
        passthrough: j
            .get("passthrough")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        uid: j
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        gid: j
            .get("gid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        for_writable_lower: j
            .get("forWritableLower")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    let requests: Vec<Request> = req_array(j, "requests")?
        .iter()
        .map(parse_fuse_request)
        .collect::<Result<_, _>>()?;

    let tree = parse_node(
        j.get("tree")
            .ok_or_else(|| err_msg("tree", "missing `tree`"))?,
    )?;
    if !tree.is_canonical() {
        return Ok(json!({ "error": "notCanonical", "input": "tree" }));
    }

    let bytes = match IndexBuilder::compile(&tree, |c| sealing_of(&files, c)) {
        Ok(b) => b,
        Err(IndexError::TooLarge) => return Ok(json!({ "error": "tooLarge" })),
        Err(err) => return Err(err_msg("fuse.compile", err.to_string())),
    };
    let view =
        IndexView::validate(&bytes).map_err(|err| err_msg("fuse.validate", err.to_string()))?;

    let mut env = VectorFuseEnv::from_files(&files, config.lease);
    let mut state = FuseState::start();
    let replies: Vec<Value> = requests
        .into_iter()
        .map(|req| render_fuse_reply(&fuse_step(&view, &config, &mut env, &mut state, req)))
        .collect();

    Ok(json!({ "replies": replies }))
}

// ---------------------------------------------------------------------------
// Test entry points
// ---------------------------------------------------------------------------

#[test]
fn pr8_index_vectors() {
    let count = run_suite("index", eval_index);
    assert!(count > 0);
}

#[test]
fn pr8_view_vectors() {
    let count = run_suite("view", eval_view);
    assert!(count > 0);
}

#[test]
fn pr8_composefs_vectors() {
    let count = run_suite("composefs", eval_composefs);
    assert!(count > 0);
}

#[test]
fn pr8_overlay_vectors() {
    let count = run_suite("overlay", eval_overlay);
    assert!(count > 0);
}

#[test]
fn pr8_mount_vectors() {
    let count = run_suite("mount", eval_mount);
    assert!(count > 0);
}

#[test]
fn pr8_realize_vectors() {
    let count = run_suite("realize", eval_realize);
    assert!(count > 0);
}

#[test]
fn pr8_fuse_vectors() {
    let count = run_suite("fuse", eval_fuse);
    assert!(count > 0);
}

#[test]
fn pr8_suite_inventory_complete() {
    let root = vectors_root();
    let mut total = 0usize;
    for suite in PR8_SUITES {
        let Ok(pairs) = discover_vectors(&root, suite) else {
            panic!("failed to discover PR 8 suite `{suite}`");
        };
        assert!(!pairs.is_empty(), "PR 8 suite `{suite}` must be non-empty");
        total += pairs.len();
    }
    assert!(
        total >= 57,
        "expected at least 57 PR 8 vectors, got {total}"
    );
}
