//! Shared JSON translators matching `Reference/Tree.lean` and `Reference/Content.lean`.
//!
//! Reused across conformance suites for trees, names, paths, digests,
//! SplitMix64 byte generators, and chunker profiles.

use serde_json::{Value, json};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::ident::{format_digest, hex_decode, hex_encode, parse_digest};
use terrane_core::tree::Node;

use crate::vectors::ConformanceError;

fn json_err(context: &str, message: impl Into<String>) -> ConformanceError {
    ConformanceError::Json {
        context: context.to_owned(),
        message: message.into(),
    }
}

/// Parses a Terrane entry/symlink name from JSON: either a UTF-8 string or `{"hex": HEX}`.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `value` is neither a string nor a
/// lowercase-hex `{"hex": ...}` object.
pub fn parse_name(value: &Value) -> Result<Vec<u8>, ConformanceError> {
    if let Some(s) = value.as_str() {
        return Ok(s.as_bytes().to_vec());
    }
    let hex_str = value
        .get("hex")
        .and_then(Value::as_str)
        .ok_or_else(|| json_err("name", "expected string or {\"hex\": ...}"))?;
    hex_decode(hex_str)
        .map_err(|_| json_err("name.hex", format!("invalid lowercase hex: {hex_str}")))
}

/// Renders raw name bytes as a JSON string when valid UTF-8, or `{"hex": HEX}` otherwise.
#[must_use]
pub fn render_name(name: &[u8]) -> Value {
    match std::str::from_utf8(name) {
        Ok(s) => Value::String(s.to_owned()),
        Err(_) => json!({ "hex": hex_encode(name) }),
    }
}

/// Parses a JSON array of Terrane path components (`Reference.Tree.pathFromJson`).
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `value` is not an array or any item is invalid.
pub fn parse_path(value: &Value) -> Result<Vec<Vec<u8>>, ConformanceError> {
    let items = value
        .as_array()
        .ok_or_else(|| json_err("path", "expected JSON array"))?;
    items.iter().map(parse_name).collect()
}

/// Renders a path as a JSON array of rendered component names (`Reference.Tree.pathToJson`).
#[must_use]
pub fn render_path(path: &[Vec<u8>]) -> Value {
    Value::Array(path.iter().map(|c| render_name(c)).collect())
}

/// Parses a canonical `blake3:<64-hex>` digest from a JSON string.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `value` is not a valid digest string.
pub fn parse_digest_value(value: &Value) -> Result<Digest, ConformanceError> {
    let text = value
        .as_str()
        .ok_or_else(|| json_err("digest", "expected string"))?;
    parse_digest(text).map_err(|err| json_err("digest", format!("{err}: {text}")))
}

/// Renders a [`Digest`] as its canonical JSON string (`blake3:<64-hex>`).
#[must_use]
pub fn render_digest(digest: &Digest) -> Value {
    Value::String(format_digest(digest))
}

/// Parses a [`ContentRef`] from `{"inline": D}` or `{"chunked": D}`.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if neither field is present or the digest is invalid.
pub fn parse_content_ref(value: &Value) -> Result<ContentRef, ConformanceError> {
    if let Some(inline) = value.get("inline") {
        return Ok(ContentRef::Inline(parse_digest_value(inline)?));
    }
    if let Some(chunked) = value.get("chunked") {
        return Ok(ContentRef::Chunked(parse_digest_value(chunked)?));
    }
    Err(json_err(
        "content",
        "expected {\"inline\": ...} or {\"chunked\": ...}",
    ))
}

/// Renders a [`ContentRef`] as `{"inline": D}` or `{"chunked": D}`.
#[must_use]
pub fn render_content_ref(content: &ContentRef) -> Value {
    match content {
        ContentRef::Inline(d) => json!({ "inline": render_digest(d) }),
        ContentRef::Chunked(d) => json!({ "chunked": render_digest(d) }),
    }
}

/// Parses a tree [`Node`] from JSON (`Reference.Tree.nodeFromJson`).
///
/// Does not enforce canonicality so callers can check [`Node::is_canonical`] explicitly.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] on missing or malformed fields.
pub fn parse_node(value: &Value) -> Result<Node, ConformanceError> {
    let node_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| json_err("node.type", "missing string field `type`"))?;

    match node_type {
        "file" => {
            let executable = value
                .get("executable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let size = value
                .get("size")
                .and_then(Value::as_u64)
                .ok_or_else(|| json_err("node.size", "missing u64 field `size`"))?;
            let content_val = value
                .get("content")
                .ok_or_else(|| json_err("node.content", "missing field `content`"))?;
            let content = parse_content_ref(content_val)?;
            Ok(Node::File {
                executable,
                size,
                content,
            })
        }
        "symlink" => {
            let target_val = value
                .get("target")
                .ok_or_else(|| json_err("node.target", "missing field `target`"))?;
            Ok(Node::Symlink(parse_name(target_val)?))
        }
        "dir" => {
            let raw_entries = value
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| json_err("node.entries", "missing array field `entries`"))?;
            let mut entries = Vec::with_capacity(raw_entries.len());
            for entry in raw_entries {
                let name_val = entry
                    .get("name")
                    .ok_or_else(|| json_err("node.entries[].name", "missing field `name`"))?;
                let child_val = entry
                    .get("node")
                    .ok_or_else(|| json_err("node.entries[].node", "missing field `node`"))?;
                entries.push((parse_name(name_val)?, parse_node(child_val)?));
            }
            Ok(Node::Dir(entries))
        }
        other => Err(json_err(
            "node.type",
            format!("unknown node type `{other}`"),
        )),
    }
}

/// Renders a tree [`Node`] to JSON (`Reference.Tree.nodeToJson`).
#[must_use]
pub fn render_node(node: &Node) -> Value {
    match node {
        Node::File {
            executable,
            size,
            content,
        } => json!({
            "type": "file",
            "executable": executable,
            "size": size,
            "content": render_content_ref(content),
        }),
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
                        "node": render_node(child),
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

/// SplitMix64 generator matching `Reference.Content.splitmix` (used only to expand test vectors).
#[must_use]
pub const fn splitmix64(seed: u64, index: u64) -> u64 {
    let z = seed.wrapping_add(index.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Parses a 64-bit big-endian word encoded as 16 lowercase hexadecimal digits.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `value` is not 16 lowercase hex digits.
pub fn parse_word_hex(value: &Value) -> Result<u64, ConformanceError> {
    let text = value
        .as_str()
        .ok_or_else(|| json_err("word", "expected 16-char hex string"))?;
    let bytes = hex_decode(text).map_err(|_| json_err("word", format!("invalid hex: {text}")))?;
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| json_err("word", "a word must be 16 hex digits"))?;
    Ok(u64::from_be_bytes(array))
}

/// Formats a 64-bit word as 16 big-endian lowercase hexadecimal digits (`Reference.Formats.wordHex`).
#[must_use]
pub fn render_word_hex(word: u64) -> String {
    hex_encode(&word.to_be_bytes())
}

/// Expands a `BYTES` vector specification (`HEX`, `repeat`, `random`, or `concat`)
/// matching `Reference.Content.bytesOf`.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `value` does not match any supported `BYTES` shape.
pub fn parse_bytes_spec(value: &Value) -> Result<Vec<u8>, ConformanceError> {
    if let Some(hex_str) = value.as_str() {
        return hex_decode(hex_str)
            .map_err(|_| json_err("bytes", format!("invalid lowercase hex: {hex_str}")));
    }

    if let Some(pattern) = value.get("repeat").and_then(Value::as_str) {
        let unit = hex_decode(pattern)
            .map_err(|_| json_err("bytes.repeat", format!("invalid lowercase hex: {pattern}")))?;
        let count_u64 = value
            .get("count")
            .and_then(Value::as_u64)
            .ok_or_else(|| json_err("bytes.count", "missing u64 `count`"))?;
        let count = usize::try_from(count_u64)
            .map_err(|_| json_err("bytes.count", "count exceeds usize"))?;
        let mut out = Vec::with_capacity(unit.len().saturating_mul(count));
        for _ in 0..count {
            out.extend_from_slice(&unit);
        }
        return Ok(out);
    }

    if let Some(seed) = value.get("random").and_then(Value::as_u64) {
        let count_u64 = value
            .get("count")
            .and_then(Value::as_u64)
            .ok_or_else(|| json_err("bytes.count", "missing u64 `count`"))?;
        let count = usize::try_from(count_u64)
            .map_err(|_| json_err("bytes.count", "count exceeds usize"))?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push(splitmix64(seed, i as u64) as u8);
        }
        return Ok(out);
    }

    if let Some(parts) = value.get("concat").and_then(Value::as_array) {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(&parse_bytes_spec(part)?);
        }
        return Ok(out);
    }

    Err(json_err(
        "bytes",
        "expected hex string, repeat, random, or concat",
    ))
}

/// Parses a `PROFILE` JSON object into a validated [`ChunkerProfile`]
/// matching `Reference.Content.profileOf`.
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if any field is missing, malformed, or
/// violates chunker profile well-formedness.
pub fn parse_chunker_profile(value: &Value) -> Result<ChunkerProfile, ConformanceError> {
    let min = usize::try_from(
        value
            .get("min")
            .and_then(Value::as_u64)
            .ok_or_else(|| json_err("profile.min", "missing u64 `min`"))?,
    )
    .map_err(|_| json_err("profile.min", "min exceeds usize"))?;
    let target = usize::try_from(
        value
            .get("target")
            .and_then(Value::as_u64)
            .ok_or_else(|| json_err("profile.target", "missing u64 `target`"))?,
    )
    .map_err(|_| json_err("profile.target", "target exceeds usize"))?;
    let max = usize::try_from(
        value
            .get("max")
            .and_then(Value::as_u64)
            .ok_or_else(|| json_err("profile.max", "missing u64 `max`"))?,
    )
    .map_err(|_| json_err("profile.max", "max exceeds usize"))?;

    let mask_small = parse_word_hex(
        value
            .get("maskSmall")
            .ok_or_else(|| json_err("profile.maskSmall", "missing `maskSmall`"))?,
    )?;
    let mask_large = parse_word_hex(
        value
            .get("maskLarge")
            .ok_or_else(|| json_err("profile.maskLarge", "missing `maskLarge`"))?,
    )?;

    let gear_val = value
        .get("gear")
        .ok_or_else(|| json_err("profile.gear", "missing `gear`"))?;
    let mut gear = [0u64; 256];
    if let Some(seed) = gear_val.get("splitmix").and_then(Value::as_u64) {
        for (i, slot) in gear.iter_mut().enumerate() {
            *slot = splitmix64(seed, i as u64);
        }
    } else if let Some(table) = gear_val.get("table").and_then(Value::as_array) {
        if table.len() != 256 {
            return Err(json_err(
                "profile.gear.table",
                format!("expected 256 entries, got {}", table.len()),
            ));
        }
        for (i, entry) in table.iter().enumerate() {
            gear[i] = parse_word_hex(entry)?;
        }
    } else {
        return Err(json_err("profile.gear", "expected `splitmix` or `table`"));
    }

    ChunkerProfile::new(min, target, max, mask_small, mask_large, gear)
        .map_err(|err| json_err("profile", err.to_string()))
}
