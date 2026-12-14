//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/codecs-exec.json` covering RFC 8785 (JCS) canonical
//! JSON (including UTF-16 BMP vs. supplementary code-unit key ordering) and
//! `"CNP/1\0"` domain-separated BLAKE3-256 framing and hashing against
//! `crucible-node-format`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crucible_node_format::canonical::{
    canonical_json_value, frame, hash, json_hash, parse_json, verify_canonical,
};
use crucible_node_format::{BLAKE3_ALGORITHM, ContractError};
use serde_json::{Map, Value};

type TestResult = Result<(), Box<dyn Error>>;

fn vectors_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CRUCIBLE_VECTORS_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.is_dir() {
            return candidate;
        }
    }

    let runfiles = PathBuf::from("formal/crucible/vectors");
    if runfiles.is_dir() {
        return runfiles;
    }

    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        return Path::new(manifest).join("../../../formal/crucible/vectors");
    }

    runfiles
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Renders a vector's JSON AST into raw JSON text, expanding explicit
/// `{"$ordered_object": [[k, v], ...]}` literals so unsorted or duplicate keys
/// are preserved verbatim for strict `parse_json` validation.
fn render_raw_json_with_ordered_objects(value: &Value, out: &mut String) -> TestResult {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            out.push_str(&serde_json::to_string(value)?);
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                render_raw_json_with_ordered_objects(item, out)?;
            }
            out.push(']');
        }
        Value::Object(entries) => {
            if let Some(Value::Array(pairs)) = entries.get("$ordered_object") {
                out.push('{');
                for (index, pair) in pairs.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    let pair_arr = pair
                        .as_array()
                        .ok_or("expected [key, value] array in $ordered_object")?;
                    if pair_arr.len() != 2 {
                        return Err("expected 2-element [key, value] in $ordered_object".into());
                    }
                    let key = pair_arr[0]
                        .as_str()
                        .ok_or("expected string key in $ordered_object")?;
                    out.push_str(&serde_json::to_string(key)?);
                    out.push(':');
                    render_raw_json_with_ordered_objects(&pair_arr[1], out)?;
                }
                out.push('}');
            } else {
                out.push('{');
                for (index, (key, child)) in entries.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key)?);
                    out.push(':');
                    render_raw_json_with_ordered_objects(child, out)?;
                }
                out.push('}');
            }
        }
    }
    Ok(())
}

/// Parses the top-level keys of a canonical JSON object in emitted wire order.
fn extract_emitted_object_keys(canonical_json: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let trimmed = canonical_json
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or("expected canonical JSON object")?;
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut keys = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if bytes[cursor] != b'"' {
            return Err(format!("expected opening quote at byte {cursor}").into());
        }
        let start = cursor;
        cursor += 1;
        while cursor < bytes.len() {
            if bytes[cursor] == b'\\' {
                cursor += 2;
            } else if bytes[cursor] == b'"' {
                cursor += 1;
                break;
            } else {
                cursor += 1;
            }
        }
        let key: String = serde_json::from_str(&trimmed[start..cursor])?;
        keys.push(key);

        if bytes.get(cursor) != Some(&b':') {
            return Err(format!("expected `:` after key at byte {cursor}").into());
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor] != b',' {
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b',') {
            cursor += 1;
        }
    }
    Ok(keys)
}

#[test]
fn codecs_exec_jcs_and_cnp_vectors_match_rust_canonical_module() -> TestResult {
    let vectors = load_vectors("codecs-exec.json")?;
    let mut replayed_jcs = 0usize;
    let mut deferred_store_cases = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing input.op")?;

        match op {
            "jcs_canonical" => {
                let domain = input
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("crucible.node.test.v1");
                let mut raw_json = String::new();
                render_raw_json_with_ordered_objects(&input["value"], &mut raw_json)?;

                let expect_ok = expected["ok"].as_bool().ok_or("missing expected.ok")?;
                if !expect_ok {
                    let exp_err = expected["error"].as_str().ok_or("missing expected.error")?;
                    match exp_err {
                        "duplicate_key" => {
                            let parsed = parse_json(raw_json.as_bytes(), 65_536);
                            assert!(
                                parsed.is_err(),
                                "vector {name}: parse_json must reject duplicate keys"
                            );
                        }
                        "invalid_domain" => {
                            let parsed = parse_json(raw_json.as_bytes(), 65_536)?;
                            let canonical = canonical_json_value(&parsed)?;
                            assert!(
                                matches!(
                                    frame(domain, &canonical),
                                    Err(ContractError::Invalid {
                                        field: "domain",
                                        ..
                                    })
                                ),
                                "vector {name}: frame must reject invalid domain `{domain}`"
                            );
                            assert!(
                                matches!(
                                    hash(domain, &canonical),
                                    Err(ContractError::Invalid {
                                        field: "domain",
                                        ..
                                    })
                                ),
                                "vector {name}: hash must reject invalid domain `{domain}`"
                            );
                            assert!(
                                matches!(
                                    json_hash(domain, &parsed),
                                    Err(ContractError::Invalid {
                                        field: "domain",
                                        ..
                                    })
                                ),
                                "vector {name}: json_hash must reject invalid domain `{domain}`"
                            );
                        }
                        other => return Err(format!("unexpected JCS error `{other}`").into()),
                    }
                } else {
                    let parsed = parse_json(raw_json.as_bytes(), 65_536)?;
                    let canonical = canonical_json_value(&parsed)?;
                    let canonical_text = std::str::from_utf8(&canonical)?;

                    assert_eq!(
                        canonical_text,
                        expected["canonical_text"]
                            .as_str()
                            .ok_or("missing expected.canonical_text")?,
                        "vector {name} canonical_text"
                    );
                    assert_eq!(
                        encode_hex(&canonical),
                        expected["canonical_hex"]
                            .as_str()
                            .ok_or("missing expected.canonical_hex")?,
                        "vector {name} canonical_hex"
                    );
                    assert_eq!(
                        verify_canonical(&canonical, canonical.len())?,
                        parsed,
                        "vector {name} verify_canonical"
                    );

                    let framed = frame(domain, &canonical)?;
                    assert_eq!(
                        encode_hex(&framed),
                        expected["cnp_frame_hex"]
                            .as_str()
                            .ok_or("missing expected.cnp_frame_hex")?,
                        "vector {name} cnp_frame_hex"
                    );

                    let exp_digest = expected["cnp_digest_hex"]
                        .as_str()
                        .ok_or("missing expected.cnp_digest_hex")?;

                    let hash_ref = hash(domain, &canonical)?;
                    assert_eq!(hash_ref.algorithm, BLAKE3_ALGORITHM);
                    assert_eq!(hash_ref.domain, domain);
                    assert_eq!(hash_ref.digest, exp_digest, "vector {name} hash digest");

                    let json_hash_ref = json_hash(domain, &parsed)?;
                    assert_eq!(json_hash_ref, hash_ref, "vector {name} json_hash");
                }
                replayed_jcs += 1;
            }
            "jcs_utf16_sort" => {
                let keys = input["keys"].as_array().ok_or("missing input.keys")?;
                let mut map = Map::new();
                for (index, key_val) in keys.iter().enumerate() {
                    let key = key_val.as_str().ok_or("key must be a string")?;
                    map.insert(key.to_owned(), Value::from(u64::try_from(index)?));
                }

                let canonical = canonical_json_value(&Value::Object(map))?;
                let canonical_text = std::str::from_utf8(&canonical)?;
                let emitted_keys = extract_emitted_object_keys(canonical_text)?;

                let exp_sorted: Vec<String> = expected["sorted_keys"]
                    .as_array()
                    .ok_or("missing expected.sorted_keys")?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| "sorted_keys element must be string".into())
                    })
                    .collect::<Result<_, Box<dyn Error>>>()?;
                assert_eq!(emitted_keys, exp_sorted, "vector {name} UTF-16 key order");

                let actual_units: Vec<Vec<u64>> = emitted_keys
                    .iter()
                    .map(|key| key.encode_utf16().map(u64::from).collect())
                    .collect();
                let exp_units: Vec<Vec<u64>> = expected["utf16_units"]
                    .as_array()
                    .ok_or("missing expected.utf16_units")?
                    .iter()
                    .map(|units_val| -> Result<Vec<u64>, Box<dyn Error>> {
                        units_val
                            .as_array()
                            .ok_or("utf16_units entry must be array")?
                            .iter()
                            .map(|u| {
                                u.as_u64()
                                    .ok_or_else(|| "utf16 unit must be integer".into())
                            })
                            .collect()
                    })
                    .collect::<Result<_, _>>()?;
                assert_eq!(actual_units, exp_units, "vector {name} utf16_units");

                replayed_jcs += 1;
            }
            "cbor_roundtrip"
            | "cbor_decode_raw"
            | "content_id"
            | "content_envelope"
            | "content_envelope_decode_raw" => {
                // Replayed in `crucible-store/tests/formal_conformance_vectors.rs`.
                deferred_store_cases += 1;
            }
            other => return Err(format!("unknown codecs-exec op `{other}`").into()),
        }
    }

    assert_eq!(replayed_jcs, 5);
    assert_eq!(deferred_store_cases, 9);
    assert_eq!(replayed_jcs + deferred_store_cases, vectors.len());
    Ok(())
}
