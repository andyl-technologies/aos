//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/crypto-blake3.json` and
//! `formal/crucible/vectors/rng-exec.json` against Rust `blake3`,
//! [`StableHasher`], and [`DecisionRng`] / [`DecisionStream`], plus live
//! differential testing against `crucible-model rng-exec`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_determinism::{
    DECISION_RNG_LINK_STREAM_DOMAIN, DECISION_RNG_NAME_HASH_DOMAIN,
    DECISION_RNG_NODE_STREAM_DOMAIN, DECISION_RNG_WORLD_KEY_CONTEXT, DecisionRng, StableHasher,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

const CONTENT_HASH_DOMAIN_V1: &str = "crucible.content-hash.v1";
const STREAM_KEY_LABEL: &[u8] = b"stream";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn write_json(prefix: &str, value: &Value) -> Result<Self, Box<dyn Error>> {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}.json"));
        let serialized = serde_json::to_vec(value)?;
        fs::write(&path, serialized)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-determinism`.
    let manifest = PathBuf::from(option_env!("CARGO_MANIFEST_DIR")?);
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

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

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(root) = repo_root() {
        let local = root.join("formal/crucible/.lake/build/bin/crucible-model");
        if local.is_file() {
            return Some(local);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("crucible-model");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if std::env::var_os("CRUCIBLE_FORMAL_REQUIRE_MODEL")
        .is_some_and(|value| value == "1" || value == "true")
    {
        panic!(
            "CRUCIBLE_FORMAL_REQUIRE_MODEL is set, but `crucible-model` was not found via \
             CRUCIBLE_MODEL, formal/crucible/.lake/build/bin/crucible-model, or PATH"
        );
    }

    None
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!("odd-length hex string `{hex}`").into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair_str = std::str::from_utf8(pair)?;
        let value = u8::from_str_radix(pair_str, 16)?;
        out.push(value);
    }
    Ok(out)
}

fn blake3_kat_input(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

fn parse_bytes_field(
    input: &Value,
    hex_key: &str,
    text_key: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if let Some(hex) = input.get(hex_key).and_then(Value::as_str) {
        return decode_hex(hex);
    }
    if let Some(text) = input.get(text_key).and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    if let Some(kat_len) = input.get("kat_len").and_then(Value::as_u64) {
        return Ok(blake3_kat_input(usize::try_from(kat_len)?));
    }
    if let Some(zero_len) = input.get("zero_len").and_then(Value::as_u64) {
        return Ok(vec![0_u8; usize::try_from(zero_len)?]);
    }
    Ok(Vec::new())
}

fn derive_world_key(root_seed: u64) -> [u8; 32] {
    blake3::derive_key(DECISION_RNG_WORLD_KEY_CONTEXT, &root_seed.to_le_bytes())
}

fn derive_stream_key(world_key: &[u8; 32], domain: &str, name: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(world_key);
    for slice in [STREAM_KEY_LABEL, domain.as_bytes(), name.as_bytes()] {
        hasher.update(&(slice.len() as u64).to_le_bytes());
        hasher.update(slice);
    }
    *hasher.finalize().as_bytes()
}

fn verify_rng_ops_against_rust(label: &str, input: &Value, expected: &Value) -> TestResult {
    let root_seed = input["root_seed"]
        .as_u64()
        .ok_or("missing input.root_seed")?;
    let domain = input
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or(DECISION_RNG_NAME_HASH_DOMAIN);
    let name = input["name"].as_str().ok_or("missing input.name")?;

    let rng = DecisionRng::new(root_seed);
    assert_eq!(
        rng.root_seed(),
        expected["root_seed"].as_u64().ok_or("root_seed")?
    );
    assert_eq!(domain, expected["domain"].as_str().ok_or("domain")?);
    assert_eq!(name, expected["name"].as_str().ok_or("name")?);

    let world_key = derive_world_key(root_seed);
    assert_eq!(
        encode_hex(&world_key),
        expected["world_key_hex"]
            .as_str()
            .ok_or("missing world_key_hex")?,
        "{label} world_key_hex"
    );

    let stream_key = derive_stream_key(&world_key, domain, name);
    assert_eq!(
        encode_hex(&stream_key),
        expected["stream_key_hex"]
            .as_str()
            .ok_or("missing stream_key_hex")?,
        "{label} stream_key_hex"
    );

    let stream_seed = rng.stream_seed_in_domain(domain, name);
    assert_eq!(
        stream_seed,
        expected["stream_seed"]
            .as_u64()
            .ok_or("missing stream_seed")?,
        "{label} stream_seed"
    );
    assert_eq!(
        format!("{stream_seed:016x}"),
        expected["stream_seed_hex"]
            .as_str()
            .ok_or("missing stream_seed_hex")?,
        "{label} stream_seed_hex"
    );

    let counter_stream = rng.fork_in_domain(domain, name);
    assert_eq!(counter_stream.seed(), stream_seed, "{label} counter seed");

    let exp_counter = expected["counter_draws"]
        .as_array()
        .ok_or("missing expected.counter_draws")?;
    for draw in exp_counter {
        let pos = draw["pos"].as_u64().ok_or("missing counter draw pos")?;
        let exp_val = draw["value"].as_u64().ok_or("missing counter draw value")?;
        let exp_hex = draw["value_hex"]
            .as_str()
            .ok_or("missing counter draw value_hex")?;

        let actual = counter_stream.draw_at(pos);
        assert_eq!(actual, exp_val, "{label} counter draw at pos {pos}");
        assert_eq!(
            format!("{actual:016x}"),
            exp_hex,
            "{label} counter draw hex at pos {pos}"
        );

        let mut cursor = rng.fork_in_domain(domain, name);
        cursor.advance_by(pos);
        assert_eq!(
            cursor.next_u64(),
            exp_val,
            "{label} advance_by+next_u64 counter draw at pos {pos}"
        );
        assert_eq!(cursor.draws(), pos.wrapping_add(1));
    }

    let exp_event = expected["event_draws"]
        .as_array()
        .ok_or("missing expected.event_draws")?;
    if !exp_event.is_empty() {
        let event_bytes = parse_bytes_field(input, "event_hex", "event_text")?;
        let event_stream = rng.event_in_domain(domain, name, &event_bytes);
        assert_eq!(event_stream.seed(), stream_seed, "{label} event seed");

        for draw in exp_event {
            let pos = draw["pos"].as_u64().ok_or("missing event draw pos")?;
            let exp_val = draw["value"].as_u64().ok_or("missing event draw value")?;
            let exp_hex = draw["value_hex"]
                .as_str()
                .ok_or("missing event draw value_hex")?;

            let actual = event_stream.draw_at(pos);
            assert_eq!(actual, exp_val, "{label} event draw at pos {pos}");
            assert_eq!(
                format!("{actual:016x}"),
                exp_hex,
                "{label} event draw hex at pos {pos}"
            );

            let mut cursor = rng.event_in_domain(domain, name, &event_bytes);
            cursor.advance_by(pos);
            assert_eq!(
                cursor.next_u64(),
                exp_val,
                "{label} advance_by+next_u64 event draw at pos {pos}"
            );
            assert_eq!(cursor.draws(), pos.wrapping_add(1));
        }
    }

    Ok(())
}

fn verify_advance_check_against_rust(label: &str, input: &Value, expected: &Value) -> TestResult {
    let root_seed = input["root_seed"]
        .as_u64()
        .ok_or("missing input.root_seed")?;
    let name = input["name"].as_str().ok_or("missing input.name")?;
    let advance_by = input["advance_by"]
        .as_u64()
        .ok_or("missing input.advance_by")?;

    let base = DecisionRng::new(root_seed).fork(name);
    let direct_val = base.draw_at(advance_by);
    let mut advanced = base;
    advanced.advance_by(advance_by);
    let advanced_val = advanced.next_u64();

    assert_eq!(
        advance_by,
        expected["advance_by"]
            .as_u64()
            .ok_or("missing expected.advance_by")?,
        "{label} advance_by"
    );
    assert_eq!(
        direct_val,
        expected["direct_value"]
            .as_u64()
            .ok_or("missing expected.direct_value")?,
        "{label} direct_value"
    );
    assert_eq!(
        advanced_val,
        expected["advanced_value"]
            .as_u64()
            .ok_or("missing expected.advanced_value")?,
        "{label} advanced_value"
    );
    assert_eq!(
        direct_val == advanced_val,
        expected["matches"]
            .as_bool()
            .ok_or("missing expected.matches")?,
        "{label} matches"
    );
    assert_eq!(
        advanced.draws(),
        expected["draws_after"]
            .as_u64()
            .ok_or("missing expected.draws_after")?,
        "{label} draws_after"
    );

    Ok(())
}

fn run_crucible_model_command(
    model_bin: &Path,
    command: &str,
    input: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempFileGuard::write_json("crucible-rng-diff", input)?;
    let output = Command::new(model_bin)
        .arg(command)
        .arg(temp.path())
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "crucible-model {command} exited with {}: stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "crucible-model {command} returned invalid JSON ({err}): stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })?;
    Ok(parsed)
}

#[test]
fn crypto_blake3_vectors_match_rust_blake3_and_stable_hasher() -> TestResult {
    let vectors = load_vectors("crypto-blake3.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing input.op")?;

        match op {
            "blake3_hash" => {
                let data = parse_bytes_field(input, "input_hex", "input_text")?;
                let exp_len = expected["len"].as_u64().ok_or("missing expected.len")?;
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;

                let digest = blake3::hash(&data);
                assert_eq!(u64::try_from(data.len())?, exp_len, "vector {name} len");
                assert_eq!(
                    digest.to_hex().as_str(),
                    exp_hex,
                    "vector {name} blake3::hash digest"
                );
            }
            "blake3_keyed_hash" => {
                let key = parse_bytes_field(input, "key_hex", "key_text")?;
                let data = parse_bytes_field(input, "input_hex", "input_text")?;
                let key_array: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("vector {name}: key must be 32 bytes"))?;

                let exp_key_len = expected["key_len"]
                    .as_u64()
                    .ok_or("missing expected.key_len")?;
                let exp_len = expected["len"].as_u64().ok_or("missing expected.len")?;
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;

                let digest = blake3::keyed_hash(&key_array, &data);
                assert_eq!(
                    u64::try_from(key.len())?,
                    exp_key_len,
                    "vector {name} key_len"
                );
                assert_eq!(u64::try_from(data.len())?, exp_len, "vector {name} len");
                assert_eq!(
                    digest.to_hex().as_str(),
                    exp_hex,
                    "vector {name} blake3::keyed_hash digest"
                );
            }
            "blake3_derive_key" => {
                let context = input["context"].as_str().ok_or("missing input.context")?;
                let data = parse_bytes_field(input, "input_hex", "input_text")?;

                let exp_ctx = expected["context"]
                    .as_str()
                    .ok_or("missing expected.context")?;
                let exp_len = expected["len"].as_u64().ok_or("missing expected.len")?;
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;

                let derived = blake3::derive_key(context, &data);
                assert_eq!(context, exp_ctx, "vector {name} context");
                assert_eq!(u64::try_from(data.len())?, exp_len, "vector {name} len");
                assert_eq!(
                    encode_hex(&derived),
                    exp_hex,
                    "vector {name} blake3::derive_key digest"
                );
            }
            "stable_hasher" => {
                let ops = input["ops"].as_array().ok_or("missing input.ops")?;
                let mut hasher = StableHasher::new();
                let mut tracked_bytes = 0_u64;

                for entry in ops {
                    let kind = entry["kind"].as_str().ok_or("missing op kind")?;
                    match kind {
                        "tag" => {
                            let val = entry["value"].as_str().ok_or("missing tag value")?;
                            hasher.write_tag(val);
                            tracked_bytes = tracked_bytes
                                .wrapping_add(8)
                                .wrapping_add(u64::try_from(val.len())?);
                        }
                        "u64" => {
                            let val = entry["value"].as_u64().ok_or("missing u64 value")?;
                            hasher.write_u64(val);
                            tracked_bytes = tracked_bytes.wrapping_add(8);
                        }
                        "bool" => {
                            let val = entry["value"].as_bool().ok_or("missing bool value")?;
                            hasher.write_bool(val);
                            tracked_bytes = tracked_bytes.wrapping_add(8);
                        }
                        "bytes_text" => {
                            let val = entry["value"].as_str().ok_or("missing bytes_text value")?;
                            hasher.write_bytes(val.as_bytes());
                            tracked_bytes = tracked_bytes
                                .wrapping_add(8)
                                .wrapping_add(u64::try_from(val.len())?);
                        }
                        "bytes_hex" => {
                            let hex = entry["value"].as_str().ok_or("missing bytes_hex value")?;
                            let bytes = decode_hex(hex)?;
                            hasher.write_bytes(&bytes);
                            tracked_bytes = tracked_bytes
                                .wrapping_add(8)
                                .wrapping_add(u64::try_from(bytes.len())?);
                        }
                        "hex_bytes" => {
                            let hex = entry["value"].as_str().ok_or("missing hex_bytes value")?;
                            let bytes = decode_hex(hex)?;
                            let canonical_hex = encode_hex(&bytes);
                            hasher.write_bytes(canonical_hex.as_bytes());
                            tracked_bytes = tracked_bytes
                                .wrapping_add(8)
                                .wrapping_add(u64::try_from(canonical_hex.len())?);
                        }
                        other => return Err(format!("unknown stable_hasher op `{other}`").into()),
                    }
                }

                let digest_hex = encode_hex(&hasher.finish().bytes);
                assert_eq!(
                    tracked_bytes,
                    expected["bytes_written"]
                        .as_u64()
                        .ok_or("missing expected.bytes_written")?,
                    "vector {name} bytes_written"
                );
                assert_eq!(
                    digest_hex,
                    expected["stable_digest_hex"]
                        .as_str()
                        .ok_or("missing expected.stable_digest_hex")?,
                    "vector {name} stable_digest_hex"
                );
                assert_eq!(
                    digest_hex,
                    expected["material_hash_hex"]
                        .as_str()
                        .ok_or("missing expected.material_hash_hex")?,
                    "vector {name} material_hash_hex"
                );
            }
            "material_content_hash" => {
                let domain = input["domain"].as_str().ok_or("missing input.domain")?;
                let material = parse_bytes_field(input, "material_hex", "material_text")?;

                let mut raw_hasher = StableHasher::new();
                raw_hasher.write_bytes(CONTENT_HASH_DOMAIN_V1.as_bytes());
                raw_hasher.write_bytes(domain.as_bytes());
                raw_hasher.write_bytes(&material);

                let mut hex_hasher = StableHasher::new();
                hex_hasher.write_bytes(CONTENT_HASH_DOMAIN_V1.as_bytes());
                hex_hasher.write_bytes(domain.as_bytes());
                hex_hasher.write_bytes(encode_hex(&material).as_bytes());

                assert_eq!(
                    encode_hex(&raw_hasher.finish().bytes),
                    expected["material_hash_hex"]
                        .as_str()
                        .ok_or("missing expected.material_hash_hex")?,
                    "vector {name} material_hash_hex"
                );
                assert_eq!(
                    encode_hex(&hex_hasher.finish().bytes),
                    expected["hex_bytes_material_hash_hex"]
                        .as_str()
                        .ok_or("missing expected.hex_bytes_material_hash_hex")?,
                    "vector {name} hex_bytes_material_hash_hex"
                );
            }
            other => return Err(format!("unknown crypto-blake3 op `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 22);
    assert_eq!(replayed, vectors.len());
    Ok(())
}

#[test]
fn rng_exec_vectors_match_rust_decision_rng() -> TestResult {
    let vectors = load_vectors("rng-exec.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing input.op")?;

        match op {
            "rng_ops" => verify_rng_ops_against_rust(name, input, expected)?,
            "advance_check" => verify_advance_check_against_rust(name, input, expected)?,
            other => return Err(format!("unknown rng-exec op `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 6);
    assert_eq!(replayed, vectors.len());
    Ok(())
}

#[test]
fn live_differential_decision_rng_matches_crucible_model() -> TestResult {
    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    let counter_positions: Vec<u64> = vec![
        0,
        1,
        2,
        3,
        7,
        15,
        31,
        63,
        64,
        65,
        127,
        255,
        1024,
        9999,
        10000,
        65536,
        1_000_000,
        u64::from(u32::MAX),
        u64::MAX - 1,
        u64::MAX,
    ];
    let event_positions: Vec<u64> = vec![0, 1, 2, 7, 16, 63, 64, 1024, u64::MAX - 1, u64::MAX];

    let long_name = "node/".to_owned() + &"a".repeat(80);
    let long_event_hex = encode_hex(&blake3_kat_input(128));
    let block_event_hex = encode_hex(&blake3_kat_input(64));

    let corpus: Vec<(&str, Value)> = vec![
        (
            "seed_zero_default_domain",
            json!({
                "op": "rng_ops",
                "root_seed": 0_u64,
                "domain": DECISION_RNG_NAME_HASH_DOMAIN,
                "name": "",
                "counter_positions": counter_positions,
                "event_positions": event_positions,
                "event_text": "",
            }),
        ),
        (
            "seed_one_node_stream",
            json!({
                "op": "rng_ops",
                "root_seed": 1_u64,
                "domain": DECISION_RNG_NODE_STREAM_DOMAIN,
                "name": "node-a",
                "counter_positions": counter_positions,
                "event_positions": event_positions,
                "event_hex": "010000000000000007",
            }),
        ),
        (
            "seed_42_link_stream_64b_event",
            json!({
                "op": "rng_ops",
                "root_seed": 42_u64,
                "domain": DECISION_RNG_LINK_STREAM_DOMAIN,
                "name": "link/a->b",
                "counter_positions": counter_positions,
                "event_positions": event_positions,
                "event_hex": block_event_hex,
            }),
        ),
        (
            "seed_c001_long_name_128b_event",
            json!({
                "op": "rng_ops",
                "root_seed": 0x0010_c001_u64,
                "domain": DECISION_RNG_NAME_HASH_DOMAIN,
                "name": long_name,
                "counter_positions": counter_positions,
                "event_positions": event_positions,
                "event_hex": long_event_hex,
            }),
        ),
        (
            "seed_deadbeef_utf8_custom_domain",
            json!({
                "op": "rng_ops",
                "root_seed": 0xdead_beef_cafe_babe_u64,
                "domain": "crucible.custom.diff-test.v1",
                "name": "fault/unicode-😀-node",
                "counter_positions": counter_positions,
                "event_positions": event_positions,
                "event_text": "event-payload-😀",
            }),
        ),
        (
            "seed_u64_max_link_stream",
            json!({
                "op": "rng_ops",
                "root_seed": u64::MAX,
                "domain": DECISION_RNG_LINK_STREAM_DOMAIN,
                "name": "edge-max",
                "counter_positions": counter_positions,
                "event_positions": event_positions,
                "event_hex": "deadbeefcafebabe",
            }),
        ),
    ];

    let mut total_draws = 0usize;
    for (label, input) in &corpus {
        let model_output = run_crucible_model_command(&model_bin, "rng-exec", input)?;
        verify_rng_ops_against_rust(label, input, &model_output)?;
        total_draws += model_output["counter_draws"]
            .as_array()
            .ok_or("missing counter_draws")?
            .len();
        total_draws += model_output["event_draws"]
            .as_array()
            .ok_or("missing event_draws")?
            .len();
    }
    assert_eq!(total_draws, 180);

    for (label, root_seed, name, advance_by) in [
        ("advance_0", 42_u64, "node-a", 0_u64),
        (
            "advance_100000",
            0x0010_c001_u64,
            "fault/node-a",
            100_000_u64,
        ),
    ] {
        let input = json!({
            "op": "advance_check",
            "root_seed": root_seed,
            "name": name,
            "advance_by": advance_by,
        });
        let model_output = run_crucible_model_command(&model_bin, "rng-exec", &input)?;
        verify_advance_check_against_rust(label, &input, &model_output)?;
    }

    Ok(())
}
