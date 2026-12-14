//! Shared helpers for replaying Lean 4 formal conformance vectors and invoking
//! the live `crucible-model` binary.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

pub type TestResult = Result<(), Box<dyn Error>>;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary JSON file for invoking `crucible-model COMMAND INPUT`.
pub struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub fn write_json(prefix: &str, value: &Value) -> Result<Self, Box<dyn Error>> {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}.json"));
        let serialized = serde_json::to_vec(value)?;
        fs::write(&path, serialized)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-device`.
    let manifest = PathBuf::from(option_env!("CARGO_MANIFEST_DIR")?);
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

pub fn vectors_dir() -> PathBuf {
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

pub fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

pub fn find_crucible_model_bin() -> Option<PathBuf> {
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

pub fn run_crucible_model_command(
    model_bin: &Path,
    command: &str,
    input: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempFileGuard::write_json("crucible-device-diff", input)?;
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

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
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

pub fn parse_hex_bytes(obj: &Value, key: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    match obj.get(key).and_then(Value::as_str) {
        Some(hex) => decode_hex(hex),
        None => Ok(Vec::new()),
    }
}

pub fn parse_bytes_opt(
    obj: &Value,
    hex_key: &str,
    text_key: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if let Some(hex) = obj.get(hex_key).and_then(Value::as_str) {
        return decode_hex(hex);
    }
    if let Some(text) = obj.get(text_key).and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    if let Some(zero_len) = obj.get("zero_len").and_then(Value::as_u64) {
        return Ok(vec![0_u8; usize::try_from(zero_len)?]);
    }
    Ok(Vec::new())
}

/// Converts up to 32 bytes into a fixed 32-byte identity (right-zero-padded).
pub fn pad_bytes_32(bytes: &[u8], label: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if bytes.len() > 32 {
        return Err(format!("{label} exceeds 32 bytes (got {})", bytes.len()).into());
    }
    let mut out = [0_u8; 32];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

pub fn u64_field(obj: &Value, key: &str, default: u64) -> u64 {
    obj.get(key).and_then(Value::as_u64).unwrap_or(default)
}

pub fn u32_field(obj: &Value, key: &str, default: u32) -> Result<u32, Box<dyn Error>> {
    match obj.get(key).and_then(Value::as_u64) {
        Some(v) => Ok(u32::try_from(v)?),
        None => Ok(default),
    }
}

pub fn u16_field(obj: &Value, key: &str, default: u16) -> Result<u16, Box<dyn Error>> {
    match obj.get(key).and_then(Value::as_u64) {
        Some(v) => Ok(u16::try_from(v)?),
        None => Ok(default),
    }
}

pub fn u8_field(obj: &Value, key: &str, default: u8) -> Result<u8, Box<dyn Error>> {
    match obj.get(key).and_then(Value::as_u64) {
        Some(v) => Ok(u8::try_from(v)?),
        None => Ok(default),
    }
}

pub fn bool_field(obj: &Value, key: &str, default: bool) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(default)
}

pub fn opt_obj<'a>(obj: &'a Value, key: &str) -> Option<&'a Value> {
    obj.get(key).filter(|v| !v.is_null())
}

pub fn array_field<'a>(obj: &'a Value, key: &str) -> &'a [Value] {
    obj.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}
