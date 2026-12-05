//! Formal vector discovery, program-table loading, and canonical JSON comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

/// Error returned while discovering, parsing, or checking conformance vectors.
#[derive(Debug, Error)]
pub enum ConformanceError {
    /// Filesystem I/O failure reading a vector directory or file.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path where the I/O failure occurred.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON syntax or schema error in a vector or program table.
    #[error("JSON error in {context}: {message}")]
    Json {
        /// File or field context where parsing failed.
        context: String,
        /// Diagnostic detail.
        message: String,
    },

    /// A vector directory contained an unpaired `.input.json` or `.expected.json` file.
    #[error("unpaired vector file in suite `{suite}`: `{name}` ({detail})")]
    UnpairedVector {
        /// Suite directory name.
        suite: String,
        /// Vector base name.
        name: String,
        /// Which half was missing.
        detail: &'static str,
    },

    /// A vector suite directory contained zero vector pairs.
    #[error("vector suite `{suite}` contained no vector pairs under {dir}")]
    EmptySuite {
        /// Suite directory name.
        suite: String,
        /// Directory inspected.
        dir: PathBuf,
    },

    /// Actual JSON output did not match the formal expected JSON.
    #[error("vector mismatch in `{suite}/{name}`:\nexpected:\n{expected}\nactual:\n{actual}")]
    Mismatch {
        /// Suite name.
        suite: String,
        /// Vector base name.
        name: String,
        /// Pretty-printed canonical expected JSON.
        expected: String,
        /// Pretty-printed canonical actual JSON.
        actual: String,
    },
}

/// One program entry in `formal/terrane/vectors/programs/table.expected.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProgramEntry {
    /// Executable program name (for example `terrane` or `terraned`).
    pub name: String,
    /// Intended execution user/principal.
    pub user: String,
    /// Human-readable role description.
    pub role: String,
    /// Lean specification modules owned by this program.
    pub modules: Vec<String>,
    /// Conformance vector command names exercised by this program.
    pub vectors: Vec<String>,
    /// Capabilities explicitly denied to this program.
    pub denied: Vec<String>,
}

/// Parsed contents of `formal/terrane/vectors/programs/table.expected.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProgramTable {
    /// Shared Lean specification modules common to every program.
    pub shared: Vec<String>,
    /// All formal program definitions.
    pub programs: Vec<ProgramEntry>,
    /// Complete sorted list of formal Lean modules.
    pub modules: Vec<String>,
    /// Complete sorted list of `terrane-model` vector command names.
    pub commands: Vec<String>,
}

/// One discovered `<name>.input.json` and `<name>.expected.json` conformance vector pair.
#[derive(Debug, Clone)]
pub struct VectorPair {
    /// Vector base name without the `.input.json` / `.expected.json` suffix.
    pub name: String,
    /// Path to the `.input.json` file.
    pub input_path: PathBuf,
    /// Path to the `.expected.json` file.
    pub expected_path: PathBuf,
    /// Raw UTF-8 text of the input file (useful when exact `u128` JSON parsing is needed).
    pub input_raw: String,
    /// Parsed JSON input value.
    pub input: Value,
    /// Parsed JSON expected value.
    pub expected: Value,
}

/// Returns the root directory containing `formal/terrane/vectors/`.
///
/// Honors `TERRANE_VECTORS_DIR` if set; otherwise resolves
/// `<CARGO_MANIFEST_DIR>/../../../formal/terrane/vectors`.
#[must_use]
pub fn vectors_root() -> PathBuf {
    if let Ok(explicit) = std::env::var("TERRANE_VECTORS_DIR") {
        return PathBuf::from(explicit);
    }

    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("formal")
        .join("terrane")
        .join("vectors")
}

/// Loads and parses `programs/table.expected.json` under `root`.
///
/// # Errors
///
/// Returns [`ConformanceError::Io`] or [`ConformanceError::Json`] if the file
/// cannot be read or parsed.
pub fn load_program_table(root: &Path) -> Result<ProgramTable, ConformanceError> {
    let path = root.join("programs").join("table.expected.json");
    let raw = fs::read_to_string(&path).map_err(|source| ConformanceError::Io {
        path: path.clone(),
        source,
    })?;
    serde_json::from_str(&raw).map_err(|err| ConformanceError::Json {
        context: path.display().to_string(),
        message: err.to_string(),
    })
}

/// Discovers and loads every `<name>.input.json` / `<name>.expected.json` pair in `root/<command>`.
///
/// Results are returned in deterministic lexicographical order by vector name.
///
/// # Errors
///
/// Returns an error if the directory cannot be read, contains unpaired files,
/// has invalid JSON, or yields zero vector pairs.
pub fn discover_vectors(root: &Path, command: &str) -> Result<Vec<VectorPair>, ConformanceError> {
    let dir = root.join(command);
    let entries = fs::read_dir(&dir).map_err(|source| ConformanceError::Io {
        path: dir.clone(),
        source,
    })?;

    let mut inputs = BTreeSet::new();
    let mut expecteds = BTreeSet::new();

    for entry in entries {
        let entry = entry.map_err(|source| ConformanceError::Io {
            path: dir.clone(),
            source,
        })?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name_str.strip_suffix(".input.json") {
            inputs.insert(stem.to_owned());
        } else if let Some(stem) = name_str.strip_suffix(".expected.json") {
            expecteds.insert(stem.to_owned());
        }
    }

    if let Some(stem) = inputs.difference(&expecteds).next() {
        return Err(ConformanceError::UnpairedVector {
            suite: command.to_owned(),
            name: stem.clone(),
            detail: "missing .expected.json",
        });
    }
    if let Some(stem) = expecteds.difference(&inputs).next() {
        return Err(ConformanceError::UnpairedVector {
            suite: command.to_owned(),
            name: stem.clone(),
            detail: "missing .input.json",
        });
    }

    if inputs.is_empty() {
        return Err(ConformanceError::EmptySuite {
            suite: command.to_owned(),
            dir,
        });
    }

    let mut pairs = Vec::with_capacity(inputs.len());
    for stem in inputs {
        let input_path = dir.join(format!("{stem}.input.json"));
        let expected_path = dir.join(format!("{stem}.expected.json"));

        let input_raw = fs::read_to_string(&input_path).map_err(|source| ConformanceError::Io {
            path: input_path.clone(),
            source,
        })?;
        let expected_raw =
            fs::read_to_string(&expected_path).map_err(|source| ConformanceError::Io {
                path: expected_path.clone(),
                source,
            })?;

        let input: Value =
            serde_json::from_str(&input_raw).map_err(|err| ConformanceError::Json {
                context: input_path.display().to_string(),
                message: err.to_string(),
            })?;
        let expected: Value =
            serde_json::from_str(&expected_raw).map_err(|err| ConformanceError::Json {
                context: expected_path.display().to_string(),
                message: err.to_string(),
            })?;

        pairs.push(VectorPair {
            name: stem,
            input_path,
            expected_path,
            input_raw,
            input,
            expected,
        });
    }

    Ok(pairs)
}

/// Recursively sorts all JSON object keys for deterministic pretty-printed diffs.
#[must_use]
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Compares `actual` and `expected` JSON values independent of object key order.
///
/// # Errors
///
/// Returns [`ConformanceError::Mismatch`] with canonical pretty-printed JSON
/// when `actual != expected`.
pub fn assert_json_eq(
    suite: &str,
    name: &str,
    actual: &Value,
    expected: &Value,
) -> Result<(), ConformanceError> {
    if actual == expected {
        return Ok(());
    }

    let expected_pretty = serde_json::to_string_pretty(&canonicalize_json(expected))
        .unwrap_or_else(|_| expected.to_string());
    let actual_pretty = serde_json::to_string_pretty(&canonicalize_json(actual))
        .unwrap_or_else(|_| actual.to_string());

    Err(ConformanceError::Mismatch {
        suite: suite.to_owned(),
        name: name.to_owned(),
        expected: expected_pretty,
        actual: actual_pretty,
    })
}
