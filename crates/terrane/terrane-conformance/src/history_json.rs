//! Shared JSON translators for commit graphs and ref records (`Reference/History.lean`).
//!
//! Reused across conformance suites for `mergebase`, `blame`, `refs`, and
//! higher-level history/ref format checks.

use serde_json::{Value, json};
use terrane_core::base::Digest;
use terrane_core::history::Commit;
use terrane_core::refs::{RefOutcome, RefRecord, RefTarget};

use crate::tree_json::{parse_digest_value, render_digest};
use crate::vectors::ConformanceError;

fn json_err(context: &str, message: impl Into<String>) -> ConformanceError {
    ConformanceError::Json {
        context: context.to_owned(),
        message: message.into(),
    }
}

/// Splits a slash-delimited path string into raw byte components (`Reference.History.parsePath`).
#[must_use]
pub fn split_slash_path(text: &str) -> Vec<Vec<u8>> {
    text.as_bytes()
        .split(|&b| b == b'/')
        .map(<[u8]>::to_vec)
        .collect()
}

/// Parses a JSON `"commits"` list into `(Digest, Commit<T>)` entries (`Reference.History.parseCommits`).
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `"commits"` or any commit field is missing or invalid.
pub fn parse_commits<T, F>(
    j: &Value,
    mut parse_tree: F,
) -> Result<Vec<(Digest, Commit<T>)>, ConformanceError>
where
    F: FnMut(&Value) -> Result<T, ConformanceError>,
{
    let raw = j
        .get("commits")
        .and_then(Value::as_array)
        .ok_or_else(|| json_err("commits", "missing `commits` array"))?;
    let mut commits = Vec::with_capacity(raw.len());

    for item in raw {
        let id = parse_digest_value(
            item.get("id")
                .ok_or_else(|| json_err("commits[].id", "missing `id`"))?,
        )?;
        let raw_parents = item
            .get("parents")
            .and_then(Value::as_array)
            .ok_or_else(|| json_err("commits[].parents", "missing `parents`"))?;
        let mut parents = Vec::with_capacity(raw_parents.len());
        for parent in raw_parents {
            parents.push(parse_digest_value(parent)?);
        }
        let tree = parse_tree(item)?;
        commits.push((
            id,
            Commit {
                tree,
                parents,
                author: String::new(),
                time: 0,
                message: String::new(),
                token: Digest::ZERO,
                signer: Vec::new(),
                signature: Vec::new(),
            },
        ));
    }

    Ok(commits)
}

/// Parses a [`RefRecord`] from JSON (`Reference.History.parseRecord`).
///
/// # Errors
///
/// Returns [`ConformanceError::Json`] if `target`, `seq`, `epoch`, or any
/// `retired` entry is malformed.
pub fn parse_ref_record(value: &Value) -> Result<RefRecord, ConformanceError> {
    let target = match value.get("target") {
        Some(Value::Null) => RefTarget::Deleted,
        Some(v @ Value::String(_)) => RefTarget::Commit(parse_digest_value(v)?),
        _ => return Err(json_err("record.target", "expected digest or null")),
    };
    let seq = value
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| json_err("record.seq", "missing `seq`"))?;
    let epoch = value
        .get("epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| json_err("record.epoch", "missing `epoch`"))?;

    let mut retired = Vec::new();
    if let Some(entries) = value.get("retired").and_then(Value::as_array) {
        for entry in entries {
            let commit = parse_digest_value(
                entry
                    .get("commit")
                    .ok_or_else(|| json_err("record.retired[].commit", "missing `commit`"))?,
            )?;
            let time = entry
                .get("time")
                .and_then(Value::as_u64)
                .ok_or_else(|| json_err("record.retired[].time", "missing `time`"))?;
            retired.push((commit, time));
        }
    }

    Ok(RefRecord {
        target,
        seq,
        epoch,
        retired,
    })
}

/// Renders a [`RefRecord`] to JSON (`Reference.History.recordJson`).
#[must_use]
pub fn render_ref_record(record: &RefRecord) -> Value {
    let target = match &record.target {
        RefTarget::Commit(d) => render_digest(d),
        RefTarget::Deleted => Value::Null,
    };
    let retired: Vec<Value> = record
        .retired
        .iter()
        .map(|(commit, time)| json!({ "commit": render_digest(commit), "time": time }))
        .collect();
    json!({
        "target": target,
        "seq": record.seq,
        "epoch": record.epoch,
        "retired": retired,
    })
}

/// Returns the canonical JSON outcome name for a [`RefOutcome`] (`Reference.History.outcomeName`).
#[must_use]
pub const fn outcome_name(outcome: RefOutcome) -> &'static str {
    match outcome {
        RefOutcome::Written => "written",
        RefOutcome::BadName => "badName",
        RefOutcome::Fenced => "fenced",
        RefOutcome::Conflict => "conflict",
        RefOutcome::Invalid => "invalid",
    }
}
