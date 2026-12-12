//! Shared JSON translators for commit graphs (`Reference/History.lean`).
//!
//! Reused across conformance suites for `mergebase`, `blame`, and `refs`.

use serde_json::Value;
use terrane_core::base::Digest;
use terrane_core::history::Commit;

use crate::tree_json::parse_digest_value;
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
