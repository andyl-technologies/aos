//! Strict `KEY_ID=PATH` key-specification parsing.
//!
//! Release, TUF, cache, and signer workflows accept trusted public-key
//! specifications on the command line in the form:
//!
//! ```text
//! <key_id>=<path>
//! ```
//!
//! Both `key_id` and `path` must be non-empty (and not whitespace-only). Paths
//! containing additional `=` characters are preserved because splitting occurs
//! only on the first `=`. Batch parsing additionally rejects duplicate
//! `key_id` entries.

use std::collections::BTreeSet;

use thiserror::Error;

/// A validated `KEY_ID=PATH` key specification borrowing from the input string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeySpec<'a> {
    /// Non-empty key identifier preceding the first `=`.
    pub key_id: &'a str,
    /// Non-empty path string following the first `=`.
    pub path: &'a str,
}

/// Errors returned while parsing `KEY_ID=PATH` key specifications.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum KeySpecError {
    /// The input did not contain a `=` delimiter.
    #[error("key specification must use KEY_ID=PATH")]
    MissingSeparator,

    /// The `KEY_ID` segment before `=` was empty or whitespace-only.
    #[error("key specification key_id must not be empty")]
    EmptyKeyId,

    /// The `PATH` segment after `=` was empty or whitespace-only.
    #[error("key specification path must not be empty")]
    EmptyPath,

    /// Two specifications in the same list declared the same `key_id`.
    #[error("duplicate key specification id '{key_id}'")]
    DuplicateKeyId {
        /// Repeated key identifier.
        key_id: String,
    },
}

/// Parses a single `KEY_ID=PATH` key specification.
///
/// Splits on the first `=` and rejects empty or whitespace-only `key_id` or
/// `path` components.
///
/// # Errors
///
/// Returns [`KeySpecError::MissingSeparator`], [`KeySpecError::EmptyKeyId`], or
/// [`KeySpecError::EmptyPath`].
pub fn parse_key_spec(spec: &str) -> Result<KeySpec<'_>, KeySpecError> {
    let (key_id, path) = spec.split_once('=').ok_or(KeySpecError::MissingSeparator)?;
    if key_id.trim().is_empty() {
        return Err(KeySpecError::EmptyKeyId);
    }
    if path.trim().is_empty() {
        return Err(KeySpecError::EmptyPath);
    }
    Ok(KeySpec { key_id, path })
}

/// Parses a list of `KEY_ID=PATH` specifications and rejects duplicate key IDs.
///
/// # Errors
///
/// Returns [`KeySpecError`] if any specification is malformed or if two
/// specifications share the same `key_id`.
pub fn parse_key_specs<S: AsRef<str>>(specs: &[S]) -> Result<Vec<KeySpec<'_>>, KeySpecError> {
    let mut seen = BTreeSet::new();
    let mut parsed = Vec::with_capacity(specs.len());

    for spec in specs {
        let entry = parse_key_spec(spec.as_ref())?;
        if !seen.insert(entry.key_id) {
            return Err(KeySpecError::DuplicateKeyId {
                key_id: entry.key_id.to_owned(),
            });
        }
        parsed.push(entry);
    }

    Ok(parsed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_key_specs_and_preserves_equals_in_path() {
        let parsed = parse_key_spec("release-root=/etc/aos/keys/k=1.pub").unwrap();
        assert_eq!(parsed.key_id, "release-root");
        assert_eq!(parsed.path, "/etc/aos/keys/k=1.pub");

        let specs = vec![
            "root=/keys/root.pub".to_owned(),
            "timestamp=/keys/ts.pub".to_owned(),
        ];
        let batch = parse_key_specs(&specs).unwrap();
        assert_eq!(
            batch,
            vec![
                KeySpec {
                    key_id: "root",
                    path: "/keys/root.pub",
                },
                KeySpec {
                    key_id: "timestamp",
                    path: "/keys/ts.pub",
                },
            ]
        );
    }

    #[test]
    fn rejects_missing_separator_empty_parts_and_duplicates() {
        assert_eq!(
            parse_key_spec("no-equals"),
            Err(KeySpecError::MissingSeparator)
        );
        assert_eq!(
            parse_key_spec("=/keys/a.pub"),
            Err(KeySpecError::EmptyKeyId)
        );
        assert_eq!(
            parse_key_spec("   =/keys/a.pub"),
            Err(KeySpecError::EmptyKeyId)
        );
        assert_eq!(parse_key_spec("root="), Err(KeySpecError::EmptyPath));
        assert_eq!(parse_key_spec("root=   "), Err(KeySpecError::EmptyPath));

        let dupes = ["root=/a.pub", "root=/b.pub"];
        assert_eq!(
            parse_key_specs(&dupes),
            Err(KeySpecError::DuplicateKeyId {
                key_id: "root".to_owned(),
            })
        );
    }
}
