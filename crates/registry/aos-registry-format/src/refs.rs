//! Dumb-HTTP ref advertisement parsing (`info/refs` and `HEAD`).
//!
//! A dumb-HTTP git origin advertises refs as tab-separated lines:
//!
//! ```text
//! <oid>\trefs/heads/stable
//! <oid>\trefs/tags/1.2.3
//! <oid>\trefs/tags/1.2.3^{}
//! ```
//!
//! Annotated tags appear twice — the tag *object* id on the plain line and
//! the peeled commit on the `^{}` line. Channel partitions point at tag
//! objects, so the unpeeled id is the one the registry model cares about.

use std::collections::BTreeMap;

use anyhow::{Context, Result};

use super::object::Oid;

/// Parsed ref advertisement of a registry surface.
#[derive(Debug, Clone, Default)]
pub struct Refs {
    /// Branch heads (`refs/heads/<name>` → commit oid). Branch names are
    /// the registry's channel names.
    pub branches: BTreeMap<String, Oid>,
    /// Tags (`refs/tags/<name>` → unpeeled tag object oid).
    pub tags: BTreeMap<String, Oid>,
    /// Peeled targets for annotated tags (`<name>` → commit oid).
    pub peeled_tags: BTreeMap<String, Oid>,
}

/// Parse an `info/refs` advertisement.
///
/// Unknown ref namespaces are ignored; blank lines are skipped.
///
/// # Errors
///
/// Returns an error on a malformed line or invalid oid.
pub fn parse_info_refs(content: &str) -> Result<Refs> {
    let mut refs = Refs::default();
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (oid_hex, name) = line
            .split_once('\t')
            .with_context(|| format!("malformed info/refs line '{line}'"))?;
        let oid = Oid::from_hex(oid_hex)?;
        if let Some(branch) = name.strip_prefix("refs/heads/") {
            refs.branches.insert(branch.to_string(), oid);
        } else if let Some(tag) = name.strip_prefix("refs/tags/") {
            if let Some(peeled) = tag.strip_suffix("^{}") {
                refs.peeled_tags.insert(peeled.to_string(), oid);
            } else {
                refs.tags.insert(tag.to_string(), oid);
            }
        }
    }
    Ok(refs)
}

/// Parsed target of a registry `HEAD` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedHead {
    /// Symbolic reference to a branch (`ref: refs/heads/<branch>`).
    Symbolic(String),
    /// Detached commit object id (64 lowercase hexadecimal SHA-256 characters).
    Detached(Oid),
}

/// Parse a `HEAD` file into the default branch name, when symbolic.
///
/// Returns `None` for a detached (bare-oid) HEAD.
pub fn parse_head(content: &str) -> Option<String> {
    content
        .trim()
        .strip_prefix("ref: refs/heads/")
        .map(str::to_string)
}

/// Parse a `HEAD` file into either a symbolic branch reference or a detached
/// SHA-256 commit oid.
///
/// Accepts `ref: refs/heads/<branch>` (with a non-empty `<branch>` containing
/// no whitespace) or a trimmed 64-character lowercase hexadecimal SHA-256
/// [`Oid`]. Returns `None` for empty, malformed, non-branch symbolic, or
/// uppercase/invalid oid contents.
pub fn parse_head_target(content: &str) -> Option<ParsedHead> {
    let trimmed = content.trim();
    if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
        if branch.is_empty() || branch.chars().any(char::is_whitespace) {
            return None;
        }
        return Some(ParsedHead::Symbolic(branch.to_string()));
    }
    if trimmed.len() == 64
        && trimmed
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Oid::from_hex(trimmed).ok().map(ParsedHead::Detached);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_branches_and_tags() {
        let oid_a = "a".repeat(64);
        let oid_b = "b".repeat(64);
        let oid_c = "c".repeat(64);
        let text = format!(
            "{oid_a}\trefs/heads/stable\n{oid_b}\trefs/tags/1.2.3\n{oid_c}\trefs/tags/1.2.3^{{}}\n",
        );
        let refs = parse_info_refs(&text).unwrap();
        assert_eq!(refs.branches.len(), 1);
        assert_eq!(refs.tags["1.2.3"].to_hex(), oid_b);
        assert_eq!(refs.peeled_tags["1.2.3"].to_hex(), oid_c);
    }

    #[test]
    fn head_parses_symbolic_ref() {
        assert_eq!(
            parse_head("ref: refs/heads/stable\n").as_deref(),
            Some("stable")
        );
        assert_eq!(parse_head(&"a".repeat(64)), None);
    }

    #[test]
    fn head_target_parses_symbolic_and_detached_refs() {
        assert_eq!(
            parse_head_target("ref: refs/heads/stable\n"),
            Some(ParsedHead::Symbolic("stable".to_string()))
        );
        assert_eq!(
            parse_head_target("ref: refs/heads/release/2026\n"),
            Some(ParsedHead::Symbolic("release/2026".to_string()))
        );

        let hex = "0123456789abcdef".repeat(4);
        let expected_oid = Oid::from_hex(&hex).unwrap();
        assert_eq!(
            parse_head_target(&hex),
            Some(ParsedHead::Detached(expected_oid))
        );
        assert_eq!(
            parse_head_target(&format!("{hex}\n")),
            Some(ParsedHead::Detached(expected_oid))
        );

        // Uppercase, wrong-length, non-hex, internal whitespace, and malformed refs are rejected.
        assert_eq!(parse_head_target(&"A".repeat(64)), None);
        assert_eq!(parse_head_target(&format!("A{}", "a".repeat(63))), None);
        assert_eq!(parse_head_target(&"a".repeat(40)), None);
        assert_eq!(parse_head_target(&"a".repeat(63)), None);
        assert_eq!(parse_head_target(&"a".repeat(65)), None);
        assert_eq!(parse_head_target(&"g".repeat(64)), None);
        assert_eq!(
            parse_head_target(&format!("{}\n{}", "a".repeat(32), "a".repeat(32))),
            None
        );
        assert_eq!(
            parse_head_target(&format!("{} {}", "a".repeat(32), "a".repeat(31))),
            None
        );
        assert_eq!(parse_head_target("ref: refs/heads/\n"), None);
        assert_eq!(parse_head_target("ref: refs/heads/bad branch\n"), None);
        assert_eq!(parse_head_target("ref: refs/tags/1.0.0\n"), None);
        assert_eq!(parse_head_target(""), None);
        assert_eq!(parse_head_target("   \n"), None);
    }
}
