//! Upstream release and tag feed parsers (GitHub Releases, GitHub Tags, Go downloads).

use anyhow::Result;
use serde_json::Value;

use crate::model::UpstreamCandidate;

use super::{parse_bounded_json, parse_rfc3339_timestamp};

/// Parses a GitHub Releases API JSON array into normalized [`UpstreamCandidate`]s.
///
/// Draft releases are ignored; `tag_prefix` is stripped from `tag_name` when
/// deriving the comparison `version`.
///
/// # Errors
///
/// Returns an error if `bytes` is oversized or not a JSON array.
pub fn parse_github_releases(bytes: &[u8], tag_prefix: &str) -> Result<Vec<UpstreamCandidate>> {
    let root = parse_bounded_json(bytes, "GitHub releases")?;
    let items = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("GitHub releases payload must be a JSON array"))?;

    let mut candidates = Vec::new();
    for item in items {
        if item.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let Some(tag_name) = item
            .get("tag_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(version) = strip_tag_prefix(tag_name, tag_prefix) else {
            continue;
        };
        let prerelease = item
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || looks_like_prerelease(version);
        let published_at = item
            .get("published_at")
            .and_then(Value::as_str)
            .or_else(|| item.get("created_at").and_then(Value::as_str))
            .and_then(parse_rfc3339_timestamp);

        candidates.push(UpstreamCandidate {
            upstream_id: tag_name.to_owned(),
            version: version.to_owned(),
            prerelease,
            published_at,
        });
    }
    Ok(candidates)
}

/// Parses a GitHub Tags API JSON array into normalized [`UpstreamCandidate`]s.
///
/// # Errors
///
/// Returns an error if `bytes` is oversized or not a JSON array.
pub fn parse_github_tags(bytes: &[u8], tag_prefix: &str) -> Result<Vec<UpstreamCandidate>> {
    let root = parse_bounded_json(bytes, "GitHub tags")?;
    let items = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("GitHub tags payload must be a JSON array"))?;

    let mut candidates = Vec::new();
    for item in items {
        let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(version) = strip_tag_prefix(name, tag_prefix) else {
            continue;
        };
        candidates.push(UpstreamCandidate {
            upstream_id: name.to_owned(),
            version: version.to_owned(),
            prerelease: looks_like_prerelease(version),
            published_at: None,
        });
    }
    Ok(candidates)
}

/// Parses a Go downloads API JSON array (`https://go.dev/dl/?mode=json&include=all`).
///
/// # Errors
///
/// Returns an error if `bytes` is oversized or not a JSON array.
pub fn parse_go_releases(bytes: &[u8]) -> Result<Vec<UpstreamCandidate>> {
    let root = parse_bounded_json(bytes, "Go releases")?;
    let items = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Go releases payload must be a JSON array"))?;

    let mut candidates = Vec::new();
    for item in items {
        let Some(raw_version) = item
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(version) = raw_version.strip_prefix("go") else {
            continue;
        };
        let stable = item.get("stable").and_then(Value::as_bool).unwrap_or(false);
        candidates.push(UpstreamCandidate {
            upstream_id: raw_version.to_owned(),
            version: version.to_owned(),
            prerelease: !stable || looks_like_prerelease(version),
            published_at: None,
        });
    }
    Ok(candidates)
}

fn strip_tag_prefix<'a>(tag: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(tag)
    } else {
        tag.strip_prefix(prefix).filter(|rest| !rest.is_empty())
    }
}

fn looks_like_prerelease(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    lower.contains("-alpha")
        || lower.contains("-beta")
        || lower.contains("-rc")
        || lower.contains("alpha")
        || lower.contains("beta")
        || lower.contains("rc.")
        || lower.contains("-pre")
        || lower.contains("-dev")
}
