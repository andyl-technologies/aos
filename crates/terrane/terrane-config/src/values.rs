//! Shared value types, parsers, and exit status classes used across
//! `Terrane.Cli`, `Terrane.Config`, and `Terrane.Procedure`.

use terrane_catalog::{FreshnessMode, ScopedLabel, Selector, Tier as SelectorTier, TrustScope};
use terrane_core::base::{Digest, valid_name, valid_utf8, valid_utf8_name};
use terrane_core::ident::parse_digest;
use terrane_core::refs::RefName;
use terrane_format::domain::Domain;

/// Raw path components as byte vectors (`Terrane.Base.Path`).
pub type TreePath = Vec<Vec<u8>>;

/// Maximum raw byte length accepted by [`parse_selector_spec`] (`Terrane.Cli.maxSelectorSpecBytes`).
pub const MAX_SELECTOR_SPEC_BYTES: usize = 4096;

/// Length of a canonical `blake3:<64 lowercase hex>` commit identifier in characters.
const COMMIT_TEXT_CHARS: usize = 71;

/// Maximum number of decimal digits accepted by [`parse_number`].
const MAX_NUMBER_DIGITS: usize = 18;

/// What a view shows the tree of (`Terrane.Cli.Rev`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rev {
    /// The commit a ref names when the command runs.
    Ref(RefName),
    /// One pinned commit digest.
    Commit(Digest),
}

/// A view as typed: a ref or commit narrowed to an optional subdirectory
/// (`Terrane.Cli.View`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The ref or commit.
    pub rev: Rev,
    /// Subdirectory entry names from the root down; empty for the whole tree.
    pub subdir: TreePath,
}

/// Where a store lives (`Terrane.Cli.StoreUrl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreUrl {
    /// `file:///abs/path`: a normalized absolute directory on this machine.
    File(String),
    /// `s3://bucket[/prefix]`: an S3 bucket and optional normalized key prefix.
    S3 {
        /// Bucket name.
        bucket: String,
        /// Optional key prefix without leading slash.
        prefix: String,
    },
    /// `gs://bucket[/prefix]`: a Google Cloud Storage bucket and optional normalized key prefix.
    Gs {
        /// Bucket name.
        bucket: String,
        /// Optional key prefix without leading slash.
        prefix: String,
    },
    /// `https://host[:port][/]`: a Terrane HTTP gateway.
    Gateway(String),
}

/// Why a command failed (`Terrane.Cli.Failure`).
///
/// Each class maps injectively to a distinct non-zero exit status (`2..=7`);
/// `0` is success and `1` is reserved for a user command executed by `job run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Failure {
    /// Command line rejected by the parser or missing a required flag.
    Usage,
    /// Operation refused as not allowed (authz, fenced writer, fixed tag, occupied checkout).
    Refused,
    /// Lost a race or encountered merge conflicts under `fail` policy.
    Conflict,
    /// Ref, commit, path, or object does not exist (or hidden by disclosure).
    NotFound,
    /// Store unreachable, server error, or commit window expired.
    Unavailable,
    /// Bytes failed digest verification or canonical format checks.
    Corrupt,
}

impl Failure {
    /// Every failure class in canonical specification order (`Terrane.Cli.Failure.all`).
    pub const ALL: [Self; 6] = [
        Self::Usage,
        Self::Refused,
        Self::Conflict,
        Self::NotFound,
        Self::Unavailable,
        Self::Corrupt,
    ];

    /// Returns the process exit status for this failure class (`Terrane.Cli.Failure.status`).
    #[must_use]
    pub const fn status(self) -> u8 {
        match self {
            Self::Usage => 2,
            Self::Refused => 3,
            Self::Conflict => 4,
            Self::NotFound => 5,
            Self::Unavailable => 6,
            Self::Corrupt => 7,
        }
    }

    /// Parses a failure class from its canonical JSON/specification name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "usage" => Some(Self::Usage),
            "refused" => Some(Self::Refused),
            "conflict" => Some(Self::Conflict),
            "notFound" => Some(Self::NotFound),
            "unavailable" => Some(Self::Unavailable),
            "corrupt" => Some(Self::Corrupt),
            _ => None,
        }
    }
}

/// Returns whether `c` is allowed in a host, bucket, or private domain name
/// (`Terrane.Cli.hostChar`).
#[must_use]
pub const fn is_host_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'
}

/// Returns whether `host` is a valid non-empty lowercase hostname or bucket name
/// with no empty dot-separated labels (`Terrane.Cli.validHost`).
#[must_use]
pub fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host != "."
        && host != ".."
        && host.chars().all(is_host_char)
        && host.split('.').all(|label| !label.is_empty())
}

/// Returns whether `authority` is a valid `host`, `host:port`, `[ipv6]`, or
/// `[ipv6]:port` gateway authority with port in `1..=65535`
/// (`Terrane.Cli.validGatewayHost`).
#[must_use]
pub fn valid_gateway_host(authority: &str) -> bool {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((addr, rest)) = after_open.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if rest.is_empty() {
            return true;
        }
        return rest
            .strip_prefix(':')
            .and_then(parse_number)
            .is_some_and(|p| p > 0 && p <= 65_535);
    }

    match authority.split_once(':') {
        None => valid_host(authority),
        Some((host, port_text)) => {
            valid_host(host) && parse_number(port_text).is_some_and(|p| p > 0 && p <= 65_535)
        }
    }
}

/// Returns whether path components need no normalization: none empty, `.`, `..`,
/// or containing NUL (`Terrane.Cli.cleanParts`).
#[must_use]
pub fn clean_parts(parts: &[&str]) -> bool {
    parts
        .iter()
        .all(|part| !part.is_empty() && *part != "." && *part != ".." && !part.contains('\0'))
}

/// Returns whether `path` is a clean absolute POSIX path with nothing to normalize
/// (`Terrane.Config.absolute`).
///
/// Accepts `"/"` as well as `"/a/b/c"` with no empty, `.`, `..`, or NUL segments.
#[must_use]
pub fn is_absolute_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    clean_parts(&parts)
}

/// Returns whether `path` is a clean non-root absolute POSIX path
/// (`Terrane.Config.nonRootAbsolute`), rejecting `"/"` itself.
#[must_use]
pub fn is_non_root_absolute(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    clean_parts(&parts)
}

fn abs_parts(path: &str) -> Vec<&str> {
    match path.strip_prefix('/') {
        Some("") | None => Vec::new(),
        Some(rest) => rest.split('/').collect(),
    }
}

fn is_path_prefix(a: &[&str], b: &[&str]) -> bool {
    a.len() < b.len() && &b[..a.len()] == a
}

/// Returns whether two clean absolute directories are prefix-nested: one is a
/// strict component-wise ancestor of the other (`Terrane.Config.dirNested`).
#[must_use]
pub fn dir_nested(a: &str, b: &str) -> bool {
    if !is_absolute_path(a) || !is_absolute_path(b) {
        return false;
    }
    let pa = abs_parts(a);
    let pb = abs_parts(b);
    is_path_prefix(&pa, &pb) || is_path_prefix(&pb, &pa)
}

/// Parses a decimal unsigned integer of 1 to 18 ASCII digits (`Terrane.Cli.number?`).
#[must_use]
pub fn parse_number(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > MAX_NUMBER_DIGITS {
        return None;
    }
    let mut acc: u64 = 0;
    for byte in raw.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u64::from(byte - b'0');
    }
    Some(acc)
}

/// Parses a ref name, refusing names containing `:` so view separators are
/// unambiguous (`Terrane.Cli.ref?`).
#[must_use]
pub fn parse_ref(raw: &str) -> Option<RefName> {
    if raw.contains(':') {
        return None;
    }
    RefName::parse(raw).ok()
}

/// Parses a commit identifier (`blake3:` followed by 64 lowercase hex digits)
/// (`Terrane.Cli.commit?`).
#[must_use]
pub fn parse_commit(raw: &str) -> Option<Digest> {
    parse_digest(raw).ok()
}

/// Parses a ref name or commit identifier (`Terrane.Cli.rev?`).
#[must_use]
pub fn parse_rev(raw: &str) -> Option<Rev> {
    if let Some(id) = parse_commit(raw) {
        return Some(Rev::Commit(id));
    }
    parse_ref(raw).map(Rev::Ref)
}

/// Parses a tree path (`name1/name2/...`) where every component satisfies
/// [`valid_name`] (`Terrane.Cli.treePath?`).
#[must_use]
pub fn parse_tree_path(raw: &str) -> Option<TreePath> {
    let components: Vec<Vec<u8>> = raw.split('/').map(|s| s.as_bytes().to_vec()).collect();
    if components.iter().all(|c| valid_name(c)) {
        Some(components)
    } else {
        None
    }
}

/// Splits a view into its ref/commit prefix and optional `:SUBDIR` suffix
/// (`Terrane.Cli.splitView`).
fn split_view(raw: &str) -> (&str, Option<&str>) {
    if raw.starts_with("blake3:") {
        let mut chars = raw.char_indices();
        let split_byte = chars.nth(COMMIT_TEXT_CHARS);
        if let Some((idx, ':')) = split_byte {
            return (&raw[..idx], Some(&raw[idx + 1..]));
        }
        return (raw, None);
    }

    match raw.split_once(':') {
        Some((head, sub)) => (head, Some(sub)),
        None => (raw, None),
    }
}

/// Parses a view `REF[:SUBDIR]` or `COMMIT[:SUBDIR]` (`Terrane.Cli.view?`).
///
/// A trailing `:` with an empty subdirectory is refused.
#[must_use]
pub fn parse_view(raw: &str) -> Option<View> {
    let (rev_part, sub_part) = split_view(raw);
    let rev = parse_rev(rev_part)?;
    let subdir = match sub_part {
        None => Vec::new(),
        Some(sub) => parse_tree_path(sub)?,
    };
    Some(View { rev, subdir })
}

/// Parses `bucket` or `bucket/prefix` for object-store URLs (`Terrane.Cli.bucket?`).
fn parse_bucket(rest: &str) -> Option<(String, String)> {
    let (bucket, under) = match rest.split_once('/') {
        Some((b, u)) => (b, u),
        None => (rest, ""),
    };
    let under_ok = under.is_empty() || {
        let parts: Vec<&str> = under.split('/').collect();
        clean_parts(&parts)
    };
    if valid_host(bucket) && under_ok {
        Some((bucket.to_owned(), under.to_owned()))
    } else {
        None
    }
}

/// Parses a store URL: `file:///abs/path`, `s3://bucket[/prefix]`,
/// `gs://bucket[/prefix]`, or `https://host[:port][/]` (`Terrane.Cli.storeUrl?`).
#[must_use]
pub fn parse_store_url(raw: &str) -> Option<StoreUrl> {
    if let Some(path) = raw.strip_prefix("file://") {
        let rest = path.strip_prefix('/')?;
        let parts: Vec<&str> = rest.split('/').collect();
        if clean_parts(&parts) {
            return Some(StoreUrl::File(path.to_owned()));
        }
        return None;
    }

    if let Some(rest) = raw.strip_prefix("s3://") {
        let (bucket, prefix) = parse_bucket(rest)?;
        return Some(StoreUrl::S3 { bucket, prefix });
    }

    if let Some(rest) = raw.strip_prefix("gs://") {
        let (bucket, prefix) = parse_bucket(rest)?;
        return Some(StoreUrl::Gs { bucket, prefix });
    }

    if let Some(rest) = raw.strip_prefix("https://") {
        let host = rest.strip_suffix('/').unwrap_or(rest);
        if valid_gateway_host(host) {
            return Some(StoreUrl::Gateway(host.to_owned()));
        }
        return None;
    }

    None
}

/// Parses a disclosure domain: `"public"` or a private domain passing
/// [`Domain::is_valid`] (`Terrane.Cli.domain?`).
#[must_use]
pub fn parse_domain(raw: &str) -> Option<Domain> {
    if raw == "public" {
        return Some(Domain::Public);
    }
    let domain = Domain::Private(raw.as_bytes().to_vec());
    if domain.is_valid() {
        Some(domain)
    } else {
        None
    }
}

/// Parses a snapshot freshness mode: `"monotonic"` or `"strict:<seconds>"`
/// with strictly positive `<seconds>` (`Terrane.Cli.freshness?`).
#[must_use]
pub fn parse_freshness(raw: &str) -> Option<FreshnessMode> {
    if raw == "monotonic" {
        return Some(FreshnessMode::Monotonic);
    }
    let secs = raw.strip_prefix("strict:")?;
    let n = parse_number(secs)?;
    if n > 0 {
        Some(FreshnessMode::Strict { max_age: n })
    } else {
        None
    }
}

fn parse_scoped_label_bytes(raw: &[u8]) -> Option<ScopedLabel> {
    let dot = raw.iter().position(|&b| b == b'.')?;
    let scope_bs = &raw[..dot];
    let rest = &raw[dot + 1..];
    let scope = match scope_bs {
        b"origin" => TrustScope::Origin,
        b"endorsed" => TrustScope::Endorsed,
        b"local" => TrustScope::LocalPolicy,
        _ => return None,
    };
    let eq = rest.iter().position(|&b| b == b'=')?;
    let kb = &rest[..eq];
    let vb = &rest[eq + 1..];
    if valid_utf8_name(kb) && !vb.is_empty() && valid_utf8(vb) && !vb.contains(&0x00) {
        Some(ScopedLabel::new(scope, kb.to_vec(), vb.to_vec()))
    } else {
        None
    }
}

fn parse_tier_flags(after_prio: &[u8]) -> (bool, bool, &[u8]) {
    if let Some(r1) = after_prio.strip_prefix(b"miss:") {
        if let Some(r2) = r1.strip_prefix(b"recall:") {
            (true, true, r2)
        } else {
            (true, false, r1)
        }
    } else if let Some(r1) = after_prio.strip_prefix(b"recall:") {
        if let Some(r2) = r1.strip_prefix(b"miss:") {
            (true, true, r2)
        } else {
            (false, true, r1)
        }
    } else {
        (false, false, after_prio)
    }
}

fn parse_tier_clause(body: &[u8]) -> Option<SelectorTier> {
    let colon = body.iter().position(|&b| b == b':')?;
    let prio_bs = &body[..colon];
    let after_prio = &body[colon + 1..];
    let prio_str = std::str::from_utf8(prio_bs).ok()?;
    let priority = parse_number(prio_str)?;
    let (allow_fallback_on_miss, allow_fallback_on_recall, reqs) = parse_tier_flags(after_prio);
    let required_labels = if reqs == b"*" {
        Vec::new()
    } else {
        let mut labels = Vec::new();
        for part in reqs.split(|&b| b == b',') {
            labels.push(parse_scoped_label_bytes(part)?);
        }
        labels
    };
    let mut name = b"tier-".to_vec();
    name.extend_from_slice(prio_bs);
    Some(SelectorTier {
        name,
        required_labels,
        priority,
        allow_fallback_on_miss,
        allow_fallback_on_recall,
    })
}

/// Parses a structured `--selector SPEC` / config selector string into a
/// canonical [`Selector`] (`Terrane.Cli.parseSelectorSpec`).
#[must_use]
pub fn parse_selector_spec(raw: &str) -> Option<Selector> {
    let bs = raw.as_bytes();
    if bs.is_empty() || bs.len() > MAX_SELECTOR_SPEC_BYTES || bs.contains(&0x00) || !valid_utf8(bs)
    {
        return None;
    }
    let mut tiers = Vec::new();
    let mut required_local = Vec::new();
    let mut freshness: Option<FreshnessMode> = None;

    for clause in bs.split(|&b| b == b';') {
        if clause.is_empty() {
            return None;
        }
        if let Some(body) = clause.strip_prefix(b"tier:") {
            tiers.push(parse_tier_clause(body)?);
        } else if let Some(body) = clause.strip_prefix(b"local:") {
            let eq = body.iter().position(|&b| b == b'=')?;
            let kb = &body[..eq];
            let vb = &body[eq + 1..];
            if valid_utf8_name(kb) && !vb.is_empty() && valid_utf8(vb) && !vb.contains(&0x00) {
                required_local.push(ScopedLabel::new(
                    TrustScope::LocalPolicy,
                    kb.to_vec(),
                    vb.to_vec(),
                ));
            } else {
                return None;
            }
        } else {
            let body = clause.strip_prefix(b"fresh:")?;
            if freshness.is_some() {
                return None;
            }
            let body_str = std::str::from_utf8(body).ok()?;
            freshness = Some(parse_freshness(body_str)?);
        }
    }

    if tiers.is_empty() {
        return None;
    }

    Some(Selector {
        tiers,
        required_local,
        freshness: freshness.unwrap_or(FreshnessMode::Monotonic),
        local_floor_seq: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls_paths_freshness_and_selectors() {
        assert!(is_absolute_path("/"));
        assert!(!is_non_root_absolute("/"));
        assert!(is_non_root_absolute("/var/cache/terrane"));
        assert!(dir_nested("/var/cache", "/var/cache/a"));
        assert!(!dir_nested("/var/cache", "/var/cache2"));
        assert_eq!(parse_freshness("monotonic"), Some(FreshnessMode::Monotonic));
        assert_eq!(
            parse_freshness("strict:60"),
            Some(FreshnessMode::Strict { max_age: 60 })
        );
        assert_eq!(parse_freshness("strict:0"), None);
        assert!(parse_selector_spec("tier:10:origin.env=prod;fresh:strict:60").is_some());
        assert!(parse_selector_spec("tier:10:miss:recall:*;local:zone=us").is_some());
        assert!(parse_selector_spec("fresh:monotonic").is_none());
        assert!(parse_store_url("https://gw.example:8443/").is_some());
        assert!(parse_store_url("https://gw.example:0/").is_none());
        assert!(parse_store_url("https://gw..example/").is_none());
        assert_eq!(
            parse_store_url("https://[::1]:8080/"),
            Some(StoreUrl::Gateway("[::1]:8080".to_owned()))
        );
        assert_eq!(
            parse_store_url("https://[2001:db8::1]"),
            Some(StoreUrl::Gateway("[2001:db8::1]".to_owned()))
        );
        assert!(parse_store_url("https://[::1]:0").is_none());
        assert!(parse_store_url("https://[::1]:70000").is_none());
        assert!(parse_store_url("https://[not-ipv6]:8080").is_none());
        assert!(parse_store_url("https://[::1]trailing").is_none());
    }
}
