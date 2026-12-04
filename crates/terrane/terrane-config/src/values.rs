//! Shared value types, parsers, and exit status classes used across
//! `Terrane.Cli`, `Terrane.Config`, and `Terrane.Procedure`.

use terrane_core::base::{Digest, valid_name, valid_utf8_name};
use terrane_core::ident::parse_digest;
use terrane_core::refs::RefName;
use terrane_format::domain::Domain;

/// Raw path components as byte vectors (`Terrane.Base.Path`).
pub type TreePath = Vec<Vec<u8>>;

/// Length of a canonical `blake3:<64 lowercase hex>` commit identifier in characters.
const COMMIT_TEXT_CHARS: usize = 71;

/// Maximum number of decimal digits accepted by [`parse_number`].
const MAX_NUMBER_DIGITS: usize = 18;

/// Maximum length in characters of a private disclosure domain name.
const MAX_DOMAIN_CHARS: usize = 63;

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
    if !bucket.is_empty() && bucket.chars().all(is_host_char) && under_ok {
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
        if !host.is_empty() && host.chars().all(|c| is_host_char(c) || c == ':') {
            return Some(StoreUrl::Gateway(host.to_owned()));
        }
        return None;
    }

    None
}

/// Parses a disclosure domain: `"public"` or a private domain name of 1 to 63
/// characters from `a-z`, `0-9`, `.`, `-` satisfying [`valid_utf8_name`]
/// (which excludes `.` and `..`) (`Terrane.Cli.domain?`).
#[must_use]
pub fn parse_domain(raw: &str) -> Option<Domain> {
    if raw == "public" {
        return Some(Domain::Public);
    }
    if raw.chars().count() <= MAX_DOMAIN_CHARS
        && raw.chars().all(is_host_char)
        && valid_utf8_name(raw.as_bytes())
    {
        Some(Domain::Private(raw.as_bytes().to_vec()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_parsers_match_lean_examples() {
        assert!(parse_view("heads/main:src/lib").is_some());
        assert!(parse_view("heads/main").is_some());
        assert!(parse_view("heads/main:").is_none());
        assert!(parse_view("heads/main:a/../b").is_none());
        assert!(parse_view("main").is_none());

        assert_eq!(
            parse_store_url("file:///var/lib/terrane"),
            Some(StoreUrl::File("/var/lib/terrane".to_owned()))
        );
        assert_eq!(parse_store_url("file://relative"), None);
        assert_eq!(parse_store_url("file:///"), None);
        assert_eq!(
            parse_store_url("s3://bucket/a/b"),
            Some(StoreUrl::S3 {
                bucket: "bucket".to_owned(),
                prefix: "a/b".to_owned(),
            })
        );
        assert_eq!(
            parse_store_url("gs://bucket"),
            Some(StoreUrl::Gs {
                bucket: "bucket".to_owned(),
                prefix: String::new(),
            })
        );
        assert_eq!(
            parse_store_url("https://store.example/"),
            Some(StoreUrl::Gateway("store.example".to_owned()))
        );
        assert_eq!(parse_store_url("http://store.example/"), None);

        assert_eq!(parse_domain("public"), Some(Domain::Public));
        assert_eq!(
            parse_domain("team.a-1"),
            Some(Domain::Private(b"team.a-1".to_vec()))
        );
        assert_eq!(parse_domain("."), None);
        assert_eq!(parse_domain(".."), None);
        assert!(is_absolute_path("/"));
        assert!(is_absolute_path("/var/cache/terrane"));
        assert!(!is_absolute_path("/var/../cache"));
        assert!(!is_absolute_path("relative/path"));
    }
}
