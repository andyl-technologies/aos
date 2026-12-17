//! Strict Nix binary-cache `.narinfo` parser, validator, fingerprinter, and
//! serving rewriter (`Terrane.Nix.Narinfo`).
//!
//! # Wire format
//!
//! ```text
//! StorePath: /nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1
//! URL: nar/1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0.nar
//! Compression: none
//! FileHash: sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0
//! FileSize: 226552
//! NarHash: sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0
//! NarSize: 226552
//! References: 7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1
//! Sig: cache.example.org-1:c2lnbmF0dXJl...
//! ```
//!
//! Every line ends with `\n` (`0x0A`) and splits at the first `:` (`0x3A`) into
//! either `Key: value` (including empty `Key: `) or `Key:` (empty value with no
//! trailing space). [`fingerprint`] sorts and deduplicates `References` to match
//! stock Nix's `ValidPathInfo::fingerprint`.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::base32;
use crate::store_path::StorePath;

/// Maximum accepted raw `.narinfo` byte length (`1 MiB`).
pub const MAX_NARINFO_BYTES: usize = 1024 * 1024;

/// One parsed `(key, value)` narinfo line (`Terrane.Nix.Narinfo.Line`).
pub type Line = (Vec<u8>, Vec<u8>);

/// Key `StorePath`.
pub const KEY_STORE_PATH: &[u8] = b"StorePath";

/// Key `URL`.
pub const KEY_URL: &[u8] = b"URL";

/// Key `Compression`.
pub const KEY_COMPRESSION: &[u8] = b"Compression";

/// Key `FileHash`.
pub const KEY_FILE_HASH: &[u8] = b"FileHash";

/// Key `FileSize`.
pub const KEY_FILE_SIZE: &[u8] = b"FileSize";

/// Key `NarHash`.
pub const KEY_NAR_HASH: &[u8] = b"NarHash";

/// Key `NarSize`.
pub const KEY_NAR_SIZE: &[u8] = b"NarSize";

/// Key `References`.
pub const KEY_REFERENCES: &[u8] = b"References";

/// Key `Sig` (the only key permitted to repeat).
pub const KEY_SIG: &[u8] = b"Sig";

/// Required prefix of a `NarHash` value (`sha256:`).
pub const HASH_PREFIX: &[u8] = b"sha256:";

/// Required keys in validation check order (`Terrane.Nix.Narinfo.required`).
pub const REQUIRED_KEYS: &[&[u8]] = &[
    KEY_STORE_PATH,
    KEY_URL,
    KEY_COMPRESSION,
    KEY_NAR_HASH,
    KEY_NAR_SIZE,
];

/// A parsed narinfo preserving both the raw uploaded text and parsed lines
/// (`Terrane.Nix.Narinfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Narinfo {
    /// Original raw narinfo bytes as uploaded.
    pub text: Vec<u8>,
    /// Parsed `(key, value)` lines in order.
    pub lines: Vec<Line>,
}

/// Validated facts extracted from an accepted narinfo
/// (`Terrane.Nix.Narinfo.Facts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The parsed store path.
    pub path: StorePath,
    /// The 52-character Nix base-32 SHA-256 digest of the uncompressed NAR.
    pub nar_hash: Vec<u8>,
    /// The uncompressed NAR length in bytes.
    pub nar_size: u64,
    /// The referenced store paths in the order written in `References`.
    pub references: Vec<StorePath>,
}

/// Reason an uploaded narinfo is refused (`Terrane.Nix.Narinfo.Problem`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Problem {
    /// Text was not a newline-terminated sequence of valid `Key: value` / `Key:` lines.
    #[error("malformed narinfo syntax")]
    Malformed,

    /// A key other than `Sig` appeared more than once.
    #[error("repeated narinfo key")]
    Repeated(Vec<u8>),

    /// One of the required keys (`StorePath`, `URL`, `Compression`, `NarHash`, `NarSize`) was absent.
    #[error("missing required narinfo key")]
    Missing(Vec<u8>),

    /// `StorePath` was not a valid store path under the cache's store directory.
    #[error("invalid StorePath field")]
    StorePath,

    /// `NarHash` was not `sha256:` followed by a canonical 52-char Nix base-32 SHA-256 digest.
    #[error("invalid NarHash field")]
    NarHash,

    /// `NarSize` was not a canonical unsigned decimal integer.
    #[error("invalid NarSize field")]
    NarSize,

    /// A whitespace-separated word in `References` was not a valid store path base name.
    #[error("invalid reference in References field")]
    Reference(Vec<u8>),
}

/// Returns whether `b` is a valid narinfo field key byte: visible ASCII
/// (`0x21..=0x7E`) excluding `:` (`0x3A`) (`Terrane.Nix.Narinfo.validKeyByte`).
#[must_use]
pub const fn valid_key_byte(b: u8) -> bool {
    0x21 <= b && b <= 0x7E && b != b':'
}

/// Returns whether `b` is allowed inside a narinfo field value: rejects NUL
/// (`0x00`), CR (`0x0D`), and LF (`0x0A`) (`Terrane.Nix.Narinfo.validValueByte`).
#[must_use]
pub const fn valid_value_byte(b: u8) -> bool {
    b != 0x00 && b != 0x0D && b != b'\n'
}

/// Splits one narinfo line (without trailing `\n`) at its first `:`
/// (`Terrane.Nix.Narinfo.splitField`).
///
/// Rejects empty keys, control/whitespace/non-ASCII bytes in keys, and
/// NUL/CR/LF bytes in values. Accepts both `Key: value` (including `Key: `)
/// and empty `Key:` with no trailing space.
#[must_use]
pub fn split_field(line: &[u8]) -> Option<Line> {
    let colon_pos = line.iter().position(|&b| b == b':')?;
    let key = &line[..colon_pos];
    if key.is_empty() || !key.iter().copied().all(valid_key_byte) {
        return None;
    }
    let rest = &line[colon_pos + 1..];

    let value = if rest.is_empty() {
        &[][..]
    } else if rest[0] == b' ' {
        &rest[1..]
    } else {
        return None;
    };

    if !value.iter().copied().all(valid_value_byte) {
        return None;
    }

    Some((key.to_vec(), value.to_vec()))
}

/// Parses raw narinfo bytes into a [`Narinfo`] (`Terrane.Nix.Narinfo.parse`).
///
/// Every line must terminate with `\n` (`0x0A`) and parse via [`split_field`].
#[must_use]
pub fn parse(text: &[u8]) -> Option<Narinfo> {
    if text.len() > MAX_NARINFO_BYTES {
        return None;
    }
    if text.is_empty() {
        return Some(Narinfo {
            text: Vec::new(),
            lines: Vec::new(),
        });
    }
    if text.last() != Some(&b'\n') {
        return None;
    }

    let mut lines = Vec::new();
    let mut start = 0;
    for (idx, &byte) in text.iter().enumerate() {
        if byte == b'\n' {
            let field = split_field(&text[start..idx])?;
            lines.push(field);
            start = idx + 1;
        }
    }

    Some(Narinfo {
        text: text.to_vec(),
        lines,
    })
}

/// Renders `(key, value)` lines into canonical `Key: value\n` narinfo bytes
/// (`Terrane.Nix.Narinfo.render`).
#[must_use]
pub fn render(lines: &[Line]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in lines {
        out.extend_from_slice(key);
        out.push(b':');
        out.push(b' ');
        out.extend_from_slice(value);
        out.push(b'\n');
    }
    out
}

/// Returns the value of the first line matching `key` (`Terrane.Nix.Narinfo.field`).
#[must_use]
pub fn field<'a>(key: &[u8], lines: &'a [Line]) -> Option<&'a [u8]> {
    lines
        .iter()
        .find(|(k, _)| k.as_slice() == key)
        .map(|(_, v)| v.as_slice())
}

/// Returns the values of every line matching `key`, in order
/// (`Terrane.Nix.Narinfo.values`).
#[must_use]
pub fn values(key: &[u8], lines: &[Line]) -> Vec<Vec<u8>> {
    lines
        .iter()
        .filter(|(k, _)| k.as_slice() == key)
        .map(|(_, v)| v.clone())
        .collect()
}

/// Parses a canonical unsigned decimal integer with no sign and no leading
/// zero unless the entire text is `"0"` (`Terrane.Nix.Narinfo.number`).
#[must_use]
pub fn parse_number(text: &[u8]) -> Option<u64> {
    if text.is_empty() || (text[0] == b'0' && text.len() != 1) {
        return None;
    }
    let mut total = 0u64;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(b - b'0');
        total = total.checked_mul(10)?.checked_add(digit)?;
    }
    Some(total)
}

/// Extracts the 52 Nix base-32 characters of a `NarHash` value if it is
/// `sha256:` followed by a canonical 32-byte Nix base-32 digest
/// (`Terrane.Nix.Narinfo.readNarHash`).
#[must_use]
pub fn read_nar_hash(value: &[u8]) -> Option<Vec<u8>> {
    let text = value.strip_prefix(HASH_PREFIX)?;
    base32::decode(32, text)?;
    Some(text.to_vec())
}

/// Splits a `References` value into space-separated (`0x20`) non-empty words
/// (`Terrane.Nix.Narinfo.wordsFrom`).
#[must_use]
pub fn split_words(value: &[u8]) -> Vec<&[u8]> {
    value
        .split(|&b| b == b' ')
        .filter(|word| !word.is_empty())
        .collect()
}

/// Validates parsed narinfo lines against `store_dir` in strict specification
/// order (`Terrane.Nix.Narinfo.check`).
///
/// # Errors
///
/// Returns the first [`Problem`] encountered: repeated non-`Sig` key, missing
/// required key, invalid `StorePath`, invalid `NarHash`, invalid `NarSize`, or
/// invalid `References` entry.
pub fn check(store_dir: &[u8], lines: &[Line]) -> Result<Facts, Problem> {
    // 1. Report the earliest non-`Sig` key that appears more than once in O(N log N).
    let mut first_seen: BTreeMap<&[u8], usize> = BTreeMap::new();
    let mut earliest_dup: Option<usize> = None;
    for (idx, (key, _)) in lines.iter().enumerate() {
        if key.as_slice() == KEY_SIG {
            continue;
        }
        if let Some(&first_idx) = first_seen.get(key.as_slice()) {
            earliest_dup = Some(earliest_dup.map_or(first_idx, |cur| cur.min(first_idx)));
        } else {
            first_seen.insert(key.as_slice(), idx);
        }
    }
    if let Some(dup_idx) = earliest_dup {
        return Err(Problem::Repeated(lines[dup_idx].0.clone()));
    }

    // 2. Check all required keys in specification order.
    for &req in REQUIRED_KEYS {
        if !first_seen.contains_key(req) {
            return Err(Problem::Missing(req.to_vec()));
        }
    }

    // 3. Validate StorePath, NarHash, NarSize, and References in order.
    let path = field(KEY_STORE_PATH, lines)
        .and_then(|val| StorePath::parse_full(store_dir, val))
        .ok_or(Problem::StorePath)?;

    let nar_hash = field(KEY_NAR_HASH, lines)
        .and_then(read_nar_hash)
        .ok_or(Problem::NarHash)?;

    let nar_size = field(KEY_NAR_SIZE, lines)
        .and_then(parse_number)
        .ok_or(Problem::NarSize)?;

    let refs_raw = field(KEY_REFERENCES, lines).unwrap_or(b"");
    let mut references = Vec::new();
    for word in split_words(refs_raw) {
        let ref_path = StorePath::parse(word).ok_or_else(|| Problem::Reference(word.to_vec()))?;
        references.push(ref_path);
    }

    Ok(Facts {
        path,
        nar_hash,
        nar_size,
        references,
    })
}

/// Parses and validates raw narinfo text (`Terrane.Nix.Narinfo.read`).
///
/// # Errors
///
/// Returns [`Problem::Malformed`] if [`parse`] fails, or the first validation
/// [`Problem`] reported by [`check`].
pub fn read(store_dir: &[u8], text: &[u8]) -> Result<(Narinfo, Facts), Problem> {
    let info = parse(text).ok_or(Problem::Malformed)?;
    let facts = check(store_dir, &info.lines)?;
    Ok((info, facts))
}

/// Computes the Nix signature fingerprint for valid narinfo lines
/// (`Terrane.Nix.Narinfo.fingerprint`):
///
/// ```text
/// 1;<store path>;<NarHash value>;<NarSize value>;<sorted deduplicated full reference paths, comma-separated>
/// ```
///
/// Sorts and deduplicates `facts.references` in ascending lexicographical byte
/// order to match stock Nix's `std::set<StorePath>` ordering.
#[must_use]
pub fn fingerprint(store_dir: &[u8], lines: &[Line]) -> Option<Vec<u8>> {
    let facts = check(store_dir, lines).ok()?;
    let nar_hash = field(KEY_NAR_HASH, lines).unwrap_or(b"");
    let nar_size = field(KEY_NAR_SIZE, lines).unwrap_or(b"");

    let sorted_refs: BTreeSet<Vec<u8>> =
        facts.references.iter().map(|r| r.full(store_dir)).collect();

    let mut out = Vec::new();
    out.extend_from_slice(b"1;");
    out.extend_from_slice(&facts.path.full(store_dir));
    out.push(b';');
    out.extend_from_slice(nar_hash);
    out.push(b';');
    out.extend_from_slice(nar_size);
    out.push(b';');

    for (idx, ref_path) in sorted_refs.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.extend_from_slice(ref_path);
    }

    Some(out)
}

/// Rewrites `URL`, `Compression`, `FileHash`, and `FileSize` lines for serving
/// uncompressed NARs while keeping every other line verbatim
/// (`Terrane.Nix.Narinfo.rewrite`).
#[must_use]
pub fn rewrite(lines: &[Line]) -> Vec<Line> {
    let nar_hash = field(KEY_NAR_HASH, lines).unwrap_or(b"");
    let nar_size = field(KEY_NAR_SIZE, lines).unwrap_or(b"");
    let bare_hash = if nar_hash.len() >= HASH_PREFIX.len() {
        &nar_hash[HASH_PREFIX.len()..]
    } else {
        b""
    };

    lines
        .iter()
        .map(|(key, val)| {
            if key.as_slice() == KEY_URL {
                let mut url = Vec::with_capacity(4 + bare_hash.len() + 4);
                url.extend_from_slice(b"nar/");
                url.extend_from_slice(bare_hash);
                url.extend_from_slice(b".nar");
                (key.clone(), url)
            } else if key.as_slice() == KEY_COMPRESSION {
                (key.clone(), b"none".to_vec())
            } else if key.as_slice() == KEY_FILE_HASH {
                (key.clone(), nar_hash.to_vec())
            } else if key.as_slice() == KEY_FILE_SIZE {
                (key.clone(), nar_size.to_vec())
            } else {
                (key.clone(), val.clone())
            }
        })
        .collect()
}

/// Returns the narinfo text served by the cache for a stored [`Narinfo`]
/// (`Terrane.Nix.Narinfo.serve`).
#[must_use]
pub fn serve(info: &Narinfo) -> Vec<u8> {
    render(&rewrite(&info.lines))
}

/// Rewrites `URL`, `Compression`, `FileHash`, and `FileSize` lines for serving
/// Zstandard-compressed NARs (`nar/<nar-hash>.nar.zst`) while keeping every
/// other line verbatim.
///
/// If `FileHash` or `FileSize` were absent from `lines`, inserts them right
/// after `Compression` so stock Nix clients can verify the compressed transfer.
#[must_use]
pub fn rewrite_zstd(lines: &[Line], file_hash_b32: &[u8], file_size: u64) -> Vec<Line> {
    let nar_hash = field(KEY_NAR_HASH, lines).unwrap_or(b"");
    let bare_hash = if nar_hash.len() >= HASH_PREFIX.len() {
        &nar_hash[HASH_PREFIX.len()..]
    } else {
        b""
    };

    let mut file_hash_val = Vec::with_capacity(HASH_PREFIX.len() + file_hash_b32.len());
    file_hash_val.extend_from_slice(HASH_PREFIX);
    file_hash_val.extend_from_slice(file_hash_b32);
    let file_size_val = file_size.to_string().into_bytes();

    let has_file_hash = lines.iter().any(|(k, _)| k.as_slice() == KEY_FILE_HASH);
    let has_file_size = lines.iter().any(|(k, _)| k.as_slice() == KEY_FILE_SIZE);

    let mut out = Vec::with_capacity(lines.len() + 2);
    for (key, val) in lines {
        if key.as_slice() == KEY_URL {
            let mut url = Vec::with_capacity(4 + bare_hash.len() + 8);
            url.extend_from_slice(b"nar/");
            url.extend_from_slice(bare_hash);
            url.extend_from_slice(b".nar.zst");
            out.push((key.clone(), url));
        } else if key.as_slice() == KEY_COMPRESSION {
            out.push((key.clone(), b"zstd".to_vec()));
            if !has_file_hash {
                out.push((KEY_FILE_HASH.to_vec(), file_hash_val.clone()));
            }
            if !has_file_size {
                out.push((KEY_FILE_SIZE.to_vec(), file_size_val.clone()));
            }
        } else if key.as_slice() == KEY_FILE_HASH {
            out.push((key.clone(), file_hash_val.clone()));
        } else if key.as_slice() == KEY_FILE_SIZE {
            out.push((key.clone(), file_size_val.clone()));
        } else {
            out.push((key.clone(), val.clone()));
        }
    }
    out
}

/// Returns the narinfo text served by the cache for a stored [`Narinfo`] with
/// `Compression: zstd`, `URL: nar/<nar-hash>.nar.zst`, `FileHash`, and
/// `FileSize`.
#[must_use]
pub fn serve_zstd(info: &Narinfo, file_hash_b32: &[u8], file_size: u64) -> Vec<u8> {
    render(&rewrite_zstd(&info.lines, file_hash_b32, file_size))
}

const fn base64_data_value(b: u8) -> Option<u8> {
    if b'A' <= b && b <= b'Z' {
        Some(b - b'A')
    } else if b'a' <= b && b <= b'z' {
        Some(b - b'a' + 26)
    } else if b'0' <= b && b <= b'9' {
        Some(b - b'0' + 52)
    } else if b == b'+' {
        Some(62)
    } else if b == b'/' {
        Some(63)
    } else {
        None
    }
}

/// Returns whether `bytes` is a non-empty canonical RFC 4648 §3.5 standard
/// base64 string (`Terrane.Nix.Narinfo.validBase64`).
#[must_use]
pub fn valid_base64(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let split = bytes.iter().position(|&b| b == b'=').unwrap_or(bytes.len());
    let (data, pad) = bytes.split_at(split);
    if data.is_empty()
        || !data.iter().all(|&b| base64_data_value(b).is_some())
        || pad.len() > 2
        || !pad.iter().all(|&b| b == b'=')
    {
        return false;
    }
    let Some(last_val) = data.last().copied().and_then(base64_data_value) else {
        return false;
    };
    match pad.len() {
        0 => true,
        1 => last_val.is_multiple_of(4),
        2 => last_val.is_multiple_of(16),
        _ => false,
    }
}

/// Returns whether a signature value is syntactically acceptable to append:
/// printable non-whitespace ASCII (`0x21..=0x7E`), non-empty key name before
/// the single `:`, and canonical RFC 4648 §3.5 base64 body after `:`
/// (`Terrane.Nix.Narinfo.validSignature`).
#[must_use]
pub fn valid_signature(signature: &[u8]) -> bool {
    if !signature.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return false;
    }
    let Some(colon_pos) = signature.iter().position(|&b| b == b':') else {
        return false;
    };
    let key_name = &signature[..colon_pos];
    let sig_body = &signature[colon_pos + 1..];
    !key_name.is_empty() && valid_base64(sig_body)
}

/// Appends one `Sig` line to `info`, keeping all prior bytes intact
/// (`Terrane.Nix.Narinfo.addSignature`).
#[must_use]
pub fn add_signature(info: &Narinfo, signature: &[u8]) -> Narinfo {
    let sig_line = (KEY_SIG.to_vec(), signature.to_vec());
    let mut text = info.text.clone();
    text.extend_from_slice(&render(std::slice::from_ref(&sig_line)));
    let mut lines = info.lines.clone();
    lines.push(sig_line);
    Narinfo { text, lines }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_path::DEFAULT_STORE_DIR;

    #[test]
    fn empty_value_and_sorted_dedup_fingerprint() {
        let text = concat!(
            "StorePath: /nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1\n",
            "URL: nar/old.nar.xz\n",
            "Compression: xz\n",
            "FileHash: sha256:0000000000000000000000000000000000000000000000000000\n",
            "FileSize: 10\n",
            "NarHash: sha256:0000000000000000000000000000000000000000000000000001\n",
            "NarSize: 42\n",
            "References: zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-b aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-a zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-b\n",
            "Deriver:\n",
        );
        let Ok((info, facts)) = read(DEFAULT_STORE_DIR, text.as_bytes()) else {
            panic!("valid narinfo");
        };
        assert_eq!(facts.nar_size, 42);
        assert_eq!(field(b"Deriver", &info.lines), Some(b"".as_slice()));

        let fp = fingerprint(DEFAULT_STORE_DIR, &info.lines);
        assert_eq!(
            fp,
            Some(
                b"1;/nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1;\
                  sha256:0000000000000000000000000000000000000000000000000001;42;\
                  /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-a,\
                  /nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-b"
                    .to_vec()
            )
        );
    }

    #[test]
    fn check_reports_earliest_repeated_key_and_parse_enforces_byte_cap() {
        // [A, B, B, A] must still report A (earliest repeated non-Sig key) in O(N log N).
        let lines = vec![
            (b"KeyA".to_vec(), b"1".to_vec()),
            (b"KeyB".to_vec(), b"2".to_vec()),
            (b"KeyB".to_vec(), b"3".to_vec()),
            (b"KeyA".to_vec(), b"4".to_vec()),
        ];
        assert_eq!(
            check(DEFAULT_STORE_DIR, &lines),
            Err(Problem::Repeated(b"KeyA".to_vec()))
        );

        // Large narinfo line lists must validate without quadratic blowup.
        let mut many_lines: Vec<Line> = (0..10_000)
            .map(|i| (format!("Extra{i}").into_bytes(), b"v".to_vec()))
            .collect();
        many_lines.push((
            KEY_STORE_PATH.to_vec(),
            b"/nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1".to_vec(),
        ));
        many_lines.push((KEY_URL.to_vec(), b"nar/x.nar".to_vec()));
        many_lines.push((KEY_COMPRESSION.to_vec(), b"none".to_vec()));
        many_lines.push((
            KEY_NAR_HASH.to_vec(),
            b"sha256:0000000000000000000000000000000000000000000000000001".to_vec(),
        ));
        many_lines.push((KEY_NAR_SIZE.to_vec(), b"1".to_vec()));
        assert!(check(DEFAULT_STORE_DIR, &many_lines).is_ok());

        // Oversized raw narinfo text exceeding MAX_NARINFO_BYTES is rejected.
        let mut oversized = vec![b'a'; MAX_NARINFO_BYTES + 1];
        oversized[0] = b'K';
        oversized[1] = b':';
        oversized[2] = b' ';
        let last = oversized.len() - 1;
        oversized[last] = b'\n';
        assert_eq!(parse(&oversized), None);
    }

    #[test]
    fn serve_zstd_rewrites_url_compression_and_inserts_missing_file_fields() {
        let text = concat!(
            "StorePath: /nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1\n",
            "URL: nar/old.nar.xz\n",
            "Compression: xz\n",
            "NarHash: sha256:0000000000000000000000000000000000000000000000000001\n",
            "NarSize: 4200\n",
            "References:\n",
        );
        let Ok((info, _)) = read(DEFAULT_STORE_DIR, text.as_bytes()) else {
            panic!("valid narinfo");
        };
        let zst_hash = b"0000000000000000000000000000000000000000000000000009";
        let served = String::from_utf8(serve_zstd(&info, zst_hash, 1024))
            .unwrap_or_else(|e| panic!("utf8: {e}"));
        assert!(
            served.contains(
                "URL: nar/0000000000000000000000000000000000000000000000000001.nar.zst\n"
            ),
            "{served}"
        );
        assert!(served.contains("Compression: zstd\n"), "{served}");
        assert!(
            served.contains(
                "FileHash: sha256:0000000000000000000000000000000000000000000000000009\n"
            ),
            "{served}"
        );
        assert!(served.contains("FileSize: 1024\n"), "{served}");

        // Pure `serve` must remain Compression: none for pr9_vectors conformance.
        let plain = String::from_utf8(serve(&info)).unwrap_or_else(|e| panic!("utf8: {e}"));
        assert!(plain.contains("Compression: none\n"), "{plain}");
        assert!(
            plain.contains("URL: nar/0000000000000000000000000000000000000000000000000001.nar\n"),
            "{plain}"
        );
    }
}
