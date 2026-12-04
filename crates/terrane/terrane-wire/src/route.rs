//! HTTP routes, strict percent-encoding, conditional headers, and byte ranges
//! (`Terrane.Wire`).
//!
//! Routes are parsed from the raw request target (path and query as sent,
//! before any URL normalization): the path is split at `/` first, each
//! component is percent-decoded second, and any decoded component containing
//! `/` (`%2F`) is refused.

use terrane_authz::{AuthzRequest, Verb};
use terrane_core::base::{Digest, valid_utf8_name};
use terrane_core::ident::{format_digest, parse_digest};
use terrane_core::refs::{RefName, RefSpace};
use terrane_format::domain::Domain;

/// Length of a canonical digest text (`blake3:` + 64 hex digits).
pub const ID_TEXT_LENGTH: usize = 71;

/// HTTP methods recognized by the Terrane wire protocol (`Terrane.Wire.Method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `GET`
    Get,
    /// `PUT`
    Put,
    /// `POST`
    Post,
}

impl Method {
    /// Returns the ASCII method name (`Terrane.Wire.Method.text`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Post => "POST",
        }
    }

    /// Returns the ASCII method bytes.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    /// Parses an exact uppercase HTTP method (`Terrane.Wire.Method.parse`).
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"GET" => Some(Self::Get),
            b"PUT" => Some(Self::Put),
            b"POST" => Some(Self::Post),
            _ => None,
        }
    }
}

/// Top-level resource collection under `/v1/<domain>/` (`Terrane.Wire.Collection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Collection {
    /// `has`
    Has,
    /// `presign`
    Presign,
    /// `packs`
    Packs,
    /// `refs`
    Refs,
    /// `logs`
    Logs,
}

impl Collection {
    /// Returns the ASCII path component for this collection.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Has => b"has",
            Self::Presign => b"presign",
            Self::Packs => b"packs",
            Self::Refs => b"refs",
            Self::Logs => b"logs",
        }
    }

    /// Parses a collection path component.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"has" => Some(Self::Has),
            b"presign" => Some(Self::Presign),
            b"packs" => Some(Self::Packs),
            b"refs" => Some(Self::Refs),
            b"logs" => Some(Self::Logs),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Strict percent-encoding (`Terrane.Wire.pctEncode` / `pctDecode` / `component`)
// ---------------------------------------------------------------------------

const fn is_literal(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':')
}

const fn hex_lower(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + (nibble - 10),
    }
}

const fn hex_value_any(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-encodes one path/query component using lowercase hex
/// (`Terrane.Wire.pctEncode`), leaving `[A-Za-z0-9._~:-]` literal.
#[must_use]
pub fn pct_encode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if is_literal(b) {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(hex_lower(b >> 4));
            out.push(hex_lower(b & 0x0F));
        }
    }
    out
}

/// Percent-decodes `bytes`, accepting either uppercase or lowercase hex digits
/// and refusing malformed `%` escapes (`Terrane.Wire.pctDecode`).
#[must_use]
pub fn pct_decode(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'%' {
            let high = hex_value_any(*bytes.get(idx + 1)?)?;
            let low = hex_value_any(*bytes.get(idx + 2)?)?;
            out.push((high << 4) | low);
            idx += 3;
        } else {
            out.push(b);
            idx += 1;
        }
    }
    Some(out)
}

/// Percent-decodes a single path component and refuses any result containing `/`
/// (`Terrane.Wire.component`).
#[must_use]
pub fn decode_component(text: &[u8]) -> Option<Vec<u8>> {
    let decoded = pct_decode(text)?;
    if decoded.contains(&b'/') {
        None
    } else {
        Some(decoded)
    }
}

/// Renders decoded path components into `/<c1>/<c2>/...` (`Terrane.Wire.renderPath`).
#[must_use]
pub fn render_path<C: AsRef<[u8]>>(components: &[C]) -> Vec<u8> {
    let mut out = vec![b'/'];
    for (idx, comp) in components.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(&pct_encode(comp.as_ref()));
    }
    out
}

/// Splits a raw path on `/` first and strictly percent-decodes each component
/// second (`Terrane.Wire.parsePath`). Refuses paths not starting with `/`.
#[must_use]
pub fn parse_path(path: &[u8]) -> Option<Vec<Vec<u8>>> {
    let rest = path.strip_prefix(b"/")?;
    let mut out = Vec::new();
    for raw_part in rest.split(|&b| b == b'/') {
        out.push(decode_component(raw_part)?);
    }
    Some(out)
}

/// Cuts a raw request target (`path` or `path?query`) at its first `?` without
/// any URL normalization.
#[must_use]
pub fn cut_target(target: &[u8]) -> (&[u8], &[u8]) {
    match target.iter().position(|&b| b == b'?') {
        Some(pos) => (&target[..pos], &target[pos + 1..]),
        None => (target, b""),
    }
}

// ---------------------------------------------------------------------------
// Canonical decimal integers and ETags (`Terrane.Wire.parseDecimal` / `parseEtag`)
// ---------------------------------------------------------------------------

/// Parses a canonical unsigned decimal integer with no leading zeros (except `"0"`)
/// and no `u64` overflow (`Terrane.Wire.parseDecimal`).
#[must_use]
pub fn parse_decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    if text.len() > 1 && text[0] == b'0' {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(b - b'0');
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

/// Formats a ref sequence number as an HTTP entity tag `"<seq>"`
/// (`Terrane.Wire.etag`).
#[must_use]
pub fn format_etag(seq: u64) -> Vec<u8> {
    format!("\"{seq}\"").into_bytes()
}

/// Strictly parses a strong decimal entity tag `"<seq>"` with zero integer
/// underflow on short inputs (`Terrane.Wire.parseEtag`).
#[must_use]
pub fn parse_etag(text: &[u8]) -> Option<u64> {
    if text.len() < 3 || text.first() != Some(&b'"') || text.last() != Some(&b'"') {
        return None;
    }
    parse_decimal(&text[1..text.len() - 1])
}

// ---------------------------------------------------------------------------
// Conditions and byte ranges
// ---------------------------------------------------------------------------

/// Conditional request header value (`Terrane.Wire.Condition` + `If-None-Match` for GET).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    /// `If-None-Match: *` (create a new ref when no record exists).
    IfNoneMatchStar,
    /// `If-Match: "<seq>"` (swap an existing ref record with matching `seq`).
    IfMatch(u64),
    /// `If-None-Match: "<seq>"` (conditional ref GET returning `304 Not Modified`).
    IfNoneMatch(u64),
}

impl Condition {
    /// Parses the conditional headers of a ref PUT (`Terrane.Wire.Condition.parse`).
    ///
    /// Requires **exactly one** of `If-Match: "<seq>"` or `If-None-Match: *`.
    #[must_use]
    pub fn parse_ref_put(if_match: Option<&[u8]>, if_none_match: Option<&[u8]>) -> Option<Self> {
        match (if_match, if_none_match) {
            (None, Some(b"*")) => Some(Self::IfNoneMatchStar),
            (Some(value), None) => parse_etag(value).map(Self::IfMatch),
            _ => None,
        }
    }

    /// Parses an `If-None-Match` header value (`*` or `"<seq>"`).
    #[must_use]
    pub fn parse_if_none_match(value: &[u8]) -> Option<Self> {
        if value == b"*" {
            Some(Self::IfNoneMatchStar)
        } else {
            parse_etag(value).map(Self::IfNoneMatch)
        }
    }

    /// Returns the `If-Match` header bytes for this condition, if applicable.
    #[must_use]
    pub fn if_match_header(self) -> Option<Vec<u8>> {
        match self {
            Self::IfMatch(seq) => Some(format_etag(seq)),
            Self::IfNoneMatchStar | Self::IfNoneMatch(_) => None,
        }
    }

    /// Returns the `If-None-Match` header bytes for this condition, if applicable.
    #[must_use]
    pub fn if_none_match_header(self) -> Option<Vec<u8>> {
        match self {
            Self::IfNoneMatchStar => Some(b"*".to_vec()),
            Self::IfNoneMatch(seq) => Some(format_etag(seq)),
            Self::IfMatch(_) => None,
        }
    }
}

/// Inclusive-start byte range (`offset`, `length`) requested on a pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// Zero-based starting byte offset.
    pub offset: u64,
    /// Number of bytes requested.
    pub length: u64,
}

impl ByteRange {
    /// Parses a single HTTP `Range: bytes=<start>-<end>` header into `(offset, length)`.
    ///
    /// Rejects multi-range, open-ended, suffix, or inverted (`end < start`) ranges.
    #[must_use]
    pub fn parse_http_header(value: &[u8]) -> Option<Self> {
        let rest = value.strip_prefix(b"bytes=")?;
        let dash = rest.iter().position(|&b| b == b'-')?;
        let start = parse_decimal(&rest[..dash])?;
        let end = parse_decimal(&rest[dash + 1..])?;
        if end < start {
            return None;
        }
        let length = (end - start).checked_add(1)?;
        Some(Self {
            offset: start,
            length,
        })
    }
}

// ---------------------------------------------------------------------------
// Routes (`Terrane.Wire.Route`)
// ---------------------------------------------------------------------------

/// Converts a [`RefName`] into its component path (`[space, ...path]`)
/// (`Terrane.Wire.refPath`).
#[must_use]
pub fn ref_path(name: &RefName) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + name.path().len());
    out.push(name.space().as_str().as_bytes().to_vec());
    for comp in name.path() {
        out.push(comp.as_str().as_bytes().to_vec());
    }
    out
}

/// Returns the authorization verb required to write a ref in `space`
/// (`Terrane.Wire.writeVerb`).
#[must_use]
pub const fn write_verb(space: RefSpace) -> Verb {
    match space {
        RefSpace::Tags => Verb::Tag,
        RefSpace::Heads | RefSpace::Jobs => Verb::Commit,
    }
}

/// Complete set of 10 HTTP routes served by the Terrane gateway (`Terrane.Wire.Route`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `GET /v1/store`
    Store,
    /// `POST /v1/<domain>/has`
    Has(Domain),
    /// `GET /v1/<domain>/packs/<id>`
    PackGet(Domain, Digest),
    /// `PUT /v1/<domain>/packs/<id>`
    PackPut(Domain, Digest),
    /// `GET /v1/<domain>/packs/<id>.idx`
    Index(Domain, Digest),
    /// `GET /v1/<domain>/refs/<name>`
    RefGet(Domain, RefName),
    /// `PUT /v1/<domain>/refs/<name>`
    RefPut(Domain, RefName),
    /// `GET /v1/<domain>/refs?prefix=<prefix>`
    RefList(Domain, Vec<Vec<u8>>),
    /// `GET /v1/<domain>/logs/<name>?from=<start>`
    Log(Domain, RefName, u64),
    /// `POST /v1/<domain>/presign`
    Presign(Domain),
}

impl Route {
    /// Returns whether every domain and listing prefix in this route is valid
    /// (`Terrane.Wire.Route.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        match self {
            Self::Store => true,
            Self::Has(d)
            | Self::Presign(d)
            | Self::PackGet(d, _)
            | Self::PackPut(d, _)
            | Self::Index(d, _)
            | Self::RefGet(d, _)
            | Self::RefPut(d, _)
            | Self::Log(d, _, _) => d.is_valid(),
            Self::RefList(d, pre) => d.is_valid() && pre.iter().all(|c| valid_utf8_name(c)),
        }
    }

    /// Returns the HTTP method of this route (`Terrane.Wire.Route.method`).
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::Store
            | Self::PackGet(_, _)
            | Self::Index(_, _)
            | Self::RefGet(_, _)
            | Self::RefList(_, _)
            | Self::Log(_, _, _) => Method::Get,
            Self::PackPut(_, _) | Self::RefPut(_, _) => Method::Put,
            Self::Has(_) | Self::Presign(_) => Method::Post,
        }
    }

    /// Returns the disclosure domain targeted by this route, or `None` for `/v1/store`
    /// (`Terrane.Wire.Route.domain`).
    #[must_use]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Store => None,
            Self::Has(d)
            | Self::Presign(d)
            | Self::PackGet(d, _)
            | Self::PackPut(d, _)
            | Self::Index(d, _)
            | Self::RefGet(d, _)
            | Self::RefPut(d, _)
            | Self::RefList(d, _)
            | Self::Log(d, _, _) => Some(d),
        }
    }

    /// Returns the decoded path components of this route (`Terrane.Wire.Route.components`).
    #[must_use]
    pub fn components(&self) -> Vec<Vec<u8>> {
        let mut out = vec![b"v1".to_vec()];
        match self {
            Self::Store => out.push(b"store".to_vec()),
            Self::Has(d) => {
                out.extend(d.parts());
                out.push(Collection::Has.as_bytes().to_vec());
            }
            Self::Presign(d) => {
                out.extend(d.parts());
                out.push(Collection::Presign.as_bytes().to_vec());
            }
            Self::PackGet(d, id) | Self::PackPut(d, id) => {
                out.extend(d.parts());
                out.push(Collection::Packs.as_bytes().to_vec());
                out.push(format_digest(id).into_bytes());
            }
            Self::Index(d, id) => {
                out.extend(d.parts());
                out.push(Collection::Packs.as_bytes().to_vec());
                let mut text = format_digest(id).into_bytes();
                text.extend_from_slice(b".idx");
                out.push(text);
            }
            Self::RefGet(d, name) | Self::RefPut(d, name) => {
                out.extend(d.parts());
                out.push(Collection::Refs.as_bytes().to_vec());
                out.extend(ref_path(name));
            }
            Self::RefList(d, _) => {
                out.extend(d.parts());
                out.push(Collection::Refs.as_bytes().to_vec());
            }
            Self::Log(d, name, _) => {
                out.extend(d.parts());
                out.push(Collection::Logs.as_bytes().to_vec());
                out.extend(ref_path(name));
            }
        }
        out
    }

    /// Renders the canonical path portion of this route (`Terrane.Wire.Route.path`).
    #[must_use]
    pub fn path(&self) -> Vec<u8> {
        render_path(&self.components())
    }

    /// Renders the canonical query string (without leading `?`), empty when none
    /// (`Terrane.Wire.Route.query`).
    #[must_use]
    pub fn query(&self) -> Vec<u8> {
        match self {
            Self::RefList(_, pre) => {
                let mut out = b"prefix=".to_vec();
                for (idx, comp) in pre.iter().enumerate() {
                    if idx > 0 {
                        out.push(b'/');
                    }
                    out.extend_from_slice(&pct_encode(comp));
                }
                out
            }
            Self::Log(_, _, start) => format!("from={start}").into_bytes(),
            _ => Vec::new(),
        }
    }

    /// Renders the canonical raw request target (`path` plus optional `?query`).
    #[must_use]
    pub fn render_target(&self) -> Vec<u8> {
        let mut out = self.path();
        let query = self.query();
        if !query.is_empty() {
            out.push(b'?');
            out.extend_from_slice(&query);
        }
        out
    }

    /// Parses a route from method, raw path, and raw query (`Terrane.Wire.parse`).
    #[must_use]
    pub fn parse(method: Method, path: &[u8], query: &[u8]) -> Option<Self> {
        let components = parse_path(path)?;
        parse_route_components(method, query, &components)
    }

    /// Parses a route from method and raw request target (`path` or `path?query`).
    #[must_use]
    pub fn parse_target(method: Method, target: &[u8]) -> Option<Self> {
        let (path, query) = cut_target(target);
        Self::parse(method, path, query)
    }

    /// Returns the authorization request required by this route, or `None` for
    /// `GET /v1/store` (`Terrane.Wire.Route.required`).
    #[must_use]
    pub fn required(&self) -> Option<AuthzRequest> {
        match self {
            Self::Store => None,
            Self::Has(d)
            | Self::Presign(d)
            | Self::PackGet(d, _)
            | Self::Index(d, _)
            | Self::RefList(d, _) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: None,
                verb: Verb::Read,
            }),
            Self::PackPut(d, _) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: None,
                verb: Verb::Commit,
            }),
            Self::RefGet(d, name) | Self::Log(d, name, _) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: Some(ref_path(name)),
                verb: Verb::Read,
            }),
            Self::RefPut(d, name) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: Some(ref_path(name)),
                verb: write_verb(name.space()),
            }),
        }
    }
}

fn parse_domain_prefix(parts: &[Vec<u8>]) -> Option<(Domain, &[Vec<u8>])> {
    let (first, rest) = parts.split_first()?;
    if first == b"public" {
        Some((Domain::Public, rest))
    } else if first == b"private" {
        let (name, tail) = rest.split_first()?;
        let domain = Domain::Private(name.clone());
        if domain.is_valid() {
            Some((domain, tail))
        } else {
            None
        }
    } else {
        None
    }
}

fn parse_prefix_query(query: &[u8]) -> Option<Vec<Vec<u8>>> {
    let rest = query.strip_prefix(b"prefix=")?;
    let mut parts = Vec::new();
    for raw in rest.split(|&b| b == b'/') {
        parts.push(decode_component(raw)?);
    }
    if parts.len() == 1 && parts[0].is_empty() {
        return Some(Vec::new());
    }
    if parts.iter().all(|c| valid_utf8_name(c)) {
        Some(parts)
    } else {
        None
    }
}

fn parse_start_query(query: &[u8]) -> Option<u64> {
    let rest = query.strip_prefix(b"from=")?;
    parse_decimal(rest)
}

fn parse_digest_bytes(bytes: &[u8]) -> Option<Digest> {
    let text = std::str::from_utf8(bytes).ok()?;
    parse_digest(text).ok()
}

fn join_slash(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

fn parse_pack_route(method: Method, domain: Domain, last: &[u8]) -> Option<Route> {
    if last.len() >= ID_TEXT_LENGTH && &last[ID_TEXT_LENGTH..] == b".idx" {
        if method == Method::Get {
            let id = parse_digest_bytes(&last[..ID_TEXT_LENGTH])?;
            Some(Route::Index(domain, id))
        } else {
            None
        }
    } else {
        let id = parse_digest_bytes(last)?;
        match method {
            Method::Get => Some(Route::PackGet(domain, id)),
            Method::Put => Some(Route::PackPut(domain, id)),
            Method::Post => None,
        }
    }
}

fn parse_route_components(method: Method, query: &[u8], components: &[Vec<u8>]) -> Option<Route> {
    let (version, rest) = components.split_first()?;
    if version != b"v1" {
        return None;
    }
    if rest.len() == 1 && rest[0] == b"store" {
        return if method == Method::Get && query.is_empty() {
            Some(Route::Store)
        } else {
            None
        };
    }

    let (domain, after_domain) = parse_domain_prefix(rest)?;
    let (collection_bytes, tail) = after_domain.split_first()?;
    let collection = Collection::parse(collection_bytes)?;

    match collection {
        Collection::Has => {
            if method == Method::Post && tail.is_empty() && query.is_empty() {
                Some(Route::Has(domain))
            } else {
                None
            }
        }
        Collection::Presign => {
            if method == Method::Post && tail.is_empty() && query.is_empty() {
                Some(Route::Presign(domain))
            } else {
                None
            }
        }
        Collection::Packs => {
            if tail.len() == 1 && query.is_empty() {
                parse_pack_route(method, domain, &tail[0])
            } else {
                None
            }
        }
        Collection::Refs => {
            if tail.is_empty() {
                if method == Method::Get {
                    let prefix = parse_prefix_query(query)?;
                    Some(Route::RefList(domain, prefix))
                } else {
                    None
                }
            } else {
                let name = RefName::parse_bytes(&join_slash(tail)).ok()?;
                match method {
                    Method::Get if query.is_empty() => Some(Route::RefGet(domain, name)),
                    Method::Put if query.is_empty() => Some(Route::RefPut(domain, name)),
                    _ => None,
                }
            }
        }
        Collection::Logs => {
            if method != Method::Get {
                return None;
            }
            let name = RefName::parse_bytes(&join_slash(tail)).ok()?;
            let start = parse_start_query(query)?;
            Some(Route::Log(domain, name, start))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_and_percent_decoding_edge_cases() {
        // Short inputs must never underflow.
        assert_eq!(parse_etag(b""), None);
        assert_eq!(parse_etag(b"\""), None);
        assert_eq!(parse_etag(b"\"\""), None);
        assert_eq!(parse_etag(b"\"01\""), None);
        assert_eq!(parse_etag(b"W/\"1\""), None);
        assert_eq!(parse_etag(b"\"0\""), Some(0));
        assert_eq!(parse_etag(b"\"42\""), Some(42));
        assert_eq!(parse_etag(&format_etag(u64::MAX)), Some(u64::MAX));

        // Encoded slash is refused.
        assert_eq!(
            Route::parse_target(Method::Get, b"/v1/public/refs/heads/a%2Fb"),
            None
        );
        // Encoded space and dot are decoded and re-rendered canonically.
        let Some(route) =
            Route::parse_target(Method::Get, b"/v1/public/refs/heads/release%20notes/v1%2E0")
        else {
            panic!("expected valid route");
        };
        assert_eq!(
            route.render_target(),
            b"/v1/public/refs/heads/release%20notes/v1.0"
        );
    }
}
