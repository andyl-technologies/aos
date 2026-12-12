//! Unified 15-route HTTP grammar, strict percent-encoding, create-if-absent
//! conditions, and byte ranges (`Terrane.Wire`).
//!
//! Routes are parsed from the raw request target (path and query as sent,
//! before any URL normalization): the path is split at `/` first, each
//! component is percent-decoded second, and any decoded component containing
//! `/` (`%2F`) is refused.

use terrane_authz::{
    AuthzRequest, CATALOG_SPACE, REFS_SPACE, Verb, catalog_read_path, wal_ref_path,
};
use terrane_core::base::Digest;
use terrane_core::ident::{format_digest, parse_digest};
use terrane_format::domain::Domain;
use terrane_format::keys::{valid_catalog_namespace, valid_writer_name};

/// Length of a canonical digest text (`blake3:` + 64 hex digits).
pub const ID_TEXT_LENGTH: usize = 71;

/// Query string literal for multi-variant `GET /v1/<domain>/catalog/<ns>/<key>?all=1`.
pub const ALL_VARIANTS_QUERY: &[u8] = b"all=1";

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
    /// `wal`
    Wal,
    /// `catalog`
    Catalog,
    /// `provenance`
    Provenance,
}

impl Collection {
    /// Returns the ASCII path component for this collection.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Has => b"has",
            Self::Presign => b"presign",
            Self::Packs => b"packs",
            Self::Wal => b"wal",
            Self::Catalog => b"catalog",
            Self::Provenance => b"provenance",
        }
    }

    /// Parses a collection path component.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"has" => Some(Self::Has),
            b"presign" => Some(Self::Presign),
            b"packs" => Some(Self::Packs),
            b"wal" => Some(Self::Wal),
            b"catalog" => Some(Self::Catalog),
            b"provenance" => Some(Self::Provenance),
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

// ---------------------------------------------------------------------------
// Conditions, catalog keys, and byte ranges
// ---------------------------------------------------------------------------

/// Create-if-absent precondition header (`If-None-Match: *`) for WAL appends
/// (`Terrane.Wire.Condition`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    /// `If-None-Match: *` (create a new WAL segment only when absent).
    Create,
}

impl Condition {
    /// Parses the `If-None-Match` header for a WAL append (`Terrane.Wire.Condition.parse`).
    #[must_use]
    pub fn parse(if_none_match: Option<&[u8]>) -> Option<Self> {
        match if_none_match {
            Some(b"*") => Some(Self::Create),
            _ => None,
        }
    }

    /// Returns the canonical `If-None-Match` header value bytes (`*`).
    #[must_use]
    pub const fn header_bytes(self) -> &'static [u8] {
        match self {
            Self::Create => b"*",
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
    /// Parses a single HTTP `Range: bytes=<start>-<end>` header into `(offset, length)`
    /// (`Terrane.Wire.parseRange`).
    ///
    /// Rejects multi-range, open-ended, suffix, inverted (`end < start`), and
    /// `u64`-overflowing (`end == u64::MAX`) ranges.
    #[must_use]
    pub fn parse_http_header(value: &[u8]) -> Option<Self> {
        let rest = value.strip_prefix(b"bytes=")?;
        let dash = rest.iter().position(|&b| b == b'-')?;
        let start = parse_decimal(&rest[..dash])?;
        let end = parse_decimal(&rest[dash + 1..])?;
        if end < start || end == u64::MAX {
            return None;
        }
        let length = (end - start).checked_add(1)?;
        Some(Self {
            offset: start,
            length,
        })
    }
}

/// Returns whether a catalog point-lookup key is wire-valid (`Terrane.Wire.validCatalogKey`):
/// non-empty, free of `0x00` bytes, and free of empty `/`-separated segments.
#[must_use]
pub fn valid_catalog_key(key: &[u8]) -> bool {
    !key.is_empty() && !key.contains(&0x00) && key.split(|&b| b == b'/').all(|seg| !seg.is_empty())
}

// ---------------------------------------------------------------------------
// Unified 15-route surface (`Terrane.Wire.Route`)
// ---------------------------------------------------------------------------

/// Complete unified set of 15 HTTP routes served by the Terrane gateway
/// (`Terrane.Wire.Route`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// 1. `GET /v1/store`
    Store,
    /// 2. `POST /v1/<domain>/has`
    Has(Domain),
    /// 3. `GET /v1/<domain>/packs/<id>`
    PackGet(Domain, Digest),
    /// 4. `PUT /v1/<domain>/packs/<id>`
    PackPut(Domain, Digest),
    /// 5. `GET /v1/<domain>/packs/<id>.idx`
    Index(Domain, Digest),
    /// 6. `POST /v1/<domain>/presign`
    Presign(Domain),
    /// 7. `GET /v1/<domain>/wal/<writer>`
    WalHead(Domain, Vec<u8>),
    /// 8. `POST /v1/<domain>/wal/<writer>`
    WalAppend(Domain, Vec<u8>),
    /// 9. `PUT /v1/<domain>/wal/<writer>/packs/<id>`
    WalPackPut(Domain, Vec<u8>, Digest),
    /// 10. `GET /v1/<domain>/catalog/<ns>/<key>[?all=1]`
    CatalogGet {
        /// Target disclosure domain.
        domain: Domain,
        /// Validated catalog namespace (excluding `_manifest`).
        ns: Vec<u8>,
        /// Slash-segmented non-empty key free of NUL bytes.
        key: Vec<u8>,
        /// When `true` (`?all=1`), return all tier-admitted non-recalled variants.
        all_variants: bool,
    },
    /// 11. `GET /v1/<domain>/catalog/<ns>?prefix=<pre>&n=<limit>[&after=<after>]`
    CatalogScan {
        /// Target disclosure domain.
        domain: Domain,
        /// Validated catalog namespace.
        ns: Vec<u8>,
        /// Raw byte prefix to scan.
        prefix: Vec<u8>,
        /// Maximum rows to return (`> 0`).
        limit: u64,
        /// Optional exclusive keyset cursor from the previous page.
        after: Option<Vec<u8>>,
    },
    /// 12. `GET /v1/<domain>/catalog/_manifest`
    CatalogManifest(Domain),
    /// 13. `POST /v1/<domain>/provenance/endorse`
    Endorse(Domain),
    /// 14. `POST /v1/<domain>/provenance/recall`
    Recall(Domain),
    /// 15. `POST /v1/provenance/recall`
    GlobalRecall,
}

impl Route {
    /// Returns whether every domain, writer name, namespace, key, and limit in
    /// this route is valid (`Terrane.Wire.Route.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        match self {
            Self::Store | Self::GlobalRecall => true,
            Self::Has(d)
            | Self::Presign(d)
            | Self::PackGet(d, _)
            | Self::PackPut(d, _)
            | Self::Index(d, _)
            | Self::CatalogManifest(d)
            | Self::Endorse(d)
            | Self::Recall(d) => d.is_valid(),
            Self::WalHead(d, w) | Self::WalAppend(d, w) | Self::WalPackPut(d, w, _) => {
                d.is_valid() && valid_writer_name(w)
            }
            Self::CatalogGet {
                domain, ns, key, ..
            } => {
                domain.is_valid()
                    && valid_catalog_namespace(ns)
                    && valid_catalog_key(key)
                    && catalog_read_path(ns, key).is_some()
            }
            Self::CatalogScan {
                domain, ns, limit, ..
            } => domain.is_valid() && valid_catalog_namespace(ns) && *limit > 0,
        }
    }

    /// Returns the HTTP method of this route (`Terrane.Wire.Route.method`).
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::Store
            | Self::PackGet(_, _)
            | Self::Index(_, _)
            | Self::WalHead(_, _)
            | Self::CatalogGet { .. }
            | Self::CatalogScan { .. }
            | Self::CatalogManifest(_) => Method::Get,
            Self::PackPut(_, _) | Self::WalPackPut(_, _, _) => Method::Put,
            Self::Has(_)
            | Self::Presign(_)
            | Self::WalAppend(_, _)
            | Self::Endorse(_)
            | Self::Recall(_)
            | Self::GlobalRecall => Method::Post,
        }
    }

    /// Returns the disclosure domain targeted by this route, or `None` for
    /// `/v1/store` and `/v1/provenance/recall` (`Terrane.Wire.Route.domain?`).
    #[must_use]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Store | Self::GlobalRecall => None,
            Self::Has(d)
            | Self::Presign(d)
            | Self::PackGet(d, _)
            | Self::PackPut(d, _)
            | Self::Index(d, _)
            | Self::WalHead(d, _)
            | Self::WalAppend(d, _)
            | Self::WalPackPut(d, _, _)
            | Self::CatalogGet { domain: d, .. }
            | Self::CatalogScan { domain: d, .. }
            | Self::CatalogManifest(d)
            | Self::Endorse(d)
            | Self::Recall(d) => Some(d),
        }
    }

    /// Returns whether this route is writer-scoped WAL (`walHead`, `walAppend`,
    /// or `walPackPut`) (`Terrane.Wire.Route.isWalRoute`).
    #[must_use]
    pub const fn is_wal_route(&self) -> bool {
        matches!(
            self,
            Self::WalHead(_, _) | Self::WalAppend(_, _) | Self::WalPackPut(_, _, _)
        )
    }

    /// Returns the decoded path components of this route (`Terrane.Wire.Route.components`).
    #[must_use]
    pub fn components(&self) -> Vec<Vec<u8>> {
        let mut out = vec![b"v1".to_vec()];
        match self {
            Self::Store => out.push(b"store".to_vec()),
            Self::GlobalRecall => {
                out.push(Collection::Provenance.as_bytes().to_vec());
                out.push(b"recall".to_vec());
            }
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
            Self::WalHead(d, writer) | Self::WalAppend(d, writer) => {
                out.extend(d.parts());
                out.push(Collection::Wal.as_bytes().to_vec());
                out.push(writer.clone());
            }
            Self::WalPackPut(d, writer, id) => {
                out.extend(d.parts());
                out.push(Collection::Wal.as_bytes().to_vec());
                out.push(writer.clone());
                out.push(Collection::Packs.as_bytes().to_vec());
                out.push(format_digest(id).into_bytes());
            }
            Self::CatalogGet {
                domain, ns, key, ..
            } => {
                out.extend(domain.parts());
                out.push(Collection::Catalog.as_bytes().to_vec());
                out.push(ns.clone());
                for seg in key.split(|&b| b == b'/') {
                    out.push(seg.to_vec());
                }
            }
            Self::CatalogScan { domain, ns, .. } => {
                out.extend(domain.parts());
                out.push(Collection::Catalog.as_bytes().to_vec());
                out.push(ns.clone());
            }
            Self::CatalogManifest(d) => {
                out.extend(d.parts());
                out.push(Collection::Catalog.as_bytes().to_vec());
                out.push(b"_manifest".to_vec());
            }
            Self::Endorse(d) => {
                out.extend(d.parts());
                out.push(Collection::Provenance.as_bytes().to_vec());
                out.push(b"endorse".to_vec());
            }
            Self::Recall(d) => {
                out.extend(d.parts());
                out.push(Collection::Provenance.as_bytes().to_vec());
                out.push(b"recall".to_vec());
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
            Self::CatalogGet {
                all_variants: true, ..
            } => ALL_VARIANTS_QUERY.to_vec(),
            Self::CatalogScan {
                prefix,
                limit,
                after,
                ..
            } => {
                let mut out = b"prefix=".to_vec();
                out.extend_from_slice(&pct_encode(prefix));
                out.extend_from_slice(b"&n=");
                out.extend_from_slice(limit.to_string().as_bytes());
                if let Some(cursor) = after {
                    out.extend_from_slice(b"&after=");
                    out.extend_from_slice(&pct_encode(cursor));
                }
                out
            }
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
            | Self::CatalogManifest(d) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: None,
                verb: Verb::Read,
            }),
            Self::PackPut(d, _) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: None,
                verb: Verb::Commit,
            }),
            Self::WalHead(d, writer)
            | Self::WalAppend(d, writer)
            | Self::WalPackPut(d, writer, _) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: Some(wal_ref_path(writer)),
                verb: Verb::Commit,
            }),
            Self::CatalogGet {
                domain, ns, key, ..
            } => catalog_read_path(ns, key).map(|path| AuthzRequest {
                domain: domain.clone(),
                ref_name: Some(path),
                verb: Verb::Read,
            }),
            Self::CatalogScan { domain, ns, .. } => {
                if ns.as_slice() == REFS_SPACE {
                    Some(AuthzRequest {
                        domain: domain.clone(),
                        ref_name: None,
                        verb: Verb::Read,
                    })
                } else {
                    Some(AuthzRequest {
                        domain: domain.clone(),
                        ref_name: Some(vec![CATALOG_SPACE.to_vec(), ns.clone()]),
                        verb: Verb::Read,
                    })
                }
            }
            Self::Endorse(d) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: Some(vec![b"provenance".to_vec(), b"endorse".to_vec()]),
                verb: Verb::Commit,
            }),
            Self::Recall(d) => Some(AuthzRequest {
                domain: d.clone(),
                ref_name: Some(vec![b"provenance".to_vec(), b"recall".to_vec()]),
                verb: Verb::Admin,
            }),
            Self::GlobalRecall => Some(AuthzRequest {
                domain: Domain::Public,
                ref_name: Some(vec![b"provenance".to_vec(), b"global-recall".to_vec()]),
                verb: Verb::Admin,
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

fn parse_scan_query(query: &[u8]) -> Option<(Vec<u8>, u64, Option<Vec<u8>>)> {
    let parts: Vec<&[u8]> = query.split(|&b| b == b'&').collect();
    match parts.as_slice() {
        [p_part, n_part] => {
            let pre_raw = p_part.strip_prefix(b"prefix=")?;
            let lim_raw = n_part.strip_prefix(b"n=")?;
            let pre = pct_decode(pre_raw)?;
            let limit = parse_decimal(lim_raw)?;
            if limit > 0 {
                Some((pre, limit, None))
            } else {
                None
            }
        }
        [p_part, n_part, a_part] => {
            let pre_raw = p_part.strip_prefix(b"prefix=")?;
            let lim_raw = n_part.strip_prefix(b"n=")?;
            let aft_raw = a_part.strip_prefix(b"after=")?;
            let pre = pct_decode(pre_raw)?;
            let limit = parse_decimal(lim_raw)?;
            let after = pct_decode(aft_raw)?;
            if limit > 0 {
                Some((pre, limit, Some(after)))
            } else {
                None
            }
        }
        _ => None,
    }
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
    if rest.len() == 2
        && rest[0] == Collection::Provenance.as_bytes()
        && rest[1].as_slice() == b"recall"
    {
        return if method == Method::Post && query.is_empty() {
            Some(Route::GlobalRecall)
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
        Collection::Wal => match tail {
            [writer] if query.is_empty() && valid_writer_name(writer) => match method {
                Method::Post => Some(Route::WalAppend(domain, writer.clone())),
                Method::Get => Some(Route::WalHead(domain, writer.clone())),
                Method::Put => None,
            },
            [writer, sub, last]
                if method == Method::Put
                    && query.is_empty()
                    && valid_writer_name(writer)
                    && sub.as_slice() == Collection::Packs.as_bytes() =>
            {
                let id = parse_digest_bytes(last)?;
                Some(Route::WalPackPut(domain, writer.clone(), id))
            }
            _ => None,
        },
        Collection::Catalog => {
            if method != Method::Get {
                return None;
            }
            match tail {
                [single] => {
                    if query.is_empty() {
                        if single.as_slice() == b"_manifest" {
                            Some(Route::CatalogManifest(domain))
                        } else {
                            None
                        }
                    } else if valid_catalog_namespace(single) {
                        let (prefix, limit, after) = parse_scan_query(query)?;
                        Some(Route::CatalogScan {
                            domain,
                            ns: single.clone(),
                            prefix,
                            limit,
                            after,
                        })
                    } else {
                        None
                    }
                }
                [ns, first, rest @ ..] => {
                    if !valid_catalog_namespace(ns) {
                        return None;
                    }
                    let mut key_parts = Vec::with_capacity(1 + rest.len());
                    key_parts.push(first.clone());
                    key_parts.extend_from_slice(rest);
                    let key = join_slash(&key_parts);
                    if !valid_catalog_key(&key) || catalog_read_path(ns, &key).is_none() {
                        return None;
                    }
                    let all_variants = if query.is_empty() {
                        false
                    } else if query == ALL_VARIANTS_QUERY {
                        true
                    } else {
                        return None;
                    };
                    Some(Route::CatalogGet {
                        domain,
                        ns: ns.clone(),
                        key,
                        all_variants,
                    })
                }
                [] => None,
            }
        }
        Collection::Provenance => {
            if method != Method::Post || !query.is_empty() {
                return None;
            }
            match tail {
                [sub] if sub.as_slice() == b"endorse" => Some(Route::Endorse(domain)),
                [sub] if sub.as_slice() == b"recall" => Some(Route::Recall(domain)),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_and_range_edge_cases() {
        // Encoded slash is refused.
        assert_eq!(
            Route::parse_target(Method::Get, b"/v1/public/catalog/refs/heads/a%2Fb"),
            None
        );
        // Encoded space and dot are decoded and re-rendered canonically.
        let Some(route) = Route::parse_target(
            Method::Get,
            b"/v1/public/catalog/refs/heads/release%20notes/v1%2E0",
        ) else {
            panic!("expected valid route");
        };
        assert_eq!(
            route.render_target(),
            b"/v1/public/catalog/refs/heads/release%20notes/v1.0"
        );
        // Range rejects u64::MAX endpoint overflow.
        assert_eq!(
            ByteRange::parse_http_header(b"bytes=0-18446744073709551615"),
            None
        );
        assert_eq!(
            ByteRange::parse_http_header(b"bytes=0-0"),
            Some(ByteRange {
                offset: 0,
                length: 1
            })
        );
        // Legacy /refs and /logs routes are rejected.
        assert_eq!(
            Route::parse_target(Method::Get, b"/v1/public/refs/heads/main"),
            None
        );
        assert_eq!(
            Route::parse_target(Method::Get, b"/v1/public/logs/heads/main?from=0"),
            None
        );
    }
}
