//! Wire encoding, signed preimages, HTTP headers, strict Ed25519 verification,
//! and replay protection for Terrane tokens (`Terrane.Format.Token`).
//!
//! # Wire formats
//!
//! ```text
//! token    [root, bytes signature, [link, ...]]
//! root     [text subject, [grant, ...], uint expiry, bytes holder]
//! link     [block, bytes signature]
//! block    [[grant, ...], [caveat, ...], bytes holder]
//! grant    [domain, pattern, [verb, ...]]
//! domain   uint 0 (public) | text name (private)
//! pattern  [[segment, ...], uint 0 | uint 1]
//! segment  text name (literal) | uint 0 (*)
//! verb     uint: 0 read, 1 fork, 2 commit, 3 tag, 4 admin
//! caveat   [uint 0, uint time] | [uint 1, pattern] | [uint 2, [text, ...], uint epoch]
//!
//! Authorization: Terrane <base64url(token bytes)>
//! Terrane-Proof: <base64url(CBOR [uint timestamp, bytes nonce, bytes signature])>
//! ```
//!
//! Signed preimages prepend `"<domain>\0"` to the canonical CBOR payload:
//!
//! ```text
//! terrane-token-root-v1   root
//! terrane-token-block-v1  [bytes previous, block]
//! terrane-request-v1      [bytes previous, request, text method, text target,
//!                          bytes body_hash, uint timestamp, bytes nonce]
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{valid_utf8, valid_utf8_name};
use terrane_format::domain::Domain;

use crate::authz::{
    AuthzRequest, Block, Caveat, Grant, Link, Preimage, RootBlock, Token, TokenSignatureScheme,
    Verb,
};
use crate::error::AuthzError;
use crate::pattern::{Pattern, Segment};

/// Required byte length of an Ed25519 public key (`Terrane.Format.Token.keySize`).
pub const KEY_SIZE: usize = 32;

/// Required byte length of an Ed25519 signature (`Terrane.Format.Token.signatureSize`).
pub const SIGNATURE_SIZE: usize = 64;

/// Required byte length of a proof-of-possession nonce (`Terrane.Format.Token.nonceSize`).
pub const NONCE_SIZE: usize = 16;

/// Clock-skew bound in seconds (`Terrane.Format.Token.skew`).
pub const SKEW_SECONDS: u64 = 300;

/// Maximum encoded byte length of a token on the wire (`16 KiB`).
pub const MAX_TOKEN_BYTES: usize = 16_384;

/// Maximum number of attenuation links in a token chain.
pub const MAX_LINKS: usize = 16;

/// Maximum number of grants in a single block (authority or attenuation).
pub const MAX_GRANTS_PER_BLOCK: usize = 64;

/// Maximum number of caveats in a single attenuation block.
pub const MAX_CAVEATS_PER_BLOCK: usize = 64;

/// Maximum number of segments in any ref pattern.
pub const MAX_PATTERN_SEGMENTS: usize = 64;

/// Maximum accepted byte length of a `Terrane-Proof` HTTP header value before
/// base64url decoding (a valid proof header is at most 124 ASCII bytes).
pub const MAX_PROOF_HEADER_BYTES: usize = 256;

/// Default maximum live entries retained by [`ReplayCache`] before failing closed.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 65_536;

/// HTTP header name carrying the base64url-encoded token.
pub const AUTHORIZATION_HEADER: &str = "Authorization";

/// Prefix required at the start of an `Authorization` header value.
pub const AUTHORIZATION_SCHEME: &[u8] = b"Terrane ";

/// HTTP header name carrying the base64url-encoded proof of possession.
pub const PROOF_HEADER: &str = "Terrane-Proof";

/// Domain prefix for root-block signing preimages (without NUL).
pub const ROOT_DOMAIN: &[u8] = b"terrane-token-root-v1";

/// Domain prefix for attenuation-block signing preimages (without NUL).
pub const BLOCK_DOMAIN: &[u8] = b"terrane-token-block-v1";

/// Domain prefix for request proof-of-possession signing preimages (without NUL).
pub const REQUEST_DOMAIN: &[u8] = b"terrane-request-v1";

// ---------------------------------------------------------------------------
// Text and limit validators
// ---------------------------------------------------------------------------

/// Returns whether `domain` is valid in a token (`Terrane.Format.Token.domainValid`).
#[must_use]
pub fn domain_valid(domain: &Domain) -> bool {
    domain.is_valid()
}

/// Returns whether `segment` is valid in a token (`Terrane.Format.Token.segmentValid`).
#[must_use]
pub fn segment_valid(segment: &Segment) -> bool {
    segment.is_utf8_valid()
}

/// Returns whether every literal segment of `pattern` satisfies [`valid_utf8_name`]
/// (`Terrane.Format.Token.patternValid`).
#[must_use]
pub fn pattern_valid(pattern: &Pattern) -> bool {
    pattern.segments.iter().all(segment_valid)
}

/// Returns whether every component of `path` satisfies [`valid_utf8_name`]
/// (`Terrane.Format.Token.pathValid`).
#[must_use]
pub fn path_valid(path: &[Vec<u8>]) -> bool {
    path.iter().all(|component| valid_utf8_name(component))
}

/// Returns whether `grant` has a valid domain and pattern (`Terrane.Format.Token.grantValid`).
#[must_use]
pub fn grant_valid(grant: &Grant) -> bool {
    domain_valid(&grant.domain) && pattern_valid(&grant.pattern)
}

/// Returns whether `caveat`'s pattern or ref path is valid (`Terrane.Format.Token.caveatValid`).
#[must_use]
pub fn caveat_valid(caveat: &Caveat) -> bool {
    match caveat {
        Caveat::Before(_) => true,
        Caveat::Ref(pattern) => pattern_valid(pattern),
        Caveat::Epoch { name, .. } => path_valid(name),
    }
}

/// Returns whether `block`'s subject is valid UTF-8 and every grant is valid
/// (`Terrane.Format.Token.rootValid`).
#[must_use]
pub fn root_valid(block: &RootBlock) -> bool {
    valid_utf8(&block.subject) && block.grants.iter().all(grant_valid)
}

/// Returns whether `block`'s grants and caveats are valid (`Terrane.Format.Token.blockValid`).
#[must_use]
pub fn block_valid(block: &Block) -> bool {
    block.grants.iter().all(grant_valid) && block.caveats.iter().all(caveat_valid)
}

/// Returns whether every text field in `token` obeys RFC 8949 UTF-8 / `valid_utf8_name`
/// (`Terrane.Format.Token.tokenValid`).
#[must_use]
pub fn token_valid(token: &Token) -> bool {
    root_valid(&token.root) && token.links.iter().all(|link| block_valid(&link.block))
}

/// Returns whether `request`'s domain and optional ref path are valid
/// (`Terrane.Format.Token.requestValid`).
#[must_use]
pub fn request_valid(request: &AuthzRequest) -> bool {
    domain_valid(&request.domain) && request.ref_name.as_deref().is_none_or(path_valid)
}

/// Returns whether every holder key is 32 bytes and every signature is 64 bytes
/// (`Terrane.Format.Token.sized`).
#[must_use]
pub fn sized(token: &Token) -> bool {
    token.root.holder.len() == KEY_SIZE
        && token.signature.len() == SIGNATURE_SIZE
        && token.links.iter().all(|link| {
            link.block.holder.len() == KEY_SIZE && link.signature.len() == SIGNATURE_SIZE
        })
}

/// Returns whether `token` is well-formed on the wire (`Terrane.Format.Token.wellFormed`).
#[must_use]
pub fn well_formed(token: &Token) -> bool {
    sized(token) && token_valid(token)
}

/// Returns whether `pattern` stays within [`MAX_PATTERN_SEGMENTS`].
#[must_use]
pub fn pattern_within_limits(pattern: &Pattern) -> bool {
    pattern.segments.len() <= MAX_PATTERN_SEGMENTS
}

/// Returns whether `caveat` stays within pattern segment bounds.
#[must_use]
pub fn caveat_within_limits(caveat: &Caveat) -> bool {
    match caveat {
        Caveat::Before(_) | Caveat::Epoch { .. } => true,
        Caveat::Ref(pattern) => pattern_within_limits(pattern),
    }
}

/// Returns whether `token` and its encoded wire length obey all DoS bounds
/// (`Terrane.Format.Token.withinLimits`).
#[must_use]
pub fn within_limits(token: &Token, encoded_len: usize) -> bool {
    encoded_len <= MAX_TOKEN_BYTES
        && token.links.len() <= MAX_LINKS
        && token.root.grants.len() <= MAX_GRANTS_PER_BLOCK
        && token
            .root
            .grants
            .iter()
            .all(|grant| pattern_within_limits(&grant.pattern))
        && token.links.iter().all(|link| {
            link.block.grants.len() <= MAX_GRANTS_PER_BLOCK
                && link.block.caveats.len() <= MAX_CAVEATS_PER_BLOCK
                && link
                    .block
                    .grants
                    .iter()
                    .all(|grant| pattern_within_limits(&grant.pattern))
                && link.block.caveats.iter().all(caveat_within_limits)
        })
}

// ---------------------------------------------------------------------------
// CBOR representation
// ---------------------------------------------------------------------------

fn domain_to_cbor(domain: &Domain) -> CborValue {
    match domain {
        Domain::Public => CborValue::Uint(0),
        Domain::Private(name) => CborValue::Text(name.clone()),
    }
}

fn domain_from_cbor(value: &CborValue) -> Result<Domain, AuthzError> {
    match value {
        CborValue::Uint(0) => Ok(Domain::Public),
        CborValue::Text(name) => {
            if valid_utf8_name(name) {
                Ok(Domain::Private(name.clone()))
            } else {
                Err(AuthzError::InvalidText {
                    field: "domain.private",
                })
            }
        }
        _ => Err(AuthzError::InvalidLayout { kind: "domain" }),
    }
}

fn verb_to_cbor(verb: Verb) -> CborValue {
    let code = match verb {
        Verb::Read => 0,
        Verb::Fork => 1,
        Verb::Commit => 2,
        Verb::Tag => 3,
        Verb::Admin => 4,
    };
    CborValue::Uint(code)
}

fn verb_from_cbor(value: &CborValue) -> Result<Verb, AuthzError> {
    match value {
        CborValue::Uint(0) => Ok(Verb::Read),
        CborValue::Uint(1) => Ok(Verb::Fork),
        CborValue::Uint(2) => Ok(Verb::Commit),
        CborValue::Uint(3) => Ok(Verb::Tag),
        CborValue::Uint(4) => Ok(Verb::Admin),
        _ => Err(AuthzError::InvalidLayout { kind: "verb" }),
    }
}

fn segment_to_cbor(segment: &Segment) -> CborValue {
    match segment {
        Segment::Literal(name) => CborValue::Text(name.clone()),
        Segment::Any => CborValue::Uint(0),
    }
}

fn segment_from_cbor(value: &CborValue) -> Result<Segment, AuthzError> {
    match value {
        CborValue::Uint(0) => Ok(Segment::Any),
        CborValue::Text(name) => {
            if valid_utf8_name(name) {
                Ok(Segment::Literal(name.clone()))
            } else {
                Err(AuthzError::InvalidText {
                    field: "pattern.segment",
                })
            }
        }
        _ => Err(AuthzError::InvalidLayout { kind: "segment" }),
    }
}

fn pattern_to_cbor(pattern: &Pattern) -> CborValue {
    CborValue::Array(vec![
        CborValue::Array(pattern.segments.iter().map(segment_to_cbor).collect()),
        CborValue::Uint(u64::from(pattern.rest)),
    ])
}

fn pattern_from_cbor(value: &CborValue) -> Result<Pattern, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "pattern" })?;
    if items.len() != 2 {
        return Err(AuthzError::InvalidLayout { kind: "pattern" });
    }
    let raw_segments = items[0]
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "pattern" })?;
    let mut segments = Vec::with_capacity(raw_segments.len());
    for item in raw_segments {
        segments.push(segment_from_cbor(item)?);
    }
    let rest = match items[1] {
        CborValue::Uint(0) => false,
        CborValue::Uint(1) => true,
        _ => return Err(AuthzError::InvalidLayout { kind: "pattern" }),
    };
    Ok(Pattern { segments, rest })
}

fn path_to_cbor(path: &[Vec<u8>]) -> CborValue {
    CborValue::Array(path.iter().cloned().map(CborValue::Text).collect())
}

fn path_from_cbor(value: &CborValue) -> Result<Vec<Vec<u8>>, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "path" })?;
    let mut path = Vec::with_capacity(items.len());
    for item in items {
        let text = item
            .as_text_bytes()
            .ok_or(AuthzError::InvalidLayout { kind: "path" })?;
        if !valid_utf8_name(text) {
            return Err(AuthzError::InvalidText {
                field: "path.component",
            });
        }
        path.push(text.to_vec());
    }
    Ok(path)
}

fn grant_to_cbor(grant: &Grant) -> CborValue {
    CborValue::Array(vec![
        domain_to_cbor(&grant.domain),
        pattern_to_cbor(&grant.pattern),
        CborValue::Array(grant.verbs.iter().copied().map(verb_to_cbor).collect()),
    ])
}

fn grant_from_cbor(value: &CborValue) -> Result<Grant, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "grant" })?;
    if items.len() != 3 {
        return Err(AuthzError::InvalidLayout { kind: "grant" });
    }
    let domain = domain_from_cbor(&items[0])?;
    let pattern = pattern_from_cbor(&items[1])?;
    let raw_verbs = items[2]
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "grant" })?;
    let mut verbs = Vec::with_capacity(raw_verbs.len());
    for item in raw_verbs {
        verbs.push(verb_from_cbor(item)?);
    }
    Ok(Grant {
        domain,
        pattern,
        verbs,
    })
}

fn caveat_to_cbor(caveat: &Caveat) -> CborValue {
    match caveat {
        Caveat::Before(time) => CborValue::Array(vec![CborValue::Uint(0), CborValue::Uint(*time)]),
        Caveat::Ref(pattern) => {
            CborValue::Array(vec![CborValue::Uint(1), pattern_to_cbor(pattern)])
        }
        Caveat::Epoch { name, value } => CborValue::Array(vec![
            CborValue::Uint(2),
            path_to_cbor(name),
            CborValue::Uint(*value),
        ]),
    }
}

fn caveat_from_cbor(value: &CborValue) -> Result<Caveat, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "caveat" })?;
    match items.first() {
        Some(CborValue::Uint(0)) if items.len() == 2 => {
            let time = items[1]
                .as_uint()
                .ok_or(AuthzError::InvalidLayout { kind: "caveat" })?;
            Ok(Caveat::Before(time))
        }
        Some(CborValue::Uint(1)) if items.len() == 2 => {
            Ok(Caveat::Ref(pattern_from_cbor(&items[1])?))
        }
        Some(CborValue::Uint(2)) if items.len() == 3 => {
            let name = path_from_cbor(&items[1])?;
            let epoch = items[2]
                .as_uint()
                .ok_or(AuthzError::InvalidLayout { kind: "caveat" })?;
            Ok(Caveat::Epoch { name, value: epoch })
        }
        _ => Err(AuthzError::InvalidLayout { kind: "caveat" }),
    }
}

/// Converts a [`RootBlock`] to its canonical CBOR value (`Terrane.Format.Token.rootValue`).
#[must_use]
pub fn root_to_cbor(block: &RootBlock) -> CborValue {
    CborValue::Array(vec![
        CborValue::Text(block.subject.clone()),
        CborValue::Array(block.grants.iter().map(grant_to_cbor).collect()),
        CborValue::Uint(block.expiry),
        CborValue::Bytes(block.holder.clone()),
    ])
}

fn root_from_cbor(value: &CborValue) -> Result<RootBlock, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "root block" })?;
    if items.len() != 4 {
        return Err(AuthzError::InvalidLayout { kind: "root block" });
    }
    let subject = items[0]
        .as_text_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "root block" })?;
    if !valid_utf8(subject) {
        return Err(AuthzError::InvalidText {
            field: "root.subject",
        });
    }
    let raw_grants = items[1]
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "root block" })?;
    let mut grants = Vec::with_capacity(raw_grants.len());
    for item in raw_grants {
        grants.push(grant_from_cbor(item)?);
    }
    let expiry = items[2]
        .as_uint()
        .ok_or(AuthzError::InvalidLayout { kind: "root block" })?;
    let holder = items[3]
        .as_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "root block" })?
        .to_vec();
    Ok(RootBlock {
        subject: subject.to_vec(),
        grants,
        expiry,
        holder,
    })
}

/// Converts an attenuation [`Block`] to its canonical CBOR value
/// (`Terrane.Format.Token.blockValue`).
#[must_use]
pub fn block_to_cbor(block: &Block) -> CborValue {
    CborValue::Array(vec![
        CborValue::Array(block.grants.iter().map(grant_to_cbor).collect()),
        CborValue::Array(block.caveats.iter().map(caveat_to_cbor).collect()),
        CborValue::Bytes(block.holder.clone()),
    ])
}

fn block_from_cbor(value: &CborValue) -> Result<Block, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "block" })?;
    if items.len() != 3 {
        return Err(AuthzError::InvalidLayout { kind: "block" });
    }
    let raw_grants = items[0]
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "block" })?;
    let mut grants = Vec::with_capacity(raw_grants.len());
    for item in raw_grants {
        grants.push(grant_from_cbor(item)?);
    }
    let raw_caveats = items[1]
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "block" })?;
    let mut caveats = Vec::with_capacity(raw_caveats.len());
    for item in raw_caveats {
        caveats.push(caveat_from_cbor(item)?);
    }
    let holder = items[2]
        .as_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "block" })?
        .to_vec();
    Ok(Block {
        grants,
        caveats,
        holder,
    })
}

fn link_to_cbor(link: &Link) -> CborValue {
    CborValue::Array(vec![
        block_to_cbor(&link.block),
        CborValue::Bytes(link.signature.clone()),
    ])
}

fn link_from_cbor(value: &CborValue) -> Result<Link, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "link" })?;
    if items.len() != 2 {
        return Err(AuthzError::InvalidLayout { kind: "link" });
    }
    let block = block_from_cbor(&items[0])?;
    let signature = items[1]
        .as_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "link" })?
        .to_vec();
    Ok(Link { block, signature })
}

/// Converts a [`Token`] to its canonical CBOR value (`Terrane.Format.Token.tokenValue`).
#[must_use]
pub fn token_to_cbor(token: &Token) -> CborValue {
    CborValue::Array(vec![
        root_to_cbor(&token.root),
        CborValue::Bytes(token.signature.clone()),
        CborValue::Array(token.links.iter().map(link_to_cbor).collect()),
    ])
}

fn token_from_cbor(value: &CborValue) -> Result<Token, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "token" })?;
    if items.len() != 3 {
        return Err(AuthzError::InvalidLayout { kind: "token" });
    }
    let root = root_from_cbor(&items[0])?;
    let signature = items[1]
        .as_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "token" })?
        .to_vec();
    let raw_links = items[2]
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "token" })?;
    let mut links = Vec::with_capacity(raw_links.len());
    for item in raw_links {
        links.push(link_from_cbor(item)?);
    }
    Ok(Token {
        root,
        signature,
        links,
    })
}

/// Converts an [`AuthzRequest`] to its canonical CBOR value
/// (`Terrane.Format.Token.requestValue`).
#[must_use]
pub fn request_to_cbor(request: &AuthzRequest) -> CborValue {
    let ref_val = match &request.ref_name {
        None => CborValue::Uint(0),
        Some(path) => path_to_cbor(path),
    };
    CborValue::Array(vec![
        domain_to_cbor(&request.domain),
        ref_val,
        verb_to_cbor(request.verb),
    ])
}

/// Encodes `token` into its canonical CBOR bytes (`Terrane.Format.Token.encode`).
///
/// # Errors
///
/// Returns [`AuthzError::Cbor`] if CBOR serialization fails.
pub fn encode_token(token: &Token) -> Result<Vec<u8>, AuthzError> {
    Ok(cbor_encode(&token_to_cbor(token))?)
}

/// Strictly decodes a [`Token`] from canonical CBOR bytes (`Terrane.Format.Token.decode`).
///
/// Enforces canonical CBOR, RFC 8949 UTF-8 / `valid_utf8_name` on all text
/// fields, 32-byte keys, and 64-byte signatures.
///
/// # Errors
///
/// Returns [`AuthzError`] on CBOR, schema, UTF-8, or key/signature size failures.
pub fn decode_token(bytes: &[u8]) -> Result<Token, AuthzError> {
    let value = cbor_decode(bytes)?;
    let token = token_from_cbor(&value)?;
    if !well_formed(&token) {
        return Err(AuthzError::NotWellFormed);
    }
    Ok(token)
}

/// Strictly decodes a [`Token`] and enforces all wire DoS bounds
/// (`Terrane.Format.Token.withinLimits`) before any cryptographic work.
///
/// # Errors
///
/// Returns [`AuthzError::LimitExceeded`] if `bytes` or the decoded token exceeds
/// any wire bound, or another [`AuthzError`] if decoding fails.
pub fn decode_token_within_limits(bytes: &[u8]) -> Result<Token, AuthzError> {
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(AuthzError::LimitExceeded {
            reason: "encoded token exceeds MAX_TOKEN_BYTES",
        });
    }
    let token = decode_token(bytes)?;
    if !within_limits(&token, bytes.len()) {
        return Err(AuthzError::LimitExceeded {
            reason: "token structure exceeds link, grant, caveat, or pattern limits",
        });
    }
    Ok(token)
}

// ---------------------------------------------------------------------------
// Signed messages, envelopes, and schemes
// ---------------------------------------------------------------------------

/// HTTP request fields bound into a possession signature
/// (`Terrane.Format.Token.Envelope`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// ASCII HTTP method (`GET`, `PUT`, `POST`).
    pub method: Vec<u8>,
    /// Raw request target as sent (path plus optional `?query`).
    pub target: Vec<u8>,
    /// SHA-256 digest of the request body (32 bytes).
    pub body_hash: Vec<u8>,
    /// Unix timestamp in seconds from `Terrane-Proof`.
    pub timestamp: u64,
    /// Nonce bytes from `Terrane-Proof`.
    pub nonce: Vec<u8>,
}

impl Envelope {
    /// Builds an [`Envelope`] from raw HTTP request parts and a [`Proof`]
    /// (`Terrane.Format.Token.Envelope.of`).
    #[must_use]
    pub fn of(method: &[u8], target: &[u8], body: &[u8], proof: &Proof) -> Self {
        let body_hash = Sha256::digest(body).to_vec();
        Self {
            method: method.to_vec(),
            target: target.to_vec(),
            body_hash,
            timestamp: proof.timestamp,
            nonce: proof.nonce.clone(),
        }
    }

    /// Returns whether `method` and `target` are valid UTF-8
    /// (`Terrane.Format.Token.Envelope.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_utf8(&self.method) && valid_utf8(&self.target)
    }
}

/// Concrete signed payload (`Terrane.Format.Token.Message`).
#[derive(Debug, Clone, Copy)]
pub enum Message<'a> {
    /// Authority block signed by an issuer.
    Root(&'a RootBlock),
    /// Attenuation block chained to the preceding signature.
    Block {
        /// Signature of the preceding block.
        previous: &'a [u8],
        /// Attenuation block payload.
        block: &'a Block,
    },
    /// Possession proof binding a request to the token's final signature and HTTP envelope.
    Request {
        /// Signature of the token's final block.
        previous: &'a [u8],
        /// Authorization request derived from the route.
        request: &'a AuthzRequest,
        /// HTTP request envelope.
        envelope: &'a Envelope,
    },
}

impl<'a> Message<'a> {
    /// Converts an abstract [`Preimage`] plus [`Envelope`] into a concrete [`Message`].
    #[must_use]
    pub const fn from_preimage(envelope: &'a Envelope, preimage: Preimage<'a>) -> Self {
        match preimage {
            Preimage::Root(block) => Self::Root(block),
            Preimage::Block { previous, block } => Self::Block { previous, block },
            Preimage::Request { previous, request } => Self::Request {
                previous,
                request,
                envelope,
            },
        }
    }

    /// Returns the domain separation string (without the trailing NUL byte).
    #[must_use]
    pub const fn domain_bytes(&self) -> &'static [u8] {
        match self {
            Self::Root(_) => ROOT_DOMAIN,
            Self::Block { .. } => BLOCK_DOMAIN,
            Self::Request { .. } => REQUEST_DOMAIN,
        }
    }

    /// Converts the message payload into its canonical [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        match self {
            Self::Root(block) => root_to_cbor(block),
            Self::Block { previous, block } => CborValue::Array(vec![
                CborValue::Bytes((*previous).to_vec()),
                block_to_cbor(block),
            ]),
            Self::Request {
                previous,
                request,
                envelope,
            } => CborValue::Array(vec![
                CborValue::Bytes((*previous).to_vec()),
                request_to_cbor(request),
                CborValue::Text(envelope.method.clone()),
                CborValue::Text(envelope.target.clone()),
                CborValue::Bytes(envelope.body_hash.clone()),
                CborValue::Uint(envelope.timestamp),
                CborValue::Bytes(envelope.nonce.clone()),
            ]),
        }
    }

    /// Returns whether every CBOR text field in this message is valid UTF-8 / `valid_utf8_name`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Root(block) => root_valid(block),
            Self::Block { block, .. } => block_valid(block),
            Self::Request {
                request, envelope, ..
            } => request_valid(request) && envelope.is_valid(),
        }
    }

    /// Encodes the exact bytes signed: `domain ++ [0x00] ++ CBOR(value)`
    /// (`Terrane.Format.Token.Message.bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError::Cbor`] if CBOR serialization fails.
    pub fn bytes(&self) -> Result<Vec<u8>, AuthzError> {
        let domain = self.domain_bytes();
        let encoded = cbor_encode(&self.to_cbor())?;
        let mut out = Vec::with_capacity(domain.len() + 1 + encoded.len());
        out.extend_from_slice(domain);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }
}

/// Wire [`TokenSignatureScheme`] parameterized by an arbitrary signature verifier
/// (`Terrane.Format.Token.scheme`).
pub struct WireScheme<'a, V> {
    verify_fn: V,
    envelope: &'a Envelope,
}

impl<'a, V> WireScheme<'a, V>
where
    V: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    /// Creates a wire scheme binding `verify_fn` to `envelope`.
    #[must_use]
    pub const fn new(verify_fn: V, envelope: &'a Envelope) -> Self {
        Self {
            verify_fn,
            envelope,
        }
    }
}

impl<V> TokenSignatureScheme for WireScheme<'_, V>
where
    V: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        (self.verify_fn)(key, message, signature)
    }

    fn encode(&self, preimage: Preimage<'_>) -> Result<Vec<u8>, AuthzError> {
        Message::from_preimage(self.envelope, preimage).bytes()
    }
}

/// Verifies an Ed25519 signature strictly per RFC 8032 (`verify_strict`),
/// rejecting wrong key/signature lengths, weak/small-order points `A` and `R`,
/// non-canonical point encodings, and malleable scalars `S >= L`.
#[must_use]
pub fn verify_ed25519_strict(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk_bytes): Result<[u8; KEY_SIZE], _> = public_key.try_into() else {
        return false;
    };
    let Ok(sig_bytes): Result<[u8; SIGNATURE_SIZE], _> = signature.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    if verifying_key.is_weak() {
        return false;
    }
    let sig = Signature::from_bytes(&sig_bytes);
    verifying_key.verify_strict(message, &sig).is_ok()
}

/// Production strict RFC 8032 Ed25519 [`TokenSignatureScheme`].
pub struct Ed25519TokenScheme<'a> {
    envelope: &'a Envelope,
}

impl<'a> Ed25519TokenScheme<'a> {
    /// Creates a strict Ed25519 token scheme bound to `envelope`.
    #[must_use]
    pub const fn new(envelope: &'a Envelope) -> Self {
        Self { envelope }
    }
}

impl TokenSignatureScheme for Ed25519TokenScheme<'_> {
    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519_strict(key, message, signature)
    }

    fn encode(&self, preimage: Preimage<'_>) -> Result<Vec<u8>, AuthzError> {
        Message::from_preimage(self.envelope, preimage).bytes()
    }
}

/// Signs a [`RootBlock`] with an Ed25519 [`SigningKey`] and returns the resulting [`Token`].
///
/// # Errors
///
/// Returns [`AuthzError::Cbor`] if preimage encoding fails.
pub fn issue_token_ed25519(issuer_key: &SigningKey, root: RootBlock) -> Result<Token, AuthzError> {
    let msg = Message::Root(&root).bytes()?;
    let signature = issuer_key.sign(&msg).to_bytes().to_vec();
    Ok(Token {
        root,
        signature,
        links: Vec::new(),
    })
}

/// Attenuates `token` by signing `block` with the current holder's Ed25519 [`SigningKey`].
///
/// # Errors
///
/// Returns [`AuthzError::Cbor`] if preimage encoding fails.
pub fn attenuate_token_ed25519(
    token: &Token,
    holder_key: &SigningKey,
    block: Block,
) -> Result<Token, AuthzError> {
    let msg = Message::Block {
        previous: token.last_signature(),
        block: &block,
    }
    .bytes()?;
    let signature = holder_key.sign(&msg).to_bytes().to_vec();
    Ok(token.append(block, signature))
}

/// Produces a [`Proof`] signing `request` and `envelope` with the final holder's
/// Ed25519 [`SigningKey`].
///
/// # Errors
///
/// Returns [`AuthzError::InvalidLength`] if `envelope.nonce` is not [`NONCE_SIZE`] bytes,
/// or [`AuthzError::Cbor`] if preimage encoding fails.
pub fn sign_proof_ed25519(
    token: &Token,
    holder_key: &SigningKey,
    request: &AuthzRequest,
    envelope: &Envelope,
) -> Result<Proof, AuthzError> {
    if envelope.nonce.len() != NONCE_SIZE {
        return Err(AuthzError::InvalidLength {
            field: "proof.nonce",
            expected: NONCE_SIZE,
            actual: envelope.nonce.len(),
        });
    }
    let msg = Message::Request {
        previous: token.last_signature(),
        request,
        envelope,
    }
    .bytes()?;
    let signature = holder_key.sign(&msg).to_bytes().to_vec();
    Ok(Proof {
        timestamp: envelope.timestamp,
        nonce: envelope.nonce.clone(),
        signature,
    })
}

// ---------------------------------------------------------------------------
// Strict unpadded Base64url (`Terrane.Format.Token.Base64`)
// ---------------------------------------------------------------------------

const fn b64_symbol(n: u8) -> u8 {
    match n {
        0..=25 => b'A' + n,
        26..=51 => b'a' + (n - 26),
        52..=61 => b'0' + (n - 52),
        62 => b'-',
        _ => b'_',
    }
}

const fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Encodes `bytes` as unpadded base64url (`Terrane.Format.Token.Base64.encode`).
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 4).div_ceil(3));
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
        out.push(b64_symbol(a >> 2));
        out.push(b64_symbol(((a & 0x03) << 4) | (b >> 4)));
        out.push(b64_symbol(((b & 0x0F) << 2) | (c >> 6)));
        out.push(b64_symbol(c & 0x3F));
    }
    match remainder {
        [a, b] => {
            out.push(b64_symbol(a >> 2));
            out.push(b64_symbol(((a & 0x03) << 4) | (b >> 4)));
            out.push(b64_symbol((b & 0x0F) << 2));
        }
        [a] => {
            out.push(b64_symbol(a >> 2));
            out.push(b64_symbol((a & 0x03) << 4));
        }
        _ => {}
    }
    out
}

/// Strictly decodes unpadded base64url (`Terrane.Format.Token.Base64.decode`).
///
/// Rejects padding (`=`), characters outside the base64url alphabet, a trailing
/// single character, and non-zero unused trailing bits.
///
/// # Errors
///
/// Returns [`AuthzError::InvalidBase64Url`] on any encoding violation.
pub fn base64url_decode(input: &[u8]) -> Result<Vec<u8>, AuthzError> {
    if input.len() % 4 == 1 {
        return Err(AuthzError::InvalidBase64Url);
    }
    let mut out = Vec::with_capacity((input.len() / 4) * 3 + 2);
    let (chunks, remainder) = input.as_chunks::<4>();
    for &[w, x, y, z] in chunks {
        let (Some(p), Some(q), Some(r), Some(s)) =
            (b64_value(w), b64_value(x), b64_value(y), b64_value(z))
        else {
            return Err(AuthzError::InvalidBase64Url);
        };
        out.push((p << 2) | (q >> 4));
        out.push((q << 4) | (r >> 2));
        out.push((r << 6) | s);
    }
    match remainder {
        [] => {}
        [w, x] => {
            let (Some(p), Some(q)) = (b64_value(*w), b64_value(*x)) else {
                return Err(AuthzError::InvalidBase64Url);
            };
            if q & 0x0F != 0 {
                return Err(AuthzError::InvalidBase64Url);
            }
            out.push((p << 2) | (q >> 4));
        }
        [w, x, y] => {
            let (Some(p), Some(q), Some(r)) = (b64_value(*w), b64_value(*x), b64_value(*y)) else {
                return Err(AuthzError::InvalidBase64Url);
            };
            if r & 0x03 != 0 {
                return Err(AuthzError::InvalidBase64Url);
            }
            out.push((p << 2) | (q >> 4));
            out.push((q << 4) | (r >> 2));
        }
        _ => return Err(AuthzError::InvalidBase64Url),
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// HTTP headers (`Authorization` and `Terrane-Proof`)
// ---------------------------------------------------------------------------

/// Formats the `Authorization: Terrane <base64url(token)>` header value
/// (`Terrane.Format.Token.authorization`).
///
/// # Errors
///
/// Returns [`AuthzError::Cbor`] if CBOR encoding fails.
pub fn encode_authorization_header(token: &Token) -> Result<Vec<u8>, AuthzError> {
    let encoded = encode_token(token)?;
    let b64 = base64url_encode(&encoded);
    let mut out = Vec::with_capacity(AUTHORIZATION_SCHEME.len() + b64.len());
    out.extend_from_slice(AUTHORIZATION_SCHEME);
    out.extend_from_slice(&b64);
    Ok(out)
}

/// Parses an `Authorization: Terrane <...>` header value
/// (`Terrane.Format.Token.parseAuthorization`).
///
/// # Errors
///
/// Returns [`AuthzError`] if the scheme prefix, base64url encoding, CBOR, or
/// token well-formedness check fails.
pub fn parse_authorization_header(value: &[u8]) -> Result<Token, AuthzError> {
    let payload = value
        .strip_prefix(AUTHORIZATION_SCHEME)
        .ok_or(AuthzError::InvalidHeader {
            header: AUTHORIZATION_HEADER,
        })?;
    let bytes = base64url_decode(payload)?;
    decode_token(&bytes)
}

/// Parses an `Authorization: Terrane <...>` header value and enforces all
/// wire DoS bounds ([`within_limits`]).
///
/// # Errors
///
/// Returns [`AuthzError`] if header syntax, decoding, or wire bounds fail.
pub fn parse_authorization_header_within_limits(value: &[u8]) -> Result<Token, AuthzError> {
    let payload = value
        .strip_prefix(AUTHORIZATION_SCHEME)
        .ok_or(AuthzError::InvalidHeader {
            header: AUTHORIZATION_HEADER,
        })?;
    // Reject oversized base64url inputs before allocating the decoded buffer.
    let max_b64_len = (MAX_TOKEN_BYTES * 4).div_ceil(3);
    if payload.len() > max_b64_len {
        return Err(AuthzError::LimitExceeded {
            reason: "Authorization header exceeds MAX_TOKEN_BYTES",
        });
    }
    let bytes = base64url_decode(payload)?;
    decode_token_within_limits(&bytes)
}

/// Proof-of-possession header payload (`Terrane.Format.Token.Proof`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Unix timestamp in seconds when the request was signed.
    pub timestamp: u64,
    /// Single-use 16-byte nonce.
    pub nonce: Vec<u8>,
    /// Final holder's 64-byte signature over [`Message::Request`].
    pub signature: Vec<u8>,
}

impl Proof {
    /// Returns whether this proof has a 16-byte nonce and 64-byte signature
    /// (`Terrane.Format.Token.Proof.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.nonce.len() == NONCE_SIZE && self.signature.len() == SIGNATURE_SIZE
    }

    /// Converts this proof into its canonical CBOR value (`[timestamp, nonce, signature]`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Uint(self.timestamp),
            CborValue::Bytes(self.nonce.clone()),
            CborValue::Bytes(self.signature.clone()),
        ])
    }

    /// Encodes the `Terrane-Proof` header value (`Terrane.Format.Token.Proof.header`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError::Cbor`] if CBOR serialization fails.
    pub fn encode_header(&self) -> Result<Vec<u8>, AuthzError> {
        let encoded = cbor_encode(&self.to_cbor())?;
        Ok(base64url_encode(&encoded))
    }

    /// Strictly parses a `Terrane-Proof` header value (`Terrane.Format.Token.Proof.parse`).
    ///
    /// Rejects header values exceeding [`MAX_PROOF_HEADER_BYTES`] before
    /// allocating a base64url decode buffer.
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError::LimitExceeded`] if `value.len()` exceeds
    /// [`MAX_PROOF_HEADER_BYTES`], or another [`AuthzError`] if base64url,
    /// CBOR, layout, or nonce/signature length validation fails.
    pub fn parse_header(value: &[u8]) -> Result<Self, AuthzError> {
        if value.len() > MAX_PROOF_HEADER_BYTES {
            return Err(AuthzError::LimitExceeded {
                reason: "Terrane-Proof header exceeds MAX_PROOF_HEADER_BYTES",
            });
        }
        let bytes = base64url_decode(value)?;
        let cbor = cbor_decode(&bytes)?;
        let items = cbor
            .as_array()
            .ok_or(AuthzError::InvalidLayout { kind: "proof" })?;
        if items.len() != 3 {
            return Err(AuthzError::InvalidLayout { kind: "proof" });
        }
        let timestamp = items[0]
            .as_uint()
            .ok_or(AuthzError::InvalidLayout { kind: "proof" })?;
        let nonce = items[1]
            .as_bytes()
            .ok_or(AuthzError::InvalidLayout { kind: "proof" })?
            .to_vec();
        let signature = items[2]
            .as_bytes()
            .ok_or(AuthzError::InvalidLayout { kind: "proof" })?
            .to_vec();
        let proof = Self {
            timestamp,
            nonce,
            signature,
        };
        if !proof.is_well_formed() {
            return Err(AuthzError::NotWellFormed);
        }
        Ok(proof)
    }
}

// ---------------------------------------------------------------------------
// Freshness and replay cache (`Terrane.Format.Token.Replay`)
// ---------------------------------------------------------------------------

/// Returns whether `timestamp` is within [`SKEW_SECONDS`] of `now`, evaluated
/// without integer overflow (`Terrane.Format.Token.fresh`).
#[must_use]
pub const fn fresh(now: u64, timestamp: u64) -> bool {
    now.abs_diff(timestamp) <= SKEW_SECONDS
}

/// Returns whether a remembered entry with `entry_ts` is still live at `now`
/// (`now <= entry_ts + SKEW_SECONDS`), evaluated without overflow.
#[must_use]
const fn entry_live(now: u64, entry_ts: u64) -> bool {
    now.saturating_sub(SKEW_SECONDS) <= entry_ts
}

/// Hardened replay cache (`Terrane.Format.Token.Replay`).
///
/// Tracks a monotonic high-water clock (`max_seen_now`) so backward wall-clock
/// steps (e.g., NTP adjustments) can never prematurely evict live nonces or
/// reopen expired windows, and enforces a bounded cardinality cap that fails
/// closed when full.
///
/// Backed by a nonce map and a timestamp-ordered expiry index so `accepts`,
/// `record`, and amortized `prune` each run in O(log N) time without linear
/// vector shifts or full-index rebuilds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCache {
    /// Nonce -> `(timestamp, insertion_seq)` for O(log N) lookup.
    by_nonce: BTreeMap<Vec<u8>, (u64, u64)>,
    /// Ordered `(timestamp, insertion_seq, nonce)` expiry queue for O(k log N)
    /// pruning of only expired entries from the front.
    expiry_index: BTreeSet<(u64, u64, Vec<u8>)>,
    /// Monotonic insertion sequence for deterministic newest-first ordering.
    next_seq: u64,
    /// Monotonic high-water clock observed so far.
    max_seen_now: u64,
    /// Maximum number of live entries permitted before failing closed.
    max_entries: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::empty()
    }
}

impl ReplayCache {
    /// Creates an empty replay cache with [`DEFAULT_MAX_REPLAY_ENTRIES`] capacity.
    #[must_use]
    pub fn empty() -> Self {
        Self::with_capacity(DEFAULT_MAX_REPLAY_ENTRIES)
    }

    /// Creates an empty replay cache with a custom maximum live entry cap.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            by_nonce: BTreeMap::new(),
            expiry_index: BTreeSet::new(),
            next_seq: 0,
            max_seen_now: 0,
            max_entries,
        }
    }

    /// Creates a replay cache pre-populated with `seen` entries (newest first).
    #[must_use]
    pub fn from_seen(seen: Vec<(Vec<u8>, u64)>) -> Self {
        let cap = DEFAULT_MAX_REPLAY_ENTRIES.max(seen.len());
        let mut cache = Self::with_capacity(cap);
        for (nonce, ts) in seen.into_iter().rev() {
            cache.insert_entry(nonce, ts);
        }
        cache
    }

    fn insert_entry(&mut self, nonce: Vec<u8>, timestamp: u64) {
        let effective_ts = if let Some((old_ts, old_seq)) = self.by_nonce.remove(&nonce) {
            self.expiry_index.remove(&(old_ts, old_seq, nonce.clone()));
            old_ts.max(timestamp)
        } else {
            timestamp
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.by_nonce.insert(nonce.clone(), (effective_ts, seq));
        self.expiry_index.insert((effective_ts, seq, nonce));
    }

    /// Returns the number of entries currently stored in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_nonce.len()
    }

    /// Returns whether no entries are currently stored in the cache.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_nonce.is_empty()
    }

    /// Returns the remembered `(nonce, timestamp)` entries, newest first.
    #[must_use]
    pub fn seen(&self) -> Vec<(Vec<u8>, u64)> {
        let mut ordered: Vec<(u64, &Vec<u8>, u64)> = self
            .by_nonce
            .iter()
            .map(|(nonce, &(ts, seq))| (seq, nonce, ts))
            .collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.0));
        ordered
            .into_iter()
            .map(|(_, nonce, ts)| (nonce.clone(), ts))
            .collect()
    }

    /// Alias for [`Self::seen`], returning remembered `(nonce, timestamp)`
    /// entries in newest-first order.
    #[must_use]
    pub fn entries(&self) -> Vec<(Vec<u8>, u64)> {
        self.seen()
    }

    /// Returns the monotonic high-water clock observed by this cache.
    #[must_use]
    pub const fn max_seen_now(&self) -> u64 {
        self.max_seen_now
    }

    /// Returns the configured maximum entry capacity.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Advances the high-water clock to `max(max_seen_now, now)` and drops
    /// entries older than the freshness window (`Terrane.Format.Token.Replay.prune`).
    ///
    /// Runs in O(k log N) where `k` is the number of expired entries.
    pub fn prune(&mut self, now: u64) {
        self.max_seen_now = self.max_seen_now.max(now);
        let effective_now = self.max_seen_now;
        while let Some(&(ts, _, _)) = self.expiry_index.first() {
            if entry_live(effective_now, ts) {
                break;
            }
            let Some((expired_ts, expired_seq, nonce)) = self.expiry_index.pop_first() else {
                break;
            };
            if self.by_nonce.get(&nonce) == Some(&(expired_ts, expired_seq)) {
                self.by_nonce.remove(&nonce);
            }
        }
    }

    /// Returns whether `(timestamp, nonce)` may be accepted at `now`
    /// (`Terrane.Format.Token.Replay.accepts`), failing closed if the live
    /// cache has reached `max_entries`.
    #[must_use]
    pub fn accepts(&self, now: u64, timestamp: u64, nonce: &[u8]) -> bool {
        let effective_now = self.max_seen_now.max(now);
        if !fresh(effective_now, timestamp) {
            return false;
        }
        if self
            .by_nonce
            .get(nonce)
            .is_some_and(|&(ts, _)| entry_live(effective_now, ts))
        {
            return false;
        }
        if self.by_nonce.len() >= self.max_entries {
            let needed_evictions = self.by_nonce.len() - self.max_entries + 1;
            let mut expired = 0usize;
            for &(ts, _, _) in &self.expiry_index {
                if entry_live(effective_now, ts) {
                    break;
                }
                expired += 1;
                if expired >= needed_evictions {
                    return true;
                }
            }
            return false;
        }
        true
    }

    /// Records an accepted `(nonce, timestamp)` at `now`, advancing the
    /// high-water clock and pruning expired entries
    /// (`Terrane.Format.Token.Replay.record`).
    ///
    /// Returns `false` without mutating entries if the cache is already at
    /// `max_entries` after pruning (fail-closed cardinality bound).
    pub fn record(&mut self, now: u64, timestamp: u64, nonce: Vec<u8>) -> bool {
        self.prune(now);
        if self.by_nonce.len() >= self.max_entries {
            return false;
        }
        self.insert_entry(nonce, timestamp);
        true
    }

    /// Returns a new [`ReplayCache`] with `(nonce, timestamp)` recorded at `now`.
    #[must_use]
    pub fn recorded(&self, now: u64, timestamp: u64, nonce: Vec<u8>) -> Self {
        let mut next = self.clone();
        let _ = next.record(now, timestamp, nonce);
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::{authorize, job_block};
    use crate::pattern::Pattern;

    fn test_grant(domain: Domain, pat: &str, verbs: Vec<Verb>) -> Grant {
        let Some(pattern) = Pattern::parse_utf8(pat) else {
            panic!("valid pattern");
        };
        Grant {
            domain,
            pattern,
            verbs,
        }
    }

    #[test]
    fn ed25519_strict_token_chain_and_pop_roundtrip() {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let team = SigningKey::from_bytes(&[0x22; 32]);
        let job = SigningKey::from_bytes(&[0x33; 32]);
        let issuers = vec![issuer.verifying_key().to_bytes().to_vec()];

        let root = RootBlock {
            subject: b"team-build".to_vec(),
            grants: vec![test_grant(
                Domain::Public,
                "heads/**",
                vec![Verb::Commit, Verb::Fork],
            )],
            expiry: 10_000,
            holder: team.verifying_key().to_bytes().to_vec(),
        };

        let Ok(root_token) = issue_token_ed25519(&issuer, root) else {
            panic!("issue token");
        };
        let block = job_block(
            Domain::Public,
            vec![b"heads".to_vec(), b"main".to_vec()],
            vec![b"heads".to_vec(), b"pr".to_vec(), b"7".to_vec()],
            5_000,
            job.verifying_key().to_bytes().to_vec(),
        );
        let Ok(job_token) = attenuate_token_ed25519(&root_token, &team, block) else {
            panic!("attenuate");
        };

        // Token.id survives attenuation and matches double domain-prefixing.
        let Ok(root_id) = root_token.id() else {
            panic!("root id");
        };
        let Ok(job_id) = job_token.id() else {
            panic!("job id");
        };
        assert_eq!(root_id, job_id);

        // Header encode + decode round-trip within DoS limits.
        let Ok(auth_header) = encode_authorization_header(&job_token) else {
            panic!("auth header");
        };
        let Ok(decoded) = parse_authorization_header_within_limits(&auth_header) else {
            panic!("parse auth header");
        };
        assert_eq!(decoded, job_token);

        let req = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(vec![b"heads".to_vec(), b"pr".to_vec(), b"7".to_vec()]),
            verb: Verb::Commit,
        };
        let dummy_proof = Proof {
            timestamp: 1_000,
            nonce: vec![0xAB; NONCE_SIZE],
            signature: vec![0u8; SIGNATURE_SIZE],
        };
        let envelope = Envelope::of(b"PUT", b"/v1/public/refs/heads/pr/7", b"body", &dummy_proof);
        let Ok(proof) = sign_proof_ed25519(&job_token, &job, &req, &envelope) else {
            panic!("sign proof");
        };
        let Ok(proof_hdr) = proof.encode_header() else {
            panic!("proof header");
        };
        let Ok(parsed_proof) = Proof::parse_header(&proof_hdr) else {
            panic!("parse proof header");
        };
        assert_eq!(parsed_proof, proof);

        let scheme = Ed25519TokenScheme::new(&envelope);
        let epochs = |_: &Domain, _: &[Vec<u8>]| 0u64;
        assert!(authorize(
            &scheme,
            &issuers,
            1_000,
            epochs,
            &job_token,
            &req,
            &proof.signature
        ));

        // Moving the same proof to a different body fails binding.
        let tampered_env = Envelope::of(
            b"PUT",
            b"/v1/public/refs/heads/pr/7",
            b"other-body",
            &parsed_proof,
        );
        let tampered_scheme = Ed25519TokenScheme::new(&tampered_env);
        assert!(!authorize(
            &tampered_scheme,
            &issuers,
            1_000,
            epochs,
            &job_token,
            &req,
            &proof.signature
        ));

        // Job cannot commit to baseline.
        let baseline_commit = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
            verb: Verb::Commit,
        };
        let Ok(bad_proof) = sign_proof_ed25519(&job_token, &job, &baseline_commit, &envelope)
        else {
            panic!("sign");
        };
        assert!(!authorize(
            &scheme,
            &issuers,
            1_000,
            epochs,
            &job_token,
            &baseline_commit,
            &bad_proof.signature
        ));

        // Small-order public key and malleable signature scalar S >= L are rejected.
        assert!(!verify_ed25519_strict(&[0u8; 32], b"msg", &[0u8; 64]));
        let mut malleable_sig = proof.signature.clone();
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut carry = 0u16;
        for (s, l) in malleable_sig[32..].iter_mut().zip(L_LE.iter()) {
            let sum = u16::from(*s) + u16::from(*l) + carry;
            *s = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
        assert!(!authorize(
            &scheme,
            &issuers,
            1_000,
            epochs,
            &job_token,
            &req,
            &malleable_sig
        ));
    }

    #[test]
    fn replay_cache_monotonicity_overflow_and_cardinality_cap() {
        // Overflow-free freshness at u64::MAX and 0.
        assert!(fresh(u64::MAX, u64::MAX));
        assert!(fresh(u64::MAX, u64::MAX - SKEW_SECONDS));
        assert!(!fresh(u64::MAX, u64::MAX - SKEW_SECONDS - 1));
        assert!(fresh(0, SKEW_SECONDS));
        assert!(!fresh(0, SKEW_SECONDS + 1));

        // Monotonic high-water clock resists backward wall-clock steps (NTP jump).
        let mut cache = ReplayCache::with_capacity(2);
        let n1 = vec![0x01; NONCE_SIZE];
        let n2 = vec![0x02; NONCE_SIZE];
        let n3 = vec![0x03; NONCE_SIZE];

        assert!(cache.accepts(1_000, 1_000, &n1));
        assert!(cache.record(1_000, 1_000, n1.clone()));
        assert_eq!(cache.max_seen_now(), 1_000);

        // Even if the host clock jumps backward to 500, n1 is still refused
        // and an expired timestamp 699 relative to max_seen_now=1000 is refused.
        assert!(!cache.accepts(500, 1_000, &n1));
        assert!(!cache.accepts(500, 699, &n2));

        // Cardinality cap of 2 fails closed once two live entries are stored.
        assert!(cache.accepts(1_010, 1_010, &n2));
        assert!(cache.record(1_010, 1_010, n2));
        assert!(!cache.accepts(1_020, 1_020, &n3));
        assert!(!cache.record(1_020, 1_020, n3.clone()));

        // Once n1 expires (at now = 1301), capacity frees up and n3 is accepted.
        assert!(cache.accepts(1_301, 1_301, &n3));
        assert!(cache.record(1_301, 1_301, n3));
        assert_eq!(cache.seen().len(), 2);
    }

    #[test]
    fn base64url_strict_rejects_padding_and_nonzero_trailing_bits() {
        assert_eq!(base64url_encode(b""), b"");
        assert_eq!(base64url_decode(b""), Ok(vec![]));
        assert_eq!(base64url_decode(b"AA=="), Err(AuthzError::InvalidBase64Url));
        assert_eq!(base64url_decode(b"A"), Err(AuthzError::InvalidBase64Url));
        // 'B' has value 1 (non-zero lower 4 bits in a 2-char remainder).
        assert_eq!(base64url_decode(b"AB"), Err(AuthzError::InvalidBase64Url));
        // 'B' has value 1 (non-zero lower 2 bits in a 3-char remainder).
        assert_eq!(base64url_decode(b"AAB"), Err(AuthzError::InvalidBase64Url));
        // Standard base64 '+' and '/' are rejected.
        assert_eq!(base64url_decode(b"AA+/"), Err(AuthzError::InvalidBase64Url));
    }

    #[test]
    fn proof_parse_header_enforces_max_length_before_decoding() {
        let oversized = vec![b'A'; MAX_PROOF_HEADER_BYTES + 1];
        assert!(matches!(
            Proof::parse_header(&oversized),
            Err(AuthzError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn decode_token_within_limits_rejects_oversized_tokens_links_grants_caveats_and_patterns() {
        let base_grant = test_grant(Domain::Public, "heads/**", vec![Verb::Read]);
        let make_token = |subject: Vec<u8>, grants: Vec<Grant>, links: Vec<Link>| Token {
            root: RootBlock {
                subject,
                grants,
                expiry: 10_000,
                holder: vec![0x11; KEY_SIZE],
            },
            signature: vec![0x22; SIGNATURE_SIZE],
            links,
        };
        let make_link = |grants: Vec<Grant>, caveats: Vec<Caveat>| Link {
            block: Block {
                grants,
                caveats,
                holder: vec![0x33; KEY_SIZE],
            },
            signature: vec![0x44; SIGNATURE_SIZE],
        };

        // 1. > MAX_TOKEN_BYTES (16 KiB)
        let big_token = make_token(
            vec![b'a'; MAX_TOKEN_BYTES + 16],
            vec![base_grant.clone()],
            vec![],
        );
        let Ok(big_bytes) = encode_token(&big_token) else {
            panic!("encode oversized token");
        };
        assert!(big_bytes.len() > MAX_TOKEN_BYTES);
        assert!(!within_limits(&big_token, big_bytes.len()));
        assert!(matches!(
            decode_token_within_limits(&big_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));
        let Ok(big_hdr) = encode_authorization_header(&big_token) else {
            panic!("encode oversized auth header");
        };
        assert!(matches!(
            parse_authorization_header_within_limits(&big_hdr),
            Err(AuthzError::LimitExceeded { .. })
        ));

        // 2. > MAX_LINKS (16)
        let too_many_links = make_token(
            b"sub".to_vec(),
            vec![base_grant.clone()],
            (0..=MAX_LINKS)
                .map(|_| make_link(vec![base_grant.clone()], vec![]))
                .collect(),
        );
        let Ok(link_bytes) = encode_token(&too_many_links) else {
            panic!("encode too_many_links");
        };
        assert!(!within_limits(&too_many_links, link_bytes.len()));
        assert!(matches!(
            decode_token_within_limits(&link_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));

        // 3. > MAX_GRANTS_PER_BLOCK (64) in root and in link
        let too_many_root_grants = make_token(
            b"sub".to_vec(),
            vec![base_grant.clone(); MAX_GRANTS_PER_BLOCK + 1],
            vec![],
        );
        let Ok(root_grants_bytes) = encode_token(&too_many_root_grants) else {
            panic!("encode root grants");
        };
        assert!(matches!(
            decode_token_within_limits(&root_grants_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));

        let too_many_link_grants = make_token(
            b"sub".to_vec(),
            vec![base_grant.clone()],
            vec![make_link(
                vec![base_grant.clone(); MAX_GRANTS_PER_BLOCK + 1],
                vec![],
            )],
        );
        let Ok(link_grants_bytes) = encode_token(&too_many_link_grants) else {
            panic!("encode link grants");
        };
        assert!(matches!(
            decode_token_within_limits(&link_grants_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));

        // 4. > MAX_CAVEATS_PER_BLOCK (64)
        let too_many_caveats = make_token(
            b"sub".to_vec(),
            vec![base_grant.clone()],
            vec![make_link(
                vec![base_grant.clone()],
                vec![Caveat::Before(9_000); MAX_CAVEATS_PER_BLOCK + 1],
            )],
        );
        let Ok(caveat_bytes) = encode_token(&too_many_caveats) else {
            panic!("encode caveats");
        };
        assert!(matches!(
            decode_token_within_limits(&caveat_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));

        // 5. > MAX_PATTERN_SEGMENTS (64) in grant pattern and caveat pattern
        let deep_pattern = Pattern {
            segments: vec![Segment::Literal(b"s".to_vec()); MAX_PATTERN_SEGMENTS + 1],
            rest: false,
        };
        let deep_grant_token = make_token(
            b"sub".to_vec(),
            vec![Grant {
                domain: Domain::Public,
                pattern: deep_pattern.clone(),
                verbs: vec![Verb::Read],
            }],
            vec![],
        );
        let Ok(deep_grant_bytes) = encode_token(&deep_grant_token) else {
            panic!("encode deep grant");
        };
        assert!(matches!(
            decode_token_within_limits(&deep_grant_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));

        let deep_caveat_token = make_token(
            b"sub".to_vec(),
            vec![base_grant.clone()],
            vec![make_link(vec![base_grant], vec![Caveat::Ref(deep_pattern)])],
        );
        let Ok(deep_caveat_bytes) = encode_token(&deep_caveat_token) else {
            panic!("encode deep caveat");
        };
        assert!(matches!(
            decode_token_within_limits(&deep_caveat_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));
    }
}
