//! Canonical CBOR token codecs, unpadded base64url, HTTP `Authorization`,
//! `Terrane-Proof`, and `Terrane-Selector` headers, on-disk [`TokenBundle`]
//! codec, and request [`Envelope`] / [`Proof`] types (`Terrane.Format.Token`).
//!
//! # Wire formats
//!
//! ```text
//! token    [root, bytes signature, [link, ...]]
//! root     [text subject, [grant, ...], uint expiry, bytes holder]
//!        | [text subject, [grant, ...], uint expiry, bytes holder, claims]  (only when claims != [])
//! claims   [[text key, text value], ...]           strictly ascending by key
//! link     [block, bytes signature]
//! block    [[grant, ...], [caveat, ...], bytes holder]
//! grant    [domain, pattern, [verb, ...]]
//! domain   uint 0 (public) | text name (private)
//! pattern  [[segment, ...], uint 0 | uint 1]
//! segment  text name (literal) | uint 0 (*)
//! verb     uint: 0 read, 1 fork, 2 commit, 3 tag, 4 admin
//! caveat   [uint 0, uint time]
//!        | [uint 1, pattern]
//!        | [uint 3, [[text qualified_key, text value], ...]]  non-empty, strictly sorted by (k, v)
//!          (tag 2 is permanently reserved and rejected on decode)
//! bundle   [bytes encode_token(token), bytes secret_key(32)]
//!
//! Authorization: Terrane <base64url(token bytes)>
//! Terrane-Proof: <base64url(CBOR [uint timestamp, bytes nonce, bytes signature])>
//! Terrane-Selector: <base64url(selector CBOR bytes)>
//! ```

use sha2::{Digest as _, Sha256};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{valid_utf8, valid_utf8_name};
use terrane_format::domain::Domain;

use super::{
    KEY_SIZE, MAX_TOKEN_BYTES, NONCE_SIZE, SIGNATURE_SIZE, claims_sorted, pattern_valid,
    provenance_key_valid, provenance_sorted, segment_valid, well_formed, within_limits,
};
use crate::authz::{AuthzRequest, Block, Caveat, Grant, Link, RootBlock, Token, Verb};
use crate::error::AuthzError;
use crate::pattern::{Pattern, Segment};

/// Maximum accepted byte length of a `Terrane-Proof` HTTP header value before
/// base64url decoding (a valid proof header is at most 124 ASCII bytes).
pub const MAX_PROOF_HEADER_BYTES: usize = 256;

/// HTTP header name carrying the base64url-encoded token.
pub const AUTHORIZATION_HEADER: &str = "Authorization";

/// Prefix required at the start of an `Authorization` header value.
pub const AUTHORIZATION_SCHEME: &[u8] = b"Terrane ";

/// HTTP header name carrying the base64url-encoded proof of possession.
pub const PROOF_HEADER: &str = "Terrane-Proof";

/// HTTP header name carrying an explicit canonical CBOR `Provenance.Selector`
/// encoded as unpadded base64url (`Terrane.Format.Token.selectorHeaderName`).
pub const SELECTOR_HEADER: &str = "Terrane-Selector";

/// Maximum allowed byte length of a decoded canonical CBOR `Terrane-Selector`
/// payload (4 KiB) (`Terrane.Format.Token.maxSelectorBytes`).
pub const MAX_SELECTOR_BYTES: usize = 4096;

/// Maximum allowed character length of an unpadded base64url `Terrane-Selector`
/// HTTP header value (`ceil(4096 * 4 / 3) = 5462`), enforced before base64
/// decoding (`Terrane.Format.Token.maxSelectorHeaderChars`).
pub const MAX_SELECTOR_HEADER_CHARS: usize = 5462;

// ---------------------------------------------------------------------------
// CBOR representation
// ---------------------------------------------------------------------------

/// Encodes a [`Domain`] into its canonical CBOR wire representation
/// (`uint 0` for `public`, `text name` for `private/<name>`).
#[must_use]
pub fn domain_to_cbor(domain: &Domain) -> CborValue {
    match domain {
        Domain::Public => CborValue::Uint(0),
        Domain::Private(name) => CborValue::Text(name.clone()),
    }
}

/// Decodes a [`Domain`] from its canonical CBOR wire representation, validating
/// [`Domain::is_valid`].
///
/// # Errors
///
/// Returns [`AuthzError::InvalidLayout`] if the value is neither `uint 0` nor a
/// valid private domain name text string.
pub fn domain_from_cbor(value: &CborValue) -> Result<Domain, AuthzError> {
    match value {
        CborValue::Uint(0) => Ok(Domain::Public),
        CborValue::Text(name) => {
            let domain = Domain::Private(name.clone());
            if domain.is_valid() {
                Ok(domain)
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
            let seg = Segment::Literal(name.clone());
            if segment_valid(&seg) {
                Ok(seg)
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

    let pat = Pattern { segments, rest };
    if !pattern_valid(&pat) {
        return Err(AuthzError::InvalidLayout { kind: "pattern" });
    }
    Ok(pat)
}

fn path_to_cbor(path: &[Vec<u8>]) -> CborValue {
    CborValue::Array(path.iter().cloned().map(CborValue::Text).collect())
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

fn claims_to_cbor(claims: &[(Vec<u8>, Vec<u8>)]) -> CborValue {
    CborValue::Array(
        claims
            .iter()
            .map(|(k, v)| {
                CborValue::Array(vec![CborValue::Text(k.clone()), CborValue::Text(v.clone())])
            })
            .collect(),
    )
}

fn claim_pair_from_cbor(value: &CborValue) -> Result<(Vec<u8>, Vec<u8>), AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "claim" })?;
    if items.len() != 2 {
        return Err(AuthzError::InvalidLayout { kind: "claim" });
    }
    let key = items[0]
        .as_text_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "claim" })?;
    let val = items[1]
        .as_text_bytes()
        .ok_or(AuthzError::InvalidLayout { kind: "claim" })?;
    if !valid_utf8_name(key) || !valid_utf8(val) || val.contains(&0x00) {
        return Err(AuthzError::InvalidText {
            field: "root.claims",
        });
    }
    Ok((key.to_vec(), val.to_vec()))
}

type LabelPairs = Vec<(Vec<u8>, Vec<u8>)>;

fn claims_from_cbor(value: &CborValue) -> Result<LabelPairs, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "claims" })?;
    let mut claims = Vec::with_capacity(items.len());
    for item in items {
        claims.push(claim_pair_from_cbor(item)?);
    }
    if !claims_sorted(&claims) {
        return Err(AuthzError::InvalidLayout { kind: "claims" });
    }
    Ok(claims)
}

fn provenance_pair_from_cbor(value: &CborValue) -> Result<(Vec<u8>, Vec<u8>), AuthzError> {
    let items = value.as_array().ok_or(AuthzError::InvalidLayout {
        kind: "provenance caveat",
    })?;
    if items.len() != 2 {
        return Err(AuthzError::InvalidLayout {
            kind: "provenance caveat",
        });
    }
    let key = items[0].as_text_bytes().ok_or(AuthzError::InvalidLayout {
        kind: "provenance caveat",
    })?;
    let val = items[1].as_text_bytes().ok_or(AuthzError::InvalidLayout {
        kind: "provenance caveat",
    })?;
    if !provenance_key_valid(key) || !valid_utf8(val) || val.contains(&0x00) {
        return Err(AuthzError::InvalidText {
            field: "caveat.provenance",
        });
    }
    Ok((key.to_vec(), val.to_vec()))
}

fn provenance_labels_from_cbor(value: &CborValue) -> Result<LabelPairs, AuthzError> {
    let items = value.as_array().ok_or(AuthzError::InvalidLayout {
        kind: "provenance caveat",
    })?;
    let mut labels = Vec::with_capacity(items.len());
    for item in items {
        labels.push(provenance_pair_from_cbor(item)?);
    }
    if labels.is_empty() || !provenance_sorted(&labels) {
        return Err(AuthzError::InvalidLayout {
            kind: "provenance caveat",
        });
    }
    Ok(labels)
}

fn caveat_to_cbor(caveat: &Caveat) -> CborValue {
    match caveat {
        Caveat::Before(time) => CborValue::Array(vec![CborValue::Uint(0), CborValue::Uint(*time)]),
        Caveat::Ref(pattern) => {
            CborValue::Array(vec![CborValue::Uint(1), pattern_to_cbor(pattern)])
        }
        Caveat::Provenance(labels) => {
            CborValue::Array(vec![CborValue::Uint(3), claims_to_cbor(labels)])
        }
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
        // Retired CBOR caveat tag 2 (former epoch caveat) is permanently reserved
        // and unconditionally rejected for every payload shape.
        Some(CborValue::Uint(2)) => Err(AuthzError::InvalidLayout { kind: "caveat" }),
        Some(CborValue::Uint(3)) if items.len() == 2 => {
            Ok(Caveat::Provenance(provenance_labels_from_cbor(&items[1])?))
        }
        _ => Err(AuthzError::InvalidLayout { kind: "caveat" }),
    }
}

/// Converts a [`RootBlock`] to its canonical CBOR value (`Terrane.Format.Token.rootValue`).
///
/// Emits a 4-element array when `block.claims` is empty and a 5-element array
/// only when `block.claims` is non-empty.
#[must_use]
pub fn root_to_cbor(block: &RootBlock) -> CborValue {
    let mut fields = vec![
        CborValue::Text(block.subject.clone()),
        CborValue::Array(block.grants.iter().map(grant_to_cbor).collect()),
        CborValue::Uint(block.expiry),
        CborValue::Bytes(block.holder.clone()),
    ];
    if !block.claims.is_empty() {
        fields.push(claims_to_cbor(&block.claims));
    }
    CborValue::Array(fields)
}

fn root_from_cbor(value: &CborValue) -> Result<RootBlock, AuthzError> {
    let items = value
        .as_array()
        .ok_or(AuthzError::InvalidLayout { kind: "root block" })?;
    if items.len() != 4 && items.len() != 5 {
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

    let claims = if items.len() == 5 {
        let parsed = claims_from_cbor(&items[4])?;
        if parsed.is_empty() {
            return Err(AuthzError::InvalidLayout { kind: "root block" });
        }
        parsed
    } else {
        Vec::new()
    };

    Ok(RootBlock {
        subject: subject.to_vec(),
        grants,
        expiry,
        holder,
        claims,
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

/// Decodes a [`Token`] from its canonical 3-item [`CborValue`].
///
/// # Errors
///
/// Returns [`AuthzError::InvalidLayout`] if the array shape or any nested
/// field is invalid.
pub fn token_from_cbor(value: &CborValue) -> Result<Token, AuthzError> {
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
/// Enforces [`MAX_TOKEN_BYTES`] before decoding CBOR, canonical CBOR encoding,
/// RFC 8949 UTF-8 / `valid_utf8_name` on all text fields, 32-byte keys, 64-byte
/// signatures, [`within_limits`], and canonical re-encoding.
///
/// # Errors
///
/// Returns [`AuthzError::LimitExceeded`] if `bytes` or the decoded token exceeds
/// any wire bound, or another [`AuthzError`] on CBOR, schema, UTF-8, or
/// well-formedness failures.
pub fn decode_token(bytes: &[u8]) -> Result<Token, AuthzError> {
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(AuthzError::LimitExceeded {
            reason: "encoded token exceeds MAX_TOKEN_BYTES",
        });
    }
    let value = cbor_decode(bytes)?;
    let token = token_from_cbor(&value)?;
    if !well_formed(&token) {
        return Err(AuthzError::NotWellFormed);
    }
    if !within_limits(&token, bytes.len()) {
        return Err(AuthzError::LimitExceeded {
            reason: "token structure exceeds link, grant, caveat, claim, or pattern limits",
        });
    }
    if encode_token(&token)? != bytes {
        return Err(AuthzError::NotWellFormed);
    }
    Ok(token)
}

/// Strictly decodes a [`Token`] and enforces all wire DoS bounds
/// (`Terrane.Format.Token.withinLimits`).
///
/// Equivalent to [`decode_token`], which enforces all wire bounds.
///
/// # Errors
///
/// Returns [`AuthzError::LimitExceeded`] if `bytes` or the decoded token exceeds
/// any wire bound, or another [`AuthzError`] if decoding fails.
pub fn decode_token_within_limits(bytes: &[u8]) -> Result<Token, AuthzError> {
    decode_token(bytes)
}

/// Decodes a [`RootBlock`] from a canonical CBOR value, verifying strict
/// re-encoding equivalence (`Terrane.Format.Token.rootOf`).
///
/// # Errors
///
/// Returns [`AuthzError`] if `value` does not represent a canonical `RootBlock`.
pub fn root_from_cbor_strict(value: &CborValue) -> Result<RootBlock, AuthzError> {
    let root = root_from_cbor(value)?;
    let reencoded = root_to_cbor(&root);
    if !value.is_well_formed()
        || !reencoded.is_well_formed()
        || cbor_encode(&reencoded)? != cbor_encode(value)?
    {
        return Err(AuthzError::NotWellFormed);
    }
    Ok(root)
}

// ---------------------------------------------------------------------------
// On-disk TokenBundle codec (`Terrane.Format.Token.TokenBundle`)
// ---------------------------------------------------------------------------

/// A token bundle pairing a canonical [`Token`] with its 32-byte Ed25519 holder
/// private seed (`Terrane.Format.Token.TokenBundle`).
#[derive(Clone, PartialEq, Eq)]
pub struct TokenBundle {
    /// Capability token carried in the bundle.
    pub token: Token,
    /// 32-byte Ed25519 holder private seed matching `token.holder()`.
    pub secret_key: Vec<u8>,
}

impl std::fmt::Debug for TokenBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBundle")
            .field("token", &self.token)
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for TokenBundle {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.secret_key.zeroize();
    }
}

impl TokenBundle {
    /// Returns whether this bundle is wire-valid (`Terrane.Format.Token.TokenBundle.wellFormed`):
    /// the token is well-formed and within [`within_limits`], and `secret_key`
    /// is [`KEY_SIZE`] (`32`) bytes.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        if self.secret_key.len() != KEY_SIZE || !well_formed(&self.token) {
            return false;
        }
        encode_token(&self.token)
            .map(|encoded| within_limits(&self.token, encoded.len()))
            .unwrap_or(false)
    }

    /// Encodes this [`TokenBundle`] into canonical CBOR bytes
    /// `[bytes(encode_token(token)), bytes(secret_key)]`
    /// (`Terrane.Format.Token.encodeTokenBundle`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError::NotWellFormed`] if the bundle is not well-formed,
    /// or [`AuthzError::Cbor`] if serialization fails.
    pub fn encode(&self) -> Result<Vec<u8>, AuthzError> {
        if !self.is_well_formed() {
            return Err(AuthzError::NotWellFormed);
        }
        let token_bytes = encode_token(&self.token)?;
        let value = CborValue::Array(vec![
            CborValue::Bytes(token_bytes),
            CborValue::Bytes(self.secret_key.clone()),
        ]);
        Ok(cbor_encode(&value)?)
    }

    /// Strictly decodes a [`TokenBundle`] from canonical CBOR bytes
    /// (`Terrane.Format.Token.decodeTokenBundle`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError`] on malformed CBOR, invalid layout, wrong secret
    /// key length, or invalid inner token.
    pub fn decode(bytes: &[u8]) -> Result<Self, AuthzError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(AuthzError::InvalidLayout {
            kind: "token bundle",
        })?;
        if items.len() != 2 {
            return Err(AuthzError::InvalidLayout {
                kind: "token bundle",
            });
        }
        let tok_bytes = items[0].as_bytes().ok_or(AuthzError::InvalidLayout {
            kind: "token bundle",
        })?;
        let sk = items[1].as_bytes().ok_or(AuthzError::InvalidLayout {
            kind: "token bundle",
        })?;
        if sk.len() != KEY_SIZE {
            return Err(AuthzError::InvalidLength {
                field: "token_bundle.secret_key",
                expected: KEY_SIZE,
                actual: sk.len(),
            });
        }
        let token = decode_token(tok_bytes)?;
        let bundle = Self {
            token,
            secret_key: sk.to_vec(),
        };
        if bundle.encode()? != bytes {
            return Err(AuthzError::NotWellFormed);
        }
        Ok(bundle)
    }
}

// ---------------------------------------------------------------------------
// Request envelope and proof-of-possession payload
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
    /// Optional BLAKE3-256 digest of canonical CBOR `Provenance.Selector` bytes
    /// (`[]` when default selector is used, preserving the 7-element CBOR array;
    /// 32 bytes when an explicit selector is supplied, encoded as an 8th element).
    pub selector_hash: Vec<u8>,
}

impl Envelope {
    /// Builds an [`Envelope`] from raw HTTP request parts and a [`Proof`] with
    /// no explicit selector (`selector_hash = []`)
    /// (`Terrane.Format.Token.Envelope.of`).
    #[must_use]
    pub fn of(method: &[u8], target: &[u8], body: &[u8], proof: &Proof) -> Self {
        Self::of_with_selector(method, target, body, proof, &[])
    }

    /// Builds an [`Envelope`] from a precomputed SHA-256 `body_hash` (used by
    /// streaming HTTP upload handlers that hash incoming chunks without
    /// buffering the entire request body in RAM).
    #[must_use]
    pub fn from_body_hash(
        method: &[u8],
        target: &[u8],
        body_hash: Vec<u8>,
        proof: &Proof,
        selector_bytes: &[u8],
    ) -> Self {
        let selector_hash = if selector_bytes.is_empty() {
            Vec::new()
        } else {
            blake3::hash(selector_bytes).as_bytes().to_vec()
        };
        Self {
            method: method.to_vec(),
            target: target.to_vec(),
            body_hash,
            timestamp: proof.timestamp,
            nonce: proof.nonce.clone(),
            selector_hash,
        }
    }

    /// Builds an [`Envelope`] binding an optional canonical CBOR selector
    /// payload via BLAKE3-256 (`Terrane.Format.Token.Envelope.of`).
    #[must_use]
    pub fn of_with_selector(
        method: &[u8],
        target: &[u8],
        body: &[u8],
        proof: &Proof,
        selector_bytes: &[u8],
    ) -> Self {
        Self::from_body_hash(
            method,
            target,
            Sha256::digest(body).to_vec(),
            proof,
            selector_bytes,
        )
    }

    /// Returns whether `method` and `target` are valid UTF-8
    /// (`Terrane.Format.Token.Envelope.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_utf8(&self.method) && valid_utf8(&self.target)
    }
}

/// Proof-of-possession header payload (`Terrane.Format.Token.Proof`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Unix timestamp in seconds when the request was signed.
    pub timestamp: u64,
    /// Single-use 16-byte nonce.
    pub nonce: Vec<u8>,
    /// Final holder's 64-byte signature over [`super::Message::Request`].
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
// HTTP `Authorization` and `Terrane-Selector` headers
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

/// Parses an `Authorization: Terrane <...>` header value and enforces all
/// wire DoS bounds (`Terrane.Format.Token.parseAuthorization`).
///
/// # Errors
///
/// Returns [`AuthzError`] if the scheme prefix, base64url encoding, wire
/// limits, CBOR, or token well-formedness check fails.
pub fn parse_authorization_header(value: &[u8]) -> Result<Token, AuthzError> {
    parse_authorization_header_within_limits(value)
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
    decode_token(&bytes)
}

/// Encodes raw canonical CBOR selector bytes into an unpadded base64url
/// `Terrane-Selector` HTTP header value (`Terrane.Format.Token.selectorHeader`).
#[must_use]
pub fn encode_selector_header_bytes(selector_cbor_bytes: &[u8]) -> Vec<u8> {
    base64url_encode(selector_cbor_bytes)
}

/// Parses an unpadded base64url `Terrane-Selector` HTTP header value into raw
/// canonical CBOR selector bytes (`Terrane.Format.Token.parseSelectorHeader`).
///
/// Enforces [`MAX_SELECTOR_HEADER_CHARS`] before invoking base64url decoding
/// and rejects empty headers, padding, non-zero trailing bits, and decoded
/// payloads outside `1..=MAX_SELECTOR_BYTES`.
///
/// # Errors
///
/// Returns [`AuthzError::InvalidHeader`] if empty, [`AuthzError::LimitExceeded`]
/// if the header or decoded payload exceeds its limit, or
/// [`AuthzError::InvalidBase64Url`] on invalid base64url.
pub fn parse_selector_header_bytes(header_val: &[u8]) -> Result<Vec<u8>, AuthzError> {
    if header_val.is_empty() {
        return Err(AuthzError::InvalidHeader {
            header: SELECTOR_HEADER,
        });
    }
    if header_val.len() > MAX_SELECTOR_HEADER_CHARS {
        return Err(AuthzError::LimitExceeded {
            reason: "Terrane-Selector header exceeds MAX_SELECTOR_HEADER_CHARS",
        });
    }
    let decoded = base64url_decode(header_val)?;
    if decoded.is_empty() {
        return Err(AuthzError::InvalidHeader {
            header: SELECTOR_HEADER,
        });
    }
    if decoded.len() > MAX_SELECTOR_BYTES {
        return Err(AuthzError::LimitExceeded {
            reason: "decoded Terrane-Selector payload exceeds MAX_SELECTOR_BYTES",
        });
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn selector_header_bytes_enforces_limits_and_non_empty() {
        assert!(matches!(
            parse_selector_header_bytes(b""),
            Err(AuthzError::InvalidHeader { .. })
        ));
        let oversized = vec![b'A'; MAX_SELECTOR_HEADER_CHARS + 1];
        assert!(matches!(
            parse_selector_header_bytes(&oversized),
            Err(AuthzError::LimitExceeded { .. })
        ));
        let payload = vec![0xA1; MAX_SELECTOR_BYTES];
        let encoded = encode_selector_header_bytes(&payload);
        assert_eq!(encoded.len(), MAX_SELECTOR_HEADER_CHARS);
        assert_eq!(parse_selector_header_bytes(&encoded), Ok(payload));
    }
}
