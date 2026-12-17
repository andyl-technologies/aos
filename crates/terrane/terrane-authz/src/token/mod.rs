//! Wire encoding, signed preimages, HTTP headers, strict Ed25519 verification,
//! and replay protection for Terrane tokens (`Terrane.Format.Token`).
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
//!
//! Authorization: Terrane <base64url(token bytes)>
//! Terrane-Proof: <base64url(CBOR [uint timestamp, bytes nonce, bytes signature])>
//! Terrane-Selector: <base64url(selector CBOR bytes)>
//! ```
//!
//! Signed preimages prepend `"<domain>\0"` to the canonical CBOR payload:
//!
//! ```text
//! terrane-token-root-v1   root
//! terrane-token-block-v1  [bytes previous, block]
//! terrane-request-v1      [bytes previous, request, text method, text target,
//!                          bytes body_hash, uint timestamp, bytes nonce
//!                          (, bytes selector_hash)?]
//! ```

mod codec;
mod replay;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_core::base::{valid_utf8, valid_utf8_name};
use terrane_format::domain::Domain;

pub use self::codec::{
    AUTHORIZATION_HEADER, AUTHORIZATION_SCHEME, Envelope, MAX_PROOF_HEADER_BYTES,
    MAX_SELECTOR_BYTES, MAX_SELECTOR_HEADER_CHARS, PROOF_HEADER, Proof, SELECTOR_HEADER,
    TokenBundle, base64url_decode, base64url_encode, block_to_cbor, decode_token,
    decode_token_within_limits, domain_from_cbor, domain_to_cbor, encode_authorization_header,
    encode_selector_header_bytes, encode_token, parse_authorization_header,
    parse_authorization_header_within_limits, parse_selector_header_bytes, request_to_cbor,
    root_from_cbor_strict, root_to_cbor, token_from_cbor, token_to_cbor,
};
pub use self::replay::{
    DEFAULT_MAX_REPLAY_ENTRIES, DEFAULT_SHARDED_REPLAY_ENTRIES, MAX_FUTURE_SKEW_SECS,
    REPLAY_SHARD_COUNT, ReplayCache, ReplayTracker, SKEW_SECONDS, ShardedReplayCache, fresh,
    fresh_with_future_skew,
};
use crate::authz::{
    AuthzRequest, Block, Caveat, Grant, Preimage, RootBlock, Token, TokenSignatureScheme,
};
use crate::error::AuthzError;
use crate::pattern::{Pattern, Segment};

/// Required byte length of an Ed25519 public key (`Terrane.Format.Token.keySize`).
pub const KEY_SIZE: usize = 32;

/// Required byte length of an Ed25519 signature (`Terrane.Format.Token.signatureSize`).
pub const SIGNATURE_SIZE: usize = 64;

/// Required byte length of a proof-of-possession nonce (`Terrane.Format.Token.nonceSize`).
pub const NONCE_SIZE: usize = 16;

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

/// Maximum number of claims in a root authority block or provenance caveat
/// (`Terrane.Format.Token.maxClaims`).
pub const MAX_CLAIMS: usize = 64;

/// Qualified prefix for origin provenance labels (`origin.<name>`).
pub const ORIGIN_KEY_PREFIX: &[u8] = b"origin.";

/// Qualified prefix for endorsed provenance labels (`endorsed.<name>`).
pub const ENDORSED_KEY_PREFIX: &[u8] = b"endorsed.";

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

/// Returns whether `pattern` is wire-valid: every segment passes [`segment_valid`]
/// and the pattern is not empty (`([], false)`) (`Terrane.Format.Token.patternValid`).
#[must_use]
pub fn pattern_valid(pattern: &Pattern) -> bool {
    pattern.segments.iter().all(segment_valid) && (pattern.rest || !pattern.segments.is_empty())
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

/// Returns whether `claims` are strictly ascending by key
/// (`Terrane.Format.Token.claimsSorted`).
#[must_use]
pub fn claims_sorted(claims: &[(Vec<u8>, Vec<u8>)]) -> bool {
    claims.windows(2).all(|pair| pair[0].0 < pair[1].0)
}

/// Returns whether provenance caveat `labels` are strictly ascending by `(k, v)`
/// (`Terrane.Format.Token.provenanceSorted`).
#[must_use]
pub fn provenance_sorted(labels: &[(Vec<u8>, Vec<u8>)]) -> bool {
    labels.windows(2).all(|pair| pair[0] < pair[1])
}

/// Returns whether `key` is a valid qualified provenance caveat key:
/// `"origin.<valid_utf8_name>"` or `"endorsed.<valid_utf8_name>"`
/// (`Terrane.Format.Token.provenanceKeyValid`).
///
/// Forbids `"local.*"` and unscoped keys.
#[must_use]
pub fn provenance_key_valid(key: &[u8]) -> bool {
    key.strip_prefix(ORIGIN_KEY_PREFIX)
        .is_some_and(valid_utf8_name)
        || key
            .strip_prefix(ENDORSED_KEY_PREFIX)
            .is_some_and(valid_utf8_name)
}

/// Returns whether `claims` are strictly sorted by unique `valid_utf8_name` keys
/// with NUL-free valid UTF-8 values (`Terrane.Format.Token.claimsValid`).
#[must_use]
pub fn claims_valid(claims: &[(Vec<u8>, Vec<u8>)]) -> bool {
    claims_sorted(claims)
        && claims
            .iter()
            .all(|(k, v)| valid_utf8_name(k) && valid_utf8(v) && !v.contains(&0x00))
}

/// Returns whether provenance caveat `labels` are non-empty, strictly sorted by
/// `(k, v)`, with valid qualified keys and NUL-free valid UTF-8 values
/// (`Terrane.Format.Token.provenanceLabelsValid`).
#[must_use]
pub fn provenance_labels_valid(labels: &[(Vec<u8>, Vec<u8>)]) -> bool {
    !labels.is_empty()
        && provenance_sorted(labels)
        && labels
            .iter()
            .all(|(k, v)| provenance_key_valid(k) && valid_utf8(v) && !v.contains(&0x00))
}

/// Returns whether `caveat`'s pattern or provenance labels are valid
/// (`Terrane.Format.Token.caveatValid`).
#[must_use]
pub fn caveat_valid(caveat: &Caveat) -> bool {
    match caveat {
        Caveat::Before(_) => true,
        Caveat::Ref(pattern) => pattern_valid(pattern),
        Caveat::Provenance(labels) => provenance_labels_valid(labels),
    }
}

/// Returns whether `block`'s subject, grants, and claims are valid
/// (`Terrane.Format.Token.rootValid`).
#[must_use]
pub fn root_valid(block: &RootBlock) -> bool {
    valid_utf8(&block.subject)
        && block.grants.iter().all(grant_valid)
        && claims_valid(&block.claims)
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
    token_to_cbor(token).is_well_formed() && sized(token) && token_valid(token)
}

/// Returns whether `pattern` stays within [`MAX_PATTERN_SEGMENTS`].
#[must_use]
pub fn pattern_within_limits(pattern: &Pattern) -> bool {
    pattern.segments.len() <= MAX_PATTERN_SEGMENTS
}

/// Returns whether `caveat` stays within pattern segment and claim bounds
/// (`Terrane.Format.Token.caveatWithinLimits`).
#[must_use]
pub fn caveat_within_limits(caveat: &Caveat) -> bool {
    match caveat {
        Caveat::Before(_) => true,
        Caveat::Ref(pattern) => pattern_within_limits(pattern),
        Caveat::Provenance(labels) => labels.len() <= MAX_CLAIMS,
    }
}

/// Returns whether `token` and its encoded wire length obey all DoS bounds
/// (`Terrane.Format.Token.withinLimits`).
#[must_use]
pub fn within_limits(token: &Token, encoded_len: usize) -> bool {
    encoded_len <= MAX_TOKEN_BYTES
        && token.links.len() <= MAX_LINKS
        && token.root.grants.len() <= MAX_GRANTS_PER_BLOCK
        && token.root.claims.len() <= MAX_CLAIMS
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
// Signed messages, schemes, and Ed25519 helpers
// ---------------------------------------------------------------------------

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
            } => {
                let mut fields = vec![
                    CborValue::Bytes((*previous).to_vec()),
                    request_to_cbor(request),
                    CborValue::Text(envelope.method.clone()),
                    CborValue::Text(envelope.target.clone()),
                    CborValue::Bytes(envelope.body_hash.clone()),
                    CborValue::Uint(envelope.timestamp),
                    CborValue::Bytes(envelope.nonce.clone()),
                ];
                if !envelope.selector_hash.is_empty() {
                    fields.push(CborValue::Bytes(envelope.selector_hash.clone()));
                }
                CborValue::Array(fields)
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::{Link, Verb, authorize, catalog_read_path, job_block};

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

        let root = RootBlock::new(
            b"team-build".to_vec(),
            vec![test_grant(
                Domain::Public,
                "heads/**",
                vec![Verb::Commit, Verb::Fork],
            )],
            10_000,
            team.verifying_key().to_bytes().to_vec(),
        );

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
        let Ok(job_id) = job_token.id_blake3() else {
            panic!("job id");
        };
        assert_eq!(root_id, job_id);

        // Header encode + decode round-trip within DoS limits.
        let Ok(auth_header) = encode_authorization_header(&job_token) else {
            panic!("auth header");
        };
        let Ok(decoded) = parse_authorization_header(&auth_header) else {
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
        assert!(authorize(
            &scheme,
            &issuers,
            1_000,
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
            &job_token,
            &req,
            &proof.signature
        ));

        // Selector hash binding: adding a selector invalidates the proof signed without one.
        let selector_env = Envelope::of_with_selector(
            b"PUT",
            b"/v1/public/refs/heads/pr/7",
            b"body",
            &parsed_proof,
            b"selector-cbor",
        );
        assert_eq!(selector_env.selector_hash.len(), 32);
        let selector_scheme = Ed25519TokenScheme::new(&selector_env);
        assert!(!authorize(
            &selector_scheme,
            &issuers,
            1_000,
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
            &job_token,
            &req,
            &malleable_sig
        ));
    }

    #[test]
    fn decode_token_rejects_oversized_tokens_links_grants_caveats_claims_and_patterns() {
        let base_grant = test_grant(Domain::Public, "heads/**", vec![Verb::Read]);
        let make_token = |subject: Vec<u8>, grants: Vec<Grant>, links: Vec<Link>| Token {
            root: RootBlock {
                subject,
                grants,
                expiry: 10_000,
                holder: vec![0x11; KEY_SIZE],
                claims: Vec::new(),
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
            decode_token(&big_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));
        let Ok(big_hdr) = encode_authorization_header(&big_token) else {
            panic!("encode oversized auth header");
        };
        assert!(matches!(
            parse_authorization_header(&big_hdr),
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
            decode_token(&link_bytes),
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
            decode_token(&root_grants_bytes),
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
            decode_token(&link_grants_bytes),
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
            decode_token(&caveat_bytes),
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
            decode_token(&deep_grant_bytes),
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
            decode_token(&deep_caveat_bytes),
            Err(AuthzError::LimitExceeded { .. })
        ));

        // 6. catalog_read_path checks
        assert_eq!(
            catalog_read_path(b"refs", b"heads/main"),
            Some(vec![b"heads".to_vec(), b"main".to_vec()])
        );
        assert_eq!(catalog_read_path(b"refs", b"wal/w1"), None);
        assert_eq!(catalog_read_path(b"refs", b"heads"), None);
        assert_eq!(
            catalog_read_path(b"oci", b"app:latest"),
            Some(vec![b"catalog".to_vec(), b"oci".to_vec()])
        );
        assert_eq!(catalog_read_path(b"", b"k"), None);
    }
}
