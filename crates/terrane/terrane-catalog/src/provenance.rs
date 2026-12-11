//! Disjoint provenance trust scopes, digest-bound quorum endorsements,
//! deny-overrides recall sets with anti-resurrection pruning, authenticated
//! snapshot/timestamp freshness, and split-barrier label routing
//! (`Terrane.Provenance.*`).
//!
//! # Trust scopes
//!
//! ```text
//! origin.<key>     derived exclusively from issuer-signed root token claims
//! endorsed.<key>   derived from Ed25519-signed digest-bound quorum endorsements
//! local.<key>      asserted locally by the evaluating reader's policy context
//! ```
//!
//! Positive matches are strictly subordinated to negative exclusions
//! ([`RecallSet`]) via deny-overrides precedence. Each [`SelectionTier`]
//! separates cache-miss fallback (`allow_fallback_on_miss`) from recall
//! fallback (`allow_fallback_on_recall`), both defaulting to `false` (fail
//! closed).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use terrane_authz::{
    AuthzRequest, Token, TokenSignatureScheme, Verb, authorize, encode_token, well_formed,
    within_limits,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, valid_utf8, valid_utf8_name};
use terrane_format::commit::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519StrictScheme, SignatureScheme,
};
use terrane_format::domain::Domain;

use crate::CatalogError;
use crate::multimap::{Manifest, MultimapRecord, MultimapState};
use crate::wal::{
    AttributedEntry, CATALOG_ID_BYTES, EntryKind, OverlayResult, PullBudget, PulledSlot,
    default_token_origin_claims, domain_from_cbor, domain_hash, domain_to_cbor,
    scan_writer_slots_with_claims, valid_catalog_namespace, validate_pulled_segment,
};

/// Domain separation tag for positive endorsement signatures.
pub const ENDORSEMENT_DOMAIN: &[u8] = b"terrane-endorsement-v1";

/// Domain separation tag for canonical recall-set Merkle roots.
pub const RECALL_DOMAIN: &[u8] = b"terrane-recall-v1";

/// Domain separation tag for authenticated L1 snapshot signatures and digests.
pub const SNAPSHOT_DOMAIN: &[u8] = b"terrane-snapshot-v1";

/// Domain separation tag for short-TTL TUF-style timestamp signatures.
pub const TIMESTAMP_DOMAIN: &[u8] = b"terrane-timestamp-v1";

/// Disjoint Biscuit-style trust scopes for provenance labels
/// (`Terrane.Provenance.TrustScope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustScope {
    /// Derived exclusively from issuer-signed root token claims.
    Origin,
    /// Derived from Ed25519-signed digest-bound positive endorsement rules.
    Endorsed,
    /// Asserted locally by the reader's own policy context.
    LocalPolicy,
}

impl TrustScope {
    /// Returns the canonical textual prefix for this trust scope.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Origin => "origin.",
            Self::Endorsed => "endorsed.",
            Self::LocalPolicy => "local.",
        }
    }

    /// Returns the canonical byte prefix for this trust scope.
    #[must_use]
    pub const fn prefix_bytes(self) -> &'static [u8] {
        self.prefix().as_bytes()
    }
}

/// A validated provenance label enforcing `origin.*` / `endorsed.*` / `local.*`
/// scope prefix discipline (`Terrane.Provenance.ScopedLabel`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label {
    scope: TrustScope,
    key: Vec<u8>,
    value: Vec<u8>,
}

impl Label {
    /// Constructs a validated scoped [`Label`].
    ///
    /// Enforces that `key` satisfies [`valid_utf8_name`], does not itself begin
    /// with a scope prefix (`origin.`, `endorsed.`, or `local.`), and that
    /// `value` is `0x00`-free valid UTF-8.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLabel`] if `key` or `value` violates
    /// prefix, UTF-8, or `0x00`-free invariants.
    pub fn new(
        scope: TrustScope,
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, CatalogError> {
        let key = key.into();
        let value = value.into();

        if !valid_utf8_name(&key) {
            return Err(CatalogError::InvalidLabel {
                reason: "label key must satisfy valid_utf8_name",
            });
        }
        if key.starts_with(b"origin.")
            || key.starts_with(b"endorsed.")
            || key.starts_with(b"local.")
        {
            return Err(CatalogError::InvalidLabel {
                reason: "unqualified label key must not carry a scope prefix",
            });
        }
        if !valid_utf8(&value) || value.contains(&0x00) {
            return Err(CatalogError::InvalidLabel {
                reason: "label value must be valid NUL-free UTF-8",
            });
        }

        Ok(Self { scope, key, value })
    }

    /// Parses a qualified label name (`origin.<k>`, `endorsed.<k>`, or
    /// `local.<k>`) into a [`Label`], rejecting any unrecognized prefix.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLabel`] if `qualified_key` does not carry
    /// a recognized scope prefix or if the remaining key/value is invalid.
    pub fn from_qualified(
        qualified_key: &str,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, CatalogError> {
        if let Some(rest) = qualified_key.strip_prefix("origin.") {
            Self::new(TrustScope::Origin, rest.as_bytes().to_vec(), value)
        } else if let Some(rest) = qualified_key.strip_prefix("endorsed.") {
            Self::new(TrustScope::Endorsed, rest.as_bytes().to_vec(), value)
        } else if let Some(rest) = qualified_key.strip_prefix("local.") {
            Self::new(TrustScope::LocalPolicy, rest.as_bytes().to_vec(), value)
        } else {
            Err(CatalogError::InvalidLabel {
                reason: "qualified label key must begin with `origin.`, `endorsed.`, or `local.`",
            })
        }
    }

    /// Convenience constructor for an `origin.*` label.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLabel`] if key or value is invalid.
    pub fn origin(
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, CatalogError> {
        Self::new(TrustScope::Origin, key, value)
    }

    /// Convenience constructor for an `endorsed.*` label.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLabel`] if key or value is invalid.
    pub fn endorsed(
        key: impl Into<Vec<u8>>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, CatalogError> {
        Self::new(TrustScope::Endorsed, key, value)
    }

    /// Convenience constructor for a `local.*` label.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLabel`] if key or value is invalid.
    pub fn local(key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Result<Self, CatalogError> {
        Self::new(TrustScope::LocalPolicy, key, value)
    }

    /// Returns this label's trust scope.
    #[must_use]
    pub const fn scope(&self) -> TrustScope {
        self.scope
    }

    /// Returns the unqualified label key bytes.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Returns the label value bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Renders the fully qualified key `<scope>.<key>` bytes.
    #[must_use]
    pub fn qualified_key(&self) -> Vec<u8> {
        let prefix = self.scope.prefix_bytes();
        let mut out = Vec::with_capacity(prefix.len() + self.key.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&self.key);
        out
    }
}

/// Immutable content-bound target covered by a positive [`Endorsement`]
/// (`Terrane.Provenance.DigestTarget`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DigestTarget {
    /// 16-byte store/catalog identity blocking cross-store replay.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Disclosure domain owning the endorsed realization.
    pub domain: Domain,
    /// Catalog namespace (for example `"nix"` or `"reapi-ac"`).
    pub ns: Vec<u8>,
    /// Lookup key inside `ns`.
    pub key: Vec<u8>,
    /// Immutable content digest bound by the endorsement.
    pub content_id: Digest,
    /// Optional canonical closure digest binding transitive dependencies.
    pub closure_digest: Option<Digest>,
}

/// One Ed25519-signed positive endorsement asserting
/// `endorsed.<label_key> = label_value` for an immutable [`DigestTarget`]
/// (`Terrane.Provenance.Endorsement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endorsement {
    /// Exact immutable target bound by this endorsement.
    pub target: DigestTarget,
    /// Unqualified label key (emits `endorsed.<label_key>`).
    pub label_key: Vec<u8>,
    /// Label value bytes.
    pub label_value: Vec<u8>,
    /// Optional expiry timestamp in Unix seconds (live while `now < exp`).
    pub expires_at: Option<u64>,
    /// 32-byte Ed25519 public key of the endorser.
    pub endorser: [u8; ED25519_PUBLIC_KEY_LEN],
    /// 64-byte strict RFC 8032 Ed25519 signature over [`Self::signing_preimage`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl Endorsement {
    /// Returns whether all fields satisfy canonical well-formedness rules
    /// (`Terrane.Provenance.Endorsement.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.target.domain.is_valid()
            && valid_catalog_namespace(&self.target.ns)
            && !self.target.key.contains(&0x00)
            && Label::endorsed(self.label_key.clone(), self.label_value.clone()).is_ok()
    }

    /// Returns whether this endorsement is live at Unix timestamp `now`.
    #[must_use]
    pub const fn is_live_at(&self, now: u64) -> bool {
        match self.expires_at {
            None => true,
            Some(exp) => now < exp,
        }
    }

    /// Converts the signed payload fields of this endorsement to canonical CBOR.
    #[must_use]
    pub fn payload_cbor(&self) -> CborValue {
        let clos_val = match self.target.closure_digest {
            None => CborValue::Uint(0),
            Some(d) => CborValue::Bytes(d.as_bytes().to_vec()),
        };
        let exp_val = match self.expires_at {
            None => CborValue::Uint(0),
            Some(exp) => CborValue::Array(vec![CborValue::Uint(1), CborValue::Uint(exp)]),
        };
        CborValue::Array(vec![
            CborValue::Bytes(self.target.catalog_id.to_vec()),
            domain_to_cbor(&self.target.domain),
            CborValue::Bytes(self.target.ns.clone()),
            CborValue::Bytes(self.target.key.clone()),
            CborValue::Bytes(self.target.content_id.as_bytes().to_vec()),
            clos_val,
            CborValue::Bytes(self.label_key.clone()),
            CborValue::Bytes(self.label_value.clone()),
            exp_val,
            CborValue::Bytes(self.endorser.to_vec()),
        ])
    }

    /// Computes the domain-separated byte preimage signed by `self.endorser`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn signing_preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.payload_cbor())?;
        let mut out = Vec::with_capacity(ENDORSEMENT_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(ENDORSEMENT_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Creates and signs an [`Endorsement`] under strict RFC 8032 Ed25519.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidEndorsement`] if the target or label fails
    /// well-formedness checks, or [`CatalogError::Format`] / [`CatalogError::Cbor`]
    /// if key derivation or signing fails.
    pub fn sign(
        target: DigestTarget,
        label_key: Vec<u8>,
        label_value: Vec<u8>,
        expires_at: Option<u64>,
        secret_seed: &[u8; 32],
    ) -> Result<Self, CatalogError> {
        let scheme = Ed25519StrictScheme;
        let pk: [u8; ED25519_PUBLIC_KEY_LEN] =
            scheme.public_key(secret_seed)?.try_into().map_err(|_| {
                CatalogError::InvalidSignature {
                    reason: "derived endorser public key was not 32 bytes",
                }
            })?;

        let mut endorsement = Self {
            target,
            label_key,
            label_value,
            expires_at,
            endorser: pk,
            signature: [0u8; ED25519_SIGNATURE_LEN],
        };
        if !endorsement.is_well_formed() {
            return Err(CatalogError::InvalidEndorsement {
                reason: "endorsement target or label failed well-formedness checks",
            });
        }

        let preimage = endorsement.signing_preimage()?;
        let sig: [u8; ED25519_SIGNATURE_LEN] = scheme
            .sign(secret_seed, &preimage)?
            .try_into()
            .map_err(|_| CatalogError::InvalidSignature {
                reason: "produced endorsement signature was not 64 bytes",
            })?;
        endorsement.signature = sig;
        Ok(endorsement)
    }

    /// Verifies `self.is_well_formed()` and the strict RFC 8032 Ed25519
    /// signature over [`Self::signing_preimage`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if preimage encoding fails.
    pub fn verify(&self) -> Result<bool, CatalogError> {
        if !self.is_well_formed() {
            return Ok(false);
        }
        let preimage = self.signing_preimage()?;
        Ok(Ed25519StrictScheme.verify(&self.endorser, &preimage, &self.signature))
    }

    /// Encodes this endorsement to canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidEndorsement`] if not well-formed, or
    /// [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_well_formed() {
            return Err(CatalogError::InvalidEndorsement {
                reason: "cannot encode malformed endorsement",
            });
        }
        let val = CborValue::Array(vec![
            self.payload_cbor(),
            CborValue::Bytes(self.signature.to_vec()),
        ]);
        Ok(cbor_encode(&val)?)
    }

    /// Decodes a signed [`Endorsement`] from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] or [`CatalogError::InvalidEndorsement`]
    /// if the bytes are malformed.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let val = cbor_decode(bytes)?;
        let outer = val.as_array().ok_or(CatalogError::InvalidEndorsement {
            reason: "endorsement must be a 2-element CBOR array",
        })?;
        if outer.len() != 2 {
            return Err(CatalogError::InvalidEndorsement {
                reason: "endorsement must have [payload, signature]",
            });
        }
        let fields = outer[0]
            .as_array()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "endorsement payload must be a 10-element array",
            })?;
        if fields.len() != 10 {
            return Err(CatalogError::InvalidEndorsement {
                reason: "endorsement payload must have 10 elements",
            });
        }

        let signature: [u8; ED25519_SIGNATURE_LEN] = outer[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "endorsement signature must be bytes",
            })?
            .try_into()
            .map_err(|_| CatalogError::InvalidEndorsement {
                reason: "endorsement signature must be 64 bytes",
            })?;

        let catalog_id: [u8; CATALOG_ID_BYTES] = fields[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "catalog_id must be bytes",
            })?
            .try_into()
            .map_err(|_| CatalogError::InvalidEndorsement {
                reason: "catalog_id must be 16 bytes",
            })?;
        let domain = domain_from_cbor(&fields[1]).ok_or(CatalogError::InvalidEndorsement {
            reason: "invalid domain in endorsement",
        })?;
        let ns = fields[2]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "ns must be bytes",
            })?
            .to_vec();
        let key = fields[3]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "key must be bytes",
            })?
            .to_vec();
        let content_id = Digest::try_from(fields[4].as_bytes().ok_or(
            CatalogError::InvalidEndorsement {
                reason: "content_id must be bytes",
            },
        )?)
        .map_err(|_| CatalogError::InvalidEndorsement {
            reason: "content_id must be 32 bytes",
        })?;
        let closure_digest = match &fields[5] {
            CborValue::Uint(0) => None,
            CborValue::Bytes(bs) => Some(Digest::try_from(bs.as_slice()).map_err(|_| {
                CatalogError::InvalidEndorsement {
                    reason: "closure_digest must be 32 bytes",
                }
            })?),
            _ => {
                return Err(CatalogError::InvalidEndorsement {
                    reason: "invalid closure_digest encoding",
                });
            }
        };
        let label_key = fields[6]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "label_key must be bytes",
            })?
            .to_vec();
        let label_value = fields[7]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "label_value must be bytes",
            })?
            .to_vec();
        let expires_at = match &fields[8] {
            CborValue::Uint(0) => None,
            CborValue::Array(arr) if arr.len() == 2 && arr[0] == CborValue::Uint(1) => {
                let exp = arr[1].as_uint().ok_or(CatalogError::InvalidEndorsement {
                    reason: "expires_at must be uint",
                })?;
                Some(exp)
            }
            _ => {
                return Err(CatalogError::InvalidEndorsement {
                    reason: "invalid expires_at encoding",
                });
            }
        };
        let endorser: [u8; ED25519_PUBLIC_KEY_LEN] = fields[9]
            .as_bytes()
            .ok_or(CatalogError::InvalidEndorsement {
                reason: "endorser must be bytes",
            })?
            .try_into()
            .map_err(|_| CatalogError::InvalidEndorsement {
                reason: "endorser must be 32 bytes",
            })?;

        let endorsement = Self {
            target: DigestTarget {
                catalog_id,
                domain,
                ns,
                key,
                content_id,
                closure_digest,
            },
            label_key,
            label_value,
            expires_at,
            endorser,
            signature,
        };
        if !endorsement.is_well_formed() {
            return Err(CatalogError::InvalidEndorsement {
                reason: "decoded endorsement failed well-formedness checks",
            });
        }
        Ok(endorsement)
    }
}

/// Optional `t`-of-`n` quorum policy governing when positive endorsements emit
/// an `endorsed.<label_key> = label_value` label
/// (`Terrane.Provenance.QuorumPolicy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumPolicy {
    /// Unqualified label key to emit upon meeting `threshold`.
    pub label_key: Vec<u8>,
    /// Label value to emit upon meeting `threshold`.
    pub label_value: Vec<u8>,
    /// Authorized 32-byte Ed25519 endorser public keys.
    pub authorized_endorsers: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// Minimum distinct authorized endorser signatures required (`> 0`).
    pub threshold: usize,
}

/// Returns the deduplicated list of distinct authorized endorser keys that
/// validly signed `target` for `policy` with an unexpired endorsement at `now`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if preimage encoding fails during verification.
pub fn valid_signers_for(
    now: u64,
    policy: &QuorumPolicy,
    target: &DigestTarget,
    endorsements: &[Endorsement],
) -> Result<Vec<[u8; ED25519_PUBLIC_KEY_LEN]>, CatalogError> {
    let mut signers = BTreeSet::new();
    for e in endorsements {
        if e.is_live_at(now)
            && &e.target == target
            && e.label_key == policy.label_key
            && e.label_value == policy.label_value
            && policy.authorized_endorsers.contains(&e.endorser)
            && e.verify()?
        {
            signers.insert(e.endorser);
        }
    }
    Ok(signers.into_iter().collect())
}

/// Evaluates all [`QuorumPolicy`] rules against `target` at `now`, emitting
/// `endorsed.*` [`Label`]s strictly when `0 < threshold <= distinct_signers`.
///
/// # Errors
///
/// Returns [`CatalogError`] if verification fails or a policy carries an
/// invalid label name.
pub fn derive_endorsed_labels(
    now: u64,
    policies: &[QuorumPolicy],
    target: &DigestTarget,
    endorsements: &[Endorsement],
) -> Result<Vec<Label>, CatalogError> {
    let mut out = Vec::new();
    for p in policies {
        if p.threshold == 0 {
            continue;
        }
        let signers = valid_signers_for(now, p, target, endorsements)?;
        if signers.len() >= p.threshold {
            out.push(Label::endorsed(p.label_key.clone(), p.label_value.clone())?);
        }
    }
    Ok(out)
}

/// Candidate variant evaluated by the provenance router
/// (`Terrane.Provenance.Variant`).
///
/// `raw_signature` is separated from `(content_id, unsigned_payload_hash,
/// writer_token_id)` so recall matching is immune to signature malleability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    /// Catalog namespace.
    pub ns: Vec<u8>,
    /// Lookup key within `ns`.
    pub key: Vec<u8>,
    /// Deterministic 32-byte variant identifier.
    pub variant_id: Digest,
    /// Content-addressed payload digest.
    pub content_id: Digest,
    /// Canonical signature-free, timestamp-free unsigned payload digest.
    pub unsigned_payload_hash: Digest,
    /// Issuer-bound writer token identifier.
    pub writer_token_id: Digest,
    /// Raw signature bytes (never keyed on by [`RecallSet`]).
    pub raw_signature: Vec<u8>,
    /// Effective scoped labels across `origin.*`, `endorsed.*`, and `local.*`.
    pub labels: Vec<Label>,
    /// Bounded effective attestation timestamp.
    pub attested_at: u64,
    /// Surface-specific metadata bytes.
    pub metadata: Vec<u8>,
    /// Live realization or explicit deletion tombstone.
    pub kind: EntryKind,
}

impl Variant {
    /// Returns whether this variant carries every label required by `tier` and
    /// `required_local`.
    #[must_use]
    pub fn satisfies_tier(&self, required_local: &[Label], tier: &SelectionTier) -> bool {
        tier.required_labels
            .iter()
            .all(|req| self.labels.contains(req))
            && required_local.iter().all(|req| self.labels.contains(req))
    }
}

/// Deterministic total preference order between two admitted variants in the
/// same tier (`Terrane.Provenance.variantBetter`): strictly newer `attested_at`
/// wins, breaking ties by lexicographically smaller `variant_id`.
#[must_use]
pub fn variant_better(a: &Variant, b: &Variant) -> bool {
    a.attested_at > b.attested_at || (a.attested_at == b.attested_at && a.variant_id < b.variant_id)
}

/// Picks the single best variant from `variants` under [`variant_better`].
#[must_use]
pub fn pick_best_variant(variants: &[Variant]) -> Option<Variant> {
    let mut iter = variants.iter();
    let mut best = iter.next()?;
    for cand in iter {
        if variant_better(cand, best) {
            best = cand;
        }
    }
    Some(best.clone())
}

// ---------------------------------------------------------------------------
// Recall Sets, Anti-Resurrection Pruning, and Freshness
// ---------------------------------------------------------------------------

/// Target of a negative exclusion (recall, quarantine, or token revocation)
/// (`Terrane.Provenance.RecallTarget`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecallTarget {
    /// Recalls every variant carrying `content_id`.
    ContentDigest(Digest),
    /// Recalls every variant carrying canonical `unsigned_payload_hash`.
    UnsignedPayload(Digest),
    /// Revokes every variant produced by `id`, recording issuer-bound
    /// `token_expiry` for oracle-free tombstone GC.
    TokenId {
        /// Canonical `Token::id()` of the revoked root token.
        id: Digest,
        /// Issuer-signed `RootBlock::expiry` (never an attenuated `Caveat::Before`).
        token_expiry: u64,
    },
}

/// One active recall, quarantine, or revocation record
/// (`Terrane.Provenance.RecallEntry`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecallEntry {
    /// Target matched against candidate variants.
    pub target: RecallTarget,
    /// Human-readable reason bytes.
    pub reason: Vec<u8>,
    /// Server timestamp when the recall took effect.
    pub recalled_at: u64,
}

impl RecallEntry {
    /// Returns whether this recall entry matches `v` (ignoring `v.raw_signature`).
    #[must_use]
    pub fn matches(&self, v: &Variant) -> bool {
        match self.target {
            RecallTarget::ContentDigest(d) => v.content_id == d,
            RecallTarget::UnsignedPayload(d) => v.unsigned_payload_hash == d,
            RecallTarget::TokenId { id, .. } => v.writer_token_id == id,
        }
    }

    /// Converts this entry into canonical CBOR.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let target_val = match self.target {
            RecallTarget::ContentDigest(d) => CborValue::Array(vec![
                CborValue::Uint(0),
                CborValue::Bytes(d.as_bytes().to_vec()),
            ]),
            RecallTarget::UnsignedPayload(d) => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Bytes(d.as_bytes().to_vec()),
            ]),
            RecallTarget::TokenId { id, token_expiry } => CborValue::Array(vec![
                CborValue::Uint(2),
                CborValue::Bytes(id.as_bytes().to_vec()),
                CborValue::Uint(token_expiry),
            ]),
        };
        CborValue::Array(vec![
            target_val,
            CborValue::Bytes(self.reason.clone()),
            CborValue::Uint(self.recalled_at),
        ])
    }

    /// Encodes this entry to canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }
}

/// Observable storage drain status checked before pruning any recall tombstone
/// (`Terrane.Provenance.DrainState`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrainState {
    /// Variants still present in listed compacted L1 manifests.
    pub l1_variants: Vec<Variant>,
    /// Variants still present in listed L0 WAL segments.
    pub listed_wal_variants: Vec<Variant>,
    /// Current trusted object-store server time.
    pub now: u64,
    /// Object-store listing lag bound (`list_lag`).
    pub list_lag: u64,
    /// GC grace horizon (`grace`).
    pub grace: u64,
}

/// Active recall, quarantine, and token revocation set committed atomically
/// inside an L1 [`Snapshot`] (`Terrane.Provenance.RecallSet`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecallSet {
    /// Active recall entries.
    pub entries: Vec<RecallEntry>,
}

impl RecallSet {
    /// Creates an empty [`RecallSet`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns entries canonically sorted ascending by CBOR encoding and
    /// deduplicated (`Terrane.Provenance.canonicalizeRecalls`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if encoding any entry fails.
    pub fn canonicalize(&self) -> Result<Vec<RecallEntry>, CatalogError> {
        let mut by_bytes: BTreeMap<Vec<u8>, RecallEntry> = BTreeMap::new();
        for entry in &self.entries {
            let encoded = entry.encode()?;
            by_bytes.entry(encoded).or_insert_with(|| entry.clone());
        }
        Ok(by_bytes.into_values().collect())
    }

    /// Computes the order- and duplicate-independent BLAKE3 commitment over
    /// this recall set (`Terrane.Provenance.RecallSet.root`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn root(&self) -> Result<Digest, CatalogError> {
        let canonical = self.canonicalize()?;
        let items: Vec<CborValue> = canonical.iter().map(RecallEntry::to_cbor).collect();
        let encoded = cbor_encode(&CborValue::Array(items))?;
        Ok(domain_hash(RECALL_DOMAIN, &encoded))
    }

    /// Returns whether `v` is recalled, quarantined, or produced by a revoked
    /// token in `self`.
    #[must_use]
    pub fn is_recalled(&self, v: &Variant) -> bool {
        self.entries.iter().any(|r| r.matches(v))
    }

    /// Oracle-free tombstone GC predicate (`Terrane.Provenance.mayPruneTombstone`).
    ///
    /// - [`RecallTarget::ContentDigest`] and [`RecallTarget::UnsignedPayload`]
    ///   are **never** auto-pruned (returns `false`), preventing future-writer
    ///   resurrection.
    /// - [`RecallTarget::TokenId`] is prunable only once both
    ///   `recalled_at + list_lag + grace <= now` and
    ///   `token_expiry + max(list_lag, grace) <= now` have elapsed AND zero
    ///   matching variants remain in `drain.l1_variants` or
    ///   `drain.listed_wal_variants`.
    #[must_use]
    pub fn may_prune_tombstone(entry: &RecallEntry, drain: &DrainState) -> bool {
        match entry.target {
            RecallTarget::ContentDigest(_) | RecallTarget::UnsignedPayload(_) => false,
            RecallTarget::TokenId { token_expiry, .. } => {
                let recall_horizon = entry
                    .recalled_at
                    .saturating_add(drain.list_lag)
                    .saturating_add(drain.grace);
                let expiry_horizon = token_expiry.saturating_add(drain.list_lag.max(drain.grace));
                recall_horizon <= drain.now
                    && expiry_horizon <= drain.now
                    && drain.l1_variants.iter().all(|v| !entry.matches(v))
                    && drain.listed_wal_variants.iter().all(|v| !entry.matches(v))
            }
        }
    }

    /// Returns a new [`RecallSet`] retaining all entries that do not satisfy
    /// [`Self::may_prune_tombstone`] (`Terrane.Provenance.pruneRecalls`).
    #[must_use]
    pub fn prune(&self, drain: &DrainState) -> Self {
        Self {
            entries: self
                .entries
                .iter()
                .filter(|r| !Self::may_prune_tombstone(r, drain))
                .cloned()
                .collect(),
        }
    }
}

/// Returns whether `v` is recalled in `recalls`.
#[must_use]
pub fn is_recalled(recalls: &RecallSet, v: &Variant) -> bool {
    recalls.is_recalled(v)
}

/// Authenticated atomic L1 snapshot committing to `(catalog_id, domain,
/// manifest_seq, catalog_root, recall_root, manifest_hash)`
/// (`Terrane.Provenance.Snapshot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// 16-byte store/catalog identity.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Owning disclosure domain.
    pub domain: Domain,
    /// Bound L1 manifest sequence number (`> 0`).
    pub manifest_seq: u64,
    /// Bound L1 multimap tree root.
    pub catalog_root: Digest,
    /// Active recall set (canonically sorted and deduplicated).
    pub recalls: RecallSet,
    /// Committed Merkle root (`recalls.root()`).
    pub recall_root: Digest,
    /// Digest of the full [`Manifest`] (`Manifest::manifest_hash`).
    pub manifest_hash: Digest,
    /// Snapshot authority Ed25519 public key.
    pub signer: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Strict RFC 8032 Ed25519 signature over [`Self::signing_preimage`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl Snapshot {
    /// Computes the canonical CBOR array covered by the snapshot signature.
    #[must_use]
    pub fn payload_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.to_vec()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.manifest_seq),
            CborValue::Bytes(self.catalog_root.as_bytes().to_vec()),
            CborValue::Bytes(self.recall_root.as_bytes().to_vec()),
            CborValue::Bytes(self.manifest_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.signer.to_vec()),
        ])
    }

    /// Computes the domain-separated byte preimage signed by `self.signer`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn signing_preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.payload_cbor())?;
        let mut out = Vec::with_capacity(SNAPSHOT_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(SNAPSHOT_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Computes the canonical BLAKE3 digest of this snapshot (bound by
    /// [`Timestamp::snapshot_hash`]).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if preimage encoding fails.
    pub fn digest(&self) -> Result<Digest, CatalogError> {
        let preimage = self.signing_preimage()?;
        Ok(Digest::new(*blake3::hash(&preimage).as_bytes()))
    }

    /// Returns whether this snapshot satisfies structural and canonical recall
    /// ordering invariants (`Terrane.Provenance.Snapshot.wellFormed`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if canonicalizing recalls fails.
    pub fn is_well_formed(&self) -> Result<bool, CatalogError> {
        if !self.domain.is_valid() || self.manifest_seq == 0 {
            return Ok(false);
        }
        let canonical = self.recalls.canonicalize()?;
        if self.recalls.entries != canonical {
            return Ok(false);
        }
        Ok(self.recall_root == self.recalls.root()?)
    }

    /// Constructs and signs an atomic [`Snapshot`] bound to `manifest` and
    /// `recalls` using `secret_seed`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if `manifest` is invalid or signing fails.
    pub fn sign_for_manifest(
        manifest: &Manifest,
        recalls: RecallSet,
        secret_seed: &[u8; 32],
    ) -> Result<Self, CatalogError> {
        if !manifest.is_well_formed() {
            return Err(CatalogError::InvalidManifest {
                reason: "cannot sign Snapshot for malformed manifest",
            });
        }
        let canonical_entries = recalls.canonicalize()?;
        let canonical_recalls = RecallSet {
            entries: canonical_entries,
        };
        let recall_root = canonical_recalls.root()?;
        let manifest_hash = manifest.manifest_hash()?;

        let scheme = Ed25519StrictScheme;
        let signer: [u8; ED25519_PUBLIC_KEY_LEN] = scheme
            .public_key(secret_seed)?
            .try_into()
            .map_err(|_| CatalogError::InvalidSignature {
                reason: "derived snapshot public key was not 32 bytes",
            })?;

        let mut snap = Self {
            catalog_id: manifest.catalog_id,
            domain: manifest.domain.clone(),
            manifest_seq: manifest.seq,
            catalog_root: manifest.tree_root,
            recalls: canonical_recalls,
            recall_root,
            manifest_hash,
            signer,
            signature: [0u8; ED25519_SIGNATURE_LEN],
        };
        let preimage = snap.signing_preimage()?;
        let sig: [u8; ED25519_SIGNATURE_LEN] = scheme
            .sign(secret_seed, &preimage)?
            .try_into()
            .map_err(|_| CatalogError::InvalidSignature {
                reason: "produced snapshot signature was not 64 bytes",
            })?;
        snap.signature = sig;
        Ok(snap)
    }

    /// Verifies `self.is_well_formed()` and the strict Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if preimage or recall encoding fails.
    pub fn verify(&self) -> Result<bool, CatalogError> {
        if !self.is_well_formed()? {
            return Ok(false);
        }
        let preimage = self.signing_preimage()?;
        Ok(Ed25519StrictScheme.verify(&self.signer, &preimage, &self.signature))
    }
}

/// Short-TTL TUF-style signed timestamp binding `(catalog_id, domain,
/// snapshot_seq, snapshot_hash, issued_at, expires_at)`
/// (`Terrane.Provenance.Timestamp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    /// 16-byte store/catalog identity.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Owning disclosure domain.
    pub domain: Domain,
    /// Sequence number of the bound snapshot (`> 0`).
    pub snapshot_seq: u64,
    /// Canonical [`Snapshot::digest`] of the bound snapshot.
    pub snapshot_hash: Digest,
    /// Issuance time in Unix seconds.
    pub issued_at: u64,
    /// Expiry time in Unix seconds (must satisfy `issued_at <= expires_at`).
    pub expires_at: u64,
    /// Timestamp authority Ed25519 public key.
    pub signer: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Strict RFC 8032 Ed25519 signature over [`Self::signing_preimage`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl Timestamp {
    /// Returns whether this timestamp satisfies structural invariants.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.domain.is_valid() && self.snapshot_seq > 0 && self.issued_at <= self.expires_at
    }

    /// Converts the signed payload fields of this timestamp to canonical CBOR.
    #[must_use]
    pub fn payload_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.to_vec()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.snapshot_seq),
            CborValue::Bytes(self.snapshot_hash.as_bytes().to_vec()),
            CborValue::Uint(self.issued_at),
            CborValue::Uint(self.expires_at),
            CborValue::Bytes(self.signer.to_vec()),
        ])
    }

    /// Computes the domain-separated byte preimage signed by `self.signer`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn signing_preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.payload_cbor())?;
        let mut out = Vec::with_capacity(TIMESTAMP_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(TIMESTAMP_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Constructs and signs a [`Timestamp`] bound to `snapshot`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidFreshnessRecord`] if `issued_at > expires_at`,
    /// or [`CatalogError`] if key derivation or signing fails.
    pub fn sign_for_snapshot(
        snapshot: &Snapshot,
        issued_at: u64,
        expires_at: u64,
        secret_seed: &[u8; 32],
    ) -> Result<Self, CatalogError> {
        if issued_at > expires_at {
            return Err(CatalogError::InvalidFreshnessRecord {
                reason: "timestamp issued_at must be <= expires_at",
            });
        }
        let snapshot_hash = snapshot.digest()?;
        let scheme = Ed25519StrictScheme;
        let signer: [u8; ED25519_PUBLIC_KEY_LEN] = scheme
            .public_key(secret_seed)?
            .try_into()
            .map_err(|_| CatalogError::InvalidSignature {
                reason: "derived timestamp public key was not 32 bytes",
            })?;

        let mut ts = Self {
            catalog_id: snapshot.catalog_id,
            domain: snapshot.domain.clone(),
            snapshot_seq: snapshot.manifest_seq,
            snapshot_hash,
            issued_at,
            expires_at,
            signer,
            signature: [0u8; ED25519_SIGNATURE_LEN],
        };
        let preimage = ts.signing_preimage()?;
        let sig: [u8; ED25519_SIGNATURE_LEN] = scheme
            .sign(secret_seed, &preimage)?
            .try_into()
            .map_err(|_| CatalogError::InvalidSignature {
                reason: "produced timestamp signature was not 64 bytes",
            })?;
        ts.signature = sig;
        Ok(ts)
    }

    /// Verifies `self.is_well_formed()` and the strict Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if preimage encoding fails.
    pub fn verify(&self) -> Result<bool, CatalogError> {
        if !self.is_well_formed() {
            return Ok(false);
        }
        let preimage = self.signing_preimage()?;
        Ok(Ed25519StrictScheme.verify(&self.signer, &preimage, &self.signature))
    }
}

/// Reader freshness mode combined with orthogonal `local_floor_seq`
/// (`Terrane.Provenance.FreshnessMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FreshnessMode {
    /// Fail-closed mode requiring a fresh signed [`Timestamp`] whose age does
    /// not exceed `max_age_secs`.
    Strict {
        /// Maximum permitted age in seconds (`now <= issued_at + max_age_secs`).
        max_age_secs: u64,
    },
    /// Daemonless mode accepting an authenticated [`Snapshot`] at or above
    /// `local_floor_seq` without requiring a live [`Timestamp`].
    Monotonic,
}

/// Returns whether `mode` satisfies an environment's `min_freshness` ceiling
/// (`Terrane.Provenance.freshnessPolicyAllowed`).
#[must_use]
pub const fn freshness_policy_allowed(min_freshness: Option<u64>, mode: FreshnessMode) -> bool {
    match (min_freshness, mode) {
        (None, _) => true,
        (Some(_), FreshnessMode::Monotonic) => false,
        (Some(max_allowed), FreshnessMode::Strict { max_age_secs }) => max_age_secs <= max_allowed,
    }
}

/// Verifies snapshot authenticity, store/domain binding, orthogonal rollback
/// floor `local_floor_seq`, and (in `Strict` mode) short-TTL [`Timestamp`]
/// freshness (`Terrane.Provenance.checkFreshness`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if preimage or digest encoding fails.
#[allow(clippy::too_many_arguments)]
pub fn check_freshness(
    snapshot_keys: &[[u8; ED25519_PUBLIC_KEY_LEN]],
    ts_keys: &[[u8; ED25519_PUBLIC_KEY_LEN]],
    expected_catalog_id: &[u8; CATALOG_ID_BYTES],
    domain: &Domain,
    mode: FreshnessMode,
    local_floor_seq: u64,
    now: u64,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
) -> Result<bool, CatalogError> {
    if &snap.catalog_id != expected_catalog_id
        || &snap.domain != domain
        || snap.manifest_seq < local_floor_seq
        || !snapshot_keys.contains(&snap.signer)
        || !snap.verify()?
    {
        return Ok(false);
    }

    match mode {
        FreshnessMode::Monotonic => Ok(true),
        FreshnessMode::Strict { max_age_secs } => {
            let Some(t) = ts else {
                return Ok(false);
            };
            let snap_digest = snap.digest()?;
            if &t.catalog_id != expected_catalog_id
                || &t.domain != domain
                || !ts_keys.contains(&t.signer)
                || t.snapshot_seq != snap.manifest_seq
                || t.snapshot_hash != snap_digest
                || now < t.issued_at
                || now > t.expires_at
                || now > t.issued_at.saturating_add(max_age_secs)
            {
                return Ok(false);
            }
            t.verify()
        }
    }
}

// ---------------------------------------------------------------------------
// Split-Barrier Tier Routing
// ---------------------------------------------------------------------------

/// One permitted trust tier in a reader's [`Selector`]
/// (`Terrane.Provenance.Tier`).
///
/// Separate fail-closed fallback barriers govern pure misses
/// (`allow_fallback_on_miss`) versus recall evictions
/// (`allow_fallback_on_recall`), both defaulting to `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionTier {
    /// Human-readable tier name (for diagnostics and audit logs).
    pub name: String,
    /// Scoped labels that every candidate in this tier must satisfy.
    pub required_labels: Vec<Label>,
    /// Priority number (higher numbers are evaluated first; ties preserve input order).
    pub priority: u64,
    /// Explicit permission to fall back when this tier has zero matching
    /// variants (pure miss). Defaults to `false`.
    pub allow_fallback_on_miss: bool,
    /// Explicit permission to fall back when this tier had matching variants
    /// that were all recalled/revoked. Defaults to `false`.
    pub allow_fallback_on_recall: bool,
}

impl SelectionTier {
    /// Creates a new fail-closed [`SelectionTier`] with both fallback flags set
    /// to `false`.
    #[must_use]
    pub fn new(name: impl Into<String>, required_labels: Vec<Label>, priority: u64) -> Self {
        Self {
            name: name.into(),
            required_labels,
            priority,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }
    }
}

/// Reader selection policy over the labeled multimap
/// (`Terrane.Provenance.Selector`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    /// Explicit ordered list of permitted trust tiers.
    pub tiers: Vec<SelectionTier>,
    /// Reader-local required labels that must hold across every tier.
    pub required_local: Vec<Label>,
    /// Snapshot freshness policy (`Strict` or `Monotonic`).
    pub freshness: FreshnessMode,
    /// Orthogonal rollback floor enforced in all freshness modes.
    pub local_floor_seq: u64,
}

/// Evaluation environment for the provenance router (`Terrane.Provenance.RouterEnv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterEnv {
    /// 16-byte store/catalog identity.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Disclosure domain being queried.
    pub domain: Domain,
    /// Trusted token issuer Ed25519 public keys.
    pub issuers: Vec<Vec<u8>>,
    /// Trusted snapshot authority Ed25519 public keys.
    pub snapshot_keys: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// Trusted timestamp authority Ed25519 public keys.
    pub ts_keys: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// Current evaluation timestamp in Unix seconds.
    pub now: u64,
    /// Optional reader-policy freshness ceiling: when `Some(max_allowed)`,
    /// forbids `Monotonic` and any `Strict { max_age_secs }` exceeding `max_allowed`.
    pub min_freshness: Option<u64>,
}

/// Outcome returned by [`select`] and [`authorized_select`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionOutcome {
    /// A live, non-recalled variant won in `tier_name`.
    Selected {
        /// Winning variant.
        variant: Box<Variant>,
        /// Name of the tier that admitted the winning variant.
        tier_name: String,
    },
    /// A non-recalled deletion tombstone won in `tier_name`, suppressing older
    /// realizations and blocking lower-tier fallback.
    Deleted {
        /// Name of the tier where the winning tombstone matched.
        tier_name: String,
    },
    /// No variant matched; optionally records the tier whose miss barrier
    /// stopped fallback (`allow_fallback_on_miss == false`).
    Miss {
        /// Tier that halted fallback on miss, if any.
        blocked_by_tier: Option<String>,
    },
    /// Tier `tier_name` matched variants that were all recalled/revoked and
    /// had `allow_fallback_on_recall == false`.
    Recalled {
        /// Name of the tier whose recall barrier halted fallback.
        tier_name: String,
    },
    /// Freshness policy or snapshot/timestamp authentication failed.
    FreshnessRejected,
    /// Reader token authorization failed.
    Unauthorized,
    /// A transient L0 WAL sequence gap was observed; caller must reload L1.
    GapDetected {
        /// Writer identifier whose WAL chain had a gap.
        writer: Vec<u8>,
        /// Missing expected sequence number.
        expected_seq: u64,
    },
    /// Manifest, snapshot, and L1 tree root bindings did not agree.
    ManifestMismatch,
}

impl SelectionOutcome {
    /// Consumes the outcome and returns the selected [`Variant`] if
    /// [`Self::Selected`].
    #[must_use]
    pub fn into_variant(self) -> Option<Variant> {
        match self {
            Self::Selected { variant, .. } => Some(*variant),
            _ => None,
        }
    }

    /// Borrows the selected [`Variant`] if [`Self::Selected`].
    #[must_use]
    pub fn selected(&self) -> Option<&Variant> {
        match self {
            Self::Selected { variant, .. } => Some(variant.as_ref()),
            _ => None,
        }
    }
}

/// Stably sorts tiers descending by `priority` (preserving input order on
/// equal priorities) (`Terrane.Provenance.sortTiersDesc`).
#[must_use]
pub fn sort_tiers_desc(tiers: &[SelectionTier]) -> Vec<SelectionTier> {
    let mut sorted = tiers.to_vec();
    sorted.sort_by_key(|t| std::cmp::Reverse(t.priority));
    sorted
}

/// Evaluates tiers in descending priority order with deny-overrides recall
/// filtering, tombstone suppression, and separate miss/recall fallback barriers.
#[must_use]
pub fn select_from_tiers(
    required_local: &[Label],
    recalls: &RecallSet,
    key_variants: &[Variant],
    ordered_tiers: &[SelectionTier],
) -> SelectionOutcome {
    for tier in ordered_tiers {
        let tier_all: Vec<Variant> = key_variants
            .iter()
            .filter(|v| v.satisfies_tier(required_local, tier))
            .cloned()
            .collect();
        let tier_admitted: Vec<Variant> = tier_all
            .iter()
            .filter(|v| !is_recalled(recalls, v))
            .cloned()
            .collect();

        if let Some(win) = pick_best_variant(&tier_admitted) {
            return match win.kind {
                EntryKind::Live => SelectionOutcome::Selected {
                    variant: Box::new(win),
                    tier_name: tier.name.clone(),
                },
                EntryKind::Tombstone => SelectionOutcome::Deleted {
                    tier_name: tier.name.clone(),
                },
            };
        }

        if tier_all.is_empty() {
            if !tier.allow_fallback_on_miss {
                return SelectionOutcome::Miss {
                    blocked_by_tier: Some(tier.name.clone()),
                };
            }
        } else if !tier.allow_fallback_on_recall {
            return SelectionOutcome::Recalled {
                tier_name: tier.name.clone(),
            };
        }
    }

    SelectionOutcome::Miss {
        blocked_by_tier: None,
    }
}

/// Core deterministic authenticated label router over materialized [`Variant`]s
/// (`Terrane.Provenance.select`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if cryptographic freshness checking fails
/// while encoding preimages.
pub fn select(
    env: &RouterEnv,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    variants: &[Variant],
    selector: &Selector,
    ns: &[u8],
    key: &[u8],
) -> Result<SelectionOutcome, CatalogError> {
    if !freshness_policy_allowed(env.min_freshness, selector.freshness) {
        return Ok(SelectionOutcome::FreshnessRejected);
    }
    if !check_freshness(
        &env.snapshot_keys,
        &env.ts_keys,
        &env.catalog_id,
        &env.domain,
        selector.freshness,
        selector.local_floor_seq,
        env.now,
        snap,
        ts,
    )? {
        return Ok(SelectionOutcome::FreshnessRejected);
    }

    let key_variants: Vec<Variant> = variants
        .iter()
        .filter(|v| v.ns.as_slice() == ns && v.key.as_slice() == key)
        .cloned()
        .collect();
    let ordered = sort_tiers_desc(&selector.tiers);
    Ok(select_from_tiers(
        &selector.required_local,
        &snap.recalls,
        &key_variants,
        &ordered,
    ))
}

/// Canonical ref path `["catalog", ns]` checked when authorizing catalog reads.
#[must_use]
pub fn catalog_ref_path(ns: &[u8]) -> Vec<Vec<u8>> {
    vec![b"catalog".to_vec(), ns.to_vec()]
}

/// Materializes a [`Variant`] directly from a [`MultimapRecord`], deriving all
/// three trust scopes canonically (`Terrane.Provenance.variantOfRecord`).
///
/// # Errors
///
/// Returns [`CatalogError`] if any origin claim or endorsement fails label or
/// signature validation.
pub fn variant_of_record(
    env: &RouterEnv,
    policies: &[QuorumPolicy],
    local_labels: &[Label],
    endorsements: &[Endorsement],
    closure_digest: Option<Digest>,
    record: &MultimapRecord,
) -> Result<Variant, CatalogError> {
    let mut labels = Vec::new();
    for (k, v) in &record.value.origin_claims {
        if let Ok(lbl) = Label::origin(k.clone(), v.clone()) {
            labels.push(lbl);
        }
    }

    let target = DigestTarget {
        catalog_id: env.catalog_id,
        domain: env.domain.clone(),
        ns: record.key.ns.clone(),
        key: record.key.key.clone(),
        content_id: record.value.content_id,
        closure_digest,
    };
    let endorsed = derive_endorsed_labels(env.now, policies, &target, endorsements)?;
    labels.extend(endorsed);

    for local in local_labels {
        if local.scope() == TrustScope::LocalPolicy {
            labels.push(local.clone());
        }
    }

    Ok(Variant {
        ns: record.key.ns.clone(),
        key: record.key.key.clone(),
        variant_id: record.key.variant_id,
        content_id: record.value.content_id,
        unsigned_payload_hash: record.value.unsigned_payload_hash,
        writer_token_id: record.value.writer_token_id,
        raw_signature: Vec::new(),
        labels,
        attested_at: record.value.attested_at,
        metadata: record.value.metadata.clone(),
        kind: record.value.kind,
    })
}

/// Outcome of validating and scanning per-writer L0 WAL slots above an L1
/// manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalCollectionOutcome {
    /// All non-quarantined writers scanned cleanly.
    Ready {
        /// Validated L0 entries to overlay on top of L1.
        entries: Vec<AttributedEntry>,
        /// Writers quarantined due to chain corruption or persistent gaps.
        quarantined_writers: Vec<Vec<u8>>,
    },
    /// First-pass transient gap requiring the caller to reload L1.
    GapDetected {
        /// Writer whose chain reported the gap.
        writer: Vec<u8>,
        /// Missing expected sequence number.
        expected_seq: u64,
    },
    /// Duplicate writer keys in `pulled_by_writer` (split-entry equivocation guard).
    DuplicateWriter,
}

/// Validates and scans per-writer L0 WAL slots above `manifest`'s watermarks
/// (`Terrane.Provenance.collectValidatedWalEntriesWithQuarantine`).
///
/// Rejects duplicate writer keys, quarantines corrupt chains immediately
/// without blocking honest writers, and fails closed once on a transient gap
/// (`reloaded_after_gap == false`) before quarantining persistently gapped
/// writers on retry (`reloaded_after_gap == true`).
///
/// # Errors
///
/// Returns [`CatalogError`] if hashing segments fails.
#[allow(clippy::too_many_arguments)]
pub fn collect_validated_wal_entries<F>(
    issuers: &[Vec<u8>],
    budget: &PullBudget,
    expected_catalog_id: &[u8; CATALOG_ID_BYTES],
    domain: &Domain,
    manifest: &Manifest,
    pulled_by_writer: &[(Vec<u8>, Vec<PulledSlot>)],
    reloaded_after_gap: bool,
    origin_claims_for: &F,
) -> Result<WalCollectionOutcome, CatalogError>
where
    F: Fn(&Token) -> Vec<(Vec<u8>, Vec<u8>)>,
{
    let mut seen_writers = BTreeSet::new();
    for (writer, _) in pulled_by_writer {
        if !seen_writers.insert(writer.as_slice()) {
            return Ok(WalCollectionOutcome::DuplicateWriter);
        }
    }

    let mut entries = Vec::new();
    let mut quarantined_writers = Vec::new();

    for (writer, raw_slots) in pulled_by_writer {
        let mut validated_slots = Vec::with_capacity(raw_slots.len());
        for slot in raw_slots {
            match slot {
                PulledSlot::Corrupt(seq) => validated_slots.push(PulledSlot::Corrupt(*seq)),
                PulledSlot::Valid(ps) => {
                    let ok = ps.segment.header.writer_id == *writer
                        && validate_pulled_segment(
                            issuers,
                            budget,
                            expected_catalog_id,
                            domain,
                            ps,
                        )
                        .is_ok();
                    if ok {
                        validated_slots.push(PulledSlot::Valid(ps.clone()));
                    } else {
                        validated_slots.push(PulledSlot::Corrupt(ps.key_seq));
                    }
                }
            }
        }

        let wm = manifest.watermark_of(writer);
        match scan_writer_slots_with_claims(writer, &wm, &validated_slots, origin_claims_for)? {
            OverlayResult::Ok {
                entries: writer_entries,
                ..
            } => entries.extend(writer_entries),
            OverlayResult::CorruptChain { .. } => {
                quarantined_writers.push(writer.clone());
            }
            OverlayResult::GapDetected {
                writer: gap_writer,
                expected_seq,
            } => {
                if reloaded_after_gap {
                    quarantined_writers.push(gap_writer);
                } else {
                    return Ok(WalCollectionOutcome::GapDetected {
                        writer: gap_writer,
                        expected_seq,
                    });
                }
            }
        }
    }

    Ok(WalCollectionOutcome::Ready {
        entries,
        quarantined_writers,
    })
}

/// Validates that `manifest`, `snap`, and `l1` agree on `catalog_id`, `domain`,
/// `seq`, `tree_root`, `recall_root`, and `manifest_hash`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if computing `l1.tree_root()` or
/// `manifest.manifest_hash()` fails.
pub fn verify_manifest_snapshot_binding(
    env: &RouterEnv,
    manifest: &Manifest,
    l1: &MultimapState,
    snap: &Snapshot,
) -> Result<bool, CatalogError> {
    if !manifest.is_well_formed() {
        return Ok(false);
    }
    if manifest.catalog_id != env.catalog_id
        || manifest.domain != env.domain
        || snap.catalog_id != env.catalog_id
        || snap.domain != env.domain
        || snap.manifest_seq != manifest.seq
        || snap.catalog_root != manifest.tree_root
        || snap.recall_root != manifest.recall_root
        || snap.manifest_hash != manifest.manifest_hash()?
        || l1.tree_root()? != manifest.tree_root
    {
        return Ok(false);
    }
    Ok(true)
}

/// Full end-to-end verified catalog selection (`Terrane.Provenance.authorizedSelect`):
///
/// 1. Validates `valid_catalog_namespace(ns)` and token wire well-formedness & limits.
/// 2. Authorizes `(env.domain, Some(["catalog", ns]), Verb::Read)` with `possession`.
/// 3. Enforces `freshness_policy_allowed` and full `Manifest <-> Snapshot <-> l1` binding.
/// 4. Pulls, validates, and scans per-writer L0 WAL slots above `manifest` watermarks.
/// 5. Overlays validated WAL entries onto `l1`, materializes all three trust
///    scopes via [`variant_of_record`], and runs [`select`].
///
/// # Errors
///
/// Returns [`CatalogError`] if CBOR encoding, hashing, or label derivation fails.
#[allow(clippy::too_many_arguments)]
pub fn authorized_select<S: TokenSignatureScheme>(
    auth_scheme: &S,
    env: &RouterEnv,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &MultimapState,
    budget: &PullBudget,
    pulled_by_writer: &[(Vec<u8>, Vec<PulledSlot>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: &[Label],
    endorsements: &[Endorsement],
    selector: &Selector,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
) -> Result<SelectionOutcome, CatalogError> {
    if !valid_catalog_namespace(ns) {
        return Ok(SelectionOutcome::Unauthorized);
    }
    let tok_bytes = encode_token(token)?;
    if !well_formed(token) || !within_limits(token, tok_bytes.len()) {
        return Ok(SelectionOutcome::Unauthorized);
    }

    let req = AuthzRequest {
        domain: env.domain.clone(),
        ref_name: Some(catalog_ref_path(ns)),
        verb: Verb::Read,
    };
    if !authorize(
        auth_scheme,
        &env.issuers,
        env.now,
        |_, _| 0,
        token,
        &req,
        possession,
    ) {
        return Ok(SelectionOutcome::Unauthorized);
    }
    if !freshness_policy_allowed(env.min_freshness, selector.freshness) {
        return Ok(SelectionOutcome::FreshnessRejected);
    }
    if !verify_manifest_snapshot_binding(env, manifest, l1, snap)? {
        return Ok(SelectionOutcome::ManifestMismatch);
    }

    let l0_entries = match collect_validated_wal_entries(
        &env.issuers,
        budget,
        &env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
        &default_token_origin_claims,
    )? {
        WalCollectionOutcome::Ready { entries, .. } => entries,
        WalCollectionOutcome::GapDetected {
            writer,
            expected_seq,
        } => {
            return Ok(SelectionOutcome::GapDetected {
                writer,
                expected_seq,
            });
        }
        WalCollectionOutcome::DuplicateWriter => return Ok(SelectionOutcome::ManifestMismatch),
    };

    let overlaid = l1.overlay_attributed(&l0_entries)?;
    let mut variants = Vec::new();
    for rec in overlaid.lookup(ns, key) {
        variants.push(variant_of_record(
            env,
            policies,
            local_labels,
            endorsements,
            None,
            &rec,
        )?);
    }

    select(env, snap, ts, &variants, selector, ns, key)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use terrane_authz::{
        Ed25519TokenScheme, Envelope, Grant, Pattern, RootBlock, issue_token_ed25519,
        sign_proof_ed25519,
    };

    use super::*;
    use crate::multimap::{EntryValue, Hotcache, RecordKey};
    use crate::wal::GENESIS_HASH;

    fn make_env(snap_seed: &[u8; 32], ts_seed: &[u8; 32], now: u64) -> RouterEnv {
        let snap_pk = SigningKey::from_bytes(snap_seed).verifying_key().to_bytes();
        let ts_pk = SigningKey::from_bytes(ts_seed).verifying_key().to_bytes();
        RouterEnv {
            catalog_id: [0x42; 16],
            domain: Domain::Public,
            issuers: Vec::new(),
            snapshot_keys: vec![snap_pk],
            ts_keys: vec![ts_pk],
            now,
            min_freshness: None,
        }
    }

    fn make_signed_snap(
        catalog_id: [u8; 16],
        seq: u64,
        recalls: RecallSet,
        snap_seed: &[u8; 32],
    ) -> Snapshot {
        let state = MultimapState::new();
        let Ok(tree_root) = state.tree_root() else {
            panic!("tree_root");
        };
        let Ok(recall_root) = recalls.root() else {
            panic!("recall_root");
        };
        let manifest = Manifest {
            catalog_id,
            domain: Domain::Public,
            seq,
            prev_seq: if seq == 1 { 0 } else { seq - 1 },
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root,
            hotcache_hash: Digest::ZERO,
            compactor_epoch: 1,
            created_at: 1000,
        };
        let Ok(snap) = Snapshot::sign_for_manifest(&manifest, recalls, snap_seed) else {
            panic!("sign snap");
        };
        snap
    }

    fn make_variant(tag: u8, attested_at: u64, labels: Vec<Label>) -> Variant {
        Variant {
            ns: b"nix".to_vec(),
            key: b"pkg".to_vec(),
            variant_id: Digest::new([tag; 32]),
            content_id: Digest::new([tag.wrapping_add(10); 32]),
            unsigned_payload_hash: Digest::new([tag.wrapping_add(20); 32]),
            writer_token_id: Digest::new([tag.wrapping_add(30); 32]),
            raw_signature: vec![tag; 64],
            labels,
            attested_at,
            metadata: Vec::new(),
            kind: EntryKind::Live,
        }
    }

    #[test]
    fn label_scope_prefix_discipline_and_quorum_endorsement() {
        let Ok(orig) = Label::origin(b"builder", b"hydra") else {
            panic!("origin label");
        };
        assert_eq!(orig.qualified_key(), b"origin.builder");

        let Ok(parsed) = Label::from_qualified("endorsed.tier", b"gold") else {
            panic!("parsed label");
        };
        assert_eq!(parsed.scope(), TrustScope::Endorsed);
        assert_eq!(parsed.key(), b"tier");

        // Rejects double-prefixing, unknown prefixes, and NUL bytes.
        assert!(Label::origin(b"endorsed.spoof", b"1").is_err());
        assert!(Label::from_qualified("unknown.k", b"v").is_err());
        assert!(Label::local(b"k", b"bad\0val").is_err());

        // 2-of-2 quorum endorsement requires 2 distinct authorized endorsers.
        let e1_seed = [0x11; 32];
        let e2_seed = [0x22; 32];
        let e1_pk = SigningKey::from_bytes(&e1_seed).verifying_key().to_bytes();
        let e2_pk = SigningKey::from_bytes(&e2_seed).verifying_key().to_bytes();

        let target = DigestTarget {
            catalog_id: [0x42; 16],
            domain: Domain::Public,
            ns: b"nix".to_vec(),
            key: b"pkg".to_vec(),
            content_id: Digest::new([0xAA; 32]),
            closure_digest: None,
        };

        let Ok(sig1) = Endorsement::sign(
            target.clone(),
            b"tier".to_vec(),
            b"gold".to_vec(),
            Some(2000),
            &e1_seed,
        ) else {
            panic!("sign e1");
        };
        let Ok(sig2) = Endorsement::sign(
            target.clone(),
            b"tier".to_vec(),
            b"gold".to_vec(),
            Some(2000),
            &e2_seed,
        ) else {
            panic!("sign e2");
        };

        let policy = QuorumPolicy {
            label_key: b"tier".to_vec(),
            label_value: b"gold".to_vec(),
            authorized_endorsers: vec![e1_pk, e2_pk],
            threshold: 2,
        };

        // Duplicate signature from e1 alone does not meet threshold 2.
        let Ok(only_e1) = derive_endorsed_labels(
            1500,
            std::slice::from_ref(&policy),
            &target,
            &[sig1.clone(), sig1.clone()],
        ) else {
            panic!("only_e1");
        };
        assert!(only_e1.is_empty());

        // Distinct e1 + e2 meets threshold 2 while live.
        let Ok(both) = derive_endorsed_labels(
            1500,
            std::slice::from_ref(&policy),
            &target,
            &[sig1.clone(), sig2.clone()],
        ) else {
            panic!("both");
        };
        assert_eq!(both, vec![parsed]);

        // Expired at now = 2000 -> empty.
        let Ok(expired) = derive_endorsed_labels(2000, &[policy], &target, &[sig1, sig2]) else {
            panic!("expired");
        };
        assert!(expired.is_empty());
    }

    #[test]
    fn split_miss_and_recall_fallback_barriers() {
        let snap_seed = [0x01; 32];
        let ts_seed = [0x02; 32];
        let env = make_env(&snap_seed, &ts_seed, 1000);

        let Ok(l_gold) = Label::endorsed(b"tier", b"gold") else {
            panic!("l_gold");
        };
        let Ok(l_silver) = Label::origin(b"tier", b"silver") else {
            panic!("l_silver");
        };

        let v_gold = make_variant(1, 900, vec![l_gold.clone()]);
        let v_silver = make_variant(2, 950, vec![l_silver.clone()]);

        // Tier 1 allows miss fallback, but FORBIDS recall fallback (default false).
        let mut t1 = SelectionTier::new("gold", vec![l_gold], 10);
        t1.allow_fallback_on_miss = true;
        assert!(!t1.allow_fallback_on_recall);
        let t2 = SelectionTier::new("silver", vec![l_silver], 5);

        let selector = Selector {
            tiers: vec![t2, t1],
            required_local: Vec::new(),
            freshness: FreshnessMode::Monotonic,
            local_floor_seq: 1,
        };

        // Case A: pure miss on Tier 1 -> falls back to Tier 2 (silver).
        let snap_clean = make_signed_snap(env.catalog_id, 1, RecallSet::empty(), &snap_seed);
        let Ok(miss_fb) = select(
            &env,
            &snap_clean,
            None,
            std::slice::from_ref(&v_silver),
            &selector,
            b"nix",
            b"pkg",
        ) else {
            panic!("select miss_fb");
        };
        assert_eq!(miss_fb.selected(), Some(&v_silver));

        // Case B: Tier 1 matched v_gold, which is RECALLED -> recall barrier
        // BLOCKS fallback to Tier 2 even though allow_fallback_on_miss == true!
        let recalls = RecallSet {
            entries: vec![RecallEntry {
                target: RecallTarget::ContentDigest(v_gold.content_id),
                reason: b"cve".to_vec(),
                recalled_at: 990,
            }],
        };
        let snap_rec = make_signed_snap(env.catalog_id, 2, recalls, &snap_seed);
        let Ok(rec_blocked) = select(
            &env,
            &snap_rec,
            None,
            &[v_gold, v_silver],
            &selector,
            b"nix",
            b"pkg",
        ) else {
            panic!("select rec_blocked");
        };
        assert_eq!(
            rec_blocked,
            SelectionOutcome::Recalled {
                tier_name: "gold".to_owned(),
            }
        );
    }

    #[test]
    fn recall_anti_resurrection_and_canonical_root() {
        let v = make_variant(5, 500, Vec::new());
        let r_content = RecallEntry {
            target: RecallTarget::ContentDigest(v.content_id),
            reason: b"compromised".to_vec(),
            recalled_at: 600,
        };
        let r_unsigned = RecallEntry {
            target: RecallTarget::UnsignedPayload(v.unsigned_payload_hash),
            reason: b"bad payload".to_vec(),
            recalled_at: 600,
        };
        let r_tok = RecallEntry {
            target: RecallTarget::TokenId {
                id: v.writer_token_id,
                token_expiry: 1000,
            },
            reason: b"leaked key".to_vec(),
            recalled_at: 600,
        };

        // Order- and duplicate-independent root.
        let rs_a = RecallSet {
            entries: vec![r_content.clone(), r_tok.clone(), r_content.clone()],
        };
        let rs_b = RecallSet {
            entries: vec![r_tok.clone(), r_content.clone()],
        };
        assert_eq!(rs_a.root(), rs_b.root());

        // Mutating raw_signature never evades recall.
        let mut malleable = v.clone();
        malleable.raw_signature = vec![0xFF; 64];
        assert!(rs_a.is_recalled(&malleable));

        // Anti-resurrection pruning:
        // 1. ContentDigest and UnsignedPayload NEVER prune even when empty & far in future.
        let full_rs = RecallSet {
            entries: vec![r_content.clone(), r_unsigned.clone(), r_tok.clone()],
        };
        let drained = DrainState {
            l1_variants: Vec::new(),
            listed_wal_variants: Vec::new(),
            now: 10_000,
            list_lag: 60,
            grace: 300,
        };
        let pruned_drained = full_rs.prune(&drained);
        assert_eq!(pruned_drained.entries.len(), 2);
        assert!(pruned_drained.entries.contains(&r_content));
        assert!(pruned_drained.entries.contains(&r_unsigned));
        assert!(!pruned_drained.entries.contains(&r_tok));

        // 2. TokenId does NOT prune while a matching variant still appears in L1 or WAL.
        let still_in_wal = DrainState {
            l1_variants: Vec::new(),
            listed_wal_variants: vec![v.clone()],
            now: 10_000,
            list_lag: 60,
            grace: 300,
        };
        assert!(full_rs.prune(&still_in_wal).is_recalled(&v));

        // 3. TokenId does NOT prune before `token_expiry + max(list_lag, grace)`.
        let too_early = DrainState {
            l1_variants: Vec::new(),
            listed_wal_variants: Vec::new(),
            now: 1200,
            list_lag: 60,
            grace: 300,
        };
        assert!(full_rs.prune(&too_early).entries.contains(&r_tok));
    }

    #[test]
    fn authorized_select_enforces_token_freshness_and_manifest_binding() {
        let issuer_seed = [0x01; 32];
        let reader_seed = [0x02; 32];
        let snap_seed = [0x03; 32];
        let ts_seed = [0x04; 32];

        let issuer_sk = SigningKey::from_bytes(&issuer_seed);
        let reader_sk = SigningKey::from_bytes(&reader_seed);
        let snap_pk = SigningKey::from_bytes(&snap_seed)
            .verifying_key()
            .to_bytes();
        let ts_pk = SigningKey::from_bytes(&ts_seed).verifying_key().to_bytes();

        let catalog_id = [0x77; 16];
        let env = RouterEnv {
            catalog_id,
            domain: Domain::Public,
            issuers: vec![issuer_sk.verifying_key().to_bytes().to_vec()],
            snapshot_keys: vec![snap_pk],
            ts_keys: vec![ts_pk],
            now: 1050,
            min_freshness: Some(120),
        };

        let mut l1 = MultimapState::new();
        let rk = RecordKey {
            ns: b"nix".to_vec(),
            key: b"hello".to_vec(),
            variant_id: Digest::new([0xAA; 32]),
        };
        let val = EntryValue {
            content_id: Digest::new([0xBB; 32]),
            unsigned_payload_hash: Digest::new([0xCC; 32]),
            writer_token_id: Digest::new([0xDD; 32]),
            metadata: Vec::new(),
            origin_claims: vec![(b"subject".to_vec(), b"ci".to_vec())],
            attested_at: 1000,
            kind: EntryKind::Live,
        };
        assert!(l1.insert(rk, val).is_ok());
        let Ok((hc, _)) = Hotcache::build(&l1, 8, 64) else {
            panic!("hc");
        };
        let Ok(hc_hash) = hc.digest() else {
            panic!("hc_hash");
        };
        let Ok(tree_root) = l1.tree_root() else {
            panic!("tree_root");
        };
        let Ok(recall_root) = RecallSet::empty().root() else {
            panic!("recall_root");
        };

        let manifest = Manifest {
            catalog_id,
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root,
            hotcache_hash: hc_hash,
            compactor_epoch: 1,
            created_at: 1000,
        };
        let Ok(snap) = Snapshot::sign_for_manifest(&manifest, RecallSet::empty(), &snap_seed)
        else {
            panic!("snap");
        };
        let Ok(ts) = Timestamp::sign_for_snapshot(&snap, 1000, 1200, &ts_seed) else {
            panic!("ts");
        };

        let root = RootBlock {
            subject: b"reader".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: Pattern::exact(catalog_ref_path(b"nix")),
                verbs: vec![Verb::Read],
            }],
            expiry: 2000,
            holder: reader_sk.verifying_key().to_bytes().to_vec(),
        };
        let Ok(token) = issue_token_ed25519(&issuer_sk, root) else {
            panic!("token");
        };
        let envelope = Envelope {
            method: b"GET".to_vec(),
            target: b"/v1/public/catalog/nix/hello".to_vec(),
            body_hash: vec![0u8; 32],
            timestamp: 1050,
            nonce: vec![0x55; 16],
        };
        let auth_req = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(catalog_ref_path(b"nix")),
            verb: Verb::Read,
        };
        let Ok(proof) = sign_proof_ed25519(&token, &reader_sk, &auth_req, &envelope) else {
            panic!("proof");
        };
        let auth_scheme = Ed25519TokenScheme::new(&envelope);

        let Ok(req_label) = Label::origin(b"subject", b"ci") else {
            panic!("req_label");
        };
        let selector = Selector {
            tiers: vec![SelectionTier::new("ci", vec![req_label], 10)],
            required_local: Vec::new(),
            freshness: FreshnessMode::Strict { max_age_secs: 100 },
            local_floor_seq: 1,
        };

        let Ok(outcome) = authorized_select(
            &auth_scheme,
            &env,
            &token,
            &proof.signature,
            &manifest,
            &l1,
            &PullBudget::standard(),
            &[],
            &snap,
            Some(&ts),
            &[],
            &[],
            &[],
            &selector,
            b"nix",
            b"hello",
            false,
        ) else {
            panic!("authorized_select");
        };
        assert!(outcome.selected().is_some());

        // Attempting to downgrade to Monotonic when env.min_freshness = Some(120) fails closed.
        let mut downgraded = selector;
        downgraded.freshness = FreshnessMode::Monotonic;
        let Ok(blocked) = authorized_select(
            &auth_scheme,
            &env,
            &token,
            &proof.signature,
            &manifest,
            &l1,
            &PullBudget::standard(),
            &[],
            &snap,
            Some(&ts),
            &[],
            &[],
            &[],
            &downgraded,
            b"nix",
            b"hello",
            false,
        ) else {
            panic!("downgraded");
        };
        assert_eq!(blocked, SelectionOutcome::FreshnessRejected);
    }
}
