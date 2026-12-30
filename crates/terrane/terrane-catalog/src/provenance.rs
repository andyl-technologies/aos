//! Disjoint trust scopes, digest-bound quorum endorsements, tiered provenance
//! routing, selector CBOR/HTTP codecs, and end-to-end authorized selection
//! (`Terrane.Provenance.Labels`, `Terrane.Provenance.Router`,
//! `Terrane.Wire.Body.selectorLayout`).
//!
//! # Wire layouts
//!
//! ```text
//! endorsement   = [[bytes(catalogId(16B)), domain, bytes(ns), bytes(key),
//!                   bytes(contentId(32B)), 0 | bytes(closureDigest(32B)),
//!                   bytes(labelKey), bytes(labelValue), 0 | [1, uint(expiresAt)],
//!                   bytes(endorser(32B))], bytes(signature(64B))]
//! scoped_label  = [uint(scope: 0|1|2), bytes(key), bytes(value)]
//! tier          = [bytes(name), [scoped_label, ...], uint(priority),
//!                  uint(allowMiss: 0|1), uint(allowRecall: 0|1)]
//! selector      = [[tier, ...], [scoped_label, ...], freshness_mode, uint(localFloorSeq)]
//! ```

use std::collections::{BTreeMap, BTreeSet};

use terrane_authz::token::{
    MAX_SELECTOR_BYTES, domain_from_cbor, domain_to_cbor, encode_selector_header_bytes,
    encode_token, parse_selector_header_bytes,
};
use terrane_authz::{
    AuthzRequest, CATALOG_SPACE, REFS_SPACE, Token, TokenSignatureScheme, Verb, authorize,
    catalog_read_path, well_formed, within_limits,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, valid_utf8, valid_utf8_name};
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::valid_catalog_namespace;
use terrane_format::records::STORE_UUID_LEN;

use crate::error::CatalogError;
use crate::hotcache::{Hotcache, VerifiedHotcache, hotcache_lookup};
use crate::multimap::{
    Manifest, Record, is_canonical, is_valid_multimap, lookup_records_sorted, manifest_hash,
    merge_records, multimap_root, normalize_records, prefix_scan_sorted, record_of_attributed,
};
use crate::recall::{
    FreshnessMode, RecallSet, Snapshot, Timestamp, check_freshness, effective_recalls, is_recalled,
};
use crate::wal::{
    AttributedEntry, Budget, EntryKind, ListedWalObject, OverlayResult, PulledSegment, WalEntry,
    digest_from_cbor, pull_writer_slots, scan_writer_slots, validate_segment,
};

/// Domain-separation prefix for signed positive endorsements.
pub const ENDORSEMENT_DOMAIN: &[u8] = b"terrane-endorsement-v1";

/// Disjoint Biscuit-style trust scopes for provenance labels
/// (`Terrane.Provenance.TrustScope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustScope {
    /// Derived exclusively from issuer-signed root token claims + verified WAL segment.
    Origin,
    /// Derived from signed positive endorsement rules bound to immutable digests.
    Endorsed,
    /// Supplied locally by the evaluating reader's own policy context.
    LocalPolicy,
}

impl TrustScope {
    /// Canonical CBOR uint tag (`0 = Origin`, `1 = Endorsed`, `2 = LocalPolicy`).
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Origin => 0,
            Self::Endorsed => 1,
            Self::LocalPolicy => 2,
        }
    }

    /// Decodes a CBOR uint tag into a [`TrustScope`].
    #[must_use]
    pub const fn from_tag(tag: u64) -> Option<Self> {
        match tag {
            0 => Some(Self::Origin),
            1 => Some(Self::Endorsed),
            2 => Some(Self::LocalPolicy),
            _ => None,
        }
    }

    /// Canonical textual namespace prefix for this scope.
    #[must_use]
    pub const fn prefix_bytes(self) -> &'static [u8] {
        match self {
            Self::Origin => b"origin.",
            Self::Endorsed => b"endorsed.",
            Self::LocalPolicy => b"local.",
        }
    }
}

/// A scoped provenance label `(scope, key, value)` (`Terrane.Provenance.ScopedLabel`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopedLabel {
    /// Disjoint trust scope.
    pub scope: TrustScope,
    /// Unscoped label name (e.g. `b"builder"`).
    pub key: Vec<u8>,
    /// Label value (e.g. `b"hydra"`).
    pub value: Vec<u8>,
}

impl ScopedLabel {
    /// Creates a new scoped label.
    #[must_use]
    pub const fn new(scope: TrustScope, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self { scope, key, value }
    }

    /// Renders `<scope>.<key>` (e.g. `b"origin.builder"`).
    #[must_use]
    pub fn qualified_key(&self) -> Vec<u8> {
        let prefix = self.scope.prefix_bytes();
        let mut out = Vec::with_capacity(prefix.len() + self.key.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&self.key);
        out
    }

    /// Converts this label into its canonical 3-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Uint(self.scope.tag()),
            CborValue::Bytes(self.key.clone()),
            CborValue::Bytes(self.value.clone()),
        ])
    }

    /// Decodes a [`ScopedLabel`] from canonical 3-item CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] on invalid tag or array shape.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "scoped_label",
        })?;
        if items.len() != 3 {
            return Err(CatalogError::InvalidLayout {
                kind: "scoped_label",
            });
        }
        let scope_tag = items[0].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "scoped_label",
        })?;
        let scope = TrustScope::from_tag(scope_tag).ok_or(CatalogError::InvalidLayout {
            kind: "scoped_label",
        })?;
        let key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "scoped_label",
            })?
            .to_vec();
        let val = items[2]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "scoped_label",
            })?
            .to_vec();
        Ok(Self {
            scope,
            key,
            value: val,
        })
    }
}

/// Derives `origin.*` labels strictly from the issuer-signed root claims of a
/// cryptographically validated [`PulledSegment`] containing `entry`
/// (`Terrane.Provenance.deriveOriginLabels`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn derive_origin_labels<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    ps: &PulledSegment,
    entry: &WalEntry,
) -> Vec<ScopedLabel>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    if validate_segment(
        sig_scheme,
        auth_scheme,
        issuers,
        budget,
        expected_catalog_id,
        domain,
        ps,
    ) && ps.segment.entries.contains(entry)
    {
        ps.segment
            .header
            .attribution_token()
            .root
            .claims
            .iter()
            .map(|(k, v)| ScopedLabel::new(TrustScope::Origin, k.clone(), v.clone()))
            .collect()
    } else {
        Vec::new()
    }
}

/// Immutable target bound by a positive [`Endorsement`]
/// (`Terrane.Provenance.DigestTarget`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestTarget {
    /// 16-byte catalog identity from `STORE`.
    pub catalog_id: Vec<u8>,
    /// Disclosure domain.
    pub domain: Domain,
    /// Catalog namespace.
    pub ns: Vec<u8>,
    /// Namespace-scoped key.
    pub key: Vec<u8>,
    /// Immutable content digest.
    pub content_id: Digest,
    /// Optional closure digest binding the entire reachable payload closure.
    pub closure_digest: Option<Digest>,
}

/// Signed positive endorsement asserting `endorsed.<label_key> = label_value`
/// for an immutable [`DigestTarget`] (`Terrane.Provenance.Endorsement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endorsement {
    /// Immutable store/domain/key/content target.
    pub target: DigestTarget,
    /// Unscoped endorsed label key.
    pub label_key: Vec<u8>,
    /// Endorsed label value.
    pub label_value: Vec<u8>,
    /// Optional expiry timestamp (`now < expires_at`).
    pub expires_at: Option<u64>,
    /// 32-byte endorser public key.
    pub endorser: Vec<u8>,
    /// 64-byte signature over [`Self::preimage`].
    pub signature: Vec<u8>,
}

impl Endorsement {
    /// Canonical 10-item CBOR value covered by `signature` (`endorsementValue`).
    #[must_use]
    pub fn signed_value(&self) -> CborValue {
        let clos_val = match self.target.closure_digest {
            None => CborValue::Uint(0),
            Some(d) => CborValue::Bytes(d.as_bytes().to_vec()),
        };
        let exp_val = match self.expires_at {
            None => CborValue::Uint(0),
            Some(exp) => CborValue::Array(vec![CborValue::Uint(1), CborValue::Uint(exp)]),
        };
        CborValue::Array(vec![
            CborValue::Bytes(self.target.catalog_id.clone()),
            domain_to_cbor(&self.target.domain),
            CborValue::Bytes(self.target.ns.clone()),
            CborValue::Bytes(self.target.key.clone()),
            CborValue::Bytes(self.target.content_id.as_bytes().to_vec()),
            clos_val,
            CborValue::Bytes(self.label_key.clone()),
            CborValue::Bytes(self.label_value.clone()),
            exp_val,
            CborValue::Bytes(self.endorser.clone()),
        ])
    }

    /// Canonical domain-separated signing preimage (`endorsementPreimage`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.signed_value())?;
        let mut out = Vec::with_capacity(ENDORSEMENT_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(ENDORSEMENT_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Returns whether this endorsement satisfies all structural invariants
    /// (`Endorsement.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.signed_value().is_well_formed()
            && self.target.catalog_id.len() == STORE_UUID_LEN
            && self.target.domain.is_valid()
            && valid_catalog_namespace(&self.target.ns)
            && valid_utf8_name(&self.label_key)
            && valid_utf8(&self.label_value)
            && !self.label_key.contains(&0x00)
            && !self.label_value.contains(&0x00)
            && self.endorser.len() == 32
            && self.signature.len() == 64
    }

    /// Returns whether this endorsement is live at time `now` (`Endorsement.liveAt`).
    #[must_use]
    pub const fn is_live_at(&self, now: u64) -> bool {
        match self.expires_at {
            None => true,
            Some(exp) => now < exp,
        }
    }

    /// Converts this endorsement into its canonical 2-item `[signed_value, signature]` CBOR value.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.signed_value(),
            CborValue::Bytes(self.signature.clone()),
        ])
    }

    /// Decodes an [`Endorsement`] from canonical CBOR (`endorsementLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or violated invariants.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let outer = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "endorsement",
        })?;
        if outer.len() != 2 {
            return Err(CatalogError::InvalidLayout {
                kind: "endorsement",
            });
        }
        let items = outer[0].as_array().ok_or(CatalogError::InvalidLayout {
            kind: "endorsement",
        })?;
        if items.len() != 10 {
            return Err(CatalogError::InvalidLayout {
                kind: "endorsement",
            });
        }
        let signature = outer[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();

        let catalog_id = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();
        let domain = domain_from_cbor(&items[1])?;
        let ns = items[2]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();
        let key = items[3]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();
        let content_id = digest_from_cbor(&items[4], "endorsement")?;
        let closure_digest = match &items[5] {
            CborValue::Uint(0) => None,
            v @ CborValue::Bytes(_) => Some(digest_from_cbor(v, "endorsement.closure_digest")?),
            _ => {
                return Err(CatalogError::InvalidLayout {
                    kind: "endorsement.closure_digest",
                });
            }
        };
        let label_key = items[6]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();
        let label_value = items[7]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();
        let expires_at = match &items[8] {
            CborValue::Uint(0) => None,
            CborValue::Array(pair) => match pair.as_slice() {
                [CborValue::Uint(1), CborValue::Uint(exp)] => Some(*exp),
                _ => {
                    return Err(CatalogError::InvalidLayout {
                        kind: "endorsement.expires_at",
                    });
                }
            },
            _ => {
                return Err(CatalogError::InvalidLayout {
                    kind: "endorsement.expires_at",
                });
            }
        };
        let endorser = items[9]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "endorsement",
            })?
            .to_vec();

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
            return Err(CatalogError::MalformedValue {
                kind: "endorsement",
            });
        }
        Ok(endorsement)
    }

    /// Encodes this endorsement into canonical CBOR bytes (`encodeEndorsement`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes an [`Endorsement`] from canonical CBOR bytes (`decodeEndorsement`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
    }

    /// Signs `self` in place with `sig_scheme` and `secret`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Format`] or [`CatalogError::Cbor`].
    pub fn sign<S: SignatureScheme>(
        &mut self,
        sig_scheme: &S,
        secret: &[u8],
    ) -> Result<(), CatalogError> {
        self.endorser = sig_scheme.public_key(secret)?;
        let pre = self.preimage()?;
        self.signature = sig_scheme.sign(secret, &pre)?;
        Ok(())
    }
}

/// Optional `t`-of-`n` quorum endorsement policy (`Terrane.Provenance.QuorumPolicy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumPolicy {
    /// Endorsed label key.
    pub label_key: Vec<u8>,
    /// Endorsed label value.
    pub label_value: Vec<u8>,
    /// Authorized endorser public keys.
    pub authorized_endorsers: Vec<Vec<u8>>,
    /// Minimum distinct valid signers required (`> 0`).
    pub threshold: usize,
}

/// Returns the distinct valid endorser public keys that signed `target` under
/// `policy` at time `now` (`Terrane.Provenance.validSignersFor`).
#[must_use]
pub fn valid_signers_for<S: SignatureScheme>(
    sig_scheme: &S,
    now: u64,
    policy: &QuorumPolicy,
    target: &DigestTarget,
    endorsements: &[Endorsement],
) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for e in endorsements {
        if !e.is_well_formed()
            || !e.is_live_at(now)
            || &e.target != target
            || e.label_key != policy.label_key
            || e.label_value != policy.label_value
            || !policy.authorized_endorsers.iter().any(|k| k == &e.endorser)
        {
            continue;
        }
        let Ok(pre) = e.preimage() else {
            continue;
        };
        if sig_scheme.verify(&e.endorser, &pre, &e.signature) && seen.insert(e.endorser.clone()) {
            out.push(e.endorser.clone());
        }
    }
    out
}

/// Evaluates `policies` against `target` at time `now`, emitting `endorsed.*`
/// labels whenever `0 < policy.threshold <= distinct_valid_signers`
/// (`Terrane.Provenance.deriveEndorsedLabels`).
#[must_use]
pub fn derive_endorsed_labels<S: SignatureScheme>(
    sig_scheme: &S,
    now: u64,
    policies: &[QuorumPolicy],
    target: &DigestTarget,
    endorsements: &[Endorsement],
) -> Vec<ScopedLabel> {
    policies
        .iter()
        .filter_map(|p| {
            let signers = valid_signers_for(sig_scheme, now, p, target, endorsements);
            if p.threshold > 0 && signers.len() >= p.threshold {
                Some(ScopedLabel::new(
                    TrustScope::Endorsed,
                    p.label_key.clone(),
                    p.label_value.clone(),
                ))
            } else {
                None
            }
        })
        .collect()
}

/// Derives all three disjoint trust scopes (`origin.*`, `endorsed.*`, `local.*`)
/// for one entry inside a pulled WAL segment (`Terrane.Provenance.effectiveLabels`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn effective_labels<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    now: u64,
    policies: &[QuorumPolicy],
    local_labels: &[(Vec<u8>, Vec<u8>)],
    ps: &PulledSegment,
    entry: &WalEntry,
    closure_digest: Option<Digest>,
    endorsements: &[Endorsement],
) -> Vec<ScopedLabel>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    let target = DigestTarget {
        catalog_id: expected_catalog_id.to_vec(),
        domain: domain.clone(),
        ns: entry.ns.clone(),
        key: entry.key.clone(),
        content_id: entry.content_id,
        closure_digest,
    };
    let mut labels = derive_origin_labels(
        sig_scheme,
        auth_scheme,
        issuers,
        budget,
        expected_catalog_id,
        domain,
        ps,
        entry,
    );
    labels.extend(derive_endorsed_labels(
        sig_scheme,
        now,
        policies,
        &target,
        endorsements,
    ));
    labels.extend(
        local_labels
            .iter()
            .map(|(k, v)| ScopedLabel::new(TrustScope::LocalPolicy, k.clone(), v.clone())),
    );
    labels
}

/// A catalog variant evaluated by provenance routing, recalls, and retention
/// (`Terrane.Provenance.Variant`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    /// Catalog namespace.
    pub ns: Vec<u8>,
    /// Namespace-scoped key.
    pub key: Vec<u8>,
    /// Deterministic 32-byte variant identifier.
    pub variant_id: Digest,
    /// Content-addressed payload digest.
    pub content_id: Digest,
    /// Signature-free, timestamp-free unsigned payload digest.
    pub unsigned_payload_hash: Digest,
    /// Content-addressed writer token identifier.
    pub writer_token_id: Digest,
    /// Raw signature bytes (excluded from recall matching).
    pub raw_signature: Vec<u8>,
    /// Derived scoped provenance labels (`origin.*`, `endorsed.*`, `local.*`).
    pub labels: Vec<ScopedLabel>,
    /// Bounded attestation timestamp (`effective_attested_at`).
    pub attested_at: u64,
    /// Opaque surface metadata bytes.
    pub metadata: Vec<u8>,
    /// Live mapping or tombstone.
    pub kind: EntryKind,
}

impl Variant {
    /// Returns whether this variant carries every label required by `tier` and
    /// `required_local` (`Variant.satisfiesTier`).
    #[must_use]
    pub fn satisfies_tier(&self, required_local: &[ScopedLabel], tier: &Tier) -> bool {
        tier.required_labels.iter().all(|l| self.labels.contains(l))
            && required_local.iter().all(|l| self.labels.contains(l))
    }
}

/// One trust tier in a reader's [`Selector`] (`Terrane.Provenance.Tier`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier {
    /// Human-readable tier name bytes.
    pub name: Vec<u8>,
    /// Scoped labels required for a variant to match this tier.
    pub required_labels: Vec<ScopedLabel>,
    /// Evaluation priority (higher values are tried first; equal values preserve order).
    pub priority: u64,
    /// Explicit permission to fall back when this tier has zero matching variants.
    pub allow_fallback_on_miss: bool,
    /// Explicit permission to fall back when all matching variants in this tier were recalled.
    pub allow_fallback_on_recall: bool,
}

impl Tier {
    /// Converts this tier into its canonical 5-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.name.clone()),
            CborValue::Array(
                self.required_labels
                    .iter()
                    .map(ScopedLabel::to_cbor)
                    .collect(),
            ),
            CborValue::Uint(self.priority),
            CborValue::Uint(u64::from(self.allow_fallback_on_miss)),
            CborValue::Uint(u64::from(self.allow_fallback_on_recall)),
        ])
    }

    /// Decodes a [`Tier`] from canonical 5-item CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] on invalid array shape or non-boolean flags.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "tier" })?;
        if items.len() != 5 {
            return Err(CatalogError::InvalidLayout { kind: "tier" });
        }
        let name = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "tier" })?
            .to_vec();
        let raw_labels = items[1]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "tier" })?;
        let mut required_labels = Vec::with_capacity(raw_labels.len());
        for raw_label in raw_labels {
            required_labels.push(ScopedLabel::from_cbor(raw_label)?);
        }
        let priority = items[2]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "tier" })?;
        let miss = items[3]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "tier" })?;
        let recall = items[4]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "tier" })?;
        if (miss != 0 && miss != 1) || (recall != 0 && recall != 1) {
            return Err(CatalogError::InvalidLayout { kind: "tier" });
        }
        Ok(Self {
            name,
            required_labels,
            priority,
            allow_fallback_on_miss: miss == 1,
            allow_fallback_on_recall: recall == 1,
        })
    }
}

/// Reader selection policy over the labeled multimap (`Terrane.Provenance.Selector`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    /// Ordered list of permitted trust tiers.
    pub tiers: Vec<Tier>,
    /// Reader-local required labels enforced across every tier.
    pub required_local: Vec<ScopedLabel>,
    /// Snapshot freshness mode (`Strict` or `Monotonic`).
    pub freshness: FreshnessMode,
    /// Orthogonal rollback floor enforced in both freshness modes.
    pub local_floor_seq: u64,
}

impl Selector {
    /// Converts this selector into its canonical 4-item [`CborValue`] (`selectorLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Array(self.tiers.iter().map(Tier::to_cbor).collect()),
            CborValue::Array(
                self.required_local
                    .iter()
                    .map(ScopedLabel::to_cbor)
                    .collect(),
            ),
            self.freshness.to_cbor(),
            CborValue::Uint(self.local_floor_seq),
        ])
    }

    /// Decodes a [`Selector`] from canonical 4-item CBOR (`selectorLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] on malformed CBOR.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "selector" })?;
        if items.len() != 4 {
            return Err(CatalogError::InvalidLayout { kind: "selector" });
        }
        let raw_tiers = items[0]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "selector" })?;
        let mut tiers = Vec::with_capacity(raw_tiers.len());
        for raw_tier in raw_tiers {
            tiers.push(Tier::from_cbor(raw_tier)?);
        }
        let raw_local = items[1]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "selector" })?;
        let mut required_local = Vec::with_capacity(raw_local.len());
        for raw_label in raw_local {
            required_local.push(ScopedLabel::from_cbor(raw_label)?);
        }
        let freshness = FreshnessMode::from_cbor(&items[2])?;
        let local_floor_seq = items[3]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "selector" })?;
        Ok(Self {
            tiers,
            required_local,
            freshness,
            local_floor_seq,
        })
    }

    /// Encodes this selector into canonical CBOR bytes (`encodeSelector`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`Selector`] from canonical CBOR bytes, enforcing
    /// `bytes.len() <= MAX_SELECTOR_BYTES` prior to decoding (`decodeSelector`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidHeader`] if `bytes` exceeds 4 KiB, or
    /// [`CatalogError`] on invalid CBOR/layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        if bytes.len() > MAX_SELECTOR_BYTES {
            return Err(CatalogError::InvalidHeader {
                reason: "selector CBOR payload exceeds 4096 bytes",
            });
        }
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
    }

    /// Encodes this selector into an unpadded base64url `Terrane-Selector`
    /// header value (`encodeSelectorHeader`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on encoding failure or size overflow.
    pub fn encode_header(&self) -> Result<String, CatalogError> {
        let bytes = self.encode()?;
        if bytes.len() > MAX_SELECTOR_BYTES {
            return Err(CatalogError::InvalidHeader {
                reason: "selector CBOR payload exceeds 4096 bytes",
            });
        }
        let header_bytes = encode_selector_header_bytes(&bytes);
        String::from_utf8(header_bytes).map_err(|_| CatalogError::InvalidHeader {
            reason: "base64url header is not valid UTF-8",
        })
    }

    /// Parses an unpadded base64url `Terrane-Selector` HTTP header value into a
    /// canonical [`Selector`] (`parseSelectorHeaderValue`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if the header exceeds the char/byte cap, has
    /// invalid base64url, or carries invalid selector CBOR.
    pub fn parse_header(header_value: &str) -> Result<Self, CatalogError> {
        let raw = parse_selector_header_bytes(header_value.as_bytes())?;
        Self::decode(&raw)
    }
}

/// Evaluation environment for the label router (`Terrane.Provenance.RouterEnv`).
pub struct RouterEnv<'a, S: SignatureScheme, A: TokenSignatureScheme> {
    /// 16-byte catalog identity from `STORE`.
    pub catalog_id: &'a [u8],
    /// Disclosure domain.
    pub domain: Domain,
    /// Signature scheme for WAL segments, endorsements, snapshots, and timestamps.
    pub sig_scheme: &'a S,
    /// Token signature scheme for capability tokens.
    pub auth_scheme: &'a A,
    /// Trusted token issuer public keys.
    pub issuers: &'a [Vec<u8>],
    /// Trusted snapshot authority public keys.
    pub snapshot_keys: &'a [Vec<u8>],
    /// Trusted timestamp authority public keys.
    pub ts_keys: &'a [Vec<u8>],
    /// Current evaluation time (seconds since Unix epoch).
    pub now: u64,
    /// Optional server/reader minimum freshness ceiling: when `Some(max_allowed)`,
    /// forbids `Monotonic` and any `Strict { max_age }` with `max_age > max_allowed`.
    pub min_freshness: Option<u64>,
}

/// Returns whether `mode` satisfies `min_freshness`
/// (`Terrane.Provenance.freshnessPolicyAllowed`).
#[must_use]
pub const fn freshness_policy_allowed(min_freshness: Option<u64>, mode: FreshnessMode) -> bool {
    match (min_freshness, mode) {
        (None, _) => true,
        (Some(_), FreshnessMode::Monotonic) => false,
        (Some(max_allowed), FreshnessMode::Strict { max_age }) => max_age <= max_allowed,
    }
}

/// Result of evaluating a single trust tier (`Terrane.Provenance.TierOutcome`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TierOutcome<T> {
    /// Tier selected a live winner.
    Selected(T),
    /// Tier hit an explicit deletion tombstone and blocks fallback unconditionally.
    Blocked,
    /// Tier had matching variants, all of which were recalled or revoked.
    Recalled,
    /// Tier had zero matching variants (pure cache miss).
    Missed,
}

/// Stable descending sort of tiers by `priority` (`Terrane.Provenance.sortTiersDesc`).
#[must_use]
pub fn sort_tiers_desc(tiers: &[Tier]) -> Vec<Tier> {
    let mut out = tiers.to_vec();
    out.sort_by_key(|tier| std::cmp::Reverse(tier.priority));
    out
}

/// Deterministic preference order between two admitted variants in the same
/// tier: strictly newer `attested_at`, then lexicographically smaller `variant_id`.
#[must_use]
pub fn variant_better(a: &Variant, b: &Variant) -> bool {
    a.attested_at > b.attested_at
        || (a.attested_at == b.attested_at && a.variant_id.as_bytes() < b.variant_id.as_bytes())
}

/// Picks the single best variant from `variants` according to [`variant_better`].
#[must_use]
pub fn pick_best_variant(variants: &[Variant]) -> Option<Variant> {
    let (first, rest) = variants.split_first()?;
    let mut best = first;
    for cand in rest {
        if variant_better(cand, best) {
            best = cand;
        }
    }
    Some(best.clone())
}

/// Generic tiered provenance selection combinator (`Terrane.Provenance.selectTiered`).
///
/// Evaluates tiers strictly in list order, halting on `Selected` or `Blocked`,
/// and gating fallback separately on `allow_fallback_on_recall` and
/// `allow_fallback_on_miss`.
#[must_use]
pub fn select_tiered<T, F>(mut eval_tier: F, tiers: &[Tier]) -> Option<T>
where
    F: FnMut(&Tier) -> TierOutcome<T>,
{
    for tier in tiers {
        match eval_tier(tier) {
            TierOutcome::Selected(v) => return Some(v),
            TierOutcome::Blocked => return None,
            TierOutcome::Recalled => {
                if !tier.allow_fallback_on_recall {
                    return None;
                }
            }
            TierOutcome::Missed => {
                if !tier.allow_fallback_on_miss {
                    return None;
                }
            }
        }
    }
    None
}

/// Classifies an empty tier outcome uniformly across all tiered provenance
/// callers (`Terrane.Provenance.classifyEmptyTier`).
#[must_use]
pub const fn classify_empty_tier<T>(blocked: bool, recalled: bool) -> TierOutcome<T> {
    if blocked {
        TierOutcome::Blocked
    } else if recalled {
        TierOutcome::Recalled
    } else {
        TierOutcome::Missed
    }
}

/// Returns active (non-recalled) `EntryKind::Tombstone` variants matching
/// `tier` under `required_local` (`Terrane.Provenance.activeTierTombstones`).
#[must_use]
pub fn active_tier_tombstones(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    tier: &Tier,
    all_key_variants: &[Variant],
) -> Vec<Variant> {
    all_key_variants
        .iter()
        .filter(|v| {
            v.satisfies_tier(required_local, tier)
                && v.kind == EntryKind::Tombstone
                && !is_recalled(recalls, v)
        })
        .cloned()
        .collect()
}

/// Evaluates tiers in descending priority order over `key_variants`
/// (`Terrane.Provenance.selectFromTiers`).
#[must_use]
pub fn select_from_tiers(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    key_variants: &[Variant],
    ordered_tiers: &[Tier],
) -> Option<Variant> {
    select_tiered(
        |tier| {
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
            match pick_best_variant(&tier_admitted) {
                Some(win) => match win.kind {
                    EntryKind::Live => TierOutcome::Selected(win),
                    EntryKind::Tombstone => TierOutcome::Blocked,
                },
                None => {
                    if tier_all.is_empty() {
                        TierOutcome::Missed
                    } else {
                        TierOutcome::Recalled
                    }
                }
            }
        },
        ordered_tiers,
    )
}

/// Core deterministic authenticated label router (`Terrane.Provenance.select`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    variants: &[Variant],
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    extra_recalls: &RecallSet,
) -> Option<Variant> {
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !check_freshness(
        env.sig_scheme,
        env.snapshot_keys,
        env.ts_keys,
        env.catalog_id,
        &env.domain,
        sel.freshness,
        sel.local_floor_seq,
        env.now,
        snap,
        ts,
    ) {
        return None;
    }
    let key_variants: Vec<Variant> = variants
        .iter()
        .filter(|v| v.ns == ns && v.key == key)
        .cloned()
        .collect();
    let eff = effective_recalls(snap, extra_recalls);
    let ordered = sort_tiers_desc(&sel.tiers);
    select_from_tiers(&sel.required_local, &eff, &key_variants, &ordered)
}

/// Materializes a [`Variant`] directly from a [`Record`], deriving all three
/// disjoint trust scopes canonically (`Terrane.Provenance.variantOfRecord`).
#[must_use]
pub fn variant_of_record<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    record: &Record,
) -> Variant
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    let mut labels: Vec<ScopedLabel> = record
        .val
        .origin_claims
        .iter()
        .map(|(k, v)| ScopedLabel::new(TrustScope::Origin, k.clone(), v.clone()))
        .collect();
    let target = DigestTarget {
        catalog_id: env.catalog_id.to_vec(),
        domain: env.domain.clone(),
        ns: record.rkey.ns.clone(),
        key: record.rkey.key.clone(),
        content_id: record.val.content_id,
        closure_digest: closure_of(record),
    };
    labels.extend(derive_endorsed_labels(
        env.sig_scheme,
        env.now,
        policies,
        &target,
        endorsements,
    ));
    labels.extend(
        local_labels(record)
            .into_iter()
            .map(|(k, v)| ScopedLabel::new(TrustScope::LocalPolicy, k, v)),
    );

    Variant {
        ns: record.rkey.ns.clone(),
        key: record.rkey.key.clone(),
        variant_id: record.rkey.variant_id,
        content_id: record.val.content_id,
        unsigned_payload_hash: record.val.unsigned_payload_hash,
        writer_token_id: record.val.writer_token_id,
        raw_signature: Vec::new(),
        labels,
        attested_at: record.val.attested_at,
        metadata: record.val.metadata.clone(),
        kind: record.val.kind,
    }
}

/// Pulls, validates, and scans per-writer L0 WAL slots above `manifest`'s
/// watermarks, returning both the verified [`AttributedEntry`] list and the
/// quarantined writer names (`Terrane.Provenance.collectValidatedWalEntriesWithQuarantine`).
///
/// Fails closed (`None`) if `pulled_by_writer` contains duplicate writer keys
/// or if any writer exhibits a first-pass gap (`!reloaded_after_gap`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn collect_validated_wal_entries_with_quarantine<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    manifest: &Manifest,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    reloaded_after_gap: bool,
) -> Option<(Vec<AttributedEntry>, Vec<Vec<u8>>)>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    let mut seen_writers = BTreeSet::new();
    for (writer, _) in pulled_by_writer {
        if !seen_writers.insert(writer.as_slice()) {
            return None;
        }
    }

    let mut entries = Vec::new();
    let mut quarantined = Vec::new();
    for (writer, raw_objs) in pulled_by_writer {
        let wm = manifest.watermark_of(writer);
        // `scan_writer_slots` inspects only `key_seq == wm.seq` (for watermark
        // equivocation when `wm.seq > 0`) and `key_seq > wm.seq`; skip older
        // already-compacted slots before running Ed25519 validation.
        let relevant: Vec<ListedWalObject> = raw_objs
            .iter()
            .filter(|o| o.key_seq >= wm.seq)
            .cloned()
            .collect();
        if relevant.is_empty() {
            continue;
        }
        let slots = pull_writer_slots(
            sig_scheme,
            auth_scheme,
            issuers,
            budget,
            expected_catalog_id,
            domain,
            writer,
            &relevant,
        );
        match scan_writer_slots(writer, wm, &slots) {
            OverlayResult::GapDetected { .. } => {
                if reloaded_after_gap {
                    quarantined.push(writer.clone());
                } else {
                    return None;
                }
            }
            OverlayResult::CorruptChain { .. } => {
                quarantined.push(writer.clone());
            }
            OverlayResult::Ok {
                entries: w_entries, ..
            } => {
                entries.extend(w_entries);
            }
        }
    }

    Some((entries, quarantined))
}

/// Pulls, validates, and scans per-writer L0 WAL slots above `manifest`'s
/// watermarks (`Terrane.Provenance.collectValidatedWalEntries`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn collect_validated_wal_entries<S, A>(
    sig_scheme: &S,
    auth_scheme: &A,
    issuers: &[Vec<u8>],
    budget: Budget,
    expected_catalog_id: &[u8],
    domain: &Domain,
    manifest: &Manifest,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    reloaded_after_gap: bool,
) -> Option<Vec<AttributedEntry>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    collect_validated_wal_entries_with_quarantine(
        sig_scheme,
        auth_scheme,
        issuers,
        budget,
        expected_catalog_id,
        domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )
    .map(|(entries, _)| entries)
}

/// Flattens a tier's portable required scoped labels (`origin.*` and
/// `endorsed.*`, deliberately excluding `local.*`) into `(qualified_key, value)` pairs.
#[must_use]
pub fn tier_selector_labels(tier: &Tier) -> Vec<(Vec<u8>, Vec<u8>)> {
    tier.required_labels
        .iter()
        .filter(|l| l.scope != TrustScope::LocalPolicy)
        .map(|l| (l.qualified_key(), l.value.clone()))
        .collect()
}

/// Returns whether `token`'s `Caveat::Provenance` chain permits `sel`
/// (`Terrane.Provenance.selectorAdmittedByToken`).
#[must_use]
pub fn selector_admitted_by_token(token: &Token, sel: &Selector) -> bool {
    !sel.tiers.is_empty()
        && sel
            .tiers
            .iter()
            .all(|t| token.permits_selector(&tier_selector_labels(t)))
}

/// Returns whether `token`'s scope permits reading `(ns, key)` under
/// `env.domain` at `env.now` (`Terrane.Provenance.catalogKeyPermitted`).
#[must_use]
pub fn catalog_key_permitted<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    ns: &[u8],
    key: &[u8],
) -> bool {
    let Some(path) = catalog_read_path(ns, key) else {
        return false;
    };
    token.scope().permits(
        env.now,
        &AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(path),
            verb: Verb::Read,
        },
    )
}

/// Returns whether `token` and `possession` fully authorize reading `(ns, key)`
/// under `env.domain` at `env.now` (`Terrane.Provenance.catalogKeyAuthorized`).
#[must_use]
pub fn catalog_key_authorized<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    ns: &[u8],
    key: &[u8],
) -> bool {
    let Some(path) = catalog_read_path(ns, key) else {
        return false;
    };
    authorize(
        env.auth_scheme,
        env.issuers,
        env.now,
        token,
        &AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(path),
            verb: Verb::Read,
        },
        possession,
    )
}

fn manifest_snapshot_bound<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    manifest: &Manifest,
    snap: &Snapshot,
) -> bool {
    let Ok(m_hash) = manifest_hash(manifest) else {
        return false;
    };
    manifest.is_well_formed()
        && manifest.catalog_id == env.catalog_id
        && manifest.domain == env.domain
        && snap.catalog_id == env.catalog_id
        && snap.domain == env.domain
        && snap.manifest_seq == manifest.seq
        && snap.catalog_root == manifest.tree_root
        && snap.recall_root == manifest.recall_root
        && snap.manifest_hash == m_hash
}

fn token_wire_ok(token: &Token) -> bool {
    let Ok(encoded) = encode_token(token) else {
        return false;
    };
    well_formed(token) && within_limits(token, encoded.len())
}

/// End-to-end authorized provenance routing for `(ns, key)` over full L1 + L0
/// (`Terrane.Provenance.authorizedSelect`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn authorized_select<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &[Record],
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    if !catalog_key_authorized(env, token, possession, ns, key) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap)
        || multimap_root(l1).ok()? != manifest.tree_root
        || !is_canonical(l1)
        || !is_valid_multimap(l1)
    {
        return None;
    }
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    // Validate every L0 entry so fail-closed behavior matches full overlay,
    // while only merging and materializing variants for the queried `(ns, key)`.
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        let rec = record_of_attributed(env.auth_scheme, ae).ok()?;
        if rec.rkey.ns == ns && rec.rkey.key == key {
            l0_matching.push(rec);
        }
    }
    let l1_key_recs = lookup_records_sorted(l1, ns, key);
    let key_recs = if l0_matching.is_empty() {
        l1_key_recs
    } else {
        let l0_key_recs = normalize_records(&l0_matching);
        merge_records(&l1_key_recs, &l0_key_recs)
    };
    let key_variants: Vec<Variant> = key_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    select(env, snap, ts, &key_variants, sel, ns, key, extra_recalls)
}

/// Walks tiers in descending priority order and returns all non-recalled
/// variants (both live and tombstone) admitted by the first non-empty winning
/// tier (`Terrane.Provenance.selectAllFromTiers`).
#[must_use]
pub fn select_all_from_tiers(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    key_variants: &[Variant],
    ordered_tiers: &[Tier],
) -> Vec<Variant> {
    for tier in ordered_tiers {
        let matching: Vec<Variant> = key_variants
            .iter()
            .filter(|v| v.satisfies_tier(required_local, tier))
            .cloned()
            .collect();
        let non_recalled: Vec<Variant> = matching
            .iter()
            .filter(|v| !is_recalled(recalls, v))
            .cloned()
            .collect();
        if !non_recalled.is_empty() {
            return non_recalled;
        }
        let had_recalled = matching.iter().any(|v| is_recalled(recalls, v));
        if had_recalled {
            if !tier.allow_fallback_on_recall {
                return Vec::new();
            }
        } else if !tier.allow_fallback_on_miss {
            return Vec::new();
        }
    }
    Vec::new()
}

/// Selects all non-recalled variants admitted by `sel`'s winning tier for
/// `(ns, key)` (`Terrane.Provenance.selectAllAdmittedVariants`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_all_admitted_variants<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    variants: &[Variant],
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    extra_recalls: &RecallSet,
) -> Option<Vec<Variant>> {
    if !check_freshness(
        env.sig_scheme,
        env.snapshot_keys,
        env.ts_keys,
        env.catalog_id,
        &env.domain,
        sel.freshness,
        sel.local_floor_seq,
        env.now,
        snap,
        ts,
    ) || !freshness_policy_allowed(env.min_freshness, sel.freshness)
    {
        return None;
    }
    let key_variants: Vec<Variant> = variants
        .iter()
        .filter(|v| v.ns == ns && v.key == key)
        .cloned()
        .collect();
    let eff = effective_recalls(snap, extra_recalls);
    let ordered = sort_tiers_desc(&sel.tiers);
    Some(select_all_from_tiers(
        &sel.required_local,
        &eff,
        &key_variants,
        &ordered,
    ))
}

/// End-to-end authorized multi-variant catalog query
/// (`Terrane.Provenance.authorizedSelectAll`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn authorized_select_all<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &[Record],
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Vec<Variant>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    if !catalog_key_authorized(env, token, possession, ns, key) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap)
        || multimap_root(l1).ok()? != manifest.tree_root
        || !is_canonical(l1)
        || !is_valid_multimap(l1)
    {
        return None;
    }
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        let rec = record_of_attributed(env.auth_scheme, ae).ok()?;
        if rec.rkey.ns == ns && rec.rkey.key == key {
            l0_matching.push(rec);
        }
    }
    let l1_key_recs = lookup_records_sorted(l1, ns, key);
    let key_recs = if l0_matching.is_empty() {
        l1_key_recs
    } else {
        let l0_key_recs = normalize_records(&l0_matching);
        merge_records(&l1_key_recs, &l0_key_recs)
    };
    let key_variants: Vec<Variant> = key_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    select_all_admitted_variants(env, snap, ts, &key_variants, sel, ns, key, extra_recalls)
}

/// Zero-trust hotcache-accelerated authorized point lookup
/// (`Terrane.Provenance.hotcacheAuthorizedSelect`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn hotcache_authorized_select<S, A, F, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    hc: &Hotcache,
    fetch_shard: F,
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: FnMut(Digest) -> Option<Vec<Record>>,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    if !catalog_key_authorized(env, token, possession, ns, key) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap) {
        return None;
    }
    // `hotcache_lookup` verifies `hc.is_well_formed()`, `hc.root == manifest.tree_root`,
    // `shard_tree_root(&hc.shards) == manifest.tree_root`, and
    // `hotcache_digest(hc) == manifest.hotcache_hash` in a single CBOR encode.
    let l1_key_recs = hotcache_lookup(manifest, hc, fetch_shard, ns, key)?;
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        if ae.entry.ns == ns && ae.entry.key == key {
            l0_matching.push(record_of_attributed(env.auth_scheme, ae).ok()?);
        }
    }
    let l0_key_recs = normalize_records(&l0_matching);
    let key_recs = merge_records(&l1_key_recs, &l0_key_recs);
    let key_variants: Vec<Variant> = key_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    select(env, snap, ts, &key_variants, sel, ns, key, extra_recalls)
}

/// Runs [`select`] over every distinct key matching `(ns, key_prefix)` in
/// sorted key order (`Terrane.Provenance.selectPrefix`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_prefix<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    variants: &[Variant],
    sel: &Selector,
    ns: &[u8],
    key_prefix: &[u8],
    extra_recalls: &RecallSet,
) -> Vec<(Vec<u8>, Variant)> {
    if !freshness_policy_allowed(env.min_freshness, sel.freshness)
        || !check_freshness(
            env.sig_scheme,
            env.snapshot_keys,
            env.ts_keys,
            env.catalog_id,
            &env.domain,
            sel.freshness,
            sel.local_floor_seq,
            env.now,
            snap,
            ts,
        )
    {
        return Vec::new();
    }
    let mut by_key: BTreeMap<&[u8], Vec<Variant>> = BTreeMap::new();
    for v in variants {
        if v.ns == ns && v.key.starts_with(key_prefix) {
            by_key.entry(v.key.as_slice()).or_default().push(v.clone());
        }
    }
    let eff = effective_recalls(snap, extra_recalls);
    let ordered = sort_tiers_desc(&sel.tiers);
    by_key
        .into_iter()
        .filter_map(|(k, k_variants)| {
            select_from_tiers(&sel.required_local, &eff, &k_variants, &ordered)
                .map(|v| (k.to_vec(), v))
        })
        .collect()
}

/// End-to-end authorized prefix-scan routing (`Terrane.Provenance.authorizedPrefixScan`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn authorized_prefix_scan<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &[Record],
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key_prefix: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Vec<(Vec<u8>, Variant)>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    let scan_req = if ns == REFS_SPACE {
        AuthzRequest {
            domain: env.domain.clone(),
            ref_name: None,
            verb: Verb::Read,
        }
    } else {
        AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(vec![CATALOG_SPACE.to_vec(), ns.to_vec()]),
            verb: Verb::Read,
        }
    };
    if !authorize(
        env.auth_scheme,
        env.issuers,
        env.now,
        token,
        &scan_req,
        possession,
    ) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !check_freshness(
        env.sig_scheme,
        env.snapshot_keys,
        env.ts_keys,
        env.catalog_id,
        &env.domain,
        sel.freshness,
        sel.local_floor_seq,
        env.now,
        snap,
        ts,
    ) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap)
        || multimap_root(l1).ok()? != manifest.tree_root
        || !is_canonical(l1)
        || !is_valid_multimap(l1)
    {
        return None;
    }
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        let rec = record_of_attributed(env.auth_scheme, ae).ok()?;
        if rec.rkey.ns == ns && rec.rkey.key.starts_with(key_prefix) {
            l0_matching.push(rec);
        }
    }
    let l1_prefix_recs = prefix_scan_sorted(l1, ns, key_prefix);
    let prefix_recs = if l0_matching.is_empty() {
        l1_prefix_recs
    } else {
        let l0_prefix_recs = normalize_records(&l0_matching);
        merge_records(&l1_prefix_recs, &l0_prefix_recs)
    };
    let variants: Vec<Variant> = prefix_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    let rows = select_prefix(env, snap, ts, &variants, sel, ns, key_prefix, extra_recalls);
    if ns == REFS_SPACE {
        Some(
            rows.into_iter()
                .filter(|(k, _)| catalog_key_permitted(env, token, ns, k))
                .collect(),
        )
    } else {
        Some(rows)
    }
}

/// Authorized point lookup backed by a pre-verified [`VerifiedHotcache`].
///
/// Enforces the exact same token, selector, freshness, manifest/snapshot
/// binding, and L0 WAL overlay checks as [`hotcache_authorized_select`], while
/// avoiding per-request `Hotcache` / Prolly tree / shard re-hashing.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verified_hotcache_authorized_select<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    vhc: &VerifiedHotcache,
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    if !catalog_key_authorized(env, token, possession, ns, key) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap) {
        return None;
    }
    let l1_key_recs = vhc.lookup(manifest, ns, key)?;
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        if ae.entry.ns == ns && ae.entry.key == key {
            l0_matching.push(record_of_attributed(env.auth_scheme, ae).ok()?);
        }
    }
    let key_recs = if l0_matching.is_empty() {
        l1_key_recs
    } else {
        let l0_key_recs = normalize_records(&l0_matching);
        merge_records(&l1_key_recs, &l0_key_recs)
    };
    let key_variants: Vec<Variant> = key_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    select(env, snap, ts, &key_variants, sel, ns, key, extra_recalls)
}

/// Authorized multi-variant lookup backed by a pre-verified
/// [`VerifiedHotcache`], matching [`authorized_select_all`] without
/// re-computing `multimap_root(l1)` on every request.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verified_hotcache_authorized_select_all<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    vhc: &VerifiedHotcache,
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Vec<Variant>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    if !catalog_key_authorized(env, token, possession, ns, key) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap) {
        return None;
    }
    let l1_key_recs = vhc.lookup(manifest, ns, key)?;
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        if ae.entry.ns == ns && ae.entry.key == key {
            l0_matching.push(record_of_attributed(env.auth_scheme, ae).ok()?);
        }
    }
    let key_recs = if l0_matching.is_empty() {
        l1_key_recs
    } else {
        let l0_key_recs = normalize_records(&l0_matching);
        merge_records(&l1_key_recs, &l0_key_recs)
    };
    let key_variants: Vec<Variant> = key_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    select_all_admitted_variants(env, snap, ts, &key_variants, sel, ns, key, extra_recalls)
}

/// Authorized prefix-scan routing backed by a pre-verified
/// [`VerifiedHotcache`], matching [`authorized_prefix_scan`] without
/// re-computing `multimap_root(l1)` on every request.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verified_hotcache_authorized_prefix_scan<S, A, L, C>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    vhc: &VerifiedHotcache,
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    sel: &Selector,
    ns: &[u8],
    key_prefix: &[u8],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Vec<(Vec<u8>, Variant)>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
{
    if !valid_catalog_namespace(ns) || !token_wire_ok(token) {
        return None;
    }
    let scan_req = if ns == REFS_SPACE {
        AuthzRequest {
            domain: env.domain.clone(),
            ref_name: None,
            verb: Verb::Read,
        }
    } else {
        AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(vec![CATALOG_SPACE.to_vec(), ns.to_vec()]),
            verb: Verb::Read,
        }
    };
    if !authorize(
        env.auth_scheme,
        env.issuers,
        env.now,
        token,
        &scan_req,
        possession,
    ) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !check_freshness(
        env.sig_scheme,
        env.snapshot_keys,
        env.ts_keys,
        env.catalog_id,
        &env.domain,
        sel.freshness,
        sel.local_floor_seq,
        env.now,
        snap,
        ts,
    ) {
        return None;
    }
    if !manifest_snapshot_bound(env, manifest, snap) {
        return None;
    }
    let l1_prefix_recs = vhc.prefix_scan(manifest, ns, key_prefix)?;
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let mut l0_matching = Vec::new();
    for ae in &l0_entries {
        if ae.entry.ns == ns && ae.entry.key.starts_with(key_prefix) {
            l0_matching.push(record_of_attributed(env.auth_scheme, ae).ok()?);
        }
    }
    let prefix_recs = if l0_matching.is_empty() {
        l1_prefix_recs
    } else {
        let l0_prefix_recs = normalize_records(&l0_matching);
        merge_records(&l1_prefix_recs, &l0_prefix_recs)
    };
    let variants: Vec<Variant> = prefix_recs
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    let rows = select_prefix(env, snap, ts, &variants, sel, ns, key_prefix, extra_recalls);
    if ns == REFS_SPACE {
        Some(
            rows.into_iter()
                .filter(|(k, _)| catalog_key_permitted(env, token, ns, k))
                .collect(),
        )
    } else {
        Some(rows)
    }
}
