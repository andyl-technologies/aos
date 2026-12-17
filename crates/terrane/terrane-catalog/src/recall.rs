//! Recall sets, oracle-free tombstone drain, signed L1 `Snapshot`, short-TTL
//! `Timestamp`, and freshness verification (`Terrane.Provenance.Recall`).
//!
//! # Wire layouts
//!
//! ```text
//! recall_target = [0, bytes(contentId(32B))]
//!               | [1, bytes(unsignedPayloadHash(32B))]
//!               | [2, bytes(tokenId(32B)), uint(tokenExpiry)]
//! recall_entry  = [recall_target, bytes(reason), uint(recalledAt)]
//! snapshot      = [bytes(catalogId(16B)), domain, uint(manifestSeq),
//!                  bytes(catalogRoot(32B)), [recall_entry, ...],
//!                  bytes(recallRoot(32B)), bytes(manifestHash(32B)),
//!                  bytes(signer(32B)), bytes(signature(64B))]
//! timestamp     = [[bytes(catalogId(16B)), domain, uint(snapshotSeq),
//!                   bytes(snapshotHash(32B)), uint(issuedAt), uint(expiresAt),
//!                   bytes(signer(32B))], bytes(signature(64B))]
//! ```

use terrane_authz::token::{domain_from_cbor, domain_to_cbor, root_from_cbor_strict, root_to_cbor};
use terrane_authz::{KEY_SIZE, Preimage, RootBlock, TokenSignatureScheme};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_format::records::STORE_UUID_LEN;

use crate::error::CatalogError;
use crate::multimap::{Manifest, manifest_hash};
use crate::provenance::Variant;
use crate::wal::{digest_from_cbor, domain_hash};

/// Domain-separation prefix for recall set Merkle roots.
pub const RECALL_DOMAIN: &[u8] = b"terrane-recall-v1";

/// Domain-separation prefix for signed L1 snapshots.
pub const SNAPSHOT_DOMAIN: &[u8] = b"terrane-snapshot-v1";

/// Domain-separation prefix for signed freshness timestamps.
pub const TIMESTAMP_DOMAIN: &[u8] = b"terrane-timestamp-v1";

/// Target of a negative exclusion (`Terrane.Provenance.RecallTarget`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecallTarget {
    /// Recalls every variant carrying `content_id`.
    ContentDigest(Digest),
    /// Recalls every variant matching `unsigned_payload_hash` (timestamp-invariant).
    UnsignedPayload(Digest),
    /// Revokes every variant produced by `token_id`, recording its issuer-bound
    /// `token_expiry` for oracle-free drain.
    TokenId {
        /// Content-addressed token identifier.
        id: Digest,
        /// Issuer-signed `RootBlock.expiry` of the revoked token.
        token_expiry: u64,
    },
}

impl RecallTarget {
    /// Converts this target into its canonical CBOR array.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        match self {
            Self::ContentDigest(d) => CborValue::Array(vec![
                CborValue::Uint(0),
                CborValue::Bytes(d.as_bytes().to_vec()),
            ]),
            Self::UnsignedPayload(d) => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Bytes(d.as_bytes().to_vec()),
            ]),
            Self::TokenId { id, token_expiry } => CborValue::Array(vec![
                CborValue::Uint(2),
                CborValue::Bytes(id.as_bytes().to_vec()),
                CborValue::Uint(*token_expiry),
            ]),
        }
    }

    /// Decodes a [`RecallTarget`] from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] if the tag or digest length is invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "recall_target",
        })?;
        match items {
            [CborValue::Uint(0), d_v] => {
                Ok(Self::ContentDigest(digest_from_cbor(d_v, "recall_target")?))
            }
            [CborValue::Uint(1), d_v] => Ok(Self::UnsignedPayload(digest_from_cbor(
                d_v,
                "recall_target",
            )?)),
            [CborValue::Uint(2), d_v, CborValue::Uint(exp)] => Ok(Self::TokenId {
                id: digest_from_cbor(d_v, "recall_target")?,
                token_expiry: *exp,
            }),
            _ => Err(CatalogError::InvalidLayout {
                kind: "recall_target",
            }),
        }
    }
}

/// One active recall, quarantine, or token revocation entry
/// (`Terrane.Provenance.RecallEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallEntry {
    /// Excluded content, unsigned payload, or writer token.
    pub target: RecallTarget,
    /// Human-readable or machine-readable reason bytes.
    pub reason: Vec<u8>,
    /// Store timestamp when this recall was recorded.
    pub recalled_at: u64,
}

impl RecallEntry {
    /// Returns whether this recall entry matches `variant` (`RecallEntry.matches`).
    #[must_use]
    pub fn matches(&self, variant: &Variant) -> bool {
        match &self.target {
            RecallTarget::ContentDigest(d) => variant.content_id == *d,
            RecallTarget::UnsignedPayload(d) => variant.unsigned_payload_hash == *d,
            RecallTarget::TokenId { id, .. } => variant.writer_token_id == *id,
        }
    }

    /// Converts this entry into its canonical 3-item [`CborValue`].
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.target.to_cbor(),
            CborValue::Bytes(self.reason.clone()),
            CborValue::Uint(self.recalled_at),
        ])
    }

    /// Returns whether this recall entry is CBOR well-formed (`RecallEntry.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.to_cbor().is_well_formed()
    }

    /// Decodes a [`RecallEntry`] from canonical 3-item CBOR (`recallEntryLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "recall_entry",
        })?;
        if items.len() != 3 {
            return Err(CatalogError::InvalidLayout {
                kind: "recall_entry",
            });
        }
        let target = RecallTarget::from_cbor(&items[0])?;
        let reason = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "recall_entry",
            })?
            .to_vec();
        let recalled_at = items[2].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "recall_entry",
        })?;
        Ok(Self {
            target,
            reason,
            recalled_at,
        })
    }

    /// Encodes this recall entry into canonical CBOR bytes (`encodeRecallEntry`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`RecallEntry`] from canonical CBOR bytes (`decodeRecallEntry`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
    }
}

/// Canonicalizes recall entries by sorting ascending on canonical CBOR encoding
/// and deduplicating identical entries (`Terrane.Provenance.canonicalizeRecalls`).
#[must_use]
pub fn canonicalize_recalls(entries: &[RecallEntry]) -> Vec<RecallEntry> {
    let mut keyed: Vec<(Vec<u8>, RecallEntry)> = entries
        .iter()
        .map(|r| (r.encode().unwrap_or_default(), r.clone()))
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    keyed.dedup_by(|a, b| a.0 == b.0);
    keyed.into_iter().map(|(_, r)| r).collect()
}

/// Complete active recall and revocation set committed inside an L1 [`Snapshot`]
/// (`Terrane.Provenance.RecallSet`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecallSet {
    /// Recall and revocation entries.
    pub entries: Vec<RecallEntry>,
}

impl RecallSet {
    /// Creates an empty recall set.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Creates a recall set from `entries`.
    #[must_use]
    pub const fn new(entries: Vec<RecallEntry>) -> Self {
        Self { entries }
    }

    /// Computes the order- and duplicate-independent BLAKE3 commitment over the
    /// canonicalized recall entries (`RecallSet.root`).
    #[must_use]
    pub fn root(&self) -> Digest {
        let canonical = canonicalize_recalls(&self.entries);
        let arr = CborValue::Array(canonical.iter().map(RecallEntry::to_cbor).collect());
        let encoded = cbor_encode(&arr).unwrap_or_default();
        domain_hash(RECALL_DOMAIN, &encoded)
    }

    /// Returns whether `token_id` is revoked by any entry in this recall set
    /// (`RecallSet.isTokenRevoked`).
    #[must_use]
    pub fn is_token_revoked(&self, token_id: Digest) -> bool {
        self.entries
            .iter()
            .any(|r| matches!(r.target, RecallTarget::TokenId { id, .. } if id == token_id))
    }
}

/// Returns whether `variant` is excluded by any entry in `recalls`
/// (`Terrane.Provenance.isRecalled`).
#[must_use]
pub fn is_recalled(recalls: &RecallSet, variant: &Variant) -> bool {
    recalls.entries.iter().any(|r| r.matches(variant))
}

/// Computes the effective recall set combining a snapshot's committed recalls
/// with any uncompacted domain/global recalls (`Terrane.Provenance.effectiveRecalls`).
#[must_use]
pub fn effective_recalls(snap: &Snapshot, extra: &RecallSet) -> RecallSet {
    let mut entries = Vec::with_capacity(snap.recalls.entries.len() + extra.entries.len());
    entries.extend_from_slice(&snap.recalls.entries);
    entries.extend_from_slice(&extra.entries);
    RecallSet { entries }
}

/// Observable drain status checked before pruning any recall tombstone
/// (`Terrane.Provenance.DrainState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainState {
    /// Variants still present in listed compacted L1 manifests.
    pub l1_variants: Vec<Variant>,
    /// Variants still present in listed L0 WAL segments.
    pub listed_wal_variants: Vec<Variant>,
    /// Current trusted object-store server time.
    pub now: u64,
    /// Object-store listing lag bound.
    pub list_lag: u64,
    /// GC grace window.
    pub grace: u64,
}

/// Oracle-free recall tombstone pruning predicate (`Terrane.Provenance.mayPruneTombstone`).
///
/// Content-digest and unsigned-payload recalls are never auto-pruned. Token
/// revocations are prunable only after both `recalled_at + list_lag + grace <= now`
/// and `token_expiry + max(list_lag, grace) <= now` with zero matching L1 or
/// listed L0 variants remaining.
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

/// Prunes only drained token revocations satisfying [`may_prune_tombstone`]
/// (`Terrane.Provenance.pruneRecalls`).
#[must_use]
pub fn prune_recalls(recalls: &RecallSet, drain: &DrainState) -> RecallSet {
    RecallSet {
        entries: recalls
            .entries
            .iter()
            .filter(|r| !may_prune_tombstone(r, drain))
            .cloned()
            .collect(),
    }
}

/// Returns whether a [`RootBlock`] is wire well-formed (`Format.Token.Message.root`).
#[must_use]
pub fn root_block_well_formed(root: &RootBlock) -> bool {
    let val = root_to_cbor(root);
    val.is_well_formed()
        && root.holder.len() == KEY_SIZE
        && root_from_cbor_strict(&val).ok().as_ref() == Some(root)
}

/// Computes the canonical BLAKE3 token ID for a [`RootBlock`] under `auth_scheme`
/// (`Terrane.Authz.Token.id` with `Terrane.Ident.id`).
#[must_use]
pub fn root_token_id<A: TokenSignatureScheme>(auth_scheme: &A, root: &RootBlock) -> Digest {
    let encoded = auth_scheme.encode(Preimage::Root(root)).unwrap_or_default();
    object_id(Kind::Token, &encoded)
}

/// Constructs a token-revocation [`RecallEntry`] bound directly to the
/// issuer-signed `root.expiry` (`Terrane.Provenance.mkTokenRecall`).
#[must_use]
pub fn mk_token_recall<A: TokenSignatureScheme>(
    auth_scheme: &A,
    root: &RootBlock,
    reason: Vec<u8>,
    recalled_at: u64,
) -> RecallEntry {
    RecallEntry {
        target: RecallTarget::TokenId {
            id: root_token_id(auth_scheme, root),
            token_expiry: root.expiry,
        },
        reason,
        recalled_at,
    }
}

/// Returns whether a token recall entry cryptographically covers `root` with
/// `token_expiry >= root.expiry` (`Terrane.Provenance.tokenRecallCoversRootBool`).
#[must_use]
pub fn token_recall_covers_root<A: TokenSignatureScheme>(
    auth_scheme: &A,
    root: &RootBlock,
    entry: &RecallEntry,
) -> bool {
    if !root_block_well_formed(root) {
        return false;
    }
    match entry.target {
        RecallTarget::TokenId { id, token_expiry } => {
            id == root_token_id(auth_scheme, root) && root.expiry <= token_expiry
        }
        RecallTarget::ContentDigest(_) | RecallTarget::UnsignedPayload(_) => true,
    }
}

/// Signed L1 catalog snapshot binding manifest root, recall root, and full
/// manifest digest (`Terrane.Provenance.Snapshot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// 16-byte catalog identity from `STORE`.
    pub catalog_id: Vec<u8>,
    /// Disclosure domain.
    pub domain: Domain,
    /// Sequence number of the bound L1 manifest (`> 0`).
    pub manifest_seq: u64,
    /// Prolly multimap root (`Manifest.tree_root`).
    pub catalog_root: Digest,
    /// Full committed recall set (canonically sorted and deduplicated).
    pub recalls: RecallSet,
    /// Committed Merkle root (`recalls.root()`).
    pub recall_root: Digest,
    /// Full manifest digest (`manifest_hash(manifest)`).
    pub manifest_hash: Digest,
    /// 32-byte snapshot authority public key.
    pub signer: Vec<u8>,
    /// 64-byte signature over [`Self::preimage`].
    pub signature: Vec<u8>,
}

impl Snapshot {
    /// Constructs a [`Snapshot`] bound to `manifest` and `recalls`
    /// (`Snapshot.ofManifest`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if hashing `manifest` fails.
    pub fn of_manifest(
        manifest: &Manifest,
        recalls: RecallSet,
        signer: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<Self, CatalogError> {
        Ok(Self {
            catalog_id: manifest.catalog_id.clone(),
            domain: manifest.domain.clone(),
            manifest_seq: manifest.seq,
            catalog_root: manifest.tree_root,
            recalls,
            recall_root: manifest.recall_root,
            manifest_hash: manifest_hash(manifest)?,
            signer,
            signature,
        })
    }

    /// Canonical 7-item CBOR value covered by `signature` (`Snapshot.value`).
    #[must_use]
    pub fn signed_value(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.clone()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.manifest_seq),
            CborValue::Bytes(self.catalog_root.as_bytes().to_vec()),
            CborValue::Bytes(self.recall_root.as_bytes().to_vec()),
            CborValue::Bytes(self.manifest_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.signer.clone()),
        ])
    }

    /// Canonical domain-separated signing preimage (`Snapshot.preimage`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.signed_value())?;
        let mut out = Vec::with_capacity(SNAPSHOT_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(SNAPSHOT_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Canonical BLAKE3 digest of [`Self::preimage`] (`Snapshot.digest`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on CBOR encoding failure.
    pub fn digest(&self) -> Result<Digest, CatalogError> {
        let pre = self.preimage()?;
        Ok(Digest::new(*blake3::hash(&pre).as_bytes()))
    }

    /// Returns whether this snapshot satisfies all structural and canonical-recall
    /// invariants (`Snapshot.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.signed_value().is_well_formed()
            && self.catalog_id.len() == STORE_UUID_LEN
            && self.domain.is_valid()
            && self.manifest_seq > 0
            && self.signer.len() == 32
            && self.signature.len() == 64
            && self.recalls.entries.iter().all(RecallEntry::is_well_formed)
            && self.recalls.entries == canonicalize_recalls(&self.recalls.entries)
    }

    /// Converts this snapshot into its canonical 9-item [`CborValue`] (`snapshotLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.clone()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.manifest_seq),
            CborValue::Bytes(self.catalog_root.as_bytes().to_vec()),
            CborValue::Array(
                self.recalls
                    .entries
                    .iter()
                    .map(RecallEntry::to_cbor)
                    .collect(),
            ),
            CborValue::Bytes(self.recall_root.as_bytes().to_vec()),
            CborValue::Bytes(self.manifest_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.signer.clone()),
            CborValue::Bytes(self.signature.clone()),
        ])
    }

    /// Decodes a [`Snapshot`] from canonical 9-item CBOR (`snapshotLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR, unsorted recalls, or `recall_root` mismatch.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "snapshot" })?;
        if items.len() != 9 {
            return Err(CatalogError::InvalidLayout { kind: "snapshot" });
        }
        let catalog_id = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "snapshot" })?
            .to_vec();
        let domain = domain_from_cbor(&items[1])?;
        let manifest_seq = items[2]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "snapshot" })?;
        let catalog_root = digest_from_cbor(&items[3], "snapshot")?;
        let raw_recalls = items[4]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "snapshot" })?;
        let mut entries = Vec::with_capacity(raw_recalls.len());
        for raw_rec in raw_recalls {
            entries.push(RecallEntry::from_cbor(raw_rec)?);
        }
        let recall_root = digest_from_cbor(&items[5], "snapshot")?;
        let manifest_hash = digest_from_cbor(&items[6], "snapshot")?;
        let signer = items[7]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "snapshot" })?
            .to_vec();
        let signature = items[8]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "snapshot" })?
            .to_vec();

        if catalog_id.len() != STORE_UUID_LEN
            || manifest_seq == 0
            || signer.len() != 32
            || signature.len() != 64
            || entries != canonicalize_recalls(&entries)
        {
            return Err(CatalogError::MalformedValue { kind: "snapshot" });
        }
        let recalls = RecallSet { entries };
        if recall_root != recalls.root() {
            return Err(CatalogError::MalformedValue {
                kind: "snapshot.recall_root",
            });
        }
        Ok(Self {
            catalog_id,
            domain,
            manifest_seq,
            catalog_root,
            recalls,
            recall_root,
            manifest_hash,
            signer,
            signature,
        })
    }

    /// Encodes this snapshot into canonical CBOR bytes (`encodeSnapshot`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`Snapshot`] from canonical CBOR bytes (`decodeSnapshot`).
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
        self.signer = sig_scheme.public_key(secret)?;
        let pre = self.preimage()?;
        self.signature = sig_scheme.sign(secret, &pre)?;
        Ok(())
    }
}

/// Short-TTL signed freshness timestamp (`Terrane.Provenance.Timestamp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    /// 16-byte catalog identity from `STORE`.
    pub catalog_id: Vec<u8>,
    /// Disclosure domain.
    pub domain: Domain,
    /// Sequence number of the bound snapshot (`> 0`).
    pub snapshot_seq: u64,
    /// Digest of the bound snapshot (`Snapshot::digest`).
    pub snapshot_hash: Digest,
    /// Timestamp issuance time (seconds since Unix epoch).
    pub issued_at: u64,
    /// Timestamp expiry time (`issued_at <= expires_at`).
    pub expires_at: u64,
    /// 32-byte timestamp authority public key.
    pub signer: Vec<u8>,
    /// 64-byte signature over [`Self::preimage`].
    pub signature: Vec<u8>,
}

impl Timestamp {
    /// Canonical 7-item CBOR value covered by `signature` (`Timestamp.value`).
    #[must_use]
    pub fn signed_value(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.clone()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.snapshot_seq),
            CborValue::Bytes(self.snapshot_hash.as_bytes().to_vec()),
            CborValue::Uint(self.issued_at),
            CborValue::Uint(self.expires_at),
            CborValue::Bytes(self.signer.clone()),
        ])
    }

    /// Canonical domain-separated signing preimage (`Timestamp.preimage`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn preimage(&self) -> Result<Vec<u8>, CatalogError> {
        let encoded = cbor_encode(&self.signed_value())?;
        let mut out = Vec::with_capacity(TIMESTAMP_DOMAIN.len() + 1 + encoded.len());
        out.extend_from_slice(TIMESTAMP_DOMAIN);
        out.push(0x00);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Returns whether this timestamp satisfies structural invariants (`Timestamp.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.signed_value().is_well_formed()
            && self.catalog_id.len() == STORE_UUID_LEN
            && self.domain.is_valid()
            && self.snapshot_seq > 0
            && self.signer.len() == 32
            && self.signature.len() == 64
            && self.issued_at <= self.expires_at
    }

    /// Converts this timestamp into its canonical 2-item `[signed_value, signature]` CBOR value.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.signed_value(),
            CborValue::Bytes(self.signature.clone()),
        ])
    }

    /// Decodes a [`Timestamp`] from canonical CBOR (`timestampLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or violated invariants.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let outer = value
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?;
        if outer.len() != 2 {
            return Err(CatalogError::InvalidLayout { kind: "timestamp" });
        }
        let items = outer[0]
            .as_array()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?;
        if items.len() != 7 {
            return Err(CatalogError::InvalidLayout { kind: "timestamp" });
        }
        let signature = outer[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?
            .to_vec();

        let catalog_id = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?
            .to_vec();
        let domain = domain_from_cbor(&items[1])?;
        let snapshot_seq = items[2]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?;
        let snapshot_hash = digest_from_cbor(&items[3], "timestamp")?;
        let issued_at = items[4]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?;
        let expires_at = items[5]
            .as_uint()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?;
        let signer = items[6]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout { kind: "timestamp" })?
            .to_vec();

        let ts = Self {
            catalog_id,
            domain,
            snapshot_seq,
            snapshot_hash,
            issued_at,
            expires_at,
            signer,
            signature,
        };
        if !ts.is_well_formed() {
            return Err(CatalogError::MalformedValue { kind: "timestamp" });
        }
        Ok(ts)
    }

    /// Encodes this timestamp into canonical CBOR bytes (`encodeTimestamp`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`Timestamp`] from canonical CBOR bytes (`decodeTimestamp`).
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
        self.signer = sig_scheme.public_key(secret)?;
        let pre = self.preimage()?;
        self.signature = sig_scheme.sign(secret, &pre)?;
        Ok(())
    }
}

/// Reader snapshot freshness mode (`Terrane.Provenance.FreshnessMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessMode {
    /// Fail-closed mode requiring a fresh signed [`Timestamp`] at most `max_age` seconds old.
    Strict {
        /// Maximum permitted age `now - issued_at` in seconds.
        max_age: u64,
    },
    /// Daemonless mode accepting an authenticated [`Snapshot`] without requiring a [`Timestamp`].
    Monotonic,
}

impl FreshnessMode {
    /// Converts this freshness mode into its canonical CBOR array.
    #[must_use]
    pub fn to_cbor(self) -> CborValue {
        match self {
            Self::Monotonic => CborValue::Array(vec![CborValue::Uint(0)]),
            Self::Strict { max_age } => {
                CborValue::Array(vec![CborValue::Uint(1), CborValue::Uint(max_age)])
            }
        }
    }

    /// Decodes a [`FreshnessMode`] from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidLayout`] if the array shape is invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "freshness_mode",
        })?;
        match items {
            [CborValue::Uint(0)] => Ok(Self::Monotonic),
            [CborValue::Uint(1), CborValue::Uint(max_age)] => {
                Ok(Self::Strict { max_age: *max_age })
            }
            _ => Err(CatalogError::InvalidLayout {
                kind: "freshness_mode",
            }),
        }
    }
}

/// Default bounded forward clock-skew tolerance in seconds between an object
/// store's `Date` clock (used to stamp [`Timestamp::issued_at`]) and a reader
/// host's wall clock.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;

/// Clamps a reader host's wall clock `now` forward to `ts.issued_at` when `now`
/// lags `ts.issued_at` by at most `max_clock_skew_secs`.
///
/// Never shifts `now` backward and never shifts `now` forward when the skew
/// exceeds `max_clock_skew_secs`, preserving fail-closed rejection of far-future
/// or expired timestamps.
#[must_use]
pub const fn clamp_freshness_now(
    now: u64,
    ts: Option<&Timestamp>,
    max_clock_skew_secs: u64,
) -> u64 {
    match ts {
        Some(t) if now < t.issued_at && t.issued_at.saturating_sub(now) <= max_clock_skew_secs => {
            t.issued_at
        }
        _ => now,
    }
}

/// Verifies snapshot authenticity, store/domain binding, recall commitment,
/// rollback floor, and optional strict timestamp freshness
/// (`Terrane.Provenance.checkFreshness`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn check_freshness<S: SignatureScheme>(
    sig_scheme: &S,
    snapshot_keys: &[Vec<u8>],
    ts_keys: &[Vec<u8>],
    expected_catalog_id: &[u8],
    domain: &Domain,
    mode: FreshnessMode,
    local_floor_seq: u64,
    now: u64,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
) -> bool {
    if !snap.is_well_formed()
        || snap.catalog_id != expected_catalog_id
        || &snap.domain != domain
        || snap.recall_root != snap.recalls.root()
        || !snapshot_keys.iter().any(|k| k == &snap.signer)
        || snap.manifest_seq < local_floor_seq
    {
        return false;
    }
    let Ok(snap_preimage) = snap.preimage() else {
        return false;
    };
    if !sig_scheme.verify(&snap.signer, &snap_preimage, &snap.signature) {
        return false;
    }

    match mode {
        FreshnessMode::Monotonic => true,
        FreshnessMode::Strict { max_age } => {
            let Some(t) = ts else {
                return false;
            };
            let Ok(snap_digest) = snap.digest() else {
                return false;
            };
            let Ok(ts_preimage) = t.preimage() else {
                return false;
            };
            t.is_well_formed()
                && t.catalog_id == expected_catalog_id
                && &t.domain == domain
                && ts_keys.iter().any(|k| k == &t.signer)
                && t.snapshot_seq == snap.manifest_seq
                && t.snapshot_hash == snap_digest
                && t.issued_at <= now
                && now <= t.expires_at
                && t.issued_at
                    .checked_add(max_age)
                    .is_some_and(|deadline| now <= deadline)
                && sig_scheme.verify(&t.signer, &ts_preimage, &t.signature)
        }
    }
}

/// Verifies snapshot authenticity and freshness like [`check_freshness`], while
/// tolerating bounded forward clock skew up to `max_clock_skew_secs` when a
/// reader's wall clock slightly lags the object store's `Date` clock
/// (`now < ts.issued_at <= now + max_clock_skew_secs`).
///
/// Expiry (`now <= ts.expires_at`) and maximum age (`now <= ts.issued_at + max_age`)
/// remain strictly enforced without extending timestamp validity.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn check_freshness_with_skew<S: SignatureScheme>(
    sig_scheme: &S,
    snapshot_keys: &[Vec<u8>],
    ts_keys: &[Vec<u8>],
    expected_catalog_id: &[u8],
    domain: &Domain,
    mode: FreshnessMode,
    local_floor_seq: u64,
    now: u64,
    max_clock_skew_secs: u64,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
) -> bool {
    let effective_now = match mode {
        FreshnessMode::Strict { .. } => clamp_freshness_now(now, ts, max_clock_skew_secs),
        FreshnessMode::Monotonic => now,
    };
    check_freshness(
        sig_scheme,
        snapshot_keys,
        ts_keys,
        expected_catalog_id,
        domain,
        mode,
        local_floor_seq,
        effective_now,
        snap,
        ts,
    )
}
