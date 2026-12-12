//! Labeled multimap (`MDB_DUPSORT` over canonical sorted records), chained L1
//! manifests, external content-addressed hotcaches with Bloom filters,
//! lock-free LRU access touches, and compaction-driven retention
//! (`Terrane.Multimap.*`).
//!
//! # Key encoding
//!
//! ```text
//! entries\0<ns>\0<key>\0<32-byte-variant-id>                      primary record key
//! by-label\0<k>\0<v>\0<ns>\0<key>\0<32-byte-variant-id>           selective inverted index
//! <domain>/manifests/<20-digit-epoch>-<20-digit-seq>.manifest     chained L1 manifest
//! <domain>/manifests/_latest                                      best-effort hint
//! ```
//!
//! Because `valid_catalog_namespace` forbids `0x00` in `ns`, valid keys forbid
//! `0x00` in `key`, and `0x00` is strictly smaller than every non-zero byte,
//! [`RecordKey::encode_primary_key`] is strictly order-isomorphic to
//! [`RecordKey`]'s total order.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;
use terrane_format::domain::Domain;

use crate::CatalogError;
use crate::provenance::{RecallSet, Variant, is_recalled, variant_better};
use crate::wal::{
    AttributedEntry, CATALOG_ID_BYTES, EntryKind, GENESIS_HASH, Watermark, domain_from_cbor,
    domain_hash, domain_to_cbor, valid_writer_name,
};

pub use crate::wal::valid_catalog_namespace;

/// Domain separation tag for canonical L1 catalog manifest digests.
pub const MANIFEST_DOMAIN: &[u8] = b"terrane-catalog-manifest-v1";

/// Domain separation tag for external multimap shard digests.
pub const SHARD_DOMAIN: &[u8] = b"terrane-shard-v1";

/// Domain separation tag for bundled hotcache digests.
pub const HOTCACHE_DOMAIN: &[u8] = b"terrane-hotcache-v1";

/// Domain separation tag for canonical multimap root commitments.
pub const MULTIMAP_ROOT_DOMAIN: &[u8] = b"terrane-multimap-root-v1";

/// Dedicated catalog namespace for lock-free LRU access touches.
pub const NS_ACCESS: &str = "access";

/// Number of independent hash probes used by the hotcache Bloom filter.
pub const BLOOM_PROBES: usize = 2;

/// Returns whether a `(key, value)` label pair is `0x00`-free so secondary
/// index keys remain injective and order-preserving (`Terrane.Multimap.Label.valid`).
#[must_use]
pub fn valid_label_pair(key: &[u8], value: &[u8]) -> bool {
    !key.contains(&0x00) && !value.contains(&0x00)
}

/// Primary key of one multimap record (`Terrane.Multimap.RecordKey`).
///
/// `(ns, key)` names the logical entry while `variant_id` distinguishes
/// coexisting non-bit-identical realizations.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RecordKey {
    /// Catalog namespace (must satisfy [`valid_catalog_namespace`]).
    pub ns: Vec<u8>,
    /// Lookup key within `ns` (must not contain `0x00`).
    pub key: Vec<u8>,
    /// Deterministic 32-byte variant identifier.
    #[serde(with = "crate::serde_digest")]
    pub variant_id: Digest,
}

impl RecordKey {
    /// Returns whether this record key satisfies the unambiguous key-encoding
    /// and protocol namespace invariants (`Terrane.Multimap.RecordKey.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_catalog_namespace(&self.ns) && !self.key.contains(&0x00)
    }

    /// Encodes this key into its order-isomorphic primary byte representation:
    /// `entries\0<ns>\0<key>\0<32-byte-variant_id>`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if [`Self::is_valid`] is `false`.
    pub fn encode_primary_key(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_valid() {
            return Err(CatalogError::InvalidRecord {
                reason: "RecordKey failed namespace or NUL-free key validation",
            });
        }
        let mut out = Vec::with_capacity(8 + self.ns.len() + 1 + self.key.len() + 1 + 32);
        out.extend_from_slice(b"entries\0");
        out.extend_from_slice(&self.ns);
        out.push(0x00);
        out.extend_from_slice(&self.key);
        out.push(0x00);
        out.extend_from_slice(self.variant_id.as_bytes());
        Ok(out)
    }

    /// Decodes a primary byte key produced by [`Self::encode_primary_key`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if the prefix, delimiters,
    /// trailing 32-byte variant ID, or namespace/key validation fails.
    pub fn decode_primary_key(bytes: &[u8]) -> Result<Self, CatalogError> {
        let rest = bytes
            .strip_prefix(b"entries\0")
            .ok_or(CatalogError::InvalidRecord {
                reason: "primary key missing `entries\\0` prefix",
            })?;
        let ns_nul = rest
            .iter()
            .position(|&b| b == 0x00)
            .ok_or(CatalogError::InvalidRecord {
                reason: "primary key missing NUL after namespace",
            })?;
        let ns = rest[..ns_nul].to_vec();
        let after_ns = &rest[ns_nul + 1..];

        let key_nul =
            after_ns
                .iter()
                .position(|&b| b == 0x00)
                .ok_or(CatalogError::InvalidRecord {
                    reason: "primary key missing NUL after key",
                })?;
        let key = after_ns[..key_nul].to_vec();
        let vid_slice = &after_ns[key_nul + 1..];
        let variant_id = Digest::try_from(vid_slice).map_err(|_| CatalogError::InvalidRecord {
            reason: "primary key variant_id must be exactly 32 bytes",
        })?;

        let rk = Self {
            ns,
            key,
            variant_id,
        };
        if !rk.is_valid() {
            return Err(CatalogError::InvalidRecord {
                reason: "decoded primary key failed validation",
            });
        }
        Ok(rk)
    }

    /// Encodes a selective secondary inverted-index key:
    /// `by-label\0<k>\0<v>\0<ns>\0<key>\0<32-byte-variant_id>`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if `self` is invalid, or
    /// [`CatalogError::InvalidLabel`] if `label_key` or `label_value` contains `0x00`.
    pub fn encode_secondary_key(
        &self,
        label_key: &[u8],
        label_value: &[u8],
    ) -> Result<Vec<u8>, CatalogError> {
        if !self.is_valid() {
            return Err(CatalogError::InvalidRecord {
                reason: "RecordKey failed validation for secondary key encoding",
            });
        }
        if !valid_label_pair(label_key, label_value) {
            return Err(CatalogError::InvalidLabel {
                reason: "secondary index label key and value must not contain NUL bytes",
            });
        }
        let mut out = Vec::with_capacity(
            9 + label_key.len()
                + 1
                + label_value.len()
                + 1
                + self.ns.len()
                + 1
                + self.key.len()
                + 1
                + 32,
        );
        out.extend_from_slice(b"by-label\0");
        out.extend_from_slice(label_key);
        out.push(0x00);
        out.extend_from_slice(label_value);
        out.push(0x00);
        out.extend_from_slice(&self.ns);
        out.push(0x00);
        out.extend_from_slice(&self.key);
        out.push(0x00);
        out.extend_from_slice(self.variant_id.as_bytes());
        Ok(out)
    }
}

/// Canonicalizes a list of `(key, value)` origin claims into strictly ascending
/// deduplicated order.
#[must_use]
pub fn canonicalize_claims(claims: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let set: BTreeSet<(Vec<u8>, Vec<u8>)> = claims.iter().cloned().collect();
    set.into_iter().collect()
}

/// Value stored under a primary [`RecordKey`] (`Terrane.Multimap.EntryValue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryValue {
    /// Content-addressed payload digest (`objects/<content_id>/`).
    pub content_id: Digest,
    /// Canonical signature-free, timestamp-free unsigned payload digest.
    pub unsigned_payload_hash: Digest,
    /// Issuer-bound writer token identifier (`Token::id()`).
    pub writer_token_id: Digest,
    /// Surface-specific metadata bytes.
    pub metadata: Vec<u8>,
    /// Canonical sorted, deduplicated issuer-signed origin claims `(key, value)`.
    pub origin_claims: Vec<(Vec<u8>, Vec<u8>)>,
    /// Bounded effective attestation timestamp (`effective_attested_at`).
    pub attested_at: u64,
    /// Live realization or explicit deletion tombstone.
    pub kind: EntryKind,
}

impl EntryValue {
    /// Returns whether `self` and `other` agree on all immutable payload fields
    /// committed by `RecordKey::variant_id` (`Terrane.Multimap.EntryValue.Compatible`).
    #[must_use]
    pub fn is_compatible(&self, other: &Self) -> bool {
        self.content_id == other.content_id
            && self.unsigned_payload_hash == other.unsigned_payload_hash
            && self.writer_token_id == other.writer_token_id
            && self.metadata == other.metadata
            && self.kind == other.kind
    }

    /// Converts this entry value to canonical CBOR.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let claims = canonicalize_claims(&self.origin_claims)
            .into_iter()
            .map(|(k, v)| CborValue::Array(vec![CborValue::Bytes(k), CborValue::Bytes(v)]))
            .collect();
        CborValue::Array(vec![
            CborValue::Bytes(self.content_id.as_bytes().to_vec()),
            CborValue::Bytes(self.unsigned_payload_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.writer_token_id.as_bytes().to_vec()),
            CborValue::Bytes(self.metadata.clone()),
            CborValue::Array(claims),
            CborValue::Uint(self.attested_at),
            CborValue::Uint(self.kind.to_u64()),
        ])
    }

    /// Decodes an [`EntryValue`] from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if the CBOR layout, digest sizes,
    /// claims ordering, or kind tag is invalid.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidRecord {
            reason: "EntryValue must be a 7-element CBOR array",
        })?;
        if items.len() != 7 {
            return Err(CatalogError::InvalidRecord {
                reason: "EntryValue must have 7 elements",
            });
        }

        let content_id =
            Digest::try_from(items[0].as_bytes().ok_or(CatalogError::InvalidRecord {
                reason: "content_id must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidRecord {
                reason: "content_id must be 32 bytes",
            })?;
        let unsigned_payload_hash =
            Digest::try_from(items[1].as_bytes().ok_or(CatalogError::InvalidRecord {
                reason: "unsigned_payload_hash must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidRecord {
                reason: "unsigned_payload_hash must be 32 bytes",
            })?;
        let writer_token_id =
            Digest::try_from(items[2].as_bytes().ok_or(CatalogError::InvalidRecord {
                reason: "writer_token_id must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidRecord {
                reason: "writer_token_id must be 32 bytes",
            })?;
        let metadata = items[3]
            .as_bytes()
            .ok_or(CatalogError::InvalidRecord {
                reason: "metadata must be bytes",
            })?
            .to_vec();

        let raw_claims = items[4].as_array().ok_or(CatalogError::InvalidRecord {
            reason: "origin_claims must be an array",
        })?;
        let mut origin_claims = Vec::with_capacity(raw_claims.len());
        for raw in raw_claims {
            let pair = raw.as_array().ok_or(CatalogError::InvalidRecord {
                reason: "origin claim must be a 2-element array",
            })?;
            if pair.len() != 2 {
                return Err(CatalogError::InvalidRecord {
                    reason: "origin claim must have [key, value]",
                });
            }
            let k = pair[0]
                .as_bytes()
                .ok_or(CatalogError::InvalidRecord {
                    reason: "origin claim key must be bytes",
                })?
                .to_vec();
            let v = pair[1]
                .as_bytes()
                .ok_or(CatalogError::InvalidRecord {
                    reason: "origin claim value must be bytes",
                })?
                .to_vec();
            if !valid_label_pair(&k, &v) {
                return Err(CatalogError::InvalidLabel {
                    reason: "origin claim contains NUL byte",
                });
            }
            origin_claims.push((k, v));
        }

        let attested_at = items[5].as_uint().ok_or(CatalogError::InvalidRecord {
            reason: "attested_at must be uint",
        })?;
        let kind_tag = items[6].as_uint().ok_or(CatalogError::InvalidRecord {
            reason: "kind must be uint",
        })?;
        let kind = EntryKind::from_u64(kind_tag).ok_or(CatalogError::InvalidRecord {
            reason: "kind tag must be 0 or 1",
        })?;

        Ok(Self {
            content_id,
            unsigned_payload_hash,
            writer_token_id,
            metadata,
            origin_claims: canonicalize_claims(&origin_claims),
            attested_at,
            kind,
        })
    }
}

/// Semilattice join of two [`EntryValue`] records sharing the same
/// [`RecordKey`] (`Terrane.Multimap.mergeValue`).
///
/// Takes the sorted set union of `origin_claims` and `min(a.attested_at,
/// b.attested_at)`. On compatible entries this operation is associative,
/// commutative, and idempotent.
///
/// # Errors
///
/// Returns [`CatalogError::InvalidRecord`] if `a` and `b` disagree on any
/// immutable payload field (`content_id`, `unsigned_payload_hash`,
/// `writer_token_id`, `metadata`, or `kind`).
pub fn merge_entry(a: &EntryValue, b: &EntryValue) -> Result<EntryValue, CatalogError> {
    if !a.is_compatible(b) {
        return Err(CatalogError::InvalidRecord {
            reason: "cannot merge incompatible EntryValues sharing the same RecordKey",
        });
    }
    let mut claims: BTreeSet<(Vec<u8>, Vec<u8>)> = a.origin_claims.iter().cloned().collect();
    claims.extend(b.origin_claims.iter().cloned());

    Ok(EntryValue {
        content_id: a.content_id,
        unsigned_payload_hash: a.unsigned_payload_hash,
        writer_token_id: a.writer_token_id,
        metadata: a.metadata.clone(),
        origin_claims: claims.into_iter().collect(),
        attested_at: a.attested_at.min(b.attested_at),
        kind: a.kind,
    })
}

/// One complete labeled multimap record (`Terrane.Multimap.Record`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultimapRecord {
    /// Primary key `(ns, key, variant_id)`.
    pub key: RecordKey,
    /// Associated realization value.
    pub value: EntryValue,
}

impl MultimapRecord {
    /// Converts this record into canonical CBOR `[ns, key, variant_id, value]`.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.key.ns.clone()),
            CborValue::Bytes(self.key.key.clone()),
            CborValue::Bytes(self.key.variant_id.as_bytes().to_vec()),
            self.value.to_cbor(),
        ])
    }

    /// Decodes a [`MultimapRecord`] from canonical CBOR.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if the layout or key fails validation.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidRecord {
            reason: "MultimapRecord must be a 4-element CBOR array",
        })?;
        if items.len() != 4 {
            return Err(CatalogError::InvalidRecord {
                reason: "MultimapRecord must have 4 elements",
            });
        }

        let ns = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidRecord {
                reason: "record ns must be bytes",
            })?
            .to_vec();
        let key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidRecord {
                reason: "record key must be bytes",
            })?
            .to_vec();
        let variant_id =
            Digest::try_from(items[2].as_bytes().ok_or(CatalogError::InvalidRecord {
                reason: "record variant_id must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidRecord {
                reason: "record variant_id must be 32 bytes",
            })?;

        let rkey = RecordKey {
            ns,
            key,
            variant_id,
        };
        if !rkey.is_valid() {
            return Err(CatalogError::InvalidRecord {
                reason: "decoded record key failed validation",
            });
        }
        let val = EntryValue::from_cbor(&items[3])?;
        Ok(Self {
            key: rkey,
            value: val,
        })
    }
}

/// Converts one verified [`AttributedEntry`] into its canonical
/// [`MultimapRecord`] (`Terrane.Multimap.recordOfAttributed`).
///
/// # Errors
///
/// Returns [`CatalogError`] if key validation or digest computation fails.
pub fn record_of_attributed(ae: &AttributedEntry) -> Result<MultimapRecord, CatalogError> {
    let variant_id = ae.entry.variant_id(&ae.domain, &ae.token_id)?;
    let unsigned_payload_hash = ae.entry.unsigned_payload_hash(&ae.domain)?;
    let key = RecordKey {
        ns: ae.entry.ns.clone(),
        key: ae.entry.key.clone(),
        variant_id,
    };
    if !key.is_valid() {
        return Err(CatalogError::InvalidRecord {
            reason: "attributed entry produced an invalid RecordKey",
        });
    }
    let value = EntryValue {
        content_id: ae.entry.content_id,
        unsigned_payload_hash,
        writer_token_id: ae.token_id,
        metadata: ae.entry.metadata.clone(),
        origin_claims: canonicalize_claims(&ae.origin_claims),
        attested_at: ae.effective_attested_at,
        kind: ae.entry.kind,
    };
    Ok(MultimapRecord { key, value })
}

/// Canonical labeled multimap state backed by an ordered [`BTreeMap`]
/// (`Terrane.Multimap.Multimap`).
///
/// Keys are strictly ascending and unique by [`RecordKey`], and every entry's
/// `origin_claims` are maintained in canonical sorted deduplicated order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultimapState {
    entries: BTreeMap<RecordKey, EntryValue>,
}

impl MultimapState {
    /// Creates an empty canonical multimap state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the number of stored records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the multimap contains no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts or semilattice-merges a record into the multimap.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if `key` is invalid or if an
    /// existing record at `key` has incompatible immutable payload fields.
    pub fn insert(&mut self, key: RecordKey, mut value: EntryValue) -> Result<(), CatalogError> {
        if !key.is_valid() {
            return Err(CatalogError::InvalidRecord {
                reason: "cannot insert invalid RecordKey into MultimapState",
            });
        }
        value.origin_claims = canonicalize_claims(&value.origin_claims);
        if let Some(existing) = self.entries.get(&key) {
            let merged = merge_entry(existing, &value)?;
            self.entries.insert(key, merged);
        } else {
            self.entries.insert(key, value);
        }
        Ok(())
    }

    /// Semilattice union of two canonical multimaps (`Terrane.Multimap.merge`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if any shared [`RecordKey`] has
    /// incompatible immutable payload fields.
    pub fn merge(&self, other: &Self) -> Result<Self, CatalogError> {
        let mut out = self.clone();
        for (key, value) in &other.entries {
            out.insert(key.clone(), value.clone())?;
        }
        Ok(out)
    }

    /// Overlays a slice of verified L0 WAL [`AttributedEntry`] records onto
    /// `self` (`Terrane.Multimap.overlayAttributed`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if attributing or merging any entry fails.
    pub fn overlay_attributed(&self, entries: &[AttributedEntry]) -> Result<Self, CatalogError> {
        let mut out = self.clone();
        for ae in entries {
            let rec = record_of_attributed(ae)?;
            out.insert(rec.key, rec.value)?;
        }
        Ok(out)
    }

    /// Looks up all coexisting realizations for `(ns, key)` in canonical
    /// `variant_id` order.
    #[must_use]
    pub fn lookup(&self, ns: &[u8], key: &[u8]) -> Vec<MultimapRecord> {
        let low = RecordKey {
            ns: ns.to_vec(),
            key: key.to_vec(),
            variant_id: Digest::new([0x00; 32]),
        };
        let high = RecordKey {
            ns: ns.to_vec(),
            key: key.to_vec(),
            variant_id: Digest::new([0xFF; 32]),
        };
        self.entries
            .range(low..=high)
            .map(|(k, v)| MultimapRecord {
                key: k.clone(),
                value: v.clone(),
            })
            .collect()
    }

    /// Looks up the unique entry for an exact [`RecordKey`].
    #[must_use]
    pub fn get(&self, key: &RecordKey) -> Option<&EntryValue> {
        self.entries.get(key)
    }

    /// Returns all records in canonical ascending [`RecordKey`] order.
    #[must_use]
    pub fn records(&self) -> Vec<MultimapRecord> {
        self.entries
            .iter()
            .map(|(k, v)| MultimapRecord {
                key: k.clone(),
                value: v.clone(),
            })
            .collect()
    }

    /// Builds the selective, canonically sorted secondary inverted index over
    /// origin claims whose label key belongs to `indexed_label_keys`.
    ///
    /// Keys outside `indexed_label_keys` are omitted, preventing write
    /// amplification on broad low-cardinality labels.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] if any secondary key encoding fails.
    pub fn build_secondary_index(
        &self,
        indexed_label_keys: &BTreeSet<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, CatalogError> {
        let mut index = BTreeSet::new();
        for (rk, val) in &self.entries {
            for (k, v) in &val.origin_claims {
                if indexed_label_keys.contains(k) {
                    index.insert(rk.encode_secondary_key(k, v)?);
                }
            }
        }
        Ok(index.into_iter().collect())
    }

    /// Computes the canonical BLAKE3 root commitment over all sorted records in
    /// this multimap (`Terrane.Multimap.multimapRoot`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn tree_root(&self) -> Result<Digest, CatalogError> {
        let items: Vec<CborValue> = self
            .entries
            .iter()
            .map(|(k, v)| {
                MultimapRecord {
                    key: k.clone(),
                    value: v.clone(),
                }
                .to_cbor()
            })
            .collect();
        let encoded = cbor_encode(&CborValue::Array(items))?;
        Ok(domain_hash(MULTIMAP_ROOT_DOMAIN, &encoded))
    }
}

/// Renders `<domain>/manifests/<20-digit-epoch>-<20-digit-seq>.manifest`.
///
/// # Errors
///
/// Returns [`CatalogError::Format`] if `domain` is invalid, or
/// [`CatalogError::InvalidManifest`] if `epoch == 0` or `seq == 0`.
pub fn manifest_key(domain: &Domain, epoch: u64, seq: u64) -> Result<String, CatalogError> {
    if epoch == 0 || seq == 0 {
        return Err(CatalogError::InvalidManifest {
            reason: "manifest epoch and seq must be >= 1",
        });
    }
    let dom = domain.render()?;
    Ok(format!("{dom}/manifests/{epoch:020}-{seq:020}.manifest"))
}

/// Renders the best-effort latest manifest hint path `<domain>/manifests/_latest`.
///
/// # Errors
///
/// Returns [`CatalogError::Format`] if `domain` is invalid.
pub fn latest_hint_key(domain: &Domain) -> Result<String, CatalogError> {
    let dom = domain.render()?;
    Ok(format!("{dom}/manifests/_latest"))
}

/// Immutable, hash-chained L1 manifest (`Terrane.Multimap.Manifest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// 16-byte store/catalog identity blocking cross-store replay.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Disclosure domain owning this manifest.
    pub domain: Domain,
    /// Strictly increasing 1-indexed L1 manifest sequence number.
    pub seq: u64,
    /// Direct predecessor sequence number (`0` iff `seq == 1`).
    pub prev_seq: u64,
    /// Digest of the direct predecessor manifest ([`GENESIS_HASH`] iff `seq == 1`).
    pub prev_manifest_hash: Digest,
    /// Root digest of the compacted multimap (`MultimapState::tree_root`).
    pub tree_root: Digest,
    /// Root digest of the consolidated `pack-dir/`.
    pub pack_dir_root: Digest,
    /// Strictly sorted, unique per-writer compacted WAL watermarks.
    pub watermarks: Vec<(Vec<u8>, Watermark)>,
    /// Canonical Merkle root of the active recall set (`RecallSet::root`).
    pub recall_root: Digest,
    /// Canonical digest commitment to the bundled [`Hotcache`].
    pub hotcache_hash: Digest,
    /// Monotonic 1-indexed compactor epoch.
    pub compactor_epoch: u64,
    /// Object-store server creation timestamp (`store_now`).
    pub created_at: u64,
}

impl Manifest {
    /// Returns whether `self` satisfies all structural, ordering, and
    /// chain-link well-formedness invariants (`Terrane.Multimap.Manifest.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        if !self.domain.is_valid() || self.seq == 0 || self.compactor_epoch == 0 {
            return false;
        }
        let prev_link_ok = if self.seq == 1 {
            self.prev_seq == 0 && self.prev_manifest_hash == GENESIS_HASH
        } else {
            self.prev_seq > 0 && self.prev_seq < self.seq
        };
        if !prev_link_ok {
            return false;
        }

        // Watermarks must be strictly sorted by writer_id, valid writer names,
        // and never carry a poisoned non-genesis hash at `seq == 0`.
        let mut prev_writer: Option<&[u8]> = None;
        for (writer, wm) in &self.watermarks {
            if !valid_writer_name(writer) {
                return false;
            }
            if wm.seq == 0 && wm.wal_hash != GENESIS_HASH {
                return false;
            }
            if let Some(prev) = prev_writer
                && prev >= writer.as_slice()
            {
                return false;
            }
            prev_writer = Some(writer.as_slice());
        }
        true
    }

    /// Converts this manifest into canonical CBOR committing to every field.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let wms = self
            .watermarks
            .iter()
            .map(|(w, wm)| {
                CborValue::Array(vec![
                    CborValue::Bytes(w.clone()),
                    CborValue::Uint(wm.seq),
                    CborValue::Bytes(wm.wal_hash.as_bytes().to_vec()),
                ])
            })
            .collect();

        CborValue::Array(vec![
            CborValue::Bytes(self.catalog_id.to_vec()),
            domain_to_cbor(&self.domain),
            CborValue::Uint(self.seq),
            CborValue::Uint(self.prev_seq),
            CborValue::Bytes(self.prev_manifest_hash.as_bytes().to_vec()),
            CborValue::Bytes(self.tree_root.as_bytes().to_vec()),
            CborValue::Bytes(self.pack_dir_root.as_bytes().to_vec()),
            CborValue::Array(wms),
            CborValue::Bytes(self.recall_root.as_bytes().to_vec()),
            CborValue::Bytes(self.hotcache_hash.as_bytes().to_vec()),
            CborValue::Uint(self.compactor_epoch),
            CborValue::Uint(self.created_at),
        ])
    }

    /// Encodes this manifest to canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidManifest`] if [`Self::is_well_formed`] is
    /// `false`, or [`CatalogError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_well_formed() {
            return Err(CatalogError::InvalidManifest {
                reason: "manifest failed well-formedness check before encoding",
            });
        }
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes a [`Manifest`] from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] or [`CatalogError::InvalidManifest`] if
    /// decoding or well-formedness validation fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(CatalogError::InvalidManifest {
            reason: "manifest must be a 12-element CBOR array",
        })?;
        if items.len() != 12 {
            return Err(CatalogError::InvalidManifest {
                reason: "manifest must have 12 elements",
            });
        }

        let catalog_id: [u8; CATALOG_ID_BYTES] = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidManifest {
                reason: "manifest catalog_id must be bytes",
            })?
            .try_into()
            .map_err(|_| CatalogError::InvalidManifest {
                reason: "manifest catalog_id must be 16 bytes",
            })?;
        let domain = domain_from_cbor(&items[1]).ok_or(CatalogError::InvalidManifest {
            reason: "invalid domain in manifest",
        })?;
        let seq = items[2].as_uint().ok_or(CatalogError::InvalidManifest {
            reason: "manifest seq must be uint",
        })?;
        let prev_seq = items[3].as_uint().ok_or(CatalogError::InvalidManifest {
            reason: "manifest prev_seq must be uint",
        })?;
        let prev_manifest_hash =
            Digest::try_from(items[4].as_bytes().ok_or(CatalogError::InvalidManifest {
                reason: "prev_manifest_hash must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidManifest {
                reason: "prev_manifest_hash must be 32 bytes",
            })?;
        let tree_root =
            Digest::try_from(items[5].as_bytes().ok_or(CatalogError::InvalidManifest {
                reason: "tree_root must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidManifest {
                reason: "tree_root must be 32 bytes",
            })?;
        let pack_dir_root =
            Digest::try_from(items[6].as_bytes().ok_or(CatalogError::InvalidManifest {
                reason: "pack_dir_root must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidManifest {
                reason: "pack_dir_root must be 32 bytes",
            })?;

        let raw_wms = items[7].as_array().ok_or(CatalogError::InvalidManifest {
            reason: "watermarks must be an array",
        })?;
        let mut watermarks = Vec::with_capacity(raw_wms.len());
        for raw in raw_wms {
            let triple = raw.as_array().ok_or(CatalogError::InvalidManifest {
                reason: "watermark entry must be a 3-element array",
            })?;
            if triple.len() != 3 {
                return Err(CatalogError::InvalidManifest {
                    reason: "watermark entry must have [writer, seq, wal_hash]",
                });
            }
            let writer = triple[0]
                .as_bytes()
                .ok_or(CatalogError::InvalidManifest {
                    reason: "watermark writer must be bytes",
                })?
                .to_vec();
            let wm_seq = triple[1].as_uint().ok_or(CatalogError::InvalidManifest {
                reason: "watermark seq must be uint",
            })?;
            let wal_hash =
                Digest::try_from(triple[2].as_bytes().ok_or(CatalogError::InvalidManifest {
                    reason: "watermark wal_hash must be bytes",
                })?)
                .map_err(|_| CatalogError::InvalidManifest {
                    reason: "watermark wal_hash must be 32 bytes",
                })?;
            watermarks.push((
                writer,
                Watermark {
                    seq: wm_seq,
                    wal_hash,
                },
            ));
        }

        let recall_root =
            Digest::try_from(items[8].as_bytes().ok_or(CatalogError::InvalidManifest {
                reason: "recall_root must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidManifest {
                reason: "recall_root must be 32 bytes",
            })?;
        let hotcache_hash =
            Digest::try_from(items[9].as_bytes().ok_or(CatalogError::InvalidManifest {
                reason: "hotcache_hash must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidManifest {
                reason: "hotcache_hash must be 32 bytes",
            })?;
        let compactor_epoch = items[10].as_uint().ok_or(CatalogError::InvalidManifest {
            reason: "compactor_epoch must be uint",
        })?;
        let created_at = items[11].as_uint().ok_or(CatalogError::InvalidManifest {
            reason: "created_at must be uint",
        })?;

        let manifest = Self {
            catalog_id,
            domain,
            seq,
            prev_seq,
            prev_manifest_hash,
            tree_root,
            pack_dir_root,
            watermarks,
            recall_root,
            hotcache_hash,
            compactor_epoch,
            created_at,
        };
        if !manifest.is_well_formed() {
            return Err(CatalogError::InvalidManifest {
                reason: "decoded manifest failed well-formedness check",
            });
        }
        Ok(manifest)
    }

    /// Computes the canonical domain-separated BLAKE3 digest of this manifest
    /// (`Terrane.Multimap.manifestHash`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
    pub fn manifest_hash(&self) -> Result<Digest, CatalogError> {
        let encoded = cbor_encode(&self.to_cbor())?;
        Ok(domain_hash(MANIFEST_DOMAIN, &encoded))
    }

    /// Looks up `writer`'s compacted watermark, defaulting to
    /// [`Watermark::empty`] when absent.
    #[must_use]
    pub fn watermark_of(&self, writer: &[u8]) -> Watermark {
        self.watermarks
            .iter()
            .find(|(w, _)| w.as_slice() == writer)
            .map_or_else(Watermark::empty, |(_, wm)| *wm)
    }

    /// Checks whether `cand` is a valid chain-linked, non-regressing successor
    /// to `prev` (`Terrane.Multimap.acceptManifest`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if hashing `prev` fails.
    pub fn accept_successor(prev: Option<&Self>, cand: &Self) -> Result<bool, CatalogError> {
        if !cand.is_well_formed() {
            return Ok(false);
        }
        let Some(p) = prev else {
            return Ok(true);
        };
        let prev_hash = p.manifest_hash()?;
        if cand.catalog_id != p.catalog_id
            || cand.domain != p.domain
            || cand.seq <= p.seq
            || cand.prev_seq != p.seq
            || cand.prev_manifest_hash != prev_hash
            || cand.compactor_epoch < p.compactor_epoch
        {
            return Ok(false);
        }
        for (writer, prev_wm) in &p.watermarks {
            let cand_wm = cand.watermark_of(writer);
            let advanced = cand_wm.seq > prev_wm.seq
                || (cand_wm.seq == prev_wm.seq && cand_wm.wal_hash == prev_wm.wal_hash);
            if !advanced {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Zombie-safe, catalog-bound, chain-linked, equivocation-failing-closed L1
/// manifest resolution (`Terrane.Multimap.resolveLatestManifest`).
///
/// Filters `latest_hint` and `listed` to `(expected_catalog_id, domain)` +
/// well-formed + `is_trusted`, selects the highest observed `compactor_epoch`,
/// fails closed (`Ok(None)`) on any same-epoch sequence equivocation or
/// chain-link / watermark regression, and ignores delayed lower-epoch zombies.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if hashing manifests fails.
pub fn resolve_latest_manifest<F>(
    expected_catalog_id: &[u8; CATALOG_ID_BYTES],
    domain: &Domain,
    is_trusted: F,
    latest_hint: Option<&Manifest>,
    listed: &[Manifest],
) -> Result<Option<Manifest>, CatalogError>
where
    F: Fn(&Manifest) -> bool,
{
    let mut trusted: Vec<Manifest> = Vec::new();
    if let Some(hint) = latest_hint
        && &hint.catalog_id == expected_catalog_id
        && &hint.domain == domain
        && hint.is_well_formed()
        && is_trusted(hint)
    {
        trusted.push(hint.clone());
    }
    for m in listed {
        if &m.catalog_id == expected_catalog_id
            && &m.domain == domain
            && m.is_well_formed()
            && is_trusted(m)
        {
            trusted.push(m.clone());
        }
    }

    if trusted.is_empty() {
        return Ok(None);
    }

    let max_epoch = trusted.iter().map(|m| m.compactor_epoch).max().unwrap_or(0);
    let top_raw: Vec<Manifest> = trusted
        .iter()
        .filter(|m| m.compactor_epoch == max_epoch)
        .cloned()
        .collect();

    // Fail closed on any same-epoch sequence equivocation.
    for (i, a) in top_raw.iter().enumerate() {
        for b in &top_raw[i + 1..] {
            if a.seq == b.seq && a != b {
                return Ok(None);
            }
        }
    }

    let mut top_sorted: BTreeMap<u64, Manifest> = BTreeMap::new();
    for m in top_raw {
        top_sorted.entry(m.seq).or_insert(m);
    }
    let ordered: Vec<Manifest> = top_sorted.into_values().collect();
    let Some(first_top) = ordered.first() else {
        return Ok(None);
    };

    // Optionally verify the direct hash-linked lower-epoch predecessor when present.
    let mut linked_pred: Option<Manifest> = None;
    for m in &trusted {
        if m.compactor_epoch < max_epoch
            && m.seq == first_top.prev_seq
            && m.manifest_hash()? == first_top.prev_manifest_hash
        {
            linked_pred = Some(m.clone());
            break;
        }
    }

    let mut current = linked_pred;
    for cand in ordered {
        if !Manifest::accept_successor(current.as_ref(), &cand)? {
            return Ok(None);
        }
        current = Some(cand);
    }

    Ok(current)
}

/// Computes the composite key `ns || 0x00 || key` used by Bloom probes and
/// zone-map range checks.
#[must_use]
pub fn composite_key(ns: &[u8], key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ns.len() + 1 + key.len());
    out.extend_from_slice(ns);
    out.push(0x00);
    out.extend_from_slice(key);
    out
}

/// Computes the concrete Bloom bit position for hash probe `k` over `(ns, key)`
/// mapped into `[0, num_bits)` (`Terrane.Multimap.bloomIndex`).
///
/// Returns `0` if `num_bits == 0`.
#[must_use]
pub fn bloom_index(num_bits: usize, probe: u8, ns: &[u8], key: &[u8]) -> usize {
    if num_bits == 0 {
        return 0;
    }
    let comp = composite_key(ns, key);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[probe]);
    hasher.update(&comp);
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    let val = u64::from_be_bytes(prefix);
    usize::try_from(val % (num_bits as u64)).unwrap_or(0)
}

/// Builds a concrete bitset Bloom filter over all `(ns, key)` pairs in `state`
/// (`Terrane.Multimap.buildBloom`).
#[must_use]
pub fn build_bloom(num_bits: usize, state: &MultimapState) -> Vec<bool> {
    let mut bits = vec![false; num_bits];
    if num_bits == 0 {
        return bits;
    }
    for rk in state.entries.keys() {
        for probe in 0..u8::try_from(BLOOM_PROBES).unwrap_or(2) {
            let idx = bloom_index(num_bits, probe, &rk.ns, &rk.key);
            if let Some(slot) = bits.get_mut(idx) {
                *slot = true;
            }
        }
    }
    bits
}

/// Tests whether `(ns, key)` passes all Bloom probes in `bits`.
#[must_use]
pub fn bloom_test(num_bits: usize, bits: &[bool], ns: &[u8], key: &[u8]) -> bool {
    if num_bits == 0 || bits.len() != num_bits {
        return false;
    }
    for probe in 0..u8::try_from(BLOOM_PROBES).unwrap_or(2) {
        let idx = bloom_index(num_bits, probe, ns, key);
        if !bits.get(idx).copied().unwrap_or(false) {
            return false;
        }
    }
    true
}

/// Packs a Boolean Bloom bitset LSB-first into minimal bytes (`ceil(len / 8)`),
/// zero-padding trailing high bits of the final byte.
#[must_use]
pub fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits.len().div_ceil(8));
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit {
                byte |= 1u8 << i;
            }
        }
        out.push(byte);
    }
    out
}

/// Unpacks `num_bits` LSB-first bits from `bytes`, rejecting wrong byte lengths
/// or non-zero trailing padding bits.
///
/// # Errors
///
/// Returns [`CatalogError::InvalidHotcache`] if the byte length does not equal
/// `ceil(num_bits / 8)` or any trailing padding bit is non-zero.
pub fn unpack_bits(num_bits: usize, bytes: &[u8]) -> Result<Vec<bool>, CatalogError> {
    let expected_bytes = num_bits.div_ceil(8);
    if bytes.len() != expected_bytes {
        return Err(CatalogError::InvalidHotcache {
            reason: "Bloom bitset byte length does not match bloom_bits",
        });
    }
    let mut bits = Vec::with_capacity(num_bits);
    let mut remaining = num_bits;
    for &byte in bytes {
        let count = remaining.min(8);
        if count < 8 && (byte >> count) != 0 {
            return Err(CatalogError::InvalidHotcache {
                reason: "Bloom bitset has non-zero high padding bits",
            });
        }
        for i in 0..count {
            bits.push(((byte >> i) & 1) == 1);
        }
        remaining -= count;
    }
    Ok(bits)
}

/// Computes the content-addressed BLAKE3 digest of an external multimap shard
/// (`Terrane.Multimap.shardDigest`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn shard_digest(records: &[MultimapRecord]) -> Result<Digest, CatalogError> {
    let items = records.iter().map(MultimapRecord::to_cbor).collect();
    let encoded = cbor_encode(&CborValue::Array(items))?;
    Ok(domain_hash(SHARD_DOMAIN, &encoded))
}

/// Compact zone-map metadata stored inside [`Hotcache`] (no inline records)
/// (`Terrane.Multimap.ZoneShardMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneShardMeta {
    /// Minimum composite key (`ns\0key`) in this shard.
    pub min_key: Vec<u8>,
    /// Maximum composite key (`ns\0key`) in this shard.
    pub max_key: Vec<u8>,
    /// Content-addressed [`shard_digest`] of the external shard payload.
    pub node_id: Digest,
}

impl ZoneShardMeta {
    /// Returns whether composite key `k` lies lexicographically within
    /// `[self.min_key, self.max_key]`.
    #[must_use]
    pub fn contains(&self, k: &[u8]) -> bool {
        k >= self.min_key.as_slice() && k <= self.max_key.as_slice()
    }
}

/// Bundled external content-addressed hotcache attached to an L1 [`Manifest`]
/// (`Terrane.Multimap.Hotcache`).
///
/// Stores top-level separator pointers, [`ZoneShardMeta`] bounds/digests, and
/// a concrete Bloom bitset while actual records remain in external shards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hotcache {
    /// Multimap tree root digest (must equal `manifest.tree_root`).
    pub root: Digest,
    /// Cached top-level separator pointers `(separator_key, child_node_id)`.
    pub top_levels: Vec<(Vec<u8>, Digest)>,
    /// Compact zone-map shard metadata.
    pub shards: Vec<ZoneShardMeta>,
    /// Bit width of the Bloom filter (`> 0`).
    pub bloom_bits: usize,
    /// Concrete Bloom bitset (length must equal `bloom_bits`).
    pub bloom: Vec<bool>,
}

impl Hotcache {
    /// Builds a [`Hotcache`] and external content-addressed shard map from a
    /// [`MultimapState`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidHotcache`] if `shard_size == 0` or
    /// `bloom_bits == 0`, or [`CatalogError::Cbor`] if hashing fails.
    pub fn build(
        state: &MultimapState,
        shard_size: usize,
        bloom_bits: usize,
    ) -> Result<(Self, BTreeMap<Digest, Vec<MultimapRecord>>), CatalogError> {
        if shard_size == 0 || bloom_bits == 0 {
            return Err(CatalogError::InvalidHotcache {
                reason: "shard_size and bloom_bits must be > 0",
            });
        }
        let root = state.tree_root()?;
        let all_records = state.records();
        let mut shards = Vec::new();
        let mut top_levels = Vec::new();
        let mut shard_store = BTreeMap::new();

        for chunk in all_records.chunks(shard_size) {
            let Some(first) = chunk.first() else {
                continue;
            };
            let Some(last) = chunk.last() else {
                continue;
            };
            let min_key = composite_key(&first.key.ns, &first.key.key);
            let max_key = composite_key(&last.key.ns, &last.key.key);
            let node_id = shard_digest(chunk)?;
            top_levels.push((min_key.clone(), node_id));
            shards.push(ZoneShardMeta {
                min_key,
                max_key,
                node_id,
            });
            shard_store.insert(node_id, chunk.to_vec());
        }

        let bloom = build_bloom(bloom_bits, state);
        Ok((
            Self {
                root,
                top_levels,
                shards,
                bloom_bits,
                bloom,
            },
            shard_store,
        ))
    }

    /// Computes the canonical BLAKE3 digest of this hotcache committed inside
    /// [`Manifest::hotcache_hash`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidHotcache`] if `bloom.len() != bloom_bits`,
    /// or [`CatalogError::Cbor`] if encoding fails.
    pub fn digest(&self) -> Result<Digest, CatalogError> {
        if self.bloom_bits == 0 || self.bloom.len() != self.bloom_bits {
            return Err(CatalogError::InvalidHotcache {
                reason: "hotcache bloom_bits must be > 0 and match bloom.len()",
            });
        }
        let tops = self
            .top_levels
            .iter()
            .map(|(k, id)| {
                CborValue::Array(vec![
                    CborValue::Bytes(k.clone()),
                    CborValue::Bytes(id.as_bytes().to_vec()),
                ])
            })
            .collect();
        let metas = self
            .shards
            .iter()
            .map(|z| {
                CborValue::Array(vec![
                    CborValue::Bytes(z.min_key.clone()),
                    CborValue::Bytes(z.max_key.clone()),
                    CborValue::Bytes(z.node_id.as_bytes().to_vec()),
                ])
            })
            .collect();
        let val = CborValue::Array(vec![
            CborValue::Bytes(self.root.as_bytes().to_vec()),
            CborValue::Array(tops),
            CborValue::Array(metas),
            CborValue::Uint(u64::try_from(self.bloom_bits).unwrap_or(u64::MAX)),
            CborValue::Bytes(pack_bits(&self.bloom)),
        ]);
        let encoded = cbor_encode(&val)?;
        Ok(domain_hash(HOTCACHE_DOMAIN, &encoded))
    }

    /// Performs a verified hotcache lookup for `(ns, key)` against `manifest`
    /// and external shard fetcher `fetch_shard` (`Terrane.Multimap.hotcacheLookup`).
    ///
    /// Fails closed on root mismatch, hotcache digest mismatch, missing shards,
    /// or tampered shard payloads whose [`shard_digest`] disagrees with
    /// [`ZoneShardMeta::node_id`].
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidHotcache`] if integrity checks fail or a
    /// candidate shard is missing or tampered.
    pub fn lookup<F>(
        &self,
        manifest: &Manifest,
        ns: &[u8],
        key: &[u8],
        fetch_shard: F,
    ) -> Result<Vec<MultimapRecord>, CatalogError>
    where
        F: Fn(&Digest) -> Option<Vec<MultimapRecord>>,
    {
        if self.root != manifest.tree_root {
            return Err(CatalogError::InvalidHotcache {
                reason: "hotcache root does not match manifest.tree_root",
            });
        }
        if self.digest()? != manifest.hotcache_hash {
            return Err(CatalogError::InvalidHotcache {
                reason: "hotcache digest does not match manifest.hotcache_hash",
            });
        }
        if !bloom_test(self.bloom_bits, &self.bloom, ns, key) {
            return Ok(Vec::new());
        }

        let target = composite_key(ns, key);
        let mut results = Vec::new();
        for zone in &self.shards {
            if !zone.contains(&target) {
                continue;
            }
            let shard = fetch_shard(&zone.node_id).ok_or(CatalogError::InvalidHotcache {
                reason: "external hotcache shard missing from store",
            })?;
            if shard_digest(&shard)? != zone.node_id {
                return Err(CatalogError::InvalidHotcache {
                    reason: "external hotcache shard digest mismatch (tampered shard)",
                });
            }
            for rec in shard {
                if rec.key.ns.as_slice() == ns && rec.key.key.as_slice() == key {
                    results.push(rec);
                }
            }
        }
        Ok(results)
    }
}

// ---------------------------------------------------------------------------
// Lock-Free LRU Access Touches (`ns = "access"`) & Compaction Retention
// ---------------------------------------------------------------------------

/// One lock-free LRU access touch recorded under `ns = "access"` when serving a
/// variant (`Terrane.Multimap.Retention.AccessTouch`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessTouch {
    /// Namespace of the accessed variant.
    pub target_ns: Vec<u8>,
    /// Key of the accessed variant inside `target_ns`.
    pub target_key: Vec<u8>,
    /// 32-byte `variant_id` of the accessed variant.
    pub target_variant_id: Digest,
    /// Server timestamp (`store_now`) of the read hit.
    pub last_used: u64,
}

impl AccessTouch {
    /// Returns whether this touch is canonically well-formed.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        valid_catalog_namespace(&self.target_ns) && !self.target_key.contains(&0x00)
    }

    /// Computes the deterministic 64-byte ASCII lowercase hex multimap key inside
    /// `ns = "access"` for this touch.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if encoding the target tuple fails.
    pub fn touch_key(&self) -> Result<Vec<u8>, CatalogError> {
        let val = CborValue::Array(vec![
            CborValue::Bytes(self.target_ns.clone()),
            CborValue::Bytes(self.target_key.clone()),
            CborValue::Bytes(self.target_variant_id.as_bytes().to_vec()),
        ]);
        let encoded = cbor_encode(&val)?;
        Ok(hex_encode(blake3::hash(&encoded).as_bytes()).into_bytes())
    }

    /// Encodes this touch into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::InvalidRecord`] if not well-formed, or
    /// [`CatalogError::Cbor`] on encoding failure.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_well_formed() {
            return Err(CatalogError::InvalidRecord {
                reason: "AccessTouch failed well-formedness validation",
            });
        }
        let val = CborValue::Array(vec![
            CborValue::Bytes(self.target_ns.clone()),
            CborValue::Bytes(self.target_key.clone()),
            CborValue::Bytes(self.target_variant_id.as_bytes().to_vec()),
            CborValue::Uint(self.last_used),
        ]);
        Ok(cbor_encode(&val)?)
    }

    /// Decodes an [`AccessTouch`] from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] or [`CatalogError::InvalidRecord`] if
    /// decoding or well-formedness checks fail.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let val = cbor_decode(bytes)?;
        let items = val.as_array().ok_or(CatalogError::InvalidRecord {
            reason: "AccessTouch must be a 4-element CBOR array",
        })?;
        if items.len() != 4 {
            return Err(CatalogError::InvalidRecord {
                reason: "AccessTouch must have 4 elements",
            });
        }
        let target_ns = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidRecord {
                reason: "AccessTouch target_ns must be bytes",
            })?
            .to_vec();
        let target_key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidRecord {
                reason: "AccessTouch target_key must be bytes",
            })?
            .to_vec();
        let target_variant_id =
            Digest::try_from(items[2].as_bytes().ok_or(CatalogError::InvalidRecord {
                reason: "AccessTouch target_variant_id must be bytes",
            })?)
            .map_err(|_| CatalogError::InvalidRecord {
                reason: "AccessTouch target_variant_id must be 32 bytes",
            })?;
        let last_used = items[3].as_uint().ok_or(CatalogError::InvalidRecord {
            reason: "AccessTouch last_used must be uint",
        })?;

        let touch = Self {
            target_ns,
            target_key,
            target_variant_id,
            last_used,
        };
        if !touch.is_well_formed() {
            return Err(CatalogError::InvalidRecord {
                reason: "decoded AccessTouch failed validation",
            });
        }
        Ok(touch)
    }
}

/// Folds a slice of [`AccessTouch`] records into a per-target `last_used` map
/// by taking `max` (`Terrane.Multimap.Retention.mergeTouches`).
///
/// Because `u64::max` is associative, commutative, and idempotent, concurrent
/// gateway touch batches merge without coordination or CAS contention.
#[must_use]
pub fn merge_touches(touches: &[AccessTouch]) -> BTreeMap<(Vec<u8>, Vec<u8>, Digest), u64> {
    let mut map: BTreeMap<(Vec<u8>, Vec<u8>, Digest), u64> = BTreeMap::new();
    for t in touches {
        let key = (
            t.target_ns.clone(),
            t.target_key.clone(),
            t.target_variant_id,
        );
        map.entry(key)
            .and_modify(|ts| *ts = (*ts).max(t.last_used))
            .or_insert(t.last_used);
    }
    map
}

/// Computes the effective last-used timestamp for a variant:
/// `max(attested_at, merged_touch_last_used)`.
#[must_use]
pub fn effective_last_used(
    touch_map: &BTreeMap<(Vec<u8>, Vec<u8>, Digest), u64>,
    variant: &Variant,
) -> u64 {
    let touch_ts = touch_map
        .get(&(variant.ns.clone(), variant.key.clone(), variant.variant_id))
        .copied()
        .unwrap_or(0);
    variant.attested_at.max(touch_ts)
}

/// Per-namespace retention bounds (`Terrane.Multimap.Retention.NsRetention`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NsRetention {
    /// Optional idle TTL in seconds since `effective_last_used`.
    pub ttl_secs: Option<u64>,
    /// Optional total byte quota for this namespace.
    pub quota_bytes: Option<u64>,
}

/// Callback mapping a catalog namespace to its [`NsRetention`] policy.
pub type NsRetentionFn = Box<dyn Fn(&[u8]) -> NsRetention>;

/// Callback returning the byte weight of a [`Variant`] for quota accounting.
pub type VariantSizeFn = Box<dyn Fn(&Variant) -> u64>;

/// Dependency protection callback returning `true` when a variant is pinned by
/// a surviving live dependent.
pub type ProtectedByLiveFn = Box<dyn Fn(&[Variant], &Variant) -> bool>;

/// Callback returning the dependency-sweep rank of a namespace (lower first).
pub type NsRankFn = Box<dyn Fn(&[u8]) -> u64>;

/// Callback returning the quota eviction priority of a variant (lower first).
pub type EvictionPriorityFn = Box<dyn Fn(&Variant) -> u64>;

/// Unified compaction-driven retention policy across all catalog namespaces
/// (`Terrane.Multimap.Retention.RetentionPolicy`).
pub struct RetentionPolicy {
    /// Per-namespace TTL and byte-quota lookup.
    pub by_ns: NsRetentionFn,
    /// Byte weight of one variant for quota accounting.
    pub size_of: VariantSizeFn,
    /// Dependency protection predicate: returns `true` when `v` is referenced
    /// by a surviving dependent in `live`.
    pub protected_by_live: ProtectedByLiveFn,
    /// Dependency-sweep rank per namespace (lower ranks sweep first).
    pub ns_rank: NsRankFn,
    /// Per-variant eviction priority within a namespace (lower priority is
    /// evicted before higher priority under quota pressure).
    pub eviction_priority: EvictionPriorityFn,
}

impl RetentionPolicy {
    /// Constructs a simple TTL-only retention policy with no byte quota and no
    /// cross-variant dependency protection.
    #[must_use]
    pub fn ttl_only(ttl_secs: u64) -> Self {
        Self {
            by_ns: Box::new(move |_| NsRetention {
                ttl_secs: Some(ttl_secs),
                quota_bytes: None,
            }),
            size_of: Box::new(|_| 0),
            protected_by_live: Box::new(|_, _| false),
            ns_rank: Box::new(|_| 0),
            eviction_priority: Box::new(|_| 0),
        }
    }
}

/// Result of one deterministic compaction retention pass
/// (`Terrane.Multimap.Retention.RetentionPlan`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    /// Variants surviving into the new compacted L1 manifest.
    pub surviving_variants: Vec<Variant>,
    /// Variants evicted during this compaction pass.
    pub evicted_variants: Vec<Variant>,
    /// `ns = "access"` touch records whose target variant survived.
    pub surviving_touches: Vec<AccessTouch>,
}

/// Returns whether a non-recalled tombstone `t` dominates and supersedes a live
/// variant `v` for the same `(ns, key)` (`Terrane.Multimap.Retention.tombstoneSupersedes`).
#[must_use]
pub fn tombstone_supersedes(t: &Variant, v: &Variant) -> bool {
    t.kind == EntryKind::Tombstone
        && v.kind == EntryKind::Live
        && t.ns == v.ns
        && t.key == v.key
        && v.labels.iter().all(|l| t.labels.contains(l))
        && variant_better(t, v)
}

/// Returns whether a non-recalled tombstone `t` makes an older tombstone `v`
/// redundant (`Terrane.Multimap.Retention.tombstoneSubsumesTombstone`).
#[must_use]
pub fn tombstone_subsumes_tombstone(pol: &RetentionPolicy, t: &Variant, v: &Variant) -> bool {
    t.kind == EntryKind::Tombstone
        && v.kind == EntryKind::Tombstone
        && t.ns == v.ns
        && t.key == v.key
        && (pol.eviction_priority)(v) <= (pol.eviction_priority)(t)
        && v.labels.iter().all(|l| t.labels.contains(l))
        && variant_better(t, v)
}

/// Returns whether tombstone `t` must remain protected while `live` still
/// contains a beaten same-priority or lower-priority live variant for `(ns, key)`
/// (`Terrane.Multimap.Retention.tombstoneGuardsLive`).
#[must_use]
pub fn tombstone_guards_live(pol: &RetentionPolicy, live: &[Variant], t: &Variant) -> bool {
    if t.kind != EntryKind::Tombstone {
        return false;
    }
    let t_prio = (pol.eviction_priority)(t);
    live.iter().any(|v| {
        if v.kind != EntryKind::Live || v.ns != t.ns || v.key != t.key {
            return false;
        }
        let v_prio = (pol.eviction_priority)(v);
        v_prio < t_prio || (v_prio == t_prio && variant_better(t, v))
    })
}

fn ttl_expired(
    pol: &RetentionPolicy,
    touch_map: &BTreeMap<(Vec<u8>, Vec<u8>, Digest), u64>,
    now: u64,
    v: &Variant,
) -> bool {
    match (pol.by_ns)(&v.ns).ttl_secs {
        None => false,
        Some(ttl) => effective_last_used(touch_map, v).saturating_add(ttl) <= now,
    }
}

fn is_protected(pol: &RetentionPolicy, live: &[Variant], v: &Variant) -> bool {
    (pol.protected_by_live)(live, v) || tombstone_guards_live(pol, live, v)
}

fn sweep_namespace(
    pol: &RetentionPolicy,
    touch_map: &BTreeMap<(Vec<u8>, Vec<u8>, Digest), u64>,
    now: u64,
    live: &[Variant],
    ns: &[u8],
) -> Vec<Variant> {
    // Step 1: Drop unprotected TTL-expired variants in `ns`.
    let after_ttl: Vec<Variant> = live
        .iter()
        .filter(|v| {
            v.ns.as_slice() != ns
                || is_protected(pol, live, v)
                || !ttl_expired(pol, touch_map, now, v)
        })
        .cloned()
        .collect();

    // Step 2: Enforce byte quota over unprotected post-TTL variants in `ns` in
    // ascending `(eviction_priority, effective_last_used, variant_id)` order.
    let Some(quota) = (pol.by_ns)(ns).quota_bytes else {
        return after_ttl;
    };

    let mut protected_bytes = 0u64;
    let mut unprotected: Vec<&Variant> = Vec::new();
    for v in &after_ttl {
        if v.ns.as_slice() != ns {
            continue;
        }
        if is_protected(pol, &after_ttl, v) {
            protected_bytes = protected_bytes.saturating_add((pol.size_of)(v));
        } else {
            unprotected.push(v);
        }
    }

    unprotected.sort_by(|a, b| {
        (pol.eviction_priority)(a)
            .cmp(&(pol.eviction_priority)(b))
            .then_with(|| effective_last_used(touch_map, a).cmp(&effective_last_used(touch_map, b)))
            .then_with(|| a.variant_id.cmp(&b.variant_id))
    });

    let mut remaining_unprotected_bytes: u64 = unprotected
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add((pol.size_of)(v)));
    let mut victim_ids: BTreeSet<(Vec<u8>, Vec<u8>, Digest)> = BTreeSet::new();

    for cand in unprotected {
        if protected_bytes.saturating_add(remaining_unprotected_bytes) <= quota {
            break;
        }
        remaining_unprotected_bytes =
            remaining_unprotected_bytes.saturating_sub((pol.size_of)(cand));
        victim_ids.insert((cand.ns.clone(), cand.key.clone(), cand.variant_id));
    }

    after_ttl
        .into_iter()
        .filter(|v| !victim_ids.contains(&(v.ns.clone(), v.key.clone(), v.variant_id)))
        .collect()
}

/// Executes a single-pass dependency-ranked compaction retention pass
/// (`Terrane.Multimap.Retention.planCompactionRetention`).
///
/// Order of phases:
/// 1. Unconditionally drops all recalled variants (regardless of TTL, touches,
///    or dependency protection).
/// 2. Collapses live variants superseded by non-recalled tombstones and
///    redundant older tombstones.
/// 3. Sorts namespaces ascending by `(policy.ns_rank(ns), ns)` and sweeps each
///    namespace's unprotected TTL-expired entries and over-quota LRU victims,
///    updating the live set after each namespace so evicted referrers
///    immediately unprotect their dependencies.
/// 4. Prunes orphaned `ns = "access"` touches whose target variant did not
///    survive.
#[must_use]
pub fn plan_compaction_retention(
    policy: &RetentionPolicy,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan {
    let touch_map = merge_touches(touches);

    // 1. Drop all recalled variants unconditionally.
    let not_recalled: Vec<Variant> = variants
        .iter()
        .filter(|v| !is_recalled(recalls, v))
        .cloned()
        .collect();

    // 2. Collapse superseded live variants and subsumed older tombstones.
    let after_tombstones: Vec<Variant> = not_recalled
        .iter()
        .filter(|v| {
            !not_recalled
                .iter()
                .any(|t| tombstone_supersedes(t, v) || tombstone_subsumes_tombstone(policy, t, v))
        })
        .cloned()
        .collect();

    // 3. Collect and sort distinct namespaces by `(ns_rank, ns)`.
    let mut distinct_ns: Vec<Vec<u8>> = after_tombstones
        .iter()
        .map(|v| v.ns.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    distinct_ns.sort_by(|a, b| {
        (policy.ns_rank)(a)
            .cmp(&(policy.ns_rank)(b))
            .then_with(|| a.cmp(b))
    });

    let mut survivors = after_tombstones;
    for ns in &distinct_ns {
        survivors = sweep_namespace(policy, &touch_map, now, &survivors, ns);
    }

    let surviving_keys: BTreeSet<(Vec<u8>, Vec<u8>, Digest)> = survivors
        .iter()
        .map(|v| (v.ns.clone(), v.key.clone(), v.variant_id))
        .collect();

    let evicted_variants = variants
        .iter()
        .filter(|v| !surviving_keys.contains(&(v.ns.clone(), v.key.clone(), v.variant_id)))
        .cloned()
        .collect();

    // 4. Prune orphan touches whose target variant did not survive.
    let surviving_touches = touches
        .iter()
        .filter(|t| {
            surviving_keys.contains(&(
                t.target_ns.clone(),
                t.target_key.clone(),
                t.target_variant_id,
            ))
        })
        .cloned()
        .collect();

    RetentionPlan {
        surviving_variants: survivors,
        evicted_variants,
        surviving_touches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::{RecallEntry, RecallTarget};

    fn make_val(tag: u8, attested_at: u64, claims: Vec<(&[u8], &[u8])>) -> EntryValue {
        EntryValue {
            content_id: Digest::new([tag; 32]),
            unsigned_payload_hash: Digest::new([tag.wrapping_add(1); 32]),
            writer_token_id: Digest::new([tag.wrapping_add(2); 32]),
            metadata: vec![tag],
            origin_claims: claims
                .into_iter()
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect(),
            attested_at,
            kind: EntryKind::Live,
        }
    }

    fn make_variant(ns: &[u8], key: &[u8], tag: u8, attested_at: u64) -> Variant {
        Variant {
            ns: ns.to_vec(),
            key: key.to_vec(),
            variant_id: Digest::new([tag; 32]),
            content_id: Digest::new([tag.wrapping_add(10); 32]),
            unsigned_payload_hash: Digest::new([tag.wrapping_add(20); 32]),
            writer_token_id: Digest::new([tag.wrapping_add(30); 32]),
            raw_signature: Vec::new(),
            labels: Vec::new(),
            attested_at,
            metadata: Vec::new(),
            kind: EntryKind::Live,
        }
    }

    #[test]
    fn primary_key_order_isomorphism_and_selective_secondary_index() {
        let k1 = RecordKey {
            ns: b"a".to_vec(),
            key: b"z/1".to_vec(),
            variant_id: Digest::new([0xFF; 32]),
        };
        let k2 = RecordKey {
            ns: b"a/b".to_vec(),
            key: b"a".to_vec(),
            variant_id: Digest::new([0x00; 32]),
        };
        // `/` is forbidden in ns (`valid_catalog_namespace`), so k2 is invalid.
        assert!(k1.is_valid());
        assert!(!k2.is_valid());
        assert!(k2.encode_primary_key().is_err());

        let ka = RecordKey {
            ns: b"nix".to_vec(),
            key: b"foo".to_vec(),
            variant_id: Digest::new([0x01; 32]),
        };
        let kb = RecordKey {
            ns: b"nix".to_vec(),
            key: b"foo-bar".to_vec(),
            variant_id: Digest::new([0x00; 32]),
        };
        assert!(ka < kb);
        let Ok(ba) = ka.encode_primary_key() else {
            panic!("encode ka");
        };
        let Ok(bb) = kb.encode_primary_key() else {
            panic!("encode kb");
        };
        assert!(ba < bb);
        assert_eq!(RecordKey::decode_primary_key(&ba), Ok(ka.clone()));

        let mut state = MultimapState::new();
        let val = make_val(1, 100, vec![(b"env", b"prod"), (b"noisy", b"1")]);
        assert!(state.insert(ka.clone(), val).is_ok());

        let mut indexed = BTreeSet::new();
        indexed.insert(b"env".to_vec());
        let Ok(sec) = state.build_secondary_index(&indexed) else {
            panic!("secondary index");
        };
        assert_eq!(sec.len(), 1);
        let Ok(expected_sec) = ka.encode_secondary_key(b"env", b"prod") else {
            panic!("encode sec");
        };
        assert_eq!(sec[0], expected_sec);
    }

    #[test]
    fn semilattice_merge_is_commutative_associative_and_idempotent() {
        let a = make_val(7, 200, vec![(b"k2", b"v2")]);
        let b = make_val(7, 150, vec![(b"k1", b"v1")]);
        let c = make_val(7, 175, vec![(b"k3", b"v3")]);

        let Ok(ab) = merge_entry(&a, &b) else {
            panic!("ab");
        };
        let Ok(ba) = merge_entry(&b, &a) else {
            panic!("ba");
        };
        assert_eq!(ab, ba);
        assert_eq!(ab.attested_at, 150);

        let Ok(ab_c) = merge_entry(&ab, &c) else {
            panic!("ab_c");
        };
        let Ok(bc) = merge_entry(&b, &c) else {
            panic!("bc");
        };
        let Ok(a_bc) = merge_entry(&a, &bc) else {
            panic!("a_bc");
        };
        assert_eq!(ab_c, a_bc);

        let Ok(aa) = merge_entry(&ab, &ab) else {
            panic!("idem");
        };
        assert_eq!(aa, ab);

        // Incompatible payloads sharing a RecordKey fail closed.
        let incompatible = make_val(9, 100, vec![]);
        assert!(merge_entry(&a, &incompatible).is_err());
    }

    #[test]
    fn manifest_chain_zombie_rejection_and_hotcache_verification() {
        let mut state = MultimapState::new();
        let rk = RecordKey {
            ns: b"nix".to_vec(),
            key: b"abc".to_vec(),
            variant_id: Digest::new([0x05; 32]),
        };
        assert!(state.insert(rk.clone(), make_val(5, 100, vec![])).is_ok());

        let Ok((hc, shards)) = Hotcache::build(&state, 4, 64) else {
            panic!("build hotcache");
        };
        let Ok(hc_hash) = hc.digest() else {
            panic!("hotcache digest");
        };
        let Ok(tree_root) = state.tree_root() else {
            panic!("tree root");
        };

        let m1 = Manifest {
            catalog_id: [0x11; 16],
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: Digest::new([0x01; 32]),
            watermarks: vec![(
                b"w1".to_vec(),
                Watermark {
                    seq: 1,
                    wal_hash: Digest::new([0xAA; 32]),
                },
            )],
            recall_root: Digest::ZERO,
            hotcache_hash: hc_hash,
            compactor_epoch: 2,
            created_at: 1000,
        };
        let Ok(m1_hash) = m1.manifest_hash() else {
            panic!("m1 hash");
        };

        let m2 = Manifest {
            seq: 2,
            prev_seq: 1,
            prev_manifest_hash: m1_hash,
            compactor_epoch: 2,
            created_at: 1010,
            ..m1.clone()
        };
        let zombie = Manifest {
            seq: 3,
            prev_seq: 1,
            prev_manifest_hash: m1_hash,
            compactor_epoch: 1,
            created_at: 1020,
            ..m1.clone()
        };

        // Zombie from lower compactor epoch is ignored even at higher seq.
        let Ok(resolved) = resolve_latest_manifest(
            &[0x11; 16],
            &Domain::Public,
            |_| true,
            Some(&m1),
            &[zombie, m2.clone()],
        ) else {
            panic!("resolve");
        };
        assert_eq!(resolved, Some(m2.clone()));

        // Same-epoch equivocation fails closed.
        let mut m2_fork = m2.clone();
        m2_fork.created_at = 9999;
        let Ok(eqv) = resolve_latest_manifest(
            &[0x11; 16],
            &Domain::Public,
            |_| true,
            Some(&m2),
            &[m2_fork],
        ) else {
            panic!("resolve eqv");
        };
        assert_eq!(eqv, None);

        // Hotcache lookup succeeds on intact shards and fails closed on tampered shards.
        let Ok(found) = hc.lookup(&m1, b"nix", b"abc", |id| shards.get(id).cloned()) else {
            panic!("hotcache lookup");
        };
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, rk);

        assert!(
            hc.lookup(&m1, b"nix", b"abc", |_| Some(Vec::new()))
                .is_err()
        );
    }

    #[test]
    fn retention_drops_recalled_ttl_lru_and_prunes_orphan_touches() {
        let v_recalled = make_variant(b"nix", b"k1", 1, 900);
        let v_expired = make_variant(b"nix", b"k2", 2, 100);
        let v_touched = make_variant(b"nix", b"k3", 3, 100);
        let v_old_lru = make_variant(b"nix", b"k4", 4, 800);
        let v_new_lru = make_variant(b"nix", b"k5", 5, 950);

        let recalls = RecallSet {
            entries: vec![RecallEntry {
                target: RecallTarget::ContentDigest(v_recalled.content_id),
                reason: b"bad".to_vec(),
                recalled_at: 910,
            }],
        };

        let touches = vec![
            AccessTouch {
                target_ns: b"nix".to_vec(),
                target_key: b"k3".to_vec(),
                target_variant_id: v_touched.variant_id,
                last_used: 920,
            },
            AccessTouch {
                target_ns: b"nix".to_vec(),
                target_key: b"k2".to_vec(),
                target_variant_id: v_expired.variant_id,
                last_used: 150,
            },
        ];

        // Quota allows 2 variants (each size 100, quota 200), TTL is 500s at now=1000.
        // Survivors after recall+TTL: v_old_lru (800), v_touched (920), v_new_lru (950).
        // LRU quota evicts v_old_lru (oldest), keeping v_touched and v_new_lru.
        let policy = RetentionPolicy {
            by_ns: Box::new(|_| NsRetention {
                ttl_secs: Some(500),
                quota_bytes: Some(200),
            }),
            size_of: Box::new(|_| 100),
            protected_by_live: Box::new(|_, _| false),
            ns_rank: Box::new(|_| 0),
            eviction_priority: Box::new(|_| 0),
        };

        let plan = plan_compaction_retention(
            &policy,
            &recalls,
            &touches,
            1000,
            &[
                v_recalled.clone(),
                v_expired.clone(),
                v_touched.clone(),
                v_old_lru.clone(),
                v_new_lru.clone(),
            ],
        );

        assert!(!plan.surviving_variants.contains(&v_recalled));
        assert!(!plan.surviving_variants.contains(&v_expired));
        assert!(!plan.surviving_variants.contains(&v_old_lru));
        assert!(plan.surviving_variants.contains(&v_touched));
        assert!(plan.surviving_variants.contains(&v_new_lru));

        // Only the touch targeting surviving `v_touched` is retained.
        assert_eq!(plan.surviving_touches.len(), 1);
        assert_eq!(plan.surviving_touches[0].target_key, b"k3");
    }
}
