//! Complete store, catalog, and provenance key grammars (`Terrane.Format.Keys`).
//!
//! # Main-store key grammar (`StoreKey`)
//!
//! ```text
//! STORE                                            the store record
//! PROBE/<nonce>                                    a per-invocation startup probe key
//! <domain>/packs/<aa>/<id>-<nonce>.pack            a pack
//! <domain>/packs/<aa>/<id>-<nonce>.idx             its index
//! gc/lease                                         the collector's lease
//! gc/trash/<domain>/<id>-<nonce>                   a pack's tombstone
//! gc/trash-wal/<domain>/<writer>/<id>-<nonce>      a crashed-writer WAL delta pack tombstone
//! gc/trash-meta/<domain>/<id64>                    a catalog metadata tombstone
//! gc/quarantine-wal/<domain>/<writer>/<seq20>      a quarantined WAL segment marker
//! ```
//!
//! # Catalog & provenance key grammar (`CatalogKey`)
//!
//! ```text
//! <domain>/manifests/<epoch20>-<seq20>.manifest            immutable L1 manifest
//! <domain>/manifests/_latest                               best-effort latest manifest hint
//! <domain>/catalog/hotcache/<digest64>.cbor                bundled Hotcache metadata + Bloom
//! <domain>/catalog/shards/<nodeId64>.cbor                  external multimap shard
//! <domain>/catalog/pack-dir/<nodeId64>.cbor                consolidated pack-directory node
//! <domain>/provenance/snapshots/<epoch20>-<seq20>.cbor     signed Snapshot
//! <domain>/provenance/timestamp.cbor                       signed Timestamp
//! <domain>/provenance/endorsements/<target64>/<id64>.cbor  signed Endorsement
//! <domain>/provenance/recalls/<id64>.cbor                  domain-scoped Recall
//! provenance/recalls/<id64>.cbor                           store-wide GlobalRecall
//! <domain>/leases/compact                                  per-domain compaction lease
//! ```

use terrane_core::base::{Digest, valid_utf8_name};
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_core::refs::RefName;

use crate::domain::Domain;
use crate::error::FormatError;

/// Byte length of a per-upload pack nonce or per-invocation probe nonce (16 bytes / 128 bits).
pub const NONCE_BYTES: usize = 16;

/// Fixed decimal width of a sequence or epoch number in a store key (`20` digits).
pub const SEQ_WIDTH: usize = 20;

/// Maximum sequence number representable in a store key (`u64::MAX`, matching `< 2^64`).
pub const SEQ_MAX: u64 = u64::MAX;

/// Byte length of the `<id>-<nonce>` stem (`64 + 1 + 32 = 97`).
pub const PACK_STEM_LEN: usize = 64 + 1 + 2 * NONCE_BYTES;

/// Returns whether `writer` is a valid non-wildcard UTF-8 writer identifier
/// (`Terrane.validWriterName`: `valid_utf8_name(w) && w != "*" && w != "**"`).
#[must_use]
pub fn valid_writer_name(writer: &[u8]) -> bool {
    valid_utf8_name(writer) && writer != b"*" && writer != b"**"
}

/// Returns whether `ns` is a valid catalog namespace name
/// (`Terrane.Wal.validCatalogNamespace`: `valid_writer_name(ns) && ns != "_manifest"`).
#[must_use]
pub fn valid_catalog_namespace(ns: &[u8]) -> bool {
    valid_writer_name(ns) && ns != b"_manifest"
}

/// Storage request discipline assigned to every store key except probe keys
/// (`Terrane.Store.KeyClass`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyClass {
    /// Written once by create-if-absent; never overwritten in place.
    Immutable,
    /// Replaced only via whole-record compare-and-swap.
    Swap,
    /// Collector tombstone or quarantine marker created once and deleted after collection/restore.
    Tombstone,
}

/// Main-store keys in a Terrane object store (`Terrane.Format.Keys.Key`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreKey {
    /// `STORE`: the store identity and format record.
    Store,
    /// `PROBE/<nonce>`: per-invocation startup capability probe key.
    Probe([u8; NONCE_BYTES]),
    /// `<domain>/packs/<aa>/<id>-<nonce>.pack`: an immutable pack object.
    Pack {
        /// Owning disclosure domain.
        domain: Domain,
        /// Content-addressed pack identifier.
        id: Digest,
        /// Per-upload 128-bit random nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// `<domain>/packs/<aa>/<id>-<nonce>.idx`: sibling index of a pack object.
    Index {
        /// Owning disclosure domain.
        domain: Domain,
        /// Content-addressed pack identifier.
        id: Digest,
        /// Per-upload 128-bit random nonce shared with the pack.
        nonce: [u8; NONCE_BYTES],
    },
    /// Legacy `<domain>/refs/<ref name>`: mutable ref record (retired; rejected by `parse`).
    #[deprecated(note = "legacy ref/log path; deleted during WAL/catalog stack migration")]
    Ref {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated ref name (`heads/...`, `tags/...`, or `jobs/...`).
        name: RefName,
    },
    /// Legacy `<domain>/logs/<ref name>/<seq>`: ref update log entry (retired; rejected by `parse`).
    #[deprecated(note = "legacy ref/log path; deleted during WAL/catalog stack migration")]
    Log {
        /// Owning disclosure domain.
        domain: Domain,
        /// Validated ref name.
        name: RefName,
        /// Monotonic ref sequence number (`0..=u64::MAX`).
        seq: u64,
    },
    /// `gc/lease`: the garbage collector lease record.
    Lease,
    /// `gc/trash/<domain>/<id>-<nonce>`: tombstone marking a pack for delayed deletion.
    Tombstone {
        /// Owning disclosure domain of the tombstoned pack.
        domain: Domain,
        /// Content-addressed pack identifier.
        id: Digest,
        /// Upload nonce of the tombstoned pack.
        nonce: [u8; NONCE_BYTES],
    },
    /// `gc/trash-wal/<domain>/<writer>/<id>-<nonce>`: tombstone for a crashed-writer WAL delta pack.
    WalTombstone {
        /// Owning disclosure domain.
        domain: Domain,
        /// Writer identifier owning the delta pack.
        writer: Vec<u8>,
        /// Content-addressed delta pack identifier.
        id: Digest,
        /// Upload nonce of the delta pack.
        nonce: [u8; NONCE_BYTES],
    },
    /// `gc/trash-meta/<domain>/<id64>`: tombstone for an immutable catalog metadata artifact.
    MetaTombstone {
        /// Owning disclosure domain.
        domain: Domain,
        /// Digest identifying the catalog metadata artifact.
        id: Digest,
    },
    /// `gc/quarantine-wal/<domain>/<writer>/<seq20>`: quarantine marker for a stuck/corrupt WAL segment.
    WalQuarantine {
        /// Owning disclosure domain.
        domain: Domain,
        /// Writer identifier owning the WAL segment.
        writer: Vec<u8>,
        /// 1-indexed WAL segment sequence number (`seq > 0`).
        seq: u64,
    },
}

impl StoreKey {
    /// Returns whether this key is valid and can be rendered (`Terrane.Format.Keys.Key.valid`).
    #[must_use]
    #[allow(deprecated)]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Store | Self::Probe(_) | Self::Lease => true,
            Self::Pack { domain, .. }
            | Self::Index { domain, .. }
            | Self::Ref { domain, .. }
            | Self::Log { domain, .. }
            | Self::Tombstone { domain, .. }
            | Self::MetaTombstone { domain, .. } => domain.is_valid(),
            Self::WalTombstone { domain, writer, .. } => {
                domain.is_valid() && valid_writer_name(writer)
            }
            Self::WalQuarantine {
                domain,
                writer,
                seq,
            } => domain.is_valid() && valid_writer_name(writer) && *seq > 0,
        }
    }

    /// Returns the request discipline class of this key (`Terrane.Format.Keys.Key.keyClass`).
    ///
    /// Returns `None` for [`Self::Probe`] alone.
    #[must_use]
    #[allow(deprecated)]
    pub const fn key_class(&self) -> Option<KeyClass> {
        match self {
            Self::Store | Self::Pack { .. } | Self::Index { .. } | Self::Log { .. } => {
                Some(KeyClass::Immutable)
            }
            Self::Ref { .. } | Self::Lease => Some(KeyClass::Swap),
            Self::Tombstone { .. }
            | Self::WalTombstone { .. }
            | Self::MetaTombstone { .. }
            | Self::WalQuarantine { .. } => Some(KeyClass::Tombstone),
            Self::Probe(_) => None,
        }
    }

    /// Returns the disclosure domain whose prefix this key lies under
    /// (`Terrane.Format.Keys.Key.domain?`).
    ///
    /// Returns `None` for `STORE`, `PROBE/<nonce>`, `gc/lease`, and all `gc/...`
    /// tombstone and quarantine keys.
    #[must_use]
    #[allow(deprecated)]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Pack { domain, .. }
            | Self::Index { domain, .. }
            | Self::Ref { domain, .. }
            | Self::Log { domain, .. } => Some(domain),
            Self::Store
            | Self::Probe(_)
            | Self::Lease
            | Self::Tombstone { .. }
            | Self::WalTombstone { .. }
            | Self::MetaTombstone { .. }
            | Self::WalQuarantine { .. } => None,
        }
    }

    /// Renders this key to its canonical UTF-8 store key string (`Terrane.Format.Keys.render`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if [`Self::is_valid`] is `false`.
    #[allow(deprecated)]
    pub fn render(&self) -> Result<String, FormatError> {
        if !self.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "store key failed validation",
            });
        }

        match self {
            Self::Store => Ok("STORE".to_owned()),
            Self::Probe(nonce) => Ok(format!("PROBE/{}", hex_encode(nonce))),
            Self::Pack { domain, id, nonce } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{dom}/packs/{fan}/{id_hex}-{nonce_hex}.pack"))
            }
            Self::Index { domain, id, nonce } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                let fan = &id_hex[..2];
                let nonce_hex = hex_encode(nonce);
                Ok(format!("{dom}/packs/{fan}/{id_hex}-{nonce_hex}.idx"))
            }
            Self::Ref { domain, name } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/refs/{name}"))
            }
            Self::Log { domain, name, seq } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/logs/{name}/{seq:020}"))
            }
            Self::Lease => Ok("gc/lease".to_owned()),
            Self::Tombstone { domain, id, nonce } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                let nonce_hex = hex_encode(nonce);
                Ok(format!("gc/trash/{dom}/{id_hex}-{nonce_hex}"))
            }
            Self::WalTombstone {
                domain,
                writer,
                id,
                nonce,
            } => {
                let dom = domain.render()?;
                let writer_str = render_writer_name(writer)?;
                let id_hex = hex_encode(id.as_bytes());
                let nonce_hex = hex_encode(nonce);
                Ok(format!(
                    "gc/trash-wal/{dom}/{writer_str}/{id_hex}-{nonce_hex}"
                ))
            }
            Self::MetaTombstone { domain, id } => {
                let dom = domain.render()?;
                let id_hex = hex_encode(id.as_bytes());
                Ok(format!("gc/trash-meta/{dom}/{id_hex}"))
            }
            Self::WalQuarantine {
                domain,
                writer,
                seq,
            } => {
                let dom = domain.render()?;
                let writer_str = render_writer_name(writer)?;
                Ok(format!("gc/quarantine-wal/{dom}/{writer_str}/{seq:020}"))
            }
        }
    }

    /// Parses a store key from canonical UTF-8 text (`Terrane.Format.Keys.parse`).
    ///
    /// Accepts exclusively texts that [`Self::render`] produces for a valid
    /// non-legacy key, enforcing exact byte-for-byte round-trip equality. Legacy
    /// `<domain>/refs/...` and `<domain>/logs/...` keys are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `text` does not match any valid key.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Parses a store key from raw bytes (`Terrane.Format.Keys.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `bytes` are not valid UTF-8 or do
    /// not match any valid canonical key.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let text = std::str::from_utf8(bytes).map_err(|_| FormatError::InvalidKey {
            reason: "store key must be valid UTF-8",
        })?;
        let parts: Vec<&str> = text.split('/').collect();
        let key = parse_candidate(&parts).ok_or(FormatError::InvalidKey {
            reason: "unrecognized or malformed store key",
        })?;

        if !key.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "store key failed validation",
            });
        }
        let canonical = key.render()?;
        if canonical.as_bytes() != bytes {
            return Err(FormatError::InvalidKey {
                reason: "store key is not in canonical form",
            });
        }

        Ok(key)
    }
}

/// Canonical object-store key grammar for catalog, Hotcache, provenance, and
/// per-domain compaction-lease artifacts (`Terrane.Format.Keys.CatalogKey`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CatalogKey {
    /// `<domain>/manifests/<epoch20>-<seq20>.manifest` (`epoch > 0 && seq > 0`).
    Manifest {
        /// Owning disclosure domain.
        domain: Domain,
        /// Compactor lease epoch (`1..=u64::MAX`).
        epoch: u64,
        /// Manifest sequence number (`1..=u64::MAX`).
        seq: u64,
    },
    /// `<domain>/manifests/_latest` (best-effort latest manifest hint).
    ManifestLatest {
        /// Owning disclosure domain.
        domain: Domain,
    },
    /// `<domain>/catalog/hotcache/<digest64>.cbor`.
    Hotcache {
        /// Owning disclosure domain.
        domain: Domain,
        /// Content digest of the bundled Hotcache object.
        digest: Digest,
    },
    /// `<domain>/catalog/shards/<nodeId64>.cbor`.
    HotcacheShard {
        /// Owning disclosure domain.
        domain: Domain,
        /// Digest identifying the external multimap shard.
        node_id: Digest,
    },
    /// `<domain>/catalog/pack-dir/<nodeId64>.cbor`.
    PackDir {
        /// Owning disclosure domain.
        domain: Domain,
        /// Digest identifying the consolidated pack-directory node.
        node_id: Digest,
    },
    /// `<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor` (`epoch > 0 && seq > 0`).
    Snapshot {
        /// Owning disclosure domain.
        domain: Domain,
        /// Snapshot epoch (`1..=u64::MAX`).
        epoch: u64,
        /// Snapshot sequence number (`1..=u64::MAX`).
        seq: u64,
    },
    /// `<domain>/provenance/timestamp.cbor`.
    Timestamp {
        /// Owning disclosure domain.
        domain: Domain,
    },
    /// `<domain>/provenance/endorsements/<target64>/<id64>.cbor`.
    Endorsement {
        /// Owning disclosure domain.
        domain: Domain,
        /// Digest of the endorsed target object.
        target_digest: Digest,
        /// Digest identifying this endorsement record.
        id: Digest,
    },
    /// `<domain>/provenance/recalls/<id64>.cbor`.
    Recall {
        /// Owning disclosure domain.
        domain: Domain,
        /// Digest identifying this recall record.
        id: Digest,
    },
    /// `provenance/recalls/<id64>.cbor` (store-wide global recall).
    GlobalRecall {
        /// Digest identifying this global recall record.
        id: Digest,
    },
    /// `<domain>/leases/compact` (per-domain compaction lease).
    CompactLease {
        /// Owning disclosure domain.
        domain: Domain,
    },
}

impl CatalogKey {
    /// Returns whether this catalog key is valid and writable
    /// (`Terrane.Format.Keys.CatalogKey.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Manifest { domain, epoch, seq } | Self::Snapshot { domain, epoch, seq } => {
                domain.is_valid() && *epoch > 0 && *seq > 0
            }
            Self::ManifestLatest { domain }
            | Self::Hotcache { domain, .. }
            | Self::HotcacheShard { domain, .. }
            | Self::PackDir { domain, .. }
            | Self::Timestamp { domain }
            | Self::Endorsement { domain, .. }
            | Self::Recall { domain, .. }
            | Self::CompactLease { domain } => domain.is_valid(),
            Self::GlobalRecall { .. } => true,
        }
    }

    /// Returns the request discipline of this catalog key
    /// (`Terrane.Format.Keys.CatalogKey.keyClass`).
    #[must_use]
    pub const fn key_class(&self) -> KeyClass {
        match self {
            Self::Manifest { .. }
            | Self::Hotcache { .. }
            | Self::HotcacheShard { .. }
            | Self::PackDir { .. }
            | Self::Snapshot { .. }
            | Self::Endorsement { .. }
            | Self::Recall { .. }
            | Self::GlobalRecall { .. } => KeyClass::Immutable,
            Self::ManifestLatest { .. } | Self::Timestamp { .. } | Self::CompactLease { .. } => {
                KeyClass::Swap
            }
        }
    }

    /// Returns the disclosure domain owning this key, or `None` for
    /// [`Self::GlobalRecall`] (`Terrane.Format.Keys.CatalogKey.domain?`).
    #[must_use]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Manifest { domain, .. }
            | Self::ManifestLatest { domain }
            | Self::Hotcache { domain, .. }
            | Self::HotcacheShard { domain, .. }
            | Self::PackDir { domain, .. }
            | Self::Snapshot { domain, .. }
            | Self::Timestamp { domain }
            | Self::Endorsement { domain, .. }
            | Self::Recall { domain, .. }
            | Self::CompactLease { domain } => Some(domain),
            Self::GlobalRecall { .. } => None,
        }
    }

    /// Renders this catalog key to its canonical UTF-8 byte key string
    /// (`Terrane.Format.Keys.CatalogKey.render`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if [`Self::is_valid`] is `false`.
    pub fn render(&self) -> Result<String, FormatError> {
        if !self.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "catalog key failed validation",
            });
        }

        match self {
            Self::Manifest { domain, epoch, seq } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/manifests/{epoch:020}-{seq:020}.manifest"))
            }
            Self::ManifestLatest { domain } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/manifests/_latest"))
            }
            Self::Hotcache { domain, digest } => {
                let dom = domain.render()?;
                Ok(format!(
                    "{dom}/catalog/hotcache/{}.cbor",
                    hex_encode(digest.as_bytes())
                ))
            }
            Self::HotcacheShard { domain, node_id } => {
                let dom = domain.render()?;
                Ok(format!(
                    "{dom}/catalog/shards/{}.cbor",
                    hex_encode(node_id.as_bytes())
                ))
            }
            Self::PackDir { domain, node_id } => {
                let dom = domain.render()?;
                Ok(format!(
                    "{dom}/catalog/pack-dir/{}.cbor",
                    hex_encode(node_id.as_bytes())
                ))
            }
            Self::Snapshot { domain, epoch, seq } => {
                let dom = domain.render()?;
                Ok(format!(
                    "{dom}/provenance/snapshots/{epoch:020}-{seq:020}.cbor"
                ))
            }
            Self::Timestamp { domain } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/provenance/timestamp.cbor"))
            }
            Self::Endorsement {
                domain,
                target_digest,
                id,
            } => {
                let dom = domain.render()?;
                Ok(format!(
                    "{dom}/provenance/endorsements/{}/{}.cbor",
                    hex_encode(target_digest.as_bytes()),
                    hex_encode(id.as_bytes())
                ))
            }
            Self::Recall { domain, id } => {
                let dom = domain.render()?;
                Ok(format!(
                    "{dom}/provenance/recalls/{}.cbor",
                    hex_encode(id.as_bytes())
                ))
            }
            Self::GlobalRecall { id } => Ok(format!(
                "provenance/recalls/{}.cbor",
                hex_encode(id.as_bytes())
            )),
            Self::CompactLease { domain } => {
                let dom = domain.render()?;
                Ok(format!("{dom}/leases/compact"))
            }
        }
    }

    /// Parses a catalog or provenance key from canonical UTF-8 text
    /// (`Terrane.Format.Keys.CatalogKey.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `text` is not a valid canonical
    /// catalog key.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Parses a catalog or provenance key from raw bytes
    /// (`Terrane.Format.Keys.CatalogKey.parse`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKey`] if `bytes` are not valid UTF-8 or do
    /// not match any valid canonical catalog key.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let text = std::str::from_utf8(bytes).map_err(|_| FormatError::InvalidKey {
            reason: "catalog key must be valid UTF-8",
        })?;
        let parts: Vec<&str> = text.split('/').collect();
        let key = parse_catalog_candidate(&parts).ok_or(FormatError::InvalidKey {
            reason: "unrecognized or malformed catalog key",
        })?;

        if !key.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "catalog key failed validation",
            });
        }
        let canonical = key.render()?;
        if canonical.as_bytes() != bytes {
            return Err(FormatError::InvalidKey {
                reason: "catalog key is not in canonical form",
            });
        }

        Ok(key)
    }
}

/// Trailing-slash key prefix for one writer's WAL inbox: `<domain>/wal/<writer>/`
/// (`Terrane.Format.Keys.walPrefix`).
///
/// # Errors
///
/// Returns [`FormatError::InvalidKey`] if `domain` or `writer` is invalid.
pub fn wal_prefix(domain: &Domain, writer: &[u8]) -> Result<String, FormatError> {
    let dom = domain.render()?;
    let writer_str = render_writer_name(writer)?;
    Ok(format!("{dom}/wal/{writer_str}/"))
}

/// Trailing-slash key prefix for immutable L1 manifests under a domain:
/// `<domain>/manifests/` (`Terrane.Format.Keys.manifestsPrefix`).
///
/// # Errors
///
/// Returns [`FormatError::InvalidKey`] if `domain` is invalid.
pub fn manifests_prefix(domain: &Domain) -> Result<String, FormatError> {
    let dom = domain.render()?;
    Ok(format!("{dom}/manifests/"))
}

/// Renders the per-domain compaction lease key `<domain>/leases/compact`
/// (`Terrane.Format.Keys.compactLeaseKey`).
///
/// # Errors
///
/// Returns [`FormatError::InvalidKey`] if `domain` is invalid.
pub fn compact_lease_key(domain: &Domain) -> Result<String, FormatError> {
    let dom = domain.render()?;
    Ok(format!("{dom}/leases/compact"))
}

/// Returns whether `prefix` is a valid prefix for a prefix-scoped startup probe
/// (`Terrane.Store.ScopedStore.probePrefixValid`): `""`, `public/`,
/// `private/<domain>/`, `public/wal/<writer>/`, or `private/<domain>/wal/<writer>/`.
#[must_use]
pub fn probe_prefix_valid(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let Some(stripped) = prefix.strip_suffix(b"/") else {
        return false;
    };
    let parts: Vec<&[u8]> = stripped.split(|&b| b == b'/').collect();
    match parts.as_slice() {
        [b"public"] => true,
        [b"private", dom_name] => Domain::Private(dom_name.to_vec()).is_valid(),
        [b"public", b"wal", writer] => valid_writer_name(writer),
        [b"private", dom_name, b"wal", writer] => {
            Domain::Private(dom_name.to_vec()).is_valid() && valid_writer_name(writer)
        }
        _ => false,
    }
}

/// Renders a prefix-scoped startup probe key `<prefix>PROBE/<nonce32>`
/// (`Terrane.Format.Keys.scopedProbe`).
#[must_use]
pub fn scoped_probe_key(prefix: &str, nonce: &[u8; NONCE_BYTES]) -> String {
    format!("{prefix}PROBE/{}", hex_encode(nonce))
}

/// Returns whether `(prefix, nonce)` forms a valid prefix-scoped startup probe
/// (`Terrane.Format.Keys.scopedProbeValid`).
#[must_use]
pub fn scoped_probe_valid(prefix: &[u8], nonce: &[u8]) -> bool {
    probe_prefix_valid(prefix) && nonce.len() == NONCE_BYTES
}

pub(crate) fn render_writer_name(writer: &[u8]) -> Result<&str, FormatError> {
    if !valid_writer_name(writer) {
        return Err(FormatError::InvalidKey {
            reason: "writer name is invalid",
        });
    }
    std::str::from_utf8(writer).map_err(|_| FormatError::InvalidUtf8 { field: "writer" })
}

pub(crate) fn parse_nonce(hex_text: &str) -> Option<[u8; NONCE_BYTES]> {
    if hex_text.len() != 2 * NONCE_BYTES {
        return None;
    }
    let raw = hex_decode(hex_text).ok()?;
    raw.try_into().ok()
}

pub(crate) fn parse_digest64(hex_text: &str) -> Option<Digest> {
    if hex_text.len() != 64 {
        return None;
    }
    let raw = hex_decode(hex_text).ok()?;
    Digest::try_from(raw.as_slice()).ok()
}

pub(crate) fn parse_pack_stem(stem: &str) -> Option<(Digest, [u8; NONCE_BYTES])> {
    if stem.len() != PACK_STEM_LEN || stem.as_bytes().get(64) != Some(&b'-') {
        return None;
    }
    let id_hex = stem.get(..64)?;
    let nonce_hex = stem.get(65..)?;
    let id = parse_digest64(id_hex)?;
    let nonce = parse_nonce(nonce_hex)?;
    Some((id, nonce))
}

pub(crate) fn parse_domain<'a>(parts: &'a [&'a str]) -> Option<(Domain, &'a [&'a str])> {
    let (&first, rest) = parts.split_first()?;
    if first == "public" {
        Some((Domain::Public, rest))
    } else if first == "private" {
        let (&name, tail) = rest.split_first()?;
        Some((Domain::Private(name.as_bytes().to_vec()), tail))
    } else {
        None
    }
}

pub(crate) fn parse_seq(text: &str) -> Option<u64> {
    if text.len() != SEQ_WIDTH {
        return None;
    }
    let mut acc = 0u64;
    for &byte in text.as_bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(byte - b'0');
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

fn parse_epoch_seq41(stem: &str) -> Option<(u64, u64)> {
    if stem.len() != 2 * SEQ_WIDTH + 1 || stem.as_bytes().get(SEQ_WIDTH) != Some(&b'-') {
        return None;
    }
    let epoch = parse_seq(stem.get(..SEQ_WIDTH)?)?;
    let seq = parse_seq(stem.get(SEQ_WIDTH + 1..)?)?;
    Some((epoch, seq))
}

fn parse_within(domain: Domain, rest: &[&str]) -> Option<StoreKey> {
    let (&area, tail) = rest.split_first()?;
    match area {
        "packs" => {
            if tail.len() != 2 {
                return None;
            }
            let file = tail[1];
            if let Some(stem) = file.strip_suffix(".pack") {
                let (id, nonce) = parse_pack_stem(stem)?;
                Some(StoreKey::Pack { domain, id, nonce })
            } else if let Some(stem) = file.strip_suffix(".idx") {
                let (id, nonce) = parse_pack_stem(stem)?;
                Some(StoreKey::Index { domain, id, nonce })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_candidate(parts: &[&str]) -> Option<StoreKey> {
    let (&first, rest) = parts.split_first()?;
    match first {
        "STORE" if rest.is_empty() => Some(StoreKey::Store),
        "PROBE" => {
            if rest.len() != 1 {
                return None;
            }
            Some(StoreKey::Probe(parse_nonce(rest[0])?))
        }
        "gc" => {
            let (&second, tail) = rest.split_first()?;
            match second {
                "lease" if tail.is_empty() => Some(StoreKey::Lease),
                "trash" => {
                    let (domain, after_dom) = parse_domain(tail)?;
                    if after_dom.len() != 1 {
                        return None;
                    }
                    let (id, nonce) = parse_pack_stem(after_dom[0])?;
                    Some(StoreKey::Tombstone { domain, id, nonce })
                }
                "trash-wal" => {
                    let (domain, after_dom) = parse_domain(tail)?;
                    if after_dom.len() != 2 {
                        return None;
                    }
                    let writer = after_dom[0].as_bytes().to_vec();
                    let (id, nonce) = parse_pack_stem(after_dom[1])?;
                    Some(StoreKey::WalTombstone {
                        domain,
                        writer,
                        id,
                        nonce,
                    })
                }
                "trash-meta" => {
                    let (domain, after_dom) = parse_domain(tail)?;
                    if after_dom.len() != 1 {
                        return None;
                    }
                    let id = parse_digest64(after_dom[0])?;
                    Some(StoreKey::MetaTombstone { domain, id })
                }
                "quarantine-wal" => {
                    let (domain, after_dom) = parse_domain(tail)?;
                    if after_dom.len() != 2 {
                        return None;
                    }
                    let writer = after_dom[0].as_bytes().to_vec();
                    let seq = parse_seq(after_dom[1])?;
                    Some(StoreKey::WalQuarantine {
                        domain,
                        writer,
                        seq,
                    })
                }
                _ => None,
            }
        }
        _ => {
            let (domain, tail) = parse_domain(parts)?;
            parse_within(domain, tail)
        }
    }
}

fn parse_catalog_candidate(parts: &[&str]) -> Option<CatalogKey> {
    if let Some((domain, tail)) = parse_domain(parts) {
        let (&area, rest) = tail.split_first()?;
        return match area {
            "manifests" => {
                if rest.len() != 1 {
                    return None;
                }
                if rest[0] == "_latest" {
                    Some(CatalogKey::ManifestLatest { domain })
                } else {
                    let stem = rest[0].strip_suffix(".manifest")?;
                    let (epoch, seq) = parse_epoch_seq41(stem)?;
                    Some(CatalogKey::Manifest { domain, epoch, seq })
                }
            }
            "catalog" => {
                if rest.len() != 2 {
                    return None;
                }
                let stem = rest[1].strip_suffix(".cbor")?;
                let digest = parse_digest64(stem)?;
                match rest[0] {
                    "hotcache" => Some(CatalogKey::Hotcache { domain, digest }),
                    "shards" => Some(CatalogKey::HotcacheShard {
                        domain,
                        node_id: digest,
                    }),
                    "pack-dir" => Some(CatalogKey::PackDir {
                        domain,
                        node_id: digest,
                    }),
                    _ => None,
                }
            }
            "provenance" => match rest {
                ["timestamp.cbor"] => Some(CatalogKey::Timestamp { domain }),
                ["snapshots", file] => {
                    let stem = file.strip_suffix(".cbor")?;
                    let (epoch, seq) = parse_epoch_seq41(stem)?;
                    Some(CatalogKey::Snapshot { domain, epoch, seq })
                }
                ["recalls", file] => {
                    let stem = file.strip_suffix(".cbor")?;
                    let id = parse_digest64(stem)?;
                    Some(CatalogKey::Recall { domain, id })
                }
                ["endorsements", target_hex, file] => {
                    let target_digest = parse_digest64(target_hex)?;
                    let stem = file.strip_suffix(".cbor")?;
                    let id = parse_digest64(stem)?;
                    Some(CatalogKey::Endorsement {
                        domain,
                        target_digest,
                        id,
                    })
                }
                _ => None,
            },
            "leases" => match rest {
                ["compact"] => Some(CatalogKey::CompactLease { domain }),
                _ => None,
            },
            _ => None,
        };
    }

    match parts {
        ["provenance", "recalls", file] => {
            let stem = file.strip_suffix(".cbor")?;
            let id = parse_digest64(stem)?;
            Some(CatalogKey::GlobalRecall { id })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_key_round_trip_and_strict_rejections() {
        let id = Digest::new([0xAB; 32]);
        let nonce = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0, 1, 2, 3, 4, 5, 6, 7,
        ];

        let keys = vec![
            StoreKey::Store,
            StoreKey::Probe(nonce),
            StoreKey::Lease,
            StoreKey::Pack {
                domain: Domain::Public,
                id,
                nonce,
            },
            StoreKey::Index {
                domain: Domain::Private(b"team-a".to_vec()),
                id,
                nonce,
            },
            StoreKey::Tombstone {
                domain: Domain::Public,
                id,
                nonce,
            },
            StoreKey::WalTombstone {
                domain: Domain::Private(b"team-a".to_vec()),
                writer: b"ci-runner-1".to_vec(),
                id,
                nonce,
            },
            StoreKey::MetaTombstone {
                domain: Domain::Public,
                id,
            },
            StoreKey::WalQuarantine {
                domain: Domain::Public,
                writer: b"ci-runner-1".to_vec(),
                seq: 42,
            },
        ];

        for key in keys {
            let Ok(rendered) = key.render() else {
                panic!("render valid key");
            };
            assert_eq!(StoreKey::parse(&rendered), Ok(key));
        }

        // Legacy ref/log keys are rejected by StoreKey::parse.
        assert!(StoreKey::parse("public/refs/heads/main").is_err());
        assert!(StoreKey::parse("public/logs/heads/main/00000000000000000001").is_err());

        // Quarantine seq == 0 is invalid.
        assert!(StoreKey::parse("gc/quarantine-wal/public/w1/00000000000000000000").is_err());

        // Wildcard writers are invalid.
        assert!(!valid_writer_name(b"*"));
        assert!(!valid_writer_name(b"**"));
        assert!(valid_writer_name(b"ci-1"));
        assert!(!valid_catalog_namespace(b"_manifest"));
        assert!(valid_catalog_namespace(b"refs"));

        // Probe has no key class; all others do.
        assert_eq!(StoreKey::Probe(nonce).key_class(), None);
        assert_eq!(StoreKey::Store.key_class(), Some(KeyClass::Immutable));
        assert_eq!(StoreKey::Lease.key_class(), Some(KeyClass::Swap));

        assert!(StoreKey::parse("STORE/").is_err());
        assert!(StoreKey::parse("PROBE/00112233445566778899AABBCCDDEEFF").is_err());
    }

    #[test]
    fn catalog_key_round_trip_and_order() {
        let d1 = Digest::new([0x11; 32]);
        let d2 = Digest::new([0x22; 32]);
        let priv_dom = Domain::Private(b"team-a".to_vec());

        let keys = vec![
            CatalogKey::Manifest {
                domain: Domain::Public,
                epoch: 1,
                seq: 7,
            },
            CatalogKey::ManifestLatest {
                domain: Domain::Public,
            },
            CatalogKey::Hotcache {
                domain: priv_dom.clone(),
                digest: d1,
            },
            CatalogKey::HotcacheShard {
                domain: Domain::Public,
                node_id: d1,
            },
            CatalogKey::PackDir {
                domain: Domain::Public,
                node_id: d2,
            },
            CatalogKey::Snapshot {
                domain: priv_dom.clone(),
                epoch: 2,
                seq: 9,
            },
            CatalogKey::Timestamp {
                domain: Domain::Public,
            },
            CatalogKey::Endorsement {
                domain: Domain::Public,
                target_digest: d1,
                id: d2,
            },
            CatalogKey::Recall {
                domain: priv_dom.clone(),
                id: d1,
            },
            CatalogKey::GlobalRecall { id: d2 },
            CatalogKey::CompactLease { domain: priv_dom },
        ];

        for key in keys {
            let Ok(rendered) = key.render() else {
                panic!("render valid catalog key");
            };
            assert_eq!(CatalogKey::parse(&rendered), Ok(key));
        }

        // Epoch or seq == 0 rejected.
        assert!(
            CatalogKey::parse(
                "public/manifests/00000000000000000000-00000000000000000001.manifest"
            )
            .is_err()
        );
        assert!(
            CatalogKey::parse(
                "public/manifests/00000000000000000001-00000000000000000000.manifest"
            )
            .is_err()
        );
    }
}
