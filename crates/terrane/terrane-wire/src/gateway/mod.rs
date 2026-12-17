//! Pure Terrane gateway state machine (`Terrane.Wire.Gateway.Model` and
//! `Terrane.Wire.Gateway`).
//!
//! [`handle`] is a pure function of configuration, store shelves, optional
//! backing store, replay cache, explicit `now: u64`, and the incoming
//! [`GatewayRequest`], returning a [`GatewayResponse`], ordered immutable
//! [`Effect`]s for the object store, and the updated [`ReplayCache`].

mod codec;
mod serve;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use terrane_authz::{
    Envelope, Proof, ReplayCache, ReplayTracker, Token, WireScheme, authorize, encode_token,
    well_formed, within_limits,
};
use terrane_catalog::{
    Budget, Endorsement, EntryKind, GENESIS_HASH, Hotcache, ListedWalObject, Manifest,
    PulledSegment, QuorumPolicy, RecallSet, Record, RouterEnv, Selector, Snapshot, Timestamp,
    VerifiedHotcache, WalSegment, Watermark, check_freshness, segment_hash,
};
use terrane_core::base::Digest;
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_format::error::FormatError;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{PackIndex, ZstdCodec};
use terrane_trust::domains::{CatalogRoot, DomainStore, Shelf as DomainShelf};

pub use self::codec::{Effect, GatewayBody, GatewayResponse, StoreOperation};
pub(crate) use self::serve::variant_to_row;
pub use self::serve::{
    pack_size_of, serve_catalog_manifest, serve_read, valid_byte_range, valid_presign_range,
};
use crate::body::decode_selector;
use crate::errors::Outcome;
use crate::route::{ByteRange, Method, Route};

/// Default fallback 16-byte nonce when a shelf does not record an explicit pack nonce.
pub const DEFAULT_PACK_NONCE: [u8; NONCE_BYTES] = [0u8; NONCE_BYTES];

/// Lifetime of presigned bucket URLs, in seconds (`15` minutes).
pub const PRESIGN_LIFETIME_SECS: u64 = 900;

/// Adapter exposing a [`GatewayReader`]'s object signature verifier as a
/// [`SignatureScheme`].
pub(crate) struct ReaderSigScheme<'a, R: GatewayReader + ?Sized>(pub(crate) &'a R);

impl<R: GatewayReader + ?Sized> SignatureScheme for ReaderSigScheme<'_, R> {
    fn public_key(&self, _secret: &[u8]) -> Result<Vec<u8>, FormatError> {
        Err(FormatError::InvalidLayout {
            kind: "read-only signature verifier",
        })
    }

    fn sign(&self, _secret: &[u8], _message: &[u8]) -> Result<Vec<u8>, FormatError> {
        Err(FormatError::InvalidLayout {
            kind: "read-only signature verifier",
        })
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        self.0.verify_sig(public_key, message, signature)
    }
}

/// Bundled L1 Hotcache paired with its external content-addressed shards.
pub type HotcacheBundle = (Hotcache, Vec<(Digest, Vec<Record>)>);

/// One writer-scoped WAL delta pack entry `((writer, pack_id, nonce), index)`.
pub type WalPackEntry = ((Vec<u8>, Digest, [u8; NONCE_BYTES]), PackIndex);

/// Unified WAL + L1 Prolly catalog and provenance state of one domain
/// (`Terrane.Wire.Gateway.DomainCatalog`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCatalog {
    /// Active signed L1 catalog manifest, if published.
    pub manifest: Option<Manifest>,
    /// Signed TUF-style Snapshot authenticating the L1 manifest and recall roots.
    pub snapshot: Option<Snapshot>,
    /// Signed short-lived Timestamp authenticating the Snapshot.
    pub timestamp: Option<Timestamp>,
    /// Canonical L1 labeled multimap backing `manifest.tree_root`.
    pub l1: Vec<Record>,
    /// Optional authenticated L1 Hotcache + external shard store committed in
    /// `manifest.hotcache_hash` for stateless Edge fast-path lookups.
    pub hotcache: Option<HotcacheBundle>,
    /// Optional pre-verified L1 [`VerifiedHotcache`] populated once on manifest
    /// load so repeated gateway `CatalogGet` / `CatalogScan` requests skip
    /// per-request Hotcache/tree/shard re-hashing while staying bound to
    /// `manifest.tree_root` and `manifest.hotcache_hash`.
    pub verified_hotcache: Option<Arc<VerifiedHotcache>>,
    /// Uncompacted L0 WAL objects grouped by writer ID.
    pub wals: Vec<(Vec<u8>, Vec<ListedWalObject>)>,
    /// Positive provenance endorsements.
    pub endorsements: Vec<Endorsement>,
    /// Monotone permanent recall set (domain-scoped / uncompacted recalls).
    pub recalls: RecallSet,
    /// Whether this cached catalog snapshot is fresh with respect to backing storage.
    pub cache_fresh: bool,
}

impl Default for DomainCatalog {
    fn default() -> Self {
        Self::empty()
    }
}

impl DomainCatalog {
    /// Returns an empty, fresh domain catalog (`DomainCatalog.empty`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            manifest: None,
            snapshot: None,
            timestamp: None,
            l1: Vec::new(),
            hotcache: None,
            verified_hotcache: None,
            wals: Vec::new(),
            endorsements: Vec::new(),
            recalls: RecallSet::empty(),
            cache_fresh: true,
        }
    }

    /// Returns whether `writer`'s L0 WAL inbox already holds a slot at `seq`
    /// (`DomainCatalog.hasWalSlot`).
    #[must_use]
    pub fn has_wal_slot(&self, writer: &[u8], seq: u64) -> bool {
        self.wals
            .iter()
            .find(|(w, _)| w.as_slice() == writer)
            .is_some_and(|(_, objs)| objs.iter().any(|o| o.key_seq == seq))
    }

    /// Returns the compacted watermark entry `(seq, wal_hash)` recorded for
    /// `writer` in the active L1 manifest (`DomainCatalog.writerWatermarkEntry`).
    #[must_use]
    pub fn writer_watermark_entry(&self, writer: &[u8]) -> Watermark {
        match &self.manifest {
            None => Watermark::default(),
            Some(m) => m.watermark_of(writer),
        }
    }

    /// Returns the highest compacted WAL sequence number recorded for `writer`
    /// (`DomainCatalog.writerWatermark`).
    #[must_use]
    pub fn writer_watermark(&self, writer: &[u8]) -> u64 {
        self.writer_watermark_entry(writer).seq
    }

    /// Returns whether `(writer, seq)` is already occupied by either an
    /// uncompacted L0 WAL slot or the compacted L1 watermark
    /// (`DomainCatalog.walSlotOccupied`).
    #[must_use]
    pub fn wal_slot_occupied(&self, writer: &[u8], seq: u64) -> bool {
        self.has_wal_slot(writer, seq) || seq <= self.writer_watermark(writer)
    }

    /// Computes the expected `(next_seq, expected_prev_wal_hash)` for the next
    /// contiguous append by `writer` (`DomainCatalog.walNextExpected`), failing
    /// closed (`None`) on watermark equivocation/corruption, gaps, duplicate
    /// slots, unparseable slots, or broken `prev_wal_hash` links.
    #[must_use]
    pub fn wal_next_expected(&self, writer: &[u8]) -> Option<(u64, Digest)> {
        let wm = self.writer_watermark_entry(writer);
        let start_hash = if wm.seq > 0 {
            wm.wal_hash
        } else {
            GENESIS_HASH
        };
        let objs = self
            .wals
            .iter()
            .find(|(w, _)| w.as_slice() == writer)
            .map(|(_, objs)| objs.as_slice())
            .unwrap_or(&[]);

        if wm.seq > 0 {
            let at_wm: Vec<&ListedWalObject> =
                objs.iter().filter(|o| o.key_seq == wm.seq).collect();
            match at_wm.as_slice() {
                [] => {}
                [obj] => {
                    let ps = obj.parsed.as_ref()?;
                    if ps.segment.header.seq != wm.seq
                        || segment_hash(&ps.segment).ok()? != wm.wal_hash
                    {
                        return None;
                    }
                }
                _ => return None,
            }
        }

        let top = max_listed_wal_obj(objs);
        match top {
            Some(top_obj) if wm.seq < top_obj.key_seq => {
                let steps = top_obj.key_seq - wm.seq;
                walk_wal_chain(objs, steps, wm.seq.checked_add(1)?, start_hash)
            }
            _ => Some((wm.seq.checked_add(1)?, start_hash)),
        }
    }

    /// Canonical placeholder manifest carrying ONLY `writer`'s own compacted
    /// watermark with zero global manifest metadata
    /// (`DomainCatalog.writerWatermarkManifest`).
    #[must_use]
    pub fn writer_watermark_manifest(writer: &[u8], wm: Watermark) -> Manifest {
        Manifest {
            catalog_id: Vec::new(),
            domain: Domain::Public,
            seq: 0,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: GENESIS_HASH,
            pack_dir_root: GENESIS_HASH,
            watermarks: vec![(writer.to_vec(), wm)],
            recall_root: GENESIS_HASH,
            hotcache_hash: GENESIS_HASH,
            compactor_epoch: 0,
            created_at: 0,
        }
    }

    /// Projects this catalog down to ONLY `writer`'s own WAL inbox, own
    /// compacted watermark, and `cache_fresh` bit
    /// (`DomainCatalog.walWriterProjection`).
    #[must_use]
    pub fn wal_writer_projection(&self, writer: &[u8]) -> Self {
        let wm = self.writer_watermark_entry(writer);
        let manifest = if wm.seq == 0 {
            None
        } else {
            Some(Self::writer_watermark_manifest(writer, wm))
        };
        Self {
            manifest,
            snapshot: None,
            timestamp: None,
            l1: Vec::new(),
            hotcache: None,
            verified_hotcache: None,
            wals: self
                .wals
                .iter()
                .filter(|(w, _)| w.as_slice() == writer)
                .cloned()
                .collect(),
            endorsements: Vec::new(),
            recalls: RecallSet::empty(),
            cache_fresh: self.cache_fresh,
        }
    }

    /// Inserts a newly accepted WAL segment into `writer`'s L0 inbox
    /// (`DomainCatalog.insertWal`), deduplicating identical `(key_seq, segment_hash)`
    /// entries by retaining the earliest `server_created_at` so concurrent
    /// local apply and background store refresh never create duplicate slots.
    pub fn insert_wal(&mut self, writer: Vec<u8>, seq: u64, now: u64, segment: WalSegment) {
        let new_hash = segment_hash(&segment).ok();
        let obj = ListedWalObject {
            key_seq: seq,
            parsed: Some(PulledSegment {
                segment,
                key_seq: seq,
                server_created_at: now,
            }),
        };
        if let Some((_, existing)) = self.wals.iter_mut().find(|(w, _)| w == &writer) {
            if let Some(prev) = existing.iter_mut().find(|e| {
                e.key_seq == seq
                    && new_hash.is_some()
                    && e.parsed
                        .as_ref()
                        .and_then(|p| segment_hash(&p.segment).ok())
                        == new_hash
            }) {
                if let Some(prev_ps) = prev.parsed.as_mut() {
                    prev_ps.server_created_at = prev_ps.server_created_at.min(now);
                }
            } else {
                existing.insert(0, obj);
            }
        } else {
            self.wals.insert(0, (writer, vec![obj]));
        }
    }

    /// Effective active recall set for `domain`: combines `reader.global_recalls()`,
    /// uncompacted `self.recalls`, and `snap.recalls` only when `self.snapshot`
    /// passes cryptographic `check_freshness` under `reader.snapshot_keys()`
    /// (`DomainCatalog.activeRecalls`).
    #[must_use]
    pub fn active_recalls<R: GatewayReader + ?Sized>(
        &self,
        reader: &R,
        domain: &Domain,
    ) -> RecallSet {
        let sig_scheme = ReaderSigScheme(reader);
        let mut entries = reader.global_recalls().entries;
        entries.extend_from_slice(&self.recalls.entries);
        if let Some(snap) = &self.snapshot
            && check_freshness(
                &sig_scheme,
                reader.snapshot_keys(),
                &[],
                reader.catalog_id(),
                domain,
                terrane_catalog::FreshnessMode::Monotonic,
                0,
                0,
                snap,
                None,
            )
        {
            entries.extend_from_slice(&snap.recalls.entries);
        }
        RecallSet::new(entries)
    }

    /// Uncompacted global + domain recalls applied immediately on every catalog
    /// read (`Terrane.Wire.Gateway.uncompactedRecalls`).
    #[must_use]
    pub fn uncompacted_recalls<R: GatewayReader + ?Sized>(&self, reader: &R) -> RecallSet {
        let mut entries = reader.global_recalls().entries;
        entries.extend_from_slice(&self.recalls.entries);
        RecallSet::new(entries)
    }
}

fn max_listed_wal_obj(objs: &[ListedWalObject]) -> Option<&ListedWalObject> {
    let mut best: Option<&ListedWalObject> = None;
    for o in objs {
        best = match best {
            None => Some(o),
            Some(cur) if cur.key_seq < o.key_seq => Some(o),
            Some(cur) => Some(cur),
        };
    }
    best
}

fn walk_wal_chain(
    objs: &[ListedWalObject],
    steps: u64,
    mut cur_seq: u64,
    mut expected_prev: Digest,
) -> Option<(u64, Digest)> {
    for _ in 0..steps {
        let matches: Vec<&ListedWalObject> = objs.iter().filter(|o| o.key_seq == cur_seq).collect();
        let [obj] = matches.as_slice() else {
            return None;
        };
        let ps = obj.parsed.as_ref()?;
        if ps.segment.header.seq != cur_seq || ps.segment.header.prev_wal_hash != expected_prev {
            return None;
        }
        expected_prev = segment_hash(&ps.segment).ok()?;
        cur_seq = cur_seq.checked_add(1)?;
    }
    Some((cur_seq, expected_prev))
}

/// Result of locating a readable pack upload in a [`GatewayShelf`]
/// (`Terrane.Wire.Gateway.FoundPack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundPack {
    /// Main-store pack under `<domain>/packs/<aa>/<id>-<nonce>.pack`.
    Main {
        /// 16-byte per-upload nonce.
        nonce: [u8; NONCE_BYTES],
        /// Stored sibling pack index.
        index: PackIndex,
    },
    /// L0 WAL delta pack under `<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.pack`.
    Wal {
        /// Writer inbox identifier.
        writer: Vec<u8>,
        /// 16-byte per-upload nonce.
        nonce: [u8; NONCE_BYTES],
        /// Stored sibling pack index.
        index: PackIndex,
    },
}

impl FoundPack {
    /// Returns the stored [`PackIndex`] of this upload (`FoundPack.index`).
    #[must_use]
    pub const fn index(&self) -> &PackIndex {
        match self {
            Self::Main { index, .. } | Self::Wal { index, .. } => index,
        }
    }
}

/// Contents of one disclosure domain as the gateway reads it
/// (`Terrane.Wire.Gateway.Shelf`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayShelf {
    /// Main-store pack uploads: `((pack_id, nonce), stored_index)`.
    pub packs: Vec<((Digest, [u8; NONCE_BYTES]), PackIndex)>,
    /// Main-store pack tombstones: `((pack_id, nonce), tombstone, modified_time)`.
    pub tombstones: Vec<((Digest, [u8; NONCE_BYTES]), Tombstone, u64)>,
    /// Unified WAL + L1 catalog and provenance state for this domain.
    pub catalog: DomainCatalog,
    /// Writer-scoped WAL delta packs: `((writer, pack_id, nonce), stored_index)`.
    pub wal_packs: Vec<WalPackEntry>,
    /// Writer-scoped WAL delta pack tombstones: `(writer, pack_id, nonce, modified_time)`.
    pub wal_tombstones: Vec<(Vec<u8>, Digest, [u8; NONCE_BYTES], u64)>,
}

impl GatewayShelf {
    /// Returns an empty shelf (`Terrane.Wire.Gateway.Shelf.empty`).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns the active manifest sequence number, or `0` if none (`Shelf.manifestSeq`).
    #[must_use]
    pub fn manifest_seq(&self) -> u64 {
        self.catalog.manifest.as_ref().map_or(0, |m| m.seq)
    }

    /// Returns whether a main-store `(pack, nonce)` upload has no tombstone
    /// (`Shelf.live`).
    #[must_use]
    pub fn is_live(&self, pack: &Digest, nonce: &[u8; NONCE_BYTES]) -> bool {
        !self
            .tombstones
            .iter()
            .any(|((id, n), _, _)| id == pack && n == nonce)
    }

    /// Returns whether a writer-scoped `(writer, pack, nonce)` WAL delta pack
    /// carries a collector tombstone (`Shelf.walPackTombstoned`).
    #[must_use]
    pub fn wal_pack_tombstoned(
        &self,
        writer: &[u8],
        pack: &Digest,
        nonce: &[u8; NONCE_BYTES],
    ) -> bool {
        self.wal_tombstones
            .iter()
            .any(|(w, id, n, _)| w.as_slice() == writer && id == pack && n == nonce)
    }

    /// Finds a live (non-tombstoned) main-store upload `(nonce, index)` for `pack`
    /// (`Shelf.findLivePack`).
    #[must_use]
    pub fn find_live_pack(&self, pack: &Digest) -> Option<([u8; NONCE_BYTES], &PackIndex)> {
        self.packs
            .iter()
            .find(|((id, nonce), _)| id == pack && self.is_live(id, nonce))
            .map(|((_, nonce), idx)| (*nonce, idx))
    }

    /// Finds a main-store upload `(nonce, index)` for `pack`, preferring live
    /// over tombstoned (`Shelf.findPack`).
    #[must_use]
    pub fn find_pack(&self, pack: &Digest) -> Option<([u8; NONCE_BYTES], &PackIndex)> {
        self.find_live_pack(pack).or_else(|| {
            self.packs
                .iter()
                .find(|((id, _), _)| id == pack)
                .map(|((_, nonce), idx)| (*nonce, idx))
        })
    }

    /// Finds a live (non-tombstoned) writer-scoped WAL delta pack upload
    /// `(nonce, index)` for `(writer, pack)` (`Shelf.findLiveWalPack`).
    #[must_use]
    pub fn find_live_wal_pack(
        &self,
        writer: &[u8],
        pack: &Digest,
    ) -> Option<([u8; NONCE_BYTES], &PackIndex)> {
        self.wal_packs
            .iter()
            .find(|((w, id, nonce), _)| {
                w.as_slice() == writer && id == pack && !self.wal_pack_tombstoned(w, id, nonce)
            })
            .map(|((_, _, nonce), idx)| (*nonce, idx))
    }

    /// Finds an exact live (non-tombstoned) writer-scoped WAL delta pack upload
    /// for `(writer, pack, nonce)` (`Shelf.findLiveWalPackExact`).
    #[must_use]
    pub fn find_live_wal_pack_exact(
        &self,
        writer: &[u8],
        pack: &Digest,
        nonce: &[u8; NONCE_BYTES],
    ) -> Option<&PackIndex> {
        self.wal_packs
            .iter()
            .find(|((w, id, n), _)| {
                w.as_slice() == writer
                    && id == pack
                    && n == nonce
                    && !self.wal_pack_tombstoned(w, id, n)
            })
            .map(|(_, idx)| idx)
    }

    /// Finds a readable pack upload for `pack`: main-store packs first, then
    /// live WAL delta packs, then tombstoned WAL delta packs during grace
    /// (`Shelf.findReadablePack`).
    #[must_use]
    pub fn find_readable_pack(&self, pack: &Digest) -> Option<FoundPack> {
        if let Some((nonce, idx)) = self.find_pack(pack) {
            return Some(FoundPack::Main {
                nonce,
                index: idx.clone(),
            });
        }
        if let Some(((writer, _, nonce), idx)) = self
            .wal_packs
            .iter()
            .find(|((w, id, n), _)| id == pack && !self.wal_pack_tombstoned(w, id, n))
        {
            return Some(FoundPack::Wal {
                writer: writer.clone(),
                nonce: *nonce,
                index: idx.clone(),
            });
        }
        self.wal_packs
            .iter()
            .find(|((_, id, _), _)| id == pack)
            .map(|((writer, _, nonce), idx)| FoundPack::Wal {
                writer: writer.clone(),
                nonce: *nonce,
                index: idx.clone(),
            })
    }

    /// Projects this shelf down to ONLY `writer`'s own WAL inbox, watermark,
    /// and writer-scoped delta packs/tombstones (`Shelf.walWriterProjection`).
    #[must_use]
    pub fn wal_writer_projection(&self, writer: &[u8]) -> Self {
        Self {
            packs: Vec::new(),
            tombstones: Vec::new(),
            catalog: self.catalog.wal_writer_projection(writer),
            wal_packs: self
                .wal_packs
                .iter()
                .filter(|((w, _, _), _)| w.as_slice() == writer)
                .cloned()
                .collect(),
            wal_tombstones: self
                .wal_tombstones
                .iter()
                .filter(|(w, _, _, _)| w.as_slice() == writer)
                .cloned()
                .collect(),
        }
    }

    /// Projects this shelf into `terrane_trust::domains::Shelf`
    /// (`Terrane.Wire.Gateway.Shelf.view`).
    #[must_use]
    pub fn to_domain_shelf(&self, live_only: bool) -> DomainShelf<Digest> {
        let dead_main: BTreeSet<(Digest, [u8; NONCE_BYTES])> = if live_only {
            self.tombstones
                .iter()
                .map(|((id, nonce), _, _)| (*id, *nonce))
                .collect()
        } else {
            BTreeSet::new()
        };
        let dead_wal: BTreeSet<(&[u8], Digest, [u8; NONCE_BYTES])> = if live_only {
            self.wal_tombstones
                .iter()
                .map(|(w, id, nonce, _)| (w.as_slice(), *id, *nonce))
                .collect()
        } else {
            BTreeSet::new()
        };

        let mut packs: Vec<(Digest, Vec<Digest>)> = self
            .packs
            .iter()
            .filter(|((id, nonce), _)| !live_only || !dead_main.contains(&(*id, *nonce)))
            .map(|((id, _), idx)| (*id, idx.rows.iter().map(|row| row.id).collect()))
            .collect();
        packs.extend(
            self.wal_packs
                .iter()
                .filter(|((w, id, nonce), _)| {
                    !live_only || !dead_wal.contains(&(w.as_slice(), *id, *nonce))
                })
                .map(|((_, id, _), idx)| (*id, idx.rows.iter().map(|row| row.id).collect())),
        );

        let manifests = self
            .catalog
            .l1
            .iter()
            .filter_map(|r| {
                if r.val.kind == EntryKind::Live {
                    Some(CatalogRoot {
                        ns: r.rkey.ns.clone(),
                        key: r.rkey.key.clone(),
                        target: r.val.content_id,
                    })
                } else {
                    None
                }
            })
            .collect();

        let mut wals = Vec::new();
        for (_, objs) in &self.catalog.wals {
            for obj in objs {
                if let Some(ps) = &obj.parsed {
                    for e in &ps.segment.entries {
                        if e.kind == EntryKind::Live {
                            wals.push(CatalogRoot {
                                ns: e.ns.clone(),
                                key: e.key.clone(),
                                target: e.content_id,
                            });
                        }
                    }
                }
            }
        }

        DomainShelf {
            packs,
            manifests,
            wals,
        }
    }
}

/// Refreshes a cached domain shelf from an authoritative backing shelf when
/// `cached.catalog.cache_fresh == false`, setting `cache_fresh = true`
/// (`Terrane.Wire.Gateway.readThroughOnMiss`).
#[must_use]
pub fn read_through_on_miss(cached: &GatewayShelf, backing: &GatewayShelf) -> GatewayShelf {
    if cached.catalog.cache_fresh {
        cached.clone()
    } else {
        let mut refreshed = backing.clone();
        refreshed.catalog.cache_fresh = true;
        refreshed
    }
}

/// Multi-domain store held by the gateway (`Domain -> GatewayShelf`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayStore {
    shelves: BTreeMap<Domain, GatewayShelf>,
}

impl GatewayStore {
    /// Creates an empty gateway store.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            shelves: BTreeMap::new(),
        }
    }

    /// Inserts or replaces the shelf for `domain`.
    pub fn insert_shelf(&mut self, domain: Domain, shelf: GatewayShelf) {
        self.shelves.insert(domain, shelf);
    }

    /// Returns a reference to `domain`'s shelf, if present.
    #[must_use]
    pub fn get_shelf(&self, domain: &Domain) -> Option<&GatewayShelf> {
        self.shelves.get(domain)
    }

    /// Returns a mutable reference to `domain`'s shelf, inserting an empty one if absent.
    pub fn shelf_mut(&mut self, domain: Domain) -> &mut GatewayShelf {
        self.shelves.entry(domain).or_default()
    }

    /// Returns a clone of `domain`'s shelf, or an empty shelf if absent.
    #[must_use]
    pub fn shelf(&self, domain: &Domain) -> GatewayShelf {
        self.shelves
            .get(domain)
            .cloned()
            .unwrap_or_else(GatewayShelf::empty)
    }

    /// Iterates over all populated `(domain, shelf)` pairs in deterministic order.
    pub fn iter(&self) -> impl Iterator<Item = (&Domain, &GatewayShelf)> {
        self.shelves.iter()
    }

    /// Returns a masked copy containing only domains in `readable`
    /// (`Terrane.Wire.Gateway.masked`).
    #[must_use]
    pub fn masked(&self, readable: &[Domain]) -> Self {
        let mut out = Self::empty();
        for domain in readable {
            if let Some(shelf) = self.shelves.get(domain) {
                out.shelves.insert(domain.clone(), shelf.clone());
            }
        }
        out
    }

    /// Route-aware store mask (`Terrane.Wire.Gateway.maskedForRoute`).
    ///
    /// For writer-scoped WAL routes, exposes full `shelves[d]` for domains in
    /// `readable`, and for `route_domain ∉ readable` exposes ONLY
    /// `(route_domain, writer)`'s own WAL projection.
    #[must_use]
    pub fn masked_for_route(&self, readable: &[Domain], route: &Route) -> Self {
        match route {
            Route::WalHead(d, w) | Route::WalAppend(d, w) | Route::WalPackPut(d, w, _) => {
                let mut out = self.masked(readable);
                if !readable.contains(d)
                    && let Some(shelf) = self.shelves.get(d)
                {
                    out.shelves
                        .insert(d.clone(), shelf.wal_writer_projection(w));
                }
                out
            }
            _ => self.masked(readable),
        }
    }

    /// Resolves every domain shelf against an optional authoritative backing
    /// store via [`read_through_on_miss`] (`Terrane.Wire.Gateway.resolveShelves`).
    #[must_use]
    pub fn resolve_shelves(&self, backing: Option<&Self>) -> Self {
        let Some(b) = backing else {
            return self.clone();
        };
        let mut out = Self::empty();
        for (domain, cached) in &self.shelves {
            let back = b.shelf(domain);
            out.shelves
                .insert(domain.clone(), read_through_on_miss(cached, &back));
        }
        for (domain, back) in &b.shelves {
            if !self.shelves.contains_key(domain) {
                let empty = GatewayShelf::empty();
                out.shelves
                    .insert(domain.clone(), read_through_on_miss(&empty, back));
            }
        }
        out
    }

    /// Returns a zero-copy borrowed view of `domain`'s resolved write shelf
    /// whenever the cached shelf is fresh or `backing` is absent, falling back
    /// to an owned read-through merge only on a stale cache with `backing`.
    ///
    /// Preserves the exact route-masking visibility of [`Self::masked_for_route`]
    /// and [`Self::resolve_shelves`] without deep-cloning unrelated domains or
    /// L1/Hotcache state on every write request.
    #[must_use]
    pub(crate) fn effective_write_shelf<'a>(
        &'a self,
        backing: Option<&'a Self>,
        readable: &[Domain],
        domain: &Domain,
        wal_writer: Option<&[u8]>,
    ) -> Cow<'a, GatewayShelf> {
        let can_read = readable.contains(domain);
        if !can_read && wal_writer.is_none() {
            return Cow::Owned(GatewayShelf::empty());
        }
        let cached = self.shelves.get(domain);
        let back = backing.and_then(|b| b.shelves.get(domain));
        match (cached, back) {
            (Some(c), None) => Cow::Borrowed(c),
            (Some(c), Some(_)) if c.catalog.cache_fresh => Cow::Borrowed(c),
            (None, None) => Cow::Owned(GatewayShelf::empty()),
            (cached_opt, Some(b)) => {
                if let Some(w) = wal_writer
                    && !can_read
                {
                    let c_proj = cached_opt
                        .map(|c| c.wal_writer_projection(w))
                        .unwrap_or_else(GatewayShelf::empty);
                    let b_proj = b.wal_writer_projection(w);
                    Cow::Owned(read_through_on_miss(&c_proj, &b_proj))
                } else {
                    let empty = GatewayShelf::empty();
                    let c = cached_opt.unwrap_or(&empty);
                    Cow::Owned(read_through_on_miss(c, b))
                }
            }
        }
    }

    /// Projects all domains into a `terrane_trust::domains::DomainStore`
    /// (`Terrane.Wire.Gateway.view`).
    #[must_use]
    pub fn to_domain_store(&self, live_only: bool) -> DomainStore<Digest> {
        let mut out = DomainStore::empty();
        for (domain, shelf) in &self.shelves {
            out.insert_shelf(domain.clone(), shelf.to_domain_shelf(live_only));
        }
        out
    }

    /// Applies one [`Effect`] to this store in place at time `now`
    /// (`Terrane.Wire.Gateway.apply`).
    pub fn apply(&mut self, now: u64, effect: &Effect) {
        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                index,
                ..
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.packs.insert(0, ((*pack, *nonce), index.clone()));
            }
            Effect::PutWal {
                domain,
                writer,
                seq,
                segment,
                ..
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf
                    .catalog
                    .insert_wal(writer.clone(), *seq, now, segment.clone());
            }
            Effect::PutWalPack {
                domain,
                writer,
                pack,
                nonce,
                index,
                ..
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf
                    .wal_packs
                    .insert(0, ((writer.clone(), *pack, *nonce), index.clone()));
            }
            Effect::PutEndorsement {
                domain,
                endorsement,
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.catalog.endorsements.insert(0, endorsement.clone());
            }
            Effect::PutRecall { domain, entry } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.catalog.recalls.entries.insert(0, entry.clone());
            }
            Effect::PutGlobalRecall { .. } => {}
        }
    }
}

/// Complete mutable state of a gateway (`Terrane.Wire.Gateway.State`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayState {
    /// Cached store shelves indexed by domain.
    pub store: GatewayStore,
    /// Replay cache for accepted proof nonces.
    pub replay: ReplayCache,
    /// Optional authoritative backing store consulted on stale read-through
    /// and WAL-gap quarantine retries.
    pub backing: Option<GatewayStore>,
}

impl GatewayState {
    /// Returns the authoritative shelf for `domain`, applying
    /// [`read_through_on_miss`] when stale and `backing` is configured
    /// (`Terrane.Wire.Gateway.activeShelfFor`).
    #[must_use]
    pub fn active_shelf_for(&self, domain: &Domain) -> GatewayShelf {
        let cached = self.store.shelf(domain);
        match &self.backing {
            None => cached,
            Some(b) => read_through_on_miss(&cached, &b.shelf(domain)),
        }
    }
}

/// Read-only gateway configuration interface (`Terrane.Wire.Gateway.Reader`),
/// shared by both `terraned` and `terrane-edge`.
pub trait GatewayReader {
    /// Returns the 16-byte catalog identity from `STORE`, blocking cross-store replay.
    fn catalog_id(&self) -> &[u8];

    /// Verifies a token or possession signature under `key` over `message`.
    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool;

    /// Verifies a WAL segment, snapshot, timestamp, or endorsement signature.
    ///
    /// Defaults to [`Self::verify_signature`].
    fn verify_sig(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        self.verify_signature(key, message, signature)
    }

    /// Returns the configured issuer public keys.
    fn issuers(&self) -> &[Vec<u8>];

    /// Returns the authorized Snapshot authority public keys.
    fn snapshot_keys(&self) -> &[Vec<u8>];

    /// Returns the authorized Timestamp authority public keys.
    fn ts_keys(&self) -> &[Vec<u8>];

    /// Returns the child object digests directly referenced by `id`.
    fn children(&self, id: &Digest) -> Vec<Digest>;

    /// Signs a short-lived bucket GET URL for a main-store `key`, expiring at `expires`.
    fn sign_url(&self, key: &StoreKey, expires: u64) -> Vec<u8>;

    /// Signs a short-lived bucket GET URL for a live L0 WAL delta pack `key`.
    ///
    /// Defaults to the rendered WAL key string (matching `Terrane.Wire.Gateway.Reader.signWal`).
    fn sign_wal_url(&self, key: &WalKey, _expires: u64) -> Vec<u8> {
        key.render().unwrap_or_default().into_bytes()
    }

    /// Signs a short-lived bucket GET URL for a located main or L0 WAL pack
    /// (`Reader.signFoundPack`).
    fn sign_found_pack(
        &self,
        domain: &Domain,
        pack: Digest,
        found: &FoundPack,
        expires: u64,
    ) -> Vec<u8> {
        match found {
            FoundPack::Main { nonce, .. } => self.sign_url(
                &StoreKey::Pack {
                    domain: domain.clone(),
                    id: pack,
                    nonce: *nonce,
                },
                expires,
            ),
            FoundPack::Wal { writer, nonce, .. } => self.sign_wal_url(
                &WalKey::DeltaPack {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: pack,
                    nonce: *nonce,
                },
                expires,
            ),
        }
    }

    /// Returns the presigned URL lifetime in seconds (defaults to [`PRESIGN_LIFETIME_SECS`]).
    fn presign_lifetime_secs(&self) -> u64 {
        PRESIGN_LIFETIME_SECS
    }

    /// Returns the raw `STORE` descriptor bytes served by `GET /v1/store`.
    fn store_info(&self) -> &[u8];

    /// Returns the pull-time WAL validation resource budget.
    fn budget(&self) -> Budget {
        Budget::standard()
    }

    /// Returns the configured positive endorsement quorum policies.
    fn policies(&self) -> &[QuorumPolicy] {
        &[]
    }

    /// Extracts reader-local policy labels for one catalog record.
    fn local_labels(&self, _record: &Record) -> Vec<(Vec<u8>, Vec<u8>)> {
        Vec::new()
    }

    /// Extracts an optional canonical closure digest for endorsement target
    /// binding (`DigestTarget.closure_digest`).
    fn closure_of(&self, _record: &Record) -> Option<Digest> {
        None
    }

    /// Extracts the primary `TRNPACK` root object digest referenced by `record`
    /// for `POST /v1/<domain>/wal/<writer>` domain-isolation (`Domains.Sound`)
    /// publish checks. Defaults to [`Self::closure_of`].
    fn publish_root_of(&self, record: &Record) -> Option<Digest> {
        self.closure_of(record)
    }

    /// Returns the default provenance selector used when a request omits `Terrane-Selector`.
    fn default_selector(&self) -> Selector;

    /// Returns the optional minimum freshness ceiling enforced on catalog reads.
    fn min_freshness(&self) -> Option<u64> {
        None
    }

    /// Returns store-wide permanent recalls (including active `.tokenId` caller revocations).
    fn global_recalls(&self) -> RecallSet {
        RecallSet::empty()
    }

    /// Returns the maximum page size enforced on `CatalogScan` requests.
    fn max_scan_limit(&self) -> u64 {
        u64::MAX
    }

    /// Returns the bounded forward clock-skew tolerance (in seconds) applied
    /// when comparing a host's wall clock against an object-store-stamped
    /// [`Timestamp::issued_at`] during `FreshnessMode::Strict` checks.
    ///
    /// Defaults to `0` so pure protocol conformance callers remain strictly
    /// pinned to `ts.issued_at <= now`; runtime daemons (`terraned`,
    /// `terrane-edge`) override this to
    /// [`terrane_catalog::DEFAULT_MAX_CLOCK_SKEW_SECS`].
    fn max_freshness_clock_skew_secs(&self) -> u64 {
        0
    }

    /// Optional fast-path membership probe for `POST /v1/<domain>/has`.
    ///
    /// Runtime daemons that maintain an incremental live-object index per
    /// domain override this to answer membership checks in `O(|ids| log N)`
    /// without rebuilding a full-domain `BTreeSet<Digest>` on every request.
    /// Returning `None` falls back to scanning the domain's [`GatewayShelf`].
    fn has_objects(&self, _domain: &Domain, _ids: &[Option<Digest>]) -> Option<Vec<bool>> {
        None
    }
}

/// Full read-write gateway configuration interface (`Terrane.Wire.Gateway.Config`).
pub trait GatewayConfig: GatewayReader {
    /// Zstd codec used when verifying uploaded packs.
    type Codec: ZstdCodec;

    /// Returns the zstd codec for pack verification.
    fn codec(&self) -> &Self::Codec;

    /// Returns whether the store is open for writes.
    fn writable(&self) -> bool;

    /// Returns the maximum accepted pack byte length.
    fn max_pack(&self) -> usize;

    /// Returns the remaining quota room in bytes.
    fn room(&self) -> usize;

    /// Returns the fresh 16-byte upload nonce for a new pack or WAL delta pack.
    fn pack_nonce(&self) -> [u8; NONCE_BYTES];
}

/// Incoming HTTP request presented to the pure gateway (`Terrane.Wire.Gateway.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayRequest {
    /// Parsed HTTP method.
    pub method: Method,
    /// Raw path portion up to `?`, as sent.
    pub path: Vec<u8>,
    /// Raw query portion after `?`, as sent (empty if absent).
    pub query: Vec<u8>,
    /// Parsed token from `Authorization`, or `None` if absent/invalid.
    pub token: Option<Token>,
    /// Parsed proof from `Terrane-Proof`, or `None` if absent/invalid.
    pub proof: Option<Proof>,
    /// Raw `If-None-Match` header value (only `*` is accepted for WAL appends).
    pub if_none_match: Option<Vec<u8>>,
    /// Parsed byte range from `Range` header.
    pub range: Option<ByteRange>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
    /// Canonical CBOR `Selector` bytes carried by `Terrane-Selector` and bound
    /// into `Terrane-Proof` via `Envelope.selector_hash`. Empty means default selector.
    pub selector_bytes: Vec<u8>,
}

impl GatewayRequest {
    /// Returns the exact raw request target (`path` plus optional `?query`)
    /// (`Terrane.Wire.Gateway.Request.target`).
    #[must_use]
    pub fn target(&self) -> Vec<u8> {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            let mut out = Vec::with_capacity(self.path.len() + 1 + self.query.len());
            out.extend_from_slice(&self.path);
            out.push(b'?');
            out.extend_from_slice(&self.query);
            out
        }
    }

    /// Builds the [`Envelope`] bound by the possession signature, including
    /// `selector_bytes` (`Terrane.Wire.Gateway.Request.envelope`).
    #[must_use]
    pub fn envelope(&self, proof: &Proof) -> Envelope {
        Envelope::of_with_selector(
            self.method.as_bytes(),
            &self.target(),
            &self.body,
            proof,
            &self.selector_bytes,
        )
    }

    /// Parses the request's provenance selector: returns `Some(reader.default_selector())`
    /// when `selector_bytes` is empty, otherwise strictly decodes `selector_bytes`
    /// (`Terrane.Wire.Gateway.Request.parsedSelector`).
    #[must_use]
    pub fn parsed_selector<R: GatewayReader + ?Sized>(&self, reader: &R) -> Option<Selector> {
        if self.selector_bytes.is_empty() {
            Some(reader.default_selector())
        } else {
            decode_selector(&self.selector_bytes).ok()
        }
    }
}

/// Complete output of [`handle`] (`Terrane.Wire.Gateway.Result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResult {
    /// Response to send to the client.
    pub response: GatewayResponse,
    /// Ordered immutable effects to execute against the object store.
    pub effects: Vec<Effect>,
    /// Updated replay cache.
    pub replay: ReplayCache,
}

// ---------------------------------------------------------------------------
// Credential verification and gateway entry points
// ---------------------------------------------------------------------------

/// Returns a borrowed reference to the effective shelf for `domain` without
/// cloning, matching [`read_through_on_miss`] semantics.
pub(crate) fn effective_shelf_ref<'a>(
    store: &'a GatewayStore,
    backing: Option<&'a GatewayStore>,
    domain: &Domain,
) -> Option<&'a GatewayShelf> {
    let cached = store.get_shelf(domain)?;
    if cached.catalog.cache_fresh {
        Some(cached)
    } else if let Some(b) = backing {
        b.get_shelf(domain)
    } else {
        Some(cached)
    }
}

/// Verifies token wire well-formedness, DoS limits, token chain, possession
/// signature, route scope, and active caller token revocation without cloning
/// `store` or locking a [`ReplayCache`].
///
/// Callers using this for lock-split concurrent read paths MUST still check
/// [`ReplayCache::accepts`] before returning and atomically check-and-record
/// with [`ReplayCache::record`].
#[must_use]
pub fn authenticate_read<R: GatewayReader>(
    reader: &R,
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    now: u64,
    request: &GatewayRequest,
    route: &Route,
) -> Option<(Token, Proof)> {
    let needed = route.required()?;
    let token = request.token.as_ref()?;
    let proof = request.proof.as_ref()?;

    if !well_formed(token) {
        return None;
    }
    let encoded_len = encode_token(token).ok()?.len();
    if !within_limits(token, encoded_len) {
        return None;
    }

    let envelope = request.envelope(proof);
    let scheme = WireScheme::new(
        |key, msg, sig| reader.verify_signature(key, msg, sig),
        &envelope,
    );

    if !authorize(
        &scheme,
        reader.issuers(),
        now,
        token,
        &needed,
        &proof.signature,
    ) {
        return None;
    }

    let tok_id = token.id().ok()?;
    let active_recalls = match effective_shelf_ref(store, backing, &needed.domain) {
        Some(shelf) => shelf.catalog.active_recalls(reader, &needed.domain),
        None => reader.global_recalls(),
    };
    if active_recalls.is_token_revoked(tok_id) {
        return None;
    }

    Some((token.clone(), proof.clone()))
}

/// Verifies token wire well-formedness, DoS limits, replay freshness, token
/// chain, possession signature, route scope, and active caller token revocation
/// (`Terrane.Wire.Gateway.credentials`).
#[must_use]
pub fn verify_credentials<R: GatewayReader>(
    reader: &R,
    state: &GatewayState,
    now: u64,
    request: &GatewayRequest,
    route: &Route,
) -> Option<(Token, Proof)> {
    let proof = request.proof.as_ref()?;
    if !state.replay.accepts(now, proof.timestamp, &proof.nonce) {
        return None;
    }
    authenticate_read(
        reader,
        &state.store,
        state.backing.as_ref(),
        now,
        request,
        route,
    )
}

/// Executes a gateway request against an immutable `&GatewayStore` and an
/// externally guarded `&mut ReplayCache` without cloning `store` on read routes.
#[must_use]
pub fn handle_with_external_replay<C: GatewayConfig>(
    config: &C,
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    replay: &mut ReplayCache,
    now: u64,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    handle_with_replay_mut(config, store, backing, replay, now, request)
}

/// Executes a gateway request against an immutable `&GatewayStore` and any
/// concurrent [`ReplayTracker`] (such as `ShardedReplayCache`) without taking
/// an exclusive lock over the store or a single global replay mutex.
#[must_use]
pub fn handle_with_replay_tracker<C: GatewayConfig, R: ReplayTracker>(
    config: &C,
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    replay: &mut R,
    now: u64,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    let Some(route) = Route::parse(request.method, &request.path, &request.query) else {
        return (GatewayResponse::absent(), Vec::new());
    };

    if route == Route::Store {
        return (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Info(config.store_info().to_vec()),
            },
            Vec::new(),
        );
    }

    let Some(proof_ref) = request.proof.as_ref() else {
        return (GatewayResponse::absent(), Vec::new());
    };
    if !replay.accepts(now, proof_ref.timestamp, &proof_ref.nonce) {
        return (GatewayResponse::absent(), Vec::new());
    }
    let Some((token, proof)) = authenticate_read(config, store, backing, now, request, &route)
    else {
        return (GatewayResponse::absent(), Vec::new());
    };
    if !replay.accept_and_record(now, proof.timestamp, proof.nonce.clone()) {
        return (GatewayResponse::absent(), Vec::new());
    }

    let readable = token.readable_domains();

    match &route {
        Route::PackPut(domain, pack) => serve::serve_pack_put(
            config, &readable, store, backing, now, request, domain, *pack,
        ),
        Route::WalAppend(domain, writer) => serve::serve_wal_append(
            config, &readable, store, backing, now, &token, &proof, request, &route, domain, writer,
        ),
        Route::WalPackPut(domain, writer, pack) => serve::serve_wal_pack_put(
            config, &readable, store, backing, now, &token, request, domain, writer, *pack,
        ),
        Route::Endorse(domain) => serve::serve_endorse(config, now, request, domain),
        Route::Recall(domain) => serve::serve_recall(config, now, &proof, request, domain),
        Route::GlobalRecall => serve::serve_global_recall(config, now, &proof, request),
        other => (
            serve_read(
                config, &readable, store, backing, now, &token, &proof, request, other,
            ),
            Vec::new(),
        ),
    }
}

fn handle_with_replay_mut<C: GatewayConfig>(
    config: &C,
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    replay: &mut ReplayCache,
    now: u64,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    let Some(route) = Route::parse(request.method, &request.path, &request.query) else {
        return (GatewayResponse::absent(), Vec::new());
    };

    if route == Route::Store {
        return (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Info(config.store_info().to_vec()),
            },
            Vec::new(),
        );
    }

    let Some(proof_ref) = request.proof.as_ref() else {
        return (GatewayResponse::absent(), Vec::new());
    };
    if !replay.accepts(now, proof_ref.timestamp, &proof_ref.nonce) {
        return (GatewayResponse::absent(), Vec::new());
    }
    let Some((token, proof)) = authenticate_read(config, store, backing, now, request, &route)
    else {
        return (GatewayResponse::absent(), Vec::new());
    };

    let readable = token.readable_domains();

    let (response, effects) = match &route {
        Route::PackPut(domain, pack) => serve::serve_pack_put(
            config, &readable, store, backing, now, request, domain, *pack,
        ),
        Route::WalAppend(domain, writer) => serve::serve_wal_append(
            config, &readable, store, backing, now, &token, &proof, request, &route, domain, writer,
        ),
        Route::WalPackPut(domain, writer, pack) => serve::serve_wal_pack_put(
            config, &readable, store, backing, now, &token, request, domain, writer, *pack,
        ),
        Route::Endorse(domain) => serve::serve_endorse(config, now, request, domain),
        Route::Recall(domain) => serve::serve_recall(config, now, &proof, request, domain),
        Route::GlobalRecall => serve::serve_global_recall(config, now, &proof, request),
        other => (
            serve_read(
                config, &readable, store, backing, now, &token, &proof, request, other,
            ),
            Vec::new(),
        ),
    };

    let _ = replay.record(now, proof.timestamp, proof.nonce);

    (response, effects)
}

/// Mutating Terrane gateway entry point that updates `state.replay` in place.
#[must_use]
pub fn handle_mut<C: GatewayConfig>(
    config: &C,
    state: &mut GatewayState,
    now: u64,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    handle_with_replay_mut(
        config,
        &state.store,
        state.backing.as_ref(),
        &mut state.replay,
        now,
        request,
    )
}

/// Pure Terrane gateway entry point (`Terrane.Wire.Gateway.handle`).
#[must_use]
pub fn handle<C: GatewayConfig>(
    config: &C,
    state: &GatewayState,
    now: u64,
    request: &GatewayRequest,
) -> GatewayResult {
    let mut replay = state.replay.clone();
    let (response, effects) = handle_with_replay_mut(
        config,
        &state.store,
        state.backing.as_ref(),
        &mut replay,
        now,
        request,
    );

    GatewayResult {
        response,
        effects,
        replay,
    }
}

/// Helper building a [`RouterEnv`] for one authenticated request in `domain`.
pub(crate) fn router_env<'a, R: GatewayReader + ?Sized, A: terrane_authz::TokenSignatureScheme>(
    reader: &'a R,
    sig_scheme: &'a ReaderSigScheme<'a, R>,
    auth_scheme: &'a A,
    domain: Domain,
    now: u64,
) -> RouterEnv<'a, ReaderSigScheme<'a, R>, A> {
    RouterEnv {
        catalog_id: reader.catalog_id(),
        domain,
        sig_scheme,
        auth_scheme,
        issuers: reader.issuers(),
        snapshot_keys: reader.snapshot_keys(),
        ts_keys: reader.ts_keys(),
        now,
        min_freshness: reader.min_freshness(),
    }
}
