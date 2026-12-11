//! Unified multi-domain Catalog GC protocol state machine and executable guard
//! checker (`Terrane.Collect.Catalog.State`, `Terrane.Collect.Check`).
//!
//! This pure model is WASM-clean and has no I/O dependencies: `terrane-gc`
//! wraps it with object-store operations, and conformance tests execute full
//! traces directly against [`compute_mark`], [`check`], [`catalog_apply`], and
//! [`replay`].

use std::collections::{BTreeMap, BTreeSet};

use terrane_authz::{RootBlock, TokenSignatureScheme};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_format::keys::NONCE_BYTES;

use crate::multimap::{Manifest, accept_manifest, max_compactor_epoch};
use crate::provenance::Variant;
use crate::recall::{
    DrainState, RecallEntry, RecallSet, RecallTarget, is_recalled, prune_recalls,
    root_block_well_formed, root_token_id, token_recall_covers_root,
};
use crate::retention::plan_ttl_only_retention;
use crate::wal::WalSegment;

/// Default catalog variant retention TTL (30 days in seconds).
pub const DEFAULT_VARIANT_TTL: u64 = 30 * 24 * 3600;

/// Timing parameters governing unified Catalog GC grace horizons
/// (`Terrane.Collect.Catalog.CatalogTiming`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogTiming {
    /// Maximum lifetime of an in-flight writer session.
    pub writer_ttl: u64,
    /// Maximum lifetime of an active reader session without reloading L1.
    pub reader_ttl: u64,
    /// Object-store eventual listing lag.
    pub list_lag: u64,
    /// Grace horizon before tombstoning and wait period before deletion.
    pub grace: u64,
    /// Catalog variant retention TTL after `attested_at`.
    pub variant_ttl: u64,
}

impl CatalogTiming {
    /// Standard production timing: 1h writer TTL, 1h reader TTL, 1h list lag,
    /// 24h grace, 30d variant TTL.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            writer_ttl: 3600,
            reader_ttl: 3600,
            list_lag: 3600,
            grace: 24 * 3600,
            variant_ttl: DEFAULT_VARIANT_TTL,
        }
    }

    /// Returns whether `grace` strictly exceeds `max(writer_ttl, reader_ttl) + 2 * list_lag`.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        let two_lag = self.list_lag.saturating_mul(2);
        self.writer_ttl.saturating_add(two_lag) < self.grace
            && self.reader_ttl.saturating_add(two_lag) < self.grace
    }

    /// Phase 1 (root-listing snapshot) duration budget for non-atomic two-phase
    /// mark (`markStart` -> `markEnd`).
    #[must_use]
    pub const fn mark_budget(&self) -> u64 {
        let max_ttl = if self.writer_ttl >= self.reader_ttl {
            self.writer_ttl
        } else {
            self.reader_ttl
        };
        self.grace
            .saturating_sub(max_ttl.saturating_add(self.list_lag.saturating_mul(2)))
    }
}

/// Pack tracked by the unified collector (`Terrane.Store.Pack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack<I, A> {
    /// Unique pack identifier.
    pub id: I,
    /// Member object identifiers stored in this pack.
    pub members: Vec<A>,
    /// Store timestamp when this pack was created.
    pub born: u64,
    /// Optional store timestamp when this pack was tombstoned.
    pub tombstone: Option<u64>,
}

/// Immutable catalog metadata artifact tracked by two-phase GC
/// (`Terrane.Collect.Catalog.StoredMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMeta<I> {
    /// Artifact key or identifier.
    pub id: I,
    /// Store timestamp when this artifact was first created.
    pub born: u64,
    /// Optional store timestamp when this artifact was tombstoned.
    pub tombstone: Option<u64>,
}

/// Immutable stored L1 manifest tracked by catalog GC
/// (`Terrane.Collect.Catalog.StoredManifest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredManifest<I, A> {
    /// Underlying L1 manifest.
    pub manifest: Manifest,
    /// Pack identifiers created with this manifest.
    pub packs: Vec<I>,
    /// Root object identifiers referenced by this manifest.
    pub objects: Vec<A>,
    /// Catalog variants in this manifest.
    pub variants: Vec<Variant>,
    /// Store creation timestamp.
    pub created_at: u64,
    /// Immutable metadata artifact keys (hotcache, shards, pack-dir nodes).
    pub meta_artifacts: Vec<Vec<u8>>,
}

/// Immutable stored WAL segment tracked by catalog GC
/// (`Terrane.Collect.Catalog.StoredWal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWal<I, A> {
    /// Disclosure domain.
    pub domain: Domain,
    /// Authenticated writer identifier.
    pub writer: Vec<u8>,
    /// Signed WAL segment.
    pub segment: WalSegment,
    /// Writer's pinned base L1 manifest sequence.
    pub base_l1_epoch: u64,
    /// Payload root objects pinned by this WAL segment.
    pub content_ids: Vec<A>,
    /// Variants introduced by this WAL segment.
    pub variants: Vec<Variant>,
    /// Nonce-qualified WAL delta packs `(pack_id, 16-byte nonce)`.
    pub delta_packs: Vec<(I, Vec<u8>)>,
    /// Store timestamp when the writer session started.
    pub writer_started_at: u64,
    /// Store timestamp when this WAL segment was created.
    pub created_at: u64,
    /// Optional store timestamp when the collector quarantined this WAL segment.
    pub quarantined_at: Option<u64>,
    /// Whether this WAL segment failed parsing or validation.
    pub corrupt: bool,
}

/// Active writer session deduplicating against domain-visible packs
/// (`Terrane.Collect.Catalog.ActiveWriter`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveWriter<A> {
    /// Disclosure domain.
    pub domain: Domain,
    /// Writer identifier.
    pub writer_id: Vec<u8>,
    /// Writer token identifier.
    pub token_id: Digest,
    /// Base L1 manifest sequence pinned when the session started.
    pub base_l1_epoch: u64,
    /// Server time when the writer session started.
    pub started_at: u64,
    /// Objects already deduplicated by this writer session.
    pub deduped: Vec<A>,
}

/// Active reader session holding an accepted manifest
/// (`Terrane.Collect.Catalog.ActiveReader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveReader {
    /// Disclosure domain.
    pub domain: Domain,
    /// Observed compactor epoch.
    pub manifest_epoch: u64,
    /// Observed manifest sequence.
    pub manifest_seq: u64,
    /// Server time when the manifest was loaded.
    pub loaded_at: u64,
}

/// Unified collector mark snapshot (`Terrane.Collect.Catalog.CatalogMark`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogMark<I, A> {
    /// Store timestamp at which this mark snapshot began.
    pub taken: u64,
    /// Reachable live objects across listed live manifests and listed WALs.
    pub live: Vec<A>,
    /// Nonce-qualified delta packs pinned by listed WAL segments.
    pub live_delta_packs: Vec<(I, Vec<u8>)>,
    /// Pinned live accepted manifests `(domain, compactor_epoch, seq)`.
    pub live_epochs: Vec<(Domain, u64, u64)>,
    /// Pinned WAL base L1 sequences `(domain, base_l1_epoch)`.
    pub live_wal_base_seqs: Vec<(Domain, u64)>,
    /// Pinned catalog metadata artifact keys referenced by all listed manifests.
    pub live_meta: Vec<Vec<u8>>,
}

/// Full multi-domain unified Catalog GC state (`Terrane.Collect.Catalog.CatalogState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogState<I, A> {
    /// All stored packs.
    pub packs: Vec<Pack<I, A>>,
    /// All stored L1 manifests (accepted and older-epoch zombies).
    pub manifests: Vec<StoredManifest<I, A>>,
    /// All stored WAL segments.
    pub wals: Vec<StoredWal<I, A>>,
    /// Active writer sessions.
    pub writers: Vec<ActiveWriter<A>>,
    /// Active reader sessions.
    pub readers: Vec<ActiveReader>,
    /// Global recalls applying across all domains.
    pub global_recalls: RecallSet,
    /// Per-domain recall sets.
    pub domain_recalls: BTreeMap<Domain, RecallSet>,
    /// Startup conditional-write probe objects `(probe_key, created_at)`.
    pub probes: Vec<(Vec<u8>, u64)>,
    /// Stored immutable catalog metadata artifacts.
    pub meta_objects: Vec<StoredMeta<Vec<u8>>>,
    /// Current collector lease epoch.
    pub lease: u64,
    /// Highest accepted compactor epoch per domain.
    pub compactor_epoch: BTreeMap<Domain, u64>,
    /// Latest completed collector mark.
    pub mark: Option<CatalogMark<I, A>>,
    /// Start timestamp of an in-flight two-phase mark (`markStart`).
    pub mark_started: Option<u64>,
    /// Highest accepted manifest sequence per domain.
    pub latest_seq: BTreeMap<Domain, u64>,
    /// Trusted object-store server clock.
    pub store_now: u64,
}

impl<I, A> CatalogState<I, A> {
    /// Empty initial multi-domain unified catalog state (`CatalogState.empty`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            packs: Vec::new(),
            manifests: Vec::new(),
            wals: Vec::new(),
            writers: Vec::new(),
            readers: Vec::new(),
            global_recalls: RecallSet::empty(),
            domain_recalls: BTreeMap::new(),
            probes: Vec::new(),
            meta_objects: Vec::new(),
            lease: 0,
            compactor_epoch: BTreeMap::new(),
            mark: None,
            mark_started: None,
            latest_seq: BTreeMap::new(),
            store_now: 0,
        }
    }

    /// Returns the recorded compactor epoch for `domain` (`0` if absent).
    #[must_use]
    pub fn compactor_epoch_of(&self, domain: &Domain) -> u64 {
        self.compactor_epoch.get(domain).copied().unwrap_or(0)
    }

    /// Returns the recorded latest accepted manifest sequence for `domain` (`0` if absent).
    #[must_use]
    pub fn latest_seq_of(&self, domain: &Domain) -> u64 {
        self.latest_seq.get(domain).copied().unwrap_or(0)
    }

    /// Returns the per-domain recalls for `domain`.
    #[must_use]
    pub fn domain_recalls_of(&self, domain: &Domain) -> RecallSet {
        self.domain_recalls
            .get(domain)
            .cloned()
            .unwrap_or_else(RecallSet::empty)
    }
}

/// Returns whether object `obj` is resolvable from `source_domain` in `packs`
/// (`Terrane.Collect.Catalog.ResolvableIn`).
#[must_use]
pub fn resolvable_in<I, A, F>(
    pack_domain: &F,
    source_domain: &Domain,
    packs: &[Pack<I, A>],
    obj: &A,
) -> bool
where
    A: PartialEq,
    F: Fn(&I) -> Domain,
{
    packs.iter().any(|p| {
        source_domain.may_reference(&pack_domain(&p.id))
            && p.tombstone.is_none()
            && p.members.contains(obj)
    })
}

/// Computes the effective recall set for `domain` (`global_recalls ++ domain_recalls[domain]`).
#[must_use]
pub fn effective_recalls_for<I, A>(state: &CatalogState<I, A>, domain: &Domain) -> RecallSet {
    let mut entries = state.global_recalls.entries.clone();
    if let Some(dr) = state.domain_recalls.get(domain) {
        entries.extend_from_slice(&dr.entries);
    }
    RecallSet { entries }
}

/// Maximum `compactor_epoch` among stored manifests for `domain`
/// (`Terrane.Collect.Catalog.maxEpochIn`).
#[must_use]
pub fn max_epoch_in<I, A>(state: &CatalogState<I, A>, domain: &Domain) -> u64 {
    let ms: Vec<Manifest> = state
        .manifests
        .iter()
        .filter(|m| &m.manifest.domain == domain)
        .map(|m| m.manifest.clone())
        .collect();
    max_compactor_epoch(&ms)
}

/// Observable accepted manifests for `domain` at `max_epoch_in(state, domain)`.
#[must_use]
pub fn accepted_manifests_in<'a, I, A>(
    state: &'a CatalogState<I, A>,
    domain: &Domain,
) -> Vec<&'a StoredManifest<I, A>> {
    let max_ep = max_epoch_in(state, domain);
    state
        .manifests
        .iter()
        .filter(|m| &m.manifest.domain == domain && m.manifest.compactor_epoch == max_ep)
        .collect()
}

/// Observable accepted manifests across all domains.
#[must_use]
pub fn accepted_manifests<I, A>(state: &CatalogState<I, A>) -> Vec<&StoredManifest<I, A>> {
    state
        .manifests
        .iter()
        .filter(|m| m.manifest.compactor_epoch == max_epoch_in(state, &m.manifest.domain))
        .collect()
}

/// Authoritative latest accepted manifest for `domain` at `state.latest_seq_of(domain)`.
#[must_use]
pub fn latest_accepted_manifest_in<'a, I, A>(
    state: &'a CatalogState<I, A>,
    domain: &Domain,
) -> Option<&'a StoredManifest<I, A>> {
    let target_seq = state.latest_seq_of(domain);
    accepted_manifests_in(state, domain)
        .into_iter()
        .find(|m| m.manifest.seq == target_seq)
}

/// Returns whether a stored WAL segment belongs to the authoritative live view
/// of `domain` (`Terrane.Collect.Catalog.uncompactedValidWal`).
#[must_use]
pub fn uncompacted_valid_wal<I, A>(
    state: &CatalogState<I, A>,
    domain: &Domain,
    w: &StoredWal<I, A>,
) -> bool {
    if &w.domain != domain || w.corrupt || w.quarantined_at.is_some() {
        return false;
    }
    match latest_accepted_manifest_in(state, domain) {
        None => true,
        Some(prev) => prev.manifest.watermark_of(&w.writer).seq < w.segment.header.seq,
    }
}

/// Authoritative live candidate variants currently visible in `domain`
/// (`Terrane.Collect.Catalog.domainVariants`).
#[must_use]
pub fn domain_variants<I, A>(state: &CatalogState<I, A>, domain: &Domain) -> Vec<Variant> {
    let mut out = match latest_accepted_manifest_in(state, domain) {
        None => Vec::new(),
        Some(prev) => prev.variants.clone(),
    };
    for w in &state.wals {
        if uncompacted_valid_wal(state, domain, w) {
            out.extend_from_slice(&w.variants);
        }
    }
    out
}

/// Default compaction eviction predicate delegating to TTL-only retention over
/// `domain_variants(state, domain)` (`Terrane.Collect.Catalog.Evictable`).
#[must_use]
pub fn is_evictable<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
    domain: &Domain,
    v: &Variant,
) -> bool {
    let recalls = effective_recalls_for(state, domain);
    if is_recalled(&recalls, v) {
        return true;
    }
    let candidates = domain_variants(state, domain);
    let plan = plan_ttl_only_retention(tm.variant_ttl, &recalls, &[], state.store_now, &candidates);
    !plan.surviving_variants.contains(v)
}

/// Returns whether an accepted manifest is live (`Terrane.Collect.Catalog.ManifestLive`).
#[must_use]
pub fn manifest_live<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
    m: &StoredManifest<I, A>,
) -> bool {
    if m.manifest.compactor_epoch != max_epoch_in(state, &m.manifest.domain) {
        return false;
    }
    let no_aged_successor = accepted_manifests_in(state, &m.manifest.domain)
        .into_iter()
        .all(|m_next| {
            m.manifest.seq >= m_next.manifest.seq
                || state.store_now < m_next.created_at.saturating_add(tm.grace)
        });
    let pinned_by_wal = state
        .wals
        .iter()
        .any(|w| w.domain == m.manifest.domain && w.base_l1_epoch == m.manifest.seq);
    no_aged_successor || pinned_by_wal
}

/// Bounded graph closure walk matching `Terrane.Store.closure?`.
///
/// Returns `None` if `fuel` is exhausted before the worklist drains.
#[must_use]
pub fn closure_bounded<A, G>(graph: &G, mut fuel: usize, roots: &[A]) -> Option<Vec<A>>
where
    A: Clone + Ord,
    G: Fn(&A) -> Vec<A>,
{
    let mut visited = BTreeSet::new();
    let mut queue: Vec<A> = roots.to_vec();
    let mut out = Vec::new();
    while let Some(node) = queue.pop() {
        if !visited.insert(node.clone()) {
            continue;
        }
        if fuel == 0 {
            return None;
        }
        fuel -= 1;
        let children = graph(&node);
        out.push(node);
        for child in children {
            if !visited.contains(&child) {
                queue.push(child);
            }
        }
    }
    Some(out)
}

/// One transition of the unified multi-domain Catalog GC protocol
/// (`Terrane.Collect.Catalog.CatalogEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogEvent<I, A> {
    /// Start a writer session pinned to `base_l1_epoch`.
    WriterStart {
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer_id: Vec<u8>,
        /// Writer token identifier.
        token_id: Digest,
        /// Base L1 manifest sequence.
        base_l1_epoch: u64,
    },
    /// Record an object deduplicated by an active writer session.
    WriterDedup {
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer_id: Vec<u8>,
        /// Deduplicated object identifier.
        obj: A,
    },
    /// Append a signed WAL segment and optional nonce-qualified delta packs.
    WriterAppendWal {
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer_id: Vec<u8>,
        /// Signed WAL segment.
        segment: WalSegment,
        /// Newly uploaded nonce-qualified delta packs.
        new_delta_packs: Vec<(Pack<I, A>, Vec<u8>)>,
        /// Reachable root objects pinned by this segment.
        content_ids: Vec<A>,
        /// Variants introduced by this segment.
        variants: Vec<Variant>,
    },
    /// Finish an active writer session.
    WriterFinish {
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer_id: Vec<u8>,
    },
    /// Load an accepted manifest in a reader session.
    ReaderLoad {
        /// Disclosure domain.
        domain: Domain,
        /// Accepted manifest sequence number.
        manifest_seq: u64,
    },
    /// Compact WAL segments into a new L1 manifest and optional packs.
    Compact {
        /// Newly created compacted packs.
        new_packs: Vec<Pack<I, A>>,
        /// Newly created L1 manifest.
        new_manifest: StoredManifest<I, A>,
    },
    /// Stale-epoch zombie compactor landing an immutable manifest at a vacant seq.
    ZombieCompact {
        /// Packs uploaded by the zombie compactor.
        new_packs: Vec<Pack<I, A>>,
        /// Stale-epoch zombie manifest.
        zombie_manifest: StoredManifest<I, A>,
    },
    /// Atomic mark snapshot stamped at `store_now`.
    Mark {
        /// Collector lease epoch.
        epoch: u64,
        /// Complete mark snapshot.
        mark: CatalogMark<I, A>,
    },
    /// Start Phase 1 of a non-atomic two-phase mark.
    MarkStart {
        /// Collector lease epoch.
        epoch: u64,
    },
    /// Finish a two-phase mark within `mark_budget`.
    MarkEnd {
        /// Collector lease epoch.
        epoch: u64,
        /// Complete mark snapshot stamped at `mark_started`.
        mark: CatalogMark<I, A>,
    },
    /// Tombstone an unreferenced pack aged past `grace`.
    TombstonePack {
        /// Collector lease epoch.
        epoch: u64,
        /// Pack identifier.
        pack_id: I,
    },
    /// Restore a previously tombstoned pack.
    RestorePack {
        /// Collector lease epoch.
        epoch: u64,
        /// Pack identifier.
        pack_id: I,
    },
    /// Delete a compacted WAL segment covered by an aged accepted manifest.
    DeleteWal {
        /// Collector lease epoch.
        epoch: u64,
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// WAL segment sequence number.
        seq: u64,
    },
    /// Quarantine a stuck, gapped, or corrupt WAL segment.
    QuarantineWal {
        /// Collector lease epoch.
        epoch: u64,
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// WAL segment sequence number.
        seq: u64,
    },
    /// Delete a previously quarantined WAL segment after `grace`.
    DeleteQuarantinedWal {
        /// Collector lease epoch.
        epoch: u64,
        /// Disclosure domain.
        domain: Domain,
        /// Writer identifier.
        writer: Vec<u8>,
        /// WAL segment sequence number.
        seq: u64,
    },
    /// Delete a tombstoned pack after `grace`.
    DeletePack {
        /// Collector lease epoch.
        epoch: u64,
        /// Pack identifier.
        pack_id: I,
    },
    /// Delete a superseded accepted manifest or aged zombie manifest.
    DeleteManifest {
        /// Collector lease epoch.
        epoch: u64,
        /// Disclosure domain.
        domain: Domain,
        /// Compactor epoch of the manifest.
        compactor_epoch: u64,
        /// Sequence number of the manifest.
        seq: u64,
    },
    /// Tombstone an unpinned catalog metadata artifact.
    TombstoneMeta {
        /// Collector lease epoch.
        epoch: u64,
        /// Metadata artifact key.
        key: Vec<u8>,
    },
    /// Restore a previously tombstoned catalog metadata artifact.
    RestoreMeta {
        /// Collector lease epoch.
        epoch: u64,
        /// Metadata artifact key.
        key: Vec<u8>,
    },
    /// Delete a tombstoned catalog metadata artifact after `grace`.
    DeleteMeta {
        /// Collector lease epoch.
        epoch: u64,
        /// Metadata artifact key.
        key: Vec<u8>,
    },
    /// Add a global (`None`) or per-domain (`Some(d)`) recall entry.
    AddRecall {
        /// Target domain (`None` for global recalls).
        domain: Option<Domain>,
        /// Recall entry.
        entry: RecallEntry,
        /// Authentic root block witness required for `.tokenId` recalls.
        root: Option<RootBlock>,
    },
    /// Prune drained token revocations.
    PruneRecall {
        /// Collector lease epoch.
        epoch: u64,
        /// Target domain (`None` for global recalls).
        domain: Option<Domain>,
    },
    /// Create a startup conditional-write probe object.
    CreateProbe {
        /// Probe key.
        key: Vec<u8>,
    },
    /// Delete an aged startup probe object.
    DeleteProbe {
        /// Collector lease epoch.
        epoch: u64,
        /// Probe key.
        key: Vec<u8>,
    },
    /// Collector lease takeover (bumps `lease`, clears `mark` and `mark_started`).
    Takeover,
    /// Advance object-store clock by `elapsed` seconds.
    Tick {
        /// Elapsed seconds.
        elapsed: u64,
    },
}

/// First violated guard reason returned by [`check`] (`Terrane.Collect.Check.Refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Invalid `base_l1_epoch` on `WriterStart`.
    BadBaseL1,
    /// Strictly newer accepted manifest already past `list_lag`.
    StaleBaseL1,
    /// Object is not resolvable in domain packs.
    NotResolvable,
    /// No active writer session for `(domain, writer_id)`.
    NoWriterSession,
    /// Writer session exceeded `writer_ttl`.
    WriterExpired,
    /// WAL segment `base_l1_epoch` disagrees with writer session.
    BadWalBaseL1,
    /// Reachable object is missing from deduplicated/resolvable packs.
    ClosureMissing,
    /// Duplicate `(domain, writer_id, seq)` WAL segment.
    DuplicateWalSeq,
    /// Variant objects escape the segment/manifest root closure.
    VariantNotCovered,
    /// Root token block is not wire well-formed.
    BadTokenRoot,
    /// Root token has expired (`store_now >= root.expiry`).
    TokenExpired,
    /// Variant `writer_token_id` disagrees with segment token.
    BadVariantToken,
    /// Pack violates uniqueness, domain, nonce, or birth constraints.
    BadPack,
    /// Requested manifest does not exist in accepted manifests.
    NoSuchManifest,
    /// Compaction manifest sequence is not strictly above `latest_seq`.
    BadCompactSeq,
    /// Duplicate `(domain, compactor_epoch, seq)` manifest.
    DuplicateManifestKey,
    /// Compactor epoch regressed below domain `compactor_epoch`.
    StaleCompactorEpoch,
    /// Timestamp disagrees with `store_now`.
    BadTimestamp,
    /// Manifest `recall_root` disagrees with `(effective_recalls_for s d).root()`.
    BadRecallRoot,
    /// Manifest chain, watermark, or variant provenance/eviction rule failed.
    BadManifestChain,
    /// Covered WAL variant was dropped without being evictable.
    MissingWalCoverage,
    /// Zombie manifest violates stale-epoch constraints.
    BadZombieManifest,
    /// Collector step named an epoch other than `state.lease`.
    StaleLease,
    /// `MarkEnd` without active `MarkStart`.
    NoMarkStarted,
    /// Phase 1 snapshot exceeded `mark_budget`.
    MarkBudgetExceeded,
    /// Mark omits a listed root, delta pack, epoch, or metadata artifact.
    IncompleteMark,
    /// Collector has no completed mark.
    NoMark,
    /// Pack does not exist.
    NoSuchPack,
    /// Pack already has a tombstone.
    AlreadyTombstoned,
    /// Pack was not aged `grace` before `mark.taken`.
    StaleMark,
    /// Pack is pinned in `mark.live_delta_packs`.
    DeltaPackLive,
    /// Pack holds a marked live object with no live replacement.
    MemberNeeded,
    /// No aged accepted manifest covers this WAL sequence.
    WalNotCovered,
    /// WAL segment does not satisfy quarantine preconditions.
    WalNotQuarantinable,
    /// WAL segment is not quarantined or has not aged `grace`.
    WalNotQuarantined,
    /// Pack has no tombstone.
    NotTombstoned,
    /// Tombstone has not aged `grace` before `mark.taken`.
    WaitNotOver,
    /// Manifest is pinned in `mark.live_epochs` or `mark.live_wal_base_seqs`.
    ManifestPinned,
    /// Manifest does not satisfy superseded-accepted or aged-zombie deletion rules.
    ManifestNotDeleteable,
    /// Metadata artifact is still pinned in `mark.live_meta`.
    MetaPinned,
    /// Metadata artifact does not exist.
    NoSuchMeta,
    /// Metadata artifact already has a tombstone.
    MetaAlreadyTombstoned,
    /// Metadata artifact has not aged `grace` before `mark.taken`.
    MetaTooYoung,
    /// Metadata artifact is not tombstoned (or tombstone has not aged `grace`).
    MetaNotTombstoned,
    /// Manifest attempted to reuse a tombstoned metadata artifact.
    MetaTombstoned,
    /// Recall entry is malformed or missing its authentic `.tokenId` root witness.
    BadRecall,
    /// Probe has not aged `grace`.
    ProbeTooYoung,
    /// Graph closure walk ran out of fuel.
    OutOfFuel,
}

impl Refusal {
    /// Returns the canonical camelCase specification name of this refusal
    /// (`Reference.Storage.Collect.refusalName`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadBaseL1 => "badBaseL1",
            Self::StaleBaseL1 => "staleBaseL1",
            Self::NotResolvable => "notResolvable",
            Self::NoWriterSession => "noWriterSession",
            Self::WriterExpired => "writerExpired",
            Self::BadWalBaseL1 => "badWalBaseL1",
            Self::ClosureMissing => "closureMissing",
            Self::DuplicateWalSeq => "duplicateWalSeq",
            Self::VariantNotCovered => "variantNotCovered",
            Self::BadTokenRoot => "badTokenRoot",
            Self::TokenExpired => "tokenExpired",
            Self::BadVariantToken => "badVariantToken",
            Self::BadPack => "badPack",
            Self::NoSuchManifest => "noSuchManifest",
            Self::BadCompactSeq => "badCompactSeq",
            Self::DuplicateManifestKey => "duplicateManifestKey",
            Self::StaleCompactorEpoch => "staleCompactorEpoch",
            Self::BadTimestamp => "badTimestamp",
            Self::BadRecallRoot => "badRecallRoot",
            Self::BadManifestChain => "badManifestChain",
            Self::MissingWalCoverage => "missingWalCoverage",
            Self::BadZombieManifest => "badZombieManifest",
            Self::StaleLease => "staleLease",
            Self::NoMarkStarted => "noMarkStarted",
            Self::MarkBudgetExceeded => "markBudgetExceeded",
            Self::IncompleteMark => "incompleteMark",
            Self::NoMark => "noMark",
            Self::NoSuchPack => "noSuchPack",
            Self::AlreadyTombstoned => "alreadyTombstoned",
            Self::StaleMark => "staleMark",
            Self::DeltaPackLive => "deltaPackLive",
            Self::MemberNeeded => "memberNeeded",
            Self::WalNotCovered => "walNotCovered",
            Self::WalNotQuarantinable => "walNotQuarantinable",
            Self::WalNotQuarantined => "walNotQuarantined",
            Self::NotTombstoned => "notTombstoned",
            Self::WaitNotOver => "waitNotOver",
            Self::ManifestPinned => "manifestPinned",
            Self::ManifestNotDeleteable => "manifestNotDeleteable",
            Self::MetaPinned => "metaPinned",
            Self::NoSuchMeta => "noSuchMeta",
            Self::MetaAlreadyTombstoned => "metaAlreadyTombstoned",
            Self::MetaTooYoung => "metaTooYoung",
            Self::MetaNotTombstoned => "metaNotTombstoned",
            Self::MetaTombstoned => "metaTombstoned",
            Self::BadRecall => "badRecall",
            Self::ProbeTooYoung => "probeTooYoung",
            Self::OutOfFuel => "outOfFuel",
        }
    }
}

fn listed_manifests<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
) -> Vec<&StoredManifest<I, A>> {
    accepted_manifests(state)
        .into_iter()
        .filter(|m| {
            m.created_at.saturating_add(tm.list_lag) < state.store_now
                && manifest_live(tm, state, m)
        })
        .collect()
}

fn listed_all_manifests<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
) -> Vec<&StoredManifest<I, A>> {
    state
        .manifests
        .iter()
        .filter(|m| m.created_at.saturating_add(tm.list_lag) < state.store_now)
        .collect()
}

fn listed_wals<I, A>(tm: CatalogTiming, state: &CatalogState<I, A>) -> Vec<&StoredWal<I, A>> {
    state
        .wals
        .iter()
        .filter(|w| w.created_at.saturating_add(tm.list_lag) < state.store_now)
        .collect()
}

fn listed_roots<I, A: Clone>(tm: CatalogTiming, state: &CatalogState<I, A>) -> Vec<A> {
    let mut roots = Vec::new();
    for m in listed_manifests(tm, state) {
        roots.extend_from_slice(&m.objects);
    }
    for w in listed_wals(tm, state) {
        roots.extend_from_slice(&w.content_ids);
    }
    roots
}

/// Computes the minimal complete [`CatalogMark`] stamped at `taken`
/// (`Terrane.Collect.Check.computeMark`).
#[must_use]
pub fn compute_mark<I, A, G>(
    tm: CatalogTiming,
    graph: &G,
    fuel: usize,
    state: &CatalogState<I, A>,
    taken: u64,
) -> Option<CatalogMark<I, A>>
where
    I: Clone,
    A: Clone + Ord,
    G: Fn(&A) -> Vec<A>,
{
    let live = closure_bounded(graph, fuel, &listed_roots(tm, state))?;
    let lm = listed_manifests(tm, state);
    let lam = listed_all_manifests(tm, state);
    let lw = listed_wals(tm, state);

    let live_delta_packs = lw.iter().flat_map(|w| w.delta_packs.clone()).collect();
    let live_epochs = lm
        .iter()
        .map(|m| {
            (
                m.manifest.domain.clone(),
                m.manifest.compactor_epoch,
                m.manifest.seq,
            )
        })
        .collect();
    let live_wal_base_seqs = lw
        .iter()
        .map(|w| (w.domain.clone(), w.base_l1_epoch))
        .collect();
    let live_meta = lam.iter().flat_map(|m| m.meta_artifacts.clone()).collect();

    Some(CatalogMark {
        taken,
        live,
        live_delta_packs,
        live_epochs,
        live_wal_base_seqs,
        live_meta,
    })
}

fn check_complete_at<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
    taken: u64,
    reached: &[A],
    mk: &CatalogMark<I, A>,
) -> bool
where
    I: PartialEq,
    A: PartialEq,
{
    mk.taken == taken
        && reached.iter().all(|o| mk.live.contains(o))
        && listed_manifests(tm, state).into_iter().all(|m| {
            mk.live_epochs.contains(&(
                m.manifest.domain.clone(),
                m.manifest.compactor_epoch,
                m.manifest.seq,
            ))
        })
        && listed_wals(tm, state).into_iter().all(|w| {
            w.delta_packs
                .iter()
                .all(|dn| mk.live_delta_packs.contains(dn))
                && mk
                    .live_wal_base_seqs
                    .contains(&(w.domain.clone(), w.base_l1_epoch))
        })
        && listed_all_manifests(tm, state)
            .into_iter()
            .all(|m| m.meta_artifacts.iter().all(|k| mk.live_meta.contains(k)))
}

fn catalog_drain_state<I, A>(tm: CatalogTiming, state: &CatalogState<I, A>) -> DrainState {
    let l1_variants = state
        .manifests
        .iter()
        .filter(|m| m.created_at.saturating_add(tm.list_lag) < state.store_now)
        .flat_map(|m| m.variants.clone())
        .collect();
    let listed_wal_variants = state
        .wals
        .iter()
        .filter(|w| w.created_at.saturating_add(tm.list_lag) < state.store_now)
        .flat_map(|w| w.variants.clone())
        .collect();
    DrainState {
        l1_variants,
        listed_wal_variants,
        now: state.store_now,
        list_lag: tm.list_lag,
        grace: tm.grace,
    }
}

fn catalog_drain_state_for<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
    domain: &Domain,
) -> DrainState {
    let l1_variants = state
        .manifests
        .iter()
        .filter(|m| {
            &m.manifest.domain == domain
                && m.created_at.saturating_add(tm.list_lag) < state.store_now
        })
        .flat_map(|m| m.variants.clone())
        .collect();
    let listed_wal_variants = state
        .wals
        .iter()
        .filter(|w| {
            &w.domain == domain && w.created_at.saturating_add(tm.list_lag) < state.store_now
        })
        .flat_map(|w| w.variants.clone())
        .collect();
    DrainState {
        l1_variants,
        listed_wal_variants,
        now: state.store_now,
        list_lag: tm.list_lag,
        grace: tm.grace,
    }
}

/// Decides whether `event` is allowed in `state`, returning `None` if accepted
/// or `Some(Refusal)` for the first violated guard (`Terrane.Collect.Check.check`).
#[must_use]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn check<I, A, Auth, PD, G, VO>(
    auth_scheme: &Auth,
    tm: CatalogTiming,
    pack_domain: &PD,
    graph: &G,
    variant_objects: &VO,
    fuel: usize,
    state: &CatalogState<I, A>,
    event: &CatalogEvent<I, A>,
) -> Option<Refusal>
where
    I: Clone + Ord,
    A: Clone + Ord,
    Auth: TokenSignatureScheme,
    PD: Fn(&I) -> Domain,
    G: Fn(&A) -> Vec<A>,
    VO: Fn(&Variant) -> Vec<A>,
{
    match event {
        CatalogEvent::WriterStart {
            domain,
            base_l1_epoch,
            ..
        } => {
            let base_ok = (*base_l1_epoch == 0
                && state.manifests.iter().all(|m| &m.manifest.domain != domain))
                || accepted_manifests_in(state, domain)
                    .into_iter()
                    .any(|m| m.manifest.seq == *base_l1_epoch);
            if !base_ok {
                return Some(Refusal::BadBaseL1);
            }
            let fresh_ok = accepted_manifests_in(state, domain).into_iter().all(|m| {
                *base_l1_epoch >= m.manifest.seq
                    || state.store_now <= m.created_at.saturating_add(tm.list_lag)
            });
            if !fresh_ok {
                return Some(Refusal::StaleBaseL1);
            }
            None
        }
        CatalogEvent::WriterDedup { domain, obj, .. } => {
            if resolvable_in(pack_domain, domain, &state.packs, obj) {
                None
            } else {
                Some(Refusal::NotResolvable)
            }
        }
        CatalogEvent::WriterAppendWal {
            domain,
            writer_id,
            segment,
            new_delta_packs,
            content_ids,
            variants,
        } => {
            let Some(w) = state
                .writers
                .iter()
                .find(|w| &w.domain == domain && &w.writer_id == writer_id)
            else {
                return Some(Refusal::NoWriterSession);
            };
            let Some(reached) = closure_bounded(graph, fuel, content_ids) else {
                return Some(Refusal::OutOfFuel);
            };
            if state.store_now > w.started_at.saturating_add(tm.writer_ttl) {
                return Some(Refusal::WriterExpired);
            }
            if segment.header.base_l1_epoch != w.base_l1_epoch {
                return Some(Refusal::BadWalBaseL1);
            }
            let mut combined_packs = state.packs.clone();
            combined_packs.extend(new_delta_packs.iter().map(|(p, _)| p.clone()));
            if !reached.iter().all(|o| {
                w.deduped.contains(o) || resolvable_in(pack_domain, domain, &combined_packs, o)
            }) {
                return Some(Refusal::ClosureMissing);
            }
            if state.wals.iter().any(|w_old| {
                &w_old.domain == domain
                    && &w_old.writer == writer_id
                    && w_old.segment.header.seq == segment.header.seq
            }) {
                return Some(Refusal::DuplicateWalSeq);
            }
            if !variants
                .iter()
                .all(|v| variant_objects(v).iter().all(|x| reached.contains(x)))
            {
                return Some(Refusal::VariantNotCovered);
            }
            if !root_block_well_formed(&segment.header.token.root) {
                return Some(Refusal::BadTokenRoot);
            }
            if state.store_now >= segment.header.token.root.expiry {
                return Some(Refusal::TokenExpired);
            }
            let tok_id = root_token_id(auth_scheme, &segment.header.token.root);
            if !variants.iter().all(|v| v.writer_token_id == tok_id) {
                return Some(Refusal::BadVariantToken);
            }
            let mut seen_ids = BTreeSet::new();
            for (pack, nonce) in new_delta_packs {
                if !seen_ids.insert(&pack.id)
                    || pack.tombstone.is_some()
                    || pack.born != state.store_now
                    || &pack_domain(&pack.id) != domain
                    || nonce.len() != NONCE_BYTES
                    || state.packs.iter().any(|old| old.id == pack.id)
                {
                    return Some(Refusal::BadPack);
                }
            }
            None
        }
        CatalogEvent::WriterFinish { .. } => None,
        CatalogEvent::ReaderLoad {
            domain,
            manifest_seq,
        } => {
            if !accepted_manifests_in(state, domain)
                .into_iter()
                .any(|m| m.manifest.seq == *manifest_seq)
            {
                return Some(Refusal::NoSuchManifest);
            }
            if !accepted_manifests_in(state, domain).into_iter().all(|m| {
                *manifest_seq >= m.manifest.seq
                    || state.store_now <= m.created_at.saturating_add(tm.list_lag)
            }) {
                return Some(Refusal::StaleBaseL1);
            }
            None
        }
        CatalogEvent::Compact {
            new_packs,
            new_manifest,
        } => {
            let d = &new_manifest.manifest.domain;
            let Some(reached) = closure_bounded(graph, fuel, &new_manifest.objects) else {
                return Some(Refusal::OutOfFuel);
            };
            if state.latest_seq_of(d) >= new_manifest.manifest.seq {
                return Some(Refusal::BadCompactSeq);
            }
            if state.manifests.iter().any(|m| {
                &m.manifest.domain == d
                    && m.manifest.compactor_epoch == new_manifest.manifest.compactor_epoch
                    && m.manifest.seq == new_manifest.manifest.seq
            }) {
                return Some(Refusal::DuplicateManifestKey);
            }
            if state.compactor_epoch_of(d) > new_manifest.manifest.compactor_epoch {
                return Some(Refusal::StaleCompactorEpoch);
            }
            if new_manifest.created_at != state.store_now {
                return Some(Refusal::BadTimestamp);
            }
            let eff_recalls = effective_recalls_for(state, d);
            if new_manifest.manifest.recall_root != eff_recalls.root() {
                return Some(Refusal::BadRecallRoot);
            }
            if !new_manifest
                .variants
                .iter()
                .all(|v| variant_objects(v).iter().all(|x| reached.contains(x)))
            {
                return Some(Refusal::VariantNotCovered);
            }
            let prev_ok = match latest_accepted_manifest_in(state, d) {
                None => {
                    state.latest_seq_of(d) == 0
                        && new_manifest.manifest.is_well_formed()
                        && new_manifest.variants.iter().all(|v| {
                            !is_recalled(&eff_recalls, v)
                                && state
                                    .wals
                                    .iter()
                                    .any(|w| &w.domain == d && w.variants.contains(v))
                        })
                }
                Some(prev) => {
                    accept_manifest(Some(&prev.manifest), &new_manifest.manifest)
                        && prev.variants.iter().all(|v| {
                            new_manifest.variants.contains(v) || is_evictable(tm, state, d, v)
                        })
                        && new_manifest.variants.iter().all(|v| {
                            !is_recalled(&eff_recalls, v)
                                && (prev.variants.contains(v)
                                    || state
                                        .wals
                                        .iter()
                                        .any(|w| &w.domain == d && w.variants.contains(v)))
                        })
                }
            };
            if !prev_ok {
                return Some(Refusal::BadManifestChain);
            }
            let wal_cov_ok = state.wals.iter().all(|w| {
                if &w.domain != d
                    || w.segment.header.seq > new_manifest.manifest.watermark_of(&w.writer).seq
                {
                    return true;
                }
                w.variants
                    .iter()
                    .all(|v| new_manifest.variants.contains(v) || is_evictable(tm, state, d, v))
            });
            if !wal_cov_ok {
                return Some(Refusal::MissingWalCoverage);
            }
            if !new_packs.iter().all(|p| {
                p.tombstone.is_none()
                    && p.born == state.store_now
                    && d.may_reference(&pack_domain(&p.id))
                    && state.packs.iter().all(|old| old.id != p.id)
            }) {
                return Some(Refusal::BadPack);
            }
            let mut combined_packs = state.packs.clone();
            combined_packs.extend_from_slice(new_packs);
            if !reached
                .iter()
                .all(|o| resolvable_in(pack_domain, d, &combined_packs, o))
            {
                return Some(Refusal::ClosureMissing);
            }
            if !new_manifest.meta_artifacts.iter().all(|k| {
                state
                    .meta_objects
                    .iter()
                    .all(|mo| &mo.id != k || mo.tombstone.is_none())
            }) {
                return Some(Refusal::MetaTombstoned);
            }
            None
        }
        CatalogEvent::ZombieCompact {
            new_packs,
            zombie_manifest,
        } => {
            let d = &zombie_manifest.manifest.domain;
            if state.latest_seq_of(d) == 0
                || zombie_manifest.manifest.compactor_epoch == 0
                || zombie_manifest.manifest.compactor_epoch >= state.compactor_epoch_of(d)
                || zombie_manifest.manifest.seq == 0
            {
                return Some(Refusal::BadZombieManifest);
            }
            if zombie_manifest.created_at != state.store_now {
                return Some(Refusal::BadTimestamp);
            }
            if state.manifests.iter().any(|m| {
                &m.manifest.domain == d
                    && m.manifest.compactor_epoch == zombie_manifest.manifest.compactor_epoch
                    && m.manifest.seq == zombie_manifest.manifest.seq
            }) {
                return Some(Refusal::DuplicateManifestKey);
            }
            if !new_packs.iter().all(|p| {
                p.tombstone.is_none()
                    && p.born == state.store_now
                    && state.packs.iter().all(|old| old.id != p.id)
            }) {
                return Some(Refusal::BadPack);
            }
            if !zombie_manifest.meta_artifacts.iter().all(|k| {
                state
                    .meta_objects
                    .iter()
                    .all(|mo| &mo.id != k || mo.tombstone.is_none())
            }) {
                return Some(Refusal::MetaTombstoned);
            }
            None
        }
        CatalogEvent::Mark { epoch, mark } => {
            let Some(reached) = closure_bounded(graph, fuel, &listed_roots(tm, state)) else {
                return Some(Refusal::OutOfFuel);
            };
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            if !check_complete_at(tm, state, state.store_now, &reached, mark) {
                return Some(Refusal::IncompleteMark);
            }
            None
        }
        CatalogEvent::MarkStart { epoch } => {
            if *epoch != state.lease {
                Some(Refusal::StaleLease)
            } else {
                None
            }
        }
        CatalogEvent::MarkEnd { epoch, mark } => {
            let Some(started_at) = state.mark_started else {
                if *epoch != state.lease {
                    return Some(Refusal::StaleLease);
                }
                return Some(Refusal::NoMarkStarted);
            };
            let Some(reached) = closure_bounded(graph, fuel, &listed_roots(tm, state)) else {
                return Some(Refusal::OutOfFuel);
            };
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            if state.store_now >= started_at.saturating_add(tm.mark_budget()) {
                return Some(Refusal::MarkBudgetExceeded);
            }
            if !check_complete_at(tm, state, started_at, &reached, mark) {
                return Some(Refusal::IncompleteMark);
            }
            None
        }
        CatalogEvent::TombstonePack { epoch, pack_id } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if !state.packs.iter().any(|p| &p.id == pack_id) {
                return Some(Refusal::NoSuchPack);
            }
            if !state
                .packs
                .iter()
                .all(|p| &p.id != pack_id || p.tombstone.is_none())
            {
                return Some(Refusal::AlreadyTombstoned);
            }
            if !state
                .packs
                .iter()
                .all(|p| &p.id != pack_id || p.born.saturating_add(tm.grace) <= mk.taken)
            {
                return Some(Refusal::StaleMark);
            }
            if mk.live_delta_packs.iter().any(|(pid, _)| pid == pack_id) {
                return Some(Refusal::DeltaPackLive);
            }
            let needed = state.packs.iter().any(|p| {
                &p.id == pack_id
                    && p.members.iter().any(|o| {
                        mk.live.contains(o)
                            && !state.packs.iter().any(|q| {
                                q.id != *pack_id
                                    && pack_domain(&p.id).may_reference(&pack_domain(&q.id))
                                    && q.tombstone.is_none()
                                    && q.members.contains(o)
                            })
                    })
            });
            if needed {
                return Some(Refusal::MemberNeeded);
            }
            None
        }
        CatalogEvent::RestorePack { epoch, .. } => {
            if *epoch != state.lease {
                Some(Refusal::StaleLease)
            } else {
                None
            }
        }
        CatalogEvent::DeleteWal {
            epoch,
            domain,
            writer,
            seq,
        } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let covered = accepted_manifests_in(state, domain).into_iter().any(|m| {
                m.created_at.saturating_add(tm.list_lag) < state.store_now
                    && m.created_at.saturating_add(tm.grace) <= state.store_now
                    && *seq <= m.manifest.watermark_of(writer).seq
            });
            if !covered {
                return Some(Refusal::WalNotCovered);
            }
            None
        }
        CatalogEvent::QuarantineWal {
            epoch,
            domain,
            writer,
            seq,
        } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            let ok = state.wals.iter().any(|w| {
                if &w.domain != domain
                    || &w.writer != writer
                    || w.segment.header.seq != *seq
                    || w.quarantined_at.is_some()
                {
                    return false;
                }
                let aged = w
                    .created_at
                    .saturating_add(tm.writer_ttl)
                    .saturating_add(tm.list_lag.saturating_mul(2))
                    < mk.taken;
                if !aged {
                    return false;
                }
                let acc = accepted_manifests_in(state, &w.domain);
                acc.iter().any(|m| {
                    let is_latest = acc.iter().all(|m2| m2.manifest.seq <= m.manifest.seq);
                    if !is_latest || w.created_at.saturating_add(tm.list_lag) >= m.created_at {
                        return false;
                    }
                    let wm = m.manifest.watermark_of(&w.writer);
                    if wm.seq >= w.segment.header.seq {
                        return false;
                    }
                    let next_seq = wm.seq.saturating_add(1);
                    let has_gap = next_seq < w.segment.header.seq
                        && !state.wals.iter().any(|p| {
                            p.domain == w.domain
                                && p.writer == w.writer
                                && p.segment.header.seq == next_seq
                        });
                    let broken_hash = w.segment.header.seq == next_seq
                        && w.segment.header.prev_wal_hash != wm.wal_hash;
                    let is_corrupt = w.segment.header.seq == next_seq && w.corrupt;
                    has_gap || broken_hash || is_corrupt
                })
            });
            if !ok {
                return Some(Refusal::WalNotQuarantinable);
            }
            None
        }
        CatalogEvent::DeleteQuarantinedWal {
            epoch,
            domain,
            writer,
            seq,
        } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            let ok = state.wals.iter().any(|w| {
                &w.domain == domain
                    && &w.writer == writer
                    && w.segment.header.seq == *seq
                    && w.quarantined_at
                        .is_some_and(|q_at| q_at.saturating_add(tm.grace) <= mk.taken)
            });
            if !ok {
                return Some(Refusal::WalNotQuarantined);
            }
            None
        }
        CatalogEvent::DeletePack { epoch, pack_id } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if mk.live_delta_packs.iter().any(|(pid, _)| pid == pack_id) {
                return Some(Refusal::DeltaPackLive);
            }
            if !state
                .packs
                .iter()
                .all(|p| &p.id != pack_id || p.tombstone.is_some())
            {
                return Some(Refusal::NotTombstoned);
            }
            if !state.packs.iter().all(|p| {
                &p.id != pack_id
                    || p.tombstone
                        .is_some_and(|t| t.saturating_add(tm.grace) <= mk.taken)
            }) {
                return Some(Refusal::WaitNotOver);
            }
            if state.packs.iter().any(|p| {
                &p.id == pack_id
                    && p.members.iter().any(|o| {
                        mk.live.contains(o)
                            && !resolvable_in(pack_domain, &pack_domain(&p.id), &state.packs, o)
                    })
            }) {
                return Some(Refusal::MemberNeeded);
            }
            None
        }
        CatalogEvent::DeleteManifest {
            epoch,
            domain,
            compactor_epoch,
            seq,
        } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if mk
                .live_epochs
                .contains(&(domain.clone(), *compactor_epoch, *seq))
                || mk.live_wal_base_seqs.contains(&(domain.clone(), *seq))
            {
                return Some(Refusal::ManifestPinned);
            }
            let max_ep = max_epoch_in(state, domain);
            let acc = accepted_manifests_in(state, domain);
            let accepted_case = *compactor_epoch == max_ep
                && acc.iter().all(|z| z.manifest.seq >= *seq)
                && acc.iter().any(|m2| {
                    m2.created_at.saturating_add(tm.list_lag) < mk.taken
                        && *seq < m2.manifest.seq
                        && m2.created_at.saturating_add(tm.grace) <= mk.taken
                });
            let zombie_case = *compactor_epoch < max_ep
                && state.manifests.iter().all(|m| {
                    &m.manifest.domain != domain
                        || m.manifest.compactor_epoch != *compactor_epoch
                        || m.manifest.seq != *seq
                        || m.created_at.saturating_add(tm.grace) <= mk.taken
                })
                && acc.iter().any(|m2| {
                    m2.created_at.saturating_add(tm.list_lag) < mk.taken
                        && m2.created_at.saturating_add(tm.grace) <= mk.taken
                });
            if !(accepted_case || zombie_case) {
                return Some(Refusal::ManifestNotDeleteable);
            }
            None
        }
        CatalogEvent::TombstoneMeta { epoch, key } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if mk.live_meta.contains(key) {
                return Some(Refusal::MetaPinned);
            }
            if !state.meta_objects.iter().any(|mo| &mo.id == key) {
                return Some(Refusal::NoSuchMeta);
            }
            if !state
                .meta_objects
                .iter()
                .all(|mo| &mo.id != key || mo.tombstone.is_none())
            {
                return Some(Refusal::MetaAlreadyTombstoned);
            }
            if !state
                .meta_objects
                .iter()
                .all(|mo| &mo.id != key || mo.born.saturating_add(tm.grace) <= mk.taken)
            {
                return Some(Refusal::MetaTooYoung);
            }
            None
        }
        CatalogEvent::RestoreMeta { epoch, key } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            if !state
                .meta_objects
                .iter()
                .any(|mo| &mo.id == key && mo.tombstone.is_some())
            {
                return Some(Refusal::MetaNotTombstoned);
            }
            None
        }
        CatalogEvent::DeleteMeta { epoch, key } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mk) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if mk.live_meta.contains(key) {
                return Some(Refusal::MetaPinned);
            }
            if !state.meta_objects.iter().any(|mo| &mo.id == key) {
                return Some(Refusal::NoSuchMeta);
            }
            if !state.meta_objects.iter().all(|mo| {
                &mo.id != key
                    || mo
                        .tombstone
                        .is_some_and(|ts| ts.saturating_add(tm.grace) <= mk.taken)
            }) {
                return Some(Refusal::MetaNotTombstoned);
            }
            None
        }
        CatalogEvent::AddRecall { entry, root, .. } => {
            if !entry.is_well_formed() {
                return Some(Refusal::BadRecall);
            }
            if entry.recalled_at != state.store_now {
                return Some(Refusal::BadTimestamp);
            }
            if matches!(entry.target, RecallTarget::TokenId { .. }) {
                let ok = root
                    .as_ref()
                    .is_some_and(|r| token_recall_covers_root(auth_scheme, r, entry));
                if !ok {
                    return Some(Refusal::BadRecall);
                }
            }
            None
        }
        CatalogEvent::PruneRecall { epoch, .. } => {
            if *epoch != state.lease {
                Some(Refusal::StaleLease)
            } else {
                None
            }
        }
        CatalogEvent::CreateProbe { .. } | CatalogEvent::Takeover | CatalogEvent::Tick { .. } => {
            None
        }
        CatalogEvent::DeleteProbe { epoch, key } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            if !state
                .probes
                .iter()
                .all(|(k, born)| k != key || born.saturating_add(tm.grace) <= state.store_now)
            {
                return Some(Refusal::ProbeTooYoung);
            }
            None
        }
    }
}

fn append_fresh_meta(existing: &mut Vec<StoredMeta<Vec<u8>>>, keys: &[Vec<u8>], now: u64) {
    for k in keys {
        if !existing.iter().any(|mo| &mo.id == k) {
            existing.push(StoredMeta {
                id: k.clone(),
                born: now,
                tombstone: None,
            });
        }
    }
}

/// Deterministic state update for a [`CatalogEvent`]
/// (`Terrane.Collect.Catalog.catalogApply`).
#[must_use]
pub fn catalog_apply<I, A>(
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
    event: &CatalogEvent<I, A>,
) -> CatalogState<I, A>
where
    I: Clone + PartialEq,
    A: Clone,
{
    let mut next = state.clone();
    match event {
        CatalogEvent::WriterStart {
            domain,
            writer_id,
            token_id,
            base_l1_epoch,
        } => {
            next.writers.insert(
                0,
                ActiveWriter {
                    domain: domain.clone(),
                    writer_id: writer_id.clone(),
                    token_id: *token_id,
                    base_l1_epoch: *base_l1_epoch,
                    started_at: state.store_now,
                    deduped: Vec::new(),
                },
            );
        }
        CatalogEvent::WriterDedup {
            domain,
            writer_id,
            obj,
        } => {
            for w in &mut next.writers {
                if &w.domain == domain
                    && &w.writer_id == writer_id
                    && state.store_now <= w.started_at.saturating_add(tm.writer_ttl)
                {
                    w.deduped.insert(0, obj.clone());
                }
            }
        }
        CatalogEvent::WriterAppendWal {
            domain,
            writer_id,
            segment,
            new_delta_packs,
            content_ids,
            variants,
        } => {
            if let Some(w) = state
                .writers
                .iter()
                .find(|w| &w.domain == domain && &w.writer_id == writer_id)
            {
                let new_wal = StoredWal {
                    domain: domain.clone(),
                    writer: writer_id.clone(),
                    segment: segment.clone(),
                    base_l1_epoch: w.base_l1_epoch,
                    content_ids: content_ids.clone(),
                    variants: variants.clone(),
                    delta_packs: new_delta_packs
                        .iter()
                        .map(|(p, n)| (p.id.clone(), n.clone()))
                        .collect(),
                    writer_started_at: w.started_at,
                    created_at: state.store_now,
                    quarantined_at: None,
                    corrupt: false,
                };
                next.packs
                    .extend(new_delta_packs.iter().map(|(p, _)| p.clone()));
                next.wals.insert(0, new_wal);
            }
        }
        CatalogEvent::WriterFinish { domain, writer_id } => {
            next.writers
                .retain(|w| !(&w.domain == domain && &w.writer_id == writer_id));
        }
        CatalogEvent::ReaderLoad {
            domain,
            manifest_seq,
        } => {
            next.readers.insert(
                0,
                ActiveReader {
                    domain: domain.clone(),
                    manifest_epoch: max_epoch_in(state, domain),
                    manifest_seq: *manifest_seq,
                    loaded_at: state.store_now,
                },
            );
        }
        CatalogEvent::Compact {
            new_packs,
            new_manifest,
        } => {
            let d = new_manifest.manifest.domain.clone();
            next.packs.extend_from_slice(new_packs);
            next.manifests.insert(0, new_manifest.clone());
            append_fresh_meta(
                &mut next.meta_objects,
                &new_manifest.meta_artifacts,
                state.store_now,
            );
            next.compactor_epoch
                .insert(d.clone(), new_manifest.manifest.compactor_epoch);
            next.latest_seq.insert(d, new_manifest.manifest.seq);
        }
        CatalogEvent::ZombieCompact {
            new_packs,
            zombie_manifest,
        } => {
            next.packs.extend_from_slice(new_packs);
            next.manifests.insert(0, zombie_manifest.clone());
            append_fresh_meta(
                &mut next.meta_objects,
                &zombie_manifest.meta_artifacts,
                state.store_now,
            );
        }
        CatalogEvent::Mark { mark, .. } | CatalogEvent::MarkEnd { mark, .. } => {
            next.mark = Some(mark.clone());
            next.mark_started = None;
        }
        CatalogEvent::MarkStart { .. } => {
            next.mark_started = Some(state.store_now);
        }
        CatalogEvent::TombstonePack { pack_id, .. } => {
            for p in &mut next.packs {
                if &p.id == pack_id {
                    p.tombstone = Some(state.store_now);
                }
            }
        }
        CatalogEvent::RestorePack { pack_id, .. } => {
            for p in &mut next.packs {
                if &p.id == pack_id {
                    p.tombstone = None;
                }
            }
        }
        CatalogEvent::DeleteWal {
            domain,
            writer,
            seq,
            ..
        }
        | CatalogEvent::DeleteQuarantinedWal {
            domain,
            writer,
            seq,
            ..
        } => {
            next.wals.retain(|w| {
                !(&w.domain == domain && &w.writer == writer && w.segment.header.seq == *seq)
            });
        }
        CatalogEvent::QuarantineWal {
            domain,
            writer,
            seq,
            ..
        } => {
            for w in &mut next.wals {
                if &w.domain == domain && &w.writer == writer && w.segment.header.seq == *seq {
                    w.quarantined_at = Some(state.store_now);
                }
            }
        }
        CatalogEvent::DeletePack { pack_id, .. } => {
            next.packs.retain(|p| &p.id != pack_id);
        }
        CatalogEvent::DeleteManifest {
            domain,
            compactor_epoch,
            seq,
            ..
        } => {
            next.manifests.retain(|m| {
                !(&m.manifest.domain == domain
                    && m.manifest.compactor_epoch == *compactor_epoch
                    && m.manifest.seq == *seq)
            });
        }
        CatalogEvent::TombstoneMeta { key, .. } => {
            for mo in &mut next.meta_objects {
                if &mo.id == key {
                    mo.tombstone = Some(state.store_now);
                }
            }
        }
        CatalogEvent::RestoreMeta { key, .. } => {
            for mo in &mut next.meta_objects {
                if &mo.id == key {
                    mo.tombstone = None;
                }
            }
        }
        CatalogEvent::DeleteMeta { key, .. } => {
            next.meta_objects.retain(|mo| &mo.id != key);
        }
        CatalogEvent::AddRecall { domain, entry, .. } => match domain {
            None => next.global_recalls.entries.insert(0, entry.clone()),
            Some(d) => {
                next.domain_recalls
                    .entry(d.clone())
                    .or_insert_with(RecallSet::empty)
                    .entries
                    .insert(0, entry.clone());
            }
        },
        CatalogEvent::PruneRecall { domain, .. } => match domain {
            None => {
                next.global_recalls =
                    prune_recalls(&state.global_recalls, &catalog_drain_state(tm, state));
            }
            Some(d) => {
                let pruned = prune_recalls(
                    &state.domain_recalls_of(d),
                    &catalog_drain_state_for(tm, state, d),
                );
                next.domain_recalls.insert(d.clone(), pruned);
            }
        },
        CatalogEvent::CreateProbe { key } => {
            next.probes.insert(0, (key.clone(), state.store_now));
        }
        CatalogEvent::DeleteProbe { key, .. } => {
            next.probes.retain(|(k, _)| k != key);
        }
        CatalogEvent::Takeover => {
            next.lease = state.lease.saturating_add(1);
            next.mark = None;
            next.mark_started = None;
        }
        CatalogEvent::Tick { elapsed } => {
            next.store_now = state.store_now.saturating_add(*elapsed);
        }
    }
    next
}

/// Replays a sequence of events through [`check`] and [`catalog_apply`],
/// returning `(final_state, per_step_refusal)` (`Terrane.Collect.Check.replay`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn replay<I, A, Auth, PD, G, VO>(
    auth_scheme: &Auth,
    tm: CatalogTiming,
    pack_domain: &PD,
    graph: &G,
    variant_objects: &VO,
    fuel: usize,
    initial: CatalogState<I, A>,
    events: &[CatalogEvent<I, A>],
) -> (CatalogState<I, A>, Vec<Option<Refusal>>)
where
    I: Clone + Ord,
    A: Clone + Ord,
    Auth: TokenSignatureScheme,
    PD: Fn(&I) -> Domain,
    G: Fn(&A) -> Vec<A>,
    VO: Fn(&Variant) -> Vec<A>,
{
    let mut state = initial;
    let mut outcomes = Vec::with_capacity(events.len());
    for ev in events {
        let refusal = check(
            auth_scheme,
            tm,
            pack_domain,
            graph,
            variant_objects,
            fuel,
            &state,
            ev,
        );
        if refusal.is_none() {
            state = catalog_apply(tm, &state, ev);
        }
        outcomes.push(refusal);
    }
    (state, outcomes)
}
