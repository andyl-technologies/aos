//! Ordered WAL/L1 mutating command procedures, direct-vs-gateway transport
//! adaptation, pack planning, restore planning, and unified catalog collector
//! cycle planning for Terrane (`Terrane.Procedure`).
//!
//! Every WAL-publishing procedure follows four strict phases ([`Steps`]):
//!
//! 1. **Before** ([`Prep`]): local work and reads — chunk and encode files,
//!    resolve active `ns = "refs"` heads (possibly multiple diverged heads),
//!    fetch commits/trees a merge needs, build and sign the new commit.
//! 2. **Ask**: at most one `has` batch covering every object the new commit or
//!    promotion needs.
//! 3. **Upload**: missing objects are split by [`pack_plan`] (data pack +
//!    metadata pack) and uploaded into the writer's WAL inbox via
//!    [`Effect::PutDeltaPack`] followed by [`Effect::PutDeltaIndex`] (stripped
//!    on [`Transport::Gateway`]).
//! 4. **Finish** ([`Finish`]): one immutable create-if-absent terminal write —
//!    [`Effect::AppendWal`], [`Effect::AppendCatalogWal`],
//!    [`Effect::PutEndorsement`], [`Effect::PutRecall`], or the non-deleting
//!    compaction sequence (`PutShard`* → `PutManifest` → `PutSnapshot` →
//!    `PutTimestamp`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::{BTreeMap, BTreeSet};

use terrane_catalog::gc_model::{CatalogEvent, CatalogMark, CatalogTiming};
use terrane_config::Failure;
use terrane_core::base::Digest;
use terrane_core::refs::{RefName, RefSpace};
use terrane_format::domain::Domain;
use terrane_format::error::FormatError;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::{
    RawRestoreRequest, RestoreRequest, RestoreTargets, StoreRecord, restore_raw_plan,
};
use terrane_format::wal_keys::WalKey;

/// Directed object reference graph (`Terrane.Store.Graph`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectGraph<A: Ord> {
    edges: BTreeMap<A, Vec<A>>,
}

impl<A: Ord> ObjectGraph<A> {
    /// Creates an empty object reference graph.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
        }
    }

    /// Declares the outgoing references of `node` in deterministic order.
    pub fn insert(&mut self, node: A, refs: Vec<A>) {
        self.edges.insert(node, refs);
    }

    /// Returns the outgoing references of `node` (empty slice if none).
    #[must_use]
    pub fn refs_of(&self, node: &A) -> &[A] {
        self.edges.get(node).map_or(&[], Vec::as_slice)
    }

    /// Returns the number of nodes with recorded edge lists.
    #[must_use]
    pub fn len(&self) -> usize {
        self.edges.len()
    }

    /// Returns `true` when the graph has no recorded nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }
}

/// Splits missing objects into a data pack (chunks) and a metadata pack
/// (manifests, nodes, commits), omitting any pack that would be empty
/// (`Terrane.Procedure.packPlan`).
#[must_use]
pub fn pack_plan<A, FData, FPresent>(
    is_data: FData,
    present: FPresent,
    objects: &[A],
) -> Vec<Vec<A>>
where
    A: Clone,
    FData: Fn(&A) -> bool,
    FPresent: Fn(&A) -> bool,
{
    let mut data_pack = Vec::new();
    let mut meta_pack = Vec::new();

    for object in objects {
        if !present(object) {
            if is_data(object) {
                data_pack.push(object.clone());
            } else {
                meta_pack.push(object.clone());
            }
        }
    }

    let mut packs = Vec::with_capacity(2);
    if !data_pack.is_empty() {
        packs.push(data_pack);
    }
    if !meta_pack.is_empty() {
        packs.push(meta_pack);
    }
    packs
}

/// Which store a procedure step targets (`Terrane.Procedure.Site`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Site {
    /// The primary store (`--store`).
    Home,
    /// The peer store of a `push`, `pull`, or cross-domain `promote`.
    Remote,
}

impl Site {
    /// Returns the canonical lowercase site name (`"home"` or `"remote"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::Remote => "remote",
        }
    }
}

/// The ref transition recorded inside an immutable WAL segment
/// (`Terrane.Procedure.WalOp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalOp<A> {
    /// Advance the ref to `commit_id`, declaring superseded parent head(s)
    /// `parents` (`[]` for initial creation, `[old]` for linear advance, or
    /// multiple parents when collapsing diverged heads or merging).
    Advance {
        /// New head commit identifier.
        commit_id: A,
        /// Superseded active parent heads.
        parents: Vec<A>,
    },
    /// Delete/suppress every active head in `supersedes`.
    Delete {
        /// Active heads superseded by this deletion.
        supersedes: Vec<A>,
    },
}

/// One step of a WAL/L1-native mutating procedure (`Terrane.Procedure.Effect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect<A> {
    /// Run the conditional-write startup probe on a fresh `PROBE/<nonce>` key.
    Probe(Site),
    /// Create `STORE` with a fresh 16-byte UUID if absent.
    CreateStore(Site),
    /// Local work (no request): chunk files, encode manifests and nodes.
    Prepare(Vec<A>),
    /// Resolve a ref's active heads from the `ns = "refs"` catalog.
    ReadRef {
        /// Store queried.
        site: Site,
        /// Ref name resolved.
        ref_name: RefName,
    },
    /// Fetch and verify objects from `site`.
    Fetch {
        /// Store queried.
        site: Site,
        /// Objects fetched.
        objects: Vec<A>,
    },
    /// Build and sign the commit object locally with the holder key.
    Sign(A),
    /// Ask whether `site` resolves each object in one batch.
    Has {
        /// Store queried.
        site: Site,
        /// Objects queried.
        objects: Vec<A>,
    },
    /// Upload a writer-scoped delta pack holding `members`.
    PutDeltaPack {
        /// Destination store.
        site: Site,
        /// Delta pack members.
        members: Vec<A>,
    },
    /// Upload the sibling index of the writer-scoped delta pack holding `members`.
    PutDeltaIndex {
        /// Destination store.
        site: Site,
        /// Delta pack members.
        members: Vec<A>,
    },
    /// Append one immutable WAL segment (`If-None-Match: *`) carrying `op` for `ref_name`.
    AppendWal {
        /// Destination store.
        site: Site,
        /// Target ref name.
        ref_name: RefName,
        /// Multi-parent advance or delete operation.
        op: WalOp<A>,
    },
    /// Append one immutable catalog WAL segment (`If-None-Match: *`) promoting
    /// `target` into `(ns, key)` after its closure delta packs have been copied.
    AppendCatalogWal {
        /// Destination store.
        site: Site,
        /// Target catalog namespace.
        ns: Vec<u8>,
        /// Target catalog key.
        key: Vec<u8>,
        /// Promoted target object identifier.
        target: A,
    },
    /// Write one immutable provenance endorsement for `target`.
    PutEndorsement {
        /// Destination store.
        site: Site,
        /// Endorsed target object identifier.
        target: A,
        /// Endorsed label key.
        label_key: Vec<u8>,
        /// Endorsed label value.
        label_value: Vec<u8>,
    },
    /// Write one immutable domain or global recall record (requiring only an
    /// admin token and never `terrane-compact`'s Snapshot signing key).
    PutRecall {
        /// Destination store.
        site: Site,
        /// Recalled target identifier.
        target: A,
        /// `true` for a global recall, `false` for a domain recall.
        global: bool,
    },
    /// Upload one immutable L1 Prolly shard during compaction.
    PutShard {
        /// Destination store.
        site: Site,
        /// Members folded into this shard.
        members: Vec<A>,
    },
    /// Upload one immutable L1 compaction manifest referencing uploaded shards.
    PutManifest {
        /// Destination store.
        site: Site,
        /// Compaction manifest sequence number.
        manifest_seq: u64,
    },
    /// Publish one epoch-keyed signed Snapshot during compaction (exclusive to
    /// `terrane-compact`).
    PutSnapshot {
        /// Destination store.
        site: Site,
        /// Compactor lease epoch.
        epoch: u64,
        /// Compaction manifest sequence number.
        seq: u64,
    },
    /// Refresh the signed Timestamp referencing `seq` during compaction
    /// (exclusive to `terrane-compact`).
    PutTimestamp {
        /// Destination store.
        site: Site,
        /// Snapshot sequence referenced by this timestamp.
        seq: u64,
    },
}

impl<A> Effect<A> {
    /// Returns whether this effect is a terminal WAL segment append
    /// (`Terrane.Procedure.Effect.isAppend`).
    #[must_use]
    pub const fn is_append(&self) -> bool {
        matches!(self, Self::AppendWal { .. } | Self::AppendCatalogWal { .. })
    }

    /// Returns whether this effect uploads a delta pack or delta index
    /// (`Terrane.Procedure.Effect.isUpload`).
    #[must_use]
    pub const fn is_upload(&self) -> bool {
        matches!(self, Self::PutDeltaPack { .. } | Self::PutDeltaIndex { .. })
    }

    /// Returns whether this effect is a `has` batch
    /// (`Terrane.Procedure.Effect.isHas`).
    #[must_use]
    pub const fn is_has(&self) -> bool {
        matches!(self, Self::Has { .. })
    }

    /// Returns whether this effect resolves a ref from the catalog
    /// (`Terrane.Procedure.Effect.isReadRef`).
    #[must_use]
    pub const fn is_read_ref(&self) -> bool {
        matches!(self, Self::ReadRef { .. })
    }

    /// Returns the objects uploaded by this effect (`PutDeltaPack` members;
    /// empty for all other effects) (`Terrane.Procedure.Effect.members`).
    #[must_use]
    pub fn members(&self) -> &[A] {
        match self {
            Self::PutDeltaPack { members, .. } => members,
            _ => &[],
        }
    }

    /// Returns the objects queried by this effect (`Has` objects; empty for all
    /// other effects) (`Terrane.Procedure.Effect.asked`).
    #[must_use]
    pub fn asked(&self) -> &[A] {
        match self {
            Self::Has { objects, .. } => objects,
            _ => &[],
        }
    }

    /// Returns the immutable WAL keys written by a domain effect in `domain`
    /// for `writer` (`Terrane.Procedure.Effect.walKeys`).
    #[must_use]
    pub fn wal_keys<P, N, S, C>(
        &self,
        domain: &Domain,
        writer: &[u8],
        pack_id: P,
        pack_nonce: N,
        seq: S,
        cat_seq: C,
    ) -> Vec<WalKey>
    where
        P: FnOnce(&[A]) -> Digest,
        N: FnOnce(&[A]) -> [u8; NONCE_BYTES],
        S: FnOnce(&RefName) -> u64,
        C: FnOnce(&[u8], &[u8]) -> u64,
    {
        match self {
            Self::PutDeltaPack { members, .. } => vec![WalKey::DeltaPack {
                domain: domain.clone(),
                writer: writer.to_vec(),
                id: pack_id(members),
                nonce: pack_nonce(members),
            }],
            Self::PutDeltaIndex { members, .. } => vec![WalKey::DeltaIndex {
                domain: domain.clone(),
                writer: writer.to_vec(),
                id: pack_id(members),
                nonce: pack_nonce(members),
            }],
            Self::AppendWal { ref_name, .. } => vec![WalKey::Segment {
                domain: domain.clone(),
                writer: writer.to_vec(),
                seq: seq(ref_name),
            }],
            Self::AppendCatalogWal { ns, key, .. } => vec![WalKey::Segment {
                domain: domain.clone(),
                writer: writer.to_vec(),
                seq: cat_seq(ns, key),
            }],
            _ => Vec::new(),
        }
    }
}

/// Returns every object uploaded by `effects`, in order
/// (`Terrane.Procedure.uploaded`).
#[must_use]
pub fn uploaded<A: Clone>(effects: &[Effect<A>]) -> Vec<A> {
    effects
        .iter()
        .flat_map(|effect| effect.members().iter().cloned())
        .collect()
}

/// A step of phase 1 (`Terrane.Procedure.Prep`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prep<A> {
    /// Conditional-write startup probe.
    Probe(Site),
    /// Create `STORE`.
    CreateStore(Site),
    /// Local encoding/chunking.
    Prepare(Vec<A>),
    /// Ref read from `ns = "refs"`.
    ReadRef(Site, RefName),
    /// Object fetch.
    Fetch(Site, Vec<A>),
    /// Local commit signing.
    Sign(A),
}

impl<A> Prep<A> {
    /// Converts this first-phase step into an [`Effect`] (`Terrane.Procedure.Prep.effect`).
    #[must_use]
    pub fn into_effect(self) -> Effect<A> {
        match self {
            Self::Probe(site) => Effect::Probe(site),
            Self::CreateStore(site) => Effect::CreateStore(site),
            Self::Prepare(objects) => Effect::Prepare(objects),
            Self::ReadRef(site, ref_name) => Effect::ReadRef { site, ref_name },
            Self::Fetch(site, objects) => Effect::Fetch { site, objects },
            Self::Sign(commit) => Effect::Sign(commit),
        }
    }
}

/// The terminal phase-4 action of a procedure (`Terrane.Procedure.Finish`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finish<A> {
    /// No terminal write (e.g. `init` or already-up-to-date merge/transfer).
    None,
    /// One create-if-absent `appendWal` committing a [`WalOp`] on `ref_name`.
    RefWal {
        /// Target ref name.
        ref_name: RefName,
        /// Multi-parent advance or delete operation.
        op: WalOp<A>,
    },
    /// One create-if-absent `appendCatalogWal` promoting `target` into `(ns, key)`.
    CatalogWal {
        /// Target catalog namespace.
        ns: Vec<u8>,
        /// Target catalog key.
        key: Vec<u8>,
        /// Promoted object identifier.
        target: A,
    },
    /// One immutable provenance endorsement write (`endorse`).
    Endorse {
        /// Target object identifier.
        target: A,
        /// Endorsed label key.
        label_key: Vec<u8>,
        /// Endorsed label value.
        label_value: Vec<u8>,
    },
    /// One immutable domain or global recall write (`recall`).
    Recall {
        /// Recalled target identifier.
        target: A,
        /// `true` for a global recall, `false` for a domain recall.
        global: bool,
    },
    /// Compaction (`terrane-compact`): upload immutable L1 shards, publish one
    /// immutable manifest, publish one epoch-keyed signed Snapshot, and refresh
    /// the signed Timestamp (never deleting WALs or packs).
    Compact {
        /// Shards uploaded during compaction.
        shards: Vec<Vec<A>>,
        /// Compactor lease epoch.
        epoch: u64,
        /// Manifest sequence number.
        manifest_seq: u64,
    },
}

/// A WAL/L1 mutating procedure organized into its four canonical phases
/// (`Terrane.Procedure.Steps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Steps<A> {
    /// Phase 1: local preparation and catalog reads.
    pub before: Vec<Prep<A>>,
    /// Store written by phases 2 through 4.
    pub site: Site,
    /// Phase 2: objects in the single `has` batch (empty omits `has`).
    pub asked: Vec<A>,
    /// For `push`, `pull`, or `promote`, the source store missing pack members
    /// are fetched from.
    pub origin: Option<Site>,
    /// Phase 3: planned delta packs to upload.
    pub packs: Vec<Vec<A>>,
    /// Phase 4: terminal WAL, provenance, recall, or compaction finish.
    pub finish_op: Finish<A>,
}

impl<A: Clone> Steps<A> {
    /// Phase 2 as effects (`Terrane.Procedure.Steps.ask`).
    #[must_use]
    pub fn ask(&self) -> Vec<Effect<A>> {
        if self.asked.is_empty() {
            Vec::new()
        } else {
            vec![Effect::Has {
                site: self.site,
                objects: self.asked.clone(),
            }]
        }
    }

    /// Optional transfer fetch between phases 2 and 3 (`Terrane.Procedure.Steps.copy`).
    #[must_use]
    pub fn copy(&self) -> Vec<Effect<A>> {
        match self.origin {
            Some(origin) if !self.packs.is_empty() => vec![Effect::Fetch {
                site: origin,
                objects: self.packs.iter().flatten().cloned().collect(),
            }],
            _ => Vec::new(),
        }
    }

    /// Phase 3 as effects: each delta pack followed by its delta index
    /// (`Terrane.Procedure.uploads`).
    #[must_use]
    pub fn uploads(&self) -> Vec<Effect<A>> {
        let mut out = Vec::with_capacity(self.packs.len() * 2);
        for members in &self.packs {
            out.push(Effect::PutDeltaPack {
                site: self.site,
                members: members.clone(),
            });
            out.push(Effect::PutDeltaIndex {
                site: self.site,
                members: members.clone(),
            });
        }
        out
    }

    /// Phase 4 as effects (`Terrane.Procedure.Steps.finish`).
    #[must_use]
    pub fn finish(&self) -> Vec<Effect<A>> {
        match &self.finish_op {
            Finish::None => Vec::new(),
            Finish::RefWal { ref_name, op } => vec![Effect::AppendWal {
                site: self.site,
                ref_name: ref_name.clone(),
                op: op.clone(),
            }],
            Finish::CatalogWal { ns, key, target } => vec![Effect::AppendCatalogWal {
                site: self.site,
                ns: ns.clone(),
                key: key.clone(),
                target: target.clone(),
            }],
            Finish::Endorse {
                target,
                label_key,
                label_value,
            } => vec![Effect::PutEndorsement {
                site: self.site,
                target: target.clone(),
                label_key: label_key.clone(),
                label_value: label_value.clone(),
            }],
            Finish::Recall { target, global } => vec![Effect::PutRecall {
                site: self.site,
                target: target.clone(),
                global: *global,
            }],
            Finish::Compact {
                shards,
                epoch,
                manifest_seq,
            } => {
                let mut out = Vec::with_capacity(shards.len() + 3);
                for members in shards {
                    out.push(Effect::PutShard {
                        site: self.site,
                        members: members.clone(),
                    });
                }
                out.push(Effect::PutManifest {
                    site: self.site,
                    manifest_seq: *manifest_seq,
                });
                out.push(Effect::PutSnapshot {
                    site: self.site,
                    epoch: *epoch,
                    seq: *manifest_seq,
                });
                out.push(Effect::PutTimestamp {
                    site: self.site,
                    seq: *manifest_seq,
                });
                out
            }
        }
    }

    /// Flattens the four phases into the ordered effect list
    /// (`Terrane.Procedure.Steps.effects`).
    #[must_use]
    pub fn effects(&self) -> Vec<Effect<A>> {
        let mut out: Vec<Effect<A>> = self.before.iter().cloned().map(Prep::into_effect).collect();
        out.extend(self.ask());
        out.extend(self.copy());
        out.extend(self.uploads());
        out.extend(self.finish());
        out
    }
}

/// How a client communicates with the store (`Terrane.Procedure.Transport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// Direct object-store access (`file://`, `s3://`, `gs://`): client uploads
    /// writer-scoped delta pack indexes (`.idx`) itself.
    Direct,
    /// Through `terraned` (`https://`): gateway derives `.idx` server-side on
    /// pack upload, so the client strips [`Effect::PutDeltaIndex`].
    Gateway,
}

/// Returns whether `effect` is sent by a client over [`Transport::Gateway`]
/// (`Terrane.Procedure.gatewayEffect`).
#[must_use]
pub const fn gateway_effect<A>(effect: &Effect<A>) -> bool {
    !matches!(effect, Effect::PutDeltaIndex { .. })
}

/// Adapts a procedure's effect list to `transport`
/// (`Terrane.Procedure.forTransport`).
#[must_use]
pub fn for_transport<A>(transport: Transport, effects: Vec<Effect<A>>) -> Vec<Effect<A>> {
    match transport {
        Transport::Direct => effects,
        Transport::Gateway => effects.into_iter().filter(gateway_effect).collect(),
    }
}

/// Snapshot of multi-head store refs, presence answers, and object graph used
/// to plan a mutating command (`Terrane.Procedure.World`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World<A: Ord> {
    /// Directed object reference graph.
    pub graph: ObjectGraph<A>,
    /// Active heads of refs at the home store (empty or missing when absent).
    pub refs: BTreeMap<RefName, Vec<A>>,
    /// Objects resolved by the home store.
    pub present: BTreeSet<A>,
    /// Active heads of refs at the remote store (empty or missing when absent).
    pub remote_refs: BTreeMap<RefName, Vec<A>>,
    /// Objects resolved by the remote store.
    pub remote_present: BTreeSet<A>,
    /// Objects classified as data chunks (routed into data packs).
    pub data_objects: BTreeSet<A>,
}

impl<A: Ord + Clone> World<A> {
    /// Creates an empty world.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            graph: ObjectGraph::new(),
            refs: BTreeMap::new(),
            present: BTreeSet::new(),
            remote_refs: BTreeMap::new(),
            remote_present: BTreeSet::new(),
            data_objects: BTreeSet::new(),
        }
    }

    /// Constructs a world directly from an [`ObjectGraph`] and state maps
    /// (`Terrane.Procedure.World.ofGraph`).
    #[must_use]
    pub const fn of_graph(
        graph: ObjectGraph<A>,
        refs: BTreeMap<RefName, Vec<A>>,
        present: BTreeSet<A>,
        remote_refs: BTreeMap<RefName, Vec<A>>,
        remote_present: BTreeSet<A>,
        data_objects: BTreeSet<A>,
    ) -> Self {
        Self {
            graph,
            refs,
            present,
            remote_refs,
            remote_present,
            data_objects,
        }
    }

    /// Returns the active heads of `ref_name` at the home store.
    #[must_use]
    pub fn home_heads(&self, ref_name: &RefName) -> &[A] {
        self.refs.get(ref_name).map_or(&[], Vec::as_slice)
    }

    /// Returns the active heads of `ref_name` at the remote store.
    #[must_use]
    pub fn remote_heads(&self, ref_name: &RefName) -> &[A] {
        self.remote_refs.get(ref_name).map_or(&[], Vec::as_slice)
    }

    /// Computes the ordered reachability closure of `commit` matching
    /// `Terrane.Store.closure?` layer-by-layer expansion.
    #[must_use]
    pub fn closure(&self, commit: &A) -> Vec<A> {
        let mut s = vec![commit.clone()];
        let mut seen = BTreeSet::new();
        seen.insert(commit.clone());

        loop {
            let mut next_layer = Vec::new();
            for node in &s {
                for target in self.graph.refs_of(node) {
                    if !seen.contains(target) && !next_layer.contains(target) {
                        next_layer.push(target.clone());
                    }
                }
            }
            if next_layer.is_empty() {
                return s;
            }
            for target in next_layer {
                seen.insert(target.clone());
                s.push(target);
            }
        }
    }

    /// Returns whether `a` is `b` or an ancestor of `b` (`a in closure(b)`).
    #[must_use]
    pub fn is_ancestor(&self, a: &A, b: &A) -> bool {
        self.closure(b).contains(a)
    }

    /// Returns whether `object` is a chunk (routed into a data pack).
    #[must_use]
    pub fn is_data(&self, object: &A) -> bool {
        self.data_objects.contains(object)
    }
}

/// A mutating command over the unified WAL/L1 stack
/// (`Terrane.Procedure.Command`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command<A> {
    /// `terrane init`: conditional-write startup probe and `STORE` creation.
    Init,
    /// `terrane commit`: import a directory, upload delta packs, append WAL `Advance`.
    Commit {
        /// Target branch or job ref.
        ref_name: RefName,
        /// Newly built commit.
        new: A,
        /// Commit and all tree objects it references.
        objects: Vec<A>,
    },
    /// `terrane fork NEW --from SOURCE`.
    Fork {
        /// New ref to create.
        new: RefName,
        /// Source ref to fork from.
        source: RefName,
    },
    /// `terrane merge THEIRS` into `ref_name` (collapsing multi-head divergence).
    Merge {
        /// Target branch or job ref.
        ref_name: RefName,
        /// Commit being merged in.
        theirs: A,
        /// Merge commit built when neither side dominates.
        merged: A,
        /// Merge commit and its tree objects.
        objects: Vec<A>,
    },
    /// `terrane fold SOURCE --into TARGET`.
    Fold {
        /// Fork ref being folded.
        source: RefName,
        /// Target ref receiving the merge commit.
        target: RefName,
        /// Always-created merge commit.
        merged: A,
        /// Merge commit and its tree objects.
        objects: Vec<A>,
    },
    /// `terrane tag NAME COMMIT`: create an immutable tag ref via WAL `Advance`.
    Tag {
        /// Tag ref name (`tags/...`).
        name: RefName,
        /// Existing commit to tag.
        commit: A,
    },
    /// `terrane delete REF`: append WAL `Delete` superseding all active heads.
    Delete {
        /// Branch or job ref to delete.
        ref_name: RefName,
    },
    /// `terrane push REMOTE REF`.
    Push {
        /// Ref to push from home to remote.
        ref_name: RefName,
    },
    /// `terrane pull REMOTE REF`.
    Pull {
        /// Ref to pull from remote to home.
        ref_name: RefName,
    },
    /// `terrane promote`: copy `target`'s missing closure delta packs to remote
    /// before appending the catalog WAL entry for `(ns, key)`.
    Promote {
        /// Target catalog namespace.
        ns: Vec<u8>,
        /// Target catalog key.
        key: Vec<u8>,
        /// Promoted target object identifier.
        target: A,
    },
    /// `terrane endorse`: write one immutable provenance endorsement for `target`.
    Endorse {
        /// Endorsed target object identifier.
        target: A,
        /// Endorsed label key.
        label_key: Vec<u8>,
        /// Endorsed label value.
        label_value: Vec<u8>,
    },
    /// `terrane recall`: write one immutable domain or global recall record.
    Recall {
        /// Recalled target identifier.
        target: A,
        /// `true` for a global recall, `false` for a domain recall.
        global: bool,
    },
    /// `terrane-compact`: upload L1 shards followed by one manifest, one
    /// epoch-keyed Snapshot, and one Timestamp refresh, never deleting WALs or packs.
    Compact {
        /// L1 Prolly shards uploaded during compaction.
        shards: Vec<Vec<A>>,
        /// Compactor lease epoch.
        epoch: u64,
        /// Compaction manifest sequence number.
        manifest_seq: u64,
    },
}

/// Why a mutating procedure is refused before starting (`Terrane.Procedure.Refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, thiserror::Error)]
pub enum Refusal {
    /// Ref namespace is incompatible with the command (`tag` vs non-tag).
    #[error("ref namespace is incompatible with command")]
    WrongSpace,
    /// A required ref, commit, or closure object does not exist.
    #[error("required ref, commit, or object not found")]
    NotFound,
    /// The ref to create already exists.
    #[error("target ref already exists")]
    Exists,
    /// A tag is immutable and cannot be committed to, merged, deleted, or moved.
    #[error("tag refs are immutable")]
    TagFixed,
    /// A ref has multiple diverged active heads or a transfer is not fast-forward.
    #[error("ref has diverged heads or transfer is not fast-forward")]
    Diverged,
}

impl Refusal {
    /// Returns the CLI failure class for this refusal (`Terrane.Procedure.Refusal.failure`).
    #[must_use]
    pub const fn failure(self) -> Failure {
        match self {
            Self::WrongSpace => Failure::Usage,
            Self::NotFound => Failure::NotFound,
            Self::Exists | Self::TagFixed => Failure::Refused,
            Self::Diverged => Failure::Conflict,
        }
    }

    /// Returns the canonical specification name of this refusal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WrongSpace => "wrongSpace",
            Self::NotFound => "notFound",
            Self::Exists => "exists",
            Self::TagFixed => "tagFixed",
            Self::Diverged => "diverged",
        }
    }
}

fn publish_steps<A: Ord + Clone>(
    world: &World<A>,
    before: Vec<Prep<A>>,
    ref_name: RefName,
    parents: Vec<A>,
    new: A,
    objects: Vec<A>,
) -> Steps<A> {
    let packs = pack_plan(
        |o| world.is_data(o),
        |o| world.present.contains(o),
        &objects,
    );
    Steps {
        before,
        site: Site::Home,
        asked: objects,
        origin: None,
        packs,
        finish_op: Finish::RefWal {
            ref_name,
            op: WalOp::Advance {
                commit_id: new,
                parents,
            },
        },
    }
}

/// Plans a `push` or `pull` transfer from `origin` to `site`
/// (`Terrane.Procedure.transfer`).
///
/// # Errors
///
/// Returns [`Refusal::TagFixed`] if updating an existing tag or
/// [`Refusal::Diverged`] if any active head at `site` is not an ancestor of `commit`.
pub fn transfer<A: Ord + Clone>(
    world: &World<A>,
    origin: Site,
    site: Site,
    dest_present: &BTreeSet<A>,
    ref_name: RefName,
    heads: Vec<A>,
    commit: A,
) -> Result<Steps<A>, Refusal> {
    if heads.len() == 1 && heads[0] == commit {
        return Ok(Steps {
            before: vec![
                Prep::ReadRef(origin, ref_name.clone()),
                Prep::ReadRef(site, ref_name),
            ],
            site,
            asked: Vec::new(),
            origin: None,
            packs: Vec::new(),
            finish_op: Finish::None,
        });
    }
    if ref_name.space() == RefSpace::Tags && !heads.is_empty() {
        return Err(Refusal::TagFixed);
    }
    if heads.iter().any(|old| !world.is_ancestor(old, &commit)) {
        return Err(Refusal::Diverged);
    }
    let closure = world.closure(&commit);
    let packs = pack_plan(|o| world.is_data(o), |o| dest_present.contains(o), &closure);
    Ok(Steps {
        before: vec![
            Prep::ReadRef(origin, ref_name.clone()),
            Prep::ReadRef(site, ref_name.clone()),
        ],
        site,
        asked: closure,
        origin: Some(origin),
        packs,
        finish_op: Finish::RefWal {
            ref_name,
            op: WalOp::Advance {
                commit_id: commit,
                parents: heads,
            },
        },
    })
}

/// Plans the four-phase steps of a mutating command (`Terrane.Procedure.plan`).
///
/// # Errors
///
/// Returns [`Refusal`] when preconditions reject the command before starting.
pub fn plan<A: Ord + Clone>(world: &World<A>, command: Command<A>) -> Result<Steps<A>, Refusal> {
    match command {
        Command::Init => Ok(Steps {
            before: vec![Prep::Probe(Site::Home), Prep::CreateStore(Site::Home)],
            site: Site::Home,
            asked: Vec::new(),
            origin: None,
            packs: Vec::new(),
            finish_op: Finish::None,
        }),
        Command::Commit {
            ref_name,
            new,
            objects,
        } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let parents = world.home_heads(&ref_name).to_vec();
            Ok(publish_steps(
                world,
                vec![
                    Prep::Prepare(objects.clone()),
                    Prep::ReadRef(Site::Home, ref_name.clone()),
                    Prep::Sign(new.clone()),
                ],
                ref_name,
                parents,
                new,
                objects,
            ))
        }
        Command::Fork { new, source } => {
            if new.space() == RefSpace::Tags {
                return Err(Refusal::WrongSpace);
            }
            match world.home_heads(&source) {
                [] => Err(Refusal::NotFound),
                [commit] => {
                    if !world.home_heads(&new).is_empty() {
                        return Err(Refusal::Exists);
                    }
                    Ok(Steps {
                        before: vec![
                            Prep::ReadRef(Site::Home, source),
                            Prep::ReadRef(Site::Home, new.clone()),
                        ],
                        site: Site::Home,
                        asked: Vec::new(),
                        origin: None,
                        packs: Vec::new(),
                        finish_op: Finish::RefWal {
                            ref_name: new,
                            op: WalOp::Advance {
                                commit_id: commit.clone(),
                                parents: Vec::new(),
                            },
                        },
                    })
                }
                _ => Err(Refusal::Diverged),
            }
        }
        Command::Merge {
            ref_name,
            theirs,
            merged,
            objects,
        } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let heads = world.home_heads(&ref_name).to_vec();
            if heads.is_empty() {
                return Err(Refusal::NotFound);
            }
            let mut fetched = heads.clone();
            fetched.push(theirs.clone());
            let reads = vec![
                Prep::ReadRef(Site::Home, ref_name.clone()),
                Prep::Fetch(Site::Home, fetched),
            ];
            if !world.present.contains(&theirs) {
                return Err(Refusal::NotFound);
            }
            if heads.iter().all(|h| world.is_ancestor(&theirs, h)) {
                Ok(Steps {
                    before: reads,
                    site: Site::Home,
                    asked: Vec::new(),
                    origin: None,
                    packs: Vec::new(),
                    finish_op: Finish::None,
                })
            } else if heads.iter().all(|h| world.is_ancestor(h, &theirs)) {
                let closure = world.closure(&theirs);
                if !closure.iter().all(|o| world.present.contains(o)) {
                    return Err(Refusal::NotFound);
                }
                Ok(Steps {
                    before: reads,
                    site: Site::Home,
                    asked: closure,
                    origin: None,
                    packs: Vec::new(),
                    finish_op: Finish::RefWal {
                        ref_name,
                        op: WalOp::Advance {
                            commit_id: theirs,
                            parents: heads,
                        },
                    },
                })
            } else {
                let mut before = reads;
                before.push(Prep::Prepare(objects.clone()));
                before.push(Prep::Sign(merged.clone()));
                let mut parents = heads;
                parents.push(theirs);
                Ok(publish_steps(
                    world, before, ref_name, parents, merged, objects,
                ))
            }
        }
        Command::Fold {
            source,
            target,
            merged,
            objects,
        } => {
            if target.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let target_heads = world.home_heads(&target).to_vec();
            let source_heads = world.home_heads(&source).to_vec();
            if target_heads.is_empty() || source_heads.is_empty() {
                return Err(Refusal::NotFound);
            }
            if !source_heads.iter().all(|o| world.present.contains(o)) {
                return Err(Refusal::NotFound);
            }
            let mut combined = target_heads;
            combined.extend(source_heads);
            Ok(publish_steps(
                world,
                vec![
                    Prep::ReadRef(Site::Home, target.clone()),
                    Prep::ReadRef(Site::Home, source),
                    Prep::Fetch(Site::Home, combined.clone()),
                    Prep::Prepare(objects.clone()),
                    Prep::Sign(merged.clone()),
                ],
                target,
                combined,
                merged,
                objects,
            ))
        }
        Command::Tag { name, commit } => {
            if name.space() != RefSpace::Tags {
                return Err(Refusal::WrongSpace);
            }
            if !world.home_heads(&name).is_empty() {
                return Err(Refusal::TagFixed);
            }
            let closure = world.closure(&commit);
            if !world.present.contains(&commit)
                || !closure.iter().all(|o| world.present.contains(o))
            {
                return Err(Refusal::NotFound);
            }
            Ok(Steps {
                before: vec![Prep::ReadRef(Site::Home, name.clone())],
                site: Site::Home,
                asked: closure,
                origin: None,
                packs: Vec::new(),
                finish_op: Finish::RefWal {
                    ref_name: name,
                    op: WalOp::Advance {
                        commit_id: commit,
                        parents: Vec::new(),
                    },
                },
            })
        }
        Command::Delete { ref_name } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let heads = world.home_heads(&ref_name).to_vec();
            if heads.is_empty() {
                return Err(Refusal::NotFound);
            }
            Ok(Steps {
                before: vec![Prep::ReadRef(Site::Home, ref_name.clone())],
                site: Site::Home,
                asked: Vec::new(),
                origin: None,
                packs: Vec::new(),
                finish_op: Finish::RefWal {
                    ref_name,
                    op: WalOp::Delete { supersedes: heads },
                },
            })
        }
        Command::Push { ref_name } => match world.home_heads(&ref_name) {
            [] => Err(Refusal::NotFound),
            [commit] => transfer(
                world,
                Site::Home,
                Site::Remote,
                &world.remote_present,
                ref_name.clone(),
                world.remote_heads(&ref_name).to_vec(),
                commit.clone(),
            ),
            _ => Err(Refusal::Diverged),
        },
        Command::Pull { ref_name } => match world.remote_heads(&ref_name) {
            [] => Err(Refusal::NotFound),
            [commit] => transfer(
                world,
                Site::Remote,
                Site::Home,
                &world.present,
                ref_name.clone(),
                world.home_heads(&ref_name).to_vec(),
                commit.clone(),
            ),
            _ => Err(Refusal::Diverged),
        },
        Command::Promote { ns, key, target } => {
            let closure = world.closure(&target);
            if !world.present.contains(&target)
                || !closure.iter().all(|o| world.present.contains(o))
            {
                return Err(Refusal::NotFound);
            }
            let packs = pack_plan(
                |o| world.is_data(o),
                |o| world.remote_present.contains(o),
                &closure,
            );
            Ok(Steps {
                before: Vec::new(),
                site: Site::Remote,
                asked: closure,
                origin: Some(Site::Home),
                packs,
                finish_op: Finish::CatalogWal { ns, key, target },
            })
        }
        Command::Endorse {
            target,
            label_key,
            label_value,
        } => {
            if !world.present.contains(&target) {
                return Err(Refusal::NotFound);
            }
            Ok(Steps {
                before: Vec::new(),
                site: Site::Home,
                asked: Vec::new(),
                origin: None,
                packs: Vec::new(),
                finish_op: Finish::Endorse {
                    target,
                    label_key,
                    label_value,
                },
            })
        }
        Command::Recall { target, global } => Ok(Steps {
            before: Vec::new(),
            site: Site::Home,
            asked: Vec::new(),
            origin: None,
            packs: Vec::new(),
            finish_op: Finish::Recall { target, global },
        }),
        Command::Compact {
            shards,
            epoch,
            manifest_seq,
        } => Ok(Steps {
            before: Vec::new(),
            site: Site::Home,
            asked: Vec::new(),
            origin: None,
            packs: Vec::new(),
            finish_op: Finish::Compact {
                shards,
                epoch,
                manifest_seq,
            },
        }),
    }
}

/// Returns the ordered effects of `command` in `world` (`Terrane.Procedure.procedure`).
///
/// # Errors
///
/// Returns [`Refusal`] when preconditions reject the command before starting.
pub fn procedure<A: Ord + Clone>(
    world: &World<A>,
    command: Command<A>,
) -> Result<Vec<Effect<A>>, Refusal> {
    plan(world, command).map(|steps| steps.effects())
}

/// Plans the typed `StoreKey` operations of `terrane restore`
/// (`Terrane.Procedure.restore`).
///
/// Swaps `STORE` to `fresh`, deletes `gc/lease`, and deletes every listed
/// `gc/trash/`, `gc/trash-wal/`, `gc/trash-meta/`, and `gc/quarantine-wal/` key.
///
/// # Errors
///
/// Returns [`FormatError`] if encoding `fresh` fails or any domain/writer is invalid.
pub fn restore(
    fresh: &StoreRecord,
    store_tag: u64,
    tombstones: &[(Domain, Digest, [u8; NONCE_BYTES])],
    wal_tombstones: &[(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES])],
    meta_tombstones: &[(Domain, Digest)],
    wal_quarantines: &[(Domain, Vec<u8>, u64)],
) -> Result<Vec<RestoreRequest>, FormatError> {
    let encoded_fresh = fresh.encode()?;
    let mut requests = Vec::with_capacity(
        2 + tombstones.len() + wal_tombstones.len() + meta_tombstones.len() + wal_quarantines.len(),
    );

    requests.push(RestoreRequest::Swap {
        key: StoreKey::Store,
        tag: store_tag,
        value: encoded_fresh,
    });
    requests.push(RestoreRequest::Delete {
        key: StoreKey::Lease,
    });

    for (domain, id, nonce) in tombstones {
        if !domain.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "tombstone domain is invalid",
            });
        }
        requests.push(RestoreRequest::Delete {
            key: StoreKey::Tombstone {
                domain: domain.clone(),
                id: *id,
                nonce: *nonce,
            },
        });
    }

    for (domain, writer, id, nonce) in wal_tombstones {
        let key = StoreKey::WalTombstone {
            domain: domain.clone(),
            writer: writer.clone(),
            id: *id,
            nonce: *nonce,
        };
        let _ = key.render()?;
        requests.push(RestoreRequest::Delete { key });
    }

    for (domain, id) in meta_tombstones {
        let key = StoreKey::MetaTombstone {
            domain: domain.clone(),
            id: *id,
        };
        let _ = key.render()?;
        requests.push(RestoreRequest::Delete { key });
    }

    for (domain, writer, seq) in wal_quarantines {
        let key = StoreKey::WalQuarantine {
            domain: domain.clone(),
            writer: writer.clone(),
            seq: *seq,
        };
        let _ = key.render()?;
        requests.push(RestoreRequest::Delete { key });
    }

    Ok(requests)
}

/// Plans the complete raw byte-keyed `terrane restore` sequence including
/// per-domain compaction lease cleanup (`<domain>/leases/compact`)
/// (`Terrane.Procedure.restoreWithCatalog`).
///
/// # Errors
///
/// Returns [`FormatError`] if encoding `fresh` fails or any target key is invalid.
pub fn restore_with_catalog(
    fresh: &StoreRecord,
    store_tag: u64,
    targets: &RestoreTargets,
) -> Result<Vec<RawRestoreRequest>, FormatError> {
    restore_raw_plan(fresh, store_tag, targets)
}

/// Optional extra inputs to [`cycle`] for metadata tombstones, WAL drain/quarantine,
/// manifest expiration, recall pruning, and stale probe cleanup.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CycleExtras {
    /// Drained WAL segments `(domain, writer, seq)` ready to delete in the late phase.
    pub drained_wals: Vec<(Domain, Vec<u8>, u64)>,
    /// Superseded expired manifests `(domain, compactor_epoch, seq)` ready to delete.
    pub expired_manifests: Vec<(Domain, u64, u64)>,
    /// Unreferenced metadata artifact keys to tombstone in the early phase.
    pub meta_candidates: Vec<Vec<u8>>,
    /// Stuck/corrupt/gapped WAL segments `(domain, writer, seq)` to quarantine in the early phase.
    pub stuck_wals: Vec<(Domain, Vec<u8>, u64)>,
    /// Domains (`None` for global) whose drained token recalls are pruned in the late phase.
    pub prune_recall_domains: Vec<Option<Domain>>,
    /// Stale `PROBE/<nonce>` keys to delete in the late phase.
    pub stale_probes: Vec<Vec<u8>>,
}

/// Plans one complete unified two-mark catalog collector cycle
/// (`Terrane.Procedure.cycle`).
///
/// 1. **Early phase (mark + stage):** `Mark(epoch, first)`, `TombstonePack` for
///    each pack candidate, `TombstoneMeta` for each metadata candidate, and
///    `QuarantineWal` for each stuck WAL segment. No deletion occurs before the
///    grace wait.
/// 2. **Wait + re-mark:** `Tick(timing.grace)`, then `Mark(epoch, second)`.
/// 3. **Late phase (settle + reclaim):** settle packs (`DeletePack`/`RestorePack`),
///    settle metadata artifacts (`DeleteMeta`/`RestoreMeta`), `DeleteWal`,
///    `DeleteQuarantinedWal`, `DeleteManifest`, `PruneRecall`, and `DeleteProbe`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn cycle<I, A, FPack, FMeta, FQuar>(
    timing: CatalogTiming,
    epoch: u64,
    first: CatalogMark<I, A>,
    candidates: &[I],
    second: CatalogMark<I, A>,
    doomed: FPack,
    extras: &CycleExtras,
    meta_doomed: FMeta,
    quarantined_doomed: FQuar,
) -> Vec<CatalogEvent<I, A>>
where
    I: Clone,
    FPack: Fn(&I) -> bool,
    FMeta: Fn(&[u8]) -> bool,
    FQuar: Fn(&(Domain, Vec<u8>, u64)) -> bool,
{
    let mut events = Vec::with_capacity(
        3 + candidates.len() * 2
            + extras.meta_candidates.len() * 2
            + extras.stuck_wals.len() * 2
            + extras.drained_wals.len()
            + extras.expired_manifests.len()
            + extras.prune_recall_domains.len()
            + extras.stale_probes.len(),
    );

    // Early phase: first mark + non-destructive staging.
    events.push(CatalogEvent::Mark { epoch, mark: first });
    for pack in candidates {
        events.push(CatalogEvent::TombstonePack {
            epoch,
            pack_id: pack.clone(),
        });
    }
    for key in &extras.meta_candidates {
        events.push(CatalogEvent::TombstoneMeta {
            epoch,
            key: key.clone(),
        });
    }
    for (domain, writer, seq) in &extras.stuck_wals {
        events.push(CatalogEvent::QuarantineWal {
            epoch,
            domain: domain.clone(),
            writer: writer.clone(),
            seq: *seq,
        });
    }

    // Grace wait + second mark.
    events.push(CatalogEvent::Tick {
        elapsed: timing.grace,
    });
    events.push(CatalogEvent::Mark {
        epoch,
        mark: second,
    });

    // Late phase: settle tombstones and reclaim drained artifacts.
    for pack in candidates {
        if doomed(pack) {
            events.push(CatalogEvent::DeletePack {
                epoch,
                pack_id: pack.clone(),
            });
        } else {
            events.push(CatalogEvent::RestorePack {
                epoch,
                pack_id: pack.clone(),
            });
        }
    }
    for key in &extras.meta_candidates {
        if meta_doomed(key) {
            events.push(CatalogEvent::DeleteMeta {
                epoch,
                key: key.clone(),
            });
        } else {
            events.push(CatalogEvent::RestoreMeta {
                epoch,
                key: key.clone(),
            });
        }
    }
    for (domain, writer, seq) in &extras.drained_wals {
        events.push(CatalogEvent::DeleteWal {
            epoch,
            domain: domain.clone(),
            writer: writer.clone(),
            seq: *seq,
        });
    }
    for row in &extras.stuck_wals {
        if quarantined_doomed(row) {
            events.push(CatalogEvent::DeleteQuarantinedWal {
                epoch,
                domain: row.0.clone(),
                writer: row.1.clone(),
                seq: row.2,
            });
        }
    }
    for (domain, compactor_epoch, seq) in &extras.expired_manifests {
        events.push(CatalogEvent::DeleteManifest {
            epoch,
            domain: domain.clone(),
            compactor_epoch: *compactor_epoch,
            seq: *seq,
        });
    }
    for domain in &extras.prune_recall_domains {
        events.push(CatalogEvent::PruneRecall {
            epoch,
            domain: domain.clone(),
        });
    }
    for key in &extras.stale_probes {
        events.push(CatalogEvent::DeleteProbe {
            epoch,
            key: key.clone(),
        });
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_world() -> Result<World<String>, Box<dyn std::error::Error>> {
        let mut w = World::empty();
        w.graph.insert("c2".to_owned(), vec!["c1".to_owned()]);
        w.graph.insert("c1".to_owned(), vec!["d1".to_owned()]);
        w.data_objects.insert("d1".to_owned());
        w.refs
            .insert(RefName::parse("heads/main")?, vec!["c1".to_owned()]);
        w.present.insert("c1".to_owned());
        w.present.insert("d1".to_owned());
        Ok(w)
    }

    #[test]
    fn commit_emits_delta_pack_index_and_wal_append_and_gateway_strips_only_index() -> TestResult {
        let w = sample_world()?;
        let main = RefName::parse("heads/main")?;
        let effects = procedure(
            &w,
            Command::Commit {
                ref_name: main.clone(),
                new: "c2".to_owned(),
                objects: vec!["d1".to_owned(), "c2".to_owned()],
            },
        )?;
        assert_eq!(
            effects,
            vec![
                Effect::Prepare(vec!["d1".to_owned(), "c2".to_owned()]),
                Effect::ReadRef {
                    site: Site::Home,
                    ref_name: main.clone(),
                },
                Effect::Sign("c2".to_owned()),
                Effect::Has {
                    site: Site::Home,
                    objects: vec!["d1".to_owned(), "c2".to_owned()],
                },
                Effect::PutDeltaPack {
                    site: Site::Home,
                    members: vec!["c2".to_owned()],
                },
                Effect::PutDeltaIndex {
                    site: Site::Home,
                    members: vec!["c2".to_owned()],
                },
                Effect::AppendWal {
                    site: Site::Home,
                    ref_name: main,
                    op: WalOp::Advance {
                        commit_id: "c2".to_owned(),
                        parents: vec!["c1".to_owned()],
                    },
                },
            ]
        );

        let gw = for_transport(Transport::Gateway, effects.clone());
        assert_eq!(gw.len(), effects.len() - 1);
        assert!(
            gw.iter()
                .all(|e| !matches!(e, Effect::PutDeltaIndex { .. }))
        );
        assert_eq!(uploaded(&gw), vec!["c2".to_owned()]);
        Ok(())
    }

    #[test]
    fn promote_copies_missing_closure_before_catalog_wal_append() -> TestResult {
        let mut w = sample_world()?;
        w.present.insert("c2".to_owned());
        let effects = procedure(
            &w,
            Command::Promote {
                ns: b"artifacts".to_vec(),
                key: b"release".to_vec(),
                target: "c2".to_owned(),
            },
        )?;
        assert_eq!(
            effects,
            vec![
                Effect::Has {
                    site: Site::Remote,
                    objects: vec!["c2".to_owned(), "c1".to_owned(), "d1".to_owned()],
                },
                Effect::Fetch {
                    site: Site::Home,
                    objects: vec!["d1".to_owned(), "c2".to_owned(), "c1".to_owned()],
                },
                Effect::PutDeltaPack {
                    site: Site::Remote,
                    members: vec!["d1".to_owned()],
                },
                Effect::PutDeltaIndex {
                    site: Site::Remote,
                    members: vec!["d1".to_owned()],
                },
                Effect::PutDeltaPack {
                    site: Site::Remote,
                    members: vec!["c2".to_owned(), "c1".to_owned()],
                },
                Effect::PutDeltaIndex {
                    site: Site::Remote,
                    members: vec!["c2".to_owned(), "c1".to_owned()],
                },
                Effect::AppendCatalogWal {
                    site: Site::Remote,
                    ns: b"artifacts".to_vec(),
                    key: b"release".to_vec(),
                    target: "c2".to_owned(),
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn compact_never_deletes_and_emits_shards_manifest_snapshot_timestamp() -> TestResult {
        let w = sample_world()?;
        let effects = procedure(
            &w,
            Command::Compact {
                shards: vec![vec!["s1".to_owned()]],
                epoch: 4,
                manifest_seq: 9,
            },
        )?;
        assert_eq!(
            effects,
            vec![
                Effect::PutShard {
                    site: Site::Home,
                    members: vec!["s1".to_owned()],
                },
                Effect::PutManifest {
                    site: Site::Home,
                    manifest_seq: 9,
                },
                Effect::PutSnapshot {
                    site: Site::Home,
                    epoch: 4,
                    seq: 9,
                },
                Effect::PutTimestamp {
                    site: Site::Home,
                    seq: 9,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn cycle_waits_for_grace_before_any_deletion() {
        let tm = CatalogTiming::standard();
        let m1: CatalogMark<String, String> = CatalogMark {
            taken: 100,
            live: Vec::new(),
            live_delta_packs: Vec::new(),
            live_epochs: Vec::new(),
            live_wal_base_seqs: Vec::new(),
            live_meta: Vec::new(),
        };
        let m2: CatalogMark<String, String> = CatalogMark {
            taken: 100 + tm.grace,
            live: Vec::new(),
            live_delta_packs: Vec::new(),
            live_epochs: Vec::new(),
            live_wal_base_seqs: Vec::new(),
            live_meta: Vec::new(),
        };
        let events = cycle(
            tm,
            1,
            m1,
            &["p1".to_owned(), "p2".to_owned()],
            m2,
            |p| p == "p1",
            &CycleExtras::default(),
            |_| false,
            |_| false,
        );
        let tick_pos = events
            .iter()
            .position(|e| matches!(e, CatalogEvent::Tick { elapsed } if *elapsed == tm.grace));
        assert_eq!(tick_pos, Some(3));
        assert!(matches!(
            events.get(5),
            Some(CatalogEvent::DeletePack { epoch: 1, pack_id }) if pack_id == "p1"
        ));
        assert!(matches!(
            events.get(6),
            Some(CatalogEvent::RestorePack { epoch: 1, pack_id }) if pack_id == "p2"
        ));
    }
}
