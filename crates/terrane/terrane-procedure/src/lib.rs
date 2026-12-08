//! Ordered mutating command procedures, direct-vs-gateway transport adaptation,
//! compare-and-swap builders, restore planning, and collector cycle planning
//! for Terrane (`Terrane.Procedure`).
//!
//! Every mutating Terrane command follows four strict phases ([`Steps`]):
//!
//! 1. **Before** ([`Prep`]): local preparation, ref reads, object fetches, and
//!    commit signing.
//! 2. **Ask**: at most one `has` batch covering every object the new commit needs.
//! 3. **Upload**: packs planned by [`terrane_publish::plan`], each followed by
//!    its index (stripped on [`Transport::Gateway`]).
//! 4. **Finish**: at most one ref compare-and-swap, followed by the ref log
//!    entry (stripped on [`Transport::Gateway`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::{BTreeMap, BTreeSet};

use terrane_config::Failure;
use terrane_core::base::Digest;
use terrane_core::refs::{
    RefName, RefRecord, RefSpace, RefTarget, RefWrite, epoch_of, retired_after,
};
use terrane_format::domain::Domain;
use terrane_format::error::FormatError;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::{RestoreRequest, StoreRecord, restore_plan};
use terrane_gc::protocol::Timing as CollectTiming;
use terrane_publish::model::{ObjectGraph, plan as publish_plan};

/// Which store a procedure step targets (`Terrane.Procedure.Site`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Site {
    /// The primary store (`--store`).
    Home,
    /// The peer store of a `push` or `pull`.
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

/// One step of a mutating command procedure (`Terrane.Procedure.Effect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect<A> {
    /// Run the conditional-write startup probe on a fresh `PROBE/<nonce>` key.
    Probe(Site),
    /// Create `STORE` with a fresh 16-byte UUID if absent.
    CreateStore(Site),
    /// Local work (no remote request): chunk files, encode manifests and tree nodes.
    Prepare(Vec<A>),
    /// Read a ref's record.
    ReadRef {
        /// Store queried.
        site: Site,
        /// Ref name read.
        ref_name: RefName,
    },
    /// Fetch and verify objects from `site`.
    Fetch {
        /// Store queried.
        site: Site,
        /// Objects fetched.
        objects: Vec<A>,
    },
    /// Build and sign a commit object locally with the holder key.
    Sign(A),
    /// Ask whether `site` resolves each object in one batch.
    Has {
        /// Store queried.
        site: Site,
        /// Objects queried.
        objects: Vec<A>,
    },
    /// Upload a pack containing `members`.
    PutPack {
        /// Destination store.
        site: Site,
        /// Pack members.
        members: Vec<A>,
    },
    /// Upload the sibling pack index for `members`.
    PutIndex {
        /// Destination store.
        site: Site,
        /// Pack members.
        members: Vec<A>,
    },
    /// Compare-and-swap a ref from `expect` to `new` (`None` deletes the ref).
    SwapRef {
        /// Destination store.
        site: Site,
        /// Target ref name.
        ref_name: RefName,
        /// Expected current head (`None` when absent/deleted).
        expect: Option<A>,
        /// New head (`None` writes the deleted tombstone record).
        new: Option<A>,
        /// Claim that `new` descends from `expect`.
        descends: bool,
    },
    /// Append a ref log entry for the accepted swap.
    WriteLog {
        /// Destination store.
        site: Site,
        /// Ref whose swap was accepted.
        ref_name: RefName,
    },
}

impl<A> Effect<A> {
    /// Returns whether this effect is a ref swap (`Terrane.Procedure.Effect.isSwap`).
    #[must_use]
    pub const fn is_swap(&self) -> bool {
        matches!(self, Self::SwapRef { .. })
    }

    /// Returns whether this effect uploads a pack or index (`Terrane.Procedure.Effect.isUpload`).
    #[must_use]
    pub const fn is_upload(&self) -> bool {
        matches!(self, Self::PutPack { .. } | Self::PutIndex { .. })
    }

    /// Returns whether this effect is a `has` batch (`Terrane.Procedure.Effect.isHas`).
    #[must_use]
    pub const fn is_has(&self) -> bool {
        matches!(self, Self::Has { .. })
    }

    /// Returns whether this effect writes a ref log entry (`Terrane.Procedure.Effect.isLog`).
    #[must_use]
    pub const fn is_log(&self) -> bool {
        matches!(self, Self::WriteLog { .. })
    }

    /// Returns whether this effect reads a ref (`Terrane.Procedure.Effect.isReadRef`).
    #[must_use]
    pub const fn is_read_ref(&self) -> bool {
        matches!(self, Self::ReadRef { .. })
    }

    /// Returns the store keys touched by this domain effect (`Terrane.Procedure.Effect.keys`).
    #[must_use]
    pub fn keys<P, N, S>(&self, domain: &Domain, pack_id: P, pack_nonce: N, seq: S) -> Vec<StoreKey>
    where
        P: FnOnce(&[A]) -> Digest,
        N: FnOnce(&[A]) -> [u8; NONCE_BYTES],
        S: FnOnce(&RefName) -> u64,
    {
        match self {
            Self::ReadRef { ref_name, .. } | Self::SwapRef { ref_name, .. } => {
                vec![StoreKey::Ref {
                    domain: domain.clone(),
                    name: ref_name.clone(),
                }]
            }
            Self::PutPack { members, .. } => vec![StoreKey::Pack {
                domain: domain.clone(),
                id: pack_id(members),
                nonce: pack_nonce(members),
            }],
            Self::PutIndex { members, .. } => vec![StoreKey::Index {
                domain: domain.clone(),
                id: pack_id(members),
                nonce: pack_nonce(members),
            }],
            Self::WriteLog { ref_name, .. } => vec![StoreKey::Log {
                domain: domain.clone(),
                name: ref_name.clone(),
                seq: seq(ref_name),
            }],
            Self::Probe(_)
            | Self::CreateStore(_)
            | Self::Prepare(_)
            | Self::Fetch { .. }
            | Self::Sign(_)
            | Self::Has { .. } => Vec::new(),
        }
    }
}

/// A step of phase 1 (`Terrane.Procedure.Prep`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prep<A> {
    /// Conditional-write probe.
    Probe(Site),
    /// Create `STORE`.
    CreateStore(Site),
    /// Local encoding/chunking.
    Prepare(Vec<A>),
    /// Ref read.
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

/// Terminal ref swap description in phase 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapStep<A> {
    /// Target ref name.
    pub ref_name: RefName,
    /// Expected prior head (`None` when absent/deleted).
    pub expect: Option<A>,
    /// New head (`None` to delete).
    pub new: Option<A>,
    /// Claim that `new` descends from `expect`.
    pub descends: bool,
}

/// A procedure organized into its four canonical phases (`Terrane.Procedure.Steps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Steps<A> {
    /// Phase 1: local preparation and reads.
    pub before: Vec<Prep<A>>,
    /// Store written by phases 2 through 4.
    pub site: Site,
    /// Phase 2: objects in the single `has` batch (empty omits `has`).
    pub asked: Vec<A>,
    /// For `push`/`pull`, the source store to fetch missing pack members from.
    pub origin: Option<Site>,
    /// Phase 3: planned packs to upload.
    pub packs: Vec<Vec<A>>,
    /// Phase 4: optional single ref swap and log append.
    pub swap: Option<SwapStep<A>>,
}

impl<A: Clone> Steps<A> {
    /// Flattens the four phases into the ordered effect list (`Terrane.Procedure.Steps.effects`).
    #[must_use]
    pub fn effects(&self) -> Vec<Effect<A>> {
        let mut out: Vec<Effect<A>> = self.before.iter().cloned().map(Prep::into_effect).collect();

        if !self.asked.is_empty() {
            out.push(Effect::Has {
                site: self.site,
                objects: self.asked.clone(),
            });
        }

        if let Some(origin) = self.origin
            && !self.packs.is_empty()
        {
            let flattened: Vec<A> = self.packs.iter().flatten().cloned().collect();
            out.push(Effect::Fetch {
                site: origin,
                objects: flattened,
            });
        }

        for members in &self.packs {
            out.push(Effect::PutPack {
                site: self.site,
                members: members.clone(),
            });
            out.push(Effect::PutIndex {
                site: self.site,
                members: members.clone(),
            });
        }

        if let Some(swap) = &self.swap {
            out.push(Effect::SwapRef {
                site: self.site,
                ref_name: swap.ref_name.clone(),
                expect: swap.expect.clone(),
                new: swap.new.clone(),
                descends: swap.descends,
            });
            out.push(Effect::WriteLog {
                site: self.site,
                ref_name: swap.ref_name.clone(),
            });
        }

        out
    }
}

/// How a client communicates with the store (`Terrane.Procedure.Transport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// Direct object-store access (`file://`, `s3://`, `gs://`): client uploads
    /// pack indexes (`.idx`) and writes ref log entries itself.
    Direct,
    /// Through `terraned` (`https://`): gateway derives `.idx` on pack upload
    /// and appends the ref log entry on ref swap, so the client strips both.
    Gateway,
}

/// Adapts a procedure's effect list to `transport` (`Terrane.Procedure.forTransport`).
#[must_use]
pub fn for_transport<A>(transport: Transport, effects: Vec<Effect<A>>) -> Vec<Effect<A>> {
    match transport {
        Transport::Direct => effects,
        Transport::Gateway => effects
            .into_iter()
            .filter(|effect| !matches!(effect, Effect::PutIndex { .. } | Effect::WriteLog { .. }))
            .collect(),
    }
}

/// Snapshot of store refs, presence answers, and object graph used to plan a
/// mutating command (`Terrane.Procedure.World`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World<A: Ord> {
    /// Directed object reference graph.
    pub graph: ObjectGraph<A>,
    /// Current heads of refs at the home store.
    pub refs: BTreeMap<RefName, A>,
    /// Objects resolved by the home store.
    pub present: BTreeSet<A>,
    /// Current heads of refs at the remote store.
    pub remote_refs: BTreeMap<RefName, A>,
    /// Objects resolved by the remote store.
    pub remote_present: BTreeSet<A>,
    /// Set of objects classified as data chunks (going into data packs).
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
                    if !seen.contains(target) {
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

    /// Returns whether `object` is a chunk (goes into a data pack).
    #[must_use]
    pub fn is_data(&self, object: &A) -> bool {
        self.data_objects.contains(object)
    }
}

/// A mutating command with its client-computed inputs (`Terrane.Procedure.Command`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command<A> {
    /// `terrane init`: conditional-write probe and `STORE` creation.
    Init,
    /// `terrane commit`: publish objects and advance `ref_name` to `new`.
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
    /// `terrane merge THEIRS` into `ref_name`.
    Merge {
        /// Target branch or job ref.
        ref_name: RefName,
        /// Commit being merged in.
        theirs: A,
        /// Merge commit built when neither side is an ancestor of the other.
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
    /// `terrane tag NAME COMMIT`.
    Tag {
        /// Tag ref name (`tags/...`).
        name: RefName,
        /// Existing commit to tag.
        commit: A,
    },
    /// `terrane delete REF`.
    Delete {
        /// Branch or job ref to delete.
        ref_name: RefName,
    },
    /// `terrane fence --ref REF`.
    Fence {
        /// Branch or job ref whose epoch is bumped.
        ref_name: RefName,
    },
    /// `terrane retain`: replace a cache ref with a parentless retention commit.
    Retain {
        /// Cache ref name.
        ref_name: RefName,
        /// Parentless swept commit.
        new: A,
        /// Retention commit and swept tree objects.
        objects: Vec<A>,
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
}

/// Why a mutating procedure is refused before starting (`Terrane.Procedure.Refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// Ref namespace is incompatible with the command (`tag` vs non-tag).
    WrongSpace,
    /// A required ref or commit does not exist.
    NotFound,
    /// The ref to create already exists.
    Exists,
    /// A tag is immutable and cannot be committed to, merged, deleted, fenced, or moved.
    TagFixed,
    /// A push or pull would move a ref to a commit that does not descend from its current head.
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
    expect: Option<A>,
    new: A,
    objects: Vec<A>,
    descends: bool,
) -> Steps<A> {
    let packs = publish_plan(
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
        swap: Some(SwapStep {
            ref_name,
            expect,
            new: Some(new),
            descends,
        }),
    }
}

/// Plans a `push` or `pull` transfer from `origin` to `site`
/// (`Terrane.Procedure.transfer`).
///
/// # Errors
///
/// Returns [`Refusal::TagFixed`] if updating an existing tag or
/// [`Refusal::Diverged`] if the destination head is not an ancestor of `commit`.
pub fn transfer<A: Ord + Clone>(
    world: &World<A>,
    origin: Site,
    site: Site,
    dest_present: &BTreeSet<A>,
    ref_name: RefName,
    head: Option<A>,
    commit: A,
) -> Result<Steps<A>, Refusal> {
    if head.as_ref() == Some(&commit) {
        return Ok(Steps {
            before: vec![
                Prep::ReadRef(origin, ref_name.clone()),
                Prep::ReadRef(site, ref_name),
            ],
            site,
            asked: Vec::new(),
            origin: None,
            packs: Vec::new(),
            swap: None,
        });
    }
    if ref_name.space() == RefSpace::Tags && head.is_some() {
        return Err(Refusal::TagFixed);
    }
    if let Some(old) = &head
        && !world.is_ancestor(old, &commit)
    {
        return Err(Refusal::Diverged);
    }
    let closure = world.closure(&commit);
    let packs = publish_plan(|o| world.is_data(o), |o| dest_present.contains(o), &closure);
    let descends = head.is_some();
    Ok(Steps {
        before: vec![
            Prep::ReadRef(origin, ref_name.clone()),
            Prep::ReadRef(site, ref_name.clone()),
        ],
        site,
        asked: closure,
        origin: Some(origin),
        packs,
        swap: Some(SwapStep {
            ref_name,
            expect: head,
            new: Some(commit),
            descends,
        }),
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
            swap: None,
        }),
        Command::Commit {
            ref_name,
            new,
            objects,
        } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let expect = world.refs.get(&ref_name).cloned();
            let descends = expect.is_some();
            Ok(publish_steps(
                world,
                vec![
                    Prep::Prepare(objects.clone()),
                    Prep::ReadRef(Site::Home, ref_name.clone()),
                    Prep::Sign(new.clone()),
                ],
                ref_name,
                expect,
                new,
                objects,
                descends,
            ))
        }
        Command::Fork { new, source } => {
            if new.space() == RefSpace::Tags {
                return Err(Refusal::WrongSpace);
            }
            let Some(commit) = world.refs.get(&source).cloned() else {
                return Err(Refusal::NotFound);
            };
            if world.refs.contains_key(&new) {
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
                swap: Some(SwapStep {
                    ref_name: new,
                    expect: None,
                    new: Some(commit),
                    descends: false,
                }),
            })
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
            let Some(ours) = world.refs.get(&ref_name).cloned() else {
                return Err(Refusal::NotFound);
            };
            let reads = vec![
                Prep::ReadRef(Site::Home, ref_name.clone()),
                Prep::Fetch(Site::Home, vec![ours.clone(), theirs.clone()]),
            ];
            if !world.present.contains(&theirs) {
                return Err(Refusal::NotFound);
            }
            if world.is_ancestor(&theirs, &ours) {
                Ok(Steps {
                    before: reads,
                    site: Site::Home,
                    asked: Vec::new(),
                    origin: None,
                    packs: Vec::new(),
                    swap: None,
                })
            } else if world.is_ancestor(&ours, &theirs) {
                Ok(Steps {
                    before: reads,
                    site: Site::Home,
                    asked: vec![theirs.clone()],
                    origin: None,
                    packs: Vec::new(),
                    swap: Some(SwapStep {
                        ref_name,
                        expect: Some(ours),
                        new: Some(theirs),
                        descends: true,
                    }),
                })
            } else {
                let mut before = reads;
                before.push(Prep::Prepare(objects.clone()));
                before.push(Prep::Sign(merged.clone()));
                Ok(publish_steps(
                    world,
                    before,
                    ref_name,
                    Some(ours),
                    merged,
                    objects,
                    true,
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
            let (Some(onto), Some(fork)) = (
                world.refs.get(&target).cloned(),
                world.refs.get(&source).cloned(),
            ) else {
                return Err(Refusal::NotFound);
            };
            Ok(publish_steps(
                world,
                vec![
                    Prep::ReadRef(Site::Home, target.clone()),
                    Prep::ReadRef(Site::Home, source),
                    Prep::Fetch(Site::Home, vec![onto.clone(), fork]),
                    Prep::Prepare(objects.clone()),
                    Prep::Sign(merged.clone()),
                ],
                target,
                Some(onto),
                merged,
                objects,
                true,
            ))
        }
        Command::Tag { name, commit } => {
            if name.space() != RefSpace::Tags {
                return Err(Refusal::WrongSpace);
            }
            if world.refs.contains_key(&name) {
                return Err(Refusal::TagFixed);
            }
            if !world.present.contains(&commit) {
                return Err(Refusal::NotFound);
            }
            Ok(Steps {
                before: vec![Prep::ReadRef(Site::Home, name.clone())],
                site: Site::Home,
                asked: vec![commit.clone()],
                origin: None,
                packs: Vec::new(),
                swap: Some(SwapStep {
                    ref_name: name,
                    expect: None,
                    new: Some(commit),
                    descends: false,
                }),
            })
        }
        Command::Delete { ref_name } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let Some(commit) = world.refs.get(&ref_name).cloned() else {
                return Err(Refusal::NotFound);
            };
            Ok(Steps {
                before: vec![Prep::ReadRef(Site::Home, ref_name.clone())],
                site: Site::Home,
                asked: Vec::new(),
                origin: None,
                packs: Vec::new(),
                swap: Some(SwapStep {
                    ref_name,
                    expect: Some(commit),
                    new: None,
                    descends: false,
                }),
            })
        }
        Command::Fence { ref_name } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let Some(head) = world.refs.get(&ref_name).cloned() else {
                return Err(Refusal::NotFound);
            };
            Ok(Steps {
                before: vec![Prep::ReadRef(Site::Home, ref_name.clone())],
                site: Site::Home,
                asked: Vec::new(),
                origin: None,
                packs: Vec::new(),
                swap: Some(SwapStep {
                    ref_name,
                    expect: Some(head.clone()),
                    new: Some(head),
                    descends: true,
                }),
            })
        }
        Command::Retain {
            ref_name,
            new,
            objects,
        } => {
            if ref_name.space() == RefSpace::Tags {
                return Err(Refusal::TagFixed);
            }
            let Some(old) = world.refs.get(&ref_name).cloned() else {
                return Err(Refusal::NotFound);
            };
            Ok(publish_steps(
                world,
                vec![
                    Prep::ReadRef(Site::Home, ref_name.clone()),
                    Prep::Fetch(Site::Home, vec![old.clone()]),
                    Prep::Prepare(objects.clone()),
                    Prep::Sign(new.clone()),
                ],
                ref_name,
                Some(old),
                new,
                objects,
                false,
            ))
        }
        Command::Push { ref_name } => {
            let Some(commit) = world.refs.get(&ref_name).cloned() else {
                return Err(Refusal::NotFound);
            };
            let remote_head = world.remote_refs.get(&ref_name).cloned();
            transfer(
                world,
                Site::Home,
                Site::Remote,
                &world.remote_present,
                ref_name,
                remote_head,
                commit,
            )
        }
        Command::Pull { ref_name } => {
            let Some(commit) = world.remote_refs.get(&ref_name).cloned() else {
                return Err(Refusal::NotFound);
            };
            let home_head = world.refs.get(&ref_name).cloned();
            transfer(
                world,
                Site::Remote,
                Site::Home,
                &world.present,
                ref_name,
                home_head,
                commit,
            )
        }
    }
}

/// Plans `command` and flattens its steps into an ordered effect list
/// (`Terrane.Procedure.procedure`).
///
/// # Errors
///
/// Returns [`Refusal`] when [`plan`] refuses the command.
pub fn procedure<A: Ord + Clone>(
    world: &World<A>,
    command: Command<A>,
) -> Result<Vec<Effect<A>>, Refusal> {
    plan(world, command).map(|steps| steps.effects())
}

/// Builds the compare-and-swap [`RefWrite`] for a `swapRef` effect
/// (`Terrane.Procedure.write`).
#[must_use]
pub fn write(
    delay: u64,
    name: RefName,
    read: Option<RefRecord>,
    target: RefTarget,
    fence: Option<u64>,
    descends: bool,
    now: u64,
) -> RefWrite {
    let draft = RefWrite {
        name,
        expected: read.clone(),
        new: RefRecord {
            target,
            seq: read.as_ref().map_or(0, |r| r.seq).saturating_add(1),
            epoch: epoch_of(read.as_ref()),
            retired: Vec::new(),
        },
        fence,
        descends,
        now,
    };
    let retired = retired_after(delay, read.as_ref(), &draft);
    RefWrite {
        new: RefRecord {
            retired,
            ..draft.new
        },
        ..draft
    }
}

/// Builds the epoch-bumping compare-and-swap [`RefWrite`] for a `fence` command
/// (`Terrane.Procedure.fenceWrite`).
#[must_use]
pub fn fence_write(delay: u64, name: RefName, read: RefRecord, now: u64) -> RefWrite {
    let draft = RefWrite {
        name,
        expected: Some(read.clone()),
        new: RefRecord {
            target: read.target.clone(),
            seq: read.seq.saturating_add(1),
            epoch: read.epoch.saturating_add(1),
            retired: Vec::new(),
        },
        fence: None,
        descends: true,
        now,
    };
    let retired = retired_after(delay, Some(&read), &draft);
    RefWrite {
        new: RefRecord {
            retired,
            ..draft.new
        },
        ..draft
    }
}

/// Plans `terrane restore` requests: swap `STORE`, delete `gc/lease`, and delete
/// every listed tombstone (`Terrane.Procedure.restore`).
///
/// # Errors
///
/// Returns [`FormatError`] if encoding `fresh` fails or a tombstone domain is invalid.
pub fn restore(
    fresh: &StoreRecord,
    store_tag: u64,
    tombstones: &[(Domain, Digest, [u8; NONCE_BYTES])],
) -> Result<Vec<RestoreRequest>, FormatError> {
    restore_plan(fresh, store_tag, tombstones)
}

/// One step of a collector cycle (`Terrane.Procedure.cycle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleStep<P, A> {
    /// Record live objects found during a mark pass at `epoch`.
    Mark {
        /// Collector lease epoch.
        epoch: u64,
        /// Reachable objects found.
        live: Vec<A>,
    },
    /// Write a tombstone for candidate pack `pack` at `epoch`.
    Tombstone {
        /// Collector lease epoch.
        epoch: u64,
        /// Pack identifier.
        pack: P,
    },
    /// Wait `seconds` (`timing.delay`) before the second mark.
    Wait {
        /// Wait duration in seconds.
        seconds: u64,
    },
    /// Delete a pack still unreachable after the second mark.
    Delete {
        /// Collector lease epoch.
        epoch: u64,
        /// Pack identifier.
        pack: P,
    },
    /// Remove the tombstone of a pack rescued by the second mark.
    Restore {
        /// Collector lease epoch.
        epoch: u64,
        /// Pack identifier.
        pack: P,
    },
}

/// Plans one two-mark collector cycle (`Terrane.Procedure.cycle`).
#[must_use]
pub fn cycle<P: Clone, A: Clone, F: Fn(&P) -> bool>(
    timing: CollectTiming,
    epoch: u64,
    first: Vec<A>,
    candidates: &[P],
    second: Vec<A>,
    is_doomed: F,
) -> Vec<CycleStep<P, A>> {
    let mut steps = Vec::with_capacity(3 + candidates.len() * 2);
    steps.push(CycleStep::Mark { epoch, live: first });
    for pack in candidates {
        steps.push(CycleStep::Tombstone {
            epoch,
            pack: pack.clone(),
        });
    }
    steps.push(CycleStep::Wait {
        seconds: timing.delay,
    });
    steps.push(CycleStep::Mark {
        epoch,
        live: second,
    });
    for pack in candidates {
        if is_doomed(pack) {
            steps.push(CycleStep::Delete {
                epoch,
                pack: pack.clone(),
            });
        } else {
            steps.push(CycleStep::Restore {
                epoch,
                pack: pack.clone(),
            });
        }
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_core::refs::{RefOutcome, check as check_ref_write};

    #[test]
    fn write_and_fence_write_are_accepted() {
        let Ok(name) = RefName::parse("heads/main") else {
            panic!("valid ref");
        };
        let commit = Digest::from([0x11; 32]);
        let w1 = write(
            28_800,
            name.clone(),
            None,
            RefTarget::Commit(commit),
            None,
            false,
            100,
        );
        assert_eq!(check_ref_write(28_800, None, &w1), RefOutcome::Written);

        let f = fence_write(28_800, name, w1.new.clone(), 200);
        assert_eq!(f.new.epoch, w1.new.epoch + 1);
        assert_eq!(
            check_ref_write(28_800, Some(&w1.new), &f),
            RefOutcome::Written
        );
    }

    #[test]
    fn fork_reads_source_and_target_and_gateway_strips_index_and_log() {
        let Ok(source) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let Ok(new) = RefName::parse("heads/feature") else {
            panic!("ref");
        };
        let mut world = World::empty();
        world.refs.insert(source.clone(), "c1".to_owned());

        let Ok(effects) = procedure(&world, Command::Fork { new, source }) else {
            panic!("fork should succeed");
        };
        assert_eq!(effects.len(), 4);
        assert!(matches!(effects[0], Effect::ReadRef { .. }));
        assert!(matches!(effects[1], Effect::ReadRef { .. }));
        assert!(matches!(effects[2], Effect::SwapRef { .. }));
        assert!(matches!(effects[3], Effect::WriteLog { .. }));

        let gw = for_transport(Transport::Gateway, effects);
        assert_eq!(gw.len(), 3);
        assert!(!gw.iter().any(Effect::is_log));
    }
}
