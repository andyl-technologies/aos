import Hub.Publish.Authority
import Hub.Publish.Manifest
import Hub.Publish.Liveness
import Hub.Publish.Index
import Hub.Publish.Channel
import Hub.Publish.Release
import Hub.Publish.Staged

/-!
# One registry

`Hub.Publish.Authority`, `Manifest`, `Publication`, `Index`, `Channel`,
`Release`, and `Staged` each specify one row of a registry and stand in for
the others with environment events: the index is told that "a publication
begins", the release chain that "a publication commits", the staged release
that "the publication's pointers are being written". This module removes the
stand-ins. It puts the seven rows in one state and makes each environment
event happen in the same transaction as the step it stood for, so that the
properties the Hub promises about a registry are theorems about one machine
(`Hub.Publish.RegistryInvariant`).

## State

One registry: its publications, pointer slot, watermarks, and stores
(`pub`); its surface write authority (`auth`); one manifest session per
publication (`manifest`); its index row (`index`); one channel (`channel`);
its release chain (`release`); one staged release and the publication of its
current revision (`stage`, `stagePub`); and the publications that hold a
write ticket at the authority (`live`).

## Joins

A composite step is one transaction. `effect` names what it does to a
publication, and each `...Part` function lists the steps of each row that
commit with it. The step is allowed when every listed step is allowed in its
own row and the join condition `Joined` holds.

| Transaction | Publication | Authority | Index | Release chain | Staged release |
| --- | --- | --- | --- | --- | --- |
| create a publication | `create` | `openTicket` at the effective writer | | | (`edit`, for a stage revision) |
| open the pointer phase | `openPointers` | | `publicationBegins` | | (`freeze`, `writePointers`, for a stage) |
| commit | `commit` | `closeTicket` | `publicationEnds true` | `commitPublication` | `commit`, if the stage's |
| abort, expire | `abort`, `expire` | | | `failPublication` | `failPublication`, if the stage's |
| release the slot | `release` | | `publicationEnds false` | | |
| retire a failure | `retire` | `closeTicket` | | | |
| ledger advance | | | | `advance` | (channel `advance`) |

The join conditions:

* **A publication is a write in flight.** It is created only at a registry
  whose authority has an effective writer, that writer is one of the
  publication's required placements, and the publication holds a ticket on
  the authority row from `create` until it commits or its failure is retired.
  The authority's own rule then refuses any change of writer while a ticket
  is open. A ticket that belongs to a publication cannot be closed by anything
  else (`authorityJoin`).
* **A manifest session belongs to a `preparing` publication.** Chunks are
  admitted and the session is sealed only while its publication is
  `preparing`; the seal freezes the publication's own required placement
  set; and the pointer phase opens only for a sealed session. A session is
  dropped only when its publication is neither `preparing` nor writing
  pointers.
* **The index waits for the pointer slot.** `busy` on the index row is the
  slot: it is set in the transaction that takes the slot and cleared in the
  one that frees it. An index builder can therefore install only while no
  publication is writing pointers. A builder cannot produce the
  publication-begin and publication-end steps itself.
* **A channel is told only what a fresh index attests.** `attest` requires
  the index row to be `fresh`. A ledger advance is one transaction with the
  channel's `advance`, so the release chain cannot move a channel without the
  floor and attestation checks.
* **The release chain learns a publication's fate in the transaction that
  decides it.** There is no separate "publication committed" step.
* **Freezing a stage takes the pointer slot.** `stageFreeze` is the stage's
  `freeze` and `writePointers` and the publication's `openPointers` in one
  transaction. A stage that is `releasing` therefore always has a publication
  that holds the slot, against the current head, with every object in place:
  nothing else can commit before it, so finalization can always finish. If
  freeze and the pointer phase were two transactions, another publication
  could commit between them; the frozen stage's publication would have a
  stale parent, could never open its pointer phase, and (being frozen) could
  never be failed (`frozen_before_slot_strands_stage` in
  `Hub.Publish.RegistryCounterexample`). A
  publication bound to a stage opens its pointer phase only through
  `stageFreeze`, and a `releasing` stage's publication cannot be aborted or
  expired (the stage's `failPublication` needs a draft).
* **A stage's binding ends with the draft.** Discarding or pruning a stage
  unbinds its publication, which is then an ordinary publication and is
  failed at its deadline.

## What backs each guard

Every guard is a guard of one of the seven rows, backed as that row's module
says, evaluated in one transaction. The join conditions add reads of other
rows in the same transaction; each is backed by a row that transaction also
writes or locks:

* the effective writer: the authority row, whose `writes_in_flight` counter
  the same transaction increments;
* the publication's state and required set, for a manifest step: the
  publication row, locked by the session's compare-and-swap (the session's
  epoch counter lives on it);
* the sealed session, for the pointer phase: the publication row's own
  session columns, in the row the transaction swaps to `writing_pointers`;
* the index row's `fresh` state, for an attestation: the index row's
  generation, compared in the statement that writes the channel's attested
  set;
* the stage binding: the stage row, swapped in the same transaction.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every join condition is backed.
-/

namespace Hub.Publish.Registry

open Hub.Sql

/-! ## State -/

/-- The time constants of the rows that have any. -/
structure Timing where
  /-- The publication deadlines. -/
  publication : Publication.Timing
  /-- The manifest session lease. -/
  manifest : Manifest.Timing
  /-- The stage retention. -/
  staged : Staged.Timing
  deriving DecidableEq, Repr

/-- The Hub's constants. -/
def Timing.standard : Timing := ⟨.standard, .standard, .standard⟩

/-- One registry. -/
structure State where
  /-- Publications, the pointer slot, watermarks, and the stores. -/
  pub : Publication.State
  /-- The surface write authority row and the store floors. -/
  auth : Authority.State
  /-- The manifest session of each publication. -/
  manifest : Nat → Manifest.State
  /-- The index row. -/
  index : Index.State
  /-- One channel. -/
  channel : Channel.State
  /-- The release chain. -/
  release : Release.State
  /-- One staged release. -/
  stage : Staged.State
  /-- The publication of the stage's current revision, while the stage is
  bound to one. -/
  stagePub : Option Nat
  /-- The publications that hold a write ticket on the authority row. An
  implementation stores the count (`writes_in_flight`); the list lets the
  theorems say whose tickets they are. -/
  live : List Nat

/-- A new registry: no publication, an authority row whose first writer is
requested and not yet confirmed, an empty index, an unlisted channel, an
empty release chain, and a new draft stage bound to no publication. -/
def State.initial (placements : List Nat) (writer : Authority.Writer) : State :=
  { pub := .initial placements, auth := .initial placements writer,
    manifest := fun _ => .initial, index := .initial, channel := .initial,
    release := .initial, stage := .initial, stagePub := none, live := [] }

/-- One transaction against the registry. -/
inductive Event where
  /-- A step of the write authority row, a store floor, or a write ticket
  that does not belong to a publication. -/
  | authority (e : Authority.Event)
  /-- A step of one publication's manifest session. -/
  | manifest (id : Nat) (e : Manifest.Event)
  /-- A step of a publication, with whatever commits with it. -/
  | publication (e : Publication.Event)
  /-- A step of an index builder. -/
  | index (e : Index.Event)
  /-- The fresh index attests a release for the channel. -/
  | attest (release : Nat)
  /-- The indexer moves the channel, projecting signed registry content. -/
  | advance (expected target : Nat)
  /-- The registry no longer lists the channel. -/
  | deactivate (expected : Nat)
  /-- The release chain advances the channel: the ledger row and the channel
  row in one transaction. -/
  | ledgerAdvance (prior bundle expected target : Nat)
  /-- A step of the release chain that involves no publication's fate. -/
  | release (e : Release.Event)
  /-- A new revision of the draft stage, with a new publication. -/
  | stageEdit (id : Nat) (required : List Nat) (now : Nat)
  /-- Finalization starts: the stage is frozen and its publication takes the
  pointer slot. -/
  | stageFreeze (now : Nat)
  /-- A step of the stage that involves no publication. -/
  | staged (e : Staged.Event)
  deriving DecidableEq, Repr

/-! ## What a transaction does to a publication -/

/-- What a transaction does to a publication, as far as the other rows need
to know. -/
inductive Effect where
  /-- It creates the publication with this required set. -/
  | created (id : Nat) (required : List Nat)
  /-- It opens the publication's pointer phase. -/
  | opened (id : Nat)
  /-- It makes the publication the head. -/
  | committed (id : Nat)
  /-- It fails the publication. -/
  | failed (id : Nat)
  /-- It frees the slot of the failed publication. -/
  | released (id : Nat)
  /-- It retires the failed publication. -/
  | retired (id : Nat)
  /-- None of these. -/
  | none
  deriving DecidableEq, Repr

/-- What a publication step does to its publication. A commit of the
publication that already is the head is a replay and does nothing. -/
def pubEffect (s : State) : Publication.Event → Effect
  | .create id _ required _ => .created id required
  | .openPointers id _ => .opened id
  | .commit id _ => if s.pub.head = some id then .none else .committed id
  | .abort id _ => .failed id
  | .expire id _ => .failed id
  | .release id => .released id
  | .retire id => .retired id
  | _ => .none

/-- What a transaction does to a publication. -/
def effect (s : State) : Event → Effect
  | .publication e => pubEffect s e
  | .stageEdit id required _ => .created id required
  | .stageFreeze _ =>
    match s.stagePub with
    | some id => .opened id
    | none => .none
  | _ => .none

/-! ## The steps of each row that commit with a transaction -/

/-- The publication steps of a transaction. -/
def pubPart (s : State) : Event → List Publication.Event
  | .publication e => [e]
  | .stageEdit id required now => [.create id s.pub.head required now]
  | .stageFreeze now =>
    match s.stagePub with
    | some id => [.openPointers id now]
    | none => []
  | _ => []

/-- The authority steps of a transaction: its own, or the ticket a
publication opens when created and closes when it commits or is retired. -/
def authPart (s : State) (e : Event) : List Authority.Event :=
  match e with
  | .authority a => [a]
  | _ =>
    match effect s e with
    | .created _ _ =>
      match Authority.effective s.auth with
      | some w => [.openTicket w]
      | none => []
    | .committed _ => [.closeTicket]
    | .retired _ => [.closeTicket]
    | _ => []

/-- The index steps of a transaction: a builder's, or the busy flag following
the pointer slot. -/
def indexPart (s : State) (e : Event) : List Index.Event :=
  match e with
  | .index i => [i]
  | _ =>
    match effect s e with
    | .opened _ => [.publicationBegins]
    | .committed _ => [.publicationEnds true]
    | .released _ => [.publicationEnds false]
    | _ => []

/-- The channel steps of a transaction. -/
def channelPart : Event → List Channel.Event
  | .attest r => [.attest r]
  | .advance expected target => [.advance .projection expected target]
  | .deactivate expected => [.deactivate expected]
  | .ledgerAdvance _ _ expected target => [.advance .ledger expected target]
  | _ => []

/-- The release chain steps of a transaction: its own, a ledger advance, or a
publication's fate. -/
def releasePart (s : State) (e : Event) : List Release.Event :=
  match e with
  | .release r => [r]
  | .ledgerAdvance prior bundle _ _ => [.advance prior bundle]
  | _ =>
    match effect s e with
    | .committed id => [.commitPublication id]
    | .failed id => [.failPublication id]
    | _ => []

/-- The stage steps of a transaction: its own, a revision, the freeze with
its pointer phase, or the fate of the publication the stage is bound to. -/
def stagedPart (s : State) (e : Event) : List Staged.Event :=
  match e with
  | .staged x => [x]
  | .stageEdit _ _ now => [.edit now]
  | .stageFreeze now => [.freeze now, .writePointers]
  | _ =>
    match effect s e with
    | .committed id => if s.stagePub = some id then [.commit] else []
    | .failed id => if s.stagePub = some id then [.failPublication] else []
    | _ => []

/-! ## Join conditions -/

/-- Whether a publication's manifest session is sealed. -/
def sealed (m : Manifest.State) : Prop :=
  ∃ x, m.session = some x ∧ x.phase = .sealed

/-- Whether a session is sealed is decided by looking at it. -/
instance (m : Manifest.State) : Decidable (sealed m) :=
  match h : m.session with
  | none => isFalse (by simp [sealed, h])
  | some x =>
    if hp : x.phase = .sealed then isTrue ⟨x, h, hp⟩
    else isFalse (by rintro ⟨y, hy, hs⟩; rw [h] at hy; cases hy; exact hp hs)

/-- Whether the registry's effective writer is one of the placements a new
publication requires. -/
def writerRequired (s : State) (required : List Nat) : Prop :=
  match Authority.effective s.auth with
  | some w => w ∈ required
  | none => False

/-- Whether the writer is required is decided by evaluating it. -/
instance (s : State) (required : List Nat) : Decidable (writerRequired s required) := by
  unfold writerRequired; split <;> infer_instance

/-- An authority step outside a publication may close a ticket only if some
open ticket is not a publication's. -/
def authorityJoin (s : State) : Authority.Event → Prop
  | .closeTicket => s.live.length < s.auth.inflight
  | _ => True

/-- The condition is decided by evaluating it. -/
instance (s : State) (e : Authority.Event) : Decidable (authorityJoin s e) := by
  cases e <;> unfold authorityJoin <;> infer_instance

/-- A manifest step needs its publication `preparing`; a seal freezes the
publication's own required set; a drop needs the publication to be neither
`preparing` nor writing pointers. -/
def manifestJoin (s : State) (id : Nat) : Manifest.Event → Prop
  | .drop =>
    s.pub.phase id ≠ some .preparing ∧ s.pub.phase id ≠ some .writingPointers
  | .seal _ required =>
    s.pub.phase id = some .preparing ∧ required = (s.pub.pubs id).required
  | _ => s.pub.phase id = some .preparing

/-- The condition is decided by evaluating it. -/
instance (s : State) (id : Nat) (e : Manifest.Event) : Decidable (manifestJoin s id e) := by
  cases e <;> unfold manifestJoin <;> infer_instance

/-- A publication is created under an effective writer it requires. A
publication bound to the stage opens its pointer phase only through the
freeze, and any publication opens it only for a sealed manifest session. -/
def publicationJoin (s : State) : Publication.Event → Prop
  | .create _ _ required _ => writerRequired s required
  | .openPointers id _ => s.stagePub ≠ some id ∧ sealed (s.manifest id)
  | _ => True

/-- The condition is decided by evaluating it. -/
instance (s : State) (e : Publication.Event) : Decidable (publicationJoin s e) := by
  cases e <;> unfold publicationJoin <;> infer_instance

/-- A builder cannot move the busy flag: only the pointer slot does. -/
def indexJoin : Index.Event → Prop
  | .publicationBegins => False
  | .publicationEnds _ => False
  | _ => True

/-- The condition is decided by evaluating it. -/
instance (e : Index.Event) : Decidable (indexJoin e) := by
  cases e <;> unfold indexJoin <;> infer_instance

/-- The release chain cannot decide a publication's fate or move the channel
ledger outside the transactions that do so. -/
def releaseJoin : Release.Event → Prop
  | .commitPublication _ => False
  | .failPublication _ => False
  | .advance _ _ => False
  | _ => True

/-- The condition is decided by evaluating it. -/
instance (e : Release.Event) : Decidable (releaseJoin e) := by
  cases e <;> unfold releaseJoin <;> infer_instance

/-- A stage step outside a publication transaction is a discard, a
completion, a prune, or the index picking the release up, which needs a
fresh index. Everything else a stage does commits with a publication. -/
def stagedJoin (s : State) : Staged.Event → Prop
  | .discard _ => True
  | .complete _ => True
  | .prune _ => True
  | .index => s.stagePub.isSome = true ∧ s.index.status = .fresh
  | _ => False

/-- The condition is decided by evaluating it. -/
instance (s : State) (e : Staged.Event) : Decidable (stagedJoin s e) := by
  cases e <;> unfold stagedJoin <;> infer_instance

/-- A stage is frozen only while bound to a publication whose manifest
session is sealed. -/
def freezeJoin (s : State) : Prop :=
  match s.stagePub with
  | some id => sealed (s.manifest id)
  | none => False

/-- The condition is decided by evaluating it. -/
instance (s : State) : Decidable (freezeJoin s) := by
  unfold freezeJoin; split <;> infer_instance

/-- The join condition of a transaction, and the guard of its manifest
step. -/
def Joined (s : State) : Event → Prop
  | .authority a => authorityJoin s a
  | .manifest id m => manifestJoin s id m ∧ Manifest.Allowed (s.manifest id) m
  | .publication e => publicationJoin s e
  | .index i => indexJoin i
  | .attest _ => s.index.status = .fresh
  | .release r => releaseJoin r
  | .stageEdit _ required _ => writerRequired s required
  | .stageFreeze _ => freezeJoin s
  | .staged x => stagedJoin s x
  | _ => True

/-- The join condition is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (Joined s e) := by
  cases e <;> unfold Joined <;> infer_instance

/-! ## Guards and effects -/

/-- When a transaction may commit: its join condition holds and every step it
contains is allowed in its own row, in order. -/
def Allowed (tm : Timing) (s : State) (e : Event) : Prop :=
  Joined s e ∧
    accepted Publication.Allowed (Publication.apply tm.publication) s.pub (pubPart s e) = true ∧
    accepted Authority.Allowed Authority.apply s.auth (authPart s e) = true ∧
    accepted Index.Allowed Index.apply s.index (indexPart s e) = true ∧
    accepted Channel.Allowed Channel.apply s.channel (channelPart e) = true ∧
    accepted Release.Allowed Release.apply s.release (releasePart s e) = true ∧
    accepted (Staged.Allowed tm.staged) Staged.apply s.stage (stagedPart s e) = true

/-- Whether a transaction may commit is decided by evaluating its guard. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  unfold Allowed; infer_instance

/-- The stage's binding after a transaction: a revision binds its new
publication; a discard or a prune unbinds. -/
def bind (s : State) : Event → Option Nat
  | .stageEdit id _ _ => some id
  | .staged (.discard _) => none
  | .staged (.prune _) => none
  | _ => s.stagePub

/-- The ticket holders after a transaction. -/
def holders (s : State) (e : Event) : List Nat :=
  match effect s e with
  | .created id _ => id :: s.live
  | .committed id => s.live.erase id
  | .retired id => s.live.erase id
  | _ => s.live

/-- The manifest sessions after a transaction. -/
def sessions (tm : Timing) (s : State) : Event → Nat → Manifest.State
  | .manifest id m => fun j =>
    if j = id then Manifest.apply tm.manifest (s.manifest j) m else s.manifest j
  | _ => s.manifest

/-- What a transaction does: every step it contains, each in its own row. -/
def apply (tm : Timing) (s : State) (e : Event) : State :=
  { pub := run (Publication.apply tm.publication) s.pub (pubPart s e)
    auth := run Authority.apply s.auth (authPart s e)
    manifest := sessions tm s e
    index := run Index.apply s.index (indexPart s e)
    channel := run Channel.apply s.channel (channelPart e)
    release := run Release.apply s.release (releasePart s e)
    stage := run Staged.apply s.stage (stagedPart s e)
    stagePub := bind s e
    live := holders s e }

/-- One step of the registry. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-! ## Deciding steps -/

/-- Why a transaction is refused. -/
inductive Refusal where
  /-- The registry has no effective writer among the required placements. -/
  | noRequiredWriter
  /-- The ticket to close belongs to a publication. -/
  | ticketIsPublications
  /-- The manifest step's publication is not in the state the step needs, or
  the seal names a required set other than the publication's. -/
  | publicationNotOpen
  /-- The publication's manifest session is not sealed. -/
  | manifestNotSealed
  /-- The publication belongs to the stage and opens its pointer phase only
  through the freeze. -/
  | boundToStage
  /-- The step happens only inside another transaction. -/
  | notStandalone
  /-- The index row is not fresh. -/
  | indexNotFresh
  /-- The stage is bound to no publication. -/
  | stageUnbound
  /-- The publication row refuses. -/
  | publication (why : Publication.Refusal)
  /-- The authority row refuses. -/
  | authority (why : Authority.Refusal)
  /-- The manifest session refuses. -/
  | manifest (why : Manifest.Refusal)
  /-- The index row refuses. -/
  | index (why : Index.Refusal)
  /-- The channel row refuses. -/
  | channel (why : Channel.Refusal)
  /-- The release chain refuses. -/
  | release (why : Release.Refusal)
  /-- The stage row refuses. -/
  | staged (why : Staged.Refusal)
  deriving DecidableEq, Repr

/-- The first refusal met when a list of steps is taken in order in one
row. -/
def firstRefusal {σ ε ρ : Type} (check : σ → ε → Except ρ Unit) (apply : σ → ε → σ) (s : σ) :
    List ε → Option ρ
  | [] => none
  | e :: rest =>
    match check s e with
    | .ok () => firstRefusal check apply (apply s e) rest
    | .error why => some why

/-- Why a join condition fails. -/
def joinReason (s : State) : Event → Refusal
  | .authority _ => .ticketIsPublications
  | .manifest id m =>
    if manifestJoin s id m then
      match Manifest.check (s.manifest id) m with
      | .error why => .manifest why
      | .ok () => .notStandalone
    else .publicationNotOpen
  | .publication (.create _ _ _ _) => .noRequiredWriter
  | .publication (.openPointers id _) =>
    if s.stagePub = some id then .boundToStage else .manifestNotSealed
  | .attest _ => .indexNotFresh
  | .stageEdit _ _ _ => .noRequiredWriter
  | .stageFreeze _ => if s.stagePub.isSome then .manifestNotSealed else .stageUnbound
  | .staged .index => if s.stagePub.isSome then .indexNotFresh else .stageUnbound
  | _ => .notStandalone

/-- The reason a refused transaction is refused: the join condition, or the
first row that refuses one of its steps. -/
def reason (tm : Timing) (s : State) (e : Event) : Refusal :=
  if ¬ Joined s e then joinReason s e
  else
    match firstRefusal Publication.check (Publication.apply tm.publication) s.pub (pubPart s e) with
    | some why => .publication why
    | none =>
    match firstRefusal Authority.check Authority.apply s.auth (authPart s e) with
    | some why => .authority why
    | none =>
    match firstRefusal Index.check Index.apply s.index (indexPart s e) with
    | some why => .index why
    | none =>
    match firstRefusal Channel.check Channel.apply s.channel (channelPart e) with
    | some why => .channel why
    | none =>
    match firstRefusal Release.check Release.apply s.release (releasePart s e) with
    | some why => .release why
    | none =>
    match firstRefusal (Staged.check tm.staged) Staged.apply s.stage (stagedPart s e) with
    | some why => .staged why
    | none => .notStandalone

/-- Decides whether a transaction may commit, and says why not. -/
def check (tm : Timing) : State → Event → Except Refusal Unit :=
  checkWith (Allowed tm) (reason tm)

/-- The executable decision accepts exactly the allowed transactions. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e :=
  checkWith_iff

/-- Replays transactions, recording a verdict for each. A refused transaction
changes nothing. -/
def trace (tm : Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith (check tm) (apply tm)

/-! ## What backs each join condition -/

/-- Every join condition. The guards of the rows themselves are listed in
their own modules. -/
def guards : List GuardDecl :=
  [ ⟨"create", "the registry has an effective writer the publication requires",
      .compareAndSwap, "surface_write_authorities.writes_in_flight, incremented here"⟩,
    ⟨"commit, retire", "the publication holds a ticket", .compareAndSwap,
      "surface_write_authorities.writes_in_flight, decremented here"⟩,
    ⟨"closeTicket", "the ticket is not a publication's", .compareAndSwap,
      "cache_write_tickets row deleted with the decrement"⟩,
    ⟨"manifest", "the publication is preparing", .lockedRow,
      "registry_publications.state, locked by the session write"⟩,
    ⟨"seal", "the required set is the publication's", .lockedRow,
      "registry_publications.required_placements, immutable after create"⟩,
    ⟨"openPointers", "the manifest session is sealed", .compareAndSwap,
      "registry_publications.state and its session columns"⟩,
    ⟨"openPointers", "the publication is not the stage's", .lockedRow,
      "staged_releases.publication_id, locked after the publication row"⟩,
    ⟨"openPointers, commit, release", "the index busy flag follows the slot", .compareAndSwap,
      "registry_index.resource_version, written here"⟩,
    ⟨"commit, abort, expire", "the release chain's record of the publication",
      .compareAndSwap, "registry_publications.state"⟩,
    ⟨"attest", "the index is fresh", .compareAndSwap, "registry_index.generation"⟩,
    ⟨"ledgerAdvance", "the channel floor and attestation", .compareAndSwap,
      "channels.resource_version, written with the ledger row"⟩,
    ⟨"stageFreeze", "the stage is a draft bound to the publication", .compareAndSwap,
      "staged_releases.state"⟩,
    ⟨"commit, abort, expire", "the stage bound to the publication", .compareAndSwap,
      "staged_releases.state"⟩,
    ⟨"stage index", "the index is fresh", .compareAndSwap, "registry_index.generation"⟩ ]

/-- Every join condition is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.Registry
