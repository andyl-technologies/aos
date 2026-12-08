import Hub.Lifecycle.Versions
import Hub.Publish.Rollout
import Hub.Publish.RegistryRestore

/-!
# Row formats of a registry across a rolling deploy

`Hub.Publish.Rollout` gives the publication row a format version and says
which replica may act on it while two releases run side by side. A registry
has seven more rows with stored shapes of their own: the write authority
row, the manifest session, the index row, the channel row, the release
chain, the staged release, and the mirror import row. This module gives every
row a format version and states one rule for all of them, over the registry
of `Hub.Publish.Registry` and the import row of `Hub.Publish.Mirror`, with the
readers and the rollout rules of `Hub.Lifecycle.Versions`.

The model is one machine with the row kind as a parameter (`Kind`), not
eight copies. Each kind has its own set of formats and its own releases
(`rel : Kind → Releases`); a kind is the *family* of the reader of
`Hub.Lifecycle.Versions`.

## Rows

* A **publication** and its **manifest session** are rows per publication.
  Each is written once, when the publication is created, under a format the
  creating replica chooses. It is never rewritten. It stops mattering when
  the publication is over.
* The **authority, index, channel, release chain, stage, and import** rows
  are one row per registry (`Kind.keyed = false`). Such a row lives as long
  as the registry does, so its format changes only by an explicit
  **migration**: one transaction that rewrites the row under a format every
  registered release reads.

## The rules

1. **A replica takes a transaction only if its release reads every row the
   transaction touches** (`rows`). A commit touches the publication, the
   authority row, the index row, the release chain, and the stage; a replica
   that cannot read one of them does not commit. What a store or the
   environment does touches no row.
2. **A row is written only under a format every registered release reads**:
   the publication and session formats at `create`, a registry row's format
   at `migrate`.
3. **A release registers only if it reads every format in use**, of every
   kind, and is within one release of every registered one. Registration,
   `create`, and `migrate` compare and update one guard row, so each sees the
   others.
4. **A format stops being in use** only when no row has it: no unfinished
   publication for a publication or session format, and the registry row
   itself for the others.
5. **A refused transaction changes nothing.**

Per kind, the registered releases and the formats in use are a state of the
rollout machine of `Hub.Lifecycle.Versions`, with joining, leaving, the first
use of a format, and its retirement as that machine's `join`, `leave`,
`issue`, and `expire` (`roll`).

## What backs each guard

`guards` lists them. The format of a row is a column of the row, compared in
the statement that swaps the row. The registered releases and the formats in
use are the registry's rollout guard row.

## Theorems

* `Formats.mem_accepts`, `Formats.unknown_version_unread`,
  `Formats.accepted_under_own_schema`: what it means for a release to accept
  a format of a kind.
* `Kind.mem_all`: `Kind.all` lists every kind.
* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.

The invariant and its consequences are in
`Hub.Publish.RegistryRolloutInvariant`.
-/

namespace Hub.Publish.RegistryRollout

open Hub.Sql
open Hub.Lifecycle.Versions (Releases Schema Reading Message parse)
open Hub.Publish.RegistryRestore (Timing environmental mirrorEnvironmental created)

/-! ## Kinds, formats, and releases -/

/-- The kinds of row a registry stores. -/
inductive Kind where
  /-- A publication row. -/
  | publication
  /-- A publication's manifest session. -/
  | manifest
  /-- The write authority row. -/
  | authority
  /-- The index row. -/
  | index
  /-- The channel row. -/
  | channel
  /-- The release chain. -/
  | release
  /-- The staged release. -/
  | stage
  /-- The mirror import row and its scheduler lease. -/
  | mirror
  deriving DecidableEq, Repr

/-- Whether there is one row of the kind per publication, rather than one
per registry. -/
def Kind.keyed : Kind → Bool
  | .publication | .manifest => true
  | _ => false

/-- Every kind. -/
def Kind.all : List Kind :=
  [.publication, .manifest, .authority, .index, .channel, .release, .stage, .mirror]

/-- `Kind.all` lists every kind. -/
theorem Kind.mem_all (k : Kind) : k ∈ Kind.all := by
  cases k <;> simp [Kind.all]

/-- The encodings of every kind of row. Members are named by numbers. -/
structure Formats where
  /-- The closed schema each release has for each format version of a kind
  it can read. -/
  schemas : Kind → Nat → Nat → Option (Schema Nat)
  /-- The members a writer of a format version of a kind writes. -/
  written : Kind → Nat → List Nat
  /-- Every format version of a kind that was ever defined. -/
  known : Kind → List Nat

/-- What a release's reader does with a row of a kind written under a
version. The kind is the reader's family. -/
def Formats.reading (f : Formats) (kind : Kind) (release version : Nat) : Reading Nat :=
  parse (fun k => f.schemas k release) ⟨kind, version, f.written kind version⟩

/-- The versions of a kind each release accepts: those it reads. -/
def Formats.releases (f : Formats) (kind : Kind) : Releases :=
  { accepts := fun release =>
      (f.known kind).filter fun version =>
        decide (f.reading kind release version = .accepted version) }

/-- A release accepts a version of a kind exactly when the version is
defined and the release's reader accepts a row written under it. -/
theorem Formats.mem_accepts {f : Formats} {kind : Kind} {release version : Nat} :
    version ∈ (f.releases kind).accepts release ↔
      version ∈ f.known kind ∧ f.reading kind release version = .accepted version := by
  simp [Formats.releases]

/-- A release that has no schema for a version of a kind does not accept
it. -/
theorem Formats.unknown_version_unread {f : Formats} {kind : Kind} {release version : Nat}
    (unknown : f.schemas kind release version = none) :
    version ∉ (f.releases kind).accepts release := by
  intro member
  have read := (Formats.mem_accepts.mp member).2
  simp [Formats.reading, parse, unknown] at read

/-- A release that accepts a version of a kind has that version's schema,
knows every member a writer of the version writes, and finds every member it
requires. -/
theorem Formats.accepted_under_own_schema {f : Formats} {kind : Kind} {release version : Nat}
    (member : version ∈ (f.releases kind).accepts release) :
    ∃ schema, f.schemas kind release version = some schema ∧
      (∀ name ∈ f.written kind version, name ∈ schema.required ∨ name ∈ schema.permitted) ∧
      ∀ name ∈ schema.required, name ∈ f.written kind version :=
  (Hub.Lifecycle.Versions.parse_accepted (Formats.mem_accepts.mp member).2).2

/-! ## State -/

/-- A transaction of the registry or a step of its import. -/
inductive Base where
  /-- A transaction against the registry. -/
  | reg (e : Registry.Event)
  /-- A step of the mirror import. -/
  | mirror (e : Mirror.Event)
  deriving DecidableEq, Repr

/-- One registry, its import, the format of every row, and the rollout. -/
structure State where
  /-- The registry. -/
  reg : Registry.State
  /-- The import row. -/
  mirror : Mirror.State
  /-- `format_version` of each row: by kind, and by publication for the kinds
  that have a row per publication. A registry row has key zero. -/
  format : Kind → Nat → Nat
  /-- Every publication ever created, newest first. -/
  opened : List Nat
  /-- The release of each registered replica, one entry per replica. -/
  registered : List Nat
  /-- The formats of each kind counted as in use. -/
  inuse : Kind → List Nat

/-- The rollout of one kind, as a state of `Hub.Lifecycle.Versions`: the
registered releases, and the kind's formats in use as its plans in flight. -/
def roll (s : State) (kind : Kind) : Hub.Lifecycle.Versions.State :=
  { registered := s.registered, inflight := s.inuse kind, delivered := [] }

/-- One step of one actor. -/
inductive Event where
  /-- A replica of this release registers and starts. -/
  | join (release : Nat)
  /-- A replica of this release stops. -/
  | leave (release : Nat)
  /-- A replica takes a transaction that creates a publication, writing the
  publication row and its manifest session under format versions. -/
  | create (release : Nat) (e : Registry.Event) (publication manifest : Nat)
  /-- A replica takes any other transaction, or a store or the environment
  does something. -/
  | act (release : Nat) (e : Base)
  /-- A replica rewrites a registry row under another format version. -/
  | migrate (release : Nat) (kind : Kind) (version : Nat)
  /-- The registry stops counting a format as in use. -/
  | retireFormat (kind : Kind) (version : Nat)
  deriving DecidableEq, Repr

/-! ## The rows a transaction touches -/

/-- The rows a publication step touches, with the rows of whatever commits
with it. -/
def pubRows (r : Registry.State) (pe : Publication.Event) : List (Kind × Nat) :=
  match Registry.pubEffect r pe with
  | .created _ _ => [(.authority, 0)]
  | .opened id => [(.publication, id), (.manifest, id), (.index, 0), (.stage, 0)]
  | .committed id =>
    [(.publication, id), (.authority, 0), (.index, 0), (.release, 0), (.stage, 0)]
  | .failed id => [(.publication, id), (.release, 0), (.stage, 0)]
  | .released id => [(.publication, id), (.index, 0)]
  | .retired id => [(.publication, id), (.authority, 0)]
  | .none =>
    match Rollout.subject pe with
    | some id => [(.publication, id)]
    | none => []

/-- The rows a registry transaction reads or writes, other than the rows it
creates. -/
def rows (r : Registry.State) : Registry.Event → List (Kind × Nat)
  | .authority _ => [(.authority, 0)]
  | .manifest id _ => [(.manifest, id), (.publication, id)]
  | .publication pe => pubRows r pe
  | .index _ => [(.index, 0)]
  | .attest _ => [(.index, 0), (.channel, 0)]
  | .advance _ _ => [(.channel, 0)]
  | .deactivate _ => [(.channel, 0)]
  | .ledgerAdvance _ _ _ _ => [(.release, 0), (.channel, 0)]
  | .release _ => [(.release, 0)]
  | .stageEdit _ _ _ => [(.stage, 0), (.authority, 0)]
  | .stageFreeze _ =>
    match r.stagePub with
    | some id => [(.stage, 0), (.publication, id), (.manifest, id), (.index, 0)]
    | none => [(.stage, 0)]
  | .staged x => if x = .index then [(.stage, 0), (.index, 0)] else [(.stage, 0)]

/-- Whether an event is something a store or the environment does, which no
replica decides. -/
def fate : Base → Bool
  | .reg e => environmental e
  | .mirror e => mirrorEnvironmental e

/-- The rows an event touches. What a store or the environment does touches
none. -/
def touched (s : State) (b : Base) : List (Kind × Nat) :=
  if fate b = true then []
  else
    match b with
    | .reg e => rows s.reg e
    | .mirror _ => [(.mirror, 0)]

/-- The publication an event creates, if it creates one. -/
def creates : Base → Option Nat
  | .reg e => created e
  | .mirror _ => none

/-- Whether a release accepts the format of every row an event touches. -/
def readable (rel : Kind → Releases) (s : State) (release : Nat) (b : Base) : Prop :=
  ∀ row ∈ touched s b, s.format row.1 row.2 ∈ (rel row.1).accepts release

/-- Readability is decided by looking each format up. -/
instance (rel : Kind → Releases) (s : State) (release : Nat) (b : Base) :
    Decidable (readable rel s release b) := by
  unfold readable; infer_instance

/-- When the underlying transaction or step may happen. -/
def baseAllowed (tm : Timing) (s : State) : Base → Prop
  | .reg e => Registry.Allowed tm.registry s.reg e
  | .mirror e => Mirror.Allowed s.mirror e

/-- Whether the underlying step may happen is decided by evaluating it. -/
instance (tm : Timing) (s : State) (b : Base) : Decidable (baseAllowed tm s b) := by
  cases b <;> unfold baseAllowed <;> infer_instance

/-- Whether no row of a kind still has a format: no unfinished publication
for a kind with a row per publication, the registry row otherwise. -/
def unused (s : State) (kind : Kind) (version : Nat) : Prop :=
  if kind.keyed = true then
    ∀ id ∈ s.opened, Rollout.unfinished s.reg.pub id → s.format kind id ≠ version
  else s.format kind 0 ≠ version

/-- Whether a format is unused is decided by checking each row. -/
instance (s : State) (kind : Kind) (version : Nat) : Decidable (unused s kind version) := by
  unfold unused; infer_instance

/-- When a step may happen. -/
def Allowed (rel : Kind → Releases) (tm : Timing) (s : State) : Event → Prop
  | .join n =>
    (∀ m ∈ s.registered, m ≤ n + 1 ∧ n ≤ m + 1) ∧
      ∀ kind ∈ Kind.all, ∀ v ∈ s.inuse kind, v ∈ (rel kind).accepts n
  | .leave n => n ∈ s.registered
  | .create release e pv mv =>
    release ∈ s.registered ∧ (created e).isSome = true ∧
      (∀ m ∈ s.registered, pv ∈ (rel .publication).accepts m ∧ mv ∈ (rel .manifest).accepts m) ∧
      readable rel s release (.reg e) ∧ Registry.Allowed tm.registry s.reg e
  | .act release b =>
    creates b = none ∧ (release ∈ s.registered ∨ fate b = true) ∧ readable rel s release b ∧
      baseAllowed tm s b
  | .migrate release kind version =>
    release ∈ s.registered ∧ kind.keyed = false ∧
      (∀ m ∈ s.registered, version ∈ (rel kind).accepts m) ∧
      s.format kind 0 ∈ (rel kind).accepts release
  | .retireFormat kind version => version ∈ s.inuse kind ∧ unused s kind version

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (rel : Kind → Releases) (tm : Timing) (s : State) (e : Event) :
    Decidable (Allowed rel tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-! ## Effects -/

/-- A format counted as in use, once. -/
def count (version : Nat) (l : List Nat) : List Nat :=
  if version ∈ l then l else version :: l

/-- The formats in use with one more of a kind. -/
def use (inuse : Kind → List Nat) (kind : Kind) (version : Nat) : Kind → List Nat :=
  fun k => if k = kind then count version (inuse k) else inuse k

/-- The underlying transaction or step. -/
def baseApply (tm : Timing) (s : State) : Base → State
  | .reg e => { s with reg := Registry.apply tm.registry s.reg e }
  | .mirror e => { s with mirror := Mirror.apply tm.mirror s.mirror e }

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .join n => { s with registered := n :: s.registered }
  | .leave n => { s with registered := s.registered.erase n }
  | .create _ e pv mv =>
    match created e with
    | some id =>
      { s with
        reg := Registry.apply tm.registry s.reg e
        format := fun kind key =>
          if kind = .publication ∧ key = id then pv
          else if kind = .manifest ∧ key = id then mv
          else s.format kind key
        opened := id :: s.opened
        inuse := use (use s.inuse .publication pv) .manifest mv }
    | none => s
  | .act _ b => baseApply tm s b
  | .migrate _ kind version =>
    { s with
      format := fun k key => if k = kind ∧ key = 0 then version else s.format k key
      inuse := use s.inuse kind version }
  | .retireFormat kind version =>
    { s with inuse := fun k => if k = kind then (s.inuse k).erase version else s.inuse k }

/-- One step of the system. -/
def Step (rel : Kind → Releases) (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed rel tm s e ∧ t = apply tm s e

/-- A new registry with no replica: every registry row has format zero, which
is in use. -/
def State.initial (placements : List Nat) (writer : Authority.Writer) : State :=
  { reg := Registry.State.initial placements writer, mirror := Mirror.State.initial,
    format := fun _ _ => 0, opened := [], registered := [],
    inuse := fun kind => if kind.keyed = true then [] else [0] }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The rollout rules of `Hub.Lifecycle.Versions` refuse the step. -/
  | rollout (why : Hub.Lifecycle.Versions.Refusal)
  /-- No replica of the release is registered. -/
  | notRegistered
  /-- Some registered release does not accept the format version. -/
  | notCommon
  /-- The replica's release does not accept the format of a row of this kind
  that the transaction touches. -/
  | unknownFormat (kind : Kind)
  /-- A transaction that creates a publication carries format versions. -/
  | createNeedsFormat
  /-- The transaction creates no publication. -/
  | createsNothing
  /-- The kind has a row per publication, which is never rewritten. -/
  | rowNeverRewritten
  /-- The format is not counted as in use. -/
  | noSuchFormat
  /-- A row still has the format. -/
  | formatInUse
  /-- The registry refuses the transaction. -/
  | registry (why : Registry.Refusal)
  /-- The import row refuses the step. -/
  | mirror (why : Mirror.Refusal)
  deriving DecidableEq, Repr

/-- The kind of the first row an event touches that a release cannot
read. -/
def unreadKind (rel : Kind → Releases) (s : State) (release : Nat) (b : Base) : Kind :=
  match (touched s b).find? fun row => decide (s.format row.1 row.2 ∉ (rel row.1).accepts release)
  with
  | some row => row.1
  | none => .publication

/-- Why the underlying transaction or step is refused. -/
def baseReason (tm : Timing) (s : State) : Base → Refusal
  | .reg e => .registry (Registry.reason tm.registry s.reg e)
  | .mirror e => .mirror (Mirror.reason s.mirror e)

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (rel : Kind → Releases) (tm : Timing) (s : State) : Event → Refusal
  | .join n =>
    if ¬ ∀ m ∈ s.registered, m ≤ n + 1 ∧ n ≤ m + 1 then .rollout .outsideWindow
    else .rollout .planInFlight
  | .leave _ => .rollout .notRegistered
  | .create release e _ _ =>
    if release ∉ s.registered then .notRegistered
    else if (created e).isSome = false then .createsNothing
    else if ¬ readable rel s release (.reg e) then .unknownFormat (unreadKind rel s release (.reg e))
    else if ¬ Registry.Allowed tm.registry s.reg e then
      .registry (Registry.reason tm.registry s.reg e)
    else .notCommon
  | .act release b =>
    if creates b ≠ none then .createNeedsFormat
    else if ¬ (release ∈ s.registered ∨ fate b = true) then .notRegistered
    else if ¬ readable rel s release b then .unknownFormat (unreadKind rel s release b)
    else baseReason tm s b
  | .migrate release kind _ =>
    if release ∉ s.registered then .notRegistered
    else if kind.keyed = true then .rowNeverRewritten
    else if s.format kind 0 ∉ (rel kind).accepts release then .unknownFormat kind
    else .notCommon
  | .retireFormat kind version =>
    if version ∉ s.inuse kind then .noSuchFormat else .formatInUse

/-- Decides whether a step is allowed, and says why not. -/
def check (rel : Kind → Releases) (tm : Timing) : State → Event → Except Refusal Unit :=
  checkWith (Allowed rel tm) (reason rel tm)

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {rel : Kind → Releases} {tm : Timing} {s : State} {e : Event} :
    check rel tm s e = .ok () ↔ Allowed rel tm s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (rel : Kind → Releases) (tm : Timing) :
    State → List Event → List (Except Refusal Unit) × State :=
  traceWith (check rel tm) (apply tm)

/-! ## What backs each guard -/

/-- Every guard this layer adds to a transaction. -/
def guards : List GuardDecl :=
  [ ⟨"join", "the release is within one release of every registered one", .compareAndSwap,
      "registry rollout guard row"⟩,
    ⟨"join", "the release accepts every format in use, of every kind", .compareAndSwap,
      "registry rollout guard row, which create, migrate, and retireFormat update"⟩,
    ⟨"leave", "a replica of the release is registered", .compareAndSwap,
      "the replica's registration row"⟩,
    ⟨"create", "every registered release accepts the publication and session formats",
      .sharedGuardRow, "registry rollout guard row, which join updates"⟩,
    ⟨"create, act", "the replica's release accepts the format of every row touched",
      .compareAndSwap, "format_version of each row, in the statement that swaps the row"⟩,
    ⟨"migrate", "every registered release accepts the new format", .sharedGuardRow,
      "registry rollout guard row, which join updates"⟩,
    ⟨"migrate", "the replica's release accepts the row's current format", .compareAndSwap,
      "format_version of the row being rewritten"⟩,
    ⟨"retireFormat", "the format is counted as in use", .compareAndSwap,
      "registry rollout guard row"⟩,
    ⟨"retireFormat", "no row has the format", .sharedGuardRow,
      "registry rollout guard row, which create and migrate update before writing a row"⟩ ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.RegistryRollout
