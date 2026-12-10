import Hub.Lifecycle.Versions
import Hub.Publish.Liveness

/-!
# Registry publication across a rollout

Hub replicas are upgraded one at a time, so for a while replicas of two
releases work on the same publication rows. A publication row has an encoding
(how its declared objects and required placements are written) and that
encoding changes between releases. This module specifies how replicas of
different releases share the rows, as a layer over
`Hub.Publish.Publication`, with the vocabulary of `Hub.Lifecycle.Versions`:
a release accepts a set of versions (`Releases`), a row is read only under
its own version by a reader that has that version's closed schema (`parse`),
and the registered releases change by the rollout rules (`join`, `leave`).

## The rules

1. **A publication row carries its format version**, written once when the
   row is created and never rewritten (`format_never_rewritten`).

2. **A replica acts on a publication only if its release accepts the row's
   format version.** Every step that names a publication is covered: declare,
   record presence, open the pointer phase, advance a placement, commit,
   abort, and every recovery step (expire, restore, release, retire). A
   replica that does not know the version refuses and leaves the row exactly
   as it was (`unknown_format_refused`, `refusal_changes_nothing`). It does
   not fail the publication either: an old replica must not destroy work that
   a new replica can finish, and recovery by a replica that misreads the row
   is as unsafe as a commit by one.

3. **A publication is created at a format every registered release accepts.**
   This is the issue rule of `Hub.Lifecycle.Versions`: a new release writes
   nothing an old release cannot read until the old release has no
   registration left.

4. **A release joins only if it accepts the format of every unfinished
   publication**, and only within one release of every registered one. This
   is the join rule of `Hub.Lifecycle.Versions`, with unfinished publications
   as the plans in flight: the registry keeps the set of formats in use, a
   format leaves it only when no unfinished publication has it
   (`retireFormat`), and a joining release must accept the whole set.

Together the rules give what a rollout needs. Every unfinished publication is
readable by every registered replica (`unfinished_readable`), so any one of
them can recover it (`can_finish`), and while adjacent releases share a
format some format can always be used for the next publication
(`can_create_under_window`). The projection of this machine onto the
registered releases and the formats in use is a run of the rollout machine of
`Hub.Lifecycle.Versions` (`roll_reaches`), so its theorems hold here.

## What backs each guard

`guards` lists them. The registrations and the formats in use are read under
the registry's rollout guard row, which `join`, `create`, and `retireFormat`
all update; that is the guard row of `Hub.Lifecycle.Versions`. The format of
a publication is a column of the publication row, read in the statement that
compares and swaps the row.

## What is assumed

* A release's reader is `parse` with that release's closed schemas: it never
  reads a row under a version other than the row's own.

## Theorems

* `Formats.mem_accepts`: a release accepts a version exactly when the version
  is defined and the release's reader accepts a row written under it.
* `Formats.unknown_version_unread`: a release with no schema for a version
  does not accept it.
* `Formats.accepted_under_own_schema`: a release that accepts a version has
  its schema, knows every member a writer of that version writes, and finds
  every member it requires.
* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.
* `join_is_rollout_join`, `leave_is_rollout_leave`: joining and leaving are
  the rollout steps of `Hub.Lifecycle.Versions`.

The invariant, the theorems named above, and the counterexample are in
`Hub.Publish.RolloutInvariant`.
-/

namespace Hub.Publish.Rollout

open Hub.Sql
open Hub.Lifecycle.Versions (Releases Schema Reading Message parse)
open Hub.Publish.Publication (Timing Phase)

/-! ## Formats and releases -/

/-- The encodings of a publication row. Members are named by numbers. -/
structure Formats where
  /-- The closed schema each release has for each format version it can
  read. -/
  schemas : Nat → Nat → Option (Schema Nat)
  /-- The members a writer of a format version writes. -/
  written : Nat → List Nat
  /-- Every format version that was ever defined. -/
  known : List Nat

/-- What a release's reader does with a row written under a version. -/
def Formats.reading (f : Formats) (release version : Nat) : Reading Nat :=
  parse (fun (_ : Unit) => f.schemas release) ⟨(), version, f.written version⟩

/-- The versions each release accepts: those it reads. -/
def Formats.releases (f : Formats) : Releases :=
  { accepts := fun release =>
      f.known.filter fun version => decide (f.reading release version = .accepted version) }

/-- A release accepts a version exactly when the version is defined and the
release's reader accepts a row written under it. -/
theorem Formats.mem_accepts {f : Formats} {release version : Nat} :
    version ∈ f.releases.accepts release ↔
      version ∈ f.known ∧ f.reading release version = .accepted version := by
  simp [Formats.releases]

/-- A release that has no schema for a version does not accept it. -/
theorem Formats.unknown_version_unread {f : Formats} {release version : Nat}
    (unknown : f.schemas release version = none) : version ∉ f.releases.accepts release := by
  intro member
  have read := (Formats.mem_accepts.mp member).2
  simp [Formats.reading, parse, unknown] at read

/-- A release that accepts a version has that version's schema, knows every
member a writer of the version writes, and finds every member it requires. -/
theorem Formats.accepted_under_own_schema {f : Formats} {release version : Nat}
    (member : version ∈ f.releases.accepts release) :
    ∃ schema, f.schemas release version = some schema ∧
      (∀ name ∈ f.written version, name ∈ schema.required ∨ name ∈ schema.permitted) ∧
      ∀ name ∈ schema.required, name ∈ f.written version :=
  (Hub.Lifecycle.Versions.parse_accepted (Formats.mem_accepts.mp member).2).2

/-! ## State -/

/-- One registry's publications, their formats, and the rollout. -/
structure State where
  /-- The publication rows and the stores. -/
  pubs : Publication.State
  /-- `format_version` of each publication row. -/
  format : Nat → Nat
  /-- Every publication ever created, newest first. -/
  opened : List Nat
  /-- The registered releases, and as its plans in flight the formats in
  use. The state of `Hub.Lifecycle.Versions`. -/
  roll : Hub.Lifecycle.Versions.State

/-- One step of one actor. -/
inductive Event where
  /-- A replica of this release registers and starts. -/
  | join (release : Nat)
  /-- A replica of this release stops. -/
  | leave (release : Nat)
  /-- A replica creates a publication, written under a format version. -/
  | create (release id : Nat) (parent : Option Nat) (required : List Nat) (now version : Nat)
  /-- A replica takes a step of the publication protocol other than
  `create`, or a pointer write in transit lands or is lost. -/
  | act (release : Nat) (e : Publication.Event)
  /-- The registry stops counting a format as in use. -/
  | retireFormat (version : Nat)
  deriving DecidableEq, Repr

/-- Whether a publication is not over: it is `preparing`, `writing_pointers`,
or `failed`. -/
def unfinished (pubs : Publication.State) (id : Nat) : Prop :=
  pubs.phase id = some .preparing ∨ pubs.phase id = some .writingPointers ∨
    pubs.phase id = some .failed

/-- Whether a publication is unfinished is decided by evaluating it. -/
instance (pubs : Publication.State) (id : Nat) : Decidable (unfinished pubs id) := by
  unfold unfinished; infer_instance

/-- The publication a step names, if it names one. -/
def subject : Publication.Event → Option Nat
  | .create id _ _ _ | .declare id _ | .present id _ _ | .openPointers id _ | .renew id _ _
  | .beginAdvance id _ _ | .dispatch id _ _ | .finalize id _ _ | .commit id _ | .abort id _
  | .expire id _ | .restoreDispatch id _ | .restoreFinish id _ | .release id | .retire id =>
    some id
  | .land _ | .lose _ | .settle _ => none

/-- Whether an event is the fate of a pointer write in transit, which no
replica decides. -/
def fate : Publication.Event → Bool
  | .land _ | .lose _ => true
  | _ => false

/-- Whether an event is `create`, which has its own step. -/
def isCreate : Publication.Event → Bool
  | .create _ _ _ _ => true
  | _ => false

/-- Whether a release accepts the format of the publication a step names. A
step that names no publication is readable by every release. -/
def readable (rel : Releases) (s : State) (release : Nat) (e : Publication.Event) : Prop :=
  match subject e with
  | some id => s.format id ∈ rel.accepts release
  | none => True

/-- Readability is decided by looking the format up. -/
instance (rel : Releases) (s : State) (release : Nat) (e : Publication.Event) :
    Decidable (readable rel s release e) := by
  unfold readable; split <;> infer_instance

/-- When a step may happen. -/
def Allowed (rel : Releases) (s : State) : Event → Prop
  | .join n =>
    (∀ m ∈ s.roll.registered, m ≤ n + 1 ∧ n ≤ m + 1) ∧ ∀ v ∈ s.roll.inflight, v ∈ rel.accepts n
  | .leave n => n ∈ s.roll.registered
  | .create release id parent required now version =>
    release ∈ s.roll.registered ∧ (∀ m ∈ s.roll.registered, version ∈ rel.accepts m) ∧
      Publication.Allowed s.pubs (.create id parent required now)
  | .act release e =>
    isCreate e = false ∧ (release ∈ s.roll.registered ∨ fate e = true) ∧
      readable rel s release e ∧ Publication.Allowed s.pubs e
  | .retireFormat version =>
    version ∈ s.roll.inflight ∧ ∀ id ∈ s.opened, unfinished s.pubs id → s.format id ≠ version

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (rel : Releases) (s : State) (e : Event) : Decidable (Allowed rel s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. Joining, leaving, counting a format as in use, and
dropping it are the `join`, `leave`, `issue`, and `expire` of
`Hub.Lifecycle.Versions`. -/
def apply (tm : Timing) (s : State) : Event → State
  | .join n => { s with roll := Hub.Lifecycle.Versions.apply s.roll (.join n) }
  | .leave n => { s with roll := Hub.Lifecycle.Versions.apply s.roll (.leave n) }
  | .create _ id parent required now version =>
    { pubs := Publication.apply tm s.pubs (.create id parent required now)
      format := fun j => if j = id then version else s.format j
      opened := id :: s.opened
      roll :=
        if version ∈ s.roll.inflight then s.roll
        else Hub.Lifecycle.Versions.apply s.roll (.issue version) }
  | .act _ e => { s with pubs := Publication.apply tm s.pubs e }
  | .retireFormat version =>
    { s with roll := Hub.Lifecycle.Versions.apply s.roll (.expire version) }

/-- One step of the system. -/
def Step (rel : Releases) (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed rel s e ∧ t = apply tm s e

/-- A registry with no publication and no replica. -/
def State.initial (placements : List Nat) : State :=
  { pubs := Publication.State.initial placements, format := fun _ => 0, opened := [],
    roll := Hub.Lifecycle.Versions.State.initial }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The rollout rules of `Hub.Lifecycle.Versions` refuse the step. -/
  | rollout (why : Hub.Lifecycle.Versions.Refusal)
  /-- No replica of the release is registered. -/
  | notRegistered
  /-- Some registered release does not accept the format version. -/
  | notCommon
  /-- The replica's release does not accept the publication's format
  version. -/
  | unknownFormat
  /-- `create` is its own step and carries a format version. -/
  | createNeedsFormat
  /-- The format is not counted as in use. -/
  | noSuchFormat
  /-- An unfinished publication has the format. -/
  | formatInUse
  /-- The publication protocol refuses the step. -/
  | publication (why : Publication.Refusal)
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (rel : Releases) (s : State) : Event → Refusal
  | .join n =>
    match Hub.Lifecycle.Versions.check rel s.roll (.join n) with
    | some why => .rollout why
    | none => .rollout .outsideWindow
  | .leave _ => .rollout .notRegistered
  | .create release id parent required now version =>
    if release ∉ s.roll.registered then .notRegistered
    else if ¬ ∀ m ∈ s.roll.registered, version ∈ rel.accepts m then .notCommon
    else .publication (Publication.reason s.pubs (.create id parent required now))
  | .act release e =>
    if isCreate e then .createNeedsFormat
    else if ¬ (release ∈ s.roll.registered ∨ fate e = true) then .notRegistered
    else if ¬ readable rel s release e then .unknownFormat
    else .publication (Publication.reason s.pubs e)
  | .retireFormat version =>
    if version ∉ s.roll.inflight then .noSuchFormat else .formatInUse

/-- Decides whether a step is allowed, and says why not. -/
def check (rel : Releases) : State → Event → Except Refusal Unit :=
  checkWith (Allowed rel) (reason rel)

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {rel : Releases} {s : State} {e : Event} :
    check rel s e = .ok () ↔ Allowed rel s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (rel : Releases) (tm : Timing) :
    State → List Event → List (Except Refusal Unit) × State :=
  traceWith (check rel) (apply tm)

/-! ## What backs each guard -/

/-- Every guard this layer adds to a transaction. -/
def guards : List GuardDecl :=
  [ ⟨"join", "the release is within one release of every registered one", .compareAndSwap,
      "registry rollout guard row"⟩,
    ⟨"join", "the release accepts every format in use", .compareAndSwap,
      "registry rollout guard row, which create and retireFormat update"⟩,
    ⟨"leave", "a replica of the release is registered", .compareAndSwap,
      "the replica's registration row"⟩,
    ⟨"create", "every registered release accepts the format", .sharedGuardRow,
      "registry rollout guard row, which join updates"⟩,
    ⟨"act", "the replica's release accepts the publication's format", .compareAndSwap,
      "registry_publications.format_version, in the row the step compares and swaps"⟩,
    ⟨"retireFormat", "the format is counted as in use", .compareAndSwap,
      "registry rollout guard row"⟩,
    ⟨"retireFormat", "no unfinished publication has the format", .sharedGuardRow,
      "registry rollout guard row, which create updates before inserting a row"⟩ ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-- Joining is the `join` of `Hub.Lifecycle.Versions`, with the formats in
use as the plans in flight. -/
theorem join_is_rollout_join {rel : Releases} {s : State} {n : Nat} :
    Allowed rel s (.join n) ↔ Hub.Lifecycle.Versions.Allowed rel s.roll (.join n) :=
  Iff.rfl

/-- Leaving is the `leave` of `Hub.Lifecycle.Versions`. -/
theorem leave_is_rollout_leave {rel : Releases} {s : State} {n : Nat} :
    Allowed rel s (.leave n) ↔ Hub.Lifecycle.Versions.Allowed rel s.roll (.leave n) :=
  Iff.rfl

end Hub.Publish.Rollout
