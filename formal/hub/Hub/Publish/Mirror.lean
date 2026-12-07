import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# Mirror imports

A mirror registry copies its content from an upstream. Each object is copied
by a durable per-object import: its bytes are staged under a private key,
verified, written to the final key, and then committed to the catalogue. The
import row pins the versions of everything that authorized it (the mirror
configuration, the placement, the binding), and it holds the registry: a
registry with an import row cannot be deleted. This module specifies the row
so that every import ends, including the ones that can no longer proceed.

## The row

`mirror_import_objects` has one row per object being imported, with a state
of `admitted`, `staged_verified`, `published`, `committed`, or `aborting`.
The model carries what the row's progress refers to: whether the stage object
and the final object exist in the store, whether the catalogue has the
object, whether an effect's outcome is unknown, and whether the pinned
versions are still current.

## Design decisions

**A scheduler lease with a fence.** One replica at a time drives a registry's
sync. The lease is a row with an **epoch** and an expiry; taking it bumps the
epoch, and every transition of an import carries the epoch its caller was
given and commits only if it is still current. The lease row is created by
the first `acquire`: a mirror nobody has acquired has epoch zero, and epoch
zero is nobody's token. Two replicas that both believe
they are the scheduler cannot both progress an import, and the loser cannot
overwrite the winner's result. This is the fenced lease of `Hub.Lease`.

**Abort is a transition.** A row whose pinned versions were bumped can never
go forward, because every forward step checks the pins. `abort` moves any row
that is not yet committed to `aborting`; `cleanup` deletes the stage object
and the uncatalogued final object; `finishAbort` deletes the row once both
are gone. Abort does not check the pins. A committed row is deleted by
`retire`, which also deletes its stage object.

**Unknown outcomes settle.** When the reply to a store effect is lost, the
row is fenced: no forward step, no abort step, no cleanup. `settle` reads the
store back under the per-key guard and clears the fence, after which the
scheduler knows what exists and continues or aborts. The fence is never
lifted by a timeout. `Hub.Effect` states when the read-back is sound.

**Nothing is left in the store.** When a row is gone, its stage object is
gone, and its final object exists only if the catalogue owns it.

## What backs each guard

`guards` lists every guard. The epoch is compared on the lease row, which
the transaction locks first; the row's state is compared and swapped on the
row; the pins are no-op updates of the pinned rows with a version predicate.

## What is assumed

* A store effect whose reply is lost either took place or did not, and a
  read-back under the per-key guard tells which (`lose`, `settle`).

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Timing.standard_valid`: the standard lease satisfies its inequality.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `catalogued_has_bytes`: an object in the catalogue has its bytes at the
  final key.
* `nothing_left_behind`: once the row is gone, no stage object remains and
  any final object is owned by the catalogue.
* `stale_scheduler_refused`: a transition with a token that is not the lease
  epoch is refused.
* `no_token_before_acquire`: on a mirror nobody has acquired, no token acts.
* `acting_token_was_granted`: a token that acts is an epoch some `acquire`
  set.
* `takeover_fences_scheduler`: after the lease is taken, the previous
  scheduler's token is refused.
* `unknown_blocks_everything`: while an effect's outcome is unknown, the row
  neither advances nor aborts.
* `stale_pins_block_progress`: a row whose pins are stale takes no forward
  step.
* `can_clear_row`: from every state the import row can be removed.
* `can_delete_registry`: from every state the registry can be deleted.
* `no_abort_stuck`: without the abort transition, a row whose pins went stale
  stays forever and the registry can never be deleted.
-/

namespace Hub.Publish.Mirror

open Hub.Sql

/-- The scheduler lease, in seconds of the holder's clock. -/
structure Timing where
  /-- How long the scheduler lease lasts. -/
  ttl : Nat
  deriving DecidableEq, Repr

/-- The inequality the lease must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A scheduler has time to act. -/
  ttl_pos : 0 < tm.ttl

/-- A 300 second scheduler lease, as for the Hub's controller leases. -/
def Timing.standard : Timing := { ttl := 300 }

/-- The standard lease satisfies its inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid := ⟨by decide⟩

/-- The state of an import row. -/
inductive Phase where
  /-- The import is admitted; nothing is in the store yet. -/
  | admitted
  /-- The bytes are staged and verified. -/
  | stagedVerified
  /-- The bytes are at the final key; the catalogue does not have them. -/
  | published
  /-- The catalogue has the object. -/
  | committed
  /-- The import is being undone. -/
  | aborting
  deriving DecidableEq, Repr

/-- One object's import, the scheduler lease, and the registry. -/
structure State where
  /-- The import row's state; none when there is no row. -/
  row : Option Phase
  /-- Whether the versions pinned at admission are still current. -/
  pinned : Bool
  /-- Whether the stage object exists in the store. -/
  staged : Bool
  /-- Whether the final object exists in the store. -/
  final : Bool
  /-- Whether the catalogue has the object. -/
  catalogued : Bool
  /-- Whether the outcome of a store effect is unknown. -/
  unknown : Bool
  /-- The scheduler lease's epoch. -/
  epoch : Nat
  /-- The scheduler lease's expiry, on the clock of whoever set it. -/
  expires : Nat
  /-- Whether the registry was deleted. -/
  deleted : Bool
  deriving DecidableEq, Repr

/-- One step of one actor. Clock readings are the actor's own. -/
inductive Event where
  /-- A replica takes the scheduler lease. -/
  | acquire (now : Nat)
  /-- The scheduler admits the object's import. -/
  | admit (token : Nat)
  /-- The scheduler stages and verifies the bytes. -/
  | stage (token : Nat)
  /-- The scheduler writes the bytes to the final key. -/
  | publish (token : Nat)
  /-- The scheduler commits the object to the catalogue. -/
  | commit (token : Nat)
  /-- The scheduler deletes a committed row and its stage object. -/
  | retire (token : Nat)
  /-- The scheduler starts undoing an uncommitted import. -/
  | abort (token : Nat)
  /-- The scheduler deletes the stage object and the uncatalogued final
  object. -/
  | cleanup (token : Nat)
  /-- The scheduler deletes an aborted row. -/
  | finishAbort (token : Nat)
  /-- The reply to the row's next store effect is lost; the effect did or did
  not take place. -/
  | lose (took : Bool)
  /-- The store is read back and the unknown outcome is resolved. -/
  | settle
  /-- A pinned version is bumped. -/
  | bumpAuthority
  /-- With no row left, a later sync pins the current versions. -/
  | repin
  /-- The registry is deleted. -/
  | deleteRegistry
  deriving DecidableEq, Repr

/-- Whether a caller is the current scheduler and may act on the row: the
lease was acquired at least once, the caller's token is the lease epoch, and
no outcome is unknown. Epoch zero is the lease nobody has taken, so it is
nobody's token. -/
def acts (s : State) (token : Nat) : Prop :=
  0 < s.epoch ∧ s.epoch = token ∧ s.unknown = false

/-- Acting is decided by evaluating it. -/
instance (s : State) (token : Nat) : Decidable (acts s token) := by
  unfold acts; infer_instance

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .acquire now => s.expires ≤ now
  | .admit token =>
    acts s token ∧ s.row = none ∧ s.pinned = true ∧ s.catalogued = false ∧ s.deleted = false
  | .stage token => acts s token ∧ s.row = some .admitted ∧ s.pinned = true
  | .publish token => acts s token ∧ s.row = some .stagedVerified ∧ s.pinned = true
  | .commit token => acts s token ∧ s.row = some .published ∧ s.pinned = true
  | .retire token => acts s token ∧ s.row = some .committed
  | .abort token =>
    acts s token ∧
      (s.row = some .admitted ∨ s.row = some .stagedVerified ∨ s.row = some .published)
  | .cleanup token => acts s token ∧ s.row = some .aborting
  | .finishAbort token =>
    acts s token ∧ s.row = some .aborting ∧ s.staged = false ∧ s.final = false
  | .lose _ => s.unknown = false ∧ (s.row = some .admitted ∨ s.row = some .stagedVerified)
  | .settle => s.unknown = true
  | .bumpAuthority => True
  | .repin => s.row = none
  | .deleteRegistry => s.row = none ∧ s.deleted = false

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .acquire now => { s with epoch := s.epoch + 1, expires := now + tm.ttl }
  | .admit _ => { s with row := some .admitted }
  | .stage _ => { s with row := some .stagedVerified, staged := true }
  | .publish _ => { s with row := some .published, final := true }
  | .commit _ => { s with row := some .committed, catalogued := true }
  | .retire _ => { s with row := none, staged := false }
  | .abort _ => { s with row := some .aborting }
  | .cleanup _ => { s with staged := false, final := false }
  | .finishAbort _ => { s with row := none }
  | .lose took =>
    if s.row = some .admitted then { s with unknown := true, staged := s.staged || took }
    else { s with unknown := true, final := s.final || took }
  | .settle => { s with unknown := false }
  | .bumpAuthority => { s with pinned := false }
  | .repin => { s with pinned := true }
  | .deleteRegistry => { s with deleted := true }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- A mirror registry with no import under way. -/
def State.initial : State :=
  { row := none, pinned := true, staged := false, final := false, catalogued := false,
    unknown := false, epoch := 0, expires := 0, deleted := false }

/-- Why a step is refused. -/
inductive Refusal where
  /-- The scheduler lease has not run out on the caller's clock. -/
  | leaseHeld
  /-- Nobody has acquired the scheduler lease, so no token exists. -/
  | notAcquired
  /-- The token is not the lease epoch: another replica is the scheduler. -/
  | staleToken
  /-- The outcome of a store effect is unknown; it must be settled first. -/
  | unknownOutcome
  /-- The row is not in the state the step needs. -/
  | wrongState
  /-- A pinned version was bumped; the import can only be aborted. -/
  | stalePins
  /-- The object is already in the catalogue. -/
  | alreadyImported
  /-- The registry was deleted. -/
  | registryDeleted
  /-- The stage or final object still exists. -/
  | notCleaned
  /-- An import row still exists. -/
  | importInProgress
  /-- No outcome is unknown. -/
  | nothingUnknown
  deriving DecidableEq, Repr

/-- Why a scheduler step is refused before its own conditions are looked
at. -/
def actReason (s : State) (token : Nat) (otherwise : Refusal) : Refusal :=
  if s.epoch = 0 then .notAcquired
  else if s.epoch ≠ token then .staleToken
  else if s.unknown then .unknownOutcome
  else otherwise

/-- Why a forward step is refused once the caller may act. -/
def forwardReason (s : State) (needs : Phase) : Refusal :=
  if s.row ≠ some needs then .wrongState else .stalePins

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .acquire _ => .leaseHeld
  | .admit token =>
    actReason s token
      (if s.row.isSome then .wrongState else if ¬ s.pinned then .stalePins
       else if s.catalogued then .alreadyImported else .registryDeleted)
  | .stage token => actReason s token (forwardReason s .admitted)
  | .publish token => actReason s token (forwardReason s .stagedVerified)
  | .commit token => actReason s token (forwardReason s .published)
  | .retire token => actReason s token .wrongState
  | .abort token => actReason s token .wrongState
  | .cleanup token => actReason s token .wrongState
  | .finishAbort token =>
    actReason s token (if s.row ≠ some .aborting then .wrongState else .notCleaned)
  | .lose _ => if s.unknown then .unknownOutcome else .wrongState
  | .settle => .nothingUnknown
  | .bumpAuthority => .wrongState
  | .repin => .importInProgress
  | .deleteRegistry => if s.row.isSome then .importInProgress else .registryDeleted

/-- Decides whether a step is allowed, and says why not. -/
def check : State → Event → Except Refusal Unit :=
  checkWith Allowed reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (tm : Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith check (apply tm)

/-- Every guard of every transaction of an import. -/
def guards : List GuardDecl :=
  [ ⟨"acquire", "the lease ran out", .compareAndSwap, "mirror_scheduler_leases.epoch"⟩,
    ⟨"admit", "the caller is the scheduler", .lockedRow, "mirror_scheduler_leases.epoch"⟩,
    ⟨"admit", "the object has no import row", .uniqueKey,
      "mirror_import_objects(registry_id, source_path_digest)"⟩,
    ⟨"admit", "the pinned versions are current and the registry exists", .lockedRow,
      "registries, mirror_sources, surface_placements, bindings"⟩,
    ⟨"stage, publish, commit", "the caller is the scheduler", .lockedRow,
      "mirror_scheduler_leases.epoch"⟩,
    ⟨"stage, publish, commit", "the row is in the preceding state", .compareAndSwap,
      "mirror_import_objects.progress_json"⟩,
    ⟨"stage, publish, commit", "the pinned versions are current", .lockedRow,
      "registries, mirror_sources, surface_placements, bindings"⟩,
    ⟨"retire, abort, cleanup, finishAbort", "the caller is the scheduler", .lockedRow,
      "mirror_scheduler_leases.epoch"⟩,
    ⟨"retire, abort, cleanup, finishAbort", "the row is in the state named", .compareAndSwap,
      "mirror_import_objects.progress_json"⟩,
    ⟨"deleteRegistry", "the registry has no import row", .sharedGuardRow,
      "registries.resource_version, bumped by admit and by delete"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- An object in the catalogue has its bytes at the final key, and its row
  is committed or gone. -/
  catalogued_final : s.catalogued = true →
    s.final = true ∧ (s.row = none ∨ s.row = some .committed)
  /-- A committed row's object is in the catalogue. -/
  committed_catalogued : s.row = some .committed → s.catalogued = true
  /-- With no row, no stage object remains and a final object is the
  catalogue's. -/
  clean : s.row = none → s.staged = false ∧ (s.final = true → s.catalogued = true)
  /-- An unknown outcome belongs to a row. -/
  unknown_row : s.unknown = true → s.row ≠ none
  /-- A published row's bytes are at the final key. -/
  published_final : s.row = some .published → s.final = true

/-- A mirror with no import satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial]

variable {tm : Timing}

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2, i3, i4, i5⟩ := inv
  cases e <;> simp only [Allowed] at allowed <;> constructor <;> simp only [apply] <;>
    grind [acts]

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Safety -/

/-- An object in the catalogue has its bytes at the final key. -/
theorem catalogued_has_bytes {s : State} (inv : Inv s) (catalogued : s.catalogued = true) :
    s.final = true :=
  (inv.catalogued_final catalogued).1

/-- Once the import row is gone, no stage object remains, and a final object
exists only if the catalogue owns it: an aborted or retired import leaks
nothing. -/
theorem nothing_left_behind {s : State} (inv : Inv s) (gone : s.row = none) :
    s.staged = false ∧ (s.final = true → s.catalogued = true) :=
  inv.clean gone

/-- A scheduler transition with a token that is not the lease epoch is
refused. -/
theorem stale_scheduler_refused {s : State} {token : Nat} (stale : token ≠ s.epoch) :
    ¬ Allowed s (.admit token) ∧ ¬ Allowed s (.stage token) ∧ ¬ Allowed s (.publish token) ∧
      ¬ Allowed s (.commit token) ∧ ¬ Allowed s (.retire token) ∧ ¬ Allowed s (.abort token) ∧
      ¬ Allowed s (.cleanup token) ∧ ¬ Allowed s (.finishAbort token) := by
  simp only [Allowed, acts]
  grind

/-- After another replica takes the lease, the previous scheduler's token no
longer acts. -/
theorem takeover_fences_scheduler {s : State} {token : Nat} (held : acts s token) (now : Nat) :
    ¬ acts (apply tm s (.acquire now)) token := by
  simp only [acts, apply] at *
  omega

/-- On a mirror nobody has acquired, no token acts: a transition is accepted
only from a scheduler that was given the lease. -/
theorem no_token_before_acquire (token : Nat) : ¬ acts State.initial token :=
  fun held => Nat.lt_irrefl 0 held.1

/-- A token that acts is positive: it is an epoch some `acquire` set, since
the row starts at zero and only `acquire` raises it. -/
theorem acting_token_was_granted {s : State} {token : Nat} (held : acts s token) : 0 < token :=
  held.2.1 ▸ held.1

/-- While the outcome of a store effect is unknown, the row neither advances
nor aborts, for any token. -/
theorem unknown_blocks_everything {s : State} (unknown : s.unknown = true) (token : Nat) :
    ¬ Allowed s (.stage token) ∧ ¬ Allowed s (.publish token) ∧ ¬ Allowed s (.commit token) ∧
      ¬ Allowed s (.abort token) ∧ ¬ Allowed s (.cleanup token) ∧
      ¬ Allowed s (.finishAbort token) := by
  simp only [Allowed, acts]
  grind

/-- A row whose pinned versions are stale takes no forward step. -/
theorem stale_pins_block_progress {s : State} (stale : s.pinned = false) (token : Nat) :
    ¬ Allowed s (.admit token) ∧ ¬ Allowed s (.stage token) ∧ ¬ Allowed s (.publish token) ∧
      ¬ Allowed s (.commit token) := by
  simp only [Allowed]
  grind

/-! ## Exits -/

/-- From every state the import row can be removed: the outcome is settled,
the lease is taken, and the row is retired if committed and aborted
otherwise. -/
theorem can_clear_row (s : State) : CanReach (Step tm) (fun t => t.row = none) s := by
  have finish : ∀ u : State, acts u u.epoch → u.row = some .aborting →
      CanReach (Step tm) (fun t => t.row = none) u :=
    fun u holder aborting =>
      .after ⟨.cleanup u.epoch, ⟨holder, aborting⟩, rfl⟩
        (.after ⟨.finishAbort u.epoch, ⟨holder, aborting, rfl, rfl⟩, rfl⟩ (.now rfl))
  have abort : ∀ u : State, acts u u.epoch →
      (u.row = some .admitted ∨ u.row = some .stagedVerified ∨ u.row = some .published) →
      CanReach (Step tm) (fun t => t.row = none) u :=
    fun u holder live => .after ⟨.abort u.epoch, ⟨holder, live⟩, rfl⟩ (finish _ holder rfl)
  have held : ∀ u : State, acts u u.epoch → CanReach (Step tm) (fun t => t.row = none) u := by
    intro u holder
    cases row : u.row with
    | none => exact .now row
    | some phase =>
      cases phase with
      | admitted => exact abort u holder (.inl row)
      | stagedVerified => exact abort u holder (.inr (.inl row))
      | published => exact abort u holder (.inr (.inr row))
      | committed => exact .after ⟨.retire u.epoch, ⟨holder, row⟩, rfl⟩ (.now rfl)
      | aborting => exact finish u holder row
  -- Taking the lease at its own expiry gives a scheduler whatever the epoch was.
  have settled : ∀ u : State, u.unknown = false →
      CanReach (Step tm) (fun t => t.row = none) u :=
    fun u known =>
      .after ⟨.acquire u.expires, Nat.le_refl _, rfl⟩ (held _ ⟨Nat.succ_pos _, rfl, known⟩)
  cases unknown : s.unknown with
  | false => exact settled s unknown
  | true => exact .after ⟨.settle, unknown, rfl⟩ (settled _ rfl)

/-- From every state the registry can be deleted: no import row blocks
deletion forever. -/
theorem can_delete_registry (s : State) : CanReach (Step tm) (fun t => t.deleted = true) s := by
  obtain ⟨t, run, gone⟩ := can_clear_row (tm := tm) s
  cases deleted : t.deleted with
  | true => exact ⟨t, run, deleted⟩
  | false => exact .extend run (.after ⟨.deleteRegistry, ⟨gone, deleted⟩, rfl⟩ (.now rfl))

/-! ## Why abort is a transition -/

/-- One step of a design with no abort: the row can only go forward. -/
def StepNoAbort (tm : Timing) (s t : State) : Prop :=
  ∃ e, (∀ token, e ≠ .abort token) ∧ Allowed s e ∧ t = apply tm s e

/-- Without the abort transition, a row whose pinned versions were bumped
stays `admitted` through every run, and the registry can never be deleted. -/
theorem no_abort_stuck {s t : State} (run : Star (StepNoAbort tm) s t)
    (admitted : s.row = some .admitted) (stale : s.pinned = false) :
    t.row = some .admitted ∧ ¬ Allowed t .deleteRegistry := by
  have kept : t.row = some .admitted ∧ t.pinned = false := by
    induction run with
    | refl => exact ⟨admitted, stale⟩
    | tail _ step ih =>
      obtain ⟨e, noAbort, allowed, rfl⟩ := step
      cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind
  refine ⟨kept.1, ?_⟩
  simp only [Allowed]
  grind

end Hub.Publish.Mirror
