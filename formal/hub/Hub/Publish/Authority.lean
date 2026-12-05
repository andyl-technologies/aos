import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# Surface write authority

A surface (one registry or one cache) is stored on several placements, and
exactly one of them takes writes. Which one is not a property of a placement:
it is one row per surface, `surface_write_authorities`, and a placement is the
writer only while that row says so. This module specifies that row, the
promotion of a new writer, and the fence that makes a promotion safe against
writes that were already on their way to the old writer.

## The row

The row holds two halves and a reconciliation state.

* **Desired**: the writer an operator asked for, as a tuple (placement, write
  spec version, binding write revision), and a `desired_generation` that goes
  up by one on every request.
* **Observed**: the writer the controller last confirmed, as the same tuple,
  and the `observed_generation` it was confirmed at.
* `reconciliation_state`: `pending`, `ready`, or `failed`.
* `fenced_generation`: the newest generation at which the controller recorded
  that every placement of the surface refuses older writes.
* `writes_in_flight`: the number of write tickets and publications open on the
  surface.

Whether a placement may take a write is **derived, never stored**: `effective`
names the observed placement when the row is `ready`, the two generations
agree, the placement is active, complete, and has a valid binding revision,
and its current write spec version is the one observed. In every other case
there is no writer. Doubt therefore removes the writer; it never adds one.

## Promotion

1. `request` names a candidate. It is a compare-and-swap on the row, keyed by
   the generation the caller read, and it is refused while a write is in
   flight. The row becomes `pending` at a new generation. From this step until
   `confirm`, no ticket can be opened, because the generations disagree.
2. `fence` raises the **floor** of one placement: the lowest authority
   generation the placement's store accepts. A floor only goes up. The
   controller raises the floor of every placement of the surface to the new
   generation. Writes dispatched under the old generation and still on their
   way are refused by the store from then on.
3. `recordFence` writes `fenced_generation` once every floor is at the new
   generation.
4. `confirm` moves the observed half. It requires `fenced_generation` to be the
   generation being confirmed. This is the rule that the observed half moves
   only after the old writer is fenced.

`fail` records that reconciliation gave up. A `failed` row has three exits:
`retry` asks for the same writer again at a new generation, `cancel` asks for
the previously observed writer again at a new generation, and `request` asks
for any eligible writer. All three leave the row `pending`, so the restored
or new writer takes writes only after the fence and `confirm` of that new
generation. A cancelled candidate is fenced before the old writer returns.

## Writes

`openTicket` admits a write: it needs an effective writer, counts the write on
the row, and stamps the write with the placement and the observed generation.
`closeTicket` uncounts it. A write that was dispatched can still arrive at the
store later, whatever the row says by then; `land` is that arrival, and the
store accepts it only when the write's generation is at least the placement's
floor.

## What backs each guard

`guards` lists every guard. The ones that matter:

* "No write in flight" is a predicate on `writes_in_flight` of the row being
  updated. A ticket and a promotion both write that one row, so one of them
  sees the other. A `NOT EXISTS` over the ticket table would not be safe under
  statement-snapshot isolation: a ticket could commit between the read and the
  promotion's commit.
* "Every floor is at the generation" reads store state that only rises, so it
  stays true once observed.
* Candidate eligibility reads the placement and binding rows, which the
  transaction locks first.

## What is assumed

* A store can refuse a write stamped with a generation below a floor that the
  controller raised earlier: a conditional write on a marker object, or a
  credential bound to the generation. `State.floor` carries it.
* A store write lands at most at the placement it was addressed to.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `land_only_at_observed`: a write can land only at the observed placement
  under the observed generation; the surface never has two writers.
* `one_writer_per_generation`: any two writes that ever landed under one
  generation landed at one placement.
* `effective_none_unless_ready`: a row that is not `ready` has no writer.
* `fenced_pending_lands_nothing`: once the fence of a pending promotion is
  recorded, no write lands anywhere until it is confirmed.
* `superseded_write_refused`: a write dispatched under an older generation is
  refused by the store after a newer generation is confirmed.
* `request_one_winner`: of two promotions that read the same generation, one
  is refused.
* `ticket_blocks_promotion`: no promotion or removal while a write is in
  flight.
* `effective_write_lands`: a ticket opened at the effective writer can land.
* `can_become_ready`: from every reachable state that is not removed, the row
  can be reconciled to `ready`.
* `can_remove`: from every reachable state, the row can be removed.
* `unfenced_confirm_two_writers`: without the fence, a write lands at the old
  writer after the new writer was confirmed.
-/

namespace Hub.Publish.Authority

open Hub.Sql

/-! ## State -/

/-- The reconciliation state of the row. -/
inductive Recon where
  /-- A requested writer is not yet confirmed. No placement takes writes. -/
  | pending
  /-- The observed writer is the desired writer. -/
  | ready
  /-- Reconciliation gave up. No placement takes writes. -/
  | failed
  deriving DecidableEq, Repr

/-- A writer as the row names it. -/
structure Writer where
  /-- The placement that takes writes. -/
  placement : Nat
  /-- The placement's write spec version the request was made against. -/
  spec : Nat
  /-- The binding write revision the request was made against. -/
  binding : Nat
  deriving DecidableEq, Repr

/-- A write that was admitted and sent to a store. -/
structure Ticket where
  /-- The placement it is addressed to. -/
  placement : Nat
  /-- The observed generation it was admitted under. -/
  generation : Nat
  deriving DecidableEq, Repr

/-- The authority row of one surface, the store-side floors, and the writes in
transit. -/
structure State where
  /-- The placements of the surface. Fixed. -/
  placements : List Nat
  /-- `desired_*`: the writer asked for. -/
  desired : Writer
  /-- `desired_generation`. -/
  desiredGen : Nat
  /-- `observed_*`: the writer last confirmed, if any. -/
  observed : Option Writer
  /-- `observed_generation`; zero before the first confirmation. -/
  observedGen : Nat
  /-- `reconciliation_state`. -/
  recon : Recon
  /-- `fenced_generation`: the newest generation whose fence was recorded. -/
  fencedGen : Nat
  /-- `writes_in_flight`: open tickets and publications. -/
  inflight : Nat
  /-- Whether the row was removed. Terminal. -/
  removed : Bool
  /-- Whether a placement is active, complete, and has a valid binding write
  revision. Changed by the environment. -/
  healthy : Nat → Bool
  /-- A placement's current write spec version. Changed by the environment. -/
  spec : Nat → Nat
  /-- The lowest generation each placement's store accepts. Store state. -/
  floor : Nat → Nat
  /-- Every write ever admitted and sent. Bookkeeping for the theorems. -/
  dispatched : List Ticket
  /-- Every write that landed at a store, newest first. Bookkeeping. -/
  landed : List Ticket

/-- One step of one actor. -/
inductive Event where
  /-- An operator asks for a writer, naming the desired generation it read. -/
  | request (generation : Nat) (candidate : Writer)
  /-- The controller raises one placement's floor to a generation. -/
  | fence (placement generation : Nat)
  /-- The controller records that every floor is at the generation. -/
  | recordFence (generation : Nat)
  /-- The controller confirms the desired writer at the generation. -/
  | confirm (generation : Nat)
  /-- The controller records that reconciling the generation failed. -/
  | fail (generation : Nat)
  /-- An operator asks for the same writer again after a failure. -/
  | retry (generation : Nat)
  /-- An operator asks for the previously observed writer again. -/
  | cancel (generation : Nat)
  /-- An operator removes the authority row. -/
  | remove (generation : Nat)
  /-- A write is admitted at a placement and sent. -/
  | openTicket (placement : Nat)
  /-- An admitted write is finished or given up. -/
  | closeTicket
  /-- A sent write arrives at its store. -/
  | land (placement generation : Nat)
  /-- A placement stops being active, complete, or validly bound. -/
  | degrade (placement : Nat)
  /-- A placement becomes active, complete, and validly bound. -/
  | repair (placement : Nat)
  /-- A placement's write spec version changes. -/
  | respec (placement : Nat)
  deriving DecidableEq, Repr

/-- Whether a writer tuple is eligible now: its placement belongs to the
surface, is healthy, and still has the write spec version the tuple names. -/
def eligible (s : State) (w : Writer) : Prop :=
  w.placement ∈ s.placements ∧ s.healthy w.placement = true ∧ s.spec w.placement = w.spec

/-- Eligibility is decided by evaluating it. -/
instance (s : State) (w : Writer) : Decidable (eligible s w) := by
  unfold eligible; infer_instance

/-- The placement that may take a write now, if any. Derived on every read. -/
def effective (s : State) : Option Nat :=
  match s.observed with
  | some w =>
    if s.recon = .ready ∧ s.desiredGen = s.observedGen ∧ s.removed = false ∧ eligible s w then
      some w.placement
    else none
  | none => none

/-- Whether every placement's floor is at a generation. -/
def allFenced (s : State) (generation : Nat) : Prop :=
  ∀ p ∈ s.placements, generation ≤ s.floor p

/-- Whether every floor is at a generation is decided by checking each. -/
instance (s : State) (g : Nat) : Decidable (allFenced s g) := by
  unfold allFenced; infer_instance

/-! ## Guards -/

/-- When a step may happen. See the module documentation for what backs each
condition. -/
def Allowed (s : State) : Event → Prop
  | .request g c => s.removed = false ∧ s.desiredGen = g ∧ s.inflight = 0 ∧ eligible s c
  | .fence _ g => g ≤ s.desiredGen
  | .recordFence g => s.removed = false ∧ s.recon = .pending ∧ s.desiredGen = g ∧ allFenced s g
  | .confirm g =>
    s.removed = false ∧ s.recon = .pending ∧ s.desiredGen = g ∧ s.fencedGen = g ∧
      s.inflight = 0 ∧ eligible s s.desired
  | .fail g => s.removed = false ∧ s.recon = .pending ∧ s.desiredGen = g
  | .retry g => s.removed = false ∧ s.recon = .failed ∧ s.desiredGen = g
  | .cancel g =>
    s.removed = false ∧ s.recon ≠ .ready ∧ s.desiredGen = g ∧ s.observed.isSome = true
  | .remove g => s.removed = false ∧ s.recon = .ready ∧ s.desiredGen = g ∧ s.inflight = 0
  | .openTicket p => effective s = some p
  | .closeTicket => 0 < s.inflight
  | .land p g => ⟨p, g⟩ ∈ s.dispatched ∧ s.floor p ≤ g
  | .degrade _ => True
  | .repair _ => True
  | .respec _ => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .request _ c =>
    { s with desired := c, desiredGen := s.desiredGen + 1, recon := .pending }
  | .fence p g => { s with floor := fun q => if q = p then max (s.floor q) g else s.floor q }
  | .recordFence g => { s with fencedGen := g }
  | .confirm g => { s with observed := some s.desired, observedGen := g, recon := .ready }
  | .fail _ => { s with recon := .failed }
  | .retry _ => { s with desiredGen := s.desiredGen + 1, recon := .pending }
  | .cancel _ =>
    match s.observed with
    | some w => { s with desired := w, desiredGen := s.desiredGen + 1, recon := .pending }
    | none => s
  | .remove _ => { s with removed := true }
  | .openTicket p =>
    { s with inflight := s.inflight + 1, dispatched := ⟨p, s.observedGen⟩ :: s.dispatched }
  | .closeTicket => { s with inflight := s.inflight - 1 }
  | .land p g => { s with landed := ⟨p, g⟩ :: s.landed }
  | .degrade p => { s with healthy := fun q => if q = p then false else s.healthy q }
  | .repair p => { s with healthy := fun q => if q = p then true else s.healthy q }
  | .respec p => { s with spec := fun q => if q = p then s.spec q + 1 else s.spec q }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- A surface whose authority row was just created: the first writer is
requested at generation one and nothing is observed. -/
def State.initial (placements : List Nat) (writer : Writer) : State :=
  { placements := placements, desired := writer, desiredGen := 1, observed := none,
    observedGen := 0, recon := .pending, fencedGen := 0, inflight := 0, removed := false,
    healthy := fun _ => true, spec := fun _ => 0, floor := fun _ => 0,
    dispatched := [], landed := [] }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The row was removed. -/
  | removed
  /-- The generation named is not the row's desired generation. -/
  | staleGeneration
  /-- A write ticket or publication is in flight on the surface. -/
  | writeInFlight
  /-- The writer named is not a healthy placement of the surface at the write
  spec version named. -/
  | ineligible
  /-- The row is not in the reconciliation state the step needs. -/
  | wrongState
  /-- Some placement's floor is below the generation. -/
  | notFenced
  /-- The fence of this generation is not recorded. -/
  | fenceNotRecorded
  /-- There is no previously observed writer to return to. -/
  | noObservedWriter
  /-- The placement is not the effective writer. -/
  | notWriter
  /-- No write is in flight. -/
  | nothingInFlight
  /-- No such write was sent. -/
  | notDispatched
  /-- The store refuses the write: its generation is below the floor. -/
  | belowFloor
  /-- The generation was never issued by the row. -/
  | unissuedGeneration
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .request g c =>
    if s.removed then .removed else if s.desiredGen ≠ g then .staleGeneration
    else if s.inflight ≠ 0 then .writeInFlight
    else if eligible s c then .wrongState else .ineligible
  | .fence _ _ => .unissuedGeneration
  | .recordFence g =>
    if s.removed then .removed else if s.recon ≠ .pending then .wrongState
    else if s.desiredGen ≠ g then .staleGeneration else .notFenced
  | .confirm g =>
    if s.removed then .removed else if s.recon ≠ .pending then .wrongState
    else if s.desiredGen ≠ g then .staleGeneration
    else if s.fencedGen ≠ g then .fenceNotRecorded
    else if s.inflight ≠ 0 then .writeInFlight else .ineligible
  | .fail g =>
    if s.removed then .removed else if s.recon ≠ .pending then .wrongState else
      if s.desiredGen ≠ g then .staleGeneration else .wrongState
  | .retry g =>
    if s.removed then .removed else if s.recon ≠ .failed then .wrongState else
      if s.desiredGen ≠ g then .staleGeneration else .wrongState
  | .cancel g =>
    if s.removed then .removed else if s.recon = .ready then .wrongState
    else if s.desiredGen ≠ g then .staleGeneration else .noObservedWriter
  | .remove g =>
    if s.removed then .removed else if s.recon ≠ .ready then .wrongState
    else if s.desiredGen ≠ g then .staleGeneration else .writeInFlight
  | .openTicket _ => .notWriter
  | .closeTicket => .nothingInFlight
  | .land p g => if ⟨p, g⟩ ∈ s.dispatched then .belowFloor else .notDispatched
  | .degrade _ => .wrongState
  | .repair _ => .wrongState
  | .respec _ => .wrongState

/-- Decides whether a step is allowed, and says why not. -/
def check : State → Event → Except Refusal Unit :=
  checkWith Allowed reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace : State → List Event → List (Except Refusal Unit) × State :=
  traceWith check apply

/-! ## What backs each guard -/

/-- Every guard of every transaction on the authority row. -/
def guards : List GuardDecl :=
  [ ⟨"request", "the caller read the current desired generation", .compareAndSwap,
      "surface_write_authorities.desired_generation"⟩,
    ⟨"request", "no write is in flight", .compareAndSwap,
      "surface_write_authorities.writes_in_flight"⟩,
    ⟨"request", "the candidate is healthy at the named spec version", .lockedRow,
      "surface_placements, binding_write_revisions"⟩,
    ⟨"recordFence", "the row is pending at the generation", .compareAndSwap,
      "surface_write_authorities.desired_generation"⟩,
    ⟨"recordFence", "every placement's floor is at the generation", .stableFact,
      "store floor markers only rise"⟩,
    ⟨"confirm", "the row is pending at the generation and its fence is recorded", .compareAndSwap,
      "surface_write_authorities.fenced_generation"⟩,
    ⟨"confirm", "the desired writer is healthy at the named spec version", .lockedRow,
      "surface_placements, binding_write_revisions"⟩,
    ⟨"fail", "the row is pending at the generation", .compareAndSwap,
      "surface_write_authorities.desired_generation"⟩,
    ⟨"retry", "the row is failed at the generation", .compareAndSwap,
      "surface_write_authorities.desired_generation"⟩,
    ⟨"cancel", "the row is unconfirmed at the generation", .compareAndSwap,
      "surface_write_authorities.desired_generation"⟩,
    ⟨"remove", "the row is ready and no write is in flight", .compareAndSwap,
      "surface_write_authorities.writes_in_flight"⟩,
    ⟨"openTicket", "the placement is the effective writer", .compareAndSwap,
      "surface_write_authorities (generations, state, writes_in_flight + 1)"⟩,
    ⟨"openTicket", "the placement is healthy at the observed spec version", .lockedRow,
      "surface_placements, binding_write_revisions"⟩,
    ⟨"closeTicket", "a write is in flight", .compareAndSwap,
      "surface_write_authorities.writes_in_flight"⟩ ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- A row that is not ready is strictly ahead of what was observed, and has
  no write in flight. -/
  unready_gap : s.recon ≠ .ready → s.observedGen < s.desiredGen ∧ s.inflight = 0
  /-- A ready row's generations agree. -/
  ready_agree : s.recon = .ready → s.observedGen = s.desiredGen
  /-- The recorded fence is never ahead of the desired generation. -/
  fenced_le : s.fencedGen ≤ s.desiredGen
  /-- A recorded fence of the desired generation is real: every floor is
  there. -/
  fenced_real : s.fencedGen = s.desiredGen → allFenced s s.desiredGen
  /-- Every floor is at the observed generation: older writes are refused. -/
  floor_observed : allFenced s s.observedGen
  /-- No floor is ahead of the desired generation. -/
  floor_le : ∀ p, s.floor p ≤ s.desiredGen
  /-- The desired and observed writers are placements of the surface. -/
  writers_placed : s.desired.placement ∈ s.placements ∧
    ∀ w, s.observed = some w → w.placement ∈ s.placements
  /-- A sent write names a placement of the surface and a generation that was
  observed; if it is the observed generation, it names the observed
  placement. -/
  dispatched_bound : ∀ t ∈ s.dispatched, t.placement ∈ s.placements ∧
    t.generation ≤ s.observedGen ∧
    (t.generation = s.observedGen → ∃ w, s.observed = some w ∧ w.placement = t.placement)
  /-- The same holds of every write that landed. -/
  landed_bound : ∀ t ∈ s.landed, t.generation ≤ s.observedGen ∧
    (t.generation = s.observedGen → ∃ w, s.observed = some w ∧ w.placement = t.placement)
  /-- Writes that landed under one generation landed at one placement. -/
  landed_single : ∀ t ∈ s.landed, ∀ u ∈ s.landed,
    t.generation = u.generation → t.placement = u.placement

/-- A new authority row for a writer among the surface's placements satisfies
the invariant. -/
theorem Inv.initial {placements : List Nat} {writer : Writer}
    (placed : writer.placement ∈ placements) : Inv (State.initial placements writer) := by
  constructor <;> simp_all [State.initial, allFenced]

/-- An effective writer is the observed placement of a ready row. -/
theorem effective_some {s : State} {p : Nat} (h : effective s = some p) :
    s.recon = .ready ∧ ∃ w, s.observed = some w ∧ w.placement = p := by
  unfold effective at h
  split at h
  · split at h
    · rename_i w _ hc
      exact ⟨hc.1, w, by assumption, by simpa using h⟩
    · cases h
  · cases h

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10⟩ := inv
  cases e with
  | request g c =>
    obtain ⟨_, _, _, hc⟩ := allowed
    have := hc.1
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | fence p g =>
    simp only [Allowed] at allowed
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | recordFence g =>
    obtain ⟨_, _, _, _⟩ := allowed
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | confirm g =>
    obtain ⟨_, hp, hg, hf, _, _⟩ := allowed
    have gap := (i1 (by simp [hp])).1
    have fenced := i4 (hf.trans hg.symm)
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | fail g =>
    obtain ⟨_, hp, _⟩ := allowed
    have gap := i1 (by simp [hp])
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | retry g =>
    obtain ⟨_, hp, _⟩ := allowed
    have gap := i1 (by simp [hp])
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | cancel g =>
    obtain ⟨_, hp, _, ho⟩ := allowed
    have gap := i1 hp
    cases hobs : s.observed with
    | none => simp [hobs] at ho
    | some w =>
      have := i7.2 w hobs
      constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | remove g =>
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | openTicket p =>
    obtain ⟨hr, w, hw, rfl⟩ := effective_some allowed
    have := i7.2 w hw
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | closeTicket =>
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | land p g =>
    obtain ⟨hd, hf⟩ := allowed
    obtain ⟨hp, hle, hobs⟩ := i8 _ hd
    have hge := i5 p hp
    have heq : g = s.observedGen := Nat.le_antisymm hle (Nat.le_trans hge hf)
    constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | degrade p => constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | repair p => constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)
  | respec p => constructor <;> (try simp_all [apply, allFenced]) <;> (try grind)

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Safety -/

/-- A write can land only at the observed placement, under the observed
generation. Whatever was dispatched earlier and whatever the row is doing,
the stores of a surface accept writes for one placement at a time. -/
theorem land_only_at_observed {s : State} (inv : Inv s) {p g : Nat}
    (allowed : Allowed s (.land p g)) :
    g = s.observedGen ∧ ∃ w, s.observed = some w ∧ w.placement = p := by
  obtain ⟨hd, hf⟩ := allowed
  obtain ⟨hp, hle, hobs⟩ := inv.dispatched_bound _ hd
  have hge := inv.floor_observed p hp
  have heq : g = s.observedGen := Nat.le_antisymm hle (Nat.le_trans hge hf)
  exact ⟨heq, hobs heq⟩

/-- Any two writes that ever landed under one generation landed at one
placement. -/
theorem one_writer_per_generation {s : State} (inv : Inv s) {t u : Ticket}
    (ht : t ∈ s.landed) (hu : u ∈ s.landed) (same : t.generation = u.generation) :
    t.placement = u.placement :=
  inv.landed_single t ht u hu same

/-- A row that is not ready has no writer: no ticket can be opened. -/
theorem effective_none_unless_ready {s : State} (unready : s.recon ≠ .ready) :
    effective s = none := by
  match h : effective s with
  | none => rfl
  | some _ => exact absurd (effective_some h).1 unready

/-- Once the fence of an unconfirmed generation is recorded, no write lands at
any placement until a writer is confirmed: doubt means zero writers. -/
theorem fenced_pending_lands_nothing {s : State} (inv : Inv s) (unready : s.recon ≠ .ready)
    (fenced : s.fencedGen = s.desiredGen) (p g : Nat) : ¬ Allowed s (.land p g) := by
  rintro ⟨hd, hf⟩
  obtain ⟨hp, hle, _⟩ := inv.dispatched_bound _ hd
  have fencedAt : s.desiredGen ≤ s.floor p := inv.fenced_real fenced p hp
  have gap := (inv.unready_gap unready).1
  have hle : g ≤ s.observedGen := hle
  omega

/-- A write dispatched under an older generation is refused by its store once
a newer generation is confirmed. -/
theorem superseded_write_refused {s : State} (inv : Inv s) {t : Ticket} (sent : t ∈ s.dispatched)
    (older : t.generation < s.observedGen) : ¬ Allowed s (.land t.placement t.generation) := by
  rintro ⟨_, hf⟩
  have := inv.floor_observed t.placement (inv.dispatched_bound t sent).1
  omega

/-- Of two promotions that read the same desired generation, the second is
refused. -/
theorem request_one_winner {s : State} {g : Nat} {c c' : Writer}
    (first : Allowed s (.request g c)) : ¬ Allowed (apply s (.request g c)) (.request g c') := by
  obtain ⟨_, hg, _, _⟩ := first
  rintro ⟨_, hg', _, _⟩
  simp only [apply] at hg'
  omega

/-- While a write is in flight, no promotion and no removal is admitted. -/
theorem ticket_blocks_promotion {s : State} (busy : 0 < s.inflight) (g : Nat) (c : Writer) :
    ¬ Allowed s (.request g c) ∧ ¬ Allowed s (.remove g) ∧ ¬ Allowed s (.confirm g) := by
  refine ⟨?_, ?_, ?_⟩ <;> simp only [Allowed] <;> omega

/-- A ticket opened at the effective writer can land: the fence never locks
out the writer it protects. -/
theorem effective_write_lands {s : State} (inv : Inv s) {p : Nat} (writer : effective s = some p) :
    Allowed (apply s (.openTicket p)) (.land p s.observedGen) := by
  have ready := (effective_some writer).1
  have := inv.ready_agree ready
  have := inv.floor_le p
  simp only [Allowed, apply, List.mem_cons, true_or, true_and]
  omega

/-! ## Exits -/

/-- The controller can raise the floor of every listed placement to a
generation the row has issued, changing nothing else. -/
theorem can_fence (g : Nat) (l : List Nat) :
    ∀ s : State, g ≤ s.desiredGen →
      ∃ floor, Star Step s { s with floor := floor } ∧
        (∀ p ∈ l, g ≤ floor p) ∧ ∀ p, s.floor p ≤ floor p := by
  induction l with
  | nil => exact fun s _ => ⟨s.floor, .refl s, by simp, fun _ => Nat.le_refl _⟩
  | cons q rest ih =>
    intro s issued
    obtain ⟨floor, run, done, grew⟩ := ih s issued
    refine ⟨fun r => if r = q then max (floor r) g else floor r,
      .tail run ⟨.fence q g, issued, rfl⟩, ?_, ?_⟩
    · intro p hp
      by_cases h : p = q
      · simp only [h, ↓reduceIte]
        exact Nat.le_max_right _ _
      · simp only [h, ↓reduceIte]
        exact done p (by simpa [h] using hp)
    · intro p
      have := grew p
      by_cases h : p = q
      · simp only [h, ↓reduceIte]
        exact Nat.le_trans (h ▸ this) (Nat.le_max_left _ _)
      · simpa only [h, ↓reduceIte] using this

/-- From every reachable state that is not removed, the row can be reconciled
to `ready`: a pending or failed promotion is never a dead end. The run
repairs the desired placement, asks for it at its current write spec version,
fences every placement, records the fence, and confirms. -/
theorem can_become_ready {s : State} (inv : Inv s) (live : s.removed = false) :
    CanReach Step (fun t => t.recon = .ready ∧ t.removed = false) s := by
  by_cases ready : s.recon = .ready
  · exact .now ⟨ready, live⟩
  · have idle := (inv.unready_gap ready).2
    have placed := inv.writers_placed.1
    let w : Writer := ⟨s.desired.placement, s.spec s.desired.placement, s.desired.binding⟩
    let s1 := apply s (.repair s.desired.placement)
    have e1 : Step s s1 := ⟨_, (by unfold Allowed; trivial), rfl⟩
    have ok : eligible s1 w := ⟨placed, by simp [s1, apply, w], rfl⟩
    let s2 := apply s1 (.request s.desiredGen w)
    have e2 : Step s1 s2 := ⟨_, (by unfold Allowed; exact ⟨live, rfl, idle, ok⟩), rfl⟩
    obtain ⟨floor, run, done, _⟩ := can_fence s2.desiredGen s2.placements s2 (Nat.le_refl _)
    let s3 : State := { s2 with floor := floor }
    let s4 := apply s3 (.recordFence s2.desiredGen)
    have e4 : Step s3 s4 := ⟨_, (by unfold Allowed; exact ⟨live, rfl, rfl, done⟩), rfl⟩
    let s5 := apply s4 (.confirm s2.desiredGen)
    have e5 : Step s4 s5 :=
      ⟨_, (by unfold Allowed; exact ⟨live, rfl, rfl, rfl, idle, ok⟩), rfl⟩
    exact ⟨s5, .tail (.tail (Star.head e1 (Star.head e2 run)) e4) e5, rfl, live⟩

/-- Every open write can be closed. -/
theorem can_drain : ∀ (n : Nat) (s : State), s.inflight = n →
    Star Step s { s with inflight := 0 } := by
  intro n
  induction n with
  | zero => intro s h; rw [← h]; exact .refl s
  | succ k ih =>
    intro s h
    have e : Step s (apply s .closeTicket) := ⟨_, by simp [Allowed, h], rfl⟩
    exact Star.head e (ih _ (by simp [apply, h]))

/-- From every reachable state the row can be removed: the surface can always
be retired, whatever promotion was under way. -/
theorem can_remove {s : State} (inv : Inv s) : CanReach Step (fun t => t.removed = true) s := by
  by_cases gone : s.removed = true
  · exact .now gone
  · obtain ⟨t, run, ready, live⟩ := can_become_ready inv (by simpa using gone)
    let u : State := { t with inflight := 0 }
    have drained : Star Step t u := can_drain t.inflight t rfl
    have e : Step u (apply u (.remove u.desiredGen)) :=
      ⟨_, (by unfold Allowed; exact ⟨live, ready, rfl, rfl⟩), rfl⟩
    exact ⟨_, .tail (run.trans drained) e, rfl⟩

/-! ## Why the fence is required -/

/-- The guard with the fence requirement of `confirm` dropped: the observed
half moves as soon as the candidate is eligible. -/
def AllowedUnfenced (s : State) : Event → Prop
  | .confirm g =>
    s.removed = false ∧ s.recon = .pending ∧ s.desiredGen = g ∧ s.inflight = 0 ∧
      eligible s s.desired
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedUnfenced s e) := by
  cases e <;> unfold AllowedUnfenced <;> infer_instance

/-- One step under the weakened guard. -/
def StepUnfenced (s t : State) : Prop :=
  ∃ e, AllowedUnfenced s e ∧ t = apply s e

/-- The schedule of the counterexample: placement 1 becomes the writer and
sends a write that is still on its way; placement 2 is promoted and confirmed
with no fence; placement 2 sends a write. -/
def unfencedSchedule : List Event :=
  [ .fence 1 1, .fence 2 1, .recordFence 1, .confirm 1, .openTicket 1, .closeTicket,
    .request 1 ⟨2, 0, 0⟩, .confirm 2, .openTicket 2 ]

/-- Without the fence, a write dispatched to the old writer lands after the
new writer was confirmed, while the new writer's own write lands too: two
placements of one surface take writes. -/
theorem unfenced_confirm_two_writers :
    ∃ s, Star StepUnfenced (State.initial [1, 2] ⟨1, 0, 0⟩) s ∧
      (s.observed.map (·.placement)) = some 2 ∧
      AllowedUnfenced s (.land 1 1) ∧ AllowedUnfenced s (.land 2 2) :=
  ⟨run apply (State.initial [1, 2] ⟨1, 0, 0⟩) unfencedSchedule,
    star_run (allowed := AllowedUnfenced) (by decide), by decide, by decide, by decide⟩

end Hub.Publish.Authority
