import Hub.Job
import Hub.Store
import Hub.Sql.Guard

/-!
# Placement scan, replication, repair, and drain

A surface's objects can be stored on several placements. A placement that
is marked `complete` is trusted by the read path to hold every live object
(`Hub.Delivery.Placement`), and a placement can be drained and removed.
This module specifies the controller that makes a placement complete, keeps
it so, and takes it away, and proves three things: a placement marked
complete holds every live catalogue object; draining never loses the last
copy; and a scan that crashed is taken over and its late writes are
refused.

## What is modelled

* The **catalogue**: the `live` objects (key and body identity: hash and
  size) and every object ever admitted (`known`). Objects are immutable: a
  key's bytes never change, and a key is never reused for other bytes.
* Each placement's **status**: `syncing`, `complete`, `draining`, or
  `removed`; its **store** (what the provider physically holds); and its
  **evidence** (the presence rows in SQL: key, hash, and size as verified
  beside the storage).
* The **scan operations**: one `Hub.Job` row per scan pass of a placement,
  identified by the placement and an operation version. The row's claim
  number is the fence. A claim lasts 600 seconds and is renewed by a
  heartbeat every 60 (`Hub.Job.Timing.placementScan`,
  `Hub.Lease.Timing.placementScan`).

## The rules

* **Every evidence write is fenced.** `observe` (record a verified
  presence), `refute` (remove a presence that failed verification and
  demote the placement), and `markComplete` each compare the scan's claim
  number in their own transaction. A scan that was taken over writes
  nothing.
* **Evidence is verified.** A presence row is written only for an object
  whose bytes were hashed at that placement and match the catalogue's hash
  and size.
* **Complete means all of it.** `markComplete` requires a presence row with
  matching hash and size for every live catalogue object.
* **New objects reach complete placements first.** `admit` adds an object
  to the live catalogue only after its bytes are on every complete
  placement, and writes those presence rows in the same transaction. A
  complete placement is therefore never made incomplete by a publication.
* **Copies go through the per-key guard.** A replication or repair copy is
  a guarded operation on the destination key whose intent binds the key and
  the catalogue's hash and size, with the scan's request identity as the
  operation identifier (`Hub.Runtime.Mutation`). The copy phase is not
  fenced by the scan claim, and does not need to be: the only bytes a
  guarded copy can leave under a key are that key's catalogued bytes
  (`copy_keeps_content`), a repeat is answered from the receipt, and a
  request still in flight cannot land after the guard has settled
  (`Hub.Effect`). A raw, unguarded PUT has none of these properties
  (`Hub.Runtime.Counterexample.raw_copy_corrupts_complete`).
* **Replication is immutable-first** (`order`): content-addressed objects
  are copied before the pointers that name them, so a reader of the
  destination never follows a pointer to a missing object.
* **A live object is never evicted from a placement that is not draining.**
  `evict` removes a live object only from a draining placement, and only
  when another placement that is neither draining nor removed holds a
  verified presence for it. Objects that are no longer live may be removed
  anywhere.
* **Drain.** `startDrain` takes a placement out of service; it is one-way.
  `remove` deletes the placement only when every live object has a verified
  presence on another placement that is neither draining nor removed.

This module's drain is a bare transition with no actor, and its provider
never loses an object. `Hub.Runtime.Drain` specifies the rest: the policy
that authorizes a drain, the controller operation that executes it, a
provider that loses objects, repair, and the proof that a live object
always has a verified copy physically present on a placement in service.

## What backs each guard

See `guards`. The fenced writes compare the scan row's claim number in the
same transaction. `markComplete`, `admit`, `evict`, and `remove` each read
rows of other tables (every live object has a presence; every complete
placement has the new object; another placement has a presence). Those
facts can be falsified by a concurrent transaction, so all four, and
`startDrain`, lock the surface's placement guard row first. `observe` reads
the object's catalogue row, which is immutable.

## Assumptions

* Only the Hub writes a placement's keys, and only through the steps here.
  A provider that loses objects by itself is outside the model; `refute` is
  the response when a scan detects it.
* A guarded copy leaves only the bytes its intent names (the guard verifies
  the digest while streaming).

## Theorems

* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay takes only steps of the protocol.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `complete_serves_live`: a placement marked complete physically holds
  every live object with the catalogued hash and size.
* `last_copy_kept`: every live object is held by some placement that has
  not been removed.
* `complete_never_evicts_live`: no live object can be evicted from a
  placement that is syncing or complete.
* `remove_needs_other_copies`: a placement is removed only when every live
  object is verified elsewhere.
* `copy_keeps_content`: a guarded copy cannot change the bytes under a key
  that already holds its catalogued object.
* `takeover_refuses_late_writes`: after a scan is taken over, the previous
  owner's evidence writes and completion are refused.
* `evidence_needs_claim`: every evidence write names a claim that currently
  owns the scan.
* `order_immutables_first`, `order_same_objects`: replication order copies
  every immutable object before any pointer, and omits nothing.
-/

namespace Hub.Runtime.Placement

open Hub.Store (Body)

/-! ## State -/

/-- A placement's lifecycle. -/
inductive Status where
  /-- Being filled or repaired; not trusted to hold everything. -/
  | syncing
  /-- Holds every live object. -/
  | complete
  /-- Being emptied; not readable, not a source of truth. -/
  | draining
  /-- Gone. -/
  | removed
  deriving DecidableEq, Repr

/-- Whether a placement is in service: syncing or complete. -/
def Status.active : Status → Bool
  | .syncing | .complete => true
  | _ => false

variable {π κ ω : Type}

/-- The function `f` with its value at `p` replaced. -/
def put {α : Type} [DecidableEq π] (f : π → α) (p : π) (v : α) : π → α :=
  fun q => if q = p then v else f q

/-- A store with one key of one placement replaced. -/
def write [DecidableEq π] [DecidableEq κ] (store : π → κ → Option Body) (p : π) (k : κ)
    (v : Option Body) : π → κ → Option Body :=
  put store p fun j => if j = k then v else store p j

/-- The catalogue, the placements, and the scan operations. -/
structure State (π κ ω : Type) where
  /-- The placements that exist or existed. -/
  placements : List π
  /-- The live catalogue objects: key, and hash and size. -/
  live : List (κ × Body)
  /-- Every object ever admitted. Bookkeeping: it stands for keys that are
  never reused for other bytes. -/
  known : List (κ × Body)
  /-- Each placement's status. -/
  status : π → Status
  /-- What each placement's provider holds. -/
  store : π → κ → Option Body
  /-- Each placement's presence rows. -/
  evidence : π → List (κ × Body)
  /-- The scan operations, by placement and operation version. -/
  scans : Hub.Job.State (π × Nat) ω Unit Unit

/-- Empty placements, all syncing, and an empty catalogue. -/
def State.initial [DecidableEq π] (placements : List π) : State π κ ω :=
  { placements := placements, live := [], known := []
    status := fun p => if p ∈ placements then .syncing else .removed
    store := fun _ _ => none, evidence := fun _ => [], scans := Hub.Job.State.initial }

/-- One step. -/
inductive Event (π κ ω : Type) where
  /-- A step of a scan operation's job row: submit, claim, heartbeat,
  complete, fail, crash, and the rest. -/
  | scan (event : Hub.Job.Event (π × Nat) ω Unit Unit)
  /-- A client upload lands on a placement under a key not yet catalogued. -/
  | upload (placement : π) (key : κ) (body : Body)
  /-- A publication adds an object to the live catalogue. -/
  | admit (key : κ) (body : Body)
  /-- An object leaves the live catalogue. -/
  | retire (key : κ)
  /-- A guarded replication or repair copy lands on a placement. -/
  | copy (placement : π) (key : κ) (body : Body)
  /-- The scan records a verified presence. -/
  | observe (placement : π) (operation claim : Nat) (key : κ) (body : Body)
  /-- The scan removes a presence that failed verification and demotes the
  placement. -/
  | refute (placement : π) (operation claim : Nat) (key : κ)
  /-- The scan marks the placement complete. -/
  | markComplete (placement : π) (operation claim : Nat)
  /-- An operator takes the placement out of service. -/
  | startDrain (placement : π)
  /-- An object is deleted from a placement. -/
  | evict (placement : π) (key : κ)
  /-- The placement is removed. -/
  | remove (placement : π)

section Steps

variable [DecidableEq π] [DecidableEq κ]

/-- Whether a claim number currently owns a placement's scan operation. -/
def Owns (s : State π κ ω) (p : π) (operation claim : Nat) : Prop :=
  Hub.Job.Has s.scans (p, operation) (Hub.Job.owned claim)

/-- Ownership is decided by looking through the scan table. -/
instance (s : State π κ ω) (p : π) (operation claim : Nat) :
    Decidable (Owns s p operation claim) := by
  unfold Owns; infer_instance

/-- Whether an object has a verified presence on a placement other than `p`
that is in service. -/
def heldElsewhere (s : State π κ ω) (p : π) (x : κ × Body) : Bool :=
  s.placements.any fun q => decide (q ≠ p) && (s.status q).active && decide (x ∈ s.evidence q)

/-- When a step may happen. -/
def Allowed (tm : Hub.Job.Timing) (s : State π κ ω) : Event π κ ω → Prop
  | .scan e => Hub.Job.Allowed tm s.scans e
  | .upload p k _ => (s.status p).active = true ∧ ∀ x ∈ s.known, x.1 ≠ k
  | .admit k b =>
    (∀ x ∈ s.known, x.1 ≠ k) ∧
      (∃ p, p ∈ s.placements ∧ (s.status p).active = true ∧ s.store p k = some b) ∧
      ∀ p ∈ s.placements, s.status p = .complete → s.store p k = some b
  | .retire _ => True
  | .copy p k b => (s.status p).active = true ∧ (k, b) ∈ s.known
  | .observe p operation claim k b =>
    Owns s p operation claim ∧ (s.status p).active = true ∧ s.store p k = some b ∧
      (k, b) ∈ s.known
  | .refute p operation claim _ => Owns s p operation claim ∧ (s.status p).active = true
  | .markComplete p operation claim =>
    Owns s p operation claim ∧ s.status p = .syncing ∧ ∀ x ∈ s.live, x ∈ s.evidence p
  | .startDrain p => (s.status p).active = true
  | .evict p k =>
    s.status p ≠ .removed ∧
      ∀ x ∈ s.live, x.1 = k → s.status p = .draining ∧ heldElsewhere s p x = true
  | .remove p => s.status p = .draining ∧ ∀ x ∈ s.live, heldElsewhere s p x = true

/-- Whether a step is allowed is decidable. -/
instance (tm : Hub.Job.Timing) (s : State π κ ω) (e : Event π κ ω) :
    Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed Owns <;> infer_instance

/-- What a step does. -/
def apply (tm : Hub.Job.Timing) (s : State π κ ω) : Event π κ ω → State π κ ω
  | .scan e => { s with scans := Hub.Job.apply tm s.scans e }
  | .upload p k b => { s with store := write s.store p k (some b) }
  | .admit k b =>
    { s with
      live := (k, b) :: s.live
      known := (k, b) :: s.known
      evidence := fun p =>
        if s.status p = .complete then (k, b) :: s.evidence p else s.evidence p }
  | .retire k => { s with live := s.live.filter fun x => decide (x.1 ≠ k) }
  | .copy p k b => { s with store := write s.store p k (some b) }
  | .observe p _ _ k b => { s with evidence := put s.evidence p ((k, b) :: s.evidence p) }
  | .refute p _ _ k =>
    { s with
      evidence := put s.evidence p ((s.evidence p).filter fun x => decide (x.1 ≠ k))
      status := put s.status p .syncing }
  | .markComplete p _ _ => { s with status := put s.status p .complete }
  | .startDrain p => { s with status := put s.status p .draining }
  | .evict p k => { s with store := write s.store p k none }
  | .remove p =>
    { s with status := put s.status p .removed, store := put s.store p fun _ => none }

/-- One step of the system. -/
def Step (tm : Hub.Job.Timing) (s t : State π κ ω) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- What backs each guard. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "observe", guard := "the claim number owns the scan operation",
     backing := .compareAndSwap, row := "placement_scan_claims.claims" },
   { transition := "observe", guard := "the placement is in service",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "observe", guard := "the object is catalogued with this hash and size",
     backing := .stableFact, row := "catalogue object rows are immutable" },
   { transition := "refute", guard := "the claim number owns the scan operation",
     backing := .compareAndSwap, row := "placement_scan_claims.claims" },
   { transition := "markComplete", guard := "the claim number owns the scan operation",
     backing := .compareAndSwap, row := "placement_scan_claims.claims" },
   { transition := "markComplete", guard := "every live object has a matching presence",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "admit", guard := "every complete placement holds the object",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "admit", guard := "the key was never catalogued",
     backing := .uniqueKey, row := "catalogue.key" },
   { transition := "startDrain", guard := "the placement is in service",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "evict", guard := "the object is not live, or is verified elsewhere",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "remove", guard := "every live object is verified elsewhere",
     backing := .sharedGuardRow, row := "surface placement guard row" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The scan operation's job row refused, for its own reason. -/
  | scan (why : Hub.Job.Refusal)
  /-- The placement is not syncing or complete. -/
  | notInService
  /-- The key is already catalogued. -/
  | keyKnown
  /-- Admit: no placement in service holds the bytes. -/
  | notStored
  /-- Admit: a complete placement does not hold the bytes. -/
  | completePlacementLacks
  /-- The object is not catalogued with this hash and size. -/
  | unknownObject
  /-- The claim number does not own the scan operation: it was taken over,
  it finished, or it never existed. -/
  | notOwner
  /-- Observe: the placement does not hold these bytes. -/
  | notPresent
  /-- Mark complete: the placement is not syncing. -/
  | notSyncing
  /-- Mark complete: a live object has no matching presence. -/
  | missingEvidence
  /-- Evict or remove: the placement has been removed, or is not draining. -/
  | notDraining
  /-- Evict or remove: a live object has no verified presence elsewhere. -/
  | lastCopy
  deriving DecidableEq, Repr

/-- The reason attached to the first diagnostic that fails. -/
def firstFailure (fallback : Refusal) : List (Bool × Refusal) → Refusal
  | [] => fallback
  | (ok, why) :: rest => if ok then firstFailure fallback rest else why

/-- The reason a refused step is refused. -/
def reason (tm : Hub.Job.Timing) (s : State π κ ω) : Event π κ ω → Refusal
  | .scan e => .scan (Hub.Job.reason tm s.scans e)
  | .upload p _ _ => firstFailure .keyKnown [((s.status p).active, .notInService)]
  | .admit k b =>
    firstFailure .completePlacementLacks
      [(decide (∀ x ∈ s.known, x.1 ≠ k), .keyKnown),
       (decide (∃ p, p ∈ s.placements ∧ (s.status p).active = true ∧ s.store p k = some b),
         .notStored)]
  | .retire _ => .unknownObject
  | .copy p _ _ => firstFailure .unknownObject [((s.status p).active, .notInService)]
  | .observe p operation claim k b =>
    firstFailure .unknownObject
      [(decide (Owns s p operation claim), .notOwner),
       ((s.status p).active, .notInService),
       (decide (s.store p k = some b), .notPresent)]
  | .refute p operation claim _ =>
    firstFailure .notInService [(decide (Owns s p operation claim), .notOwner)]
  | .markComplete p operation claim =>
    firstFailure .missingEvidence
      [(decide (Owns s p operation claim), .notOwner),
       (decide (s.status p = .syncing), .notSyncing)]
  | .startDrain _ => .notInService
  | .evict p _ =>
    firstFailure .lastCopy
      [(decide (s.status p ≠ .removed), .notDraining),
       (decide (s.status p = .draining), .lastCopy)]
  | .remove p => firstFailure .lastCopy [(decide (s.status p = .draining), .notDraining)]

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Hub.Job.Timing) (s : State π κ ω) (e : Event π κ ω) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Hub.Job.Timing} {s : State π κ ω} {e : Event π κ ω} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps, recording for each whether it was accepted. A refused
step changes nothing and the replay continues. -/
def run (tm : Hub.Job.Timing) (s : State π κ ω) :
    List (Event π κ ω) → List (Option Refusal) × State π κ ω
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (none :: (run tm (apply tm s e) rest).1, (run tm (apply tm s e) rest).2)
    | .error why => (some why :: (run tm s rest).1, (run tm s rest).2)

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Hub.Job.Timing) :
    ∀ (events : List (Event π κ ω)) (s : State π κ ω), Star (Step tm) s (run tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [run]
    split
    · next accepted => exact Star.head ⟨e, check_iff.mp accepted, rfl⟩ (run_reaches tm rest _)
    · exact run_reaches tm rest s

/-! ## The invariant -/

variable {tm : Hub.Job.Timing}

/-- What holds in every reachable state. -/
structure Inv (tm : Hub.Job.Timing) (s : State π κ ω) : Prop where
  /-- The scan operations satisfy the job invariant. -/
  scans : Hub.Job.Inv tm s.scans
  /-- A key has one catalogued body. -/
  unique : ∀ x ∈ s.known, ∀ y ∈ s.known, x.1 = y.1 → x.2 = y.2
  /-- Every live object is catalogued. -/
  sub : ∀ x ∈ s.live, x ∈ s.known
  /-- A placement that is not listed is removed. -/
  listed : ∀ p, p ∉ s.placements → s.status p = .removed
  /-- Every presence row is for a catalogued object. -/
  evident : ∀ p, ∀ x ∈ s.evidence p, x ∈ s.known
  /-- On a placement in service, a presence row for a live object is true:
  the provider holds those bytes. -/
  truthful : ∀ p, (s.status p).active = true → ∀ x ∈ s.evidence p, x ∈ s.live →
    s.store p x.1 = some x.2
  /-- A complete placement has a presence row for every live object. -/
  whole : ∀ p, s.status p = .complete → ∀ x ∈ s.live, x ∈ s.evidence p
  /-- Every live object is held by a placement that has not been removed. -/
  kept : ∀ x ∈ s.live, ∃ p, s.status p ≠ .removed ∧ s.store p x.1 = some x.2

omit [DecidableEq κ] in
/-- The empty catalogue satisfies the invariant. -/
theorem Inv.initial (tm : Hub.Job.Timing) (placements : List π) :
    Inv tm (State.initial placements : State π κ ω) where
  scans := Hub.Job.Inv.initial tm
  unique := fun _ h => by simp [State.initial] at h
  sub := fun _ h => by simp [State.initial] at h
  listed := fun p out => by
    have absent : p ∉ placements := out
    simp [State.initial, absent]
  evident := fun _ _ h => by simp [State.initial] at h
  truthful := fun _ _ _ h => by simp [State.initial] at h
  whole := fun _ _ _ h => by simp [State.initial] at h
  kept := fun _ h => by simp [State.initial] at h

omit [DecidableEq κ] in
/-- A placement that is in service is listed. -/
theorem Inv.active_listed {s : State π κ ω} (inv : Inv tm s) {p : π}
    (active : (s.status p).active = true) : p ∈ s.placements := by
  apply Decidable.byContradiction
  intro out
  rw [inv.listed p out] at active
  cases active

/-- What `heldElsewhere` means. -/
theorem heldElsewhere_iff {s : State π κ ω} {p : π} {x : κ × Body} :
    heldElsewhere s p x = true ↔
      ∃ q, q ∈ s.placements ∧ q ≠ p ∧ (s.status q).active = true ∧ x ∈ s.evidence q := by
  simp [heldElsewhere, and_assoc]

/-- A store write changes one key of one placement. -/
theorem write_get (store : π → κ → Option Body) (p q : π) (k j : κ) (v : Option Body) :
    write store p k v q j = if q = p ∧ j = k then v else store q j := by
  unfold write put
  by_cases hq : q = p
  · subst hq
    by_cases hj : j = k <;> simp [hj]
  · simp [hq]

/-- Every step keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State π κ ω} (inv : Inv tm s) (step : Step tm s t) :
    Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | scan e =>
    exact { inv with scans := inv.scans.step valid ⟨e, allowed, rfl⟩ }
  | upload p k b =>
    obtain ⟨_, fresh⟩ := allowed
    refine { inv with truthful := fun q active x hx lives => ?_, kept := fun x hx => ?_ }
    · have other : x.1 ≠ k := fresh x (inv.evident q x hx)
      simp only [apply, write_get, other, and_false, ite_false]
      exact inv.truthful q active x hx lives
    · obtain ⟨q, here, holds⟩ := inv.kept x hx
      have other : x.1 ≠ k := fresh x (inv.sub x hx)
      exact ⟨q, here, by simp only [apply, write_get, other, and_false, ite_false]; exact holds⟩
  | admit k b =>
    obtain ⟨fresh, ⟨holder, _, serving, held⟩, everywhere⟩ := allowed
    refine { scans := inv.scans, unique := ?_, sub := ?_, listed := inv.listed, evident := ?_,
             truthful := ?_, whole := ?_, kept := ?_ }
    · intro x hx y hy same
      rcases List.mem_cons.mp hx with rfl | oldx <;> rcases List.mem_cons.mp hy with rfl | oldy
      · rfl
      · exact absurd same.symm (fresh y oldy)
      · exact absurd same (fresh x oldx)
      · exact inv.unique x oldx y oldy same
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | old
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (inv.sub x old)
    · intro p x hx
      simp only [apply] at hx
      split at hx
      · rcases List.mem_cons.mp hx with rfl | old
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (inv.evident p x old)
      · exact List.mem_cons_of_mem _ (inv.evident p x hx)
    · intro p active x hx lives
      simp only [apply] at hx lives ⊢
      have old_case : x ∈ s.evidence p → s.store p x.1 = some x.2 := fun old => by
        have other : x.1 ≠ k := fresh x (inv.evident p x old)
        rcases List.mem_cons.mp lives with rfl | was
        · exact absurd rfl other
        · exact inv.truthful p active x old was
      split at hx
      · next full =>
        rcases List.mem_cons.mp hx with rfl | old
        · exact everywhere p (inv.active_listed active) full
        · exact old_case old
      · exact old_case hx
    · intro p full x hx
      have full' : s.status p = .complete := full
      simp only [apply] at hx ⊢
      split
      · rcases List.mem_cons.mp hx with rfl | old
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (inv.whole p full' x old)
      · next other => exact absurd full' other
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | old
      · refine ⟨holder, fun gone => ?_, held⟩
        have gone' : s.status holder = .removed := gone
        rw [gone'] at serving
        cases serving
      · exact inv.kept x old
  | retire k =>
    refine { inv with
      sub := fun x hx => inv.sub x (List.mem_filter.mp hx).1
      truthful := fun p active x hx lives =>
        inv.truthful p active x hx (List.mem_filter.mp lives).1
      whole := fun p full x hx => inv.whole p full x (List.mem_filter.mp hx).1
      kept := fun x hx => inv.kept x (List.mem_filter.mp hx).1 }
  | copy p k b =>
    obtain ⟨_, catalogued⟩ := allowed
    refine { inv with truthful := fun q active x hx lives => ?_, kept := fun x hx => ?_ }
    · simp only [apply, write_get]
      split
      · next hit =>
        have same := inv.unique x (inv.sub x lives) (k, b) catalogued hit.2
        exact congrArg some same.symm
      · exact inv.truthful q active x hx lives
    · obtain ⟨q, here, holds⟩ := inv.kept x hx
      refine ⟨q, here, ?_⟩
      simp only [apply, write_get]
      split
      · next hit =>
        have same := inv.unique x (inv.sub x hx) (k, b) catalogued hit.2
        exact congrArg some same.symm
      · exact holds
  | observe p operation claim k b =>
    obtain ⟨_, _, present, catalogued⟩ := allowed
    refine { inv with
      evident := fun q x hx => ?_
      truthful := fun q active x hx lives => ?_
      whole := fun q full x hx => ?_ }
    · simp only [apply, put] at hx
      split at hx
      · rcases List.mem_cons.mp hx with rfl | old
        · exact catalogued
        · next same => exact inv.evident p x old
      · exact inv.evident q x hx
    · simp only [apply, put] at hx
      split at hx
      · next same =>
        subst same
        rcases List.mem_cons.mp hx with rfl | old
        · exact present
        · exact inv.truthful q active x old lives
      · exact inv.truthful q active x hx lives
    · simp only [apply, put]
      split
      · next same =>
        subst same
        exact List.mem_cons_of_mem _ (inv.whole q full x hx)
      · exact inv.whole q full x hx
  | refute p operation claim k =>
    obtain ⟨_, serving⟩ := allowed
    refine { inv with
      listed := fun q out => ?_
      evident := fun q x hx => ?_
      truthful := fun q active x hx lives => ?_
      whole := fun q full x hx => ?_
      kept := fun x hx => by
        obtain ⟨q, here, holds⟩ := inv.kept x hx
        refine ⟨q, ?_, holds⟩
        simp only [apply, put]
        split
        · exact fun h => nomatch h
        · exact here }
    · have other : q ≠ p := fun same => out (by rw [same]; exact inv.active_listed serving)
      simp only [apply, put, other, ite_false]
      exact inv.listed q out
    · simp only [apply, put] at hx
      split at hx
      · next same =>
        subst same
        exact inv.evident q x (List.mem_filter.mp hx).1
      · exact inv.evident q x hx
    · simp only [apply, put] at hx active
      split at hx
      · next same =>
        subst same
        exact inv.truthful q serving x (List.mem_filter.mp hx).1 lives
      · next other =>
        simp only [other, ite_false] at active
        exact inv.truthful q active x hx lives
    · simp only [apply, put] at full ⊢
      split at full
      · cases full
      · next other =>
        simp only [other, ite_false]
        exact inv.whole q full x hx
  | markComplete p operation claim =>
    obtain ⟨_, syncing, all⟩ := allowed
    have serving : (s.status p).active = true := by rw [syncing]; rfl
    refine { inv with
      listed := fun q out => ?_
      truthful := fun q active x hx lives => ?_
      whole := fun q full x hx => ?_
      kept := fun x hx => by
        obtain ⟨q, here, holds⟩ := inv.kept x hx
        refine ⟨q, ?_, holds⟩
        simp only [apply, put]
        split
        · exact fun h => nomatch h
        · exact here }
    · have other : q ≠ p := fun same => out (by rw [same]; exact inv.active_listed serving)
      simp only [apply, put, other, ite_false]
      exact inv.listed q out
    · simp only [apply, put] at active
      split at active
      · next same =>
        subst same
        exact inv.truthful q serving x hx lives
      · exact inv.truthful q active x hx lives
    · simp only [apply, put] at full
      split at full
      · next same =>
        subst same
        exact all x hx
      · exact inv.whole q full x hx
  | startDrain p =>
    have serving : (s.status p).active = true := allowed
    refine { inv with
      listed := fun q out => ?_
      truthful := fun q active x hx lives => ?_
      whole := fun q full x hx => ?_
      kept := fun x hx => ?_ }
    · have other : q ≠ p := fun same => out (by rw [same]; exact inv.active_listed serving)
      simp only [apply, put, other, ite_false]
      exact inv.listed q out
    · simp only [apply, put] at active
      split at active
      · cases active
      · exact inv.truthful q active x hx lives
    · simp only [apply, put] at full
      split at full
      · cases full
      · exact inv.whole q full x hx
    · obtain ⟨q, here, holds⟩ := inv.kept x hx
      refine ⟨q, ?_, holds⟩
      simp only [apply, put]
      split
      · exact fun h => nomatch h
      · exact here
  | evict p k =>
    obtain ⟨_, guard⟩ := allowed
    refine { inv with truthful := fun q active x hx lives => ?_, kept := fun x hx => ?_ }
    · simp only [apply, write_get]
      split
      · next hit =>
        obtain ⟨rfl, named⟩ := hit
        have draining := (guard x lives named).1
        have active' : (s.status q).active = true := active
        rw [draining] at active'
        cases active'
      · exact inv.truthful q active x hx lives
    · by_cases named : x.1 = k
      · obtain ⟨_, elsewhere⟩ := guard x hx named
        obtain ⟨q, _, other, active, shown⟩ := heldElsewhere_iff.mp elsewhere
        refine ⟨q, fun gone => ?_, ?_⟩
        · have gone' : s.status q = .removed := gone
          rw [gone'] at active
          cases active
        · simp only [apply, write_get, other, false_and, ite_false]
          exact inv.truthful q active x shown hx
      · obtain ⟨q, here, holds⟩ := inv.kept x hx
        exact ⟨q, here, by simp only [apply, write_get, named, and_false, ite_false]; exact holds⟩
  | remove p =>
    obtain ⟨draining, guard⟩ := allowed
    refine { inv with
      listed := fun q out => ?_
      truthful := fun q active x hx lives => ?_
      whole := fun q full x hx => ?_
      kept := fun x hx => ?_ }
    · simp only [apply, put]
      split
      · rfl
      · exact inv.listed q out
    · simp only [apply, put] at active ⊢
      split at active
      · cases active
      · next other =>
        simp only [other, ite_false]
        exact inv.truthful q active x hx lives
    · simp only [apply, put] at full
      split at full
      · cases full
      · exact inv.whole q full x hx
    · obtain ⟨q, _, other, active, shown⟩ := heldElsewhere_iff.mp (guard x hx)
      refine ⟨q, ?_, ?_⟩
      · simp only [apply, put, other, ite_false]
        intro gone
        rw [gone] at active
        cases active
      · simp only [apply, put, other, ite_false]
        exact inv.truthful q active x shown hx

/-- The invariant holds in every reachable state. -/
theorem Inv.reach (valid : tm.Valid) {placements : List π} {s : State π κ ω}
    (run : Star (Step tm) (State.initial placements) s) : Inv tm s :=
  Star.invariant (inv := Inv tm) (fun _ _ inv step => Inv.step valid inv step) run
    (Inv.initial tm placements)

/-! ## Safety -/

omit [DecidableEq π] [DecidableEq κ] in
/-- **A placement marked complete serves every live object.** The provider
holds, under each live object's key, bytes with the catalogued hash and
size. -/
theorem complete_serves_live {s : State π κ ω} (inv : Inv tm s) {p : π}
    (full : s.status p = .complete) {x : κ × Body} (lives : x ∈ s.live) :
    s.store p x.1 = some x.2 :=
  inv.truthful p (by rw [full]; rfl) x (inv.whole p full x lives) lives

omit [DecidableEq π] [DecidableEq κ] in
/-- **Drain never loses the last copy.** Every live object is held, with its
catalogued hash and size, by some placement that has not been removed. -/
theorem last_copy_kept {s : State π κ ω} (inv : Inv tm s) {x : κ × Body} (lives : x ∈ s.live) :
    ∃ p, s.status p ≠ .removed ∧ s.store p x.1 = some x.2 :=
  inv.kept x lives

/-- No live object can be evicted from a placement that is syncing or
complete. -/
theorem complete_never_evicts_live {s : State π κ ω} {p : π}
    (serving : (s.status p).active = true) {x : κ × Body} (lives : x ∈ s.live) :
    ¬ Allowed tm s (.evict p x.1) := by
  rintro ⟨_, guard⟩
  rw [(guard x lives rfl).1] at serving
  cases serving

/-- A placement is removed only when every live object has a verified
presence on another placement that is in service, and so is physically
there. -/
theorem remove_needs_other_copies {s : State π κ ω} (inv : Inv tm s) {p : π}
    (allowed : Allowed tm s (.remove p)) {x : κ × Body} (lives : x ∈ s.live) :
    ∃ q, q ≠ p ∧ (s.status q).active = true ∧ s.store q x.1 = some x.2 := by
  obtain ⟨q, _, other, active, shown⟩ := heldElsewhere_iff.mp (allowed.2 x lives)
  exact ⟨q, other, active, inv.truthful q active x shown lives⟩

/-- A guarded copy cannot change the bytes under a key that already holds
its catalogued object: a late or repeated copy is harmless. -/
theorem copy_keeps_content {s : State π κ ω} (inv : Inv tm s) {p : π} {k : κ} {b held : Body}
    (allowed : Allowed tm s (.copy p k b)) (present : s.store p k = some held)
    (catalogued : (k, held) ∈ s.known) :
    (apply tm s (.copy p k b)).store p k = s.store p k := by
  have same : b = held := inv.unique (k, b) allowed.2 (k, held) catalogued rfl
  simp [apply, write_get, present, same]

/-- Every evidence write names a claim that owns the scan operation at the
moment it commits. -/
theorem evidence_needs_claim {s : State π κ ω} {p : π} {operation claim : Nat} :
    (∀ k b, Allowed tm s (.observe p operation claim k b) → Owns s p operation claim) ∧
      (∀ k, Allowed tm s (.refute p operation claim k) → Owns s p operation claim) ∧
      (Allowed tm s (.markComplete p operation claim) → Owns s p operation claim) :=
  ⟨fun _ _ allowed => allowed.1, fun _ allowed => allowed.1, fun allowed => allowed.1⟩

/-- **A crashed scan is taken over and its late writes are refused.** After
another worker claims the scan operation, the previous owner's claim number
no longer owns it: its presence writes, its refutations, and its completion
are all refused, whatever its clock says. -/
theorem takeover_refuses_late_writes (valid : tm.Valid) {s : State π κ ω} (inv : Inv tm s)
    {j : Hub.Job.Job (π × Nat) ω Unit Unit} (hj : j ∈ s.scans.jobs) {worker : ω} {now : Nat}
    (allowed : Allowed tm s (.scan (.claim j.id worker now))) (k : κ) (b : Body) :
    ¬ Allowed tm (apply tm s (.scan (.claim j.id worker now)))
        (.observe j.id.1 j.id.2 j.claims k b) ∧
      ¬ Allowed tm (apply tm s (.scan (.claim j.id worker now)))
        (.refute j.id.1 j.id.2 j.claims k) ∧
      ¬ Allowed tm (apply tm s (.scan (.claim j.id worker now)))
        (.markComplete j.id.1 j.id.2 j.claims) := by
  have claimed : Hub.Job.Allowed tm s.scans (.claim j.id worker now) := allowed
  have fenced : ¬ Hub.Job.Has (Hub.Job.apply tm s.scans (.claim j.id worker now)) j.id
      (Hub.Job.owned j.claims) :=
    (Hub.Job.reclaim_fences_old_owner valid inv.scans hj claimed () 0).1
  exact ⟨fun late => fenced late.1, fun late => fenced late.1, fun late => fenced late.1⟩

end Steps

/-! ## Replication order -/

/-- An object to replicate, with whether it is a pointer that names other
objects. -/
structure Item (κ : Type) where
  /-- The key. -/
  key : κ
  /-- Whether the object is a pointer (a registry head, a tag, a channel
  document) and not content-addressed. -/
  pointer : Bool
  deriving DecidableEq, Repr

/-- The order a replication pass copies in: every content-addressed object,
then every pointer. -/
def order (items : List (Item κ)) : List (Item κ) :=
  items.filter (fun i => !i.pointer) ++ items.filter (fun i => i.pointer)

/-- Replication copies every immutable object before any pointer: the
ordered list is a run of non-pointers followed by a run of pointers. -/
theorem order_immutables_first (items : List (Item κ)) :
    ∃ first second, order items = first ++ second ∧ (∀ i ∈ first, i.pointer = false) ∧
      ∀ i ∈ second, i.pointer = true :=
  ⟨_, _, rfl, fun i mem => by simpa using (List.mem_filter.mp mem).2,
    fun i mem => (List.mem_filter.mp mem).2⟩

/-- The order omits nothing and adds nothing. -/
theorem order_same_objects (items : List (Item κ)) (i : Item κ) : i ∈ order items ↔ i ∈ items := by
  simp only [order, List.mem_append, List.mem_filter]
  cases i.pointer <;> simp

end Hub.Runtime.Placement
