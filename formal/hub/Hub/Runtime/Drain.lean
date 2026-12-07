import Hub.Job
import Hub.Sql.Guard

/-!
# Drain, repair, and the last verified copy

`Hub.Runtime.Placement` specifies the scan that marks a placement complete.
This module specifies what takes copies away, and what puts them back: a
placement policy that changes, a controller that drains and deletes the
placements the policy no longer names, a provider that loses objects, and
the repair that follows. It proves one property of every reachable state:

**every live object has a verified copy, physically present, on a placement
that is in service.**

Not "on some placement that has not been removed": on one that serves
reads, with a presence row, with the bytes there.

## What is modelled

* Each placement's **status** (`inService`, `draining`, `removed`), what
  its provider physically **holds**, its presence **rows** in SQL, and
  which of those rows are **fresh**: verified beside the storage within the
  durability window.
* The **policy**: the placements the surface's objects should be on
  (`desired`). Changing it changes nothing else. It is the only thing that
  authorizes a drain.
* The **controller operations**: rows of `Hub.Job`, one per drain or repair
  pass. Every step that writes evidence or takes a copy away names an
  operation and its claim number, compared in the transaction that commits
  the step. A controller that crashed is taken over; its late steps are
  refused (`takeover_refuses_late_steps`).
* The **provider** as an adversary: `lose` removes an object from a
  placement, at any time the two assumptions below allow.

## The rules

1. **Evidence is verified, and verification ages.** `observe` writes a
   presence row only for bytes hashed at the placement, and marks it fresh.
   `age` (time passing) clears the mark. A row stays; its freshness does
   not.
2. **A publication needs a fresh verified copy in service** (`admit`).
3. **Leaving service needs fresh copies elsewhere.** `startDrain` takes a
   placement out of service only if the policy no longer names it and every
   live object has a *fresh* row on another placement in service. A row
   that is merely present is not accepted: the provider may have lost the
   object since (`stale_row_drain_loses_last_copy`).
4. **Delete only after drain.** `remove` requires the placement to be
   draining; `evict` removes a live object only from a draining placement.
   There is no step that deletes an in-service placement or evicts a live
   object from one (`delete_only_after_drain`, `serving_copy_not_evicted`).
5. **A refutation is true.** `refute` removes a row only when the bytes are
   not there. A scan cannot talk the system out of a good copy.
6. **Copies go through the per-key guard.** `copy` reads a placement that
   holds the object and writes the destination key under the guard, which
   verifies the digest while streaming, so the only bytes it can leave under
   a key are that key's catalogued bytes. It is not fenced by the claim and
   does not need to be: a late or repeated copy can only add a correct copy
   (`copy_only_adds`), and it cannot land on a removed placement.

## Why every placement-removing step is safe

The invariant (`Inv.kept`) names a witness for each live object: an
in-service placement that holds it and has its row. Each step that could
take a witness away is guarded so that another remains:

| Step | Guard that keeps a witness |
| --- | --- |
| `startDrain` (drain, after a policy change) | a fresh row on another in-service placement, for every live object |
| `evict` | the placement is draining (so it is nobody's witness), or the object is not live |
| `remove` (delete) | the placement is draining |
| `setPolicy` | touches no placement |
| `refute` | the bytes are absent, so the row was nobody's witness |
| `lose` | the two provider assumptions |

## Assumptions

Two facts about providers, carried by the guard of `lose`. They are
hypotheses about the world, not checks the Hub makes.

* **Durability window.** An object whose bytes were verified at a placement
  is not lost by that provider while the verification is fresh. The window
  is a deployment constant; a drain must act on verifications younger than
  it. This is what makes a guard on SQL rows say something about bytes.
* **Independent failure.** A provider does not lose a live object unless
  another in-service placement holds it with a row: one failure at a time
  per object. With a single placement this is the provider's durability.

## What backs each guard

See `guards`. The claim number is compared on the operation row. Every
guard that reads rows of other placements or the policy (`admit`,
`startDrain`, `evict`, `remove`) locks the surface's placement guard row
first, as does `setPolicy`, so the facts cannot be falsified by a
concurrent transaction. Freshness is a predicate on the row's
`verified_at`, evaluated on the committing transaction's clock with the
skew bound as margin.

## Theorems

* `mem_add`, `mem_drop`, `put_apply`: sets kept as lists.
* `guards_backed`: every guard is backed.
* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay takes only steps of the protocol.
* `witnessed_iff`, `heldElsewhere_iff`, `sourced_iff`: what the executable
  guards mean.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant.
* `live_object_has_verified_copy`: every live object has a verified copy,
  physically present, on an in-service placement.
* `removed_holds_nothing`: a removed placement holds nothing and has no
  rows.
* `drain_needs_fresh_copies`: a placement leaves service only when every
  live object is freshly verified, and so present, elsewhere in service.
* `delete_only_after_drain`: a placement in service cannot be removed.
* `serving_copy_not_evicted`: a live object cannot be evicted from a
  placement in service.
* `policy_change_removes_nothing`: a policy change alters no placement.
* `copy_only_adds`: a copy removes no bytes and writes no evidence.
* `refute_spares_good_copy`: a row whose bytes are present cannot be
  refuted.
* `takeover_refuses_late_steps`: after a controller operation is taken
  over, every fenced step under the old claim number is refused.

That drain and repair always finish is proved in
`Hub.Runtime.DrainLiveness`.
-/

namespace Hub.Runtime.Drain

/-! ## Sets kept as lists -/

/-- Adds a key to a set kept as a list. -/
def add {κ : Type} [DecidableEq κ] (k : κ) (l : List κ) : List κ :=
  if k ∈ l then l else k :: l

/-- Removes a key from a set kept as a list. -/
def drop {κ : Type} [DecidableEq κ] (k : κ) (l : List κ) : List κ :=
  l.filter (· ≠ k)

/-- The function `f` with its value at `p` replaced. -/
def put {π α : Type} [DecidableEq π] (f : π → α) (p : π) (v : α) : π → α :=
  fun q => if q = p then v else f q

/-- A key is in the set after `add` exactly when it was added or was
there. -/
@[simp] theorem mem_add {κ : Type} [DecidableEq κ] {x k : κ} {l : List κ} :
    x ∈ add k l ↔ x = k ∨ x ∈ l := by
  unfold add
  split
  · next has =>
    constructor
    · exact .inr
    · rintro (rfl | old)
      · exact has
      · exact old
  · exact List.mem_cons

/-- A key is in the set after `drop` exactly when it was there and is not
the one removed. -/
@[simp] theorem mem_drop {κ : Type} [DecidableEq κ] {x k : κ} {l : List κ} :
    x ∈ drop k l ↔ x ∈ l ∧ x ≠ k := by
  simp [drop]

/-- What a replaced function returns. -/
theorem put_apply {π α : Type} [DecidableEq π] (f : π → α) (p q : π) (v : α) :
    put f p v q = if q = p then v else f q :=
  rfl

/-! ## State -/

/-- A placement's lifecycle. -/
inductive Status where
  /-- Serving reads and receiving writes. -/
  | inService
  /-- Being emptied; not readable, not a source of truth. -/
  | draining
  /-- Gone. -/
  | removed
  deriving DecidableEq, Repr

variable {π κ ω : Type}

/-- The placements of one surface, its policy, and the controller. -/
structure State (π κ ω : Type) where
  /-- The placements that exist or existed. -/
  placements : List π
  /-- Each placement's status. -/
  status : π → Status
  /-- The policy: the placements the surface's objects should be on. -/
  desired : List π
  /-- The live objects. -/
  live : List κ
  /-- The objects each placement's provider physically holds, with their
  catalogued bytes. Not visible to SQL. -/
  holds : π → List κ
  /-- Each placement's presence rows. -/
  rows : π → List κ
  /-- The presence rows verified within the durability window. -/
  fresh : π → List κ
  /-- The controller operations, by placement and operation number. -/
  jobs : Hub.Job.State (π × Nat) ω Unit Unit

/-- Empty placements, all in service and all desired, and no objects. -/
def State.initial [DecidableEq π] (placements : List π) : State π κ ω :=
  { placements := placements
    status := fun p => if p ∈ placements then .inService else .removed
    desired := placements, live := [], holds := fun _ => [], rows := fun _ => [],
    fresh := fun _ => [], jobs := Hub.Job.State.initial }

/-- One step. -/
inductive Event (π κ ω : Type) where
  /-- A step of a controller operation's job row. -/
  | job (event : Hub.Job.Event (π × Nat) ω Unit Unit)
  /-- An operator changes the placement policy. -/
  | setPolicy (desired : List π)
  /-- A client upload lands on a placement. -/
  | upload (placement : π) (key : κ)
  /-- A publication makes an object live, on the evidence of one
  placement. -/
  | admit (key : κ) (placement : π)
  /-- An object leaves the live set. -/
  | retire (key : κ)
  /-- A guarded replication or repair copy lands on a placement. -/
  | copy (placement : π) (key : κ)
  /-- The controller records a verified presence. -/
  | observe (placement : π) (operation : π × Nat) (claim : Nat) (key : κ)
  /-- A verification leaves the durability window. -/
  | age (placement : π) (key : κ)
  /-- The provider loses an object. -/
  | lose (placement : π) (key : κ)
  /-- The controller removes a presence row whose bytes are gone. -/
  | refute (placement : π) (operation : π × Nat) (claim : Nat) (key : κ)
  /-- The controller takes a placement out of service. -/
  | startDrain (placement : π) (operation : π × Nat) (claim : Nat)
  /-- The controller deletes an object from a placement. -/
  | evict (placement : π) (operation : π × Nat) (claim : Nat) (key : κ)
  /-- The controller deletes a drained placement. -/
  | remove (placement : π) (operation : π × Nat) (claim : Nat)

section Steps

variable [DecidableEq π] [DecidableEq κ]

/-- Whether a claim number currently owns a controller operation. -/
def Owns (s : State π κ ω) (operation : π × Nat) (claim : Nat) : Prop :=
  Hub.Job.Has s.jobs operation (Hub.Job.owned claim)

/-- Ownership is decided by looking through the operation table. -/
instance (s : State π κ ω) (operation : π × Nat) (claim : Nat) :
    Decidable (Owns s operation claim) := by
  unfold Owns; infer_instance

/-- Whether an object has a row on an in-service placement other than `p`;
with `freshOnly`, a fresh row. -/
def witnessed (freshOnly : Bool) (s : State π κ ω) (p : π) (k : κ) : Bool :=
  s.placements.any fun q =>
    decide (q ≠ p) && decide (s.status q = .inService) &&
      decide (k ∈ if freshOnly then s.fresh q else s.rows q)

/-- Whether an in-service placement other than `p` physically holds an
object and has its row. -/
def heldElsewhere (s : State π κ ω) (p : π) (k : κ) : Bool :=
  s.placements.any fun q =>
    decide (q ≠ p) && decide (s.status q = .inService) && decide (k ∈ s.holds q) &&
      decide (k ∈ s.rows q)

/-- Whether some placement that has not been removed holds an object, to
copy it from. -/
def sourced (s : State π κ ω) (k : κ) : Bool :=
  s.placements.any fun q => decide (s.status q ≠ .removed) && decide (k ∈ s.holds q)

/-- When a step may happen. The guard of `lose` is the pair of provider
assumptions. -/
def Allowed (tm : Hub.Job.Timing) (s : State π κ ω) : Event π κ ω → Prop
  | .job e => Hub.Job.Allowed tm s.jobs e
  | .setPolicy _ => True
  | .upload p _ => s.status p = .inService
  | .admit k p => p ∈ s.placements ∧ s.status p = .inService ∧ k ∈ s.fresh p
  | .retire _ => True
  | .copy p k => s.status p ≠ .removed ∧ sourced s k = true
  | .observe p operation claim k =>
    Owns s operation claim ∧ s.status p = .inService ∧ k ∈ s.holds p
  | .age _ _ => True
  | .lose p k => k ∉ s.fresh p ∧ (k ∈ s.live → heldElsewhere s p k = true)
  | .refute p operation claim k => Owns s operation claim ∧ k ∉ s.holds p
  | .startDrain p operation claim =>
    Owns s operation claim ∧ s.status p = .inService ∧ p ∉ s.desired ∧
      ∀ k ∈ s.live, witnessed true s p k = true
  | .evict p operation claim k =>
    Owns s operation claim ∧ s.status p ≠ .removed ∧ (s.status p = .draining ∨ k ∉ s.live)
  | .remove p operation claim => Owns s operation claim ∧ s.status p = .draining

/-- Whether a step is allowed is decidable. -/
instance (tm : Hub.Job.Timing) (s : State π κ ω) (e : Event π κ ω) :
    Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Hub.Job.Timing) (s : State π κ ω) : Event π κ ω → State π κ ω
  | .job e => { s with jobs := Hub.Job.apply tm s.jobs e }
  | .setPolicy desired => { s with desired := desired }
  | .upload p k => { s with holds := put s.holds p (add k (s.holds p)) }
  | .admit k _ => { s with live := add k s.live }
  | .retire k => { s with live := drop k s.live }
  | .copy p k => { s with holds := put s.holds p (add k (s.holds p)) }
  | .observe p _ _ k =>
    { s with rows := put s.rows p (add k (s.rows p)), fresh := put s.fresh p (add k (s.fresh p)) }
  | .age p k => { s with fresh := put s.fresh p (drop k (s.fresh p)) }
  | .lose p k => { s with holds := put s.holds p (drop k (s.holds p)) }
  | .refute p _ _ k =>
    { s with rows := put s.rows p (drop k (s.rows p)), fresh := put s.fresh p (drop k (s.fresh p)) }
  | .startDrain p _ _ => { s with status := put s.status p .draining }
  | .evict p _ _ k =>
    { s with
      holds := put s.holds p (drop k (s.holds p))
      rows := put s.rows p (drop k (s.rows p))
      fresh := put s.fresh p (drop k (s.fresh p)) }
  | .remove p _ _ =>
    { s with
      status := put s.status p .removed
      holds := put s.holds p [], rows := put s.rows p [], fresh := put s.fresh p [] }

/-- One step of the system. -/
def Step (tm : Hub.Job.Timing) (s t : State π κ ω) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- What backs each guard. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "observe", guard := "the claim number owns the controller operation",
     backing := .compareAndSwap, row := "placement_operations.claims" },
   { transition := "observe", guard := "the placement is in service",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "refute", guard := "the claim number owns the controller operation",
     backing := .compareAndSwap, row := "placement_operations.claims" },
   { transition := "admit", guard := "an in-service placement has a fresh row for the object",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "setPolicy", guard := "the policy is the one read",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "startDrain", guard := "the claim number owns the controller operation",
     backing := .compareAndSwap, row := "placement_operations.claims" },
   { transition := "startDrain", guard := "the policy does not name the placement",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "startDrain",
     guard := "every live object has a fresh row on another in-service placement",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "evict", guard := "the claim number owns the controller operation",
     backing := .compareAndSwap, row := "placement_operations.claims" },
   { transition := "evict", guard := "the placement is draining, or the object is not live",
     backing := .sharedGuardRow, row := "surface placement guard row" },
   { transition := "remove", guard := "the claim number owns the controller operation",
     backing := .compareAndSwap, row := "placement_operations.claims" },
   { transition := "remove", guard := "the placement is draining",
     backing := .sharedGuardRow, row := "surface placement guard row" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The controller operation's job row refused, for its own reason. -/
  | job (why : Hub.Job.Refusal)
  /-- The claim number does not own the controller operation. -/
  | notOwner
  /-- The placement is not in service. -/
  | notInService
  /-- The placement has been removed. -/
  | removed
  /-- Admit: not a placement of the surface. -/
  | unknownPlacement
  /-- Admit: the placement has no fresh row for the object. -/
  | notVerified
  /-- Copy: no placement holds the object to copy from. -/
  | noSource
  /-- Observe: the placement does not hold the bytes. -/
  | notPresent
  /-- Refute: the placement holds the bytes. -/
  | stillPresent
  /-- Lose: the object was verified within the durability window. Outside
  what the model covers. -/
  | recentlyVerified
  /-- Lose: no other in-service placement holds the object with a row.
  Outside what the model covers. -/
  | onlyCopy
  /-- Start drain: the policy still names the placement. -/
  | stillDesired
  /-- Start drain: a live object has no fresh row on another in-service
  placement. Evict: the object is live and the placement is in service. -/
  | lastCopy
  /-- Remove: the placement is not draining. -/
  | notDraining
  deriving DecidableEq, Repr

/-- The reason attached to the first diagnostic that fails. -/
def firstFailure (fallback : Refusal) : List (Bool × Refusal) → Refusal
  | [] => fallback
  | (ok, why) :: rest => if ok then firstFailure fallback rest else why

/-- The reason a refused step is refused. -/
def reason (tm : Hub.Job.Timing) (s : State π κ ω) : Event π κ ω → Refusal
  | .job e => .job (Hub.Job.reason tm s.jobs e)
  | .upload _ _ => .notInService
  | .admit _ p =>
    firstFailure .notVerified
      [(decide (p ∈ s.placements), .unknownPlacement),
       (decide (s.status p = .inService), .notInService)]
  | .copy p _ => firstFailure .noSource [(decide (s.status p ≠ .removed), .removed)]
  | .observe p operation claim _ =>
    firstFailure .notPresent
      [(decide (Owns s operation claim), .notOwner),
       (decide (s.status p = .inService), .notInService)]
  | .lose p k => firstFailure .onlyCopy [(decide (k ∉ s.fresh p), .recentlyVerified)]
  | .refute _ operation claim _ =>
    firstFailure .stillPresent [(decide (Owns s operation claim), .notOwner)]
  | .startDrain p operation claim =>
    firstFailure .lastCopy
      [(decide (Owns s operation claim), .notOwner),
       (decide (s.status p = .inService), .notInService),
       (decide (p ∉ s.desired), .stillDesired)]
  | .evict p operation claim _ =>
    firstFailure .lastCopy
      [(decide (Owns s operation claim), .notOwner),
       (decide (s.status p ≠ .removed), .removed)]
  | .remove _ operation claim =>
    firstFailure .notDraining [(decide (Owns s operation claim), .notOwner)]
  | _ => .notOwner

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
  /-- The controller operations satisfy the job invariant. -/
  jobs : Hub.Job.Inv tm s.jobs
  /-- A fresh row is true: the provider holds the bytes, and the row
  exists. -/
  verified : ∀ p k, k ∈ s.fresh p → k ∈ s.holds p ∧ k ∈ s.rows p
  /-- Every live object is physically held, with a row, by a placement in
  service. -/
  kept : ∀ k ∈ s.live, ∃ p ∈ s.placements,
    s.status p = .inService ∧ k ∈ s.holds p ∧ k ∈ s.rows p
  /-- A removed placement holds nothing and has no rows. -/
  empty : ∀ p, s.status p = .removed → s.holds p = [] ∧ s.rows p = []

omit [DecidableEq κ] in
/-- The empty surface satisfies the invariant. -/
theorem Inv.initial (tm : Hub.Job.Timing) (placements : List π) :
    Inv tm (State.initial placements : State π κ ω) :=
  ⟨Hub.Job.Inv.initial tm, (fun _ _ h => nomatch h), (fun _ h => nomatch h),
    fun _ _ => ⟨rfl, rfl⟩⟩

/-- What `witnessed` means. -/
theorem witnessed_iff {freshOnly : Bool} {s : State π κ ω} {p : π} {k : κ} :
    witnessed freshOnly s p k = true ↔
      ∃ q ∈ s.placements, q ≠ p ∧ s.status q = .inService ∧
        k ∈ (if freshOnly then s.fresh q else s.rows q) := by
  simp [witnessed, and_assoc]

/-- What `heldElsewhere` means. -/
theorem heldElsewhere_iff {s : State π κ ω} {p : π} {k : κ} :
    heldElsewhere s p k = true ↔
      ∃ q ∈ s.placements, q ≠ p ∧ s.status q = .inService ∧ k ∈ s.holds q ∧ k ∈ s.rows q := by
  simp [heldElsewhere, and_assoc]

omit [DecidableEq π] in
/-- What `sourced` means. -/
theorem sourced_iff {s : State π κ ω} {k : κ} :
    sourced s k = true ↔ ∃ q ∈ s.placements, s.status q ≠ .removed ∧ k ∈ s.holds q := by
  simp [sourced]

/-- Every step keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State π κ ω} (inv : Inv tm s) (step : Step tm s t) :
    Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | job e => exact { inv with jobs := inv.jobs.step valid ⟨e, allowed, rfl⟩ }
  | setPolicy desired => exact ⟨inv.jobs, inv.verified, inv.kept, inv.empty⟩
  | upload p k =>
    have serving : s.status p = .inService := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · have old := inv.verified q x h
      refine ⟨?_, old.2⟩
      simp only [apply, put_apply]
      split
      · next same => exact mem_add.mpr (.inr (same ▸ old.1))
      · exact old.1
    · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
      refine ⟨w, listed, up, ?_, row⟩
      simp only [apply, put_apply]
      split
      · next same => exact mem_add.mpr (.inr (same ▸ has))
      · exact has
    · have other : q ≠ p := fun same => by
        have was : s.status q = .removed := gone
        rw [same, serving] at was
        cases was
      simp only [apply, put_apply, other, ite_false]
      exact inv.empty q gone
  | admit k p =>
    obtain ⟨listed, serving, verified⟩ := allowed
    refine ⟨inv.jobs, inv.verified, fun x h => ?_, inv.empty⟩
    rcases mem_add.mp h with rfl | old
    · have facts := inv.verified p x verified
      exact ⟨p, listed, serving, facts.1, facts.2⟩
    · exact inv.kept x old
  | retire k => exact ⟨inv.jobs, inv.verified, fun x h => inv.kept x (mem_drop.mp h).1, inv.empty⟩
  | copy p k =>
    obtain ⟨present, _⟩ := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · have old := inv.verified q x h
      refine ⟨?_, old.2⟩
      simp only [apply, put_apply]
      split
      · next same => exact mem_add.mpr (.inr (same ▸ old.1))
      · exact old.1
    · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
      refine ⟨w, listed, up, ?_, row⟩
      simp only [apply, put_apply]
      split
      · next same => exact mem_add.mpr (.inr (same ▸ has))
      · exact has
    · have other : q ≠ p := fun same => present (same ▸ gone)
      simp only [apply, put_apply, other, ite_false]
      exact inv.empty q gone
  | observe p operation claim k =>
    obtain ⟨_, serving, present⟩ := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · simp only [apply, put_apply] at h ⊢
      split at h
      · next same =>
        subst same
        simp only [ite_true]
        rcases mem_add.mp h with rfl | old
        · exact ⟨present, mem_add.mpr (.inl rfl)⟩
        · exact ⟨(inv.verified q x old).1, mem_add.mpr (.inr (inv.verified q x old).2)⟩
      · next other =>
        simp only [other, ite_false]
        exact inv.verified q x h
    · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
      refine ⟨w, listed, up, has, ?_⟩
      simp only [apply, put_apply]
      split
      · next same => exact mem_add.mpr (.inr (same ▸ row))
      · exact row
    · have other : q ≠ p := fun same => by
        have was : s.status q = .removed := gone
        rw [same, serving] at was
        cases was
      simp only [apply, put_apply, other, ite_false]
      exact inv.empty q gone
  | age p k =>
    refine ⟨inv.jobs, fun q x h => ?_, inv.kept, inv.empty⟩
    simp only [apply, put_apply] at h
    split at h
    · next same => exact inv.verified q x (same ▸ (mem_drop.mp h).1)
    · exact inv.verified q x h
  | lose p k =>
    obtain ⟨stale, redundant⟩ := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · have old := inv.verified q x h
      refine ⟨?_, old.2⟩
      simp only [apply, put_apply]
      split
      · next same =>
        subst same
        exact mem_drop.mpr ⟨old.1, fun same => stale (same ▸ h)⟩
      · exact old.1
    · by_cases same : x = k
      · subst same
        obtain ⟨w, listed, other, up, has, row⟩ := heldElsewhere_iff.mp (redundant h)
        refine ⟨w, listed, up, ?_, row⟩
        simp only [apply, put_apply, other, ite_false]
        exact has
      · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
        refine ⟨w, listed, up, ?_, row⟩
        simp only [apply, put_apply]
        split
        · next here => exact mem_drop.mpr ⟨here ▸ has, same⟩
        · exact has
    · have old := inv.empty q gone
      refine ⟨?_, old.2⟩
      simp only [apply, put_apply]
      split
      · next same =>
        subst same
        rw [old.1]
        rfl
      · exact old.1
  | refute p operation claim k =>
    obtain ⟨_, absent⟩ := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · simp only [apply, put_apply] at h ⊢
      split at h
      · next same =>
        subst same
        simp only [ite_true]
        have kept := mem_drop.mp h
        exact ⟨(inv.verified q x kept.1).1, mem_drop.mpr ⟨(inv.verified q x kept.1).2, kept.2⟩⟩
      · next other =>
        simp only [other, ite_false]
        exact inv.verified q x h
    · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
      refine ⟨w, listed, up, has, ?_⟩
      simp only [apply, put_apply]
      split
      · next here =>
        subst here
        exact mem_drop.mpr ⟨row, fun same => absent (same ▸ has)⟩
      · exact row
    · have old := inv.empty q gone
      refine ⟨old.1, ?_⟩
      simp only [apply, put_apply]
      split
      · next same =>
        subst same
        rw [old.2]
        rfl
      · exact old.2
  | startDrain p operation claim =>
    obtain ⟨_, serving, _, elsewhere⟩ := allowed
    refine ⟨inv.jobs, inv.verified, fun x h => ?_, fun q gone => ?_⟩
    · obtain ⟨w, listed, other, up, recent⟩ := witnessed_iff.mp (elsewhere x h)
      have facts := inv.verified w x recent
      refine ⟨w, listed, ?_, facts.1, facts.2⟩
      simp only [apply, put_apply, other, ite_false]
      exact up
    · simp only [apply, put_apply] at gone
      split at gone
      · cases gone
      · exact inv.empty q gone
  | evict p operation claim k =>
    obtain ⟨_, _, idle⟩ := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · simp only [apply, put_apply] at h ⊢
      split at h
      · next same =>
        subst same
        simp only [ite_true]
        have kept := mem_drop.mp h
        have old := inv.verified q x kept.1
        exact ⟨mem_drop.mpr ⟨old.1, kept.2⟩, mem_drop.mpr ⟨old.2, kept.2⟩⟩
      · next other =>
        simp only [other, ite_false]
        exact inv.verified q x h
    · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
      have apart : ¬ (w = p ∧ x = k) := by
        rintro ⟨rfl, rfl⟩
        rcases idle with draining | dead
        · rw [up] at draining
          cases draining
        · exact dead h
      refine ⟨w, listed, up, ?_, ?_⟩
      · simp only [apply, put_apply]
        split
        · next here => exact mem_drop.mpr ⟨here ▸ has, fun same => apart ⟨here, same⟩⟩
        · exact has
      · simp only [apply, put_apply]
        split
        · next here => exact mem_drop.mpr ⟨here ▸ row, fun same => apart ⟨here, same⟩⟩
        · exact row
    · have old := inv.empty q gone
      simp only [apply, put_apply]
      constructor
      · split
        · next same =>
          subst same
          rw [old.1]
          rfl
        · exact old.1
      · split
        · next same =>
          subst same
          rw [old.2]
          rfl
        · exact old.2
  | remove p operation claim =>
    obtain ⟨_, draining⟩ := allowed
    refine ⟨inv.jobs, fun q x h => ?_, fun x h => ?_, fun q gone => ?_⟩
    · simp only [apply, put_apply] at h ⊢
      split at h
      · cases h
      · next other =>
        simp only [other, ite_false]
        exact inv.verified q x h
    · obtain ⟨w, listed, up, has, row⟩ := inv.kept x h
      have other : w ≠ p := fun same => by
        rw [same, draining] at up
        cases up
      refine ⟨w, listed, ?_, ?_, ?_⟩ <;> simp only [apply, put_apply, other, ite_false]
      · exact up
      · exact has
      · exact row
    · simp only [apply, put_apply] at gone ⊢
      split
      · exact ⟨rfl, rfl⟩
      · next other =>
        simp only [other, ite_false] at gone
        exact inv.empty q gone

/-- The invariant holds in every reachable state. -/
theorem Inv.reach (valid : tm.Valid) {placements : List π} {s : State π κ ω}
    (run : Star (Step tm) (State.initial placements) s) : Inv tm s :=
  Star.invariant (inv := Inv tm) (fun _ _ inv step => Inv.step valid inv step) run
    (Inv.initial tm placements)

/-! ## Safety -/

/-- **Every live object has a verified copy in service.** In every state
the system can reach, through any policy changes, drains, deletions,
losses, repairs, crashes, and takeovers, each live object is physically
held, with its presence row, by a placement that is in service. -/
theorem live_object_has_verified_copy (valid : tm.Valid) {placements : List π}
    {s : State π κ ω} (run : Star (Step tm) (State.initial placements) s) {k : κ}
    (lives : k ∈ s.live) :
    ∃ p ∈ s.placements, s.status p = .inService ∧ k ∈ s.holds p ∧ k ∈ s.rows p :=
  (Inv.reach valid run).kept k lives

omit [DecidableEq π] [DecidableEq κ] in
/-- A removed placement holds nothing and has no rows: deletion leaves no
state behind. -/
theorem removed_holds_nothing {s : State π κ ω} (inv : Inv tm s) {p : π}
    (gone : s.status p = .removed) : s.holds p = [] ∧ s.rows p = [] :=
  inv.empty p gone

/-- A placement leaves service only when the policy no longer names it and
every live object is freshly verified, and therefore physically present,
on another placement in service. -/
theorem drain_needs_fresh_copies {s : State π κ ω} (inv : Inv tm s) {p : π}
    {operation : π × Nat} {claim : Nat} (allowed : Allowed tm s (.startDrain p operation claim))
    {k : κ} (lives : k ∈ s.live) :
    p ∉ s.desired ∧
      ∃ q ∈ s.placements, q ≠ p ∧ s.status q = .inService ∧ k ∈ s.holds q ∧ k ∈ s.rows q := by
  obtain ⟨_, _, unwanted, elsewhere⟩ := allowed
  obtain ⟨q, listed, other, up, recent⟩ := witnessed_iff.mp (elsewhere k lives)
  exact ⟨unwanted, q, listed, other, up, inv.verified q k recent⟩

/-- A placement in service cannot be removed: deletion goes through
drain, and so through its guard. -/
theorem delete_only_after_drain {s : State π κ ω} {p : π} (serving : s.status p = .inService)
    (operation : π × Nat) (claim : Nat) : ¬ Allowed tm s (.remove p operation claim) := by
  rintro ⟨_, draining⟩
  rw [serving] at draining
  cases draining

/-- A live object cannot be evicted from a placement in service. -/
theorem serving_copy_not_evicted {s : State π κ ω} {p : π} (serving : s.status p = .inService)
    {k : κ} (lives : k ∈ s.live) (operation : π × Nat) (claim : Nat) :
    ¬ Allowed tm s (.evict p operation claim k) := by
  rintro ⟨_, _, draining | dead⟩
  · rw [serving] at draining
    cases draining
  · exact dead lives

/-- A policy change alters no placement, no object, and no evidence: it
only authorizes what the controller may do next. -/
theorem policy_change_removes_nothing (s : State π κ ω) (desired : List π) :
    (apply tm s (.setPolicy desired)).status = s.status ∧
      (apply tm s (.setPolicy desired)).holds = s.holds ∧
      (apply tm s (.setPolicy desired)).rows = s.rows ∧
      (apply tm s (.setPolicy desired)).live = s.live :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- A copy removes no bytes anywhere and writes no evidence: a late or
repeated copy is harmless. -/
theorem copy_only_adds (s : State π κ ω) (p : π) (k : κ) :
    (∀ q x, x ∈ s.holds q → x ∈ (apply tm s (.copy p k)).holds q) ∧
      (apply tm s (.copy p k)).rows = s.rows ∧ (apply tm s (.copy p k)).fresh = s.fresh := by
  refine ⟨fun q x h => ?_, rfl, rfl⟩
  simp only [apply, put_apply]
  split
  · next same => exact mem_add.mpr (.inr (same ▸ h))
  · exact h

/-- A row whose bytes are present cannot be refuted. -/
theorem refute_spares_good_copy {s : State π κ ω} {p : π} {k : κ} (present : k ∈ s.holds p)
    (operation : π × Nat) (claim : Nat) : ¬ Allowed tm s (.refute p operation claim k) :=
  fun allowed => allowed.2 present

/-- **A crashed controller is taken over and its late steps are refused.**
After another worker claims the operation, the previous claim number owns
nothing: its evidence writes, its drain, its evictions, and its deletion
are all refused, whatever its clock says. -/
theorem takeover_refuses_late_steps (valid : tm.Valid) {s : State π κ ω} (inv : Inv tm s)
    {j : Hub.Job.Job (π × Nat) ω Unit Unit} (row : j ∈ s.jobs.jobs) {worker : ω} {now : Nat}
    (allowed : Allowed tm s (.job (.claim j.id worker now))) (p : π) (k : κ) :
    let t := apply tm s (.job (.claim j.id worker now))
    ¬ Allowed tm t (.observe p j.id j.claims k) ∧ ¬ Allowed tm t (.refute p j.id j.claims k) ∧
      ¬ Allowed tm t (.startDrain p j.id j.claims) ∧ ¬ Allowed tm t (.evict p j.id j.claims k) ∧
      ¬ Allowed tm t (.remove p j.id j.claims) := by
  have claimed : Hub.Job.Allowed tm s.jobs (.claim j.id worker now) := allowed
  have fenced :=
    (Hub.Job.reclaim_fences_old_owner valid inv.jobs row claimed () 0).2.1
  have lost : ¬ Owns (apply tm s (.job (.claim j.id worker now))) j.id j.claims := fenced
  exact ⟨fun a => lost a.1, fun a => lost a.1, fun a => lost a.1, fun a => lost a.1,
    fun a => lost a.1⟩

end Steps

end Hub.Runtime.Drain
