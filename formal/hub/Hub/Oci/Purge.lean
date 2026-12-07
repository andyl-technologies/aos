import Hub.Base
import Hub.Sql.Guard

/-!
# Deleting a registry

Deleting a registry removes its database rows for good. After that, nothing
in Hub knows the registry's objects exist, so any object still stored is
stored and billed for ever with no record. The deletion operation
(`oci_registry_delete_operations`) therefore commits only on proof that
every placement is empty.

```text
 pending --fence--> fenced --commit--> committed
    |                  |
    | cancel           | fail
    v                  v
 cancelled          failed  --retry--> pending
```

* **Retire first.** A retiring garbage-collection run (`Hub.Oci.Gc`) removes
  the catalog and the objects. `retire` stands for its completion. Any later
  write clears it.
* **Fence.** `fence` sets the purge fence on the registry state row and
  advances the mutation epoch. From then on every writer of the registry is
  refused. A delete request recorded before the fence can still arrive
  (`remove`): the provider acts on it whenever it lands, under the fence or
  after the deletion committed. That is harmless, because a delete only
  removes: a placement listed empty stays empty (`delete_keeps_listing`).
* **Settle the writes already sent.** A fence stops new write intents. It
  does not stop a request to the object store that a writer sent before the
  fence and that has not arrived yet. Every request is covered by a recorded
  write intent (a materialization claim, or a staging record of an upload),
  recorded only while no fence is set. An inventory is taken only once every
  intent is settled: its request landed, or can no longer arrive
  (`settle`).
* **Inventory under the fence.** `inventory p` records that placement `p`
  was listed, complete and empty, under the fence with every intent settled.
  `Hub.Oci.Inventory` is the build of one listing.
* **Commit.** `commit` requires the retire run, no unsettled write intent,
  and an empty listing of every placement. It deletes the registry and releases the fence, in one
  transaction.
* **The fence always has an exit.** `fail` releases it from `fenced` with no
  other condition, discarding the listings; any replica may take it when the
  operation's lease has run out. `retry` starts again.

`deleted_leaves_nothing` is the result: a committed deletion leaves no
object in any placement and no request that could still create one.

## Why the writes must be settled

`LaxStep` is the protocol whose inventory does not wait for write intents.
`unsettled_inventory_strands_object` runs it: a writer sends a request, the
fence is taken, the placement is listed empty, the request arrives, and the
deletion commits with the object stored. `settled_inventory_refuses` is the
protocol on the same schedule.

## Assumption

A request to the object store carries a deadline and cannot take effect
after it. `settle` is that fact: it may be taken for a request only after
its deadline has passed by the provider's clock.

## What backs each guard

`guards_backed` lists them. Every guard reads the registry state row, which
the statement locks, or the operation row it updates.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `deleted_leaves_nothing`: a deleted registry has no object and no request
  in flight.
* `committed_final`: on a deleted registry the only step left is a late
  delete, and it changes nothing the deletion relied on.
* `fence_blocks_writers`: under the fence no write intent is recorded and
  no retire run completes.
* `delete_keeps_listing`: a delete arriving under the fence leaves every
  listing and the phase as they were.
* `fence_iff_fenced`: the fence is set exactly while an operation is
  `fenced`.
* `fence_can_release`: a fenced registry can always be unfenced.
* `can_settle`, `can_list`, `empty_can_delete`: an empty, retired registry
  can always be deleted.
* `unsettled_inventory_strands_object`, `settled_inventory_refuses`: why
  write intents are settled first.
-/

namespace Hub.Oci.Purge

/-! ## State -/

/-- Where the deletion operation is. -/
inductive Phase where
  /-- Requested; the fence is not set. -/
  | pending
  /-- The fence is set and listings are being taken. -/
  | fenced
  /-- The registry is deleted. Terminal. -/
  | committed
  /-- The attempt was abandoned and the fence released. -/
  | failed
  /-- The request was withdrawn before the fence. -/
  | cancelled
  deriving DecidableEq, Repr

/-- One registry being deleted. -/
structure State where
  /-- Where the operation is (`oci_registry_delete_operations.state`). -/
  phase : Phase
  /-- The purge fence (`oci_registry_state.purge_operation_id` is
  set). -/
  fence : Bool
  /-- The registry mutation epoch. -/
  epoch : Nat
  /-- The registry's placements. -/
  placements : List Nat
  /-- The objects stored: placement and digest. This is the provider's
  state. -/
  objects : List (Nat × Nat)
  /-- Write requests sent and not yet settled: placement and digest. -/
  inflight : List (Nat × Nat)
  /-- Whether a retiring garbage-collection run has completed since the last
  write. -/
  retired : Bool
  /-- The placements listed complete and empty under the current fence. -/
  listedEmpty : List Nat
  deriving DecidableEq, Repr

/-- A registry with the given placements and objects, and a deletion
requested. -/
def State.initial (placements : List Nat) (objects : List (Nat × Nat)) : State :=
  { phase := .pending, fence := false, epoch := 0, placements, objects, inflight := [],
    retired := false, listedEmpty := [] }

/-- One step of a writer, the provider, garbage collection, or the deletion
operation. -/
inductive Event where
  /-- A writer records a write intent and sends a request. -/
  | write (placement digest : Nat)
  /-- The oldest request in flight arrives and the object is stored. -/
  | land
  /-- The oldest request in flight passes its deadline without arriving. -/
  | settle
  /-- The provider acts on a delete request recorded earlier by garbage
  collection or repair, and the object is removed. -/
  | remove (placement digest : Nat)
  /-- A retiring garbage-collection run completes. -/
  | retire
  /-- The operation sets the fence. -/
  | fence
  /-- A complete listing of a placement, taken now, is empty. -/
  | inventory (placement : Nat)
  /-- The operation deletes the registry. -/
  | commit
  /-- The operation abandons the attempt and releases the fence. -/
  | fail
  /-- The request is withdrawn before the fence. -/
  | cancel
  /-- A failed or cancelled deletion is requested again. -/
  | retry
  deriving DecidableEq, Repr

/-! ## Guards and effects -/

/-- Whether a placement holds no object. -/
def emptyAt (s : State) (placement : Nat) : Bool :=
  s.objects.all fun o => o.1 != placement

/-- Whether a step may happen.

* `write`, `retire`: the fence is not set and the registry is not deleted.
* `remove`: always. It is the provider acting on a request that was recorded
  before, and neither the fence nor the deletion can recall it.
* `land`, `settle`: a request is in flight.
* `fence`: the operation is pending.
* `inventory`: the operation is fenced, no request is in flight, and the
  placement holds nothing.
* `commit`: the operation is fenced, the retire run completed, no request is
  in flight, and every placement is listed empty.
* `fail`: the operation is fenced.
* `cancel`: the operation is pending.
* `retry`: the operation failed or was cancelled. -/
def guard (s : State) : Event → Bool
  | .write _ _ | .retire => !s.fence && s.phase != .committed
  | .remove _ _ => true
  | .land | .settle => !s.inflight.isEmpty
  | .fence => s.phase == .pending
  | .inventory placement =>
    s.phase == .fenced && s.inflight.isEmpty && emptyAt s placement
  | .commit =>
    s.phase == .fenced && s.retired && s.inflight.isEmpty &&
      s.placements.all fun p => s.listedEmpty.contains p
  | .fail => s.phase == .fenced
  | .cancel => s.phase == .pending
  | .retry => s.phase == .failed || s.phase == .cancelled

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .write placement digest =>
    { s with
      epoch := s.epoch + 1, inflight := s.inflight ++ [(placement, digest)], retired := false }
  | .land =>
    match s.inflight with
    | request :: rest => { s with objects := request :: s.objects, inflight := rest }
    | [] => s
  | .settle => { s with inflight := s.inflight.tail }
  | .remove placement digest =>
    { s with objects := s.objects.filter fun o => o != (placement, digest) }
  | .retire => { s with retired := true }
  | .fence => { s with phase := .fenced, fence := true, epoch := s.epoch + 1, listedEmpty := [] }
  | .inventory placement => { s with listedEmpty := placement :: s.listedEmpty }
  | .commit => { s with phase := .committed, fence := false, listedEmpty := [] }
  | .fail => { s with phase := .failed, fence := false, listedEmpty := [] }
  | .cancel => { s with phase := .cancelled }
  | .retry => { s with phase := .pending }

/-- One step. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The purge fence is set. -/
  | fenced
  /-- The registry is deleted. -/
  | registryDeleted
  /-- No request is in flight. -/
  | nothingInFlight
  /-- The operation is not pending. -/
  | notPending
  /-- The operation is not fenced. -/
  | notFenced
  /-- Inventory or commit: a write request sent before the fence is not
  settled. -/
  | writesUnsettled
  /-- Inventory: the placement holds an object. -/
  | placementNotEmpty
  /-- Commit: no retiring garbage-collection run has completed. -/
  | notRetired
  /-- Commit: some placement has no empty listing under this fence. -/
  | inventoryMissing
  /-- Retry: the operation is still in progress, or committed. -/
  | notRetryable
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .write _ _ | .retire => if s.fence then .fenced else .registryDeleted
  | .remove _ _ => .registryDeleted
  | .land | .settle => .nothingInFlight
  | .fence | .cancel => .notPending
  | .inventory _ =>
    if s.phase != .fenced then .notFenced
    else if !s.inflight.isEmpty then .writesUnsettled
    else .placementNotEmpty
  | .commit =>
    if s.phase != .fenced then .notFenced
    else if !s.retired then .notRetired
    else if !s.inflight.isEmpty then .writesUnsettled
    else .inventoryMissing
  | .fail => .notFenced
  | .retry => .notRetryable

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if guard s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = .ok ()) : Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = .ok () := by
  unfold Allowed at allowed
  simp [check, allowed]

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches : ∀ (events : List Event) (s : State), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

open Hub.Sql in
/-- Every guard of the operation's statements and of the writers it
excludes, with what backs it. -/
def guards : List GuardDecl :=
  [ ⟨"write", "the fence is not set", .compareAndSwap,
      "oci_registry_state.purge_operation_id, on the row the writer updates"⟩,
    ⟨"fence", "the operation is pending", .compareAndSwap,
      "oci_registry_delete_operations.state"⟩,
    ⟨"inventory", "the operation is fenced", .compareAndSwap,
      "oci_registry_state.purge_operation_id = this operation"⟩,
    ⟨"inventory", "no write intent is unsettled", .sharedGuardRow,
      "oci_registry_state: an intent is recorded only by a statement that sees no fence"⟩,
    ⟨"inventory", "the listing is complete and empty", .sharedGuardRow,
      "oci_registry_state.mutation_epoch equals the generation's start epoch"⟩,
    ⟨"commit", "the operation is fenced", .compareAndSwap,
      "oci_registry_delete_operations.state"⟩,
    ⟨"commit", "every placement is listed empty under this fence", .sharedGuardRow,
      "oci_registry_state.purge_operation_id: listings are keyed by the operation"⟩,
    ⟨"fail", "the operation is fenced", .compareAndSwap, "oci_registry_delete_operations.state"⟩,
    ⟨"cancel", "the operation is pending", .compareAndSwap,
      "oci_registry_delete_operations.state"⟩ ]

/-- No guard of registry deletion is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What every reachable state satisfies. -/
structure Inv (s : State) : Prop where
  /-- The fence is set exactly while the operation is fenced. -/
  fence_phase : s.fence = true ↔ s.phase = .fenced
  /-- A listing exists only under the fence, with no request in flight, and
  its placement is still empty. -/
  listed : ∀ p ∈ s.listedEmpty, s.phase = .fenced ∧ s.inflight = [] ∧ emptyAt s p = true
  /-- A deleted registry has no request in flight and every placement
  empty. -/
  gone : s.phase = .committed → s.inflight = [] ∧ ∀ p ∈ s.placements, emptyAt s p = true

/-- A registry with a deletion requested satisfies the invariant. -/
theorem Inv.initial (placements : List Nat) (objects : List (Nat × Nat)) :
    Inv (State.initial placements objects) :=
  ⟨⟨(fun h => by cases h), (fun h => by cases h)⟩, (by intro p h; cases h), (by intro h; cases h)⟩

variable {s : State}

/-- Every step preserves the invariant. -/
theorem Inv.step {t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  -- Under the fence there are no listings to preserve once the phase is not
  -- `fenced`, and outside it there are none at all.
  have unlisted : s.phase ≠ .fenced → ∀ p ∈ s.listedEmpty, False := fun not p hp =>
    not (inv.listed p hp).1
  have open_ : ∀ {e : Event}, (!s.fence && s.phase != .committed) = true →
      s.phase ≠ .fenced ∧ s.phase ≠ .committed := by
    intro _ h
    simp only [Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq] at h
    exact ⟨fun fenced => by simp [inv.fence_phase.mpr fenced] at h, h.2⟩
  cases e with
  | write placement digest =>
    obtain ⟨notFenced, notGone⟩ := open_ (e := .write placement digest) ok
    exact ⟨inv.fence_phase, fun p hp => (unlisted notFenced p hp).elim,
      fun gone => absurd gone notGone⟩
  | land =>
    simp only [Allowed, guard, Bool.not_eq_true', List.isEmpty_eq_false_iff] at ok
    cases flight : s.inflight with
    | nil => exact absurd flight ok
    | cons request rest =>
      simp only [apply, flight]
      refine ⟨inv.fence_phase, ?_, ?_⟩
      · intro p hp
        have := (inv.listed p hp).2.1
        rw [flight] at this
        cases this
      · intro gone
        have := (inv.gone gone).1
        rw [flight] at this
        cases this
  | settle =>
    simp only [Allowed, guard, Bool.not_eq_true', List.isEmpty_eq_false_iff] at ok
    refine ⟨inv.fence_phase, ?_, ?_⟩
    · intro p hp
      exact absurd (inv.listed p hp).2.1 ok
    · intro gone
      exact absurd (inv.gone gone).1 ok
  | remove placement digest =>
    have fewer : ∀ p, emptyAt s p = true →
        emptyAt (apply s (.remove placement digest)) p = true := by
      intro p empty
      simp only [emptyAt, List.all_eq_true] at empty ⊢
      exact fun o ho => empty o (List.mem_filter.mp ho).1
    exact ⟨inv.fence_phase,
      fun p hp => ⟨(inv.listed p hp).1, (inv.listed p hp).2.1, fewer p (inv.listed p hp).2.2⟩,
      fun gone => ⟨(inv.gone gone).1, fun p hp => fewer p ((inv.gone gone).2 p hp)⟩⟩
  | retire =>
    obtain ⟨notFenced, notGone⟩ := open_ (e := .retire) ok
    exact ⟨inv.fence_phase, fun p hp => (unlisted notFenced p hp).elim,
      fun gone => absurd gone notGone⟩
  | fence =>
    exact ⟨⟨fun _ => rfl, fun _ => rfl⟩, (by intro p hp; cases hp), (by intro h; cases h)⟩
  | inventory placement =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq, List.isEmpty_iff] at ok
    refine ⟨inv.fence_phase, ?_, inv.gone⟩
    intro p hp
    rcases List.mem_cons.mp hp with rfl | old
    · exact ⟨ok.1.1, ok.1.2, ok.2⟩
    · exact inv.listed p old
  | commit =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq, List.all_eq_true,
      List.isEmpty_iff] at ok
    refine ⟨⟨(fun h => by cases h), (fun h => by cases h)⟩, ?_, ?_⟩
    · intro p hp
      cases hp
    · intro _
      exact ⟨ok.1.2, fun p hp => (inv.listed p (by simpa using ok.2 p hp)).2.2⟩
  | fail =>
    exact ⟨⟨(fun h => by cases h), (fun h => by cases h)⟩, (by intro p hp; cases hp),
      (by intro h; cases h)⟩
  | cancel =>
    simp only [Allowed, guard, beq_iff_eq] at ok
    refine ⟨⟨fun h => ?_, (fun h => by cases h)⟩, ?_, (by intro h; cases h)⟩
    · have := inv.fence_phase.mp h
      rw [ok] at this
      cases this
    · intro p hp
      exact (unlisted (by rw [ok]; intro h; cases h) p hp).elim
  | retry =>
    simp only [Allowed, guard, Bool.or_eq_true, beq_iff_eq] at ok
    have notFenced : s.phase ≠ .fenced := by
      rcases ok with h | h <;> rw [h] <;> intro c <;> cases c
    refine ⟨⟨fun h => absurd (inv.fence_phase.mp h) notFenced, (fun h => by cases h)⟩, ?_,
      (by intro h; cases h)⟩
    intro p hp
    exact (unlisted notFenced p hp).elim

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-! ## Safety -/

/-- **A deleted registry leaves nothing behind.** After the deletion
commits, no placement of the registry holds an object and no request that
could create one is in flight. -/
theorem deleted_leaves_nothing (inv : Inv s) (deleted : s.phase = .committed) :
    s.inflight = [] ∧ ∀ p ∈ s.placements, ∀ o ∈ s.objects, o.1 ≠ p := by
  refine ⟨(inv.gone deleted).1, fun p hp o ho => ?_⟩
  have empty := (inv.gone deleted).2 p hp
  simpa using List.all_eq_true.mp empty o ho

/-- **Deletion is final.** On a deleted registry nothing writes and nothing
can arrive. The only step left is a delete request recorded before the
deletion landing late, and it removes an object of a placement the registry
did not have, or nothing: the registry stays deleted, with no request in
flight, the fence free, and every listing discarded. -/
theorem committed_final (inv : Inv s) (deleted : s.phase = .committed) {t : State}
    (step : Step s t) :
    (∃ placement digest, t = apply s (.remove placement digest)) ∧ t.phase = .committed ∧
      t.inflight = [] ∧ t.fence = s.fence ∧ t.listedEmpty = s.listedEmpty := by
  obtain ⟨e, ok, rfl⟩ := step
  have settled := (inv.gone deleted).1
  cases e <;> simp [Allowed, guard, deleted, settled] at ok
  next placement digest => exact ⟨⟨placement, digest, rfl⟩, deleted, settled, rfl, rfl⟩

/-- **The fence excludes every writer.** While it is set, no write intent is
recorded and no retire run completes. -/
theorem fence_blocks_writers (fenced : s.fence = true) (placement digest : Nat) :
    ¬ Allowed s (.write placement digest) ∧ ¬ Allowed s .retire := by
  refine ⟨?_, ?_⟩ <;> simp [Allowed, guard, fenced]

/-- A delete request that arrives under the fence, or at any other time,
changes only the objects, and only by removing: the phase, the fence, the
requests in flight, and the listings are as they were, and a placement that
was empty is still empty. -/
theorem delete_keeps_listing (placement digest : Nat) :
    (apply s (.remove placement digest)).phase = s.phase ∧
      (apply s (.remove placement digest)).fence = s.fence ∧
      (apply s (.remove placement digest)).inflight = s.inflight ∧
      (apply s (.remove placement digest)).listedEmpty = s.listedEmpty ∧
      ∀ p, emptyAt s p = true → emptyAt (apply s (.remove placement digest)) p = true := by
  refine ⟨rfl, rfl, rfl, rfl, ?_⟩
  intro p empty
  simp only [emptyAt, List.all_eq_true] at empty ⊢
  exact fun o ho => empty o (List.mem_filter.mp ho).1

/-- The fence is set exactly while an operation is fenced: it is never held
by a pending, failed, cancelled, or committed operation. -/
theorem fence_iff_fenced (inv : Inv s) : s.fence = true ↔ s.phase = .fenced :=
  inv.fence_phase

/-! ## Exits -/

/-- **The fence can always be released.** A fenced operation can be failed,
with no other condition, and that releases the fence. -/
theorem fence_can_release (fenced : s.phase = .fenced) :
    CanReach Step (fun t => t.fence = false) s :=
  CanReach.after ⟨.fail, by simp [Allowed, guard, fenced], rfl⟩ (CanReach.now rfl)

/-- Every request in flight can be settled, changing nothing else. -/
theorem can_settle :
    ∀ (flight : List (Nat × Nat)) (s : State), s.inflight = flight →
      Star Step s { s with inflight := [] }
  | [], s, settled => by
    have same : s = { s with inflight := [] } := by
      cases s
      simp only [State.mk.injEq, true_and, and_true] at settled ⊢
      exact settled
    rw [← same]
    exact .refl s
  | _ :: rest, s, flying =>
    Star.head ⟨.settle, by simp [Allowed, guard, flying], rfl⟩
      (can_settle rest (apply s .settle) (by simp [apply, flying]))

/-- Under the fence, with every request settled and nothing stored, every
placement in a list can be listed empty. -/
theorem can_list :
    ∀ (todo : List Nat) (s : State), s.phase = .fenced → s.inflight = [] → s.objects = [] →
      ∃ t, Star Step s t ∧ t.phase = .fenced ∧ t.inflight = [] ∧ t.retired = s.retired ∧
        t.placements = s.placements ∧ (∀ p ∈ todo, p ∈ t.listedEmpty) ∧
        ∀ p ∈ s.listedEmpty, p ∈ t.listedEmpty
  | [], s, fenced, settled, _ => ⟨s, .refl s, fenced, settled, rfl, rfl, (by intro p h; cases h),
      fun _ h => h⟩
  | p :: rest, s, fenced, settled, empty => by
    have ok : Allowed s (.inventory p) := by
      simp [Allowed, guard, fenced, settled, emptyAt, empty]
    obtain ⟨t, run, fenced', settled', retired, places, listed, kept⟩ :=
      can_list rest (apply s (.inventory p)) fenced settled empty
    refine ⟨t, Star.head ⟨.inventory p, ok, rfl⟩ run, fenced', settled', retired, places, ?_,
      fun q hq => kept q (List.mem_cons_of_mem _ hq)⟩
    intro q hq
    rcases List.mem_cons.mp hq with rfl | later
    · exact kept q List.mem_cons_self
    · exact listed q later

/-- **An empty, retired registry can be deleted.** From a pending operation
on a registry whose retire run completed and whose placements hold nothing,
some continuation commits the deletion, whatever requests are still in
flight. -/
theorem empty_can_delete (pending : s.phase = .pending) (retired : s.retired = true)
    (empty : s.objects = []) : CanReach Step (fun t => t.phase = .committed) s := by
  -- Fence, settle every request, list every placement, commit.
  have fenced : Star Step s (apply s .fence) :=
    .single ⟨.fence, by simp [Allowed, guard, pending], rfl⟩
  have settled := can_settle (apply s .fence).inflight (apply s .fence) rfl
  obtain ⟨t, listed, phase, flight, retired', places, all, _⟩ :=
    can_list s.placements { apply s .fence with inflight := [] } rfl rfl empty
  have places' : t.placements = s.placements := places
  have retired'' : t.retired = true := retired'.trans retired
  have every : (t.placements.all fun p => t.listedEmpty.contains p) = true := by
    rw [List.all_eq_true, places']
    intro p hp
    simpa using all p hp
  have ok : Allowed t .commit := by
    simp only [Allowed, guard, phase, flight, every, retired'']
    rfl
  exact ⟨apply t .commit,
    (fenced.trans (settled.trans listed)).tail ⟨.commit, ok, rfl⟩, rfl⟩

/-! ## Why write intents are settled first -/

/-- The extra steps of a deletion that lists and commits without waiting
for write intents. -/
def LaxStep (s t : State) : Prop :=
  Step s t ∨
    (∃ p, s.phase = .fenced ∧ emptyAt s p = true ∧
      t = { s with listedEmpty := p :: s.listedEmpty }) ∨
    (s.phase = .fenced ∧ s.retired = true ∧ (∀ p ∈ s.placements, p ∈ s.listedEmpty) ∧
      t = { s with phase := .committed, fence := false, listedEmpty := [] })

/-- A writer sends a request for digest 7 to placement 0, a retire run
completes, and the fence is taken while the request is still in flight. -/
def raced : State :=
  (trace (State.initial [0] []) [.write 0 7, .retire, .fence]).2

/-- The placement is listed empty, the request arrives, and the deletion
commits. -/
def stranded : State :=
  { apply { raced with listedEmpty := [0] } .land with
    phase := .committed, fence := false, listedEmpty := [] }

/-- **Without settling write intents, a deleted registry keeps an object.**
The fence stops new requests but not one already sent: the placement is
listed empty, the request lands, and the deletion commits with the object
stored and nothing left in the database to find it. -/
theorem unsettled_inventory_strands_object :
    Star LaxStep (State.initial [0] []) stranded ∧ stranded.phase = .committed ∧
      stranded.objects = [(0, 7)] := by
  refine ⟨?_, rfl, rfl⟩
  have first : Star LaxStep (State.initial [0] []) raced :=
    Star.invariant (inv := fun t => Star LaxStep (State.initial [0] []) t)
      (fun _ _ reached step => .tail reached (.inl step)) (trace_reaches _ _) (.refl _)
  have listed : LaxStep raced { raced with listedEmpty := [0] } :=
    .inr (.inl ⟨0, by decide, by decide, rfl⟩)
  have landed : LaxStep { raced with listedEmpty := [0] }
      (apply { raced with listedEmpty := [0] } .land) :=
    .inl ⟨.land, by decide, rfl⟩
  have committed : LaxStep (apply { raced with listedEmpty := [0] } .land) stranded :=
    .inr (.inr ⟨by decide, by decide, by decide, rfl⟩)
  exact ((first.tail listed).tail landed).tail committed

/-- What each step of a replay was refused for, if it was refused. -/
def refusals (results : List (Except Refusal Unit)) : List (Option Refusal) :=
  results.map fun
    | .ok () => none
    | .error why => some why

/-- The protocol on the same schedule: the listing is refused while the
request is in flight, and once it has landed the placement is not empty, so
the deletion does not commit. -/
theorem settled_inventory_refuses :
    refusals (trace raced [.inventory 0, .land, .inventory 0, .commit]).1 =
        [some .writesUnsettled, none, some .placementNotEmpty, some .inventoryMissing] ∧
      (trace raced [.inventory 0, .land, .inventory 0, .commit]).2.phase = .fenced := by
  decide

end Hub.Oci.Purge
