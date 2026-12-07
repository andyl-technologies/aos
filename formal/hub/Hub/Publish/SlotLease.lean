import Hub.Publish.Invariant
import Hub.Publish.LeaseShape
import Hub.Publish.Refine

/-!
# The pointer slot is a fenced lease

`Hub.Publish.Publication` lets one publication at a time write a registry's
pointers. The registry's state row holds a slot naming that publication and
an epoch that is the publisher's token, and every pointer-phase transaction
compares both. This module proves that the slot and its epoch are the fenced
lease of `Hub.Lease`, so that "a superseded holder's write is refused" and
"all writes under one generation come from one holder" are the lease's
theorems applied to the publication rows, not a second argument.

## How to read the slot as a lease

There are two kinds of holder (`SlotActor`): the publisher of a publication,
and the recovery job. The lease's token is the slot's epoch.

* While the slot names a publication that is `writing_pointers`, that
  publication's publisher holds the lease until `pointer_expires_at`.
* While the slot names a `failed` publication whose pointers are not yet
  restored, the recovery job holds the lease.
* A free slot is a free lease.

Each registry step is matched by lease steps (`follow`):

```text
openPointers                             the publisher acquires with epoch + 1
renew                                    the publisher renews
beginAdvance, dispatch, finalize         the publisher writes
commit (not a replay)                    the publisher writes, then releases
abort by the slot's holder               the publisher releases; recovery
                                         acquires with epoch + 1
expire of the slot's holder              recovery acquires with epoch + 1
restoreDispatch, restoreFinish           recovery writes
release                                  recovery releases
every other step                         nothing
```

`expire` of the slot's holder is the lease's takeover: it is allowed exactly
because the slot's expiry is not after the recovery job's own clock reading,
which is the lease's condition for taking a held lease. The epoch bump of a
failure is the new holder's token. Failing a publication that does not hold
the slot is no lease step, and it leaves the epoch alone; this is why the
epoch must not move on such a failure.

`follow_matches` proves the match, `slot_simulates` states it as a
simulation, and `reachable_leased` gives a related reachable lease state for
every reachable registry state. Every accepted pointer-phase write is a write
the lease accepts from the current holder (`pointer_step_is_lease_write`) and
is recorded in the lease's log under the slot's epoch (`follow_logs`), so the
lease's `one_writer_per_generation` and `superseded_write_refused` are
statements about pointer writes (`pointer_writes_one_holder_per_generation`,
`superseded_publisher_refused`).

## Where the slot differs from the pattern

The lease may be taken by any actor once it has lapsed on the taker's clock.
The slot may not. **Only the recovery job takes a lapsed slot**, and it keeps
it until the pointers the failed publication wrote are put back. A second
publication cannot open its pointer phase while the slot is held, whatever
any clock reads, although the lease it is read as could be taken
(`slot_stricter_than_lease`). The reason is that the slot protects more than
database rows: pointer bytes already sent to a store cannot be fenced by a
token comparison, so the next publisher must not start until they are
settled and restored. What the slot needs in place of open takeover is proved
directly: recovery's takeover leaves the slot with the failed publication,
kills the publisher's token, and gives recovery the lease
(`recovery_takes_over`), and the registry's own exit for a held slot is
`can_retire` in `Hub.Publish.Liveness`.

The relation carries the publication invariant, because two of its facts are
what make the reading well defined: the slot's publication is writing
pointers or failed, and a watermark is pending only for the slot's
publication.

## Theorems

* `leased_initial`: a registry with no publication is a lease never granted.
* `Leased.passive`, `Leased.wrote`: a step that leaves the slot alone needs
  no lease step, and a holder's row write is matched by one lease write.
* `follow_matches`: the lease steps matched to a registry step are allowed
  and end in related states.
* `slot_simulates`: the relation is a simulation of the publication machine
  by the lease.
* `reachable_leased`: every reachable registry state is related to a
  reachable lease state, which satisfies the lease invariant.
* `pointer_step_is_lease_write`: an accepted pointer-phase or recovery write
  is a write the lease accepts from the actor holding the current token.
* `follow_logs`: the matched lease run records that write in the lease's log
  under the slot's epoch.
* `lease_refusal_refuses`: a step whose write the lease refuses is refused by
  the registry.
* `superseded_publisher_refused`: a publisher whose remembered token is not
  the lease's current token is refused every pointer-phase write.
* `pointer_writes_one_holder_per_generation`: all writes recorded under one
  lease generation were made by one holder with one token.
* `slot_stricter_than_lease`: a lapsed slot is refused to another publication
  although the lease could be taken.
* `recovery_takes_over`: failing the slot's holder at its expiry leaves the
  slot with it, kills its token, blocks every other publication, and gives
  the recovery job the lease under the next epoch.
-/

namespace Hub.Publish.Publication

open Hub.Publish.LeaseShape

/-- Who can hold the pointer slot's lease. -/
inductive SlotActor where
  /-- The publisher of a publication. -/
  | publisher (id : Nat)
  /-- The recovery job. -/
  | recovery
  deriving DecidableEq, Repr

/-- The lease the pointer slot is read as. -/
abbrev SlotLease := Hub.Lease.State SlotActor Nat (Option Event)

/-- The lease constants of the pointer slot. -/
def leaseTiming (tm : Timing) : Hub.Lease.Timing :=
  { ttl := tm.pointerTtl, heartbeat := 1, margin := 0, skew := 0 }

/-- How a registry state and a lease state correspond. -/
structure Leased (s : State) (l : SlotLease) : Prop where
  /-- The registry state satisfies the publication invariant. -/
  inv : Inv s
  /-- No token above the slot's epoch was ever granted. -/
  bounded : Bounded l s.epoch
  /-- A free slot is a free lease. -/
  free : s.slot = none → l.holder = none
  /-- While the slot's publication is writing pointers, its publisher holds
  the lease. -/
  publisher : ∀ id, s.slot = some id → s.phase id = some .writingPointers →
    HeldBy l (.publisher id) ⟨s.epoch, s.slotExpires⟩
  /-- While the slot's publication is failed, recovery holds the lease. -/
  recovery : ∀ id, s.slot = some id → s.phase id = some .failed →
    ∃ expires, HeldBy l .recovery ⟨s.epoch, expires⟩

/-- The lease state after the lease steps matched to one registry step. -/
def follow (tm : Timing) (s : State) (e : Event) (l : SlotLease) : SlotLease :=
  match e with
  | .openPointers id now =>
    Hub.Lease.apply (leaseTiming tm) l (.acquire (.publisher id) now (s.epoch + 1))
  | .renew id _ now => Hub.Lease.apply (leaseTiming tm) l (.renew (.publisher id) now)
  | .beginAdvance id _ _ | .dispatch id _ _ | .finalize id _ _ =>
    Hub.Lease.apply (leaseTiming tm) l (.write (.publisher id) 0 (some e))
  | .commit id _ =>
    if s.head = some id then l
    else
      Hub.Lease.apply (leaseTiming tm)
        (Hub.Lease.apply (leaseTiming tm) l (.write (.publisher id) 0 (some e)))
        (.release (.publisher id))
  | .abort id _ =>
    if s.slot = some id then
      Hub.Lease.apply (leaseTiming tm)
        (Hub.Lease.apply (leaseTiming tm) l (.release (.publisher id)))
        (.acquire .recovery 0 (s.epoch + 1))
    else l
  | .expire id now =>
    if s.slot = some id then
      Hub.Lease.apply (leaseTiming tm) l (.acquire .recovery now (s.epoch + 1))
    else l
  | .restoreDispatch _ _ | .restoreFinish _ _ =>
    Hub.Lease.apply (leaseTiming tm) l (.write .recovery 0 (some e))
  | .release _ => Hub.Lease.apply (leaseTiming tm) l (.release .recovery)
  | _ => l

/-- A registry with no publication is a lease that was never granted. -/
theorem leased_initial (placements : List Nat) :
    Leased (State.initial placements) (Hub.Lease.State.initial none) :=
  ⟨Inv.initial placements, fun _ h => (nomatch h), fun _ => rfl, fun _ h => (nomatch h),
    fun _ h => (nomatch h)⟩

variable {tm : Timing}

/-- A registry step that leaves the slot, its epoch, and its expiry alone,
and neither puts the slot's publication into the pointer phase nor fails it,
needs no lease step. -/
theorem Leased.passive {s t : State} {l : SlotLease} (rel : Leased s l) (inv : Inv t)
    (slot : t.slot = s.slot) (epoch : t.epoch = s.epoch) (expires : t.slotExpires = s.slotExpires)
    (phase : ∀ id, s.slot = some id →
      (t.phase id = some .writingPointers → s.phase id = some .writingPointers) ∧
        (t.phase id = some .failed → s.phase id = some .failed)) : Leased t l := by
  refine ⟨inv, epoch ▸ rel.bounded, fun h => rel.free (slot ▸ h), ?_, ?_⟩
  · intro id held writing
    rw [slot] at held
    rw [epoch, expires]
    exact rel.publisher id held ((phase id held).1 writing)
  · intro id held failed
    rw [slot] at held
    rw [epoch]
    exact rel.recovery id held ((phase id held).2 failed)

/-- A registry step of the lease's holder that leaves the slot, its epoch,
its expiry, and every publication's state alone is matched by one write. -/
theorem Leased.wrote {s t : State} {l : SlotLease} (rel : Leased s l) (inv : Inv t)
    {a : SlotActor} {c : Hub.Lease.Claim Nat} (held : HeldBy l a c)
    (slot : t.slot = s.slot) (epoch : t.epoch = s.epoch) (expires : t.slotExpires = s.slotExpires)
    (phase : t.phase = s.phase) (v : Option Event) :
    Star (Hub.Lease.Step (leaseTiming tm)) l
        (Hub.Lease.apply (leaseTiming tm) l (.write a 0 v)) ∧
      Leased t (Hub.Lease.apply (leaseTiming tm) l (.write a 0 v)) := by
  refine ⟨.single (write_step held _ _), inv, epoch ▸ write_bounded held rel.bounded _ _, ?_, ?_,
    ?_⟩
  · intro h
    rw [write_eq held]
    exact rel.free (slot ▸ h)
  · intro id heldSlot writing
    rw [slot] at heldSlot
    rw [phase] at writing
    rw [epoch, expires]
    exact write_held held (rel.publisher id heldSlot writing) _ _
  · intro id heldSlot failed
    rw [slot] at heldSlot
    rw [phase] at failed
    rw [epoch]
    obtain ⟨x, hx⟩ := rel.recovery id heldSlot failed
    exact ⟨x, write_held held hx _ _⟩

/-- The lease steps matched to a registry step are allowed, in order, and end
in a lease state related to the registry state after the step. -/
theorem follow_matches {s : State} {l : SlotLease} {e : Event} (rel : Leased s l)
    (allowed : Allowed s e) :
    Star (Hub.Lease.Step (leaseTiming tm)) l (follow tm s e l) ∧
      Leased (apply tm s e) (follow tm s e l) := by
  have inv' : Inv (apply tm s e) := rel.inv.step ⟨e, allowed, rfl⟩
  have slotPhase := rel.inv.slot_phase
  cases e with
  | create id parent required now =>
    refine ⟨.refl l, rel.passive inv' rfl rfl rfl ?_⟩
    simp only [Allowed] at allowed
    simp only [apply, setPhase]
    grind
  | declare id o =>
    exact ⟨.refl l, rel.passive inv' rfl rfl rfl (fun _ _ => ⟨fun h => h, fun h => h⟩)⟩
  | present id p o =>
    exact ⟨.refl l, rel.passive inv' rfl rfl rfl (fun _ _ => ⟨fun h => h, fun h => h⟩)⟩
  | openPointers id now =>
    simp only [Allowed] at allowed
    refine ⟨.single (acquire_step rel.bounded (lapsed_free (rel.free allowed.2.1) now) _), inv',
      acquire_bounded rel.bounded _ _, fun h => (nomatch h), ?_, ?_⟩
    · intro j held _
      cases held
      exact acquire_held _ _ _ _
    · intro j held failed
      cases held
      simp [apply, setPhase] at failed
  | renew id token now =>
    obtain ⟨slot, _, writing⟩ := allowed
    have held := rel.publisher id slot writing
    refine ⟨.single (renew_step held now), inv', renew_bounded held rel.bounded now,
      fun h => ?_, ?_, ?_⟩
    · simp [apply, slot] at h
    · intro j heldSlot _
      have same : j = id := by simpa [apply, slot] using heldSlot.symm
      subst same
      exact renew_held held now
    · intro j heldSlot failed
      have same : j = id := by simpa [apply, slot] using heldSlot.symm
      subst same
      simp [apply, writing] at failed
  | beginAdvance id token p =>
    obtain ⟨⟨slot, _, writing⟩, _⟩ := allowed
    exact rel.wrote inv' (rel.publisher id slot writing) rfl rfl rfl rfl _
  | dispatch id token p =>
    obtain ⟨⟨slot, _, writing⟩, _⟩ := allowed
    exact rel.wrote inv' (rel.publisher id slot writing) rfl rfl rfl rfl _
  | land p =>
    refine ⟨.refl l, rel.passive inv' ?_ ?_ ?_ ?_⟩ <;> simp only [apply] <;> split <;> simp
  | lose p =>
    refine ⟨.refl l, rel.passive inv' ?_ ?_ ?_ ?_⟩ <;> simp only [apply] <;> split <;> simp
  | settle p => exact ⟨.refl l, rel.passive inv' rfl rfl rfl (fun _ _ => ⟨fun h => h, fun h => h⟩)⟩
  | finalize id token p =>
    obtain ⟨⟨slot, _, writing⟩, _⟩ := allowed
    exact rel.wrote inv' (rel.publisher id slot writing) rfl rfl rfl rfl _
  | commit id token =>
    by_cases head : s.head = some id
    · have fol : follow tm s (.commit id token) l = l := by simp [follow, head]
      have app : apply tm s (.commit id token) = s := by simp [apply, head]
      rw [fol, app]
      exact ⟨.refl l, rel⟩
    · have fol : follow tm s (.commit id token) l =
          Hub.Lease.apply (leaseTiming tm)
            (Hub.Lease.apply (leaseTiming tm) l
              (.write (.publisher id) 0 (some (.commit id token))))
            (.release (.publisher id)) := by
        simp [follow, head]
      obtain ⟨slot, _, writing⟩ := (allowed.resolve_left head).1
      have held := rel.publisher id slot writing
      have wrote := write_held (tm := leaseTiming tm) held held 0 (some (.commit id token))
      rw [fol]
      refine ⟨.tail (.single (write_step held _ _)) (release_step wrote), inv',
        ?_, fun _ => rfl, ?_, ?_⟩
      · have : (apply tm s (.commit id token)).epoch = s.epoch := by simp [apply, head]
        rw [this]
        exact release_bounded (write_bounded held rel.bounded _ _) _
      · intro j h
        simp [apply, head] at h
      · intro j h
        simp [apply, head] at h
  | abort id token =>
    by_cases slot : s.slot = some id
    · have writing : s.phase id = some .writingPointers := by
        simp only [Allowed, holds] at allowed
        have := slotPhase id slot
        grind
      have held := rel.publisher id slot writing
      have fol : follow tm s (.abort id token) l =
          Hub.Lease.apply (leaseTiming tm)
            (Hub.Lease.apply (leaseTiming tm) l (.release (.publisher id)))
            (.acquire .recovery 0 (s.epoch + 1)) := by
        simp [follow, slot]
      have epoch : (apply tm s (.abort id token)).epoch = s.epoch + 1 := by
        simp [apply, failed, slot]
      have bounded : Bounded (Hub.Lease.apply (leaseTiming tm) l (.release (.publisher id)))
          s.epoch := release_bounded rel.bounded _
      rw [fol]
      refine ⟨.tail (.single (release_step held))
          (acquire_step bounded (lapsed_free (release_free _ _) 0) _), inv', ?_,
        fun h => ?_, ?_, ?_⟩
      · rw [epoch]
        exact acquire_bounded bounded _ _
      · simp [apply, failed, slot] at h
      · intro j heldSlot now
        have same : j = id := by simpa [apply, failed, slot] using heldSlot.symm
        subst same
        simp [apply, failed, setPhase] at now
      · intro j _ _
        rw [epoch]
        exact ⟨_, acquire_held _ _ _ _⟩
    · have fol : follow tm s (.abort id token) l = l := by simp [follow, slot]
      rw [fol]
      refine ⟨.refl l, rel.passive inv' rfl ?_ rfl ?_⟩
      · simp [apply, failed, slot]
      · intro j heldSlot
        have other : j ≠ id := fun same => slot (same ▸ heldSlot)
        simp [apply, failed, setPhase, other]
  | expire id now =>
    by_cases slot : s.slot = some id
    · have due : s.phase id = some .writingPointers ∧ s.slotExpires ≤ now := by
        simp only [Allowed, overdue] at allowed
        have := slotPhase id slot
        grind
      have held := rel.publisher id slot due.1
      have fol : follow tm s (.expire id now) l =
          Hub.Lease.apply (leaseTiming tm) l (.acquire .recovery now (s.epoch + 1)) := by
        simp [follow, slot]
      have epoch : (apply tm s (.expire id now)).epoch = s.epoch + 1 := by
        simp [apply, failed, slot]
      rw [fol]
      refine ⟨.single (acquire_step rel.bounded (held.lapsed due.2) _), inv', ?_,
        fun h => ?_, ?_, ?_⟩
      · rw [epoch]
        exact acquire_bounded rel.bounded _ _
      · simp [apply, failed, slot] at h
      · intro j heldSlot writing
        have same : j = id := by simpa [apply, failed, slot] using heldSlot.symm
        subst same
        simp [apply, failed, setPhase] at writing
      · intro j _ _
        rw [epoch]
        exact ⟨_, acquire_held _ _ _ _⟩
    · have fol : follow tm s (.expire id now) l = l := by simp [follow, slot]
      rw [fol]
      refine ⟨.refl l, rel.passive inv' rfl ?_ rfl ?_⟩
      · simp [apply, failed, slot]
      · intro j heldSlot
        have other : j ≠ id := fun same => slot (same ▸ heldSlot)
        simp [apply, failed, setPhase, other]
  | restoreDispatch id p =>
    obtain ⟨failed, pending, _⟩ := allowed
    obtain ⟨x, held⟩ := rel.recovery id (rel.inv.pending_slot p id pending).1 failed
    exact rel.wrote inv' held rfl rfl rfl rfl _
  | restoreFinish id p =>
    obtain ⟨failed, pending, _⟩ := allowed
    obtain ⟨x, held⟩ := rel.recovery id (rel.inv.pending_slot p id pending).1 failed
    exact rel.wrote inv' held rfl rfl rfl rfl _
  | release id =>
    obtain ⟨failed, slot, _⟩ := allowed
    obtain ⟨x, held⟩ := rel.recovery id slot failed
    exact ⟨.single (release_step held), inv', release_bounded (tm := leaseTiming tm) rel.bounded _,
      fun _ => rfl,
      fun _ h => (nomatch h), fun _ h => (nomatch h)⟩
  | retire id =>
    refine ⟨.refl l, rel.passive inv' rfl rfl rfl ?_⟩
    simp only [Allowed] at allowed
    simp only [apply, setPhase]
    grind

/-- The publication machine's slot is simulated by the fenced lease. -/
theorem slot_simulates :
    Simulates (Step tm) (Hub.Lease.Step (leaseTiming tm)) Leased := by
  rintro s _ l rel ⟨e, allowed, rfl⟩
  exact ⟨follow tm s e l, follow_matches rel allowed⟩

/-- Every reachable registry state is related to a reachable state of the
lease, and that lease state satisfies the lease's invariant. -/
theorem reachable_leased {placements : List Nat} {s : State}
    (run : Star (Step tm) (State.initial placements) s) :
    ∃ l : SlotLease,
      Star (Hub.Lease.Step (leaseTiming tm)) (Hub.Lease.State.initial none) l ∧ Leased s l ∧
        Hub.Lease.Inv l :=
  slot_simulates.transport (fun _ _ inv step => Hub.Lease.Inv.step inv step) run
    (leased_initial placements) (Hub.Lease.Inv.initial none)

/-! ## Pointer writes are the lease's writes -/

/-- The lease holder a step writes as, if the step is a protected write: a
pointer-phase transaction of a publication's publisher, or a restore step of
the recovery job. A replayed commit of the head writes nothing. -/
def writer (s : State) : Event → Option SlotActor
  | .beginAdvance id _ _ | .dispatch id _ _ | .finalize id _ _ => some (.publisher id)
  | .commit id _ => if s.head = some id then none else some (.publisher id)
  | .restoreDispatch _ _ | .restoreFinish _ _ => some .recovery
  | _ => none

/-- An accepted pointer-phase or recovery write is a write the lease accepts
from the actor it is made as: that actor holds the lease's current token. -/
theorem pointer_step_is_lease_write {s : State} {l : SlotLease} (rel : Leased s l) {e : Event}
    {a : SlotActor} (writes : writer s e = some a) (allowed : Allowed s e) (reading : Nat)
    (v : Option Event) : Hub.Lease.Allowed l (.write a reading v) := by
  have publisher : ∀ id token, holds s id token → Hub.Lease.holds l (.publisher id) = true :=
    fun id _ h => (rel.publisher id h.1 h.2.2).holds
  have recovery : ∀ id p, s.phase id = some .failed → (s.wm p).pending = some id →
      Hub.Lease.holds l .recovery = true := fun id p failed pending =>
    let ⟨_, held⟩ := rel.recovery id (rel.inv.pending_slot p id pending).1 failed
    held.holds
  cases e <;> simp only [writer, reduceCtorEq, Option.some.injEq] at writes
  case beginAdvance id token p => exact writes ▸ publisher id token allowed.1
  case dispatch id token p => exact writes ▸ publisher id token allowed.1
  case finalize id token p => exact writes ▸ publisher id token allowed.1
  case commit id token =>
    by_cases head : s.head = some id
    · simp [head] at writes
    · simp only [head, ↓reduceIte, Option.some.injEq] at writes
      exact writes ▸ publisher id token (allowed.resolve_left head).1
  case restoreDispatch id p => exact writes ▸ recovery id p allowed.1 allowed.2.1
  case restoreFinish id p => exact writes ▸ recovery id p allowed.1 allowed.2.1

/-- The lease run matched to an accepted protected write records it in the
lease's log, made by its holder under the slot's epoch and the lease's
current generation. -/
theorem follow_logs {s : State} {l : SlotLease} (rel : Leased s l) {e : Event} {a : SlotActor}
    (writes : writer s e = some a) (allowed : Allowed s e) :
    ⟨a, s.epoch, l.generation, some e⟩ ∈ (follow tm s e l).log := by
  have publisher : ∀ id token, holds s id token →
      HeldBy l (.publisher id) ⟨s.epoch, s.slotExpires⟩ :=
    fun id _ h => rel.publisher id h.1 h.2.2
  have recovery : ∀ id p, s.phase id = some .failed → (s.wm p).pending = some id →
      ∃ x, HeldBy l .recovery ⟨s.epoch, x⟩ := fun id p failed pending =>
    rel.recovery id (rel.inv.pending_slot p id pending).1 failed
  cases e <;> simp only [writer, reduceCtorEq, Option.some.injEq] at writes
  case beginAdvance id token p =>
    subst writes
    simp only [follow]
    rw [write_eq (publisher id token allowed.1)]
    exact List.mem_cons_self
  case dispatch id token p =>
    subst writes
    simp only [follow]
    rw [write_eq (publisher id token allowed.1)]
    exact List.mem_cons_self
  case finalize id token p =>
    subst writes
    simp only [follow]
    rw [write_eq (publisher id token allowed.1)]
    exact List.mem_cons_self
  case commit id token =>
    by_cases head : s.head = some id
    · simp [head] at writes
    · simp only [head, ↓reduceIte, Option.some.injEq] at writes
      subst writes
      simp only [follow, head, ↓reduceIte]
      change _ ∈ (Hub.Lease.apply (leaseTiming tm) l
        (.write (.publisher id) 0 (some (.commit id token)))).log
      rw [write_eq (publisher id token (allowed.resolve_left head).1)]
      exact List.mem_cons_self
  case restoreDispatch id p =>
    subst writes
    obtain ⟨x, held⟩ := recovery id p allowed.1 allowed.2.1
    simp only [follow]
    rw [write_eq held]
    exact List.mem_cons_self
  case restoreFinish id p =>
    subst writes
    obtain ⟨x, held⟩ := recovery id p allowed.1 allowed.2.1
    simp only [follow]
    rw [write_eq held]
    exact List.mem_cons_self

/-- A step whose write the lease refuses is refused by the registry. -/
theorem lease_refusal_refuses {s : State} {l : SlotLease} (rel : Leased s l) {e : Event}
    {a : SlotActor} (writes : writer s e = some a) {reading : Nat} {v : Option Event}
    (refused : Hub.Lease.check l (.write a reading v) ≠ .ok ()) : ¬ Allowed s e :=
  fun allowed =>
    refused (Hub.Lease.check_complete (pointer_step_is_lease_write rel writes allowed reading v))

/-- A holder that remembers a token which is not the lease's current token is
refused every protected write: the lease's `superseded_write_refused` carried
to the publication rows. This is the publisher whose publication recovery
failed, and the publisher of any earlier pointer phase. -/
theorem superseded_publisher_refused {s : State} {l : SlotLease} (rel : Leased s l)
    {a : SlotActor} {c : Hub.Lease.Claim Nat} (remembers : l.memory a = some c)
    (stale : ∀ h, l.holder = some h → h.token ≠ c.token) {e : Event}
    (writes : writer s e = some a) : ¬ Allowed s e := by
  have refused : Hub.Lease.check l (.write a 0 (none : Option Event)) = .error .superseded :=
    Hub.Lease.superseded_write_refused 0 none remembers stale
  exact lease_refusal_refuses rel writes (by rw [refused]; simp)

/-- For every reachable registry state there is a related lease state in
whose log all writes recorded under one generation were made by one holder
with one token: the pointer writes of one epoch come from one publisher, or
from recovery. -/
theorem pointer_writes_one_holder_per_generation {placements : List Nat} {s : State}
    (run : Star (Step tm) (State.initial placements) s) :
    ∃ l : SlotLease, Leased s l ∧
      ∀ c ∈ l.log, ∀ c' ∈ l.log, c.generation = c'.generation →
        c.actor = c'.actor ∧ c.token = c'.token := by
  obtain ⟨l, _, rel, inv⟩ := reachable_leased (tm := tm) run
  exact ⟨l, rel, fun c hc c' hc' same => Hub.Lease.one_writer_per_generation inv hc hc' same⟩

/-! ## Where the slot is stricter -/

/-- A slot whose holder is writing pointers and whose expiry has passed is
refused to every other publication, although the lease it is read as could
be taken at that reading by anyone. -/
theorem slot_stricter_than_lease {s : State} {l : SlotLease} (rel : Leased s l) {id : Nat}
    (slot : s.slot = some id) (writing : s.phase id = some .writingPointers) {now : Nat}
    (past : s.slotExpires ≤ now) (other : Nat) (a : SlotActor) :
    Hub.Lease.Allowed l (.acquire a now (s.epoch + 1)) ∧ ¬ Allowed s (.openPointers other now) :=
  ⟨⟨(rel.publisher id slot writing).lapsed past, rel.bounded.unused⟩,
    slot_blocks_others slot now⟩

/-- Failing the slot's holder at its expiry is the only takeover. Afterwards
the slot still names the failed publication, no token holds it for that
publication, no other publication can open its pointer phase at any reading,
and the recovery job holds the lease under the next epoch. -/
theorem recovery_takes_over {s : State} (l : SlotLease) {id : Nat}
    (slot : s.slot = some id) (writing : s.phase id = some .writingPointers) {now : Nat}
    (past : s.slotExpires ≤ now) :
    Allowed s (.expire id now) ∧ (apply tm s (.expire id now)).slot = some id ∧
      (∀ token, ¬ holds (apply tm s (.expire id now)) id token) ∧
      (∀ other later, ¬ Allowed (apply tm s (.expire id now)) (.openPointers other later)) ∧
      HeldBy (follow tm s (.expire id now) l) .recovery ⟨s.epoch + 1, now + tm.pointerTtl⟩ := by
  have kept : (apply tm s (.expire id now)).slot = some id := by simp [apply, failed, slot]
  refine ⟨.inr ⟨writing, past⟩, kept, fun token h => ?_,
    fun other later => slot_blocks_others kept later, ?_⟩
  · simp [holds, apply, failed, setPhase] at h
  · simp only [follow, slot, ↓reduceIte]
    exact acquire_held _ _ _ _

end Hub.Publish.Publication
