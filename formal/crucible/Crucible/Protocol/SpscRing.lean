import Crucible.Core.Machine

/-!
# Lock-free bounded SPSC ring buffer (`RingHeader`)

Formal 6-part model of the Lamport SPSC ring in
`crates/crucible/crucible-qemu-shmem/src/shmem/ring_coverage.rs`:

1. **State & Rules**: fixed `capacity > 0`, monotonic consumer `head`
   (`read_idx`), monotonic producer `tail` (`write_idx`), bounded `slots`
   indexed by `seq % capacity`, reversible hot-fork admission barriers
   (`producerHeld`, `consumerHeld`), ghost FIFO histories (`pushed`, `popped`),
   and `Rules` (with weakened `omitCapacityGuard` knob).
2. **Events & Refusals**: `enqueue`, `dequeue`, `holdProducer`,
   `releaseProducer`, `holdConsumer`, `releaseConsumer`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `0 < capacity`, `head ≤ tail`,
   `tail - head ≤ capacity`, exact slot contents for every live index
   `i ∈ [head, tail)`, and exact FIFO prefix `popped = pushed.take head`.
5. **Safety & Liveness Theorems**: `Inv.reach`, `live_count_bounded`,
   `fifo_prefix_exact`, `drained_eq_pushed`, and `can_reach_empty`.
6. **Weakened-Rules Counterexample**: `omitCapacityGuard_overwrites_unread_slot`
   proves that omitting the `tail - head < capacity` guard overwrites an unread
   slot and causes `dequeue` to return the newer value instead of the oldest
   pushed value, breaking FIFO order and dropping unread data.
-/

namespace Crucible.Protocol.SpscRing

open Crucible

/-! ## Part 1: State and rules -/

/-- Policy knobs for the SPSC ring. Default rules enforce the full-queue check
before overwriting a slot; `omitCapacityGuard` omits that check. -/
structure Rules where
  /-- Enforce `tail - head < capacity` before enqueueing. -/
  checkCapacity : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that omits the capacity guard on `enqueue`. -/
def omitCapacityGuard : Rules := { checkCapacity := false }

/-- Complete state of a bounded SPSC ring with ghost FIFO histories. -/
structure State where
  /-- Fixed slot capacity (must be strictly positive). -/
  capacity : Nat
  /-- Monotonic consumer read sequence (`read_idx`). -/
  head : Nat
  /-- Monotonic producer write sequence (`write_idx`). -/
  tail : Nat
  /-- Fixed-size circular buffer indexed by `seq % capacity`. -/
  slots : List (Option Nat)
  /-- Whether the hot-fork producer admission barrier is held. -/
  producerHeld : Bool
  /-- Whether the hot-fork consumer admission barrier is held. -/
  consumerHeld : Bool
  /-- Ghost history of all enqueued payloads in enqueue order. -/
  pushed : List Nat
  /-- Ghost history of all dequeued payloads in dequeue order. -/
  popped : List Nat
  deriving DecidableEq, Repr

/-- Empty SPSC ring of the given `capacity`. -/
def State.init (capacity : Nat) : State where
  capacity := capacity
  head := 0
  tail := 0
  slots := List.replicate capacity none
  producerHeld := false
  consumerHeld := false
  pushed := []
  popped := []

/-- Number of live entries currently buffered in the ring. -/
def State.liveLen (s : State) : Nat :=
  s.tail - s.head

/-! ## Part 2: Events and refusals -/

/-- Operations on the SPSC ring. -/
inductive Event where
  /-- Producer enqueues one payload value. -/
  | enqueue (value : Nat)
  /-- Consumer dequeues the oldest live payload value. -/
  | dequeue
  /-- Hold hot-fork producer admission barrier. -/
  | holdProducer
  /-- Release hot-fork producer admission barrier. -/
  | releaseProducer
  /-- Hold hot-fork consumer admission barrier. -/
  | holdConsumer
  /-- Release hot-fork consumer admission barrier. -/
  | releaseConsumer
  deriving DecidableEq, Repr

/-- Structured refusal reasons matching `SpscRingError`. -/
inductive Refusal where
  /-- Ring capacity must be positive. -/
  | invalidCapacity
  /-- Producer hot-fork barrier is held (`ProducerBarrierHeld`). -/
  | producerBarrierHeld
  /-- Consumer hot-fork barrier is held (`ConsumerBarrierHeld`). -/
  | consumerBarrierHeld
  /-- Ring is full (`QueueFull`). -/
  | queueFull
  /-- Ring is empty (nothing to dequeue). -/
  | queueEmpty
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .enqueue _ =>
    0 < s.capacity ∧ s.producerHeld = false ∧
      (rules.checkCapacity = false ∨ s.tail - s.head < s.capacity)
  | .dequeue =>
    0 < s.capacity ∧ s.consumerHeld = false ∧ s.head < s.tail
  | .holdProducer => True
  | .releaseProducer => True
  | .holdConsumer => True
  | .releaseConsumer => True

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .enqueue _ =>
    if s.capacity = 0 then .error .invalidCapacity
    else if s.producerHeld then .error .producerBarrierHeld
    else if rules.checkCapacity && !(s.tail - s.head < s.capacity) then .error .queueFull
    else .ok ()
  | .dequeue =>
    if s.capacity = 0 then .error .invalidCapacity
    else if s.consumerHeld then .error .consumerBarrierHeld
    else if s.tail ≤ s.head then .error .queueEmpty
    else .ok ()
  | .holdProducer => .ok ()
  | .releaseProducer => .ok ()
  | .holdConsumer => .ok ()
  | .releaseConsumer => .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | enqueue value =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hcap
      split at h
      · cases h
      · rename_i hheld
        have hheld' : s.producerHeld = false := by
          cases hp : s.producerHeld <;> simp_all
        split at h
        · cases h
        · rename_i hfull
          refine ⟨by omega, hheld', ?_⟩
          cases hc : rules.checkCapacity with
          | false => exact .inl rfl
          | true =>
            by_cases hlt : s.tail - s.head < s.capacity
            · exact .inr hlt
            · simp [hc, hlt] at hfull
  | dequeue =>
    simp only [checkWith, AllowedWith] at h ⊢
    split at h
    · cases h
    · rename_i hcap
      split at h
      · cases h
      · rename_i hheld
        have hheld' : s.consumerHeld = false := by
          cases hc : s.consumerHeld <;> simp_all
        split at h
        · cases h
        · rename_i hlt
          exact ⟨by omega, hheld', by omega⟩
  | holdProducer => trivial
  | releaseProducer => trivial
  | holdConsumer => trivial
  | releaseConsumer => trivial

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .enqueue value =>
    let idx := s.tail % s.capacity
    { s with
      tail := s.tail + 1
      slots := s.slots.set idx (some value)
      pushed := s.pushed ++ [value] }
  | .dequeue =>
    let idx := s.head % s.capacity
    let val := (s.slots[idx]?.join).getD 0
    { s with
      head := s.head + 1
      slots := s.slots.set idx none
      popped := s.popped ++ [val] }
  | .holdProducer => { s with producerHeld := true }
  | .releaseProducer => { s with producerHeld := false }
  | .holdConsumer => { s with consumerHeld := true }
  | .releaseConsumer => { s with consumerHeld := false }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production SPSC ring step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant proving bounded occupancy and exact FIFO preservation. -/
structure Inv (s : State) : Prop where
  /-- Ring capacity is strictly positive. -/
  capPos : 0 < s.capacity
  /-- Physical slot array length equals `capacity`. -/
  slotsLen : s.slots.length = s.capacity
  /-- Consumer never overtakes producer. -/
  headLeTail : s.head ≤ s.tail
  /-- Live entry count never exceeds `capacity`. -/
  bounded : s.tail - s.head ≤ s.capacity
  /-- Ghost pushed history length equals `tail`. -/
  pushedLen : s.pushed.length = s.tail
  /-- Ghost popped history length equals `head`. -/
  poppedLen : s.popped.length = s.head
  /-- Popped sequence is the exact prefix of pushed values (no drops, no duplicates, exact FIFO). -/
  fifoPrefix : s.popped = s.pushed.take s.head
  /-- Every live index `i ∈ [head, tail)` holds the exact pushed payload at `i % capacity`. -/
  slotsMatchLive :
    ∀ i, s.head ≤ i → i < s.tail →
      s.slots[i % s.capacity]? = some (some (s.pushed.getD i 0))

/-! ### Modular arithmetic and list helper lemmas -/

private theorem mod_ne_of_lt_cap {i j c : Nat} (_hc : 0 < c) (hij : i < j) (hdiff : j - i < c) :
    i % c ≠ j % c := by
  intro heq
  have hdiv : i / c ≤ j / c := Nat.div_le_div_right (Nat.le_of_lt hij)
  have hi := Nat.div_add_mod i c
  have hj := Nat.div_add_mod j c
  by_cases hq : i / c = j / c
  · have hmulEq : c * (i / c) = c * (j / c) := by rw [hq]
    omega
  · have hqlt : i / c + 1 ≤ j / c := by omega
    have hmul : c * (i / c + 1) ≤ c * (j / c) := Nat.mul_le_mul_left c hqlt
    have hdist : c * (i / c + 1) = c * (i / c) + c := by
      rw [Nat.mul_add, Nat.mul_one]
    omega

private theorem list_getElem?_set_eq {α : Type} (xs : List α) (i : Nat) (v : α)
    (hi : i < xs.length) : (xs.set i v)[i]? = some v := by
  simp [hi]

private theorem list_getElem?_set_ne {α : Type} (xs : List α) (i j : Nat) (v : α)
    (hne : i ≠ j) : (xs.set i v)[j]? = xs[j]? := by
  exact List.getElem?_set_ne hne

private theorem list_getD_append_left {xs ys : List Nat} {i : Nat} (hi : i < xs.length) :
    (xs ++ ys).getD i 0 = xs.getD i 0 := by
  simp only [List.getD, List.getElem?_append_left hi]

private theorem list_getD_append_singleton_eq {xs : List Nat} {v : Nat} :
    (xs ++ [v]).getD xs.length 0 = v := by
  simp [List.getD]

private theorem list_take_succ_getD {xs : List Nat} {n : Nat} (hn : n < xs.length) :
    xs.take (n + 1) = xs.take n ++ [xs.getD n 0] := by
  rw [List.take_add_one]
  simp [List.getD, hn]

/-! ## Part 5: Safety and liveness theorems -/

/-- Any empty ring with positive capacity satisfies `Inv`. -/
theorem Inv.init {cap : Nat} (hcap : 0 < cap) : Inv (State.init cap) where
  capPos := hcap
  slotsLen := by simp [State.init]
  headLeTail := Nat.le_refl 0
  bounded := by simp [State.init]
  pushedLen := rfl
  poppedLen := rfl
  fifoPrefix := rfl
  slotsMatchLive := by intro i h1 h2; dsimp [State.init] at h1 h2; omega

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | enqueue value =>
    rcases hallow with ⟨hcap, _, hrule⟩
    have hlt : s.tail - s.head < s.capacity := by
      rcases hrule with hfalse | hlt
      · cases hfalse
      · exact hlt
    have hheadLe := hinv.headLeTail
    have hmodLt : s.tail % s.capacity < s.slots.length := by
      rw [hinv.slotsLen]
      exact Nat.mod_lt _ hcap
    refine
      { capPos := hinv.capPos
        slotsLen := by simp [applyWith, hinv.slotsLen]
        headLeTail := by dsimp only [applyWith]; omega
        bounded := by dsimp only [applyWith]; omega
        pushedLen := by simp [applyWith, hinv.pushedLen]
        poppedLen := hinv.poppedLen
        fifoPrefix := by
          dsimp only [applyWith]
          rw [List.take_append_of_le_length (by rw [hinv.pushedLen]; exact hheadLe)]
          exact hinv.fifoPrefix
        slotsMatchLive := ?_ }
    intro i hi1 hi2
    dsimp only [applyWith] at hi1 hi2 ⊢
    by_cases heq : i = s.tail
    · subst heq
      rw [list_getElem?_set_eq _ _ _ hmodLt]
      have hlen : s.tail = s.pushed.length := hinv.pushedLen.symm
      rw [hlen, list_getD_append_singleton_eq]
    · have hilt : i < s.tail := by omega
      have hdiff : s.tail - i < s.capacity := by omega
      have hmodNe : s.tail % s.capacity ≠ i % s.capacity :=
        (mod_ne_of_lt_cap hcap hilt hdiff).symm
      rw [list_getElem?_set_ne _ _ _ _ hmodNe]
      rw [list_getD_append_left (by rw [hinv.pushedLen]; exact hilt)]
      exact hinv.slotsMatchLive i hi1 hilt
  | dequeue =>
    rcases hallow with ⟨hcap, _, hlt⟩
    have hslot := hinv.slotsMatchLive s.head (Nat.le_refl _) hlt
    have hval : ((s.slots[s.head % s.capacity]?).join).getD 0 = s.pushed.getD s.head 0 := by
      rw [hslot]
      rfl
    have hheadLtPushed : s.head < s.pushed.length := by
      rw [hinv.pushedLen]
      exact hlt
    have hb := hinv.bounded
    refine
      { capPos := hinv.capPos
        slotsLen := by simp [applyWith, hinv.slotsLen]
        headLeTail := by dsimp only [applyWith]; omega
        bounded := by dsimp only [applyWith]; omega
        pushedLen := hinv.pushedLen
        poppedLen := by simp [applyWith, hinv.poppedLen]
        fifoPrefix := by
          dsimp only [applyWith]
          rw [hval, hinv.fifoPrefix, list_take_succ_getD hheadLtPushed]
        slotsMatchLive := ?_ }
    intro i hi1 hi2
    dsimp only [applyWith] at hi1 hi2 ⊢
    have hltHead : s.head < i := by omega
    have hdiff : i - s.head < s.capacity := by omega
    have hmodNe : s.head % s.capacity ≠ i % s.capacity :=
      mod_ne_of_lt_cap hcap hltHead hdiff
    rw [list_getElem?_set_ne _ _ _ _ hmodNe]
    exact hinv.slotsMatchLive i (by omega) hi2
  | holdProducer =>
    exact
      { capPos := hinv.capPos, slotsLen := hinv.slotsLen, headLeTail := hinv.headLeTail,
        bounded := hinv.bounded, pushedLen := hinv.pushedLen, poppedLen := hinv.poppedLen,
        fifoPrefix := hinv.fifoPrefix, slotsMatchLive := hinv.slotsMatchLive }
  | releaseProducer =>
    exact
      { capPos := hinv.capPos, slotsLen := hinv.slotsLen, headLeTail := hinv.headLeTail,
        bounded := hinv.bounded, pushedLen := hinv.pushedLen, poppedLen := hinv.poppedLen,
        fifoPrefix := hinv.fifoPrefix, slotsMatchLive := hinv.slotsMatchLive }
  | holdConsumer =>
    exact
      { capPos := hinv.capPos, slotsLen := hinv.slotsLen, headLeTail := hinv.headLeTail,
        bounded := hinv.bounded, pushedLen := hinv.pushedLen, poppedLen := hinv.poppedLen,
        fifoPrefix := hinv.fifoPrefix, slotsMatchLive := hinv.slotsMatchLive }
  | releaseConsumer =>
    exact
      { capPos := hinv.capPos, slotsLen := hinv.slotsLen, headLeTail := hinv.headLeTail,
        bounded := hinv.bounded, pushedLen := hinv.pushedLen, poppedLen := hinv.poppedLen,
        fifoPrefix := hinv.fifoPrefix, slotsMatchLive := hinv.slotsMatchLive }

/-- Every state reachable from `State.init cap` (`0 < cap`) satisfies `Inv`. -/
theorem Inv.reach {cap : Nat} (hcap : 0 < cap) {s : State} (r : Star SpscRing.step (State.init cap) s) :
    Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init hcap)

/-- Occupancy bound: `0 ≤ tail - head ≤ capacity` and `head ≤ tail` in every reachable state. -/
theorem live_count_bounded {cap : Nat} (hcap : 0 < cap) {s : State}
    (r : Star step (State.init cap) s) :
    s.head ≤ s.tail ∧ s.tail - s.head ≤ s.capacity :=
  ⟨(Inv.reach hcap r).headLeTail, (Inv.reach hcap r).bounded⟩

/-- Exact FIFO preservation: `popped` is always the exact prefix `pushed.take head`
(zero drops, zero duplicates, exact order). -/
theorem fifo_prefix_exact {cap : Nat} (hcap : 0 < cap) {s : State}
    (r : Star step (State.init cap) s) :
    s.popped = s.pushed.take s.head :=
  (Inv.reach hcap r).fifoPrefix

/-- Whenever the ring is drained (`head = tail`), `popped` equals `pushed` verbatim. -/
theorem drained_eq_pushed {cap : Nat} (hcap : 0 < cap) {s : State}
    (r : Star step (State.init cap) s) (hempty : s.head = s.tail) :
    s.popped = s.pushed := by
  have hinv := Inv.reach hcap r
  rw [hinv.fifoPrefix, hempty, ← hinv.pushedLen, List.take_length]

private theorem can_reach_drain_loop (n : Nat) :
    ∀ s : State, Inv s → s.consumerHeld = false → s.tail - s.head = n →
      CanReach step (fun t => t.head = t.tail ∧ t.popped = t.pushed) s := by
  induction n with
  | zero =>
    intro s hinv _ hzero
    have hle := hinv.headLeTail
    have heq : s.head = s.tail := by omega
    refine CanReach.now ⟨heq, ?_⟩
    rw [hinv.fifoPrefix, heq, ← hinv.pushedLen, List.take_length]
  | succ k ih =>
    intro s hinv hcons hdiff
    have hlt : s.head < s.tail := by omega
    let s1 := apply s .dequeue
    have hstep1 : step s s1 :=
      ⟨.dequeue, ⟨hinv.capPos, hcons, hlt⟩, rfl⟩
    have hinv1 : Inv s1 := hinv.step hstep1
    have hdiff1 : s1.tail - s1.head = k := by
      dsimp only [s1, apply, applyWith]
      omega
    exact CanReach.after hstep1 (ih s1 hinv1 hcons hdiff1)

/-- Liveness: from any reachable state (even with consumer barrier held), the ring
can always release the consumer barrier and drain completely with `popped = pushed`. -/
theorem can_reach_empty {cap : Nat} (hcap : 0 < cap) {s : State}
    (r : Star step (State.init cap) s) :
    CanReach step (fun t => t.head = t.tail ∧ t.popped = t.pushed) s := by
  have hinv := Inv.reach hcap r
  let s1 := apply s .releaseConsumer
  have h1 : step s s1 := ⟨.releaseConsumer, trivial, rfl⟩
  have hinv1 := hinv.step h1
  exact CanReach.after h1 (can_reach_drain_loop (s1.tail - s1.head) s1 hinv1 rfl rfl)

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `omitCapacityGuard`, enqueueing 3 elements (`10`, `20`, `30`) into a
capacity-2 ring overwrites unread slot 0 (`10` → `30`), so the subsequent
`dequeue` returns `30` instead of `10`, violating both occupancy and FIFO order. -/
theorem omitCapacityGuard_overwrites_unread_slot :
    ∃ s, Star (stepWith omitCapacityGuard) (State.init 2) s ∧
      s.popped ≠ s.pushed.take s.head := by
  let s0 := State.init 2
  let s1 := applyWith omitCapacityGuard s0 (.enqueue 10)
  let s2 := applyWith omitCapacityGuard s1 (.enqueue 20)
  let s3 := applyWith omitCapacityGuard s2 (.enqueue 30)
  let s4 := applyWith omitCapacityGuard s3 .dequeue
  have h1 : stepWith omitCapacityGuard s0 s1 :=
    ⟨.enqueue 10, ⟨by decide, rfl, .inl rfl⟩, rfl⟩
  have h2 : stepWith omitCapacityGuard s1 s2 :=
    ⟨.enqueue 20, ⟨by decide, rfl, .inl rfl⟩, rfl⟩
  have h3 : stepWith omitCapacityGuard s2 s3 :=
    ⟨.enqueue 30, ⟨by decide, rfl, .inl rfl⟩, rfl⟩
  have h4 : stepWith omitCapacityGuard s3 s4 :=
    ⟨.dequeue, ⟨by decide, rfl, by decide⟩, rfl⟩
  refine ⟨s4, Star.head h1 (Star.head h2 (Star.head h3 (Star.single h4))), ?_⟩
  decide

end Crucible.Protocol.SpscRing
