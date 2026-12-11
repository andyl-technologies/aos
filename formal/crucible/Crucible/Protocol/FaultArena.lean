import Crucible.Core.Machine

/-!
# Circular `FaultPayloadArena` non-overlap and ABI-invalid drain liveness

Formal 6-part model of `FaultPayloadArenaHeader` and `FaultCommandSlotV1` from
`crates/crucible/crucible-qemu-shmem/src/shmem/fault_command/layout.rs` and
`crates/crucible/crucible-qemu-shmem/src/shmem/fault_command/transport.rs`:

1. **State & Rules**: monotonic logical byte cursors (`readCursor`, `writeCursor`),
   fixed `arenaCapacity` (`> 0`), bounded command ring `ringCapacity`, contiguous
   per-slot reservations (`reservationStart ≤ payloadStart ≤ reservationEnd`)
   accounting for circular wraparound tail-skipping, and `Rules` (with weakened
   `wedgeOnAbiInvalid` knob).
2. **Events & Refusals**: `enqueue payloadLen abiValid` and `dequeue`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**:
   - Circular non-overlap: `readCursor ≤ writeCursor` and
     `writeCursor - readCursor ≤ arenaCapacity`.
   - Contiguous disjoint reservation chain (`ChainValid readCursor slots writeCursor`):
     every slot interval `[reservationStart, reservationEnd)` chains end-to-end
     from `readCursor` to `writeCursor`, with `reservationStart ≤ payloadStart ≤ reservationEnd`,
     so no two live payloads overlap in either logical or modular circular space.
   - `slots.length ≤ ringCapacity`, `overlapCount = 0`, `wedgedCount = 0`.
5. **Safety & Liveness Theorems**: `Inv.reach`, `arena_non_overlap`,
   `abi_invalid_still_drains`, and `can_reach_drained` (liveness even when
   ABI-invalid commands sit at the ring head).
6. **Weakened-Rules Counterexample**: `wedgeOnAbiInvalid_blocks_drain` proves
   that refusing to advance `readCursor` on an ABI-invalid command wedges the
   arena (`wedgedCount = 1`) and violates `Inv`.
-/

namespace Crucible.Protocol.FaultArena

open Crucible

/-! ## Part 1: Reservation layout, circular wraparound, state, and rules -/

/-- Default per-node fault payload arena size (`DEFAULT_FAULT_PAYLOAD_ARENA_BYTES`). -/
def defaultArenaBytes : Nat := 2106448

/-- Hard ceiling for per-node fault payload arena (`HARD_FAULT_PAYLOAD_ARENA_BYTES`). -/
def hardArenaBytes : Nat := 33563728

/-- One published transport slot carrying logical byte bounds and ABI validity. -/
structure SlotReservation where
  /-- Logical start cursor before any wraparound tail skip. -/
  reservationStart : Nat
  /-- Logical start cursor of the contiguous payload bytes (`≥ reservationStart`). -/
  payloadStart : Nat
  /-- Logical end cursor (`payloadStart + payloadLen`). -/
  reservationEnd : Nat
  /-- Whether the command envelope passed ABI validation (false → `Rejected` on dequeue). -/
  abiValid : Bool
  deriving DecidableEq, Repr, BEq

/-- Computes the contiguous circular reservation for `payloadLen` bytes starting
at `writeCursor` inside an arena of capacity `arenaCap > 0`. When `payloadLen`
does not fit in the remaining physical tail `[writeCursor % arenaCap, arenaCap)`,
the skipped tail bytes are folded into `[reservationStart, payloadStart)`. -/
def computeReservation (writeCursor arenaCap payloadLen : Nat) : Nat × Nat :=
  if payloadLen == 0 || arenaCap == 0 then
    (writeCursor, writeCursor)
  else
    let physOffset := writeCursor % arenaCap
    let tailSpace := arenaCap - physOffset
    let payloadStart := if payloadLen ≤ tailSpace then writeCursor else writeCursor + tailSpace
    (payloadStart, payloadStart + payloadLen)

/-- Policy knobs for the fault payload arena transport. -/
structure Rules where
  /-- Drain and release arena reservations even for ABI-invalid commands (`Rejected`). -/
  drainAbiInvalid : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that refuses to advance cursors on ABI-invalid commands, wedging the arena. -/
def wedgeOnAbiInvalid : Rules := { drainAbiInvalid := false }

/-- State of the SPSC circular `FaultPayloadArena` and command ring. -/
structure State where
  /-- Total physical byte capacity of the circular arena (`> 0`). -/
  arenaCapacity : Nat
  /-- Total command-ring slot capacity (`> 0`). -/
  ringCapacity : Nat
  /-- Consumer-owned logical read cursor. -/
  readCursor : Nat
  /-- Producer-owned logical write cursor. -/
  writeCursor : Nat
  /-- Live published slots in FIFO order from `readCursor` to `writeCursor`. -/
  slots : List SlotReservation
  /-- Count of ABI-valid commands cleanly drained. -/
  drainedValid : Nat
  /-- Count of ABI-invalid commands cleanly drained as `Rejected`. -/
  drainedRejected : Nat
  /-- Count of arena wedging failures (must remain 0). -/
  wedgedCount : Nat
  deriving DecidableEq, Repr

/-- Initial empty arena with positive capacities. -/
def State.init (arenaCap ringCap : Nat) : State where
  arenaCapacity := max arenaCap 1
  ringCapacity := max ringCap 1
  readCursor := 0
  writeCursor := 0
  slots := []
  drainedValid := 0
  drainedRejected := 0
  wedgedCount := 0

/-- Default test configuration (256-byte arena, 4 slots). -/
def State.defaultInit : State := State.init 256 4

/-! ## Part 2: Events and refusals -/

/-- Transitions of the circular `FaultPayloadArena`. -/
inductive Event where
  /-- Producer reserves contiguous space and publishes one command slot. -/
  | enqueue (payloadLen : Nat) (abiValid : Bool)
  /-- Consumer dequeues the head slot and releases its arena reservation. -/
  | dequeue
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Payload exceeds `arenaCapacity`. -/
  | payloadTooLarge
  /-- Command ring reached `ringCapacity`. -/
  | ringFull
  /-- Circular arena lacks contiguous capacity (`end - readCursor > arenaCapacity`). -/
  | arenaFull
  /-- Command ring is empty; nothing to dequeue. -/
  | ringEmpty
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .enqueue payloadLen _ =>
    let (_, resEnd) := computeReservation s.writeCursor s.arenaCapacity payloadLen
    payloadLen ≤ s.arenaCapacity ∧
      s.slots.length < s.ringCapacity ∧
      resEnd - s.readCursor ≤ s.arenaCapacity
  | .dequeue => s.slots ≠ []

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .enqueue payloadLen _ =>
    if payloadLen > s.arenaCapacity then .error .payloadTooLarge
    else if s.slots.length ≥ s.ringCapacity then .error .ringFull
    else
      let (_, resEnd) := computeReservation s.writeCursor s.arenaCapacity payloadLen
      if resEnd - s.readCursor > s.arenaCapacity then .error .arenaFull
      else .ok ()
  | .dequeue =>
    if s.slots.isEmpty then .error .ringEmpty else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | enqueue payloadLen abiValid =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hbig : payloadLen > s.arenaCapacity
    · simp [hbig] at h
    · simp only [hbig, ↓reduceIte] at h
      by_cases hfull : s.slots.length ≥ s.ringCapacity
      · simp [hfull] at h
      · simp only [hfull, ↓reduceIte] at h
        by_cases ha : (computeReservation s.writeCursor s.arenaCapacity payloadLen).2 - s.readCursor >
            s.arenaCapacity
        · simp [ha] at h
        · exact ⟨by omega, by omega, by omega⟩
  | dequeue =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hs : s.slots with
    | nil => simp [hs] at h
    | cons _ _ => exact List.cons_ne_nil _ _

/-- Total transition function of the circular `FaultPayloadArena`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .enqueue payloadLen abiValid =>
    let (pStart, resEnd) := computeReservation s.writeCursor s.arenaCapacity payloadLen
    let slot : SlotReservation :=
      { reservationStart := s.writeCursor
        payloadStart := pStart
        reservationEnd := resEnd
        abiValid }
    { s with
      writeCursor := resEnd
      slots := s.slots ++ [slot] }
  | .dequeue =>
    match s.slots with
    | [] => s
    | slot :: rest =>
      if slot.abiValid then
        { s with
          readCursor := slot.reservationEnd
          slots := rest
          drainedValid := s.drainedValid + 1 }
      else if rules.drainAbiInvalid then
        -- Sound transport framing: still consume and release the arena reservation!
        { s with
          readCursor := slot.reservationEnd
          slots := rest
          drainedRejected := s.drainedRejected + 1 }
      else
        -- Weakened: refuses to advance cursor, wedging the arena!
        { s with wedgedCount := s.wedgedCount + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `FaultPayloadArena` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Contiguous chain predicate & inductive invariant -/

/-- Proves that `slots` forms a contiguous, pairwise non-overlapping chain of
reservations covering exactly `[startCursor, endCursor)`. -/
def ChainValid (startCursor : Nat) : List SlotReservation → Nat → Prop
  | [], endCursor => startCursor = endCursor
  | slot :: rest, endCursor =>
    slot.reservationStart = startCursor ∧
      slot.reservationStart ≤ slot.payloadStart ∧
      slot.payloadStart ≤ slot.reservationEnd ∧
      ChainValid slot.reservationEnd rest endCursor

private theorem chainValid_le {startCursor endCursor : Nat} {slots : List SlotReservation}
    (h : ChainValid startCursor slots endCursor) : startCursor ≤ endCursor := by
  induction slots generalizing startCursor with
  | nil => simp [ChainValid] at h; omega
  | cons slot rest ih =>
    rcases h with ⟨hstart, h1, h2, hrest⟩
    have hrec := ih hrest
    omega

private theorem chainValid_append {startCursor midCursor endCursor : Nat}
    {slots : List SlotReservation} {slot : SlotReservation}
    (hchain : ChainValid startCursor slots midCursor)
    (hstart : slot.reservationStart = midCursor)
    (h1 : slot.reservationStart ≤ slot.payloadStart)
    (h2 : slot.payloadStart ≤ slot.reservationEnd)
    (hend : slot.reservationEnd = endCursor) :
    ChainValid startCursor (slots ++ [slot]) endCursor := by
  induction slots generalizing startCursor with
  | nil =>
    simp only [ChainValid] at hchain
    subst hchain
    exact ⟨hstart, h1, h2, hend⟩
  | cons hd tail ih =>
    rcases hchain with ⟨hs, ha, hb, hrest⟩
    exact ⟨hs, ha, hb, ih hrest⟩

private theorem computeReservation_bounds (w cap len : Nat) :
    w ≤ (computeReservation w cap len).1 ∧
      (computeReservation w cap len).1 ≤ (computeReservation w cap len).2 := by
  unfold computeReservation
  split
  · exact ⟨Nat.le_refl w, Nat.le_refl w⟩
  · dsimp only
    split <;> constructor <;> omega

/-- Inductive invariant of the circular `FaultPayloadArena`. -/
structure Inv (s : State) : Prop where
  /-- Arena capacity is positive. -/
  arenaPos : 0 < s.arenaCapacity
  /-- Read cursor never overtakes write cursor. -/
  readLeWrite : s.readCursor ≤ s.writeCursor
  /-- Live bytes never exceed `arenaCapacity` (circular non-overlap!). -/
  nonOverlap : s.writeCursor - s.readCursor ≤ s.arenaCapacity
  /-- Live slots form a contiguous, non-overlapping chain from `readCursor` to `writeCursor`. -/
  chain : ChainValid s.readCursor s.slots s.writeCursor
  /-- Ring occupancy never exceeds `ringCapacity`. -/
  ringBounded : s.slots.length ≤ s.ringCapacity
  /-- Zero arena wedges. -/
  noWedge : s.wedgedCount = 0

/-! ## Part 5: Safety and drain-liveness theorems -/

/-- `State.init arenaCap ringCap` satisfies `Inv`. -/
theorem Inv.init (arenaCap ringCap : Nat) : Inv (State.init arenaCap ringCap) where
  arenaPos := by simp [State.init]; omega
  readLeWrite := Nat.le_refl 0
  nonOverlap := by simp [State.init]
  chain := rfl
  ringBounded := Nat.zero_le _
  noWedge := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | enqueue payloadLen abiValid =>
    rcases hallow with ⟨_, hring, hcap⟩
    have ⟨hb1, hb2⟩ := computeReservation_bounds s.writeCursor s.arenaCapacity payloadLen
    refine
      { arenaPos := hinv.arenaPos
        readLeWrite := by dsimp only [applyWith]; have := hinv.readLeWrite; omega
        nonOverlap := by dsimp only [applyWith]; exact hcap
        chain := by
          dsimp only [applyWith]
          exact chainValid_append hinv.chain rfl hb1 hb2 rfl
        ringBounded := by simp [applyWith]; omega
        noWedge := hinv.noWedge }
  | dequeue =>
    cases hs : s.slots with
    | nil => exact absurd hs hallow
    | cons slot rest =>
      have hch := hinv.chain
      rw [hs] at hch
      rcases hch with ⟨hstart, h1, h2, hrest⟩
      have hleW := chainValid_le hrest
      have hrb : rest.length ≤ s.ringCapacity := by
        have := hinv.ringBounded
        simp [hs] at this
        omega
      cases hv : slot.abiValid with
      | true =>
        exact
          { arenaPos := by simp only [applyWith, hs, hv, ↓reduceIte]; exact hinv.arenaPos
            readLeWrite := by simp only [applyWith, hs, hv, ↓reduceIte]; exact hleW
            nonOverlap := by
              simp only [applyWith, hs, hv, ↓reduceIte]
              have := hinv.nonOverlap
              omega
            chain := by simp only [applyWith, hs, hv, ↓reduceIte]; exact hrest
            ringBounded := by simp only [applyWith, hs, hv, ↓reduceIte]; exact hrb
            noWedge := by simp only [applyWith, hs, hv, ↓reduceIte]; exact hinv.noWedge }
      | false =>
        exact
          { arenaPos := by
              simp only [applyWith, hs, hv, Bool.false_eq_true, ↓reduceIte]
              exact hinv.arenaPos
            readLeWrite := by simp only [applyWith, hs, hv, Bool.false_eq_true, ↓reduceIte]; exact hleW
            nonOverlap := by
              simp only [applyWith, hs, hv, Bool.false_eq_true, ↓reduceIte]
              have := hinv.nonOverlap
              omega
            chain := by simp only [applyWith, hs, hv, Bool.false_eq_true, ↓reduceIte]; exact hrest
            ringBounded := by simp only [applyWith, hs, hv, Bool.false_eq_true, ↓reduceIte]; exact hrb
            noWedge := by simp only [applyWith, hs, hv, Bool.false_eq_true, ↓reduceIte]; exact hinv.noWedge }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {a r : Nat} {s : State} (run : Star FaultArena.step (State.init a r) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) run (Inv.init a r)

/-- Circular non-overlap: in every reachable state, live bytes fit within
`arenaCapacity` and all slots form a contiguous non-overlapping chain. -/
theorem arena_non_overlap {a r : Nat} {s : State} (run : Star step (State.init a r) s) :
    s.readCursor ≤ s.writeCursor ∧
      s.writeCursor - s.readCursor ≤ s.arenaCapacity ∧
      ChainValid s.readCursor s.slots s.writeCursor := by
  have hinv := Inv.reach run
  exact ⟨hinv.readLeWrite, hinv.nonOverlap, hinv.chain⟩

/-- Dequeuing an ABI-invalid command still drains the slot and advances `readCursor`. -/
theorem abi_invalid_still_drains (s : State) (slot : SlotReservation)
    (rest : List SlotReservation) (hs : s.slots = slot :: rest) (hinv : slot.abiValid = false) :
    let t := apply s .dequeue
    t.slots = rest ∧ t.readCursor = slot.reservationEnd ∧
      t.drainedRejected = s.drainedRejected + 1 := by
  simp [apply, applyWith, hs, hinv]

private theorem drain_all_slots (n : Nat) :
    ∀ s : State, Inv s → s.slots.length = n →
      CanReach step (fun t => t.slots = [] ∧ t.readCursor = t.writeCursor) s := by
  induction n with
  | zero =>
    intro s hinv hlen
    have hempty : s.slots = [] := List.eq_nil_of_length_eq_zero hlen
    have hch := hinv.chain
    rw [hempty] at hch
    exact CanReach.now ⟨hempty, hch⟩
  | succ k ih =>
    intro s hinv hlen
    cases hs : s.slots with
    | nil => simp [hs] at hlen
    | cons slot rest =>
      have hallow : Allowed s .dequeue := by
        show s.slots ≠ []
        rw [hs]
        exact List.cons_ne_nil _ _
      let s1 := apply s .dequeue
      have hstep : step s s1 := ⟨.dequeue, hallow, rfl⟩
      have hinv1 := hinv.step hstep
      have hlen1 : s1.slots.length = k := by
        simp only [s1, apply, applyWith, hs]
        cases slot.abiValid <;> simp_all
      exact CanReach.after hstep (ih s1 hinv1 hlen1)

/-- Drain liveness: from ANY reachable state (including states with ABI-invalid
commands), repeated `dequeue` drains the entire arena back to empty with
`readCursor = writeCursor`. -/
theorem can_reach_drained {a r : Nat} {s : State} (run : Star step (State.init a r) s) :
    CanReach step (fun t => t.slots = [] ∧ t.readCursor = t.writeCursor) s :=
  drain_all_slots s.slots.length s (Inv.reach run) rfl

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `wedgeOnAbiInvalid`, enqueuing an ABI-invalid command and attempting
to dequeue it increments `wedgedCount` without releasing the slot or advancing
`readCursor`, violating `Inv`. -/
theorem wedgeOnAbiInvalid_blocks_drain :
    ∃ s, Star (stepWith wedgeOnAbiInvalid) State.defaultInit s ∧
      s.slots.length = 1 ∧ s.wedgedCount = 1 ∧ ¬ Inv s := by
  let events : List Event := [.enqueue 64 false, .dequeue]
  let sf := run (applyWith wedgeOnAbiInvalid) State.defaultInit events
  have hok : (machineWith wedgeOnAbiInvalid).replayStrict 0 State.defaultInit events = .ok sf :=
    rfl
  refine ⟨sf, StepMachine.replayStrict_reaches (machineWith wedgeOnAbiInvalid) hok, rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noWedge
  simp [sf, events, run, applyWith, wedgeOnAbiInvalid, State.defaultInit, State.init,
    computeReservation] at hzero

end Crucible.Protocol.FaultArena
