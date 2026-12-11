import Crucible.Core.Machine

/-!
# Guest white-box doorbell ABI (`crucible-guest`)

Formal 6-part model of `crates/crucible/crucible-guest/src/lib.rs` and
`crates/crucible/crucible-qemu-protocol/src/doorbell_marker.rs`:

1. **State & Rules**: exact `maxDoorbellBytes = 4608` (`WHITEBOX_MARKER_BODY_MAX_BYTES`),
   `doorbellHeaderBytes = 12` (`WHITEBOX_DOORBELL_FRAME_HEADER_LEN`), marker
   kind vocabulary, monotonic marker sequence, immutable canonical simulation
   state hash (read-only non-interference), and `Rules` (with weakened
   `allowOversizedDoorbell` knob).
2. **Events & Refusals**: `emitMarker kind payloadBytes` and
   `attemptCanonicalWrite newHash`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: every emitted marker obeys
   `payloadBytes ≤ maxDoorbellBytes`, sequences are strictly monotonic
   (`0, 1, ..., nextSeq - 1`), `canonicalStateHash` never mutates, and zero
   oversized markers were emitted.
5. **Safety & Reachability Theorems**: `Inv.reach`, `doorbell_payload_bounded`,
   `marker_seq_monotonic`, `read_only_noninterference`, and `can_reach_emitted`.
6. **Weakened-Rules Counterexample**: `allowOversizedDoorbell_exceeds_abi_limit`
   proves that omitting the `maxDoorbellBytes` check admits an oversized frame
   exceeding 4,608 bytes, violating `Inv`.
-/

namespace Crucible.Vm.Guest

open Crucible

/-! ## Part 1: Doorbell ABI constants, marker vocabulary, and rules -/

/-- Exact maximum white-box marker body length (`WHITEBOX_MARKER_BODY_MAX_BYTES`). -/
def maxDoorbellBytes : Nat := 4608

/-- Fixed doorbell frame header length (`WHITEBOX_DOORBELL_FRAME_HEADER_LEN`). -/
def doorbellHeaderBytes : Nat := 12

/-- White-box doorbell marker kinds emitted by `crucible-guest`. -/
inductive MarkerKind where
  | assertion
  | lifecycle
  | event
  | coverage
  | measurementBegin
  | metricSample
  | measurementEnd
  | semanticMarker
  | randomRequest
  deriving DecidableEq, Repr, BEq

/-- One emitted white-box doorbell marker record. -/
structure EmittedMarker where
  /-- Strictly monotonic emission sequence number. -/
  seq : Nat
  /-- Marker kind tag. -/
  kind : MarkerKind
  /-- Encoded body byte length. -/
  payloadBytes : Nat
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for the guest doorbell ABI machine. -/
structure Rules where
  /-- Enforce `payloadBytes ≤ maxDoorbellBytes` (`4608`). -/
  enforceMaxBytes : Bool := true
  /-- Reject any canonical simulation state mutation from guest observer code. -/
  enforceReadOnly : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set omitting the `maxDoorbellBytes` bound. -/
def allowOversizedDoorbell : Rules := { enforceMaxBytes := false }

/-- State of the guest doorbell emitter and observed canonical world digest. -/
structure State where
  /-- Next monotonic marker sequence number. -/
  nextSeq : Nat
  /-- Canonical world state hash (must remain unchanged by guest observer). -/
  canonicalStateHash : Nat
  /-- Initial canonical world state hash anchor. -/
  initialCanonicalHash : Nat
  /-- Emitted markers in chronological emission order. -/
  emitted : List EmittedMarker
  /-- Count of oversized markers admitted (must remain 0). -/
  oversizedCount : Nat
  /-- Count of canonical mutations admitted (must remain 0). -/
  canonicalMutationCount : Nat
  deriving DecidableEq, Repr

/-- Initial guest emitter state anchored to `canonicalHash`. -/
def State.init (canonicalHash : Nat := 0) : State where
  nextSeq := 0
  canonicalStateHash := canonicalHash
  initialCanonicalHash := canonicalHash
  emitted := []
  oversizedCount := 0
  canonicalMutationCount := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of the guest doorbell emitter. -/
inductive Event where
  /-- Emit one white-box marker with `payloadBytes` encoded body bytes. -/
  | emitMarker (kind : MarkerKind) (payloadBytes : Nat)
  /-- Attempt to mutate canonical simulation state (must always be refused). -/
  | attemptCanonicalWrite (newHash : Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Payload exceeded `maxDoorbellBytes` (`4608`). -/
  | payloadTooLarge (actual limit : Nat)
  /-- Guest observer is strictly read-only and may never mutate canonical state. -/
  | readOnlyViolation
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (_s : State) : Event → Prop
  | .emitMarker _ payloadBytes =>
    rules.enforceMaxBytes = false ∨ payloadBytes ≤ maxDoorbellBytes
  | .attemptCanonicalWrite _ =>
    rules.enforceReadOnly = false

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (_s : State) : Event → Except Refusal Unit
  | .emitMarker _ payloadBytes =>
    if rules.enforceMaxBytes && payloadBytes > maxDoorbellBytes then
      .error (.payloadTooLarge payloadBytes maxDoorbellBytes)
    else
      .ok ()
  | .attemptCanonicalWrite _ =>
    if rules.enforceReadOnly then .error .readOnlyViolation else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | emitMarker kind payloadBytes =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases he : rules.enforceMaxBytes with
    | false => exact .inl rfl
    | true =>
      by_cases hgt : payloadBytes > maxDoorbellBytes
      · simp [he, hgt] at h
      · exact .inr (by omega)
  | attemptCanonicalWrite newHash =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : rules.enforceReadOnly with
    | false => rfl
    | true => simp [hr] at h

/-- Total transition function of the guest doorbell machine. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .emitMarker kind payloadBytes =>
    let marker : EmittedMarker := { seq := s.nextSeq, kind, payloadBytes }
    let bad := if payloadBytes > maxDoorbellBytes then 1 else 0
    { s with
      nextSeq := s.nextSeq + 1
      emitted := s.emitted ++ [marker]
      oversizedCount := s.oversizedCount + bad }
  | .attemptCanonicalWrite newHash =>
    { s with
      canonicalStateHash := newHash
      canonicalMutationCount := s.canonicalMutationCount + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production guest doorbell step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of the guest doorbell emitter. -/
structure Inv (s : State) : Prop where
  /-- Every emitted marker payload obeys `payloadBytes ≤ maxDoorbellBytes`. -/
  allBounded : ∀ m ∈ s.emitted, m.payloadBytes ≤ maxDoorbellBytes
  /-- Emitted sequence numbers equal `0, 1, ..., nextSeq - 1`. -/
  seqExact : s.emitted.map (·.seq) = List.range s.nextSeq
  /-- Canonical simulation state is untouched (read-only non-interference). -/
  readOnly : s.canonicalStateHash = s.initialCanonicalHash ∧ s.canonicalMutationCount = 0
  /-- Zero oversized markers admitted. -/
  noOversized : s.oversizedCount = 0

/-! ## Part 5: Safety and reachability theorems -/

/-- `State.init h` satisfies `Inv`. -/
theorem Inv.init (h : Nat) : Inv (State.init h) where
  allBounded := fun _ hm => by cases hm
  seqExact := rfl
  readOnly := ⟨rfl, rfl⟩
  noOversized := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | emitMarker kind payloadBytes =>
    have hle : payloadBytes ≤ maxDoorbellBytes := by
      rcases hallow with hfalse | hle
      · cases hfalse
      · exact hle
    have hnotgt : ¬ payloadBytes > maxDoorbellBytes := by omega
    refine
      { allBounded := fun m hm => by
          simp only [applyWith, List.mem_append, List.mem_singleton] at hm
          rcases hm with hold | rfl
          · exact hinv.allBounded m hold
          · exact hle
        seqExact := by
          dsimp only [applyWith]
          rw [List.map_append, hinv.seqExact, List.range_succ]
          rfl
        readOnly := hinv.readOnly
        noOversized := by
          simp [applyWith, hnotgt, hinv.noOversized] }
  | attemptCanonicalWrite _ =>
    cases hallow

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {h : Nat} {s : State} (r : Star Guest.step (State.init h) s) : Inv s :=
  Star.invariant (fun _ _ hi hs => hi.step hs) r (Inv.init h)

/-- Every emitted marker obeys the `4608`-byte doorbell ABI ceiling. -/
theorem doorbell_payload_bounded {h : Nat} {s : State} (r : Star step (State.init h) s)
    (m : EmittedMarker) (hm : m ∈ s.emitted) :
    m.payloadBytes ≤ maxDoorbellBytes :=
  (Inv.reach r).allBounded m hm

/-- Marker sequence numbers are strictly monotonic (`List.range nextSeq`). -/
theorem marker_seq_monotonic {h : Nat} {s : State} (r : Star step (State.init h) s) :
    s.emitted.map (·.seq) = List.range s.nextSeq :=
  (Inv.reach r).seqExact

/-- Read-only non-interference: guest doorbell activity never alters `canonicalStateHash`. -/
theorem read_only_noninterference {h : Nat} {s : State} (r : Star step (State.init h) s) :
    s.canonicalStateHash = h := by
  have hinit : s.initialCanonicalHash = h := by
    induction r with
    | refl => rfl
    | tail _ hstep ih =>
      rcases hstep with ⟨e, _, rfl⟩
      cases e <;> exact ih
  rw [← hinit]
  exact (Inv.reach r).readOnly.1

/-- Emitting a sequence of bounded markers is reachable from `State.init`. -/
theorem can_reach_emitted (h : Nat) :
    CanReach step (fun s => s.nextSeq = 2 ∧ s.canonicalStateHash = h) (State.init h) := by
  let s1 := apply (State.init h) (.emitMarker .lifecycle 64)
  let s2 := apply s1 (.emitMarker .assertion 4608)
  have h1 : step (State.init h) s1 := ⟨.emitMarker .lifecycle 64, .inr (by decide), rfl⟩
  have h2 : step s1 s2 := ⟨.emitMarker .assertion 4608, .inr (by decide), rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl⟩))

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `allowOversizedDoorbell`, emitting a 4,609-byte payload succeeds and
violates the `4608`-byte doorbell ABI bound (`¬ Inv`). -/
theorem allowOversizedDoorbell_exceeds_abi_limit :
    ∃ s, Star (stepWith allowOversizedDoorbell) (State.init 0) s ∧
      s.oversizedCount = 1 ∧ ¬ Inv s := by
  let s1 := applyWith allowOversizedDoorbell (State.init 0) (.emitMarker .event 4609)
  have h1 : stepWith allowOversizedDoorbell (State.init 0) s1 :=
    ⟨.emitMarker .event 4609, .inl rfl, rfl⟩
  refine ⟨s1, Star.single h1, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noOversized
  simp [s1, applyWith, State.init, maxDoorbellBytes] at hzero

end Crucible.Vm.Guest
