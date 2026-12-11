/-!
# Superdense virtual time, quantum grids, and timing models

Crucible's coordinator timeline uses exact picosecond ticks (`TICKS_PER_NS := 1000`,
`TICKS_PER_INSTRUCTION := 50`) refined by a causal microstep index and a
four-phase sub-microstep order (`boundaryControl < publication < delivery < reaction`).
This matches `crates/crucible/crucible-node-format/src/timing.rs` and
`crates/crucible/crucible-qemu-shmem/src/lib.rs`.

Nodes declare either an `exact` timing capability (arbitrary virtual-time
ceilings) or a `quantized` timing capability aligned to a regular `QuantumGrid`
`phasePs + index * quantumPs`. `TimingModel.verifyCeiling` fails closed on
off-grid ceilings so the coordinator never silently rounds a schedule boundary.

## Theorems

* `Position.lt_irrefl`, `Position.lt_trans`, `Position.lt_trichotomy`,
  `Position.lt_asymm`: `Position.lt` is a strict total order.
* `Position.reactionPublication_gt`, `Position.advancePs_gt`: valid timeline
  transitions strictly advance the superdense coordinate.
* `QuantumGrid.contains_boundary`: every grid boundary belongs to the grid.
* `QuantumGrid.predecessor_le`, `QuantumGrid.le_successor`: predecessor and
  successor bound every instant from below and above.
* `QuantumGrid.contains_iff_pred_eq_succ`: an instant lies on the grid iff its
  predecessor equals its successor.
* `TimingModel.verifyCeiling_quantized_iff`: a quantized node accepts a ceiling
  iff it lies on its quantum grid.
* `TimingModel.verifyCeiling_alignCeiling`: aligning any target produces a
  ceiling that passes `verifyCeiling`.
-/

namespace Crucible.Core.Time

/-- Exact virtual-time progress for one retired guest instruction, in picoseconds. -/
def TICKS_PER_INSTRUCTION : Nat := 50

/-- Number of picosecond ticks in one virtual nanosecond. -/
def TICKS_PER_NS : Nat := 1000

/-- Canonical ordering profile identifier for superdense coordinates. -/
def EXACT_ORDERING_PROFILE : String := "superdense-v1"

/-! ## Superdense phase and position -/

/-- Sub-microstep coordinator phase ordering. -/
inductive Phase where
  /-- Applies coordinator boundary controls before publication. -/
  | boundaryControl
  /-- Publishes previously produced outputs. -/
  | publication
  /-- Delivers canonically staged inputs. -/
  | delivery
  /-- Executes node reactions and independent alarms. -/
  | reaction
  deriving DecidableEq, Repr, BEq

namespace Phase

/-- Numeric wire rank of a phase (`0..3`). -/
def rank : Phase → Nat
  | .boundaryControl => 0
  | .publication => 1
  | .delivery => 2
  | .reaction => 3

/-- Decodes a wire rank into a phase. -/
def ofNat? : Nat → Option Phase
  | 0 => some .boundaryControl
  | 1 => some .publication
  | 2 => some .delivery
  | 3 => some .reaction
  | _ => none

/-- Strict order on phases. -/
def lt (a b : Phase) : Prop := a.rank < b.rank

instance (a b : Phase) : Decidable (a.lt b) :=
  inferInstanceAs (Decidable (a.rank < b.rank))

/-- Distinct phases have distinct ranks. -/
theorem rank_injective {a b : Phase} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp [rank] at h <;> rfl

end Phase

/-- Superdense coordinate on the `superdense-v1` coordinator timeline. -/
structure Position where
  /-- Modeled instant in picoseconds. -/
  timePs : Nat
  /-- Causal ordering index at the same picosecond instant. -/
  microstep : Nat
  /-- Sub-microstep phase ordering. -/
  phase : Phase
  deriving DecidableEq, Repr, BEq

namespace Position

/-- Origin coordinate `(0, 0, boundaryControl)`. -/
def zero : Position := ⟨0, 0, .boundaryControl⟩

/-- Reaction-phase coordinate at `timePs`, microstep `0`. -/
def atPs (timePs : Nat) : Position := ⟨timePs, 0, .reaction⟩

/-- Strict lexicographic order on superdense positions. -/
def lt (a b : Position) : Prop :=
  a.timePs < b.timePs ∨
    (a.timePs = b.timePs ∧
      (a.microstep < b.microstep ∨
        (a.microstep = b.microstep ∧ a.phase.lt b.phase)))

instance (a b : Position) : Decidable (a.lt b) := by
  unfold lt
  infer_instance

/-- Weak lexicographic order on superdense positions. -/
def le (a b : Position) : Prop := a.lt b ∨ a = b

instance (a b : Position) : Decidable (a.le b) := by
  unfold le
  infer_instance

/-- `Position.lt` is irreflexive. -/
theorem lt_irrefl (a : Position) : ¬ a.lt a := by
  unfold lt Phase.lt
  omega

/-- `Position.lt` is transitive. -/
theorem lt_trans {a b c : Position} (hab : a.lt b) (hbc : b.lt c) : a.lt c := by
  unfold lt Phase.lt at *
  omega

/-- `Position.lt` is trichotomous. -/
theorem lt_trichotomy (a b : Position) : a.lt b ∨ a = b ∨ b.lt a := by
  by_cases ht : a.timePs < b.timePs
  · exact .inl (.inl ht)
  · by_cases ht2 : b.timePs < a.timePs
    · exact .inr (.inr (.inl ht2))
    · have hteq : a.timePs = b.timePs := by omega
      by_cases hm : a.microstep < b.microstep
      · exact .inl (.inr ⟨hteq, .inl hm⟩)
      · by_cases hm2 : b.microstep < a.microstep
        · exact .inr (.inr (.inr ⟨hteq.symm, .inl hm2⟩))
        · have hmeq : a.microstep = b.microstep := by omega
          by_cases hp : a.phase.rank < b.phase.rank
          · exact .inl (.inr ⟨hteq, .inr ⟨hmeq, hp⟩⟩)
          · by_cases hp2 : b.phase.rank < a.phase.rank
            · exact .inr (.inr (.inr ⟨hteq.symm, .inr ⟨hmeq.symm, hp2⟩⟩))
            · have hpeq : a.phase = b.phase := Phase.rank_injective (by omega)
              cases a; cases b
              simp only at hteq hmeq hpeq
              exact .inr (.inl (by subst hteq; subst hmeq; subst hpeq; rfl))

/-- `Position.lt` is asymmetric. -/
theorem lt_asymm {a b : Position} (h : a.lt b) : ¬ b.lt a :=
  fun hba => lt_irrefl a (lt_trans h hba)

/-- Advances to a same-time publication in the next microstep, rejecting
microsteps exceeding `maximumMicrosteps`. -/
def reactionPublication (p : Position) (maximumMicrosteps : Nat) : Except String Position :=
  let next := p.microstep + 1
  if next ≤ maximumMicrosteps then
    .ok { timePs := p.timePs, microstep := next, phase := .publication }
  else
    .error "publication exceeds admitted maximum_microsteps"

/-- Advancing to a reaction publication strictly increases the position. -/
theorem reactionPublication_gt {p q : Position} {maxM : Nat}
    (h : p.reactionPublication maxM = .ok q) : p.lt q := by
  unfold reactionPublication at h
  dsimp only at h
  split at h
  · cases h
    exact .inr ⟨rfl, .inl (Nat.lt_succ_self p.microstep)⟩
  · cases h

/-- Advances modeled time by `deltaPs`, rejecting a zero delta and resetting
microstep to `0` and phase to `boundaryControl`. -/
def advancePs (p : Position) (deltaPs : Nat) : Except String Position :=
  if deltaPs = 0 then
    .error "time advance must be positive"
  else
    .ok { timePs := p.timePs + deltaPs, microstep := 0, phase := .boundaryControl }

/-- Advancing modeled time by a positive delta strictly increases the position. -/
theorem advancePs_gt {p q : Position} {deltaPs : Nat}
    (h : p.advancePs deltaPs = .ok q) : p.lt q := by
  unfold advancePs at h
  split at h
  · cases h
  · rename_i hne
    cases h
    exact .inl (by dsimp only; omega)

end Position

/-! ## Regular quantum grid -/

/-- Validated regular coordinator boundary grid `phasePs + index * quantumPs`. -/
structure QuantumGrid where
  /-- Positive spacing between adjacent grid boundaries, in picoseconds. -/
  quantumPs : Nat
  /-- Offset of the first boundary in `0..quantumPs`. -/
  phasePs : Nat
  /-- Grid spacing is strictly positive. -/
  quantum_pos : 0 < quantumPs
  /-- Phase offset lies strictly below the quantum spacing. -/
  phase_lt : phasePs < quantumPs
  deriving DecidableEq, Repr

namespace QuantumGrid

/-- Validates wire parameters and constructs a `QuantumGrid`. -/
def mk? (quantumPs phasePs : Nat) : Except String QuantumGrid :=
  if hq : 0 < quantumPs then
    if hp : phasePs < quantumPs then
      .ok { quantumPs, phasePs, quantum_pos := hq, phase_lt := hp }
    else
      .error "require phase_ps < quantum_ps"
  else
    .error "require positive quantum_ps"

/-- Calculates the `index`-th grid boundary `phasePs + index * quantumPs`. -/
def boundary (g : QuantumGrid) (index : Nat) : Nat :=
  g.phasePs + index * g.quantumPs

/-- Reports whether `instant` lies exactly on the grid. -/
def contains (g : QuantumGrid) (instant : Nat) : Bool :=
  decide (g.phasePs ≤ instant) && decide ((instant - g.phasePs) % g.quantumPs = 0)

/-- Returns the greatest grid boundary at or before `instant`, or `none` when
`instant < phasePs`. -/
def predecessor (g : QuantumGrid) (instant : Nat) : Option Nat :=
  if instant < g.phasePs then
    none
  else
    some (g.boundary ((instant - g.phasePs) / g.quantumPs))

/-- Returns the least grid boundary at or after `instant`. -/
def successor (g : QuantumGrid) (instant : Nat) : Nat :=
  if instant ≤ g.phasePs then
    g.phasePs
  else
    let delta := instant - g.phasePs
    let q := delta / g.quantumPs
    let bump := if delta % g.quantumPs = 0 then 0 else 1
    g.boundary (q + bump)

/-- Every grid boundary lies on the grid. -/
theorem contains_boundary (g : QuantumGrid) (index : Nat) :
    g.contains (g.boundary index) = true := by
  unfold contains boundary
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · omega
  · have hsub : g.phasePs + index * g.quantumPs - g.phasePs = index * g.quantumPs := by omega
    rw [hsub]
    exact Nat.mul_mod_left index g.quantumPs

/-- Every predecessor is less than or equal to `instant`. -/
theorem predecessor_le (g : QuantumGrid) (instant p : Nat)
    (h : g.predecessor instant = some p) : p ≤ instant := by
  unfold predecessor at h
  split at h
  · cases h
  · rename_i hge
    cases h
    unfold boundary
    have hmul : (instant - g.phasePs) / g.quantumPs * g.quantumPs ≤ instant - g.phasePs := by
      have hdm := Nat.div_add_mod (instant - g.phasePs) g.quantumPs
      have hcomm : g.quantumPs * ((instant - g.phasePs) / g.quantumPs) =
          (instant - g.phasePs) / g.quantumPs * g.quantumPs := Nat.mul_comm _ _
      omega
    omega

/-- Every predecessor belongs to the grid. -/
theorem predecessor_contains (g : QuantumGrid) (instant p : Nat)
    (h : g.predecessor instant = some p) : g.contains p = true := by
  unfold predecessor at h
  split at h
  · cases h
  · cases h
    exact g.contains_boundary _

/-- Every instant is less than or equal to its successor. -/
theorem le_successor (g : QuantumGrid) (instant : Nat) :
    instant ≤ g.successor instant := by
  unfold successor
  split
  · omega
  · rename_i hgt
    dsimp only
    unfold boundary
    have hdm := Nat.div_add_mod (instant - g.phasePs) g.quantumPs
    have hmod_lt : (instant - g.phasePs) % g.quantumPs < g.quantumPs :=
      Nat.mod_lt _ g.quantum_pos
    have hcomm : g.quantumPs * ((instant - g.phasePs) / g.quantumPs) =
        (instant - g.phasePs) / g.quantumPs * g.quantumPs := Nat.mul_comm _ _
    split
    · rename_i hzero
      simp only [Nat.add_zero]
      omega
    · rw [Nat.add_mul, Nat.one_mul]
      omega

/-- Every successor belongs to the grid. -/
theorem successor_contains (g : QuantumGrid) (instant : Nat) :
    g.contains (g.successor instant) = true := by
  unfold successor
  split
  · simpa [boundary] using g.contains_boundary 0
  · exact g.contains_boundary _

/-- An instant lies on the grid iff its predecessor equals `some (successor instant)`. -/
theorem contains_iff_pred_eq_succ (g : QuantumGrid) (instant : Nat) :
    g.contains instant = true ↔ g.predecessor instant = some (g.successor instant) := by
  constructor
  · intro hcont
    unfold contains at hcont
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcont
    rcases hcont with ⟨hge, hmod⟩
    unfold predecessor successor
    have hnotlt : ¬ instant < g.phasePs := by omega
    simp only [hnotlt, ↓reduceIte]
    by_cases hle : instant ≤ g.phasePs
    · have heq : instant = g.phasePs := by omega
      subst heq
      simp only [Nat.le_refl, ↓reduceIte, Nat.sub_self, Nat.zero_div, boundary, Nat.zero_mul,
        Nat.add_zero]
    · simp only [hle, ↓reduceIte, hmod, Nat.add_zero]
  · intro heq
    have hle1 : g.successor instant ≤ instant := g.predecessor_le instant (g.successor instant) heq
    have hle2 : instant ≤ g.successor instant := g.le_successor instant
    have hsame : instant = g.successor instant := by omega
    rw [hsame]
    exact g.successor_contains instant

end QuantumGrid

/-! ## Timing capability schemas -/

/-- Timing capability for exact-boundary nodes (QEMU TCG icount, gem5). -/
structure ExactTiming where
  /-- Ordering profile name; must be `EXACT_ORDERING_PROFILE`. -/
  orderingProfile : String := EXACT_ORDERING_PROFILE
  /-- Maximum microsteps admitted at a single picosecond instant. -/
  maxMicrosteps : Nat := 1024
  /-- Minimum representable execution step in picoseconds. -/
  instructionGranularityPs : Nat := TICKS_PER_INSTRUCTION
  /-- Whether exact pause at arbitrary ceilings is supported. -/
  supportsExactPause : Bool := true
  /-- Whether replay from identical inputs is bit-identical. -/
  supportsDeterministicReplay : Bool := true
  deriving DecidableEq, Repr

/-- Validates an exact timing capability declaration. -/
def ExactTiming.validate (e : ExactTiming) : Except String Unit :=
  if e.orderingProfile ≠ EXACT_ORDERING_PROFILE then
    .error "expected superdense-v1 ordering profile"
  else if e.maxMicrosteps = 0 then
    .error "max_microsteps must be positive"
  else if e.instructionGranularityPs = 0 then
    .error "instruction_granularity_ps must be positive"
  else
    .ok ()

/-- Timing capability for quantized-window nodes (opt-in KVM). -/
structure QuantizedTiming where
  /-- Regular coordinator window grid onto which ceilings must align. -/
  grid : QuantumGrid
  /-- Maximum host stop-latency budget in nanoseconds. -/
  stopBudgetNs : Nat := 1_000_000
  /-- Virtual-to-host clock ratio numerator (positive). -/
  clockRatioNum : Nat := 1
  /-- Virtual-to-host clock ratio denominator (positive). -/
  clockRatioDen : Nat := 1
  /-- Whether intra-window microarchitectural nondeterminism is admitted. -/
  admittedNondeterminism : Bool := true
  deriving DecidableEq, Repr

/-- Validates a quantized timing capability declaration. -/
def QuantizedTiming.validate (q : QuantizedTiming) : Except String Unit :=
  if q.stopBudgetNs = 0 then
    .error "stop_budget_ns must be positive"
  else if q.clockRatioNum = 0 || q.clockRatioDen = 0 then
    .error "clock ratio numerator and denominator must be positive"
  else
    .ok ()

/-- Node timing capability: exact virtual time or quantized regular grid. -/
inductive TimingModel where
  /-- Exact virtual-time ceiling precision. -/
  | exact (e : ExactTiming)
  /-- Quantized window ceilings aligned to a regular grid. -/
  | quantized (q : QuantizedTiming)
  deriving DecidableEq, Repr

namespace TimingModel

/-- Reports whether this model is exact. -/
def isExact : TimingModel → Bool
  | .exact _ => true
  | .quantized _ => false

/-- Fail-closed ceiling verification. Exact nodes admit every ceiling;
quantized nodes reject any off-grid ceiling without silent rounding. -/
def verifyCeiling (m : TimingModel) (targetPs : Nat) : Except String Nat :=
  match m with
  | .exact _ => .ok targetPs
  | .quantized q =>
    if q.grid.contains targetPs then
      .ok targetPs
    else
      .error "quantized node requires a ceiling aligned to its quantum grid"

/-- Earliest admissible ceiling at or after `targetPs`. -/
def alignCeiling (m : TimingModel) (targetPs : Nat) : Nat :=
  match m with
  | .exact _ => targetPs
  | .quantized q => q.grid.successor targetPs

/-- An exact node accepts every target ceiling unchanged. -/
theorem verifyCeiling_exact (e : ExactTiming) (targetPs : Nat) :
    (TimingModel.exact e).verifyCeiling targetPs = .ok targetPs := rfl

/-- A quantized node accepts a ceiling iff it belongs to the node's quantum grid. -/
theorem verifyCeiling_quantized_iff (q : QuantizedTiming) (targetPs : Nat) :
    (TimingModel.quantized q).verifyCeiling targetPs = .ok targetPs ↔
      q.grid.contains targetPs = true := by
  unfold verifyCeiling
  split <;> simp_all

/-- Aligning any target produces a ceiling accepted by `verifyCeiling`. -/
theorem verifyCeiling_alignCeiling (m : TimingModel) (targetPs : Nat) :
    m.verifyCeiling (m.alignCeiling targetPs) = .ok (m.alignCeiling targetPs) := by
  cases m with
  | exact e => rfl
  | quantized q =>
    rw [verifyCeiling_quantized_iff]
    exact q.grid.successor_contains targetPs

end TimingModel

end Crucible.Core.Time
