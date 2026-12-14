/-
Copyright 2026 Andyl, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-/
import Crucible.Core.Machine

/-!
# QEMU deterministic fault-injection engine (`FaultEngine`)

Formal 6-part model of the QEMU-side deterministic fault-injection command
lifecycle, canonical boundary ordering, fail-closed escalation, and VMState
snapshot/restore invariants described in
`docs/engineering/crucible/fault-model/node-and-qemu.md`:

1. **Constants, Ordering Keys, State & Rules**: `SEQUENCE_WINDOW = 4096`,
   one-way `CommandState` lifecycle (`received` through `acknowledged` plus
   non-mutating terminals `canceled`, `notApplicable`, `pastBoundary`,
   `rejected`), strict total order on `BoundaryOrderKey` with permutation-
   confluent `canonicalSort`, `CommandRecord`, `Rules` (with weakened knobs
   `allowCancelWhileApplying`, `orderByArrivalNotCanonicalKey`, and
   `snapshotMidApply`), and `State`.
2. **Events & Refusals**: `receive`, `validate`, `arm`, `reach`, `beginApply`,
   `finishApply`, `finishPrepare`, `refuse`, `cancel`, `acknowledge`,
   `commitBoundaryBatch`, `recordFatal`, `captureSnapshot`, and
   `restoreFromLedger`.
3. **Guards & Transitions**: `Allowed`, `check`, `check_sound`, `apply`, and
   `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: strict rules active, bounded deduplication
   window (`seenWindow.length ≤ SEQUENCE_WINDOW`), unique command sequences,
   valid icount bounds (`targetIcount ≤ ceilingIcount`), serialized single
   active apply, zero state-hash mutation for non-applied or `PREPARE_ONLY`
   commands, and exact rule-index parity with `committedLedger`.
5. **Safety & Liveness Theorems**: `Inv.reach`, `applying_cannot_cancel`,
   `duplicate_sequence_rejected`, `canonical_boundary_order_confluence`,
   `non_applied_preserves_state_hashes`, `snapshot_forbidden_while_applying`,
   `vmstate_restore_preserves_rule_index`, and
   `can_reach_applied_and_acknowledged`.
6. **Weakened-Rules Counterexamples**:
   `allowCancelWhileApplying_cancels_active_apply`,
   `orderByArrivalNotCanonicalKey_diverges`, and
   `snapshotMidApply_captures_partial_state`.
-/

namespace Crucible.Vm.FaultEngine

open Crucible

/-! ## Part 1: Constants, command states, canonical order keys, state, and rules -/

/-- Bounded sequence deduplication window size (4,096 sequences). -/
def SEQUENCE_WINDOW : Nat := 4096

/-- One-way command lifecycle state inside the QEMU fault engine. -/
inductive CommandState where
  /-- Command accepted into the deduplication window and awaiting validation. -/
  | received
  /-- Command schema, target manifest, and capability checks succeeded. -/
  | validated
  /-- Command armed against `targetIcount` with pinned scheduler ceiling. -/
  | armed
  /-- Exact `targetIcount` and boundary phase reached. -/
  | reached
  /-- Handler is actively mutating guest or device state (point of no return). -/
  | applying
  /-- Mutation committed to guest state and authenticated rule ledger. -/
  | applied
  /-- Completion evidence published and acknowledged by the host. -/
  | acknowledged
  /-- Command canceled prior to entering `applying`. -/
  | canceled
  /-- Expected injection opportunity did not occur before ceiling. -/
  | notApplicable
  /-- Target boundary was already missed before arming or reaching. -/
  | pastBoundary
  /-- Command rejected by validation or policy checks. -/
  | rejected
  deriving DecidableEq, Repr, BEq

instance : LawfulBEq CommandState where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

namespace CommandState

/-- Whether `st` is a terminal lifecycle state. -/
def isTerminal : CommandState → Bool
  | .acknowledged => true
  | .canceled => true
  | .notApplicable => true
  | .pastBoundary => true
  | .rejected => true
  | _ => false

/-- Whether `st` is a non-mutating terminal outcome. -/
def isNonMutatingTerminal : CommandState → Bool
  | .canceled => true
  | .notApplicable => true
  | .pastBoundary => true
  | .rejected => true
  | _ => false

/-- Whether `st` is one of the refusal terminal outcomes (`notApplicable`, `pastBoundary`, `rejected`). -/
def isRefusalTerminal : CommandState → Bool
  | .notApplicable => true
  | .pastBoundary => true
  | .rejected => true
  | _ => false

end CommandState

/-- Canonical same-boundary ordering key `(phase, commandKind, bindingHash, opportunityHash, sequence)`. -/
structure BoundaryOrderKey where
  /-- Boundary phase discriminant. -/
  phase : Nat
  /-- Fault command kind discriminant. -/
  commandKind : Nat
  /-- Canonical hash of target binding parameters. -/
  bindingHash : String
  /-- Canonical hash of the matched injection opportunity. -/
  opportunityHash : String
  /-- Monotonic command sequence number (final tie-breaker). -/
  sequence : Nat
  deriving DecidableEq, Repr, BEq

namespace BoundaryOrderKey

/-- Strict lexicographic order on lists of natural numbers. -/
def listNatLt : List Nat → List Nat → Prop
  | [], [] => False
  | [], _ :: _ => True
  | _ :: _, [] => False
  | x :: xs, y :: ys => x < y ∨ (x = y ∧ listNatLt xs ys)

instance instDecidableListNatLt : (xs ys : List Nat) → Decidable (listNatLt xs ys)
  | [], [] => isFalse (by simp [listNatLt])
  | [], _ :: _ => isTrue (by simp [listNatLt])
  | _ :: _, [] => isFalse (by simp [listNatLt])
  | x :: xs, y :: ys =>
    match instDecidableListNatLt xs ys with
    | isTrue h =>
      if hlt : x < y then isTrue (.inl hlt)
      else if heq : x = y then isTrue (.inr ⟨heq, h⟩)
      else isFalse (by rintro (h1 | ⟨h2, _⟩) <;> contradiction)
    | isFalse h =>
      if hlt : x < y then isTrue (.inl hlt)
      else isFalse (by rintro (h1 | ⟨_, h2⟩) <;> contradiction)

theorem listNatLt_irrefl : ∀ xs : List Nat, ¬ listNatLt xs xs
  | [] => by simp [listNatLt]
  | x :: xs => by
    simp only [listNatLt]
    rintro (hlt | ⟨_, hrest⟩)
    · exact Nat.lt_irrefl x hlt
    · exact listNatLt_irrefl xs hrest

theorem listNatLt_trans : ∀ {xs ys zs : List Nat},
    listNatLt xs ys → listNatLt ys zs → listNatLt xs zs
  | [], [], _, h1, _ => False.elim h1
  | [], _ :: _, [], _, h2 => False.elim h2
  | [], _ :: _, _ :: _, _, _ => trivial
  | _ :: _, [], _, h1, _ => False.elim h1
  | _ :: _, _ :: _, [], _, h2 => False.elim h2
  | x :: xs, y :: ys, z :: zs, h1, h2 => by
    simp only [listNatLt] at h1 h2 ⊢
    rcases h1 with hxy | ⟨rfl, hxs⟩
    · rcases h2 with hyz | ⟨rfl, _⟩
      · exact .inl (Nat.lt_trans hxy hyz)
      · exact .inl hxy
    · rcases h2 with hyz | ⟨rfl, hys⟩
      · exact .inl hyz
      · exact .inr ⟨rfl, listNatLt_trans hxs hys⟩

theorem listNatLt_trichotomy : ∀ xs ys : List Nat,
    listNatLt xs ys ∨ xs = ys ∨ listNatLt ys xs
  | [], [] => .inr (.inl rfl)
  | [], _ :: _ => .inl trivial
  | _ :: _, [] => .inr (.inr trivial)
  | x :: xs, y :: ys => by
    by_cases hxy : x < y
    · exact .inl (.inl hxy)
    · by_cases hyx : y < x
      · exact .inr (.inr (.inl hyx))
      · have heq : x = y := by omega
        subst heq
        rcases listNatLt_trichotomy xs ys with hlt | rfl | hgt
        · exact .inl (.inr ⟨rfl, hlt⟩)
        · exact .inr (.inl rfl)
        · exact .inr (.inr (.inr ⟨rfl, hgt⟩))

/-- Code-point sequence of a string used for canonical lexicographic comparison. -/
def stringCodePoints (s : String) : List Nat :=
  s.toList.map Char.toNat

private theorem list_map_char_toNat_inj {xs ys : List Char}
    (h : xs.map Char.toNat = ys.map Char.toNat) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons _ _ => simp at h
  | cons x xs ih =>
    cases ys with
    | nil => simp at h
    | cons y ys =>
      simp only [List.map_cons, List.cons.injEq] at h
      have hxy : x = y := Char.ext (UInt32.toNat_inj.mp h.1)
      rw [hxy, ih h.2]

private theorem stringCodePoints_inj {a b : String}
    (h : stringCodePoints a = stringCodePoints b) : a = b := by
  have hlist : a.toList = b.toList := list_map_char_toNat_inj h
  exact String.toList_inj.mp hlist

/-- Strict lexicographic order on `String` via Unicode scalar values. -/
def stringLt (a b : String) : Prop :=
  listNatLt (stringCodePoints a) (stringCodePoints b)

instance (a b : String) : Decidable (stringLt a b) := by
  unfold stringLt
  infer_instance

theorem stringLt_irrefl (a : String) : ¬ stringLt a a :=
  listNatLt_irrefl (stringCodePoints a)

theorem stringLt_trans {a b c : String} (hab : stringLt a b) (hbc : stringLt b c) :
    stringLt a c :=
  listNatLt_trans hab hbc

theorem stringLt_trichotomy (a b : String) : stringLt a b ∨ a = b ∨ stringLt b a := by
  rcases listNatLt_trichotomy (stringCodePoints a) (stringCodePoints b) with hlt | heq | hgt
  · exact .inl hlt
  · exact .inr (.inl (stringCodePoints_inj heq))
  · exact .inr (.inr hgt)

/-- Strict lexicographic order `(phase, commandKind, bindingHash, opportunityHash, sequence)`. -/
def lt (a b : BoundaryOrderKey) : Prop :=
  a.phase < b.phase ∨
    (a.phase = b.phase ∧
      (a.commandKind < b.commandKind ∨
        (a.commandKind = b.commandKind ∧
          (stringLt a.bindingHash b.bindingHash ∨
            (a.bindingHash = b.bindingHash ∧
              (stringLt a.opportunityHash b.opportunityHash ∨
                (a.opportunityHash = b.opportunityHash ∧
                  a.sequence < b.sequence)))))))

instance (a b : BoundaryOrderKey) : Decidable (a.lt b) := by
  unfold lt
  infer_instance

/-- Weak lexicographic order `a < b ∨ a = b`. -/
def le (a b : BoundaryOrderKey) : Prop :=
  a.lt b ∨ a = b

instance (a b : BoundaryOrderKey) : Decidable (a.le b) := by
  unfold le
  infer_instance

/-- `BoundaryOrderKey.lt` is irreflexive. -/
theorem lt_irrefl (a : BoundaryOrderKey) : ¬ a.lt a := by
  unfold lt
  rintro (hp | ⟨_, hk | ⟨_, hb | ⟨_, ho | ⟨_, hs⟩⟩⟩⟩)
  · exact Nat.lt_irrefl _ hp
  · exact Nat.lt_irrefl _ hk
  · exact stringLt_irrefl _ hb
  · exact stringLt_irrefl _ ho
  · exact Nat.lt_irrefl _ hs

/-- `BoundaryOrderKey.lt` is transitive. -/
theorem lt_trans {a b c : BoundaryOrderKey} (hab : a.lt b) (hbc : b.lt c) : a.lt c := by
  unfold lt at hab hbc ⊢
  rcases hab with hp1 | ⟨hpeq1, hk1 | ⟨hkeq1, hb1 | ⟨hbeq1, ho1 | ⟨hoeq1, hs1⟩⟩⟩⟩
  · rcases hbc with hp2 | ⟨hpeq2, _⟩
    · exact .inl (Nat.lt_trans hp1 hp2)
    · exact .inl (hpeq2 ▸ hp1)
  · rcases hbc with hp2 | ⟨hpeq2, hk2 | ⟨hkeq2, _⟩⟩
    · exact .inl (hpeq1 ▸ hp2)
    · exact .inr ⟨hpeq1.trans hpeq2, .inl (Nat.lt_trans hk1 hk2)⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inl (hkeq2 ▸ hk1)⟩
  · rcases hbc with hp2 | ⟨hpeq2, hk2 | ⟨hkeq2, hb2 | ⟨hbeq2, _⟩⟩⟩
    · exact .inl (hpeq1 ▸ hp2)
    · exact .inr ⟨hpeq1.trans hpeq2, .inl (hkeq1 ▸ hk2)⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2, .inl (stringLt_trans hb1 hb2)⟩⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2, .inl (hbeq2 ▸ hb1)⟩⟩
  · rcases hbc with hp2 | ⟨hpeq2, hk2 | ⟨hkeq2, hb2 | ⟨hbeq2, ho2 | ⟨hoeq2, _⟩⟩⟩⟩
    · exact .inl (hpeq1 ▸ hp2)
    · exact .inr ⟨hpeq1.trans hpeq2, .inl (hkeq1 ▸ hk2)⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2, .inl (hbeq1 ▸ hb2)⟩⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2,
        .inr ⟨hbeq1.trans hbeq2, .inl (stringLt_trans ho1 ho2)⟩⟩⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2,
        .inr ⟨hbeq1.trans hbeq2, .inl (hoeq2 ▸ ho1)⟩⟩⟩
  · rcases hbc with hp2 | ⟨hpeq2, hk2 | ⟨hkeq2, hb2 | ⟨hbeq2, ho2 | ⟨hoeq2, hs2⟩⟩⟩⟩
    · exact .inl (hpeq1 ▸ hp2)
    · exact .inr ⟨hpeq1.trans hpeq2, .inl (hkeq1 ▸ hk2)⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2, .inl (hbeq1 ▸ hb2)⟩⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2,
        .inr ⟨hbeq1.trans hbeq2, .inl (hoeq1 ▸ ho2)⟩⟩⟩
    · exact .inr ⟨hpeq1.trans hpeq2, .inr ⟨hkeq1.trans hkeq2,
        .inr ⟨hbeq1.trans hbeq2, .inr ⟨hoeq1.trans hoeq2, Nat.lt_trans hs1 hs2⟩⟩⟩⟩

/-- `BoundaryOrderKey.lt` is asymmetric. -/
theorem lt_asymm {a b : BoundaryOrderKey} (h : a.lt b) : ¬ b.lt a :=
  fun hba => lt_irrefl a (lt_trans h hba)

/-- `BoundaryOrderKey.lt` is trichotomous (strict total order). -/
theorem lt_trichotomy (a b : BoundaryOrderKey) : a.lt b ∨ a = b ∨ b.lt a := by
  cases a with
  | mk p1 k1 b1 o1 s1 =>
    cases b with
    | mk p2 k2 b2 o2 s2 =>
      by_cases hp1 : p1 < p2
      · exact .inl (.inl hp1)
      · by_cases hp2 : p2 < p1
        · exact .inr (.inr (.inl hp2))
        · have hpeq : p1 = p2 := by omega
          subst hpeq
          by_cases hk1 : k1 < k2
          · exact .inl (.inr ⟨rfl, .inl hk1⟩)
          · by_cases hk2 : k2 < k1
            · exact .inr (.inr (.inr ⟨rfl, .inl hk2⟩))
            · have hkeq : k1 = k2 := by omega
              subst hkeq
              rcases stringLt_trichotomy b1 b2 with hb1 | rfl | hb2
              · exact .inl (.inr ⟨rfl, .inr ⟨rfl, .inl hb1⟩⟩)
              · rcases stringLt_trichotomy o1 o2 with ho1 | rfl | ho2
                · exact .inl (.inr ⟨rfl, .inr ⟨rfl, .inr ⟨rfl, .inl ho1⟩⟩⟩)
                · by_cases hs1 : s1 < s2
                  · exact .inl (.inr ⟨rfl, .inr ⟨rfl, .inr ⟨rfl, .inr ⟨rfl, hs1⟩⟩⟩⟩)
                  · by_cases hs2 : s2 < s1
                    · exact .inr (.inr (.inr ⟨rfl, .inr ⟨rfl, .inr ⟨rfl, .inr ⟨rfl, hs2⟩⟩⟩⟩))
                    · have hseq : s1 = s2 := by omega
                      subst hseq
                      exact .inr (.inl rfl)
                · exact .inr (.inr (.inr ⟨rfl, .inr ⟨rfl, .inr ⟨rfl, .inl ho2⟩⟩⟩))
              · exact .inr (.inr (.inr ⟨rfl, .inr ⟨rfl, .inl hb2⟩⟩))

/-- `BoundaryOrderKey.le` is antisymmetric. -/
theorem le_antisymm {a b : BoundaryOrderKey} (hab : a.le b) (hba : b.le a) : a = b := by
  rcases hab with hlt | rfl
  · rcases hba with hgt | rfl
    · exact absurd hgt (lt_asymm hlt)
    · rfl
  · rfl

/-- Inserts `x` into a canonically sorted list of boundary order keys. -/
def insertSorted (x : BoundaryOrderKey) : List BoundaryOrderKey → List BoundaryOrderKey
  | [] => [x]
  | y :: ys => if x.le y then x :: y :: ys else y :: insertSorted x ys

/-- Canonically sorts boundary order keys into ascending total order. -/
def canonicalSort : List BoundaryOrderKey → List BoundaryOrderKey
  | [] => []
  | x :: xs => insertSorted x (canonicalSort xs)

private theorem insertSorted_comm (a b : BoundaryOrderKey) (xs : List BoundaryOrderKey) :
    insertSorted a (insertSorted b xs) = insertSorted b (insertSorted a xs) := by
  induction xs with
  | nil =>
    simp only [insertSorted]
    rcases lt_trichotomy a b with hab | rfl | hba
    · have hle1 : a.le b := .inl hab
      have hle2 : ¬ b.le a := by
        rintro (h | h)
        · exact lt_asymm hab h
        · exact lt_irrefl a (h ▸ hab)
      simp [hle1, hle2]
    · simp [le]
    · have hle1 : b.le a := .inl hba
      have hle2 : ¬ a.le b := by
        rintro (h | h)
        · exact lt_asymm hba h
        · exact lt_irrefl b (h ▸ hba)
      simp [hle1, hle2]
  | cons y ys ih =>
    by_cases hay : a.le y <;> by_cases hby : b.le y
    · simp only [insertSorted, hay, hby, ↓reduceIte]
      rcases lt_trichotomy a b with hab | rfl | hba
      · have hle1 : a.le b := .inl hab
        have hle2 : ¬ b.le a := by
          rintro (h | h)
          · exact lt_asymm hab h
          · exact lt_irrefl a (h ▸ hab)
        simp [hle1, hle2]
      · simp [le]
      · have hle1 : b.le a := .inl hba
        have hle2 : ¬ a.le b := by
          rintro (h | h)
          · exact lt_asymm hba h
          · exact lt_irrefl b (h ▸ hba)
        simp [hle1, hle2]
    · have hyb : y.lt b := by
        rcases lt_trichotomy y b with h | rfl | h
        · exact h
        · exact absurd (.inr rfl) hby
        · exact absurd (.inl h) hby
      have hab : a.lt b := by
        rcases hay with hlt | rfl
        · exact lt_trans hlt hyb
        · exact hyb
      have hba : ¬ b.le a := by
        rintro (h | h)
        · exact lt_asymm hab h
        · exact lt_irrefl a (h ▸ hab)
      simp [insertSorted, hay, hby, hba]
    · have hya : y.lt a := by
        rcases lt_trichotomy y a with h | rfl | h
        · exact h
        · exact absurd (.inr rfl) hay
        · exact absurd (.inl h) hay
      have hba : b.lt a := by
        rcases hby with hlt | rfl
        · exact lt_trans hlt hya
        · exact hya
      have hab : ¬ a.le b := by
        rintro (h | h)
        · exact lt_asymm hba h
        · exact lt_irrefl b (h ▸ hba)
      simp [insertSorted, hay, hby, hab]
    · simp [insertSorted, hay, hby, ih]

end BoundaryOrderKey

/-- Tracked state of a single fault-injection command inside QEMU. -/
structure CommandRecord where
  /-- Unique command sequence number. -/
  sequence : Nat
  /-- Fault command kind discriminant. -/
  commandKind : Nat
  /-- Target execution phase discriminant. -/
  phase : Nat
  /-- Whether the command is `PREPARE_ONLY` (must never mutate guest state). -/
  prepareOnly : Bool
  /-- Exact retired-instruction target coordinate. -/
  targetIcount : Nat
  /-- Authorization ceiling coordinate (`targetIcount ≤ ceilingIcount`). -/
  ceilingIcount : Nat
  /-- Canonical hash of target binding parameters. -/
  bindingHash : String
  /-- Canonical hash of the matched injection opportunity. -/
  opportunityHash : String
  /-- Current one-way lifecycle state. -/
  state : CommandState
  /-- Pre-command state hash. -/
  beforeHash : String
  /-- Post-command state hash (`= beforeHash` unless mutated by `finishApply`). -/
  afterHash : String
  /-- Icount at which mutation was applied (`0` unless mutated by `finishApply`). -/
  appliedIcount : Nat
  deriving DecidableEq, Repr, BEq

/-- Projects a `CommandRecord` to its canonical `BoundaryOrderKey`. -/
def CommandRecord.orderKey (c : CommandRecord) : BoundaryOrderKey where
  phase := c.phase
  commandKind := c.commandKind
  bindingHash := c.bindingHash
  opportunityHash := c.opportunityHash
  sequence := c.sequence

/-- Policy knobs for the fault engine; all weakened flags are `false` in `Rules.strict`. -/
structure Rules where
  /-- Weakened knob: allow canceling a command that is already in `.applying`. -/
  allowCancelWhileApplying : Bool := false
  /-- Weakened knob: commit same-boundary batches in arrival order instead of canonical key order. -/
  orderByArrivalNotCanonicalKey : Bool := false
  /-- Weakened knob: allow taking a VMState snapshot while a command is `.applying`. -/
  snapshotMidApply : Bool := false
  deriving DecidableEq, Repr, BEq

namespace Rules

/-- Production strict rule set with all weakened flags disabled. -/
def strict : Rules := {}

/-- Weakened rule set permitting cancellation during `.applying`. -/
def withAllowCancelWhileApplying : Rules :=
  { allowCancelWhileApplying := true }

/-- Weakened rule set ordering boundary batches by arrival order rather than `BoundaryOrderKey`. -/
def withOrderByArrival : Rules :=
  { orderByArrivalNotCanonicalKey := true }

/-- Weakened rule set permitting VMState snapshots while a command is `.applying`. -/
def withSnapshotMidApply : Rules :=
  { snapshotMidApply := true }

end Rules

/-- Complete state of the QEMU fault-injection engine. -/
structure State where
  /-- Active policy rules governing transitions. -/
  rules : Rules
  /-- Current deterministic retired-instruction coordinate. -/
  currentIcount : Nat
  /-- Published scheduler ceiling pinned for armed commands. -/
  publishedCeiling : Nat
  /-- Fail-closed fatal escalation latch (blocks subsequent apply and commit). -/
  fatal : Bool
  /-- Bounded recent-sequence deduplication window (at most `SEQUENCE_WINDOW` entries). -/
  seenWindow : List Nat
  /-- Command records tracked by the fault engine. -/
  commands : List CommandRecord
  /-- Authenticated committed rule ledger (`(ruleKey, ruleGen)` entries). -/
  committedLedger : List (Nat × Nat)
  /-- In-memory rule lookup index rebuilt from `committedLedger` on VMState restore. -/
  ruleIndex : List (Nat × Nat)
  /-- Sequence order executed in the most recent committed boundary batch. -/
  lastBoundaryOrder : List Nat
  /-- Total VMState snapshots captured. -/
  snapshotsTaken : Nat
  deriving DecidableEq, Repr

/-- Initial engine state parameterized by `rules`. -/
def State.initWith (rules : Rules) : State where
  rules := rules
  currentIcount := 0
  publishedCeiling := 0
  fatal := false
  seenWindow := []
  commands := []
  committedLedger := []
  ruleIndex := []
  lastBoundaryOrder := []
  snapshotsTaken := 0

/-- Production initial engine state under `Rules.strict`. -/
def State.init : State :=
  State.initWith Rules.strict

/-! ### Command lookup and update helpers -/

/-- Looks up a command record by its unique sequence number. -/
def findCommand (cmds : List CommandRecord) (seq : Nat) : Option CommandRecord :=
  cmds.find? (fun c => c.sequence == seq)

/-- Applies `f` to every command record matching `seq`. -/
def updateCommand (cmds : List CommandRecord) (seq : Nat) (f : CommandRecord → CommandRecord) :
    List CommandRecord :=
  cmds.map (fun c => if c.sequence == seq then f c else c)

/-- Returns `true` when at least one command is currently in `.applying`. -/
def hasApplying (cmds : List CommandRecord) : Bool :=
  cmds.any (fun c => c.state == .applying)

/-- Inserts `seq` into the bounded deduplication window of size at most `SEQUENCE_WINDOW`. -/
def pushSeenWindow (win : List Nat) (seq : Nat) : List Nat :=
  (seq :: win).take SEQUENCE_WINDOW

/-- Extracts canonical order keys for a list of batch sequence numbers. -/
def batchKeys (cmds : List CommandRecord) (seqs : List Nat) : List BoundaryOrderKey :=
  seqs.filterMap (fun seq => (findCommand cmds seq).map CommandRecord.orderKey)

/-! ## Part 2: Events and refusals -/

/-- Transitions of the QEMU deterministic fault-injection engine. -/
inductive Event where
  /-- Receive a new command into the deduplication window. -/
  | receive (seq kind phase : Nat) (prepareOnly : Bool) (target ceiling : Nat)
      (bindingHash oppHash beforeHash : String)
  /-- Validate a received command against schema, manifest, and capabilities. -/
  | validate (seq : Nat)
  /-- Arm a validated command while `currentIcount ≤ targetIcount`. -/
  | arm (seq : Nat)
  /-- Reach the exact `targetIcount` boundary for an armed command. -/
  | reach (seq atIcount : Nat)
  /-- Enter the non-cancelable `.applying` phase at the reached boundary. -/
  | beginApply (seq : Nat)
  /-- Commit a mutating apply and record `(ruleKey, ruleGen)` in ledger and index. -/
  | finishApply (seq appliedIcount : Nat) (afterHash : String) (ruleKey ruleGen : Nat)
  /-- Complete a `PREPARE_ONLY` command without mutating state (`appliedIcount = 0`, `afterHash = beforeHash`). -/
  | finishPrepare (seq : Nat)
  /-- Refuse a command into a non-mutating terminal state (`notApplicable`, `pastBoundary`, or `rejected`). -/
  | refuse (seq : Nat) (terminal : CommandState)
  /-- Cancel a command (forbidden once `.applying` under `Rules.strict`). -/
  | cancel (seq : Nat)
  /-- Acknowledge an applied command after completion evidence publication. -/
  | acknowledge (seq : Nat)
  /-- Commit a same-boundary batch in canonical `BoundaryOrderKey` order (or arrival order when weakened). -/
  | commitBoundaryBatch (seqs : List Nat)
  /-- Fail-closed fatal escalation on post-mutation failure or ambiguous result visibility. -/
  | recordFatal (reason : String)
  /-- Capture a QEMU VMState snapshot (forbidden while any command is `.applying` under `Rules.strict`). -/
  | captureSnapshot
  /-- Restore VMState and rebuild `ruleIndex` directly from `committedLedger`. -/
  | restoreFromLedger
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `check`. -/
inductive Refusal where
  /-- Sequence number already appeared in `seenWindow` or `commands`. -/
  | duplicateSequence
  /-- Command target icount exceeds its authorization ceiling. -/
  | invalidBounds
  /-- No command record exists for the requested sequence number. -/
  | unknownCommand
  /-- Command is not in the required lifecycle state for this transition. -/
  | invalidState
  /-- Engine has entered fail-closed fatal state. -/
  | fatalEscalated
  /-- Current icount has already passed `targetIcount` or does not match boundary coordinate. -/
  | invalidCoordinate
  /-- Another command is already actively applying. -/
  | applyInProgress
  /-- `finishApply` / `finishPrepare` disagrees with `prepareOnly`. -/
  | prepareOnlyMismatch
  /-- `refuse` requires `notApplicable`, `pastBoundary`, or `rejected`, and clean state hashes. -/
  | invalidRefusal
  /-- Under strict rules, cancellation is impossible once a command enters `.applying`. -/
  | cannotCancelWhileApplying
  /-- Under strict rules, VMState snapshot is forbidden while any command is `.applying`. -/
  | snapshotWhileApplying
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate governing when an event is permitted in state `s`. -/
def Allowed (s : State) : Event → Prop
  | .receive seq _ _ _ target ceiling _ _ _ =>
    seq ∉ s.seenWindow ∧ (findCommand s.commands seq).isNone ∧ target ≤ ceiling
  | .validate seq =>
    ∃ c, findCommand s.commands seq = some c ∧ c.state = .received
  | .arm seq =>
    s.fatal = false ∧
      ∃ c, findCommand s.commands seq = some c ∧ c.state = .validated ∧
        s.currentIcount ≤ c.targetIcount
  | .reach seq atIcount =>
    s.fatal = false ∧
      ∃ c, findCommand s.commands seq = some c ∧ c.state = .armed ∧
        s.currentIcount ≤ atIcount ∧ atIcount = c.targetIcount ∧ atIcount ≤ c.ceilingIcount
  | .beginApply seq =>
    s.fatal = false ∧ hasApplying s.commands = false ∧
      ∃ c, findCommand s.commands seq = some c ∧ c.state = .reached ∧
        s.currentIcount = c.targetIcount
  | .finishApply seq appliedIcount _ _ _ =>
    s.fatal = false ∧
      ∃ c, findCommand s.commands seq = some c ∧ c.state = .applying ∧
        c.prepareOnly = false ∧ appliedIcount = c.targetIcount ∧ appliedIcount ≤ c.ceilingIcount
  | .finishPrepare seq =>
    s.fatal = false ∧
      ∃ c, findCommand s.commands seq = some c ∧
        (c.state = .reached ∨ c.state = .applying) ∧ c.prepareOnly = true
  | .refuse seq terminal =>
    terminal.isRefusalTerminal = true ∧
      ∃ c, findCommand s.commands seq = some c ∧
        c.state ≠ .applying ∧ c.state ≠ .applied ∧ c.state.isTerminal = false ∧
        c.appliedIcount = 0 ∧ c.afterHash = c.beforeHash
  | .cancel seq =>
    ∃ c, findCommand s.commands seq = some c ∧
      c.state ≠ .applied ∧ c.state.isTerminal = false ∧
      (s.rules.allowCancelWhileApplying = true ∨ c.state ≠ .applying)
  | .acknowledge seq =>
    ∃ c, findCommand s.commands seq = some c ∧ c.state = .applied
  | .commitBoundaryBatch seqs =>
    s.fatal = false ∧ hasApplying s.commands = false ∧
      ∀ seq ∈ seqs, (findCommand s.commands seq).isSome
  | .recordFatal _ =>
    True
  | .captureSnapshot =>
    s.rules.snapshotMidApply = true ∨ hasApplying s.commands = false
  | .restoreFromLedger =>
    hasApplying s.commands = false

/-- Executable guard check returning a structured `Refusal` on rejection. -/
def check (s : State) : Event → Except Refusal Unit
  | .receive seq _ _ _ target ceiling _ _ _ =>
    if seq ∈ s.seenWindow then .error .duplicateSequence
    else if (findCommand s.commands seq).isSome then .error .duplicateSequence
    else if target ≤ ceiling then .ok ()
    else .error .invalidBounds
  | .validate seq =>
    match findCommand s.commands seq with
    | none => .error .unknownCommand
    | some c =>
      if c.state == .received then .ok () else .error .invalidState
  | .arm seq =>
    if s.fatal then .error .fatalEscalated
    else
      match findCommand s.commands seq with
      | none => .error .unknownCommand
      | some c =>
        if c.state != .validated then .error .invalidState
        else if s.currentIcount ≤ c.targetIcount then .ok ()
        else .error .invalidCoordinate
  | .reach seq atIcount =>
    if s.fatal then .error .fatalEscalated
    else
      match findCommand s.commands seq with
      | none => .error .unknownCommand
      | some c =>
        if c.state != .armed then .error .invalidState
        else if s.currentIcount ≤ atIcount && atIcount == c.targetIcount &&
            atIcount ≤ c.ceilingIcount then .ok ()
        else .error .invalidCoordinate
  | .beginApply seq =>
    if s.fatal then .error .fatalEscalated
    else if hasApplying s.commands then .error .applyInProgress
    else
      match findCommand s.commands seq with
      | none => .error .unknownCommand
      | some c =>
        if c.state != .reached then .error .invalidState
        else if s.currentIcount == c.targetIcount then .ok ()
        else .error .invalidCoordinate
  | .finishApply seq appliedIcount _ _ _ =>
    if s.fatal then .error .fatalEscalated
    else
      match findCommand s.commands seq with
      | none => .error .unknownCommand
      | some c =>
        if c.state != .applying then .error .invalidState
        else if c.prepareOnly then .error .prepareOnlyMismatch
        else if appliedIcount == c.targetIcount && appliedIcount ≤ c.ceilingIcount then .ok ()
        else .error .invalidCoordinate
  | .finishPrepare seq =>
    if s.fatal then .error .fatalEscalated
    else
      match findCommand s.commands seq with
      | none => .error .unknownCommand
      | some c =>
        if !(c.state == .reached || c.state == .applying) then .error .invalidState
        else if !c.prepareOnly then .error .prepareOnlyMismatch
        else .ok ()
  | .refuse seq terminal =>
    if !terminal.isRefusalTerminal then .error .invalidRefusal
    else
      match findCommand s.commands seq with
      | none => .error .unknownCommand
      | some c =>
        if c.state == .applying || c.state == .applied || c.state.isTerminal then
          .error .invalidState
        else if c.appliedIcount == 0 && c.afterHash == c.beforeHash then .ok ()
        else .error .invalidRefusal
  | .cancel seq =>
    match findCommand s.commands seq with
    | none => .error .unknownCommand
    | some c =>
      if c.state == .applying && !s.rules.allowCancelWhileApplying then
        .error .cannotCancelWhileApplying
      else if c.state == .applied || c.state.isTerminal then
        .error .invalidState
      else
        .ok ()
  | .acknowledge seq =>
    match findCommand s.commands seq with
    | none => .error .unknownCommand
    | some c =>
      if c.state == .applied then .ok () else .error .invalidState
  | .commitBoundaryBatch seqs =>
    if s.fatal then .error .fatalEscalated
    else if hasApplying s.commands then .error .applyInProgress
    else if seqs.all (fun seq => (findCommand s.commands seq).isSome) then .ok ()
    else .error .unknownCommand
  | .recordFatal _ => .ok ()
  | .captureSnapshot =>
    if hasApplying s.commands && !s.rules.snapshotMidApply then
      .error .snapshotWhileApplying
    else
      .ok ()
  | .restoreFromLedger =>
    if hasApplying s.commands then .error .applyInProgress
    else .ok ()

/-- Soundness of `check`: every accepted event satisfies `Allowed`. -/
theorem check_sound (s : State) (e : Event) (h : check s e = .ok ()) : Allowed s e := by
  cases e with
  | receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash =>
    simp only [check, Allowed] at h ⊢
    split at h
    · cases h
    · rename_i hnotseen
      split at h
      · cases h
      · rename_i hnotfound
        split at h
        · rename_i hle
          refine ⟨hnotseen, ?_, hle⟩
          cases hf : findCommand s.commands seq with
          | none => rfl
          | some _ => simp [hf] at hnotfound
        · cases h
  | validate seq =>
    simp only [check, Allowed] at h ⊢
    cases hf : findCommand s.commands seq with
    | none => simp [hf] at h
    | some c =>
      simp only [hf] at h
      split at h
      · rename_i hst
        exact ⟨c, rfl, beq_iff_eq.mp hst⟩
      · cases h
  | arm seq =>
    simp only [check, Allowed] at h ⊢
    cases hfat : s.fatal with
    | true => simp [hfat] at h
    | false =>
      simp only [hfat, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findCommand s.commands seq with
      | none => simp [hf] at h
      | some c =>
        simp only [hf] at h
        split at h
        · cases h
        · rename_i hst
          split at h
          · rename_i hle
            refine ⟨rfl, c, rfl, ?_, hle⟩
            simpa [bne_iff_ne] using hst
          · cases h
  | reach seq atIcount =>
    simp only [check, Allowed] at h ⊢
    cases hfat : s.fatal with
    | true => simp [hfat] at h
    | false =>
      simp only [hfat, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findCommand s.commands seq with
      | none => simp [hf] at h
      | some c =>
        simp only [hf] at h
        split at h
        · cases h
        · rename_i hst
          split at h
          · rename_i hcond
            simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hcond
            refine ⟨rfl, c, rfl, ?_, hcond.1.1, hcond.1.2, hcond.2⟩
            simpa [bne_iff_ne] using hst
          · cases h
  | beginApply seq =>
    simp only [check, Allowed] at h ⊢
    cases hfat : s.fatal with
    | true => simp [hfat] at h
    | false =>
      cases happ : hasApplying s.commands with
      | true => simp [hfat, happ] at h
      | false =>
        simp only [hfat, happ, Bool.false_eq_true, ↓reduceIte] at h
        cases hf : findCommand s.commands seq with
        | none => simp [hf] at h
        | some c =>
          simp only [hf] at h
          split at h
          · cases h
          · rename_i hst
            split at h
            · rename_i hic
              refine ⟨rfl, rfl, c, rfl, ?_, beq_iff_eq.mp hic⟩
              simpa [bne_iff_ne] using hst
            · cases h
  | finishApply seq appliedIcount afterHash ruleKey ruleGen =>
    simp only [check, Allowed] at h ⊢
    cases hfat : s.fatal with
    | true => simp [hfat] at h
    | false =>
      simp only [hfat, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findCommand s.commands seq with
      | none => simp [hf] at h
      | some c =>
        simp only [hf] at h
        split at h
        · cases h
        · rename_i hst
          cases hprep : c.prepareOnly with
          | true => simp [hprep] at h
          | false =>
            simp only [hprep, Bool.false_eq_true, ↓reduceIte] at h
            split at h
            · rename_i hcond
              simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hcond
              refine ⟨rfl, c, rfl, ?_, hprep, hcond.1, hcond.2⟩
              simpa [bne_iff_ne] using hst
            · cases h
  | finishPrepare seq =>
    simp only [check, Allowed] at h ⊢
    cases hfat : s.fatal with
    | true => simp [hfat] at h
    | false =>
      simp only [hfat, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findCommand s.commands seq with
      | none => simp [hf] at h
      | some c =>
        simp only [hf] at h
        split at h
        · cases h
        · rename_i hst
          split at h
          · cases h
          · rename_i hprep
            refine ⟨rfl, c, rfl, ?_, ?_⟩
            · cases hcs : c.state <;> simp [hcs] at hst ⊢
            · cases hcp : c.prepareOnly <;> simp [hcp] at hprep ⊢
  | refuse seq terminal =>
    simp only [check, Allowed] at h ⊢
    cases hterm : terminal.isRefusalTerminal with
    | false => simp [hterm] at h
    | true =>
      simp only [hterm, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hf : findCommand s.commands seq with
      | none => simp [hf] at h
      | some c =>
        simp only [hf] at h
        split at h
        · cases h
        · rename_i hbad
          split at h
          · rename_i hclean
            simp only [Bool.and_eq_true, beq_iff_eq] at hclean
            simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hbad
            refine ⟨rfl, c, rfl, hbad.1.1, hbad.1.2, ?_, hclean.1, hclean.2⟩
            cases ht : c.state.isTerminal <;> simp [ht] at hbad ⊢
          · cases h
  | cancel seq =>
    simp only [check, Allowed] at h ⊢
    cases hf : findCommand s.commands seq with
    | none => simp [hf] at h
    | some c =>
      simp only [hf] at h
      split at h
      · cases h
      · rename_i hnoapp
        split at h
        · cases h
        · rename_i hbad
          simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hbad
          refine ⟨c, rfl, hbad.1, ?_, ?_⟩
          · cases ht : c.state.isTerminal <;> simp [ht] at hbad ⊢
          · cases hallow : s.rules.allowCancelWhileApplying with
            | true => exact .inl rfl
            | false =>
              right
              intro happ
              simp [happ, hallow] at hnoapp
  | acknowledge seq =>
    simp only [check, Allowed] at h ⊢
    cases hf : findCommand s.commands seq with
    | none => simp [hf] at h
    | some c =>
      simp only [hf] at h
      split at h
      · rename_i hst
        exact ⟨c, rfl, beq_iff_eq.mp hst⟩
      · cases h
  | commitBoundaryBatch seqs =>
    simp only [check, Allowed] at h ⊢
    cases hfat : s.fatal with
    | true => simp [hfat] at h
    | false =>
      cases happ : hasApplying s.commands with
      | true => simp [hfat, happ] at h
      | false =>
        simp only [hfat, happ, Bool.false_eq_true, ↓reduceIte] at h
        split at h
        · rename_i hall
          refine ⟨rfl, rfl, fun seq hmem => ?_⟩
          exact List.all_eq_true.mp hall seq hmem
        · cases h
  | recordFatal _ => trivial
  | captureSnapshot =>
    simp only [check, Allowed] at h ⊢
    split at h
    · cases h
    · rename_i hok
      cases hrule : s.rules.snapshotMidApply with
      | true => exact .inl rfl
      | false =>
        right
        cases happ : hasApplying s.commands with
        | false => rfl
        | true => simp [happ, hrule] at hok
  | restoreFromLedger =>
    simp only [check, Allowed] at h ⊢
    cases happ : hasApplying s.commands with
    | true => simp [happ] at h
    | false => rfl

/-- Total transition function of the QEMU deterministic fault-injection engine. -/
def apply (s : State) : Event → State
  | .receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash =>
    let cmd : CommandRecord :=
      { sequence := seq
        commandKind := kind
        phase := phase
        prepareOnly := prepareOnly
        targetIcount := target
        ceilingIcount := ceiling
        bindingHash := bindingHash
        opportunityHash := oppHash
        state := .received
        beforeHash := beforeHash
        afterHash := beforeHash
        appliedIcount := 0 }
    { s with
      seenWindow := pushSeenWindow s.seenWindow seq
      commands := cmd :: s.commands }
  | .validate seq =>
    { s with commands := updateCommand s.commands seq (fun c => { c with state := .validated }) }
  | .arm seq =>
    let nextCeiling :=
      match findCommand s.commands seq with
      | some c => max s.publishedCeiling c.ceilingIcount
      | none => s.publishedCeiling
    { s with
      publishedCeiling := nextCeiling
      commands := updateCommand s.commands seq (fun c => { c with state := .armed }) }
  | .reach seq atIcount =>
    { s with
      currentIcount := atIcount
      commands := updateCommand s.commands seq (fun c => { c with state := .reached }) }
  | .beginApply seq =>
    { s with commands := updateCommand s.commands seq (fun c => { c with state := .applying }) }
  | .finishApply seq appliedIcount afterHash ruleKey ruleGen =>
    let nextCmds :=
      updateCommand s.commands seq (fun c =>
        { c with
          state := .applied
          appliedIcount := appliedIcount
          afterHash := afterHash })
    { s with
      commands := nextCmds
      committedLedger := (ruleKey, ruleGen) :: s.committedLedger
      ruleIndex := (ruleKey, ruleGen) :: s.ruleIndex }
  | .finishPrepare seq =>
    { s with
      commands := updateCommand s.commands seq (fun c =>
        { c with
          state := .acknowledged
          appliedIcount := 0
          afterHash := c.beforeHash }) }
  | .refuse seq terminal =>
    { s with
      commands := updateCommand s.commands seq (fun c =>
        { c with
          state := terminal
          appliedIcount := 0
          afterHash := c.beforeHash }) }
  | .cancel seq =>
    { s with
      commands := updateCommand s.commands seq (fun c =>
        { c with
          state := .canceled
          appliedIcount := 0
          afterHash := c.beforeHash }) }
  | .acknowledge seq =>
    { s with commands := updateCommand s.commands seq (fun c => { c with state := .acknowledged }) }
  | .commitBoundaryBatch seqs =>
    let keys := batchKeys s.commands seqs
    let ordered :=
      if s.rules.orderByArrivalNotCanonicalKey then
        keys.map BoundaryOrderKey.sequence
      else
        (BoundaryOrderKey.canonicalSort keys).map BoundaryOrderKey.sequence
    { s with lastBoundaryOrder := ordered }
  | .recordFatal _ =>
    { s with fatal := true }
  | .captureSnapshot =>
    { s with snapshotsTaken := s.snapshotsTaken + 1 }
  | .restoreFromLedger =>
    { s with ruleIndex := s.committedLedger }

/-- Fault-engine `StepMachine`. -/
def machine : StepMachine State Event Refusal where
  Allowed := Allowed
  apply := apply
  check := check
  check_sound := check_sound

/-- One-step relation of the fault engine. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive safety invariant of the strict QEMU fault-injection engine. -/
structure Inv (s : State) : Prop where
  /-- Production strict policy rules remain active. -/
  strictRules : s.rules = Rules.strict
  /-- Sequence deduplication window never exceeds `SEQUENCE_WINDOW`. -/
  windowBounded : s.seenWindow.length ≤ SEQUENCE_WINDOW
  /-- Every tracked command record has a distinct sequence number. -/
  uniqueSequences : (s.commands.map CommandRecord.sequence).Nodup
  /-- Every command's target icount lies within its authorization ceiling. -/
  boundsValid : ∀ c ∈ s.commands, c.targetIcount ≤ c.ceilingIcount
  /-- At most one command is in `.applying` at any instant. -/
  atMostOneApplying : (s.commands.filter (fun c => c.state == .applying)).length ≤ 1
  /-- Every non-applied command and every `PREPARE_ONLY` command preserves state hashes and zero applied icount. -/
  nonAppliedPreservesHashes :
    ∀ c ∈ s.commands,
      ((c.state ≠ .applied ∧ c.state ≠ .acknowledged) ∨ c.prepareOnly = true) →
      c.appliedIcount = 0 ∧ c.afterHash = c.beforeHash
  /-- The live rule index matches the authenticated `committedLedger`. -/
  ruleIndexMatchesLedger : s.ruleIndex = s.committedLedger

/-! ### Helper lemmas for command-list updates -/

private theorem not_mem_map_sequence_of_findCommand_none {cmds : List CommandRecord} {seq : Nat}
    (h : (findCommand cmds seq).isNone = true) :
    seq ∉ cmds.map CommandRecord.sequence := by
  intro hmem
  rcases List.mem_map.mp hmem with ⟨c, hcmem, hcseq⟩
  cases hf : findCommand cmds seq with
  | some _ => simp [hf] at h
  | none =>
    unfold findCommand at hf
    have hfalse := List.find?_eq_none.mp hf c hcmem
    simp [hcseq] at hfalse

private theorem updateCommand_cons (c : CommandRecord) (rest : List CommandRecord) (seq : Nat)
    (f : CommandRecord → CommandRecord) :
    updateCommand (c :: rest) seq f =
      (if c.sequence == seq then f c else c) :: updateCommand rest seq f :=
  rfl

private theorem updateCommand_map_sequence {cmds : List CommandRecord} {seq : Nat}
    {f : CommandRecord → CommandRecord} (hseq : ∀ c, (f c).sequence = c.sequence) :
    (updateCommand cmds seq f).map CommandRecord.sequence = cmds.map CommandRecord.sequence := by
  induction cmds with
  | nil => rfl
  | cons c rest ih =>
    rw [updateCommand_cons, List.map_cons, List.map_cons, ih]
    split <;> simp [hseq]

private theorem nodup_updateCommand_sequence {cmds : List CommandRecord} {seq : Nat}
    {f : CommandRecord → CommandRecord}
    (hnodup : (cmds.map CommandRecord.sequence).Nodup)
    (hseq : ∀ c, (f c).sequence = c.sequence) :
    ((updateCommand cmds seq f).map CommandRecord.sequence).Nodup := by
  rw [updateCommand_map_sequence hseq]
  exact hnodup

private theorem updateCommand_eq_self_of_not_mem {cmds : List CommandRecord} {seq : Nat}
    {f : CommandRecord → CommandRecord} (hnotmem : seq ∉ cmds.map CommandRecord.sequence) :
    updateCommand cmds seq f = cmds := by
  induction cmds with
  | nil => rfl
  | cons c rest ih =>
    simp only [List.map_cons, List.mem_cons, not_or] at hnotmem
    have hne : c.sequence ≠ seq := fun h => hnotmem.1 h.symm
    rw [updateCommand_cons, beq_false_of_ne hne]
    simp [ih hnotmem.2]

private theorem findCommand_unique {cmds : List CommandRecord} {seq : Nat} {c c' : CommandRecord}
    (hnodup : (cmds.map CommandRecord.sequence).Nodup)
    (hfind : findCommand cmds seq = some c)
    (hmem : c' ∈ cmds)
    (hseq : c'.sequence = seq) :
    c' = c := by
  induction cmds with
  | nil => cases hmem
  | cons x rest ih =>
    simp only [List.map_cons, List.nodup_cons] at hnodup
    unfold findCommand at hfind
    simp only [List.find?_cons] at hfind
    by_cases hx : x.sequence = seq
    · simp only [hx, beq_self_eq_true] at hfind
      injection hfind with hxc
      subst hxc
      rcases List.mem_cons.mp hmem with rfl | hrest
      · rfl
      · exfalso
        exact hnodup.1 (hx ▸ List.mem_map.mpr ⟨c', hrest, hseq⟩)
    · have hbeq : (x.sequence == seq) = false := beq_false_of_ne hx
      simp only [hbeq] at hfind
      rcases List.mem_cons.mp hmem with rfl | hrest
      · exact absurd hseq hx
      · exact ih hnodup.2 hfind hrest

private theorem filter_applying_eq_nil_of_hasApplying_false {cmds : List CommandRecord}
    (h : hasApplying cmds = false) :
    cmds.filter (fun c => c.state == .applying) = [] := by
  induction cmds with
  | nil => rfl
  | cons c rest ih =>
    unfold hasApplying at h
    simp only [List.any_cons, Bool.or_eq_false_iff] at h
    simp only [List.filter_cons, h.1]
    exact ih h.2

private theorem filter_applying_updateCommand_to_applying_le_one {cmds : List CommandRecord}
    {seq : Nat} {f : CommandRecord → CommandRecord}
    (hnodup : (cmds.map CommandRecord.sequence).Nodup)
    (hnone : hasApplying cmds = false) :
    ((updateCommand cmds seq f).filter (fun c => c.state == .applying)).length ≤ 1 := by
  induction cmds with
  | nil => simp [updateCommand]
  | cons c rest ih =>
    simp only [List.map_cons, List.nodup_cons] at hnodup
    unfold hasApplying at hnone
    simp only [List.any_cons, Bool.or_eq_false_iff] at hnone
    rw [updateCommand_cons]
    by_cases hseq : c.sequence = seq
    · have hbeq : (c.sequence == seq) = true := beq_iff_eq.mpr hseq
      simp only [hbeq, ↓reduceIte, List.filter_cons]
      have hnotmem : seq ∉ rest.map CommandRecord.sequence := hseq ▸ hnodup.1
      rw [updateCommand_eq_self_of_not_mem hnotmem,
          filter_applying_eq_nil_of_hasApplying_false hnone.2]
      cases ((f c).state == .applying) <;> simp
    · have hbeq : (c.sequence == seq) = false := beq_false_of_ne hseq
      simp only [hbeq, Bool.false_eq_true, ↓reduceIte, List.filter_cons, hnone.1]
      exact ih hnodup.2 hnone.2

private theorem filter_applying_updateCommand_nonApplying_le {cmds : List CommandRecord}
    {seq : Nat} {f : CommandRecord → CommandRecord}
    (hnotapp : ∀ c, (f c).state ≠ .applying) :
    ((updateCommand cmds seq f).filter (fun c => c.state == .applying)).length ≤
      (cmds.filter (fun c => c.state == .applying)).length := by
  induction cmds with
  | nil => simp [updateCommand]
  | cons c rest ih =>
    rw [updateCommand_cons]
    by_cases hseq : c.sequence = seq
    · have hbeq : (c.sequence == seq) = true := beq_iff_eq.mpr hseq
      have hf : ((f c).state == .applying) = false := beq_false_of_ne (hnotapp c)
      simp only [hbeq, ↓reduceIte, List.filter_cons, hf, Bool.false_eq_true]
      cases (c.state == .applying) <;> simp <;> omega
    · have hbeq : (c.sequence == seq) = false := beq_false_of_ne hseq
      simp only [hbeq, Bool.false_eq_true, ↓reduceIte, List.filter_cons]
      cases (c.state == .applying) <;> simp <;> omega

private theorem mem_updateCommand {cmds : List CommandRecord} {seq : Nat}
    {f : CommandRecord → CommandRecord} {c' : CommandRecord}
    (h : c' ∈ updateCommand cmds seq f) :
    (∃ c ∈ cmds, c.sequence = seq ∧ c' = f c) ∨ (c' ∈ cmds ∧ c'.sequence ≠ seq) := by
  rcases List.mem_map.mp h with ⟨c, hmem, heq⟩
  by_cases hseq : c.sequence = seq
  · have hbeq : (c.sequence == seq) = true := beq_iff_eq.mpr hseq
    simp only [hbeq, ↓reduceIte] at heq
    exact .inl ⟨c, hmem, hseq, heq.symm⟩
  · have hbeq : (c.sequence == seq) = false := beq_false_of_ne hseq
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte] at heq
    subst heq
    exact .inr ⟨hmem, hseq⟩

/-! ## Part 5: Safety and liveness theorems -/

/-- The production initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  strictRules := rfl
  windowBounded := Nat.zero_le _
  uniqueSequences := List.nodup_nil
  boundsValid := fun _ h => nomatch h
  atMostOneApplying := Nat.zero_le _
  nonAppliedPreservesHashes := fun _ h => nomatch h
  ruleIndexMatchesLedger := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine] at hallow ⊢
  cases e with
  | receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash =>
    rcases hallow with ⟨_, hnone, hle⟩
    refine
      { strictRules := hinv.strictRules
        windowBounded := by
          simp only [apply, pushSeenWindow]
          exact List.length_take_le _ _
        uniqueSequences := by
          simp only [apply, List.map_cons, List.nodup_cons]
          exact ⟨not_mem_map_sequence_of_findCommand_none hnone, hinv.uniqueSequences⟩
        boundsValid := by
          intro c hmem
          rcases List.mem_cons.mp hmem with rfl | hrest
          · exact hle
          · exact hinv.boundsValid c hrest
        atMostOneApplying := by
          simp only [apply, List.filter_cons]
          exact hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c hmem hnon
          rcases List.mem_cons.mp hmem with rfl | hrest
          · exact ⟨rfl, rfl⟩
          · exact hinv.nonAppliedPreservesHashes c hrest hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | validate seq =>
    rcases hallow with ⟨c0, hfind, hst0⟩
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨c, hc, hcseq, rfl⟩ | ⟨hc, _⟩
          · have hceq := findCommand_unique hinv.uniqueSequences hfind hc hcseq
            subst hceq
            exact hinv.nonAppliedPreservesHashes c hc (.inl ⟨by simp [hst0], by simp [hst0]⟩)
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | arm seq =>
    rcases hallow with ⟨_, c0, hfind, hst0, _⟩
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨c, hc, hcseq, rfl⟩ | ⟨hc, _⟩
          · have hceq := findCommand_unique hinv.uniqueSequences hfind hc hcseq
            subst hceq
            exact hinv.nonAppliedPreservesHashes c hc (.inl ⟨by simp [hst0], by simp [hst0]⟩)
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | reach seq atIcount =>
    rcases hallow with ⟨_, c0, hfind, hst0, _, _, _⟩
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨c, hc, hcseq, rfl⟩ | ⟨hc, _⟩
          · have hceq := findCommand_unique hinv.uniqueSequences hfind hc hcseq
            subst hceq
            exact hinv.nonAppliedPreservesHashes c hc (.inl ⟨by simp [hst0], by simp [hst0]⟩)
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | beginApply seq =>
    rcases hallow with ⟨_, hnoapp, c0, hfind, hst0, _⟩
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact filter_applying_updateCommand_to_applying_le_one hinv.uniqueSequences hnoapp
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨c, hc, hcseq, rfl⟩ | ⟨hc, _⟩
          · have hceq := findCommand_unique hinv.uniqueSequences hfind hc hcseq
            subst hceq
            exact hinv.nonAppliedPreservesHashes c hc (.inl ⟨by simp [hst0], by simp [hst0]⟩)
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | finishApply seq appliedIcount afterHash ruleKey ruleGen =>
    rcases hallow with ⟨_, c0, hfind, _, hprep0, _, _⟩
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨c, hc, hcseq, rfl⟩ | ⟨hc, _⟩
          · have hceq := findCommand_unique hinv.uniqueSequences hfind hc hcseq
            subst hceq
            rcases hnon with ⟨hne, _⟩ | hprep
            · exact absurd rfl hne
            · simp [hprep0] at hprep
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := by
          simp only [apply, hinv.ruleIndexMatchesLedger] }
  | finishPrepare seq =>
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨_, _, _, rfl⟩ | ⟨hc, _⟩
          · exact ⟨rfl, rfl⟩
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | refuse seq terminal =>
    rcases hallow with ⟨hterm, _⟩
    have hnotapp : terminal ≠ .applying := by
      intro heq
      rw [heq] at hterm
      cases hterm
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ => hnotapp))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨_, _, _, rfl⟩ | ⟨hc, _⟩
          · exact ⟨rfl, rfl⟩
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | cancel seq =>
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨_, _, _, rfl⟩ | ⟨hc, _⟩
          · exact ⟨rfl, rfl⟩
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | acknowledge seq =>
    refine
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := by
          simp only [apply]
          exact nodup_updateCommand_sequence hinv.uniqueSequences (fun _ => rfl)
        boundsValid := by
          intro c' hmem
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · exact hinv.boundsValid c hc
          · exact hinv.boundsValid c' hc
        atMostOneApplying := by
          simp only [apply]
          exact Nat.le_trans
            (filter_applying_updateCommand_nonApplying_le (fun _ h => by cases h))
            hinv.atMostOneApplying
        nonAppliedPreservesHashes := by
          intro c' hmem hnon
          rcases mem_updateCommand hmem with ⟨c, hc, _, rfl⟩ | ⟨hc, _⟩
          · rcases hnon with ⟨_, hne⟩ | hprep
            · exact absurd rfl hne
            · exact hinv.nonAppliedPreservesHashes c hc (.inr hprep)
          · exact hinv.nonAppliedPreservesHashes c' hc hnon
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | commitBoundaryBatch _ =>
    exact
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := hinv.uniqueSequences
        boundsValid := hinv.boundsValid
        atMostOneApplying := hinv.atMostOneApplying
        nonAppliedPreservesHashes := hinv.nonAppliedPreservesHashes
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | recordFatal _ =>
    exact
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := hinv.uniqueSequences
        boundsValid := hinv.boundsValid
        atMostOneApplying := hinv.atMostOneApplying
        nonAppliedPreservesHashes := hinv.nonAppliedPreservesHashes
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | captureSnapshot =>
    exact
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := hinv.uniqueSequences
        boundsValid := hinv.boundsValid
        atMostOneApplying := hinv.atMostOneApplying
        nonAppliedPreservesHashes := hinv.nonAppliedPreservesHashes
        ruleIndexMatchesLedger := hinv.ruleIndexMatchesLedger }
  | restoreFromLedger =>
    exact
      { strictRules := hinv.strictRules
        windowBounded := hinv.windowBounded
        uniqueSequences := hinv.uniqueSequences
        boundsValid := hinv.boundsValid
        atMostOneApplying := hinv.atMostOneApplying
        nonAppliedPreservesHashes := hinv.nonAppliedPreservesHashes
        ruleIndexMatchesLedger := rfl }

/-- Every state reachable from `State.init` satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star FaultEngine.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Under `Rules.strict`, canceling a command that is already in `.applying` is refused. -/
theorem applying_cannot_cancel {s : State} {seq : Nat} {c : CommandRecord}
    (hrules : s.rules = Rules.strict)
    (hcmd : findCommand s.commands seq = some c)
    (happ : c.state = .applying) :
    check s (.cancel seq) = .error .cannotCancelWhileApplying ∧ ¬ Allowed s (.cancel seq) := by
  constructor
  · simp [check, hcmd, happ, hrules, Rules.strict]
  · intro hallow
    rcases hallow with ⟨c', hc', _, _, hrule⟩
    rw [hcmd] at hc'
    injection hc' with hcc
    subst hcc
    rcases hrule with hflag | hne
    · simp [hrules, Rules.strict] at hflag
    · exact hne happ

/-- Receiving any sequence number already in `seenWindow` is refused as a duplicate. -/
theorem duplicate_sequence_rejected {s : State}
    {seq kind phase : Nat} {prepareOnly : Bool} {target ceiling : Nat}
    {bindingHash oppHash beforeHash : String}
    (hseen : seq ∈ s.seenWindow) :
    check s (.receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash) =
      .error .duplicateSequence ∧
    ¬ Allowed s (.receive seq kind phase prepareOnly target ceiling bindingHash oppHash beforeHash) := by
  constructor
  · simp [check, hseen]
  · intro hallow
    exact hallow.1 hseen

/-- `BoundaryOrderKey.canonicalSort` is permutation-confluent: any two permutations
of boundary keys produce the exact same canonical sequence. -/
theorem canonical_boundary_order_confluence {xs ys : List BoundaryOrderKey}
    (hperm : xs.Perm ys) :
    BoundaryOrderKey.canonicalSort xs = BoundaryOrderKey.canonicalSort ys := by
  induction hperm with
  | nil => rfl
  | cons x _ ih =>
    simp only [BoundaryOrderKey.canonicalSort, ih]
  | swap x y l =>
    simp only [BoundaryOrderKey.canonicalSort]
    exact BoundaryOrderKey.insertSorted_comm y x (BoundaryOrderKey.canonicalSort l)
  | trans _ _ ih1 ih2 =>
    exact ih1.trans ih2

/-- Swap invariance of `BoundaryOrderKey.canonicalSort` on any two keys. -/
theorem canonical_boundary_order_swap (a b : BoundaryOrderKey) :
    BoundaryOrderKey.canonicalSort [a, b] = BoundaryOrderKey.canonicalSort [b, a] :=
  canonical_boundary_order_confluence (List.Perm.swap b a [])

private theorem perm_filterMap {α β : Type} (f : α → Option β) {xs ys : List α}
    (h : xs.Perm ys) : (xs.filterMap f).Perm (ys.filterMap f) := by
  induction h with
  | nil => exact .nil
  | cons x _ ih =>
    simp only [List.filterMap_cons]
    cases f x with
    | none => exact ih
    | some b => exact ih.cons b
  | swap x y l =>
    simp only [List.filterMap_cons]
    cases f x <;> cases f y
    · exact .refl _
    · exact .refl _
    · exact .refl _
    · exact .swap _ _ _
  | trans _ _ ih1 ih2 =>
    exact ih1.trans ih2

/-- Under `Rules.strict`, `commitBoundaryBatch` produces identical `lastBoundaryOrder`
for any permutation of the input sequence batch. -/
theorem commitBoundaryBatch_order_independent {s : State} {seqs₁ seqs₂ : List Nat}
    (hrules : s.rules = Rules.strict)
    (hperm : seqs₁.Perm seqs₂) :
    (apply s (.commitBoundaryBatch seqs₁)).lastBoundaryOrder =
      (apply s (.commitBoundaryBatch seqs₂)).lastBoundaryOrder := by
  simp only [apply, hrules, Rules.strict, Bool.false_eq_true, ↓reduceIte]
  have hkeys : (batchKeys s.commands seqs₁).Perm (batchKeys s.commands seqs₂) :=
    perm_filterMap _ hperm
  rw [canonical_boundary_order_confluence hkeys]

/-- Under `Inv s`, every command not in `.applied` or `.acknowledged` — as well as every
`PREPARE_ONLY` command — preserves `appliedIcount = 0` and `afterHash = beforeHash`. -/
theorem non_applied_preserves_state_hashes {s : State} (hinv : Inv s)
    {c : CommandRecord} (hmem : c ∈ s.commands)
    (hnon : (c.state ≠ .applied ∧ c.state ≠ .acknowledged) ∨ c.prepareOnly = true) :
    c.appliedIcount = 0 ∧ c.afterHash = c.beforeHash :=
  hinv.nonAppliedPreservesHashes c hmem hnon

/-- Under `Rules.strict`, capturing a VMState snapshot is refused whenever any
command is actively `.applying`. -/
theorem snapshot_forbidden_while_applying {s : State}
    (hrules : s.rules = Rules.strict)
    (happ : hasApplying s.commands = true) :
    check s .captureSnapshot = .error .snapshotWhileApplying ∧ ¬ Allowed s .captureSnapshot := by
  constructor
  · simp [check, happ, hrules, Rules.strict]
  · intro hallow
    rcases hallow with hflag | hnoapp
    · simp [hrules, Rules.strict] at hflag
    · rw [happ] at hnoapp
      cases hnoapp

/-- Under `Inv s`, `restoreFromLedger` rebuilds `ruleIndex` directly from
`committedLedger`, preserving the exact rule index. -/
theorem vmstate_restore_preserves_rule_index {s : State} (hinv : Inv s) :
    let t := apply s .restoreFromLedger
    t.ruleIndex = t.committedLedger ∧ t.ruleIndex = s.ruleIndex := by
  simp only [apply, hinv.ruleIndexMatchesLedger, and_self]

/-- Fail-closed escalation: once `fatal = true`, `beginApply`, `finishApply`, and
`commitBoundaryBatch` are all refused. -/
theorem fatal_blocks_apply_and_commit {s : State} (hfatal : s.fatal = true)
    (seq appliedIcount ruleKey ruleGen : Nat) (afterHash : String) (seqs : List Nat) :
    check s (.beginApply seq) = .error .fatalEscalated ∧
    check s (.finishApply seq appliedIcount afterHash ruleKey ruleGen) = .error .fatalEscalated ∧
    check s (.commitBoundaryBatch seqs) = .error .fatalEscalated := by
  simp [check, hfatal]

/-- Liveness witness: from `State.init`, a command can complete the full lifecycle
`receive → validate → arm → reach → beginApply → finishApply → acknowledge`,
followed by a clean VMState snapshot. -/
theorem can_reach_applied_and_acknowledged :
    CanReach step
      (fun s =>
        (∃ c ∈ s.commands, c.sequence = 1 ∧ c.state = .acknowledged ∧ c.appliedIcount = 100) ∧
        s.snapshotsTaken = 1 ∧
        s.ruleIndex = s.committedLedger)
      State.init := by
  let e1 := Event.receive 1 7 2 false 100 200 "bind-a" "opp-a" "hash-before"
  let e2 := Event.validate 1
  let e3 := Event.arm 1
  let e4 := Event.reach 1 100
  let e5 := Event.beginApply 1
  let e6 := Event.finishApply 1 100 "hash-after" 42 1
  let e7 := Event.acknowledge 1
  let e8 := Event.captureSnapshot
  let s1 := apply State.init e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  let s5 := apply s4 e5
  let s6 := apply s5 e6
  let s7 := apply s6 e7
  let s8 := apply s7 e8
  have h1 : step State.init s1 := ⟨e1, check_sound State.init e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  have h5 : step s4 s5 := ⟨e5, check_sound s4 e5 rfl, rfl⟩
  have h6 : step s5 s6 := ⟨e6, check_sound s5 e6 rfl, rfl⟩
  have h7 : step s6 s7 := ⟨e7, check_sound s6 e7 rfl, rfl⟩
  have h8 : step s7 s8 := ⟨e8, check_sound s7 e8 rfl, rfl⟩
  refine ⟨s8,
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4
      (Star.head h5 (Star.head h6 (Star.head h7 (Star.single h8))))))),
    ?_, rfl, rfl⟩
  refine ⟨{ sequence := 1
            commandKind := 7
            phase := 2
            prepareOnly := false
            targetIcount := 100
            ceilingIcount := 200
            bindingHash := "bind-a"
            opportunityHash := "opp-a"
            state := .acknowledged
            beforeHash := "hash-before"
            afterHash := "hash-after"
            appliedIcount := 100 }, ?_, rfl, rfl, rfl⟩
  exact List.mem_cons_self

/-! ## Part 6: Weakened-rules counterexamples -/

/-- Under `allowCancelWhileApplying`, a command that has already entered `.applying`
can be canceled — a transition strictly forbidden under `Rules.strict`. -/
theorem allowCancelWhileApplying_cancels_active_apply :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withAllowCancelWhileApplying) s₁ ∧
      step s₁ s₂ ∧
      (findCommand s₁.commands 1).map CommandRecord.state = some .applying ∧
      (findCommand s₂.commands 1).map CommandRecord.state = some .canceled ∧
      ¬ Allowed { s₁ with rules := Rules.strict } (.cancel 1) ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withAllowCancelWhileApplying
  let e1 := Event.receive 1 7 2 false 100 200 "bind-a" "opp-a" "hash-before"
  let e2 := Event.validate 1
  let e3 := Event.arm 1
  let e4 := Event.reach 1 100
  let e5 := Event.beginApply 1
  let e6 := Event.cancel 1
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  let s5 := apply s4 e5
  let s6 := apply s5 e6
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  have h5 : step s4 s5 := ⟨e5, check_sound s4 e5 rfl, rfl⟩
  have h6 : step s5 s6 := ⟨e6, check_sound s5 e6 rfl, rfl⟩
  refine ⟨s5, s6,
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.single h5)))),
    h6, rfl, rfl, ?_, ?_⟩
  · exact (applying_cannot_cancel (s := { s5 with rules := Rules.strict })
      (seq := 1) (c := { sequence := 1
                         commandKind := 7
                         phase := 2
                         prepareOnly := false
                         targetIcount := 100
                         ceilingIcount := 200
                         bindingHash := "bind-a"
                         opportunityHash := "opp-a"
                         state := .applying
                         beforeHash := "hash-before"
                         afterHash := "hash-before"
                         appliedIcount := 0 }) rfl rfl rfl).2
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

/-- Under `orderByArrivalNotCanonicalKey`, two runs with the exact same pending
commands diverge in `lastBoundaryOrder` when their host publication order flips. -/
theorem orderByArrivalNotCanonicalKey_diverges :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withOrderByArrival) s₁ ∧
      Star step (State.initWith Rules.withOrderByArrival) s₂ ∧
      s₁.commands = s₂.commands ∧
      s₁.lastBoundaryOrder ≠ s₂.lastBoundaryOrder ∧
      ¬ Inv s₁ ∧ ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withOrderByArrival
  let e1 := Event.receive 1 1 2 false 100 200 "bind-1" "opp-1" "h0"
  let e2 := Event.receive 2 1 1 false 100 200 "bind-2" "opp-2" "h0"
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  let sA := apply s2 (.commitBoundaryBatch [1, 2])
  let sB := apply s2 (.commitBoundaryBatch [2, 1])
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have hA : step s2 sA := ⟨.commitBoundaryBatch [1, 2], check_sound s2 (.commitBoundaryBatch [1, 2]) rfl, rfl⟩
  have hB : step s2 sB := ⟨.commitBoundaryBatch [2, 1], check_sound s2 (.commitBoundaryBatch [2, 1]) rfl, rfl⟩
  refine ⟨sA, sB,
    Star.head h1 (Star.head h2 (Star.single hA)),
    Star.head h1 (Star.head h2 (Star.single hB)),
    rfl, ?_, ?_, ?_⟩
  · decide
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

/-- Under `snapshotMidApply`, a VMState snapshot is captured while a command is
still actively `.applying` — violating the strict quiescence guard. -/
theorem snapshotMidApply_captures_partial_state :
    ∃ s₁ s₂,
      Star step (State.initWith Rules.withSnapshotMidApply) s₁ ∧
      step s₁ s₂ ∧
      hasApplying s₁.commands = true ∧
      hasApplying s₂.commands = true ∧
      s₂.snapshotsTaken = 1 ∧
      ¬ Allowed { s₁ with rules := Rules.strict } .captureSnapshot ∧
      ¬ Inv s₂ := by
  let s0 := State.initWith Rules.withSnapshotMidApply
  let e1 := Event.receive 1 7 2 false 100 200 "bind-a" "opp-a" "hash-before"
  let e2 := Event.validate 1
  let e3 := Event.arm 1
  let e4 := Event.reach 1 100
  let e5 := Event.beginApply 1
  let e6 := Event.captureSnapshot
  let s1 := apply s0 e1
  let s2 := apply s1 e2
  let s3 := apply s2 e3
  let s4 := apply s3 e4
  let s5 := apply s4 e5
  let s6 := apply s5 e6
  have h1 : step s0 s1 := ⟨e1, check_sound s0 e1 rfl, rfl⟩
  have h2 : step s1 s2 := ⟨e2, check_sound s1 e2 rfl, rfl⟩
  have h3 : step s2 s3 := ⟨e3, check_sound s2 e3 rfl, rfl⟩
  have h4 : step s3 s4 := ⟨e4, check_sound s3 e4 rfl, rfl⟩
  have h5 : step s4 s5 := ⟨e5, check_sound s4 e5 rfl, rfl⟩
  have h6 : step s5 s6 := ⟨e6, check_sound s5 e6 rfl, rfl⟩
  refine ⟨s5, s6,
    Star.head h1 (Star.head h2 (Star.head h3 (Star.head h4 (Star.single h5)))),
    h6, rfl, rfl, rfl, ?_, ?_⟩
  · exact (snapshot_forbidden_while_applying
      (s := { s5 with rules := Rules.strict }) rfl rfl).2
  · intro hinv
    have hrules := hinv.strictRules
    cases hrules

end Crucible.Vm.FaultEngine
