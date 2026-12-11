/-!
# Canonical cross-node delivery ordering

Every cross-node frame or message delivered across Crucible's shared-memory
transports and deterministic I/O sub-nodes is ordered by its canonical
`DeliveryKey` tuple `(virtualTime, consumer, producer, seq)`. Sorting pending
deliveries by `DeliveryKey` eliminates host thread-scheduling and polling order
from guest-visible behavior.

## Theorems

* `DeliveryKey.lt_irrefl`: irreflexivity.
* `DeliveryKey.lt_trans`: transitivity.
* `DeliveryKey.lt_trichotomy`: trichotomy (totality).
* `DeliveryKey.lt_asymm`, `DeliveryKey.le_antisymm`: asymmetry of `<` and
  antisymmetry of `≤`.
-/

namespace Crucible.Core.Order

/-- Canonical cross-node delivery ordering key. -/
structure DeliveryKey where
  /-- Delivery virtual instant in picoseconds (or delivery icount). -/
  virtualTime : Nat
  /-- Receiving node identifier. -/
  consumer : Nat
  /-- Sending node identifier. -/
  producer : Nat
  /-- Producer-local monotonic sequence number. -/
  seq : Nat
  deriving DecidableEq, Repr, BEq

namespace DeliveryKey

/-- Strict lexicographic order `(virtualTime, consumer, producer, seq)`. -/
def lt (a b : DeliveryKey) : Prop :=
  a.virtualTime < b.virtualTime ∨
    (a.virtualTime = b.virtualTime ∧
      (a.consumer < b.consumer ∨
        (a.consumer = b.consumer ∧
          (a.producer < b.producer ∨
            (a.producer = b.producer ∧ a.seq < b.seq)))))

instance (a b : DeliveryKey) : Decidable (a.lt b) := by
  unfold lt
  infer_instance

/-- Weak lexicographic order `a < b ∨ a = b`. -/
def le (a b : DeliveryKey) : Prop :=
  a.lt b ∨ a = b

instance (a b : DeliveryKey) : Decidable (a.le b) := by
  unfold le
  infer_instance

/-- Boolean `≤` comparator for executable sorting. -/
def ble (a b : DeliveryKey) : Bool :=
  decide (a.le b)

/-- Three-way ordering comparator. -/
def cmp (a b : DeliveryKey) : Ordering :=
  if a.lt b then .lt
  else if a = b then .eq
  else .gt

/-- `DeliveryKey.lt` is irreflexive. -/
theorem lt_irrefl (a : DeliveryKey) : ¬ a.lt a := by
  unfold lt
  omega

/-- `DeliveryKey.lt` is transitive. -/
theorem lt_trans {a b c : DeliveryKey} (hab : a.lt b) (hbc : b.lt c) : a.lt c := by
  unfold lt at *
  omega

/-- `DeliveryKey.lt` is trichotomous. -/
theorem lt_trichotomy (a b : DeliveryKey) : a.lt b ∨ a = b ∨ b.lt a := by
  cases a with
  | mk vt1 c1 p1 s1 =>
    cases b with
    | mk vt2 c2 p2 s2 =>
      by_cases hvt : vt1 < vt2
      · exact .inl (.inl hvt)
      · by_cases hvt2 : vt2 < vt1
        · exact .inr (.inr (.inl hvt2))
        · have hvteq : vt1 = vt2 := by omega
          by_cases hc : c1 < c2
          · exact .inl (.inr ⟨hvteq, .inl hc⟩)
          · by_cases hc2 : c2 < c1
            · exact .inr (.inr (.inr ⟨hvteq.symm, .inl hc2⟩))
            · have hceq : c1 = c2 := by omega
              by_cases hp : p1 < p2
              · exact .inl (.inr ⟨hvteq, .inr ⟨hceq, .inl hp⟩⟩)
              · by_cases hp2 : p2 < p1
                · exact .inr (.inr (.inr ⟨hvteq.symm, .inr ⟨hceq.symm, .inl hp2⟩⟩))
                · have hpeq : p1 = p2 := by omega
                  by_cases hs : s1 < s2
                  · exact .inl (.inr ⟨hvteq, .inr ⟨hceq, .inr ⟨hpeq, hs⟩⟩⟩)
                  · by_cases hs2 : s2 < s1
                    · exact .inr (.inr (.inr ⟨hvteq.symm, .inr ⟨hceq.symm, .inr ⟨hpeq.symm, hs2⟩⟩⟩))
                    · have hseq : s1 = s2 := by omega
                      subst hvteq; subst hceq; subst hpeq; subst hseq
                      exact .inr (.inl rfl)

/-- `DeliveryKey.lt` is asymmetric. -/
theorem lt_asymm {a b : DeliveryKey} (h : a.lt b) : ¬ b.lt a :=
  fun hba => lt_irrefl a (lt_trans h hba)

/-- `DeliveryKey.le` is antisymmetric. -/
theorem le_antisymm {a b : DeliveryKey} (hab : a.le b) (hba : b.le a) : a = b := by
  rcases hab with hlt | heq
  · rcases hba with hgt | heq2
    · exact absurd hgt (lt_asymm hlt)
    · exact heq2.symm
  · exact heq

/-- Sorts a list of delivery keys into canonical ascending order. -/
def canonicalSort (keys : List DeliveryKey) : List DeliveryKey :=
  keys.mergeSort ble

end DeliveryKey

end Crucible.Core.Order
