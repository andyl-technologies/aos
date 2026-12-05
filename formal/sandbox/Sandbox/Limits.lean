/-!
# Disk quotas

Every sandbox's upper layer, workspace, snapshots, exports, and private cache
layers live under one XFS project with a block quota, and all sandboxes share
one pool. The kernel keeps each sandbox within its quota. What the daemon
must decide is whether to hand out more quota than the pool holds.

It does not: a sandbox is created, or forked, only if its quota fits in what
the pool has left (`admit`). Reflink copies make real use far lower than the
quotas, but an overcommitted pool that fills fails writes in every sandbox at
once, including ones well within their own quota. With this rule a sandbox
can always grow to its quota whatever the others do (`used_within`).

Memory and CPU are different: the kernel reclaims and throttles them, so they
may be overcommitted under the limits of the slice that holds every sandbox.
-/

namespace Sandbox.Limits

/-- Each sandbox's disk quota. -/
abbrev Quotas := List (Nat × Nat)

/-- The quota handed out. -/
def total : Quotas → Nat
  | [] => 0
  | (_, quota) :: rest => quota + total rest

/-- What the sandboxes use, given each one's use. -/
def used (usage : Nat → Nat) : Quotas → Nat
  | [] => 0
  | (id, _) :: rest => usage id + used usage rest

/-- Grants a new sandbox its quota if the pool has room for it. -/
def admit (capacity : Nat) (quotas : Quotas) (id quota : Nat) : Option Quotas :=
  if total quotas + quota ≤ capacity then some ((id, quota) :: quotas) else none

/-- Returns a removed sandbox's quota to the pool. -/
def remove (quotas : Quotas) (id : Nat) : Quotas :=
  quotas.filter fun entry => entry.1 != id

/-- Admission never hands out more than the pool holds. -/
theorem admit_within {capacity id quota : Nat} {quotas quotas' : Quotas}
    (h : admit capacity quotas id quota = some quotas') : total quotas' ≤ capacity := by
  unfold admit at h
  split at h
  · next fits =>
    simp only [Option.some.injEq] at h
    subst h
    simp only [total]
    omega
  · simp at h

/-- Removal only returns quota. -/
theorem remove_within (id : Nat) : ∀ quotas : Quotas, total (remove quotas id) ≤ total quotas
  | [] => Nat.le_refl _
  | (other, quota) :: rest => by
    have ih := remove_within id rest
    simp only [remove] at ih ⊢
    by_cases same : other = id
    · simp only [List.filter_cons, same, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, total]
      omega
    · simp only [List.filter_cons, bne_iff_ne, ne_eq, same, not_false_eq_true, ↓reduceIte, total]
      omega

/-- While every sandbox is within its quota, together they are within the
quota handed out, and so within the pool. Taking one sandbox's use to be its
whole quota shows it can always grow that far. -/
theorem used_within (usage : Nat → Nat) :
    ∀ quotas : Quotas, (∀ entry ∈ quotas, usage entry.1 ≤ entry.2) →
      used usage quotas ≤ total quotas
  | [], _ => Nat.le_refl _
  | (id, quota) :: rest, bounded => by
    have head : usage id ≤ quota := bounded (id, quota) (List.mem_cons_self ..)
    have tail := used_within usage rest fun entry mem => bounded entry (List.mem_cons_of_mem _ mem)
    simp only [used, total]
    omega

end Sandbox.Limits
