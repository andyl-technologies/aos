/-!
# Host policy

A root-owned policy file sets what any user may ask of the host: how many
sandboxes a user may have, and which base root trees, attachment sources, secret
sources, network destinations, and published ports a spec may name. The
daemon reads the file at each request and keeps no copy.

* **Authority ceilings are checked at every start.** A spec is checked
  against the policy in force when the sandbox starts, not only when it is
  created, so tightening the policy takes effect at the next start of every
  sandbox and never interrupts a running one (`start_allowed`).
* **Counts are derived.** The number of sandboxes a user owns is counted from
  the sandboxes that exist when a create or fork is decided; there is no
  counter to drift (`admit_within`, `release_within`).
-/

namespace Sandbox.Policy

variable {σ : Type}

/-- A start under a policy: the spec, or `none` when the policy in force no
longer allows it for this owner. -/
def start (allows : Nat → σ → Bool) (owner : Nat) (spec : σ) : Option σ :=
  if allows owner spec then some spec else none

/-- Every running sandbox's spec satisfied the policy in force at its last
start. -/
theorem start_allowed {allows : Nat → σ → Bool} {owner : Nat} {spec started : σ}
    (h : start allows owner spec = some started) : allows owner started = true ∧ started = spec := by
  unfold start at h
  split at h
  · next allowed =>
    rw [Option.some.injEq] at h
    exact ⟨h ▸ allowed, h.symm⟩
  · simp at h

/-- The owner of each existing sandbox. -/
abbrev Owners := List Nat

/-- How many sandboxes a user owns. -/
def owned (owners : Owners) (uid : Nat) : Nat :=
  (owners.filter fun owner => owner == uid).length

/-- Admits a new sandbox for a user below the per-user ceiling. -/
def admit (ceiling : Nat) (owners : Owners) (uid : Nat) : Option Owners :=
  if owned owners uid < ceiling then some (uid :: owners) else none

/-- Admission keeps every user within the ceiling. -/
theorem admit_within {ceiling uid : Nat} {owners owners' : Owners}
    (within : ∀ user, owned owners user ≤ ceiling) (h : admit ceiling owners uid = some owners') :
    ∀ user, owned owners' user ≤ ceiling := by
  unfold admit at h
  split at h
  · next room =>
    rw [Option.some.injEq] at h
    subst h
    intro user
    by_cases same : uid = user
    · subst same
      simp only [owned, List.filter_cons, beq_self_eq_true, ite_true, List.length_cons] at room ⊢
      omega
    · have := within user
      simp only [owned, List.filter_cons, beq_iff_eq, same, ite_false] at this ⊢
      exact this
  · simp at h

/-- Removing a sandbox never raises anyone's count. -/
theorem release_within (owners : Owners) (uid user : Nat) :
    owned (owners.erase uid) user ≤ owned owners user := by
  unfold owned
  exact (List.erase_sublist.filter _).length_le

end Sandbox.Policy
