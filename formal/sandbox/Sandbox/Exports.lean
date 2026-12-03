import Sandbox.Relation

/-!
# Exports

A sandbox shares files through an *export*: an immutable copy of a subtree of
its workspace, published under a name while the sandbox is stopped or frozen
(`Lifecycle.copy_quiescent`). Other sandboxes of the same owner attach an
export read-only and run their own tools against it; the owner reads it on
the host through a view that cannot execute anything. The daemon copies
directories, regular files, and symbolic links, and nothing else: no device,
no set-user-ID bit, no extended attribute crosses.

The daemon never interprets what an export holds. Version control is a
matter for the tools inside: a consumer fetches from an attached export, or
the exporter writes a bundle into its workspace and exports that. `step` has
no case that inspects a tree, which is why it is generic in the tree type
`τ`.

* An export never changes after it is published (`export_kept`).
* An attachment always names an existing export of a sandbox with the same
  owner (`step_inv`), so a start never finds one missing.
* An export is deleted, and its sandbox removed, only while nothing attaches
  it (`retract_unattached`, `remove_unattached`).

An export is charged to its sandbox's quota like a snapshot; an attachment
costs its consumer nothing.
-/

namespace Sandbox.Exports

/-- An export, by the sandbox that published it and its name. -/
structure Ref where
  exporter : Nat
  name : Nat
  deriving Repr, DecidableEq

/-- The exports and attachments of every sandbox. -/
structure World (τ : Type) where
  /-- The owner of each existing sandbox. -/
  owner : Nat → Option Nat
  /-- The tree published under each sandbox and name. -/
  exports : Nat → Nat → Option τ
  /-- Each attachment: the consumer and the export its spec names. -/
  attached : List (Nat × Ref)

/-- A change to exports or attachments. -/
inductive Op (τ : Type) where
  /-- Publish a tree under a new name. -/
  | publish (id name : Nat) (tree : τ)
  /-- Delete an export. -/
  | retract (id name : Nat)
  /-- Add an attachment to a consumer's spec. -/
  | attach (consumer : Nat) (ref : Ref)
  /-- Remove an attachment from a consumer's spec. -/
  | detach (consumer : Nat) (ref : Ref)
  /-- Remove a sandbox with its exports and its own attachments. -/
  | remove (id : Nat)

variable {τ : Type}

/-- The world after a change, or `none` when the daemon rejects it. -/
def step (w : World τ) : Op τ → Option (World τ)
  | .publish id name tree =>
    if (w.owner id).isSome && (w.exports id name).isNone then
      some { w with exports := fun i n => if i = id ∧ n = name then some tree else w.exports i n }
    else none
  | .retract id name =>
    if w.attached.any fun entry => entry.2 == ⟨id, name⟩ then none
    else some { w with exports := fun i n => if i = id ∧ n = name then none else w.exports i n }
  | .attach consumer ref =>
    if (w.owner consumer).isSome && decide (w.owner consumer = w.owner ref.exporter) &&
        (w.exports ref.exporter ref.name).isSome then
      some { w with attached := (consumer, ref) :: w.attached }
    else none
  | .detach consumer ref =>
    some { w with attached := w.attached.filter fun entry => entry != (consumer, ref) }
  | .remove id =>
    if w.attached.any fun entry => entry.2.exporter == id && entry.1 != id then none
    else
      some { owner := fun i => if i = id then none else w.owner i,
             exports := fun i n => if i = id then none else w.exports i n,
             attached := w.attached.filter fun entry => entry.1 != id }

/-- Every attachment names an existing export of an existing sandbox with the
consumer's owner. -/
def Inv (w : World τ) : Prop :=
  ∀ entry ∈ w.attached,
    (w.exports entry.2.exporter entry.2.name).isSome = true ∧ (w.owner entry.1).isSome = true ∧
      w.owner entry.1 = w.owner entry.2.exporter

/-- An export stays exactly as published until it is retracted or its
sandbox is removed. -/
theorem export_kept {w w' : World τ} {op : Op τ} {id name : Nat} {tree : τ}
    (h : step w op = some w') (published : w.exports id name = some tree)
    (kept : ∀ t, op ≠ .publish id name t) (notRetracted : op ≠ .retract id name)
    (notRemoved : op ≠ .remove id) : w'.exports id name = some tree := by
  cases op with
  | publish i n t =>
    simp only [step] at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      have other : ¬(id = i ∧ name = n) := fun eq => kept t (by rw [eq.1, eq.2])
      simp [other, published]
    · simp at h
  | retract i n =>
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      have other : ¬(id = i ∧ name = n) := fun eq => notRetracted (by rw [eq.1, eq.2])
      simp [other, published]
  | attach consumer ref =>
    simp only [step] at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      exact published
    · simp at h
  | detach consumer ref =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact published
  | remove i =>
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      have other : id ≠ i := fun eq => notRemoved (by rw [eq])
      simp [other, published]

/-- An export is deleted only while no spec attaches it. -/
theorem retract_unattached {w w' : World τ} {id name : Nat}
    (h : step w (.retract id name) = some w') : ∀ entry ∈ w.attached, entry.2 ≠ ⟨id, name⟩ := by
  simp only [step] at h
  split at h
  · simp at h
  · next unused =>
    intro entry mem eq
    exact unused (List.any_eq_true.mpr ⟨entry, mem, by simp [eq]⟩)

/-- A sandbox is removed only while no other sandbox attaches its exports. -/
theorem remove_unattached {w w' : World τ} {id : Nat} (h : step w (.remove id) = some w') :
    ∀ entry ∈ w.attached, entry.2.exporter = id → entry.1 = id := by
  simp only [step] at h
  split at h
  · simp at h
  · next unused =>
    intro entry mem exported
    apply Classical.byContradiction
    intro other
    exact unused (List.any_eq_true.mpr ⟨entry, mem, by simp [exported, other]⟩)

/-- Every change keeps attachments pointing at existing exports of the same
owner. -/
theorem step_inv {w w' : World τ} {op : Op τ} (inv : Inv w) (h : step w op = some w') : Inv w' := by
  cases op with
  | publish id name tree =>
    simp only [step] at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      intro entry mem
      obtain ⟨exists_, owned, same⟩ := inv entry mem
      refine ⟨?_, owned, same⟩
      by_cases here : entry.2.exporter = id ∧ entry.2.name = name
      · simp [here]
      · simp [here, exists_]
    · simp at h
  | retract id name =>
    have unused := retract_unattached h
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      intro entry mem
      obtain ⟨exists_, owned, same⟩ := inv entry mem
      refine ⟨?_, owned, same⟩
      have other : ¬(entry.2.exporter = id ∧ entry.2.name = name) := fun eq =>
        unused entry mem (by cases hr : entry.2; simp_all)
      simp [other, exists_]
  | attach consumer ref =>
    simp only [step] at h
    split at h
    · next guard =>
      simp only [Option.some.injEq] at h
      subst h
      simp only [Bool.and_eq_true, decide_eq_true_eq] at guard
      intro entry mem
      rcases List.mem_cons.mp mem with rfl | mem
      · exact ⟨guard.2, guard.1.1, guard.1.2⟩
      · exact inv entry mem
    · simp at h
  | detach consumer ref =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact fun entry mem => inv entry (List.mem_filter.mp mem).1
  | remove id =>
    have unused := remove_unattached h
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      intro entry mem
      obtain ⟨inOld, keeps⟩ := List.mem_filter.mp mem
      have consumer : entry.1 ≠ id := by simpa using keeps
      have exporter : entry.2.exporter ≠ id := fun eq => consumer (unused entry inOld eq)
      obtain ⟨exists_, owned, same⟩ := inv entry inOld
      refine ⟨by simp [exporter, exists_], by simp [consumer, owned], ?_⟩
      simp [consumer, exporter, same]

/-- One accepted export-world transition. -/
def StepRel (w w' : World τ) : Prop :=
  ∃ op : Op τ, step w op = some w'

/-- Across any sequence of export publications, retractions, attachments,
detachments, and removals, every attachment names an existing export of a
same-owner sandbox. -/
theorem star_inv {w w' : World τ} (reach : Star StepRel w w') (inv : Inv w) : Inv w' :=
  Star.invariant (fun _ _ i ⟨_, h⟩ => step_inv i h) reach inv

end Sandbox.Exports
