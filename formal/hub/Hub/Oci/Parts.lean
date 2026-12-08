import Hub.Oci.Join
import Hub.Oci.RefineManifest
import Hub.Oci.RefineRepair
import Hub.Oci.RefineActions
import Hub.Oci.RefinePurge
import Hub.Oci.RefineInventory

/-!
# The mechanisms as parts of one registry

`Hub.Oci.Machine` is what a mechanism must provide to be put on one registry
with the others: its steps, how it observes a statement of another party,
which statements its own transactions carry, and the fact that either way
the registry it holds changes by exactly those statements. This module
provides it for the tag tables, a repair plan, the job of one delete
action, the deletion operation, and the inventory build of one placement.
(The upload session and the ledger provide theirs next to their definitions,
as `Hub.Oci.Refine.Upload.machine` and `Hub.Oci.Refine.Quota.machine`.)

Nothing here is new behavior. In each case observing is the joined
machine's `Event.wire` step, an own transaction is its `Event.own` step, and
the carried statements are its `emit`.

## Theorems

This module has definitions only; the laws of `Hub.Oci.Machine` are fields
of each definition and are proved in place.
-/

namespace Hub.Oci.Refine

/-- The tag tables as a part of one registry. -/
def Manifest.machine : Machine Manifest.State where
  wire := Manifest.State.wire
  step := Manifest.Step
  follow a x b := Manifest.Allowed a (.wire x) ∧ b = Manifest.apply a (.wire x)
  own a xs b := ∃ e now, xs = Manifest.emit a.tables now e ∧ Manifest.Allowed a (.own e now) ∧
    b = Manifest.apply a (.own e now)
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨e, now, _, ok, done⟩ := h; ⟨.own e now, ok, done⟩
  follow_wire := by
    rintro a b x ⟨ok, rfl⟩
    exact ⟨ok.1, rfl⟩
  own_wire := by
    rintro a b xs ⟨e, now, rfl, ok, rfl⟩
    obtain ⟨w, ran, after, _⟩ := Manifest.apply_own ok
    rw [ran, after]
  refines := Manifest.refines

/-- A repair plan as a part of one registry. -/
def Repair.machine : Machine Repair.State where
  wire := Repair.State.wire
  step := Repair.Step
  follow a x b := Repair.Allowed a (.wire x) ∧ b = Repair.apply a (.wire x)
  own a xs b := ∃ e, xs = Repair.emit a e ∧ Repair.Allowed a (.own e) ∧
    b = Repair.apply a (.own e)
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨e, _, ok, done⟩ := h; ⟨.own e, ok, done⟩
  follow_wire := by
    rintro a b x ⟨ok, rfl⟩
    exact ⟨ok.1, rfl⟩
  own_wire := by
    rintro a b xs ⟨e, rfl, ok, rfl⟩
    obtain ⟨w, ran⟩ := Option.isSome_iff_exists.mp ok.2.2.2
    simp only [Repair.apply, ran]
  refines := Repair.refines

/-- The job of one delete action as a part of one registry. -/
def Actions.machine (tm : Hub.Job.Timing) : Machine Actions.State where
  wire := Actions.State.wire
  step := Actions.Step tm
  follow a x b := Actions.Allowed tm a (.wire x) ∧ b = Actions.apply tm a (.wire x)
  own a xs b := ∃ w, xs = Actions.emit tm a w ∧ Actions.Allowed tm a (.own w) ∧
    b = Actions.apply tm a (.own w)
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨w, _, ok, done⟩ := h; ⟨.own w, ok, done⟩
  follow_wire := by
    rintro a b x ⟨ok, rfl⟩
    exact ⟨ok.1, rfl⟩
  own_wire := by
    rintro a b xs ⟨e, rfl, ok, rfl⟩
    obtain ⟨w, ran⟩ := Option.isSome_iff_exists.mp ok.2
    simp only [Actions.apply, ran]
  refines := Actions.refines

/-- The deletion operation as a part of one registry. -/
def Purge.machine : Machine Purge.State where
  wire := Purge.State.wire
  step := Purge.Step
  follow a x b := Purge.Allowed a (.wire x) ∧ b = Purge.apply a (.wire x)
  own a xs b := ∃ e, xs = Purge.emit e ∧ Purge.Allowed a (.own e) ∧ b = Purge.apply a (.own e)
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨e, _, ok, done⟩ := h; ⟨.own e, ok, done⟩
  follow_wire := by
    rintro a b x ⟨ok, rfl⟩
    exact ⟨ok.1, rfl⟩
  own_wire := by
    rintro a b xs ⟨e, rfl, ok, rfl⟩
    obtain ⟨w, ran⟩ := Option.isSome_iff_exists.mp ok.2
    simp only [Purge.apply, ran, Option.getD_some]
  refines := Purge.refines

/-- The inventory build of one placement as a part of one registry. -/
def Inventory.machine : Machine Inventory.State where
  wire := Inventory.State.wire
  step := Inventory.Step
  follow a x b := Inventory.Allowed a (.wire x) ∧ b = Inventory.apply a (.wire x)
  own a xs b := ∃ e, xs = [] ∧ Inventory.Allowed a (.own e) ∧ b = Inventory.apply a (.own e)
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨e, _, ok, done⟩ := h; ⟨.own e, ok, done⟩
  follow_wire := by
    rintro a b x ⟨ok, rfl⟩
    exact ⟨ok, rfl⟩
  own_wire := by
    rintro a b xs ⟨e, rfl, ok, rfl⟩
    rfl
  refines := Inventory.refines

end Hub.Oci.Refine
