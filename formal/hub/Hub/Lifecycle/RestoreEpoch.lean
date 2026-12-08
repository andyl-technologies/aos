import Hub.Epoch
import Hub.Lifecycle.Trace

/-!
# Restoring an epoch row

`Hub.Epoch` proves that a collector's plan is applied only to the state it
was computed from: the apply compares the epoch it captured, and every
mutation that could invalidate a plan bumps the epoch. The proof rests on the
epoch never returning to a value it has had. A database restore replaces the
resource and its epoch row with older ones; the epoch then climbs back
through numbers at which plans were captured against a different resource.
This module adds the restore to the pattern and specifies the rule under
which every theorem of `Hub.Epoch` still holds.

## The rule

A restore sets the epoch **strictly above** a bound that is at least the
epoch the resource had reached before the restore, and at least the backup's
own epoch. `Hub.Lifecycle.Floor` specifies where the bound comes from. The
resource is whatever the backup holds.

A plan captured before the restore then names an epoch below the current one,
and stays below it for good: its apply is refused with a stale epoch, and the
collector captures again and plans from the restored resource. The same holds
for a writer's compared mutation that read the epoch before the restore, and
for a plan stored for review, whether it was kept by its collector or came
back inside the backup.

## What backs each guard

The pattern's steps are backed as `Hub.Epoch` states. The restore is one
update of the resource's epoch row by the restoring process, before the
restored deployment admits any writer or collector.

## Theorems

* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
* `restored_inv`, `inv_step`, `inv_reach`: the invariant of `Hub.Epoch` holds
  in every state reachable by its steps and floored restores.
* `applied_plans_valid`: every plan ever applied, across any restores, was
  valid for the resource at the moment it was applied.
* `epoch_grows`: the epoch never decreases, a restore included.
* `restore_fences_captures`: a plan captured before a floored restore is
  never ready to apply afterwards.
* `restore_fences_compared_mutations`: a compared mutation that read the
  epoch before a floored restore is refused afterwards.
* `restored_collector_can_apply`: after a restore a collector can capture,
  plan, and apply.
* `unfloored_restore_applies_stale_plan`: with a restore that installs the
  backup's epoch, a plan computed before the restore is applied to a resource
  it is not valid for.
-/

namespace Hub.Lifecycle.RestoreEpoch

open Hub.Epoch

variable {σ μ π κ : Type}

/-! ## Steps -/

/-- The resource and its epoch row as a backup holds them. -/
structure Image (σ : Type) where
  /-- The resource recorded in the backup. -/
  resource : σ
  /-- The epoch recorded in the backup. -/
  epoch : Nat
  deriving DecidableEq, Repr

/-- A step of the pattern, or a restore of the resource. -/
inductive Event (σ μ π κ : Type) where
  /-- An ordinary step of a writer or a collector. -/
  | epoch (e : Epoch.Event μ π κ)
  /-- The database is restored from a backup; `floor` is the bound the
  restoring process read outside the database. -/
  | restore (image : Image σ) (floor : Nat)

/-- When a step may happen. A restore needs a bound at least the epoch the
resource has reached. -/
def Allowed (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) : Event σ μ π κ → Prop
  | .epoch e => Epoch.Allowed sys quiet s e
  | .restore _ floor => s.epoch ≤ floor

/-- The resource after a floored restore. Captures are what collectors
remember, or plans stored for review; they are kept as they are. -/
def restored (s : State σ π κ) (image : Image σ) (floor : Nat) : State σ π κ :=
  { s with resource := image.resource, epoch := max image.epoch floor + 1 }

/-- What a step does. -/
def apply [DecidableEq κ] (sys : System σ μ π) (s : State σ π κ) : Event σ μ π κ → State σ π κ
  | .epoch e => Epoch.apply sys s e
  | .restore image floor => restored s image floor

/-- Any allowed step. -/
def Step [DecidableEq κ] (sys : System σ μ π) (quiet : μ → Bool) :
    State σ π κ → State σ π κ → Prop :=
  StepOf (Allowed sys quiet) (apply sys)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The pattern refuses the step for its own reason. -/
  | epoch (why : Epoch.Refusal)
  /-- Restore: the bound is below an epoch already used. -/
  | floorBelowUsed
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) :
    Event σ μ π κ → Option Refusal
  | .epoch e =>
    match Epoch.check sys quiet s e with
    | .error why => some (.epoch why)
    | .ok () => none
  | .restore _ floor => if s.epoch ≤ floor then none else some .floorBelowUsed

variable {sys : System σ μ π} {quiet : μ → Bool}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State σ π κ} {e : Event σ μ π κ} (accepted : check sys quiet s e = none) :
    Allowed sys quiet s e := by
  cases e with
  | epoch e =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · next ok => exact Epoch.check_sound ok
  | restore image floor =>
    simp only [check] at accepted
    split at accepted
    · assumption
    · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State σ π κ} {e : Event σ μ π κ} (allowed : Allowed sys quiet s e) :
    check sys quiet s e = none := by
  cases e with
  | epoch e =>
    simp only [check, Epoch.check_complete (show Epoch.Allowed sys quiet s e from allowed)]
  | restore image floor =>
    simp only [check, ite_eq_left_iff]
    exact fun h => absurd allowed h

/-! ## The invariant survives a restore -/

/-- A floored restore keeps the invariant of `Hub.Epoch`: every capture and
every applied plan names an epoch below the new one, so no capture is
current. -/
theorem restored_inv {s : State σ π κ} (inv : Inv sys s) (image : Image σ) {floor : Nat}
    (bound : s.epoch ≤ floor) : Inv sys (restored s image floor) :=
  have passed : s.epoch < max image.epoch floor + 1 :=
    Nat.lt_succ_of_le (Nat.le_trans bound (Nat.le_max_right _ _))
  { captures_bounded := fun c cap hc =>
      Nat.le_of_lt (Nat.lt_of_le_of_lt (inv.captures_bounded c cap hc) passed)
    plan_valid := fun c cap _ hc _ current => by
      have := inv.captures_bounded c cap hc
      simp only [restored] at current
      omega
    applied_valid := inv.applied_valid
    applied_bounded := fun a ha => Nat.lt_trans (inv.applied_bounded a ha) passed
    applied_ordered := inv.applied_ordered }

/-- Every step, a floored restore included, keeps the invariant. -/
theorem inv_step [DecidableEq κ] (sound : Sound sys quiet) {s t : State σ π κ} (inv : Inv sys s)
    (step : Step sys quiet s t) : Inv sys t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | epoch e => exact Inv.step sound inv ⟨e, allowed, rfl⟩
  | restore image floor => exact restored_inv inv image allowed

/-- The invariant holds in every state reachable by the pattern's steps and
floored restores. Every theorem of `Hub.Epoch` stated over its invariant
therefore holds across restores. -/
theorem inv_reach [DecidableEq κ] (sound : Sound sys quiet) {s t : State σ π κ}
    (run : Star (Step sys quiet) s t) (inv : Inv sys s) : Inv sys t :=
  Star.invariant (inv := Inv sys) (fun _ _ i st => inv_step sound i st) run inv

/-- Every plan ever applied, in any run from a fresh resource with any number
of floored restores, was valid for the resource at the moment it was
applied. -/
theorem applied_plans_valid [DecidableEq κ] (sound : Sound sys quiet) {resource : σ}
    {s : State σ π κ} (run : Star (Step sys quiet) (State.initial resource) s) :
    ∀ a ∈ s.applied, a.valid = true :=
  (inv_reach sound run (Inv.initial sys resource)).applied_valid

/-- The epoch never decreases, a restore included. -/
theorem epoch_grows [DecidableEq κ] {s t : State σ π κ} (run : Star (Step sys quiet) s t) :
    s.epoch ≤ t.epoch := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    refine Nat.le_trans ih ?_
    cases e with
    | epoch e => exact epoch_monotone (sys := sys) (quiet := quiet) (.single ⟨e, allowed, rfl⟩)
    | restore image floor =>
      exact Nat.le_succ_of_le (Nat.le_trans allowed (Nat.le_max_right _ _))

/-! ## A restore fences every earlier plan -/

/-- A plan captured before a floored restore is never ready to apply
afterwards. The collector that holds it, or the reviewer who approved it, is
refused with a stale epoch and must capture again. -/
theorem restore_fences_captures [DecidableEq κ] {s t : State σ π κ} (image : Image σ)
    {floor : Nat} (bound : s.epoch ≤ floor) (run : Star (Step sys quiet) (restored s image floor) t)
    {c : κ} {cap : Capture π} (held : t.captures c = some cap) (before : cap.epoch ≤ s.epoch) :
    ready t c = false := by
  have grown := epoch_grows run
  have passed : s.epoch < (restored s image floor).epoch :=
    Nat.lt_succ_of_le (Nat.le_trans bound (Nat.le_max_right _ _))
  cases h : ready t c with
  | false => rfl
  | true =>
    obtain ⟨cap', _, hc, _, current⟩ := ready_iff.mp h
    rw [held] at hc
    cases hc
    omega

/-- A compared mutation that read the epoch before a floored restore is
refused afterwards: its writer must read again, and so sees the restored
resource. -/
theorem restore_fences_compared_mutations [DecidableEq κ] {s t : State σ π κ} (image : Image σ)
    {floor : Nat} (bound : s.epoch ≤ floor) (run : Star (Step sys quiet) (restored s image floor) t)
    (m : μ) {read : Nat} (before : read ≤ s.epoch) :
    ¬ Allowed sys quiet t (.epoch (.mutate m (some read))) := by
  have grown := epoch_grows run
  have passed : s.epoch < (restored s image floor).epoch :=
    Nat.lt_succ_of_le (Nat.le_trans bound (Nat.le_max_right _ _))
  intro allowed
  have current : read = t.epoch := by simpa [Allowed, Epoch.Allowed, expected] using allowed
  omega

/-- A run of the pattern is a run of the pattern with restores. -/
theorem lift [DecidableEq κ] {s t : State σ π κ} (run : Star (Epoch.Step sys quiet) s t) :
    Star (Step sys quiet) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact .tail ih ⟨.epoch e, allowed, rfl⟩

/-- After a restore a collector can capture, plan from the restored resource,
and apply. The restore costs every collector its capture and nothing else. -/
theorem restored_collector_can_apply [DecidableEq κ] (s : State σ π κ) (image : Image σ)
    (floor : Nat) (c : κ) {p : π} (valid : sys.valid p image.resource = true) :
    CanReach (Step sys quiet)
      (fun t => ∃ a, t.applied.head? = some a ∧ a.collector = c ∧ a.plan = p ∧ a.valid = true)
      (restored s image floor) := by
  obtain ⟨t, run, a, head, who, plan, _, ok⟩ :=
    collector_can_apply (sys := sys) (quiet := quiet) (restored s image floor) c
      (show sys.valid p (restored s image floor).resource = true from valid)
  exact ⟨t, lift run, a, head, who, plan, ok⟩

/-! ## The restore that installs the backup's epoch -/

/-- The restore reported of the current code: the backup's resource and epoch
row are installed as they are. -/
def rawApply [DecidableEq κ] (sys : System σ μ π) (s : State σ π κ) :
    Event σ μ π κ → State σ π κ
  | .epoch e => Epoch.apply sys s e
  | .restore image _ => { s with resource := image.resource, epoch := image.epoch }

/-- When a step of that implementation may happen: a restore always. -/
def RawAllowed (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) :
    Event σ μ π κ → Prop
  | .epoch e => Epoch.Allowed sys quiet s e
  | .restore _ _ => True

/-- Whether a step of that implementation is allowed is decided by its guard. -/
instance (sys : System σ μ π) (quiet : μ → Bool) (s : State σ π κ) (e : Event σ μ π κ) :
    Decidable (RawAllowed sys quiet s e) := by
  cases e <;> unfold RawAllowed <;> infer_instance

/-- The step relation with the unfloored restore. -/
def RawStep [DecidableEq κ] (sys : System σ μ π) (quiet : μ → Bool) :
    State σ π κ → State σ π κ → Prop :=
  StepOf (RawAllowed sys quiet) (rawApply sys)

/-- A small resource for the counterexample: the list of referenced objects.
A mutation adds a reference (`true`) or removes one (`false`); a plan deletes
one object and is valid while nothing references it. -/
def references : System (List Nat) (Bool × Nat) Nat :=
  { act := fun m refs => if m.1 then m.2 :: refs else refs.filter (· ≠ m.2)
    run := fun _ refs => refs
    valid := fun object refs => decide (object ∉ refs) }

/-- With a restore that installs the backup's epoch, a plan computed before
the restore is applied to a resource it is not valid for. Object 1 is
referenced at epoch 0, where the backup is taken. The reference is removed
(epoch 1); a collector captures epoch 1 and plans to delete object 1. The
database is restored: object 1 is referenced again, at epoch 0. One unrelated
mutation later the epoch is 1 again, the collector's comparison passes, and
it deletes a referenced object. -/
theorem unfloored_restore_applies_stale_plan :
    ∃ t : State (List Nat) Nat Nat,
      Star (RawStep references fun _ => false) (State.initial [1]) t ∧
        ∃ a ∈ t.applied, a.valid = false := by
  let events : List (Event (List Nat) (Bool × Nat) Nat Nat) :=
    [.epoch (.mutate (false, 1) none), .epoch (.capture 0), .epoch (.plan 0 1),
     .restore ⟨[1], 0⟩ 0, .epoch (.mutate (true, 2) none), .epoch (.apply 0)]
  refine ⟨run (rawApply references) (State.initial [1]) events,
    run_star (permit := fun s e => decide (RawAllowed references (fun _ => false) s e))
      (fun _ _ h => of_decide_eq_true h) (by decide), ⟨0, 1, 1, false⟩, by decide, rfl⟩

end Hub.Lifecycle.RestoreEpoch
