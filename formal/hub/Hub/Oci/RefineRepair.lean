import Hub.Oci.Wire
import Hub.Oci.Repair

/-!
# The repair plan joined to the registry

`Hub.Oci.Repair` specifies one repair plan against two facts it only names:
"the registry mutation epoch now" and "the registry is busy". It moves them
with steps of its own (`mutate`, `setBusy`) that stand for every other party.
`Hub.Oci.Gc` has a `repair` step that records a delete request for an object
with no row and no claim, and says nothing about plans. This module puts the
plan and the registry in one state and proves that they are the same
protocol.

## The joined machine

The state is the registry with its requests in flight (`Hub.Oci.Wire`) and
one plan row. The plan's `epoch` and `busy` columns are no longer moved by
steps of their own: they *are* the registry's `mutation_epoch` and "the lock
or the fence is held", recomputed after every step of any other party
(`follow`).

* `own (.apply now)` is one transaction. It carries, besides the plan's
  compare-and-swap, one `repair` statement of the registry per target
  (`emit`), and commits only if every one of them is allowed.
* `own (.confirm i)` additionally requires what the provider's answer
  attests: the object the action names is no longer the upload the plan
  observed (`answered`).
* Every other step of the plan (`abort`, `expire`, `send`, `giveUp`,
  `finish`) writes only the plan's own rows and leaves the registry as it
  was (`own_stutters`).
* `wire x` is a step of any other party. Nothing a repair plan owns in the
  registry can be written by another party, so every such step is admitted
  (`foreign`).

## What is proved

* **Refinement.** Every step is zero or more steps of the registry
  (`refines`), so the registry invariant and the headline theorem hold
  unchanged (`registry_inv`). Every step is also zero or more steps of
  `Hub.Oci.Repair` (`plan_steps`): another party's step is the `mutate` and
  `setBusy` the plan module allowed for. So the plan module's theorems hold
  here (`executed_accounts`).
* **Agreement.** `Agree` says the plan's two mirror columns equal the
  registry's, the plan was not captured in the future, and, while the plan
  is unapplied and its epoch is current, every target is still untracked: no
  row, no claim, and an upload version the provider issued.
* **The epoch comparison is sufficient.** `apply_statements_allowed`: when
  the plan's own guard passes (planned, unexpired, registry not busy, epoch
  equal), every `repair` statement of the transaction is allowed. The plan
  never has to look at a catalog row or a claim. This rests on one property
  of the registry: a step that leaves the epoch alone adds neither a row nor
  a claim (`Hub.Oci.quiet_adds_no_row`, `quiet_adds_no_claim`).
* **Nothing the plan allowed is refused by the registry.** `apply_allowed`
  lifts the plan's guard to the joined step. The one condition the registry
  side adds is on `confirm` (`confirm_needs_answer`), and it is the provider's
  answer, not a database check.
* **Exits.** An unapplied plan can be aborted, and an applying plan can be
  executed, in the joined machine, without the registry's cooperation
  (`planned_can_abort`, `applying_can_execute`).

## What an implementer must do

Create a plan only from targets that are untracked at the epoch it records
(`Agree.initial` takes that as its hypothesis; `Hub.Oci.Inventory.classify`
is the test). Apply it with `UPDATE oci_registry_state ... WHERE
mutation_epoch = :captured AND gc_run_id IS NULL AND purge_operation_id IS
NULL` in the transaction that inserts the delete intents. No other read is
needed.

## Theorems

* `own_stutters`: only `apply` carries registry statements.
* `run_statements`, `statements_run`: what a list of `repair` statements
  does, and when it commits.
* `refines`, `wire_reaches`, `registry_inv`: every step is steps of the
  registry and its invariant holds.
* `own_cols`, `epoch_step`: the columns a plan step and a wire step touch.
* `Agree.initial`, `Agree.wire`, `Agree.own`, `Agree.step`, `Agree.reach`:
  the coupling holds in every reachable state.
* `follows_plan`, `plan_steps`, `plan_reaches`, `executed_accounts`: every
  step is steps of the plan module, and an executed plan accounts for every
  target.
* `apply_targets_untracked`, `apply_statements_allowed`, `apply_allowed`: the
  epoch comparison is sufficient.
* `apply_records_requests`: an applied plan has recorded every delete
  request and changed nothing else in the registry.
* `locked_refuses_apply`, `writer_voids_plan`: a held registry and a
  committed writer each refuse the plan.
* `confirm_needs_answer`: what a confirmation attests.
* `planned_can_abort`, `actions_can_settle`, `applying_can_execute`: exits.
-/

namespace Hub.Oci.Refine.Repair

/-! ## State and steps -/

/-- One repair plan and the registry it repairs. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The plan row. Its `epoch` and `busy` columns mirror the registry. -/
  plan : Oci.Repair.State

/-- A plan just built against the registry as it is, with the given expiry
and one action per target. -/
def State.initial (wire : Wire.State) (expires : Nat) (actions : List Action) : State :=
  { wire
    plan :=
      { Oci.Repair.State.initial wire.reg.epoch expires actions with
        busy := !wire.reg.unlocked } }

/-- One step of the joined machine. -/
inductive Event where
  /-- A step of the plan's own actors: an operator or a deletion worker. -/
  | own (e : Oci.Repair.Event)
  /-- A step of any other party of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-- Whether a step of the plan module belongs to the plan's own actors.
`mutate` and `setBusy` do not: in the joined machine they are what a step of
another party does to the plan's mirror columns. -/
def protocol : Oci.Repair.Event → Bool
  | .mutate | .setBusy _ => false
  | _ => true

/-- The registry statement that records the delete request of one action. -/
def statement (a : Action) : Wire.Event :=
  .gc (.repair a.placement a.digest a.version)

/-- The registry statements a plan step carries in its transaction: `apply`
records one delete request per target, and no other step writes the
registry. -/
def emit (s : State) : Oci.Repair.Event → List Wire.Event
  | .apply _ => s.plan.actions.map statement
  | _ => []

/-- Which steps other parties may take. A plan owns no registry row that
another party could write, so all of them. -/
def foreign (_ : State) (_ : Wire.Event) : Bool :=
  true

/-- The plan after a step of another party: its mirror columns are read
again from the registry. -/
def follow (after : Wire.State) (_ : Wire.Event) (plan : Oci.Repair.State) : Oci.Repair.State :=
  { plan with epoch := after.reg.epoch, busy := !after.reg.unlocked }

/-- What the provider's answer attests when a worker confirms action `i`:
the object is absent, or is a different upload from the one the plan
observed. -/
def answered (s : State) : Oci.Repair.Event → Bool
  | .confirm i =>
    match s.plan.actions[i]? with
    | some a => decide (s.wire.reg.store a.placement a.digest ≠ some a.version)
    | none => true
  | _ => true

/-- Whether a step may happen.

* `own e`: `e` is a step of the plan's own actors, the plan allows it, a
  confirmation has its answer, and every registry statement of the
  transaction is allowed.
* `wire x`: the registry allows it. -/
def Allowed (s : State) : Event → Prop
  | .own e =>
    protocol e = true ∧ Oci.Repair.Allowed s.plan e ∧ answered s e = true ∧
      (Wire.run s.wire (emit s e)).isSome = true
  | .wire x => Wire.Allowed s.wire x ∧ foreign s x = true

/-- What a step does. -/
def apply (s : State) : Event → State
  | .own e =>
    match Wire.run s.wire (emit s e) with
    | some after => { wire := after, plan := Oci.Repair.apply s.plan e }
    | none => s
  | .wire x => { wire := Wire.apply s.wire x, plan := follow (Wire.apply s.wire x) x s.plan }

/-- One step of the plan and the registry. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

variable {s : State}

/-! ## Registry statements -/

/-- Only `apply` carries registry statements: every other step of the plan
leaves the registry as it was. -/
theorem own_stutters {e : Oci.Repair.Event} (other : ∀ now, e ≠ .apply now) : emit s e = [] := by
  cases e <;>
    first
    | rfl
    | exact absurd rfl (other _)

/-- What a committed list of `repair` statements does: it adds the delete
request of every target and changes nothing else. -/
theorem run_statements :
    ∀ (targets : List Action) (w w' : Wire.State),
      Wire.run w (targets.map statement) = some w' →
        w'.flight = w.flight ∧ w'.reg.epoch = w.reg.epoch ∧ w'.reg.lock = w.reg.lock ∧
          w'.reg.fence = w.reg.fence ∧ w'.reg.blobs = w.reg.blobs ∧
          w'.reg.claims = w.reg.claims ∧ w'.reg.store = w.reg.store ∧
          w'.reg.nextVersion = w.reg.nextVersion ∧ (∀ i ∈ w.reg.intents, i ∈ w'.reg.intents) ∧
          ∀ a ∈ targets, (⟨a.placement, a.digest, a.version⟩ : Intent) ∈ w'.reg.intents
  | [], w, w', done => by
    simp only [List.map_nil, Wire.run, Option.some.injEq] at done
    subst done
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ h => h, by intro a h; cases h⟩
  | a :: rest, w, w', done => by
    simp only [List.map_cons, Wire.run] at done
    split at done
    · obtain ⟨flight, epoch, lock, fence, blobs, claims, store, next, old, new⟩ :=
        run_statements rest _ w' done
      refine ⟨flight, epoch, lock, fence, blobs, claims, store, next,
        fun i h => old i (List.mem_cons_of_mem _ h), ?_⟩
      intro b hb
      rcases List.mem_cons.mp hb with rfl | later
      · exact old _ List.mem_cons_self
      · exact new b later
    · cases done

/-- A list of `repair` statements commits when every target is untracked:
no row, no claim, and an upload version the provider issued. -/
theorem statements_run :
    ∀ (targets : List Action) (w : Wire.State),
      (∀ a ∈ targets, w.reg.blobs a.digest = none ∧ w.reg.claims a.digest = none ∧
        a.version < w.reg.nextVersion) →
        (Wire.run w (targets.map statement)).isSome = true
  | [], _, _ => rfl
  | a :: rest, w, untracked => by
    obtain ⟨noRow, noClaim, issued⟩ := untracked a List.mem_cons_self
    have ok : Wire.guard w (statement a) = true := by
      simp [Wire.guard, statement, Oci.guard, Wire.direct, noRow, noClaim, issued]
    simp only [List.map_cons, Wire.run, ok, ↓reduceIte]
    exact statements_run rest _ fun b hb => untracked b (List.mem_cons_of_mem _ hb)

/-! ## Refinement to the registry -/

/-- **Every step is zero or more steps of the registry.** -/
theorem refines {t : State} (step : Step s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e =>
    obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp ok.2.2.2
    have eq : apply s (.own e) = { wire := after, plan := Oci.Repair.apply s.plan e } := by
      simp only [apply, ran]
    rw [eq]
    exact Wire.run_reaches _ _ _ ran
  | wire x => exact .single ⟨x, ok.1, rfl⟩

/-- A run projects to a run of the registry and its requests. -/
theorem wire_reaches {t : State} (run : Star Step s t) : Star Wire.Step s.wire t.wire := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (refines step)

/-- The registry invariant holds in every state reachable from one whose
registry satisfies it, so every theorem of `Hub.Oci.Safety` holds of the
registry a repair plan runs against. -/
theorem registry_inv {t : State} (run : Star Step s t) (inv : Oci.Inv s.wire.reg) :
    Oci.Inv t.wire.reg :=
  Wire.Inv.wire (wire_reaches run) inv

/-! ## The columns a step touches -/

/-- A step of the plan's own actors leaves the plan's mirror columns and its
captured epoch alone, and leaves the plan in a phase other than `planned`. -/
theorem own_cols {plan : Oci.Repair.State} {e : Oci.Repair.Event} (isProtocol : protocol e = true)
    (allowed : Oci.Repair.Allowed plan e) :
    (Oci.Repair.apply plan e).epoch = plan.epoch ∧ (Oci.Repair.apply plan e).busy = plan.busy ∧
      (Oci.Repair.apply plan e).captured = plan.captured ∧
      (Oci.Repair.apply plan e).phase ≠ .planned := by
  have action : ∀ (i : Nat) (phase : ActionPhase), plan.phase = .applying →
      (plan.setAction i phase).epoch = plan.epoch ∧ (plan.setAction i phase).busy = plan.busy ∧
        (plan.setAction i phase).captured = plan.captured ∧
        (plan.setAction i phase).phase ≠ .planned := by
    intro i phase applying
    unfold Oci.Repair.State.setAction
    split <;> exact ⟨rfl, rfl, rfl, by rw [applying]; intro h; cases h⟩
  cases e with
  | mutate => cases isProtocol
  | setBusy busy => cases isProtocol
  | apply now => exact ⟨rfl, rfl, rfl, by intro h; cases h⟩
  | abort => exact ⟨rfl, rfl, rfl, by intro h; cases h⟩
  | expire now => exact ⟨rfl, rfl, rfl, by intro h; cases h⟩
  | send i =>
    simp only [Oci.Repair.Allowed, Oci.Repair.guard, Bool.and_eq_true, beq_iff_eq] at allowed
    exact action i _ allowed.1
  | confirm i =>
    simp only [Oci.Repair.Allowed, Oci.Repair.guard, Bool.and_eq_true, beq_iff_eq] at allowed
    exact action i _ allowed.1
  | giveUp i =>
    simp only [Oci.Repair.Allowed, Oci.Repair.guard, Bool.and_eq_true, beq_iff_eq] at allowed
    exact action i _ allowed.1
  | finish => exact ⟨rfl, rfl, rfl, by intro h; cases h⟩

/-- A step of another party leaves the epoch alone or adds one. -/
theorem epoch_step {w : Wire.State} {x : Wire.Event} (ok : Wire.Allowed w x) :
    (Wire.apply w x).reg.epoch = w.reg.epoch ∨ (Wire.apply w x).reg.epoch = w.reg.epoch + 1 := by
  rcases Wire.refines ⟨x, ok, rfl⟩ with ⟨e, allowed, eq⟩ | same
  · rw [eq]
    cases loud : e.bumps with
    | false => exact .inl (epoch_same loud)
    | true => exact .inr (epoch_bump loud allowed)
  · rw [same]
    exact .inl rfl

/-! ## Agreement -/

/-- The coupling between a plan and the registry. -/
structure Agree (s : State) : Prop where
  /-- The plan's "epoch now" is the registry's mutation epoch. -/
  epoch : s.plan.epoch = s.wire.reg.epoch
  /-- The plan's "busy" is that a run holds the lock or a deletion holds the
  fence. -/
  busy : s.plan.busy = !s.wire.reg.unlocked
  /-- The plan was captured at the current epoch or an earlier one. -/
  fresh : s.plan.captured ≤ s.plan.epoch
  /-- While the plan is unapplied and its epoch is current, every target is
  untracked: no row, no claim, and an upload version the provider issued. -/
  untracked : s.plan.phase = .planned → s.plan.captured = s.plan.epoch →
    ∀ a ∈ s.plan.actions, s.wire.reg.blobs a.digest = none ∧
      s.wire.reg.claims a.digest = none ∧ a.version < s.wire.reg.nextVersion

/-- A plan built from targets that are untracked now agrees with the
registry. The hypothesis is the obligation of whoever builds a plan. -/
theorem Agree.initial (wire : Wire.State) (expires : Nat) (actions : List Action)
    (untracked : ∀ a ∈ actions, wire.reg.blobs a.digest = none ∧
      wire.reg.claims a.digest = none ∧ a.version < wire.reg.nextVersion) :
    Agree (State.initial wire expires actions) :=
  ⟨rfl, rfl, Nat.le_refl _, fun _ _ => untracked⟩

/-- A step of any other party keeps the agreement. -/
theorem Agree.wire (agree : Agree s) {x : Wire.Event} (ok : Wire.Allowed s.wire x) :
    Agree (apply s (.wire x)) := by
  have moved := Wire.refines ⟨x, ok, rfl⟩
  have grows : s.wire.reg.epoch ≤ (Wire.apply s.wire x).reg.epoch := by
    rcases epoch_step ok with same | bumped
    · rw [same]; exact Nat.le_refl _
    · rw [bumped]; exact Nat.le_succ _
  have fresh := agree.fresh
  have epoch := agree.epoch
  refine ⟨rfl, rfl, ?_, ?_⟩
  · show s.plan.captured ≤ (Wire.apply s.wire x).reg.epoch
    omega
  · intro planned current a ha
    have current' : s.plan.captured = (Wire.apply s.wire x).reg.epoch := current
    obtain ⟨noRow, noClaim, issued⟩ := agree.untracked planned (by omega) a ha
    show (Wire.apply s.wire x).reg.blobs a.digest = none ∧
      (Wire.apply s.wire x).reg.claims a.digest = none ∧
      a.version < (Wire.apply s.wire x).reg.nextVersion
    rcases moved with ⟨e, allowed, eq⟩ | same
    · have quiet : e.bumps = false := by
        cases loud : e.bumps with
        | false => rfl
        | true =>
          have bumped := epoch_bump loud allowed
          rw [eq] at current'
          omega
      rw [eq]
      refine ⟨?_, ?_, Nat.lt_of_lt_of_le issued (next_mono e)⟩
      · cases after : (Oci.apply s.wire.reg e).blobs a.digest with
        | none => rfl
        | some row =>
          have had := quiet_adds_no_row quiet (d := a.digest) (by rw [after]; rfl)
          rw [noRow] at had
          cases had
      · cases after : (Oci.apply s.wire.reg e).claims a.digest with
        | none => rfl
        | some wrote =>
          have had := quiet_adds_no_claim quiet (d := a.digest) (by rw [after]; rfl)
          rw [noClaim] at had
          cases had
    · rw [same]
      exact ⟨noRow, noClaim, issued⟩

/-- A step of the plan's own actors keeps the agreement. -/
theorem Agree.own (agree : Agree s) {e : Oci.Repair.Event} (ok : Allowed s (.own e)) :
    Agree (apply s (.own e)) := by
  obtain ⟨isProtocol, allowed, _, runs⟩ := ok
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp runs
  have eq : apply s (.own e) = { wire := after, plan := Oci.Repair.apply s.plan e } := by
    simp only [apply, ran]
  -- The registry columns a plan reads are as they were.
  have same : after.reg.epoch = s.wire.reg.epoch ∧ after.reg.lock = s.wire.reg.lock ∧
      after.reg.fence = s.wire.reg.fence := by
    by_cases applying : ∃ now, e = .apply now
    · obtain ⟨now, rfl⟩ := applying
      obtain ⟨_, epoch, lock, fence, _⟩ := run_statements s.plan.actions s.wire after ran
      exact ⟨epoch, lock, fence⟩
    · rw [own_stutters fun now is => applying ⟨now, is⟩] at ran
      simp only [Wire.run, Option.some.injEq] at ran
      subst ran
      exact ⟨rfl, rfl, rfl⟩
  obtain ⟨epoch, busy, captured, moved⟩ := own_cols isProtocol allowed
  rw [eq]
  refine ⟨epoch.trans (agree.epoch.trans same.1.symm), busy.trans (agree.busy.trans ?_), ?_,
    fun planned => absurd planned moved⟩
  · show (!s.wire.reg.unlocked) = !after.reg.unlocked
    unfold Oci.State.unlocked
    rw [same.2.1, same.2.2]
  · show (Oci.Repair.apply s.plan e).captured ≤ (Oci.Repair.apply s.plan e).epoch
    rw [captured, epoch]
    exact agree.fresh

/-- Every step keeps the agreement. -/
theorem Agree.step {t : State} (agree : Agree s) (step : Step s t) : Agree t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e => exact agree.own ok
  | wire x => exact agree.wire ok.1

/-- The agreement holds in every state reachable from one that satisfies
it. -/
theorem Agree.reach {t : State} (run : Star Step s t) (agree : Agree s) : Agree t :=
  Star.invariant (inv := Agree) (fun _ _ a st => a.step st) run agree

/-! ## Refinement to the plan module -/

/-- A step of another party is, for the plan, the `mutate` and `setBusy`
that `Hub.Oci.Repair` allowed for: the epoch advanced by one or stayed, and
the registry is held or not. -/
theorem follows_plan (agree : Agree s) {x : Wire.Event} (ok : Wire.Allowed s.wire x) :
    Star Oci.Repair.Step s.plan (follow (Wire.apply s.wire x) x s.plan) := by
  rcases epoch_step ok with same | bumped
  · have eq : follow (Wire.apply s.wire x) x s.plan =
        Oci.Repair.apply s.plan (.setBusy (!(Wire.apply s.wire x).reg.unlocked)) := by
      unfold follow
      rw [same, ← agree.epoch]
      rfl
    rw [eq]
    exact .single ⟨.setBusy (!(Wire.apply s.wire x).reg.unlocked), rfl, rfl⟩
  · have eq : follow (Wire.apply s.wire x) x s.plan =
        Oci.Repair.apply (Oci.Repair.apply s.plan .mutate)
          (.setBusy (!(Wire.apply s.wire x).reg.unlocked)) := by
      unfold follow
      rw [bumped, ← agree.epoch]
      rfl
    rw [eq]
    exact Star.head ⟨.mutate, rfl, rfl⟩
      (.single ⟨.setBusy (!(Wire.apply s.wire x).reg.unlocked), rfl, rfl⟩)

/-- **Every step is zero or more steps of the plan module.** -/
theorem plan_steps {t : State} (agree : Agree s) (step : Step s t) :
    Star Oci.Repair.Step s.plan t.plan := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e =>
    obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp ok.2.2.2
    have eq : apply s (.own e) = { wire := after, plan := Oci.Repair.apply s.plan e } := by
      simp only [apply, ran]
    rw [eq]
    exact .single ⟨e, ok.2.1, rfl⟩
  | wire x => exact follows_plan agree ok.1

/-- A run projects to a run of the plan module. -/
theorem plan_reaches {t : State} (run : Star Step s t) (agree : Agree s) :
    Star Oci.Repair.Step s.plan t.plan := by
  induction run with
  | refl => exact .refl _
  | tail before step ih => exact ih.trans (plan_steps (agree.reach before) step)

/-- **An executed plan accounts for every target,** in the joined machine:
each action is confirmed or dead. -/
theorem executed_accounts {wire : Wire.State} {expires : Nat} {actions : List Action}
    (untracked : ∀ a ∈ actions, wire.reg.blobs a.digest = none ∧
      wire.reg.claims a.digest = none ∧ a.version < wire.reg.nextVersion)
    {t : State} (run : Star Step (State.initial wire expires actions) t)
    (executed : t.plan.phase = .executed) :
    ∀ a ∈ t.plan.actions, a.phase = .confirmed ∨ a.phase = .dead := by
  intro a ha
  have start : Oci.Repair.Inv (State.initial wire expires actions).plan := by
    intro h
    cases h
  have inv := Oci.Repair.Inv.reach
    (plan_reaches run (Agree.initial wire expires actions untracked)) start
  have done := List.all_eq_true.mp (inv executed) a ha
  cases phase : a.phase <;> simp_all [ActionPhase.terminal]

/-! ## The epoch comparison is sufficient -/

/-- At the instant a plan may be applied, every target is untracked. -/
theorem apply_targets_untracked (agree : Agree s) {now : Nat}
    (allowed : Oci.Repair.Allowed s.plan (.apply now)) :
    ∀ a ∈ s.plan.actions, s.wire.reg.blobs a.digest = none ∧
      s.wire.reg.claims a.digest = none ∧ a.version < s.wire.reg.nextVersion := by
  simp only [Oci.Repair.Allowed, Oci.Repair.guard, Bool.and_eq_true, beq_iff_eq] at allowed
  exact agree.untracked allowed.1.1.1 allowed.2

/-- **The plan's own guard is enough.** When the plan is planned, unexpired,
the registry is not held, and the epoch is the plan's, every `repair`
statement of the applying transaction is allowed by the registry. -/
theorem apply_statements_allowed (agree : Agree s) {now : Nat}
    (allowed : Oci.Repair.Allowed s.plan (.apply now)) :
    (Wire.run s.wire (emit s (.apply now))).isSome = true :=
  statements_run s.plan.actions s.wire (apply_targets_untracked agree allowed)

/-- An apply the plan allows is allowed in the joined machine: the registry
adds no condition. -/
theorem apply_allowed (agree : Agree s) {now : Nat}
    (allowed : Oci.Repair.Allowed s.plan (.apply now)) : Allowed s (.own (.apply now)) :=
  ⟨rfl, allowed, rfl, apply_statements_allowed agree allowed⟩

/-- An applied plan has recorded the delete request of every target, and
has changed nothing else in the registry: no row, claim, object, or request
in flight. -/
theorem apply_records_requests {now : Nat} (ok : Allowed s (.own (.apply now))) :
    (∀ a ∈ s.plan.actions,
        (⟨a.placement, a.digest, a.version⟩ : Intent) ∈
          (apply s (.own (.apply now))).wire.reg.intents) ∧
      (apply s (.own (.apply now))).wire.reg.blobs = s.wire.reg.blobs ∧
      (apply s (.own (.apply now))).wire.reg.claims = s.wire.reg.claims ∧
      (apply s (.own (.apply now))).wire.reg.store = s.wire.reg.store ∧
      (apply s (.own (.apply now))).wire.flight = s.wire.flight := by
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp ok.2.2.2
  have eq : apply s (.own (.apply now)) =
      { wire := after, plan := Oci.Repair.apply s.plan (.apply now) } := by
    simp only [apply, ran]
  obtain ⟨flight, _, _, _, blobs, claims, store, _, _, recorded⟩ :=
    run_statements s.plan.actions s.wire after ran
  rw [eq]
  exact ⟨recorded, blobs, claims, store, flight⟩

/-- While a run holds the lock or a deletion holds the fence, the plan is
refused. -/
theorem locked_refuses_apply (agree : Agree s) (held : s.wire.reg.unlocked = false) (now : Nat) :
    ¬ Allowed s (.own (.apply now)) :=
  fun ok => Oci.Repair.busy_blocks_apply (by rw [agree.busy, held]; rfl) now ok.2.1

/-- **Any catalog-affecting writer voids the plan,** in the joined machine:
after a step of the registry that advances the epoch, the plan cannot be
applied at any reading. -/
theorem writer_voids_plan (agree : Agree s) {e : Oci.Event} (loud : e.bumps = true)
    (ok : Allowed s (.wire (.gc e))) (now : Nat) :
    ¬ Allowed (apply s (.wire (.gc e))) (.own (.apply now)) := by
  intro applied
  have guarded := applied.2.1
  simp only [Oci.Repair.Allowed, Oci.Repair.guard, Bool.and_eq_true, beq_iff_eq] at guarded
  have current : s.plan.captured = (Oci.apply s.wire.reg e).epoch := guarded.2
  have registry := ok.1
  simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at registry
  have bumped := epoch_bump loud registry.1
  have fresh := agree.fresh
  have epoch := agree.epoch
  omega

/-- A confirmation is recorded only on the provider's answer: the object the
action names is absent, or is no longer the upload the plan observed. -/
theorem confirm_needs_answer {i : Nat} {a : Action} (ok : Allowed s (.own (.confirm i)))
    (found : s.plan.actions[i]? = some a) :
    s.wire.reg.store a.placement a.digest ≠ some a.version := by
  have attested := ok.2.2.1
  simpa [answered, found] using attested

/-! ## Exits -/

/-- **A plan nobody applies can be ended** in the joined machine: it is
aborted in one step, and the registry is as it was. -/
theorem planned_can_abort (planned : s.plan.phase = .planned) :
    CanReach Step (fun t => t.plan.phase = .aborted ∧ t.wire = s.wire) s :=
  CanReach.after
    ⟨.own .abort,
      ⟨rfl, by simp [Oci.Repair.Allowed, Oci.Repair.guard, planned], rfl, rfl⟩, rfl⟩
    (CanReach.now ⟨rfl, rfl⟩)

/-- Every unfinished action of an applying plan can be brought to a terminal
phase, with the registry as it was. -/
theorem actions_can_settle :
    ∀ (n : Nat) (s : State), s.plan.phase = .applying → pending s.plan.actions = n →
      CanReach Step
        (fun t => t.plan.phase = .applying ∧ pending t.plan.actions = 0 ∧ t.wire = s.wire) s := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro s applying count
    by_cases done : n = 0
    · exact CanReach.now ⟨applying, count.trans done, rfl⟩
    · obtain ⟨i, a, found, live⟩ := pending_pos s.plan.actions (by omega)
      have allowed : Oci.Repair.Allowed s.plan (.giveUp i) := by
        simp [Oci.Repair.Allowed, Oci.Repair.guard, applying, Oci.Repair.actionIs, found, live]
      have eq : Oci.Repair.apply s.plan (.giveUp i) =
          { s.plan with actions := s.plan.actions.set i { a with phase := .dead } } := by
        simp only [Oci.Repair.apply, Oci.Repair.State.setAction, found]
      have next : apply s (.own (.giveUp i)) =
          { wire := s.wire, plan := Oci.Repair.apply s.plan (.giveUp i) } := rfl
      have fewer : pending (apply s (.own (.giveUp i))).plan.actions < n := by
        rw [next, eq, ← count]
        exact pending_set_lt s.plan.actions i a found live
      obtain ⟨t, reach, stillApplying, zero, same⟩ :=
        ih _ fewer (apply s (.own (.giveUp i))) (by rw [next, eq]; exact applying) rfl
      exact ⟨t, Star.head ⟨.own (.giveUp i), ⟨rfl, allowed, rfl, rfl⟩, rfl⟩ reach,
        stillApplying, zero, same⟩

/-- **An applying plan always has an exit** in the joined machine. Whatever
its workers did, whatever the provider answers, and whoever holds the
registry, some continuation executes it: each action still open is given
up, recording its object as leaked, and the plan finishes. The registry is
as it was. -/
theorem applying_can_execute (applying : s.plan.phase = .applying) :
    CanReach Step (fun t => t.plan.phase = .executed ∧ t.wire = s.wire) s := by
  obtain ⟨t, reach, stillApplying, zero, same⟩ := actions_can_settle _ s applying rfl
  refine CanReach.extend reach ?_
  have allowed : Oci.Repair.Allowed t.plan .finish := by
    simp only [Oci.Repair.Allowed, Oci.Repair.guard, stillApplying, beq_self_eq_true,
      Bool.true_and]
    exact pending_zero t.plan.actions zero
  exact CanReach.after ⟨.own .finish, ⟨rfl, allowed, rfl, rfl⟩, rfl⟩ (CanReach.now ⟨rfl, same⟩)

end Hub.Oci.Refine.Repair
