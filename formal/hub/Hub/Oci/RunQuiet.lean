import Hub.Oci.RunJobs
import Hub.Oci.RunExitSession

/-!
# A fenced registry is quiet

Deleting a registry ends with its deletion operation `committed`, after
which the registry accepts no statement but a delete request that was
recorded earlier and lands late. Anything still in progress at that moment
would be in progress for ever. This module proves that nothing is: while
the deletion operation holds the fence, and after it has committed, every
upload session has ended, every collection run is `complete`, `aborted`, or
`failed`, every repair plan is `executed` or `aborted`, and every job of a
delete action has ended (`Reached.shut_ended`, `Reached.deleted_ended`).

## The rule

The fence is taken only on a quiet registry. Four conditions make it so:

* the collection lock is free. The registry's own `fenceTake` compares it,
  on the state row. With `Hub.Oci.Registry.Reached.job_run_holds_lock` this
  also means every job has ended, and with the registry invariant it means
  no run is `applying`;
* every upload session has ended and holds no claim
  (`Hub.Oci.Registry.settled`);
* no collection run is still `planned`, and every repair plan has ended
  (`Hub.Oci.Registry.quiesced`).

And nothing starts under the fence or after the commit: a `plan` needs the
registry unlocked, which a fenced registry is not, and a committed deletion
observes no `plan`; the job of an action is created only for the run that
holds the lock; a session's first statement adds a root, which the fence
refuses; and a repair is not planned while the operation is fenced or
committed (the guard of `planRepair`).

An operator who wants to delete a registry therefore first lets its
sessions end, cancels the runs that are still planned, and lets the repair
plans finish or abandons them. Each of those is always possible
(`Hub.Oci.Registry.Reached.can_quiesce`).

## Why a run that is planned must be cancelled first

Before this rule a run still `planned` when the fence was taken stayed
`planned` for ever: it could not be applied, because the fence and then the
commit advance or close the registry, and after the commit its `abort` and
`expire` are statements a deleted registry no longer observes. The row was
harmless and permanent. A record with no exit is what the rule removes.

## The runs that are planned, as a list

The registry keeps its runs in a map, which a transaction cannot scan. The
composite keeps `World.plans`, the identity of every run ever planned,
appended by the `registry` label when its statement is a `plan`. It stands
for the database's ability to select the planned runs of a registry.
`Indexed` says the list misses none: only a `plan` statement makes a run
`planned` (`planned_origin`), and no other transaction carries one.

## Inventory builds

A build is not a record that waits for an end: it is a listing under a
lease, which another replica takes over when the lease lapses, and the
deletion itself needs one under the fence. Its exit holds in every
reachable state, deleted registries included
(`Hub.Oci.Registry.Reached.build_can_seal`).

## What backs the guards

`quiesced` reads the runs table and the repair plans table in the fence
transaction. The read is backed by the state row the transaction writes:
a `plan` compares the fence on that row, and the creation of a repair plan
compares the deletion operation's phase, so neither can commit concurrently
with the fence and be missed by it.

## Theorems

* `set_planned`, `planned_origin`: only a `plan` statement makes a run
  `planned`.
* `isPlanned_iff`, `wire_planned`, `run_planned`: the same for a step of the
  registry with its requests, and for a transaction.
* `session_plans_none`, `tag_plans_none`, `purge_plans_none`,
  `repair_plans_none`, `job_plans_none`: no mechanism's own transaction
  carries a `plan`.
* `turn_wire`: the registry after a transaction is its statements applied.
* `exec_planned`: a run that is planned after a transaction was planned
  before it, or the transaction is its `plan`.
* `exec_plans`: what a transaction does to the list of planned runs.
* `exec_indexed`, `Reached.indexed`: every planned run is in the list.
* `Refine.Repair.terminal_step`, `turn_repairs_ended`: a repair plan that
  has ended stays ended.
* `quiesced_quiet`: what the fence's condition establishes.
* `exec_quiet`, `Reached.shut_quiet`: while the deletion operation is fenced
  or committed, no run is planned and every repair plan has ended.
* `Reached.shut_runs_ended`: every run is `complete`, `aborted`, or
  `failed`.
* `Reached.shut_ended`, `Reached.deleted_ended`: nothing is in progress
  under the fence or after the commit.
* `Reached.deleted_stays_ended`: and that stays true of a deleted registry
  whatever happens next.
-/

namespace Hub.Oci

/-! ## Only a plan makes a run planned -/

/-- A run found planned after one run was replaced was planned before,
unless it is the replacement. -/
theorem set_planned {runs : Map Nat Run} {r r' : Nat} {new run' : Run}
    (hr : (runs.set r' new) r = some run') (planned : run'.phase = .planned)
    (notNew : r = r' → new.phase ≠ .planned) :
    ∃ run, runs r = some run ∧ run.phase = .planned := by
  by_cases eq : r = r'
  · subst eq
    rw [Map.set_same] at hr
    cases hr
    exact absurd planned (notNew rfl)
  · rw [Map.set_other _ _ eq] at hr
    exact ⟨run', hr, planned⟩

/-- **Only a `plan` statement makes a run `planned`.** A run that is planned
after a step of the registry was planned before it, or the step is the
`plan` that created it. -/
theorem planned_origin {reg : State} {e : Event} (ok : Allowed reg e) {r : Nat} {run' : Run}
    (hr : (apply reg e).runs r = some run') (planned : run'.phase = .planned) :
    (∃ run, reg.runs r = some run ∧ run.phase = .planned) ∨
      ∃ captured candidates targets retire expires,
        e = .plan r captured candidates targets retire expires := by
  have moved : ∀ (r' : Nat) (old : Run) (actions : List Action), reg.runs r' = some old →
      (reg.runs.set r' { old with actions := actions }) r = some run' →
      ∃ run, reg.runs r = some run ∧ run.phase = .planned := by
    intro r' old actions ho hs
    by_cases eq : r = r'
    · subst eq
      rw [Map.set_same] at hs
      cases hs
      exact ⟨old, ho, planned⟩
    · rw [Map.set_other _ _ eq] at hs
      exact ⟨run', hs, planned⟩
  cases e with
  | plan r' captured candidates targets retire expires =>
    by_cases eq : r = r'
    · subst eq
      exact .inr ⟨_, _, _, _, _, rfl⟩
    · have hs : (reg.runs.set r' (Run.planned captured candidates targets retire expires)) r =
          some run' := hr
      rw [Map.set_other _ _ eq] at hs
      exact .inl ⟨run', hs, planned⟩
  | planBlocked r' =>
    have hs : (reg.runs.set r' { Run.planned reg.epoch [] [] false 0 with phase := .failed }) r =
        some run' := hr
    exact .inl (set_planned hs planned fun _ h => by cases h)
  | apply r' now =>
    obtain ⟨_, _, old, ho, _⟩ := guard_apply ok
    rw [apply_apply ho] at hr
    exact .inl (set_planned hr planned fun _ h => by cases h)
  | abort r' =>
    simp only [apply] at hr
    split at hr
    · exact .inl (set_planned hr planned fun _ h => by cases h)
    · exact .inl ⟨run', hr, planned⟩
  | expire r' now =>
    simp only [apply] at hr
    split at hr
    · exact .inl (set_planned hr planned fun _ h => by cases h)
    · exact .inl ⟨run', hr, planned⟩
  | dispatch r' i =>
    simp only [apply] at hr
    split at hr
    · next old a hact => exact .inl (moved r' old _ (State.action_eq.mp hact).1 hr)
    · exact .inl ⟨run', hr, planned⟩
  | confirm r' i =>
    simp only [apply] at hr
    split at hr
    · next old a hact => exact .inl (moved r' old _ (State.action_eq.mp hact).1 hr)
    · exact .inl ⟨run', hr, planned⟩
  | giveUp r' i =>
    simp only [apply] at hr
    split at hr
    · next old a hact => exact .inl (moved r' old _ (State.action_eq.mp hact).1 hr)
    · exact .inl ⟨run', hr, planned⟩
  | finalize r' =>
    obtain ⟨_, old, ho, _⟩ := guard_finalize ok
    rw [apply_finalize ho] at hr
    exact .inl (set_planned hr planned fun _ h => by cases h)
  | _ =>
    first
    | exact .inl ⟨run', hr, planned⟩
    | (simp only [apply] at hr; split at hr <;> exact .inl ⟨run', hr, planned⟩)

end Hub.Oci

namespace Hub.Oci.Refine.Repair

/-- **A repair plan that has ended stays ended.** No step of the plan or of
any other party of the registry moves it out of `executed` or `aborted`. -/
theorem terminal_step {s t : State} (step : Step s t) (ended : s.plan.phase.terminal = true) :
    t.plan.phase.terminal = true := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | wire x => exact ended
  | own e =>
    obtain ⟨isProtocol, allowed, _⟩ := ok
    have notPlanned : s.plan.phase ≠ .planned := by
      intro h
      rw [h] at ended
      cases ended
    have notApplying : s.plan.phase ≠ .applying := by
      intro h
      rw [h] at ended
      cases ended
    cases e <;>
      first
      | (simp [Oci.Repair.Allowed, Oci.Repair.guard, notPlanned, notApplying] at allowed; done)
      | cases isProtocol

end Hub.Oci.Refine.Repair

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {w w' : World}

/-! ## A transaction and the planned runs -/

/-- `isPlanned`, as the fact it tests. -/
theorem isPlanned_iff {reg : Oci.State} {r : Nat} :
    isPlanned reg r = true ↔ ∃ run, reg.runs r = some run ∧ run.phase = .planned := by
  unfold isPlanned
  cases reg.runs r with
  | none => simp
  | some run => simp

/-- A statement that plans run `r`. -/
def Plans (r : Nat) (x : Wire.Event) : Prop :=
  ∃ captured candidates targets retire expires,
    x = .gc (.plan r captured candidates targets retire expires)

/-- A run that is planned after a step of the registry with its requests
was planned before it, or the step is its `plan`. -/
theorem wire_planned {v : Wire.State} {x : Wire.Event} (ok : Wire.guard v x = true) {r : Nat}
    (after : isPlanned (Wire.apply v x).reg r = true) : isPlanned v.reg r = true ∨ Plans r x := by
  obtain ⟨run', hr, planned⟩ := isPlanned_iff.mp after
  cases x with
  | gc e =>
    simp only [Wire.guard, Bool.and_eq_true] at ok
    rcases planned_origin ok.1 hr planned with before | ⟨c, cs, ts, rt, ex, rfl⟩
    · exact .inl (isPlanned_iff.mpr before)
    · exact .inr ⟨c, cs, ts, rt, ex, rfl⟩
  | send d p => exact .inl after
  | lapse => exact .inl after
  | land =>
    cases flying : v.flight with
    | nil =>
      simp only [Wire.apply, flying] at after
      exact .inl after
    | cons request rest =>
      obtain ⟨p, d⟩ := request
      simp only [Wire.apply, flying] at hr
      rcases planned_origin (Wire.landing_allowed v.reg p d) hr planned with
        before | ⟨c, cs, ts, rt, ex, is⟩
      · exact .inl (isPlanned_iff.mpr before)
      · unfold Wire.landing at is
        split at is <;> cases is

/-- A run that is planned after a transaction was planned before it, or one
of the transaction's statements is its `plan`. -/
theorem run_planned {r : Nat} :
    ∀ (xs : List Wire.Event) (v v' : Wire.State), Wire.run v xs = some v' →
      isPlanned v'.reg r = true → isPlanned v.reg r = true ∨ ∃ x ∈ xs, Plans r x
  | [], v, v', ran, after => by
    cases ran
    exact .inl after
  | x :: rest, v, v', ran, after => by
    simp only [Wire.run] at ran
    split at ran
    · next ok =>
      rcases run_planned rest _ v' ran after with mid | ⟨y, hy, plans⟩
      · rcases wire_planned ok mid with before | plans
        · exact .inl before
        · exact .inr ⟨x, List.mem_cons_self, plans⟩
      · exact .inr ⟨y, List.mem_cons_of_mem _ hy, plans⟩
    · cases ran

/-- No statement of a session's own transaction is a `plan`. -/
theorem session_plans_none {r : Nat} (a : Refine.Upload.State) (e : Oci.Upload.Event)
    (now : Nat) : ∀ x ∈ Refine.Upload.statements a (.step e now), ¬ Plans r x := by
  intro x hx ⟨c, cs, ts, rt, ex, is⟩
  subst is
  have closing : ∀ t, Wire.Event.gc (.plan r c cs ts rt ex) ∉ Refine.Upload.closing a t := by
    intro t mem
    rcases mem_closing mem with ⟨_, h⟩ | h <;> cases h
  cases e with
  | finish claim at_ deduplicated =>
    cases deduplicated with
    | true => exact closing now hx
    | false => simp [Refine.Upload.statements, Refine.Upload.emit] at hx
  | cancel => exact closing now hx
  | fail at_ => exact closing now hx
  | claim at_ work =>
    simp only [Refine.Upload.statements, Refine.Upload.emit] at hx
    split at hx <;> simp at hx
  | materialize =>
    simp only [Refine.Upload.statements, Refine.Upload.emit] at hx
    split at hx <;> simp at hx
  | _ => simp [Refine.Upload.statements, Refine.Upload.emit] at hx

/-- No statement of a tag writer's transaction is a `plan`. -/
theorem tag_plans_none {r : Nat} (m : Refine.Manifest.Tables) (now : Nat)
    (e : Refine.Manifest.Write) : ∀ x ∈ Refine.Manifest.emit m now e, ¬ Plans r x := by
  intro x hx ⟨c, cs, ts, rt, ex, is⟩
  subst is
  simp only [Refine.Manifest.emit, List.mem_map, Wire.Event.gc.injEq, exists_eq_right] at hx
  cases e <;> simp only [Refine.Manifest.statements, Refine.Manifest.dropIfUnnamed] at hx <;>
    (repeat' split at hx) <;> simp at hx

/-- No statement of the deletion operation's transaction is a `plan`. -/
theorem purge_plans_none {r : Nat} (e : Refine.Purge.Own) :
    ∀ x ∈ Refine.Purge.emit e, ¬ Plans r x := by
  intro x hx ⟨c, cs, ts, rt, ex, is⟩
  subst is
  cases e <;> simp [Refine.Purge.emit] at hx

/-- No statement of a repair plan's transaction is a collection `plan`. -/
theorem repair_plans_none {r : Nat} (a : Refine.Repair.State) (e : Oci.Repair.Event) :
    ∀ x ∈ Refine.Repair.emit a e, ¬ Plans r x := by
  intro x hx ⟨c, cs, ts, rt, ex, is⟩
  subst is
  cases e <;> simp [Refine.Repair.emit, Refine.Repair.statement] at hx

/-- No statement of a job's transaction is a `plan`. -/
theorem job_plans_none {r : Nat} (a : Refine.Actions.State) (wk : Refine.Actions.Work) :
    ∀ x ∈ Refine.Actions.emit tm.job a wk, ¬ Plans r x := by
  intro x hx ⟨c, cs, ts, rt, ex, is⟩
  subst is
  cases wk <;> simp only [Refine.Actions.emit] at hx <;> (repeat' split at hx) <;> simp at hx

/-- The registry after a transaction is its statements applied. -/
theorem turn_wire {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') : Wire.run c.wire xs = some c'.wire := by
  simp only [turn] at done
  split at done
  · next wire _ _ _ _ _ _ _ hw _ _ _ _ _ _ _ =>
    cases done
    exact hw
  · cases done

/-- **A run that is planned after a transaction was planned before it, or
the transaction is the `registry` label carrying its `plan`.** -/
theorem exec_planned {l : Label} (done : exec tm w l = some w') {r : Nat}
    (after : isPlanned w'.core.wire.reg r = true) :
    isPlanned w.core.wire.reg r = true ∨ ∃ x, l = .registry x ∧ Plans r x := by
  have ofTurn : ∀ {xs : List Wire.Event} {cast : Cast tm} {c : State},
      turn tm w.core xs cast = some c → isPlanned c.wire.reg r = true →
      (∀ x ∈ xs, ¬ Plans r x) → isPlanned w.core.wire.reg r = true := by
    intro xs cast c ran planned none_
    rcases run_planned xs _ _ (turn_wire ran) planned with before | ⟨x, hx, plans⟩
    · exact before
    · exact absurd plans (none_ x hx)
  have single : ∀ {y : Wire.Event}, ¬ Plans r y → ∀ x ∈ [y], ¬ Plans r x := by
    intro y not x hx
    rw [List.mem_singleton.mp hx]
    exact not
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact .inl (ofTurn ran after (single (by rintro ⟨_, _, _, _, _, h⟩; cases h)))
  | session k e now =>
    simp only [exec] at done
    split at done
    · next a i hk hi =>
      obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl (ofTurn ran after (session_plans_none a e now))
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · next a hk =>
      obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl (ofTurn ran after (single (by rintro ⟨_, _, _, _, _, h⟩; cases h)))
    · cases done
  | tag e now =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact .inl (ofTurn ran after (tag_plans_none _ now e))
  | purge e =>
    simp only [exec] at done
    split at done
    · obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl (ofTurn ran after (purge_plans_none e))
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl (ofTurn ran after (by intro x hx; cases hx))
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done
      exact .inl after
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · next a hk =>
      obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl (ofTurn ran after (repair_plans_none a e))
    · cases done
  | enqueue r' i payload =>
    simp only [exec] at done
    split at done
    · cases done
      exact .inl after
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · next a hk =>
      obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact .inl (ofTurn ran after (job_plans_none a wk))
    · cases done
  | finalize r' =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact .inl (ofTurn ran after (single (by rintro ⟨_, _, _, _, _, h⟩; cases h)))
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    rcases run_planned [x] _ _ (turn_wire ran) after with before | ⟨y, hy, plans⟩
    · exact .inl before
    · rw [List.mem_singleton.mp hy] at plans
      exact .inr ⟨x, rfl, plans⟩

/-- The runs a transaction adds to the list of planned runs. -/
def plannedBy : Label → List Nat
  | .registry x => planned x
  | _ => []

/-- What a transaction does to the list of planned runs: a `plan` adds its
run, and nothing else changes the list. -/
theorem exec_plans {l : Label} (done : exec tm w l = some w') :
    w'.plans = plannedBy l ++ w.plans := by
  cases l <;> simp only [exec] at done <;>
    first
    | (obtain ⟨c, _, rfl⟩ := Option.map_eq_some_iff.mp done; rfl)
    | (split at done <;>
        first
        | (cases done; rfl)
        | cases done
        | (obtain ⟨c, _, rfl⟩ := Option.map_eq_some_iff.mp done; rfl))

/-- Every run that is still planned is in the list of planned runs. -/
def Indexed (w : World) : Prop :=
  ∀ r, isPlanned w.core.wire.reg r = true → r ∈ w.plans

/-- Every transaction keeps the list of planned runs complete. -/
theorem exec_indexed {l : Label} (indexed : Indexed w) (done : exec tm w l = some w') :
    Indexed w' := by
  intro r after
  rw [exec_plans done]
  rcases exec_planned done after with before | ⟨x, rfl, c, cs, ts, rt, ex, rfl⟩
  · exact List.mem_append_right _ (indexed r before)
  · exact List.mem_append_left _ List.mem_cons_self

variable {placements : List Nat} {limit : Nat}

/-- **Every run that is still planned is in the list of planned runs**, in
every state reachable from the empty registry. -/
theorem Reached.indexed (reached : Reached tm placements limit w) : Indexed w :=
  Star.invariant (inv := Indexed) (fun _ _ ix st => let ⟨_, done⟩ := st; exec_indexed ix done)
    reached (by intro r planned; cases planned)

/-! ## Repair plans that have ended -/

/-- A transaction leaves ended repair plans ended. -/
theorem turn_repairs_ended {c c' : State} {xs : List Wire.Event} {cast : Cast tm} (good : Good c)
    (done : turn tm c xs cast = some c')
    (ended : ∀ a ∈ c.repairs, a.plan.phase.terminal = true) :
    ∀ b ∈ c'.repairs, b.plan.phase.terminal = true := by
  obtain ⟨_, _, _, _, _, _, _, repairs, _⟩ := turn_step done
  exact Machine.All.invariant Refine.Repair.machine
    (good := fun a => a.plan.phase.terminal = true)
    (fun _ _ _ g st => Refine.Repair.terminal_step st g) _ _ repairs
    (fun a ha => ⟨by
      show Oci.Inv a.wire.reg
      rw [(good.repairs a ha).1]
      exact good.inv, ended a ha⟩)

/-! ## Quiet while shut -/

/-- No collection run is planned and every repair plan has ended. -/
structure Quiet (w : World) : Prop where
  /-- No run is planned. -/
  runs : ∀ r, isPlanned w.core.wire.reg r = false
  /-- Every repair plan has ended. -/
  repairs : ∀ a ∈ w.core.repairs, a.plan.phase.terminal = true

/-- What the fence's own condition establishes, given that the list of
planned runs is complete. -/
theorem quiesced_quiet (indexed : Indexed w) (calm : quiesced w .fence = true) : Quiet w := by
  simp only [quiesced, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at calm
  refine ⟨fun r => ?_, calm.2⟩
  cases planned : isPlanned w.core.wire.reg r with
  | false => rfl
  | true => exact (calm.1 r (indexed r planned)).symm ▸ planned.symm ▸ rfl

/-- **Every transaction keeps a shut registry quiet, and the fence is taken
only on a quiet one.** If the deletion operation is fenced or committed
after a transaction, then no run is planned and every repair plan has
ended. -/
theorem exec_quiet {l : Label} (good : Good w.core) (indexed : Indexed w)
    (ih : Refine.Purge.Shut w.core.purge → Quiet w) (done : exec tm w l = some w')
    (shut : Refine.Purge.Shut w'.core.purge) : Quiet w' := by
  -- A registry that was quiet stays quiet unless a run is planned or a repair is created.
  have keeps : Quiet w → (∀ r x, l = .registry x → ¬ Plans r x) →
      (∀ b ∈ w'.core.repairs, b.plan.phase.terminal = true) → Quiet w' := by
    intro quiet noPlan repairs
    refine ⟨fun r => ?_, repairs⟩
    cases after : isPlanned w'.core.wire.reg r with
    | false => rfl
    | true =>
      rcases exec_planned done after with before | ⟨x, is, plans⟩
      · rw [quiet.runs r] at before
        cases before
      · exact absurd plans (noPlan r x is)
  -- A transaction the operation only observes: it was shut before.
  have observed : ∀ {xs : List Wire.Event} {cast : Cast tm} {c : State},
      turn tm w.core xs cast = some c → cast.purge = none → Refine.Purge.Shut c.purge →
      Refine.Purge.Shut w.core.purge ∧ ∀ x ∈ xs, Refine.Purge.foreign w.core.purge x = true := by
    intro xs cast c ran none_ shutC
    obtain ⟨_, phase, out⟩ := turn_unowned ran none_
    refine ⟨?_, out⟩
    unfold Refine.Purge.Shut at shutC ⊢
    rw [← phase]
    exact shutC
  have other : ∀ {xs : List Wire.Event} {cast : Cast tm},
      (∀ r x, l = .registry x → ¬ Plans r x) → cast.purge = none →
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Quiet w' := by
    intro xs cast noPlan none_ h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    have was := (observed ran none_ shut).1
    exact keeps (ih was) noPlan (turn_repairs_ended good ran (ih was).repairs)
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    have was := (observed ran rfl shut).1
    exact keeps (ih was) (fun r x is => by cases is)
      (turn_repairs_ended good ran (ih was).repairs : ∀ b ∈ c.repairs, _)
  | session k e now =>
    simp only [exec] at done
    split at done
    · exact other (fun r x is => by cases is) rfl done
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · exact other (fun r x is => by cases is) rfl done
    · cases done
  | tag e now => exact other (fun r x is => by cases is) rfl done
  | purge e =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    next guards =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    have noPlan : ∀ r x, Label.purge e = .registry x → ¬ Plans r x := fun r x is => by cases is
    rcases Refine.Purge.acts_shut (turn_acts ran) shut with was | taken
    · exact keeps (ih was) noPlan (turn_repairs_ended good ran (ih was).repairs)
    · cases e <;> simp [Refine.Purge.emit] at taken
      have quiet := quiesced_quiet indexed (Bool.and_eq_true_iff.mp guards).2
      exact keeps quiet noPlan (turn_repairs_ended good ran quiet.repairs)
  | build k e =>
    simp only [exec] at done
    split at done
    · exact other (fun r x is => by cases is) rfl done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · next guards =>
      cases done
      -- A repair is not planned while the operation is shut.
      have open_ := (Bool.and_eq_true_iff.mp guards).2
      simp only [Registry.shut, Bool.not_eq_true', Bool.or_eq_false_iff, beq_eq_false_iff_ne]
        at open_
      rcases shut with fenced | committed
      · exact absurd fenced open_.1
      · exact absurd committed open_.2
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact other (fun r x is => by cases is) rfl done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done
      exact ⟨(ih shut).runs, (ih shut).repairs⟩
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact other (fun r x is => by cases is) rfl done
    · cases done
  | finalize r => exact other (fun r x is => by cases is) rfl done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    obtain ⟨was, out⟩ := observed ran rfl shut
    refine keeps (ih was) ?_ (turn_repairs_ended good ran (ih was).repairs)
    -- A `plan` is refused under the fence, and a deleted registry does not observe one.
    rintro r y is ⟨cap, cs, ts, rt, ex, rfl⟩
    cases is
    have foreign := out _ List.mem_cons_self
    rcases was with fenced | committed
    · have ran' := turn_wire ran
      simp only [Wire.run] at ran'
      split at ran'
      · next ok =>
        simp only [Wire.guard, Oci.guard, Bool.and_eq_true, State.unlocked_iff] at ok
        have unfenced := ok.1.1.1.1.2
        have held := (Refine.Purge.registry_fence good.purge.2).mpr fenced
        rw [good.purge.1, unfenced] at held
        cases held
      · cases ran'
    · simp [Refine.Purge.foreign, committed] at foreign

/-- **While the deletion operation holds the fence or has committed, no
collection run is planned and every repair plan has ended**, in every state
reachable from the empty registry. -/
theorem Reached.shut_quiet (reached : Reached tm placements limit w) :
    Refine.Purge.Shut w.core.purge → Quiet w := by
  induction reached with
  | refl =>
    intro shut
    rcases shut with h | h <;> cases h
  | tail prev step ih =>
    obtain ⟨l, done⟩ := step
    exact exec_quiet (Reached.good prev) (Reached.indexed prev) ih done

/-- A run of a shut registry is `complete`, `aborted`, or `failed`: it is
not planned, and it is not applying because the lock is free. -/
theorem Reached.shut_runs_ended (reached : Reached tm placements limit w)
    (shut : Refine.Purge.Shut w.core.purge) {r : Nat} {run : Oci.Run}
    (hr : w.core.wire.reg.runs r = some run) :
    run.phase = .complete ∨ run.phase = .aborted ∨ run.phase = .failed := by
  have notPlanned : run.phase ≠ .planned := by
    intro planned
    have is := isPlanned_iff.mpr ⟨run, hr, planned⟩
    rw [(reached.shut_quiet shut).runs r] at is
    cases is
  have notApplying : run.phase ≠ .applying := by
    intro applying
    have held := reached.good.inv.lock.applying r run hr applying
    rw [reached.shut_lock shut] at held
    cases held
  cases phase : run.phase with
  | planned => exact absurd phase notPlanned
  | applying => exact absurd phase notApplying
  | complete => exact .inl rfl
  | aborted => exact .inr (.inl rfl)
  | failed => exact .inr (.inr rfl)

/-- Nothing is in progress: every session has ended and holds no claim,
every collection run has ended, every repair plan has ended, and every job
has ended. -/
structure Ended (w : World) : Prop where
  /-- Every upload session has ended and holds no claim. -/
  sessions : ∀ a ∈ w.core.sessions, a.up.phase.terminal = true ∧ a.owns = false
  /-- Every collection run is `complete`, `aborted`, or `failed`. -/
  runs : ∀ r run, w.core.wire.reg.runs r = some run →
    run.phase = .complete ∨ run.phase = .aborted ∨ run.phase = .failed
  /-- Every repair plan is `executed` or `aborted`. -/
  repairs : ∀ a ∈ w.core.repairs, a.plan.phase.terminal = true
  /-- Every job of a delete action has succeeded or is dead. -/
  jobs : ∀ j ∈ w.core.jobs, j.job.phase.terminal = true
  /-- The collection lock is free. -/
  lock : w.core.wire.reg.lock = none

/-- **Nothing is in progress while the deletion operation holds the fence or
has committed**, in every state reachable from the empty registry. -/
theorem Reached.shut_ended (reached : Reached tm placements limit w)
    (shut : Refine.Purge.Shut w.core.purge) : Ended w where
  sessions := closed_iff.mp (reached.shut shut).1
  runs := fun _ _ hr => reached.shut_runs_ended shut hr
  repairs := (reached.shut_quiet shut).repairs
  jobs := reached.unlocked_jobs_ended (reached.shut_lock shut)
  lock := reached.shut_lock shut

/-- **After a committed deletion nothing is left in progress.** No session,
collection run, repair plan, or job of a deleted registry is waiting for
anything. -/
theorem Reached.deleted_ended (reached : Reached tm placements limit w)
    (deleted : w.core.purge.loc.phase = .committed) : Ended w :=
  reached.shut_ended (.inr deleted)

/-- **A deleted registry stays that way**: whatever any party does after the
commit, nothing is in progress in any later state. -/
theorem Reached.deleted_stays_ended (reached : Reached tm placements limit w)
    (deleted : w.core.purge.loc.phase = .committed) (run : Star (Run tm) w w') : Ended w' :=
  Reached.deleted_ended (Star.trans reached run) (reached.deleted_stays_empty deleted run).1

end Hub.Oci.Registry
