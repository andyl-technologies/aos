import Hub.Oci.RunTied
import Hub.Oci.RunLedger
import Hub.Oci.RunFrame

/-!
# Exits of the composite: collection runs and repair plans

`Hub.Oci.Registry.Run` is one transaction of the composite registry, run
from the empty registry. The exits of each mechanism are proved on its own
joined machine, where every other party is an arbitrary registry step. This
module lifts exits to the composite, where the other parties are the real
mechanisms and every one of them has to take part in each transaction.

## How an exit is lifted

A transaction is accepted when its statements commit on the registry and
every mechanism takes its part. For the mechanisms that do not act, taking
part is observing, and `Hub.Oci.Frame` says a mechanism observes any
statement outside its footprint. Two general facts carry every lift:

* `turn_watch`: a transaction that no mechanism owns is accepted when its
  statements commit and are outside every footprint. Each mechanism is left
  as its observer leaves it.
* `turn_quiet_repair`: a transaction of one repair plan that carries no
  statement is always accepted, and changes only that plan.

The computed observers of `Hub.Oci.Registry.Run` (`Watcher`) agree with the
observers of `Hub.Oci.Frame` because each watcher is complete
(`Watcher.Complete`): whatever the joined machine can observe, the watcher
computes.

## The deletion operation

Once the registry is deleted (the deletion operation is `committed`), the
operation observes nothing but a late provider delete. So no statement of a
collection run commits after that, and a run left `planned` at that moment
stays `planned`. The registry it belongs to no longer exists, so nothing
waits on it, but the exit below is stated with that precondition
(`live : phase ≠ committed`) and not from every reachable state.

## Theorems

* `part_watch`, `each_watch`: a complete watcher (`Hub.Oci.RunFrame`)
  computes what the observer of `Hub.Oci.Frame` gives.
* `turn_watch`, `exec_registry`: a statement outside every footprint is a
  transaction of the composite.
* `each_nil_none`, `each_nil_skip`, `each_nil_at`, `turn_quiet_repair`,
  `exec_quiet_repair`: a statement-free transaction of one plan.
* `planned_run_can_abort`, `Reached.planned_run_can_abort`: a planned
  collection run can be aborted while the registry exists.
* `Refine.Repair.quiet_abort`, `Refine.Repair.quiet_settle`,
  `Refine.Repair.quiet_execute`: the exits of a repair plan use only
  statement-free transactions.
* `lift_repair`: a statement-free run of one plan is a run of the composite.
* `repair_can_abort_run`, `repair_can_execute`: a planned repair can be
  abandoned and an applying repair can be executed, from every state of the
  composite, with the registry left as it was.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Frame (Observer)

/-! ## Complete watchers -/

/-- A mechanism with no actor observes statements outside its footprint as
its observer says. -/
theorem part_watch {σ : Type} {m : Machine σ} (wt : Watcher σ m) (complete : wt.Complete)
    (o : Observer m) {a : σ} {xs : List Wire.Event} {after : Wire.State}
    (ran : Wire.run (m.wire a) xs = some after) (out : ∀ x ∈ xs, o.outside a x) :
    wt.part none xs a = some (o.afters xs a) :=
  Watcher.all_complete wt complete xs a _ (o.follows xs a after ran out).1

/-- Instances with no actor among them observe statements outside their
footprints as their observer says. -/
theorem each_watch {σ : Type} {m : Machine σ} (wt : Watcher σ m) (complete : wt.Complete)
    (o : Observer m) {xs : List Wire.Event} {before after : Wire.State}
    (ran : Wire.run before xs = some after) :
    ∀ (as : List σ) (k : Nat), (∀ a ∈ as, m.wire a = before) →
      (∀ a ∈ as, ∀ x ∈ xs, o.outside a x) →
      wt.each none xs k as = some (as.map (o.afters xs))
  | [], _, _, _ => rfl
  | a :: rest, k, shared, out => by
    have first : wt.part (Watcher.pick none k) xs a = some (o.afters xs a) :=
      part_watch wt complete o (by rw [shared a List.mem_cons_self]; exact ran)
        (out a List.mem_cons_self)
    have others := each_watch wt complete o ran rest (k + 1)
      (fun c hc => shared c (List.mem_cons_of_mem _ hc))
      (fun c hc => out c (List.mem_cons_of_mem _ hc))
    simp only [Watcher.each, first, others, List.map_cons]

/-! ## A transaction no mechanism owns -/

variable {tm : Timing}

/-- **A transaction that no mechanism owns is accepted when its statements
commit and are outside every footprint.** Each mechanism is left as its
observer leaves it. A repair plan and an inventory build observe
everything, so they have no condition. -/
theorem turn_watch {c : State} (good : Good c) {xs : List Wire.Event} {after : Wire.State}
    (ran : Wire.run c.wire xs = some after)
    (sessions : ∀ a ∈ c.sessions, ∀ x ∈ xs, (Frame.Upload.observer tm.upload).outside a x)
    (tags : ∀ x ∈ xs, Frame.Manifest.observer.outside c.tags x)
    (quota : ∀ x ∈ xs, Frame.Quota.observer.outside c.quota x)
    (purge : ∀ x ∈ xs, Frame.Purge.observer.outside c.purge x)
    (jobs : ∀ a ∈ c.jobs, ∀ x ∈ xs, (Frame.Actions.observer tm.job).outside a x) :
    turn tm c xs {} = some
      { wire := after
        sessions := c.sessions.map ((Frame.Upload.observer tm.upload).afters xs)
        tags := Frame.Manifest.observer.afters xs c.tags
        quota := Frame.Quota.observer.afters xs c.quota
        purge := Frame.Purge.observer.afters xs c.purge
        builds := c.builds.map (Frame.Inventory.observer.afters xs)
        repairs := c.repairs.map (Frame.Repair.observer.afters xs)
        jobs := c.jobs.map ((Frame.Actions.observer tm.job).afters xs) } := by
  have hs := each_watch (sessionWatcher tm.upload) (sessionWatcher_complete _)
    (Frame.Upload.observer tm.upload) ran c.sessions 0 (fun a ha => (good.sessions a ha).1)
    sessions
  have ht := part_watch tagWatcher tagWatcher_complete Frame.Manifest.observer
    (a := c.tags) (by rw [show Refine.Manifest.machine.wire c.tags = c.wire from good.tags.1]
                      exact ran) tags
  have hq := part_watch ledgerWatcher ledgerWatcher_complete Frame.Quota.observer
    (a := c.quota) (by rw [show Refine.Quota.machine.wire c.quota = c.wire from good.quota.1]
                       exact ran) quota
  have hp := part_watch purgeWatcher purgeWatcher_complete Frame.Purge.observer
    (a := c.purge) (by rw [show Refine.Purge.machine.wire c.purge = c.wire from good.purge.1]
                       exact ran) purge
  have hb := each_watch buildWatcher buildWatcher_complete Frame.Inventory.observer ran
    c.builds 0 (fun a ha => (good.builds a ha).1)
    (fun a _ x _ => Frame.Inventory.outside_all a x)
  have hr := each_watch repairWatcher repairWatcher_complete Frame.Repair.observer ran
    c.repairs 0 (fun a ha => (good.repairs a ha).1)
    (fun a _ x _ => Frame.Repair.outside_all a x)
  have hj := each_watch (jobWatcher tm.job) (jobWatcher_complete _)
    (Frame.Actions.observer tm.job) ran c.jobs 0 (fun a ha => (good.jobs a ha).1) jobs
  simp only [turn, ran, hs, ht, hq, hp, hb, hr, hj]

/-- A single registry statement outside every footprint is a transaction of
the composite; the registry after it is the statement applied, and the
deletion operation keeps its phase. -/
theorem exec_registry {w : World} (good : Good w.core) {x : Wire.Event}
    (ok : Wire.Allowed w.core.wire x)
    (sessions : ∀ a ∈ w.core.sessions, (Frame.Upload.observer tm.upload).outside a x)
    (tags : Frame.Manifest.observer.outside w.core.tags x)
    (quota : Frame.Quota.observer.outside w.core.quota x)
    (purge : Frame.Purge.observer.outside w.core.purge x)
    (jobs : ∀ a ∈ w.core.jobs, (Frame.Actions.observer tm.job).outside a x) :
    ∃ w', exec tm w (.registry x) = some w' ∧ w'.core.wire = Wire.apply w.core.wire x ∧
      w'.core.purge.loc.phase = w.core.purge.loc.phase := by
  have guarded : Wire.guard w.core.wire x = true := ok
  have ran : Wire.run w.core.wire [x] = some (Wire.apply w.core.wire x) := by
    simp only [Wire.run, guarded, ite_true]
  have one : ∀ {p : Wire.Event → Prop}, p x → ∀ y ∈ [x], p y := by
    intro p h y hy
    rw [List.mem_singleton.mp hy]
    exact h
  have done := turn_watch (tm := tm) good ran (fun a ha => one (sessions a ha)) (one tags)
    (one quota) (one purge) (fun a ha => one (jobs a ha))
  exact ⟨_, congrArg
    (Option.map fun c => ({ w with core := c, plans := planned x ++ w.plans } : World)) done,
    rfl, Frame.Purge.rows _ _⟩

/-! ## A planned collection run -/

/-- **A planned collection run can be aborted**, in the composite, while the
registry exists: the abort is a statement outside every footprint. -/
theorem planned_run_can_abort {w : World} (good : Good w.core)
    (live : w.core.purge.loc.phase ≠ .committed) {r : Nat} {run : Oci.Run}
    (hr : w.core.wire.reg.runs r = some run) (planned : run.phase = .planned) :
    CanReach (Run tm)
      (fun w' => ∃ after, w'.core.wire.reg.runs r = some after ∧ after.phase = .aborted) w := by
  have ok : Wire.Allowed w.core.wire (.gc (.abort r)) := by
    simp [Wire.Allowed, Wire.guard, Wire.direct, Oci.guard, hr, planned]
  obtain ⟨w', done, wire, _⟩ := exec_registry (tm := tm) good ok
    (fun a _ => Frame.Upload.outside_abort _ a r) (Frame.Manifest.outside_abort _ r)
    (Frame.Quota.outside_abort _ r)
    (Frame.Purge.outside_live _ live _ (by intro op h; cases h) (by intro op h; cases h))
    (fun a _ => Frame.Actions.outside_abort _ a r)
  refine CanReach.after ⟨_, done⟩ (CanReach.now ?_)
  rw [wire]
  exact ⟨{ run with phase := .aborted }, by simp [Wire.apply, Oci.apply, hr, Map.set], rfl⟩

/-- A planned collection run can be aborted from every reachable state of
the composite in which the registry still exists. -/
theorem Reached.planned_run_can_abort {placements : List Nat} {limit : Nat} {w : World}
    (reached : Reached tm placements limit w) (live : w.core.purge.loc.phase ≠ .committed)
    {r : Nat} {run : Oci.Run} (hr : w.core.wire.reg.runs r = some run)
    (planned : run.phase = .planned) :
    CanReach (Run tm)
      (fun w' => ∃ after, w'.core.wire.reg.runs r = some after ∧ after.phase = .aborted) w :=
  Registry.planned_run_can_abort reached.good live hr planned

/-! ## A statement-free transaction of one repair plan -/

/-- With no statement and no actor, every instance stays as it is. -/
theorem each_nil_none {σ : Type} {m : Machine σ} (wt : Watcher σ m) :
    ∀ (as : List σ) (j : Nat), wt.each none [] j as = some as
  | [], _ => rfl
  | a :: rest, j => by
    have first : wt.part (Watcher.pick none j) [] a = some a := rfl
    simp only [Watcher.each, first, each_nil_none wt rest (j + 1)]

/-- With no statement, the instances after the acting one stay as they
are. -/
theorem each_nil_skip {σ : Type} {m : Machine σ} (wt : Watcher σ m) (act : Actor σ m) :
    ∀ (as : List σ) (j k : Nat), k < j → wt.each (some (k, act)) [] j as = some as
  | [], _, _, _ => rfl
  | a :: rest, j, k, before => by
    have first : wt.part (Watcher.pick (some (k, act)) j) [] a = some a := by
      have other : ¬ k = j := by omega
      simp only [Watcher.pick, other, ite_false]
      rfl
    simp only [Watcher.each, first, each_nil_skip wt act rest (j + 1) k (by omega)]

/-- With no statement, the acting instance takes its own step and the others
stay as they are. -/
theorem each_nil_at {σ : Type} {m : Machine σ} (wt : Watcher σ m) (act : Actor σ m) {a b : σ}
    (ran : act.run a = some ([], b)) :
    ∀ (as : List σ) (j i : Nat), as[i]? = some a →
      wt.each (some (j + i, act)) [] j as = some (as.set i b)
  | [], _, _, found => by cases found
  | head :: rest, j, 0, found => by
    have eq : head = a := by simpa using found
    rw [eq]
    have first : wt.part (Watcher.pick (some (j + 0, act)) j) [] a = some b := by
      simp only [Watcher.pick, Nat.add_zero, ite_true, Watcher.part, ran, List.length_nil,
        List.take_zero, List.drop_zero, Watcher.all]
    simp only [Watcher.each, first, each_nil_skip wt act rest (j + 1) (j + 0) (by omega),
      List.set_cons_zero]
  | head :: rest, j, i + 1, found => by
    have first : wt.part (Watcher.pick (some (j + (i + 1), act)) j) [] head = some head := by
      have other : ¬ j + (i + 1) = j := by omega
      simp only [Watcher.pick, other, ite_false]
      rfl
    have others := each_nil_at wt act ran rest (j + 1) i (by simpa using found)
    rw [show j + 1 + i = j + (i + 1) by omega] at others
    simp only [Watcher.each, first, others, List.set_cons_succ]

/-- **A transaction of one repair plan that carries no statement is always
accepted**, whatever every other mechanism is doing, and changes only that
plan. -/
theorem turn_quiet_repair {c : State} {k : Nat} {a : Refine.Repair.State}
    {e : Oci.Repair.Event} (found : c.repairs[k]? = some a)
    (ok : Refine.Repair.Allowed a (.own e)) (quiet : Refine.Repair.emit a e = []) :
    turn tm c [] { repair := some (k, repairActor e) } =
      some { c with repairs := c.repairs.set k (Refine.Repair.apply a (.own e)) } := by
  have ran : (repairActor e).run a = some ([], Refine.Repair.apply a (.own e)) := by
    simp only [repairActor, ok, ite_true, quiet]
  have hr := each_nil_at repairWatcher (repairActor e) ran c.repairs 0 k found
  rw [Nat.zero_add] at hr
  have hs := each_nil_none (sessionWatcher tm.upload) c.sessions 0
  have hb := each_nil_none buildWatcher c.builds 0
  have hj := each_nil_none (jobWatcher tm.job) c.jobs 0
  have ht : tagWatcher.part none [] c.tags = some c.tags := rfl
  have hq : ledgerWatcher.part none [] c.quota = some c.quota := rfl
  have hp : purgeWatcher.part none [] c.purge = some c.purge := rfl
  simp only [turn, Wire.run, hs, ht, hq, hp, hb, hr, hj]

/-- The same as a labelled transaction of the composite. -/
theorem exec_quiet_repair {w : World} {k : Nat} {a : Refine.Repair.State}
    {e : Oci.Repair.Event} (found : w.core.repairs[k]? = some a)
    (ok : Refine.Repair.Allowed a (.own e)) (quiet : Refine.Repair.emit a e = []) :
    exec tm w (.repair k e) = some
      { w with
        core :=
          { w.core with
            repairs := w.core.repairs.set k (Refine.Repair.apply a (.own e)) } } := by
  simp only [exec, found, quiet, turn_quiet_repair found ok quiet, Option.map_some]

end Hub.Oci.Registry

/-! ## The exits of a repair plan, by statement-free transactions -/

namespace Hub.Oci.Refine.Repair

open Hub.Oci

/-- One statement-free transaction of the plan's own actors. -/
def Quiet (s t : State) : Prop :=
  ∃ e, Allowed s (.own e) ∧ emit s e = [] ∧ t = apply s (.own e)

variable {s : State}

/-- A planned repair is abandoned by one statement-free transaction. -/
theorem quiet_abort (planned : s.plan.phase = .planned) :
    CanReach Quiet (fun t => t.plan.phase = .aborted ∧ t.wire = s.wire) s :=
  CanReach.after
    ⟨.abort, ⟨rfl, by simp [Oci.Repair.Allowed, Oci.Repair.guard, planned], rfl, rfl⟩, rfl, rfl⟩
    (CanReach.now ⟨rfl, rfl⟩)

/-- Every unfinished action of an applying plan can be given up by
statement-free transactions. -/
theorem quiet_settle :
    ∀ (n : Nat) (s : State), s.plan.phase = .applying → pending s.plan.actions = n →
      CanReach Quiet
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
      exact ⟨t, Star.head ⟨.giveUp i, ⟨rfl, allowed, rfl, rfl⟩, rfl, rfl⟩ reach,
        stillApplying, zero, same⟩

/-- An applying repair is executed by statement-free transactions: each open
action is given up, recording its object as leaked, and the plan finishes. -/
theorem quiet_execute (applying : s.plan.phase = .applying) :
    CanReach Quiet (fun t => t.plan.phase = .executed ∧ t.wire = s.wire) s := by
  obtain ⟨t, reach, stillApplying, zero, same⟩ := quiet_settle _ s applying rfl
  refine CanReach.extend reach ?_
  have allowed : Oci.Repair.Allowed t.plan .finish := by
    simp only [Oci.Repair.Allowed, Oci.Repair.guard, stillApplying, beq_self_eq_true,
      Bool.true_and]
    exact pending_zero t.plan.actions zero
  exact CanReach.after ⟨.finish, ⟨rfl, allowed, rfl, rfl⟩, rfl, rfl⟩ (CanReach.now ⟨rfl, same⟩)

end Hub.Oci.Refine.Repair

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing}

/-- **A statement-free run of one repair plan is a run of the composite.**
Plan `k` ends where its own run ends, and the registry is as it was. -/
theorem lift_repair {k : Nat} {a b : Refine.Repair.State}
    (run : Star Refine.Repair.Quiet a b) :
    ∀ w : World, w.core.repairs[k]? = some a →
      ∃ w', Star (Run tm) w w' ∧ w'.core.repairs[k]? = some b ∧ w'.core.wire = w.core.wire := by
  induction run with
  | refl => exact fun w found => ⟨w, .refl w, found, rfl⟩
  | tail _ step ih =>
    intro w found
    obtain ⟨w', reach, mid, wire⟩ := ih w found
    obtain ⟨e, ok, quiet, rfl⟩ := step
    have len : k < w'.core.repairs.length := (List.getElem?_eq_some_iff.mp mid).1
    exact ⟨_, reach.tail ⟨.repair k e, exec_quiet_repair mid ok quiet⟩,
      List.getElem?_set_self len, wire⟩

/-- **A planned repair can always be abandoned**, from every state of the
composite, whatever every other mechanism is doing; the registry is left as
it was. -/
theorem repair_can_abort_run {w : World} {k : Nat} {a : Refine.Repair.State}
    (found : w.core.repairs[k]? = some a) (planned : a.plan.phase = .planned) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.repairs[k]? = some b ∧ b.plan.phase = .aborted ∧
        w'.core.wire = w.core.wire) w := by
  obtain ⟨b, run, aborted, _⟩ := Refine.Repair.quiet_abort planned
  obtain ⟨w', reach, at_, wire⟩ := lift_repair (tm := tm) run w found
  exact ⟨w', reach, b, at_, aborted, wire⟩

/-- **An applying repair can always be executed**, from every state of the
composite, whatever every other mechanism is doing and whoever holds the
registry; the registry is left as it was. -/
theorem repair_can_execute {w : World} {k : Nat} {a : Refine.Repair.State}
    (found : w.core.repairs[k]? = some a) (applying : a.plan.phase = .applying) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.repairs[k]? = some b ∧ b.plan.phase = .executed ∧
        w'.core.wire = w.core.wire) w := by
  obtain ⟨b, run, executed, _⟩ := Refine.Repair.quiet_execute applying
  obtain ⟨w', reach, at_, wire⟩ := lift_repair (tm := tm) run w found
  exact ⟨w', reach, b, at_, executed, wire⟩

end Hub.Oci.Registry
