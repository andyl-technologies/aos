import Hub.Oci.RunExitRuns
import Hub.Oci.RunFence

/-!
# Exits of the composite: an applying run and the jobs of its actions

A collection run that is `applying` holds the registry lock, and every
catalog-affecting writer is refused until it lets go. This module proves it
always can, in the composite, where the delete actions are driven by jobs
and the ledger takes part in the finalize.

## The path

1. **Every action still open is given up.** If a job owns the action, the
   job is abandoned: that transaction carries the registry's `giveUp`, and
   moves the job to a terminal phase with it. If no job was ever created for
   the action, the `giveUp` is a registry statement no mechanism owns. Both
   are outside every other footprint: another job owns another action
   (`Tied.jobs`), and nothing else reads a delete action.
2. **The run is finalized.** The finalize is the ledger's transaction too:
   it uncharges the rows the run removes. Every other mechanism observes it.

Giving an action up records its object as possibly leaked; it does not
delete anything, so the path needs no provider.

## Preconditions

* The run holds the lock. The registry refuses `giveUp` without it
  (`giveUp_needs_lock`). In a reachable state the run of every job that has
  not ended does hold it, because a job row is created only for the run that
  holds the lock (`Hub.Oci.Registry.Reached.job_run_holds_lock`), so
  `Hub.Oci.Registry.Reached.job_can_always_end` needs no such hypothesis.
* The registry exists (`phase ≠ committed` of the deletion operation). A
  deleted registry observes only late provider deletes. `fenceTake` needs
  the lock free and a fenced registry refuses `apply`, so a run cannot be
  applying when the deletion commits. The theorems over `Good` carry the
  condition as a hypothesis; the `Reached.` forms discharge it with
  `Hub.Oci.Registry.Reached.locked_not_committed` and hold from every
  reachable world.

## Theorems

* `each_watch_past`, `each_at`: the parts of a list of instances when one of
  them acts.
* `turn_job`: a transaction of one job is accepted when its statements
  commit and are outside every other footprint.
* `exec_job_of_turn`, `exec_finalize_of_turn`, `only`: small steps of the
  proofs below.
* `job_abandon`: an open action's job can be abandoned in one transaction.
* `give_up_one`: an open action of the run that holds the lock can be given
  up in one transaction, with or without a job.
* `actions_settle`: every action of the run can be brought to a terminal
  phase.
* `finalize_one`: a run with no open action can be finalized.
* `applying_run_can_complete`, `Reached.applying_run_can_complete`: the exit
  of an applying run.
* `job_can_end`, `Reached.job_can_end`: the exit of a job.
* `giveUp_needs_lock`: without the lock the registry refuses `giveUp`.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Frame (Observer)

/-! ## One instance acts, the others observe -/

/-- Instances listed after the acting one observe statements outside their
footprints. -/
theorem each_watch_past {σ : Type} {m : Machine σ} (wt : Watcher σ m) (complete : wt.Complete)
    (o : Observer m) (act : Actor σ m) {xs : List Wire.Event} {before after : Wire.State}
    (ran : Wire.run before xs = some after) :
    ∀ (as : List σ) (j k : Nat), k < j → (∀ a ∈ as, m.wire a = before) →
      (∀ a ∈ as, ∀ x ∈ xs, o.outside a x) →
      wt.each (some (k, act)) xs j as = some (as.map (o.afters xs))
  | [], _, _, _, _, _ => rfl
  | a :: rest, j, k, past, shared, out => by
    have none_ : Watcher.pick (some (k, act)) j = none := by
      have other : ¬ k = j := by omega
      simp only [Watcher.pick, other, ite_false]
    have first : wt.part (Watcher.pick (some (k, act)) j) xs a = some (o.afters xs a) := by
      rw [none_]
      exact part_watch wt complete o (by rw [shared a List.mem_cons_self]; exact ran)
        (out a List.mem_cons_self)
    have others := each_watch_past wt complete o act ran rest (j + 1) k (by omega)
      (fun c hc => shared c (List.mem_cons_of_mem _ hc))
      (fun c hc => out c (List.mem_cons_of_mem _ hc))
    simp only [Watcher.each, first, others, List.map_cons]

/-- One instance runs its own transaction and every other instance observes
its statements. -/
theorem each_at {σ : Type} {m : Machine σ} (wt : Watcher σ m) (complete : wt.Complete)
    (o : Observer m) (act : Actor σ m) {a b : σ} {xs : List Wire.Event}
    (own : act.run a = some (xs, b)) {before after : Wire.State}
    (ran : Wire.run before xs = some after) :
    ∀ (as : List σ) (j i : Nat), as[i]? = some a →
      (∀ (n : Nat) (c : σ), as[n]? = some c → n ≠ i →
        m.wire c = before ∧ ∀ x ∈ xs, o.outside c x) →
      wt.each (some (j + i, act)) xs j as = some ((as.map (o.afters xs)).set i b)
  | [], _, _, found, _ => by cases found
  | head :: rest, j, 0, found, others => by
    have eq : head = a := by simpa using found
    rw [eq]
    have first : wt.part (Watcher.pick (some (j + 0, act)) j) xs a = some b := by
      simp only [Watcher.pick, Nat.add_zero, ite_true, Watcher.part, own, List.take_length,
        List.drop_length, Watcher.all]
    have later : ∀ c ∈ rest, m.wire c = before ∧ ∀ x ∈ xs, o.outside c x := by
      intro c hc
      obtain ⟨n, hn⟩ := List.mem_iff_getElem?.mp hc
      exact others (n + 1) c (by simpa using hn) (by omega)
    have tail := each_watch_past wt complete o act ran rest (j + 1) (j + 0) (by omega)
      (fun c hc => (later c hc).1) (fun c hc => (later c hc).2)
    simp only [Watcher.each, first, tail, List.map_cons, List.set_cons_zero]
  | head :: rest, j, i + 1, found, others => by
    have none_ : Watcher.pick (some (j + (i + 1), act)) j = none := by
      have other : ¬ j + (i + 1) = j := by omega
      simp only [Watcher.pick, other, ite_false]
    have here := others 0 head rfl (by omega)
    have first : wt.part (Watcher.pick (some (j + (i + 1), act)) j) xs head =
        some (o.afters xs head) := by
      rw [none_]
      exact part_watch wt complete o (by rw [here.1]; exact ran) here.2
    have tail := each_at wt complete o act own ran rest (j + 1) i (by simpa using found)
      (fun n c hn ne => others (n + 1) c (by simpa using hn) (by omega))
    rw [show j + 1 + i = j + (i + 1) by omega] at tail
    simp only [Watcher.each, first, tail, List.map_cons, List.set_cons_succ]

variable {tm : Timing}

/-! ## A transaction of one job -/

/-- **A transaction of one job is accepted when its statements commit and
are outside every other footprint.** The job takes its own step and every
other mechanism is left as its observer leaves it. -/
theorem turn_job {c : State} (good : Good c) {k : Nat} {j : Refine.Actions.State}
    {wk : Refine.Actions.Work} {xs : List Wire.Event} {after : Wire.State}
    (found : c.jobs[k]? = some j) (ok : Refine.Actions.Allowed tm.job j (.own wk))
    (emits : Refine.Actions.emit tm.job j wk = xs) (ran : Wire.run c.wire xs = some after)
    (sessions : ∀ a ∈ c.sessions, ∀ x ∈ xs, (Frame.Upload.observer tm.upload).outside a x)
    (tags : ∀ x ∈ xs, Frame.Manifest.observer.outside c.tags x)
    (quota : ∀ x ∈ xs, Frame.Quota.observer.outside c.quota x)
    (purge : ∀ x ∈ xs, Frame.Purge.observer.outside c.purge x)
    (jobs : ∀ (n : Nat) (a : Refine.Actions.State), c.jobs[n]? = some a → n ≠ k →
      ∀ x ∈ xs, (Frame.Actions.observer tm.job).outside a x) :
    turn tm c xs { job := some (k, jobActor tm.job wk) } = some
      { wire := after
        sessions := c.sessions.map ((Frame.Upload.observer tm.upload).afters xs)
        tags := Frame.Manifest.observer.afters xs c.tags
        quota := Frame.Quota.observer.afters xs c.quota
        purge := Frame.Purge.observer.afters xs c.purge
        builds := c.builds.map (Frame.Inventory.observer.afters xs)
        repairs := c.repairs.map (Frame.Repair.observer.afters xs)
        jobs := (c.jobs.map ((Frame.Actions.observer tm.job).afters xs)).set k
          (Refine.Actions.apply tm.job j (.own wk)) } := by
  subst emits
  have own : (jobActor tm.job wk).run j =
      some (Refine.Actions.emit tm.job j wk, Refine.Actions.apply tm.job j (.own wk)) := by
    simp only [jobActor, ok, ite_true]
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
  have hj := each_at (jobWatcher tm.job) (jobWatcher_complete _) (Frame.Actions.observer tm.job)
    (jobActor tm.job wk) own ran c.jobs 0 k found
    (fun n a hn ne => ⟨(good.jobs a (List.mem_of_getElem? hn)).1, jobs n a hn ne⟩)
  rw [Nat.zero_add] at hj
  simp only [turn, ran, hs, ht, hq, hp, hb, hr, hj]

/-- An accepted turn of one job is that job's labelled transaction. -/
theorem exec_job_of_turn {w : World} {k : Nat} {j : Refine.Actions.State}
    {wk : Refine.Actions.Work} {c' : State} (found : w.core.jobs[k]? = some j)
    (done : turn tm w.core (Refine.Actions.emit tm.job j wk)
      { job := some (k, jobActor tm.job wk) } = some c') :
    exec tm w (.job k wk) = some { w with core := c' } := by
  simp only [exec, found, done, Option.map_some]

/-- An accepted turn of the ledger's finalize is the labelled finalize. -/
theorem exec_finalize_of_turn {w : World} {r : Nat} {c' : State}
    (done : turn tm w.core [.gc (.finalize r)] { ledger := some (ledgerActor (.finalize r)) } =
      some c') :
    exec tm w (.finalize r) = some { w with core := c' } := by
  simp only [exec, done, Option.map_some]

/-- A statement about every element of a one-element list. -/
theorem only {p : Wire.Event → Prop} {x : Wire.Event} (h : p x) : ∀ y ∈ [x], p y := by
  intro y hy
  rw [List.mem_singleton.mp hy]
  exact h

/-- **An open action's job can be abandoned in one transaction**, while its
run holds the lock and the registry exists. The transaction is the
registry's `giveUp` of the action, and the job is terminal after it. -/
theorem job_abandon {w : World} (good : Good w.core) (tied : Tied w)
    (live : w.core.purge.loc.phase ≠ .committed) {k : Nat} {j : Refine.Actions.State}
    (found : w.core.jobs[k]? = some j) (held : w.core.wire.reg.lock = some j.run)
    (open_ : j.job.phase.terminal = false) :
    ∃ w', Run tm w w' ∧
      w'.core.wire.reg = Oci.apply w.core.wire.reg (.giveUp j.run j.index) ∧
      w'.core.purge.loc.phase = w.core.purge.loc.phase ∧
      ∃ b, w'.core.jobs[k]? = some b ∧ b.job.phase.terminal = true := by
  obtain ⟨shared, agree⟩ := good.jobs j (List.mem_of_getElem? found)
  have held' : j.wire.reg.lock = some j.run := by rw [shared]; exact held
  have guarded : Refine.Actions.rowGuard tm.job j.job (.abandon 0) = true := by
    simp [Refine.Actions.rowGuard, open_]
  have ok : Refine.Actions.Allowed tm.job j (.own (.abandon 0)) :=
    Refine.Actions.ending_allowed agree held' guarded rfl
  have allowed := Refine.Actions.giveUp_ok agree held' open_
  have ran := Refine.Actions.run_one_ok allowed (g := .giveUp j.run j.index) rfl
  rw [shared] at ran
  have done := turn_job (tm := tm) good found ok rfl ran
    (fun a _ => only (Frame.Upload.outside_giveUp _ a _ _))
    (only (Frame.Manifest.outside_giveUp _ _ _)) (only (Frame.Quota.outside_giveUp _ _ _))
    (only (Frame.Purge.outside_live _ live _ (by intro op h; cases h) (by intro op h; cases h)))
    (fun n a hn ne => only (Frame.Actions.outside_giveUp _ a _ _ (by
      by_cases sameRun : j.run = a.run
      · by_cases sameIndex : j.index = a.index
        · exact absurd (tied.jobs n k a j hn found (by rw [sameRun, sameIndex])) ne
        · exact .inr sameIndex
      · exact .inl sameRun)))
  have step := exec_job_of_turn found done
  have len : k < (w.core.jobs.map
      ((Frame.Actions.observer tm.job).afters [.gc (.giveUp j.run j.index)])).length := by
    rw [List.length_map]
    exact (List.getElem?_eq_some_iff.mp found).1
  refine ⟨_, ⟨_, step⟩, rfl, Frame.Purge.rows _ _, _, List.getElem?_set_self len, ?_⟩
  rw [Refine.Actions.apply_statement (w := .abandon 0) rfl allowed rfl]
  show (Hub.Job.abandonRow 0 j.job).phase.terminal = true
  unfold Hub.Job.abandonRow
  rw [open_]
  rfl

/-- **An open action of the run that holds the lock can be given up in one
transaction**: by its job if it has one, and as a registry statement no
mechanism owns if it has none. -/
theorem give_up_one {w : World} (good : Good w.core) (tied : Tied w)
    (live : w.core.purge.loc.phase ≠ .committed) {r i : Nat} {run : Oci.Run} {a : Action}
    (held : w.core.wire.reg.lock = some r) (hr : w.core.wire.reg.runs r = some run)
    (hi : run.actions[i]? = some a) (open_ : a.phase.terminal = false) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg = Oci.apply w.core.wire.reg (.giveUp r i) ∧
      w'.core.purge.loc.phase = w.core.purge.loc.phase := by
  by_cases owned : ∃ (k : Nat) (j : Refine.Actions.State),
      w.core.jobs[k]? = some j ∧ j.run = r ∧ j.index = i
  · obtain ⟨k, j, found, rfl, rfl⟩ := owned
    obtain ⟨shared, agree⟩ := good.jobs j (List.mem_of_getElem? found)
    obtain ⟨run', a', hr', hi', phase⟩ := agree.action
    rw [shared, hr] at hr'
    cases hr'
    rw [hi] at hi'
    cases hi'
    have jobOpen : j.job.phase.terminal = false := by
      rw [← Refine.Actions.project_terminal, ← phase]
      exact open_
    obtain ⟨w', step, reg, phase', _⟩ := job_abandon (tm := tm) good tied live found held jobOpen
    exact ⟨w', step, reg, phase'⟩
  · have ha : w.core.wire.reg.action r i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
    have ok : Wire.Allowed w.core.wire (.gc (.giveUp r i)) := by
      simp [Wire.Allowed, Wire.guard, Wire.direct, Oci.guard, held, ha, open_]
    obtain ⟨w', done, wire, phase⟩ := exec_registry (tm := tm) good ok
      (fun s _ => Frame.Upload.outside_giveUp _ s r i) (Frame.Manifest.outside_giveUp _ r i)
      (Frame.Quota.outside_giveUp _ r i)
      (Frame.Purge.outside_live _ live _ (by intro op h; cases h) (by intro op h; cases h))
      (fun j hj => Frame.Actions.outside_giveUp _ j r i (by
        obtain ⟨n, hn⟩ := List.mem_iff_getElem?.mp hj
        by_cases sameRun : r = j.run
        · by_cases sameIndex : i = j.index
          · exact absurd ⟨n, j, hn, sameRun.symm, sameIndex.symm⟩ owned
          · exact .inr sameIndex
        · exact .inl sameRun))
    exact ⟨w', ⟨_, done⟩, by rw [wire]; rfl, phase⟩

/-! ## The run -/

/-- Every action of the run that holds the lock can be brought to a terminal
phase, in the composite. The lock stays with the run. -/
theorem actions_settle (r : Nat) :
    ∀ (n : Nat) (w : World) (run : Oci.Run), Good w.core → Tied w →
      w.core.purge.loc.phase ≠ .committed → w.core.wire.reg.lock = some r →
      w.core.wire.reg.runs r = some run → pending run.actions = n →
      CanReach (Run tm)
        (fun w' => Good w'.core ∧ w'.core.purge.loc.phase ≠ .committed ∧
          w'.core.wire.reg.lock = some r ∧
          ∃ after, w'.core.wire.reg.runs r = some after ∧ pending after.actions = 0) w := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro w run good tied live held hr count
    by_cases done : n = 0
    · exact CanReach.now ⟨good, live, held, run, hr, count.trans done⟩
    · obtain ⟨i, a, hi, open_⟩ := pending_pos run.actions (by omega)
      obtain ⟨w', ⟨l, step⟩, reg, phase⟩ := give_up_one (tm := tm) good tied live held hr hi open_
      have ha : w.core.wire.reg.action r i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
      rw [apply_giveUp ha] at reg
      have fewer : pending (run.setPhase i a .dead).actions < n := by
        rw [← count]
        exact pending_set_lt run.actions i a hi open_
      refine CanReach.after ⟨l, step⟩ ?_
      exact ih _ fewer w' (run.setPhase i a .dead) (exec_good good step) (exec_tied tied step)
        (by rw [phase]; exact live) (by rw [reg]; exact held) (by rw [reg]; simp [Map.set]) rfl

/-- **A run with no open action can be finalized**: the finalize is the
ledger's transaction, and every other mechanism observes it. -/
theorem finalize_one {w : World} (good : Good w.core)
    (live : w.core.purge.loc.phase ≠ .committed) {r : Nat} {run : Oci.Run}
    (held : w.core.wire.reg.lock = some r) (hr : w.core.wire.reg.runs r = some run)
    (settled : pending run.actions = 0) :
    ∃ w', Run tm w w' ∧ w'.core.wire.reg = Oci.apply w.core.wire.reg (.finalize r) := by
  have ok : Wire.guard w.core.wire (.gc (.finalize r)) = true := by
    simp only [Wire.guard, Wire.direct, Oci.guard, held, hr, beq_self_eq_true, Bool.true_and,
      Bool.and_true]
    exact pending_zero run.actions settled
  have ran : Wire.run w.core.wire [.gc (.finalize r)] =
      some (Wire.apply w.core.wire (.gc (.finalize r))) := by
    simp only [Wire.run, ok, ite_true]
  have okq : Wire.guard w.core.quota.wire (.gc (.finalize r)) = true := by
    rw [good.quota.1]
    exact ok
  obtain ⟨q, hq⟩ : ∃ q, ledgerWatcher.part (some (ledgerActor (.finalize r)))
      [.gc (.finalize r)] w.core.quota = some q := by
    refine ⟨{ wire := Wire.apply w.core.quota.wire (.gc (.finalize r))
              ledger := Refine.Quota.sweep w.core.quota.wire.reg w.core.quota.ledger }, ?_⟩
    simp [Watcher.part, ledgerActor, Refine.Quota.next, Refine.Quota.statements, okq,
      Watcher.all]
  have hs := each_watch (sessionWatcher tm.upload) (sessionWatcher_complete _)
    (Frame.Upload.observer tm.upload) ran w.core.sessions 0
    (fun a ha => (good.sessions a ha).1) (fun a _ => only (Frame.Upload.outside_finalize _ a r))
  have ht := part_watch tagWatcher tagWatcher_complete Frame.Manifest.observer
    (a := w.core.tags)
    (by rw [show Refine.Manifest.machine.wire w.core.tags = w.core.wire from good.tags.1]
        exact ran) (only (Frame.Manifest.outside_finalize _ r))
  have hp := part_watch purgeWatcher purgeWatcher_complete Frame.Purge.observer
    (a := w.core.purge)
    (by rw [show Refine.Purge.machine.wire w.core.purge = w.core.wire from good.purge.1]
        exact ran)
    (only (Frame.Purge.outside_live _ live _ (by intro op h; cases h) (by intro op h; cases h)))
  have hb := each_watch buildWatcher buildWatcher_complete Frame.Inventory.observer ran
    w.core.builds 0 (fun a ha => (good.builds a ha).1)
    (fun a _ x _ => Frame.Inventory.outside_all a x)
  have hrep := each_watch repairWatcher repairWatcher_complete Frame.Repair.observer ran
    w.core.repairs 0 (fun a ha => (good.repairs a ha).1)
    (fun a _ x _ => Frame.Repair.outside_all a x)
  have hj := each_watch (jobWatcher tm.job) (jobWatcher_complete _)
    (Frame.Actions.observer tm.job) ran w.core.jobs 0 (fun a ha => (good.jobs a ha).1)
    (fun a _ => only (Frame.Actions.outside_finalize _ a r))
  have done : turn tm w.core [.gc (.finalize r)]
      { ledger := some (ledgerActor (.finalize r)) } = some
        { wire := Wire.apply w.core.wire (.gc (.finalize r))
          sessions := w.core.sessions.map
            ((Frame.Upload.observer tm.upload).afters [.gc (.finalize r)])
          tags := Frame.Manifest.observer.afters [.gc (.finalize r)] w.core.tags
          quota := q
          purge := Frame.Purge.observer.afters [.gc (.finalize r)] w.core.purge
          builds := w.core.builds.map (Frame.Inventory.observer.afters [.gc (.finalize r)])
          repairs := w.core.repairs.map (Frame.Repair.observer.afters [.gc (.finalize r)])
          jobs := w.core.jobs.map
            ((Frame.Actions.observer tm.job).afters [.gc (.finalize r)]) } := by
    simp only [turn, ran, hs, ht, hq, hp, hb, hrep, hj]
  exact ⟨_, ⟨_, exec_finalize_of_turn done⟩, rfl⟩

/-- **An applying run always has an exit in the composite.** From any state
in which a run holds the lock and the registry exists, some continuation
gives up every open action, by its job where it has one, and finalizes the
run with the ledger: the run is `complete` and the lock is free. -/
theorem applying_run_can_complete {w : World} (good : Good w.core) (tied : Tied w)
    (live : w.core.purge.loc.phase ≠ .committed) {r : Nat} {run : Oci.Run}
    (held : w.core.wire.reg.lock = some r) (hr : w.core.wire.reg.runs r = some run) :
    CanReach (Run tm)
      (fun w' => w'.core.wire.reg.lock = none ∧
        ∃ after, w'.core.wire.reg.runs r = some after ∧ after.phase = .complete) w := by
  obtain ⟨u, reach, good', live', held', settled, hs, zero⟩ :=
    actions_settle (tm := tm) r _ w run good tied live held hr rfl
  refine CanReach.extend reach ?_
  obtain ⟨w', step, reg⟩ := finalize_one (tm := tm) good' live' held' hs zero
  refine CanReach.after step (CanReach.now ?_)
  rw [reg, apply_finalize hs]
  exact ⟨rfl, settled.finalized u.core.wire.reg, by simp [Map.set], rfl⟩

/-- The exit of an applying run from every reachable state of the
composite. (A deleted registry holds no lock:
`Reached.locked_not_committed`.) -/
theorem Reached.applying_run_can_complete {placements : List Nat} {limit : Nat} {w : World}
    (reached : Reached tm placements limit w)
    {r : Nat} {run : Oci.Run} (held : w.core.wire.reg.lock = some r)
    (hr : w.core.wire.reg.runs r = some run) :
    CanReach (Run tm)
      (fun w' => w'.core.wire.reg.lock = none ∧
        ∃ after, w'.core.wire.reg.runs r = some after ∧ after.phase = .complete) w :=
  Registry.applying_run_can_complete reached.good reached.tied
    (reached.locked_not_committed held) held hr

/-! ## The job -/

/-- **A job that is not terminal can end**, in the composite, while its run
holds the lock and the registry exists. -/
theorem job_can_end {w : World} (good : Good w.core) (tied : Tied w)
    (live : w.core.purge.loc.phase ≠ .committed) {k : Nat} {j : Refine.Actions.State}
    (found : w.core.jobs[k]? = some j) (held : w.core.wire.reg.lock = some j.run)
    (open_ : j.job.phase.terminal = false) :
    CanReach (Run tm) (fun w' => ∃ b, w'.core.jobs[k]? = some b ∧ b.job.phase.terminal = true)
      w := by
  obtain ⟨w', step, _, _, ended⟩ := job_abandon (tm := tm) good tied live found held open_
  exact CanReach.after step (CanReach.now ended)

/-- **Without the lock there is nothing to give up.** The registry refuses
`giveUp` of an action whose run does not hold the lock. This is why a job
row is created only for the run that holds the lock: a job of any other run
could not end (`Hub.Oci.Refine.Actions.orphan_never_ends`). -/
theorem giveUp_needs_lock {reg : Oci.State} {r i : Nat} (free : reg.lock ≠ some r) :
    ¬ Oci.Allowed reg (.giveUp r i) := by
  intro ok
  simp only [Oci.Allowed, Oci.guard, Bool.and_eq_true, beq_iff_eq] at ok
  exact free ok.1

/-- The exit of a job from every reachable state of the composite in which
its run holds the lock. -/
theorem Reached.job_can_end {placements : List Nat} {limit : Nat} {w : World}
    (reached : Reached tm placements limit w)
    {k : Nat} {j : Refine.Actions.State} (found : w.core.jobs[k]? = some j)
    (held : w.core.wire.reg.lock = some j.run) (open_ : j.job.phase.terminal = false) :
    CanReach (Run tm) (fun w' => ∃ b, w'.core.jobs[k]? = some b ∧ b.job.phase.terminal = true)
      w :=
  Registry.job_can_end reached.good reached.tied (reached.locked_not_committed held) found
    held open_

end Hub.Oci.Registry
