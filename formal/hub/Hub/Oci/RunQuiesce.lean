import Hub.Oci.RunQuiet

/-!
# Making a registry quiet

The deletion fence is taken only on a quiet registry: no collection run
still planned and no repair plan unfinished (`Hub.Oci.Registry.quiesced`).
This module proves that the condition can always be met, so the rule never
strands a deletion: from every reachable state whose deletion has not
committed, some continuation ends every repair plan and cancels every
planned run, and touches nothing the deletion asks about
(`Reached.can_quiesce`).

## The path

* **Repair plans.** A planned repair is abandoned and an applying one is
  executed, each by transactions of the plan's own actors that carry no
  registry statement (`Hub.Oci.Refine.Repair.quiet_abort`,
  `quiet_execute`). Such a transaction changes only that plan's row
  (`lift_quiet`), so the plans are ended one after the other
  (`repairs_can_end`).
* **Planned runs.** Each run in the list of planned runs that is still
  planned is cancelled by its `abort`, a statement nobody owns
  (`abort_one`). An `abort` writes one run's phase: the lock, the objects,
  the deletion operation's rows, and the list of planned runs are as they
  were, ended sessions stay ended, and ended repair plans stay ended. A run
  that is not planned is never planned again by an `abort`
  (`Hub.Oci.planned_origin`), so cancelling the list one by one leaves none
  planned (`plans_can_abort`).

An operator's deletion procedure is therefore: end the sessions
(`Hub.Oci.Registry.Reached.sessions_can_all_close`), make the registry
quiet (this module), take the fence, list every placement, commit
(`Hub.Oci.Registry.Reached.empty_registry_can_delete` composes them).

## Theorems

* `lift_quiet`: a statement-free run of one repair plan, in the composite,
  with everything else as it was.
* `repair_can_end`: one unfinished repair plan can be ended.
* `repairs_can_end`: every repair plan can be ended.
* `abort_one`, `abort_frame`: one planned run can be cancelled, and what
  that leaves alone.
* `plans_can_abort`: every run of a list can be cancelled.
* `Reached.can_quiesce`: the registry can be made quiet from every reachable
  state whose deletion has not committed.
-/

namespace Hub.Oci.Registry

open Hub.Oci

variable {tm : Timing} {w : World}

/-! ## Repair plans -/

/-- A world that differs from `w` only in the repair plan at position `k`,
which is `b`. -/
structure OnlyRepair (k : Nat) (b : Refine.Repair.State) (w w' : World) : Prop where
  /-- The registry is as it was. -/
  wire : w'.core.wire = w.core.wire
  /-- The sessions are as they were. -/
  sessions : w'.core.sessions = w.core.sessions
  /-- The deletion operation is as it was. -/
  purge : w'.core.purge = w.core.purge
  /-- The list of planned runs is as it was. -/
  plans : w'.plans = w.plans
  /-- There are as many repair plans as before. -/
  length : w'.core.repairs.length = w.core.repairs.length
  /-- The plan at position `k` is `b`. -/
  here : w'.core.repairs[k]? = some b
  /-- Every other plan is as it was. -/
  others : ∀ j, j ≠ k → w'.core.repairs[j]? = w.core.repairs[j]?

/-- **A statement-free run of one repair plan is a run of the composite
that changes nothing else.** -/
theorem lift_quiet {k : Nat} {a b : Refine.Repair.State} (run : Star Refine.Repair.Quiet a b) :
    ∀ w : World, w.core.repairs[k]? = some a → ∃ w', Star (Run tm) w w' ∧ OnlyRepair k b w w' := by
  induction run with
  | refl => exact fun w found => ⟨w, .refl w, rfl, rfl, rfl, rfl, rfl, found, fun _ _ => rfl⟩
  | tail _ step ih =>
    intro w found
    obtain ⟨w', reach, only⟩ := ih w found
    obtain ⟨e, ok, quiet, rfl⟩ := step
    have len : k < w'.core.repairs.length := (List.getElem?_eq_some_iff.mp only.here).1
    refine ⟨_, reach.tail ⟨.repair k e, exec_quiet_repair only.here ok quiet⟩, only.wire,
      only.sessions, only.purge, only.plans, ?_, List.getElem?_set_self len, ?_⟩
    · show (w'.core.repairs.set k _).length = _
      rw [List.length_set]
      exact only.length
    · intro j ne
      show (w'.core.repairs.set k _)[j]? = _
      rw [List.getElem?_set_ne (Ne.symm ne)]
      exact only.others j ne

/-- **One unfinished repair plan can be ended**, changing nothing else: a
planned one is abandoned, an applying one is executed with every open
action given up. -/
theorem repair_can_end {k : Nat} {a : Refine.Repair.State} (found : w.core.repairs[k]? = some a)
    (open_ : a.plan.phase.terminal = false) :
    ∃ w' b, Star (Run tm) w w' ∧ OnlyRepair k b w w' ∧ b.plan.phase.terminal = true := by
  cases phase : a.plan.phase with
  | planned =>
    obtain ⟨b, run, aborted, _⟩ := Refine.Repair.quiet_abort phase
    obtain ⟨w', reach, only⟩ := lift_quiet (tm := tm) run w found
    exact ⟨w', b, reach, only, by rw [aborted]; rfl⟩
  | applying =>
    obtain ⟨b, run, executed, _⟩ := Refine.Repair.quiet_execute phase
    obtain ⟨w', reach, only⟩ := lift_quiet (tm := tm) run w found
    exact ⟨w', b, reach, only, by rw [executed]; rfl⟩
  | executed =>
    rw [phase] at open_
    cases open_
  | aborted =>
    rw [phase] at open_
    cases open_

/-- **Every repair plan can be ended**, with the registry, the sessions,
the deletion operation, and the list of planned runs as they were. `n`
plans are already ended and `m` remain. -/
theorem repairs_can_end :
    ∀ (m n : Nat) (w : World), n + m = w.core.repairs.length →
      (∀ (j : Nat) (a : Refine.Repair.State), j < n → w.core.repairs[j]? = some a →
        a.plan.phase.terminal = true) →
      ∃ u, Star (Run tm) w u ∧ (∀ a ∈ u.core.repairs, a.plan.phase.terminal = true) ∧
        u.core.wire = w.core.wire ∧ u.core.sessions = w.core.sessions ∧
        u.core.purge = w.core.purge ∧ u.plans = w.plans
  | 0, n, w, total, ended => by
    refine ⟨w, .refl w, ?_, rfl, rfl, rfl, rfl⟩
    intro a member
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp member
    exact ended j a (by have := (List.getElem?_eq_some_iff.mp hj).1; omega) hj
  | m + 1, n, w, total, ended => by
    have inside : n < w.core.repairs.length := by omega
    have found : w.core.repairs[n]? = some w.core.repairs[n] := List.getElem?_eq_getElem inside
    cases done : (w.core.repairs[n]).plan.phase.terminal with
    | true =>
      refine repairs_can_end m (n + 1) w (by omega) fun j a lt hj => ?_
      by_cases here : j = n
      · subst here
        rw [found] at hj
        cases hj
        exact done
      · exact ended j a (by omega) hj
    | false =>
      obtain ⟨w', b, reach, only, finished⟩ := repair_can_end (tm := tm) found done
      obtain ⟨u, more, all, wire, sessions, purge, plans⟩ :=
        repairs_can_end m (n + 1) w' (by rw [only.length]; omega) fun j a lt hj => by
          by_cases here : j = n
          · subst here
            rw [only.here] at hj
            cases hj
            exact finished
          · rw [only.others j here] at hj
            exact ended j a (by omega) hj
      exact ⟨u, reach.trans more, all, wire.trans only.wire, sessions.trans only.sessions,
        purge.trans only.purge, plans.trans only.plans⟩

/-! ## Planned runs -/

/-- What cancelling a run leaves alone. -/
structure Aborted (r : Nat) (w w' : World) : Prop where
  /-- The registry took the `abort` and nothing else. -/
  reg : w'.core.wire.reg = Oci.apply w.core.wire.reg (.abort r)
  /-- The composite invariant. -/
  good : Good w'.core
  /-- The list of planned runs is as it was. -/
  plans : w'.plans = w.plans
  /-- The deletion operation's rows are as they were. -/
  purge : w'.core.purge.loc = w.core.purge.loc
  /-- Ended sessions stay ended. -/
  sessions : w.core.sessions.all closed = true → w'.core.sessions.all closed = true
  /-- Ended repair plans stay ended. -/
  repairs : (∀ a ∈ w.core.repairs, a.plan.phase.terminal = true) →
    ∀ b ∈ w'.core.repairs, b.plan.phase.terminal = true

/-- **One planned run can be cancelled**, while the registry exists, and
the transaction is the `abort` alone. -/
theorem abort_one (good : Good w.core) (live : w.core.purge.loc.phase ≠ .committed) {r : Nat}
    (planned : isPlanned w.core.wire.reg r = true) : ∃ w', Run tm w w' ∧ Aborted r w w' := by
  obtain ⟨run, hr, phase⟩ := isPlanned_iff.mp planned
  have guarded : Wire.guard w.core.wire (.gc (.abort r)) = true := by
    simp [Wire.guard, Wire.direct, Oci.guard, hr, phase]
  have ran : Wire.run w.core.wire [.gc (.abort r)] =
      some (Wire.apply w.core.wire (.gc (.abort r))) := by
    simp only [Wire.run, guarded, ite_true]
  have done := turn_watch (tm := tm) good ran
    (fun a _ => only (Frame.Upload.outside_abort _ a r)) (only (Frame.Manifest.outside_abort _ r))
    (only (Frame.Quota.outside_abort _ r))
    (only (Frame.Purge.outside_live _ live _ (by intro op h; cases h) (by intro op h; cases h)))
    (fun a _ => only (Frame.Actions.outside_abort _ a r))
  have step : exec tm w (.registry (.gc (.abort r))) = some _ :=
    congrArg (Option.map fun c =>
      ({ w with core := c, plans := Registry.planned (.gc (.abort r)) ++ w.plans } : World)) done
  exact ⟨_, ⟨_, step⟩, rfl, exec_good good step, rfl, rfl, turn_closed good done,
    turn_repairs_ended good done⟩

/-- Cancelling a run changes neither the collection lock nor any stored
object. -/
theorem abort_frame (reg : Oci.State) (r : Nat) :
    (Oci.apply reg (.abort r)).lock = reg.lock ∧ (Oci.apply reg (.abort r)).store = reg.store := by
  simp only [Oci.apply]
  split <;> exact ⟨rfl, rfl⟩

/-- **Every run of a list can be cancelled.** Afterwards no run of the list
is planned, no run that was not planned has become planned, and the lock,
the objects, the deletion operation's rows, and the list of planned runs
are as they were. -/
theorem plans_can_abort :
    ∀ (ps : List Nat) (w : World), Good w.core → w.core.purge.loc.phase ≠ .committed →
      ∃ u, Star (Run tm) w u ∧ Good u.core ∧
        (∀ r ∈ ps, isPlanned u.core.wire.reg r = false) ∧
        (∀ r, isPlanned w.core.wire.reg r = false → isPlanned u.core.wire.reg r = false) ∧
        u.plans = w.plans ∧ u.core.purge.loc = w.core.purge.loc ∧
        u.core.wire.reg.lock = w.core.wire.reg.lock ∧
        u.core.wire.reg.store = w.core.wire.reg.store ∧
        (w.core.sessions.all closed = true → u.core.sessions.all closed = true) ∧
        ((∀ a ∈ w.core.repairs, a.plan.phase.terminal = true) →
          ∀ b ∈ u.core.repairs, b.plan.phase.terminal = true)
  | [], w, good, _ =>
    ⟨w, .refl w, good, (fun _ h => by cases h), fun _ h => h, rfl, rfl, rfl, rfl, id, id⟩
  | r :: rest, w, good, live => by
    cases planned : isPlanned w.core.wire.reg r with
    | false =>
      obtain ⟨u, reach, goodU, none_, kept, plans, purge, lock, store, sessions, repairs⟩ :=
        plans_can_abort rest w good live
      refine ⟨u, reach, goodU, ?_, kept, plans, purge, lock, store, sessions, repairs⟩
      intro q hq
      rcases List.mem_cons.mp hq with rfl | later
      · exact kept _ planned
      · exact none_ q later
    | true =>
      obtain ⟨w1, step, aborted⟩ := abort_one (tm := tm) good live planned
      obtain ⟨run, hr, phase⟩ := isPlanned_iff.mp planned
      have ok : Oci.Allowed w.core.wire.reg (.abort r) := by
        simp [Oci.Allowed, Oci.guard, hr, phase]
      -- An abort plans nothing, and the run it names is no longer planned.
      have stays : ∀ q, isPlanned w.core.wire.reg q = false →
          isPlanned w1.core.wire.reg q = false := by
        intro q was
        cases now : isPlanned w1.core.wire.reg q with
        | false => rfl
        | true =>
          rw [aborted.reg] at now
          obtain ⟨run', hq, phase'⟩ := isPlanned_iff.mp now
          rcases planned_origin ok hq phase' with before | ⟨_, _, _, _, _, is⟩
          · rw [isPlanned_iff.mpr before] at was
            cases was
          · cases is
      have gone : isPlanned w1.core.wire.reg r = false := by
        rw [aborted.reg]
        simp [isPlanned, Oci.apply, hr, Map.set]
      have live1 : w1.core.purge.loc.phase ≠ .committed := by rw [aborted.purge]; exact live
      obtain ⟨u, reach, goodU, none_, kept, plans, purge, lock, store, sessions, repairs⟩ :=
        plans_can_abort rest w1 aborted.good live1
      obtain ⟨lock1, store1⟩ := abort_frame w.core.wire.reg r
      refine ⟨u, Star.head step reach, goodU, ?_, fun q was => kept q (stays q was),
        plans.trans aborted.plans, purge.trans aborted.purge, ?_, ?_,
        fun h => sessions (aborted.sessions h), fun h => repairs (aborted.repairs h)⟩
      · intro q hq
        rcases List.mem_cons.mp hq with rfl | later
        · exact kept _ gone
        · exact none_ q later
      · rw [lock, aborted.reg]
        exact lock1
      · rw [store, aborted.reg]
        exact store1

/-! ## The exit -/

variable {placements : List Nat} {limit : Nat}

/-- **A registry can always be made quiet.** From every state reachable
from the empty registry whose deletion has not committed, some continuation
ends every repair plan and cancels every planned run, so that the fence's
condition holds; the deletion operation's rows, the collection lock, and
every stored object are as they were, and sessions that had ended are
still ended. -/
theorem Reached.can_quiesce (reached : Reached tm placements limit w)
    (live : w.core.purge.loc.phase ≠ .committed) :
    ∃ u, Reached tm placements limit u ∧ Star (Run tm) w u ∧ quiesced u .fence = true ∧
      u.core.purge.loc = w.core.purge.loc ∧
      u.core.wire.reg.lock = w.core.wire.reg.lock ∧
      u.core.wire.reg.store = w.core.wire.reg.store ∧
      (w.core.sessions.all closed = true → u.core.sessions.all closed = true) := by
  obtain ⟨u1, reach1, ended1, wire1, sessions1, purge1, _⟩ :=
    repairs_can_end (tm := tm) w.core.repairs.length 0 w (by omega)
      (fun j a lt _ => absurd lt (Nat.not_lt_zero j))
  have reached1 : Reached tm placements limit u1 := Star.trans reached reach1
  have live1 : u1.core.purge.loc.phase ≠ .committed := by rw [purge1]; exact live
  obtain ⟨u2, reach2, _, none_, _, plans2, purge2, lock2, store2, sessions2, repairs2⟩ :=
    plans_can_abort (tm := tm) u1.plans u1 reached1.good live1
  refine ⟨u2, Star.trans reached1 reach2, reach1.trans reach2, ?_, ?_, ?_, ?_, ?_⟩
  · simp only [quiesced, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true']
    exact ⟨fun r hr => none_ r (plans2 ▸ hr), repairs2 ended1⟩
  · rw [purge2, purge1]
  · rw [lock2, wire1]
  · rw [store2, wire1]
  · intro ended
    exact sessions2 (by rw [sessions1]; exact ended)

end Hub.Oci.Registry
