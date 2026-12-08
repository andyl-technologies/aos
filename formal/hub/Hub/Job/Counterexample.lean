import Hub.Job.Liveness

/-!
# Why the job's rules are needed

Two weaker designs and the failure each one reaches.

## A dependent released when its prerequisites are merely terminal

`LaxStep` is the protocol plus one extra step: a blocked job becomes pending
when every prerequisite is *terminal*, rather than succeeded. An operator
abandons a prerequisite to stop a piece of work; under this rule the
abandonment is read as completion and the dependent runs
(`lax_release_runs_after_abandon`). The protocol refuses the same release
with the reason `prerequisiteDead` and offers `cascade` instead
(`strict_release_refused`).

## A `running` state with no owner and no expiry

`Ownerless` is the smallest model of a job row whose claimed state records
neither who holds it nor until when: `pending`, `running`, `done`. The
database cannot tell a `running` row whose worker is busy from one whose
worker is gone (`live_and_orphaned_look_alike`). Whatever a recovery rule
does with a `running` row it sees, it does to both:

* if it never re-issues the work, a row whose worker crashed is `running`
  forever (`without_reissue_stuck`);
* if it re-issues, it also re-issues a row whose worker is alive, and two
  workers execute the job at once (`with_reissue_double`).

`ownerless_dilemma` states that every choice of the rule has one of the two
failures. The protocol escapes by recording the owner's claim number and
expiry on the row: an expired claim can be reclaimed
(`Hub.Job.claimed_can_exit`), and a reclaim fences the previous owner, alive
or not (`Hub.Job.reclaim_fences_old_owner`).

## Theorems

* `lax_release_runs_after_abandon`: counting a dead prerequisite as satisfied
  makes a dependent ready after its prerequisite was abandoned.
* `strict_release_refused`: the protocol refuses that release and allows the
  cascade.
* `Ownerless.live_and_orphaned_look_alike`: a busy row and an orphaned row
  are the same row.
* `Ownerless.orphaned_reachable`: a start followed by a crash leaves the row
  `running` with nobody executing.
* `Ownerless.without_reissue_stuck`: with no re-issue rule, that row never
  finishes.
* `Ownerless.with_reissue_double`: with a re-issue rule, two executions of
  the job run at once though no worker crashed.
* `Ownerless.ownerless_dilemma`: every ownerless design has one of the two
  failures.
-/

namespace Hub.Job

variable {ι ω ρ β : Type} [DecidableEq ι]

/-! ## Terminal is not succeeded -/

/-- The weaker test: a row is blocked and every prerequisite is terminal. -/
def laxReleasable (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Bool :=
  j.phase.isBlocked &&
    j.needs.all fun n => jobs.any fun k => decide (k.id = n) && k.phase.terminal

/-- The weaker release: a row passing the weaker test becomes pending. -/
def laxRow (jobs : List (Job ι ω ρ β)) (j : Job ι ω ρ β) : Job ι ω ρ β :=
  if laxReleasable jobs j then { j with phase := .pending } else j

/-- The protocol with the weaker release added. -/
def LaxStep (tm : Timing) (s t : State ι ω ρ β) : Prop :=
  Step tm s t ∨ ∃ id, Has s id (laxReleasable s.jobs) ∧ t = s.update id (laxRow s.jobs)

/-- Job 1 with no prerequisites and job 2 waiting on it, after an operator
abandoned job 1 at time 5. -/
def abandonedPrerequisite : State Nat Nat Nat Unit :=
  apply Timing.webhook
    (apply Timing.webhook (apply Timing.webhook State.initial (.submit 1 () []))
      (.submit 2 () [1]))
    (.abandon 1 5)

/-- **Terminal is not succeeded.** With the weaker release, job 2 becomes
pending although its only prerequisite was abandoned and never produced a
result: the dependent will run on work that was deliberately stopped. -/
theorem lax_release_runs_after_abandon :
    ∃ t : State Nat Nat Nat Unit, Star (LaxStep Timing.webhook) State.initial t ∧
      ∃ j ∈ t.jobs, j.id = 2 ∧ j.phase = .pending ∧ supplied t.jobs j = false ∧
        ∃ k ∈ t.jobs, k.id = 1 ∧ k.phase = .dead .abandoned := by
  refine ⟨abandonedPrerequisite.update 2 (laxRow abandonedPrerequisite.jobs), ?_, ?_⟩
  · exact .tail (.tail (.tail (.single (.inl ⟨.submit 1 () [], by decide, rfl⟩))
      (.inl ⟨.submit 2 () [1], by decide, rfl⟩)) (.inl ⟨.abandon 1 5, by decide, rfl⟩))
      (.inr ⟨2, by decide, rfl⟩)
  · exact ⟨⟨2, (), [1], .pending, 0, 0, none, []⟩, by decide, rfl, rfl, by decide,
      ⟨1, (), [], .dead .abandoned, 0, 0, some 5, []⟩, by decide, rfl, rfl⟩

/-- The protocol refuses to release job 2 in that state, names the dead
prerequisite as the reason, and allows the cascade that records job 2 dead. -/
theorem strict_release_refused :
    ¬ Allowed Timing.webhook abandonedPrerequisite (.release 2) ∧
      reason Timing.webhook abandonedPrerequisite (.release 2) = .prerequisiteDead ∧
      Allowed Timing.webhook abandonedPrerequisite (.cascade 2 9) := by
  decide

/-! ## A running state with no owner -/

namespace Ownerless

/-- What the row records: nothing about who is running the job or until
when. -/
inductive Phase where
  /-- Not started. -/
  | pending
  /-- Started by someone, at some time. -/
  | running
  /-- Finished. -/
  | done
  deriving DecidableEq, Repr

/-- The row, and the facts the database does not hold. -/
structure State where
  /-- The row's phase. This is all a recovery rule can read. -/
  phase : Phase
  /-- How many worker processes are executing the job right now. Not in the
  database. -/
  executing : Nat
  /-- How many times the job's effect has been started. -/
  issued : Nat
  deriving DecidableEq, Repr

/-- One step. -/
inductive Event where
  /-- A worker takes a pending job and starts executing it. -/
  | start
  /-- An executing worker finishes and records it. -/
  | finish
  /-- An executing worker's process dies. The row does not change. -/
  | crash
  /-- A recovery rule decides a running row is abandoned and starts the job
  again. -/
  | reissue
  deriving DecidableEq, Repr

/-- When a step may happen. `reissues` is the design choice: whether the
recovery rule ever re-issues a running row. It can depend on nothing else,
because the row holds nothing else. -/
def Allowed (reissues : Bool) (s : State) : Event → Prop
  | .start => s.phase = .pending
  | .finish => s.phase = .running ∧ 0 < s.executing
  | .crash => 0 < s.executing
  | .reissue => reissues = true ∧ s.phase = .running

/-- What a step does. -/
def apply (s : State) : Event → State
  | .start => { phase := .running, executing := s.executing + 1, issued := s.issued + 1 }
  | .finish => { s with phase := .done, executing := s.executing - 1 }
  | .crash => { s with executing := s.executing - 1 }
  | .reissue => { s with executing := s.executing + 1, issued := s.issued + 1 }

/-- One step under a design choice. -/
def Step (reissues : Bool) (s t : State) : Prop :=
  ∃ e, Allowed reissues s e ∧ t = apply s e

/-- A job nobody has started. -/
def initial : State := { phase := .pending, executing := 0, issued := 0 }

/-- A job whose worker is executing it. -/
def busy : State := { phase := .running, executing := 1, issued := 1 }

/-- A job whose only worker died. -/
def orphaned : State := { phase := .running, executing := 0, issued := 1 }

/-- A busy row and an orphaned row are the same row: the database holds
nothing that tells them apart. -/
theorem live_and_orphaned_look_alike : busy.phase = orphaned.phase :=
  rfl

/-- A start followed by a crash leaves the row running with nobody executing
it, whatever the design choice. -/
theorem orphaned_reachable (reissues : Bool) : Star (Step reissues) initial orphaned :=
  .tail (.single ⟨.start, rfl, rfl⟩) ⟨.crash, Nat.succ_pos 0, rfl⟩

/-- With no re-issue rule, an orphaned row never finishes: it is `running`
forever. -/
theorem without_reissue_stuck : ¬ CanReach (Step false) (fun u => u.phase = .done) orphaned := by
  rintro ⟨u, run, finished⟩
  have stuck : u.phase = .running ∧ u.executing = 0 := by
    refine Star.invariant (inv := fun v : State => v.phase = .running ∧ v.executing = 0) ?_ run
      ⟨rfl, rfl⟩
    rintro v _ ⟨isRunning, idle⟩ ⟨e, allowed, rfl⟩
    cases e with
    | start =>
      have isPending : v.phase = .pending := allowed
      rw [isRunning] at isPending
      cases isPending
    | finish =>
      have busy : 0 < v.executing := allowed.2
      omega
    | crash =>
      have busy : 0 < v.executing := allowed
      omega
    | reissue => cases allowed.1
  rw [stuck.1] at finished
  cases finished

/-- With a re-issue rule, two executions of the job run at once, and no
worker crashed: the rule cannot see that the first worker is alive. -/
theorem with_reissue_double :
    Star (Step true) initial { phase := .running, executing := 2, issued := 2 } :=
  .tail (.single ⟨.start, rfl, rfl⟩) ⟨.reissue, ⟨rfl, rfl⟩, rfl⟩

/-- **A running state with no owner has no correct recovery rule.** Whichever
way the design chooses, a reachable state is wrong: either a job that can
never finish, or a job being executed twice at once. -/
theorem ownerless_dilemma (reissues : Bool) :
    (∃ s, Star (Step reissues) initial s ∧
        ¬ CanReach (Step reissues) (fun u => u.phase = .done) s) ∨
      (∃ s, Star (Step reissues) initial s ∧ s.phase = .running ∧ 2 ≤ s.executing) := by
  cases reissues
  · exact .inl ⟨orphaned, orphaned_reachable false, without_reissue_stuck⟩
  · exact .inr ⟨_, with_reissue_double, rfl, Nat.le_refl 2⟩

end Ownerless

end Hub.Job
