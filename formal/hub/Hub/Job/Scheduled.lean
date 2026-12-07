import Hub.Job.Timed

/-!
# Blocked jobs under a fair scheduler

`Hub.Job.Timed` proves that a job which has started finishes on every fair
run. A job submitted with prerequisites starts *blocked*, and leaves that
phase only when the scheduler acts: it releases the job once every
prerequisite has succeeded, or records it dead once one prerequisite is dead.
This module carries the eventual exit through the blocked phase.

## The fairness assumption

`Schedules` is the scheduler's action on one job: a release or a cascade.
The exit assumes it is weakly fair. That is an assumption about the
scheduler's loop only: it must look at every blocked job again and again. It
need not be fast, and it may run in several replicas at once, because both
steps compare and swap the job's own phase.

## The argument

Two facts make the scheduler's action stay enabled once it is enabled.

* A blocked job stays blocked, with the same prerequisites, until the
  scheduler or an operator moves it (`waiting_step`): no worker step applies
  to it and it cannot be pruned.
* A finished prerequisite of a blocked job stays exactly as it is
  (`done_step`): a terminal row never changes, and it cannot be pruned while
  the blocked job lists it.

So the prerequisites of a blocked job, each of which eventually finishes,
are eventually all finished at once (`gathered`). From then on every
prerequisite is succeeded or dead, so a release or a cascade is allowed
(`schedulable`), and it stays allowed until one is taken.

`blocked_starts_eventually` is stated for one job, given that each of its
prerequisites eventually finishes. A prerequisite is itself a job: if it has
started, `Hub.Job.Timed.finishes_eventually` discharges the hypothesis for
it; if it is blocked, `blocked_finishes_eventually` does, given the same for
its own prerequisites. The dependency graph is acyclic because a job's
prerequisites must exist when it is submitted, so the chain of obligations
ends at jobs without prerequisites.

## What an implementer must do

Run the scheduler's pass over blocked jobs on a timer. Do not skip a job
because an earlier pass found it not ready. Do not prune a terminal job that
another job lists as a prerequisite (the foreign key refuses it).

## Theorems

* `find_of_mem`: in a table with unique identities, a row is the row found
  for its identity.
* `waiting_step`: a blocked job stays blocked with the same prerequisites, or
  has started.
* `done_step`: a finished prerequisite of a blocked job is still there and
  still finished after any step.
* `schedulable`: a blocked job whose prerequisites have all finished can be
  released or cascaded.
* `gathered`: on a run where each prerequisite eventually finishes, a blocked
  job starts or reaches a position where all of them have finished at once.
* `blocked_starts_eventually`: on such a run with a fair scheduler, the
  blocked job starts.
* `blocked_finishes_eventually`: with fair workers as well, it reaches a
  terminal phase.
-/

namespace Hub.Job.Timed

open Hub.Clock Hub.Fair

variable {ι ω ρ β : Type} [DecidableEq ι] {tm : Timing}

/-! ## Blocked jobs and finished prerequisites -/

/-- The job is blocked, with these prerequisites, in a well-formed table. -/
def Waiting (tm : Timing) (id : ι) (needs : List ι) (s : Sys ι ω ρ β) : Prop :=
  Inv tm s.table ∧ ∃ j, s.table.find id = some j ∧ j.phase = .blocked ∧ j.needs = needs

/-- The job `k` has a terminal row in the table. -/
def Done (k : ι) (s : Sys ι ω ρ β) : Prop :=
  ∃ row ∈ s.table.jobs, row.id = k ∧ row.phase.terminal = true

/-- In a table with unique identities, a row is the row found for its
identity. -/
theorem find_of_mem {s : State ι ω ρ β} (inv : Inv tm s) {row : Job ι ω ρ β}
    (member : row ∈ s.jobs) : s.find row.id = some row := by
  cases found : s.find row.id with
  | some other =>
    have ⟨mine, same⟩ := find_mem found
    rw [unique_row inv.ids_unique mine member same]
  | none =>
    unfold State.find at found
    have := List.find?_eq_none.mp found row member
    simp at this

/-- A step of the timed system is a step of the job table or leaves the table
as it was. -/
private theorem table_step [DecidableEq ω] {s t : Sys ι ω ρ β} (step : Step tm s t) :
    Job.Step tm s.table t.table ∨ t.table = s.table := by
  cases step with
  | inl acted =>
    obtain ⟨e, allowed, _, rfl⟩ := acted
    exact .inl ⟨e, allowed, rfl⟩
  | inr passed =>
    obtain ⟨_, rfl⟩ := passed
    exact .inr rfl

/-- A blocked job stays blocked with the same prerequisites through any step,
or the step started it: released it, or recorded it dead. -/
theorem waiting_step [DecidableEq ω] (valid : tm.Valid) {id : ι} {needs : List ι}
    {s t : Sys ι ω ρ β} (waiting : Waiting tm id needs s) (step : Step tm s t) :
    Working tm id t ∨ Waiting tm id needs t := by
  obtain ⟨inv, j, found, phase, listed⟩ := waiting
  cases table_step step with
  | inr same => exact .inr ⟨same ▸ inv, j, same ▸ found, phase, listed⟩
  | inl moved =>
    have inv' := inv.step valid moved
    have live : j.phase.terminal = false := by rw [phase]; rfl
    rcases step_cases valid moved with ⟨other, f, lawful, eq⟩ | ⟨other, payload, needs', _, eq⟩ |
      ⟨other, now, _, eq⟩ | eq
    · have found' : t.table.find id = some (touch other f j) := by
        rw [eq]; exact find_update lawful.id found
      cases blocked : (touch other f j).phase.isBlocked with
      | false => exact .inl ⟨inv', _, found', blocked⟩
      | true =>
        refine .inr ⟨inv', _, found', ?_, ((touch_lawful lawful other).needs j).trans listed⟩
        cases still : (touch other f j).phase <;> simp [still, Phase.isBlocked] at blocked
        rfl
    · exact .inr ⟨inv', j, by rw [eq]; exact find_submit found other payload needs', phase, listed⟩
    · exact .inr ⟨inv', j, by rw [eq]; exact find_prune found live other now, phase, listed⟩
    · exact .inr ⟨inv', j, by rw [eq]; exact found, phase, listed⟩

/-- A finished prerequisite of a blocked job is still in the table and still
finished after any step: a terminal row never changes, and the row that lists
it protects it from pruning. -/
theorem done_step [DecidableEq ω] (valid : tm.Valid) {id k : ι} {needs : List ι}
    {s t : Sys ι ω ρ β} (waiting : Waiting tm id needs s) (listed : k ∈ needs)
    (done : Done k s) (step : Step tm s t) : Done k t := by
  obtain ⟨_, j, found, _, needsEq⟩ := waiting
  obtain ⟨row, member, same, terminal⟩ := done
  cases table_step step with
  | inr unchanged => exact ⟨row, unchanged ▸ member, same, terminal⟩
  | inl moved =>
    rcases step_cases valid moved with ⟨other, f, lawful, eq⟩ | ⟨other, payload, needs', _, eq⟩ |
      ⟨other, now, allowed, eq⟩ | eq
    · refine ⟨row, ?_, same, terminal⟩
      rw [eq]
      exact (touch_lawful lawful other).settled row terminal ▸ List.mem_map_of_mem member
    · exact ⟨row, by rw [eq]; exact List.mem_append_left _ member, same, terminal⟩
    · refine ⟨row, ?_, same, terminal⟩
      have apart : row.id ≠ other := by
        intro pruned
        refine referenced_false allowed.2 j (find_mem found).1 ?_
        rw [needsEq, ← pruned, same]
        exact listed
      rw [eq]
      simp only [apply, List.mem_filter]
      exact ⟨member, by simp [apart]⟩
    · exact ⟨row, by rw [eq]; exact member, same, terminal⟩

/-! ## The scheduler -/

/-- A scheduler step on the job: a release or a cascade. -/
def schedules (id : ι) : Event ι ω ρ β → Prop
  | .release job => job = id
  | .cascade job _ => job = id
  | _ => False

/-- The scheduler releases or cascades the job. -/
def Schedules (tm : Timing) (id : ι) (s t : Sys ι ω ρ β) : Prop :=
  ∃ e, schedules id e ∧ Allowed tm s.table e ∧ Timely s.clocks e ∧
    t = ⟨apply tm s.table e, s.clocks⟩

/-- A blocked job whose prerequisites have all finished can be released, when
they all succeeded, or cascaded, when one is dead. -/
theorem schedulable [Inhabited ω] {id : ι} {needs : List ι} {s : Sys ι ω ρ β}
    (waiting : Waiting tm id needs s) (finished : ∀ k ∈ needs, Done k s) :
    Enabled (Schedules tm id) s := by
  obtain ⟨_, j, found, phase, listed⟩ := waiting
  cases ready : supplied s.table.jobs j with
  | true =>
    exact ⟨_, .release id, rfl,
      guard_found found (by simp [releasable, phase, Phase.isBlocked, ready]), trivial, rfl⟩
  | false =>
    -- Some prerequisite has no succeeded row; its finished row is dead.
    simp only [supplied, List.all_eq_false] at ready
    obtain ⟨k, need, unsupplied⟩ := ready
    obtain ⟨row, member, same, terminal⟩ := finished k (listed ▸ need)
    have dead : row.phase.isDead = true := by
      cases final : row.phase with
      | dead reason => rfl
      | succeeded result =>
        refine absurd ?_ unsupplied
        simp only [List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨row, member, same, by rw [final]; rfl⟩
      | blocked => simp [final, Phase.terminal] at terminal
      | pending => simp [final, Phase.terminal] at terminal
      | claimed owner expires => simp [final, Phase.terminal] at terminal
      | retry after => simp [final, Phase.terminal] at terminal
    have doom : doomed s.table.jobs j = true := by
      simp only [doomed, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨k, need, row, member, same, dead⟩
    exact ⟨_, .cascade id (s.clocks default), rfl,
      guard_found found (by simp [cascadable, phase, Phase.isBlocked, doom]), ⟨default, rfl⟩,
      rfl⟩

/-- A scheduler step on a blocked job starts it. -/
private theorem scheduled_starts (valid : tm.Valid) {id : ι} {needs : List ι}
    {s t : Sys ι ω ρ β} (waiting : Waiting tm id needs s) (taken : Schedules tm id s t) :
    Working tm id t := by
  obtain ⟨inv, j, found, phase, _⟩ := waiting
  obtain ⟨e, isScheduling, allowed, _, rfl⟩ := taken
  have inv' : Inv tm (apply tm s.table e) := inv.step valid ⟨e, allowed, rfl⟩
  have mine := (find_mem found).2
  cases e with
  | release other =>
    cases (isScheduling : other = id)
    have guard := found_guard inv found allowed
    refine ⟨inv', releaseRow s.table.jobs j, ?_, by simp [releaseRow, guard, Phase.isBlocked]⟩
    show (s.table.update id (releaseRow s.table.jobs)).find id = _
    rw [find_update (releaseRow_lawful (tm := tm) s.table.jobs).id found]
    simp [touch, mine]
  | cascade other now =>
    cases (isScheduling : other = id)
    have guard := found_guard inv found allowed
    refine ⟨inv', cascadeRow s.table.jobs now j, ?_,
      by simp [cascadeRow, guard, Phase.isBlocked]⟩
    show (s.table.update id (cascadeRow s.table.jobs now)).find id = _
    rw [find_update (cascadeRow_lawful (tm := tm) s.table.jobs now).id found]
    simp [touch, mine]
  | submit other payload needs' => exact False.elim isScheduling
  | claim other worker now => exact False.elim isScheduling
  | heartbeat other claim now => exact False.elim isScheduling
  | complete other claim result now => exact False.elim isScheduling
  | fail other claim now => exact False.elim isScheduling
  | lapse other now => exact False.elim isScheduling
  | abandon other now => exact False.elim isScheduling
  | prune other now => exact False.elim isScheduling
  | crash worker => exact False.elim isScheduling

/-! ## The eventual start -/

/-- From a position where the job is blocked and some prerequisites have
finished, every later position still has both, unless the job started on the
way. -/
private theorem carried [DecidableEq ω] (valid : tm.Valid) {id : ι} {needs : List ι}
    (r : Run (Step (ι := ι) (ω := ω) (ρ := ρ) (β := β) tm)) (some_ : List ι)
    (within : ∀ k ∈ some_, k ∈ needs) {n : Nat} (waiting : Waiting tm id needs (r.state n))
    (finished : ∀ k ∈ some_, Done k (r.state n)) :
    ∀ d, Eventually r (Working tm id) n ∨
      (Waiting tm id needs (r.state (n + d)) ∧ ∀ k ∈ some_, Done k (r.state (n + d)))
  | 0 => .inr ⟨waiting, finished⟩
  | d + 1 => by
    cases carried valid r some_ within waiting finished d with
    | inl started => exact .inl started
    | inr still =>
      have position : n + (d + 1) = n + d + 1 := rfl
      rw [position]
      cases r.next (n + d) with
      | inr same => rw [same]; exact .inr still
      | inl moved =>
        cases waiting_step valid still.1 moved with
        | inl started => exact .inl ⟨n + d + 1, by omega, started⟩
        | inr blocked =>
          exact .inr ⟨blocked, fun k member =>
            done_step valid still.1 (within k member) (still.2 k member) moved⟩

/-- On a run where each prerequisite eventually finishes, a blocked job
starts, or reaches a position at which every prerequisite has finished. -/
theorem gathered [DecidableEq ω] (valid : tm.Valid) {id : ι} {needs : List ι}
    (r : Run (Step (ι := ι) (ω := ω) (ρ := ρ) (β := β) tm))
    (prerequisites : ∀ k ∈ needs, ∀ m, Eventually r (Settled k) m) :
    ∀ (some_ : List ι), (∀ k ∈ some_, k ∈ needs) → ∀ n, Waiting tm id needs (r.state n) →
      Eventually r (Working tm id) n ∨
        ∃ m, n ≤ m ∧ Waiting tm id needs (r.state m) ∧ ∀ k ∈ some_, Done k (r.state m)
  | [], _, n, waiting => .inr ⟨n, Nat.le_refl n, waiting, fun _ member => by cases member⟩
  | k :: rest, within, n, waiting => by
    have restWithin : ∀ x ∈ rest, x ∈ needs := fun x member =>
      within x (List.mem_cons_of_mem k member)
    cases gathered valid r prerequisites rest restWithin n waiting with
    | inl started => exact .inl started
    | inr sofar =>
      obtain ⟨m, le, blocked, finished⟩ := sofar
      -- Wait for `k` to finish, carrying the others along.
      obtain ⟨m', le', settled⟩ := prerequisites k (within k List.mem_cons_self) m
      have at_ := carried valid r rest restWithin blocked finished (m' - m)
      rw [Nat.add_sub_cancel' le'] at at_
      cases at_ with
      | inl started => exact .inl (Eventually.later le started)
      | inr both =>
        refine .inr ⟨m', Nat.le_trans le le', both.1, fun x member => ?_⟩
        cases member with
        | tail _ inRest => exact both.2 x inRest
        | head =>
          obtain ⟨inv, j, found, _, listed⟩ := both.1
          obtain ⟨row, member', same⟩ :=
            inv.needs_exist j (find_mem found).1 k (listed ▸ within k List.mem_cons_self)
          exact ⟨row, member', same, settled row (same ▸ find_of_mem inv member')⟩

/-- **A blocked job starts.** On every run on which the scheduler's action on
the job is weakly fair and each of the job's prerequisites eventually
finishes, a blocked job leaves the blocked phase: it is released, or recorded
dead because a prerequisite is dead or an operator abandoned it. -/
theorem blocked_starts_eventually [DecidableEq ω] [Inhabited ω] (valid : tm.Valid) (id : ι)
    {needs : List ι} (r : Run (Step (ι := ι) (ω := ω) (ρ := ρ) (β := β) tm))
    (scheduler : WeaklyFair r (Schedules tm id))
    (prerequisites : ∀ k ∈ needs, ∀ m, Eventually r (Settled k) m) (n : Nat)
    (waiting : Waiting tm id needs (r.state n)) : Eventually r (Working tm id) n := by
  cases gathered valid r prerequisites needs (fun _ member => member) n waiting with
  | inl started => exact started
  | inr ready =>
    obtain ⟨m, le, blocked, finished⟩ := ready
    apply Classical.byContradiction
    intro never
    -- The scheduler's action stays enabled from `m` on, so fairness takes it.
    have stays : ∀ d, Waiting tm id needs (r.state (m + d)) ∧
        ∀ k ∈ needs, Done k (r.state (m + d)) := by
      intro d
      cases carried valid r needs (fun _ member => member) blocked finished d with
      | inl started => exact absurd (Eventually.later le started) never
      | inr both => exact both
    obtain ⟨p, later, turn⟩ := scheduler m
    have here := stays (p - m)
    rw [Nat.add_sub_cancel' later] at here
    cases turn with
    | inl disabled => exact disabled (schedulable here.1 here.2)
    | inr taken =>
      exact never ⟨p + 1, by omega, scheduled_starts valid here.1 taken⟩

/-- **A blocked job finishes.** With a fair scheduler, a worker that keeps
claiming, claims that keep being resolved, time that keeps passing, and
prerequisites that each eventually finish, a blocked job reaches a terminal
phase. -/
theorem blocked_finishes_eventually [DecidableEq ω] [Inhabited ω] (valid : tm.Valid) (id : ι)
    (worker : ω) {needs : List ι} (r : Run (Step (ι := ι) (ω := ω) (ρ := ρ) (β := β) tm))
    (time : WeaklyFair r Passes) (claims : WeaklyFair r (Claims tm id worker))
    (resolved : WeaklyFair r (Resolves tm id)) (scheduler : WeaklyFair r (Schedules tm id))
    (prerequisites : ∀ k ∈ needs, ∀ m, Eventually r (Settled k) m) (n : Nat)
    (waiting : Waiting tm id needs (r.state n)) : Eventually r (Settled id) n := by
  obtain ⟨m, le, working⟩ := blocked_starts_eventually valid id r scheduler prerequisites n waiting
  exact Eventually.later le (finishes_eventually valid id worker r time claims resolved m working)

end Hub.Job.Timed
