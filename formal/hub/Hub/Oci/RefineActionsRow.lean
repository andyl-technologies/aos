import Hub.Oci.Wire
import Hub.Oci.Action

/-!
# A placement action's job row, and what a registry step does to an action

`Hub.Oci.Gc` moves a placement action `waiting → sent → confirmed | dead`
with three steps: `dispatch`, `confirm`, and `giveUp`. `Hub.Oci.Actions` says
the action is a `Hub.Job` row, claimed under a lease with a claim number,
retried, and dead after a bounded number of attempts. `Hub.Oci.RefineActions`
joins the two. This module holds the two halves the join is built from: the
job row with its steps and its projection to an action phase, and the effect
of one registry step on one action.

## The projection, and what was wrong with the first one

`Hub.Oci.Actions.phaseOf` maps a job in `retry` to `waiting`. The registry
cannot follow that. The first claim records the delete request and moves the
blob row to `deleting`; from then on the request may arrive at any time, so
the action is `sent` until it is confirmed or dead. No step of the registry
takes an action from `sent` back to `waiting` (`sent_never_waits`), while a
failed attempt with attempts left takes the job from `claimed` to `retry`
(`old_projection_returns_to_waiting`). Read through `phaseOf`, a correct job
step has no registry step to refine.

`project` is the corrected projection: `blocked` and `pending` are
`waiting`; `claimed` and `retry` are `sent`; `succeeded` is `confirmed`;
`dead` is `dead`. It agrees with `phaseOf` everywhere but on `retry`
(`project_eq_phaseOf`, `project_retry`). An implementation that reports an
action's state from its job row uses `project`.

## The row's steps

The seven steps an action's worker, a sweeper, or an operator takes on the
row are `claim`, `heartbeat`, `complete`, `fail`, `lapse`, `abandon`, and
`crash` (`Work`). Each uses the row guard and the row transition of `Hub.Job`
unchanged (`rowGuard`, `rowAfter`), and is a step of `Hub.Job` on the table
holding that row (`row_step`). What backs each guard is what backs it in
`Hub.Job`: a compare-and-swap on the job row.

## Theorems

* `project_terminal`, `project_eq_phaseOf`, `project_retry`: the corrected
  projection.
* `old_projection_returns_to_waiting`, `sent_never_waits`: why `phaseOf` is
  not a projection.
* `row_step`: a row step is a step of `Hub.Job`.
* `kept_set`, `action_kept`, `action_set`, `after_statement`: what a registry
  step does to one action.
-/

namespace Hub.Oci.Refine.Actions

/-! ## The projection -/

/-- One action's job row: jobs and workers are numbered, the result carries
no data, and the payload is the delete target. -/
abbrev Row := Hub.Job.Job Nat Nat Unit Oci.Actions.Target

/-- The action phase the registry holds for a job phase. A job that was
claimed and is waiting to be retried is still `sent`: its delete request is
recorded and may arrive. -/
def project : Hub.Job.Phase Nat Unit → ActionPhase
  | .blocked | .pending => .waiting
  | .claimed _ _ | .retry _ => .sent
  | .succeeded _ => .confirmed
  | .dead _ => .dead

/-- A job is terminal exactly when the action it projects to is. -/
theorem project_terminal (phase : Hub.Job.Phase Nat Unit) :
    (project phase).terminal = phase.terminal := by
  cases phase <;> rfl

/-- The corrected projection agrees with `Hub.Oci.Actions.phaseOf` on every
phase but `retry`. -/
theorem project_eq_phaseOf (phase : Hub.Job.Phase Nat Unit)
    (settled : ∀ after, phase ≠ .retry after) : project phase = Oci.Actions.phaseOf phase := by
  cases phase <;>
    first
    | rfl
    | exact absurd rfl (settled _)

/-- On `retry` the two differ: the registry's action is `sent`, and
`phaseOf` said `waiting`. -/
theorem project_retry (after : Nat) :
    project (.retry after) = .sent ∧ Oci.Actions.phaseOf (.retry after) = .waiting :=
  ⟨rfl, rfl⟩

/-- A job row never claimed, for the example below. -/
def fresh : Row :=
  { id := 0, payload := ⟨0, 7, 0⟩, needs := [], phase := .pending, attempt := 0, claims := 0,
    finished := none, recorded := [] }

/-- The row after worker 1 claims it at reading 0. -/
def claimedOnce : Row :=
  Hub.Job.claimRow Oci.Actions.Timing.action 1 0 fresh

/-- The row after that worker records a failed attempt at reading 10. -/
def failedOnce : Row :=
  Hub.Job.failRow Oci.Actions.Timing.action 1 10 claimedOnce

/-- **The first projection takes an action from `sent` back to `waiting`.**
A worker claims the action and records one failed attempt, with seven
attempts left. Read through `phaseOf` the action was `sent` and is now
`waiting`; the corrected projection keeps it `sent`. -/
theorem old_projection_returns_to_waiting :
    Oci.Actions.phaseOf claimedOnce.phase = .sent ∧
      Oci.Actions.phaseOf failedOnce.phase = .waiting ∧ project failedOnce.phase = .sent := by
  decide

/-! ## The job's own steps -/

/-- One step on the action's job row. -/
inductive Work where
  /-- A worker claims the row at its reading. -/
  | claim (worker now : Nat)
  /-- The owner extends its claim, naming its claim number. -/
  | heartbeat (claim now : Nat)
  /-- The owner records that the provider reported the object deleted or
  absent. -/
  | complete (claim now : Nat)
  /-- The owner records a failed attempt. -/
  | fail (claim now : Nat)
  /-- A sweeper finds the claim expired with no claims left. -/
  | lapse (now : Nat)
  /-- An operator abandons the action. -/
  | abandon (now : Nat)
  /-- A worker dies. Nothing durable changes. -/
  | crash (worker : Nat)
  deriving DecidableEq, Repr

/-- The step of `Hub.Job` a row step is, on the row named `id`. -/
def Work.event (id : Nat) : Work → Hub.Job.Event Nat Nat Unit Oci.Actions.Target
  | .claim worker now => .claim id worker now
  | .heartbeat number now => .heartbeat id number now
  | .complete number now => .complete id number () now
  | .fail number now => .fail id number now
  | .lapse now => .lapse id now
  | .abandon now => .abandon id now
  | .crash worker => .crash worker

/-- Whether the row allows a step: the row guard of `Hub.Job`. -/
def rowGuard (tm : Hub.Job.Timing) (j : Row) : Work → Bool
  | .claim _ now => Hub.Job.claimable tm now j
  | .heartbeat claim _ | .complete claim _ | .fail claim _ => Hub.Job.owned claim j
  | .lapse now => Hub.Job.lapsedOut tm now j
  | .abandon _ => !j.phase.terminal
  | .crash _ => true

/-- The row after a step: the row transition of `Hub.Job`. -/
def rowAfter (tm : Hub.Job.Timing) (j : Row) : Work → Row
  | .claim worker now => Hub.Job.claimRow tm worker now j
  | .heartbeat claim now => Hub.Job.beatRow tm claim now j
  | .complete claim now => Hub.Job.completeRow claim () now j
  | .fail claim now => Hub.Job.failRow tm claim now j
  | .lapse now => Hub.Job.lapseRow tm now j
  | .abandon now => Hub.Job.abandonRow now j
  | .crash _ => j

variable {tm : Hub.Job.Timing}

/-- A row step is a step of `Hub.Job` on the table holding that row. -/
theorem row_step {j : Row} {w : Work} (guarded : rowGuard tm j w = true) :
    Hub.Job.Step tm ⟨[j]⟩ ⟨[rowAfter tm j w]⟩ := by
  refine ⟨w.event j.id, ?_, ?_⟩
  · cases w <;>
      first
      | exact ⟨j, List.mem_singleton.mpr rfl, rfl, guarded⟩
      | trivial
  · cases w <;>
      simp [Work.event, Hub.Job.apply, Hub.Job.State.update, Hub.Job.touch, rowAfter]

/-! ## What a registry step does to one action -/

/-- Replacing run `r'` keeps action `i` of run `r` when the replacement, if
it is of the same run, has the same action there. -/
theorem kept_set {runs : Map Nat Run} {r r' i : Nat} {run new : Run} {a : Action}
    (hr : runs r = some run) (hi : run.actions[i]? = some a)
    (keeps : r = r' → new.actions[i]? = some a) :
    ∃ run', (runs.set r' new) r = some run' ∧ run'.actions[i]? = some a := by
  by_cases same : r = r'
  · subst same
    exact ⟨new, Map.set_same _ _ _, keeps rfl⟩
  · exact ⟨run, (Map.set_other _ _ same).trans hr, hi⟩

/-- An action is as it was after any registry step other than the
`dispatch`, `confirm`, or `giveUp` that names it. -/
theorem action_kept {reg : Oci.State} {e : Oci.Event} (ok : Oci.Allowed reg e) {r i : Nat}
    {run : Run} {a : Action} (hr : reg.runs r = some run) (hi : run.actions[i]? = some a)
    (notDispatch : e ≠ .dispatch r i) (notConfirm : e ≠ .confirm r i)
    (notGiveUp : e ≠ .giveUp r i) :
    ∃ run', (Oci.apply reg e).runs r = some run' ∧ run'.actions[i]? = some a := by
  cases e with
  | plan r' captured candidates targets retire expires =>
    simp only [Oci.Allowed, Oci.guard, Bool.and_eq_true, Option.isNone_iff_eq_none] at ok
    have absent := ok.1.1.2
    exact kept_set hr hi fun eq => by rw [← eq, hr] at absent; cases absent
  | planBlocked r' =>
    simp only [Oci.Allowed, Oci.guard, Option.isNone_iff_eq_none] at ok
    exact kept_set hr hi fun eq => by rw [← eq, hr] at ok; cases ok
  | apply r' now =>
    obtain ⟨_, _, old, hr', _⟩ := guard_apply ok
    rw [apply_apply hr']
    exact kept_set hr hi fun eq => by subst eq; rw [hr] at hr'; cases hr'; exact hi
  | abort r' =>
    simp only [Oci.apply]
    split
    · next old ho => exact kept_set hr hi fun eq => by subst eq; rw [hr] at ho; cases ho; exact hi
    · exact ⟨run, hr, hi⟩
  | expire r' now =>
    simp only [Oci.apply]
    split
    · next old ho => exact kept_set hr hi fun eq => by subst eq; rw [hr] at ho; cases ho; exact hi
    · exact ⟨run, hr, hi⟩
  | dispatch r' i' =>
    obtain ⟨_, old, a', _, hact, _⟩ := guard_dispatch ok
    obtain ⟨hr', _⟩ := State.action_eq.mp hact
    rw [apply_dispatch hact]
    refine kept_set hr hi fun eq => ?_
    subst eq
    rw [hr] at hr'
    cases hr'
    have ne : i' ≠ i := fun same => notDispatch (by rw [same])
    show (run.actions.set i' _)[i]? = some a
    rw [List.getElem?_set_ne ne]
    exact hi
  | confirm r' i' =>
    cases hact : reg.action r' i' with
    | none =>
      simp only [Oci.apply, hact]
      exact ⟨run, hr, hi⟩
    | some pair =>
      obtain ⟨old, a'⟩ := pair
      obtain ⟨hr', _⟩ := State.action_eq.mp hact
      rw [apply_confirm hact]
      refine kept_set hr hi fun eq => ?_
      subst eq
      rw [hr] at hr'
      cases hr'
      have ne : i' ≠ i := fun same => notConfirm (by rw [same])
      show (run.actions.set i' _)[i]? = some a
      rw [List.getElem?_set_ne ne]
      exact hi
  | giveUp r' i' =>
    cases hact : reg.action r' i' with
    | none =>
      simp only [Oci.apply, hact]
      exact ⟨run, hr, hi⟩
    | some pair =>
      obtain ⟨old, a'⟩ := pair
      obtain ⟨hr', _⟩ := State.action_eq.mp hact
      rw [apply_giveUp hact]
      refine kept_set hr hi fun eq => ?_
      subst eq
      rw [hr] at hr'
      cases hr'
      have ne : i' ≠ i := fun same => notGiveUp (by rw [same])
      show (run.actions.set i' _)[i]? = some a
      rw [List.getElem?_set_ne ne]
      exact hi
  | finalize r' =>
    obtain ⟨_, old, hr', _⟩ := guard_finalize ok
    rw [apply_finalize hr']
    exact kept_set hr hi fun eq => by subst eq; rw [hr] at hr'; cases hr'; exact hi
  | _ =>
    first
    | exact ⟨run, hr, hi⟩
    | (simp only [Oci.apply]; split <;> exact ⟨run, hr, hi⟩)

/-- Moving an action to a phase leaves it there. -/
theorem action_set {reg : Oci.State} {r i : Nat} {run : Run} {a : Action}
    (ha : reg.action r i = some (run, a)) (phase : ActionPhase) :
    ∃ run' a', (reg.runs.set r (run.setPhase i a phase)) r = some run' ∧
      run'.actions[i]? = some a' ∧ a'.phase = phase := by
  obtain ⟨_, hi⟩ := State.action_eq.mp ha
  have bound := (List.getElem?_eq_some_iff.mp hi).1
  exact ⟨run.setPhase i a phase, { a with phase := phase }, Map.set_same _ _ _,
    List.getElem?_set_self bound, rfl⟩

/-- After the `dispatch`, `confirm`, or `giveUp` that names an action, the
action is `sent`, `confirmed`, or `dead`. -/
theorem after_statement {reg : Oci.State} {r i : Nat} {run : Run} {a : Action}
    (ha : reg.action r i = some (run, a)) {g : Oci.Event} {phase : ActionPhase}
    (is : g = .dispatch r i ∧ phase = .sent ∨ g = .confirm r i ∧ phase = .confirmed ∨
      g = .giveUp r i ∧ phase = .dead) :
    ∃ run' a', (Oci.apply reg g).runs r = some run' ∧ run'.actions[i]? = some a' ∧
      a'.phase = phase := by
  rcases is with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · rw [apply_dispatch ha]
    exact action_set ha _
  · rw [apply_confirm ha]
    exact action_set ha _
  · rw [apply_giveUp ha]
    exact action_set ha _

/-- **No registry step takes an action from `sent` back to `waiting`.** Once
its delete request is recorded, an action is `sent` until it is confirmed or
dead. -/
theorem sent_never_waits {reg : Oci.State} {e : Oci.Event} (ok : Oci.Allowed reg e) {r i : Nat}
    {run : Run} {a : Action} (hr : reg.runs r = some run) (hi : run.actions[i]? = some a)
    (sent : a.phase = .sent) :
    ∃ run' a', (Oci.apply reg e).runs r = some run' ∧ run'.actions[i]? = some a' ∧
      a'.phase ≠ .waiting := by
  have ha : reg.action r i = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
  by_cases isDispatch : e = .dispatch r i
  · subst isDispatch
    obtain ⟨_, run', a', _, hact, waiting, _⟩ := guard_dispatch ok
    rw [ha] at hact
    cases hact
    rw [sent] at waiting
    cases waiting
  · by_cases isConfirm : e = .confirm r i
    · obtain ⟨run', a', h1, h2, h3⟩ :=
        after_statement ha (g := e) (phase := .confirmed) (.inr (.inl ⟨isConfirm, rfl⟩))
      exact ⟨run', a', h1, h2, by rw [h3]; intro h; cases h⟩
    · by_cases isGiveUp : e = .giveUp r i
      · obtain ⟨run', a', h1, h2, h3⟩ :=
          after_statement ha (g := e) (phase := .dead) (.inr (.inr ⟨isGiveUp, rfl⟩))
        exact ⟨run', a', h1, h2, by rw [h3]; intro h; cases h⟩
      · obtain ⟨run', h1, h2⟩ := action_kept ok hr hi isDispatch isConfirm isGiveUp
        exact ⟨run', a, h1, h2, by rw [sent]; intro h; cases h⟩

end Hub.Oci.Refine.Actions
