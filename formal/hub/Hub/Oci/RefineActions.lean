import Hub.Oci.RefineActionsRow

/-!
# A placement action's job joined to the registry

`Hub.Oci.Gc` moves a placement action `waiting → sent → confirmed | dead`
with three steps: `dispatch`, `confirm`, and `giveUp`. `Hub.Oci.Actions` says
the action is a `Hub.Job` row, claimed under a lease with a claim number,
retried, and dead after a bounded number of attempts. This module puts one
action's job row and the registry in one state and proves that the job's
steps are those three registry steps, or leave the registry as it was.

## Scope

The joined machine holds **one job row**: the job of action `index` of run
`run`. Its own steps are the seven an action's worker, a sweeper, or an
operator takes on that row: `claim`, `heartbeat`, `complete`, `fail`,
`lapse`, `abandon`, and `crash`. Each uses the row guard and the row
transition of `Hub.Job` unchanged, and is a step of `Hub.Job` on the table
holding that row (`row_step`). The table-level steps `submit`, `release`,
`cascade`, and `prune` are not joined. Their role for an action is played by
the registry: the row exists from the plan, and the order "a manifest before
its children", which `Hub.Oci.Actions` described as a blocked job, is the
`parentKept` refusal of `dispatch`, carried here by the first claim
(`first_claim_dispatches`).

## The projection

The registry's action is in the phase the job row projects to
(`project`, in `Hub.Oci.RefineActionsRow`, which also says why the first
projection, `Hub.Oci.Actions.phaseOf`, could not be used): `blocked` and
`pending` are `waiting`; `claimed` and `retry` are `sent`; `succeeded` is
`confirmed`; `dead` is `dead`.

## The joined steps

```text
 job step                               registry statement in the same transaction
 claim, job pending                     dispatch run index
 claim, job retry or expired claim      none
 heartbeat, crash                       none
 complete                               confirm run index
 fail, attempts and claims left         none
 fail, none left; lapse; abandon        giveUp run index
```

`emit_cases` proves the table: every job step either carries no registry
statement and keeps the projected phase, or carries exactly one of the three
and moves the projected phase to what that statement writes.

## What is proved

* **Refinement.** Every step is zero or one step of the registry
  (`refines`, `own_refines`) and zero or one step of `Hub.Job`
  (`job_steps`). So the registry's theorems hold (`registry_inv`) and so do
  the job's: a confirmation is recorded at most once however many workers
  claimed the action (`confirmation_recorded_once`).
* **Agreement.** `Agree`: the registry's action is in the phase the job row
  projects to. It holds in every reachable state (`Agree.step`).
* **Which job steps the registry can refuse.** A step with no registry
  statement is never refused (`quiet_allowed`). A step that ends the job is
  never refused while its run holds the lock (`ending_allowed`). `complete`
  needs what the provider's answer attests, the object absent
  (`complete_allowed`). The first claim needs what `dispatch` needs: the row
  is tombstoned or deleting, and every manifest naming it is already
  `deleting` (`first_claim_dispatches`).
* **Exit.** A claimed action reaches a terminal phase, in the job row and in
  the registry together, with no operator and whatever the provider answers
  (`claimed_can_end`).

## What backs each guard

The job guards are compare-and-swaps on the job row (`Hub.Job`). The
registry statement is in the same transaction, and its guards are those of
`Hub.Oci.guards`: the run holds the lock, and the action phase is compared
and swapped.

## Theorems

* `run_one`, `run_one_ok`, `apply_quiet`, `apply_statement`: the state after
  a job step.
* `owned_sent`, `guard_live`, `emit_cases`: the table of joined steps.
* `refines`, `wire_reaches`, `registry_inv`, `own_refines`: refinement to the
  registry.
* `job_steps`, `job_reaches`, `confirmation_recorded_once`: refinement to
  the job protocol.
* `Agree.initial`, `landing_writes`, `Agree.wire`, `Agree.own`, `Agree.step`,
  `Agree.reach`: the coupling.
* `quiet_allowed`, `giveUp_ok`, `ending_allowed`, `complete_allowed`,
  `first_claim_dispatches`: which job steps the registry can refuse.
* `can_abandon`, `claimed_can_end`: exits.
-/

namespace Hub.Oci.Refine.Actions

variable {tm : Hub.Job.Timing}

/-! ## The joined machine -/

/-- One action's job row and the registry its run deletes from. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The run the action belongs to. -/
  run : Nat
  /-- The action's position in the run. -/
  index : Nat
  /-- The action's job row. -/
  job : Row

/-- The job of an action no worker has claimed. -/
def State.initial (wire : Wire.State) (run index : Nat) (payload : Oci.Actions.Target) : State :=
  { wire, run, index
    job :=
      { id := index, payload, needs := [], phase := .pending, attempt := 0, claims := 0,
        finished := none, recorded := [] } }

/-- One step of the joined machine. -/
inductive Event where
  /-- A step on the action's job row. -/
  | own (w : Work)
  /-- A step of any other party of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-- The registry statement a job step carries in its transaction.

* The first claim records the delete request: `dispatch`.
* `complete` records the confirmation: `confirm`.
* A failed attempt with none left, a lapse, and an abandon record the action
  dead: `giveUp`.
* A later claim, a heartbeat, a failed attempt with attempts left, and a
  crash write only the job row. -/
def emit (tm : Hub.Job.Timing) (s : State) : Work → List Wire.Event
  | .claim _ _ =>
    match s.job.phase with
    | .pending => [.gc (.dispatch s.run s.index)]
    | _ => []
  | .complete _ _ => [.gc (.confirm s.run s.index)]
  | .fail _ _ =>
    if s.job.attempt + 1 < tm.maxAttempts ∧ s.job.claims < tm.maxClaims then []
    else [.gc (.giveUp s.run s.index)]
  | .lapse _ | .abandon _ => [.gc (.giveUp s.run s.index)]
  | .heartbeat _ _ | .crash _ => []

/-- Which steps other parties may take: every step but the three that write
this action's phase, which only its job takes. -/
def foreign (s : State) : Wire.Event → Bool
  | .gc (.dispatch r i) | .gc (.confirm r i) | .gc (.giveUp r i) =>
    !(r == s.run && i == s.index)
  | _ => true

/-- The job row after a step of another party: unchanged. It mirrors no
column of the registry. -/
def follow (_ : Wire.State) (_ : Wire.Event) (job : Row) : Row :=
  job

/-- Whether a step may happen.

* `own w`: the row allows it and the registry allows the statement it
  carries.
* `wire x`: the registry allows it and it does not write this action's
  phase. -/
def Allowed (tm : Hub.Job.Timing) (s : State) : Event → Prop
  | .own w => rowGuard tm s.job w = true ∧ (Wire.run s.wire (emit tm s w)).isSome = true
  | .wire x => Wire.Allowed s.wire x ∧ foreign s x = true

/-- What a step does. -/
def apply (tm : Hub.Job.Timing) (s : State) : Event → State
  | .own w =>
    match Wire.run s.wire (emit tm s w) with
    | some after => { s with wire := after, job := rowAfter tm s.job w }
    | none => s
  | .wire x => { s with wire := Wire.apply s.wire x, job := follow (Wire.apply s.wire x) x s.job }

/-- One step of the job row and the registry. -/
def Step (tm : Hub.Job.Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

variable {s : State}

/-! ## The state after a job step -/

/-- What one committed registry statement is. -/
theorem run_one {w w' : Wire.State} {g : Oci.Event} (ran : Wire.run w [.gc g] = some w') :
    Oci.Allowed w.reg g ∧ w' = { w with reg := Oci.apply w.reg g } := by
  simp only [Wire.run] at ran
  split at ran
  · next ok =>
    simp only [Wire.guard, Bool.and_eq_true] at ok
    simp only [Option.some.injEq] at ran
    exact ⟨ok.1, ran.symm⟩
  · cases ran

/-- One registry statement that the registry allows commits. -/
theorem run_one_ok {w : Wire.State} {g : Oci.Event} (ok : Oci.Allowed w.reg g)
    (direct : Wire.direct g = true) :
    Wire.run w [.gc g] = some { w with reg := Oci.apply w.reg g } := by
  have guarded : Wire.guard w (.gc g) = true := by
    simp only [Wire.guard, Bool.and_eq_true]
    exact ⟨ok, direct⟩
  simp only [Wire.run, guarded, ↓reduceIte]
  rfl

/-- A job step with no registry statement changes only the job row. -/
theorem apply_quiet {w : Work} (quiet : emit tm s w = []) :
    apply tm s (.own w) = { s with job := rowAfter tm s.job w } := by
  simp only [apply, quiet, Wire.run]

/-- A job step whose one registry statement is allowed changes the job row
and takes that registry step. -/
theorem apply_statement {w : Work} {g : Oci.Event} (emits : emit tm s w = [.gc g])
    (ok : Oci.Allowed s.wire.reg g) (direct : Wire.direct g = true) :
    apply tm s (.own w) =
      { s with
        wire := { s.wire with reg := Oci.apply s.wire.reg g }
        job := rowAfter tm s.job w } := by
  simp only [apply, emits, run_one_ok ok direct]

/-! ## The table of joined steps -/

/-- The owner of a claim is in `claimed`, which projects to `sent`. -/
theorem owned_sent {claim : Nat} {j : Row} (owned : Hub.Job.owned claim j = true) :
    project j.phase = .sent := by
  unfold Hub.Job.owned at owned
  cases phase : j.phase <;> simp [phase] at owned
  rfl

/-- A row that allows a step other than a crash is not terminal. -/
theorem guard_live {j : Row} {w : Work} (guarded : rowGuard tm j w = true)
    (working : ∀ worker, w ≠ .crash worker) : j.phase.terminal = false := by
  cases w with
  | crash worker => exact absurd rfl (working worker)
  | claim worker now =>
    have claimable : Hub.Job.claimable tm now j = true := guarded
    unfold Hub.Job.claimable at claimable
    cases phase : j.phase <;> simp [phase] at claimable <;> rfl
  | heartbeat claim now =>
    have sent := owned_sent (j := j) guarded
    cases phase : j.phase <;> simp [phase, project] at sent <;> rfl
  | complete claim now =>
    have sent := owned_sent (j := j) guarded
    cases phase : j.phase <;> simp [phase, project] at sent <;> rfl
  | fail claim now =>
    have sent := owned_sent (j := j) guarded
    cases phase : j.phase <;> simp [phase, project] at sent <;> rfl
  | lapse now =>
    have lapsed : Hub.Job.lapsedOut tm now j = true := guarded
    unfold Hub.Job.lapsedOut at lapsed
    cases phase : j.phase <;> simp [phase] at lapsed <;> rfl
  | abandon now => simpa [rowGuard] using guarded

/-- **Every job step is `dispatch`, `confirm`, `giveUp`, or a stutter.** A
step the row allows either carries no registry statement and keeps the
projected phase, or carries exactly one of the three statements for this
action and moves the projected phase to what that statement writes. The
`dispatch` is carried only by the claim of a pending row. -/
theorem emit_cases (s : State) {w : Work} (guarded : rowGuard tm s.job w = true) :
    (emit tm s w = [] ∧ project (rowAfter tm s.job w).phase = project s.job.phase) ∨
      ∃ g, emit tm s w = [.gc g] ∧
        (g = .dispatch s.run s.index ∧ s.job.phase = .pending ∧
            project (rowAfter tm s.job w).phase = .sent ∨
          g = .confirm s.run s.index ∧ project (rowAfter tm s.job w).phase = .confirmed ∨
          g = .giveUp s.run s.index ∧ project (rowAfter tm s.job w).phase = .dead) := by
  cases w with
  | claim worker now =>
    have claimable : Hub.Job.claimable tm now s.job = true := guarded
    have after : project (Hub.Job.claimRow tm worker now s.job).phase = .sent := by
      simp [Hub.Job.claimRow, claimable, project]
    cases phase : s.job.phase with
    | pending =>
      exact .inr ⟨.dispatch s.run s.index, by simp [emit, phase], .inl ⟨rfl, rfl, after⟩⟩
    | retry due => exact .inl ⟨by simp [emit, phase], after.trans (by simp [project])⟩
    | claimed owner expires =>
      exact .inl ⟨by simp [emit, phase], after.trans (by simp [project])⟩
    | blocked => simp [Hub.Job.claimable, phase] at claimable
    | succeeded result => simp [Hub.Job.claimable, phase] at claimable
    | dead reason => simp [Hub.Job.claimable, phase] at claimable
  | heartbeat claim now =>
    refine .inl ⟨rfl, ?_⟩
    show project (Hub.Job.beatRow tm claim now s.job).phase = project s.job.phase
    unfold Hub.Job.beatRow
    split
    · next phase => split <;> simp [project, phase]
    · rfl
  | complete claim now =>
    have owned : Hub.Job.owned claim s.job = true := guarded
    exact .inr ⟨.confirm s.run s.index, rfl,
      .inr (.inl ⟨rfl, by simp [rowAfter, Hub.Job.completeRow, owned, project]⟩)⟩
  | fail claim now =>
    have owned : Hub.Job.owned claim s.job = true := guarded
    by_cases more : s.job.attempt + 1 < tm.maxAttempts ∧ s.job.claims < tm.maxClaims
    · refine .inl ⟨by simp [emit, more], ?_⟩
      rw [owned_sent owned]
      simp [rowAfter, Hub.Job.failRow, owned, more, project]
    · exact .inr ⟨.giveUp s.run s.index, by simp [emit, more],
        .inr (.inr ⟨rfl, by simp [rowAfter, Hub.Job.failRow, owned, more, project]⟩)⟩
  | lapse now =>
    have lapsed : Hub.Job.lapsedOut tm now s.job = true := guarded
    exact .inr ⟨.giveUp s.run s.index, rfl,
      .inr (.inr ⟨rfl, by simp [rowAfter, Hub.Job.lapseRow, lapsed, project]⟩)⟩
  | abandon now =>
    have live : s.job.phase.terminal = false := by simpa [rowGuard] using guarded
    exact .inr ⟨.giveUp s.run s.index, rfl,
      .inr (.inr ⟨rfl, by simp [rowAfter, Hub.Job.abandonRow, live, project]⟩)⟩
  | crash worker => exact .inl ⟨rfl, rfl⟩

/-! ## Refinement to the registry -/

/-- **Every step is zero or more steps of the registry.** -/
theorem refines {t : State} (step : Step tm s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own w =>
    obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp ok.2
    have eq : apply tm s (.own w) = { s with wire := after, job := rowAfter tm s.job w } := by
      simp only [apply, ran]
    rw [eq]
    exact Wire.run_reaches _ _ _ ran
  | wire x => exact .single ⟨x, ok.1, rfl⟩

/-- A run projects to a run of the registry and its requests. -/
theorem wire_reaches {t : State} (run : Star (Step tm) s t) : Star Wire.Step s.wire t.wire := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (refines step)

/-- The registry invariant holds in every state reachable from one whose
registry satisfies it. -/
theorem registry_inv {t : State} (run : Star (Step tm) s t) (inv : Oci.Inv s.wire.reg) :
    Oci.Inv t.wire.reg :=
  Wire.Inv.wire (wire_reaches run) inv

/-- **A job step is one of three registry steps, or leaves the registry as
it was.** -/
theorem own_refines {w : Work} (ok : Allowed tm s (.own w)) :
    (apply tm s (.own w)).wire = s.wire ∨
      ∃ g, (g = .dispatch s.run s.index ∨ g = .confirm s.run s.index ∨
          g = .giveUp s.run s.index) ∧ Oci.Allowed s.wire.reg g ∧
        (apply tm s (.own w)).wire = { s.wire with reg := Oci.apply s.wire.reg g } := by
  obtain ⟨guarded, runs⟩ := ok
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp runs
  have eq : apply tm s (.own w) = { s with wire := after, job := rowAfter tm s.job w } := by
    simp only [apply, ran]
  rw [eq]
  rcases emit_cases s guarded with ⟨quiet, _⟩ | ⟨g, emits, which⟩
  · rw [quiet] at ran
    simp only [Wire.run, Option.some.injEq] at ran
    exact .inl ran.symm
  · rw [emits] at ran
    obtain ⟨allowed, rfl⟩ := run_one ran
    refine .inr ⟨g, ?_, allowed, rfl⟩
    rcases which with ⟨is, _⟩ | ⟨is, _⟩ | ⟨is, _⟩
    · exact .inl is
    · exact .inr (.inl is)
    · exact .inr (.inr is)

/-! ## Refinement to the job protocol -/

/-- **Every step is zero or one step of `Hub.Job`** on the table holding the
action's row. -/
theorem job_steps {t : State} (step : Step tm s t) :
    Star (Hub.Job.Step tm) ⟨[s.job]⟩ ⟨[t.job]⟩ := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own w =>
    obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp ok.2
    have eq : apply tm s (.own w) = { s with wire := after, job := rowAfter tm s.job w } := by
      simp only [apply, ran]
    rw [eq]
    exact .single (row_step ok.1)
  | wire x => exact .refl _

/-- A run projects to a run of `Hub.Job`. -/
theorem job_reaches {t : State} (run : Star (Step tm) s t) :
    Star (Hub.Job.Step tm) ⟨[s.job]⟩ ⟨[t.job]⟩ := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (job_steps step)

/-- **A confirmation is recorded at most once,** in the joined machine,
however many workers claimed the action and whatever the registry did in
between. -/
theorem confirmation_recorded_once (valid : tm.Valid) {wire : Wire.State} {r i : Nat}
    {payload : Oci.Actions.Target} {t : State}
    (run : Star (Step tm) (State.initial wire r i payload) t) : t.job.recorded.length ≤ 1 := by
  have submitted : Hub.Job.Step tm
      (Hub.Job.State.initial : Hub.Job.State Nat Nat Unit Oci.Actions.Target)
      ⟨[(State.initial wire r i payload).job]⟩ :=
    ⟨.submit i payload [], ⟨(by intro j h; cases h), (by intro n h; cases h)⟩, rfl⟩
  have inv := Hub.Job.Inv.reach valid (Star.head submitted (job_reaches run))
    (Hub.Job.Inv.initial tm)
  exact Hub.Job.result_recorded_once inv (List.mem_singleton.mpr rfl)

/-! ## Agreement -/

/-- The coupling between the job row and the registry. -/
structure Agree (s : State) : Prop where
  /-- The run has the action, and its phase is what the job row projects
  to. -/
  action : ∃ run a, s.wire.reg.runs s.run = some run ∧ run.actions[s.index]? = some a ∧
    a.phase = project s.job.phase

/-- A fresh job agrees with a registry whose action is waiting. -/
theorem Agree.initial (wire : Wire.State) (r i : Nat) (payload : Oci.Actions.Target) {run : Run}
    {a : Action} (hr : wire.reg.runs r = some run) (hi : run.actions[i]? = some a)
    (waiting : a.phase = .waiting) : Agree (State.initial wire r i payload) :=
  ⟨⟨run, a, hr, hi, waiting⟩⟩

/-- An object write is none of the three steps that write an action's
phase. -/
theorem landing_writes (reg : Oci.State) (p d r i : Nat) :
    Wire.landing reg p d ≠ .dispatch r i ∧ Wire.landing reg p d ≠ .confirm r i ∧
      Wire.landing reg p d ≠ .giveUp r i := by
  unfold Wire.landing
  split <;> exact ⟨(by intro h; cases h), (by intro h; cases h), (by intro h; cases h)⟩

/-- A step of another party keeps the agreement. -/
theorem Agree.wire (agree : Agree s) {x : Wire.Event} (ok : Allowed tm s (.wire x)) :
    Agree (apply tm s (.wire x)) := by
  obtain ⟨allowed, mine⟩ := ok
  obtain ⟨run, a, hr, hi, phase⟩ := agree.action
  cases x with
  | gc e =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at allowed
    have notDispatch : e ≠ .dispatch s.run s.index := by
      intro is
      subst is
      simp [foreign] at mine
    have notConfirm : e ≠ .confirm s.run s.index := by
      intro is
      subst is
      simp [foreign] at mine
    have notGiveUp : e ≠ .giveUp s.run s.index := by
      intro is
      subst is
      simp [foreign] at mine
    obtain ⟨run', hr', hi'⟩ := action_kept allowed.1 hr hi notDispatch notConfirm notGiveUp
    exact ⟨⟨run', a, hr', hi', phase⟩⟩
  | send d p => exact ⟨⟨run, a, hr, hi, phase⟩⟩
  | lapse => exact ⟨⟨run, a, hr, hi, phase⟩⟩
  | land =>
    cases flying : s.wire.flight with
    | nil =>
      have same : Wire.apply s.wire .land = s.wire := by simp only [Wire.apply, flying]
      show Agree { s with wire := Wire.apply s.wire .land }
      rw [same]
      exact ⟨⟨run, a, hr, hi, phase⟩⟩
    | cons request rest =>
      obtain ⟨p, d⟩ := request
      have landed : Wire.apply s.wire .land =
          { reg := Oci.apply s.wire.reg (Wire.landing s.wire.reg p d), flight := rest } := by
        simp only [Wire.apply, flying]
      obtain ⟨notDispatch, notConfirm, notGiveUp⟩ :=
        landing_writes s.wire.reg p d s.run s.index
      obtain ⟨run', hr', hi'⟩ :=
        action_kept (Wire.landing_allowed s.wire.reg p d) hr hi notDispatch notConfirm notGiveUp
      show Agree { s with wire := Wire.apply s.wire .land }
      rw [landed]
      exact ⟨⟨run', a, hr', hi', phase⟩⟩

/-- A step on the job row keeps the agreement: the registry statement it
carries moves the action to the phase the new row projects to. -/
theorem Agree.own (agree : Agree s) {w : Work} (ok : Allowed tm s (.own w)) :
    Agree (apply tm s (.own w)) := by
  obtain ⟨guarded, runs⟩ := ok
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp runs
  have eq : apply tm s (.own w) = { s with wire := after, job := rowAfter tm s.job w } := by
    simp only [apply, ran]
  obtain ⟨run, a, hr, hi, phase⟩ := agree.action
  have ha : s.wire.reg.action s.run s.index = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
  rw [eq]
  rcases emit_cases s guarded with ⟨quiet, same⟩ | ⟨g, emits, which⟩
  · rw [quiet] at ran
    simp only [Wire.run, Option.some.injEq] at ran
    subst ran
    exact ⟨⟨run, a, hr, hi, phase.trans same.symm⟩⟩
  · rw [emits] at ran
    obtain ⟨_, rfl⟩ := run_one ran
    rcases which with ⟨is, _, projected⟩ | ⟨is, projected⟩ | ⟨is, projected⟩
    · obtain ⟨run', a', h1, h2, h3⟩ :=
        after_statement ha (g := g) (phase := .sent) (.inl ⟨is, rfl⟩)
      exact ⟨⟨run', a', h1, h2, h3.trans projected.symm⟩⟩
    · obtain ⟨run', a', h1, h2, h3⟩ :=
        after_statement ha (g := g) (phase := .confirmed) (.inr (.inl ⟨is, rfl⟩))
      exact ⟨⟨run', a', h1, h2, h3.trans projected.symm⟩⟩
    · obtain ⟨run', a', h1, h2, h3⟩ :=
        after_statement ha (g := g) (phase := .dead) (.inr (.inr ⟨is, rfl⟩))
      exact ⟨⟨run', a', h1, h2, h3.trans projected.symm⟩⟩

/-- Every step keeps the agreement. -/
theorem Agree.step {t : State} (agree : Agree s) (step : Step tm s t) : Agree t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own w => exact agree.own ok
  | wire x => exact agree.wire ok

/-- The agreement holds in every state reachable from one that satisfies
it. -/
theorem Agree.reach {t : State} (run : Star (Step tm) s t) (agree : Agree s) : Agree t :=
  Star.invariant (inv := Agree) (fun _ _ a st => a.step st) run agree

/-! ## Which job steps the registry can refuse -/

/-- A job step that carries no registry statement is never refused by the
registry: a heartbeat, a later claim, a failed attempt with attempts left,
and a crash need only the row's own guard. -/
theorem quiet_allowed {w : Work} (guarded : rowGuard tm s.job w = true)
    (quiet : emit tm s w = []) : Allowed tm s (.own w) :=
  ⟨guarded, by rw [quiet]; rfl⟩

/-- While the run holds the lock and the job is not terminal, the registry
allows the action to be recorded dead. -/
theorem giveUp_ok (agree : Agree s) (held : s.wire.reg.lock = some s.run)
    (live : s.job.phase.terminal = false) :
    Oci.Allowed s.wire.reg (.giveUp s.run s.index) := by
  obtain ⟨run, a, hr, hi, phase⟩ := agree.action
  have ha : s.wire.reg.action s.run s.index = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
  have open_ : a.phase.terminal = false := by rw [phase, project_terminal]; exact live
  simp [Oci.Allowed, Oci.guard, held, ha, open_]

/-- **A job step that ends the action is never refused while its run holds
the lock.** A failed attempt with none left, a lapse, and an abandon carry
`giveUp`, and the registry allows it. -/
theorem ending_allowed (agree : Agree s) (held : s.wire.reg.lock = some s.run) {w : Work}
    (guarded : rowGuard tm s.job w = true)
    (ends : emit tm s w = [.gc (.giveUp s.run s.index)]) : Allowed tm s (.own w) := by
  have live : s.job.phase.terminal = false :=
    guard_live guarded fun worker is => by
      subst is
      simp [emit] at ends
  refine ⟨guarded, ?_⟩
  rw [ends, run_one_ok (giveUp_ok agree held live) rfl]
  rfl

/-- **A confirmation needs the provider's answer and nothing else.** While
the run holds the lock, the owner of the claim may record the confirmation
when the object is absent. -/
theorem complete_allowed (agree : Agree s) (held : s.wire.reg.lock = some s.run)
    {claim now : Nat} (owned : Hub.Job.owned claim s.job = true)
    (absent : ∀ run a, s.wire.reg.action s.run s.index = some (run, a) →
      s.wire.reg.store a.placement a.digest = none) :
    Allowed tm s (.own (.complete claim now)) := by
  obtain ⟨run, a, hr, hi, phase⟩ := agree.action
  have ha : s.wire.reg.action s.run s.index = some (run, a) := State.action_eq.mpr ⟨hr, hi⟩
  have sent : a.phase = .sent := phase.trans (owned_sent owned)
  have ok : Oci.Allowed s.wire.reg (.confirm s.run s.index) := by
    simp [Oci.Allowed, Oci.guard, held, ha, sent, absent run a ha]
  refine ⟨owned, ?_⟩
  show (Wire.run s.wire [.gc (.confirm s.run s.index)]).isSome = true
  rw [run_one_ok ok rfl]
  rfl

/-- **The first claim records the delete request, so it needs what
`dispatch` needs.** A claim of a pending row commits only if the run holds
the lock, the action's blob row is tombstoned or deleting, and every
catalogued manifest naming its digest is already `deleting`: a manifest goes
before its children. -/
theorem first_claim_dispatches {worker now : Nat} (ok : Allowed tm s (.own (.claim worker now)))
    (pending : s.job.phase = .pending) :
    s.wire.reg.lock = some s.run ∧ ∃ run a row, s.wire.reg.action s.run s.index = some (run, a) ∧
      s.wire.reg.blobs a.digest = some row ∧ row.lifecycle ≠ .active ∧
      s.wire.reg.parentsAll a.digest (fun _ parent => parent.lifecycle == .deleting) = true := by
  obtain ⟨after, ran⟩ := Option.isSome_iff_exists.mp ok.2
  have emits : emit tm s (.claim worker now) = [.gc (.dispatch s.run s.index)] := by
    simp [emit, pending]
  rw [emits] at ran
  obtain ⟨allowed, _⟩ := run_one ran
  obtain ⟨lock, run, a, row, ha, _, hb, dead, parents⟩ := guard_dispatch allowed
  exact ⟨lock, run, a, row, ha, hb, dead, parents⟩

/-! ## Exits -/

/-- An action whose job is not terminal can be abandoned in one step while
its run holds the lock: the job and the registry's action are both dead. -/
theorem can_abandon (agree : Agree s) (held : s.wire.reg.lock = some s.run)
    (live : s.job.phase.terminal = false) :
    CanReach (Step tm) (fun t => t.job.phase.terminal = true ∧ Agree t) s := by
  have guarded : rowGuard tm s.job (.abandon 0) = true := by simp [rowGuard, live]
  have ok : Allowed tm s (.own (.abandon 0)) := ending_allowed agree held guarded rfl
  refine CanReach.after ⟨_, ok, rfl⟩ (CanReach.now ⟨?_, agree.own ok⟩)
  rw [apply_statement (w := .abandon 0) rfl (giveUp_ok agree held live) rfl]
  show (Hub.Job.abandonRow 0 s.job).phase.terminal = true
  unfold Hub.Job.abandonRow
  rw [live]
  rfl

/-- **A claimed action always ends,** with no operator and whatever the
provider answers. While its run holds the lock, some continuation of failed
attempts and reclaims brings the job to a terminal phase, and the registry's
action with it (`Agree` holds at the end, so the action is confirmed or dead
when the job is). The registry's other columns are not needed and no request
in flight is touched. -/
theorem claimed_can_end (tm : Hub.Job.Timing) :
    ∀ (n : Nat) (s : State), Agree s → s.wire.reg.lock = some s.run →
      (∃ owner expires, s.job.phase = .claimed owner expires) →
      tm.maxAttempts - s.job.attempt = n →
      CanReach (Step tm)
        (fun t => t.job.phase.terminal = true ∧ Agree t ∧ t.run = s.run ∧ t.index = s.index ∧
          t.wire.flight = s.wire.flight) s := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro s agree held ⟨owner, expires, claimed⟩ left
    have owned : Hub.Job.owned s.job.claims s.job = true := by simp [Hub.Job.owned, claimed]
    have guarded : rowGuard tm s.job (.fail s.job.claims 0) = true := owned
    have live : s.job.phase.terminal = false := by rw [claimed]; rfl
    by_cases more : s.job.attempt + 1 < tm.maxAttempts ∧ s.job.claims < tm.maxClaims
    · -- The attempt is recorded failed, and the row is claimed again when due.
      have quiet : emit tm s (.fail s.job.claims 0) = [] := by simp [emit, more]
      let due := 0 + Hub.Job.backoff tm (s.job.attempt + 1)
      let j1 : Row := { s.job with phase := .retry due, attempt := s.job.attempt + 1 }
      have failed : Hub.Job.failRow tm s.job.claims 0 s.job = j1 := by
        simp [Hub.Job.failRow, owned, more, j1, due]
      let s1 : State := { s with job := j1 }
      have step1 : Step tm s s1 :=
        ⟨.own (.fail s.job.claims 0), quiet_allowed guarded quiet, by
          rw [apply_quiet quiet]
          show s1 = { s with job := Hub.Job.failRow tm s.job.claims 0 s.job }
          rw [failed]⟩
      have claimable : Hub.Job.claimable tm due j1 = true := by
        simp [Hub.Job.claimable, j1, more.2]
      have guarded2 : rowGuard tm s1.job (.claim 0 due) = true := claimable
      have quiet2 : emit tm s1 (.claim 0 due) = [] := rfl
      let j2 : Row := { j1 with phase := .claimed 0 (due + tm.lease), claims := j1.claims + 1 }
      have reclaimed : Hub.Job.claimRow tm 0 due j1 = j2 := by
        simp [Hub.Job.claimRow, claimable, j2]
      let s2 : State := { s1 with job := j2 }
      have step2 : Step tm s1 s2 :=
        ⟨.own (.claim 0 due), quiet_allowed guarded2 quiet2, by
          rw [apply_quiet quiet2]
          show s2 = { s1 with job := Hub.Job.claimRow tm 0 due j1 }
          rw [reclaimed]⟩
      have agree2 : Agree s2 := (agree.step step1).step step2
      have fewer : tm.maxAttempts - (s.job.attempt + 1) < n := by omega
      obtain ⟨t, reach, done, agreed, sameRun, sameIndex, sameFlight⟩ :=
        ih _ fewer s2 agree2 held ⟨0, due + tm.lease, rfl⟩ rfl
      exact ⟨t, Star.head step1 (Star.head step2 reach), done, agreed, sameRun, sameIndex,
        sameFlight⟩
    · -- No attempt is left: the failure records the action dead.
      have ends : emit tm s (.fail s.job.claims 0) = [.gc (.giveUp s.run s.index)] := by
        simp [emit, more]
      have ok : Allowed tm s (.own (.fail s.job.claims 0)) :=
        ending_allowed agree held guarded ends
      have after := agree.own ok
      refine CanReach.after ⟨_, ok, rfl⟩ (CanReach.now ?_)
      rw [apply_statement ends (giveUp_ok agree held live) rfl] at after ⊢
      refine ⟨?_, after, rfl, rfl, rfl⟩
      simp [rowAfter, Hub.Job.failRow, owned, more, Hub.Job.Phase.terminal]

end Hub.Oci.Refine.Actions
