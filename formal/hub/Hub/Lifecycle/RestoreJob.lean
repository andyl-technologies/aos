import Hub.Job
import Hub.Lifecycle.Trace

/-!
# Restoring a job table

`Hub.Job` fences a worker by the claim number on the job row: a heartbeat,
completion, or failure takes effect only if it names the row's current claim.
A database restore replaces the table with an older one. A row that was
claimed three times comes back claimed once, or pending; the next claim hands
out a claim number that a worker still running already holds, and that
worker's completion is accepted on a job another worker now owns. This module
adds the restore to the job table and specifies the rule that prevents it.

## The rule

The claim number cannot simply be raised on restore: it is bounded by
`maxClaims`, and a row's other fields depend on it. Instead the fence gets a
second component.

* **A claim ticket is the pair of the deployment incarnation and the claim
  number.** A worker that claims a row is given both and presents both with
  every heartbeat, completion, and failure.
* **Each owner step compares the incarnation as well as the claim number**,
  in the same statement that writes the row.
* **A restore installs the backup's rows under a newly minted incarnation**,
  larger than every earlier one. `Hub.Lifecycle.Restore` already mints it in
  the deployment authority, outside the database.

So a ticket issued before a restore is refused after it, whatever claim
number the restored row reaches. The rows themselves are restored as they
are: their attempts, claims, and phases keep the meaning `Hub.Job` gives
them, and every theorem of `Hub.Job` holds of the restored table.

A job the backup holds as claimed has an owner that is fenced. It is not
stuck: its claim carries an expiry, and it is reclaimed or lapses as any
claimed row does (`restored_claimed_can_exit`).

A job that completed after the backup was taken comes back unfinished and
runs again. Whether its effect happens twice is decided by the receiver, not
by the row: the effect is performed under a receipt kept outside the database
and keyed by the job (`Hub.Lifecycle.Reconcile`, `jobs_execute_once`), so the
second run is answered from the receipt.

## What backs each guard

The incarnation is a column of the job row, written by the restore in one
statement over the table before the restored deployment admits any worker,
and compared by `WHERE claims = :claim AND incarnation = :incarnation` in the
owner statement. The restore's incarnation comes from the authority's
compare-and-swap on its counter.

## Theorems

* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the job table and every backup of
  it satisfy the invariant of `Hub.Job`, across restores.
* `results_recorded_once`: a job's result is recorded at most once, across
  restores.
* `incarnation_grows`: the incarnation never decreases.
* `restore_fences_owners`: after a restore, a heartbeat, completion, or
  failure carrying a ticket issued before it is never accepted.
* `lift`, `restored_claimed_can_exit`: the exits of `Hub.Job` are exits here;
  a job restored as claimed reaches a terminal phase.
* `unstamped_restore_reissues_claim`: with a restore that keeps the
  incarnation, a claim number is issued to two workers and the first worker's
  completion is accepted on the second worker's claim.
-/

namespace Hub.Lifecycle.RestoreJob

open Hub.Job

variable {ι ω ρ β : Type}

/-! ## State and steps -/

/-- The job table, the incarnation its rows carry, and the backups taken. -/
structure State (ι ω ρ β : Type) where
  /-- The job table. In the database. -/
  table : Job.State ι ω ρ β
  /-- The deployment incarnation stamped on the rows. Written by a restore. -/
  incarnation : Nat
  /-- The backups of the table, in capture order. -/
  snapshots : List (Job.State ι ω ρ β)

/-- An empty table under incarnation zero. -/
def State.initial : State ι ω ρ β :=
  { table := Job.State.initial, incarnation := 0, snapshots := [] }

/-- A step of the job table, a backup, or a restore. -/
inductive Event (ι ω ρ β : Type) where
  /-- An ordinary job step. `stamp` is the incarnation on the ticket its
  actor holds; only owner steps compare it. -/
  | job (stamp : Nat) (e : Job.Event ι ω ρ β)
  /-- A backup of the table is taken. -/
  | capture
  /-- The table is restored from the backup at this position, under a newly
  minted incarnation. -/
  | restore (snapshot : Nat) (minted : Nat)

/-- Whether a job step is one a claim's owner takes: it names a claim. -/
def owner : Job.Event ι ω ρ β → Bool
  | .heartbeat _ _ _ => true
  | .complete _ _ _ _ => true
  | .fail _ _ _ => true
  | _ => false

variable [DecidableEq ι]

/-- When a step may happen. An owner step must carry the current
incarnation; a restore must mint a larger one. -/
def Allowed (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → Prop
  | .job stamp e => (owner e = true → stamp = s.incarnation) ∧ Job.Allowed tm s.table e
  | .capture => True
  | .restore i minted => (s.snapshots[i]?).isSome = true ∧ s.incarnation < minted

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State ι ω ρ β) (e : Event ι ω ρ β) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → State ι ω ρ β
  | .job _ e => { s with table := Job.apply tm s.table e }
  | .capture => { s with snapshots := s.snapshots ++ [s.table] }
  | .restore i minted =>
    match s.snapshots[i]? with
    | some image => { s with table := image, incarnation := minted }
    | none => s

/-- Any allowed step. -/
def Step (tm : Timing) : State ι ω ρ β → State ι ω ρ β → Prop :=
  StepOf (Allowed tm) (apply tm)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Owner step: the ticket was issued under an earlier incarnation. -/
  | staleIncarnation
  /-- The job table refuses the step for its own reason. -/
  | job (why : Job.Refusal)
  /-- Restore: no backup at this position. -/
  | noSuchSnapshot
  /-- Restore: the incarnation is not larger than the current one. -/
  | incarnationNotNew
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → Option Refusal
  | .job stamp e =>
    if owner e = true ∧ stamp ≠ s.incarnation then some .staleIncarnation
    else
      match Job.check tm s.table e with
      | .error why => some (.job why)
      | .ok () => none
  | .capture => none
  | .restore i minted =>
    if (s.snapshots[i]?).isSome = false then some .noSuchSnapshot
    else if s.incarnation < minted then none
    else some .incarnationNotNew

variable {tm : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State ι ω ρ β} {e : Event ι ω ρ β} (accepted : check tm s e = none) :
    Allowed tm s e := by
  cases e with
  | job stamp e =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · next fresh =>
      split at accepted
      · cases accepted
      · next ok =>
        exact ⟨fun isOwner => Decidable.byContradiction fun stale => fresh ⟨isOwner, stale⟩,
          Job.check_sound ok⟩
  | capture => trivial
  | restore i minted =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · next some =>
      split at accepted
      · next newer => exact ⟨by simpa using some, newer⟩
      · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State ι ω ρ β} {e : Event ι ω ρ β} (allowed : Allowed tm s e) :
    check tm s e = none := by
  cases e with
  | job stamp e =>
    obtain ⟨stamped, ok⟩ := allowed
    have fresh : ¬ (owner e = true ∧ stamp ≠ s.incarnation) := fun h => h.2 (stamped h.1)
    simp only [check, fresh, ite_false, Job.check_complete ok]
  | capture => rfl
  | restore i minted =>
    obtain ⟨some, newer⟩ := allowed
    simp [check, some, newer]

/-! ## The invariant survives a restore -/

/-- What holds in every reachable state: the table satisfies the invariant of
`Hub.Job`, and so does every backup. -/
structure Inv (tm : Timing) (s : State ι ω ρ β) : Prop where
  /-- The invariant of `Hub.Job` holds of the table. -/
  table : Job.Inv tm s.table
  /-- Every backup was taken of a table that satisfied it. -/
  images : ∀ image ∈ s.snapshots, Job.Inv tm image

omit [DecidableEq ι] in
/-- An empty table with no backup satisfies the invariant. -/
theorem Inv.initial (tm : Timing) : Inv tm (State.initial : State ι ω ρ β) :=
  ⟨Job.Inv.initial tm, fun _ h => nomatch h⟩

/-- Every step, a restore included, keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State ι ω ρ β} (inv : Inv tm s) (step : Step tm s t) :
    Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | job stamp e => exact ⟨Job.Inv.step valid inv.table ⟨e, allowed.2, rfl⟩, inv.images⟩
  | capture =>
    refine ⟨inv.table, fun image h => ?_⟩
    rcases List.mem_append.mp h with h | h
    · exact inv.images image h
    · rw [List.mem_singleton.mp h]
      exact inv.table
  | restore i minted =>
    simp only [apply]
    split
    · next image found => exact ⟨inv.images image (List.mem_of_getElem? found), inv.images⟩
    · exact inv

/-- The invariant holds in every reachable state. Every theorem of `Hub.Job`
stated over its invariant therefore holds of the table across restores. -/
theorem Inv.reach (valid : tm.Valid) {s : State ι ω ρ β}
    (run : Star (Step tm) (State.initial : State ι ω ρ β) s) : Inv tm s :=
  Star.invariant (inv := Inv tm) (fun _ _ inv step => Inv.step valid inv step) run
    (Inv.initial tm)

/-- A job's result is recorded at most once, whatever restores happened. -/
theorem results_recorded_once (valid : tm.Valid) {s : State ι ω ρ β}
    (run : Star (Step tm) (State.initial : State ι ω ρ β) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) : j.recorded.length ≤ 1 :=
  result_recorded_once (Inv.reach valid run).table row

/-! ## A restore fences every earlier ticket -/

/-- The incarnation never decreases. -/
theorem incarnation_grows {s t : State ι ω ρ β} (run : Star (Step tm) s t) :
    s.incarnation ≤ t.incarnation := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    refine Nat.le_trans ih ?_
    cases e with
    | job stamp e => exact Nat.le_refl _
    | capture => exact Nat.le_refl _
    | restore i minted =>
      simp only [apply]
      split
      · exact Nat.le_of_lt allowed.2
      · exact Nat.le_refl _

/-- After a restore, a heartbeat, completion, or failure that carries a
ticket issued before it is never accepted, in any later state, whatever claim
number the restored row has reached. The worker that held the ticket is alive
and is refused; no clock is assumed. -/
theorem restore_fences_owners {s t : State ι ω ρ β} {i minted : Nat}
    (allowed : Allowed tm s (.restore i minted))
    (run : Star (Step tm) (apply tm s (.restore i minted)) t) {stamp : Nat}
    (issued : stamp ≤ s.incarnation) {e : Job.Event ι ω ρ β} (isOwner : owner e = true) :
    ¬ Allowed tm t (.job stamp e) := by
  obtain ⟨found, newer⟩ := allowed
  obtain ⟨image, himage⟩ := Option.isSome_iff_exists.mp found
  have grown := incarnation_grows run
  simp only [apply, himage] at grown
  intro accepted
  have := accepted.1 isOwner
  omega

/-! ## The exits remain -/

/-- A run of the job table without an operator is a run here, under the
current incarnation. -/
theorem lift (s : State ι ω ρ β) {a b : Job.State ι ω ρ β} (run : Star (AutoStep tm) a b) :
    Star (Step tm) { s with table := a } { s with table := b } := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step.step
    exact .tail ih ⟨.job s.incarnation e, ⟨fun _ => rfl, allowed⟩, rfl⟩

/-- A job the backup holds as claimed reaches a terminal phase after the
restore, without its fenced owner and without an operator: it is reclaimed
under a new ticket and completed, or it lapses. -/
theorem restored_claimed_can_exit (s : State ι ω ρ β) {j : Job ι ω ρ β} (row : j ∈ s.table.jobs)
    {worker : ω} {expires : Nat} (isClaimed : j.phase = .claimed worker expires) (next : ω)
    (result : ρ) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.table.jobs, j'.id = j.id ∧ j'.phase.terminal = true) s := by
  obtain ⟨b, run, done⟩ := claimed_can_exit (tm := tm) row isClaimed next result
  exact ⟨{ s with table := b }, lift s run, done⟩

/-! ## The restore that keeps the incarnation -/

/-- The restore reported of the current code: the backup's rows are installed
and nothing else changes, so every ticket ever issued still names the current
incarnation. -/
def rawApply (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → State ι ω ρ β
  | .restore i _ =>
    match s.snapshots[i]? with
    | some image => { s with table := image }
    | none => s
  | e => apply tm s e

/-- When a step of that implementation may happen: a restore needs only a
backup. -/
def RawAllowed (tm : Timing) (s : State ι ω ρ β) : Event ι ω ρ β → Prop
  | .restore i _ => (s.snapshots[i]?).isSome = true
  | e => Allowed tm s e

/-- Whether a step of that implementation is allowed is decided by its guard. -/
instance (tm : Timing) (s : State ι ω ρ β) (e : Event ι ω ρ β) :
    Decidable (RawAllowed tm s e) := by
  cases e <;> unfold RawAllowed <;> infer_instance

/-- The step relation with the restore that keeps the incarnation. -/
def RawStep (tm : Timing) : State ι ω ρ β → State ι ω ρ β → Prop :=
  StepOf (RawAllowed tm) (rawApply tm)

/-- The steps of the counterexample up to worker 7's claim. -/
def firstClaim : List (Event Nat Nat Nat Unit) :=
  [.job 0 (.submit 1 () []), .capture, .job 0 (.claim 1 7 0)]

/-- The steps of the counterexample after it: the restore and worker 8's
claim. -/
def secondClaim : List (Event Nat Nat Nat Unit) :=
  [.restore 0 1, .job 0 (.claim 1 8 0)]

/-- With a restore that keeps the incarnation, a claim number is issued
twice. Worker 7 claims job 1 and holds claim 1. The table is restored from a
backup taken while the job was pending. Worker 8 claims it and is given claim
1 as well. Worker 7 is still running; its completion names claim 1 and is
accepted on the row worker 8 owns. -/
theorem unstamped_restore_reissues_claim :
    ∃ first last : State Nat Nat Nat Unit,
      Star (RawStep Timing.webhook) State.initial first ∧
      Star (RawStep Timing.webhook) first last ∧
      (∃ j ∈ first.table.jobs, j.id = 1 ∧ j.phase = .claimed 7 30 ∧ j.claims = 1) ∧
      (∃ j ∈ last.table.jobs, j.id = 1 ∧ j.phase = .claimed 8 30 ∧ j.claims = 1) ∧
      RawAllowed Timing.webhook last (.job 0 (.complete 1 1 99 0)) := by
  refine ⟨run (rawApply Timing.webhook) State.initial firstClaim,
    run (rawApply Timing.webhook) (run (rawApply Timing.webhook) State.initial firstClaim)
      secondClaim,
    run_star (permit := fun s e => decide (RawAllowed Timing.webhook s e))
      (fun _ _ h => of_decide_eq_true h) (by decide),
    run_star (permit := fun s e => decide (RawAllowed Timing.webhook s e))
      (fun _ _ h => of_decide_eq_true h) (by decide),
    ⟨⟨1, (), [], .claimed 7 30, 0, 1, none, []⟩, by decide, rfl, rfl, rfl⟩,
    ⟨⟨1, (), [], .claimed 8 30, 0, 1, none, []⟩, by decide, rfl, rfl, rfl⟩, by decide⟩

end Hub.Lifecycle.RestoreJob
