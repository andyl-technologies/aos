import Hub.Job
import Hub.Sql.Guard

/-!
# Topology operations

Applying a plan often leaves work that no transaction can finish: probe a
domain, reconcile a route against a gateway, move the sealed pins of a
boundary, activate a network policy revision. That work is a *topology
operation*: a durable row a controller picks up, works on, and settles. A
pin-resolution job is the same kind of row, and so is the operation that
activates a boundary once its pins are resolved.

This module specifies operations as an instance of the durable job
(`Hub.Job`), and adds the three things an operation has beyond a job.

## An operation is a job

```text
 operation state   job phase
 ---------------   ------------------------------------------
 pending           blocked | pending | retry
 running           claimed (owner, expiry, claim number)
 succeeded         succeeded
 failed            dead (exhausted | upstream)
 cancelled         dead (abandoned)
```

Everything `Hub.Job` proves therefore holds of operations: a claim has an
owner and an expiry, the owner renews it by heartbeat, a claim that expires
is reclaimed under a new claim number, the previous owner's completion is
refused, attempts and claims are bounded, a terminal row never changes, and
a terminal row is pruned after its retention. A `running` row with a start
time, no owner, and no renewal has none of these properties;
`Hub.Job.Ownerless.ownerless_dilemma` shows it must either stick forever or
run twice, and `Hub.Control.Counterexample` replays the lost update it
permits.

## What an operation adds

**It is bound to an exact target generation.** An operation is created for
one resource at the generation that resource's desired state had at that
moment. When the desired state moves, the operation is stale: none of its
actions is accepted (`advance_fences_children`) and it is left to be
cancelled or to fail. A new plan creates a new operation.

**Every child action carries the operation's claim.** A controller that
holds an operation performs *child actions*: the writes that reconcile a
route, move a pin, record a probe result, activate a revision. Each child
action names the operation and the claim number its controller was given,
and the transaction that performs it first locks the operation row with a
no-op update `WHERE id = :op AND claims = :claim AND state = 'running'`,
checked for one affected row. A controller that was taken over, cancelled,
or whose operation already settled therefore cannot write anything
(`reclaim_fences_children`, `settled_refuses_children`), and the recorded
actions of one operation are ordered by claim: once a later claim has acted,
no earlier claim's action lands after it (`children_by_rising_claims`).
Fencing only the final completion leaves every intermediate write
unprotected.

**Boundary activation waits for its pins.** The operation that activates a
revision lists the pin-resolution jobs of every sealed pin as its
prerequisites. `Hub.Job` releases a blocked row only when every prerequisite
*succeeded*, so the activating action can only be performed after every pin
job recorded that its pin was moved or released
(`acted_after_prerequisites`). A pin job that is cancelled or exhausted
never releases the activation; the activation is cascaded to failed instead.

**Cancel and retry are exactly-once per idempotency key.** `cancel` and
`retry` each insert a row keyed by (operation, idempotency key) in the
transaction that changes the operation. A repeat of the key is refused and
answered from the stored row (`mutation_key_once`,
`mutation_recorded_forever`). `cancel` records the operation as cancelled.
`retry` leaves the failed operation as it is, since a terminal row never
changes, and creates one successor bound to the target's current generation
with the same prerequisites; an operation has at most one successor
(`second_retry_refused`).

## What backs each guard

`guards` lists them. The claim, heartbeat, completion, failure, lapse, and
cancel guards are predicates on the operation row the statement updates
(`Hub.Job`). A child action's guard is the lock on the operation row taken by
the first statement of its batch, and the target generation is compared on
the resource row the action writes. Mutation keys and operation ids are
unique keys.

## Theorems

* `Timing.operation_valid`: the deployed constants satisfy the job's
  inequalities.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Inv.step`, `Inv.reach`: the invariant, including the job invariant, holds
  in every reachable state.
* `child_by_current_claim`: an accepted child action is by the operation's
  current claim, on a running operation, at the target's current generation.
* `reclaim_fences_children`, `settled_refuses_children`,
  `advance_fences_children`: a superseded controller, a settled operation,
  and a stale operation cannot act.
* `children_by_rising_claims`: recorded actions of an operation are ordered
  by claim.
* `acted_after_prerequisites`: an operation acts only after every
  prerequisite succeeded.
* `mutation_key_once`, `mutation_recorded_forever`, `second_retry_refused`:
  cancel and retry are exactly-once per key, and a failed operation has one
  successor.
* `can_cancel`, `claimable_can_succeed`, `running_can_exit`,
  `terminal_can_be_pruned`: every operation has an exit.
* `work_cannot_submit_or_abandon`: a controller step can neither create nor
  cancel an operation; those have their own keyed steps.
-/

namespace Hub.Control.Operation

open Hub

/-! ## Rows -/

/-- What an operation does. -/
inductive Kind where
  /-- Reconcile a resource against its desired state (a route, a domain
  probe, a credential check). -/
  | reconcile
  /-- Resolve one sealed pin by moving or releasing it. -/
  | pin
  /-- Activate a revision once the pins it waits for are resolved. -/
  | activate
  deriving DecidableEq, Repr

/-- What an operation is for. -/
structure Payload (κ : Type) where
  /-- What the operation does. -/
  kind : Kind
  /-- The resource it acts on. -/
  target : κ
  /-- The desired generation of the target the operation was created for. -/
  generation : Nat
  deriving DecidableEq, Repr

/-- What a succeeded operation recorded. -/
inductive Result where
  /-- The work was done. -/
  | done
  /-- A pin was moved to the new revision. -/
  | moved
  /-- A pin was released. -/
  | released
  deriving DecidableEq, Repr

/-- One recorded child action. Proof bookkeeping for the writes a controller
makes on behalf of an operation. -/
structure Child (κ : Type) where
  /-- The operation the action was performed for. -/
  op : Nat
  /-- The claim number the acting controller presented. -/
  claim : Nat
  /-- The resource written. -/
  target : κ
  /-- The generation written against. -/
  generation : Nat
  deriving DecidableEq, Repr

/-- What an idempotent lifecycle request did. -/
inductive Mutation where
  /-- It cancelled the operation. -/
  | cancelled
  /-- It retried the operation by creating this successor. -/
  | retried (successor : Nat)
  deriving DecidableEq, Repr

/-- The operation table and what it coordinates. -/
structure State (κ ω ι : Type) where
  /-- The operation rows. -/
  jobs : Job.State Nat ω Result (Payload κ)
  /-- The next operation id. Ids are never reused. -/
  next : Nat
  /-- Each resource's current desired generation. -/
  desired : κ → Nat
  /-- Every child action performed, newest first. -/
  children : List (Child κ)
  /-- Lifecycle requests by (operation, idempotency key). -/
  mutations : Map (Nat × ι) Mutation
  /-- The successor of each retried operation. -/
  successor : Map Nat Nat

/-- No operations, every resource at generation zero. -/
def State.initial {κ ω ι : Type} : State κ ω ι :=
  { jobs := Job.State.initial, next := 0, desired := fun _ => 0, children := [],
    mutations := Map.empty, successor := Map.empty }

/-- One step of the control plane, a controller, or an operator. -/
inductive Event (κ ω ι : Type) where
  /-- A plan's apply creates an operation for a target at its current
  desired generation, waiting for the listed operations. -/
  | submit (kind : Kind) (target : κ) (needs : List Nat)
  /-- A controller or scheduler step of the job protocol: release, claim,
  heartbeat, complete, fail, lapse, cascade, prune, crash. -/
  | work (step : Job.Event Nat ω Result (Payload κ))
  /-- A controller performs one child action under its claim. -/
  | child (op : Nat) (claim : Nat)
  /-- The target's desired state moves to a new generation. -/
  | advance (target : κ)
  /-- An operator cancels the operation, with an idempotency key. -/
  | cancel (op : Nat) (key : ι) (now : Nat)
  /-- An operator retries a failed or cancelled operation, with an
  idempotency key. -/
  | retry (op : Nat) (key : ι)

/-- The deployed operation constants: a 120 second claim renewed by
heartbeat, retry delays doubling from 10 seconds to an hour, 6 attempts, at
most 18 claims, kept 7 days. -/
def Timing.operation : Job.Timing :=
  { lease := 120, backoffBase := 10, backoffCap := 3600, maxAttempts := 6, maxClaims := 18,
    retention := 7 * 86400 }

/-- The operation constants satisfy the job's inequalities. -/
theorem Timing.operation_valid : Timing.operation.Valid :=
  ⟨by decide, by decide, by decide, by decide, by decide⟩

variable {κ ω ι : Type} [DecidableEq κ] [DecidableEq ι]

/-! ## Guards -/

/-- Whether a job step is one a controller or the scheduler takes through
`work`. Creating an operation and cancelling one have their own steps. -/
def workerStep : Job.Event Nat ω Result (Payload κ) → Bool
  | .submit _ _ _ => false
  | .abandon _ _ => false
  | _ => true

/-- Whether a row is bound to its target's current desired generation. -/
def bound (desired : κ → Nat) (j : Job.Job Nat ω Result (Payload κ)) : Bool :=
  decide (desired j.payload.target = j.payload.generation)

/-- Whether a row may act under a claim number: the claim is current, the row
is running, and the target has not moved. -/
def mayAct (desired : κ → Nat) (claim : Nat) (j : Job.Job Nat ω Result (Payload κ)) : Bool :=
  Job.owned claim j && bound desired j

/-- The first row with an identity. -/
def State.find (s : State κ ω ι) (op : Nat) : Option (Job.Job Nat ω Result (Payload κ)) :=
  s.jobs.find op

/-- The submit a retry of a row performs: a new row for the same work at the
target's current generation, with the same prerequisites. -/
def resubmit (s : State κ ω ι) (j : Job.Job Nat ω Result (Payload κ)) :
    Job.Event Nat ω Result (Payload κ) :=
  .submit s.next { j.payload with generation := s.desired j.payload.target } j.needs

/-- When a step may happen.

* `submit`: the prerequisites are operations. The id is the next id.
* `work`: the job protocol allows the step.
* `child`: the operation is running under this claim number and its target is
  at the generation the operation was created for.
* `advance`: always.
* `cancel`: the key is unused for this operation and the operation is not
  terminal.
* `retry`: the key is unused for this operation, the operation is failed or
  cancelled, and it has no successor. -/
def Allowed (tm : Job.Timing) (s : State κ ω ι) : Event κ ω ι → Prop
  | .submit kind target needs =>
    Job.Allowed tm s.jobs (.submit s.next ⟨kind, target, s.desired target⟩ needs)
  | .work step => workerStep step = true ∧ Job.Allowed tm s.jobs step
  | .child op claim => Job.Has s.jobs op (mayAct s.desired claim)
  | .advance _ => True
  | .cancel op key _ =>
    s.mutations (op, key) = none ∧ Job.Has s.jobs op (fun j => !j.phase.terminal)
  | .retry op key =>
    s.mutations (op, key) = none ∧ s.successor op = none ∧
      Job.Has s.jobs op (fun j => j.phase.isDead)

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Job.Timing) (s : State κ ω ι) (e : Event κ ω ι) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Job.Timing) (s : State κ ω ι) : Event κ ω ι → State κ ω ι
  | .submit kind target needs =>
    { s with
      jobs := Job.apply tm s.jobs (.submit s.next ⟨kind, target, s.desired target⟩ needs)
      next := s.next + 1 }
  | .work step => { s with jobs := Job.apply tm s.jobs step }
  | .child op claim =>
    match s.find op with
    | none => s
    | some j =>
      { s with children := ⟨op, claim, j.payload.target, j.payload.generation⟩ :: s.children }
  | .advance target =>
    { s with desired := fun k => if k = target then s.desired k + 1 else s.desired k }
  | .cancel op key now =>
    { s with
      jobs := Job.apply tm s.jobs (.abandon op now)
      mutations := s.mutations.set (op, key) .cancelled }
  | .retry op key =>
    match s.find op with
    | none => s
    | some j =>
      { s with
        jobs := Job.apply tm s.jobs (resubmit s j)
        next := s.next + 1
        mutations := s.mutations.set (op, key) (.retried s.next)
        successor := s.successor.set op s.next }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Job.Timing) (s t : State κ ω ι) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The job protocol refuses the step, for its reason. -/
  | job (why : Job.Refusal)
  /-- Work: the step is a submit or an abandon, which have their own
  steps. -/
  | notWorkerStep
  /-- No operation has this id. -/
  | noSuchOperation
  /-- Child: the operation is not running under this claim number. The
  controller was taken over, or the operation settled or was cancelled. -/
  | claimLost
  /-- Child: the target's desired state has moved past the generation the
  operation was created for. -/
  | staleGeneration
  /-- Cancel or retry: the idempotency key was used for this operation. The
  stored outcome answers the request. -/
  | keyReplayed
  /-- Cancel: the operation is already terminal. -/
  | alreadyTerminal
  /-- Retry: the operation is not failed or cancelled. -/
  | notFailed
  /-- Retry: the operation already has a successor. -/
  | alreadyRetried
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (tm : Job.Timing) (s : State κ ω ι) : Event κ ω ι → Refusal
  | .submit kind target needs =>
    .job (Job.reason tm s.jobs (.submit s.next ⟨kind, target, s.desired target⟩ needs))
  | .work step => if workerStep step then .job (Job.reason tm s.jobs step) else .notWorkerStep
  | .child op claim =>
    match s.find op with
    | none => .noSuchOperation
    | some j => if Job.owned claim j then .staleGeneration else .claimLost
  | .advance _ => .noSuchOperation
  | .cancel op key _ =>
    if s.mutations (op, key) ≠ none then .keyReplayed
    else
      match s.find op with
      | none => .noSuchOperation
      | some _ => .alreadyTerminal
  | .retry op key =>
    if s.mutations (op, key) ≠ none then .keyReplayed
    else
      match s.find op with
      | none => .noSuchOperation
      | some j => if j.phase.isDead then .alreadyRetried else .notFailed

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Job.Timing) (s : State κ ω ι) (e : Event κ ω ι) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

variable {tm : Job.Timing}

omit [DecidableEq κ] [DecidableEq ι] in
/-- A step the check accepts is allowed. -/
theorem check_sound {s : State κ ω ι} {e : Event κ ω ι} (accepted : check tm s e = .ok ()) :
    Allowed tm s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

omit [DecidableEq κ] [DecidableEq ι] in
/-- An allowed step is accepted. -/
theorem check_complete {s : State κ ω ι} {e : Event κ ω ι} (allowed : Allowed tm s e) :
    check tm s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (tm : Job.Timing) (s : State κ ω ι) :
    List (Event κ ω ι) → List (Except Refusal Unit) × State κ ω ι
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (.ok () :: (trace tm (apply tm s e) rest).1, (trace tm (apply tm s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event κ ω ι)) (s : State κ ω ι), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the operation transactions. -/
def guards : List GuardDecl :=
  [ { transition := "submit", guard := "every prerequisite is an operation",
      backing := .lockedRow, row := "foreign key from the prerequisite edge to the operation" },
    { transition := "work", guard := "the job protocol's guard on the row",
      backing := .compareAndSwap, row := "topology_operations (state, claims, lease_expires_at)" },
    { transition := "child", guard := "the operation is running under this claim number",
      backing := .lockedRow,
      row := "topology_operations, no-op update WHERE claims = :claim AND state = 'running'" },
    { transition := "child", guard := "the target is at the operation's generation",
      backing := .compareAndSwap, row := "the resource row the action writes (desired_generation)" },
    { transition := "cancel", guard := "the key is unused for this operation",
      backing := .uniqueKey, row := "topology_operation_mutations (operation_id, idempotency_key)" },
    { transition := "cancel", guard := "the operation is not terminal",
      backing := .compareAndSwap, row := "topology_operations.state" },
    { transition := "retry", guard := "the key is unused for this operation",
      backing := .uniqueKey, row := "topology_operation_mutations (operation_id, idempotency_key)" },
    { transition := "retry", guard := "the operation is failed or cancelled and has no successor",
      backing := .compareAndSwap, row := "topology_operations (state, retried_by IS NULL)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (tm : Job.Timing) (s : State κ ω ι) : Prop where
  /-- The operation rows satisfy the job invariant. -/
  rows : Job.Inv tm s.jobs
  /-- Every operation id in use is below the next id. -/
  ids_lt : ∀ j ∈ s.jobs.jobs, j.id < s.next
  /-- Every recorded action names an id below the next id. -/
  children_lt : ∀ c ∈ s.children, c.op < s.next
  /-- No recorded action carries a claim number its operation has not
  reached. -/
  child_claim : ∀ c ∈ s.children, ∀ j ∈ s.jobs.jobs, j.id = c.op → c.claim ≤ j.claims
  /-- The recorded actions of one operation are ordered by claim. -/
  child_order : s.children.Pairwise fun newer older =>
    newer.op = older.op → older.claim ≤ newer.claim

omit [DecidableEq κ] [DecidableEq ι] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv tm (State.initial : State κ ω ι) :=
  { rows := Job.Inv.initial tm
    ids_lt := fun _ h => nomatch h
    children_lt := fun _ h => nomatch h
    child_claim := fun _ h => nomatch h
    child_order := .nil }

/-- Every row after comes from a row before with the same identity and no
greater claim number. -/
def Moves (a b : Job.State Nat ω Result (Payload κ)) : Prop :=
  ∀ j' ∈ b.jobs, ∃ j ∈ a.jobs, j'.id = j.id ∧ j.claims ≤ j'.claims

omit [DecidableEq κ] in
/-- A lawful row transition creates no row and lowers no claim number. -/
theorem moves_update (a : Job.State Nat ω Result (Payload κ)) (id : Nat)
    {f : Job.Job Nat ω Result (Payload κ) → Job.Job Nat ω Result (Payload κ)}
    (lawful : Job.Lawful tm a.jobs f) : Moves a (a.update id f) := by
  intro j' hj'
  obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
  have law := Job.touch_lawful lawful id
  exact ⟨j, hj, law.id j, law.claims j⟩

omit [DecidableEq κ] in
/-- A worker step or an abandon creates no row and lowers no claim number. -/
theorem moves_job (valid : tm.Valid) (a : Job.State Nat ω Result (Payload κ))
    (step : Job.Event Nat ω Result (Payload κ))
    (kept : ∀ id payload needs, step ≠ .submit id payload needs) :
    Moves a (Job.apply tm a step) := by
  cases step with
  | submit id payload needs => exact absurd rfl (kept id payload needs)
  | release id => exact moves_update (tm := tm) a id (Job.releaseRow_lawful a.jobs)
  | claim id worker now => exact moves_update (tm := tm) a id (Job.claimRow_lawful valid a.jobs worker now)
  | heartbeat id claim now => exact moves_update (tm := tm) a id (Job.beatRow_lawful a.jobs claim now)
  | complete id claim result now =>
    exact moves_update (tm := tm) a id (Job.completeRow_lawful a.jobs claim result now)
  | fail id claim now => exact moves_update (tm := tm) a id (Job.failRow_lawful a.jobs claim now)
  | lapse id now => exact moves_update (tm := tm) a id (Job.lapseRow_lawful a.jobs now)
  | cascade id now => exact moves_update (tm := tm) a id (Job.cascadeRow_lawful a.jobs now)
  | abandon id now => exact moves_update (tm := tm) a id (Job.abandonRow_lawful a.jobs now)
  | prune id now =>
    intro j' hj'
    simp only [Job.apply, List.mem_filter] at hj'
    exact ⟨j', hj'.1, rfl, Nat.le_refl _⟩
  | crash worker => exact fun j' hj' => ⟨j', hj', rfl, Nat.le_refl _⟩

omit [DecidableEq κ] [DecidableEq ι] in
/-- Replacing the rows by rows that come from them keeps the invariant. -/
theorem Inv.moved {s : State κ ω ι} (inv : Inv tm s) {jobs : Job.State Nat ω Result (Payload κ)}
    (rows : Job.Inv tm jobs) (moves : Moves s.jobs jobs) : Inv tm { s with jobs := jobs } := by
  refine ⟨rows, ?_, inv.children_lt, ?_, inv.child_order⟩
  · intro j' hj'
    obtain ⟨j, hj, same, _⟩ := moves j' hj'
    exact same ▸ inv.ids_lt j hj
  · intro c hc j' hj' named
    obtain ⟨j, hj, same, grew⟩ := moves j' hj'
    exact Nat.le_trans (inv.child_claim c hc j hj (same ▸ named)) grew

omit [DecidableEq κ] [DecidableEq ι] in
/-- Creating an operation under the next id keeps the invariant. -/
theorem Inv.submitted {s : State κ ω ι} (inv : Inv tm s) {payload : Payload κ} {needs : List Nat}
    (allowed : Job.Allowed tm s.jobs (.submit s.next payload needs)) :
    Inv tm { s with jobs := Job.apply tm s.jobs (.submit s.next payload needs),
                    next := s.next + 1 } := by
  refine ⟨inv.rows.submit allowed, ?_, ?_, ?_, inv.child_order⟩
  · intro j hj
    simp only [Job.apply, List.mem_append, List.mem_singleton] at hj
    rcases hj with hj | rfl
    · exact Nat.lt_succ_of_lt (inv.ids_lt j hj)
    · exact Nat.lt_succ_self _
  · exact fun c hc => Nat.lt_succ_of_lt (inv.children_lt c hc)
  · intro c hc j hj named
    simp only [Job.apply, List.mem_append, List.mem_singleton] at hj
    rcases hj with hj | rfl
    · exact inv.child_claim c hc j hj named
    · exact absurd named (Nat.ne_of_gt (inv.children_lt c hc))

omit [DecidableEq κ] [DecidableEq ι] in
/-- A row found by identity is in the table and has that identity. -/
theorem find_mem {s : State κ ω ι} {op : Nat} {j : Job.Job Nat ω Result (Payload κ)}
    (found : s.find op = some j) : j ∈ s.jobs.jobs ∧ j.id = op := by
  simp only [State.find, Job.State.find] at found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

omit [DecidableEq κ] [DecidableEq ι] in
/-- In a table with unique identities, the row found by identity is the row
with that identity. -/
theorem find_of_mem {s : State κ ω ι} (rows : Job.Inv tm s.jobs)
    {j : Job.Job Nat ω Result (Payload κ)} (hj : j ∈ s.jobs.jobs) : s.find j.id = some j := by
  cases found : s.find j.id with
  | none =>
    simp only [State.find, Job.State.find, List.find?_eq_none] at found
    exact absurd (found j hj) (by simp)
  | some k =>
    obtain ⟨hk, same⟩ := find_mem found
    rw [Job.unique_row rows.ids_unique hk hj same]

/-- Every step keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State κ ω ι} (inv : Inv tm s) (step : Step tm s t) :
    Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | submit kind target needs => exact inv.submitted allowed
  | work step =>
    obtain ⟨worker, ok⟩ := allowed
    refine inv.moved (inv.rows.step valid ⟨step, ok, rfl⟩) (moves_job valid s.jobs step ?_)
    rintro id payload needs rfl
    cases worker
  | child op claim =>
    obtain ⟨j, hj, rfl, may⟩ := allowed
    simp only [apply, find_of_mem inv.rows hj]
    have mine : j.claims = claim := by
      simp only [mayAct, Bool.and_eq_true, Job.owned] at may
      have := may.1
      split at this
      · simpa using this
      · cases this
    refine ⟨inv.rows, inv.ids_lt, ?_, ?_, ?_⟩
    · intro c hc
      rcases List.mem_cons.mp hc with rfl | hc
      · exact inv.ids_lt j hj
      · exact inv.children_lt c hc
    · intro c hc k hk named
      rcases List.mem_cons.mp hc with rfl | hc
      · rw [Job.unique_row inv.rows.ids_unique hk hj named, mine]
        exact Nat.le_refl _
      · exact inv.child_claim c hc k hk named
    · refine List.pairwise_cons.mpr ⟨?_, inv.child_order⟩
      intro c hc same
      exact mine ▸ inv.child_claim c hc j hj same
  | advance target => exact ⟨inv.rows, inv.ids_lt, inv.children_lt, inv.child_claim, inv.child_order⟩
  | cancel op key now =>
    have ok : Job.Allowed tm s.jobs (.abandon op now) := allowed.2
    have := inv.moved (inv.rows.step valid ⟨_, ok, rfl⟩)
      (moves_job valid s.jobs (.abandon op now) (fun _ _ _ h => nomatch h))
    exact ⟨this.rows, this.ids_lt, this.children_lt, this.child_claim, this.child_order⟩
  | retry op key =>
    obtain ⟨_, _, j, hj, rfl, _⟩ := allowed
    simp only [apply, find_of_mem inv.rows hj]
    have ok : Job.Allowed tm s.jobs (resubmit s j) :=
      ⟨fun k hk => Nat.ne_of_lt (inv.ids_lt k hk), inv.rows.needs_exist j hj⟩
    have := inv.submitted ok
    exact ⟨this.rows, this.ids_lt, this.children_lt, this.child_claim, this.child_order⟩

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach (valid : tm.Valid) {s t : State κ ω ι} (run : Star (Step tm) s t)
    (inv : Inv tm s) : Inv tm t :=
  Star.invariant (inv := Inv tm) (fun _ _ i st => i.step valid st) run inv

/-! ## Fenced child actions -/

omit [DecidableEq κ] [DecidableEq ι] in
/-- An accepted child action is by the operation's current claim, on a
running operation, with the target at the generation the operation was
created for. -/
theorem child_by_current_claim {s : State κ ω ι} {op claim : Nat}
    (allowed : Allowed tm s (.child op claim)) :
    ∃ j ∈ s.jobs.jobs, j.id = op ∧ j.claims = claim ∧
      (∃ owner expires, j.phase = .claimed owner expires) ∧
      s.desired j.payload.target = j.payload.generation := by
  obtain ⟨j, hj, same, may⟩ := allowed
  simp only [mayAct, Bool.and_eq_true, Job.owned, bound, decide_eq_true_eq] at may
  obtain ⟨own, current⟩ := may
  cases hp : j.phase with
  | claimed owner expires =>
    rw [hp] at own
    exact ⟨j, hj, same, by simpa using own, ⟨owner, expires, hp⟩, current⟩
  | _ => rw [hp] at own; cases own

/-- After another controller reclaims an operation, the previous controller's
child actions are refused, whatever the clocks were and whether or not the
previous controller is still running. -/
theorem reclaim_fences_children (valid : tm.Valid) {s : State κ ω ι} (inv : Inv tm s)
    {j : Job.Job Nat ω Result (Payload κ)} (hj : j ∈ s.jobs.jobs) {worker : ω} {now : Nat}
    (reclaim : Allowed tm s (.work (.claim j.id worker now))) :
    ¬ Allowed tm (apply tm s (.work (.claim j.id worker now))) (.child j.id j.claims) := by
  have fenced :=
    (Job.reclaim_fences_old_owner valid inv.rows hj reclaim.2 Result.done 0).1
  rintro ⟨k, hk, same, may⟩
  simp only [mayAct, Bool.and_eq_true] at may
  exact fenced ⟨k, hk, same, may.1⟩

omit [DecidableEq κ] [DecidableEq ι] in
/-- No child action is accepted for an operation that is not running: after
it succeeded, failed, or was cancelled, a controller still holding it cannot
write. -/
theorem settled_refuses_children {s : State κ ω ι} (inv : Inv tm s)
    {j : Job.Job Nat ω Result (Payload κ)} (hj : j ∈ s.jobs.jobs)
    (idle : ∀ worker expires, j.phase ≠ .claimed worker expires) (claim : Nat) :
    ¬ Allowed tm s (.child j.id claim) := by
  have refused := (Job.settled_refuses_owner inv.rows hj idle claim Result.done 0).1
  rintro ⟨k, hk, same, may⟩
  simp only [mayAct, Bool.and_eq_true] at may
  exact refused ⟨k, hk, same, may.1⟩

/-- When a target's desired state moves, every operation bound to the
generation it had can no longer act: its child actions are refused. -/
theorem advance_fences_children {s : State κ ω ι} (inv : Inv tm s)
    {j : Job.Job Nat ω Result (Payload κ)} (hj : j ∈ s.jobs.jobs)
    (current : s.desired j.payload.target = j.payload.generation) (claim : Nat) :
    ¬ Allowed tm (apply tm s (.advance j.payload.target)) (.child j.id claim) := by
  rintro ⟨k, hk, same, may⟩
  have isJ : k = j := Job.unique_row inv.rows.ids_unique hk hj same
  subst isJ
  simp only [mayAct, bound, apply, Bool.and_eq_true, decide_eq_true_eq, ↓reduceIte] at may
  omega

omit [DecidableEq κ] [DecidableEq ι] in
/-- The recorded actions of one operation are ordered by claim: an action
recorded after another, for the same operation, carries a claim number at
least as large. Once a later claim has acted, no earlier claim's action
lands. -/
theorem children_by_rising_claims {s : State κ ω ι} (inv : Inv tm s) :
    s.children.Pairwise fun newer older => newer.op = older.op → older.claim ≤ newer.claim :=
  inv.child_order

omit [DecidableEq κ] [DecidableEq ι] in
/-- An operation acts only after every operation it waits for has succeeded.
The action that activates a boundary revision is therefore performed only
after every pin-resolution job it lists recorded its pin moved or
released. -/
theorem acted_after_prerequisites {s : State κ ω ι} (inv : Inv tm s) {op claim : Nat}
    (allowed : Allowed tm s (.child op claim)) :
    ∃ j ∈ s.jobs.jobs, j.id = op ∧ Job.Supplied s.jobs.jobs j := by
  obtain ⟨j, hj, same, _, ⟨owner, expires, running⟩, _⟩ := child_by_current_claim allowed
  have wf := inv.rows.wf j hj
  simp only [Job.Wf, running] at wf
  exact ⟨j, hj, same, Job.ran_after_prerequisites inv.rows hj wf.2.2.1⟩

/-! ## Cancel and retry once per key -/

/-- After a cancel or retry is accepted, its key is recorded for its
operation, and a repeat of either request with that key is refused. -/
theorem mutation_key_once {s : State κ ω ι} (inv : Inv tm s) {e : Event κ ω ι} {op : Nat}
    {key : ι} (is : (∃ now, e = .cancel op key now) ∨ e = .retry op key)
    (allowed : Allowed tm s e) (now : Nat) :
    (apply tm s e).mutations (op, key) ≠ none ∧
      ¬ Allowed tm (apply tm s e) (.cancel op key now) ∧
      ¬ Allowed tm (apply tm s e) (.retry op key) := by
  have recorded : (apply tm s e).mutations (op, key) ≠ none := by
    rcases is with ⟨at_, rfl⟩ | rfl
    · simp [apply]
    · obtain ⟨_, _, j, hj, rfl, _⟩ := allowed
      simp [apply, find_of_mem inv.rows hj]
  exact ⟨recorded, fun h => recorded h.1, fun h => recorded h.1⟩

/-- One step never changes or forgets a recorded lifecycle request. -/
theorem mutation_step {s t : State κ ω ι} (step : Step tm s t) {op : Nat} {key : ι}
    {m : Mutation} (recorded : s.mutations (op, key) = some m) :
    t.mutations (op, key) = some m := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | submit kind target needs => exact recorded
  | work step => exact recorded
  | child op' claim => simp only [apply]; cases s.find op' <;> exact recorded
  | advance target => exact recorded
  | cancel op' key' now =>
    have other : (op, key) ≠ (op', key') := fun eq => by
      rw [eq, allowed.1] at recorded; cases recorded
    simpa [apply, Map.set_other _ _ other] using recorded
  | retry op' key' =>
    have other : (op, key) ≠ (op', key') := fun eq => by
      rw [eq, allowed.1] at recorded; cases recorded
    simp only [apply]
    cases s.find op' with
    | none => exact recorded
    | some j => simpa [Map.set_other _ _ other] using recorded

/-- A recorded cancel or retry answers every later repeat of its key: the
stored outcome, including the successor a retry created, never changes. -/
theorem mutation_recorded_forever {s t : State κ ω ι} (run : Star (Step tm) s t) {op : Nat}
    {key : ι} {m : Mutation} (recorded : s.mutations (op, key) = some m) :
    t.mutations (op, key) = some m := by
  induction run with
  | refl => exact recorded
  | tail _ step ih => exact mutation_step step ih

/-- A retried operation has its successor recorded, and a second retry, under
any key, is refused: one failed operation has at most one successor. -/
theorem second_retry_refused {s : State κ ω ι} (inv : Inv tm s) {op : Nat} {key : ι}
    (allowed : Allowed tm s (.retry op key)) (other : ι) :
    (apply tm s (.retry op key)).successor op = some s.next ∧
      ¬ Allowed tm (apply tm s (.retry op key)) (.retry op other) := by
  obtain ⟨_, _, j, hj, rfl, _⟩ := allowed
  have recorded : (apply tm s (.retry j.id key)).successor j.id = some s.next := by
    simp [apply, find_of_mem inv.rows hj]
  exact ⟨recorded, fun h => by rw [h.2.1] at recorded; cases recorded⟩

/-! ## Every operation has an exit -/

/-- Any operation that is not terminal can be cancelled, in one step,
whatever state it is in. -/
theorem can_cancel {s : State κ ω ι} {j : Job.Job Nat ω Result (Payload κ)}
    (hj : j ∈ s.jobs.jobs) (live : j.phase.terminal = false) {key : ι}
    (unused : s.mutations (j.id, key) = none) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs.jobs, j'.id = j.id ∧ j'.phase = .dead .abandoned) s := by
  refine CanReach.after ⟨.cancel j.id key 0, ⟨unused, j, hj, rfl, by simp [live]⟩, rfl⟩
    (CanReach.now ⟨Job.abandonRow 0 j, Job.mem_update_of hj _, ?_, ?_⟩)
  · simp [Job.abandonRow, live]
  · simp [Job.abandonRow, live]

/-- An operation that may be claimed can be claimed and completed, by any
controller. -/
theorem claimable_can_succeed {s : State κ ω ι} {j : Job.Job Nat ω Result (Payload κ)}
    (hj : j ∈ s.jobs.jobs) {now : Nat} (can : Job.claimable tm now j = true) (worker : ω)
    (result : Result) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs.jobs, j'.id = j.id ∧ j'.phase = .succeeded result) s := by
  let s₁ : State κ ω ι := apply tm s (.work (.claim j.id worker now))
  have id₁ : (Job.claimRow tm worker now j).id = j.id := by simp [Job.claimRow, can]
  have own₁ : Job.owned (j.claims + 1) (Job.claimRow tm worker now j) = true := by
    simp [Job.claimRow, can, Job.owned]
  have in₁ : Job.claimRow tm worker now j ∈ s₁.jobs.jobs := Job.mem_update_of hj _
  have step₁ : Step tm s s₁ := ⟨.work (.claim j.id worker now), ⟨rfl, j, hj, rfl, can⟩, rfl⟩
  have step₂ : Step tm s₁ (apply tm s₁ (.work (.complete j.id (j.claims + 1) result now))) :=
    ⟨.work (.complete j.id (j.claims + 1) result now), ⟨rfl, _, in₁, id₁, own₁⟩, rfl⟩
  refine CanReach.after step₁ (CanReach.after step₂ (CanReach.now
    ⟨Job.completeRow (j.claims + 1) result now (Job.claimRow tm worker now j), ?_, ?_, ?_⟩))
  · exact id₁ ▸ Job.mem_update_of in₁ (Job.completeRow (j.claims + 1) result now)
  · simp [Job.completeRow, own₁, id₁]
  · simp [Job.completeRow, own₁]

/-- A running operation reaches a terminal state without its controller and
without an operator. If it has claims left, any controller whose clock
reaches the expiry reclaims and completes it; if it has none, a reaper
records it failed. This is the exit a pin-resolution job left `running` by a
dead controller needs. -/
theorem running_can_exit {s : State κ ω ι} {j : Job.Job Nat ω Result (Payload κ)}
    (hj : j ∈ s.jobs.jobs) {owner : ω} {expires : Nat}
    (running : j.phase = .claimed owner expires) (worker : ω) (result : Result) :
    CanReach (Step tm)
      (fun t => ∃ j' ∈ t.jobs.jobs, j'.id = j.id ∧ j'.phase.terminal = true) s := by
  by_cases left : j.claims < tm.maxClaims
  · have can : Job.claimable tm expires j = true := by simp [Job.claimable, running, left]
    obtain ⟨t, run, j', hj', same, done⟩ := claimable_can_succeed hj can worker result
    exact ⟨t, run, j', hj', same, by simp [done, Job.Phase.terminal]⟩
  · have out : Job.lapsedOut tm expires j = true := by
      simp only [Job.lapsedOut, running, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Nat.le_refl _, Nat.le_of_not_lt left⟩
    refine CanReach.after ⟨.work (.lapse j.id expires), ⟨rfl, j, hj, rfl, out⟩, rfl⟩
      (CanReach.now ⟨Job.lapseRow tm expires j, Job.mem_update_of hj _, ?_, ?_⟩)
    · simp [Job.lapseRow, out]
    · simp [Job.lapseRow, out, Job.Phase.terminal]

/-- A terminal operation that no operation waits for is deleted once a
reaper's clock passes its retention. Finished operations do not
accumulate. -/
theorem terminal_can_be_pruned {s : State κ ω ι} (inv : Inv tm s)
    {j : Job.Job Nat ω Result (Payload κ)} (hj : j ∈ s.jobs.jobs)
    (done : j.phase.terminal = true) (unlisted : Job.referenced s.jobs.jobs j.id = false) :
    CanReach (Step tm) (fun t => ∀ j' ∈ t.jobs.jobs, j'.id ≠ j.id) s := by
  have wf := inv.rows.wf j hj
  have stamped : ∃ at_, j.finished = some at_ := by
    cases hp : j.phase <;> simp_all [Job.Wf, Job.Phase.terminal, Option.isSome_iff_exists]
  obtain ⟨at_, hf⟩ := stamped
  have can : Job.prunable tm (at_ + tm.retention) j = true := by simp [Job.prunable, done, hf]
  refine CanReach.after
    ⟨.work (.prune j.id (at_ + tm.retention)), ⟨rfl, ⟨j, hj, rfl, can⟩, unlisted⟩, rfl⟩
    (CanReach.now ?_)
  intro j' hj' same
  simp only [apply, Job.apply, List.mem_filter] at hj'
  have isJ : j' = j := Job.unique_row inv.rows.ids_unique hj'.1 hj same
  subst isJ
  simp [can] at hj'

/-! ## What a controller cannot do through its own steps -/

omit [DecidableEq κ] [DecidableEq ι] in
/-- Creating and cancelling an operation are not controller steps. A raw job
submit or abandon presented as controller work is refused in every state, so
an operation is only ever created by `submit` or `retry` under the next id,
and only ever cancelled by `cancel` under an idempotency key that records
it. -/
theorem work_cannot_submit_or_abandon (tm : Job.Timing) (s : State κ ω ι) (id : Nat) :
    (∀ now, ¬ Allowed tm s (.work (.abandon id now))) ∧
      ∀ payload needs, ¬ Allowed tm s (.work (.submit id payload needs)) :=
  ⟨fun _ allowed => by simp [Allowed, workerStep] at allowed,
    fun _ _ allowed => by simp [Allowed, workerStep] at allowed⟩

end Hub.Control.Operation
