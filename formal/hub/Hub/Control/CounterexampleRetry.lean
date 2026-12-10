import Hub.Control.Operation

/-!
# Why a retry is a successor and not a reopened row

`Hub.Control.Operation` specifies `retry` of a failed or cancelled operation
as the creation of a successor bound to the target's *current* generation,
leaving the failed row as it is. The alternative is to reopen the failed row
in place: set it back to pending and keep everything else, including the
generation it was created for. This module shows what that does and what
the successor does instead.

An operation is bound to one generation of its target, and every action it
takes is accepted only while the target is still at that generation
(`Hub.Control.Operation.advance_fences_children`). A row reopened in place
keeps its old binding. If the target's desired state has moved since the
operation was created, which is the usual reason an operator retries after
fixing the configuration, the reopened operation is stale from the moment it
is reopened: every action it attempts is refused, on every claim, forever
(`InPlace.reopened_stale_never_acts`). It can only fail again. Rebinding the
row in place would instead rewrite what a terminal row recorded: the same
operation id would have failed for one generation and succeeded for another,
and a reader holding the failed result could not tell which run it saw.

The successor has neither problem. It is a new row with a new id, bound to
the generation current at the retry (`retry_binds_current_generation`), and
the failed row stays terminal and unchanged.

## Theorems

* `InPlace.reopened_stale_never_acts`: a row reopened in place after its
  target moved never performs an action.
* `InPlace.reopen_after_advance_is_stale`: the concrete run: fail, the target
  moves, reopen, claim; the action is refused.
* `retry_binds_current_generation`: the successor a retry creates is bound to
  the target's current generation.
-/

namespace Hub.Control.Counterexample.InPlace

/-- Where the single operation row is. -/
inductive Phase where
  /-- Waiting to be claimed. -/
  | pending
  /-- Claimed by a controller. -/
  | running
  /-- Failed. -/
  | failed
  deriving DecidableEq, Repr

/-- One operation that is reopened in place, and its target. -/
structure State where
  /-- The target's current desired generation. -/
  desired : Nat
  /-- The generation the operation was created for. Reopening keeps it. -/
  bound : Nat
  /-- Where the operation row is. -/
  phase : Phase
  /-- How many actions the operation has performed. -/
  acted : Nat
  deriving DecidableEq, Repr

/-- One step. -/
inductive Event where
  /-- The target's desired state moves. -/
  | advance
  /-- A controller claims the pending operation. -/
  | claim
  /-- The running operation performs an action. -/
  | act
  /-- The running operation fails. -/
  | fail
  /-- An operator retries: the failed row is set back to pending, as it
  is. -/
  | reopen
  deriving DecidableEq, Repr

/-- When a step may happen. An action needs the target at the operation's
generation, exactly as in the specification. -/
def Allowed (s : State) : Event → Prop
  | .advance => True
  | .claim => s.phase = .pending
  | .act => s.phase = .running ∧ s.desired = s.bound
  | .fail => s.phase = .running
  | .reopen => s.phase = .failed

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. `reopen` changes the phase and nothing else. -/
def apply (s : State) : Event → State
  | .advance => { s with desired := s.desired + 1 }
  | .claim => { s with phase := .running }
  | .act => { s with acted := s.acted + 1 }
  | .fail => { s with phase := .failed }
  | .reopen => { s with phase := .pending }

/-- One step: any allowed event. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Once the target has moved past the operation's generation, an operation
reopened in place never acts again: in every reachable state it has performed
no further action, however often it is reopened and claimed. -/
theorem reopened_stale_never_acts {s t : State} (stale : s.bound < s.desired)
    (run : Star Step s t) : t.acted = s.acted ∧ t.bound < t.desired := by
  induction run with
  | refl => exact ⟨rfl, stale⟩
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    obtain ⟨same, still⟩ := ih
    cases e with
    | advance => exact ⟨same, Nat.lt_succ_of_lt still⟩
    | claim => exact ⟨same, still⟩
    | act => exact absurd allowed.2 (Nat.ne_of_gt still)
    | fail => exact ⟨same, still⟩
    | reopen => exact ⟨same, still⟩

/-- An operation that failed at generation zero, after its target moved. -/
def failedThenMoved : State :=
  { desired := 1, bound := 0, phase := .failed, acted := 0 }

/-- The concrete run: the operator reopens the failed operation and a
controller claims it; the action is refused because the row is still bound
to the old generation. -/
theorem reopen_after_advance_is_stale :
    Allowed failedThenMoved .reopen ∧
      Allowed (apply failedThenMoved .reopen) .claim ∧
      ¬ Allowed (apply (apply failedThenMoved .reopen) .claim) .act := by
  decide

end Hub.Control.Counterexample.InPlace

namespace Hub.Control.Operation

variable {κ ω ι : Type} [DecidableEq κ] [DecidableEq ι]

/-- The successor a retry creates is a new row under the next id, bound to
the generation its target has at the moment of the retry, so it is not stale
when it is created. -/
theorem retry_binds_current_generation (tm : Job.Timing) (s : State κ ω ι) {op : Nat}
    {j : Job.Job Nat ω Result (Payload κ)} (found : s.find op = some j) (key : ι) :
    ∃ successor ∈ (apply tm s (.retry op key)).jobs.jobs,
      successor.id = s.next ∧ successor.payload.target = j.payload.target ∧
        successor.payload.generation = s.desired j.payload.target := by
  simp only [apply, found, resubmit, Job.apply]
  exact ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl, rfl, rfl⟩

end Hub.Control.Operation
