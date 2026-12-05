import Hub.Base
import Hub.Sql.Guard

/-!
# The audit log: append-only, and pruned by age

`Hub.Control.Outbox` proves that every durable mutation gets exactly one
audit record. This module specifies what happens to a record after it is
written: nothing, until it is old enough to delete.

## Design decisions

**Append-only.** There is no step that changes an audit record. A record is
in the log exactly as written until the step that deletes it
(`record_unchanged`).

**Records cite earlier records.** An audit record may name an earlier one
that it cannot be understood without: a revert cites the change-set it
reverts, an apply cites the plan it applied, a dead-letter cites the event.
A citation always points at an existing, older record (`cites_older`).

**Retention is by age and never breaks a citation.** A record may be deleted
once the reaper's clock passes its time plus the retention period, and only
while no retained record cites it. The second condition is a foreign key
from the citing record to the cited one, so the database refuses the delete
that would leave a retained record pointing at nothing
(`citations_intact`, `cited_not_prunable`). Because citations point
backwards in time, the newest records are never cited by anything that
outlives them: a cited record waits only for the records that cite it, which
are younger and expire later, and is then deleted
(`uncited_old_can_be_pruned`). The log does not grow without bound and never
contains a dangling reference.

Retention must be at least as long as the period over which an operator or a
regulator may ask what happened; that number is policy, not part of the
protocol.

## What backs each guard

`guards` lists them. Record identities are a unique key. "The cited record
exists" and "no record cites this one" are the foreign key from a record to
the record it cites.

## Theorems

* `Timing.standard_valid`: the deployed retention satisfies its inequality.
* `check_sound`, `check_complete`, `trace_reaches`, `guards_backed`.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `record_unchanged`: a step leaves every record as it was, or is the prune
  of that record.
* `citations_intact`: every record a retained record cites is retained.
* `cites_older`: a record cites only records written before it.
* `cited_not_prunable`: a record that a retained record cites cannot be
  pruned.
* `prune_respects_retention`: a record is pruned only after its retention.
* `uncited_old_can_be_pruned`: a record past its retention that nothing
  cites is deleted in one step.
-/

namespace Hub.Control.Audit

/-- The audit log's constants. -/
structure Timing where
  /-- How long a record is kept before it may be pruned, in seconds. -/
  retention : Nat
  deriving DecidableEq, Repr

/-- The inequality the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- Records are kept for some positive time. -/
  retention_pos : 0 < tm.retention

/-- The deployed retention: 400 days. -/
def Timing.standard : Timing := ⟨400 * 86400⟩

/-- The deployed retention satisfies its inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide⟩

/-- One audit record. -/
structure Row where
  /-- The record's identity, in order of writing. -/
  id : Nat
  /-- When it was written, on the writer's clock. -/
  at_ : Nat
  /-- The earlier record it cannot be read without, if any. -/
  cites : Option Nat
  deriving DecidableEq, Repr

/-- The audit log. -/
structure State where
  /-- The next record identity. -/
  next : Nat
  /-- The records, newest first. -/
  rows : List Row

/-- The empty log. -/
def State.initial : State := ⟨0, []⟩

/-- One step: a mutation's transaction or outbox settle appends a record, or
a reaper deletes one. -/
inductive Event where
  /-- Append a record, citing an earlier one or none. -/
  | append (at_ : Nat) (cites : Option Nat)
  /-- Delete a record past its retention. -/
  | prune (id : Nat) (now : Nat)

/-- Whether a record with an identity is in the log. -/
def State.has (s : State) (id : Nat) : Bool :=
  s.rows.any fun r => decide (r.id = id)

/-- Whether any record in the log cites an identity. -/
def State.cited (s : State) (id : Nat) : Bool :=
  s.rows.any fun r => decide (r.cites = some id)

/-- Whether some record with an identity is past its retention at a
reading. -/
def State.aged (tm : Timing) (s : State) (id now : Nat) : Bool :=
  s.rows.any fun r => decide (r.id = id) && decide (r.at_ + tm.retention ≤ now)

/-- When a step may happen.

* `append`: the cited record, if any, is in the log.
* `prune`: the record is past its retention by the reaper's clock and no
  record cites it. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .append _ cites => ∀ c, cites = some c → s.has c = true
  | .prune id now => s.aged tm id now = true ∧ s.cited id = false

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e with
  | append at_ cites => cases cites <;> simp only [Allowed] <;> infer_instance
  | prune id now => unfold Allowed; infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .append at_ cites => ⟨s.next + 1, ⟨s.next, at_, cites⟩ :: s.rows⟩
  | .prune id _ => ⟨s.next, s.rows.filter fun r => decide (r.id ≠ id)⟩

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- Append: the cited record is not in the log. -/
  | unknownCitation
  /-- Prune: no record has this identity. -/
  | noSuchRecord
  /-- Prune: the record's retention has not passed by the reaper's clock. -/
  | retained
  /-- Prune: a retained record cites this one. -/
  | stillCited
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (tm : Timing) (s : State) : Event → Refusal
  | .append _ _ => .unknownCitation
  | .prune id now =>
    if s.has id = false then .noSuchRecord
    else if s.aged tm id now = false then .retained
    else .stillCited

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

variable {tm : Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check tm s e = .ok ()) :
    Allowed tm s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed tm s e) :
    check tm s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (tm : Timing) (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (.ok () :: (trace tm (apply s e) rest).1, (trace tm (apply s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches : ∀ (events : List Event) (s : State), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

open Hub.Sql in
/-- The guards of the audit transactions. -/
def guards : List GuardDecl :=
  [ { transition := "append", guard := "the cited record exists",
      backing := .lockedRow, row := "foreign key audit_log.cites -> audit_log.id" },
    { transition := "prune", guard := "the record is past its retention",
      backing := .compareAndSwap, row := "audit_log (row deleted WHERE created_at <= :cutoff)" },
    { transition := "prune", guard := "no record cites it",
      backing := .sharedGuardRow, row := "the cited row, which a citing insert locks" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- Record identities are below the next identity. -/
  ids_lt : ∀ r ∈ s.rows, r.id < s.next
  /-- No two records share an identity. -/
  ids_unique : s.rows.Pairwise fun a b => a.id ≠ b.id
  /-- Every cited record is in the log, and is older than the record that
  cites it. -/
  closed : ∀ r ∈ s.rows, ∀ c, r.cites = some c → c < r.id ∧ ∃ k ∈ s.rows, k.id = c

/-- The empty log satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial]

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨lt, unique, closed⟩ := inv
  cases e with
  | append at_ cites =>
    refine ⟨?_, ?_, ?_⟩
    · intro r hr
      rcases List.mem_cons.mp hr with rfl | hr
      · exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (lt r hr)
    · exact List.pairwise_cons.mpr ⟨fun r hr => Nat.ne_of_gt (lt r hr), unique⟩
    · intro r hr c cited
      rcases List.mem_cons.mp hr with rfl | hr
      · have := allowed c cited
        simp only [State.has, List.any_eq_true, decide_eq_true_eq] at this
        obtain ⟨k, hk, named⟩ := this
        exact ⟨named ▸ lt k hk, k, List.mem_cons_of_mem _ hk, named⟩
      · obtain ⟨older, k, hk, named⟩ := closed r hr c cited
        exact ⟨older, k, List.mem_cons_of_mem _ hk, named⟩
  | prune id now =>
    refine ⟨?_, unique.sublist List.filter_sublist, ?_⟩
    · intro r hr
      exact lt r (List.mem_filter.mp hr).1
    · intro r hr c cited
      obtain ⟨hr, _⟩ := List.mem_filter.mp hr
      obtain ⟨older, k, hk, named⟩ := closed r hr c cited
      refine ⟨older, k, List.mem_filter.mpr ⟨hk, ?_⟩, named⟩
      have free := allowed.2
      simp only [State.cited, List.any_eq_false, decide_eq_true_eq] at free
      have : c ≠ id := fun same => free r hr (same ▸ cited)
      simpa [named] using this

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Safety -/

/-- **Append-only.** A step leaves every record exactly as it was, or it is
the prune of that record. Nothing rewrites history. -/
theorem record_unchanged {s t : State} (step : Step tm s t) {r : Row} (hr : r ∈ s.rows) :
    r ∈ t.rows ∨ ∃ now, t = apply s (.prune r.id now) := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | append at_ cites => exact .inl (List.mem_cons_of_mem _ hr)
  | prune id now =>
    by_cases same : r.id = id
    · exact .inr ⟨now, by rw [same]⟩
    · exact .inl (List.mem_filter.mpr ⟨hr, by simpa using same⟩)

/-- Every record that a retained record cites is itself retained: pruning
never leaves a reference to nothing. -/
theorem citations_intact {s : State} (inv : Inv s) {r : Row} (hr : r ∈ s.rows) {c : Nat}
    (cited : r.cites = some c) : ∃ k ∈ s.rows, k.id = c :=
  (inv.closed r hr c cited).2

/-- A record cites only records written before it. -/
theorem cites_older {s : State} (inv : Inv s) {r : Row} (hr : r ∈ s.rows) {c : Nat}
    (cited : r.cites = some c) : c < r.id :=
  (inv.closed r hr c cited).1

/-- A record that a retained record cites cannot be pruned, however old it
is. -/
theorem cited_not_prunable {s : State} {r : Row} (hr : r ∈ s.rows) {c : Nat}
    (cited : r.cites = some c) (now : Nat) : ¬ Allowed tm s (.prune c now) := by
  rintro ⟨_, free⟩
  simp only [State.cited, List.any_eq_false, decide_eq_true_eq] at free
  exact free r hr cited

/-- A record is pruned only after its retention has passed by the reaper's
clock. -/
theorem prune_respects_retention {s : State} (inv : Inv s) {r : Row} (hr : r ∈ s.rows)
    {now : Nat} (allowed : Allowed tm s (.prune r.id now)) : r.at_ + tm.retention ≤ now := by
  have aged := allowed.1
  simp only [State.aged, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at aged
  obtain ⟨k, hk, same, old⟩ := aged
  have unique := inv.ids_unique
  have isR : k = r := by
    generalize s.rows = l at hr hk unique
    induction l with
    | nil => cases hr
    | cons head rest ih =>
      obtain ⟨apart, others⟩ := List.pairwise_cons.mp unique
      rcases List.mem_cons.mp hk with hk | hk <;> rcases List.mem_cons.mp hr with hr | hr
      · rw [hk, hr]
      · exact absurd (hk ▸ same) (apart r hr)
      · exact absurd (hr ▸ same.symm) (apart k hk)
      · exact ih hr hk others
  exact isR ▸ old

/-- A record past its retention that nothing cites is deleted in one step.
Since a record is cited only by younger records, every record's citers
expire and are deleted, and then it is: the log does not grow without
bound. -/
theorem uncited_old_can_be_pruned {s : State} {r : Row} (hr : r ∈ s.rows)
    (free : s.cited r.id = false) :
    CanReach (Step tm) (fun t => t.has r.id = false) s := by
  have aged : s.aged tm r.id (r.at_ + tm.retention) = true := by
    simp only [State.aged, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨r, hr, rfl, Nat.le_refl _⟩
  refine CanReach.after ⟨.prune r.id (r.at_ + tm.retention), ⟨aged, free⟩, rfl⟩ (CanReach.now ?_)
  simp [apply, State.has]

end Hub.Control.Audit
