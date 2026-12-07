import Hub.Control.MethodTable
import Hub.Control.OutboxInvariant

/-!
# Audit completeness: every call of a mutating method is audited once

`Hub.Control.Outbox` proves that a committed mutation has exactly one outbox
event and exactly one audit record. That is a statement about mutations that
went through the outbox. This module closes the gap between the API and the
outbox: it joins the method table (`Hub.Control.MethodTable`) to the outbox
and proves the statement about *calls*. Every call of a method that changes
durable state is a committed mutation with one audit record; a call of a
read leaves nothing; and there is no audit record that is not of a call.

## The mechanism

**A request is classified before it is served.** A call names a service and
a method. The table is consulted by those names (`classify`). A method the
table does not have is refused: nothing unclassified runs
(`unclassified_refused`).

**A durable method commits through the outbox, always.** The handler of
every method whose row is durable performs its mutation in one transaction
that also inserts the outbox event, exactly as `Hub.Control.Outbox`
specifies, and records which method it was. There is no durable method with
a private way to commit. The model's call log is that record: one entry per
committed mutation, holding the mutation's identity and the method's row.
In an implementation it is the method column of the outbox event.

**The class of the method fixes who writes the audit record**
(`disciplineOf`):

```text
inline    apply, lifecycle, replay, ceremony, append-only
derived   plan, data-plane write, controller observation
```

The inline classes are a person's decision taking effect: the audit record
is written in the same transaction, so it exists the instant the change
does, and a reader of the audit log never sees the effect without it. The
derived classes are frequent, machine-driven, or not yet an effect (a plan
changes nothing a user can see until it is applied): their audit record is
written when the outbox event is settled, which keeps the audit insert out
of the hot path and loses nothing, because the event that will produce the
record is already committed with the write.

**A read performs nothing.** A call of a method whose row is not durable
does not touch the outbox, the audit log, or the call log.

**Everything else is the outbox's own step.** Draining, a failed attempt,
dead-lettering, subscribing, unsubscribing, an audit read, and a drainer
crash are the steps of `Hub.Control.Outbox`, unchanged. The one outbox step
that is not available on its own is `commit`: a mutation commits only as a
call.

## What backs each guard

The classification guard is a lookup in a table compiled into the server,
not a database read. The commit of a durable call is the outbox's checked
insert, and the guards of the other steps are the outbox's
(`Hub.Control.Outbox.guards`).

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `Inv.initial`, `Inv.perform`, `Inv.step`, `Inv.reach`: the invariant
  holds in every reachable state.
* `Inv.known`: every logged call is of a committed mutation.
* `background_next`, `background_entries`: an outbox step other than a
  commit commits nothing and keeps every event's identity and discipline.
* `unclassified_refused`: a call of a method the table does not have is
  refused.
* `read_call_inert`: a call of a read method changes nothing.
* `unique_of_pairwise`: call-log entries with distinct mutations are
  determined by their mutation.
* `calls_match_mutations`: the call log and the committed mutations
  correspond one to one.
* `call_has_event`: every logged call has exactly one outbox event, with
  the audit discipline of the method's class.
* `call_audit_at_most_once`: no logged call has two audit records.
* `call_audit_exactly_once`: a logged call whose class is audited inline, or
  whose event is settled, has exactly one audit record.
* `inline_call_audited`: a logged call of an apply, lifecycle, replay, or
  ceremony method has exactly one audit record, in every reachable state.
* `derived_call_pending_unaudited`: a logged call whose class is audited by
  the settle has no audit record while its event is pending.
* `audit_of_logged_call`: every audit record is of a logged call of a
  method of the table that is not a read.
* `discipline_used`: each audit discipline is that of some durable method
  of the table.
* `outbox_step_lifts`, `outbox_run_lifts`: every run of the outbox is a run
  of this system, and no call is lost from the log along it.
* `call_can_be_audited`: from every reachable state, every logged call can
  reach a state where it has exactly one audit record.
-/

namespace Hub.Control.AuditComplete

open Hub.Control.Method (Row Class classify table)

/-! ## State -/

/-- Which transaction writes the audit record of a call, by the class of the
method. A read never commits, so its entry is never used. -/
def disciplineOf : Class → Outbox.Discipline
  | .read => .derived
  | .plan _ => .derived
  | .apply _ _ => .inline
  | .appendOnly _ => .inline
  | .dataPlane _ => .derived
  | .observation => .derived
  | .lifecycle => .inline
  | .replay _ => .inline
  | .ceremony => .inline

/-- One committed call of a durable method. -/
structure Call where
  /-- The mutation the call committed, which is also its outbox event. -/
  mutation : Nat
  /-- The row of the method that was called. -/
  row : Row
  deriving DecidableEq, Repr

/-- The outbox with its audit log, and the log of calls. -/
structure State (ω : Type) where
  /-- The outbox, the audit log, and the deliveries. -/
  outbox : Outbox.State ω
  /-- The committed calls of durable methods, oldest first. -/
  calls : List Call

/-- Nothing called, nothing committed. -/
def State.initial {ω : Type} : State ω :=
  { outbox := Outbox.State.initial, calls := [] }

/-- One step: a client calls a method, or the outbox takes a step of its
own. -/
inductive Event (ω : Type) where
  /-- A request for a method, by the names it arrives with. `wellFormed` is
  whether the webhook payload of its event can be rendered. -/
  | call (service method : String) (wellFormed : Bool)
  /-- A drainer, an administrator, or a reader takes a step of the outbox
  other than a commit. -/
  | background (step : Outbox.Event ω)

variable {ω : Type} [DecidableEq ω]

/-! ## Guards and effects -/

/-- Whether an outbox step is a commit. -/
def isCommit : Outbox.Event ω → Bool
  | .commit _ _ => true
  | _ => false

/-- When a step may happen. A call needs its method to be classified. An
outbox step must not be a commit, and must be allowed by the outbox. -/
def Allowed (tm : Outbox.Timing) (s : State ω) : Event ω → Prop
  | .call service method _ => (classify service method).isSome = true
  | .background step => isCommit step = false ∧ Outbox.Allowed tm s.outbox step

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Outbox.Timing) (s : State ω) (e : Event ω) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What serving a classified call does. A durable method commits through
the outbox with the audit discipline of its class and is logged under the
mutation's identity. Any other method does nothing. -/
def perform (s : State ω) (row : Row) (wellFormed : Bool) : State ω :=
  if row.durable then
    { outbox := Outbox.apply s.outbox (.commit (disciplineOf row.cls) wellFormed)
      calls := s.calls ++ [⟨s.outbox.next, row⟩] }
  else s

/-- What a step does. -/
def apply (s : State ω) : Event ω → State ω
  | .call service method wellFormed =>
    match classify service method with
    | none => s
    | some row => perform s row wellFormed
  | .background step => { s with outbox := Outbox.apply s.outbox step }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Outbox.Timing) (s t : State ω) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The table has no method with this service and name. -/
  | unclassified
  /-- A commit was attempted on its own. A mutation commits only as a call
  of a durable method. -/
  | commitWithoutCall
  /-- The outbox refused its step. -/
  | outbox (why : Outbox.Refusal)
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Outbox.Timing) (s : State ω) : Event ω → Except Refusal Unit
  | .call service method _ =>
    if (classify service method).isSome then .ok () else .error .unclassified
  | .background step =>
    if isCommit step then .error .commitWithoutCall
    else
      match Outbox.check tm s.outbox step with
      | .ok () => .ok ()
      | .error why => .error (.outbox why)

variable {tm : Outbox.Timing}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State ω} {e : Event ω} (accepted : check tm s e = .ok ()) :
    Allowed tm s e := by
  cases e with
  | call service method wellFormed =>
    simp only [check] at accepted
    split at accepted
    · assumption
    · cases accepted
  | background step =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · next quiet =>
      split at accepted
      · next inner => exact ⟨by simpa using quiet, Outbox.check_sound inner⟩
      · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State ω} {e : Event ω} (allowed : Allowed tm s e) :
    check tm s e = .ok () := by
  cases e with
  | call service method wellFormed =>
    simp only [Allowed] at allowed
    simp [check, allowed]
  | background step =>
    obtain ⟨quiet, inner⟩ := allowed
    simp [check, quiet, Outbox.check_complete inner]

/-- Replays steps, recording for each whether it was accepted. A refused
step changes nothing and the replay continues. -/
def trace (tm : Outbox.Timing) (s : State ω) :
    List (Event ω) → List (Except Refusal Unit) × State ω
  | [] => ([], s)
  | e :: rest =>
    match check tm s e with
    | .ok () => (.ok () :: (trace tm (apply s e) rest).1, (trace tm (apply s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event ω)) (s : State ω), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State ω) : Prop where
  /-- The outbox satisfies its own invariant. -/
  outbox : Outbox.Inv s.outbox
  /-- The call log holds one entry per committed mutation, in commit
  order. -/
  ids : s.calls.map (·.mutation) = List.range s.outbox.next
  /-- Every logged call is of a durable method of the table. -/
  classified : ∀ c ∈ s.calls, c.row ∈ table ∧ c.row.durable = true
  /-- The outbox event of a logged call has the audit discipline of the
  method's class. -/
  disciplined : ∀ c ∈ s.calls, ∀ e ∈ s.outbox.outbox, e.id = c.mutation →
    e.discipline = disciplineOf c.row.cls

omit [DecidableEq ω] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State ω) := by
  refine ⟨Outbox.Inv.initial, ?_, ?_, ?_⟩ <;> simp [State.initial, Outbox.State.initial]

omit [DecidableEq ω] in
/-- Every logged call is of a committed mutation. -/
theorem Inv.known {s : State ω} (inv : Inv s) {c : Call} (logged : c ∈ s.calls) :
    c.mutation < s.outbox.next := by
  have : c.mutation ∈ s.calls.map (·.mutation) := List.mem_map_of_mem logged
  rw [inv.ids] at this
  exact List.mem_range.mp this

/-- A step of the outbox other than a commit commits no mutation. -/
theorem background_next {o : Outbox.State ω} {step : Outbox.Event ω}
    (quiet : isCommit step = false) : (Outbox.apply o step).next = o.next := by
  cases step with
  | commit discipline wellFormed => cases quiet
  | drain id => simp only [Outbox.apply]; split <;> rfl
  | poison id => simp only [Outbox.apply]; split <;> rfl
  | _ => rfl

/-- A step of the outbox other than a commit keeps every event's identity
and audit discipline. -/
theorem background_entries {o : Outbox.State ω} {step : Outbox.Event ω}
    (quiet : isCommit step = false) {e' : Outbox.Entry} (member : e' ∈ (Outbox.apply o step).outbox) :
    ∃ e ∈ o.outbox, e.id = e'.id ∧ e.discipline = e'.discipline := by
  have marked : ∀ (id : Nat) (status : Outbox.Status), e' ∈ o.outbox.map (Outbox.mark id status) →
      ∃ e ∈ o.outbox, e.id = e'.id ∧ e.discipline = e'.discipline := by
    intro id status member
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp member
    refine ⟨e, he, ?_⟩
    simp only [Outbox.mark]
    split <;> simp
  cases step with
  | commit discipline wellFormed => cases quiet
  | drain id =>
    simp only [Outbox.apply] at member
    split at member
    · exact ⟨e', member, rfl, rfl⟩
    · exact marked _ _ member
  | poison id =>
    simp only [Outbox.apply] at member
    split at member
    · exact ⟨e', member, rfl, rfl⟩
    · exact marked _ _ member
  | stumble id =>
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp member
    refine ⟨e, he, ?_⟩
    simp only [Outbox.bump]
    split <;> simp
  | subscribe webhook => exact ⟨e', member, rfl, rfl⟩
  | unsubscribe webhook => exact ⟨e', member, rfl, rfl⟩
  | read => exact ⟨e', member, rfl, rfl⟩
  | crash => exact ⟨e', member, rfl, rfl⟩

/-- Serving a call of a row of the table keeps the invariant. -/
theorem Inv.perform {s : State ω} (inv : Inv s) {row : Row} (member : row ∈ table)
    (wellFormed : Bool) : Inv (perform s row wellFormed) := by
  unfold AuditComplete.perform
  cases durable : row.durable with
  | false => simpa using inv
  | true =>
    simp only [↓reduceIte]
    have commit : Outbox.Step Outbox.Timing.standard s.outbox
        (Outbox.apply s.outbox (.commit (disciplineOf row.cls) wellFormed)) :=
      ⟨.commit (disciplineOf row.cls) wellFormed, trivial, rfl⟩
    refine ⟨inv.outbox.step commit, ?_, ?_, ?_⟩
    · simp [Outbox.apply, inv.ids, List.range_succ]
    · intro c logged
      rcases List.mem_append.mp logged with old | new
      · exact inv.classified c old
      · simp only [List.mem_singleton] at new
        subst new
        exact ⟨member, durable⟩
    · intro c logged e he same
      simp only [Outbox.apply] at he
      rcases List.mem_append.mp logged with old | new <;>
        rcases List.mem_append.mp he with before | fresh
      · exact inv.disciplined c old e before same
      · simp only [List.mem_singleton] at fresh
        subst fresh
        have := inv.known old
        simp only at same
        omega
      · simp only [List.mem_singleton] at new
        subst new
        have := inv.outbox.known before
        simp only at same
        omega
      · simp only [List.mem_singleton] at new fresh
        subst new fresh
        rfl

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ω} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | call service method wellFormed =>
    simp only [apply]
    cases found : classify service method with
    | none => exact inv
    | some row => exact inv.perform (Method.classify_sound found).1 wellFormed
  | background step =>
    obtain ⟨quiet, inner⟩ := allowed
    refine ⟨inv.outbox.step ⟨step, inner, rfl⟩, ?_, inv.classified, ?_⟩
    · simp only [apply, background_next quiet]
      exact inv.ids
    · intro c logged e' member same
      obtain ⟨e, he, sameId, sameDiscipline⟩ := background_entries quiet member
      rw [← sameDiscipline]
      exact inv.disciplined c logged e he (sameId.trans same)

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State ω} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Calls that are refused or do nothing -/

omit [DecidableEq ω] in
/-- **Nothing unclassified runs.** A call of a method the table does not
have is refused. -/
theorem unclassified_refused {s : State ω} {service method : String}
    (unknown : classify service method = none) (wellFormed : Bool) :
    ¬ Allowed tm s (.call service method wellFormed) := by
  simp [Allowed, unknown]

/-- **A read leaves nothing.** A call of a method the table classes as a
read changes no state: no mutation, no outbox event, no audit record, no
entry in the call log. -/
theorem read_call_inert (s : State ω) {service method : String} {row : Row}
    (found : classify service method = some row) (isRead : row.cls = .read) (wellFormed : Bool) :
    apply s (.call service method wellFormed) = s := by
  have inert := Method.table_read_inert (Method.classify_sound found).1 isRead
  simp [apply, found, perform, inert.1]

/-! ## Calls and mutations correspond -/

/-- Entries of a list whose mutations are pairwise distinct are determined
by their mutation. -/
theorem unique_of_pairwise {l : List Call} (apart : l.Pairwise fun a b => a.mutation ≠ b.mutation)
    {a b : Call} (ha : a ∈ l) (hb : b ∈ l) (same : a.mutation = b.mutation) : a = b := by
  induction l with
  | nil => cases ha
  | cons head rest ih =>
    obtain ⟨first, others⟩ := List.pairwise_cons.mp apart
    rcases List.mem_cons.mp ha with ha | ha <;> rcases List.mem_cons.mp hb with hb | hb
    · rw [ha, hb]
    · exact absurd (ha ▸ same) (first b hb)
    · exact absurd (hb ▸ same.symm) (first a ha)
    · exact ih others ha hb

omit [DecidableEq ω] in
/-- **Calls and mutations correspond one to one.** Every committed mutation
is the mutation of a logged call, every logged call is of a committed
mutation, and no two logged calls are of one mutation. -/
theorem calls_match_mutations {s : State ω} (inv : Inv s) :
    (∀ m, m < s.outbox.next ↔ ∃ c ∈ s.calls, c.mutation = m) ∧
      ∀ a ∈ s.calls, ∀ b ∈ s.calls, a.mutation = b.mutation → a = b := by
  constructor
  · intro m
    rw [← List.mem_range, ← inv.ids, List.mem_map]
  · intro a ha b hb same
    have apart : s.calls.Pairwise fun a b => a.mutation ≠ b.mutation := by
      have : (s.calls.map (·.mutation)).Pairwise (· ≠ ·) := by
        rw [inv.ids]
        exact List.nodup_range
      exact List.pairwise_map.mp this
    exact unique_of_pairwise apart ha hb same

omit [DecidableEq ω] in
/-- Every logged call has an outbox event, and only one, and the event has
the audit discipline of the method's class. -/
theorem call_has_event {s : State ω} (inv : Inv s) {c : Call} (logged : c ∈ s.calls) :
    ∃ e ∈ s.outbox.outbox, e.id = c.mutation ∧ e.discipline = disciplineOf c.row.cls ∧
      ∀ e' ∈ s.outbox.outbox, e'.id = c.mutation → e' = e := by
  obtain ⟨e, he, same, only⟩ := Outbox.one_event_per_mutation inv.outbox (inv.known logged)
  exact ⟨e, he, same, inv.disciplined c logged e he same, only⟩

/-! ## Exactly one audit record per call -/

omit [DecidableEq ω] in
/-- **At most one audit record.** No logged call has two. -/
theorem call_audit_at_most_once {s : State ω} (inv : Inv s) {c : Call} {a b : Outbox.AuditRow}
    (ha : a ∈ s.outbox.audit) (hb : b ∈ s.outbox.audit) (ofCall : a.mutation = c.mutation)
    (alsoOfCall : b.mutation = c.mutation) : a = b :=
  Outbox.audit_at_most_once inv.outbox ha hb (ofCall.trans alsoOfCall.symm)

omit [DecidableEq ω] in
/-- **Exactly one audit record.** A logged call whose class is audited
inline, or whose outbox event has been settled, has an audit record, and
only one. -/
theorem call_audit_exactly_once {s : State ω} (inv : Inv s) {c : Call} (logged : c ∈ s.calls)
    {e : Outbox.Entry} (he : e ∈ s.outbox.outbox) (same : e.id = c.mutation)
    (due : disciplineOf c.row.cls = .inline ∨ e.status ≠ .pending) :
    ∃ r ∈ s.outbox.audit, r.mutation = c.mutation ∧
      ∀ r' ∈ s.outbox.audit, r'.mutation = c.mutation → r' = r := by
  have discipline := inv.disciplined c logged e he same
  obtain ⟨r, recorded, named, only⟩ :=
    Outbox.audit_exactly_once inv.outbox he (due.imp_left fun inline => discipline.trans inline)
  exact ⟨r, recorded, named.trans same, fun r' hr' ofCall => only r' hr' (ofCall.trans same.symm)⟩

omit [DecidableEq ω] in
/-- A logged call of an apply, a lifecycle method, a replay, or a ceremony
has exactly one audit record in every reachable state, whether or not its
event has been settled: the record was written with the change. -/
theorem inline_call_audited {s : State ω} (inv : Inv s) {c : Call} (logged : c ∈ s.calls)
    (decision : c.row.cls.kind = .apply ∨ c.row.cls.kind = .lifecycle ∨
      c.row.cls.kind = .replay ∨ c.row.cls.kind = .ceremony) :
    ∃ r ∈ s.outbox.audit, r.mutation = c.mutation ∧
      ∀ r' ∈ s.outbox.audit, r'.mutation = c.mutation → r' = r := by
  obtain ⟨e, he, same, _, _⟩ := call_has_event inv logged
  refine call_audit_exactly_once inv logged he same (.inl ?_)
  cases cls : c.row.cls <;> simp [cls, Class.kind, disciplineOf] at decision ⊢

omit [DecidableEq ω] in
/-- A logged call whose class is audited by the settle has no audit record
while its event is pending. The record is written by the settle, not before
and not separately. -/
theorem derived_call_pending_unaudited {s : State ω} (inv : Inv s) {c : Call}
    (logged : c ∈ s.calls) (derived : disciplineOf c.row.cls = .derived) {e : Outbox.Entry}
    (he : e ∈ s.outbox.outbox) (same : e.id = c.mutation) (pending : e.status = .pending) :
    ∀ r ∈ s.outbox.audit, r.mutation ≠ c.mutation := by
  have discipline := inv.disciplined c logged e he same
  rw [← same]
  exact Outbox.pending_derived_unaudited inv.outbox he (discipline.trans derived) pending

omit [DecidableEq ω] in
/-- **No audit record without a call.** Every audit record is of a logged
call, and the method called is a method of the table that is not a read. -/
theorem audit_of_logged_call {s : State ω} (inv : Inv s) {r : Outbox.AuditRow}
    (recorded : r ∈ s.outbox.audit) :
    ∃ c ∈ s.calls, c.mutation = r.mutation ∧ c.row ∈ table ∧ c.row.cls ≠ .read := by
  obtain ⟨c, logged, same⟩ :=
    ((calls_match_mutations inv).1 r.mutation).mp (inv.outbox.audit_known r recorded)
  obtain ⟨member, durable⟩ := inv.classified c logged
  exact ⟨c, logged, same, member, (Method.table_durable_iff member).mp durable⟩

/-! ## Every call can be audited -/

/-- Each audit discipline is the discipline of some durable method of the
table. -/
theorem discipline_used (discipline : Outbox.Discipline) :
    ∃ row ∈ table, row.durable = true ∧ disciplineOf row.cls = discipline := by
  cases discipline with
  | inline =>
    exact ⟨⟨.storageAuthority, "StorageAuthorityDecision", .publicApi, true, false,
      .apply "storage_authority_decision" .immediate, [.planId, .hash, .key]⟩,
      by decide +kernel, rfl, rfl⟩
  | derived =>
    exact ⟨⟨.storageAuthority, "PlanStorageAuthorityDecision", .publicApi, true, false,
      .plan "storage_authority_decision", [.key, .version, .payload]⟩,
      by decide +kernel, rfl, rfl⟩

/-- Every step of the outbox is a step of this system: a commit is a call of
a durable method with that audit discipline, and any other step is itself.
No call is lost from the log. -/
theorem outbox_step_lifts {s : State ω} {o : Outbox.State ω}
    (step : Outbox.Step tm s.outbox o) :
    ∃ t, Step tm s t ∧ t.outbox = o ∧ ∀ c ∈ s.calls, c ∈ t.calls := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases quiet : isCommit e with
  | false =>
    exact ⟨apply s (.background e), ⟨.background e, ⟨quiet, allowed⟩, rfl⟩, rfl, fun _ h => h⟩
  | true =>
    cases e with
    | commit discipline wellFormed =>
      obtain ⟨row, member, durable, used⟩ := discipline_used discipline
      have found := Method.classify_of_mem member
      refine ⟨apply s (.call row.service.name row.method wellFormed),
        ⟨.call row.service.name row.method wellFormed, by simp [Allowed, found], rfl⟩, ?_, ?_⟩
      · simp [apply, found, perform, durable, used]
      · intro c logged
        simp [apply, found, perform, durable, logged]
    | _ => cases quiet

/-- Every run of the outbox is a run of this system that loses no call from
the log. -/
theorem outbox_run_lifts {o o' : Outbox.State ω} (run : Star (Outbox.Step tm) o o')
    (s : State ω) (start : s.outbox = o) :
    ∃ t, Star (Step tm) s t ∧ t.outbox = o' ∧ ∀ c ∈ s.calls, c ∈ t.calls := by
  induction run with
  | refl => exact ⟨s, .refl s, start, fun _ h => h⟩
  | tail _ step ih =>
    obtain ⟨t, reach, at_, keep⟩ := ih
    obtain ⟨u, next, done, kept⟩ := outbox_step_lifts (s := t) (at_ ▸ step)
    exact ⟨u, .tail reach next, done, fun c h => kept c (keep c h)⟩

/-- **Every call can be audited.** From every reachable state, every logged
call can reach a state in which it is still logged and has exactly one audit
record, whatever else is in the outbox: a pending event is settled by a
drain if its payload is well formed and by dead-lettering if it is not. -/
theorem call_can_be_audited {s : State ω} (inv : Inv s) {c : Call} (logged : c ∈ s.calls) :
    CanReach (Step tm)
      (fun t => c ∈ t.calls ∧ ∃ r ∈ t.outbox.audit, r.mutation = c.mutation ∧
        ∀ r' ∈ t.outbox.audit, r'.mutation = c.mutation → r' = r) s := by
  obtain ⟨e, he, same, _, _⟩ := call_has_event inv logged
  by_cases pending : e.status = .pending
  · obtain ⟨o, run, e', he', sameEvent, settled⟩ :=
      Outbox.pending_can_settle (tm := tm) inv.outbox he pending
    obtain ⟨t, reach, rfl, keep⟩ := outbox_run_lifts run s rfl
    have later := Inv.reach reach inv
    exact ⟨t, reach, keep c logged,
      call_audit_exactly_once later (keep c logged) he' (sameEvent.trans same) (.inr settled)⟩
  · exact CanReach.now ⟨logged, call_audit_exactly_once inv logged he same (.inr pending)⟩

end Hub.Control.AuditComplete
