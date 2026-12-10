import Hub.Control.OutboxRetention

/-!
# Retention of outbox events: what is proved

`Hub.Control.OutboxRetention` defines the rows, the steps, and the rule for
when an event may be pruned. This module states the invariant and derives
the guarantee: **pruning never deletes anything that is still needed, and
everything that is no longer needed can be pruned**.

What is still needed is three things.

* *An event with an open delivery.* Every delivery row, open or terminal,
  has its event row, and that event is materialized
  (`delivery_has_event`). A prune is allowed only when every delivery row of
  the event is terminal (`prune_needs_terminal`), which is exact because the
  counter the guard reads equals the number of open rows
  (`openDeliveries_exact`).
* *The source of an audit record that has not been written.* A committed
  mutation whose event row is gone has its audit record (`gone_has_audit`).
  The exactly-once guarantee of `Hub.Control.Outbox` survives pruning: at
  most one record per mutation (`audit_at_most_once`), and exactly one once
  the mutation is inline, settled, or pruned (`audit_exactly_once`).
* *A dead letter nobody has resolved.* Its row is in the outbox, unchanged,
  after every step that is not a resolve of it (`dead_kept_step`), and so in
  every state of a run with no such step (`dead_kept`). Its prune is refused
  at every clock reading, as is a pending event's (`prune_refused`).

Everything else has an exit. A materialized event can have its deliveries
finished and then be pruned (`materialized_can_be_pruned`); a dead letter
can be resolved and then pruned (`dead_can_be_pruned`); a pending event can
be materialized, for whatever receivers matching gives it, and then pruned
(`pending_can_be_pruned`). No row of the outbox or of the delivery table is
kept forever by the protocol, so both tables are bounded by the rate of
mutations times the retention, plus the dead letters awaiting an operator.

No theorem here assumes anything about clocks. `prune_respects_retention`
says what the pruner's own clock must read.

## Theorems

* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `Inv.commit`, `Inv.settle`, `Inv.finish`, `Inv.resolve`, `Inv.prune`: each
  kind of step keeps the invariant.
* `mark_id`, `mark_other`, `decrement_id`, `decrement_due`,
  `decrement_status`, `restatus_id`, `restatus_other`, `map_ids`,
  `mem_grown`: what the row updates keep.
* `unique_of_distinct`, `Inv.unique`, `Inv.find`, `Inv.undelivered`,
  `settled_of_prunable`: an event row is determined by its identity, an
  event that is not materialized has no delivery row, and a prunable row is
  settled.
* `countP_conclude`, `countP_conclude_other`: recording one outcome lowers
  that event's number of open rows by one and no other event's.
* `delivery_has_event`: every delivery row's event row exists and is
  materialized.
* `openDeliveries_exact`: an event's counter is the number of its open
  delivery rows.
* `prune_needs_terminal`: a prune is allowed only when every delivery row of
  the event is terminal.
* `prune_takes_only_its_rows`: a prune removes no other event and no other
  event's delivery row.
* `gone_has_audit`: a committed mutation with no event row has its audit
  record.
* `audit_at_most_once`, `audit_exactly_once`: no mutation has two audit
  records; an inline, settled, or pruned mutation has exactly one.
* `prune_refused`: a pending event and an unresolved dead letter are not
  prunable at any time.
* `prune_respects_retention`: a prune is allowed only after the event's
  retention has passed on the pruner's clock.
* `dead_kept_step`, `dead_kept`: a dead letter's row is kept, unchanged,
  until a resolve step names it.
* `materialized_can_be_pruned`, `dead_can_be_pruned`,
  `pending_can_be_pruned`: every event has a path to being pruned.
-/

namespace Hub.Control.OutboxRetention

open Hub.Control.Outbox (Discipline Reason Source AuditRow)

variable {ω : Type} [DecidableEq ω] {tm : Timing}

/-! ## The invariant -/

/-- Whether a mutation's audit record is due: its audit is inline, or its
event has been settled. -/
def Due (e : Entry) : Prop :=
  e.discipline = .inline ∨ e.status ≠ .pending

/-- Two delivery rows are for different (webhook, event) pairs. -/
def Apart (a b : Delivery ω) : Prop :=
  ¬ (a.webhook = b.webhook ∧ a.event = b.event)

/-- What holds in every reachable state. -/
structure Inv (s : State ω) : Prop where
  /-- Every outbox row is of a committed mutation. -/
  known : ∀ e ∈ s.outbox, e.id < s.next
  /-- No two outbox rows have one identity. -/
  distinct : (s.outbox.map (·.id)).Pairwise (· ≠ ·)
  /-- No two audit records are of one mutation. -/
  audit_once : s.audit.Pairwise fun a b => a.mutation ≠ b.mutation
  /-- Every audit record is of a committed mutation. -/
  audit_known : ∀ r ∈ s.audit, r.mutation < s.next
  /-- A committed mutation has an audit record unless its event row exists
  and the record is not yet due. In particular a mutation whose row has been
  pruned has one. -/
  audited : ∀ m, m < s.next → (∀ e ∈ s.outbox, e.id = m → Due e) → ∃ r ∈ s.audit, r.mutation = m
  /-- An audit record exists only when it is due. -/
  audited_only : ∀ r ∈ s.audit, ∀ e ∈ s.outbox, e.id = r.mutation → Due e
  /-- Every delivery row belongs to an event row that exists and is
  materialized. -/
  delivered : ∀ d ∈ s.deliveries, ∃ e ∈ s.outbox, e.id = d.event ∧ ∃ at_, e.status = .materialized at_
  /-- No two delivery rows are for one (webhook, event) pair. -/
  deliveries_once : s.deliveries.Pairwise Apart
  /-- Every event's counter is the number of its open delivery rows. -/
  counted : ∀ e ∈ s.outbox, e.openDeliveries = s.deliveries.countP (openFor e.id)

omit [DecidableEq ω] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State ω) := by
  constructor <;> simp [State.initial]

/-! ## Rows and identities -/

/-- Settling a row keeps its identity. -/
@[simp] theorem mark_id (id : Nat) (status : Status) (n : Nat) (e : Entry) :
    (mark id status n e).id = e.id := by
  simp only [mark]
  split <;> rfl

/-- Settling one row leaves every other row as it was. -/
theorem mark_other {id : Nat} {status : Status} {n : Nat} {e : Entry} (other : e.id ≠ id) :
    mark id status n e = e := by
  simp [mark, other]

/-- Decrementing a row keeps its identity. -/
@[simp] theorem decrement_id (id : Nat) (e : Entry) : (decrement id e).id = e.id := by
  simp only [decrement]
  split <;> rfl

/-- Decrementing a row keeps whether its audit record is due. -/
theorem decrement_due (id : Nat) (e : Entry) : Due (decrement id e) ↔ Due e := by
  simp only [decrement, Due]
  split <;> exact Iff.rfl

/-- Decrementing a row keeps its status. -/
@[simp] theorem decrement_status (id : Nat) (e : Entry) : (decrement id e).status = e.status := by
  simp only [decrement]
  split <;> rfl

/-- Replacing a row's status keeps its identity. -/
@[simp] theorem restatus_id (id : Nat) (status : Status) (e : Entry) :
    (restatus id status e).id = e.id := by
  simp only [restatus]
  split <;> rfl

/-- Replacing one row's status leaves every other row as it was. -/
theorem restatus_other {id : Nat} {status : Status} {e : Entry} (other : e.id ≠ id) :
    restatus id status e = e := by
  simp [restatus, other]

/-- Mapping rows through a function that keeps identities keeps the list of
identities. -/
theorem map_ids {f : Entry → Entry} (keeps : ∀ e, (f e).id = e.id) (l : List Entry) :
    (l.map f).map (·.id) = l.map (·.id) := by
  rw [List.map_map]
  exact List.map_congr_left fun e _ => keeps e

/-- Rows of a list whose identities are pairwise distinct are determined by
their identity. -/
theorem unique_of_distinct : ∀ {l : List Entry}, (l.map (·.id)).Pairwise (· ≠ ·) →
    ∀ {a b : Entry}, a ∈ l → b ∈ l → a.id = b.id → a = b
  | [], _, _, _, ha, _, _ => nomatch ha
  | head :: rest, distinct, a, b, ha, hb, same => by
    obtain ⟨first, others⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp ha with ha | ha <;> rcases List.mem_cons.mp hb with hb | hb
    · rw [ha, hb]
    · exact absurd (ha ▸ same) (first b.id (List.mem_map_of_mem hb))
    · exact absurd (hb ▸ same.symm) (first a.id (List.mem_map_of_mem ha))
    · exact unique_of_distinct others ha hb same

omit [DecidableEq ω] in
/-- Two outbox rows with one identity are one row. -/
theorem Inv.unique {s : State ω} (inv : Inv s) {a b : Entry} (ha : a ∈ s.outbox)
    (hb : b ∈ s.outbox) (same : a.id = b.id) : a = b :=
  unique_of_distinct inv.distinct ha hb same

omit [DecidableEq ω] in
/-- An outbox row is the row found by its identity. -/
theorem Inv.find {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox) :
    s.find e.id = some e := by
  cases found : s.find e.id with
  | none =>
    simp only [State.find, List.find?_eq_none] at found
    exact absurd (found e he) (by simp)
  | some k =>
    obtain ⟨hk, same⟩ := find_spec found
    rw [inv.unique hk he same]

omit [DecidableEq ω] in
/-- An audit record stays in the log when a settle may add one. -/
theorem mem_grown {r : AuditRow} {audit : List AuditRow} (hr : r ∈ audit) (c : Prop)
    [Decidable c] (new : AuditRow) : r ∈ (if c then new :: audit else audit) := by
  split
  · exact List.mem_cons_of_mem _ hr
  · exact hr

omit [DecidableEq ω] in
/-- An event that is not materialized has no delivery row. -/
theorem Inv.undelivered {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (unmaterialized : ∀ at_, e.status ≠ .materialized at_) :
    ∀ d ∈ s.deliveries, d.event ≠ e.id := by
  intro d hd same
  obtain ⟨k, hk, kid, at_, done⟩ := inv.delivered d hd
  rw [inv.unique hk he (kid.trans same)] at done
  exact unmaterialized at_ done

/-! ## Each step keeps the invariant -/

/-- A commit keeps the invariant. -/
theorem Inv.commit {s : State ω} (inv : Inv s) (discipline : Discipline) (now : Nat) :
    Inv (apply s (.commit discipline now)) := by
  obtain ⟨known, distinct, once, aknown, audited, aonly, del, donce, counted⟩ := inv
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, donce, ?_⟩ <;> simp only [apply]
  · intro e he
    rcases List.mem_append.mp he with he | he
    · exact Nat.lt_succ_of_lt (known e he)
    · rw [List.mem_singleton.mp he]
      exact Nat.lt_succ_self _
  · rw [List.map_append]
    refine List.pairwise_append.mpr ⟨distinct, List.pairwise_singleton _ _, ?_⟩
    intro a ha b hb
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp ha
    rw [List.mem_singleton.mp hb]
    exact Nat.ne_of_lt (known e he)
  · split
    · exact List.pairwise_cons.mpr ⟨fun r hr => Nat.ne_of_gt (aknown r hr), once⟩
    · exact once
  · intro r hr
    split at hr
    · rcases List.mem_cons.mp hr with rfl | hr
      · exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (aknown r hr)
    · exact Nat.lt_succ_of_lt (aknown r hr)
  · intro m committed due
    by_cases fresh : m = s.next
    · have := due ⟨s.next, discipline, now, .pending, 0⟩ (List.mem_append_right _ (by simp))
        fresh.symm
      have inline : discipline = .inline := by
        rcases this with h | h
        · exact h
        · exact absurd rfl h
      exact ⟨⟨s.next, .inline⟩, by simp [inline], fresh.symm⟩
    · obtain ⟨r, hr, named⟩ := audited m (by omega)
        fun e he same => due e (List.mem_append_left _ he) same
      exact ⟨r, mem_grown hr _ _, named⟩
  · intro r hr e he named
    rcases List.mem_append.mp he with he | he
    · split at hr
      · rcases List.mem_cons.mp hr with rfl | hr
        · exact absurd named (Nat.ne_of_lt (known e he))
        · exact aonly r hr e he named
      · exact aonly r hr e he named
    · rw [List.mem_singleton.mp he] at named ⊢
      split at hr
      · next inline => exact .inl inline
      · exact absurd named (Nat.ne_of_gt (aknown r hr))
  · intro d hd
    obtain ⟨e, he, rest⟩ := del d hd
    exact ⟨e, List.mem_append_left _ he, rest⟩
  · intro e he
    rcases List.mem_append.mp he with he | he
    · exact counted e he
    · rw [List.mem_singleton.mp he]
      refine (List.countP_eq_zero.mpr fun d hd hit => ?_).symm
      obtain ⟨k, hk, kid, -⟩ := del d hd
      simp only [openFor, Bool.and_eq_true, decide_eq_true_eq] at hit
      exact Nat.ne_of_lt (known k hk) (kid.trans hit.1)

omit [DecidableEq ω] in
/-- Settling a pending event keeps the invariant, provided the receivers are
distinct and delivery rows are inserted only for a materialized event. -/
theorem Inv.settle {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (pending : e.status = .pending) {status : Status} (settled : status ≠ .pending)
    (source : Source) {receivers : List ω} (nodup : receivers.Nodup)
    (fan : receivers ≠ [] → ∃ at_, status = .materialized at_) :
    Inv (settle s e status source receivers) := by
  have unique : ∀ k ∈ s.outbox, k.id = e.id → k = e := fun k hk same => inv.unique hk he same
  have undelivered : ∀ d ∈ s.deliveries, d.event ≠ e.id :=
    inv.undelivered he fun at_ done => by rw [pending] at done; cases done
  have committed := inv.known e he
  obtain ⟨known, distinct, once, aknown, audited, aonly, del, donce, counted⟩ := inv
  have fresh : e.discipline = .derived → ∀ r ∈ s.audit, r.mutation ≠ e.id := by
    intro derived r hr same
    rcases aonly r hr e he same.symm with h | h
    · rw [derived] at h
      cases h
    · exact h pending
  have kept : ∀ k ∈ s.outbox, k.id ≠ e.id →
      k ∈ s.outbox.map (mark e.id status receivers.length) :=
    fun k hk other => mark_other (status := status) (n := receivers.length) other ▸
      List.mem_map_of_mem hk
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp only [Hub.Control.OutboxRetention.settle]
  · intro k' hk'
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [mark_id]
    exact known k hk
  · rw [map_ids (mark_id _ _ _)]
    exact distinct
  · split
    · next derived =>
      exact List.pairwise_cons.mpr ⟨fun r hr same => fresh derived r hr same.symm, once⟩
    · exact once
  · intro r hr
    split at hr
    · rcases List.mem_cons.mp hr with rfl | hr
      · exact committed
      · exact aknown r hr
    · exact aknown r hr
  · intro m known' due
    by_cases same : m = e.id
    · by_cases derived : e.discipline = .derived
      · exact ⟨⟨e.id, source⟩, by simp [derived], same.symm⟩
      · have inline : e.discipline = .inline := by
          cases shape : e.discipline with
          | inline => rfl
          | derived => exact absurd shape derived
        obtain ⟨r, hr, named⟩ := audited m known' fun k hk kid =>
          unique k hk (kid.trans same) ▸ .inl inline
        exact ⟨r, mem_grown hr _ _, named⟩
    · obtain ⟨r, hr, named⟩ := audited m known' fun k hk kid =>
        mark_other (status := status) (n := receivers.length) (kid ▸ same) ▸
          due _ (List.mem_map_of_mem hk) (by rw [mark_id]; exact kid)
      exact ⟨r, mem_grown hr _ _, named⟩
  · intro r hr k' hk' named
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [mark_id] at named
    by_cases same : k.id = e.id
    · exact .inr (by simp [mark, same, settled])
    · rw [mark_other same]
      split at hr
      · rcases List.mem_cons.mp hr with rfl | hr
        · exact absurd named same
        · exact aonly r hr k hk named
      · exact aonly r hr k hk named
  · intro d hd
    rcases List.mem_append.mp hd with hd | hd
    · obtain ⟨k, hk, kid, done⟩ := del d hd
      exact ⟨k, kept k hk (kid ▸ undelivered d hd), kid, done⟩
    · obtain ⟨w, hw, rfl⟩ := List.mem_map.mp hd
      obtain ⟨at_, shape⟩ := fan (List.ne_nil_of_mem hw)
      exact ⟨mark e.id status receivers.length e, List.mem_map_of_mem he, by simp,
        at_, by simp [mark, shape]⟩
  · refine List.pairwise_append.mpr ⟨donce, ?_, ?_⟩
    · refine List.pairwise_map.mpr ((List.nodup_iff_pairwise_ne.mp nodup).imp ?_)
      intro a b apart same
      exact apart same.1
    · intro a ha b hb same
      obtain ⟨w, -, rfl⟩ := List.mem_map.mp hb
      exact undelivered a ha same.2
  · intro k' hk'
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [mark_id, List.countP_append, List.countP_map]
    by_cases same : k.id = e.id
    · have old : s.deliveries.countP (openFor k.id) = 0 :=
        List.countP_eq_zero.mpr fun d hd hit => by
          simp only [openFor, Bool.and_eq_true, decide_eq_true_eq] at hit
          exact undelivered d hd (hit.1.trans same)
      have new : receivers.countP (openFor k.id ∘ fun w => (⟨w, e.id, none⟩ : Delivery ω)) =
          receivers.length :=
        List.countP_eq_length.mpr fun w _ => by simp [openFor, same]
      rw [old, new]
      simp [mark, same]
    · have new : receivers.countP (openFor k.id ∘ fun w => (⟨w, e.id, none⟩ : Delivery ω)) = 0 :=
        List.countP_eq_zero.mpr fun w _ hit => by
          simp only [Function.comp, openFor, Bool.and_eq_true, decide_eq_true_eq] at hit
          exact same hit.1.symm
      rw [new, mark_other same]
      exact counted k hk

/-- Recording the outcome of the one open row of a pair lowers the number of
the event's open rows by exactly one. -/
theorem countP_conclude {webhook : ω} {id : Nat} (outcome : Outcome) :
    ∀ {l : List (Delivery ω)}, l.Pairwise Apart → (∃ d ∈ l, isOpen webhook id d = true) →
      (l.map (conclude webhook id outcome)).countP (openFor id) + 1 = l.countP (openFor id)
  | [], _, ⟨_, hd, _⟩ => nomatch hd
  | head :: rest, once, ⟨d, hd, hit⟩ => by
    obtain ⟨first, others⟩ := List.pairwise_cons.mp once
    simp only [List.map_cons, List.countP_cons]
    by_cases mine : isOpen webhook id head = true
    · have key := mine
      simp only [isOpen, Bool.and_eq_true, decide_eq_true_eq, Option.isNone_iff_eq_none] at key
      have unchanged : rest.map (conclude webhook id outcome) = rest := by
        refine (List.map_congr_left fun c hc => ?_).trans (List.map_id rest)
        have : isOpen webhook id c = false := by
          cases other : isOpen webhook id c with
          | false => rfl
          | true =>
            simp only [isOpen, Bool.and_eq_true, decide_eq_true_eq] at other
            exact absurd ⟨key.1.1.trans other.1.1.symm, key.1.2.trans other.1.2.symm⟩ (first c hc)
        simp [conclude, this]
      rw [unchanged]
      simp [conclude, mine, openFor, key.1.2, key.2]
    · have inRest : d ∈ rest := by
        rcases List.mem_cons.mp hd with rfl | hd
        · exact absurd hit mine
        · exact hd
      have ih := countP_conclude outcome others ⟨d, inRest, hit⟩
      have same : conclude webhook id outcome head = head := by simp [conclude, mine]
      rw [same]
      omega

/-- Recording an outcome for one event's delivery changes no other event's
open rows. -/
theorem countP_conclude_other {webhook : ω} {id other : Nat} (outcome : Outcome)
    (apart : other ≠ id) (l : List (Delivery ω)) :
    (l.map (conclude webhook id outcome)).countP (openFor other) = l.countP (openFor other) := by
  rw [List.countP_map]
  refine List.countP_congr fun d _ => ?_
  simp only [Function.comp, conclude]
  split
  · next mine =>
    simp only [isOpen, Bool.and_eq_true, decide_eq_true_eq] at mine
    have : d.event ≠ other := fun h => apart (h.symm.trans mine.1.2)
    simp [openFor, this]
  · exact Iff.rfl

/-- Recording a delivery's outcome keeps the invariant. -/
theorem Inv.finish {s : State ω} (inv : Inv s) {webhook : ω} {id : Nat} (outcome : Outcome)
    (allowed : s.deliveries.any (isOpen webhook id) = true) :
    Inv (apply s (.finish webhook id outcome)) := by
  obtain ⟨known, distinct, once, aknown, audited, aonly, del, donce, counted⟩ := inv
  have open_ : ∃ d ∈ s.deliveries, isOpen webhook id d = true := List.any_eq_true.mp allowed
  have pair : ∀ d : Delivery ω, (conclude webhook id outcome d).webhook = d.webhook ∧
      (conclude webhook id outcome d).event = d.event := by
    intro d
    simp only [conclude]
    split <;> exact ⟨rfl, rfl⟩
  refine ⟨?_, ?_, once, aknown, ?_, ?_, ?_, ?_, ?_⟩ <;> simp only [apply]
  · intro k' hk'
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [decrement_id]
    exact known k hk
  · rw [map_ids (decrement_id _)]
    exact distinct
  · intro m committed due
    exact audited m committed fun k hk kid =>
      (decrement_due id k).mp (due _ (List.mem_map_of_mem hk) (by rw [decrement_id]; exact kid))
  · intro r hr k' hk' named
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [decrement_id] at named
    exact (decrement_due id k).mpr (aonly r hr k hk named)
  · intro d' hd'
    obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hd'
    obtain ⟨k, hk, kid, done⟩ := del d hd
    exact ⟨decrement id k, List.mem_map_of_mem hk, by rw [decrement_id, (pair d).2]; exact kid,
      by rw [decrement_status]; exact done⟩
  · refine List.pairwise_map.mpr (donce.imp ?_)
    intro a b apart same
    rw [(pair a).1, (pair a).2, (pair b).1, (pair b).2] at same
    exact apart same
  · intro k' hk'
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [decrement_id]
    by_cases same : k.id = id
    · have := countP_conclude outcome donce open_
      have before := counted k hk
      rw [same] at before ⊢
      simp only [decrement, same, ↓reduceIte]
      omega
    · rw [countP_conclude_other outcome same]
      simp only [decrement, same, ↓reduceIte]
      exact counted k hk

/-- Resolving a dead letter keeps the invariant. -/
theorem Inv.resolve {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (dead : isDead e = true) (now : Nat) : Inv (apply s (.resolve e.id now)) := by
  have unique : ∀ k ∈ s.outbox, k.id = e.id → k = e := fun k hk same => inv.unique hk he same
  have settled : e.status ≠ .pending := by
    intro pending
    simp [isDead, pending] at dead
  have unmaterialized : ∀ at_, e.status ≠ .materialized at_ := by
    intro at_ done
    simp [isDead, done] at dead
  obtain ⟨known, distinct, once, aknown, audited, aonly, del, donce, counted⟩ := inv
  refine ⟨?_, ?_, once, aknown, ?_, ?_, ?_, donce, ?_⟩ <;> simp only [apply]
  · intro k' hk'
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [restatus_id]
    exact known k hk
  · rw [map_ids (restatus_id _ _)]
    exact distinct
  · intro m committed due
    refine audited m committed fun k hk kid => ?_
    by_cases same : k.id = e.id
    · exact unique k hk same ▸ .inr settled
    · have := due _ (List.mem_map_of_mem hk) (by rw [restatus_id]; exact kid)
      rwa [restatus_other same] at this
  · intro r hr k' hk' named
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [restatus_id] at named
    by_cases same : k.id = e.id
    · exact .inr (by simp [restatus, same])
    · rw [restatus_other same]
      exact aonly r hr k hk named
  · intro d hd
    obtain ⟨k, hk, kid, at_, done⟩ := del d hd
    have other : k.id ≠ e.id := fun same => unmaterialized at_ (unique k hk same ▸ done)
    exact ⟨k, restatus_other (status := .resolved now) other ▸ List.mem_map_of_mem hk, kid,
      at_, done⟩
  · intro k' hk'
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
    rw [restatus_id]
    have : (restatus e.id (.resolved now) k).openDeliveries = k.openDeliveries := by
      simp only [restatus]
      split <;> rfl
    rw [this]
    exact counted k hk

/-- Deleting a settled event and its delivery rows keeps the invariant. -/
theorem Inv.prune {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (settled : e.status ≠ .pending) (now : Nat) : Inv (apply s (.prune e.id now)) := by
  have unique : ∀ k ∈ s.outbox, k.id = e.id → k = e := fun k hk same => inv.unique hk he same
  obtain ⟨known, distinct, once, aknown, audited, aonly, del, donce, counted⟩ := inv
  refine ⟨?_, ?_, once, aknown, ?_, ?_, ?_, ?_, ?_⟩ <;> simp only [apply]
  · exact fun k hk => known k (List.mem_filter.mp hk).1
  · exact distinct.sublist (List.filter_sublist.map _)
  · intro m committed due
    refine audited m committed fun k hk kid => ?_
    by_cases same : k.id = e.id
    · exact unique k hk same ▸ .inr settled
    · exact due k (List.mem_filter.mpr ⟨hk, by simpa using same⟩) kid
  · exact fun r hr k hk named => aonly r hr k (List.mem_filter.mp hk).1 named
  · intro d hd
    obtain ⟨hd, other⟩ := List.mem_filter.mp hd
    obtain ⟨k, hk, kid, done⟩ := del d hd
    simp only [ne_eq, decide_not, Bool.not_eq_eq_eq_not, Bool.not_true,
      decide_eq_false_iff_not] at other
    exact ⟨k, List.mem_filter.mpr ⟨hk, by simpa [kid] using other⟩, kid, done⟩
  · exact donce.sublist List.filter_sublist
  · intro k hk
    obtain ⟨hk, other⟩ := List.mem_filter.mp hk
    simp only [ne_eq, decide_not, Bool.not_eq_eq_eq_not, Bool.not_true,
      decide_eq_false_iff_not] at other
    rw [List.countP_filter, counted k hk]
    refine List.countP_congr fun d _ => ?_
    simp only [openFor, Bool.and_eq_true, decide_eq_true_eq, ne_eq, decide_not,
      Bool.not_eq_eq_eq_not, Bool.not_true, decide_eq_false_iff_not]
    constructor
    · rintro ⟨event, open_⟩
      exact ⟨⟨event, open_⟩, fun h => other (event.symm.trans h)⟩
    · exact fun h => h.1

omit [DecidableEq ω] in
/-- A row a prune is allowed for is settled. -/
theorem settled_of_prunable {now : Nat} {e : Entry} (prunable : prunable tm now e = true) :
    e.status ≠ .pending := by
  intro pending
  simp [OutboxRetention.prunable, pending] at prunable

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ω} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨ev, allowed, rfl⟩ := step
  cases ev with
  | commit discipline now => exact inv.commit discipline now
  | materialize id now receivers =>
    obtain ⟨pending, nodup⟩ := allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact inv
    | some e =>
      simp only [found, Option.any_some, isPending, decide_eq_true_eq] at pending
      exact inv.settle (status := .materialized now) (find_spec found).1 pending
        (by intro h; cases h) .derived nodup fun _ => ⟨now, rfl⟩
  | poison id why now =>
    have pending : (s.find id).any isPending = true := allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact inv
    | some e =>
      simp only [found, Option.any_some, isPending, decide_eq_true_eq] at pending
      exact inv.settle (status := .dead why now) (find_spec found).1 pending
        (by intro h; cases h) .deadLetter List.nodup_nil fun h => absurd rfl h
  | finish webhook id outcome => exact inv.finish outcome allowed
  | resolve id now =>
    have dead : (s.find id).any isDead = true := allowed
    cases found : s.find id with
    | none => simp [found] at dead
    | some e =>
      simp only [found, Option.any_some] at dead
      have := inv.resolve (find_spec found).1 dead now
      rwa [(find_spec found).2] at this
  | prune id now =>
    have prunable : (s.find id).any (prunable tm now) = true := allowed
    cases found : s.find id with
    | none => simp [found] at prunable
    | some e =>
      simp only [found, Option.any_some] at prunable
      have := inv.prune (find_spec found).1 (settled_of_prunable prunable) now
      rwa [(find_spec found).2] at this
  | crash => exact inv

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State ω} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Pruning never removes an event with an open delivery -/

omit [DecidableEq ω] in
/-- **Every delivery row has its event.** The event row of every delivery
row, open or terminal, exists and is materialized: no step, pruning
included, leaves a delivery citing an event that is gone. -/
theorem delivery_has_event {s : State ω} (inv : Inv s) {d : Delivery ω} (hd : d ∈ s.deliveries) :
    ∃ e ∈ s.outbox, e.id = d.event ∧ ∃ at_, e.status = .materialized at_ :=
  inv.delivered d hd

omit [DecidableEq ω] in
/-- The counter on an event row is the number of its delivery rows that are
not terminal, so the prune guard that reads the counter reads the truth. -/
theorem openDeliveries_exact {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox) :
    e.openDeliveries = s.deliveries.countP (openFor e.id) :=
  inv.counted e he

/-- **A prune needs every delivery terminal.** When a prune of an event is
allowed, every delivery row of that event has its outcome recorded. -/
theorem prune_needs_terminal {s : State ω} (inv : Inv s) {id now : Nat}
    (allowed : Allowed tm s (.prune id now)) :
    ∀ d ∈ s.deliveries, d.event = id → d.outcome ≠ none := by
  have prunable : (s.find id).any (prunable tm now) = true := allowed
  intro d hd same open_
  cases found : s.find id with
  | none => simp [found] at prunable
  | some e =>
    obtain ⟨he, eid⟩ := find_spec found
    obtain ⟨k, hk, kid, at_, done⟩ := inv.delivered d hd
    have := inv.unique hk he (kid.trans (same.trans eid.symm))
    subst this
    simp only [found, Option.any_some, OutboxRetention.prunable, done, Bool.and_eq_true,
      decide_eq_true_eq] at prunable
    have zero := inv.counted k hk
    rw [prunable.1] at zero
    exact List.countP_eq_zero.mp zero.symm d hd (by simp [openFor, kid, open_])

/-- A prune deletes the event named and its delivery rows and nothing else:
every other event row and every delivery row of another event is kept. -/
theorem prune_takes_only_its_rows (s : State ω) (id now : Nat) :
    (∀ e ∈ s.outbox, e.id ≠ id → e ∈ (apply s (.prune id now)).outbox) ∧
      ∀ d ∈ s.deliveries, d.event ≠ id → d ∈ (apply s (.prune id now)).deliveries :=
  ⟨fun e he other => List.mem_filter.mpr ⟨he, by simpa using other⟩,
    fun d hd other => List.mem_filter.mpr ⟨hd, by simpa using other⟩⟩

/-! ## Pruning never removes the source of an unwritten audit record -/

omit [DecidableEq ω] in
/-- **A pruned mutation is audited.** Every committed mutation whose event
row is gone has its audit record: the row is never deleted before the record
exists. -/
theorem gone_has_audit {s : State ω} (inv : Inv s) {m : Nat} (committed : m < s.next)
    (gone : ∀ e ∈ s.outbox, e.id ≠ m) : ∃ r ∈ s.audit, r.mutation = m :=
  inv.audited m committed fun e he same => absurd same (gone e he)

omit [DecidableEq ω] in
/-- **At most one audit record.** No mutation has two, before or after its
event is pruned. -/
theorem audit_at_most_once {s : State ω} (inv : Inv s) {a b : AuditRow} (ha : a ∈ s.audit)
    (hb : b ∈ s.audit) (same : a.mutation = b.mutation) : a = b := by
  have distinct := inv.audit_once
  generalize s.audit = l at ha hb distinct
  induction l with
  | nil => cases ha
  | cons head rest ih =>
    obtain ⟨first, others⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp ha with ha | ha <;> rcases List.mem_cons.mp hb with hb | hb
    · rw [ha, hb]
    · exact absurd (ha ▸ same) (first b hb)
    · exact absurd (hb ▸ same.symm) (first a ha)
    · exact ih ha hb others

omit [DecidableEq ω] in
/-- **Exactly one audit record.** A committed mutation whose audit is
inline, or whose event is settled, or whose event row has been pruned, has
an audit record, and only one. -/
theorem audit_exactly_once {s : State ω} (inv : Inv s) {m : Nat} (committed : m < s.next)
    (due : ∀ e ∈ s.outbox, e.id = m → Due e) :
    ∃ r ∈ s.audit, r.mutation = m ∧ ∀ r' ∈ s.audit, r'.mutation = m → r' = r := by
  obtain ⟨r, hr, named⟩ := inv.audited m committed due
  exact ⟨r, hr, named, fun r' hr' same => audit_at_most_once inv hr' hr (same.trans named.symm)⟩

/-! ## What is never pruned, and when the rest is -/

/-- **Pending events and unresolved dead letters are not prunable.** Their
prune is refused whatever the pruner's clock reads. -/
theorem prune_refused {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (held : e.status = .pending ∨ isDead e = true) (now : Nat) :
    ¬ Allowed tm s (.prune e.id now) := by
  intro allowed
  have prunable : (s.find e.id).any (prunable tm now) = true := allowed
  rw [inv.find he] at prunable
  rcases held with pending | dead
  · simp [OutboxRetention.prunable, pending] at prunable
  · cases shape : e.status <;> simp [OutboxRetention.prunable, isDead, shape] at prunable dead

/-- A prune is allowed only after the retention: a materialized event's
since it was materialized, a resolved dead letter's since it was resolved,
both by the pruner's own clock. -/
theorem prune_respects_retention {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    {now : Nat} (allowed : Allowed tm s (.prune e.id now)) :
    (∀ at_, e.status = .materialized at_ → at_ + tm.retention ≤ now) ∧
      ∀ at_, e.status = .resolved at_ → at_ + tm.resolvedRetention ≤ now := by
  have prunable : (s.find e.id).any (prunable tm now) = true := allowed
  rw [inv.find he] at prunable
  constructor <;> intro at_ shape <;>
    simp only [Option.any_some, OutboxRetention.prunable, shape, Bool.and_eq_true,
      decide_eq_true_eq] at prunable
  · exact prunable.2
  · exact prunable

/-- One step that is not a resolve of the event named. -/
def StepExcept (tm : Timing) (id : Nat) (s t : State ω) : Prop :=
  StepExceptWith (prunable tm) id s t

/-- **A dead letter is kept by every step but its resolve.** After any
allowed step other than a resolve of it, an unresolved dead letter's row is
in the outbox exactly as it was. -/
theorem dead_kept_step {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (dead : isDead e = true) {ev : Event ω} (allowed : Allowed tm s ev)
    (other : ∀ now, ev ≠ .resolve e.id now) : e ∈ (apply s ev).outbox := by
  have settled : e.status ≠ .pending := by
    intro pending
    simp [isDead, pending] at dead
  have notPending : ∀ {id : Nat}, (s.find id).any isPending = true → e.id ≠ id := by
    intro id pending same
    rw [← same, inv.find he] at pending
    simp only [Option.any_some, isPending, decide_eq_true_eq] at pending
    exact settled pending
  cases ev with
  | commit discipline now => exact List.mem_append_left _ he
  | materialize id now receivers =>
    have apart := notPending allowed.1
    simp only [apply]
    cases found : s.find id with
    | none => exact he
    | some k =>
      rw [← (find_spec found).2] at apart
      exact mark_other (status := .materialized now) (n := receivers.length) apart ▸
        List.mem_map_of_mem he
  | poison id why now =>
    have apart := notPending allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact he
    | some k =>
      rw [← (find_spec found).2] at apart
      exact mark_other (status := .dead why now) (n := ([] : List ω).length) apart ▸
        List.mem_map_of_mem he
  | finish webhook id outcome =>
    obtain ⟨d, hd, hit⟩ := List.any_eq_true.mp (show s.deliveries.any (isOpen webhook id) = true
      from allowed)
    simp only [isOpen, Bool.and_eq_true, decide_eq_true_eq] at hit
    have apart : e.id ≠ id := fun same =>
      inv.undelivered he (fun at_ done => by simp [isDead, done] at dead) d hd
        (hit.1.2.trans same.symm)
    have : decrement id e = e := by simp [decrement, apart]
    exact this ▸ List.mem_map_of_mem he
  | resolve id now =>
    have apart : e.id ≠ id := fun same => other now (same ▸ rfl)
    exact restatus_other (status := .resolved now) apart ▸ List.mem_map_of_mem he
  | prune id now =>
    have apart : e.id ≠ id := fun same =>
      prune_refused (tm := tm) inv he (.inr dead) now (same ▸ allowed)
    exact List.mem_filter.mpr ⟨he, by simpa using apart⟩
  | crash => exact he

/-- **A dead letter stays until it is resolved.** In every state of a run
that contains no resolve of it, an unresolved dead letter's row is in the
outbox exactly as it was, however much time passes and whatever the pruner
does. -/
theorem dead_kept {s t : State ω} {e : Entry} (run : Star (StepExcept tm e.id) s t)
    (inv : Inv s) (he : e ∈ s.outbox) (dead : isDead e = true) : e ∈ t.outbox := by
  suffices h : Inv t ∧ e ∈ t.outbox from h.2
  induction run with
  | refl => exact ⟨inv, he⟩
  | tail _ step ih =>
    obtain ⟨inv', he'⟩ := ih
    obtain ⟨ev, allowed, other, rfl⟩ := step
    exact ⟨inv'.step ⟨ev, allowed, rfl⟩, dead_kept_step inv' he' dead allowed other⟩

/-! ## Every event has an exit -/

/-- **A materialized event can be pruned.** Its open deliveries can each be
brought to an outcome, after which the prune is allowed once the retention
has passed; the run ends with no row for the event. -/
theorem materialized_can_be_pruned : ∀ (n : Nat) {s : State ω}, Inv s → ∀ {e : Entry},
    e ∈ s.outbox → ∀ {at_ : Nat}, e.status = .materialized at_ → e.openDeliveries = n →
      CanReach (Step tm) (fun t => ∀ k ∈ t.outbox, k.id ≠ e.id) s
  | 0, s, inv, e, he, at_, done, count => by
    refine CanReach.after ⟨.prune e.id (at_ + tm.retention), ?_, rfl⟩ (CanReach.now ?_)
    · show (s.find e.id).any (prunable tm (at_ + tm.retention)) = true
      simp [inv.find he, prunable, done, count]
    · intro k hk
      simpa [apply] using (List.mem_filter.mp hk).2
  | n + 1, s, inv, e, he, at_, done, count => by
    have positive : 0 < s.deliveries.countP (openFor e.id) := by
      rw [← inv.counted e he, count]
      exact Nat.succ_pos n
    obtain ⟨d, hd, hit⟩ := List.countP_pos_iff.mp positive
    simp only [openFor, Bool.and_eq_true, decide_eq_true_eq] at hit
    have allowed : Allowed tm s (.finish d.webhook e.id .delivered) := by
      show s.deliveries.any (isOpen d.webhook e.id) = true
      exact List.any_eq_true.mpr ⟨d, hd, by simp [isOpen, hit.1, hit.2]⟩
    have later := materialized_can_be_pruned n
      (inv.step ⟨_, allowed, rfl⟩) (e := decrement e.id e) (at_ := at_)
      (List.mem_map_of_mem he) (by rw [decrement_status]; exact done)
      (by simp [decrement, count])
    rw [decrement_id] at later
    exact CanReach.after ⟨_, allowed, rfl⟩ later

/-- **A dead letter can be resolved and then pruned.** The operator's resolve
is always allowed, and the prune is allowed once the resolved retention has
passed. -/
theorem dead_can_be_pruned {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (dead : isDead e = true) :
    CanReach (Step tm) (fun t => ∀ k ∈ t.outbox, k.id ≠ e.id) s := by
  have resolve : Allowed tm s (.resolve e.id 0) := by
    show (s.find e.id).any isDead = true
    simp [inv.find he, dead]
  have inv' : Inv (apply s (.resolve e.id 0)) := inv.step (tm := tm) ⟨_, resolve, rfl⟩
  have he' : restatus e.id (.resolved 0) e ∈ (apply s (.resolve e.id 0)).outbox :=
    List.mem_map_of_mem he
  refine CanReach.after ⟨_, resolve, rfl⟩
    (CanReach.after ⟨.prune e.id (0 + tm.resolvedRetention), ?_, rfl⟩ (CanReach.now ?_))
  · show ((apply s (.resolve e.id 0)).find e.id).any (prunable tm (0 + tm.resolvedRetention)) = true
    have found := inv'.find he'
    rw [restatus_id] at found
    simp [found, prunable, restatus]
  · intro k hk
    simpa [apply] using (List.mem_filter.mp hk).2

/-- **A pending event can be materialized and then pruned**, whatever
receivers subscription matching gives it. With the two theorems above, no
event row is kept forever by the protocol: the outbox and the delivery table
are bounded. -/
theorem pending_can_be_pruned {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (pending : e.status = .pending) {receivers : List ω} (nodup : receivers.Nodup) (now : Nat) :
    CanReach (Step tm) (fun t => ∀ k ∈ t.outbox, k.id ≠ e.id) s := by
  have allowed : Allowed tm s (.materialize e.id now receivers) := by
    refine ⟨?_, nodup⟩
    simp [inv.find he, isPending, pending]
  have later := materialized_can_be_pruned (tm := tm) receivers.length
    (inv.step ⟨_, allowed, rfl⟩) (e := mark e.id (.materialized now) receivers.length e)
    (at_ := now)
    (by simp only [apply, inv.find he, settle]; exact List.mem_map_of_mem he)
    (by simp [mark]) (by simp [mark])
  rw [mark_id] at later
  exact CanReach.after ⟨_, allowed, rfl⟩ later

end Hub.Control.OutboxRetention
