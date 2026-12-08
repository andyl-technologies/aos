import Hub.Control.Outbox

/-!
# The event outbox: what is proved

`Hub.Control.Outbox` defines the outbox and its steps. This module states
the invariant and derives the guarantee: **every committed durable mutation
has exactly one outbox event and exactly one audit record, and every outbox
event is materialized exactly once**.

The audit half is exact in this sense. Under the inline discipline the
record exists from the moment the mutation commits. Under the derived
discipline it does not exist while the event is pending, exists exactly once
from the moment the event is settled, and every pending event can be settled
whatever else is in the queue. No interleaving of drainers, and no crash,
produces a second record or loses the first.

## Theorems

See `Hub.Control.Outbox` for the list with meanings. This module proves
`Inv.initial`, `Inv.step`, `Inv.reach`, `one_event_per_mutation`,
`audit_at_most_once`, `audit_exactly_once`, `pending_derived_unaudited`,
`deliveries_once`, `delivery_of_materialized`, `settled_refuses_drain`,
`settled_final`, `read_changes_nothing`, and `pending_can_settle`.
-/

namespace Hub.Control.Outbox

variable {ω : Type} [DecidableEq ω] {tm : Timing}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State ω) : Prop where
  /-- The outbox holds one row per committed mutation, in commit order. -/
  ids : s.outbox.map (·.id) = List.range s.next
  /-- No two audit records are of one mutation. -/
  audit_once : s.audit.Pairwise fun a b => a.mutation ≠ b.mutation
  /-- A mutation whose audit is inline, or whose event is settled, has an
  audit record. -/
  audited_of : ∀ e ∈ s.outbox, (e.discipline = .inline ∨ e.status ≠ .pending) →
    ∃ r ∈ s.audit, r.mutation = e.id
  /-- An audit record exists only for such a mutation. -/
  audited_only : ∀ r ∈ s.audit, ∀ e ∈ s.outbox, e.id = r.mutation →
    (e.discipline = .inline ∨ e.status ≠ .pending)
  /-- Every audit record is of a committed mutation. -/
  audit_known : ∀ r ∈ s.audit, r.mutation < s.next
  /-- Every delivery row belongs to a materialized event. -/
  delivered : ∀ d ∈ s.deliveries, ∃ e ∈ s.outbox, e.id = d.event ∧ e.status = .materialized
  /-- No two delivery rows are for one (webhook, event) pair. -/
  deliveries_once : s.deliveries.Pairwise (· ≠ ·)
  /-- No webhook is subscribed twice. -/
  hooks_once : s.hooks.Pairwise (· ≠ ·)

omit [DecidableEq ω] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State ω) := by
  constructor <;> simp [State.initial]

/-- Marking a row keeps every row's identity. -/
theorem mark_ids (id : Nat) (status : Status) (l : List Entry) :
    (l.map (mark id status)).map (·.id) = l.map (·.id) := by
  rw [List.map_map]
  refine List.map_congr_left fun e _ => ?_
  simp only [Function.comp, mark]
  split <;> rfl

/-- Counting a failed attempt keeps every row's identity. -/
theorem bump_ids (id : Nat) (l : List Entry) : (l.map (bump id)).map (·.id) = l.map (·.id) := by
  rw [List.map_map]
  refine List.map_congr_left fun e _ => ?_
  simp only [Function.comp, bump]
  split <;> rfl

omit [DecidableEq ω] in
/-- Every outbox row is of a committed mutation. -/
theorem Inv.known {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox) : e.id < s.next := by
  have : e.id ∈ s.outbox.map (·.id) := List.mem_map_of_mem he
  rw [inv.ids] at this
  exact List.mem_range.mp this

/-- Rows of a list whose identities are pairwise distinct are determined by
their identity. -/
theorem unique_of_pairwise {l : List Entry} (distinct : l.Pairwise fun a b => a.id ≠ b.id)
    {a b : Entry} (ha : a ∈ l) (hb : b ∈ l) (same : a.id = b.id) : a = b := by
  induction l with
  | nil => cases ha
  | cons head rest ih =>
    obtain ⟨first, others⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp ha with ha | ha <;> rcases List.mem_cons.mp hb with hb | hb
    · rw [ha, hb]
    · exact absurd (ha ▸ same) (first b hb)
    · exact absurd (hb ▸ same.symm) (first a ha)
    · exact ih others ha hb

omit [DecidableEq ω] in
/-- Two outbox rows with one identity are one row. -/
theorem Inv.unique {s : State ω} (inv : Inv s) {a b : Entry} (ha : a ∈ s.outbox)
    (hb : b ∈ s.outbox) (same : a.id = b.id) : a = b := by
  have distinct : s.outbox.Pairwise fun a b => a.id ≠ b.id := by
    have : (s.outbox.map (·.id)).Pairwise (· ≠ ·) := by
      rw [inv.ids]
      exact List.nodup_range
    exact List.pairwise_map.mp this
  exact unique_of_pairwise distinct ha hb same

omit [DecidableEq ω] in
/-- A row found by identity is in the outbox and has that identity. -/
theorem find_spec {s : State ω} {id : Nat} {e : Entry} (found : s.find id = some e) :
    e ∈ s.outbox ∧ e.id = id := by
  simp only [State.find] at found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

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
/-- Settling a pending event keeps the invariant. -/
theorem Inv.settle {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (pending : e.status = .pending) {status : Status} (settled : status ≠ .pending)
    (source : Source) {fanout : Bool} (fan : fanout = true → status = .materialized) :
    Inv (settle s e status source fanout) := by
  have known := inv.known he
  obtain ⟨ids, once, aof, aonly, aknown, del, donce, honce⟩ := inv
  have unique : ∀ k ∈ s.outbox, k.id = e.id → k = e := fun k hk same =>
    (Inv.unique ⟨ids, once, aof, aonly, aknown, del, donce, honce⟩ hk he same)
  have fresh : ∀ r ∈ s.audit, e.discipline = .derived → r.mutation ≠ e.id := by
    intro r hr derived same
    rcases aonly r hr e he same.symm with h | h
    · rw [derived] at h; cases h
    · exact h pending
  have undelivered : ∀ d ∈ s.deliveries, d.event ≠ e.id := by
    intro d hd same
    obtain ⟨k, hk, kid, done⟩ := del d hd
    rw [unique k hk (kid.trans same), pending] at done
    cases done
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, honce⟩
  · show (s.outbox.map (mark e.id status)).map (·.id) = List.range s.next
    rw [mark_ids]
    exact ids
  · simp only [Outbox.settle]
    split
    · next derived =>
      exact List.pairwise_cons.mpr ⟨fun r hr same => fresh r hr derived same.symm, once⟩
    · exact once
  · intro k' hk' audited
    simp only [Outbox.settle, List.mem_map] at hk'
    obtain ⟨k, hk, rfl⟩ := hk'
    simp only [Outbox.settle, mark] at audited ⊢
    by_cases same : k.id = e.id
    · have := unique k hk same
      subst this
      by_cases derived : k.discipline = .derived
      · simp [derived]
      · have inline : k.discipline = .inline := by cases hd : k.discipline <;> simp_all
        obtain ⟨r, hr, named⟩ := aof k hk (.inl inline)
        exact ⟨r, by simp [derived, hr], by simp [named]⟩
    · simp only [same, ↓reduceIte] at audited ⊢
      obtain ⟨r, hr, named⟩ := aof k hk audited
      exact ⟨r, by split <;> simp [hr], named⟩
  · intro r hr k' hk' named
    simp only [Outbox.settle, List.mem_map] at hk'
    obtain ⟨k, hk, rfl⟩ := hk'
    simp only [mark] at named ⊢
    by_cases same : k.id = e.id
    · simp [same, settled]
    · simp only [same, ↓reduceIte] at named ⊢
      have old : r ∈ s.audit := by
        simp only [Outbox.settle] at hr
        split at hr
        · rcases List.mem_cons.mp hr with rfl | hr
          · exact absurd named same
          · exact hr
        · exact hr
      exact aonly r old k hk named
  · intro r hr
    simp only [Outbox.settle] at hr
    split at hr
    · rcases List.mem_cons.mp hr with rfl | hr
      · exact known
      · exact aknown r hr
    · exact aknown r hr
  · intro d hd
    simp only [Outbox.settle] at hd ⊢
    have old : d ∈ s.deliveries → ∃ k ∈ s.outbox.map (mark e.id status),
        k.id = d.event ∧ k.status = .materialized := by
      intro hd
      obtain ⟨k, hk, kid, done⟩ := del d hd
      refine ⟨mark e.id status k, List.mem_map_of_mem hk, ?_, ?_⟩ <;>
        simp [mark, kid, undelivered d hd, done]
    split at hd
    · next on =>
      rcases List.mem_append.mp hd with new | hd
      · obtain ⟨w, _, rfl⟩ := List.mem_map.mp new
        exact ⟨mark e.id status e, List.mem_map_of_mem he, by simp [mark], by simp [mark, fan on]⟩
      · exact old hd
    · exact old hd
  · simp only [Outbox.settle]
    split
    · refine List.pairwise_append.mpr ⟨?_, donce, ?_⟩
      · refine List.pairwise_map.mpr (honce.imp ?_)
        intro a b apart same
        exact apart (by simpa using same)
      · intro a ha b hb same
        obtain ⟨w, _, rfl⟩ := List.mem_map.mp ha
        exact undelivered b hb (by rw [← same])
    · exact donce

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ω} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | commit discipline wellFormed =>
    obtain ⟨ids, once, aof, aonly, aknown, del, donce, honce⟩ := inv
    have known : ∀ k ∈ s.outbox, k.id < s.next := fun k hk =>
      Inv.known ⟨ids, once, aof, aonly, aknown, del, donce, honce⟩ hk
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, donce, honce⟩ <;> simp only [apply]
    · simp [ids, List.range_succ]
    · split
      · refine List.pairwise_cons.mpr ⟨fun r hr same => ?_, once⟩
        have := aknown r hr
        simp only at same
        omega
      · exact once
    · intro k hk audited
      rcases List.mem_append.mp hk with hk | hk
      · obtain ⟨r, hr, named⟩ := aof k hk audited
        exact ⟨r, by split <;> simp [hr], named⟩
      · simp only [List.mem_singleton] at hk
        subst hk
        simp only [ne_eq, not_true_eq_false, or_false] at audited
        exact ⟨⟨s.next, .inline⟩, by simp [audited], rfl⟩
    · intro r hr k hk named
      have old : r ∈ s.audit ∨ (discipline = .inline ∧ r.mutation = s.next) := by
        split at hr
        · next inline =>
          rcases List.mem_cons.mp hr with rfl | hr
          · exact .inr ⟨inline, rfl⟩
          · exact .inl hr
        · exact .inl hr
      rcases List.mem_append.mp hk with hk | hk
      · rcases old with hr | ⟨_, fresh⟩
        · exact aonly r hr k hk named
        · have := known k hk
          omega
      · simp only [List.mem_singleton] at hk
        subst hk
        rcases old with hr | ⟨inline, _⟩
        · have := aknown r hr
          simp only at named
          omega
        · exact .inl inline
    · intro r hr
      split at hr
      · rcases List.mem_cons.mp hr with rfl | hr
        · exact Nat.lt_succ_self _
        · exact Nat.lt_succ_of_lt (aknown r hr)
      · exact Nat.lt_succ_of_lt (aknown r hr)
    · intro d hd
      obtain ⟨k, hk, rest⟩ := del d hd
      exact ⟨k, List.mem_append_left _ hk, rest⟩
  | drain id =>
    simp only [Allowed] at allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact inv
    | some e =>
      simp only [found, Option.any_some, drainable, Bool.and_eq_true, decide_eq_true_eq] at allowed
      exact inv.settle (find_spec found).1 allowed.1 (by simp) .derived (fun _ => rfl)
  | stumble id =>
    obtain ⟨ids, once, aof, aonly, aknown, del, donce, honce⟩ := inv
    refine ⟨?_, once, ?_, ?_, aknown, ?_, donce, honce⟩ <;> simp only [apply]
    · show (s.outbox.map (bump id)).map (·.id) = List.range s.next
      rw [bump_ids]
      exact ids
    · intro k' hk' audited
      obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
      have same : (bump id k).id = k.id ∧ (bump id k).discipline = k.discipline ∧
          (bump id k).status = k.status := by
        simp only [bump]; split <;> simp
      rw [same.1]
      rw [same.2.1, same.2.2] at audited
      exact aof k hk audited
    · intro r hr k' hk' named
      obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hk'
      have same : (bump id k).id = k.id ∧ (bump id k).discipline = k.discipline ∧
          (bump id k).status = k.status := by
        simp only [bump]; split <;> simp
      rw [same.1] at named
      rw [same.2.1, same.2.2]
      exact aonly r hr k hk named
    · intro d hd
      obtain ⟨k, hk, kid, done⟩ := del d hd
      refine ⟨bump id k, List.mem_map_of_mem hk, ?_, ?_⟩ <;> (simp only [bump]; split <;> simp_all)
  | poison id =>
    simp only [Allowed] at allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact inv
    | some e =>
      simp only [found, Option.any_some, poisonable, Bool.and_eq_true, decide_eq_true_eq] at allowed
      exact inv.settle (find_spec found).1 allowed.1 (by simp) .deadLetter (fun h => nomatch h)
  | subscribe webhook =>
    exact ⟨inv.ids, inv.audit_once, inv.audited_of, inv.audited_only, inv.audit_known,
      inv.delivered, inv.deliveries_once,
      List.pairwise_cons.mpr ⟨fun w hw same => allowed (same ▸ hw), inv.hooks_once⟩⟩
  | unsubscribe webhook =>
    exact ⟨inv.ids, inv.audit_once, inv.audited_of, inv.audited_only, inv.audit_known,
      inv.delivered, inv.deliveries_once, inv.hooks_once.sublist List.erase_sublist⟩
  | read => exact inv
  | crash => exact inv

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State ω} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Exactly one event and one audit record -/

omit [DecidableEq ω] in
/-- **One event per mutation.** Every committed mutation has an outbox event,
and only one. -/
theorem one_event_per_mutation {s : State ω} (inv : Inv s) {m : Nat} (committed : m < s.next) :
    ∃ e ∈ s.outbox, e.id = m ∧ ∀ e' ∈ s.outbox, e'.id = m → e' = e := by
  have : m ∈ s.outbox.map (·.id) := by
    rw [inv.ids]
    exact List.mem_range.mpr committed
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp this
  exact ⟨e, he, rfl, fun e' he' same => inv.unique he' he same⟩

omit [DecidableEq ω] in
/-- **At most one audit record.** No mutation has two, whatever the
discipline and however many drainers raced. -/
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
/-- **Exactly one audit record.** A mutation whose audit is inline, or whose
event has been settled (materialized or dead-lettered), has an audit record,
and only one. -/
theorem audit_exactly_once {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (due : e.discipline = .inline ∨ e.status ≠ .pending) :
    ∃ r ∈ s.audit, r.mutation = e.id ∧ ∀ r' ∈ s.audit, r'.mutation = e.id → r' = r := by
  obtain ⟨r, hr, named⟩ := inv.audited_of e he due
  exact ⟨r, hr, named, fun r' hr' same => audit_at_most_once inv hr' hr (same.trans named.symm)⟩

omit [DecidableEq ω] in
/-- A derived mutation has no audit record while its event is pending: the
record is written by the settle, not before and not separately. -/
theorem pending_derived_unaudited {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (derived : e.discipline = .derived) (pending : e.status = .pending) :
    ∀ r ∈ s.audit, r.mutation ≠ e.id := by
  intro r hr same
  rcases inv.audited_only r hr e he same.symm with h | h
  · rw [derived] at h; cases h
  · exact h pending

/-! ## Materialized exactly once -/

omit [DecidableEq ω] in
/-- No (webhook, event) pair has two delivery rows. -/
theorem deliveries_once {s : State ω} (inv : Inv s) : s.deliveries.Pairwise (· ≠ ·) :=
  inv.deliveries_once

omit [DecidableEq ω] in
/-- Every delivery row belongs to an event that was materialized. A
dead-lettered or pending event has none. -/
theorem delivery_of_materialized {s : State ω} (inv : Inv s) {d : Delivery ω}
    (hd : d ∈ s.deliveries) {e : Entry} (he : e ∈ s.outbox) (same : e.id = d.event) :
    e.status = .materialized := by
  obtain ⟨k, hk, kid, done⟩ := inv.delivered d hd
  rw [inv.unique he hk (same.trans kid.symm)]
  exact done

omit [DecidableEq ω] in
/-- A settled event is not settled again: every drain, counted failure, and
dead-lettering of it is refused. Of any number of concurrent drainers, one
commits. -/
theorem settled_refuses_drain {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (settled : e.status ≠ .pending) :
    ¬ Allowed tm s (.drain e.id) ∧ ¬ Allowed tm s (.stumble e.id) ∧
      ¬ Allowed tm s (.poison e.id) := by
  simp [Allowed, inv.find he, drainable, retriable, poisonable, settled]

/-- A settled event's row never changes: its status is final. -/
theorem settled_final {s t : State ω} (inv : Inv s) (step : Step tm s t) {e : Entry}
    (he : e ∈ s.outbox) (settled : e.status ≠ .pending) : e ∈ t.outbox := by
  obtain ⟨ev, allowed, rfl⟩ := step
  have refused := settled_refuses_drain (tm := tm) inv he settled
  have kept : ∀ (k : Entry) (status : Status), k ∈ s.outbox → k.status = .pending →
      e ∈ s.outbox.map (mark k.id status) := by
    intro k status hk pending
    have other : e.id ≠ k.id := fun same => settled (inv.unique he hk same ▸ pending)
    have : mark k.id status e = e := by simp [mark, other]
    exact this ▸ List.mem_map_of_mem he
  cases ev with
  | commit discipline wellFormed => exact List.mem_append_left _ he
  | drain id =>
    simp only [Allowed] at allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact he
    | some k =>
      simp only [found, Option.any_some, drainable, Bool.and_eq_true, decide_eq_true_eq] at allowed
      exact kept k _ (find_spec found).1 allowed.1
  | stumble id =>
    have other : e.id ≠ id := fun same => refused.2.1 (same ▸ allowed)
    have : bump id e = e := by simp [bump, other]
    exact this ▸ List.mem_map_of_mem he
  | poison id =>
    simp only [Allowed] at allowed
    simp only [apply]
    cases found : s.find id with
    | none => exact he
    | some k =>
      simp only [found, Option.any_some, poisonable, Bool.and_eq_true, decide_eq_true_eq] at allowed
      exact kept k _ (find_spec found).1 allowed.1
  | subscribe webhook => exact he
  | unsubscribe webhook => exact he
  | read => exact he
  | crash => exact he

/-- Listing the audit log changes nothing: a read never drains the outbox,
never writes an audit record, and never inserts a delivery. -/
theorem read_changes_nothing (s : State ω) : apply s (.read : Event ω) = s :=
  rfl

/-! ## Every event has an exit -/

/-- **No event waits for another.** Every pending event can be settled in
one step, by a drain if its payload is well formed and by dead-lettering if
it is not, whatever else is in the outbox: in particular whatever older
events are pending, malformed, or failing. -/
theorem pending_can_settle {s : State ω} (inv : Inv s) {e : Entry} (he : e ∈ s.outbox)
    (pending : e.status = .pending) :
    CanReach (Step tm) (fun t => ∃ e' ∈ t.outbox, e'.id = e.id ∧ e'.status ≠ .pending) s := by
  have found := inv.find he
  cases wf : e.wellFormed with
  | true =>
    refine CanReach.after ⟨.drain e.id, by simp [Allowed, found, drainable, pending, wf], rfl⟩
      (CanReach.now ⟨mark e.id .materialized e, ?_, by simp [mark], by simp [mark]⟩)
    simp only [apply, found, settle]
    exact List.mem_map_of_mem he
  | false =>
    refine CanReach.after ⟨.poison e.id, by simp [Allowed, found, poisonable, pending, wf], rfl⟩
      (CanReach.now ⟨mark e.id (.dead (deathOf e)) e, ?_, by simp [mark], by simp [mark]⟩)
    simp only [apply, found, settle]
    exact List.mem_map_of_mem he

end Hub.Control.Outbox
