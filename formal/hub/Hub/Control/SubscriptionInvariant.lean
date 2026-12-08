import Hub.Control.Subscription

/-!
# Subscription matching: the definite sequence number, proved

`Hub.Control.Subscription` defines matching and the protocol that stamps
every subscription change with the next sequence number. This module proves
what the stamps buy: **the receivers of an event are fixed when it commits**.
They are the same in every later state, until the event is materialized,
whatever subscriptions are made, closed, changed, or compacted in between
and however late the drainer runs (`receivers_stable`, `fanout_definite`).
Deleting a webhook is the one deliberate exception: it takes effect at once
(`deleted_gets_nothing_later`).

The stability theorem is about *unsettled* events. Once an event is
materialized its delivery rows are the record of who received it; the log
row that covered it may then be compacted, so the log is not a history.

The module also shows every row of the log has an exit
(`subscription_can_be_removed`) and replays the rule this design replaces,
fan-out to the subscriptions current when the drainer runs
(`drainTime_depends_on_drain_order`).

## Theorems

* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `closed_le_close`, `closed_misses_future`: a closing stamp is at most the
  counter, so a closed row covers no event committed later.
* `hits_append_miss`, `hits_close`, `hits_filter_miss`, `removable_misses`:
  appending a row that starts later, closing rows at a later number, and
  removing rows that cover nothing unsettled each leave an event's covering
  subscriptions as they were.
* `next_le_step`, `next_le_reach`, `pending_back`, `Inv.unsettled`: the
  counter never goes back, a settled event stays settled, and an unsettled
  event is found by its number.
* `hits_step`, `receivers_stable`: the receivers of a committed, unsettled
  event are the same in every later reachable state.
* `fanout_definite`: whenever the drainer materializes an event, it inserts
  the receivers fixed at commit, less the webhooks deleted since.
* `subscribed_receives`: a subscription covering a committed event still
  receives it in every later state, until the event is settled.
* `deleted_step`, `deleted_gets_nothing_later`: no materialization after a
  webhook's deletion lists it.
* `can_drain`, `closed_can_be_removed`, `close_spec`,
  `subscription_can_be_removed`: every unsettled event can be
  settled and every subscription row can be closed and removed.
* `drainTime_depends_on_drain_order`, `definite_ignores_drain_order`,
  `runs_allowed`: fan-out to the subscriptions current at drain time depends
  on drain timing; the windowed rule does not.
-/

namespace Hub.Control.Subscription

variable {σ κ ω : Type} [DecidableEq σ] [DecidableEq κ] [DecidableEq ω]

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State σ κ ω) : Prop where
  /-- Every unsettled event is committed: its number is below the counter. -/
  pending_lt : ∀ e ∈ s.pending, e.seq < s.next
  /-- No two unsettled events have one sequence number. -/
  pending_distinct : s.pending.Pairwise fun a b => a.seq ≠ b.seq
  /-- A closed row's stamp is at most the counter. -/
  closed_le : ∀ b ∈ s.log, ∀ stop, b.closed = some stop → stop ≤ s.next

omit [DecidableEq σ] [DecidableEq κ] [DecidableEq ω] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State σ κ ω) := by
  constructor <;> simp [State.initial]

omit [DecidableEq σ] [DecidableEq κ] [DecidableEq ω] in
/-- Closing rows at the counter keeps every stamp at most the counter. -/
theorem closed_le_close {l : List (Row σ κ ω)} {n : Nat}
    (le : ∀ b ∈ l, ∀ stop, b.closed = some stop → stop ≤ n) (selected : Row σ κ ω → Bool) :
    ∀ b ∈ l.map (close n selected), ∀ stop, b.closed = some stop → stop ≤ n := by
  intro b' hb' stop closed
  obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hb'
  simp only [close] at closed
  split at closed
  · cases closed
    exact Nat.le_refl _
  · exact le b hb stop closed

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State σ κ ω} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨ev, -, rfl⟩ := step
  obtain ⟨lt, distinct, le⟩ := inv
  cases ev with
  | commit scope kind =>
    simp only [apply, applyWith]
    refine ⟨?_, ?_, ?_⟩
    · intro e he
      rcases List.mem_append.mp he with he | he
      · exact Nat.lt_succ_of_lt (lt e he)
      · rw [List.mem_singleton.mp he]
        exact Nat.lt_succ_self _
    · refine List.pairwise_append.mpr ⟨distinct, List.pairwise_singleton _ _, ?_⟩
      intro a ha b hb
      rw [List.mem_singleton.mp hb]
      exact Nat.ne_of_lt (lt a ha)
    · intro b hb stop closed
      exact Nat.le_succ_of_le (le b hb stop closed)
  | subscribe id webhook scope kinds =>
    simp only [apply, applyWith]
    refine ⟨lt, distinct, ?_⟩
    intro b hb stop closed
    rcases List.mem_append.mp hb with hb | hb
    · exact le b hb stop closed
    · rw [List.mem_singleton.mp hb] at closed
      cases closed
  | unsubscribe id => exact ⟨lt, distinct, closed_le_close le _⟩
  | change id newId scope kinds =>
    simp only [apply, applyWith]
    split
    · exact ⟨lt, distinct, le⟩
    · refine ⟨lt, distinct, ?_⟩
      intro b hb stop closed
      rcases List.mem_append.mp hb with hb | hb
      · exact closed_le_close le _ b hb stop closed
      · rw [List.mem_singleton.mp hb] at closed
        cases closed
  | delete webhook => exact ⟨lt, distinct, closed_le_close le _⟩
  | materialize seq =>
    simp only [apply, applyWith]
    split
    · exact ⟨lt, distinct, le⟩
    · exact ⟨fun e he => lt e ((List.mem_filter.mp he).1), distinct.sublist List.filter_sublist, le⟩
  | compact id => exact ⟨lt, distinct, fun b hb => le b ((List.mem_filter.mp hb).1)⟩
  | crash => exact ⟨lt, distinct, le⟩

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State σ κ ω} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

omit [DecidableEq ω] in
/-- A closed row covers no event committed later: every later event is
numbered at or above the counter, and the stamp is at most the counter. -/
theorem closed_misses_future {s : State σ κ ω} (inv : Inv s) {b : Row σ κ ω} (hb : b ∈ s.log)
    {stop : Nat} (closed : b.closed = some stop) {e : Emitted σ κ} (later : s.next ≤ e.seq) :
    b.covers e = false := by
  cases covered : b.covers e with
  | false => rfl
  | true =>
    have := ((covers_iff b e).mp covered).2.2.2 stop closed
    have := inv.closed_le b hb stop closed
    omega

/-! ## The receivers of a committed event do not change -/

omit [DecidableEq ω] in
/-- Appending a row that does not cover an event changes no hit. -/
theorem hits_append_miss {l : List (Row σ κ ω)} {b : Row σ κ ω} {e : Emitted σ κ}
    (miss : b.covers e = false) : hits (l ++ [b]) e = hits l e := by
  simp [hits, List.filter_append, miss]

omit [DecidableEq ω] in
/-- Closing rows at a number above an event's changes no hit of that event. -/
theorem hits_close {e : Emitted σ κ} {n : Nat} (below : e.seq < n)
    (selected : Row σ κ ω → Bool) :
    ∀ (l : List (Row σ κ ω)), hits (l.map (close n selected)) e = hits l e
  | [] => rfl
  | b :: rest => by
    have ih : hits (rest.map (close n selected)) e = hits rest e := hits_close below selected rest
    have same : (close n selected b).covers e = b.covers e ∧
        (close n selected b).webhook = b.webhook := by
      simp only [close]
      split
      · next hit =>
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hit
        simp [Row.covers, inWindow, hit.2, below]
      · exact ⟨rfl, rfl⟩
    simp only [hits, List.map_cons, List.filter_cons, same.1] at ih ⊢
    split
    · simp only [List.map_cons, same.2, ih]
    · exact ih

omit [DecidableEq ω] in
/-- Removing rows that do not cover an event changes no hit of that event. -/
theorem hits_filter_miss {e : Emitted σ κ} (keep : Row σ κ ω → Bool) :
    ∀ (l : List (Row σ κ ω)), (∀ b ∈ l, keep b = false → b.covers e = false) →
      hits (l.filter keep) e = hits l e
  | [], _ => rfl
  | b :: rest, miss => by
    have ih : hits (rest.filter keep) e = hits rest e :=
      hits_filter_miss keep rest fun c hc => miss c (List.mem_cons_of_mem _ hc)
    simp only [hits] at ih ⊢
    cases kept : keep b with
    | true =>
      simp only [List.filter_cons, kept, ↓reduceIte]
      split
      · simp only [List.map_cons, ih]
      · exact ih
    | false =>
      simp only [List.filter_cons, kept, miss b List.mem_cons_self kept, Bool.false_eq_true,
        ↓reduceIte]
      exact ih

omit [DecidableEq ω] in
/-- A removable row covers no unsettled event. -/
theorem removable_misses {s : State σ κ ω} {b : Row σ κ ω} (removable : s.removable b = true)
    {e : Emitted σ κ} (he : e ∈ s.pending) : b.covers e = false := by
  cases covered : b.covers e with
  | false => rfl
  | true =>
    simp only [State.removable] at removable
    split at removable
    · cases removable
    · next stop closed =>
      have above := List.all_eq_true.mp removable e he
      have := ((covers_iff b e).mp covered).2.2.2 stop closed
      simp only [decide_eq_true_eq] at above
      omega

/-- **One step changes no committed event's hits.** Whatever step is taken,
the covering subscriptions of an event that is committed and unsettled are
the same after it as before. -/
theorem hits_step {s : State σ κ ω} (inv : Inv s) (ev : Event σ κ ω) {e : Emitted σ κ}
    (he : e ∈ s.pending) : hits (apply s ev).log e = hits s.log e := by
  have below := inv.pending_lt e he
  cases ev with
  | commit scope kind => rfl
  | subscribe id webhook scope kinds =>
    exact hits_append_miss (covers_from_since below)
  | unsubscribe id => exact hits_close below _ _
  | change id newId scope kinds =>
    simp only [apply, applyWith]
    split
    · rfl
    · rw [hits_append_miss (covers_from_since below)]
      exact hits_close below _ _
  | delete webhook => exact hits_close below _ _
  | materialize seq =>
    simp only [apply, applyWith]
    split <;> rfl
  | compact id =>
    refine hits_filter_miss _ _ fun b _ gone => ?_
    simp only [Bool.not_eq_false', Bool.and_eq_true] at gone
    exact removable_misses gone.2 he
  | crash => rfl

/-- A step never lowers the counter. -/
theorem next_le_step {s t : State σ κ ω} (step : Step s t) : s.next ≤ t.next := by
  obtain ⟨ev, -, rfl⟩ := step
  cases ev <;> simp only [apply, applyWith] <;> first | exact Nat.le_refl _ | skip
  · exact Nat.le_succ _
  · split <;> exact Nat.le_refl _
  · split <;> exact Nat.le_refl _

/-- A run never lowers the counter. -/
theorem next_le_reach {s t : State σ κ ω} (run : Star Step s t) : s.next ≤ t.next := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih => exact Nat.le_trans ih (next_le_step step)

/-- An event that is committed before a step and unsettled after it was
unsettled before it: a settled event stays settled. -/
theorem pending_back {s t : State σ κ ω} (step : Step s t) {e : Emitted σ κ}
    (committed : e.seq < s.next) (he : e ∈ t.pending) : e ∈ s.pending := by
  obtain ⟨ev, -, rfl⟩ := step
  cases ev with
  | commit scope kind =>
    rcases List.mem_append.mp he with he | he
    · exact he
    · rw [List.mem_singleton.mp he] at committed
      exact absurd committed (Nat.lt_irrefl _)
  | change id newId scope kinds =>
    simp only [apply, applyWith] at he
    split at he <;> exact he
  | materialize seq =>
    simp only [apply, applyWith] at he
    split at he
    · exact he
    · exact (List.mem_filter.mp he).1
  | subscribe id webhook scope kinds => exact he
  | unsubscribe id => exact he
  | delete webhook => exact he
  | compact id => exact he
  | crash => exact he

/-- **The definite sequence number.** The receivers of an event are fixed
when it commits. In every state reached later in which the event is still
unsettled, the receivers computed from the subscription log are the ones
computed when it committed, whatever subscriptions were made, closed,
changed, or compacted in between. -/
theorem receivers_stable {s t : State σ κ ω} (run : Star Step s t) (inv : Inv s)
    {e : Emitted σ κ} (committed : e.seq < s.next) (unsettled : e ∈ t.pending) :
    receivers t.log e = receivers s.log e := by
  induction run with
  | refl => rfl
  | tail first step ih =>
    have before := pending_back step (Nat.lt_of_lt_of_le committed (next_le_reach first)) unsettled
    obtain ⟨ev, -, rfl⟩ := step
    simp only [receivers] at ih ⊢
    rw [hits_step (inv.reach first) ev before, ih before]

omit [DecidableEq σ] [DecidableEq κ] [DecidableEq ω] in
/-- An unsettled event is the one found by its sequence number. -/
theorem Inv.unsettled {s : State σ κ ω} (inv : Inv s) {e : Emitted σ κ} (he : e ∈ s.pending) :
    s.unsettled e.seq = some e := by
  have distinct := inv.pending_distinct
  simp only [State.unsettled]
  generalize s.pending = l at he distinct
  induction l with
  | nil => cases he
  | cons head rest ih =>
    obtain ⟨first, others⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp he with rfl | he
    · simp
    · have : head.seq ≠ e.seq := first e he
      simp only [List.find?_cons, this, decide_false]
      exact ih he others

/-- **Fan-out does not depend on drain timing.** Whenever the drainer gets
to an event, the delivery rows it inserts are for the receivers fixed when
the event committed, less the webhooks deleted since. -/
theorem fanout_definite {s t : State σ κ ω} (run : Star Step s t) (inv : Inv s)
    {e : Emitted σ κ} (committed : e.seq < s.next) (unsettled : e ∈ t.pending) :
    (apply t (.materialize e.seq)).fanout =
      (e.seq, (receivers s.log e).filter fun w => decide (w ∉ t.deleted)) :: t.fanout := by
  simp only [apply, applyWith, (inv.reach run).unsettled unsettled, liveReceivers,
    receivers_stable run inv committed unsettled]

/-- A subscription that covers a committed event still receives it in every
later state in which the event is unsettled: closing the subscription,
changing it, or compacting the log does not take the event from it. -/
theorem subscribed_receives {s t : State σ κ ω} (run : Star Step s t) (inv : Inv s)
    {b : Row σ κ ω} (hb : b ∈ s.log) {e : Emitted σ κ} (committed : e.seq < s.next)
    (covered : b.covers e = true) (unsettled : e ∈ t.pending) :
    b.webhook ∈ receivers t.log e := by
  rw [receivers_stable run inv committed unsettled]
  exact mem_receivers.mpr ⟨b, hb, rfl, covered⟩

/-! ## Deletion takes effect immediately -/

/-- One step keeps a webhook deleted and adds no materialization that lists
it. -/
theorem deleted_step {s t : State σ κ ω} (step : Step s t) {w : ω} (gone : w ∈ s.deleted) :
    w ∈ t.deleted ∧ ∀ entry ∈ t.fanout, entry ∈ s.fanout ∨ w ∉ entry.2 := by
  obtain ⟨ev, -, rfl⟩ := step
  cases ev with
  | delete webhook => exact ⟨List.mem_cons_of_mem _ gone, fun entry h => .inl h⟩
  | change id newId scope kinds =>
    simp only [apply, applyWith]
    split <;> exact ⟨gone, fun entry h => .inl h⟩
  | materialize seq =>
    simp only [apply, applyWith]
    split
    · exact ⟨gone, fun entry h => .inl h⟩
    · refine ⟨gone, fun entry h => ?_⟩
      rcases List.mem_cons.mp h with rfl | h
      · exact .inr (deleted_receives_nothing gone _ _)
      · exact .inl h
  | commit scope kind => exact ⟨gone, fun entry h => .inl h⟩
  | subscribe id webhook scope kinds => exact ⟨gone, fun entry h => .inl h⟩
  | unsubscribe id => exact ⟨gone, fun entry h => .inl h⟩
  | compact id => exact ⟨gone, fun entry h => .inl h⟩
  | crash => exact ⟨gone, fun entry h => .inl h⟩

/-- **A deleted webhook receives nothing materialized after its deletion.**
Every materialization recorded in a later state either was already recorded
when the webhook was deleted or does not list it, even for events committed
while it was subscribed. -/
theorem deleted_gets_nothing_later {s t : State σ κ ω} (run : Star Step s t) {w : ω}
    (gone : w ∈ s.deleted) : ∀ entry ∈ t.fanout, entry ∈ s.fanout ∨ w ∉ entry.2 := by
  suffices h : w ∈ t.deleted ∧ ∀ entry ∈ t.fanout, entry ∈ s.fanout ∨ w ∉ entry.2 from h.2
  induction run with
  | refl => exact ⟨gone, fun entry h => .inl h⟩
  | tail _ step ih =>
    obtain ⟨still, old⟩ := ih
    obtain ⟨kept, new⟩ := deleted_step step still
    refine ⟨kept, fun entry h => ?_⟩
    rcases new entry h with h | h
    · exact old entry h
    · exact .inr h

/-! ## Every row has an exit -/

/-- Every unsettled event can be settled, leaving the subscription log as it
is. -/
theorem can_drain : ∀ (n : Nat) (s : State σ κ ω), s.pending.length ≤ n →
    CanReach Step (fun t => t.pending = [] ∧ t.log = s.log) s
  | 0, s, short => CanReach.now ⟨List.length_eq_zero_iff.mp (Nat.le_zero.mp short), rfl⟩
  | n + 1, s, short => by
    cases shape : s.pending with
    | nil => exact CanReach.now ⟨shape, rfl⟩
    | cons e rest =>
      have found : s.unsettled e.seq = some e := by simp [State.unsettled, shape]
      have allowed : Allowed s (.materialize e.seq) := by simp [Allowed, found]
      have fewer : (apply s (.materialize e.seq)).pending.length ≤ n := by
        simp only [apply, applyWith, found, shape, List.filter_cons, ne_eq, not_true_eq_false,
          decide_false, Bool.false_eq_true, ↓reduceIte]
        have := List.length_filter_le (fun p : Emitted σ κ => decide (¬p.seq = e.seq)) rest
        rw [shape, List.length_cons] at short
        omega
      have same : (apply s (.materialize e.seq)).log = s.log := by
        simp only [apply, applyWith, found]
      obtain ⟨t, run, empty, log⟩ := can_drain n _ fewer
      exact ⟨t, Star.head ⟨_, allowed, rfl⟩ run, empty, log.trans same⟩

/-- A subscription whose rows are all closed can be removed: settle the
unsettled events, then compact. -/
theorem closed_can_be_removed {s : State σ κ ω} {id : Nat} {b : Row σ κ ω} (hb : b ∈ s.log)
    (named : b.id = id) (closed : ∀ c ∈ s.log, c.id = id → c.closed ≠ none) :
    CanReach Step (fun t => ∀ c ∈ t.log, c.id ≠ id) s := by
  obtain ⟨t, run, empty, log⟩ := can_drain s.pending.length s (Nat.le_refl _)
  have removable : ∀ c ∈ t.log, c.id = id → t.removable c = true := by
    intro c hc same
    have := closed c (log ▸ hc) same
    simp only [State.removable, empty]
    split
    · next none => exact absurd none this
    · rfl
  refine CanReach.extend run (CanReach.after ⟨.compact id, ?_, rfl⟩ (CanReach.now ?_))
  · simp only [Allowed, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨b, log ▸ hb, named, removable b (log ▸ hb) named⟩
  · intro c hc same
    simp only [apply, applyWith, List.mem_filter, Bool.not_eq_true', Bool.and_eq_false_iff,
      decide_eq_false_iff_not] at hc
    rcases hc.2 with other | kept
    · exact other same
    · rw [removable c hc.1 same] at kept
      cases kept

omit [DecidableEq σ] [DecidableEq κ] [DecidableEq ω] in
/-- A closed row keeps its identity and is closed. -/
theorem close_spec (stop : Nat) (id : Nat) (b : Row σ κ ω) :
    (close stop (fun b => decide (b.id = id)) b).id = b.id ∧
      (b.id = id → (close stop (fun b => decide (b.id = id)) b).closed ≠ none) := by
  simp only [close]
  cases shut : b.closed with
  | none =>
    by_cases same : b.id = id <;> simp [same]
  | some stop' => simp [shut]

/-- **Every subscription row can be removed.** Close it if it is open,
settle the unsettled events, and compact: the log does not grow without
bound. -/
theorem subscription_can_be_removed {s : State σ κ ω} {b : Row σ κ ω} (hb : b ∈ s.log) :
    CanReach Step (fun t => ∀ c ∈ t.log, c.id ≠ b.id) s := by
  by_cases isOpen : s.log.any (openWith b.id) = true
  · refine CanReach.after ⟨.unsubscribe b.id, isOpen, rfl⟩ ?_
    refine closed_can_be_removed (b := close s.next (fun c => decide (c.id = b.id)) b)
      (List.mem_map_of_mem hb) (close_spec _ _ b).1 ?_
    intro c' hc' same
    obtain ⟨c, -, rfl⟩ := List.mem_map.mp hc'
    exact (close_spec s.next b.id c).2 ((close_spec s.next b.id c).1 ▸ same)
  · refine closed_can_be_removed hb rfl fun c hc same none => isOpen ?_
    simp only [List.any_eq_true, openWith, Bool.and_eq_true, decide_eq_true_eq,
      Option.isNone_iff_eq_none]
    exact ⟨c, hc, same, none⟩

/-! ## Counterexample: fan-out to the subscriptions current at drain time -/

/-- Whether a row is open and covers an event's scope and kind, ignoring the
window: the test a drainer applies when it looks only at the subscriptions
that exist when it runs. -/
def Row.current (b : Row σ κ ω) (e : Emitted σ κ) : Bool :=
  b.closed.isNone && b.scope.isPrefixOf e.scope && wants b.kinds e.kind

/-- The weakened rule: deliver to the webhooks subscribed when the drainer
runs. This is the fan-out of `Hub.Control.Outbox`, which reads its current
`hooks`. -/
def drainTime (deleted : List ω) (log : List (Row σ κ ω)) (e : Emitted σ κ) : List ω :=
  (dedup ((log.filter (·.current e)).map (·.webhook))).filter fun w => decide (w ∉ deleted)

/-- The state after a list of steps under a fan-out rule. -/
def runWith (rule : List ω → List (Row σ κ ω) → Emitted σ κ → List ω)
    (events : List (Event σ κ ω)) : State σ κ ω :=
  events.foldl (applyWith rule) State.initial

/-- Webhook 7 subscribes, event 0 commits, the drainer materializes it, and
then the webhook unsubscribes. -/
def drainedEarly : List (Event Nat Nat Nat) :=
  [.subscribe 1 7 [] [], .commit [] 0, .materialize 0, .unsubscribe 1]

/-- The same subscription changes and the same commit in the same order; the
drainer gets to the event only after the webhook unsubscribed. -/
def drainedLate : List (Event Nat Nat Nat) :=
  [.subscribe 1 7 [] [], .commit [] 0, .unsubscribe 1, .materialize 0]

/-- Every step of both runs is allowed by the protocol. -/
theorem runs_allowed :
    (trace State.initial drainedEarly).1.all Except.toBool = true ∧
      (trace State.initial drainedLate).1.all Except.toBool = true := by
  decide

/-- **Fan-out at drain time depends on drain timing.** Under the weakened
rule the webhook receives event 0 when the drainer is prompt and does not
when it is slow, though it was subscribed when the event committed in both
runs. -/
theorem drainTime_depends_on_drain_order :
    (runWith drainTime drainedEarly).fanout = [(0, [7])] ∧
      (runWith drainTime drainedLate).fanout = [(0, [])] := by
  decide

/-- Under the specification's rule both runs deliver event 0 to the webhook
that was subscribed when it committed. -/
theorem definite_ignores_drain_order :
    (runWith liveReceivers drainedEarly).fanout = [(0, [7])] ∧
      (runWith liveReceivers drainedLate).fanout = [(0, [7])] := by
  decide

end Hub.Control.Subscription
