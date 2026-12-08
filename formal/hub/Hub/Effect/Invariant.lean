import Hub.Effect.Guard

/-!
# Safety and exits of the mutation guard

`Inv` is what holds of one key in every state the protocol of
`Hub.Effect.Guard` can reach. Its content, in words:

* at most one request can still take effect, and it belongs to the pending
  intent (`Inv.liveFlight`). Every other request in flight is past the
  platform bound and inert;
* while the pending intent's request has not taken effect, the provider holds
  exactly what the guard last recorded, and the guard's incarnation equals
  the number of visible changes the provider has made (`Inv.quiet`);
* once it has taken effect, exactly one change is unrecorded, and reading the
  object tells which (`Inv.effect`);
* a pending deletion names the current incarnation, and the object is there
  (`Inv.deleteCurrent`).

Settlement is sound because of the first point and `Timing.Valid`: by the
time the guard may settle, the one request that could still land no longer
can, so what the guard reads is final (`Inv.settle`, `settle_reads_truth`).

The fence always ends. From any state at all, advancing the guard's clock and
settling clears the pending intent (`fence_ends`); no reply, no operator, and
no other key is needed.

## Theorems

* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `Inv.begin_`, `Inv.dispatch`, `Inv.land`, `Inv.drop`, `Inv.advance`,
  `Inv.crash`, `Inv.receipts`, `Inv.database`: each kind of step keeps the
  invariant.
* `Inv.record_some`, `Inv.record_none`, `Inv.settle`: recording an outcome keeps
  the invariant; recording "not performed" is where the platform bound is used.
* `Inv.idle`: with no intent pending there is no unrecorded effect.
* `Inv.observe_none`, `Inv.observe_some`: what reading the object shows before
  and after the request takes effect.
* `past_bound`: a request whose settlement wait has passed is past the platform bound.
* `State.record_pending`: recording an outcome clears the pending intent.
* `land_only_pending`: a request that can still take effect belongs to the
  pending intent, whose effect has not happened yet.
* `one_at_a_time`: two requests that can both still take effect are the same request.
* `quiet_without_intent`: with no intent pending, no request in flight can ever land.
* `settle_sound`: after a settlement no request in flight can land, so nothing
  can overtake the next operation.
* `settle_reads_truth`: what a settlement reads is exactly whether the request took effect.
* `changes_counted`: the incarnation equals the provider's visible changes, less
  the one unrecorded change of a pending intent.
* `settled_matches_provider`: with no intent pending, the provider holds an
  object exactly when the guard's record says so.
* `delete_removes_reviewed`: a deletion that lands removes the incarnation it reviewed and no other.
* `receipt_incarnation_issued`: no receipt names an incarnation beyond the counter.
* `fence_ends`: from every state, the pending intent can be cleared by clock
  advance and settlement alone.
* `fence_ends_quiet`: from every reachable state, the key can reach a state with
  no intent and no request that can land.
-/

namespace Hub.Effect

open Hub.Store (Object)

/-- The incarnation a result records, if the request took effect. -/
def Result.incarnation : Result → Option Nat
  | .stored incarnation _ => some incarnation
  | .deleted incarnation => some incarnation
  | .notPerformed => none

/-! ## The invariant -/

/-- What holds of a key in every reachable state. -/
structure Inv (cfg : Timing) (s : State) : Prop where
  /-- Every request in flight carries an attempt number the guard issued. -/
  flightIssued : ∀ n f, s.flights n = some f → n < s.attempts
  /-- The object carries an attempt number the guard issued. -/
  objectIssued : ∀ o, s.object = some o → o.stamp < s.attempts
  /-- The pending intent carries an attempt number the guard issued. -/
  pendingIssued : ∀ i, s.pending = some i → i.attempt < s.attempts
  /-- A request that can still take effect is the pending intent's own, sent
  at the recorded dispatch time, and the intent's effect has not happened. -/
  liveFlight : ∀ n f, s.flights n = some f → s.now ≤ cfg.landBy f.sent →
    ∃ i, s.pending = some i ∧ i.attempt = n ∧ i.dispatched = some f.sent ∧ f.kind = i.kind ∧
      s.landed = none
  /-- An intent with no dispatch mark has no request and no effect. -/
  undispatched : ∀ i, s.pending = some i → i.dispatched = none →
    s.flights i.attempt = none ∧ s.landed = none
  /-- With no unrecorded effect, the provider holds what the guard recorded,
  the incarnation counts every visible change, and the object does not carry
  the pending attempt's number. -/
  quiet : s.landed = none →
    s.object.isSome = s.live ∧ s.landings = s.incarnation ∧
      ∀ i o, s.pending = some i → s.object = some o → o.stamp ≠ i.attempt
  /-- An unrecorded effect belongs to the pending intent, whose request is no
  longer in flight; it is the only unrecorded change; and reading the object
  shows it. -/
  effect : ∀ out, s.landed = some out →
    ∃ i, s.pending = some i ∧ s.flights i.attempt = none ∧ (∃ sent, i.dispatched = some sent) ∧
      s.landings = s.incarnation + 1 ∧ observe i s.object = some out
  /-- A pending deletion names the current incarnation, and until it takes
  effect the guard's record says an object is there. -/
  deleteCurrent : ∀ i reviewed, s.pending = some i → i.kind = .delete reviewed →
    reviewed = s.incarnation ∧ (s.landed = none → s.live = true)
  /-- No receipt names an incarnation the counter has not reached. -/
  receiptIssued : ∀ id r k, s.receipts id = some r → r.result.incarnation = some k →
    k ≤ s.incarnation

namespace Inv

variable {cfg : Timing} {s : State}

/-- A key nobody has written satisfies the invariant (`Inv.init`). -/
theorem init : Inv cfg .init where
  flightIssued := fun _ _ h => nomatch h
  objectIssued := fun _ h => nomatch h
  pendingIssued := fun _ h => nomatch h
  liveFlight := fun _ _ h => nomatch h
  undispatched := fun _ h => nomatch h
  quiet := fun _ => ⟨rfl, rfl, fun _ _ h => nomatch h⟩
  effect := fun _ h => nomatch h
  deleteCurrent := fun _ _ h => nomatch h
  receiptIssued := fun _ _ _ h => nomatch h

/-- With no intent pending there is no unrecorded effect. -/
theorem idle (inv : Inv cfg s) (none_ : s.pending = none) : s.landed = none := by
  cases h : s.landed with
  | none => rfl
  | some out =>
    obtain ⟨i, hi, _⟩ := inv.effect out h
    rw [none_] at hi
    cases hi

/-- Reading the object for a pending intent whose request has not taken
effect shows nothing. -/
theorem observe_none (inv : Inv cfg s) {i : Intent} (pending : s.pending = some i)
    (quiet : s.landed = none) : observe i s.object = none := by
  have q := inv.quiet quiet
  cases hd : i.dispatched with
  | none => simp [observe, hd]
  | some sent =>
    cases hk : i.kind with
    | put body =>
      cases ho : s.object with
      | none => simp [observe, hd, hk]
      | some o => simp [observe, hd, hk, q.2.2 i o pending ho]
    | delete reviewed =>
      have alive := (inv.deleteCurrent i reviewed pending hk).2 quiet
      cases ho : s.object with
      | none =>
        have present := q.1
        rw [ho, alive] at present
        cases present
      | some o => simp [observe, hd, hk]

/-- A reading that shows an outcome shows whether an object is left. -/
theorem observe_some {i : Intent} {object : Option Object} {out : Outcome}
    (h : observe i object = some out) : object.isSome = out.leavesObject := by
  unfold observe at h
  split at h
  · cases h
  · split at h
    · split at h
      · cases h; rfl
      · cases h
    · cases h
    · cases h; rfl
    · cases h

/-- Recording an effect that happened keeps the invariant. -/
theorem record_some (inv : Inv cfg s) {i : Intent} {out : Outcome}
    (landed : s.landed = some out) (pending : s.pending = some i) :
    Inv cfg (s.record i (some out)) := by
  obtain ⟨j, hj, _, _, counted, seen⟩ := inv.effect out landed
  rw [pending] at hj
  cases hj
  exact
    { flightIssued := inv.flightIssued
      objectIssued := inv.objectIssued
      pendingIssued := fun _ h => nomatch h
      liveFlight := fun n f hf alive => by
        obtain ⟨_, _, _, _, _, quiet⟩ := inv.liveFlight n f hf alive
        rw [landed] at quiet
        cases quiet
      undispatched := fun _ h => nomatch h
      quiet := fun _ => ⟨observe_some seen, counted, fun _ _ h => nomatch h⟩
      effect := fun _ h => nomatch h
      deleteCurrent := fun _ _ h => nomatch h
      receiptIssued := fun id r k hr hk => by
        simp only [State.record, Map.set] at hr
        split at hr
        · cases hr
          cases out <;>
            (simp only [Outcome.result, Result.incarnation, Option.some.injEq] at hk
             exact Nat.le_of_eq hk.symm)
        · exact Nat.le_succ_of_le (inv.receiptIssued id r k hr hk) }

/-- A request whose settlement wait has passed is past the platform bound,
when the wait covers the bound. -/
theorem past_bound {sent timeout pause wait now : Nat} (covers : timeout + pause ≤ wait)
    (due : sent + wait < now) (alive : now ≤ sent + timeout + pause) : False := by
  omega

/-- Recording that nothing happened keeps the invariant, provided the intent
is settleable: this is where the platform bound is used. -/
theorem record_none (valid : cfg.Valid) (inv : Inv cfg s) {i : Intent}
    (quiet : s.landed = none) (pending : s.pending = some i) (due : i.Settleable cfg s.now) :
    Inv cfg (s.record i none) :=
  { flightIssued := inv.flightIssued
    objectIssued := inv.objectIssued
    pendingIssued := fun _ h => nomatch h
    liveFlight := fun n f hf alive => by
      obtain ⟨j, hj, _, sent, _, _⟩ := inv.liveFlight n f hf alive
      rw [pending] at hj
      cases hj
      have covers := valid.covers
      simp only [Intent.Settleable, sent] at due
      exact (past_bound valid.covers due alive).elim
    undispatched := fun _ h => nomatch h
    quiet := fun _ => ⟨(inv.quiet quiet).1, (inv.quiet quiet).2.1, fun _ _ h => nomatch h⟩
    effect := fun _ h => nomatch h
    deleteCurrent := fun _ _ h => nomatch h
    receiptIssued := fun id r k hr hk => by
      simp only [State.record, Map.set] at hr
      split at hr
      · cases hr
        cases hk
      · exact inv.receiptIssued id r k hr hk }

/-- Settling keeps the invariant. The reading is the truth: it shows the
effect exactly when the request took effect. -/
theorem settle (valid : cfg.Valid) (inv : Inv cfg s) {i : Intent} (pending : s.pending = some i)
    (due : i.Settleable cfg s.now) : Inv cfg (s.record i (observe i s.object)) := by
  cases landed : s.landed with
  | none =>
    rw [inv.observe_none pending landed]
    exact inv.record_none valid landed pending due
  | some out =>
    obtain ⟨j, hj, _, _, _, seen⟩ := inv.effect out landed
    rw [pending] at hj
    cases hj
    rw [seen]
    exact inv.record_some landed pending

/-- Beginning an operation keeps the invariant. -/
theorem begin_ (inv : Inv cfg s) {id : OpId} {kind : Kind}
    (allowed : Allowed cfg s (.begin id kind)) : Inv cfg (apply s (.begin id kind)) := by
  obtain ⟨idle_, _, _, current⟩ := allowed
  have quiet := inv.idle idle_
  exact
    { flightIssued := fun n f h => Nat.lt_succ_of_lt (inv.flightIssued n f h)
      objectIssued := fun o h => Nat.lt_succ_of_lt (inv.objectIssued o h)
      pendingIssued := fun i h => by
        cases h
        exact Nat.lt_succ_self _
      liveFlight := fun n f hf alive => by
        obtain ⟨_, hj, _⟩ := inv.liveFlight n f hf alive
        rw [idle_] at hj
        cases hj
      undispatched := fun i h _ => by
        cases h
        refine ⟨?_, quiet⟩
        cases hf : s.flights s.attempts with
        | none => exact hf
        | some f => exact absurd (inv.flightIssued _ f hf) (Nat.lt_irrefl _)
      quiet := fun _ =>
        ⟨(inv.quiet quiet).1, (inv.quiet quiet).2.1, fun i o h ho => by
          cases h
          exact Nat.ne_of_lt (inv.objectIssued o ho)⟩
      effect := fun out h => by
        have : s.landed = some out := h
        rw [quiet] at this
        cases this
      deleteCurrent := fun i reviewed h hk => by
        cases h
        cases hk
        exact ⟨current.2, fun _ => current.1⟩
      receiptIssued := inv.receiptIssued }

/-- Dispatching keeps the invariant. -/
theorem dispatch (inv : Inv cfg s) (allowed : Allowed cfg s .dispatch) :
    Inv cfg (apply s .dispatch) := by
  obtain ⟨i, pending, unsent, _⟩ := allowed
  obtain ⟨noFlight, quiet⟩ := inv.undispatched i pending unsent
  simp only [apply, pending]
  exact
    { flightIssued := fun n f h => by
        simp only [Map.set] at h
        split at h
        · rename_i same
          exact same ▸ inv.pendingIssued i pending
        · exact inv.flightIssued n f h
      objectIssued := inv.objectIssued
      pendingIssued := fun j h => by
        cases h
        exact inv.pendingIssued i pending
      liveFlight := fun n f h alive => by
        simp only [Map.set] at h
        split at h
        · rename_i same
          cases h
          exact ⟨_, rfl, same.symm, rfl, rfl, quiet⟩
        · rename_i other
          obtain ⟨j, hj, attempt, _⟩ := inv.liveFlight n f h alive
          rw [pending] at hj
          cases hj
          exact absurd attempt.symm other
      undispatched := fun j h unsent' => by
        cases h
        cases unsent'
      quiet := fun _ =>
        ⟨(inv.quiet quiet).1, (inv.quiet quiet).2.1, fun j o h ho => by
          cases h
          exact (inv.quiet quiet).2.2 i o pending ho⟩
      effect := fun out h => by
        have : s.landed = some out := h
        rw [quiet] at this
        cases this
      deleteCurrent := fun j reviewed h hk => by
        cases h
        exact inv.deleteCurrent i reviewed pending hk
      receiptIssued := inv.receiptIssued }

/-- A request taking effect keeps the invariant. -/
theorem land (inv : Inv cfg s) {attempt : Nat} (allowed : Allowed cfg s (.land attempt)) :
    Inv cfg (apply s (.land attempt)) := by
  obtain ⟨f, flying, alive⟩ := allowed
  obtain ⟨i, pending, mine, sent, kind, quiet⟩ := inv.liveFlight attempt f flying alive
  have q := inv.quiet quiet
  have others : ∀ n g, (s.flights.erase attempt) n = some g → cfg.landBy g.sent < s.now := by
    intro n g h
    simp only [Map.erase] at h
    split at h
    · cases h
    · rename_i other
      apply Nat.lt_of_not_le
      intro still
      obtain ⟨j, hj, attempt', _⟩ := inv.liveFlight n g h still
      rw [pending] at hj
      cases hj
      exact other (attempt'.symm.trans mine)
  have gone : (s.flights.erase attempt) i.attempt = none := by simp [Map.erase, mine]
  simp only [apply, flying, State.land, pending, mine, ite_true]
  cases shape : f.kind with
  | put body =>
    simp only
    exact
      { flightIssued := fun n g h => by
          simp only [Map.erase] at h
          split at h
          · cases h
          · exact inv.flightIssued n g h
        objectIssued := fun o h => by
          cases h
          exact inv.flightIssued attempt f flying
        pendingIssued := fun j h => by
          cases h
          exact inv.pendingIssued i pending
        liveFlight := fun n g h still => absurd still (Nat.not_le.mpr (others n g h))
        undispatched := fun j h unsent => by
          cases h
          rw [sent] at unsent
          cases unsent
        quiet := fun h => nomatch h
        effect := fun out h => by
          cases h
          refine ⟨i, rfl, gone, ⟨f.sent, sent⟩, by rw [q.2.1], ?_⟩
          simp [observe, sent, ← kind, shape, Flight.outcome, Object.ofUpload, mine]
        deleteCurrent := fun j reviewed h hk => by
          cases h
          rw [← kind, shape] at hk
          cases hk
        receiptIssued := inv.receiptIssued }
  | delete reviewed =>
    have current := inv.deleteCurrent i reviewed pending (kind ▸ shape)
    have present : s.object.isSome = true := q.1.trans (current.2 quiet)
    simp only
    exact
      { flightIssued := fun n g h => by
          simp only [Map.erase] at h
          split at h
          · cases h
          · exact inv.flightIssued n g h
        objectIssued := fun _ h => nomatch h
        pendingIssued := fun j h => by
          cases h
          exact inv.pendingIssued i pending
        liveFlight := fun n g h still => absurd still (Nat.not_le.mpr (others n g h))
        undispatched := fun j h unsent => by
          cases h
          rw [sent] at unsent
          cases unsent
        quiet := fun h => nomatch h
        effect := fun out h => by
          cases h
          refine ⟨i, rfl, gone, ⟨f.sent, sent⟩, by simp [present, q.2.1], ?_⟩
          simp [observe, sent, ← kind, shape, Flight.outcome]
        deleteCurrent := fun j reviewed' h hk => by
          cases h
          exact ⟨(inv.deleteCurrent i reviewed' pending hk).1, fun h => nomatch h⟩
        receiptIssued := inv.receiptIssued }

/-- Losing a request keeps the invariant. -/
theorem drop (inv : Inv cfg s) (attempt : Nat) : Inv cfg (apply s (.drop attempt)) :=
  have kept : ∀ n f, (s.flights.erase attempt) n = some f → s.flights n = some f := by
    intro n f h
    simp only [Map.erase] at h
    split at h
    · cases h
    · exact h
  have cleared : ∀ n, s.flights n = none → (s.flights.erase attempt) n = none := by
    intro n h
    simp only [Map.erase]
    split
    · rfl
    · exact h
  { flightIssued := fun n f h => inv.flightIssued n f (kept n f h)
    objectIssued := inv.objectIssued
    pendingIssued := inv.pendingIssued
    liveFlight := fun n f h alive => inv.liveFlight n f (kept n f h) alive
    undispatched := fun i h unsent =>
      ⟨cleared _ (inv.undispatched i h unsent).1, (inv.undispatched i h unsent).2⟩
    quiet := inv.quiet
    effect := fun out h =>
      let ⟨i, hi, gone, rest⟩ := inv.effect out h
      ⟨i, hi, cleared _ gone, rest⟩
    deleteCurrent := inv.deleteCurrent
    receiptIssued := inv.receiptIssued }

/-- The clock advancing keeps the invariant: a request that can still land
later could land now. -/
theorem advance (inv : Inv cfg s) (elapsed : Nat) : Inv cfg (apply s (.advance elapsed)) :=
  { flightIssued := inv.flightIssued
    objectIssued := inv.objectIssued
    pendingIssued := inv.pendingIssued
    liveFlight := fun n f h alive =>
      inv.liveFlight n f h (Nat.le_trans (Nat.le_add_right _ _) alive)
    undispatched := inv.undispatched
    quiet := inv.quiet
    effect := inv.effect
    deleteCurrent := inv.deleteCurrent
    receiptIssued := inv.receiptIssued }

/-- A change that touches only receipts, and does not raise the incarnation
any of them names, keeps the invariant. -/
theorem receipts (inv : Inv cfg s) (receipts : Map OpId Receipt)
    (issued : ∀ id r k, receipts id = some r → r.result.incarnation = some k →
      k ≤ s.incarnation) : Inv cfg { s with receipts := receipts } :=
  { flightIssued := inv.flightIssued
    objectIssued := inv.objectIssued
    pendingIssued := inv.pendingIssued
    liveFlight := inv.liveFlight
    undispatched := inv.undispatched
    quiet := inv.quiet
    effect := inv.effect
    deleteCurrent := inv.deleteCurrent
    receiptIssued := issued }

/-- A change to the callers' records keeps the invariant: nothing in it
depends on the database. -/
theorem database (inv : Inv cfg s) (done : OpId → Bool) : Inv cfg { s with done := done } :=
  { flightIssued := inv.flightIssued
    objectIssued := inv.objectIssued
    pendingIssued := inv.pendingIssued
    liveFlight := inv.liveFlight
    undispatched := inv.undispatched
    quiet := inv.quiet
    effect := inv.effect
    deleteCurrent := inv.deleteCurrent
    receiptIssued := inv.receiptIssued }

/-- A crash keeps the invariant: nothing in it depends on the continuation. -/
theorem crash (inv : Inv cfg s) : Inv cfg (apply s .crash) :=
  { flightIssued := inv.flightIssued
    objectIssued := inv.objectIssued
    pendingIssued := inv.pendingIssued
    liveFlight := inv.liveFlight
    undispatched := inv.undispatched
    quiet := inv.quiet
    effect := inv.effect
    deleteCurrent := inv.deleteCurrent
    receiptIssued := inv.receiptIssued }

/-- Every step keeps the invariant, a database restore included. -/
theorem step (valid : cfg.Valid) {t : State} (inv : Inv cfg s) (h : Step cfg s t) :
    Inv cfg t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | «begin» id kind => exact inv.begin_ allowed
  | dispatch => exact inv.dispatch allowed
  | land attempt => exact inv.land allowed
  | drop attempt => exact inv.drop attempt
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [apply, pending, landed]
    exact inv.record_some landed pending
  | replay id kind => exact inv
  | crash => exact inv.crash
  | settle =>
    obtain ⟨i, pending, due⟩ := allowed
    simp only [apply, pending]
    exact inv.settle valid pending due
  | advance elapsed => exact inv.advance elapsed
  | finish id => exact inv.database _
  | release id =>
    obtain ⟨r, held, _⟩ := allowed
    simp only [apply, held]
    refine inv.receipts _ fun id' r' k h hk => ?_
    simp only [Map.set] at h
    split at h
    · rename_i same
      cases h
      exact inv.receiptIssued id r k held hk
    · exact inv.receiptIssued id' r' k h hk
  | retire id =>
    refine inv.receipts _ fun id' r' k h hk => ?_
    simp only [Map.erase] at h
    split at h
    · cases h
    · exact inv.receiptIssued id' r' k h hk
  | restoreSql done => exact inv.database done

/-- The invariant holds in every state reachable from a key nobody has
written. -/
theorem reach (valid : cfg.Valid) (run : Star (Step cfg) .init s) : Inv cfg s :=
  Star.invariant (fun _ _ inv h => inv.step valid h) run Inv.init

end Inv

/-! ## Safety -/

section Safety

variable {cfg : Timing} {s : State}

/-- A request that can still take effect belongs to the pending intent, and
that intent's effect has not happened yet. No request of an earlier
operation, settled or acknowledged, can land. -/
theorem land_only_pending (valid : cfg.Valid) (run : Star (Step cfg) .init s) {attempt : Nat}
    (allowed : Allowed cfg s (.land attempt)) :
    ∃ i, s.pending = some i ∧ i.attempt = attempt ∧ s.landed = none := by
  obtain ⟨f, flying, alive⟩ := allowed
  obtain ⟨i, pending, mine, _, _, quiet⟩ := (Inv.reach valid run).liveFlight attempt f flying alive
  exact ⟨i, pending, mine, quiet⟩

/-- No two visible changes of a key interleave: two requests that can both
still take effect are the same request. -/
theorem one_at_a_time (valid : cfg.Valid) (run : Star (Step cfg) .init s) {n m : Nat}
    (first : Allowed cfg s (.land n)) (second : Allowed cfg s (.land m)) : n = m := by
  obtain ⟨i, hi, mine, _⟩ := land_only_pending valid run first
  obtain ⟨j, hj, mine', _⟩ := land_only_pending valid run second
  rw [hi] at hj
  cases hj
  exact mine.symm.trans mine'

/-- With no intent pending, no request in flight can ever take effect. -/
theorem quiet_without_intent (valid : cfg.Valid) (run : Star (Step cfg) .init s)
    (idle : s.pending = none) (attempt : Nat) : ¬Allowed cfg s (.land attempt) := by
  intro allowed
  obtain ⟨i, hi, _⟩ := land_only_pending valid run allowed
  rw [idle] at hi
  cases hi

/-- The pending intent is gone after its outcome is recorded. -/
theorem State.record_pending (s : State) (i : Intent) (out : Option Outcome) :
    (s.record i out).pending = none := by
  cases out <;> rfl

/-- Settlement is sound: after it, no request in flight can take effect. The
request of the settled intent, if it is still in flight, is past the platform
bound, so the next operation on the key cannot be overwritten or deleted by
it. -/
theorem settle_sound (valid : cfg.Valid) (run : Star (Step cfg) .init s)
    (allowed : Allowed cfg s .settle) (attempt : Nat) :
    ¬Allowed cfg (apply s .settle) (.land attempt) := by
  refine quiet_without_intent valid (run.tail ⟨.settle, allowed, rfl⟩) ?_ attempt
  obtain ⟨i, pending, _⟩ := allowed
  simp only [apply, pending]
  exact State.record_pending s i _

/-- What a settlement reads is the truth: the reading shows an outcome
exactly when the pending intent's request took effect, and it shows that
outcome. -/
theorem settle_reads_truth (valid : cfg.Valid) (run : Star (Step cfg) .init s) {i : Intent}
    (pending : s.pending = some i) : observe i s.object = s.landed := by
  have inv := Inv.reach valid run
  cases landed : s.landed with
  | none => exact inv.observe_none pending landed
  | some out =>
    obtain ⟨j, hj, _, _, _, seen⟩ := inv.effect out landed
    rw [pending] at hj
    cases hj
    exact seen

/-- The incarnation counts the visible changes. Either every change the
provider has made is recorded, or exactly one is not and it belongs to the
pending intent. -/
theorem changes_counted (valid : cfg.Valid) (run : Star (Step cfg) .init s) :
    (s.landed = none ∧ s.landings = s.incarnation) ∨
      (∃ i out, s.pending = some i ∧ s.landed = some out ∧ s.landings = s.incarnation + 1) := by
  have inv := Inv.reach valid run
  cases landed : s.landed with
  | none => exact .inl ⟨rfl, (inv.quiet landed).2.1⟩
  | some out =>
    obtain ⟨i, pending, _, _, counted, _⟩ := inv.effect out landed
    exact .inr ⟨i, out, pending, rfl, counted⟩

/-- With no intent pending, the guard's record is the provider's state: an
object is there exactly when the last recorded change left one, and every
visible change has an incarnation. -/
theorem settled_matches_provider (valid : cfg.Valid) (run : Star (Step cfg) .init s)
    (idle : s.pending = none) : s.object.isSome = s.live ∧ s.landings = s.incarnation := by
  have inv := Inv.reach valid run
  have q := inv.quiet (inv.idle idle)
  exact ⟨q.1, q.2.1⟩

/-- A deletion removes the incarnation it reviewed and no other. When a
DELETE request takes effect, the incarnation it names is the current one, no
visible change has happened since the guard recorded it, and the object is
there. -/
theorem delete_removes_reviewed (valid : cfg.Valid) (run : Star (Step cfg) .init s)
    {attempt reviewed : Nat} {f : Flight} (flying : s.flights attempt = some f)
    (alive : s.now ≤ cfg.landBy f.sent) (deletes : f.kind = .delete reviewed) :
    reviewed = s.incarnation ∧ s.landings = s.incarnation ∧ s.object.isSome = true := by
  have inv := Inv.reach valid run
  obtain ⟨i, pending, _, _, kind, quiet⟩ := inv.liveFlight attempt f flying alive
  have current := inv.deleteCurrent i reviewed pending (kind ▸ deletes)
  have q := inv.quiet quiet
  exact ⟨current.1, q.2.1, q.1.trans (current.2 quiet)⟩

/-- No receipt names an incarnation the counter has not reached, so the
incarnation an acknowledgement or settlement issues next is new. -/
theorem receipt_incarnation_issued (valid : cfg.Valid) (run : Star (Step cfg) .init s)
    {id : OpId} {r : Receipt} {k : Nat} (held : s.receipts id = some r)
    (names : r.result.incarnation = some k) : k ≤ s.incarnation :=
  (Inv.reach valid run).receiptIssued id r k held names

end Safety

/-! ## The fence ends -/

/-- The fence is never permanent. From every state, reachable or not, the
pending intent can be cleared by the guard alone: advance its clock past the
settlement wait and settle. No reply, no operator, and no other key is
needed. -/
theorem fence_ends (cfg : Timing) (s : State) :
    CanReach (Step cfg) (fun t => t.pending = none) s := by
  cases pending : s.pending with
  | none => exact .now pending
  | some i =>
    cases sent : i.dispatched with
    | none =>
      refine .after ⟨.settle, ⟨i, pending, by simp [Intent.Settleable, sent]⟩, rfl⟩ (.now ?_)
      simp only [apply, pending]
      exact State.record_pending s i _
    | some at_ =>
      have later : (apply s (.advance (at_ + cfg.dispatchLag + 1))).pending = some i := pending
      refine .after ⟨.advance (at_ + cfg.dispatchLag + 1), trivial, rfl⟩
        (.after ⟨.settle, ⟨i, later, ?_⟩, rfl⟩ (.now ?_))
      · simp only [Intent.Settleable, sent, apply]
        exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_left _ _)
      · simp only [apply, pending]
        exact State.record_pending _ i _

/-- From every reachable state the key can reach rest: no intent pending and
no request in flight that can take effect. -/
theorem fence_ends_quiet {cfg : Timing} (valid : cfg.Valid) {s : State}
    (run : Star (Step cfg) .init s) :
    CanReach (Step cfg) (fun t => t.pending = none ∧ ∀ n, ¬Allowed cfg t (.land n)) s := by
  obtain ⟨t, later, idle⟩ := fence_ends cfg s
  exact ⟨t, later, idle, quiet_without_intent valid (run.trans later) idle⟩

end Hub.Effect
