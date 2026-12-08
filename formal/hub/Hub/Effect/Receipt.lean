import Hub.Effect.Invariant

/-!
# Receipts, retries, and what is never reset

A receipt is the guard's memory that an operation ended. While it is held, a
retry of the operation is answered from it and sends nothing. This module
states when a receipt may be removed and what the guard keeps forever.

**Retiring a receipt.** `Event.retire` requires three things, in order:

1. the caller's own record of the operation is terminal (`Event.finish`), so
   the caller will not submit the operation again;
2. the caller has told the guard so, and the guard stamped the receipt with
   its own clock (`Event.release`);
3. `Timing.callLag` has passed on the guard's clock since that stamp, which
   outlasts any retry sent before the caller's record became terminal.

Under these rules, and for as long as the database is not restored to an
earlier snapshot, every operation is dispatched at most once
(`dispatched_once`). `Hub.Effect.Counterexample` shows a receipt retired
early leading to a second provider effect for the same operation.

**After a database restore.** A restore can bring back a caller's record from
before the operation ended. If its receipt is still held, the retry is
answered from it. If the receipt was retired, the guard cannot tell the
operation from a new one and runs it again. That second run is an ordinary
guarded operation: the invariant of `Hub.Effect.Invariant` holds across the
restore, it receives a new attempt number and a new incarnation, and it
cannot touch anything the first run could not. What a restored database
cannot do is delete: a deletion names an incarnation, the counter is not part
of the database, and a deletion naming an incarnation the counter has passed
is refused forever (`stale_delete_refused`).

**Never reset.** The incarnation and the attempt counter only rise
(`counters_never_fall`), across every step: retirement, crash, and restore
included. Retirement removes one receipt and changes nothing else
(`retire_keeps_guard`). An implementation must keep both counters and the
pending intent for as long as the bucket and prefix can be reused, whatever
happens to the SQL database, the credentials, or the bindings.

## Theorems

* `receipt_answers_retry`: while a receipt is held, its operation cannot begin
  again and its retry is answered.
* `State.land_kept`: a request taking effect changes nothing the guard or a caller has recorded.
* `Once.init`, `Once.same`, `Once.record`, `Once.step`: the bookkeeping behind `dispatched_once`.
* `State.record_counters`: recording an outcome never lowers a counter.
* `dispatched_once`: without a database restore, every operation is dispatched at most once.
* `counters_monotone`, `counters_never_fall`: the incarnation and the attempt
  counter never decrease.
* `retire_keeps_guard`: retiring a receipt changes nothing but the receipts.
* `stale_delete_refused`: a deletion naming an incarnation the counter has
  passed can never begin again.
-/

namespace Hub.Effect

/-! ## Retries -/

/-- While a receipt is held, the operation cannot begin again, and a retry
that names the same request is answered from the receipt. -/
theorem receipt_answers_retry {cfg : Timing} {s : State} {id : OpId} {r : Receipt}
    (held : s.receipts id = some r) :
    (∀ kind, ¬Allowed cfg s (.begin id kind)) ∧ Allowed cfg s (.replay id r.kind) := by
  refine ⟨fun kind allowed => ?_, r, held, rfl⟩
  have none_ := allowed.2.1
  rw [held] at none_
  cases none_

/-- A request taking effect changes the provider and the reply, and nothing
the guard or a caller has recorded. -/
theorem State.land_kept (s : State) (attempt : Nat) (f : Flight) :
    (s.land attempt f).pending = s.pending ∧ (s.land attempt f).receipts = s.receipts ∧
      (s.land attempt f).done = s.done ∧ (s.land attempt f).runs = s.runs ∧
      (s.land attempt f).incarnation = s.incarnation ∧ (s.land attempt f).attempts = s.attempts := by
  obtain ⟨sent, kind⟩ := f
  cases kind <;> exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Whether an event restores the database. -/
def Event.restores : Event → Bool
  | .restoreSql _ => true
  | _ => false

/-- One step of the protocol other than a database restore. -/
def StepKept (cfg : Timing) (s t : State) : Prop :=
  ∃ e, e.restores = false ∧ Allowed cfg s e ∧ t = apply s e

/-- What holds of the dispatch counts while the database is not restored. -/
structure Once (s : State) : Prop where
  /-- No operation has been dispatched twice. -/
  atMostOnce : ∀ id, s.runs id ≤ 1
  /-- An operation that was dispatched is still remembered: it is pending,
  or it has a receipt, or its caller's record is terminal. -/
  accounted : ∀ id, s.runs id = 1 →
    (∃ i, s.pending = some i ∧ i.id = id) ∨ (∃ r, s.receipts id = some r) ∨ s.done id = true
  /-- A pending intent without a dispatch mark has not been dispatched. -/
  fresh : ∀ i, s.pending = some i → i.dispatched = none → s.runs i.id = 0
  /-- A released receipt belongs to an operation whose caller is done. -/
  releasedDone : ∀ id r at_, s.receipts id = some r → r.released = some at_ → s.done id = true

namespace Once

variable {s : State}

/-- A key nobody has written. -/
theorem init : Once .init where
  atMostOnce := fun _ => Nat.zero_le _
  accounted := fun _ h => nomatch h
  fresh := fun _ h => nomatch h
  releasedDone := fun _ _ _ h => nomatch h

/-- A step that changes none of the fields the bookkeeping reads keeps it. -/
theorem same (once : Once s) {t : State} (pending : t.pending = s.pending)
    (receipts : t.receipts = s.receipts) (done : t.done = s.done) (runs : t.runs = s.runs) :
    Once t where
  atMostOnce := by rw [runs]; exact once.atMostOnce
  accounted := by rw [runs, pending, receipts, done]; exact once.accounted
  fresh := by rw [runs, pending]; exact once.fresh
  releasedDone := by rw [receipts, done]; exact once.releasedDone

/-- Recording an outcome keeps the bookkeeping: the pending operation now has
a receipt. -/
theorem record (once : Once s) {i : Intent} (pending : s.pending = some i)
    (out : Option Outcome) : Once (s.record i out) := by
  have shape : ∃ receipt : Receipt, receipt.released = none ∧
      (s.record i out).receipts = s.receipts.set i.id receipt ∧
      (s.record i out).pending = none ∧ (s.record i out).done = s.done ∧
      (s.record i out).runs = s.runs := by
    cases out
    · exact ⟨_, rfl, rfl, rfl, rfl, rfl⟩
    · exact ⟨_, rfl, rfl, rfl, rfl, rfl⟩
  obtain ⟨receipt, unreleased, receipts, cleared, done, runs⟩ := shape
  exact
    { atMostOnce := by rw [runs]; exact once.atMostOnce
      accounted := fun id h => by
        rw [runs] at h
        rw [receipts, done]
        by_cases mine : id = i.id
        · exact .inr (.inl ⟨receipt, by simp [Map.set, mine]⟩)
        · rcases once.accounted id h with ⟨j, hj, same⟩ | ⟨r, hr⟩ | finished
          · rw [pending] at hj
            cases hj
            exact absurd same.symm mine
          · exact .inr (.inl ⟨r, by simp [Map.set, mine, hr]⟩)
          · exact .inr (.inr finished)
      fresh := fun j h => by
        rw [cleared] at h
        cases h
      releasedDone := fun id r at_ h released => by
        rw [receipts] at h
        rw [done]
        simp only [Map.set] at h
        split at h
        · cases h
          rw [unreleased] at released
          cases released
        · exact once.releasedDone id r at_ h released }

/-- Every step other than a restore keeps the bookkeeping. -/
theorem step {cfg : Timing} {t : State} (once : Once s) (h : StepKept cfg s t) : Once t := by
  obtain ⟨e, kept, allowed, rfl⟩ := h
  cases e with
  | «begin» id kind =>
    obtain ⟨idle, unheld, open_, _⟩ := allowed
    have unrun : s.runs id = 0 := by
      have bound := once.atMostOnce id
      cases Nat.lt_or_ge (s.runs id) 1 with
      | inl small => exact Nat.lt_one_iff.mp small
      | inr big =>
        rcases once.accounted id (Nat.le_antisymm bound big) with ⟨j, hj, _⟩ | ⟨r, hr⟩ | finished
        · rw [idle] at hj
          cases hj
        · rw [unheld] at hr
          cases hr
        · rw [open_] at finished
          cases finished
    exact
      { atMostOnce := once.atMostOnce
        accounted := fun j h => by
          rcases once.accounted j h with ⟨i, hi, _⟩ | held | finished
          · rw [idle] at hi
            cases hi
          · exact .inr (.inl held)
          · exact .inr (.inr finished)
        fresh := fun i h _ => by
          cases h
          exact unrun
        releasedDone := once.releasedDone }
  | dispatch =>
    obtain ⟨i, pending, unsent, _⟩ := allowed
    have unrun := once.fresh i pending unsent
    simp only [apply, pending]
    exact
      { atMostOnce := fun id => by
          show (if id = i.id then s.runs id + 1 else s.runs id) ≤ 1
          split
          · rename_i mine
            rw [mine, unrun]
            exact Nat.le_refl _
          · exact once.atMostOnce id
        accounted := fun id h => by
          have h' : (if id = i.id then s.runs id + 1 else s.runs id) = 1 := h
          split at h'
          · rename_i mine
            exact .inl ⟨_, rfl, mine.symm⟩
          · rename_i other
            rcases once.accounted id h' with ⟨j, hj, same⟩ | held | finished
            · rw [pending] at hj
              cases hj
              exact absurd same.symm other
            · exact .inr (.inl held)
            · exact .inr (.inr finished)
        fresh := fun j h unsent' => by
          cases h
          cases unsent'
        releasedDone := once.releasedDone }
  | land attempt =>
    simp only [apply]
    split
    · rename_i f _
      have kept := s.land_kept attempt f
      exact once.same kept.1 kept.2.1 kept.2.2.1 kept.2.2.2.1
    · exact once
  | drop attempt => exact once.same rfl rfl rfl rfl
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [apply, pending, landed]
    exact once.record pending _
  | replay id kind => exact once
  | crash => exact once.same rfl rfl rfl rfl
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [apply, pending]
    exact once.record pending _
  | advance elapsed => exact once.same rfl rfl rfl rfl
  | finish id =>
    exact
      { atMostOnce := once.atMostOnce
        accounted := fun j h => by
          rcases once.accounted j h with live | held | finished
          · exact .inl live
          · exact .inr (.inl held)
          · refine .inr (.inr ?_)
            show (if j = id then true else s.done j) = true
            split
            · rfl
            · exact finished
        fresh := once.fresh
        releasedDone := fun j r at_ h released => by
          show (if j = id then true else s.done j) = true
          split
          · rfl
          · exact once.releasedDone j r at_ h released }
  | release id =>
    obtain ⟨r, held, finished, _⟩ := allowed
    simp only [apply, held]
    exact
      { atMostOnce := once.atMostOnce
        accounted := fun j h => by
          rcases once.accounted j h with live | ⟨r', hr'⟩ | done
          · exact .inl live
          · refine .inr (.inl ?_)
            by_cases mine : j = id
            · exact ⟨{ r with released := some s.now }, by simp [Map.set, mine]⟩
            · exact ⟨r', by simp [Map.set, mine, hr']⟩
          · exact .inr (.inr done)
        fresh := once.fresh
        releasedDone := fun j r' at_ h released => by
          simp only [Map.set] at h
          split at h
          · rename_i mine
            rw [mine]
            exact finished
          · exact once.releasedDone j r' at_ h released }
  | retire id =>
    obtain ⟨r, held, at_, released, _⟩ := allowed
    have finished := once.releasedDone id r at_ held released
    exact
      { atMostOnce := once.atMostOnce
        accounted := fun j h => by
          rcases once.accounted j h with live | ⟨r', hr'⟩ | done
          · exact .inl live
          · by_cases mine : j = id
            · exact .inr (.inr (mine ▸ finished))
            · exact .inr (.inl ⟨r', by simp [apply, Map.erase, mine, hr']⟩)
          · exact .inr (.inr done)
        fresh := once.fresh
        releasedDone := fun j r' at' h released' => by
          simp only [apply, Map.erase] at h
          split at h
          · cases h
          · exact once.releasedDone j r' at' h released' }
  | restoreSql done => cases kept

end Once

/-- A retry never produces a second provider request. In every run without a
database restore, each operation is dispatched at most once, however often it
is submitted, replayed, or interrupted, and whether or not its receipt has
been retired. -/
theorem dispatched_once {cfg : Timing} {s : State} (run : Star (StepKept cfg) .init s)
    (id : OpId) : s.runs id ≤ 1 :=
  (Star.invariant (fun _ _ once h => Once.step once h) run Once.init).atMostOnce id

/-! ## What is never reset -/

/-- Recording an outcome never lowers a counter. -/
theorem State.record_counters (s : State) (i : Intent) (out : Option Outcome) :
    s.incarnation ≤ (s.record i out).incarnation ∧ s.attempts ≤ (s.record i out).attempts := by
  cases out
  · exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  · exact ⟨Nat.le_succ _, Nat.le_refl _⟩

/-- No step lowers the incarnation or the attempt counter: not a crash, not
the retirement of a receipt, and not a database restore. -/
theorem counters_monotone {cfg : Timing} {s t : State} (h : Step cfg s t) :
    s.incarnation ≤ t.incarnation ∧ s.attempts ≤ t.attempts := by
  have same : s.incarnation ≤ s.incarnation ∧ s.attempts ≤ s.attempts :=
    ⟨Nat.le_refl _, Nat.le_refl _⟩
  obtain ⟨e, _, rfl⟩ := h
  cases e with
  | «begin» id kind => exact ⟨Nat.le_refl _, Nat.le_succ _⟩
  | dispatch =>
    simp only [apply]
    split <;> exact same
  | land attempt =>
    simp only [apply]
    split
    · rename_i f _
      have kept := s.land_kept attempt f
      exact ⟨Nat.le_of_eq kept.2.2.2.2.1.symm, Nat.le_of_eq kept.2.2.2.2.2.symm⟩
    · exact same
  | drop attempt => exact same
  | acknowledge =>
    simp only [apply]
    split
    · exact State.record_counters s _ _
    · exact same
  | replay id kind => exact same
  | crash => exact same
  | settle =>
    simp only [apply]
    split
    · exact State.record_counters s _ _
    · exact same
  | advance elapsed => exact same
  | finish id => exact same
  | release id =>
    simp only [apply]
    split <;> exact same
  | retire id => exact same
  | restoreSql done => exact same

/-- The incarnation and the attempt counter never fall along any run, so an
identity the guard has issued is never issued again. -/
theorem counters_never_fall {cfg : Timing} {s t : State} (run : Star (Step cfg) s t) :
    s.incarnation ≤ t.incarnation ∧ s.attempts ≤ t.attempts := by
  induction run with
  | refl => exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | tail _ h ih =>
    have next := counters_monotone h
    exact ⟨Nat.le_trans ih.1 next.1, Nat.le_trans ih.2 next.2⟩

/-- Retiring a receipt removes that receipt and changes nothing else: the
incarnation, the attempt counter, and any pending intent stay. -/
theorem retire_keeps_guard (s : State) (id : OpId) :
    apply s (.retire id) = { s with receipts := s.receipts.erase id } :=
  rfl

/-- A deletion that names an incarnation the counter has passed can never
begin again, in any later state and after any number of restores. A database
restored from a backup cannot delete with a review it took before a later
change of the key. -/
theorem stale_delete_refused {cfg : Timing} {s t : State} (run : Star (Step cfg) s t)
    {reviewed : Nat} (passed : reviewed < s.incarnation) (id : OpId) :
    ¬Allowed cfg t (.begin id (.delete reviewed)) := by
  intro allowed
  have current : reviewed = t.incarnation := allowed.2.2.2.2
  have rises := (counters_never_fall run).1
  omega

end Hub.Effect
