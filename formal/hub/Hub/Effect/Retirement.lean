import Hub.Effect.Transit

/-!
# The receipt-retirement rule

`Hub.Effect.Transit` makes a caller's request in transit to the guard part of
the state. This module proves the rule that makes retiring a receipt safe in
that world, and shows what goes wrong without the wait.

**The rule.** A receipt is retired only after three things, in order: the
caller's own record of the operation is terminal; the caller has told the
guard so, and the guard stamped the receipt with its clock (`release`); and
`callLag` has passed on the guard's clock since that stamp (`retire_waited`).

**Why it is enough.** The invariant `Safe` carries the argument.

* A caller with a terminal record sends nothing, and a receipt is released
  only when the record is terminal. So every request in transit for an
  operation whose receipt is released was sent no later than the release
  (`Safe.sentBeforeRelease`).
* A request is delivered within `callLatency` of being sent or never, and
  `Timing.Valid` requires `callLatency < callLag`. So at the retirement,
  `callLag` after the release, every request for the operation that is still
  in transit is past its delivery bound, and stays so
  (`Safe.accounted`, third case).
* No new request for it is sent, because the record stays terminal for as
  long as the database is not restored.

Hence every operation is dispatched at most once (`dispatched_once`), and
once an operation that ran has neither a pending intent nor a receipt, no
request for it can be delivered (`retired_never_arrives`). Before the
retirement a late request is harmless for a different reason: it is answered
from the receipt (`late_arrival_replays`).

**Why the wait is needed.** `unwaited_retire_repeats` keeps the release and
drops only the wait. A caller sends a request, hears nothing, and sends it
again; the second copy runs and the caller follows the protocol to the
letter. The guard retires the receipt as soon as it is released. The first
copy, still in transit and within its bound, then arrives at a guard that has
no memory of the operation, and the provider receives it a second time.
`late_request_dies` replays the same schedule with the wait: the late copy is
dropped as expired.

**What an implementer must do.** Give every caller request a deadline and
drop a request that is past it before it reaches the guard's storage; choose
`callLag` strictly larger than that deadline plus any queueing in front of
the guard; stamp the release with the guard's own clock; and never retire on
the caller's say-so alone.

A database restore is outside these theorems (`StepKept` excludes it): a
restored caller record can send a retired operation again.
`Hub.Effect.Accounting` states what makes that harmless upstream.

## Theorems

* `retire_waited`: a retirement happens only on a released receipt whose wait
  has passed.
* `Safe.init`, `Safe.same`, `Safe.unrun`, `Safe.record`, `Safe.deliver`,
  `Safe.step`, `Safe.reach`: the bookkeeping behind the rule.
* `dispatched_once`: without a database restore, every operation is
  dispatched at most once, whatever is delayed, duplicated, or delivered
  late.
* `retired_never_arrives`: once an operation that ran has neither a pending
  intent nor a receipt, no request for it can be delivered.
* `late_arrival_replays`: a request delivered while the receipt is held
  changes nothing at the guard.
* `unwaited_retire_repeats`: retiring after the release but without the wait
  sends the operation to the provider twice.
* `late_request_dies`: the same schedule under the protocol; the late copy
  cannot be delivered after the retirement.
-/

namespace Hub.Effect.Transit

open Hub.Effect

/-! ## The retirement rule -/

/-- A receipt is retired only after it was released and the wait has passed
on the guard's clock since. -/
theorem retire_waited {tm : Timing} {w : World} {id : OpId}
    (allowed : Allowed tm w (.guard (.retire id))) :
    ∃ r at_, w.guard.receipts id = some r ∧ r.released = some at_ ∧
      at_ + tm.guard.callLag ≤ w.guard.now := by
  obtain ⟨r, held, at_, released, waited⟩ := allowed.2
  exact ⟨r, at_, held, released, waited⟩

/-- What holds of dispatch counts and requests in transit while the database
is not restored. -/
structure Safe (tm : Timing) (w : World) : Prop where
  /-- No operation has been dispatched twice. -/
  atMostOnce : ∀ id, w.guard.runs id ≤ 1
  /-- An operation that was dispatched is pending, or has a receipt, or is
  finished for good: its caller's record is terminal and every request for
  it still in transit is past its delivery bound. -/
  accounted : ∀ id, w.guard.runs id = 1 →
    (∃ i, w.guard.pending = some i ∧ i.id = id) ∨ (∃ r, w.guard.receipts id = some r) ∨
      (w.guard.done id = true ∧
        ∀ r ∈ w.transit, r.id = id → r.sent + tm.callLatency < w.guard.now)
  /-- A pending intent without a dispatch mark has not been dispatched. -/
  fresh : ∀ i, w.guard.pending = some i → i.dispatched = none → w.guard.runs i.id = 0
  /-- A released receipt belongs to an operation whose caller is done. -/
  releasedDone : ∀ id r at_, w.guard.receipts id = some r → r.released = some at_ →
    w.guard.done id = true
  /-- A request in transit for an operation whose receipt is released was
  sent no later than the release. -/
  sentBeforeRelease : ∀ q ∈ w.transit, ∀ r at_, w.guard.receipts q.id = some r →
    r.released = some at_ → q.sent ≤ at_
  /-- No request in transit is stamped later than the guard's clock. -/
  sentPast : ∀ q ∈ w.transit, q.sent ≤ w.guard.now

namespace Safe

variable {tm : Timing} {w : World}

/-- A key nobody has written, with nothing in transit. -/
theorem init : Safe tm .init where
  atMostOnce := fun _ => Nat.zero_le _
  accounted := fun _ h => nomatch h
  fresh := fun _ h => nomatch h
  releasedDone := fun _ _ _ h => nomatch h
  sentBeforeRelease := fun _ h => nomatch h
  sentPast := fun _ h => nomatch h

/-- A step that changes nothing the bookkeeping reads, and removes requests
at most, keeps it. -/
theorem same (safe : Safe tm w) {v : World} (pending : v.guard.pending = w.guard.pending)
    (receipts : v.guard.receipts = w.guard.receipts) (done : v.guard.done = w.guard.done)
    (runs : v.guard.runs = w.guard.runs) (now : v.guard.now = w.guard.now)
    (fewer : ∀ q ∈ v.transit, q ∈ w.transit) : Safe tm v where
  atMostOnce := by rw [runs]; exact safe.atMostOnce
  accounted := fun id h => by
    rw [runs] at h
    rw [pending, receipts, done, now]
    rcases safe.accounted id h with live | held | ⟨finished, late⟩
    · exact .inl live
    · exact .inr (.inl held)
    · exact .inr (.inr ⟨finished, fun r present => late r (fewer r present)⟩)
  fresh := by rw [runs, pending]; exact safe.fresh
  releasedDone := by rw [receipts, done]; exact safe.releasedDone
  sentBeforeRelease := fun q present => by
    rw [receipts]
    exact safe.sentBeforeRelease q (fewer q present)
  sentPast := fun q present => by
    rw [now]
    exact safe.sentPast q (fewer q present)

/-- An operation that has not been dispatched: the count is zero whenever the
operation is not pending, has no receipt, and a request for it could still be
delivered. -/
theorem unrun (safe : Safe tm w) {id : OpId} (idle : w.guard.pending = none)
    (unheld : w.guard.receipts id = none)
    (deliverable : ∃ r ∈ w.transit, r.id = id ∧ w.guard.now ≤ r.sent + tm.callLatency) :
    w.guard.runs id = 0 := by
  have bound := safe.atMostOnce id
  cases Nat.lt_or_ge (w.guard.runs id) 1 with
  | inl small => exact Nat.lt_one_iff.mp small
  | inr big =>
    rcases safe.accounted id (Nat.le_antisymm bound big) with ⟨j, hj, _⟩ | ⟨r, hr⟩ | ⟨_, late⟩
    · rw [idle] at hj
      cases hj
    · rw [unheld] at hr
      cases hr
    · obtain ⟨r, present, named, timely⟩ := deliverable
      exact absurd (late r present named) (Nat.not_lt.mpr timely)

/-- Recording an outcome keeps the bookkeeping: the pending operation now has
an unreleased receipt. -/
theorem record (safe : Safe tm w) {i : Intent} (pending : w.guard.pending = some i)
    (out : Option Outcome) : Safe tm { w with guard := w.guard.record i out } := by
  have shape : ∃ receipt : Receipt, receipt.released = none ∧
      (w.guard.record i out).receipts = w.guard.receipts.set i.id receipt ∧
      (w.guard.record i out).pending = none ∧ (w.guard.record i out).done = w.guard.done ∧
      (w.guard.record i out).runs = w.guard.runs ∧ (w.guard.record i out).now = w.guard.now := by
    cases out
    · exact ⟨_, rfl, rfl, rfl, rfl, rfl, rfl⟩
    · exact ⟨_, rfl, rfl, rfl, rfl, rfl, rfl⟩
  obtain ⟨receipt, unreleased, receipts, cleared, done, runs, now⟩ := shape
  exact
    { atMostOnce := by rw [runs]; exact safe.atMostOnce
      accounted := fun id h => by
        rw [runs] at h
        rw [receipts, done, now]
        by_cases mine : id = i.id
        · exact .inr (.inl ⟨receipt, by simp [Map.set, mine]⟩)
        · rcases safe.accounted id h with ⟨j, hj, named⟩ | ⟨r, hr⟩ | finished
          · rw [pending] at hj
            cases hj
            exact absurd named.symm mine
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
        · exact safe.releasedDone id r at_ h released
      sentBeforeRelease := fun q present r at_ h released => by
        rw [receipts] at h
        simp only [Map.set] at h
        split at h
        · cases h
          rw [unreleased] at released
          cases released
        · exact safe.sentBeforeRelease q present r at_ h released
      sentPast := fun q present => by
        rw [now]
        exact safe.sentPast q present }

/-- A delivery keeps the bookkeeping. The delivered request was within its
bound, so if it begins an operation that operation had not run. -/
theorem deliver (safe : Safe tm w) {r : Request} (present : r ∈ w.transit)
    (timely : w.guard.now ≤ r.sent + tm.callLatency) :
    Safe tm { guard := receive w.guard r, transit := w.transit.erase r } := by
  have fewer : ∀ q ∈ w.transit.erase r, q ∈ w.transit := fun q h => List.mem_of_mem_erase h
  by_cases began : arrive w.guard r = .began
  · obtain ⟨unheld, idle, _⟩ := (arrive_began_iff w.guard r).mp began
    have zero := safe.unrun idle unheld ⟨r, present, rfl, timely⟩
    simp only [receive, began]
    exact
      { atMostOnce := safe.atMostOnce
        accounted := fun id h => by
          rcases safe.accounted id h with ⟨i, hi, _⟩ | held | ⟨finished, late⟩
          · rw [idle] at hi
            cases hi
          · exact .inr (.inl held)
          · exact .inr (.inr ⟨finished, fun q h => late q (fewer q h)⟩)
        fresh := fun i h _ => by
          cases h
          exact zero
        releasedDone := safe.releasedDone
        sentBeforeRelease := fun q h => safe.sentBeforeRelease q (fewer q h)
        sentPast := fun q h => safe.sentPast q (fewer q h) }
  · rw [receive_unchanged began]
    exact safe.same rfl rfl rfl rfl rfl fewer

/-- Every step other than a database restore keeps the bookkeeping. -/
theorem step (valid : tm.Valid) {v : World} (safe : Safe tm w) (h : StepKept tm w v) :
    Safe tm v := by
  obtain ⟨e, kept, allowed, rfl⟩ := h
  cases e with
  | send id kind =>
    have open_ : w.guard.done id = false := allowed
    exact
      { atMostOnce := safe.atMostOnce
        accounted := fun j h => by
          rcases safe.accounted j h with live | held | ⟨finished, late⟩
          · exact .inl live
          · exact .inr (.inl held)
          · refine .inr (.inr ⟨finished, fun q present named => ?_⟩)
            rcases List.mem_append.mp present with old | new
            · exact late q old named
            · have isNew := List.mem_singleton.mp new
              rw [isNew] at named
              rw [← named, open_] at finished
              cases finished
        fresh := safe.fresh
        releasedDone := safe.releasedDone
        sentBeforeRelease := fun q present r at_ held released => by
          rcases List.mem_append.mp present with old | new
          · exact safe.sentBeforeRelease q old r at_ held released
          · have isNew := List.mem_singleton.mp new
            rw [isNew] at held
            have finished := safe.releasedDone id r at_ held released
            rw [open_] at finished
            cases finished
        sentPast := fun q present => by
          rcases List.mem_append.mp present with old | new
          · exact safe.sentPast q old
          · rw [List.mem_singleton.mp new]
            exact Nat.le_refl _ }
  | deliver r => exact safe.deliver allowed.1 allowed.2
  | lose r => exact safe.same rfl rfl rfl rfl rfl fun q h => List.mem_of_mem_erase h
  | guard e =>
    obtain ⟨routed, permitted⟩ := allowed
    have allowed := guardAllowed_sound permitted
    cases e with
    | «begin» id kind => cases routed
    | dispatch =>
      obtain ⟨i, pending, unsent, _⟩ := allowed
      have zero := safe.fresh i pending unsent
      simp only [apply, Effect.apply, pending]
      exact
        { atMostOnce := fun id => by
            show (if id = i.id then w.guard.runs id + 1 else w.guard.runs id) ≤ 1
            split
            · rename_i mine
              rw [mine, zero]
              exact Nat.le_refl _
            · exact safe.atMostOnce id
          accounted := fun id h => by
            have h' : (if id = i.id then w.guard.runs id + 1 else w.guard.runs id) = 1 := h
            split at h'
            · rename_i mine
              exact .inl ⟨_, rfl, mine.symm⟩
            · rename_i other
              rcases safe.accounted id h' with ⟨j, hj, named⟩ | held | finished
              · rw [pending] at hj
                cases hj
                exact absurd named.symm other
              · exact .inr (.inl held)
              · exact .inr (.inr finished)
          fresh := fun j h unsent' => by
            cases h
            cases unsent'
          releasedDone := safe.releasedDone
          sentBeforeRelease := safe.sentBeforeRelease
          sentPast := safe.sentPast }
    | land attempt =>
      simp only [apply, Effect.apply]
      split
      · rename_i f _
        have kept := w.guard.land_kept attempt f
        have now : (w.guard.land attempt f).now = w.guard.now := by
          obtain ⟨sent, kind⟩ := f
          cases kind <;> rfl
        exact safe.same kept.1 kept.2.1 kept.2.2.1 kept.2.2.2.1 now fun _ h => h
      · exact safe
    | drop attempt => exact safe.same rfl rfl rfl rfl rfl fun _ h => h
    | acknowledge =>
      obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
      simp only [apply, Effect.apply, pending, landed]
      exact safe.record pending _
    | replay id kind => exact safe
    | crash => exact safe.same rfl rfl rfl rfl rfl fun _ h => h
    | settle =>
      obtain ⟨i, pending, _⟩ := allowed
      simp only [apply, Effect.apply, pending]
      exact safe.record pending _
    | advance elapsed =>
      exact
        { atMostOnce := safe.atMostOnce
          accounted := fun id h => by
            rcases safe.accounted id h with live | held | ⟨finished, late⟩
            · exact .inl live
            · exact .inr (.inl held)
            · exact .inr (.inr ⟨finished, fun q present named =>
                Nat.lt_of_lt_of_le (late q present named) (Nat.le_add_right _ _)⟩)
          fresh := safe.fresh
          releasedDone := safe.releasedDone
          sentBeforeRelease := safe.sentBeforeRelease
          sentPast := fun q present =>
            Nat.le_trans (safe.sentPast q present) (Nat.le_add_right _ _) }
    | finish id =>
      exact
        { atMostOnce := safe.atMostOnce
          accounted := fun j h => by
            rcases safe.accounted j h with live | held | ⟨finished, late⟩
            · exact .inl live
            · exact .inr (.inl held)
            · refine .inr (.inr ⟨?_, late⟩)
              show (if j = id then true else w.guard.done j) = true
              split
              · rfl
              · exact finished
          fresh := safe.fresh
          releasedDone := fun j r at_ h released => by
            show (if j = id then true else w.guard.done j) = true
            split
            · rfl
            · exact safe.releasedDone j r at_ h released
          sentBeforeRelease := safe.sentBeforeRelease
          sentPast := safe.sentPast }
    | release id =>
      obtain ⟨r, held, finished, _⟩ := allowed
      simp only [apply, Effect.apply, held]
      exact
        { atMostOnce := safe.atMostOnce
          accounted := fun j h => by
            rcases safe.accounted j h with live | ⟨r', hr'⟩ | done
            · exact .inl live
            · refine .inr (.inl ?_)
              by_cases mine : j = id
              · exact ⟨{ r with released := some w.guard.now }, by simp [Map.set, mine]⟩
              · exact ⟨r', by simp [Map.set, mine, hr']⟩
            · exact .inr (.inr done)
          fresh := safe.fresh
          releasedDone := fun j r' at_ h released => by
            simp only [Map.set] at h
            split at h
            · rename_i mine
              rw [mine]
              exact finished
            · exact safe.releasedDone j r' at_ h released
          sentBeforeRelease := fun q present r' at_ h released => by
            simp only [Map.set] at h
            split at h
            · cases h
              cases released
              exact safe.sentPast q present
            · exact safe.sentBeforeRelease q present r' at_ h released
          sentPast := safe.sentPast }
    | retire id =>
      obtain ⟨r, held, at_, released, waited⟩ := allowed
      have finished := safe.releasedDone id r at_ held released
      have outlasts := valid.outlasts
      exact
        { atMostOnce := safe.atMostOnce
          accounted := fun j h => by
            rcases safe.accounted j h with live | ⟨r', hr'⟩ | done
            · exact .inl live
            · by_cases mine : j = id
              · refine .inr (.inr ⟨mine ▸ finished, fun q present named => ?_⟩)
                have before := safe.sentBeforeRelease q present r at_
                  (by rw [named, mine]; exact held) released
                have clock : at_ + tm.guard.callLag ≤ w.guard.now := waited
                show q.sent + tm.callLatency < w.guard.now
                simp only [Time] at *
                omega
              · exact .inr (.inl ⟨r', by simp [apply, Effect.apply, Map.erase, mine, hr']⟩)
            · exact .inr (.inr done)
          fresh := safe.fresh
          releasedDone := fun j r' at' h released' => by
            simp only [apply, Effect.apply, Map.erase] at h
            split at h
            · cases h
            · exact safe.releasedDone j r' at' h released'
          sentBeforeRelease := fun q present r' at' h released' => by
            simp only [apply, Effect.apply, Map.erase] at h
            split at h
            · cases h
            · exact safe.sentBeforeRelease q present r' at' h released'
          sentPast := safe.sentPast }
    | restoreSql done => cases kept

/-- The bookkeeping holds in every world reached without a database
restore. -/
theorem reach (valid : tm.Valid) (run : Star (StepKept tm) .init w) : Safe tm w :=
  Star.invariant (fun _ _ safe h => safe.step valid h) run Safe.init

end Safe

/-- **A retry never produces a second provider request, however late it
arrives.** In every run without a database restore, each operation is
dispatched at most once: requests may be sent any number of times, delayed,
delivered in any order, and delivered after the caller gave up, after its
record went terminal, and after the receipt was retired. -/
theorem dispatched_once {tm : Timing} (valid : tm.Valid) {w : World}
    (run : Star (StepKept tm) .init w) (id : OpId) : w.guard.runs id ≤ 1 :=
  (Safe.reach valid run).atMostOnce id

/-- **After retirement nothing can still arrive.** If an operation was
dispatched and the guard now has neither a pending intent nor a receipt for
it, then no request for it that is still in transit can be delivered: each is
past its delivery bound. This is what the wait before retirement buys. -/
theorem retired_never_arrives {tm : Timing} (valid : tm.Valid) {w : World}
    (run : Star (StepKept tm) .init w) {id : OpId} (ran : w.guard.runs id = 1)
    (idle : ∀ i, w.guard.pending = some i → i.id ≠ id) (unheld : w.guard.receipts id = none)
    {r : Request} (named : r.id = id) : ¬Allowed tm w (.deliver r) := by
  rintro ⟨present, timely⟩
  rcases (Safe.reach valid run).accounted id ran with ⟨i, hi, mine⟩ | ⟨r', hr'⟩ | ⟨_, late⟩
  · exact idle i hi mine
  · rw [unheld] at hr'
    cases hr'
  · exact absurd (late r present named) (Nat.not_lt.mpr timely)

/-- A request delivered while the operation's receipt is held, however late
and whatever the caller's record says by then, changes nothing at the guard:
it is answered from the receipt or refused. -/
theorem late_arrival_replays {w : World} {r : Request} {receipt : Receipt}
    (held : w.guard.receipts r.id = some receipt) : (apply w (.deliver r)).guard = w.guard := by
  have other : arrive w.guard r ≠ .began := by
    intro began
    have unheld := ((arrive_began_iff w.guard r).mp began).1
    rw [held] at unheld
    cases unheld
  exact receive_unchanged other

/-! ## Why the wait is needed -/

/-- The body the counterexample uploads. -/
def body : Hub.Store.Body := ⟨11, 4⟩

/-- The request the caller sends twice: operation 10, sent at guard time 0. -/
def copy : Request := ⟨10, .put body, 0⟩

/-- The caller sends operation 10 and, hearing nothing, sends it again. The
second copy is delivered and runs; the caller records the operation terminal
and releases the receipt. The guard retires the receipt at once. The first
copy, still in transit and within its delivery bound, then arrives. -/
def delayedCopy : List Event :=
  [.send 10 (.put body), .send 10 (.put body), .deliver copy,
   .guard .dispatch, .guard (.land 0), .guard .acknowledge,
   .guard (.finish 10), .guard (.release 10), .guard (.retire 10),
   .deliver copy, .guard .dispatch, .guard (.land 1)]

/-- Retiring a released receipt without the wait lets a copy of the request
that was already in transit begin the operation again. Operation 10 is
dispatched twice and takes effect twice, although the caller followed the
protocol and its record was terminal before the retirement. -/
theorem unwaited_retire_repeats :
    ∃ w, Star (StepIn .retireUnwaited Timing.standard) .init w ∧
      w.guard.runs 10 = 2 ∧ w.guard.landings = 2 ∧ w.guard.done 10 = true :=
  ⟨run .init delayedCopy, runIn_star (by decide), by decide, by decide, by decide⟩

/-- The same schedule with the wait: the receipt is retired 900 seconds after
its release, and the first copy, sent at time 0 with a 300 second bound, can
no longer be delivered. -/
def waitedCopy : List Event :=
  [.send 10 (.put body), .send 10 (.put body), .deliver copy,
   .guard .dispatch, .guard (.land 0), .guard .acknowledge,
   .guard (.finish 10), .guard (.release 10), .guard (.advance 900), .guard (.retire 10)]

/-- Under the protocol the late copy dies in transit: after the waited
retirement its delivery is refused as expired, and operation 10 has run
once. -/
theorem late_request_dies :
    acceptsIn .sound Timing.standard .init waitedCopy = true ∧
      expiredAt Timing.standard (run .init waitedCopy) (.deliver copy) = true ∧
      (run .init waitedCopy).guard.runs 10 = 1 :=
  ⟨by decide, by decide, by decide⟩

end Hub.Effect.Transit
