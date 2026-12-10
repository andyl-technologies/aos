import Hub.Upload.Liveness

/-!
# The journal's cleanup alarm

Each upload journal sets an alarm for itself. When the alarm fires, the
journal decides whether to delete all of its storage. This module is that
decision.

`evaluateCleanupAlarm` is the deadline arithmetic exactly as the journal
computes it today: with no deadline and no admission there is nothing to do;
before the deadline the alarm is set again for the remaining time, at least
one second; at or after the deadline everything is deleted. The deadline is
the stored `cleanup-at/v1` value, or the admission's expiry plus
`abandonedGrace` when none is stored. Three steps store one: admission
(`abandonedCleanupAt`), retaining the abort marker (`abortCleanupAt`), and
retaining the settled marker (`terminalCleanupAt`).

**The deadline alone must not delete.** The journal is where an unresolved
staging effect is fenced: a pending attempt whose outcome nobody knows. A
journal deleted on a deadline forgets the fence, and its address, which is a
function of the deployment, principal, and client operation identifier, can
be admitted again as if nothing had been sent
(`deadline_alone_erases_fence`). `decideCleanup` is the specified decision:
when the deadline has passed it deletes only if deletion is `admissible`,
and otherwise asks again after `retryDelay`.

**Admissible means settled with nothing pending.** The settled marker is
written only for a terminal session whose book the guard has closed and whose
staging is disposed (`Hub.Upload.Complete`, `markSettled`), so the journal
can decide from its own storage: a settled marker and no effect with a
pending attempt. `alarm_delete_allowed` shows that whenever `decideCleanup`
says delete, the protocol's `deleteJournal` step is allowed, so
`deleted_journal_resolved` applies to every journal the alarm deletes.

**No journal lives forever.** Every session can reach a settled journal with
nothing pending (`journal_becomes_admissible`), and a settled journal's
deadline is a finite time, at which the alarm deletes it
(`alarm_deletes_when_due`). An alarm that was set again fires no earlier than
the deadline it was set for and at least a second later
(`reschedule_reaches_deadline`).

The journal's clock is its own. The saturating arithmetic of the
implementation is ordinary addition here; times are far below the bound.

## Theorems

* `deadline_stored`, `deadline_default`: which deadline applies.
* `evaluate_ignore_iff`, `evaluate_delete_iff`, `evaluate_reschedule`: the three
  outcomes of the current arithmetic.
* `reschedule_reaches_deadline`: a rescheduled alarm waits at least a second and until the deadline.
* `abortCleanupAt_covers`: the abort deadline is no earlier than either grace.
* `standard_deadlines`: the deployed graces are 24 hours.
* `decide_delete_iff`: the specified decision deletes exactly when the deadline
  has passed and deletion is admissible.
* `decide_never_erases`: the specified decision never deletes a journal with a
  pending effect or without a settled marker.
* `decide_retry_positive`: when deletion is not admissible the alarm is set
  again for a positive delay.
* `alarm_deletes_when_due`: an admissible journal is deleted at its deadline.
* `deadline_alone_erases_fence`: the current arithmetic deletes a journal with a
  pending effect, where the specified decision does not.
* `facts_admissible_iff`: the journal's own facts are admissible exactly when it
  is settled with no pending staging effect.
* `alarm_delete_allowed`: when the specified decision says delete, the
  protocol's `deleteJournal` step is allowed.
* `journal_becomes_admissible`: every admitted session can reach a journal whose
  deletion is admissible.
-/

namespace Hub.Upload

/-! ## The current arithmetic -/

/-- What a firing alarm does. -/
inductive AlarmAction where
  /-- The journal holds no upload; leave storage alone. -/
  | ignore
  /-- Set the alarm again after this many seconds. -/
  | reschedule (delaySeconds : Nat)
  /-- Delete all storage. -/
  | deleteAll
  deriving DecidableEq, Repr

/-- The deadline of a journal nobody settled: the admission's expiry plus
the abandoned grace. -/
def abandonedCleanupAt (tm : Timing) (admissionExpiresAt : Nat) : Nat :=
  admissionExpiresAt + tm.abandonedGrace

/-- The deadline of a settled journal: the settlement time plus the replay
grace. -/
def terminalCleanupAt (tm : Timing) (settledAt : Nat) : Nat :=
  settledAt + tm.replayGrace

/-- The deadline stored when the abort marker is first retained: the later
of the abandoned deadline and the replay deadline from now. -/
def abortCleanupAt (tm : Timing) (admissionExpiresAt now : Nat) : Nat :=
  max (abandonedCleanupAt tm admissionExpiresAt) (terminalCleanupAt tm now)

/-- The delay until a deadline, at least one second. -/
def cleanupAlarmDelay (now cleanupAt : Nat) : Nat :=
  max (cleanupAt - now) 1

/-- The deadline that applies: the stored one, or the abandoned deadline of
the stored admission. -/
def cleanupDeadline (tm : Timing) (cleanupAt admissionExpiresAt : Option Nat) : Option Nat :=
  match cleanupAt with
  | some stored => some stored
  | none => admissionExpiresAt.map (abandonedCleanupAt tm)

/-- The alarm's decision as the journal computes it today, from its clock
and the two stored values. -/
def evaluateCleanupAlarm (tm : Timing) (now : Nat) (cleanupAt admissionExpiresAt : Option Nat) :
    AlarmAction :=
  match cleanupDeadline tm cleanupAt admissionExpiresAt with
  | none => .ignore
  | some deadline =>
    if deadline ≤ now then .deleteAll else .reschedule (cleanupAlarmDelay now deadline)

/-- A stored deadline applies whatever the admission says. -/
theorem deadline_stored (tm : Timing) (stored : Nat) (admissionExpiresAt : Option Nat) :
    cleanupDeadline tm (some stored) admissionExpiresAt = some stored := rfl

/-- With no stored deadline, the admission's abandoned deadline applies. -/
theorem deadline_default (tm : Timing) (admissionExpiresAt : Nat) :
    cleanupDeadline tm none (some admissionExpiresAt) =
      some (admissionExpiresAt + tm.abandonedGrace) := rfl

/-- The alarm ignores a journal exactly when it holds neither a deadline nor
an admission. -/
theorem evaluate_ignore_iff (tm : Timing) (now : Nat) (cleanupAt admissionExpiresAt : Option Nat) :
    evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt = .ignore ↔
      cleanupAt = none ∧ admissionExpiresAt = none := by
  cases cleanupAt <;> cases admissionExpiresAt <;>
    simp [evaluateCleanupAlarm, cleanupDeadline] <;> split <;> simp

/-- The current arithmetic deletes exactly when the applicable deadline has
passed. Nothing else is consulted. -/
theorem evaluate_delete_iff (tm : Timing) (now : Nat) (cleanupAt admissionExpiresAt : Option Nat) :
    evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt = .deleteAll ↔
      ∃ deadline, cleanupDeadline tm cleanupAt admissionExpiresAt = some deadline ∧
        deadline ≤ now := by
  unfold evaluateCleanupAlarm
  cases cleanupDeadline tm cleanupAt admissionExpiresAt with
  | none => simp
  | some deadline =>
    by_cases due : deadline ≤ now <;> simp [due]

/-- Before the deadline the alarm is set again for the remaining time. -/
theorem evaluate_reschedule (tm : Timing) {now deadline : Nat} {cleanupAt admissionExpiresAt : Option Nat}
    (applies : cleanupDeadline tm cleanupAt admissionExpiresAt = some deadline)
    (early : now < deadline) :
    evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt =
      .reschedule (cleanupAlarmDelay now deadline) := by
  simp [evaluateCleanupAlarm, applies, Nat.not_le.mpr early]

/-- A rescheduled alarm waits at least one second and fires no earlier than
the deadline. -/
theorem reschedule_reaches_deadline (now cleanupAt : Nat) :
    1 ≤ cleanupAlarmDelay now cleanupAt ∧ cleanupAt ≤ now + cleanupAlarmDelay now cleanupAt := by
  unfold cleanupAlarmDelay
  omega

/-- The abort deadline is no earlier than the abandoned deadline and no
earlier than the replay deadline from now. -/
theorem abortCleanupAt_covers (tm : Timing) (admissionExpiresAt now : Nat) :
    abandonedCleanupAt tm admissionExpiresAt ≤ abortCleanupAt tm admissionExpiresAt now ∧
      terminalCleanupAt tm now ≤ abortCleanupAt tm admissionExpiresAt now := by
  unfold abortCleanupAt
  omega

/-- With the deployed constants both graces are 24 hours. -/
theorem standard_deadlines :
    abandonedCleanupAt Timing.standard 1000 = 87400 ∧
      terminalCleanupAt Timing.standard 5000 = 91400 ∧
      abortCleanupAt Timing.standard 1000 5000 = 91400 := by
  decide

/-! ## The specified decision -/

/-- What the journal reads from its own storage when the alarm fires. -/
structure JournalFacts where
  /-- Whether the settled marker is present. -/
  settled : Bool
  /-- How many effects in the ledger have a pending attempt. -/
  pendingEffects : Nat
  deriving DecidableEq, Repr

/-- Whether deletion is admissible: the journal is settled and no effect has
a pending attempt. -/
def JournalFacts.admissible (facts : JournalFacts) : Bool :=
  facts.settled && decide (facts.pendingEffects = 0)

/-- The specified decision: the current arithmetic, except that a passed
deadline deletes only when deletion is admissible, and otherwise the alarm is
set again after `retryDelay`. -/
def decideCleanup (tm : Timing) (now : Nat) (cleanupAt admissionExpiresAt : Option Nat)
    (facts : JournalFacts) : AlarmAction :=
  match evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt with
  | .deleteAll => if facts.admissible then .deleteAll else .reschedule tm.retryDelay
  | other => other

/-- The specified decision deletes exactly when the deadline has passed and
deletion is admissible. -/
theorem decide_delete_iff (tm : Timing) (now : Nat) (cleanupAt admissionExpiresAt : Option Nat)
    (facts : JournalFacts) :
    decideCleanup tm now cleanupAt admissionExpiresAt facts = .deleteAll ↔
      evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt = .deleteAll ∧
        facts.admissible = true := by
  unfold decideCleanup
  cases evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt with
  | ignore => simp
  | reschedule delay => simp
  | deleteAll => cases facts.admissible <;> simp

/-- The specified decision never deletes a journal that has a pending effect
or no settled marker: deletion never erases an unresolved fence. -/
theorem decide_never_erases (tm : Timing) (now : Nat) (cleanupAt admissionExpiresAt : Option Nat)
    {facts : JournalFacts} (unresolved : facts.settled = false ∨ facts.pendingEffects ≠ 0) :
    decideCleanup tm now cleanupAt admissionExpiresAt facts ≠ .deleteAll := by
  intro deletes
  have admissible := ((decide_delete_iff tm now cleanupAt admissionExpiresAt facts).mp deletes).2
  simp only [JournalFacts.admissible, Bool.and_eq_true, decide_eq_true_eq] at admissible
  rcases unresolved with unsettled | pending
  · rw [admissible.1] at unsettled
    cases unsettled
  · exact pending admissible.2

/-- When the deadline has passed and deletion is not admissible, the alarm is
set again for a positive delay: the journal keeps asking. -/
theorem decide_retry_positive {tm : Timing} (valid : tm.Valid) {now : Nat}
    {cleanupAt admissionExpiresAt : Option Nat} {facts : JournalFacts}
    (due : evaluateCleanupAlarm tm now cleanupAt admissionExpiresAt = .deleteAll)
    (unresolved : facts.admissible = false) :
    decideCleanup tm now cleanupAt admissionExpiresAt facts = .reschedule tm.retryDelay ∧
      0 < tm.retryDelay := by
  simp [decideCleanup, due, unresolved, valid.retry_pos]

/-- An admissible journal is deleted at its deadline: the deadline is a
finite time, and the alarm that fires at or after it deletes. -/
theorem alarm_deletes_when_due (tm : Timing) {now deadline : Nat}
    {cleanupAt admissionExpiresAt : Option Nat} {facts : JournalFacts}
    (applies : cleanupDeadline tm cleanupAt admissionExpiresAt = some deadline)
    (due : deadline ≤ now) (admissible : facts.admissible = true) :
    decideCleanup tm now cleanupAt admissionExpiresAt facts = .deleteAll :=
  (decide_delete_iff tm now cleanupAt admissionExpiresAt facts).mpr
    ⟨(evaluate_delete_iff tm now cleanupAt admissionExpiresAt).mpr ⟨deadline, applies, due⟩,
      admissible⟩

/-- The current arithmetic deletes a journal that still holds a pending
effect, 24 hours after the admission expired; the specified decision keeps
it and asks again in an hour. The erased journal's address can then be
admitted afresh with no memory of the request whose outcome was unknown. -/
theorem deadline_alone_erases_fence :
    evaluateCleanupAlarm Timing.standard 87400 none (some 1000) = .deleteAll ∧
      decideCleanup Timing.standard 87400 none (some 1000) ⟨false, 1⟩ = .reschedule 3600 := by
  decide

/-! ## The alarm and the protocol -/

/-- The facts a session's journal holds, as `Hub.Upload.Complete` models
it. -/
def Sess.facts (x : Sess) : JournalFacts :=
  { settled := x.settledJ.isSome
    pendingEffects :=
      (if x.close = .pending then 1 else 0) + (if x.clean = .pending then 1 else 0) }

/-- The journal's facts are admissible exactly when it is settled and
neither staging effect is pending. -/
theorem facts_admissible_iff (x : Sess) :
    x.facts.admissible = true ↔
      x.settledJ.isSome = true ∧ x.close ≠ .pending ∧ x.clean ≠ .pending := by
  simp only [JournalFacts.admissible, Sess.facts, Bool.and_eq_true]
  constructor
  · rintro ⟨settled, none_⟩
    refine ⟨settled, fun close => ?_, fun clean => ?_⟩ <;> simp_all
  · rintro ⟨settled, close, clean⟩
    exact ⟨settled, by simp [close, clean]⟩

/-- Whenever the specified decision says delete, the protocol's
`deleteJournal` step is allowed. Every journal the alarm deletes is therefore
one that `deleted_journal_resolved` describes. -/
theorem alarm_delete_allowed (cfg : Config) {s : State} {i : SessId} {now : Nat}
    {cleanupAt admissionExpiresAt : Option Nat} (exists_ : (s.sess i).deletedJ = false)
    (deletes :
      decideCleanup cfg.tm now cleanupAt admissionExpiresAt (s.sess i).facts = .deleteAll) :
    Allowed cfg s (.deleteJournal i) := by
  have admissible :=
    ((decide_delete_iff cfg.tm now cleanupAt admissionExpiresAt _).mp deletes).2
  obtain ⟨settled, close, _⟩ := (facts_admissible_iff _).mp admissible
  simp [Allowed, conditions, exists_, settled, close]

/-- Every admitted session can reach a journal whose deletion is admissible
or already done: no journal is kept forever by the protocol. -/
theorem journal_becomes_admissible {cfg : Config} (valid : cfg.Valid) {s : State}
    (inv : Inv cfg s) {i : Nat} {r : Row} (row : (s.sess i).row = some r) :
    CanReach (Step cfg)
      (fun t => (t.sess i).deletedJ = true ∧ (t.sess i).facts.admissible = true) s := by
  obtain ⟨t, run, deleted⟩ := session_can_finish valid inv row
  have invT := inv.star valid run
  obtain ⟨_, _, _, _, _, close, clean, _⟩ := deleted_journal_resolved invT deleted
  exact ⟨t, run, deleted,
    (facts_admissible_iff _).mpr ⟨((invT.loc i).deletedOk deleted).1, close, clean⟩⟩

end Hub.Upload
