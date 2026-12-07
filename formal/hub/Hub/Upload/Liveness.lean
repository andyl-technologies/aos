import Hub.Upload.Safety

/-!
# Every session ends, and the key is always obtainable

The theorems here say the protocol of `Hub.Upload.Complete` never traps
itself. They need no fairness assumption and promise no schedule: from every
state that satisfies the invariant, *some* continuation reaches the goal,
using only steps the Hub's own actors can take and the environment's
possible behaviours. A broker that crashed is simply a broker that took no
further step, so "from every state" covers a crash between any two steps of
Complete, of Abort, and of the reaper.

**Every session ends with nothing left behind** (`session_can_finish`,
`session_ends_clean`). From any state, an admitted session can reach a
terminal row with its journal deleted, and by
`deleted_journal_resolved` that means: the row is committed or aborted, the
guard has closed the session's book, the staging object is gone or recorded
as a leak, and no staging effect or promotion is pending. The route depends
on where the session is:

* `admitted` or `staged_verified`: abort (`live_can_abort`).
* `promoting`: settle the final key's guard, then commit if its receipt says
  stored, or roll back if it says not performed; if the promotion was never
  begun, begin it and settle it undispatched, which records it as not
  performed (`promoting_can_resolve`). No clock is read and no timeout is
  trusted.
* `abort_pending` or `abort_unknown`: retain the abort marker, dispose of
  staging, close the book, finish the abort (`aborting_can_abort`). An
  unknown removal is settled by observation: recorded as done if the object
  is gone, as not performed if it is not and the request can no longer land,
  and then retried (`can_dispose`).
* `committed` or `aborted`: acknowledge, dispose of staging, settle the
  journal, settle any pending close, delete the journal
  (`terminal_can_settle`, `settled_can_delete`).

**The final key can always be freed and reserved again**
(`key_can_be_freed`, `later_session_can_reserve`). Whoever holds the
reservation, in whatever phase, it can be released without that session's
client, and the guard can be brought to rest; then any admitted session whose
book is open can reserve the key. A reservation never outlives its session.

## Theorems

* `one`: one allowed step is a run.
* `sql_allowed`, `sql_row`, `sql_frame`: when a row transition is allowed, and
  what it changes and leaves alone.
* `guard_can_idle`: the final key's guard can always clear its pending intent,
  touching nothing else.
* `Kept.refl`, `Kept.trans`, `Kept.put`: bookkeeping for runs that leave a
  session's row and the reservation alone.
* `dispose_idle`, `dispose_pending`, `can_dispose`: a session that is winding
  down can always settle its staging disposition.
* `delete_quiet`, `settled_can_delete`: a settled journal can always be deleted.
* `terminal_can_settle`, `terminal_can_finish`: a terminal session can always
  settle and delete its journal.
* `aborting_can_abort`: a session in `abort_pending` or `abort_unknown` can always reach `aborted`.
* `promoting_can_resolve`: a `promoting` session can always reach `committed` or `abort_pending`.
* `live_can_abort`: an `admitted` or `staged_verified` session can always be aborted.
* `session_can_finish`, `session_ends_clean`: every admitted session can reach a
  terminal row with nothing left behind.
* `holder_can_release`, `key_can_be_freed`, `later_session_can_reserve`: the
  final key can always be freed and reserved by another session.
-/

namespace Hub.Upload

variable {cfg : Config} {s : State}

/-- One allowed step is a run. -/
theorem one {e : Event} (allowed : Allowed cfg s e) : Star (Step cfg) s (apply cfg s e) :=
  .single ⟨e, allowed, rfl⟩

/-- A row transition with its evidence is allowed. -/
theorem sql_allowed {i : SessId} {r : Row} (row : (s.sess i).row = some r) {op : Op}
    (can : r.Can cfg.tm op) (found : evidence s i r op = true) : Allowed cfg s (.sql i op) := by
  simp only [Allowed, row]
  exact ⟨can, found⟩

/-- The row after a row transition. -/
theorem sql_row {i : SessId} {r : Row} (row : (s.sess i).row = some r) (op : Op) :
    ((apply cfg s (.sql i op)).sess i).row = some (r.after cfg.tm op) := by
  simp [apply, row, State.put]

/-- A row transition leaves the reservation and the guard alone. -/
theorem sql_frame {i : SessId} {r : Row} (row : (s.sess i).row = some r) (op : Op) :
    (apply cfg s (.sql i op)).owner = s.owner ∧ (apply cfg s (.sql i op)).barred = s.barred := by
  simp [apply, row, State.put]

/-! ## The guard comes to rest -/

/-- The final key's guard can always clear its pending intent: settle at
once if nothing was dispatched, otherwise wait out the settlement lag and
settle. No session, reservation, or book changes. -/
theorem guard_can_idle (cfg : Config) (s : State) :
    ∃ t, Star (Step cfg) s t ∧ t.guard.pending = none ∧ t.sess = s.sess ∧ t.owner = s.owner ∧
      t.barred = s.barred := by
  cases pending : s.guard.pending with
  | none => exact ⟨s, .refl s, pending, rfl, rfl, rfl⟩
  | some p =>
    cases sent : p.dispatched with
    | none =>
      refine ⟨apply cfg s (.guard .settle),
        one ⟨rfl, p, pending, by simp [Effect.Intent.Settleable, sent]⟩, ?_, rfl, rfl, rfl⟩
      simp only [apply, Effect.apply, pending]
      exact Effect.State.record_pending _ p _
    | some at_ =>
      have wait : Allowed cfg s (.guard (.advance (at_ + cfg.guard.dispatchLag + 1))) :=
        ⟨rfl, trivial⟩
      have later :
          (apply cfg s (.guard (.advance (at_ + cfg.guard.dispatchLag + 1)))).guard.pending =
            some p := pending
      refine ⟨apply cfg (apply cfg s (.guard (.advance (at_ + cfg.guard.dispatchLag + 1))))
        (.guard .settle), .tail (one wait) ⟨.guard .settle, ⟨rfl, p, later, ?_⟩, rfl⟩, ?_, rfl, rfl, rfl⟩
      · simp only [Effect.Intent.Settleable, sent, apply, Effect.apply]
        exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_left _ _)
      · simp only [apply, Effect.apply, pending]
        exact Effect.State.record_pending _ p _

/-! ## Runs that leave a session's row alone -/

/-- A run from `s` to `t` left session `i`'s row, its settled and deleted
markers, the reservation, the books, and the guard as they were. -/
structure Kept (s t : State) (i : SessId) : Prop where
  /-- The row is unchanged. -/
  row : (t.sess i).row = (s.sess i).row
  /-- The settled marker is unchanged. -/
  settledJ : (t.sess i).settledJ = (s.sess i).settledJ
  /-- The journal is deleted exactly if it was. -/
  deletedJ : (t.sess i).deletedJ = (s.sess i).deletedJ
  /-- The reservation is unchanged. -/
  owner : t.owner = s.owner
  /-- The books are unchanged. -/
  barred : t.barred = s.barred
  /-- The guard is unchanged. -/
  guard : t.guard = s.guard

/-- Doing nothing keeps everything. -/
theorem Kept.refl (s : State) (i : SessId) : Kept s s i :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Two such runs compose. -/
theorem Kept.trans {s t u : State} {i : SessId} (first : Kept s t i) (second : Kept t u i) :
    Kept s u i :=
  ⟨second.row.trans first.row, second.settledJ.trans first.settledJ,
    second.deletedJ.trans first.deletedJ, second.owner.trans first.owner,
    second.barred.trans first.barred, second.guard.trans first.guard⟩

/-- Replacing a session's record by one with the same row and markers keeps
everything. -/
theorem Kept.put (s : State) (i : SessId) (x : Sess) (row : x.row = (s.sess i).row)
    (settledJ : x.settledJ = (s.sess i).settledJ) (deletedJ : x.deletedJ = (s.sess i).deletedJ) :
    Kept s (s.put i x) i :=
  ⟨by rw [s.put_same]; exact row, by rw [s.put_same]; exact settledJ,
    by rw [s.put_same]; exact deletedJ, rfl, rfl, rfl⟩

/-! ## Disposing of staging -/

/-- With no removal outstanding, staging can be disposed of: a recorded leak
already settles it; otherwise begin the removal, let it land, and record
it. -/
theorem dispose_idle (i : SessId) (kept : (s.sess i).deletedJ = false)
    (idle : (s.sess i).clean = .idle)
    (may : (s.sess i).abortJ = true ∨
      (s.sess i).sat (fun r => decide (r.phase = .committed)) = true) :
    ∃ t, Star (Step cfg) s t ∧ Kept s t i ∧ (t.sess i).disposed = true := by
  cases leak : (s.sess i).leak with
  | some size => exact ⟨s, .refl s, .refl s i, by simp [Sess.disposed, idle, leak]⟩
  | none =>
    have begun : Allowed cfg s (.cleanBegin i) := by
      simpa [Allowed, conditions, kept, idle, leak] using may
    have lands : Allowed cfg (apply cfg s (.cleanBegin i)) (.cleanLand i) := by
      simp [Allowed, conditions, apply, State.put]
    have finishes :
        Allowed cfg (apply cfg (apply cfg s (.cleanBegin i)) (.cleanLand i)) (.cleanFinish i) := by
      simp [Allowed, conditions, apply, State.put, kept]
    refine ⟨_, .tail (.tail (one begun) ⟨_, lands, rfl⟩) ⟨_, finishes, rfl⟩, ?_, ?_⟩
    · constructor <;> simp [apply, State.put]
    · simp [apply, State.put, Sess.disposed]

/-- With a removal outstanding, staging can be disposed of: if the request
may still land, let it and record it; if the object is gone, record it; if
neither, settle the removal as not performed and start again. -/
theorem dispose_pending (i : SessId) (kept : (s.sess i).deletedJ = false)
    (pending : (s.sess i).clean = .pending)
    (may : (s.sess i).abortJ = true ∨
      (s.sess i).sat (fun r => decide (r.phase = .committed)) = true) :
    ∃ t, Star (Step cfg) s t ∧ Kept s t i ∧ (t.sess i).disposed = true := by
  by_cases flight : (s.sess i).cleanFlight = true
  · have lands : Allowed cfg s (.cleanLand i) := by simp [Allowed, conditions, flight]
    have finishes : Allowed cfg (apply cfg s (.cleanLand i)) (.cleanFinish i) := by
      simp [Allowed, conditions, apply, State.put, kept, pending]
    refine ⟨_, .tail (one lands) ⟨_, finishes, rfl⟩, ?_, ?_⟩
    · constructor <;> simp [apply, State.put]
    · simp [apply, State.put, Sess.disposed]
  · have landed : (s.sess i).cleanFlight = false := by simpa using flight
    by_cases removed : (s.sess i).stage = .removed
    · have finishes : Allowed cfg s (.cleanFinish i) := by
        simp [Allowed, conditions, kept, pending, removed]
      refine ⟨_, one finishes, ?_, ?_⟩
      · constructor <;> simp [apply, State.put]
      · simp [apply, State.put, Sess.disposed]
    · have givesUp : Allowed cfg s (.cleanGiveUp i) := by
        simp [Allowed, conditions, kept, pending, landed, removed]
      obtain ⟨t, run, same, disposed⟩ :=
        dispose_idle (cfg := cfg) (s := apply cfg s (.cleanGiveUp i)) i
          (by simp [apply, State.put, kept]) (by simp [apply, State.put])
          (by simpa [apply, State.put, Sess.sat] using may)
      refine ⟨t, .head ⟨_, givesUp, rfl⟩ run, Kept.trans ?_ same, disposed⟩
      constructor <;> simp [apply, State.put]

/-- A session that is winding down can always settle its staging
disposition, without touching its row, the reservation, or the guard. -/
theorem can_dispose (inv : Inv cfg s) (i : Nat)
    (may : (s.sess i).abortJ = true ∨
      (s.sess i).sat (fun r => decide (r.phase = .committed)) = true) :
    ∃ t, Star (Step cfg) s t ∧ Kept s t i ∧ (t.sess i).disposed = true := by
  by_cases disposed : (s.sess i).disposed = true
  · exact ⟨s, .refl s, .refl s i, disposed⟩
  · have kept : (s.sess i).deletedJ = false := by
      cases deleted : (s.sess i).deletedJ with
      | false => rfl
      | true =>
        obtain ⟨settled, _⟩ := (inv.loc i).deletedOk deleted
        cases marker : (s.sess i).settledJ with
        | none => simp [marker] at settled
        | some o => exact absurd ((inv.loc i).settledOk o marker).2.1 disposed
    cases clean : (s.sess i).clean with
    | idle => exact dispose_idle i kept clean may
    | pending => exact dispose_pending i kept clean may
    | done => simp [Sess.disposed, clean] at disposed

/-! ## Deleting the journal -/

/-- A settled journal whose close request can no longer land can be deleted:
a pending close is first recorded as done if the object is closed, or settled
as not performed if it is not. -/
theorem delete_quiet (i : SessId) (kept : (s.sess i).deletedJ = false)
    (settled : (s.sess i).settledJ.isSome = true) (landed : (s.sess i).closeFlight = false) :
    ∃ t, Star (Step cfg) s t ∧ (t.sess i).deletedJ = true := by
  by_cases pending : (s.sess i).close = .pending
  · cases closed : (s.sess i).stage.closedBody.isSome with
    | true =>
      have finishes : Allowed cfg s (.closeFinish i) := by
        simp [Allowed, conditions, kept, pending, closed]
      have deletes : Allowed cfg (apply cfg s (.closeFinish i)) (.deleteJournal i) := by
        simp [Allowed, conditions, apply, State.put, kept, settled]
      exact ⟨_, .tail (one finishes) ⟨_, deletes, rfl⟩, by simp [apply, State.put]⟩
    | false =>
      have givesUp : Allowed cfg s (.closeGiveUp i) := by
        simp only [Option.isSome_eq_false_iff] at closed
        simp [Allowed, conditions, kept, pending, landed, closed]
      have deletes : Allowed cfg (apply cfg s (.closeGiveUp i)) (.deleteJournal i) := by
        simp [Allowed, conditions, apply, State.put, kept, settled]
      exact ⟨_, .tail (one givesUp) ⟨_, deletes, rfl⟩, by simp [apply, State.put]⟩
  · have deletes : Allowed cfg s (.deleteJournal i) := by
      simp [Allowed, conditions, kept, settled, pending]
    exact ⟨_, one deletes, by simp [apply, State.put]⟩

/-- A settled journal can always be deleted. -/
theorem settled_can_delete (i : SessId) (settled : (s.sess i).settledJ.isSome = true) :
    ∃ t, Star (Step cfg) s t ∧ (t.sess i).deletedJ = true := by
  by_cases deleted : (s.sess i).deletedJ = true
  · exact ⟨s, .refl s, deleted⟩
  · have kept : (s.sess i).deletedJ = false := by simpa using deleted
    by_cases flight : (s.sess i).closeFlight = true
    · have lands : Allowed cfg s (.closeLand i) := by simp [Allowed, conditions, flight]
      obtain ⟨t, run, gone⟩ :=
        delete_quiet (cfg := cfg) (s := apply cfg s (.closeLand i)) i
          (by simp [apply, State.put, kept]) (by simp [apply, State.put, settled])
          (by simp [apply, State.put])
      exact ⟨t, .head ⟨_, lands, rfl⟩ run, gone⟩
    · exact delete_quiet i kept settled (by simpa using flight)

/-! ## Terminal sessions -/

/-- A terminal session can always settle its journal: acknowledge the commit
if it is committed, dispose of staging, and retain the settled marker. -/
theorem terminal_can_settle (valid : cfg.Valid) (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (terminal : r.phase.terminal = true) :
    ∃ t, Star (Step cfg) s t ∧ (t.sess i).settledJ.isSome = true := by
  cases marker : (s.sess i).settledJ with
  | some o => exact ⟨s, .refl s, by simp [marker]⟩
  | none =>
    have kept : (s.sess i).deletedJ = false := by
      cases deleted : (s.sess i).deletedJ with
      | false => rfl
      | true =>
        have settled := ((inv.loc i).deletedOk deleted).1
        simp [marker] at settled
    have settle : ∀ t : State, (t.sess i).row = some r → (t.sess i).settledJ = none →
        (t.sess i).deletedJ = false → t.barred i = true → (t.sess i).disposed = true →
        ∃ u, Star (Step cfg) t u ∧ (u.sess i).settledJ.isSome = true := by
      intro t rowT markerT keptT closed disposed
      have marks : Allowed cfg t (.markSettled i) := by
        simp [Allowed, conditions, keptT, markerT, Sess.sat, rowT, terminal, closed, disposed]
      exact ⟨_, one marks, by simp [apply, State.put]⟩
    cases phase : r.phase with
    | committed =>
      have acks : Allowed cfg s (.ack i) := by simp [Allowed, conditions, Sess.sat, row, phase]
      have inv1 := inv.step valid ⟨_, acks, rfl⟩
      obtain ⟨t, run, same, disposed⟩ :=
        can_dispose inv1 i (.inr (by simp [apply, State.closeBook, Sess.sat, row, phase]))
      obtain ⟨u, more, settled⟩ := settle t (same.row.trans row) (same.settledJ.trans marker)
        (same.deletedJ.trans kept) (by rw [same.barred]; simp [apply, State.closeBook]) disposed
      exact ⟨u, (Star.head ⟨_, acks, rfl⟩ run).trans more, settled⟩
    | aborted =>
      exact settle s row marker kept (inv.abortedBarred i r row phase)
        ((inv.loc i).abortedDisposed (by simp [Sess.sat, row, phase]))
    | admitted => simp [phase, Phase.terminal] at terminal
    | stagedVerified => simp [phase, Phase.terminal] at terminal
    | promoting => simp [phase, Phase.terminal] at terminal
    | abortPending => simp [phase, Phase.terminal] at terminal
    | abortUnknown => simp [phase, Phase.terminal] at terminal

/-- A terminal session can always reach a deleted journal. -/
theorem terminal_can_finish (valid : cfg.Valid) (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (terminal : r.phase.terminal = true) :
    CanReach (Step cfg) (fun t => (t.sess i).deletedJ = true) s := by
  obtain ⟨t, run, settled⟩ := terminal_can_settle valid inv row terminal
  obtain ⟨u, more, deleted⟩ := settled_can_delete (cfg := cfg) i settled
  exact ⟨u, run.trans more, deleted⟩

/-! ## Aborting sessions -/

/-- A session in `abort_pending` or `abort_unknown` can always reach
`aborted`: retain the abort marker, dispose of staging, have the guard close
the book, and finish the abort. An unknown outcome is settled on the way; it
is never waited out. -/
theorem aborting_can_abort (valid : cfg.Valid) (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (aborting : r.phase.aborting = true) :
    ∃ t r', Star (Step cfg) s t ∧ (t.sess i).row = some r' ∧ r'.phase = .aborted := by
  have side : r.phase.abortSide = true := by
    cases phase : r.phase <;> simp_all [Phase.aborting, Phase.abortSide]
  have live : r.phase.terminal = false := by
    cases phase : r.phase <;> simp_all [Phase.aborting, Phase.terminal]
  -- The abort marker.
  obtain ⟨s0, run0, row0, marker0⟩ :
      ∃ s0, Star (Step cfg) s s0 ∧ (s0.sess i).row = some r ∧ (s0.sess i).abortJ = true := by
    by_cases marker : (s.sess i).abortJ = true
    · exact ⟨s, .refl s, row, marker⟩
    · have kept : (s.sess i).deletedJ = false := by
        cases deleted : (s.sess i).deletedJ with
        | false => rfl
        | true =>
          obtain ⟨r', row', terminal, _⟩ := deleted_journal_resolved inv deleted
          rw [row] at row'
          cases row'
          rw [live] at terminal
          cases terminal
      have retains : Allowed cfg s (.retainAbortJ i) := by
        simp [Allowed, conditions, kept, Sess.sat, row, side]
      exact ⟨_, one retains, by simp [apply, State.put, row], by simp [apply, State.put]⟩
  have inv0 := inv.star valid run0
  -- Staging.
  obtain ⟨t1, run1, same1, disposed1⟩ := can_dispose inv0 i (.inl marker0)
  have row1 : (t1.sess i).row = some r := same1.row.trans row0
  have inv1 := inv0.star valid run1
  -- The book.
  obtain ⟨t2, run2, row2, disposed2, closed2⟩ :
      ∃ t2, Star (Step cfg) t1 t2 ∧ (t2.sess i).row = some r ∧ (t2.sess i).disposed = true ∧
        t2.barred i = true := by
    have quiet : t1.guard.pending.map (·.id) ≠ some (promoteOp i) := by
      cases pending : t1.guard.pending with
      | none => simp
      | some p =>
        have differs := (abort_side_never_promoted inv1 row1 side).2.2 p pending
        simpa using differs
    have releases : Allowed cfg t1 (.release i) := by
      simp [Allowed, conditions, Sess.sat, row1, side, quiet]
    exact ⟨_, one releases, row1, disposed1, by simp [apply, State.closeBook]⟩
  -- The row.
  have can : r.Can cfg.tm (.abortSettled r.version) := by
    refine ⟨rfl, ?_⟩
    cases phase : r.phase <;> simp_all [Phase.aborting]
  have settles : Allowed cfg t2 (.sql i (.abortSettled r.version)) :=
    sql_allowed row2 can (by simp [evidence, closed2, disposed2])
  exact ⟨_, _, (run0.trans run1).trans (run2.trans (one settles)), sql_row row2 _, rfl⟩

/-! ## Promoting sessions -/

/-- A `promoting` session can always leave the latch, and only by what the
final key says. Bring the guard to rest. If it holds this session's receipt,
commit when it says stored and roll back when it says not performed. If the
promotion was never begun, begin it and settle it undispatched: the guard
records it as not performed, after which it can never be begun, and roll
back. The reservation and the books are untouched. -/
theorem promoting_can_resolve (valid : cfg.Valid) (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (latched : r.phase = .promoting) :
    ∃ t r', Star (Step cfg) s t ∧ t.owner = s.owner ∧ t.barred = s.barred ∧
      (t.sess i).row = some r' ∧ (r'.phase = .committed ∨ r'.phase = .abortPending) := by
  obtain ⟨t0, run0, idle, sess0, owner0, barred0⟩ := guard_can_idle cfg s
  have inv0 := inv.star valid run0
  have row0 : (t0.sess i).row = some r := by rw [sess0]; exact row
  have can : ∀ op, op.expected = r.version → (∃ a b, op = .commit r.version a b) ∨
      op = .rollback r.version → r.Can cfg.tm op := by
    intro op _ shape
    rcases shape with ⟨a, b, rfl⟩ | rfl <;> exact ⟨rfl, latched⟩
  cases receipt : t0.guard.receipts (promoteOp i) with
  | some rc =>
    obtain ⟨r', row', kind, _⟩ := inv0.receiptPromote i rc receipt
    rw [row0] at row'
    cases row'
    cases result : rc.result with
    | stored incarnation upload =>
      have commits : Allowed cfg t0 (.sql i (.commit r.version incarnation upload)) :=
        sql_allowed row0 (can _ rfl (.inl ⟨_, _, rfl⟩)) (by simp [evidence, receipt, result])
      refine ⟨_, _, run0.trans (one commits), ?_, ?_, sql_row row0 _, .inl rfl⟩
      · rw [(sql_frame row0 _).1, owner0]
      · rw [(sql_frame row0 _).2, barred0]
    | deleted incarnation =>
      obtain ⟨reviewed, deletion⟩ := inv0.shaped _ rc incarnation receipt result
      rw [kind] at deletion
      cases deletion
    | notPerformed =>
      have rollsBack : Allowed cfg t0 (.sql i (.rollback r.version)) :=
        sql_allowed row0 (can _ rfl (.inr rfl)) (by simp [evidence, receipt, result])
      refine ⟨_, _, run0.trans (one rollsBack), ?_, ?_, sql_row row0 _, .inr rfl⟩
      · rw [(sql_frame row0 _).1, owner0]
      · rw [(sql_frame row0 _).2, barred0]
  | none =>
    have notDone : t0.guard.done (promoteOp i) = false := by
      cases marked : t0.guard.done (promoteOp i) with
      | false => rfl
      | true =>
        have terminal := inv0.doneTerminal i marked
        simp [Sess.sat, row0, latched, Phase.terminal] at terminal
    have owner := inv0.promotingOwns i r row0 latched
    have closed := (inv0.loc i).verified_closed row0 (by simp [latched, Phase.pastVerify])
      (by simp [latched, Phase.winding])
    obtain ⟨even, half⟩ := promoteOp_even i
    have begins : Allowed cfg t0 (.guard (.begin (promoteOp i) (.put r.declared))) := by
      refine ⟨?_, idle, receipt, notDone, trivial⟩
      simp [guardSide, even, half, owner, Sess.sat, row0, latched, closed, Stage.closedBody]
    have settles :
        Allowed cfg (apply cfg t0 (.guard (.begin (promoteOp i) (.put r.declared))))
          (.guard .settle) :=
      ⟨rfl, _, rfl, trivial⟩
    have row2 :
        ((apply cfg (apply cfg t0 (.guard (.begin (promoteOp i) (.put r.declared))))
          (.guard .settle)).sess i).row = some r := row0
    have rollsBack :
        Allowed cfg
          (apply cfg (apply cfg t0 (.guard (.begin (promoteOp i) (.put r.declared))))
            (.guard .settle))
          (.sql i (.rollback r.version)) :=
      sql_allowed row2 (can _ rfl (.inr rfl))
        (by simp [evidence, apply, Effect.apply, Effect.observe, Effect.State.record, Map.set])
    refine ⟨_, _, run0.trans (.tail (.tail (one begins) ⟨_, settles, rfl⟩) ⟨_, rollsBack, rfl⟩),
      ?_, ?_, sql_row row2 _, .inr rfl⟩
    · rw [(sql_frame row2 _).1]
      exact owner0
    · rw [(sql_frame row2 _).2]
      exact barred0

/-! ## Live sessions -/

/-- An `admitted` or `staged_verified` session can always be aborted. -/
theorem live_can_abort {i : SessId} {r : Row} (row : (s.sess i).row = some r)
    (live : r.phase = .admitted ∨ r.phase = .stagedVerified) :
    Allowed cfg s (.sql i (.abort r.version)) :=
  sql_allowed row ⟨rfl, live⟩ rfl

/-! ## Every session ends -/

/-- Every admitted session can reach a terminal row with its journal
deleted, from any state that satisfies the invariant: whatever phase it is
in, whatever is pending or unknown, and wherever a broker, a reaper, or a
client stopped. -/
theorem session_can_finish (valid : cfg.Valid) (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) :
    CanReach (Step cfg) (fun t => (t.sess i).deletedJ = true) s := by
  have fromAborting : ∀ (t : State) (r' : Row), Inv cfg t → (t.sess i).row = some r' →
      r'.phase.aborting = true → CanReach (Step cfg) (fun u => (u.sess i).deletedJ = true) t := by
    intro t r' invT rowT aborting
    obtain ⟨u, r'', run, rowU, aborted⟩ := aborting_can_abort valid invT rowT aborting
    exact .extend run
      (terminal_can_finish valid (invT.star valid run) rowU (by simp [aborted, Phase.terminal]))
  have fromLive : r.phase = .admitted ∨ r.phase = .stagedVerified →
      CanReach (Step cfg) (fun u => (u.sess i).deletedJ = true) s := by
    intro live
    have aborts := live_can_abort (cfg := cfg) row live
    exact .after ⟨_, aborts, rfl⟩
      (fromAborting _ _ (inv.step valid ⟨_, aborts, rfl⟩) (sql_row row _) rfl)
  cases phase : r.phase with
  | admitted => exact fromLive (.inl phase)
  | stagedVerified => exact fromLive (.inr phase)
  | promoting =>
    obtain ⟨t, r', run, _, _, rowT, resolved⟩ := promoting_can_resolve valid inv row phase
    have invT := inv.star valid run
    rcases resolved with committed | aborting
    · exact .extend run
        (terminal_can_finish valid invT rowT (by simp [committed, Phase.terminal]))
    · exact .extend run (fromAborting t r' invT rowT (by simp [aborting, Phase.aborting]))
  | committed => exact terminal_can_finish valid inv row (by simp [phase, Phase.terminal])
  | aborted => exact terminal_can_finish valid inv row (by simp [phase, Phase.terminal])
  | abortPending => exact fromAborting s r inv row (by simp [phase, Phase.aborting])
  | abortUnknown => exact fromAborting s r inv row (by simp [phase, Phase.aborting])

/-- From every reachable state, every admitted session can reach an end with
nothing left behind: a committed or aborted row, the guard's book closed and
the key not held, the staging object gone or recorded as a leak, no staging
effect pending, no promotion pending at the guard, and the journal
deleted. -/
theorem session_ends_clean (valid : cfg.Valid) (run : Star (Step cfg) .init s) {i : Nat}
    {r : Row} (row : (s.sess i).row = some r) :
    CanReach (Step cfg)
      (fun t => ∃ r', (t.sess i).row = some r' ∧ r'.phase.terminal = true ∧ t.barred i = true ∧
        t.owner ≠ some i ∧ (t.sess i).close ≠ .pending ∧ (t.sess i).clean ≠ .pending ∧
        ((t.sess i).stage = .removed ∨ (t.sess i).leak.isSome = true) ∧
        (∀ p, t.guard.pending = some p → p.id ≠ promoteOp i) ∧ (t.sess i).deletedJ = true) s := by
  have inv := Inv.reach valid run
  obtain ⟨t, more, deleted⟩ := session_can_finish valid inv row
  obtain ⟨r', rowT, terminal, closed, free, close, clean, staging, quiet⟩ :=
    deleted_journal_resolved (inv.star valid more) deleted
  exact ⟨t, more, r', rowT, terminal, closed, free, close, clean, staging, quiet, deleted⟩

/-! ## The key is always obtainable -/

/-- Whoever holds the reservation, it can be released: acknowledge a
committed holder, close the book of a holder on the abort side, abort a
holder that has not been permitted to promote, and resolve a `promoting`
holder through the guard first. Only the holder's book is closed. -/
theorem holder_can_release (valid : cfg.Valid) (inv : Inv cfg s) {i : Nat}
    (held : s.owner = some i) :
    ∃ t, Star (Step cfg) s t ∧ t.owner = none ∧ ∀ j, j ≠ i → t.barred j = s.barred j := by
  have admitted := inv.ownerRow i held
  cases row : (s.sess i).row with
  | none => simp [row] at admitted
  | some r =>
    have acked : ∀ (t : State) (r' : Row), t.owner = some i → (t.sess i).row = some r' →
        r'.phase = .committed →
        ∃ u, Star (Step cfg) t u ∧ u.owner = none ∧ ∀ j, j ≠ i → u.barred j = t.barred j := by
      intro t r' heldT rowT committed
      have acks : Allowed cfg t (.ack i) := by simp [Allowed, conditions, Sess.sat, rowT, committed]
      exact ⟨_, one acks, by simp [apply, State.closeBook, heldT],
        fun j differs => by simp [apply, State.closeBook, differs]⟩
    have released : ∀ (t : State) (r' : Row), Inv cfg t → t.owner = some i →
        (t.sess i).row = some r' → r'.phase.abortSide = true →
        ∃ u, Star (Step cfg) t u ∧ u.owner = none ∧ ∀ j, j ≠ i → u.barred j = t.barred j := by
      intro t r' invT heldT rowT side
      have quiet : t.guard.pending.map (·.id) ≠ some (promoteOp i) := by
        cases pending : t.guard.pending with
        | none => simp
        | some p =>
          have differs := (abort_side_never_promoted invT rowT side).2.2 p pending
          simpa using differs
      have releases : Allowed cfg t (.release i) := by
        simp [Allowed, conditions, Sess.sat, rowT, side, quiet]
      exact ⟨_, one releases, by simp [apply, State.closeBook, heldT],
        fun j differs => by simp [apply, State.closeBook, differs]⟩
    have fromLive : r.phase = .admitted ∨ r.phase = .stagedVerified →
        ∃ t, Star (Step cfg) s t ∧ t.owner = none ∧ ∀ j, j ≠ i → t.barred j = s.barred j := by
      intro live
      have aborts := live_can_abort (cfg := cfg) row live
      obtain ⟨u, run, free, books⟩ :=
        released _ _ (inv.step valid ⟨_, aborts, rfl⟩) ((sql_frame row _).1.trans held)
          (sql_row row _) rfl
      exact ⟨u, .head ⟨_, aborts, rfl⟩ run, free,
        fun j differs => (books j differs).trans (by rw [(sql_frame row _).2])⟩
    cases phase : r.phase with
    | admitted => exact fromLive (.inl phase)
    | stagedVerified => exact fromLive (.inr phase)
    | committed => exact acked s r held row phase
    | abortPending => exact released s r inv held row (by simp [phase, Phase.abortSide])
    | abortUnknown => exact released s r inv held row (by simp [phase, Phase.abortSide])
    | aborted => exact absurd phase ((reserved_not_finished inv held).2.1 r row)
    | promoting =>
      obtain ⟨t, r', run, owner, barred, rowT, resolved⟩ :=
        promoting_can_resolve valid inv row phase
      have invT := inv.star valid run
      have heldT : t.owner = some i := owner.trans held
      obtain ⟨u, more, free, books⟩ : ∃ u, Star (Step cfg) t u ∧ u.owner = none ∧
          ∀ j, j ≠ i → u.barred j = t.barred j := by
        rcases resolved with committed | aborting
        · exact acked t r' heldT rowT committed
        · exact released t r' invT heldT rowT (by simp [aborting, Phase.abortSide])
      exact ⟨u, run.trans more, free, fun j differs => (books j differs).trans (by rw [barred])⟩

/-- The final key can always be freed and brought to rest: no reservation
and no pending intent. -/
theorem key_can_be_freed (valid : cfg.Valid) (inv : Inv cfg s) :
    CanReach (Step cfg) (fun t => t.owner = none ∧ t.guard.pending = none) s := by
  obtain ⟨t, run, free⟩ : ∃ t, Star (Step cfg) s t ∧ t.owner = none := by
    cases held : s.owner with
    | none => exact ⟨s, .refl s, held⟩
    | some i =>
      obtain ⟨t, run, free, _⟩ := holder_can_release valid inv held
      exact ⟨t, run, free⟩
  obtain ⟨u, more, idle, _, owner, _⟩ := guard_can_idle cfg t
  exact ⟨u, run.trans more, owner.trans free, idle⟩

/-- A later session can always obtain the key. Whatever state the key and
its current holder are in, an admitted session whose book is open and that
does not already hold the key can come to hold the reservation. -/
theorem later_session_can_reserve (valid : cfg.Valid) (inv : Inv cfg s) {j : Nat}
    (admitted : (s.sess j).row.isSome = true) («open» : s.barred j = false) :
    CanReach (Step cfg) (fun t => t.owner = some j) s := by
  by_cases mine : s.owner = some j
  · exact .now mine
  · obtain ⟨t, run, free, stillOpen⟩ :
        ∃ t, Star (Step cfg) s t ∧ t.owner = none ∧ t.barred j = false := by
      cases held : s.owner with
      | none => exact ⟨s, .refl s, held, «open»⟩
      | some i =>
        have differs : j ≠ i := fun h => mine (h ▸ held)
        obtain ⟨t, run, free, books⟩ := holder_can_release valid inv held
        exact ⟨t, run, free, (books j differs).trans «open»⟩
    obtain ⟨u, more, idle, sess, owner, barred⟩ := guard_can_idle cfg t
    have row : (u.sess j).row.isSome = true := by
      cases before : (s.sess j).row with
      | none => simp [before] at admitted
      | some r =>
        obtain ⟨r', after, _⟩ := row_reach (run.trans more) j before
        simp [after]
    have reserves : Allowed cfg u (.reserve j) := by
      simp [Allowed, conditions, row, barred, stillOpen, owner, free, idle]
    exact ⟨_, (run.trans more).tail ⟨_, reserves, rfl⟩, rfl⟩

end Hub.Upload
