import Hub.Upload.Invariant

/-!
# What the direct-upload protocol guarantees

The safety theorems of `Hub.Upload.Complete`, each a consequence of the
invariant of `Hub.Upload.Invariant`. They are stated for any state that
satisfies the invariant; `Inv.reach` says every reachable state does.

**A committed session's bytes are at the final key.** A committed row holds a
completion receipt naming an incarnation and an upload version of the final
key, and the key holds exactly the admitted digest and length as that upload
for as long as that incarnation is current (`committed_holds_admitted`,
`committed_object`). The receipt is the guard's receipt for this session's
own promotion and no other operation's (`commit_by_own_promotion`). The
bytes were established by reading the closed staging object
(`verified_bytes_only`); a client can put anything at all in an open staging
object and the theorems hold regardless, because no step reads what a client
says.

**Commit and abort exclude each other.** A terminal row never changes
(`terminal_row_fixed`). A session on the abort side has no completion
receipt, its promotion has no *stored* receipt and is not pending
(`abort_side_never_promoted`), and no request that can still take effect at
the final key is its promotion (`abort_side_cannot_land`). So the final key
never receives the bytes of a session the database aborted.

**Nothing is left behind.** An aborted session has released its quota and
its slot, its book at the guard is closed so it does not hold the key, and
its staging object is gone or recorded as a leak with no removal outstanding
(`aborted_leaves_nothing`). A committed session has committed its quota and
released its slot (`committed_accounting`). The session holding the
reservation is never aborted, never settled, and its journal exists
(`reserved_not_finished`). A deleted journal belonged to a terminal session
with a closed book, a disposed staging object, no pending staging effect,
and no promotion pending at the guard (`deleted_journal_resolved`). The
journal's settled marker agrees with the row, and the abort marker is found
only beside a row on the abort side (`journal_agrees`).

**No client capability reaches the final key.** A client's only step changes
the open staging object of its own session and nothing else
(`upload_touches_only_staging`), and is refused once staging is closed
(`closed_staging_refuses_upload`). The final object changes only when a
request sent by the guard lands (`final_changes_only_by_guard`), and a
landing request that is a session's promotion carries that session's admitted
bytes, for a row that is `promoting` and holds the reservation
(`landing_is_reserved_promotion`).

**A retry never promotes twice.** The guard of the final key moves only by
its own steps (`guard_step`, `guard_run`), so its guarantees carry over: each
promotion is dispatched at most once in any run (`promotion_dispatched_once`),
a promotion with a receipt cannot begin again (`answered_promotion_refused`),
a row transition replayed after it succeeded is refused
(`sql_replay_refused`), and retaining a journal marker again changes nothing
(`freezeJ_replay`, `retainAbortJ_replay`).

## Theorems

* `committed_holds_admitted`, `committed_object`: a committed session's admitted
  bytes are at the final key at the incarnation in its receipt.
* `commit_by_own_promotion`: a commit is accepted only with the guard's stored
  receipt for this session's promotion of the admitted bytes.
* `verified_bytes_only`: a row past verification has a verification receipt
  equal to the admitted bytes.
* `terminal_row_fixed`: a committed or aborted row never changes.
* `abort_side_never_promoted`, `abort_side_cannot_land`: an aborting or aborted
  session's promotion did not land and cannot.
* `aborted_leaves_nothing`, `committed_accounting`: what a terminal session has released.
* `reserved_not_finished`: the reservation's holder is not aborted, not settled,
  and has its journal.
* `deleted_journal_resolved`: a deleted journal held nothing unresolved.
* `journal_agrees`: the journal's markers agree with the row.
* `upload_touches_only_staging`, `closed_staging_refuses_upload`: a client
  changes only its open staging object.
* `final_changes_only_by_guard`, `landing_is_reserved_promotion`: only the guard
  changes the final object, and a promotion that lands is the holder's.
* `guard_step`, `guard_run`, `promotion_dispatched_once`,
  `answered_promotion_refused`: no promotion is sent twice.
* `sql_replay_refused`, `freezeJ_replay`, `retainAbortJ_replay`: replayed steps
  are refused or change nothing.
-/

namespace Hub.Upload

variable {cfg : Config} {s : State}

/-! ## A committed session's bytes -/

/-- A committed row holds a completion receipt, and the final key holds the
admitted bytes at the incarnation the receipt names. -/
theorem committed_holds_admitted (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (committed : r.phase = .committed) :
    ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      Holds s.guard incarnation upload r.declared := by
  have receipt := (Row.wf_committed ((inv.loc i).wf r row) committed).2.2
  cases fin : r.final with
  | none => simp [fin] at receipt
  | some pair =>
    obtain ⟨incarnation, upload⟩ := pair
    exact ⟨incarnation, upload, rfl, inv.finalHolds i r incarnation upload row fin⟩

/-- While the incarnation in a committed row's receipt is the current one
and no change waits to be recorded, the final key holds an object with the
receipt's upload version and exactly the admitted digest and length. -/
theorem committed_object (inv : Inv cfg s) {i : Nat} {r : Row} (row : (s.sess i).row = some r)
    {incarnation upload : Nat} (fin : r.final = some (incarnation, upload))
    (current : incarnation = s.guard.incarnation) (quiet : s.guard.landed = none) :
    ∃ o, s.guard.object = some o ∧ o.upload = upload ∧ o.digest = r.declared.digest ∧
      o.size = r.declared.size :=
  (inv.finalHolds i r incarnation upload row fin).2 current quiet

/-- A commit is accepted only with the guard's receipt for this session's
own promotion, a PUT of the admitted bytes, recorded as stored at the
incarnation and upload version the commit writes to the row. -/
theorem commit_by_own_promotion (inv : Inv cfg s) {i expected incarnation upload : Nat}
    (allowed : Allowed cfg s (.sql i (.commit expected incarnation upload))) :
    ∃ r rc, (s.sess i).row = some r ∧ s.guard.receipts (promoteOp i) = some rc ∧
      rc.kind = .put r.declared ∧ rc.result = .stored incarnation upload := by
  simp only [Allowed] at allowed
  cases held : (s.sess i).row with
  | none => simp [held] at allowed
  | some r =>
    simp only [held, evidence, decide_eq_true_eq, Option.map_eq_some_iff] at allowed
    obtain ⟨_, rc, receipt, result⟩ := allowed
    obtain ⟨r', row, kind, _⟩ := inv.receiptPromote i rc receipt
    rw [held] at row
    cases row
    exact ⟨r, rc, rfl, receipt, kind, result⟩

/-- A row past verification has a verification receipt, read from the closed
staging object, equal to the admitted digest and length. -/
theorem verified_bytes_only (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (past : r.phase.pastVerify = true) :
    (s.sess i).verified = some r.declared :=
  (inv.loc i).verifiedPhase r row past

/-! ## Commit and abort exclude each other -/

/-- A committed or aborted row never changes, whatever anyone does. -/
theorem terminal_row_fixed {t : State} (run : Star (Step cfg) s t) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (terminal : r.phase.terminal = true) :
    (t.sess i).row = some r := by
  obtain ⟨r', row', reach⟩ := row_reach run i row
  rw [row', reach.terminal_fixed terminal]

/-- A session on the abort side has no completion receipt, its promotion has
no stored receipt at the guard, and its promotion is not pending there. -/
theorem abort_side_never_promoted (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (side : r.phase.abortSide = true) :
    r.final = none ∧
      (∀ rc incarnation upload, s.guard.receipts (promoteOp i) = some rc →
        rc.result ≠ .stored incarnation upload) ∧
      (∀ p, s.guard.pending = some p → p.id ≠ promoteOp i) := by
  have wf := (inv.loc i).wf r row
  refine ⟨?_, ?_, ?_⟩
  · cases phase : r.phase <;> simp [phase, Phase.abortSide] at side
    · exact (Row.wf_live wf (by simp [phase, Phase.terminal])).2.2
    · exact (Row.wf_live wf (by simp [phase, Phase.terminal])).2.2
    · exact (Row.wf_aborted wf phase).2.2
  · intro rc incarnation upload receipt stored
    obtain ⟨r', row', _, landed⟩ := inv.receiptPromote i rc receipt
    rw [row] at row'
    cases row'
    rcases (landed incarnation upload stored).1 with phase | phase <;>
      simp [phase, Phase.abortSide] at side
  · intro p pending mine
    obtain ⟨r', row', phase, _⟩ := inv.pendingPromote i p pending mine
    rw [row] at row'
    cases row'
    simp [phase, Phase.abortSide] at side

/-- No request that can still take effect at the final key is the promotion
of a session on the abort side. -/
theorem abort_side_cannot_land (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (side : r.phase.abortSide = true) {attempt : Nat}
    (lands : Effect.Allowed cfg.guard s.guard (.land attempt)) :
    ∃ p, s.guard.pending = some p ∧ p.attempt = attempt ∧ p.id ≠ promoteOp i := by
  obtain ⟨f, flying, alive⟩ := lands
  obtain ⟨p, pending, mine, _⟩ := inv.guardInv.liveFlight attempt f flying alive
  exact ⟨p, pending, mine, (abort_side_never_promoted inv row side).2.2 p pending⟩

/-! ## Nothing is left behind -/

/-- An aborted session has released its quota and its slot, does not hold
the final key and never will again, and its staging object is gone or
recorded as a leak with no removal outstanding. -/
theorem aborted_leaves_nothing (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (aborted : r.phase = .aborted) :
    r.quota = .released ∧ r.slot = false ∧ s.barred i = true ∧ s.owner ≠ some i ∧
      (s.sess i).clean ≠ .pending ∧
      ((s.sess i).stage = .removed ∨ (s.sess i).leak.isSome = true) := by
  have wf := Row.wf_aborted ((inv.loc i).wf r row) aborted
  have closed := inv.abortedBarred i r row aborted
  have disposed := (inv.loc i).abortedDisposed (by simp [Sess.sat, row, aborted])
  have accounted := (inv.loc i).disposed_accounted disposed
  refine ⟨wf.1, wf.2.1, closed, fun held => ?_, accounted.1, accounted.2⟩
  rw [inv.ownerOpen i held] at closed
  cases closed

/-- A committed session has committed its quota and released its slot. -/
theorem committed_accounting (inv : Inv cfg s) {i : Nat} {r : Row}
    (row : (s.sess i).row = some r) (committed : r.phase = .committed) :
    r.quota = .committed ∧ r.slot = false :=
  let wf := Row.wf_committed ((inv.loc i).wf r row) committed
  ⟨wf.1, wf.2.1⟩

/-- The session that holds the reservation is not aborted, its journal is
not settled, and its journal exists. -/
theorem reserved_not_finished (inv : Inv cfg s) {i : Nat} (held : s.owner = some i) :
    s.barred i = false ∧ (∀ r, (s.sess i).row = some r → r.phase ≠ .aborted) ∧
      (s.sess i).settledJ = none ∧ (s.sess i).deletedJ = false := by
  have «open» := inv.ownerOpen i held
  have unsettled : (s.sess i).settledJ = none := by
    cases marker : (s.sess i).settledJ with
    | none => rfl
    | some o =>
      have closed := inv.settledBarred i (by simp [marker])
      rw [«open»] at closed
      cases closed
  refine ⟨«open», fun r row aborted => ?_, unsettled, ?_⟩
  · have closed := inv.abortedBarred i r row aborted
    rw [«open»] at closed
    cases closed
  · cases deleted : (s.sess i).deletedJ with
    | false => rfl
    | true =>
      have settled := ((inv.loc i).deletedOk deleted).1
      simp [unsettled] at settled

/-- A deleted journal held nothing unresolved: its session is terminal, the
guard has closed its book and it does not hold the key, its staging object
is gone or recorded as a leak, no staging effect is pending, and no promotion
of the session is pending at the guard. -/
theorem deleted_journal_resolved (inv : Inv cfg s) {i : Nat}
    (deleted : (s.sess i).deletedJ = true) :
    ∃ r, (s.sess i).row = some r ∧ r.phase.terminal = true ∧ s.barred i = true ∧
      s.owner ≠ some i ∧ (s.sess i).close ≠ .pending ∧ (s.sess i).clean ≠ .pending ∧
      ((s.sess i).stage = .removed ∨ (s.sess i).leak.isSome = true) ∧
      (∀ p, s.guard.pending = some p → p.id ≠ promoteOp i) := by
  obtain ⟨settled, quiet⟩ := (inv.loc i).deletedOk deleted
  cases marker : (s.sess i).settledJ with
  | none => simp [marker] at settled
  | some o =>
    obtain ⟨terminal, disposed, _⟩ := (inv.loc i).settledOk o marker
    obtain ⟨r, row, terminal⟩ := (Sess.sat_iff _ _).mp terminal
    have closed := inv.settledBarred i settled
    have accounted := (inv.loc i).disposed_accounted disposed
    refine ⟨r, row, terminal, closed, fun held => ?_, quiet, accounted.1, accounted.2,
      fun p pending mine => ?_⟩
    · rw [inv.ownerOpen i held] at closed
      cases closed
    · obtain ⟨r', row', phase, _⟩ := inv.pendingPromote i p pending mine
      rw [row] at row'
      cases row'
      simp [phase, Phase.terminal] at terminal

/-- The journal agrees with the row. An abort marker is found only beside a
row on the abort side. The settled marker says *committed* only beside a
committed row, which has no abort marker, and *aborted* only beside an
aborted row. The journal therefore never records both outcomes. -/
theorem journal_agrees (inv : Inv cfg s) (i : Nat) :
    ((s.sess i).abortJ = true → ∃ r, (s.sess i).row = some r ∧ r.phase.abortSide = true) ∧
      ((s.sess i).settledJ = some true →
        (∃ r, (s.sess i).row = some r ∧ r.phase = .committed) ∧ (s.sess i).abortJ = false) ∧
      ((s.sess i).settledJ = some false → ∃ r, (s.sess i).row = some r ∧ r.phase = .aborted) := by
  have loc := inv.loc i
  refine ⟨fun marker => (Sess.sat_iff _ _).mp (loc.abortJOk marker), fun marker => ?_,
    fun marker => ?_⟩
  · obtain ⟨_, _, says⟩ := loc.settledOk true marker
    obtain ⟨r, row, committed⟩ := (Sess.sat_iff _ _).mp says.symm
    simp only [decide_eq_true_eq] at committed
    refine ⟨⟨r, row, committed⟩, ?_⟩
    cases abort : (s.sess i).abortJ with
    | false => rfl
    | true =>
      obtain ⟨r', row', side⟩ := (Sess.sat_iff _ _).mp (loc.abortJOk abort)
      rw [row] at row'
      cases row'
      simp [committed, Phase.abortSide] at side
  · obtain ⟨terminal, _, says⟩ := loc.settledOk false marker
    obtain ⟨r, row, terminal⟩ := (Sess.sat_iff _ _).mp terminal
    refine ⟨r, row, ?_⟩
    have notCommitted : r.phase ≠ .committed := by
      intro committed
      simp [Sess.sat, row, committed] at says
    cases phase : r.phase <;> simp_all [Phase.terminal]

/-! ## No client capability reaches the final key -/

/-- A client's upload changes the staging object of its own session and
nothing else: not the final key or its guard, not the reservation, not any
row, not any other session, and not its own journal. -/
theorem upload_touches_only_staging (cfg : Config) (s : State) (i : SessId) (content : Hub.Store.Body) :
    (apply cfg s (.upload i content)).guard = s.guard ∧
      (apply cfg s (.upload i content)).owner = s.owner ∧
      (apply cfg s (.upload i content)).barred = s.barred ∧
      (∀ j, j ≠ i → (apply cfg s (.upload i content)).sess j = s.sess j) ∧
      (apply cfg s (.upload i content)).sess i = { s.sess i with stage := .open content } :=
  ⟨rfl, rfl, rfl, fun _ differs => s.put_other _ differs, s.put_same i _⟩

/-- Once the staging upload is closed or removed, a client's capability has
no effect. -/
theorem closed_staging_refuses_upload {i : SessId} {content : Hub.Store.Body}
    (closed : (s.sess i).stage.isOpen = false) : ¬Allowed cfg s (.upload i content) := by
  intro allowed
  simp [Allowed, conditions, closed] at allowed

/-- The final object changes only when a request sent by the guard takes
effect. No other step of any actor changes it. -/
theorem final_changes_only_by_guard {t : State} (h : Step cfg s t)
    (changed : t.guard.object ≠ s.guard.object) :
    ∃ attempt, Effect.Allowed cfg.guard s.guard (.land attempt) ∧
      t = apply cfg s (.guard (.land attempt)) := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | guard e =>
    by_cases isLand : ∃ attempt, e = .land attempt
    · obtain ⟨attempt, rfl⟩ := isLand
      exact ⟨attempt, allowed.2, rfl⟩
    · exact absurd (object_kept (fun attempt h => isLand ⟨attempt, h⟩) allowed.2) changed
  | sql i op =>
    simp only [apply] at changed
    cases held : (s.sess i).row <;> simp [held, State.put] at changed
  | _ => exact absurd rfl changed

/-- A request that can still take effect at the final key belongs to the
guard's pending intent. If that intent is a session's promotion, the session
is `promoting`, holds the reservation, and the request carries exactly its
admitted bytes. -/
theorem landing_is_reserved_promotion (inv : Inv cfg s) {attempt : Nat}
    (lands : Effect.Allowed cfg.guard s.guard (.land attempt)) :
    ∃ p, s.guard.pending = some p ∧ p.attempt = attempt ∧
      ∀ i : Nat, p.id = promoteOp i →
        ∃ r, (s.sess i).row = some r ∧ r.phase = .promoting ∧ s.owner = some i ∧
          p.kind = .put r.declared := by
  obtain ⟨f, flying, alive⟩ := lands
  obtain ⟨p, pending, mine, _⟩ := inv.guardInv.liveFlight attempt f flying alive
  refine ⟨p, pending, mine, fun i promotion => ?_⟩
  obtain ⟨r, row, latched, bytes⟩ := inv.pendingPromote i p pending promotion
  exact ⟨r, row, latched, inv.promotingOwns i r row latched, bytes⟩

/-! ## A retry never promotes twice -/

/-- A step of the protocol leaves the final key's guard as it was, or moves
it by one of the guard's own steps, never by a database restore. -/
theorem guard_step {t : State} (h : Step cfg s t) :
    t.guard = s.guard ∨ Effect.StepKept cfg.guard s.guard t.guard := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | guard e =>
    refine .inr ⟨e, ?_, allowed.2, rfl⟩
    cases e <;> first | rfl | simp [Allowed, guardSide] at allowed
  | sql i op =>
    simp only [apply]
    cases (s.sess i).row <;> exact .inl rfl
  | _ => exact .inl rfl

/-- Along a run of the protocol, the guard takes a run of its own protocol.
Every theorem of `Hub.Effect` therefore applies to the final key. -/
theorem guard_run {t : State} (run : Star (Step cfg) s t) :
    Star (Effect.StepKept cfg.guard) s.guard t.guard := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih =>
    rcases guard_step h with same | moved
    · rw [same]
      exact ih
    · exact .tail ih moved

/-- Each session's promotion is dispatched to the provider at most once in
any run, however often Complete is retried and wherever a broker crashed. -/
theorem promotion_dispatched_once (run : Star (Step cfg) .init s) (i : Nat) :
    s.guard.runs (promoteOp i) ≤ 1 :=
  Effect.dispatched_once (guard_run run) (promoteOp i)

/-- A promotion that has a receipt cannot begin again; a retry is answered
from the receipt. -/
theorem answered_promotion_refused {i : Nat} {rc : Effect.Receipt}
    (receipt : s.guard.receipts (promoteOp i) = some rc) (kind : Effect.Kind) :
    ¬Allowed cfg s (.guard (.begin (promoteOp i) kind)) :=
  fun allowed => (Effect.receipt_answers_retry receipt).1 kind allowed.2

/-- A row transition that succeeded is refused when replayed: the replay
names the version the first one consumed. -/
theorem sql_replay_refused {i : SessId} {op : Op} (allowed : Allowed cfg s (.sql i op)) :
    ¬Allowed cfg (apply cfg s (.sql i op)) (.sql i op) := by
  simp only [Allowed] at allowed
  cases held : (s.sess i).row with
  | none => simp [held] at allowed
  | some r =>
    simp only [held] at allowed
    intro again
    simp only [Allowed, apply, held, State.put_same] at again
    exact one_winner allowed.1 rfl again.1

/-- Retaining the frozen marker a second time changes nothing. -/
theorem freezeJ_replay (cfg : Config) (s : State) (i : SessId) :
    apply cfg (apply cfg s (.freezeJ i)) (.freezeJ i) = apply cfg s (.freezeJ i) := by
  simp only [apply, State.put, ite_true, State.mk.injEq, and_true]
  funext j
  split <;> rfl

/-- Retaining the abort marker a second time changes nothing. -/
theorem retainAbortJ_replay (cfg : Config) (s : State) (i : SessId) :
    apply cfg (apply cfg s (.retainAbortJ i)) (.retainAbortJ i) =
      apply cfg s (.retainAbortJ i) := by
  simp only [apply, State.put, ite_true, State.mk.injEq, and_true]
  funext j
  split <;> rfl

end Hub.Upload
