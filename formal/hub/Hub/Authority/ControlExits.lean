import Hub.Authority.ControlInvariant

/-!
# The control operation always completes

`Hub.Authority.ControlInvariant` says what can never happen across the
database, the ledger, and the issuer. This module says what can always still
happen: no crash, lost reply, restore, or prune leaves the three stores in a
state from which they cannot be brought back together. The theorems are of
the form `CanReach`: some continuation of the protocol reaches the goal. They
promise no schedule, only that the way is never shut.

**The ledger and the issuer cannot stay diverged**
(`agreement_reachable`). The order of the operation allows one divergence:
the ledger has recorded a generation the issuer has not applied. From every
reachable state the issuer can catch up:

* if the ledger's head is a denial, the issuer applies it at once, as a
  denial that jumps from its own head to the ledger's (`denial_applies`). No
  intermediate receipt is needed, which is why the ledger may prune them;
* if the ledger's head is an admission the issuer cannot yet take (it is not
  blocked, or it is more than one generation behind), a blocking decision is
  published first, and the issuer applies that. An admission then follows the
  ordinary way, after the cutoff (`admission_completes`).

**All three stores settle** (`settlement_reachable`). Once the ledger and
the issuer agree, the database either holds the same head and acknowledges
it, or adopts it and then acknowledges it. Both use a fresh watermark.

**A whole operation runs to the end.** From a settled state,
`denial_completes` carries any blocking or retiring decision through the
database, the ledger, the issuer, and the acknowledgement; and
`admission_completes` does the same for an admission from `blocked`, waiting
for the cutoff, and ends with admission usable.

**Everything superseded can be reclaimed** (`reclaim_reachable`). From every
reachable state a run reaches a settled state in which the ledger holds one
receipt and the database one revision: every older record was prunable.

**Counterexamples.** `issuer_first_forks`: with the order switched off, the
issuer admits and signs a lease under a decision the ledger then records
differently; the journal names a mark the ledger never recorded, and no
message repairs it. `stale_adopt_discards_decision`: without fresh
watermarks, an old watermark delivered late replaces a reviewed, recorded,
acknowledged decision in the database. In both, the specified rule refuses
the step (`ordered_refuses_issuer_first`,
`fresh_watermark_refuses_stale_adopt`).

## Theorems

* `issuer_step_lift`: a step of the issuer that applies only recorded decisions
  is a step of the composite.
* `gap_accepted`: a journal that is behind accepts a denial that jumps to a later mark.
* `denial_applies`: when the ledger's head is a denial ahead of the issuer, the issuer can apply it.
* `admission_applies`: a blocked issuer can apply a recorded admission that is its exact successor.
* `agreement_reachable`: from every reachable state the ledger and the issuer
  can be brought to agreement.
* `read_watermark`: a reconciler can always obtain a fresh watermark.
* `acknowledge_reach`, `adopt_reach`: a fresh watermark can be acknowledged, or
  adopted, when the database's guard allows.
* `settle_from_agreed`, `settlement_reachable`: from every reachable state all
  three stores can settle on one acknowledged mark.
* `denial_completes`: from a settled state a denial can be carried through all three stores.
* `admission_completes`: from a settled, blocked state an admission can be
  carried through all three stores and ends usable.
* `reclaim_reachable`: from every reachable state every superseded receipt and
  revision can be pruned.
* `issuer_first_forks`, `ordered_refuses_issuer_first`: the counterexample to an
  issuer that writes first, and the rule refusing it.
* `stale_adopt_discards_decision`, `fresh_watermark_refuses_stale_adopt`: the
  counterexample to a stale watermark, and the rule refusing it.
* `command_runs`: waiting and then applying a recorded command the journal
  accepts is a run of the composite.
* `ledger_retired_of_head`: whether a ledger is retired is its head's standing.
* `decided_and_recorded`: after the database decides and the ledger records, the
  state is reachable and its ledger head is the decision.
-/

namespace Hub.Authority.Control

open Hub.Authority.Issuer
open Hub.Authority.Reconcile (watermarks)

/-! ## Goals -/

/-- The ledger and the issuer agree: the ledger's head is the journal's mark. -/
def Agreed (s : State) : Prop :=
  s.ledger.head = some s.issuer.journal.mark

/-- All three stores have settled: one mark is the database's head, the
ledger's head, the acknowledgement, and the issuer's journal. -/
def Settled (s : State) : Prop :=
  ∃ m, s.sql.head = some m ∧ s.ledger.head = some m ∧ s.sql.acked = some m ∧
    s.issuer.journal.mark = m

/-! ## The issuer catches up -/

/-- A step of the issuer, its leases, the guards, or time that applies only
decisions the ledger recorded is a step of the composite. -/
theorem issuer_step_lift {tm : Timing} {s : State} {e : Revocation.Event}
    (allowed : Revocation.Allowed tm .strict s.issuer e)
    (recorded : controlRecorded s.recorded e = true) :
    Step tm .strict s { s with issuer := Revocation.apply tm s.issuer e } :=
  ⟨.issuer e, ⟨allowed, fun _ => recorded⟩, rfl⟩

/-- The denial that carries a journal from its head to a later mark. -/
def gapTo (j : Journal) (m : Mark) : Publication :=
  { generation := m.generation, decision := m.decision, expectedGeneration := m.generation - 1,
    expectedDecision := some j.decision, validUntil := 0, claims := [] }

/-- A journal that is installed, not retired, and behind a denied mark
accepts the denial that jumps to it, at any admissible reading. -/
theorem gap_accepted {tm : Timing} {j : Journal} (installed : 0 < j.generation)
    (open_ : j.standing ≠ .retired) {m : Mark} (denial : m.decision.standing ≠ .admitted)
    (behind : j.generation < m.generation) {r : Reading}
    (clock : r.admissible tm j.clockFloor = true) :
    prepareDeniedGap tm j (gapTo j m) (some j.mark) r = .ok ⟨j, j.advance (gapTo j m) r⟩ := by
  refine prepareDeniedGap_ok_iff.mpr ⟨⟨?_, denial, open_, rfl, behind, fun _ => rfl, clock⟩, rfl⟩
  have later : m.generation - 1 ≠ 0 := by omega
  simp only [Publication.wellFormed, gapTo, Bool.and_eq_true]
  exact ⟨decide_eq_true (by omega), by simp [later]⟩

/-- The state after the issuer waits for its clock floor and applies a
command at an exact reading. -/
def afterCommand (tm : Timing) (s : State) (wait : Nat) (c : Reading → Command) : State :=
  let waited : Revocation.State := { s.issuer with instant := s.issuer.instant + wait }
  { s with issuer := Revocation.apply tm waited (.command (c (Reading.exact waited.instant))) }

/-- Waiting and then applying a command the journal accepts, for a decision
the ledger recorded, is a run of the composite that moves the journal to the
command's next journal and leaves the database and the ledger alone. -/
theorem command_runs {tm : Timing} {s : State} {wait : Nat} {c : Reading → Command}
    {next : Journal}
    (qualified : (Revocation.readingOf (c (Reading.exact (s.issuer.instant + wait)))).Qualified
      (s.issuer.instant + wait))
    (ran : s.issuer.journal.run tm (c (Reading.exact (s.issuer.instant + wait))) =
      .ok ⟨⟨s.issuer.journal, next⟩, none⟩)
    (recorded : controlRecorded s.recorded
      (.command (c (Reading.exact (s.issuer.instant + wait)))) = true) :
    ∃ t, Star (Step tm .strict) s t ∧ t.issuer.journal = next ∧ t.ledger = s.ledger ∧
      t.sql = s.sql ∧ t.recorded = s.recorded ∧ t.issuer.instant = s.issuer.instant + wait := by
  let waited : State := { s with issuer := { s.issuer with instant := s.issuer.instant + wait } }
  have elapsed : Step tm .strict s waited :=
    issuer_step_lift (e := .elapse wait) trivial rfl
  have moved : Step tm .strict waited (afterCommand tm s wait c) :=
    issuer_step_lift (s := waited) (e := .command (c (Reading.exact (s.issuer.instant + wait))))
      ⟨qualified, by
        show (s.issuer.journal.run tm _).isOk = true
        simp [ran, Except.isOk, Except.toBool]⟩ recorded
  refine ⟨afterCommand tm s wait c, .tail (.single elapsed) moved, ?_, rfl, rfl, rfl, ?_⟩
  · show (Revocation.apply tm waited.issuer _).journal = next
    simp only [Revocation.apply]
    have ran' : waited.issuer.journal.run tm (c (Reading.exact (s.issuer.instant + wait))) =
        .ok ⟨⟨s.issuer.journal, next⟩, none⟩ := ran
    simp only [ran', waited]
  · show (Revocation.apply tm waited.issuer _).instant = s.issuer.instant + wait
    simp only [Revocation.apply]
    have ran' : waited.issuer.journal.run tm (c (Reading.exact (s.issuer.instant + wait))) =
        .ok ⟨⟨s.issuer.journal, next⟩, none⟩ := ran
    simp only [ran', waited]

/-- When the ledger has recorded a denial ahead of the issuer, the issuer can
apply it: it waits for nothing but its own clock floor. The database and the
ledger are untouched. -/
theorem denial_applies {tm : Timing} {s : State} (installed : 0 < s.issuer.journal.generation)
    (open_ : s.issuer.journal.standing ≠ .retired) {m : Mark} (recorded : m ∈ s.recorded)
    (denial : m.decision.standing ≠ .admitted) (behind : s.issuer.journal.generation < m.generation) :
    ∃ t, Star (Step tm .strict) s t ∧ t.issuer.journal.mark = m ∧ t.ledger = s.ledger ∧
      t.sql = s.sql ∧ t.recorded = s.recorded := by
  let j := s.issuer.journal
  let r := Reading.exact (s.issuer.instant + j.clockFloor)
  have clock : r.admissible tm j.clockFloor = true :=
    Reading.exact_admissible tm (Nat.le_add_left _ _)
  have prepared := gap_accepted (tm := tm) installed open_ denial behind clock
  have ran : j.run tm (.denyGap (gapTo j m) (some j.mark) r) =
      .ok ⟨⟨j, j.advance (gapTo j m) r⟩, none⟩ := by
    show (prepareDeniedGap tm s.issuer.journal (gapTo s.issuer.journal m)
      (some s.issuer.journal.mark) r).map _ = _
    rw [prepared]
    rfl
  obtain ⟨t, run, journal, ledger, sql, kept, _⟩ :=
    command_runs (tm := tm) (s := s) (wait := j.clockFloor)
      (c := fun r => .denyGap (gapTo j m) (some j.mark) r) (Reading.exact_qualified _) ran
      (by simpa [controlRecorded, controlMark, gapTo, Publication.mark] using recorded)
  exact ⟨t, run, by rw [journal]; rfl, ledger, sql, kept⟩

/-- A blocked issuer can apply a recorded admission that is the exact
successor of its head: it waits for the cutoff and its clock floor, and
admits with evidence that has not expired. -/
theorem admission_applies {tm : Timing} {s : State} (installed : 0 < s.issuer.journal.generation)
    (blocked : s.issuer.journal.standing = .blocked) {digest : Nat}
    (recorded : (⟨s.issuer.journal.generation + 1, ⟨.admitted, digest⟩⟩ : Mark) ∈ s.recorded) :
    ∃ t, Star (Step tm .strict) s t ∧
      t.issuer.journal.mark = ⟨s.issuer.journal.generation + 1, ⟨.admitted, digest⟩⟩ ∧
      t.ledger = s.ledger ∧ t.sql = s.sql ∧ t.recorded = s.recorded := by
  let j := s.issuer.journal
  let wait := cutoff tm j + j.clockFloor
  let r := Reading.exact (s.issuer.instant + wait)
  have clock : r.admissible tm j.clockFloor = true :=
    Reading.exact_admissible tm (by show j.clockFloor ≤ s.issuer.instant + wait; omega)
  have reached : cutoff tm j ≤ r.earliest := by
    show cutoff tm j ≤ s.issuer.instant + wait - 0
    omega
  have live : r.latest < s.issuer.instant + wait + 1 := by
    show s.issuer.instant + wait + 0 < s.issuer.instant + wait + 1
    omega
  have prepared := can_readmit (tm := tm) installed blocked clock reached digest live
  have ran : j.run tm (.publish (j.successor ⟨.admitted, digest⟩ (s.issuer.instant + wait + 1)) r) =
      .ok ⟨⟨j, j.advance (j.successor ⟨.admitted, digest⟩ (s.issuer.instant + wait + 1)) r⟩,
        none⟩ := by
    show (preparePublication tm s.issuer.journal _ r).map _ = _
    rw [prepared]
    rfl
  obtain ⟨t, run, journal, ledger, sql, kept, _⟩ :=
    command_runs (tm := tm) (s := s) (wait := wait)
      (c := fun r => .publish (j.successor ⟨.admitted, digest⟩ (s.issuer.instant + wait + 1)) r)
      (Reading.exact_qualified _) ran
      (by simpa [controlRecorded, controlMark, Journal.successor, Publication.mark] using recorded)
  exact ⟨t, run, by rw [journal]; rfl, ledger, sql, kept⟩

/-- Whether a ledger is retired is its head's standing. -/
theorem ledger_retired_of_head {ledger : Ledger.State} {m : Mark} (head : ledger.head = some m) :
    ledger.retired = decide (m.decision.standing = .retired) := by
  obtain ⟨receipts, reserved⟩ := ledger
  cases receipts with
  | nil => cases head
  | cons first rest =>
    simp only [Ledger.State.head, List.head?_cons, Option.map_some, Option.some.injEq] at head
    simp [Ledger.State.retired, head]

/-- The ledger and the issuer cannot stay diverged. From every reachable
state, whatever crashed and whatever was pruned, some run brings the issuer's
journal to the ledger's head. -/
theorem agreement_reachable {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s) :
    CanReach (Step tm .strict) Agreed s := by
  have inv := Inv.reach run
  have installed := (Revocation.Inv.reach (issuer_run run)).installed
  obtain ⟨held, member, same⟩ := List.mem_map.mp (journal_recorded inv)
  cases shape : s.ledger.receipts with
  | nil => rw [shape] at member; cases member
  | cons first rest =>
    have head : s.ledger.head = some first.mark := by simp [Ledger.State.head, shape]
    rcases issuer_behind_or_agreed inv head with agreed | behind
    · exact .now (by rw [Agreed, head, agreed])
    · have open_ : s.issuer.journal.standing ≠ .retired := by
        intro retired
        have top := inv.retiredHead held member (by rw [same]; exact retired)
        rw [shape] at top
        simp only [List.head?_cons, Option.some.injEq] at top
        rw [top, same] at behind
        exact Nat.lt_irrefl _ behind
      by_cases denial : first.mark.decision.standing = .admitted
      · have ledgerOpen : s.ledger.retired = false := by
          rw [ledger_retired_of_head head]
          simp [denial]
        have ⟨verdict, top⟩ := Ledger.can_succeed inv.ledger ledgerOpen ⟨.blocked, 0⟩
        let blocked := recordLedger s (.publish (s.ledger.successor ⟨.blocked, 0⟩))
        have published : Step tm .strict s blocked := ⟨.publish _, trivial, rfl⟩
        have inv' : Inv blocked := inv.step published
        have recorded : (⟨s.ledger.generation + 1, ⟨.blocked, 0⟩⟩ : Mark) ∈ blocked.recorded :=
          inv'.live _ (Reconcile.head_mem_watermarks top)
        have within := issuer_never_ahead inv
        obtain ⟨t, moved, journal, ledger, _⟩ :=
          denial_applies (tm := tm) (s := blocked) installed open_ recorded (by simp)
            (by show s.issuer.journal.generation < s.ledger.generation + 1; omega)
        refine ⟨t, .head published moved, ?_⟩
        rw [Agreed, ledger, journal]
        exact top
      · obtain ⟨t, moved, journal, ledger, _⟩ :=
          denial_applies (tm := tm) installed open_
            (inv.live _ (Reconcile.head_mem_watermarks head)) denial behind
        exact ⟨t, moved, by rw [Agreed, ledger, journal]; exact head⟩

/-! ## The database settles -/

/-- A reconciler can always obtain a fresh watermark: it opens a read with
its next nonce and the ledger answers with its head. -/
theorem read_watermark {tm : Timing} {rules : Rules} (s : State) {m : Mark}
    (head : s.ledger.head = some m) :
    Star (Step tm rules) s
      { s with nonces := s.nonces + 1, probes := ⟨s.nonces, s.ledger.generation⟩ :: s.probes,
               answers := ⟨s.nonces, m⟩ :: s.answers } := by
  refine .tail (.single ⟨.probe, trivial, rfl⟩) ⟨.answer s.nonces, ⟨Nat.lt_succ_self _, m, head⟩, ?_⟩
  simp only [apply, head]

/-- When the database's head is the ledger's head and the issuer has reached
it, a fresh watermark can be acknowledged. The ledger and the issuer are
untouched. -/
theorem acknowledge_reach {tm : Timing} {s : State} {m : Mark} (sqlHead : s.sql.head = some m)
    (ledgerHead : s.ledger.head = some m)
    (applied : m.generation ≤ s.issuer.journal.generation) :
    ∃ t, Star (Step tm .strict) s t ∧ t.sql = ⟨s.sql.revisions, some m⟩ ∧ t.ledger = s.ledger ∧
      t.issuer = s.issuer ∧ t.recorded = s.recorded := by
  let read : State :=
    { s with nonces := s.nonces + 1, probes := ⟨s.nonces, s.ledger.generation⟩ :: s.probes,
             answers := ⟨s.nonces, m⟩ :: s.answers }
  have written : Step tm .strict read (apply tm read (.acknowledge s.nonces m)) :=
    ⟨.acknowledge s.nonces m, ⟨by simp [witnessed, Rules.strict, read], sqlHead, fun _ => applied⟩,
      rfl⟩
  exact ⟨_, .tail (read_watermark s ledgerHead) written, rfl, rfl, rfl, rfl⟩

/-- When the database's head is not the ledger's head, a fresh watermark can
be adopted. The ledger and the issuer are untouched. -/
theorem adopt_reach {tm : Timing} {s : State} {m : Mark} (ledgerHead : s.ledger.head = some m)
    (differs : s.sql.head ≠ some m) (positive : 0 < m.generation) :
    ∃ t, Star (Step tm .strict) s t ∧ t.sql = Admission.apply s.sql (.adopt m) ∧
      t.ledger = s.ledger ∧ t.issuer = s.issuer ∧ t.recorded = s.recorded := by
  let read : State :=
    { s with nonces := s.nonces + 1, probes := ⟨s.nonces, s.ledger.generation⟩ :: s.probes,
             answers := ⟨s.nonces, m⟩ :: s.answers }
  have written : Step tm .strict read (apply tm read (.adopt s.nonces m)) :=
    ⟨.adopt s.nonces m, ⟨by simp [witnessed, Rules.strict, read], differs, positive⟩, rfl⟩
  exact ⟨_, .tail (read_watermark s ledgerHead) written, rfl, rfl, rfl, rfl⟩

/-- Once the ledger and the issuer agree, the database can settle on their
mark: it acknowledges it if it already holds it, and adopts it first if it
does not. -/
theorem settle_from_agreed {tm : Timing} {s : State} (inv : Inv s) (agreed : Agreed s) :
    CanReach (Step tm .strict) Settled s := by
  let m := s.issuer.journal.mark
  have positive : 0 < m.generation := by
    obtain ⟨r, member, same⟩ := List.mem_map.mp (journal_recorded inv)
    have := inv.ledger.positive r member
    show 0 < s.issuer.journal.mark.generation
    rw [← same]
    exact this
  by_cases same : s.sql.head = some m
  · obtain ⟨t, run, sql, ledger, issuer, _⟩ :=
      acknowledge_reach (tm := tm) same agreed (Nat.le_refl _)
    refine ⟨t, run, m, ?_, ?_, ?_, ?_⟩
    · rw [sql]; exact same
    · rw [ledger]; exact agreed
    · rw [sql]
    · rw [issuer]
  · obtain ⟨a, adopted, sqlA, ledgerA, issuerA, _⟩ := adopt_reach (tm := tm) agreed same positive
    have headA : a.sql.head = some m := by rw [sqlA]; rfl
    obtain ⟨t, run, sql, ledger, issuer, _⟩ :=
      acknowledge_reach (tm := tm) (s := a) headA (by rw [ledgerA]; exact agreed)
        (by rw [issuerA]; exact Nat.le_refl _)
    refine ⟨t, adopted.trans run, m, ?_, ?_, ?_, ?_⟩
    · rw [sql]; exact headA
    · rw [ledger, ledgerA]; exact agreed
    · rw [sql]
    · rw [issuer, issuerA]

/-- Reconciliation of all three stores can always complete. From every
reachable state some run reaches a state in which one mark is the database's
head, the ledger's head, the acknowledgement, and the issuer's journal. -/
theorem settlement_reachable {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s) :
    CanReach (Step tm .strict) Settled s := by
  obtain ⟨t, toAgreed, agreed⟩ := agreement_reachable run
  exact .extend toAgreed (settle_from_agreed (Inv.reach (run.trans toAgreed)) agreed)

/-! ## A whole operation -/

/-- The state after the database decides and the ledger records the
decision, from a settled state. -/
theorem decided_and_recorded {tm : Timing} {s : State} (inv : Inv s) {m : Mark}
    (sqlHead : s.sql.head = some m) (ledgerHead : s.ledger.head = some m)
    (open_ : m.decision.standing ≠ .retired) (decision : Decision) :
    ∃ t, Star (Step tm .strict) s t ∧ Inv t ∧
      t.sql.head = some ⟨m.generation + 1, decision⟩ ∧
      t.ledger.head = some ⟨m.generation + 1, decision⟩ ∧ t.issuer = s.issuer := by
  have generation := Reconcile.ledger_head_generation ledgerHead
  have desired : s.sql.desired = m.generation := by simp [Admission.State.desired, sqlHead]
  have sqlOpen : s.sql.retired = false := by simp [Admission.State.retired, sqlHead, open_]
  have ledgerOpen : s.ledger.retired = false := by
    rw [ledger_retired_of_head ledgerHead]
    simp [open_]
  let decided : State :=
    { s with sql := Admission.apply s.sql (.decide s.sql.desired (s.sql.head.map (·.decision)) decision) }
  have first : Step tm .strict s decided :=
    ⟨.decide _ _ decision, Admission.can_decide sqlOpen decision, rfl⟩
  have ⟨_, top⟩ := Ledger.can_succeed inv.ledger ledgerOpen decision
  let published := recordLedger decided (.publish (s.ledger.successor decision))
  have second : Step tm .strict decided published := ⟨.publish _, trivial, rfl⟩
  refine ⟨published, .tail (.single first) second, (inv.step first).step second, ?_, ?_, rfl⟩
  · show (Admission.apply s.sql _).head = _
    simp [Admission.apply, Admission.State.head, desired]
  · show (Ledger.apply s.ledger _).head = _
    rw [top, generation]

/-- A denial runs to the end. From a settled state that is not retired, any
blocking or retiring decision can be carried through the database, the
ledger, the issuer, and the acknowledgement, and the stores settle on it. -/
theorem denial_completes {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {m : Mark} (sqlHead : s.sql.head = some m) (ledgerHead : s.ledger.head = some m)
    (issuerHead : s.issuer.journal.mark = m) (open_ : m.decision.standing ≠ .retired)
    {decision : Decision} (denial : decision.standing ≠ .admitted) :
    CanReach (Step tm .strict)
      (fun t => Settled t ∧ t.sql.head = some ⟨m.generation + 1, decision⟩) s := by
  have inv := Inv.reach run
  have installed := (Revocation.Inv.reach (issuer_run run)).installed
  obtain ⟨d, toDecided, invD, sqlD, ledgerD, issuerD⟩ :=
    decided_and_recorded (tm := tm) inv sqlHead ledgerHead open_ decision
  have journalOpen : d.issuer.journal.standing ≠ .retired := by
    rw [issuerD]
    intro retired
    apply open_
    rw [← issuerHead]
    exact retired
  obtain ⟨a, toApplied, journalA, ledgerA, sqlA, _⟩ :=
    denial_applies (tm := tm) (s := d) (by rw [issuerD]; exact installed) journalOpen
      (invD.live _ (Reconcile.head_mem_watermarks ledgerD)) denial
      (by rw [issuerD]; show s.issuer.journal.mark.generation < m.generation + 1; rw [issuerHead]; omega)
  obtain ⟨t, toAcked, sql, ledger, issuer, _⟩ :=
    acknowledge_reach (tm := tm) (s := a) (by rw [sqlA]; exact sqlD) (by rw [ledgerA]; exact ledgerD)
      (by rw [← journalA]; exact Nat.le_refl _)
  have head : t.sql.head = some ⟨m.generation + 1, decision⟩ := by
    rw [sql]
    show a.sql.head = _
    rw [sqlA]
    exact sqlD
  refine ⟨t, (toDecided.trans toApplied).trans toAcked, ⟨_, head, ?_, ?_, ?_⟩, head⟩
  · rw [ledger, ledgerA]; exact ledgerD
  · rw [sql]
  · rw [issuer]; exact journalA

/-- An admission runs to the end. From a settled, blocked state, an admission
can be carried through the database, the ledger, the issuer (after the
cutoff), and the acknowledgement, and admission is then usable. -/
theorem admission_completes {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {m : Mark} (sqlHead : s.sql.head = some m) (ledgerHead : s.ledger.head = some m)
    (issuerHead : s.issuer.journal.mark = m) (blocked : m.decision.standing = .blocked)
    (digest : Nat) :
    CanReach (Step tm .strict) (fun t => Settled t ∧ usable t = true) s := by
  have inv := Inv.reach run
  have installed := (Revocation.Inv.reach (issuer_run run)).installed
  obtain ⟨d, toDecided, invD, sqlD, ledgerD, issuerD⟩ :=
    decided_and_recorded (tm := tm) inv sqlHead ledgerHead (by simp [blocked]) ⟨.admitted, digest⟩
  have generation : d.issuer.journal.generation = m.generation := by
    rw [issuerD]
    show s.issuer.journal.mark.generation = m.generation
    rw [issuerHead]
  have journalBlocked : d.issuer.journal.standing = .blocked := by
    rw [issuerD]
    show s.issuer.journal.mark.decision.standing = .blocked
    rw [issuerHead]
    exact blocked
  obtain ⟨a, toApplied, journalA, ledgerA, sqlA, _⟩ :=
    admission_applies (tm := tm) (s := d) (digest := digest) (by rw [issuerD]; exact installed)
      journalBlocked
      (by rw [generation]; exact invD.live _ (Reconcile.head_mem_watermarks ledgerD))
  rw [generation] at journalA
  obtain ⟨t, toAcked, sql, ledger, issuer, _⟩ :=
    acknowledge_reach (tm := tm) (s := a) (by rw [sqlA]; exact sqlD) (by rw [ledgerA]; exact ledgerD)
      (by rw [← journalA]; exact Nat.le_refl _)
  have head : t.sql.head = some ⟨m.generation + 1, ⟨.admitted, digest⟩⟩ := by
    rw [sql]
    show a.sql.head = _
    rw [sqlA]
    exact sqlD
  have ledgerT : t.ledger.head = some ⟨m.generation + 1, ⟨.admitted, digest⟩⟩ := by
    rw [ledger, ledgerA]; exact ledgerD
  have acked : t.sql.acked = some ⟨m.generation + 1, ⟨.admitted, digest⟩⟩ := by rw [sql]
  refine ⟨t, (toDecided.trans toApplied).trans toAcked, ⟨_, head, ledgerT, acked, ?_⟩, ?_⟩
  · rw [issuer]; exact journalA
  · exact (Admission.usable_iff _ _).mpr ⟨_, head, rfl, ledgerT, acked⟩

/-! ## Everything superseded can be reclaimed -/

/-- Every superseded record is eventually prunable. From every reachable
state some run reaches a settled state in which the ledger holds exactly one
receipt and the database exactly one revision. -/
theorem reclaim_reachable {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s) :
    CanReach (Step tm .strict)
      (fun t => Settled t ∧ t.ledger.receipts.length = 1 ∧ t.sql.revisions.length = 1) s := by
  obtain ⟨t, toSettled, m, sqlHead, ledgerHead, acked, issuerHead⟩ := settlement_reachable run
  have inv := Inv.reach (run.trans toSettled)
  have generation := Reconcile.ledger_head_generation ledgerHead
  have ledgerPermitted : Ledger.Prunable t.ledger t.ledger.generation := Nat.le_refl _
  have sqlPermitted : Admission.Prunable t.sql m.generation := ⟨m, acked, Nat.le_refl _⟩
  let pruned : State := { t with ledger := t.ledger.prune t.ledger.generation }
  have first : Step tm .strict t pruned :=
    ⟨.pruneLedger t.ledger.generation,
      ⟨by rw [generation, ← issuerHead]; exact Nat.le_refl _, ledgerPermitted⟩, rfl⟩
  let final : State := { pruned with sql := t.sql.prune m.generation }
  have second : Step tm .strict pruned final := ⟨.pruneSql m.generation, sqlPermitted, rfl⟩
  refine ⟨final, toSettled.trans (.tail (.single first) second), ⟨m, ?_, ?_, acked, issuerHead⟩, ?_, ?_⟩
  · show (t.sql.prune m.generation).head = some m
    rw [Admission.prune_head inv.sql.rows sqlPermitted]
    exact sqlHead
  · show (t.ledger.prune t.ledger.generation).head = some m
    rw [Ledger.prune_head ledgerPermitted]
    exact ledgerHead
  · cases shape : t.ledger.receipts with
    | nil => simp [Ledger.State.head, shape] at ledgerHead
    | cons first rest =>
      show (t.ledger.prune t.ledger.generation).receipts.length = 1
      rw [Ledger.prune_all_leaves_head inv.ledger shape]
      rfl
  · cases shape : t.sql.revisions with
    | nil => simp [Admission.State.head, shape] at sqlHead
    | cons first rest =>
      have top : first = m := by simpa [Admission.State.head, shape] using sqlHead
      show (t.sql.prune m.generation).revisions.length = 1
      rw [← top, Admission.prune_all_leaves_head inv.sql.rows shape]
      rfl

/-! ## Counterexample: the issuer writes first -/

/-- The control operation without its order: the issuer applies a decision
whether or not the ledger recorded it. -/
def Rules.unordered : Rules :=
  ⟨false, true, .strict⟩

/-- The issuer admits generation two and returns a lease before anything
reaches the ledger. The controller dies. The operator then decides to keep
the authority blocked, and that decision is what the ledger records as
generation two. -/
def issuerFirstScenario : List Event :=
  [ .issuer (.elapse 10),
    .issuer (.command (.publish Revocation.firstAdmission ⟨10, 0⟩)),
    .issuer (.command (.issue ⟨2, ⟨.admitted, 1⟩⟩ 0 [] 0 100 ⟨10, 0⟩)),
    .issuer (.release Revocation.scenarioLease),
    .decide 1 (some ⟨.blocked, 0⟩) ⟨.blocked, 7⟩,
    .publish ⟨2, ⟨.blocked, 7⟩, 1, some ⟨.blocked, 0⟩, 0, []⟩ ]

/-- An issuer that writes its journal before the ledger records forks from
it: the ledger's generation two is blocked, the issuer's is admitted, and a
lease is in circulation for a decision the ledger never recorded. -/
theorem issuer_first_forks :
    ∃ t, Star (Step .standard .unordered) State.init t ∧
      t.ledger.head = some ⟨2, ⟨.blocked, 7⟩⟩ ∧ t.issuer.journal.standing = .admitted ∧
      ∃ l ∈ t.issuer.issued, (⟨l.generation, l.decision⟩ : Mark) ∉ t.recorded := by
  refine ⟨runWith (step .standard .unordered) State.init issuerFirstScenario,
    runWith_reaches (step_sound _ _) _ _, ?_, ?_, Revocation.scenarioLease, ?_, ?_⟩ <;> decide

/-- Under the specified order the issuer's admission is refused until the
ledger has recorded it. -/
theorem ordered_refuses_issuer_first :
    refusal .standard .strict (apply .standard State.init (.issuer (.elapse 10)))
      (.issuer (.command (.publish Revocation.firstAdmission ⟨10, 0⟩))) = some .notRecorded := by
  decide

/-! ## Counterexample: a stale watermark -/

/-- The composite without fresh watermarks: any mark the ledger ever recorded
may be acknowledged or adopted. -/
def Rules.staleWatermark : Rules :=
  ⟨true, false, .strict⟩

/-- A second blocking decision, as the database publishes it. -/
def secondDecision : Publication :=
  ⟨2, ⟨.blocked, 5⟩, 1, some ⟨.blocked, 0⟩, 0, []⟩

/-- A decision is reviewed, recorded by the ledger, applied by the issuer,
and acknowledged. Then a watermark read before any of that, naming
generation one, arrives and is adopted. -/
def staleAdoptScenario : List Event :=
  [ .decide 1 (some ⟨.blocked, 0⟩) ⟨.blocked, 5⟩,
    .publish secondDecision,
    .issuer (.command (.publish secondDecision ⟨0, 0⟩)),
    .acknowledge 0 ⟨2, ⟨.blocked, 5⟩⟩,
    .adopt 0 installed ]

/-- Without fresh watermarks a stale adoption discards a reviewed, recorded,
acknowledged decision: the ledger's head is generation two and the database
is back at generation one with nothing else. -/
theorem stale_adopt_discards_decision :
    ∃ t, Star (Step .standard .staleWatermark) State.init t ∧
      t.ledger.head = some ⟨2, ⟨.blocked, 5⟩⟩ ∧ t.sql.revisions = [installed] := by
  refine ⟨runWith (step .standard .staleWatermark) State.init staleAdoptScenario,
    runWith_reaches (step_sound _ _) _ _, ?_, ?_⟩ <;> decide

/-- Under the specified rule the stale adoption is refused: no read is open
for its nonce. -/
theorem fresh_watermark_refuses_stale_adopt :
    refusal .standard .strict
      (runWith (step .standard .strict) State.init (staleAdoptScenario.take 3))
      (.adopt 0 installed) = some .staleWatermark := by
  decide

end Hub.Authority.Control
