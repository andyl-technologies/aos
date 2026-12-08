import Hub.Authority.Control

/-!
# What the control operation's order guarantees

`Hub.Authority.Control` is the database, the ledger, and the issuer as one
system. This module is its invariant and the safety theorems that follow.
They hold in every state reachable under the specified rules: whatever
crashes, whichever replies are lost, however stale a delivered message is,
whatever backup is restored, and whatever is pruned.

**The issuer never leads the ledger.** The journal's generation and decision
are a receipt the ledger still holds (`journal_recorded`), so the journal is
at or behind the ledger's head (`issuer_never_ahead`) and never on a fork of
it. Every lease the issuer has committed, returned or not, names a generation
and decision the ledger recorded (`signed_was_recorded`).

**The database never leads the issuer.** An acknowledgement in the database,
or in any backup of it, names a mark the ledger recorded and a generation the
issuer's journal has reached (`acknowledged_was_applied`). So when admission
is `usable`, all three stores hold the same mark (`usable_issuer_agrees`);
and while an acknowledged denial is the newest decision the issuer has seen,
the issuer is denied and guards can dispatch only before the recorded cutoff
(`acknowledged_denial_bounds_dispatch`).

**Bounded revocation and epoch separation, of the composite.** The issuer's
part of every run is a run of `Hub.Authority.Revocation` under its strict
rules (`Control.issuer_run`), so its theorems hold here unchanged:
`bounded_revocation`, `dispatch_before_cutoff`, `no_epoch_overlap`,
`old_epoch_cannot_validate`, and `sequence_never_reused`. The ledger, the
database, restores, and pruning cannot weaken them, because nothing but the
issuer's own guarded commands writes the journal.

**Pruning and restore.** `ledger_records_above_head` and
`pruned_generation_never_recorded` say a pruned ledger still records only
above its head; `restored_image_not_usable` says a restored database is not
usable unless it agrees with the ledger's current head.

**Fresh watermarks.** `adopt_not_older_than_probe`: an accepted adoption
names a head at least as new as the ledger was when the reconciler opened the
operation. `consumed_watermark_refused` and `crash_voids_watermarks`: an
answer cannot be used twice, or after the reconciler that asked has died.

## Theorems

* `Sound.mono`: soundness of a database image survives the ledger recording more
  and the issuer advancing.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `Inv.issuer_moved`, `Inv.ledger_recorded`, `Inv.sql_moved`, `Inv.reads`: the
  invariant survives an issuer step that only advances, a recorded receipt, a
  sound change of the database rows, and the loss of reads and answers.
* `journal_recorded`: the journal's mark is a receipt the ledger still holds.
* `issuer_never_ahead`: the journal's generation is at most the ledger's.
* `issuer_behind_or_agreed`: the journal's mark is the ledger's head, or its
  generation is strictly behind.
* `signed_was_recorded`: every lease returned names a generation and decision the ledger recorded.
* `issuer_applies_only_recorded`: an issuer step that applies a control decision
  applies one the ledger recorded.
* `acknowledged_was_applied`: an acknowledgement names a recorded mark the
  issuer has reached, in the database and in every backup.
* `usable_issuer_agrees`: usable admission means the issuer's journal holds the
  same mark as the database and the ledger.
* `acknowledged_denial_bounds_dispatch`: while an acknowledged denial is the
  issuer's newest decision, the issuer is denied and a dispatch is possible only
  before the cutoff.
* `bounded_revocation`, `dispatch_before_cutoff`, `no_epoch_overlap`,
  `old_epoch_cannot_validate`, `sequence_never_reused`: the theorems of
  `Hub.Authority.Revocation`, of the composite.
* `ledger_records_above_head`: whatever is pruned, a newly recorded mark is
  above the head the ledger had.
* `pruned_generation_never_recorded`: a generation at or below the head is never
  recorded again, pruned or not.
* `restored_image_not_usable`: a restored image whose head is not the ledger's head is not usable.
* `adopt_not_older_than_probe`: an adopted watermark is no older than the ledger
  was when the operation began.
* `consumed_watermark_refused`: a watermark's nonce is good for one database write.
* `crash_voids_watermarks`: after a reconciler crash no earlier answer is accepted.
* `repeated_command_refused`: an issuer command applied once is refused when
  repeated, and changes nothing.
* `Inv.images_moved`, `Inv.ledger_request`, `Inv.issuer_step`: the invariant
  survives a sound change of the backups, any ledger request, and any issuer
  step under the specified rules.
-/

namespace Hub.Authority.Control

open Hub.Authority.Issuer
open Hub.Authority.Reconcile (watermarks)

/-! ## Invariant -/

/-- What holds of one image of the admission rows against the other two
stores: the rows are well formed, and an acknowledgement names a mark the
ledger recorded at a generation the issuer has reached. -/
structure Sound (recorded : List Mark) (applied : Nat) (x : Admission.State) : Prop where
  /-- The rows satisfy the database's own invariant. -/
  rows : Admission.Inv x
  /-- An acknowledgement names a mark the ledger recorded. -/
  recorded : ∀ w, x.acked = some w → w ∈ recorded
  /-- An acknowledgement names a generation the issuer's journal has reached. -/
  applied : ∀ w, x.acked = some w → w.generation ≤ applied

/-- Soundness survives the ledger recording more and the issuer advancing. -/
theorem Sound.mono {recorded recorded' : List Mark} {applied applied' : Nat}
    {x : Admission.State} (sound : Sound recorded applied x)
    (more : ∀ m ∈ recorded, m ∈ recorded') (later : applied ≤ applied') :
    Sound recorded' applied' x :=
  ⟨sound.rows, fun w h => more w (sound.recorded w h),
    fun w h => Nat.le_trans (sound.applied w h) later⟩

/-- What holds in every state reachable under the specified rules. -/
structure Inv (s : State) : Prop where
  /-- The ledger's own invariant. -/
  ledger : Ledger.Inv s.ledger
  /-- A retired receipt is the head: nothing is recorded after retirement. -/
  retiredHead : ∀ r ∈ s.ledger.receipts, r.mark.decision.standing = .retired →
    s.ledger.receipts.head? = some r
  /-- Every receipt the ledger holds is in the bookkeeping. -/
  live : ∀ m ∈ watermarks s.ledger, m ∈ s.recorded
  /-- No recorded mark is above the ledger's generation. -/
  bound : ∀ m ∈ s.recorded, m.generation ≤ s.ledger.generation
  /-- The ledger recorded one mark per generation. -/
  unique : ∀ m ∈ s.recorded, ∀ n ∈ s.recorded, m.generation = n.generation → m = n
  /-- Pruning has removed no receipt at or above the issuer's generation. -/
  kept : ∀ m ∈ s.recorded, s.issuer.journal.generation ≤ m.generation → m ∈ watermarks s.ledger
  /-- The journal's generation and decision were recorded by the ledger. -/
  journal : s.issuer.journal.mark ∈ s.recorded
  /-- Every committed lease names a generation and decision the ledger
  recorded. -/
  tokens : ∀ l ∈ s.issuer.tokens, (⟨l.generation, l.decision⟩ : Mark) ∈ s.recorded
  /-- The live database rows are sound. -/
  sql : Sound s.recorded s.issuer.journal.generation s.sql
  /-- Every backup is sound. -/
  images : ∀ x ∈ s.images, Sound s.recorded s.issuer.journal.generation x
  /-- Every open read carries a nonce that was issued. -/
  probeNonces : ∀ p ∈ s.probes, p.nonce < s.nonces
  /-- Every answer carries a nonce that was issued. -/
  answerNonces : ∀ a ∈ s.answers, a.nonce < s.nonces
  /-- Every answer names a mark the ledger recorded. -/
  answered : ∀ a ∈ s.answers, a.mark ∈ s.recorded
  /-- A read was opened when the ledger was no further than it is now. -/
  probeFloor : ∀ p ∈ s.probes, p.floor ≤ s.ledger.generation
  /-- An answer to an open read is no older than the ledger was when the read
  was opened. -/
  fresh : ∀ p ∈ s.probes, ∀ a ∈ s.answers, a.nonce = p.nonce → p.floor ≤ a.mark.generation

/-- The invariant holds of a freshly installed authority. -/
theorem Inv.init : Inv State.init :=
  { ledger :=
      { descending := ⟨fun _ m => (nomatch m), trivial⟩
        positive := fun r m => by
          simp only [State.init, List.mem_singleton] at m
          subst m
          exact Nat.one_pos
        functional := fun _ m => by cases m }
    retiredHead := fun r m _ => by
      simp only [State.init, List.mem_singleton] at m
      subst m
      rfl
    live := fun m h => by simpa [State.init, watermarks] using h
    bound := fun m h => by
      simp only [State.init, List.mem_singleton] at h
      subst h
      exact Nat.le_refl _
    unique := fun m hm n hn _ => by
      simp only [State.init, List.mem_singleton] at hm hn
      rw [hm, hn]
    kept := fun m h _ => by simpa [State.init, watermarks] using h
    journal := List.mem_singleton.mpr rfl
    tokens := fun _ m => by cases m
    sql :=
      { rows :=
          { descending := ⟨fun _ m => (nomatch m), trivial⟩
            positive := fun r m => by
              simp only [State.init, List.mem_singleton] at m
              subst m
              exact Nat.one_pos
            acked := fun w h => by
              simp only [State.init, Option.some.injEq] at h
              subst h
              rfl }
        recorded := fun w h => by
          simp only [State.init, Option.some.injEq] at h
          subst h
          exact List.mem_singleton.mpr rfl
        applied := fun w h => by
          simp only [State.init, Option.some.injEq] at h
          subst h
          exact Nat.le_refl _ }
    images := fun _ m => by cases m
    probeNonces := fun _ m => by cases m
    answerNonces := fun _ m => by cases m
    answered := fun _ m => by cases m
    probeFloor := fun _ m => by cases m
    fresh := fun _ m => by cases m }

/-- Replacing the issuer's part by one whose journal is no lower in
generation and names a recorded mark, and whose leases name recorded marks,
keeps the invariant. -/
theorem Inv.issuer_moved {s : State} (inv : Inv s) {b : Revocation.State}
    (generation : s.issuer.journal.generation ≤ b.journal.generation)
    (mark : b.journal.mark ∈ s.recorded)
    (tokens : ∀ l ∈ b.tokens, (⟨l.generation, l.decision⟩ : Mark) ∈ s.recorded) :
    Inv { s with issuer := b } :=
  { ledger := inv.ledger
    retiredHead := inv.retiredHead
    live := inv.live
    bound := inv.bound
    unique := inv.unique
    kept := fun m h above => inv.kept m h (Nat.le_trans generation above)
    journal := mark
    tokens := tokens
    sql := inv.sql.mono (fun _ h => h) generation
    images := fun x h => (inv.images x h).mono (fun _ h => h) generation
    probeNonces := inv.probeNonces
    answerNonces := inv.answerNonces
    answered := inv.answered
    probeFloor := inv.probeFloor
    fresh := inv.fresh }

/-- A receipt the ledger records keeps the invariant. -/
theorem Inv.ledger_recorded {s : State} (inv : Inv s) {req : Ledger.Request}
    (verdict : Ledger.judge s.ledger req = .ok .recorded) :
    Inv { s with ledger := s.ledger.record req.publication req.bridged,
                 recorded := req.publication.mark :: s.recorded } := by
  have ⟨above, open_, _⟩ := Ledger.recorded_advances verdict
  have none_retired : ∀ r ∈ s.ledger.receipts, r.mark.decision.standing ≠ .retired := by
    intro r member retired
    have head := inv.retiredHead r member retired
    cases receipts : s.ledger.receipts with
    | nil => rw [receipts] at member; cases member
    | cons first rest =>
      rw [receipts] at head
      simp only [List.head?_cons, Option.some.injEq] at head
      simp [Ledger.State.retired, receipts, head, retired] at open_
  have older : ∀ m ∈ s.recorded, m.generation < req.publication.generation := fun m h =>
    Nat.lt_of_le_of_lt (inv.bound m h) above
  exact
    { ledger := inv.ledger.step ⟨req, by simp [Ledger.apply, verdict]⟩
      retiredHead := fun r member retired => by
        rcases List.mem_cons.mp member with rfl | old
        · rfl
        · exact absurd retired (none_retired r old)
      live := fun m h => by
        simp only [watermarks, Ledger.State.record, List.map_cons, List.mem_cons] at h
        rcases h with rfl | old
        · exact List.mem_cons_self ..
        · exact List.mem_cons_of_mem _ (inv.live m old)
      bound := fun m h => by
        show m.generation ≤ req.publication.generation
        rcases List.mem_cons.mp h with rfl | old
        · exact Nat.le_refl _
        · exact Nat.le_of_lt (older m old)
      unique := fun m hm n hn same => by
        rcases List.mem_cons.mp hm with rfl | oldM <;> rcases List.mem_cons.mp hn with rfl | oldN
        · rfl
        · have := older n oldN
          simp only [Publication.mark] at same
          omega
        · have := older m oldM
          simp only [Publication.mark] at same
          omega
        · exact inv.unique m oldM n oldN same
      kept := fun m h reached => by
        simp only [watermarks, Ledger.State.record, List.map_cons, List.mem_cons]
        rcases List.mem_cons.mp h with rfl | old
        · exact .inl rfl
        · exact .inr (inv.kept m old reached)
      journal := List.mem_cons_of_mem _ inv.journal
      tokens := fun l h => List.mem_cons_of_mem _ (inv.tokens l h)
      sql := inv.sql.mono (fun _ h => List.mem_cons_of_mem _ h) (Nat.le_refl _)
      images := fun x h =>
        (inv.images x h).mono (fun _ h => List.mem_cons_of_mem _ h) (Nat.le_refl _)
      probeNonces := inv.probeNonces
      answerNonces := inv.answerNonces
      answered := fun a h => List.mem_cons_of_mem _ (inv.answered a h)
      probeFloor := fun p h => by
        show p.floor ≤ req.publication.generation
        exact Nat.le_trans (inv.probeFloor p h) (Nat.le_of_lt above)
      fresh := inv.fresh }

/-- Replacing the database rows by sound ones keeps the invariant. -/
theorem Inv.sql_moved {s : State} (inv : Inv s) {x : Admission.State}
    (sound : Sound s.recorded s.issuer.journal.generation x) : Inv { s with sql := x } :=
  { ledger := inv.ledger, retiredHead := inv.retiredHead, live := inv.live, bound := inv.bound,
    unique := inv.unique, kept := inv.kept, journal := inv.journal, tokens := inv.tokens,
    sql := sound, images := inv.images, probeNonces := inv.probeNonces,
    answerNonces := inv.answerNonces, answered := inv.answered, probeFloor := inv.probeFloor,
    fresh := inv.fresh }

/-- Losing open reads and answers keeps the invariant. -/
theorem Inv.reads {s : State} (inv : Inv s) {probes : List Probe} {answers : List Answer}
    (fewerProbes : ∀ p ∈ probes, p ∈ s.probes) (fewerAnswers : ∀ a ∈ answers, a ∈ s.answers) :
    Inv { s with probes := probes, answers := answers } :=
  { ledger := inv.ledger, retiredHead := inv.retiredHead, live := inv.live, bound := inv.bound,
    unique := inv.unique, kept := inv.kept, journal := inv.journal, tokens := inv.tokens,
    sql := inv.sql, images := inv.images
    probeNonces := fun p h => inv.probeNonces p (fewerProbes p h)
    answerNonces := fun a h => inv.answerNonces a (fewerAnswers a h)
    answered := fun a h => inv.answered a (fewerAnswers a h)
    probeFloor := fun p h => inv.probeFloor p (fewerProbes p h)
    fresh := fun p hp a ha => inv.fresh p (fewerProbes p hp) a (fewerAnswers a ha) }

/-- Replacing the backups by sound ones keeps the invariant. -/
theorem Inv.images_moved {s : State} (inv : Inv s) {images : List Admission.State}
    (sound : ∀ x ∈ images, Sound s.recorded s.issuer.journal.generation x) :
    Inv { s with images := images } :=
  { ledger := inv.ledger, retiredHead := inv.retiredHead, live := inv.live, bound := inv.bound,
    unique := inv.unique, kept := inv.kept, journal := inv.journal, tokens := inv.tokens,
    sql := inv.sql, images := sound, probeNonces := inv.probeNonces,
    answerNonces := inv.answerNonces, answered := inv.answered, probeFloor := inv.probeFloor,
    fresh := inv.fresh }

/-- A ledger request keeps the invariant, whatever the ledger decides. -/
theorem Inv.ledger_request {s : State} (inv : Inv s) (req : Ledger.Request) :
    Inv (recordLedger s req) := by
  rcases recordLedger_cases s req with same | ⟨verdict, written⟩
  · rw [same]; exact inv
  · rw [written]; exact inv.ledger_recorded verdict

/-- An issuer step under the specified rules keeps the invariant. -/
theorem Inv.issuer_step {tm : Timing} {s : State} (inv : Inv s) {e : Revocation.Event}
    (allowed : Revocation.Allowed tm .strict s.issuer e)
    (recorded : controlRecorded s.recorded e = true) :
    Inv { s with issuer := Revocation.apply tm s.issuer e } := by
  cases e with
  | elapse seconds => exact inv.issuer_moved (Nat.le_refl _) inv.journal inv.tokens
  | command c =>
    cases ran : s.issuer.journal.run tm c with
    | error why =>
      simp only [Revocation.apply, ran]
      exact inv
    | ok out =>
      have ⟨generation, _, _, _⟩ := run_monotone ran
      simp only [Revocation.apply, ran]
      rcases run_cases ran with ⟨p, r, rfl, _, rfl⟩ | ⟨p, remote, r, rfl, _, rfl⟩ |
        ⟨head, cohort, purposes, keyId, requested, r, rfl, _, rfl⟩
      · refine inv.issuer_moved generation ?_ inv.tokens
        show p.mark ∈ s.recorded
        simpa [controlRecorded, controlMark] using recorded
      · refine inv.issuer_moved generation ?_ inv.tokens
        show p.mark ∈ s.recorded
        simpa [controlRecorded, controlMark] using recorded
      · refine inv.issuer_moved generation inv.journal fun l member => ?_
        simp only [Revocation.State.tokens, Option.toList, List.cons_append, List.nil_append,
          List.mem_cons, List.mem_append] at member
        rcases member with rfl | old | old
        · exact inv.journal
        · exact inv.tokens l (List.mem_append_left _ old)
        · exact inv.tokens l (List.mem_append_right _ old)
  | release l =>
    refine inv.issuer_moved (Nat.le_refl _) inv.journal fun x member => ?_
    simp only [Revocation.apply, Revocation.State.tokens, List.mem_append, List.mem_cons] at member
    rcases member with old | rfl | old
    · exact inv.tokens x (List.mem_append_left _ old)
    · exact inv.tokens x (List.mem_append_left _ allowed.1)
    · exact inv.tokens x (List.mem_append_right _ old)
  | crash =>
    refine inv.issuer_moved (Nat.le_refl _) inv.journal fun x member => ?_
    simp only [Revocation.apply, Revocation.State.tokens, List.nil_append] at member
    exact inv.tokens x (List.mem_append_right _ member)
  | check l r => exact inv.issuer_moved (Nat.le_refl _) inv.journal inv.tokens
  | dispatch c => exact inv.issuer_moved (Nat.le_refl _) inv.journal inv.tokens
  | forceOpen p r => exact absurd allowed.1 (by simp [Revocation.Policy.strict])
  | leak requested r => exact absurd allowed.1 (by simp [Revocation.Policy.strict])

/-- Every step under the specified rules preserves the invariant. -/
theorem Inv.step {tm : Timing} {s t : State} (inv : Inv s) (h : Step tm .strict s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | decide expected expectedDecision decision =>
    exact inv.sql_moved
      ⟨inv.sql.rows.step ⟨.decide expected expectedDecision decision, allowed, rfl⟩,
        fun _ h => (nomatch h), fun _ h => (nomatch h)⟩
  | publish p => exact inv.ledger_request _
  | deny p remote => exact inv.ledger_request _
  | issuer e => exact inv.issuer_step allowed.1 (allowed.2 rfl)
  | probe =>
    exact
      { ledger := inv.ledger, retiredHead := inv.retiredHead, live := inv.live, bound := inv.bound,
        unique := inv.unique, kept := inv.kept, journal := inv.journal, tokens := inv.tokens,
        sql := inv.sql, images := inv.images
        probeNonces := fun p h => by
          rcases List.mem_cons.mp h with rfl | old
          · exact Nat.lt_succ_self _
          · exact Nat.lt_succ_of_lt (inv.probeNonces p old)
        answerNonces := fun a h => Nat.lt_succ_of_lt (inv.answerNonces a h)
        answered := inv.answered
        probeFloor := fun p h => by
          rcases List.mem_cons.mp h with rfl | old
          · exact Nat.le_refl _
          · exact inv.probeFloor p old
        fresh := fun p hp a ha same => by
          rcases List.mem_cons.mp hp with rfl | old
          · have := inv.answerNonces a ha
            simp only at same
            omega
          · exact inv.fresh p old a ha same }
  | answer nonce =>
    obtain ⟨issued, m, head⟩ := allowed
    simp only [apply, head]
    have generation := Reconcile.ledger_head_generation head
    exact
      { ledger := inv.ledger, retiredHead := inv.retiredHead, live := inv.live, bound := inv.bound,
        unique := inv.unique, kept := inv.kept, journal := inv.journal, tokens := inv.tokens,
        sql := inv.sql, images := inv.images, probeNonces := inv.probeNonces
        answerNonces := fun a h => by
          rcases List.mem_cons.mp h with rfl | old
          · exact issued
          · exact inv.answerNonces a old
        answered := fun a h => by
          rcases List.mem_cons.mp h with rfl | old
          · exact inv.live m (Reconcile.head_mem_watermarks head)
          · exact inv.answered a old
        probeFloor := inv.probeFloor
        fresh := fun p hp a ha same => by
          rcases List.mem_cons.mp ha with rfl | old
          · have := inv.probeFloor p hp
            show p.floor ≤ m.generation
            omega
          · exact inv.fresh p hp a old same }
  | acknowledge nonce remote =>
    obtain ⟨fresh, sqlAllowed, applied⟩ := allowed
    have ⟨_, answer⟩ := witnessed_strict fresh
    have sound : Sound s.recorded s.issuer.journal.generation
        (Admission.apply s.sql (.acknowledge remote)) := by
      refine ⟨inv.sql.rows.step ⟨.acknowledge remote, sqlAllowed, rfl⟩, fun w h => ?_, fun w h => ?_⟩
      · simp only [Admission.apply, Option.some.injEq] at h
        rw [← h]
        exact inv.answered _ answer
      · simp only [Admission.apply, Option.some.injEq] at h
        rw [← h]
        exact applied rfl
    exact (inv.sql_moved sound).reads (fun p h => (List.mem_filter.mp h).1)
      (fun a h => (List.mem_filter.mp h).1)
  | adopt nonce remote =>
    have sound : Sound s.recorded s.issuer.journal.generation
        (Admission.apply s.sql (.adopt remote)) :=
      ⟨inv.sql.rows.step ⟨.adopt remote, allowed.2, rfl⟩, fun _ h => (nomatch h),
        fun _ h => (nomatch h)⟩
    exact (inv.sql_moved sound).reads (fun p h => (List.mem_filter.mp h).1)
      (fun a h => (List.mem_filter.mp h).1)
  | reconcilerCrash =>
    exact inv.reads (probes := []) (answers := s.answers) (fun _ h => by cases h) (fun _ h => h)
  | backup =>
    refine inv.images_moved fun x member => ?_
    rcases List.mem_cons.mp member with rfl | old
    · exact inv.sql
    · exact inv.images x old
  | restore index =>
    obtain ⟨image, found⟩ := allowed
    simp only [apply, found]
    exact inv.sql_moved (inv.images image (List.mem_of_getElem? found))
  | expire index =>
    exact inv.images_moved fun x member => inv.images x (List.mem_of_mem_eraseIdx member)
  | pruneLedger below =>
    obtain ⟨reached, permitted⟩ := allowed
    exact
      { ledger := Ledger.prune_inv inv.ledger below
        retiredHead := fun r member retired => by
          show (s.ledger.prune below).receipts.head? = some r
          rw [Ledger.prune_receipts permitted]
          exact inv.retiredHead r (List.mem_filter.mp member).1 retired
        live := fun m h => by
          obtain ⟨r, member, rfl⟩ := List.mem_map.mp h
          exact inv.live _ (List.mem_map.mpr ⟨r, (List.mem_filter.mp member).1, rfl⟩)
        bound := fun m h => by
          show m.generation ≤ (s.ledger.prune below).generation
          rw [Ledger.prune_generation permitted]
          exact inv.bound m h
        unique := inv.unique
        kept := fun m h above => by
          obtain ⟨r, member, rfl⟩ := List.mem_map.mp (inv.kept m h above)
          refine List.mem_map.mpr ⟨r, List.mem_filter.mpr ⟨member, ?_⟩, rfl⟩
          exact decide_eq_true (Nat.le_trans reached above)
        journal := inv.journal, tokens := inv.tokens, sql := inv.sql, images := inv.images
        probeNonces := inv.probeNonces, answerNonces := inv.answerNonces
        answered := inv.answered
        probeFloor := fun p h => by
          show p.floor ≤ (s.ledger.prune below).generation
          rw [Ledger.prune_generation permitted]
          exact inv.probeFloor p h
        fresh := inv.fresh }
  | pruneSql below =>
    exact inv.sql_moved
      ⟨Admission.prune_inv inv.sql.rows allowed, inv.sql.recorded, inv.sql.applied⟩

/-- The invariant holds in every state reachable under the specified rules. -/
theorem Inv.reach {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s) : Inv s :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run Inv.init

/-! ## The issuer never leads the ledger -/

/-- The journal's generation and decision are a receipt the ledger still
holds: the issuer never signs under a publication the ledger has not
recorded, and pruning never removes the receipt the issuer stands on. -/
theorem journal_recorded {s : State} (inv : Inv s) : s.issuer.journal.mark ∈ watermarks s.ledger :=
  inv.kept _ inv.journal (Nat.le_refl _)

/-- The issuer is never ahead: the journal's generation is at most the
ledger's. -/
theorem issuer_never_ahead {s : State} (inv : Inv s) :
    s.issuer.journal.generation ≤ s.ledger.generation :=
  inv.bound _ inv.journal

/-- The ledger and the issuer are never on different branches: the journal's
mark is the ledger's head, or its generation is strictly behind. -/
theorem issuer_behind_or_agreed {s : State} (inv : Inv s) {m : Mark} (head : s.ledger.head = some m) :
    s.issuer.journal.mark = m ∨ s.issuer.journal.generation < m.generation := by
  have recorded := inv.live m (Reconcile.head_mem_watermarks head)
  have generation := Reconcile.ledger_head_generation head
  have within := issuer_never_ahead inv
  by_cases same : s.issuer.journal.generation = m.generation
  · exact .inl (inv.unique _ inv.journal m recorded same)
  · exact .inr (by omega)

/-- The issuer never signs for a publication the ledger has not recorded:
every lease returned to a caller names a generation and decision the ledger
recorded. -/
theorem signed_was_recorded {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {l : Lease} (member : l ∈ s.issuer.issued) :
    (⟨l.generation, l.decision⟩ : Mark) ∈ s.recorded :=
  (Inv.reach run).tokens l (List.mem_append_right _ member)

/-- An issuer step that applies a control decision applies one the ledger
recorded. -/
theorem issuer_applies_only_recorded {tm : Timing} {s : State} {e : Revocation.Event} {m : Mark}
    (allowed : Allowed tm .strict s (.issuer e)) (applies : controlMark e = some m) :
    m ∈ s.recorded := by
  have recorded := allowed.2 rfl
  simpa [controlRecorded, applies] using recorded

/-! ## The database never leads the issuer -/

/-- An acknowledgement names a mark the ledger recorded at a generation the
issuer's journal has reached. This holds of the live rows and of every
backup, so it holds after any restore. -/
theorem acknowledged_was_applied {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {w : Mark} (acked : s.sql.acked = some w) :
    w ∈ s.recorded ∧ w.generation ≤ s.issuer.journal.generation :=
  ⟨(Inv.reach run).sql.recorded w acked, (Inv.reach run).sql.applied w acked⟩

/-- Usable admission means all three stores agree: the issuer's journal
holds the mark that is the database's head and the ledger's head. -/
theorem usable_issuer_agrees {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    (h : usable s = true) :
    ∃ m, s.sql.head = some m ∧ s.ledger.head = some m ∧ s.issuer.journal.mark = m ∧
      m.decision.standing = .admitted := by
  have inv := Inv.reach run
  obtain ⟨m, sqlHead, admitted, ledgerHead, acked⟩ := (Admission.usable_iff _ _).mp h
  refine ⟨m, sqlHead, ledgerHead, ?_, admitted⟩
  rcases issuer_behind_or_agreed inv ledgerHead with same | behind
  · exact same
  · have := inv.sql.applied m acked
    omega

/-- While an acknowledged denial is the newest decision the issuer has seen,
the issuer is denied, and a guard can make a provider call under a lease only
strictly before the recorded cutoff. -/
theorem acknowledged_denial_bounds_dispatch {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {m : Mark} (acked : s.sql.acked = some m)
    (denial : m.decision.standing ≠ .admitted)
    (newest : s.issuer.journal.generation = m.generation) :
    s.issuer.journal.standing ≠ .admitted ∧
      ∀ c, Revocation.Allowed tm .strict s.issuer (.dispatch c) →
        s.issuer.instant < cutoff tm s.issuer.journal := by
  have inv := Inv.reach run
  have same : s.issuer.journal.mark = m := inv.unique _ inv.journal m (inv.sql.recorded m acked) newest
  refine ⟨?_, fun c allowed => Revocation.bounded_revocation (issuer_run run) allowed⟩
  intro admitted
  apply denial
  rw [← same]
  exact admitted

/-! ## Bounded revocation and epoch separation, of the composite -/

/-- Bounded revocation holds of the composite: whatever the database and the
ledger do, a guard can make a provider call under a lease only strictly
before the journal's cutoff. -/
theorem bounded_revocation {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {c : Revocation.Check} (allowed : Allowed tm .strict s (.issuer (.dispatch c))) :
    s.issuer.instant < cutoff tm s.issuer.journal :=
  Revocation.bounded_revocation (issuer_run run) allowed.1

/-- Every provider call made under a lease happened strictly before the
journal's cutoff, in the composite. -/
theorem dispatch_before_cutoff {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {d : Revocation.Dispatch}
    (member : d ∈ s.issuer.dispatches) : d.sentAt < cutoff tm s.issuer.journal :=
  Revocation.dispatch_before_cutoff (issuer_run run) member

/-- No two epochs dispatch at once in the composite: every provider call
under an older generation happened strictly before any later generation was
admitted by the issuer. -/
theorem no_epoch_overlap {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {d : Revocation.Dispatch} {a : Revocation.Opening} (inD : d ∈ s.issuer.dispatches)
    (inA : a ∈ s.issuer.openings) (older : d.generation < a.generation) : d.sentAt < a.openedAt :=
  Revocation.no_epoch_overlap (issuer_run run) inD inA older

/-- Once a later generation has been admitted, no lease of an older one
passes a guard's time check, in the composite. -/
theorem old_epoch_cannot_validate {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {a : Revocation.Opening}
    (inA : a ∈ s.issuer.openings) {l : Lease} (older : l.generation < a.generation) (r : Reading) :
    ¬ Allowed tm .strict s (.issuer (.check l r)) := fun allowed =>
  Revocation.old_epoch_cannot_validate (issuer_run run) inA older r allowed.1

/-- Sequence numbers are never reused in the composite. -/
theorem sequence_never_reused {tm : Timing} {s : State} (run : Star (Step tm .strict) State.init s)
    {l l' : Lease} (inL : l ∈ s.issuer.tokens) (inL' : l' ∈ s.issuer.tokens)
    (same : l.sequence = l'.sequence) : l = l' :=
  Revocation.sequence_never_reused (issuer_run run) inL inL' same

/-! ## Pruning and restore -/

/-- Whatever has been pruned, a mark a step newly records is above the
generation the ledger had: no older generation is ever accepted. -/
theorem ledger_records_above_head {tm : Timing} {s t : State} (h : Step tm .strict s t) {m : Mark}
    (after : m ∈ t.recorded) (before : m ∉ s.recorded) : s.ledger.generation < m.generation := by
  obtain ⟨e, _, rfl⟩ := h
  have ledgerCase : ∀ req, m ∈ (recordLedger s req).recorded → s.ledger.generation < m.generation := by
    intro req member
    rcases recordLedger_cases s req with same | ⟨verdict, written⟩
    · rw [same] at member
      exact absurd member before
    · rw [written] at member
      rcases List.mem_cons.mp member with rfl | old
      · exact (Ledger.recorded_advances verdict).1
      · exact absurd old before
  cases e with
  | publish p => exact ledgerCase _ after
  | deny p remote => exact ledgerCase _ after
  | answer nonce =>
    simp only [apply] at after
    split at after <;> exact absurd after before
  | restore index =>
    simp only [apply] at after
    split at after <;> exact absurd after before
  | _ => exact absurd after before

/-- A generation at or below the ledger's head is never recorded again, even
after its receipt was pruned: a replayed publication is not accepted as
new. -/
theorem pruned_generation_never_recorded {s : State} (req : Ledger.Request)
    (old : req.publication.generation ≤ s.ledger.generation) :
    Ledger.judge s.ledger req ≠ .ok .recorded := by
  intro verdict
  have := (Ledger.recorded_advances verdict).1
  omega

/-- A restored image whose head is not the ledger's current head is not
usable: state brought back from a backup cannot act for a generation the
ledger has passed, whatever was pruned since. -/
theorem restored_image_not_usable {tm : Timing} {s : State} {index : Nat}
    (differs : (apply tm s (.restore index)).sql.head ≠ s.ledger.head) :
    usable (apply tm s (.restore index)) = false := by
  have ledger : (apply tm s (.restore index)).ledger = s.ledger := by
    simp only [apply]
    split <;> rfl
  simp only [usable, ledger]
  exact Admission.usable_needs_fresh (Ne.symm differs)

/-! ## Fresh watermarks -/

/-- An accepted adoption names a head at least as new as the ledger was when
the reconciler opened the operation: a watermark read before the operation
began is never adopted. -/
theorem adopt_not_older_than_probe {tm : Timing} {s : State}
    (run : Star (Step tm .strict) State.init s) {nonce : Nat} {remote : Mark}
    (allowed : Allowed tm .strict s (.adopt nonce remote)) :
    ∃ p ∈ s.probes, p.nonce = nonce ∧ p.floor ≤ remote.generation := by
  obtain ⟨⟨p, member, same⟩, answer⟩ := witnessed_strict allowed.1
  exact ⟨p, member, same, (Inv.reach run).fresh p member _ answer same.symm⟩

/-- A watermark's nonce is good for one database write: after an adoption or
an acknowledgement consumed it, no answer for that nonce is accepted. -/
theorem consumed_watermark_refused (s : State) (nonce : Nat) (remote : Mark) :
    witnessed .strict (consume s nonce) nonce remote = false := by
  simp [witnessed, Rules.strict, consume]

/-- After the reconciler crashes, no answer to a read it had open is
accepted. -/
theorem crash_voids_watermarks (tm : Timing) (s : State) (nonce : Nat) (remote : Mark) :
    witnessed .strict (apply tm s .reconcilerCrash) nonce remote = false := by
  simp [witnessed, Rules.strict, apply]

/-! ## Retries -/

/-- An issuer command that was applied is refused when it is sent again, and
the journal is unchanged: a retry after a lost reply cannot apply a control
decision twice. The sender recognises completion by the journal's head. -/
theorem repeated_command_refused {tm : Timing} {j : Journal} {p : Publication} {r r' : Reading}
    {tr : Transition} (applied : preparePublication tm j p r = .ok tr) :
    ∃ why, preparePublication tm tr.next p r' = .error why := by
  obtain ⟨ok, rfl⟩ := preparePublication_ok_iff.mp applied
  have shaped := ok.1
  simp only [Publication.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at shaped
  cases again : preparePublication tm (j.advance p r) p r' with
  | error why => exact ⟨why, rfl⟩
  | ok tr' =>
    have ⟨ok', _⟩ := preparePublication_ok_iff.mp again
    have := ok'.2.2.1.1
    simp only [Journal.advance] at this
    omega

end Hub.Authority.Control
