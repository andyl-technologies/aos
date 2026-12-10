import Hub.Authority.Verifier

/-!
# Reclaiming the issuer's receipts, old verifier keys, and denial records

`Hub.Authority.Prune` bounds the ledger and the database. This module bounds
the rest of what an authority accumulates over years: the issuer's receipts
of the control operations it applied, the public keys of signing keys it has
rotated away from, and the records of denials. For each it says what must be
kept, when the rest may go, and proves that letting it go changes nothing
that is accepted.

**The issuer's control receipts.** Beside its journal the issuer keeps one
receipt per control operation it applied, so that a retry after a lost reply
is answered `replayed` and not judged again (`Store`). The journal is one
row and already carries everything safety needs: the generation and
decision, the last sequence, the largest expiry, and the clock floor. A
receipt therefore gates nothing. `Store.prune below` removes the receipts
under a generation. A pruned store applies a command exactly when the
unpruned store does (`prune_applied_same`) and reaches the same journal
(`prune_journal_same`): the only change is that a retry of a pruned operation
is refused with the journal's head instead of answered from its receipt
(`old_operation_never_applied`). Pruning up to the journal's generation
leaves only the current operation's receipt (`superseded_receipts_pruned`).

**Verifier keys.** A guard verifies a lease, and a controller verifies a
control receipt, against the issuer's public keys. Rotation adds a key and
retires the previous one; the retired key must stay published for as long as
anything signed by it can still be presented. `Keys` is that record: for each
key, the largest expiry of any lease signed with it. A retired key may be
removed (`KeyEvent.prune`) when

* the earliest the true instant can be has reached that largest expiry, so
  every lease it signed has expired, and
* no retained control receipt is signed by it.

The current key is never removed. In every reachable state, every lease ever
signed either has its key still published or can pass no time check at any
qualified reading from now on (`lease_verifiable_or_expired`), and every
retained receipt's key is published (`receipt_verifiable`). A retired key
with no retained receipt can always be pruned by waiting
(`retired_key_prunable`).

**Denial records.** There are three, and none needs its own retention rule.

* The ledger's record that a receipt was made by a denial, and from which
  watermark, is part of the receipt and is pruned with it
  (`Hub.Authority.Prune`).
* The issuer's record of a denial it applied is one of its control receipts,
  above.
* A guard's record that it saw a generation denied is one flag in its floor.
  A newer lease raises the floor and clears the flag, and every lease of the
  denied generation is then refused as older than the floor
  (`denial_outlives_its_flag`). The floor itself is one record per key and is
  never pruned while the key's guard exists:
  `Verifier.floorless_accepts_older_epoch` is what happens otherwise.

**What backs each guard.** `guards`. The key prune reads the issuer's own
receipt store in the same write, and a clock reading against a recorded
expiry.

## Theorems

* `run_control_advances`: an applied control command moves the journal to a
  strictly later generation, the command's own.
* `Store.Wf.apply`: every receipt is at or below the journal's generation, always.
* `old_operation_never_applied`: a control operation at or below the journal's
  generation is never applied, receipt or no receipt.
* `prune_applied_same`: a pruned store applies a command exactly when the unpruned store does.
* `prune_journal_same`: a pruned store reaches the same journal as the unpruned one.
* `prune_keeps_current`: pruning up to the journal's generation keeps the
  current operation's receipt.
* `superseded_receipts_pruned`: pruning up to the journal's generation leaves
  only receipts of that generation.
* `Keys.Inv.init`, `Keys.Inv.step`, `Keys.Inv.reach`: the key record's invariant
  holds in every reachable state.
* `lease_verifiable_or_expired`: every signed lease has its key published or can
  no longer pass a time check.
* `receipt_verifiable`: every retained receipt's key is published.
* `current_key_kept`: pruning never removes the current key.
* `live_key_not_prunable`: a key with an unexpired lease is not prunable at any qualified reading.
* `retired_key_prunable`: a retired key with no retained receipt can always be pruned.
* `denial_outlives_its_flag`: after a newer lease raises the floor, leases of a
  denied generation are still refused.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Authority.Reclaim

open Hub.Authority.Issuer

/-! ## The issuer's control receipts -/

/-- The publication a control command carries; an issuance carries none. -/
def controlOf : Command → Option Publication
  | .publish p _ => some p
  | .denyGap p _ _ => some p
  | .issue _ _ _ _ _ _ => none

/-- The issuer's durable storage: the journal and the receipts of the
control operations it applied. -/
structure Store where
  /-- The journal: one row. -/
  journal : Journal
  /-- The generation and decision of each applied control operation whose
  receipt is retained. -/
  receipts : List Mark
  deriving DecidableEq, Repr

/-- How the issuer answers a command. -/
inductive Reply where
  /-- The operation has a retained receipt; nothing is judged or written. -/
  | replayed
  /-- The journal accepted the command. -/
  | applied (out : Outcome)
  /-- The journal refused the command. -/
  | refused (why : Refusal)
  deriving DecidableEq, Repr

/-- Whether a retained receipt answers the command. -/
def Store.held (st : Store) (c : Command) : Bool :=
  match controlOf c with
  | some p => decide (p.mark ∈ st.receipts)
  | none => false

/-- The issuer's answer: a retained receipt first, the journal otherwise. -/
def Store.reply (tm : Timing) (st : Store) (c : Command) : Reply :=
  if st.held c then .replayed
  else
    match st.journal.run tm c with
    | .ok out => .applied out
    | .error why => .refused why

/-- The storage after a command: an applied command replaces the journal and,
for a control operation, adds its receipt. -/
def Store.apply (tm : Timing) (st : Store) (c : Command) : Store :=
  match st.reply tm c with
  | .applied out => ⟨out.transition.next, ((controlOf c).map (·.mark)).toList ++ st.receipts⟩
  | _ => st

/-- The storage without the receipts under a generation. The journal is
untouched. -/
def Store.prune (st : Store) (below : Nat) : Store :=
  ⟨st.journal, st.receipts.filter fun m => decide (below ≤ m.generation)⟩

/-- Every receipt is at or below the journal's generation. -/
def Store.Wf (st : Store) : Prop :=
  ∀ m ∈ st.receipts, m.generation ≤ st.journal.generation

/-- An applied control command moves the journal to a strictly later
generation, which is the command's own. -/
theorem run_control_advances {tm : Timing} {j : Journal} {c : Command} {out : Outcome}
    (ran : j.run tm c = .ok out) {p : Publication} (control : controlOf c = some p) :
    j.generation < p.generation ∧ out.transition.next.mark = p.mark := by
  rcases run_cases ran with ⟨q, r, rfl, ok, rfl⟩ | ⟨q, remote, r, rfl, ok, rfl⟩ |
    ⟨_, _, _, _, _, _, rfl, _, _⟩
  · simp only [controlOf, Option.some.injEq] at control
    subst control
    have shaped := ok.1
    have predecessor := ok.2.2.1.1
    simp only [Publication.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at shaped
    exact ⟨by omega, rfl⟩
  · simp only [controlOf, Option.some.injEq] at control
    subst control
    exact ⟨ok.2.2.2.2.1, rfl⟩
  · cases control

/-- A control operation at or below the journal's generation is never
applied, whether or not its receipt is retained: a retry cannot apply a
control decision twice. -/
theorem old_operation_never_applied {tm : Timing} {st : Store} {c : Command} {p : Publication}
    (control : controlOf c = some p) (old : p.generation ≤ st.journal.generation) (out : Outcome) :
    st.reply tm c ≠ .applied out := by
  intro h
  simp only [Store.reply] at h
  split at h
  · cases h
  · cases ran : st.journal.run tm c with
    | error why => simp [ran] at h
    | ok out' =>
      have := (run_control_advances ran control).1
      omega

/-- Every command keeps every receipt at or below the journal's generation. -/
theorem Store.Wf.apply {tm : Timing} {st : Store} (wf : st.Wf) (c : Command) :
    (st.apply tm c).Wf := by
  simp only [Store.apply]
  cases reply : st.reply tm c with
  | replayed => exact wf
  | refused why => exact wf
  | applied out =>
    have ran : st.journal.run tm c = .ok out := by
      simp only [Store.reply] at reply
      split at reply
      · cases reply
      · cases ran : st.journal.run tm c with
        | error why => simp [ran] at reply
        | ok out' =>
          simp only [ran, Reply.applied.injEq] at reply
          rw [reply]
    have grows := (run_monotone ran).1
    intro m member
    simp only [List.mem_append] at member
    rcases member with new | old
    · cases control : controlOf c with
      | none => simp [control] at new
      | some p =>
        simp only [control, Option.map_some, Option.toList, List.mem_singleton] at new
        have same := (run_control_advances ran control).2
        show m.generation ≤ out.transition.next.generation
        rw [new, ← same]
        exact Nat.le_refl _
    · exact Nat.le_trans (wf m old) grows

/-- Pruning receipts changes nothing the issuer applies: a pruned store
applies a command, with the same outcome, exactly when the unpruned store
does. -/
theorem prune_applied_same {tm : Timing} {st : Store} (wf : st.Wf) (below : Nat) (c : Command)
    (out : Outcome) :
    (st.prune below).reply tm c = .applied out ↔ st.reply tm c = .applied out := by
  by_cases held : st.held c = true
  · cases control : controlOf c with
    | none => simp [Store.held, control] at held
    | some p =>
      have member : p.mark ∈ st.receipts := by simpa [Store.held, control] using held
      have old : p.generation ≤ st.journal.generation := wf _ member
      constructor
      · intro h
        exact absurd h (old_operation_never_applied (st := st.prune below) control old out)
      · intro h
        exact absurd h (old_operation_never_applied control old out)
  · have pruned : (st.prune below).held c = false := by
      cases control : controlOf c with
      | none => simp [Store.held, control]
      | some p =>
        have absent : p.mark ∉ st.receipts := by simpa [Store.held, control] using held
        simp only [Store.held, control, Store.prune]
        exact decide_eq_false fun member => absent (List.mem_filter.mp member).1
    have unheld : st.held c = false := by simpa using held
    simp only [Store.reply, pruned, unheld]
    rfl

/-- A pruned store reaches the same journal as the unpruned one, after any
command. -/
theorem prune_journal_same {tm : Timing} {st : Store} (wf : st.Wf) (below : Nat) (c : Command) :
    ((st.prune below).apply tm c).journal = (st.apply tm c).journal := by
  cases reply : st.reply tm c with
  | applied out =>
    have pruned := (prune_applied_same (tm := tm) wf below c out).mpr reply
    simp only [Store.apply, reply, pruned]
  | replayed =>
    have unapplied : ∀ out, (st.prune below).reply tm c ≠ .applied out := fun out h => by
      rw [(prune_applied_same (tm := tm) wf below c out).mp h] at reply
      cases reply
    simp only [Store.apply, reply]
    cases pruned : (st.prune below).reply tm c with
    | applied out => exact absurd pruned (unapplied out)
    | replayed => rfl
    | refused why => rfl
  | refused why =>
    have unapplied : ∀ out, (st.prune below).reply tm c ≠ .applied out := fun out h => by
      rw [(prune_applied_same (tm := tm) wf below c out).mp h] at reply
      cases reply
    simp only [Store.apply, reply]
    cases pruned : (st.prune below).reply tm c with
    | applied out => exact absurd pruned (unapplied out)
    | replayed => rfl
    | refused why => rfl

/-- Pruning up to the journal's generation keeps the receipt of the current
operation: a retry of the newest operation is still answered from its
receipt. -/
theorem prune_keeps_current {st : Store} {below : Nat} (bound : below ≤ st.journal.generation)
    (held : st.journal.mark ∈ st.receipts) : st.journal.mark ∈ (st.prune below).receipts :=
  List.mem_filter.mpr ⟨held, decide_eq_true bound⟩

/-- Pruning up to the journal's generation leaves only receipts of that
generation: every superseded receipt is removed. -/
theorem superseded_receipts_pruned {st : Store} (wf : st.Wf) {m : Mark}
    (member : m ∈ (st.prune st.journal.generation).receipts) :
    m.generation = st.journal.generation := by
  obtain ⟨old, kept⟩ := List.mem_filter.mp member
  have := wf m old
  simp only [decide_eq_true_eq] at kept
  omega

/-! ## Verifier keys -/

/-- One signing key's public record. -/
structure KeyRecord where
  /-- The key's identifier, as leases and receipts name it. -/
  keyId : Nat
  /-- The largest expiry of any lease signed with the key. -/
  lastExpiry : Nat
  deriving DecidableEq, Repr

/-- The issuer's published keys, what was signed with them, and time. -/
structure Keys where
  /-- The true instant. No actor reads it. -/
  instant : Nat
  /-- The key the issuer signs with. -/
  current : KeyRecord
  /-- Keys rotated away from and still published. -/
  retired : List KeyRecord
  /-- The next unused key identifier. -/
  nextId : Nat
  /-- The key of each retained control receipt. -/
  receipts : List Nat
  /-- Bookkeeping: the key and expiry of every lease ever signed. -/
  signed : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- An issuer with its first key and nothing signed. -/
def Keys.init : Keys :=
  { instant := 0, current := ⟨0, 0⟩, retired := [], nextId := 1, receipts := [], signed := [] }

/-- Whether a key is published. -/
def Keys.published (s : Keys) (keyId : Nat) : Prop :=
  keyId = s.current.keyId ∨ ∃ k ∈ s.retired, k.keyId = keyId

/-- One step of the key record. -/
inductive KeyEvent where
  /-- Time passes. -/
  | elapse (seconds : Nat)
  /-- Issuer: sign a lease with this expiry. -/
  | sign (notAfter : Nat)
  /-- Issuer: sign a control receipt and retain it. -/
  | receipt
  /-- Issuer: prune the retained receipt at this position. -/
  | dropReceipt (index : Nat)
  /-- Operator: rotate to a new signing key. -/
  | rotate
  /-- Issuer: stop publishing a retired key. -/
  | prune (keyId : Nat) (r : Reading)
  deriving DecidableEq, Repr

/-- When a step may happen. A retired key is pruned only at a qualified
reading whose lower bound has reached the key's largest expiry, and only when
no retained receipt is signed by it. -/
def Keys.Allowed (s : Keys) : KeyEvent → Prop
  | .prune keyId r =>
    r.Qualified s.instant ∧ keyId ∉ s.receipts ∧
      ∃ k ∈ s.retired, k.keyId = keyId ∧ k.lastExpiry ≤ r.earliest
  | _ => True

/-- Whether a step may happen is decided by evaluating its guard. -/
instance (s : Keys) (e : KeyEvent) : Decidable (s.Allowed e) := by
  cases e <;> unfold Keys.Allowed <;> infer_instance

/-- What a step does. -/
def Keys.apply (s : Keys) : KeyEvent → Keys
  | .elapse seconds => { s with instant := s.instant + seconds }
  | .sign notAfter =>
    { s with current := { s.current with lastExpiry := max s.current.lastExpiry notAfter },
             signed := (s.current.keyId, notAfter) :: s.signed }
  | .receipt => { s with receipts := s.current.keyId :: s.receipts }
  | .dropReceipt index => { s with receipts := s.receipts.eraseIdx index }
  | .rotate => { s with current := ⟨s.nextId, 0⟩, retired := s.current :: s.retired,
                        nextId := s.nextId + 1 }
  | .prune keyId _ => { s with retired := s.retired.filter fun k => decide (k.keyId ≠ keyId) }

/-- One step of the key record. -/
def Keys.Step (s t : Keys) : Prop :=
  ∃ e, s.Allowed e ∧ t = s.apply e

/-- What holds of the key record in every reachable state. -/
structure Keys.Inv (s : Keys) : Prop where
  /-- The current key's identifier was issued. -/
  currentIssued : s.current.keyId < s.nextId
  /-- Every retired key is older than the current one. -/
  older : ∀ k ∈ s.retired, k.keyId < s.current.keyId
  /-- Retired keys have distinct identifiers. -/
  distinct : ∀ k ∈ s.retired, ∀ k' ∈ s.retired, k.keyId = k'.keyId → k = k'
  /-- Every signed lease is covered by its key's record, or has expired. -/
  covered : ∀ x ∈ s.signed,
    (x.1 = s.current.keyId ∧ x.2 ≤ s.current.lastExpiry) ∨
      (∃ k ∈ s.retired, k.keyId = x.1 ∧ x.2 ≤ k.lastExpiry) ∨ x.2 ≤ s.instant
  /-- Every retained receipt's key is published. -/
  receipts : ∀ keyId ∈ s.receipts, s.published keyId

/-- The invariant holds of a new issuer. -/
theorem Keys.Inv.init : Keys.Inv Keys.init :=
  { currentIssued := Nat.zero_lt_one
    older := fun _ m => nomatch m
    distinct := fun _ m => nomatch m
    covered := fun _ m => nomatch m
    receipts := fun _ m => nomatch m }

/-- Every step preserves the invariant. -/
theorem Keys.Inv.step {s t : Keys} (inv : s.Inv) (h : s.Step t) : t.Inv := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | elapse seconds =>
    refine ⟨inv.currentIssued, inv.older, inv.distinct, fun x m => ?_, inv.receipts⟩
    rcases inv.covered x m with c | r | expired
    · exact .inl c
    · exact .inr (.inl r)
    · exact .inr (.inr (Nat.le_trans expired (Nat.le_add_right _ _)))
  | sign notAfter =>
    refine ⟨inv.currentIssued, inv.older, inv.distinct, fun x m => ?_, inv.receipts⟩
    rcases List.mem_cons.mp m with rfl | old
    · exact .inl ⟨rfl, Nat.le_max_right _ _⟩
    · rcases inv.covered x old with c | r | expired
      · exact .inl ⟨c.1, Nat.le_trans c.2 (Nat.le_max_left _ _)⟩
      · exact .inr (.inl r)
      · exact .inr (.inr expired)
  | receipt =>
    refine ⟨inv.currentIssued, inv.older, inv.distinct, inv.covered, fun keyId m => ?_⟩
    rcases List.mem_cons.mp m with rfl | old
    · exact .inl rfl
    · exact inv.receipts keyId old
  | dropReceipt index =>
    exact ⟨inv.currentIssued, inv.older, inv.distinct, inv.covered,
      fun keyId m => inv.receipts keyId (List.mem_of_mem_eraseIdx m)⟩
  | rotate =>
    refine ⟨Nat.lt_succ_self _, fun k m => ?_, fun k m k' m' same => ?_, fun x m => ?_,
      fun keyId m => ?_⟩
    · rcases List.mem_cons.mp m with rfl | old
      · exact inv.currentIssued
      · exact Nat.lt_trans (inv.older k old) inv.currentIssued
    · rcases List.mem_cons.mp m with rfl | old <;> rcases List.mem_cons.mp m' with rfl | old'
      · rfl
      · have := inv.older k' old'; omega
      · have := inv.older k old; omega
      · exact inv.distinct k old k' old' same
    · rcases inv.covered x m with c | ⟨k, member, r⟩ | expired
      · exact .inr (.inl ⟨s.current, List.mem_cons_self .., c.1.symm, c.2⟩)
      · exact .inr (.inl ⟨k, List.mem_cons_of_mem _ member, r⟩)
      · exact .inr (.inr expired)
    · rcases inv.receipts keyId m with c | ⟨k, member, r⟩
      · exact .inr ⟨s.current, List.mem_cons_self .., c.symm⟩
      · exact .inr ⟨k, List.mem_cons_of_mem _ member, r⟩
  | prune keyId r =>
    obtain ⟨qualified, unreferenced, k, member, same, expired⟩ := allowed
    have early := Reading.earliest_le_instant qualified
    refine ⟨inv.currentIssued, fun k' m => inv.older k' (List.mem_filter.mp m).1,
      fun a ma b mb => inv.distinct a (List.mem_filter.mp ma).1 b (List.mem_filter.mp mb).1,
      fun x m => ?_, fun id m => ?_⟩
    · rcases inv.covered x m with c | ⟨k', member', same', within⟩ | gone
      · exact .inl c
      · by_cases pruned : k'.keyId = keyId
        · have : k' = k := inv.distinct k' member' k member (pruned.trans same.symm)
          subst this
          refine .inr (.inr ?_)
          show x.2 ≤ s.instant
          omega
        · exact .inr (.inl ⟨k', List.mem_filter.mpr ⟨member', by simpa using pruned⟩, same', within⟩)
      · exact .inr (.inr gone)
    · rcases inv.receipts id m with c | ⟨k', member', same'⟩
      · exact .inl c
      · refine .inr ⟨k', List.mem_filter.mpr ⟨member', ?_⟩, same'⟩
        have differs : k'.keyId ≠ keyId := fun h => unreferenced (by rw [← h, same']; exact m)
        simpa using differs

/-- The invariant holds in every reachable state. -/
theorem Keys.Inv.reach {s : Keys} (run : Star Keys.Step Keys.init s) : s.Inv :=
  Star.invariant (inv := Keys.Inv) (fun _ _ kept h => kept.step h) run Keys.Inv.init

/-- Pruning verifier keys never lets a retained lease go unverifiable: every
lease ever signed either has its key still published, or can pass no time
check at any qualified reading from now on. -/
theorem lease_verifiable_or_expired {s : Keys} (run : Star Keys.Step Keys.init s) {keyId notAfter : Nat}
    (member : (keyId, notAfter) ∈ s.signed) :
    s.published keyId ∨ ∀ r : Reading, r.Qualified s.instant → ¬ r.latest < notAfter := by
  rcases (Keys.Inv.reach run).covered _ member with c | ⟨k, inK, same, _⟩ | expired
  · exact .inl (.inl c.1)
  · exact .inl (.inr ⟨k, inK, same⟩)
  · refine .inr fun r qualified live => ?_
    have := Reading.instant_le_latest qualified
    simp only at expired
    omega

/-- Every retained control receipt's key is published. -/
theorem receipt_verifiable {s : Keys} (run : Star Keys.Step Keys.init s) {keyId : Nat}
    (member : keyId ∈ s.receipts) : s.published keyId :=
  (Keys.Inv.reach run).receipts keyId member

/-- Pruning never removes the current key. -/
theorem current_key_kept (s : Keys) (keyId : Nat) (r : Reading) :
    (s.apply (.prune keyId r)).current = s.current :=
  rfl

/-- A key that signed a lease which has not expired cannot be pruned at any
qualified reading: an expired-looking clock on one side is not enough. -/
theorem live_key_not_prunable {s : Keys} (inv : s.Inv) {k : KeyRecord} (member : k ∈ s.retired)
    (live : s.instant < k.lastExpiry) (r : Reading) : ¬ s.Allowed (.prune k.keyId r) := by
  intro ⟨qualified, _, k', member', same, expired⟩
  have : k' = k := inv.distinct k' member' k member same
  subst this
  have := Reading.earliest_le_instant qualified
  omega

/-- A retired key with no retained receipt can always be pruned: its largest
expiry is a fixed instant, and once it has passed the prune is accepted. -/
theorem retired_key_prunable {s : Keys} {k : KeyRecord} (member : k ∈ s.retired)
    (unreferenced : k.keyId ∉ s.receipts) :
    CanReach Keys.Step (fun t => ∀ k' ∈ t.retired, k'.keyId ≠ k.keyId) s := by
  let waited : Keys := { s with instant := s.instant + k.lastExpiry }
  have elapsed : s.Step waited := ⟨.elapse k.lastExpiry, trivial, rfl⟩
  have pruned : waited.Step (waited.apply (.prune k.keyId (Reading.exact waited.instant))) :=
    ⟨.prune k.keyId (Reading.exact waited.instant),
      ⟨Reading.exact_qualified _, unreferenced, k, member, rfl, by
      show k.lastExpiry ≤ s.instant + k.lastExpiry - 0
      omega⟩, rfl⟩
  refine ⟨_, .tail (.single elapsed) pruned, fun k' m => ?_⟩
  simpa using (List.mem_filter.mp m).2

/-! ## Denial records -/

/-- A guard's denial flag needs no record of its own. After a denial was
observed at a generation and a newer lease then raised the floor and cleared
the flag, every lease of the denied generation or an older one is still
refused, because it is below the floor. -/
theorem denial_outlives_its_flag {tm : Timing} {f denied raised : Verifier.Floor} {m : Mark}
    {r : Reading} (observed : Verifier.observeDenial tm f m r = .ok denied)
    {expected : Verifier.Cohort} {newer : Lease} {purpose : Purpose} {r' : Reading}
    (accepted : Verifier.validate tm denied expected newer purpose r' = .ok raised)
    {old : Lease} (within : old.generation ≤ m.generation)
    (expected' : Verifier.Cohort) (purpose' : Purpose) (r'' : Reading) (after : Verifier.Floor) :
    Verifier.validate tm raised expected' old purpose' r'' ≠ .ok after := by
  obtain ⟨_, rfl⟩ := Verifier.observeDenial_ok_iff.mp observed
  have ok := (Verifier.validate_ok_iff.mp accepted).1
  have above := ok.2.2.2.1
  have later : m.generation < newer.generation := by
    by_cases same : newer.generation = m.generation
    · have flag := (ok.2.2.2.2.1 same).2
      simp [Verifier.Floor.deny] at flag
    · simp only [Verifier.Floor.deny] at above
      omega
  have raisedTo := (Verifier.validate_raises accepted).1
  exact Verifier.older_generation_refused (f := raised) (by omega) expected' purpose' r'' after

/-! ## Guard backing -/

/-- What backs each guard of the reclaim operations. -/
def guards : List Hub.Sql.GuardDecl :=
  [ { transition := "issuer receipt prune", guard := "the journal row is untouched",
      backing := .compareAndSwap, row := "issuer journal (whole row)" },
    { transition := "key prune", guard := "no retained control receipt is signed by the key",
      backing := .lockedRow, row := "issuer receipt store, same write" },
    { transition := "key prune", guard := "the key's largest expiry has passed",
      backing := .stableFact, row := "a retired key signs nothing; its largest expiry is final" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Authority.Reclaim
