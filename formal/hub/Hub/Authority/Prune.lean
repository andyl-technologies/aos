import Hub.Authority.Ledger

/-!
# Pruning ledger receipts and database revisions

The ledger writes one receipt per recorded generation and the database one
revision per reviewed decision. An authority that is blocked and admitted
again for years accumulates both without bound unless something removes
them. This module says what may be removed, and proves that removing it
changes no decision either store will ever make.

**What each store's decisions read.** The ledger judges a request against its
head (generation, decision, whether retired), its reservations, and the
receipt at the request's own generation, which exists only at or below the
head. The database's transactions read the head row and the acknowledgement.
Nothing reads an older record except to answer a retry of the request that
made it.

**The rules.**

* *Ledger.* `Ledger.State.prune below` removes every receipt whose generation
  is under `below`. It is permitted only when `below` is at most the head's
  generation, so the head is always kept: the latest generation and its
  digest never leave. Reservations are never pruned; they are permanent
  ownership.
* *Database.* `Admission.State.prune below` removes every revision whose
  generation is under `below`. It is permitted only when the head is
  acknowledged and `below` is at most the acknowledged generation
  (`Admission.Prunable`). An unacknowledged head is a decision still on its
  way to the ledger and the issuer; nothing under it is removed until it has
  arrived.

The composite of `Hub.Authority.Control` adds one condition to the ledger's
rule, because the issuer may still need a receipt it has not yet applied:
`below` is at most the generation the issuer's journal has reached.

**What pruning cannot do.** A pruned ledger records a request exactly when
the unpruned ledger would (`Ledger.prune_records_same`), and afterwards the
two differ only by the pruned receipts (`Ledger.prune_apply`). So pruning
cannot make the ledger accept an older generation, a fork, or a replay as
something new. The one visible difference is the answer to a retry of a
pruned generation: the unpruned ledger answers `replayed` from the receipt;
the pruned ledger refuses it (`Ledger.pruned_generation_refused`) and returns
its latest watermark, from which the sender sees that its generation is in
the past. The database's transactions are allowed on the pruned rows exactly
when they were allowed before (`Admission.prune_allowed`), and `usable`
answers the same (`Admission.prune_usable`).

**What backs each guard.** The ledger's prune is one write of its durable
object, which processes one request at a time. The database's prune is one
statement that deletes revisions and compares the head row's acknowledged
generation (`guards`).

**What an implementer must do.** Delete receipts and revisions only through
these two operations; never delete the head; keep reservations for ever.
Treat a `stalePredecessor` or `rollback` refusal whose watermark is at or
above the generation sent as "already recorded or superseded", not as an
error to retry.

## Theorems

* `Descending.filter`: keeping any subset of a descending list keeps its order.
* `Ledger.prune_head`, `Ledger.prune_generation`, `Ledger.prune_retired`:
  pruning keeps the head, its generation, and whether it is retired.
* `Ledger.prune_find_kept`, `Ledger.prune_find_pruned`: a kept generation's
  receipt is still found; a pruned generation's is not.
* `Ledger.prune_inv`: pruning preserves the ledger's invariant.
* `Ledger.prune_judge_kept`: a request at a kept generation is judged exactly as before.
* `Ledger.pruned_generation_refused`: a request at a pruned generation is refused.
* `Ledger.prune_records_same`: a pruned ledger records a request exactly when the unpruned one does.
* `Ledger.prune_never_records_older`: a pruned ledger records only above its head.
* `Ledger.unrecorded_changes_nothing`: a request that is not recorded changes nothing.
* `Ledger.prune_apply`: a request applied to a pruned ledger gives the pruned
  result of applying it to the unpruned one.
* `Ledger.prune_keeps_reservations`: pruning removes no reservation.
* `Ledger.prune_all_leaves_head`: pruning up to the head leaves exactly one receipt.
* `Admission.prune_head`, `Admission.prune_desired`, `Admission.prune_retired`:
  pruning keeps the head row.
* `Admission.prune_allowed`: every transaction is allowed after pruning exactly when it was before.
* `Admission.prune_usable`: pruning does not change whether admission is usable.
* `Admission.prune_inv`: pruning preserves the database's invariant.
* `Admission.prune_all_leaves_head`: pruning up to the acknowledged head leaves
  exactly one revision.
* `Admission.unacknowledged_not_prunable`: nothing is pruned while the head is unacknowledged.
* `pruneGuards_backed`: every guard of both prune operations is backed.
* `Ledger.prune_receipts`, `Admission.prune_revisions`: pruning keeps the
  records in order with the same first one.
* `Ledger.judge_congr`: two ledgers that agree on the head, the reservations,
  and the receipt at a request's generation judge it alike.
* `Ledger.recorded_is_kept`: a request the unpruned ledger records is above the
  head, so above every permitted pruning bound.
-/

namespace Hub.Authority

/-- Keeping any subset of a descending list keeps its order. -/
theorem Descending.filter {α : Type} {gen : α → Nat} (keep : α → Bool) : ∀ {records : List α},
    Descending gen records → Descending gen (records.filter keep)
  | [], _ => trivial
  | first :: rest, sorted => by
    simp only [List.filter]
    split
    · refine ⟨fun n member => ?_, Descending.filter keep sorted.2⟩
      exact sorted.1 n (List.mem_filter.mp member).1
    · exact Descending.filter keep sorted.2

namespace Ledger

/-! ## Pruning the ledger -/

/-- The ledger without the receipts whose generation is under `below`.
Reservations are kept. -/
def State.prune (s : State) (below : Nat) : State :=
  ⟨s.receipts.filter (fun r => decide (below ≤ r.generation)), s.reserved⟩

/-- When a prune is permitted: the head is kept. -/
def Prunable (s : State) (below : Nat) : Prop :=
  below ≤ s.generation

/-- Whether a prune is permitted is one comparison. -/
instance (s : State) (below : Nat) : Decidable (Prunable s below) := by
  unfold Prunable; infer_instance

/-- Pruning keeps the receipts in the same order with the same first one. -/
theorem prune_receipts {s : State} {below : Nat} (permitted : Prunable s below) :
    (s.prune below).receipts.head? = s.receipts.head? := by
  obtain ⟨receipts, reserved⟩ := s
  cases receipts with
  | nil => rfl
  | cons first rest =>
    have kept : decide (below ≤ first.generation) = true := by simpa [Prunable, State.generation] using permitted
    simp [State.prune, List.filter, kept]

/-- Pruning keeps the head: the latest generation and its decision. -/
theorem prune_head {s : State} {below : Nat} (permitted : Prunable s below) :
    (s.prune below).head = s.head := by
  simp only [State.head, prune_receipts permitted]

/-- Pruning keeps the ledger's generation. -/
theorem prune_generation {s : State} {below : Nat} (permitted : Prunable s below) :
    (s.prune below).generation = s.generation := by
  obtain ⟨receipts, reserved⟩ := s
  cases receipts with
  | nil => rfl
  | cons first rest =>
    have kept : decide (below ≤ first.generation) = true := by simpa [Prunable, State.generation] using permitted
    simp [State.prune, List.filter, kept, State.generation]

/-- Pruning keeps whether the ledger is retired. -/
theorem prune_retired {s : State} {below : Nat} (permitted : Prunable s below) :
    (s.prune below).retired = s.retired := by
  obtain ⟨receipts, reserved⟩ := s
  cases receipts with
  | nil => rfl
  | cons first rest =>
    have kept : decide (below ≤ first.generation) = true := by simpa [Prunable, State.generation] using permitted
    simp [State.prune, List.filter, kept, State.retired]

/-- Pruning removes no reservation. -/
theorem prune_keeps_reservations (s : State) (below : Nat) :
    (s.prune below).reserved = s.reserved :=
  rfl

/-- A receipt at a kept generation is found after pruning exactly as before. -/
theorem prune_find_kept (s : State) {below generation : Nat} (kept : below ≤ generation) :
    (s.prune below).find generation = s.find generation := by
  obtain ⟨receipts, reserved⟩ := s
  simp only [State.find, State.prune]
  induction receipts with
  | nil => rfl
  | cons first rest ih =>
    by_cases here : first.generation = generation
    · simp [List.filter, here, kept]
    · by_cases stays : below ≤ first.generation
      · simp [List.filter, stays, here, ih]
      · simp [List.filter, stays, here, ih]

/-- No receipt is found at a pruned generation. -/
theorem prune_find_pruned (s : State) {below generation : Nat} (pruned : generation < below) :
    (s.prune below).find generation = none := by
  simp only [State.find, State.prune, List.find?_eq_none, decide_eq_true_eq]
  intro r member same
  have := (List.mem_filter.mp member).2
  simp only [decide_eq_true_eq] at this
  omega

/-- Pruning preserves the ledger's invariant. -/
theorem prune_inv {s : State} (inv : Inv s) (below : Nat) : Inv (s.prune below) :=
  { descending := Descending.filter _ inv.descending
    positive := fun r member => inv.positive r (List.mem_filter.mp member).1
    functional := inv.functional }

/-- Two ledgers that agree on the head, the reservations, and the receipt at
a request's generation judge the request alike. -/
theorem judge_congr {s t : State} {req : Request} (head : t.head = s.head)
    (generation : t.generation = s.generation) (retired : t.retired = s.retired)
    (reserved : t.reserved = s.reserved)
    (found : t.find req.publication.generation = s.find req.publication.generation) :
    judge t req = judge s req := by
  cases req with
  | publish p =>
    simp only [Request.publication] at found
    simp only [judge, State.admit, head, generation, retired, reserved, found]
  | deny p remote =>
    simp only [Request.publication] at found
    have forked : t.forked p = s.forked p := by simp only [State.forked, head]
    simp only [judge, State.admit, head, generation, retired, reserved, found, forked]

/-- A request at a kept generation is judged by the pruned ledger exactly as
by the unpruned one. -/
theorem prune_judge_kept {s : State} {below : Nat} (permitted : Prunable s below) {req : Request}
    (kept : below ≤ req.publication.generation) : judge (s.prune below) req = judge s req :=
  judge_congr (prune_head permitted) (prune_generation permitted) (prune_retired permitted) rfl
    (prune_find_kept s kept)

/-- A request at a pruned generation is refused: it is neither recorded nor
answered as a replay. The sender learns the outcome from the watermark. -/
theorem pruned_generation_refused {s : State} {below : Nat} (permitted : Prunable s below)
    {req : Request} (pruned : req.publication.generation < below) :
    ∃ why, judge (s.prune below) req = .error why := by
  have absent := prune_find_pruned s pruned
  have generation := prune_generation permitted
  simp only [Prunable] at permitted
  cases req with
  | publish p =>
    simp only [Request.publication] at pruned absent
    simp only [judge, absent]
    by_cases shaped : p.wellFormed = true
    · have next : p.generation = p.expectedGeneration + 1 := by
        simp only [Publication.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at shaped
        exact shaped.1
      have stale : ¬ ((s.prune below).generation = p.expectedGeneration ∧
          (s.prune below).head.map (·.decision) = p.expectedDecision) := by
        intro ⟨same, _⟩
        omega
      simp [shaped, stale]
    · simp [shaped]
  | deny p remote =>
    simp only [Request.publication] at pruned absent
    simp only [judge, absent]
    by_cases shaped : p.wellFormed = true
    · by_cases admitted : p.decision.standing = .admitted
      · simp [shaped, admitted]
      · by_cases same : (s.prune below).head = remote
        · have behind : ¬ (s.prune below).generation < p.generation := by omega
          simp [shaped, admitted, same, behind]
        · simp [shaped, admitted, same]
    · simp [shaped]

/-- A request the unpruned ledger records has a generation above the head,
so it is at a kept generation. -/
theorem recorded_is_kept {s : State} {below : Nat} (permitted : Prunable s below) {req : Request}
    (h : judge s req = .ok .recorded) : below ≤ req.publication.generation := by
  have := (recorded_advances h).1
  simp only [Prunable] at permitted
  omega

/-- Pruning changes nothing the ledger will ever record: a pruned ledger
records a request exactly when the unpruned ledger does. No older generation,
fork, or replay becomes recordable by pruning. -/
theorem prune_records_same {s : State} {below : Nat} (permitted : Prunable s below)
    (req : Request) :
    judge (s.prune below) req = .ok .recorded ↔ judge s req = .ok .recorded := by
  by_cases kept : below ≤ req.publication.generation
  · rw [prune_judge_kept permitted kept]
  · constructor
    · intro h
      obtain ⟨why, refused⟩ := pruned_generation_refused permitted (Nat.lt_of_not_le kept)
      rw [refused] at h
      cases h
    · intro h
      exact absurd (recorded_is_kept permitted h) kept

/-- A pruned ledger records only above its head: no request for a generation
at or below the latest one is ever recorded, pruned or not. -/
theorem prune_never_records_older {s : State} {below : Nat} (permitted : Prunable s below)
    {req : Request} (h : judge (s.prune below) req = .ok .recorded) :
    s.generation < req.publication.generation :=
  (recorded_advances ((prune_records_same permitted req).mp h)).1

/-- A request that is not recorded changes nothing. -/
theorem unrecorded_changes_nothing {s : State} {req : Request}
    (h : judge s req ≠ .ok .recorded) : apply s req = s := by
  cases verdict : judge s req with
  | error why => exact refusal_changes_nothing verdict
  | ok v =>
    cases v with
    | replayed => exact replay_changes_nothing verdict
    | recorded => exact absurd verdict h

/-- Pruning commutes with every request: applying a request to the pruned
ledger gives the pruned result of applying it to the unpruned ledger. The two
histories differ by the pruned receipts and nothing else, for ever. -/
theorem prune_apply {s : State} {below : Nat} (permitted : Prunable s below) (req : Request) :
    apply (s.prune below) req = (apply s req).prune below := by
  by_cases verdict : judge s req = .ok .recorded
  · have kept := recorded_is_kept permitted verdict
    have stays : decide (below ≤ (Receipt.mk req.publication.mark req.bridged).generation) = true :=
      decide_eq_true kept
    simp only [apply, verdict, (prune_records_same permitted req).mpr verdict]
    simp only [State.record, State.prune, List.filter, stays]
  · have pruned : judge (s.prune below) req ≠ .ok .recorded := fun h =>
      verdict ((prune_records_same permitted req).mp h)
    rw [unrecorded_changes_nothing pruned, unrecorded_changes_nothing verdict]

/-- Pruning up to the head leaves exactly the head: every superseded receipt
is removed by the largest permitted prune. -/
theorem prune_all_leaves_head {s : State} (inv : Inv s) {head : Receipt} {rest : List Receipt}
    (shape : s.receipts = head :: rest) : (s.prune s.generation).receipts = [head] := by
  obtain ⟨receipts, reserved⟩ := s
  simp only at shape
  subst shape
  have gone : rest.filter (fun r => decide (head.generation ≤ r.generation)) = [] :=
    List.filter_eq_nil_iff.mpr fun r member => by
      have := inv.descending.1 r member
      simp only [decide_eq_true_eq]
      omega
  simp only [State.prune, State.generation, List.filter, Nat.le_refl, decide_true]
  exact congrArg (List.cons head) gone

end Ledger

namespace Admission

/-! ## Pruning the database's revisions -/

/-- The admission rows without the revisions whose generation is under
`below`. The acknowledgement is kept. -/
def State.prune (s : State) (below : Nat) : State :=
  ⟨s.revisions.filter (fun m => decide (below ≤ m.generation)), s.acked⟩

/-- When a prune is permitted: the head is acknowledged and is kept. -/
def Prunable (s : State) (below : Nat) : Prop :=
  ∃ w, s.acked = some w ∧ below ≤ w.generation

/-- Whether a prune is permitted is decided from the acknowledgement. -/
instance (s : State) (below : Nat) : Decidable (Prunable s below) :=
  match h : s.acked with
  | none => isFalse (by intro ⟨w, acked, _⟩; rw [h] at acked; cases acked)
  | some w =>
    if bound : below ≤ w.generation then isTrue ⟨w, h, bound⟩
    else isFalse (by
      intro ⟨w', acked, within⟩
      rw [h] at acked
      cases acked
      exact bound within)

/-- Nothing is pruned while the head is unacknowledged: a decision still on
its way to the ledger keeps every revision under it. -/
theorem unacknowledged_not_prunable {s : State} (pending : s.acked = none) (below : Nat) :
    ¬ Prunable s below := by
  intro ⟨w, acked, _⟩
  rw [pending] at acked
  cases acked

/-- Pruning keeps the first revision. -/
theorem prune_revisions {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below) :
    (s.prune below).revisions.head? = s.revisions.head? := by
  obtain ⟨w, acked, within⟩ := permitted
  have head := inv.acked w acked
  obtain ⟨revisions, ack⟩ := s
  cases revisions with
  | nil => rfl
  | cons first rest =>
    simp only [State.head, List.head?_cons, Option.some.injEq] at head
    have kept : decide (below ≤ first.generation) = true := by simpa [head] using within
    simp [State.prune, List.filter, kept]

/-- Pruning keeps the desired head. -/
theorem prune_head {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below) :
    (s.prune below).head = s.head :=
  prune_revisions inv permitted

/-- Pruning keeps the desired generation. -/
theorem prune_desired {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below) :
    (s.prune below).desired = s.desired := by
  simp only [State.desired, prune_head inv permitted]

/-- Pruning keeps whether the head is retired. -/
theorem prune_retired {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below) :
    (s.prune below).retired = s.retired := by
  simp only [State.retired, prune_head inv permitted]

/-- Pruning changes no decision of any transaction: every decide,
acknowledge, and adopt is allowed on the pruned rows exactly when it was
allowed before. -/
theorem prune_allowed {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below)
    (e : Event) : Allowed (s.prune below) e ↔ Allowed s e := by
  cases e <;>
    simp only [Allowed, prune_head inv permitted, prune_desired inv permitted,
      prune_retired inv permitted]

/-- Pruning does not change whether admission is usable, for any fresh
watermark. -/
theorem prune_usable {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below)
    (fresh : Option Mark) : usable (s.prune below) fresh = usable s fresh := by
  have head := prune_head inv permitted
  have acked : (s.prune below).acked = s.acked := rfl
  simp only [usable, head, acked]

/-- Pruning preserves the database's invariant. -/
theorem prune_inv {s : State} (inv : Inv s) {below : Nat} (permitted : Prunable s below) :
    Inv (s.prune below) :=
  { descending := Descending.filter _ inv.descending
    positive := fun m member => inv.positive m (List.mem_filter.mp member).1
    acked := fun w acked => by
      rw [prune_head inv permitted]
      exact inv.acked w acked }

/-- Pruning up to the acknowledged head leaves exactly the head: every
superseded revision is removed by the largest permitted prune. -/
theorem prune_all_leaves_head {s : State} (inv : Inv s) {head : Mark} {rest : List Mark}
    (shape : s.revisions = head :: rest) : (s.prune head.generation).revisions = [head] := by
  obtain ⟨revisions, acked⟩ := s
  simp only at shape
  subst shape
  have gone : rest.filter (fun m => decide (head.generation ≤ m.generation)) = [] :=
    List.filter_eq_nil_iff.mpr fun m member => by
      have := inv.descending.1 m member
      simp only [decide_eq_true_eq]
      omega
  simp only [State.prune, List.filter, Nat.le_refl, decide_true]
  rw [gone]

end Admission

/-! ## Guard backing -/

/-- What backs each guard of the two prune operations. -/
def pruneGuards : List Hub.Sql.GuardDecl :=
  [ { transition := "ledger prune", guard := "the head is kept",
      backing := .lockedRow, row := "ledger object input gate" },
    { transition := "database prune", guard := "the head is acknowledged and is kept",
      backing := .compareAndSwap,
      row := "storage_authority_admission_heads.acknowledged_generation" } ]

/-- Every guard of both prune operations is backed. -/
theorem pruneGuards_backed : Hub.Sql.allBacked pruneGuards = true := by
  decide

end Hub.Authority
