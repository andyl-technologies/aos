import Hub.Publish.Publication

/-!
# Registry publication: what always holds

The invariant of `Hub.Publish.Publication` and the safety properties that
follow from it. Every theorem here is about every reachable state, so it holds
for every interleaving of publishers, recovery, late pointer writes, and
crashes. A crash is not an event: a publisher holds nothing but its token, and
everything it did is in the rows.

## The four properties

**No partial publication is discoverable.** A publication becomes the head in
the `commit` step and in no other (`head_moves_only_by_commit`). That step
requires, and so leaves, every declared object recorded present on every
required placement and every required placement's watermark naming the
publication with its pointers physically installed
(`commit_installs_everywhere`). Afterwards the head always has its objects
(`head_complete`), and a placement that serves mutable paths physically holds
the head's pointers with no write in transit (`served_pointers_are_head`). A
placement whose watermark is pending serves nothing (`pending_not_served`).

**One pointer writer.** At most one publication is in the pointer phase
(`one_pointer_phase`), another publication cannot take the slot while it is
held (`slot_blocks_others`), and a holder whose publication was failed by
recovery finds its token dead (`expired_holder_refused`,
`stale_token_refused`).

**The head never goes backward.** The head moves only to a child of the
current head (`commit_advances_to_child`), a publication that failed or was
retired is never the head again (`finished_never_head`), and no publication is
`ready` without being the head (`no_ready_non_head`), so nothing can be
overtaken by a sibling (`stale_sibling_refused`).

**Failure leaves the previous state serving.** Failing a publication leaves
the head alone and touches only the placements it had finalized
(`failed_keeps_serving`); the watermark records what to put back before any
pointer byte is sent (`begin_records_previous`); recovery puts exactly that
back (`restore_reinstates`); and once the slot is released no watermark names
the failed publication (`failure_leaves_no_trace`).

## Theorems

* `Inv.initial`, `Inv.create` ... `Inv.retire`, `Inv.step`, `Inv.reach`: the
  invariant holds initially, is preserved by each event, and so holds in every
  reachable state.
* `no_ready_non_head`: a `ready` publication is the head.
* `one_pointer_phase`: two publications writing pointers are one publication.
* `slot_blocks_others`: the slot's holder excludes every other publication.
* `head_complete`: the head has every declared object on every required
  placement.
* `served_pointers_are_head`: a servable placement physically holds the head's
  pointers and has no pointer write in transit.
* `pending_not_served`: a placement with a pending watermark is not servable.
* `commit_installs_everywhere`: the commit step leaves every required
  placement servable with the new head's pointers.
* `commit_replay_is_noop`: committing the publication that already is the
  head is accepted and changes nothing.
* `head_moves_only_by_commit`: no other step changes the head.
* `commit_advances_to_child`: the new head's parent is the old head.
* `over_stays`: a failed or retired publication stays failed or retired.
* `finished_never_head`: a failed or retired publication is never the head.
* `stale_sibling_refused`: a publication whose parent is not the head can
  neither open its pointer phase nor commit.
* `stale_token_refused`: a pointer-phase step with a token that is not the
  slot's epoch is refused.
* `expired_holder_refused`: after recovery fails a publication, its holder's
  token no longer holds.
* `failed_keeps_serving`: failing a publication keeps the head and every
  watermark that did not name it.
* `begin_records_previous`: opening a placement's advance records what was
  installed.
* `restore_reinstates`: finishing a restore reinstalls exactly what was
  recorded.
* `failure_leaves_no_trace`: a failed publication that released the slot is
  named by no watermark.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The head is a `ready` publication. -/
  head_ready : ∀ id, s.head = some id → s.phase id = some .ready
  /-- A `ready` publication is the head. -/
  ready_head : ∀ id, s.phase id = some .ready → s.head = some id
  /-- The slot's holder is writing pointers, or failed and not yet restored. -/
  slot_phase : ∀ id, s.slot = some id →
    s.phase id = some .writingPointers ∨ s.phase id = some .failed
  /-- A publication writing pointers holds the slot. -/
  writing_slot : ∀ id, s.phase id = some .writingPointers → s.slot = some id
  /-- A watermark is pending only for the slot's holder, on a placement the
  holder requires. -/
  pending_slot : ∀ p id, (s.wm p).pending = some id →
    s.slot = some id ∧ p ∈ (s.pubs id).required
  /-- A pending watermark names no installed publication. -/
  exclusive : ∀ p id, (s.wm p).pending = some id → (s.wm p).mutable = none
  /-- A pointer write is in transit only to a placement whose watermark is
  pending. -/
  op_pending : ∀ p o, s.op p = some o → (s.wm p).pending ≠ none
  /-- The pointers physically on a placement are those of the publication its
  watermark names as installed. -/
  mutable_pointer : ∀ p id, (s.wm p).mutable = some id → s.pointer p = some id
  /-- A watermark names as installed only a publication that reached the
  pointer phase and did not fail. -/
  mutable_phase : ∀ p id, (s.wm p).mutable = some id →
    s.phase id = some .writingPointers ∨ s.phase id = some .ready ∨
      s.phase id = some .retired
  /-- A publication still writing pointers is installed only on placements it
  requires. -/
  mutable_required : ∀ p id, (s.wm p).mutable = some id →
    s.phase id = some .writingPointers → p ∈ (s.pubs id).required
  /-- A watermark's restore slot names a publication that was a head. -/
  restore_phase : ∀ p id, (s.wm p).restore = some id →
    s.phase id = some .ready ∨ s.phase id = some .retired
  /-- A publication in or past the pointer phase has every declared object
  recorded present on every required placement. -/
  immutables : ∀ id, s.phase id = some .writingPointers ∨ s.phase id = some .ready →
    complete (s.pubs id)
  /-- Only the registry's placements have watermarks. -/
  wm_placed : ∀ p, p ∉ s.placements → s.wm p = ⟨none, none, none⟩

/-- A registry with no publication satisfies the invariant. -/
theorem Inv.initial (placements : List Nat) : Inv (State.initial placements) := by
  constructor <;> simp [State.initial, complete]

/-! ## Preservation -/

/-- `create` preserves the invariant. -/
theorem Inv.create {s : State} (inv : Inv s) {id parent required now : _}
    (allowed : Allowed s (.create id parent required now)) :
    Inv (apply tm s (.create id parent required now)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `declare` preserves the invariant. -/
theorem Inv.declare {s : State} (inv : Inv s) {id o : _}
    (allowed : Allowed s (.declare id o)) : Inv (apply tm s (.declare id o)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `present` preserves the invariant. -/
theorem Inv.present {s : State} (inv : Inv s) {id p o : _}
    (allowed : Allowed s (.present id p o)) : Inv (apply tm s (.present id p o)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `openPointers` preserves the invariant. -/
theorem Inv.openPointers {s : State} (inv : Inv s) {id now : _}
    (allowed : Allowed s (.openPointers id now)) : Inv (apply tm s (.openPointers id now)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `renew` preserves the invariant. -/
theorem Inv.renew {s : State} (inv : Inv s) {id token now : _}
    (allowed : Allowed s (.renew id token now)) : Inv (apply tm s (.renew id token now)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, holds] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `beginAdvance` preserves the invariant. -/
theorem Inv.beginAdvance {s : State} (inv : Inv s) {id token p : _}
    (allowed : Allowed s (.beginAdvance id token p)) :
    Inv (apply tm s (.beginAdvance id token p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, holds] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `dispatch` preserves the invariant. -/
theorem Inv.dispatch {s : State} (inv : Inv s) {id token p : _}
    (allowed : Allowed s (.dispatch id token p)) : Inv (apply tm s (.dispatch id token p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, holds] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `land` preserves the invariant. -/
theorem Inv.land {s : State} (inv : Inv s) {p : _}
    (allowed : Allowed s (.land p)) : Inv (apply tm s (.land p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  obtain ⟨v, hv⟩ := allowed
  have busy := i7 p _ hv
  cases pending : (s.wm p).pending with
  | none => exact absurd pending busy
  | some x =>
    have clear := i6 p x pending
    constructor <;> simp only [apply, hv] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `lose` preserves the invariant. -/
theorem Inv.lose {s : State} (inv : Inv s) {p : _}
    (allowed : Allowed s (.lose p)) : Inv (apply tm s (.lose p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  obtain ⟨v, hv⟩ := allowed
  constructor <;> simp only [apply, hv] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `settle` preserves the invariant. -/
theorem Inv.settle {s : State} (inv : Inv s) {p : _}
    (allowed : Allowed s (.settle p)) : Inv (apply tm s (.settle p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `finalize` preserves the invariant. -/
theorem Inv.finalize {s : State} (inv : Inv s) {id token p : _}
    (allowed : Allowed s (.finalize id token p)) : Inv (apply tm s (.finalize id token p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, holds] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `commit` preserves the invariant. -/
theorem Inv.commit {s : State} (inv : Inv s) {id token : _}
    (allowed : Allowed s (.commit id token)) : Inv (apply tm s (.commit id token)) := by
  by_cases head : s.head = some id
  · simpa [apply, head] using inv
  · obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
    simp only [Allowed, holds] at allowed
    have allowed := allowed.resolve_left head
    constructor <;> simp only [apply, head, ↓reduceIte] <;>
      (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `abort` preserves the invariant. -/
theorem Inv.abort {s : State} (inv : Inv s) {id token : _}
    (allowed : Allowed s (.abort id token)) : Inv (apply tm s (.abort id token)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, holds] at allowed
  constructor <;> simp only [apply, failed] <;> (try grind [setPhase])

/-- `expire` preserves the invariant. -/
theorem Inv.expire {s : State} (inv : Inv s) {id now : _}
    (allowed : Allowed s (.expire id now)) : Inv (apply tm s (.expire id now)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, overdue] at allowed
  constructor <;> simp only [apply, failed] <;> (try grind [setPhase])

/-- `restoreDispatch` preserves the invariant. -/
theorem Inv.restoreDispatch {s : State} (inv : Inv s) {id p : _}
    (allowed : Allowed s (.restoreDispatch id p)) : Inv (apply tm s (.restoreDispatch id p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `restoreFinish` preserves the invariant. -/
theorem Inv.restoreFinish {s : State} (inv : Inv s) {id p : _}
    (allowed : Allowed s (.restoreFinish id p)) : Inv (apply tm s (.restoreFinish id p)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `release` preserves the invariant. -/
theorem Inv.release {s : State} (inv : Inv s) {id : _}
    (allowed : Allowed s (.release id)) : Inv (apply tm s (.release id)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- `retire` preserves the invariant. -/
theorem Inv.retire {s : State} (inv : Inv s) {id : _}
    (allowed : Allowed s (.retire id)) : Inv (apply tm s (.retire id)) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed] at allowed
  constructor <;> simp only [apply] <;> (try grind [failed, setPub, setPhase, setWm, setOp])

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | create => exact inv.create allowed
  | declare => exact inv.declare allowed
  | present => exact inv.present allowed
  | openPointers => exact inv.openPointers allowed
  | renew => exact inv.renew allowed
  | beginAdvance => exact inv.beginAdvance allowed
  | dispatch => exact inv.dispatch allowed
  | land => exact inv.land allowed
  | lose => exact inv.lose allowed
  | settle => exact inv.settle allowed
  | finalize => exact inv.finalize allowed
  | commit => exact inv.commit allowed
  | abort => exact inv.abort allowed
  | expire => exact inv.expire allowed
  | restoreDispatch => exact inv.restoreDispatch allowed
  | restoreFinish => exact inv.restoreFinish allowed
  | release => exact inv.release allowed
  | retire => exact inv.retire allowed

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## No partial publication is discoverable -/

/-- A `ready` publication is the head: there is no state in which a
publication is ready and waiting to become current. -/
theorem no_ready_non_head {s : State} (inv : Inv s) {id : Nat}
    (ready : s.phase id = some .ready) : s.head = some id :=
  inv.ready_head id ready

/-- The head has every declared object recorded present on every required
placement. -/
theorem head_complete {s : State} (inv : Inv s) {id : Nat} (head : s.head = some id) :
    complete (s.pubs id) :=
  inv.immutables id (.inr (inv.head_ready id head))

/-- A placement that serves mutable paths physically holds the head's
pointers, and no pointer write is in transit to it. -/
theorem served_pointers_are_head {s : State} (inv : Inv s) {p : Nat} (served : servable s p) :
    s.pointer p = s.head ∧ s.op p = none := by
  obtain ⟨isSome, named⟩ := served
  cases head : s.head with
  | none => simp [head] at isSome
  | some id =>
    rw [head] at named
    refine ⟨inv.mutable_pointer p id named, ?_⟩
    cases op : s.op p with
    | none => rfl
    | some o =>
      have busy := inv.op_pending p o op
      cases pending : (s.wm p).pending with
      | none => exact absurd pending busy
      | some x =>
        have clear := inv.exclusive p x pending
        simp [named] at clear

/-- A placement whose watermark is pending serves no mutable path. -/
theorem pending_not_served {s : State} (inv : Inv s) {p id : Nat}
    (pending : (s.wm p).pending = some id) : ¬ servable s p := by
  rintro ⟨isSome, named⟩
  have clear := inv.exclusive p id pending
  rw [clear] at named
  simp [← named] at isSome

/-- The commit step leaves the publication the head, with every declared
object on every required placement, and every required placement servable
with the publication's pointers physically installed. -/
theorem commit_installs_everywhere {s : State} (inv : Inv s) {id token : Nat}
    (allowed : Allowed s (.commit id token)) (fresh : s.head ≠ some id) :
    (apply tm s (.commit id token)).head = some id ∧
      complete ((apply tm s (.commit id token)).pubs id) ∧
      ∀ p ∈ ((apply tm s (.commit id token)).pubs id).required,
        servable (apply tm s (.commit id token)) p ∧
          (apply tm s (.commit id token)).pointer p = some id := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  simp only [Allowed, holds] at allowed
  have allowed := allowed.resolve_left fresh
  simp only [apply, fresh, ↓reduceIte, servable]
  grind

/-- A commit of the publication that already is the head changes nothing: a
caller that lost the reply can send it again, and there is no second
commit. -/
theorem commit_replay_is_noop {s : State} {id : Nat} (head : s.head = some id) (token : Nat) :
    Allowed s (.commit id token) ∧ apply tm s (.commit id token) = s := by
  simp [Allowed, apply, head]

/-- Only the commit step changes the head. -/
theorem head_moves_only_by_commit {s : State} {e : Event}
    (moved : (apply tm s e).head ≠ s.head) : ∃ id token, e = .commit id token := by
  cases e <;> simp only [apply, failed] at moved <;> (try split at moved) <;> simp_all

/-! ## The head never goes backward -/

/-- The commit step moves the head to a publication created against the head
it replaces. -/
theorem commit_advances_to_child {s : State} {id token : Nat}
    (allowed : Allowed s (.commit id token)) (fresh : s.head ≠ some id) :
    (s.pubs id).parent = s.head ∧ (apply tm s (.commit id token)).head = some id := by
  simp only [Allowed] at allowed
  have allowed := allowed.resolve_left fresh
  simp only [apply, fresh, ↓reduceIte]
  exact ⟨allowed.2.1, trivial⟩

/-- A failed or retired publication stays failed or retired through every
step. -/
theorem over_stays {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {id : Nat}
    (over : s.phase id = some .failed ∨ s.phase id = some .retired) :
    (apply tm s e).phase id = some .failed ∨ (apply tm s e).phase id = some .retired := by
  have notHead := inv.head_ready id
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [holds, overdue, setPhase]

/-- A publication that failed or was retired is never the head again, however
the run continues. -/
theorem finished_never_head {s t : State} (run : Star (Step tm) s t) (inv : Inv s) {id : Nat}
    (over : s.phase id = some .failed ∨ s.phase id = some .retired) : t.head ≠ some id := by
  have both : Inv t ∧ (t.phase id = some .failed ∨ t.phase id = some .retired) := by
    induction run with
    | refl => exact ⟨inv, over⟩
    | tail _ step ih =>
      obtain ⟨e, allowed, rfl⟩ := step
      exact ⟨ih.1.step ⟨e, allowed, rfl⟩, over_stays ih.1 allowed ih.2⟩
  intro head
  have := both.1.head_ready id head
  grind

/-- A publication whose parent is no longer the head can neither open its
pointer phase nor commit: a sibling of a committed publication is refused. -/
theorem stale_sibling_refused {s : State} {id : Nat} (stale : (s.pubs id).parent ≠ s.head)
    (notHead : s.head ≠ some id) (token now : Nat) :
    ¬ Allowed s (.commit id token) ∧ ¬ Allowed s (.openPointers id now) := by
  simp only [Allowed]
  grind

/-! ## One pointer writer -/

/-- Two publications in the pointer phase are one publication. -/
theorem one_pointer_phase {s : State} (inv : Inv s) {a b : Nat}
    (ha : s.phase a = some .writingPointers) (hb : s.phase b = some .writingPointers) : a = b := by
  have := inv.writing_slot a ha
  have := inv.writing_slot b hb
  grind

/-- While one publication holds the slot, no other can open its pointer
phase, whatever any clock reads. -/
theorem slot_blocks_others {s : State} {a b : Nat} (held : s.slot = some a) (now : Nat) :
    ¬ Allowed s (.openPointers b now) := by
  simp only [Allowed]
  grind

/-- A pointer-phase step that carries a token other than the slot's epoch is
refused. -/
theorem stale_token_refused {s : State} {id token : Nat} (stale : token ≠ s.epoch)
    (notHead : s.head ≠ some id) (p now : Nat) :
    ¬ Allowed s (.renew id token now) ∧ ¬ Allowed s (.beginAdvance id token p) ∧
      ¬ Allowed s (.dispatch id token p) ∧ ¬ Allowed s (.finalize id token p) ∧
      ¬ Allowed s (.commit id token) := by
  simp only [Allowed, holds]
  grind

/-- After recovery fails a publication, the token its holder was given no
longer holds the slot. -/
theorem expired_holder_refused {s : State} {id token now : Nat} (held : holds s id token) :
    ¬ holds (apply tm s (.expire id now)) id token := by
  simp only [holds, apply, failed] at *
  grind

/-! ## Failure leaves the previous state serving -/

/-- Failing a publication leaves the head alone, and leaves every watermark
that did not name it, and every pointer in every store, as it was. -/
theorem failed_keeps_serving (s : State) (id : Nat) :
    (failed s id).head = s.head ∧ (failed s id).pointer = s.pointer ∧
      ∀ p, (s.wm p).mutable ≠ some id → (failed s id).wm p = s.wm p := by
  simp only [failed]
  grind

/-- Opening a placement's advance records, in the same write, the publication
whose pointers were installed there. -/
theorem begin_records_previous (s : State) (id token p : Nat) :
    (apply tm s (.beginAdvance id token p)).wm p = ⟨none, some id, (s.wm p).mutable⟩ := by
  simp [apply, setWm]

/-- Finishing a restore sets the watermark back to the recorded publication,
whose pointers are physically installed again. -/
theorem restore_reinstates {s : State} {id p : Nat} (allowed : Allowed s (.restoreFinish id p)) :
    ((apply tm s (.restoreFinish id p)).wm p).mutable = (s.wm p).restore ∧
      (apply tm s (.restoreFinish id p)).pointer p = (s.wm p).restore := by
  simp only [Allowed] at allowed
  simp [apply, setWm, allowed.2.2.2]

/-- A failed publication that no longer holds the slot is named by no
watermark, pending or installed. -/
theorem failure_leaves_no_trace {s : State} (inv : Inv s) {id : Nat}
    (failed : s.phase id = some .failed) (released : s.slot ≠ some id) (p : Nat) :
    (s.wm p).pending ≠ some id ∧ (s.wm p).mutable ≠ some id := by
  have := inv.pending_slot p id
  have := inv.mutable_phase p id
  grind

end Hub.Publish.Publication
