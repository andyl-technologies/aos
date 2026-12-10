import Hub.Publish.RegistryLivenessSteps

/-!
# One registry: getting ready to publish

A registry can take a new publication when its pointer slot is free and its
write authority has an effective writer. This module proves that every
registry whose authority row was not removed can get there by itself
(`can_make_ready`), whatever was abandoned before. `Hub.Publish.RegistryLiveness`
continues from that state.

## The run

1. **Finish a frozen stage's pointer phase.** A stage that is frozen while its
   publication writes pointers cannot be failed, so recovery cannot free the
   slot under it. It does not need to: the publication holds the slot against
   the current head with every object in place, so its pointers can be
   installed from wherever they stopped and it can be committed
   (`can_commit_holder`). Afterwards the registry is `Calm`: no frozen stage
   is waiting on a pointer phase.
2. **Free the slot.** In a calm registry every background step of the
   publication rows is a transaction of the registry (`lift_auto`): failing a
   publication at its deadline records the failure in the release chain and,
   for a draft stage's publication, on the stage; releasing the slot clears
   the index's busy flag; retiring closes the ticket. So the recovery run of
   `Hub.Publish.Publication.can_free_slot` is a run of the registry
   (`can_free_slot_calm`).
3. **Restore the writer, if there is none.** A writer stops being effective
   when its placement degrades or its write spec changes, and a change of
   writer needs no write in flight. Recovery retires every publication in
   flight (`can_drain`), the remaining tickets are closed
   (`can_close_tickets`), and the authority row is taken through a full
   change of writer: repair a placement, request it, raise every floor,
   record the fence, confirm (`can_install_writer`).

A registry that already has an effective writer skips step 3, and its
publications in flight are left alone.

## What the run keeps

`Frame`: the channel row, whether the authority row is removed, and the
stage's state are the same before and after.

## Theorems

* `Frame.refl`, `Frame.trans`: what a recovery run keeps.
* `undecided_of_open`: the release chain has no verdict on a publication that
  is preparing or writing pointers.
* `can_commit_holder`: the slot's holder can always be committed.
* `lift_auto`, `lift_auto_run`: in a calm registry, background steps of the
  publication rows are transactions of the registry.
* `can_retire_one`: every publication that is not the head can be retired.
* `can_free_slot_calm`: a calm registry can free its pointer slot.
* `can_clear_slot`: every registry can free its pointer slot and become calm;
  the publication that held the slot ends as the head or retired.
* `can_drain`: a calm registry can retire every publication in flight.
* `can_close_tickets`: with no publication in flight, every remaining ticket
  can be closed.
* `lift_free`: authority steps other than closing a ticket are transactions
  of the registry.
* `can_fence`: every floor can be raised to a generation.
* `can_install_writer`: an authority row with no write in flight can be given
  an effective writer at any of its placements.
* `can_make_ready`: every registry whose authority row was not removed can
  reach a state with a free slot and an effective writer.
-/

namespace Hub.Publish.Registry

variable {tm : Timing}

/-- What a recovery run keeps: the channel row, whether the authority row is
removed, and the stage's state. -/
structure Frame (s t : State) : Prop where
  /-- The channel row is the same. -/
  channel : t.channel = s.channel
  /-- The authority row is removed exactly if it was. -/
  removed : t.auth.removed = s.auth.removed
  /-- The stage is in the same state. -/
  stagePhase : t.stage.phase = s.stage.phase

/-- Doing nothing keeps everything. -/
theorem Frame.refl (s : State) : Frame s s := ⟨rfl, rfl, rfl⟩

/-- What two runs keep, both keep. -/
theorem Frame.trans {s t u : State} (first : Frame s t) (second : Frame t u) : Frame s u :=
  ⟨second.channel.trans first.channel, second.removed.trans first.removed,
    second.stagePhase.trans first.stagePhase⟩

/-- No frozen stage is waiting on a pointer phase: a frozen stage's
publication is committed. -/
def Calm (s : State) : Prop :=
  s.stage.phase = some .releasing → s.stage.publication = .ready

/-- The release chain has no verdict on a publication that is preparing or
writing pointers. -/
theorem undecided_of_open {s : State} (inv : Inv s) {id : Nat}
    (open_ : s.pub.phase id = some .preparing ∨ s.pub.phase id = some .writingPointers) :
    s.release.publication id = .preparing := by
  have l3 := inv.links.committed_phase id
  have l4 := inv.links.failed_phase id
  cases verdict : s.release.publication id <;> grind

/-! ## Committing the slot's holder -/

/-- The slot's holder can always be committed: its pointers are installed on
every placement it requires, from wherever an earlier attempt stopped, and it
becomes the head. If it is the stage's publication the stage records the
commit. -/
theorem can_commit_holder {s : State} (inv : Inv s) (wiring : Wiring s) {n token : Nat}
    (held : Publication.holds s.pub n token) :
    ∃ t, Star (Step tm) s t ∧ Frame s t ∧ t.pub.head = some n ∧ t.pub.slot = none ∧
      t.pub.pubs n = s.pub.pubs n ∧ t.pub.placements = s.pub.placements ∧
      t.manifest = s.manifest ∧ t.stagePub = s.stagePub ∧ t.auth.observed = s.auth.observed ∧
      (s.stagePub = some n → t.stage.publication = .ready) ∧
      (∀ p ∈ (s.pub.pubs n).required, Publication.servable t.pub p) := by
  -- Install the pointers on every required placement.
  have listed : ∀ p ∈ (s.pub.pubs n).required,
      p ∈ (s.pub.pubs n).required ∧ p ∈ s.pub.placements :=
    fun p member => ⟨member, wiring.pinned.1 n (by rw [held.2.2]; simp) p member⟩
  obtain ⟨installed, runQ, still, done, _⟩ :=
    q_install_all (ptm := tm.publication) (s.pub.pubs n).required s.pub inv.pub held listed
  let u : State := { s with pub := installed }
  have runU : Star (Step tm) s u := lift_quiet s runQ
  have invU : Inv u := inv.reach runU
  have wiringU : Wiring u := wiring.reach runU inv
  have heldU : Publication.holds u.pub n token := still.holds held
  -- Commit.
  have fresh : u.pub.head ≠ some n := by
    intro isHead
    have := invU.pub.head_ready n isHead
    rw [heldU.2.2] at this
    cases this
  have ok : Publication.Allowed u.pub (.commit n token) :=
    .inr ⟨heldU, wiringU.pinned.2 n heldU.2.2, fun p member => done p (still.pubs ▸ member)⟩
  have ticket : Authority.Allowed u.auth .closeTicket :=
    Nat.lt_of_lt_of_le
      (List.length_pos_of_mem ((invU.tickets.holders n).mpr (.inr (.inl heldU.2.2))))
      invU.tickets.counted
  have busy : Index.Allowed u.index (.publicationEnds true) := by
    have := invU.links.busy_slot
    rw [heldU.1] at this
    exact this
  have undecided : Release.Allowed u.release (.commitPublication n) :=
    undecided_of_open invU (.inr heldU.2.2)
  have finalizing : u.stagePub = some n → Staged.Allowed tm.staged u.stage .commit := by
    intro bound
    have s1 := invU.staged.stage_preparing n bound
    have s3 := invU.staged.stage_ready n bound
    have s4 := invU.staged.stage_failed n bound
    have l3 := invU.links.committed_phase n
    have l4 := invU.links.failed_phase n
    have frozen := wiringU.writing_frozen
    have writing := heldU.2.2
    simp only [Staged.Allowed]
    cases progress : u.stage.publication <;> grind
  have stepT := step_commit (tm := tm) n token fresh ok ticket busy undecided finalizing
  have shape : Publication.apply tm.publication u.pub (.commit n token) =
      { u.pub with
        phase := fun j =>
          if j = n then some .ready
          else if some j = u.pub.head then some .retired
          else u.pub.phase j
        head := some n
        slot := none } := by
    simp only [Publication.apply, fresh, ↓reduceIte]
  refine ⟨_, runU.trans (.single stepT), ⟨rfl, rfl, ?_⟩, by rw [shape], by rw [shape],
    by rw [shape]; exact congrFun still.pubs n, by rw [shape]; exact still.placements, rfl, rfl,
    rfl, ?_, ?_⟩
  · show (if u.stagePub = some n then Staged.apply u.stage .commit else u.stage).phase = _
    split <;> rfl
  · intro bound
    show (if u.stagePub = some n then Staged.apply u.stage .commit else u.stage).publication = _
    have boundU : u.stagePub = some n := bound
    simp only [boundU, ↓reduceIte, Staged.apply]
  · intro p member
    show Publication.servable (Publication.apply tm.publication u.pub (.commit n token)) p
    rw [shape]
    exact ⟨rfl, done p member⟩

/-! ## Background steps -/

/-- In a calm registry a background step of the publication rows is a
transaction of the registry, and the registry stays calm. -/
theorem lift_auto {s : State} (inv : Inv s) (wiring : Wiring s) (calm : Calm s)
    {after : Publication.State} (step : Publication.AutoStep tm.publication s.pub after) :
    ∃ t, Step tm s t ∧ t.pub = after ∧ Calm t ∧ Frame s t := by
  obtain ⟨e, auto, ok, rfl⟩ := step
  cases e <;> simp only [Publication.Auto] at auto
  case land p => exact ⟨_, step_plain (.land p) trivial ok, rfl, calm, ⟨rfl, rfl, rfl⟩⟩
  case lose p => exact ⟨_, step_plain (.lose p) trivial ok, rfl, calm, ⟨rfl, rfl, rfl⟩⟩
  case settle p => exact ⟨_, step_plain (.settle p) trivial ok, rfl, calm, ⟨rfl, rfl, rfl⟩⟩
  case restoreDispatch id p =>
    exact ⟨_, step_plain (.restoreDispatch id p) trivial ok, rfl, calm, ⟨rfl, rfl, rfl⟩⟩
  case restoreFinish id p =>
    exact ⟨_, step_plain (.restoreFinish id p) trivial ok, rfl, calm, ⟨rfl, rfl, rfl⟩⟩
  case expire id now =>
    have was : s.pub.phase id = some .preparing ∨ s.pub.phase id = some .writingPointers := by
      have due := ok
      simp only [Publication.Allowed, Publication.overdue] at due
      grind
    have undecided : Release.Allowed s.release (.failPublication id) := undecided_of_open inv was
    have draft : s.stagePub = some id →
        s.stage.phase = some .draft ∧ s.stage.publication = .preparing := by
      intro bound
      have s1 := inv.staged.stage_preparing id bound
      have s3 := inv.staged.stage_ready id bound
      have s4 := inv.staged.stage_failed id bound
      have s6 := inv.staged.stage_frozen
      have l3 := inv.links.committed_phase id
      have l4 := inv.links.failed_phase id
      have done := inv.stage.released_done
      have gone := wiring.unbound
      have frozen := wiring.writing_frozen
      unfold Calm at calm
      cases progress : s.stage.publication <;>
        rcases phase : s.stage.phase with _ | _ | _ | _ | _ <;> grind
    refine ⟨_, step_expire id now ok undecided draft, rfl, ?_, ⟨rfl, rfl, ?_⟩⟩
    · intro releasing
      by_cases bound : s.stagePub = some id
      · have isDraft := (draft bound).1
        simp only [bound, ↓reduceIte, Staged.apply] at releasing
        rw [isDraft] at releasing
        cases releasing
      · simp only [bound, ↓reduceIte] at releasing ⊢
        exact calm releasing
    · show (if s.stagePub = some id then Staged.apply s.stage .failPublication else s.stage).phase
        = _
      split <;> rfl
  case release id =>
    have busy : Index.Allowed s.index (.publicationEnds false) := by
      have := inv.links.busy_slot
      rw [ok.2.1] at this
      exact this
    exact ⟨_, step_release id ok busy, rfl, calm, ⟨rfl, rfl, rfl⟩⟩
  case retire id =>
    have ticket : Authority.Allowed s.auth .closeTicket :=
      Nat.lt_of_lt_of_le
        (List.length_pos_of_mem ((inv.tickets.holders id).mpr (.inr (.inr ok.1))))
        inv.tickets.counted
    exact ⟨_, step_retire id ok ticket, rfl, calm, ⟨rfl, rfl, rfl⟩⟩

/-- In a calm registry a run of background steps of the publication rows is a
run of the registry. -/
theorem lift_auto_run {s : State} (inv : Inv s) (wiring : Wiring s) (calm : Calm s)
    {start after : Publication.State}
    (run : Star (Publication.AutoStep tm.publication) start after) (from_ : start = s.pub) :
    ∃ t, Star (Step tm) s t ∧ t.pub = after ∧ Calm t ∧ Frame s t := by
  induction run with
  | refl => exact ⟨s, .refl s, from_.symm, calm, .refl s⟩
  | tail _ step ih =>
    obtain ⟨m, runM, pubM, calmM, frameM⟩ := ih
    obtain ⟨t, stepT, pubT, calmT, frameT⟩ :=
      lift_auto (inv.reach runM) (wiring.reach runM inv) calmM (pubM ▸ step)
    exact ⟨t, .tail runM stepT, pubT, calmT, frameM.trans frameT⟩

/-- In a calm registry every publication that is not the head can be retired
by the Hub alone. No publication that is the head, retired, or absent
changes state. -/
theorem can_retire_one {s : State} (inv : Inv s) (wiring : Wiring s) (calm : Calm s) {id : Nat}
    {phase : Publication.Phase} (exists_ : s.pub.phase id = some phase)
    (notHead : phase ≠ .ready) :
    ∃ t, Star (Step tm) s t ∧ t.pub.phase id = some .retired ∧ Calm t ∧ Frame s t ∧
      ∀ j, s.pub.phase j = some .ready ∨ s.pub.phase j = some .retired ∨ s.pub.phase j = none →
        t.pub.phase j = s.pub.phase j := by
  obtain ⟨after, runA, retired⟩ :=
    Publication.can_retire (tm := tm.publication) exists_ notHead
  obtain ⟨t, runT, pubT, calmT, frameT⟩ := lift_auto_run inv wiring calm runA rfl
  exact ⟨t, runT, by rw [pubT]; exact retired, calmT, frameT,
    fun j settled => by rw [pubT]; exact auto_run_settled runA settled⟩

/-- A calm registry can free its pointer slot by the Hub alone. The
publication that held it ends retired. -/
theorem can_free_slot_calm {s : State} (inv : Inv s) (wiring : Wiring s) (calm : Calm s) :
    ∃ t, Star (Step tm) s t ∧ t.pub.slot = none ∧ Calm t ∧ Frame s t ∧
      ∀ x, s.pub.slot = some x → t.pub.phase x = some .retired := by
  obtain ⟨after, runA, free, _, _, _, holder⟩ :=
    Publication.can_free_slot (tm := tm.publication) inv.pub
  obtain ⟨t, runT, pubT, calmT, frameT⟩ := lift_auto_run inv wiring calm runA rfl
  exact ⟨t, runT, by rw [pubT]; exact free, calmT, frameT,
    fun x isHolder => by rw [pubT]; exact holder x isHolder⟩

/-- Every registry can free its pointer slot and become calm. A frozen
stage's publication that holds the slot is committed; any other holder is
failed and retired. -/
theorem can_clear_slot {s : State} (inv : Inv s) (wiring : Wiring s) :
    ∃ t, Star (Step tm) s t ∧ t.pub.slot = none ∧ Calm t ∧ Frame s t ∧
      ∀ x, s.pub.slot = some x →
        t.pub.phase x = some .ready ∨ t.pub.phase x = some .retired := by
  by_cases calm : Calm s
  · obtain ⟨t, runT, free, calmT, frameT, holder⟩ := can_free_slot_calm (tm := tm) inv wiring calm
    exact ⟨t, runT, free, calmT, frameT, fun x isHolder => .inr (holder x isHolder)⟩
  · have stuck : s.stage.phase = some .releasing ∧ s.stage.publication ≠ .ready := by
      unfold Calm at calm
      grind
    have bound := inv.staged.stage_bound (.inl stuck.1)
    cases binding : s.stagePub with
    | none => simp [binding] at bound
    | some n =>
      have writing : s.pub.phase n = some .writingPointers := by
        have s2 := inv.staged.stage_writing n binding
        have s6 := inv.staged.stage_frozen stuck.1
        have alive := inv.stage.releasing_alive stuck.1
        cases progress : s.stage.publication <;> grind
      have slot := inv.pub.writing_slot n writing
      obtain ⟨t, runT, frameT, head, free, _, _, _, _, _, ready, _⟩ :=
        can_commit_holder (tm := tm) inv wiring (token := s.pub.epoch) ⟨slot, rfl, writing⟩
      refine ⟨t, runT, free, fun _ => ready binding, frameT, fun x isHolder => .inl ?_⟩
      rw [slot] at isHolder
      cases isHolder
      exact (inv.reach runT).pub.head_ready n head

/-! ## Retiring everything in flight -/

/-- A calm registry can retire every publication in flight by the Hub alone:
afterwards no publication holds a ticket. -/
theorem can_drain (l : List Nat) :
    ∀ s : State, Inv s → Wiring s → Calm s → (∀ id, unfinished (s.pub.phase id) → id ∈ l) →
      ∃ t, Star (Step tm) s t ∧ t.live = [] ∧ Calm t ∧ Frame s t := by
  induction l with
  | nil =>
    intro s inv _ calm listed
    refine ⟨s, .refl s, ?_, calm, .refl s⟩
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro id member
    have := listed id ((inv.tickets.holders id).mp member)
    simp at this
  | cons x rest ih =>
    intro s inv wiring calm listed
    by_cases flying : unfinished (s.pub.phase x)
    · have exists_ : ∃ phase, s.pub.phase x = some phase ∧ phase ≠ .ready := by
        unfold unfinished at flying
        grind
      obtain ⟨phase, isPhase, notHead⟩ := exists_
      obtain ⟨a, runA, retired, calmA, frameA, settled⟩ :=
        can_retire_one (tm := tm) inv wiring calm isPhase notHead
      have listedA : ∀ id, unfinished (a.pub.phase id) → id ∈ rest := by
        intro id flyingA
        have before : unfinished (s.pub.phase id) := by
          have same := settled id
          unfold unfinished at flyingA ⊢
          cases was : s.pub.phase id with
          | none => rw [same (.inr (.inr was)), was] at flyingA; simp at flyingA
          | some ph => cases ph <;> grind
        have other : id ≠ x := by
          intro same
          rw [same, retired] at flyingA
          simp [unfinished] at flyingA
        have := listed id before
        grind
      obtain ⟨t, runT, empty, calmT, frameT⟩ :=
        ih a (inv.reach runA) (wiring.reach runA inv) calmA listedA
      exact ⟨t, runA.trans runT, empty, calmT, frameA.trans frameT⟩
    · exact ih s inv wiring calm (fun id flyingId => by
        have := listed id flyingId
        grind)

/-- With no publication in flight, every ticket still open can be closed. Only
the count of writes in flight changes. -/
theorem can_close_tickets (count : Nat) :
    ∀ s : State, s.auth.inflight = count → s.live = [] →
      ∃ a, Star (Step tm) s { s with auth := a } ∧ a.inflight = 0 ∧
        a.removed = s.auth.removed ∧ a.placements = s.auth.placements := by
  induction count with
  | zero => exact fun s none _ => ⟨s.auth, .refl s, none, rfl, rfl⟩
  | succ k ih =>
    intro s open_ empty
    have join : authorityJoin s .closeTicket := by
      simp only [authorityJoin, empty, List.length_nil]
      omega
    have ticket : Authority.Allowed s.auth .closeTicket := by
      simp only [Authority.Allowed]
      omega
    have step := step_authority (tm := tm) .closeTicket join ticket
    obtain ⟨a, runA, closed, removed, placements⟩ :=
      ih { s with auth := Authority.apply s.auth .closeTicket }
        (by simp only [Authority.apply]; omega) empty
    exact ⟨a, .head step runA, closed, removed, placements⟩

/-! ## Restoring the writer -/

/-- A step of the authority row that closes no ticket. -/
def FreeStep (a b : Authority.State) : Prop :=
  ∃ e, e ≠ .closeTicket ∧ Authority.Allowed a e ∧ b = Authority.apply a e

/-- Authority steps that close no ticket are transactions of the registry that
change only the authority row. -/
theorem lift_free (s : State) {a b : Authority.State} (run : Star FreeStep a b) :
    Star (Step tm) { s with auth := a } { s with auth := b } := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, other, ok, rfl⟩ := step
    have join : ∀ x : State, authorityJoin x e := fun x => by
      cases e <;> first | trivial | exact absurd rfl other
    exact .tail ih (step_authority e (join _) ok)

/-- The authority row with the floor of every listed placement raised to a
generation. -/
def fencedTo (a : Authority.State) (l : List Nat) (generation : Nat) : Authority.State :=
  { a with floor := fun q => if q ∈ l then max (a.floor q) generation else a.floor q }

/-- Every floor of a list of placements can be raised to a generation the row
has reached. Nothing else changes. -/
theorem can_fence (generation : Nat) (l : List Nat) :
    ∀ a : Authority.State, generation ≤ a.desiredGen →
      ∃ b, Star FreeStep a b ∧ b = fencedTo a l generation := by
  induction l with
  | nil => exact fun a _ => ⟨a, .refl a, by simp [fencedTo]⟩
  | cons p rest ih =>
    intro a reached
    have step : FreeStep a (Authority.apply a (.fence p generation)) :=
      ⟨.fence p generation, by simp, reached, rfl⟩
    obtain ⟨b, runB, shape⟩ := ih (Authority.apply a (.fence p generation)) reached
    refine ⟨b, .head step runB, ?_⟩
    rw [shape]
    simp only [fencedTo, Authority.apply, List.mem_cons]
    congr 1
    funext q
    grind

/-- An authority row that was not removed and has no write in flight can be
given an effective writer at any of its placements: the placement is
repaired and requested against its current write spec, every floor is raised
to the new generation, the fence is recorded, and the writer is confirmed. -/
theorem can_install_writer {a : Authority.State} (idle : a.inflight = 0)
    (alive : a.removed = false) {p : Nat} (placed : p ∈ a.placements) :
    ∃ b, Star FreeStep a b ∧ Authority.effective b = some p ∧
      b.placements = a.placements := by
  let generation := a.desiredGen + 1
  -- Repair the placement and request it.
  let a1 := Authority.apply a (.repair p)
  have step1 : FreeStep a a1 := ⟨.repair p, by simp, trivial, rfl⟩
  let a2 := Authority.apply a1 (.request a.desiredGen ⟨p, a.spec p, 0⟩)
  have step2 : FreeStep a1 a2 :=
    ⟨.request a.desiredGen ⟨p, a.spec p, 0⟩, by simp,
      ⟨alive, rfl, idle, placed, by simp [a1, Authority.apply], rfl⟩, rfl⟩
  -- Raise every floor and record the fence.
  let a3 := fencedTo a2 a.placements generation
  obtain ⟨fencedRow, run3, shape3⟩ := can_fence generation a.placements a2 (Nat.le_refl _)
  have run3 : Star FreeStep a2 a3 := by
    subst shape3
    exact run3
  have fenced : Authority.allFenced a3 generation := by
    intro q member
    have listed : q ∈ a.placements := member
    show generation ≤ if q ∈ a.placements then max (a2.floor q) generation else a2.floor q
    simp only [listed, ↓reduceIte]
    exact Nat.le_max_right _ _
  let a4 := Authority.apply a3 (.recordFence generation)
  have step4 : FreeStep a3 a4 := ⟨.recordFence generation, by simp, ⟨alive, rfl, rfl, fenced⟩, rfl⟩
  -- Confirm.
  let a5 := Authority.apply a4 (.confirm generation)
  have healthy : a4.healthy p = true := by
    show (if p = p then true else a.healthy p) = true
    simp
  have eligible : Authority.eligible a4 a4.desired := ⟨placed, healthy, rfl⟩
  have step5 : FreeStep a4 a5 :=
    ⟨.confirm generation, by simp, ⟨alive, rfl, rfl, rfl, idle, eligible⟩, rfl⟩
  refine ⟨a5, (Star.head step1 (.head step2 run3)).trans (.tail (.single step4) step5), ?_, rfl⟩
  have observed : a5.observed = some a4.desired := rfl
  have ready : a5.recon = .ready := rfl
  have agree : a5.desiredGen = a5.observedGen := rfl
  have notRemoved : a5.removed = false := alive
  have still : Authority.eligible a5 a4.desired := eligible
  have placement : a4.desired.placement = p := rfl
  simp only [Authority.effective, observed, ready, agree, notRemoved, still, and_self,
    ↓reduceIte, placement]

/-! ## Ready to publish -/

/-- Every registry whose authority row was not removed, with at least one
placement, can reach a state with a free pointer slot and an effective
writer, with no frozen stage waiting on a pointer phase. The publication
that held the slot ends as the head or retired. -/
theorem can_make_ready {s : State} (inv : Inv s) (wiring : Wiring s)
    (alive : s.auth.removed = false) (placed : s.pub.placements ≠ []) :
    ∃ t, Star (Step tm) s t ∧ t.pub.slot = none ∧ (∃ w, Authority.effective t.auth = some w) ∧
      Calm t ∧ Frame s t ∧
      ∀ x, s.pub.slot = some x →
        t.pub.phase x = some .ready ∨ t.pub.phase x = some .retired := by
  obtain ⟨a, runA, freeA, calmA, frameA, holderA⟩ := can_clear_slot (tm := tm) inv wiring
  have invA := inv.reach runA
  have wiringA := wiring.reach runA inv
  cases writer : Authority.effective a.auth with
  | some w => exact ⟨a, runA, freeA, ⟨w, writer⟩, calmA, frameA, holderA⟩
  | none =>
    -- Retire everything in flight and close the remaining tickets.
    obtain ⟨b, runB, emptyB, calmB, frameB⟩ :=
      can_drain (tm := tm) a.live a invA wiringA calmA
        (fun id flying => (invA.tickets.holders id).mpr flying)
    have invB := invA.reach runB
    have wiringB := wiringA.reach runB invA
    obtain ⟨closed, runC, idle, removedC, placementsC⟩ :=
      can_close_tickets (tm := tm) b.auth.inflight b rfl emptyB
    -- Install a writer.
    obtain ⟨p, member⟩ := List.exists_mem_of_ne_nil _ placed
    have aliveC : closed.removed = false := by
      rw [removedC, frameB.removed, frameA.removed]
      exact alive
    have placedC : p ∈ closed.placements := by
      rw [placementsC, wiringB.placements,
        Publication.placements_never_change (pub_star (runA.trans runB))]
      exact member
    obtain ⟨installed, runD, effective, _⟩ := can_install_writer idle aliveC placedC
    have runBD : Star (Step tm) b { b with auth := installed } :=
      runC.trans (lift_free b runD)
    have freeB : b.pub.slot = none := by
      cases slot : b.pub.slot with
      | none => rfl
      | some x =>
        have phase := invB.pub.slot_phase x slot
        have member := (invB.tickets.holders x).mpr (by unfold unfinished; grind)
        rw [emptyB] at member
        cases member
    refine ⟨{ b with auth := installed }, (runA.trans runB).trans runBD, freeB,
      ⟨p, effective⟩, calmB, ?_, fun x isHolder => ?_⟩
    · exact ⟨frameB.channel.trans frameA.channel, by
        show installed.removed = s.auth.removed
        have := Authority.effective_some effective
        rw [alive]
        unfold Authority.effective at effective
        grind, frameB.stagePhase.trans frameA.stagePhase⟩
    · exact done_stays_run (pub_star runB) (holderA x isHolder)

end Hub.Publish.Registry
