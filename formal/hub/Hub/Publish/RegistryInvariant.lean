import Hub.Publish.RegistryShape

/-!
# One registry: what always holds

The invariant of `Hub.Publish.Registry` and the four properties the Hub
promises about a registry, each proved of the one machine in which the write
authority, the manifest sessions, the publications, the index, the channel,
the release chain, and the staged release share their rows.

## The invariant

`Inv` is the invariant of each of the seven rows, unchanged, together with
four groups of links between them:

* `Links`: the index is busy exactly while the pointer slot is held; a fresh
  index was installed with the slot free from the current head; and the
  release chain's verdict on a publication (committed, failed, none) agrees
  with the publication row.
* `StageLinks`: the stage's record of its publication's progress agrees with
  the publication row and the release chain; a frozen or released stage is
  bound to a publication; and a frozen stage's publication is past
  `preparing`.
* `Tickets`: the publications in flight are exactly the ticket holders, each
  ticket is counted on the authority row, and every holder requires the
  observed writer's placement.
* `Sessions`: a publication without a row has no session, a publication
  writing pointers has a sealed session, and a sealed session froze its
  publication's required placement set.

Each row's invariant is preserved because a transaction takes only allowed
steps of that row. Each group of links is preserved case by case over
`Shape`.

## The four properties

**Nothing partial is discoverable** (`nothing_partial_discoverable`). What a
reader can find is the pointers on a servable placement, the head, the index,
a channel frontier, and a released stage. Each is whole: the pointers are the
head's with no write in transit; the head has every object on every required
placement and is recorded committed; a fresh index was derived from the
current head with no pointer phase in progress; the frontier is a release the
verified index attested; a released stage's publication is committed and
indexed. `pointer_phase_sealed` adds that the pointers were written only for
a manifest admitted chunk for chunk.

**One effective writer** (`one_effective_writer`, `writer_fixed_in_flight`,
`writes_land_at_writer`). While any publication is in flight the authority
row is ready, its writer is a placement the publication requires, every
request, confirmation, and removal is refused, and no transaction changes the
observed writer. A store accepts a write only at that placement under that
generation.

**Nothing goes backward** (`never_backward`, `never_backward_run`,
`finished_never_head`). The head's ordinal, the index generation, the roster
floor, and the channel floor never decrease; a listed frontier is at its
floor; the head moves only to a child of the head it replaces; and a failed
or retired publication is never the head again.

**A failed step leaves the previous state serving**
(`failure_keeps_serving`, `refused_changes_nothing`). The transaction that
fails a publication changes no head, pointer, index row, channel row,
authority row, ledger row, or timestamp, and every placement that served
still serves. A refused transaction changes nothing at all.

## Theorems

* `quiet_frame`: a quiet publication step keeps every publication's state,
  the slot, the head, and every required set.
* `Links.step`, `StageLinks.step`, `Tickets.step`, `Sessions.step`: each
  group of links is preserved by every transaction.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds initially, is
  preserved, and so holds in every reachable state.
* `head_recorded`: the head is recorded as committed by the release chain.
* `nothing_partial_discoverable`: everything a reader can discover is whole.
* `pointer_phase_sealed`: a pointer phase has a sealed manifest session with
  the publication's required set.
* `frozen_holds_slot`: a frozen stage's publication holds the pointer slot or
  is committed.
* `one_effective_writer`: a publication in flight pins the writer.
* `writer_fixed_in_flight`: no transaction changes the observed writer while
  a publication is in flight.
* `writes_land_at_writer`: a write lands only at the observed placement under
  the observed generation.
* `never_backward`, `never_backward_run`: head ordinal, index generation,
  roster floor, and channel floor never decrease, over a step and a run.
* `finished_never_head`: a failed or retired publication is never the head
  again.
* `failure_keeps_serving`: failing a publication changes nothing a reader
  sees.
* `refused_changes_nothing`: a refused transaction changes nothing.
-/

namespace Hub.Publish.Registry

variable {tm : Timing}

/-- Whether a publication is still a write in flight: it is being prepared,
is writing pointers, or failed and is not yet retired. -/
def unfinished (phase : Option Publication.Phase) : Prop :=
  phase = some .preparing ∨ phase = some .writingPointers ∨ phase = some .failed

/-- What ties the publication rows to the index and the release chain. -/
structure Links (s : State) : Prop where
  /-- The index is busy exactly while the pointer slot is held. -/
  busy_slot : s.index.busy = s.pub.slot.isSome
  /-- A fresh index was installed with the slot free, from the current
  head. -/
  fresh_current : s.index.status = .fresh → s.index.busy = false ∧ s.index.source = s.index.head
  /-- The release chain calls a publication committed only if it is or was
  the head. -/
  committed_phase : ∀ id, s.release.publication id = .committed →
    s.pub.phase id = some .ready ∨ s.pub.phase id = some .retired
  /-- The release chain calls a publication failed only if it failed. -/
  failed_phase : ∀ id, s.release.publication id = .failed →
    s.pub.phase id = some .failed ∨ s.pub.phase id = some .retired
  /-- A publication the release chain has no verdict on is not committed and
  has not failed. -/
  preparing_phase : ∀ id, s.release.publication id = .preparing →
    s.pub.phase id = none ∨ s.pub.phase id = some .preparing ∨
      s.pub.phase id = some .writingPointers

/-- What a quiet publication step leaves alone. -/
theorem quiet_frame {s : Publication.State} {e : Publication.Event} (calm : quiet e)
    (ok : Publication.Allowed s e) (ptm : Publication.Timing) :
    (Publication.apply ptm s e).phase = s.phase ∧ (Publication.apply ptm s e).slot = s.slot ∧
      (Publication.apply ptm s e).head = s.head ∧
      ∀ j, ((Publication.apply ptm s e).pubs j).required = (s.pubs j).required := by
  cases e <;> simp only [quiet] at calm <;> simp only [Publication.Allowed] at ok <;>
    simp only [Publication.apply] <;> (try split) <;>
    grind [Publication.setPub]

/-- Reduces the row steps named by a case of `Shape` to their definitions. -/
local macro "reduce" : tactic =>
  `(tactic| simp only [Publication.apply, Publication.Allowed, Publication.failed, Index.apply,
      Index.Allowed, Release.apply, Release.Allowed, Staged.apply, Staged.Allowed,
      Authority.apply, Authority.Allowed, Channel.apply, Channel.Allowed, Manifest.apply,
      Manifest.Allowed, indexJoin, releaseJoin, stagedJoin, authorityJoin, manifestJoin, unbind,
      unfinished, sealed] at *)

/-- Every transaction keeps the links to the index and the release chain. -/
theorem Links.step {s t : State} (pub : Publication.Inv s.pub) (links : Links s)
    (shape : Shape tm s t) : Links t := by
  obtain ⟨l1, l2, l3, l4, l5⟩ := links
  obtain ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13⟩ := pub
  cases shape with
  | plain e calm ok =>
    obtain ⟨f1, f2, f3, f4⟩ := quiet_frame calm ok tm.publication
    constructor <;> simp only [f1, f2] <;> assumption
  | index i join ok => cases i <;> constructor <;> (try reduce) <;> grind
  | chain r join ok => cases r <;> constructor <;> (try reduce) <;> grind
  | _ =>
    constructor <;> (try reduce) <;>
      grind [Publication.setPhase, Publication.holds, Release.setPublication]

/-- What ties the staged release to its publication. -/
structure StageLinks (s : State) : Prop where
  /-- While the stage says its publication is being prepared, it is. -/
  stage_preparing : ∀ id, s.stagePub = some id → s.stage.publication = .preparing →
    s.pub.phase id = some .preparing
  /-- While the stage says its publication is writing pointers, it is. -/
  stage_writing : ∀ id, s.stagePub = some id → s.stage.publication = .writingPointers →
    s.pub.phase id = some .writingPointers
  /-- When the stage says its publication is committed, the release chain
  recorded the commit. -/
  stage_ready : ∀ id, s.stagePub = some id → s.stage.publication = .ready →
    s.release.publication id = .committed
  /-- When the stage says its publication failed, the release chain recorded
  the failure. -/
  stage_failed : ∀ id, s.stagePub = some id → s.stage.publication = .failed →
    s.release.publication id = .failed
  /-- A frozen or released stage is bound to its publication. -/
  stage_bound : s.stage.phase = some .releasing ∨ s.stage.phase = some .released →
    s.stagePub.isSome = true
  /-- A frozen stage's publication has taken the pointer slot. -/
  stage_frozen : s.stage.phase = some .releasing → s.stage.publication ≠ .preparing

/-- Every transaction keeps the links between the stage and its
publication. -/
theorem StageLinks.step {s t : State} (pub : Publication.Inv s.pub) (links : Links s)
    (stage : StageLinks s) (shape : Shape tm s t) : StageLinks t := by
  obtain ⟨l1, l2, l3, l4, l5⟩ := links
  obtain ⟨s1, s2, s3, s4, s5, s6⟩ := stage
  have p1 := pub.head_ready
  cases shape with
  | plain e calm ok =>
    obtain ⟨f1, f2, f3, f4⟩ := quiet_frame calm ok tm.publication
    constructor <;> simp only [f1] <;> assumption
  | chain r join ok => cases r <;> constructor <;> (try reduce) <;> grind
  | staged x join ok => cases x <;> constructor <;> (try reduce) <;> grind
  | _ =>
    constructor <;> (try reduce) <;>
      grind [Publication.setPhase, Publication.holds, Release.setPublication]

/-- What ties the publications to the write authority. -/
structure Tickets (s : State) : Prop where
  /-- No publication holds two tickets. -/
  nodup : s.live.Nodup
  /-- The ticket holders are exactly the publications still in flight. -/
  holders : ∀ id, id ∈ s.live ↔ unfinished (s.pub.phase id)
  /-- Every holder's ticket is counted on the authority row. -/
  counted : s.live.length ≤ s.auth.inflight
  /-- Every holder requires the placement the authority row observes as the
  writer. -/
  writer : ∀ id, id ∈ s.live →
    ∃ w, s.auth.observed = some w ∧ w.placement ∈ (s.pub.pubs id).required

/-- Every transaction keeps the links between the publications and the write
authority. -/
theorem Tickets.step {s t : State} (pub : Publication.Inv s.pub) (tickets : Tickets s)
    (shape : Shape tm s t) : Tickets t := by
  obtain ⟨t1, t2, t3, t4⟩ := tickets
  have p1 := pub.head_ready
  have p2 := pub.ready_head
  have erased : ∀ id j, j ∈ s.live.erase id ↔ j ≠ id ∧ j ∈ s.live :=
    fun id j => t1.mem_erase_iff
  have shorter : ∀ id, id ∈ s.live → (s.live.erase id).length + 1 = s.live.length := by
    intro id member
    have := List.length_erase_of_mem member
    have := List.length_pos_of_mem member
    omega
  have busy : ∀ id, id ∈ s.live → 0 < s.live.length := fun id h => List.length_pos_of_mem h
  cases shape with
  | plain e calm ok =>
    obtain ⟨f1, f2, f3, f4⟩ := quiet_frame calm ok tm.publication
    constructor <;> simp only [f1, f4] <;> assumption
  | authority a join ok => cases a <;> constructor <;> (try reduce) <;> grind
  | create id parent required now w writer needed ok =>
    obtain ⟨_, w', observed, placed⟩ := Authority.effective_some writer
    constructor <;> (try reduce) <;>
      grind [Publication.setPhase, Publication.setPub, List.nodup_cons]
  | revise id required now w writer needed ok draft =>
    obtain ⟨_, w', observed, placed⟩ := Authority.effective_some writer
    constructor <;> (try reduce) <;>
      grind [Publication.setPhase, Publication.setPub, List.nodup_cons]
  | commit id token fresh ok ticket =>
    have gone := t1.erase id
    constructor <;> (try reduce) <;> grind [Publication.holds]
  | retire id ok ticket =>
    have gone := t1.erase id
    constructor <;> (try reduce) <;> grind [Publication.setPhase]
  | _ =>
    constructor <;> (try reduce) <;> grind [Publication.setPhase, Publication.holds]

/-- What ties each manifest session to its publication. -/
structure Sessions (s : State) : Prop where
  /-- A publication that does not exist has no session. -/
  unborn : ∀ id, s.pub.phase id = none → (s.manifest id).session = none
  /-- A publication writing pointers has a sealed session. -/
  writing_sealed : ∀ id, s.pub.phase id = some .writingPointers → sealed (s.manifest id)
  /-- A sealed session froze its publication's required placement set. -/
  sealed_required : ∀ id x, (s.manifest id).session = some x → x.phase = .sealed →
    x.required = (s.pub.pubs id).required

/-- Every transaction keeps the links between sessions and publications. -/
theorem Sessions.step {s t : State} (sessions : Sessions s) (shape : Shape tm s t) :
    Sessions t := by
  obtain ⟨m1, m2, m3⟩ := sessions
  cases shape with
  | plain e calm ok =>
    obtain ⟨f1, f2, f3, f4⟩ := quiet_frame calm ok tm.publication
    constructor <;> simp only [f1, f4] <;> assumption
  | manifest id m join ok =>
    cases session : (s.manifest id).session <;> cases m <;> constructor <;>
      (try reduce) <;> grind
  | _ =>
    constructor <;> (try reduce) <;>
      grind [Publication.setPhase, Publication.setPub, Publication.holds]

/-! ## The invariant -/

/-- What holds of a registry in every reachable state: each row's own
invariant, and the links between the rows. -/
structure Inv (s : State) : Prop where
  /-- The publication rows, slot, watermarks, and stores. -/
  pub : Publication.Inv s.pub
  /-- The write authority row and the store floors. -/
  auth : Authority.Inv s.auth
  /-- Every manifest session. -/
  manifest : ∀ id, Manifest.Inv (s.manifest id)
  /-- The index row. -/
  index : Index.Inv s.index
  /-- The channel row. -/
  channel : Channel.Inv s.channel
  /-- The release chain. -/
  release : Release.Inv s.release
  /-- The stage row. -/
  stage : Staged.Inv s.stage
  /-- Publications, the index, and the release chain agree. -/
  links : Links s
  /-- The stage and its publication agree. -/
  staged : StageLinks s
  /-- Publications in flight hold the authority's tickets. -/
  tickets : Tickets s
  /-- Sessions and publications agree. -/
  sessions : Sessions s

/-- A new registry whose first writer is one of its placements satisfies the
invariant. -/
theorem Inv.initial {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) : Inv (State.initial placements writer) where
  pub := Publication.Inv.initial placements
  auth := Authority.Inv.initial placed
  manifest := fun _ => Manifest.Inv.initial
  index := Index.Inv.initial
  channel := Channel.Inv.initial
  release := Release.Inv.initial
  stage := Staged.Inv.initial
  links := by
    constructor <;>
      simp [State.initial, Publication.State.initial, Index.State.initial, Release.State.initial]
  staged := by constructor <;> simp [State.initial, Staged.State.initial]
  tickets := by
    constructor <;> simp [State.initial, Publication.State.initial, Authority.State.initial,
      unfinished]
  sessions := by
    constructor <;> simp [State.initial, Publication.State.initial, Manifest.State.initial]

/-- Every transaction preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  have shape := step.shape
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨join, pubOk, authOk, indexOk, channelOk, releaseOk, stagedOk⟩ := allowed
  exact
    { pub := Publication.Inv.reach (star_run pubOk) inv.pub
      auth := Authority.Inv.reach (star_run authOk) inv.auth
      manifest := by
        intro id
        cases e with
        | manifest j m =>
          by_cases same : id = j
          · subst same
            have ok : Manifest.Allowed (s.manifest id) m := join.2
            simpa [apply, Registry.sessions] using (inv.manifest id).step (tm := tm.manifest) ⟨m, ok, rfl⟩
          · simpa [apply, Registry.sessions, same] using inv.manifest id
        | _ => exact inv.manifest id
      index := Index.Inv.reach (star_run indexOk) inv.index
      channel := Channel.Inv.reach (star_run channelOk) inv.channel
      release := Release.Inv.reach (star_run releaseOk) inv.release
      stage := Staged.Inv.reach (star_run stagedOk) inv.stage
      links := inv.links.step inv.pub shape
      staged := inv.staged.step inv.pub inv.links shape
      tickets := inv.tickets.step inv.pub shape
      sessions := inv.sessions.step shape }

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Nothing partial is discoverable -/

/-- A publication that is the head, or was, is one the release chain records
as committed. -/
theorem head_recorded {s : State} (inv : Inv s) {id : Nat} (head : s.pub.head = some id) :
    s.release.publication id = .committed := by
  have ready := inv.pub.head_ready id head
  have l4 := inv.links.failed_phase id
  have l5 := inv.links.preparing_phase id
  cases verdict : s.release.publication id <;> grind

/-- Everything a reader can discover about a registry is whole. A placement
that serves mutable paths holds the head's pointers with no write in transit.
The head has every declared object on every required placement and is
recorded as committed. A fresh index was derived from the current head while
no publication was writing pointers. The channel's frontier is a release the
verified index attested. A released stage's publication is committed and
indexed. -/
theorem nothing_partial_discoverable {s : State} (inv : Inv s) :
    (∀ p, Publication.servable s.pub p → s.pub.pointer p = s.pub.head ∧ s.pub.op p = none) ∧
      (∀ id, s.pub.head = some id →
        Publication.complete (s.pub.pubs id) ∧ s.release.publication id = .committed) ∧
      (s.index.status = .fresh → s.pub.slot = none ∧ s.index.source = s.index.head) ∧
      (∀ f, s.channel.frontier = some f → f ∈ s.channel.attested) ∧
      (s.stage.phase = some .released →
        ∃ id, s.stagePub = some id ∧ s.release.publication id = .committed ∧
          s.stage.indexed = true) := by
  refine ⟨fun p served => Publication.served_pointers_are_head inv.pub served,
    fun id head => ⟨Publication.head_complete inv.pub head, head_recorded inv head⟩, ?_,
    fun f listed => Channel.frontier_attested inv.channel listed, ?_⟩
  · intro fresh
    have current := inv.links.fresh_current fresh
    have busy := inv.links.busy_slot
    refine ⟨?_, current.2⟩
    cases slot : s.pub.slot with
    | none => rfl
    | some id => simp [slot, current.1] at busy
  · intro released
    have done := inv.stage.released_done released
    have bound := inv.staged.stage_bound (.inr released)
    cases binding : s.stagePub with
    | none => simp [binding] at bound
    | some id => exact ⟨id, rfl, inv.staged.stage_ready id binding done.1, done.2⟩

/-- A pointer phase opens only for a publication whose manifest session is
sealed with the publication's own required placement set, admitted chunk for
chunk. -/
theorem pointer_phase_sealed {s : State} (inv : Inv s) {id : Nat}
    (writing : s.pub.phase id = some .writingPointers) :
    ∃ x, (s.manifest id).session = some x ∧ x.phase = .sealed ∧ x.receipts = x.manifest ∧
      x.required = (s.pub.pubs id).required := by
  obtain ⟨x, session, whole⟩ := inv.sessions.writing_sealed id writing
  exact ⟨x, session, whole, ((inv.manifest id).sealed_whole x session whole).1,
    inv.sessions.sealed_required id x session whole⟩

/-- A frozen stage's publication holds the pointer slot or is already
committed: nothing else can commit before it. -/
theorem frozen_holds_slot {s : State} (inv : Inv s) (frozen : s.stage.phase = some .releasing) :
    ∃ id, s.stagePub = some id ∧
      (s.pub.slot = some id ∧ s.pub.phase id = some .writingPointers ∨
        s.release.publication id = .committed) := by
  have bound := inv.staged.stage_bound (.inl frozen)
  cases binding : s.stagePub with
  | none => simp [binding] at bound
  | some id =>
    refine ⟨id, rfl, ?_⟩
    have s1 := inv.staged.stage_frozen frozen
    have s2 := inv.staged.stage_writing id binding
    have s3 := inv.staged.stage_ready id binding
    have alive := inv.stage.releasing_alive frozen
    have slot := inv.pub.writing_slot id
    cases progress : s.stage.publication <;> grind

/-! ## One effective writer -/

/-- While a publication is in flight, the authority row is ready with a
ticket open, its observed writer is a placement the publication requires, and
every change of writer and the removal of the row are refused. -/
theorem one_effective_writer {s : State} (inv : Inv s) {id : Nat}
    (flying : unfinished (s.pub.phase id)) :
    0 < s.auth.inflight ∧ s.auth.recon = .ready ∧
      (∃ w, s.auth.observed = some w ∧ w.placement ∈ (s.pub.pubs id).required) ∧
      ∀ g c, ¬ Authority.Allowed s.auth (.request g c) ∧ ¬ Authority.Allowed s.auth (.remove g) ∧
        ¬ Authority.Allowed s.auth (.confirm g) := by
  have member := (inv.tickets.holders id).mpr flying
  have open_ : 0 < s.auth.inflight :=
    Nat.lt_of_lt_of_le (List.length_pos_of_mem member) inv.tickets.counted
  refine ⟨open_, ?_, inv.tickets.writer id member,
    fun g c => Authority.ticket_blocks_promotion open_ g c⟩
  have gap := inv.auth.unready_gap
  cases recon : s.auth.recon <;> grind

/-- No transaction changes the observed writer while a publication is in
flight. -/
theorem writer_fixed_in_flight {s t : State} (inv : Inv s) (step : Step tm s t) {id : Nat}
    (flying : unfinished (s.pub.phase id)) : t.auth.observed = s.auth.observed := by
  have open_ := (one_effective_writer inv flying).1
  cases step.shape with
  | authority a join ok => cases a <;> (try reduce) <;> grind
  | _ => (try reduce) <;> (try rfl)

/-- A write lands at a store only at the observed placement under the
observed generation, in the registry as in the authority row alone. -/
theorem writes_land_at_writer {s : State} (inv : Inv s) {p g : Nat}
    (allowed : Authority.Allowed s.auth (.land p g)) :
    g = s.auth.observedGen ∧ ∃ w, s.auth.observed = some w ∧ w.placement = p :=
  Authority.land_only_at_observed inv.auth allowed

/-! ## Nothing goes backward -/

/-- Over one transaction the head's ordinal, the index generation, the roster
floor, and the channel floor do not decrease; a listed channel's frontier is
at its floor; and if the head moved, it moved to a publication created
against the head it replaces, and the ordinal went up by one. -/
theorem never_backward {s t : State} (inv : Inv s) (step : Step tm s t) :
    s.index.head ≤ t.index.head ∧ s.index.generation ≤ t.index.generation ∧
      s.index.rosterFloor ≤ t.index.rosterFloor ∧ s.channel.floor ≤ t.channel.floor ∧
      (∀ f, t.channel.frontier = some f → t.channel.floor ≤ f) ∧
      (t.pub.head ≠ s.pub.head →
        ∃ id, t.pub.head = some id ∧ (s.pub.pubs id).parent = s.pub.head ∧
          t.index.head = s.index.head + 1) := by
  have after := inv.step step
  have floor := after.channel.frontier_floor
  have atFloor : ∀ f, t.channel.frontier = some f → t.channel.floor ≤ f :=
    fun f listed => Nat.le_of_eq (floor f listed).symm
  have shape := step.shape
  refine ⟨?_, ?_, ?_, ?_, atFloor, ?_⟩ <;> clear atFloor floor after
  all_goals
    cases shape with
    | plain e calm ok =>
      obtain ⟨f1, f2, f3, f4⟩ := quiet_frame calm ok tm.publication
      simp only [f3]
      grind
    | index i join ok => cases i <;> (try reduce) <;> grind [Index.verified]
    | _ => (try reduce) <;> grind [Publication.holds]

/-- Over any run the head's ordinal, the index generation, the roster floor,
and the channel floor do not decrease. -/
theorem never_backward_run {s t : State} (run : Star (Step tm) s t) (inv : Inv s) :
    s.index.head ≤ t.index.head ∧ s.index.generation ≤ t.index.generation ∧
      s.index.rosterFloor ≤ t.index.rosterFloor ∧ s.channel.floor ≤ t.channel.floor := by
  induction run with
  | refl => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | tail run step ih =>
    have next := never_backward (inv.reach run) step
    exact ⟨Nat.le_trans ih.1 next.1, Nat.le_trans ih.2.1 next.2.1,
      Nat.le_trans ih.2.2.1 next.2.2.1, Nat.le_trans ih.2.2.2 next.2.2.2.1⟩

/-- A publication that failed or was retired is never the head again, in the
registry as in the publication rows alone. -/
theorem finished_never_head {s t : State} (run : Star (Step tm) s t) (inv : Inv s) {id : Nat}
    (over : s.pub.phase id = some .failed ∨ s.pub.phase id = some .retired) :
    t.pub.head ≠ some id := by
  have lifted : Star (Publication.Step tm.publication) s.pub t.pub := by
    induction run with
    | refl => exact .refl _
    | tail _ step ih =>
      obtain ⟨e, allowed, rfl⟩ := step
      exact ih.trans (star_run allowed.2.1)
  exact Publication.finished_never_head lifted inv.pub over

/-! ## A failed step leaves the previous state serving -/

/-- The transaction that fails a publication changes nothing a reader sees:
the head, every pointer in every store, the index row, the channel row, the
authority row, the ledger, and the timestamps are as they were, and every
placement that served mutable paths still serves them. -/
theorem failure_keeps_serving {s t : State} (inv : Inv s) (step : Step tm s t) {id : Nat}
    (was : s.pub.phase id ≠ some .failed) (now : t.pub.phase id = some .failed) :
    t.pub.head = s.pub.head ∧ t.pub.pointer = s.pub.pointer ∧ t.index = s.index ∧
      t.channel = s.channel ∧ t.auth = s.auth ∧ t.release.ledger = s.release.ledger ∧
      t.release.timestamps = s.release.timestamps ∧
      ∀ p, Publication.servable s.pub p → Publication.servable t.pub p := by
  have ready := inv.pub.head_ready
  have installed := inv.pub.mutable_phase
  cases step.shape with
  | plain e calm ok =>
    obtain ⟨f1, f2, f3, f4⟩ := quiet_frame calm ok tm.publication
    rw [f1] at now
    exact absurd now was
  | fail other =>
    refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
    intro p served
    simp only [Publication.servable, Publication.failed] at *
    grind
  | _ => (try reduce) <;> grind [Publication.setPhase, Publication.holds]

/-- A refused transaction changes nothing. -/
theorem refused_changes_nothing {s : State} {e : Event} (refused : ¬ Allowed tm s e) :
    (trace tm s [e]).2 = s := by
  have verdict : check tm s e ≠ .ok () := fun ok => refused (check_iff.mp ok)
  simp only [trace, traceWith]
  split
  · next ok => exact absurd ok verdict
  · rfl

end Hub.Publish.Registry
