import Hub.Publish.RegistryLivenessRecovery

/-!
# One registry: a release can always be published

`Hub.Publish.RegistryInvariant` shows what never happens to a registry. This
module shows what can always happen: from every reachable state of a registry
whose write authority row was not removed, some run makes a new publication
the head, with its manifest session sealed, the index rebuilt from it, and a
release attested and served by the channel. Nothing abandoned earlier stands
in the way: not a publication left writing pointers, not a failed publication
whose pointers were never restored, not publications that still hold tickets,
not a lost writer, not a frozen stage.

`Hub.Publish.HeadExit` proves the same of the publication rows alone. Here the run is one
of the whole registry, so every step also has to be accepted by the write
authority, the manifest session, the index, the release chain, and the stage.

## The run

1. **Get ready** (`can_make_ready` in `Hub.Publish.RegistryLivenessRecovery`):
   finish a frozen stage's pointer phase, free the pointer slot, and, if the
   registry has no effective writer, retire what is in flight and install
   one.
2. **Create** a publication under an unused identifier against the head,
   requiring every placement. It takes a ticket at the effective writer.
3. **Begin and seal** its manifest session, then **declare** each object and
   **record it present** on every placement (`can_fill`).
4. **Open the pointer phase.** The index becomes busy.
5. **Install** the pointers on every placement and **commit**
   (`can_commit_holder`). The ticket closes, the index learns that the head
   moved, and the release chain records the commit.
6. **Rebuild the index** from the new head, **attest** a release, and
   **advance** the channel to it (`can_announce`).

For a staged release (`can_release_stage`) step 2 writes a new revision of the
draft stage, step 4 is the freeze, and after step 6 the index picks the
release up and the stage is recorded released.

The theorems promise that a run exists, not that it is scheduled. What makes
it happen is recovery running, pointer writes in transit being settled, the
controller reconciling the write authority, and a publisher publishing.

## What is needed, and why

* **The authority row was not removed.** Removal is terminal: a removed row
  never has an effective writer, so no publication is ever created again and
  the head never moves (`removed_registry_never_publishes`, and
  `removed_registry_cannot_publish` for a reachable example).
* **At least one placement.** A publication requires a non-empty set of the
  registry's placements.
* **A release at or above the channel's floor.** The channel never goes
  below its floor.
* **For a staged release, a draft stage.** A frozen stage is not available,
  and does not stay frozen: it can always be released
  (`frozen_stage_can_release`). A released, discarded, or pruned stage is
  never a draft again (`spent_stage_stays_spent`); the model has one stage
  row, so the next staged release is another row.

## Theorems

* `step_install`: with the slot free, a builder can install the index of the
  current head.
* `can_fill`: a new publication can seal an empty manifest session and
  declare and upload any objects.
* `can_announce`: the slot's holder can be committed, indexed, and announced
  on the channel.
* `publish_when_ready`, `release_stage_when_ready`: the run from a state with
  a free slot and an effective writer.
* `published_of_ready`: what the run leaves behind, from its two halves.
* `can_publish`: from every state that satisfies the invariant, a new
  publication can become the head, indexed, with a release on the channel.
* `can_release_stage`: the same through a draft stage, which ends released.
* `reachable_can_publish`, `reachable_can_release_stage`: the same from every
  state reachable from a new registry.
* `abandoned_pointer_phase_can_publish`: a publication abandoned while
  writing pointers does not block the registry and ends retired.
* `failed_predecessor_can_publish`: a failed publication that still holds the
  slot does not block the registry and ends retired.
* `in_flight_writer_can_publish`: publications that hold tickets do not block
  the registry.
* `frozen_stage_can_release`: a frozen stage can always be released.
* `effective_alive`: a removed authority row has no effective writer.
* `removed_registry_stays`, `removed_registry_never_publishes`,
  `removed_registry_cannot_publish`: a removed registry never moves its head.
* `staged_spent_stays`, `staged_spent_run`, `spent_stage_stays_spent`,
  `spent_stage_refuses_revision`: a stage that is neither a draft nor frozen
  never takes another revision.
-/

namespace Hub.Publish.Registry

variable {tm : Timing}

/-! ## What the run reaches -/

/-- Publication `n` carrying `objects` is the head and everything a reader
finds agrees: its manifest session is sealed, every placement serves it, the
index was rebuilt from it, and the channel serves `release`. -/
structure Announced (n : Nat) (objects : List Nat) (release : Nat) (t : State) : Prop where
  /-- The publication is the head. -/
  head : t.pub.head = some n
  /-- The publication is `ready`. -/
  ready : t.pub.phase n = some .ready
  /-- Its manifest session is sealed. -/
  whole : sealed (t.manifest n)
  /-- It declares exactly the given objects. -/
  declared : ∀ o, o ∈ (t.pub.pubs n).objects ↔ o ∈ objects
  /-- Every placement of the registry serves it. -/
  served : ∀ p ∈ t.pub.placements, Publication.servable t.pub p
  /-- The index is fresh and was derived from the current head. -/
  indexed : t.index.status = .fresh ∧ t.index.source = t.index.head
  /-- The index attested the release. -/
  attested : release ∈ t.channel.attested
  /-- The channel serves the release, and its floor is there. -/
  frontier : t.channel.frontier = some release ∧ t.channel.floor = release

/-- What a publishing run reaches from `s`: a publication that did not exist
in `s` is announced, and what came before it is over. -/
structure Published (s : State) (n : Nat) (objects : List Nat) (release : Nat) (t : State) :
    Prop where
  /-- The publication did not exist before. -/
  fresh : s.pub.phase n = none
  /-- It is the head, indexed, with the release on the channel. -/
  announced : Announced n objects release t
  /-- The head it replaced, or a later one, is retired. -/
  previous : ∀ h, s.pub.head = some h → t.pub.phase h = some .retired
  /-- The publication that held the pointer slot is retired. -/
  holder : ∀ x, s.pub.slot = some x → t.pub.phase x = some .retired

/-! ## The pieces -/

/-- The index row after a builder installs what it derived from the current
head, verified against the roster the Hub already trusts. -/
def reindexed (i : Index.State) : Index.State :=
  Index.apply i (.install i.generation ⟨i.head, 0, i.rosterFloor, true, true⟩)

/-- With the pointer slot free, a builder can install the index of the
current head. -/
theorem step_install {s : State} (inv : Inv s) (free : s.pub.slot = none) :
    Step tm s { s with index := reindexed s.index } := by
  have idle : s.index.busy = false := by rw [inv.links.busy_slot, free]; rfl
  exact step_index _ trivial ⟨rfl, idle, rfl, rfl, rfl, Nat.le_refl _⟩

/-- What sealing the manifest and uploading the objects of publication `n`
changes and keeps. -/
structure Filled (n : Nat) (objects : List Nat) (b e : State) : Prop where
  /-- The manifest session is sealed. -/
  whole : sealed (e.manifest n)
  /-- No publication changed state; the slot, the head, and the
  publication's parent and required set are the same. -/
  kept : Publication.Kept n b.pub e.pub
  /-- The publication declares exactly the objects. -/
  declared : ∀ o, o ∈ (e.pub.pubs n).objects ↔ o ∈ objects
  /-- Every object is recorded present on every required placement. -/
  complete : Publication.complete (e.pub.pubs n)
  /-- The authority row is the same. -/
  auth : e.auth = b.auth
  /-- The index row is the same. -/
  index : e.index = b.index
  /-- The channel row is the same. -/
  channel : e.channel = b.channel
  /-- The stage row is the same. -/
  stage : e.stage = b.stage
  /-- The stage is bound as it was. -/
  stagePub : e.stagePub = b.stagePub

/-- A new publication can begin and seal an empty manifest session with its
own required set, declare any list of objects, and record each present on
every required placement. -/
theorem can_fill {b : State} {n : Nat} (preparing : b.pub.phase n = some .preparing)
    (unopened : (b.manifest n).session = none) (empty : (b.pub.pubs n).objects = [])
    (needed : (b.pub.pubs n).required ≠ []) (objects : List Nat) :
    ∃ e, Star (Step tm) b e ∧ Filled n objects b e := by
  -- Begin the session.
  have beginOk : Manifest.Allowed (b.manifest n) (.begin 0 []) := by
    simp only [Manifest.Allowed, unopened]
  have stepC := step_manifest (tm := tm) n (.begin 0 []) preparing beginOk
  let c : State := { b with manifest := fun j =>
    if j = n then Manifest.apply tm.manifest (b.manifest j) (.begin 0 []) else b.manifest j }
  let token := (b.manifest n).epochs + 1
  have sessionC : (c.manifest n).session =
      some ⟨[], .accepting, token, 0 + tm.manifest.ttl, [], []⟩ := by
    simp [c, token, Manifest.apply, unopened]
  -- Seal it.
  let sealing := Manifest.Event.seal token (b.pub.pubs n).required
  have sealOk : Manifest.Allowed (c.manifest n) sealing := by
    unfold Manifest.Allowed
    rw [sessionC]
    exact .inr ⟨rfl, rfl, needed⟩
  have stepD := step_manifest (tm := tm) (s := c) n sealing ⟨preparing, rfl⟩ sealOk
  let d : State := { c with manifest := fun j =>
    if j = n then Manifest.apply tm.manifest (c.manifest j) sealing else c.manifest j }
  have whole : sealed (d.manifest n) := by
    simp [d, sealing, sealed, Manifest.apply, sessionC]
  -- Declare the objects and record them present.
  obtain ⟨declaredRows, runX, keptX, _, declaredX⟩ :=
    q_declare (ptm := tm.publication) objects b.pub preparing
  let pairs := (b.pub.pubs n).required.flatMap fun p => objects.map fun o => (p, o)
  have listed : ∀ x ∈ pairs,
      x.1 ∈ (declaredRows.pubs n).required ∧ x.2 ∈ (declaredRows.pubs n).objects := by
    intro x member
    obtain ⟨p, inRequired, inRow⟩ := List.mem_flatMap.mp member
    obtain ⟨o, inObjects, rfl⟩ := List.mem_map.mp inRow
    exact ⟨by rw [keptX.required]; exact inRequired, (declaredX o).mpr (.inl inObjects)⟩
  obtain ⟨filledRows, runY, keptY, objectsY, presentY, _⟩ :=
    q_present (ptm := tm.publication) pairs declaredRows
      (by rw [keptX.phase]; exact preparing) listed
  have kept := keptX.trans keptY
  have declared : ∀ o, o ∈ (filledRows.pubs n).objects ↔ o ∈ objects := by
    intro o
    rw [objectsY, declaredX o, empty]
    simp
  have complete : Publication.complete (filledRows.pubs n) := by
    intro p inRequired o inObjects
    apply presentY
    apply List.mem_flatMap.mpr
    exact ⟨p, by rw [kept.required] at inRequired; exact inRequired,
      List.mem_map.mpr ⟨o, (declared o).mp inObjects, rfl⟩⟩
  have runE : Star (Step tm) d { d with pub := filledRows } := lift_quiet d (runX.trans runY)
  exact ⟨{ d with pub := filledRows }, (Star.head stepC (.single stepD)).trans runE,
    ⟨whole, kept, declared, complete, rfl, rfl, rfl, rfl, rfl⟩⟩

/-- The slot's holder can be committed and announced: its pointers are
installed and it becomes the head, the index is rebuilt from it, and a release
at or above the channel's floor is attested and served. Every other
publication that was the head or retired ends retired. -/
theorem can_announce {f : State} (inv : Inv f) (wiring : Wiring f) {n token : Nat}
    (held : Publication.holds f.pub n token) (whole : sealed (f.manifest n))
    (all : (f.pub.pubs n).required = f.pub.placements) {objects : List Nat}
    (declared : ∀ o, o ∈ (f.pub.pubs n).objects ↔ o ∈ objects) {release : Nat}
    (above : f.channel.floor ≤ release) :
    ∃ t, Star (Step tm) f t ∧ Announced n objects release t ∧ t.stagePub = f.stagePub ∧
      t.stage.phase = f.stage.phase ∧ (f.stagePub = some n → t.stage.publication = .ready) ∧
      ∀ j, j ≠ n → f.pub.phase j = some .ready ∨ f.pub.phase j = some .retired →
        t.pub.phase j = some .retired := by
  obtain ⟨h, runH, frameH, head, free, row, placements, manifest, stagePub, _, stageReady,
    served⟩ := can_commit_holder (tm := tm) inv wiring held
  have invH := inv.reach runH
  -- Rebuild the index, attest the release, advance the channel.
  have stepI := step_install (tm := tm) invH free
  let i : State := { h with index := reindexed h.index }
  have stepJ := step_attest (tm := tm) (s := i) release rfl
  let j : State := { i with channel := Channel.apply i.channel (.attest release) }
  have advanceOk : Channel.Allowed j.channel (.advance .projection j.channel.version release) :=
    ⟨rfl, List.mem_cons_self, by
      show h.channel.floor ≤ release
      rw [frameH.channel]
      exact above⟩
  have stepK := step_advance (tm := tm) (s := j) j.channel.version release advanceOk
  refine ⟨_, runH.trans (.tail (.tail (.single stepI) stepJ) stepK),
    ⟨head, invH.pub.head_ready n head, manifest ▸ whole, fun o => by rw [row]; exact declared o,
      fun p member => served p (by rw [all, ← placements]; exact member), ⟨rfl, rfl⟩,
      List.mem_cons_self, ⟨rfl, rfl⟩⟩,
    stagePub, frameH.stagePhase, stageReady, fun x other done => ?_⟩
  rcases done_stays_run (pub_star runH) done with isHead | retired
  · have := invH.pub.ready_head x isHead
    rw [head] at this
    cases this
    exact absurd rfl other
  · exact retired

/-! ## Publishing from a ready registry -/

/-- From a registry with a free pointer slot and an effective writer, a new
publication carrying any objects can be created, sealed, uploaded, committed,
indexed, and announced on the channel. -/
theorem publish_when_ready {r : State} (inv : Inv r) (wiring : Wiring r)
    (free : r.pub.slot = none) {w : Nat} (writer : Authority.effective r.auth = some w)
    (objects : List Nat) {release : Nat} (above : r.channel.floor ≤ release) :
    ∃ n, r.pub.phase n = none ∧ ∃ t, Star (Step tm) r t ∧ Announced n objects release t ∧
      ∀ j, r.pub.phase j = some .ready ∨ r.pub.phase j = some .retired →
        t.pub.phase j = some .retired := by
  obtain ⟨n, unused⟩ := wiring.bounded
  have fresh : r.pub.phase n = none := unused n (Nat.le_refl n)
  have placedW : w ∈ r.pub.placements := by
    obtain ⟨_, w', observed, rfl⟩ := Authority.effective_some writer
    rw [← wiring.placements]
    exact inv.auth.writers_placed.2 w' observed
  refine ⟨n, fresh, ?_⟩
  -- Create the publication.
  have createOk : Publication.Allowed r.pub (.create n r.pub.head r.pub.placements 0) :=
    ⟨fresh, rfl, List.ne_nil_of_mem placedW, fun _ member => member⟩
  have stepB := step_create (tm := tm) n r.pub.head r.pub.placements 0 w writer placedW createOk
  let b : State := { r with
    pub := Publication.apply tm.publication r.pub (.create n r.pub.head r.pub.placements 0)
    auth := Authority.apply r.auth (.openTicket w)
    live := n :: r.live }
  have rowB : b.pub.pubs n =
      ⟨r.pub.head, [], r.pub.placements, [], 0 + tm.publication.prepareTtl⟩ := by
    simp [b, Publication.apply, Publication.setPub]
  have preparingB : b.pub.phase n = some .preparing := by
    simp [b, Publication.apply, Publication.setPhase]
  -- Seal the manifest and upload the objects.
  obtain ⟨e, runE, filled⟩ := can_fill (tm := tm) (b := b) preparingB
    (inv.sessions.unborn n fresh) (by rw [rowB]) (by rw [rowB]; exact List.ne_nil_of_mem placedW)
    objects
  -- Open the pointer phase.
  have unbound : e.stagePub ≠ some n := by
    rw [filled.stagePub]
    exact fun bound => bound_born inv bound fresh
  have openOk : Publication.Allowed e.pub (.openPointers n 0) :=
    ⟨by rw [filled.kept.phase]; exact preparingB, by rw [filled.kept.slot]; exact free,
      by rw [filled.kept.parent, filled.kept.head, rowB]; rfl, filled.complete⟩
  have idle : Index.Allowed e.index .publicationBegins := by
    show e.index.busy = false
    rw [filled.index]
    show r.index.busy = false
    rw [inv.links.busy_slot, free]
    rfl
  have stepF := step_open (tm := tm) n 0 unbound filled.whole openOk idle
  let f : State := { e with
    pub := Publication.apply tm.publication e.pub (.openPointers n 0)
    index := Index.apply e.index .publicationBegins }
  have heldF : Publication.holds f.pub n (e.pub.epoch + 1) :=
    ⟨rfl, rfl, by simp [f, Publication.apply, Publication.setPhase]⟩
  have runF : Star (Step tm) r f := (Star.head stepB runE).tail stepF
  -- Commit, index, announce.
  have all : (f.pub.pubs n).required = f.pub.placements := by
    show (e.pub.pubs n).required = e.pub.placements
    rw [filled.kept.required, filled.kept.placements, rowB]
    rfl
  have aboveF : f.channel.floor ≤ release := by
    show e.channel.floor ≤ release
    rw [filled.channel]
    exact above
  obtain ⟨t, runT, announced, _, _, _, gone⟩ :=
    can_announce (tm := tm) (inv.reach runF) (wiring.reach runF inv) heldF filled.whole all
      filled.declared aboveF
  refine ⟨t, runF.trans runT, announced, fun j done => ?_⟩
  have other : j ≠ n := by
    intro same
    rw [same, fresh] at done
    simp at done
  exact gone j other (done_stays_run (pub_star runF) done)

/-- From a registry with a free pointer slot, an effective writer, and a
draft stage, a new revision of the stage can be written, sealed, uploaded,
frozen, committed, indexed, announced on the channel, and recorded
released. -/
theorem release_stage_when_ready {r : State} (inv : Inv r) (wiring : Wiring r)
    (free : r.pub.slot = none) {w : Nat} (writer : Authority.effective r.auth = some w)
    (draft : r.stage.phase = some .draft) (objects : List Nat) {release : Nat}
    (above : r.channel.floor ≤ release) :
    ∃ n, r.pub.phase n = none ∧ ∃ t, Star (Step tm) r t ∧ Announced n objects release t ∧
      t.stagePub = some n ∧ t.stage.phase = some .released ∧
      ∀ j, r.pub.phase j = some .ready ∨ r.pub.phase j = some .retired →
        t.pub.phase j = some .retired := by
  obtain ⟨n, unused⟩ := wiring.bounded
  have fresh : r.pub.phase n = none := unused n (Nat.le_refl n)
  have placedW : w ∈ r.pub.placements := by
    obtain ⟨_, w', observed, rfl⟩ := Authority.effective_some writer
    rw [← wiring.placements]
    exact inv.auth.writers_placed.2 w' observed
  refine ⟨n, fresh, ?_⟩
  -- Write a new revision of the stage, with its publication.
  have createOk : Publication.Allowed r.pub (.create n r.pub.head r.pub.placements 0) :=
    ⟨fresh, rfl, List.ne_nil_of_mem placedW, fun _ member => member⟩
  have stepB := step_revise (tm := tm) n r.pub.placements 0 w writer placedW createOk draft
  let b : State := { r with
    pub := Publication.apply tm.publication r.pub (.create n r.pub.head r.pub.placements 0)
    auth := Authority.apply r.auth (.openTicket w)
    stage := Staged.apply r.stage (.edit 0)
    stagePub := some n
    live := n :: r.live }
  have rowB : b.pub.pubs n =
      ⟨r.pub.head, [], r.pub.placements, [], 0 + tm.publication.prepareTtl⟩ := by
    simp [b, Publication.apply, Publication.setPub]
  have preparingB : b.pub.phase n = some .preparing := by
    simp [b, Publication.apply, Publication.setPhase]
  -- Seal the manifest and upload the objects.
  obtain ⟨e, runE, filled⟩ := can_fill (tm := tm) (b := b) preparingB
    (inv.sessions.unborn n fresh) (by rw [rowB]) (by rw [rowB]; exact List.ne_nil_of_mem placedW)
    objects
  -- Freeze the stage: its publication takes the pointer slot.
  have openOk : Publication.Allowed e.pub (.openPointers n 0) :=
    ⟨by rw [filled.kept.phase]; exact preparingB, by rw [filled.kept.slot]; exact free,
      by rw [filled.kept.parent, filled.kept.head, rowB]; rfl, filled.complete⟩
  have idle : Index.Allowed e.index .publicationBegins := by
    show e.index.busy = false
    rw [filled.index]
    show r.index.busy = false
    rw [inv.links.busy_slot, free]
    rfl
  have draftE : Staged.Allowed tm.staged e.stage (.freeze 0) := by
    rw [filled.stage]
    exact ⟨draft, rfl⟩
  have frozenE : Staged.Allowed tm.staged (Staged.apply e.stage (.freeze 0)) .writePointers := by
    rw [filled.stage]
    exact ⟨rfl, rfl⟩
  have stepF := step_freeze (tm := tm) n 0 filled.stagePub filled.whole openOk idle draftE frozenE
  let f : State := { e with
    pub := Publication.apply tm.publication e.pub (.openPointers n 0)
    index := Index.apply e.index .publicationBegins
    stage := Staged.apply (Staged.apply e.stage (.freeze 0)) .writePointers }
  have heldF : Publication.holds f.pub n (e.pub.epoch + 1) :=
    ⟨rfl, rfl, by simp [f, Publication.apply, Publication.setPhase]⟩
  have runF : Star (Step tm) r f := (Star.head stepB runE).tail stepF
  -- Commit, index, announce.
  have all : (f.pub.pubs n).required = f.pub.placements := by
    show (e.pub.pubs n).required = e.pub.placements
    rw [filled.kept.required, filled.kept.placements, rowB]
    rfl
  have aboveF : f.channel.floor ≤ release := by
    show e.channel.floor ≤ release
    rw [filled.channel]
    exact above
  have boundF : f.stagePub = some n := filled.stagePub
  obtain ⟨t, runT, announced, boundT, phaseT, readyT, gone⟩ :=
    can_announce (tm := tm) (inv.reach runF) (wiring.reach runF inv) heldF filled.whole all
      filled.declared aboveF
  -- The index picks the release up and the stage is recorded released.
  have boundT' : t.stagePub = some n := boundT.trans boundF
  have stepU := step_stage_index (tm := tm) (s := t) (by rw [boundT']; rfl) announced.indexed.1
    (readyT boundF)
  let u : State := { t with stage := Staged.apply t.stage .index }
  have stepV := step_stage_complete (tm := tm) (s := u) 0
    ⟨phaseT, readyT boundF, rfl⟩
  refine ⟨_, (runF.trans runT).trans (.tail (.single stepU) stepV),
    ⟨announced.head, announced.ready, announced.whole, announced.declared, announced.served,
      announced.indexed, announced.attested, announced.frontier⟩,
    boundT', rfl, fun j done => ?_⟩
  have other : j ≠ n := by
    intro same
    rw [same, fresh] at done
    simp at done
  exact gone j other (done_stays_run (pub_star runF) done)

/-! ## Publishing from any state -/

/-- What `Published` says of the past follows from the run getting ready and
then publishing. -/
theorem published_of_ready {s r t : State} {n : Nat} {objects : List Nat} {release : Nat}
    (inv : Inv s) (runR : Star (Step tm) s r) (fresh : r.pub.phase n = none)
    (holder : ∀ x, s.pub.slot = some x →
      r.pub.phase x = some .ready ∨ r.pub.phase x = some .retired)
    (announced : Announced n objects release t)
    (gone : ∀ j, r.pub.phase j = some .ready ∨ r.pub.phase j = some .retired →
      t.pub.phase j = some .retired) :
    Published s n objects release t where
  fresh := by
    cases before : s.pub.phase n with
    | none => rfl
    | some _ => exact absurd fresh (born_stays_run (pub_star runR) (by rw [before]; simp))
  announced := announced
  previous := fun h isHead =>
    gone h (done_stays_run (pub_star runR) (.inl (inv.pub.head_ready h isHead)))
  holder := fun x isHolder => gone x (holder x isHolder)

/-- **A release can always be published.** From every state that satisfies
the invariant, of a registry with at least one placement whose authority row
was not removed, for any objects and any release at or above the channel's
floor, some run makes a new publication the head with its manifest sealed,
every placement serving it, the index rebuilt from it, and the channel
serving the release. The head it replaces and the publication that held the
pointer slot end retired. -/
theorem can_publish {s : State} (inv : Inv s) (wiring : Wiring s)
    (alive : s.auth.removed = false) (placed : s.pub.placements ≠ []) (objects : List Nat)
    {release : Nat} (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm) (Published s n objects release) s := by
  obtain ⟨r, runR, free, ⟨w, writer⟩, _, frameR, holder⟩ :=
    can_make_ready (tm := tm) inv wiring alive placed
  obtain ⟨n, fresh, t, runT, announced, gone⟩ :=
    publish_when_ready (tm := tm) (inv.reach runR) (wiring.reach runR inv) free writer objects
      (release := release) (by rw [frameR.channel]; exact above)
  exact ⟨n, t, runR.trans runT, published_of_ready inv runR fresh holder announced gone⟩

/-- **A staged release can always be released.** The same through a draft
stage: a new revision is written, frozen, committed, indexed, and announced,
and the stage ends released, bound to the new head. -/
theorem can_release_stage {s : State} (inv : Inv s) (wiring : Wiring s)
    (alive : s.auth.removed = false) (placed : s.pub.placements ≠ [])
    (draft : s.stage.phase = some .draft) (objects : List Nat) {release : Nat}
    (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm)
      (fun t => Published s n objects release t ∧ t.stagePub = some n ∧
        t.stage.phase = some .released) s := by
  obtain ⟨r, runR, free, ⟨w, writer⟩, _, frameR, holder⟩ :=
    can_make_ready (tm := tm) inv wiring alive placed
  obtain ⟨n, fresh, t, runT, announced, bound, released, gone⟩ :=
    release_stage_when_ready (tm := tm) (inv.reach runR) (wiring.reach runR inv) free writer
      (by rw [frameR.stagePhase]; exact draft) objects (release := release)
      (by rw [frameR.channel]; exact above)
  exact ⟨n, t, runR.trans runT, published_of_ready inv runR fresh holder announced gone, bound,
    released⟩

/-- From every state reachable from a new registry whose first writer is one
of its placements, a release can be published unless the authority row was
removed. -/
theorem reachable_can_publish {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) {s : State}
    (run : Star (Step tm) (State.initial placements writer) s) (alive : s.auth.removed = false)
    (objects : List Nat) {release : Nat} (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm) (Published s n objects release) s := by
  have inv := (Inv.initial placed).reach run
  have wiring := (Wiring.initial placements writer).reach run (Inv.initial placed)
  refine can_publish inv wiring alive ?_ objects above
  rw [Publication.placements_never_change (pub_star run)]
  exact List.ne_nil_of_mem placed

/-- From every state reachable from a new registry in which the stage is a
draft, a staged release can be released unless the authority row was
removed. -/
theorem reachable_can_release_stage {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) {s : State}
    (run : Star (Step tm) (State.initial placements writer) s) (alive : s.auth.removed = false)
    (draft : s.stage.phase = some .draft) (objects : List Nat) {release : Nat}
    (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm)
      (fun t => Published s n objects release t ∧ t.stagePub = some n ∧
        t.stage.phase = some .released) s := by
  have inv := (Inv.initial placed).reach run
  have wiring := (Wiring.initial placements writer).reach run (Inv.initial placed)
  refine can_release_stage inv wiring alive ?_ draft objects above
  rw [Publication.placements_never_change (pub_star run)]
  exact List.ne_nil_of_mem placed

/-! ## Nothing abandoned stands in the way -/

/-- A publication abandoned while writing pointers does not block the
registry: a release can still be published, and the abandoned publication
ends retired. -/
theorem abandoned_pointer_phase_can_publish {s : State} (inv : Inv s) (wiring : Wiring s)
    (alive : s.auth.removed = false) (placed : s.pub.placements ≠ []) {x : Nat}
    (held : s.pub.slot = some x) (_abandoned : s.pub.phase x = some .writingPointers)
    (objects : List Nat) {release : Nat} (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm)
      (fun t => Published s n objects release t ∧ t.pub.phase x = some .retired) s := by
  obtain ⟨n, t, run, done⟩ := can_publish (tm := tm) inv wiring alive placed objects above
  exact ⟨n, t, run, done, done.holder x held⟩

/-- A failed publication that still holds the slot, its pointers not yet
restored, does not block the registry: a release can still be published, and
the failed publication ends retired. -/
theorem failed_predecessor_can_publish {s : State} (inv : Inv s) (wiring : Wiring s)
    (alive : s.auth.removed = false) (placed : s.pub.placements ≠ []) {x : Nat}
    (held : s.pub.slot = some x) (_failed : s.pub.phase x = some .failed)
    (objects : List Nat) {release : Nat} (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm)
      (fun t => Published s n objects release t ∧ t.pub.phase x = some .retired) s := by
  obtain ⟨n, t, run, done⟩ := can_publish (tm := tm) inv wiring alive placed objects above
  exact ⟨n, t, run, done, done.holder x held⟩

/-- Publications that hold tickets at the write authority, so that the writer
cannot be changed, do not block the registry: a release can still be
published. -/
theorem in_flight_writer_can_publish {s : State} (inv : Inv s) (wiring : Wiring s)
    (alive : s.auth.removed = false) (placed : s.pub.placements ≠ []) {x : Nat}
    (_flying : unfinished (s.pub.phase x)) (objects : List Nat) {release : Nat}
    (above : s.channel.floor ≤ release) :
    ∃ n, CanReach (Step tm) (Published s n objects release) s :=
  can_publish inv wiring alive placed objects above

/-- A frozen stage can always be released, whatever state its publication
and the registry are in: its pointer phase is finished and committed, the
slot is freed, the index is rebuilt and picks the release up, and the stage is
recorded released. -/
theorem frozen_stage_can_release {s : State} (inv : Inv s) (wiring : Wiring s)
    (frozen : s.stage.phase = some .releasing) :
    CanReach (Step tm) (fun t => t.stage.phase = some .released) s := by
  obtain ⟨a, runA, free, calm, frameA, _⟩ := can_clear_slot (tm := tm) inv wiring
  have invA := inv.reach runA
  have frozenA : a.stage.phase = some .releasing := by rw [frameA.stagePhase]; exact frozen
  have ready := calm frozenA
  have bound := invA.staged.stage_bound (.inl frozenA)
  have stepB := step_install (tm := tm) invA free
  let b : State := { a with index := reindexed a.index }
  have stepC := step_stage_index (tm := tm) (s := b) bound rfl ready
  let c : State := { b with stage := Staged.apply b.stage .index }
  have stepD := step_stage_complete (tm := tm) (s := c) 0 ⟨frozenA, ready, rfl⟩
  exact ⟨_, runA.trans (.tail (.tail (.single stepB) stepC) stepD), rfl⟩

/-! ## Why the authority row must not be removed -/

/-- A removed authority row has no effective writer. -/
theorem effective_alive {a : Authority.State} {p : Nat} (writer : Authority.effective a = some p) :
    a.removed = false := by
  unfold Authority.effective at writer
  split at writer
  · split at writer
    · rename_i conditions
      exact conditions.2.2.1
    · cases writer
  · cases writer

/-- Reduces the steps named by a case of `Shape` to their definitions. -/
local macro "reduce_removed" : tactic =>
  `(tactic| simp only [Publication.apply, Publication.failed, Authority.apply,
      Authority.Allowed] at *)

/-- No transaction un-removes an authority row with no write in flight, opens
a ticket on it, or moves the head. -/
theorem removed_registry_stays {s t : State} (removed : s.auth.removed = true)
    (idle : s.auth.inflight = 0) (step : Step tm s t) :
    t.auth.removed = true ∧ t.auth.inflight = 0 ∧ t.pub.head = s.pub.head := by
  cases step.shape with
  | plain e calm ok => exact ⟨removed, idle, (quiet_frame calm ok tm.publication).2.2.1⟩
  | create id parent required now w writer =>
    rw [effective_alive writer] at removed
    cases removed
  | revise id required now w writer =>
    rw [effective_alive writer] at removed
    cases removed
  | authority a join ok =>
    cases a <;> (try reduce_removed) <;> (try have := effective_alive ok) <;> grind
  | _ => (try reduce_removed) <;> grind

/-- A registry whose authority row was removed never moves its head again. -/
theorem removed_registry_never_publishes {s t : State} (removed : s.auth.removed = true)
    (idle : s.auth.inflight = 0) (run : Star (Step tm) s t) : t.pub.head = s.pub.head := by
  have all : t.auth.removed = true ∧ t.auth.inflight = 0 ∧ t.pub.head = s.pub.head := by
    induction run with
    | refl => exact ⟨removed, idle, rfl⟩
    | tail _ step ih =>
      obtain ⟨still, none, same⟩ := removed_registry_stays ih.1 ih.2.1 step
      exact ⟨still, none, same.trans ih.2.2⟩
  exact all.2.2

/-- Removal is reachable and final: a new registry whose first writer is
confirmed and whose authority row is then removed never has a head. -/
theorem removed_registry_cannot_publish :
    ∃ s, Star (Step .standard) (State.initial [1] ⟨1, 0, 0⟩) s ∧
      ∀ t, Star (Step .standard) s t → t.pub.head = none := by
  let events : List Event :=
    [.authority (.fence 1 1), .authority (.recordFence 1), .authority (.confirm 1),
      .authority (.remove 1)]
  refine ⟨run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) events,
    star_run (allowed := Allowed .standard) (by decide), fun t later => ?_⟩
  exact removed_registry_never_publishes (by decide) (by decide) later

/-! ## Why a staged release needs a draft -/

/-- A stage row that is neither a draft nor frozen is neither after any step
of the stage. -/
theorem staged_spent_stays {s t : Staged.State} {stm : Staged.Timing} (step : Staged.Step stm s t)
    (spent : s.phase ≠ some .draft ∧ s.phase ≠ some .releasing) :
    t.phase ≠ some .draft ∧ t.phase ≠ some .releasing := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e <;> simp only [Staged.Allowed] at allowed <;> simp only [Staged.apply] <;> grind

/-- The same over any run of the stage row. -/
theorem staged_spent_run {s t : Staged.State} {stm : Staged.Timing}
    (run : Star (Staged.Step stm) s t)
    (spent : s.phase ≠ some .draft ∧ s.phase ≠ some .releasing) :
    t.phase ≠ some .draft ∧ t.phase ≠ some .releasing := by
  induction run with
  | refl => exact spent
  | tail _ step ih => exact staged_spent_stays step ih

/-- A released, discarded, or pruned stage is never a draft or frozen
again. -/
theorem spent_stage_stays_spent {s t : State} (run : Star (Step tm) s t)
    (spent : s.stage.phase ≠ some .draft ∧ s.stage.phase ≠ some .releasing) :
    t.stage.phase ≠ some .draft ∧ t.stage.phase ≠ some .releasing := by
  induction run with
  | refl => exact spent
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact staged_spent_run (star_run allowed.2.2.2.2.2.2) ih

/-- A released, discarded, or pruned stage takes no further revision. -/
theorem spent_stage_refuses_revision {s : State}
    (spent : s.stage.phase ≠ some .draft ∧ s.stage.phase ≠ some .releasing) (id : Nat)
    (required : List Nat) (now : Nat) : ¬ Allowed tm s (.stageEdit id required now) := by
  intro allowed
  have edit := (accepted_cons.mp allowed.2.2.2.2.2.2).1
  exact spent.1 edit

end Hub.Publish.Registry
