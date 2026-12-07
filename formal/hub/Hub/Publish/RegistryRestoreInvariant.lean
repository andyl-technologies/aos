import Hub.Publish.RegistryRestore
import Hub.Publish.RegistryInvariant
import Hub.Publish.RestoreInvariant

/-!
# A registry across a database restore: what the pass re-establishes

This module proves the central fact about `Hub.Publish.RegistryRestore`: the
registry invariant of `Hub.Publish.RegistryInvariant`, which holds of every
serving registry, holds again after the reconciliation pass, whatever the
stores received between the backup and the restore.

## How the proof goes

The registry invariant has two kinds of clause. Most speak only of rows:
the links between publications, the index, the release chain, the stage, the
tickets, and the sessions, and the invariants of the rows that hold nothing
of a store. `DbOk` collects the ones the pass relies on. A backup of a
serving registry satisfies `DbOk`, and so do the restored rows, because a
restore replaces only what is in a store.

The others speak of stores: the pointers and pointer writes of the
publication rows, and the floors and the writes of the authority row. For
these the restored rows are simply wrong, and the pass does not trust them.
It rebuilds the watermarks from the pointers, and it rebuilds the authority
row from the confirmation receipt. `AuthStores` is what the stores and the
receipt satisfy at all times, restore or not: every floor is at the
confirmed generation, and every write sent or landed is of a confirmed
generation and, if of the newest, went to the confirmed writer.

`reconciled_inv` puts the two together.

## Theorems

* `finish_cases`, `finish_ready`, `finish_none`: what the pass does to a
  publication's state.
* `run_keeps`: a property kept by every step of a row is kept by a list of
  them.
* `floor_le_top`: no floor of a placement is above `floorTop`.
* `pubPart_cases`, `authPart_cases`: the publication and authority steps a
  transaction contains.
* `mint_ge`: the generation counter never decreases.
* `AuthStores.of_inv`, `AuthStores.congr`: the store facts follow from the
  authority invariant, and depend only on the stores.
* `DbOk.of_inv`, `DbOk.restore`: a serving registry's rows are well formed,
  and stay so when restored over other stores.
* `reconcilePub_inv`, `reconcileAuth_inv`, `reconcileMirror_inv`: the
  publication rows, the authority row, and the import row after the pass
  satisfy their invariants.
* `reconciled_links`, `reconciled_stage`, `reconciled_sessions`,
  `reconciled_tickets`: the links between rows hold after the pass.
* `reconciled_inv`: the registry after the pass satisfies the registry
  invariant.
-/

namespace Hub.Publish.RegistryRestore

open Hub.Publish.Publication (Phase complete)
open Hub.Publish.Registry (Links StageLinks Tickets Sessions unfinished)

/-! ## Helpers -/

/-- The pass either retires a publication that was not over, or leaves its
state alone. -/
theorem finish_cases (x : Option Phase) :
    (over x = true ∧ finish x = some .retired ∧
        (x = some .preparing ∨ x = some .writingPointers ∨ x = some .failed)) ∨
      (over x = false ∧ finish x = x ∧ x ≠ some .preparing ∧ x ≠ some .writingPointers ∧
        x ≠ some .failed) := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [finish, over]

/-- The pass leaves a `ready` publication `ready` and makes nothing
`ready`. -/
@[simp] theorem finish_ready {x : Option Phase} : finish x = some .ready ↔ x = some .ready := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [finish]

/-- The pass creates and removes no publication row. -/
@[simp] theorem finish_none {x : Option Phase} : finish x = none ↔ x = none := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [finish]

/-- A property kept by every step of a row is kept by a list of steps. -/
theorem run_keeps {σ ε : Type} {apply : σ → ε → σ} {P : σ → Prop}
    (keeps : ∀ s e, P s → P (apply s e)) : ∀ (l : List ε) (s : σ), P s → P (run apply s l)
  | [], _, h => h
  | e :: rest, s, h => run_keeps keeps rest (apply s e) (keeps s e h)

/-- No floor of a placement of the surface is above `floorTop`. -/
theorem floor_le_top {a : Authority.State} {p : Nat} (placed : p ∈ a.placements) :
    a.floor p ≤ floorTop a := by
  have key : ∀ l : List Nat, p ∈ l →
      a.floor p ≤ l.foldr (fun q top => max top (a.floor q)) 0 := by
    intro l
    induction l with
    | nil => intro h; cases h
    | cons q rest ih =>
      intro h
      simp only [List.foldr_cons]
      rcases List.mem_cons.mp h with rfl | h
      · exact Nat.le_max_right _ _
      · exact Nat.le_trans (ih h) (Nat.le_max_left _ _)
  exact key _ placed

/-- A transaction contains no publication step or exactly one, and if that
one creates a publication, the transaction is one that creates it. -/
theorem pubPart_cases (r : Registry.State) (e : Registry.Event) :
    Registry.pubPart r e = [] ∨
      ∃ pe, Registry.pubPart r e = [pe] ∧
        ∀ id parent required now, pe = .create id parent required now → created e = some id := by
  cases e with
  | publication pe =>
    right
    refine ⟨pe, rfl, ?_⟩
    rintro id parent required now rfl
    rfl
  | stageEdit id required now =>
    right
    refine ⟨_, rfl, ?_⟩
    intro id' parent required' now' eq
    simp only [Publication.Event.create.injEq] at eq
    simp [created, eq.1]
  | stageFreeze now =>
    simp only [Registry.pubPart]
    split
    · right
      exact ⟨_, rfl, fun _ _ _ _ eq => by cases eq⟩
    · left; rfl
  | _ => left; rfl

/-- A transaction contains the authority step it is, a ticket opened or
closed for a publication, or no authority step. -/
theorem authPart_cases (r : Registry.State) (e : Registry.Event) :
    (∃ a, e = .authority a ∧ Registry.authPart r e = [a]) ∨ Registry.authPart r e = [] ∨
      (∃ w, Registry.authPart r e = [.openTicket w]) ∨
      Registry.authPart r e = [.closeTicket] := by
  cases e with
  | authority a => exact .inl ⟨a, rfl, rfl⟩
  | _ =>
    right
    simp only [Registry.authPart]
    split <;> (try split) <;> simp

/-- The generation counter never decreases. -/
theorem mint_ge {s : State} {e : Registry.Event} (free : generationFree s e) :
    s.minted ≤ mint s.minted e := by
  unfold generationFree at free
  unfold mint
  split <;> simp_all <;> omega

/-! ## What the stores satisfy at all times -/

/-- What the store floors, the writes sent, the writes landed, and the
confirmation receipt satisfy, whatever the authority row says. -/
structure AuthStores (a : Authority.State) (seen : Seen) : Prop where
  /-- Every floor is at the confirmed generation. -/
  fenced : ∀ p ∈ a.placements, seen.observedGen ≤ a.floor p
  /-- Only a placement of the surface has a floor. -/
  off : ∀ p, p ∉ a.placements → a.floor p = 0
  /-- The confirmed writer is a placement of the surface. -/
  placed : ∀ w, seen.observed = some w → w.placement ∈ a.placements
  /-- A sent write names a placement of the surface and a confirmed
  generation; if it is the newest, it names the confirmed writer. -/
  dispatched : ∀ t ∈ a.dispatched, t.placement ∈ a.placements ∧
    t.generation ≤ seen.observedGen ∧
    (t.generation = seen.observedGen → ∃ w, seen.observed = some w ∧ w.placement = t.placement)
  /-- The same holds of every write that landed. -/
  landed : ∀ t ∈ a.landed, t.generation ≤ seen.observedGen ∧
    (t.generation = seen.observedGen → ∃ w, seen.observed = some w ∧ w.placement = t.placement)
  /-- Writes that landed under one generation landed at one placement. -/
  single : ∀ t ∈ a.landed, ∀ u ∈ a.landed, t.generation = u.generation → t.placement = u.placement

/-- A row that satisfies the authority invariant, with a receipt that agrees
with it, satisfies the store facts. -/
theorem AuthStores.of_inv {a : Authority.State} {seen : Seen} (inv : Authority.Inv a)
    (off : ∀ p, p ∉ a.placements → a.floor p = 0) (writer : seen.observed = a.observed)
    (generation : seen.observedGen = a.observedGen) : AuthStores a seen where
  fenced := by rw [generation]; exact inv.floor_observed
  off := off
  placed := by rw [writer]; exact inv.writers_placed.2
  dispatched := by rw [writer, generation]; exact inv.dispatched_bound
  landed := by rw [writer, generation]; exact inv.landed_bound
  single := inv.landed_single

/-- The store facts depend only on the placements and the stores. -/
theorem AuthStores.congr {a b : Authority.State} {seen : Seen}
    (placements : b.placements = a.placements) (floor : b.floor = a.floor)
    (dispatched : b.dispatched = a.dispatched) (landed : b.landed = a.landed)
    (h : AuthStores a seen) : AuthStores b seen := by
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := h
  constructor <;> simp only [placements, floor, dispatched, landed] <;> assumption

/-! ## What the rows satisfy, restored or not -/

/-- The part of the registry invariant that speaks only of rows, as far as
the pass relies on it. -/
structure DbOk (r : Registry.State) : Prop where
  /-- The head is a `ready` publication. -/
  head_ready : ∀ id, r.pub.head = some id → r.pub.phase id = some .ready
  /-- A `ready` publication is the head. -/
  ready_head : ∀ id, r.pub.phase id = some .ready → r.pub.head = some id
  /-- A `ready` publication has every declared object recorded present. -/
  ready_complete : ∀ id, r.pub.phase id = some .ready → complete (r.pub.pubs id)
  /-- The recorded fence is not ahead of the desired generation. -/
  auth_fenced : r.auth.fencedGen ≤ r.auth.desiredGen
  /-- The desired writer is a placement of the surface. -/
  auth_desired : r.auth.desired.placement ∈ r.auth.placements
  /-- Every manifest session is well formed. -/
  manifest : ∀ id, Manifest.Inv (r.manifest id)
  /-- The index row is well formed. -/
  index : Index.Inv r.index
  /-- The channel row is well formed. -/
  channel : Channel.Inv r.channel
  /-- The release chain is well formed. -/
  release : Release.Inv r.release
  /-- The stage row is well formed. -/
  stage : Staged.Inv r.stage
  /-- A fresh index was installed with the slot free, from the current
  head. -/
  fresh_current : r.index.status = .fresh → r.index.busy = false ∧ r.index.source = r.index.head
  /-- The release chain calls committed only what is or was the head. -/
  committed_phase : ∀ id, r.release.publication id = .committed →
    r.pub.phase id = some .ready ∨ r.pub.phase id = some .retired
  /-- The release chain calls failed only what failed. -/
  failed_phase : ∀ id, r.release.publication id = .failed →
    r.pub.phase id = some .failed ∨ r.pub.phase id = some .retired
  /-- A publication without a verdict is not committed and has not failed. -/
  preparing_phase : ∀ id, r.release.publication id = .preparing →
    r.pub.phase id = none ∨ r.pub.phase id = some .preparing ∨
      r.pub.phase id = some .writingPointers
  /-- The stage and its publication agree. -/
  staged : StageLinks r
  /-- A publication that does not exist has no session. -/
  unborn : ∀ id, r.pub.phase id = none → (r.manifest id).session = none
  /-- A sealed session froze its publication's required placement set. -/
  sealed_required : ∀ id x, (r.manifest id).session = some x → x.phase = .sealed →
    x.required = (r.pub.pubs id).required

/-- A registry that satisfies the registry invariant has well-formed rows. -/
theorem DbOk.of_inv {r : Registry.State} (inv : Registry.Inv r) : DbOk r where
  head_ready := inv.pub.head_ready
  ready_head := inv.pub.ready_head
  ready_complete := fun id h => inv.pub.immutables id (.inr h)
  auth_fenced := inv.auth.fenced_le
  auth_desired := inv.auth.writers_placed.1
  manifest := inv.manifest
  index := inv.index
  channel := inv.channel
  release := inv.release
  stage := inv.stage
  fresh_current := inv.links.fresh_current
  committed_phase := inv.links.committed_phase
  failed_phase := inv.links.failed_phase
  preparing_phase := inv.links.preparing_phase
  staged := inv.staged
  unborn := inv.sessions.unborn
  sealed_required := inv.sessions.sealed_required

/-- Well-formed rows stay well formed when restored over other stores. -/
theorem DbOk.restore {c : Registry.State} (ok : DbOk c) (live : Registry.State) :
    DbOk (restoreReg c live) where
  head_ready := ok.head_ready
  ready_head := ok.ready_head
  ready_complete := ok.ready_complete
  auth_fenced := ok.auth_fenced
  auth_desired := ok.auth_desired
  manifest := ok.manifest
  index := ok.index
  channel := ok.channel
  release := ok.release
  stage := ok.stage
  fresh_current := ok.fresh_current
  committed_phase := ok.committed_phase
  failed_phase := ok.failed_phase
  preparing_phase := ok.preparing_phase
  staged :=
    ⟨ok.staged.stage_preparing, ok.staged.stage_writing, ok.staged.stage_ready,
      ok.staged.stage_failed, ok.staged.stage_bound, ok.staged.stage_frozen⟩
  unborn := ok.unborn
  sealed_required := ok.sealed_required

/-! ## Each row after the pass -/

/-- The publication rows after the pass satisfy the publication invariant. -/
theorem reconcilePub_inv {db : Publication.State}
    (head_ready : ∀ id, db.head = some id → db.phase id = some .ready)
    (ready_head : ∀ id, db.phase id = some .ready → db.head = some id)
    (ready_complete : ∀ id, db.phase id = some .ready → complete (db.pubs id)) :
    Publication.Inv (reconcilePub db) := by
  have cases := fun id => finish_cases (db.phase id)
  constructor <;> simp only [reconcilePub] <;> grind

/-- The authority row after the pass satisfies the authority invariant: it
has the confirmed writer, no ticket, and a pending request above every
generation a store has seen. -/
theorem reconcileAuth_inv {a : Authority.State} {seen : Seen} (stores : AuthStores a seen)
    (fenced : a.fencedGen ≤ a.desiredGen) (desired : a.desired.placement ∈ a.placements) :
    Authority.Inv (reconcileAuth seen a) := by
  have top : ∀ p, a.floor p ≤ floorTop a := fun p => by
    by_cases h : p ∈ a.placements
    · exact floor_le_top h
    · rw [stores.off p h]; exact Nat.zero_le _
  exact
    { unready_gap := fun _ => ⟨by simp only [reconcileAuth, nextGeneration]; omega, rfl⟩
      ready_agree := fun h => by simp [reconcileAuth] at h
      fenced_le := by simp only [reconcileAuth, nextGeneration]; omega
      fenced_real := fun h => by simp only [reconcileAuth, nextGeneration] at h; omega
      floor_observed := stores.fenced
      floor_le := fun p => by
        have := top p
        simp only [reconcileAuth, nextGeneration]
        omega
      writers_placed :=
        ⟨by
          simp only [reconcileAuth]
          cases h : seen.observed with
          | none => exact desired
          | some w => exact stores.placed w h,
          stores.placed⟩
      dispatched_bound := stores.dispatched
      landed_bound := stores.landed
      landed_single := stores.single }

/-- What the import row and the store satisfy while reconciling: a
catalogued object has its bytes, and its row is committed or gone. -/
def MirrorDb (m : Mirror.State) : Prop :=
  m.catalogued = true → m.final = true ∧ (m.row = none ∨ m.row = some .committed)

/-- The import row after the pass satisfies the import invariant. -/
theorem reconcileMirror_inv {m : Mirror.State} (ok : MirrorDb m) :
    Mirror.Inv (reconcileMirror m) := by
  unfold MirrorDb at ok
  constructor <;> simp only [reconcileMirror] <;> grind

/-! ## The links between rows after the pass -/

/-- After the pass the publications, the index, and the release chain
agree. -/
theorem reconciled_links {r : Registry.State} (ok : DbOk r) (seen : Seen) :
    Links (reconcileReg seen r) := by
  have cases := fun id => finish_cases (r.pub.phase id)
  have fresh := ok.fresh_current
  have committed := ok.committed_phase
  have failed := ok.failed_phase
  have preparing := ok.preparing_phase
  constructor <;>
    simp only [reconcileReg, reconcilePub, reconcileIndex, reconcileRelease] <;> grind

/-- After the pass the stage and its publication agree, and a stage whose
publication the pass retired is a draft with a failed publication. -/
theorem reconciled_stage {r : Registry.State} (ok : DbOk r) (seen : Seen) :
    StageLinks (reconcileReg seen r) ∧ Staged.Inv (reconcileStage r) := by
  have cases := fun id => finish_cases (r.pub.phase id)
  obtain ⟨preparing, writing, ready, failed, bound, frozen⟩ := ok.staged
  obtain ⟨alive, done, readyFrozen⟩ := ok.stage
  have committed := ok.committed_phase
  have failedPhase := ok.failed_phase
  refine ⟨?_, ?_⟩ <;> constructor <;>
    simp only [reconcileReg, reconcilePub, reconcileRelease, reconcileStage] <;> grind

/-- After the pass sessions and publications agree. -/
theorem reconciled_sessions {r : Registry.State} (ok : DbOk r) (seen : Seen) :
    Sessions (reconcileReg seen r) ∧ ∀ id, Manifest.Inv ((reconcileReg seen r).manifest id) := by
  have cases := fun id => finish_cases (r.pub.phase id)
  have unborn := ok.unborn
  have required := ok.sealed_required
  refine ⟨?_, ?_⟩
  · constructor <;> simp only [reconcileReg, reconcilePub, Registry.sealed] <;> grind
  · intro id
    have session := ok.manifest id
    simp only [reconcileReg]
    split
    · constructor <;> simp
    · exact session

/-- After the pass no publication holds a ticket and none is in flight. -/
theorem reconciled_tickets (r : Registry.State) (seen : Seen) :
    Tickets (reconcileReg seen r) := by
  have cases := fun id => finish_cases (r.pub.phase id)
  constructor <;> simp only [reconcileReg, reconcilePub, reconcileAuth, unfinished] <;> grind

/-! ## The registry after the pass -/

/-- **The registry after the pass satisfies the registry invariant**, given
well-formed rows and the facts the stores satisfy at all times. -/
theorem reconciled_inv {r : Registry.State} {seen : Seen} (ok : DbOk r)
    (stores : AuthStores r.auth seen) : Registry.Inv (reconcileReg seen r) where
  pub := reconcilePub_inv ok.head_ready ok.ready_head ok.ready_complete
  auth := reconcileAuth_inv stores ok.auth_fenced ok.auth_desired
  manifest := (reconciled_sessions ok seen).2
  index := ok.index
  channel := by
    have ⟨floor, signed⟩ := ok.channel
    constructor <;> simp only [reconcileReg, reconcileChannel] <;> split <;> grind
  release := by
    have cases := fun id => finish_cases (r.pub.phase id)
    have committed := ok.committed_phase
    obtain ⟨chained, promoted, numbered, stamped⟩ := ok.release
    exact
      { ledger_chained := chained
        ledger_promoted := promoted
        timestamps_numbered := numbered
        timestamps_committed := fun t member => by
          have := stamped t member
          simp only [reconcileReg, reconcileRelease]
          grind }
  stage := (reconciled_stage ok seen).2
  links := reconciled_links ok seen
  staged := (reconciled_stage ok seen).1
  tickets := reconciled_tickets r seen
  sessions := (reconciled_sessions ok seen).1

end Hub.Publish.RegistryRestore
