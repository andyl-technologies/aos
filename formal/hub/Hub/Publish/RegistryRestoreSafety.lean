import Hub.Publish.RegistryRestoreInvariant

/-!
# A registry across a database restore: what always holds

`Hub.Publish.RegistryRestoreInvariant` shows that the reconciliation pass
re-establishes the registry invariant from well-formed rows and true store
facts. This module shows that those two premises hold whenever the pass runs,
and draws the consequences.

## The invariant

`Inv` says:

* while serving, the registry invariant and the import invariant hold, the
  receipts outside the database agree with the rows, and every generation a
  row, a store, or a pointer write names is below the generation counter;
* while reconciling, the rows are well formed (`DbOk`) and a catalogued
  mirror object has its bytes;
* at all times, the stores and the confirmation receipt satisfy
  `AuthStores`, and only a placement of the registry has pointers;
* a saved backup is a set of well-formed rows of this registry.

## What follows

**The registry invariant holds again after reconciliation**
(`reconcile_restores_invariant`), and so do the four properties of
`Hub.Publish.RegistryInvariant`, in every serving state across any number of
restores (`serving_invariant`).

**Nothing published before the restore is lost.** "Published" is what is in
a store or was shown to the world: the pointers on each placement, each
store's write floor, every write that landed, the stage and final objects of
the import (`stores`), and the receipts (`Seen`).

* A restore followed by the pass changes none of the stores
  (`published_survives_restore`).
* After the pass a placement is served exactly when its store holds the
  restored head's pointers (`reconciled_serves_held_head`); a placement that
  holds anything else serves no mutable path, and its pointers stay where
  they are until a new publication advances it.
* No number that was shown is issued again: the index generation, the
  channel floor, the ledger generation, and the timestamp version never go
  back, over any run with any number of restores
  (`seen_never_backward_run`); the next index install, ledger advance, and
  timestamp take the number after the newest one shown
  (`install_issues_unseen`, `ledger_advance_issues_unseen`,
  `timestamp_issues_unseen`); a channel is never advanced or listed below
  the floor shown (`advance_not_below_seen_floor`,
  `frontier_not_below_seen_floor`); a new publication never takes a
  generation that any store names (`create_never_reuses_stored_generation`);
  and after the pass the authority asks for a generation above every one a
  store has seen, with no effective writer until it is confirmed
  (`reconciled_generation_unseen`).
* Writes that landed under one generation landed at one placement, across
  restores (`one_writer_per_generation`).

**Nothing from before the restore acts after it.** A caller of an earlier
incarnation is refused on every row (`stale_incarnation_refused`,
`stale_scheduler_refused`); while reconciling nothing commits
(`no_step_while_reconciling`); the pass leaves no publication in flight and
no ticket (`reconcile_leaves_nothing_inflight`).

**Nothing is stuck.** Reconciliation can always be left
(`can_leave_reconciliation`), and a frozen stage whose publication the pass
retired is a draft that can be edited (`retired_stage_is_draft`).

## Theorems

* `mirror_catalogued_kept`: an import step never removes an object from the
  catalogue.
* `release_grows`: a release chain step never removes a ledger or timestamp
  row.
* `pub_frame`, `auth_frame`: what a registry transaction keeps of the
  publication stores and the authority floors.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds initially, is
  preserved, and so holds in every reachable state.
* `reconcile_restores_invariant`, `serving_invariant`: the registry and
  import invariants hold after the pass and in every serving state.
* `can_leave_reconciliation`: reconciliation can always be left.
* `no_step_while_reconciling`, `stale_incarnation_refused`,
  `stale_scheduler_refused`, `restore_mints_incarnation`,
  `reconcile_leaves_nothing_inflight`: nothing from before the restore acts
  after it.
* `retired_stage_is_draft`: a frozen stage whose publication is gone can be
  edited.
* `restore_keeps_stores`, `reconcile_keeps_stores`,
  `published_survives_restore`: the stores are not changed.
* `reconciled_serves_held_head`, `served_pointers_are_head`: what is served.
* `one_writer_per_generation`: one writer per generation across restores.
* `seen_never_backward`, `seen_never_backward_run`, `install_issues_unseen`,
  `ledger_advance_issues_unseen`, `timestamp_issues_unseen`,
  `advance_not_below_seen_floor`, `frontier_not_below_seen_floor`,
  `create_never_reuses_stored_generation`, `reconciled_generation_unseen`: no
  number that was shown is issued again.
-/

namespace Hub.Publish.RegistryRestore

open Hub.Publish.Publication (Phase complete)

variable {tm : Timing}

/-! ## Frames -/

/-- Every generation a row, a store, or a pointer write names is below a
bound. -/
def Bounded (db : Publication.State) (m : Nat) : Prop :=
  (∀ id, db.phase id ≠ none → id < m) ∧ (∀ p id, db.pointer p = some id → id < m) ∧
    ∀ p o id, db.op p = some o → o.value = some id → id < m

/-- Only a placement of the registry has pointers or a write in transit. -/
def Placed (db : Publication.State) : Prop :=
  ∀ p, p ∉ db.placements → db.pointer p = none ∧ db.op p = none

/-- An import step never removes an object from the catalogue. -/
theorem mirror_catalogued_kept {m : Mirror.State} (e : Mirror.Event)
    (catalogued : m.catalogued = true) : (Mirror.apply tm.mirror m e).catalogued = true := by
  cases e <;> simp only [Mirror.apply] <;> (try split) <;> exact catalogued

/-- A list of release chain steps never removes a ledger or timestamp row. -/
theorem release_grows (r : Release.State) (l : List Release.Event) :
    r.ledger.length ≤ (run Release.apply r l).ledger.length ∧
      r.timestamps.length ≤ (run Release.apply r l).timestamps.length := by
  refine run_keeps (P := fun t => r.ledger.length ≤ t.ledger.length ∧
    r.timestamps.length ≤ t.timestamps.length) ?_ l r ⟨Nat.le_refl _, Nat.le_refl _⟩
  intro s e h
  cases e <;> simp only [Release.apply, List.length_cons] <;> omega

/-- The publication steps of a transaction keep the registry's placements,
send pointer writes only to them, and keep every generation below the
counter. -/
theorem pub_frame {r : Registry.State} {m : Nat} {e : Registry.Event}
    (pinv : Publication.Inv r.pub) (bounded : Bounded r.pub m) (placed : Placed r.pub)
    (free : ∀ id, created e = some id → m ≤ id)
    (ok : accepted Publication.Allowed (Publication.apply tm.registry.publication) r.pub
      (Registry.pubPart r e) = true) :
    (run (Publication.apply tm.registry.publication) r.pub (Registry.pubPart r e)).placements =
        r.pub.placements ∧
      Placed (run (Publication.apply tm.registry.publication) r.pub (Registry.pubPart r e)) ∧
      Bounded (run (Publication.apply tm.registry.publication) r.pub (Registry.pubPart r e))
        (mint m e) := by
  have grows : m ≤ mint m e := by
    unfold mint
    split
    · rename_i id eq
      have := free id eq
      omega
    · exact Nat.le_refl _
  obtain ⟨b1, b2, b3⟩ := bounded
  rcases pubPart_cases r e with none | ⟨pe, one, creates⟩
  · rw [none]
    exact ⟨rfl, placed, fun id h => Nat.lt_of_lt_of_le (b1 id h) grows,
      fun p id h => Nat.lt_of_lt_of_le (b2 p id h) grows,
      fun p o id h v => Nat.lt_of_lt_of_le (b3 p o id h v) grows⟩
  · rw [one] at ok ⊢
    simp only [accepted, Bool.and_true, decide_eq_true_eq] at ok
    simp only [run]
    have floor : ∀ id parent required now, pe = .create id parent required now → m ≤ id :=
      fun id parent required now eq => free id (creates id parent required now eq)
    have le : Restore.mint m pe ≤ mint m e := by
      cases pe with
      | create id parent required now =>
        have made := creates id parent required now rfl
        simp [Restore.mint, mint, made]
      | _ => exact grows
    have phases :=
      Restore.phase_bound_step (tm := tm.registry.publication)
        ⟨pinv.head_ready, pinv.ready_head, fun id h => pinv.immutables id (.inr h), b1⟩ ok floor
    have store :=
      Restore.store_bound_step (tm := tm.registry.publication) pinv b1 b2 b3 ok floor
    have sent :=
      Restore.placed_step (tm := tm.registry.publication)
        (fun p h => by rw [pinv.wm_placed p h]) placed ok
    exact ⟨Restore.apply_placements _ _, sent,
      fun id h => Nat.lt_of_lt_of_le (phases id h) le,
      fun p id h => Nat.lt_of_lt_of_le (store.1 p id h) le,
      fun p o id h v => Nat.lt_of_lt_of_le (store.2 p o id h v) le⟩

/-- The authority steps of a transaction keep the surface's placements and
give no floor to anything else. -/
theorem auth_frame {r : Registry.State} {e : Registry.Event}
    (off : ∀ p, p ∉ r.auth.placements → r.auth.floor p = 0)
    (fence : ∀ p g, e = .authority (.fence p g) → p ∈ r.auth.placements) :
    (run Authority.apply r.auth (Registry.authPart r e)).placements = r.auth.placements ∧
      ∀ p, p ∉ (run Authority.apply r.auth (Registry.authPart r e)).placements →
        (run Authority.apply r.auth (Registry.authPart r e)).floor p = 0 := by
  rcases authPart_cases r e with ⟨a, rfl, one⟩ | none | ⟨w, one⟩ | one
  · rw [one]
    simp only [run]
    cases a with
    | fence p g =>
      have := fence p g rfl
      simp only [Authority.apply]
      grind
    | cancel g =>
      simp only [Authority.apply]
      split <;> exact ⟨rfl, off⟩
    | _ => exact ⟨rfl, off⟩
  · rw [none]; exact ⟨rfl, off⟩
  · rw [one]; exact ⟨rfl, off⟩
  · rw [one]; exact ⟨rfl, off⟩

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- While serving, the registry and the import are well formed, the
  receipts agree with the rows, and every generation is below the counter. -/
  normal : s.mode = .normal → Registry.Inv s.reg ∧ Mirror.Inv s.mirror ∧
    s.seen = witness s.reg s.ledgerSkip s.tsSkip ∧ Bounded s.reg.pub s.minted
  /-- While reconciling, the rows are well formed, a catalogued object has
  its bytes, and every row's generation is below the counter. -/
  reconciling : s.mode = .reconciling → DbOk s.reg ∧ MirrorDb s.mirror ∧
    ∀ id, s.reg.pub.phase id ≠ none → id < s.minted
  /-- The stores and the confirmation receipt agree. -/
  stores : AuthStores s.reg.auth s.seen
  /-- Only a placement of the registry has pointers. -/
  placed : Placed s.reg.pub
  /-- The saved backup is a set of well-formed rows of this registry. -/
  capture : ∀ c, s.capture = some c →
    DbOk c.reg ∧ Mirror.Inv c.mirror ∧ (∀ id, c.reg.pub.phase id ≠ none → id < c.minted) ∧
      c.reg.pub.placements = s.reg.pub.placements ∧
      c.reg.auth.placements = s.reg.auth.placements ∧
      (c.mirror.catalogued = true → s.mirror.catalogued = true)

/-- A new registry whose first writer is one of its placements satisfies the
invariant. -/
theorem Inv.initial {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) : Inv (State.initial placements writer) where
  normal := fun _ =>
    ⟨Registry.Inv.initial placed, Mirror.Inv.initial, rfl, by
      simp [Bounded, State.initial, Registry.State.initial, Publication.State.initial]⟩
  reconciling := fun h => by simp [State.initial] at h
  stores :=
    AuthStores.of_inv (Registry.Inv.initial placed).auth
      (fun _ _ => rfl) rfl rfl
  placed := fun _ _ => ⟨rfl, rfl⟩
  capture := fun c h => by simp [State.initial] at h

/-- A registry transaction preserves the invariant. -/
theorem Inv.reg {s : State} (inv : Inv s) {incarnation : Nat} {e : Registry.Event}
    (allowed : Allowed tm s (.reg incarnation e)) : Inv (apply tm s (.reg incarnation e)) := by
  obtain ⟨⟨mode, _, free, fence⟩, base⟩ := allowed
  obtain ⟨rinv, minv, seen, bounded⟩ := inv.normal mode
  have next : Registry.Inv (Registry.apply tm.registry s.reg e) := rinv.step ⟨e, base, rfl⟩
  have freeId : ∀ id, created e = some id → s.minted ≤ id := by
    intro id eq
    unfold generationFree at free
    rw [eq] at free
    exact free
  have fenceIn : ∀ p g, e = .authority (.fence p g) → p ∈ s.reg.auth.placements := by
    rintro p g rfl
    exact fence
  obtain ⟨pubPlacements, sent, bound⟩ := pub_frame rinv.pub bounded inv.placed freeId base.2.1
  obtain ⟨authPlacements, off⟩ := auth_frame inv.stores.off fenceIn
  exact
    { normal := fun _ => ⟨next, minv, rfl, bound⟩
      reconciling := fun h => by
        simp only [apply] at h
        rw [mode] at h
        cases h
      stores := AuthStores.of_inv next.auth off rfl rfl
      placed := sent
      capture := fun c h => by
        obtain ⟨a, b, d, f, g, i⟩ := inv.capture c h
        exact ⟨a, b, d, f.trans pubPlacements.symm, g.trans authPlacements.symm, i⟩ }

/-- An import step preserves the invariant. -/
theorem Inv.mirror {s : State} (inv : Inv s) {incarnation : Nat} {e : Mirror.Event}
    (allowed : Allowed tm s (.mirror incarnation e)) :
    Inv (apply tm s (.mirror incarnation e)) := by
  obtain ⟨mode, _, base⟩ := allowed
  obtain ⟨rinv, minv, seen, bounded⟩ := inv.normal mode
  exact
    { normal := fun _ => ⟨rinv, minv.step ⟨e, base, rfl⟩, seen, bounded⟩
      reconciling := fun h => by
        simp only [apply] at h
        rw [mode] at h
        cases h
      stores := inv.stores
      placed := inv.placed
      capture := fun c h => by
        obtain ⟨a, b, d, f, g, i⟩ := inv.capture c h
        exact ⟨a, b, d, f, g, fun k => mirror_catalogued_kept e (i k)⟩ }

/-- Taking a backup preserves the invariant. -/
theorem Inv.capture' {s : State} (inv : Inv s) (allowed : Allowed tm s .capture) :
    Inv (apply tm s .capture) := by
  obtain ⟨rinv, minv, _, bounded⟩ := inv.normal allowed
  exact
    { normal := inv.normal
      reconciling := inv.reconciling
      stores := inv.stores
      placed := inv.placed
      capture := fun c h => by
        simp only [apply, Option.some.injEq] at h
        subst h
        exact ⟨DbOk.of_inv rinv, minv, bounded.1, rfl, rfl, id⟩ }

/-- A restore preserves the invariant. -/
theorem Inv.restore {s : State} (inv : Inv s) : Inv (apply tm s .restore) := by
  cases saved : s.capture with
  | none => simpa [apply, saved] using inv
  | some c =>
    obtain ⟨ok, minv, bound, pubPlacements, authPlacements, catalogued⟩ := inv.capture c saved
    have bytes : c.mirror.catalogued = true → s.mirror.final = true := by
      intro k
      have live := catalogued k
      cases mode : s.mode with
      | normal => exact ((inv.normal mode).2.1.catalogued_final live).1
      | reconciling => exact ((inv.reconciling mode).2.1 live).1
    have shape : apply tm s .restore =
        { s with
          reg := restoreReg c.reg s.reg, mirror := restoreMirror c.mirror s.mirror,
          minted := c.minted, ledgerSkip := c.ledgerSkip, tsSkip := c.tsSkip,
          mode := .reconciling,
          authority :=
            { s.authority with
              current := s.authority.minted + 1, minted := s.authority.minted + 1 } } := by
      simp only [apply, saved]
    rw [shape]
    exact
      { normal := fun h => by cases h
        reconciling := fun _ =>
          ⟨ok.restore s.reg, fun k => ⟨bytes k, minv.catalogued_final k |>.2⟩, bound⟩
        stores := inv.stores.congr authPlacements rfl rfl rfl
        placed := fun p h => inv.placed p (by rw [← pubPlacements]; exact h)
        capture := fun c' h => by
          have same : c' = c := by rw [saved] at h; exact (Option.some.inj h).symm
          subst same
          exact ⟨ok, minv, bound, rfl, rfl, id⟩ }

/-- Reconciliation preserves the invariant. -/
theorem Inv.reconcile {s : State} (inv : Inv s) (allowed : Allowed tm s .reconcile) :
    Inv (apply tm s .reconcile) := by
  obtain ⟨ok, bytes, bound⟩ := inv.reconciling allowed
  have next : Registry.Inv (reconcileReg s.seen s.reg) := reconciled_inv ok inv.stores
  exact
    { normal := fun _ =>
        ⟨next, reconcileMirror_inv bytes, rfl,
          fun id h => by
            have kept : finish (s.reg.pub.phase id) ≠ none := h
            have := bound id (fun eq => kept (finish_none.mpr eq))
            exact Nat.lt_of_lt_of_le this (Nat.le_max_left _ _),
          fun p id h => by
            have named : s.reg.pub.pointer p = some id := h
            have member : p ∈ s.reg.pub.placements := by
              apply Classical.byContradiction
              intro out
              rw [(inv.placed p out).1] at named
              cases named
            exact Nat.lt_of_lt_of_le (Restore.storeBound_gt member named) (Nat.le_max_right _ _),
          fun p o id h _ => by simp [apply, reconcileReg, reconcilePub] at h⟩
      reconciling := fun h => by cases h
      stores := AuthStores.of_inv next.auth inv.stores.off rfl rfl
      placed := fun p h => ⟨(inv.placed p h).1, rfl⟩
      capture := fun c h => by
        obtain ⟨a, b, d, f, g, i⟩ := inv.capture c h
        exact ⟨a, b, d, f, g, i⟩ }

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | reg incarnation e => exact inv.reg allowed
  | mirror incarnation e => exact inv.mirror allowed
  | capture => exact inv.capture' allowed
  | restore => exact inv.restore
  | reconcile => exact inv.reconcile allowed

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## The registry invariant, across restores -/

/-- **After reconciliation the deployment is serving and the registry
invariant and the import invariant hold again.** -/
theorem reconcile_restores_invariant {s : State} (inv : Inv s)
    (reconciling : s.mode = .reconciling) :
    (apply tm s .reconcile).mode = .normal ∧ Registry.Inv (apply tm s .reconcile).reg ∧
      Mirror.Inv (apply tm s .reconcile).mirror := by
  obtain ⟨ok, bytes, _⟩ := inv.reconciling reconciling
  exact ⟨rfl, reconciled_inv ok inv.stores, reconcileMirror_inv bytes⟩

/-- In every serving state, across any number of restores, the registry
invariant and the import invariant hold. -/
theorem serving_invariant {s : State} (inv : Inv s) (serving : s.mode = .normal) :
    Registry.Inv s.reg ∧ Mirror.Inv s.mirror :=
  ⟨(inv.normal serving).1, (inv.normal serving).2.1⟩

/-- From every reachable state the deployment can reach normal mode with the
registry invariant. -/
theorem can_leave_reconciliation {s : State} (inv : Inv s) :
    CanReach (Step tm)
      (fun t => t.mode = .normal ∧ Registry.Inv t.reg ∧ Mirror.Inv t.mirror) s := by
  cases mode : s.mode with
  | normal => exact .now ⟨mode, serving_invariant inv mode⟩
  | reconciling =>
    exact .after ⟨.reconcile, mode, rfl⟩ (.now (reconcile_restores_invariant inv mode))

/-! ## Nothing from before the restore acts after it -/

/-- While reconciling, the only steps are another restore and the pass
itself: no registry transaction, no import step, and no backup. -/
theorem no_step_while_reconciling {s : State} (reconciling : s.mode = .reconciling) {e : Event}
    (allowed : Allowed tm s e) : e = .restore ∨ e = .reconcile := by
  cases e with
  | reg incarnation e =>
    have := allowed.1.1
    rw [reconciling] at this
    cases this
  | mirror incarnation e =>
    have := allowed.1
    rw [reconciling] at this
    cases this
  | capture =>
    simp only [Allowed] at allowed
    rw [reconciling] at allowed
    cases allowed
  | restore => exact .inl rfl
  | reconcile => exact .inr rfl

/-- A caller of an incarnation other than the admitted one is refused every
registry transaction, on every row, whatever tokens it holds. -/
theorem stale_incarnation_refused {s : State} {incarnation : Nat} {e : Registry.Event}
    (stale : incarnation ≠ s.authority.current) (decided : environmental e = false) :
    ¬ Allowed tm s (.reg incarnation e) := by
  rintro ⟨⟨_, caller, _⟩, _⟩
  rcases caller with env | same
  · rw [decided] at env; cases env
  · exact stale same

/-- A scheduler of an incarnation other than the admitted one is refused
every import step, whatever lease token it holds. -/
theorem stale_scheduler_refused {s : State} {incarnation : Nat} {e : Mirror.Event}
    (stale : incarnation ≠ s.authority.current) (decided : mirrorEnvironmental e = false) :
    ¬ Allowed tm s (.mirror incarnation e) := by
  rintro ⟨_, caller, _⟩
  rcases caller with env | same
  · rw [decided] at env; cases env
  · exact stale same

/-- A restore admits a new incarnation, so every caller that was admitted
before it is stale after it. -/
theorem restore_mints_incarnation {s : State} (current : s.authority.current ≤ s.authority.minted)
    (saved : s.capture.isSome = true) :
    s.authority.current < (apply tm s .restore).authority.current := by
  cases h : s.capture with
  | none => simp [h] at saved
  | some c =>
    simp only [apply, h]
    omega

/-- The pass leaves no publication in flight, no ticket, a free slot, and no
effective writer. -/
theorem reconcile_leaves_nothing_inflight (s : State) :
    (apply tm s .reconcile).reg.pub.slot = none ∧ (apply tm s .reconcile).reg.live = [] ∧
      (apply tm s .reconcile).reg.auth.inflight = 0 ∧
      Authority.effective (apply tm s .reconcile).reg.auth = none ∧
      ∀ id, ¬ Registry.unfinished ((apply tm s .reconcile).reg.pub.phase id) := by
  refine ⟨rfl, rfl, rfl, ?_, ?_⟩
  · exact Authority.effective_none_unless_ready (by simp [apply, reconcileReg, reconcileAuth])
  · intro id
    have := finish_cases (s.reg.pub.phase id)
    simp only [apply, reconcileReg, reconcilePub, Registry.unfinished]
    grind

/-! ## Nothing is stuck -/

/-- A frozen stage whose publication the pass retired is a draft with a
failed publication, which a new revision replaces. -/
theorem retired_stage_is_draft {s : State} {id : Nat} (bound : s.reg.stagePub = some id)
    (frozen : s.reg.stage.phase = some .releasing)
    (writing : s.reg.stage.publication = .writingPointers) (now : Nat) :
    (apply tm s .reconcile).reg.stage.phase = some .draft ∧
      (apply tm s .reconcile).reg.stage.publication = .failed ∧
      Staged.Allowed tm.registry.staged (apply tm s .reconcile).reg.stage (.edit now) := by
  simp [apply, reconcileReg, reconcileStage, bound, frozen, writing, Staged.Allowed]

/-! ## Nothing published is lost -/

/-- What is physically in the stores of a registry. -/
structure Stores where
  /-- The publication whose pointers are on each placement. -/
  pointer : Nat → Option Nat
  /-- Each store's write floor. -/
  floor : Nat → Nat
  /-- Every write that landed. -/
  landed : List Authority.Ticket
  /-- Whether the import's stage object exists. -/
  staged : Bool
  /-- Whether the import's final object exists. -/
  final : Bool

/-- The stores of a registry. -/
def stores (s : State) : Stores :=
  ⟨s.reg.pub.pointer, s.reg.auth.floor, s.reg.auth.landed, s.mirror.staged, s.mirror.final⟩

/-- A restore changes nothing in any store and no receipt. -/
theorem restore_keeps_stores (s : State) :
    stores (apply tm s .restore) = stores s ∧ (apply tm s .restore).seen = s.seen := by
  cases h : s.capture <;> simp [apply, h, stores, restoreReg, restoreMirror]

/-- The pass changes nothing in any store: it rewrites no pointer, lowers no
floor, and deletes no object. -/
theorem reconcile_keeps_stores (s : State) : stores (apply tm s .reconcile) = stores s :=
  rfl

/-- **A restore followed by the pass leaves every store as it was.** -/
theorem published_survives_restore (s : State) :
    stores (apply tm (apply tm s .restore) .reconcile) = stores s := by
  rw [reconcile_keeps_stores]
  exact (restore_keeps_stores s).1

/-- After the pass a placement is served exactly when it is a placement of
the registry whose store holds the restored head's pointers. -/
theorem reconciled_serves_held_head (s : State) (p : Nat) :
    servable (apply tm s .reconcile) p ↔
      p ∈ s.reg.pub.placements ∧ s.reg.pub.head.isSome = true ∧
        s.reg.pub.pointer p = s.reg.pub.head := by
  simp only [servable, Publication.servable, apply, reconcileReg, reconcilePub]
  split <;> grind

/-- A served placement physically holds the head's pointers, with no pointer
write in transit, in every reachable state. -/
theorem served_pointers_are_head {s : State} (inv : Inv s) {p : Nat} (served : servable s p) :
    s.reg.pub.pointer p = s.reg.pub.head ∧ s.reg.pub.op p = none :=
  Publication.served_pointers_are_head (inv.normal served.1).1.pub served.2

/-- Writes that landed under one generation landed at one placement, in
every reachable state and across any number of restores. -/
theorem one_writer_per_generation {s : State} (inv : Inv s) {t u : Authority.Ticket}
    (ht : t ∈ s.reg.auth.landed) (hu : u ∈ s.reg.auth.landed)
    (same : t.generation = u.generation) : t.placement = u.placement :=
  inv.stores.single t ht u hu same

/-! ## No number that was shown is issued again -/

/-- Over one step, restore and reconciliation included, the index
generation, the channel floor, the ledger generation, and the timestamp
version that were shown do not go back. -/
theorem seen_never_backward {s t : State} (inv : Inv s) (step : Step tm s t) :
    s.seen.indexGen ≤ t.seen.indexGen ∧ s.seen.floor ≤ t.seen.floor ∧
      s.seen.ledgerGen ≤ t.seen.ledgerGen ∧ s.seen.tsVersion ≤ t.seen.tsVersion := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | reg incarnation e =>
    obtain ⟨⟨mode, _⟩, base⟩ := allowed
    obtain ⟨rinv, _, seen, _⟩ := inv.normal mode
    have back := Registry.never_backward rinv ⟨e, base, rfl⟩
    have grows := release_grows s.reg.release (Registry.releasePart s.reg e)
    rw [seen]
    exact ⟨back.2.1, back.2.2.2.1, Nat.add_le_add_left grows.1 _, Nat.add_le_add_left grows.2 _⟩
  | mirror incarnation e => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | capture => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | restore =>
    rw [(restore_keeps_stores s).2]
    exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | reconcile =>
    simp only [apply, witness, reconcileReg, reconcileIndex, reconcileChannel, reconcileRelease,
      skipFor]
    refine ⟨Nat.le_max_right _ _, ?_, ?_, ?_⟩
    · split <;> first | omega | (simp only; omega)
    · omega
    · omega

/-- Over any run, with any number of restores, no number that was shown goes
back. -/
theorem seen_never_backward_run {s t : State} (run : Star (Step tm) s t) (inv : Inv s) :
    s.seen.indexGen ≤ t.seen.indexGen ∧ s.seen.floor ≤ t.seen.floor ∧
      s.seen.ledgerGen ≤ t.seen.ledgerGen ∧ s.seen.tsVersion ≤ t.seen.tsVersion := by
  induction run with
  | refl => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | tail run step ih =>
    have next := seen_never_backward (inv.reach run) step
    exact ⟨Nat.le_trans ih.1 next.1, Nat.le_trans ih.2.1 next.2.1,
      Nat.le_trans ih.2.2.1 next.2.2.1, Nat.le_trans ih.2.2.2 next.2.2.2⟩

/-- An index install takes the generation after the newest one shown. -/
theorem install_issues_unseen {s : State} (inv : Inv s) {incarnation base : Nat}
    {c : Index.Candidate} (allowed : Allowed tm s (.reg incarnation (.index (.install base c)))) :
    (apply tm s (.reg incarnation (.index (.install base c)))).reg.index.generation =
      s.seen.indexGen + 1 := by
  rw [(inv.normal allowed.1.1).2.2.1]
  rfl

/-- A ledger advance takes the generation after the newest one shown. -/
theorem ledger_advance_issues_unseen {s : State} (inv : Inv s)
    {incarnation prior bundle expected target : Nat}
    (allowed : Allowed tm s (.reg incarnation (.ledgerAdvance prior bundle expected target))) :
    (apply tm s (.reg incarnation (.ledgerAdvance prior bundle expected target))).seen.ledgerGen =
      s.seen.ledgerGen + 1 := by
  rw [(inv.normal allowed.1.1).2.2.1]
  rfl

/-- A timestamp takes the version after the newest one shown. -/
theorem timestamp_issues_unseen {s : State} (inv : Inv s) {incarnation version publication : Nat}
    (allowed : Allowed tm s (.reg incarnation (.release (.timestamp version publication)))) :
    (apply tm s (.reg incarnation (.release (.timestamp version publication)))).seen.tsVersion =
      s.seen.tsVersion + 1 := by
  rw [(inv.normal allowed.1.1).2.2.1]
  rfl

/-- A channel is never advanced to a release below the floor that was
shown, by the indexer or by the release chain. -/
theorem advance_not_below_seen_floor {s : State} (inv : Inv s) {incarnation : Nat}
    {e : Registry.Event} {source : Channel.Source} {expected target : Nat}
    (moves : Registry.channelPart e = [.advance source expected target])
    (allowed : Allowed tm s (.reg incarnation e)) : s.seen.floor ≤ target := by
  have ok := allowed.2.2.2.2.2.1
  rw [moves] at ok
  simp only [accepted, Bool.and_true, decide_eq_true_eq, Channel.Allowed] at ok
  rw [(inv.normal allowed.1.1).2.2.1]
  exact ok.2.2

/-- A listed channel's frontier is never below the floor that was shown. -/
theorem frontier_not_below_seen_floor {s : State} (inv : Inv s) (serving : s.mode = .normal)
    {f : Nat} (listed : s.reg.channel.frontier = some f) : s.seen.floor ≤ f := by
  obtain ⟨rinv, _, seen, _⟩ := inv.normal serving
  rw [seen, rinv.channel.frontier_floor f listed]
  exact Nat.le_refl _

/-- A new publication never takes a generation that any store names. -/
theorem create_never_reuses_stored_generation {s : State} (inv : Inv s) {incarnation id : Nat}
    {e : Registry.Event} (creates : created e = some id)
    (allowed : Allowed tm s (.reg incarnation e)) (p : Nat) : s.reg.pub.pointer p ≠ some id := by
  intro named
  have below := (inv.normal allowed.1.1).2.2.2.2.1 p id named
  have free := allowed.1.2.2.1
  unfold generationFree at free
  rw [creates] at free
  omega

/-- After the pass the authority asks for a generation above the confirmed
one and above every store floor. -/
theorem reconciled_generation_unseen {s : State} (inv : Inv s) (p : Nat) :
    s.seen.observedGen < (apply tm s .reconcile).reg.auth.desiredGen ∧
      s.reg.auth.floor p < (apply tm s .reconcile).reg.auth.desiredGen := by
  have top : s.reg.auth.floor p ≤ floorTop s.reg.auth := by
    by_cases h : p ∈ s.reg.auth.placements
    · exact floor_le_top h
    · rw [inv.stores.off p h]; exact Nat.zero_le _
  simp only [apply, reconcileReg, reconcileAuth, nextGeneration]
  omega

end Hub.Publish.RegistryRestore
