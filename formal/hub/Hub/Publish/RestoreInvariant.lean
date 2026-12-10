import Hub.Publish.Restore

/-!
# Registry publication across a database restore: what always holds

The invariant of `Hub.Publish.Restore` and the properties that follow from
it. Every theorem is about every reachable state, so it holds for any number
of backups and restores interleaved with publishers, recovery, and pointer
writes that were sent before a restore and arrive after it.

The invariant has two layers. Some facts hold in every mode: the head is a
`ready` publication with all its objects, every row's generation is below the
counter, every write in transit was sent by an incarnation no newer than the
admitted one, and the saved backup is itself such a set of rows. The rest
hold only while the deployment is serving: the whole invariant of
`Hub.Publish.Publication`, and every generation a store names is below the
counter. A restore breaks the second layer on purpose, because the restored
watermarks say nothing true about the stores, and reconciliation establishes
it again (`reconcile_restores_invariant`). While it is broken nothing is
served and no publication step is accepted.

## Theorems

* `storeBound_gt`: the generation floor is above every generation a
  placement's store names.
* `apply_placements`: no publication step changes the placement list.
* `failInflight_ready`, `failInflight_ne_writing`, `failInflight_ne_preparing`,
  `failInflight_none`: what failing the in-flight publications does to a
  row's state.
* `gate_live`: a fenced step other than the fate of a write in transit has a
  live caller.
* `phase_bound_step`, `store_bound_step`: a publication step keeps every
  generation of a row, a store, or a write in transit below the counter.
* `placed_step`: a publication step sends pointer writes only to the
  registry's placements.
* `op_inc_step`, `born_step`: a publication step records only the admitted
  incarnation.
* `reconciled_inv`: the rows after the inventory pass satisfy the publication
  invariant.
* `Inv.initial`, `Inv.pub`, `Inv.capture'`, `Inv.restore`, `Inv.reconcile`,
  `Inv.step`, `Inv.reach`: the invariant holds initially, is preserved by
  each event, and so holds in every reachable state.
* `restore_fences_as_lifecycle`: a restore changes the incarnation and the
  mode exactly as `Hub.Lifecycle.Restore` specifies.
* `no_commit_while_reconciling`: during reconciliation no commit is accepted.
* `no_step_while_reconciling`: during reconciliation the only publication
  event that can happen is the loss of a write in transit.
* `stale_incarnation_refused`: a caller of an earlier incarnation is refused
  every publication step, whatever its token.
* `stale_lineage_refused`: a publication created under an earlier incarnation
  can be neither declared into, opened, advanced, nor committed.
* `restored_rows_are_stale`: every row a restore brings back was created
  under an earlier incarnation.
* `head_moves_only_by_fenced_commit`: the head changes only by a restore, or
  by the commit, in normal mode, of a publication created under the current
  incarnation.
* `reconcile_fails_inflight`: reconciliation leaves no publication
  `preparing` or `writing_pointers` and leaves the slot free.
* `reconcile_restores_invariant`: after reconciliation the deployment is
  serving and the publication invariant holds again.
* `can_leave_reconciliation`: from every reachable state the deployment can
  reach normal mode with the publication invariant.
* `served_pointers_are_head`: a served placement physically holds the head's
  pointers, with no pointer write in transit.
* `head_complete`: the head has every declared object recorded present on
  every required placement.
* `restore_keeps_stores`, `reconcile_keeps_pointers`: neither a restore nor
  reconciliation rewrites a pointer.
* `reconciled_serves_held_head`: after reconciliation a placement is served
  exactly when its store holds the restored head's pointers.
* `stale_write_refused`: a pointer write sent under an earlier incarnation
  does not land.
* `no_landing_while_reconciling`: no pointer write lands during
  reconciliation.
* `create_never_reuses_stored_generation`: a new publication never takes a
  generation that any store names.
-/

namespace Hub.Publish.Restore

open Hub.Publish.Publication (Timing Phase complete)

variable {tm : Timing}

/-! ## Helpers -/

/-- The generation floor is above every generation a placement's store
names. -/
theorem storeBound_gt {db : Publication.State} {p id : Nat} (placed : p ∈ db.placements)
    (named : db.pointer p = some id) : id < storeBound db := by
  have key : ∀ l : List Nat, p ∈ l →
      id < l.foldr
        (fun q bound => max bound (match db.pointer q with | some x => x + 1 | none => 0)) 0 := by
    intro l
    induction l with
    | nil => intro h; cases h
    | cons q rest ih =>
      intro h
      simp only [List.foldr_cons]
      rcases List.mem_cons.mp h with rfl | h
      · rw [named]
        exact Nat.lt_of_lt_of_le (Nat.lt_succ_self id) (Nat.le_max_right _ _)
      · exact Nat.lt_of_lt_of_le (ih h) (Nat.le_max_left _ _)
  exact key _ placed

/-- No publication step changes the placement list. -/
theorem apply_placements (db : Publication.State) (e : Publication.Event) :
    (Publication.apply tm db e).placements = db.placements := by
  cases e <;> simp only [Publication.apply, Publication.failed] <;> (try split) <;> rfl

/-- Failing in-flight publications leaves a `ready` publication `ready` and
makes nothing `ready`. -/
@[simp] theorem failInflight_ready {x : Option Phase} :
    failInflight x = some .ready ↔ x = some .ready := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [failInflight]

/-- After the pass nothing is writing pointers. -/
@[simp] theorem failInflight_ne_writing {x : Option Phase} :
    failInflight x ≠ some .writingPointers := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [failInflight]

/-- After the pass nothing is preparing. -/
@[simp] theorem failInflight_ne_preparing {x : Option Phase} :
    failInflight x ≠ some .preparing := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [failInflight]

/-- The pass neither creates nor removes a row. -/
@[simp] theorem failInflight_none {x : Option Phase} : failInflight x = none ↔ x = none := by
  rcases x with _ | (_ | _ | _ | _ | _) <;> simp [failInflight]

/-- A fenced step other than the fate of a write in transit has a live
caller. -/
theorem gate_live {s : State} {incarnation : Nat} {e : Publication.Event}
    (fenced : gate s incarnation e) (notLand : ∀ p, e ≠ .land p) (notLose : ∀ p, e ≠ .lose p) :
    live s incarnation := by
  cases e <;> simp only [gate] at fenced <;> first
    | exact fenced.1
    | exact fenced
    | exact absurd rfl (notLand _)
    | exact absurd rfl (notLose _)

/-! ## The invariant -/

/-- What holds of a set of publication rows in every mode, and of every
backup. -/
structure RowsOk (db : Publication.State) (minted : Nat) : Prop where
  /-- The head is a `ready` publication. -/
  head_ready : ∀ id, db.head = some id → db.phase id = some .ready
  /-- A `ready` publication is the head. -/
  ready_head : ∀ id, db.phase id = some .ready → db.head = some id
  /-- A `ready` publication has every declared object recorded present on
  every required placement. -/
  ready_complete : ∀ id, db.phase id = some .ready → complete (db.pubs id)
  /-- Every row's generation is below the counter. -/
  minted_bound : ∀ id, db.phase id ≠ none → id < minted

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The live rows are well formed. -/
  rows : RowsOk s.db s.minted
  /-- Only the registry's placements have pointers or writes in transit. -/
  placed : ∀ p, p ∉ s.db.placements → s.db.pointer p = none ∧ s.db.op p = none
  /-- The admitted incarnation was minted. -/
  incarnation : s.authority.current ≤ s.authority.minted
  /-- No row was created under an incarnation newer than the admitted one. -/
  born_le : ∀ id, s.born id ≤ s.authority.current
  /-- No write in transit was sent under an incarnation newer than the
  admitted one. -/
  op_inc : ∀ p, s.db.op p ≠ none → s.opInc p ≤ s.authority.current
  /-- While reconciling, every write in transit was sent before the
  restore. -/
  stale_ops : s.mode = .reconciling → ∀ p, s.db.op p ≠ none → s.opInc p < s.authority.current
  /-- While serving, the publication invariant holds and every generation a
  store or a write in transit names is below the counter. -/
  normal : s.mode = .normal → Publication.Inv s.db ∧
    (∀ p id, s.db.pointer p = some id → id < s.minted) ∧
    ∀ p o id, s.db.op p = some o → o.value = some id → id < s.minted
  /-- The saved backup is a well-formed set of rows of this registry, created
  under incarnations no newer than the admitted one. -/
  capture : ∀ c, s.capture = some c →
    RowsOk c.rows c.minted ∧ c.rows.placements = s.db.placements ∧
      ∀ id, c.born id ≤ s.authority.current

/-- A new registry satisfies the invariant. -/
theorem Inv.initial (placements : List Nat) : Inv (State.initial placements) :=
  { rows := by constructor <;> simp [State.initial, Publication.State.initial, complete]
    placed := fun _ _ => ⟨rfl, rfl⟩
    incarnation := Nat.le_refl _
    born_le := fun _ => Nat.le_refl _
    op_inc := fun _ h => absurd rfl h
    stale_ops := fun h => by cases h
    normal := fun _ =>
      ⟨Publication.Inv.initial placements, by simp [State.initial, Publication.State.initial]⟩
    capture := fun _ h => by cases h }

/-! ## Preservation -/

/-- A publication step keeps every row's generation below the counter. -/
theorem phase_bound_step {db : Publication.State} {m : Nat} {e : Publication.Event}
    (rows : RowsOk db m) (allowed : Publication.Allowed db e)
    (floor : ∀ id parent required now, e = .create id parent required now → m ≤ id) :
    ∀ id, (Publication.apply tm db e).phase id ≠ none → id < mint m e := by
  obtain ⟨headReady, _, _, bound⟩ := rows
  cases e with
  | create id parent required now =>
    have := floor id parent required now rfl
    simp only [Publication.apply, mint, Publication.setPhase]
    grind
  | _ =>
    simp only [Publication.Allowed, Publication.holds, Publication.overdue] at allowed <;>
      simp only [Publication.apply, Publication.failed, mint, Publication.setPhase] <;>
      (try split) <;> grind

/-- A publication step keeps every generation a store or a write in transit
names below the counter. -/
theorem store_bound_step {db : Publication.State} {m : Nat} {e : Publication.Event}
    (inv : Publication.Inv db) (rows : ∀ id, db.phase id ≠ none → id < m)
    (ptr : ∀ p id, db.pointer p = some id → id < m)
    (ops : ∀ p o id, db.op p = some o → o.value = some id → id < m)
    (allowed : Publication.Allowed db e)
    (floor : ∀ id parent required now, e = .create id parent required now → m ≤ id) :
    (∀ p id, (Publication.apply tm db e).pointer p = some id → id < mint m e) ∧
      ∀ p o id, (Publication.apply tm db e).op p = some o → o.value = some id → id < mint m e := by
  have restored := inv.restore_phase
  cases e with
  | create id parent required now =>
    have := floor id parent required now rfl
    simp only [Publication.apply, mint]
    grind
  | land p =>
    obtain ⟨v, hv⟩ := allowed
    simp only [Publication.apply, hv, mint, Publication.setOp]
    grind
  | lose p =>
    obtain ⟨v, hv⟩ := allowed
    simp only [Publication.apply, hv, mint, Publication.setOp]
    grind
  | commit id token =>
    simp only [Publication.apply, mint]
    split <;> exact ⟨ptr, ops⟩
  | _ =>
    simp only [Publication.Allowed, Publication.holds] at allowed <;>
      simp only [Publication.apply, Publication.failed, mint, Publication.setOp] <;> grind

/-- A publication step sends a pointer write only to a placement of the
registry. -/
theorem placed_step {db : Publication.State} {e : Publication.Event}
    (idle : ∀ p, p ∉ db.placements → (db.wm p).pending = none)
    (placed : ∀ p, p ∉ db.placements → db.pointer p = none ∧ db.op p = none)
    (allowed : Publication.Allowed db e) :
    ∀ p, p ∉ (Publication.apply tm db e).placements →
      (Publication.apply tm db e).pointer p = none ∧ (Publication.apply tm db e).op p = none := by
  cases e with
  | land p =>
    obtain ⟨v, hv⟩ := allowed
    simp only [Publication.apply, hv, Publication.setOp]
    grind
  | lose p =>
    obtain ⟨v, hv⟩ := allowed
    simp only [Publication.apply, hv, Publication.setOp]
    grind
  | commit id token =>
    simp only [Publication.apply]
    split <;> exact placed
  | _ =>
    simp only [Publication.Allowed, Publication.holds] at allowed <;>
      simp only [Publication.apply, Publication.failed, Publication.setOp] <;> grind

/-- A publication step stamps every write it sends with the admitted
incarnation and sends none under a newer one. -/
theorem op_inc_step {s : State} {e : Publication.Event}
    (bound : ∀ p, s.db.op p ≠ none → s.opInc p ≤ s.authority.current) :
    ∀ p, (Publication.apply tm s.db e).op p ≠ none → stamp s e p ≤ s.authority.current := by
  cases e <;> simp only [Publication.apply, Publication.failed, stamp] <;>
    (try split) <;> grind [Publication.setOp]

/-- A publication step records only the admitted incarnation as a creation
incarnation. -/
theorem born_step {s : State} (e : Publication.Event)
    (bound : ∀ id, s.born id ≤ s.authority.current) :
    ∀ id, bear s e id ≤ s.authority.current := by
  cases e <;> simp only [bear] <;> grind

/-- The rows after the inventory pass satisfy the publication invariant. -/
theorem reconciled_inv {db : Publication.State} {m : Nat} (rows : RowsOk db m) :
    Publication.Inv (reconciled db) := by
  obtain ⟨r1, r2, r3, _⟩ := rows
  constructor <;> simp only [reconciled] <;> grind [failInflight_ready, failInflight_ne_writing]

/-- A publication step preserves the invariant. -/
theorem Inv.pub {s : State} (inv : Inv s) {incarnation : Nat} {e : Publication.Event}
    (allowed : Allowed s (.pub incarnation e)) : Inv (apply tm s (.pub incarnation e)) := by
  obtain ⟨fenced, base⟩ := allowed
  have floor : ∀ id parent required now, e = .create id parent required now → s.minted ≤ id := by
    intro id parent required now eq
    subst eq
    exact fenced.2
  cases mode : s.mode with
  | normal =>
    obtain ⟨pinv, ptr, ops⟩ := inv.normal mode
    have next : Publication.Inv (Publication.apply tm s.db e) := pinv.step ⟨e, base, rfl⟩
    have bounds := store_bound_step (tm := tm) pinv inv.rows.minted_bound ptr ops base floor
    exact
      { rows := ⟨next.head_ready, next.ready_head, fun id h => next.immutables id (.inr h),
          phase_bound_step inv.rows base floor⟩
        placed := placed_step (fun p h => by rw [pinv.wm_placed p h]) inv.placed base
        incarnation := inv.incarnation
        born_le := born_step e inv.born_le
        op_inc := op_inc_step inv.op_inc
        stale_ops := fun h => by simp only [apply] at h; rw [mode] at h; cases h
        normal := fun _ => ⟨next, bounds⟩
        capture := fun c h => by
          obtain ⟨a, b, d⟩ := inv.capture c h
          exact ⟨a, b.trans (apply_placements _ _).symm, d⟩ }
  | reconciling =>
    cases e with
    | land p =>
      obtain ⟨v, hv⟩ := base
      have stale := inv.stale_ops mode p (by simp [hv])
      simp only [gate] at fenced
      omega
    | lose p =>
      obtain ⟨v, hv⟩ := base
      have shape : apply tm s (.pub incarnation (.lose p)) =
          { s with db := { s.db with op := Publication.setOp s.db p (some ⟨v, .lost⟩) } } := by
        simp only [apply, Publication.apply, hv, mint, bear, stamp]
      rw [shape]
      exact
        { rows := ⟨inv.rows.head_ready, inv.rows.ready_head, inv.rows.ready_complete,
            inv.rows.minted_bound⟩
          placed := fun q h => by
            have := inv.placed q h
            simp only [Publication.setOp]
            grind
          incarnation := inv.incarnation
          born_le := inv.born_le
          op_inc := fun q h => inv.op_inc q (by simp only [Publication.setOp] at h; grind)
          stale_ops := fun m q h =>
            inv.stale_ops m q (by simp only [Publication.setOp] at h; grind)
          normal := fun h => by rw [mode] at h; cases h
          capture := inv.capture }
    | _ =>
      have := (gate_live fenced (by simp) (by simp)).1
      rw [mode] at this
      cases this

/-- Taking a backup preserves the invariant. -/
theorem Inv.capture' {s : State} (inv : Inv s) : Inv (apply tm s .capture) :=
  { rows := inv.rows
    placed := inv.placed
    incarnation := inv.incarnation
    born_le := inv.born_le
    op_inc := inv.op_inc
    stale_ops := inv.stale_ops
    normal := inv.normal
    capture := fun c h => by
      simp only [apply, Option.some.injEq] at h
      subst h
      exact ⟨inv.rows, rfl, inv.born_le⟩ }

/-- A restore preserves the invariant. -/
theorem Inv.restore {s : State} (inv : Inv s) : Inv (apply tm s .restore) := by
  cases cap : s.capture with
  | none => simpa [apply, cap] using inv
  | some c =>
    obtain ⟨rows, placements, born⟩ := inv.capture c cap
    have minted := inv.incarnation
    simp only [apply, cap]
    exact
      { rows := ⟨rows.head_ready, rows.ready_head, rows.ready_complete, rows.minted_bound⟩
        placed := fun p h => inv.placed p (by rw [← placements]; exact h)
        incarnation := Nat.le_refl _
        born_le := fun id => by have := born id; simp only; omega
        op_inc := fun p h => by have := inv.op_inc p h; simp only; omega
        stale_ops := fun _ p h => by have := inv.op_inc p h; simp only; omega
        normal := fun h => by cases h
        capture := fun c' h => by
          have same : some c = some c' := h
          cases same
          exact ⟨rows, rfl, fun id => by have := born id; simp only; omega⟩ }

/-- Reconciliation preserves the invariant. -/
theorem Inv.reconcile {s : State} (inv : Inv s) : Inv (apply tm s .reconcile) := by
  have rows := inv.rows
  simp only [apply]
  exact
    { rows := ⟨fun id h => by simpa [reconciled] using rows.head_ready id h,
        fun id h => rows.ready_head id (by simpa [reconciled] using h),
        fun id h => rows.ready_complete id (by simpa [reconciled] using h),
        fun id h => Nat.lt_of_lt_of_le (rows.minted_bound id (by simpa [reconciled] using h))
          (Nat.le_max_left _ _)⟩
      placed := fun p h => ⟨(inv.placed p h).1, rfl⟩
      incarnation := inv.incarnation
      born_le := inv.born_le
      op_inc := fun p h => absurd rfl h
      stale_ops := fun h => by cases h
      normal := fun _ =>
        ⟨reconciled_inv rows,
          fun p id h => by
            have placed : p ∈ s.db.placements := by
              apply Classical.byContradiction
              intro out
              rw [show (reconciled s.db).pointer p = s.db.pointer p from rfl,
                (inv.placed p out).1] at h
              cases h
            exact Nat.lt_of_lt_of_le (storeBound_gt placed h) (Nat.le_max_right _ _),
          fun p o id h => by cases h⟩
      capture := inv.capture }

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | pub incarnation e => exact inv.pub allowed
  | capture => exact inv.capture'
  | restore => exact inv.restore
  | reconcile => exact inv.reconcile

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ (i : Inv _) (st : Step tm _ _) => i.step st) run inv

/-! ## The fence is the one of `Hub.Lifecycle.Restore` -/

/-- A restore changes the authority exactly as a restore of
`Hub.Lifecycle.Restore` does, and like it leaves the deployment of the new
incarnation reconciling. -/
theorem restore_fences_as_lifecycle (ls : Hub.Lifecycle.Restore.State) {i : Nat}
    {image : Hub.Lifecycle.Restore.Db} (taken : ls.snapshots[i]? = some image) {s : State}
    {c : Capture} (saved : s.capture = some c) (same : ls.authority = s.authority) :
    (Hub.Lifecycle.Restore.apply ls (.restore i)).authority = (apply tm s .restore).authority ∧
      ((Hub.Lifecycle.Restore.apply ls (.restore i)).dbs
          (apply tm s .restore).authority.current).map (·.mode) =
        some (apply tm s .restore).mode := by
  simp [Hub.Lifecycle.Restore.apply, taken, apply, saved, same,
    Hub.Lifecycle.Restore.State.setDb]

/-! ## Nothing from before the restore acts after it -/

/-- During reconciliation no commit is accepted, of any publication, with any
token, from any caller. -/
theorem no_commit_while_reconciling {s : State} (reconciling : s.mode = .reconciling)
    (incarnation id token : Nat) : ¬ Allowed s (.pub incarnation (.commit id token)) := by
  rintro ⟨fenced, _⟩
  have := fenced.1.1
  rw [reconciling] at this
  cases this

/-- During reconciliation the only publication event that can happen is the
loss of a write in transit: nothing is created, opened, advanced, committed,
failed, or recovered, and nothing lands. -/
theorem no_step_while_reconciling {s : State} (inv : Inv s) (reconciling : s.mode = .reconciling)
    {incarnation : Nat} {e : Publication.Event} (allowed : Allowed s (.pub incarnation e)) :
    ∃ p, e = .lose p := by
  obtain ⟨fenced, base⟩ := allowed
  cases e with
  | lose p => exact ⟨p, rfl⟩
  | land p =>
    obtain ⟨v, hv⟩ := base
    have stale := inv.stale_ops reconciling p (by simp [hv])
    simp only [gate] at fenced
    omega
  | _ =>
    have := (gate_live fenced (by simp) (by simp)).1
    rw [reconciling] at this
    cases this

/-- A caller that names an incarnation the authority no longer admits is
refused every step it can take, whatever token it holds. The only events left
are the fates of writes already in transit, which no caller decides. -/
theorem stale_incarnation_refused {s : State} {incarnation : Nat}
    (stale : incarnation ≠ s.authority.current) {e : Publication.Event}
    (allowed : Allowed s (.pub incarnation e)) : (∃ p, e = .land p) ∨ ∃ p, e = .lose p := by
  obtain ⟨fenced, _⟩ := allowed
  cases e with
  | land p => exact .inl ⟨p, rfl⟩
  | lose p => exact .inr ⟨p, rfl⟩
  | _ => exact absurd (gate_live fenced (by simp) (by simp)).2 stale

/-- A publication created under an earlier incarnation can be neither
declared into, recorded present, opened, renewed, advanced, nor committed, by
any caller with any token. -/
theorem stale_lineage_refused {s : State} {id : Nat} (stale : s.born id ≠ s.authority.current)
    (incarnation token p o now : Nat) :
    ¬ Allowed s (.pub incarnation (.declare id o)) ∧
      ¬ Allowed s (.pub incarnation (.present id p o)) ∧
      ¬ Allowed s (.pub incarnation (.openPointers id now)) ∧
      ¬ Allowed s (.pub incarnation (.renew id token now)) ∧
      ¬ Allowed s (.pub incarnation (.beginAdvance id token p)) ∧
      ¬ Allowed s (.pub incarnation (.dispatch id token p)) ∧
      ¬ Allowed s (.pub incarnation (.finalize id token p)) ∧
      ¬ Allowed s (.pub incarnation (.commit id token)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> exact fun h => stale h.1.2

/-- Every row a restore brings back was created under an incarnation older
than the one the restore mints, so its publisher can do nothing with it. -/
theorem restored_rows_are_stale {s : State} (inv : Inv s) (saved : Allowed s .restore)
    (id : Nat) :
    (apply tm s .restore).born id < (apply tm s .restore).authority.current := by
  simp only [Allowed] at saved
  cases cap : s.capture with
  | none => simp [cap] at saved
  | some c =>
    have := (inv.capture c cap).2.2 id
    have := inv.incarnation
    simp only [apply, cap]
    omega

/-- The head changes only by a restore, or by a commit that is made in normal
mode, by a caller of the admitted incarnation, of a publication created under
that incarnation. No publication a restore brought back ever becomes the
head. -/
theorem head_moves_only_by_fenced_commit {s : State} {e : Event} (allowed : Allowed s e)
    (moved : (apply tm s e).db.head ≠ s.db.head) :
    e = .restore ∨ ∃ incarnation id token, e = .pub incarnation (.commit id token) ∧
      s.mode = .normal ∧ incarnation = s.authority.current ∧
      s.born id = s.authority.current := by
  cases e with
  | pub incarnation e =>
    obtain ⟨id, token, rfl⟩ := Publication.head_moves_only_by_commit (tm := tm) moved
    exact .inr ⟨incarnation, id, token, rfl, allowed.1.1.1, allowed.1.1.2, allowed.1.2⟩
  | capture => exact absurd rfl moved
  | restore => exact .inl rfl
  | reconcile => exact absurd rfl moved

/-! ## Reconciliation -/

/-- Reconciliation leaves the slot free and no publication `preparing` or
`writing_pointers`: every in-flight publication the restore brought back is
failed before the deployment serves again. -/
theorem reconcile_fails_inflight (s : State) :
    (apply tm s .reconcile).db.slot = none ∧
      ∀ id, (apply tm s .reconcile).db.phase id ≠ some .preparing ∧
        (apply tm s .reconcile).db.phase id ≠ some .writingPointers :=
  ⟨rfl, fun _ => ⟨failInflight_ne_preparing, failInflight_ne_writing⟩⟩

/-- After reconciliation the deployment is serving and the publication
invariant holds again, so every theorem of `Hub.Publish.Invariant` and every
exit of `Hub.Publish.Liveness` applies to the restored registry. -/
theorem reconcile_restores_invariant {s : State} (inv : Inv s) :
    (apply tm s .reconcile).mode = .normal ∧ Publication.Inv (apply tm s .reconcile).db :=
  ⟨rfl, reconciled_inv inv.rows⟩

/-- From every reachable state the deployment can reach normal mode with the
publication invariant: no restore strands the registry. -/
theorem can_leave_reconciliation {s : State} (inv : Inv s) :
    CanReach (Step tm) (fun t => t.mode = .normal ∧ Publication.Inv t.db) s := by
  cases mode : s.mode with
  | normal => exact .now ⟨mode, (inv.normal mode).1⟩
  | reconciling =>
    exact .after ⟨.reconcile, mode, rfl⟩ (.now (reconcile_restores_invariant inv))

/-! ## What is served -/

/-- A placement that serves mutable paths physically holds the head's
pointers, and no pointer write is in transit to it, in every reachable state
and across any number of restores. -/
theorem served_pointers_are_head {s : State} (inv : Inv s) {p : Nat} (served : servable s p) :
    s.db.pointer p = s.db.head ∧ s.db.op p = none :=
  Publication.served_pointers_are_head (inv.normal served.1).1 served.2

/-- The head has every declared object recorded present on every required
placement, in every mode. -/
theorem head_complete {s : State} (inv : Inv s) {id : Nat} (head : s.db.head = some id) :
    complete (s.db.pubs id) :=
  inv.rows.ready_complete id (inv.rows.head_ready id head)

/-- A restore changes no pointer in any store and no write in transit. -/
theorem restore_keeps_stores (s : State) :
    (apply tm s .restore).db.pointer = s.db.pointer ∧ (apply tm s .restore).db.op = s.db.op := by
  cases cap : s.capture <;> simp [apply, cap]

/-- Reconciliation rewrites no pointer. -/
theorem reconcile_keeps_pointers (s : State) :
    (apply tm s .reconcile).db.pointer = s.db.pointer :=
  rfl

/-- After reconciliation a placement is served exactly when it is a placement
of the registry whose store holds the restored head's pointers. A placement
whose store holds a head published after the backup, or anything else, serves
no mutable path. -/
theorem reconciled_serves_held_head (s : State) (p : Nat) :
    servable (apply tm s .reconcile) p ↔
      p ∈ s.db.placements ∧ s.db.head.isSome = true ∧ s.db.pointer p = s.db.head := by
  simp only [servable, Publication.servable, apply, reconciled]
  split <;> grind

/-! ## Writes and generations from before the restore -/

/-- A pointer write sent under an incarnation other than the admitted one
does not land. -/
theorem stale_write_refused {s : State} {p : Nat} (stale : s.opInc p ≠ s.authority.current)
    (incarnation : Nat) : ¬ Allowed s (.pub incarnation (.land p)) :=
  fun h => stale h.1

/-- No pointer write lands during reconciliation, so the stores the inventory
pass reads do not move under it. -/
theorem no_landing_while_reconciling {s : State} (inv : Inv s)
    (reconciling : s.mode = .reconciling) (incarnation p : Nat) :
    ¬ Allowed s (.pub incarnation (.land p)) := by
  intro h
  obtain ⟨q, eq⟩ := no_step_while_reconciling inv reconciling h
  cases eq

/-- A new publication never takes a generation that any store names: the
pointers a new publication verifies are never those of a publication the
database has forgotten. -/
theorem create_never_reuses_stored_generation {s : State} (inv : Inv s)
    {incarnation id : Nat} {parent : Option Nat} {required : List Nat} {now : Nat}
    (allowed : Allowed s (.pub incarnation (.create id parent required now))) (p : Nat) :
    s.db.pointer p ≠ some id := by
  intro named
  have := (inv.normal allowed.1.1.1).2.1 p id named
  have := allowed.1.2
  omega

end Hub.Publish.Restore
