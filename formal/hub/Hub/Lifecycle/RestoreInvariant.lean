import Hub.Lifecycle.Restore

/-!
# Restore: what holds in every reachable state

`Hub.Lifecycle.Restore` defines the steps of deployments, snapshots, and
restores. This module proves the properties a restore must not break, over
every interleaving of writes, captures, restores of any snapshot, and
operator actions, with the deployment that was running before each restore
still running. It then shows what an unfenced, unreconciled restore does.

## Theorems

* `Synced.stale`: a revocation an image has not applied leaves it behind the
  log, and so refused, rather than inconsistent.
* `writer_setDb`, `synced_setDb`, `ordered_cons`: how the invariant's parts
  survive replacing one image and logging one write.
* `permit_sound`: the boolean form of `check` is sound.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `published_never_deleted`: an object whose guard records a publication is
  in the store. No restore, and no collection after one, deletes an object
  that any deployment published and has not withdrawn.
* `served_objects_present`: every object the writing deployment serves as
  published is in the store.
* `collect_spares_published`: garbage collection is never allowed to delete an
  object whose guard records a publication.
* `writes_never_interleave`: once a newer incarnation has written, no older
  one writes again. Two deployments of one lineage never both commit writes.
* `writes_by_current`: every admitted write was made by an incarnation no
  newer than the one the authority admits.
* `revoked_never_accepted`: a credential in the revocation log is accepted by
  no deployment, restored or not, fenced or not.
* `jobs_execute_once`: no job's effect is performed twice, however many
  restored databases have forgotten it.
* `can_serve`: the writing deployment can always reach ordinary serving.
* `restore_not_a_trap`: any snapshot can be restored, and the restored
  deployment can reach ordinary serving as the one admitted writer.
* `unfenced_restore_two_writers`: without the incarnation fence, the old and
  the restored deployment both have publications accepted, interleaved.
* `unreconciled_restore_deletes_published`: without reconciliation, garbage
  collection on the restored image deletes an object published after the
  capture.
* `unsynced_restore_resurrects_credential`: without the revocation epoch, a
  credential revoked after the capture is accepted after the restore.
-/

namespace Hub.Lifecycle.Restore

/-! ## The invariant -/

/-- An image is consistent with a revocation log: it has applied no more
revocations than exist, and if it has applied them all, none of its
credentials is revoked. -/
def Synced (revocations : List Nat) (db : Db) : Prop :=
  db.applied ≤ revocations.length ∧
    (db.applied = revocations.length → ∀ c ∈ db.credentials, c ∉ revocations)

/-- An image in ordinary serving agrees with the guards: everything it
publishes has a publication on its guard, and nothing it holds as garbage
does. -/
def Tidy (published : List Nat) (db : Db) : Prop :=
  db.mode = .normal → (∀ o ∈ db.live, o ∈ published) ∧ ∀ o ∈ db.garbage, o ∉ published

/-- The inductive invariant. -/
structure Inv (s : State) : Prop where
  /-- The incarnation the authority admits has a database. -/
  current : ∃ db, s.dbs s.authority.current = some db
  /-- The admitted incarnation is one that was minted. -/
  minted : s.authority.current ≤ s.authority.minted
  /-- Every key whose guard records a publication is in the store. -/
  kept : ∀ o ∈ s.authority.published, o ∈ s.store
  /-- The admitted incarnation's database agrees with the guards whenever it
  is in ordinary serving. -/
  writer : ∀ db, s.dbs s.authority.current = some db → Tidy s.authority.published db
  /-- The incarnations of the admitted writes never decrease over time, and
  none is newer than the admitted incarnation. -/
  ordered : s.writes.Pairwise (· ≥ ·) ∧ ∀ w ∈ s.writes, w ≤ s.authority.current
  /-- Every database is consistent with the revocation log. -/
  synced : ∀ d db, s.dbs d = some db → Synced s.authority.revocations db
  /-- Every snapshot is consistent with the revocation log. -/
  images : ∀ image ∈ s.snapshots, Synced s.authority.revocations image
  /-- No job's effect was performed twice, and each has a receipt. -/
  once : s.executions.Nodup ∧ ∀ j ∈ s.executions, j ∈ s.authority.receipts

/-- A revocation the image has not applied leaves it consistent: it is now
strictly behind, and is refused until it catches up. -/
theorem Synced.stale {revocations : List Nat} {db : Db} (c : Nat) (h : Synced revocations db) :
    Synced (c :: revocations) db :=
  ⟨Nat.le_succ_of_le h.1, fun e => by
    have := h.1
    simp only [List.length_cons] at e
    omega⟩

/-- The database just written is the one the fact must hold of. -/
theorem writer_setDb {s : State} {d : Nat} {db' : Db} {published : List Nat}
    (tidy : Tidy published db') : ∀ db, (s.setDb d db').dbs d = some db → Tidy published db := by
  intro db h
  rw [State.setDb_same] at h
  cases h
  exact tidy

/-- Replacing one database keeps every database consistent with the log when
the replacement is. -/
theorem synced_setDb {s : State} {d : Nat} {db' : Db} {revocations : List Nat}
    (old : ∀ j db, s.dbs j = some db → Synced revocations db) (new : Synced revocations db') :
    ∀ j db, (s.setDb d db').dbs j = some db → Synced revocations db := by
  intro j db h
  by_cases hj : j = d
  · subst hj
    rw [State.setDb_same] at h
    cases h
    exact new
  · rw [State.setDb_other _ _ hj] at h
    exact old j db h

/-- A write by the admitted incarnation keeps the write log ordered. -/
theorem ordered_cons {writes : List Nat} {current : Nat}
    (h : writes.Pairwise (· ≥ ·) ∧ ∀ w ∈ writes, w ≤ current) :
    (current :: writes).Pairwise (· ≥ ·) ∧ ∀ w ∈ current :: writes, w ≤ current :=
  ⟨List.pairwise_cons.mpr ⟨fun w hw => h.2 w hw, h.1⟩, fun w hw => by
    rcases List.mem_cons.mp hw with rfl | hw
    · exact Nat.le_refl _
    · exact h.2 w hw⟩

/-- The invariant holds of a new deployment. -/
theorem Inv.initial : Inv State.initial where
  current := ⟨.empty, rfl⟩
  minted := Nat.le_refl _
  kept := fun _ h => nomatch h
  writer := fun db h _ => by
    have : db = Db.empty := by simpa [State.initial] using h.symm
    subst this
    exact ⟨(fun _ h => nomatch h), (fun _ h => nomatch h)⟩
  ordered := ⟨List.Pairwise.nil, fun _ h => nomatch h⟩
  synced := fun d db h => by
    simp only [State.initial] at h
    split at h
    · cases h
      exact ⟨Nat.le_refl _, fun _ _ hc => nomatch hc⟩
    · cases h
  images := fun _ h => nomatch h
  once := ⟨List.Pairwise.nil, fun _ h => nomatch h⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | stage d o =>
    obtain ⟨db, hdb, hcur, _, hnot⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => List.mem_cons_of_mem _ (inv.kept x hx)
        writer := writer_setDb fun hm =>
          ⟨(inv.writer db hdb hm).1, fun x hx => by
            rcases List.mem_cons.mp hx with rfl | hx
            · exact fun hp => hnot (inv.kept x hp)
            · exact (inv.writer db hdb hm).2 x hx⟩
        ordered := ordered_cons inv.ordered
        synced := synced_setDb inv.synced (inv.synced _ db hdb)
        images := inv.images
        once := inv.once }
  | publish d o =>
    obtain ⟨db, hdb, hcur, _, _, hst⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => by
          rcases mem_pin.mp hx with rfl | hx
          · exact hst
          · exact inv.kept x hx
        writer := writer_setDb fun hm =>
          ⟨fun x hx => by
              rcases List.mem_cons.mp hx with rfl | hx
              · exact mem_pin.mpr (.inl rfl)
              · exact mem_pin.mpr (.inr ((inv.writer db hdb hm).1 x hx)),
            fun x hx hp => by
              have hx' := List.mem_filter.mp hx
              rcases mem_pin.mp hp with e | hp
              · exact of_decide_eq_true hx'.2 e
              · exact (inv.writer db hdb hm).2 x hx'.1 hp⟩
        ordered := ordered_cons inv.ordered
        synced := synced_setDb inv.synced (inv.synced _ db hdb)
        images := inv.images
        once := inv.once }
  | unpublish d o =>
    obtain ⟨db, hdb, hcur, _, _⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => inv.kept x (List.mem_filter.mp hx).1
        writer := writer_setDb fun hm =>
          ⟨fun x hx =>
              List.mem_filter.mpr
                ⟨(inv.writer db hdb hm).1 x (List.mem_filter.mp hx).1, (List.mem_filter.mp hx).2⟩,
            fun x hx hp => by
              have hp' := List.mem_filter.mp hp
              rcases List.mem_cons.mp hx with e | hx
              · exact of_decide_eq_true hp'.2 e
              · exact (inv.writer db hdb hm).2 x hx hp'.1⟩
        ordered := ordered_cons inv.ordered
        synced := synced_setDb inv.synced (inv.synced _ db hdb)
        images := inv.images
        once := inv.once }
  | collect d o =>
    obtain ⟨db, hdb, hcur, hmode, hg⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx =>
          List.mem_filter.mpr
            ⟨inv.kept x hx, decide_eq_true fun e => (inv.writer db hdb hmode).2 o hg (e ▸ hx)⟩
        writer := writer_setDb fun hm =>
          ⟨(inv.writer db hdb hm).1, fun x hx =>
            (inv.writer db hdb hm).2 x (List.mem_filter.mp hx).1⟩
        ordered := ordered_cons inv.ordered
        synced := synced_setDb inv.synced (inv.synced _ db hdb)
        images := inv.images
        once := inv.once }
  | capture d =>
    obtain ⟨db, hdb⟩ := allowed
    simp only [apply, hdb]
    exact
      { inv with
        images := fun image h => by
          rcases List.mem_append.mp h with h | h
          · exact inv.images image h
          · rw [List.mem_singleton.mp h]
            exact inv.synced d db hdb }
  | restore i =>
    obtain ⟨image, himage⟩ := allowed
    simp only [apply, himage]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := Nat.le_refl _
        kept := inv.kept
        writer := writer_setDb fun hm => nomatch hm
        ordered := ⟨inv.ordered.1, fun w hw =>
          Nat.le_succ_of_le (Nat.le_trans (inv.ordered.2 w hw) inv.minted)⟩
        synced := synced_setDb inv.synced (inv.images image (List.mem_of_getElem? himage))
        images := inv.images
        once := inv.once }
  | reconcile d =>
    obtain ⟨db, hdb, hcur, _⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => by
          rcases mem_pinAll.mp hx with hx | hx
          · exact inv.kept x hx
          · exact of_decide_eq_true (List.mem_filter.mp hx).2
        writer := writer_setDb fun _ =>
          ⟨fun x hx => mem_pinAll.mpr (.inr hx), fun x hx hp => by
            have facts := of_decide_eq_true (List.mem_filter.mp hx).2
            rcases mem_pinAll.mp hp with hp | hp
            · exact facts.2.1 hp
            · exact facts.2.2 hp⟩
        ordered := ordered_cons inv.ordered
        synced := synced_setDb inv.synced (inv.synced _ db hdb)
        images := inv.images
        once := inv.once }
  | adopt d o =>
    obtain ⟨db, hdb, hcur, _, _, hst, hng⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => by
          rcases mem_pin.mp hx with rfl | hx
          · exact hst
          · exact inv.kept x hx
        writer := writer_setDb fun hm =>
          ⟨fun x hx => by
              rcases List.mem_cons.mp hx with rfl | hx
              · exact mem_pin.mpr (.inl rfl)
              · exact mem_pin.mpr (.inr ((inv.writer db hdb hm).1 x hx)),
            fun x hx hp => by
              rcases mem_pin.mp hp with e | hp
              · exact hng (e ▸ hx)
              · exact (inv.writer db hdb hm).2 x hx hp⟩
        ordered := ordered_cons inv.ordered
        synced := synced_setDb inv.synced (inv.synced _ db hdb)
        images := inv.images
        once := inv.once }
  | condemn d o =>
    obtain ⟨db, hdb, hcur, _, _, hnp⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := writer_setDb fun hm =>
          ⟨(inv.writer db hdb hm).1, fun x hx => by
            rcases List.mem_cons.mp hx with rfl | hx
            · exact hnp
            · exact (inv.writer db hdb hm).2 x hx⟩
        synced := synced_setDb inv.synced (inv.synced _ db hdb) }
  | issue d c =>
    obtain ⟨db, hdb, hcur, hnr⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := writer_setDb (inv.writer db hdb)
        synced := synced_setDb inv.synced
          ⟨(inv.synced _ db hdb).1, fun he x hx => by
            rcases mem_pin.mp hx with rfl | hx
            · exact hnr
            · exact (inv.synced _ db hdb).2 he x hx⟩ }
  | revoke d c =>
    obtain ⟨db, hdb, hcur, happ⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := inv.kept
        writer := writer_setDb (inv.writer db hdb)
        ordered := inv.ordered
        synced := synced_setDb (fun j db0 h => (inv.synced j db0 h).stale c)
          ⟨Nat.succ_le_succ (Nat.le_of_eq happ), fun _ x hx hr => by
            have hx' := List.mem_filter.mp hx
            rcases List.mem_cons.mp hr with e | hr
            · exact of_decide_eq_true hx'.2 e
            · exact (inv.synced _ db hdb).2 happ x hx'.1 hr⟩
        images := fun image h => (inv.images image h).stale c
        once := inv.once }
  | syncRevocations d =>
    obtain ⟨db, hdb, hcur⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := writer_setDb (inv.writer db hdb)
        synced := synced_setDb inv.synced
          ⟨Nat.le_refl _, fun _ x hx => of_decide_eq_true (List.mem_filter.mp hx).2⟩ }
  | present d c => exact inv
  | login d x =>
    obtain ⟨db, hdb, hcur⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := writer_setDb (inv.writer db hdb)
        synced := synced_setDb inv.synced (inv.synced _ db hdb) }
  | runJob d j =>
    obtain ⟨db, hdb, hcur⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    split
    · exact
        { inv with
          current := ⟨_, State.setDb_same _ _ _⟩
          writer := writer_setDb (inv.writer db hdb)
          synced := synced_setDb inv.synced (inv.synced _ db hdb) }
    · rename_i fresh
      exact
        { current := ⟨_, State.setDb_same _ _ _⟩
          minted := inv.minted
          kept := inv.kept
          writer := writer_setDb (inv.writer db hdb)
          ordered := inv.ordered
          synced := synced_setDb inv.synced (inv.synced _ db hdb)
          images := inv.images
          once := ⟨List.nodup_cons.mpr ⟨fun hj => fresh (inv.once.2 j hj), inv.once.1⟩,
            fun x hx => by
              rcases List.mem_cons.mp hx with rfl | hx
              · exact List.mem_cons.mpr (.inl rfl)
              · exact List.mem_cons_of_mem _ (inv.once.2 x hx)⟩ }

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (reach : Star Step State.initial s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach Inv.initial

/-! ## Safety -/

/-- An object whose guard records a publication is in the store. Whatever
snapshots are restored, and whatever a restored deployment then collects, no
object that some deployment published and has not withdrawn is deleted. -/
theorem published_never_deleted {s : State} (reach : Star Step State.initial s) {o : Nat}
    (published : o ∈ s.authority.published) : o ∈ s.store :=
  (Inv.reach reach).kept o published

/-- Every object the writing deployment serves as published is in the store. -/
theorem served_objects_present {s : State} (reach : Star Step State.initial s) {db : Db}
    (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal) {o : Nat}
    (served : o ∈ db.live) : o ∈ s.store :=
  let inv := Inv.reach reach
  inv.kept o ((inv.writer db writer normal).1 o served)

/-- Garbage collection is never allowed to delete an object whose guard
records a publication. After a restore this is what reconciliation buys:
collection is refused until it completes, and the garbage rows that survive
it are the ones the guards agree are unpublished. -/
theorem collect_spares_published {s : State} (reach : Star Step State.initial s) {d o : Nat}
    (allowed : Allowed s (.collect d o)) : o ∉ s.authority.published := by
  obtain ⟨db, hdb, hcur, hmode, hg⟩ := allowed
  subst hcur
  exact ((Inv.reach reach).writer db hdb hmode).2 o hg

/-- The incarnations of the admitted writes, newest first, never increase:
once a restored deployment has written, the deployment it replaced never
writes again. Two deployments of one lineage do not both commit writes. -/
theorem writes_never_interleave {s : State} (reach : Star Step State.initial s) :
    s.writes.Pairwise (· ≥ ·) :=
  (Inv.reach reach).ordered.1

/-- Every admitted write was made by an incarnation no newer than the one
the authority admits now. -/
theorem writes_by_current {s : State} (reach : Star Step State.initial s) {w : Nat}
    (mem : w ∈ s.writes) : w ≤ s.authority.current :=
  (Inv.reach reach).ordered.2 w mem

/-- A credential in the revocation log is accepted by no deployment. In
particular a credential revoked before a restore is not accepted after it,
although the restored SQL still lists it. -/
theorem revoked_never_accepted {s : State} (reach : Star Step State.initial s) {d c : Nat}
    (allowed : Allowed s (.present d c)) : c ∉ s.authority.revocations := by
  obtain ⟨db, hdb, happ, hc⟩ := allowed
  exact ((Inv.reach reach).synced d db hdb).2 happ c hc

/-- No job's effect is performed twice. A restored database that has
forgotten a completed job runs it again and receives the existing receipt. -/
theorem jobs_execute_once {s : State} (reach : Star Step State.initial s) : s.executions.Nodup :=
  (Inv.reach reach).once.1

/-! ## A restore is not a trap -/

/-- The deployment the authority admits can always reach ordinary serving,
as the same incarnation: if it is reconciling, reconciliation is allowed. -/
theorem can_serve {s : State} (reach : Star Step State.initial s) :
    CanReach Step
      (fun t => t.authority.current = s.authority.current ∧
        ∃ db, t.dbs t.authority.current = some db ∧ db.mode = .normal) s := by
  obtain ⟨db, hdb⟩ := (Inv.reach reach).current
  cases hm : db.mode with
  | normal => exact .now ⟨rfl, db, hdb, hm⟩
  | reconciling =>
    refine .after ⟨.reconcile s.authority.current, ⟨db, hdb, rfl, hm⟩, rfl⟩ (.now ?_)
    simp only [apply, hdb]
    exact ⟨trivial, _, State.setDb_same _ _ _, rfl⟩

/-- Any snapshot can be restored at any time, and the restored deployment can
reach ordinary serving as the one incarnation the authority admits. -/
theorem restore_not_a_trap {s : State} (reach : Star Step State.initial s) {i : Nat} {image : Db}
    (taken : s.snapshots[i]? = some image) :
    CanReach Step
      (fun t => t.authority.current = s.authority.minted + 1 ∧
        ∃ db, t.dbs t.authority.current = some db ∧ db.mode = .normal) s := by
  have step : Step s (apply s (.restore i)) := ⟨.restore i, ⟨image, taken⟩, rfl⟩
  have hcur : (apply s (.restore i)).authority.current = s.authority.minted + 1 := by
    simp only [apply, taken]
  obtain ⟨t, run, same, db, hdb, hm⟩ := can_serve (reach.tail step)
  exact ⟨t, Star.head step run, same.trans hcur, db, hdb, hm⟩

/-! ## What an unfenced, unreconciled restore does -/

/-- The boolean form of `check`, for exhibiting runs. -/
def permit (s : State) (e : Event) : Bool := (check s e).isNone

/-- A permitted step is allowed. -/
theorem permit_sound {s : State} {e : Event} (h : permit s e = true) : Allowed s e :=
  check_sound (Option.isNone_iff_eq_none.mp h)

/-- The state as a deployment that takes itself for the admitted incarnation
sees it. -/
def believing (s : State) (d : Nat) : State :=
  { s with authority := { s.authority with current := d } }

/-- The check reported of the current code: no write is compared with an
incarnation, and a credential is accepted on SQL's word alone. -/
def unfencedCheck (s : State) : Event → Option Refusal
  | .stage d o => check (believing s d) (.stage d o)
  | .publish d o => check (believing s d) (.publish d o)
  | .unpublish d o => check (believing s d) (.unpublish d o)
  | .collect d o => check (believing s d) (.collect d o)
  | .revoke d c => check (believing s d) (.revoke d c)
  | .present d c =>
    match s.dbs d with
    | some db => firstFailure [(decide (c ∈ db.credentials), .unknownCredential)]
    | none => some .noSuchDeployment
  | e => check s e

/-- The restore reported of the current code: the snapshot is installed as a
second database in ordinary serving. Nothing is recorded in the authority
except that another deployment exists, and nothing is reconciled. -/
def unfencedApply (s : State) : Event → State
  | .restore i =>
    match s.snapshots[i]? with
    | some image =>
      { s.setDb (s.authority.minted + 1) image with
        authority := { s.authority with minted := s.authority.minted + 1 } }
    | none => s
  | e => apply s e

/-- The unfenced protocol's step relation. -/
abbrev UnfencedStep : State → State → Prop :=
  StepOf (fun s e => unfencedCheck s e = none) unfencedApply

/-- Without the incarnation fence, the deployment that was running and the
restored one both have publications accepted, and their writes interleave. -/
theorem unfenced_restore_two_writers :
    ∃ t, Star UnfencedStep State.initial t ∧ ¬ t.writes.Pairwise (· ≥ ·) :=
  ⟨run unfencedApply State.initial
      [.stage 0 1, .stage 0 2, .capture 0, .restore 0, .publish 0 1, .publish 1 2, .publish 0 2],
    run_star (permit := fun s e => (unfencedCheck s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide⟩

/-- Without reconciliation, garbage collection on the restored image deletes
an object that was published after the capture: its guard records the
publication, the deployment that published it still serves it, and it is no
longer in the store. -/
theorem unreconciled_restore_deletes_published :
    ∃ t, Star UnfencedStep State.initial t ∧ 1 ∈ t.authority.published ∧ 1 ∉ t.store :=
  ⟨run unfencedApply State.initial
      [.stage 0 1, .capture 0, .publish 0 1, .restore 0, .collect 1 1],
    run_star (permit := fun s e => (unfencedCheck s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide, by decide⟩

/-- Without the revocation epoch, a credential revoked after the capture is
accepted by the restored deployment. -/
theorem unsynced_restore_resurrects_credential :
    ∃ t, Star UnfencedStep State.initial t ∧ 5 ∈ t.authority.revocations ∧
      unfencedCheck t (.present 1 5) = none :=
  ⟨run unfencedApply State.initial [.issue 0 5, .capture 0, .revoke 0 5, .restore 0],
    run_star (permit := fun s e => (unfencedCheck s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide, by decide⟩

end Hub.Lifecycle.Restore
