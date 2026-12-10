import Hub.Lifecycle.Reconcile
import Hub.Lifecycle.RestoreInvariant

/-!
# Restore reconciliation: what holds in every reachable state

`Hub.Lifecycle.Reconcile` defines the steps of deployments, backups, and
restores over every class of durable reference. This module proves the
restore theorems over that whole state, for every interleaving of uploads,
publications, pointer moves, deletion jobs, backups, restores of any backup
within the binary's schema range, migrations, and operator actions, with the
deployment that was running before each restore still running.

The invariant has two layers. Some facts hold of the world outside SQL
whatever any database believes: a published key is stored, the pointer names
a published key, admitted writes are ordered by incarnation, no deletion was
performed twice. The rest (`Tidy`) hold of the admitted deployment's database
whenever it is in ordinary serving: its published records are the guards'
publications, its sessions are the open guards, its charges are explained by
the inventory, its schema is the binary's. A restore suspends the second
layer, and `reconcile` is the one step that re-establishes all of it.

## Theorems

* `of_same`, `ordered_cons`: how the invariant's parts survive replacing the
  admitted image and logging one write.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `published_never_deleted`: a key whose guard records a publication is in
  the store, whatever is restored and whatever deletion jobs a restored image
  carries.
* `pointer_never_dangles`: the pointer names a stored, published object.
* `served_is_published`: in ordinary serving the admitted deployment serves
  exactly the guards' publications; a restore neither loses a publication
  made after the backup nor revives one withdrawn after it.
* `deletion_spares_published`: a deletion is never allowed on a key whose
  guard records a publication.
* `writes_never_interleave`, `writes_by_current`: two deployments of one
  lineage never both commit writes outside SQL.
* `deletions_execute_once`: no deletion job's effect is performed twice,
  however many restored databases still hold the job.
* `sessions_match_guards`: in ordinary serving the open upload sessions are
  exactly the open guards.
* `quota_matches_inventory`: in ordinary serving every stored key is charged,
  and every charge is for a stored key or for a deletion that has a receipt
  and is waiting to be settled.
* `serving_schema_current`: a deployment in ordinary serving is at the
  binary's schema generation.
* `job_can_finish`: every deletion job can be finished.
* `reconciling_can_serve`, `can_serve`, `restore_not_a_trap`: a restored
  deployment can migrate, reconcile, and reach ordinary serving as the one
  admitted writer.
* `restore_refuses_unsupported`: a backup outside the binary's schema range
  is refused before anything is installed.
* `unreconciled_restore_dangles_pointer`: fenced but not reconciled, a
  restored image's deletion job deletes the object the pointer names.
* `sql_led_reconcile_revives_withdrawn`: the rule that re-asserts the image's
  published records revives a publication withdrawn after the backup.
-/

namespace Hub.Lifecycle.Reconcile

/-! ## The invariant -/

/-- A database's catalogue agrees with the guards and the pointer. -/
structure Catalog (published live garbage : List Nat) (pointer head : Option Nat) : Prop where
  /-- The published records are exactly the guards' publications. -/
  served : ∀ o, o ∈ live ↔ o ∈ published
  /-- Nothing held as garbage has a publication on its guard. -/
  unpublished : ∀ o ∈ garbage, o ∉ published
  /-- SQL's copy of the pointer is the pointer. -/
  head : head = pointer

/-- A database's charges and deletion jobs agree with the store and the
receipts. -/
structure Quota (store : List Nat) (receipts jobs : List (Nat × Nat)) (garbage charges : List Nat) :
    Prop where
  /-- Every stored key is charged. -/
  charged : ∀ o ∈ store, o ∈ charges
  /-- Every charge is for a stored key, or for a deletion that has a receipt
  and has not been settled. -/
  explained : ∀ o ∈ charges, o ∈ store ∨ ∃ j, (j, o) ∈ jobs ∧ (j, o) ∈ receipts
  /-- The object of a job that has a receipt is gone. -/
  gone : ∀ p ∈ jobs, p ∈ receipts → p.2 ∉ store
  /-- Every job names a garbage row. -/
  condemned : ∀ p ∈ jobs, p.2 ∈ garbage

/-- What holds of the admitted deployment's database in ordinary serving. -/
structure Tidy (rel : Release) (s : State) (db : Db) : Prop where
  /-- Its catalogue agrees with the guards and the pointer. -/
  catalog : Catalog s.authority.published db.live db.garbage s.authority.head db.head
  /-- Its open upload sessions are exactly the open guards. -/
  sessions : ∀ u, u ∈ db.uploads ↔ u ∈ s.authority.uploads
  /-- It is at the binary's schema generation. -/
  schema : db.generation = rel.newest
  /-- Its charges and jobs agree with the store and the receipts. -/
  quota : Quota s.store s.authority.receipts db.jobs db.garbage db.charges

/-- The inductive invariant. -/
structure Inv (rel : Release) (s : State) : Prop where
  /-- The incarnation the authority admits has a database. -/
  current : ∃ db, s.dbs s.authority.current = some db
  /-- The admitted incarnation is one that was minted. -/
  minted : s.authority.current ≤ s.authority.minted
  /-- Every key whose guard records a publication is in the store. -/
  kept : ∀ o ∈ s.authority.published, o ∈ s.store
  /-- The pointer names a key whose guard records a publication. -/
  pointer : ∀ o, s.authority.head = some o → o ∈ s.authority.published
  /-- The admitted deployment's database is tidy whenever it is in ordinary
  serving. -/
  writer : ∀ db, s.dbs s.authority.current = some db → db.mode = .normal → Tidy rel s db
  /-- The admitted deployment's database is not past the binary's schema. -/
  bounded : ∀ db, s.dbs s.authority.current = some db → db.generation ≤ rel.newest
  /-- The incarnations of the admitted writes never decrease over time, and
  none is newer than the admitted incarnation. -/
  ordered : s.writes.Pairwise (· ≥ ·) ∧ ∀ w ∈ s.writes, w ≤ s.authority.current
  /-- No deletion was performed twice, and each has a receipt. -/
  once : s.executions.Nodup ∧ ∀ p ∈ s.executions, p ∈ s.authority.receipts

/-- A fact about the image just installed for the admitted incarnation is a
fact about whatever image a lookup finds there. -/
theorem of_same {t : State} {db' : Db} {P : Db → Prop}
    (installed : t.dbs t.authority.current = some db') (holds : P db') :
    ∀ db, t.dbs t.authority.current = some db → P db := by
  intro db found
  rw [installed] at found
  cases found
  exact holds

/-- A write by the admitted incarnation keeps the write log ordered. -/
theorem ordered_cons {writes : List Nat} {current : Nat}
    (h : writes.Pairwise (· ≥ ·) ∧ ∀ w ∈ writes, w ≤ current) :
    (current :: writes).Pairwise (· ≥ ·) ∧ ∀ w ∈ current :: writes, w ≤ current :=
  ⟨List.pairwise_cons.mpr ⟨fun w hw => h.2 w hw, h.1⟩, fun w hw => by
    rcases List.mem_cons.mp hw with rfl | hw
    · exact Nat.le_refl _
    · exact h.2 w hw⟩

/-- The invariant holds of a new deployment. -/
theorem Inv.initial (rel : Release) : Inv rel (State.initial rel) where
  current := ⟨.empty rel, rfl⟩
  minted := Nat.le_refl _
  kept := fun _ h => nomatch h
  pointer := fun _ h => nomatch h
  writer := of_same (db' := .empty rel) rfl fun _ =>
    { catalog := ⟨fun _ => Iff.rfl, (fun _ h => nomatch h), rfl⟩
      sessions := fun _ => Iff.rfl
      schema := rfl
      quota := ⟨(fun _ h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h),
        (fun _ h => nomatch h)⟩ }
  bounded := of_same (db' := .empty rel) rfl (Nat.le_refl _)
  ordered := ⟨List.Pairwise.nil, fun _ h => nomatch h⟩
  once := ⟨List.Pairwise.nil, fun _ h => nomatch h⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {rel : Release} {s t : State} (inv : Inv rel s) (step : Step rel s t) :
    Inv rel t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | openUpload d u =>
    obtain ⟨db, hdb, hcur, hmode, _, _⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := inv.kept
        pointer := inv.pointer
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog := tidy.catalog
            sessions := fun x => by simp only [List.mem_cons, tidy.sessions x]
            schema := tidy.schema
            quota := tidy.quota }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | abortUpload d u =>
    obtain ⟨db, hdb, hcur, hmode, _⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := inv.kept
        pointer := inv.pointer
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog := tidy.catalog
            sessions := fun x => by simp only [List.mem_filter, tidy.sessions x]
            schema := tidy.schema
            quota := tidy.quota }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | promote d u o =>
    obtain ⟨db, hdb, hcur, hmode, _, _, hns, _, hnj⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => List.mem_cons_of_mem _ (inv.kept x hx)
        pointer := inv.pointer
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := tidy.catalog.served
                unpublished := fun x hx hp => by
                  rcases List.mem_cons.mp hx with e | hx
                  · exact hns (e ▸ inv.kept x hp)
                  · exact tidy.catalog.unpublished x hx hp
                head := tidy.catalog.head }
            sessions := fun x => by simp only [List.mem_filter, tidy.sessions x]
            schema := tidy.schema
            quota :=
              { charged := fun x hx => by
                  rcases List.mem_cons.mp hx with e | hx
                  · exact List.mem_cons.mpr (.inl e)
                  · exact List.mem_cons_of_mem _ (tidy.quota.charged x hx)
                explained := fun x hx => by
                  rcases List.mem_cons.mp hx with e | hx
                  · exact .inl (List.mem_cons.mpr (.inl e))
                  · rcases tidy.quota.explained x hx with h | h
                    · exact .inl (List.mem_cons_of_mem _ h)
                    · exact .inr h
                gone := fun p hp hr hs => by
                  rcases List.mem_cons.mp hs with e | hs
                  · exact hnj p hp e
                  · exact tidy.quota.gone p hp hr hs
                condemned := fun p hp => List.mem_cons_of_mem _ (tidy.quota.condemned p hp) } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | publish d o =>
    obtain ⟨db, hdb, hcur, hmode, _, hst, hnj⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => by
          rcases mem_pin.mp hx with e | hx
          · exact e ▸ hst
          · exact inv.kept x hx
        pointer := fun x hx => mem_pin.mpr (.inr (inv.pointer x hx))
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := fun x => by simp only [List.mem_cons, mem_pin, tidy.catalog.served x]
                unpublished := fun x hx hp => by
                  have hx' := List.mem_filter.mp hx
                  rcases mem_pin.mp hp with e | hp
                  · exact of_decide_eq_true hx'.2 e
                  · exact tidy.catalog.unpublished x hx'.1 hp
                head := tidy.catalog.head }
            sessions := tidy.sessions
            schema := tidy.schema
            quota :=
              { charged := tidy.quota.charged
                explained := tidy.quota.explained
                gone := tidy.quota.gone
                condemned := fun p hp =>
                  List.mem_filter.mpr ⟨tidy.quota.condemned p hp, decide_eq_true (hnj p hp)⟩ } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | point d o =>
    obtain ⟨db, hdb, hcur, hmode, hl⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := inv.kept
        pointer := fun x hx => by
          cases hx
          exact (tidy.catalog.served _).mp hl
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := tidy.catalog.served
                unpublished := tidy.catalog.unpublished
                head := rfl }
            sessions := tidy.sessions
            schema := tidy.schema
            quota := tidy.quota }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | unpublish d o =>
    obtain ⟨db, hdb, hcur, hmode, _, hh⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => inv.kept x (List.mem_filter.mp hx).1
        pointer := fun x hx =>
          List.mem_filter.mpr
            ⟨inv.pointer x hx, decide_eq_true fun e => hh (by rw [tidy.catalog.head, hx, e])⟩
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := fun x => by simp only [List.mem_filter, tidy.catalog.served x]
                unpublished := fun x hx hp => by
                  have hp' := List.mem_filter.mp hp
                  rcases List.mem_cons.mp hx with e | hx
                  · exact of_decide_eq_true hp'.2 e
                  · exact tidy.catalog.unpublished x hx hp'.1
                head := tidy.catalog.head }
            sessions := tidy.sessions
            schema := tidy.schema
            quota :=
              { charged := tidy.quota.charged
                explained := tidy.quota.explained
                gone := tidy.quota.gone
                condemned := fun p hp => List.mem_cons_of_mem _ (tidy.quota.condemned p hp) } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | plan d j o =>
    obtain ⟨db, hdb, hcur, hmode, hg, hnr, _⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog := tidy.catalog
            sessions := tidy.sessions
            schema := tidy.schema
            quota :=
              { charged := tidy.quota.charged
                explained := fun x hx =>
                  (tidy.quota.explained x hx).imp id fun ⟨j', hj', hr'⟩ =>
                    ⟨j', List.mem_cons_of_mem _ hj', hr'⟩
                gone := fun p hp hr => by
                  rcases List.mem_cons.mp hp with e | hp
                  · exact absurd (e ▸ hr) hnr
                  · exact tidy.quota.gone p hp hr
                condemned := fun p hp => by
                  rcases List.mem_cons.mp hp with e | hp
                  · subst e
                    exact hg
                  · exact tidy.quota.condemned p hp } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb) }
  | execute d j o =>
    obtain ⟨db, hdb, hcur, hmode, hj, hnr, hg⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx =>
          List.mem_filter.mpr
            ⟨inv.kept x hx, decide_eq_true fun e => tidy.catalog.unpublished o hg (e ▸ hx)⟩
        pointer := inv.pointer
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog := tidy.catalog
            sessions := tidy.sessions
            schema := tidy.schema
            quota :=
              { charged := fun x hx => tidy.quota.charged x (List.mem_filter.mp hx).1
                explained := fun x hx => by
                  rcases tidy.quota.explained x hx with h | ⟨j', hj', hr'⟩
                  · by_cases e : x = o
                    · exact .inr ⟨j, e ▸ hj, List.mem_cons.mpr (.inl (e ▸ rfl))⟩
                    · exact .inl (List.mem_filter.mpr ⟨h, decide_eq_true e⟩)
                  · exact .inr ⟨j', hj', List.mem_cons_of_mem _ hr'⟩
                gone := fun p hp hr hs => by
                  have hs' := List.mem_filter.mp hs
                  rcases List.mem_cons.mp hr with e | hr
                  · exact of_decide_eq_true hs'.2 (e ▸ rfl)
                  · exact tidy.quota.gone p hp hr hs'.1
                condemned := tidy.quota.condemned } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := ⟨List.nodup_cons.mpr ⟨fun h => hnr (inv.once.2 _ h), inv.once.1⟩, fun x hx => by
          rcases List.mem_cons.mp hx with e | hx
          · exact List.mem_cons.mpr (.inl e)
          · exact List.mem_cons_of_mem _ (inv.once.2 x hx)⟩ }
  | settle d j o =>
    obtain ⟨db, hdb, hcur, hmode, hj, hr⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    have absent : o ∉ s.store := tidy.quota.gone (j, o) hj hr
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := tidy.catalog.served
                unpublished := fun x hx => tidy.catalog.unpublished x (List.mem_filter.mp hx).1
                head := tidy.catalog.head }
            sessions := tidy.sessions
            schema := tidy.schema
            quota :=
              { charged := fun x hx =>
                  List.mem_filter.mpr
                    ⟨tidy.quota.charged x hx, decide_eq_true fun e => absent (e ▸ hx)⟩
                explained := fun x hx => by
                  have hx' := List.mem_filter.mp hx
                  rcases tidy.quota.explained x hx'.1 with h | ⟨j', hj', hr'⟩
                  · exact .inl h
                  · exact .inr ⟨j', List.mem_filter.mpr ⟨hj', hx'.2⟩, hr'⟩
                gone := fun p hp => tidy.quota.gone p (List.mem_filter.mp hp).1
                condemned := fun p hp =>
                  List.mem_filter.mpr
                    ⟨tidy.quota.condemned p (List.mem_filter.mp hp).1,
                      (List.mem_filter.mp hp).2⟩ } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb) }
  | capture d =>
    obtain ⟨db, hdb⟩ := allowed
    simp only [apply, hdb]
    exact
      { inv with
        writer := fun x hx hm =>
          let tidy := inv.writer x hx hm
          ⟨tidy.catalog, tidy.sessions, tidy.schema, tidy.quota⟩ }
  | restore i =>
    obtain ⟨image, himage, _, hnew⟩ := allowed
    simp only [apply, himage]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := Nat.le_refl _
        kept := inv.kept
        pointer := inv.pointer
        writer := of_same (State.setDb_same _ _ _) fun hm => nomatch hm
        bounded := of_same (State.setDb_same _ _ _) hnew
        ordered := ⟨inv.ordered.1, fun w hw =>
          Nat.le_succ_of_le (Nat.le_trans (inv.ordered.2 w hw) inv.minted)⟩
        once := inv.once }
  | migrate d =>
    obtain ⟨db, hdb, hcur, hmode, hlt⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := of_same (State.setDb_same _ _ _) fun hm => nomatch hmode.symm.trans hm
        bounded := of_same (State.setDb_same _ _ _) hlt }
  | reconcile d =>
    obtain ⟨db, hdb, hcur, _, hgen⟩ := allowed
    subst hcur
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := inv.kept
        pointer := inv.pointer
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := fun _ => Iff.rfl
                unpublished := fun x hx => (of_decide_eq_true (List.mem_filter.mp hx).2).2
                head := rfl }
            sessions := fun x => by
              simp only [reconciled, List.mem_filter, decide_eq_true_eq]
              exact And.comm
            schema := hgen
            quota :=
              { charged := fun _ hx => hx
                explained := fun _ hx => .inl hx
                gone := fun p hp hr => absurd hr (of_decide_eq_true (List.mem_filter.mp hp).2).1
                condemned := fun p hp => (of_decide_eq_true (List.mem_filter.mp hp).2).2 } }
        bounded := of_same (State.setDb_same _ _ _) (Nat.le_of_eq hgen)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | adopt d o =>
    obtain ⟨db, hdb, hcur, hmode, _, hst, hng⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { current := ⟨_, State.setDb_same _ _ _⟩
        minted := inv.minted
        kept := fun x hx => by
          rcases mem_pin.mp hx with e | hx
          · exact e ▸ hst
          · exact inv.kept x hx
        pointer := fun x hx => mem_pin.mpr (.inr (inv.pointer x hx))
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := fun x => by simp only [List.mem_cons, mem_pin, tidy.catalog.served x]
                unpublished := fun x hx hp => by
                  rcases mem_pin.mp hp with e | hp
                  · exact hng (e ▸ hx)
                  · exact tidy.catalog.unpublished x hx hp
                head := tidy.catalog.head }
            sessions := tidy.sessions
            schema := tidy.schema
            quota := tidy.quota }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb)
        ordered := ordered_cons inv.ordered
        once := inv.once }
  | condemn d o =>
    obtain ⟨db, hdb, hcur, hmode, _, hnp⟩ := allowed
    subst hcur
    have tidy := inv.writer db hdb hmode
    simp only [apply, hdb]
    exact
      { inv with
        current := ⟨_, State.setDb_same _ _ _⟩
        writer := of_same (State.setDb_same _ _ _) fun _ =>
          { catalog :=
              { served := tidy.catalog.served
                unpublished := fun x hx => by
                  rcases List.mem_cons.mp hx with e | hx
                  · exact e ▸ hnp
                  · exact tidy.catalog.unpublished x hx
                head := tidy.catalog.head }
            sessions := tidy.sessions
            schema := tidy.schema
            quota :=
              { charged := tidy.quota.charged
                explained := tidy.quota.explained
                gone := tidy.quota.gone
                condemned := fun p hp => List.mem_cons_of_mem _ (tidy.quota.condemned p hp) } }
        bounded := of_same (State.setDb_same _ _ _) (inv.bounded db hdb) }

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {rel : Release} {s : State} (reach : Star (Step rel) (State.initial rel) s) :
    Inv rel s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.initial rel)

/-! ## Safety -/

variable {rel : Release}

/-- A key whose guard records a publication is in the store. Whatever backups
are restored, and whatever deletion jobs a restored image carries, no object
that some deployment published and has not withdrawn is deleted. -/
theorem published_never_deleted {s : State} (reach : Star (Step rel) (State.initial rel) s)
    {o : Nat} (published : o ∈ s.authority.published) : o ∈ s.store :=
  (Inv.reach reach).kept o published

/-- The pointer names an object that is published and stored. A client that
resolves the pointer after any restore finds its target. -/
theorem pointer_never_dangles {s : State} (reach : Star (Step rel) (State.initial rel) s)
    {o : Nat} (named : s.authority.head = some o) : o ∈ s.authority.published ∧ o ∈ s.store :=
  let inv := Inv.reach reach
  ⟨inv.pointer o named, inv.kept o (inv.pointer o named)⟩

/-- In ordinary serving the admitted deployment serves exactly the keys whose
guard records a publication. A restore loses no publication made after the
backup and revives none withdrawn after it. -/
theorem served_is_published {s : State} (reach : Star (Step rel) (State.initial rel) s) {db : Db}
    (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal) (o : Nat) :
    o ∈ db.live ↔ o ∈ s.authority.published :=
  ((Inv.reach reach).writer db writer normal).catalog.served o

/-- A deletion is never allowed on a key whose guard records a publication.
After a restore, the deletion jobs that survive reconciliation are the ones
the guards agree are unpublished. -/
theorem deletion_spares_published {s : State} (reach : Star (Step rel) (State.initial rel) s)
    {d j o : Nat} (allowed : Allowed rel s (.execute d j o)) : o ∉ s.authority.published := by
  obtain ⟨db, hdb, hcur, hmode, _, _, hg⟩ := allowed
  subst hcur
  exact ((Inv.reach reach).writer db hdb hmode).catalog.unpublished o hg

/-- The incarnations of the admitted writes, newest first, never increase:
once a restored deployment has written, the deployment it replaced never
writes again. -/
theorem writes_never_interleave {s : State} (reach : Star (Step rel) (State.initial rel) s) :
    s.writes.Pairwise (· ≥ ·) :=
  (Inv.reach reach).ordered.1

/-- Every admitted write was made by an incarnation no newer than the one the
authority admits now. -/
theorem writes_by_current {s : State} (reach : Star (Step rel) (State.initial rel) s) {w : Nat}
    (mem : w ∈ s.writes) : w ≤ s.authority.current :=
  (Inv.reach reach).ordered.2 w mem

/-- No deletion job's effect is performed twice. A restored database that
still holds a job performed after the backup has the row dropped by
reconciliation, and a retry of `execute` is refused by the receipt. -/
theorem deletions_execute_once {s : State} (reach : Star (Step rel) (State.initial rel) s) :
    s.executions.Nodup :=
  (Inv.reach reach).once.1

/-- In ordinary serving the open upload sessions are exactly the open guards:
no session a restore brought back can be completed twice, and no guard is
left that no session can release. -/
theorem sessions_match_guards {s : State} (reach : Star (Step rel) (State.initial rel) s)
    {db : Db} (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal)
    (u : Nat) : u ∈ db.uploads ↔ u ∈ s.authority.uploads :=
  ((Inv.reach reach).writer db writer normal).sessions u

/-- In ordinary serving every stored key is charged, and every charge is for
a stored key or for a deletion that has a receipt and is waiting to be
settled. A restore neither leaks a charge nor leaves an object free. -/
theorem quota_matches_inventory {s : State} (reach : Star (Step rel) (State.initial rel) s)
    {db : Db} (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal) :
    (∀ o ∈ s.store, o ∈ db.charges) ∧
      ∀ o ∈ db.charges, o ∈ s.store ∨ ∃ j, (j, o) ∈ db.jobs ∧ (j, o) ∈ s.authority.receipts :=
  let quota := ((Inv.reach reach).writer db writer normal).quota
  ⟨quota.charged, quota.explained⟩

/-- A deployment in ordinary serving is at the binary's schema generation: a
restored image older than the binary was migrated before it served. -/
theorem serving_schema_current {s : State} (reach : Star (Step rel) (State.initial rel) s)
    {db : Db} (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal) :
    db.generation = rel.newest :=
  ((Inv.reach reach).writer db writer normal).schema

/-! ## Exits -/

/-- Every deletion job of the admitted deployment can be finished: executed
if it has no receipt, then settled. -/
theorem job_can_finish {s : State} (reach : Star (Step rel) (State.initial rel) s) {db : Db}
    (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal) {j o : Nat}
    (row : (j, o) ∈ db.jobs) :
    CanReach (Step rel)
      (fun t => ∃ db', t.dbs t.authority.current = some db' ∧ (j, o) ∉ db'.jobs) s := by
  have settled : ∀ u : State, ∀ x : Db, u.dbs u.authority.current = some x → x.mode = .normal →
      (j, o) ∈ x.jobs → (j, o) ∈ u.authority.receipts →
      CanReach (Step rel)
        (fun t => ∃ db', t.dbs t.authority.current = some db' ∧ (j, o) ∉ db'.jobs) u := by
    intro u x hx hm hrow hr
    refine .after ⟨.settle u.authority.current j o, ⟨x, hx, rfl, hm, hrow, hr⟩, rfl⟩ (.now ?_)
    simp only [apply, hx]
    exact ⟨_, State.setDb_same _ _ _, fun h => of_decide_eq_true (List.mem_filter.mp h).2 rfl⟩
  by_cases done : (j, o) ∈ s.authority.receipts
  · exact settled s db writer normal row done
  · have garbage := ((Inv.reach reach).writer db writer normal).quota.condemned (j, o) row
    refine .after ⟨.execute s.authority.current j o, ⟨db, writer, rfl, normal, row, done, garbage⟩,
      rfl⟩ ?_
    simp only [apply, writer]
    exact settled _ db (State.setDb_same _ _ _) normal row (List.mem_cons.mpr (.inl rfl))

/-- A reconciling deployment that is `n` generations behind the binary can
migrate `n` times, reconcile, and serve, as the same incarnation. -/
theorem reconciling_can_serve (n : Nat) :
    ∀ (s : State) (db : Db), s.dbs s.authority.current = some db → db.mode = .reconciling →
      db.generation + n = rel.newest →
      CanReach (Step rel)
        (fun t => t.authority.current = s.authority.current ∧
          ∃ db', t.dbs t.authority.current = some db' ∧ db'.mode = .normal) s := by
  induction n with
  | zero =>
    intro s db hdb hm hg
    refine .after ⟨.reconcile s.authority.current, ⟨db, hdb, rfl, hm, hg⟩, rfl⟩ (.now ?_)
    simp only [apply, hdb]
    exact ⟨trivial, _, State.setDb_same _ _ _, rfl⟩
  | succ n ih =>
    intro s db hdb hm hg
    have step : Step rel s (apply s (.migrate s.authority.current)) :=
      ⟨.migrate s.authority.current, ⟨db, hdb, rfl, hm, by omega⟩, rfl⟩
    have shape : apply s (.migrate s.authority.current) =
        s.setDb s.authority.current { db with generation := db.generation + 1 } := by
      simp only [apply, hdb]
    obtain ⟨t, run, same, served⟩ :=
      ih (s.setDb s.authority.current { db with generation := db.generation + 1 })
        { db with generation := db.generation + 1 } (State.setDb_same _ _ _) hm (by
          show db.generation + 1 + n = rel.newest
          omega)
    exact ⟨t, Star.head (shape ▸ step) run, same, served⟩

/-- The deployment the authority admits can always reach ordinary serving, as
the same incarnation. -/
theorem can_serve {s : State} (reach : Star (Step rel) (State.initial rel) s) :
    CanReach (Step rel)
      (fun t => t.authority.current = s.authority.current ∧
        ∃ db, t.dbs t.authority.current = some db ∧ db.mode = .normal) s := by
  obtain ⟨db, hdb⟩ := (Inv.reach reach).current
  cases hm : db.mode with
  | normal => exact .now ⟨rfl, db, hdb, hm⟩
  | reconciling =>
    have := (Inv.reach reach).bounded db hdb
    exact reconciling_can_serve (rel.newest - db.generation) s db hdb hm (by omega)

/-- Any backup within the binary's schema range can be restored at any time,
and the restored deployment can migrate, reconcile, and reach ordinary
serving as the one incarnation the authority admits. -/
theorem restore_not_a_trap {s : State} (reach : Star (Step rel) (State.initial rel) s) {i : Nat}
    {image : Db} (taken : s.snapshots[i]? = some image) (notOlder : rel.oldest ≤ image.generation)
    (notNewer : image.generation ≤ rel.newest) :
    CanReach (Step rel)
      (fun t => t.authority.current = s.authority.minted + 1 ∧
        ∃ db, t.dbs t.authority.current = some db ∧ db.mode = .normal) s := by
  have step : Step rel s (apply s (.restore i)) :=
    ⟨.restore i, ⟨image, taken, notOlder, notNewer⟩, rfl⟩
  have hcur : (apply s (.restore i)).authority.current = s.authority.minted + 1 := by
    simp only [apply, taken]
  obtain ⟨t, run, same, db, hdb, hm⟩ := can_serve (reach.tail step)
  exact ⟨t, Star.head step run, same.trans hcur, db, hdb, hm⟩

/-- A backup outside the binary's schema range is refused before anything is
installed: one newer than the binary, and one older than the binary can
migrate from. The second must first be restored and migrated by an
intermediate release. -/
theorem restore_refuses_unsupported {s : State} {i : Nat} {image : Db}
    (taken : s.snapshots[i]? = some image)
    (outside : image.generation < rel.oldest ∨ rel.newest < image.generation) :
    ¬ Allowed rel s (.restore i) := by
  rintro ⟨found, hfound, lower, upper⟩
  rw [taken] at hfound
  cases hfound
  omega

/-! ## What the rules prevent -/

/-- The boolean form of `check`, for exhibiting runs. -/
def permit (rel : Release) (s : State) (e : Event) : Bool := (check rel s e).isNone

/-- A permitted step is allowed. -/
theorem permit_sound {s : State} {e : Event} (h : permit rel s e = true) : Allowed rel s e :=
  check_sound (Option.isNone_iff_eq_none.mp h)

/-- A restore that fences the old deployment and does nothing else: the
backup is installed under a new incarnation in ordinary serving. -/
def unreconciledApply (s : State) : Event → State
  | .restore i =>
    match s.snapshots[i]? with
    | some image =>
      { s.setDb (s.authority.minted + 1) image with
        authority :=
          { s.authority with current := s.authority.minted + 1, minted := s.authority.minted + 1 } }
    | none => s
  | e => apply s e

/-- The step relation with the fenced, unreconciled restore. -/
abbrev UnreconciledStep (rel : Release) : State → State → Prop :=
  StepOf (Allowed rel) unreconciledApply

/-- Fencing alone is not enough. Object 1 is uploaded and a backup is taken
while it is unreferenced. It is then published and the pointer is moved to
it. The backup is restored without reconciliation: the restored database
still holds object 1 as garbage, plans its deletion, and performs it. The
pointer now names an object that is gone. -/
theorem unreconciled_restore_dangles_pointer :
    ∃ t, Star (UnreconciledStep ⟨0, 0⟩) (State.initial ⟨0, 0⟩) t ∧
      t.authority.head = some 1 ∧ 1 ∉ t.store :=
  ⟨run unreconciledApply (State.initial ⟨0, 0⟩)
      [.openUpload 0 9, .promote 0 9 1, .capture 0, .publish 0 1, .point 0 1, .restore 0,
       .plan 1 5 1, .execute 1 5 1],
    run_star (permit := permit ⟨0, 0⟩) (fun _ _ h => permit_sound h) (by decide), by decide,
    by decide⟩

/-- The reconciliation rule of `Hub.Lifecycle.Restore` re-asserts the guard
of every record the image holds as published. That revives a publication
withdrawn after the backup: object 1 is published, a backup is taken, the
publication is withdrawn, and after restore and reconcile the guard records
it as published again. The rule of this module takes the guards as the
record instead (`reconciled_withdrawn_not_served`). -/
theorem sql_led_reconcile_revives_withdrawn :
    ∃ withdrawn revived : Restore.State,
      Star Restore.Step Restore.State.initial withdrawn ∧ Star Restore.Step withdrawn revived ∧
        1 ∉ withdrawn.authority.published ∧ 1 ∈ revived.authority.published :=
  ⟨run Restore.apply Restore.State.initial
      [.stage 0 1, .publish 0 1, .capture 0, .unpublish 0 1],
    run Restore.apply
      (run Restore.apply Restore.State.initial
        [.stage 0 1, .publish 0 1, .capture 0, .unpublish 0 1])
      [.restore 0, .reconcile 1],
    run_star (permit := Restore.permit) (fun _ _ h => Restore.permit_sound h) (by decide),
    run_star (permit := Restore.permit) (fun _ _ h => Restore.permit_sound h) (by decide),
    by decide, by decide⟩

end Hub.Lifecycle.Reconcile
