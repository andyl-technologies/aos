import Hub.Lifecycle.Schema

/-!
# Schema migration: what holds in every reachable state

`Hub.Lifecycle.Schema` defines the steps. This module proves what they
guarantee, over every interleaving of replicas, migrators, evictions, and
crashes, and shows by concrete runs what goes wrong when a rule is dropped.

`Inv` is the inductive invariant. Its fields are the facts an implementer can
rely on at any moment:

* the session holding the migration lock is alive;
* `requires` never exceeds `generation`, so a database is never excluded from
  the binary that last migrated it;
* a started script has at most its own statements applied, and the migrating
  session has executed no more statements than are applied;
* every registration row names a binary the schema still admits;
* every committed transaction was guarded by a schema row its binary serves;
* each generation was recorded by `finish` once;
* open work was begun within the re-check interval of a successful check.

The liveness theorems say the protocol has no trap. From any state in which a
binary is admitted, the database can be brought to that binary's newest
generation and the replica can serve, wherever a previous migrator crashed.

## Theorems

* `put_ok`, `holder_unique`: the per-replica facts survive replacing one
  replica, and the lock has one holder.
* `apply_start`, `apply_statement`, `apply_finish`, `apply_commit`: what each
  step does once the schema row is known.
* `take_lock`: a live process can always come to hold the migration lock.
* `advance`: a lock holder can run every remaining script, one at a time.
* `evict_all`: every registration row can be evicted.
* `permit_sound`: the boolean form of `check` is sound.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `commits_in_range`: no replica ever commits against a schema row its binary
  does not serve.
* `registered_never_excluded`: no migration excludes a registered replica.
* `finish_applies_whole_script`: when a script is recorded, exactly its
  statements have been applied, however many crashes interrupted it.
* `scripts_recorded_once`: no generation is recorded twice, so replicas that
  start together migrate once.
* `work_is_fresh`: every open unit of work began within the re-check interval
  of a successful schema check.
* `row_monotone`, `row_monotone_run`: lineage never changes, and generation
  and `requires` never decrease.
* `adjacent_start_unblocked`: when every registered replica runs the current
  generation, the next script is not blocked by any of them.
* `drain`: a started script can always be finished by a binary that knows it.
* `upgrade_within_window`: a binary admitted to a database can bring it to its
  newest generation and serve, without evicting anyone, when no pending script
  excludes a registered replica.
* `upgrade_reachable`: the same with no condition on registrations, by
  evicting them first. Admission never strands a database.
* `initialize_reachable`: an empty database can always be initialized and
  served, wherever an earlier initialization crashed.
* `excluded_replica_still_serving`: after an eviction and a contracting
  script, a replica that checks only at startup is still serving a schema its
  binary does not understand.
* `unguarded_commit_out_of_range`: without the schema guard on commit, that
  replica commits against the excluding schema.
* `unsafe_replay_applies_twice`: with statements that are not replay-safe, a
  crash makes the resumed script apply a statement twice.
-/

namespace Hub.Lifecycle.Schema

/-! ## The invariant -/

/-- What holds of one replica, given the lock and the schema row. -/
structure ReplicaOk (tm : Timing) (lock : Option Nat) (row : Option Row) (j : Nat) (x : Replica) :
    Prop where
  /-- The session holding the migration lock is a live process. -/
  alive : lock = some j → x.phase ≠ .down
  /-- The migrating session has executed no more statements of the started
  script than the database has applied. -/
  cursor : ∀ w, lock = some j → row = some w → w.migrating = true → x.cursor ≤ w.progress
  /-- Open work belongs to a serving replica and began within the re-check
  interval of its last successful check. -/
  work : ∀ t, x.work = some t → x.phase = .serving ∧ t < x.checkedAt + tm.interval

/-- The inductive invariant of the migration protocol. -/
structure Inv (cat : Catalogue) (tm : Timing) (s : State) : Prop where
  /-- The per-replica facts hold of every replica. -/
  replicas : ∀ j, ReplicaOk tm s.lock s.row j (s.replicas j)
  /-- `requires` never exceeds `generation`, and a row that is not migrating
  has an empty statement ledger. -/
  shape : ∀ w, s.row = some w → w.requires ≤ w.generation ∧ (w.migrating = false → w.progress = 0)
  /-- A started script has at most its own statements applied. -/
  bounded : ∀ w, s.row = some w → w.migrating = true → w.progress ≤ cat.length (w.generation + 1)
  /-- Every registration row names a binary generation the schema admits. -/
  registered : ∀ e ∈ s.registry, ∃ w, s.row = some w ∧ w.requires ≤ e.2 ∧ e.2 ≤ w.generation
  /-- Every commit was guarded by a schema row its binary serves. -/
  commits : ∀ c ∈ s.commits,
    c.lineage = c.binary.lineage ∧ c.binary.newest ≤ c.generation ∧ c.requires ≤ c.binary.newest
  /-- The recorded generations are strictly decreasing from the newest, and
  none is above the schema row's generation. -/
  finished : s.finished.Pairwise (· > ·) ∧ ∀ t ∈ s.finished, ∃ w, s.row = some w ∧ t ≤ w.generation

/-- Replacing one replica keeps the per-replica facts when they hold of the
replacement and still hold of the others. -/
theorem put_ok {tm : Timing} {lock : Option Nat} {row : Option Row} {s : State} {r : Nat}
    {x : Replica} (others : ∀ j, j ≠ r → ReplicaOk tm lock row j (s.replicas j))
    (self : ReplicaOk tm lock row r x) : ∀ j, ReplicaOk tm lock row j ((s.put r x).replicas j) := by
  intro j
  by_cases h : j = r
  · subst h; rw [State.put_same]; exact self
  · rw [State.put_other _ _ h]; exact others j h

/-- Two sessions named as the lock holder are the same session. -/
theorem holder_unique {s : State} {r j : Nat} (hr : s.lock = some r) (hj : s.lock = some j) :
    j = r :=
  Option.some.inj (hj.symm.trans hr)

/-- What `start` does once the schema row is known. -/
theorem apply_start {cat : Catalogue} {s : State} {r : Nat} {w : Row} (hw : s.row = some w) :
    apply cat s (.start r) =
      { s.put r { s.replicas r with cursor := 0 } with
        row := some
          { w with
            migrating := true, progress := 0,
            requires := max w.requires (cat.needs (w.generation + 1)) } } := by
  simp only [apply, hw]

/-- What `statement` does once the schema row is known. -/
theorem apply_statement {cat : Catalogue} {s : State} {r : Nat} {w : Row} (hw : s.row = some w) :
    apply cat s (.statement r) =
      { s.put r { s.replicas r with cursor := (s.replicas r).cursor + 1 } with
        row := some { w with progress := max w.progress ((s.replicas r).cursor + 1) } } := by
  simp only [apply, hw]

/-- What `finish` does once the schema row is known. -/
theorem apply_finish {cat : Catalogue} {s : State} {r : Nat} {w : Row} (hw : s.row = some w) :
    apply cat s (.finish r) =
      { s with
        row := some { w with generation := w.generation + 1, migrating := false, progress := 0 }
        finished := (w.generation + 1) :: s.finished } := by
  simp only [apply, hw]

/-- What `commit` does once the schema row is known. -/
theorem apply_commit {cat : Catalogue} {s : State} {r : Nat} {w : Row} (hw : s.row = some w) :
    apply cat s (.commit r) =
      { s.put r { s.replicas r with work := none } with
        commits := ⟨(s.replicas r).binary, w.lineage, w.generation, w.requires⟩ :: s.commits } := by
  simp only [apply, hw]

/-- The invariant holds of an empty database with no process. -/
theorem Inv.initial (cat : Catalogue) (tm : Timing) : Inv cat tm State.initial where
  replicas := fun _ => ⟨(fun h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
  shape := fun _ h => nomatch h
  bounded := fun _ h => nomatch h
  registered := fun _ h => nomatch h
  commits := fun _ h => nomatch h
  finished := ⟨List.Pairwise.nil, fun _ h => nomatch h⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {cat : Catalogue} {tm : Timing} {s t : State} (inv : Inv cat tm s)
    (step : Step cat tm s t) : Inv cat tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | boot r b =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨fun _ => by simp, fun _ hl _ _ => absurd allowed ((inv.replicas r).alive hl),
            fun _ h => by simp at h⟩ }
  | acquire r =>
    exact
      { inv with
        replicas := put_ok
          (fun j hne =>
            ⟨fun h => absurd (Option.some.inj h).symm hne,
              fun _ h => absurd (Option.some.inj h).symm hne, (inv.replicas j).work⟩)
          ⟨fun _ => allowed.1, fun _ _ _ _ => Nat.zero_le _, (inv.replicas r).work⟩ }
  | release r =>
    exact
      { inv with
        replicas := fun j => ⟨(fun h => nomatch h), (fun _ h => nomatch h), (inv.replicas j).work⟩ }
  | create r =>
    exact
      { inv with
        replicas := fun j =>
          ⟨(inv.replicas j).alive, (fun _ _ hw hm => by cases hw; cases hm), (inv.replicas j).work⟩
        shape := fun _ hw => by cases hw; exact ⟨Nat.le_refl _, fun _ => rfl⟩
        bounded := fun _ hw hm => by cases hw; cases hm
        registered := fun e he => by
          obtain ⟨w, hw, _⟩ := inv.registered e he
          rw [allowed.2] at hw; cases hw
        finished := ⟨inv.finished.1, fun t ht => by
          obtain ⟨w, hw, _⟩ := inv.finished.2 t ht
          rw [allowed.2] at hw; cases hw⟩ }
  | start r =>
    obtain ⟨hl, w, hw, _, _, _, _, _, htwo, hreg⟩ := allowed
    rw [apply_start hw]
    exact
      { inv with
        replicas := put_ok
          (fun j hne =>
            ⟨(inv.replicas j).alive, fun _ hj _ _ => absurd (holder_unique hl hj) hne,
              (inv.replicas j).work⟩)
          ⟨(inv.replicas r).alive, fun _ _ h1 _ => by cases h1; exact Nat.le_refl 0,
            (inv.replicas r).work⟩
        shape := fun _ h1 => by
          cases h1
          exact ⟨Nat.max_le.mpr ⟨(inv.shape w hw).1, htwo⟩, fun h => nomatch h⟩
        bounded := fun _ h1 _ => by cases h1; exact Nat.zero_le _
        registered := fun e he => by
          obtain ⟨w0, h0, a, b⟩ := inv.registered e he
          cases hw.symm.trans h0
          exact ⟨_, rfl, Nat.max_le.mpr ⟨a, hreg e he⟩, b⟩
        finished := ⟨inv.finished.1, fun t ht => by
          obtain ⟨w0, h0, a⟩ := inv.finished.2 t ht
          cases hw.symm.trans h0
          exact ⟨_, rfl, a⟩⟩ }
  | statement r =>
    obtain ⟨hl, w, hw, _, hmig, _, hcur⟩ := allowed
    rw [apply_statement hw]
    exact
      { inv with
        replicas := put_ok
          (fun j hne =>
            ⟨(inv.replicas j).alive, fun _ hj _ _ => absurd (holder_unique hl hj) hne,
              (inv.replicas j).work⟩)
          ⟨(inv.replicas r).alive, fun _ _ h1 _ => by cases h1; exact Nat.le_max_right _ _,
            (inv.replicas r).work⟩
        shape := fun _ h1 => by
          cases h1
          exact ⟨(inv.shape w hw).1, fun h => Bool.noConfusion (hmig.symm.trans h)⟩
        bounded := fun _ h1 _ => by
          cases h1
          exact Nat.max_le.mpr ⟨inv.bounded w hw hmig, hcur⟩
        registered := fun e he => by
          obtain ⟨w0, h0, a, b⟩ := inv.registered e he
          cases hw.symm.trans h0
          exact ⟨_, rfl, a, b⟩
        finished := ⟨inv.finished.1, fun t ht => by
          obtain ⟨w0, h0, a⟩ := inv.finished.2 t ht
          cases hw.symm.trans h0
          exact ⟨_, rfl, a⟩⟩ }
  | finish r =>
    obtain ⟨_, w, hw, _, _, _, _⟩ := allowed
    rw [apply_finish hw]
    exact
      { inv with
        replicas := fun j =>
          ⟨(inv.replicas j).alive, (fun _ _ h1 hm => by cases h1; cases hm), (inv.replicas j).work⟩
        shape := fun _ h1 => by
          cases h1
          exact ⟨Nat.le_succ_of_le (inv.shape w hw).1, fun _ => rfl⟩
        bounded := fun _ h1 hm => by cases h1; cases hm
        registered := fun e he => by
          obtain ⟨w0, h0, a, b⟩ := inv.registered e he
          cases hw.symm.trans h0
          exact ⟨_, rfl, a, Nat.le_succ_of_le b⟩
        finished := by
          refine ⟨List.pairwise_cons.mpr ⟨fun t ht => ?_, inv.finished.1⟩, fun t ht => ?_⟩
          · obtain ⟨w0, h0, a⟩ := inv.finished.2 t ht
            cases hw.symm.trans h0
            exact Nat.lt_succ_of_le a
          · rcases List.mem_cons.mp ht with rfl | ht
            · exact ⟨_, rfl, Nat.le_refl _⟩
            · obtain ⟨w0, h0, a⟩ := inv.finished.2 t ht
              cases hw.symm.trans h0
              exact ⟨_, rfl, Nat.le_succ_of_le a⟩ }
  | register r now =>
    obtain ⟨_, w, hw, _, hnew, hreq⟩ := allowed
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨fun _ => by simp, (inv.replicas r).cursor, fun t ht =>
            ⟨rfl, Nat.lt_of_lt_of_le ((inv.replicas r).work t ht).2
              (Nat.add_le_add_right (Nat.le_max_left _ _) _)⟩⟩
        registered := fun e he => by
          rcases List.mem_cons.mp he with rfl | he
          · exact ⟨w, hw, hreq, hnew⟩
          · exact inv.registered e (List.mem_filter.mp he).1 }
  | recheck r now =>
    simp only [apply]
    split
    · exact
        { inv with
          replicas := put_ok (fun j _ => inv.replicas j)
            ⟨(inv.replicas r).alive, (inv.replicas r).cursor, fun t ht =>
              ⟨((inv.replicas r).work t ht).1,
                Nat.lt_of_lt_of_le ((inv.replicas r).work t ht).2
                  (Nat.add_le_add_right (Nat.le_max_left _ _) _)⟩⟩ }
    · exact
        { inv with
          replicas := put_ok (fun j _ => inv.replicas j)
            ⟨fun _ => by simp, (inv.replicas r).cursor, fun _ h => by simp at h⟩ }
  | «begin» r now =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(inv.replicas r).alive, (inv.replicas r).cursor, fun _ ht => by
            cases ht; exact ⟨allowed.1, allowed.2.2⟩⟩ }
  | commit r =>
    obtain ⟨_, w, hw, hlin, hnew, hreq⟩ := allowed
    rw [apply_commit hw]
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(inv.replicas r).alive, (inv.replicas r).cursor, fun _ h => by simp at h⟩
        commits := fun c hc => by
          rcases List.mem_cons.mp hc with rfl | hc
          · exact ⟨hlin, hnew, hreq⟩
          · exact inv.commits c hc }
  | abort r =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(inv.replicas r).alive, (inv.replicas r).cursor, fun _ h => by simp at h⟩ }
  | evict j =>
    exact { inv with registered := fun e he => inv.registered e (List.mem_filter.mp he).1 }
  | crash r =>
    have lock' : (apply cat s (.crash r)).lock = if s.lock = some r then none else s.lock := rfl
    exact
      { inv with
        replicas := put_ok
          (fun j _ =>
            ⟨(fun h => by
                rw [lock'] at h
                split at h
                · cases h
                · exact (inv.replicas j).alive h),
              (fun w h => by
                rw [lock'] at h
                split at h
                · cases h
                · exact (inv.replicas j).cursor w h),
              (inv.replicas j).work⟩)
          ⟨(fun h => by
              rw [lock'] at h
              split at h
              · cases h
              · rename_i hn; exact absurd h hn),
            (fun _ h => by
              rw [lock'] at h
              split at h
              · cases h
              · rename_i hn; exact absurd h hn),
            (fun _ h => by simp at h)⟩ }

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {cat : Catalogue} {tm : Timing} {s : State}
    (reach : Star (Step cat tm) State.initial s) : Inv cat tm s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.initial cat tm)

/-! ## Safety -/

/-- No replica ever commits against a schema row its binary does not serve:
every commit saw its own lineage, a generation at least as new as its code
expects, and a schema that had not been migrated past it. -/
theorem commits_in_range {cat : Catalogue} {tm : Timing} {s : State}
    (reach : Star (Step cat tm) State.initial s) {c : Commit} (mem : c ∈ s.commits) :
    Servable c.binary ⟨c.lineage, c.generation, c.requires, false, 0⟩ :=
  (Inv.reach reach).commits c mem

/-- No migration excludes a registered replica: every registration row names
a binary generation between the schema's `requires` and its generation. -/
theorem registered_never_excluded {cat : Catalogue} {tm : Timing} {s : State}
    (reach : Star (Step cat tm) State.initial s) {r newest : Nat}
    (mem : (r, newest) ∈ s.registry) :
    ∃ w, s.row = some w ∧ w.requires ≤ newest ∧ newest ≤ w.generation :=
  (Inv.reach reach).registered _ mem

/-- When a script may be recorded, the database has applied exactly its
statements, however many migrators crashed and resumed on the way. -/
theorem finish_applies_whole_script {cat : Catalogue} {tm : Timing} {s : State}
    (reach : Star (Step cat tm) State.initial s) {r : Nat}
    (allowed : Allowed cat tm s (.finish r)) :
    ∃ w, s.row = some w ∧ w.progress = cat.length (w.generation + 1) := by
  have inv := Inv.reach reach
  obtain ⟨hl, w, hw, _, hmig, _, hcur⟩ := allowed
  have low := (inv.replicas r).cursor w hl hw hmig
  have high := inv.bounded w hw hmig
  exact ⟨w, hw, by omega⟩

/-- No generation is recorded twice. Two replicas that start together and both
try to migrate record each script once between them. -/
theorem scripts_recorded_once {cat : Catalogue} {tm : Timing} {s : State}
    (reach : Star (Step cat tm) State.initial s) : s.finished.Nodup :=
  (Inv.reach reach).finished.1.imp fun h => Nat.ne_of_gt h

/-- Every open unit of work belongs to a serving replica and began within the
re-check interval of that replica's last successful schema check. -/
theorem work_is_fresh {cat : Catalogue} {tm : Timing} {s : State}
    (reach : Star (Step cat tm) State.initial s) {r : Nat} {began : Time}
    (open_ : (s.replicas r).work = some began) :
    (s.replicas r).phase = .serving ∧ began < (s.replicas r).checkedAt + tm.interval :=
  ((Inv.reach reach).replicas r).work began open_

/-- A step never changes the lineage and never lowers the generation or
`requires`. -/
theorem row_monotone {cat : Catalogue} {tm : Timing} {s t : State} (step : Step cat tm s t)
    {w : Row} (hw : s.row = some w) :
    ∃ w', t.row = some w' ∧ w'.lineage = w.lineage ∧ w.generation ≤ w'.generation ∧
      w.requires ≤ w'.requires := by
  obtain ⟨e, allowed, rfl⟩ := step
  have same : ∃ w', s.row = some w' ∧ w'.lineage = w.lineage ∧ w.generation ≤ w'.generation ∧
      w.requires ≤ w'.requires := ⟨w, hw, rfl, Nat.le_refl _, Nat.le_refl _⟩
  cases e with
  | create r => rw [allowed.2] at hw; cases hw
  | start r => rw [apply_start hw]; exact ⟨_, rfl, rfl, Nat.le_refl _, Nat.le_max_left _ _⟩
  | statement r => rw [apply_statement hw]; exact ⟨_, rfl, rfl, Nat.le_refl _, Nat.le_refl _⟩
  | finish r => rw [apply_finish hw]; exact ⟨_, rfl, rfl, Nat.le_succ _, Nat.le_refl _⟩
  | commit r => rw [apply_commit hw]; exact same
  | recheck r now => simp only [apply]; split <;> exact same
  | _ => exact same

/-- Along any run the lineage is fixed and the generation and `requires` only
grow: forward migration is monotone. -/
theorem row_monotone_run {cat : Catalogue} {tm : Timing} {s t : State}
    (run : Star (Step cat tm) s t) {w : Row} (hw : s.row = some w) :
    ∃ w', t.row = some w' ∧ w'.lineage = w.lineage ∧ w.generation ≤ w'.generation ∧
      w.requires ≤ w'.requires := by
  induction run with
  | refl => exact ⟨w, hw, rfl, Nat.le_refl _, Nat.le_refl _⟩
  | tail _ step ih =>
    obtain ⟨w1, h1, l1, g1, q1⟩ := ih
    obtain ⟨w2, h2, l2, g2, q2⟩ := row_monotone step h1
    exact ⟨w2, h2, l2.trans l1, Nat.le_trans g1 g2, Nat.le_trans q1 q2⟩

/-- When every registered replica runs the schema's current generation, the
next script of a valid catalogue is not blocked by any registration:
replicas of release N never hold up the migration that release N+1 brings. -/
theorem adjacent_start_unblocked {cat : Catalogue} (valid : cat.Valid) {s : State} {w : Row}
    (current : ∀ e ∈ s.registry, w.generation ≤ e.2) :
    ∀ e ∈ s.registry, cat.needs (w.generation + 1) ≤ e.2 :=
  fun e he => Nat.le_trans (valid.tolerant w.generation) (current e he)

/-! ## Nothing is stranded -/

/-- A live process can always come to hold the migration lock: the holder, if
any, releases it or dies. The run changes neither the schema row nor any
registration. -/
theorem take_lock (cat : Catalogue) (tm : Timing) (s : State) (r : Nat)
    (alive : (s.replicas r).phase ≠ .down) :
    ∃ t, Star (Step cat tm) s t ∧ t.lock = some r ∧ t.row = s.row ∧ t.registry = s.registry ∧
      (t.replicas r).binary = (s.replicas r).binary ∧
      (t.replicas r).phase = (s.replicas r).phase ∧ (t.replicas r).cursor = 0 := by
  cases hl : s.lock with
  | none =>
    refine ⟨apply cat s (.acquire r), Star.single ⟨.acquire r, ⟨alive, hl⟩, rfl⟩, rfl, rfl, rfl,
      ?_, ?_, ?_⟩ <;> simp [apply]
  | some j =>
    refine ⟨apply cat (apply cat s (.release j)) (.acquire r),
      Star.head ⟨.release j, hl, rfl⟩ (Star.single ⟨.acquire r, ⟨alive, rfl⟩, rfl⟩), rfl, rfl, rfl,
      ?_, ?_, ?_⟩ <;> simp [apply]

/-- A started script can always be finished by a lock holder whose binary
knows it: the remaining statements are applied and the generation recorded.
This holds from every crash point, because the session's count of executed
statements is all a crash loses. -/
theorem drain (cat : Catalogue) (tm : Timing) (r : Nat) (b : Binary) :
    ∀ (n : Nat) (s : State) (w : Row), (s.replicas r).binary = b → s.lock = some r →
      s.row = some w → w.lineage = b.lineage → w.migrating = true → w.generation < b.newest →
      (s.replicas r).cursor + n = cat.length (w.generation + 1) →
      ∃ t, Star (Step cat tm) s t ∧ (t.replicas r).binary = b ∧ t.lock = some r ∧
        t.registry = s.registry ∧ (t.replicas r).phase = (s.replicas r).phase ∧
        t.row =
          some { w with generation := w.generation + 1, migrating := false, progress := 0 } := by
  intro n
  induction n with
  | zero =>
    intro s w hb hl hw hlin hmig hknow hcur
    have allowed : Allowed cat tm s (.finish r) :=
      ⟨hl, w, hw, by rw [hb]; exact hlin, hmig, by rw [hb]; exact hknow, by omega⟩
    refine ⟨apply cat s (.finish r), Star.single ⟨_, allowed, rfl⟩, ?_⟩
    rw [apply_finish hw]
    exact ⟨hb, hl, rfl, rfl, rfl⟩
  | succ n ih =>
    intro s w hb hl hw hlin hmig hknow hcur
    have allowed : Allowed cat tm s (.statement r) :=
      ⟨hl, w, hw, by rw [hb]; exact hlin, hmig, by rw [hb]; exact hknow, by omega⟩
    have hrep : (apply cat s (.statement r)).replicas r =
        { s.replicas r with cursor := (s.replicas r).cursor + 1 } := by
      rw [apply_statement hw]; exact State.put_same _ _ _
    have hrow : (apply cat s (.statement r)).row =
        some { w with progress := max w.progress ((s.replicas r).cursor + 1) } := by
      rw [apply_statement hw]
    have hlock : (apply cat s (.statement r)).lock = some r := by
      rw [apply_statement hw]; exact hl
    have hreg : (apply cat s (.statement r)).registry = s.registry := by
      rw [apply_statement hw]; rfl
    obtain ⟨t, run, tb, tl, treg, tph, trow⟩ :=
      ih (apply cat s (.statement r)) _ (by rw [hrep]; exact hb) hlock hrow hlin hmig hknow
        (by rw [hrep]; show (s.replicas r).cursor + 1 + n = cat.length (w.generation + 1); omega)
    exact ⟨t, Star.head ⟨_, allowed, rfl⟩ run, tb, tl, treg.trans hreg, by rw [tph, hrep], trow⟩

/-- A lock holder whose binary is admitted can run every remaining script of
a valid catalogue, one at a time, when no script it must run excludes a
registered replica. -/
theorem advance (cat : Catalogue) (valid : cat.Valid) (tm : Timing) (r : Nat) (b : Binary) :
    ∀ (k : Nat) (s : State) (w : Row), (s.replicas r).binary = b → s.lock = some r →
      s.row = some w → w.lineage = b.lineage → w.migrating = false → b.oldest ≤ w.generation →
      w.generation + k = b.newest → w.requires ≤ b.newest →
      (∀ e ∈ s.registry, ∀ g, g < b.newest → cat.needs (g + 1) ≤ e.2) →
      ∃ t, Star (Step cat tm) s t ∧ (t.replicas r).binary = b ∧ t.registry = s.registry ∧
        (t.replicas r).phase = (s.replicas r).phase ∧
        ∃ w', t.row = some w' ∧ w'.lineage = b.lineage ∧ w'.generation = b.newest ∧
          w'.requires ≤ b.newest := by
  intro k
  induction k with
  | zero =>
    intro s w hb _ hw hlin _ _ hgen hreq _
    exact ⟨s, .refl s, hb, rfl, rfl, w, hw, hlin, by omega, hreq⟩
  | succ k ih =>
    intro s w hb hl hw hlin hmig hold hgen hreq hwin
    have allowed : Allowed cat tm s (.start r) :=
      ⟨hl, w, hw, by rw [hb]; exact hlin, hmig, by rw [hb]; exact hold, by rw [hb]; omega,
        by rw [hb]; exact hreq, valid.tolerant _, fun e he => hwin e he _ (by omega)⟩
    have hrep : (apply cat s (.start r)).replicas r = { s.replicas r with cursor := 0 } := by
      rw [apply_start hw]; exact State.put_same _ _ _
    have hrow : (apply cat s (.start r)).row =
        some
          { w with
            migrating := true, progress := 0,
            requires := max w.requires (cat.needs (w.generation + 1)) } := by
      rw [apply_start hw]
    have hlock : (apply cat s (.start r)).lock = some r := by rw [apply_start hw]; exact hl
    have hreg : (apply cat s (.start r)).registry = s.registry := by rw [apply_start hw]; rfl
    obtain ⟨t1, run1, b1, l1, reg1, ph1, row1⟩ :=
      drain cat tm r b (cat.length (w.generation + 1)) (apply cat s (.start r)) _
        (by rw [hrep]; exact hb) hlock hrow hlin rfl (show w.generation < b.newest by omega)
        (by rw [hrep]; exact Nat.zero_add _)
    obtain ⟨t2, run2, b2, reg2, ph2, w2, row2, lin2, gen2, req2⟩ :=
      ih t1 _ b1 l1 row1 hlin rfl (Nat.le_succ_of_le hold)
        (show w.generation + 1 + k = b.newest by omega)
        (Nat.max_le.mpr ⟨hreq, Nat.le_trans (valid.tolerant _) (by omega)⟩)
        (by rw [reg1, hreg]; exact hwin)
    exact ⟨t2, Star.head ⟨_, allowed, rfl⟩ (run1.trans run2), b2, by rw [reg2, reg1, hreg],
      by rw [ph2, ph1, hrep], w2, row2, lin2, gen2, req2⟩

/-- A binary admitted to a database can bring it to the binary's newest
generation and serve, from any state: a lock held by another session, a
script half applied by a migrator that crashed. No registration is evicted,
provided no script the binary must run excludes a registered replica; every
other replica's registration row is still present at the end. -/
theorem upgrade_within_window (cat : Catalogue) (valid : cat.Valid) (tm : Timing) {s : State}
    {r : Nat} {w : Row} (alive : (s.replicas r).phase ≠ .down) (hw : s.row = some w)
    (adopt : Adoptable (s.replicas r).binary w)
    (window : ∀ e ∈ s.registry, ∀ g, g < (s.replicas r).binary.newest → cat.needs (g + 1) ≤ e.2) :
    CanReach (Step cat tm)
      (fun t => (t.replicas r).phase = .serving ∧ (∀ e ∈ s.registry, e.1 ≠ r → e ∈ t.registry) ∧
        ∃ w', t.row = some w' ∧ (s.replicas r).binary.newest ≤ w'.generation) s := by
  generalize hb : (s.replicas r).binary = b at adopt window ⊢
  obtain ⟨hlin, hold, hreq⟩ := adopt
  have mid : ∃ t, Star (Step cat tm) s t ∧ (t.replicas r).binary = b ∧ t.registry = s.registry ∧
      (t.replicas r).phase = (s.replicas r).phase ∧
      ∃ w', t.row = some w' ∧ w'.lineage = b.lineage ∧ b.newest ≤ w'.generation ∧
        w'.requires ≤ b.newest := by
    by_cases hge : b.newest ≤ w.generation
    · exact ⟨s, .refl s, hb, rfl, rfl, w, hw, hlin, hge, hreq⟩
    · obtain ⟨t0, run0, l0, row0, reg0, b0, ph0, c0⟩ := take_lock cat tm s r alive
      rw [hb] at b0
      have hw0 : t0.row = some w := row0.trans hw
      cases hmig : w.migrating with
      | false =>
        obtain ⟨t2, run2, b2, reg2, ph2, w2, row2, lin2, gen2, req2⟩ :=
          advance cat valid tm r b (b.newest - w.generation) t0 w b0 l0 hw0 hlin hmig hold
            (by omega) hreq (by rw [reg0]; exact window)
        exact ⟨t2, run0.trans run2, b2, reg2.trans reg0, ph2.trans ph0, w2, row2, lin2, by omega,
          req2⟩
      | true =>
        obtain ⟨t1, run1, b1, l1, reg1, ph1, row1⟩ :=
          drain cat tm r b (cat.length (w.generation + 1)) t0 w b0 l0 hw0 hlin hmig (by omega)
            (by rw [c0]; exact Nat.zero_add _)
        obtain ⟨t2, run2, b2, reg2, ph2, w2, row2, lin2, gen2, req2⟩ :=
          advance cat valid tm r b (b.newest - (w.generation + 1)) t1 _ b1 l1 row1 hlin rfl
            (Nat.le_succ_of_le hold)
            (show w.generation + 1 + (b.newest - (w.generation + 1)) = b.newest by omega) hreq
            (by rw [reg1, reg0]; exact window)
        exact ⟨t2, run0.trans (run1.trans run2), b2, by rw [reg2, reg1, reg0],
          by rw [ph2, ph1, ph0], w2, row2, lin2, by omega, req2⟩
  obtain ⟨t, run, tb, treg, tph, w', hw', lin', gen', req'⟩ := mid
  have allowed : Allowed cat tm t (.register r 0) :=
    ⟨by rw [tph]; exact alive, w', hw', by rw [tb]; exact ⟨lin', gen', req'⟩⟩
  refine ⟨apply cat t (.register r 0), run.tail ⟨_, allowed, rfl⟩, ?_, ?_, ?_⟩
  · simp [apply]
  · intro e he hne
    show e ∈ (r, (t.replicas r).binary.newest) :: t.registry.filter (·.1 ≠ r)
    rw [treg]
    exact List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨he, decide_eq_true hne⟩)
  · exact ⟨w', hw', gen'⟩

/-- Every registration row can be evicted, leaving the schema row and every
process as they were. -/
theorem evict_all (cat : Catalogue) (tm : Timing) :
    ∀ (n : Nat) (s : State), s.registry.length ≤ n →
      ∃ t, Star (Step cat tm) s t ∧ t.registry = [] ∧ t.row = s.row ∧ t.replicas = s.replicas := by
  intro n
  induction n with
  | zero =>
    intro s h
    exact ⟨s, .refl s, List.eq_nil_of_length_eq_zero (Nat.le_zero.mp h), rfl, rfl⟩
  | succ n ih =>
    intro s h
    cases hreg : s.registry with
    | nil => exact ⟨s, .refl s, hreg, rfl, rfl⟩
    | cons e rest =>
      have short : (apply cat s (.evict e.1)).registry.length ≤ n := by
        show (s.registry.filter (·.1 ≠ e.1)).length ≤ n
        rw [hreg, List.filter_cons_of_neg (by simp)]
        have := List.length_filter_le (fun x : Nat × Nat => decide (x.1 ≠ e.1)) rest
        rw [hreg] at h
        simp only [List.length_cons] at h
        omega
      obtain ⟨t, run, a, b, c⟩ := ih _ short
      exact ⟨t, Star.head ⟨.evict e.1, trivial, rfl⟩ run, a, b, c⟩

/-- Admission never strands a database. Whenever a live process runs a binary
the database admits (same lineage, not older than the binary can migrate
from, not migrated past it), some run brings the database to the binary's
newest generation with that replica serving. -/
theorem upgrade_reachable (cat : Catalogue) (valid : cat.Valid) (tm : Timing) {s : State} {r : Nat}
    {w : Row} (alive : (s.replicas r).phase ≠ .down) (hw : s.row = some w)
    (adopt : Adoptable (s.replicas r).binary w) :
    CanReach (Step cat tm)
      (fun t => (t.replicas r).phase = .serving ∧
        ∃ w', t.row = some w' ∧ (s.replicas r).binary.newest ≤ w'.generation) s := by
  obtain ⟨t, run, treg, trow, trep⟩ := evict_all cat tm _ s (Nat.le_refl _)
  obtain ⟨u, run2, hph, _, hrow⟩ :=
    upgrade_within_window cat valid tm (s := t) (r := r) (w := w) (by rw [trep]; exact alive)
      (trow.trans hw) (by rw [trep]; exact adopt) (by rw [treg]; intro e he; cases he)
  exact ⟨u, run.trans run2, hph, by rw [trep] at hrow; exact hrow⟩

/-- An empty database can always be initialized and served by a live process,
whoever holds the migration lock. Because initialization is `create` followed
by ordinary migration, the same holds after an initialization that crashed
part way, by `upgrade_reachable`. -/
theorem initialize_reachable (cat : Catalogue) (valid : cat.Valid) (tm : Timing) {s : State}
    {r : Nat} (alive : (s.replicas r).phase ≠ .down) (empty : s.row = none)
    (ordered : (s.replicas r).binary.oldest ≤ (s.replicas r).binary.newest) :
    CanReach (Step cat tm)
      (fun t => (t.replicas r).phase = .serving ∧
        ∃ w', t.row = some w' ∧ (s.replicas r).binary.newest ≤ w'.generation) s := by
  obtain ⟨t0, run0, l0, row0, _, b0, ph0, _⟩ := take_lock cat tm s r alive
  obtain ⟨u, run, hph, w', hw', hge⟩ :=
    upgrade_reachable cat valid tm (s := apply cat t0 (.create r)) (r := r) (w := _)
      (by show (t0.replicas r).phase ≠ .down; rw [ph0]; exact alive) rfl
      ⟨rfl, Nat.le_refl _, by
        show (t0.replicas r).binary.oldest ≤ (t0.replicas r).binary.newest
        rw [b0]; exact ordered⟩
  exact ⟨u, run0.trans (Star.head ⟨.create r, ⟨l0, row0.trans empty⟩, rfl⟩ run), hph, w', hw',
    by rw [← b0]; exact hge⟩

/-! ## Why each rule is there -/

/-- The boolean form of `check`, for exhibiting runs. -/
def permit (cat : Catalogue) (tm : Timing) (s : State) (e : Event) : Bool :=
  (check cat tm s e).isNone

/-- A permitted step is allowed. -/
theorem permit_sound {cat : Catalogue} {tm : Timing} {s : State} {e : Event}
    (h : permit cat tm s e = true) : Allowed cat tm s e :=
  check_sound (Option.isNone_iff_eq_none.mp h)

/-- Three scripts with no statements; the third excludes binaries below
generation two. -/
def contracting : Catalogue :=
  { needs := fun g => if g = 3 then 2 else 0, length := fun _ => 0 }

/-- A replica of generation one registers and opens work. Its registration is
evicted while it is still running, and a newer binary migrates to generation
three, whose script excludes it. -/
def exclusionRun : List Event :=
  [.boot 1 ⟨7, 0, 1⟩, .acquire 1, .create 1, .start 1, .finish 1, .release 1, .register 1 0,
   .begin 1 0, .evict 1, .boot 2 ⟨7, 0, 3⟩, .acquire 2, .start 2, .finish 2, .start 2, .finish 2]

/-- A replica that checks the schema only at startup is not safe. After its
registration is evicted and a contracting script runs, it is still serving,
with work open, against a schema its binary does not understand. Only the
periodic re-check and the commit guard stop it. -/
theorem excluded_replica_still_serving :
    ∃ t, Star (Step contracting Timing.standard) State.initial t ∧
      (t.replicas 1).phase = .serving ∧ (t.replicas 1).work.isSome = true ∧
      t.row = some ⟨7, 3, 2, false, 0⟩ ∧ ¬ Servable (t.replicas 1).binary ⟨7, 3, 2, false, 0⟩ :=
  ⟨run (apply contracting) State.initial exclusionRun,
    run_star (fun _ _ => permit_sound) (by decide), by decide, by decide, by decide, by decide⟩

/-- The check with the schema guard on commit removed: a replica with open
work commits whatever the schema row says. -/
def unguardedCheck (cat : Catalogue) (tm : Timing) (s : State) : Event → Option Refusal
  | .commit r => firstFailure [((s.replicas r).work.isSome, .noWork)]
  | e => check cat tm s e

/-- Without the schema guard on commit, the excluded replica commits against
the schema that excludes it. -/
theorem unguarded_commit_out_of_range :
    ∃ t, Star (StepOf (fun s e => unguardedCheck contracting Timing.standard s e = none)
        (apply contracting)) State.initial t ∧
      ∃ c ∈ t.commits, ¬ Servable c.binary ⟨c.lineage, c.generation, c.requires, false, 0⟩ :=
  ⟨run (apply contracting) State.initial (exclusionRun ++ [.commit 1]),
    run_star (permit := fun s e => (unguardedCheck contracting Timing.standard s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide⟩

/-- The protocol with statements that are not replay-safe: applying a
statement again changes the schema again. -/
def unsafeApply (cat : Catalogue) (s : State) : Event → State
  | .statement r =>
    match s.row with
    | some w =>
      { s.put r { s.replicas r with cursor := (s.replicas r).cursor + 1 } with
        row := some { w with progress := w.progress + 1 } }
    | none => s
  | e => apply cat s e

/-- One script of two statements. -/
def twoStatements : Catalogue :=
  { needs := fun _ => 0, length := fun _ => 2 }

/-- With statements that are not replay-safe, a crash after the first
statement makes the resumed script apply it again: the script is recorded as
complete with three statement applications where it has two statements. -/
theorem unsafe_replay_applies_twice :
    ∃ t, Star (StepOf (Allowed twoStatements Timing.standard) (unsafeApply twoStatements))
        State.initial t ∧
      Allowed twoStatements Timing.standard t (.finish 1) ∧ t.row = some ⟨7, 0, 0, true, 3⟩ :=
  ⟨run (unsafeApply twoStatements) State.initial
      [.boot 1 ⟨7, 0, 1⟩, .acquire 1, .create 1, .start 1, .statement 1, .crash 1,
       .boot 1 ⟨7, 0, 1⟩, .acquire 1, .statement 1, .statement 1],
    run_star (fun _ _ => permit_sound) (by decide), permit_sound (by decide), by decide⟩

end Hub.Lifecycle.Schema
